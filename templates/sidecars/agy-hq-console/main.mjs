#!/usr/bin/env node
// Fail-closed, cookieless Node.js fallback proxy for agy-hq-console (RFC-0038 §4.7).
import { timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import http from 'node:http';
import { delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const MAX_UNIX_SOCKET_LEN = 100;
const TARGET_HOST = '127.0.0.1';
const TARGET_PORT = 4242;

// Refuse execution from inside any Antigravity agent session environment (zero-I/O guard).
function hasAgentSessionEnv() {
  return Boolean(
    (process.env.ANTIGRAVITY_CONVERSATION_ID || '').trim() ||
    (process.env.ANTIGRAVITY_SOURCE_METADATA || '').trim() ||
    (process.env.ANTIGRAVITY_TRAJECTORY_ID || '').trim()
  );
}

function isConsoleSidecarHostEnv() {
  if ((process.env.ANTIGRAVITY_CONVERSATION_ID || '').trim() ||
      (process.env.ANTIGRAVITY_TRAJECTORY_ID || '').trim()) {
    return false;
  }
  const raw = (process.env.ANTIGRAVITY_SOURCE_METADATA || '').trim();
  if (!raw) return false;
  try {
    const meta = JSON.parse(raw);
    if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return false;
    if (meta.tool !== undefined || meta.stepIndex !== undefined) return false;
    if (String(meta.conversationId || '').trim() || String(meta.rootConversationId || '').trim()) return false;
    const sid = meta.sidecar && typeof meta.sidecar === 'object' ? String(meta.sidecar.sidecarId || '').trim() : '';
    return sid === 'agy-hq-console' || sid.endsWith('/agy-hq-console');
  } catch {
    return false;
  }
}

if (hasAgentSessionEnv() && !isConsoleSidecarHostEnv()) {
  console.error('[sidecar] refused: cannot launch inside an agent session environment');
  process.exit(1);
}

const uiToken = (process.env.ANTIGRAVITY_SIDECAR_UI_TOKEN || '').trim();
const allowEmptyTokenForTest = process.env.HQ_ALLOW_EMPTY_TOKEN_FOR_TEST === '1';
if (!uiToken && !allowEmptyTokenForTest) {
  console.error('[sidecar] refused: ANTIGRAVITY_SIDECAR_UI_TOKEN is required');
  process.exit(1);
}

const VC10_FORWARDED_HEADERS = [
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'forwarded',
  'cf-connecting-ip',
  'cf-ray',
  'tailscale-user-login',
];

const FALLBACK_PRELOAD_JS = `(function() {
  const cfg = (window.__ANTIGRAVITY_SIDECAR_CONFIG__ && typeof window.__ANTIGRAVITY_SIDECAR_CONFIG__ === 'object')
    ? window.__ANTIGRAVITY_SIDECAR_CONFIG__
    : {};
  const rawSearch = (typeof window.__ANTIGRAVITY_SIDECAR_SEARCH__ === 'string' && window.__ANTIGRAVITY_SIDECAR_SEARCH__)
    ? window.__ANTIGRAVITY_SIDECAR_SEARCH__
    : (window.location && window.location.search ? window.location.search : '');
  const params = new URLSearchParams(rawSearch.startsWith('?') ? rawSearch : ('?' + rawSearch));
  const token = String(cfg.token || params.get('token') || '');
  const conversationId = String(cfg.conversationId || params.get('conversationId') || '');
  function postHost(type, payload) {
    try {
      if (window.parent && window.parent !== window) {
        window.parent.postMessage({ source: 'agy-hq-sidecar', type: type, payload: payload || {} }, '*');
        return true;
      }
    } catch {}
    return false;
  }
  window.addEventListener('message', (event) => {
    if (event.data && event.data.type === 'theme-change' && event.data.payload && event.data.payload.cssVariables) {
      for (const [k, v] of Object.entries(event.data.payload.cssVariables)) {
        document.documentElement.style.setProperty(k, v);
      }
    }
  });
  window.sidecar = {
    token: token,
    conversationId: conversationId,
    fetch: (input, opts) => {
      opts = Object.assign({}, opts || {});
      const hdrs = new Headers(opts.headers || {});
      if (token && !hdrs.has('x-sidecar-token')) hdrs.set('x-sidecar-token', token);
      opts.headers = hdrs;
      return fetch(input, opts);
    },
    ui: {
      toggleConversation: (id, options) => postHost('sidecar:ui:toggleConversation', { conversationId: String(id || ''), options: options || {} }),
      toggleAuxPane: (options) => postHost('sidecar:ui:toggleAuxPane', options || {}),
      openExternal: (targetUrl) => {
        const s = String(targetUrl || '').trim();
        if (!/^https?:\\/\\//i.test(s) || s.length > 8192) return false;
        if (postHost('sidecar:ui:openExternal', { url: s })) return true;
        try { window.open(s, '_blank', 'noopener,noreferrer'); return true; } catch { return false; }
      }
    }
  };
})();`;

function resolvePreloadJS() {
  const candidates = [];
  const execData = (process.env.ANTIGRAVITY_EXECUTABLE_DATA_DIR || '').trim();
  if (execData) {
    let cur = resolve(execData);
    for (let i = 0; i < 6; i++) {
      candidates.push(join(cur, 'lib', 'node_modules', 'sidecar_sdk', 'preload.js'));
      const parent = dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  const nodePath = (process.env.NODE_PATH || '').trim();
  if (nodePath) {
    for (const part of nodePath.split(delimiter)) {
      if (part.trim()) candidates.push(join(part.trim(), 'sidecar_sdk', 'preload.js'));
    }
  }
  candidates.push(join(__dirname, 'preload.js'));
  const cfgDir = (process.env.ANTIGRAVITY_CONFIG_DIR || '').trim();
  if (cfgDir) candidates.push(join(cfgDir, 'node_modules', 'sidecar_sdk', 'preload.js'));
  const appDir = (process.env.ANTIGRAVITY_APP_DATA_DIR || '').trim();
  if (appDir) candidates.push(join(appDir, 'lib', 'node_modules', 'sidecar_sdk', 'preload.js'));
  for (const p of candidates) {
    try {
      if (existsSync(p)) {
        const data = readFileSync(p, 'utf-8');
        if (data) return data;
      }
    } catch {}
  }
  return FALLBACK_PRELOAD_JS;
}

const preloadJS = resolvePreloadJS();

function resolveSocketPath() {
  const explicit = (process.env.HQ_CONSOLE_SOCKET || '').trim();
  if (explicit) return explicit.length <= MAX_UNIX_SOCKET_LEN ? explicit : '';
  for (const rawBase of [process.env.PLUGIN_DATA, process.env.ANTIGRAVITY_EXECUTABLE_DATA_DIR]) {
    const base = (rawBase || '').trim();
    if (!base) continue;
    const cand = join(resolve(base), 'c.sock');
    if (cand.length <= MAX_UNIX_SOCKET_LEN && existsSync(cand)) return cand;
  }
  return '';
}

const socketPath = resolveSocketPath();
const targetHost = socketPath ? 'localhost' : `${TARGET_HOST}:${TARGET_PORT}`;

const allowedHosts = new Set();
const allowedHostSuffixes = [];
for (const entry of (process.env.HQ_CONSOLE_ALLOWED_HOSTS || '').split(',')) {
  const clean = entry.trim().toLowerCase();
  if (!clean || clean === '*') continue;
  if (clean.startsWith('*.')) {
    const rest = clean.slice(2);
    if (!rest || /[*:/]/.test(rest) || !rest.includes('.') || rest.startsWith('.') || rest.endsWith('.') || rest.includes('..')) {
      continue;
    }
    allowedHostSuffixes.push('.' + rest);
    continue;
  }
  if (clean.includes('*')) continue;
  allowedHosts.add(clean);
}

function isLoopbackHost(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

function splitHost(hostPort) {
  const raw = String(hostPort || '').trim().toLowerCase();
  if (!raw) return '';
  if (raw.startsWith('[')) {
    const idx = raw.indexOf(']');
    return idx > 0 ? raw.slice(1, idx) : raw;
  }
  const colon = raw.indexOf(':');
  return colon > 0 ? raw.slice(0, colon) : raw;
}

function isAllowedHost(hostPort) {
  const raw = String(hostPort || '').trim().toLowerCase();
  if (!raw) return false;
  const host = splitHost(raw);
  if (isLoopbackHost(host) || allowedHosts.has(raw) || allowedHosts.has(host)) return true;
  return allowedHostSuffixes.some((suf) => host.endsWith(suf) && host.length > suf.length);
}

function constTimeEq(expected, candidate) {
  if (!expected || typeof candidate !== 'string') return false;
  const a = Buffer.from(expected, 'utf-8');
  const b = Buffer.from(candidate, 'utf-8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

let queryTokenUsed = false;

function proxyRequest(req, res, parsedUrl, normalizeOrigin) {
  const fwdHeaders = { ...req.headers, host: targetHost };
  for (const h of VC10_FORWARDED_HEADERS) {
    delete fwdHeaders[h];
  }
  delete fwdHeaders.cookie;
  if (normalizeOrigin) {
    fwdHeaders.origin = `http://${targetHost}`;
    fwdHeaders['sec-fetch-site'] = 'same-origin';
  }
  const outUrl = new URL(parsedUrl.toString());
  outUrl.searchParams.delete('token');
  const opts = socketPath
    ? { socketPath, path: outUrl.pathname + outUrl.search, method: req.method, headers: fwdHeaders }
    : { hostname: TARGET_HOST, port: TARGET_PORT, path: outUrl.pathname + outUrl.search, method: req.method, headers: fwdHeaders };

  const pReq = http.request(opts, (pRes) => {
    res.writeHead(pRes.statusCode || 502, pRes.headers);
    pRes.pipe(res, { end: true });
  });
  pReq.on('error', () => {
    res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(`<!DOCTYPE html><html><body style="background:#0b0f19;color:#e6edf3;font-family:sans-serif;padding:24px;">
      <h2>Connecting to agy-hq daemon...</h2>
      <p style="color:#8b949e">Daemon is not reachable (${socketPath ? 'unix socket' : targetHost}). Start or wait for the managed hq daemon service.</p>
      <script>setTimeout(() => location.reload(), 2000);</script>
    </body></html>`);
  });
  req.pipe(pReq, { end: true });
}

const listenPort = process.env.ANTIGRAVITY_SIDECAR_WEB_PORT
  ? parseInt(process.env.ANTIGRAVITY_SIDECAR_WEB_PORT, 10)
  : (process.env.PORT ? parseInt(process.env.PORT, 10) : 0);

if (listenPort > 0 && listenPort <= 65535 && (socketPath || listenPort !== TARGET_PORT)) {
  const writeForbidden = (req, res, pathname, code, msg) => {
    const accept = String(req.headers.accept || '').toLowerCase();
    if ((pathname && pathname.startsWith('/api/')) || accept.includes('application/json')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, code, error: msg }));
      return;
    }
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end(msg);
  };
  const server = http.createServer((req, res) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(req.url || '/', `http://localhost:${listenPort}`);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('bad request');
      return;
    }
    if (!isAllowedHost(req.headers.host)) {
      writeForbidden(req, res, parsedUrl.pathname, 'host_forbidden', 'forbidden: host not allowlisted');
      return;
    }
    const isReadOnly = req.method === 'GET' || req.method === 'HEAD';
    if (parsedUrl.pathname === '/preload.js') {
      if (!isReadOnly) {
        res.writeHead(405, { 'Content-Type': 'text/plain' });
        res.end('method not allowed');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(req.method === 'HEAD' ? '' : preloadJS);
      return;
    }
    const rawOrigin = String(req.headers.origin || '').trim();
    let originAllowlisted = false;
    if (rawOrigin) {
      let ou;
      try { ou = new URL(rawOrigin); } catch {}
      if (!ou || (ou.protocol !== 'http:' && ou.protocol !== 'https:') || !isAllowedHost(ou.host)) {
        writeForbidden(req, res, parsedUrl.pathname, 'origin_forbidden', 'forbidden: origin not allowlisted');
        return;
      }
      originAllowlisted = true;
    }
    if (isReadOnly && parsedUrl.pathname === '/favicon.svg') {
      proxyRequest(req, res, parsedUrl, false);
      return;
    }

    const hdrTok = String(req.headers['x-sidecar-token'] || '').trim();
    const headerTokOK = Boolean(uiToken) && constTimeEq(uiToken, hdrTok);
    const isAPI = parsedUrl.pathname.startsWith('/api/');
    if (uiToken) {
      if (isAPI || !isReadOnly) {
        if (!headerTokOK) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'unauthorized: X-Sidecar-Token header required' }));
          return;
        }
      } else if (!headerTokOK) {
        const qTok = parsedUrl.searchParams.get('token') || '';
        if (!constTimeEq(uiToken, qTok) || queryTokenUsed) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'unauthorized' }));
          return;
        }
        queryTokenUsed = true;
      }
    }
    const normalizeOrigin = Boolean(uiToken) && headerTokOK && originAllowlisted;
    proxyRequest(req, res, parsedUrl, normalizeOrigin);
  });
  server.keepAliveTimeout = 100_000;
  server.headersTimeout = 105_000;
  server.listen(listenPort, '127.0.0.1', () => {
    console.log(`[sidecar] agy-hq-console listening on 127.0.0.1:${listenPort} (proxying to ${socketPath ? 'unix://' + socketPath : targetHost})`);
  });
} else {
  console.log(`[sidecar] agy-hq-console initialized (daemon target ${socketPath ? 'unix://' + socketPath : targetHost})`);
}

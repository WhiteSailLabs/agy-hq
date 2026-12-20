package extension

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	defaultDaemonTargetAddr = "127.0.0.1:4242"
	// SidecarIdleTimeout exceeds Go http.DefaultTransport's 90s IdleConnTimeout to prevent 502 races on POST.
	SidecarIdleTimeout = 100 * time.Second
)

// ErrEmptySidecarToken is returned when the console sidecar starts without ANTIGRAVITY_SIDECAR_UI_TOKEN.
var ErrEmptySidecarToken = errors.New("ANTIGRAVITY_SIDECAR_UI_TOKEN is required (refusing to start unauthenticated sidecar proxy)")

// vc10ForwardedHeaders are stripped on the sidecar->daemon hop because :4242 fails closed on proxy headers (VC-10).
var vc10ForwardedHeaders = []string{
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"Forwarded",
	"Cf-Connecting-Ip",
	"Cf-Ray",
	"Tailscale-User-Login",
}

const fallbackPreloadJS = `(function() {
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
    } catch (e) {}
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
        if (!/^https?:\/\//i.test(s) || s.length > 8192) return false;
        if (postHost('sidecar:ui:openExternal', { url: s })) return true;
        try { window.open(s, '_blank', 'noopener,noreferrer'); return true; } catch (e) { return false; }
      }
    }
  };
})();`

// ConsoleSidecarOptions configures the pure-Go `hq sidecar console` server (RFC-0038 §4.7).
type ConsoleSidecarOptions struct {
	ListenAddr   string
	TargetAddr   string
	SocketPath   string
	UIToken      string
	VaultDir     string
	AllowedHosts []string
	// SuperviseDaemon defaults to false in RFC-0038 (daemon lifecycle is managed by systemd/launchd outside the sandbox).
	SuperviseDaemon bool
	// AllowEmptyTokenForTest disables the empty-token refusal for explicit loopback unit tests.
	// In this mode Origin/Sec-Fetch-Site headers are NEVER normalized.
	AllowEmptyTokenForTest bool
}

// SanitizedDaemonEnv strips session-scoped Antigravity/sidecar variables before spawning `hq daemon`.
func SanitizedDaemonEnv(base []string) []string {
	if base == nil {
		base = os.Environ()
	}
	blocked := map[string]bool{
		"ANTIGRAVITY_PROJECT_ID":       true,
		"ANTIGRAVITY_CONVERSATION_ID":  true,
		"ANTIGRAVITY_TRAJECTORY_ID":    true,
		"ANTIGRAVITY_SOURCE_METADATA":  true,
		"ANTIGRAVITY_SIDECAR_WEB_PORT": true,
		"ANTIGRAVITY_SIDECAR_UI_TOKEN": true,
		"ANTIGRAVITY_CREDENTIAL_SCOPE": true,
		"HQ_MANAGED_DAEMON":            true,
		"PORT":                         true,
	}
	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && blocked[k] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func resolvePreloadJS(vaultDir string) string {
	var candidates []string
	// 1. Walk ancestors of ANTIGRAVITY_EXECUTABLE_DATA_DIR for bundled sidecar_sdk/preload.js (zero Vault I/O).
	if ed := strings.TrimSpace(os.Getenv("ANTIGRAVITY_EXECUTABLE_DATA_DIR")); ed != "" {
		cur := filepath.Clean(ed)
		for i := 0; i < 6; i++ {
			candidates = append(candidates, filepath.Join(cur, "lib", "node_modules", "sidecar_sdk", "preload.js"))
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	// 2. Explicit NODE_PATH entries.
	if np := strings.TrimSpace(os.Getenv("NODE_PATH")); np != "" {
		for _, part := range filepath.SplitList(np) {
			if p := strings.TrimSpace(part); p != "" {
				candidates = append(candidates, filepath.Join(p, "sidecar_sdk", "preload.js"))
			}
		}
	}
	// 3. Plugin-root local override (when shipped inside the bundle).
	if pr := strings.TrimSpace(os.Getenv("PLUGIN_ROOT")); pr != "" {
		candidates = append(candidates, filepath.Join(pr, "sidecars", "agy-hq-console", "preload.js"))
	}
	// 4. Explicit host config/appData dirs (avoid hostpaths.Resolve/roots.json when vaultDir == "" inside sandbox).
	if vaultDir != "" {
		roots := hostpaths.Resolve(vaultDir)
		candidates = append(candidates,
			filepath.Join(roots.ConfigDir, "node_modules", "sidecar_sdk", "preload.js"),
			filepath.Join(roots.AppDataDir, "lib", "node_modules", "sidecar_sdk", "preload.js"),
		)
	} else {
		if cd := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONFIG_DIR")); cd != "" {
			candidates = append(candidates, filepath.Join(cd, "node_modules", "sidecar_sdk", "preload.js"))
		}
		if ad := strings.TrimSpace(os.Getenv("ANTIGRAVITY_APP_DATA_DIR")); ad != "" {
			candidates = append(candidates, filepath.Join(ad, "lib", "node_modules", "sidecar_sdk", "preload.js"))
		}
	}
	for _, p := range candidates {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			return string(b)
		}
	}
	return fallbackPreloadJS
}

var (
	daemonStartMu   sync.Mutex
	lastDaemonStart time.Time
)

func tryStartManagedDaemonService() bool {
	if os.Getenv("HQ_SKIP_SERVICE_MANAGER") == "1" {
		return false
	}
	home, err := hostpaths.ResolveHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return false
	}
	switch runtime.GOOS {
	case "linux":
		unitPath := filepath.Join(home, ".config", "systemd", "user", "agy-hq.service")
		if _, sErr := os.Stat(unitPath); sErr == nil {
			if ctl, lErr := exec.LookPath("systemctl"); lErr == nil {
				cmd := exec.Command(ctl, "--user", "start", "agy-hq.service")
				cmd.Env = SanitizedDaemonEnv(os.Environ())
				if cmd.Run() == nil {
					return true
				}
			}
		}
	case "darwin":
		plistPath := filepath.Join(home, "Library", "LaunchAgents", "com.antigravity.agy-hq.plist")
		if _, sErr := os.Stat(plistPath); sErr == nil {
			if ctl, lErr := exec.LookPath("launchctl"); lErr == nil {
				cmd := exec.Command(ctl, "start", "com.antigravity.agy-hq")
				cmd.Env = SanitizedDaemonEnv(os.Environ())
				if cmd.Run() == nil {
					return true
				}
			}
		}
	}
	return false
}

func ensureDaemonAlive(targetAddr string) {
	client := &http.Client{Timeout: time.Second}
	resp, err := client.Get("http://" + targetAddr + "/healthz")
	if err == nil {
		_ = resp.Body.Close()
		return
	}
	daemonStartMu.Lock()
	if time.Since(lastDaemonStart) < 8*time.Second {
		daemonStartMu.Unlock()
		return
	}
	lastDaemonStart = time.Now()
	daemonStartMu.Unlock()

	if tryStartManagedDaemonService() {
		return
	}
	exe := ResolveSelfHQExecutable()
	cmd := exec.Command(exe, "daemon", "--addr="+targetAddr)
	cmd.Env = SanitizedDaemonEnv(os.Environ())
	store.SetDetachedSession(cmd)
	devNull, oErr := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if oErr == nil {
		cmd.Stdin = devNull
		cmd.Stdout = devNull
		cmd.Stderr = devNull
		defer devNull.Close()
	}
	if sErr := cmd.Start(); sErr == nil && cmd.Process != nil {
		_ = cmd.Process.Release()
	}
}

func resolveDaemonTargetAddr(raw string) string {
	targetAddr := strings.TrimSpace(raw)
	if targetAddr == "" {
		targetAddr = strings.TrimSpace(os.Getenv("HQ_DAEMON_ADDR"))
	}
	if targetAddr == "" {
		targetAddr = defaultDaemonTargetAddr
	}
	return targetAddr
}

func isSidecarLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

type sidecarHostAllowlist struct {
	exact    map[string]bool
	suffixes []string // leading-dot lowercase suffixes with >= 2 labels (e.g. ".proxy.example.net")
}

func newSidecarHostAllowlist(entries []string) sidecarHostAllowlist {
	al := sidecarHostAllowlist{exact: make(map[string]bool, len(entries))}
	for _, raw := range entries {
		clean := strings.ToLower(strings.TrimSpace(raw))
		if clean == "" || clean == "*" {
			continue
		}
		if strings.HasPrefix(clean, "*.") {
			rest := strings.TrimPrefix(clean, "*.")
			if rest == "" || strings.ContainsAny(rest, "*:/") ||
				strings.Count(rest, ".") < 1 ||
				strings.HasPrefix(rest, ".") || strings.HasSuffix(rest, ".") ||
				strings.Contains(rest, "..") {
				continue
			}
			al.suffixes = append(al.suffixes, "."+rest)
			continue
		}
		if strings.Contains(clean, "*") {
			continue
		}
		al.exact[clean] = true
	}
	return al
}

func (al sidecarHostAllowlist) allows(hostPort string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(hostPort))
	if trimmed == "" {
		return false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = strings.Trim(h, "[]")
	} else {
		host = strings.Trim(trimmed, "[]")
	}
	if isSidecarLoopbackHost(host) {
		return true
	}
	if al.exact[trimmed] || al.exact[host] {
		return true
	}
	for _, suf := range al.suffixes {
		if strings.HasSuffix(host, suf) && len(host) > len(suf) {
			return true
		}
	}
	return false
}

func constTimeTokenEqual(expected, candidate string) bool {
	if expected == "" || len(candidate) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1
}

type sidecarRewriteCtxKey struct{}

type sidecarRewriteFlags struct {
	normalizeOrigin bool
	stripQueryToken bool
}

// NewConsoleSidecarHandler builds the fail-closed, cookieless reverse-proxy HTTP handler for `hq sidecar console`.
// Auth rules (RFC-0038 §4.7):
//   - Empty UIToken is rejected unless AllowEmptyTokenForTest is true (and test mode never normalizes Origin/Sec-Fetch-Site).
//   - Zero session cookies (no hq_sidecar_session).
//   - GET/HEAD /preload.js and /favicon.svg are served unauthenticated.
//   - All /api/* requests and all non-GET/HEAD requests require constant-time X-Sidecar-Token header only (no ?token=, no cookie).
//   - GET/HEAD document routes accept X-Sidecar-Token header OR a single-use ?token= query parameter.
//   - Non-allowlisted Host or Origin headers receive 403 Forbidden.
//   - All 5 VC-10 proxy headers are stripped via ReverseProxy.Rewrite; Origin/Sec-Fetch-Site are normalized ONLY for
//     exact-allowlisted origins after header-token verification passes.
func NewConsoleSidecarHandler(opts ConsoleSidecarOptions) (http.Handler, error) {
	uiToken := strings.TrimSpace(opts.UIToken)
	if uiToken == "" && !opts.AllowEmptyTokenForTest {
		return nil, ErrEmptySidecarToken
	}

	sockPath := strings.TrimSpace(opts.SocketPath)
	targetAddr := resolveDaemonTargetAddr(opts.TargetAddr)
	targetHost := targetAddr
	transport := &http.Transport{
		Proxy:               nil,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}
	if sockPath != "" {
		if len(sockPath) > hostpaths.MaxUnixSocketPathLen {
			return nil, fmt.Errorf("console socket path exceeds %d-byte limit (%d bytes)", hostpaths.MaxUnixSocketPathLen, len(sockPath))
		}
		targetHost = "localhost"
		unixDialer := &net.Dialer{Timeout: 5 * time.Second}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return unixDialer.DialContext(ctx, "unix", sockPath)
		}
	}
	targetURL, err := url.Parse("http://" + targetHost)
	if err != nil {
		return nil, fmt.Errorf("invalid target daemon address %q: %w", targetHost, err)
	}

	allowedHosts := newSidecarHostAllowlist(opts.AllowedHosts)

	preload := resolvePreloadJS(opts.VaultDir)
	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			pr.Out.Host = targetHost
			for _, hdr := range vc10ForwardedHeaders {
				pr.Out.Header.Del(hdr)
			}
			// Never forward ambient browser cookies across the sidecar proxy.
			pr.Out.Header.Del("Cookie")
			if flags, ok := pr.In.Context().Value(sidecarRewriteCtxKey{}).(sidecarRewriteFlags); ok {
				if flags.stripQueryToken && pr.Out.URL != nil {
					q := pr.Out.URL.Query()
					q.Del("token")
					pr.Out.URL.RawQuery = q.Encode()
				}
				if flags.normalizeOrigin {
					pr.Out.Header.Set("Origin", "http://"+targetHost)
					pr.Out.Header.Set("Sec-Fetch-Site", "same-origin")
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadGateway)
			label := targetHost
			if sockPath != "" {
				label = "unix socket"
			}
			_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><body style="background:#0b0f19;color:#e6edf3;font-family:sans-serif;padding:24px;">
      <h2>Connecting to agy-hq daemon...</h2>
      <p style="color:#8b949e">Daemon is not reachable (%s). Start or wait for the managed hq daemon service.</p>
      <script>setTimeout(() => location.reload(), 2000);</script>
    </body></html>`, label)
		},
	}

	var (
		tokMu          sync.Mutex
		queryTokenUsed bool
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/preload.js", func(w http.ResponseWriter, r *http.Request) {
		if !allowedHosts.allows(r.Host) {
			http.Error(w, "forbidden: host not allowlisted", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(preload))
		}
	})
	writeSidecarForbidden := func(w http.ResponseWriter, r *http.Request, code, msg string) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `{"ok":false,"code":%q,"error":%q}`, code, msg)
			return
		}
		http.Error(w, msg, http.StatusForbidden)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !allowedHosts.allows(r.Host) {
			writeSidecarForbidden(w, r, "host_forbidden", "forbidden: host not allowlisted")
			return
		}
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		originAllowlisted := false
		if origin != "" {
			ou, oErr := url.Parse(origin)
			if oErr != nil || (ou.Scheme != "http" && ou.Scheme != "https") || !allowedHosts.allows(ou.Host) {
				writeSidecarForbidden(w, r, "origin_forbidden", "forbidden: origin not allowlisted")
				return
			}
			originAllowlisted = true
		}

		isReadOnly := r.Method == http.MethodGet || r.Method == http.MethodHead
		if isReadOnly && r.URL.Path == "/favicon.svg" {
			rp.ServeHTTP(w, r)
			return
		}

		hdrTok := strings.TrimSpace(r.Header.Get("X-Sidecar-Token"))
		headerTokOK := uiToken != "" && constTimeTokenEqual(uiToken, hdrTok)
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		usedQueryTok := false

		if uiToken != "" {
			if isAPI || !isReadOnly {
				if !headerTokOK {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"unauthorized: X-Sidecar-Token header required"}`))
					return
				}
			} else if !headerTokOK {
				qTok := r.URL.Query().Get("token")
				if !constTimeTokenEqual(uiToken, qTok) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
					return
				}
				tokMu.Lock()
				already := queryTokenUsed
				if !already {
					queryTokenUsed = true
				}
				tokMu.Unlock()
				if already {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"error":"unauthorized: single-use query token already redeemed"}`))
					return
				}
				usedQueryTok = true
			}
		}

		// Never normalize Origin/Sec-Fetch-Site in no-token test mode or without a verified header token.
		normalize := uiToken != "" && headerTokOK && originAllowlisted
		ctx := context.WithValue(r.Context(), sidecarRewriteCtxKey{}, sidecarRewriteFlags{
			normalizeOrigin: normalize,
			stripQueryToken: usedQueryTok || r.URL.Query().Has("token"),
		})
		rp.ServeHTTP(w, r.WithContext(ctx))
	})
	return mux, nil
}

// RunConsoleSidecar starts the pure-Go `hq sidecar console` HTTP proxy and optional daemon supervisor.
func RunConsoleSidecar(ctx context.Context, opts ConsoleSidecarOptions) error {
	targetAddr := resolveDaemonTargetAddr(opts.TargetAddr)
	opts.TargetAddr = targetAddr
	if opts.UIToken == "" {
		opts.UIToken = os.Getenv("ANTIGRAVITY_SIDECAR_UI_TOKEN")
	}
	if strings.TrimSpace(opts.UIToken) == "" && !opts.AllowEmptyTokenForTest {
		return ErrEmptySidecarToken
	}

	if opts.SuperviseDaemon {
		ensureDaemonAlive(targetAddr)
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					ensureDaemonAlive(targetAddr)
				}
			}
		}()
	}

	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		rawPort := strings.TrimSpace(os.Getenv("ANTIGRAVITY_SIDECAR_WEB_PORT"))
		if rawPort == "" {
			rawPort = strings.TrimSpace(os.Getenv("PORT"))
		}
		if rawPort != "" {
			p, err := strconv.Atoi(rawPort)
			if err != nil || p <= 0 || p > 65535 {
				return fmt.Errorf("invalid sidecar port %q", rawPort)
			}
			listenAddr = fmt.Sprintf("127.0.0.1:%d", p)
		}
	}

	if listenAddr == "" || (opts.SocketPath == "" && listenAddr == targetAddr) {
		fmt.Printf("[sidecar] agy-hq-console initialized (daemon target %s)\n", targetAddr)
		<-ctx.Done()
		return nil
	}

	handler, err := NewConsoleSidecarHandler(opts)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       SidecarIdleTimeout,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	upstreamDesc := targetAddr
	if opts.SocketPath != "" {
		upstreamDesc = "unix://" + opts.SocketPath
	}
	fmt.Printf("[sidecar] agy-hq-console listening on %s (proxying to %s)\n", ln.Addr().String(), upstreamDesc)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

/**
 * Frontend bridge for Antigravity Sidecar & Standalone agy-hq Web UI (RFC-0038 §4.7).
 */
(function() {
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
    if (event.data && event.data.type === 'theme-change') {
      const vars = event.data.payload && event.data.payload.cssVariables;
      if (vars) {
        for (const [key, value] of Object.entries(vars)) {
          document.documentElement.style.setProperty(key, value);
        }
      }
    }
  });

  window.sidecar = {
    token: token,
    conversationId: conversationId,
    fetch: function(url, options) {
      options = Object.assign({}, options || {});
      const hdrs = new Headers(options.headers || {});
      if (token && !hdrs.has('x-sidecar-token')) {
        hdrs.set('x-sidecar-token', token);
      }
      options.headers = hdrs;
      return fetch(url, options);
    },
    ui: {
      toggleConversation: function(id, options) {
        return postHost('sidecar:ui:toggleConversation', {
          conversationId: String(id || ''),
          options: options || {}
        });
      },
      toggleAuxPane: function(options) {
        return postHost('sidecar:ui:toggleAuxPane', options || {});
      },
      openExternal: function(targetUrl) {
        const s = String(targetUrl || '').trim();
        if (!/^https?:\/\//i.test(s) || s.length > 8192) return false;
        if (postHost('sidecar:ui:openExternal', { url: s })) return true;
        try {
          window.open(s, '_blank', 'noopener,noreferrer');
          return true;
        } catch (e) {
          return false;
        }
      }
    }
  };
})();

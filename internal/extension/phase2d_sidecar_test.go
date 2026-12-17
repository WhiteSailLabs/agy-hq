package extension

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase2DSidecarEmptyTokenRefusedAndCookieless(t *testing.T) {
	if _, err := NewConsoleSidecarHandler(ConsoleSidecarOptions{TargetAddr: "127.0.0.1:4242"}); !errors.Is(err, ErrEmptySidecarToken) {
		t.Fatalf("expected ErrEmptySidecarToken, got %v", err)
	}
	t.Setenv("ANTIGRAVITY_SIDECAR_UI_TOKEN", "")
	if err := RunConsoleSidecar(context.Background(), ConsoleSidecarOptions{ListenAddr: "127.0.0.1:0"}); !errors.Is(err, ErrEmptySidecarToken) {
		t.Fatalf("expected RunConsoleSidecar ErrEmptySidecarToken, got %v", err)
	}
	// Reject > 100-byte socket path.
	if _, err := NewConsoleSidecarHandler(ConsoleSidecarOptions{
		UIToken:    "tok",
		SocketPath: "/" + strings.Repeat("a", 105) + "/c.sock",
	}); err == nil {
		t.Fatalf("expected >100-byte socket path rejected")
	}
}

func TestPhase2DSidecarVC10HostOriginAndPreload(t *testing.T) {
	type seenReq struct {
		Host          string            `json:"host"`
		Origin        string            `json:"origin"`
		SecFetchSite  string            `json:"secFetchSite"`
		Query         string            `json:"query"`
		Cookie        string            `json:"cookie"`
		ForwardedHdrs map[string]string `json:"forwarded"`
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fwd := map[string]string{}
		for _, h := range vc10ForwardedHeaders {
			if v := r.Header.Get(h); v != "" {
				fwd[h] = v
			}
		}
		_ = json.NewEncoder(w).Encode(seenReq{
			Host:          r.Host,
			Origin:        r.Header.Get("Origin"),
			SecFetchSite:  r.Header.Get("Sec-Fetch-Site"),
			Query:         r.URL.RawQuery,
			Cookie:        r.Header.Get("Cookie"),
			ForwardedHdrs: fwd,
		})
	}))
	defer upstream.Close()
	target := strings.TrimPrefix(upstream.URL, "http://")

	// Preload SDK resolution via ANTIGRAVITY_EXECUTABLE_DATA_DIR ancestor.
	sdkRoot := t.TempDir()
	sdkFile := filepath.Join(sdkRoot, "lib", "node_modules", "sidecar_sdk", "preload.js")
	if err := os.MkdirAll(filepath.Dir(sdkFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sdkFile, []byte("// official-sdk-preload\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	execDataDir := filepath.Join(sdkRoot, "data", "nested")
	_ = os.MkdirAll(execDataDir, 0o755)
	t.Setenv("ANTIGRAVITY_EXECUTABLE_DATA_DIR", execDataDir)

	h, err := NewConsoleSidecarHandler(ConsoleSidecarOptions{
		TargetAddr:   target,
		UIToken:      "tok-phase2d",
		AllowedHosts: []string{"console.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. /preload.js & /favicon.svg are unauthenticated GET.
	pre, err := http.Get(srv.URL + "/preload.js")
	if err != nil || pre.StatusCode != http.StatusOK {
		t.Fatalf("GET /preload.js: err=%v resp=%v", err, pre)
	}
	preBody, _ := io.ReadAll(pre.Body)
	_ = pre.Body.Close()
	if !strings.Contains(string(preBody), "official-sdk-preload") {
		t.Fatalf("expected official preload.js resolved from ancestor, got %q", string(preBody))
	}
	fav, err := http.Get(srv.URL + "/favicon.svg")
	if err != nil || fav.StatusCode != http.StatusOK {
		t.Fatalf("GET /favicon.svg: err=%v resp=%v", err, fav)
	}
	_ = fav.Body.Close()

	// 2. Non-allowlisted Host -> 403.
	reqBadHost, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/state", nil)
	reqBadHost.Host = "evil.example.com"
	reqBadHost.Header.Set("X-Sidecar-Token", "tok-phase2d")
	resBadHost, _ := http.DefaultClient.Do(reqBadHost)
	_ = resBadHost.Body.Close()
	if resBadHost.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted Host, got %d", resBadHost.StatusCode)
	}

	// 3. Non-allowlisted Origin -> 403.
	reqBadOrig, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/state", nil)
	reqBadOrig.Header.Set("Origin", "https://evil.example.com")
	reqBadOrig.Header.Set("X-Sidecar-Token", "tok-phase2d")
	resBadOrig, _ := http.DefaultClient.Do(reqBadOrig)
	_ = resBadOrig.Body.Close()
	if resBadOrig.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted Origin, got %d", resBadOrig.StatusCode)
	}

	// 4. GET /api/state with ?token= only -> 401 (header-only on /api/*).
	resAPIQuery, _ := http.Get(srv.URL + "/api/state?token=tok-phase2d")
	_ = resAPIQuery.Body.Close()
	if resAPIQuery.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for GET /api/* with query token, got %d", resAPIQuery.StatusCode)
	}

	// 5. Verified header token + allowlisted Origin + Host strips all 5 VC-10 headers, strips Cookie, strips ?token=, normalizes Origin/Sec-Fetch-Site.
	reqOK, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/state?foo=1&token=leak", strings.NewReader(`{}`))
	reqOK.Host = "console.example.com"
	reqOK.Header.Set("Origin", "https://console.example.com")
	reqOK.Header.Set("Sec-Fetch-Site", "cross-site")
	reqOK.Header.Set("X-Sidecar-Token", "tok-phase2d")
	reqOK.Header.Set("Cookie", "hq_sidecar_session=stale")
	for _, hdr := range vc10ForwardedHeaders {
		reqOK.Header.Set(hdr, "1.2.3.4")
	}
	resOK, err := http.DefaultClient.Do(reqOK)
	if err != nil || resOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for verified allowlisted request, err=%v resp=%v", err, resOK)
	}
	var seen seenReq
	_ = json.NewDecoder(resOK.Body).Decode(&seen)
	_ = resOK.Body.Close()
	if len(seen.ForwardedHdrs) != 0 {
		t.Fatalf("expected all VC-10 headers stripped, saw %+v", seen.ForwardedHdrs)
	}
	if seen.Cookie != "" {
		t.Fatalf("expected Cookie stripped, saw %q", seen.Cookie)
	}
	if seen.Origin != "http://"+target || seen.SecFetchSite != "same-origin" {
		t.Fatalf("expected Origin/Sec-Fetch-Site normalized post-token, got origin=%q sfs=%q", seen.Origin, seen.SecFetchSite)
	}
	if strings.Contains(seen.Query, "token=") || !strings.Contains(seen.Query, "foo=1") {
		t.Fatalf("expected token stripped from query, got %q", seen.Query)
	}

	// 6. AllowEmptyTokenForTest MUST NOT normalize Origin/Sec-Fetch-Site.
	hNoTok, err := NewConsoleSidecarHandler(ConsoleSidecarOptions{
		TargetAddr:             target,
		AllowedHosts:           []string{"console.example.com"},
		AllowEmptyTokenForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvNoTok := httptest.NewServer(hNoTok)
	defer srvNoTok.Close()
	reqNT, _ := http.NewRequest(http.MethodGet, srvNoTok.URL+"/api/state", nil)
	reqNT.Header.Set("Origin", "https://console.example.com")
	reqNT.Header.Set("Sec-Fetch-Site", "cross-site")
	resNT, _ := http.DefaultClient.Do(reqNT)
	var seenNT seenReq
	_ = json.NewDecoder(resNT.Body).Decode(&seenNT)
	_ = resNT.Body.Close()
	if seenNT.Origin != "https://console.example.com" || seenNT.SecFetchSite != "cross-site" {
		t.Fatalf("expected AllowEmptyTokenForTest NOT to normalize Origin/Sec-Fetch-Site, got %+v", seenNT)
	}
}

func TestPhase2DSidecarAFUnixProxy(t *testing.T) {
	// Use a guaranteed-short /tmp directory for POSIX sun_path <= 100.
	dir, err := os.MkdirTemp("/tmp", "hq2d-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	unixSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("unix-ok:" + r.URL.Path))
	})}
	go func() { _ = unixSrv.Serve(ln) }()
	defer unixSrv.Close()

	h, err := NewConsoleSidecarHandler(ConsoleSidecarOptions{
		SocketPath: sock,
		UIToken:    "unix-tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/ping", nil)
	req.Header.Set("X-Sidecar-Token", "unix-tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("AF_UNIX proxy failed: err=%v resp=%v", err, resp)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "unix-ok:/api/ping" {
		t.Fatalf("unexpected unix proxy body: %q", string(body))
	}
}

func TestPhase2DSidecarWildcardAllowlist(t *testing.T) {
	al := newSidecarHostAllowlist([]string{"console.example.com", "*.proxy.example.net", "*", "*.com", "*.bad..net", "foo.*.example.net"})
	cases := []struct {
		host string
		want bool
	}{
		{"localhost:4242", true},
		{"console.example.com", true},
		{"sub.console.example.com", false},
		{"abc.proxy.example.net", true},
		{"a.b.proxy.example.net", true},
		{"proxy.example.net", false},
		{"evilproxy.example.net", false},
		{"evil.com", false},
		{"anything.org", false},
		{"x.bad..net", false},
		{"foo.bar.example.net", false},
	}
	for _, tc := range cases {
		if got := al.allows(tc.host); got != tc.want {
			t.Fatalf("allows(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

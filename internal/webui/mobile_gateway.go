package webui

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
)

//go:embed assets/icon-256.png
var mobileIcon256PNG []byte

//go:embed assets/icon-512.png
var mobileIcon512PNG []byte

// MobileGatewayOptions configures the isolated :4244 Mobile Live Console Gateway (RFC-0043).
type MobileGatewayOptions struct {
	Config               *mobile.Config
	ReadOnly             bool
	ChallengeStore       *mobile.ChallengeStore
	Now                  func() time.Time
	WorkspaceTaskSpawner func(vaultDir string, req WorkspaceTaskSpawnRequest) (WorkspaceTaskSpawnResult, error)
}

// NewMobileMTLSConfig builds a TLS 1.3 server config requiring verified client certificates (optional LAN mTLS mode).
func NewMobileMTLSConfig(cfg mobile.Config) (*tls.Config, error) {
	if !cfg.HasMTLSConfig() {
		return nil, fmt.Errorf("mTLS requires tls_cert_path, tls_key_path, and tls_client_ca_path")
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertPath, cfg.TLSKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load mobile TLS cert/key: %w", err)
	}
	caBytes, err := os.ReadFile(cfg.TLSClientCAPath)
	if err != nil {
		return nil, fmt.Errorf("read mobile client CA %q: %w", cfg.TLSClientCAPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, fmt.Errorf("parse mobile client CA PEM %q: no certificates found", cfg.TLSClientCAPath)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

// Explicit allowlist of read-only GET API routes forwarded to the internal Console mux on :4244 (MC-1).
var mobileAllowedGetRoutes = map[string]bool{
	"/api/obs":      true,
	"/api/prepared": true,
	"/api/timers":   true,
	"/api/calls":    true,
}

// Explicit allowlist of non-approve POST triage routes forwarded to the internal Console mux on :4244 (MC-1).
// Internal daemon IPC routes (/api/events, /api/channels/*, /api/console-sync, /api/mobile/revoke-all) are NEVER listed here.
var mobileAllowedPostRoutes = map[string]bool{
	"/api/reject":                    true,
	"/api/tasks/complete":            true,
	"/api/tasks/archive":             true,
	"/api/console-spaces/set":        true,
	"/api/ideas/action":              true,
	"/api/triggers/action":           true,
	"/api/goals/mark-replied":        true,
	"/api/outbox/wake":               true,
	"/api/outbox/clear-stale":        true,
	"/api/pulse/mute":                true,
	"/api/pulse/unmute":              true,
	"/api/memory/prune-fact":         true,
	"/api/memory/compact-facts":      true,
	"/api/prepared/resolve":          true,
	"/api/prepared/undo":             true,
	"/api/prepared/snooze":           true,
	"/api/prepared/not-useful":       true,
	"/api/prepared/open-thread":      true,
	"/api/prepared/draft-reply":      true,
	"/api/prepared/start-task":       true,
	"/api/needs-me/route":            true,
	"/api/needs-me/unlink":           true,
	"/api/needs-me/unlink-card":      true,
	"/api/needs-me/relink":           true,
	"/api/needs-me/file-rule":        true,
	"/api/needs-me/unfile-rule":      true,
	"/api/approvals/restage":         true,
	"/api/approvals/dismiss-expired": true,
	"/api/calls/action":              true,
	"/api/watch/poll":                true,
	"/api/prepared/research":         true,
}

func computeStateETag(vaultDir string, strictRedacted bool, mobileMode bool) string {
	fp := computeVaultStateFingerprint(vaultDir)
	var b bytes.Buffer
	for _, v := range fp {
		fmt.Fprintf(&b, "%x:", v)
	}
	fmt.Fprintf(&b, "%t:%t", strictRedacted, mobileMode)
	sum := sha256.Sum256(b.Bytes())
	return `W/"` + hex.EncodeToString(sum[:8]) + `"`
}

func isStrictRedactedRequest(r *http.Request, cfg mobile.Config) bool {
	if strings.EqualFold(cfg.PrivacyMode, mobile.PrivacyStrictRedacted) {
		return true
	}
	if strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")) != "" || strings.TrimSpace(r.Header.Get("Cf-Ray")) != "" {
		return true
	}
	return false
}

func setMobileSecurityHeaders(w http.ResponseWriter, allowSelfFrame bool) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !allowSelfFrame {
		w.Header().Set("X-Frame-Options", "DENY")
	}
}

func clearMobileCookieAndData(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     mobile.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Clear-Site-Data", `"cache", "cookies", "storage"`)
}

func setMobileSessionCookie(w http.ResponseWriter, rawCookie string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     mobile.SessionCookieName,
		Value:    rawCookie,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

const mobileAuthPageCSP = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'"

// NewMobileGatewayHandler builds the zero-trust HTTP handler for the isolated Mobile Live Console Gateway (RFC-0043).
func NewMobileGatewayHandler(vaultDir string, opts MobileGatewayOptions) (http.Handler, error) {
	cfg := mobile.LoadConfig(vaultDir)
	if opts.Config != nil {
		cfg = *opts.Config
	}
	if len(cfg.AllowedHosts) == 0 {
		return nil, fmt.Errorf("mobile gateway requires at least one exact FQDN in mobile.allowed_hosts (MC-2)")
	}
	if err := mobile.ValidateConfigForSave(cfg); err != nil {
		return nil, err
	}
	challenges := opts.ChallengeStore
	if challenges == nil {
		challenges = mobile.NewChallengeStore()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	internalCSRF := store.RandomHex(16)
	internalMux := newConsoleMux(vaultDir, internalCSRF, HandlerOptions{
		ReadOnly:             opts.ReadOnly,
		WorkspaceTaskSpawner: opts.WorkspaceTaskSpawner,
	})

	forwardInternal := func(w http.ResponseWriter, r *http.Request, bodyBytes []byte) {
		cloned := r.Clone(r.Context())
		if bodyBytes != nil {
			cloned.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			cloned.ContentLength = int64(len(bodyBytes))
		}
		cloned.Host = "127.0.0.1:4242"
		for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "Cf-Connecting-Ip", "Cf-Ray", "Tailscale-User-Login", "Tailscale-Funnel-Request", "Cookie"} {
			cloned.Header.Del(h)
		}
		cloned.Header.Set("Origin", "http://127.0.0.1:4242")
		cloned.Header.Set("Sec-Fetch-Site", "same-origin")
		if r.Method == http.MethodPost {
			cloned.Header.Set("X-HQ-CSRF-Token", internalCSRF)
		}
		internalMux.ServeHTTP(w, cloned)
	}

	checkPostOriginAndJSON := func(w http.ResponseWriter, r *http.Request, host string) bool {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return false
		}
		if opts.ReadOnly {
			writeJSONError(w, http.StatusForbidden, "forbidden: HQ Console is running in read-only mode")
			return false
		}
		sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
		if sfs != "" && !strings.EqualFold(sfs, "same-origin") {
			writeJSONError(w, http.StatusForbidden, "forbidden: Sec-Fetch-Site must be same-origin (MC-4)")
			return false
		}
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		ou, oErr := url.Parse(origin)
		if origin == "" || oErr != nil || !strings.EqualFold(ou.Scheme, "https") || !strings.EqualFold(mobile.ExtractHostname(ou.Host), host) {
			writeJSONError(w, http.StatusForbidden, "forbidden: Origin must exactly match https://"+host+" (MC-4)")
			return false
		}
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if !strings.HasPrefix(ct, "application/json") {
			writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported media type: application/json required on mobile gateway (MC-4)")
			return false
		}
		return true
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. MC-2: Unconditional Funnel / quick-tunnel refusal & exact Host allowlist.
		if strings.TrimSpace(r.Header.Get("Tailscale-Funnel-Request")) != "" {
			setMobileSecurityHeaders(w, false)
			http.Error(w, "forbidden: public Tailscale Funnel ingress is prohibited (MC-2)", http.StatusForbidden)
			return
		}
		host := mobile.ExtractHostname(r.Host)
		if !cfg.IsHostAllowed(r.Host) {
			setMobileSecurityHeaders(w, false)
			http.Error(w, "forbidden: host not in mobile.allowed_hosts (MC-2)", http.StatusForbidden)
			return
		}
		// Optional Tailscale-User-Login AND corroboration (MC-3).
		if cfg.RequireTailscaleUser != "" && r.URL.Path != "/healthz" {
			gotUser := strings.ToLower(strings.TrimSpace(r.Header.Get("Tailscale-User-Login")))
			if gotUser != cfg.RequireTailscaleUser {
				setMobileSecurityHeaders(w, false)
				http.Error(w, "forbidden: Tailscale-User-Login mismatch (MC-3)", http.StatusForbidden)
				return
			}
		}

		p := r.URL.Path
		allowSelfFrame := strings.HasPrefix(p, "/living-spaces/") && (strings.HasSuffix(p, "/raw") || r.URL.Query().Get("raw") == "1")
		setMobileSecurityHeaders(w, allowSelfFrame)

		// 2. Unauthenticated public/bootstrap endpoints (static PWA shell + pairing ceremony).
		switch p {
		case "/healthz":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "mobile": true})
			return
		case "/favicon.svg":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write([]byte(faviconSVG))
			return
		case "/apple-touch-icon.png", "/icon-256.png":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(mobileIcon256PNG)
			return
		case "/icon-512.png":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(mobileIcon512PNG)
			return
		case "/manifest.webmanifest":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"name":             "agy-hq Console",
				"short_name":       "HQ Console",
				"start_url":        "/",
				"scope":            "/",
				"display":          "standalone",
				"background_color": "#0b0f19",
				"theme_color":      "#0b0f19",
				"icons": []map[string]string{
					{"src": "/icon-256.png", "sizes": "256x256", "type": "image/png"},
					{"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
				},
			})
			return
		case "/mobile/pair":
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", mobileAuthPageCSP)
			_, _ = w.Write([]byte(mobilePairPageHTML))
			return
		case "/mobile/pair/begin":
			if !checkPostOriginAndJSON(w, r, host) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
			var req struct {
				Token string `json:"token"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "malformed JSON")
				return
			}
			now := nowFn()
			ticket, err := mobile.VerifyPairingToken(vaultDir, req.Token, now)
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, err.Error())
				return
			}
			chal := challenges.IssueRegistrationChallenge(ticket.TicketID, now)
			userID := base64.RawURLEncoding.EncodeToString([]byte(ticket.TicketID))
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":         true,
				"ticketId":   ticket.TicketID,
				"deviceName": ticket.DeviceName,
				"rp":         map[string]string{"id": host, "name": "agy-hq Console"},
				"user":       map[string]string{"id": userID, "name": ticket.DeviceName, "displayName": ticket.DeviceName},
				"challenge":  chal,
				"pubKeyCredParams": []map[string]interface{}{
					{"type": "public-key", "alg": -7},
				},
				"timeout": 60000,
			})
			return
		case "/mobile/pair/complete":
			if !checkPostOriginAndJSON(w, r, host) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
			var req struct {
				Token    string                      `json:"token"`
				WebAuthn mobile.RegistrationResponse `json:"webauthn"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "malformed JSON")
				return
			}
			now := nowFn()
			ticket, err := mobile.VerifyPairingToken(vaultDir, req.Token, now)
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, err.Error())
				return
			}
			expectedChal, err := challenges.ConsumeRegistrationChallenge(ticket.TicketID, now)
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, err.Error())
				return
			}
			verified, err := mobile.VerifyRegistration(host, "https://"+host, expectedChal, req.WebAuthn)
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, err.Error())
				return
			}
			rawCookie, dev, err := mobile.CompletePairing(vaultDir, req.Token, verified.CredentialID, verified.PublicKeyDER, verified.SignCount, cfg, now)
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, err.Error())
				return
			}
			maxAge := int(cfg.SessionMaxTTL.Seconds())
			if maxAge <= 0 {
				maxAge = int(mobile.DefaultSessionMaxTTL.Seconds())
			}
			setMobileSessionCookie(w, rawCookie, maxAge)
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":       true,
				"deviceId": dev.ID,
				"name":     dev.Name,
			})
			return
		case "/mobile/login/begin":
			if !checkPostOriginAndJSON(w, r, host) {
				return
			}
			chalID, chal := challenges.IssueLoginChallenge(nowFn())
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":          true,
				"challengeId": chalID,
				"challenge":   chal,
				"rpId":        host,
				"timeout":     60000,
			})
			return
		case "/mobile/login/complete":
			if !checkPostOriginAndJSON(w, r, host) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
			var req struct {
				ChallengeID string                   `json:"challengeId"`
				WebAuthn    mobile.AssertionResponse `json:"webauthn"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "malformed JSON")
				return
			}
			now := nowFn()
			expectedChal, err := challenges.ConsumeLoginChallenge(req.ChallengeID, now)
			if err != nil {
				writeJSONError(w, http.StatusUnauthorized, "login challenge expired — tap Sign in with Passkey again")
				return
			}
			dev, ok := mobile.LookupActiveDeviceByCredentialID(vaultDir, req.WebAuthn.CredentialID, now)
			if !ok {
				writeJSONError(w, http.StatusUnauthorized, "passkey not recognized or device revoked — run `hq mobile pair` on your workstation")
				return
			}
			pubDER, dErr := base64.StdEncoding.DecodeString(dev.PublicKeyDER)
			if dErr != nil {
				writeJSONError(w, http.StatusInternalServerError, "stored device public key invalid")
				return
			}
			newCount, vErr := mobile.VerifyAssertion(host, "https://"+host, expectedChal, dev.CredentialID, pubDER, dev.SignCount, req.WebAuthn)
			if vErr != nil {
				_ = mobile.AppendAudit(vaultDir, mobile.AuditEvent{
					Timestamp:  now.Format(time.RFC3339),
					Action:     "device_passkey_login",
					DeviceID:   dev.ID,
					DeviceName: dev.Name,
					Outcome:    "denied",
					Detail:     vErr.Error(),
				})
				status := http.StatusUnauthorized
				if errors.Is(vErr, mobile.ErrSignCountRegression) {
					status = http.StatusConflict
				}
				writeJSONError(w, status, vErr.Error())
				return
			}
			rawCookie, updated, sErr := mobile.RefreshDeviceSession(vaultDir, dev.ID, newCount, now)
			if sErr != nil {
				status := http.StatusUnauthorized
				if errors.Is(sErr, mobile.ErrSignCountRegression) {
					status = http.StatusConflict
				}
				writeJSONError(w, status, sErr.Error())
				return
			}
			maxAge := int(cfg.SessionMaxTTL.Seconds())
			if exp, pErr := time.Parse(time.RFC3339, updated.ExpiresAt); pErr == nil {
				if rem := int(exp.Sub(now).Seconds()); rem > 0 && (maxAge <= 0 || rem < maxAge) {
					maxAge = rem
				}
			}
			if maxAge <= 0 {
				maxAge = int(mobile.DefaultSessionMaxTTL.Seconds())
			}
			setMobileSessionCookie(w, rawCookie, maxAge)
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":       true,
				"deviceId": updated.ID,
				"name":     updated.Name,
			})
			return
		case "/mobile/logout":
			if !checkPostOriginAndJSON(w, r, host) {
				return
			}
			if ck, err := r.Cookie(mobile.SessionCookieName); err == nil {
				if dev, _, ok := mobile.AuthenticateSession(vaultDir, ck.Value, cfg, nowFn()); ok {
					_, _ = mobile.RevokeDevice(vaultDir, dev.ID, nowFn())
				}
			}
			clearMobileCookieAndData(w)
			writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
			return
		}

		// 3. MC-3: Mandatory device-bound __Host-hq_mobile session authentication.
		ck, ckErr := r.Cookie(mobile.SessionCookieName)
		if ckErr != nil || strings.TrimSpace(ck.Value) == "" {
			if strings.HasPrefix(p, "/api/") || wantsJSONResponse(r) {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized: mobile device session required (pair via `hq mobile pair`)")
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", mobileAuthPageCSP)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(mobileUnauthPageHTML))
			return
		}
		dev, sessionCSRF, ok := mobile.AuthenticateSession(vaultDir, ck.Value, cfg, nowFn())
		if !ok {
			clearMobileCookieAndData(w)
			if strings.HasPrefix(p, "/api/") || wantsJSONResponse(r) {
				writeJSONError(w, http.StatusUnauthorized, "session expired or revoked — re-pair with `hq mobile pair`")
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", mobileAuthPageCSP)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(mobileUnauthPageHTML))
			return
		}

		strictRedacted := isStrictRedactedRequest(r, cfg)

		// 4. Authenticated GET / HEAD routes.
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			switch {
			case p == "/":
				state := SanitizeStateForMobile(loadStateCached(vaultDir), vaultDir, cfg, strictRedacted)
				state.CSRFToken = sessionCSRF
				renderHTML(w, state)
				return
			case p == "/api/state":
				etag := computeStateETag(vaultDir, strictRedacted, true)
				if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" && inm == etag {
					w.Header().Set("ETag", etag)
					w.WriteHeader(http.StatusNotModified)
					return
				}
				state := SanitizeStateForMobile(loadStateCached(vaultDir), vaultDir, cfg, strictRedacted)
				state.CSRFToken = ""
				// Recompute ETag after loadStateCached because the initial load can materialize
				// cache files (e.g., memory/obs/index.json) tracked by computeVaultStateFingerprint.
				w.Header().Set("ETag", computeStateETag(vaultDir, strictRedacted, true))
				writeJSON(w, http.StatusOK, state)
				return
			case strings.HasPrefix(p, "/api/briefs/"):
				forwardInternal(w, r, nil)
				return
			case strings.HasPrefix(p, "/living-spaces/"):
				forwardInternal(w, r, nil)
				return
			case mobileAllowedGetRoutes[p]:
				forwardInternal(w, r, nil)
				return
			default:
				http.NotFound(w, r)
				return
			}
		}

		// 5. MC-4: Authenticated POST routes (4-gate CSRF + JSON-only).
		if !checkPostOriginAndJSON(w, r, host) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		rawBody, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var csrfEnv struct {
			CSRFToken string `json:"csrf_token"`
		}
		_ = json.Unmarshal(rawBody, &csrfEnv)
		candCSRF := strings.TrimSpace(r.Header.Get("X-HQ-CSRF-Token"))
		if candCSRF == "" {
			candCSRF = strings.TrimSpace(csrfEnv.CSRFToken)
		}
		if !mobile.VerifySessionCSRF(sessionCSRF, candCSRF) {
			writeJSONError(w, http.StatusForbidden, "forbidden: missing or invalid session-bound CSRF token (MC-4)")
			return
		}

		// 6. MC-5: WebAuthn Passkey challenge & hardware-signed SIGN approval endpoints.
		switch p {
		case "/api/mobile/approve-challenge":
			var req struct {
				ID     string `json:"id"`
				SHA256 string `json:"sha256"`
			}
			if err := json.Unmarshal(rawBody, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "malformed JSON")
				return
			}
			id := strings.TrimSpace(req.ID)
			sha := strings.ToLower(strings.TrimSpace(req.SHA256))
			prop, found := approvals.LoadPendingByID(vaultDir, id)
			if !found {
				writeJSONError(w, http.StatusNotFound, "pending proposal not found")
				return
			}
			if cfg.IsCategoryDesktopOnly(prop.ActionType) {
				writeJSONError(w, http.StatusForbidden, fmt.Sprintf("category %q is desktop_only by policy — approve on Desktop", prop.ActionType))
				return
			}
			if strictRedacted && len(prop.RiskFlags) > 0 {
				writeJSONError(w, http.StatusForbidden, "PII-flagged proposals cannot be approved in strict_redacted mode — approve on Desktop")
				return
			}
			if !strings.EqualFold(prop.SHA256, sha) {
				writeJSONError(w, http.StatusConflict, "proposal SHA-256 changed — refresh Console")
				return
			}
			chal := challenges.IssueApprovalChallenge(dev.ID, id, prop.SHA256, nowFn())
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":                true,
				"challenge":         chal,
				"rpId":              host,
				"allowCredentialId": dev.CredentialID,
				"timeout":           30000,
			})
			return

		case "/api/approve":
			var req struct {
				ID       string                    `json:"id"`
				SHA256   string                    `json:"sha256"`
				WebAuthn *mobile.AssertionResponse `json:"webauthn"`
			}
			if err := json.Unmarshal(rawBody, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "malformed JSON")
				return
			}
			if req.WebAuthn == nil {
				writeJSONError(w, http.StatusForbidden, "forbidden: hardware Passkey (WebAuthn) signature required for mobile SIGN approval (MC-5)")
				return
			}
			id := strings.TrimSpace(req.ID)
			sha := strings.ToLower(strings.TrimSpace(req.SHA256))
			prop, found := approvals.LoadPendingByID(vaultDir, id)
			if !found {
				if isProposalAlreadyApproved(vaultDir, id) {
					writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "alreadyApproved": true, "message": "Proposal " + id + " was already approved"})
					return
				}
				writeJSONError(w, http.StatusConflict, "pending proposal not found or expired")
				return
			}
			if cfg.IsCategoryDesktopOnly(prop.ActionType) {
				writeJSONError(w, http.StatusForbidden, fmt.Sprintf("category %q is desktop_only by policy — approve on Desktop", prop.ActionType))
				return
			}
			if strictRedacted && len(prop.RiskFlags) > 0 {
				writeJSONError(w, http.StatusForbidden, "PII-flagged proposals cannot be approved in strict_redacted mode — approve on Desktop")
				return
			}
			now := nowFn()
			expectedChal, err := challenges.ConsumeApprovalChallenge(dev.ID, id, sha, now)
			if err != nil {
				writeJSONError(w, http.StatusForbidden, "passkey challenge missing or expired — tap Approve again")
				return
			}
			pubDER, dErr := base64.StdEncoding.DecodeString(dev.PublicKeyDER)
			if dErr != nil {
				writeJSONError(w, http.StatusInternalServerError, "stored device public key invalid")
				return
			}
			newCount, vErr := mobile.VerifyAssertion(host, "https://"+host, expectedChal, dev.CredentialID, pubDER, dev.SignCount, *req.WebAuthn)
			if vErr != nil {
				_ = mobile.AppendAudit(vaultDir, mobile.AuditEvent{
					Timestamp:  now.Format(time.RFC3339),
					Action:     "mobile_approve_rejected",
					DeviceID:   dev.ID,
					DeviceName: dev.Name,
					ProposalID: id,
					Outcome:    "denied",
					Detail:     vErr.Error(),
				})
				status := http.StatusForbidden
				if errors.Is(vErr, mobile.ErrSignCountRegression) {
					status = http.StatusConflict
				}
				writeJSONError(w, status, vErr.Error())
				return
			}
			if scErr := mobile.RecordAssertionSignCount(vaultDir, dev.ID, newCount, now); scErr != nil {
				writeJSONError(w, http.StatusConflict, scErr.Error())
				return
			}
			res := handleApproveProposalPostWithSource(vaultDir, postActionPayload{ID: id, SHA256: sha}, "mobile:"+dev.ID)
			invalidateStateCache(vaultDir)
			_ = SyncMarkdownConsole(vaultDir)
			outcome := "approved"
			if !res.OK {
				outcome = "failed"
			}
			_ = mobile.AppendAudit(vaultDir, mobile.AuditEvent{
				Timestamp:  now.Format(time.RFC3339),
				Action:     "mobile_approve",
				DeviceID:   dev.ID,
				DeviceName: dev.Name,
				ProposalID: id,
				Outcome:    outcome,
				Detail:     res.Message,
			})
			status := res.StatusCode
			if status == 0 {
				status = http.StatusOK
			}
			resp := map[string]interface{}{"ok": res.OK, "approvedBy": "mobile:" + dev.ID}
			if res.Message != "" {
				resp["message"] = res.Message
			}
			if res.ErrMsg != "" {
				resp["error"] = res.ErrMsg
			}
			for k, v := range res.Extra {
				resp[k] = v
			}
			writeJSON(w, status, resp)
			return

		case "/api/prepared/act", "/api/outbox/act":
			// Block any approve_proposal bypass through generic decision endpoints on mobile (MC-5).
			var actProbe struct {
				ID     string `json:"id"`
				ItemID string `json:"itemID"`
				Option string `json:"option"`
				OptID  string `json:"optID"`
			}
			_ = json.Unmarshal(rawBody, &actProbe)
			itemID := strings.TrimSpace(actProbe.ItemID)
			if itemID == "" {
				itemID = strings.TrimSpace(actProbe.ID)
			}
			optID := strings.TrimSpace(actProbe.OptID)
			if optID == "" {
				optID = strings.TrimSpace(actProbe.Option)
			}
			if it, err := outbox.GetByID(vaultDir, itemID); err == nil {
				for _, opt := range it.Decisions {
					if opt.ID == optID && opt.Kind == outbox.ActionApproveProposal {
						writeJSONError(w, http.StatusForbidden, "approve_proposal must execute through /api/approve with hardware Passkey verification (MC-5)")
						return
					}
				}
			}
			forwardInternal(w, r, rawBody)
			return
		}

		if mobileAllowedPostRoutes[p] {
			forwardInternal(w, r, rawBody)
			return
		}
		http.NotFound(w, r)
	}), nil
}

const mobileUnauthPageHTML = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#0b0f19"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent"><link rel="manifest" href="/manifest.webmanifest"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><title>agy-hq Mobile Console</title><style>body{margin:0;min-height:100dvh;display:grid;place-items:center;background:#0b0f19;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px;box-sizing:border-box}.box{max-width:420px;width:100%;background:#111625;border:1px solid #1e293b;border-radius:14px;padding:22px}h1{font-size:18px;margin:0 0 8px}p{font-size:14px;color:#94a3b8;line-height:1.5;margin:8px 0}code{background:#0c111d;border:1px solid #1e293b;border-radius:6px;padding:2px 6px;color:#38bdf8;font-size:13px}button{width:100%;min-height:46px;margin-top:14px;border:none;border-radius:10px;background:#0ea5e9;color:#08101c;font-size:15px;font-weight:700;cursor:pointer}button:disabled{opacity:.55;cursor:not-allowed}.status{margin-top:10px;font-size:13px;min-height:18px;color:#94a3b8}.err{color:#f87171}.ok{color:#34d399}.divider{margin:18px 0 12px;border-top:1px solid #1e293b;padding-top:12px}.hint-title{font-size:12px;font-weight:600;color:#cbd5e1;text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px}</style></head><body><div class="box"><h1>agy-hq Mobile Console</h1><p>Already paired this phone? Sign in instantly with your saved Passkey (works across Safari, Chrome, and Home Screen app).</p><button id="passkey-login-btn" type="button">Sign in with Passkey (Face ID / Touch ID)</button><div class="status" id="login-status"></div><div class="divider"><div class="hint-title">New device or never paired?</div><p>On your workstation terminal, run:</p><p><code>hq mobile pair --name="My Phone"</code></p><p>Then scan the QR code to enroll your Passkey and open the Live Console.</p></div></div><script>(function(){
const btn=document.getElementById('passkey-login-btn');
const statusEl=document.getElementById('login-status');
function b64ToBuf(s){const pad=s.replace(/-/g,'+').replace(/_/g,'/');const bin=atob(pad+'='.repeat((4-(pad.length%4))%4));const out=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);return out.buffer;}
function bufToB64(buf){const bytes=new Uint8Array(buf);let bin='';for(let i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
let chalData=null;
async function prefetch(){
  try{
    const res=await fetch('/mobile/login/begin',{method:'POST',headers:{'Content-Type':'application/json','Accept':'application/json'},body:'{}'});
    const data=await res.json();
    if(!res.ok||!data||!data.ok)throw new Error((data&&data.error)||('HTTP '+res.status));
    chalData=data;
  }catch(e){chalData=null;}
}
prefetch();
btn.addEventListener('click',async function(){
  if(!navigator.credentials||typeof navigator.credentials.get!=='function'){
    statusEl.className='status err';
    statusEl.textContent='Passkeys are not supported in this browser.';
    return;
  }
  btn.disabled=true;
  statusEl.className='status';
  statusEl.textContent='Waiting for Face ID / Touch ID...';
  try{
    if(!chalData)await prefetch();
    if(!chalData)throw new Error('Could not start Passkey sign-in; reload and try again.');
    const cur=chalData;
    chalData=null;
    const assertion=await navigator.credentials.get({
      publicKey:{
        challenge:b64ToBuf(cur.challenge),
        rpId:cur.rpId,
        userVerification:'required',
        timeout:cur.timeout||60000
      }
    });
    statusEl.textContent='Verifying Passkey...';
    const res=await fetch('/mobile/login/complete',{
      method:'POST',
      headers:{'Content-Type':'application/json','Accept':'application/json'},
      body:JSON.stringify({
        challengeId:cur.challengeId,
        webauthn:{
          credentialId:bufToB64(assertion.rawId),
          clientDataJSON:bufToB64(assertion.response.clientDataJSON),
          authenticatorData:bufToB64(assertion.response.authenticatorData),
          signature:bufToB64(assertion.response.signature)
        }
      })
    });
    const out=await res.json();
    if(!res.ok||!out||!out.ok)throw new Error((out&&out.error)||('HTTP '+res.status));
    statusEl.className='status ok';
    statusEl.textContent='Signed in! Opening HQ Console...';
    window.location.replace('/');
  }catch(e){
    statusEl.className='status err';
    statusEl.textContent='Passkey sign-in failed: '+(e&&e.message?e.message:e);
    btn.disabled=false;
    prefetch();
  }
});
})();</script></body></html>`

const mobilePairPageHTML = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#0b0f19"><link rel="manifest" href="/manifest.webmanifest"><link rel="apple-touch-icon" href="/apple-touch-icon.png"><title>Pair Device — agy-hq Console</title><style>body{margin:0;min-height:100dvh;display:grid;place-items:center;background:#0b0f19;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:20px;box-sizing:border-box}.card{max-width:420px;width:100%;background:#111625;border:1px solid #1e293b;border-radius:14px;padding:22px}h1{font-size:18px;margin:0 0 8px}p{font-size:14px;color:#94a3b8;line-height:1.5;margin:8px 0}.btn{width:100%;min-height:48px;border:none;border-radius:10px;background:#38bdf8;color:#06131f;font-size:16px;font-weight:700;cursor:pointer;margin-top:12px}.btn:disabled{opacity:.5}.status{margin-top:12px;font-size:13px;color:#cbd5e1;white-space:pre-wrap}.err{color:#f87171}.ok{color:#4ade80}</style></head><body><div class="card"><h1>Pair Mobile Console</h1><p id="desc">Enroll this device's Passkey (Face ID / Touch ID) to sign in to your private agy-hq Live Console.</p><button id="pair-btn" class="btn" type="button">Enroll Passkey &amp; Sign In</button><div id="status" class="status"></div></div><script>(function(){
const statusEl = document.getElementById('status');
const btn = document.getElementById('pair-btn');
const hash = window.location.hash || '';
const m = /(?:#|&)t=([^&]+)/.exec(hash);
const token = m ? decodeURIComponent(m[1]) : '';
if (window.history && window.history.replaceState) {
  window.history.replaceState(null, '', window.location.pathname);
}
if (!token) {
  statusEl.className = 'status err';
  statusEl.textContent = 'Missing pairing token. Run "hq mobile pair" on your workstation and scan the QR code again.';
  btn.disabled = true;
  return;
}
function b64ToBuf(s) {
  const pad = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(pad + '='.repeat((4 - (pad.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}
function bufToB64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
let beginData = null;
async function prefetch() {
  try {
    const res = await fetch('/mobile/pair/begin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: token })
    });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || ('HTTP ' + res.status));
    beginData = data;
    document.getElementById('desc').textContent = 'Device: ' + data.deviceName + '. Tap below to create your hardware Passkey.';
  } catch (e) {
    statusEl.className = 'status err';
    statusEl.textContent = 'Pairing ticket error: ' + e.message;
    btn.disabled = true;
  }
}
prefetch();
btn.addEventListener('click', async function() {
  if (!beginData) return;
  btn.disabled = true;
  statusEl.className = 'status';
  statusEl.textContent = 'Waiting for Face ID / Touch ID...';
  try {
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: beginData.rp,
        user: {
          id: b64ToBuf(beginData.user.id),
          name: beginData.user.name,
          displayName: beginData.user.displayName
        },
        challenge: b64ToBuf(beginData.challenge),
        pubKeyCredParams: beginData.pubKeyCredParams,
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'required',
          requireResidentKey: true
        },
        attestation: 'none',
        timeout: beginData.timeout || 60000
      }
    });
    const comp = await fetch('/mobile/pair/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token: token,
        webauthn: {
          credentialId: bufToB64(cred.rawId),
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
          attestationObject: bufToB64(cred.response.attestationObject)
        }
      })
    });
    const out = await comp.json();
    if (!comp.ok || !out.ok) throw new Error(out.error || ('HTTP ' + comp.status));
    statusEl.className = 'status ok';
    statusEl.textContent = 'Paired! Opening HQ Console...';
    window.location.replace('/');
  } catch (e) {
    statusEl.className = 'status err';
    statusEl.textContent = 'Pairing failed: ' + e.message;
    btn.disabled = false;
  }
});
})();</script></body></html>`

package webui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func buildTestCOSEES256(pub *ecdsa.PublicKey) []byte {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)
	b := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	b = append(b, xBytes...)
	b = append(b, 0x22, 0x58, 0x20)
	b = append(b, yBytes...)
	return b
}

func buildTestAttestationCBOR(authData []byte) []byte {
	b := []byte{0xa2, 0x63}
	b = append(b, []byte("fmt")...)
	b = append(b, 0x64)
	b = append(b, []byte("none")...)
	b = append(b, 0x68)
	b = append(b, []byte("authData")...)
	if len(authData) < 256 {
		b = append(b, 0x58, byte(len(authData)))
	} else {
		b = append(b, 0x59, byte(len(authData)>>8), byte(len(authData)))
	}
	return append(b, authData...)
}

func TestMobileGatewaySecurityCSRFFunnelAndPasskeyApprove(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory", "pending"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	host := "workstation.tailnet-example.ts.net"
	origin := "https://" + host
	now := time.Now().UTC()
	cfg := mobile.DefaultConfig()
	cfg.Enabled = true
	cfg.AllowedHosts = []string{host}
	if err := mobile.SaveConfig(vaultDir, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	h, err := NewMobileGatewayHandler(vaultDir, MobileGatewayOptions{
		Config: &cfg,
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewMobileGatewayHandler: %v", err)
	}

	// 1. MC-2: Reject Tailscale-Funnel-Request and non-allowlisted Host with 403
	reqFunnel := httptest.NewRequest(http.MethodGet, origin+"/healthz", nil)
	reqFunnel.Host = host
	reqFunnel.Header.Set("Tailscale-Funnel-Request", "?1")
	recFunnel := httptest.NewRecorder()
	h.ServeHTTP(recFunnel, reqFunnel)
	if recFunnel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on Tailscale-Funnel-Request, got %d", recFunnel.Code)
	}

	reqBadHost := httptest.NewRequest(http.MethodGet, "https://evil.example.com/healthz", nil)
	reqBadHost.Host = "evil.example.com"
	recBadHost := httptest.NewRecorder()
	h.ServeHTTP(recBadHost, reqBadHost)
	if recBadHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on non-allowlisted host, got %d", recBadHost.Code)
	}

	// 2. MC-3: Spoofed Tailscale-User-Login without paired cookie must return 401
	reqSpoof := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
	reqSpoof.Host = host
	reqSpoof.Header.Set("Tailscale-User-Login", "alice@example.com")
	recSpoof := httptest.NewRecorder()
	h.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without paired session cookie, got %d", recSpoof.Code)
	}

	// 3. Pair device via /mobile/pair/begin -> /mobile/pair/complete with real ECDSA P-256 Passkey
	rawTok, _, err := mobile.CreatePairingTicket(vaultDir, "Test iPhone", now)
	if err != nil {
		t.Fatalf("CreatePairingTicket: %v", err)
	}
	beginReq := httptest.NewRequest(http.MethodPost, origin+"/mobile/pair/begin", strings.NewReader(`{"token":"`+rawTok+`"}`))
	beginReq.Host = host
	beginReq.Header.Set("Origin", origin)
	beginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	beginReq.Header.Set("Content-Type", "application/json")
	beginRec := httptest.NewRecorder()
	h.ServeHTTP(beginRec, beginReq)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("pair/begin failed: %d %s", beginRec.Code, beginRec.Body.String())
	}
	var beginResp struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(beginRec.Body.Bytes(), &beginResp)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credIDRaw := []byte("iphone-enclave-cred-01")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credIDRaw)
	rpHash := sha256.Sum256([]byte(host))
	var regAD []byte
	regAD = append(regAD, rpHash[:]...)
	regAD = append(regAD, 0x01|0x04|0x40) // UP|UV|AT
	regAD = binary.BigEndian.AppendUint32(regAD, 1)
	regAD = append(regAD, make([]byte, 16)...)
	regAD = binary.BigEndian.AppendUint16(regAD, uint16(len(credIDRaw)))
	regAD = append(regAD, credIDRaw...)
	regAD = append(regAD, buildTestCOSEES256(&priv.PublicKey)...)
	regCD, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": beginResp.Challenge, "origin": origin})

	compBody, _ := json.Marshal(map[string]interface{}{
		"token": rawTok,
		"webauthn": map[string]string{
			"credentialId":      credIDB64,
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(regCD),
			"attestationObject": base64.RawURLEncoding.EncodeToString(buildTestAttestationCBOR(regAD)),
		},
	})
	compReq := httptest.NewRequest(http.MethodPost, origin+"/mobile/pair/complete", strings.NewReader(string(compBody)))
	compReq.Host = host
	compReq.Header.Set("Origin", origin)
	compReq.Header.Set("Sec-Fetch-Site", "same-origin")
	compReq.Header.Set("Content-Type", "application/json")
	compRec := httptest.NewRecorder()
	h.ServeHTTP(compRec, compReq)
	if compRec.Code != http.StatusOK {
		t.Fatalf("pair/complete failed: %d %s", compRec.Code, compRec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, ck := range compRec.Result().Cookies() {
		if ck.Name == mobile.SessionCookieName {
			sessionCookie = ck
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || !sessionCookie.Secure || sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("invalid __Host-hq_mobile cookie attributes: %+v", sessionCookie)
	}

	// 4. GET / returns HTML with session-bound CSRF token, Cache-Control: no-store, private, and zero VaultDir
	getRoot := httptest.NewRequest(http.MethodGet, origin+"/", nil)
	getRoot.Host = host
	getRoot.AddCookie(sessionCookie)
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, getRoot)
	if recRoot.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recRoot.Code)
	}
	if !strings.Contains(recRoot.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("expected Cache-Control: no-store, got %q", recRoot.Header().Get("Cache-Control"))
	}
	if strings.Contains(recRoot.Body.String(), vaultDir) {
		t.Fatalf("MC-7 violation: mobile GET / leaked raw VaultDir %q", vaultDir)
	}
	csrf := extractTestCSRFToken(t, recRoot.Body.String())

	// 5. MC-1: Internal daemon routes (/api/events, /api/channels/inbound) must return 404
	for _, internalRoute := range []string{"/api/events", "/api/channels/inbound", "/api/mobile/revoke-all"} {
		reqInt := httptest.NewRequest(http.MethodPost, origin+internalRoute, strings.NewReader(`{"title":"x"}`))
		reqInt.Host = host
		reqInt.AddCookie(sessionCookie)
		reqInt.Header.Set("Origin", origin)
		reqInt.Header.Set("Sec-Fetch-Site", "same-origin")
		reqInt.Header.Set("Content-Type", "application/json")
		reqInt.Header.Set("X-HQ-CSRF-Token", csrf)
		recInt := httptest.NewRecorder()
		h.ServeHTTP(recInt, reqInt)
		if recInt.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for internal route %s on mobile gateway, got %d", internalRoute, recInt.Code)
		}
	}

	// 6. MC-4: Form-encoded POST must return 415 Unsupported Media Type
	reqForm := httptest.NewRequest(http.MethodPost, origin+"/api/approve", strings.NewReader("id=prop-1"))
	reqForm.Host = host
	reqForm.AddCookie(sessionCookie)
	reqForm.Header.Set("Origin", origin)
	reqForm.Header.Set("Sec-Fetch-Site", "same-origin")
	reqForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqForm.Header.Set("X-HQ-CSRF-Token", csrf)
	recForm := httptest.NewRecorder()
	h.ServeHTTP(recForm, reqForm)
	if recForm.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on form-encoded POST, got %d", recForm.Code)
	}

	// 7. MC-5: Stage a daily proposal (messaging) and a desktop_only proposal (rsi_apply)
	propDaily, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "messaging",
		Summary:     "Send test message",
		CommandArgv: []string{"echo", "hello-mobile-signed"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions daily: %v", err)
	}
	propRSI, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "rsi_apply",
		Summary:     "Apply RSI patch",
		CommandArgv: []string{"echo", "rsi-blocked"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions rsi: %v", err)
	}

	// 7a. Desktop-only rsi_apply must be rejected at challenge stage with 403
	reqRSIChal := httptest.NewRequest(http.MethodPost, origin+"/api/mobile/approve-challenge", strings.NewReader(`{"id":"`+propRSI.ID+`","sha256":"`+propRSI.SHA256+`"}`))
	reqRSIChal.Host = host
	reqRSIChal.AddCookie(sessionCookie)
	reqRSIChal.Header.Set("Origin", origin)
	reqRSIChal.Header.Set("Sec-Fetch-Site", "same-origin")
	reqRSIChal.Header.Set("Content-Type", "application/json")
	reqRSIChal.Header.Set("X-HQ-CSRF-Token", csrf)
	recRSIChal := httptest.NewRecorder()
	h.ServeHTTP(recRSIChal, reqRSIChal)
	if recRSIChal.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for desktop_only rsi_apply, got %d: %s", recRSIChal.Code, recRSIChal.Body.String())
	}

	// 7b. Approving daily proposal WITHOUT WebAuthn assertion must return 403
	reqNoWA := httptest.NewRequest(http.MethodPost, origin+"/api/approve", strings.NewReader(`{"id":"`+propDaily.ID+`","sha256":"`+propDaily.SHA256+`"}`))
	reqNoWA.Host = host
	reqNoWA.AddCookie(sessionCookie)
	reqNoWA.Header.Set("Origin", origin)
	reqNoWA.Header.Set("Sec-Fetch-Site", "same-origin")
	reqNoWA.Header.Set("Content-Type", "application/json")
	reqNoWA.Header.Set("X-HQ-CSRF-Token", csrf)
	recNoWA := httptest.NewRecorder()
	h.ServeHTTP(recNoWA, reqNoWA)
	if recNoWA.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without WebAuthn assertion, got %d", recNoWA.Code)
	}

	// 7c. Mint Passkey challenge and approve daily proposal with valid ES256 UP+UV signature!
	reqChal := httptest.NewRequest(http.MethodPost, origin+"/api/mobile/approve-challenge", strings.NewReader(`{"id":"`+propDaily.ID+`","sha256":"`+propDaily.SHA256+`"}`))
	reqChal.Host = host
	reqChal.AddCookie(sessionCookie)
	reqChal.Header.Set("Origin", origin)
	reqChal.Header.Set("Sec-Fetch-Site", "same-origin")
	reqChal.Header.Set("Content-Type", "application/json")
	reqChal.Header.Set("X-HQ-CSRF-Token", csrf)
	recChal := httptest.NewRecorder()
	h.ServeHTTP(recChal, reqChal)
	if recChal.Code != http.StatusOK {
		t.Fatalf("approve-challenge failed: %d %s", recChal.Code, recChal.Body.String())
	}
	var chalResp struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(recChal.Body.Bytes(), &chalResp)

	getCD, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": chalResp.Challenge, "origin": origin})
	var getAD []byte
	getAD = append(getAD, rpHash[:]...)
	getAD = append(getAD, 0x01|0x04) // UP|UV
	getAD = binary.BigEndian.AppendUint32(getAD, 2)
	cdHash := sha256.Sum256(getCD)
	signed := append(append([]byte(nil), getAD...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, _ := ecdsa.SignASN1(rand.Reader, priv, digest[:])

	appPayload, _ := json.Marshal(map[string]interface{}{
		"id":     propDaily.ID,
		"sha256": propDaily.SHA256,
		"webauthn": map[string]string{
			"credentialId":      credIDB64,
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(getCD),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(getAD),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	reqApp := httptest.NewRequest(http.MethodPost, origin+"/api/approve", strings.NewReader(string(appPayload)))
	reqApp.Host = host
	reqApp.AddCookie(sessionCookie)
	reqApp.Header.Set("Origin", origin)
	reqApp.Header.Set("Sec-Fetch-Site", "same-origin")
	reqApp.Header.Set("Content-Type", "application/json")
	reqApp.Header.Set("X-HQ-CSRF-Token", csrf)
	recApp := httptest.NewRecorder()
	h.ServeHTTP(recApp, reqApp)
	if recApp.Code != http.StatusOK {
		t.Fatalf("Passkey /api/approve failed: %d %s", recApp.Code, recApp.Body.String())
	}

	// 8. ETag 304 Not Modified + Cloudflare strict_redacted auto-clamp
	reqState1 := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
	reqState1.Host = host
	reqState1.AddCookie(sessionCookie)
	recState1 := httptest.NewRecorder()
	h.ServeHTTP(recState1, reqState1)
	if recState1.Code != http.StatusOK || recState1.Header().Get("ETag") == "" {
		t.Fatalf("expected 200 + ETag on /api/state, got %d etag=%q", recState1.Code, recState1.Header().Get("ETag"))
	}
	reqState304 := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
	reqState304.Host = host
	reqState304.AddCookie(sessionCookie)
	reqState304.Header.Set("If-None-Match", recState1.Header().Get("ETag"))
	recState304 := httptest.NewRecorder()
	h.ServeHTTP(recState304, reqState304)
	if recState304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified on matching ETag, got %d", recState304.Code)
	}

	reqCF := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
	reqCF.Host = host
	reqCF.AddCookie(sessionCookie)
	reqCF.Header.Set("Cf-Connecting-Ip", "203.0.113.10")
	recCF := httptest.NewRecorder()
	h.ServeHTTP(recCF, reqCF)
	if recCF.Code != http.StatusOK || !strings.Contains(recCF.Body.String(), `"mobileStrictRedacted":true`) {
		t.Fatalf("expected Cloudflare header to enforce mobileStrictRedacted=true, got %d %s", recCF.Code, recCF.Body.String())
	}

	// 9. RFC-0042 × RFC-0043: draft-reply & start-task routes are allowlisted on mobile gateway (not 404).
	for _, route := range []string{"/api/prepared/draft-reply", "/api/prepared/start-task"} {
		reqR := httptest.NewRequest(http.MethodPost, origin+route, strings.NewReader(`{"id":"missing-item"}`))
		reqR.Host = host
		reqR.AddCookie(sessionCookie)
		reqR.Header.Set("Origin", origin)
		reqR.Header.Set("Sec-Fetch-Site", "same-origin")
		reqR.Header.Set("Content-Type", "application/json")
		reqR.Header.Set("X-HQ-CSRF-Token", csrf)
		recR := httptest.NewRecorder()
		h.ServeHTTP(recR, reqR)
		if recR.Code == http.StatusNotFound && !strings.Contains(recR.Body.String(), `"error"`) {
			t.Fatalf("expected %s to be routed through mobile gateway (not bare mux 404), got %d %q", route, recR.Code, recR.Body.String())
		}
	}

	// 10. Unauthenticated Passkey re-login (e.g., Home Screen PWA or secondary browser jar on already-paired phone)
	// + multi-jar coexistence + single-click revocation invalidating all jars & blocking further re-login.
	unauthReq := httptest.NewRequest(http.MethodGet, origin+"/", nil)
	unauthReq.Host = host
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized || !strings.Contains(unauthRec.Body.String(), "passkey-login-btn") {
		t.Fatalf("expected 401 with Passkey sign-in button, got %d", unauthRec.Code)
	}
	loginBegReq := httptest.NewRequest(http.MethodPost, origin+"/mobile/login/begin", strings.NewReader(`{}`))
	loginBegReq.Host = host
	loginBegReq.Header.Set("Origin", origin)
	loginBegReq.Header.Set("Sec-Fetch-Site", "same-origin")
	loginBegReq.Header.Set("Content-Type", "application/json")
	loginBegRec := httptest.NewRecorder()
	h.ServeHTTP(loginBegRec, loginBegReq)
	if loginBegRec.Code != http.StatusOK || strings.Contains(loginBegRec.Body.String(), "allowCredentials") {
		t.Fatalf("unexpected /mobile/login/begin response: %d %s", loginBegRec.Code, loginBegRec.Body.String())
	}
	var loginBeg struct {
		ChallengeID string `json:"challengeId"`
		Challenge   string `json:"challenge"`
	}
	if err := json.Unmarshal(loginBegRec.Body.Bytes(), &loginBeg); err != nil || loginBeg.ChallengeID == "" || loginBeg.Challenge == "" {
		t.Fatalf("parse /mobile/login/begin failed: %v %s", err, loginBegRec.Body.String())
	}
	loginCD, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": loginBeg.Challenge, "origin": origin})
	var loginAD []byte
	loginAD = append(loginAD, rpHash[:]...)
	loginAD = append(loginAD, 0x01|0x04) // UP|UV
	loginAD = binary.BigEndian.AppendUint32(loginAD, 5)
	loginCDHash := sha256.Sum256(loginCD)
	loginSigned := append(append([]byte(nil), loginAD...), loginCDHash[:]...)
	loginDigest := sha256.Sum256(loginSigned)
	loginSig, _ := ecdsa.SignASN1(rand.Reader, priv, loginDigest[:])
	loginCompBody, _ := json.Marshal(map[string]interface{}{
		"challengeId": loginBeg.ChallengeID,
		"webauthn": map[string]string{
			"credentialId":      credIDB64,
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(loginCD),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(loginAD),
			"signature":         base64.RawURLEncoding.EncodeToString(loginSig),
		},
	})
	loginCompReq := httptest.NewRequest(http.MethodPost, origin+"/mobile/login/complete", strings.NewReader(string(loginCompBody)))
	loginCompReq.Host = host
	loginCompReq.Header.Set("Origin", origin)
	loginCompReq.Header.Set("Sec-Fetch-Site", "same-origin")
	loginCompReq.Header.Set("Content-Type", "application/json")
	loginCompRec := httptest.NewRecorder()
	h.ServeHTTP(loginCompRec, loginCompReq)
	if loginCompRec.Code != http.StatusOK {
		t.Fatalf("/mobile/login/complete failed: %d %s", loginCompRec.Code, loginCompRec.Body.String())
	}
	var pwaCookie *http.Cookie
	for _, ck := range loginCompRec.Result().Cookies() {
		if ck.Name == mobile.SessionCookieName {
			pwaCookie = ck
		}
	}
	if pwaCookie == nil || pwaCookie.Value == sessionCookie.Value || pwaCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected fresh SameSite=Lax cookie on Passkey re-login, got %+v", pwaCookie)
	}
	// Both original Chrome cookie and new PWA cookie must work concurrently.
	for _, ck := range []*http.Cookie{sessionCookie, pwaCookie} {
		chkReq := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
		chkReq.Host = host
		chkReq.AddCookie(ck)
		chkRec := httptest.NewRecorder()
		h.ServeHTTP(chkRec, chkReq)
		if chkRec.Code != http.StatusOK {
			t.Fatalf("expected multi-jar cookie to authenticate, got %d", chkRec.Code)
		}
	}
	// Revoking the device must immediately invalidate BOTH cookies and reject future Passkey re-login.
	devs, _ := mobile.ListDeviceSummaries(vaultDir, time.Now().UTC())
	if len(devs) != 1 {
		t.Fatalf("expected 1 paired device, got %d", len(devs))
	}
	if ok, rErr := mobile.RevokeDevice(vaultDir, devs[0].ID, time.Now().UTC()); rErr != nil || !ok {
		t.Fatalf("RevokeDevice failed: ok=%v err=%v", ok, rErr)
	}
	for _, ck := range []*http.Cookie{sessionCookie, pwaCookie} {
		chkReq := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
		chkReq.Host = host
		chkReq.AddCookie(ck)
		chkRec := httptest.NewRecorder()
		h.ServeHTTP(chkRec, chkReq)
		if chkRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected revoked device cookie to return 401, got %d", chkRec.Code)
		}
	}
}

func TestMobileSanitizeScrubsStartTaskWorkspaceKeysAndResolvesOpaqueRef(t *testing.T) {
	parentRepo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(parentRepo, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	vaultDir := filepath.Join(parentRepo, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir vault: %v", err)
	}

	opts := ListAvailableStartTaskWorkspaces(vaultDir, nil)
	in := DashboardState{
		VaultDir: vaultDir,
		NeedsMe: &NeedsMeClientPayload{
			AvailableWorkspaces: opts,
		},
	}
	sanitized := SanitizeStateForMobile(in, vaultDir, mobile.DefaultConfig(), false)
	if sanitized.NeedsMe == nil || len(sanitized.NeedsMe.AvailableWorkspaces) < 2 {
		t.Fatalf("expected sanitized AvailableWorkspaces with repo option, got %+v", sanitized.NeedsMe)
	}
	var opaqueKey string
	for _, opt := range sanitized.NeedsMe.AvailableWorkspaces {
		if strings.Contains(opt.Key, parentRepo) || strings.Contains(opt.Label, parentRepo) {
			t.Fatalf("MC-7 violation: sanitized workspace option leaked host path %q: %+v", parentRepo, opt)
		}
		if opt.Kind == "repo" {
			opaqueKey = opt.Key
		}
	}
	if !strings.HasPrefix(opaqueKey, "wsref:") {
		t.Fatalf("expected opaque wsref: key for repo option on mobile, got %q", opaqueKey)
	}
	// Verify original Desktop slice was NOT mutated in place.
	if in.NeedsMe.AvailableWorkspaces[1].Key != "repo:"+parentRepo {
		t.Fatalf("SanitizeStateForMobile mutated input AvailableWorkspaces key: %q", in.NeedsMe.AvailableWorkspaces[1].Key)
	}
	// Verify resolveStartTaskWorkspace resolves the opaque mobile wsref: key back to parentRepo.
	_, resolvedRepo, _, ok := resolveStartTaskWorkspace(vaultDir, opaqueKey, time.Now())
	if !ok || resolvedRepo != parentRepo {
		t.Fatalf("expected resolveStartTaskWorkspace(%q) -> %q, got ok=%v repo=%q", opaqueKey, parentRepo, ok, resolvedRepo)
	}
}

func TestMobileSanitizeDeepCopiesAndScrubsTasksDecideAndFiledUpdates(t *testing.T) {
	parentDir := t.TempDir()
	vaultDir := filepath.Join(parentDir, "vault-root")
	wtPrimary := filepath.Join(vaultDir, "worktrees", "feature-a")
	wtSecondary := filepath.Join(vaultDir, "worktrees", "feature-b")
	repoPath := filepath.Join(parentDir, "sample-repo")
	wsRoot := filepath.Join(parentDir, "ws-provider", "proj-1")
	wsWorkDir := filepath.Join(wsRoot, "sub")

	inItem := outbox.OutboxItem{
		ID:           "ob-decide-1",
		Title:        "Review patch in " + vaultDir + "/notes.md",
		Summary:      "Summary referencing " + vaultDir + "/secret.txt",
		InShort:      "Short " + vaultDir,
		PrepSummary:  "Prep " + vaultDir,
		WhyNow:       "Why " + vaultDir,
		BriefRelPath: "briefs/ob-decide-1.html",
		Updates:      []outbox.ItemUpdate{{Revision: 2, At: "2026-12-22T01:00:00Z", Summary: "Updated " + vaultDir}},
	}
	inFiled := needsme.ItemEntry{
		Item: outbox.OutboxItem{
			ID:           "ob-filed-1",
			Title:        "Filed notice at " + vaultDir + "/log.txt",
			Summary:      "Sensitive filed body at " + vaultDir + "/body.txt",
			InShort:      "Short filed " + vaultDir,
			PrepSummary:  "Prep filed " + vaultDir,
			BriefRelPath: "briefs/ob-filed-1.html",
		},
		CleanWhyNow:    "Filed why " + vaultDir,
		Recommendation: "Rec " + vaultDir,
		LatestUpdate:   &outbox.ItemUpdate{Revision: 2, At: "2026-12-22T01:05:00Z", Summary: "Latest filed " + vaultDir},
	}
	inWS := workspace.SurfaceEntry{
		Key:         "acme/ws:" + vaultDir + "/k",
		WorkspaceID: "ws-1",
		Root:        wsRoot,
		WorkDir:     wsWorkDir,
		Summary:     "Workspace summary at " + vaultDir,
		Changes:     []workspace.SurfaceChange{{ID: "PR-9", Title: "Change touching " + vaultDir}},
	}
	in := DashboardState{
		VaultDir: vaultDir,
		Tasks: []kernel.ActiveTask{
			{
				TaskSlug:     "task-alpha",
				Title:        "[Task:core] Fix " + vaultDir + "/cfg.yaml",
				WorktreeDir:  wtPrimary,
				WorktreeDirs: []string{wtPrimary, wtSecondary},
				RepoRoot:     repoPath,
				LastSummary:  "Edited " + vaultDir + "/file.go cleanly",
				Status:       "active",
				Workspaces: []workspace.Binding{
					{Key: "prov:" + vaultDir, Provider: "prov", Root: wsRoot, WorkDir: wsWorkDir, Role: workspace.RolePrimary},
				},
			},
		},
		NeedsMeView: needsme.View{
			Decide: []needsme.Card{
				{
					ID:             "ob-decide-1",
					Kind:           "ask",
					Title:          "Decide card " + vaultDir,
					Recommendation: "Recommend " + vaultDir,
					Body:           "Body " + vaultDir,
					WhyNow:         "WhyNow " + vaultDir,
					MatchSummary:   "Matched " + vaultDir,
					LatestUpdate:   &outbox.ItemUpdate{Revision: 2, Summary: "Upd " + vaultDir},
					Updates:        []outbox.ItemUpdate{{Revision: 2, Summary: "Upd " + vaultDir}},
					Item:           &inItem,
					Workspace:      &inWS,
					InFlight:       &needsme.InFlightInfo{Kind: "draft_reply", Status: "failed", Error: "err at " + vaultDir},
				},
			},
			InProgress: []needsme.Card{
				{
					ID:             "ob-inprog-1",
					Kind:           "ask",
					InProgress:     true,
					ActiveTaskSlug: "task-alpha",
					Title:          "InProgress card " + vaultDir,
					Body:           "InProgress body " + vaultDir,
					Item:           &inItem,
				},
			},
			Stale: []needsme.ItemEntry{
				{
					Item: outbox.OutboxItem{
						ID:           "ob-stale-1",
						Title:        "Dormant stale card at " + vaultDir + "/old.md",
						InShort:      "Stale short body " + vaultDir,
						Summary:      "Stale full summary " + vaultDir,
						BriefRelPath: "briefs/ob-stale-1.html",
					},
					SourceTag:       "gmail · " + vaultDir,
					TaskArchiveHint: "Linked task archived from " + vaultDir,
				},
			},
			SignGroups: []needsme.SignGroup{
				{
					ID: "sg-risk-1",
					Rows: []needsme.SignCard{
						{
							ID:          "prop-risk-1",
							RiskFlags:   []string{"pii_email"},
							BodyPreview: "Secret preview " + vaultDir,
							Donor: &needsme.ItemEntry{
								Item: outbox.OutboxItem{
									ID:    "ob-risk-linked",
									Title: "Sensitive PII title " + vaultDir,
								},
							},
						},
					},
				},
			},
			FiledUpdates: map[string][]needsme.ItemEntry{
				"task-alpha": {inFiled},
			},
			TaskLinkedCards: map[string][]needsme.TaskLinkedCard{
				"task-alpha": {
					{
						CardID:    "ob-inprog-1",
						CardKind:  "ask",
						Relation:  "spawned",
						Title:     "Linked origin at " + vaultDir + "/spec.md",
						SourceTag: "gmail · " + vaultDir,
						Tainted:   true,
					},
					{
						CardID:    "ob-risk-linked",
						CardKind:  "ask",
						Relation:  "routed",
						Title:     "Sensitive PII linked title " + vaultDir,
						SourceTag: "gmail",
						Tainted:   true,
					},
				},
			},
		},
		NeedsMe: &NeedsMeClientPayload{
			FiledUpdates: map[string][]needsme.ItemEntry{
				"task-alpha": {inFiled},
			},
			TaskLinkedCards: map[string][]needsme.TaskLinkedCard{
				"task-alpha": {
					{
						CardID:    "ob-inprog-1",
						CardKind:  "ask",
						Relation:  "spawned",
						Title:     "Linked origin at " + vaultDir + "/spec.md",
						SourceTag: "gmail · " + vaultDir,
						Tainted:   true,
					},
					{
						CardID:    "ob-risk-linked",
						CardKind:  "ask",
						Relation:  "routed",
						Title:     "Sensitive PII linked title " + vaultDir,
						SourceTag: "gmail",
						Tainted:   true,
					},
				},
			},
		},
	}

	// 1. Standard mobile mode: paths scrubbed/relativized, BriefRelPath cleared, LastSummary scrubbed, desktop state untouched.
	std := SanitizeStateForMobile(in, vaultDir, mobile.DefaultConfig(), false)
	if len(std.Tasks) != 1 {
		t.Fatalf("expected 1 sanitized task, got %d", len(std.Tasks))
	}
	tk := std.Tasks[0]
	for _, field := range []string{tk.Title, tk.WorktreeDir, tk.RepoRoot, tk.LastSummary, tk.WorktreeDirs[0], tk.WorktreeDirs[1], tk.Workspaces[0].Key, tk.Workspaces[0].Root, tk.Workspaces[0].WorkDir} {
		if strings.Contains(field, vaultDir) || strings.Contains(field, parentDir) {
			t.Fatalf("MC-7 violation: sanitized task leaked host path in %q", field)
		}
	}
	if tk.WorktreeDir != "<vault>/worktrees/feature-a" || tk.WorktreeDirs[1] != "<vault>/worktrees/feature-b" {
		t.Fatalf("expected relativized vault worktrees, got %q / %v", tk.WorktreeDir, tk.WorktreeDirs)
	}
	if tk.RepoRoot != "sample-repo" || tk.Workspaces[0].Root != "proj-1" || tk.Workspaces[0].WorkDir != "sub" {
		t.Fatalf("expected basename-relativized external paths, got repo=%q ws=%+v", tk.RepoRoot, tk.Workspaces[0])
	}
	if !strings.Contains(tk.LastSummary, "<vault>/file.go") {
		t.Fatalf("expected scrubbed non-strict LastSummary, got %q", tk.LastSummary)
	}

	dc := std.NeedsMeView.Decide[0]
	for _, field := range []string{dc.Title, dc.Recommendation, dc.Body, dc.WhyNow, dc.MatchSummary, dc.LatestUpdate.Summary, dc.Updates[0].Summary, dc.Item.Title, dc.Item.Summary, dc.Workspace.Key, dc.Workspace.Root, dc.Workspace.WorkDir, dc.Workspace.Summary, dc.Workspace.Changes[0].Title, dc.InFlight.Error} {
		if strings.Contains(field, vaultDir) || strings.Contains(field, parentDir) {
			t.Fatalf("MC-7 violation: sanitized Decide card leaked host path in %q", field)
		}
	}
	if dc.Item.BriefRelPath != "" {
		t.Fatalf("MC-7 violation: expected Decide Item.BriefRelPath cleared, got %q", dc.Item.BriefRelPath)
	}
	if len(std.NeedsMeView.ActionFeed) != 2 || std.NeedsMeView.ActionFeed[1].Card == nil || strings.Contains(std.NeedsMeView.ActionFeed[1].Card.Title, vaultDir) {
		t.Fatalf("expected ActionFeed rebuilt from sanitized SignGroups+Decide copy, got %+v", std.NeedsMeView.ActionFeed)
	}
	if len(std.NeedsMeView.InProgress) != 1 {
		t.Fatalf("expected 1 sanitized InProgress card, got %d", len(std.NeedsMeView.InProgress))
	}
	ip := std.NeedsMeView.InProgress[0]
	if strings.Contains(ip.Title, vaultDir) || strings.Contains(ip.Body, vaultDir) || ip.Item.BriefRelPath != "" {
		t.Fatalf("MC-7 violation: sanitized InProgress card leaked host path or brief path: %+v", ip)
	}
	if len(std.NeedsMeView.Stale) != 1 {
		t.Fatalf("expected 1 sanitized Stale entry, got %d", len(std.NeedsMeView.Stale))
	}
	stEntry := std.NeedsMeView.Stale[0]
	for _, field := range []string{stEntry.Item.Title, stEntry.Item.InShort, stEntry.Item.Summary, stEntry.SourceTag, stEntry.TaskArchiveHint} {
		if strings.Contains(field, vaultDir) || strings.Contains(field, parentDir) {
			t.Fatalf("MC-7 violation: sanitized Stale entry leaked host path in %q", field)
		}
	}
	if stEntry.Item.BriefRelPath != "" {
		t.Fatalf("MC-7 violation: expected Stale Item.BriefRelPath cleared, got %q", stEntry.Item.BriefRelPath)
	}
	for _, tlMap := range []map[string][]needsme.TaskLinkedCard{std.NeedsMeView.TaskLinkedCards, std.NeedsMe.TaskLinkedCards} {
		rows := tlMap["task-alpha"]
		if len(rows) != 2 {
			t.Fatalf("expected 2 TaskLinkedCards, got %+v", rows)
		}
		if strings.Contains(rows[0].Title, vaultDir) || strings.Contains(rows[0].SourceTag, vaultDir) {
			t.Fatalf("MC-7 violation: TaskLinkedCards leaked host path: %+v", rows[0])
		}
	}
	for _, fuMap := range []map[string][]needsme.ItemEntry{std.NeedsMeView.FiledUpdates, std.NeedsMe.FiledUpdates} {
		fu := fuMap["task-alpha"][0]
		if strings.Contains(fu.Item.Title, vaultDir) || strings.Contains(fu.Item.Summary, vaultDir) || strings.Contains(fu.CleanWhyNow, vaultDir) || strings.Contains(fu.LatestUpdate.Summary, vaultDir) {
			t.Fatalf("MC-7 violation: FiledUpdates leaked host path: %+v", fu)
		}
		if fu.Item.BriefRelPath != "" {
			t.Fatalf("MC-7 violation: expected FiledUpdates BriefRelPath cleared, got %q", fu.Item.BriefRelPath)
		}
	}

	// Verify zero in-place mutation of original Desktop DashboardState!
	if in.Tasks[0].WorktreeDir != wtPrimary || in.Tasks[0].WorktreeDirs[1] != wtSecondary || in.Tasks[0].Workspaces[0].Root != wsRoot {
		t.Fatalf("SanitizeStateForMobile mutated input Tasks in place: %+v", in.Tasks[0])
	}
	if in.NeedsMeView.Decide[0].Item.BriefRelPath != "briefs/ob-decide-1.html" || in.NeedsMeView.Decide[0].Workspace.Root != wsRoot || !strings.Contains(in.NeedsMeView.Decide[0].LatestUpdate.Summary, vaultDir) {
		t.Fatalf("SanitizeStateForMobile mutated input Decide in place: %+v", in.NeedsMeView.Decide[0])
	}
	if in.NeedsMe.FiledUpdates["task-alpha"][0].Item.BriefRelPath != "briefs/ob-filed-1.html" || !strings.Contains(in.NeedsMe.FiledUpdates["task-alpha"][0].Item.Summary, vaultDir) {
		t.Fatalf("SanitizeStateForMobile mutated input FiledUpdates in place: %+v", in.NeedsMe.FiledUpdates["task-alpha"][0])
	}
	if !strings.Contains(in.NeedsMeView.InProgress[0].Title, vaultDir) || !strings.Contains(in.NeedsMe.TaskLinkedCards["task-alpha"][0].Title, vaultDir) {
		t.Fatalf("SanitizeStateForMobile mutated input InProgress/TaskLinkedCards in place")
	}
	if !strings.Contains(in.NeedsMeView.Stale[0].Item.Title, vaultDir) || in.NeedsMeView.Stale[0].Item.BriefRelPath != "briefs/ob-stale-1.html" || !strings.Contains(in.NeedsMeView.Stale[0].TaskArchiveHint, vaultDir) {
		t.Fatalf("SanitizeStateForMobile mutated input Stale in place: %+v", in.NeedsMeView.Stale[0])
	}

	// 2. strict_redacted mode: blanks Tasks[].LastSummary, Stale/FiledUpdates bodies/snippets, and risk-donor TaskLinkedCards titles.
	strict := SanitizeStateForMobile(in, vaultDir, mobile.DefaultConfig(), true)
	if strict.Tasks[0].LastSummary != "" {
		t.Fatalf("MC-7 strict_redacted violation: expected blank Task.LastSummary, got %q", strict.Tasks[0].LastSummary)
	}
	if strict.NeedsMeView.Stale[0].Item.InShort != "" || strict.NeedsMeView.Stale[0].Item.Summary != "" {
		t.Fatalf("MC-7 strict_redacted violation: expected Stale body redacted, got %+v", strict.NeedsMeView.Stale[0].Item)
	}
	if !strings.Contains(in.NeedsMeView.Stale[0].Item.InShort, vaultDir) {
		t.Fatalf("strict_redacted mutated desktop Stale.Item.InShort in place")
	}
	for _, tlMap := range []map[string][]needsme.TaskLinkedCard{strict.NeedsMeView.TaskLinkedCards, strict.NeedsMe.TaskLinkedCards} {
		if tlMap["task-alpha"][1].Title != "Redacted item" {
			t.Fatalf("MC-7 strict_redacted violation: expected risk-donor TaskLinkedCard title redacted, got %q", tlMap["task-alpha"][1].Title)
		}
	}
	if !strings.Contains(in.NeedsMe.TaskLinkedCards["task-alpha"][1].Title, vaultDir) {
		t.Fatalf("strict_redacted mutated desktop TaskLinkedCards in place")
	}
	for _, fuMap := range []map[string][]needsme.ItemEntry{strict.NeedsMeView.FiledUpdates, strict.NeedsMe.FiledUpdates} {
		fu := fuMap["task-alpha"][0]
		if fu.Item.Summary != "" || fu.Item.InShort != "" || fu.Item.PrepSummary != "" || fu.CleanWhyNow != "" || fu.Recommendation != "" || fu.LatestUpdate != nil {
			t.Fatalf("MC-7 strict_redacted violation: expected FiledUpdates body redacted, got %+v", fu)
		}
	}
	if !strings.Contains(in.Tasks[0].LastSummary, vaultDir) {
		t.Fatalf("strict_redacted mutated desktop Task.LastSummary in place: %q", in.Tasks[0].LastSummary)
	}
}

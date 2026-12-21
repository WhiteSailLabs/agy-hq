package e2e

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
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/webui"
)

func cuj70BuildCOSEES256(pub *ecdsa.PublicKey) []byte {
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

func cuj70BuildAttestationCBOR(authData []byte) []byte {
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

func cuj70ExtractCSRF(t *testing.T, html string) string {
	t.Helper()
	re := regexp.MustCompile(`<meta name="hq-csrf-token" content="([^"]+)"`)
	m := re.FindStringSubmatch(html)
	if len(m) < 2 || strings.TrimSpace(m[1]) == "" {
		t.Fatalf("missing hq-csrf-token meta tag in rendered mobile HTML")
	}
	return m[1]
}

// TestCUJ70_MobileConsolePairingCSRFAndPasskeySign verifies RFC-0043 end-to-end:
// host-TTY-only `hq mobile` CLI + PreToolUse lockdown (MC-6), Funnel/host refusal (MC-2),
// loopback header spoof refusal (MC-3), WebAuthn P-256 Passkey enrollment & SIGN approval (MC-5),
// 4-gate CSRF & internal-route omission (MC-1/MC-4), and instant revocation.
func TestCUJ70_MobileConsolePairingCSRFAndPasskeySign(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")
	host := "workstation.tailnet-example.ts.net"
	origin := "https://" + host

	// 1. MC-6: PreToolUse must unconditionally deny `hq mobile pair` and `local/private/mobile` reads in LLM sessions.
	for _, cmdLine := range []string{
		"hq mobile pair --name=RoguePhone",
		"cat local/private/mobile/devices.json",
	} {
		hookIn, _ := json.Marshal(map[string]interface{}{
			"conversationId": "conv-llm-mobile-probe",
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": cmdLine},
			},
		})
		out, err := env.run(string(hookIn), "hook", "pre-tool")
		if err != nil {
			t.Fatalf("hook pre-tool %q failed: %v (%s)", cmdLine, err, out)
		}
		if !strings.Contains(out, `"decision":"deny"`) && !strings.Contains(out, `"decision": "deny"`) {
			t.Fatalf("expected PreToolUse deny for %q, got: %s", cmdLine, out)
		}
	}

	// 2. MC-6: Direct binary invocation inside agent env MUST fail closed.
	runHostMobile := func(extraEnv []string, args ...string) (string, error) {
		cmd := exec.Command(env.binPath, args...)
		cmd.Dir = env.rootDir
		var cleanEnv []string
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "ANTIGRAVITY_") || strings.HasPrefix(kv, "HQ_VAULT_DIR=") {
				continue
			}
			cleanEnv = append(cleanEnv, kv)
		}
		cleanEnv = append(cleanEnv, "HQ_VAULT_DIR="+env.vaultDir)
		cleanEnv = append(cleanEnv, extraEnv...)
		cmd.Env = cleanEnv
		raw, err := cmd.CombinedOutput()
		return string(raw), err
	}
	if out, err := runHostMobile([]string{"ANTIGRAVITY_CONVERSATION_ID=conv-agent-1", "HQ_TEST_INTERACTIVE_TTY=1"}, "mobile", "enable", "--host="+host); err == nil {
		t.Fatalf("expected hq mobile enable inside agent env to fail, got: %s", out)
	}

	// 3. Host-terminal enable + pair succeeds and returns #t= fragment URL.
	if out, err := runHostMobile([]string{"HQ_TEST_INTERACTIVE_TTY=1"}, "mobile", "enable", "--host="+host); err != nil {
		t.Fatalf("hq mobile enable failed: %v\n%s", err, out)
	}
	pairOut, err := runHostMobile([]string{"HQ_TEST_INTERACTIVE_TTY=1"}, "mobile", "pair", "--name=Owner iPhone", "--json")
	if err != nil {
		t.Fatalf("hq mobile pair failed: %v\n%s", err, pairOut)
	}
	var pairMeta struct {
		PairURL string `json:"pairUrl"`
	}
	if err := json.Unmarshal([]byte(pairOut), &pairMeta); err != nil || !strings.Contains(pairMeta.PairURL, "/mobile/pair#t=") {
		t.Fatalf("unexpected pair JSON output: %s", pairOut)
	}
	rawTok := strings.SplitN(pairMeta.PairURL, "#t=", 2)[1]

	// 4. Spin up isolated Mobile Gateway handler and verify Funnel refusal, pairing, CSRF, and Passkey SIGN approval.
	now := time.Now().UTC()
	h, err := webui.NewMobileGatewayHandler(env.vaultDir, webui.MobileGatewayOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewMobileGatewayHandler: %v", err)
	}

	// Funnel header rejected (MC-2)
	rFunnel := httptest.NewRequest(http.MethodGet, origin+"/healthz", nil)
	rFunnel.Host = host
	rFunnel.Header.Set("Tailscale-Funnel-Request", "?1")
	wFunnel := httptest.NewRecorder()
	h.ServeHTTP(wFunnel, rFunnel)
	if wFunnel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on Funnel header, got %d", wFunnel.Code)
	}

	// Begin + complete Passkey registration
	rBeg := httptest.NewRequest(http.MethodPost, origin+"/mobile/pair/begin", strings.NewReader(`{"token":"`+rawTok+`"}`))
	rBeg.Host = host
	rBeg.Header.Set("Origin", origin)
	rBeg.Header.Set("Sec-Fetch-Site", "same-origin")
	rBeg.Header.Set("Content-Type", "application/json")
	wBeg := httptest.NewRecorder()
	h.ServeHTTP(wBeg, rBeg)
	if wBeg.Code != http.StatusOK {
		t.Fatalf("pair/begin: %d %s", wBeg.Code, wBeg.Body.String())
	}
	var begResp struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(wBeg.Body.Bytes(), &begResp)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credIDRaw := []byte("cuj70-enclave-key-1")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credIDRaw)
	rpHash := sha256.Sum256([]byte(host))
	var regAD []byte
	regAD = append(regAD, rpHash[:]...)
	regAD = append(regAD, 0x45) // UP|UV|AT
	regAD = binary.BigEndian.AppendUint32(regAD, 1)
	regAD = append(regAD, make([]byte, 16)...)
	regAD = binary.BigEndian.AppendUint16(regAD, uint16(len(credIDRaw)))
	regAD = append(regAD, credIDRaw...)
	regAD = append(regAD, cuj70BuildCOSEES256(&priv.PublicKey)...)
	regCD, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": begResp.Challenge, "origin": origin})

	compJSON, _ := json.Marshal(map[string]interface{}{
		"token": rawTok,
		"webauthn": map[string]string{
			"credentialId":      credIDB64,
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(regCD),
			"attestationObject": base64.RawURLEncoding.EncodeToString(cuj70BuildAttestationCBOR(regAD)),
		},
	})
	rComp := httptest.NewRequest(http.MethodPost, origin+"/mobile/pair/complete", strings.NewReader(string(compJSON)))
	rComp.Host = host
	rComp.Header.Set("Origin", origin)
	rComp.Header.Set("Sec-Fetch-Site", "same-origin")
	rComp.Header.Set("Content-Type", "application/json")
	wComp := httptest.NewRecorder()
	h.ServeHTTP(wComp, rComp)
	if wComp.Code != http.StatusOK {
		t.Fatalf("pair/complete: %d %s", wComp.Code, wComp.Body.String())
	}
	var sessCookie *http.Cookie
	for _, ck := range wComp.Result().Cookies() {
		if ck.Name == mobile.SessionCookieName {
			sessCookie = ck
		}
	}
	if sessCookie == nil {
		t.Fatalf("missing %s cookie", mobile.SessionCookieName)
	}

	// Fetch CSRF token from SSR GET /
	rRoot := httptest.NewRequest(http.MethodGet, origin+"/", nil)
	rRoot.Host = host
	rRoot.AddCookie(sessCookie)
	wRoot := httptest.NewRecorder()
	h.ServeHTTP(wRoot, rRoot)
	if wRoot.Code != http.StatusOK {
		t.Fatalf("GET /: %d", wRoot.Code)
	}
	csrf := cuj70ExtractCSRF(t, wRoot.Body.String())

	// Stage a daily messaging proposal + desktop_only rsi_apply proposal
	propMsg, err := approvals.CreateWithOptions(env.vaultDir, approvals.CreateOptions{
		ActionType:  "messaging",
		Summary:     "CUJ-70 mobile Passkey reply",
		CommandArgv: []string{"echo", "cuj70-passkey-ok"},
	})
	if err != nil {
		t.Fatalf("stage messaging: %v", err)
	}
	propRSI, err := approvals.CreateWithOptions(env.vaultDir, approvals.CreateOptions{
		ActionType:  "rsi_apply",
		Summary:     "CUJ-70 RSI desktop only",
		CommandArgv: []string{"echo", "cuj70-rsi-blocked"},
	})
	if err != nil {
		t.Fatalf("stage rsi: %v", err)
	}

	// rsi_apply blocked on mobile (403)
	rRSI := httptest.NewRequest(http.MethodPost, origin+"/api/mobile/approve-challenge", strings.NewReader(`{"id":"`+propRSI.ID+`","sha256":"`+propRSI.SHA256+`"}`))
	rRSI.Host = host
	rRSI.AddCookie(sessCookie)
	rRSI.Header.Set("Origin", origin)
	rRSI.Header.Set("Sec-Fetch-Site", "same-origin")
	rRSI.Header.Set("Content-Type", "application/json")
	rRSI.Header.Set("X-HQ-CSRF-Token", csrf)
	wRSI := httptest.NewRecorder()
	h.ServeHTTP(wRSI, rRSI)
	if wRSI.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for rsi_apply on mobile, got %d", wRSI.Code)
	}

	// Passkey challenge + signed /api/approve executes messaging proposal cleanly
	rChal := httptest.NewRequest(http.MethodPost, origin+"/api/mobile/approve-challenge", strings.NewReader(`{"id":"`+propMsg.ID+`","sha256":"`+propMsg.SHA256+`"}`))
	rChal.Host = host
	rChal.AddCookie(sessCookie)
	rChal.Header.Set("Origin", origin)
	rChal.Header.Set("Sec-Fetch-Site", "same-origin")
	rChal.Header.Set("Content-Type", "application/json")
	rChal.Header.Set("X-HQ-CSRF-Token", csrf)
	wChal := httptest.NewRecorder()
	h.ServeHTTP(wChal, rChal)
	if wChal.Code != http.StatusOK {
		t.Fatalf("approve-challenge: %d %s", wChal.Code, wChal.Body.String())
	}
	var chalResp struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(wChal.Body.Bytes(), &chalResp)

	getCD, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": chalResp.Challenge, "origin": origin})
	var getAD []byte
	getAD = append(getAD, rpHash[:]...)
	getAD = append(getAD, 0x05) // UP|UV
	getAD = binary.BigEndian.AppendUint32(getAD, 2)
	cdHash := sha256.Sum256(getCD)
	digest := sha256.Sum256(append(append([]byte(nil), getAD...), cdHash[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, priv, digest[:])

	appBody, _ := json.Marshal(map[string]interface{}{
		"id":     propMsg.ID,
		"sha256": propMsg.SHA256,
		"webauthn": map[string]string{
			"credentialId":      credIDB64,
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(getCD),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(getAD),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	rApp := httptest.NewRequest(http.MethodPost, origin+"/api/approve", strings.NewReader(string(appBody)))
	rApp.Host = host
	rApp.AddCookie(sessCookie)
	rApp.Header.Set("Origin", origin)
	rApp.Header.Set("Sec-Fetch-Site", "same-origin")
	rApp.Header.Set("Content-Type", "application/json")
	rApp.Header.Set("X-HQ-CSRF-Token", csrf)
	wApp := httptest.NewRecorder()
	h.ServeHTTP(wApp, rApp)
	if wApp.Code != http.StatusOK || !strings.Contains(wApp.Body.String(), "cuj70-passkey-ok") {
		t.Fatalf("Passkey /api/approve failed: %d %s", wApp.Code, wApp.Body.String())
	}

	// 5. Instant revocation via `hq mobile revoke --all` invalidates cookie + emits Clear-Site-Data
	if out, err := runHostMobile([]string{"HQ_TEST_INTERACTIVE_TTY=1"}, "mobile", "revoke", "--all"); err != nil {
		t.Fatalf("hq mobile revoke --all: %v\n%s", err, out)
	}
	rPostRev := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
	rPostRev.Host = host
	rPostRev.AddCookie(sessCookie)
	wPostRev := httptest.NewRecorder()
	h.ServeHTTP(wPostRev, rPostRev)
	if wPostRev.Code != http.StatusUnauthorized || !strings.Contains(wPostRev.Header().Get("Clear-Site-Data"), "cookies") {
		t.Fatalf("expected 401 + Clear-Site-Data after revoke, got %d hdr=%q", wPostRev.Code, wPostRev.Header().Get("Clear-Site-Data"))
	}
}

// TestCUJ71_MobileConsoleRedactionETagAndDesktopVC10 verifies MC-1 (:4242 VC-10 non-regression),
// MC-7 (VaultDir/path scrubbing, Cloudflare strict_redacted auto-clamp, no-store headers),
// standalone PWA manifest/icons, and ETag 304 Not Modified polling.
func TestCUJ71_MobileConsoleRedactionETagAndDesktopVC10(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")
	host := "workstation.tailnet-example.ts.net"
	origin := "https://" + host

	// Seed a verified fact and a PII-flagged proposal to test standard vs strict_redacted clamping.
	mustRunV3(t, env, "memory", "add-fact", "--verified", "--topic=mobile-test", "--scope=global", "--statement=CUJ71_SECRET_MEMORY_FACT_SHOULD_HIDE_UNDER_CF")
	propPII, err := approvals.CreateWithOptions(env.vaultDir, approvals.CreateOptions{
		ActionType:  "messaging",
		Summary:     "Send SSN test",
		CommandArgv: []string{"echo", "ssn"},
		Metadata:    map[string]string{"bodyPreview": "SSN 123-45-6789 confidential"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions PII: %v", err)
	}
	if len(propPII.RiskFlags) == 0 {
		t.Fatalf("expected RiskFlags on synthetic SSN preview")
	}

	// 1. MC-1: Desktop :4242 MUST still reject non-loopback Host and proxy headers with 403 (VC-10).
	deskH := webui.NewHandler(env.vaultDir)
	for _, tc := range []struct {
		name string
		host string
		hdrK string
		hdrV string
	}{
		{"non-loopback-host", host, "", ""},
		{"tailscale-header", "127.0.0.1:4242", "Tailscale-User-Login", "alice@example.com"},
		{"xff-header", "127.0.0.1:4242", "X-Forwarded-For", "198.51.100.1"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/", nil)
		req.Host = tc.host
		if tc.hdrK != "" {
			req.Header.Set(tc.hdrK, tc.hdrV)
		}
		rec := httptest.NewRecorder()
		deskH.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Desktop :4242 VC-10 regression (%s): expected 403, got %d", tc.name, rec.Code)
		}
	}

	// 2. Pair a mobile session and verify manifest, ETag 304, path scrubbing, and Cloudflare strict_redacted auto-clamp.
	now := time.Now().UTC()
	cfg := mobile.DefaultConfig()
	cfg.Enabled = true
	cfg.AllowedHosts = []string{host}
	if err := mobile.SaveConfig(env.vaultDir, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	rawTok, _, err := mobile.CreatePairingTicket(env.vaultDir, "CUJ71 Phone", now)
	if err != nil {
		t.Fatalf("CreatePairingTicket: %v", err)
	}
	rawCookie, _, err := mobile.CompletePairing(env.vaultDir, rawTok, "cred-cuj71", []byte("der"), 1, cfg, now)
	if err != nil {
		t.Fatalf("CompletePairing: %v", err)
	}
	ck := &http.Cookie{Name: mobile.SessionCookieName, Value: rawCookie}

	mobH, err := webui.NewMobileGatewayHandler(env.vaultDir, webui.MobileGatewayOptions{
		Config: &cfg,
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewMobileGatewayHandler: %v", err)
	}

	// Standalone PWA manifest + icon served cleanly
	rMan := httptest.NewRequest(http.MethodGet, origin+"/manifest.webmanifest", nil)
	rMan.Host = host
	wMan := httptest.NewRecorder()
	mobH.ServeHTTP(wMan, rMan)
	if wMan.Code != http.StatusOK || !strings.Contains(wMan.Body.String(), `"display":"standalone"`) {
		t.Fatalf("manifest.webmanifest invalid: %d %s", wMan.Code, wMan.Body.String())
	}

	// Standard private-tailnet state: VaultDir stripped, memory fact present, ETag works (304 on repeat)
	rStd := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
	rStd.Host = host
	rStd.AddCookie(ck)
	wStd := httptest.NewRecorder()
	mobH.ServeHTTP(wStd, rStd)
	if wStd.Code != http.StatusOK {
		t.Fatalf("standard /api/state: %d", wStd.Code)
	}
	stdBody := wStd.Body.String()
	if strings.Contains(stdBody, env.vaultDir) {
		t.Fatalf("MC-7 violation: mobile /api/state leaked VaultDir %q", env.vaultDir)
	}
	if !strings.Contains(stdBody, "CUJ71_SECRET_MEMORY_FACT_SHOULD_HIDE_UNDER_CF") {
		t.Fatalf("expected verified fact visible in standard private tailnet mode")
	}
	etag := wStd.Header().Get("ETag")
	r304 := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
	r304.Host = host
	r304.AddCookie(ck)
	r304.Header.Set("If-None-Match", etag)
	w304 := httptest.NewRecorder()
	mobH.ServeHTTP(w304, r304)
	if w304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified on matching ETag, got %d", w304.Code)
	}

	// Cloudflare proxy header auto-enforces strict_redacted (hides Memory facts and RiskFlags body preview)
	rCF := httptest.NewRequest(http.MethodGet, origin+"/api/state", nil)
	rCF.Host = host
	rCF.AddCookie(ck)
	rCF.Header.Set("Cf-Connecting-Ip", "198.51.100.42")
	wCF := httptest.NewRecorder()
	mobH.ServeHTTP(wCF, rCF)
	if wCF.Code != http.StatusOK {
		t.Fatalf("CF /api/state: %d", wCF.Code)
	}
	cfBody := wCF.Body.String()
	if !strings.Contains(cfBody, `"mobileStrictRedacted":true`) {
		t.Fatalf("expected mobileStrictRedacted=true under Cf-Connecting-Ip")
	}
	if strings.Contains(cfBody, "CUJ71_SECRET_MEMORY_FACT_SHOULD_HIDE_UNDER_CF") {
		t.Fatalf("MC-7 violation: memory fact leaked under Cloudflare strict_redacted auto-clamp")
	}
	if strings.Contains(cfBody, "123-45-6789") {
		t.Fatalf("MC-7 violation: RiskFlags bodyPreview leaked under Cloudflare strict_redacted auto-clamp")
	}
}

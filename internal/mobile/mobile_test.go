package mobile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMobileConfigRoundTripAndValidation(t *testing.T) {
	vaultDir := t.TempDir()
	def := LoadConfig(vaultDir)
	if def.Enabled {
		t.Fatalf("expected default mobile.enabled=false")
	}
	if def.ListenAddr != DefaultListenAddr {
		t.Fatalf("unexpected default listen_addr: %q", def.ListenAddr)
	}
	if !def.IsCategoryDesktopOnly("rsi_apply") || !def.IsCategoryDesktopOnly("release_publish") {
		t.Fatalf("expected rsi_apply and release_publish desktop_only by default")
	}
	if def.IsCategoryDesktopOnly("messaging") {
		t.Fatalf("expected messaging to be mobile-approvable by default")
	}
	if def.SessionMaxTTL != 30*24*time.Hour || def.SessionIdleTTL != 7*24*time.Hour {
		t.Fatalf("unexpected default TTLs: max=%v idle=%v", def.SessionMaxTTL, def.SessionIdleTTL)
	}

	// Reject wildcard and quick-tunnel hosts
	for _, bad := range []string{"*", "*.ts.net", "demo.trycloudflare.com", "bad host", "https://a.com/path"} {
		if h, ok := NormalizeAllowedHost(bad); ok {
			t.Fatalf("expected host %q to be rejected, got %q", bad, h)
		}
	}

	// Reject non-loopback listen_addr without mTLS (MC-2)
	badCfg := DefaultConfig()
	badCfg.Enabled = true
	badCfg.ListenAddr = "0.0.0.0:4244"
	badCfg.AllowedHosts = []string{"workstation.tailnet-example.ts.net"}
	if err := ValidateConfig(badCfg); err == nil {
		t.Fatalf("expected non-loopback listen_addr without mTLS to fail validation")
	}

	// Valid SaveConfig + LoadConfig round-trip
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AllowedHosts = []string{"workstation.tailnet-example.ts.net"}
	cfg.RequireTailscaleUser = "alice@example.com"
	cfg.RemoteControlURL = "https://remote.example.com"
	if err := SaveConfig(vaultDir, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	reloaded := LoadConfig(vaultDir)
	if !reloaded.Enabled || !reloaded.IsHostAllowed("workstation.tailnet-example.ts.net:443") {
		t.Fatalf("reloaded config mismatch: %+v", reloaded)
	}
	if reloaded.RequireTailscaleUser != "alice@example.com" || reloaded.RemoteControlURL != "https://remote.example.com" {
		t.Fatalf("reloaded fields mismatch: %+v", reloaded)
	}
	if !reloaded.IsCategoryDesktopOnly("rsi_apply") {
		t.Fatalf("expected desktop_only preserved")
	}
}

func TestPairingLifecycleSessionExpiryAndRevocation(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AllowedHosts = []string{"box.tailnet-example.ts.net"}

	rawTok, ticket, err := CreatePairingTicket(vaultDir, "Owner iPhone", now)
	if err != nil {
		t.Fatalf("CreatePairingTicket: %v", err)
	}
	if ticket.DeviceName != "Owner iPhone" || rawTok == "" {
		t.Fatalf("unexpected ticket: %+v", ticket)
	}

	// 2 bad attempts fail, 3rd burns ticket
	if _, err := VerifyPairingToken(vaultDir, "wrong-1", now.Add(time.Second)); !errors.Is(err, ErrPairingTicketInvalid) {
		t.Fatalf("expected ErrPairingTicketInvalid, got %v", err)
	}
	if _, err := VerifyPairingToken(vaultDir, "wrong-2", now.Add(2*time.Second)); !errors.Is(err, ErrPairingTicketInvalid) {
		t.Fatalf("expected ErrPairingTicketInvalid, got %v", err)
	}
	if _, err := VerifyPairingToken(vaultDir, "wrong-3", now.Add(3*time.Second)); !errors.Is(err, ErrPairingTicketBurned) {
		t.Fatalf("expected ErrPairingTicketBurned on 3rd failure, got %v", err)
	}
	if _, err := VerifyPairingToken(vaultDir, rawTok, now.Add(4*time.Second)); !errors.Is(err, ErrNoActivePairingTicket) {
		t.Fatalf("expected burned ticket to be cleared, got %v", err)
	}

	// Fresh ticket + CompletePairing
	rawTok2, _, err := CreatePairingTicket(vaultDir, "Owner iPhone", now)
	if err != nil {
		t.Fatalf("CreatePairingTicket 2: %v", err)
	}
	cookie, dev, err := CompletePairing(vaultDir, rawTok2, "cred-1", []byte("pubder-1"), 1, cfg, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("CompletePairing: %v", err)
	}
	if len(cookie) != 64 || dev.ID == "" {
		t.Fatalf("unexpected paired device: %+v", dev)
	}

	// Replay of pairing token fails
	if _, _, err := CompletePairing(vaultDir, rawTok2, "cred-2", []byte("pubder-2"), 1, cfg, now.Add(12*time.Second)); err == nil {
		t.Fatalf("expected single-use pairing token replay to fail")
	}

	// Active session authenticates and returns stable session-bound CSRF
	gotDev, csrf, ok := AuthenticateSession(vaultDir, cookie, cfg, now.Add(time.Hour))
	if !ok || gotDev.ID != dev.ID || csrf == "" {
		t.Fatalf("AuthenticateSession failed: ok=%v dev=%+v csrf=%q", ok, gotDev, csrf)
	}
	if !VerifySessionCSRF(csrf, csrf) || VerifySessionCSRF(csrf, "bad-csrf") {
		t.Fatalf("VerifySessionCSRF mismatch")
	}

	// Idle expiry (>7d without activity) fails
	if _, _, ok := AuthenticateSession(vaultDir, cookie, cfg, now.Add(8*24*time.Hour)); ok {
		t.Fatalf("expected session past 7d idle TTL to fail")
	}
	// Max expiry (>30d even if active) fails
	if _, _, ok := AuthenticateSession(vaultDir, cookie, cfg, now.Add(31*24*time.Hour)); ok {
		t.Fatalf("expected session past 30d max TTL to fail")
	}

	// Instant revocation
	if found, err := RevokeDevice(vaultDir, dev.ID, now.Add(2*time.Hour)); err != nil || !found {
		t.Fatalf("RevokeDevice: found=%v err=%v", found, err)
	}
	if _, _, ok := AuthenticateSession(vaultDir, cookie, cfg, now.Add(2*time.Hour+time.Minute)); ok {
		t.Fatalf("expected revoked session to fail immediately")
	}
}

// buildSyntheticCOSEES256 encodes a CTAP2 COSE_Key CBOR map for an ECDSA P-256 public key.
func buildSyntheticCOSEES256(pub *ecdsa.PublicKey) []byte {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)
	var b []byte
	b = append(b, 0xa5) // CBOR map(5)
	// 1: 2 (kty=EC2)
	b = append(b, 0x01, 0x02)
	// 3: -7 (alg=ES256 -> major 1, arg 6 = 0x26)
	b = append(b, 0x03, 0x26)
	// -1: 1 (crv=P-256 -> major 1, arg 0 = 0x20)
	b = append(b, 0x20, 0x01)
	// -2: bstr(32) x (major 1 arg 1 = 0x21; major 2 len 32 = 0x58 0x20)
	b = append(b, 0x21, 0x58, 0x20)
	b = append(b, xBytes...)
	// -3: bstr(32) y (major 1 arg 2 = 0x22; major 2 len 32 = 0x58 0x20)
	b = append(b, 0x22, 0x58, 0x20)
	b = append(b, yBytes...)
	return b
}

func buildSyntheticAttestationCBOR(authData []byte) []byte {
	var b []byte
	b = append(b, 0xa2) // map(2): {"fmt":"none", "authData": bstr}
	b = append(b, 0x63) // tstr(3) "fmt"
	b = append(b, []byte("fmt")...)
	b = append(b, 0x64) // tstr(4) "none"
	b = append(b, []byte("none")...)
	b = append(b, 0x68) // tstr(8) "authData"
	b = append(b, []byte("authData")...)
	if len(authData) < 256 {
		b = append(b, 0x58, byte(len(authData)))
	} else {
		b = append(b, 0x59, byte(len(authData)>>8), byte(len(authData)))
	}
	b = append(b, authData...)
	return b
}

func TestWebAuthnPureStdlibRegistrationAndAssertion(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rpID := "workstation.tailnet-example.ts.net"
	origin := "https://" + rpID
	now := time.Now().UTC()

	cs := NewChallengeStore()
	regChal := cs.IssueRegistrationChallenge("pair-1", now)
	consumedRegChal, err := cs.ConsumeRegistrationChallenge("pair-1", now.Add(time.Second))
	if err != nil || consumedRegChal != regChal {
		t.Fatalf("ConsumeRegistrationChallenge failed: %v", err)
	}
	// Single-use check
	if _, err := cs.ConsumeRegistrationChallenge("pair-1", now.Add(2*time.Second)); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("expected registration challenge to be single-use")
	}

	credIDRaw := []byte("cred-id-hardware-p256-001")
	credIDB64 := base64.RawURLEncoding.EncodeToString(credIDRaw)
	rpHash := sha256.Sum256([]byte(rpID))

	var regAuthData []byte
	regAuthData = append(regAuthData, rpHash[:]...)
	regAuthData = append(regAuthData, webAuthnFlagUP|webAuthnFlagUV|webAuthnFlagAT)
	regAuthData = binary.BigEndian.AppendUint32(regAuthData, 1) // signCount = 1
	regAuthData = append(regAuthData, make([]byte, 16)...)      // AAGUID
	regAuthData = binary.BigEndian.AppendUint16(regAuthData, uint16(len(credIDRaw)))
	regAuthData = append(regAuthData, credIDRaw...)
	regAuthData = append(regAuthData, buildSyntheticCOSEES256(&priv.PublicKey)...)

	attCBOR := buildSyntheticAttestationCBOR(regAuthData)
	regClientData, _ := json.Marshal(map[string]interface{}{
		"type":      "webauthn.create",
		"challenge": regChal,
		"origin":    origin,
	})
	verifiedReg, err := VerifyRegistration(rpID, origin, regChal, RegistrationResponse{
		CredentialID:      credIDB64,
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(regClientData),
		AttestationObject: base64.RawURLEncoding.EncodeToString(attCBOR),
	})
	if err != nil {
		t.Fatalf("VerifyRegistration failed: %v", err)
	}
	if verifiedReg.CredentialID != credIDB64 || len(verifiedReg.PublicKeyDER) == 0 || verifiedReg.SignCount != 1 {
		t.Fatalf("unexpected verified registration: %+v", verifiedReg)
	}

	// Issue approval challenge bound to exact proposal SHA
	fullSHA := strings.Repeat("a1", 32)
	appChal := cs.IssueApprovalChallenge("mob-1", "prop-901", fullSHA, now)
	// Wrong SHA must fail consumption
	if _, err := cs.ConsumeApprovalChallenge("mob-1", "prop-901", strings.Repeat("b2", 32), now.Add(time.Second)); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("expected wrong SHA challenge lookup to fail")
	}
	// Re-issue for valid test (since failed lookup consumed key safely)
	appChal = cs.IssueApprovalChallenge("mob-1", "prop-901", fullSHA, now)
	gotChal, err := cs.ConsumeApprovalChallenge("mob-1", "prop-901", fullSHA, now.Add(time.Second))
	if err != nil || gotChal != appChal {
		t.Fatalf("ConsumeApprovalChallenge failed: %v", err)
	}

	makeAssertion := func(flags byte, count uint32, chal, orig string) AssertionResponse {
		cd, _ := json.Marshal(map[string]interface{}{
			"type":      "webauthn.get",
			"challenge": chal,
			"origin":    orig,
		})
		var ad []byte
		ad = append(ad, rpHash[:]...)
		ad = append(ad, flags)
		ad = binary.BigEndian.AppendUint32(ad, count)
		cdHash := sha256.Sum256(cd)
		signed := append(append([]byte(nil), ad...), cdHash[:]...)
		digest := sha256.Sum256(signed)
		sig, sErr := ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if sErr != nil {
			t.Fatalf("SignASN1: %v", sErr)
		}
		return AssertionResponse{
			CredentialID:      credIDB64,
			ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cd),
			AuthenticatorData: base64.RawURLEncoding.EncodeToString(ad),
			Signature:         base64.RawURLEncoding.EncodeToString(sig),
		}
	}

	// Valid assertion (UP+UV, count=2 > 1)
	newCnt, err := VerifyAssertion(rpID, origin, appChal, credIDB64, verifiedReg.PublicKeyDER, 1, makeAssertion(webAuthnFlagUP|webAuthnFlagUV, 2, appChal, origin))
	if err != nil || newCnt != 2 {
		t.Fatalf("VerifyAssertion valid case failed: count=%d err=%v", newCnt, err)
	}

	// Missing UV flag must be rejected
	if _, err := VerifyAssertion(rpID, origin, appChal, credIDB64, verifiedReg.PublicKeyDER, 1, makeAssertion(webAuthnFlagUP, 2, appChal, origin)); err == nil {
		t.Fatalf("expected missing UV flag to be rejected")
	}

	// Cloned / non-advancing signCount must be rejected
	if _, err := VerifyAssertion(rpID, origin, appChal, credIDB64, verifiedReg.PublicKeyDER, 2, makeAssertion(webAuthnFlagUP|webAuthnFlagUV, 2, appChal, origin)); !errors.Is(err, ErrSignCountRegression) {
		t.Fatalf("expected ErrSignCountRegression, got %v", err)
	}

	// Wrong origin must be rejected
	if _, err := VerifyAssertion(rpID, origin, appChal, credIDB64, verifiedReg.PublicKeyDER, 1, makeAssertion(webAuthnFlagUP|webAuthnFlagUV, 3, appChal, "https://evil.example.com")); err == nil {
		t.Fatalf("expected wrong origin to be rejected")
	}
}

func TestPureGoQRCodeEncoder(t *testing.T) {
	url := "https://workstation.tailnet-example.ts.net/mobile/pair#t=" + strings.Repeat("A", 43)
	mat, err := EncodeQRMatrix(url)
	if err != nil {
		t.Fatalf("EncodeQRMatrix: %v", err)
	}
	if len(mat) < 33 || len(mat) != len(mat[0]) {
		t.Fatalf("unexpected QR dimensions: %dx%d", len(mat), len(mat[0]))
	}
	// Top-left finder pattern 7x7 outer ring must be dark
	for i := 0; i < 7; i++ {
		if !mat[0][i] || !mat[6][i] || !mat[i][0] || !mat[i][6] {
			t.Fatalf("broken top-left finder pattern at %d", i)
		}
	}
	rendered, err := RenderTerminalQR(url)
	if err != nil || len(rendered) < 100 {
		t.Fatalf("RenderTerminalQR failed: err=%v len=%d", err, len(rendered))
	}
}

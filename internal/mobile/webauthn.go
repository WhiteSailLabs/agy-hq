package mobile

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	webAuthnFlagUP          = 0x01 // User Present
	webAuthnFlagUV          = 0x04 // User Verified (biometric / device PIN)
	webAuthnFlagAT          = 0x40 // Attested Credential Data included
	registrationChalTTL     = 60 * time.Second
	approvalChalTTL         = 30 * time.Second
	maxWebAuthnCredIDLen    = 256
	maxPendingChallengesCap = 128
)

var (
	ErrChallengeNotFound = errors.New("webauthn challenge missing or expired")
	ErrWebAuthnInvalid   = errors.New("webauthn verification failed")
)

// RegistrationResponse carries the browser's navigator.credentials.create() payload (base64url encoded fields).
type RegistrationResponse struct {
	CredentialID      string `json:"credentialId"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AttestationObject string `json:"attestationObject,omitempty"`
	AuthenticatorData string `json:"authenticatorData,omitempty"`
}

// VerifiedRegistration holds the verified P-256 public key and metadata extracted from authenticatorData.
type VerifiedRegistration struct {
	CredentialID string
	PublicKeyDER []byte
	SignCount    uint32
}

// AssertionResponse carries the browser's navigator.credentials.get() payload (base64url encoded fields).
type AssertionResponse struct {
	CredentialID      string `json:"credentialId"`
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
}

type webAuthnClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin,omitempty"`
}

// ChallengeStore manages short-lived, single-use WebAuthn registration, login, and approval challenges in memory.
type ChallengeStore struct {
	mu         sync.Mutex
	regChals   map[string]regChallengeEntry
	loginChals map[string]loginChallengeEntry
	appChals   map[string]approveChallengeEntry
}

type regChallengeEntry struct {
	Challenge string
	TicketID  string
	ExpiresAt time.Time
}

type loginChallengeEntry struct {
	Challenge string
	ExpiresAt time.Time
}

type approveChallengeEntry struct {
	Challenge  string
	DeviceID   string
	ProposalID string
	FullSHA256 string
	ExpiresAt  time.Time
}

// NewChallengeStore returns an initialized in-memory WebAuthn challenge store.
func NewChallengeStore() *ChallengeStore {
	return &ChallengeStore{
		regChals:   make(map[string]regChallengeEntry),
		loginChals: make(map[string]loginChallengeEntry),
		appChals:   make(map[string]approveChallengeEntry),
	}
}

// IssueLoginChallenge mints a 60s single-use WebAuthn discoverable-Passkey login challenge.
func (cs *ChallengeStore) IssueLoginChallenge(now time.Time) (string, string) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	chalID := store.RandomHex(16)
	raw, _ := hex.DecodeString(store.RandomHex(32))
	chal := base64.RawURLEncoding.EncodeToString(raw)

	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.pruneLocked(now)
	cs.loginChals[chalID] = loginChallengeEntry{
		Challenge: chal,
		ExpiresAt: now.Add(registrationChalTTL),
	}
	return chalID, chal
}

// ConsumeLoginChallenge atomically consumes and returns the active Passkey login challenge.
func (cs *ChallengeStore) ConsumeLoginChallenge(challengeID string, now time.Time) (string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	id := strings.TrimSpace(challengeID)
	if id == "" {
		return "", ErrChallengeNotFound
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	ent, ok := cs.loginChals[id]
	delete(cs.loginChals, id)
	if !ok || now.After(ent.ExpiresAt) {
		return "", ErrChallengeNotFound
	}
	return ent.Challenge, nil
}

// IssueRegistrationChallenge mints a 60s single-use WebAuthn registration challenge bound to ticketID.
func (cs *ChallengeStore) IssueRegistrationChallenge(ticketID string, now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	raw, _ := hex.DecodeString(store.RandomHex(32))
	chal := base64.RawURLEncoding.EncodeToString(raw)

	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.pruneLocked(now)
	cs.regChals[ticketID] = regChallengeEntry{
		Challenge: chal,
		TicketID:  ticketID,
		ExpiresAt: now.Add(registrationChalTTL),
	}
	return chal
}

// ConsumeRegistrationChallenge atomically consumes and returns the active registration challenge for ticketID.
func (cs *ChallengeStore) ConsumeRegistrationChallenge(ticketID string, now time.Time) (string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	ent, ok := cs.regChals[ticketID]
	delete(cs.regChals, ticketID)
	if !ok || now.After(ent.ExpiresAt) {
		return "", ErrChallengeNotFound
	}
	return ent.Challenge, nil
}

// IssueApprovalChallenge mints a 30s single-use WebAuthn challenge cryptographically bound to
// (deviceID, proposalID, exact 64-hex fullSHA256, random nonce) per RFC-0043 §4.2.
func (cs *ChallengeStore) IssueApprovalChallenge(deviceID, proposalID, fullSHA256 string, now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nonce := store.RandomHex(16)
	sum := sha256.Sum256([]byte("hq-mobile-approve-v1\x00" + deviceID + "\x00" + proposalID + "\x00" + strings.ToLower(strings.TrimSpace(fullSHA256)) + "\x00" + nonce))
	chal := base64.RawURLEncoding.EncodeToString(sum[:])
	key := deviceID + "\x00" + proposalID

	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.pruneLocked(now)
	cs.appChals[key] = approveChallengeEntry{
		Challenge:  chal,
		DeviceID:   deviceID,
		ProposalID: proposalID,
		FullSHA256: strings.ToLower(strings.TrimSpace(fullSHA256)),
		ExpiresAt:  now.Add(approvalChalTTL),
	}
	return chal
}

// ConsumeApprovalChallenge atomically consumes and verifies that a challenge exists for (deviceID, proposalID, fullSHA256).
func (cs *ChallengeStore) ConsumeApprovalChallenge(deviceID, proposalID, fullSHA256 string, now time.Time) (string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := deviceID + "\x00" + proposalID
	wantSHA := strings.ToLower(strings.TrimSpace(fullSHA256))

	cs.mu.Lock()
	defer cs.mu.Unlock()
	ent, ok := cs.appChals[key]
	delete(cs.appChals, key)
	if !ok || now.After(ent.ExpiresAt) {
		return "", ErrChallengeNotFound
	}
	if subtle.ConstantTimeCompare([]byte(ent.FullSHA256), []byte(wantSHA)) != 1 {
		return "", ErrChallengeNotFound
	}
	return ent.Challenge, nil
}

func (cs *ChallengeStore) pruneLocked(now time.Time) {
	for k, v := range cs.regChals {
		if now.After(v.ExpiresAt) || len(cs.regChals) > maxPendingChallengesCap {
			delete(cs.regChals, k)
		}
	}
	for k, v := range cs.loginChals {
		if now.After(v.ExpiresAt) || len(cs.loginChals) > maxPendingChallengesCap {
			delete(cs.loginChals, k)
		}
	}
	for k, v := range cs.appChals {
		if now.After(v.ExpiresAt) || len(cs.appChals) > maxPendingChallengesCap {
			delete(cs.appChals, k)
		}
	}
}

// VerifyRegistration verifies a pure-stdlib WebAuthn ES256 (P-256) registration payload.
func VerifyRegistration(rpID, expectedOrigin, expectedChallenge string, req RegistrationResponse) (VerifiedRegistration, error) {
	cdBytes, err := decodeB64URL(req.ClientDataJSON)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("%w: decode clientDataJSON: %v", ErrWebAuthnInvalid, err)
	}
	if err := verifyClientData(cdBytes, "webauthn.create", expectedOrigin, expectedChallenge); err != nil {
		return VerifiedRegistration{}, err
	}

	var authData []byte
	if strings.TrimSpace(req.AttestationObject) != "" {
		attBytes, dErr := decodeB64URL(req.AttestationObject)
		if dErr != nil {
			return VerifiedRegistration{}, fmt.Errorf("%w: decode attestationObject: %v", ErrWebAuthnInvalid, dErr)
		}
		authData, err = extractAuthDataFromAttestationCBOR(attBytes)
		if err != nil {
			return VerifiedRegistration{}, fmt.Errorf("%w: parse attestationObject: %v", ErrWebAuthnInvalid, err)
		}
	} else if strings.TrimSpace(req.AuthenticatorData) != "" {
		authData, err = decodeB64URL(req.AuthenticatorData)
		if err != nil {
			return VerifiedRegistration{}, fmt.Errorf("%w: decode authenticatorData: %v", ErrWebAuthnInvalid, err)
		}
	} else {
		return VerifiedRegistration{}, fmt.Errorf("%w: missing attestationObject/authenticatorData", ErrWebAuthnInvalid)
	}

	if len(authData) < 55 {
		return VerifiedRegistration{}, fmt.Errorf("%w: authenticatorData too short (%d bytes)", ErrWebAuthnInvalid, len(authData))
	}
	wantRPHash := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(rpID))))
	if subtle.ConstantTimeCompare(authData[0:32], wantRPHash[:]) != 1 {
		return VerifiedRegistration{}, fmt.Errorf("%w: rpIdHash mismatch", ErrWebAuthnInvalid)
	}
	flags := authData[32]
	if flags&(webAuthnFlagUP|webAuthnFlagUV|webAuthnFlagAT) != (webAuthnFlagUP | webAuthnFlagUV | webAuthnFlagAT) {
		return VerifiedRegistration{}, fmt.Errorf("%w: missing UP/UV/AT flags (0x%02x)", ErrWebAuthnInvalid, flags)
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen <= 0 || credIDLen > maxWebAuthnCredIDLen || 55+credIDLen >= len(authData) {
		return VerifiedRegistration{}, fmt.Errorf("%w: invalid credentialId length %d", ErrWebAuthnInvalid, credIDLen)
	}
	credIDBytes := authData[55 : 55+credIDLen]
	credIDB64 := base64.RawURLEncoding.EncodeToString(credIDBytes)
	if reqCred := strings.TrimSpace(req.CredentialID); reqCred != "" && reqCred != credIDB64 {
		return VerifiedRegistration{}, fmt.Errorf("%w: credentialId mismatch", ErrWebAuthnInvalid)
	}

	coseBytes := authData[55+credIDLen:]
	pubKey, err := parseCOSEES256PublicKey(coseBytes)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("%w: %v", ErrWebAuthnInvalid, err)
	}
	der, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return VerifiedRegistration{}, fmt.Errorf("%w: marshal public key: %v", ErrWebAuthnInvalid, err)
	}
	return VerifiedRegistration{
		CredentialID: credIDB64,
		PublicKeyDER: der,
		SignCount:    signCount,
	}, nil
}

// VerifyAssertion verifies a pure-stdlib WebAuthn ES256 (P-256) assertion (zero CBOR required).
func VerifyAssertion(rpID, expectedOrigin, expectedChallenge, expectedCredID string, pubKeyDER []byte, prevSignCount uint32, req AssertionResponse) (uint32, error) {
	if expectedCredID != "" && strings.TrimSpace(req.CredentialID) != expectedCredID {
		return 0, fmt.Errorf("%w: credentialId mismatch", ErrWebAuthnInvalid)
	}
	cdBytes, err := decodeB64URL(req.ClientDataJSON)
	if err != nil {
		return 0, fmt.Errorf("%w: decode clientDataJSON: %v", ErrWebAuthnInvalid, err)
	}
	if err := verifyClientData(cdBytes, "webauthn.get", expectedOrigin, expectedChallenge); err != nil {
		return 0, err
	}
	authData, err := decodeB64URL(req.AuthenticatorData)
	if err != nil {
		return 0, fmt.Errorf("%w: decode authenticatorData: %v", ErrWebAuthnInvalid, err)
	}
	if len(authData) < 37 {
		return 0, fmt.Errorf("%w: authenticatorData too short", ErrWebAuthnInvalid)
	}
	wantRPHash := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(rpID))))
	if subtle.ConstantTimeCompare(authData[0:32], wantRPHash[:]) != 1 {
		return 0, fmt.Errorf("%w: rpIdHash mismatch", ErrWebAuthnInvalid)
	}
	flags := authData[32]
	if flags&(webAuthnFlagUP|webAuthnFlagUV) != (webAuthnFlagUP | webAuthnFlagUV) {
		return 0, fmt.Errorf("%w: biometric/PIN user verification (UP+UV) required (flags=0x%02x)", ErrWebAuthnInvalid, flags)
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])
	if (prevSignCount > 0 || signCount > 0) && signCount <= prevSignCount {
		return 0, ErrSignCountRegression
	}

	sigBytes, err := decodeB64URL(req.Signature)
	if err != nil || len(sigBytes) == 0 {
		return 0, fmt.Errorf("%w: decode signature", ErrWebAuthnInvalid)
	}
	parsedKey, err := x509.ParsePKIXPublicKey(pubKeyDER)
	if err != nil {
		return 0, fmt.Errorf("%w: parse stored public key: %v", ErrWebAuthnInvalid, err)
	}
	ecKey, ok := parsedKey.(*ecdsa.PublicKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return 0, fmt.Errorf("%w: stored key is not ECDSA P-256", ErrWebAuthnInvalid)
	}

	cdHash := sha256.Sum256(cdBytes)
	signed := make([]byte, 0, len(authData)+len(cdHash))
	signed = append(signed, authData...)
	signed = append(signed, cdHash[:]...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(ecKey, digest[:], sigBytes) {
		return 0, fmt.Errorf("%w: invalid ECDSA P-256 signature", ErrWebAuthnInvalid)
	}
	return signCount, nil
}

func verifyClientData(cdBytes []byte, wantType, wantOrigin, wantChallenge string) error {
	var cd webAuthnClientData
	if err := json.Unmarshal(cdBytes, &cd); err != nil {
		return fmt.Errorf("%w: parse clientDataJSON: %v", ErrWebAuthnInvalid, err)
	}
	if cd.Type != wantType {
		return fmt.Errorf("%w: unexpected clientData type %q", ErrWebAuthnInvalid, cd.Type)
	}
	if cd.CrossOrigin {
		return fmt.Errorf("%w: cross-origin webauthn assertion refused", ErrWebAuthnInvalid)
	}
	if !strings.EqualFold(strings.TrimSpace(cd.Origin), strings.TrimSpace(wantOrigin)) {
		return fmt.Errorf("%w: origin %q != expected %q", ErrWebAuthnInvalid, cd.Origin, wantOrigin)
	}
	if len(cd.Challenge) != len(wantChallenge) || subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(wantChallenge)) != 1 {
		return fmt.Errorf("%w: challenge mismatch", ErrWebAuthnInvalid)
	}
	return nil
}

func decodeB64URL(s string) ([]byte, error) {
	clean := strings.TrimRight(strings.TrimSpace(s), "=")
	return base64.RawURLEncoding.DecodeString(clean)
}

// --- Minimal bounds-checked CBOR reader for WebAuthn attestationObject & CTAP2 COSE_Key (ES256 P-256) ---

type cborReader struct {
	data []byte
	pos  int
}

func (r *cborReader) readHead() (major byte, arg uint64, err error) {
	if r.pos >= len(r.data) {
		return 0, 0, fmt.Errorf("cbor unexpected EOF")
	}
	b := r.data[r.pos]
	r.pos++
	major = b >> 5
	ai := b & 0x1f
	switch {
	case ai < 24:
		return major, uint64(ai), nil
	case ai == 24:
		if r.pos+1 > len(r.data) {
			return 0, 0, fmt.Errorf("cbor truncated 1-byte arg")
		}
		v := uint64(r.data[r.pos])
		r.pos++
		return major, v, nil
	case ai == 25:
		if r.pos+2 > len(r.data) {
			return 0, 0, fmt.Errorf("cbor truncated 2-byte arg")
		}
		v := uint64(binary.BigEndian.Uint16(r.data[r.pos : r.pos+2]))
		r.pos += 2
		return major, v, nil
	case ai == 26:
		if r.pos+4 > len(r.data) {
			return 0, 0, fmt.Errorf("cbor truncated 4-byte arg")
		}
		v := uint64(binary.BigEndian.Uint32(r.data[r.pos : r.pos+4]))
		r.pos += 4
		return major, v, nil
	case ai == 27:
		if r.pos+8 > len(r.data) {
			return 0, 0, fmt.Errorf("cbor truncated 8-byte arg")
		}
		v := binary.BigEndian.Uint64(r.data[r.pos : r.pos+8])
		r.pos += 8
		return major, v, nil
	default:
		return 0, 0, fmt.Errorf("cbor unsupported additional info %d", ai)
	}
}

func (r *cborReader) readBytes(n uint64) ([]byte, error) {
	if n > uint64(len(r.data)-r.pos) {
		return nil, fmt.Errorf("cbor byte slice out of bounds")
	}
	out := r.data[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

func (r *cborReader) skipItem(depth int) error {
	if depth > 16 {
		return fmt.Errorf("cbor nesting too deep")
	}
	major, arg, err := r.readHead()
	if err != nil {
		return err
	}
	switch major {
	case 0, 1, 7:
		return nil
	case 2, 3:
		_, err = r.readBytes(arg)
		return err
	case 4:
		if arg > 1024 {
			return fmt.Errorf("cbor array too large")
		}
		for i := uint64(0); i < arg; i++ {
			if err := r.skipItem(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case 5:
		if arg > 1024 {
			return fmt.Errorf("cbor map too large")
		}
		for i := uint64(0); i < arg; i++ {
			if err := r.skipItem(depth + 1); err != nil {
				return err
			}
			if err := r.skipItem(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case 6:
		return r.skipItem(depth + 1)
	default:
		return fmt.Errorf("cbor unsupported major type %d", major)
	}
}

func extractAuthDataFromAttestationCBOR(att []byte) ([]byte, error) {
	r := &cborReader{data: att}
	major, count, err := r.readHead()
	if err != nil {
		return nil, err
	}
	if major != 5 || count > 32 {
		return nil, fmt.Errorf("expected CBOR map in attestationObject")
	}
	for i := uint64(0); i < count; i++ {
		km, kl, err := r.readHead()
		if err != nil {
			return nil, err
		}
		if km != 3 {
			return nil, fmt.Errorf("expected text key in attestationObject map")
		}
		keyBytes, err := r.readBytes(kl)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(keyBytes, []byte("authData")) {
			vm, vl, err := r.readHead()
			if err != nil {
				return nil, err
			}
			if vm != 2 {
				return nil, fmt.Errorf("authData must be CBOR byte string")
			}
			return r.readBytes(vl)
		}
		if err := r.skipItem(0); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("authData not found in attestationObject")
}

// parseCOSEES256PublicKey decodes a CTAP2 COSE_Key CBOR map for EC2 / ES256 (-7) / P-256 (crv=1)
// and validates on-curve coordinates via Go stdlib crypto/ecdh.P256().
func parseCOSEES256PublicKey(cose []byte) (*ecdsa.PublicKey, error) {
	r := &cborReader{data: cose}
	major, count, err := r.readHead()
	if err != nil {
		return nil, fmt.Errorf("parse COSE_Key header: %w", err)
	}
	if major != 5 || count < 5 || count > 16 {
		return nil, fmt.Errorf("expected COSE_Key CBOR map")
	}
	var (
		kty int64
		alg int64
		crv int64
		x   []byte
		y   []byte
	)
	readSignedInt := func() (int64, error) {
		m, a, e := r.readHead()
		if e != nil {
			return 0, e
		}
		if m == 0 {
			return int64(a), nil
		}
		if m == 1 {
			return -1 - int64(a), nil
		}
		return 0, fmt.Errorf("expected CBOR integer, got major %d", m)
	}
	for i := uint64(0); i < count; i++ {
		key, kErr := readSignedInt()
		if kErr != nil {
			return nil, fmt.Errorf("parse COSE_Key key: %w", kErr)
		}
		switch key {
		case 1: // kty
			if kty, err = readSignedInt(); err != nil {
				return nil, err
			}
		case 3: // alg
			if alg, err = readSignedInt(); err != nil {
				return nil, err
			}
		case -1: // crv
			if crv, err = readSignedInt(); err != nil {
				return nil, err
			}
		case -2: // x
			vm, vl, e := r.readHead()
			if e != nil || vm != 2 {
				return nil, fmt.Errorf("COSE x must be byte string")
			}
			if x, err = r.readBytes(vl); err != nil {
				return nil, err
			}
		case -3: // y
			vm, vl, e := r.readHead()
			if e != nil || vm != 2 {
				return nil, fmt.Errorf("COSE y must be byte string")
			}
			if y, err = r.readBytes(vl); err != nil {
				return nil, err
			}
		default:
			if err := r.skipItem(0); err != nil {
				return nil, err
			}
		}
	}
	if kty != 2 || alg != -7 || crv != 1 {
		return nil, fmt.Errorf("unsupported COSE_Key (want EC2/ES256/P-256: kty=2,alg=-7,crv=1; got kty=%d,alg=%d,crv=%d)", kty, alg, crv)
	}
	if len(x) != 32 || len(y) != 32 {
		return nil, fmt.Errorf("invalid P-256 coordinate lengths (%d, %d)", len(x), len(y))
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], x)
	copy(uncompressed[33:65], y)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, fmt.Errorf("P-256 point failed curve validation: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(x),
		Y:     new(big.Int).SetBytes(y),
	}, nil
}

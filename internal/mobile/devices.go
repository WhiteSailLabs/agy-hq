package mobile

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	devicesSchemaVersion  = 1
	maxPairedDevices      = 16
	lastSeenTouchInterval = 5 * time.Minute
	SessionCookieName     = "__Host-hq_mobile"
)

var (
	ErrNoActivePairingTicket = errors.New("no active pairing ticket")
	ErrPairingTicketExpired  = errors.New("pairing ticket expired")
	ErrPairingTicketInvalid  = errors.New("invalid pairing token")
	ErrPairingTicketBurned   = errors.New("pairing ticket burned after too many failed attempts")
	ErrDeviceNotFound        = errors.New("mobile device not found")
	ErrSignCountRegression   = errors.New("authenticator signCount did not advance (possible cloned credential)")
)

// PairingTicket holds a single-use, 5-minute host-TTY pairing bootstrap secret (hashed at rest).
type PairingTicket struct {
	TicketID       string `json:"ticketId"`
	TokenHash      string `json:"tokenHash"`
	DeviceName     string `json:"deviceName"`
	CreatedAt      string `json:"createdAt"`
	ExpiresAt      string `json:"expiresAt"`
	FailedAttempts int    `json:"failedAttempts"`
}

// DeviceRecord stores a paired mobile device's hardware WebAuthn key and revocable session hash.
type DeviceRecord struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	CredentialID       string   `json:"credentialId"` // base64url raw WebAuthn credential ID
	PublicKeyDER       string   `json:"publicKeyDer"` // base64 standard PKIX SPKI DER (ECDSA P-256)
	SignCount          uint32   `json:"signCount"`
	SessionHash        string   `json:"sessionHash"`                  // SHA-256 hex of primary __Host-hq_mobile raw cookie
	ExtraSessionHashes []string `json:"extraSessionHashes,omitempty"` // up to 4 additional browser/PWA jars on the same paired device
	CreatedAt          string   `json:"createdAt"`
	LastSeenAt         string   `json:"lastSeenAt"`
	ExpiresAt          string   `json:"expiresAt"`
	RevokedAt          string   `json:"revokedAt,omitempty"`
}

const maxExtraSessionHashes = 4

// DeviceSummary is the non-secret projection safe for CLI status and Desktop Ops views.
type DeviceSummary struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	CreatedAt  string `json:"createdAt"`
	LastSeenAt string `json:"lastSeenAt"`
	ExpiresAt  string `json:"expiresAt"`
	Revoked    bool   `json:"revoked,omitempty"`
}

// DevicesState is persisted at <vault>/private/mobile/devices.json (0600, RankMobile = 79).
type DevicesState struct {
	SchemaVersion  int            `json:"schemaVersion"`
	CSRFSecret     string         `json:"csrfSecret"`
	PendingPairing *PairingTicket `json:"pendingPairing,omitempty"`
	Devices        []DeviceRecord `json:"devices,omitempty"`
}

// AuditEvent is appended to <vault>/private/mobile/audit.jsonl (0600).
type AuditEvent struct {
	Timestamp  string `json:"timestamp"`
	Action     string `json:"action"`
	DeviceID   string `json:"deviceId,omitempty"`
	DeviceName string `json:"deviceName,omitempty"`
	ProposalID string `json:"proposalId,omitempty"`
	Outcome    string `json:"outcome"`
	Detail     string `json:"detail,omitempty"`
}

// PrivateMobileDir returns `<vaultDir>/private/mobile`.
func PrivateMobileDir(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "mobile")
}

func devicesPath(vaultDir string) string {
	return filepath.Join(PrivateMobileDir(vaultDir), "devices.json")
}

func devicesLockPath(vaultDir string) string {
	return filepath.Join(PrivateMobileDir(vaultDir), ".devices.lock")
}

func auditPath(vaultDir string) string {
	return filepath.Join(PrivateMobileDir(vaultDir), "audit.jsonl")
}

func ensurePrivateMobileDir(vaultDir string) error {
	dir := PrivateMobileDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	gi := filepath.Join(dir, ".gitignore")
	if _, err := os.Stat(gi); os.IsNotExist(err) {
		_ = store.WriteAtomic(gi, []byte("*\n"), 0o600)
	}
	return nil
}

func loadDevicesStateUnlocked(vaultDir string) (DevicesState, error) {
	st := DevicesState{SchemaVersion: devicesSchemaVersion}
	raw, err := os.ReadFile(devicesPath(vaultDir))
	if err != nil {
		if os.IsNotExist(err) {
			st.CSRFSecret = store.RandomHex(32)
			return st, nil
		}
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("parse private/mobile/devices.json: %w", err)
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = devicesSchemaVersion
	}
	if strings.TrimSpace(st.CSRFSecret) == "" {
		st.CSRFSecret = store.RandomHex(32)
	}
	return st, nil
}

func saveDevicesStateUnlocked(vaultDir string, st DevicesState) error {
	if err := ensurePrivateMobileDir(vaultDir); err != nil {
		return err
	}
	st.SchemaVersion = devicesSchemaVersion
	if strings.TrimSpace(st.CSRFSecret) == "" {
		st.CSRFSecret = store.RandomHex(32)
	}
	return store.WriteJSONAtomic(devicesPath(vaultDir), st, 0o600)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func computeSessionCSRF(csrfSecret, sessionHash string) string {
	if csrfSecret == "" || sessionHash == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(csrfSecret))
	mac.Write([]byte("hq-mobile-csrf-v1\x00"))
	mac.Write([]byte(sessionHash))
	return hex.EncodeToString(mac.Sum(nil))
}

// CreatePairingTicket mints a single active 5-minute 256-bit pairing token (replacing any previous unredeemed ticket).
func CreatePairingTicket(vaultDir, deviceName string, now time.Time) (string, PairingTicket, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	name := strings.TrimSpace(deviceName)
	if name == "" {
		name = "Mobile Device"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	if err := ensurePrivateMobileDir(vaultDir); err != nil {
		return "", PairingTicket{}, err
	}
	rawBytes, err := hex.DecodeString(store.RandomHex(32))
	if err != nil {
		return "", PairingTicket{}, err
	}
	rawTok := base64.RawURLEncoding.EncodeToString(rawBytes)
	ticket := PairingTicket{
		TicketID:   "pair-" + store.RandomHex(6),
		TokenHash:  sha256Hex(rawTok),
		DeviceName: name,
		CreatedAt:  now.Format(time.RFC3339),
		ExpiresAt:  now.Add(PairingTicketTTL).Format(time.RFC3339),
	}
	err = store.With(context.Background(), store.RankMobile, devicesLockPath(vaultDir), func(_ context.Context) error {
		st, lErr := loadDevicesStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		st.PendingPairing = &ticket
		return saveDevicesStateUnlocked(vaultDir, st)
	})
	if err != nil {
		return "", PairingTicket{}, err
	}
	_ = AppendAudit(vaultDir, AuditEvent{
		Timestamp:  now.Format(time.RFC3339),
		Action:     "pair_ticket_created",
		DeviceName: name,
		Outcome:    "ok",
		Detail:     ticket.TicketID,
	})
	return rawTok, ticket, nil
}

// VerifyPairingToken validates a pairing token without consuming it; burns the ticket after MaxPairingFailures bad attempts.
func VerifyPairingToken(vaultDir, rawToken string, now time.Time) (PairingTicket, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return PairingTicket{}, ErrPairingTicketInvalid
	}
	var matched PairingTicket
	err := store.With(context.Background(), store.RankMobile, devicesLockPath(vaultDir), func(_ context.Context) error {
		st, lErr := loadDevicesStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		return verifyTicketUnlocked(vaultDir, &st, tok, now, &matched)
	})
	return matched, err
}

func verifyTicketUnlocked(vaultDir string, st *DevicesState, rawToken string, now time.Time, dst *PairingTicket) error {
	if st.PendingPairing == nil {
		return ErrNoActivePairingTicket
	}
	t := st.PendingPairing
	exp, pErr := time.Parse(time.RFC3339, t.ExpiresAt)
	if pErr != nil || now.After(exp) {
		st.PendingPairing = nil
		_ = saveDevicesStateUnlocked(vaultDir, *st)
		return ErrPairingTicketExpired
	}
	candHash := sha256Hex(rawToken)
	if len(candHash) != len(t.TokenHash) || subtle.ConstantTimeCompare([]byte(candHash), []byte(t.TokenHash)) != 1 {
		t.FailedAttempts++
		burned := t.FailedAttempts >= MaxPairingFailures
		if burned {
			st.PendingPairing = nil
		}
		_ = saveDevicesStateUnlocked(vaultDir, *st)
		if burned {
			return ErrPairingTicketBurned
		}
		return ErrPairingTicketInvalid
	}
	if dst != nil {
		*dst = *t
	}
	return nil
}

// CompletePairing atomically verifies & consumes the active pairing ticket, registers the device's WebAuthn key,
// and mints a 256-bit __Host-hq_mobile session cookie token.
func CompletePairing(vaultDir, rawToken, credID string, pubKeyDER []byte, signCount uint32, cfg Config, now time.Time) (string, DeviceRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if strings.TrimSpace(credID) == "" || len(pubKeyDER) == 0 {
		return "", DeviceRecord{}, fmt.Errorf("missing WebAuthn credential")
	}
	maxTTL := cfg.SessionMaxTTL
	if maxTTL <= 0 {
		maxTTL = DefaultSessionMaxTTL
	}
	rawCookie := store.RandomHex(32)
	var created DeviceRecord
	err := store.With(context.Background(), store.RankMobile, devicesLockPath(vaultDir), func(_ context.Context) error {
		st, lErr := loadDevicesStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		var ticket PairingTicket
		if vErr := verifyTicketUnlocked(vaultDir, &st, strings.TrimSpace(rawToken), now, &ticket); vErr != nil {
			return vErr
		}
		st.PendingPairing = nil
		dev := DeviceRecord{
			ID:           "mob-" + store.RandomHex(6),
			Name:         ticket.DeviceName,
			CredentialID: strings.TrimSpace(credID),
			PublicKeyDER: base64.StdEncoding.EncodeToString(pubKeyDER),
			SignCount:    signCount,
			SessionHash:  sha256Hex(rawCookie),
			CreatedAt:    now.Format(time.RFC3339),
			LastSeenAt:   now.Format(time.RFC3339),
			ExpiresAt:    now.Add(maxTTL).Format(time.RFC3339),
		}
		// Keep active + recent devices bounded.
		var kept []DeviceRecord
		for _, existing := range st.Devices {
			if existing.RevokedAt != "" {
				continue
			}
			kept = append(kept, existing)
		}
		if len(kept) >= maxPairedDevices {
			kept = kept[len(kept)-(maxPairedDevices-1):]
		}
		st.Devices = append(kept, dev)
		created = dev
		return saveDevicesStateUnlocked(vaultDir, st)
	})
	if err != nil {
		return "", DeviceRecord{}, err
	}
	_ = AppendAudit(vaultDir, AuditEvent{
		Timestamp:  now.Format(time.RFC3339),
		Action:     "pair_completed",
		DeviceID:   created.ID,
		DeviceName: created.Name,
		Outcome:    "ok",
	})
	return rawCookie, created, nil
}

// AuthenticateSession validates a raw __Host-hq_mobile cookie token against devices.json,
// enforcing revocation, 30d max TTL, and 7d sliding idle expiry, and returns the device + session-bound CSRF token.
func AuthenticateSession(vaultDir, rawCookie string, cfg Config, now time.Time) (DeviceRecord, string, bool) {
	tok := strings.TrimSpace(rawCookie)
	if len(tok) < 32 {
		return DeviceRecord{}, "", false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	idleTTL := cfg.SessionIdleTTL
	if idleTTL <= 0 {
		idleTTL = DefaultSessionIdleTTL
	}
	candHash := sha256Hex(tok)

	st, err := loadDevicesStateUnlocked(vaultDir)
	if err != nil || len(st.Devices) == 0 {
		return DeviceRecord{}, "", false
	}
	var matched *DeviceRecord
	var matchedHash string
	for i := range st.Devices {
		d := &st.Devices[i]
		if d.RevokedAt != "" {
			continue
		}
		if len(d.SessionHash) == len(candHash) && subtle.ConstantTimeCompare([]byte(d.SessionHash), []byte(candHash)) == 1 {
			matched = d
			matchedHash = d.SessionHash
			break
		}
		for _, eh := range d.ExtraSessionHashes {
			if len(eh) == len(candHash) && subtle.ConstantTimeCompare([]byte(eh), []byte(candHash)) == 1 {
				matched = d
				matchedHash = eh
				break
			}
		}
		if matched != nil {
			break
		}
	}
	if matched == nil {
		return DeviceRecord{}, "", false
	}
	exp, err := time.Parse(time.RFC3339, matched.ExpiresAt)
	if err != nil || now.After(exp) {
		return DeviceRecord{}, "", false
	}
	lastSeen, err := time.Parse(time.RFC3339, matched.LastSeenAt)
	if err != nil || now.After(lastSeen.Add(idleTTL)) {
		return DeviceRecord{}, "", false
	}
	dev := *matched
	csrf := computeSessionCSRF(st.CSRFSecret, matchedHash)

	// Throttled LastSeenAt refresh so active phones slide their 7d idle window without writing on every poll.
	if now.Sub(lastSeen) >= lastSeenTouchInterval {
		_ = store.With(context.Background(), store.RankMobile, devicesLockPath(vaultDir), func(_ context.Context) error {
			cur, lErr := loadDevicesStateUnlocked(vaultDir)
			if lErr != nil {
				return lErr
			}
			for i := range cur.Devices {
				if cur.Devices[i].ID == dev.ID && cur.Devices[i].RevokedAt == "" {
					cur.Devices[i].LastSeenAt = now.Format(time.RFC3339)
					return saveDevicesStateUnlocked(vaultDir, cur)
				}
			}
			return nil
		})
	}
	return dev, csrf, true
}

// VerifySessionCSRF compares a candidate X-HQ-CSRF-Token header against the session-bound HMAC token in constant time.
func VerifySessionCSRF(expected, candidate string) bool {
	e := strings.TrimSpace(expected)
	c := strings.TrimSpace(candidate)
	if e == "" || len(e) != len(c) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(e), []byte(c)) == 1
}

// LookupActiveDeviceByCredentialID finds an enrolled, non-revoked, non-expired device matching credentialID.
// Used for Passkey re-login (e.g., when opening the Home Screen PWA or another browser on an already-paired phone).
func LookupActiveDeviceByCredentialID(vaultDir, credentialID string, now time.Time) (DeviceRecord, bool) {
	cid := strings.TrimSpace(credentialID)
	if cid == "" {
		return DeviceRecord{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	st, err := loadDevicesStateUnlocked(vaultDir)
	if err != nil || len(st.Devices) == 0 {
		return DeviceRecord{}, false
	}
	for _, d := range st.Devices {
		if d.RevokedAt != "" || len(d.CredentialID) != len(cid) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(d.CredentialID), []byte(cid)) != 1 {
			continue
		}
		exp, pErr := time.Parse(time.RFC3339, d.ExpiresAt)
		if pErr != nil || now.After(exp) {
			return DeviceRecord{}, false
		}
		return d, true
	}
	return DeviceRecord{}, false
}

// RefreshDeviceSession mints a fresh __Host-hq_mobile session cookie for an already-paired device after
// verified WebAuthn Passkey re-authentication, preserving up to 4 prior browser/PWA cookie jars on that device.
func RefreshDeviceSession(vaultDir, deviceID string, newSignCount uint32, now time.Time) (string, DeviceRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	rawCookie := store.RandomHex(32)
	newHash := sha256Hex(rawCookie)
	var updated DeviceRecord
	err := store.With(context.Background(), store.RankMobile, devicesLockPath(vaultDir), func(_ context.Context) error {
		st, lErr := loadDevicesStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		for i := range st.Devices {
			d := &st.Devices[i]
			if d.ID != deviceID || d.RevokedAt != "" {
				continue
			}
			exp, pErr := time.Parse(time.RFC3339, d.ExpiresAt)
			if pErr != nil || now.After(exp) {
				return ErrDeviceNotFound
			}
			prev := d.SignCount
			if (prev > 0 || newSignCount > 0) && newSignCount <= prev {
				return ErrSignCountRegression
			}
			if d.SessionHash != "" && d.SessionHash != newHash {
				nextExtra := make([]string, 0, maxExtraSessionHashes)
				nextExtra = append(nextExtra, d.SessionHash)
				for _, eh := range d.ExtraSessionHashes {
					if eh != "" && eh != d.SessionHash && eh != newHash && len(nextExtra) < maxExtraSessionHashes {
						nextExtra = append(nextExtra, eh)
					}
				}
				d.ExtraSessionHashes = nextExtra
			}
			d.SessionHash = newHash
			d.SignCount = newSignCount
			d.LastSeenAt = now.Format(time.RFC3339)
			updated = *d
			return saveDevicesStateUnlocked(vaultDir, st)
		}
		return ErrDeviceNotFound
	})
	if err != nil {
		return "", DeviceRecord{}, err
	}
	_ = AppendAudit(vaultDir, AuditEvent{
		Timestamp:  now.Format(time.RFC3339),
		Action:     "device_passkey_login",
		DeviceID:   updated.ID,
		DeviceName: updated.Name,
		Outcome:    "ok",
	})
	return rawCookie, updated, nil
}

// RecordAssertionSignCount atomically verifies monotonic WebAuthn signCount and persists the updated counter.
func RecordAssertionSignCount(vaultDir, deviceID string, newCount uint32, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	return store.With(context.Background(), store.RankMobile, devicesLockPath(vaultDir), func(_ context.Context) error {
		st, err := loadDevicesStateUnlocked(vaultDir)
		if err != nil {
			return err
		}
		for i := range st.Devices {
			if st.Devices[i].ID != deviceID || st.Devices[i].RevokedAt != "" {
				continue
			}
			prev := st.Devices[i].SignCount
			if (prev > 0 || newCount > 0) && newCount <= prev {
				return ErrSignCountRegression
			}
			st.Devices[i].SignCount = newCount
			st.Devices[i].LastSeenAt = now.Format(time.RFC3339)
			return saveDevicesStateUnlocked(vaultDir, st)
		}
		return ErrDeviceNotFound
	})
}

// ListDeviceSummaries returns non-secret summaries of paired devices for CLI and Desktop Ops UI.
func ListDeviceSummaries(vaultDir string, now time.Time) ([]DeviceSummary, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	st, err := loadDevicesStateUnlocked(vaultDir)
	if err != nil {
		return nil, err
	}
	out := make([]DeviceSummary, 0, len(st.Devices))
	for _, d := range st.Devices {
		if d.RevokedAt != "" {
			continue
		}
		out = append(out, DeviceSummary{
			ID:         d.ID,
			Name:       d.Name,
			CreatedAt:  d.CreatedAt,
			LastSeenAt: d.LastSeenAt,
			ExpiresAt:  d.ExpiresAt,
		})
	}
	return out, nil
}

// RevokeDevice revokes a single paired device by ID immediately.
func RevokeDevice(vaultDir, deviceID string, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	id := strings.TrimSpace(deviceID)
	if id == "" {
		return false, ErrDeviceNotFound
	}
	found := false
	err := store.With(context.Background(), store.RankMobile, devicesLockPath(vaultDir), func(_ context.Context) error {
		st, lErr := loadDevicesStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		for i := range st.Devices {
			if st.Devices[i].ID == id && st.Devices[i].RevokedAt == "" {
				st.Devices[i].RevokedAt = now.Format(time.RFC3339)
				st.Devices[i].SessionHash = ""
				st.Devices[i].ExtraSessionHashes = nil
				found = true
				break
			}
		}
		if !found {
			return nil
		}
		return saveDevicesStateUnlocked(vaultDir, st)
	})
	if err == nil && found {
		_ = AppendAudit(vaultDir, AuditEvent{
			Timestamp: now.Format(time.RFC3339),
			Action:    "device_revoked",
			DeviceID:  id,
			Outcome:   "ok",
		})
	}
	return found, err
}

// RevokeAllDevices revokes all paired devices, clears any pending pairing ticket, and rotates CSRFSecret.
func RevokeAllDevices(vaultDir string, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	revoked := 0
	err := store.With(context.Background(), store.RankMobile, devicesLockPath(vaultDir), func(_ context.Context) error {
		st, lErr := loadDevicesStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		for i := range st.Devices {
			if st.Devices[i].RevokedAt == "" {
				st.Devices[i].RevokedAt = now.Format(time.RFC3339)
				st.Devices[i].SessionHash = ""
				st.Devices[i].ExtraSessionHashes = nil
				revoked++
			}
		}
		st.PendingPairing = nil
		st.CSRFSecret = store.RandomHex(32)
		return saveDevicesStateUnlocked(vaultDir, st)
	})
	if err == nil {
		_ = AppendAudit(vaultDir, AuditEvent{
			Timestamp: now.Format(time.RFC3339),
			Action:    "revoke_all",
			Outcome:   "ok",
			Detail:    fmt.Sprintf("revoked=%d", revoked),
		})
	}
	return revoked, err
}

// AppendAudit records a mobile security event in `<vault>/private/mobile/audit.jsonl` (0600).
func AppendAudit(vaultDir string, ev AuditEvent) error {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	if err := ensurePrivateMobileDir(vaultDir); err != nil {
		return err
	}
	if strings.TrimSpace(ev.Timestamp) == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(auditPath(vaultDir), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

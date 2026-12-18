package taint

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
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
	maxBriefReaderTokens  = 32
	maxReaderTokens       = 64
	defaultBriefReaderTTL = 20 * time.Minute
	defaultReaderTokenTTL = 10 * time.Minute
)

// BriefReaderTokenRecord persists one per-(connector, account) Morning Brief child reader batch token
// at `<vault>/private/taint/brief_reader_tokens.json` (`0600`, `RankTaint = 70`).
// Consumed entries retain ConsumedAt until expiry or brief.Commit so HasActiveBriefReaderIssuer
// continues protecting the synthesizer even when 0 brief_rollup rows were leased (RFC-0040 §3.3, R3-D7).
type BriefReaderTokenRecord struct {
	TokenHash    string   `json:"tokenHash"`
	IssuerConvID string   `json:"issuerConvId"`
	Connector    string   `json:"connector"`
	Account      string   `json:"account"`
	ThreadIDs    []string `json:"threadIds"`
	CreatedAt    string   `json:"createdAt"`
	ExpiresAt    string   `json:"expiresAt"`
	ConsumedAt   string   `json:"consumedAt,omitempty"`
}

// ReaderTokenRecord persists one single-use, 10-minute, target-scoped offline/503 reader token
// at `<vault>/private/taint/reader_tokens.json` (`0600`, `RankTaint = 70`).
type ReaderTokenRecord struct {
	TokenHash  string `json:"tokenHash"`
	TargetKind string `json:"targetKind"` // item | call | gchat
	TargetKey  string `json:"targetKey"`  // thread:<conn>:<24-hex> | gchat:<24-hex> | call:<id>
	ItemID     string `json:"itemId,omitempty"`
	CreatedAt  string `json:"createdAt"`
	ExpiresAt  string `json:"expiresAt"`
}

func briefReaderTokensPath(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "taint", "brief_reader_tokens.json")
}

func readerTokensPath(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "taint", "reader_tokens.json")
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func tokenHashEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func loadBriefReaderTokensUnlocked(vaultDir string) ([]BriefReaderTokenRecord, error) {
	raw, err := os.ReadFile(briefReaderTokensPath(vaultDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var list []BriefReaderTokenRecord
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func pruneExpiredBriefTokens(list []BriefReaderTokenRecord, now time.Time) []BriefReaderTokenRecord {
	var out []BriefReaderTokenRecord
	for _, r := range list {
		exp, err := time.Parse(time.RFC3339, r.ExpiresAt)
		if err == nil && now.Before(exp) {
			out = append(out, r)
		}
	}
	if len(out) > maxBriefReaderTokens {
		// Evict oldest unconsumed/consumed? Keep newest maxBriefReaderTokens.
		out = out[len(out)-maxBriefReaderTokens:]
	}
	return out
}

func ensurePrivateTaintDir(vaultDir string) error {
	dir := filepath.Join(vaultDir, "private", "taint")
	if st, err := os.Lstat(dir); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("taint: refusing symlinked dir %s", dir)
	}
	return os.MkdirAll(dir, 0o700)
}

// MintBriefReaderToken persists a hashed, single-use per-batch Morning Brief reader token.
func MintBriefReaderToken(vaultDir, issuerConvID, conn, acct string, threadIDs []string, ttl time.Duration, now time.Time) (string, string, error) {
	issuerConvID = strings.TrimSpace(issuerConvID)
	conn = strings.ToLower(strings.TrimSpace(conn))
	acct = strings.TrimSpace(acct)
	if vaultDir == "" || issuerConvID == "" || conn == "" || len(threadIDs) == 0 {
		return "", "", errors.New("taint: vaultDir, issuerConvID, connector, and threadIDs are required")
	}
	if acct == "" {
		acct = "default"
	}
	if ttl <= 0 {
		ttl = defaultBriefReaderTTL
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var normIDs []string
	seen := make(map[string]bool)
	for _, raw := range threadIDs {
		nk := NormThreadKey(conn, raw)
		if nk != "" && !seen[nk] {
			seen[nk] = true
			normIDs = append(normIDs, nk)
		}
	}
	if len(normIDs) == 0 {
		return "", "", errors.New("taint: no valid thread IDs for brief reader token")
	}
	rawTok := "brt_" + store.RandomHex(24)
	expStr := now.UTC().Add(ttl).Format(time.RFC3339)
	err := store.With(context.Background(), store.RankTaint, taintLockPath(vaultDir), func(_ context.Context) error {
		if err := ensurePrivateTaintDir(vaultDir); err != nil {
			return err
		}
		list, err := loadBriefReaderTokensUnlocked(vaultDir)
		if err != nil {
			list = nil
		}
		list = pruneExpiredBriefTokens(list, now)
		list = append(list, BriefReaderTokenRecord{
			TokenHash:    hashToken(rawTok),
			IssuerConvID: issuerConvID,
			Connector:    conn,
			Account:      acct,
			ThreadIDs:    normIDs,
			CreatedAt:    now.UTC().Format(time.RFC3339),
			ExpiresAt:    expStr,
		})
		if len(list) > maxBriefReaderTokens {
			list = list[len(list)-maxBriefReaderTokens:]
		}
		data, mErr := json.MarshalIndent(list, "", "  ")
		if mErr != nil {
			return mErr
		}
		return store.WriteAtomic(briefReaderTokensPath(vaultDir), append(data, '\n'), 0o600)
	})
	if err != nil {
		return "", "", err
	}
	return rawTok, expStr, nil
}

// ConsumeBriefReaderToken validates and marks consumed (retaining ConsumedAt until expiry/revoke)
// a per-batch Morning Brief reader token under `RankTaint = 70`.
func ConsumeBriefReaderToken(vaultDir, rawToken, callerConvID, conn, acct string, requestedIDs []string, now time.Time) (BriefReaderTokenRecord, error) {
	rawToken = strings.TrimSpace(rawToken)
	callerConvID = strings.TrimSpace(callerConvID)
	conn = strings.ToLower(strings.TrimSpace(conn))
	acct = strings.TrimSpace(acct)
	if rawToken == "" || callerConvID == "" || conn == "" || len(requestedIDs) == 0 {
		return BriefReaderTokenRecord{}, errors.New("invalid brief-reader-token request")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	wantHash := hashToken(rawToken)
	var matched BriefReaderTokenRecord
	err := store.With(context.Background(), store.RankTaint, taintLockPath(vaultDir), func(_ context.Context) error {
		list, err := loadBriefReaderTokensUnlocked(vaultDir)
		if err != nil {
			return err
		}
		list = pruneExpiredBriefTokens(list, now)
		idx := -1
		for i := range list {
			if tokenHashEqual(list[i].TokenHash, wantHash) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return errors.New("brief-reader-token is invalid or expired")
		}
		rec := &list[idx]
		if rec.ConsumedAt != "" {
			return errors.New("brief-reader-token has already been consumed")
		}
		if strings.EqualFold(rec.IssuerConvID, callerConvID) {
			return errors.New("brief-reader-token cannot be consumed by its issuing synthesizer session")
		}
		if !strings.EqualFold(rec.Connector, conn) || !strings.EqualFold(rec.Account, acct) {
			return fmt.Errorf("brief-reader-token is scoped to %s:%s, not %s:%s", rec.Connector, rec.Account, conn, acct)
		}
		allowed := make(map[string]bool, len(rec.ThreadIDs))
		for _, id := range rec.ThreadIDs {
			allowed[NormThreadKey(conn, id)] = true
		}
		for _, req := range requestedIDs {
			nk := NormThreadKey(conn, req)
			if nk == "" || !allowed[nk] {
				return fmt.Errorf("requested thread %q is outside brief-reader-token batch", req)
			}
		}
		rec.ConsumedAt = now.UTC().Format(time.RFC3339)
		matched = *rec
		data, mErr := json.MarshalIndent(list, "", "  ")
		if mErr != nil {
			return mErr
		}
		return store.WriteAtomic(briefReaderTokensPath(vaultDir), append(data, '\n'), 0o600)
	})
	return matched, err
}

// RevokeBriefReaderTokens removes all brief reader tokens issued by issuerConvID (and any expired tokens).
func RevokeBriefReaderTokens(vaultDir, issuerConvID string, now time.Time) error {
	issuerConvID = strings.TrimSpace(issuerConvID)
	if vaultDir == "" || issuerConvID == "" {
		return nil
	}
	if _, err := os.Stat(briefReaderTokensPath(vaultDir)); os.IsNotExist(err) {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return store.With(context.Background(), store.RankTaint, taintLockPath(vaultDir), func(_ context.Context) error {
		list, err := loadBriefReaderTokensUnlocked(vaultDir)
		if err != nil {
			return nil
		}
		list = pruneExpiredBriefTokens(list, now)
		kept := list[:0]
		for _, r := range list {
			if strings.EqualFold(r.IssuerConvID, issuerConvID) {
				continue
			}
			kept = append(kept, r)
		}
		data, mErr := json.MarshalIndent(kept, "", "  ")
		if mErr != nil {
			return mErr
		}
		return store.WriteAtomic(briefReaderTokensPath(vaultDir), append(data, '\n'), 0o600)
	})
}

// HasActiveBriefReaderIssuer reports whether convID issued any still-unexpired brief reader token
// (consumed or unconsumed), closing the 0-brief_rollup gap where HasActiveBriefLease is false.
func HasActiveBriefReaderIssuer(vaultDir, convID string, now time.Time) bool {
	convID = strings.TrimSpace(convID)
	if vaultDir == "" || convID == "" {
		return false
	}
	list, err := loadBriefReaderTokensUnlocked(vaultDir)
	if err != nil || len(list) == 0 {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, r := range list {
		if !strings.EqualFold(r.IssuerConvID, convID) {
			continue
		}
		if exp, pErr := time.Parse(time.RFC3339, r.ExpiresAt); pErr == nil && now.Before(exp) {
			return true
		}
	}
	return false
}

func loadReaderTokensUnlocked(vaultDir string) ([]ReaderTokenRecord, error) {
	raw, err := os.ReadFile(readerTokensPath(vaultDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var list []ReaderTokenRecord
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// MintReaderToken creates a single-use, 10-minute, target-scoped `--reader-token` under `RankTaint = 70`.
func MintReaderToken(vaultDir, targetKind, targetKey, itemID string, now time.Time) (string, string, error) {
	targetKind = strings.ToLower(strings.TrimSpace(targetKind))
	targetKey = strings.TrimSpace(targetKey)
	if vaultDir == "" || targetKind == "" || targetKey == "" {
		return "", "", errors.New("taint: vaultDir, targetKind, and targetKey are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rawTok := "rtk_" + store.RandomHex(24)
	expStr := now.UTC().Add(defaultReaderTokenTTL).Format(time.RFC3339)
	err := store.With(context.Background(), store.RankTaint, taintLockPath(vaultDir), func(_ context.Context) error {
		if err := ensurePrivateTaintDir(vaultDir); err != nil {
			return err
		}
		list, _ := loadReaderTokensUnlocked(vaultDir)
		var kept []ReaderTokenRecord
		for _, r := range list {
			if exp, pErr := time.Parse(time.RFC3339, r.ExpiresAt); pErr == nil && now.Before(exp) {
				kept = append(kept, r)
			}
		}
		kept = append(kept, ReaderTokenRecord{
			TokenHash:  hashToken(rawTok),
			TargetKind: targetKind,
			TargetKey:  targetKey,
			ItemID:     strings.TrimSpace(itemID),
			CreatedAt:  now.UTC().Format(time.RFC3339),
			ExpiresAt:  expStr,
		})
		if len(kept) > maxReaderTokens {
			kept = kept[len(kept)-maxReaderTokens:]
		}
		data, mErr := json.MarshalIndent(kept, "", "  ")
		if mErr != nil {
			return mErr
		}
		return store.WriteAtomic(readerTokensPath(vaultDir), append(data, '\n'), 0o600)
	})
	if err != nil {
		return "", "", err
	}
	return rawTok, expStr, nil
}

// ConsumeReaderToken atomically validates exact target match and removes a single-use `--reader-token`.
func ConsumeReaderToken(vaultDir, rawToken, expectedTargetKey string, now time.Time) (ReaderTokenRecord, error) {
	rawToken = strings.TrimSpace(rawToken)
	expectedTargetKey = strings.TrimSpace(expectedTargetKey)
	if rawToken == "" || expectedTargetKey == "" {
		return ReaderTokenRecord{}, errors.New("reader-token and target key are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	wantHash := hashToken(rawToken)
	var matched ReaderTokenRecord
	err := store.With(context.Background(), store.RankTaint, taintLockPath(vaultDir), func(_ context.Context) error {
		list, err := loadReaderTokensUnlocked(vaultDir)
		if err != nil {
			return err
		}
		var kept []ReaderTokenRecord
		found := false
		for _, r := range list {
			exp, pErr := time.Parse(time.RFC3339, r.ExpiresAt)
			if pErr != nil || !now.Before(exp) {
				continue
			}
			if !found && tokenHashEqual(r.TokenHash, wantHash) {
				if r.TargetKey != expectedTargetKey {
					return fmt.Errorf("reader-token target mismatch (scoped to %s, got %s)", r.TargetKind, expectedTargetKey)
				}
				matched = r
				found = true
				continue
			}
			kept = append(kept, r)
		}
		if !found {
			return errors.New("reader-token is invalid or expired")
		}
		data, mErr := json.MarshalIndent(kept, "", "  ")
		if mErr != nil {
			return mErr
		}
		return store.WriteAtomic(readerTokensPath(vaultDir), append(data, '\n'), 0o600)
	})
	return matched, err
}

package watcher

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

const (
	pollAuditRetention = 7 * 24 * time.Hour
	snapshotRetention  = 7 * 24 * time.Hour
	maxPollSnapshots   = 20
)

var (
	rateLimitCooldowns   = []time.Duration{15 * time.Minute, 30 * time.Minute, 60 * time.Minute}
	authExpiredCooldowns = []time.Duration{30 * time.Minute, 60 * time.Minute}
	transientCooldowns   = []time.Duration{2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}
	reSafeMetaKey        = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	reSnapshotSlug       = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// ScopeCooldown tracks per-view or per-room escalating backoff windows inside AccountWatchState.
type ScopeCooldown struct {
	ErrorCode     string `json:"error_code"`
	Streak        int    `json:"streak"`
	CooldownUntil string `json:"cooldown_until"`
	LastError     string `json:"last_error,omitempty"`
}

// ComputeCooldown returns the escalating backoff duration for a 1-indexed consecutive failure streak.
func ComputeCooldown(errCode string, streak int) time.Duration {
	if streak < 1 {
		streak = 1
	}
	var ladder []time.Duration
	switch strings.ToLower(strings.TrimSpace(errCode)) {
	case "rate_limited":
		ladder = rateLimitCooldowns
	case "auth_expired":
		ladder = authExpiredCooldowns
	default:
		ladder = transientCooldowns
	}
	idx := streak - 1
	if idx >= len(ladder) {
		idx = len(ladder) - 1
	}
	return ladder[idx]
}

// IsCoolingDown parses an RFC3339 cooldown timestamp and reports whether it is still in the future.
func IsCoolingDown(until string, now time.Time) (time.Time, bool) {
	until = strings.TrimSpace(until)
	if until == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, until)
	if err != nil {
		return time.Time{}, false
	}
	return t, now.Before(t)
}

func loadExcludePatterns(vaultDir string) []string {
	raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return nil
	}
	items := yamlmini.ExtractSectionStringList(string(raw), "watcher", "exclude_patterns")
	patterns := make([]string, 0, len(items))
	for _, item := range items {
		if s := strings.ToLower(strings.TrimSpace(item)); s != "" {
			patterns = append(patterns, s)
		}
	}
	return patterns
}

func matchesExcludePatterns(item connector.NormalizedItem, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	haystack := strings.ToLower(strings.Join([]string{
		item.Sender,
		item.SubjectOrRoom,
		item.ThreadKey,
		item.Permalink,
	}, " "))
	for _, pat := range patterns {
		if pat != "" && strings.Contains(haystack, pat) {
			return true
		}
	}
	return false
}

func hashPollItems(items []connector.NormalizedItem) string {
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, strings.TrimSpace(it.ItemID)+"|"+strings.TrimSpace(it.ThreadKey)+"|"+strings.TrimSpace(it.Timestamp))
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return hex.EncodeToString(sum[:16])
}

// FormatTruncationBanner builds a canonical explicit truncation notice for watcher, brief, and SessionStart.
func FormatTruncationBanner(shown, totalPlus int, scope, reason string) string {
	if totalPlus < shown {
		totalPlus = shown
	}
	scope = strings.TrimSpace(scope)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "more items available"
	}
	if scope == "" {
		return fmt.Sprintf("[TRUNCATED: showing %d of %d+ items (%s)]", shown, totalPlus, reason)
	}
	return fmt.Sprintf("[TRUNCATED: showing %d of %d+ items on %s (%s)]", shown, totalPlus, scope, reason)
}

// CollectTruncationBanners reads persisted watcher state and returns active truncation banners
// (fast-path returns nil with zero lock acquisitions when state.json does not exist).
func CollectTruncationBanners(vaultDir string) []string {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	if _, err := os.Stat(statePath(vaultDir)); err != nil {
		return nil
	}
	st, err := LoadState(context.Background(), vaultDir)
	if err != nil {
		return nil
	}
	return TruncationBannersFromState(st)
}

// TruncationBannersFromState extracts sorted explicit truncation notices from an already-loaded State.
func TruncationBannersFromState(st State) []string {
	keys := make([]string, 0, len(st.Accounts))
	for k := range st.Accounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		acc := st.Accounts[k]
		if b := strings.TrimSpace(acc.TruncatedBanner); b != "" {
			out = append(out, b)
		} else if acc.Truncated {
			out = append(out, FormatTruncationBanner(0, 0, k, "poll truncated"))
		}
	}
	return out
}

func snapshotsDir(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "watch_stage", "snapshots")
}

// PersistPollSnapshot writes the full unclipped poll item list under `<vault>/private/watch_stage/snapshots/`
// (`0700`/`0600`) when a poll is truncated or partially degraded, pruning older snapshots beyond retention/cap.
func PersistPollSnapshot(vaultDir, connID, acct string, items []connector.NormalizedItem, now time.Time) (string, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return "", fmt.Errorf("vaultDir is required")
	}
	dir := snapshotsDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	safeConn := reSnapshotSlug.ReplaceAllString(strings.TrimSpace(connID), "_")
	safeAcct := reSnapshotSlug.ReplaceAllString(strings.TrimSpace(acct), "_")
	name := fmt.Sprintf("%s-%s-%s.json", safeConn, safeAcct, now.UTC().Format("20060102T150405.000000000Z"))
	payload := struct {
		CapturedAt string                     `json:"captured_at"`
		Connector  string                     `json:"connector"`
		Account    string                     `json:"account"`
		ItemCount  int                        `json:"item_count"`
		Items      []connector.NormalizedItem `json:"items"`
	}{
		CapturedAt: now.UTC().Format(time.RFC3339),
		Connector:  connID,
		Account:    acct,
		ItemCount:  len(items),
		Items:      items,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	target := filepath.Join(dir, name)
	if err := store.WriteAtomic(target, append(raw, '\n'), 0o600); err != nil {
		return "", err
	}
	prunePollSnapshots(dir, now)
	return target, nil
}

func prunePollSnapshots(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type fileRec struct {
		path    string
		modTime time.Time
	}
	cutoff := now.Add(-snapshotRetention)
	var kept []fileRec
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(p)
			continue
		}
		kept = append(kept, fileRec{path: p, modTime: info.ModTime()})
	}
	if len(kept) <= maxPollSnapshots {
		return
	}
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].modTime.Equal(kept[j].modTime) {
			return kept[i].path < kept[j].path
		}
		return kept[i].modTime.Before(kept[j].modTime)
	})
	for i := 0; i < len(kept)-maxPollSnapshots; i++ {
		_ = os.Remove(kept[i].path)
	}
}

// PollAuditEntry records one non-secret poll outcome row in `<vault>/memory/watcher/poll_audit.jsonl`.
type PollAuditEntry struct {
	Timestamp       string            `json:"timestamp"`
	Connector       string            `json:"connector"`
	Account         string            `json:"account"`
	Status          string            `json:"status"`
	ErrorCode       string            `json:"error_code,omitempty"`
	ErrorMessage    string            `json:"error_message,omitempty"`
	PolledItems     int               `json:"polled_items"`
	EnqueuedItems   int               `json:"enqueued_items"`
	RollupItems     int               `json:"rollup_items,omitempty"`
	ExcludedItems   int               `json:"excluded_items,omitempty"`
	LongThreadKeys  int               `json:"long_thread_keys,omitempty"`
	Truncated       bool              `json:"truncated,omitempty"`
	PartialFailure  bool              `json:"partial_failure,omitempty"`
	CursorPreserved bool              `json:"cursor_preserved,omitempty"`
	CooldownUntil   string            `json:"cooldown_until,omitempty"`
	DegradedScopes  map[string]string `json:"degraded_scopes,omitempty"`
	SnapshotPath    string            `json:"snapshot_path,omitempty"`
}

func pollAuditPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "watcher", "poll_audit.jsonl")
}

func readPollAuditUnlocked(vaultDir string, now time.Time) []PollAuditEntry {
	raw, err := os.ReadFile(pollAuditPath(vaultDir))
	if err != nil {
		return nil
	}
	cutoff := now.Add(-pollAuditRetention)
	var out []PollAuditEntry
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 16*1024), 512*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e PollAuditEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		if ts, tErr := time.Parse(time.RFC3339, e.Timestamp); tErr == nil && ts.Before(cutoff) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func appendPollAuditUnlocked(vaultDir string, additions []PollAuditEntry, now time.Time) error {
	if len(additions) == 0 || strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	existing := readPollAuditUnlocked(vaultDir, now)
	existing = append(existing, additions...)
	if len(existing) > 2000 {
		existing = existing[len(existing)-2000:]
	}
	var buf bytes.Buffer
	for _, e := range existing {
		b, err := json.Marshal(e)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	p := pollAuditPath(vaultDir)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return store.WriteAtomic(p, buf.Bytes(), 0o600)
}

// ReadPollAudit returns the most recent rolling-7d watcher poll audit rows (newest last).
func ReadPollAudit(ctx context.Context, vaultDir string, limit int, now time.Time) ([]PollAuditEntry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	var entries []PollAuditEntry
	err := store.With(ctx, store.RankWatcher, stateLockPath(vaultDir), func(_ context.Context) error {
		entries = readPollAuditUnlocked(vaultDir, now)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	return entries, nil
}

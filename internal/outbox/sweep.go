package outbox

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var reValidSweepTS = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}(?:\.[0-9]+)?Z$`)

// SweepEntry records one row expired by `Sweep` so `UndoSweep` can restore its prior status.
type SweepEntry struct {
	ID         string `json:"id"`
	PrevStatus string `json:"prevStatus"`
	Reason     string `json:"reason"`
}

// SweepReport summarizes a dry-run or applied Phase 4 reversible outbox sweep (RFC-0039 §8.5).
type SweepReport struct {
	Timestamp   string         `json:"timestamp"`
	Applied     bool           `json:"applied"`
	Total       int            `json:"total"`
	ByReason    map[string]int `json:"byReason"`
	BackupPath  string         `json:"backupPath,omitempty"`
	JournalPath string         `json:"journalPath,omitempty"`
}

func sweepsDir(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "outbox", "sweeps")
}

// Sweep evaluates or applies a reversible sweep expiring the caller-supplied `eligible` item IDs
// (`id -> reason`). When `apply` is false, zero filesystem writes are performed.
// When `apply` is true, `items.jsonl` is copied to a `0600` backup under `memory/outbox/sweeps/<ts>.items.bak`,
// eligible open rows transition to `StatusExpired` with `AutoClosedAt`/`AutoClosedReason`/`PrevStatus`,
// and a JSONL journal `memory/outbox/sweeps/<ts>.jsonl` is written under `RankOutbox = 60`.
func Sweep(vaultDir string, eligible map[string]string, apply bool, now time.Time) (SweepReport, error) {
	if now.IsZero() {
		now = time.Now()
	}
	nowUTC := now.UTC()
	ts := nowUTC.Format("20060102T150405Z")
	rep := SweepReport{
		Timestamp: ts,
		Applied:   apply,
		ByReason:  make(map[string]int),
	}
	if len(eligible) == 0 {
		return rep, nil
	}

	nowStr := nowUTC.Format(time.RFC3339)
	run := func() error {
		items, err := LoadAllUnlocked(vaultDir)
		if err != nil {
			return err
		}
		var entries []SweepEntry
		var indices []int
		for i := range items {
			it := items[i]
			if IsClosedStatus(it.Status) {
				continue
			}
			reason, ok := eligible[it.ID]
			if !ok {
				continue
			}
			reason = strings.TrimSpace(reason)
			if reason == "" {
				reason = "sweep_expired"
			}
			rep.ByReason[reason]++
			rep.Total++
			entries = append(entries, SweepEntry{
				ID:         it.ID,
				PrevStatus: it.Status,
				Reason:     reason,
			})
			indices = append(indices, i)
		}
		if !apply || len(entries) == 0 {
			return nil
		}

		dir := sweepsDir(vaultDir)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create sweeps dir: %w", err)
		}
		// Ensure unique timestamp if two sweeps run within the same second.
		if _, err := os.Stat(filepath.Join(dir, ts+".jsonl")); err == nil {
			ts = nowUTC.Format("20060102T150405.000000000Z")
			rep.Timestamp = ts
		}
		srcPath := filepath.Join(vaultDir, "memory", "outbox", "items.jsonl")
		bakPath := filepath.Join(dir, ts+".items.bak")
		if raw, rErr := os.ReadFile(srcPath); rErr == nil {
			if wErr := os.WriteFile(bakPath, raw, 0o600); wErr != nil {
				return fmt.Errorf("write sweep backup: %w", wErr)
			}
			rep.BackupPath = bakPath
		}

		sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
		var jBuf strings.Builder
		for _, e := range entries {
			b, mErr := json.Marshal(e)
			if mErr != nil {
				return mErr
			}
			jBuf.Write(b)
			jBuf.WriteByte('\n')
		}
		jPath := filepath.Join(dir, ts+".jsonl")
		if err := os.WriteFile(jPath, []byte(jBuf.String()), 0o600); err != nil {
			return fmt.Errorf("write sweep journal: %w", err)
		}
		rep.JournalPath = jPath

		for _, idx := range indices {
			it := &items[idx]
			reason := strings.TrimSpace(eligible[it.ID])
			if reason == "" {
				reason = "sweep_expired"
			}
			it.PrevStatus = it.Status
			it.Status = StatusExpired
			it.AutoClosedAt = nowStr
			it.AutoClosedReason = reason
			it.SnoozeUntil = ""
			it.WakePredicate = nil
			it.UpdatedAt = nowStr
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	}

	if !apply {
		// Pure read without acquiring write lock or creating any directory/file.
		if err := run(); err != nil {
			return rep, err
		}
		return rep, nil
	}
	if err := WithOutboxLock(vaultDir, run); err != nil {
		return rep, err
	}
	return rep, nil
}

// UndoSweep restores items expired by the named sweep timestamp using `memory/outbox/sweeps/<ts>.jsonl`
// under `RankOutbox = 60`, only restoring rows still in `StatusExpired`.
func UndoSweep(vaultDir, ts string, now time.Time) (int, error) {
	ts = strings.TrimSpace(ts)
	if !reValidSweepTS.MatchString(ts) {
		return 0, fmt.Errorf("invalid sweep timestamp %q", ts)
	}
	if now.IsZero() {
		now = time.Now()
	}
	jPath := filepath.Join(sweepsDir(vaultDir), ts+".jsonl")
	f, err := os.Open(jPath)
	if err != nil {
		return 0, fmt.Errorf("open sweep journal %s: %w", ts, err)
	}
	defer f.Close()

	prevByID := make(map[string]string)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e SweepEntry
		if uErr := json.Unmarshal([]byte(line), &e); uErr != nil || strings.TrimSpace(e.ID) == "" {
			continue
		}
		prev := strings.TrimSpace(e.PrevStatus)
		if prev == "" {
			prev = StatusPending
		}
		prevByID[e.ID] = prev
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if len(prevByID) == 0 {
		return 0, nil
	}

	nowStr := now.UTC().Format(time.RFC3339)
	restored := 0
	err = WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil || len(items) == 0 {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			prev, ok := prevByID[it.ID]
			if !ok || it.Status != StatusExpired {
				continue
			}
			it.Status = prev
			it.PrevStatus = ""
			it.AutoClosedAt = ""
			it.AutoClosedReason = ""
			it.UpdatedAt = nowStr
			restored++
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	return restored, err
}

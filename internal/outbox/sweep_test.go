package outbox

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSweepDryRunApplyBackupAndUndo(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)

	if err := WithOutboxLock(vaultDir, func() error {
		return SaveCanonicalUnlocked(vaultDir, []OutboxItem{
			{ID: "keep-1", Tier: TierInterrupt, Status: StatusPending, Title: "Keep", Summary: "s", CreatedAt: now.Format(time.RFC3339), UpdatedAt: now.Format(time.RFC3339)},
			{ID: "exp-1", Tier: TierInterrupt, Status: StatusDelivered, Title: "Notice", Summary: "s", CreatedAt: now.Format(time.RFC3339), UpdatedAt: now.Format(time.RFC3339)},
			{ID: "exp-2", Tier: TierInterrupt, Status: StatusPending, Title: "Aged", Summary: "s", CreatedAt: now.Format(time.RFC3339), UpdatedAt: now.Format(time.RFC3339)},
		})
	}); err != nil {
		t.Fatal(err)
	}

	eligible := map[string]string{
		"exp-1": "ledger(delivered_no_ask)",
		"exp-2": "ask_stale(aged)",
	}

	// Dry-run performs zero writes (no sweeps dir created, items untouched).
	dry, err := Sweep(vaultDir, eligible, false, now)
	if err != nil {
		t.Fatalf("dry sweep: %v", err)
	}
	if dry.Applied || dry.Total != 2 || dry.ByReason["ledger(delivered_no_ask)"] != 1 || dry.ByReason["ask_stale(aged)"] != 1 {
		t.Fatalf("unexpected dry report: %+v", dry)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "outbox", "sweeps")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create sweeps dir")
	}

	// Apply writes 0600 backup + journal and expires only eligible items.
	app, err := Sweep(vaultDir, eligible, true, now)
	if err != nil {
		t.Fatalf("apply sweep: %v", err)
	}
	if !app.Applied || app.Total != 2 || app.BackupPath == "" || app.JournalPath == "" {
		t.Fatalf("unexpected apply report: %+v", app)
	}
	if info, sErr := os.Stat(app.BackupPath); sErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 backup file, err=%v mode=%v", sErr, info)
	}
	keep, _ := GetByID(vaultDir, "keep-1")
	e1, _ := GetByID(vaultDir, "exp-1")
	e2, _ := GetByID(vaultDir, "exp-2")
	if keep.Status != StatusPending || e1.Status != StatusExpired || e1.PrevStatus != StatusDelivered || e2.Status != StatusExpired || e2.AutoClosedReason != "ask_stale(aged)" {
		t.Fatalf("unexpected post-apply statuses: keep=%+v e1=%+v e2=%+v", keep, e1, e2)
	}

	// Undo restores previous statuses cleanly.
	restored, err := UndoSweep(vaultDir, app.Timestamp, now.Add(time.Minute))
	if err != nil || restored != 2 {
		t.Fatalf("undo sweep: restored=%d err=%v", restored, err)
	}
	e1After, _ := GetByID(vaultDir, "exp-1")
	e2After, _ := GetByID(vaultDir, "exp-2")
	if e1After.Status != StatusDelivered || e1After.AutoClosedAt != "" || e2After.Status != StatusPending || e2After.AutoClosedReason != "" {
		t.Fatalf("unexpected post-undo statuses: e1=%+v e2=%+v", e1After, e2After)
	}

	// Reject path-traversal timestamps.
	if _, err := UndoSweep(vaultDir, "../evil", now); err == nil {
		t.Fatalf("expected invalid timestamp rejected")
	}
}

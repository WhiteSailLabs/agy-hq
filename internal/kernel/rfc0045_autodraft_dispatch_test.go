package kernel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
)

func TestRFC0045AutoDraftDispatchQuotaSkippedArchivesCleanly(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)

	// Enable proactive config with max_daily_auto_draft_spawns=10, and configure quota near passive reserve.
	cfg := "proactive:\n  work_ahead_enabled: true\n  auto_draft_enabled: true\n  max_daily_auto_draft_spawns: 10\n"
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	// Passive limit is MaxDailySpawns - 3 = 10 - 3 = 7. Set AutoSpawnsToday=7 so auto-draft hits headroom reserve.
	q := QuotaState{
		Date:            time.Now().Format("2006-01-02"),
		MaxDailySpawns:  10,
		AutoSpawnsToday: 7,
	}
	if err := SaveQuota(vaultDir, q); err != nil {
		t.Fatalf("SaveQuota: %v", err)
	}

	ev, _, err := events.Enqueue(vaultDir, events.Event{
		Source:   "connector:work-mail",
		ScopeKey: "draft:ob-qskip",
		DedupKey: "autodraft:ob-qskip:r1",
		Skill:    "inbox-triage",
		Title:    "Auto-draft ob-qskip",
		Prompt:   "Draft reply for ob-qskip",
		Metadata: map[string]string{
			"auto_draft":           "1",
			"connector":            "work-mail",
			"account":              "work",
			"thread_key":           "th-qskip",
			"draft_target_card_id": "ob-qskip",
			"trigger":              "event:autodraft:ob-qskip",
		},
	}, now)
	if err != nil {
		t.Fatalf("events.Enqueue: %v", err)
	}

	_, err = DispatchPendingEvents(vaultDir, now, false)
	if err != nil {
		t.Fatalf("DispatchPendingEvents: %v", err)
	}

	// Must NOT remain pending/deferred in events.json; must be archived as StatusDone + quota_skipped.
	active, _ := events.List(vaultDir, "", false, 0)
	if len(active) != 0 {
		t.Fatalf("expected auto-draft archived cleanly on headroom reserve, got active=%+v", active)
	}
	archived, _ := events.List(vaultDir, "", true, 50)
	var found *events.Event
	for i := range archived {
		if archived[i].ID == ev.ID {
			found = &archived[i]
		}
	}
	if found == nil || found.Status != events.StatusDone || found.Metadata["draft_outcome"] != "quota_skipped" {
		t.Fatalf("expected archived StatusDone + draft_outcome=quota_skipped, got %+v", found)
	}
}

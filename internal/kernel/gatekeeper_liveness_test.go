package kernel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

func TestGatekeeperPreservesConsecutiveErrorsOnAsyncEnqueueAndWorkerOutcome(t *testing.T) {
	vaultDir := t.TempDir()
	trigYAML := `schedules:
  - id: sleep-consolidate
    cron: "CRON_TZ=UTC 30 23 * * *"
    mode: daemon_gatekeeper
    tier: routine
    precheck_cmd: ["echo", "delta_present"]
    dedup_mode: exit_zero_nonempty
    delivery: silent_ledger
    skill: sleep-consolidate
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(trigYAML), 0o600); err != nil {
		t.Fatalf("write triggers.yaml: %v", err)
	}

	now := time.Date(2026, 12, 20, 23, 30, 0, 0, time.UTC)

	// Seed 2 consecutive worker errors on sleep-consolidate prior to the next night's precheck enqueue.
	if err := store.With(context.Background(), store.RankTriggerCur, triggerCursorsLockPath(vaultDir), func(_ context.Context) error {
		return saveTriggerCursorsUnlocked(vaultDir, map[string]TriggerCursor{
			"sleep-consolidate": {
				ID:                "sleep-consolidate",
				ConsecutiveErrors: 2,
				LastError:         "prior worker crash",
				LastErrorAt:       now.Add(-24 * time.Hour).Format(time.RFC3339),
				LastStatus:        "error",
			},
		})
	}); err != nil {
		t.Fatalf("seed trigger cursor: %v", err)
	}

	// Precheck succeeds and enqueues async sleep-consolidate worker: MUST NOT reset ConsecutiveErrors to 0!
	if _, _, err := EvaluateDaemonGatekeepers(vaultDir, now, true, true); err != nil {
		t.Fatalf("EvaluateDaemonGatekeepers: %v", err)
	}
	cur := LoadTriggerCursors(vaultDir)["sleep-consolidate"]
	if cur.ConsecutiveErrors != 2 {
		t.Fatalf("expected ConsecutiveErrors preserved at 2 on async enqueue, got %+v", cur)
	}
	if cur.LastError != "prior worker crash" {
		t.Fatalf("expected LastError preserved on async enqueue, got %q", cur.LastError)
	}
	if cur.LastTriggeredAt == "" {
		t.Fatalf("expected LastTriggeredAt recorded on enqueue, got %+v", cur)
	}

	// Async worker fails again -> increments to 3 via RecordGatekeeperWorkerOutcome (accepting FQID "core/...").
	RecordGatekeeperWorkerOutcome(vaultDir, "core/sleep-consolidate", false, "dream commit timed out", now.Add(10*time.Minute))
	cur = LoadTriggerCursors(vaultDir)["sleep-consolidate"]
	if cur.ConsecutiveErrors != 3 || cur.LastError != "dream commit timed out" || cur.LastStatus != "error" || cur.LastErrorAt == "" {
		t.Fatalf("unexpected cursor after worker failure: %+v", cur)
	}

	// Async worker succeeds (e.g., CommitDreamRunCAS succeeded) -> clears error counters cleanly.
	RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", true, "", now.Add(20*time.Minute))
	cur = LoadTriggerCursors(vaultDir)["sleep-consolidate"]
	if cur.ConsecutiveErrors != 0 || cur.LastError != "" || cur.LastErrorAt != "" || cur.LastStatus != "ok" {
		t.Fatalf("expected clean reset on worker success, got %+v", cur)
	}
}

func TestScheduleCoversConnector(t *testing.T) {
	cases := []struct {
		name   string
		cmd    []string
		connID string
		want   bool
	}{
		{
			name:   "unified_watch_precheck_covers_gmail",
			cmd:    []string{"hq", "watch", "precheck", "--json"},
			connID: "gmail",
			want:   true,
		},
		{
			name:   "unified_watch_precheck_covers_github",
			cmd:    []string{"hq", "watch", "precheck", "--json"},
			connID: "github",
			want:   true,
		},
		{
			name:   "unified_watch_precheck_rejects_empty_conn",
			cmd:    []string{"hq", "watch", "precheck", "--json"},
			connID: "",
			want:   false,
		},
		{
			name:   "scoped_gmail_matches_gmail_and_fqid",
			cmd:    []string{"hq", "watch", "precheck", "--connector=gmail", "--json"},
			connID: "core/gmail",
			want:   true,
		},
		{
			name:   "scoped_gmail_excludes_gchat",
			cmd:    []string{"hq", "watch", "precheck", "--connector=gmail", "--json"},
			connID: "gchat",
			want:   false,
		},
		{
			name:   "space_separated_connector_flag",
			cmd:    []string{"./bin/hq", "watch", "precheck", "--connector", "gchat"},
			connID: "gchat",
			want:   true,
		},
		{
			name:   "non_watch_hq_precheck",
			cmd:    []string{"hq", "memory", "dream-plan", "--precheck"},
			connID: "gmail",
			want:   false,
		},
		{
			name:   "external_binary_not_hq",
			cmd:    []string{"custom-tool", "watch", "precheck"},
			connID: "gmail",
			want:   false,
		},
		{
			name:   "no_precheck_cmd",
			cmd:    nil,
			connID: "gmail",
			want:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := ScheduleTrigger{ID: "test-sched", PrecheckCmd: tc.cmd}
			if got := ScheduleCoversConnector(s, tc.connID); got != tc.want {
				t.Fatalf("ScheduleCoversConnector(%v, %q) = %v, want %v", tc.cmd, tc.connID, got, tc.want)
			}
		})
	}
}

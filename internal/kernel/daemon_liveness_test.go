package kernel

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/extension"
)

func TestLoadEffectiveTriggersCopiesResumedAt(t *testing.T) {
	vaultDir := t.TempDir()
	trigYAML := `schedules:
  - id: gmail-inbox-watch
    cron: "CRON_TZ=UTC */15 7-22 * * *"
    mode: daemon_gatekeeper
    tier: quick
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    dedup_mode: precheck_enqueues
    skill: inbox-triage
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(trigYAML), 0o600); err != nil {
		t.Fatalf("write triggers.yaml: %v", err)
	}

	pauseAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	resumeAt := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)

	if _, _, err := extension.SetSchedulePaused(context.Background(), vaultDir, "gmail-inbox-watch", true, "maint", "none", pauseAt); err != nil {
		t.Fatalf("SetSchedulePaused(pause): %v", err)
	}
	if _, _, err := extension.SetSchedulePaused(context.Background(), vaultDir, "gmail-inbox-watch", false, "", "none", resumeAt); err != nil {
		t.Fatalf("SetSchedulePaused(resume): %v", err)
	}

	eff, err := LoadEffectiveTriggers(vaultDir)
	if err != nil {
		t.Fatalf("LoadEffectiveTriggers: %v", err)
	}
	if len(eff.Schedules) != 1 {
		t.Fatalf("expected 1 schedule, got %d", len(eff.Schedules))
	}
	got := eff.Schedules[0]
	if !got.IsEnabled() {
		t.Fatalf("expected resumed schedule to be enabled")
	}
	wantResumed := resumeAt.UTC().Format(time.RFC3339)
	if got.ResumedAt != wantResumed {
		t.Fatalf("expected ResumedAt=%q, got %q", wantResumed, got.ResumedAt)
	}
}

func TestDaemonRuntimeStateAndCronTickSleepDetection(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, ok := ReadDaemonState(vaultDir); ok {
		t.Fatalf("expected ReadDaemonState false before start")
	}

	if err := RecordDaemonStartWithSocket(vaultDir, "127.0.0.1:4242", "/tmp/test-console.sock"); err != nil {
		t.Fatalf("RecordDaemonStartWithSocket: %v", err)
	}
	t.Cleanup(func() {
		_ = RecordDaemonStop(vaultDir)
	})

	st, ok := ReadDaemonState(vaultDir)
	if !ok {
		t.Fatalf("expected ReadDaemonState true after start")
	}
	if st.PID != os.Getpid() || st.Addr != "127.0.0.1:4242" || st.ConsoleSocket != "/tmp/test-console.sock" {
		t.Fatalf("unexpected daemon state after start: %+v", st)
	}
	if st.StartedAt == "" || st.LastCronTickAt != st.StartedAt || st.LastWakeOrStartAt != st.StartedAt {
		t.Fatalf("expected StartedAt == LastCronTickAt == LastWakeOrStartAt on start, got %+v", st)
	}

	// Inject a SupervisorWarning to verify persistence across routine cron ticks.
	st.SupervisorWarning = "restart counter=3"
	if b, err := json.MarshalIndent(st, "", "  "); err == nil {
		_ = os.WriteFile(daemonStatePath(vaultDir), b, 0o644)
	}

	t0 := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	if sleep := RecordDaemonCronTick(vaultDir, t0); sleep {
		t.Fatalf("first tick must not report host sleep")
	}
	afterT0, ok := ReadDaemonState(vaultDir)
	if !ok || afterT0.LastCronTickAt != t0.Format(time.RFC3339) {
		t.Fatalf("expected LastCronTickAt=%s after t0, got %+v", t0.Format(time.RFC3339), afterT0)
	}
	if afterT0.LastWakeOrStartAt != st.StartedAt {
		t.Fatalf("routine tick must preserve LastWakeOrStartAt=%s, got %s", st.StartedAt, afterT0.LastWakeOrStartAt)
	}
	if afterT0.SupervisorWarning != "restart counter=3" {
		t.Fatalf("expected SupervisorWarning preserved, got %q", afterT0.SupervisorWarning)
	}

	// +1m tick should be throttled (no disk write, no sleep).
	t1 := t0.Add(1 * time.Minute)
	if sleep := RecordDaemonCronTick(vaultDir, t1); sleep {
		t.Fatalf("1m tick must not detect sleep")
	}
	afterT1, _ := ReadDaemonState(vaultDir)
	if afterT1.LastCronTickAt != t0.Format(time.RFC3339) {
		t.Fatalf("expected 1m tick throttled (disk stays %s), got %s", t0.Format(time.RFC3339), afterT1.LastCronTickAt)
	}

	// +2m from t0 (1m after t1) meets 2m persistence threshold -> persists LastCronTickAt, no sleep.
	t2 := t0.Add(2 * time.Minute)
	if sleep := RecordDaemonCronTick(vaultDir, t2); sleep {
		t.Fatalf("2m total / 1m delta tick must not detect sleep")
	}
	afterT2, _ := ReadDaemonState(vaultDir)
	if afterT2.LastCronTickAt != t2.Format(time.RFC3339) {
		t.Fatalf("expected LastCronTickAt=%s after 2m throttle interval, got %s", t2.Format(time.RFC3339), afterT2.LastCronTickAt)
	}
	if afterT2.LastWakeOrStartAt != st.StartedAt {
		t.Fatalf("routine 2m tick must not modify LastWakeOrStartAt, got %s", afterT2.LastWakeOrStartAt)
	}

	// Jump forward by 4m (> 3m threshold) -> host sleep detected, updates BOTH LastCronTickAt and LastWakeOrStartAt immediately.
	t3 := t2.Add(4 * time.Minute)
	if sleep := RecordDaemonCronTick(vaultDir, t3); !sleep {
		t.Fatalf("expected 4m tick gap to detect host sleep")
	}
	afterT3, _ := ReadDaemonState(vaultDir)
	if afterT3.LastCronTickAt != t3.Format(time.RFC3339) || afterT3.LastWakeOrStartAt != t3.Format(time.RFC3339) {
		t.Fatalf("expected sleep wake to persist LastCronTickAt & LastWakeOrStartAt=%s, got %+v", t3.Format(time.RFC3339), afterT3)
	}
}

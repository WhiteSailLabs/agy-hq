package kernel

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPhase2BGatekeeperIgnoreIdleAndPresenceSuppression(t *testing.T) {
	vaultDir := t.TempDir()
	trigYAML := `schedules:
  - id: routine-check
    cron: "* * * * *"
    mode: daemon_gatekeeper
    skill: test-skill
    precheck_cmd: ["echo", "delta"]
    dedup_mode: exit_zero_nonempty
  - id: monitor-keepalive
    cron: "* * * * *"
    mode: daemon_gatekeeper
    skill: test-skill
    ignore_idle: true
    precheck_cmd: ["echo", "delta"]
    dedup_mode: exit_zero_nonempty
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(trigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseTriggersContent(trigYAML)
	if err != nil || len(cfg.Schedules) != 2 || cfg.Schedules[0].IgnoreIdle || !cfg.Schedules[1].IgnoreIdle {
		t.Fatalf("unexpected parsed ignore_idle: %+v err=%v", cfg, err)
	}

	prevHook := RegisteredPresenceSuppressed
	defer func() { RegisteredPresenceSuppressed = prevHook }()
	RegisteredPresenceSuppressed = func(_, _, _ string, _ time.Time) (bool, string) {
		return true, "idle_sleep"
	}

	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	_, saves, err := EvaluateDaemonGatekeepers(vaultDir, now, false, true)
	if err != nil {
		t.Fatalf("EvaluateDaemonGatekeepers: %v", err)
	}
	if saves != 1 {
		t.Fatalf("expected 1 suppressed save, got %d", saves)
	}
	cursors := LoadTriggerCursors(vaultDir)
	if cursors["routine-check"].LastStatus != "idle_sleep" || cursors["routine-check"].LastTriggeredAt != "" {
		t.Errorf("expected routine-check suppressed with idle_sleep, got %+v", cursors["routine-check"])
	}
	if cursors["monitor-keepalive"].LastTriggeredAt == "" {
		t.Errorf("expected ignore_idle schedule to execute, got %+v", cursors["monitor-keepalive"])
	}
}

func TestPhase2BGatekeeperIgnoreIdleStillHonorsOutOfOffice(t *testing.T) {
	vaultDir := t.TempDir()
	trigYAML := `schedules:
  - id: routine-check
    cron: "* * * * *"
    mode: daemon_gatekeeper
    skill: test-skill
    precheck_cmd: ["echo", "delta"]
    dedup_mode: exit_zero_nonempty
  - id: monitor-keepalive
    cron: "* * * * *"
    mode: daemon_gatekeeper
    skill: test-skill
    ignore_idle: true
    precheck_cmd: ["echo", "delta"]
    dedup_mode: exit_zero_nonempty
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(trigYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	prevHook := RegisteredPresenceSuppressed
	defer func() { RegisteredPresenceSuppressed = prevHook }()
	RegisteredPresenceSuppressed = func(_, _, _ string, _ time.Time) (bool, string) {
		return true, "out_of_office"
	}

	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	_, saves, err := EvaluateDaemonGatekeepers(vaultDir, now, false, true)
	if err != nil {
		t.Fatalf("EvaluateDaemonGatekeepers: %v", err)
	}
	if saves != 2 {
		t.Fatalf("D4=4A: expected BOTH schedules suppressed during out_of_office (saves=2), got %d", saves)
	}
	cursors := LoadTriggerCursors(vaultDir)
	for _, id := range []string{"routine-check", "monitor-keepalive"} {
		if cursors[id].LastStatus != "out_of_office" || cursors[id].LastTriggeredAt != "" {
			t.Errorf("D4=4A: expected %s suppressed with out_of_office, got %+v", id, cursors[id])
		}
	}
}

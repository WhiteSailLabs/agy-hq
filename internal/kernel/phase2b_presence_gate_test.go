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

func TestMorningBriefFrontDeskCronRunsOnIdleSleepAndSuppressesOnOOO(t *testing.T) {
	vaultDir := t.TempDir()
	trigYAML := `schedules:
  - id: morning-brief
    cron: "CRON_TZ=America/Los_Angeles 30 7 * * 1-5"
    tz_mode: active
    mode: front_desk_cron
    tier: routine
    ignore_idle: true
    compact_before_run: true
    delivery: interrupt
    skill: morning-brief
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(trigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetFrontDesk(vaultDir, "fd-conv-morning-1", ""); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}

	loc, _ := time.LoadLocation("America/Los_Angeles")
	day1 := time.Date(2026, 12, 23, 7, 30, 0, 0, loc) // Wednesday 07:30 PST
	day2 := time.Date(2026, 12, 24, 7, 30, 0, 0, loc) // Thursday 07:30 PST

	prevHook := RegisteredPresenceSuppressed
	defer func() { RegisteredPresenceSuppressed = prevHook }()

	// 1. Overnight idle_sleep -> morning-brief MUST fire (not skipped!).
	RegisteredPresenceSuppressed = func(_, _, _ string, _ time.Time) (bool, string) {
		return true, "idle_sleep"
	}
	if _, saves, err := EvaluateDaemonGatekeepers(vaultDir, day1, false, true); err != nil {
		t.Fatalf("day1 EvaluateDaemonGatekeepers: %v", err)
	} else if saves != 0 {
		t.Fatalf("expected morning-brief NOT suppressed on idle_sleep, got saves=%d", saves)
	}
	c1 := LoadTriggerCursors(vaultDir)["morning-brief"]
	if c1.LastStatus != "ok" || c1.LastTriggeredAt == "" || c1.ConsecutiveSkips != 0 {
		t.Fatalf("expected morning-brief executed cleanly under idle_sleep, got %+v", c1)
	}

	// 2. Out of office (holiday) -> morning-brief MUST suppress with out_of_office.
	RegisteredPresenceSuppressed = func(_, _, _ string, _ time.Time) (bool, string) {
		return true, "out_of_office"
	}
	if _, saves, err := EvaluateDaemonGatekeepers(vaultDir, day2, false, true); err != nil {
		t.Fatalf("day2 EvaluateDaemonGatekeepers: %v", err)
	} else if saves != 1 {
		t.Fatalf("expected morning-brief suppressed on out_of_office, got saves=%d", saves)
	}
	c2 := LoadTriggerCursors(vaultDir)["morning-brief"]
	if c2.LastStatus != "out_of_office" || c2.SkipsCount != 1 || c2.ConsecutiveSkips != 1 {
		t.Fatalf("expected morning-brief cursor out_of_office with 1 skip, got %+v", c2)
	}

	// 3. Missing Front Desk lease records honest `front_desk_unavailable` (never `"ok"`).
	vNoFD := t.TempDir()
	if err := os.WriteFile(filepath.Join(vNoFD, "triggers.yaml"), []byte(trigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	RegisteredPresenceSuppressed = nil
	if _, _, err := EvaluateDaemonGatekeepers(vNoFD, day1, false, true); err != nil {
		t.Fatalf("no-FD EvaluateDaemonGatekeepers: %v", err)
	}
	cNoFD := LoadTriggerCursors(vNoFD)["morning-brief"]
	if cNoFD.LastStatus != "front_desk_unavailable" || cNoFD.ConsecutiveSkips != 1 {
		t.Fatalf("expected front_desk_unavailable when Front Desk missing, got %+v", cNoFD)
	}
}

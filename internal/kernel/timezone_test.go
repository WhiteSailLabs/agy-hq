package kernel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestResolveActiveTimezonePriorityAndShift(t *testing.T) {
	vaultDir := t.TempDir()
	cfgYAML := `attention:
  mode: balanced
  quiet_hours:
    start: "22:00"
    end: "07:00"
    tz: "America/Los_Angeles"
    allow_critical_breach: true
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 14:35 GMT == 06:35 PST (in home PST quiet hours, but mid-afternoon in Europe/London).
	now := time.Date(2026, 11, 27, 14, 35, 0, 0, time.UTC)

	// 1. No Goal or override -> home TZ (America/Los_Angeles), in quiet hours at 06:35 PST.
	atHome := ResolveActiveTimezone(vaultDir, "", now)
	if atHome.Timezone != "America/Los_Angeles" || atHome.Shifted {
		t.Fatalf("expected home TZ America/Los_Angeles unshifted, got %+v", atHome)
	}
	attCfg := outbox.LoadAttentionConfig(vaultDir)
	if !outbox.InQuietHoursForVault(vaultDir, attCfg, now) {
		t.Fatalf("expected 06:35 PST to be in home quiet hours")
	}

	// 2. Add active travel Goal covering now with Timezone=Europe/London & BlocksAvailability=true.
	_, err := AddGoalWithOptions(vaultDir, AddGoalOptions{
		Slug:               "london-trip",
		Title:              "London Trip",
		Scope:              "personal",
		WindowStartAt:      "2026-11-22",
		WindowEndAt:        "2026-12-01",
		Timezone:           "Europe/London",
		BlocksAvailability: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	atGoal := ResolveActiveTimezone(vaultDir, "", now)
	if atGoal.Timezone != "Europe/London" || atGoal.Source != "goal:london-trip" || !atGoal.Shifted {
		t.Fatalf("expected active TZ Europe/London from goal:london-trip, got %+v", atGoal)
	}
	// At 14:35 GMT in London, quiet hours (22:00-07:00) must be FALSE!
	if outbox.InQuietHoursForVault(vaultDir, attCfg, now) {
		t.Fatalf("expected 14:35 GMT NOT to be in quiet hours when active TZ shifted to Europe/London")
	}
	// At 23:30 GMT in London, quiet hours must be TRUE (even though it's 15:30 PST at home)!
	londonNight := time.Date(2026, 11, 27, 23, 30, 0, 0, time.UTC)
	if !outbox.InQuietHoursForVault(vaultDir, attCfg, londonNight) {
		t.Fatalf("expected 23:30 GMT to be in quiet hours when active TZ is Europe/London")
	}

	// 3. Active schedule (`tz_mode: active`) wakes up at 14:30 GMT (06:30 PST, outside 7-22 PST)!
	watchSched := ScheduleTrigger{
		ID:     "gmail-inbox-watch",
		Cron:   "CRON_TZ=America/Los_Angeles */15 7-22 * * *",
		TZMode: "active",
	}
	matched, slot, localDate := MatchScheduleCron(vaultDir, watchSched, time.Date(2026, 11, 27, 14, 30, 0, 0, time.UTC))
	if !matched || localDate != "2026-11-27" || slot == "" {
		t.Fatalf("expected active-TZ gmail-inbox-watch to match at 14:30 GMT, got matched=%v slot=%q date=%q", matched, slot, localDate)
	}
	// Fixed schedule (`tz_mode: fixed`) remains pinned to PST and stays asleep at 06:30 PST.
	fixedSched := ScheduleTrigger{
		ID:     "fixed-watch",
		Cron:   "CRON_TZ=America/Los_Angeles */15 7-22 * * *",
		TZMode: "fixed",
	}
	if ok, _, _ := MatchScheduleCron(vaultDir, fixedSched, time.Date(2026, 11, 27, 14, 30, 0, 0, time.UTC)); ok {
		t.Fatalf("expected fixed-TZ schedule NOT to match at 06:30 PST")
	}

	// 4. Explicit override (`hq tz set`) beats active Goal until expiry.
	_, err = SetActiveTimezoneOverride(vaultDir, "Asia/Tokyo", "2026-11-28T00:00:00Z", "layover", now)
	if err != nil {
		t.Fatal(err)
	}
	atOv := ResolveActiveTimezone(vaultDir, "", now)
	if atOv.Timezone != "Asia/Tokyo" || atOv.Source != "override" {
		t.Fatalf("expected override Asia/Tokyo to beat Goal, got %+v", atOv)
	}
	// After override expires, falls back cleanly to active Goal.
	afterExp := time.Date(2026, 11, 28, 1, 0, 0, 0, time.UTC)
	atAfter := ResolveActiveTimezone(vaultDir, "", afterExp)
	if atAfter.Timezone != "Europe/London" || atAfter.Source != "goal:london-trip" {
		t.Fatalf("expected expired override to fall back to goal:london-trip, got %+v", atAfter)
	}

	// 5. Daily TZ-shift anti-double-fire guard prevents double morning-brief on same local day or <12h.
	if !IsDailyFixedCron("CRON_TZ=ACTIVE 30 7 * * *") {
		t.Fatalf("expected 30 7 * * * to be classified as daily fixed cron")
	}
	if IsDailyFixedCron("CRON_TZ=ACTIVE */15 7-22 * * *") {
		t.Fatalf("expected */15 7-22 * * * NOT to be classified as daily fixed cron")
	}
	cur := TriggerCursor{
		ID:              "morning-brief",
		LastLocalDate:   "2026-11-27",
		LastTriggeredAt: time.Date(2026, 11, 27, 7, 30, 0, 0, time.UTC).Format(time.RFC3339),
	}
	if !shouldSkipDailyTZShift(cur, "2026-11-27", time.Date(2026, 11, 27, 15, 30, 0, 0, time.UTC)) {
		t.Fatalf("expected daily TZ-shift guard to block second fire on same local date / <12h")
	}
	if shouldSkipDailyTZShift(cur, "2026-11-28", time.Date(2026, 11, 28, 7, 30, 0, 0, time.UTC)) {
		t.Fatalf("expected next day 24h later to be permitted")
	}
}

func TestManualFireAndForceCheckDailyScheduleTimezoneCursor(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("attention:\n  quiet_hours:\n    tz: America/Los_Angeles\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	triggersYAML := `schedules:
  - id: sleep-consolidate
    cron: "CRON_TZ=America/Los_Angeles 30 23 * * *"
    tz_mode: active
    mode: daemon_gatekeeper
    tier: deep-medium
    delivery: silent_ledger
    skill: sleep-consolidate
    enabled: true
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(triggersYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed a previously UTC-poisoned LastLocalDate ("2026-12-21") to verify manual fire self-heals it.
	_ = saveTriggerCursorsUnlocked(vaultDir, map[string]TriggerCursor{
		"sleep-consolidate": {
			ID:              "sleep-consolidate",
			LastLocalDate:   "2026-12-21",
			LastTriggeredAt: "2026-12-20T07:30:00Z",
		},
	})

	// 1. Manual fire at Dec 20 16:57 PT (= 2026-12-21T00:57:21Z UTC next day) must NOT stamp UTC date "2026-12-21"
	// into LastLocalDate, and must clear any stale LastLocalDate.
	manualAt := time.Date(2026, 12, 21, 0, 57, 21, 0, time.UTC)
	if _, err := FireScheduleOnce(vaultDir, "sleep-consolidate", false, true, manualAt); err != nil {
		t.Fatalf("FireScheduleOnce(evening): %v", err)
	}
	cur := LoadTriggerCursors(vaultDir)["sleep-consolidate"]
	if cur.LastLocalDate != "" {
		t.Fatalf("manual FireScheduleOnce must not stamp LastLocalDate (got %q)", cur.LastLocalDate)
	}
	if !strings.HasPrefix(cur.LastCronSlot, "2026-12-20T16:57") {
		t.Fatalf("expected PT slot key 2026-12-20T16:57..., got %q", cur.LastCronSlot)
	}

	// Night 1 (Dec 20 23:30 PT = 2026-12-21T07:30Z, 6.5h later): skipped by <12h guard.
	night1 := time.Date(2026, 12, 21, 7, 30, 0, 0, time.UTC)
	if _, skip, err := TickScheduleOnce(vaultDir, "sleep-consolidate", true, night1); err != nil || skip != "already_triggered" {
		t.Fatalf("expected Night 1 (6.5h after manual fire) skipped as already_triggered, got skip=%q err=%v", skip, err)
	}

	// Night 2 (Dec 21 23:30 PT = 2026-12-22T07:30Z, 30.5h later): MUST fire and stamp PT LastLocalDate="2026-12-21"!
	night2 := time.Date(2026, 12, 22, 7, 30, 0, 0, time.UTC)
	if _, skip, err := TickScheduleOnce(vaultDir, "sleep-consolidate", true, night2); err != nil || skip != "" {
		t.Fatalf("expected Night 2 (30.5h after manual fire) to fire cleanly, got skip=%q err=%v", skip, err)
	}
	curAfterNight2 := LoadTriggerCursors(vaultDir)["sleep-consolidate"]
	if curAfterNight2.LastLocalDate != "2026-12-21" {
		t.Fatalf("expected scheduled Night 2 to stamp PT LastLocalDate=2026-12-21, got %q", curAfterNight2.LastLocalDate)
	}

	// 2. Manual morning catch-up at Dec 22 08:00 PT (= 2026-12-22T16:00Z) must still allow Dec 22 23:30 PT (15.5h >= 12h).
	morningCatchup := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	if _, err := FireScheduleOnce(vaultDir, "sleep-consolidate", false, true, morningCatchup); err != nil {
		t.Fatalf("FireScheduleOnce(morning): %v", err)
	}
	night3 := time.Date(2026, 12, 23, 7, 30, 0, 0, time.UTC) // Dec 22 23:30 PT
	if _, skip, err := TickScheduleOnce(vaultDir, "sleep-consolidate", true, night3); err != nil || skip != "" {
		t.Fatalf("expected Dec 22 23:30 PT (15.5h after morning manual fire) to fire, got skip=%q err=%v", skip, err)
	}

	// 3. Scheduled forceCheck (`EvaluateDaemonGatekeepers(..., forceCheck=true)`) must stamp schedule TZ localDate, NEVER UTC.
	vForce := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vForce, "memory"), 0o700)
	_ = os.WriteFile(filepath.Join(vForce, "config.yaml"), []byte("attention:\n  quiet_hours:\n    tz: America/Los_Angeles\n"), 0o600)
	_ = os.WriteFile(filepath.Join(vForce, "triggers.yaml"), []byte(`schedules:
  - id: sleep-consolidate
    cron: "CRON_TZ=America/Los_Angeles 30 23 * * *"
    tz_mode: active
    mode: daemon_gatekeeper
    precheck_cmd: ["/bin/sh", "-c", "echo delta"]
    dedup_mode: exit_zero_nonempty
    skill: sleep-consolidate
    enabled: true
`), 0o600)
	if _, _, err := EvaluateDaemonGatekeepers(vForce, manualAt, true, true); err != nil {
		t.Fatalf("EvaluateDaemonGatekeepers(forceCheck): %v", err)
	}
	curForce := LoadTriggerCursors(vForce)["sleep-consolidate"]
	if curForce.LastLocalDate != "2026-12-20" {
		t.Fatalf("expected scheduled forceCheck at 2026-12-21T00:57Z (PT Dec 20) to stamp LastLocalDate=2026-12-20, got %q", curForce.LastLocalDate)
	}
}

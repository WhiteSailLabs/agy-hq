package kernel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func writeHealthTestDaemon(t *testing.T, vaultDir string, st DaemonRuntimeState) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteAtomic(daemonStatePath(vaultDir), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeHealthTestTriggers(t *testing.T, vaultDir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func saveNonDesktopGmailAccount(t *testing.T, vaultDir, acct string) {
	t.Helper()
	tokPath := filepath.Join(vaultDir, "private", "gmail", "token-"+acct+".json")
	if err := os.MkdirAll(filepath.Dir(tokPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokPath, []byte(`{"access_token":"synthetic-tok","refresh_token":"synthetic-ref"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tokRef := "private/gmail/token-" + acct + ".json"
	ic := connector.InstanceConfig{
		Connector:      "gmail",
		DefaultAccount: acct,
		Accounts: map[string]connector.AccountInstance{
			acct: {
				Email:         acct + "@example.com",
				TransportKind: "oauth",
				TokenRefs: connector.TokenRefs{
					Read: &tokRef,
				},
			},
		},
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, ic); err != nil {
		t.Fatalf("SaveInstance(gmail): %v", err)
	}
}

func saveDesktopGmailAccount(t *testing.T, vaultDir, acct string) {
	t.Helper()
	ic := connector.InstanceConfig{
		Connector:      "gmail",
		DefaultAccount: acct,
		Accounts: map[string]connector.AccountInstance{
			acct: {
				Email:         acct + "@example.com",
				TransportKind: "cli",
			},
		},
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, ic); err != nil {
		t.Fatalf("SaveInstance(desktop gmail): %v", err)
	}
}

func writeWatcherStateForTest(t *testing.T, vaultDir string, accounts map[string]watcher.AccountWatchState) {
	t.Helper()
	p := filepath.Join(vaultDir, "memory", "watcher", "state.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	st := watcher.State{
		SchemaVersion: watcher.StateSchemaVersion,
		Accounts:      accounts,
	}
	if err := store.WriteJSONAtomic(p, st, 0o600); err != nil {
		t.Fatalf("write watcher state: %v", err)
	}
}

func hasBreachCode(rep PipelineHealthReport, code string) bool {
	for _, b := range rep.Breaches {
		if b.Code == code {
			return true
		}
	}
	return false
}

func writeSyntheticMetricRecords(t *testing.T, vaultDir string, recs []metrics.Record) {
	t.Helper()
	if len(recs) == 0 {
		return
	}
	byDate := make(map[string][]metrics.Record)
	for _, r := range recs {
		ts, ok := parseHealthTime(r.Timestamp)
		if !ok {
			ts = time.Now().UTC()
		}
		day := ts.UTC().Format("2006-01-02")
		byDate[day] = append(byDate[day], r)
	}
	dir := metrics.MetricsDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for day, list := range byDate {
		var sb strings.Builder
		for _, r := range list {
			b, _ := json.Marshal(r)
			sb.Write(b)
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(filepath.Join(dir, day+".jsonl"), []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPipelineHealthOBS0DaemonStoppedAndStalled(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)

	// 1. Daemon stopped with no enabled gatekeeper -> healthy (no DAEMON_STOPPED).
	rep0 := EvaluatePipelineHealth(vaultDir, now)
	if rep0.DaemonState != "STOPPED" || hasBreachCode(rep0, "DAEMON_STOPPED") {
		t.Fatalf("expected STOPPED without breach when no gatekeeper enabled, got %+v", rep0)
	}

	// 2. Enable a daemon_gatekeeper schedule -> DAEMON_STOPPED breach.
	writeHealthTestTriggers(t, vaultDir, `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    dedup_mode: precheck_enqueues
    ignore_idle: true
`)
	repStopped := EvaluatePipelineHealth(vaultDir, now)
	if !hasBreachCode(repStopped, "DAEMON_STOPPED") || repStopped.Healthy {
		t.Fatalf("expected DAEMON_STOPPED breach, got %+v", repStopped)
	}

	// 3. Alive inside 10m startup grace with no recent tick yet -> RUNNING, no DAEMON_STALLED.
	writeHealthTestDaemon(t, vaultDir, DaemonRuntimeState{
		PID:               os.Getpid(),
		StartedAt:         now.Add(-5 * time.Minute).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
		LastCronTickAt:    now.Add(-5 * time.Minute).Format(time.RFC3339),
	})
	repGrace := EvaluatePipelineHealth(vaultDir, now)
	if repGrace.DaemonState != "RUNNING" || hasBreachCode(repGrace, "DAEMON_STALLED") {
		t.Fatalf("expected RUNNING during startup grace, got %+v", repGrace)
	}

	// 4. Alive past 10m startup grace with stale LastCronTickAt (>10m) -> DAEMON_STALLED.
	writeHealthTestDaemon(t, vaultDir, DaemonRuntimeState{
		PID:               os.Getpid(),
		StartedAt:         now.Add(-30 * time.Minute).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
		LastCronTickAt:    now.Add(-15 * time.Minute).Format(time.RFC3339),
	})
	repTickStall := EvaluatePipelineHealth(vaultDir, now)
	if repTickStall.DaemonState != "STALLED" || !hasBreachCode(repTickStall, "DAEMON_STALLED") {
		t.Fatalf("expected DAEMON_STALLED on stale cron tick, got %+v", repTickStall)
	}

	// 5. Alive with fresh tick but SupervisorWarning != "" -> DAEMON_STALLED.
	writeHealthTestDaemon(t, vaultDir, DaemonRuntimeState{
		PID:               os.Getpid(),
		StartedAt:         now.Add(-2 * time.Minute).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-2 * time.Minute).Format(time.RFC3339),
		LastCronTickAt:    now.Add(-1 * time.Minute).Format(time.RFC3339),
		SupervisorWarning: "agy-hq.service restart counter=5",
	})
	repSup := EvaluatePipelineHealth(vaultDir, now)
	if repSup.DaemonState != "STALLED" || !hasBreachCode(repSup, "DAEMON_STALLED") {
		t.Fatalf("expected DAEMON_STALLED on SupervisorWarning, got %+v", repSup)
	}

	// 6. Health summary integration: BuildMonitorHealthSummary mirrors PipelineHealth & FormatLine.
	ms := BuildMonitorHealthSummary(vaultDir, now)
	if !ms.PipelineHealth.HasBreaches() || !strings.Contains(ms.FormatLine(now), "DAEMON_STALLED") {
		t.Fatalf("expected BuildMonitorHealthSummary to surface PipelineHealth breaches, got %+v (%q)", ms.PipelineHealth, ms.FormatLine(now))
	}
}

func TestPipelineHealthOBS1ConnectorStatesAndZeroFalseAlerts(t *testing.T) {
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC) // Thursday 14:00 UTC

	// --- Case A: UNSCHEDULED (non-desktop account, no covering schedule) ---
	vUnsched := t.TempDir()
	saveNonDesktopGmailAccount(t, vUnsched, "primary")
	writeHealthTestDaemon(t, vUnsched, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: now.Add(-4 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-4 * time.Hour).Format(time.RFC3339), LastCronTickAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	repUnsched := EvaluatePipelineHealth(vUnsched, now)
	if !hasBreachCode(repUnsched, "UNSCHEDULED") || len(repUnsched.Connectors) != 1 || repUnsched.Connectors[0].Status != "UNSCHEDULED" {
		t.Fatalf("expected UNSCHEDULED breach, got %+v", repUnsched)
	}
	if repUnsched.Breaches[0].Actionable != "poll_now" {
		t.Fatalf("expected Actionable=poll_now on UNSCHEDULED, got %+v", repUnsched.Breaches[0])
	}

	// --- Case B: PAUSED_BY_USER (all covering schedules disabled) -> Healthy = true ---
	vPaused := t.TempDir()
	saveNonDesktopGmailAccount(t, vPaused, "primary")
	writeHealthTestTriggers(t, vPaused, `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    enabled: false
`)
	repPaused := EvaluatePipelineHealth(vPaused, now)
	if repPaused.HasBreaches() || len(repPaused.Connectors) != 1 || repPaused.Connectors[0].Status != "PAUSED_BY_USER" || !repPaused.Connectors[0].Healthy {
		t.Fatalf("expected healthy PAUSED_BY_USER, got %+v", repPaused)
	}

	// --- Case C: DESKTOP_OFFLINE vs Desktop reachable + ConsecutiveDesktopPause >= 2 ---
	vDesk := t.TempDir()
	saveDesktopGmailAccount(t, vDesk, "corp")
	writeHealthTestDaemon(t, vDesk, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: now.Add(-4 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-4 * time.Hour).Format(time.RFC3339), LastCronTickAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	writeWatcherStateForTest(t, vDesk, map[string]watcher.AccountWatchState{
		"gmail:corp": {
			Connector: "gmail", Account: "corp",
			FirstSeenAt: now.Add(-6 * time.Hour).Format(time.RFC3339), LastSuccessfulPollAt: now.Add(-3 * time.Hour).Format(time.RFC3339),
			ConsecutiveDesktopPause: 3, LastStatus: "ok",
		},
	})
	repDeskOff := EvaluatePipelineHealth(vDesk, now)
	if repDeskOff.HasBreaches() || len(repDeskOff.Connectors) != 1 || repDeskOff.Connectors[0].Status != "DESKTOP_OFFLINE" {
		t.Fatalf("expected healthy DESKTOP_OFFLINE when LS unreachable, got %+v", repDeskOff)
	}

	// Now bring Desktop LS online -> ConsecutiveDesktopPause >= 2 triggers STALE.
	lsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer lsSrv.Close()
	_ = os.MkdirAll(filepath.Join(vDesk, "private", "runtime"), 0o700)
	sessBytes, _ := json.Marshal(map[string]string{"baseUrl": lsSrv.URL, "csrfToken": "tok-desk"})
	_ = os.WriteFile(filepath.Join(vDesk, "private", "runtime", "ls_session.json"), sessBytes, 0o600)
	repDeskOn := EvaluatePipelineHealth(vDesk, now)
	if !hasBreachCode(repDeskOn, "STALE") || repDeskOn.Connectors[0].Status != "STALE" {
		t.Fatalf("expected STALE when Desktop LS reachable & ConsecutiveDesktopPause>=2, got %+v", repDeskOn)
	}

	// --- Case D: PAUSED_IDLE & PAUSED_OOO when !IgnoreIdle ---
	vPres := t.TempDir()
	saveNonDesktopGmailAccount(t, vPres, "primary")
	writeHealthTestDaemon(t, vPres, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: now.Add(-5 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-5 * time.Hour).Format(time.RFC3339), LastCronTickAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	writeHealthTestTriggers(t, vPres, `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    ignore_idle: false
`)
	writeWatcherStateForTest(t, vPres, map[string]watcher.AccountWatchState{
		"gmail:primary": {
			Connector: "gmail", Account: "primary",
			FirstSeenAt: now.Add(-6 * time.Hour).Format(time.RFC3339), LastSuccessfulPollAt: now.Add(-5 * time.Hour).Format(time.RFC3339),
			LastStatus: "ok",
		},
	})
	origPres := RegisteredPresenceSuppressed
	t.Cleanup(func() { RegisteredPresenceSuppressed = origPres })
	RegisteredPresenceSuppressed = func(_, _, _ string, _ time.Time) (bool, string) { return true, "idle_sleep" }
	repIdle := EvaluatePipelineHealth(vPres, now)
	if repIdle.HasBreaches() || repIdle.Connectors[0].Status != "PAUSED_IDLE" {
		t.Fatalf("expected healthy PAUSED_IDLE, got %+v", repIdle)
	}
	RegisteredPresenceSuppressed = func(_, _, _ string, _ time.Time) (bool, string) { return true, "out_of_office" }
	repOOO := EvaluatePipelineHealth(vPres, now)
	if repOOO.HasBreaches() || repOOO.Connectors[0].Status != "PAUSED_OOO" {
		t.Fatalf("expected healthy PAUSED_OOO, got %+v", repOOO)
	}
	// D4=4A: ignore_idle: true bypasses idle_sleep (STALE still fires) while STILL honoring out_of_office (PAUSED_OOO)!
	writeHealthTestTriggers(t, vPres, `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    ignore_idle: true
`)
	RegisteredPresenceSuppressed = func(_, _, _ string, _ time.Time) (bool, string) { return true, "out_of_office" }
	repIgnoreIdleOOO := EvaluatePipelineHealth(vPres, now)
	if repIgnoreIdleOOO.HasBreaches() || repIgnoreIdleOOO.Connectors[0].Status != "PAUSED_OOO" {
		t.Fatalf("D4=4A: ignore_idle=true must STILL report healthy PAUSED_OOO during out_of_office, got %+v", repIgnoreIdleOOO)
	}
	RegisteredPresenceSuppressed = func(_, _, _ string, _ time.Time) (bool, string) { return true, "idle_sleep" }
	repIgnoreIdleSleep := EvaluatePipelineHealth(vPres, now)
	if !hasBreachCode(repIgnoreIdleSleep, "STALE") || repIgnoreIdleSleep.Connectors[0].Status != "STALE" {
		t.Fatalf("D4=4A: ignore_idle=true must bypass idle_sleep and surface STALE, got %+v", repIgnoreIdleSleep)
	}
	RegisteredPresenceSuppressed = nil

	// --- Case E: WARMING_UP via sleep-grace (LastWakeOrStartAt), ResumedAt, and LastIdleExitAt ---
	vWarm := t.TempDir()
	saveNonDesktopGmailAccount(t, vWarm, "primary")
	writeHealthTestTriggers(t, vWarm, `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    ignore_idle: true
`)
	writeWatcherStateForTest(t, vWarm, map[string]watcher.AccountWatchState{
		"gmail:primary": {
			Connector: "gmail", Account: "primary",
			FirstSeenAt: now.Add(-24 * time.Hour).Format(time.RFC3339), LastSuccessfulPollAt: now.Add(-8 * time.Hour).Format(time.RFC3339),
			LastStatus: "ok",
		},
	})
	// Laptop just woke 10m ago -> WARMING_UP (0 false alerts!).
	writeHealthTestDaemon(t, vWarm, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: now.Add(-24 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-10 * time.Minute).Format(time.RFC3339), LastCronTickAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	repSleepGrace := EvaluatePipelineHealth(vWarm, now)
	if repSleepGrace.HasBreaches() || repSleepGrace.Connectors[0].Status != "WARMING_UP" {
		t.Fatalf("expected healthy WARMING_UP during sleep-grace, got %+v", repSleepGrace)
	}

	// Move LastWakeOrStartAt back to -6h, but set ScheduleOverride.ResumedAt to -15m -> still WARMING_UP!
	writeHealthTestDaemon(t, vWarm, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: now.Add(-24 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-6 * time.Hour).Format(time.RFC3339), LastCronTickAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	if _, _, err := extension.SetSchedulePaused(context.Background(), vWarm, "gmail-inbox-watch", false, "", "", now.Add(-15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	repResumed := EvaluatePipelineHealth(vWarm, now)
	if repResumed.HasBreaches() || repResumed.Connectors[0].Status != "WARMING_UP" {
		t.Fatalf("expected healthy WARMING_UP after schedule ResumedAt, got %+v", repResumed)
	}

	// Clear ResumedAt -> now past grace with 8h stale & >=4 missed slots -> STALE + ZERO_FLOW!
	en := true
	_ = extension.UpdateVaultState(context.Background(), vWarm, func(st *extension.VaultState) error {
		st.ScheduleOverrides["core/gmail-inbox-watch"] = extension.ScheduleOverride{Enabled: &en}
		return nil
	})
	repStale := EvaluatePipelineHealth(vWarm, now)
	if !hasBreachCode(repStale, "STALE") || repStale.Connectors[0].Status != "STALE" || repStale.Connectors[0].MissedEligibleSlots < 4 {
		t.Fatalf("expected STALE breach with >=4 missed slots, got %+v", repStale)
	}

	// Idle-exit callback anchor (-12m) -> WARMING_UP!
	origIdleExit := RegisteredPresenceLastIdleExitAt
	t.Cleanup(func() { RegisteredPresenceLastIdleExitAt = origIdleExit })
	RegisteredPresenceLastIdleExitAt = func(_ string) time.Time { return now.Add(-12 * time.Minute) }
	repIdleExit := EvaluatePipelineHealth(vWarm, now)
	if repIdleExit.HasBreaches() || repIdleExit.Connectors[0].Status != "WARMING_UP" {
		t.Fatalf("expected healthy WARMING_UP after LastIdleExitAt, got %+v", repIdleExit)
	}
	RegisteredPresenceLastIdleExitAt = nil

	// --- Case F: OBS-1c CURSOR_DRIFT, AUTH_EXPIRED, ERROR ---
	for _, tc := range []struct {
		name     string
		state    watcher.AccountWatchState
		wantCode string
	}{
		{
			name:     "cursor_drift",
			state:    watcher.AccountWatchState{Connector: "gmail", Account: "primary", LastStatus: "error:cursor_drift", LastError: "newer item missed"},
			wantCode: "CURSOR_DRIFT",
		},
		{
			name:     "auth_expired_status",
			state:    watcher.AccountWatchState{Connector: "gmail", Account: "primary", LastStatus: "error:auth_expired", LastError: "401 unauthorized"},
			wantCode: "AUTH_EXPIRED",
		},
		{
			name:     "auth_notice_active",
			state:    watcher.AccountWatchState{Connector: "gmail", Account: "primary", LastStatus: "ok", AuthNoticeActive: true},
			wantCode: "AUTH_EXPIRED",
		},
		{
			name:     "paused_config_hash",
			state:    watcher.AccountWatchState{Connector: "gmail", Account: "primary", LastStatus: "paused", PausedConfigHash: "deadbeef"},
			wantCode: "ERROR",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeWatcherStateForTest(t, vWarm, map[string]watcher.AccountWatchState{"gmail:primary": tc.state})
			r := EvaluatePipelineHealth(vWarm, now)
			if !hasBreachCode(r, tc.wantCode) || r.Connectors[0].Status != tc.wantCode {
				t.Fatalf("expected %s, got status=%s breaches=%+v", tc.wantCode, r.Connectors[0].Status, r.Breaches)
			}
		})
	}

	// --- Case G: Zero false alerts across weekends & overnight quiet hours ---
	vQuiet := t.TempDir()
	saveNonDesktopGmailAccount(t, vQuiet, "primary")
	_ = os.WriteFile(filepath.Join(vQuiet, "config.yaml"), []byte("attention:\n  quiet_hours:\n    enabled: true\n    start: \"22:00\"\n    end: \"07:30\"\n    timezone: \"UTC\"\n"), 0o600)
	writeHealthTestTriggers(t, vQuiet, `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * 1-5"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    ignore_idle: true
`)
	// Saturday 11:00 UTC after Friday 21:55 UTC poll -> 0 weekend slots missed, 0 breaches!
	satNow := time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC)
	friPoll := time.Date(2026, 12, 11, 21, 55, 0, 0, time.UTC)
	writeHealthTestDaemon(t, vQuiet, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: friPoll.Format(time.RFC3339),
		LastWakeOrStartAt: friPoll.Format(time.RFC3339), LastCronTickAt: satNow.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	writeWatcherStateForTest(t, vQuiet, map[string]watcher.AccountWatchState{
		"gmail:primary": {
			Connector: "gmail", Account: "primary",
			FirstSeenAt: friPoll.Add(-24 * time.Hour).Format(time.RFC3339), LastSuccessfulPollAt: friPoll.Format(time.RFC3339),
			LastStatus: "ok",
		},
	})
	repWeekend := EvaluatePipelineHealth(vQuiet, satNow)
	if repWeekend.HasBreaches() {
		t.Fatalf("expected 0 false alerts on weekend, got breaches=%+v", repWeekend.Breaches)
	}

	// Weekday 03:00 UTC (inside quiet hours 22:00-07:30) after 21:55 UTC poll -> 0 quiet slots missed, 0 breaches!
	nightNow := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	prevEve := time.Date(2026, 12, 9, 21, 55, 0, 0, time.UTC)
	writeHealthTestDaemon(t, vQuiet, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: prevEve.Format(time.RFC3339),
		LastWakeOrStartAt: prevEve.Format(time.RFC3339), LastCronTickAt: nightNow.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	writeWatcherStateForTest(t, vQuiet, map[string]watcher.AccountWatchState{
		"gmail:primary": {
			Connector: "gmail", Account: "primary",
			FirstSeenAt: prevEve.Add(-24 * time.Hour).Format(time.RFC3339), LastSuccessfulPollAt: prevEve.Format(time.RFC3339),
			LastStatus: "ok",
		},
	})
	repNight := EvaluatePipelineHealth(vQuiet, nightNow)
	if repNight.HasBreaches() {
		t.Fatalf("expected 0 false alerts during quiet hours, got breaches=%+v", repNight.Breaches)
	}

	// Weekday 07:45 UTC (15m after quiet hours ended at 07:30) -> WARMING_UP via quietHoursLastEndAt, 0 breaches!
	mornNow := time.Date(2026, 12, 10, 7, 45, 0, 0, time.UTC)
	writeHealthTestDaemon(t, vQuiet, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: prevEve.Format(time.RFC3339),
		LastWakeOrStartAt: prevEve.Format(time.RFC3339), LastCronTickAt: mornNow.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	repMorn := EvaluatePipelineHealth(vQuiet, mornNow)
	if repMorn.HasBreaches() || repMorn.Connectors[0].Status != "WARMING_UP" {
		t.Fatalf("expected healthy WARMING_UP right after quiet-hours end, got %+v", repMorn)
	}
}

func TestPipelineHealthOBS2FunnelNoDataGateKillCrashLoopAndDispatchStall(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

	// 1. Telemetry disabled (HQ_TELEMETRY=0): skips OBS-2a/OBS-2b, STILL evaluates OBS-2c!
	vNoTel := t.TempDir()
	writeHealthTestDaemon(t, vNoTel, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: now.Add(-6 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-6 * time.Hour).Format(time.RFC3339), LastCronTickAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	writeSyntheticMetricRecords(t, vNoTel, []metrics.Record{
		{Timestamp: now.Add(-10 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.dropped_gate", Value: 5},
	})
	// Pending watcher event >45m old -> triggers OBS-2c even with telemetry disabled.
	_, _, _ = events.Enqueue(vNoTel, events.Event{
		Source: "connector:gmail", ScopeKey: "watch:triage", Title: "Old watcher item", Prompt: "Triage",
		Metadata: map[string]string{"connector": "gmail", "account": "primary", "thread_key": "th-old"},
	}, now.Add(-50*time.Minute))

	t.Setenv("HQ_TELEMETRY", "0")
	repNoTel := EvaluatePipelineHealth(vNoTel, now)
	if !repNoTel.Funnel.TelemetryDisabled {
		t.Fatalf("expected Funnel.TelemetryDisabled=true under HQ_TELEMETRY=0")
	}
	if hasBreachCode(repNoTel, "GATE_KILL") {
		t.Fatalf("GATE_KILL must be skipped when telemetry disabled")
	}
	if !hasBreachCode(repNoTel, "DISPATCH_STALL") {
		t.Fatalf("OBS-2c DISPATCH_STALL must still fire when telemetry disabled, got %+v", repNoTel.Breaches)
	}
	t.Setenv("HQ_TELEMETRY", "")

	// 2. OBS-2a ZERO_FLOW vs quiet healthy connector (fresh LastSuccessfulPollAt with polled_4h==0).
	vFlow := t.TempDir()
	saveNonDesktopGmailAccount(t, vFlow, "primary")
	writeHealthTestDaemon(t, vFlow, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: now.Add(-6 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-6 * time.Hour).Format(time.RFC3339), LastCronTickAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	writeHealthTestTriggers(t, vFlow, `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    ignore_idle: true
`)
	// Fresh LastSuccessfulPollAt (5m ago), 0 items polled -> NO ZERO_FLOW!
	writeWatcherStateForTest(t, vFlow, map[string]watcher.AccountWatchState{
		"gmail:primary": {
			Connector: "gmail", Account: "primary",
			FirstSeenAt: now.Add(-10 * time.Hour).Format(time.RFC3339), LastSuccessfulPollAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
			LastStatus: "ok",
		},
	})
	if repQuietOK := EvaluatePipelineHealth(vFlow, now); hasBreachCode(repQuietOK, "ZERO_FLOW") {
		t.Fatalf("quiet healthy connector with fresh LastSuccessfulPollAt must NOT trigger ZERO_FLOW: %+v", repQuietOK.Breaches)
	}
	// Stale LastSuccessfulPollAt (5h ago) with polled_4h == 0 -> ZERO_FLOW fires!
	writeWatcherStateForTest(t, vFlow, map[string]watcher.AccountWatchState{
		"gmail:primary": {
			Connector: "gmail", Account: "primary",
			FirstSeenAt: now.Add(-10 * time.Hour).Format(time.RFC3339), LastSuccessfulPollAt: now.Add(-5 * time.Hour).Format(time.RFC3339),
			LastStatus: "ok",
		},
	})
	if repZero := EvaluatePipelineHealth(vFlow, now); !hasBreachCode(repZero, "ZERO_FLOW") {
		t.Fatalf("expected ZERO_FLOW breach for >=4h unpolled connector, got %+v", repZero.Breaches)
	}

	// 3. OBS-2b: GATE_KILL + WORKER_CRASH_LOOP (rate >=50% and consecutive >=3) + OBS-2c enqueued_2h>=3 & triaged_2h==0.
	vFun := t.TempDir()
	writeHealthTestDaemon(t, vFun, DaemonRuntimeState{
		PID: os.Getpid(), StartedAt: now.Add(-6 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-6 * time.Hour).Format(time.RFC3339), LastCronTickAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	writeSyntheticMetricRecords(t, vFun, []metrics.Record{
		{Timestamp: now.Add(-30 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.dropped_gate", Value: 3},
		{Timestamp: now.Add(-25 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 4},
		{Timestamp: now.Add(-20 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.worker_ok", Value: 1},
		{Timestamp: now.Add(-15 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.worker_error", Value: 1},
		{Timestamp: now.Add(-10 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.worker_error", Value: 1},
		{Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.worker_error", Value: 1},
	})
	repFun := EvaluatePipelineHealth(vFun, now)
	for _, want := range []string{"GATE_KILL", "WORKER_CRASH_LOOP", "DISPATCH_STALL"} {
		if !hasBreachCode(repFun, want) {
			t.Fatalf("expected %s breach, got %+v", want, repFun.Breaches)
		}
	}
	if len(repFun.Funnel.Counts) != 16 {
		t.Fatalf("expected all 16 proactive.funnel.* keys in Funnel.Counts, got %d", len(repFun.Funnel.Counts))
	}

	// 4. OBS-2c: QuotaState.CircuitOpen == true -> DISPATCH_STALL.
	vCirc := t.TempDir()
	_ = SaveQuota(vCirc, QuotaState{Date: time.Now().Format("2006-01-02"), MaxDailySpawns: 48, CircuitOpen: true, CircuitReason: "429 burst"})
	if repCirc := EvaluatePipelineHealth(vCirc, now); !hasBreachCode(repCirc, "DISPATCH_STALL") {
		t.Fatalf("expected DISPATCH_STALL on open circuit breaker, got %+v", repCirc.Breaches)
	}
}

func TestPipelineHealthOBS3DreamLivenessAndOBS4BacklogOverflow(t *testing.T) {
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

	origDream := RegisteredDreamLivenessEvaluator
	t.Cleanup(func() { RegisteredDreamLivenessEvaluator = origDream })

	// 1. Disabled sleep-consolidate -> PAUSED_BY_USER (healthy).
	vPaused := t.TempDir()
	writeHealthTestTriggers(t, vPaused, `schedules:
  - id: sleep-consolidate
    cron: "0 3 * * *"
    mode: isolated_worker
    skill: sleep-consolidate
    enabled: false
`)
	repPaused := EvaluatePipelineHealth(vPaused, now)
	if repPaused.DreamState != "PAUSED_BY_USER" || hasBreachCode(repPaused, "DREAM_STALLED") {
		t.Fatalf("expected healthy PAUSED_BY_USER for disabled sleep-consolidate, got %+v", repPaused)
	}

	// 2. OBS-3(a): ConsecutiveErrors >= 3 -> DREAM_STALLED; direct CommitDreamRunCAS (LastCommittedAt > LastErrorAt) clears OBS-3!
	vErr := t.TempDir()
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{HasRun: true, RunState: "committed", LastCommittedAt: now.Add(-12 * time.Hour).Format(time.RFC3339)}
	}
	RecordGatekeeperWorkerOutcome(vErr, "sleep-consolidate", false, "err1", now.Add(-5*time.Hour))
	RecordGatekeeperWorkerOutcome(vErr, "sleep-consolidate", false, "err2", now.Add(-4*time.Hour))
	RecordGatekeeperWorkerOutcome(vErr, "sleep-consolidate", false, "err3", now.Add(-3*time.Hour))
	if rep := EvaluatePipelineHealth(vErr, now); rep.DreamState != "STALLED" || !hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected DREAM_STALLED on ConsecutiveErrors>=3 when LastCommittedAt < LastErrorAt, got %+v", rep)
	}
	// Simulate direct vault.CommitDreamRunCAS advancing LastCommittedAt strictly AFTER LastErrorAt (-3h -> -1h).
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{HasRun: true, RunState: "committed", LastCommittedAt: now.Add(-1 * time.Hour).Format(time.RFC3339)}
	}
	if rep := EvaluatePipelineHealth(vErr, now); rep.DreamState != "HEALTHY" || hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected direct CommitDreamRunCAS (LastCommittedAt > LastErrorAt) to clear OBS-3 DREAM_STALLED, got %+v", rep)
	}

	// 3. OBS-3(b): ActiveJournalDaysSinceCommit >= 3 && HasDelta -> DREAM_STALLED.
	vDays := t.TempDir()
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{HasRun: true, RunState: "committed", LastCommittedAt: now.Add(-96 * time.Hour).Format(time.RFC3339), ActiveJournalDaysSinceCommit: 3, HasDelta: true}
	}
	if rep := EvaluatePipelineHealth(vDays, now); !hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected DREAM_STALLED on ActiveJournalDaysSinceCommit>=3 && HasDelta, got %+v", rep)
	}

	// 4. OBS-3(c): StaleActiveRun -> DREAM_STALLED; dropped gatekeeper:sleep-consolidate within 48h auto-clears once LastCommittedAt advances past drop!
	vDrop := t.TempDir()
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{HasRun: true, RunState: "active", HeartbeatAt: now.Add(-40 * time.Minute).Format(time.RFC3339), StaleActiveRun: true}
	}
	if rep := EvaluatePipelineHealth(vDrop, now); !hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected DREAM_STALLED on StaleActiveRun, got %+v", rep)
	}
	ev, _, _ := events.Enqueue(vDrop, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:sleep-consolidate", Skill: "sleep-consolidate",
		Title: "Dream", Prompt: "Dream", Metadata: map[string]string{"schedule_id": "sleep-consolidate"},
	}, now.Add(-5*time.Hour))
	_, _ = events.Drop(vDrop, ev.ID, "exhausted attempts", now.Add(-4*time.Hour))

	// LastCommittedAt older than dropped event -> DREAM_STALLED.
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{HasRun: true, RunState: "committed", LastCommittedAt: now.Add(-24 * time.Hour).Format(time.RFC3339)}
	}
	if rep := EvaluatePipelineHealth(vDrop, now); !hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected DREAM_STALLED for dropped sleep-consolidate newer than LastCommittedAt, got %+v", rep)
	}
	// LastCommittedAt advances AFTER drop -> auto-clears!
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{HasRun: true, RunState: "committed", LastCommittedAt: now.Add(-1 * time.Hour).Format(time.RFC3339)}
	}
	if rep := EvaluatePipelineHealth(vDrop, now); rep.DreamState != "HEALTHY" || hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected DREAM_STALLED to auto-clear once LastCommittedAt > droppedAt, got %+v", rep)
	}

	// 5. OBS-3(d): ConsecutiveSkippedVerifications >= 2 && SalientCount > 0 -> DREAM_STALLED.
	vSkip := t.TempDir()
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{HasRun: true, RunState: "committed", LastCommittedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), ConsecutiveSkippedVerifications: 2, SalientCount: 3}
	}
	if rep := EvaluatePipelineHealth(vSkip, now); !hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected DREAM_STALLED on ConsecutiveSkippedVerifications>=2 && SalientCount>0, got %+v", rep)
	}
	RegisteredDreamLivenessEvaluator = nil

	// 6. OBS-4: BACKLOG_OVERFLOW (>75 pending watcher events & oldest >30m).
	vBacklog := t.TempDir()
	evs := make([]events.Event, 0, 76)
	for i := 0; i < 76; i++ {
		evs = append(evs, events.Event{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: fmt.Sprintf("Item %d", i), Prompt: "Triage",
			Metadata: map[string]string{"connector": "gmail", "account": "primary", "thread_key": fmt.Sprintf("th-%d", i), "item_id": fmt.Sprintf("m-%d", i)},
		})
	}
	if _, _, err := events.EnqueueBatchNoWake(vBacklog, evs, now.Add(-35*time.Minute)); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	repBacklog := EvaluatePipelineHealth(vBacklog, now)
	if !hasBreachCode(repBacklog, "BACKLOG_OVERFLOW") {
		t.Fatalf("expected OBS-4 BACKLOG_OVERFLOW breach for 76 pending >30m, got %+v", repBacklog.Breaches)
	}
}

func TestPipelineHealthOBS1NewlyConfiguredConnectorWarmsUp(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

	// Long-running daemon (started 6h ago) + enabled covering schedule, NO watcher state.json entry yet.
	writeHealthTestDaemon(t, vaultDir, DaemonRuntimeState{
		PID:               os.Getpid(),
		StartedAt:         now.Add(-6 * time.Hour).Format(time.RFC3339),
		LastWakeOrStartAt: now.Add(-6 * time.Hour).Format(time.RFC3339),
		LastCronTickAt:    now.Add(-1 * time.Minute).Format(time.RFC3339),
	})
	writeHealthTestTriggers(t, vaultDir, `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
    ignore_idle: true
`)
	saveNonDesktopGmailAccount(t, vaultDir, "fresh")

	// Set instance.json mtime to now - 5m (newly configured): MUST enter WARMING_UP (0 STALE, 0 ZERO_FLOW).
	instPath := filepath.Join(vaultDir, "private", "connectors", "gmail", "instance.json")
	recentMtime := now.Add(-5 * time.Minute)
	if err := os.Chtimes(instPath, recentMtime, recentMtime); err != nil {
		t.Fatalf("Chtimes(recent): %v", err)
	}
	repFresh := EvaluatePipelineHealth(vaultDir, now)
	if repFresh.HasBreaches() || len(repFresh.Connectors) != 1 || repFresh.Connectors[0].Status != "WARMING_UP" {
		t.Fatalf("expected newly configured connector to enter healthy WARMING_UP, got %+v", repFresh)
	}

	// Also verify capping at now when instance.json mtime is slightly in the future relative to synthetic now.
	futureMtime := now.Add(2 * time.Hour)
	if err := os.Chtimes(instPath, futureMtime, futureMtime); err != nil {
		t.Fatalf("Chtimes(future): %v", err)
	}
	repFuture := EvaluatePipelineHealth(vaultDir, now)
	if repFuture.HasBreaches() || repFuture.Connectors[0].Status != "WARMING_UP" {
		t.Fatalf("expected future-mtime newly configured connector capped at now -> WARMING_UP, got %+v", repFuture)
	}

	// Backdate instance.json mtime to now - 3h (past 35m bootstrap grace, still never polled) -> STALE!
	oldMtime := now.Add(-3 * time.Hour)
	if err := os.Chtimes(instPath, oldMtime, oldMtime); err != nil {
		t.Fatalf("Chtimes(old): %v", err)
	}
	repOld := EvaluatePipelineHealth(vaultDir, now)
	if !hasBreachCode(repOld, "STALE") || repOld.Connectors[0].Status != "STALE" {
		t.Fatalf("expected STALE once ConfiguredAt is >35m old with never-polled account, got %+v", repOld)
	}
}

func TestPipelineHealthOBS3StagedPacketRecoveryCommitClearsErrorsAndDroppedEvents(t *testing.T) {
	now := time.Date(2026, 12, 10, 3, 20, 0, 0, time.UTC)
	planGeneratedAt := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	lastErrorAt := time.Date(2026, 12, 10, 3, 3, 0, 0, time.UTC)
	droppedAt := time.Date(2026, 12, 10, 3, 4, 0, 0, time.UTC)
	committedAt := time.Date(2026, 12, 10, 3, 10, 0, 0, time.UTC)

	origDream := RegisteredDreamLivenessEvaluator
	t.Cleanup(func() { RegisteredDreamLivenessEvaluator = origDream })

	// BUG-5A: ConsecutiveErrors >= 3 with LastErrorAt=03:03, followed by staged-packet recovery commit
	// whose PlanGeneratedAt (LastCommittedAt=03:00) < LastErrorAt (03:03) < wall CommittedAt (03:10).
	vErr := t.TempDir()
	RecordGatekeeperWorkerOutcome(vErr, "sleep-consolidate", false, "err1", planGeneratedAt.Add(time.Minute))
	RecordGatekeeperWorkerOutcome(vErr, "sleep-consolidate", false, "err2", planGeneratedAt.Add(2*time.Minute))
	RecordGatekeeperWorkerOutcome(vErr, "sleep-consolidate", false, "err3", lastErrorAt)

	// Without CommittedAt (only PlanGeneratedAt=03:00 < LastErrorAt=03:03), OBS-3 still reports DREAM_STALLED.
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{
			HasRun:          true,
			RunState:        "committed",
			LastCommittedAt: planGeneratedAt.Format(time.RFC3339),
		}
	}
	if rep := EvaluatePipelineHealth(vErr, now); rep.DreamState != "STALLED" || !hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected DREAM_STALLED when effectiveCommitTS (03:00) < LastErrorAt (03:03), got %+v", rep)
	}

	// With wall CommittedAt=03:10 > LastErrorAt=03:03, effectiveCommitTS=03:10 clears OBS-3 cleanly!
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{
			HasRun:          true,
			RunState:        "committed",
			LastCommittedAt: planGeneratedAt.Format(time.RFC3339),
			CommittedAt:     committedAt.Format(time.RFC3339),
		}
	}
	if rep := EvaluatePipelineHealth(vErr, now); rep.DreamState != "HEALTHY" || hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("BUG-5A: expected staged-packet recovery commit (CommittedAt=03:10 > LastErrorAt=03:03) to clear DREAM_STALLED, got %+v", rep)
	}

	// BUG-5C: Dropped sleep-consolidate event at 03:04 followed by staged-packet recovery commit at 03:10
	// with PlanGeneratedAt (LastCommittedAt) = 03:00 MUST clear hasUncoveredDrop / DREAM_STALLED!
	vDrop := t.TempDir()
	ev, _, err := events.Enqueue(vDrop, events.Event{
		Source:   "gatekeeper",
		ScopeKey: "gatekeeper:sleep-consolidate",
		Skill:    "sleep-consolidate",
		Title:    "Dream",
		Prompt:   "Dream",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate"},
	}, planGeneratedAt)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if _, err := events.Drop(vDrop, ev.ID, "exhausted attempts", droppedAt); err != nil {
		t.Fatalf("Drop: %v", err)
	}

	// Only PlanGeneratedAt=03:00 (< droppedAt=03:04) -> DREAM_STALLED.
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{
			HasRun:          true,
			RunState:        "committed",
			LastCommittedAt: planGeneratedAt.Format(time.RFC3339),
		}
	}
	if rep := EvaluatePipelineHealth(vDrop, now); rep.DreamState != "STALLED" || !hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("expected DREAM_STALLED when effectiveCommitTS (03:00) < droppedAt (03:04), got %+v", rep)
	}

	// Wall CommittedAt=03:10 (> droppedAt=03:04) -> effectiveCommitTS=03:10 clears hasUncoveredDrop cleanly!
	RegisteredDreamLivenessEvaluator = func(_ string, _ time.Time) DreamLivenessSnapshot {
		return DreamLivenessSnapshot{
			HasRun:          true,
			RunState:        "committed",
			LastCommittedAt: planGeneratedAt.Format(time.RFC3339),
			CommittedAt:     committedAt.Format(time.RFC3339),
		}
	}
	if rep := EvaluatePipelineHealth(vDrop, now); rep.DreamState != "HEALTHY" || hasBreachCode(rep, "DREAM_STALLED") {
		t.Fatalf("BUG-5C: expected staged-packet recovery commit (CommittedAt=03:10 > droppedAt=03:04) to clear DREAM_STALLED, got %+v", rep)
	}
}

func TestPipelineHealthOBS2cGraceActiveLeaseQuietAndDesktopDeferred(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 3, 29, 0, time.UTC)

	seedHealthyDaemon := func(t *testing.T, vaultDir string) {
		t.Helper()
		writeHealthTestDaemon(t, vaultDir, DaemonRuntimeState{
			PID:               os.Getpid(),
			StartedAt:         now.Add(-6 * time.Hour).Format(time.RFC3339),
			LastWakeOrStartAt: now.Add(-6 * time.Hour).Format(time.RFC3339),
			LastCronTickAt:    now.Add(-1 * time.Minute).Format(time.RFC3339),
		})
	}

	writeActiveEvents := func(t *testing.T, vaultDir string, evs []events.Event) {
		t.Helper()
		p := filepath.Join(vaultDir, "memory", "events.json")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := store.WriteJSONAtomic(p, evs, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Exact 2026-12-22T00:03:29Z incident regression: 3 items enqueued ~3m ago with an active
	//    non-expired worker lease and 0 triaged in 2h -> MUST NOT false-alarm DISPATCH_STALL.
	vIncident := t.TempDir()
	seedHealthyDaemon(t, vIncident)
	writeSyntheticMetricRecords(t, vIncident, []metrics.Record{
		{Timestamp: now.Add(-2*time.Minute - 51*time.Second).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 3},
	})
	writeActiveEvents(t, vIncident, []events.Event{
		{
			ID:             "evt-inc-1",
			CreatedAt:      now.Add(-3 * time.Minute).Format(time.RFC3339),
			Source:         "connector:gmail",
			ScopeKey:       "watch:triage",
			Status:         events.StatusLeased,
			LeasedAt:       now.Add(-3 * time.Minute).Format(time.RFC3339),
			LeaseExpiresAt: now.Add(12 * time.Minute).Format(time.RFC3339),
			LeaseConvID:    "e45dbf7d-0000-4000-8000-000000000001",
		},
	})
	if rep := EvaluatePipelineHealth(vIncident, now); hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected 0 false DISPATCH_STALL on freshly enqueued actively-leased batch, got %+v", rep.Breaches)
	}

	// 2. Freshly enqueued (<15m grace) with 0 active leases yet -> MUST NOT false-alarm.
	vFresh := t.TempDir()
	seedHealthyDaemon(t, vFresh)
	writeSyntheticMetricRecords(t, vFresh, []metrics.Record{
		{Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 5},
	})
	if rep := EvaluatePipelineHealth(vFresh, now); hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected 0 DISPATCH_STALL within 15m enqueue grace, got %+v", rep.Breaches)
	}

	// 3. Aged >=15m (enqueued 20m ago) while a healthy non-expired watcher worker is still actively leased -> MUST NOT false-alarm.
	vLongRun := t.TempDir()
	seedHealthyDaemon(t, vLongRun)
	writeSyntheticMetricRecords(t, vLongRun, []metrics.Record{
		{Timestamp: now.Add(-20 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 4},
	})
	writeActiveEvents(t, vLongRun, []events.Event{
		{
			ID:             "evt-longrun-1",
			CreatedAt:      now.Add(-20 * time.Minute).Format(time.RFC3339),
			Source:         "connector:gchat",
			ScopeKey:       "watch:triage",
			Status:         events.StatusLeased,
			LeasedAt:       now.Add(-20 * time.Minute).Format(time.RFC3339),
			LeaseExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
			LeaseConvID:    "conv-longrun-1",
		},
	})
	if rep := EvaluatePipelineHealth(vLongRun, now); hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected 0 DISPATCH_STALL while non-expired watcher lease is active, got %+v", rep.Breaches)
	}

	// 4. Aged >=15m with an EXPIRED watcher lease (hung worker / wedged daemon) -> MUST fire DISPATCH_STALL.
	vExpired := t.TempDir()
	seedHealthyDaemon(t, vExpired)
	writeSyntheticMetricRecords(t, vExpired, []metrics.Record{
		{Timestamp: now.Add(-25 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 4},
	})
	writeActiveEvents(t, vExpired, []events.Event{
		{
			ID:             "evt-exp-1",
			CreatedAt:      now.Add(-25 * time.Minute).Format(time.RFC3339),
			Source:         "connector:gmail",
			ScopeKey:       "watch:triage",
			Status:         events.StatusLeased,
			LeasedAt:       now.Add(-20 * time.Minute).Format(time.RFC3339),
			LeaseExpiresAt: now.Add(-2 * time.Minute).Format(time.RFC3339),
			LeaseConvID:    "conv-expired-1",
		},
	})
	if rep := EvaluatePipelineHealth(vExpired, now); !hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected DISPATCH_STALL when only watcher lease is expired, got %+v", rep.Breaches)
	}

	// 5. Aged >=15m with a runaway watcher lease exceeding DefaultAutoMaxRuntime (45m) -> MUST fire DISPATCH_STALL.
	vRunaway := t.TempDir()
	seedHealthyDaemon(t, vRunaway)
	writeSyntheticMetricRecords(t, vRunaway, []metrics.Record{
		{Timestamp: now.Add(-50 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 4},
	})
	writeActiveEvents(t, vRunaway, []events.Event{
		{
			ID:             "evt-runaway-1",
			CreatedAt:      now.Add(-50 * time.Minute).Format(time.RFC3339),
			Source:         "connector:gmail",
			ScopeKey:       "watch:triage",
			Status:         events.StatusLeased,
			LeasedAt:       now.Add(-50 * time.Minute).Format(time.RFC3339),
			LeaseExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339),
			LeaseConvID:    "conv-runaway-1",
		},
	})
	if rep := EvaluatePipelineHealth(vRunaway, now); !hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected DISPATCH_STALL when watcher lease exceeds max_runtime, got %+v", rep.Breaches)
	}

	// 6. Aged >=15m with ONLY a non-watcher leased event (sleep-consolidate) -> MUST fire DISPATCH_STALL.
	vNonWatch := t.TempDir()
	seedHealthyDaemon(t, vNonWatch)
	writeSyntheticMetricRecords(t, vNonWatch, []metrics.Record{
		{Timestamp: now.Add(-25 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 3},
	})
	writeActiveEvents(t, vNonWatch, []events.Event{
		{
			ID:             "evt-dream-1",
			CreatedAt:      now.Add(-10 * time.Minute).Format(time.RFC3339),
			Source:         "gatekeeper",
			ScopeKey:       "gatekeeper:sleep-consolidate",
			Skill:          "sleep-consolidate",
			Status:         events.StatusLeased,
			LeasedAt:       now.Add(-10 * time.Minute).Format(time.RFC3339),
			LeaseExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
			LeaseConvID:    "conv-dream-1",
		},
	})
	if rep := EvaluatePipelineHealth(vNonWatch, now); !hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected DISPATCH_STALL when only non-watcher event is leased, got %+v", rep.Breaches)
	}

	// 7. Aged >=15m during quiet hours -> suppressed.
	vQuiet := t.TempDir()
	seedHealthyDaemon(t, vQuiet)
	_ = os.WriteFile(filepath.Join(vQuiet, "config.yaml"), []byte("attention:\n  quiet_hours:\n    enabled: true\n    start: \"22:00\"\n    end: \"07:30\"\n    timezone: \"UTC\"\n"), 0o600)
	writeSyntheticMetricRecords(t, vQuiet, []metrics.Record{
		{Timestamp: now.Add(-25 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 4},
	})
	if rep := EvaluatePipelineHealth(vQuiet, now); hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected DISPATCH_STALL sub-check (iii) suppressed during quiet hours, got %+v", rep.Breaches)
	}

	// 8. Aged >=15m when ALL pending watcher events are desktop_deferred -> suppressed.
	vDeskDef := t.TempDir()
	seedHealthyDaemon(t, vDeskDef)
	writeSyntheticMetricRecords(t, vDeskDef, []metrics.Record{
		{Timestamp: now.Add(-25 * time.Minute).Format(time.RFC3339), Kind: metrics.KindCounter, Name: "proactive.funnel.enqueued", Value: 3},
	})
	writeActiveEvents(t, vDeskDef, []events.Event{
		{
			ID:        "evt-desk-1",
			CreatedAt: now.Add(-25 * time.Minute).Format(time.RFC3339),
			Source:    "connector:gmail",
			ScopeKey:  "watch:triage",
			Status:    events.StatusPending,
			Metadata:  map[string]string{"deferred_reason": "desktop_offline"},
		},
		{
			ID:        "evt-desk-2",
			CreatedAt: now.Add(-25 * time.Minute).Format(time.RFC3339),
			Source:    "connector:gmail",
			ScopeKey:  "watch:triage",
			Status:    events.StatusPending,
			Metadata:  map[string]string{"watch_stage_status": "desktop_deferred"},
		},
	})
	if rep := EvaluatePipelineHealth(vDeskDef, now); hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected DISPATCH_STALL suppressed when all pending watcher events are desktop_deferred, got %+v", rep.Breaches)
	}

	// 9. Mixed pending (1 desktop_deferred + 1 non-desktop pending), aged >=15m, 0 active leases -> MUST fire.
	writeActiveEvents(t, vDeskDef, []events.Event{
		{
			ID:        "evt-desk-1",
			CreatedAt: now.Add(-25 * time.Minute).Format(time.RFC3339),
			Source:    "connector:gmail",
			ScopeKey:  "watch:triage",
			Status:    events.StatusPending,
			Metadata:  map[string]string{"deferred_reason": "desktop_offline"},
		},
		{
			ID:        "evt-norm-2",
			CreatedAt: now.Add(-25 * time.Minute).Format(time.RFC3339),
			Source:    "connector:gmail",
			ScopeKey:  "watch:triage",
			Status:    events.StatusPending,
		},
	})
	if rep := EvaluatePipelineHealth(vDeskDef, now); !hasBreachCode(rep, "DISPATCH_STALL") {
		t.Fatalf("expected DISPATCH_STALL when non-desktop pending watcher items exist past 15m grace, got %+v", rep.Breaches)
	}
}

func TestEvaluatePipelineHealth_FrontDeskCronSkipsVsOOO(t *testing.T) {
	now := time.Date(2026, 12, 23, 17, 0, 0, 0, time.UTC)
	mkVault := func(cur TriggerCursor) string {
		v := t.TempDir()
		writeHealthTestDaemon(t, v, DaemonRuntimeState{
			PID:               os.Getpid(),
			StartedAt:         now.Add(-6 * time.Hour).Format(time.RFC3339),
			LastWakeOrStartAt: now.Add(-6 * time.Hour).Format(time.RFC3339),
			LastCronTickAt:    now.Add(-1 * time.Minute).Format(time.RFC3339),
		})
		writeHealthTestTriggers(t, v, `schedules:
  - id: morning-brief
    cron: "CRON_TZ=America/Los_Angeles 30 7 * * 1-5"
    tz_mode: active
    mode: front_desk_cron
    tier: routine
    ignore_idle: true
    delivery: interrupt
    skill: morning-brief
`)
		if cur.ID != "" {
			_ = os.MkdirAll(filepath.Join(v, "memory"), 0o700)
			if err := saveTriggerCursorsUnlocked(v, map[string]TriggerCursor{cur.ID: cur}); err != nil {
				t.Fatal(err)
			}
		}
		return v
	}

	// 1. Fresh vault with no morning-brief cursor yet -> healthy (0 breaches).
	if rep := EvaluatePipelineHealth(mkVault(TriggerCursor{}), now); rep.HasBreaches() {
		t.Fatalf("expected healthy on fresh vault without cursor, got %+v", rep.Breaches)
	}

	// 2. Unexpected idle_sleep skip (matching observed Dec 22-23 failure) -> warns OBS-2 CRON_SKIPPED.
	vIdle := mkVault(TriggerCursor{
		ID:              "morning-brief",
		LastCheckedAt:   now.Add(-90 * time.Minute).Format(time.RFC3339),
		LastTriggeredAt: now.Add(-49 * time.Hour).Format(time.RFC3339),
		LastStatus:      "idle_sleep",
		SkipsCount:      2,
	})
	repIdle := EvaluatePipelineHealth(vIdle, now)
	if !hasBreachCode(repIdle, "CRON_SKIPPED") {
		t.Fatalf("expected CRON_SKIPPED breach on morning-brief idle_sleep skip, got %+v", repIdle)
	}

	// 3. Unexpected front_desk_unavailable skip -> warns OBS-2 CRON_SKIPPED.
	vNoFD := mkVault(TriggerCursor{
		ID:               "morning-brief",
		LastCheckedAt:    now.Add(-30 * time.Minute).Format(time.RFC3339),
		LastStatus:       "front_desk_unavailable",
		SkipsCount:       1,
		ConsecutiveSkips: 1,
	})
	if rep := EvaluatePipelineHealth(vNoFD, now); !hasBreachCode(rep, "CRON_SKIPPED") {
		t.Fatalf("expected CRON_SKIPPED breach on front_desk_unavailable, got %+v", rep)
	}

	// 4. Intentional out_of_office suppression -> MUST remain healthy (zero false positives on holidays/OOO).
	vOOO := mkVault(TriggerCursor{
		ID:               "morning-brief",
		LastCheckedAt:    now.Add(-90 * time.Minute).Format(time.RFC3339),
		LastTriggeredAt:  now.Add(-49 * time.Hour).Format(time.RFC3339),
		LastStatus:       "out_of_office",
		SkipsCount:       3,
		ConsecutiveSkips: 3,
	})
	if rep := EvaluatePipelineHealth(vOOO, now); rep.HasBreaches() {
		t.Fatalf("expected ZERO breaches when morning-brief suppressed for out_of_office, got %+v", rep.Breaches)
	}

	// 5. Recovery run (LastStatus=ok, LastTriggeredAt == LastCheckedAt) -> auto-clears CRON_SKIPPED.
	vOK := mkVault(TriggerCursor{
		ID:               "morning-brief",
		LastCheckedAt:    now.Add(-30 * time.Minute).Format(time.RFC3339),
		LastTriggeredAt:  now.Add(-30 * time.Minute).Format(time.RFC3339),
		LastStatus:       "ok",
		SkipsCount:       2,
		ConsecutiveSkips: 0,
	})
	if rep := EvaluatePipelineHealth(vOK, now); rep.HasBreaches() {
		t.Fatalf("expected CRON_SKIPPED auto-cleared after successful run, got %+v", rep.Breaches)
	}
}

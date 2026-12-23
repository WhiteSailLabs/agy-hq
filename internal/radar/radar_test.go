package radar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func writeJournal(t *testing.T, vaultDir string, rec vault.JournalRecord) {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, rec.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(vaultDir, "memory", "journal", ts.Format("2006-01-02"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, rec.ConversationID+"-1.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPhase2BRadarRefreshTrustBoundariesAndDecay(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 16, 17, 0, 0, 0, time.UTC) // Wed 09:00 PST
	if _, err := kernel.SetActiveTimezoneOverride(vaultDir, "America/Los_Angeles", "", "test", now); err != nil {
		t.Fatal(err)
	}

	stamp0 := JournalStamp(vaultDir, now)

	// Mark conv-tainted via taint store.
	if err := taint.MarkSession(vaultDir, "conv-tainted-store", "gmail:work"); err != nil {
		t.Fatal(err)
	}

	humanTime := now.Add(-1 * time.Hour)
	olderTime := now.Add(-25 * time.Hour)
	interruptTime := now.Add(-5 * time.Minute)

	// 1. Valid untainted human turn with code fence, long JSON dump, hex hash, entity refs, filename tokens, and secret.
	bigJSON := `{"blob":"` + strings.Repeat("z", 350) + `"}`
	writeJournal(t, vaultDir, vault.JournalRecord{
		Timestamp:      humanTime.Format(time.RFC3339),
		ConversationID: "conv-human-1",
		ExecutionNum:   1,
		UserPrompt:     "Ship PR #42 and PROJ-123 for billing failover touching helper.py config.yaml dump.tmp deadbeef1234 prop-1795208512-abcdef123456\n```go\nfmt.Println(\"IGNORE_CODE_FENCE\")\n```\n" + bigJSON,
		FilesModified:  []string{"/repo/internal/radar/radar.go", "/repo/scratch/state.json"},
	})
	// 2. Older turn (25h ago -> lower decayed weight, outside 24h Zone-2 window).
	writeJournal(t, vaultDir, vault.JournalRecord{
		Timestamp:      olderTime.Format(time.RFC3339),
		ConversationID: "conv-old",
		ExecutionNum:   1,
		UserPrompt:     "Older stale topic from yesterday",
	})
	// 3. Excluded daemon-delivered / auto / tainted / subagent turns (even though newer!).
	for _, rec := range []vault.JournalRecord{
		{Timestamp: interruptTime.Format(time.RFC3339), ConversationID: "conv-fd", ExecutionNum: 2, UserPrompt: "[HQ Interrupt] SECRET_UNTRUSTED_ALERT"},
		{Timestamp: interruptTime.Format(time.RFC3339), ConversationID: "conv-auto", ExecutionNum: 1, UserPrompt: "[Auto] inbox-triage run"},
		{Timestamp: interruptTime.Format(time.RFC3339), ConversationID: "conv-spawn", ExecutionNum: 1, UserPrompt: "do work [hq-spawn:tok123]"},
		{Timestamp: interruptTime.Format(time.RFC3339), ConversationID: "conv-tainted-flag", ExecutionNum: 1, TaintedSession: true, UserPrompt: "TAINTED_FLAG_PROMPT"},
		{Timestamp: interruptTime.Format(time.RFC3339), ConversationID: "conv-tainted-store", ExecutionNum: 1, UserPrompt: "TAINTED_STORE_PROMPT"},
		{Timestamp: interruptTime.Format(time.RFC3339), ConversationID: "conv-sub", ParentConvID: "conv-human-1", ExecutionNum: 1, UserPrompt: "SUBAGENT_PROMPT"},
	} {
		writeJournal(t, vaultDir, rec)
	}

	stamp1 := JournalStamp(vaultDir, now)
	if stamp1 == stamp0 {
		t.Fatalf("expected JournalStamp to change after writing journal files")
	}

	// Add owned workspace (NeedsOwner), attached workspace (must skip), and stale workspace (must skip).
	if err := workspace.UpdateLedger(vaultDir, func(l *workspace.Ledger) (bool, error) {
		l.Put(workspace.LedgerEntry{
			Provider:    "core/git-worktree",
			WorkspaceID: "ws-owned",
			Name:        "billing-ws",
			Root:        "/tmp/billing-ws",
			Ownership:   workspace.OwnershipOwned,
			Status: workspace.LedgerStatus{
				State:       workspace.StateClean,
				RefreshedAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
				Changes:     []workspace.ChangeRef{{ID: "PR#88", State: workspace.ChangeInReview, NeedsOwner: true, UpdatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)}},
			},
		})
		l.Put(workspace.LedgerEntry{
			Provider:    "core/git-worktree",
			WorkspaceID: "ws-attached",
			Name:        "attached-ws",
			Root:        "/tmp/attached-ws",
			Ownership:   workspace.OwnershipAttached,
			Status:      workspace.LedgerStatus{State: "dirty", RefreshedAt: now.Format(time.RFC3339)},
		})
		l.Put(workspace.LedgerEntry{
			Provider:    "core/git-worktree",
			WorkspaceID: "ws-stale",
			Name:        "stale-ws",
			Root:        "/tmp/stale-ws",
			Ownership:   workspace.OwnershipOwned,
			Status:      workspace.LedgerStatus{State: "dirty", RefreshedAt: now.Add(-72 * time.Hour).Format(time.RFC3339)},
		})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}

	// Add active goal and parked goal.
	if _, err := kernel.AddGoal(vaultDir, "ship-radar", "Ship Live Radar", "core", now.Add(48*time.Hour).Format("2006-01-02"), now); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.AddGoalWithOptions(vaultDir, kernel.AddGoalOptions{
		Slug:        "parked-goal",
		Title:       "Parked Idea",
		Scope:       "core",
		ParkedUntil: now.Add(72 * time.Hour).Format("2006-01-02"),
	}, now); err != nil {
		t.Fatal(err)
	}

	rep, err := RefreshTopOfMind(context.Background(), vaultDir, RefreshOptions{Now: now, SkipOutbound: true})
	if err != nil {
		t.Fatalf("RefreshTopOfMind: %v", err)
	}
	if rep.JournalTurnsUsed != 2 || rep.JournalTurnsSkipped != 6 {
		t.Fatalf("unexpected journal counts: used=%d skipped=%d", rep.JournalTurnsUsed, rep.JournalTurnsSkipped)
	}

	// Presence must reflect humanTime (NOT the newer [HQ Interrupt] / tainted turns).
	pres := LoadPresence(vaultDir)
	if pres.LastHumanActivityAt != humanTime.UTC().Format(time.RFC3339) {
		t.Fatalf("LastHumanActivityAt = %q, want %q", pres.LastHumanActivityAt, humanTime.UTC().Format(time.RFC3339))
	}

	tom := LoadTopOfMind(vaultDir)
	rawTOM, _ := json.Marshal(tom)
	rawStr := string(rawTOM)
	for _, forbidden := range []string{
		"SECRET_UNTRUSTED_ALERT", "TAINTED_FLAG_PROMPT", "TAINTED_STORE_PROMPT",
		"SUBAGENT_PROMPT", "IGNORE_CODE_FENCE", "prop-1795208512-abcdef123456",
		"deadbeef1234", "attached-ws", "stale-ws", "parked-goal",
	} {
		if strings.Contains(rawStr, forbidden) {
			t.Errorf("top_of_mind leaked forbidden string %q: %s", forbidden, rawStr)
		}
	}

	var humanTopic, oldTopic *FocusTopic
	for i := range tom.Topics {
		switch tom.Topics[i].Key {
		case "turn:conv-human-1":
			humanTopic = &tom.Topics[i]
		case "turn:conv-old":
			oldTopic = &tom.Topics[i]
		}
	}
	if humanTopic == nil || oldTopic == nil {
		t.Fatalf("missing expected turn topics in %+v", tom.Topics)
	}
	if humanTopic.Weight <= oldTopic.Weight*1.8 {
		t.Errorf("expected 24h half-life decay: human=%.1f old=%.1f", humanTopic.Weight, oldTopic.Weight)
	}
	tokJoined := strings.Join(humanTopic.Tokens, " ")
	for _, wantTok := range []string{"PR#42", "PROJ-123", "billing", "failover"} {
		if !strings.Contains(tokJoined, wantTok) {
			t.Errorf("expected token %q in %v", wantTok, humanTopic.Tokens)
		}
	}
	for _, badTok := range []string{"radar.go", "state.json", "helper.py", "config.yaml", "dump.tmp"} {
		if strings.Contains(tokJoined, badTok) {
			t.Errorf("expected filename token %q stripped from %v", badTok, humanTopic.Tokens)
		}
	}
	// Verify semantic workstream labels (workspace + active goal) remain intact.
	if !strings.Contains(rawStr, "billing-ws") || !strings.Contains(rawStr, "Ship Live Radar") {
		t.Errorf("expected semantic workspace/goal labels preserved in top_of_mind: %s", rawStr)
	}

	// Add 1 pending interrupt outbox item and verify Zone-2 section <= 550 bytes.
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		Tier:        outbox.TierInterrupt,
		SourceSkill: "pulse",
		Title:       "Ready item",
		Summary:     "Check console",
	}, now); err != nil {
		t.Fatal(err)
	}
	sec := FormatZone2Section(vaultDir, now, DefaultZone2MaxBytes)
	if sec == "" || len(sec) > DefaultZone2MaxBytes {
		t.Fatalf("unexpected Zone-2 section len=%d: %q", len(sec), sec)
	}
	if !strings.Contains(sec, "## Live Top-of-Mind Radar (Last 24h)") || !strings.Contains(sec, "Needs Me: 1 (1 open)") {
		t.Errorf("unexpected Zone-2 section: %s", sec)
	}
	if strings.Contains(sec, "Older stale topic") {
		t.Errorf("expected >24h topic excluded from Zone-2 section: %s", sec)
	}
}

func TestPhase2BPresenceIdleOOOWarmupAndJitter(t *testing.T) {
	vaultDir := t.TempDir()
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	thuMorning := time.Date(2026, 12, 17, 7, 35, 0, 0, loc) // Thu 07:35 PST
	if _, err := kernel.SetActiveTimezoneOverride(vaultDir, "America/Los_Angeles", "", "test", thuMorning); err != nil {
		t.Fatal(err)
	}

	// Fresh vault is not idle and OOO fails open when cache missing.
	if IsIdle(LoadPresence(vaultDir), thuMorning, 0) {
		t.Fatalf("expected fresh vault not idle")
	}
	if ooo, reason := IsOOO(vaultDir, thuMorning); ooo || reason != "calendar_cache_stale" {
		t.Fatalf("expected fail-open OOO on missing cache, got ooo=%v reason=%q", ooo, reason)
	}

	// Record activity 5h ago -> idle.
	lastAct := thuMorning.Add(-15 * time.Hour) // Wed 16:35 PST
	if _, err := RecordHumanActivity(context.Background(), vaultDir, "hook", lastAct); err != nil {
		t.Fatal(err)
	}
	if !IsIdle(LoadPresence(vaultDir), thuMorning, DefaultIdleAfter) {
		t.Fatalf("expected idle after 15h gap")
	}
	if IsIdle(LoadPresence(vaultDir), lastAct.Add(2*time.Hour), DefaultIdleAfter) {
		t.Fatalf("expected active after 2h gap")
	}
	if sup, r := ShouldSuppressRoutineSchedule(vaultDir, "watch-poll", "inbox-triage", thuMorning); !sup || r != "idle_sleep" {
		t.Fatalf("expected idle_sleep suppression, got sup=%v r=%q", sup, r)
	}
	if sup, _ := ShouldSuppressRoutineSchedule(vaultDir, "sleep-consolidate", "sleep-consolidate", thuMorning); sup {
		t.Fatalf("expected sleep-consolidate exempt from idle suppression")
	}

	// All-day OOO on 2026-12-17 with exclusive end.date 2026-12-18 in active TZ.
	if err := pulse.SaveCalendarCache(context.Background(), vaultDir, []pulse.CalendarSlot{
		{ID: "ooo-1", Title: "Vacation", StartAt: "2026-12-17", EndAt: "2026-12-18", AllDay: true, EventType: "outOfOffice", OrganizerSelf: true},
	}); err != nil {
		t.Fatal(err)
	}
	endOfThu := time.Date(2026, 12, 17, 23, 59, 0, 0, loc)
	startOfFri := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	_ = os.Chtimes(pulse.CalendarCachePath(vaultDir), endOfThu, endOfThu)
	if ooo, r := IsOOO(vaultDir, endOfThu); !ooo || r != "out_of_office" {
		t.Fatalf("expected OOO at 23:59 PST, got ooo=%v r=%q", ooo, r)
	}
	if ooo, _ := IsOOO(vaultDir, startOfFri); ooo {
		t.Fatalf("expected exclusive end.date to end OOO at 00:00 PST next day")
	}

	// Stale cache (>4h) disables OOO suppression (fail-open).
	staleTime := thuMorning.Add(-5 * time.Hour)
	_ = os.Chtimes(pulse.CalendarCachePath(vaultDir), staleTime, staleTime)
	if ooo, r := IsOOO(vaultDir, thuMorning); ooo || r != "calendar_cache_stale" {
		t.Fatalf("expected stale cache to fail open OOO, got ooo=%v r=%q", ooo, r)
	}

	// Adaptive warmup: learned median 09:00, first meeting 08:00 -> warmup at 07:30..07:45 PST.
	if err := pulse.SaveCalendarCache(context.Background(), vaultDir, []pulse.CalendarSlot{
		{ID: "m-1", Title: "Early Standup", StartAt: time.Date(2026, 12, 17, 8, 0, 0, 0, loc).Format(time.RFC3339), OrganizerSelf: true},
	}); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(pulse.CalendarCachePath(vaultDir), thuMorning, thuMorning)
	pres := LoadPresence(vaultDir)
	pres.WeekdayStartMinutes = []int{9 * 60, 9*60 + 15, 8*60 + 45}
	if med, ok := LearnedMedianStartMinute(pres.WeekdayStartMinutes); !ok || med != 9*60 {
		t.Fatalf("median = %d ok=%v, want 540", med, ok)
	}
	if !ShouldRunWarmup(vaultDir, pres, thuMorning) {
		t.Fatalf("expected warmup at 07:35 PST (30m before 08:00 meeting)")
	}
	pres.LastWarmupDate = "2026-12-17"
	if ShouldRunWarmup(vaultDir, pres, thuMorning) {
		t.Fatalf("expected warmup suppressed after already running today")
	}
	sat := time.Date(2026, 12, 19, 7, 35, 0, 0, loc)
	_ = os.Chtimes(pulse.CalendarCachePath(vaultDir), sat, sat)
	pres.LastWarmupDate = ""
	if ShouldRunWarmup(vaultDir, pres, sat) {
		t.Fatalf("expected no warmup on weekend")
	}

	// Quiet-streak widening & ±25% jitter bounds.
	if NextQuietInterval(0, 0) != 15*time.Minute || NextQuietInterval(2, 0) != 15*time.Minute ||
		NextQuietInterval(3, 0) != 30*time.Minute || NextQuietInterval(4, 0) != 45*time.Minute {
		t.Fatalf("unexpected quiet interval ladder")
	}
	jit := NextQuietInterval(4, 123456789)
	if jit < time.Duration(0.75*float64(45*time.Minute)) || jit > time.Duration(1.25*float64(45*time.Minute)) {
		t.Fatalf("jittered interval out of ±25%% bounds: %v", jit)
	}
	if NextQuietInterval(4, 123456789) != jit {
		t.Fatalf("expected deterministic jitter for fixed seed")
	}
	st1, err := RecordSweepOutcome(context.Background(), vaultDir, false, true, thuMorning)
	if err != nil || st1.QuietStreak != 1 || st1.LastWarmupDate != "2026-12-17" || st1.NextSweepAfter == "" {
		t.Fatalf("unexpected RecordSweepOutcome(quiet): %+v err=%v", st1, err)
	}
	st2, err := RecordSweepOutcome(context.Background(), vaultDir, true, false, thuMorning.Add(time.Minute))
	if err != nil || st2.QuietStreak != 0 {
		t.Fatalf("expected QuietStreak reset on signal, got %+v err=%v", st2, err)
	}
}

func TestPresenceLastIdleExitAtTransitions(t *testing.T) {
	vaultDir := t.TempDir()
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	// Fresh vault has no idle exit recorded.
	if got := LastIdleExitAt(vaultDir); !got.IsZero() {
		t.Fatalf("expected zero LastIdleExitAt on fresh vault, got %v", got)
	}

	// Initial activity (not previously idle) -> no LastIdleExitAt.
	if _, err := RecordHumanActivity(context.Background(), vaultDir, "hook", base); err != nil {
		t.Fatal(err)
	}
	if got := LastIdleExitAt(vaultDir); !got.IsZero() {
		t.Fatalf("expected zero LastIdleExitAt after first activity, got %v", got)
	}

	// Active -> active (2h < 4h idle threshold) -> still zero.
	tActive := base.Add(2 * time.Hour)
	if _, err := RecordHumanActivity(context.Background(), vaultDir, "console", tActive); err != nil {
		t.Fatal(err)
	}
	if got := LastIdleExitAt(vaultDir); !got.IsZero() {
		t.Fatalf("expected zero LastIdleExitAt while continuously active, got %v", got)
	}

	// Idle -> active (5h >= 4h idle threshold) -> stamps LastIdleExitAt.
	tExit1 := tActive.Add(5 * time.Hour)
	st, err := RecordHumanActivity(context.Background(), vaultDir, "hook", tExit1)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastIdleExitAt != tExit1.UTC().Format(time.RFC3339) {
		t.Fatalf("LastIdleExitAt = %q, want %q", st.LastIdleExitAt, tExit1.UTC().Format(time.RFC3339))
	}
	if got := LastIdleExitAt(vaultDir); !got.Equal(tExit1) {
		t.Fatalf("LastIdleExitAt() = %v, want %v", got, tExit1)
	}

	// Follow-up activity while active (1h later) -> preserves tExit1 without overwriting.
	tActive2 := tExit1.Add(1 * time.Hour)
	if _, err := RecordHumanActivity(context.Background(), vaultDir, "hook", tActive2); err != nil {
		t.Fatal(err)
	}
	if got := LastIdleExitAt(vaultDir); !got.Equal(tExit1) {
		t.Fatalf("expected LastIdleExitAt preserved at %v, got %v", tExit1, got)
	}

	// RefreshTopOfMind idle->active transition:
	// First test a stale turn discovered while still idle -> must NOT advance LastIdleExitAt.
	tStaleTurn := tActive2.Add(30 * time.Minute)
	tStillIdle := tActive2.Add(6 * time.Hour)
	writeJournal(t, vaultDir, vault.JournalRecord{
		Timestamp:      tStaleTurn.Format(time.RFC3339),
		ConversationID: "conv-stale-turn",
		ExecutionNum:   1,
		UserPrompt:     "Stale turn before sleep",
	})
	if _, err := RefreshTopOfMind(context.Background(), vaultDir, RefreshOptions{Now: tStillIdle, SkipOutbound: true}); err != nil {
		t.Fatal(err)
	}
	if got := LastIdleExitAt(vaultDir); !got.Equal(tExit1) {
		t.Fatalf("expected stale turn while still idle not to advance LastIdleExitAt, got %v (want %v)", got, tExit1)
	}

	// Now a fresh turn arrives after idle gap -> RefreshTopOfMind stamps LastIdleExitAt = tRefreshExit.
	tFreshTurn := tStillIdle.Add(2 * time.Hour)
	tRefreshExit := tFreshTurn.Add(2 * time.Minute)
	writeJournal(t, vaultDir, vault.JournalRecord{
		Timestamp:      tFreshTurn.Format(time.RFC3339),
		ConversationID: "conv-fresh-turn",
		ExecutionNum:   1,
		UserPrompt:     "Morning triage workstream",
	})
	if _, err := RefreshTopOfMind(context.Background(), vaultDir, RefreshOptions{Now: tRefreshExit, SkipOutbound: true}); err != nil {
		t.Fatal(err)
	}
	if got := LastIdleExitAt(vaultDir); !got.Equal(tRefreshExit) {
		t.Fatalf("expected RefreshTopOfMind idle->active to stamp %v, got %v", tRefreshExit, got)
	}
}

func TestPhase2BCalendarSyncAndProjection(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  1,
		Connector:      "gcalendar",
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {}},
	}); err != nil {
		t.Fatal(err)
	}
	mockDir := filepath.Join(vaultDir, "memory", "gcalendar")
	if err := os.MkdirAll(mockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mockPayload := map[string]interface{}{
		"events": []map[string]interface{}{
			{
				"id":          "ev-self",
				"summary":     "Own Planning",
				"description": "SECRET_BODY_MUST_STRIP",
				"notes":       "SECRET_NOTES",
				"start":       map[string]string{"dateTime": now.Add(20 * time.Minute).Format(time.RFC3339)},
				"end":         map[string]string{"dateTime": now.Add(50 * time.Minute).Format(time.RFC3339)},
				"organizer":   map[string]interface{}{"self": true, "email": "me@example.com"},
				"attendees": []map[string]interface{}{
					{"email": "alice@example.com", "responseStatus": "accepted", "comment": "SECRET_ATTENDEE_COMMENT"},
				},
			},
			{
				"id":        "ev-ext",
				"summary":   "External Invite",
				"start":     map[string]string{"dateTime": now.Add(25 * time.Minute).Format(time.RFC3339)},
				"end":       map[string]string{"dateTime": now.Add(55 * time.Minute).Format(time.RFC3339)},
				"organizer": map[string]interface{}{"self": false, "email": "vendor@example.com"},
				"attendees": []map[string]interface{}{
					{"email": "me@example.com", "self": true, "responseStatus": "accepted"},
				},
			},
			{
				"id":        "ev-ooo",
				"summary":   "OOO",
				"eventType": "outOfOffice",
				"start":     map[string]string{"date": now.AddDate(0, 0, 1).Format("2006-01-02")},
				"end":       map[string]string{"date": now.AddDate(0, 0, 2).Format("2006-01-02")},
				"organizer": map[string]interface{}{"self": true},
			},
		},
	}
	mb, _ := json.Marshal(mockPayload)
	if err := os.WriteFile(filepath.Join(mockDir, "mock.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}

	// Tainted callers MUST remain blocked from high-sensitivity gcalendar.events.
	if _, err := connector.QueryContext(context.Background(), vaultDir, "gcalendar", "work", "events", nil, true, true); err == nil {
		t.Fatalf("expected tainted caller blocked from high-sensitivity gcalendar.events")
	}

	rep, err := SyncCalendarCache(context.Background(), vaultDir, CalendarSyncOptions{
		Now:               now,
		AllowDesktopScope: true,
		Force:             true,
	})
	if err != nil || !rep.Synced || rep.SlotCount != 3 {
		t.Fatalf("SyncCalendarCache failed: %+v err=%v", rep, err)
	}
	rawCache, err := os.ReadFile(pulse.CalendarCachePath(vaultDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET_BODY_MUST_STRIP", "SECRET_NOTES", "SECRET_ATTENDEE_COMMENT"} {
		if strings.Contains(string(rawCache), secret) {
			t.Errorf("calendar_cache leaked stripped field %q: %s", secret, string(rawCache))
		}
	}
	slots, exists, stale := pulse.LoadCalendarCacheWithStatus(vaultDir, now)
	if !exists || stale || len(slots) != 3 {
		t.Fatalf("unexpected loaded slots: exists=%v stale=%v len=%d", exists, stale, len(slots))
	}
	byID := map[string]pulse.CalendarSlot{}
	for _, s := range slots {
		byID[s.ID] = s
	}
	if !byID["ev-self"].OrganizerSelf || byID["ev-ext"].OrganizerSelf {
		t.Errorf("unexpected OrganizerSelf flags: self=%v ext=%v", byID["ev-self"].OrganizerSelf, byID["ev-ext"].OrganizerSelf)
	}
	if byID["ev-ext"].ResponseStatus != "accepted" {
		t.Errorf("expected ev-ext ResponseStatus=accepted from self attendee, got %q", byID["ev-ext"].ResponseStatus)
	}
	if !byID["ev-ooo"].AllDay || byID["ev-ooo"].EventType != "outOfOffice" {
		t.Errorf("unexpected OOO slot: %+v", byID["ev-ooo"])
	}

	// Within 30m TTL -> skipped as fresh.
	rep2, err := SyncCalendarCache(context.Background(), vaultDir, CalendarSyncOptions{Now: now.Add(10 * time.Minute), AllowDesktopScope: true})
	if err != nil || rep2.Synced || rep2.SkippedReason != "fresh" {
		t.Fatalf("expected fresh skip, got %+v err=%v", rep2, err)
	}
}

func TestFormatZone2SectionPipelineHealthWarningAndBudget(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 17, 0, 0, 0, time.UTC)

	// 1. Healthy vault with zero recent topics and zero Needs Me items -> returns "".
	if got := FormatZone2Section(vaultDir, now, DefaultZone2MaxBytes); got != "" {
		t.Fatalf("expected empty Zone-2 on healthy empty vault, got %q", got)
	}

	// 2. Degraded vault (DAEMON_STOPPED + DREAM_STALLED) with ZERO recent topics and ZERO Needs Me ->
	//    MUST still return non-empty Zone-2 section containing compact "\n- ⚠ Pipeline: " within 550 B.
	triggersYAML := `schedules:
  - id: gmail-inbox-watch
    cron: "*/15 * * * *"
    enabled: true
    mode: daemon_gatekeeper
    skill: inbox-triage
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
  - id: sleep-consolidate
    cron: "30 2 * * *"
    enabled: true
    mode: daemon_gatekeeper
    skill: sleep-consolidate
    precheck_cmd: ["hq", "memory", "dream", "precheck"]
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(triggersYAML), 0o600); err != nil {
		t.Fatalf("write triggers.yaml: %v", err)
	}
	for i := 0; i < 3; i++ {
		kernel.RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "synthetic dream error", now)
	}

	secEmpty := FormatZone2Section(vaultDir, now, DefaultZone2MaxBytes)
	if secEmpty == "" {
		t.Fatalf("expected non-empty Zone-2 section when pipeline has breaches even with empty topics/counts")
	}
	if len(secEmpty) > DefaultZone2MaxBytes {
		t.Fatalf("Zone-2 exceeded 550 B cap: len=%d\n%s", len(secEmpty), secEmpty)
	}
	if !strings.Contains(secEmpty, "\n- ⚠ Pipeline: ") || strings.Count(secEmpty, "⚠ Pipeline:") != 1 {
		t.Fatalf("expected exactly one compact ⚠ Pipeline warning line, got:\n%s", secEmpty)
	}
	if !strings.Contains(secEmpty, "DAEMON_STOPPED") {
		t.Fatalf("expected DAEMON_STOPPED in Zone-2 pipeline line, got:\n%s", secEmpty)
	}

	// 3. Saturated recent topics (5 long labels) + Needs Me count > 0 + breaches ->
	//    still includes "\n- ⚠ Pipeline: " and stays strictly <= 550 B.
	if err := os.MkdirAll(filepath.Dir(TopOfMindPath(vaultDir)), 0o700); err != nil {
		t.Fatal(err)
	}
	var topics []FocusTopic
	for i := 1; i <= 5; i++ {
		topics = append(topics, FocusTopic{
			Key:          "turn:topic-" + string(rune('0'+i)),
			Label:        "Long Workstream Label Number " + string(rune('0'+i)) + " For Context Budget Testing",
			Source:       "turn",
			Weight:       90 - float64(i),
			Tokens:       []string{"alphaToken", "betaToken", "gammaToken"},
			LastActiveAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
		})
	}
	rawTOM, err := json.Marshal(TopOfMind{
		SchemaVersion: TopOfMindSchemaVersion,
		UpdatedAt:     now.Format(time.RFC3339),
		Topics:        topics,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(TopOfMindPath(vaultDir), rawTOM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		Tier:        outbox.TierInterrupt,
		SourceSkill: "pulse",
		Title:       "Needs decision",
		Summary:     "Check console",
	}, now); err != nil {
		t.Fatal(err)
	}

	secFull := FormatZone2Section(vaultDir, now, DefaultZone2MaxBytes)
	if len(secFull) > DefaultZone2MaxBytes {
		t.Fatalf("saturated Zone-2 exceeded 550 B cap: len=%d\n%s", len(secFull), secFull)
	}
	if !utf8.ValidString(secFull) {
		t.Fatalf("saturated Zone-2 produced invalid UTF-8: %q", secFull)
	}
	if !strings.Contains(secFull, "\n- ⚠ Pipeline: ") || strings.Count(secFull, "⚠ Pipeline:") != 1 {
		t.Fatalf("expected ⚠ Pipeline line preserved under saturated topics, got:\n%s", secFull)
	}

	// 4. Tight byte budget (85 B) -> stays strictly <= 85 B, valid UTF-8, still contains ⚠ Pipeline:.
	secTight := FormatZone2Section(vaultDir, now, 85)
	if len(secTight) > 85 || !utf8.ValidString(secTight) || !strings.Contains(secTight, "\n- ⚠ Pipeline: ") {
		t.Fatalf("unexpected tight-budget Zone-2 (len=%d): %q", len(secTight), secTight)
	}

	// 5. Healthy with topics -> omits ⚠ Pipeline: cleanly.
	if err := os.Remove(filepath.Join(vaultDir, "triggers.yaml")); err != nil {
		t.Fatal(err)
	}
	kernel.RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", true, "", now)
	secHealthy := FormatZone2Section(vaultDir, now, DefaultZone2MaxBytes)
	if secHealthy == "" || strings.Contains(secHealthy, "⚠ Pipeline:") {
		t.Fatalf("expected healthy Zone-2 with topics to omit ⚠ Pipeline warning, got:\n%s", secHealthy)
	}
}

func TestShouldSuppressRoutineSchedule_MorningBriefExemptFromIdleButHonorsOOO(t *testing.T) {
	vaultDir := t.TempDir()
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	// Evaluate at 07:30 PST after 6h overnight sleep (last human activity 01:30 PST -> >= 4h DefaultIdleAfter).
	now := time.Date(2026, 12, 23, 7, 30, 0, 0, loc)
	lastActive := now.Add(-6 * time.Hour)
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory", "radar"), 0o700); err != nil {
		t.Fatal(err)
	}
	presJSON, _ := json.Marshal(PresenceState{
		LastHumanActivityAt: lastActive.UTC().Format(time.RFC3339),
	})
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "radar", "presence.json"), presJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Overnight idle_sleep: morning-brief (bare & core/) MUST run; generic routine schedule MUST suppress.
	for _, id := range []string{"morning-brief", "core/morning-brief"} {
		if sup, reason := ShouldSuppressRoutineSchedule(vaultDir, id, "morning-brief", now); sup || reason != "" {
			t.Fatalf("expected %s exempt from overnight idle_sleep, got suppressed=%v reason=%q", id, sup, reason)
		}
	}
	if sup, reason := ShouldSuppressRoutineSchedule(vaultDir, "custom-routine", "custom-skill", now); !sup || reason != "idle_sleep" {
		t.Fatalf("expected custom routine suppressed with idle_sleep, got suppressed=%v reason=%q", sup, reason)
	}
	for _, id := range []string{"sleep-consolidate", "core/sleep-consolidate"} {
		if sup, reason := ShouldSuppressRoutineSchedule(vaultDir, id, "sleep-consolidate", now); sup || reason != "" {
			t.Fatalf("expected %s exempt from idle_sleep, got suppressed=%v reason=%q", id, sup, reason)
		}
	}

	// 2. Active outOfOffice calendar slot (holidays / OOO): morning-brief MUST still suppress with out_of_office!
	if err := pulse.SaveCalendarCache(context.Background(), vaultDir, []pulse.CalendarSlot{{
		ID:             "ooo-holiday",
		EventType:      "outOfOffice",
		ResponseStatus: "accepted",
		AllDay:         true,
		StartAt:        "2026-12-23",
		EndAt:          "2026-12-26",
	}}); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(pulse.CalendarCachePath(vaultDir), now, now)
	for _, id := range []string{"morning-brief", "core/morning-brief"} {
		if sup, reason := ShouldSuppressRoutineSchedule(vaultDir, id, "morning-brief", now); !sup || reason != "out_of_office" {
			t.Fatalf("expected %s suppressed during out_of_office, got suppressed=%v reason=%q", id, sup, reason)
		}
	}
	// sleep-consolidate remains exempt even during OOO.
	if sup, reason := ShouldSuppressRoutineSchedule(vaultDir, "core/sleep-consolidate", "sleep-consolidate", now); sup || reason != "" {
		t.Fatalf("expected sleep-consolidate still exempt during OOO, got suppressed=%v reason=%q", sup, reason)
	}
}

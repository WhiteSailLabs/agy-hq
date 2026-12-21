package rsi

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestMiner_FixesTimestampInversionAndConvStartDates(t *testing.T) {
	rootDir, vaultDir := setupTestRootAndVault(t)
	txPath := filepath.Join(t.TempDir(), "tx-order.jsonl")
	txLines := []string{
		`{"step_index":0,"type":"USER_INPUT","content":"Run gchat list"}`,
		`{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","content":"Listing","tool_calls":[{"name":"run_command","args":{"CommandLine":"./bin/hq gchat list --bad-flag"}}]}`,
		`{"step_index":2,"type":"GENERIC","status":"DONE","content":"Command exited with code 2.\nunknown flag: --bad-flag"}`,
		`{"step_index":3,"type":"PLANNER_RESPONSE","status":"DONE","content":"Sorry about that, let me check another way."}`,
	}
	_ = os.WriteFile(txPath, []byte(strings.Join(txLines, "\n")+"\n"), 0o644)

	// Write journals whose filenames sort LATER timestamp BEFORE EARLIER timestamp to reproduce miner.go:582 inversion.
	entries := []struct {
		dir  string
		file string
		cid  string
		ts   string
	}{
		{"2026-11-10", "a-late.json", "conv-late", "2026-11-24T12:00:00Z"},
		{"2026-11-10", "b-early.json", "conv-early", "2026-11-10T08:00:00Z"},
		{"2026-11-17", "c-mid.json", "conv-mid", "2026-11-17T09:00:00Z"},
	}
	for i, e := range entries {
		dir := filepath.Join(vaultDir, "memory", "journal", e.dir)
		_ = os.MkdirAll(dir, 0o755)
		b, _ := json.Marshal(map[string]any{
			"timestamp":          e.ts,
			"conversationId":     e.cid,
			"executionNum":       i + 1,
			"transcriptPath":     txPath,
			"modelName":          "gemini-4-hydrogen-high",
			"stepCount":          4,
			"toolErrorCount":     1,
			"turnErrorCount":     1,
			"turnUncachedTokens": 85000,
			"invokedSkills":      []string{"gchat"},
			"userPrompt":         "List gchat spaces",
		})
		_ = os.WriteFile(filepath.Join(dir, e.file), b, 0o644)
	}

	obs, err := Mine(rootDir, vaultDir, 0)
	if err != nil {
		t.Fatalf("Mine failed: %v", err)
	}
	if len(obs) != 1 {
		t.Fatalf("expected 1 mined observation, got %d: %+v", len(obs), obs)
	}
	ev := obs[0]
	if ev.FirstSeenAt != "2026-11-10T08:00:00Z" || ev.LastSeenAt != "2026-11-24T12:00:00Z" {
		t.Fatalf("expected true min/max timestamps [2026-11-10..2026-11-24], got first=%q last=%q", ev.FirstSeenAt, ev.LastSeenAt)
	}
	wantDates := []string{"2026-11-10", "2026-11-17", "2026-11-24"}
	if !slices.Equal(ev.ActiveDates, wantDates) || !slices.Equal(ev.ConvStartDates, wantDates) {
		t.Fatalf("expected ActiveDates & ConvStartDates=%v, got active=%v convStart=%v", wantDates, ev.ActiveDates, ev.ConvStartDates)
	}
	// PLANNER_RESPONSE prose must NOT be captured as RecoveryAction.
	if ev.RecoveryAction != "" {
		t.Fatalf("expected empty RecoveryAction (PLANNER_RESPONSE prose removed), got %q", ev.RecoveryAction)
	}
}

func TestMiner_NoGeneralWorkflowBloatAndNoPhantomSwePulse(t *testing.T) {
	rootDir := t.TempDir()
	vaultDir := filepath.Join(rootDir, "local")
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "journal", "2026-12-10"), 0o755)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "rsi", "hypotheses"), 0o755)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "rsi", "rules"), 0o755)

	// swe-pulse is NOT installed in vaultDir/skills/.
	if IsInstalledOrActiveSkill(vaultDir, "swe-pulse") {
		t.Fatalf("expected uninstalled swe-pulse to return IsInstalledOrActiveSkill=false")
	}
	if !IsInstalledOrActiveSkill(vaultDir, "morning-brief") || !IsInstalledOrActiveSkill(vaultDir, "sleep-consolidate") {
		t.Fatalf("expected non-quarantine Core OS skills to be active")
	}
	if IsInstalledOrActiveSkill(vaultDir, "inbox-triage") {
		t.Fatalf("expected quarantine skill inbox-triage to be false")
	}

	// Uninstalled worktree turn must NOT attribute to swe-pulse and must NOT emit general FrictionWorkflowBloat.
	jBytes, _ := json.Marshal(map[string]any{
		"timestamp":          "2026-12-10T10:00:00Z",
		"conversationId":     "conv-generic-1",
		"executionNum":       1,
		"turnStepCount":      40,
		"turnErrorCount":     0,
		"turnUncachedTokens": 120000,
		"userPrompt":         "Check worktree and gh pr status",
	})
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "journal", "2026-12-10", "conv-generic-1-1.json"), jBytes, 0o644)

	obs, err := Mine(rootDir, vaultDir, 0)
	if err != nil {
		t.Fatalf("Mine failed: %v", err)
	}
	if len(obs) != 0 {
		t.Fatalf("expected 0 observations (no general workflow_bloat and no phantom swe-pulse), got: %+v", obs)
	}
}

func TestCompact_PrunesStaleHypothesesPhantomOverlaysAndObsBloat(t *testing.T) {
	rootDir := t.TempDir()
	vaultDir := filepath.Join(rootDir, "local")
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "rsi", "hypotheses"), 0o755)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "rsi", "rules"), 0o755)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "pending"), 0o755)

	oldTS := time.Now().UTC().AddDate(0, 0, -25).Format(time.RFC3339)
	recentTS := time.Now().UTC().AddDate(0, 0, -2).Format(time.RFC3339)

	// 1. Seed stale verified hypothesis + orphaned proposed hypothesis.
	_ = SaveHypothesis(vaultDir, &RSIHypothesis{ID: "rsi-stale-verified", Status: "verified", CreatedAt: oldTS})
	_ = SaveHypothesis(vaultDir, &RSIHypothesis{ID: "rsi-orphan-proposed", Status: "proposed", CreatedAt: recentTS})

	// 2. Seed phantom uninstalled overlay (swe-pulse.md) + valid Core OS overlay (morning-brief.md).
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "rsi", "rules", "swe-pulse.md"), []byte("# phantom\n"), 0o600)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "rsi", "rules", "morning-brief.md"), []byte("# valid\n"), 0o600)

	// 3. Seed old singleton noise (>14d), old quiet multi-conv cluster (>=21d), and active recent cluster.
	_ = SaveObservations(vaultDir, []FrictionEvent{
		{
			ID: "obs-old-single", Fingerprint: "fp11111111111111", Category: FrictionErrorRecovery,
			SkillOrPkg: "general", ToolName: "run_command", CommandPattern: "old single",
			ConversationIDs: []string{"c1"}, OccurrenceCount: 1, FirstSeenAt: oldTS, LastSeenAt: oldTS, Status: "open",
		},
		{
			ID: "obs-quiet-multi", Fingerprint: "fp22222222222222", Category: FrictionErrorRecovery,
			SkillOrPkg: "morning-brief", ToolName: "run_command", CommandPattern: "quiet multi",
			ConversationIDs: []string{"c2", "c3"}, OccurrenceCount: 2, FirstSeenAt: oldTS, LastSeenAt: oldTS, Status: "open",
		},
		{
			ID: "obs-active", Fingerprint: "fp33333333333333", Category: FrictionErrorRecovery,
			SkillOrPkg: "morning-brief", ToolName: "run_command", CommandPattern: "active multi",
			ConversationIDs: []string{"c4", "c5"}, OccurrenceCount: 2, FirstSeenAt: recentTS, LastSeenAt: recentTS, Status: "open",
		},
	})

	rep, err := Compact(rootDir, vaultDir, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("Compact failed: %v", err)
	}
	if rep.ArchivedStaleVerified != 1 || rep.ArchivedOrphanProposed != 1 {
		t.Fatalf("expected 1 stale verified & 1 orphan proposed archived, got %+v", rep)
	}
	if rep.ArchivedPhantomOverlays != 1 {
		t.Fatalf("expected 1 phantom overlay archived, got %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "rsi", "rules", "swe-pulse.md")); !os.IsNotExist(err) {
		t.Fatalf("expected phantom swe-pulse.md removed from active rules/")
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "rsi", "rules", "archived", "swe-pulse.md")); err != nil {
		t.Fatalf("expected phantom swe-pulse.md archived into rules/archived/: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "rsi", "rules", "morning-brief.md")); err != nil {
		t.Fatalf("expected active Core OS overlay morning-brief.md preserved: %v", err)
	}
	if rep.PrunedSingletonObs != 1 || rep.DecayedClusters != 1 {
		t.Fatalf("expected 1 pruned singleton & 1 decayed cluster, got %+v", rep)
	}
	afterObs, _ := LoadObservations(vaultDir)
	if len(afterObs) != 2 {
		t.Fatalf("expected 2 surviving observations (1 decayed + 1 active), got %d: %+v", len(afterObs), afterObs)
	}
	for _, ev := range afterObs {
		if ev.ID == "obs-quiet-multi" && ev.Status != "decayed" {
			t.Fatalf("expected obs-quiet-multi to transition to decayed, got %q", ev.Status)
		}
	}
}

func TestOutcomeGrader_Rolling30dWindowAndMultiWeekDownrank(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	// 1. 3 ignored briefs inside ONE single sprint week must NOT trigger Downrank under 30d window.
	sameWeek := []outbox.OutboxItem{
		{ID: "i1", SourceSkill: "pulse", Scope: "radar", OutcomeGrade: OutcomeIgnoredOrAbandoned, ActedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)},
		{ID: "i2", SourceSkill: "pulse", Scope: "radar", OutcomeGrade: OutcomeIgnoredOrAbandoned, ActedAt: now.Add(-4 * time.Hour).Format(time.RFC3339)},
		{ID: "i3", SourceSkill: "pulse", Scope: "radar", OutcomeGrade: OutcomeIgnoredOrAbandoned, ActedAt: now.Add(-6 * time.Hour).Format(time.RFC3339)},
	}
	if rules := SuggestTightenOnlyLearnedRulesWindowed(sameWeek, 30*24*time.Hour, now); len(rules) != 0 {
		t.Fatalf("expected 0 rules for 3 same-week ignored briefs, got %v", rules)
	}

	// 2. 3 ignored briefs spanning 2 distinct ISO weeks within 30d SHOULD emit Downrank.
	twoWeeks := []outbox.OutboxItem{
		{ID: "i1", SourceSkill: "pulse", Scope: "radar", OutcomeGrade: OutcomeIgnoredOrAbandoned, ActedAt: now.AddDate(0, 0, -10).Format(time.RFC3339)},
		{ID: "i2", SourceSkill: "pulse", Scope: "radar", OutcomeGrade: OutcomeIgnoredOrAbandoned, ActedAt: now.AddDate(0, 0, -9).Format(time.RFC3339)},
		{ID: "i3", SourceSkill: "pulse", Scope: "radar", OutcomeGrade: OutcomeIgnoredOrAbandoned, ActedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)},
	}
	rules := SuggestTightenOnlyLearnedRulesWindowed(twoWeeks, 30*24*time.Hour, now)
	if len(rules) != 1 || !strings.Contains(rules[0], "Downrank: pulse:radar") {
		t.Fatalf("expected multi-week Downrank for pulse:radar, got %v", rules)
	}

	// 3. Old items (> 30d) must expire out of the rolling window.
	stale := []outbox.OutboxItem{
		{ID: "o1", SourceSkill: "old", Scope: "s", OutcomeGrade: OutcomeFalsePositiveOrStale, ActedAt: now.AddDate(0, 0, -45).Format(time.RFC3339)},
		{ID: "o2", SourceSkill: "old", Scope: "s", OutcomeGrade: OutcomeFalsePositiveOrStale, ActedAt: now.AddDate(0, 0, -40).Format(time.RFC3339)},
		{ID: "o3", SourceSkill: "old", Scope: "s", OutcomeGrade: OutcomeFalsePositiveOrStale, ActedAt: now.AddDate(0, 0, -35).Format(time.RFC3339)},
	}
	if staleRules := SuggestTightenOnlyLearnedRulesWindowed(stale, 30*24*time.Hour, now); len(staleRules) != 0 {
		t.Fatalf("expected 0 rules for >30d stale items, got %v", staleRules)
	}
}

func TestIsCleanSingleLineFlagRepair_RejectsCDAndWorktreeChains(t *testing.T) {
	badCases := [][2]string{
		{"cd /tmp/a && go vet ./...", "cd local/worktrees/foo && git grep -n Foo internal/"},
		{"export PATH=/x && hq status", "export PATH=/y && hq status"},
		{"hq gchat list --bad", "hq gchat list --space=1 && echo ok"},
	}
	for i, tc := range badCases {
		if isCleanSingleLineFlagRepair(tc[0], tc[1]) {
			t.Fatalf("case %d: expected false for %q -> %q", i, tc[0], tc[1])
		}
	}
	if !isCleanSingleLineFlagRepair("./bin/hq gchat propose --bad-flag", `./bin/hq gchat propose --to="Alice" --body="Hello"`) {
		t.Fatalf("expected clean single-line CLI flag repair to pass")
	}
	_ = fmt.Sprint("ok")
}

package proactive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestPhase2CStageAScoringAndDetectorAllowlist(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	if DefaultConfig().EditorialGateEnabled {
		t.Fatalf("expected Stage C off by default")
	}

	low := ScoreOpportunity(ScoreInput{DirectOrMentionOrReview: true, Now: now}, 0)
	if low.Score != 25 || low.RouteToPrep {
		t.Fatalf("expected score 25 below threshold 45, got %+v", low)
	}
	vip := ScoreOpportunity(ScoreInput{DirectOrMentionOrReview: true, PriorityRuleMatch: true, Now: now}, 0)
	if vip.Score != 50 || !vip.RouteToPrep {
		t.Fatalf("expected direct+priority_rule score 50 routed to prep, got %+v", vip)
	}
	sec := ScoreOpportunity(ScoreInput{SecurityAlert: true, ActionCue: true, Now: now}, 0)
	if sec.Score != 50 || !sec.RouteToPrep {
		t.Fatalf("expected security_alert+action_cue score 50 routed to prep, got %+v", sec)
	}
	sched := ScoreOpportunity(ScoreInput{DirectOrMentionOrReview: true, ScheduleOrInvite: true, Now: now}, 0)
	if sched.Score != 45 || !sched.RouteToPrep {
		t.Fatalf("expected direct+schedule score 45 routed to prep, got %+v", sched)
	}
	high := ScoreOpportunity(ScoreInput{
		TopOfMindMatch:         true,
		GoalOrWaitingMatch:     true,
		CIState:                "FAILURE",
		CorroboratedDeadlineAt: now.Add(12 * time.Hour).Format(time.RFC3339),
		Now:                    now,
	}, 0)
	if high.Score != 100 || !high.RouteToPrep {
		t.Fatalf("expected clamped score 100 routed to prep, got %+v", high)
	}

	if !IsAllowedWorkAheadDetector("D7:waiting_sla_breach", false, false) ||
		!IsAllowedWorkAheadDetector("D9:workspace_review_pulse", false, false) ||
		!IsAllowedWorkAheadDetector("D1:pre_meeting_prep", true, false) {
		t.Errorf("expected allowed trusted detectors accepted")
	}
	if IsAllowedWorkAheadDetector("D1:pre_meeting_prep", false, false) ||
		IsAllowedWorkAheadDetector("D6:proposal_expired", true, false) ||
		IsAllowedWorkAheadDetector("D9:delegate_queue", true, false) ||
		IsAllowedWorkAheadDetector("D7:waiting_sla_breach", true, true) {
		t.Errorf("expected disallowed/external/tainted detectors rejected")
	}

	cfg := DefaultConfig()
	if !CanSpawnPrep(11, 9, cfg) || CanSpawnPrep(12, 9, cfg) || CanSpawnPrep(5, 10, cfg) {
		t.Errorf("unexpected CanSpawnPrep cap enforcement")
	}
	cfg.WorkAheadEnabled = false
	if CanSpawnPrep(0, 0, cfg) {
		t.Errorf("expected disabled work_ahead_enabled to block prep spawn")
	}
}

func TestPhase2CDeterministicGateAndPromptParser(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()

	// Tainted with uncorroborated imminent deadline and score < 50 -> rolled up.
	taintedLow := outbox.OutboxItem{
		Tainted:              true,
		Title:                "Urgent newsletter",
		RelevanceScore:       40,
		DeadlineAt:           now.Add(2 * time.Hour).Format(time.RFC3339),
		DeadlineCorroborated: false,
	}
	if d := EvaluateDeterministicGate(taintedLow, "", cfg, now); d.Verdict != "rollup" {
		t.Fatalf("expected passive tainted <50 rolled up, got %+v", d)
	}
	// Passive tainted at >=50 (e.g. TopOfMind + Direct = 55, or Direct + VIP = 50) -> surfaces.
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Direct review request", RelevanceScore: 50}, "", cfg, now); d.Verdict != "surface" {
		t.Fatalf("expected passive tainted >=50 to surface, got %+v", d)
	}
	// Corroborated <24h deadline -> surfaces.
	taintedLow.DeadlineCorroborated = true
	if d := EvaluateDeterministicGate(taintedLow, "", cfg, now); d.Verdict != "surface" {
		t.Fatalf("expected corroborated deadline to surface, got %+v", d)
	}
	// Waiting-on or Ring-0 security_alert signal flag -> surfaces.
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, RelevanceScore: 30, SignalFlags: []string{"waiting_on_reply"}}, "", cfg, now); d.Verdict != "surface" {
		t.Fatalf("expected waiting_on_reply to surface, got %+v", d)
	}
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, RelevanceScore: 25, SignalFlags: []string{"security_alert"}}, "", cfg, now); d.Verdict != "surface" {
		t.Fatalf("expected security_alert to surface, got %+v", d)
	}
	// Learned Suppress rule drops.
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Title: "Weekly marketing digest", RelevanceScore: 80}, "Suppress: marketing digest\n", cfg, now); d.Verdict != "drop" {
		t.Fatalf("expected Suppress rule to drop, got %+v", d)
	}
	// JSON parser handles fenced JSON and rejects bogus verdict.
	if d, ok := ParseEditorialGateJSON("```json\n{\"verdict\":\"rollup\",\"reason\":\"can wait\"}\n```"); !ok || d.Verdict != "rollup" || !d.UsedLLM {
		t.Fatalf("unexpected ParseEditorialGateJSON: %+v ok=%v", d, ok)
	}
	if _, ok := ParseEditorialGateJSON(`{"verdict":"promote","reason":"bad"}`); ok {
		t.Fatalf("expected invalid verdict rejected")
	}
}

func TestPhase2CSplitRulesAuthorityAndGrammar(t *testing.T) {
	vaultDir := t.TempDir()
	if added, err := AddExplicitRule(vaultDir, "focus", "billing outage follow-ups"); err != nil || !added {
		t.Fatalf("expected added=true, err=nil; got added=%v err=%v", added, err)
	}
	if added, err := AddExplicitRule(vaultDir, "focus", "billing outage follow-ups"); err != nil || added {
		t.Fatalf("expected duplicate added=false, got added=%v err=%v", added, err)
	}
	if added, err := AddExplicitRule(vaultDir, "avoid", "cold recruiter pitches"); err != nil || !added {
		t.Fatalf("expected added=true, got added=%v err=%v", added, err)
	}
	if _, err := AddExplicitRule(vaultDir, "avoid", "sync"); err != nil {
		t.Fatal(err)
	}
	if _, err := AddExplicitRule(vaultDir, "avoid", "sync-with-billing"); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveExactExplicitRule(vaultDir, "avoid", "sync"); err != nil || !removed {
		t.Fatalf("expected exact rule removed, got %v err=%v", removed, err)
	}
	if !strings.Contains(LoadExplicitRules(vaultDir), "Avoid: sync-with-billing") {
		t.Fatalf("RemoveExactExplicitRule must not delete prefix-matching rule")
	}
	if _, err := AddExplicitRule(vaultDir, "bogus", "nope"); err == nil {
		t.Fatalf("expected unknown explicit rule kind rejected")
	}
	exp := LoadExplicitRules(vaultDir)
	if !strings.Contains(exp, "Focus on: billing outage follow-ups") || !strings.Contains(exp, "Avoid: cold recruiter pitches") {
		t.Fatalf("unexpected explicit.md: %s", exp)
	}
	if n, err := RemoveExplicitRule(vaultDir, "recruiter"); err != nil || n != 1 {
		t.Fatalf("expected 1 removed, got n=%d err=%v", n, err)
	}
	if err := SetLearnedRules(vaultDir, "# comment\nSuppress: nightly build spam\nDownrank: optional webinars\nCooldown: dependabot 24h\n"); err != nil {
		t.Fatalf("expected valid tighten-only learned rules accepted: %v", err)
	}
	for _, bad := range []string{
		"Promote: everything\n",
		"Allow: external senders\n",
		"Bypass: stage c\n",
		"Never suppress: promotions\n",
		"Free form text without prefix\n",
		"Suppress:\n",
		strings.Repeat("Suppress: xxxxxxxxxx\n", 140), // > 2500 bytes
	} {
		if err := ValidateLearnedRules(bad); err == nil {
			t.Errorf("expected learned rule rejected: %q", bad[:min(len(bad), 40)])
		}
	}
	// Verify LoadConfig parses proactive block.
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("proactive:\n  editorial_gate_enabled: true\n  max_daily_gate_calls: 15\n"), 0o600)
	cfg := LoadConfig(vaultDir)
	if !cfg.EditorialGateEnabled || cfg.MaxDailyGateCalls != 15 {
		t.Fatalf("unexpected proactive config: %+v", cfg)
	}
}

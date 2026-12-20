package proactive

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestPhase2CDefaultsCapsAndDetectorAllowlist(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.WorkAheadEnabled || !cfg.ConsolePrimarySurface || cfg.MobilePushPolicy != "when_away" {
		t.Fatalf("unexpected default proactive switches: %+v", cfg)
	}
	if cfg.MaxDailyPrepSpawns != DefaultMaxDailyPrepSpawns ||
		cfg.MaxActivePrepared != DefaultMaxActivePrepared ||
		cfg.MaxDailyGateCalls != DefaultMaxDailyGateCalls ||
		cfg.MaxInterruptsPerBatch != DefaultMaxInterruptsPerBatch ||
		cfg.MaxTaintedDecidePerHr != DefaultMaxTaintedDecidePerHr ||
		cfg.MaxTaintedDecidePerDay != DefaultMaxTaintedDecidePerDay ||
		cfg.MaxDailyDraftSpawns != DefaultMaxDailyDraftSpawns ||
		len(cfg.ReadRoots) != 0 {
		t.Fatalf("unexpected default Ring-0 caps: %+v", cfg)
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

	if !CanSpawnPrep(11, 9, cfg) || CanSpawnPrep(12, 9, cfg) || CanSpawnPrep(5, 10, cfg) {
		t.Errorf("unexpected CanSpawnPrep cap enforcement")
	}
	cfg.WorkAheadEnabled = false
	if CanSpawnPrep(0, 0, cfg) {
		t.Errorf("expected disabled work_ahead_enabled to block prep spawn")
	}
}

func TestPhase2CDeterministicGateNoArithmeticVetoAndLearnedRules(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()

	// RFC-0041 D3=3B: passive tainted item with low/zero RelevanceScore and no matching learned rule MUST surface (zero arithmetic drop).
	taintedNoScore := outbox.OutboxItem{
		Tainted:              true,
		Title:                "School pickup schedule change",
		RelevanceScore:       0,
		DeadlineAt:           now.Add(2 * time.Hour).Format(time.RFC3339),
		DeadlineCorroborated: false,
	}
	if d := EvaluateDeterministicGate(taintedNoScore, "", cfg, now); d.Verdict != "surface" || d.Reason != "deterministic_pass" {
		t.Fatalf("expected tainted item without arithmetic veto to surface, got %+v", d)
	}
	// Critical untainted -> surfaces even if learned rule matches title.
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Critical: true, Tainted: false, Title: "Marketing digest critical"}, "Suppress: marketing digest\n", cfg, now); d.Verdict != "surface" || d.Reason != "critical_untainted" {
		t.Fatalf("expected critical untainted to surface, got %+v", d)
	}
	// Corroborated <24h deadline -> surfaces.
	taintedNoScore.DeadlineCorroborated = true
	if d := EvaluateDeterministicGate(taintedNoScore, "Suppress: school pickup\n", cfg, now); d.Verdict != "surface" || d.Reason != "corroborated_deadline_lt_24h" {
		t.Fatalf("expected corroborated deadline to surface, got %+v", d)
	}
	// Waiting-on, active goal match, or Ring-0 security_alert signal flag -> surfaces.
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, SignalFlags: []string{"waiting_on_reply"}}, "Downrank: anything\n", cfg, now); d.Verdict != "surface" || d.Reason != "goal_or_waiting_match" {
		t.Fatalf("expected waiting_on_reply to surface, got %+v", d)
	}
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, SignalFlags: []string{"active_goal_match"}}, "", cfg, now); d.Verdict != "surface" || d.Reason != "goal_or_waiting_match" {
		t.Fatalf("expected active_goal_match to surface, got %+v", d)
	}
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, SignalFlags: []string{"security_alert"}}, "Suppress: security\n", cfg, now); d.Verdict != "surface" || d.Reason != "security_alert" {
		t.Fatalf("expected security_alert to surface, got %+v", d)
	}
	// Learned Suppress rule drops.
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Weekly marketing digest"}, "Suppress: marketing digest\n", cfg, now); d.Verdict != "drop" || !strings.Contains(d.Reason, "Suppress: marketing digest") {
		t.Fatalf("expected Suppress rule to drop, got %+v", d)
	}
	// Learned Downrank rule rolls up.
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Optional webinars invite"}, "Downrank: optional webinars\n", cfg, now); d.Verdict != "rollup" || !strings.Contains(d.Reason, "Downrank: optional webinars") {
		t.Fatalf("expected Downrank rule to rollup, got %+v", d)
	}
	// Learned Cooldown: <selector> <dur> rolls up (hours, days, typed selector, and bare selector).
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Dependabot bump stdlib"}, "Cooldown: dependabot 24h\n", cfg, now); d.Verdict != "rollup" || d.Reason != "learned_rule: Cooldown: dependabot 24h" {
		t.Fatalf("expected Cooldown 24h rule to rollup, got %+v", d)
	}
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Nightly build spam report"}, "Cooldown: nightly build spam 7d\n", cfg, now); d.Verdict != "rollup" || d.Reason != "learned_rule: Cooldown: nightly build spam 7d" {
		t.Fatalf("expected Cooldown 7d rule to rollup, got %+v", d)
	}
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Daily build summary"}, "Cooldown: subject:\"build summary\" 12h\n", cfg, now); d.Verdict != "rollup" {
		t.Fatalf("expected typed Cooldown rule to rollup, got %+v", d)
	}
	// Non-positive cooldown duration is ignored.
	if d := EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Dependabot zero cooldown"}, "Cooldown: dependabot 0s\n", cfg, now); d.Verdict != "surface" {
		t.Fatalf("expected zero-duration Cooldown ignored, got %+v", d)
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
		t.Fatalf("expected added=true, err=nil; got added=%v err=%v", added, err)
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

	// Verify LoadConfig parses RFC-0041 guardrail caps + read_roots while silently ignoring legacy keys.
	cfgYAML := strings.Join([]string{
		"proactive:",
		"  editorial_gate_enabled: true",
		"  prep_score_threshold: 80",
		"  passive_tainted_surface_threshold: 90",
		"  max_daily_gate_calls: 15",
		"  max_interrupts_per_batch: 4",
		"  max_tainted_decide_per_hour: 7",
		"  max_tainted_decide_per_day: 18",
		"  max_daily_draft_spawns: 3",
		"  read_roots:",
		"    - /home/user/docs",
		"    - /home/user/projects/app",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := LoadConfig(vaultDir)
	if cfg.MaxDailyGateCalls != 15 ||
		cfg.MaxInterruptsPerBatch != 4 ||
		cfg.MaxTaintedDecidePerHr != 7 ||
		cfg.MaxTaintedDecidePerDay != 18 ||
		cfg.MaxDailyDraftSpawns != 3 {
		t.Fatalf("unexpected proactive config caps: %+v", cfg)
	}
	wantRoots := []string{"/home/user/docs", "/home/user/projects/app"}
	if !reflect.DeepEqual(cfg.ReadRoots, wantRoots) {
		t.Fatalf("ReadRoots = %v, want %v", cfg.ReadRoots, wantRoots)
	}

	// Also verify inline list syntax for read_roots.
	inlineYAML := "proactive:\n  read_roots: [\"/home/user/kb\", \"/home/user/repos\"]\n"
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(inlineYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgInline := LoadConfig(vaultDir)
	if !reflect.DeepEqual(cfgInline.ReadRoots, []string{"/home/user/kb", "/home/user/repos"}) {
		t.Fatalf("inline ReadRoots = %v", cfgInline.ReadRoots)
	}
}

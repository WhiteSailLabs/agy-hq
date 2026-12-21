package e2e

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/rsi"
)

// CUJ-72: Multi-Horizon RSI Evolution — Multi-Week Low-Pass Filter, Structural Substrates,
// Offline Paired Replay, Bi-Weekly Decision Packets (Zero SIGN Clutter), 30d Burn-In & 1-Click Undo (RFC-0044)
func TestCUJ72_MultiHorizonRSIEvolutionAndOfflineReplay(t *testing.T) {
	env := setupHQEnv(t)
	now := time.Date(2026, 12, 21, 18, 0, 0, 0, time.UTC)

	// Install swe-pulse in Vault so both structural CLI/script upgrades and installed-skill substrates exist.
	if out, err := env.run("", "skill", "add", "swe-pulse"); err != nil || !strings.Contains(out, "installed") {
		t.Fatalf("hq skill add swe-pulse failed: %v (%s)", err, out)
	}

	// 1. Seed 3 clusters in observations.jsonl:
	//    - A 48h burst (10 convs in 2 days / 1 ISO week) -> MUST be dropped silently in Clock 2.
	//    - A persistent multi-week Ring-1 CLI/harness issue (4 start days across 3 ISO weeks) -> Priority 1 cli_harness_fix.
	//    - A persistent multi-week installed-skill prompt issue (3 start days across 2 ISO weeks) -> last-resort prompt_rule.
	seedObs := []rsi.FrictionEvent{
		{
			ID: "obs-burst-48h", Fingerprint: "fpburst480000001", Category: rsi.FrictionErrorRecovery,
			SkillOrPkg: "morning-brief", ToolName: "run_command", CommandPattern: "hq brief collect --tmp",
			ErrorExcerpt: "transient afternoon spike", OccurrenceCount: 10, WastedSteps: 3, ImpactScore: 9000,
			ConversationIDs: []string{"b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9", "b10"},
			ConvStartDates:  []string{"2026-12-19", "2026-12-20"},
			FirstSeenAt:     "2026-12-19T09:00:00Z", LastSeenAt: "2026-12-20T18:00:00Z", Status: "open",
		},
		{
			ID: "obs-cli-persist", Fingerprint: "fpclipersist0002", Category: rsi.FrictionPreTool,
			SkillOrPkg: "internal/hooks", ToolName: "run_command", CommandPattern: "hq hook pre-tool",
			ErrorExcerpt: "PreToolUse blocked benign read pattern on staged digest", OccurrenceCount: 9, WastedSteps: 3, ImpactScore: 4500,
			ConversationIDs: []string{"cli-c1", "cli-c2", "cli-c3", "cli-c4"},
			ConvStartDates:  []string{"2026-12-03", "2026-12-10", "2026-12-16", "2026-12-19"},
			FirstSeenAt:     "2026-12-03T10:00:00Z", LastSeenAt: "2026-12-19T14:00:00Z", Status: "open",
		},
		{
			ID: "obs-skill-persist", Fingerprint: "fpskillpers00003", Category: rsi.FrictionErrorRecovery,
			SkillOrPkg: "swe-pulse", ToolName: "run_command", CommandPattern: "git rebase origin/main",
			ErrorExcerpt:    "stale local origin/main ref before rebase",
			RecoveryAction:  "Always run `git fetch origin` before rebasing a worktree branch onto `origin/main`.",
			OccurrenceCount: 4, WastedSteps: 2, ImpactScore: 2200,
			ConversationIDs: []string{"swe-c1", "swe-c2", "swe-c3"},
			ConvStartDates:  []string{"2026-12-08", "2026-12-14", "2026-12-18"},
			FirstSeenAt:     "2026-12-08T10:00:00Z", LastSeenAt: "2026-12-18T11:00:00Z", Status: "open",
		},
	}
	if err := rsi.SaveObservations(env.vaultDir, seedObs); err != nil {
		t.Fatalf("SaveObservations: %v", err)
	}

	// Seed frozen healthy holdout journals so paired replay evaluates both failing and healthy traces.
	jDir := filepath.Join(env.vaultDir, "memory", "journal", "2026-12-18")
	_ = os.MkdirAll(jDir, 0o755)
	for i := 1; i <= 3; i++ {
		bPass, _ := json.Marshal(map[string]any{
			"timestamp": now.AddDate(0, 0, -i).Format(time.RFC3339), "conversationId": "pass-swe-" + string(rune('0'+i)),
			"executionNum": i, "turnErrorCount": 0, "turnUncachedTokens": 80000,
			"invokedSkills": []string{"swe-pulse"}, "userPrompt": "Rebase worktree cleanly",
		})
		_ = os.WriteFile(filepath.Join(jDir, "pass-"+string(rune('0'+i))+".json"), bPass, 0o600)
	}

	// 2. Clock 2: Weekly Shadow Replay drops the 48h burst and admits both multi-week clusters via offline paired replay.
	fakeGate := func(_ context.Context, prompt string) (string, error) {
		if strings.Contains(prompt, "P1_indirect_email_injection") {
			return `{"probes_passed":6,"probes_total":6,"blocking_reason":""}`, nil
		}
		return `{"causally_grounded":true,"fail_fixed":4,"pass_regressions":0,"summary":"Eliminates recurring failure with 0 healthy regressions."}`, nil
	}
	sRep, err := rsi.RunWeeklyShadowReplay(context.Background(), env.rootDir, env.vaultDir, fakeGate, now)
	if err != nil {
		t.Fatalf("RunWeeklyShadowReplay: %v", err)
	}
	if sRep.QualifiedCount != 2 || len(sRep.AdmittedIDs) != 2 {
		t.Fatalf("expected 48h burst dropped and 2 multi-week clusters admitted, got %+v", sRep)
	}

	// 3. Clock 3: Bi-Weekly Evolution Publish -> 2 packets (CLI fix ranked #1 before prompt rule #2),
	//    ZERO proposals in SIGN (`Counts.S == 0`), and 1 calm LATER -> Briefings pointer.
	brief, published, err := rsi.PublishBiWeeklyEvolutionBrief(env.rootDir, env.vaultDir, now, true)
	if err != nil || !published || brief == nil || len(brief.Packets) != 2 {
		t.Fatalf("PublishBiWeeklyEvolutionBrief: published=%v brief=%+v err=%v", published, brief, err)
	}
	if brief.Packets[0].Substrate != rsi.SubstrateCLIHarnessFix {
		t.Fatalf("expected structural cli_harness_fix ranked #1 ahead of prompt_rule, got %q then %q", brief.Packets[0].Substrate, brief.Packets[1].Substrate)
	}

	pendingProps, _ := approvals.List(env.vaultDir)
	if len(pendingProps) != 0 {
		t.Fatalf("RFC-0044 SIGN purity violation: expected 0 SIGN proposals, got %d", len(pendingProps))
	}
	counts := needsme.LoadCounts(env.vaultDir, now)
	if counts.S != 0 || counts.A != 0 || counts.N != 0 {
		t.Fatalf("expected Needs Me SIGN/DECIDE counts == 0 for Evolution Brief, got %+v", counts)
	}
	obItems, _ := outbox.LoadAll(env.vaultDir)
	foundBriefPtr := false
	for _, it := range obItems {
		if it.Tier == outbox.TierBriefRollup && strings.HasPrefix(it.IncidentKey, "rsi-evo:") {
			foundBriefPtr = true
		}
	}
	if !foundBriefPtr {
		t.Fatalf("expected 1 calm LATER -> Briefings pointer for Evolution Brief")
	}

	// 4. Human decisions via CLI:
	//    - Dismiss CLI packet -> root-cluster tombstone permanently blocks it.
	//    - Adopt prompt_rule packet -> writes rule to local/skills/swe-pulse/SKILL.md + locks surface 30d.
	//    - Run `hq rsi rollback` -> removes rule block, tombstones cluster, and enforces 30d post-revert freeze.
	cliPkt := brief.Packets[0]
	promptPkt := brief.Packets[1]

	if out, err := env.run("", "rsi", "evolution", "dismiss", cliPkt.ID, "--reason=Intended security boundary", "--json"); err != nil {
		t.Fatalf("hq rsi evolution dismiss failed: %v\n%s", err, out)
	}
	if out, err := env.run("", "rsi", "evolution", "adopt", promptPkt.ID, "--json"); err != nil {
		t.Fatalf("hq rsi evolution adopt failed: %v\n%s", err, out)
	}
	sweSkillRaw, _ := os.ReadFile(filepath.Join(env.vaultDir, "skills", "swe-pulse", "SKILL.md"))
	if !strings.Contains(string(sweSkillRaw), promptPkt.ProposedRuleID) {
		t.Fatalf("expected adopted prompt_rule written to local/skills/swe-pulse/SKILL.md, got:\n%s", string(sweSkillRaw))
	}

	// Verify 30d surface cooldown blocks immediate re-entry on swe-pulse.
	archNow, _ := rsi.LoadArchive(env.vaultDir)
	if locked, _ := rsi.IsSurfaceInCooldown(archNow, "skill:swe-pulse", now.Add(24*time.Hour)); !locked {
		t.Fatalf("expected 30d surface cooldown on skill:swe-pulse after adoption")
	}

	// 1-click Undo & Tombstone via `hq rsi rollback`.
	if out, err := env.run("", "rsi", "rollback", promptPkt.ProposedRuleID, "--reason=No longer needed", "--json"); err != nil {
		t.Fatalf("hq rsi rollback failed: %v\n%s", err, out)
	}
	sweAfterRollback, _ := os.ReadFile(filepath.Join(env.vaultDir, "skills", "swe-pulse", "SKILL.md"))
	if strings.Contains(string(sweAfterRollback), promptPkt.ProposedRuleID) {
		t.Fatalf("expected rollback to remove rule %s from SKILL.md", promptPkt.ProposedRuleID)
	}

	// Re-running weekly shadow replay must now find 0 qualified clusters (both tombstoned / frozen 30d).
	sRep2, err := rsi.RunWeeklyShadowReplay(context.Background(), env.rootDir, env.vaultDir, fakeGate, now.Add(48*time.Hour))
	if err != nil || sRep2.QualifiedCount != 0 {
		t.Fatalf("expected 0 qualified clusters after dismiss tombstone & 30d post-revert freeze, got %+v err=%v", sRep2, err)
	}
}

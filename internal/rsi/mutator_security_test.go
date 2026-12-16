package rsi

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestResolveTier1TargetAndTCBTraversalPhase0a(t *testing.T) {
	vaultDir := t.TempDir()
	for _, bad := range []string{
		"../../rules/explicit",
		"../USER",
		"foo/bar",
		"UpperCase",
		".hidden",
		"skill..name",
	} {
		if _, _, _, err := ResolveTier1Target(vaultDir, bad); err == nil {
			t.Errorf("expected ResolveTier1Target(%q) to reject traversal/invalid slug", bad)
		}
	}
	if _, _, isOverlay, err := ResolveTier1Target(vaultDir, "morning-brief"); err != nil || !isOverlay {
		t.Fatalf("expected valid slug morning-brief to resolve as overlay, got isOverlay=%v err=%v", isOverlay, err)
	}

	if !IsRing0Path("local/memory/rules/explicit.md") {
		t.Errorf("expected local/memory/rules/explicit.md to be Ring-0 protected")
	}
	if !IsRing0Path("local/USER.md") {
		t.Errorf("expected local/USER.md to be Ring-0 protected")
	}

	if err := checkTierAndQuarantineTargets(&RSIHypothesis{
		Ring:        Ring2SkillTrigger,
		TargetFiles: []string{"../../etc/passwd"},
	}); err == nil {
		t.Errorf("expected checkTierAndQuarantineTargets to reject ..-escaping TargetFiles")
	}
	if err := checkTierAndQuarantineTargets(&RSIHypothesis{
		Ring:         Ring2SkillTrigger,
		ProposedDiff: "--- a/../../outside.md\n+++ b/../../outside.md\n@@ -1 +1 @@\n+x\n",
	}); err == nil {
		t.Errorf("expected checkTierAndQuarantineTargets to reject ..-escaping diff header")
	}
}

func TestComputeSkillDismissalStatsTaintPropagationPhase0a(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)

	it, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "t-idea-1",
		SourceSkill:   "tainted-skill",
		Scope:         "inbox",
		Tier:          outbox.TierIdeasFeed,
		Status:        outbox.StatusDismissed,
		Tainted:       true,
		Title:         "Tainted idea",
		Summary:       "Summary",
		DismissReason: "SECRET_PROMPT_INJECTION",
	}, now)
	if err != nil {
		t.Fatalf("outbox.Add: %v", err)
	}
	_, _ = outbox.RecordDecisionOutcome(vaultDir, it.ID, outbox.StatusDismissed, "", "", "SECRET_PROMPT_INJECTION", "dismissed", now.Add(time.Minute))

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		OriginSkill:     "offer-skill",
		Summary:         "Offer reply",
		CommandArgv:     []string{"/bin/echo", "x"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}
	if err := approvals.RejectProposalWithOptions(vaultDir, prop.ID, approvals.RejectOptions{
		Reason:         "UNTRUSTED_OUTPUT",
		SuppressResume: true,
	}); err != nil {
		t.Fatalf("RejectProposalWithOptions: %v", err)
	}

	stats, err := outbox.ComputeSkillDismissalStats(vaultDir)
	if err != nil {
		t.Fatalf("ComputeSkillDismissalStats: %v", err)
	}
	seen := map[string]outbox.SkillDismissalStat{}
	for _, st := range stats {
		seen[st.Skill] = st
	}
	for _, sk := range []string{"tainted-skill", "offer-skill"} {
		st, ok := seen[sk]
		if !ok {
			t.Fatalf("missing stat for %s (got %+v)", sk, seen)
		}
		if !st.Tainted {
			t.Errorf("expected %s stat to be marked Tainted=true", sk)
		}
		if st.SampleReasons != "" {
			t.Errorf("expected %s SampleReasons to be suppressed, got %q", sk, st.SampleReasons)
		}
	}
}

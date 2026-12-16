package pulse

import (
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestExecuteDecisionSecurityBoundariesPhase0a(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "Echo test",
		CommandArgv: []string{"/bin/echo", "approved-ok"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}

	item, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "sec-item-1",
		SourceSkill: "pulse",
		Scope:       "general",
		Tier:        outbox.TierInterrupt,
		ProposalIDs: []string{prop.ID},
		Title:       "Approve test",
		Summary:     "Choose option",
		Decisions: []outbox.DecisionOption{
			{ID: "app", Label: "Approve", Kind: outbox.ActionApproveProposal, ProposalID: prop.ID},
			{ID: "app-bad", Label: "Approve Bad SHA", Kind: outbox.ActionApproveProposal, ProposalID: prop.ID, ProposalSHA: "000000000000"},
			{ID: "prom", Label: "Promote Goal", Kind: outbox.ActionPromoteGoal, GoalSlug: "sec-goal"},
			{ID: "inv", Label: "Investigate", Kind: outbox.ActionSpawnInvestigation, SkillSlug: "swe-pulse"},
		},
	}, now)
	if err != nil {
		t.Fatalf("outbox.Add: %v", err)
	}

	// S-1: CLI cannot execute approve_proposal
	if _, err := ExecuteDecision(vaultDir, item.ID, "app", now); err == nil {
		t.Fatalf("expected CLI approve_proposal to fail")
	}
	// S-6: CLI cannot execute promote_goal or spawn_investigation
	if _, err := ExecuteDecision(vaultDir, item.ID, "prom", now); err == nil {
		t.Fatalf("expected CLI promote_goal to fail")
	}
	if _, err := ExecuteDecision(vaultDir, item.ID, "inv", now); err == nil {
		t.Fatalf("expected CLI spawn_investigation to fail")
	}
	// S-1: Daemon HTTP rejects mismatched opt.ProposalSHA
	if _, err := ExecuteDecisionWithContext(vaultDir, item.ID, "app-bad", DecisionExecContext{Source: DecisionSourceDaemonHTTP}, now); err == nil {
		t.Fatalf("expected mismatched opt.ProposalSHA to fail")
	}
	// S-1: Daemon HTTP rejects mismatched ExpectedProposalSHA
	if _, err := ExecuteDecisionWithContext(vaultDir, item.ID, "app", DecisionExecContext{Source: DecisionSourceDaemonHTTP, ExpectedProposalSHA: "ffffffffffff"}, now); err == nil {
		t.Fatalf("expected mismatched ExpectedProposalSHA to fail")
	}
	// S-1: Daemon HTTP succeeds with matching ExpectedProposalSHA prefix
	res, err := ExecuteDecisionWithContext(vaultDir, item.ID, "app", DecisionExecContext{
		Source:              DecisionSourceDaemonHTTP,
		ExpectedProposalSHA: prop.SHA256[:12],
	}, now)
	if err != nil || res.NewStatus != outbox.StatusActedHandled {
		t.Fatalf("expected daemon HTTP approve_proposal to succeed, got %+v (%v)", res, err)
	}

	// S-6: Tainted outbox item rejects spawn_investigation, promote_goal, park_until(goalSlug)
	for _, opt := range []outbox.DecisionOption{
		{ID: "inv", Label: "Investigate", Kind: outbox.ActionSpawnInvestigation, SkillSlug: "swe-pulse"},
		{ID: "prom", Label: "Promote", Kind: outbox.ActionPromoteGoal, GoalSlug: "evil-goal"},
		{ID: "park", Label: "Park", Kind: outbox.ActionParkUntil, GoalSlug: "real-goal", ParkHorizon: "24h"},
		{ID: "skip", Label: "Skip", Kind: outbox.ActionSkipChecklist, GoalSlug: "real-goal", ChecklistItemID: "c1"},
	} {
		tainted := outbox.OutboxItem{
			ID:        "t-" + opt.ID,
			Tainted:   true,
			Decisions: []outbox.DecisionOption{opt},
		}
		if err := outbox.ValidateDecisionOptions(&tainted); err == nil {
			t.Errorf("expected tainted ValidateDecisionOptions to reject %s", opt.Kind)
		}
	}

	// S-3: Tainted opt.Reason is ignored on reject_proposal and dismiss_noisy
	tProp, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		Summary:         "Reply draft",
		CommandArgv:     []string{"/bin/echo", "nope"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions tainted prop: %v", err)
	}
	tItem, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "sec-tainted-2",
		SourceSkill: "inbox-triage",
		Scope:       "inbox",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		ProposalIDs: []string{tProp.ID},
		Title:       "Inbound message",
		Summary:     "Check it",
		Decisions: []outbox.DecisionOption{
			{ID: "rej", Label: "Reject", Kind: outbox.ActionRejectProposal, ProposalID: tProp.ID, Reason: "INJECTED_RSI_REASON"},
			{ID: "noisy", Label: "Mute", Kind: outbox.ActionDismissNoisy, Reason: "INJECTED_NOISY_REASON"},
		},
	}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("outbox.Add tainted: %v", err)
	}
	if _, err := ExecuteDecision(vaultDir, tItem.ID, "rej", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("reject tainted: %v", err)
	}
	gotItem, err := outbox.GetByID(vaultDir, tItem.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if strings.Contains(gotItem.DismissReason, "INJECTED_RSI_REASON") {
		t.Fatalf("expected tainted reject reason to be ignored, got %q", gotItem.DismissReason)
	}
	if _, err := ExecuteDecision(vaultDir, tItem.ID, "noisy", now.Add(3*time.Minute)); err != nil {
		t.Fatalf("dismiss_noisy tainted: %v", err)
	}
	gotItem, _ = outbox.GetByID(vaultDir, tItem.ID)
	if strings.Contains(gotItem.DismissReason, "INJECTED_NOISY_REASON") {
		t.Fatalf("expected tainted dismiss_noisy reason to be ignored, got %q", gotItem.DismissReason)
	}
}

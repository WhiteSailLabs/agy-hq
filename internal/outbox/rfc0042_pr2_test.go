package outbox

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestRFC0042_PR2_LinkDraftOfferPrunesTerminalProposalAndDecisionRefs(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	// Stage Draft 1, link it via both ProposalIDs and Decisions, then reject it.
	p1, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft 1",
		Command:         "hq status",
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-100",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = Add(vaultDir, OutboxItem{
		ID:            "card-redraft-1",
		Tier:          TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-100",
		Title:         "Need reply",
		ProposalIDs:   []string{p1.ID},
		Decisions: []DecisionOption{
			{ID: "approve-1", Label: "Approve draft 1", Kind: ActionApproveProposal, ProposalID: p1.ID},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := approvals.RejectProposalWithOptions(vaultDir, p1.ID, approvals.RejectOptions{Reason: "too long", SuppressResume: true}); err != nil {
		t.Fatal(err)
	}

	// Stage Draft 2 with a benign deterministic command and link via Ring-0 LinkDraftOffer.
	p2, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft 2",
		Command:         "uname -s",
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-100",
	})
	if err != nil {
		t.Fatal(err)
	}
	linked, err := LinkDraftOffer(vaultDir, "card-redraft-1", p2, now.Add(time.Minute))
	if err != nil || !linked {
		t.Fatalf("LinkDraftOffer: linked=%v err=%v", linked, err)
	}

	it, err := GetByID(vaultDir, "card-redraft-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(it.ProposalIDs) != 1 || it.ProposalIDs[0] != p2.ID {
		t.Fatalf("expected terminal p1 pruned and only p2 linked, got ProposalIDs=%v", it.ProposalIDs)
	}
	if len(it.Decisions) != 0 {
		t.Fatalf("expected terminal DecisionOption referencing p1 pruned, got Decisions=%+v", it.Decisions)
	}

	// Classify now places card in SIGN (DispSignoffContext).
	pending, newlyExp, err := approvals.ListReadOnly(vaultDir, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	sum, err := approvals.SummarizeInterventions(vaultDir, pending, newlyExp, 7*24*time.Hour, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	ctx := ClassifyContext{
		Pending:            map[string]bool{p2.ID: true},
		Approved:           sum.Approved,
		Rejected:           sum.Rejected,
		SupersededTerminal: sum.SupersededTerminal,
		ExpiredAll:         sum.ExpiredAll,
		Expired7d:          sum.Expired7d,
		ForwardedTo:        sum.ForwardedTo,
		Reconciled:         sum.Reconciled,
	}
	if res := Classify(it, ctx, now.Add(2*time.Minute)); res.Disposition != DispSignoffContext {
		t.Fatalf("expected DispSignoffContext after LinkDraftOffer, got %+v", res)
	}

	// Now approve Draft 2 and verify ReconcileSettledProposals settles card cleanly (zero bounce-back!).
	if _, err := approvals.ApproveFromTrustedDaemon(vaultDir, p2.ID, p2.SHA256); err != nil {
		t.Fatal(err)
	}
	closed, err := ReconcileSettledProposals(vaultDir, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if closed != 1 {
		t.Fatalf("expected ReconcileSettledProposals to settle 1 card after Draft 2 approval, got %d", closed)
	}
	settled, err := GetByID(vaultDir, "card-redraft-1")
	if err != nil {
		t.Fatal(err)
	}
	if settled.Status != StatusExpired || settled.AutoClosedReason != "proposal_approved" {
		t.Fatalf("expected card settled as proposal_approved, got status=%q reason=%q", settled.Status, settled.AutoClosedReason)
	}
}

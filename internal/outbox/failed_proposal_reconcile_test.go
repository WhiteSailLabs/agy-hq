package outbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestReconcileAndClassify_FailedProposalKeepsDonorOpenAndPrunesOnRedraft(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// 1. Stage a failing proposal linked to an open donor card.
	pFail, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Broken gmail offer",
		Command:         "fail",
		CommandArgv:     []string{"/bin/sh", "-c", "echo 'empty value for required parameter to' >&2; exit 1"},
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-fail-1",
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(pFail): %v", err)
	}
	donor, _, err := Add(vaultDir, OutboxItem{
		ID:            "ob-fail-donor",
		SourceSkill:   "inbox-triage",
		Tier:          TierInterrupt,
		Tainted:       true,
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-fail-1",
		Title:         "Confirm delivery window",
		Summary:       "Reply needed.",
		ProposalIDs:   []string{pFail.ID},
		Decisions: []DecisionOption{
			{ID: "app-fail", Label: "Send reply", Kind: ActionApproveProposal, ProposalID: pFail.ID},
		},
	}, now)
	if err != nil {
		t.Fatalf("Add donor: %v", err)
	}

	// Execute failing approval -> returns error and writes Decision="execution_failed".
	if _, execErr := approvals.ApproveProposal(vaultDir, pFail.ID, pFail.SHA256[:12]); execErr == nil {
		t.Fatalf("expected failing proposal to return error")
	}

	// 2. ReconcileSettledProposals MUST NOT close donor card!
	closed, err := ReconcileSettledProposals(vaultDir, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ReconcileSettledProposals: %v", err)
	}
	if closed != 0 {
		t.Fatalf("expected 0 items auto-closed after failed proposal, got %d", closed)
	}
	gotDonor, err := GetByID(vaultDir, donor.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if IsClosedStatus(gotDonor.Status) || gotDonor.AutoClosedReason != "" {
		t.Fatalf("donor card must stay open after failed proposal, got status=%q reason=%q", gotDonor.Status, gotDonor.AutoClosedReason)
	}

	// 3. Classify MUST keep donor visible as DispAsk (NOT DispSettled / unknown_ref!).
	pending, newlyExp, err := approvals.ListReadOnly(vaultDir, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ListReadOnly: %v", err)
	}
	sum, err := approvals.SummarizeInterventions(vaultDir, pending, newlyExp, 7*24*time.Hour, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("SummarizeInterventions: %v", err)
	}
	cls := Classify(gotDonor, ClassifyContext{
		Pending:            map[string]bool{},
		Expired7d:          sum.Expired7d,
		ExpiredAll:         sum.ExpiredAll,
		Approved:           sum.Approved,
		Failed:             sum.Failed,
		Reconciled:         sum.Reconciled,
		Rejected:           sum.Rejected,
		SupersededTerminal: sum.SupersededTerminal,
		ForwardedTo:        sum.ForwardedTo,
	}, now.Add(time.Minute))
	if cls.Disposition != DispAsk || !cls.DraftDiscarded {
		t.Fatalf("expected failed proposal donor to fall through to DispAsk with DraftDiscarded=true, got %+v", cls)
	}

	// 4. Legacy failed record ("decision":"approved" + non-empty "error") ALSO must not close donor.
	legacyDonor, _, err := Add(vaultDir, OutboxItem{
		ID:          "ob-legacy-fail-donor",
		SourceSkill: "inbox-triage",
		Tier:        TierInterrupt,
		Tainted:     true,
		Connector:   "gmail",
		Account:     "work",
		ThreadKey:   "thr-fail-legacy",
		Title:       "Legacy failed send",
		Summary:     "Reply needed.",
		ProposalIDs: []string{"prop-legacy-fail-99"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	legRec := approvals.InterventionRecord{
		Timestamp: now.Format(time.RFC3339),
		Decision:  "approved",
		Error:     "exit status 1",
		Proposal:  approvals.Proposal{ID: "prop-legacy-fail-99", Status: "approved"},
	}
	b, _ := json.Marshal(legRec)
	f, err := os.OpenFile(filepath.Join(vaultDir, "memory", "interventions.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()

	if closedLegacy, err := ReconcileSettledProposals(vaultDir, now.Add(2*time.Minute)); err != nil || closedLegacy != 0 {
		t.Fatalf("legacy failed approved record must not close donor: closed=%d err=%v", closedLegacy, err)
	}
	gotLegacy, _ := GetByID(vaultDir, legacyDonor.ID)
	if IsClosedStatus(gotLegacy.Status) {
		t.Fatalf("legacy donor card should remain open, got status=%q", gotLegacy.Status)
	}

	// 5. Linking a new fixed draft prunes the failed proposal ref, and approving the new draft settles donor cleanly.
	pFixed, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Fixed gmail offer",
		Command:         "ok",
		CommandArgv:     []string{"/bin/echo", "sent"},
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-fail-1",
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(pFixed): %v", err)
	}
	linked, err := LinkDraftOffer(vaultDir, donor.ID, pFixed, now.Add(3*time.Minute))
	if err != nil || !linked {
		t.Fatalf("LinkDraftOffer: linked=%v err=%v", linked, err)
	}
	afterLink, _ := GetByID(vaultDir, donor.ID)
	if len(afterLink.ProposalIDs) != 1 || afterLink.ProposalIDs[0] != pFixed.ID {
		t.Fatalf("expected failed proposal ref pruned on LinkDraftOffer, got %+v", afterLink.ProposalIDs)
	}
	if _, err := approvals.ApproveProposal(vaultDir, pFixed.ID, pFixed.SHA256[:12]); err != nil {
		t.Fatalf("ApproveProposal(pFixed): %v", err)
	}
	closedAfterFix, err := ReconcileSettledProposals(vaultDir, now.Add(4*time.Minute))
	if err != nil || closedAfterFix != 1 {
		t.Fatalf("expected 1 donor closed after fixed proposal succeeded, got closed=%d err=%v", closedAfterFix, err)
	}
	settledDonor, _ := GetByID(vaultDir, donor.ID)
	if !IsClosedStatus(settledDonor.Status) || settledDonor.AutoClosedReason != "proposal_approved" {
		t.Fatalf("expected donor closed with proposal_approved after fixed send, got status=%q reason=%q", settledDonor.Status, settledDonor.AutoClosedReason)
	}
}

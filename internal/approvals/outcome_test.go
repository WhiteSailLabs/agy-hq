package approvals

import (
	"testing"
	"time"
)

func TestNormalizeInterventionAndTimeoutUnknownOutcome(t *testing.T) {
	// Legacy approved+error -> OutcomeFailed.
	legFail := NormalizeIntervention(InterventionRecord{
		Decision: "approved",
		Error:    "exit status 1",
	})
	if !legFail.ExecutionFailed() || legFail.ExecutionSucceeded() || legFail.ExecutionUnknown() {
		t.Fatalf("expected legacy approved+error -> OutcomeFailed, got %+v", legFail)
	}

	// Legacy approved+timeout -> OutcomeUnknown.
	legTimeout := NormalizeIntervention(InterventionRecord{
		Decision: "approved",
		Error:    "command timed out after 2m0s: context deadline exceeded",
	})
	if !legTimeout.ExecutionUnknown() || legTimeout.ExecutionSucceeded() || legTimeout.ExecutionFailed() {
		t.Fatalf("expected legacy approved+timeout -> OutcomeUnknown, got %+v", legTimeout)
	}

	// Real timeout execution records OutcomeUnknown (not OutcomeFailed or OutcomeSucceeded).
	vaultDir := t.TempDir()
	origTimeout := defaultApprovalExecTimeout
	defaultApprovalExecTimeout = 150 * time.Millisecond
	t.Cleanup(func() { defaultApprovalExecTimeout = origTimeout })

	prop, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:  "connector_offer",
		Summary:     "Slow send",
		Command:     "sleep 2",
		CommandArgv: []string{"/bin/sh", "-c", "sleep 2"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}
	if _, appErr := ApproveProposal(vaultDir, prop.ID, prop.SHA256[:12]); appErr == nil {
		t.Fatalf("expected timeout error from ApproveProposal")
	}

	recs, err := LoadInterventions(vaultDir)
	if err != nil || len(recs) != 1 {
		t.Fatalf("LoadInterventions: err=%v len=%d", err, len(recs))
	}
	if !recs[0].ExecutionUnknown() || recs[0].Decision != "execution_unknown" || recs[0].Outcome != OutcomeUnknown {
		t.Fatalf("expected OutcomeUnknown on command timeout, got %+v", recs[0])
	}

	sum, err := SummarizeInterventions(vaultDir, nil, nil, 7*24*time.Hour, time.Now())
	if err != nil {
		t.Fatalf("SummarizeInterventions: %v", err)
	}
	if !sum.Unknown[prop.ID] || sum.Approved[prop.ID] || sum.Failed[prop.ID] {
		t.Fatalf("expected proposal in Unknown set only, got approved=%v failed=%v unknown=%v",
			sum.Approved[prop.ID], sum.Failed[prop.ID], sum.Unknown[prop.ID])
	}
}

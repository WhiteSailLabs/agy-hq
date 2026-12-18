package outbox

import (
	"testing"
	"time"
)

func TestClassifyForwardingCycleDraftDiscardedAndConnectorDegraded(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	// Cycle in ForwardedTo -> settled(unknown_ref).
	ctx := ClassifyContext{
		ForwardedTo: map[string]string{
			"p1": "p2",
			"p2": "p1",
			"p3": "p4",
			"p5": "p6",
		},
		Pending:            map[string]bool{"p4": true},
		Rejected:           map[string]bool{"p6": true},
		RenderedAbsorbKeys: map[string]bool{"pulse:proposal:p4": true},
	}
	rCycle := Classify(OutboxItem{
		ID: "it-cycle", Tier: TierInterrupt, Status: StatusPending,
		ProposalIDs: []string{"p1"}, CreatedAt: now.Add(-time.Hour).Format(time.RFC3339),
	}, ctx, now)
	if rCycle.Disposition != DispSettled || rCycle.Reason != "unknown_ref" || !rCycle.HasRefCycle {
		t.Fatalf("expected cycle -> settled(unknown_ref), got %+v", rCycle)
	}

	// Forwarded restage/supersede to pending -> signoff_context (non-pulse).
	rFwd := Classify(OutboxItem{
		ID: "it-fwd", Tier: TierBriefRollup, Status: StatusPending, SourceSkill: "inbox-triage",
		ProposalIDs: []string{"p3"}, CreatedAt: now.Add(-time.Hour).Format(time.RFC3339),
	}, ctx, now)
	if rFwd.Disposition != DispSignoffContext {
		t.Fatalf("expected forwarded pending -> signoff_context, got %+v", rFwd)
	}

	// Rejected draft -> DraftDiscarded=true, strips dead proposal buttons, falls through to ask.
	rRej := Classify(OutboxItem{
		ID: "it-rej", Tier: TierInterrupt, Status: StatusPending, SourceSkill: "inbox-triage",
		Tainted: true, PrepCompleted: true, ProposalIDs: []string{"p5"},
		Decisions: []DecisionOption{{ID: "app", Label: "Approve", Kind: ActionApproveProposal, ProposalID: "p5"}},
		CreatedAt: now.Add(-time.Hour).Format(time.RFC3339),
	}, ctx, now)
	if rRej.Disposition != DispAsk || !rRej.DraftDiscarded || len(rRej.LiveDecisions) != 0 {
		t.Fatalf("expected rejected draft fallthrough to ask with DraftDiscarded, got %+v", rRej)
	}

	// R3-7: IsDueWake respects connector_degraded on WakePredicate.
	snoozedItem := OutboxItem{
		ID: "it-snz", Tier: TierInterrupt, Status: StatusSnoozed,
		SnoozeUntil: now.Add(-time.Minute).Format(time.RFC3339),
		WakePredicate: &WakePredicate{
			Kind:       WakeThreadReply,
			Connector:  "mail",
			Account:    "work",
			FallbackAt: now.Add(-time.Minute).Format(time.RFC3339),
		},
	}
	if IsDueWake(snoozedItem, func(_, _ string) bool { return false }, now) {
		t.Fatalf("expected connector_degraded to suppress IsDueWake")
	}
	if !IsDueWake(snoozedItem, func(_, _ string) bool { return true }, now) {
		t.Fatalf("expected healthy connector to allow IsDueWake at FallbackAt")
	}

	// StatusExpired is closed and UndoResolve restores PrevStatus.
	if !IsClosedStatus(StatusExpired) {
		t.Fatalf("expected StatusExpired closed")
	}
	vaultDir := t.TempDir()
	it, _, err := Add(vaultDir, OutboxItem{Tier: TierInterrupt, Title: "Reopen me", Summary: "s"}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = mutateItem(vaultDir, it.ID, now, func(x *OutboxItem, nowStr string) {
		x.PrevStatus = StatusPending
		x.Status = StatusExpired
		x.AutoClosedAt = nowStr
		x.AutoClosedReason = "aged"
	})
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := UndoResolve(vaultDir, it.ID, "", now.Add(time.Minute))
	if err != nil || reopened.Status != StatusPending || reopened.AutoClosedAt != "" || reopened.PrevStatus != "" {
		t.Fatalf("expected UndoResolve to restore PrevStatus=pending, got %+v err=%v", reopened, err)
	}
}

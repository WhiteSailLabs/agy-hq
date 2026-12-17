package outbox

import (
	"context"
	"testing"
	"time"
)

func TestPhase2DUnifiedTwoPassDispatch(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)

	it, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID:       "ob-deferred-1",
		Tier:     TierInterrupt,
		Critical: true,
		Title:    "Critical outage",
		Summary:  "Check immediately",
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	itOld, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID:       "ob-deferred-old",
		Tier:     TierInterrupt,
		Critical: true,
		Title:    "Old outage",
		Summary:  "Stale",
	}, AddOptions{}, now.Add(-30*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	itNonCrit, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID:      "ob-noncrit-1",
		Tier:    TierInterrupt,
		Title:   "Prepared PR",
		Summary: "Ready in Console",
	}, AddOptions{}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	gateCalls := 0
	prevGate := RegisteredEditorialGate
	defer func() { RegisteredEditorialGate = prevGate }()
	RegisteredEditorialGate = func(_ context.Context, _ string, _ OutboxItem, _ time.Time) EditorialGateDecision {
		gateCalls++
		return EditorialGateDecision{Verdict: "surface"}
	}

	// Pass 1 while Front Desk is offline: commits StatusDelivered + MobileQueuedAt + FrontDeskDeferred.
	pass1Time := now.Add(10 * time.Minute)
	del, err := DispatchPendingInterruptsUnified(vaultDir, pass1Time, func(item OutboxItem, _ string) (DispatchSurfaceOutcome, error) {
		return DispatchSurfaceOutcome{
			ConsoleSurfaced:   true,
			MobileQueued:      true,
			FrontDeskDeferred: item.Critical,
		}, nil
	})
	if err != nil || len(del) != 3 {
		t.Fatalf("Pass 1 expected 3 delivered, got %d err=%v", len(del), err)
	}
	if gateCalls != 1 {
		t.Fatalf("expected Stage C called once (non-critical only), got %d", gateCalls)
	}

	got1, _ := GetByID(vaultDir, it.ID)
	if got1.Status != StatusDelivered || got1.ConsoleSurfacedAt == "" || got1.MobileQueuedAt == "" || !got1.FrontDeskDeferred || got1.FrontDeskDeliveredAt != "" {
		t.Fatalf("unexpected Pass 1 state on critical item: %+v", got1)
	}
	gotNC, _ := GetByID(vaultDir, itNonCrit.ID)
	if gotNC.Status != StatusDelivered || gotNC.FrontDeskDeferred {
		t.Fatalf("unexpected Pass 1 state on non-critical item: %+v", gotNC)
	}

	// Backdate itOld UpdatedAt past 24h so Pass 2 expires its deferral.
	_ = WithOutboxLock(vaultDir, func() error {
		all, _ := LoadAllUnlocked(vaultDir)
		for i := range all {
			if all[i].ID == itOld.ID {
				all[i].UpdatedAt = pass1Time.Add(-25 * time.Hour).Format(time.RFC3339)
			}
		}
		return SaveCanonicalUnlocked(vaultDir, all)
	})

	// Pass 2 when Front Desk returns: delivers ONLY it (not expired itOld, not non-deferred itNonCrit), 0 Stage C calls.
	var fdIDs []string
	pass2, err := DispatchDeferredFrontDesk(vaultDir, pass1Time.Add(5*time.Minute), func(item OutboxItem, _ string) error {
		fdIDs = append(fdIDs, item.ID)
		return nil
	})
	if err != nil || len(pass2) != 1 || len(fdIDs) != 1 || fdIDs[0] != it.ID {
		t.Fatalf("Pass 2 expected [%s], got %v err=%v", it.ID, fdIDs, err)
	}
	if gateCalls != 1 {
		t.Fatalf("expected Pass 2 NOT to re-run Stage C, gateCalls=%d", gateCalls)
	}
	got1After, _ := GetByID(vaultDir, it.ID)
	if got1After.FrontDeskDeferred || got1After.FrontDeskDeliveredAt == "" {
		t.Fatalf("expected deferral cleared after Pass 2: %+v", got1After)
	}
	gotOldAfter, _ := GetByID(vaultDir, itOld.ID)
	if gotOldAfter.FrontDeskDeferred {
		t.Fatalf("expected >24h deferral cleared without delivery: %+v", gotOldAfter)
	}

	// Already-acted deferred item is skipped by Pass 2.
	itActed, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID:       "ob-acted-mobile",
		Tier:     TierInterrupt,
		Critical: true,
		Title:    "Acted on mobile",
		Summary:  "Done",
	}, AddOptions{}, pass1Time.Add(6*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = DispatchPendingInterruptsUnified(vaultDir, pass1Time.Add(10*time.Minute), func(OutboxItem, string) (DispatchSurfaceOutcome, error) {
		return DispatchSurfaceOutcome{ConsoleSurfaced: true, MobileQueued: true, FrontDeskDeferred: true}, nil
	})
	_, _ = RecordDecisionOutcome(vaultDir, itActed.ID, StatusActedHandled, "", "", "", "Approved on mobile", pass1Time.Add(11*time.Minute))
	pass2b, err := DispatchDeferredFrontDesk(vaultDir, pass1Time.Add(12*time.Minute), func(OutboxItem, string) error {
		t.Fatalf("expected already-acted item skipped in Pass 2")
		return nil
	})
	if err != nil || len(pass2b) != 0 {
		t.Fatalf("expected 0 deferred deliveries for acted item, got %d err=%v", len(pass2b), err)
	}
}

func TestPhase2DSnoozeWithPredicateAndUndoResolve(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)
	it, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID:      "ob-snooze-1",
		Tier:    TierInterrupt,
		Title:   "Wait on review",
		Summary: "PR #7",
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	// Missing fallbackAt fails validation.
	if _, err := SnoozeWithPredicate(vaultDir, it.ID, "", &WakePredicate{Kind: WakeThreadReply}, now); err == nil {
		t.Fatalf("expected missing fallbackAt rejected")
	}
	fb := now.Add(4 * time.Hour).Format(time.RFC3339)
	sn, err := SnoozeWithPredicate(vaultDir, it.ID, "", &WakePredicate{
		Kind:       WakeCIStatusChange,
		Connector:  "github",
		EntityKey:  "org/repo/pull/7",
		FallbackAt: fb,
	}, now)
	if err != nil || sn.Status != StatusSnoozed || sn.SnoozeUntil != fb || sn.WakePredicate == nil || sn.Revision < 2 {
		t.Fatalf("unexpected snoozed item: %+v err=%v", sn, err)
	}

	// Resolve then undo.
	_, err = RecordDecisionOutcome(vaultDir, it.ID, StatusActedHandled, "", "", "", "Resolved", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UndoResolve(vaultDir, it.ID, StatusDelivered, now.Add(2*time.Minute))
	if err != nil || restored.Status != StatusDelivered || restored.ActedAt != "" {
		t.Fatalf("unexpected undone item: %+v err=%v", restored, err)
	}
}

package events

import (
	"errors"
	"testing"
	"time"
)

func TestRFC0045DraftPredicatesAndWatcherExclusion(t *testing.T) {
	autoEv := Event{
		Source:   "connector:work-mail",
		ScopeKey: "draft:ob-1",
		Metadata: map[string]string{"auto_draft": "1", "requires_ack": "1"},
	}
	manualEv := Event{
		Source:   "connector:work-mail",
		ScopeKey: "draft:ob-1",
		Metadata: map[string]string{"owner_initiated_draft": "1", "requires_ack": "1"},
	}
	triageEv := Event{
		Source:   "connector:work-mail",
		ScopeKey: "watch:triage",
		Metadata: map[string]string{"requires_ack": "1"},
	}

	if !IsDraftEvent(autoEv) || !IsAutoDraftEvent(autoEv) || IsOwnerInitiatedDraftEvent(autoEv) {
		t.Fatalf("unexpected predicates for autoEv")
	}
	if !IsDraftEvent(manualEv) || !IsOwnerInitiatedDraftEvent(manualEv) || IsAutoDraftEvent(manualEv) {
		t.Fatalf("unexpected predicates for manualEv")
	}
	if IsDraftEvent(triageEv) || IsAutoDraftEvent(triageEv) || IsOwnerInitiatedDraftEvent(triageEv) {
		t.Fatalf("unexpected predicates for triageEv")
	}
	if isWatcherEvent(autoEv) || isWatcherEvent(manualEv) {
		t.Fatalf("expected draft events excluded from isWatcherEvent (OBS-2)")
	}
	if !isWatcherEvent(triageEv) {
		t.Fatalf("expected triageEv included in isWatcherEvent")
	}
}

func TestRFC0045FinalizeAutoDraftCleanDeclineVsError(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

	// Case 1: Clean Stop (errMsg == "") on unacked auto-draft archives as StatusDone + draft_outcome=declined.
	ev1, _, err := Enqueue(vaultDir, Event{
		Source:               "connector:work-mail",
		ScopeKey:             "draft:ob-clean",
		DedupKey:             "autodraft:ob-clean:r1",
		DedupIncludesDropped: true,
		Title:                "Auto-draft ob-clean",
		MaxAttempts:          1,
		Metadata:             map[string]string{"auto_draft": "1", "requires_ack": "1", "draft_target_card_id": "ob-clean"},
	}, now)
	if err != nil {
		t.Fatalf("Enqueue(clean): %v", err)
	}
	batches, _, err := LeaseNextBatches(vaultDir, now, 5*time.Minute)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	if err := BindBatchConversation(vaultDir, batches[0].EventIDs(), "conv-clean-1", now, 5*time.Minute); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}
	comp, req, drop, err := FinalizeByConversationWithError(vaultDir, "conv-clean-1", "", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("FinalizeByConversationWithError(clean): %v", err)
	}
	if len(comp) != 1 || len(req) != 0 || len(drop) != 0 {
		t.Fatalf("expected clean auto-draft decline => comp=1 req=0 drop=0, got comp=%d req=%d drop=%d", len(comp), len(req), len(drop))
	}
	archived, _ := List(vaultDir, "", true, 50)
	var got1 *Event
	for i := range archived {
		if archived[i].ID == ev1.ID {
			got1 = &archived[i]
		}
	}
	if got1 == nil || got1.Status != StatusDone || got1.Metadata["draft_outcome"] != "declined" {
		t.Fatalf("expected archived StatusDone + draft_outcome=declined, got %+v", got1)
	}

	// Case 2: Error Stop (errMsg != "") on unacked auto-draft drops as StatusDropped.
	ev2, _, err := Enqueue(vaultDir, Event{
		Source:               "connector:work-mail",
		ScopeKey:             "draft:ob-err",
		DedupKey:             "autodraft:ob-err:r1",
		DedupIncludesDropped: true,
		Title:                "Auto-draft ob-err",
		MaxAttempts:          1,
		Metadata:             map[string]string{"auto_draft": "1", "requires_ack": "1", "draft_target_card_id": "ob-err"},
	}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("Enqueue(err): %v", err)
	}
	batches, _, _ = LeaseNextBatches(vaultDir, now.Add(2*time.Minute), 5*time.Minute)
	_ = BindBatchConversation(vaultDir, batches[0].EventIDs(), "conv-err-1", now.Add(2*time.Minute), 5*time.Minute)
	comp2, _, drop2, err := FinalizeByConversationWithError(vaultDir, "conv-err-1", "worker crashed", now.Add(3*time.Minute))
	if err != nil || len(comp2) != 0 || len(drop2) != 1 || drop2[0].ID != ev2.ID {
		t.Fatalf("expected error auto-draft to drop: comp=%d drop=%+v err=%v", len(comp2), drop2, err)
	}

	// Case 3: Clean Stop on unacked manual owner-initiated draft still drops (surfaces Failed · Retry).
	ev3, _, err := Enqueue(vaultDir, Event{
		Source:      "connector:work-mail",
		ScopeKey:    "draft:ob-manual",
		DedupKey:    "draft:ob-manual:r1:1",
		Title:       "Manual draft ob-manual",
		MaxAttempts: 1,
		Metadata:    map[string]string{"owner_initiated_draft": "1", "requires_ack": "1", "draft_target_card_id": "ob-manual"},
	}, now.Add(4*time.Minute))
	if err != nil {
		t.Fatalf("Enqueue(manual): %v", err)
	}
	batches, _, _ = LeaseNextBatches(vaultDir, now.Add(4*time.Minute), 5*time.Minute)
	_ = BindBatchConversation(vaultDir, batches[0].EventIDs(), "conv-manual-1", now.Add(4*time.Minute), 5*time.Minute)
	comp3, _, drop3, err := FinalizeByConversationWithError(vaultDir, "conv-manual-1", "", now.Add(5*time.Minute))
	if err != nil || len(comp3) != 0 || len(drop3) != 1 || drop3[0].ID != ev3.ID {
		t.Fatalf("expected unacked manual draft to drop: comp=%d drop=%+v err=%v", len(comp3), drop3, err)
	}
}

func TestRFC0045HasReadyPendingReadOnlyAndAtomicReplace(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)

	if HasReadyPendingReadOnly(vaultDir, now) {
		t.Fatalf("expected empty queue => HasReadyPendingReadOnly=false")
	}

	// Future AvailableAt is NOT ready.
	_, _, err := Enqueue(vaultDir, Event{
		Source:      "connector:work-mail",
		ScopeKey:    "draft:ob-future",
		Title:       "Future auto-draft",
		AvailableAt: now.Add(5 * time.Minute).Format(time.RFC3339),
		Metadata:    map[string]string{"auto_draft": "1"},
	}, now)
	if err != nil {
		t.Fatalf("Enqueue(future): %v", err)
	}
	if HasReadyPendingReadOnly(vaultDir, now) {
		t.Fatalf("expected future AvailableAt => HasReadyPendingReadOnly=false")
	}

	// Ready pending auto-draft is ready and atomically replaced by manual draft.
	_, _, err = Enqueue(vaultDir, Event{
		Source:   "connector:work-mail",
		ScopeKey: "draft:ob-race",
		DedupKey: "autodraft:ob-race:r1",
		Title:    "Auto-draft ob-race",
		Metadata: map[string]string{"auto_draft": "1"},
	}, now)
	if err != nil {
		t.Fatalf("Enqueue(auto): %v", err)
	}
	if !HasReadyPendingReadOnly(vaultDir, now) {
		t.Fatalf("expected ready pending auto-draft => HasReadyPendingReadOnly=true")
	}

	manualEv, replaced, err := EnqueueOrReplacePendingAutoDraft(vaultDir, Event{
		Source:   "connector:work-mail",
		ScopeKey: "draft:ob-race",
		DedupKey: "draft:ob-race:r1:99",
		Title:    "Manual draft ob-race",
		Metadata: map[string]string{"owner_initiated_draft": "1"},
	}, now.Add(time.Second))
	if err != nil {
		t.Fatalf("EnqueueOrReplacePendingAutoDraft: %v", err)
	}
	if !replaced || manualEv.ID == "" {
		t.Fatalf("expected replaced=true, got replaced=%v manual=%s", replaced, manualEv.ID)
	}

	// Lease the manual event; now a second EnqueueOrReplacePendingAutoDraft must return ErrDraftAlreadyLeased,
	// and HasReadyPendingReadOnly must return false (leased scope blocks).
	batches, _, err := LeaseNextBatches(vaultDir, now.Add(2*time.Second), 5*time.Minute)
	if err != nil || len(batches) != 1 || batches[0].Events[0].ID != manualEv.ID {
		t.Fatalf("expected manual event leased, got %+v err=%v", batches, err)
	}
	if HasReadyPendingReadOnly(vaultDir, now.Add(2*time.Second)) {
		t.Fatalf("expected leased-only queue => HasReadyPendingReadOnly=false")
	}
	_, _, err = EnqueueOrReplacePendingAutoDraft(vaultDir, Event{
		Source:   "connector:work-mail",
		ScopeKey: "draft:ob-race",
		Title:    "Second manual draft ob-race",
		Metadata: map[string]string{"owner_initiated_draft": "1"},
	}, now.Add(3*time.Second))
	if !errors.Is(err, ErrDraftAlreadyLeased) {
		t.Fatalf("expected ErrDraftAlreadyLeased, got %v", err)
	}
}

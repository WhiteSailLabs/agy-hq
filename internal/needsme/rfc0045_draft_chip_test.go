package needsme

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestRFC0045AutoDraftDroppedNeverSurfacesFailedRetryChip(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)

	autoCard, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-auto-drop",
		Title:       "Auto card",
		Summary:     "summary",
	}, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("outbox.Add(auto): %v", err)
	}
	manualCard, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-manual-drop",
		Title:       "Manual card",
		Summary:     "summary",
	}, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("outbox.Add(manual): %v", err)
	}

	// Enqueue, lease, and fail both an auto-draft and a manual draft.
	if _, _, err := events.Enqueue(vaultDir, events.Event{
		Source:      "connector:work-mail",
		ScopeKey:    "draft:" + autoCard.ID,
		Title:       "Auto-draft " + autoCard.ID,
		MaxAttempts: 1,
		Metadata:    map[string]string{"auto_draft": "1", "requires_ack": "1", "draft_target_card_id": autoCard.ID},
	}, now.Add(-5*time.Minute)); err != nil {
		t.Fatalf("Enqueue(auto): %v", err)
	}
	if _, _, err := events.Enqueue(vaultDir, events.Event{
		Source:      "connector:work-mail",
		ScopeKey:    "draft:" + manualCard.ID,
		Title:       "Manual draft " + manualCard.ID,
		MaxAttempts: 1,
		Metadata:    map[string]string{"owner_initiated_draft": "1", "requires_ack": "1", "draft_target_card_id": manualCard.ID},
	}, now.Add(-5*time.Minute)); err != nil {
		t.Fatalf("Enqueue(manual): %v", err)
	}

	batches, _, err := events.LeaseNextBatches(vaultDir, now.Add(-4*time.Minute), 5*time.Minute)
	if err != nil || len(batches) != 2 {
		t.Fatalf("expected 2 leased batches, got %d err=%v", len(batches), err)
	}
	for i, b := range batches {
		cid := "conv-drop-" + string(rune('a'+i))
		_ = events.BindBatchConversation(vaultDir, b.EventIDs(), cid, now.Add(-4*time.Minute), 5*time.Minute)
		_, _, _, _ = events.FinalizeByConversationWithError(vaultDir, cid, "boom", now.Add(-2*time.Minute))
	}

	inFlight := loadInFlightByCard(vaultDir, now)
	if info, exists := inFlight[autoCard.ID]; exists {
		t.Fatalf("expected dropped auto-draft to never surface Failed · Retry chip, got %+v", info)
	}
	manualInfo, exists := inFlight[manualCard.ID]
	if !exists || manualInfo.Status != "failed" {
		t.Fatalf("expected dropped manual draft to keep Failed · Retry chip, got exists=%v info=%+v", exists, manualInfo)
	}
}

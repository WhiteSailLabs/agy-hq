package outbox

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestRFC0046TaintedThreadCooldownAfterActedHandled(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	cfg := DefaultAttentionConfig()
	cfg.QuietHours.Enabled = false

	basePrev := func(status string) OutboxItem {
		return OutboxItem{
			ID:               "ob-prev-1",
			CreatedAt:        now.Add(-90 * time.Minute).Format(time.RFC3339),
			UpdatedAt:        now.Add(-60 * time.Minute).Format(time.RFC3339),
			ActedAt:          now.Add(-60 * time.Minute).Format(time.RFC3339),
			SourceEventAt:    now.Add(-95 * time.Minute).Format(time.RFC3339),
			SourceSkill:      "inbox-triage",
			Scope:            "triage",
			Tier:             TierInterrupt,
			Status:           status,
			Title:            "Deploy blocker PROJ-123",
			Summary:          "Initial alert on PROJ-123",
			Tainted:          true,
			Connector:        "mail",
			Account:          "work",
			ThreadKey:        "thread-proj-123",
			ProcessedItemIDs: []string{"mail:work:msg-1"},
		}
	}

	makeIncoming := func(sourceEventAt string, processedIDs []string) OutboxItem {
		return OutboxItem{
			CreatedAt:        now.Format(time.RFC3339),
			SourceEventAt:    sourceEventAt,
			SourceSkill:      "inbox-triage",
			Scope:            "triage",
			Tier:             TierInterrupt,
			Status:           StatusPending,
			Title:            "Deploy blocker PROJ-123", // same title to also verify topic/semantic bypass on acted_handled
			Summary:          "Follow-up question on PROJ-123",
			Tainted:          true,
			Connector:        "mail",
			Account:          "work",
			ThreadKey:        "thread-proj-123",
			ProcessedItemIDs: processedIDs,
		}
	}

	t.Run("acted_handled_new_reply_disjoint_ids_allowed", func(t *testing.T) {
		prev := basePrev(StatusActedHandled)
		inc := makeIncoming(now.Add(-5*time.Minute).Format(time.RFC3339), []string{"mail:work:msg-2"})
		ev, cooled := evaluateDeliveryInternal([]OutboxItem{prev}, cfg, now, inc, false)
		if cooled || ev.DowngradedBy != "" || ev.Tier != TierInterrupt {
			t.Fatalf("expected new reply after StatusActedHandled to pass cooldown, got cooled=%v downgraded=%q tier=%q", cooled, ev.DowngradedBy, ev.Tier)
		}
	})

	t.Run("dismissed_still_blocked_by_thread_cooldown", func(t *testing.T) {
		prev := basePrev(StatusDismissed)
		inc := makeIncoming(now.Add(-5*time.Minute).Format(time.RFC3339), []string{"mail:work:msg-2"})
		ev, cooled := evaluateDeliveryInternal([]OutboxItem{prev}, cfg, now, inc, false)
		if !cooled || ev.DowngradedBy != "thread_cooldown" || ev.Tier != TierSilentLedger {
			t.Fatalf("expected StatusDismissed to remain cooled, got cooled=%v downgraded=%q tier=%q", cooled, ev.DowngradedBy, ev.Tier)
		}
	})

	t.Run("expired_still_blocked_by_thread_cooldown", func(t *testing.T) {
		prev := basePrev(StatusExpired)
		inc := makeIncoming(now.Add(-5*time.Minute).Format(time.RFC3339), []string{"mail:work:msg-2"})
		ev, cooled := evaluateDeliveryInternal([]OutboxItem{prev}, cfg, now, inc, false)
		if !cooled || ev.DowngradedBy != "thread_cooldown" {
			t.Fatalf("expected StatusExpired to remain cooled, got cooled=%v downgraded=%q", cooled, ev.DowngradedBy)
		}
	})

	t.Run("overlapping_processed_id_blocked", func(t *testing.T) {
		prev := basePrev(StatusActedHandled)
		inc := makeIncoming(now.Add(-5*time.Minute).Format(time.RFC3339), []string{"mail:work:msg-1", "mail:work:msg-2"})
		ev, cooled := evaluateDeliveryInternal([]OutboxItem{prev}, cfg, now, inc, false)
		if !cooled || ev.DowngradedBy != "thread_cooldown" {
			t.Fatalf("expected replayed/overlapping ProcessedItemIDs to stay cooled, got cooled=%v downgraded=%q", cooled, ev.DowngradedBy)
		}
	})

	t.Run("empty_processed_ids_blocked", func(t *testing.T) {
		prev := basePrev(StatusActedHandled)
		inc := makeIncoming(now.Add(-5*time.Minute).Format(time.RFC3339), nil)
		ev, cooled := evaluateDeliveryInternal([]OutboxItem{prev}, cfg, now, inc, false)
		if !cooled || ev.DowngradedBy != "thread_cooldown" {
			t.Fatalf("expected empty ProcessedItemIDs to stay cooled, got cooled=%v downgraded=%q", cooled, ev.DowngradedBy)
		}
	})

	t.Run("stale_or_equal_source_event_at_blocked", func(t *testing.T) {
		prev := basePrev(StatusActedHandled)
		for _, ts := range []string{prev.ActedAt, now.Add(-70 * time.Minute).Format(time.RFC3339), ""} {
			inc := makeIncoming(ts, []string{"mail:work:msg-2"})
			ev, cooled := evaluateDeliveryInternal([]OutboxItem{prev}, cfg, now, inc, false)
			if !cooled || ev.DowngradedBy != "thread_cooldown" {
				t.Fatalf("expected SourceEventAt=%q <= ActedAt to stay cooled, got cooled=%v downgraded=%q", ts, cooled, ev.DowngradedBy)
			}
		}
	})

	t.Run("open_delivered_item_still_blocked", func(t *testing.T) {
		prev := basePrev(StatusDelivered)
		inc := makeIncoming(now.Add(-5*time.Minute).Format(time.RFC3339), []string{"mail:work:msg-2"})
		ev, cooled := evaluateDeliveryInternal([]OutboxItem{prev}, cfg, now, inc, false)
		if !cooled || ev.DowngradedBy != "thread_cooldown" {
			t.Fatalf("expected open delivered item to stay cooled, got cooled=%v downgraded=%q", cooled, ev.DowngradedBy)
		}
	})

	t.Run("end_to_end_add_with_options_after_acted_handled", func(t *testing.T) {
		vaultDir := t.TempDir()
		first, cooled, err := AddWithOptions(vaultDir, OutboxItem{
			SourceSkill:      "inbox-triage",
			Scope:            "triage",
			Tier:             TierInterrupt,
			Title:            "Review PROJ-123 rollback",
			Summary:          "Need approval before rollback",
			PrepCompleted:    true,
			PrepSummary:      "Verify staging health first.",
			Tainted:          true,
			Connector:        "mail",
			Account:          "work",
			ThreadKey:        "th-rollback-123",
			SourceEventAt:    now.Add(-2 * time.Hour).Format(time.RFC3339),
			ProcessedItemIDs: []string{"mail:work:m1"},
		}, AddOptions{}, now.Add(-2*time.Hour))
		if err != nil || cooled {
			t.Fatalf("seed AddWithOptions failed: cooled=%v err=%v", cooled, err)
		}
		closed, err := CloseIfFresh(vaultDir, first.ID, InboundContentAt(first), "linked_task_completed", "", "Completed fix-proj-123", nil, now.Add(-30*time.Minute))
		if err != nil || !closed {
			t.Fatalf("CloseIfFresh failed: closed=%v err=%v", closed, err)
		}
		second, cooled2, err := AddWithOptions(vaultDir, OutboxItem{
			SourceSkill:      "inbox-triage",
			Scope:            "triage",
			Tier:             TierInterrupt,
			Title:            "Review PROJ-123 rollback",
			Summary:          "Follow-up: staging failed check",
			PrepCompleted:    true,
			PrepSummary:      "Inspect failing health probe.",
			Tainted:          true,
			Connector:        "mail",
			Account:          "work",
			ThreadKey:        "th-rollback-123",
			SourceEventAt:    now.Add(-5 * time.Minute).Format(time.RFC3339),
			ProcessedItemIDs: []string{"mail:work:m2"},
		}, AddOptions{}, now)
		if err != nil {
			t.Fatalf("second AddWithOptions error: %v", err)
		}
		if cooled2 || second.DowngradedBy != "" || second.Tier != TierInterrupt {
			t.Fatalf("expected post-acted_handled new reply to open fresh TierInterrupt, got cooled=%v downgraded=%q tier=%q", cooled2, second.DowngradedBy, second.Tier)
		}
	})
}

func TestRFC0046InboundContentAtImmunityAndUpdates(t *testing.T) {
	vaultDir := t.TempDir()
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

	seed, cooled, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:      "inbox-triage",
		Scope:            "triage",
		Tier:             TierInterrupt,
		Title:            "Investigate PROJ-456 latency",
		Summary:          "P99 spiked on checkout service",
		PrepCompleted:    true,
		PrepSummary:      "Check recent index migration.",
		Tainted:          true,
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        "th-proj-456",
		SourceEventAt:    t0.Add(-5 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:p1"},
	}, AddOptions{}, t0)
	if err != nil || cooled {
		t.Fatalf("seed failed: cooled=%v err=%v", cooled, err)
	}
	wm := InboundContentAt(seed)
	if wm != t0.Add(-5*time.Minute).Format(time.RFC3339) {
		t.Fatalf("expected SourceEventAt watermark, got %q", wm)
	}

	// 1. LinkDraftOffer bumps Revision++ without inbound content -> InboundContentAt unchanged.
	linked, err := LinkDraftOffer(vaultDir, seed.ID, approvals.Proposal{
		ID:              "prop-draft-1",
		TargetConnector: "mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-proj-456",
	}, t0.Add(2*time.Minute))
	if err != nil || !linked {
		t.Fatalf("LinkDraftOffer failed: linked=%v err=%v", linked, err)
	}
	afterDraft, err := GetByID(vaultDir, seed.ID)
	if err != nil {
		t.Fatalf("GetByID failed: %v", err)
	}
	if afterDraft.Revision <= seed.Revision {
		t.Fatalf("expected Revision increment on LinkDraftOffer, got %d -> %d", seed.Revision, afterDraft.Revision)
	}
	if HasInboundContentAfter(afterDraft, wm) {
		t.Fatalf("LinkDraftOffer must NOT advance InboundContentAt (wm=%s got=%s)", wm, InboundContentAt(afterDraft))
	}

	// 2. SnoozeWithPredicate + EvaluateWakePredicates -> synthetic Kind="wake" update MUST NOT advance InboundContentAt.
	snoozed, err := SnoozeWithPredicate(vaultDir, seed.ID, t0.Add(5*time.Minute).Format(time.RFC3339), nil, t0.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("SnoozeWithPredicate failed: %v", err)
	}
	if HasInboundContentAfter(snoozed, wm) {
		t.Fatalf("SnoozeWithPredicate must NOT advance InboundContentAt")
	}
	woken, err := WakeSnoozedItems(vaultDir, nil, nil, t0.Add(6*time.Minute))
	if err != nil || len(woken) != 1 {
		t.Fatalf("WakeSnoozedItems failed: woken=%d err=%v", len(woken), err)
	}
	afterWake, err := GetByID(vaultDir, seed.ID)
	if err != nil {
		t.Fatalf("GetByID after wake failed: %v", err)
	}
	if len(afterWake.Updates) == 0 || afterWake.Updates[len(afterWake.Updates)-1].Kind != ItemUpdateKindWake {
		t.Fatalf("expected Kind=%q on wake update, got %+v", ItemUpdateKindWake, afterWake.Updates)
	}
	if HasInboundContentAfter(afterWake, wm) {
		t.Fatalf("automatic wake update must NOT advance InboundContentAt (wm=%s got=%s)", wm, InboundContentAt(afterWake))
	}

	// 3. UndoResolve bumps Revision++ -> MUST NOT advance InboundContentAt.
	if _, err := RecordDecisionOutcome(vaultDir, seed.ID, StatusActedHandled, "", "", "manual", "Done", t0.Add(7*time.Minute)); err != nil {
		t.Fatalf("RecordDecisionOutcome failed: %v", err)
	}
	undone, err := UndoResolve(vaultDir, seed.ID, StatusDelivered, t0.Add(8*time.Minute))
	if err != nil {
		t.Fatalf("UndoResolve failed: %v", err)
	}
	if HasInboundContentAfter(undone, wm) {
		t.Fatalf("UndoResolve must NOT advance InboundContentAt (wm=%s got=%s)", wm, InboundContentAt(undone))
	}

	// 4. Deep Research prepFieldsOnly update on untainted card stamps Kind="prep" -> MUST NOT advance InboundContentAt.
	untaintedSeed, cooledU, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:  "goal-monitor",
		Scope:        "proactive",
		Tier:         TierInterrupt,
		Title:        "Review architecture migration plan",
		Summary:      "Pending design doc check",
		Tainted:      false,
		EmitterClass: "daemon",
	}, AddOptions{}, t0)
	if err != nil || cooledU {
		t.Fatalf("untainted seed failed: cooled=%v err=%v", cooledU, err)
	}
	wmU := InboundContentAt(untaintedSeed)
	_, _, err = AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:   "deep-research",
		Tier:          TierInterrupt,
		Title:         "Deep research findings",
		Summary:       "Findings summary",
		PrepCompleted: true,
		PrepSummary:   "Root cause traced to connection pool saturation.",
		Tainted:       false,
		EmitterClass:  "auto",
	}, AddOptions{
		UpdateExisting:       true,
		ResearchTargetCardID: untaintedSeed.ID,
		UpdateSummary:        "Deep Research attached",
	}, t0.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("prepFieldsOnly AddWithOptions failed: %v", err)
	}
	afterPrep, err := GetByID(vaultDir, untaintedSeed.ID)
	if err != nil {
		t.Fatalf("GetByID after prep failed: %v", err)
	}
	if len(afterPrep.Updates) == 0 {
		t.Fatalf("expected prepFieldsOnly update appended")
	}
	lastUpd := afterPrep.Updates[len(afterPrep.Updates)-1]
	if lastUpd.Kind != ItemUpdateKindPrep {
		t.Fatalf("expected Kind=%q on prepFieldsOnly update, got %+v", ItemUpdateKindPrep, lastUpd)
	}
	if HasInboundContentAfter(afterPrep, wmU) {
		t.Fatalf("Deep Research prepFieldsOnly must NOT advance InboundContentAt (wm=%s got=%s)", wmU, InboundContentAt(afterPrep))
	}

	// 5. Cross-thread --target-card inbound update MUST advance InboundContentAt.
	_, _, err = AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:      "inbox-triage",
		Scope:            "triage",
		Tier:             TierInterrupt,
		Title:            "Chat follow-up on PROJ-456",
		Summary:          "Alex pinged in chat asking for ETA",
		Tainted:          true,
		Connector:        "chat",
		Account:          "work",
		ThreadKey:        "room-eng-1",
		SourceEventAt:    t0.Add(12 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"chat:work:c1"},
	}, AddOptions{
		TargetCardID:      seed.ID,
		PinnedOpenCardIDs: []string{seed.ID},
		UpdateSummary:     "Alex asked for ETA in chat",
	}, t0.Add(12*time.Minute))
	if err != nil {
		t.Fatalf("cross-thread TargetCardID failed: %v", err)
	}
	afterCross, err := GetByID(vaultDir, seed.ID)
	if err != nil {
		t.Fatalf("GetByID after cross-thread failed: %v", err)
	}
	if !HasInboundContentAfter(afterCross, wm) {
		t.Fatalf("expected cross-thread update to advance InboundContentAt (wm=%s got=%s)", wm, InboundContentAt(afterCross))
	}

	// 6. Legacy untagged wake summary & CreatedAt fallback unit checks.
	legacyWake := OutboxItem{
		CreatedAt: t0.Format(time.RFC3339),
		Updates: []ItemUpdate{
			{At: t0.Add(30 * time.Minute).Format(time.RFC3339), Summary: "Woken automatically (snooze_until)", Revision: 2},
		},
	}
	if got := InboundContentAt(legacyWake); got != t0.Format(time.RFC3339) {
		t.Fatalf("expected CreatedAt fallback ignoring legacy wake update, got %q", got)
	}
	withCoalesced := OutboxItem{
		CreatedAt: t0.Format(time.RFC3339),
		CoalescedItems: []CoalescedBullet{
			{Title: "Second alert", CreatedAt: t0.Add(20 * time.Minute).Format(time.RFC3339)},
		},
	}
	if !HasInboundContentAfter(withCoalesced, t0.Format(time.RFC3339)) {
		t.Fatalf("expected CoalescedItems CreatedAt to advance InboundContentAt")
	}
}

func TestRFC0046CloseIfFresh(t *testing.T) {
	vaultDir := t.TempDir()
	t0 := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)

	seedCard := func(threadKey, msgID string) OutboxItem {
		t.Helper()
		it, cooled, err := AddWithOptions(vaultDir, OutboxItem{
			SourceSkill:      "inbox-triage",
			Scope:            "triage",
			Tier:             TierInterrupt,
			Title:            "Handle " + threadKey,
			Summary:          "Action needed for " + threadKey,
			PrepCompleted:    true,
			PrepSummary:      "Verify state.",
			Tainted:          true,
			Connector:        "mail",
			Account:          "work",
			ThreadKey:        threadKey,
			SourceEventAt:    t0.Format(time.RFC3339),
			ProcessedItemIDs: []string{"mail:work:" + msgID},
		}, AddOptions{}, t0)
		if err != nil || cooled {
			t.Fatalf("seedCard %s failed: cooled=%v err=%v", threadKey, cooled, err)
		}
		return it
	}

	// 1. Succeeds after LinkDraftOffer Revision++ when human closes explicitly (AutoClosedReason empty).
	c1 := seedCard("th-human", "m1")
	wm1 := InboundContentAt(c1)
	if _, err := LinkDraftOffer(vaultDir, c1.ID, approvals.Proposal{
		ID:              "prop-old",
		TargetConnector: "mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-human",
	}, t0.Add(1*time.Minute)); err != nil {
		t.Fatalf("LinkDraftOffer: %v", err)
	}
	closed, err := CloseIfFresh(vaultDir, c1.ID, wm1, "linked_task_completed", "", "Completed fix-human", func(OutboxItem) bool { return false }, t0.Add(5*time.Minute))
	if err != nil || !closed {
		t.Fatalf("expected CloseIfFresh to succeed despite LinkDraftOffer Revision++, closed=%v err=%v", closed, err)
	}
	got1, _ := GetByID(vaultDir, c1.ID)
	if got1.Status != StatusActedHandled || got1.DismissReason != "linked_task_completed" || got1.AutoClosedReason != "" || got1.AutoClosedAt != "" {
		t.Fatalf("unexpected human CloseIfFresh fields: status=%q dismiss=%q autoReason=%q autoAt=%q", got1.Status, got1.DismissReason, got1.AutoClosedReason, got1.AutoClosedAt)
	}
	if got1.PrevStatus == "" || got1.ActionResult != "Completed fix-human" {
		t.Fatalf("expected PrevStatus and ActionResult populated, got prev=%q result=%q", got1.PrevStatus, got1.ActionResult)
	}

	// 2. Automatic 2A-Smart closure stamps AutoClosedAt + AutoClosedReason.
	c2 := seedCard("th-auto", "m2")
	closed2, err := CloseIfFresh(vaultDir, c2.ID, InboundContentAt(c2), "sidebar_archived", "sidebar_archived:fix-auto", "Archived in sidebar", nil, t0.Add(6*time.Minute))
	if err != nil || !closed2 {
		t.Fatalf("expected automatic CloseIfFresh to succeed, closed=%v err=%v", closed2, err)
	}
	got2, _ := GetByID(vaultDir, c2.ID)
	if got2.Status != StatusActedHandled || got2.AutoClosedReason != "sidebar_archived:fix-auto" || got2.AutoClosedAt == "" {
		t.Fatalf("expected AutoClosedAt & AutoClosedReason stamped, got %+v", got2)
	}

	// 3. Rejects when live pending SIGN proposal exists (RT-9).
	c3 := seedCard("th-pending-prop", "m3")
	closed3, err := CloseIfFresh(vaultDir, c3.ID, InboundContentAt(c3), "linked_task_completed", "", "Completed", func(OutboxItem) bool { return true }, t0.Add(7*time.Minute))
	if err != nil || closed3 {
		t.Fatalf("expected CloseIfFresh to reject live pending proposal, closed=%v err=%v", closed3, err)
	}
	got3, _ := GetByID(vaultDir, c3.ID)
	if got3.Status == StatusActedHandled {
		t.Fatalf("card with live pending proposal must remain open")
	}

	// 4. Rejects when genuine inbound update arrived after watermark.
	c4 := seedCard("th-new-reply", "m4")
	wm4 := InboundContentAt(c4)
	_, _, err = AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:      "inbox-triage",
		Scope:            "triage",
		Tier:             TierInterrupt,
		Title:            "Handle th-new-reply",
		Summary:          "Urgent follow-up message",
		Tainted:          true,
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        "th-new-reply",
		SourceEventAt:    t0.Add(10 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:m4-reply"},
	}, AddOptions{UpdateExisting: true, UpdateSummary: "Urgent follow-up"}, t0.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("same-thread update failed: %v", err)
	}
	closed4, err := CloseIfFresh(vaultDir, c4.ID, wm4, "linked_task_completed", "", "Completed", nil, t0.Add(12*time.Minute))
	if err != nil || closed4 {
		t.Fatalf("expected CloseIfFresh to reject card with newer inbound content, closed=%v err=%v", closed4, err)
	}

	// 5. Fails closed on empty or corrupt maxContentAt watermark.
	for _, badWM := range []string{"", "   ", "not-a-timestamp"} {
		closedBad, err := CloseIfFresh(vaultDir, c3.ID, badWM, "linked_task_completed", "", "Completed", nil, t0.Add(13*time.Minute))
		if err != nil || closedBad {
			t.Fatalf("expected fail-closed on maxContentAt=%q, closed=%v err=%v", badWM, closedBad, err)
		}
	}
}

package kernel

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func seedAskCardForLifecycleTest(t *testing.T, vaultDir, id, threadKey string, ts time.Time) outbox.OutboxItem {
	t.Helper()
	it, cooled, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:               id,
		SourceSkill:      "inbox-triage",
		Scope:            "triage",
		Tier:             outbox.TierInterrupt,
		Title:            "Handle " + id,
		Summary:          "Action required for " + id,
		PrepCompleted:    true,
		PrepSummary:      "Verify details.",
		Tainted:          true,
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        threadKey,
		SourceEventAt:    ts.Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:" + id},
	}, outbox.AddOptions{}, ts)
	if err != nil || cooled {
		t.Fatalf("seedAskCard %s failed: cooled=%v err=%v", id, cooled, err)
	}
	return it
}

func TestRFC0046CascadeTaskClosureToCards(t *testing.T) {
	vaultDir := t.TempDir()
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

	// 1. Clean 1:1 spawned ask card -> CompleteTaskWithCascade closes card (ByYou: AutoClosedReason empty).
	c1 := seedAskCardForLifecycleTest(t, vaultDir, "ob-comp-1", "th-comp-1", t0)
	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "fix-comp-1",
		Title:          "Fix comp 1",
		Kind:           "task",
		ConversationID: "11111111-1111-4111-8111-111111111101",
		SourceCardID:   c1.ID,
		Status:         "active",
		TurnCount:      3,
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Add(5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask fix-comp-1: %v", err)
	}
	if _, err := UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        c1.ID,
		CardKind:      "ask",
		TaskSlug:      "fix-comp-1",
		Relation:      LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(c1),
		State:         LinkStateActive,
	}, t0); err != nil {
		t.Fatalf("UpsertCardTaskLink c1: %v", err)
	}

	res1, err := CompleteTaskWithCascade(vaultDir, "fix-comp-1", "Resolved", t0.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("CompleteTaskWithCascade: %v", err)
	}
	if len(res1.ClosedCardIDs) != 1 || res1.ClosedCardIDs[0] != c1.ID {
		t.Fatalf("expected c1 closed, got %+v", res1)
	}
	got1, _ := outbox.GetByID(vaultDir, c1.ID)
	if got1.Status != outbox.StatusActedHandled || got1.DismissReason != "linked_task_completed" || got1.AutoClosedReason != "" {
		t.Fatalf("unexpected closed card state: status=%q dismiss=%q autoReason=%q", got1.Status, got1.DismissReason, got1.AutoClosedReason)
	}
	tl1, _ := LoadTaskLinks(vaultDir)
	if ln1, ok := tl1.FindCardTaskLink(c1.ID, "fix-comp-1"); !ok || ln1.State != LinkStateSettled || ln1.SettledBy != "task_completed" {
		t.Fatalf("expected settled link task_completed, got ok=%v %+v", ok, ln1)
	}

	// 2. ArchiveTaskWithCascade (NoSidebar) -> closes card with linked_task_archived and settles link task_archived.
	c2 := seedAskCardForLifecycleTest(t, vaultDir, "ob-arch-2", "th-arch-2", t0)
	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "fix-arch-2",
		Title:          "Fix arch 2",
		Kind:           "task",
		ConversationID: "11111111-1111-4111-8111-111111111102",
		SourceCardID:   c2.ID,
		Status:         "active",
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Add(5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask fix-arch-2: %v", err)
	}
	if _, err := UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        c2.ID,
		CardKind:      "ask",
		TaskSlug:      "fix-arch-2",
		Relation:      LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(c2),
		State:         LinkStateActive,
	}, t0); err != nil {
		t.Fatalf("UpsertCardTaskLink c2: %v", err)
	}
	_, res2, err := ArchiveTaskWithCascade(vaultDir, "fix-arch-2", ArchiveTaskOptions{NoSidebar: true}, t0.Add(11*time.Minute))
	if err != nil {
		t.Fatalf("ArchiveTaskWithCascade: %v", err)
	}
	if len(res2.ClosedCardIDs) != 1 || res2.ClosedCardIDs[0] != c2.ID {
		t.Fatalf("expected c2 closed, got %+v", res2)
	}
	got2, _ := outbox.GetByID(vaultDir, c2.ID)
	if got2.Status != outbox.StatusActedHandled || got2.DismissReason != "linked_task_archived" || got2.AutoClosedReason != "" {
		t.Fatalf("unexpected archived card state: %+v", got2)
	}

	// 3. RT-9 guard: live pending SIGN proposal blocks card closure!
	c3 := seedAskCardForLifecycleTest(t, vaultDir, "ob-sign-3", "th-sign-3", t0)
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft reply ready to send",
		Command:         "hq watch status",
		TargetConnector: "mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-sign-3",
	})
	if err != nil {
		t.Fatalf("CreateWithOptions prop: %v", err)
	}
	if _, err := outbox.LinkDraftOffer(vaultDir, c3.ID, prop, t0.Add(1*time.Minute)); err != nil {
		t.Fatalf("LinkDraftOffer: %v", err)
	}
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "fix-sign-3",
		Title:          "Fix sign 3",
		Kind:           "task",
		ConversationID: "11111111-1111-4111-8111-111111111103",
		SourceCardID:   c3.ID,
		Status:         "active",
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        c3.ID,
		CardKind:      "ask",
		TaskSlug:      "fix-sign-3",
		Relation:      LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(c3),
		State:         LinkStateActive,
	}, t0)
	res3, err := CompleteTaskWithCascade(vaultDir, "fix-sign-3", "Done", t0.Add(12*time.Minute))
	if err != nil {
		t.Fatalf("CompleteTaskWithCascade fix-sign-3: %v", err)
	}
	if len(res3.ClosedCardIDs) != 0 || res3.KeptReasons[c3.ID] != "pending_proposal" {
		t.Fatalf("expected RT-9 pending_proposal block, got %+v", res3)
	}
	if got3, _ := outbox.GetByID(vaultDir, c3.ID); outbox.IsClosedStatus(got3.Status) {
		t.Fatalf("RT-9 violation: card with live pending proposal was closed")
	}

	// 4. Newer inbound reply blocks card closure (new_update).
	c4 := seedAskCardForLifecycleTest(t, vaultDir, "ob-upd-4", "th-upd-4", t0)
	wm4 := outbox.InboundContentAt(c4)
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "fix-upd-4",
		Title:          "Fix upd 4",
		Kind:           "task",
		ConversationID: "11111111-1111-4111-8111-111111111104",
		SourceCardID:   c4.ID,
		Status:         "active",
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        c4.ID,
		CardKind:      "ask",
		TaskSlug:      "fix-upd-4",
		Relation:      LinkRelationSpawned,
		CardContentAt: wm4,
		State:         LinkStateActive,
	}, t0)
	_, _, err = outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		SourceSkill:      "inbox-triage",
		Scope:            "triage",
		Tier:             outbox.TierInterrupt,
		Title:            "Handle ob-upd-4",
		Summary:          "Brand new follow-up reply",
		Tainted:          true,
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        "th-upd-4",
		SourceEventAt:    t0.Add(8 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:ob-upd-4-reply"},
	}, outbox.AddOptions{UpdateExisting: true, UpdateSummary: "New reply"}, t0.Add(8*time.Minute))
	if err != nil {
		t.Fatalf("inbound update c4: %v", err)
	}
	res4, _ := CompleteTaskWithCascade(vaultDir, "fix-upd-4", "Done", t0.Add(13*time.Minute))
	if len(res4.ClosedCardIDs) != 0 || res4.KeptReasons[c4.ID] != "new_update" {
		t.Fatalf("expected new_update block, got %+v", res4)
	}

	// 5. 1:N sibling live spawned task guard + N:1 routed link non-closure.
	c5 := seedAskCardForLifecycleTest(t, vaultDir, "ob-sib-5", "th-sib-5", t0)
	cRouted := seedAskCardForLifecycleTest(t, vaultDir, "ob-routed-6", "th-routed-6", t0)
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "fix-sib-a",
		Title:          "Sib A",
		Kind:           "task",
		ConversationID: "11111111-1111-4111-8111-111111111105",
		Status:         "active",
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Format(time.RFC3339),
	})
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "fix-sib-b",
		Title:          "Sib B",
		Kind:           "task",
		ConversationID: "11111111-1111-4111-8111-111111111106",
		Status:         "active",
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: c5.ID, CardKind: "ask", TaskSlug: "fix-sib-a", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(c5), State: LinkStateActive}, t0)
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: c5.ID, CardKind: "ask", TaskSlug: "fix-sib-b", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(c5), State: LinkStateActive}, t0)
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: cRouted.ID, CardKind: "ask", TaskSlug: "fix-sib-a", Relation: LinkRelationRouted, CardContentAt: outbox.InboundContentAt(cRouted), State: LinkStateActive}, t0)

	res5, _ := CompleteTaskWithCascade(vaultDir, "fix-sib-a", "Done", t0.Add(14*time.Minute))
	if len(res5.ClosedCardIDs) != 0 || res5.KeptReasons[c5.ID] != "sibling_task" {
		t.Fatalf("expected sibling_task block for c5 and zero closure for routed card, got %+v", res5)
	}
	if gotR, _ := outbox.GetByID(vaultDir, cRouted.ID); outbox.IsClosedStatus(gotR.Status) {
		t.Fatalf("routed N:1 card must NEVER be closed by task completion")
	}

	// 6. In-flight draft: event blocks closure (inflight_job).
	c7 := seedAskCardForLifecycleTest(t, vaultDir, "ob-inflight-7", "th-inflight-7", t0)
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "fix-inflight-7",
		Title:          "Inflight",
		Kind:           "task",
		ConversationID: "11111111-1111-4111-8111-111111111107",
		Status:         "active",
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: c7.ID, CardKind: "ask", TaskSlug: "fix-inflight-7", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(c7), State: LinkStateActive}, t0)
	if _, _, err := events.Enqueue(vaultDir, events.Event{
		Source:   "autodraft",
		ScopeKey: "draft:" + c7.ID,
		Title:    "Auto-draft",
		Prompt:   "Draft reply",
	}, t0.Add(5*time.Minute)); err != nil {
		t.Fatalf("events.Enqueue: %v", err)
	}
	res7, _ := CompleteTaskWithCascade(vaultDir, "fix-inflight-7", "Done", t0.Add(15*time.Minute))
	if len(res7.ClosedCardIDs) != 0 || res7.KeptReasons[c7.ID] != "inflight_job" {
		t.Fatalf("expected inflight_job block, got %+v", res7)
	}
}

func TestRFC0046CascadeCardResolutionToTask3AGuards(t *testing.T) {
	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)

	t.Run("clean_1to1_auto_completes_and_keepTaskOpen_opts_out", func(t *testing.T) {
		vaultDir := t.TempDir()
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug:       "clean-1to1",
			Title:          "Clean task",
			Kind:           "task",
			ConversationID: "22222222-2222-4222-8222-222222222201",
			SourceCardID:   "card-clean-1",
			Status:         "active",
			CreatedAt:      now.Add(-1 * time.Hour).Format(time.RFC3339),
			LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{
			CardID:        "card-clean-1",
			CardKind:      "ask",
			TaskSlug:      "clean-1to1",
			Relation:      LinkRelationSpawned,
			CardContentAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
			State:         LinkStateActive,
		}, now.Add(-1*time.Hour))

		res, err := CascadeCardResolutionToTask(vaultDir, "card-clean-1", false, now)
		if err != nil {
			t.Fatalf("CascadeCardResolutionToTask: %v", err)
		}
		if res.CompletedTaskSlug != "clean-1to1" {
			t.Fatalf("expected clean-1to1 auto-completed, got %+v", res)
		}
		tasks, _ := ListTasks(vaultDir)
		if tasks[0].Status != "completed" || tasks[0].CompletedAt == "" {
			t.Fatalf("expected task status=completed with CompletedAt, got %+v", tasks[0])
		}

		// Second task with keepTaskOpen=true stays active.
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug:       "keep-open-1",
			Title:          "Keep open",
			Kind:           "task",
			ConversationID: "22222222-2222-4222-8222-222222222202",
			Status:         "active",
			CreatedAt:      now.Add(-1 * time.Hour).Format(time.RFC3339),
			LastUpdatedAt:  now.Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{
			CardID:   "card-keep-1",
			CardKind: "ask",
			TaskSlug: "keep-open-1",
			Relation: LinkRelationSpawned,
			State:    LinkStateActive,
		}, now)
		resKeep, err := CascadeCardResolutionToTask(vaultDir, "card-keep-1", true, now)
		if err != nil || resKeep.CompletedTaskSlug != "" || resKeep.KeptTaskSlug != "keep-open-1" || resKeep.KeptTaskReason != "user_kept" {
			t.Fatalf("expected user_kept, got %+v err=%v", resKeep, err)
		}
	})

	t.Run("pinned_multi_card_busy_dirty_worktree_and_routed_guards", func(t *testing.T) {
		vaultDir := t.TempDir()

		// 1. Pinned task stays open.
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug: "t-pinned", Kind: "task", ConversationID: "22222222-2222-4222-8222-222222222211",
			Status: "active", Pinned: true, CreatedAt: now.Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: "c-pin", CardKind: "ask", TaskSlug: "t-pinned", Relation: LinkRelationSpawned, State: LinkStateActive}, now)
		rPin, _ := CascadeCardResolutionToTask(vaultDir, "c-pin", false, now)
		if rPin.KeptTaskReason != "pinned" || rPin.CompletedTaskSlug != "" {
			t.Fatalf("expected pinned guard, got %+v", rPin)
		}

		// 2. Multi-card (second active link or active FiledRule) stays open.
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug: "t-multi", Kind: "task", ConversationID: "22222222-2222-4222-8222-222222222212",
			Status: "active", CreatedAt: now.Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: "c-m1", CardKind: "ask", TaskSlug: "t-multi", Relation: LinkRelationSpawned, State: LinkStateActive}, now)
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: "c-m2", CardKind: "ask", TaskSlug: "t-multi", Relation: LinkRelationRouted, State: LinkStateActive}, now)
		rMulti, _ := CascadeCardResolutionToTask(vaultDir, "c-m1", false, now)
		if rMulti.KeptTaskReason != "multi_card" || rMulti.CompletedTaskSlug != "" {
			t.Fatalf("expected multi_card guard, got %+v", rMulti)
		}

		// 3. Busy LS probe stays open.
		origProbe := taskBusyProbe
		taskBusyProbe = func(_, convID string) bool { return convID == "22222222-2222-4222-8222-222222222213" }
		t.Cleanup(func() { taskBusyProbe = origProbe })
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug: "t-busy", Kind: "task", ConversationID: "22222222-2222-4222-8222-222222222213",
			Status: "active", CreatedAt: now.Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: "c-busy", CardKind: "ask", TaskSlug: "t-busy", Relation: LinkRelationSpawned, State: LinkStateActive}, now)
		rBusy, _ := CascadeCardResolutionToTask(vaultDir, "c-busy", false, now)
		if rBusy.KeptTaskReason != "busy" || rBusy.CompletedTaskSlug != "" {
			t.Fatalf("expected busy guard, got %+v", rBusy)
		}

		// 4. Dirty managed git worktree stays open.
		wtDir := filepath.Join(vaultDir, "worktrees", "t-dirty")
		if err := os.MkdirAll(wtDir, 0o755); err != nil {
			t.Fatalf("mkdir wt: %v", err)
		}
		if out, err := exec.Command("git", "init", wtDir).CombinedOutput(); err != nil {
			t.Fatalf("git init: %v (%s)", err, string(out))
		}
		if err := os.WriteFile(filepath.Join(wtDir, "uncommitted.txt"), []byte("wip\n"), 0o644); err != nil {
			t.Fatalf("write dirty file: %v", err)
		}
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug: "t-dirty", Kind: "task", ConversationID: "22222222-2222-4222-8222-222222222214",
			WorktreeDir: wtDir, Status: "active", CreatedAt: now.Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: "c-dirty", CardKind: "ask", TaskSlug: "t-dirty", Relation: LinkRelationSpawned, State: LinkStateActive}, now)
		rDirty, _ := CascadeCardResolutionToTask(vaultDir, "c-dirty", false, now)
		if rDirty.KeptTaskReason != "dirty_worktree" || rDirty.CompletedTaskSlug != "" {
			t.Fatalf("expected dirty_worktree guard, got %+v", rDirty)
		}

		// 5. Routed N:1 card NEVER completes its task.
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug: "t-n1", Kind: "task", ConversationID: "22222222-2222-4222-8222-222222222215",
			Status: "active", CreatedAt: now.Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: "c-n1", CardKind: "ask", TaskSlug: "t-n1", Relation: LinkRelationRouted, State: LinkStateActive}, now)
		rN1, _ := CascadeCardResolutionToTask(vaultDir, "c-n1", false, now)
		if rN1.CompletedTaskSlug != "" {
			t.Fatalf("N:1 routed card must never auto-complete task, got %+v", rN1)
		}
	})
}

func TestRFC0046UndoCardTaskResolutionAndSidebarUnarchive(t *testing.T) {
	vaultDir := t.TempDir()
	t0 := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)

	// 1. Undo after 2A-Smart sidebar_archived reopens card + task AND enqueues DesiredArchived=false.
	const convSidebar = "33333333-3333-4333-8333-333333333301"
	cSide := seedAskCardForLifecycleTest(t, vaultDir, "ob-undo-side", "th-undo-side", t0)
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:        "side-task",
		Title:           "Sidebar task",
		Kind:            "task",
		ConversationID:  convSidebar,
		SourceCardID:    cSide.ID,
		Status:          "completed",
		CompletedAt:     t0.Add(5 * time.Minute).Format(time.RFC3339),
		SidebarArchived: true,
		TurnCount:       3,
		CreatedAt:       t0.Format(time.RFC3339),
		LastUpdatedAt:   t0.Add(5 * time.Minute).Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        cSide.ID,
		CardKind:      "ask",
		TaskSlug:      "side-task",
		Relation:      LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(cSide),
		State:         LinkStateActive,
	}, t0)
	tkList, _ := ListTasks(vaultDir)
	if _, err := CascadeTaskClosureToCards(vaultDir, tkList[0], "sidebar_archived", t0.Add(6*time.Minute)); err != nil {
		t.Fatalf("CascadeTaskClosureToCards sidebar_archived: %v", err)
	}

	undoRes, err := UndoCardTaskResolution(vaultDir, cSide.ID, outbox.StatusDelivered, "side-task", t0.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("UndoCardTaskResolution sidebar_archived: %v", err)
	}
	if undoRes.ReopenedTaskSlug != "side-task" || !undoRes.QueuedSidebarUnarch {
		t.Fatalf("expected task reopened and sidebar unarchive queued, got %+v", undoRes)
	}
	if !HasQueuedSidebarUnarchive(vaultDir, convSidebar) {
		t.Fatalf("expected HasQueuedSidebarUnarchive=true after sidebar_archived undo")
	}
	tasksAfter, _ := ListTasks(vaultDir)
	if tasksAfter[0].Status != "active" || tasksAfter[0].CompletedAt != "" || tasksAfter[0].SidebarArchived {
		t.Fatalf("expected task active with cleared CompletedAt/SidebarArchived, got %+v", tasksAfter[0])
	}
	tlAfter, _ := LoadTaskLinks(vaultDir)
	if ln, ok := tlAfter.FindCardTaskLink(cSide.ID, "side-task"); !ok || ln.State != LinkStateActive || ln.SettledBy != "" {
		t.Fatalf("expected active restored link, got ok=%v %+v", ok, ln)
	}

	// 2. Undo after Work -> Archive (task_archived) restores card only & unlinks link, leaving task archived.
	cArch := seedAskCardForLifecycleTest(t, vaultDir, "ob-undo-arch", "th-undo-arch", t0)
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "arch-task",
		Title:          "Archived task",
		Kind:           "task",
		ConversationID: "33333333-3333-4333-8333-333333333302",
		SourceCardID:   cArch.ID,
		Status:         "active",
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        cArch.ID,
		CardKind:      "ask",
		TaskSlug:      "arch-task",
		Relation:      LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(cArch),
		State:         LinkStateActive,
	}, t0)
	if _, _, err := ArchiveTaskWithCascade(vaultDir, "arch-task", ArchiveTaskOptions{NoSidebar: true}, t0.Add(5*time.Minute)); err != nil {
		t.Fatalf("ArchiveTaskWithCascade: %v", err)
	}
	undoArch, err := UndoCardTaskResolution(vaultDir, cArch.ID, outbox.StatusDelivered, "arch-task", t0.Add(8*time.Minute))
	if err != nil {
		t.Fatalf("UndoCardTaskResolution task_archived: %v", err)
	}
	if undoArch.ReopenedTaskSlug != "" || undoArch.UnlinkedArchivedSlug != "arch-task" {
		t.Fatalf("expected card-only undo unlinking arch-task, got %+v", undoArch)
	}
	if gotCard, _ := outbox.GetByID(vaultDir, cArch.ID); outbox.IsClosedStatus(gotCard.Status) {
		t.Fatalf("expected card reopened after task_archived undo")
	}
	tlArch, _ := LoadTaskLinks(vaultDir)
	if !tlArch.IsCardTaskUnlinked(cArch.ID, "arch-task") {
		t.Fatalf("expected arch-task link marked unlinked")
	}
	for _, tk := range func() []ActiveTask { x, _ := ListTasks(vaultDir); return x }() {
		if tk.TaskSlug == "arch-task" && tk.Status != "archived" {
			t.Fatalf("expected arch-task to remain archived, got %q", tk.Status)
		}
	}
}

func TestRFC0046CompactTasksDormantLinkSplit(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	old := now.Add(-60 * time.Hour)

	cIdle := seedAskCardForLifecycleTest(t, vaultDir, "ob-dorm-idle", "th-dorm-idle", old)
	cEng := seedAskCardForLifecycleTest(t, vaultDir, "ob-dorm-eng", "th-dorm-eng", old)

	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "dorm-idle", Title: "Dormant idle", Kind: "task", ConversationID: "44444444-4444-4444-8444-444444444401",
		SourceCardID: cIdle.ID, Status: "active", TurnCount: 1, CreatedAt: old.Format(time.RFC3339), LastUpdatedAt: old.Format(time.RFC3339),
	})
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "dorm-eng", Title: "Dormant engaged", Kind: "task", ConversationID: "44444444-4444-4444-8444-444444444402",
		SourceCardID: cEng.ID, Status: "active", TurnCount: 3, CreatedAt: old.Format(time.RFC3339), LastUpdatedAt: old.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: cIdle.ID, CardKind: "ask", TaskSlug: "dorm-idle", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(cIdle), State: LinkStateActive}, old)
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: cEng.ID, CardKind: "ask", TaskSlug: "dorm-eng", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(cEng), State: LinkStateActive}, old)

	opts := CompactTasksOptions{Now: now, NoSidebar: true}
	if _, err := CompactTasks(vaultDir, opts); err != nil {
		t.Fatalf("CompactTasks: %v", err)
	}

	// CompactTasks MUST NEVER auto-close cards!
	if g1, _ := outbox.GetByID(vaultDir, cIdle.ID); outbox.IsClosedStatus(g1.Status) {
		t.Fatalf("CompactTasks must never close cIdle")
	}
	if g2, _ := outbox.GetByID(vaultDir, cEng.ID); outbox.IsClosedStatus(g2.Status) {
		t.Fatalf("CompactTasks must never close cEng")
	}

	tl, _ := LoadTaskLinks(vaultDir)
	lnIdle, ok1 := tl.FindCardTaskLink(cIdle.ID, "dorm-idle")
	lnEng, ok2 := tl.FindCardTaskLink(cEng.ID, "dorm-eng")
	if !ok1 || lnIdle.State != LinkStateSettled || lnIdle.SettledBy != "compact_dormant_idle" {
		t.Fatalf("expected compact_dormant_idle for TurnCount<=1, got ok=%v %+v", ok1, lnIdle)
	}
	if !ok2 || lnEng.State != LinkStateSettled || lnEng.SettledBy != "compact_dormant" {
		t.Fatalf("expected compact_dormant for TurnCount>=2, got ok=%v %+v", ok2, lnEng)
	}
}

func TestRFC0046TOCTOUUnlinkAndFiledRulesPreservation(t *testing.T) {
	now := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)

	t.Run("phase4_preserves_concurrent_unlink_tombstone", func(t *testing.T) {
		tl := newEmptyTaskLinks()
		tl.Links = []CardTaskLink{
			{
				CardID:        "ob-toctou-1",
				CardKind:      "ask",
				TaskSlug:      "slug-toctou-1",
				Relation:      LinkRelationSpawned,
				CardContentAt: now.Format(time.RFC3339),
				State:         LinkStateUnlinked,
				SettledBy:     "unlinked",
				CreatedAt:     now.Add(-10 * time.Minute).Format(time.RFC3339),
				UpdatedAt:     now.Format(time.RFC3339),
			},
			{
				CardID:        "ob-toctou-2",
				CardKind:      "ask",
				TaskSlug:      "slug-toctou-1",
				Relation:      LinkRelationSpawned,
				CardContentAt: now.Format(time.RFC3339),
				State:         LinkStateActive,
				CreatedAt:     now.Add(-10 * time.Minute).Format(time.RFC3339),
				UpdatedAt:     now.Format(time.RFC3339),
			},
		}
		changed := settleClosedTaskLinksUnlocked(&tl, "slug-toctou-1", "task_completed", []taskClosureCandidate{
			{CardID: "ob-toctou-1", CardKind: "ask", CardContentAt: now.Format(time.RFC3339)},
			{CardID: "ob-toctou-2", CardKind: "ask", CardContentAt: now.Format(time.RFC3339)},
		}, now.Add(time.Minute))
		if !changed {
			t.Fatalf("expected active candidate ob-toctou-2 to settle")
		}
		if !tl.IsCardTaskUnlinked("ob-toctou-1", "slug-toctou-1") {
			t.Fatalf("Phase 4 overwrote owner unlink tombstone on ob-toctou-1")
		}
		if ln2, ok := tl.FindCardTaskLink("ob-toctou-2", "slug-toctou-1"); !ok || ln2.State != LinkStateSettled || ln2.SettledBy != "task_completed" {
			t.Fatalf("expected ob-toctou-2 settled as task_completed, got ok=%v %+v", ok, ln2)
		}
	})

	t.Run("card_resolution_phase2_aborts_on_concurrent_unlink", func(t *testing.T) {
		vaultDir := t.TempDir()
		const convID = "66666666-6666-4666-8666-666666666601"
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug: "t-race-unlink", Title: "Race unlink", Kind: "task", ConversationID: convID,
			SourceCardID: "c-race-unlink", Status: "active",
			CreatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{
			CardID: "c-race-unlink", CardKind: "ask", TaskSlug: "t-race-unlink",
			Relation: LinkRelationSpawned, CardContentAt: now.Format(time.RFC3339), State: LinkStateActive,
		}, now)

		// Inject concurrent UnlinkCardTask right between Phase 1 and Phase 2 inside taskBusyProbe.
		origProbe := taskBusyProbe
		taskBusyProbe = func(vDir, cid string) bool {
			if cid == convID {
				_, _ = UnlinkCardTask(vDir, "c-race-unlink", "t-race-unlink", now.Add(time.Second))
			}
			return false
		}
		t.Cleanup(func() { taskBusyProbe = origProbe })

		res, err := CascadeCardResolutionToTask(vaultDir, "c-race-unlink", false, now.Add(2*time.Second))
		if err != nil {
			t.Fatalf("CascadeCardResolutionToTask: %v", err)
		}
		if res.CompletedTaskSlug != "" {
			t.Fatalf("concurrent unlink MUST prevent auto-completing task, got %+v", res)
		}
		tasks, _ := ListTasks(vaultDir)
		if tasks[0].Status != "active" {
			t.Fatalf("expected concurrently unlinked task to remain active, got %q", tasks[0].Status)
		}
		tl, _ := LoadTaskLinks(vaultDir)
		if !tl.IsCardTaskUnlinked("c-race-unlink", "t-race-unlink") {
			t.Fatalf("expected unlinked tombstone preserved after concurrent card resolution")
		}
	})

	t.Run("card_resolution_phase2_aborts_on_concurrent_filed_rule", func(t *testing.T) {
		vaultDir := t.TempDir()
		const convID = "66666666-6666-4666-8666-666666666602"
		_ = RegisterTask(vaultDir, ActiveTask{
			TaskSlug: "t-race-filed", Title: "Race filed rule", Kind: "task", ConversationID: convID,
			SourceCardID: "c-race-filed", Status: "active",
			CreatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339),
		})
		_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{
			CardID: "c-race-filed", CardKind: "ask", TaskSlug: "t-race-filed",
			Relation: LinkRelationSpawned, CardContentAt: now.Format(time.RFC3339), State: LinkStateActive,
		}, now)

		origProbe := taskBusyProbe
		taskBusyProbe = func(vDir, cid string) bool {
			if cid == convID {
				_, _ = AddFiledRule(vDir, "thread:mail:race-filed", "t-race-filed", "LATER updates", 24*time.Hour, now.Add(time.Second))
			}
			return false
		}
		t.Cleanup(func() { taskBusyProbe = origProbe })

		res, err := CascadeCardResolutionToTask(vaultDir, "c-race-filed", false, now.Add(2*time.Second))
		if err != nil {
			t.Fatalf("CascadeCardResolutionToTask: %v", err)
		}
		if res.CompletedTaskSlug != "" || res.KeptTaskSlug != "t-race-filed" || res.KeptTaskReason != "multi_card" {
			t.Fatalf("concurrent FiledRule MUST block auto-complete with multi_card, got %+v", res)
		}
		tasks, _ := ListTasks(vaultDir)
		if tasks[0].Status != "active" {
			t.Fatalf("expected task with concurrent FiledRule to remain active, got %q", tasks[0].Status)
		}
	})
}

package needsme

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func TestRFC0046_PR2_InProgressPartitionAndRT5CountsParity(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "investigate-proj-123",
		Title:          "[Task:core] Investigate PROJ-123",
		Kind:           "task",
		Scope:          "core",
		ConversationID: "conv-123",
		Status:         "active",
		TurnCount:      3,
		CreatedAt:      now.Add(-20 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-2 * time.Minute).Format(time.RFC3339),
		SourceCardID:   "ask-inprog",
	}); err != nil {
		t.Fatal(err)
	}

	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-inprog",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-123",
		Title:         "Investigate PROJ-123 discrepancy",
		SourceEventAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
	}, now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-open",
		Tier:          outbox.TierInterrupt,
		Tainted:       false,
		EmitterClass:  "daemon",
		PrepCompleted: true,
		Title:         "Unowned local ask",
	}, now.Add(-10*time.Minute)); err != nil {
		t.Fatal(err)
	}

	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        "ask-inprog",
		CardKind:      "ask",
		TaskSlug:      "investigate-proj-123",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
		State:         kernel.LinkStateActive,
		CreatedAt:     now.Add(-20 * time.Minute).Format(time.RFC3339),
	}, now.Add(-20*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 1. Derived view: ask-inprog moves to InProgress; Counts.N == 1 (ask-open only); PR-5 conservation holds.
	vDerived, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true})
	if err != nil {
		t.Fatalf("LoadView(DeriveActions=true): %v", err)
	}
	if vDerived.Counts.A != 1 || vDerived.Counts.N != 1 || vDerived.Counts.InProgress != 1 {
		t.Fatalf("unexpected derived counts: %+v", vDerived.Counts)
	}
	if !strings.Contains(vDerived.Counts.SummaryBar, "1 in progress") {
		t.Fatalf("expected SummaryBar to include '1 in progress', got %q", vDerived.Counts.SummaryBar)
	}
	if len(vDerived.InProgress) != 1 || vDerived.InProgress[0].ID != "ask-inprog" || vDerived.InProgress[0].ActiveTaskSlug != "investigate-proj-123" || vDerived.InProgress[0].ActiveTaskTurns != 3 {
		t.Fatalf("unexpected InProgress slice: %+v", vDerived.InProgress)
	}
	// Verify Unlink task is present in InProgress card overflow.
	var hasUnlink bool
	for _, a := range vDerived.InProgress[0].Actions {
		if a.Verb == "unlink_card" && a.TargetKey == "ask-inprog" && a.TargetSlug == "investigate-proj-123" {
			hasUnlink = true
		}
	}
	if !hasUnlink {
		t.Fatalf("expected unlink_card action in InProgress overflow, got %+v", vDerived.InProgress[0].Actions)
	}
	hiddenSum := 0
	for _, n := range vDerived.Hidden {
		hiddenSum += n
	}
	if vDerived.NonClosedCount != vDerived.RenderedItemCount+hiddenSum {
		t.Fatalf("PR-5 violation: nonClosed=%d rendered=%d hidden=%v", vDerived.NonClosedCount, vDerived.RenderedItemCount, vDerived.Hidden)
	}

	// 2. Non-derived view / LoadCounts (RT-5): identical Counts, zero ActiveTaskSlug / TaskLinkedCards leak.
	vPlain, err := LoadView(vaultDir, now, ViewOptions{})
	if err != nil {
		t.Fatalf("LoadView(DeriveActions=false): %v", err)
	}
	if vPlain.Counts.N != vDerived.Counts.N || vPlain.Counts.A != vDerived.Counts.A || vPlain.Counts.InProgress != vDerived.Counts.InProgress {
		t.Fatalf("Counts mismatch between DeriveActions=false (%+v) and true (%+v)", vPlain.Counts, vDerived.Counts)
	}
	if vPlain.InProgress[0].ActiveTaskSlug != "" || vPlain.InProgress[0].ActiveTaskConvID != "" || len(vPlain.TaskLinkedCards) != 0 {
		t.Fatalf("RT-5 violation: non-derived view leaked task linkage: inProg=%+v linked=%+v", vPlain.InProgress[0], vPlain.TaskLinkedCards)
	}
	if c := LoadCounts(vaultDir, now); c.N != 1 || c.InProgress != 1 {
		t.Fatalf("LoadCounts mismatch: %+v", c)
	}

	// 3. BuildOpenCardIndex (RT-5 / S-8): emits InProgress card under Lane: "DECIDE" with zero task-slug oracle.
	idx, err := BuildOpenCardIndex(vaultDir, now)
	if err != nil {
		t.Fatalf("BuildOpenCardIndex: %v", err)
	}
	var foundInProg bool
	for _, e := range idx {
		if e.ID == "ask-inprog" {
			foundInProg = true
			if e.Lane != "DECIDE" {
				t.Fatalf("RT-5 violation: expected InProgress card emitted as Lane=DECIDE in BuildOpenCardIndex, got %q", e.Lane)
			}
		}
	}
	if !foundInProg {
		t.Fatalf("expected ask-inprog present in BuildOpenCardIndex so UpdateExisting merges work, got %+v", idx)
	}
	rawIdx, _ := json.Marshal(idx)
	if strings.Contains(string(rawIdx), "investigate-proj-123") || strings.Contains(string(rawIdx), "IN_PROGRESS") {
		t.Fatalf("RT-5 violation: BuildOpenCardIndex leaked task slug or IN_PROGRESS oracle: %s", string(rawIdx))
	}
}

func TestRFC0046_PR2_RePromotionStallOverdueAndDormantRouting(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("pulse:\n  workspace_needs_dwell: 0s\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Tasks:
	// - task-updated: live, TurnCount=2, linked to ask-updated (newer inbound reply arrives!)
	// - task-stalled: live, TurnCount=1, created 26h ago -> re-promotes ask-stalled
	// - task-overdue: live, TurnCount=2, linked to ask-overdue (corroborated overdue deadline)
	// - task-ws-changed: live, TurnCount=2, linked to ws:/tmp/ws-changed (new PR change arrived!)
	// - task-snoozed-ok: live, TurnCount=2, linked to ask-non-inbound (UndoResolve bumps Revision++, stays InProgress!)
	for _, tk := range []kernel.ActiveTask{
		{TaskSlug: "task-updated", Title: "[Task:c] Updated", Kind: "task", ConversationID: "conv-u", Status: "active", TurnCount: 2, CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), LastUpdatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
		{TaskSlug: "task-stalled", Title: "[Task:c] Stalled", Kind: "task", ConversationID: "conv-s", Status: "active", TurnCount: 1, CreatedAt: now.Add(-26 * time.Hour).Format(time.RFC3339), LastUpdatedAt: now.Add(-26 * time.Hour).Format(time.RFC3339)},
		{TaskSlug: "task-overdue", Title: "[Task:c] Overdue", Kind: "task", ConversationID: "conv-o", Status: "active", TurnCount: 2, CreatedAt: now.Add(-3 * time.Hour).Format(time.RFC3339), LastUpdatedAt: now.Add(-1 * time.Hour).Format(time.RFC3339)},
		{TaskSlug: "task-ws-changed", Title: "[Task:c] WS", Kind: "task", ConversationID: "conv-w", Status: "active", TurnCount: 2, CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), LastUpdatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
		{TaskSlug: "task-non-inbound", Title: "[Task:c] NonInbound", Kind: "task", ConversationID: "conv-n", Status: "active", TurnCount: 2, CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), LastUpdatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
	} {
		if err := kernel.RegisterTask(vaultDir, tk); err != nil {
			t.Fatal(err)
		}
	}

	// Outbox cards:
	for _, it := range []outbox.OutboxItem{
		{
			ID: "ask-updated", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
			Connector: "gmail", Account: "work", ThreadKey: "thr-u", Title: "Has new reply",
			SourceEventAt: now.Add(-5 * time.Minute).Format(time.RFC3339), // AFTER CardContentAt (-2h)!
		},
		{
			ID: "ask-overdue", Tier: outbox.TierInterrupt, Tainted: false, EmitterClass: "daemon", PrepCompleted: true,
			Title: "Overdue trusted ask", DeadlineAt: now.Add(-1 * time.Hour).Format(time.RFC3339), DeadlineCorroborated: true,
		},
		{
			ID: "ask-non-inbound", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
			Connector: "gmail", Account: "work", ThreadKey: "thr-n", Title: "Non-inbound rev bump stays InProgress",
			SourceEventAt: now.Add(-3 * time.Hour).Format(time.RFC3339),
			Revision:      3, // e.g. LinkDraftOffer + UndoResolve bumped Revision++ with no new inbound content!
			Updates:       []outbox.ItemUpdate{{Revision: 2, At: now.Add(-10 * time.Minute).Format(time.RFC3339), Kind: outbox.ItemUpdateKindPrep, Summary: "Deep Research refresh"}},
		},
		{
			ID: "ask-archived-idle", Tier: outbox.TierInterrupt, Tainted: false, EmitterClass: "daemon", PrepCompleted: true,
			Title: "Archived without reply",
		},
		{
			ID: "ask-dormant-2plus", Tier: outbox.TierInterrupt, Tainted: false, EmitterClass: "daemon", PrepCompleted: true,
			Title: "Dormant 48h after 3 turns -> Stale",
		},
	} {
		if _, _, err := outbox.Add(vaultDir, it, now.Add(-3*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ask-stalled", Tier: outbox.TierInterrupt, Tainted: false, EmitterClass: "daemon", PrepCompleted: true,
		Title: "Stalled no reply",
	}, now.Add(-27*time.Hour)); err != nil {
		t.Fatal(err)
	}

	wsEntries := []workspace.SurfaceEntry{
		{
			Key: "core/git:/tmp/ws-changed", Name: "ws-changed", NeedsOwner: 2,
			Changes:     []workspace.SurfaceChange{{ID: "PR-1", NeedsOwner: true}, {ID: "PR-2", NeedsOwner: true}},
			RefreshedAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
		},
	}
	oldWSSig := ComputeWorkspaceNeedIDsSig(&workspace.SurfaceEntry{
		Changes: []workspace.SurfaceChange{{ID: "PR-1", NeedsOwner: true}},
	})
	goals := []kernel.Goal{{
		Slug: "g1", Title: "Launch", Status: "active",
		WaitingOn: []kernel.WaitingOn{
			{ID: "w-dormant", Counterparty: "Alice", Status: "waiting", FollowUpAfter: now.Add(-2 * time.Hour).Format(time.RFC3339)},
		},
	}}

	tl := kernel.TaskLinks{
		SchemaVersion: 2,
		Links: []kernel.CardTaskLink{
			{CardID: "ask-updated", CardKind: "ask", TaskSlug: "task-updated", Relation: kernel.LinkRelationSpawned, CardContentAt: now.Add(-2 * time.Hour).Format(time.RFC3339), State: kernel.LinkStateActive, CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)},
			{CardID: "ask-stalled", CardKind: "ask", TaskSlug: "task-stalled", Relation: kernel.LinkRelationSpawned, CardContentAt: now.Add(-26 * time.Hour).Format(time.RFC3339), State: kernel.LinkStateActive, CreatedAt: now.Add(-26 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-26 * time.Hour).Format(time.RFC3339)},
			{CardID: "ask-overdue", CardKind: "ask", TaskSlug: "task-overdue", Relation: kernel.LinkRelationSpawned, CardContentAt: now.Add(-3 * time.Hour).Format(time.RFC3339), State: kernel.LinkStateActive, CreatedAt: now.Add(-3 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-3 * time.Hour).Format(time.RFC3339)},
			{CardID: "ws:core/git:/tmp/ws-changed", CardKind: "workspace", TaskSlug: "task-ws-changed", Relation: kernel.LinkRelationSpawned, CardStateSig: oldWSSig, State: kernel.LinkStateActive, CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)},
			{CardID: "ask-non-inbound", CardKind: "ask", TaskSlug: "task-non-inbound", Relation: kernel.LinkRelationSpawned, CardContentAt: now.Add(-2 * time.Hour).Format(time.RFC3339), State: kernel.LinkStateActive, CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)},
			{CardID: "ask-archived-idle", CardKind: "ask", TaskSlug: "task-old-idle", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateSettled, SettledBy: "sidebar_archived_idle", UpdatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339)},
			{CardID: "ask-dormant-2plus", CardKind: "ask", TaskSlug: "task-old-dormant", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateSettled, SettledBy: "compact_dormant", UpdatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339)},
			// wait: card with compact_dormant MUST stay in Decide (NEVER move to view.Stale!).
			{CardID: "wait:g1:w-dormant", CardKind: "wait", TaskSlug: "task-old-wait", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateSettled, SettledBy: "compact_dormant", UpdatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339)},
		},
	}

	tasks, _ := kernel.ListTasks(vaultDir)
	v, err := LoadView(vaultDir, now, ViewOptions{
		DeriveActions: true,
		TaskLinks:     &tl,
		Snapshot: &Snapshot{
			Tasks:            tasks,
			TasksLoaded:      true,
			Workspaces:       wsEntries,
			WorkspacesLoaded: true,
			Goals:            goals,
			GoalsLoaded:      true,
		},
	})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}

	// Only ask-non-inbound should remain in InProgress!
	if len(v.InProgress) != 1 || v.InProgress[0].ID != "ask-non-inbound" {
		t.Fatalf("expected only ask-non-inbound in InProgress, got %+v", v.InProgress)
	}

	decideByID := make(map[string]Card, len(v.Decide))
	for _, c := range v.Decide {
		decideByID[c.ID] = c
	}

	// 1. ask-updated: re-promoted with TaskNoticeNewUpdate, Primary=Send update (route_to_task), Secondary=Open task.
	cu, ok := decideByID["ask-updated"]
	if !ok || cu.TaskNotice != TaskNoticeNewUpdate {
		t.Fatalf("expected ask-updated in Decide with TaskNoticeNewUpdate, got ok=%v card=%+v", ok, cu)
	}
	var priVerb, secVerb string
	for _, a := range cu.Actions {
		if a.Slot == "primary" {
			priVerb = a.Verb
		} else if a.Slot == "secondary" {
			secVerb = a.Verb
		}
	}
	if priVerb != "route_to_task" || secVerb != "open_task" {
		t.Fatalf("ask-updated expected primary=route_to_task secondary=open_task, got pri=%q sec=%q", priVerb, secVerb)
	}

	// 2. ask-stalled: re-promoted with TaskNoticeStalledNoReply.
	if cs, ok := decideByID["ask-stalled"]; !ok || cs.TaskNotice != TaskNoticeStalledNoReply {
		t.Fatalf("expected ask-stalled in Decide with TaskNoticeStalledNoReply, got ok=%v card=%+v", ok, cs)
	}

	// 3. ask-overdue: kept in Decide with TaskNoticeOverdueInTask.
	if co, ok := decideByID["ask-overdue"]; !ok || co.TaskNotice != TaskNoticeOverdueInTask {
		t.Fatalf("expected ask-overdue in Decide with TaskNoticeOverdueInTask, got ok=%v card=%+v", ok, co)
	}

	// 4. ws:core/git:/tmp/ws-changed: re-promoted with TaskNoticeNewUpdate.
	if cw, ok := decideByID["ws:core/git:/tmp/ws-changed"]; !ok || cw.TaskNotice != TaskNoticeNewUpdate {
		t.Fatalf("expected ws-changed in Decide with TaskNoticeNewUpdate, got ok=%v card=%+v", ok, cw)
	}

	// 5. ask-archived-idle: in Decide with TaskNoticeArchivedNoReply, Primary=Done (resolve_item), Secondary=Start task, zero duplicate resolve_item.
	ca, ok := decideByID["ask-archived-idle"]
	if !ok || ca.TaskNotice != TaskNoticeArchivedNoReply || ca.TaskNoticeSlug != "task-old-idle" {
		t.Fatalf("expected ask-archived-idle in Decide with TaskNoticeArchivedNoReply, got ok=%v card=%+v", ok, ca)
	}
	resolveCnt := 0
	priVerb, secVerb = "", ""
	for _, a := range ca.Actions {
		if a.Verb == "resolve_item" {
			resolveCnt++
		}
		if a.Slot == "primary" {
			priVerb = a.Verb
		} else if a.Slot == "secondary" {
			secVerb = a.Verb
		}
	}
	if priVerb != "resolve_item" || secVerb != "start_task" || resolveCnt != 1 {
		t.Fatalf("ask-archived-idle expected primary=resolve_item secondary=start_task (once), got pri=%q sec=%q resolveCnt=%d", priVerb, secVerb, resolveCnt)
	}

	// 6. ask-dormant-2plus moved to view.Stale BEFORE Counts.Stale; wait:g1:w-dormant stayed in Decide!
	if _, inDecide := decideByID["ask-dormant-2plus"]; inDecide {
		t.Fatalf("ask-dormant-2plus must move to view.Stale, not stay in Decide")
	}
	if _, inDecide := decideByID["wait:g1:w-dormant"]; !inDecide {
		t.Fatalf("wait:g1:w-dormant must NEVER move into view.Stale")
	}
	if v.Counts.Stale != 1 || len(v.Stale) != 1 || v.Stale[0].Item.ID != "ask-dormant-2plus" || !strings.Contains(v.Stale[0].TaskArchiveHint, "task-old-dormant") {
		t.Fatalf("expected 1 Stale ask-dormant-2plus with TaskArchiveHint, got counts.Stale=%d stale=%+v", v.Counts.Stale, v.Stale)
	}

	// PR-5 conservation invariant must still hold.
	hiddenSum := 0
	for _, n := range v.Hidden {
		hiddenSum += n
	}
	if v.NonClosedCount != v.RenderedItemCount+hiddenSum {
		t.Fatalf("PR-5 violation after dormant/inProgress split: nonClosed=%d rendered=%d hidden=%v", v.NonClosedCount, v.RenderedItemCount, v.Hidden)
	}
}

func TestRFC0046_PR2_TaskLinkedCardsWorkProjection(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "proj-auth", Title: "[Task:core] Auth Refactor", Kind: "task",
		ConversationID: "conv-auth", Status: "active", TurnCount: 4,
		CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Spawned card with live pending proposal -> statusBadge = ready_to_send.
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "connector_offer",
		Summary:    "Reply to Alice",
		Command:    "hq offer send --id prop-auth-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ask-sign", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "gmail", Account: "work", ThreadKey: "thr-sign", Title: "Confirm auth rollout",
		ProposalIDs: []string{prop.ID},
	}, now.Add(-1*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// 2. Routed closed card -> statusBadge = routed.
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ask-routed", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "gmail", Account: "work", ThreadKey: "thr-routed", Title: "PM moved launch date",
		Status: outbox.StatusActedHandled, DismissReason: "routed_to_task", ActedAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
	}, now.Add(-40*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// 3. Unlinked card -> must NOT appear in TaskLinkedCards.
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ask-unlinked", Tier: outbox.TierInterrupt, Tainted: false, EmitterClass: "daemon", PrepCompleted: true,
		Title: "Detached card",
	}, now.Add(-20*time.Minute)); err != nil {
		t.Fatal(err)
	}

	tl := kernel.TaskLinks{
		SchemaVersion: 2,
		Links: []kernel.CardTaskLink{
			{CardID: "ask-sign", CardKind: "ask", TaskSlug: "proj-auth", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateActive, UpdatedAt: now.Add(-50 * time.Minute).Format(time.RFC3339)},
			{CardID: "ask-routed", CardKind: "ask", TaskSlug: "proj-auth", Relation: kernel.LinkRelationRouted, State: kernel.LinkStateSettled, SettledBy: "routed_to_task", UpdatedAt: now.Add(-30 * time.Minute).Format(time.RFC3339)},
			{CardID: "ask-unlinked", CardKind: "ask", TaskSlug: "proj-auth", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateUnlinked, SettledBy: "unlinked", UpdatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
		},
	}

	v, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true, TaskLinks: &tl})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	linked := v.TaskLinkedCards["proj-auth"]
	if len(linked) != 2 {
		t.Fatalf("expected 2 linked cards (spawned + routed, excluding unlinked), got %+v", linked)
	}
	if linked[0].CardID != "ask-sign" || linked[0].StatusBadge != "ready_to_send" || linked[0].JumpCardID != prop.ID {
		t.Fatalf("expected ask-sign first with ready_to_send jump=%s, got %+v", prop.ID, linked[0])
	}
	if linked[1].CardID != "ask-routed" || linked[1].StatusBadge != "routed" || linked[1].Title != "PM moved launch date" {
		t.Fatalf("expected ask-routed second with routed badge, got %+v", linked[1])
	}
}

func TestRFC0046_PR2_CorruptWatermarkFailClosedAndLegacyFallback(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	// 1. Corrupt CardContentAt on explicit link -> fail-closed (stays in Action Required, NOT hidden in InProgress)
	//    without stamping a bogus TaskNoticeNewUpdate chip.
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "task-corrupt-wm", Title: "[Task:core] Corrupt WM", Kind: "task",
		ConversationID: "conv-corrupt", Status: "active", TurnCount: 3,
		CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), LastUpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ask-corrupt-wm", Tier: outbox.TierInterrupt, PrepCompleted: true, Title: "Corrupt watermark card",
	}, now.Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// 2. Legacy SourceCardID task with empty CreatedAt (simulated via Snapshot to bypass RegisterTask's default time.Now())
	//    falls back to LastUpdatedAt so newer inbound replies re-promote.
	legacyTasks := []kernel.ActiveTask{
		{
			TaskSlug: "task-corrupt-wm", Title: "[Task:core] Corrupt WM", Kind: "task",
			ConversationID: "conv-corrupt", Status: "active", TurnCount: 3,
			CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), LastUpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
		},
		{
			TaskSlug: "task-legacy-nocreated", Title: "[Task:core] Legacy NoCreated", Kind: "task",
			ConversationID: "conv-legacy-nc", Status: "active", TurnCount: 3, SourceCardID: "ask-legacy-nc",
			CreatedAt: "", LastUpdatedAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
		},
	}
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ask-legacy-nc", Tier: outbox.TierInterrupt, PrepCompleted: true, Title: "Legacy card with reply",
		Updates: []outbox.ItemUpdate{
			{Revision: 2, At: now.Add(-10 * time.Minute).Format(time.RFC3339), Summary: "Fresh reply after LastUpdatedAt"},
		},
	}, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}

	tl := kernel.TaskLinks{
		SchemaVersion: 2,
		Links: []kernel.CardTaskLink{
			{
				CardID: "ask-corrupt-wm", CardKind: "ask", TaskSlug: "task-corrupt-wm",
				Relation: kernel.LinkRelationSpawned, CardContentAt: "not-a-valid-rfc3339",
				State: kernel.LinkStateActive, CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
			},
		},
	}

	v, err := LoadView(vaultDir, now, ViewOptions{
		DeriveActions: true,
		TaskLinks:     &tl,
		Snapshot:      &Snapshot{Tasks: legacyTasks, TasksLoaded: true},
	})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if len(v.InProgress) != 0 {
		t.Fatalf("expected zero cards in InProgress (corrupt watermark + legacy new reply both stay in Decide), got %+v", v.InProgress)
	}
	byID := make(map[string]Card, len(v.Decide))
	for _, c := range v.Decide {
		byID[c.ID] = c
	}
	cCorrupt, ok := byID["ask-corrupt-wm"]
	if !ok {
		t.Fatalf("expected ask-corrupt-wm fail-closed in Decide")
	}
	if cCorrupt.TaskNotice != "" || cCorrupt.ActiveTaskSlug != "task-corrupt-wm" {
		t.Fatalf("expected ask-corrupt-wm with empty TaskNotice and ActiveTaskSlug=task-corrupt-wm, got notice=%q slug=%q", cCorrupt.TaskNotice, cCorrupt.ActiveTaskSlug)
	}
	cLegacy, ok := byID["ask-legacy-nc"]
	if !ok {
		t.Fatalf("expected ask-legacy-nc re-promoted to Decide via LastUpdatedAt fallback")
	}
	if cLegacy.TaskNotice != TaskNoticeNewUpdate || cLegacy.ActiveTaskSlug != "task-legacy-nocreated" {
		t.Fatalf("expected ask-legacy-nc TaskNotice=new_update, got notice=%q slug=%q", cLegacy.TaskNotice, cLegacy.ActiveTaskSlug)
	}
}

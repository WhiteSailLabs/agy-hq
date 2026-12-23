package kernel

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func TestRFC0046ReconcileSidebarArchivesGuardsAndOfflineSafety(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC)
	oldUpdated := now.Add(-5 * time.Minute).Format(time.RFC3339)

	const (
		cidMissing    = "77777777-7777-4777-8777-777777777701"
		cidBusy       = "77777777-7777-4777-8777-777777777702"
		cidFrontDesk  = "77777777-7777-4777-8777-777777777703"
		cidQueuedUn   = "77777777-7777-4777-8777-777777777704"
		cidStaleTS    = "77777777-7777-4777-8777-777777777705"
		cidRecentNoTS = "77777777-7777-4777-8777-777777777706"
		cidAllowed    = "77777777-7777-4777-8777-777777777707"
	)

	if err := SetFrontDesk(vaultDir, cidFrontDesk, ""); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}
	for _, tk := range []ActiveTask{
		{TaskSlug: "t-missing", Title: "Missing from LS", Kind: "task", ConversationID: cidMissing, Status: "active", TurnCount: 2, CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-busy", Title: "Busy task", Kind: "task", ConversationID: cidBusy, Status: "active", TurnCount: 2, CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-fd-title", Title: "Regular title", Kind: "task", ConversationID: cidFrontDesk, Status: "active", TurnCount: 2, CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-queued-un", Title: "Queued unarchive", Kind: "task", ConversationID: cidQueuedUn, Status: "active", TurnCount: 2, CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-stale-ts", Title: "Stale archival TS", Kind: "task", ConversationID: cidStaleTS, Status: "active", TurnCount: 2, CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-recent-nots", Title: "Recent update no TS", Kind: "task", ConversationID: cidRecentNoTS, Status: "active", TurnCount: 2, CreatedAt: oldUpdated, LastUpdatedAt: now.Add(-10 * time.Second).Format(time.RFC3339)},
		{TaskSlug: "t-allowed", Title: "Allowed unlinked", Kind: "task", ConversationID: cidAllowed, Status: "active", TurnCount: 2, CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
	} {
		if err := RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}
	if err := EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{
		ConversationID:  cidQueuedUn,
		TaskSlug:        "t-queued-un",
		DesiredArchived: false,
	}, now); err != nil {
		t.Fatalf("EnqueueSidebarSync: %v", err)
	}

	mock := newMockLSServer(t, "csrf-reconcile")
	defer mock.srv.Close()
	cfg := SidebarSyncConfig{BaseURL: mock.srv.URL, CSRFToken: "csrf-reconcile"}

	// 1. Offline LS (HTTP 503) -> error returned and ZERO tasks modified.
	mock.offline503 = true
	if repOff, err := ReconcileSidebarArchives(vaultDir, cfg, now); err == nil || repOff.Changed() {
		t.Fatalf("expected error and zero changes when LS is offline, got rep=%+v err=%v", repOff, err)
	}
	mock.offline503 = false

	// Populate LS trajectories: cidMissing intentionally absent (must NOT infer deletion!).
	mock.trajectories[cidBusy] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_RUNNING",
		Annotations: LSConversationAnnotations{Archived: true, ArchivalStatusTimestamp: now.Format(time.RFC3339)},
	}
	mock.trajectories[cidFrontDesk] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Summary:     "[HQ] Front Desk",
		Annotations: LSConversationAnnotations{Archived: true, ArchivalStatusTimestamp: now.Format(time.RFC3339)},
	}
	mock.trajectories[cidQueuedUn] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Archived: true, ArchivalStatusTimestamp: now.Format(time.RFC3339)},
	}
	mock.trajectories[cidStaleTS] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Archived: true, ArchivalStatusTimestamp: now.Add(-10 * time.Minute).Format(time.RFC3339)},
	}
	mock.trajectories[cidRecentNoTS] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Archived: true, ArchivalStatusTimestamp: ""},
	}
	mock.trajectories[cidAllowed] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Archived: true, ArchivalStatusTimestamp: ""}, // >30s since oldUpdated -> allowed
	}

	rep, err := ReconcileSidebarArchives(vaultDir, cfg, now)
	if err != nil {
		t.Fatalf("ReconcileSidebarArchives: %v", err)
	}
	if len(rep.ArchivedSlugs) != 1 || rep.ArchivedSlugs[0] != "t-allowed" {
		t.Fatalf("expected only t-allowed archived, got %+v", rep)
	}
	if rep.SkippedReasons["t-busy"] != "busy" ||
		rep.SkippedReasons["t-queued-un"] != "queued_unarchive" ||
		rep.SkippedReasons["t-stale-ts"] != "stale_archival_ts" ||
		rep.SkippedReasons["t-recent-nots"] != "reopen_grace_30s" {
		t.Fatalf("unexpected skipped reasons: %+v", rep.SkippedReasons)
	}

	tasks, _ := ListTasks(vaultDir)
	statusBySlug := map[string]string{}
	for _, tk := range tasks {
		statusBySlug[tk.TaskSlug] = tk.Status
	}
	for _, mustStayActive := range []string{"t-missing", "t-busy", "t-fd-title", "t-queued-un", "t-stale-ts", "t-recent-nots"} {
		if statusBySlug[mustStayActive] != "active" {
			t.Fatalf("task %s must remain active, got %q", mustStayActive, statusBySlug[mustStayActive])
		}
	}
	if statusBySlug["t-allowed"] != "archived" {
		t.Fatalf("expected t-allowed archived, got %q", statusBySlug["t-allowed"])
	}
}

func TestRFC0046ReconcileSidebarArchives2ASmartBranchAAndBAndUndo(t *testing.T) {
	vaultDir := t.TempDir()
	t0 := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	now := t0.Add(30 * time.Minute)

	const (
		cidBranchA    = "88888888-8888-4888-8888-888888888801"
		cidBranchART9 = "88888888-8888-4888-8888-888888888802"
		cidBranchBIdl = "88888888-8888-4888-8888-888888888803"
		cidBranchBDir = "88888888-8888-4888-8888-888888888804"
		cidBranchBWt  = "88888888-8888-4888-8888-888888888805"
	)

	cA := seedAskCardForLifecycleTest(t, vaultDir, "ob-2a-a", "th-2a-a", t0)
	cRT9 := seedAskCardForLifecycleTest(t, vaultDir, "ob-2a-rt9", "th-2a-rt9", t0)
	cBIdle := seedAskCardForLifecycleTest(t, vaultDir, "ob-2a-bidle", "th-2a-bidle", t0)
	cBDirty := seedAskCardForLifecycleTest(t, vaultDir, "ob-2a-bdirty", "th-2a-bdirty", t0)

	// Attach live pending SIGN proposal on cRT9 (RT-9 guard).
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft reply",
		Command:         "hq watch status",
		TargetConnector: "mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-2a-rt9",
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}
	if _, err := outbox.LinkDraftOffer(vaultDir, cRT9.ID, prop, t0.Add(time.Minute)); err != nil {
		t.Fatalf("LinkDraftOffer: %v", err)
	}

	// Create dirty managed worktree for Branch B dirty protection test.
	dirtyWT := filepath.Join(vaultDir, "worktrees", "b-dirty")
	if err := os.MkdirAll(dirtyWT, 0o755); err != nil {
		t.Fatalf("mkdir dirtyWT: %v", err)
	}
	if out, err := exec.Command("git", "init", dirtyWT).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	dirtyFile := filepath.Join(dirtyWT, "wip.txt")
	if err := os.WriteFile(dirtyFile, []byte("uncommitted work\n"), 0o644); err != nil {
		t.Fatalf("write dirty file: %v", err)
	}

	for _, tk := range []ActiveTask{
		{TaskSlug: "t-branch-a", Title: "Engaged 1:1 ask", Kind: "task", ConversationID: cidBranchA, SourceCardID: cA.ID, Status: "active", TurnCount: 3, CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Add(5 * time.Minute).Format(time.RFC3339)},
		{TaskSlug: "t-branch-rt9", Title: "Engaged RT-9 ask", Kind: "task", ConversationID: cidBranchART9, SourceCardID: cRT9.ID, Status: "active", TurnCount: 3, CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Add(5 * time.Minute).Format(time.RFC3339)},
		{TaskSlug: "t-branch-bidle", Title: "Abandoned kickoff", Kind: "task", ConversationID: cidBranchBIdl, SourceCardID: cBIdle.ID, Status: "active", TurnCount: 1, CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Add(5 * time.Minute).Format(time.RFC3339)},
		{TaskSlug: "t-branch-bdirty", Title: "Dirty abandoned", Kind: "task", ConversationID: cidBranchBDir, SourceCardID: cBDirty.ID, WorktreeDir: dirtyWT, Status: "active", TurnCount: 1, CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Add(5 * time.Minute).Format(time.RFC3339)},
		{TaskSlug: "t-branch-bwait", Title: "Wait card task", Kind: "task", ConversationID: cidBranchBWt, SourceCardID: "wait:g1:w1", Status: "active", TurnCount: 4, CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Add(5 * time.Minute).Format(time.RFC3339)},
	} {
		if err := RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}
	for _, ln := range []CardTaskLink{
		{CardID: cA.ID, CardKind: "ask", TaskSlug: "t-branch-a", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(cA), State: LinkStateActive},
		{CardID: cRT9.ID, CardKind: "ask", TaskSlug: "t-branch-rt9", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(cRT9), State: LinkStateActive},
		{CardID: cBIdle.ID, CardKind: "ask", TaskSlug: "t-branch-bidle", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(cBIdle), State: LinkStateActive},
		{CardID: cBDirty.ID, CardKind: "ask", TaskSlug: "t-branch-bdirty", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(cBDirty), State: LinkStateActive},
		{CardID: "wait:g1:w1", CardKind: "wait", TaskSlug: "t-branch-bwait", Relation: LinkRelationSpawned, CardContentAt: t0.Format(time.RFC3339), State: LinkStateActive},
	} {
		if _, err := UpsertCardTaskLink(vaultDir, ln, t0); err != nil {
			t.Fatalf("UpsertCardTaskLink(%s): %v", ln.CardID, err)
		}
	}

	mock := newMockLSServer(t, "csrf-2asmart")
	defer mock.srv.Close()
	for _, cid := range []string{cidBranchA, cidBranchART9, cidBranchBIdl, cidBranchBDir, cidBranchBWt} {
		mock.trajectories[cid] = LSTrajectorySummary{
			Status:      "CASCADE_RUN_STATUS_IDLE",
			Annotations: LSConversationAnnotations{Archived: true, ArchivalStatusTimestamp: ""}, // intentionally empty to test Undo guard!
		}
	}
	cfg := SidebarSyncConfig{BaseURL: mock.srv.URL, CSRFToken: "csrf-2asmart"}

	rep, err := ReconcileSidebarArchives(vaultDir, cfg, now)
	if err != nil {
		t.Fatalf("ReconcileSidebarArchives: %v", err)
	}

	// Branch A: t-branch-a completed + cA closed with AutoClosedReason = "sidebar_archived:t-branch-a".
	if len(rep.ClosedCardIDs) != 1 || rep.ClosedCardIDs[0] != cA.ID {
		t.Fatalf("expected only cA closed, got %+v", rep.ClosedCardIDs)
	}
	gotA, _ := outbox.GetByID(vaultDir, cA.ID)
	if gotA.Status != outbox.StatusActedHandled || gotA.AutoClosedReason != "sidebar_archived:t-branch-a" || gotA.AutoClosedAt == "" {
		t.Fatalf("unexpected cA closed state: %+v", gotA)
	}
	// RT-9: cRT9 MUST remain open despite task completing!
	if gotRT9, _ := outbox.GetByID(vaultDir, cRT9.ID); outbox.IsClosedStatus(gotRT9.Status) {
		t.Fatalf("RT-9 violation: cRT9 closed despite live pending SIGN proposal")
	}
	// Branch B idle + dirty: cards stay open, links settled as sidebar_archived_idle, dirty worktree NOT deleted!
	if gotBIdle, _ := outbox.GetByID(vaultDir, cBIdle.ID); outbox.IsClosedStatus(gotBIdle.Status) {
		t.Fatalf("TurnCount<=1 card cBIdle must NOT be closed")
	}
	if _, err := os.Stat(dirtyFile); err != nil {
		t.Fatalf("dirty worktree file must NEVER be deleted by Reverse Sidebar Archive: %v", err)
	}
	tasksAfter, _ := ListTasks(vaultDir)
	bySlug := map[string]ActiveTask{}
	for _, tk := range tasksAfter {
		bySlug[tk.TaskSlug] = tk
	}
	if bySlug["t-branch-a"].Status != "completed" || !bySlug["t-branch-a"].SidebarArchived {
		t.Fatalf("expected t-branch-a completed+SidebarArchived, got %+v", bySlug["t-branch-a"])
	}
	if bySlug["t-branch-bidle"].Status != "archived" || !bySlug["t-branch-bidle"].SidebarArchived {
		t.Fatalf("expected clean t-branch-bidle archived+SidebarArchived, got %+v", bySlug["t-branch-bidle"])
	}
	if bySlug["t-branch-bdirty"].Status != "completed" {
		t.Fatalf("expected dirty t-branch-bdirty protected as completed (not archived), got %+v", bySlug["t-branch-bdirty"])
	}
	if bySlug["t-branch-bwait"].Status != "archived" {
		t.Fatalf("expected non-ask wait task archived via Branch B, got %+v", bySlug["t-branch-bwait"])
	}
	tlAfter, _ := LoadTaskLinks(vaultDir)
	if ln, ok := tlAfter.FindCardTaskLink(cBIdle.ID, "t-branch-bidle"); !ok || ln.SettledBy != "sidebar_archived_idle" {
		t.Fatalf("expected sidebar_archived_idle on cBIdle, got ok=%v %+v", ok, ln)
	}
	if lnW, ok := tlAfter.FindCardTaskLink("wait:g1:w1", "t-branch-bwait"); !ok || lnW.SettledBy != "sidebar_archived_idle" {
		t.Fatalf("expected sidebar_archived_idle on wait:g1:w1, got ok=%v %+v", ok, lnW)
	}

	// End-to-end [Undo] on Branch A + next 60s tick MUST NOT re-archive t-branch-a even with empty ArchivalStatusTimestamp!
	undoRes, err := UndoCardTaskResolution(vaultDir, cA.ID, outbox.StatusDelivered, "t-branch-a", now.Add(time.Minute))
	if err != nil || undoRes.ReopenedTaskSlug != "t-branch-a" || !undoRes.QueuedSidebarUnarch {
		t.Fatalf("UndoCardTaskResolution failed: res=%+v err=%v", undoRes, err)
	}
	repNext, err := ReconcileSidebarArchives(vaultDir, cfg, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("second ReconcileSidebarArchives: %v", err)
	}
	if repNext.Changed() || repNext.SkippedReasons["t-branch-a"] != "queued_unarchive" {
		t.Fatalf("expected Guard 4 queued_unarchive to prevent re-archive loop, got rep=%+v", repNext)
	}
}

func TestRFC0046ReconcileCardTaskLinksPath3(t *testing.T) {
	vaultDir := t.TempDir()
	t0 := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)
	now := t0.Add(20 * time.Minute)

	// 1. Externally closed ask card (Tier-0 SettleCard) -> auto-completes clean 1:1 task (tier0_corroborated).
	cAsk := seedAskCardForLifecycleTest(t, vaultDir, "ob-p3-ask", "th-p3-ask", t0)
	if _, _, err := outbox.SettleCard(vaultDir, cAsk.ID, "owner_replied_after", "Replied externally", true, t0.Add(10*time.Minute)); err != nil {
		t.Fatalf("SettleCard: %v", err)
	}
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "p3-ask-task", Title: "Ask task", Kind: "task", ConversationID: "99999999-9999-4999-8999-999999999901",
		SourceCardID: cAsk.ID, Status: "active", CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: cAsk.ID, CardKind: "ask", TaskSlug: "p3-ask-task", Relation: LinkRelationSpawned, CardContentAt: outbox.InboundContentAt(cAsk), State: LinkStateActive}, t0)

	// 2. Replied wait:<goal>:<id> card -> auto-completes clean 1:1 task (wait_replied).
	if _, err := AddGoal(vaultDir, "q4-launch", "Q4 Launch", "core", "", t0); err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	_, wEntry, err := AddWaitingOnWithOptions(vaultDir, WaitingOnOptions{
		GoalSlug: "q4-launch", Counterparty: "Alex", Channel: "mail", Summary: "Sign-off",
	}, t0)
	if err != nil {
		t.Fatalf("AddWaitingOnWithOptions: %v", err)
	}
	if _, err := MarkWaitingReplied(vaultDir, "q4-launch", wEntry.ID, t0.Add(12*time.Minute)); err != nil {
		t.Fatalf("MarkWaitingReplied: %v", err)
	}
	waitCardID := "wait:q4-launch:" + wEntry.ID
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "p3-wait-task", Title: "Wait task", Kind: "task", ConversationID: "99999999-9999-4999-8999-999999999902",
		SourceCardID: waitCardID, Status: "active", CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: waitCardID, CardKind: "wait", TaskSlug: "p3-wait-task", Relation: LinkRelationSpawned, State: LinkStateActive}, t0)

	// 3. Cleared ws:<key> card (NeedsOwner == 0) -> auto-completes; RefreshError ws stays open!
	wsKeyClear := "acme/vcs:ws-clear"
	wsKeyErr := "acme/vcs:ws-err"
	if err := workspace.UpdateLedger(vaultDir, func(l *workspace.Ledger) (bool, error) {
		l.Put(workspace.LedgerEntry{
			Provider: "acme/vcs", WorkspaceID: "ws-clear", Name: "ws-clear", Root: "/tmp/ws-clear",
			Ownership: workspace.OwnershipAttached,
			Status:    workspace.LedgerStatus{State: workspace.StateClean, RefreshedAt: now.Format(time.RFC3339)},
		})
		l.Put(workspace.LedgerEntry{
			Provider: "acme/vcs", WorkspaceID: "ws-err", Name: "ws-err", Root: "/tmp/ws-err",
			Ownership: workspace.OwnershipAttached,
			Status:    workspace.LedgerStatus{State: workspace.StateClean, RefreshedAt: now.Format(time.RFC3339), Error: "transient rpc error"},
		})
		return true, nil
	}); err != nil {
		t.Fatalf("UpdateLedger: %v", err)
	}
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "p3-ws-clear", Title: "WS clear", Kind: "task", ConversationID: "99999999-9999-4999-8999-999999999903",
		SourceCardID: "ws:" + wsKeyClear, Status: "active", CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: "ws:" + wsKeyClear, CardKind: "workspace", TaskSlug: "p3-ws-clear", Relation: LinkRelationSpawned, State: LinkStateActive}, t0)
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "p3-ws-err", Title: "WS err", Kind: "task", ConversationID: "99999999-9999-4999-8999-999999999904",
		SourceCardID: "ws:" + wsKeyErr, Status: "active", CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: "ws:" + wsKeyErr, CardKind: "workspace", TaskSlug: "p3-ws-err", Relation: LinkRelationSpawned, State: LinkStateActive}, t0)

	// 4. Pinned 1:1 task on externally closed card stays active (settled link, keptTaskReason="pinned").
	cPin := seedAskCardForLifecycleTest(t, vaultDir, "ob-p3-pin", "th-p3-pin", t0)
	_, _, _ = outbox.SettleCard(vaultDir, cPin.ID, "pr_merged", "Merged", true, t0.Add(10*time.Minute))
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "p3-pin-task", Title: "Pinned", Kind: "task", ConversationID: "99999999-9999-4999-8999-999999999905",
		SourceCardID: cPin.ID, Status: "active", Pinned: true, CreatedAt: t0.Format(time.RFC3339), LastUpdatedAt: t0.Format(time.RFC3339),
	})
	_, _ = UpsertCardTaskLink(vaultDir, CardTaskLink{CardID: cPin.ID, CardKind: "ask", TaskSlug: "p3-pin-task", Relation: LinkRelationSpawned, State: LinkStateActive}, t0)

	rep, err := ReconcileCardTaskLinks(vaultDir, now)
	if err != nil {
		t.Fatalf("ReconcileCardTaskLinks: %v", err)
	}
	if len(rep.CompletedTaskSlugs) != 3 {
		t.Fatalf("expected 3 completed tasks (ask, wait, ws-clear), got %+v", rep)
	}
	if rep.KeptTaskReasons["p3-pin-task"] != "pinned" {
		t.Fatalf("expected p3-pin-task kept with reason pinned, got %+v", rep.KeptTaskReasons)
	}

	tasks, _ := ListTasks(vaultDir)
	statusBySlug := map[string]string{}
	for _, tk := range tasks {
		statusBySlug[tk.TaskSlug] = tk.Status
	}
	for _, wantDone := range []string{"p3-ask-task", "p3-wait-task", "p3-ws-clear"} {
		if statusBySlug[wantDone] != "completed" {
			t.Fatalf("expected %s completed, got %q", wantDone, statusBySlug[wantDone])
		}
	}
	for _, wantActive := range []string{"p3-ws-err", "p3-pin-task"} {
		if statusBySlug[wantActive] != "active" {
			t.Fatalf("expected %s to remain active, got %q", wantActive, statusBySlug[wantActive])
		}
	}

	tl, _ := LoadTaskLinks(vaultDir)
	if ln, _ := tl.FindCardTaskLink(cAsk.ID, "p3-ask-task"); ln.SettledBy != "tier0_corroborated" {
		t.Fatalf("expected tier0_corroborated, got %+v", ln)
	}
	if ln, _ := tl.FindCardTaskLink(waitCardID, "p3-wait-task"); ln.SettledBy != "wait_replied" {
		t.Fatalf("expected wait_replied, got %+v", ln)
	}
	if ln, _ := tl.FindCardTaskLink("ws:"+wsKeyClear, "p3-ws-clear"); ln.SettledBy != "workspace_cleared" {
		t.Fatalf("expected workspace_cleared, got %+v", ln)
	}

	// Second pass is idempotent (only p3-ws-err remains active and errored -> Changed() == false).
	rep2, err := ReconcileCardTaskLinks(vaultDir, now.Add(time.Minute))
	if err != nil || rep2.Changed() {
		t.Fatalf("expected idempotent second pass Changed=false, got rep=%+v err=%v", rep2, err)
	}
}

func TestReconcileSidebarReverseTitleAndScopeSync(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	oldUpdated := now.Add(-20 * 24 * time.Hour).Format(time.RFC3339)

	const (
		cidRenamedBracket = "aaaa1111-1111-4111-8111-111111111101"
		cidRenamedPlain   = "aaaa1111-1111-4111-8111-111111111102"
		cidLowerBracket   = "aaaa1111-1111-4111-8111-111111111103"
		cidReader         = "aaaa1111-1111-4111-8111-111111111104"
		cidPlaceholder    = "aaaa1111-1111-4111-8111-111111111105"
		cidRoleSpoof      = "aaaa1111-1111-4111-8111-111111111106"
		cidSame           = "aaaa1111-1111-4111-8111-111111111107"
	)

	for _, tk := range []ActiveTask{
		{TaskSlug: "t-dot-scope", Title: "[Task:core] Old Creation Title", Scope: ".", Kind: "task", ConversationID: cidRenamedBracket, Status: "active", CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "takeover-99aa", Title: "[Task:billing] Old Billing Thread (takeover)", Scope: "billing", Kind: "task", ConversationID: cidRenamedPlain, Status: "active", CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-lower-bracket", Title: "[Task:legacy] Old Legacy Name", Scope: "legacy", Kind: "task", ConversationID: cidLowerBracket, Status: "active", CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "reader-ob-1", Title: "[Task:prepared] Review ob-1", Scope: "prepared", Kind: "task", ReaderFor: "ob-1", ConversationID: cidReader, Status: "active", CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-placeholder", Title: "[Task:core] Real Existing Name", Scope: "core", Kind: "task", ConversationID: cidPlaceholder, Status: "active", CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-role-spoof", Title: "[Task:core] Keep This Title", Scope: "core", Kind: "task", ConversationID: cidRoleSpoof, Status: "active", CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
		{TaskSlug: "t-same", Title: "[Task:core] Already In Sync", Scope: "core", Kind: "task", ConversationID: cidSame, Status: "active", CreatedAt: oldUpdated, LastUpdatedAt: oldUpdated},
	} {
		if err := RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}

	// Verify EffectiveScope ignores "." / ".." even before reconciliation.
	if got := (ActiveTask{TaskSlug: "t-dot-scope", Scope: ".", Title: "[Task:core] Old Creation Title"}).EffectiveScope(); got != "core" {
		t.Fatalf("expected EffectiveScope to ignore '.', got %q", got)
	}

	mock := newMockLSServer(t, "csrf-title-sync")
	defer mock.srv.Close()
	mock.trajectories[cidRenamedBracket] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Title: "[Task:core] Bug Fixes + Improvements"},
	}
	mock.trajectories[cidRenamedPlain] = LSTrajectorySummary{
		Status:  "CASCADE_RUN_STATUS_IDLE",
		Summary: "Checkout Timeout Fix",
	}
	mock.trajectories[cidLowerBracket] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Title: "[task:platform] Ops Cleanup"},
	}
	mock.trajectories[cidReader] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Title: "[Task:core] Renamed Reader Should Ignore"},
	}
	mock.trajectories[cidPlaceholder] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Title: "New Conversation"},
	}
	mock.trajectories[cidRoleSpoof] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Title: "[Auto] Hijacked Worker"},
	}
	mock.trajectories[cidSame] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Title: "[Task:core] Already In Sync"},
	}

	cfg := SidebarSyncConfig{BaseURL: mock.srv.URL, CSRFToken: "csrf-title-sync"}
	rep, err := ReconcileSidebarArchives(vaultDir, cfg, now)
	if err != nil {
		t.Fatalf("ReconcileSidebarArchives: %v", err)
	}
	if !rep.Changed() || len(rep.RenamedSlugs) != 3 {
		t.Fatalf("expected 3 renamed slugs, got %+v", rep)
	}
	if len(rep.ArchivedSlugs) != 0 || len(rep.CompletedSlugs) != 0 {
		t.Fatalf("expected zero archive/complete transitions, got %+v", rep)
	}

	tasks, _ := ListTasks(vaultDir)
	bySlug := map[string]ActiveTask{}
	for _, tk := range tasks {
		bySlug[tk.TaskSlug] = tk
	}
	if got := bySlug["t-dot-scope"]; got.Title != "[Task:core] Bug Fixes + Improvements" || got.Scope != "core" || got.LastUpdatedAt != oldUpdated {
		t.Fatalf("t-dot-scope mismatch (LastUpdatedAt must stay %s): %+v", oldUpdated, got)
	}
	if got := bySlug["takeover-99aa"]; got.Title != "[Task:billing] Checkout Timeout Fix" || got.Scope != "billing" || got.LastUpdatedAt != oldUpdated {
		t.Fatalf("takeover-99aa mismatch: %+v", got)
	}
	if got := bySlug["t-lower-bracket"]; got.Title != "[Task:platform] Ops Cleanup" || got.Scope != "platform" || got.LastUpdatedAt != oldUpdated {
		t.Fatalf("t-lower-bracket mismatch: %+v", got)
	}
	if got := bySlug["reader-ob-1"]; got.Title != "[Task:prepared] Review ob-1" || got.Scope != "prepared" {
		t.Fatalf("quarantined reader must never be renamed: %+v", got)
	}
	if got := bySlug["t-placeholder"]; got.Title != "[Task:core] Real Existing Name" {
		t.Fatalf("placeholder title must not clobber existing title: %+v", got)
	}
	if got := bySlug["t-role-spoof"]; got.Title != "[Task:core] Keep This Title" {
		t.Fatalf("role-prefixed title must not overwrite interactive task: %+v", got)
	}

	// Second pass must be strictly idempotent (zero changes).
	rep2, err := ReconcileSidebarArchives(vaultDir, cfg, now.Add(time.Minute))
	if err != nil || rep2.Changed() || len(rep2.RenamedSlugs) != 0 {
		t.Fatalf("expected idempotent second pass, got rep=%+v err=%v", rep2, err)
	}
}

func TestReconcileSidebarArchivesForIDsAndAnnotationWatcher(t *testing.T) {
	vaultDir := t.TempDir()
	annDir := filepath.Join(t.TempDir(), "annotations")
	if err := os.MkdirAll(annDir, 0o755); err != nil {
		t.Fatalf("mkdir annotations: %v", err)
	}
	now := time.Date(2026, 12, 23, 3, 20, 0, 0, time.UTC)
	oldUpdated := now.Add(-6 * time.Hour).Format(time.RFC3339)

	cidChanged := "11111111-1111-4111-8111-111111110001"
	cidUnchanged := "11111111-1111-4111-8111-111111110002"

	for _, tk := range []ActiveTask{
		{
			TaskSlug:       "takeover-aa11",
			Title:          "[Task:core] Wholesale Migration",
			Kind:           "task",
			Scope:          "core",
			ConversationID: cidChanged,
			Status:         "active",
			LastUpdatedAt:  oldUpdated,
		},
		{
			TaskSlug:       "other-task",
			Title:          "[Task:core] Other Active Task",
			Kind:           "task",
			Scope:          "core",
			ConversationID: cidUnchanged,
			Status:         "active",
			LastUpdatedAt:  oldUpdated,
		},
	} {
		if err := RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}

	pChanged := filepath.Join(annDir, cidChanged+".pbtxt")
	pUnchanged := filepath.Join(annDir, cidUnchanged+".pbtxt")
	if err := os.WriteFile(pChanged, []byte("title: \"[Task:core] Wholesale Migration\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pUnchanged, []byte("title: \"[Task:core] Other Active Task\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	w := NewSidebarAnnotationWatcher(vaultDir)
	w.annotationsDir = annDir

	// Initial poll seeds baseline and returns nil.
	if got := w.PollChangedIDs(); len(got) != 0 {
		t.Fatalf("expected initial poll to return nil, got %v", got)
	}
	// Unchanged poll returns nil.
	if got := w.PollChangedIDs(); len(got) != 0 {
		t.Fatalf("expected steady-state poll to return nil, got %v", got)
	}

	// Simulate sidebar rename touching cidChanged's annotation file.
	if err := os.WriteFile(pChanged, []byte("title: \"[Task:bundle] Streaming Bundle Launch\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	futureTime := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(pChanged, futureTime, futureTime)

	changedIDs := w.PollChangedIDs()
	if len(changedIDs) != 1 || changedIDs[0] != cidChanged {
		t.Fatalf("expected watcher to report [%s], got %v", cidChanged, changedIDs)
	}
	// Next poll without further edits must be quiet.
	if got := w.PollChangedIDs(); len(got) != 0 {
		t.Fatalf("expected post-change steady poll to return nil, got %v", got)
	}

	// Scoped reconcile updates ONLY cidChanged (does not require cidUnchanged to be loaded in RAM).
	mock := newMockLSServer(t, "csrf-scoped-sync")
	defer mock.srv.Close()
	mock.trajectories[cidChanged] = LSTrajectorySummary{
		Status:      "CASCADE_RUN_STATUS_IDLE",
		Annotations: LSConversationAnnotations{Title: "[Task:bundle] Streaming Bundle Launch"},
	}
	// cidUnchanged intentionally omitted from RAM mock to verify scoped call stays fast and isolated.

	cfg := SidebarSyncConfig{BaseURL: mock.srv.URL, CSRFToken: "csrf-scoped-sync"}
	rep, err := ReconcileSidebarArchivesForIDs(vaultDir, cfg, changedIDs, now)
	if err != nil {
		t.Fatalf("ReconcileSidebarArchivesForIDs: %v", err)
	}
	if rep.CheckedTasks != 1 || len(rep.RenamedSlugs) != 1 || rep.RenamedSlugs[0] != "takeover-aa11" {
		t.Fatalf("unexpected scoped reconcile report: %+v", rep)
	}
	tasks, _ := ListTasks(vaultDir)
	for _, tk := range tasks {
		if tk.TaskSlug == "takeover-aa11" {
			if tk.Title != "[Task:bundle] Streaming Bundle Launch" || tk.Scope != "bundle" || tk.LastUpdatedAt != oldUpdated {
				t.Fatalf("expected scoped rename without bumping LastUpdatedAt, got %+v", tk)
			}
		}
		if tk.TaskSlug == "other-task" && tk.Title != "[Task:core] Other Active Task" {
			t.Fatalf("other-task should remain untouched, got %+v", tk)
		}
	}
}

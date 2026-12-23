package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func rfc0046PostJSON(t *testing.T, h http.Handler, csrf, path, body string) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-HQ-CSRF-Token", csrf)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out map[string]interface{}
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr, out
}

func TestRFC0046_PR2_WorkCompleteAndArchiveCascadesAndUndo(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Clean 1:1 ask card + active spawned task -> Complete closes card, Undo restores both.
	itClean, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-clean",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Investigate PROJ-101 regression",
	}, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-clean",
		Title:          "[Task:core] PROJ-101",
		ConversationID: "aaaaaaaa-1111-2222-3333-444444444441",
		Status:         "active",
		TurnCount:      3,
		SourceCardID:   itClean.ID,
		CreatedAt:      now.Add(-50 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itClean.ID,
		CardKind:      "ask",
		TaskSlug:      "task-clean",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(itClean),
		State:         kernel.LinkStateActive,
	}, now.Add(-50*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 2. RT-9 guard: card with live pending proposal MUST NOT close when linked task completes.
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "connector_offer",
		Summary:    "Reply to PROJ-102",
		Command:    "hq offer send --id prop-102",
	})
	if err != nil {
		t.Fatal(err)
	}
	itSign, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-sign",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Reply to PROJ-102",
		ProposalIDs:   []string{prop.ID},
	}, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-sign",
		Title:          "[Task:core] PROJ-102",
		ConversationID: "aaaaaaaa-1111-2222-3333-444444444442",
		Status:         "active",
		TurnCount:      2,
		SourceCardID:   itSign.ID,
		CreatedAt:      now.Add(-50 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itSign.ID,
		CardKind:      "ask",
		TaskSlug:      "task-sign",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(itSign),
		State:         kernel.LinkStateActive,
	}, now.Add(-50*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 3. New-update guard: inbound content after CardContentAt keeps card open on task completion.
	itUpd, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-newupd",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Check PROJ-103",
		Updates: []outbox.ItemUpdate{
			{Revision: 2, At: now.Add(-2 * time.Minute).Format(time.RFC3339), Summary: "Follow-up reply arrived"},
		},
	}, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-newupd",
		Title:          "[Task:core] PROJ-103",
		ConversationID: "aaaaaaaa-1111-2222-3333-444444444443",
		Status:         "active",
		TurnCount:      2,
		SourceCardID:   itUpd.ID,
		CreatedAt:      now.Add(-50 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itUpd.ID,
		CardKind:      "ask",
		TaskSlug:      "task-newupd",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: now.Add(-40 * time.Minute).Format(time.RFC3339),
		State:         kernel.LinkStateActive,
	}, now.Add(-40*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 4. Work -> Archive closes clean 1:1 card; Undo restores card ONLY & unlinks archived task.
	itArch, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-arch",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Archive test PROJ-104",
	}, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-arch",
		Title:          "[Task:core] PROJ-104",
		ConversationID: "aaaaaaaa-1111-2222-3333-444444444444",
		Status:         "active",
		TurnCount:      2,
		SourceCardID:   itArch.ID,
		CreatedAt:      now.Add(-50 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itArch.ID,
		CardKind:      "ask",
		TaskSlug:      "task-arch",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(itArch),
		State:         kernel.LinkStateActive,
	}, now.Add(-50*time.Minute)); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(vaultDir)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	csrf := extractCSRFFromHTML(t, getRec.Body.String())

	// Complete task-clean -> closes ask-clean.
	rr, resp := rfc0046PostJSON(t, h, csrf, "/api/tasks/complete", `{"slug":"task-clean"}`)
	if rr.Code != http.StatusOK || resp["ok"] != true {
		t.Fatalf("expected 200 ok on complete task-clean, got %d: %s", rr.Code, rr.Body.String())
	}
	closedIDs, _ := resp["closedCardIds"].([]interface{})
	if len(closedIDs) != 1 || closedIDs[0] != "ask-clean" {
		t.Fatalf("expected closedCardIds=[ask-clean], got %+v", resp)
	}
	if msg, _ := resp["message"].(string); !strings.Contains(msg, "Cleared linked Needs Me card") {
		t.Fatalf("expected cascade toast message, got %q", msg)
	}
	gotClean, err := outbox.GetByID(vaultDir, "ask-clean")
	if err != nil || gotClean.Status != outbox.StatusActedHandled || gotClean.AutoClosedReason != "" {
		t.Fatalf("expected ask-clean acted_handled with empty AutoClosedReason (ByYou), got status=%q auto=%q err=%v", gotClean.Status, gotClean.AutoClosedReason, err)
	}

	// Undo restores BOTH ask-clean and task-clean.
	rrUndo, undoResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/undo", `{"id":"ask-clean","previousStatus":"delivered","reopenTaskSlug":"task-clean"}`)
	if rrUndo.Code != http.StatusOK || undoResp["ok"] != true || undoResp["reopenedTaskSlug"] != "task-clean" {
		t.Fatalf("expected undo to reopen task-clean, got %d: %s", rrUndo.Code, rrUndo.Body.String())
	}
	gotClean, _ = outbox.GetByID(vaultDir, "ask-clean")
	if outbox.IsClosedStatus(gotClean.Status) {
		t.Fatalf("expected ask-clean open after undo, got %q", gotClean.Status)
	}
	tasks, _ := kernel.ListTasks(vaultDir)
	for _, tk := range tasks {
		if tk.TaskSlug == "task-clean" && tk.Status != "active" {
			t.Fatalf("expected task-clean active after paired undo, got %q", tk.Status)
		}
	}

	// Complete task-sign -> RT-9 keeps ask-sign open and proposal pending.
	rrSign, respSign := rfc0046PostJSON(t, h, csrf, "/api/tasks/complete", `{"slug":"task-sign"}`)
	if rrSign.Code != http.StatusOK || respSign["ok"] != true {
		t.Fatalf("complete task-sign failed: %d %s", rrSign.Code, rrSign.Body.String())
	}
	keptReasons, _ := respSign["keptReasons"].(map[string]interface{})
	if keptReasons["ask-sign"] != "pending_proposal" {
		t.Fatalf("RT-9 violation: expected keptReasons[ask-sign]=pending_proposal, got %+v", respSign)
	}
	if _, ok := approvals.LoadPendingByID(vaultDir, prop.ID); !ok {
		t.Fatalf("RT-9 violation: pending proposal %s was removed on task complete", prop.ID)
	}
	gotSign, _ := outbox.GetByID(vaultDir, "ask-sign")
	if outbox.IsClosedStatus(gotSign.Status) {
		t.Fatalf("RT-9 violation: ask-sign closed despite pending proposal")
	}

	// Complete task-newupd -> keeps ask-newupd open with reason=new_update.
	rrUpd, respUpd := rfc0046PostJSON(t, h, csrf, "/api/tasks/complete", `{"slug":"task-newupd"}`)
	if rrUpd.Code != http.StatusOK || respUpd["ok"] != true {
		t.Fatalf("complete task-newupd failed: %d %s", rrUpd.Code, rrUpd.Body.String())
	}
	keptUpd, _ := respUpd["keptReasons"].(map[string]interface{})
	if keptUpd["ask-newupd"] != "new_update" {
		t.Fatalf("expected keptReasons[ask-newupd]=new_update, got %+v", respUpd)
	}
	gotUpd, _ := outbox.GetByID(vaultDir, "ask-newupd")
	if outbox.IsClosedStatus(gotUpd.Status) {
		t.Fatalf("expected ask-newupd kept open on new inbound content")
	}

	// Archive task-arch -> closes ask-arch; Undo restores ask-arch ONLY and unlinks archived task.
	rrArch, respArch := rfc0046PostJSON(t, h, csrf, "/api/tasks/archive", `{"slug":"task-arch"}`)
	if rrArch.Code != http.StatusOK || respArch["ok"] != true {
		t.Fatalf("archive task-arch failed: %d %s", rrArch.Code, rrArch.Body.String())
	}
	closedArch, _ := respArch["closedCardIds"].([]interface{})
	if len(closedArch) != 1 || closedArch[0] != "ask-arch" {
		t.Fatalf("expected closedCardIds=[ask-arch] on archive, got %+v", respArch)
	}
	rrArchUndo, archUndoResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/undo", `{"id":"ask-arch","previousStatus":"delivered","reopenTaskSlug":"task-arch"}`)
	if rrArchUndo.Code != http.StatusOK || archUndoResp["unlinkedArchivedSlug"] != "task-arch" {
		t.Fatalf("expected card-only undo unlinking archived task-arch, got %d: %s", rrArchUndo.Code, rrArchUndo.Body.String())
	}
	gotArch, _ := outbox.GetByID(vaultDir, "ask-arch")
	if outbox.IsClosedStatus(gotArch.Status) {
		t.Fatalf("expected ask-arch restored after undo")
	}
	tasksAfterArch, _ := kernel.ListTasks(vaultDir)
	for _, tk := range tasksAfterArch {
		if tk.TaskSlug == "task-arch" && tk.Status != "archived" {
			t.Fatalf("expected task-arch to stay archived on card-only undo, got %q", tk.Status)
		}
	}
}

func TestRFC0046_PR2_CardResolve3A_KeepOpen_Guardrails_And_UndoSidebarUnarchive(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Clean 1:1 spawned ask card + task -> Done auto-completes task; Undo restores both; keepTaskOpen keeps task active.
	itAuto, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-auto",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Auto-complete PROJ-201",
	}, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-auto",
		Title:          "[Task:core] PROJ-201",
		ConversationID: "bbbbbbbb-1111-2222-3333-444444444441",
		Status:         "active",
		TurnCount:      2,
		SourceCardID:   itAuto.ID,
		CreatedAt:      now.Add(-45 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itAuto.ID,
		CardKind:      "ask",
		TaskSlug:      "task-auto",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(itAuto),
		State:         kernel.LinkStateActive,
	}, now.Add(-45*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 2. Pinned task guardrail -> Done keeps task active with keptTaskReason="pinned".
	itPin, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-pinned",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Pinned task PROJ-202",
	}, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-pinned",
		Title:          "[Task:core] Pinned",
		ConversationID: "bbbbbbbb-1111-2222-3333-444444444442",
		Status:         "active",
		Pinned:         true,
		SourceCardID:   itPin.ID,
		CreatedAt:      now.Add(-45 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itPin.ID,
		CardKind:      "ask",
		TaskSlug:      "task-pinned",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(itPin),
		State:         kernel.LinkStateActive,
	}, now.Add(-45*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 3. N:1 routed card -> Done NEVER completes project task.
	itRouted, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-routed",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Routed note PROJ-203",
	}, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-project",
		Title:          "[Task:core] Long-lived project",
		ConversationID: "bbbbbbbb-1111-2222-3333-444444444443",
		Status:         "active",
		CreatedAt:      now.Add(-45 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itRouted.ID,
		CardKind:      "ask",
		TaskSlug:      "task-project",
		Relation:      kernel.LinkRelationRouted,
		CardContentAt: outbox.InboundContentAt(itRouted),
		State:         kernel.LinkStateActive,
	}, now.Add(-45*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 4. Sidebar-archived settled card + completed task -> Undo reopens both AND enqueues DesiredArchived:false.
	sidebarConvID := "bbbbbbbb-1111-2222-3333-444444444444"
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:               "ask-sidebar",
		Tier:             outbox.TierInterrupt,
		PrepCompleted:    true,
		Status:           outbox.StatusActedHandled,
		PrevStatus:       outbox.StatusDelivered,
		AutoClosedAt:     now.Add(-5 * time.Minute).Format(time.RFC3339),
		AutoClosedReason: "sidebar_archived:task-sidebar",
		Title:            "Sidebar archived PROJ-204",
	}, now.Add(-1*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:        "task-sidebar",
		Title:           "[Task:core] Sidebar archived",
		ConversationID:  sidebarConvID,
		Status:          "completed",
		CompletedAt:     now.Add(-5 * time.Minute).Format(time.RFC3339),
		SidebarArchived: true,
		SourceCardID:    "ask-sidebar",
		CreatedAt:       now.Add(-45 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:   now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:    "ask-sidebar",
		CardKind:  "ask",
		TaskSlug:  "task-sidebar",
		Relation:  kernel.LinkRelationSpawned,
		State:     kernel.LinkStateSettled,
		SettledBy: "sidebar_archived",
	}, now.Add(-5*time.Minute)); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(vaultDir)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	csrf := extractCSRFFromHTML(t, getRec.Body.String())

	// 1a. Done auto-completes clean 1:1 task-auto.
	rr, resp := rfc0046PostJSON(t, h, csrf, "/api/prepared/resolve", `{"id":"ask-auto"}`)
	if rr.Code != http.StatusOK || resp["completedTaskSlug"] != "task-auto" {
		t.Fatalf("expected completedTaskSlug=task-auto, got %d: %s", rr.Code, rr.Body.String())
	}
	// 1b. Paired Undo reopens both ask-auto and task-auto.
	rrUndo, undoResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/undo", `{"id":"ask-auto","previousStatus":"delivered","reopenTaskSlug":"task-auto"}`)
	if rrUndo.Code != http.StatusOK || undoResp["reopenedTaskSlug"] != "task-auto" {
		t.Fatalf("expected paired undo to reopen task-auto, got %d: %s", rrUndo.Code, rrUndo.Body.String())
	}
	// 1c. Done with keepTaskOpen=true closes ask-auto while keeping task-auto active.
	rrKeep, keepResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/resolve", `{"id":"ask-auto","keepTaskOpen":true}`)
	if rrKeep.Code != http.StatusOK || keepResp["keptTaskSlug"] != "task-auto" || keepResp["keptTaskReason"] != "user_kept" {
		t.Fatalf("expected keepTaskOpen to keep task-auto active (user_kept), got %d: %s", rrKeep.Code, rrKeep.Body.String())
	}

	// 2. Pinned task stays open with keptTaskReason="pinned".
	rrPin, pinResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/resolve", `{"id":"ask-pinned"}`)
	if rrPin.Code != http.StatusOK || pinResp["keptTaskSlug"] != "task-pinned" || pinResp["keptTaskReason"] != "pinned" {
		t.Fatalf("expected pinned guardrail to keep task-pinned active, got %d: %s", rrPin.Code, rrPin.Body.String())
	}

	// 3. Routed card never completes project task.
	rrRouted, routedResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/resolve", `{"id":"ask-routed"}`)
	if rrRouted.Code != http.StatusOK || routedResp["completedTaskSlug"] != nil {
		t.Fatalf("expected routed card resolve NOT to complete task-project, got %d: %s", rrRouted.Code, rrRouted.Body.String())
	}

	// 4. Undo on sidebar-archived card reopens task AND enqueues DesiredArchived:false.
	rrSB, sbResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/undo", `{"id":"ask-sidebar","previousStatus":"delivered","reopenTaskSlug":"task-sidebar"}`)
	if rrSB.Code != http.StatusOK || sbResp["reopenedTaskSlug"] != "task-sidebar" || sbResp["queuedSidebarUnarchive"] != true {
		t.Fatalf("expected sidebar_archived undo to reopen task-sidebar and enqueue sidebar unarchive, got %d: %s", rrSB.Code, rrSB.Body.String())
	}
	if !kernel.HasQueuedSidebarUnarchive(vaultDir, sidebarConvID) {
		t.Fatalf("expected kernel.HasQueuedSidebarUnarchive(%q) == true after sidebar_archived undo", sidebarConvID)
	}
}

func TestRFC0046_PR2_UnlinkCardResubmitsStartTaskAndMobileAllowed(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	if !mobileAllowedPostRoutes["/api/needs-me/unlink-card"] {
		t.Fatalf("expected /api/needs-me/unlink-card in mobileAllowedPostRoutes")
	}

	// Legacy ActiveTask.SourceCardID with zero CardTaskLink rows initially.
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-legacy",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Legacy linked PROJ-301",
	}, now.Add(-1*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-legacy",
		Title:          "[Task:core] Legacy",
		ConversationID: "cccccccc-1111-2222-3333-444444444441",
		Status:         "active",
		TurnCount:      2,
		SourceCardID:   "ask-legacy",
		CreatedAt:      now.Add(-45 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	origSpawner := startTaskDefaultSpawner
	spawned := 0
	startTaskDefaultSpawner = func(vDir string, req WorkspaceTaskSpawnRequest, onCreated func(string)) (string, error) {
		spawned++
		cid := "cccccccc-1111-2222-3333-444444444449"
		if onCreated != nil {
			onCreated(cid)
		}
		return cid, nil
	}
	t.Cleanup(func() { startTaskDefaultSpawner = origSpawner })

	h := NewHandler(vaultDir)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	csrf := extractCSRFFromHTML(t, getRec.Body.String())

	// Before unlink: Start task returns 409 already_started.
	rrDup, dupResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/start-task", `{"id":"ask-legacy","itemRevision":1,"instruction":"Start fresh investigation"}`)
	if rrDup.Code != http.StatusConflict || dupResp["code"] != "already_started" {
		t.Fatalf("expected 409 already_started before unlink, got %d: %s", rrDup.Code, rrDup.Body.String())
	}

	// Unlink card -> returns 200 and moves card back to Action Required.
	rrUnlink, unlinkResp := rfc0046PostJSON(t, h, csrf, "/api/needs-me/unlink-card", `{"id":"ask-legacy","taskSlug":"task-legacy"}`)
	if rrUnlink.Code != http.StatusOK || unlinkResp["ok"] != true || unlinkResp["unlinked"] != true {
		t.Fatalf("expected 200 unlinked=true, got %d: %s", rrUnlink.Code, rrUnlink.Body.String())
	}
	v, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	if err != nil {
		t.Fatal(err)
	}
	if v.Counts.N != 1 || v.Counts.InProgress != 0 {
		t.Fatalf("expected ask-legacy back in Action Required (N=1, InProgress=0), got %+v", v.Counts)
	}

	// After unlink: Start task succeeds without 409!
	rrStart, startResp := rfc0046PostJSON(t, h, csrf, "/api/prepared/start-task", `{"id":"ask-legacy","itemRevision":1,"instruction":"Start fresh investigation"}`)
	if rrStart.Code != http.StatusOK || startResp["ok"] != true || spawned != 1 {
		t.Fatalf("expected 200 Start task after unlink, got %d: %s (spawned=%d)", rrStart.Code, rrStart.Body.String(), spawned)
	}
}

func TestRFC0046_PR2_SSR_InProgressDrawer_WorkLinkedCards_And_XSSSafety(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	hostileOrigin := `<img src=x onerror=alert(1)> Origin PROJ-401`
	hostileRouted := `<script>alert(2)</script> Routed PROJ-402`

	itOrigin, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-xss-origin",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-xss-1",
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         hostileOrigin,
	}, now.Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	itRouted, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-xss-routed",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-xss-2",
		PrepCompleted: true,
		Status:        outbox.StatusActedHandled,
		DismissReason: "routed_to_task",
		Title:         hostileRouted,
	}, now.Add(-50*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-xss",
		Title:          "[Task:core] Security audit",
		ConversationID: "dddddddd-1111-2222-3333-444444444441",
		Status:         "active",
		TurnCount:      3,
		SourceCardID:   itOrigin.ID,
		CreatedAt:      now.Add(-45 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itOrigin.ID,
		CardKind:      "ask",
		TaskSlug:      "task-xss",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(itOrigin),
		State:         kernel.LinkStateActive,
	}, now.Add(-45*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itRouted.ID,
		CardKind:      "ask",
		TaskSlug:      "task-xss",
		Relation:      kernel.LinkRelationRouted,
		CardContentAt: outbox.InboundContentAt(itRouted),
		State:         kernel.LinkStateSettled,
		SettledBy:     "routed_to_task",
	}, now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 1. Desktop SSR when N==0 && InProgress==1: drawer auto-opens, Work renders From Needs Me + Linked items (1), XSS escaped!
	h := NewHandler(vaultDir)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`id="nm-in-progress-drawer" open>`,
		`>1 in progress</button>`,
		`1 item in progress below`,
		`data-in-task="task-xss"`,
		`In task: Security audit · 3t`,
		`data-hq-action="prepared-resolve-keep"`,
		`data-has-task="task-xss"`,
		`data-force-resend="1"`,
		`data-hq-action="unlink-card"`,
		`From Needs Me:`,
		`Linked items (1)`,
		`&lt;img src=x onerror=alert(1)&gt; Origin PROJ-401`,
		`&lt;script&gt;alert(2)&lt;/script&gt; Routed PROJ-402`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected SSR HTML to contain %q", want)
		}
	}
	for _, forbidden := range []string{
		`<img src=x onerror=alert(1)>`,
		`<script>alert(2)</script>`,
	} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("XSS / RT-1 VIOLATION: unescaped hostile HTML %q rendered in console page!", forbidden)
		}
	}

	// 2. Mobile mode when N==0 && InProgress==1: drawer MUST stay collapsed (no `open` attribute).
	st := loadState(vaultDir, "")
	mob := SanitizeStateForMobile(st, vaultDir, mobile.DefaultConfig(), false)
	if strings.Contains(mob.NeedsMeHTML, `id="nm-in-progress-drawer" open>`) {
		t.Fatalf("expected In Progress drawer collapsed on Mobile even when N==0")
	}
	if !strings.Contains(mob.NeedsMeHTML, `id="nm-in-progress-drawer">`) {
		t.Fatalf("expected collapsed In Progress drawer in Mobile NeedsMeHTML")
	}

	// 3. Desktop SSR when N > 0: drawer MUST stay collapsed.
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-action-open",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Action needed PROJ-403",
	}, now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	html2 := rec2.Body.String()
	if strings.Contains(html2, `id="nm-in-progress-drawer" open>`) {
		t.Fatalf("expected In Progress drawer collapsed on Desktop when N > 0")
	}
	if !strings.Contains(html2, `id="nm-in-progress-drawer">`) {
		t.Fatalf("expected In Progress drawer still present when N > 0")
	}
}

func TestRFC0046_PR2_FormatKeptCardReasonMappings(t *testing.T) {
	cases := map[string]string{
		"pending_proposal": "pending draft Ready to Send",
		"new_update":       "new update",
		"inflight_job":     "draft or research in progress",
		"in_flight":        "draft or research in progress",
		"sibling_task":     "another active task",
		"unknown_code":     "requires review",
	}
	for code, want := range cases {
		if got := formatKeptCardReason(code); got != want {
			t.Fatalf("formatKeptCardReason(%q) = %q, want %q", code, got, want)
		}
	}
}

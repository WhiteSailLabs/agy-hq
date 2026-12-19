package hooks

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
)

func TestHandleStopArchivesAutoWithPendingProposalAndRequeuesAfterSteer(t *testing.T) {
	vaultDir := t.TempDir()
	nowStr := time.Now().UTC().Format(time.RFC3339)

	const (
		uFD      = "30000000-0000-4000-8000-000000000001"
		uAuto    = "30000000-0000-4000-8000-000000000002"
		uPinned  = "30000000-0000-4000-8000-000000000003"
		uTask    = "30000000-0000-4000-8000-000000000004"
		uSteered = "30000000-0000-4000-8000-000000000005"
	)
	if err := kernel.SetFrontDesk(vaultDir, uFD, t.TempDir()); err != nil {
		t.Fatal(err)
	}

	for _, tk := range []kernel.ActiveTask{
		{TaskSlug: "auto-offer", Title: "[Auto] Offer", Kind: "auto", ConversationID: uAuto, Status: "active", CreatedAt: nowStr, LastUpdatedAt: nowStr},
		{TaskSlug: "auto-pinned", Title: "[Auto] Pinned", Kind: "auto", ConversationID: uPinned, Status: "active", Pinned: true, CreatedAt: nowStr, LastUpdatedAt: nowStr},
		{TaskSlug: "task-interactive", Title: "[Task:x] Interactive", Kind: "task", ConversationID: uTask, Status: "active", CreatedAt: nowStr, LastUpdatedAt: nowStr},
		{TaskSlug: "auto-steered", Title: "[Auto] Steered", Kind: "auto", ConversationID: uSteered, Status: "archived", SidebarArchived: true, CreatedAt: nowStr, LastUpdatedAt: nowStr, CompletedAt: nowStr, ArchivedAt: nowStr},
	} {
		if err := kernel.RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}

	// Stage a pending resumable proposal on uAuto, uPinned, and uTask.
	for _, cid := range []string{uAuto, uPinned, uTask} {
		if _, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
			ActionType:     "connector_offer",
			Summary:        "Pending offer",
			CommandArgv:    []string{"hq", "connector", "apply-offer"},
			ConversationID: cid,
			ResumeOnDecide: true,
		}); err != nil {
			t.Fatalf("CreateWithOptions(%s): %v", cid, err)
		}
	}

	stop := func(body string) {
		t.Helper()
		var out bytes.Buffer
		if err := HandleStop(strings.NewReader(body), &out, vaultDir); err != nil {
			t.Fatalf("HandleStop: %v", err)
		}
	}

	stop(`{"conversationId":"` + uAuto + `","executionNum":1,"terminationReason":"NO_TOOL_CALL"}`)
	stop(`{"conversationId":"` + uPinned + `","executionNum":1,"terminationReason":"NO_TOOL_CALL"}`)
	stop(`{"conversationId":"` + uTask + `","executionNum":1,"terminationReason":"NO_TOOL_CALL"}`)

	// Steered archived [Auto] paused on a background turn must NOT re-queue archive yet.
	stop(`{"conversationId":"` + uSteered + `","executionNum":2,"terminationReason":"NO_TOOL_CALL","fullyIdle":false}`)
	if kernel.HasQueuedSidebarArchive(vaultDir, uSteered) {
		t.Fatalf("expected %s not to re-queue archive while fullyIdle=false", uSteered)
	}
	// Once the steered follow-up turn finishes idle, re-queue archive even though SidebarArchived was cached true.
	stop(`{"conversationId":"` + uSteered + `","executionNum":3,"terminationReason":"NO_TOOL_CALL","fullyIdle":true}`)

	tasks, err := kernel.ListTasks(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	bySlug := make(map[string]kernel.ActiveTask, len(tasks))
	for _, tk := range tasks {
		bySlug[tk.TaskSlug] = tk
	}
	if bySlug["auto-offer"].Status != "archived" || !kernel.HasQueuedSidebarArchive(vaultDir, uAuto) {
		t.Fatalf("expected auto-offer archived and queued for sidebar sync despite pending proposal, got status=%q queued=%v",
			bySlug["auto-offer"].Status, kernel.HasQueuedSidebarArchive(vaultDir, uAuto))
	}
	if bySlug["auto-pinned"].Status != "completed" || kernel.HasQueuedSidebarArchive(vaultDir, uPinned) {
		t.Fatalf("expected auto-pinned completed and not queued for archive, got status=%q queued=%v",
			bySlug["auto-pinned"].Status, kernel.HasQueuedSidebarArchive(vaultDir, uPinned))
	}
	if bySlug["task-interactive"].Status != "active" || kernel.HasQueuedSidebarArchive(vaultDir, uTask) {
		t.Fatalf("expected task-interactive untouched, got status=%q queued=%v",
			bySlug["task-interactive"].Status, kernel.HasQueuedSidebarArchive(vaultDir, uTask))
	}
	if !kernel.HasQueuedSidebarArchive(vaultDir, uSteered) {
		t.Fatalf("expected steered auto task %s re-queued for sidebar archive after idle stop", uSteered)
	}
}

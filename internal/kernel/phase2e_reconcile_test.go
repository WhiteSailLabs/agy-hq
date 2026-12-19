package kernel

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/events"
)

func TestPhase2EAutoWorkerWrapUpAt80Pct(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)

	if err := SetFrontDesk(vaultDir, "conv-fd", t.TempDir()); err != nil {
		t.Fatal(err)
	}

	// Enqueue 3 events with 10m max_runtime and lease them.
	enqueue := func(key, scope, sessionID string) events.Event {
		ev, _, err := events.Enqueue(vaultDir, events.Event{
			Source:    "gatekeeper",
			DedupKey:  key,
			ScopeKey:  scope,
			SessionID: sessionID,
			Title:     key,
			Prompt:    "run",
			Metadata:  map[string]string{"max_runtime": "10m"},
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	evDue := enqueue("ev-due", "scope-due", "")
	evYoung := enqueue("ev-young", "scope-young", "")
	evInteractive := enqueue("ev-inter", "scope-inter", "conv-user")

	batches, _, err := events.LeaseNextBatches(vaultDir, now, 30*time.Minute)
	if err != nil || len(batches) != 3 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	for _, b := range batches {
		cid := "conv-unknown"
		switch b.Events[0].ID {
		case evDue.ID:
			cid = "conv-due"
		case evYoung.ID:
			cid = "conv-young"
		case evInteractive.ID:
			cid = "conv-user"
		}
		if err := events.BindBatchConversation(vaultDir, b.EventIDs(), cid, now, 30*time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	// Make evYoung's max_runtime 30m so 8m is < 80%.
	if err := events.RecordEventMetadata(vaultDir, []string{evYoung.ID}, map[string]string{"max_runtime": "30m"}, now); err != nil {
		t.Fatal(err)
	}

	var sent []string
	sendFn := func(convID, _ string) error {
		sent = append(sent, convID)
		return nil
	}

	// At +7m (70% of 10m): nobody warned.
	warned, err := SweepAutoWorkerWrapUps(vaultDir, now.Add(7*time.Minute), false, sendFn)
	if err != nil || len(warned) != 0 {
		t.Fatalf("expected 0 warned at 70%%, got %v err=%v", warned, err)
	}

	// At +8m (80% of 10m): only conv-due warned (not conv-young, not interactive conv-user).
	warned, err = SweepAutoWorkerWrapUps(vaultDir, now.Add(8*time.Minute), false, sendFn)
	if err != nil || len(warned) != 1 || warned[0] != "conv-due" {
		t.Fatalf("expected [conv-due] warned at 80%%, got %v err=%v", warned, err)
	}

	// Second sweep at +9m: wrap_up_sent_at suppresses duplicate message.
	warned, err = SweepAutoWorkerWrapUps(vaultDir, now.Add(9*time.Minute), false, sendFn)
	if err != nil || len(warned) != 0 || len(sent) != 1 {
		t.Fatalf("expected no duplicate wrap-up at +9m, got warned=%v sent=%v err=%v", warned, sent, err)
	}
}

func TestPhase2EOrphanAutoCascadeGC(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)
	oldTS := now.Add(-3 * time.Hour).Format(time.RFC3339)
	freshTS := now.Add(-30 * time.Minute).Format(time.RFC3339)

	const (
		uFD          = "20000000-0000-4000-8000-000000000001"
		uOrphan      = "20000000-0000-4000-8000-000000000002"
		uFresh       = "20000000-0000-4000-8000-000000000003"
		uPinned      = "20000000-0000-4000-8000-000000000004"
		uAppr        = "20000000-0000-4000-8000-000000000005"
		uInteractive = "20000000-0000-4000-8000-000000000006"
	)

	if err := SetFrontDesk(vaultDir, uFD, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	// Pending resumable approval lives independently and does NOT block orphan [Auto] cascade GC.
	if _, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "messaging",
		Summary:        "Waiting approval",
		CommandArgv:    []string{"/bin/echo", "hi"},
		ConversationID: uAppr,
		ResumeOnDecide: true,
	}); err != nil {
		t.Fatal(err)
	}

	reg := func(tItem ActiveTask) {
		if err := RegisterTask(vaultDir, tItem); err != nil {
			t.Fatal(err)
		}
	}
	// Should be archived: unpinned auto, >2h old, terminal (no pending events).
	reg(ActiveTask{TaskSlug: "auto-orphan", Title: "[Auto] orphan", Kind: "auto", ConversationID: uOrphan, Status: "active", CreatedAt: oldTS, LastUpdatedAt: oldTS})
	// Protected cases:
	reg(ActiveTask{TaskSlug: "auto-fresh", Title: "[Auto] fresh", Kind: "auto", ConversationID: uFresh, Status: "active", CreatedAt: freshTS, LastUpdatedAt: freshTS})
	reg(ActiveTask{TaskSlug: "auto-pinned", Title: "[Auto] pinned", Kind: "auto", ConversationID: uPinned, Status: "active", Pinned: true, CreatedAt: oldTS, LastUpdatedAt: oldTS})
	reg(ActiveTask{TaskSlug: "auto-appr", Title: "[Auto] appr", Kind: "auto", ConversationID: uAppr, Status: "active", CreatedAt: oldTS, LastUpdatedAt: oldTS})
	reg(ActiveTask{TaskSlug: "interactive-old", Title: "[Task:x] old", Kind: "task", ConversationID: uInteractive, Status: "active", CreatedAt: oldTS, LastUpdatedAt: oldTS})
	reg(ActiveTask{TaskSlug: "auto-fd-guard", Title: "[Auto] fd", Kind: "auto", ConversationID: uFD, Status: "active", CreatedAt: oldTS, LastUpdatedAt: oldTS})

	archived, err := SweepOrphanAutoCascades(vaultDir, DefaultOrphanAutoCascadeAge, now, false)
	if err != nil || len(archived) != 2 {
		t.Fatalf("expected [%s %s] archived, got %v err=%v", uOrphan, uAppr, archived, err)
	}
	for _, wantArchived := range []string{uOrphan, uAppr} {
		if !HasQueuedSidebarArchive(vaultDir, wantArchived) {
			t.Fatalf("expected %s queued in sidebar sync", wantArchived)
		}
	}
	for _, protected := range []string{uFresh, uPinned, uInteractive, uFD} {
		if HasQueuedSidebarArchive(vaultDir, protected) {
			t.Fatalf("protected conversation %s was unexpectedly queued for archive", protected)
		}
	}
}

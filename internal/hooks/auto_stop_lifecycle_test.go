package hooks

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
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

func sumFunnelMetric(t *testing.T, vaultDir, name string, now time.Time) int {
	t.Helper()
	recs := metrics.ReadRecords(vaultDir, now.Add(-time.Hour), now.Add(time.Hour))
	rep := metrics.Aggregate(recs, metrics.QueryOptions{NameGlob: "proactive.funnel.*"})
	for _, ms := range rep.Metrics {
		if ms.Name == name {
			return int(math.Round(ms.Sum))
		}
	}
	return 0
}

func TestHandleStopOBS2WorkerMetricsBinarySplitAndDreamErrors(t *testing.T) {
	t.Setenv("HQ_TELEMETRY", "")
	t.Setenv("HQ_OBS_METRICS", "")
	vaultDir := t.TempDir()
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)

	const (
		uFD          = "40000000-0000-4000-8000-000000000001"
		uWatchOK     = "40000000-0000-4000-8000-000000000002"
		uWatchErrAck = "40000000-0000-4000-8000-000000000003"
		uWatchErrRaw = "40000000-0000-4000-8000-000000000004"
		uPartial     = "40000000-0000-4000-8000-000000000005"
		uDreamClean  = "40000000-0000-4000-8000-000000000006"
		uDreamErr    = "40000000-0000-4000-8000-000000000007"
	)
	if err := kernel.SetFrontDesk(vaultDir, uFD, t.TempDir()); err != nil {
		t.Fatal(err)
	}

	stop := func(body string) {
		t.Helper()
		var out bytes.Buffer
		if err := HandleStop(strings.NewReader(body), &out, vaultDir); err != nil {
			t.Fatalf("HandleStop: %v", err)
		}
	}

	// (a) Clean watcher Stop: archives [Auto] with pending offer intact and emits worker_ok == 1 (worker_error == 0).
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-watch-ok", Title: "[Auto] Triage OK", Kind: "auto",
		ConversationID: uWatchOK, Status: "active", CreatedAt: nowStr, LastUpdatedAt: nowStr,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "connector_offer", Summary: "Pending reply offer",
		CommandArgv: []string{"hq", "connector", "apply-offer"}, ConversationID: uWatchOK, ResumeOnDecide: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := events.EnqueueBatch(vaultDir, []events.Event{{
		Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
		Title: "Clean item", Prompt: "Clean", MaxAttempts: 3,
		Metadata: map[string]string{
			"connector": "gmail", "account": "work", "thread_key": "th-ok", "item_id": "m-ok", "requires_ack": "1",
		},
	}}, now); err != nil {
		t.Fatal(err)
	}
	batches, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatches(ok): len=%d err=%v", len(batches), err)
	}
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), uWatchOK, now, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := events.AckWatcherEvents(vaultDir, uWatchOK, []string{"m-ok"}, now); err != nil || n != 1 {
		t.Fatalf("AckWatcherEvents(ok): n=%d err=%v", n, err)
	}
	stop(`{"conversationId":"` + uWatchOK + `","executionNum":1,"terminationReason":"NO_TOOL_CALL"}`)

	if tk, ok := kernel.FindTaskByConversationID(vaultDir, uWatchOK); !ok || tk.Status != "archived" {
		t.Fatalf("expected auto-watch-ok archived despite pending offer, got ok=%v status=%q", ok, tk.Status)
	}
	if pending, err := approvals.List(vaultDir); err != nil || len(pending) != 1 {
		t.Fatalf("expected pending offer preserved after auto archive, got len=%d err=%v", len(pending), err)
	}
	if gotOK := sumFunnelMetric(t, vaultDir, "proactive.funnel.worker_ok", now); gotOK != 1 {
		t.Fatalf("expected proactive.funnel.worker_ok == 1 after clean Stop, got %d", gotOK)
	}
	if gotErr := sumFunnelMetric(t, vaultDir, "proactive.funnel.worker_error", now); gotErr != 0 {
		t.Fatalf("expected proactive.funnel.worker_error == 0 after clean Stop, got %d", gotErr)
	}

	// (b1) Errored StopPayload.Error on acked watcher batch -> worker_error increments by EXACTLY 1 (no double-count).
	if _, _, err := events.EnqueueBatch(vaultDir, []events.Event{{
		Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
		Title: "Err acked item", Prompt: "Err", MaxAttempts: 3,
		Metadata: map[string]string{
			"connector": "gmail", "account": "work", "thread_key": "th-err-ack", "item_id": "m-err-ack", "requires_ack": "1",
		},
	}}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	bErr1, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now.Add(time.Second), events.DefaultLeaseTTL)
	if err != nil || len(bErr1) != 1 {
		t.Fatalf("LeaseNextBatches(err1): len=%d err=%v", len(bErr1), err)
	}
	if err := events.BindBatchConversation(vaultDir, bErr1[0].EventIDs(), uWatchErrAck, now.Add(time.Second), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := events.AckWatcherEvents(vaultDir, uWatchErrAck, []string{"m-err-ack"}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	stop(`{"conversationId":"` + uWatchErrAck + `","executionNum":1,"terminationReason":"ERROR","error":"model transport failed"}`)

	if gotOK := sumFunnelMetric(t, vaultDir, "proactive.funnel.worker_ok", now); gotOK != 1 {
		t.Fatalf("expected worker_ok unchanged at 1 after errored Stop, got %d", gotOK)
	}
	if gotErr := sumFunnelMetric(t, vaultDir, "proactive.funnel.worker_error", now); gotErr != 1 {
		t.Fatalf("expected worker_error == 1 after errored Stop (zero double-count), got %d", gotErr)
	}

	// (b2) Errored StopPayload.Error on un-acked watcher event -> worker_error increments by EXACTLY 1 (not 2!).
	if _, _, err := events.EnqueueBatch(vaultDir, []events.Event{{
		Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
		Title: "Err unacked item", Prompt: "Err", MaxAttempts: 3,
		Metadata: map[string]string{
			"connector": "gmail", "account": "work", "thread_key": "th-err-raw", "item_id": "m-err-raw", "requires_ack": "1",
		},
	}}, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	bErr2, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now.Add(2*time.Second), events.DefaultLeaseTTL)
	if err != nil || len(bErr2) != 1 {
		t.Fatalf("LeaseNextBatches(err2): len=%d err=%v", len(bErr2), err)
	}
	if err := events.BindBatchConversation(vaultDir, bErr2[0].EventIDs(), uWatchErrRaw, now.Add(2*time.Second), 0); err != nil {
		t.Fatal(err)
	}
	stop(`{"conversationId":"` + uWatchErrRaw + `","executionNum":1,"terminationReason":"ERROR","error":"executor abort"}`)

	if gotErr := sumFunnelMetric(t, vaultDir, "proactive.funnel.worker_error", now); gotErr != 2 {
		t.Fatalf("expected worker_error == 2 after unacked errored Stop (zero double-count), got %d", gotErr)
	}

	// (c) Partial-ack Stop -> binary-split requeue preserves 4 un-acked siblings with AttemptCount == 0 & split_batch_cap == 2.
	// Use a dedicated isolated vault so previously requeued solo events don't interfere with batch leasing.
	splitVault := t.TempDir()
	if err := kernel.SetFrontDesk(splitVault, uFD, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	var batchEvs []events.Event
	for i := 1; i <= 5; i++ {
		batchEvs = append(batchEvs, events.Event{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: fmt.Sprintf("Thread %d", i), Prompt: fmt.Sprintf("Thread %d", i), MaxAttempts: 3,
			Metadata: map[string]string{
				"connector":    "gmail",
				"account":      "work",
				"thread_key":   fmt.Sprintf("th-%d", i),
				"item_id":      fmt.Sprintf("m-%d", i),
				"requires_ack": "1",
			},
		})
	}
	if _, _, err := events.EnqueueBatch(splitVault, batchEvs, now); err != nil {
		t.Fatal(err)
	}
	pb, _, _, err := events.LeaseNextBatchesWithReaped(splitVault, now, events.DefaultLeaseTTL)
	if err != nil || len(pb) != 1 || len(pb[0].Events) != 5 {
		t.Fatalf("expected 1 leased batch of 5 threads, got len=%d err=%v", len(pb), err)
	}
	if err := events.BindBatchConversation(splitVault, pb[0].EventIDs(), uPartial, now, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := events.AckWatcherEvents(splitVault, uPartial, []string{"m-1"}, now); err != nil || n != 1 {
		t.Fatalf("AckWatcherEvents(m-1): n=%d err=%v", n, err)
	}
	var splitStopOut bytes.Buffer
	if err := HandleStop(strings.NewReader(`{"conversationId":"`+uPartial+`","executionNum":1,"terminationReason":"NO_TOOL_CALL"}`), &splitStopOut, splitVault); err != nil {
		t.Fatalf("HandleStop(partial): %v", err)
	}

	remaining, err := events.List(splitVault, "", false, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 4 {
		t.Fatalf("expected 4 un-acked siblings requeued pending, got %d: %+v", len(remaining), remaining)
	}
	for _, ev := range remaining {
		if ev.Status != events.StatusPending {
			t.Fatalf("expected sibling %s StatusPending, got %s", ev.Metadata["thread_key"], ev.Status)
		}
		if ev.AttemptCount != 0 {
			t.Fatalf("expected binary-split requeue not to increment AttemptCount on %s, got %d", ev.Metadata["thread_key"], ev.AttemptCount)
		}
		if ev.Metadata["split_batch_cap"] != "2" || ev.Metadata["batch_crash_count"] != "1" {
			t.Fatalf("expected split_batch_cap=2 and batch_crash_count=1 on %s, got meta=%v", ev.Metadata["thread_key"], ev.Metadata)
		}
	}
	if gotRequeued := sumFunnelMetric(t, splitVault, "proactive.funnel.batch_requeued", now); gotRequeued != 4 {
		t.Fatalf("expected batch_requeued == 4, got %d", gotRequeued)
	}
	if gotErr := sumFunnelMetric(t, splitVault, "proactive.funnel.worker_error", now); gotErr != 1 {
		t.Fatalf("expected worker_error == 1 on partial-ack Stop (zero double-count), got %d", gotErr)
	}

	// (d) B7.6: sleep-consolidate ConsecutiveErrors NOT cleared by uncommitted clean Stop, IS incremented by errored Stop.
	kernel.RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "prior dream fail 1", now)
	kernel.RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "prior dream fail 2", now)

	if _, _, err := events.Enqueue(vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:sleep-consolidate", Skill: "sleep-consolidate",
		Title: "Dream clean uncommitted", Prompt: "Dream",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate"},
	}, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	dBatches1, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now.Add(3*time.Second), events.DefaultLeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	var dream1IDs []string
	for _, b := range dBatches1 {
		if b.ScopeKey == "gatekeeper:sleep-consolidate" {
			dream1IDs = b.EventIDs()
			break
		}
	}
	if len(dream1IDs) != 1 {
		t.Fatalf("expected leased sleep-consolidate event, got batches=%+v", dBatches1)
	}
	if err := events.BindBatchConversation(vaultDir, dream1IDs, uDreamClean, now.Add(3*time.Second), 0); err != nil {
		t.Fatal(err)
	}
	stop(`{"conversationId":"` + uDreamClean + `","executionNum":1,"terminationReason":"NO_TOOL_CALL"}`)

	if cur := kernel.LoadTriggerCursors(vaultDir)["sleep-consolidate"]; cur.ConsecutiveErrors != 2 {
		t.Fatalf("B7.6 violation: clean uncommitted Stop changed ConsecutiveErrors to %d, want 2", cur.ConsecutiveErrors)
	}

	if _, _, err := events.Enqueue(vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:sleep-consolidate", Skill: "sleep-consolidate",
		Title: "Dream errored", Prompt: "Dream",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate"},
	}, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	dBatches2, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now.Add(4*time.Second), events.DefaultLeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	var dream2IDs []string
	for _, b := range dBatches2 {
		if b.ScopeKey == "gatekeeper:sleep-consolidate" {
			dream2IDs = b.EventIDs()
			break
		}
	}
	if len(dream2IDs) != 1 {
		t.Fatalf("expected second leased sleep-consolidate event, got batches=%+v", dBatches2)
	}
	if err := events.BindBatchConversation(vaultDir, dream2IDs, uDreamErr, now.Add(4*time.Second), 0); err != nil {
		t.Fatal(err)
	}
	stop(`{"conversationId":"` + uDreamErr + `","executionNum":1,"terminationReason":"ERROR","error":"dream executor crashed"}`)

	curAfter := kernel.LoadTriggerCursors(vaultDir)["sleep-consolidate"]
	if curAfter.ConsecutiveErrors != 3 || !strings.Contains(curAfter.LastError, "dream executor crashed") {
		t.Fatalf("expected ConsecutiveErrors==3 and LastError containing crash reason, got %+v", curAfter)
	}
}

package kernel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func enableHostPresetBridge(t *testing.T, vaultDir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: true\n"), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
}

func TestDispatchWatchPrestageOutageVsPermanentAndDesktopDeferred(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	enableHostPresetBridge(t, vaultDir)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	origPrestage := RegisteredWatchPrestage
	t.Cleanup(func() { RegisteredWatchPrestage = origPrestage })

	// 1. Connector-wide auth_expired outage -> defers WITHOUT incrementing AttemptCount, 0 ActiveTasks, brief_rollup emitted.
	RegisteredWatchPrestage = func(_ context.Context, _ string, batch events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:         watcher.PrestageStatusUnavailable,
			TotalThreads:   1,
			MissingThreads: []string{"th-outage"},
			ErrorCode:      "auth_expired",
			ErrorSummary:   "token expired",
			StagedAt:       ts.UTC().Format(time.RFC3339),
		}
	}
	_, _, err := events.EnqueueBatch(vaultDir, []events.Event{{
		Source:   "connector:gmail",
		ScopeKey: "watch:gmail:work",
		Skill:    "inbox-triage",
		Title:    "Outage Mail",
		Prompt:   "Read th-outage",
		Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-outage", "item_id": "m-out"},
	}}, now)
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	actions, err := DispatchPendingEvents(vaultDir, now, false)
	if err != nil {
		t.Fatalf("DispatchPendingEvents(outage): %v", err)
	}
	if HasMaterialDispatchActions(actions) || len(actions) != 1 || !strings.Contains(actions[0], " (deferred: ") {
		t.Fatalf("expected non-material deferred action, got %v", actions)
	}
	if tasks, _ := ListTasks(vaultDir); len(tasks) != 0 {
		t.Fatalf("expected 0 ActiveTasks on prestage deferral (runs before RegisterTask), got %+v", tasks)
	}
	pending, _ := events.ListPendingWatcherEvents(vaultDir, "gmail", "work")
	if len(pending) != 1 || pending[0].AttemptCount != 0 {
		t.Fatalf("expected AttemptCount=0 on connector-wide outage, got %+v", pending)
	}
	obItems, _ := outbox.List(vaultDir, "", "", now)
	if len(obItems) != 1 || obItems[0].Tier != outbox.TierBriefRollup {
		t.Fatalf("expected 1 brief_rollup notice on connector-wide outage, got %+v", obItems)
	}

	// 2. Per-thread permanent error -> increments AttemptCount (and drops at MaxAttempts).
	RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:         watcher.PrestageStatusUnavailable,
			TotalThreads:   1,
			MissingThreads: []string{"th-outage"},
			ErrorCode:      "permanent",
			PermanentOnly:  true,
			ErrorSummary:   "thread deleted",
			StagedAt:       ts.UTC().Format(time.RFC3339),
		}
	}
	if _, err := DispatchPendingEvents(vaultDir, now.Add(3*time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(permanent): %v", err)
	}
	pending, _ = events.ListPendingWatcherEvents(vaultDir, "gmail", "work")
	if len(pending) != 1 || pending[0].AttemptCount != 1 {
		t.Fatalf("expected AttemptCount=1 on permanent error, got %+v", pending)
	}

	// 3. desktop_deferred: AttemptCount unchanged within 7d; drops once CreatedAt >= 7d.
	v2 := t.TempDir()
	_ = os.MkdirAll(filepath.Join(v2, "memory"), 0o700)
	enableHostPresetBridge(t, v2)
	RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:         watcher.PrestageStatusDesktopDeferred,
			TotalThreads:   1,
			MissingThreads: []string{"th-desk"},
			ErrorCode:      "desktop_deferred",
			ErrorSummary:   "no active desktop conversation",
			StagedAt:       ts.UTC().Format(time.RFC3339),
		}
	}
	_, _, _ = events.EnqueueBatch(v2, []events.Event{{
		Source:   "connector:gchat",
		ScopeKey: "watch:gchat:work",
		Skill:    "inbox-triage",
		Title:    "Desktop Chat",
		Prompt:   "Read th-desk",
		Metadata: map[string]string{"connector": "gchat", "account": "work", "thread_key": "th-desk", "item_id": "m-d"},
	}}, now)
	if _, err := DispatchPendingEvents(v2, now.Add(time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(desktop <7d): %v", err)
	}
	pend2, _ := events.ListPendingWatcherEvents(v2, "gchat", "work")
	if len(pend2) != 1 || pend2[0].AttemptCount != 0 {
		t.Fatalf("expected desktop_deferred AttemptCount=0 before 7d, got %+v", pend2)
	}
	if _, err := DispatchPendingEvents(v2, now.Add(watcher.DesktopDeferredMaxAge+time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(desktop >7d): %v", err)
	}
	pend2, _ = events.ListPendingWatcherEvents(v2, "gchat", "work")
	if len(pend2) != 0 {
		t.Fatalf("expected desktop_deferred dropped past 7d cap, still pending: %+v", pend2)
	}
}

func TestDispatchWatchPrestagePartialLeaseSplit(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	enableHostPresetBridge(t, vaultDir)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// Enqueue 3 events in one ScopeKey: t1 (staged), t2 (transient missing), t3 (permanent missing).
	_, _, err := events.EnqueueBatch(vaultDir, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:gmail:work", Skill: "inbox-triage",
			Title: "Mail 1", Prompt: "Read th-1",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-1", "item_id": "m1"},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:gmail:work", Skill: "inbox-triage",
			Title: "Mail 2", Prompt: "Read th-2",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-2", "item_id": "m2"},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:gmail:work", Skill: "inbox-triage",
			Title: "Mail 3", Prompt: "Read th-3",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-3", "item_id": "m3"},
		},
	}, now)
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	batches, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 3 {
		t.Fatalf("LeaseNextBatchesWithReaped: %+v err=%v", batches, err)
	}
	var id2, id3 string
	for _, ev := range batches[0].Events {
		switch ev.Metadata["thread_key"] {
		case "th-2":
			id2 = ev.ID
		case "th-3":
			id3 = ev.ID
		}
	}
	kept, dropped, err := events.SplitLeasedBatch(vaultDir, batches[0], map[string]events.SplitReleaseRule{
		id2: {Reason: "transient failure", Delay: watcher.OutageDeferDelay, CountAttempt: false},
		id3: {Reason: "permanent failure", CountAttempt: true},
	}, now)
	if err != nil || len(dropped) != 0 {
		t.Fatalf("SplitLeasedBatch: dropped=%d err=%v", len(dropped), err)
	}
	if len(kept.Events) != 1 || kept.Events[0].Metadata["thread_key"] != "th-1" {
		t.Fatalf("expected kept batch strictly th-1, got %+v", kept.Events)
	}
	if strings.Contains(kept.Prompt, "th-2") || strings.Contains(kept.Prompt, "th-3") || !strings.Contains(kept.Prompt, "th-1") {
		t.Fatalf("kept prompt leaked released threads: %q", kept.Prompt)
	}
	pend, _ := events.ListPendingWatcherEvents(vaultDir, "gmail", "work")
	if len(pend) != 2 {
		t.Fatalf("expected 2 released pending events, got %d", len(pend))
	}
	for _, ev := range pend {
		switch ev.ID {
		case id2:
			if ev.AttemptCount != 0 {
				t.Fatalf("expected transient released event AttemptCount=0, got %d", ev.AttemptCount)
			}
		case id3:
			if ev.AttemptCount != 1 {
				t.Fatalf("expected permanent released event AttemptCount=1, got %d", ev.AttemptCount)
			}
		}
	}
}

func TestDispatchCompletedAckedLeaseReapCleansStageWithoutFencing(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	convID := "00000000-0000-4000-8000-000000006299"

	qt := connector.QuarantinedThread{HeadItemID: "m1", Messages: []connector.QuarantinedMessage{{ItemID: "m1", Body: "done"}}}
	if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", "th-acked", qt, now, now, "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread: %v", err)
	}
	_, _, _ = events.EnqueueBatch(vaultDir, []events.Event{{
		Source:   "connector:gmail",
		ScopeKey: "watch:gmail:work",
		Skill:    "inbox-triage",
		Title:    "Acked Mail",
		Prompt:   "Read th-acked",
		Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-acked", "item_id": "m1"},
	}}, now)
	batches, _, _, _ := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL)

	// Ack leaves staged file untouched (zero rewrite on ack).
	if n, err := watcher.Ack(context.Background(), vaultDir, nil, convID, now.Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("Ack: n=%d err=%v", n, err)
	}
	if _, _, ok := watcher.LoadStagedThread(vaultDir, "gmail", "work", "th-acked", now.Add(time.Minute)); !ok {
		t.Fatalf("Ack should not delete staged thread before Stop/reap")
	}

	// Simulate missed Stop: lease expires >15m later and DispatchPendingEvents reaps it.
	if _, err := DispatchPendingEvents(vaultDir, now.Add(events.DefaultLeaseTTL+2*time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(reap): %v", err)
	}
	if _, err := os.Stat(watcher.StagedThreadPath(vaultDir, "gmail", "work", "th-acked")); !os.IsNotExist(err) {
		t.Fatalf("expected completedAcked lease reap to unlink staged file")
	}
	if _, fenced := IsConversationFenced(vaultDir, convID); fenced {
		t.Fatalf("completedAcked worker %s must NOT be fenced!", convID)
	}
}

func TestDispatchWatchTriageCompositeSplitMultiConnectorNoticesAndB4ZoneB(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "radar"), 0o700)
	enableHostPresetBridge(t, vaultDir)
	now := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)

	// Write a top_of_mind.json workstream so Zone B includes semantic context (and strips filenames).
	tomRaw := `{"schema_version":1,"topics":[{"key":"ws-billing","label":"Q4 Billing Cutover","source":"goal","weight":90,"tokens":["billing","invoice","ledger.go"]}]}`
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "radar", "top_of_mind.json"), []byte(tomRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	origPrestage := RegisteredWatchPrestage
	origProvider := RegisteredNeedsMeIndexProvider
	t.Cleanup(func() {
		RegisteredWatchPrestage = origPrestage
		RegisteredNeedsMeIndexProvider = origProvider
	})

	RegisteredNeedsMeIndexProvider = func(_ string, _ time.Time) ([]OpenCardIndexEntry, error) {
		return []OpenCardIndexEntry{
			{ID: "card-open-1", Lane: "DECIDE", Connector: "gmail", Account: "work", ThreadKey: "th-prev", Title: "Approve invoice", Status: "pending", Revision: 2, UpdatedDate: "2026-12-10"},
			{ID: "card-open-2", Lane: "LATER", Connector: "gchat", Account: "work", ThreadKey: "sp-9", Title: "Team standup notes", Status: "pending", Revision: 1, UpdatedDate: "2026-12-09"},
		}, nil
	}

	// Capture LS StartCascade + SendUserCascadeMessage prompt & verify OnCascadeCreated Grant.OpenCardIDs.
	const spawnedConv = "11111111-2222-4333-8444-555555555501"
	var mu sync.Mutex
	var capturedPrompt string
	var grantAtSend []string
	var diskMetaAtSend string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/GetCascadeModelConfigData"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"clientModelConfigs": []map[string]interface{}{
					{"modelId": "gemini-4-hydrogen-low", "modelOrAlias": map[string]interface{}{"model": "MODEL_SYNTHETIC_LOW"}},
					{"modelId": "gemini-4-hydrogen-medium", "modelOrAlias": map[string]interface{}{"model": "MODEL_SYNTHETIC_MED"}},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/StartCascade"):
			_ = json.NewEncoder(w).Encode(map[string]string{"cascadeId": spawnedConv})
		case strings.HasSuffix(r.URL.Path, "/SendUserCascadeMessage"):
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			promptText := ""
			if items, ok := body["items"].([]interface{}); ok {
				for _, it := range items {
					if m, ok := it.(map[string]interface{}); ok {
						if txt, ok := m["text"].(string); ok {
							promptText += txt
						}
					}
				}
			}
			tRec, _ := taint.Check(vaultDir, spawnedConv)
			leased, _ := events.ListLeasedByConversation(vaultDir, spawnedConv)
			mu.Lock()
			capturedPrompt = promptText
			if tRec.Grant != nil {
				grantAtSend = append([]string(nil), tRec.Grant.OpenCardIDs...)
			}
			if len(leased) > 0 && leased[0].Metadata != nil {
				diskMetaAtSend = leased[0].Metadata["open_card_ids"]
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "1")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", srv.URL)
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-watch-triage")
	t.Setenv("ANTIGRAVITY_PROJECT_ID", "")
	t.Setenv("ANTIGRAVITY_SIDECAR_WEB_PORT", "")
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", t.TempDir())
	t.Setenv("HQ_CONFIG_DIR", t.TempDir())

	// Enqueue 2 events in unified ScopeKey="watch:triage" sharing the SAME bare thread_key="th-shared"
	// across two different connectors (gmail:work vs gchat:work) with per-event lease_ttl=5m.
	_, _, err := events.EnqueueBatch(vaultDir, []events.Event{
		{
			Source:       "connector:gmail",
			ScopeKey:     "watch:triage",
			Skill:        "inbox-triage",
			Title:        "Gmail shared thread",
			Prompt:       "raw-gmail-prompt",
			TaintOnSpawn: true,
			Metadata: map[string]string{
				"authz_profile": "background_read_only",
				"connector":     "gmail",
				"account":       "work",
				"thread_key":    "th-shared",
				"item_id":       "m-gmail-1",
				"lease_ttl":     "5m",
				"requires_ack":  "1",
			},
		},
		{
			Source:       "connector:gchat",
			ScopeKey:     "watch:triage",
			Skill:        "inbox-triage",
			Title:        "GChat shared thread",
			Prompt:       "raw-gchat-prompt",
			TaintOnSpawn: true,
			Metadata: map[string]string{
				"authz_profile": "background_read_only",
				"connector":     "gchat",
				"account":       "work",
				"thread_key":    "th-shared",
				"item_id":       "m-gchat-1",
				"lease_ttl":     "5m",
				"requires_ack":  "1",
			},
		},
	}, now)
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}

	// Partial prestage: gmail:work:th-shared succeeds, gchat:work:th-shared is missing (composite ThreadRef!).
	gchatRef := events.FormatThreadRef("gchat", "work", "th-shared")
	RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:            watcher.PrestageStatusPartial,
			TotalThreads:      2,
			StagedThreads:     1,
			MissingThreads:    []string{gchatRef},
			MissingErrorCodes: map[string]string{gchatRef: "transient"},
			ErrorCode:         "transient",
			ErrorSummary:      "gchat temporarily unavailable",
			StagedAt:          ts.UTC().Format(time.RFC3339),
		}
	}

	actions, err := DispatchPendingEvents(vaultDir, now, false)
	if err != nil {
		t.Fatalf("DispatchPendingEvents: %v", err)
	}
	if len(actions) != 1 || !HasMaterialDispatchActions(actions) {
		t.Fatalf("expected 1 material dispatch action, got %v", actions)
	}

	// Verify composite split: gchat:work:th-shared returned to pending while gmail:work:th-shared stayed leased.
	pendGchat, _ := events.ListPendingWatcherEvents(vaultDir, "gchat", "work")
	pendGmail, _ := events.ListPendingWatcherEvents(vaultDir, "gmail", "work")
	if len(pendGchat) != 1 || len(pendGmail) != 0 {
		t.Fatalf("composite ThreadRef partial split failed: pending gchat=%d gmail=%d", len(pendGchat), len(pendGmail))
	}

	// Verify B4: Zone B starts strictly at byte 0, filenames stripped, open_card_ids stamped identically on disk AND in-memory SessionGrant.
	mu.Lock()
	gotPrompt := capturedPrompt
	gotGrantCards := grantAtSend
	gotDiskCards := diskMetaAtSend
	mu.Unlock()

	if !strings.HasPrefix(gotPrompt, "## Context Snapshot (Workstreams & Open Needs Me Cards)") {
		t.Fatalf("Zone B must start strictly at byte 0 of spawnPrompt; got prefix: %q", gotPrompt[:min(len(gotPrompt), 100)])
	}
	if !strings.Contains(gotPrompt, "Q4 Billing Cutover") || strings.Contains(gotPrompt, "ledger.go") {
		t.Fatalf("expected semantic Workstream without raw filename in Zone B, got: %s", gotPrompt)
	}
	if !strings.Contains(gotPrompt, "hq watch manifest") {
		t.Fatalf("expected Zone C Step 1 instruction (`hq watch manifest`), got: %s", gotPrompt)
	}
	wantCards := "card-open-1,card-open-2"
	if gotDiskCards != wantCards {
		t.Fatalf("disk open_card_ids = %q, want %q", gotDiskCards, wantCards)
	}
	if strings.Join(gotGrantCards, ",") != wantCards {
		t.Fatalf("SessionGrant.OpenCardIDs at SendUserCascadeMessage = %v, want [%s]", gotGrantCards, wantCards)
	}

	// Verify per-event lease_ttl=5m was honored by BindBatchConversation (not overwritten to 15m).
	leasedEvs, err := events.ListLeasedByConversation(vaultDir, spawnedConv)
	if err != nil || len(leasedEvs) != 1 {
		t.Fatalf("ListLeasedByConversation: len=%d err=%v", len(leasedEvs), err)
	}
	expAt, err := time.Parse(time.RFC3339, leasedEvs[0].LeaseExpiresAt)
	if err != nil {
		t.Fatalf("parse LeaseExpiresAt: %v", err)
	}
	if ttl := expAt.Sub(now); ttl != 5*time.Minute {
		t.Fatalf("expected per-event lease_ttl=5m, got %v", ttl)
	}
}

func TestDispatchMultiConnectorPrestageUnavailableAndDesktopDeferredPerAccountNotices(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	enableHostPresetBridge(t, vaultDir)
	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)

	origPrestage := RegisteredWatchPrestage
	t.Cleanup(func() { RegisteredWatchPrestage = origPrestage })

	// 1. Multi-connector PrestageStatusUnavailable -> separate notice per (conn, acct) instead of attributing all to batch.Events[0].
	gRef := events.FormatThreadRef("gmail", "work", "th-g1")
	cRef := events.FormatThreadRef("gchat", "work", "sp-c1")
	RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:         watcher.PrestageStatusUnavailable,
			TotalThreads:   2,
			MissingThreads: []string{gRef, cRef},
			MissingErrorCodes: map[string]string{
				gRef: "auth_expired",
				cRef: "transient",
			},
			ErrorCode:    "auth_expired",
			ErrorSummary: "upstream error",
			StagedAt:     ts.UTC().Format(time.RFC3339),
		}
	}
	_, _, err := events.EnqueueBatch(vaultDir, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Mail", Prompt: "Mail",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-g1", "item_id": "m1"},
		},
		{
			Source: "connector:gchat", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Chat", Prompt: "Chat",
			Metadata: map[string]string{"connector": "gchat", "account": "work", "thread_key": "sp-c1", "item_id": "c1"},
		},
	}, now)
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	if _, err := DispatchPendingEvents(vaultDir, now, false); err != nil {
		t.Fatalf("DispatchPendingEvents: %v", err)
	}
	items, _ := outbox.List(vaultDir, "", "", now)
	if len(items) != 2 {
		t.Fatalf("expected 2 per-(conn,acct) notices, got %d: %+v", len(items), items)
	}
	scopes := map[string]bool{}
	for _, it := range items {
		scopes[it.Scope] = true
	}
	if !scopes["watch:gmail:work"] || !scopes["watch:gchat:work"] {
		t.Fatalf("expected distinct notices for watch:gmail:work and watch:gchat:work, got scopes=%v", scopes)
	}

	// 2. Multi-connector PrestageStatusDesktopDeferred when Desktop LS is reachable -> per-(conn,acct) notices.
	v2 := t.TempDir()
	_ = os.MkdirAll(filepath.Join(v2, "memory"), 0o700)
	_ = os.MkdirAll(filepath.Join(v2, "private", "runtime"), 0o700)
	enableHostPresetBridge(t, v2)
	lsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer lsSrv.Close()
	lsSess := map[string]string{"baseUrl": lsSrv.URL, "csrfToken": "tok-1"}
	rawSess, _ := json.Marshal(lsSess)
	_ = os.WriteFile(filepath.Join(v2, "private", "runtime", "ls_session.json"), rawSess, 0o600)

	RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:       watcher.PrestageStatusDesktopDeferred,
			TotalThreads: 2,
			ErrorCode:    "desktop_deferred",
			ErrorSummary: "no desktop scope",
			StagedAt:     ts.UTC().Format(time.RFC3339),
		}
	}
	_, _, _ = events.EnqueueBatch(v2, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Desk Mail", Prompt: "Desk Mail",
			Metadata: map[string]string{"connector": "gmail", "account": "corp", "thread_key": "th-1", "item_id": "m1"},
		},
		{
			Source: "connector:gchat", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Desk Chat", Prompt: "Desk Chat",
			Metadata: map[string]string{"connector": "gchat", "account": "corp", "thread_key": "sp-1", "item_id": "c1"},
		},
	}, now)
	if _, err := DispatchPendingEvents(v2, now, false); err != nil {
		t.Fatalf("DispatchPendingEvents(desktop_deferred): %v", err)
	}
	items2, _ := outbox.List(v2, "", "", now)
	if len(items2) != 2 {
		t.Fatalf("expected 2 per-(conn,acct) desktop_deferred notices, got %d", len(items2))
	}
}

func TestDispatchHonorsRequireLSMetadata(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	// Force LS discovery to fail (no ANTIGRAVITY_LS_ADDRESS, isolated temp vault).
	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", t.TempDir())
	t.Setenv("HQ_CONFIG_DIR", t.TempDir())

	_, _, err := events.Enqueue(vaultDir, events.Event{
		Source:   "console_research",
		ScopeKey: "research:card-42",
		Skill:    "work-ahead-prep",
		Title:    "Deep Research card-42",
		Prompt:   "Research card-42",
		Metadata: map[string]string{
			"research_target_card_id": "card-42",
			"require_ls":              "1",
		},
	}, now)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	actions, err := DispatchPendingEvents(vaultDir, now, false)
	if err != nil {
		t.Fatalf("DispatchPendingEvents: %v", err)
	}
	if len(actions) != 1 || !strings.Contains(actions[0], "language server unavailable") {
		t.Fatalf("expected RequireLS fail-closed deferral with ErrLSUnavailable, got %v", actions)
	}
}

func TestCompleteConversationEventsWithErrorAndB76SleepConsolidateRule(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	now := time.Now().UTC()

	// 1. Watcher run completing cleanly -> worker_ok; watcher run with errMsg -> worker_error.
	convOK := "22222222-0000-4000-8000-000000000001"
	convErr := "22222222-0000-4000-8000-000000000002"
	_, _, _ = events.EnqueueBatch(vaultDir, []events.Event{{
		Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
		Title: "OK item", Prompt: "OK",
		Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-ok", "item_id": "m-ok", "requires_ack": "1"},
	}}, now)
	batches, _, _, _ := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convOK, now, 0)
	_, _ = events.AckWatcherEvents(vaultDir, convOK, []string{"m-ok"}, now)
	if n, err := CompleteConversationEventsWithError(vaultDir, convOK, "", now); err != nil || n != 1 {
		t.Fatalf("CompleteConversationEventsWithError(ok): n=%d err=%v", n, err)
	}

	_, _, _ = events.EnqueueBatch(vaultDir, []events.Event{{
		Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
		Title: "Err item", Prompt: "Err",
		Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-err", "item_id": "m-err", "requires_ack": "1"},
	}}, now.Add(time.Second))
	batches2, _, _, _ := events.LeaseNextBatchesWithReaped(vaultDir, now.Add(time.Second), events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(vaultDir, batches2[0].EventIDs(), convErr, now.Add(time.Second), 0)
	if _, err := CompleteConversationEventsWithError(vaultDir, convErr, "tool execution failed", now.Add(2*time.Second)); err != nil {
		t.Fatalf("CompleteConversationEventsWithError(err): %v", err)
	}

	recs := metrics.ReadRecords(vaultDir, now.Add(-time.Hour), now.Add(time.Minute))
	rep := metrics.Aggregate(recs, metrics.QueryOptions{NameGlob: "proactive.funnel.worker_*"})
	if got := sumAggregatedMetric(rep, "proactive.funnel.worker_ok"); got != 1 {
		t.Fatalf("expected proactive.funnel.worker_ok == 1, got %d", got)
	}
	if got := sumAggregatedMetric(rep, "proactive.funnel.worker_error"); got != 1 {
		t.Fatalf("expected proactive.funnel.worker_error == 1, got %d", got)
	}

	// 2. B7.6: sleep-consolidate Stop with errMsg=="" MUST NOT clear ConsecutiveErrors; errMsg!="" DOES increment it.
	RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "prior crash", now)
	RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "prior crash 2", now)

	convDreamClean := "22222222-0000-4000-8000-000000000003"
	_, _, _ = events.Enqueue(vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:sleep-consolidate", Skill: "sleep-consolidate",
		Title: "Dream clean exit without commit", Prompt: "Dream",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate"},
	}, now)
	dBatches, _, _, _ := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(vaultDir, dBatches[0].EventIDs(), convDreamClean, now, 0)
	if _, err := CompleteConversationEventsWithError(vaultDir, convDreamClean, "", now); err != nil {
		t.Fatalf("CompleteConversationEventsWithError(dream clean): %v", err)
	}
	if cur := LoadTriggerCursors(vaultDir)["sleep-consolidate"]; cur.ConsecutiveErrors != 2 {
		t.Fatalf("B7.6 violation: clean Stop without CommitDreamRunCAS altered ConsecutiveErrors to %d, want 2", cur.ConsecutiveErrors)
	}

	convDreamCrash := "22222222-0000-4000-8000-000000000004"
	_, _, _ = events.Enqueue(vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:sleep-consolidate", Skill: "sleep-consolidate",
		Title: "Dream crash", Prompt: "Dream",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate"},
	}, now.Add(time.Second))
	dBatches2, _, _, _ := events.LeaseNextBatchesWithReaped(vaultDir, now.Add(time.Second), events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(vaultDir, dBatches2[0].EventIDs(), convDreamCrash, now.Add(time.Second), 0)
	if _, err := CompleteConversationEventsWithError(vaultDir, convDreamCrash, "executor crash", now.Add(2*time.Second)); err != nil {
		t.Fatalf("CompleteConversationEventsWithError(dream crash): %v", err)
	}
	if cur := LoadTriggerCursors(vaultDir)["sleep-consolidate"]; cur.ConsecutiveErrors != 3 {
		t.Fatalf("expected ConsecutiveErrors == 3 after sleep-consolidate error Stop, got %d", cur.ConsecutiveErrors)
	}
}

func TestReconcileAutoTasksEmitsWorkerErrorAndDreamFailureWithoutDoubleCount(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	now := time.Now().UTC()
	watchConv := "33333333-0000-4000-8000-000000000001"
	dreamConv := "33333333-0000-4000-8000-000000000002"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectory" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":        "CASCADE_RUN_STATUS_IDLE",
			"numTotalSteps": 2,
			"trajectory": map[string]interface{}{
				"steps": []map[string]interface{}{
					{"type": "CORTEX_STEP_TYPE_USER_INPUT", "status": "CORTEX_STEP_STATUS_DONE"},
					{
						"type":   "CORTEX_STEP_TYPE_ERROR_MESSAGE",
						"status": "CORTEX_STEP_STATUS_ERROR",
						"errorMessage": map[string]interface{}{
							"message": "failed to construct executor: synthetic model failure",
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "1")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-rec")

	evWatch, _, _ := events.Enqueue(vaultDir, events.Event{
		Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
		Title: "Watcher step1 err", Prompt: "Triage",
		Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-w1", "item_id": "m-w1", "requires_ack": "1"},
	}, now)
	evDream, _, _ := events.Enqueue(vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:sleep-consolidate", Skill: "sleep-consolidate",
		Title: "Dream step1 err", Prompt: "Dream",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate"},
	}, now)
	_, _, _, _ = events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(vaultDir, []string{evWatch.ID}, watchConv, now, 0)
	_ = events.BindBatchConversation(vaultDir, []string{evDream.ID}, dreamConv, now, 0)

	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "auto-watch-err", Kind: "auto", Scope: "watch:triage",
		ConversationID: watchConv, EventIDs: []string{evWatch.ID},
		CreatedAt: now.Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339), Status: "active",
	})
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "auto-dream-err", Kind: "auto", Scope: "gatekeeper:sleep-consolidate",
		ConversationID: dreamConv, EventIDs: []string{evDream.ID},
		CreatedAt: now.Format(time.RFC3339), LastUpdatedAt: now.Format(time.RFC3339), Status: "active",
	})

	reconciled, err := ReconcileAutoTasks(vaultDir, now.Add(5*time.Second), false)
	if err != nil || len(reconciled) != 2 {
		t.Fatalf("ReconcileAutoTasks: reconciled=%v err=%v", reconciled, err)
	}
	// Running a second time must be a no-op (zero double-counting).
	if rec2, err := ReconcileAutoTasks(vaultDir, now.Add(10*time.Second), false); err != nil || len(rec2) != 0 {
		t.Fatalf("second ReconcileAutoTasks should be no-op, got %v err=%v", rec2, err)
	}

	recs := metrics.ReadRecords(vaultDir, now.Add(-time.Hour), now.Add(time.Minute))
	rep := metrics.Aggregate(recs, metrics.QueryOptions{NameGlob: "proactive.funnel.worker_*"})
	if got := sumAggregatedMetric(rep, "proactive.funnel.worker_error"); got != 1 {
		t.Fatalf("expected exactly 1 watcher worker_error (no double count), got %d", got)
	}
	if cur := LoadTriggerCursors(vaultDir)["sleep-consolidate"]; cur.ConsecutiveErrors != 1 {
		t.Fatalf("expected sleep-consolidate ConsecutiveErrors == 1, got %d", cur.ConsecutiveErrors)
	}
}

func TestDispatchPartialAckReapEmitsOnlyWorkerErrorNoDoubleCount(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	now := time.Now().UTC()
	convID := "44444444-0000-4000-8000-000000000099"

	// Stage th-ack (will be acked) and th-unack (will remain un-acked at reap).
	qt := connector.QuarantinedThread{HeadItemID: "m1", Messages: []connector.QuarantinedMessage{{ItemID: "m1", Body: "ok"}}}
	if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", "th-ack", qt, now, now, "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread(th-ack): %v", err)
	}
	if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", "th-unack", qt, now, now, "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread(th-unack): %v", err)
	}

	_, _, err := events.EnqueueBatch(vaultDir, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Acked thread", Prompt: "Read th-ack",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-ack", "item_id": "m-ack", "lease_ttl": "5m", "requires_ack": "1"},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Unacked thread", Prompt: "Read th-unack",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-unack", "item_id": "m-unack", "lease_ttl": "5m", "requires_ack": "1"},
		},
	}, now)
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	batches, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 2 {
		t.Fatalf("LeaseNextBatchesWithReaped: batches=%+v err=%v", batches, err)
	}
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, 0); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	// Worker acks ONLY th-ack, then stalls/crashes past lease_ttl (5m).
	if n, err := events.AckWatcherEvents(vaultDir, convID, []string{"m-ack"}, now.Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("AckWatcherEvents: n=%d err=%v", n, err)
	}

	// Reap expires the batch; stub prestage as unavailable so the requeued th-unack does not attempt live LS spawn.
	origPrestage := RegisteredWatchPrestage
	t.Cleanup(func() { RegisteredWatchPrestage = origPrestage })
	enableHostPresetBridge(t, vaultDir)
	RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:       watcher.PrestageStatusUnavailable,
			TotalThreads: 1,
			ErrorCode:    "transient",
			ErrorSummary: "defer after reap",
			StagedAt:     ts.UTC().Format(time.RFC3339),
		}
	}

	if _, err := DispatchPendingEvents(vaultDir, now.Add(6*time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(partial-ack reap): %v", err)
	}

	// Acked thread's staged file must be unlinked, failed worker must be fenced.
	if _, err := os.Stat(watcher.StagedThreadPath(vaultDir, "gmail", "work", "th-ack")); !os.IsNotExist(err) {
		t.Fatalf("expected acked thread staged file unlinked after reap, err=%v", err)
	}
	if _, fenced := IsConversationFenced(vaultDir, convID); !fenced {
		t.Fatalf("expected partial-ack reaped worker %s fenced", convID)
	}

	// OBS-2: MUST emit worker_error == 1 and worker_ok == 0 (NEVER both for one failed batch!).
	recs := metrics.ReadRecords(vaultDir, now.Add(-time.Hour), now.Add(10*time.Minute))
	rep := metrics.Aggregate(recs, metrics.QueryOptions{NameGlob: "proactive.funnel.worker_*"})
	if gotErr := sumAggregatedMetric(rep, "proactive.funnel.worker_error"); gotErr != 1 {
		t.Fatalf("expected proactive.funnel.worker_error == 1, got %d", gotErr)
	}
	if gotOK := sumAggregatedMetric(rep, "proactive.funnel.worker_ok"); gotOK != 0 {
		t.Fatalf("expected proactive.funnel.worker_ok == 0 on partial-ack failed reap (no double-count), got %d", gotOK)
	}
}

func TestDispatchWatchPrestageOutageMaxAgeAllFourSites(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	pastCap := now.Add(watcher.OutageDeferredMaxAge + time.Minute)
	origPrestage := RegisteredWatchPrestage
	origTimeout := batchPrestageTimeout
	t.Cleanup(func() {
		RegisteredWatchPrestage = origPrestage
		batchPrestageTimeout = origTimeout
	})

	newVaultWithEvent := func(t *testing.T, threadKey, itemID string) string {
		t.Helper()
		v := t.TempDir()
		_ = os.MkdirAll(filepath.Join(v, "memory"), 0o700)
		enableHostPresetBridge(t, v)
		_, _, err := events.EnqueueBatch(v, []events.Event{{
			Source:   "connector:gmail",
			ScopeKey: "watch:gmail:work",
			Skill:    "inbox-triage",
			Title:    "Outage Event " + threadKey,
			Prompt:   "Read " + threadKey,
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": threadKey, "item_id": itemID},
		}}, now)
		if err != nil {
			t.Fatalf("EnqueueBatch(%s): %v", threadKey, err)
		}
		return v
	}

	// Site 1: Shared pre-stage timeout budget exhausted (events_dispatch.go).
	t.Run("shared_budget_exhausted", func(t *testing.T) {
		v := newVaultWithEvent(t, "th-budget", "m-budget")
		batchPrestageTimeout = -time.Second // already expired
		RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, _ time.Time) watcher.BatchPrestageReport {
			t.Fatalf("prestage should not be invoked once shared deadline has passed")
			return watcher.BatchPrestageReport{}
		}
		if _, err := DispatchPendingEvents(v, now.Add(time.Minute), false); err != nil {
			t.Fatalf("DispatchPendingEvents(<7d): %v", err)
		}
		pend, _ := events.ListPendingWatcherEvents(v, "gmail", "work")
		if len(pend) != 1 || pend[0].AttemptCount != 0 {
			t.Fatalf("expected pending with AttemptCount=0 before 7d, got %+v", pend)
		}
		if _, err := DispatchPendingEvents(v, pastCap, false); err != nil {
			t.Fatalf("DispatchPendingEvents(>7d): %v", err)
		}
		pend, _ = events.ListPendingWatcherEvents(v, "gmail", "work")
		if len(pend) != 0 {
			t.Fatalf("expected shared-budget event dropped past OutageDeferredMaxAge, got %+v", pend)
		}
		batchPrestageTimeout = origTimeout
	})

	// Site 2: Partial split connector-wide outage rule (SplitReleaseRule MaxAge).
	t.Run("partial_split_outage", func(t *testing.T) {
		v := t.TempDir()
		_ = os.MkdirAll(filepath.Join(v, "memory"), 0o700)
		enableHostPresetBridge(t, v)
		_, _, err := events.EnqueueBatch(v, []events.Event{
			{
				Source: "connector:gmail", ScopeKey: "watch:gmail:work", Skill: "inbox-triage",
				Title: "Staged Mail", Prompt: "Read th-ok",
				Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-ok", "item_id": "m-ok"},
			},
			{
				Source: "connector:gmail", ScopeKey: "watch:gmail:work", Skill: "inbox-triage",
				Title: "Outage Mail", Prompt: "Read th-miss",
				Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-miss", "item_id": "m-miss"},
			},
		}, now)
		if err != nil {
			t.Fatalf("EnqueueBatch: %v", err)
		}
		RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
			return watcher.BatchPrestageReport{
				Status:            watcher.PrestageStatusPartial,
				TotalThreads:      2,
				StagedThreads:     1,
				MissingThreads:    []string{"gmail:work:th-miss"},
				MissingErrorCodes: map[string]string{"gmail:work:th-miss": "transient"},
				ErrorCode:         "transient",
				ErrorSummary:      "upstream timeout",
				StagedAt:          ts.UTC().Format(time.RFC3339),
			}
		}
		if _, err := DispatchPendingEvents(v, pastCap, false); err != nil {
			t.Fatalf("DispatchPendingEvents(partial >7d): %v", err)
		}
		pend, _ := events.ListPendingWatcherEvents(v, "gmail", "work")
		for _, ev := range pend {
			if ev.Metadata["thread_key"] == "th-miss" {
				t.Fatalf("expected partial-split outage event dropped past 7d, still pending: %+v", ev)
			}
		}
	})

	// Site 3: Partial split resulted in empty kept batch (len(keptBatch.Events) == 0).
	t.Run("partial_split_empty_kept", func(t *testing.T) {
		v := newVaultWithEvent(t, "th-empty-kept", "m-ek")
		RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
			return watcher.BatchPrestageReport{
				Status:            watcher.PrestageStatusPartial,
				TotalThreads:      1,
				StagedThreads:     1,
				MissingThreads:    []string{"gmail:work:th-empty-kept"},
				MissingErrorCodes: map[string]string{"gmail:work:th-empty-kept": "transient"},
				ErrorCode:         "transient",
				ErrorSummary:      "split edge",
				StagedAt:          ts.UTC().Format(time.RFC3339),
			}
		}
		if _, err := DispatchPendingEvents(v, now.Add(time.Minute), false); err != nil {
			t.Fatalf("DispatchPendingEvents(<7d): %v", err)
		}
		pend, _ := events.ListPendingWatcherEvents(v, "gmail", "work")
		if len(pend) != 1 || pend[0].AttemptCount != 0 {
			t.Fatalf("expected pending with AttemptCount=0 before 7d, got %+v", pend)
		}
		if _, err := DispatchPendingEvents(v, pastCap, false); err != nil {
			t.Fatalf("DispatchPendingEvents(>7d): %v", err)
		}
		pend, _ = events.ListPendingWatcherEvents(v, "gmail", "work")
		if len(pend) != 0 {
			t.Fatalf("expected partial-split-failed event dropped past 7d, got %+v", pend)
		}
	})

	// Site 4: Full PrestageStatusUnavailable non-permanent outage.
	t.Run("full_unavailable_outage", func(t *testing.T) {
		v := newVaultWithEvent(t, "th-unavail", "m-unavail")
		RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
			return watcher.BatchPrestageReport{
				Status:         watcher.PrestageStatusUnavailable,
				TotalThreads:   1,
				MissingThreads: []string{"gmail:work:th-unavail"},
				ErrorCode:      "transient",
				ErrorSummary:   "service unavailable",
				StagedAt:       ts.UTC().Format(time.RFC3339),
			}
		}
		if _, err := DispatchPendingEvents(v, now.Add(time.Minute), false); err != nil {
			t.Fatalf("DispatchPendingEvents(<7d): %v", err)
		}
		pend, _ := events.ListPendingWatcherEvents(v, "gmail", "work")
		if len(pend) != 1 || pend[0].AttemptCount != 0 {
			t.Fatalf("expected pending with AttemptCount=0 before 7d, got %+v", pend)
		}
		if _, err := DispatchPendingEvents(v, pastCap, false); err != nil {
			t.Fatalf("DispatchPendingEvents(>7d): %v", err)
		}
		pend, _ = events.ListPendingWatcherEvents(v, "gmail", "work")
		if len(pend) != 0 {
			t.Fatalf("expected full unavailable outage event dropped past 7d, got %+v", pend)
		}
	})
}

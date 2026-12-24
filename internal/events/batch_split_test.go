package events

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func makeUnifiedWatchEvent(conn, acct, itemID, threadKey, signalFlags string, created time.Time) Event {
	meta := map[string]string{
		"requires_ack": "1",
		"connector":    conn,
		"account":      acct,
		"item_id":      itemID,
		"item_key":     itemID,
		"thread_key":   threadKey,
		"lease_ttl":    "5m",
		"max_runtime":  "10m",
	}
	if signalFlags != "" {
		meta["signal_flags"] = signalFlags
	}
	return Event{
		Source:       "connector:" + conn,
		DedupKey:     fmt.Sprintf("watch:%s:%s:%s", conn, acct, itemID),
		ScopeKey:     "watch:triage",
		Skill:        "inbox-triage",
		Title:        fmt.Sprintf("[Auto] %s:%s %s", conn, acct, itemID),
		Prompt:       fmt.Sprintf("Triage %s:%s %s", conn, acct, itemID),
		TaintOnSpawn: true,
		MaxAttempts:  3,
		Metadata:     meta,
		CreatedAt:    created.UTC().Format(time.RFC3339),
	}
}

func TestFormatThreadRefAndCompositeThreadUniqueness(t *testing.T) {
	if got := FormatThreadRef("GitHub", "Work", "github:thread:42"); got != "github:work:42" {
		t.Fatalf("unexpected FormatThreadRef: %q", got)
	}
	if got := FormatThreadRef("jira", "work", "42"); got != "jira:work:42" {
		t.Fatalf("unexpected FormatThreadRef for jira: %q", got)
	}

	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	// Enqueue 25 unique threads on github:work plus 1 thread on jira:work sharing numeric thread_key "42".
	// Composite ThreadRef must distinguish github:work:42 from jira:work:42 so total unique threads == 26
	// (leaving the 26th pending instead of wrongly coalescing jira:work:42 into github:work:42).
	var evs []Event
	evs = append(evs, makeUnifiedWatchEvent("github", "work", "gh-42", "github:thread:42", "security_alert", now))
	evs = append(evs, makeUnifiedWatchEvent("github", "work", "gh-42-b", "42", "security_alert", now))
	for i := 2; i <= 25; i++ {
		evs = append(evs, makeUnifiedWatchEvent("github", "work", fmt.Sprintf("gh-%d", i), fmt.Sprintf("th-%d", i), "direct_or_mention", now))
	}
	evs = append(evs, makeUnifiedWatchEvent("jira", "work", "jira-42", "42", "", now))

	if _, _, err := EnqueueBatchNoWake(vaultDir, evs, now); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}

	batches, _, err := LeaseNextBatches(vaultDir, now.Add(time.Second), DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("expected 1 batch, got %d (%v)", len(batches), err)
	}
	// Batch 1 should have 25 unique threads (github:work:42 with 2 coalesced events + 24 others = 26 events).
	if len(batches[0].Events) != 26 {
		t.Fatalf("expected 26 events across 25 unique threads in batch 1, got %d", len(batches[0].Events))
	}
	for _, ev := range batches[0].Events {
		if ev.Metadata["item_id"] == "jira-42" {
			t.Fatalf("expected jira:work:42 (26th unique composite thread) NOT to collide into github:work:42")
		}
	}
}

func TestEnqueueBatchNoWakeSuppressesSignal(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	wakeCh := SubscribeWake()

	ev := makeUnifiedWatchEvent("gmail", "primary", "m-1", "th-1", "", now)
	if _, _, err := EnqueueBatchNoWake(vaultDir, []Event{ev}, now); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	select {
	case <-wakeCh:
		t.Fatalf("expected EnqueueBatchNoWake NOT to signal wake channel")
	default:
	}

	TriggerWake()
	select {
	case <-wakeCh:
	default:
		t.Fatalf("expected TriggerWake to signal wake channel")
	}
}

func TestPerEventLeaseTTLHonoredAcrossAllFourSites(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	ev1 := makeUnifiedWatchEvent("gmail", "primary", "m-ttl-1", "th-ttl-1", "", now)
	ev2 := makeUnifiedWatchEvent("gmail", "primary", "m-ttl-2", "th-ttl-2", "", now)
	ev2.ScopeKey = "watch:triage:second"
	if _, _, err := EnqueueBatchNoWake(vaultDir, []Event{ev1, ev2}, now); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}

	// Site 1: LeaseNextBatchesWithReaped with 15m fallback must honor per-event lease_ttl=5m.
	batches, _, _, err := LeaseNextBatchesWithReaped(vaultDir, now, 15*time.Minute)
	if err != nil || len(batches) != 2 {
		t.Fatalf("expected 2 leased batches, got %d (%v)", len(batches), err)
	}
	wantExp1 := now.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	if batches[0].Events[0].LeaseExpiresAt != wantExp1 {
		t.Fatalf("Site 1 LeaseNextBatchesWithReaped expected exp=%s, got %s", wantExp1, batches[0].Events[0].LeaseExpiresAt)
	}

	// Site 2: BindBatchByToken with 15m fallback must honor per-event lease_ttl=5m.
	tBind1 := now.Add(30 * time.Second)
	conv1 := "11111111-1111-4111-8111-111111111111"
	bound, matched, err := BindBatchByToken(vaultDir, batches[0].SpawnToken, conv1, tBind1, 15*time.Minute)
	if err != nil || !matched || len(bound) != 1 {
		t.Fatalf("BindBatchByToken: matched=%v len=%d err=%v", matched, len(bound), err)
	}
	wantExp2 := tBind1.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	if bound[0].LeaseExpiresAt != wantExp2 {
		t.Fatalf("Site 2 BindBatchByToken expected exp=%s, got %s", wantExp2, bound[0].LeaseExpiresAt)
	}

	// Site 3: BindBatchConversation with 15m fallback must honor per-event lease_ttl=5m.
	tBind2 := now.Add(45 * time.Second)
	conv2 := "22222222-2222-4222-8222-222222222222"
	if err := BindBatchConversation(vaultDir, batches[1].EventIDs(), conv2, tBind2, 15*time.Minute); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}
	ev2After, err := Inspect(vaultDir, batches[1].Events[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	wantExp3 := tBind2.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	if ev2After.LeaseExpiresAt != wantExp3 {
		t.Fatalf("Site 3 BindBatchConversation expected exp=%s, got %s", wantExp3, ev2After.LeaseExpiresAt)
	}

	// Site 4: TryRenewLeaseByConversation with 15m fallback must honor per-event lease_ttl=5m.
	tRenew := now.Add(2 * time.Minute)
	okRenew, err := TryRenewLeaseByConversation(vaultDir, conv1, tRenew, 15*time.Minute)
	if err != nil || !okRenew {
		t.Fatalf("TryRenewLeaseByConversation: ok=%v err=%v", okRenew, err)
	}
	ev1After, err := Inspect(vaultDir, batches[0].Events[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	wantExp4 := tRenew.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	if ev1After.LeaseExpiresAt != wantExp4 {
		t.Fatalf("Site 4 TryRenewLeaseByConversation expected exp=%s, got %s", wantExp4, ev1After.LeaseExpiresAt)
	}

	// Site 5: Rapid sub-15s PreToolUse renewals must debounce disk rewrites (no redundant fsync storm),
	// while a renewal >=15s later still advances LeaseExpiresAt cleanly.
	okDebounce, err := TryRenewLeaseByConversation(vaultDir, conv1, tRenew.Add(5*time.Second), 15*time.Minute)
	if err != nil || !okDebounce {
		t.Fatalf("TryRenewLeaseByConversation(debounce): ok=%v err=%v", okDebounce, err)
	}
	ev1Debounced, err := Inspect(vaultDir, batches[0].Events[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if ev1Debounced.LeaseExpiresAt != wantExp4 {
		t.Fatalf("expected sub-15s renewal to skip rewrite (exp=%s), got %s", wantExp4, ev1Debounced.LeaseExpiresAt)
	}
	tRenew2 := tRenew.Add(20 * time.Second)
	okRenew2, err := TryRenewLeaseByConversation(vaultDir, conv1, tRenew2, 15*time.Minute)
	if err != nil || !okRenew2 {
		t.Fatalf("TryRenewLeaseByConversation(after debounce): ok=%v err=%v", okRenew2, err)
	}
	ev1After2, err := Inspect(vaultDir, batches[0].Events[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	wantExp5 := tRenew2.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	if ev1After2.LeaseExpiresAt != wantExp5 {
		t.Fatalf("expected post-debounce renewal exp=%s, got %s", wantExp5, ev1After2.LeaseExpiresAt)
	}
}

func TestWatchTriagePriorityOverflowAndMixedCapIsolation(t *testing.T) {
	vaultDir := t.TempDir()
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	// Enqueue 28 watch:triage threads:
	// - 3 oldest P2 items (must spill to batch 2)
	// - 20 newer P2 items
	// - 3 P1 items (poll_reviews via view=poll_reviews, ci_failure, action_cue)
	// - 2 P0 items (security_alert, waiting_on_reply)
	for i := 1; i <= 23; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		ev := makeUnifiedWatchEvent("gmail", "primary", fmt.Sprintf("p2-%02d", i), fmt.Sprintf("th-p2-%02d", i), "", ts)
		if _, _, err := EnqueueBatchNoWake(vaultDir, []Event{ev}, ts); err != nil {
			t.Fatal(err)
		}
	}
	p1View := makeUnifiedWatchEvent("github", "work", "p1-review", "pr-1", "", base.Add(1*time.Second))
	p1View.Metadata["view"] = "poll_reviews"
	p1CI := makeUnifiedWatchEvent("github", "work", "p1-ci", "pr-2", "ci_failure", base.Add(2*time.Second))
	p1Action := makeUnifiedWatchEvent("gmail", "work", "p1-act", "th-act", "action_cue", base.Add(3*time.Second))
	p0Sec := makeUnifiedWatchEvent("gmail", "primary", "p0-sec", "th-sec", "security_alert", base.Add(1*time.Second))
	p0Wait := makeUnifiedWatchEvent("gchat", "work", "p0-wait", "sp-wait", "waiting_on_reply", base.Add(2*time.Second))
	if _, _, err := EnqueueBatchNoWake(vaultDir, []Event{p1View, p1CI, p1Action, p0Sec, p0Wait}, base.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}

	batches, _, err := LeaseNextBatches(vaultDir, base.Add(30*time.Minute), DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 25 {
		t.Fatalf("expected 1 batch of 25 events, got batches=%d len=%d err=%v", len(batches), len(batches[0].Events), err)
	}
	// First 2 events must be P0, next 3 must be P1, and oldest 3 P2 (p2-01, p2-02, p2-03) must spill!
	inBatch := make(map[string]bool)
	for i, ev := range batches[0].Events {
		inBatch[ev.Metadata["item_id"]] = true
		if i < 2 && watchEventPriorityRank(ev) != 0 {
			t.Fatalf("expected index %d to be P0, got %s (%v)", i, ev.Metadata["item_id"], ev.Metadata["signal_flags"])
		}
		if i >= 2 && i < 5 && watchEventPriorityRank(ev) != 1 {
			t.Fatalf("expected index %d to be P1, got %s (%v)", i, ev.Metadata["item_id"], ev.Metadata)
		}
	}
	for _, spilled := range []string{"p2-01", "p2-02", "p2-03"} {
		if inBatch[spilled] {
			t.Fatalf("expected oldest P2 item %s to spill to overflow batch", spilled)
		}
	}

	// Mixed-cap isolation: mark one pending item with split_batch_cap=1; it must lease alone before fresh cap=0 items.
	vault2 := t.TempDir()
	splitEv := makeUnifiedWatchEvent("gmail", "primary", "split-1", "th-split-1", "", base)
	splitEv.Metadata["split_batch_cap"] = "1"
	fresh1 := makeUnifiedWatchEvent("gmail", "primary", "fresh-1", "th-fresh-1", "security_alert", base.Add(time.Minute))
	fresh2 := makeUnifiedWatchEvent("gmail", "primary", "fresh-2", "th-fresh-2", "security_alert", base.Add(2*time.Minute))
	if _, _, err := EnqueueBatchNoWake(vault2, []Event{fresh1, fresh2, splitEv}, base.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	mb, _, err := LeaseNextBatches(vault2, base.Add(3*time.Minute), DefaultLeaseTTL)
	if err != nil || len(mb) != 1 || len(mb[0].Events) != 1 || mb[0].Events[0].Metadata["item_id"] != "split-1" {
		t.Fatalf("expected split_batch_cap=1 event leased solo before fresh events, got %+v (err=%v)", mb, err)
	}
}

func runBinarySplit25ThreadSimulation(t *testing.T, useReapPath bool) {
	t.Helper()
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	// 25 unique threads: thread-01 is toxic and has 2 coalesced events; threads 02..25 are healthy.
	var evs []Event
	evs = append(evs,
		makeUnifiedWatchEvent("github", "work", "toxic-a", "thread-01", "security_alert", now),
		makeUnifiedWatchEvent("github", "work", "toxic-b", "thread-01", "security_alert", now),
	)
	for i := 2; i <= 25; i++ {
		evs = append(evs, makeUnifiedWatchEvent("gmail", "primary", fmt.Sprintf("ok-%02d", i), fmt.Sprintf("thread-%02d", i), "", now))
	}
	if _, _, err := EnqueueBatchNoWake(vaultDir, evs, now); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}

	seenCaps := make(map[int]bool)
	completedHealthy := make(map[string]bool)
	droppedIDs := make(map[string]bool)
	cur := now.Add(time.Second)

	for iter := 0; iter < 60; iter++ {
		batches, reapedDropped, _, err := LeaseNextBatchesWithReaped(vaultDir, cur, DefaultLeaseTTL)
		if err != nil {
			t.Fatalf("iter %d LeaseNextBatchesWithReaped: %v", iter, err)
		}
		for _, d := range reapedDropped {
			droppedIDs[d.Metadata["item_id"]] = true
		}
		if len(batches) == 0 {
			// Check if any pending or leased events remain.
			rem, _ := List(vaultDir, "", false, 0)
			if len(rem) == 0 {
				break
			}
			cur = cur.Add(15 * time.Minute)
			continue
		}
		b := batches[0]
		uniqueT := make(map[string]bool)
		hasToxic := false
		for _, ev := range b.Events {
			uniqueT[watcherThreadRef(ev)] = true
			if ev.Metadata["thread_key"] == "thread-01" {
				hasToxic = true
			}
		}
		seenCaps[len(uniqueT)] = true

		convID := fmt.Sprintf("00000000-0000-4000-8000-%012d", iter+1)
		if err := BindBatchConversation(vaultDir, b.EventIDs(), convID, cur, DefaultLeaseTTL); err != nil {
			t.Fatalf("BindBatchConversation: %v", err)
		}

		if !hasToxic {
			// Healthy batch succeeds cleanly and acks all items.
			if _, err := AckWatcherEvents(vaultDir, convID, nil, cur.Add(10*time.Second)); err != nil {
				t.Fatalf("AckWatcherEvents healthy: %v", err)
			}
			comp, req, drp, err := FinalizeByConversation(vaultDir, convID, cur.Add(15*time.Second))
			if err != nil || len(req) != 0 || len(drp) != 0 {
				t.Fatalf("healthy batch finalize: comp=%d req=%d drp=%d err=%v", len(comp), len(req), len(drp), err)
			}
			for _, ev := range comp {
				if ev.AttemptCount != 0 {
					t.Fatalf("healthy sibling %s burned AttemptCount=%d", ev.Metadata["item_id"], ev.AttemptCount)
				}
				completedHealthy[ev.Metadata["item_id"]] = true
			}
			cur = cur.Add(30 * time.Second)
			continue
		}

		// Toxic batch fails without acking any item.
		if useReapPath {
			// Worker crashes without calling Stop; advance past 5m lease_ttl so the next loop iteration
			// reaps this lease AND processes any newly leased batch without dropping it.
			cur = cur.Add(6 * time.Minute)
		} else {
			_, _, drp, err := FinalizeByConversation(vaultDir, convID, cur.Add(10*time.Second))
			if err != nil {
				t.Fatalf("FinalizeByConversation toxic: %v", err)
			}
			for _, d := range drp {
				droppedIDs[d.Metadata["item_id"]] = true
			}
			cur = cur.Add(15 * time.Minute)
		}
	}

	if len(completedHealthy) != 24 {
		t.Fatalf("useReap=%v: expected all 24 healthy siblings completed, got %d (dropped=%v)", useReapPath, len(completedHealthy), droppedIDs)
	}
	if len(droppedIDs) != 2 || !droppedIDs["toxic-a"] || !droppedIDs["toxic-b"] {
		t.Fatalf("useReap=%v: expected ONLY toxic-a & toxic-b dead-lettered, got %v", useReapPath, droppedIDs)
	}
	for _, wantSize := range []int{25, 13, 7, 4, 2, 1} {
		if !seenCaps[wantSize] {
			t.Fatalf("useReap=%v: expected binary-split batch size %d to occur; seen=%v", useReapPath, wantSize, seenCaps)
		}
	}
}

func TestBinarySplitPoisonIsolationDualPathStopAndReap(t *testing.T) {
	t.Run("StopPath_FinalizeByConversation", func(t *testing.T) {
		runBinarySplit25ThreadSimulation(t, false)
	})
	t.Run("ReapPath_LeaseNextBatchesWithReaped", func(t *testing.T) {
		runBinarySplit25ThreadSimulation(t, true)
	})
}

func TestTimeoutPartialAckNonPoisonHalving(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	var evs []Event
	for i := 1; i <= 6; i++ {
		evs = append(evs, makeUnifiedWatchEvent("gmail", "primary", fmt.Sprintf("m-%d", i), fmt.Sprintf("th-%d", i), "", now))
	}
	if _, _, err := EnqueueBatchNoWake(vaultDir, evs, now); err != nil {
		t.Fatal(err)
	}
	batches, _, _, err := LeaseNextBatchesWithReaped(vaultDir, now, DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("lease: %v", err)
	}
	convID := "33333333-3333-4333-8333-333333333333"
	if err := BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, DefaultLeaseTTL); err != nil {
		t.Fatal(err)
	}
	// Worker acks 2 of 6 items, then hits max_runtime (10m) while lease was renewed.
	if _, err := AckWatcherEvents(vaultDir, convID, []string{"gmail:primary:m-1", "gmail:primary:m-2"}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, _ = TryRenewLeaseByConversation(vaultDir, convID, now.Add(8*time.Minute), DefaultLeaseTTL)

	// Reap at +11m -> triggers max_runtime with ackedCount=2 and T=4 remaining un-acked threads.
	_, dropped, reaped, err := LeaseNextBatchesWithReaped(vaultDir, now.Add(11*time.Minute), DefaultLeaseTTL)
	if err != nil || len(dropped) != 0 || len(reaped) != 6 {
		t.Fatalf("reap max_runtime: dropped=%d reaped=%d err=%v", len(dropped), len(reaped), err)
	}
	pending, err := List(vaultDir, string(StatusPending), false, 0)
	if err != nil || len(pending) != 4 {
		t.Fatalf("expected 4 remaining pending events, got %d (%v)", len(pending), err)
	}
	for _, ev := range pending {
		if ev.Metadata["split_batch_cap"] != "2" || ev.Metadata["timeout_splits"] != "1" {
			t.Fatalf("expected split_batch_cap=2 & timeout_splits=1, got %+v", ev.Metadata)
		}
		if ev.Metadata["batch_crash_count"] != "" || ev.AttemptCount != 0 {
			t.Fatalf("timeout partial-ack must NOT burn batch_crash_count or AttemptCount, got crash=%q attempts=%d", ev.Metadata["batch_crash_count"], ev.AttemptCount)
		}
	}
}

func TestFourStateWatcherAckDeferFailAndSummaryStats(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

	evAck := makeUnifiedWatchEvent("github", "work", "pr-42", "42", "", now)
	evDefer := makeUnifiedWatchEvent("jira", "work", "iss-42", "42", "", now)
	evFail := makeUnifiedWatchEvent("gmail", "primary", "msg-99", "th-99", "", now)
	evFail.MaxAttempts = 2
	evOldDefer := makeUnifiedWatchEvent("gmail", "primary", "msg-old", "th-old", "", now)

	stored, _, err := EnqueueBatchNoWake(vaultDir, []Event{evAck, evDefer, evFail, evOldDefer}, now)
	if err != nil || len(stored) != 4 {
		t.Fatalf("EnqueueBatchNoWake: len=%d err=%v", len(stored), err)
	}
	batches, _, err := LeaseNextBatches(vaultDir, now.Add(time.Second), DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 4 {
		t.Fatalf("LeaseNextBatches: %+v (%v)", batches, err)
	}
	convID := "44444444-4444-4444-8444-444444444444"
	if err := BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now.Add(2*time.Second), DefaultLeaseTTL); err != nil {
		t.Fatal(err)
	}

	// 1. Composite ack matches ONLY github:work:pr-42 (NOT jira:work:iss-42 despite shared thread "42").
	acked, err := AckWatcherEvents(vaultDir, convID, []string{"github:work:pr-42"}, now.Add(5*time.Second))
	if err != nil || acked != 1 {
		t.Fatalf("expected 1 acked via composite key, got %d (%v)", acked, err)
	}

	// 2. DeferWatcherEvents defers jira:work:iss-42 without incrementing AttemptCount.
	defN, defDropped, err := DeferWatcherEvents(vaultDir, convID, []string{"jira:work:iss-42"}, "rate limited upstream", 5*time.Minute, 24*time.Hour, now.Add(10*time.Second))
	if err != nil || defN != 1 || len(defDropped) != 0 {
		t.Fatalf("DeferWatcherEvents: n=%d dropped=%d err=%v", defN, len(defDropped), err)
	}
	defEv, err := Inspect(vaultDir, stored[1].ID)
	if err != nil || defEv.Status != StatusPending || defEv.AttemptCount != 0 {
		t.Fatalf("expected deferred event pending with AttemptCount=0, got %+v (%v)", defEv, err)
	}

	// 3. DeferWatcherEvents drops item older than maxAge.
	oldN, oldDropped, err := DeferWatcherEvents(vaultDir, convID, []string{"gmail:primary:msg-old"}, "still blocked", 5*time.Minute, 24*time.Hour, now.Add(25*time.Hour))
	if err != nil || oldN != 1 || len(oldDropped) != 1 || oldDropped[0].Status != StatusDropped {
		t.Fatalf("expected old defer dropped past maxAge, got n=%d dropped=%+v err=%v", oldN, oldDropped, err)
	}

	// 4. FailWatcherEvents increments AttemptCount ONLY on gmail:primary:msg-99 and dead-letters at MaxAttempts=2.
	failN1, failDrop1, err := FailWatcherEvents(vaultDir, convID, []string{"gmail:primary:msg-99"}, "corrupt payload", now.Add(15*time.Second))
	if err != nil || failN1 != 1 || len(failDrop1) != 0 {
		t.Fatalf("FailWatcherEvents 1: n=%d dropped=%d err=%v", failN1, len(failDrop1), err)
	}
	failEv1, _ := Inspect(vaultDir, stored[2].ID)
	if failEv1.AttemptCount != 1 || failEv1.Status != StatusPending {
		t.Fatalf("expected AttemptCount=1 StatusPending, got %+v", failEv1)
	}
	// Complete remaining acked item so scope unlocks, then re-lease msg-99 and fail it a 2nd time -> poisoned!
	_, _, _, _ = FinalizeByConversation(vaultDir, convID, now.Add(20*time.Second))
	// Advance past 5m defer of jira too; lease both, bind, fail msg-99 only.
	b2, _, err := LeaseNextBatches(vaultDir, now.Add(10*time.Minute), DefaultLeaseTTL)
	if err != nil || len(b2) != 1 {
		t.Fatalf("re-lease: %v", err)
	}
	conv2 := "55555555-5555-4555-8555-555555555555"
	_ = BindBatchConversation(vaultDir, b2[0].EventIDs(), conv2, now.Add(10*time.Minute), DefaultLeaseTTL)
	failN2, failDrop2, err := FailWatcherEvents(vaultDir, conv2, []string{stored[2].ID}, "still corrupt", now.Add(10*time.Minute+5*time.Second))
	if err != nil || failN2 != 1 || len(failDrop2) != 1 || failDrop2[0].Status != StatusDropped {
		t.Fatalf("expected msg-99 dead-lettered on 2nd FailWatcherEvents, got n=%d dropped=%+v err=%v", failN2, failDrop2, err)
	}
	// Verify sibling jira:work:iss-42 was NOT touched by FailWatcherEvents (still leased to conv2 with AttemptCount=0).
	sibEv, _ := Inspect(vaultDir, stored[1].ID)
	if sibEv.Status != StatusLeased || sibEv.AttemptCount != 0 {
		t.Fatalf("expected sibling unaffected by FailWatcherEvents, got %+v", sibEv)
	}

	// 5. SummaryStats tracks PendingWatcherCount, OldestWatcherPendingCreatedAt, QuotaDeferredCount, DesktopDeferredCount, WatcherDropped24h.
	statsVault := t.TempDir()
	tOld := now.Add(-2 * time.Hour)
	tNew := now.Add(-10 * time.Minute)
	eDesktop := makeUnifiedWatchEvent("gchat", "work", "d-1", "sp-1", "", tOld)
	eQuota := makeUnifiedWatchEvent("gmail", "primary", "q-1", "th-q1", "", tNew)
	s2, _, _ := EnqueueBatchNoWake(statsVault, []Event{eDesktop}, tOld)
	s3, _, _ := EnqueueBatchNoWake(statsVault, []Event{eQuota}, tNew)
	_, _ = DeferBatchWithDelay(statsVault, []string{s2[0].ID}, "desktop credential scope unavailable", time.Hour, false, 0, now)
	_, _ = DeferBatchOnSpawnError(statsVault, []string{s3[0].ID}, "quota circuit breaker is OPEN", true, now)
	// Also drop one watcher event to verify WatcherDropped24h.
	eDrop := makeUnifiedWatchEvent("gmail", "primary", "dr-1", "th-dr1", "", tNew)
	s4, _, _ := EnqueueBatchNoWake(statsVault, []Event{eDrop}, tNew)
	_, _ = Drop(statsVault, s4[0].ID, "dropped test", now.Add(-time.Minute))

	st := GetSummaryStats(statsVault, now)
	if st.PendingWatcherCount != 2 || st.DesktopDeferredCount != 1 || st.QuotaDeferredCount != 1 || st.WatcherDropped24h != 1 {
		t.Fatalf("unexpected SummaryStats: %+v", st)
	}
	// OldestWatcherPendingCreatedAt must skip the desktop-deferred event (tOld) and report tNew!
	if st.OldestWatcherPendingCreatedAt != tNew.UTC().Format(time.RFC3339) {
		t.Fatalf("expected OldestWatcherPendingCreatedAt=%s (excluding desktop-deferred), got %q", tNew.UTC().Format(time.RFC3339), st.OldestWatcherPendingCreatedAt)
	}
}

func TestFormatBatchPromptD1AndExplicitAckGuidance(t *testing.T) {
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

	// 1. Multi-thread strict_quarantine batch (2 distinct threads):
	//    must NOT instruct `hq watch ack --all` or `(and optional hq offer stage)`.
	ev1 := makeUnifiedWatchEvent("gmail", "work", "msg-1", "th-1", "", now)
	ev1.ScopeKey = "watch:quarantined:gmail:work"
	ev2 := makeUnifiedWatchEvent("gmail", "work", "msg-2", "th-2", "", now)
	ev2.ScopeKey = "watch:quarantined:gmail:work"

	multiPrompt := formatBatchPrompt([]Event{ev1, ev2})
	if strings.Contains(multiPrompt, "hq watch ack --all") {
		t.Fatalf("multi-thread formatBatchPrompt must not instruct forbidden `hq watch ack --all`, got:\n%s", multiPrompt)
	}
	if strings.Contains(multiPrompt, "(and optional `hq offer stage`)") {
		t.Fatalf("multi-thread formatBatchPrompt must not instruct multi-thread `hq offer stage`, got:\n%s", multiPrompt)
	}
	if !strings.Contains(multiPrompt, "disabled on multi-thread batches per D1=1A") {
		t.Fatalf("expected D1=1A single-thread-only offer note in multi-thread prompt, got:\n%s", multiPrompt)
	}
	if !strings.Contains(multiPrompt, "hq watch ack --item=<conn>:<acct>:<id>") {
		t.Fatalf("expected explicit per-item ack guidance in multi-thread prompt, got:\n%s", multiPrompt)
	}

	// 2. Single-thread coalesced batch (2 events on 1 thread):
	//    mentions single-thread-only `hq offer stage` (D1=1A) and still instructs explicit per-item ack (never `--all`).
	ev1b := makeUnifiedWatchEvent("gmail", "work", "msg-1b", "th-1", "", now)
	ev1b.ScopeKey = "watch:quarantined:gmail:work"
	singleThreadPrompt := formatBatchPrompt([]Event{ev1, ev1b})
	if strings.Contains(singleThreadPrompt, "hq watch ack --all") {
		t.Fatalf("single-thread multi-item formatBatchPrompt must not instruct forbidden `hq watch ack --all`, got:\n%s", singleThreadPrompt)
	}
	if !strings.Contains(singleThreadPrompt, "permitted only on single-thread batches per D1=1A") {
		t.Fatalf("expected single-thread D1=1A offer note in single-thread prompt, got:\n%s", singleThreadPrompt)
	}
}

func TestEventMatchesWatcherKeyCaseInsensitiveConnAcct(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 16, 30, 0, 0, time.UTC)

	evAck := makeUnifiedWatchEvent("gmail", "Work", "Msg-AbC", "Th-100", "", now)
	evDefer := makeUnifiedWatchEvent("gmail", "Work", "Msg-DeF", "Th-200", "", now)
	evFail := makeUnifiedWatchEvent("github", "Work", "PR-9", "org/repo#9", "", now)
	evFail.MaxAttempts = 2

	if _, _, err := EnqueueBatchNoWake(vaultDir, []Event{evAck, evDefer, evFail}, now); err != nil {
		t.Fatal(err)
	}
	batches, _, err := LeaseNextBatches(vaultDir, now.Add(time.Second), DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 3 {
		t.Fatalf("LeaseNextBatches: %+v (%v)", batches, err)
	}
	convID := "66666666-6666-4666-8666-666666666666"
	if err := BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now.Add(2*time.Second), DefaultLeaseTTL); err != nil {
		t.Fatal(err)
	}

	// Wrong item suffix case must NOT match Msg-AbC.
	if n, err := AckWatcherEvents(vaultDir, convID, []string{"Gmail:Work:msg-abc"}, now.Add(3*time.Second)); err != nil || n != 0 {
		t.Fatalf("expected wrong item-suffix case to match 0, got n=%d err=%v", n, err)
	}
	// Wrong connector prefix must NOT match Msg-AbC.
	if n, err := AckWatcherEvents(vaultDir, convID, []string{"Jira:Work:Msg-AbC"}, now.Add(3*time.Second)); err != nil || n != 0 {
		t.Fatalf("expected wrong connector prefix to match 0, got n=%d err=%v", n, err)
	}
	// Mixed-case <conn>:<acct> prefix MUST match Msg-AbC cleanly on Ack, Defer, and Fail.
	if n, err := AckWatcherEvents(vaultDir, convID, []string{"Gmail:Work:Msg-AbC"}, now.Add(4*time.Second)); err != nil || n != 1 {
		t.Fatalf("expected case-insensitive <conn>:<acct> ack match=1, got n=%d err=%v", n, err)
	}
	if n, drp, err := DeferWatcherEvents(vaultDir, convID, []string{"GMAIL:WORK:Th-200"}, "retry later", 5*time.Minute, 24*time.Hour, now.Add(5*time.Second)); err != nil || n != 1 || len(drp) != 0 {
		t.Fatalf("expected case-insensitive <conn>:<acct> defer match=1, got n=%d drp=%d err=%v", n, len(drp), err)
	}
	if n, drp, err := FailWatcherEvents(vaultDir, convID, []string{"GitHub:Work:PR-9"}, "bad payload", now.Add(6*time.Second)); err != nil || n != 1 || len(drp) != 0 {
		t.Fatalf("expected case-insensitive <conn>:<acct> fail match=1, got n=%d drp=%d err=%v", n, len(drp), err)
	}
}

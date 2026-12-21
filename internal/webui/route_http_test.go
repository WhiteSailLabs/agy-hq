package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func TestRFC0040_RouteEndpointSecurityAndLifecycle(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	const csrf = "test-csrf-route-token"

	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "payments-fix",
		Title:          "[Task:payments] Fix checkout retry",
		Kind:           "task",
		Scope:          "payments",
		ConversationID: "conv-pay-1",
		Status:         "active",
		CreatedAt:      now.Add(-2 * time.Hour).Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "other-task",
		Title:          "[Task:other] Other work",
		Kind:           "task",
		Scope:          "other",
		ConversationID: "conv-other-1",
		Status:         "active",
		CreatedAt:      now.Add(-2 * time.Hour).Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	anchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-hostile")
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "reader-hostile",
		Title:          "[Task:prepared] Review hostile",
		Kind:           "task",
		Scope:          "prepared",
		ConversationID: "conv-reader-hostile",
		Status:         "active",
		ReaderFor:      anchor,
		CreatedAt:      now.Add(-1 * time.Hour).Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    "conv-reader-hostile",
		Source:    "watch_read",
		Connector: "gmail",
		Account:   "work",
		ItemKeys:  []string{"gmail:thread:thr-hostile"},
	})

	// Hostile tainted item carrying distinct canary strings in every attacker-influenced field (RT-1).
	hostile, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:               "it-hostile",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		PrepCompleted:    true,
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "thr-hostile",
		Title:            "CANARY_TITLE_INJECT",
		Summary:          "CANARY_SUMMARY_INJECT",
		InShort:          "CANARY_INSHORT_INJECT",
		PrepSummary:      "CANARY_PREP_INJECT",
		WhyNow:           "CANARY_WHYNOW_INJECT",
		BodyMarkdown:     "CANARY_BODY_INJECT",
		Scope:            "CANARY_SCOPE",
		EntityKey:        "CANARY_ENTITY",
		IncidentKey:      "CANARY_INCIDENT",
		SuggestedSlug:    "CANARY_SLUG",
		SourceEventAt:    now.Format(time.RFC3339),
		ConnectorAnchors: []string{"change:github:acme/repo#77"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Untainted legacy item (EmitterClass == "") must fail-closed to "auto" -> require popover_note (F2/F16).
	legacy, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:           "it-legacy-auto",
		Tier:         outbox.TierInterrupt,
		Tainted:      false,
		EmitterClass: "auto",
		Title:        "Auto emitter note",
		Summary:      "CANARY_AUTO_SUMMARY",
		Force:        true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Untainted daemon item -> direct allowed.
	daemonItem, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:           "it-daemon",
		Tier:         outbox.TierInterrupt,
		Tainted:      false,
		EmitterClass: "daemon",
		SourceConvID: "conv-other-1", // self-source untainted -> blocked for other-task (F3)
		Title:        "Trusted daemon check",
		Summary:      "Build finished green on payments-fix",
		EntityKey:    "payments-fix",
		Force:        true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Item with live pending proposal -> blocked 409 has_pending_proposals (F12).
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "messaging",
		Summary:    "Send email",
		Command:    "true",
	})
	if err != nil {
		t.Fatal(err)
	}
	withProp, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "it-with-prop",
		Tier:        outbox.TierInterrupt,
		Tainted:     false,
		Title:       "Has pending draft",
		ProposalIDs: []string{prop.ID},
		Force:       true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	registerPreparedRoutes(mux, vaultDir, csrf)
	registerNeedsMeRouteEndpoints(mux, vaultDir, csrf)

	post := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}

	var delivered []struct {
		conv string
		text string
		opts kernel.DeliverMessageOptions
	}
	var deliverErr error
	var beforeDeliver func()
	prevDeliv := routeMessageDeliverer
	defer func() { routeMessageDeliverer = prevDeliv }()
	routeMessageDeliverer = func(_, sessionID, _, text string, opts kernel.DeliverMessageOptions) (string, error) {
		if beforeDeliver != nil {
			beforeDeliver()
		}
		delivered = append(delivered, struct {
			conv string
			text string
			opts kernel.DeliverMessageOptions
		}{conv: sessionID, text: text, opts: opts})
		return "ok", deliverErr
	}

	// 1. Pending proposal -> 409 has_pending_proposals (F12).
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": withProp.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix", "note": "hi",
	}); rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "has_pending_proposals") {
		t.Fatalf("expected 409 has_pending_proposals, got %d %s", rr.Code, rr.Body.String())
	}

	// 2. Stale itemRevision -> 409 stale_route.
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": hostile.ID, "itemRevision": 99, "verb": "route_to_task", "taskSlug": "payments-fix", "note": "hi",
	}); rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "stale_route") {
		t.Fatalf("expected 409 stale_route, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. Tainted -> untainted without note -> 422 note_required (RT-1).
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": hostile.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix", "note": "   \x00\x1f  ",
	}); rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "note_required") {
		t.Fatalf("expected 422 note_required for blank tainted note, got %d %s", rr.Code, rr.Body.String())
	}

	// 4. Auto emitter -> untainted without note -> 422 note_required (F2).
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": legacy.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix",
	}); rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "note_required") {
		t.Fatalf("expected 422 note_required for auto emitter, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. Untainted -> tainted reader rejected (409 stale_route).
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": daemonItem.ID, "itemRevision": 1, "verb": "route_pick", "taskSlug": "reader-hostile",
	}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 when routing untainted item to tainted reader, got %d %s", rr.Code, rr.Body.String())
	}

	// 6. Untainted self-source task rejected (F3).
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": daemonItem.ID, "itemRevision": 1, "verb": "route_pick", "taskSlug": "other-task",
	}); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 when routing untainted item back to self SourceConvID, got %d %s", rr.Code, rr.Body.String())
	}

	// 7. Ambiguous delivery -> 503 unknown_delivery, retry without forceResend -> 409 unknown_delivery.
	deliverErr = kernel.ErrDeliveryAmbiguous
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": hostile.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix", "note": "Check retry timeout on PR 77",
	}); rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "unknown_delivery") {
		t.Fatalf("expected 503 unknown_delivery, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": hostile.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix", "note": "Check retry timeout on PR 77",
	}); rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "unknown_delivery") {
		t.Fatalf("expected 409 unknown_delivery without forceResend, got %d %s", rr.Code, rr.Body.String())
	}

	// 8. ForceResend succeeds; envelope contains ZERO attacker canary bytes (RT-1) and pins thread anchor;
	//    Strictly WhenIdle deliveryStrategy enforced; subsequent retry returns 200 alreadyRouted.
	deliverErr = nil
	delivered = nil
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": hostile.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix",
		"note": "Check retry timeout\ton PR 77", "forceResend": true,
	}); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"pinned":true`) || !strings.Contains(rr.Body.String(), `"cardKept":false`) {
		t.Fatalf("expected 200 routed+pinned, got %d %s", rr.Code, rr.Body.String())
	}
	if len(delivered) != 1 {
		t.Fatalf("expected 1 delivery, got %d", len(delivered))
	}
	d0 := delivered[0]
	if d0.conv != "conv-pay-1" || d0.opts.DeliveryStrategy != kernel.LSDeliveryStrategyWhenIdle || !d0.opts.StrictDeliveryStrategy {
		t.Fatalf("unexpected delivery options: %+v", d0)
	}
	if !strings.Contains(d0.text, "Check retry timeout on PR 77") {
		t.Fatalf("expected sanitized owner note in envelope, got %q", d0.text)
	}
	if strings.Contains(d0.text, "CANARY_") || strings.Contains(d0.text, "thr-hostile") || strings.Contains(d0.text, "it-hostile") {
		t.Fatalf("RT-1 leak: tainted field leaked into popover_note envelope: %q", d0.text)
	}
	tl, err := kernel.LoadTaskLinks(vaultDir)
	if err != nil || tl.Pins[anchor].TaskSlug != "payments-fix" {
		t.Fatalf("expected pin %s -> payments-fix, got %+v err=%v", anchor, tl.Pins, err)
	}
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": hostile.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix", "note": "dup",
	}); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"alreadyRouted":true`) {
		t.Fatalf("expected 200 alreadyRouted, got %d %s", rr.Code, rr.Body.String())
	}

	// 9. Auto emitter does NOT upsert a pin (F2/4-guard pin rule).
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": legacy.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix", "note": "owner note for auto",
	}); rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), `"pinned":true`) {
		t.Fatalf("expected 200 pinned=false for auto emitter, got %d %s", rr.Code, rr.Body.String())
	}

	// 10. Revision bump mid-delivery -> cardKept=true (RT-7 / F4).
	beforeDeliver = func() {
		_, _, _ = outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:        daemonItem.ID,
			Tier:      outbox.TierInterrupt,
			Title:     "Trusted daemon check (updated)",
			Summary:   "New commit arrived",
			EntityKey: "payments-fix",
			Force:     true,
		}, outbox.AddOptions{UpdateExisting: true, UpdateSummary: "new commit"}, now.Add(time.Minute))
	}
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": daemonItem.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "payments-fix",
	}); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"cardKept":true`) {
		t.Fatalf("RT-7: expected cardKept=true when revision bumped mid-delivery, got %d %s", rr.Code, rr.Body.String())
	}
	beforeDeliver = nil

	// 11. Fresh staged thread -> direct wake-up to qualifying same-thread reader (opaque ID only, updates readerSeen, no pin).
	freshTainted, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "it-fresh-reader",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-hostile",
		Title:         "CANARY_READER_TITLE",
		SourceEventAt: now.Format(time.RFC3339),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, sErr := watcher.SaveStagedThread(vaultDir, "gmail", "work", "thr-hostile", connector.QuarantinedThread{
		Connector:  "gmail",
		Account:    "work",
		ThreadKey:  "thr-hostile",
		HeadItemID: "msg-1",
		Messages: []connector.QuarantinedMessage{{
			ItemID:    "msg-1",
			Sender:    "alice@example.com",
			Timestamp: now.Format(time.RFC3339),
			Body:      "Hello",
		}},
	}, now.Add(time.Second), now.Add(time.Second), "test"); sErr != nil {
		t.Fatal(sErr)
	}
	delivered = nil
	if rr := post("/api/needs-me/route", map[string]interface{}{
		"id": freshTainted.ID, "itemRevision": 1, "verb": "route_to_task", "taskSlug": "reader-hostile",
	}); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"mode":"direct"`) {
		t.Fatalf("expected 200 direct reader wake-up, got %d %s", rr.Code, rr.Body.String())
	}
	if len(delivered) != 1 || !strings.Contains(delivered[0].text, "hq watch read --outbox-id=it-fresh-reader") || strings.Contains(delivered[0].text, "CANARY_READER_TITLE") {
		t.Fatalf("unexpected reader direct envelope: %+v", delivered)
	}
	tl2, _ := kernel.LoadTaskLinks(vaultDir)
	if tl2.ReaderSeen["conv-reader-hostile|it-fresh-reader"].LastSeenRev != 1 {
		t.Fatalf("expected readerSeen=1 after direct reader route, got %+v", tl2.ReaderSeen)
	}

	// 12. POST /api/prepared/open-thread returns 503 reader_unavailable with single-use --reader-token when LS is offline (F17).
	offlineItem, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "it-offline",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-offline-unique",
		Title:         "Offline thread",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	prevSpawner := preparedThreadSpawner
	defer func() { preparedThreadSpawner = prevSpawner }()
	preparedThreadSpawner = func(_, _, _, _ string, requireLS bool, _ func(string)) (string, error) {
		if !requireLS {
			t.Fatalf("expected requireLS=true for tainted open-thread")
		}
		return "", kernel.ErrLSUnavailable
	}
	rr503 := post("/api/prepared/open-thread", map[string]interface{}{"id": offlineItem.ID})
	if rr503.Code != http.StatusServiceUnavailable || !strings.Contains(rr503.Body.String(), `"code":"reader_unavailable"`) || !strings.Contains(rr503.Body.String(), "--reader-token=rtk_") {
		t.Fatalf("expected 503 reader_unavailable with minted reader token, got %d %s", rr503.Code, rr503.Body.String())
	}

	// 13. RT-8: UI console.html uses honest "Reopen card (message stays sent)" toast label, never "Undo", for routing.
	if !strings.Contains(consoleHTML, "Reopen card (message stays sent)") {
		t.Fatalf("RT-8: expected honest 'Reopen card (message stays sent)' toast label in console.html")
	}
	if !strings.Contains(consoleHTML, "Only your note + checked whitelisted refs are sent") {
		t.Fatalf("expected popover_note disclosure in console.html")
	}

	// 14. Phase C: unlink/relink and LATER-only file-rule / unfile-rule endpoints.
	if rr := post("/api/needs-me/unlink", map[string]interface{}{"anchor": anchor, "taskSlug": "payments-fix"}); rr.Code != http.StatusOK {
		t.Fatalf("unlink failed: %d %s", rr.Code, rr.Body.String())
	}
	tl3, _ := kernel.LoadTaskLinks(vaultDir)
	if _, pinned := tl3.Pins[anchor]; pinned {
		t.Fatalf("expected unlink to clear matching pin")
	}
	if _, sup := tl3.Suppress[anchor+"|payments-fix"]; !sup {
		t.Fatalf("expected unlink to record suppression")
	}
	if rr := post("/api/needs-me/relink", map[string]interface{}{"anchor": anchor, "taskSlug": "payments-fix"}); rr.Code != http.StatusOK {
		t.Fatalf("relink failed: %d %s", rr.Code, rr.Body.String())
	}
	tl4, _ := kernel.LoadTaskLinks(vaultDir)
	if _, sup := tl4.Suppress[anchor+"|payments-fix"]; sup {
		t.Fatalf("expected relink to remove suppression")
	}

	// DECIDE and Critical items must be rejected by file-rule.
	fyiAnchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-later-c")
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "it-later-c", Tier: outbox.TierBriefRollup, Tainted: true, EmitterClass: "tainted",
		PrepCompleted: true, BodyMarkdown: "Body", BriefRelPath: "it-later-c.html", InShort: "Short",
		Connector: "gmail", Account: "work", ThreadKey: "thr-later-c", Title: "Digest thread",
	}, now)
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "it-decide-c", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "gmail", Account: "work", ThreadKey: "thr-later-c", Title: "Urgent ask",
	}, now)
	if rr := post("/api/needs-me/file-rule", map[string]interface{}{
		"id": "it-decide-c", "anchor": fyiAnchor, "taskSlug": "payments-fix", "ttlDays": 7,
	}); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting file-rule on DECIDE item, got %d %s", rr.Code, rr.Body.String())
	}
	rrFR := post("/api/needs-me/file-rule", map[string]interface{}{
		"id": "it-later-c", "anchor": fyiAnchor, "taskSlug": "payments-fix", "ttlDays": 14,
	})
	if rrFR.Code != http.StatusOK || !strings.Contains(rrFR.Body.String(), `"taskSlug":"payments-fix"`) {
		t.Fatalf("expected 200 creating LATER file-rule, got %d %s", rrFR.Code, rrFR.Body.String())
	}
	if rr := post("/api/needs-me/unfile-rule", map[string]interface{}{"id": fyiAnchor}); rr.Code != http.StatusOK {
		t.Fatalf("unfile-rule failed: %d %s", rr.Code, rr.Body.String())
	}
	tl5, _ := kernel.LoadTaskLinks(vaultDir)
	if len(tl5.FiledRules) != 0 {
		t.Fatalf("expected FiledRules empty after unfile-rule, got %+v", tl5.FiledRules)
	}
}

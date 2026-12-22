package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestRFC0046StartTaskLinkCreationAndPostUnlinkRespawn(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)

	card, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:               "card-spawn-1",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		PrepCompleted:    true,
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        "th-spawn-1",
		Title:            "Investigate PROJ-101 failure",
		Summary:          "CI red on PROJ-101",
		SourceEventAt:    now.Add(-10 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:m101"},
	}, outbox.AddOptions{}, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("seed card: %v", err)
	}

	origSpawner := startTaskDefaultSpawner
	spawnSeq := 0
	startTaskDefaultSpawner = func(_ string, _ WorkspaceTaskSpawnRequest, onCreated func(string)) (string, error) {
		spawnSeq++
		cid := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee" + string(rune('0'+spawnSeq))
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

	postJSON := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. First Start task succeeds and creates active zero-prose spawned CardTaskLink.
	rr1 := postJSON("/api/prepared/start-task", `{"id":"card-spawn-1","itemRevision":1,"instruction":"Investigate PROJ-101"}`)
	if rr1.Code != http.StatusOK {
		t.Fatalf("first start-task failed: %d %s", rr1.Code, rr1.Body.String())
	}
	var resp1 struct {
		OK       bool   `json:"ok"`
		TaskSlug string `json:"taskSlug"`
	}
	if err := json.Unmarshal(rr1.Body.Bytes(), &resp1); err != nil || !resp1.OK || resp1.TaskSlug == "" {
		t.Fatalf("unexpected start-task response: %s", rr1.Body.String())
	}

	tl, err := kernel.LoadTaskLinks(vaultDir)
	if err != nil {
		t.Fatalf("LoadTaskLinks: %v", err)
	}
	ln, ok := tl.FindCardTaskLink(card.ID, resp1.TaskSlug)
	if !ok || ln.Relation != kernel.LinkRelationSpawned || ln.State != kernel.LinkStateActive || ln.CardKind != "ask" {
		t.Fatalf("expected active spawned ask link, got ok=%v %+v", ok, ln)
	}
	if ln.CardContentAt != outbox.InboundContentAt(card) {
		t.Fatalf("expected CardContentAt=%q, got %q", outbox.InboundContentAt(card), ln.CardContentAt)
	}

	// 2. Duplicate Start task without allowAnother still returns 409 already_started while link is active.
	rrDup := postJSON("/api/prepared/start-task", `{"id":"card-spawn-1","itemRevision":1,"instruction":"Investigate PROJ-101"}`)
	if rrDup.Code != http.StatusConflict || !strings.Contains(rrDup.Body.String(), "already_started") {
		t.Fatalf("expected 409 already_started while active, got %d %s", rrDup.Code, rrDup.Body.String())
	}

	// 3. Unlink tombstones (card-spawn-1, resp1.TaskSlug) while task stays live with sticky SourceCardID.
	if changed, err := kernel.UnlinkCardTask(vaultDir, card.ID, resp1.TaskSlug, now); err != nil || !changed {
		t.Fatalf("UnlinkCardTask failed: changed=%v err=%v", changed, err)
	}

	// 4. Re-clicking Start task (allowAnother=false) MUST succeed after unlink tombstone!
	rr2 := postJSON("/api/prepared/start-task", `{"id":"card-spawn-1","itemRevision":1,"instruction":"Retry PROJ-101 check"}`)
	if rr2.Code != http.StatusOK {
		t.Fatalf("expected post-unlink start-task to succeed, got %d %s", rr2.Code, rr2.Body.String())
	}
	var resp2 struct {
		OK       bool   `json:"ok"`
		TaskSlug string `json:"taskSlug"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &resp2); err != nil || !resp2.OK || resp2.TaskSlug == "" || resp2.TaskSlug == resp1.TaskSlug {
		t.Fatalf("unexpected second start-task response: %s", rr2.Body.String())
	}
	tl2, _ := kernel.LoadTaskLinks(vaultDir)
	ln2, ok2 := tl2.FindCardTaskLink(card.ID, resp2.TaskSlug)
	if !ok2 || ln2.Relation != kernel.LinkRelationSpawned || ln2.State != kernel.LinkStateActive {
		t.Fatalf("expected second active spawned link, got ok=%v %+v", ok2, ln2)
	}
}

func TestRFC0046RouteCreatesLinkAndPreservesSpawnedOnSendUpdate(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	// Existing unrelated task for N:1 routing.
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "existing-work",
		Title:          "[Task:core] Existing work",
		Kind:           "task",
		Scope:          "core",
		ConversationID: "conv-existing-1",
		Status:         "active",
		CreatedAt:      now.Add(-2 * time.Hour).Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask existing-work: %v", err)
	}

	// Seed card for N:1 route.
	n1Card, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:               "card-n1-route",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		PrepCompleted:    true,
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        "th-n1-route",
		Title:            "Heads up on PROJ-202",
		Summary:          "Fold into existing work",
		SourceEventAt:    now.Add(-20 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:m202"},
	}, outbox.AddOptions{}, now.Add(-20*time.Minute))
	if err != nil {
		t.Fatalf("seed n1Card: %v", err)
	}

	// Seed card for 1:1 spawned task + re-promoted Send update + same-rev Send note.
	spCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:               "card-1to1-spawn",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		PrepCompleted:    true,
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        "th-1to1-spawn",
		Title:            "Investigate PROJ-303",
		Summary:          "Initial alert",
		SourceEventAt:    now.Add(-30 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:m303-1"},
	}, outbox.AddOptions{}, now.Add(-30*time.Minute))
	if err != nil {
		t.Fatalf("seed spCard: %v", err)
	}

	origSpawner := startTaskDefaultSpawner
	startTaskDefaultSpawner = func(_ string, _ WorkspaceTaskSpawnRequest, onCreated func(string)) (string, error) {
		cid := "12345678-1234-1234-1234-1234567890ab"
		if onCreated != nil {
			onCreated(cid)
		}
		return cid, nil
	}
	t.Cleanup(func() { startTaskDefaultSpawner = origSpawner })

	origDeliverer := routeMessageDeliverer
	deliveredCount := 0
	routeMessageDeliverer = func(_, _, _, _ string, _ kernel.DeliverMessageOptions) (string, error) {
		deliveredCount++
		return "ok", nil
	}
	t.Cleanup(func() { routeMessageDeliverer = origDeliverer })

	h := NewHandler(vaultDir)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	csrf := extractCSRFFromHTML(t, getRec.Body.String())

	postJSON := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// A. N:1 Route to task closes card and persists zero-prose "routed" CardTaskLink.
	rrRoute := postJSON("/api/needs-me/route", `{"id":"card-n1-route","itemRevision":1,"taskSlug":"existing-work","verb":"route_to_task","note":"Please include PROJ-202"}`)
	if rrRoute.Code != http.StatusOK {
		t.Fatalf("N:1 route failed: %d %s", rrRoute.Code, rrRoute.Body.String())
	}
	gotN1, err := outbox.GetByID(vaultDir, n1Card.ID)
	if err != nil || gotN1.Status != outbox.StatusActedHandled || gotN1.DismissReason != "routed_to_task" {
		t.Fatalf("expected N:1 routed card closed as routed_to_task, got status=%q reason=%q err=%v", gotN1.Status, gotN1.DismissReason, err)
	}
	tlAfterN1, _ := kernel.LoadTaskLinks(vaultDir)
	lnN1, okN1 := tlAfterN1.FindCardTaskLink(n1Card.ID, "existing-work")
	if !okN1 || lnN1.Relation != kernel.LinkRelationRouted || lnN1.State != kernel.LinkStateSettled || lnN1.SettledBy != "routed_to_task" {
		t.Fatalf("expected settled routed CardTaskLink, got ok=%v %+v", okN1, lnN1)
	}

	// B. Start 1:1 spawned task on spCard.
	rrStart := postJSON("/api/prepared/start-task", `{"id":"card-1to1-spawn","itemRevision":1,"instruction":"Investigate PROJ-303"}`)
	if rrStart.Code != http.StatusOK {
		t.Fatalf("start-task failed: %d %s", rrStart.Code, rrStart.Body.String())
	}
	var startResp struct {
		TaskSlug string `json:"taskSlug"`
	}
	_ = json.Unmarshal(rrStart.Body.Bytes(), &startResp)
	if startResp.TaskSlug == "" {
		t.Fatalf("missing taskSlug: %s", rrStart.Body.String())
	}

	// Inbound follow-up bumps spCard Revision -> 2 and advances SourceEventAt.
	replyTime := now.Add(-2 * time.Minute)
	updatedSP, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        "th-1to1-spawn",
		Title:            "Investigate PROJ-303",
		Summary:          "New logs attached on PROJ-303",
		SourceEventAt:    replyTime.Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:m303-2"},
	}, outbox.AddOptions{UpdateExisting: true, UpdateSummary: "New logs attached"}, replyTime)
	if err != nil {
		t.Fatalf("inbound update failed: %v", err)
	}
	expectedWM := outbox.InboundContentAt(updatedSP)

	// Send update to the 1:1 spawned task -> MUST preserve Relation="spawned", State="active", bump CardContentAt, and keep card OPEN.
	rrUpd := postJSON("/api/needs-me/route", `{"id":"card-1to1-spawn","itemRevision":2,"taskSlug":"`+startResp.TaskSlug+`","verb":"route_to_task","note":"Check new logs on PROJ-303"}`)
	if rrUpd.Code != http.StatusOK {
		t.Fatalf("Send update failed: %d %s", rrUpd.Code, rrUpd.Body.String())
	}
	var updResp struct {
		OK             bool `json:"ok"`
		CardKept       bool `json:"cardKept"`
		SpawnedUpdated bool `json:"spawnedUpdated"`
	}
	if err := json.Unmarshal(rrUpd.Body.Bytes(), &updResp); err != nil || !updResp.OK || !updResp.CardKept || !updResp.SpawnedUpdated {
		t.Fatalf("expected spawnedUpdated=true & cardKept=true, got %s", rrUpd.Body.String())
	}
	gotSP, _ := outbox.GetByID(vaultDir, spCard.ID)
	if outbox.IsClosedStatus(gotSP.Status) {
		t.Fatalf("expected 1:1 spawned card to stay open after Send update, got status=%q", gotSP.Status)
	}
	tlAfterUpd, _ := kernel.LoadTaskLinks(vaultDir)
	lnSP, okSP := tlAfterUpd.FindCardTaskLink(spCard.ID, startResp.TaskSlug)
	if !okSP || lnSP.Relation != kernel.LinkRelationSpawned || lnSP.State != kernel.LinkStateActive || lnSP.CardContentAt != expectedWM {
		t.Fatalf("expected active spawned link with CardContentAt=%q, got ok=%v %+v", expectedWM, okSP, lnSP)
	}

	// C. Same-rev In Progress -> Send note with forceResend=true succeeds without alreadyRouted or closing card.
	beforeDeliver := deliveredCount
	rrNote := postJSON("/api/needs-me/route", `{"id":"card-1to1-spawn","itemRevision":2,"taskSlug":"`+startResp.TaskSlug+`","verb":"route_to_task","note":"Also check canary metrics","forceResend":true}`)
	if rrNote.Code != http.StatusOK {
		t.Fatalf("same-rev Send note failed: %d %s", rrNote.Code, rrNote.Body.String())
	}
	if deliveredCount != beforeDeliver+1 {
		t.Fatalf("expected forceResend=true to deliver note (count %d -> %d)", beforeDeliver, deliveredCount)
	}
	gotSP2, _ := outbox.GetByID(vaultDir, spCard.ID)
	if outbox.IsClosedStatus(gotSP2.Status) {
		t.Fatalf("expected 1:1 spawned card to stay open after Send note, got status=%q", gotSP2.Status)
	}
	tlAfterNote, _ := kernel.LoadTaskLinks(vaultDir)
	lnSP2, _ := tlAfterNote.FindCardTaskLink(spCard.ID, startResp.TaskSlug)
	if lnSP2.Relation != kernel.LinkRelationSpawned || lnSP2.State != kernel.LinkStateActive {
		t.Fatalf("expected Relation=spawned State=active preserved after Send note, got %+v", lnSP2)
	}

	// D. Routing to a quarantined Safe reader (dec.IsReader == true) MUST NOT create a Work-tab CardTaskLink.
	readerAnchor := taint.CanonicalThreadAnchor("mail", "work", "th-reader-only")
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "reader-proj-404",
		Title:          "[Task:prepared] Safe reader",
		Kind:           "task",
		Scope:          "prepared",
		ConversationID: "conv-reader-404",
		ReaderFor:      readerAnchor,
		Status:         "active",
		CreatedAt:      now.Add(-1 * time.Hour).Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask reader: %v", err)
	}
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    "conv-reader-404",
		Source:    "watch_read",
		Connector: "mail",
		Account:   "work",
		ItemKeys:  []string{"mail:thread:th-reader-only"},
	})
	readerCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:               "card-reader-only",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		PrepCompleted:    true,
		Connector:        "mail",
		Account:          "work",
		ThreadKey:        "th-reader-only",
		Title:            "Reader-only card",
		Summary:          "Inspect in quarantined reader",
		SourceEventAt:    now.Add(-10 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"mail:work:m404"},
	}, outbox.AddOptions{}, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("seed readerCard: %v", err)
	}
	rrReader := postJSON("/api/needs-me/route", `{"id":"card-reader-only","itemRevision":1,"taskSlug":"reader-proj-404","verb":"route_to_task","note":"Check latest reply"}`)
	if rrReader.Code != http.StatusOK {
		t.Fatalf("reader route failed: %d %s", rrReader.Code, rrReader.Body.String())
	}
	tlAfterReader, _ := kernel.LoadTaskLinks(vaultDir)
	if _, foundReaderLink := tlAfterReader.FindCardTaskLink(readerCard.ID, "reader-proj-404"); foundReaderLink {
		t.Fatalf("quarantined side-reader MUST NOT receive a Work-tab CardTaskLink")
	}
}

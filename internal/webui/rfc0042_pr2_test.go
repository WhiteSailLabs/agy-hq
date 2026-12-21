package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func TestRFC0042_PR2_DraftReplyEndpointIsolationQuotaAndInFlight(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	origLS := lsReachableCheck
	lsReachableCheck = func(string) bool { return true }
	t.Cleanup(func() { lsReachableCheck = origLS })

	cfg := `proactive:
  max_daily_draft_spawns: 2
connectors:
  gmail:
    enabled: true
    default_account: work
    accounts:
      work:
        email: owner@example.com
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate passive AutoSpawnsToday cap tripped — owner Draft reply MUST still succeed!
	if err := kernel.UpdateQuota(vaultDir, func(st *kernel.QuotaState) (bool, error) {
		st.AutoSpawnsToday = 20
		st.MaxDailySpawns = 20
		st.CircuitOpen = true
		st.CircuitReason = "daily spawn budget reached (20/20)"
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}

	secretSummary := "SECRET_CROSS_THREAD_PREP_SUMMARY_DO_NOT_LEAK"
	for _, id := range []string{"draft-card-1", "draft-card-2", "draft-card-3"} {
		_, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
			ID:            id,
			Tier:          outbox.TierInterrupt,
			Tainted:       true,
			EmitterClass:  "tainted",
			PrepCompleted: true,
			Connector:     "gmail",
			Account:       "work",
			ThreadKey:     "thr-" + id,
			Title:         "Title " + id,
			PrepSummary:   secretSummary,
			InShort:       "InShort " + id,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
	}

	h := NewHandler(vaultDir)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	csrf := extractCSRFFromHTML(t, getRec.Body.String())

	postDraft := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/prepared/draft-reply", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Blank direction enqueues cleanly with ZERO PrepSummary/InShort/Title leak, MaxAttempts=1, requires_ack=1.
	rr := postDraft(`{"id":"draft-card-1","itemRevision":1,"direction":""}`)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("draft-card-1 expected 202, got %d: %s", rr.Code, rr.Body.String())
	}
	evs, err := events.List(vaultDir, "", false, 0)
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 queued draft event, got len=%d err=%v", len(evs), err)
	}
	ev := evs[0]
	if ev.ScopeKey != "draft:draft-card-1" || ev.MaxAttempts != 1 {
		t.Fatalf("unexpected draft event scope/maxAttempts: %+v", ev)
	}
	if ev.Metadata["requires_ack"] != "1" || ev.Metadata["owner_initiated_draft"] != "1" || ev.Metadata["draft_target_card_id"] != "draft-card-1" {
		t.Fatalf("missing required draft metadata: %+v", ev.Metadata)
	}
	if strings.Contains(ev.Prompt, secretSummary) || strings.Contains(ev.Prompt, "InShort draft-card-1") || strings.Contains(ev.Prompt, "Title draft-card-1") {
		t.Fatalf("D1=1A violation: blank-direction draft prompt leaked card summary/title: %s", ev.Prompt)
	}

	// 2. Duplicate click on same card -> 409 draft_in_flight.
	rrDup := postDraft(`{"id":"draft-card-1","itemRevision":1}`)
	if rrDup.Code != http.StatusConflict {
		t.Fatalf("duplicate draft-card-1 expected 409, got %d: %s", rrDup.Code, rrDup.Body.String())
	}

	// 3. Rapid multi-card clicks respect DraftSpawnsToday + activeDraftEvents < MaxDailyDraftSpawns (2).
	if rr2 := postDraft(`{"id":"draft-card-2","itemRevision":1,"direction":"Accept 2pm"}`); rr2.Code != http.StatusAccepted {
		t.Fatalf("draft-card-2 expected 202, got %d: %s", rr2.Code, rr2.Body.String())
	}
	rr3 := postDraft(`{"id":"draft-card-3","itemRevision":1}`)
	if rr3.Code != http.StatusTooManyRequests {
		t.Fatalf("draft-card-3 expected 429 draft_quota_exhausted (0+2 >= 2), got %d: %s", rr3.Code, rr3.Body.String())
	}

	// 4. Needs Me view projects queued InFlight -> folded into card.Rev & rendered as "Drafting reply…".
	v1, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	if err != nil {
		t.Fatal(err)
	}
	var c1Before needsme.Card
	for _, c := range v1.Decide {
		if c.ID == "draft-card-1" {
			c1Before = c
		}
	}
	if c1Before.InFlight == nil || c1Before.InFlight.Kind != "draft_reply" || c1Before.InFlight.Status != "queued" {
		t.Fatalf("expected queued draft_reply InFlight, got %+v", c1Before.InFlight)
	}

	// 5. Lease and finalize without staging -> drops immediately (MaxAttempts=1), ZERO watcher poison, projects "failed" & updates card.Rev!
	leaseNow := time.Now().UTC().Add(2 * time.Second)
	batches, _, err := events.LeaseNextBatches(vaultDir, leaseNow, 5*time.Minute)
	if err != nil || len(batches) == 0 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	var d1Batch events.LeasedBatch
	for _, b := range batches {
		if b.ScopeKey == "draft:draft-card-1" {
			d1Batch = b
		}
	}
	if err := events.BindBatchConversation(vaultDir, d1Batch.EventIDs(), "conv-draft-fail", now, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	_, _, dropped, err := events.FinalizeByConversation(vaultDir, "conv-draft-fail", now.Add(time.Minute))
	if err != nil || len(dropped) != 1 {
		t.Fatalf("expected immediate drop on unacked MaxAttempts=1 draft, dropped=%d err=%v", len(dropped), err)
	}
	// Verify RecordPoisonedDrops does NOT poison watcher/state.json.
	nonWatcher := watcher.RecordPoisonedDrops(vaultDir, dropped, now.Add(time.Minute))
	if len(nonWatcher) != 0 {
		t.Fatalf("expected draft drop filtered from nonWatcher alerts, got %+v", nonWatcher)
	}
	rep, _ := watcher.InspectStatus(t.Context(), vaultDir, "gmail", "work", now.Add(time.Minute))
	for _, acct := range rep.Accounts {
		if acct.PoisonedCount > 0 {
			t.Fatalf("draft failure must never poison watcher account state: %+v", acct)
		}
	}

	v2, err := needsme.LoadView(vaultDir, now.Add(2*time.Minute), needsme.ViewOptions{DeriveActions: true})
	if err != nil {
		t.Fatal(err)
	}
	var c1After needsme.Card
	for _, c := range v2.Decide {
		if c.ID == "draft-card-1" {
			c1After = c
		}
	}
	if c1After.InFlight == nil || c1After.InFlight.Status != "failed" {
		t.Fatalf("expected failed InFlight after draft drop, got %+v", c1After.InFlight)
	}
	if c1After.Rev == c1Before.Rev {
		t.Fatalf("expected card.Rev to change when InFlight transitions queued->failed (%q)", c1After.Rev)
	}
	st := loadState(vaultDir, "")
	if !strings.Contains(st.NeedsMeHTML, `data-inflight-status="failed"`) || !strings.Contains(st.NeedsMeHTML, `Failed · Retry`) {
		t.Fatalf("expected rendered Failed · Retry chip in NeedsMeHTML")
	}

	// 6. Genuine 429 CircuitOpen returns 429 circuit_open on draft-reply.
	if err := kernel.UpdateQuota(vaultDir, func(st *kernel.QuotaState) (bool, error) {
		st.CircuitOpen = true
		st.CircuitReason = "RESOURCE_EXHAUSTED (429) detected from LanguageServerService"
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	rr429 := postDraft(`{"id":"draft-card-1","itemRevision":1}`)
	if rr429.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 circuit_open on genuine 429 breaker, got %d: %s", rr429.Code, rr429.Body.String())
	}
	var resp429 map[string]interface{}
	_ = json.Unmarshal(rr429.Body.Bytes(), &resp429)
	if resp429["code"] != "circuit_open" {
		t.Fatalf("expected code=circuit_open, got %+v", resp429)
	}
}

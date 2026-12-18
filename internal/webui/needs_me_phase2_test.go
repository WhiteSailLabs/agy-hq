package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/rsi"
)

func TestNeedsMeSignTemplateIsolationAndXSSSafety(t *testing.T) {
	if !strings.Contains(consoleHTML, `frame.setAttribute('sandbox', '')`) {
		t.Fatalf("expected literal sandbox=\"\" on brief-frame in console.html")
	}
	if strings.Contains(consoleHTML, "dismiss-expired ") {
		t.Fatalf("console.html still contains deprecated 'dismiss-expired' CLI command")
	}

	// Inject a hostile mutate action into SignCard.Actions and verify template omits it.
	st := DashboardState{
		NeedsMeView: needsme.View{
			Counts: needsme.Counts{S: 1, N: 1, Tone: "warn", Subtitle: "1 sign · 0 decide"},
			SignGroups: []needsme.SignGroup{{
				ID: "sg-prop-1",
				Rows: []needsme.SignCard{{
					ID:         "prop-1-abc123",
					Rev:        "deadbeef1234",
					ActionType: "external_action",
					Summary:    `<img src=x onerror=alert(1)>`,
					SHA256:     strings.Repeat("a", 64),
					SHA12:      strings.Repeat("a", 12),
					Actions: []needsme.CardAction{
						{Verb: "approve_proposal", Label: "Approve", Slot: "primary", Class: "sign", Origin: "builtin", ProposalID: "prop-1-abc123"},
						{Verb: "evil_mutate", Label: "EVIL_MUTATE_BTN", Slot: "secondary", Class: "mutate", Origin: "derived"},
					},
				}},
			}},
			Decide: []needsme.Card{{
				ID:      "it-xss",
				Kind:    "ask",
				Rev:     "1",
				Tainted: true,
				Title:   `</script><script>alert(1)</script>`,
				Body:    `<img src=x onerror=alert(2)> [click](javascript:alert(3))`,
			}},
		},
	}
	var buf bytes.Buffer
	if err := pageTmpl.ExecuteTemplate(&buf, "needs_me", st); err != nil {
		t.Fatalf("execute needs_me template: %v", err)
	}
	htmlOut := buf.String()
	for _, banned := range []string{"EVIL_MUTATE_BTN", "<img src=x onerror=", "<script>alert(1)"} {
		if strings.Contains(htmlOut, banned) {
			t.Fatalf("template output leaked banned string %q", banned)
		}
	}
}

func TestNeedsMePhase2RoutesAndUndoSemantics(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	if err := rsi.SaveHypothesis(vaultDir, &rsi.RSIHypothesis{ID: "rsi-test-1", Title: "Test hyp", Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "RSI proposal",
		Command:    "hq status",
		Metadata:   map[string]string{"rsiId": "rsi-test-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	donor, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "it-donor-1",
		Tier:          outbox.TierInterrupt,
		SourceSkill:   "inbox-triage",
		Title:         "Donor item",
		Summary:       "Context",
		PrepCompleted: true,
		ProposalIDs:   []string{prop.ID},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	h := NewHandler(vaultDir)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	csrf := extractCSRFFromHTML(t, getRec.Body.String())

	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Done (resolve) must return 409 has_pending_proposals while prop is pending.
	rr := post("/api/prepared/resolve", `{"id":"`+donor.ID+`"}`)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "has_pending_proposals") {
		t.Fatalf("expected 409 has_pending_proposals, got %d: %s", rr.Code, rr.Body.String())
	}

	// Reject with closeDonor=true closes donor as acted_handled and records RSI tombstone.
	rr = post("/api/reject", `{"id":"`+prop.ID+`","reason":"No thanks","closeDonor":true}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on reject, got %d: %s", rr.Code, rr.Body.String())
	}
	gotDonor, err := outbox.GetByID(vaultDir, donor.ID)
	if err != nil || gotDonor.Status != outbox.StatusActedHandled {
		t.Fatalf("expected donor acted_handled, got %+v err=%v", gotDonor, err)
	}
	archive, _ := rsi.LoadArchive(vaultDir)
	tombstoned := false
	for _, r := range archive {
		if r.ID == "rsi-test-1" && r.Status == "rejected" {
			tombstoned = true
			break
		}
	}
	if !tombstoned {
		t.Fatalf("expected RSI tombstone recorded on /api/reject, archive=%+v", archive)
	}

	// Not useful: returns ruleAdded=true, duplicate=false; undo removes only exact line.
	_, _ = proactive.AddExplicitRule(vaultDir, "avoid", "sync-with-billing")
	it1, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{ID: "it-nu-1", Tier: outbox.TierInterrupt, Title: "Sync", Summary: "s"}, now)
	rr = post("/api/prepared/not-useful", `{"id":"`+it1.ID+`","userNote":"sync"}`)
	var nuResp struct {
		OK             bool   `json:"ok"`
		RuleAdded      bool   `json:"ruleAdded"`
		PreviousStatus string `json:"previousStatus"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &nuResp)
	if rr.Code != http.StatusOK || !nuResp.OK || !nuResp.RuleAdded || nuResp.PreviousStatus != outbox.StatusPending {
		t.Fatalf("unexpected not-useful response (%d): %s", rr.Code, rr.Body.String())
	}
	it2, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{ID: "it-nu-2", Tier: outbox.TierInterrupt, Title: "Other", Summary: "s"}, now)
	rr = post("/api/prepared/not-useful", `{"id":"`+it2.ID+`","userNote":"sync"}`)
	_ = json.Unmarshal(rr.Body.Bytes(), &nuResp)
	if nuResp.RuleAdded {
		t.Fatalf("expected duplicate avoid rule to return ruleAdded=false")
	}
	rr = post("/api/prepared/undo", `{"id":"`+it1.ID+`","previousStatus":"pending","removeRule":"sync"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("undo failed (%d): %s", rr.Code, rr.Body.String())
	}
	rulesText := proactive.LoadExplicitRules(vaultDir)
	if strings.Contains(rulesText, "Avoid: sync\n") || !strings.Contains(rulesText, "Avoid: sync-with-billing") {
		t.Fatalf("unexpected explicit.md after exact undo:\n%s", rulesText)
	}

	// Snooze + /api/outbox/wake.
	_, _ = outbox.SnoozeWithPredicate(vaultDir, it1.ID, now.Add(4*time.Hour).Format(time.RFC3339), nil, now)
	rr = post("/api/outbox/wake", `{"id":"`+it1.ID+`"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("wake failed (%d): %s", rr.Code, rr.Body.String())
	}
	woken, _ := outbox.GetByID(vaultDir, it1.ID)
	if woken.Status != outbox.StatusPending {
		t.Fatalf("expected pending after wake, got %s", woken.Status)
	}

	// /api/outbox/clear-stale expires aged ask.
	if err := outbox.WithOutboxLock(vaultDir, func() error {
		all, _ := outbox.LoadAllUnlocked(vaultDir)
		all = append(all, outbox.OutboxItem{
			ID: "it-aged-1", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Title: "Aged", Summary: "s",
			CreatedAt: now.Add(-100 * time.Hour).Format(time.RFC3339),
			UpdatedAt: now.Add(-100 * time.Hour).Format(time.RFC3339),
		})
		return outbox.SaveCanonicalUnlocked(vaultDir, all)
	}); err != nil {
		t.Fatal(err)
	}
	rr = post("/api/outbox/clear-stale", `{}`)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"cleared":1`) {
		t.Fatalf("clear-stale failed (%d): %s", rr.Code, rr.Body.String())
	}

	// /api/pulse/mute rejects tainted items, accepts derived workspace key, unmute removes it.
	taintedIt, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "it-taint-mute", Tier: outbox.TierInterrupt, Tainted: true,
		Connector: "mail", Account: "work", ThreadKey: "th-1",
		Detector: "D1:pre_meeting_prep", IncidentKey: "pulse:m:1", Title: "Ext", Summary: "s",
	}, now)
	rr = post("/api/pulse/mute", `{"itemId":"`+taintedIt.ID+`","duration":"24h"}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 muting tainted item, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = post("/api/pulse/mute", `{"detector":"D9:workspace_review_pulse","key":"d9:ws:prov/w1","kind":"mute","duration":"168h","label":"w1"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 muting derived ws, got %d: %s", rr.Code, rr.Body.String())
	}
	ms, _ := pulse.LoadMutes(vaultDir)
	if len(ms.Mutes) != 1 || ms.Mutes[0].Key != "d9:ws:prov/w1" {
		t.Fatalf("expected 1 mute, got %+v", ms.Mutes)
	}
	rr = post("/api/pulse/unmute", `{"key":"d9:ws:prov/w1"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 unmuting derived ws, got %d: %s", rr.Code, rr.Body.String())
	}

	// /api/goals/mark-replied.
	g, err := kernel.AddGoal(vaultDir, "q1", "Q1 Launch", "eng", "", now)
	if err != nil {
		t.Fatal(err)
	}
	g, _, err = kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
		GoalSlug: g.Slug, Counterparty: "Alex", Channel: "mail", Summary: "Quota", SLA: time.Hour,
	}, now.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rr = post("/api/goals/mark-replied", `{"goalSlug":"`+g.Slug+`","waitId":"`+g.WaitingOn[0].ID+`"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("mark-replied failed (%d): %s", rr.Code, rr.Body.String())
	}
}

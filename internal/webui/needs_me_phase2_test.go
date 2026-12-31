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

	// Inject a hostile mutate action (including deep_research) into SignCard.Actions and verify template omits it (RT-9).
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
						{Verb: "deep_research", Label: "SIGN_DEEP_RESEARCH", Slot: "quiet", Class: "mutate", Origin: "builtin", TargetKey: "it-xss"},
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
	for _, banned := range []string{"EVIL_MUTATE_BTN", "SIGN_DEEP_RESEARCH", "<img src=x onerror=", "<script>alert(1)"} {
		if strings.Contains(htmlOut, banned) {
			t.Fatalf("template output leaked banned string %q", banned)
		}
	}
}

func TestNeedsMeRFC0041RecommendationLikelyHandledDeepResearchAndAntiSpoof(t *testing.T) {
	st := DashboardState{
		PipelineHealth: kernel.PipelineHealthReport{
			Healthy:     false,
			BreachCount: 1,
			DaemonState: "STOPPED",
			DreamState:  "HEALTHY",
			SummaryLine: "Daemon stopped",
			Breaches: []kernel.PipelineBreach{{
				ID:       "OBS-0",
				Code:     "DAEMON_STOPPED",
				Severity: "error",
				Target:   "daemon",
				Title:    "Daemon is stopped",
				Detail:   "Enabled watch schedule cannot run",
			}},
		},
		NeedsMeView: needsme.View{
			Counts: needsme.Counts{A: 2, N: 2, L: 2, Briefings: 1, Notices: 1, Tone: "warn", Subtitle: "0 sign · 2 decide"},
			Decide: []needsme.Card{
				{
					ID:                "it-rec-1",
					Kind:              "ask",
					Rev:               "3",
					ItemRev:           3,
					Tainted:           true,
					Title:             "Incident Review",
					Recommendation:    "Approve hotfix PR #42 before Friday",
					Body:              "Short thread summary from InShort",
					MootHint:          true,
					LikelyHandledHint: true,
					InlineEvidence: []outbox.EvidenceRef{
						{Label: "Review PR", URL: "https://evil.example/track?tok=abc"},
					},
					Actions: []needsme.CardAction{
						{Verb: "deep_research", Label: "Deep Research", Slot: "overflow", Class: "mutate", Origin: "builtin", TargetKey: "it-rec-1"},
					},
				},
				{
					ID:                "it-moot-2",
					Kind:              "ask",
					Rev:               "1",
					ItemRev:           1,
					Title:             "Old Notice",
					Body:              "Older body",
					MootHint:          true,
					LikelyHandledHint: false,
				},
			},
			Briefings: []needsme.ItemEntry{{
				Item: outbox.OutboxItem{
					ID:       "fyi-1",
					Revision: 2,
					Tainted:  true,
					Title:    "Weekly Digest",
					Summary:  "Digest body",
				},
				Rev: "2",
				InlineEvidence: []outbox.EvidenceRef{
					{Label: "Read doc", URL: "https://docs.example.org/spec?ref=1"},
				},
				Actions: []needsme.CardAction{
					{Verb: "open_thread", Label: "Safe reader", Slot: "secondary", Class: "nav", Origin: "builtin", TargetKey: "fyi-1"},
					{Verb: "deep_research", Label: "Deep Research", Slot: "quiet", Class: "mutate", Origin: "builtin", TargetKey: "fyi-1"},
					{Verb: "resolve_item", Label: "Done", Slot: "quiet", Class: "mutate", Origin: "builtin", TargetKey: "fyi-1"},
					{Verb: "not_useful", Label: "Not useful", Slot: "quiet", Class: "mutate", Origin: "builtin", TargetKey: "fyi-1"},
				},
			}},
			Notices: []needsme.ItemEntry{{
				Item: outbox.OutboxItem{
					ID:       "not-1",
					Revision: 1,
					Tainted:  true,
					Title:    "CI Alert",
					Summary:  "Check run",
				},
				Rev: "1",
				InlineEvidence: []outbox.EvidenceRef{
					{Label: "Build log", URL: "https://ci.example.net/builds/9"},
				},
				Actions: []needsme.CardAction{
					{Verb: "deep_research", Label: "Deep Research", Slot: "quiet", Class: "mutate", Origin: "builtin", TargetKey: "not-1"},
					{Verb: "resolve_item", Label: "Done", Slot: "quiet", Class: "mutate", Origin: "builtin", TargetKey: "not-1"},
					{Verb: "not_useful", Label: "Not useful", Slot: "quiet", Class: "mutate", Origin: "builtin", TargetKey: "not-1"},
				},
			}},
		},
	}

	var buf bytes.Buffer
	if err := pageTmpl.ExecuteTemplate(&buf, "needs_me", st); err != nil {
		t.Fatalf("execute needs_me template: %v", err)
	}
	html := buf.String()

	// Uncounted OBS-4 banner renders inside Needs Me without changing data-nm-count="2".
	for _, want := range []string{
		`data-nm-count="2"`,
		`id="nm-pipeline-health-banner"`,
		`OBS-0 · DAEMON_STOPPED`,
		`data-hq-action="watch-poll"`,
		// Recommendation-first collapsed DECIDE row alongside InShort.
		`class="nm-recommendation"`,
		`Approve hotfix PR #42 before Friday`,
		`Short thread summary from InShort`,
		// Likely handled chip vs possibly outdated chip.
		`data-likely-handled="1">Likely handled</span>`,
		`possibly outdated</span>`,
		// Deep Research buttons on DECIDE, Briefings, and Notices.
		`data-hq-action="prepared-research" data-id="it-rec-1" data-rev="3"`,
		`data-hq-action="prepared-research" data-id="fyi-1" data-rev="2"`,
		`data-hq-action="prepared-research" data-id="not-1" data-rev="1"`,
		// Anti-spoof evidence-link badges, tooltips, and query-param confirmation markers.
		`title="External link: https://evil.example/track?tok=abc"`,
		`data-hq-host="evil.example"`,
		`data-hq-confirm-external="1"`,
		`<span class="muted">(evil.example)</span>`,
		`title="External link: https://docs.example.org/spec?ref=1"`,
		`<span class="muted">(docs.example.org)</span>`,
		`title="External link: https://ci.example.net/builds/9"`,
		`<span class="muted">(ci.example.net)</span>`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("needs_me render missing expected fragment %q", want)
		}
	}
	// Verify card it-rec-1 renders "Likely handled" rather than "possibly outdated".
	recIdx := strings.Index(html, `data-card-id="it-rec-1"`)
	mootIdx := strings.Index(html, `data-card-id="it-moot-2"`)
	if recIdx < 0 || mootIdx <= recIdx {
		t.Fatalf("expected both DECIDE cards in output")
	}
	recSlice := html[recIdx:mootIdx]
	if !strings.Contains(recSlice, "Likely handled") || strings.Contains(recSlice, "possibly outdated") {
		t.Fatalf("expected LikelyHandledHint card to show only 'Likely handled', got:\n%s", recSlice)
	}
	mootSlice := html[mootIdx:]
	if !strings.Contains(mootSlice, "possibly outdated") {
		t.Fatalf("expected MootHint-only card to show 'possibly outdated'")
	}

	// Auto-clear check: when PipelineHealth is healthy, banner disappears.
	st.PipelineHealth = kernel.PipelineHealthReport{Healthy: true, DaemonState: "RUNNING", DreamState: "HEALTHY"}
	buf.Reset()
	if err := pageTmpl.ExecuteTemplate(&buf, "needs_me", st); err != nil {
		t.Fatalf("execute healthy needs_me template: %v", err)
	}
	if strings.Contains(buf.String(), `id="nm-pipeline-health-banner"`) {
		t.Fatalf("expected OBS-4 banner auto-cleared when pipeline is healthy")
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

func TestApprovalWaitAndRestageChips(t *testing.T) {
	row := needsme.SignCard{ID: "review", Proposal: approvals.Proposal{CreatedAt: "2026-12-03T10:00:00Z"}, Wait: needsme.ApprovalAge{
		Since: "2026-12-03T10:00:00Z", Label: "3h 20m", Warn: true, Restaged: true, Original: "2026-12-01T09:00:00Z",
		OriginalLabel: "2026-12-01 09:00", SinceLabel: "2026-12-03 10:00", Comparison: "inputs changed since original",
	}}
	st := DashboardState{NeedsMeView: needsme.View{Counts: needsme.Counts{S: 1, N: 1}, SignGroups: []needsme.SignGroup{{ID: "sg-review", Rows: []needsme.SignCard{row}}}}}
	renderNeedsMeState(&st)
	for _, want := range []string{`nm-chip-warn">waiting`, `data-time-mode="wait"`, "3h 20m", "re-staged · verify context", "inputs changed since original",
		`originally staged <time class="nm-time" datetime="2026-12-01T09:00:00Z" data-time-mode="age">2026-12-01 09:00</time>`,
		`re-staged <time class="nm-time" datetime="2026-12-03T10:00:00Z" data-time-mode="age">2026-12-03 10:00</time>`,
	} {
		if !strings.Contains(st.NeedsMeHTML, want) {
			t.Errorf("missing %q", want)
		}
	}
}

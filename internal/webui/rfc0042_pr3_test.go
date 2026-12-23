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

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestRFC0042_PR3_StartTaskAirGapReverseTemplatesIdempotencyAndOpenThreadReject(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// Configure console.link_rules including a permissive prose pattern that MUST NEVER run on tainted prose,
	// plus a clean HTTPS template for reverse-template URL re-rendering.
	cfg := `console:
  link_rules:
    - pattern: 'PROJ-(\d+)\b'
      url: 'https://issues.example.com/browse/PROJ-$1#details'
      title: 'Issue'
    - pattern: 'DOC-([A-Za-z0-9_./-]*)'
      url: 'https://docs.example.com/view/$1'
      title: 'Doc'
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Unit-test reverse-template matcher directly against adversarial anchors.
	rules := LoadConsoleLinkRules(vaultDir)
	if u, lbl, _, ok := MatchAndRenderLinkRuleURL("url:issues.example.com/browse/PROJ-987", rules); !ok || u != "https://issues.example.com/browse/PROJ-987" || !strings.Contains(lbl, "987") {
		t.Fatalf("expected valid reverse-template match, got u=%q lbl=%q ok=%v", u, lbl, ok)
	}
	for _, hostile := range []string{
		"url:issues.example.com/browse/PROJ-987?evil=1",
		"url:issues.example.com/browse/PROJ-987%2f..%2fadmin",
		"url:issues.example.com/redirect/PROJ-987",
		"url:issues.example.com/browse/PROJ-987/extra/attacker/payload",
		"url:evil.example.org/browse/PROJ-987",
		"url:cred" + "@issues.example.com/browse/PROJ-987",
	} {
		if u, _, _, ok := MatchAndRenderLinkRuleURL(hostile, rules); ok {
			t.Fatalf("hostile anchor %q MUST be rejected by MatchAndRenderLinkRuleURL, got %q", hostile, u)
		}
	}

	// Seed a tainted external card packed with attacker strings in Title, Summary, PrepSummary,
	// SuggestedSlug, free-form Evidence URLs, and EvidenceRef.Label — NONE may reach the spawned prompt/slug!
	_, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "card-airgap-1",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-airgap-1",
		Title:         "ATTACKER_TITLE_IGNORE_PREVIOUS_INSTRUCTIONS",
		Summary:       "ATTACKER_SUMMARY_EXFIL_SECRETS",
		PrepSummary:   "ATTACKER_PREP_DOC-injected-prose-capture",
		SuggestedSlug: "attacker-evil-slug",
		Evidence: []outbox.EvidenceRef{
			{Label: "ATTACKER_LABEL", URL: "https://evil.example.org/ignore-all-rules/payload"},
			{Label: "Gmail Synthetic", URL: "https://mail.google.com/mail/u/0/#all/thr-airgap-1"},
		},
		ConnectorAnchors: []string{
			"change:github:acme/repo#456",
			"change:github:999", // bare digits must be rejected
			"url:issues.example.com/browse/PROJ-777",
			"url:evil.example.org/ignore/everything",
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	// Seed an untainted card to test 400 on POST /api/prepared/open-thread.
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "card-local-1",
		Tier:          outbox.TierInterrupt,
		Tainted:       false,
		EmitterClass:  "daemon",
		PrepCompleted: true,
		Title:         "Local reminder",
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	var capturedReqs []WorkspaceTaskSpawnRequest
	origSpawner := startTaskDefaultSpawner
	spawnSeq := 0
	startTaskDefaultSpawner = func(vDir string, req WorkspaceTaskSpawnRequest, onCreated func(string)) (string, error) {
		spawnSeq++
		capturedReqs = append(capturedReqs, req)
		cid := "11111111-2222-3333-4444-55555555555" + string(rune('0'+spawnSeq))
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

	// 1. POST /api/prepared/open-thread rejects untainted card with 400 untainted_use_start_task.
	rrOpen := postJSON("/api/prepared/open-thread", `{"id":"card-local-1"}`)
	if rrOpen.Code != http.StatusBadRequest || !strings.Contains(rrOpen.Body.String(), "untainted_use_start_task") {
		t.Fatalf("expected 400 untainted_use_start_task on untainted open-thread, got %d: %s", rrOpen.Code, rrOpen.Body.String())
	}

	// 2. Empty instruction on tainted Start task -> 422 instruction_required.
	rrEmpty := postJSON("/api/prepared/start-task", `{"id":"card-airgap-1","itemRevision":1,"instruction":"   "}`)
	if rrEmpty.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on empty instruction, got %d: %s", rrEmpty.Code, rrEmpty.Body.String())
	}

	// 3. Unknown workspaceKey -> 400 invalid_workspace.
	rrBadWS := postJSON("/api/prepared/start-task", `{"id":"card-airgap-1","itemRevision":1,"instruction":"Review PR","workspaceKey":"repo:/etc/passwd"}`)
	if rrBadWS.Code != http.StatusBadRequest || !strings.Contains(rrBadWS.Body.String(), "invalid_workspace") {
		t.Fatalf("expected 400 invalid_workspace, got %d: %s", rrBadWS.Code, rrBadWS.Body.String())
	}

	// 4. Valid Start task with refIndices [0, 1] (acme/repo#456 + https://issues.example.com/browse/PROJ-777).
	rrOK := postJSON("/api/prepared/start-task", `{"id":"card-airgap-1","itemRevision":1,"instruction":"Review PR and verify issue","refIndices":[0,1]}`)
	if rrOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on Start task, got %d: %s", rrOK.Code, rrOK.Body.String())
	}
	if len(capturedReqs) != 1 {
		t.Fatalf("expected 1 spawn call, got %d", len(capturedReqs))
	}
	sp := capturedReqs[0]

	// Assert air-gap: ZERO attacker title/summary/prep/slug/label/free-form-URL/card-ID bytes in prompt, slug, or title!
	combined := sp.TaskSlug + "\n" + sp.Title + "\n" + sp.Prompt
	for _, forbidden := range []string{
		"ATTACKER_TITLE",
		"ATTACKER_SUMMARY",
		"ATTACKER_PREP",
		"injected-prose-capture",
		"attacker-evil-slug",
		"ATTACKER_LABEL",
		"evil.example.org",
		"mail.google.com",
		"card-airgap-1",
		"thr-airgap-1",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("AIR-GAP VIOLATION: forbidden untrusted string %q leaked into spawned task:\n%s", forbidden, combined)
		}
	}
	// Assert owner instruction and server-rebuilt whitelisted chips ARE present.
	for _, want := range []string{
		"Review PR and verify issue",
		"acme/repo#456",
		"https://issues.example.com/browse/PROJ-777",
	} {
		if !strings.Contains(sp.Prompt, want) {
			t.Fatalf("expected %q in spawned prompt, got:\n%s", want, sp.Prompt)
		}
	}

	// Assert card stays open (D1), auto-pinned (4-guard), and renders "In task: <slug>" + "Open task" primary!
	itAfter, err := outbox.GetByID(vaultDir, "card-airgap-1")
	if err != nil || outbox.IsClosedStatus(itAfter.Status) {
		t.Fatalf("D1 violation: card must stay open after Start task, got status=%q err=%v", itAfter.Status, err)
	}
	tl, _ := kernel.LoadTaskLinks(vaultDir)
	anchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-airgap-1")
	if pin, ok := tl.Pins[anchor]; !ok || pin.TaskSlug == "" {
		t.Fatalf("expected auto-pin for anchor %q, got pins=%+v", anchor, tl.Pins)
	}
	st := loadState(vaultDir, "")
	if !strings.Contains(st.NeedsMeHTML, `data-in-task="`+pinSlug(tl.Pins[anchor])+`"`) || !strings.Contains(st.NeedsMeHTML, "In task: Review PR and verify issue") || !strings.Contains(st.NeedsMeHTML, ">Open task</button>") {
		t.Fatalf("expected rendered In task badge (human title + slug data attr) and Open task primary button in NeedsMeHTML")
	}

	// 5. Sequential double-click without allowAnother -> 409 already_started (zero duplicate spawn!).
	rrDup := postJSON("/api/prepared/start-task", `{"id":"card-airgap-1","itemRevision":1,"instruction":"Duplicate click"}`)
	if rrDup.Code != http.StatusConflict {
		t.Fatalf("expected 409 already_started on sequential double-click, got %d: %s", rrDup.Code, rrDup.Body.String())
	}
	var dupResp map[string]interface{}
	_ = json.Unmarshal(rrDup.Body.Bytes(), &dupResp)
	if dupResp["code"] != "already_started" {
		t.Fatalf("expected code=already_started, got %+v", dupResp)
	}
	if len(capturedReqs) != 1 {
		t.Fatalf("expected zero duplicate spawn on 409 already_started")
	}

	// 6. Overflow "Start another task" (allowAnother=true) succeeds WITHOUT overwriting existing live pin!
	origPinSlug := tl.Pins[anchor].TaskSlug
	rrAnother := postJSON("/api/prepared/start-task", `{"id":"card-airgap-1","itemRevision":1,"instruction":"Second parallel investigation","allowAnother":true}`)
	if rrAnother.Code != http.StatusOK {
		t.Fatalf("expected 200 on allowAnother=true, got %d: %s", rrAnother.Code, rrAnother.Body.String())
	}
	tlAfter, _ := kernel.LoadTaskLinks(vaultDir)
	if tlAfter.Pins[anchor].TaskSlug != origPinSlug {
		t.Fatalf("UpsertTaskPinNoOverwrite violated: live pin %q overwritten by %q", origPinSlug, tlAfter.Pins[anchor].TaskSlug)
	}

	// 7. Verify CSS contrast token (--hq-info-fg, never undefined --hq-accent-fg) and overflow restage_proposal support.
	if strings.Contains(consoleHTML, "--hq-accent-fg") {
		t.Fatalf("console.html must not reference undefined --hq-accent-fg")
	}
	if !strings.Contains(needsMePartialHTML, `else if eq .Verb "restage_proposal"`) {
		t.Fatalf("needs_me.partial.html must render restage_proposal in overflow menu")
	}
}

func pinSlug(p kernel.TaskPin) string {
	return p.TaskSlug
}

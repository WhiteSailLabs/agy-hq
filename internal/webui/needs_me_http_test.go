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

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestPhase0ApprovalHardeningAndConsoleMDTaint(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "Echo phase 0",
		CommandArgv: []string{"/bin/echo", "p0-ok"},
		KeepPrior:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Tainted interrupt with decision card + userinfo evidence URL (must be stripped).
	item, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:          "dc-tainted-1",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Title:       "SECRET_DECISION_TITLE",
		Summary:     "SECRET_DECISION_SUMMARY",
		ProposalIDs: []string{prop.ID},
		Decisions: []outbox.DecisionOption{
			{ID: "app", Label: "Approve", Kind: outbox.ActionApproveProposal, ProposalID: prop.ID},
		},
		Evidence: []outbox.EvidenceRef{
			{Label: "Spoof", URL: "https://alice@example.com/p"},
			{Label: "Clean", URL: "https://example.com/doc"},
		},
	}, outbox.AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(item.Evidence) != 1 || item.Evidence[0].URL != "https://example.com/doc" {
		t.Fatalf("expected userinfo evidence URL stripped, got %+v", item.Evidence)
	}

	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "CONSOLE.md")); !os.IsNotExist(err) {
		t.Fatalf("expected retired CONSOLE.md absent (no tainted text on disk), err=%v", err)
	}

	h := NewHandler(vaultDir)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	html := recGet.Body.String()
	const tokMarker = `name="hq-csrf-token" content="`
	idx := strings.Index(html, tokMarker)
	if idx < 0 {
		t.Fatalf("missing CSRF token in GET /")
	}
	rest := html[idx+len(tokMarker):]
	csrf := rest[:strings.IndexByte(rest, '"')]

	// /api/outbox/act must return 400 use /api/approve for approve_proposal.
	reqAct := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/outbox/act",
		strings.NewReader(`{"id":"dc-tainted-1","option":"app","renderedProposalSHA256":"`+prop.SHA256+`","itemRevision":1}`))
	reqAct.Header.Set("Content-Type", "application/json")
	reqAct.Header.Set("Accept", "application/json")
	reqAct.Header.Set("X-HQ-CSRF-Token", csrf)
	recAct := httptest.NewRecorder()
	h.ServeHTTP(recAct, reqAct)
	if recAct.Code != http.StatusBadRequest || !strings.Contains(recAct.Body.String(), "use /api/approve") {
		t.Fatalf("expected 400 use /api/approve, got (%d): %s", recAct.Code, recAct.Body.String())
	}

	// /api/approve with exact 64-hex succeeds, and repeat returns calm 200 alreadyApproved.
	postApprove := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/approve", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json")
		r.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr
	}
	rr1 := postApprove(`{"id":"` + prop.ID + `","sha256":"` + prop.SHA256 + `"}`)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200 on exact 64-hex approve, got (%d): %s", rr1.Code, rr1.Body.String())
	}
	rr2 := postApprove(`{"id":"` + prop.ID + `","sha256":"` + prop.SHA256 + `"}`)
	if rr2.Code != http.StatusOK || !strings.Contains(rr2.Body.String(), `"alreadyApproved":true`) {
		t.Fatalf("expected calm 200 alreadyApproved on repeat, got (%d): %s", rr2.Code, rr2.Body.String())
	}
}

func TestProposalDecisionReconcilesReadyAutoTasks(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)

	registerReadyAuto := func(slug, convID string) {
		t.Helper()
		ev, _, err := events.Enqueue(vaultDir, events.Event{Source: "gatekeeper", ScopeKey: slug, Skill: "inbox-triage", Title: slug, Prompt: "ok"}, now)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
		_ = events.BindBatchConversation(vaultDir, []string{ev.ID}, convID, now, events.DefaultLeaseTTL)
		_, _ = events.CompleteIDs(vaultDir, []string{ev.ID}, now)
		if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
			TaskSlug:       slug,
			Title:          "[Auto] " + slug,
			Kind:           "auto",
			ConversationID: convID,
			EventIDs:       []string{ev.ID},
			Status:         "active",
			CreatedAt:      nowStr,
			LastUpdatedAt:  nowStr,
		}); err != nil {
			t.Fatal(err)
		}
	}
	statusOf := func(slug string) string {
		tasks, _ := kernel.ListTasks(vaultDir)
		for _, tk := range tasks {
			if tk.TaskSlug == slug {
				return tk.Status
			}
		}
		return ""
	}

	// 1. Reject without resume immediately reconciles a ready [Auto] task.
	uRej := "40000000-0000-4000-8000-000000000001"
	registerReadyAuto("auto-rej", uRej)
	pRej, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "connector_offer",
		Summary:        "Draft reply",
		CommandArgv:    []string{"/bin/echo", "ok"},
		ConversationID: uRej,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res := handleRejectProposalPost(vaultDir, postActionPayload{ID: pRej.ID}); !res.OK {
		t.Fatalf("handleRejectProposalPost failed: %+v", res)
	}
	if st := statusOf("auto-rej"); st != "archived" {
		t.Fatalf("expected auto-rej archived immediately after reject, got %q", st)
	}

	// 2. Approve with ResumeOnDecide=true skips immediate reconcile (avoids racing with resumption event).
	uAppResume := "40000000-0000-4000-8000-000000000002"
	registerReadyAuto("auto-app-resume", uAppResume)
	pAppResume, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "external_action",
		Summary:        "Resumable action",
		CommandArgv:    []string{"/bin/echo", "ok"},
		ConversationID: uAppResume,
		ResumeOnDecide: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res := handleApproveProposalPost(vaultDir, postActionPayload{ID: pAppResume.ID, SHA256: pAppResume.SHA256}); !res.OK {
		t.Fatalf("handleApproveProposalPost(resume) failed: %+v", res)
	}
	if st := statusOf("auto-app-resume"); st != "active" {
		t.Fatalf("expected auto-app-resume still active when ResumeOnDecide=true, got %q", st)
	}

	// 3. Approve with ResumeOnDecide=false immediately reconciles ready [Auto] tasks.
	uApp := "40000000-0000-4000-8000-000000000003"
	registerReadyAuto("auto-app", uApp)
	pApp, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "external_action",
		Summary:        "One-shot action",
		CommandArgv:    []string{"/bin/echo", "ok"},
		ConversationID: uApp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res := handleApproveProposalPost(vaultDir, postActionPayload{ID: pApp.ID, SHA256: pApp.SHA256}); !res.OK {
		t.Fatalf("handleApproveProposalPost failed: %+v", res)
	}
	if st := statusOf("auto-app"); st != "archived" {
		t.Fatalf("expected auto-app archived immediately after approve, got %q", st)
	}
}

func TestHandleApproveProposalPost_FailedExecutionNotAlreadyApprovedOnStaleRetry(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// 1. Live execution failure returns HTTP 500 and is NOT treated as alreadyApproved on stale retry.
	pFail, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "connector_offer",
		Summary:     "Failing send",
		CommandArgv: []string{"/bin/sh", "-c", "echo 'empty value for required parameter to' >&2; exit 1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res1 := handleApproveProposalPost(vaultDir, postActionPayload{ID: pFail.ID, SHA256: pFail.SHA256})
	if res1.OK || res1.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on failed execution, got %+v", res1)
	}
	if isProposalAlreadyApproved(vaultDir, pFail.ID) {
		t.Fatalf("failed execution must NEVER satisfy isProposalAlreadyApproved")
	}
	resStale := handleApproveProposalPost(vaultDir, postActionPayload{ID: pFail.ID, SHA256: pFail.SHA256})
	if resStale.OK || resStale.StatusCode != http.StatusConflict {
		t.Fatalf("stale retry of failed proposal must return 409 Conflict (never 200), got %+v", resStale)
	}

	// 2. Legacy intervention record with Decision="approved" and non-empty Error MUST ALSO return 409 (never 200).
	legacyID := "prop-1798046664-legacyfail01"
	legacySHA := strings.Repeat("a", 64)
	rec := approvals.InterventionRecord{
		Timestamp: now.Format(time.RFC3339),
		Decision:  "approved",
		Error:     "exit status 1",
		Output:    `empty value for required parameter "to"`,
		Proposal:  approvals.Proposal{ID: legacyID, SHA256: legacySHA, Status: "approved"},
	}
	b, _ := json.Marshal(rec)
	logPath := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()

	if isProposalAlreadyApproved(vaultDir, legacyID) {
		t.Fatalf("legacy approved record with non-empty Error must NEVER satisfy isProposalAlreadyApproved")
	}
	resLegacy := handleApproveProposalPost(vaultDir, postActionPayload{ID: legacyID, SHA256: legacySHA})
	if resLegacy.OK || resLegacy.StatusCode != http.StatusConflict {
		t.Fatalf("stale retry of legacy failed proposal must return 409 Conflict, got %+v", resLegacy)
	}
}

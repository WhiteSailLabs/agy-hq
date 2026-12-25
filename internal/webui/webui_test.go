package webui

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/timers"
)

func TestMain(m *testing.M) {
	_ = os.Unsetenv("ANTIGRAVITY_LS_ADDRESS")
	_ = os.Unsetenv("ANTIGRAVITY_CSRF_TOKEN")
	_ = os.Unsetenv("ANTIGRAVITY_CONVERSATION_ID")
	code := m.Run()
	closeSharedTestChrome()
	os.Exit(code)
}

var reCSRFMeta = regexp.MustCompile(`<meta name="hq-csrf-token" content="([0-9a-f]+)">`)

func extractTestCSRFToken(t *testing.T, html string) string {
	t.Helper()
	m := reCSRFMeta.FindStringSubmatch(html)
	if len(m) != 2 || len(m[1]) < 16 {
		t.Fatalf("failed to extract hq-csrf-token meta tag from HTML")
	}
	return m[1]
}

func TestWebUIServerAndApprovalFlow(t *testing.T) {
	vaultDir := t.TempDir()
	prop, err := approvals.CreateWithMetadata(vaultDir, "test_action", "Run echo via UI", "echo ui-approved-ok", "", "conv-ui", nil)
	if err != nil {
		t.Fatalf("Create proposal: %v", err)
	}

	h := NewHandler(vaultDir)

	// 1. GET / should render the pending proposal, preload.js inclusion, and CSRF meta token
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Run echo via UI") {
		t.Fatalf("unexpected GET / response (%d): %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "/preload.js") {
		t.Errorf("expected GET / to include /preload.js script")
	}
	csrfToken := extractTestCSRFToken(t, rec.Body.String())

	// 2. GET /preload.js should return JavaScript bridge
	reqPreload := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/preload.js", nil)
	recPreload := httptest.NewRecorder()
	h.ServeHTTP(recPreload, reqPreload)
	if recPreload.Code != http.StatusOK || !strings.Contains(recPreload.Body.String(), "window.sidecar") {
		t.Fatalf("unexpected GET /preload.js response (%d): %s", recPreload.Code, recPreload.Body.String())
	}

	// 3. GET /api/state should return valid JSON state with pending proposal (and must NOT leak CSRFToken)
	reqState := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil)
	recState := httptest.NewRecorder()
	h.ServeHTTP(recState, reqState)
	if recState.Code != http.StatusOK {
		t.Fatalf("unexpected GET /api/state status (%d)", recState.Code)
	}
	if strings.Contains(recState.Body.String(), csrfToken) {
		t.Fatalf("/api/state must not expose the CSRF token in JSON")
	}
	var state DashboardState
	if err := json.Unmarshal(recState.Body.Bytes(), &state); err != nil {
		t.Fatalf("failed to unmarshal /api/state: %v", err)
	}
	if len(state.Pending) != 1 || state.Pending[0].ID != prop.ID {
		t.Fatalf("expected 1 pending proposal in /api/state, got: %+v", state.Pending)
	}

	// 3b. Security checks: DNS rebinding Host, foreign Origin, and missing CSRF token must all be rejected (403)
	reqRebind := httptest.NewRequest(http.MethodGet, "http://evil-rebind.example:4242/api/state", nil)
	recRebind := httptest.NewRecorder()
	h.ServeHTTP(recRebind, reqRebind)
	if recRebind.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for DNS rebinding Host header, got %d", recRebind.Code)
	}

	formNoCSRF := url.Values{}
	formNoCSRF.Set("id", prop.ID)
	formNoCSRF.Set("sha256", prop.SHA256[:12])
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/approve", strings.NewReader(formNoCSRF.Encode()))
	reqNoCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recNoCSRF := httptest.NewRecorder()
	h.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when POST /api/approve omits CSRF token, got %d", recNoCSRF.Code)
	}

	reqCrossOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/approve", strings.NewReader(formNoCSRF.Encode()))
	reqCrossOrigin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCrossOrigin.Header.Set("Origin", "https://evil.example.com")
	reqCrossOrigin.Header.Set("X-HQ-CSRF-Token", csrfToken)
	recCrossOrigin := httptest.NewRecorder()
	h.ServeHTTP(recCrossOrigin, reqCrossOrigin)
	if recCrossOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when Origin is non-loopback, got %d", recCrossOrigin.Code)
	}

	// 4a. POST /api/approve rejects short 12-hex SHA-256 with 400 Bad Request and wrong 64-hex with 409 Conflict
	shortForm := url.Values{"id": {prop.ID}, "sha256": {prop.SHA256[:12]}, "csrf_token": {csrfToken}}
	reqShort := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/approve", strings.NewReader(shortForm.Encode()))
	reqShort.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqShort.Header.Set("Accept", "application/json")
	recShort := httptest.NewRecorder()
	h.ServeHTTP(recShort, reqShort)
	if recShort.Code != http.StatusBadRequest || !strings.Contains(recShort.Body.String(), `"error"`) {
		t.Fatalf("expected 400 for short SHA-256, got (%d): %s", recShort.Code, recShort.Body.String())
	}
	wrongForm := url.Values{"id": {prop.ID}, "sha256": {strings.Repeat("0", 64)}, "csrf_token": {csrfToken}}
	reqWrong := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/approve", strings.NewReader(wrongForm.Encode()))
	reqWrong.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqWrong.Header.Set("Accept", "application/json")
	recWrong := httptest.NewRecorder()
	h.ServeHTTP(recWrong, reqWrong)
	if recWrong.Code != http.StatusConflict || !strings.Contains(recWrong.Body.String(), `"error"`) {
		t.Fatalf("expected 409 for mismatched 64-hex SHA-256, got (%d): %s", recWrong.Code, recWrong.Body.String())
	}

	// 4b. POST /api/approve with exact 64-hex SHA-256 & CSRF token via form should execute and clear the queue
	form := url.Values{}
	form.Set("id", prop.ID)
	form.Set("sha256", prop.SHA256)
	form.Set("csrf_token", csrfToken)
	reqApprove := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/approve", strings.NewReader(form.Encode()))
	reqApprove.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqApprove.Header.Set("Accept", "application/json")
	recApprove := httptest.NewRecorder()
	h.ServeHTTP(recApprove, reqApprove)
	if recApprove.Code != http.StatusOK || !strings.Contains(recApprove.Body.String(), "ui-approved-ok") {
		t.Fatalf("unexpected POST /api/approve response (%d): %s", recApprove.Code, recApprove.Body.String())
	}

	// 5. Create second proposal and test JSON-based reject with X-HQ-CSRF-Token header
	prop2, err := approvals.CreateWithMetadata(vaultDir, "test_action_2", "Second action to reject", "echo reject-me", "", "conv-ui-2", nil)
	if err != nil {
		t.Fatalf("Create proposal 2: %v", err)
	}

	jsonReject := `{"id":"` + prop2.ID + `","reason":"User clicked Reject in UI"}`
	reqReject := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/reject", strings.NewReader(jsonReject))
	reqReject.Header.Set("Content-Type", "application/json")
	reqReject.Header.Set("Accept", "application/json")
	reqReject.Header.Set("X-HQ-CSRF-Token", csrfToken)
	recReject := httptest.NewRecorder()
	h.ServeHTTP(recReject, reqReject)
	if recReject.Code != http.StatusOK {
		t.Fatalf("unexpected POST /api/reject response (%d): %s", recReject.Code, recReject.Body.String())
	}
	var rejResp map[string]interface{}
	if err := json.Unmarshal(recReject.Body.Bytes(), &rejResp); err != nil || rejResp["ok"] != true {
		t.Fatalf("expected JSON reject ok: true, got: %s", recReject.Body.String())
	}

	// Verify pending is now empty
	pendingAfter, _ := approvals.List(vaultDir)
	if len(pendingAfter) != 0 {
		t.Fatalf("expected 0 pending proposals after reject, got %d", len(pendingAfter))
	}
}

func TestSyncMarkdownConsoleRemovesRetiredFiles(t *testing.T) {
	vaultDir := t.TempDir()
	artDir := filepath.Join(vaultDir, "test_artifact")
	_ = os.MkdirAll(artDir, 0o755)
	_ = os.WriteFile(filepath.Join(vaultDir, "CONSOLE.md"), []byte("legacy"), 0o644)
	_ = os.WriteFile(filepath.Join(artDir, "hq_console.md"), []byte("legacy"), 0o644)

	_ = kernel.SetFrontDesk(vaultDir, "conv-test", artDir)

	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole failed: %v", err)
	}
	for _, p := range []string{
		filepath.Join(vaultDir, "CONSOLE.md"),
		filepath.Join(artDir, "hq_console.md"),
		filepath.Join(artDir, "hq_console_live.html"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected retired console file %s removed, err=%v", p, err)
		}
	}
}

func TestWebUIDraftPayloadAndMessagePreview(t *testing.T) {
	vaultDir := t.TempDir()

	// 1. Seed a Google Chat draft file in memory/gchat/drafts/
	gchatDraftDir := filepath.Join(vaultDir, "memory", "gchat", "drafts")
	if err := os.MkdirAll(gchatDraftDir, 0o755); err != nil {
		t.Fatal(err)
	}
	draftBody := "Hey Alice, let's review the proposal together!"
	draftJSON := `{
		"draftId": "gchat-draft-test1234",
		"account": "personal",
		"spaceId": "spaces/AAAA_DM_ALICE",
		"spaceName": "Alice",
		"body": "` + draftBody + `"
	}`
	if err := os.WriteFile(filepath.Join(gchatDraftDir, "gchat-draft-test1234.json"), []byte(draftJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Create a pending proposal referencing the draft
	summary := `Send Google Chat to Alice: "Hey Alice, let's review the proposal together!"`
	cmd := `./bin/hq gchat send-draft --account=personal --draft=gchat-draft-test1234 --hash=1234567890ab`
	meta := map[string]string{
		"draftId":   "gchat-draft-test1234",
		"account":   "personal",
		"spaceId":   "spaces/AAAA_DM_ALICE",
		"spaceName": "Alice",
	}
	prop, err := approvals.CreateWithMetadata(vaultDir, "gchat_send", summary, cmd, vaultDir, "conv-preview-test", meta)
	if err != nil {
		t.Fatalf("CreateWithMetadata failed: %v", err)
	}

	h := NewHandler(vaultDir)

	// 3. GET / should render proposal summary AND the formatted Message Preview blockquote
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected GET / status (%d)", rec.Code)
	}
	bodyStr := rec.Body.String()
	if !strings.Contains(bodyStr, template.HTMLEscapeString(summary)) {
		t.Fatalf("expected GET / to contain summary %q, got body:\n%s", summary, bodyStr)
	}
	if !strings.Contains(bodyStr, "💬 Message Preview") {
		t.Fatalf("expected GET / to render '💬 Message Preview' header")
	}
	if !strings.Contains(bodyStr, template.HTMLEscapeString(draftBody)) {
		t.Fatalf("expected GET / to render draft body %q", draftBody)
	}

	// 4. GET /api/state should return draftPayload in proposal metadata
	reqState := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil)
	recState := httptest.NewRecorder()
	h.ServeHTTP(recState, reqState)
	if recState.Code != http.StatusOK {
		t.Fatalf("unexpected GET /api/state status (%d)", recState.Code)
	}
	var state DashboardState
	if err := json.Unmarshal(recState.Body.Bytes(), &state); err != nil {
		t.Fatalf("failed to unmarshal state: %v", err)
	}
	if len(state.Pending) != 1 {
		t.Fatalf("expected 1 pending proposal, got %d", len(state.Pending))
	}
	if state.Pending[0].Metadata["draftPayload"] != draftBody {
		t.Fatalf("expected draftPayload=%q, got %q", draftBody, state.Pending[0].Metadata["draftPayload"])
	}

	// 5. SyncMarkdownConsole refreshes cache/counts without recreating retired CONSOLE.md.
	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
	if state.Pending[0].ID != prop.ID {
		t.Fatalf("expected pending proposal ID %q, got %q", prop.ID, state.Pending[0].ID)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "CONSOLE.md")); !os.IsNotExist(err) {
		t.Fatalf("expected retired CONSOLE.md absent, err=%v", err)
	}
}

func TestSpacesScheduleIdeasAndPIIBadge(t *testing.T) {
	vaultDir := t.TempDir()
	cfg := `spaces:
  - id: morning-ops
    title: "Morning Command"
    schedule: "weekdays 06:30-10:00 America/Los_Angeles"
    widgets: [goals_summary, ideas_feed]
  - id: weekend-review
    title: "Weekend Review"
    schedule: "weekends 09:00-12:00 America/Los_Angeles"
    widgets: [goals_summary]
`
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600)

	loc, _ := time.LoadLocation("America/Los_Angeles")
	wedMorning := time.Date(2026, 11, 11, 8, 15, 0, 0, loc) // Wednesday 08:15 PT
	active, err := ActiveSpaces(vaultDir, wedMorning)
	if err != nil {
		t.Fatalf("ActiveSpaces: %v", err)
	}
	if len(active) != 1 || active[0].ID != "morning-ops" {
		t.Fatalf("expected only morning-ops active on Wednesday 08:15 PT, got %+v", active)
	}

	// Pin weekend-review so it appears regardless of schedule
	if err := SetSpaceOverride(vaultDir, "weekend-review", "pin"); err != nil {
		t.Fatalf("SetSpaceOverride pin: %v", err)
	}
	activePinned, _ := ActiveSpaces(vaultDir, wedMorning)
	if len(activePinned) != 2 {
		t.Fatalf("expected 2 active spaces after pinning weekend-review, got %d", len(activePinned))
	}

	// Seed an idea and a contextual-PII proposal, verify WebUI endpoints and CONSOLE.md ordering
	idea, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		Tier:        outbox.TierIdeasFeed,
		SourceSkill: "inbox-triage",
		Title:       "Draft Q4 partner sync agenda",
		Summary:     "Alice mentioned API milestones in thread.",
	}, time.Now())
	if err != nil {
		t.Fatalf("outbox.Add: %v", err)
	}

	_, err = approvals.CreateWithMetadata(vaultDir, "gmail_send", "Email external vendor", "echo send", "", "conv-1", map[string]string{
		"bodyPreview": "Wire details SSN 123-45-6789 included",
	})
	if err != nil {
		t.Fatalf("CreateWithMetadata: %v", err)
	}

	h := NewHandler(vaultDir)
	reqGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recGet.Code)
	}
	html := recGet.Body.String()
	if !strings.Contains(html, "Contextual PII Warning") {
		t.Fatalf("expected Contextual PII Warning badge in HTML, got:\n%s", html)
	}
	csrf := extractTestCSRFToken(t, html)

	// Dismiss idea via /api/ideas/action
	reqDismiss := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/ideas/action", strings.NewReader(`{"id":"`+idea.ID+`","action":"dismiss","reason":"Already handled"}`))
	reqDismiss.Header.Set("Content-Type", "application/json")
	reqDismiss.Header.Set("X-HQ-CSRF-Token", csrf)
	recDismiss := httptest.NewRecorder()
	h.ServeHTTP(recDismiss, reqDismiss)
	if recDismiss.Code != http.StatusOK || !strings.Contains(recDismiss.Body.String(), `"ok":true`) {
		t.Fatalf("POST /api/ideas/action failed (%d): %s", recDismiss.Code, recDismiss.Body.String())
	}

	// SyncMarkdownConsole succeeds without recreating retired CONSOLE.md.
	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "CONSOLE.md")); !os.IsNotExist(err) {
		t.Fatalf("expected retired CONSOLE.md absent, err=%v", err)
	}
}

func TestScheduledAutomationsVisibilityAndTriggerControls(t *testing.T) {
	vaultDir := t.TempDir()
	trigYAML := `schedules:
  - id: gmail-inbox-watch
    cron: "CRON_TZ=America/Los_Angeles */15 7-22 * * *"
    mode: daemon_gatekeeper
    skill: inbox-triage
  - id: morning-brief
    cron: "CRON_TZ=America/Los_Angeles 30 7 * * *"
    mode: front_desk_cron
    skill: morning-brief
`
	_ = os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(trigYAML), 0o600)

	h := NewHandler(vaultDir)
	reqGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recGet.Code)
	}
	csrf := extractTestCSRFToken(t, recGet.Body.String())
	if !strings.Contains(recGet.Body.String(), "Scheduled Automations") || !strings.Contains(recGet.Body.String(), "gmail-inbox-watch") {
		t.Fatalf("expected Scheduled Automations section in WebUI HTML")
	}

	reqPause := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/triggers/action", strings.NewReader(`{"id":"gmail-inbox-watch","action":"pause","reason":"maintenance"}`))
	reqPause.Header.Set("Content-Type", "application/json")
	reqPause.Header.Set("X-HQ-CSRF-Token", csrf)
	recPause := httptest.NewRecorder()
	h.ServeHTTP(recPause, reqPause)
	if recPause.Code != http.StatusOK || !strings.Contains(recPause.Body.String(), `"ok":true`) {
		t.Fatalf("POST /api/triggers/action pause failed (%d): %s", recPause.Code, recPause.Body.String())
	}

	reqState := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil)
	recState := httptest.NewRecorder()
	h.ServeHTTP(recState, reqState)
	var st DashboardState
	if err := json.Unmarshal(recState.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/state: %v", err)
	}
	if len(st.Schedules) != 2 || st.Schedules[0].Enabled || !st.Schedules[1].Enabled {
		t.Fatalf("expected gmail-inbox-watch paused and morning-brief enabled, got: %+v", st.Schedules)
	}

	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
}

func TestWebUIConcurrentStateSingleflightCacheInvalidationAndPollingJS(t *testing.T) {
	vaultDir := t.TempDir()
	h := NewHandler(vaultDir)

	reqRoot := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, reqRoot)
	if recRoot.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recRoot.Code)
	}
	html := recRoot.Body.String()
	if !strings.Contains(html, "scheduleNextRefresh") || !strings.Contains(html, "AbortController") || !strings.Contains(html, "visibilitychange") {
		t.Fatalf("expected non-reentrant scheduleNextRefresh + AbortController + visibilitychange in HTML")
	}
	if strings.Contains(html, "setInterval(refreshState") {
		t.Fatalf("expected legacy reentrant setInterval(refreshState) to be removed")
	}

	// Fire concurrent GET /api/state calls to exercise singleflight + cache under -race
	errs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		go func() {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				errs <- os.ErrInvalid
				return
			}
			errs <- nil
		}()
	}
	for i := 0; i < 12; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent GET /api/state failed: %v", err)
		}
	}

	// Mutating pending proposals must immediately invalidate the 2s read cache via Vault directory stamp
	prop, err := approvals.CreateWithMetadata(vaultDir, "release_publish", "Immediate cache invalidation check", "echo ok-now", "", "conv-cache-1", nil)
	if err != nil {
		t.Fatalf("approvals.CreateWithMetadata: %v", err)
	}
	reqAfter := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil)
	recAfter := httptest.NewRecorder()
	h.ServeHTTP(recAfter, reqAfter)
	var st DashboardState
	if err := json.Unmarshal(recAfter.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/state: %v", err)
	}
	if len(st.Pending) != 1 || st.Pending[0].ID != prop.ID {
		t.Fatalf("expected immediate cache invalidation after approvals.Create, got pending=%+v", st.Pending)
	}

	// Calling SyncMarkdownConsole succeeds without creating retired CONSOLE.md.
	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "CONSOLE.md")); !os.IsNotExist(err) {
		t.Fatalf("expected retired CONSOLE.md absent, err=%v", err)
	}
}

func TestSyncMarkdownConsoleForHookRefreshesCountsWithoutStaticFiles(t *testing.T) {
	vaultDir := t.TempDir()
	artDir := t.TempDir()
	if err := kernel.SetFrontDesk(vaultDir, "fd-hook-sync-0001", artDir); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}
	SyncMarkdownConsoleForHook(vaultDir, 2*time.Second)
	for _, p := range []string{
		filepath.Join(vaultDir, "CONSOLE.md"),
		filepath.Join(artDir, "hq_console.md"),
		filepath.Join(artDir, "hq_console.md.metadata.json"),
		filepath.Join(artDir, "hq_console_live.html"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected SyncMarkdownConsoleForHook not to create retired %s, err=%v", p, err)
		}
	}
}

func TestSyncMarkdownConsolePostCheckpointWatermark(t *testing.T) {
	tmp := t.TempDir()
	vaultDir := filepath.Join(tmp, "local")
	brainDir := filepath.Join(tmp, "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	fdID := "fd-compact-watermark-0001"
	fdArtDir := filepath.Join(brainDir, fdID)
	logDir := filepath.Join(fdArtDir, ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatalf("mkdir logDir: %v", err)
	}
	if err := kernel.SetFrontDesk(vaultDir, fdID, fdArtDir); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}
	transcriptPath := filepath.Join(logDir, "transcript.jsonl")

	writeLines := func(lines []string) {
		t.Helper()
		if err := os.WriteFile(transcriptPath, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatalf("write transcript: %v", err)
		}
	}

	// 1. Pre-compaction at 205k -> CRITICAL in live DashboardState
	preLines := []string{
		`{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":"2026-11-22T09:50:00Z","content":"Status?"}`,
		`{"step_index":1,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-11-22T09:50:02Z","input_tokens":20000,"cache_read_tokens":185000,"output_tokens":300,"content":"All green."}`,
	}
	writeLines(preLines)
	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole pre-compact: %v", err)
	}
	st1 := loadState(vaultDir, "")
	if st1.Observability.FrontDeskContextStatus != "CRITICAL" || st1.Observability.FrontDeskContextTokens != 205000 {
		t.Fatalf("expected CRITICAL 205k watermark pre-compact, got status=%s tokens=%d", st1.Observability.FrontDeskContextStatus, st1.Observability.FrontDeskContextTokens)
	}

	// 2. Append CHECKPOINT -> live DashboardState and doctor immediately show OK compacted state (not CRITICAL)
	postLines := append(append([]string{}, preLines...),
		`{"step_index":2,"type":"CHECKPOINT","source":"SYSTEM","created_at":"2026-11-22T09:55:00Z","input_tokens":10000,"cache_read_tokens":200000,"output_tokens":1600}`,
	)
	writeLines(postLines)
	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole post-compact: %v", err)
	}
	st2 := loadState(vaultDir, "")
	if st2.Observability.FrontDeskContextStatus != "OK" || !st2.Observability.FrontDeskCompactedPending || st2.Observability.FrontDeskCompactions != 1 {
		t.Fatalf("expected compacted OK watermark post-compact, got status=%s pending=%v compactions=%d", st2.Observability.FrontDeskContextStatus, st2.Observability.FrontDeskCompactedPending, st2.Observability.FrontDeskCompactions)
	}
	for _, chk := range st2.Health {
		if strings.Contains(chk.Detail, "205k / 512k (CRITICAL)") {
			t.Fatalf("expected doctor health row not to report stale CRITICAL: %+v", chk)
		}
	}

	// 3. Recovery on next turn PLANNER_RESPONSE at 42k -> normal OK numeric watermark
	recLines := append(append([]string{}, postLines...),
		`{"step_index":3,"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":"2026-11-22T09:58:00Z","content":"Next"}`,
		`{"step_index":4,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-11-22T09:58:02Z","input_tokens":12000,"cache_read_tokens":30000,"output_tokens":250,"content":"Done."}`,
	)
	writeLines(recLines)
	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole post-recovery: %v", err)
	}
	st3 := loadState(vaultDir, "")
	if st3.Observability.FrontDeskContextStatus != "OK" || st3.Observability.FrontDeskContextTokens != 42000 || st3.Observability.FrontDeskCompactions != 1 {
		t.Fatalf("expected 42k OK watermark after recovery, got status=%s tokens=%d compactions=%d", st3.Observability.FrontDeskContextStatus, st3.Observability.FrontDeskContextTokens, st3.Observability.FrontDeskCompactions)
	}
}

func TestConsoleHTMLHeadingsWrapMixedFlexContent(t *testing.T) {
	// h2 uses `display: flex; justify-content: space-between;`.
	// Any <h2> containing both direct non-whitespace text AND inline child elements (<span>, <code>, etc.)
	// will have those text nodes and child elements stretched apart across the full width.
	reH2 := regexp.MustCompile(`(?s)<h2>(.*?)</h2>`)
	for _, src := range []string{consoleHTML, needsMePartialHTML} {
		matches := reH2.FindAllStringSubmatch(src, -1)
		for _, m := range matches {
			inner := strings.TrimSpace(m[1])
			if inner == "" {
				continue
			}
			// If inner contains an HTML tag, it must start with an element (e.g. <span>...</span>) rather than raw text.
			if strings.Contains(inner, "<") && !strings.HasPrefix(inner, "<") {
				t.Errorf("<h2> mixes raw text and inline child element under flex space-between (wrap in <span>): <h2>%s</h2>", inner)
			}
		}
	}
	for _, want := range []string{
		`<h2><span>Today's Turn Journal (<span id="journal-count">{{len .TodayTurns}}</span>)</span></h2>`,
		`<h2><span>Active Priorities (<code>MEMORY.md</code>)</span></h2>`,
	} {
		if !strings.Contains(consoleHTML, want) {
			t.Errorf("expected wrapped heading %q in consoleHTML", want)
		}
	}
	for _, want := range []string{
		`<span>Needs Me (<span id="action-count">{{$c.N}}</span>)</span>`,
	} {
		if !strings.Contains(needsMePartialHTML, want) {
			t.Errorf("expected wrapped heading %q in needsMePartialHTML", want)
		}
	}
}

func TestWebUIStaleChatCronBadgeAndRemoveAction(t *testing.T) {
	vaultDir := t.TempDir()
	memDir := filepath.Join(vaultDir, "memory")
	if err := os.MkdirAll(memDir, 0o700); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}
	now := time.Now()
	staleArmedAt := now.Add(-14 * 24 * time.Hour).UTC().Format(time.RFC3339)
	freshArmedAt := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	fdConv := "fd-stale-cron-test"
	fdJSON := fmt.Sprintf(`{
  "conversationId": %q,
  "adHocCrons": [
    {"taskId": %q, "cron": "0 11,16 * * 1-5", "summary": "[Auto] Overdue Watch", "armedAt": %q},
    {"taskId": %q, "cron": "30 6 * * 1", "summary": "[Auto] Fresh Watch", "armedAt": %q}
  ],
  "updatedAt": %q
}`, fdConv, fdConv+"/task-1320", staleArmedAt, fdConv+"/task-9999", freshArmedAt, now.Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(memDir, "front_desk.json"), []byte(fdJSON), 0o600); err != nil {
		t.Fatalf("write front_desk.json: %v", err)
	}

	h := NewHandler(vaultDir)
	reqRoot := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, reqRoot)
	if recRoot.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recRoot.Code)
	}
	html := recRoot.Body.String()
	csrf := extractTestCSRFToken(t, html)

	if !strings.Contains(html, `<span class="badge badge-warn">stale</span>`) {
		t.Fatalf("expected warning stale badge in SSR HTML for overdue chat cron")
	}
	if !strings.Contains(html, `<span class="badge badge-pass">chat cron</span>`) {
		t.Fatalf("expected green chat cron badge in SSR HTML for fresh chat cron")
	}
	if !strings.Contains(html, `data-id="task-1320" data-trigger-op="remove">Remove</button>`) {
		t.Fatalf("expected Remove button for task-1320 in SSR HTML")
	}

	// Verify /api/state reflects stale vs fresh accurately
	reqState := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil)
	recState := httptest.NewRecorder()
	h.ServeHTTP(recState, reqState)
	var st DashboardState
	if err := json.Unmarshal(recState.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal /api/state: %v", err)
	}
	var gotStale, gotFresh *ScheduleSummaryRow
	for i := range st.Schedules {
		switch st.Schedules[i].ID {
		case "task-1320":
			gotStale = &st.Schedules[i]
		case "task-9999":
			gotFresh = &st.Schedules[i]
		}
	}
	if gotStale == nil || !gotStale.Stale || gotStale.StaleReason == "" || gotStale.NextRunHuman != "" {
		t.Fatalf("expected task-1320 stale with reason and empty NextRunHuman, got: %+v", gotStale)
	}
	if gotFresh == nil || gotFresh.Stale {
		t.Fatalf("expected task-9999 fresh (not stale), got: %+v", gotFresh)
	}

	// Verify SyncMarkdownConsole succeeds without recreating retired CONSOLE.md.
	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}

	// Verify POST /api/triggers/action remove deletes task-1320 cleanly and leaves task-9999 intact
	reqRem := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/triggers/action", strings.NewReader(`{"id":"task-1320","action":"remove"}`))
	reqRem.Header.Set("Content-Type", "application/json")
	reqRem.Header.Set("X-HQ-CSRF-Token", csrf)
	recRem := httptest.NewRecorder()
	h.ServeHTTP(recRem, reqRem)
	if recRem.Code != http.StatusOK || !strings.Contains(recRem.Body.String(), `"ok":true`) {
		t.Fatalf("POST /api/triggers/action remove failed (%d): %s", recRem.Code, recRem.Body.String())
	}

	fdAfter, ok := kernel.GetFrontDesk(vaultDir)
	if !ok || len(fdAfter.AdHocCrons) != 1 || fdAfter.AdHocCrons[0].TaskID != fdConv+"/task-9999" {
		t.Fatalf("expected only task-9999 remaining in AdHocCrons, got: %+v", fdAfter.AdHocCrons)
	}
}

func TestNewHandlerWithOptionsReadOnlyRejectsMutations(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}

	h := NewHandlerWithOptions(vaultDir, HandlerOptions{ReadOnly: true})

	// GET /healthz reports readOnly=true
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/healthz", nil))
	if recHealth.Code != http.StatusOK || !strings.Contains(recHealth.Body.String(), `"readOnly":true`) {
		t.Fatalf("expected /healthz 200 with readOnly:true, got %d: %s", recHealth.Code, recHealth.Body.String())
	}

	// GET / and GET /api/state succeed in read-only mode
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if recRoot.Code != http.StatusOK {
		t.Fatalf("expected GET / 200 in read-only mode, got %d", recRoot.Code)
	}
	csrf := extractTestCSRFToken(t, recRoot.Body.String())

	recState := httptest.NewRecorder()
	h.ServeHTTP(recState, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil))
	if recState.Code != http.StatusOK {
		t.Fatalf("expected GET /api/state 200 in read-only mode, got %d", recState.Code)
	}

	// All mutating POST endpoints must be rejected with 403 Forbidden even with a valid CSRF token
	for _, path := range []string{"/api/approve", "/api/reject", "/api/events", "/api/triggers/action", "/api/tasks/complete"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242"+path, strings.NewReader(`{"id":"test"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "read-only mode") {
			t.Fatalf("expected POST %s to return 403 read-only mode, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestConsoleMDRendersArmedTimers(t *testing.T) {
	vaultDir := t.TempDir()
	fdID := "00000000-0000-4000-8000-00000000fd01"
	if err := kernel.SetFrontDesk(vaultDir, fdID, ""); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}
	now := time.Now().UTC()
	fu, err := timers.SetFollowUp(vaultDir, timers.FollowUpRequest{
		InDuration: 30 * time.Minute,
		SessionID:  fdID,
		Title:      "Follow up on staging deploy",
		Prompt:     "Verify rollout health",
	}, now)
	if err != nil {
		t.Fatalf("SetFollowUp: %v", err)
	}
	sc, err := timers.SetSchedule(vaultDir, timers.ScheduleRequest{
		ID:       "release-watch",
		CronExpr: "0 9 * * 1-5",
		Title:    "Daily Release Watch",
		Prompt:   "Check release notes",
	}, now)
	if err != nil {
		t.Fatalf("SetSchedule: %v", err)
	}

	h := NewHandler(vaultDir)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/timers", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/timers failed: %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		fu.ID,
		"Follow up on staging deploy",
		sc.ID,
		"0 9 * * 1-5",
		"Daily Release Watch",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /api/state to contain %q, got:\n%s", want, body)
		}
	}
}

func TestConsoleTokens24hWindowAndActiveTimezoneLabel(t *testing.T) {
	vaultDir := t.TempDir()
	cfgYAML := "attention:\n  quiet_hours:\n    tz: \"America/Los_Angeles\"\n"
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	wantAbbr := time.Now().In(loc).Format("MST")

	h := NewHandler(vaultDir)
	recHTML := httptest.NewRecorder()
	h.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if recHTML.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recHTML.Code)
	}
	html := recHTML.Body.String()
	for _, want := range []string{
		`data-win="24h"`,
		fmt.Sprintf("Today (%s) Uncached", wantAbbr),
		fmt.Sprintf("Today (%s) Est. Cost", wantAbbr),
		fmt.Sprintf("Uncached Burn (Today · %s)", wantAbbr),
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected Console HTML to contain %q", want)
		}
	}

	recState := httptest.NewRecorder()
	h.ServeHTTP(recState, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil))
	if recState.Code != http.StatusOK {
		t.Fatalf("GET /api/state failed: %d", recState.Code)
	}
	var payload struct {
		Observability struct {
			ActiveTimezone     string                 `json:"activeTimezone"`
			ActiveTimezoneAbbr string                 `json:"activeTimezoneAbbr"`
			Windows            map[string]interface{} `json:"windows"`
		} `json:"observability"`
	}
	if err := json.Unmarshal(recState.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /api/state: %v", err)
	}
	if payload.Observability.ActiveTimezone != "America/Los_Angeles" || payload.Observability.ActiveTimezoneAbbr != wantAbbr {
		t.Fatalf("unexpected active timezone in /api/state: %+v", payload.Observability)
	}
	if _, ok := payload.Observability.Windows["24h"]; !ok {
		t.Fatalf("expected windows[\"24h\"] in /api/state, got %+v", payload.Observability.Windows)
	}
}

func TestConsoleSyncSidebarQuerySucceedsWithCSRF(t *testing.T) {
	vaultDir := t.TempDir()
	h := NewHandler(vaultDir)

	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if recRoot.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recRoot.Code)
	}
	if !strings.Contains(recRoot.Body.String(), `onclick="manualRefreshState(this)"`) {
		t.Fatalf("expected Refresh button to invoke manualRefreshState(this)")
	}
	csrf := extractTestCSRFToken(t, recRoot.Body.String())

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/console-sync?sidebar=1", nil)
	req.Header.Set("X-HQ-CSRF-Token", csrf)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("POST /api/console-sync?sidebar=1 failed (%d): %s", rec.Code, rec.Body.String())
	}
}

func TestConsoleKeyboardShortcutsMatchTabOrder(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler(t.TempDir()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", rec.Code)
	}
	page := rec.Body.String()

	tabs := regexp.MustCompile(`<button[^>]*role="tab" data-tab="(\w+)" title="Shortcut: (\d)">`).FindAllStringSubmatch(page, -1)
	want := []string{"needs_me", "work", "memory", "tokens", "ops"}
	if len(tabs) != len(want) {
		t.Fatalf("expected %d tabs with a shortcut hint, got %d", len(want), len(tabs))
	}
	for i, tab := range tabs {
		if tab[1] != want[i] || tab[2] != fmt.Sprint(i+1) {
			t.Errorf("tab %d: got %s with shortcut %s, want %s with shortcut %d", i+1, tab[1], tab[2], want[i], i+1)
		}
	}
	for _, snippet := range []string{
		`id="btn-refresh" title="Shortcut: r"`,
		`document.addEventListener('keydown', (e) => {`,
		`if (e.defaultPrevented || e.repeat || e.metaKey || e.ctrlKey || e.altKey) return;`,
		`el.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"])')`,
	} {
		if !strings.Contains(page, snippet) {
			t.Errorf("expected %q in the console page", snippet)
		}
	}
}

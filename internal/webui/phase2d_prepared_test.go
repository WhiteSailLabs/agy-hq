package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
)

func extractCSRFFromHTML(t *testing.T, body string) string {
	t.Helper()
	re := regexp.MustCompile(`<meta name="hq-csrf-token" content="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if len(m) < 2 || m[1] == "" {
		t.Fatalf("CSRF token meta tag not found")
	}
	return m[1]
}

func TestPhase2DPreparedFeedEndpointsAndSecurity(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)

	// Confirm zero native confirm() / prompt() calls remain in console.html.
	reNativeModal := regexp.MustCompile(`\b(?:window\.)?(?:confirm|prompt)\s*\(`)
	if m := reNativeModal.FindString(consoleHTML); m != "" {
		t.Fatalf("console.html still contains native modal call %q", m)
	}

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "Echo prepared",
		CommandArgv: []string{"/bin/echo", "ok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	item, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:            "prep-1",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		Connector:     "github",
		Account:       "home",
		Scope:         "SECRET_SCOPE",
		SuggestedSlug: "secret-suggested-slug",
		ThreadKey:     "org/repo/pull/99-secret-slug",
		Title:         "SECRET_TAINTED_TITLE",
		Summary:       "SECRET_TAINTED_SUMMARY",
		PrepCompleted: true,
		PrepSummary:   "Checked PR diff",
		DeadlineAt:    now.Add(3 * time.Hour).Format(time.RFC3339),
		BodyMarkdown:  "# Brief\n\nSafe text with <script>alert(1)</script>.",
		ProposalIDs:   []string{prop.ID},
		Decisions: []outbox.DecisionOption{
			{ID: "app", Label: "Approve", Kind: outbox.ActionApproveProposal, ProposalID: prop.ID},
		},
		Evidence: []outbox.EvidenceRef{
			{Label: "PR #99", URL: "https://example.com/pr/99"},
		},
	}, outbox.AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	localItem, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:            "prep-local-1",
		Tier:          outbox.TierInterrupt,
		Tainted:       false,
		Title:         "Trusted Local Brief",
		Summary:       "Local summary",
		PrepCompleted: true,
		BodyMarkdown:  "# Local\n\nTrusted details here.",
	}, outbox.AddOptions{}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	h := NewHandler(vaultDir)

	// 1. GET / sets Cache-Control: no-store + strict CSP header and renders Needs Me + CSRF token.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /: code=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	gotCSP := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{
		"default-src 'self'",
		"img-src 'self' data:",
		"frame-src 'self'",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'self'",
	} {
		if !strings.Contains(gotCSP, directive) {
			t.Fatalf("GET / CSP missing %q, got %q", directive, gotCSP)
		}
	}
	if !strings.Contains(rec.Body.String(), `id="needs-me-root"`) || !strings.Contains(rec.Body.String(), "SIGN (") {
		t.Fatalf("expected unified Needs Me root and SIGN lane in GET /")
	}
	csrf := extractCSRFFromHTML(t, rec.Body.String())

	// 2. GET /api/briefs/prep-1 returns strict CSP + no-store; traversal rejected; symlink rejected.
	recB := httptest.NewRecorder()
	h.ServeHTTP(recB, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/briefs/prep-1", nil))
	if recB.Code != http.StatusOK || recB.Header().Get("Content-Security-Policy") != outbox.BriefCSP || recB.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /api/briefs/prep-1: code=%d csp=%q cc=%q", recB.Code, recB.Header().Get("Content-Security-Policy"), recB.Header().Get("Cache-Control"))
	}
	if strings.Contains(recB.Body.String(), "<script>") {
		t.Fatalf("brief leaked raw script tag")
	}
	recTrav := httptest.NewRecorder()
	h.ServeHTTP(recTrav, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/briefs/..%2Fsecret", nil))
	if recTrav.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on traversal brief id, got %d", recTrav.Code)
	}
	decoy := filepath.Join(t.TempDir(), "decoy.html")
	_ = os.WriteFile(decoy, []byte("secret"), 0o600)
	_ = os.Symlink(decoy, filepath.Join(outbox.BriefDir(vaultDir), "sym-brief.html"))
	recSym := httptest.NewRecorder()
	h.ServeHTTP(recSym, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/briefs/sym-brief", nil))
	if recSym.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on symlinked brief, got %d", recSym.Code)
	}

	// 2b. GET /api/briefs/<id>?format=json serves raw Markdown + tainted flag + no-store, and rejects symlinked .md.
	recJSON := httptest.NewRecorder()
	h.ServeHTTP(recJSON, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/briefs/prep-1?format=json", nil))
	if recJSON.Code != http.StatusOK || recJSON.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /api/briefs/prep-1?format=json: code=%d cc=%q", recJSON.Code, recJSON.Header().Get("Cache-Control"))
	}
	var briefJSON struct {
		OK       bool                 `json:"ok"`
		ID       string               `json:"id"`
		Markdown string               `json:"markdown"`
		Tainted  bool                 `json:"tainted"`
		Evidence []outbox.EvidenceRef `json:"evidence"`
	}
	if err := json.Unmarshal(recJSON.Body.Bytes(), &briefJSON); err != nil || !briefJSON.OK || !briefJSON.Tainted || !strings.Contains(briefJSON.Markdown, "# Brief") || len(briefJSON.Evidence) != 1 {
		t.Fatalf("unexpected JSON brief response: %s (%v)", recJSON.Body.String(), err)
	}
	recLocalJSON := httptest.NewRecorder()
	h.ServeHTTP(recLocalJSON, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/briefs/prep-local-1?format=json", nil))
	var localBriefJSON struct {
		OK      bool `json:"ok"`
		Tainted bool `json:"tainted"`
	}
	if err := json.Unmarshal(recLocalJSON.Body.Bytes(), &localBriefJSON); err != nil || !localBriefJSON.OK || localBriefJSON.Tainted {
		t.Fatalf("expected untainted local brief tainted=false, got: %s", recLocalJSON.Body.String())
	}
	decoyMD := filepath.Join(t.TempDir(), "decoy.md")
	_ = os.WriteFile(decoyMD, []byte("secret"), 0o600)
	_ = os.Symlink(decoyMD, filepath.Join(outbox.BriefDir(vaultDir), "sym-md.md"))
	recSymMD := httptest.NewRecorder()
	h.ServeHTTP(recSymMD, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/briefs/sym-md?format=json", nil))
	if recSymMD.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on symlinked brief .md, got %d", recSymMD.Code)
	}

	postJSON := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 3. POST /api/prepared/act returns 409 Conflict on stale revision, wrong SHA, and missing SHA.
	if rr := postJSON("/api/prepared/act", `{"itemID":"prep-1","optID":"app","renderedProposalSHA256":"`+prop.SHA256+`","itemRevision":99}`); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale revision, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := postJSON("/api/prepared/act", `{"itemID":"prep-1","optID":"app","renderedProposalSHA256":"000000000000","itemRevision":1}`); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on wrong SHA, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := postJSON("/api/prepared/act", `{"itemID":"prep-1","optID":"app","itemRevision":1}`); rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on missing SHA, got %d: %s", rr.Code, rr.Body.String())
	}

	// Matching SHA + revision executes 200 OK.
	if rr := postJSON("/api/prepared/act", `{"itemID":"prep-1","optID":"app","renderedProposalSHA256":"`+item.Decisions[0].ProposalSHA+`","itemRevision":1}`); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on matching SHA+rev, got %d: %s", rr.Code, rr.Body.String())
	}

	// 4. POST /api/prepared/open-thread (PR-2b): tainted item passes ONLY opaque itemID,
	// uses [Task:prepared] naming, and registers via OnCascadeCreated before returning.
	prevSpawner := preparedThreadSpawner
	defer func() { preparedThreadSpawner = prevSpawner }()
	var gotTitle, gotPrompt string
	var gotRequireLS bool
	var registeredBeforeReturn bool
	nextConvID := "11111111-1111-4111-8111-111111111111"
	preparedThreadSpawner = func(_, title, prompt, _ string, requireLS bool, onCreated func(string)) (string, error) {
		gotTitle, gotPrompt, gotRequireLS = title, prompt, requireLS
		if onCreated != nil {
			onCreated(nextConvID)
		}
		if _, found := kernel.FindTaskByConversationID(vaultDir, nextConvID); found {
			registeredBeforeReturn = true
		}
		return nextConvID, nil
	}
	rrOpen := postJSON("/api/prepared/open-thread", `{"id":"prep-1"}`)
	if rrOpen.Code != http.StatusOK {
		t.Fatalf("open-thread tainted failed: %d %s", rrOpen.Code, rrOpen.Body.String())
	}
	if !gotRequireLS {
		t.Fatalf("expected RequireLS=true for tainted open-thread spawn (RFC-0040 F17)")
	}
	if !registeredBeforeReturn {
		t.Fatalf("expected tainted Open Thread task registered inside OnCascadeCreated before return")
	}
	taintedTask, found := kernel.FindTaskByConversationID(vaultDir, nextConvID)
	if !found {
		t.Fatalf("expected tainted task registered in tasks.json")
	}
	if taintedTask.TaskSlug != "prepared-prep-1" || taintedTask.Scope != "prepared" || taintedTask.Tier != "standard" || taintedTask.Kind != "task" || taintedTask.Title != "[Task:prepared] Review prep-1" {
		t.Fatalf("unexpected tainted task metadata: %+v", taintedTask)
	}
	if gotTitle != "[Task:prepared] Review prep-1" {
		t.Fatalf("expected sidebar title [Task:prepared] Review prep-1, got %q", gotTitle)
	}
	taintedBlob := strings.Join([]string{gotTitle, gotPrompt, rrOpen.Body.String(), taintedTask.TaskSlug, taintedTask.Title, taintedTask.Scope, taintedTask.LastSummary}, "\n")
	for _, secret := range []string{"SECRET_TAINTED_TITLE", "SECRET_TAINTED_SUMMARY", "pull/99-secret-slug", "github", "SECRET_SCOPE", "secret-suggested-slug"} {
		if strings.Contains(strings.ToLower(taintedBlob), strings.ToLower(secret)) {
			t.Fatalf("PR-2b leak: tainted Open Thread contained %q\nblob=%q", secret, taintedBlob)
		}
	}
	if !strings.Contains(gotPrompt, "hq watch read --outbox-id=prep-1") {
		t.Fatalf("expected opaque --outbox-id prompt, got %q", gotPrompt)
	}
	// Re-opening the same live tainted thread reuses the existing reader idempotently (RFC-0040 §2.3 resume_review).
	nextConvID = "22222222-2222-4222-8222-222222222222"
	if rr := postJSON("/api/prepared/open-thread", `{"id":"prep-1"}`); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"reused":true`) || !strings.Contains(rr.Body.String(), "11111111-1111-4111-8111-111111111111") {
		t.Fatalf("expected idempotent reuse of live same-thread reader, got %d %s", rr.Code, rr.Body.String())
	}
	// Once the first reader is archived, re-opening spawns a new reader with a disambiguated slug.
	taintedTask.Status = "archived"
	_ = kernel.RegisterTask(vaultDir, taintedTask)
	if rr := postJSON("/api/prepared/open-thread", `{"id":"prep-1"}`); rr.Code != http.StatusOK {
		t.Fatalf("second open-thread tainted after archive failed: %d %s", rr.Code, rr.Body.String())
	}
	secondTask, found := kernel.FindTaskByConversationID(vaultDir, nextConvID)
	if !found || secondTask.TaskSlug != "prepared-prep-1-22222222" {
		t.Fatalf("expected disambiguated slug prepared-prep-1-22222222, got found=%v task=%+v", found, secondTask)
	}
	if firstStill, ok := kernel.FindTaskByConversationID(vaultDir, "11111111-1111-4111-8111-111111111111"); !ok || firstStill.TaskSlug != "prepared-prep-1" {
		t.Fatalf("second open-thread overwrote first task: ok=%v task=%+v", ok, firstStill)
	}
	// Untainted item pre-loads body and uses [Task:<scope>] convention (also via fallback return path when onCreated is skipped).
	nextConvID = "33333333-3333-4333-8333-333333333333"
	preparedThreadSpawner = func(_, title, prompt, _ string, requireLS bool, _ func(string)) (string, error) {
		gotTitle, gotPrompt, gotRequireLS = title, prompt, requireLS
		return nextConvID, nil
	}
	if rr := postJSON("/api/prepared/open-thread", `{"id":"`+localItem.ID+`"}`); rr.Code != http.StatusOK {
		t.Fatalf("open-thread local failed: %d %s", rr.Code, rr.Body.String())
	}
	if gotTitle != "[Task:prepared] Trusted Local Brief" || !strings.Contains(gotPrompt, "Trusted details here.") {
		t.Fatalf("expected untainted brief pre-loaded with [Task:prepared] title, got title=%q prompt=%q", gotTitle, gotPrompt)
	}
	localTask, found := kernel.FindTaskByConversationID(vaultDir, nextConvID)
	if !found || localTask.TaskSlug != "prepared-prep-local-1" || localTask.Title != "[Task:prepared] Trusted Local Brief" || localTask.Scope != "prepared" {
		t.Fatalf("unexpected local task metadata: found=%v task=%+v", found, localTask)
	}

	// 5. Resolve + Undo + Snooze + Not Useful (PR-4: only userNote written to explicit.md).
	rrRes := postJSON("/api/prepared/resolve", `{"id":"`+localItem.ID+`"}`)
	if rrRes.Code != http.StatusOK {
		t.Fatalf("resolve failed: %d %s", rrRes.Code, rrRes.Body.String())
	}
	var resBody struct {
		PreviousStatus string `json:"previousStatus"`
	}
	_ = json.Unmarshal(rrRes.Body.Bytes(), &resBody)
	if rr := postJSON("/api/prepared/undo", `{"id":"`+localItem.ID+`","previousStatus":"`+resBody.PreviousStatus+`"}`); rr.Code != http.StatusOK {
		t.Fatalf("undo failed: %d %s", rr.Code, rr.Body.String())
	}
	fb := now.Add(2 * time.Hour).Format(time.RFC3339)
	if rr := postJSON("/api/prepared/snooze", `{"id":"`+localItem.ID+`","wakePredicate":{"kind":"time","fallbackAt":"`+fb+`"}}`); rr.Code != http.StatusOK {
		t.Fatalf("snooze failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := postJSON("/api/prepared/not-useful", `{"id":"prep-1","userNote":"weekly digest noise"}`); rr.Code != http.StatusOK {
		t.Fatalf("not-useful failed: %d %s", rr.Code, rr.Body.String())
	}
	expRules := proactive.LoadExplicitRules(vaultDir)
	if !strings.Contains(expRules, "Avoid: weekly digest noise") || strings.Contains(expRules, "SECRET_TAINTED") {
		t.Fatalf("PR-4 mismatch in explicit.md: %q", expRules)
	}
}

func TestPhase2DConsoleSocketPrecedenceAndListen(t *testing.T) {
	if got := ResolveConsoleSocketPath("", "/tmp/a.sock", "/tmp/b.sock"); got != "/tmp/a.sock" {
		t.Fatalf("expected flag precedence, got %q", got)
	}
	if got := ResolveConsoleSocketPath("", "", "/tmp/b.sock"); got != "/tmp/b.sock" {
		t.Fatalf("expected daemon.json precedence, got %q", got)
	}
	if _, err := ListenConsoleSocket("/" + strings.Repeat("x", 105) + "/c.sock"); err == nil {
		t.Fatalf("expected >100-byte socket path rejected")
	}
	dir, err := os.MkdirTemp("/tmp", "hqsock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := ListenConsoleSocket(sock)
	if err != nil {
		t.Fatalf("ListenConsoleSocket: %v", err)
	}
	defer ln.Close()
	fi, err := os.Lstat(sock)
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected 0600 unix socket, got mode=%v err=%v", fi.Mode(), err)
	}
	// Symlink target refused.
	sym := filepath.Join(dir, "sym.sock")
	_ = os.Symlink(sock, sym)
	if _, err := ListenConsoleSocket(sym); err == nil {
		t.Fatalf("expected symlinked socket rejected")
	}

	// Stale auto-derived default socket refreshes to the active standalone layout,
	// while an explicit custom daemon.json socket path is preserved.
	t.Setenv("PLUGIN_DATA", "")
	t.Setenv("ANTIGRAVITY_EXECUTABLE_DATA_DIR", "")
	t.Setenv("HQ_HOME_DIR", dir)
	appDir := filepath.Join(dir, "a")
	cfgDir := filepath.Join(dir, "c")
	vaultDir := filepath.Join(dir, "v")
	manifest := filepath.Join(cfgDir, "sidecars", "agy-hq-console", "sidecar.json")
	_ = os.MkdirAll(filepath.Dir(manifest), 0o755)
	_ = os.MkdirAll(appDir, 0o700)
	_ = os.MkdirAll(vaultDir, 0o700)
	_ = os.WriteFile(manifest, []byte(`{"sandbox":{}}`), 0o644)
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", appDir)
	t.Setenv("ANTIGRAVITY_CONFIG_DIR", cfgDir)

	stale := filepath.Join(appDir, "sidecar_data", "agy-hq", "agy-hq-console", "c.sock")
	want := filepath.Join(appDir, "sidecar_data", "agy-hq-console", "data", "c.sock")
	if got := ResolveConsoleSocketPath(vaultDir, "", stale); got != want {
		t.Fatalf("expected stale default refreshed to %q, got %q", want, got)
	}
	if got := ResolveConsoleSocketPath(vaultDir, "", "/tmp/custom-hq.sock"); got != "/tmp/custom-hq.sock" {
		t.Fatalf("expected custom recorded socket preserved, got %q", got)
	}
	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "CONSOLE.md")); !os.IsNotExist(err) {
		t.Fatalf("expected retired CONSOLE.md absent after SyncMarkdownConsole, err=%v", err)
	}
}

func TestBuildOpenThreadSpecNaming(t *testing.T) {
	vaultDir := t.TempDir()

	scoped := buildOpenThreadSpec(vaultDir, outbox.OutboxItem{
		ID:            "prep-scoped",
		Scope:         "Finance",
		SuggestedSlug: "Q4 Tax Check",
		Title:         "Review quarterly estimate",
		Summary:       "Due next Friday",
	})
	if scoped.Scope != "finance" || scoped.Slug != "q4-tax-check" || scoped.Title != "[Task:finance] Review quarterly estimate" || scoped.Summary != "Due next Friday" {
		t.Fatalf("unexpected scoped spec: %+v", scoped)
	}

	alreadyPrefixed := buildOpenThreadSpec(vaultDir, outbox.OutboxItem{
		ID:            "prep-ops",
		Scope:         "ops",
		SuggestedSlug: "conv-deadbeef",
		Title:         "[Task:ops] Rotate staging cert",
	})
	if alreadyPrefixed.Title != "[Task:ops] Rotate staging cert" || alreadyPrefixed.Slug != "ops-prep-ops" {
		t.Fatalf("unexpected already-prefixed spec: %+v", alreadyPrefixed)
	}

	empty := buildOpenThreadSpec(vaultDir, outbox.OutboxItem{ID: "prep-empty"})
	if empty.Scope != "prepared" || empty.Slug != "prepared-prep-empty" || empty.Title != "[Task:prepared] Prepared Item prep-empty" {
		t.Fatalf("unexpected empty spec: %+v", empty)
	}

	tainted := buildOpenThreadSpec(vaultDir, outbox.OutboxItem{
		ID:            "idea-999-abcdef01",
		Tainted:       true,
		Scope:         "private-scope",
		SuggestedSlug: "private-slug",
		Title:         "Private Subject",
		Summary:       "Private Body",
		Connector:     "mail",
	})
	if tainted.Scope != "prepared" || tainted.Slug != "prepared-idea-999-abcdef01" || tainted.Title != "[Task:prepared] Review idea-999-abcdef01" || tainted.Summary != "Reviewing prepared item idea-999-abcdef01" {
		t.Fatalf("unexpected tainted spec: %+v", tainted)
	}
}

func TestConsoleThemeTokensAvoidHostSurfaceCollisions(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("assets", "console.html"))
	if err != nil {
		t.Fatalf("read console.html: %v", err)
	}
	html := string(raw)
	for _, want := range []string{
		"color-scheme: dark;",
		"--hq-bg: var(--background, #0b0f19);",
		"--hq-card: var(--card, #111625);",
		"--hq-muted: var(--muted-foreground, #94a3b8);",
		"--hq-muted: color-mix(in srgb, var(--muted-foreground, #94a3b8) 85%, var(--foreground, #f1f5f9));",
		"--hq-accent: color-mix(in srgb, var(--accent, var(--primary, #38bdf8)) 72%, var(--foreground, #f1f5f9));",
		"--hq-text: var(--foreground, #f1f5f9);",
		"--hq-text-secondary: var(--secondary-foreground, #cbd5e1);",
		":root[data-hq-theme=\"light\"] {",
		"background: var(--hq-bg) !important;",
		"color: var(--hq-text) !important;",
		".hq-shell {",
		".hq-popover select option {",
		"fill=\"var(--hq-muted)\"",
		"hq_sidecar_theme_v1",
		"event.source !== window.parent",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("console.html missing expected theme mapping %q", want)
		}
	}
	// Host theme bridges inject --muted as a surface background token; never use it as a text color,
	// redefine colliding names in :root, or leave dark-only text hex literals on status labels.
	for _, banned := range []string{
		"color: var(--muted)",
		"color:var(--muted)",
		"    --muted:",
		"    --card:",
		"    --border:",
		"    --accent:",
		"color:#fcd34d",
		"color:#fca5a5",
		"color: #fcd34d",
		"color: #fca5a5",
		"fill=\"#94a3b8\"",
	} {
		if strings.Contains(html, banned) {
			t.Fatalf("console.html must not contain host-colliding or dark-only literal %q", banned)
		}
	}
	var liveBuf strings.Builder
	if err := pageTmpl.Execute(&liveBuf, DashboardState{BuildCommit: "abc1234"}); err != nil {
		t.Fatalf("render live console.html: %v", err)
	}
	for _, want := range []string{"initHostThemeSync", `id="build-commit"`, `data-build-commit="abc1234"`, ` (reload for `, `var(--hq-warn-fg)`} {
		if !strings.Contains(liveBuf.String(), want) {
			t.Fatalf("live console.html missing build-commit contract %q", want)
		}
	}
}

func TestPreparedResearchEndpointBifurcationAndGuards(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)

	taintedItem, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:            "res-tainted-1",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thread-secret-99",
		Title:         "SECRET_TAINTED_SUBJECT",
		Summary:       "SECRET_TAINTED_BODY",
		PrepCompleted: true,
		PrepSummary:   "Initial triage recommendation",
	}, outbox.AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	localItem, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:            "res-local-1",
		Tier:          outbox.TierBriefRollup,
		Tainted:       false,
		Title:         "Local Architecture Note",
		Summary:       "Check local repo history",
		PrepCompleted: true,
	}, outbox.AddOptions{}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	h := NewHandler(vaultDir)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	csrf := extractCSRFFromHTML(t, getRec.Body.String())

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/prepared/research", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	prevLS := lsReachableCheck
	defer func() { lsReachableCheck = prevLS }()

	// 1. 404 for unknown item.
	lsReachableCheck = func(string) bool { return true }
	if rr := post(`{"id":"does-not-exist","itemRevision":1}`); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing card, got %d: %s", rr.Code, rr.Body.String())
	}

	// 2. 409 on stale revision.
	if rr := post(`{"id":"` + taintedItem.ID + `","itemRevision":99}`); rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"conflict":true`) {
		t.Fatalf("expected 409 conflict on stale itemRevision, got %d: %s", rr.Code, rr.Body.String())
	}

	// 3. 503 when LS is unreachable.
	lsReachableCheck = func(string) bool { return false }
	if rr := post(`{"id":"` + taintedItem.ID + `","itemRevision":1}`); rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), `"code":"ls_unavailable"`) {
		t.Fatalf("expected 503 ls_unavailable when LS offline, got %d: %s", rr.Code, rr.Body.String())
	}

	// 4. 202 Accepted for tainted item -> ProfileBackgroundReadOnly event, zero direct taint ledger write, opaque title/prompt.
	lsReachableCheck = func(string) bool { return true }
	rrT := post(`{"id":"` + taintedItem.ID + `","itemRevision":1}`)
	if rrT.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for tainted deep research, got %d: %s", rrT.Code, rrT.Body.String())
	}
	evs, err := events.List(vaultDir, "", false, 0)
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 enqueued event, got len=%d err=%v", len(evs), err)
	}
	tev := evs[0]
	if tev.Source != "connector:gmail" || tev.ScopeKey != "research:res-tainted-1" || !tev.TaintOnSpawn {
		t.Fatalf("unexpected tainted event envelope: %+v", tev)
	}
	for k, want := range map[string]string{
		"authz_profile": "background_read_only",
		"connector":     "gmail",
		"account":       "work",
		"thread_key":    "thread-secret-99",
		"max_runtime":   "10m",
		"lease_ttl":     "5m",
		"open_card_ids": "res-tainted-1",
		"require_ls":    "1",
	} {
		if tev.Metadata[k] != want {
			t.Fatalf("tainted event metadata[%q] = %q, want %q", k, tev.Metadata[k], want)
		}
	}
	if strings.Contains(tev.Title+tev.Prompt, "SECRET_TAINTED") {
		t.Fatalf("tainted event leaked raw title/summary: title=%q prompt=%q", tev.Title, tev.Prompt)
	}
	if _, statErr := os.Stat(filepath.Join(vaultDir, "private", "taint", "ledger.jsonl")); !os.IsNotExist(statErr) {
		t.Fatalf("expected zero direct taint ledger writes from HTTP handler, statErr=%v", statErr)
	}
	if q := kernel.LoadQuota(vaultDir); q.PrepSpawnsToday != 1 {
		t.Fatalf("expected PrepSpawnsToday=1, got %d", q.PrepSpawnsToday)
	}

	// 5. 409 Singleflight while research:<id> is already pending/leased.
	if rr := post(`{"id":"` + taintedItem.ID + `","itemRevision":1}`); rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"research_in_flight"`) {
		t.Fatalf("expected 409 singleflight conflict, got %d: %s", rr.Code, rr.Body.String())
	}

	// 6. 202 Accepted for untainted item -> console_research + work-ahead-prep + research_target_card_id.
	rrU := post(`{"id":"` + localItem.ID + `","itemRevision":1}`)
	if rrU.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for untainted deep research, got %d: %s", rrU.Code, rrU.Body.String())
	}
	evs, _ = events.List(vaultDir, "", false, 0)
	if len(evs) != 2 {
		t.Fatalf("expected 2 active events, got %d", len(evs))
	}
	var uev events.Event
	for _, e := range evs {
		if e.ScopeKey == "research:res-local-1" {
			uev = e
		}
	}
	if uev.Source != "console_research" || uev.TaintOnSpawn || uev.Skill != "work-ahead-prep" {
		t.Fatalf("unexpected untainted event envelope: %+v", uev)
	}
	for k, want := range map[string]string{
		"research_target_card_id": "res-local-1",
		"work_ahead_prep":         "1",
		"require_ls":              "1",
	} {
		if uev.Metadata[k] != want {
			t.Fatalf("untainted event metadata[%q] = %q, want %q", k, uev.Metadata[k], want)
		}
	}
	if q := kernel.LoadQuota(vaultDir); q.PrepSpawnsToday != 2 {
		t.Fatalf("expected PrepSpawnsToday=2, got %d", q.PrepSpawnsToday)
	}

	// 7. 429 Too Many Requests when daily prep quota exhausted.
	thirdItem, _, _ := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID: "res-local-3", Tier: outbox.TierInterrupt, Title: "Third", Summary: "s", PrepCompleted: true,
	}, outbox.AddOptions{}, now.Add(2*time.Minute))
	_ = kernel.UpdateQuota(vaultDir, func(st *kernel.QuotaState) (bool, error) {
		st.PrepSpawnsToday = proactive.DefaultMaxDailyPrepSpawns
		return true, nil
	})
	if rr := post(`{"id":"` + thirdItem.ID + `","itemRevision":1}`); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when daily prep quota reached, got %d: %s", rr.Code, rr.Body.String())
	}

	// 8. Server-side SIGN (RT-9), closed-card, and tainted missing connector/thread guards.
	_ = kernel.UpdateQuota(vaultDir, func(st *kernel.QuotaState) (bool, error) {
		st.PrepSpawnsToday = 0
		return true, nil
	})
	liveProp, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "Live SIGN approval",
		CommandArgv: []string{"/bin/echo", "sign-ok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	signCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:            "res-sign-1",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thread-sign-1",
		Title:         "SIGN card",
		Summary:       "Has pending proposal",
		PrepCompleted: true,
		ProposalIDs:   []string{liveProp.ID},
	}, outbox.AddOptions{}, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	// Both omitted itemRevision and explicit itemRevision must return 409 has_pending_proposals.
	for _, body := range []string{
		`{"id":"` + signCard.ID + `"}`,
		`{"id":"` + signCard.ID + `","itemRevision":1}`,
	} {
		rr := post(body)
		if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"code":"has_pending_proposals"`) {
			t.Fatalf("expected 409 has_pending_proposals for SIGN card (%s), got %d: %s", body, rr.Code, rr.Body.String())
		}
	}

	// Closed cards (acted_handled, dismissed, expired, stale) must return 400 card is closed.
	closedStatuses := []string{outbox.StatusActedHandled, outbox.StatusDismissed, outbox.StatusExpired, "stale"}
	if err := outbox.WithOutboxLock(vaultDir, func() error {
		all, _ := outbox.LoadAllUnlocked(vaultDir)
		for idx, st := range closedStatuses {
			all = append(all, outbox.OutboxItem{
				ID:        "res-closed-" + st,
				Tier:      outbox.TierInterrupt,
				Status:    st,
				Title:     "Closed " + st,
				Summary:   "s",
				Revision:  1,
				CreatedAt: now.Add(time.Duration(idx) * time.Second).Format(time.RFC3339),
				UpdatedAt: now.Add(time.Duration(idx) * time.Second).Format(time.RFC3339),
			})
		}
		return outbox.SaveCanonicalUnlocked(vaultDir, all)
	}); err != nil {
		t.Fatal(err)
	}
	for _, st := range closedStatuses {
		rr := post(`{"id":"res-closed-` + st + `","itemRevision":1}`)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "card is closed") {
			t.Fatalf("expected 400 card is closed for status=%q, got %d: %s", st, rr.Code, rr.Body.String())
		}
	}

	// Tainted cards missing connector or thread_key must return 400 without enqueuing malformed "connector:" events.
	noConnCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:        "res-tainted-noconn",
		Tier:      outbox.TierInterrupt,
		Tainted:   true,
		ThreadKey: "thread-only",
		Title:     "Missing connector",
		Summary:   "s",
	}, outbox.AddOptions{}, now.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	noThreadCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:        "res-tainted-nothread",
		Tier:      outbox.TierInterrupt,
		Tainted:   true,
		Connector: "gmail",
		Title:     "Missing thread",
		Summary:   "s",
	}, outbox.AddOptions{}, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, cid := range []string{noConnCard.ID, noThreadCard.ID} {
		rr := post(`{"id":"` + cid + `","itemRevision":1}`)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "tainted card missing connector or thread key") {
			t.Fatalf("expected 400 tainted card missing connector or thread key for %s, got %d: %s", cid, rr.Code, rr.Body.String())
		}
	}
	// Confirm none of the rejected requests enqueued an event or incremented PrepSpawnsToday.
	finalEvs, _ := events.List(vaultDir, "", false, 0)
	if len(finalEvs) != 2 {
		t.Fatalf("expected active event count to stay 2 after rejected requests, got %d", len(finalEvs))
	}
	if q := kernel.LoadQuota(vaultDir); q.PrepSpawnsToday != 0 {
		t.Fatalf("expected PrepSpawnsToday to remain 0 after rejected requests, got %d", q.PrepSpawnsToday)
	}
}

func TestConsoleAntiSpoofLinkContractsInJS(t *testing.T) {
	for _, want := range []string{
		"function needsExternalLinkConfirm(",
		"function openExternalLinkWithConfirm(",
		"configuredLinkHosts",
		"data-hq-confirm-external",
		`spoofSuffix = ' <span class="muted">(' + escapeHTML(sanitized.host) + ')</span>';`,
		`b.setAttribute('title', 'External link: ' + san.href);`,
		`hqInlineConfirm(`,
	} {
		if !strings.Contains(consoleHTML, want) {
			t.Fatalf("console.html missing anti-spoof link contract %q", want)
		}
	}
}

func TestPreparedDecisionForbiddenReturnsJSONAndRecoversAfterRestart(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()
	it, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:            "prep-csrf-1",
		Tier:          outbox.TierInterrupt,
		Title:         "Decision card for CSRF recovery test",
		Summary:       "Needs user confirmation",
		PrepCompleted: true,
	}, outbox.AddOptions{}, now)
	if err != nil {
		t.Fatalf("AddWithOptions: %v", err)
	}

	// 1. Initial daemon handler issues CSRF token #1.
	h1 := NewHandler(vaultDir)
	reqRoot1 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	recRoot1 := httptest.NewRecorder()
	h1.ServeHTTP(recRoot1, reqRoot1)
	if recRoot1.Code != http.StatusOK {
		t.Fatalf("GET / #1 status = %d", recRoot1.Code)
	}
	csrf1 := extractCSRFFromHTML(t, recRoot1.Body.String())

	// 2. Simulate daemon restart (new handler instance -> rotated CSRF token #2).
	h2 := NewHandler(vaultDir)

	// 3. Decision Done POST with stale CSRF token #1 must return 403 JSON (never plain text).
	postResolve := func(h http.Handler, csrf, origin string) *httptest.ResponseRecorder {
		body := `{"id":"` + it.ID + `","csrf_token":"` + csrf + `"}`
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/prepared/resolve", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	recStale := postResolve(h2, csrf1, "http://127.0.0.1:4242")
	if recStale.Code != http.StatusForbidden {
		t.Fatalf("stale CSRF POST status = %d, want 403", recStale.Code)
	}
	if ct := recStale.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("stale CSRF POST Content-Type = %q, want application/json", ct)
	}
	var stalePayload map[string]interface{}
	if err := json.Unmarshal(recStale.Body.Bytes(), &stalePayload); err != nil {
		t.Fatalf("stale CSRF 403 body is not valid JSON (%v): %q", err, recStale.Body.String())
	}
	if stalePayload["ok"] != false || stalePayload["code"] != "csrf_invalid" {
		t.Fatalf("unexpected stale CSRF payload: %#v", stalePayload)
	}

	// 4. Cross-origin POST must also return 403 JSON with code=cross_origin.
	recCross := postResolve(h2, csrf1, "https://evil.example.com")
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST status = %d, want 403", recCross.Code)
	}
	var crossPayload map[string]interface{}
	if err := json.Unmarshal(recCross.Body.Bytes(), &crossPayload); err != nil {
		t.Fatalf("cross-origin 403 body is not valid JSON (%v): %q", err, recCross.Body.String())
	}
	if crossPayload["ok"] != false || crossPayload["code"] != "cross_origin" {
		t.Fatalf("unexpected cross-origin payload: %#v", crossPayload)
	}

	// 5. Re-fetching GET / yields rotated CSRF token #2, and retry succeeds with 200 OK.
	reqRoot2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	recRoot2 := httptest.NewRecorder()
	h2.ServeHTTP(recRoot2, reqRoot2)
	csrf2 := extractCSRFFromHTML(t, recRoot2.Body.String())
	if csrf2 == "" || csrf2 == csrf1 {
		t.Fatalf("expected rotated CSRF token after restart, got %q (prev %q)", csrf2, csrf1)
	}
	recRetry := postResolve(h2, csrf2, "http://127.0.0.1:4242")
	if recRetry.Code != http.StatusOK {
		t.Fatalf("retry with refreshed CSRF status = %d, body=%s", recRetry.Code, recRetry.Body.String())
	}

	// 6. Frontend contract: console.html includes safe JSON parsing and automatic CSRF refresh.
	for _, want := range []string{
		`let CSRF_TOKEN =`,
		`async function parseJSONSafe(res)`,
		`async function refreshCSRFToken()`,
		`async function hqPostJSON(url, payload)`,
	} {
		if !strings.Contains(consoleHTML, want) {
			t.Fatalf("console.html missing CSRF recovery contract %q", want)
		}
	}
}

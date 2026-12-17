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

	// 1. GET / sets Cache-Control: no-store and renders "Prepared for You" + CSRF token.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /: code=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	if !strings.Contains(rec.Body.String(), "Prepared for You") {
		t.Fatalf("expected Prepared for You section in GET /")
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

	// 4. POST /api/prepared/open-thread (PR-2b): tainted item passes ONLY opaque itemID.
	prevSpawner := preparedThreadSpawner
	defer func() { preparedThreadSpawner = prevSpawner }()
	var gotTitle, gotPrompt string
	preparedThreadSpawner = func(_, title, prompt, _ string) (string, error) {
		gotTitle, gotPrompt = title, prompt
		return "conv-opened-1", nil
	}
	if rr := postJSON("/api/prepared/open-thread", `{"id":"prep-1"}`); rr.Code != http.StatusOK {
		t.Fatalf("open-thread tainted failed: %d %s", rr.Code, rr.Body.String())
	}
	for _, secret := range []string{"SECRET_TAINTED_TITLE", "SECRET_TAINTED_SUMMARY", "pull/99-secret-slug", "github"} {
		if strings.Contains(gotTitle+gotPrompt, secret) {
			t.Fatalf("PR-2b leak: tainted Open Thread contained %q (title=%q prompt=%q)", secret, gotTitle, gotPrompt)
		}
	}
	if !strings.Contains(gotPrompt, "hq watch read --outbox-id=prep-1") {
		t.Fatalf("expected opaque --outbox-id prompt, got %q", gotPrompt)
	}
	// Untainted item pre-loads body.
	if rr := postJSON("/api/prepared/open-thread", `{"id":"`+localItem.ID+`"}`); rr.Code != http.StatusOK {
		t.Fatalf("open-thread local failed: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(gotTitle, "Trusted Local Brief") || !strings.Contains(gotPrompt, "Trusted details here.") {
		t.Fatalf("expected untainted brief pre-loaded, got title=%q prompt=%q", gotTitle, gotPrompt)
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
	mdBytes, err := os.ReadFile(filepath.Join(vaultDir, "CONSOLE.md"))
	if err != nil {
		t.Fatalf("read CONSOLE.md: %v", err)
	}
	if !strings.Contains(string(mdBytes), "(sidecar://agy-hq-console/)") {
		t.Fatalf("expected standalone sidecar URI in CONSOLE.md, got:\n%s", string(mdBytes))
	}
}

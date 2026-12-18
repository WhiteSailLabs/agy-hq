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
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/living"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestSyncConsoleLiveArtifactUnifiedTemplateAndCSPSandbox(t *testing.T) {
	vaultDir := t.TempDir()
	artDir := t.TempDir()
	now := time.Now()
	if err := kernel.SetFrontDesk(vaultDir, "fd-console-1", artDir); err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.CreateWithMetadata(vaultDir, "messaging", "Send Q4 summary", "hq gchat send --to=ops", "", "fd-console-1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := living.Save(vaultDir, living.SpaceDoc{
		Slug:  "uk-trip-test",
		Title: living.Text("UK Trip Test"),
	}, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := living.Build(vaultDir, "uk-trip-test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "dec-console-1",
		Tier:        outbox.TierInterrupt,
		SourceSkill: "pulse",
		Scope:       "engineering",
		Title:       "Prep for 1:1",
		Summary:     "Meeting starts in 20m",
		Decisions: []outbox.DecisionOption{
			{ID: "open", Label: "Open Prep", Kind: outbox.ActionDismissHandled, Recommended: true},
		},
	}, now); err != nil {
		t.Fatal(err)
	}

	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}

	// 1. Verify retired static console artifacts are NOT created, while custom Living Space IS auto-synced.
	for _, retired := range []string{
		filepath.Join(vaultDir, "CONSOLE.md"),
		filepath.Join(artDir, "hq_console.md"),
		filepath.Join(artDir, "hq_console_live.html"),
		filepath.Join(living.SpaceDir(vaultDir, ConsoleLivingSpaceSlug), "index.html"),
	} {
		if _, err := os.Stat(retired); !os.IsNotExist(err) {
			t.Fatalf("expected retired static artifact %s absent, err=%v", retired, err)
		}
	}
	if _, err := os.Stat(filepath.Join(artDir, "space_uk-trip-test.html")); err != nil {
		t.Fatalf("expected custom Living Space auto-synced to Front Desk artifact dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(artDir, "space_uk-trip-test.html.metadata.json")); err != nil {
		t.Fatalf("expected custom Living Space metadata in Front Desk artifact dir: %v", err)
	}

	// 2. Verify live GET / renders unified 4-tab console with needs_me default and omits needsMeHTML in bootstrap JSON.
	h := NewHandler(vaultDir)
	recLive := httptest.NewRecorder()
	h.ServeHTTP(recLive, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if recLive.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recLive.Code)
	}
	liveHTML := recLive.Body.String()
	for _, want := range []string{
		`data-default-tab="needs_me"`,
		`data-tab="needs_me"`,
		`data-tab="work"`,
		`data-tab="tokens"`,
		`data-tab="ops"`,
		`data-win="30d"`,
		`overflow-wrap: anywhere`,
		`512k`,
		`/living-spaces/uk-trip-test`,
		`Open Sandboxed Space`,
	} {
		if !strings.Contains(liveHTML, want) {
			t.Fatalf("expected %q in live console HTML", want)
		}
	}
	for _, banned := range []string{`data-static-mode="1"`, "QBU", "Compute Share", "/ 256k"} {
		if strings.Contains(liveHTML, banned) {
			t.Fatalf("expected zero %q in live console HTML", banned)
		}
	}
	const bootOpen = `<script id="hq-bootstrap-state" type="application/json">`
	startIdx := strings.Index(liveHTML, bootOpen)
	if startIdx < 0 {
		t.Fatalf("missing bootstrap JSON script tag in live GET /")
	}
	rest := liveHTML[startIdx+len(bootOpen):]
	endIdx := strings.Index(rest, "</script>")
	if endIdx < 0 {
		t.Fatalf("unterminated bootstrap JSON script tag in live GET /")
	}
	if strings.Contains(rest[:endIdx], `"needsMeHTML"`) {
		t.Fatalf("live GET / bootstrap JSON must omit needsMeHTML")
	}
	var bootPayload struct {
		Observability struct {
			Budget struct {
				ContextCeilingTokens int64 `json:"contextCeilingTokens"`
			} `json:"budget"`
		} `json:"observability"`
	}
	if err := json.Unmarshal([]byte(rest[:endIdx]), &bootPayload); err != nil {
		t.Fatalf("live bootstrap JSON must parse directly: %v", err)
	}
	if bootPayload.Observability.Budget.ContextCeilingTokens != 512_000 {
		t.Fatalf("expected 512000 context ceiling in bootstrap JSON, got %d", bootPayload.Observability.Budget.ContextCeilingTokens)
	}
	// Custom Living Space raw endpoint remains served with strict CSP.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/living-spaces/uk-trip-test/raw", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("expected 200 + strict CSP on custom /living-spaces/uk-trip-test/raw, got %d csp=%q", rec.Code, rec.Header().Get("Content-Security-Policy"))
	}
	// Adding a LATER brief_rollup updates live GET / HTML.
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "fyi-hash-1",
		Tier:          outbox.TierBriefRollup,
		SourceSkill:   "inbox-triage",
		Title:         "Digest update for hash check",
		Summary:       "Body",
		PrepCompleted: true,
	}, now); err != nil {
		t.Fatal(err)
	}
	recLive2 := httptest.NewRecorder()
	h.ServeHTTP(recLive2, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if !strings.Contains(recLive2.Body.String(), "Digest update for hash check") {
		t.Fatalf("expected live GET / to render newly added LATER item")
	}
}

func TestConsole4TabSmartDefaultAndTokensUX(t *testing.T) {
	vaultDir := t.TempDir()
	artDir := t.TempDir()
	_ = kernel.SetFrontDesk(vaultDir, "fd-work-default", artDir)
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "active-only",
		Title:          "[Task:core] Active Engineering Work",
		Kind:           "task",
		ConversationID: "conv-work-only-1",
		Status:         "active",
	})

	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
	if _, err := os.Stat(filepath.Join(artDir, "hq_console_live.html")); !os.IsNotExist(err) {
		t.Fatalf("expected retired hq_console_live.html absent, err=%v", err)
	}

	h := NewHandler(vaultDir)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", rec.Code)
	}
	webHTML := rec.Body.String()
	for _, want := range []string{
		`data-default-tab="work"`,
		`data-tab="needs_me"`,
		`data-tab="work"`,
		`data-tab="tokens"`,
		`data-tab="ops"`,
		`data-win="today"`,
		`data-win="7d"`,
		`data-win="30d"`,
		`data-win="all"`,
		`function hqFetch(`,
		`overflow-wrap: anywhere`,
		`/preload.js`,
		`512k`,
	} {
		if !strings.Contains(webHTML, want) {
			t.Fatalf("expected %q in Web Console HTML", want)
		}
	}
	if strings.Contains(webHTML, `data-static-mode="1"`) {
		t.Fatalf("live :4242 console must NOT set data-static-mode=1")
	}
	for _, banned := range []string{"QBU", "Compute Share", "/ 256k"} {
		if strings.Contains(webHTML, banned) {
			t.Fatalf("expected zero %q jargon in Web Console HTML", banned)
		}
	}
	const bootOpen = `<script id="hq-bootstrap-state" type="application/json">`
	startIdx := strings.Index(webHTML, bootOpen)
	if startIdx < 0 {
		t.Fatalf("missing bootstrap JSON script tag in Web Console HTML")
	}
	rest := webHTML[startIdx+len(bootOpen):]
	endIdx := strings.Index(rest, "</script>")
	if endIdx < 0 {
		t.Fatalf("unterminated bootstrap JSON script tag in Web Console HTML")
	}
	var bootState DashboardState
	if err := json.Unmarshal([]byte(rest[:endIdx]), &bootState); err != nil {
		t.Fatalf("bootstrap JSON must unmarshal directly into DashboardState (not double-encoded string): %v", err)
	}
	if bootState.Observability.Budget.EffectiveContextCeiling() != 512_000 {
		t.Fatalf("expected hydrated bootstrap context ceiling 512000, got %d", bootState.Observability.Budget.EffectiveContextCeiling())
	}
}

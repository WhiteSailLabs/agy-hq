package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/gchat"
	"github.com/zjshen14/agy-hq/internal/store"
)

func TestEventsPostRequiresDaemonBearerAndEnrichDraftStrictPhase0a(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	tok, err := events.EnsureDaemonToken(vaultDir)
	if err != nil {
		t.Fatalf("EnsureDaemonToken: %v", err)
	}
	h := NewHandlerWithOptions(vaultDir, HandlerOptions{})
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if recRoot.Code != http.StatusOK {
		t.Fatalf("GET /: %d", recRoot.Code)
	}
	csrf := extractTestCSRFToken(t, recRoot.Body.String())

	// S-5: CSRF token alone must be rejected with 401 on POST /api/events
	reqCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/events", strings.NewReader(`{"title":"hi"}`))
	reqCSRF.Header.Set("Content-Type", "application/json")
	reqCSRF.Header.Set("Origin", "http://127.0.0.1:4242")
	reqCSRF.Header.Set("X-HQ-CSRF-Token", csrf)
	recCSRF := httptest.NewRecorder()
	h.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with CSRF only on POST /api/events, got %d: %s", recCSRF.Code, recCSRF.Body.String())
	}

	// Valid daemon bearer token must succeed with 202
	reqBearer := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/events", strings.NewReader(`{"title":"hi"}`))
	reqBearer.Header.Set("Content-Type", "application/json")
	reqBearer.Header.Set("Authorization", "Bearer "+tok)
	recBearer := httptest.NewRecorder()
	h.ServeHTTP(recBearer, reqBearer)
	if recBearer.Code != http.StatusAccepted {
		t.Fatalf("expected 202 with bearer token on POST /api/events, got %d: %s", recBearer.Code, recBearer.Body.String())
	}

	// S-2: enrichPendingDraftPayload must NOT scrape --draft from p.Command
	draftDir := filepath.Join(vaultDir, "memory", "gchat", "drafts")
	if err := os.MkdirAll(draftDir, 0o700); err != nil {
		t.Fatalf("mkdir drafts: %v", err)
	}
	spec := gchat.DraftSpec{
		DraftID:   "gchat-draft-spoof",
		Account:   "primary",
		SpaceID:   "spaces/1",
		SpaceName: "Team",
		Body:      "SECRET_DRAFT_BODY",
	}
	if err := store.WriteJSONAtomic(filepath.Join(draftDir, spec.DraftID+".json"), spec, 0o600); err != nil {
		t.Fatalf("write draft: %v", err)
	}
	spoof := approvals.Proposal{
		ID:         "prop-spoof",
		ActionType: "external_action",
		Summary:    "Run gchat command",
		Command:    "rm -rf /tmp/x --draft=" + spec.DraftID + " --account=primary",
	}
	enrichPendingDraftPayload(vaultDir, &spoof)
	if spoof.Metadata["draftPayload"] != "" || spoof.Metadata["bodyPreview"] != "" {
		t.Fatalf("expected enrichPendingDraftPayload to ignore --draft in Command, got %+v", spoof.Metadata)
	}
	legit := approvals.Proposal{
		ID:         "prop-legit",
		ActionType: "gchat_send",
		Summary:    "Send Google Chat Draft",
		Metadata:   map[string]string{"draftId": spec.DraftID, "account": "primary"},
	}
	enrichPendingDraftPayload(vaultDir, &legit)
	if legit.Metadata["draftPayload"] != "SECRET_DRAFT_BODY" {
		t.Fatalf("expected verified gchat_send metadata to load draft body, got %+v", legit.Metadata)
	}
}

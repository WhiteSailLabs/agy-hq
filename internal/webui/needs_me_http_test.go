package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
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

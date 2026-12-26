package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/findings"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
)

func TestIssue54ApprovalSourceAndWebUIHTTPMetricsAndFindingsRoutes(t *testing.T) {
	vaultDir := t.TempDir()
	const csrf = "tok-findings-123456"
	handler := newConsoleMux(vaultDir, csrf, HandlerOptions{})

	// 1. Approve failing proposal via /api/approve -> records desktop_console source, emits webui.http, and logs host Finding.
	propFail, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Failing send_reply",
		Command:         "false",
		CommandArgv:     []string{"/bin/sh", "-c", "echo 'missing --to' >&2; exit 1"},
		TargetConnector: "gmail",
		TargetAccount:   "work",
		Metadata:        map[string]string{"action": "send_reply"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(fail): %v", err)
	}
	bodyFail, _ := json.Marshal(map[string]string{
		"id":         propFail.ID,
		"sha256":     propFail.SHA256,
		"csrf_token": csrf,
	})
	reqFail := httptest.NewRequest(http.MethodPost, "/api/approve", bytes.NewReader(bodyFail))
	reqFail.Header.Set("Content-Type", "application/json")
	reqFail.Header.Set("Origin", "http://127.0.0.1:4242")
	rrFail := httptest.NewRecorder()
	handler.ServeHTTP(rrFail, reqFail)
	if rrFail.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on failing approve, got %d (%s)", rrFail.Code, rrFail.Body.String())
	}

	// Verify InterventionRecord records Source="desktop_console" (Issue #54).
	recs, err := approvals.LoadInterventions(vaultDir)
	if err != nil || len(recs) == 0 {
		t.Fatalf("LoadInterventions: err=%v len=%d", err, len(recs))
	}
	if recs[len(recs)-1].Source != "desktop_console" {
		t.Fatalf("expected InterventionRecord.Source=desktop_console, got %q", recs[len(recs)-1].Source)
	}

	// Verify webui.http metric recorded for /api/approve (Issue #54).
	metrics.FlushVault(vaultDir)
	mRecs := metrics.ReadRecords(vaultDir, time.Now().Add(-time.Hour), time.Now().Add(time.Minute))
	foundApproveHTTP := false
	for _, r := range mRecs {
		if r.Name == "webui.http" && r.Attrs["route"] == "api_approve" && r.Attrs["status"] == "500" {
			foundApproveHTTP = true
			break
		}
	}
	if !foundApproveHTTP {
		t.Fatalf("expected webui.http metric for /api/approve status=500, got %+v", mRecs)
	}

	// Verify host findings recorded for approval_failed + webui_error, and can be resolved/dismissed via CSRF POST.
	open, err := findings.ListOpen(vaultDir, 10)
	if err != nil || len(open) < 2 {
		t.Fatalf("expected >=2 host findings (approval_failed + webui_error), err=%v open=%+v", err, open)
	}
	resolveBody, _ := json.Marshal(map[string]string{"id": open[0].ID, "csrf_token": csrf})
	reqRes := httptest.NewRequest(http.MethodPost, "/api/findings/resolve", bytes.NewReader(resolveBody))
	reqRes.Header.Set("Content-Type", "application/json")
	reqRes.Header.Set("Origin", "http://127.0.0.1:4242")
	rrRes := httptest.NewRecorder()
	handler.ServeHTTP(rrRes, reqRes)
	if rrRes.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/findings/resolve, got %d (%s)", rrRes.Code, rrRes.Body.String())
	}

	dismissBody, _ := json.Marshal(map[string]string{"id": open[1].ID, "csrf_token": csrf})
	reqDis := httptest.NewRequest(http.MethodPost, "/api/findings/dismiss", bytes.NewReader(dismissBody))
	reqDis.Header.Set("Content-Type", "application/json")
	reqDis.Header.Set("Origin", "http://127.0.0.1:4242")
	rrDis := httptest.NewRecorder()
	handler.ServeHTTP(rrDis, reqDis)
	if rrDis.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/findings/dismiss, got %d (%s)", rrDis.Code, rrDis.Body.String())
	}

	// 2. Reject proposal via /api/reject -> records Source="desktop_console".
	propRej, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "followup",
		Summary:    "Reject me",
		Command:    "hq status",
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(reject): %v", err)
	}
	bodyRej, _ := json.Marshal(map[string]string{"id": propRej.ID, "csrf_token": csrf})
	reqRej := httptest.NewRequest(http.MethodPost, "/api/reject", bytes.NewReader(bodyRej))
	reqRej.Header.Set("Content-Type", "application/json")
	reqRej.Header.Set("Origin", "http://127.0.0.1:4242")
	rrRej := httptest.NewRecorder()
	handler.ServeHTTP(rrRej, reqRej)
	if rrRej.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/reject, got %d (%s)", rrRej.Code, rrRej.Body.String())
	}
	recsAfter, _ := approvals.LoadInterventions(vaultDir)
	if len(recsAfter) < 2 || recsAfter[len(recsAfter)-1].Source != "desktop_console" {
		t.Fatalf("expected reject InterventionRecord.Source=desktop_console, got %+v", recsAfter)
	}
}

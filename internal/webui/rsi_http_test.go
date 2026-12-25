package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/rsi"
)

func TestRSIEvolutionHTTP_CSRFActionsAndMobileSanitize(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	d1 := now.AddDate(0, 0, -18)
	d2 := now.AddDate(0, 0, -11)
	d3 := now.AddDate(0, 0, -3)

	// Install swe-pulse in Vault so prompt_rule adoption can be exercised cleanly.
	_ = os.MkdirAll(filepath.Join(vaultDir, "skills", "swe-pulse"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "skills", "swe-pulse", "SKILL.md"), []byte("---\nname: swe-pulse\ndescription: swe\n---\n\n# swe-pulse\n"), 0o600)

	_ = rsi.SaveObservations(vaultDir, []rsi.FrictionEvent{
		{
			ID: "obs-http-1", Fingerprint: "fphttp0000000001", Category: rsi.FrictionPreTool,
			SkillOrPkg: "internal/hooks", ToolName: "run_command", CommandPattern: "hq hook pre-tool",
			ErrorExcerpt: "PreToolUse blocked staged digest read", OccurrenceCount: 6, WastedSteps: 2, ImpactScore: 3000,
			ConversationIDs: []string{"c1", "c2", "c3"},
			ConvStartDates:  []string{d1.Format("2006-01-02"), d2.Format("2006-01-02"), d3.Format("2006-01-02")},
			FirstSeenAt:     d1.Format(time.RFC3339), LastSeenAt: d3.Format(time.RFC3339), Status: "open",
		},
	})
	fakeGate := func(_ context.Context, _ string) (string, error) {
		return `{"causally_grounded":true,"fail_fixed":3,"pass_regressions":0,"summary":"Fixes hook false denial."}`, nil
	}
	if _, err := rsi.RunWeeklyShadowReplay(context.Background(), "", vaultDir, fakeGate, now); err != nil {
		t.Fatalf("RunWeeklyShadowReplay: %v", err)
	}
	brief, pub, err := rsi.PublishBiWeeklyEvolutionBrief("", vaultDir, now, true)
	if err != nil || !pub || len(brief.Packets) != 1 {
		t.Fatalf("PublishBiWeeklyEvolutionBrief: pub=%v brief=%+v err=%v", pub, brief, err)
	}
	pktID := brief.Packets[0].ID

	csrf := "test-csrf-token-44"
	mux := newConsoleMux(vaultDir, csrf, HandlerOptions{})

	// 1. GET / renders Ops -> RSI Multi-Horizon Evolution pane with packet title and zero SIGN clutter.
	recGET := httptest.NewRecorder()
	reqGET := httptest.NewRequest(http.MethodGet, "/", nil)
	mux.ServeHTTP(recGET, reqGET)
	if recGET.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", recGET.Code)
	}
	if !strings.Contains(recGET.Body.String(), `id="ops-rsi-evolution-section"`) || !strings.Contains(recGET.Body.String(), pktID) {
		t.Fatalf("expected rendered HTML to include ops-rsi-evolution-section and packet %s", pktID)
	}

	// 2. Missing CSRF token -> 403 Forbidden.
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/api/rsi/evolution/watch", bytes.NewBufferString(`{"id":"`+pktID+`"}`))
	reqBad.Header.Set("Content-Type", "application/json")
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", recBad.Code)
	}

	// 3. Valid POST /api/rsi/evolution/adopt -> 200 OK + spawn_task payload.
	body, _ := json.Marshal(map[string]string{"id": pktID, "csrf_token": csrf})
	recAdopt := httptest.NewRecorder()
	reqAdopt := httptest.NewRequest(http.MethodPost, "/api/rsi/evolution/adopt", bytes.NewReader(body))
	reqAdopt.Header.Set("Content-Type", "application/json")
	reqAdopt.Header.Set("X-HQ-CSRF-Token", csrf)
	mux.ServeHTTP(recAdopt, reqAdopt)
	if recAdopt.Code != http.StatusOK || !strings.Contains(recAdopt.Body.String(), `"appliedMode":"spawn_task"`) {
		t.Fatalf("expected 200 adopt response, got code=%d body=%s", recAdopt.Code, recAdopt.Body.String())
	}

	// 4. Valid POST /api/rsi/rollback -> 200 OK + 30d freeze.
	recRoll := httptest.NewRecorder()
	reqRoll := httptest.NewRequest(http.MethodPost, "/api/rsi/rollback", bytes.NewReader(body))
	reqRoll.Header.Set("Content-Type", "application/json")
	reqRoll.Header.Set("X-HQ-CSRF-Token", csrf)
	mux.ServeHTTP(recRoll, reqRoll)
	if recRoll.Code != http.StatusOK || !strings.Contains(recRoll.Body.String(), `"ok":true`) {
		t.Fatalf("expected 200 rollback response, got code=%d body=%s", recRoll.Code, recRoll.Body.String())
	}

	// 5. SanitizeStateForMobile scrubs paths and redacts diff/spawn details in strictRedacted mode.
	rawState := loadState(vaultDir, "")
	san := SanitizeStateForMobile(rawState, vaultDir, mobile.DefaultConfig(), true)
	for _, p := range san.RSIEvolution.Packets {
		if p.UnifiedDiffPreview != "" || p.SpawnPrompt != "" {
			t.Fatalf("expected strictRedacted mobile state to strip diff/spawnPrompt, got %+v", p)
		}
	}
}

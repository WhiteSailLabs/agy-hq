package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPhase2CInternalGateMarkersSymlinkAndPrune(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)

	if IsInternalGateConversation(vaultDir, "gate-missing") {
		t.Fatalf("expected missing gate marker to return false")
	}
	if err := RegisterInternalGateConversation(vaultDir, "gate-fresh", "editorial_gate", now); err != nil {
		t.Fatalf("RegisterInternalGateConversation: %v", err)
	}
	if !IsInternalGateConversation(vaultDir, "gate-fresh") {
		t.Fatalf("expected fresh gate marker to return true")
	}
	if err := RegisterInternalGateConversation(vaultDir, "gate-stale", "editorial_gate", now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("RegisterInternalGateConversation stale: %v", err)
	}

	// Symlink marker must be rejected (Lstat check) and untouched by PruneInternalGateMarkers.
	decoy := filepath.Join(t.TempDir(), "decoy.json")
	if err := os.WriteFile(decoy, []byte(`{"conversation_id":"gate-sym"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := internalGateMarkerPath(vaultDir, "gate-sym")
	if err := os.Symlink(decoy, symPath); err != nil {
		t.Fatal(err)
	}
	if IsInternalGateConversation(vaultDir, "gate-sym") {
		t.Fatalf("expected symlink gate marker rejected")
	}

	// Path-traversal convID is hashed safely inside internal_gates/.
	if err := RegisterInternalGateConversation(vaultDir, "../escape/id", "editorial_gate", now); err != nil {
		t.Fatalf("RegisterInternalGateConversation traversal: %v", err)
	}
	if !strings.HasPrefix(internalGateMarkerPath(vaultDir, "../escape/id"), internalGatesDir(vaultDir)+string(os.PathSeparator)) {
		t.Fatalf("expected traversal convID hashed inside internal_gates dir")
	}
	if !IsInternalGateConversation(vaultDir, "../escape/id") {
		t.Fatalf("expected hashed traversal convID marker readable")
	}

	removed := PruneInternalGateMarkers(vaultDir, time.Hour, now)
	if removed != 1 {
		t.Fatalf("expected 1 stale marker pruned, got %d", removed)
	}
	if IsInternalGateConversation(vaultDir, "gate-stale") {
		t.Fatalf("expected stale marker removed")
	}
	if !IsInternalGateConversation(vaultDir, "gate-fresh") {
		t.Fatalf("expected fresh marker retained")
	}
	if _, err := os.Stat(decoy); err != nil {
		t.Fatalf("expected symlink target untouched: %v", err)
	}
	if err := ClearInternalGateConversation(vaultDir, "gate-fresh"); err != nil {
		t.Fatalf("ClearInternalGateConversation: %v", err)
	}
	if IsInternalGateConversation(vaultDir, "gate-fresh") {
		t.Fatalf("expected cleared marker false")
	}
}

func TestPhase2CExtractGateReplyFromTrajectory(t *testing.T) {
	if _, done, _ := extractGateReplyFromTrajectory(nil); done {
		t.Fatalf("expected nil trajectory not done")
	}

	pending := &lsGetCascadeTrajectoryResponse{Status: "RUNNING", NumTotalSteps: 1}
	pending.Trajectory.Steps = []lsCascadeStep{{
		Type:    "PLANNER_RESPONSE",
		Status:  "RUNNING",
		Content: `{"verdict":"surface"}`,
	}}
	if _, done, _ := extractGateReplyFromTrajectory(pending); done {
		t.Fatalf("expected in-progress planner step not done")
	}

	okResp := &lsGetCascadeTrajectoryResponse{Status: "IDLE", NumTotalSteps: 2}
	okResp.Trajectory.Steps = []lsCascadeStep{{
		Type:   "STEP_TYPE_PLANNER_RESPONSE",
		Status: "DONE",
		PlannerResponse: &struct {
			Response         string `json:"response,omitempty"`
			ModifiedResponse string `json:"modifiedResponse,omitempty"`
		}{
			Response:         `{"verdict":"rollup"}`,
			ModifiedResponse: `{"verdict":"surface","reason":"urgent"}`,
		},
	}}
	txt, done, errMsg := extractGateReplyFromTrajectory(okResp)
	if !done || errMsg != "" || txt != `{"verdict":"surface","reason":"urgent"}` {
		t.Fatalf("unexpected extracted reply: txt=%q done=%v err=%q", txt, done, errMsg)
	}

	errResp := &lsGetCascadeTrajectoryResponse{Status: "ERROR", NumTotalSteps: 1}
	errResp.Trajectory.Steps = []lsCascadeStep{{
		Type: "STEP_TYPE_ERROR_MESSAGE",
		ErrorMessage: &struct {
			lsCascadeStepError
			Error *lsCascadeStepError `json:"error,omitempty"`
		}{
			lsCascadeStepError: lsCascadeStepError{UserErrorMessage: "model unavailable"},
		},
	}}
	if _, done, errMsg := extractGateReplyFromTrajectory(errResp); !done || !strings.Contains(errMsg, "model unavailable") {
		t.Fatalf("expected error message, got done=%v err=%q", done, errMsg)
	}

	emptyIdle := &lsGetCascadeTrajectoryResponse{Status: "IDLE", NumTotalSteps: 1}
	if _, done, errMsg := extractGateReplyFromTrajectory(emptyIdle); !done || errMsg == "" {
		t.Fatalf("expected idle-without-response error, got done=%v err=%q", done, errMsg)
	}
}

func TestPhase2CRunHiddenGatePromptOrderHideAndQuota(t *testing.T) {
	const gateConv = "11111111-2222-4333-8444-555555555501"
	vaultDir := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatal(err)
	}
	modelID := resolveRoutineFallbackModel(vaultDir)

	var (
		mu              sync.Mutex
		startHideTop    bool
		startHideMeta   bool
		markerOnSend    bool
		sendPromptSeen  string
		trajectoryPolls int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/GetCascadeModelConfigData"):
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"clientModelConfigs": []map[string]interface{}{
					{"modelId": modelID, "modelOrAlias": map[string]interface{}{"model": "MODEL_PLACEHOLDER_GATE"}},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/StartCascade"):
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			startHideTop, _ = body["hideFromConversationList"].(bool)
			if sm, ok := body["sourceMetadata"].(map[string]interface{}); ok {
				startHideMeta, _ = sm["hideFromConversationList"].(bool)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"cascadeId": gateConv})
		case strings.HasSuffix(r.URL.Path, "/SendUserCascadeMessage"):
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := json.Marshal(body)
			present := IsInternalGateConversation(vaultDir, gateConv)
			mu.Lock()
			markerOnSend = present
			sendPromptSeen = string(raw)
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		case strings.HasSuffix(r.URL.Path, "/GetCascadeTrajectory"):
			mu.Lock()
			trajectoryPolls++
			n := trajectoryPolls
			mu.Unlock()
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "RUNNING", "numTotalSteps": 0})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":        "IDLE",
				"numTotalSteps": 1,
				"trajectory": map[string]interface{}{
					"steps": []map[string]interface{}{
						{
							"type":   "STEP_TYPE_PLANNER_RESPONSE",
							"status": "COMPLETE",
							"plannerResponse": map[string]interface{}{
								"response": `{"verdict":"rollup","reason":"routine"}`,
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "1")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", srv.URL)
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-gate-test")
	t.Setenv("ANTIGRAVITY_PROJECT_ID", "")
	t.Setenv("ANTIGRAVITY_SIDECAR_WEB_PORT", "")
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", t.TempDir())
	t.Setenv("HQ_CONFIG_DIR", t.TempDir())

	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	reply, err := RunHiddenGatePrompt(ctx, vaultDir, "Judge item X", 1, now)
	if err != nil {
		t.Fatalf("RunHiddenGatePrompt: %v", err)
	}
	if reply != `{"verdict":"rollup","reason":"routine"}` {
		t.Fatalf("unexpected reply %q", reply)
	}
	mu.Lock()
	gotHideTop, gotHideMeta, gotMarker, gotPrompt := startHideTop, startHideMeta, markerOnSend, sendPromptSeen
	mu.Unlock()
	if !gotHideTop || !gotHideMeta {
		t.Fatalf("expected hideFromConversationList=true at top and sourceMetadata, got top=%v meta=%v", gotHideTop, gotHideMeta)
	}
	if !gotMarker {
		t.Fatalf("expected internal_gates marker written BEFORE SendUserCascadeMessage")
	}
	if !strings.Contains(gotPrompt, "Judge item X") {
		t.Fatalf("expected prompt delivered in SendUserCascadeMessage, got %s", gotPrompt)
	}
	if !IsInternalGateConversation(vaultDir, gateConv) {
		t.Fatalf("expected marker retained after return for 1h late-turn denial")
	}

	// Second call with maxDailyCalls=1 must hit ErrGateQuotaExceeded.
	if _, err := RunHiddenGatePrompt(ctx, vaultDir, "Second item", 1, now); !errors.Is(err, ErrGateQuotaExceeded) {
		t.Fatalf("expected ErrGateQuotaExceeded, got %v", err)
	}
}

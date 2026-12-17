package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	DefaultInternalGateTimeout = 12 * time.Second
	DefaultInternalGatePoll    = 350 * time.Millisecond
	DefaultMaxDailyGateCalls   = 30
)

// ErrGateQuotaExceeded is returned when daily Stage C internal gate calls hit maxDailyCalls.
var ErrGateQuotaExceeded = errors.New("internal gate daily call quota exceeded")

var reSafeGateConvID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type internalGateMarker struct {
	ConversationID string `json:"conversation_id"`
	Reason         string `json:"reason"`
	CreatedAt      string `json:"created_at"`
}

func internalGatesDir(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "runtime", "internal_gates")
}

func internalGateMarkerPath(vaultDir, convID string) string {
	cid := strings.ToLower(strings.TrimSpace(convID))
	if reSafeGateConvID.MatchString(cid) && !strings.Contains(cid, "..") {
		return filepath.Join(internalGatesDir(vaultDir), cid+".json")
	}
	sum := sha256.Sum256([]byte(cid))
	return filepath.Join(internalGatesDir(vaultDir), hex.EncodeToString(sum[:16])+".json")
}

// RegisterInternalGateConversation writes a 0600 marker in `<vault>/private/runtime/internal_gates/`
// BEFORE sending any prompt to a hidden Stage C session so all 3 hooks short-circuit fail-closed.
func RegisterInternalGateConversation(vaultDir, convID, reason string, now time.Time) error {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(convID) == "" {
		return fmt.Errorf("vaultDir and convID are required")
	}
	if now.IsZero() {
		now = time.Now()
	}
	dir := internalGatesDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	marker := internalGateMarker{
		ConversationID: strings.TrimSpace(convID),
		Reason:         strings.TrimSpace(reason),
		CreatedAt:      now.UTC().Format(time.RFC3339),
	}
	return store.WriteJSONAtomic(internalGateMarkerPath(vaultDir, convID), marker, 0o600)
}

// ClearInternalGateConversation removes the marker for convID (used by tests and doctor self-test).
func ClearInternalGateConversation(vaultDir, convID string) error {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(convID) == "" {
		return nil
	}
	if err := os.Remove(internalGateMarkerPath(vaultDir, convID)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// IsInternalGateConversation performs a zero-lock, symlink-safe Lstat check for convID's gate marker.
// Called at the very top of HandleSessionStart ({}), HandlePreToolUse (deny-all), and HandleStop (stop).
func IsInternalGateConversation(vaultDir, convID string) bool {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(convID) == "" {
		return false
	}
	fi, err := os.Lstat(internalGateMarkerPath(vaultDir, convID))
	if err != nil {
		return false
	}
	return fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0
}

// PruneInternalGateMarkers removes gate marker files older than maxAge (default 1h).
func PruneInternalGateMarkers(vaultDir string, maxAge time.Duration, now time.Time) int {
	if strings.TrimSpace(vaultDir) == "" {
		return 0
	}
	if maxAge <= 0 {
		maxAge = time.Hour
	}
	if now.IsZero() {
		now = time.Now()
	}
	entries, err := os.ReadDir(internalGatesDir(vaultDir))
	if err != nil {
		return 0
	}
	cutoff := now.Add(-maxAge)
	removed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(internalGatesDir(vaultDir), e.Name())
		fi, lErr := os.Lstat(p)
		if lErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		var m internalGateMarker
		expired := fi.ModTime().Before(cutoff)
		if raw, rErr := os.ReadFile(p); rErr == nil && json.Unmarshal(raw, &m) == nil {
			if ts, pErr := time.Parse(time.RFC3339, m.CreatedAt); pErr == nil {
				expired = ts.Before(cutoff)
			}
		}
		if expired && os.Remove(p) == nil {
			removed++
		}
	}
	return removed
}

func extractGateReplyFromTrajectory(resp *lsGetCascadeTrajectoryResponse) (text string, done bool, errMsg string) {
	if resp == nil {
		return "", false, ""
	}
	if msg, isErr := isImmediateStep1ExecutorError(resp); isErr {
		return "", true, msg
	}
	for i := len(resp.Trajectory.Steps) - 1; i >= 0; i-- {
		st := resp.Trajectory.Steps[i]
		typ := strings.ToUpper(strings.TrimSpace(st.Type))
		if strings.Contains(typ, "ERROR_MESSAGE") {
			return "", true, st.extractErrorMessage()
		}
		if strings.Contains(typ, "PLANNER_RESPONSE") {
			var candidate string
			if st.PlannerResponse != nil {
				candidate = strings.TrimSpace(st.PlannerResponse.ModifiedResponse)
				if candidate == "" {
					candidate = strings.TrimSpace(st.PlannerResponse.Response)
				}
			}
			if candidate == "" {
				candidate = strings.TrimSpace(st.Content)
			}
			status := strings.ToUpper(strings.TrimSpace(st.Status))
			if candidate != "" && (status == "" || strings.Contains(status, "DONE") || strings.Contains(status, "COMPLETE")) {
				return candidate, true, ""
			}
		}
	}
	topStatus := strings.ToUpper(strings.TrimSpace(resp.Status))
	if strings.Contains(topStatus, "IDLE") && resp.NumTotalSteps > 0 {
		return "", true, "gate cascade completed without planner response"
	}
	if strings.Contains(topStatus, "ERROR") || strings.Contains(topStatus, "FAILED") {
		return "", true, "gate cascade status: " + resp.Status
	}
	return "", false, ""
}

// RunHiddenGatePrompt starts a hidden Language Server conversation with hooks ON (and an
// internal_gates/<cascadeId>.json marker written BEFORE sending the prompt so all 3 hooks
// short-circuit and deny every tool call), sends `prompt`, and polls for the single JSON reply.
// Markers are intentionally retained for 1h (pruned by PruneInternalGateMarkers) so even a late
// turn after timeout remains tool-denied.
func RunHiddenGatePrompt(ctx context.Context, vaultDir, prompt string, maxDailyCalls int, now time.Time) (string, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return "", fmt.Errorf("vaultDir is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultInternalGateTimeout)
		defer cancel()
	}
	if maxDailyCalls <= 0 {
		maxDailyCalls = DefaultMaxDailyGateCalls
	}
	if now.IsZero() {
		now = time.Now()
	}
	creds, ok := discoverLSCredentials(vaultDir)
	if !ok {
		return "", fmt.Errorf("language server credentials unavailable")
	}
	quotaBlocked := false
	if err := UpdateQuota(vaultDir, func(st *QuotaState) (bool, error) {
		if st.GateCallsToday >= maxDailyCalls {
			quotaBlocked = true
			return false, nil
		}
		st.GateCallsToday++
		return true, nil
	}); err != nil {
		return "", err
	}
	if quotaBlocked {
		return "", ErrGateQuotaExceeded
	}

	modelID := resolveRoutineFallbackModel(vaultDir)
	modelEnum, _, _, enumErr := resolveModelEnumLive(vaultDir, creds.BaseURL, creds.CSRFToken, modelID)
	if enumErr != nil {
		return "", enumErr
	}
	reqBody := buildCascadeRequestBody(modelEnum, "", "editorial-gate", "", "")
	reqBody["hideFromConversationList"] = true
	reqBody["sourceMetadata"] = map[string]interface{}{
		"hideFromConversationList": true,
	}
	// Keep hooks ON (primary fail-closed zero-tool control via internal_gates/<id>.json).
	cascadeID, err := startCascade(creds.BaseURL, creds.CSRFToken, reqBody)
	if err != nil {
		return "", err
	}
	if err := RegisterInternalGateConversation(vaultDir, cascadeID, "editorial_gate", now); err != nil {
		return "", fmt.Errorf("register internal gate marker before send: %w", err)
	}
	if err := sendUserCascadeMessage(creds.BaseURL, creds.CSRFToken, cascadeID, prompt, 5*time.Second); err != nil {
		return "", err
	}

	ticker := time.NewTicker(DefaultInternalGatePoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
			traj, supported, tErr := inspectCascadeTrajectory(creds.BaseURL, creds.CSRFToken, cascadeID, 3*time.Second)
			if tErr != nil || !supported {
				continue
			}
			reply, done, errMsg := extractGateReplyFromTrajectory(traj)
			if !done {
				continue
			}
			if errMsg != "" {
				return "", errors.New(errMsg)
			}
			return reply, nil
		}
	}
}

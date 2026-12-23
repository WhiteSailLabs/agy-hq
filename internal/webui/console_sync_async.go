package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/findings"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/version"
)

const (
	consoleSyncDebounceWindow     = 250 * time.Millisecond
	consoleSyncObsHousekeepWindow = 60 * time.Second
)

var (
	asyncConsoleSyncHTTPClient = &http.Client{
		Timeout: 150 * time.Millisecond,
	}
	consoleRenderMapMu sync.Mutex
	consoleRenderLocks = make(map[string]*sync.Mutex)
	consoleRenderGen   atomic.Uint64
)

func lockConsoleRender(vaultDir string) func() {
	key := filepath.Clean(strings.TrimSpace(vaultDir))
	consoleRenderMapMu.Lock()
	mu := consoleRenderLocks[key]
	if mu == nil {
		mu = &sync.Mutex{}
		consoleRenderLocks[key] = mu
	}
	consoleRenderMapMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func verifyDaemonHealthz(addr string) bool {
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/healthz", nil)
	if err != nil {
		return false
	}
	resp, err := asyncConsoleSyncHTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var body struct {
		Status             string `json:"status"`
		Version            string `json:"version"`
		VaultSchemaVersion int    `json:"vaultSchemaVersion"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return false
	}
	return body.Status == "ok" && body.Version != "" && body.VaultSchemaVersion > 0
}

func readActiveDaemonAddrFast(vaultDir string) (string, bool) {
	if strings.TrimSpace(vaultDir) == "" || !kernel.IsDaemonActiveFast(vaultDir) {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "memory", "daemon.json"))
	if err != nil {
		return "", false
	}
	var st struct {
		PID  int    `json:"pid"`
		Addr string `json:"addr"`
	}
	if json.Unmarshal(raw, &st) != nil || st.PID <= 0 || strings.TrimSpace(st.Addr) == "" {
		return "", false
	}
	if st.PID == os.Getpid() {
		return "", false // already inside daemon process; never HTTP self-call
	}
	addr := strings.TrimSpace(st.Addr)
	if !IsLoopbackAddr(addr) {
		return "", false
	}
	return addr, true
}

func readDaemonBearerTokenFast(vaultDir string) string {
	raw, err := os.ReadFile(filepath.Join(vaultDir, "private", "daemon_token"))
	if err != nil {
		return ""
	}
	tok := strings.TrimSpace(string(raw))
	if len(tok) < 32 {
		return ""
	}
	return tok
}

// RequestDaemonConsoleSync asks a live loopback `hq daemon` to refresh live Console state,
// reconcile approvals/Front Desk, and update cached Radar counts asynchronously (debounced single-flight).
func RequestDaemonConsoleSync(vaultDir string) bool {
	return RequestDaemonConsoleSyncWithOptions(vaultDir, false)
}

// RequestDaemonConsoleSyncWithOptions behaves like RequestDaemonConsoleSync and, when wakeEvents is
// true, appends `?wake_events=1` so the unsandboxed daemon immediately wakes its event dispatcher
// before the 250ms console-render debounce (RFC-0045 §3.4).
func RequestDaemonConsoleSyncWithOptions(vaultDir string, wakeEvents bool) bool {
	if store.InGoTest() || strings.TrimSpace(vaultDir) == "" {
		return false
	}
	addr, ok := readActiveDaemonAddrFast(vaultDir)
	if !ok {
		return false
	}
	tok := readDaemonBearerTokenFast(vaultDir)
	if tok == "" {
		return false
	}
	if !verifyDaemonHealthz(addr) {
		return false
	}
	targetURL := "http://" + addr + "/api/console-sync"
	if wakeEvents {
		targetURL += "?wake_events=1"
	}
	req, err := http.NewRequest(http.MethodPost, targetURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	t0 := time.Now()
	resp, err := asyncConsoleSyncHTTPClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	okStatus := resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted
	if okStatus {
		metrics.Observe(vaultDir, "console.sync_wake", float64(time.Since(t0).Microseconds())/1000.0, true, metrics.Attr("mode", "daemon_async"))
	}
	return okStatus
}

// SyncConsoleFast requests an asynchronous daemon console refresh (~1ms) when `hq daemon` is live,
// falling back to synchronous SyncMarkdownConsole when offline or inside Go tests.
func SyncConsoleFast(vaultDir string) error {
	if RequestDaemonConsoleSync(vaultDir) {
		return nil
	}
	return SyncMarkdownConsole(vaultDir)
}

func registerConsoleSyncRoute(mux *http.ServeMux, vaultDir, csrfToken string, readOnly bool) {
	var inFlight atomic.Bool
	var dirty atomic.Bool
	var lastObsHousekeep atomic.Int64
	var sidebarSyncMu sync.Mutex

	mux.HandleFunc("/api/console-sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		authed := false
		if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
			authed = events.ValidateDaemonToken(vaultDir, strings.TrimSpace(authHdr[7:]))
		} else if isAllowedSameOriginRequest(r) && validCSRFToken(csrfToken, r.Header.Get("X-HQ-CSRF-Token")) {
			authed = true
		}
		if !authed {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized: valid daemon bearer token or CSRF token required")
			return
		}
		if r.URL.Query().Get("wake_events") == "1" {
			events.TriggerWake()
		}
		if r.URL.Query().Get("sidebar") == "1" {
			var sbRep kernel.SidebarReconcileReport
			if !readOnly {
				sidebarSyncMu.Lock()
				now := time.Now()
				sbRep, _ = kernel.ReconcileSidebarArchives(vaultDir, kernel.SidebarSyncConfig{}, now)
				if len(sbRep.RenamedSlugs) > 0 {
					rCtx, rCancel := context.WithTimeout(r.Context(), 2*time.Second)
					_, _ = radar.RefreshTopOfMind(rCtx, vaultDir, radar.RefreshOptions{
						Now:          now,
						SkipOutbound: true,
					})
					rCancel()
				}
				if len(sbRep.CompletedSlugs) > 0 || len(sbRep.ArchivedSlugs) > 0 {
					_, _ = kernel.ReconcileCardTaskLinks(vaultDir, now)
				}
				sidebarSyncMu.Unlock()
			}
			_ = syncMarkdownConsoleWithTrigger(vaultDir, "manual_refresh")
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"ok":      true,
				"changed": sbRep.Changed(),
				"renamed": len(sbRep.RenamedSlugs),
				"gen":     consoleRenderGen.Load(),
			})
			return
		}

		dirty.Store(true)
		if inFlight.CompareAndSwap(false, true) {
			go func() {
				for {
					func() {
						defer func() { _ = recover() }()
						// Coalesce bursty hook/CLI wakeups before running a full console render.
						if !store.InGoTest() {
							time.Sleep(consoleSyncDebounceWindow)
						}
						for dirty.Swap(false) {
							now := time.Now()
							prev := lastObsHousekeep.Load()
							if store.InGoTest() || prev == 0 || now.UnixNano()-prev >= consoleSyncObsHousekeepWindow.Nanoseconds() {
								if lastObsHousekeep.CompareAndSwap(prev, now.UnixNano()) {
									_, _ = obs.ReconcileSubagentAttribution(vaultDir)
									_, _ = obs.SyncDailyBudgetCircuitBreaker(vaultDir, now)
								}
							}
							_ = syncMarkdownConsoleWithTrigger(vaultDir, "daemon_async")
						}
					}()
					inFlight.Store(false)
					// Close the lost-wakeup window if a new request set dirty right before inFlight.Store(false).
					if !dirty.Load() || !inFlight.CompareAndSwap(false, true) {
						return
					}
				}
			}()
		}
		writeJSON(w, http.StatusAccepted, map[string]interface{}{
			"ok":     true,
			"queued": true,
			"gen":    consoleRenderGen.Load(),
		})
	})
}

type statusCapturingWriter struct {
	http.ResponseWriter
	status  int
	outcome string
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *statusCapturingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusCapturingWriter) SetHTTPOutcome(code string) {
	if w == nil {
		return
	}
	if s := strings.TrimSpace(code); s != "" {
		w.outcome = s
	}
}

func sanitizeAPIRouteSeg(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_':
			b.WriteByte(ch)
		case ch == '-':
			b.WriteByte('_')
		}
	}
	return b.String()
}

func canonicalAPIRouteMetric(rawPath string) string {
	trimmed := strings.Trim(strings.TrimSpace(rawPath), "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 || parts[0] != "api" {
		return "api_other"
	}
	seg1 := sanitizeAPIRouteSeg(parts[1])
	if seg1 == "" {
		return "api_other"
	}
	if len(parts) == 2 {
		return "api_" + seg1
	}
	switch seg1 {
	case "briefs", "spaces", "notes", "files":
		return "api_" + seg1
	}
	seg2 := sanitizeAPIRouteSeg(parts[2])
	if seg2 == "" {
		return "api_" + seg1
	}
	return "api_" + seg1 + "_" + seg2
}

func inferJSONOutcome(v interface{}) string {
	m, ok := v.(map[string]interface{})
	if !ok || m == nil {
		return ""
	}
	if code, ok := m["code"].(string); ok && strings.TrimSpace(code) != "" {
		return strings.TrimSpace(code)
	}
	if ar, ok := m["alreadyRouted"].(bool); ok && ar {
		return "already_routed"
	}
	if rt, ok := m["routed"].(bool); ok && rt {
		return "routed"
	}
	if okVal, ok := m["ok"].(bool); ok {
		if okVal {
			return "ok"
		}
		return "error"
	}
	return ""
}

func defaultHTTPOutcome(status int) string {
	switch {
	case status == http.StatusNotModified:
		return "not_modified"
	case status >= 200 && status < 400:
		return "ok"
	case status == http.StatusBadRequest:
		return "bad_request"
	case status == http.StatusUnauthorized:
		return "unauthorized"
	case status == http.StatusForbidden:
		return "forbidden"
	case status == http.StatusNotFound:
		return "not_found"
	case status == http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case status == http.StatusConflict:
		return "conflict"
	case status == http.StatusUnprocessableEntity:
		return "unprocessable"
	case status == http.StatusTooManyRequests:
		return "rate_limited"
	case status == http.StatusServiceUnavailable:
		return "unavailable"
	case status >= 500:
		return "server_error"
	default:
		return "error"
	}
}

func isDroppedMutationOutcome(method string, status int, outcome string) bool {
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodDelete {
		return false
	}
	if status >= 500 || status == http.StatusConflict {
		return true
	}
	switch outcome {
	case "already_routed", "unknown_delivery", "stale_route", "target_unreachable",
		"has_pending_proposals", "proposal_already_decided", "proposal_set_changed":
		return true
	}
	return false
}

// observeAPIMux wraps the entire webui mux so every existing and future `/api/*` read and mutation
// endpoint emits structured `webui.http` metrics (route, method, status, outcome) and surfaces
// short-circuited or failed user mutations via `webui.mutation.dropped`.
func observeAPIMux(vaultDir string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		t0 := time.Now()
		sw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		route := canonicalAPIRouteMetric(r.URL.Path)
		outcome := sw.outcome
		if outcome == "" {
			outcome = defaultHTTPOutcome(sw.status)
		}
		statusStr := strconv.Itoa(sw.status)
		metrics.Observe(
			vaultDir,
			"webui.http",
			float64(time.Since(t0).Microseconds())/1000.0,
			sw.status < 500,
			metrics.Attr("route", route),
			metrics.Attr("method", strings.ToLower(r.Method)),
			metrics.Attr("status", statusStr),
			metrics.Attr("outcome", outcome),
		)
		if isDroppedMutationOutcome(r.Method, sw.status, outcome) {
			metrics.Count(
				vaultDir,
				"webui.mutation.dropped",
				1,
				metrics.Attr("route", route),
				metrics.Attr("status", statusStr),
				metrics.Attr("outcome", outcome),
			)
		}
		if sw.status >= 500 || isDroppedMutationOutcome(r.Method, sw.status, outcome) {
			sev := findings.SeverityWarn
			if sw.status >= 500 {
				sev = findings.SeverityCritical
			}
			_, _ = findings.Record(vaultDir, findings.RecordInput{
				Producer:  findings.ProducerHost,
				Category:  findings.CategoryWebUIError,
				Severity:  sev,
				Component: route,
				RuleID:    outcome,
				Source:    "desktop_console",
				Summary:   fmt.Sprintf("Console %s %s failed (HTTP %d, outcome=%s)", r.Method, r.URL.Path, sw.status, outcome),
			})
		}
	})
}

func shortBuildCommit() string {
	raw := strings.TrimSpace(version.EffectiveCommit())
	if raw == "" {
		return ""
	}
	base, dirty := strings.CutSuffix(raw, "-dirty")
	if len(base) > 7 {
		base = base[:7]
	}
	if dirty {
		return base + "-dirty"
	}
	return base
}

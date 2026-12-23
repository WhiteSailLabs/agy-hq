package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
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
	status int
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

func observeHTTPHandler(vaultDir, route string, fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t0 := time.Now()
		sw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
		fn(sw, r)
		metrics.Observe(vaultDir, "webui.http", float64(time.Since(t0).Microseconds())/1000.0, sw.status < 500, metrics.Attr("route", route))
	}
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

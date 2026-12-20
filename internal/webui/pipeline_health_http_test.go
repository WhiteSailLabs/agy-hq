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
	"sync"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func TestWatchPollEndpointCSRFSingleflightRateLimitAndOptions(t *testing.T) {
	vaultDir := t.TempDir()
	h := NewHandler(vaultDir)

	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d", recGet.Code)
	}
	csrf := extractCSRFFromHTML(t, recGet.Body.String())

	// Method, CSRF, and same-origin rejections.
	recMethod := httptest.NewRecorder()
	h.ServeHTTP(recMethod, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/watch/poll", nil))
	if recMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /api/watch/poll, got %d", recMethod.Code)
	}
	recNoCSRF := httptest.NewRecorder()
	h.ServeHTTP(recNoCSRF, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/watch/poll", strings.NewReader(`{}`)))
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing CSRF, got %d", recNoCSRF.Code)
	}
	reqCross := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/watch/poll", strings.NewReader(`{}`))
	reqCross.Header.Set("Origin", "https://evil.example.com")
	reqCross.Header.Set("X-HQ-CSRF-Token", csrf)
	recCross := httptest.NewRecorder()
	h.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", recCross.Code)
	}

	prevRunner := watchPollRunner
	prevNow := watchPollNow
	defer func() {
		watchPollRunner = prevRunner
		watchPollNow = prevNow
	}()

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 20, 19, 0, 0, 0, time.UTC)
	watchPollNow = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var gotOpts watcher.PrecheckOptions
	var optsMu sync.Mutex

	watchPollRunner = func(_ context.Context, _ string, opts watcher.PrecheckOptions) (watcher.PrecheckSummary, error) {
		optsMu.Lock()
		gotOpts = opts
		optsMu.Unlock()
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return watcher.PrecheckSummary{
			EnqueuedTotal: 2,
			Results: []watcher.AccountPrecheckResult{
				{Connector: "gmail", Account: "primary", Status: "ok", PolledItems: 2},
				{Connector: "gchat", Account: "work", Status: "desktop_scope_unavailable"},
			},
		}, nil
	}

	postPoll := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/watch/poll", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Start first poll in goroutine and verify concurrent poll gets 409 Conflict (singleflight).
	done1 := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done1 <- postPoll(`{}`)
	}()
	<-started

	rrConflict := postPoll(`{}`)
	if rrConflict.Code != http.StatusConflict || !strings.Contains(rrConflict.Body.String(), `"poll_in_flight"`) {
		t.Fatalf("expected 409 poll_in_flight for concurrent request, got %d: %s", rrConflict.Code, rrConflict.Body.String())
	}

	close(release)
	rr1 := <-done1
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for first poll, got %d: %s", rr1.Code, rr1.Body.String())
	}
	optsMu.Lock()
	if !gotOpts.ForceBypassCooldown || !gotOpts.SkipDesktopUnavailable || gotOpts.ConnectorFilter != "" {
		t.Fatalf("expected ForceBypassCooldown=true, SkipDesktopUnavailable=true, ConnectorFilter='', got %+v", gotOpts)
	}
	optsMu.Unlock()

	var resp1 struct {
		OK             bool                            `json:"ok"`
		Results        []watcher.AccountPrecheckResult `json:"results"`
		PipelineHealth kernel.PipelineHealthReport     `json:"pipelineHealth"`
	}
	if err := json.Unmarshal(rr1.Body.Bytes(), &resp1); err != nil || !resp1.OK || len(resp1.Results) != 2 {
		t.Fatalf("unexpected 200 poll response: %s (%v)", rr1.Body.String(), err)
	}
	if resp1.Results[1].Status != "desktop_scope_unavailable" {
		t.Fatalf("expected desktop_scope_unavailable result preserved, got %+v", resp1.Results)
	}

	// Immediate follow-up within 30s must return 429 Too Many Requests with retryAfterSeconds.
	clockMu.Lock()
	curNow = curNow.Add(10 * time.Second)
	clockMu.Unlock()
	rr429 := postPoll(`{}`)
	if rr429.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate_limited within 30s, got %d: %s", rr429.Code, rr429.Body.String())
	}
	var resp429 struct {
		OK                bool   `json:"ok"`
		Code              string `json:"code"`
		RetryAfterSeconds int    `json:"retryAfterSeconds"`
	}
	if err := json.Unmarshal(rr429.Body.Bytes(), &resp429); err != nil || resp429.Code != "rate_limited" || resp429.RetryAfterSeconds < 15 {
		t.Fatalf("unexpected 429 payload: %s (%v)", rr429.Body.String(), err)
	}
	if rr429.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// Different connector is independently rate-limited and succeeds immediately.
	watchPollRunner = func(_ context.Context, _ string, opts watcher.PrecheckOptions) (watcher.PrecheckSummary, error) {
		optsMu.Lock()
		gotOpts = opts
		optsMu.Unlock()
		return watcher.PrecheckSummary{Results: []watcher.AccountPrecheckResult{{Connector: opts.ConnectorFilter, Account: "main", Status: "ok"}}}, nil
	}
	rrGithub := postPoll(`{"connector":"github"}`)
	if rrGithub.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for distinct connector 'github', got %d: %s", rrGithub.Code, rrGithub.Body.String())
	}
	optsMu.Lock()
	if gotOpts.ConnectorFilter != "github" {
		t.Fatalf("expected ConnectorFilter='github', got %q", gotOpts.ConnectorFilter)
	}
	optsMu.Unlock()

	// Advancing clock past 30s allows "all" poll again (and empty body works).
	clockMu.Lock()
	curNow = curNow.Add(25 * time.Second)
	clockMu.Unlock()
	rrAgain := postPoll("")
	if rrAgain.Code != http.StatusOK {
		t.Fatalf("expected 200 OK after 30s window elapsed, got %d: %s", rrAgain.Code, rrAgain.Body.String())
	}
}

func TestGlobalOBS4StripAboveTabNavUncountedAndOpsFunnelTable(t *testing.T) {
	allStatuses := []kernel.ConnectorLivenessRow{
		{Connector: "gmail", Account: "a1", Status: "HEALTHY", Healthy: true, LastSuccessfulPollAt: "2026-12-20T18:50:00Z"},
		{Connector: "gchat", Account: "a2", Status: "UNSCHEDULED", Healthy: false, Detail: "no schedule"},
		{Connector: "github", Account: "a3", Status: "STALE", Healthy: false, StaleAge: "4h", MissedEligibleSlots: 8},
		{Connector: "mail2", Account: "a4", Status: "CURSOR_DRIFT", Healthy: false},
		{Connector: "mail3", Account: "a5", Status: "AUTH_EXPIRED", Healthy: false},
		{Connector: "mail4", Account: "a6", Status: "PAUSED_BY_USER", Healthy: true},
		{Connector: "chat2", Account: "a7", Status: "DESKTOP_OFFLINE", Healthy: true, RequiresDesktop: true},
		{Connector: "mail5", Account: "a8", Status: "WARMING_UP", Healthy: true},
	}
	st := DashboardState{
		TaskSelection: kernel.ConsoleTaskSelection{ActiveCount: 1}, // switches ConsoleDefaultTab to "work"!
		NeedsMeView:   needsme.View{Counts: needsme.Counts{N: 0, Tone: "ok", Subtitle: "All clear"}},
		PipelineHealth: kernel.PipelineHealthReport{
			Healthy:     false,
			BreachCount: 2,
			DaemonState: "STOPPED",
			DreamState:  "STALLED",
			SummaryLine: "Daemon stopped · 1 connector stale",
			Connectors:  allStatuses,
			Funnel: kernel.FunnelSnapshot{
				WindowHours: 24,
				Counts: map[string]int{
					"proactive.funnel.polled":          42,
					"proactive.funnel.surfaced_decide": 3,
					"proactive.funnel.worker_ok":       7,
				},
				WatcherPending:    5,
				WatcherDropped24h: 1,
			},
			Breaches: []kernel.PipelineBreach{
				{ID: "OBS-0", Code: "DAEMON_STOPPED", Severity: "error", Target: "daemon", Title: "Daemon stopped", Detail: "not running"},
				{ID: "OBS-1", Code: "STALE", Severity: "warn", Target: "github:a3", Title: "Stale poll", Detail: "4h old"},
			},
		},
	}

	if gotTab := ConsoleDefaultTab(st); gotTab != "work" {
		t.Fatalf("expected ConsoleDefaultTab='work' when Counts.N=0 and ActiveCount=1, got %q", gotTab)
	}
	if gotN := ConsoleActionCount(st); gotN != 0 {
		t.Fatalf("OBS-4 invariant violated: PipelineHealth breaches must NEVER increment Counts.N, got %d", gotN)
	}

	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, st); err != nil {
		t.Fatalf("execute console template: %v", err)
	}
	html := buf.String()

	// Global strip must render strictly ABOVE .tab-nav and remain visible (not hidden).
	stripIdx := strings.Index(html, `id="pipeline-health-global-strip"`)
	navIdx := strings.Index(html, `class="tab-nav"`)
	if stripIdx < 0 || navIdx < 0 || stripIdx >= navIdx {
		t.Fatalf("expected #pipeline-health-global-strip strictly above .tab-nav (stripIdx=%d, navIdx=%d)", stripIdx, navIdx)
	}
	if strings.Contains(html, `id="pipeline-health-global-strip" hidden`) {
		t.Fatalf("expected global OBS-4 strip visible when breaches are active")
	}
	if !strings.Contains(html, `class="ph-global-strip"`) || !strings.Contains(html, `Daemon stopped · 1 connector stale`) {
		t.Fatalf("expected global strip content in rendered HTML")
	}

	// Verify all 16 funnel metric keys and all 8 connector statuses appear in Ops tab.
	for _, spec := range funnelMetricSpecs {
		if !strings.Contains(html, spec.Key) {
			t.Fatalf("Ops funnel table missing metric %q", spec.Key)
		}
	}
	for _, c := range allStatuses {
		if !strings.Contains(html, c.Status) {
			t.Fatalf("Ops connector liveness table missing status %q", c.Status)
		}
	}

	// Telemetry disabled renders NO_DATA (telemetry disabled).
	st.PipelineHealth.Funnel.TelemetryDisabled = true
	buf.Reset()
	if err := pageTmpl.Execute(&buf, st); err != nil {
		t.Fatalf("execute telemetry-disabled template: %v", err)
	}
	if !strings.Contains(buf.String(), "NO_DATA (telemetry disabled)") {
		t.Fatalf("expected NO_DATA (telemetry disabled) when Funnel.TelemetryDisabled is true")
	}

	// Recovery auto-clears both global strip and Needs Me banner.
	st.PipelineHealth = kernel.PipelineHealthReport{Healthy: true, DaemonState: "RUNNING", DreamState: "HEALTHY", SummaryLine: "Pipeline healthy"}
	buf.Reset()
	if err := pageTmpl.Execute(&buf, st); err != nil {
		t.Fatalf("execute healthy template: %v", err)
	}
	healthyHTML := buf.String()
	scriptIdx := strings.Index(healthyHTML, `<script id="hq-bootstrap-state"`)
	if scriptIdx < 0 {
		t.Fatalf("expected bootstrap script tag in rendered console HTML")
	}
	healthyDOM := healthyHTML[:scriptIdx]
	if !strings.Contains(healthyDOM, `id="pipeline-health-global-strip" hidden`) {
		t.Fatalf("expected global strip hidden when pipeline recovers")
	}
	if strings.Contains(healthyDOM, `class="ph-global-strip"`) || strings.Contains(healthyDOM, `id="nm-pipeline-health-banner"`) {
		t.Fatalf("expected OBS-4 global strip and Needs Me banner auto-cleared from DOM when healthy")
	}
}

func TestSevenInputCacheInvalidationFingerprints(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(vaultDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	files := []struct {
		name    string
		relPath string
		body    string
	}{
		{"watcher_state", filepath.Join("memory", "watcher", "state.json"), `{"schema_version":1,"accounts":{"gmail:p":{"last_status":"ok"}}}`},
		{"dream_run", filepath.Join("memory", "dream", "run.json"), `{"runId":"r1","state":"active"}`},
		{"dream_cursor", filepath.Join("memory", "dream_cursor.json"), `{"lastCommittedAt":"2026-12-20T00:00:00Z"}`},
		{"daemon_state", filepath.Join("memory", "daemon.json"), `{"pid":12345,"lastCronTickAt":"2026-12-20T18:00:00Z"}`},
		{"events", filepath.Join("memory", "events.json"), `{"events":[]}`},
		{"triggers", "triggers.yaml", "schedules:\n  - id: unified\n    cron: '*/15 * * * *'\n"},
	}

	for _, tc := range files {
		t.Run(tc.name, func(t *testing.T) {
			fpBefore := computeVaultStateFingerprint(vaultDir)
			obsBefore := computeObsStateStamp(vaultDir)
			mustWrite(tc.relPath, tc.body)
			fpAfter := computeVaultStateFingerprint(vaultDir)
			obsAfter := computeObsStateStamp(vaultDir)
			if fpBefore == fpAfter {
				t.Fatalf("computeVaultStateFingerprint did not change after updating %s", tc.relPath)
			}
			if obsBefore == obsAfter {
				t.Fatalf("computeObsStateStamp did not change after updating %s", tc.relPath)
			}
		})
	}

	t.Run("daily_metrics_files_stamp", func(t *testing.T) {
		t.Setenv("HQ_TELEMETRY", "1")
		fpBefore := computeVaultStateFingerprint(vaultDir)
		obsBefore := computeObsStateStamp(vaultDir)
		metrics.Count(vaultDir, "proactive.funnel.polled", 1)
		// Ensure DailyFilesStamp observed the newly written metrics file.
		if stamp := metrics.DailyFilesStamp(vaultDir, now); stamp == "" {
			t.Fatalf("expected non-empty DailyFilesStamp after metrics.Count")
		}
		fpAfter := computeVaultStateFingerprint(vaultDir)
		obsAfter := computeObsStateStamp(vaultDir)
		if fpBefore == fpAfter {
			t.Fatalf("computeVaultStateFingerprint did not change after daily metrics write")
		}
		if obsBefore == obsAfter {
			t.Fatalf("computeObsStateStamp did not change after daily metrics write")
		}
	})
}

func TestScheduleCoveringMatchingByPrecheckCmd(t *testing.T) {
	unified := kernel.ScheduleTrigger{
		ID:          "unified-inbox-sensor",
		PrecheckCmd: []string{"hq", "watch", "precheck", "--json"},
		Mode:        "daemon_gatekeeper",
	}
	githubOnly := kernel.ScheduleTrigger{
		ID:          "github-only-watch",
		PrecheckCmd: []string{"hq", "watch", "precheck", "--connector=github", "--json"},
		Mode:        "daemon_gatekeeper",
	}
	nonWatch := kernel.ScheduleTrigger{
		ID:          "sleep-consolidate",
		PrecheckCmd: []string{"hq", "memory", "dream", "precheck"},
		Mode:        "daemon_gatekeeper",
	}

	tasks := []kernel.ActiveTask{
		{TaskSlug: "auto-watch-triage-ev1", Scope: "watch:triage", ConversationID: "conv-triage-1", LastUpdatedAt: "2026-12-20T18:00:00Z"},
		{TaskSlug: "auto-watch-github-ev2", Scope: "watch:quarantined:github:home", ConversationID: "conv-gh-2", LastUpdatedAt: "2026-12-20T19:00:00Z"},
		{TaskSlug: "auto-gatekeeper-sleep-consolidate-ev3", Scope: "gatekeeper:sleep-consolidate", ConversationID: "conv-dream-3", LastUpdatedAt: "2026-12-20T17:00:00Z"},
	}

	if got := findScheduleLatestConv(unified, tasks, kernel.FrontDeskLease{}, false); got != "conv-gh-2" {
		t.Fatalf("unified schedule should match newest covered watch task conv-gh-2, got %q", got)
	}
	if got := findScheduleLatestConv(githubOnly, tasks, kernel.FrontDeskLease{}, false); got != "conv-gh-2" {
		t.Fatalf("github-only schedule should match conv-gh-2, got %q", got)
	}
	if got := findScheduleLatestConv(nonWatch, tasks, kernel.FrontDeskLease{}, false); got != "conv-dream-3" {
		t.Fatalf("sleep-consolidate should match only its gatekeeper task conv-dream-3, got %q", got)
	}

	warns := map[string]string{
		"gmail":  "error:auth_expired",
		"github": "error:rate_limited",
	}
	if got := watcherWarningForSchedule(unified, warns); got != "github: error:rate_limited; gmail: error:auth_expired" {
		t.Fatalf("unexpected unified warning string: %q", got)
	}
	if got := watcherWarningForSchedule(githubOnly, warns); got != "error:rate_limited" {
		t.Fatalf("unexpected github-only warning string: %q", got)
	}
	if got := watcherWarningForSchedule(nonWatch, warns); got != "" {
		t.Fatalf("non-watch schedule should have no watcher warning, got %q", got)
	}
}

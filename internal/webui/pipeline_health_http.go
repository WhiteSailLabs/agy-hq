package webui

import (
	"fmt"
	"math"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

// consolePageCSP is the strict Content-Security-Policy emitted on GET / console HTML (RFC-0041 §2.5).
const consolePageCSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'"

const watchPollMinInterval = 30 * time.Second

// FunnelMetricRow is a single ordered display row for the OBS-2 16-metric funnel conversion table.
type FunnelMetricRow struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

// PipelineHealthView packages PipelineHealthReport with ordered display rows shared by Go templates.
type PipelineHealthView struct {
	Report     kernel.PipelineHealthReport
	ShowBanner bool
	FunnelRows []FunnelMetricRow
}

var funnelMetricSpecs = []struct {
	Key   string
	Label string
}{
	{Key: "proactive.funnel.polled", Label: "Polled"},
	{Key: "proactive.funnel.precheck_filtered", Label: "Precheck Filtered"},
	{Key: "proactive.funnel.enqueued", Label: "Enqueued"},
	{Key: "proactive.funnel.triaged", Label: "Triaged"},
	{Key: "proactive.funnel.surfaced_decide", Label: "Surfaced (DECIDE)"},
	{Key: "proactive.funnel.rolled_up_later", Label: "Rolled Up (LATER)"},
	{Key: "proactive.funnel.dropped_gate", Label: "Dropped (Gate)"},
	{Key: "proactive.funnel.dropped_learned_rule", Label: "Dropped (Learned Rule)"},
	{Key: "proactive.funnel.settled_handled", Label: "Settled (Handled)"},
	{Key: "proactive.funnel.acked_noise", Label: "Acked (Noise)"},
	{Key: "proactive.funnel.budget_capped", Label: "Budget Capped"},
	{Key: "proactive.funnel.batch_deferred", Label: "Batch Deferred"},
	{Key: "proactive.funnel.batch_requeued", Label: "Batch Requeued"},
	{Key: "proactive.funnel.poisoned", Label: "Poisoned"},
	{Key: "proactive.funnel.worker_ok", Label: "Worker OK"},
	{Key: "proactive.funnel.worker_error", Label: "Worker Error"},
}

func buildPipelineHealthView(rep kernel.PipelineHealthReport) PipelineHealthView {
	rows := make([]FunnelMetricRow, 0, len(funnelMetricSpecs))
	for _, spec := range funnelMetricSpecs {
		cnt := 0
		if rep.Funnel.Counts != nil {
			cnt = rep.Funnel.Counts[spec.Key]
		}
		rows = append(rows, FunnelMetricRow{
			Key:   spec.Key,
			Label: spec.Label,
			Count: cnt,
		})
	}
	return PipelineHealthView{
		Report:     rep,
		ShowBanner: rep.HasBreaches(),
		FunnelRows: rows,
	}
}

func extractURLHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(u.Hostname()))
}

func urlHasQuery(rawURL string) bool {
	s := strings.TrimSpace(rawURL)
	if strings.Contains(s, "?") {
		return true
	}
	u, err := url.Parse(s)
	return err == nil && u.RawQuery != ""
}

func scheduleRunsWatchPrecheck(s kernel.ScheduleTrigger) bool {
	if kernel.ScheduleCoversConnector(s, "*") {
		return true
	}
	if len(s.PrecheckCmd) < 3 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(s.PrecheckCmd[1]), "watch") &&
		strings.EqualFold(strings.TrimSpace(s.PrecheckCmd[2]), "precheck")
}

func taskMatchesWatchSchedule(s kernel.ScheduleTrigger, t kernel.ActiveTask) bool {
	scope := strings.ToLower(strings.TrimSpace(t.Scope))
	slug := strings.ToLower(strings.TrimSpace(t.TaskSlug))
	if scope == "watch:triage" || strings.HasPrefix(slug, "auto-watch-triage-") {
		return scheduleRunsWatchPrecheck(s)
	}
	if strings.HasPrefix(scope, "watch:quarantined:") {
		rest := strings.TrimPrefix(scope, "watch:quarantined:")
		conn := strings.SplitN(rest, ":", 2)[0]
		return conn != "" && kernel.ScheduleCoversConnector(s, conn)
	}
	if strings.HasPrefix(scope, "watch:") {
		rest := strings.TrimPrefix(scope, "watch:")
		conn := strings.SplitN(rest, ":", 2)[0]
		return conn != "" && kernel.ScheduleCoversConnector(s, conn)
	}
	if strings.HasPrefix(slug, "auto-watch-") {
		rest := strings.TrimPrefix(slug, "auto-watch-")
		if strings.HasPrefix(rest, "quarantined-") {
			rest = strings.TrimPrefix(rest, "quarantined-")
		}
		conn := strings.SplitN(rest, "-", 2)[0]
		return conn != "" && kernel.ScheduleCoversConnector(s, conn)
	}
	return false
}

func findScheduleLatestConv(s kernel.ScheduleTrigger, allTasks []kernel.ActiveTask, fd kernel.FrontDeskLease, hasFD bool) string {
	var bestConv, bestTS string
	gkPrefix := "auto-gatekeeper-" + s.ID + "-"
	for _, t := range allTasks {
		if strings.TrimSpace(t.ConversationID) == "" {
			continue
		}
		matched := strings.HasPrefix(t.TaskSlug, gkPrefix) || taskMatchesWatchSchedule(s, t)
		if matched && (bestConv == "" || t.LastUpdatedAt > bestTS) {
			bestConv = t.ConversationID
			bestTS = t.LastUpdatedAt
		}
	}
	if bestConv == "" && s.EffectiveMode() == "front_desk_cron" && hasFD {
		return fd.ConversationID
	}
	return bestConv
}

func watcherWarningForSchedule(s kernel.ScheduleTrigger, warnByConn map[string]string) string {
	if len(warnByConn) == 0 {
		return ""
	}
	conns := make([]string, 0, len(warnByConn))
	for conn := range warnByConn {
		if kernel.ScheduleCoversConnector(s, conn) {
			conns = append(conns, conn)
		}
	}
	if len(conns) == 0 {
		return ""
	}
	sort.Strings(conns)
	if len(conns) == 1 {
		return warnByConn[conns[0]]
	}
	parts := make([]string, 0, len(conns))
	for _, c := range conns {
		parts = append(parts, c+": "+warnByConn[c])
	}
	return strings.Join(parts, "; ")
}

var (
	watchPollMu       sync.Mutex
	watchPollInFlight = make(map[string]bool)
	watchPollLastAt   = make(map[string]time.Time)

	// Injectable hooks for deterministic unit tests without hitting live networks.
	watchPollRunner = watcher.RunPrecheck
	watchPollNow    = time.Now
)

func formatWatchPollMessage(scopeKey string, summary watcher.PrecheckSummary, ph kernel.PipelineHealthReport) string {
	skippedDesktop := 0
	for _, r := range summary.Results {
		if r.Status == "desktop_scope_unavailable" {
			skippedDesktop++
		}
	}
	base := fmt.Sprintf("Polled %s (%d account(s), %d enqueued)", scopeKey, len(summary.Results), summary.EnqueuedTotal)
	if skippedDesktop > 0 {
		base += fmt.Sprintf(", %d desktop-only skipped", skippedDesktop)
	}
	if ph.HasBreaches() {
		base += fmt.Sprintf(" · %d breach(es) remain", ph.BreachCount)
	} else {
		base += " · pipeline healthy"
	}
	return base
}

func handleWatchPoll(vaultDir, csrfToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Connector string `json:"connector"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")

		conn := strings.ToLower(strings.TrimSpace(req.Connector))
		scopeKey := conn
		if scopeKey == "" {
			scopeKey = "all"
		}
		pollKey := filepath.Clean(vaultDir) + "\x00" + scopeKey
		now := watchPollNow()

		watchPollMu.Lock()
		if len(watchPollLastAt) > 128 {
			for k, ts := range watchPollLastAt {
				if now.Sub(ts) >= watchPollMinInterval {
					delete(watchPollLastAt, k)
				}
			}
		}
		if watchPollInFlight[pollKey] {
			watchPollMu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":        false,
				"code":      "poll_in_flight",
				"connector": scopeKey,
				"error":     "Watch poll already in flight for " + scopeKey,
			})
			return
		}
		if last, ok := watchPollLastAt[pollKey]; ok {
			if elapsed := now.Sub(last); elapsed < watchPollMinInterval {
				retryAfter := int(math.Ceil((watchPollMinInterval - elapsed).Seconds()))
				if retryAfter < 1 {
					retryAfter = 1
				}
				watchPollMu.Unlock()
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
					"ok":                false,
					"code":              "rate_limited",
					"connector":         scopeKey,
					"retryAfterSeconds": retryAfter,
					"error":             fmt.Sprintf("Watch poll rate limited for %s; retry in %ds", scopeKey, retryAfter),
				})
				return
			}
		}
		watchPollInFlight[pollKey] = true
		watchPollMu.Unlock()

		defer func() {
			watchPollMu.Lock()
			delete(watchPollInFlight, pollKey)
			watchPollLastAt[pollKey] = watchPollNow()
			watchPollMu.Unlock()
		}()

		summary, err := watchPollRunner(r.Context(), vaultDir, watcher.PrecheckOptions{
			ConnectorFilter:        conn,
			ForceBypassCooldown:    true,
			SkipDesktopUnavailable: true,
			Now:                    now,
		})
		invalidateStateCache(vaultDir)
		obs.InvalidateSummaryCache(vaultDir)
		ph := kernel.EvaluatePipelineHealth(vaultDir, watchPollNow())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{
				"ok":             false,
				"connector":      scopeKey,
				"error":          err.Error(),
				"results":        summary.Results,
				"pipelineHealth": ph,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":             true,
			"connector":      scopeKey,
			"enqueuedTotal":  summary.EnqueuedTotal,
			"rollupTotal":    summary.RollupTotal,
			"results":        summary.Results,
			"pipelineHealth": ph,
			"message":        formatWatchPollMessage(scopeKey, summary, ph),
		})
	}
}

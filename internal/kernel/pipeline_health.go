package kernel

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

// RegisteredDreamLivenessEvaluator allows cmd/hq to wire vault.EvaluateDreamLiveness into
// EvaluatePipelineHealth without introducing a kernel -> vault import cycle (RFC-0041 §5.1).
var RegisteredDreamLivenessEvaluator func(vaultDir string, now time.Time) DreamLivenessSnapshot

// RegisteredPresenceLastIdleExitAt allows cmd/hq to wire radar.LastIdleExitAt into
// EvaluatePipelineHealth without introducing a kernel -> radar import cycle (RFC-0041 §5.1).
var RegisteredPresenceLastIdleExitAt func(vaultDir string) time.Time

// DreamLivenessSnapshot is the acyclic mirror of vault.DreamLivenessReport used by OBS-3.
type DreamLivenessSnapshot struct {
	HasRun                          bool
	RunState                        string
	LastCommittedAt                 string
	CommittedAt                     string
	HeartbeatAt                     string
	StaleActiveRun                  bool
	ConsecutiveSkippedVerifications int
	SalientCount                    int
	ActiveJournalDaysSinceCommit    int
	HasDelta                        bool
	LastNote                        string
}

// PipelineBreach represents a single active OBS-0..OBS-4 pipeline liveness or stall breach.
type PipelineBreach struct {
	ID         string `json:"id"`               // OBS-0 | OBS-1 | OBS-2 | OBS-3 | OBS-4
	Code       string `json:"code"`             // DAEMON_STOPPED | DAEMON_STALLED | UNSCHEDULED | STALE | CURSOR_DRIFT | AUTH_EXPIRED | ERROR | ZERO_FLOW | GATE_KILL | WORKER_CRASH_LOOP | DISPATCH_STALL | CRON_SKIPPED | DREAM_STALLED | BACKLOG_OVERFLOW
	Severity   string `json:"severity"`         // warn | error
	Target     string `json:"target,omitempty"` // e.g. "gmail:primary", "sleep-consolidate", "daemon"
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	Actionable string `json:"actionable,omitempty"` // "poll_now" | "view_ops" | ""
}

// ConnectorLivenessRow captures OBS-1 per-(connector, account) freshness, coverage, and error status.
type ConnectorLivenessRow struct {
	Connector            string `json:"connector"`
	Account              string `json:"account"`
	RequiresDesktop      bool   `json:"requiresDesktop,omitempty"`
	Status               string `json:"status"` // HEALTHY | UNSCHEDULED | PAUSED_BY_USER | DESKTOP_OFFLINE | PAUSED_IDLE | PAUSED_OOO | WARMING_UP | STALE | CURSOR_DRIFT | AUTH_EXPIRED | ERROR
	Healthy              bool   `json:"healthy"`
	LastSuccessfulPollAt string `json:"lastSuccessfulPollAt,omitempty"`
	StaleAge             string `json:"staleAge,omitempty"`
	MissedEligibleSlots  int    `json:"missedEligibleSlots,omitempty"`
	LastError            string `json:"lastError,omitempty"`
	Detail               string `json:"detail,omitempty"`
}

// FunnelSnapshot captures the rolling 24h OBS-2 funnel counters and queue backlog stats.
type FunnelSnapshot struct {
	TelemetryDisabled bool           `json:"telemetryDisabled,omitempty"`
	WindowHours       int            `json:"windowHours"`
	Counts            map[string]int `json:"counts,omitempty"` // all 16 proactive.funnel.* keys
	OldestPendingAgeS int64          `json:"oldestPendingAgeSeconds,omitempty"`
	WatcherPending    int            `json:"watcherPending,omitempty"`
	WatcherDropped24h int            `json:"watcherDropped24h,omitempty"`
}

// PipelineHealthReport is the single-source-of-truth OBS-0..OBS-4 evaluation shared across
// Console, hq status, hq watch status, hq doctor, Morning Brief, and Front Desk Zone-2.
type PipelineHealthReport struct {
	GeneratedAt string                 `json:"generatedAt"`
	Healthy     bool                   `json:"healthy"`
	BreachCount int                    `json:"breachCount"`
	DaemonState string                 `json:"daemonState"` // RUNNING | STOPPED | STALLED
	Connectors  []ConnectorLivenessRow `json:"connectors,omitempty"`
	Funnel      FunnelSnapshot         `json:"funnel"`
	DreamState  string                 `json:"dreamState"` // HEALTHY | PAUSED_BY_USER | STALLED | NEVER_RUN
	Breaches    []PipelineBreach       `json:"breaches,omitempty"`
	SummaryLine string                 `json:"summaryLine"`
}

// HasBreaches reports whether the report contains any active OBS-0..OBS-4 breach.
func (r PipelineHealthReport) HasBreaches() bool {
	return r.BreachCount > 0 || len(r.Breaches) > 0 || !r.Healthy
}

const (
	obs0StartupGrace         = 10 * time.Minute
	obs0CronTickStaleMax     = 10 * time.Minute
	obs1MinWarmUpGrace       = 35 * time.Minute
	obs1MinStaleAge          = 2 * time.Hour
	obs1MaxSlotLookback      = 48 * time.Hour
	obs1DefaultInterval      = 15 * time.Minute
	obs2ZeroFlowWindow       = 4 * time.Hour
	obs2DispatchPendingAge   = 45 * time.Minute
	obs2EnqueuedTriageWindow = 2 * time.Hour
	obs2EnqueuedTriageGrace  = 15 * time.Minute
	obs3DropLookback         = 48 * time.Hour
	obs4BacklogCountMin      = 75
	obs4BacklogAgeMin        = 30 * time.Minute
)

var proactiveFunnelMetricNames = []string{
	"proactive.funnel.polled",
	"proactive.funnel.precheck_filtered",
	"proactive.funnel.enqueued",
	"proactive.funnel.triaged",
	"proactive.funnel.surfaced_decide",
	"proactive.funnel.rolled_up_later",
	"proactive.funnel.dropped_gate",
	"proactive.funnel.dropped_learned_rule",
	"proactive.funnel.settled_handled",
	"proactive.funnel.acked_noise",
	"proactive.funnel.budget_capped",
	"proactive.funnel.batch_deferred",
	"proactive.funnel.batch_requeued",
	"proactive.funnel.poisoned",
	"proactive.funnel.worker_ok",
	"proactive.funnel.worker_error",
}

func parseHealthTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

func maxHealthTimeAtMost(now time.Time, candidates ...time.Time) time.Time {
	var best time.Time
	for _, c := range candidates {
		if c.IsZero() || c.After(now) {
			continue
		}
		if best.IsZero() || c.After(best) {
			best = c
		}
	}
	return best
}

func formatCompactAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d >= 24*time.Hour {
		days := int(d / (24 * time.Hour))
		remH := int((d % (24 * time.Hour)) / time.Hour)
		if remH > 0 {
			return fmt.Sprintf("%dd%dh", days, remH)
		}
		return fmt.Sprintf("%dd", days)
	}
	if d >= time.Hour {
		hrs := int(d / time.Hour)
		remM := int((d % time.Hour) / time.Minute)
		if remM > 0 {
			return fmt.Sprintf("%dh%dm", hrs, remM)
		}
		return fmt.Sprintf("%dh", hrs)
	}
	mins := int(d / time.Minute)
	if mins <= 0 {
		return "<1m"
	}
	return fmt.Sprintf("%dm", mins)
}

func resolveHealthLocations(vaultDir string, attCfg outbox.AttentionConfig, now time.Time) (activeLoc, quietLoc *time.Location) {
	activeLoc = now.Location()
	if activeLoc == nil {
		activeLoc = time.UTC
	}
	at := ResolveActiveTimezone(vaultDir, attCfg.QuietHours.Timezone, now)
	if strings.TrimSpace(at.Timezone) != "" {
		if l, err := time.LoadLocation(at.Timezone); err == nil {
			activeLoc = l
		}
	}
	quietLoc = activeLoc
	if !attCfg.QuietHours.EffectiveFollowActiveTZ() {
		if tz := strings.TrimSpace(attCfg.QuietHours.Timezone); tz != "" {
			if l, err := time.LoadLocation(tz); err == nil {
				quietLoc = l
			}
		}
	}
	return activeLoc, quietLoc
}

func computeQuietHoursLastEndAt(attCfg outbox.AttentionConfig, quietLoc *time.Location, now time.Time) time.Time {
	if !attCfg.QuietHours.Enabled {
		return time.Time{}
	}
	startMin, ok1 := outbox.ParseHHMMMinutes(attCfg.QuietHours.Start)
	endH, endM, ok2 := outbox.ParseHHMM(attCfg.QuietHours.End)
	if !ok1 || !ok2 || startMin == endH*60+endM {
		return time.Time{}
	}
	if quietLoc == nil {
		quietLoc = time.UTC
	}
	localNow := now.In(quietLoc)
	cand := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), endH, endM, 0, 0, quietLoc)
	if cand.After(localNow) {
		cand = cand.AddDate(0, 0, -1)
	}
	return cand.UTC()
}

func scheduleCoversPollTarget(s ScheduleTrigger, tgt watcher.ConfiguredPollTarget) bool {
	if !ScheduleCoversConnector(s, tgt.Connector) {
		return false
	}
	opts, ok := parseSelfWatchPrecheckArgs(s.PrecheckCmd[1:])
	if !ok {
		return false
	}
	if opts.AccountFilter != "" && !strings.EqualFold(strings.TrimSpace(opts.AccountFilter), strings.TrimSpace(tgt.Account)) {
		return false
	}
	if opts.DesktopOnly && !tgt.RequiresDesktop {
		return false
	}
	return true
}

func estimateCronFieldStep(field string, minVal, maxVal int) (int, bool) {
	f := strings.TrimSpace(field)
	if f == "" || f == "*" {
		return 1, true
	}
	if strings.HasPrefix(f, "*/") {
		if step, err := strconv.Atoi(strings.TrimSpace(f[2:])); err == nil && step > 0 {
			return step, true
		}
	}
	var vals []int
	for v := minVal; v <= maxVal; v++ {
		if matchCronField(f, v, minVal, maxVal, false) {
			vals = append(vals, v)
		}
	}
	if len(vals) == 0 {
		return 0, false
	}
	if len(vals) == 1 {
		return 0, false
	}
	span := maxVal - minVal + 1
	minGap := span
	for i := 1; i < len(vals); i++ {
		if gap := vals[i] - vals[i-1]; gap > 0 && gap < minGap {
			minGap = gap
		}
	}
	wrapGap := (vals[0] + span) - vals[len(vals)-1]
	if wrapGap > 0 && wrapGap < minGap {
		minGap = wrapGap
	}
	if minGap <= 0 {
		return 1, true
	}
	return minGap, true
}

func estimateScheduleInterval(cronExpr string) time.Duration {
	fields := strings.Fields(strings.TrimSpace(cronExpr))
	if len(fields) > 0 && strings.HasPrefix(strings.ToUpper(fields[0]), "CRON_TZ=") {
		fields = fields[1:]
	}
	if len(fields) != 5 {
		return obs1DefaultInterval
	}
	if minStep, multi := estimateCronFieldStep(fields[0], 0, 59); multi && minStep > 0 {
		return time.Duration(minStep) * time.Minute
	}
	if hrStep, multi := estimateCronFieldStep(fields[1], 0, 23); multi && hrStep > 0 {
		return time.Duration(hrStep) * time.Hour
	}
	return 24 * time.Hour
}

func resolveCronLocationForHealth(s ScheduleTrigger, activeLoc *time.Location, now time.Time) *time.Location {
	if ScheduleUsesActiveTZ(s) {
		if activeLoc != nil {
			return activeLoc
		}
	}
	if tz := CronFallbackTZ(s.Cron); tz != "" {
		if l, err := time.LoadLocation(tz); err == nil {
			return l
		}
	}
	if now.Location() != nil {
		return now.Location()
	}
	return time.UTC
}

func countMissedEligibleSlots(s ScheduleTrigger, from, to time.Time, activeLoc *time.Location, attCfg outbox.AttentionConfig, quietLoc *time.Location) int {
	if !to.After(from) {
		return 0
	}
	if to.Sub(from) > obs1MaxSlotLookback {
		from = to.Add(-obs1MaxSlotLookback)
	}
	cronLoc := resolveCronLocationForHealth(s, activeLoc, to)
	cur := from.UTC().Truncate(time.Minute).Add(time.Minute)
	end := to.UTC().Truncate(time.Minute)
	missed := 0
	for !cur.After(end) {
		if matched, _ := MatchesCronInLocation(s.Cron, cronLoc, cur); matched {
			if attCfg.QuietHours.Enabled && outbox.InQuietHoursAt(attCfg, quietLoc, cur) {
				cur = cur.Add(time.Minute)
				continue
			}
			missed++
		}
		cur = cur.Add(time.Minute)
	}
	return missed
}

func pickBestCoveringSchedule(scheds []ScheduleTrigger) ScheduleTrigger {
	best := scheds[0]
	bestInterval := estimateScheduleInterval(best.Cron)
	for _, s := range scheds[1:] {
		iv := estimateScheduleInterval(s.Cron)
		if iv < bestInterval || (iv == bestInterval && s.IgnoreIdle && !best.IgnoreIdle) || (iv == bestInterval && s.IgnoreIdle == best.IgnoreIdle && s.ID < best.ID) {
			best = s
			bestInterval = iv
		}
	}
	return best
}

func lookupWatcherAccountState(wst watcher.State, connID, acct string) (watcher.AccountWatchState, bool) {
	if len(wst.Accounts) == 0 {
		return watcher.AccountWatchState{}, false
	}
	if st, ok := wst.Accounts[connID+":"+acct]; ok {
		return st, true
	}
	wantConn := strings.ToLower(strings.TrimSpace(connID))
	wantAcct := strings.ToLower(strings.TrimSpace(acct))
	for _, st := range wst.Accounts {
		if strings.ToLower(strings.TrimSpace(st.Connector)) == wantConn &&
			strings.ToLower(strings.TrimSpace(st.Account)) == wantAcct {
			return st, true
		}
	}
	return watcher.AccountWatchState{}, false
}

func isSleepConsolidateSchedule(s ScheduleTrigger) bool {
	return strings.EqualFold(extension.BareCoreScheduleID(s.ID), "sleep-consolidate") ||
		strings.EqualFold(strings.TrimSpace(s.Skill), "sleep-consolidate")
}

func computeTrailingConsecutiveWorkerErrors(records []metrics.Record) int {
	type workerSample struct {
		ts    time.Time
		idx   int
		isErr bool
		count int
	}
	var samples []workerSample
	for i, rec := range records {
		if rec.Name != "proactive.funnel.worker_ok" && rec.Name != "proactive.funnel.worker_error" {
			continue
		}
		ts, _ := parseHealthTime(rec.Timestamp)
		c := int(math.Round(rec.Value))
		if c <= 0 {
			c = 1
		}
		samples = append(samples, workerSample{
			ts:    ts,
			idx:   i,
			isErr: rec.Name == "proactive.funnel.worker_error",
			count: c,
		})
	}
	if len(samples) == 0 {
		return 0
	}
	sort.SliceStable(samples, func(i, j int) bool {
		if !samples[i].ts.Equal(samples[j].ts) {
			return samples[i].ts.Before(samples[j].ts)
		}
		return samples[i].idx < samples[j].idx
	})
	streak := 0
	for i := len(samples) - 1; i >= 0; i-- {
		if samples[i].isErr {
			streak += samples[i].count
		} else {
			break
		}
	}
	return streak
}

func sumAggregatedMetric(rep metrics.QueryReport, name string) int {
	for _, ms := range rep.Metrics {
		if ms.Name == name {
			return int(math.Round(ms.Sum))
		}
	}
	return 0
}

func sumCounterInTimeRange(records []metrics.Record, name string, startInclusive, endInclusive time.Time) int {
	var sum float64
	for _, rec := range records {
		if rec.Name != name {
			continue
		}
		ts, ok := parseHealthTime(rec.Timestamp)
		if !ok {
			continue
		}
		if ts.Before(startInclusive) || ts.After(endInclusive) {
			continue
		}
		sum += rec.Value
	}
	return int(math.Round(sum))
}

// EvaluatePipelineHealth computes the single-source-of-truth OBS-0..OBS-4 pipeline health report
// strictly from local Vault state files and telemetry counters without making network calls.
func EvaluatePipelineHealth(vaultDir string, now time.Time) PipelineHealthReport {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	report := PipelineHealthReport{
		GeneratedAt: now.Format(time.RFC3339),
		Healthy:     true,
		DaemonState: "STOPPED",
		DreamState:  "NEVER_RUN",
		Funnel: FunnelSnapshot{
			WindowHours: 24,
		},
	}
	if strings.TrimSpace(vaultDir) == "" {
		report.SummaryLine = "Pipeline healthy"
		return report
	}

	effTriggers, _ := LoadEffectiveTriggers(vaultDir)
	var schedules []ScheduleTrigger
	if effTriggers != nil {
		schedules = effTriggers.Schedules
	}
	attCfg := outbox.LoadAttentionConfig(vaultDir)
	activeLoc, quietLoc := resolveHealthLocations(vaultDir, attCfg, now)
	inQuietNow := attCfg.QuietHours.Enabled && outbox.InQuietHoursAt(attCfg, quietLoc, now)
	quietHoursLastEndAt := computeQuietHoursLastEndAt(attCfg, quietLoc, now)

	// --- OBS-0: Daemon & Ticker Liveness ---
	daemonAlive := IsDaemonActiveFast(vaultDir)
	hasEnabledGatekeeper := false
	for _, s := range schedules {
		if s.IsEnabled() && s.EffectiveMode() == "daemon_gatekeeper" {
			hasEnabledGatekeeper = true
			break
		}
	}
	daemonSt, hasDaemonSt := ReadDaemonState(vaultDir)
	quota := LoadQuota(vaultDir)

	var daemonWakeOrStartRaw time.Time
	if ts, ok := parseHealthTime(daemonSt.LastWakeOrStartAt); ok {
		daemonWakeOrStartRaw = ts
	}
	if ts, ok := parseHealthTime(daemonSt.StartedAt); ok && (daemonWakeOrStartRaw.IsZero() || ts.After(daemonWakeOrStartRaw)) {
		daemonWakeOrStartRaw = ts
	}
	daemonWakeOrStartAt := maxHealthTimeAtMost(now, daemonWakeOrStartRaw)

	if !daemonAlive {
		report.DaemonState = "STOPPED"
		if hasEnabledGatekeeper {
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-0",
				Code:       "DAEMON_STOPPED",
				Severity:   "error",
				Target:     "daemon",
				Title:      "Background daemon is stopped",
				Detail:     "Enabled daemon_gatekeeper schedule(s) cannot run while hq daemon is inactive.",
				Actionable: "view_ops",
			})
		}
	} else {
		report.DaemonState = "RUNNING"
		pastStartGrace := true
		if !daemonWakeOrStartRaw.IsZero() && now.Sub(daemonWakeOrStartRaw) <= obs0StartupGrace {
			pastStartGrace = false
		}
		var stallReasons []string
		if warn := strings.TrimSpace(daemonSt.SupervisorWarning); warn != "" {
			stallReasons = append(stallReasons, "supervisor warning: "+warn)
		}
		if pastStartGrace {
			if tickTS, ok := parseHealthTime(daemonSt.LastCronTickAt); ok {
				if now.Sub(tickTS) > obs0CronTickStaleMax {
					stallReasons = append(stallReasons, fmt.Sprintf("last cron tick %s ago (>10m)", formatCompactAge(now.Sub(tickTS))))
				}
			} else if hasDaemonSt {
				stallReasons = append(stallReasons, "no cron tick recorded past 10m startup grace")
			}
			if hbTS, ok := parseHealthTime(quota.LastHeartbeatAt); ok {
				if now.Sub(hbTS) > daemonHeartbeatStaleThreshold {
					stallReasons = append(stallReasons, fmt.Sprintf("last heartbeat %s ago (>30m)", formatCompactAge(now.Sub(hbTS))))
				}
			}
		}
		if len(stallReasons) > 0 {
			report.DaemonState = "STALLED"
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-0",
				Code:       "DAEMON_STALLED",
				Severity:   "error",
				Target:     "daemon",
				Title:      "Background daemon is stalled",
				Detail:     strings.Join(stallReasons, "; "),
				Actionable: "view_ops",
			})
		}
	}

	// --- OBS-1: Connector Freshness, Coverage & Silent-Zero Probe ---
	targets, _ := watcher.ListConfiguredPollTargets(vaultDir)
	wst, _ := watcher.LoadState(context.Background(), vaultDir)

	var lastIdleExitAt time.Time
	if RegisteredPresenceLastIdleExitAt != nil {
		if ts := RegisteredPresenceLastIdleExitAt(vaultDir); !ts.IsZero() && !ts.After(now) {
			lastIdleExitAt = ts.UTC()
		}
	}
	var activeTZChangedAt time.Time
	if ov, ok, err := LoadActiveTimezoneOverride(vaultDir); err == nil && ok {
		if ts, okTS := parseHealthTime(ov.SetAt); okTS && !ts.After(now) {
			activeTZChangedAt = ts
		}
	}

	desktopChecked := false
	desktopReachable := false
	checkDesktopReachable := func() bool {
		if !desktopChecked {
			desktopReachable = watcher.IsDesktopLSReachable(vaultDir)
			desktopChecked = true
		}
		return desktopReachable
	}

	type activeZeroFlowCandidate struct {
		target string
	}
	var zeroFlowCandidates []activeZeroFlowCandidate

	for _, tgt := range targets {
		targetKey := tgt.Connector + ":" + tgt.Account
		accState, _ := lookupWatcherAccountState(wst, tgt.Connector, tgt.Account)

		row := ConnectorLivenessRow{
			Connector:       tgt.Connector,
			Account:         tgt.Account,
			RequiresDesktop: tgt.RequiresDesktop,
			LastError:       strings.TrimSpace(accState.LastError),
		}

		var lastOK time.Time
		hasLastOK := false
		if ts, ok := parseHealthTime(accState.LastSuccessfulPollAt); ok {
			lastOK = ts
			hasLastOK = true
		} else if (strings.EqualFold(strings.TrimSpace(accState.LastStatus), "ok") || strings.EqualFold(strings.TrimSpace(accState.LastStatus), "degraded")) && strings.TrimSpace(accState.LastPolledAt) != "" {
			if ts, ok := parseHealthTime(accState.LastPolledAt); ok {
				lastOK = ts
				hasLastOK = true
			}
		}
		if hasLastOK {
			row.LastSuccessfulPollAt = lastOK.Format(time.RFC3339)
		}

		var allCovering []ScheduleTrigger
		var enabledCovering []ScheduleTrigger
		for _, s := range schedules {
			if !scheduleCoversPollTarget(s, tgt) {
				continue
			}
			allCovering = append(allCovering, s)
			if s.IsEnabled() {
				enabledCovering = append(enabledCovering, s)
			}
		}

		// OBS-1a: Unscheduled vs Paused-by-user
		if len(allCovering) == 0 && !tgt.RequiresDesktop {
			row.Status = "UNSCHEDULED"
			row.Healthy = false
			row.Detail = "No watch precheck schedule covers this enabled connector."
			report.Connectors = append(report.Connectors, row)
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-1",
				Code:       "UNSCHEDULED",
				Severity:   "error",
				Target:     targetKey,
				Title:      fmt.Sprintf("Connector %s has no covering schedule", targetKey),
				Detail:     row.Detail,
				Actionable: "poll_now",
			})
			continue
		}
		if len(allCovering) > 0 && len(enabledCovering) == 0 {
			row.Status = "PAUSED_BY_USER"
			row.Healthy = true
			row.Detail = "Covering schedule(s) paused by user."
			report.Connectors = append(report.Connectors, row)
			continue
		}

		var coveringSched ScheduleTrigger
		if len(enabledCovering) > 0 {
			coveringSched = pickBestCoveringSchedule(enabledCovering)
		} else {
			coveringSched = ScheduleTrigger{
				ID:         "desktop_piggyback",
				Cron:       "*/15 * * * *",
				IgnoreIdle: true,
			}
		}

		// Desktop offline barrier (Healthy = true)
		if tgt.RequiresDesktop && !checkDesktopReachable() {
			row.Status = "DESKTOP_OFFLINE"
			row.Healthy = true
			row.Detail = "Requires Desktop session; Desktop LS is currently offline."
			report.Connectors = append(report.Connectors, row)
			continue
		}

		// OBS-1c: Confirmed error / cursor_drift / auth_expired
		lastStatusLow := strings.ToLower(strings.TrimSpace(accState.LastStatus))
		if lastStatusLow == "error:cursor_drift" {
			row.Status = "CURSOR_DRIFT"
			row.Healthy = false
			row.Detail = "Silent-zero probe detected cursor drift (missed newer items)."
			if row.LastError != "" {
				row.Detail = row.LastError
			}
			report.Connectors = append(report.Connectors, row)
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-1",
				Code:       "CURSOR_DRIFT",
				Severity:   "error",
				Target:     targetKey,
				Title:      fmt.Sprintf("Connector %s cursor drift detected", targetKey),
				Detail:     row.Detail,
				Actionable: "poll_now",
			})
			continue
		}
		if lastStatusLow == "error:auth_expired" || accState.AuthNoticeActive {
			row.Status = "AUTH_EXPIRED"
			row.Healthy = false
			row.Detail = "Connector authentication expired; re-authentication required."
			if row.LastError != "" {
				row.Detail = row.LastError
			}
			report.Connectors = append(report.Connectors, row)
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-1",
				Code:       "AUTH_EXPIRED",
				Severity:   "error",
				Target:     targetKey,
				Title:      fmt.Sprintf("Connector %s auth expired", targetKey),
				Detail:     row.Detail,
				Actionable: "poll_now",
			})
			continue
		}
		if strings.HasPrefix(lastStatusLow, "error:") || strings.TrimSpace(accState.PausedConfigHash) != "" {
			row.Status = "ERROR"
			row.Healthy = false
			row.Detail = row.LastError
			if row.Detail == "" {
				if strings.TrimSpace(accState.PausedConfigHash) != "" {
					row.Detail = "Connector polling paused after permanent configuration error."
				} else {
					row.Detail = fmt.Sprintf("Connector poll error (%s).", accState.LastStatus)
				}
			}
			report.Connectors = append(report.Connectors, row)
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-1",
				Code:       "ERROR",
				Severity:   "error",
				Target:     targetKey,
				Title:      fmt.Sprintf("Connector %s poll error", targetKey),
				Detail:     row.Detail,
				Actionable: "poll_now",
			})
			continue
		}

		// Presence / Idle / OOO suppression barrier (Healthy = true; D4=4A: ignore_idle bypasses idle_sleep only, never IsOOO)
		if suppressed, reason := checkSchedulePresenceSuppression(vaultDir, coveringSched, now); suppressed {
			lowReason := strings.ToLower(strings.TrimSpace(reason))
			if strings.Contains(lowReason, "out_of_office") || lowReason == "ooo" {
				row.Status = "PAUSED_OOO"
			} else {
				row.Status = "PAUSED_IDLE"
			}
			row.Healthy = true
			row.Detail = "Suppressed by presence policy (" + reason + ")."
			report.Connectors = append(report.Connectors, row)
			continue
		}

		// Grace Barrier (WARMING_UP, Healthy = true)
		interval := estimateScheduleInterval(coveringSched.Cron)
		warmUpWindow := 2 * interval
		if warmUpWindow < obs1MinWarmUpGrace {
			warmUpWindow = obs1MinWarmUpGrace
		}
		staleAgeThreshold := 4 * interval
		if staleAgeThreshold < obs1MinStaleAge {
			staleAgeThreshold = obs1MinStaleAge
		}

		var schedResumedAt, accFirstSeenAt, accConfiguredAt time.Time
		if ts, ok := parseHealthTime(coveringSched.ResumedAt); ok {
			schedResumedAt = ts
		}
		if ts, ok := parseHealthTime(accState.FirstSeenAt); ok {
			accFirstSeenAt = ts
		} else if strings.TrimSpace(accState.FirstSeenAt) == "" && !tgt.ConfiguredAt.IsZero() {
			accConfiguredAt = tgt.ConfiguredAt.UTC()
			if accConfiguredAt.After(now) {
				accConfiguredAt = now
			}
		}
		graceAnchor := maxHealthTimeAtMost(now,
			daemonWakeOrStartAt,
			schedResumedAt,
			accFirstSeenAt,
			accConfiguredAt,
			lastIdleExitAt,
			quietHoursLastEndAt,
			activeTZChangedAt,
		)

		succeededAfterGrace := hasLastOK && !graceAnchor.IsZero() && !lastOK.Before(graceAnchor)
		if !succeededAfterGrace && !graceAnchor.IsZero() && now.Sub(graceAnchor) < warmUpWindow {
			row.Status = "WARMING_UP"
			row.Healthy = true
			row.Detail = fmt.Sprintf("Warming up after wake/resume/quiet-end (%s elapsed).", formatCompactAge(now.Sub(graceAnchor)))
			report.Connectors = append(report.Connectors, row)
			continue
		}

		// OBS-1b: On-read missed eligible slots since max(LastSuccessfulPollAt, graceAnchor)
		slotFrom := now.Add(-obs1MaxSlotLookback)
		if hasLastOK {
			slotFrom = lastOK
			if !graceAnchor.IsZero() && graceAnchor.After(slotFrom) {
				slotFrom = graceAnchor
			}
		} else if !graceAnchor.IsZero() {
			slotFrom = graceAnchor
		}
		missedSlots := countMissedEligibleSlots(coveringSched, slotFrom, now, activeLoc, attCfg, quietLoc)
		row.MissedEligibleSlots = missedSlots

		var isStale bool
		if tgt.RequiresDesktop {
			// Desktop LS is confirmed reachable here; breach on ConsecutiveDesktopPause >= 2 or missed slots.
			isStale = accState.ConsecutiveDesktopPause >= 2 ||
				((missedSlots >= 4 || (!hasLastOK && missedSlots >= 1)) && (!hasLastOK || now.Sub(lastOK) > staleAgeThreshold))
		} else {
			isStale = (missedSlots >= 4 || (!hasLastOK && missedSlots >= 1)) &&
				(!hasLastOK || now.Sub(lastOK) > staleAgeThreshold)
		}

		if isStale {
			row.Status = "STALE"
			row.Healthy = false
			if hasLastOK {
				row.StaleAge = formatCompactAge(now.Sub(lastOK))
				row.Detail = fmt.Sprintf("STALE (%s): %d missed eligible slot(s).", row.StaleAge, missedSlots)
			} else {
				row.StaleAge = "never"
				row.Detail = fmt.Sprintf("STALE (never polled): %d missed eligible slot(s).", missedSlots)
			}
			report.Connectors = append(report.Connectors, row)
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-1",
				Code:       "STALE",
				Severity:   "error",
				Target:     targetKey,
				Title:      fmt.Sprintf("Connector %s is STALE (%s)", targetKey, row.StaleAge),
				Detail:     row.Detail,
				Actionable: "poll_now",
			})
		} else {
			row.Status = "HEALTHY"
			row.Healthy = true
			report.Connectors = append(report.Connectors, row)
		}

		// Track OBS-2a active zero-flow eligibility: enabled, scheduled, non-suppressed, non-warming
		// connector with 0 successful polls across an active >= 4h window.
		if !inQuietNow && (graceAnchor.IsZero() || now.Sub(graceAnchor) >= obs2ZeroFlowWindow) {
			if !hasLastOK || now.Sub(lastOK) >= obs2ZeroFlowWindow {
				if countMissedEligibleSlots(coveringSched, now.Add(-obs2ZeroFlowWindow), now, activeLoc, attCfg, quietLoc) > 0 {
					zeroFlowCandidates = append(zeroFlowCandidates, activeZeroFlowCandidate{target: targetKey})
				}
			}
		}
	}

	// --- OBS-2: Unified Funnel Conversion & DISPATCH_STALL ---
	evStats := events.GetSummaryStats(vaultDir, now)
	report.Funnel.WatcherPending = evStats.PendingWatcherCount
	report.Funnel.WatcherDropped24h = evStats.WatcherDropped24h
	var oldestPendingAge time.Duration
	if ts, ok := parseHealthTime(evStats.OldestWatcherPendingCreatedAt); ok && now.After(ts) {
		oldestPendingAge = now.Sub(ts)
		report.Funnel.OldestPendingAgeS = int64(oldestPendingAge.Seconds())
	}

	telemetryDisabled := metrics.IsDisabled()
	report.Funnel.TelemetryDisabled = telemetryDisabled

	polled4h := 0
	agedEnqueued2h := 0
	triaged2h := 0
	consecutiveWorkerErrors := 0

	if !telemetryDisabled {
		counts := make(map[string]int, len(proactiveFunnelMetricNames))
		for _, name := range proactiveFunnelMetricNames {
			counts[name] = 0
		}
		recs24h := metrics.ReadRecords(vaultDir, now.Add(-24*time.Hour), now)
		rep24 := metrics.Aggregate(recs24h, metrics.QueryOptions{
			Since:    now.Add(-24 * time.Hour),
			NameGlob: "proactive.funnel.*",
		})
		for _, ms := range rep24.Metrics {
			if _, ok := counts[ms.Name]; ok {
				counts[ms.Name] = int(math.Round(ms.Sum))
			}
		}
		report.Funnel.Counts = counts

		rep4 := metrics.Aggregate(recs24h, metrics.QueryOptions{
			Since:    now.Add(-obs2ZeroFlowWindow),
			NameGlob: "proactive.funnel.*",
		})
		polled4h = sumAggregatedMetric(rep4, "proactive.funnel.polled")

		rep2 := metrics.Aggregate(recs24h, metrics.QueryOptions{
			Since:    now.Add(-obs2EnqueuedTriageWindow),
			NameGlob: "proactive.funnel.*",
		})
		agedEnqueued2h = sumCounterInTimeRange(recs24h, "proactive.funnel.enqueued", now.Add(-obs2EnqueuedTriageWindow), now.Add(-obs2EnqueuedTriageGrace))
		triaged2h = sumAggregatedMetric(rep2, "proactive.funnel.triaged")
		consecutiveWorkerErrors = computeTrailingConsecutiveWorkerErrors(recs24h)

		// OBS-2a: ZERO_FLOW
		if len(zeroFlowCandidates) > 0 && polled4h == 0 {
			names := make([]string, 0, len(zeroFlowCandidates))
			for _, z := range zeroFlowCandidates {
				names = append(names, z.target)
			}
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-2",
				Code:       "ZERO_FLOW",
				Severity:   "error",
				Target:     names[0],
				Title:      "Zero-flow stall across active connector(s)",
				Detail:     fmt.Sprintf("0 successful polls and 0 polled items across active >=4h window for: %s.", strings.Join(names, ", ")),
				Actionable: "poll_now",
			})
		}

		// OBS-2b: GATE_KILL & WORKER_CRASH_LOOP
		droppedGate := counts["proactive.funnel.dropped_gate"]
		surfacedDecide := counts["proactive.funnel.surfaced_decide"]
		if droppedGate >= 3 && surfacedDecide == 0 {
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-2",
				Code:       "GATE_KILL",
				Severity:   "error",
				Target:     "funnel",
				Title:      "Editorial gate dropped all candidates (0 surfaced in 24h)",
				Detail:     fmt.Sprintf("%d item(s) dropped by gate with 0 surfaced to DECIDE in rolling 24h.", droppedGate),
				Actionable: "view_ops",
			})
		}
		workerOK := counts["proactive.funnel.worker_ok"]
		workerErr := counts["proactive.funnel.worker_error"]
		totalWorkerRuns := workerOK + workerErr
		if (totalWorkerRuns >= 3 && workerErr*2 >= totalWorkerRuns) || consecutiveWorkerErrors >= 3 {
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-2",
				Code:       "WORKER_CRASH_LOOP",
				Severity:   "error",
				Target:     "funnel",
				Title:      "Background triage worker crash loop detected",
				Detail:     fmt.Sprintf("worker_error=%d, worker_ok=%d in rolling 24h (trailing consecutive errors=%d).", workerErr, workerOK, consecutiveWorkerErrors),
				Actionable: "view_ops",
			})
		}
	}

	// OBS-2c: DISPATCH_STALL (always evaluated, even when telemetry is disabled; sub-check (iii) gated on !telemetryDisabled)
	var dispatchStallReasons []string
	if !inQuietNow && evStats.OldestWatcherPendingCreatedAt != "" && oldestPendingAge > obs2DispatchPendingAge {
		dispatchStallReasons = append(dispatchStallReasons, fmt.Sprintf("oldest pending watcher event is %s old (>45m)", formatCompactAge(oldestPendingAge)))
	}
	if quota.CircuitOpen {
		reason := strings.TrimSpace(quota.CircuitReason)
		if reason == "" {
			reason = "circuit open"
		}
		dispatchStallReasons = append(dispatchStallReasons, fmt.Sprintf("quota circuit breaker OPEN (%s)", reason))
	}
	allPendingDesktopDeferred := evStats.PendingWatcherCount > 0 && evStats.DesktopDeferredCount == evStats.PendingWatcherCount
	if !telemetryDisabled && !inQuietNow && !allPendingDesktopDeferred && agedEnqueued2h >= 3 && triaged2h == 0 && evStats.ActiveLeasedWatcherCount == 0 {
		dispatchStallReasons = append(dispatchStallReasons, fmt.Sprintf("%d watcher item(s) enqueued >=15m ago in 2h with 0 triaged and 0 active workers", agedEnqueued2h))
	}
	if evStats.WatcherDropped24h >= 1 {
		dispatchStallReasons = append(dispatchStallReasons, fmt.Sprintf("%d watcher event(s) dropped/poisoned in last 24h", evStats.WatcherDropped24h))
	}
	if len(dispatchStallReasons) > 0 {
		report.Breaches = append(report.Breaches, PipelineBreach{
			ID:         "OBS-2",
			Code:       "DISPATCH_STALL",
			Severity:   "error",
			Target:     "events",
			Title:      "Watcher dispatch stall detected",
			Detail:     strings.Join(dispatchStallReasons, "; "),
			Actionable: "view_ops",
		})
	}

	// --- OBS-2d: Unexpected `front_desk_cron` skips (e.g., morning-brief skipped for idle_sleep or missing Front Desk) ---
	// Intentional `out_of_office` suppression is treated as healthy (zero false positives on holidays / OOO).
	{
		cursors := LoadTriggerCursors(vaultDir)
		for _, s := range schedules {
			if !s.IsEnabled() || s.EffectiveMode() != "front_desk_cron" {
				continue
			}
			cur, okCur := cursors[s.ID]
			if !okCur {
				cur, okCur = cursors[s.FQID()]
			}
			if !okCur {
				cur, okCur = cursors[extension.BareCoreScheduleID(s.ID)]
			}
			if !okCur {
				continue
			}
			lastTrigTS, hasLastTrig := parseHealthTime(cur.LastTriggeredAt)
			if cur.ConsecutiveErrors >= 2 {
				errSuperseded := false
				if hasLastTrig {
					if lastErrTS, okErr := parseHealthTime(cur.LastErrorAt); okErr && lastTrigTS.After(lastErrTS) {
						errSuperseded = true
					}
				}
				if !errSuperseded {
					detail := fmt.Sprintf("front_desk_cron %q failed %d consecutive times", s.ID, cur.ConsecutiveErrors)
					if e := strings.TrimSpace(cur.LastError); e != "" {
						detail += " (" + e + ")"
					}
					report.Breaches = append(report.Breaches, PipelineBreach{
						ID:         "OBS-2",
						Code:       "CRON_SKIPPED",
						Severity:   "warn",
						Target:     s.ID,
						Title:      fmt.Sprintf("Scheduled routine %s failing", s.ID),
						Detail:     detail + ".",
						Actionable: "view_ops",
					})
					continue
				}
			}
			lastCheckedTS, hasChecked := parseHealthTime(cur.LastCheckedAt)
			if !hasChecked || now.Sub(lastCheckedTS) > obs3DropLookback || lastCheckedTS.After(now.Add(5*time.Minute)) {
				continue
			}
			if hasLastTrig && !lastCheckedTS.After(lastTrigTS) {
				continue
			}
			statusLow := strings.ToLower(strings.TrimSpace(cur.LastStatus))
			if statusLow == "" || statusLow == "ok" || statusLow == "out_of_office" {
				continue
			}
			skips := cur.ConsecutiveSkips
			if skips <= 0 {
				skips = cur.SkipsCount
			}
			if skips <= 0 {
				skips = 1
			}
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-2",
				Code:       "CRON_SKIPPED",
				Severity:   "warn",
				Target:     s.ID,
				Title:      fmt.Sprintf("Scheduled routine %s skipped (%s)", s.ID, statusLow),
				Detail:     fmt.Sprintf("front_desk_cron %q skipped %d time(s) (lastStatus=%s, lastChecked=%s).", s.ID, skips, statusLow, cur.LastCheckedAt),
				Actionable: "view_ops",
			})
		}
	}

	// --- OBS-3: Memory & Consolidation Liveness (`sleep-consolidate`) ---
	sleepSchedFound := false
	sleepSchedDisabled := false
	for _, s := range schedules {
		if isSleepConsolidateSchedule(s) {
			sleepSchedFound = true
			if !s.IsEnabled() {
				sleepSchedDisabled = true
			}
			break
		}
	}
	if sleepSchedFound && sleepSchedDisabled {
		report.DreamState = "PAUSED_BY_USER"
	} else {
		cursors := LoadTriggerCursors(vaultDir)
		dreamCur, hasDreamCur := cursors["sleep-consolidate"]
		if !hasDreamCur {
			dreamCur = cursors["core/sleep-consolidate"]
		}
		var dreamSnap DreamLivenessSnapshot
		if RegisteredDreamLivenessEvaluator != nil {
			dreamSnap = RegisteredDreamLivenessEvaluator(vaultDir, now)
		}
		var effectiveCommitTS time.Time
		hasEffectiveCommit := false
		if ts, ok := parseHealthTime(dreamSnap.LastCommittedAt); ok {
			effectiveCommitTS = ts
			hasEffectiveCommit = true
		}
		if ts, ok := parseHealthTime(dreamSnap.CommittedAt); ok && (!hasEffectiveCommit || ts.After(effectiveCommitTS)) {
			effectiveCommitTS = ts
			hasEffectiveCommit = true
		}

		// Check archived gatekeeper:sleep-consolidate StatusDropped in last 48h newer than effectiveCommitTS.
		hasUncoveredDrop := false
		latestDropErr := ""
		if droppedEvs, dErr := events.List(vaultDir, string(events.StatusDropped), true, 200); dErr == nil {
			var latestDropTS time.Time
			for _, ev := range droppedEvs {
				if ev.Status != events.StatusDropped || !isSleepConsolidateEvent(ev) {
					continue
				}
				evTS, okTS := parseHealthTime(ev.UpdatedAt)
				if !okTS {
					evTS, okTS = parseHealthTime(ev.CreatedAt)
				}
				if !okTS {
					continue
				}
				if now.Sub(evTS) > obs3DropLookback || evTS.After(now.Add(5*time.Minute)) {
					continue
				}
				if hasEffectiveCommit && !evTS.After(effectiveCommitTS) {
					continue
				}
				if !hasUncoveredDrop || evTS.After(latestDropTS) {
					hasUncoveredDrop = true
					latestDropTS = evTS
					latestDropErr = strings.TrimSpace(ev.LastError)
				}
			}
		}

		var dreamReasons []string
		errSupersededByCommit := false
		if hasEffectiveCommit {
			if lastErrTS, okErr := parseHealthTime(dreamCur.LastErrorAt); okErr && effectiveCommitTS.After(lastErrTS) {
				errSupersededByCommit = true
			}
		}
		if dreamCur.ConsecutiveErrors >= 3 && !errSupersededByCommit {
			msg := fmt.Sprintf("sleep-consolidate failed %d consecutive times", dreamCur.ConsecutiveErrors)
			if e := strings.TrimSpace(dreamCur.LastError); e != "" {
				msg += " (" + e + ")"
			}
			dreamReasons = append(dreamReasons, msg)
		}
		if dreamSnap.ActiveJournalDaysSinceCommit >= 3 && dreamSnap.HasDelta {
			dreamReasons = append(dreamReasons, fmt.Sprintf("%d active journal days since last consolidation commit with unconsolidated delta", dreamSnap.ActiveJournalDaysSinceCommit))
		}
		if dreamSnap.StaleActiveRun {
			hb := strings.TrimSpace(dreamSnap.HeartbeatAt)
			if hb == "" {
				hb = "unknown"
			}
			dreamReasons = append(dreamReasons, fmt.Sprintf("active DreamRun stalled (last heartbeat %s)", hb))
		}
		if hasUncoveredDrop {
			msg := "sleep-consolidate event dropped in last 48h"
			if latestDropErr != "" {
				msg += " (" + latestDropErr + ")"
			}
			dreamReasons = append(dreamReasons, msg)
		}
		if dreamSnap.ConsecutiveSkippedVerifications >= 2 && dreamSnap.SalientCount > 0 {
			dreamReasons = append(dreamReasons, fmt.Sprintf("transcript verification skipped %d consecutive runs with %d salient turn(s)", dreamSnap.ConsecutiveSkippedVerifications, dreamSnap.SalientCount))
		}

		if len(dreamReasons) > 0 {
			report.DreamState = "STALLED"
			report.Breaches = append(report.Breaches, PipelineBreach{
				ID:         "OBS-3",
				Code:       "DREAM_STALLED",
				Severity:   "warn",
				Target:     "sleep-consolidate",
				Title:      "Nightly memory consolidation stalled",
				Detail:     strings.Join(dreamReasons, "; "),
				Actionable: "view_ops",
			})
		} else if dreamSnap.HasRun || hasEffectiveCommit || strings.TrimSpace(dreamCur.LastTriggeredAt) != "" {
			report.DreamState = "HEALTHY"
		} else {
			report.DreamState = "NEVER_RUN"
		}
	}

	// --- OBS-4: Backlog Overflow Warning (strictly uncounted in Needs Me Counts.N) ---
	if evStats.PendingWatcherCount > obs4BacklogCountMin && oldestPendingAge > obs4BacklogAgeMin {
		report.Breaches = append(report.Breaches, PipelineBreach{
			ID:         "OBS-4",
			Code:       "BACKLOG_OVERFLOW",
			Severity:   "warn",
			Target:     "events",
			Title:      fmt.Sprintf("Watcher backlog overflow (%d pending)", evStats.PendingWatcherCount),
			Detail:     fmt.Sprintf("%d watcher events pending for %s (>%d items and >30m).", evStats.PendingWatcherCount, formatCompactAge(oldestPendingAge), obs4BacklogCountMin),
			Actionable: "view_ops",
		})
	}

	report.BreachCount = len(report.Breaches)
	report.Healthy = report.BreachCount == 0
	if report.Healthy {
		report.SummaryLine = "Pipeline healthy"
	} else {
		var parts []string
		limit := len(report.Breaches)
		if limit > 3 {
			limit = 3
		}
		for i := 0; i < limit; i++ {
			b := report.Breaches[i]
			if b.Target != "" {
				parts = append(parts, fmt.Sprintf("%s (%s)", b.Code, b.Target))
			} else {
				parts = append(parts, b.Code)
			}
		}
		extra := ""
		if len(report.Breaches) > limit {
			extra = fmt.Sprintf(" +%d more", len(report.Breaches)-limit)
		}
		report.SummaryLine = fmt.Sprintf("%d pipeline issue(s): %s%s", report.BreachCount, strings.Join(parts, ", "), extra)
	}
	return report
}

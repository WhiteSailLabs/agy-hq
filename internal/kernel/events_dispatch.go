package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/channels"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

var (
	// ErrDeliveryRejected indicates confirmed non-delivery (no LS creds, dial refused, or explicit non-2xx).
	ErrDeliveryRejected = errors.New("delivery rejected")
	// ErrDeliveryAmbiguous indicates post-write timeout/EOF where LS may have already queued the message.
	ErrDeliveryAmbiguous = errors.New("delivery outcome ambiguous")
	// batchPrestageTimeout is overridable in package-internal tests to verify shared-budget exhaustion deterministically.
	batchPrestageTimeout = watcher.BatchPrestageTimeout
)

func isPreWriteDialError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return false
}

// DeliverMessageOptions controls gated pre-run compaction and LS delivery strategy for session wakeups.
type DeliverMessageOptions struct {
	CompactBeforeRun       bool
	CompactContextTokens   int64
	CompactMinPlannerSteps int
	DeliveryStrategy       string
	StrictDeliveryStrategy bool
	Timeout                time.Duration
}

// DeliverMessageToSession injects a user/system message into an existing Antigravity conversation
// (used for resumable follow-up timers, deferred human-approval continuations, and Front Desk alerts).
// It attempts LanguageServerService/SendUserCascadeMessage first when LS credentials are present,
// falling back to `agentapi send-message`.
func DeliverMessageToSession(vaultDir, sessionID, title, text string, dryRun bool) (string, error) {
	return DeliverMessageToSessionWithOptions(vaultDir, sessionID, title, text, dryRun, DeliverMessageOptions{})
}

// DeliverMessageToSessionWithOptions delivers a message to sessionID with optional gated
// Front Desk CompactThenContinue support over LanguageServerService/SendUserCascadeMessage.
// Non-LS fallbacks (such as `agentapi send-message`) always receive plain prompt text only.
func DeliverMessageToSessionWithOptions(vaultDir, sessionID, title, text string, dryRun bool, opts DeliverMessageOptions) (string, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return "", fmt.Errorf("sessionID is required")
	}
	if strings.TrimSpace(title) == "" {
		title = "[HQ] Automated Continuation"
	}

	var gate FrontDeskCompactionDecision
	if opts.CompactBeforeRun {
		gate = EvaluateFrontDeskCompactionGate(vaultDir, sessionID, opts.CompactContextTokens, opts.CompactMinPlannerSteps)
	}

	if dryRun {
		if opts.CompactBeforeRun {
			if gate.ShouldCompact {
				return fmt.Sprintf("[dry-run] send-message (compact+when_idle, %s) --title=%q %s", gate.Reason, title, sessionID), nil
			}
			return fmt.Sprintf("[dry-run] send-message (skip-compact=%s, when_idle) --title=%q %s", gate.Reason, title, sessionID), nil
		}
		if strategy := strings.TrimSpace(opts.DeliveryStrategy); strategy != "" {
			return fmt.Sprintf("[dry-run] send-message (strategy=%s) --title=%q %s", strategy, title, sessionID), nil
		}
		return fmt.Sprintf("[dry-run] send-message --title=%q %s", title, sessionID), nil
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if creds, ok := discoverLSCredentials(vaultDir); ok {
		lsOpts := sendCascadeMessageOptions{
			CompactFirst:           gate.ShouldCompact,
			DeliveryStrategy:       opts.DeliveryStrategy,
			StrictDeliveryStrategy: opts.StrictDeliveryStrategy,
		}
		if outcome, sendErr := sendUserCascadeMessageWithOptions(creds.BaseURL, creds.CSRFToken, sessionID, text, lsOpts, timeout); sendErr == nil {
			switch {
			case outcome.Compacted:
				return fmt.Sprintf("delivered via LanguageServerService (compact+when_idle, %s, %s)", gate.Reason, sessionID), nil
			case outcome.CompactRejectedFallback:
				return fmt.Sprintf("delivered via LanguageServerService (compact-fallback-plain, %s)", sessionID), nil
			case opts.CompactBeforeRun:
				return fmt.Sprintf("delivered via LanguageServerService (skip-compact=%s, %s)", gate.Reason, sessionID), nil
			case outcome.DeliveryStrategy != "":
				return fmt.Sprintf("delivered via LanguageServerService (strategy=%s, %s)", outcome.DeliveryStrategy, sessionID), nil
			default:
				return fmt.Sprintf("delivered via LanguageServerService (%s)", sessionID), nil
			}
		} else if opts.StrictDeliveryStrategy || !isAgentAPIFallbackAllowed(vaultDir) {
			return "", sendErr
		}
	} else if opts.StrictDeliveryStrategy {
		return "", fmt.Errorf("%w: Language Server credentials unavailable", ErrDeliveryRejected)
	} else if isoReason := LSEnvIsolationReason(vaultDir); isoReason != "" && !isAgentAPIFallbackAllowed(vaultDir) {
		return "", fmt.Errorf("DeliverMessageToSession: Language Server discovery isolated in sandboxed vault (%s); set HQ_ALLOW_LIVE_LS_DISCOVERY=1 to opt in", isoReason)
	}

	// Never send raw "/compact" text via agentapi fallback; always send plain prompt text only.
	cmd := exec.Command("agentapi", "send-message", "--title="+title, sessionID, text)
	configureSpawnCommand(cmd, vaultDir, "deliver-session:"+sessionID)
	outBytes, err := cmd.CombinedOutput()
	outStr := strings.TrimSpace(string(outBytes))
	if err != nil {
		return outStr, fmt.Errorf("agentapi send-message failed: %w (%s)", err, outStr)
	}
	if outStr == "" {
		if opts.CompactBeforeRun {
			outStr = fmt.Sprintf("delivered via agentapi (plain, %s)", sessionID)
		} else {
			outStr = fmt.Sprintf("delivered via agentapi (%s)", sessionID)
		}
	}
	return outStr, nil
}

// RemoveUnboundTaskBySlug removes any pre-registered active task matching slug that has not bound a ConversationID yet.
func RemoveUnboundTaskBySlug(vaultDir, slug string) {
	if slug == "" {
		return
	}
	_ = UpdateTasks(vaultDir, func(tasks []ActiveTask) ([]ActiveTask, bool, error) {
		kept := make([]ActiveTask, 0, len(tasks))
		changed := false
		for _, t := range tasks {
			if t.TaskSlug == slug && t.ConversationID == "" {
				changed = true
				continue
			}
			kept = append(kept, t)
		}
		return kept, changed, nil
	})
}

var reQuotaDeferral = regexp.MustCompile(`(?i)\b(?:quota|daily\s+spawn\s+budget|token\s+budget|budget\s+(?:exhausted|reached|exceeded)|circuit\s+breaker|too\s+many\s+requests|rate[\s_-]+limit(?:ed|s)?)\b`)

func isQuotaDeferralMessage(msg string) bool {
	if isQuotaExhaustedError(msg) {
		return true
	}
	return reQuotaDeferral.MatchString(scrubWorkspaceErrPaths(msg))
}

func isQuotaDeferralError(err error) bool {
	if err == nil {
		return false
	}
	return isQuotaDeferralMessage(err.Error())
}

func batchHeadEvent(batch events.LeasedBatch) events.Event {
	if len(batch.Events) > 0 {
		return batch.Events[0]
	}
	return events.Event{ID: batch.LeaseID, Source: "event"}
}

func batchActionLabel(batch events.LeasedBatch) string {
	head := batchHeadEvent(batch)
	if head.Metadata != nil {
		if lbl := strings.TrimSpace(head.Metadata["action_label"]); lbl != "" {
			if len(batch.Events) > 1 {
				return fmt.Sprintf("%s (+%d batched)", lbl, len(batch.Events)-1)
			}
			return lbl
		}
	}
	if batch.SessionID != "" {
		return fmt.Sprintf("%s -> session:%s", head.Source, batch.SessionID)
	}
	if batch.Skill != "" {
		return fmt.Sprintf("%s -> /%s", head.Source, batch.Skill)
	}
	return fmt.Sprintf("event:%s (%s)", head.ID, head.Source)
}

func batchTriggerName(batch events.LeasedBatch) string {
	head := batchHeadEvent(batch)
	if head.Metadata != nil {
		if trig := strings.TrimSpace(head.Metadata["trigger"]); trig != "" {
			return trig
		}
	}
	return fmt.Sprintf("event:%s:%s", head.Source, head.ID)
}

func headMetaVal(ev events.Event, key string) string {
	if ev.Metadata == nil {
		return ""
	}
	return strings.TrimSpace(ev.Metadata[key])
}

// RegisteredDreamPrestage allows cmd/hq to wire in-process Dream Packet staging
// (vault.StageDreamPacket + obs reconcile + RSI mining) without import cycles (RFC-0033 §3.4.1).
var RegisteredDreamPrestage func(vaultDir, eventID string, now time.Time) (packetDir string, err error)

// RegisteredWatchPrestage stages bounded thread payloads (and lazy low-sensitivity freebusy
// snapshots) into `<vault>/private/watch_stage/` inside the unsandboxed daemon before spawning
// a quarantined inbox-triage worker (RFC-0036 §3.3.1). Swappable in unit/E2E tests.
var RegisteredWatchPrestage = watcher.PrestageBatch

func watcherConnAcctFromEvent(ev events.Event) (string, string) {
	rest := strings.TrimPrefix(ev.Source, "connector:")
	cPart, aPart, hasColon := strings.Cut(rest, ":")
	connID := strings.TrimSpace(cPart)
	acct := "default"
	if hasColon && strings.TrimSpace(aPart) != "" {
		acct = strings.TrimSpace(aPart)
	}
	if ev.Metadata != nil {
		if c := strings.TrimSpace(ev.Metadata["connector"]); c != "" {
			connID = c
		}
		if a := strings.TrimSpace(ev.Metadata["account"]); a != "" {
			acct = a
		}
	}
	return connID, acct
}

func isWatcherOrTriageEvent(ev events.Event) bool {
	if events.IsDraftEvent(ev) {
		return false
	}
	if strings.HasPrefix(ev.Source, "connector:") || strings.HasPrefix(ev.ScopeKey, "watch:") {
		return true
	}
	if ev.Metadata != nil {
		if ev.Metadata["requires_ack"] == "1" {
			return true
		}
		if strings.EqualFold(strings.TrimSpace(ev.Metadata["authz_profile"]), "background_read_only") {
			return true
		}
	}
	return false
}

func isSleepConsolidateScopeKey(scopeKey string) bool {
	s := strings.ToLower(strings.TrimSpace(scopeKey))
	return s == "gatekeeper:sleep-consolidate" || s == "gatekeeper:core/sleep-consolidate"
}

func isSleepConsolidateEvent(ev events.Event) bool {
	if isSleepConsolidateScopeKey(ev.ScopeKey) {
		return true
	}
	if strings.EqualFold(extension.BareCoreScheduleID(headMetaVal(ev, "schedule_id")), "sleep-consolidate") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(ev.Skill), "sleep-consolidate")
}

func isUnifiedBatchTriage(batch events.LeasedBatch) bool {
	scope := strings.ToLower(strings.TrimSpace(batch.ScopeKey))
	if strings.HasPrefix(scope, "research:") || strings.HasPrefix(scope, "draft:") || events.IsDraftEvent(batchHeadEvent(batch)) {
		return false
	}
	if scope == "watch:triage" {
		return true
	}
	for _, ev := range batch.Events {
		if strings.EqualFold(headMetaVal(ev, "authz_profile"), "background_read_only") {
			return true
		}
	}
	return false
}

type watcherAcctGroup struct {
	conn        string
	acct        string
	threadCount int
	errCode     string
}

func groupWatcherBatchAccounts(evs []events.Event, missingErrCodes map[string]string, fallbackCode string) []watcherAcctGroup {
	type acctAccum struct {
		conn    string
		acct    string
		threads map[string]bool
		errCode string
	}
	byKey := make(map[string]*acctAccum)
	var keys []string
	for _, ev := range evs {
		c, a := watcherConnAcctFromEvent(ev)
		if c == "" {
			continue
		}
		k := strings.ToLower(c) + ":" + strings.ToLower(a)
		acc := byKey[k]
		if acc == nil {
			acc = &acctAccum{conn: c, acct: a, threads: make(map[string]bool)}
			byKey[k] = acc
			keys = append(keys, k)
		}
		tk := headMetaVal(ev, "thread_key")
		refKey := ""
		if tk != "" {
			refKey = events.FormatThreadRef(c, a, tk)
			acc.threads[refKey] = true
		} else {
			acc.threads[ev.ID] = true
		}
		if acc.errCode == "" && len(missingErrCodes) > 0 {
			if refKey != "" && missingErrCodes[refKey] != "" {
				acc.errCode = missingErrCodes[refKey]
			} else if tk != "" && missingErrCodes[tk] != "" {
				acc.errCode = missingErrCodes[tk]
			}
		}
	}
	sort.Strings(keys)
	out := make([]watcherAcctGroup, 0, len(keys))
	for _, k := range keys {
		acc := byKey[k]
		code := acc.errCode
		if code == "" {
			code = fallbackCode
		}
		out = append(out, watcherAcctGroup{
			conn:        acc.conn,
			acct:        acc.acct,
			threadCount: len(acc.threads),
			errCode:     code,
		})
	}
	return out
}

func resolveWatcherEffectiveModel(vaultDir string, batch events.LeasedBatch) string {
	effTier := "quick"
	if len(batch.Events) >= 4 {
		effTier = "routine"
	} else {
		for _, bev := range batch.Events {
			if bev.Metadata != nil && bev.Metadata["tier"] == "routine" {
				effTier = "routine"
				break
			}
		}
	}
	return routing.Resolve(vaultDir, routing.Request{
		Prompt:       batch.Prompt,
		ExplicitTier: effTier,
	}).ModelID
}

func findTaskBySlug(vaultDir, slug string) (ActiveTask, bool) {
	if existingTasks, lErr := ListTasks(vaultDir); lErr == nil {
		for _, et := range existingTasks {
			if et.TaskSlug == slug {
				return et, true
			}
		}
	}
	return ActiveTask{}, false
}

func runInProcessDreamPrestage(vaultDir string, batch events.LeasedBatch, now time.Time, dryRun bool) (status, packetDir, errMsg string) {
	head := batchHeadEvent(batch)
	if head.Source != "gatekeeper" {
		return "", "", ""
	}
	schedID := headMetaVal(head, "schedule_id")
	if !strings.EqualFold(schedID, "sleep-consolidate") && !strings.EqualFold(strings.TrimSpace(head.Skill), "sleep-consolidate") {
		return "", "", ""
	}
	if prevStatus := headMetaVal(head, "packet_status"); prevStatus != "" {
		return prevStatus, headMetaVal(head, "packet_dir"), headMetaVal(head, "packet_error")
	}
	if dryRun {
		return "staged", "[dry-run]", ""
	}
	if RegisteredDreamPrestage == nil {
		return "", "", ""
	}
	pktDir, err := RegisteredDreamPrestage(vaultDir, head.ID, now)
	if err != nil || strings.TrimSpace(pktDir) == "" {
		reason := "empty packetDir"
		if err != nil {
			reason = strings.TrimSpace(err.Error())
		}
		if len(reason) > 180 {
			reason = reason[:177] + "..."
		}
		_ = events.RecordEventMetadata(vaultDir, batch.EventIDs(), map[string]string{
			"packet_status": "unavailable",
			"packet_dir":    "",
			"packet_error":  reason,
		}, now)
		_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
			Tier:        outbox.TierBriefRollup,
			SourceSkill: "sleep-consolidate",
			Scope:       batch.ScopeKey,
			IncidentKey: head.ID,
			Title:       "Dream Packet pre-stage unavailable: worker running degraded",
			Summary:     fmt.Sprintf("In-process dream staging failed for %s (%s). Worker spawned with journals-only fallback.", head.ID, reason),
		}, now)
		return "unavailable", "", reason
	}
	_ = events.RecordEventMetadata(vaultDir, batch.EventIDs(), map[string]string{
		"packet_status": "staged",
		"packet_dir":    pktDir,
		"packet_error":  "",
	}, now)
	return "staged", pktDir, ""
}

func emitDroppedEventAlerts(vaultDir string, dropped []events.Event, now time.Time) {
	dropped = watcher.RecordPoisonedDrops(vaultDir, dropped, now)
	for _, d := range dropped {
		if events.IsDraftEvent(d) {
			// RFC-0042 §3.2 & RFC-0045 §3.2: draft failures never emit noisy LATER drop alerts.
			continue
		}
		skillName := d.Skill
		if skillName == "" {
			skillName = d.Source
		}
		_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
			Tier:        outbox.TierBriefRollup,
			SourceSkill: skillName,
			Scope:       d.ScopeKey,
			IncidentKey: d.ID,
			Title:       fmt.Sprintf("Background event dropped after %d failed attempts: %s", d.AttemptCount, d.Title),
			Summary:     fmt.Sprintf("Event %s (source=%s, scope=%s) exhausted retry budget. Last error: %s", d.ID, d.Source, d.ScopeKey, d.LastError),
		}, now)
	}
}

// HasMaterialDispatchActions returns true when at least one returned dispatch action represents
// an actual delivery or spawn rather than a "(deferred: ...)" hold, avoiding idle console sync thrash.
func HasMaterialDispatchActions(actions []string) bool {
	for _, a := range actions {
		if !strings.Contains(a, " (deferred: ") {
			return true
		}
	}
	return false
}

// DispatchPendingEvents leases ready event batches from local/memory/events.json (enforcing
// single-active-worker per ScopeKey and crash-lease expiry reaping) and dispatches them either
// by waking the target SessionID or spawning a fresh background worker.
func DispatchPendingEvents(vaultDir string, now time.Time, dryRun bool) ([]string, error) {
	if now.IsZero() {
		now = time.Now()
	}
	batches, dropped, reaped, err := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil {
		return nil, err
	}
	// RFC-0033 NI-6: fence every reaped background [Auto] conversation strictly BEFORE spawning replacements.
	// RFC-0036: reap completed-acked watcher leases' unreferenced staged threads without fencing completed workers.
	if !dryRun {
		leaseKeyForReap := func(r events.ReapedLease) string {
			if k := strings.TrimSpace(r.LeaseID); k != "" {
				return k
			}
			if k := strings.TrimSpace(r.ConvID); k != "" {
				return k
			}
			return r.EventID
		}
		// Pre-scan so a partial-ack failed/timed-out batch never emits BOTH worker_ok=1 and worker_error=1.
		leaseHadFailure := make(map[string]bool)
		for _, r := range reaped {
			if !r.CompletedAcked {
				leaseHadFailure[leaseKeyForReap(r)] = true
			}
		}

		var completedAckedRefs []watcher.ThreadRef
		seenReapOutcome := make(map[string]bool)
		for _, r := range reaped {
			leaseKey := leaseKeyForReap(r)
			if r.CompletedAcked {
				if r.Connector != "" && r.ThreadKey != "" {
					completedAckedRefs = append(completedAckedRefs, watcher.ThreadRef{
						Connector: r.Connector,
						Account:   r.Account,
						ThreadKey: r.ThreadKey,
					})
				}
				if !leaseHadFailure[leaseKey] && (strings.HasPrefix(r.ScopeKey, "watch:") || r.Connector != "") {
					if !seenReapOutcome["acked:"+leaseKey] {
						seenReapOutcome["acked:"+leaseKey] = true
						metrics.Count(vaultDir, "proactive.funnel.worker_ok", 1, metrics.Attr("source", "reap_acked"))
					}
				}
				continue
			}
			if strings.TrimSpace(r.ConvID) != "" {
				_ = FenceAutoAttempt(vaultDir, r.ConvID, r.Reason, now)
			}
			if !seenReapOutcome["reap:"+leaseKey] {
				seenReapOutcome["reap:"+leaseKey] = true
				if strings.HasPrefix(r.ScopeKey, "watch:") || r.Connector != "" {
					reasonAttr := strings.TrimSpace(r.Reason)
					if reasonAttr == "" {
						reasonAttr = "lease_expired"
					}
					metrics.Count(vaultDir, "proactive.funnel.worker_error", 1, metrics.Attr("source", "reap"), metrics.Attr("reason", reasonAttr))
				} else if isSleepConsolidateScopeKey(r.ScopeKey) {
					RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "worker "+strings.TrimSpace(r.Reason), now)
				}
			}
		}
		if len(completedAckedRefs) > 0 {
			watcher.CleanupUnreferencedStagedThreads(vaultDir, completedAckedRefs)
		}
	}
	emitDroppedEventAlerts(vaultDir, dropped, now)

	// RFC-0036 P2-2: dispatch non-connector batches first so timers/channel_inbound/continuations
	// are never delayed behind synchronous connector pre-staging I/O.
	if len(batches) > 1 {
		nonConn := make([]events.LeasedBatch, 0, len(batches))
		connOnly := make([]events.LeasedBatch, 0, len(batches))
		for _, b := range batches {
			if strings.HasPrefix(batchHeadEvent(b).Source, "connector:") {
				connOnly = append(connOnly, b)
			} else {
				nonConn = append(nonConn, b)
			}
		}
		batches = append(nonConn, connOnly...)
	}

	var prestageDeadline time.Time
	var actions []string
	for _, batch := range batches {
		label := batchActionLabel(batch)
		ids := batch.EventIDs()
		head := batchHeadEvent(batch)

		if batch.SessionID == "" && head.Source == "channel_inbound" {
			if fd, ok := GetFrontDesk(vaultDir); ok && strings.TrimSpace(fd.ConversationID) != "" {
				batch.SessionID = strings.TrimSpace(fd.ConversationID)
			}
		}

		if batch.SessionID != "" {
			var delivOpts DeliverMessageOptions
			if head.Source == "gatekeeper" && headMetaVal(head, "schedule_mode") == "front_desk_cron" {
				delivOpts.DeliveryStrategy = LSDeliveryStrategyWhenIdle
				if headMetaVal(head, "compact_before_run") == "1" {
					delivOpts.CompactBeforeRun = true
					if v, pErr := strconv.ParseInt(headMetaVal(head, "compact_context_tokens"), 10, 64); pErr == nil && v > 0 {
						delivOpts.CompactContextTokens = v
					}
					if v, pErr := strconv.Atoi(headMetaVal(head, "compact_min_planner_steps")); pErr == nil && v > 0 {
						delivOpts.CompactMinPlannerSteps = v
					}
				}
			} else if head.Source == "timer" {
				if fd, ok := GetFrontDesk(vaultDir); ok && strings.EqualFold(strings.TrimSpace(fd.ConversationID), strings.TrimSpace(batch.SessionID)) {
					delivOpts.DeliveryStrategy = LSDeliveryStrategyWhenIdle
				}
			}
			out, delivErr := DeliverMessageToSessionWithOptions(vaultDir, batch.SessionID, batch.Title, batch.Prompt, dryRun, delivOpts)
			if delivErr != nil {
				if headMetaVal(head, "schedule_mode") == "front_desk_cron" && headMetaVal(head, "scheduled_tick") != "1" {
					// Fall back to an isolated [Auto] spawn only for explicit manual fires when direct Front Desk delivery failed.
					batch.SessionID = ""
				} else {
					newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, delivErr.Error(), false, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					actions = append(actions, fmt.Sprintf("%s (deferred: %v)", label, delivErr))
					continue
				}
			} else {
				// Once DeliverMessageToSession succeeds (HTTP 2xx from LanguageServerService or exit 0
				// from agentapi send-message), the continuation is queued in the session's input stream;
				// complete the event batch immediately so subsequent follow-ups/approvals are not blocked
				// and the message is never duplicate-sent after lease expiry.
				_, _ = events.CompleteIDs(vaultDir, ids, now)
				actions = append(actions, fmt.Sprintf("%s (%s)", label, out))
				continue
			}
		}

		trigger := batchTriggerName(batch)
		autoSlug := "auto-" + slugify(batch.ScopeKey+"-"+head.ID)
		nowStr := now.UTC().Format(time.RFC3339)

		effectiveModel := batch.Model
		if strings.HasPrefix(head.Source, "connector:") {
			effectiveModel = resolveWatcherEffectiveModel(vaultDir, batch)
		}

		isOwnerDraft := events.IsOwnerInitiatedDraftEvent(head)
		isAutoDraft := events.IsAutoDraftEvent(head)

		if !dryRun {
			qState := LoadQuota(vaultDir)
			if isOwnerDraft {
				if qState.CircuitOpen && !isDailySpawnCapReason(qState.CircuitReason) {
					reason := qState.CircuitReason
					newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, "quota circuit breaker is OPEN: "+reason, true, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					actions = append(actions, fmt.Sprintf("%s (deferred: quota circuit breaker is OPEN: %s)", label, reason))
					continue
				}
				maxDraft := proactive.LoadConfig(vaultDir).MaxDailyDraftSpawns
				if maxDraft > 0 && qState.DraftSpawnsToday >= maxDraft {
					reason := fmt.Sprintf("daily draft spawn cap reached (%d/%d)", qState.DraftSpawnsToday, maxDraft)
					newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, reason, true, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					actions = append(actions, fmt.Sprintf("%s (deferred: %s)", label, reason))
					continue
				}
			} else if isAutoDraft {
				pCfg := proactive.LoadConfig(vaultDir)
				autoUsed := qState.EffectiveAutoSpawns()
				passiveLimit := qState.MaxDailySpawns - proactive.AutoDraftPassiveReserve
				if passiveLimit < 0 {
					passiveLimit = 0
				}
				skipReason := ""
				switch {
				case qState.CircuitOpen:
					skipReason = "quota circuit breaker is OPEN: " + qState.CircuitReason
				case !pCfg.AutoDraftEnabled || pCfg.MaxDailyAutoDraftSpawns <= 0:
					skipReason = "auto-draft disabled by config"
				case qState.AutoDraftSpawnsToday >= pCfg.MaxDailyAutoDraftSpawns:
					skipReason = fmt.Sprintf("daily auto-draft cap reached (%d/%d)", qState.AutoDraftSpawnsToday, pCfg.MaxDailyAutoDraftSpawns)
				case qState.MaxDailySpawns > 0 && autoUsed >= passiveLimit:
					skipReason = fmt.Sprintf("passive spawn headroom reserve reached (%d/%d, reserve %d)", autoUsed, qState.MaxDailySpawns, proactive.AutoDraftPassiveReserve)
				}
				if skipReason != "" {
					// RFC-0045 §3.3: archive cleanly as StatusDone (quota_skipped) rather than 30s spin-deferring.
					_, _ = events.CompleteIDsWithOutcome(vaultDir, ids, "quota_skipped", now)
					metrics.Count(vaultDir, "proactive.funnel.auto_draft_quota_skipped", 1)
					actions = append(actions, fmt.Sprintf("%s (deferred: auto-draft skipped: %s)", label, skipReason))
					continue
				}
			} else {
				autoUsed := qState.EffectiveAutoSpawns()
				if qState.CircuitOpen || (qState.MaxDailySpawns > 0 && autoUsed >= qState.MaxDailySpawns) {
					reason := qState.CircuitReason
					if reason == "" {
						reason = fmt.Sprintf("daily spawn budget exhausted (%d/%d)", autoUsed, qState.MaxDailySpawns)
					}
					newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, "quota circuit breaker is OPEN: "+reason, true, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					actions = append(actions, fmt.Sprintf("%s (deferred: quota circuit breaker is OPEN: %s)", label, reason))
					continue
				}
			}
		}

		var prevTask ActiveTask
		hadPrev := false
		if !dryRun && head.Source != "channel_inbound" {
			prevTask, hadPrev = findTaskBySlug(vaultDir, autoSlug)
		}

		if !dryRun && head.Source == "channel_inbound" {
			// Clear .vacated BEFORE SpawnTask so SessionStart during Turn 1 immediately activates [HQ] Front Desk Coordinator!
			_ = os.Remove(filepath.Join(vaultDir, "memory", ".vacated"))
			if strings.TrimSpace(effectiveModel) == "" {
				effectiveModel = routing.Resolve(vaultDir, routing.Request{ExplicitTier: "routine"}).ModelID
			}
		}

		// RFC-0033 NI-6 (fail-closed pre-spawn fence): ensure every previously reaped attempt
		// across all batch events and any prior/superseded task conversations for this auto slug
		// are fenced BEFORE spawning a replacement.
		if !dryRun && head.Source != "channel_inbound" {
			seenVerify := make(map[string]bool)
			var toVerify []string
			addVerify := func(cid string) {
				cid = strings.TrimSpace(cid)
				if cid == "" || seenVerify[strings.ToLower(cid)] {
					return
				}
				seenVerify[strings.ToLower(cid)] = true
				toVerify = append(toVerify, cid)
			}
			for _, ev := range batch.Events {
				if rawReaped := headMetaVal(ev, "reaped_conv_ids"); rawReaped != "" {
					for _, part := range strings.Split(rawReaped, ",") {
						addVerify(part)
					}
				}
			}
			if hadPrev {
				addVerify(prevTask.ConversationID)
				for _, sup := range prevTask.SupersededConversationIDs {
					addVerify(sup)
				}
			}
			fenceReason := headMetaVal(head, "last_fence_reason")
			if fenceReason == "" {
				fenceReason = "superseded_by_retry"
			}
			var fenceFail error
			for _, oldCID := range toVerify {
				if _, already := IsConversationFenced(vaultDir, oldCID); already {
					continue
				}
				if fErr := FenceAutoAttempt(vaultDir, oldCID, fenceReason, now); fErr != nil {
					fenceFail = fErr
					break
				}
			}
			if fenceFail != nil {
				newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, "NI-6 pre-spawn fence failed: "+fenceFail.Error(), false, now)
				emitDroppedEventAlerts(vaultDir, newlyDropped, now)
				actions = append(actions, fmt.Sprintf("%s (deferred: pre-spawn fence failed: %v)", label, fenceFail))
				continue
			}
		}

		// RFC-0036: In-process watcher daemon pre-staging runs strictly BEFORE RegisterTask
		// under one shared BatchPrestageTimeout (15s) budget across all connector batches per call.
		watchStagePromptNote := ""
		if strings.HasPrefix(head.Source, "connector:") && RegisteredWatchPrestage != nil {
			if dryRun {
				watchStagePromptNote = "\n\nWatch Stage: staged ([dry-run]; run canonical `hq watch read` — never request BypassSandbox)."
			} else {
				if prestageDeadline.IsZero() {
					prestageDeadline = time.Now().Add(batchPrestageTimeout)
				}
				if !time.Now().Before(prestageDeadline) {
					newlyDropped, _ := events.DeferBatchWithDelay(vaultDir, ids, "watch pre-stage shared timeout budget exhausted", watcher.OutageDeferDelay, false, watcher.OutageDeferredMaxAge, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					actions = append(actions, fmt.Sprintf("%s (deferred: watch pre-stage budget exhausted)", label))
					continue
				}
				stageCtx, stageCancel := context.WithDeadline(context.Background(), prestageDeadline)
				rep := RegisteredWatchPrestage(stageCtx, vaultDir, batch, now)
				stageCancel()

				stageMeta := map[string]string{
					"watch_stage_status":     string(rep.Status),
					"watch_stage_at":         rep.StagedAt,
					"watch_stage_missing":    strings.Join(rep.MissingThreads, ","),
					"watch_stage_error":      rep.ErrorSummary,
					"watch_stage_error_code": rep.ErrorCode,
				}
				_ = events.RecordEventMetadata(vaultDir, ids, stageMeta, now)

				bridgeActive := watcher.ShouldBoundTaintedLiveFallback(vaultDir)

				switch rep.Status {
				case watcher.PrestageStatusStaged:
					watchStagePromptNote = fmt.Sprintf("\n\nWatch Stage: %d/%d thread(s) pre-staged for offline hq watch read; never request BypassSandbox.", rep.StagedThreads, rep.TotalThreads)

				case watcher.PrestageStatusPartial:
					missingSet := make(map[string]bool, len(rep.MissingThreads))
					for _, m := range rep.MissingThreads {
						missingSet[m] = true
					}
					releaseRules := make(map[string]events.SplitReleaseRule)
					for _, ev := range batch.Events {
						tk := headMetaVal(ev, "thread_key")
						evConn, evAcct := watcherConnAcctFromEvent(ev)
						refKey := ""
						if evConn != "" && tk != "" {
							refKey = events.FormatThreadRef(evConn, evAcct, tk)
						}
						matchedKey := ""
						if refKey != "" && missingSet[refKey] {
							matchedKey = refKey
						} else if tk != "" && missingSet[tk] {
							matchedKey = tk
						}
						if matchedKey == "" {
							continue
						}
						code := rep.MissingErrorCodes[matchedKey]
						if code == "" && refKey != "" {
							code = rep.MissingErrorCodes[refKey]
						}
						if code == "" && tk != "" {
							code = rep.MissingErrorCodes[tk]
						}
						if code == "" {
							code = rep.ErrorCode
						}
						switch {
						case code == "desktop_deferred":
							releaseRules[ev.ID] = events.SplitReleaseRule{
								Reason:       "desktop credential scope unavailable: " + rep.ErrorSummary,
								Delay:        watcher.DesktopDeferDelay,
								CountAttempt: false,
								MaxAge:       watcher.DesktopDeferredMaxAge,
								MaxAgeReason: "desktop credential scope unavailable for >7d",
							}
						case watcher.IsConnectorWideStageErrorCode(code):
							releaseRules[ev.ID] = events.SplitReleaseRule{
								Reason:       fmt.Sprintf("watch pre-stage %s: %s", code, rep.ErrorSummary),
								Delay:        watcher.OutageDeferDelay,
								CountAttempt: false,
								MaxAge:       watcher.OutageDeferredMaxAge,
								MaxAgeReason: fmt.Sprintf("watch pre-stage %s unavailable for >7d", code),
							}
						default:
							releaseRules[ev.ID] = events.SplitReleaseRule{
								Reason:       fmt.Sprintf("watch pre-stage permanent: %s", rep.ErrorSummary),
								CountAttempt: true,
							}
						}
					}
					keptBatch, splitDropped, splitErr := events.SplitLeasedBatch(vaultDir, batch, releaseRules, now)
					emitDroppedEventAlerts(vaultDir, splitDropped, now)
					if splitErr != nil || len(keptBatch.Events) == 0 {
						newlyDropped, _ := events.DeferBatchWithDelay(vaultDir, ids, fmt.Sprintf("watch pre-stage partial split failed: %v", splitErr), watcher.OutageDeferDelay, false, watcher.OutageDeferredMaxAge, now)
						emitDroppedEventAlerts(vaultDir, newlyDropped, now)
						actions = append(actions, fmt.Sprintf("%s (deferred: watch pre-stage partial split failed)", label))
						continue
					}
					batch = keptBatch
					ids = batch.EventIDs()
					head = batchHeadEvent(batch)
					label = batchActionLabel(batch)
					trigger = batchTriggerName(batch)
					newSlug := "auto-" + slugify(batch.ScopeKey+"-"+head.ID)
					if newSlug != autoSlug {
						autoSlug = newSlug
						prevTask, hadPrev = findTaskBySlug(vaultDir, autoSlug)
					}
					effectiveModel = resolveWatcherEffectiveModel(vaultDir, batch)
					watchStagePromptNote = fmt.Sprintf("\n\nWatch Stage: %d/%d thread(s) pre-staged for offline hq watch read (%d missing thread(s) deferred for retry); never request BypassSandbox.", rep.StagedThreads, rep.TotalThreads, len(rep.MissingThreads))

				case watcher.PrestageStatusDesktopDeferred:
					reason := "desktop credential scope unavailable"
					if rep.ErrorSummary != "" {
						reason = "desktop credential scope unavailable: " + rep.ErrorSummary
					}
					newlyDropped, _ := events.DeferBatchWithDelay(vaultDir, ids, reason, watcher.DesktopDeferDelay, false, watcher.DesktopDeferredMaxAge, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					if watcher.IsDesktopLSReachable(vaultDir) {
						for _, grp := range groupWatcherBatchAccounts(batch.Events, rep.MissingErrorCodes, "desktop_deferred") {
							_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
								Tier:        outbox.TierBriefRollup,
								SourceSkill: "inbox-triage",
								Scope:       fmt.Sprintf("watch:%s:%s", grp.conn, grp.acct),
								IncidentKey: fmt.Sprintf("watch:%s:%s:desktop_deferred", grp.conn, grp.acct),
								Title:       fmt.Sprintf("Watcher pre-stage waiting for Desktop scope (%s:%s)", grp.conn, grp.acct),
								Summary:     fmt.Sprintf("Deferred %d thread(s) on %s:%s because desktop credential scope is unavailable while Desktop LS is reachable. Items will retry automatically without poisoning (7d cap).", grp.threadCount, grp.conn, grp.acct),
							}, now)
						}
					}
					actions = append(actions, fmt.Sprintf("%s (deferred: desktop_deferred)", label))
					continue

				case watcher.PrestageStatusUnavailable:
					code := rep.ErrorCode
					if code == "" {
						code = "transient"
					}
					if bridgeActive {
						reason := fmt.Sprintf("watch pre-stage %s: %s", code, rep.ErrorSummary)
						if rep.PermanentOnly {
							newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, reason, false, now)
							emitDroppedEventAlerts(vaultDir, newlyDropped, now)
						} else {
							newlyDropped, _ := events.DeferBatchWithDelay(vaultDir, ids, reason, watcher.OutageDeferDelay, false, watcher.OutageDeferredMaxAge, now)
							emitDroppedEventAlerts(vaultDir, newlyDropped, now)
							for _, grp := range groupWatcherBatchAccounts(batch.Events, rep.MissingErrorCodes, code) {
								_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
									Tier:        outbox.TierBriefRollup,
									SourceSkill: "inbox-triage",
									Scope:       fmt.Sprintf("watch:%s:%s", grp.conn, grp.acct),
									IncidentKey: fmt.Sprintf("watch:%s:%s:prestage_%s", grp.conn, grp.acct, grp.errCode),
									Title:       fmt.Sprintf("Watcher pre-stage deferred (%s:%s · %s)", grp.conn, grp.acct, grp.errCode),
									Summary:     fmt.Sprintf("Deferred %d thread(s) on %s:%s without spawning or poisoning (%s).", grp.threadCount, grp.conn, grp.acct, rep.ErrorSummary),
								}, now)
							}
						}
						actions = append(actions, fmt.Sprintf("%s (deferred: watch pre-stage unavailable: %s)", label, code))
						continue
					}
					watchStagePromptNote = fmt.Sprintf("\n\nWatch Stage: unavailable (%s); falling back to live hq watch read; never request BypassSandbox.", code)
				}
			}
		}

		// RFC-0041 B4: Build Zone B/C strictly AFTER PrestageStatusPartial finalizes batch
		// and strictly BEFORE SpawnTaskWithOptions; stamp open_card_ids on BOTH disk and in-memory
		// batch.Events so OnCascadeCreated and SessionStart observe identical OpenCardIDs.
		var spawnPrompt string
		if isUnifiedBatchTriage(batch) {
			zoneB, zoneC, openCardIDs := BuildBatchTriagePrompt(vaultDir, batch, now)
			if len(openCardIDs) > 0 || RegisteredNeedsMeIndexProvider != nil {
				joinedCards := strings.Join(openCardIDs, ",")
				if !dryRun {
					_ = events.RecordEventMetadata(vaultDir, ids, map[string]string{
						"open_card_ids": joinedCards,
					}, now)
				}
				for i := range batch.Events {
					if batch.Events[i].Metadata == nil {
						batch.Events[i].Metadata = make(map[string]string)
					}
					batch.Events[i].Metadata["open_card_ids"] = joinedCards
				}
				head = batchHeadEvent(batch)
			}
			spawnPrompt = zoneB + "\n\n" + zoneC + watchStagePromptNote
		} else {
			spawnPrompt = batch.Prompt + watchStagePromptNote
		}

		if !dryRun && head.Source != "channel_inbound" && !hadPrev {
			_ = RegisterTask(vaultDir, ActiveTask{
				TaskSlug:      autoSlug,
				Title:         batch.Title,
				Kind:          "auto",
				Scope:         batch.ScopeKey,
				Tier:          inferTierFromModel(effectiveModel),
				Model:         effectiveModel,
				EventIDs:      ids,
				CreatedAt:     nowStr,
				LastUpdatedAt: nowStr,
				Status:        "active",
			})
		}

		if head.Source == "gatekeeper" {
			preStatus, preDir, preErr := runInProcessDreamPrestage(vaultDir, batch, now, dryRun)
			switch preStatus {
			case "staged":
				spawnPrompt += fmt.Sprintf("\n\nDream Packet: staged (%s; run single unpiped `hq memory verify-transcript <id>` — never request BypassSandbox).", preDir)
			case "unavailable":
				spawnPrompt += fmt.Sprintf("\n\nPacket: unavailable (%s). Consolidate from journals and commit with `--verification=skipped`; never request BypassSandbox.", preErr)
			}
		}
		if head.AttemptCount > 0 {
			maxAtt := head.MaxAttempts
			if maxAtt <= 0 {
				maxAtt = events.DefaultMaxAttempts
			}
			fenceReason := headMetaVal(head, "last_fence_reason")
			if fenceReason == "" {
				fenceReason = "lease_expired"
			}
			spawnPrompt += fmt.Sprintf("\n\nAttempt %d of %d. The previous attempt was fenced: %s.", head.AttemptCount+1, maxAtt, fenceReason)
		}
		if batch.SpawnToken != "" && head.Source != "channel_inbound" {
			spawnPrompt = spawnPrompt + "\n\n[hq-spawn:" + batch.SpawnToken + "]"
		}

		bindSpawnedConv := func(cid string) {
			_ = RegisterTask(vaultDir, ActiveTask{
				TaskSlug:       autoSlug,
				Title:          batch.Title,
				Kind:           "auto",
				Scope:          batch.ScopeKey,
				Tier:           inferTierFromModel(effectiveModel),
				Model:          effectiveModel,
				EventIDs:       ids,
				ConversationID: cid,
				LastUpdatedAt:  time.Now().UTC().Format(time.RFC3339),
				Status:         "active",
			})
			_ = events.BindBatchConversation(vaultDir, ids, cid, now, 0)
			_, _, _ = authz.BindSessionFromEvents(context.Background(), vaultDir, cid, batch.Events)
			if apprPol, _, _ := approvals.LoadPolicy(vaultDir); apprPol.HostPresetBridge || apprPol.InteractiveGateMode == approvals.InteractiveGateNativeForceAsk {
				sp := authz.Resolve(vaultDir, cid, authz.ResolveHints{IsAutoWorker: true})
				_ = SyncConversationPermissionPreset(vaultDir, cid, sp.HostPreset)
			}
		}

		var linkedConvID string
		requireLS := headMetaVal(head, "require_ls") == "1"
		if !requireLS {
			for _, bev := range batch.Events {
				if headMetaVal(bev, "require_ls") == "1" {
					requireLS = true
					break
				}
			}
		}
		spawnOpts := SpawnTaskOptions{
			RequireLS:        requireLS,
			SkipAutoSpawnCap: isOwnerDraft,
			IsAutoDraft:      isAutoDraft,
		}
		if !dryRun && head.Source != "channel_inbound" {
			spawnOpts.OnCascadeCreated = func(cascadeID string) {
				cid := strings.TrimSpace(cascadeID)
				if cid == "" {
					return
				}
				linkedConvID = cid
				bindSpawnedConv(cid)
			}
		}

		out, spawnErr := SpawnTaskWithOptions(vaultDir, trigger, batch.Skill, batch.Title, spawnPrompt, effectiveModel, dryRun, spawnOpts)
		if spawnErr != nil {
			failedConvID := ""
			if !dryRun {
				failedConvID = ExtractUUID(out)
				if failedConvID != "" && (!hadPrev || prevTask.ConversationID != failedConvID) && !HasQueuedSidebarArchive(vaultDir, failedConvID) {
					_ = EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{
						ConversationID:  failedConvID,
						TaskSlug:        autoSlug,
						DesiredArchived: true,
						NextRetryAt:     now.Add(3 * time.Second).UTC().Format(time.RFC3339),
						LastError:       "spawn_step1_error",
					}, now)
				}
			}
			if !dryRun && head.Source != "channel_inbound" {
				// Record partially created convIDs into reaped_conv_ids BEFORE fencing so
				// HasAutoConversationInHistory recognizes failedConvID and NI-6 retries re-verify fail-closed.
				var failedToFence []string
				if linkedConvID != "" {
					failedToFence = append(failedToFence, linkedConvID)
				}
				if failedConvID != "" && !strings.EqualFold(failedConvID, linkedConvID) && (!hadPrev || !strings.EqualFold(prevTask.ConversationID, failedConvID)) {
					failedToFence = append(failedToFence, failedConvID)
				}
				if len(failedToFence) > 0 {
					_ = events.AppendReapedConvIDs(vaultDir, ids, failedToFence, now)
				}
				if linkedConvID != "" {
					_ = FenceAutoAttempt(vaultDir, linkedConvID, "spawn_step2_error", now)
				}
				if failedConvID != "" && !strings.EqualFold(failedConvID, linkedConvID) && (!hadPrev || !strings.EqualFold(prevTask.ConversationID, failedConvID)) {
					_ = FenceAutoAttempt(vaultDir, failedConvID, "spawn_step1_error", now)
				}
				if !hadPrev {
					if linkedConvID != "" {
						removeTaskBySlugAny(vaultDir, autoSlug)
					} else {
						RemoveUnboundTaskBySlug(vaultDir, autoSlug)
					}
				} else if linkedConvID != "" || failedConvID != "" {
					restoreAutoTaskAfterFailedSpawn(vaultDir, prevTask, linkedConvID, failedConvID)
				}
			}
			if isAutoDraft && isQuotaDeferralError(spawnErr) {
				_, _ = events.CompleteIDsWithOutcome(vaultDir, ids, "quota_skipped", now)
				metrics.Count(vaultDir, "proactive.funnel.auto_draft_quota_skipped", 1)
				actions = append(actions, fmt.Sprintf("%s (deferred: auto-draft skipped: %v)", label, spawnErr))
				continue
			}
			newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, spawnErr.Error(), isQuotaDeferralError(spawnErr), now)
			emitDroppedEventAlerts(vaultDir, newlyDropped, now)
			actions = append(actions, fmt.Sprintf("%s (deferred: %v)", label, spawnErr))
			continue
		}

		if dryRun {
			_, _ = events.CompleteIDs(vaultDir, ids, now)
		} else if uuid := ExtractUUID(out); uuid != "" {
			if head.Source == "channel_inbound" {
				_ = os.Remove(filepath.Join(vaultDir, "memory", ".vacated"))
				_ = SetFrontDesk(vaultDir, uuid, "")
				channels.BindVacantCorrelations(vaultDir, uuid, now)
				_, _ = events.CompleteIDs(vaultDir, ids, now)
				actions = append(actions, fmt.Sprintf("%s (bootstrapped Front Desk %s)", label, uuid))
				continue
			}
			if hadPrev && prevTask.ConversationID != "" && prevTask.ConversationID != uuid {
				if !prevTask.Pinned && !HasQueuedSidebarArchive(vaultDir, prevTask.ConversationID) {
					_ = EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{
						ConversationID:  prevTask.ConversationID,
						TaskSlug:        autoSlug,
						DesiredArchived: true,
						NextRetryAt:     now.Add(3 * time.Second).UTC().Format(time.RFC3339),
						LastError:       "superseded_by_retry",
					}, now)
				}
			}
			if linkedConvID != uuid {
				bindSpawnedConv(uuid)
			}
		}
		actions = append(actions, fmt.Sprintf("%s (%s)", label, out))
	}
	return actions, nil
}

// CompleteConversationEvents marks all leased events bound to convID as completed in local/memory/events_archive.jsonl
// (requeuing unacknowledged watcher events), and moves any completed `inbox_drop` files from `local/inbox/queued/` to `local/inbox/processed/`.
func CompleteConversationEvents(vaultDir, convID string, now time.Time) (int, error) {
	return CompleteConversationEventsWithError(vaultDir, convID, "", now)
}

// CompleteConversationEventsWithError finalizes all leased events bound to convID, emits OBS-2
// per-run worker_ok/worker_error counters for watcher/triage runs, and records sleep-consolidate
// worker errors without prematurely resetting ConsecutiveErrors on Stop (B7.6: success is strictly
// recorded on CommitDreamRunCAS).
func CompleteConversationEventsWithError(vaultDir, convID, errMsg string, now time.Time) (int, error) {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	completed, requeued, dropped, err := events.FinalizeByConversationWithError(vaultDir, convID, errMsg, now)
	if err != nil {
		return 0, err
	}
	emitDroppedEventAlerts(vaultDir, dropped, now)
	finalizeCompletedInboxFiles(vaultDir, completed, now)
	if len(completed) > 0 || len(dropped) > 0 {
		combined := make([]events.Event, 0, len(completed)+len(dropped))
		combined = append(combined, completed...)
		combined = append(combined, dropped...)
		watcher.CleanupUnreferencedStagedThreads(vaultDir, watcher.ThreadRefsFromEvents(combined))
	}

	hasWatcher := false
	watcherFailed := false
	hasSleepConsolidate := false
	for _, ev := range completed {
		if isWatcherOrTriageEvent(ev) {
			hasWatcher = true
		}
		if isSleepConsolidateEvent(ev) {
			hasSleepConsolidate = true
		}
	}
	for _, ev := range requeued {
		if isWatcherOrTriageEvent(ev) {
			hasWatcher = true
			watcherFailed = true
		}
		if isSleepConsolidateEvent(ev) {
			hasSleepConsolidate = true
		}
	}
	for _, ev := range dropped {
		if isWatcherOrTriageEvent(ev) {
			hasWatcher = true
			watcherFailed = true
		}
		if isSleepConsolidateEvent(ev) {
			hasSleepConsolidate = true
		}
	}

	trimmedErr := strings.TrimSpace(errMsg)
	if hasWatcher {
		if trimmedErr != "" || watcherFailed {
			metrics.Count(vaultDir, "proactive.funnel.worker_error", 1, metrics.Attr("source", "stop"))
		} else {
			metrics.Count(vaultDir, "proactive.funnel.worker_ok", 1, metrics.Attr("source", "stop"))
		}
	}
	// B7.6: Never call RecordGatekeeperWorkerOutcome(..., true, ...) on Stop for sleep-consolidate;
	// clean exit without CommitDreamRunCAS must not clear ConsecutiveErrors.
	if hasSleepConsolidate && trimmedErr != "" {
		RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, trimmedErr, now)
	}
	return len(completed), nil
}

func finalizeCompletedInboxFiles(vaultDir string, completed []events.Event, now time.Time) {
	if len(completed) == 0 {
		return
	}
	processedDir := filepath.Join(vaultDir, "inbox", "processed")
	datePrefix := now.UTC().Format("2006-01-02")
	for _, ev := range completed {
		if ev.Metadata == nil {
			continue
		}
		qPath := strings.TrimSpace(ev.Metadata["queued_path"])
		if qPath == "" {
			continue
		}
		if _, err := os.Stat(qPath); err != nil {
			continue
		}
		if err := os.MkdirAll(processedDir, 0o755); err != nil {
			continue
		}
		dst := filepath.Join(processedDir, fmt.Sprintf("%s_%s", datePrefix, filepath.Base(qPath)))
		_ = os.Rename(qPath, dst)
	}
}

func fileContentDigest16(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		if st, sErr := os.Stat(path); sErr == nil {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d", filepath.Base(path), st.Size(), st.ModTime().UnixNano())))
			return hex.EncodeToString(sum[:8])
		}
		return "unknown"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// EnqueueInboxFiles moves newly dropped files in local/inbox/ to local/inbox/queued/,
// scans local/inbox/queued/ for any stranded files lacking an active or recently completed
// event record, and enqueues them into the durable Event Inbox.
func EnqueueInboxFiles(vaultDir string, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	inboxDir := filepath.Join(vaultDir, "inbox")
	queuedDir := filepath.Join(inboxDir, "queued")

	if entries, err := os.ReadDir(inboxDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if mkErr := os.MkdirAll(queuedDir, 0o755); mkErr != nil {
				return mkErr
			}
			srcPath := filepath.Join(inboxDir, e.Name())
			dstPath := filepath.Join(queuedDir, e.Name())
			if renErr := os.Rename(srcPath, dstPath); renErr != nil {
				continue
			}
			enqueueQueuedInboxFile(vaultDir, dstPath, e.Name(), now)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// Reconcile any stranded files in local/inbox/queued/ that were orphaned prior to crash/circuit-open
	if qEntries, qErr := os.ReadDir(queuedDir); qErr == nil {
		for _, qe := range qEntries {
			if qe.IsDir() || strings.HasPrefix(qe.Name(), ".") {
				continue
			}
			qPath := filepath.Join(queuedDir, qe.Name())
			dedupKey := fmt.Sprintf("inbox_drop:%s:%s", qe.Name(), fileContentDigest16(qPath))
			if events.HasActiveOrCompletedDedup(vaultDir, dedupKey, now) {
				continue
			}
			enqueueQueuedInboxFile(vaultDir, qPath, qe.Name(), now)
		}
	}
	return nil
}

func enqueueQueuedInboxFile(vaultDir, dstPath, name string, now time.Time) {
	skill := ClassifyInboxFileForVault(vaultDir, name)
	title := fmt.Sprintf("[Auto] Inbox Drop: %s (/%s)", name, skill)
	prompt := fmt.Sprintf("A new file was dropped into the inbox and moved to %s. Activate the %s skill and process this file.", dstPath, skill)
	modelID := routing.Resolve(vaultDir, routing.Request{Prompt: prompt, ExplicitTier: "standard"}).ModelID
	dedupKey := fmt.Sprintf("inbox_drop:%s:%s", name, fileContentDigest16(dstPath))

	_, _, _ = events.Enqueue(vaultDir, events.Event{
		Source:   "inbox_drop",
		DedupKey: dedupKey,
		ScopeKey: fmt.Sprintf("inbox:%s:%s", skill, name),
		Skill:    skill,
		Model:    modelID,
		Title:    title,
		Prompt:   prompt,
		Metadata: map[string]string{
			"trigger":      "inbox-drop:" + name,
			"action_label": fmt.Sprintf("%s -> /%s", name, skill),
			"queued_path":  dstPath,
		},
	}, now)
}

func shouldSendInterruptToFrontDesk(it outbox.OutboxItem, consolePrimary bool) bool {
	if !consolePrimary {
		return true
	}
	if it.Critical && !it.Tainted {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(it.SourceSkill), "schedule") && !it.Tainted
}

func isOwnerIdleMoreThan(vaultDir string, threshold time.Duration, now time.Time) bool {
	raw, err := os.ReadFile(filepath.Join(vaultDir, "memory", "radar", "presence.json"))
	if err != nil {
		return false
	}
	var pres struct {
		LastHumanActivityAt string `json:"last_human_activity_at"`
	}
	if json.Unmarshal(raw, &pres) != nil || strings.TrimSpace(pres.LastHumanActivityAt) == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, strings.TrimSpace(pres.LastHumanActivityAt))
	if err != nil {
		return false
	}
	return now.Sub(ts) > threshold
}

// DispatchOutboxToFrontDesk executes RFC-0038's unified 2-pass interrupt dispatch:
// Pass 1 evaluates both leased and vacant pending interrupts once through corroboration + Stage C
// and records per-surface timestamps (Console, Mobile, Front Desk or FrontDeskDeferred) without
// failing or re-gating when LS is offline.
// Pass 2 delivers deferred Front Desk items (< 24h old, still unacted) once Front Desk & LS are reachable.
func DispatchOutboxToFrontDesk(vaultDir string, now time.Time, dryRun bool) (int, error) {
	if now.IsZero() {
		now = time.Now()
	}
	fd, hasFDLease := GetFrontDesk(vaultDir)
	hasFD := hasFDLease && strings.TrimSpace(fd.ConversationID) != ""
	deskCID := ""
	if hasFD {
		deskCID = strings.TrimSpace(fd.ConversationID)
	}
	hasLS := dryRun || HasReachableLSSession(vaultDir)
	pCfg := proactive.LoadConfig(vaultDir)
	away := !hasFD || !hasLS || isOwnerIdleMoreThan(vaultDir, 10*time.Minute, now)
	pushPolicy := strings.ToLower(strings.TrimSpace(pCfg.MobilePushPolicy))
	if pushPolicy == "" {
		pushPolicy = "when_away"
	}

	// Pass 1: Unified verification, Stage C editorial gate, and per-surface delivery.
	delivered, err := outbox.DispatchPendingInterruptsUnified(vaultDir, now, func(it outbox.OutboxItem, formattedCard string) (outbox.DispatchSurfaceOutcome, error) {
		surf := outbox.DispatchSurfaceOutcome{ConsoleSurfaced: true}
		if shouldSendInterruptToFrontDesk(it, pCfg.ConsolePrimarySurface) {
			if hasFD && hasLS {
				title := "[HQ Interrupt] " + it.Title
				if _, dErr := DeliverMessageToSession(vaultDir, deskCID, title, formattedCard, dryRun); dErr == nil {
					surf.FrontDeskDelivered = true
				} else {
					surf.FrontDeskDeferred = true
				}
			} else {
				surf.FrontDeskDeferred = true
			}
		}
		shouldMobile := pushPolicy != "never" && (pushPolicy == "always" || away || (it.Critical && !it.Tainted))
		if shouldMobile {
			if mErr := channels.EnqueueOutboxInterrupts(vaultDir, deskCID, []outbox.OutboxItem{it}, now); mErr == nil {
				surf.MobileQueued = true
			}
		}
		return surf, nil
	})

	// Pass 2: Catch-up deferred Front Desk deliveries once leased and LS-reachable.
	if hasFD && hasLS {
		_, _ = outbox.DispatchDeferredFrontDesk(vaultDir, now, func(it outbox.OutboxItem, formattedCard string) error {
			title := "[HQ Interrupt] " + it.Title
			_, dErr := DeliverMessageToSession(vaultDir, deskCID, title, formattedCard, dryRun)
			return dErr
		})
	}
	if outbox.InQuietHoursForVault(vaultDir, outbox.LoadAttentionConfig(vaultDir), now) {
		_ = channels.EnqueuePendingInterruptsForQuietExemptBridges(vaultDir, deskCID, now)
	}
	_, _ = channels.SyncAndFlush(context.Background(), vaultDir, now, dryRun)
	return len(delivered), err
}

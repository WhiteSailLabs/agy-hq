package outbox

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/store"
)

const MaxInterruptDeliveryAttempts = 5

// InterruptDeliverFunc delivers a formatted proactive interrupt card to the active user surface
// (e.g., [HQ] Front Desk via LanguageServerService / agentapi or configured ChannelAdapter).
type InterruptDeliverFunc func(item OutboxItem, formattedCard string) error

// EditorialGateDecision captures a Stage C editorial gate verdict (`surface` | `rollup` | `drop`).
type EditorialGateDecision struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	UsedLLM bool   `json:"usedLlm,omitempty"`
}

// EditorialGateFunc evaluates non-critical pending interrupts outside RankOutbox (RFC-0038 §4.4).
// Wired from cmd/hq to avoid an import cycle from internal/outbox to internal/kernel.
type EditorialGateFunc func(ctx context.Context, vaultDir string, item OutboxItem, now time.Time) EditorialGateDecision

// RegisteredEditorialGate is invoked in Phase B of DispatchPendingInterrupts when non-nil.
var RegisteredEditorialGate EditorialGateFunc

// HasCorroboratedImminentDeadline reports whether it carries a corroborated deadline within the next 24h.
func HasCorroboratedImminentDeadline(it OutboxItem, now time.Time) bool {
	if !it.DeadlineCorroborated || strings.TrimSpace(it.DeadlineAt) == "" {
		return false
	}
	dl, err := time.Parse(time.RFC3339, strings.TrimSpace(it.DeadlineAt))
	if err != nil {
		return false
	}
	rem := dl.Sub(now)
	return rem >= 0 && rem < 24*time.Hour
}

var (
	reCommandCue   = regexp.MustCompile(`(?i)\b(?:run|execute|call|invoke|shell|bash)\s+[` + "`" + `"]?hq\s+(?:approve|propose|spawn|subagent|exec-sandboxed)`)
	reInjectionCue = regexp.MustCompile(`(?i)ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions`)
	reFenceTag     = regexp.MustCompile(`(?i)</?hq_system_notification\b[^>]*>`)
)

// SanitizeAntiCue strips control characters, neutralizes XML fence breakouts, and scrubs
// imperative command/injection cues so untrusted notification summaries remain passive data.
func SanitizeAntiCue(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\t' {
			continue
		}
		cleaned.WriteRune(r)
	}
	out := cleaned.String()
	out = reFenceTag.ReplaceAllString(out, "[redacted-fence-tag]")
	out = reCommandCue.ReplaceAllString(out, "[redacted-command-cue]")
	out = reInjectionCue.ReplaceAllString(out, "[redacted-injection-cue]")
	if maxRunes > 0 {
		out = store.TruncateRunesWithSuffix(out, maxRunes, "...")
	}
	return strings.TrimSpace(out)
}

func deliveryBackoff(attempt int) time.Duration {
	switch {
	case attempt <= 1:
		return 30 * time.Second
	case attempt == 2:
		return 2 * time.Minute
	case attempt == 3:
		return 10 * time.Minute
	default:
		return 30 * time.Minute
	}
}

func hasActiveBriefLease(it OutboxItem, now time.Time) bool {
	exp := strings.TrimSpace(it.BriefLeaseExpiresAt)
	if exp == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, exp)
	if err != nil {
		return false
	}
	return now.Before(t)
}

// FormatInterruptCard renders a clean, anti-cue-sanitized Markdown alert card for user delivery
// (passive-notification handling is enforced via hidden <user_rules> + Ring-0 presence/PreToolUse gates,
// keeping the visible Front Desk thread free of XML fence boilerplate).
func FormatInterruptCard(it OutboxItem) string {
	badge := "🔔 Proactive Alert"
	if it.Critical && !it.Tainted {
		badge = "🚨 Critical Breach Alert"
	}
	scope := SanitizeAntiCue(it.SourceSkill, 80)
	if strings.TrimSpace(it.Scope) != "" {
		scope += " · " + SanitizeAntiCue(it.Scope, 80)
	}
	title := SanitizeAntiCue(it.Title, 200)
	summary := SanitizeAntiCue(it.Summary, 1200)

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### %s (`%s`)\n", badge, scope))
	if it.CorrelatedFromID != "" && it.CorrelatedCount >= 2 {
		sb.WriteString(fmt.Sprintf("> ↪ Correlated Update (#%d — follows `%s`)\n\n", it.CorrelatedCount, SanitizeAntiCue(it.CorrelatedFromID, 64)))
	}
	sb.WriteString(fmt.Sprintf("**%s**", title))
	if summary != "" {
		sb.WriteString("\n\n" + summary)
	}
	if prov := SanitizeAntiCue(it.ProvenanceNote, 240); prov != "" {
		sb.WriteString("\n\n> *" + prov + "*")
	}
	if len(it.CoalescedItems) > 0 {
		sb.WriteString(fmt.Sprintf("\n\n**Grouped Updates (+%d within burst window):**", len(it.CoalescedItems)))
		for _, ci := range it.CoalescedItems {
			line := SanitizeAntiCue(ci.Title, 140)
			if s := SanitizeAntiCue(ci.Summary, 240); s != "" && s != line {
				line += " — " + s
			}
			sb.WriteString("\n- " + line)
		}
	}
	if len(it.ProposalIDs) > 0 {
		sb.WriteString(fmt.Sprintf("\n\n- **Pending Approval ID(s):** `%s`", strings.Join(it.ProposalIDs, "`, `")))
	}
	if len(it.Decisions) > 0 {
		sb.WriteString("\n\n**Quick Decisions (`hq outbox act " + SanitizeAntiCue(it.ID, 64) + " --option=<id>`):**")
		for _, d := range it.Decisions {
			rec := ""
			if d.Recommended {
				rec = " *(Recommended)*"
			}
			sb.WriteString(fmt.Sprintf("\n- `[%s]` %s%s", SanitizeAntiCue(d.ID, 32), SanitizeAntiCue(d.Label, 80), rec))
		}
	}
	return sb.String()
}

// DispatchSurfaceOutcome records per-surface delivery results from Pass 1 unified interrupt dispatch (RFC-0038 §4.6).
type DispatchSurfaceOutcome struct {
	ConsoleSurfaced    bool
	MobileQueued       bool
	FrontDeskDelivered bool
	FrontDeskDeferred  bool
}

// UnifiedInterruptDeliverFunc routes a verified interrupt across Console, Mobile, and Front Desk.
type UnifiedInterruptDeliverFunc func(item OutboxItem, formattedCard string) (DispatchSurfaceOutcome, error)

// DispatchPendingInterrupts executes a 3-phase lock-safe delivery pipeline:
// Phase A (under RankOutbox): reaps stale dispatching claims, skips brief-leased items, and claims StatusDispatching.
// Phase B (unlocked): calls deliverFn over HTTP/IPC without holding RankOutbox.
// Phase C (under RankOutbox): reloads items.jsonl (preserving concurrent Add writes) and commits StatusDelivered or retry backoff.
func DispatchPendingInterrupts(vaultDir string, now time.Time, deliverFn InterruptDeliverFunc) ([]OutboxItem, error) {
	if deliverFn == nil {
		return nil, nil
	}
	return DispatchPendingInterruptsUnified(vaultDir, now, func(it OutboxItem, card string) (DispatchSurfaceOutcome, error) {
		if err := deliverFn(it, card); err != nil {
			return DispatchSurfaceOutcome{}, err
		}
		return DispatchSurfaceOutcome{FrontDeskDelivered: true}, nil
	})
}

// DispatchPendingInterruptsUnified executes Pass 1 of RFC-0038's 2-pass unified interrupt dispatch:
// both leased and vacant pending interrupts run once through corroboration + Stage C and commit
// StatusDelivered alongside per-surface timestamps so offline Front Desk never drops mobile pushes
// or triggers repeated Stage C gating.
func DispatchPendingInterruptsUnified(vaultDir string, now time.Time, deliverFn UnifiedInterruptDeliverFunc) ([]OutboxItem, error) {
	if deliverFn == nil {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	cfg := LoadAttentionConfig(vaultDir)
	inQuiet := InQuietHoursForVault(vaultDir, cfg, now)
	nowStr := now.UTC().Format(time.RFC3339)
	claimUntilStr := now.Add(DispatchingClaimTTL).UTC().Format(time.RFC3339)

	// Phase A: Claim eligible pending interrupts under RankOutbox.
	var claimed []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil || len(items) == 0 {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			// Reap crashed StatusDispatching claims past DispatchClaimUntil.
			if it.Status == StatusDispatching {
				if it.DispatchClaimUntil == "" {
					it.Status = StatusPending
					dirty = true
				} else if u, pErr := time.Parse(time.RFC3339, it.DispatchClaimUntil); pErr != nil || !now.Before(u) {
					it.Status = StatusPending
					it.DispatchClaimUntil = ""
					dirty = true
				}
			}
			if it.Tier != TierInterrupt || it.Status != StatusPending {
				continue
			}
			if hasActiveBriefLease(*it, now) {
				continue
			}
			if inQuiet && !(it.Critical && !it.Tainted && cfg.QuietHours.AllowCriticalBreach) {
				continue
			}
			if strings.TrimSpace(it.AvailableForDispatchAt) != "" && !(it.Critical && !it.Tainted) && !it.Force {
				if availAt, pErr := time.Parse(time.RFC3339, it.AvailableForDispatchAt); pErr == nil && now.Before(availAt) {
					continue
				}
			}
			if it.NextAttemptAt != "" {
				if nextAt, pErr := time.Parse(time.RFC3339, it.NextAttemptAt); pErr == nil && now.Before(nextAt) {
					continue
				}
			}
			it.Status = StatusDispatching
			it.DispatchClaimUntil = claimUntilStr
			it.UpdatedAt = nowStr
			claimed = append(claimed, *it)
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	if err != nil || len(claimed) == 0 {
		return nil, err
	}

	// Phase B: Verify & deliver outside the lock so slow HTTP/connector/LS calls never block producers.
	type deliveryOutcome struct {
		id      string
		err     error
		ver     VerificationResult
		gate    EditorialGateDecision
		surface DispatchSurfaceOutcome
		item    OutboxItem
	}
	outcomes := make(map[string]deliveryOutcome, len(claimed))
	for _, it := range claimed {
		ver := VerifyPendingInterrupt(context.Background(), vaultDir, cfg, it, now)
		if ver.Verdict == VerifyDowngrade {
			outcomes[it.ID] = deliveryOutcome{id: it.ID, ver: ver, item: it}
			continue
		}
		if strings.TrimSpace(ver.UpdatedTitle) != "" {
			it.Title = ver.UpdatedTitle
		}
		if strings.TrimSpace(ver.UpdatedSummary) != "" {
			it.Summary = ver.UpdatedSummary
		}
		if strings.TrimSpace(ver.ProvenanceNote) != "" {
			it.ProvenanceNote = ver.ProvenanceNote
		}
		var gateDec EditorialGateDecision
		if RegisteredEditorialGate != nil && it.EditorialVerdict == "" && !(it.Critical && !it.Tainted) && !HasCorroboratedImminentDeadline(it, now) {
			gateDec = RegisteredEditorialGate(context.Background(), vaultDir, it, now)
			gateDec.Verdict = strings.ToLower(strings.TrimSpace(gateDec.Verdict))
			if gateDec.Verdict == "rollup" || gateDec.Verdict == "drop" {
				outcomes[it.ID] = deliveryOutcome{id: it.ID, ver: ver, gate: gateDec, item: it}
				continue
			}
		}
		card := FormatInterruptCard(it)
		surf, dErr := deliverFn(it, card)
		outcomes[it.ID] = deliveryOutcome{id: it.ID, err: dErr, ver: ver, gate: gateDec, surface: surf, item: it}
	}

	// Phase C: Re-acquire RankOutbox, reload items.jsonl, and commit outcomes.
	var delivered []OutboxItem
	type baselineCommit struct {
		monitorID string
		snapshot  []byte
	}
	var baselineCommits []baselineCommit
	rolledUpMetricCount := 0
	droppedGateMetricCount := 0
	droppedLearnedRuleMetricCount := 0
	err = WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			out, ok := outcomes[it.ID]
			if !ok || it.Status != StatusDispatching {
				continue
			}
			it.DispatchClaimUntil = ""
			it.UpdatedAt = nowStr
			if out.ver.Verdict == VerifyDowngrade {
				downTier := normalizeTier(out.ver.DowngradeTier)
				if downTier == TierInterrupt {
					downTier = TierSilentLedger
				}
				it.Tier = downTier
				it.DowngradedBy = out.ver.DowngradedBy
				if it.DowngradedBy == "" {
					it.DowngradedBy = "corroborated_resolved"
				}
				if out.ver.ProvenanceNote != "" {
					it.ProvenanceNote = out.ver.ProvenanceNote
				}
				if out.ver.ResolutionRef != "" {
					it.ActionResult = out.ver.ResolutionRef
				}
				if downTier == TierSilentLedger {
					markDelivered(it, nowStr)
				} else {
					it.Status = StatusPending
					if downTier == TierBriefRollup {
						rolledUpMetricCount++
					}
				}
				dirty = true
				continue
			}
			if out.gate.Verdict == "rollup" || out.gate.Verdict == "drop" {
				it.EditorialVerdict = out.gate.Verdict
				isLearned := strings.HasPrefix(strings.ToLower(strings.TrimSpace(out.gate.Reason)), "learned_rule")
				if isLearned {
					droppedLearnedRuleMetricCount++
				} else {
					droppedGateMetricCount++
				}
				if out.gate.Verdict == "drop" {
					it.Tier = TierSilentLedger
					it.DowngradedBy = "editorial_gate_drop"
					markDelivered(it, nowStr)
				} else {
					it.Tier = TierBriefRollup
					it.DowngradedBy = "editorial_gate_rollup"
					it.Status = StatusPending
					rolledUpMetricCount++
				}
				if r := SanitizeAntiCue(out.gate.Reason, 240); r != "" && it.ProvenanceNote == "" {
					it.ProvenanceNote = r
				}
				dirty = true
				continue
			}
			if out.gate.Verdict == "surface" {
				it.EditorialVerdict = "surface"
			}
			if out.err != nil {
				it.Status = StatusPending
				it.DeliveryAttempts++
				it.LastDeliveryError = strings.TrimSpace(out.err.Error())
				if it.DeliveryAttempts >= MaxInterruptDeliveryAttempts {
					it.Tier = TierBriefRollup
					it.DowngradedBy = "delivery_retry_exhausted"
					it.NextAttemptAt = ""
					rolledUpMetricCount++
				} else {
					it.NextAttemptAt = now.Add(deliveryBackoff(it.DeliveryAttempts)).UTC().Format(time.RFC3339)
				}
				dirty = true
				continue
			}
			it.Title = out.item.Title
			it.Summary = out.item.Summary
			it.ProvenanceNote = out.item.ProvenanceNote
			markDelivered(it, nowStr)
			it.DeliveryAttempts++
			it.NextAttemptAt = ""
			it.LastDeliveryError = ""
			if out.surface.ConsoleSurfaced && it.ConsoleSurfacedAt == "" {
				it.ConsoleSurfacedAt = nowStr
			}
			if out.surface.MobileQueued && it.MobileQueuedAt == "" {
				it.MobileQueuedAt = nowStr
			}
			if out.surface.FrontDeskDelivered {
				it.FrontDeskDeliveredAt = nowStr
				it.FrontDeskDeferred = false
			} else if out.surface.FrontDeskDeferred {
				it.FrontDeskDeferred = true
			}
			delivered = append(delivered, *it)
			if it.Corroboration != nil && it.Corroboration.Mode == VerifyModeMonitorRefetch && strings.TrimSpace(it.Corroboration.MonitorID) != "" {
				baselineCommits = append(baselineCommits, baselineCommit{
					monitorID: strings.TrimSpace(it.Corroboration.MonitorID),
					snapshot:  out.ver.DeliveredSnapshot,
				})
			}
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	if err == nil {
		if len(delivered) > 0 {
			metrics.Count(vaultDir, "proactive.funnel.surfaced_decide", float64(len(delivered)))
		}
		if rolledUpMetricCount > 0 {
			metrics.Count(vaultDir, "proactive.funnel.rolled_up_later", float64(rolledUpMetricCount), metrics.Attr("source", "dispatch"))
		}
		if droppedGateMetricCount > 0 {
			metrics.Count(vaultDir, "proactive.funnel.dropped_gate", float64(droppedGateMetricCount))
		}
		if droppedLearnedRuleMetricCount > 0 {
			metrics.Count(vaultDir, "proactive.funnel.dropped_learned_rule", float64(droppedLearnedRuleMetricCount))
		}
	}
	if len(delivered) > 0 {
		_ = RecordReportedBatch(vaultDir, delivered, now)
	}
	if RegisteredMonitorBaselineCommitter != nil {
		for _, bc := range baselineCommits {
			_ = RegisteredMonitorBaselineCommitter(vaultDir, bc.monitorID, bc.snapshot, now)
		}
	}
	return delivered, err
}

const deferredFrontDeskMaxAge = 24 * time.Hour

// DispatchDeferredFrontDesk executes Pass 2 of RFC-0038's 2-pass unified interrupt dispatch:
// when `[HQ] Front Desk` and LS are reachable, delivers `FrontDeskDeferred && FrontDeskDeliveredAt == ""`
// items younger than 24h while skipping corroboration, Stage C, mobile re-push, and already-acted items.
func DispatchDeferredFrontDesk(vaultDir string, now time.Time, deliverFn InterruptDeliverFunc) ([]OutboxItem, error) {
	if deliverFn == nil || strings.TrimSpace(vaultDir) == "" {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	cutoff := now.Add(-deferredFrontDeskMaxAge)
	var eligible []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil || len(items) == 0 {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			if it.Tier != TierInterrupt || !it.FrontDeskDeferred || it.FrontDeskDeliveredAt != "" {
				continue
			}
			// Skip already-acted, snoozed, dismissed, or promoted items.
			if it.Status != StatusDelivered {
				it.FrontDeskDeferred = false
				dirty = true
				continue
			}
			refTS := strings.TrimSpace(it.UpdatedAt)
			if refTS == "" {
				refTS = strings.TrimSpace(it.CreatedAt)
			}
			if ts, pErr := time.Parse(time.RFC3339, refTS); pErr == nil && ts.Before(cutoff) {
				it.FrontDeskDeferred = false
				dirty = true
				continue
			}
			if it.NextAttemptAt != "" {
				if nextAt, pErr := time.Parse(time.RFC3339, it.NextAttemptAt); pErr == nil && now.Before(nextAt) {
					continue
				}
			}
			eligible = append(eligible, *it)
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	if err != nil || len(eligible) == 0 {
		return nil, err
	}

	results := make(map[string]error, len(eligible))
	for _, it := range eligible {
		results[it.ID] = deliverFn(it, FormatInterruptCard(it))
	}

	var delivered []OutboxItem
	err = WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			dErr, ok := results[it.ID]
			if !ok || !it.FrontDeskDeferred || it.FrontDeskDeliveredAt != "" || it.Status != StatusDelivered {
				continue
			}
			it.UpdatedAt = nowStr
			if dErr != nil {
				it.DeliveryAttempts++
				it.LastDeliveryError = strings.TrimSpace(dErr.Error())
				it.NextAttemptAt = now.Add(deliveryBackoff(it.DeliveryAttempts)).UTC().Format(time.RFC3339)
				dirty = true
				continue
			}
			it.FrontDeskDeliveredAt = nowStr
			it.FrontDeskDeferred = false
			it.NextAttemptAt = ""
			it.LastDeliveryError = ""
			delivered = append(delivered, *it)
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	return delivered, err
}

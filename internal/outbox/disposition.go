package outbox

import (
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

// Closed set of read-time outbox dispositions produced by Classify (RFC-0039 §4.1).
const (
	DispClosed         = "closed"
	DispSnoozed        = "snoozed"
	DispLedger         = "ledger"
	DispIdea           = "idea"
	DispAbsorbed       = "absorbed"
	DispSettled        = "settled"
	DispSignoffContext = "signoff_context"
	DispExpiredContext = "expired_context"
	DispMuted          = "muted"
	DispPendingDwell   = "pending_dwell"
	DispAsk            = "ask"
	DispAskStale       = "ask_stale"
	DispNotice         = "notice"
	DispFYI            = "fyi"
)

// Default half-lives and freshness windows (RFC-0039 §4.2).
const (
	AskFreshWindow              = 72 * time.Hour
	AskOverdueFreshWindow       = 7 * 24 * time.Hour
	AskAutoExpireWindow         = 14 * 24 * time.Hour
	NoticePendingFreshWindow    = 7 * 24 * time.Hour
	NoticeDeliveredFreshWindow  = 24 * time.Hour
	FYICreatedFreshWindow       = 7 * 24 * time.Hour
	FYIDeliveredFreshWindow     = 48 * time.Hour
	ExpiredProposalLookbackDays = 7
)

// ClassifyContext carries pre-loaded, read-only proposal and absorption state into Classify.
// Classify performs zero I/O and acquires zero locks.
type ClassifyContext struct {
	Pending            map[string]bool
	Expired7d          map[string]bool
	ExpiredAll         map[string]bool
	Approved           map[string]bool
	Failed             map[string]bool
	Unknown            map[string]bool
	Reconciled         map[string]bool
	Rejected           map[string]bool   // includes stale_conflict
	SupersededTerminal map[string]bool   // superseded with empty SupersededBy
	ForwardedTo        map[string]string // restagedFrom and supersededBy forwarding edges
	RenderedAbsorbKeys map[string]bool   // keys whose absorbing card is rendered/paged in NeedsMeView
	MutedAbsorbKeys    map[string]bool   // derived keys hidden by an active mute/snooze
	DwellAbsorbKeys    map[string]bool   // derived D9 keys below the dwell threshold
	IsConnectorHealthy ConnectorHealthFunc
}

// ClassifyResult is the pure classification verdict for one OutboxItem at `now`.
type ClassifyResult struct {
	Disposition    string
	Reason         string
	AbsorbKey      string
	DraftDiscarded bool
	MootHint       bool
	DueWake        bool
	LiveDecisions  []DecisionOption
	ResolvedRefs   []string
	HasRefCycle    bool
}

// HasBrief reports whether an item carries a completed prep brief or off-row brief path.
func HasBrief(it OutboxItem) bool {
	return it.PrepCompleted || strings.TrimSpace(it.BriefRelPath) != ""
}

// FirstSurfacedAt returns immutable ConsoleSurfacedAt if set, else CreatedAt (RFC-0039 M6).
func FirstSurfacedAt(it OutboxItem) (time.Time, bool) {
	if ts, ok := store.ParseRFC3339(it.ConsoleSurfacedAt); ok {
		return ts, true
	}
	return store.ParseRFC3339(it.CreatedAt)
}

// FreshClock returns FirstSurfacedAt for tainted items (cannot be extended by sender updates)
// and UpdatedAt (fallback CreatedAt) for untainted items (RFC-0039 M6).
func FreshClock(it OutboxItem) (time.Time, bool) {
	if it.Tainted {
		return FirstSurfacedAt(it)
	}
	if ts, ok := store.ParseRFC3339(it.UpdatedAt); ok {
		return ts, true
	}
	return store.ParseRFC3339(it.CreatedAt)
}

// DeliveredClock returns the earliest-authority delivery timestamp for an item (RFC-0039 §4.1).
func DeliveredClock(it OutboxItem) (time.Time, bool) {
	for _, raw := range []string{it.DeliveredAt, it.FrontDeskDeliveredAt, it.MobileQueuedAt, it.ConsoleSurfacedAt} {
		if ts, ok := store.ParseRFC3339(raw); ok {
			return ts, true
		}
	}
	if it.Tainted {
		return store.ParseRFC3339(it.CreatedAt)
	}
	if ts, ok := store.ParseRFC3339(it.UpdatedAt); ok {
		return ts, true
	}
	return store.ParseRFC3339(it.CreatedAt)
}

// IsDueWake reports whether a snoozed item is due to wake on read without mutating disk (RFC-0039 M9, R3-7).
// When WakePredicate is present, delegates to EvaluateWakePredicate so connector_degraded gating holds.
func IsDueWake(it OutboxItem, isHealthy ConnectorHealthFunc, now time.Time) bool {
	if strings.ToLower(strings.TrimSpace(it.Status)) != StatusSnoozed {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if it.WakePredicate != nil {
		due, _ := EvaluateWakePredicate(it.WakePredicate, nil, isHealthy, now)
		return due
	}
	wakeAt, ok := store.ParseRFC3339(it.SnoozeUntil)
	return ok && !now.Before(wakeAt)
}

// RawProposalRefs returns the deduplicated union of ProposalIDs and DecisionOption ProposalIDs.
func RawProposalRefs(it OutboxItem) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, pid := range it.ProposalIDs {
		add(pid)
	}
	for _, d := range it.Decisions {
		add(d.ProposalID)
	}
	return out
}

// ResolveProposalRef follows ForwardedTo edges from id with cycle detection.
// Returns ("", true) if a cycle is encountered.
func ResolveProposalRef(id string, forwardedTo map[string]string) (string, bool) {
	cur := strings.TrimSpace(id)
	if cur == "" || len(forwardedTo) == 0 {
		return cur, false
	}
	visited := map[string]bool{cur: true}
	for {
		next := strings.TrimSpace(forwardedTo[cur])
		if next == "" {
			return cur, false
		}
		if visited[next] {
			return "", true
		}
		visited[next] = true
		cur = next
	}
}

// LiveDecisions filters out stale proposal decision options whose raw ProposalID is no longer live.
func LiveDecisions(it OutboxItem, ctx ClassifyContext) []DecisionOption {
	if len(it.Decisions) == 0 {
		return nil
	}
	var out []DecisionOption
	for _, d := range it.Decisions {
		pid := strings.TrimSpace(d.ProposalID)
		switch strings.ToLower(strings.TrimSpace(d.Kind)) {
		case ActionApproveProposal, ActionRejectProposal:
			if pid == "" || !ctx.Pending[pid] {
				continue
			}
		case ActionRestageProposal:
			if pid == "" || !ctx.Expired7d[pid] {
				continue
			}
		}
		out = append(out, d)
	}
	return out
}

// Classify evaluates the first-match-wins RFC-0039 §4.1 disposition table for one OutboxItem.
func Classify(it OutboxItem, ctx ClassifyContext, now time.Time) ClassifyResult {
	if now.IsZero() {
		now = time.Now()
	}
	var res ClassifyResult
	status := strings.ToLower(strings.TrimSpace(it.Status))

	// Rule 0a: closed.
	if IsClosedStatus(status) {
		res.Disposition = DispClosed
		res.Reason = status
		return res
	}

	// Rule 0b: snoozed and not yet due to wake.
	dueWake := false
	if status == StatusSnoozed {
		dueWake = IsDueWake(it, ctx.IsConnectorHealthy, now)
		if !dueWake {
			res.Disposition = DispSnoozed
			res.Reason = "snoozed"
			return res
		}
		res.DueWake = true
	}

	// Rule 1: silent_ledger.
	tier := normalizeTier(it.Tier)
	if tier == TierSilentLedger {
		res.Disposition = DispLedger
		res.Reason = "silent_ledger"
		return res
	}

	// Rule 2: pending (or due-wake) ideas_feed.
	if tier == TierIdeasFeed && (status == StatusPending || dueWake) {
		res.Disposition = DispIdea
		res.Reason = "idea"
		return res
	}

	rawRefs := RawProposalRefs(it)
	var resolvedRefs []string
	if len(rawRefs) > 0 {
		seen := make(map[string]bool, len(rawRefs))
		for _, r := range rawRefs {
			fwd, cycle := ResolveProposalRef(r, ctx.ForwardedTo)
			if cycle {
				res.HasRefCycle = true
				continue
			}
			if fwd != "" && !seen[fwd] {
				seen[fwd] = true
				resolvedRefs = append(resolvedRefs, fwd)
			}
		}
		res.ResolvedRefs = resolvedRefs
	}

	// Rule 3: D6 pulse family.
	if isD6ProposalPulse(it) {
		key := strings.TrimSpace(it.IncidentKey)
		if key == "" && len(rawRefs) > 0 {
			key = "pulse:proposal:" + rawRefs[0]
		}
		if key != "" && ctx.RenderedAbsorbKeys[key] {
			res.Disposition = DispAbsorbed
			res.Reason = "d6"
			res.AbsorbKey = key
			return res
		}
		res.Disposition = DispSettled
		res.Reason = "condition_cleared"
		return res
	}

	isPulse := strings.EqualFold(strings.TrimSpace(it.SourceSkill), "pulse")

	// Rule 4: refs(I) intersects Pending.
	for _, r := range resolvedRefs {
		if ctx.Pending[r] {
			if isPulse {
				res.Disposition = DispAbsorbed
				res.Reason = "pulse_proposal"
				res.AbsorbKey = "pulse:proposal:" + r
				return res
			}
			res.Disposition = DispSignoffContext
			res.Reason = "pending_proposal"
			res.AbsorbKey = "pulse:proposal:" + r
			return res
		}
	}

	// Rule 5: refs(I) intersects Expired7d.
	for _, r := range resolvedRefs {
		if ctx.Expired7d[r] {
			if isPulse {
				res.Disposition = DispAbsorbed
				res.Reason = "pulse_expired"
				res.AbsorbKey = "pulse:proposal:" + r
				return res
			}
			res.Disposition = DispExpiredContext
			res.Reason = "expired_proposal"
			res.AbsorbKey = "pulse:proposal:" + r
			return res
		}
	}

	// Rule 6: remaining non-empty refs(I).
	if len(rawRefs) > 0 {
		if res.HasRefCycle {
			res.Disposition = DispSettled
			res.Reason = "unknown_ref"
			return res
		}
		allApprovedOrReconciled := len(resolvedRefs) > 0
		anyReconciled := false
		anyUnknown := false
		for _, r := range resolvedRefs {
			inApp := ctx.Approved[r]
			inRec := ctx.Reconciled[r]
			if inRec {
				anyReconciled = true
			}
			if !inApp && !inRec {
				allApprovedOrReconciled = false
			}
			if !ctx.Pending[r] && !ctx.ExpiredAll[r] && !inApp && !inRec && !ctx.Rejected[r] && !ctx.SupersededTerminal[r] && !ctx.Failed[r] && !ctx.Unknown[r] {
				anyUnknown = true
			}
		}
		if anyUnknown {
			res.Disposition = DispSettled
			res.Reason = "unknown_ref"
			return res
		}
		if allApprovedOrReconciled {
			res.Disposition = DispSettled
			if anyReconciled {
				res.Reason = "proposal_reconciled"
			} else {
				res.Reason = "proposal_approved"
			}
			return res
		}
		// All refs positively known, none pending/expired-7d, at least one rejected/expired/superseded:
		// strip dead proposal buttons, mark draft discarded, and fall through.
		res.DraftDiscarded = true
	}

	// Rule 7: derived stateful pulse families (D7 wait, D9 workspace).
	if isDerivedStatefulPulse(it) {
		key := strings.TrimSpace(it.IncidentKey)
		switch {
		case key != "" && ctx.RenderedAbsorbKeys[key]:
			res.Disposition = DispAbsorbed
			res.Reason = "pulse_state"
			res.AbsorbKey = key
		case key != "" && ctx.MutedAbsorbKeys[key]:
			res.Disposition = DispMuted
			res.Reason = "muted"
			res.AbsorbKey = key
		case key != "" && ctx.DwellAbsorbKeys[key]:
			res.Disposition = DispPendingDwell
			res.Reason = "pending_dwell"
			res.AbsorbKey = key
		default:
			res.Disposition = DispSettled
			res.Reason = "condition_cleared"
		}
		return res
	}

	liveDecs := LiveDecisions(it, ctx)
	res.LiveDecisions = liveDecs
	passesRule9 := qualifiesForAsk(it, tier, liveDecs)

	// Rule 8: RelevantUntil passed (moot clock) or persisted non-destructive LikelyHandledHint (RFC-0041 §3.5).
	if it.LikelyHandledHint {
		res.MootHint = true
	}
	if relAt, ok := store.ParseRFC3339(it.RelevantUntil); ok && now.After(relAt) {
		if !it.Tainted {
			res.Disposition = DispSettled
			res.Reason = "moot"
			return res
		}
		if it.RelevantUntilCorroborated && !HasSignalFlag(it, "relative_time_inferred") && passesRule9 {
			res.Disposition = DispAskStale
			res.Reason = "moot_claimed"
			return res
		}
		res.MootHint = true
	}

	// Rule 9: fresh ask vs aged ask_stale.
	if passesRule9 {
		if it.DeadlineCorroborated {
			if dl, ok := store.ParseRFC3339(it.DeadlineAt); ok && !now.After(dl.Add(AskOverdueFreshWindow)) {
				res.Disposition = DispAsk
				res.Reason = "ask"
				return res
			}
		}
		if fc, ok := FreshClock(it); ok && !now.After(fc.Add(AskFreshWindow)) {
			res.Disposition = DispAsk
			res.Reason = "ask"
			return res
		}
		res.Disposition = DispAskStale
		res.Reason = "aged"
		return res
	}

	// Rule 10: non-ask interrupt notice vs ledger.
	if tier == TierInterrupt {
		if status == StatusPending || dueWake {
			if fs, ok := FirstSurfacedAt(it); ok && !now.After(fs.Add(NoticePendingFreshWindow)) {
				res.Disposition = DispNotice
				res.Reason = "pending_notice"
				return res
			}
			res.Disposition = DispLedger
			res.Reason = "pending_no_ask_expired"
			return res
		}
		if dc, ok := DeliveredClock(it); ok && !now.After(dc.Add(NoticeDeliveredFreshWindow)) {
			res.Disposition = DispNotice
			res.Reason = "delivered_notice"
			return res
		}
		res.Disposition = DispLedger
		res.Reason = "delivered_no_ask"
		return res
	}

	// Rule 11: brief_rollup with brief within 7d created and pending/dueWake or <=48h delivered.
	if tier == TierBriefRollup && HasBrief(it) {
		if cr, ok := store.ParseRFC3339(it.CreatedAt); ok && !now.After(cr.Add(FYICreatedFreshWindow)) {
			if status == StatusPending || dueWake {
				res.Disposition = DispFYI
				res.Reason = "fyi_pending"
				return res
			}
			if dc, ok := DeliveredClock(it); ok && !now.After(dc.Add(FYIDeliveredFreshWindow)) {
				res.Disposition = DispFYI
				res.Reason = "fyi_delivered"
				return res
			}
		}
	}

	// Rule 12: anything else.
	res.Disposition = DispLedger
	res.Reason = "other"
	return res
}

func qualifiesForAsk(it OutboxItem, tier string, liveDecs []DecisionOption) bool {
	if tier != TierInterrupt || !notDowngraded(it) {
		return false
	}
	hasCons := hasConsequential(liveDecs)
	if !it.Tainted && (!(len(liveDecs) > 0 && !hasCons) || it.Critical) {
		return true
	}
	return it.PrepCompleted || hasCons
}

func hasConsequential(decs []DecisionOption) bool {
	for _, d := range decs {
		if IsConsequentialDecision(d) {
			return true
		}
	}
	return false
}

func notDowngraded(it OutboxItem) bool {
	if strings.TrimSpace(it.DowngradedBy) != "" {
		return false
	}
	ev := strings.ToLower(strings.TrimSpace(it.EditorialVerdict))
	return ev != "rollup" && ev != "drop"
}

func isD6ProposalPulse(it OutboxItem) bool {
	det := strings.TrimSpace(it.Detector)
	if det == "D6:proposal_ttl" || det == "D6:proposal_expired" {
		return true
	}
	return strings.HasPrefix(strings.TrimSpace(it.IncidentKey), "pulse:proposal:")
}

func isDerivedStatefulPulse(it OutboxItem) bool {
	det := strings.TrimSpace(it.Detector)
	if det == "D7:waiting_sla_breach" || det == "D9:workspace_review_pulse" {
		return true
	}
	inc := strings.TrimSpace(it.IncidentKey)
	return strings.HasPrefix(inc, "pulse:wait:") || strings.HasPrefix(inc, "pulse:ws:")
}

// HasSignalFlag reports whether it.SignalFlags contains flag (case-insensitive, trimmed).
func HasSignalFlag(it OutboxItem, flag string) bool {
	return store.ContainsFoldTrimmed(it.SignalFlags, flag)
}

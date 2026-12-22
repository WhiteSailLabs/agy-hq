package events

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/taint"
)

const (
	// MaxBatchCrashSplits is the safety ceiling on binary-split crash requeues before
	// falling back to poison-eligible AttemptCount increments (5 halvings cover 25->13->7->4->2->1).
	MaxBatchCrashSplits = 6
	// MaxTimeoutBatchSplits caps non-poison partial-ack timeout halvings per event.
	MaxTimeoutBatchSplits = 3
)

// FormatThreadRef builds the canonical composite thread reference `<conn>:<acct>:<normThreadKey>`
// shared across multi-connector batching, pre-staging, read, and ack sites (RFC-0041 §3.2).
func FormatThreadRef(conn, acct, threadKey string) string {
	c := strings.ToLower(strings.TrimSpace(conn))
	a := strings.ToLower(strings.TrimSpace(acct))
	tk := taint.NormThreadKey(c, threadKey)
	return c + ":" + a + ":" + tk
}

func isWatcherEvent(ev Event) bool {
	if IsDraftEvent(ev) {
		return false
	}
	if strings.HasPrefix(ev.Source, "connector:") || strings.HasPrefix(ev.ScopeKey, "watch:") {
		return true
	}
	return ev.Metadata != nil && ev.Metadata["requires_ack"] == "1"
}

func watcherThreadRef(ev Event) string {
	if ev.Metadata == nil {
		return ""
	}
	if !isWatcherEvent(ev) {
		return ""
	}
	tk := strings.TrimSpace(ev.Metadata["thread_key"])
	if tk == "" {
		return ""
	}
	conn, acct, _ := watcherTripleFromEvent(ev)
	if conn == "" {
		conn = strings.TrimSpace(ev.Metadata["connector"])
	}
	if acct == "" {
		acct = strings.TrimSpace(ev.Metadata["account"])
	}
	if conn == "" {
		return tk
	}
	return FormatThreadRef(conn, acct, tk)
}

func splitThreadKeyForEvent(ev Event) string {
	if ref := watcherThreadRef(ev); ref != "" {
		return ref
	}
	if ev.Metadata != nil {
		if ik := strings.TrimSpace(ev.Metadata["item_key"]); ik != "" {
			return ik
		}
		if iid := strings.TrimSpace(ev.Metadata["item_id"]); iid != "" {
			return iid
		}
	}
	return ev.ID
}

func parseMetaInt(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func resolveSplitBatchCap(ev Event) int {
	if ev.Metadata == nil {
		return 0
	}
	if capVal := parseMetaInt(ev.Metadata["split_batch_cap"]); capVal > 0 {
		return capVal
	}
	// Keep previously binary-split solo retries isolated (cap=1) even after split_batch_cap
	// is cleared on solo failure, so a suspected toxic thread never re-mixes into a fresh batch.
	if ev.AttemptCount > 0 && parseMetaInt(ev.Metadata["batch_crash_count"]) > 0 {
		return 1
	}
	return 0
}

// watchEventPriorityRank assigns RFC-0041 §3.4 priority tiers for "watch:triage" overflow leasing:
// 0 = P0 (security_alert, waiting_on_reply, matched_open_card, priority_rule)
// 1 = P1 (direct_or_mention, poll_reviews, ci_failure, changes_requested, active_goal_match, schedule_or_invite, deadline_or_action_cue/action_cue)
// 2 = P2 (remaining deltas, ordered newest CreatedAt first).
func watchEventPriorityRank(ev Event) int {
	if ev.Metadata == nil {
		return 2
	}
	rank := 2
	if strings.EqualFold(strings.TrimSpace(ev.Metadata["view"]), "poll_reviews") {
		rank = 1
	}
	rawFlags := ev.Metadata["signal_flags"]
	if rawFlags == "" {
		return rank
	}
	for _, tok := range strings.Split(rawFlags, ",") {
		switch strings.ToLower(strings.TrimSpace(tok)) {
		case "security_alert", "waiting_on_reply", "matched_open_card", "priority_rule":
			return 0
		case "direct_or_mention", "poll_reviews", "ci_failure", "changes_requested",
			"active_goal_match", "schedule_or_invite", "deadline_or_action_cue", "action_cue":
			if rank > 1 {
				rank = 1
			}
		}
	}
	return rank
}

type splitBatchGroupStats struct {
	uniqueUnackedThreads map[string]bool
	ackedCount           int
	reapReason           string
}

func splitGroupKeyForEvent(ev Event) string {
	if lid := strings.TrimSpace(ev.LeaseID); lid != "" {
		return "lease:" + lid
	}
	if cid := strings.TrimSpace(ev.LeaseConvID); cid != "" {
		return "conv:" + strings.ToLower(cid)
	}
	return "ev:" + ev.ID
}

// applyBinarySplitToUnacked applies RFC-0041 §3.3 unique-thread binary-split poison isolation
// identically for both Stop finalization (`FinalizeByConversation`) and lease/max_runtime reaping
// (`LeaseNextBatchesWithReaped`).
// Returns (updatedEvent, dropped, requeued).
func applyBinarySplitToUnacked(ev Event, uniqueThreads int, ackedCount int, reapReason string, fromStop bool, now time.Time, nowStr string) (Event, bool, bool) {
	ev.UpdatedAt = nowStr
	ev.LeaseID = ""
	ev.LeaseConvID = ""
	ev.LeasedAt = ""
	ev.LeaseExpiresAt = ""
	ev.SpawnTokenHash = ""
	if ev.Metadata == nil {
		ev.Metadata = make(map[string]string)
	}
	if uniqueThreads < 1 {
		uniqueThreads = 1
	}

	// 1. Timeout partial-ack non-poison halving: worker made progress (ackedCount > 0) before
	//    hitting max_runtime on a multi-thread batch; halve remaining threads without burning
	//    batch_crash_count or AttemptCount (capped at MaxTimeoutBatchSplits).
	if reapReason == "max_runtime" && ackedCount > 0 && uniqueThreads > 1 {
		timeoutSplits := parseMetaInt(ev.Metadata["timeout_splits"])
		if timeoutSplits < MaxTimeoutBatchSplits {
			nextCap := (uniqueThreads + 1) / 2
			ev.Metadata["split_batch_cap"] = strconv.Itoa(nextCap)
			ev.Metadata["timeout_splits"] = strconv.Itoa(timeoutSplits + 1)
			ev.Status = StatusPending
			ev.AvailableAt = now.Add(retryBackoff(1)).UTC().Format(time.RFC3339)
			ev.LastError = fmt.Sprintf("worker max_runtime after %d acked; split batch cap=%d for %d remaining thread(s)", ackedCount, nextCap, uniqueThreads)
			return ev, false, true
		}
	}

	// 2. Standard multi-thread crash/reap split: isolate toxic thread via ceil(T/2) halving
	//    without incrementing poison-eligible AttemptCount until solo (T==1) or safety cap (>=6).
	if uniqueThreads > 1 {
		crashCount := parseMetaInt(ev.Metadata["batch_crash_count"]) + 1
		ev.Metadata["batch_crash_count"] = strconv.Itoa(crashCount)
		if crashCount < MaxBatchCrashSplits {
			nextCap := (uniqueThreads + 1) / 2
			ev.Metadata["split_batch_cap"] = strconv.Itoa(nextCap)
			ev.Status = StatusPending
			ev.AvailableAt = now.Add(retryBackoff(1)).UTC().Format(time.RFC3339)
			if fromStop {
				ev.LastError = fmt.Sprintf("unacknowledged on Stop (%d threads); binary-split cap=%d (split %d/%d)", uniqueThreads, nextCap, crashCount, MaxBatchCrashSplits-1)
			} else {
				ev.LastError = fmt.Sprintf("worker %s (%d threads); binary-split cap=%d (split %d/%d)", reapReason, uniqueThreads, nextCap, crashCount, MaxBatchCrashSplits-1)
			}
			return ev, false, true
		}
	}

	// 3. Solo failure (T == 1) or split safety cap exhausted: increment AttemptCount and dead-letter at MaxAttempts.
	delete(ev.Metadata, "split_batch_cap")
	ev.AttemptCount++
	maxAtt := ev.MaxAttempts
	if maxAtt <= 0 {
		maxAtt = DefaultMaxAttempts
	}
	if ev.AttemptCount >= maxAtt {
		ev.Status = StatusDropped
		if fromStop {
			ev.LastError = fmt.Sprintf("worker exited without acknowledging solo item after %d attempts (`hq watch ack`)", ev.AttemptCount)
		} else {
			ev.LastError = reapReasonSummary(reapReason, true, ev.AttemptCount)
		}
		return ev, true, false
	}
	ev.Status = StatusPending
	ev.AvailableAt = now.Add(retryBackoff(ev.AttemptCount)).UTC().Format(time.RFC3339)
	if fromStop {
		ev.LastError = "unacknowledged on Stop; requeued for retry"
	} else {
		ev.LastError = reapReasonSummary(reapReason, false, ev.AttemptCount)
	}
	return ev, false, true
}

func eventMatchesWatcherKey(ev Event, keySet map[string]bool) bool {
	if len(keySet) == 0 {
		return true
	}
	if keySet[ev.ID] {
		return true
	}
	if ev.Metadata == nil {
		return false
	}
	conn, acct, _ := watcherTripleFromEvent(ev)
	if conn == "" {
		conn = strings.TrimSpace(ev.Metadata["connector"])
	}
	rawAcct := strings.TrimSpace(ev.Metadata["account"])
	if acct == "" {
		acct = rawAcct
	}
	cLower := strings.ToLower(strings.TrimSpace(conn))
	aLower := strings.ToLower(strings.TrimSpace(acct))
	rawALower := strings.ToLower(rawAcct)

	// Normalize 3-part `<conn>:<acct>:<item/thread>` keys case-insensitively on `<conn>:<acct>`
	// while preserving the exact case of the item/thread suffix.
	normCompositeSet := make(map[string]bool, len(keySet)*2)
	for k := range keySet {
		kTrim := strings.TrimSpace(k)
		if parts := strings.SplitN(kTrim, ":", 3); len(parts) == 3 {
			p0 := strings.ToLower(strings.TrimSpace(parts[0]))
			p1 := strings.ToLower(strings.TrimSpace(parts[1]))
			p2 := strings.TrimSpace(parts[2])
			if p0 != "" && p2 != "" {
				normCompositeSet[p0+":"+p1+":"+p2] = true
				normCompositeSet[FormatThreadRef(p0, p1, p2)] = true
			}
		}
	}

	matchCandidate := func(raw string) bool {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return false
		}
		if keySet[raw] {
			return true
		}
		if cLower != "" {
			comp := cLower + ":" + aLower + ":" + raw
			ref := FormatThreadRef(cLower, aLower, raw)
			if keySet[comp] || keySet[ref] || normCompositeSet[comp] || normCompositeSet[ref] {
				return true
			}
			if rawALower != aLower {
				compRaw := cLower + ":" + rawALower + ":" + raw
				refRaw := FormatThreadRef(cLower, rawALower, raw)
				if keySet[compRaw] || keySet[refRaw] || normCompositeSet[compRaw] || normCompositeSet[refRaw] {
					return true
				}
			}
		}
		return false
	}

	if matchCandidate(ev.Metadata["item_key"]) || matchCandidate(ev.Metadata["item_id"]) || matchCandidate(ev.Metadata["thread_key"]) {
		return true
	}
	for _, cid := range strings.Split(ev.Metadata["coalesced_item_ids"], ",") {
		if matchCandidate(cid) {
			return true
		}
	}
	return false
}

package outbox

import (
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

// HasLivePendingProposal reports whether `it` references any currently pending (non-expired)
// proposal after following restagedFrom/supersededBy forwarding edges (RFC-0039 M15).
// Uses pure-read ListReadOnly and SummarizeInterventions.
func HasLivePendingProposal(vaultDir string, it OutboxItem, now time.Time) (bool, error) {
	rawRefs := RawProposalRefs(it)
	if len(rawRefs) == 0 {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	pending, newlyExp, err := approvals.ListReadOnly(vaultDir, now)
	if err != nil {
		return false, err
	}
	if len(pending) == 0 {
		return false, nil
	}
	pendSet := make(map[string]bool, len(pending))
	for _, p := range pending {
		pendSet[strings.TrimSpace(p.ID)] = true
	}
	sum, err := approvals.SummarizeInterventions(vaultDir, pending, newlyExp, time.Duration(ExpiredProposalLookbackDays)*24*time.Hour, now)
	if err != nil {
		// Fall back to direct pending check without forwarding.
		for _, r := range rawRefs {
			if pendSet[r] {
				return true, nil
			}
		}
		return false, nil
	}
	for _, r := range rawRefs {
		if pendSet[r] {
			return true, nil
		}
		if fwd, cycle := ResolveProposalRef(r, sum.ForwardedTo); !cycle && pendSet[fwd] {
			return true, nil
		}
	}
	return false, nil
}

// ReconcileSettledProposals closes open outbox items whose referenced proposals are all approved
// or reconciled (or D6 pulse items for settled proposals) under RankOutbox = 60 (RFC-0039 M15).
// Strictly reads approvals outside RankOutbox before acquiring RankOutbox.
func ReconcileSettledProposals(vaultDir string, now time.Time) (int, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	pending, newlyExp, err := approvals.ListReadOnly(vaultDir, now)
	if err != nil {
		return 0, err
	}
	expWin := time.Duration(ExpiredProposalLookbackDays) * 24 * time.Hour
	sum, err := approvals.SummarizeInterventions(vaultDir, pending, newlyExp, expWin, now)
	if err != nil {
		return 0, err
	}
	pendSet := make(map[string]bool, len(pending))
	for _, p := range pending {
		pendSet[strings.TrimSpace(p.ID)] = true
	}
	nowStr := now.UTC().Format(time.RFC3339)
	closed := 0
	err = WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil || len(items) == 0 {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			if IsClosedStatus(it.Status) {
				continue
			}
			rawRefs := RawProposalRefs(*it)
			if len(rawRefs) == 0 && !isD6ProposalPulse(*it) {
				continue
			}
			if isD6ProposalPulse(*it) {
				pid := strings.TrimPrefix(strings.TrimSpace(it.IncidentKey), "pulse:proposal:")
				if pid == "" && len(rawRefs) > 0 {
					pid = rawRefs[0]
				}
				if pid != "" && !pendSet[pid] && !sum.Expired7d[pid] {
					it.PrevStatus = it.Status
					it.Status = StatusExpired
					it.AutoClosedAt = nowStr
					it.AutoClosedReason = "condition_cleared"
					it.UpdatedAt = nowStr
					closed++
					dirty = true
				}
				continue
			}
			allSettled := true
			anyReconciled := false
			for _, r := range rawRefs {
				fwd, cycle := ResolveProposalRef(r, sum.ForwardedTo)
				if cycle || fwd == "" {
					allSettled = false
					break
				}
				if pendSet[fwd] || sum.Expired7d[fwd] {
					allSettled = false
					break
				}
				if sum.Reconciled[fwd] {
					anyReconciled = true
				} else if !sum.Approved[fwd] {
					allSettled = false
					break
				}
			}
			if allSettled && len(rawRefs) > 0 {
				it.PrevStatus = it.Status
				it.Status = StatusExpired
				it.AutoClosedAt = nowStr
				if anyReconciled {
					it.AutoClosedReason = "proposal_reconciled"
				} else {
					it.AutoClosedReason = "proposal_approved"
				}
				it.UpdatedAt = nowStr
				closed++
				dirty = true
			}
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	return closed, err
}

// ExpireItemsByID transitions the specified open item IDs to StatusExpired with AutoClosedAt/Reason under RankOutbox = 60.
func ExpireItemsByID(vaultDir string, reasonsByID map[string]string, now time.Time) ([]OutboxItem, error) {
	if len(reasonsByID) == 0 {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	var expired []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil || len(items) == 0 {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			reason, ok := reasonsByID[it.ID]
			if !ok || IsClosedStatus(it.Status) {
				continue
			}
			it.PrevStatus = it.Status
			it.Status = StatusExpired
			it.AutoClosedAt = nowStr
			it.AutoClosedReason = strings.TrimSpace(reason)
			it.SnoozeUntil = ""
			it.WakePredicate = nil
			it.UpdatedAt = nowStr
			expired = append(expired, *it)
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	return expired, err
}

// ExpireClearedPulseItems atomically transitions open pulse-emitted outbox items whose underlying
// condition has cleared (D9 cleared workspaces, D7 non-active waits when goalsVerified, D10 absent
// drafts when draftsVerified) to StatusExpired under RankOutbox = 60 (RFC-0039 §8.3-§8.4).
func ExpireClearedPulseItems(vaultDir string, clearedIncidents map[string]string, goalsVerified bool, activeWaitIncidents map[string]bool, draftsVerified bool, activeDraftIncidents map[string]bool, now time.Time) (int, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return 0, nil
	}
	if len(clearedIncidents) == 0 && !goalsVerified && !draftsVerified {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	closed := 0
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil || len(items) == 0 {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			if IsClosedStatus(it.Status) || strings.TrimSpace(it.SourceSkill) != "pulse" {
				continue
			}
			inc := strings.TrimSpace(it.IncidentKey)
			if inc == "" {
				continue
			}
			reason := ""
			if r, ok := clearedIncidents[inc]; ok {
				reason = strings.TrimSpace(r)
				if reason == "" {
					reason = "condition_cleared"
				}
			} else if goalsVerified && strings.HasPrefix(inc, "pulse:wait:") && !activeWaitIncidents[inc] {
				reason = "condition_cleared"
			} else if draftsVerified && strings.HasPrefix(inc, "pulse:draft:") && !activeDraftIncidents[inc] {
				reason = "condition_cleared"
			}
			if reason == "" {
				continue
			}
			it.PrevStatus = it.Status
			it.Status = StatusExpired
			it.AutoClosedAt = nowStr
			it.AutoClosedReason = reason
			it.SnoozeUntil = ""
			it.WakePredicate = nil
			it.UpdatedAt = nowStr
			closed++
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	return closed, err
}

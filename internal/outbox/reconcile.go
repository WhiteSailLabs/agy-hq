package outbox

import (
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/taint"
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

// LinkDraftOffer atomically links a newly staged owner-initiated draft proposal onto targetCardID
// under RankOutbox = 60, pruning terminal (rejected, terminally_superseded, expired) refs from both
// ProposalIDs and Decisions so reject -> re-draft -> approve settles cleanly (RFC-0042 §3.2).
// Pre-reads approvals/interventions strictly outside RankOutbox (zero nested locks).
func LinkDraftOffer(vaultDir, targetCardID string, prop approvals.Proposal, now time.Time) (bool, error) {
	targetCardID = strings.TrimSpace(targetCardID)
	propID := strings.TrimSpace(prop.ID)
	if strings.TrimSpace(vaultDir) == "" || targetCardID == "" || propID == "" {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now()
	}

	// Strictly read approvals & interventions BEFORE acquiring RankOutbox = 60.
	pending, newlyExp, err := approvals.ListReadOnly(vaultDir, now)
	if err != nil {
		return false, err
	}
	expWin := time.Duration(ExpiredProposalLookbackDays) * 24 * time.Hour
	sum, err := approvals.SummarizeInterventions(vaultDir, pending, newlyExp, expWin, now)
	if err != nil {
		return false, err
	}
	pendSet := make(map[string]bool, len(pending))
	for _, p := range pending {
		pendSet[strings.TrimSpace(p.ID)] = true
	}
	isTerminalRef := func(rawID string) bool {
		rawID = strings.TrimSpace(rawID)
		if rawID == "" || rawID == propID {
			return false
		}
		fwd, cycle := ResolveProposalRef(rawID, sum.ForwardedTo)
		if cycle || fwd == "" {
			return true
		}
		if pendSet[fwd] {
			return false
		}
		return sum.Rejected[fwd] || sum.SupersededTerminal[fwd] || sum.ExpiredAll[fwd] || sum.Failed[fwd]
	}

	propConn := strings.TrimSpace(prop.TargetConnector)
	propAcct := strings.TrimSpace(prop.TargetAccount)
	propThread := taint.NormThreadKey(propConn, prop.TargetThreadKey)
	nowStr := now.UTC().Format(time.RFC3339)
	linked := false

	err = WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		for i := range items {
			it := &items[i]
			if it.ID != targetCardID || IsClosedStatus(it.Status) {
				continue
			}
			// Verify (connector, account, threadKey) match; explicit Ring-0 draft_target_card_id
			// is permitted to link a tainted draft offer onto an untainted donor/daemon card.
			if itConn := strings.TrimSpace(it.Connector); itConn != "" && propConn != "" && !strings.EqualFold(itConn, propConn) {
				return nil
			}
			itAcct := strings.TrimSpace(it.Account)
			if itAcct != "" && propAcct != "" && !strings.EqualFold(itAcct, "default") && !strings.EqualFold(propAcct, "default") && !strings.EqualFold(itAcct, propAcct) {
				return nil
			}
			if itTK := strings.TrimSpace(it.ThreadKey); itTK != "" && propThread != "" {
				if taint.NormThreadKey(propConn, itTK) != propThread {
					return nil
				}
			}

			// Prune terminal refs from ProposalIDs and append propID (deduplicated).
			keptProps := make([]string, 0, len(it.ProposalIDs)+1)
			seen := make(map[string]bool, len(it.ProposalIDs)+1)
			for _, existing := range it.ProposalIDs {
				existing = strings.TrimSpace(existing)
				if existing == "" || seen[existing] || isTerminalRef(existing) {
					continue
				}
				seen[existing] = true
				keptProps = append(keptProps, existing)
			}
			if !seen[propID] {
				keptProps = append(keptProps, propID)
			}
			it.ProposalIDs = keptProps

			// Prune terminal proposal refs from Decisions too (RawProposalRefs unions both).
			if len(it.Decisions) > 0 {
				keptDecs := make([]DecisionOption, 0, len(it.Decisions))
				for _, d := range it.Decisions {
					if dp := strings.TrimSpace(d.ProposalID); dp != "" && isTerminalRef(dp) {
						continue
					}
					keptDecs = append(keptDecs, d)
				}
				it.Decisions = keptDecs
			}

			if it.Revision < 1 {
				it.Revision = 1
			}
			it.Revision++
			it.UpdatedAt = nowStr
			linked = true
			return SaveCanonicalUnlocked(vaultDir, items)
		}
		return nil
	})
	return linked, err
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

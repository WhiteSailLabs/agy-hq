package outbox

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

// Closed enum of safe 1-tap proactive DecisionOption action kinds (RFC-0027).
// Raw shell commands are structurally absent from the schema.
const (
	ActionApproveProposal    = "approve_proposal"
	ActionRejectProposal     = "reject_proposal"
	ActionRestageProposal    = "restage_proposal"
	ActionParkUntil          = "park_until"
	ActionDismissHandled     = "dismiss_handled"
	ActionDismissNoisy       = "dismiss_noisy"
	ActionSkipChecklist      = "skip_checklist"
	ActionPromoteGoal        = "promote_goal"
	ActionSpawnInvestigation = "spawn_investigation"
)

const MaxDecisionOptions = 4

// DecisionOption declares one safe 1-tap button on an OutboxItem.
type DecisionOption struct {
	ID              string `json:"id"`
	Label           string `json:"label"`
	Kind            string `json:"kind"`
	ProposalID      string `json:"proposalId,omitempty"`
	ProposalSHA     string `json:"proposalSha,omitempty"`
	Preview         string `json:"preview,omitempty"`
	GoalSlug        string `json:"goalSlug,omitempty"`
	ChecklistItemID string `json:"checklistItemId,omitempty"`
	ParkHorizon     string `json:"parkHorizon,omitempty"`
	SkillSlug       string `json:"skillSlug,omitempty"`
	Scope           string `json:"scope,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Recommended     bool   `json:"recommended,omitempty"`
}

var (
	reSafeSkillSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	reSafeOptID     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$`)
	validActionKind = map[string]bool{
		ActionApproveProposal:    true,
		ActionRejectProposal:     true,
		ActionRestageProposal:    true,
		ActionParkUntil:          true,
		ActionDismissHandled:     true,
		ActionDismissNoisy:       true,
		ActionSkipChecklist:      true,
		ActionPromoteGoal:        true,
		ActionSpawnInvestigation: true,
	}
)

// ValidateDecisionOptions validates, bounds, and sanitizes item.Decisions in place, enforcing
// Ring-0 taint safety so untrusted sessions cannot smuggle cross-proposal or arbitrary actions.
func ValidateDecisionOptions(item *OutboxItem) error {
	if item == nil || len(item.Decisions) == 0 {
		return nil
	}
	if len(item.Decisions) > MaxDecisionOptions {
		item.Decisions = item.Decisions[:MaxDecisionOptions]
	}
	allowedProposals := make(map[string]bool, len(item.ProposalIDs))
	for _, pid := range item.ProposalIDs {
		if p := strings.TrimSpace(pid); p != "" {
			allowedProposals[p] = true
		}
	}
	seenIDs := make(map[string]bool, len(item.Decisions))
	for i := range item.Decisions {
		opt := &item.Decisions[i]
		opt.ID = strings.TrimSpace(opt.ID)
		if opt.ID == "" {
			opt.ID = fmt.Sprintf("opt-%d", i+1)
		}
		if !reSafeOptID.MatchString(opt.ID) {
			return fmt.Errorf("invalid decision option id %q", opt.ID)
		}
		if seenIDs[opt.ID] {
			return fmt.Errorf("duplicate decision option id %q", opt.ID)
		}
		seenIDs[opt.ID] = true

		opt.Kind = strings.ToLower(strings.TrimSpace(opt.Kind))
		if !validActionKind[opt.Kind] {
			return fmt.Errorf("unsupported decision action kind %q", opt.Kind)
		}
		opt.Label = SanitizeAntiCue(opt.Label, 80)
		if opt.Label == "" {
			return fmt.Errorf("decision option %q requires non-empty label", opt.ID)
		}
		opt.Reason = SanitizeAntiCue(opt.Reason, 160)
		opt.GoalSlug = strings.TrimSpace(opt.GoalSlug)
		opt.ChecklistItemID = strings.TrimSpace(opt.ChecklistItemID)
		opt.ProposalID = strings.TrimSpace(opt.ProposalID)
		opt.ProposalSHA = strings.TrimSpace(opt.ProposalSHA)
		opt.ParkHorizon = strings.TrimSpace(opt.ParkHorizon)
		opt.SkillSlug = strings.TrimSpace(opt.SkillSlug)
		opt.Scope = strings.TrimSpace(opt.Scope)

		switch opt.Kind {
		case ActionApproveProposal, ActionRejectProposal, ActionRestageProposal:
			if opt.ProposalID == "" {
				return fmt.Errorf("decision %q (%s) requires proposalId", opt.ID, opt.Kind)
			}
			if item.Tainted && !allowedProposals[opt.ProposalID] {
				return fmt.Errorf("tainted outbox item may not reference unrelated proposal %q in decision %q", opt.ProposalID, opt.ID)
			}
		case ActionSkipChecklist:
			if opt.GoalSlug == "" || opt.ChecklistItemID == "" {
				return fmt.Errorf("decision %q (skip_checklist) requires goalSlug and checklistItemId", opt.ID)
			}
			if item.Tainted {
				return fmt.Errorf("tainted outbox item may not emit skip_checklist decision %q", opt.ID)
			}
		case ActionSpawnInvestigation:
			if item.Tainted {
				return fmt.Errorf("tainted outbox item may not emit spawn_investigation decision %q", opt.ID)
			}
			if !reSafeSkillSlug.MatchString(opt.SkillSlug) {
				return fmt.Errorf("decision %q (spawn_investigation) requires valid skillSlug", opt.ID)
			}
		case ActionPromoteGoal:
			if item.Tainted {
				return fmt.Errorf("tainted outbox item may not emit promote_goal decision %q", opt.ID)
			}
		case ActionParkUntil:
			if item.Tainted && opt.GoalSlug != "" {
				return fmt.Errorf("tainted outbox item may not emit park_until decision %q targeting a goal", opt.ID)
			}
			if opt.ParkHorizon == "" {
				opt.ParkHorizon = "24h"
			}
		}
	}
	return nil
}

// StampDecisionProposals unconditionally clears worker-supplied ProposalSHA and Preview values
// and stamps canonical SHA-256 + deterministic previews directly from pending approvals in Ring-0 (PR-3).
func StampDecisionProposals(vaultDir string, item *OutboxItem) {
	if item == nil || len(item.Decisions) == 0 {
		return
	}
	needsLookup := false
	for i := range item.Decisions {
		opt := &item.Decisions[i]
		opt.ProposalSHA = ""
		opt.Preview = ""
		if strings.TrimSpace(opt.ProposalID) != "" {
			needsLookup = true
		}
	}
	if !needsLookup || strings.TrimSpace(vaultDir) == "" {
		return
	}
	pending, err := approvals.List(vaultDir)
	if err != nil || len(pending) == 0 {
		return
	}
	byID := make(map[string]approvals.Proposal, len(pending))
	for _, p := range pending {
		byID[strings.TrimSpace(p.ID)] = p
	}
	for i := range item.Decisions {
		opt := &item.Decisions[i]
		pid := strings.TrimSpace(opt.ProposalID)
		if pid == "" {
			continue
		}
		prop, ok := byID[pid]
		if !ok {
			continue
		}
		opt.ProposalSHA = strings.TrimSpace(prop.SHA256)
		prev := strings.TrimSpace(approvals.DisplayCommand(prop.Command, prop.CommandArgv))
		if prev == "" {
			prev = strings.TrimSpace(prop.Summary)
		}
		opt.Preview = SanitizeAntiCue(prev, 160)
	}
}

// GetByID loads a single OutboxItem by ID.
func GetByID(vaultDir, id string) (OutboxItem, error) {
	items, err := LoadAll(vaultDir)
	if err != nil {
		return OutboxItem{}, err
	}
	id = strings.TrimSpace(id)
	for _, it := range items {
		if it.ID == id {
			return it, nil
		}
	}
	return OutboxItem{}, fmt.Errorf("outbox item %q not found", id)
}

// FindDecisionOption locates a DecisionOption on an OutboxItem by option ID.
func FindDecisionOption(item OutboxItem, optID string) (DecisionOption, bool) {
	optID = strings.TrimSpace(optID)
	for _, d := range item.Decisions {
		if d.ID == optID {
			return d, true
		}
	}
	return DecisionOption{}, false
}

// RecordDecisionOutcome updates an OutboxItem's lifecycle state after executing a DecisionOption.
func RecordDecisionOutcome(vaultDir, itemID, status, parkHorizon, snoozeUntil, reason, resultSummary string, now time.Time) (OutboxItem, error) {
	return mutateItem(vaultDir, itemID, now, func(it *OutboxItem, nowStr string) {
		it.Status = status
		if strings.TrimSpace(parkHorizon) != "" {
			it.ParkHorizon = strings.TrimSpace(parkHorizon)
		}
		if strings.TrimSpace(snoozeUntil) != "" {
			it.SnoozeUntil = strings.TrimSpace(snoozeUntil)
		}
		if strings.TrimSpace(reason) != "" {
			it.DismissReason = strings.TrimSpace(reason)
		}
		it.ActionResult = SanitizeAntiCue(resultSummary, 240)
		it.ActedAt = nowStr
		it.UpdatedAt = nowStr
	})
}

// SnoozeWithPredicate transitions an item to StatusSnoozed with an optional typed WakePredicate.
func SnoozeWithPredicate(vaultDir, itemID, snoozeUntil string, pred *WakePredicate, now time.Time) (OutboxItem, error) {
	if pred != nil {
		if err := ValidateWakePredicate(pred); err != nil {
			return OutboxItem{}, err
		}
		if strings.TrimSpace(snoozeUntil) == "" {
			snoozeUntil = strings.TrimSpace(pred.FallbackAt)
		}
	}
	if strings.TrimSpace(snoozeUntil) == "" {
		return OutboxItem{}, fmt.Errorf("snooze requires duration, snoozeUntil, or wakePredicate.fallbackAt")
	}
	return mutateItem(vaultDir, itemID, now, func(it *OutboxItem, nowStr string) {
		it.Status = StatusSnoozed
		it.SnoozeUntil = strings.TrimSpace(snoozeUntil)
		it.WakePredicate = pred
		it.FrontDeskDeferred = false
		if it.Revision < 1 {
			it.Revision = 1
		}
		it.Revision++
		it.ActedAt = nowStr
		it.UpdatedAt = nowStr
	})
}

// IsConsequentialDecision reports whether a DecisionOption represents an action beyond acknowledgement.
func IsConsequentialDecision(d DecisionOption) bool {
	switch strings.ToLower(strings.TrimSpace(d.Kind)) {
	case ActionApproveProposal, ActionRejectProposal, ActionRestageProposal,
		ActionSkipChecklist, ActionPromoteGoal, ActionSpawnInvestigation:
		return true
	case ActionParkUntil:
		return strings.TrimSpace(d.GoalSlug) != ""
	default:
		return false
	}
}

// UndoResolve restores a recently handled, dismissed, or expired item back to its prior open status.
func UndoResolve(vaultDir, itemID, restoreStatus string, now time.Time) (OutboxItem, error) {
	reqTarget := strings.TrimSpace(restoreStatus)
	return mutateItem(vaultDir, itemID, now, func(it *OutboxItem, nowStr string) {
		if it.Status != StatusActedHandled && it.Status != StatusDismissed && it.Status != StatusExpired {
			return
		}
		target := reqTarget
		if target != StatusPending && target != StatusDelivered {
			if it.Status == StatusExpired && (it.PrevStatus == StatusPending || it.PrevStatus == StatusDelivered) {
				target = it.PrevStatus
			} else {
				target = StatusDelivered
			}
		}
		it.Status = target
		it.DismissReason = ""
		it.ActedAt = ""
		it.AutoClosedAt = ""
		it.AutoClosedReason = ""
		it.PrevStatus = ""
		if it.Revision < 1 {
			it.Revision = 1
		}
		it.Revision++
		it.UpdatedAt = nowStr
	})
}

// ParseParkDurationOrTime resolves a ParkHorizon string ("24h", "72h", "2026-12-02", RFC3339) into an RFC3339 snooze time.
// Returns ("", true) when parkHorizon is a goal-relative "after:<slug>" horizon (handled by Goal/Pulse wakeup).
func ParseParkDurationOrTime(horizon string, now time.Time) (snoozeUntil string, isGoalRelative bool) {
	if now.IsZero() {
		now = time.Now()
	}
	h := strings.TrimSpace(horizon)
	if strings.HasPrefix(strings.ToLower(h), "after:") {
		return "", true
	}
	if d, err := time.ParseDuration(h); err == nil && d > 0 {
		return now.Add(d).UTC().Format(time.RFC3339), false
	}
	if t, err := time.Parse(time.RFC3339, h); err == nil {
		return t.UTC().Format(time.RFC3339), false
	}
	if t, err := time.Parse("2006-01-02", h); err == nil {
		return t.UTC().Format(time.RFC3339), false
	}
	return now.Add(24 * time.Hour).UTC().Format(time.RFC3339), false
}

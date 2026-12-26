package pulse

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/rsi"
)

// DecisionExecResult summarizes the 0-token execution of a DecisionOption on an OutboxItem.
type DecisionExecResult struct {
	ItemID         string `json:"itemId"`
	OptionID       string `json:"optionId"`
	Kind           string `json:"kind"`
	PreviousStatus string `json:"previousStatus,omitempty"`
	NewStatus      string `json:"newStatus"`
	NewProposalID  string `json:"newProposalId,omitempty"`
	EventID        string `json:"eventId,omitempty"`
	Summary        string `json:"summary"`
}

// DecisionSource identifies the trust boundary invoking ExecuteDecisionWithContext.
type DecisionSource string

const (
	DecisionSourceCLI        DecisionSource = "cli"
	DecisionSourceDaemonHTTP DecisionSource = "daemon_http"
)

// ErrDecisionConflict indicates a stale itemRevision or mismatched proposal SHA-256 (mapped to HTTP 409 Conflict).
var ErrDecisionConflict = errors.New("decision conflict")

// DecisionExecContext carries caller provenance and digest/revision binding for ExecuteDecisionWithContext.
type DecisionExecContext struct {
	Source              DecisionSource
	ExpectedProposalSHA string
	ExpectedRevision    int
}

func decisionSHAMatches(fullSHA, want string) bool {
	f := strings.ToLower(strings.TrimSpace(fullSHA))
	w := strings.ToLower(strings.TrimSpace(want))
	return len(w) >= 12 && len(w) <= len(f) && strings.HasPrefix(f, w)
}

func decisionExactSHAMatches(fullSHA, want string) bool {
	f := strings.ToLower(strings.TrimSpace(fullSHA))
	w := strings.ToLower(strings.TrimSpace(want))
	return len(f) == 64 && len(w) == 64 && subtle.ConstantTimeCompare([]byte(f), []byte(w)) == 1
}

// ExecuteDecision executes a validated DecisionOption on an OutboxItem in 0 LLM tokens
// under the fail-closed CLI caller context.
func ExecuteDecision(vaultDir, itemID, optID string, now time.Time) (DecisionExecResult, error) {
	return ExecuteDecisionWithContext(vaultDir, itemID, optID, DecisionExecContext{Source: DecisionSourceCLI}, now)
}

// ExecuteDecisionWithContext executes a validated DecisionOption on an OutboxItem in 0 LLM tokens,
// enforcing caller-source and taint boundaries on privileged decision kinds.
func ExecuteDecisionWithContext(vaultDir, itemID, optID string, ctx DecisionExecContext, now time.Time) (DecisionExecResult, error) {
	if now.IsZero() {
		now = time.Now()
	}
	item, err := outbox.GetByID(vaultDir, itemID)
	if err != nil {
		return DecisionExecResult{}, err
	}
	if ctx.ExpectedRevision > 0 {
		curRev := item.Revision
		if curRev < 1 {
			curRev = 1
		}
		if curRev != ctx.ExpectedRevision {
			return DecisionExecResult{}, fmt.Errorf("%w: outbox item %q revision mismatch (want %d, got %d)", ErrDecisionConflict, itemID, ctx.ExpectedRevision, curRev)
		}
	}
	if err := outbox.ValidateDecisionOptions(&item); err != nil {
		return DecisionExecResult{}, fmt.Errorf("decision validation failed: %w", err)
	}
	opt, ok := outbox.FindDecisionOption(item, optID)
	if !ok {
		return DecisionExecResult{}, fmt.Errorf("option %q not found on outbox item %q", optID, itemID)
	}

	prevStatus := item.Status
	if outbox.IsDueWake(item, nil, now) {
		prevStatus = outbox.StatusPending
	}
	res := DecisionExecResult{
		ItemID:         item.ID,
		OptionID:       opt.ID,
		Kind:           opt.Kind,
		PreviousStatus: prevStatus,
	}

	switch opt.Kind {
	case outbox.ActionApproveProposal:
		if ctx.Source != DecisionSourceDaemonHTTP {
			return res, fmt.Errorf("approve_proposal is not permitted via CLI `hq outbox act`; run `hq approve %s --sha256=<prefix>` or approve in HQ Console", opt.ProposalID)
		}
		if ctx.ExpectedRevision < 1 {
			return res, fmt.Errorf("%w: proposal %q requires itemRevision >= 1", ErrDecisionConflict, opt.ProposalID)
		}
		wantSHA := strings.TrimSpace(ctx.ExpectedProposalSHA)
		if wantSHA == "" {
			return res, fmt.Errorf("%w: proposal %q requires renderedProposalSHA256", ErrDecisionConflict, opt.ProposalID)
		}
		var pendingSHA string
		if pending, pErr := approvals.List(vaultDir); pErr == nil {
			for _, p := range pending {
				if p.ID == opt.ProposalID {
					pendingSHA = strings.TrimSpace(p.SHA256)
					break
				}
			}
		}
		if pendingSHA == "" {
			return res, fmt.Errorf("proposal %q not pending or missing sha256", opt.ProposalID)
		}
		if optSHA := strings.TrimSpace(opt.ProposalSHA); optSHA != "" && !decisionSHAMatches(pendingSHA, optSHA) {
			return res, fmt.Errorf("%w: proposal %q sha256 mismatch against decision option", ErrDecisionConflict, opt.ProposalID)
		}
		if !decisionExactSHAMatches(pendingSHA, wantSHA) {
			return res, fmt.Errorf("%w: proposal %q requires exact 64-hex renderedProposalSHA256 match", ErrDecisionConflict, opt.ProposalID)
		}
		outStr, aErr := approvals.ApproveFromTrustedDaemonWithSource(vaultDir, opt.ProposalID, pendingSHA, "daemon_pulse")
		if aErr != nil {
			return res, aErr
		}
		res.NewStatus = outbox.StatusActedHandled
		res.Summary = fmt.Sprintf("Approved proposal %s (%s)", opt.ProposalID, outbox.SanitizeAntiCue(outStr, 120))
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, "", "", "", res.Summary, now)
		return res, err

	case outbox.ActionRejectProposal:
		reason := opt.Reason
		if item.Tainted {
			reason = ""
		}
		if reason == "" {
			reason = "Rejected via decision card"
		}
		var rejectedRSIID string
		if pending, lErr := approvals.List(vaultDir); lErr == nil {
			for _, p := range pending {
				if p.ID == opt.ProposalID && p.Metadata != nil {
					rejectedRSIID = strings.TrimSpace(p.Metadata["rsiId"])
					break
				}
			}
		}
		if rErr := approvals.RejectProposalWithOptions(vaultDir, opt.ProposalID, approvals.RejectOptions{
			Reason:         reason,
			Source:         "daemon_pulse",
			SuppressResume: true,
		}); rErr != nil {
			return res, rErr
		}
		if rejectedRSIID != "" {
			_ = rsi.RecordTombstone(vaultDir, rejectedRSIID, reason)
		}
		// RFC-0039 D11: rejecting a draft is handled work, not noisy alert spam.
		res.NewStatus = outbox.StatusActedHandled
		res.Summary = fmt.Sprintf("Rejected proposal %s", opt.ProposalID)
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, "", "", reason, res.Summary, now)
		return res, err

	case outbox.ActionRestageProposal:
		fresh, rErr := approvals.RestageExpiredProposal(vaultDir, opt.ProposalID, now)
		if rErr != nil {
			return res, rErr
		}
		res.NewProposalID = fresh.ID
		res.NewStatus = outbox.StatusActedHandled
		res.Summary = fmt.Sprintf("Restaged %s as fresh 24h proposal %s", opt.ProposalID, fresh.ID)
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, "", "", "", res.Summary, now)
		return res, err

	case outbox.ActionParkUntil:
		horizon := strings.TrimSpace(opt.ParkHorizon)
		if horizon == "" {
			horizon = "24h"
		}
		if strings.TrimSpace(opt.GoalSlug) != "" {
			if item.Tainted {
				return res, fmt.Errorf("tainted outbox item may not park goal %q", opt.GoalSlug)
			}
			// If horizon is a relative duration like "24h", convert to RFC3339 for Goal.ParkedUntil
			goalHorizon := horizon
			if d, dErr := time.ParseDuration(horizon); dErr == nil && d > 0 {
				goalHorizon = now.Add(d).UTC().Format(time.RFC3339)
			}
			_, _ = kernel.ParkGoal(vaultDir, opt.GoalSlug, goalHorizon, now)
		}
		snoozeUntil, isGoalRel := outbox.ParseParkDurationOrTime(horizon, now)
		if isGoalRel {
			// Park outbox item until pulse D8 wakes it
			snoozeUntil = now.Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339)
		}
		res.NewStatus = outbox.StatusSnoozed
		res.Summary = fmt.Sprintf("Parked until %s", horizon)
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, horizon, snoozeUntil, "", res.Summary, now)
		return res, err

	case outbox.ActionDismissHandled:
		for _, pid := range item.ProposalIDs {
			_ = approvals.DismissExpiredProposal(vaultDir, pid, "Dismissed via decision card", now)
		}
		res.NewStatus = outbox.StatusActedHandled
		res.Summary = "Marked handled by user"
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, "", "", "", res.Summary, now)
		return res, err

	case outbox.ActionDismissNoisy:
		reason := opt.Reason
		if item.Tainted {
			reason = ""
		}
		if reason == "" {
			reason = "noisy: user muted similar alerts"
		}
		for _, pid := range item.ProposalIDs {
			_ = approvals.DismissExpiredProposal(vaultDir, pid, reason, now)
		}
		res.NewStatus = outbox.StatusDismissed
		res.Summary = "Dismissed as noisy (recorded for RSI tuning)"
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, "", "", reason, res.Summary, now)
		return res, err

	case outbox.ActionSkipChecklist:
		reason := opt.Reason
		if reason == "" {
			reason = "Skipped via decision button"
		}
		if _, _, sErr := kernel.SkipChecklistItem(vaultDir, opt.GoalSlug, opt.ChecklistItemID, reason, now); sErr != nil {
			return res, sErr
		}
		res.NewStatus = outbox.StatusActedHandled
		res.Summary = fmt.Sprintf("Skipped checklist item %s/%s", opt.GoalSlug, opt.ChecklistItemID)
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, "", "", "", res.Summary, now)
		return res, err

	case outbox.ActionPromoteGoal:
		if item.Tainted {
			return res, fmt.Errorf("tainted outbox item may not execute promote_goal")
		}
		if ctx.Source != DecisionSourceDaemonHTTP {
			return res, fmt.Errorf("promote_goal is only permitted via HQ Console HTTP")
		}
		slug := strings.TrimSpace(opt.GoalSlug)
		if slug == "" {
			slug = strings.TrimSpace(item.SuggestedSlug)
		}
		scope := strings.TrimSpace(opt.Scope)
		if scope == "" {
			scope = item.Scope
		}
		g, gErr := kernel.AddGoal(vaultDir, slug, item.Title, scope, "", now)
		if gErr != nil {
			return res, gErr
		}
		res.NewStatus = outbox.StatusPromoted
		res.Summary = fmt.Sprintf("Promoted to Goal %s", g.Slug)
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, "", "", "", res.Summary, now)
		return res, err

	case outbox.ActionSpawnInvestigation:
		if item.Tainted {
			return res, fmt.Errorf("tainted outbox item may not execute spawn_investigation")
		}
		if ctx.Source != DecisionSourceDaemonHTTP {
			return res, fmt.Errorf("spawn_investigation is only permitted via HQ Console HTTP")
		}
		scope := strings.TrimSpace(opt.Scope)
		if scope == "" {
			scope = item.Scope
		}
		if scope == "" {
			scope = opt.SkillSlug
		}
		ev, _, eErr := events.Enqueue(vaultDir, events.Event{
			Source:   "decision_action",
			DedupKey: fmt.Sprintf("decision:%s:%s", item.ID, opt.ID),
			ScopeKey: "decision:" + scope,
			Skill:    opt.SkillSlug,
			Title:    fmt.Sprintf("[Decision] %s (%s)", opt.Label, item.Title),
			Prompt:   fmt.Sprintf("Activate skill `%s` to investigate outbox item `%s` (%s): %s", opt.SkillSlug, item.ID, item.Title, item.Summary),
			Metadata: map[string]string{
				"outbox_id": item.ID,
				"option_id": opt.ID,
				"skill":     opt.SkillSlug,
			},
		}, now)
		if eErr != nil {
			return res, eErr
		}
		res.EventID = ev.ID
		res.NewStatus = outbox.StatusActedHandled
		res.Summary = fmt.Sprintf("Queued %s investigation event %s", opt.SkillSlug, ev.ID)
		_, err = outbox.RecordDecisionOutcome(vaultDir, item.ID, res.NewStatus, "", "", "", res.Summary, now)
		return res, err

	default:
		return res, fmt.Errorf("unsupported decision action kind %q", opt.Kind)
	}
}

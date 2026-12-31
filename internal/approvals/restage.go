package approvals

import (
	"fmt"
	"strings"
	"time"
)

// InterventionSummary is a single-pass summary of interventions.jsonl merged with in-memory
// pending and newly expired proposals from ListReadOnly (RFC-0039 §3.3, §8.2).
type InterventionSummary struct {
	Expired7d          map[string]bool
	ExpiredAll         map[string]bool
	Approved           map[string]bool
	Failed             map[string]bool
	Unknown            map[string]bool // timed-out executions with uncertain delivery (require reconciliation)
	Reconciled         map[string]bool
	Rejected           map[string]bool // includes stale_conflict
	SupersededTerminal map[string]bool // superseded without SupersededBy
	ForwardedTo        map[string]string
	ExpiredRecords     []InterventionRecord
	RestageHistory     map[string]Proposal `json:"-"`
}

// SummarizeInterventions reads interventions.jsonl once and merges `pending` and `newlyExpired`
// (from ListReadOnly) into the classification sets and unrestaged expired records within `within`.
func SummarizeInterventions(vaultDir string, pending, newlyExpired []Proposal, within time.Duration, now time.Time) (InterventionSummary, error) {
	if now.IsZero() {
		now = time.Now()
	}
	sum := InterventionSummary{
		Expired7d:          make(map[string]bool),
		ExpiredAll:         make(map[string]bool),
		Approved:           make(map[string]bool),
		Failed:             make(map[string]bool),
		Unknown:            make(map[string]bool),
		Reconciled:         make(map[string]bool),
		Rejected:           make(map[string]bool),
		SupersededTerminal: make(map[string]bool),
		ForwardedTo:        make(map[string]string),
	}
	recs, err := LoadInterventions(vaultDir)
	if err != nil {
		return sum, err
	}
	// Only retain ancestry for pending re-stages. The same log read supplies
	// ancestors older than the expired lane's display window.
	for _, p := range pending {
		if strings.TrimSpace(p.Metadata["restagedFrom"]) != "" {
			sum.RestageHistory = make(map[string]Proposal)
			break
		}
	}
	restagedOrResolved := make(map[string]bool)
	for _, r := range recs {
		pid := strings.TrimSpace(r.Proposal.ID)
		dec := strings.ToLower(strings.TrimSpace(r.Decision))
		if r.Proposal.Metadata != nil {
			if from := strings.TrimSpace(r.Proposal.Metadata["restagedFrom"]); from != "" && pid != "" {
				restagedOrResolved[from] = true
				sum.ForwardedTo[from] = pid
			}
		}
		if pid == "" {
			continue
		}
		if sum.RestageHistory != nil && (dec == "expired" || dec == "restaged" || dec == "superseded") {
			sum.RestageHistory[pid] = r.Proposal
		}
		switch {
		case r.ExecutionSucceeded():
			sum.Approved[pid] = true
		case r.ExecutionUnknown():
			sum.Unknown[pid] = true
		case r.ExecutionFailed():
			sum.Failed[pid] = true
		case dec == "reconciled_external":
			sum.Reconciled[pid] = true
		case dec == "rejected" || dec == "stale_conflict":
			sum.Rejected[pid] = true
		case dec == "expired":
			sum.ExpiredAll[pid] = true
		case dec == "expired_dismissed" || dec == "dismissed":
			sum.ExpiredAll[pid] = true
			restagedOrResolved[pid] = true
		case dec == "restaged":
			restagedOrResolved[pid] = true
			if sup := strings.TrimSpace(r.Proposal.SupersededBy); sup != "" {
				sum.ForwardedTo[pid] = sup
			}
		case dec == "superseded":
			restagedOrResolved[pid] = true
			if sup := strings.TrimSpace(r.Proposal.SupersededBy); sup != "" {
				sum.ForwardedTo[pid] = sup
			} else {
				sum.SupersededTerminal[pid] = true
			}
		}
	}
	for _, p := range pending {
		pid := strings.TrimSpace(p.ID)
		if p.Metadata != nil {
			if from := strings.TrimSpace(p.Metadata["restagedFrom"]); from != "" && pid != "" {
				restagedOrResolved[from] = true
				sum.ForwardedTo[from] = pid
			}
		}
	}
	for _, p := range newlyExpired {
		pid := strings.TrimSpace(p.ID)
		if p.Metadata != nil {
			if from := strings.TrimSpace(p.Metadata["restagedFrom"]); from != "" && pid != "" {
				restagedOrResolved[from] = true
				sum.ForwardedTo[from] = pid
			}
		}
		if pid != "" {
			sum.ExpiredAll[pid] = true
			if sum.RestageHistory != nil {
				sum.RestageHistory[pid] = p
			}
		}
	}

	seen := make(map[string]bool)
	for i := len(recs) - 1; i >= 0; i-- {
		r := recs[i]
		pid := strings.TrimSpace(r.Proposal.ID)
		if strings.ToLower(strings.TrimSpace(r.Decision)) != "expired" || pid == "" {
			continue
		}
		if restagedOrResolved[pid] || seen[pid] {
			continue
		}
		if within > 0 {
			if ts, pErr := time.Parse(time.RFC3339, strings.TrimSpace(r.Timestamp)); pErr == nil && now.Sub(ts) > within {
				continue
			}
		}
		seen[pid] = true
		sum.Expired7d[pid] = true
		sum.ExpiredRecords = append(sum.ExpiredRecords, r)
	}
	for _, p := range newlyExpired {
		pid := strings.TrimSpace(p.ID)
		if pid == "" || restagedOrResolved[pid] || seen[pid] {
			continue
		}
		expTS := strings.TrimSpace(p.ExpiresAt)
		if expTS == "" {
			expTS = now.UTC().Format(time.RFC3339)
		}
		if within > 0 {
			if ts, pErr := time.Parse(time.RFC3339, expTS); pErr == nil && now.Sub(ts) > within {
				continue
			}
		}
		seen[pid] = true
		sum.Expired7d[pid] = true
		cp := p
		cp.Status = "expired"
		sum.ExpiredRecords = append(sum.ExpiredRecords, InterventionRecord{
			Timestamp: expTS,
			Decision:  "expired",
			Proposal:  cp,
			Output:    fmt.Sprintf("Proposal auto-expired at %s (TTL exceeded)", expTS),
		})
	}
	return sum, nil
}

// ListExpiredProposals returns expired InterventionRecords from interventions.jsonl that have not yet
// been restaged or explicitly superseded. When within > 0, limits results to records within that age.
func ListExpiredProposals(vaultDir string, within time.Duration, now time.Time) ([]InterventionRecord, error) {
	if now.IsZero() {
		now = time.Now()
	}
	recs, err := LoadInterventions(vaultDir)
	if err != nil {
		return nil, err
	}
	restagedOrResolved := make(map[string]bool)
	for _, r := range recs {
		if r.Decision == "restaged" || r.Decision == "expired_dismissed" || r.Decision == "dismissed" {
			restagedOrResolved[r.Proposal.ID] = true
		}
		if r.Proposal.Metadata != nil {
			if from := strings.TrimSpace(r.Proposal.Metadata["restagedFrom"]); from != "" {
				restagedOrResolved[from] = true
			}
		}
	}
	// Also check currently pending proposals for restagedFrom metadata.
	if pending, pErr := List(vaultDir); pErr == nil {
		for _, p := range pending {
			if p.Metadata != nil {
				if from := strings.TrimSpace(p.Metadata["restagedFrom"]); from != "" {
					restagedOrResolved[from] = true
				}
			}
		}
	}

	var out []InterventionRecord
	seen := make(map[string]bool)
	for i := len(recs) - 1; i >= 0; i-- {
		r := recs[i]
		if r.Decision != "expired" || r.Proposal.ID == "" {
			continue
		}
		if restagedOrResolved[r.Proposal.ID] || seen[r.Proposal.ID] {
			continue
		}
		if within > 0 {
			if ts, pErr := time.Parse(time.RFC3339, r.Timestamp); pErr == nil && now.Sub(ts) > within {
				continue
			}
		}
		seen[r.Proposal.ID] = true
		out = append(out, r)
	}
	return out, nil
}

// FindUnrestagedExpiredOfferForThread finds the most recent expired, unrestaged proposal targeting
// (connector, account, threadKey) within `within` (or any age when within <= 0).
func FindUnrestagedExpiredOfferForThread(vaultDir, connector, account, threadKey string, within time.Duration, now time.Time) *InterventionRecord {
	tk := strings.TrimSpace(threadKey)
	if tk == "" {
		return nil
	}
	expired, err := ListExpiredProposals(vaultDir, within, now)
	if err != nil {
		return nil
	}
	conn := strings.ToLower(strings.TrimSpace(connector))
	acct := strings.ToLower(strings.TrimSpace(account))
	for _, rec := range expired {
		p := rec.Proposal
		if strings.TrimSpace(p.TargetThreadKey) != tk {
			continue
		}
		if conn != "" && p.TargetConnector != "" && !strings.EqualFold(strings.TrimSpace(p.TargetConnector), conn) {
			continue
		}
		if acct != "" && p.TargetAccount != "" && !strings.EqualFold(strings.TrimSpace(p.TargetAccount), acct) {
			continue
		}
		cp := rec
		return &cp
	}
	return nil
}

// RestageExpiredProposal mints a fresh 24h pending Proposal from an expired proposal in interventions.jsonl
// in 0 LLM tokens, checking RegisteredApplyPrecondition first to reject stale thread replies.
func RestageExpiredProposal(vaultDir, expiredID string, now time.Time) (Proposal, error) {
	expiredID = strings.TrimSpace(expiredID)
	if err := ValidateProposalID(expiredID); err != nil {
		return Proposal{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	// R3-1: flush any pending proposal visible via ListReadOnly's newlyExpired before reading interventions.
	_, _ = ExpireStaleProposals(vaultDir, now)
	recs, err := LoadInterventions(vaultDir)
	if err != nil {
		return Proposal{}, err
	}
	var target *Proposal
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Decision == "expired" && recs[i].Proposal.ID == expiredID {
			cp := recs[i].Proposal
			target = &cp
			break
		}
	}
	if target == nil {
		return Proposal{}, fmt.Errorf("expired proposal %q not found in interventions log", expiredID)
	}
	// Reject restaging if the original proposal relied on an ephemeral {{payload_file}} that was purged on expiry.
	for _, a := range target.CommandArgv {
		if strings.Contains(a, "{{payload_file}}") {
			return Proposal{}, fmt.Errorf("expired proposal %s used an ephemeral payload file purged at expiry; re-stage a fresh draft", expiredID)
		}
	}
	if RegisteredApplyPrecondition != nil {
		if preErr := RegisteredApplyPrecondition(vaultDir, *target); preErr != nil {
			return Proposal{}, fmt.Errorf("cannot restage %s (thread state changed): %w", expiredID, preErr)
		}
	}

	meta := make(map[string]string, len(target.Metadata)+2)
	for k, v := range target.Metadata {
		meta[k] = v
	}
	delete(meta, "expiresAt")
	meta["restagedFrom"] = expiredID
	meta["restagedAt"] = now.UTC().Format(time.RFC3339)

	resumeOnDecide := target.ResumeOnDecide
	if target.ActionType == "connector_offer" && strings.TrimSpace(target.ContinuationNote) == "" {
		resumeOnDecide = false
	}

	fresh, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:       target.ActionType,
		Summary:          target.Summary,
		Command:          target.Command,
		CommandArgv:      append([]string(nil), target.CommandArgv...),
		WorkDir:          target.WorkDir,
		ConversationID:   target.ConversationID,
		TargetConnector:  target.TargetConnector,
		TargetAccount:    target.TargetAccount,
		TargetThreadKey:  target.TargetThreadKey,
		ResumeOnDecide:   resumeOnDecide,
		ContinuationNote: target.ContinuationNote,
		OriginSkill:      target.OriginSkill,
		Metadata:         meta,
	})
	if err != nil {
		return Proposal{}, err
	}

	expiredCopy := *target
	expiredCopy.SupersededBy = fresh.ID
	appendIntervention(vaultDir, InterventionRecord{
		Timestamp: now.UTC().Format(time.RFC3339),
		Decision:  "restaged",
		Proposal:  expiredCopy,
		Output:    "Restaged as " + fresh.ID,
	})
	return fresh, nil
}

// DismissExpiredProposal permanently marks an expired proposal in interventions.jsonl as dismissed
// so it no longer surfaces in `hq approvals expired`, Morning Brief, or the Live Console.
func DismissExpiredProposal(vaultDir, expiredID, reason string, now time.Time) error {
	expiredID = strings.TrimSpace(expiredID)
	if err := ValidateProposalID(expiredID); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now()
	}
	// R3-1: flush any pending proposal visible via ListReadOnly's newlyExpired before reading interventions.
	_, _ = ExpireStaleProposals(vaultDir, now)
	recs, err := LoadInterventions(vaultDir)
	if err != nil {
		return err
	}
	var target *Proposal
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Decision == "expired" && recs[i].Proposal.ID == expiredID {
			cp := recs[i].Proposal
			target = &cp
			break
		}
	}
	if target == nil {
		return fmt.Errorf("expired proposal %q not found in interventions log", expiredID)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "Dismissed by user"
	}
	expiredCopy := *target
	expiredCopy.Status = "dismissed"
	appendIntervention(vaultDir, InterventionRecord{
		Timestamp: now.UTC().Format(time.RFC3339),
		Decision:  "expired_dismissed",
		Proposal:  expiredCopy,
		Output:    reason,
	})
	return nil
}

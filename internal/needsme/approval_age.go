package needsme

import (
	"fmt"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/store"
)

// ApprovalAge holds display-only timing and re-stage evidence for a pending decision.
type ApprovalAge struct {
	Since      string
	Label      string
	Warn       bool
	Restaged   bool
	Original   string
	Comparison string
}

func approvalAges(vaultDir string, pending []approvals.Proposal, now time.Time) map[string]ApprovalAge {
	var history map[string]approvals.Proposal
	ages := make(map[string]ApprovalAge, len(pending))
	for _, p := range pending {
		var age ApprovalAge
		if created, ok := store.ParseRFC3339(p.CreatedAt); ok && !created.After(now) {
			age.Since = p.CreatedAt
			d := now.Sub(created)
			mins := int(d / time.Minute)
			switch {
			case mins == 0:
				age.Label = "<1m"
			case mins < 60:
				age.Label = fmt.Sprintf("%dm", mins)
			default:
				age.Label = fmt.Sprintf("%dh %02dm", mins/60, mins%60)
			}
			if end, ok := store.ParseRFC3339(p.ExpiresAt); ok && end.After(created) {
				age.Warn = d >= end.Sub(created)/2
			}
		}
		if from := strings.TrimSpace(p.Metadata["restagedFrom"]); from != "" {
			age.Restaged = true
			age.Comparison = "original unavailable"
			if history == nil {
				history = make(map[string]approvals.Proposal)
				records, _ := approvals.LoadInterventions(vaultDir)
				for _, rec := range records {
					if rec.Decision == "expired" {
						history[rec.Proposal.ID] = rec.Proposal
					}
				}
			}
			// Follow repeated re-stages back to the first expired proposal.
			for n := 0; n < len(history); n++ {
				orig, ok := history[from]
				if !ok {
					break
				}
				if from = strings.TrimSpace(orig.Metadata["restagedFrom"]); from != "" {
					continue
				}
				if _, ok := store.ParseRFC3339(orig.CreatedAt); ok {
					age.Original = orig.CreatedAt
				}
				// Expiry changes on every re-stage. Compare the remaining inputs on copies.
				current := p
				current.ExpiresAt = ""
				orig.ExpiresAt = ""
				age.Comparison = "payload unchanged"
				if approvals.ComputeProposalHashV2(orig) != approvals.ComputeProposalHashV2(current) {
					age.Comparison = "inputs changed since original"
				}
				break
			}
		}
		ages[p.ID] = age
	}
	return ages
}

func olderApproval(a, b ApprovalAge) bool {
	if a.Restaged != b.Restaged {
		return a.Restaged
	}
	if a.Restaged {
		changedA, changedB := a.Comparison != "payload unchanged", b.Comparison != "payload unchanged"
		if changedA != changedB {
			return changedA
		}
	}
	start := func(age ApprovalAge) string {
		if age.Original != "" {
			return age.Original
		}
		return age.Since
	}
	ta, oka := store.ParseRFC3339(start(a))
	tb, okb := store.ParseRFC3339(start(b))
	if oka != okb {
		return oka
	}
	return oka && ta.Before(tb)
}

package needsme

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/store"
)

// ApprovalAge holds display-only timing and re-stage evidence for a pending decision.
type ApprovalAge struct {
	Since         string `json:"since"`
	Label         string `json:"label"`
	Warn          bool   `json:"warn"`
	Restaged      bool   `json:"restaged"`
	Original      string `json:"original"`
	Comparison    string `json:"comparison"`
	OriginalLabel string `json:"-"`
	SinceLabel    string `json:"-"`
	urgent        bool
}

// Compare only the material inputs. RestageExpiredProposal drops the payload
// file digest, resets expiry and normalizes legacy non-interactive offers.
// This display comparison never changes the approval's execution hash.
func sameApprovalInputs(a, b approvals.Proposal) bool {
	resume := func(p approvals.Proposal) bool {
		return p.ResumeOnDecide && (p.ActionType != "connector_offer" || strings.TrimSpace(p.ContinuationNote) != "")
	}
	for _, key := range []string{"draftPayload", "contentHash", "bodyPreview", "canonicalDiffPreview"} {
		if a.Metadata[key] != b.Metadata[key] {
			return false
		}
	}
	return a.ActionType == b.ActionType && a.Summary == b.Summary && a.Command == b.Command &&
		slices.Equal(a.CommandArgv, b.CommandArgv) && a.WorkDir == b.WorkDir &&
		a.TargetConnector == b.TargetConnector && a.TargetAccount == b.TargetAccount &&
		a.TargetThreadKey == b.TargetThreadKey && a.ConversationID == b.ConversationID &&
		resume(a) == resume(b) && a.ContinuationNote == b.ContinuationNote
}

func (card *SignCard) setWait(age ApprovalAge) {
	card.Wait = age
	// The browser refreshes elapsed minutes. Only structural changes need a new key.
	key := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%t|%t|%t|%s", age.Since, age.Original, age.Warn, age.Restaged, card.Urgent, age.Comparison)))
	card.Rev += fmt.Sprintf(":w%x", key[:6])
}

func approvalAges(history map[string]approvals.Proposal, pending []approvals.Proposal, now time.Time) map[string]ApprovalAge {
	ages := make(map[string]ApprovalAge, len(pending))
	for _, p := range pending {
		var age ApprovalAge
		if end, ok := store.ParseRFC3339(p.ExpiresAt); ok {
			age.urgent = end.Sub(now) <= 2*time.Hour
		}
		if created, ok := store.ParseRFC3339(p.CreatedAt); ok && !created.After(now) {
			age.Since = p.CreatedAt
			age.SinceLabel = formatStableTime(created, now.Location())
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
			// Follow repeated re-stages back to the first expired proposal.
			for n := 0; n < len(history); n++ {
				orig, ok := history[from]
				if !ok {
					break
				}
				if from = strings.TrimSpace(orig.Metadata["restagedFrom"]); from != "" {
					continue
				}
				if created, ok := store.ParseRFC3339(orig.CreatedAt); ok {
					age.OriginalLabel = formatStableTime(created, now.Location())
					age.Original = orig.CreatedAt
				}
				age.Comparison = "payload unchanged"
				if !sameApprovalInputs(orig, p) {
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
	if a.urgent != b.urgent {
		return a.urgent
	}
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

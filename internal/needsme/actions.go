package needsme

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

var reSafeGmailThreadKey = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

func effectiveEvidence(it outbox.OutboxItem) []outbox.EvidenceRef {
	ev := make([]outbox.EvidenceRef, 0, len(it.Evidence)+1)
	hasMailLink := false
	for _, e := range it.Evidence {
		u := strings.TrimSpace(e.URL)
		if u == "" {
			continue
		}
		if strings.Contains(strings.ToLower(u), "mail.google.com/") {
			hasMailLink = true
		}
		ev = append(ev, e)
	}
	if !hasMailLink && strings.EqualFold(strings.TrimSpace(it.Connector), "gmail") {
		tk := strings.TrimSpace(it.ThreadKey)
		if reSafeGmailThreadKey.MatchString(tk) {
			ev = append(ev, outbox.EvidenceRef{
				Label: "Open in Gmail",
				URL:   "https://mail.google.com/mail/u/0/#all/" + tk,
			})
		}
	}
	return ev
}

func hasSafeReader(it outbox.OutboxItem) bool {
	return it.Tainted && strings.TrimSpace(it.Connector) != "" && strings.TrimSpace(it.ThreadKey) != ""
}

func startTaskAction(cardID, mode, slot, label string) CardAction {
	if label == "" {
		label = "Start task"
	}
	return CardAction{
		Verb:      "start_task",
		Label:     label,
		Slot:      slot,
		Class:     "mutate",
		Origin:    "builtin",
		Mode:      mode,
		TargetKey: cardID,
	}
}

func deepResearchAction(itemID, slot string) CardAction {
	return CardAction{
		Verb:      "deep_research",
		Label:     "Deep Research",
		Slot:      slot,
		Class:     "mutate",
		Origin:    "builtin",
		TargetKey: itemID,
	}
}

func buildItemEntry(it outbox.OutboxItem, res outbox.ClassifyResult, now time.Time) ItemEntry {
	rev := it.Revision
	if rev < 1 {
		rev = 1
	}
	ageTS, ageOK := outbox.FreshClock(it)
	ageAt := ""
	ageFallback := ""
	if ageOK {
		ageAt = ageTS.UTC().Format(time.RFC3339)
		ageFallback = formatStableTime(ageTS, now.Location())
	}
	allEv := effectiveEvidence(it)
	var inlineEv, extraEv []outbox.EvidenceRef
	if len(allEv) > 3 {
		inlineEv = allEv[:3]
		extraEv = allEv[3:]
	} else {
		inlineEv = allEv
	}
	tag := strings.TrimSpace(it.Connector)
	if tag != "" && strings.TrimSpace(it.Account) != "" && !strings.EqualFold(it.Account, "default") {
		tag += " · " + strings.TrimSpace(it.Account)
	}
	if tag == "" {
		tag = strings.TrimSpace(it.SourceSkill)
	}
	if tag == "" {
		tag = "local"
	}
	inNextBrief := it.Tier == outbox.TierBriefRollup && (it.Status == outbox.StatusPending || res.DueWake)
	recommendation := store.TruncateRunesWithSuffix(strings.TrimSpace(it.PrepSummary), 160, "...")
	// Closed Ring-0 actions on LATER & Stale cards; strictly excluded from SIGN donors (RT-9).
	// Emit open_thread ("Safe reader") strictly on tainted cards with connector + thread.
	var actions []CardAction
	switch res.Disposition {
	case outbox.DispAskStale:
		if hasSafeReader(it) {
			actions = append(actions, CardAction{
				Verb:      "open_thread",
				Label:     "Safe reader",
				Slot:      "secondary",
				Class:     "nav",
				Origin:    "builtin",
				TargetKey: it.ID,
			})
		}
		actions = append(actions, CardAction{
			Verb:      "resolve_item",
			Label:     "Done",
			Slot:      "quiet",
			Class:     "mutate",
			Origin:    "builtin",
			TargetKey: it.ID,
		})
	case outbox.DispFYI:
		if hasSafeReader(it) {
			actions = append(actions, CardAction{
				Verb:      "open_thread",
				Label:     "Safe reader",
				Slot:      "secondary",
				Class:     "nav",
				Origin:    "builtin",
				TargetKey: it.ID,
			})
		}
		actions = append(actions,
			deepResearchAction(it.ID, "quiet"),
			CardAction{
				Verb:      "resolve_item",
				Label:     "Done",
				Slot:      "quiet",
				Class:     "mutate",
				Origin:    "builtin",
				TargetKey: it.ID,
			},
			CardAction{
				Verb:      "not_useful",
				Label:     "Not useful",
				Slot:      "quiet",
				Class:     "mutate",
				Origin:    "builtin",
				TargetKey: it.ID,
			},
		)
	case outbox.DispNotice:
		actions = []CardAction{
			deepResearchAction(it.ID, "quiet"),
			{
				Verb:      "resolve_item",
				Label:     "Done",
				Slot:      "quiet",
				Class:     "mutate",
				Origin:    "builtin",
				TargetKey: it.ID,
			},
			{
				Verb:      "not_useful",
				Label:     "Not useful",
				Slot:      "quiet",
				Class:     "mutate",
				Origin:    "builtin",
				TargetKey: it.ID,
			},
		}
	case outbox.DispIdea:
		actions = []CardAction{
			{
				Verb:      "promote_idea",
				Label:     "Promote",
				Slot:      "primary",
				Class:     "mutate",
				Origin:    "builtin",
				TargetKey: it.ID,
			},
			{
				Verb:      "snooze_idea",
				Label:     "Snooze 24h",
				Slot:      "secondary",
				Class:     "mutate",
				Origin:    "builtin",
				TargetKey: it.ID,
			},
			deepResearchAction(it.ID, "quiet"),
			{
				Verb:      "dismiss_idea",
				Label:     "Dismiss",
				Slot:      "quiet",
				Class:     "mutate",
				Origin:    "builtin",
				TargetKey: it.ID,
			},
		}
	case outbox.DispSnoozed:
		actions = []CardAction{
			{
				Verb:      "wake_item",
				Label:     "Wake now",
				Slot:      "secondary",
				Class:     "mutate",
				Origin:    "builtin",
				TargetKey: it.ID,
			},
			deepResearchAction(it.ID, "quiet"),
		}
	}
	return ItemEntry{
		Item:              it,
		Result:            res,
		Rev:               fmt.Sprintf("%d", rev),
		Recommendation:    recommendation,
		LikelyHandledHint: it.LikelyHandledHint,
		CleanWhyNow:       StripPrecheckWhyNow(it.WhyNow),
		SignalLabels:      mapSignalFlags(it.SignalFlags),
		SourceTag:         tag,
		AgeAt:             ageAt,
		AgeFallback:       ageFallback,
		HasBrief:          strings.TrimSpace(it.BriefRelPath) != "",
		InNextBrief:       inNextBrief,
		InlineEvidence:    inlineEv,
		ExtraEvidence:     extraEv,
		Actions:           actions,
	}
}

func buildSignGroups(
	vaultDir string,
	pending []approvals.Proposal,
	pendingSet map[string]bool,
	donorsByProp map[string][]ItemEntry,
	multiDonors []ItemEntry,
	multiDonorIDs map[string]bool,
	now time.Time,
) []SignGroup {
	if len(pending) == 0 {
		return nil
	}
	sorted := append([]approvals.Proposal(nil), pending...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ti, ei := store.ParseRFC3339(sorted[i].ExpiresAt)
		tj, ej := store.ParseRFC3339(sorted[j].ExpiresAt)
		if ei != ej {
			return ei
		}
		if ei && ej && !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return sorted[i].ID < sorted[j].ID
	})
	propByID := make(map[string]approvals.Proposal, len(sorted))
	for _, p := range sorted {
		propByID[p.ID] = p
	}
	sort.SliceStable(multiDonors, func(i, j int) bool {
		return donorBetter(multiDonors[i], multiDonors[j])
	})

	groupedProp := make(map[string]bool)
	var groups []SignGroup
	for _, donor := range multiDonors {
		var groupProps []approvals.Proposal
		for _, r := range donor.Result.ResolvedRefs {
			if pendingSet[r] && !groupedProp[r] {
				if p, ok := propByID[r]; ok {
					groupProps = append(groupProps, p)
				}
			}
		}
		if len(groupProps) < 2 {
			continue
		}
		sort.SliceStable(groupProps, func(i, j int) bool {
			ti, ei := store.ParseRFC3339(groupProps[i].ExpiresAt)
			tj, ej := store.ParseRFC3339(groupProps[j].ExpiresAt)
			if ei != ej {
				return ei
			}
			if ei && ej && !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return groupProps[i].ID < groupProps[j].ID
		})
		cpDonor := donor
		rows := make([]SignCard, 0, len(groupProps))
		groupCtxUpdated := false
		var earliestCreated time.Time
		hasEarliestCreated := false
		for idx, p := range groupProps {
			groupedProp[p.ID] = true
			if ts, ok := store.ParseRFC3339(p.CreatedAt); ok {
				if !hasEarliestCreated || ts.Before(earliestCreated) {
					earliestCreated = ts
					hasEarliestCreated = true
				}
			}
			sc := buildSignCard(vaultDir, p, &cpDonor, nil, now)
			if sc.ContextUpdated {
				groupCtxUpdated = true
			}
			sc.IndexInGroup = idx + 1
			sc.GroupSize = len(groupProps)
			rows = append(rows, sc)
		}
		if hasEarliestCreated {
			if _, latest := donorContextUpdatedAfter(&cpDonor, earliestCreated.Format(time.RFC3339)); latest != nil {
				cpDonor.LatestUpdate = latest
			}
		}
		groups = append(groups, SignGroup{
			ID:                  "sg-" + donor.Item.ID,
			IsMulti:             true,
			Donor:               &cpDonor,
			DonorTainted:        donor.Item.Tainted,
			GroupContextUpdated: groupCtxUpdated,
			Rows:                rows,
		})
	}

	for _, p := range sorted {
		if groupedProp[p.ID] {
			continue
		}
		cands := append([]ItemEntry(nil), donorsByProp[p.ID]...)
		sort.SliceStable(cands, func(i, j int) bool {
			return donorBetter(cands[i], cands[j])
		})
		var primary *ItemEntry
		var related []ItemEntry
		for i := range cands {
			if !multiDonorIDs[cands[i].Item.ID] {
				cp := cands[i]
				primary = &cp
				break
			}
		}
		for i := range cands {
			if primary == nil {
				cp := cands[i]
				primary = &cp
				continue
			}
			if cands[i].Item.ID == primary.Item.ID {
				continue
			}
			related = append(related, cands[i])
		}
		sc := buildSignCard(vaultDir, p, primary, related, now)
		groups = append(groups, SignGroup{
			ID:           "sg-" + p.ID,
			IsMulti:      false,
			Donor:        primary,
			DonorTainted: primary != nil && primary.Item.Tainted,
			Rows:         []SignCard{sc},
			Related:      related,
		})
	}

	sort.SliceStable(groups, func(i, j int) bool {
		ti, ei := store.ParseRFC3339(groups[i].Rows[0].ExpiresAt)
		tj, ej := store.ParseRFC3339(groups[j].Rows[0].ExpiresAt)
		if ei != ej {
			return ei
		}
		if ei && ej && !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return groups[i].ID < groups[j].ID
	})
	return groups
}

// suppressBrokenOfferCTAs hides the primary approve CTA on any pending connector_offer whose
// live manifest contract currently fails validation, preventing 1-click HTTP 500s on broken packs.
func suppressBrokenOfferCTAs(groups []SignGroup, broken map[string]string) {
	if len(broken) == 0 {
		return
	}
	for gi := range groups {
		for ri := range groups[gi].Rows {
			row := &groups[gi].Rows[ri]
			if !strings.EqualFold(strings.TrimSpace(row.Proposal.ActionType), "connector_offer") {
				continue
			}
			conn := strings.ToLower(strings.TrimSpace(row.Proposal.TargetConnector))
			act := ""
			if row.Proposal.Metadata != nil {
				act = strings.ToLower(strings.TrimSpace(row.Proposal.Metadata["action"]))
			}
			if conn == "" || act == "" {
				continue
			}
			if _, isBroken := broken[conn+":"+act]; !isBroken {
				continue
			}
			row.DirectApproveEligible = false
			filtered := make([]CardAction, 0, len(row.Actions))
			for _, a := range row.Actions {
				if a.Verb == "approve_proposal" {
					continue
				}
				filtered = append(filtered, a)
			}
			row.Actions = filtered
		}
	}
}

func donorBetter(a, b ItemEntry) bool {
	if a.Item.PrepCompleted != b.Item.PrepCompleted {
		return a.Item.PrepCompleted
	}
	aInt := strings.EqualFold(a.Item.Tier, outbox.TierInterrupt)
	bInt := strings.EqualFold(b.Item.Tier, outbox.TierInterrupt)
	if aInt != bInt {
		return aInt
	}
	ta, _ := outbox.FirstSurfacedAt(a.Item)
	tb, _ := outbox.FirstSurfacedAt(b.Item)
	if !ta.Equal(tb) {
		if a.Item.Tainted && b.Item.Tainted {
			return ta.Before(tb)
		}
		return ta.After(tb)
	}
	return a.Item.ID < b.Item.ID
}

func donorContextUpdatedAfter(donor *ItemEntry, propCreatedAt string) (bool, *outbox.ItemUpdate) {
	if donor == nil {
		return false, nil
	}
	propTS, okProp := store.ParseRFC3339(propCreatedAt)
	if !okProp {
		return false, nil
	}
	updated := false
	var latest *outbox.ItemUpdate
	var latestTS time.Time
	for i := range donor.Item.Updates {
		u := donor.Item.Updates[i]
		if uTS, ok := store.ParseRFC3339(u.At); ok && uTS.After(propTS) {
			updated = true
			if strings.TrimSpace(u.Summary) != "" && (latest == nil || uTS.After(latestTS)) {
				cp := u
				latest = &cp
				latestTS = uTS
			}
		}
	}
	if seTS, ok := store.ParseRFC3339(donor.Item.SourceEventAt); ok && seTS.After(propTS) {
		updated = true
	}
	return updated, latest
}

func isDirectApproveEligible(p approvals.Proposal, untrusted bool, bodyPreview, explicitTarget, target, rsiID string) bool {
	if strings.TrimSpace(bodyPreview) == "" || len(p.RiskFlags) > 0 || strings.TrimSpace(rsiID) != "" || strings.TrimSpace(target) == "" {
		return false
	}
	actionType := strings.ToLower(strings.TrimSpace(p.ActionType))
	switch actionType {
	case "connector_offer":
		if p.HashVersion < 2 || strings.TrimSpace(p.PayloadSHA256) == "" {
			return false
		}
		if strings.TrimSpace(p.TargetThreadKey) == "" {
			return false
		}
		offerAct := ""
		replyTargetState := ""
		if p.Metadata != nil {
			offerAct = strings.ToLower(strings.TrimSpace(p.Metadata["action"]))
			replyTargetState = strings.ToLower(strings.TrimSpace(p.Metadata["replyTargetState"]))
		}
		if replyTargetState == "needs_owner" || replyTargetState == "not_replyable" {
			return false
		}
		switch offerAct {
		case "reply", "send_reply":
			// Reply offers MUST carry an explicit verified recipient/channel target
			// (never qualify via the "connector · account" display fallback).
			return strings.TrimSpace(explicitTarget) != ""
		case "comment":
			return true
		default:
			return false
		}
	case "gchat_send":
		if untrusted || p.Metadata == nil {
			return false
		}
		if strings.TrimSpace(p.Metadata["draftId"]) == "" || strings.TrimSpace(p.Metadata["contentHash"]) == "" {
			return false
		}
		if strings.TrimSpace(p.Metadata["threadId"]) == "" || strings.TrimSpace(p.Metadata["draftPayload"]) == "" {
			return false
		}
		return true
	default:
		return false
	}
}

func signPrimaryApproveLabel(p approvals.Proposal, directEligible bool) string {
	if !directEligible {
		return "Approve"
	}
	actionType := strings.ToLower(strings.TrimSpace(p.ActionType))
	if actionType == "connector_offer" && p.Metadata != nil {
		offerAct := strings.ToLower(strings.TrimSpace(p.Metadata["action"]))
		draftOnly := strings.EqualFold(strings.TrimSpace(p.Metadata["deliveryMode"]), "draft_only")
		switch offerAct {
		case "comment":
			if draftOnly {
				return "Save comment draft"
			}
			return "Send comment"
		case "reply", "send_reply":
			if draftOnly {
				return "Save reply draft"
			}
			return "Send reply"
		}
	}
	if actionType == "gchat_send" {
		return "Send message"
	}
	return "Approve"
}

func buildSignCard(vaultDir string, p approvals.Proposal, donor *ItemEntry, related []ItemEntry, now time.Time) SignCard {
	sha64 := strings.TrimSpace(p.SHA256)
	sha12 := sha64
	if len(sha12) > 12 {
		sha12 = sha12[:12]
	}
	bodyPreview := ""
	rsiID := ""
	explicitTarget := ""
	if p.Metadata != nil {
		draftPayload := strings.TrimSpace(p.Metadata["draftPayload"])
		bodyPreview = strings.TrimSpace(p.Metadata["bodyPreview"])
		if draftPayload != "" && (bodyPreview == "" || strings.EqualFold(strings.TrimSpace(p.ActionType), "gchat_send") || len(draftPayload) > len(bodyPreview)) {
			bodyPreview = draftPayload
		}
		if bodyPreview == "" {
			if diffPrev := strings.TrimSpace(p.Metadata["canonicalDiffPreview"]); diffPrev != "" {
				var parts []string
				if gs := strings.TrimSpace(p.Metadata["gateSummary"]); gs != "" {
					parts = append(parts, "Gates: "+gs)
				}
				parts = append(parts, diffPrev)
				bodyPreview = strings.Join(parts, "\n\n")
			}
		}
		rsiID = strings.TrimSpace(p.Metadata["rsiId"])
		for _, k := range []string{"recipients", "spaceName", "recipient", "to", "target", "spaceId", "targetFiles"} {
			if v := strings.TrimSpace(p.Metadata[k]); v != "" {
				explicitTarget = v
				break
			}
		}
	}
	target := explicitTarget
	if target == "" && strings.TrimSpace(p.TargetConnector) != "" {
		target = strings.TrimSpace(p.TargetConnector)
		if strings.TrimSpace(p.TargetAccount) != "" && !strings.EqualFold(p.TargetAccount, "default") {
			target += " · " + strings.TrimSpace(p.TargetAccount)
		}
	}
	untrusted := approvals.IsUntrustedProposal(vaultDir, p)
	expAt := strings.TrimSpace(p.ExpiresAt)
	expLabel := ""
	urgent := false
	if ts, ok := store.ParseRFC3339(expAt); ok {
		expLabel = formatStableTime(ts, now.Location())
		if ts.Sub(now) <= 2*time.Hour {
			urgent = true
		}
	}
	rev := sha12
	ctxUpdated := false
	var cardDonor *ItemEntry
	if donor != nil {
		cpDonor := *donor
		upd, latest := donorContextUpdatedAfter(&cpDonor, p.CreatedAt)
		ctxUpdated = upd
		if latest != nil {
			cpDonor.LatestUpdate = latest
		}
		cardDonor = &cpDonor
		rev += ":d" + cpDonor.Rev
		if ctxUpdated {
			rev += ":u"
		}
	}
	directEligible := isDirectApproveEligible(p, untrusted, bodyPreview, explicitTarget, target, rsiID)
	// Strictly sign|nav actions on SIGN (RFC-0039 + RT-9).
	rejectLabel := "Reject"
	rejectCLI := "hq reject " + p.ID + " --dismiss"
	if rsiID != "" {
		rejectLabel = "Reject & tombstone"
		rejectCLI += " --tombstone"
	}
	actions := []CardAction{
		{
			Verb:       "approve_proposal",
			Label:      signPrimaryApproveLabel(p, directEligible),
			Slot:       "primary",
			Class:      "sign",
			Origin:     "builtin",
			ProposalID: p.ID,
			StaticCLI:  fmt.Sprintf("hq approve %s --sha256=%s", p.ID, sha64),
		},
		{
			Verb:       "reject_proposal",
			Label:      rejectLabel,
			Slot:       "secondary",
			Class:      "sign",
			Origin:     "builtin",
			ProposalID: p.ID,
			StaticCLI:  rejectCLI,
		},
	}
	var evidence []outbox.EvidenceRef
	if donor != nil {
		if hasSafeReader(donor.Item) {
			actions = append(actions, CardAction{
				Verb:      "open_thread",
				Label:     "Inspect thread",
				Slot:      "quiet",
				Class:     "nav",
				Origin:    "builtin",
				TargetKey: donor.Item.ID,
				StaticCLI: "Review prepared item " + donor.Item.ID,
			})
		}
		evidence = donor.InlineEvidence
	}
	actions = append(actions, CardAction{
		Verb:      "copy_id",
		Label:     "Copy proposal ID",
		Slot:      "overflow",
		Class:     "nav",
		Origin:    "builtin",
		TargetKey: p.ID,
	})
	return SignCard{
		ID:                    p.ID,
		Rev:                   rev,
		Proposal:              p,
		ActionType:            strings.TrimSpace(p.ActionType),
		Summary:               strings.TrimSpace(p.Summary),
		Target:                target,
		RiskTier:              strings.TrimSpace(p.RiskTier),
		RiskFlags:             append([]string(nil), p.RiskFlags...),
		BodyPreview:           bodyPreview,
		DisplayCommand:        strings.TrimSpace(approvals.DisplayCommand(p.Command, p.CommandArgv)),
		SHA256:                sha64,
		SHA12:                 sha12,
		ExpiresAt:             expAt,
		ExpiresLabel:          expLabel,
		Urgent:                urgent,
		Untrusted:             untrusted,
		DirectApproveEligible: directEligible,
		RSIID:                 rsiID,
		Donor:                 cardDonor,
		DonorTainted:          cardDonor != nil && cardDonor.Item.Tainted,
		ContextUpdated:        ctxUpdated,
		Related:               related,
		Actions:               actions,
		Evidence:              evidence,
	}
}

func buildTimedOutCards(vaultDir string, recs []approvals.InterventionRecord, donorsByProp map[string][]ItemEntry, now time.Time) []TimedOutCard {
	if len(recs) == 0 {
		return nil
	}
	out := make([]TimedOutCard, 0, len(recs))
	for _, rec := range recs {
		pid := strings.TrimSpace(rec.Proposal.ID)
		var donor *ItemEntry
		if cands := donorsByProp[pid]; len(cands) > 0 {
			cp := append([]ItemEntry(nil), cands...)
			sort.SliceStable(cp, func(i, j int) bool { return donorBetter(cp[i], cp[j]) })
			donor = &cp[0]
		}
		expTS := strings.TrimSpace(rec.Timestamp)
		expText := expTS
		if ts, ok := store.ParseRFC3339(expTS); ok {
			expText = formatStableTime(ts, now.Location())
		}
		out = append(out, TimedOutCard{
			ID:          pid,
			Record:      rec,
			ActionType:  strings.TrimSpace(rec.Proposal.ActionType),
			Summary:     strings.TrimSpace(rec.Proposal.Summary),
			ExpiredAt:   expTS,
			ExpiredText: expText,
			Untrusted:   approvals.IsUntrustedProposal(vaultDir, rec.Proposal),
			Donor:       donor,
			Actions: []CardAction{
				{
					Verb:       "restage_proposal",
					Label:      "Re-open 24h",
					Slot:       "primary",
					Class:      "sign",
					Origin:     "builtin",
					ProposalID: pid,
					StaticCLI:  "hq approvals restage " + pid,
				},
				{
					Verb:       "dismiss_expired",
					Label:      "Drop",
					Slot:       "quiet",
					Class:      "mutate",
					Origin:     "builtin",
					ProposalID: pid,
					StaticCLI:  "hq approvals dismiss " + pid,
				},
			},
		})
	}
	return out
}

func buildAskCard(entry ItemEntry, matchLinkRuleURL func(string) (string, string, string, bool), now time.Time) Card {
	it := entry.Item
	inShort := strings.TrimSpace(it.InShort)
	prepSummary := strings.TrimSpace(it.PrepSummary)
	bodyIsRec := inShort == "" && prepSummary != ""
	recommendation := store.TruncateRunesWithSuffix(prepSummary, 160, "...")
	if bodyIsRec {
		recommendation = prepSummary
	}
	body := inShort
	if body == "" {
		body = prepSummary
	}
	if body == "" {
		body = store.TruncateRunesWithSuffix(strings.TrimSpace(it.Summary), 280, "...")
	}
	var dlTS time.Time
	dlAt := strings.TrimSpace(it.DeadlineAt)
	dlText := ""
	dlChip := ""
	overdue := false
	dueSoon := false
	urgent := it.Critical && !it.Tainted
	if ts, ok := store.ParseRFC3339(dlAt); ok {
		dlTS = ts
		dlText = formatStableTime(ts, now.Location())
		if it.DeadlineCorroborated && !it.Tainted {
			if now.After(ts) {
				overdue = true
				urgent = true
				dlChip = "overdue"
			} else if ts.Sub(now) <= 24*time.Hour {
				dueSoon = true
				dlChip = "due"
				if ts.Sub(now) <= 2*time.Hour {
					urgent = true
				}
			} else {
				dlChip = "due"
			}
		} else {
			dlChip = "claimed"
		}
	}
	railTone := "neutral"
	if overdue || (it.Critical && !it.Tainted) {
		railTone = "danger"
	} else if dueSoon || urgent {
		railTone = "warn"
	}
	mutable := false
	muteKey := ""
	if !it.Tainted && !it.Critical && pulse.IsMutableDetector(it.Detector, it.IncidentKey) {
		if _, k, err := pulse.DeriveMuteKeyFromOutbox(it.Detector, it.IncidentKey); err == nil {
			mutable = true
			muteKey = k
		}
	}
	actions := buildAskActions(it, entry.Result.LiveDecisions, entry.ExtraEvidence, mutable, muteKey)
	startRefs := ExtractStartTaskRefs(it, matchLinkRuleURL)
	startPreset := DeriveStartTaskPreset(startRefs)
	var latestUpdate *outbox.ItemUpdate
	if len(it.Updates) > 0 && !it.LikelyHandledHint {
		u := it.Updates[len(it.Updates)-1]
		uSum := strings.TrimSpace(u.Summary)
		if uSum != "" {
			norm := func(s string) string {
				return strings.ToLower(strings.Join(strings.Fields(s), " "))
			}
			uNorm := norm(uSum)
			if strings.TrimSpace(u.ThreadRef) != "" || (uNorm != norm(recommendation) && uNorm != norm(body)) {
				cp := u
				latestUpdate = &cp
			}
		}
	}
	freshTS, _ := outbox.FreshClock(it)
	cpItem := it
	return Card{
		ID:                   it.ID,
		Kind:                 "ask",
		Rev:                  entry.Rev,
		ItemRev:              it.Revision,
		Title:                strings.TrimSpace(it.Title),
		Recommendation:       recommendation,
		Body:                 body,
		BodyIsRecommendation: bodyIsRec,
		WhyNow:               entry.CleanWhyNow,
		SourceTag:            entry.SourceTag,
		Tainted:              it.Tainted,
		Critical:             it.Critical,
		RailTone:             railTone,
		Overdue:              overdue,
		DueSoon:              dueSoon,
		Urgent:               urgent,
		DeadlineAt:           dlAt,
		DeadlineText:         dlText,
		DeadlineChip:         dlChip,
		MootHint:             entry.Result.MootHint,
		LikelyHandledHint:    it.LikelyHandledHint,
		DraftDiscarded:       entry.Result.DraftDiscarded,
		AgeAt:                entry.AgeAt,
		AgeFallback:          entry.AgeFallback,
		HasBrief:             entry.HasBrief,
		BriefItemID:          it.ID,
		SignalLabels:         entry.SignalLabels,
		InlineEvidence:       entry.InlineEvidence,
		ExtraEvidence:        entry.ExtraEvidence,
		Updates:              it.Updates,
		LatestUpdate:         latestUpdate,
		Status:               it.Status,
		Mutable:              mutable,
		MuteKey:              muteKey,
		Item:                 &cpItem,
		Actions:              actions,
		StartTaskRefs:        startRefs,
		StartTaskPreset:      startPreset,
		sortOverdue:          overdue,
		sortDueSoon:          dueSoon,
		sortDeadline:         dlTS,
		sortCritTrust:        it.Critical && !it.Tainted,
		sortFresh:            freshTS,
		sortRelevance:        it.RelevanceScore,
	}
}

func buildAskActions(it outbox.OutboxItem, liveDecs []outbox.DecisionOption, extraEv []outbox.EvidenceRef, mutable bool, muteKey string) []CardAction {
	var cons []outbox.DecisionOption
	for _, d := range liveDecs {
		if d.Kind == outbox.ActionApproveProposal {
			continue
		}
		if outbox.IsConsequentialDecision(d) {
			cons = append(cons, d)
		}
	}
	sort.SliceStable(cons, func(i, j int) bool {
		if cons[i].Recommended != cons[j].Recommended {
			return cons[i].Recommended
		}
		return false
	})
	var actions []CardAction
	startAct := startTaskAction(it.ID, "ask", "primary", "Start task")
	if len(cons) == 0 {
		// Case C default unpinned ask: Primary = Start task, Secondary = Deep Research (displaced by route/draft/reader in deriveViewRouting).
		actions = append(actions, startAct, deepResearchAction(it.ID, "secondary"))
	} else {
		// Case A stored consequential decision: Primary = recommended outbox_act, Secondary = Start task, extra outbox_act in overflow.
		startAct.Slot = "secondary"
		actions = append(actions, decisionToCardAction(it.ID, cons[0], "primary"), startAct)
		for _, extra := range cons[1:] {
			actions = append(actions, decisionToCardAction(it.ID, extra, "overflow"))
		}
		actions = append(actions, deepResearchAction(it.ID, "overflow"))
	}
	actions = append(actions,
		CardAction{
			Verb:      "snooze_item",
			Label:     "Snooze",
			Slot:      "quiet",
			Class:     "mutate",
			Origin:    "builtin",
			TargetKey: it.ID,
			StaticCLI: fmt.Sprintf("hq outbox snooze %s --for=4h", it.ID),
		},
		CardAction{
			Verb:      "resolve_item",
			Label:     "Done",
			Slot:      "quiet",
			Class:     "mutate",
			Origin:    "builtin",
			TargetKey: it.ID,
			StaticCLI: "hq outbox resolve " + it.ID,
		},
	)
	if hasSafeReader(it) {
		actions = append(actions, CardAction{
			Verb:      "open_thread",
			Label:     "Safe reader",
			Slot:      "overflow",
			Class:     "nav",
			Origin:    "builtin",
			TargetKey: it.ID,
			StaticCLI: "Review prepared item " + it.ID,
		})
	}
	for _, ev := range extraEv {
		actions = append(actions, CardAction{
			Verb:      "open_source",
			Label:     ev.Label,
			Slot:      "overflow",
			Class:     "nav",
			Origin:    "builtin",
			TargetKey: ev.URL,
		})
	}
	if mutable && muteKey != "" {
		actions = append(actions, CardAction{
			Verb:      "mute_pulse",
			Label:     "Mute similar…",
			Slot:      "overflow",
			Class:     "mutate",
			Origin:    "builtin",
			TargetKey: muteKey,
			// StaticCLI intentionally omitted per §5.3 (no mute-creating CLI; field retained for CLI JSON compatibility).
		})
	}
	actions = append(actions,
		CardAction{
			Verb:      "copy_id",
			Label:     "Copy item ID",
			Slot:      "overflow",
			Class:     "nav",
			Origin:    "builtin",
			TargetKey: it.ID,
		},
	)
	return actions
}

func decisionToCardAction(itemID string, d outbox.DecisionOption, slot string) CardAction {
	// promote_goal, spawn_investigation, and approve_proposal are live-Console-only
	// (StaticCLI is retained for `hq outbox list --needs-me --json`).
	staticCLI := fmt.Sprintf("hq outbox act %s --option=%s", itemID, d.ID)
	switch d.Kind {
	case outbox.ActionApproveProposal, outbox.ActionPromoteGoal, outbox.ActionSpawnInvestigation:
		staticCLI = ""
	case outbox.ActionRestageProposal:
		staticCLI = "hq approvals restage " + d.ProposalID
	}
	return CardAction{
		Verb:       "outbox_act",
		Label:      d.Label,
		Slot:       slot,
		Class:      "mutate",
		Origin:     "stored",
		OptionID:   d.ID,
		ProposalID: d.ProposalID,
		StaticCLI:  staticCLI,
		TargetKey:  itemID,
	}
}

func buildWaitCard(ow kernel.OverdueWaitingSummary, donor *ItemEntry, now time.Time) Card {
	w := ow.Waiting
	cardID := fmt.Sprintf("wait:%s:%s", ow.GoalSlug, w.ID)
	muteKey := fmt.Sprintf("d7:wait:%s:%s", ow.GoalSlug, w.ID)
	absorbKey := fmt.Sprintf("pulse:wait:%s:%s", ow.GoalSlug, w.ID)
	dlTS, dlOK := store.ParseRFC3339(w.FollowUpAfter)
	overdue := dlOK && !now.Before(dlTS)
	dlText := ""
	if dlOK {
		dlText = formatStableTime(dlTS, now.Location())
	}
	rev := fmt.Sprintf("w:%s:%s", w.Status, w.FollowUpAfter)
	var restageOpt *outbox.DecisionOption
	if donor != nil {
		rev += ":d" + donor.Rev
		for i := range donor.Result.LiveDecisions {
			if donor.Result.LiveDecisions[i].Kind == outbox.ActionRestageProposal {
				cp := donor.Result.LiveDecisions[i]
				restageOpt = &cp
				break
			}
		}
	}
	// Case D (RFC-0042 §2.1): Primary = Re-open expired reply (if expired offer) else Start task (kind=wait);
	// Secondary = Open goal in Work; Overflow = Start task (if displaced) + Copy ID (+ Open space in deriveViewRouting).
	var actions []CardAction
	if restageOpt != nil {
		actions = append(actions,
			CardAction{
				Verb:       "restage_proposal",
				Label:      "Re-open expired reply",
				Slot:       "primary",
				Class:      "sign",
				Origin:     "stored",
				OptionID:   restageOpt.ID,
				ProposalID: restageOpt.ProposalID,
				StaticCLI:  "hq approvals restage " + restageOpt.ProposalID,
				TargetKey:  donor.Item.ID,
			},
			CardAction{
				Verb:      "open_in_work",
				Label:     "Open goal in Work",
				Slot:      "secondary",
				Class:     "nav",
				Origin:    "builtin",
				TargetKey: "goal:" + ow.GoalSlug,
			},
		)
	} else {
		actions = append(actions,
			startTaskAction(cardID, "wait", "primary", "Start task"),
			CardAction{
				Verb:      "open_in_work",
				Label:     "Open goal in Work",
				Slot:      "secondary",
				Class:     "nav",
				Origin:    "builtin",
				TargetKey: "goal:" + ow.GoalSlug,
			},
		)
	}
	actions = append(actions,
		CardAction{
			Verb:      "snooze_derived",
			Label:     "Snooze",
			Slot:      "quiet",
			Class:     "mutate",
			Origin:    "builtin",
			TargetKey: muteKey,
		},
		CardAction{
			Verb:      "mark_replied",
			Label:     "Done",
			Slot:      "quiet",
			Class:     "mutate",
			Origin:    "builtin",
			TargetKey: cardID,
		},
	)
	if restageOpt != nil {
		actions = append(actions, startTaskAction(cardID, "wait", "overflow", "Start task"))
	}
	actions = append(actions, CardAction{
		Verb:      "copy_id",
		Label:     "Copy ID",
		Slot:      "overflow",
		Class:     "nav",
		Origin:    "builtin",
		TargetKey: cardID,
	})
	var recommendation string
	var likelyHandled bool
	if donor != nil {
		recommendation = store.TruncateRunesWithSuffix(strings.TrimSpace(donor.Item.PrepSummary), 160, "...")
		likelyHandled = donor.Item.LikelyHandledHint
	}
	title := fmt.Sprintf("Waiting on %s", strings.TrimSpace(w.Counterparty))
	if strings.TrimSpace(w.Summary) != "" {
		title += " — " + strings.TrimSpace(w.Summary)
	}
	channel := strings.TrimSpace(w.Connector)
	if channel == "" {
		channel = strings.TrimSpace(w.Channel)
	}
	body := fmt.Sprintf("Goal: %s", ow.GoalSlug)
	if channel != "" {
		body += " · via " + channel
	}
	if restageOpt != nil {
		body += " · prior draft expired"
	}
	sentTS, sentOK := store.ParseRFC3339(w.SentAt)
	ageAt := ""
	ageFallback := ""
	if sentOK {
		ageAt = sentTS.UTC().Format(time.RFC3339)
		ageFallback = formatStableTime(sentTS, now.Location())
	} else if dlOK {
		ageAt = dlTS.UTC().Format(time.RFC3339)
		ageFallback = dlText
	}
	cpOW := ow
	return Card{
		ID:                cardID,
		Kind:              "wait",
		Rev:               rev,
		Title:             title,
		Recommendation:    recommendation,
		Body:              body,
		SourceTag:         "goal · waiting",
		RailTone:          "danger",
		Overdue:           overdue,
		Urgent:            overdue,
		DeadlineAt:        w.FollowUpAfter,
		DeadlineText:      dlText,
		DeadlineChip:      "overdue",
		LikelyHandledHint: likelyHandled,
		AgeAt:             ageAt,
		AgeFallback:       ageFallback,
		Mutable:           true,
		MuteKey:           muteKey,
		AbsorbKey:         absorbKey,
		Wait:              &cpOW,
		Donor:             donor,
		Actions:           actions,
		sortOverdue:       overdue,
		sortDeadline:      dlTS,
		sortCritTrust:     w.Priority,
		sortFresh:         dlTS,
	}
}

func buildWorkspaceCard(ws workspace.SurfaceEntry, needIDs []string, firstSeen, now time.Time) Card {
	cardID := "ws:" + ws.Key
	muteKey := "d9:ws:" + ws.Key
	absorbKey := "pulse:ws:" + ws.Key
	displayName := strings.TrimSpace(ws.Name)
	if displayName == "" {
		displayName = strings.TrimSpace(ws.WorkspaceID)
	}
	if displayName == "" {
		displayName = ws.Key
	}
	rev := fmt.Sprintf("ws:%d:%s", ws.NeedsOwner, strings.Join(needIDs, ","))
	ageAt := ""
	ageFallback := ""
	if !firstSeen.IsZero() {
		ageAt = firstSeen.UTC().Format(time.RFC3339)
		ageFallback = formatStableTime(firstSeen, now.Location())
	} else if ts, ok := store.ParseRFC3339(ws.RefreshedAt); ok {
		ageAt = ts.UTC().Format(time.RFC3339)
		ageFallback = formatStableTime(ts, now.Location())
	}
	// Case E (RFC-0042 §2.1): Primary = Open in Work; Secondary = Start task (workspace, replaced by Open <writer-task> if live).
	actions := []CardAction{
		{
			Verb:      "open_in_work",
			Label:     "Open in Work",
			Slot:      "primary",
			Class:     "nav",
			Origin:    "builtin",
			TargetKey: ws.Key,
		},
		startTaskAction(cardID, "workspace", "secondary", "Start task"),
		{
			Verb:      "snooze_derived",
			Label:     "Snooze",
			Slot:      "quiet",
			Class:     "mutate",
			Origin:    "builtin",
			TargetKey: muteKey,
		},
		{
			Verb:      "mute_pulse",
			Label:     "Mute",
			Slot:      "quiet",
			Class:     "mutate",
			Origin:    "builtin",
			TargetKey: muteKey,
		},
		{
			Verb:      "copy_id",
			Label:     "Copy workspace",
			Slot:      "overflow",
			Class:     "nav",
			Origin:    "builtin",
			TargetKey: displayName,
		},
	}
	cpWS := ws
	fresh := firstSeen
	if fresh.IsZero() {
		fresh, _ = store.ParseRFC3339(ws.RefreshedAt)
	}
	return Card{
		ID:          cardID,
		Kind:        "workspace",
		Rev:         rev,
		Title:       displayName,
		SourceTag:   "workspace",
		RailTone:    "warn",
		AgeAt:       ageAt,
		AgeFallback: ageFallback,
		Mutable:     true,
		MuteKey:     muteKey,
		AbsorbKey:   absorbKey,
		Workspace:   &cpWS,
		Actions:     actions,
		sortFresh:   fresh,
	}
}

func buildAskMeta(entry ItemEntry, card Card, kind string) ItemMeta {
	it := entry.Item
	return ItemMeta{
		ID:                 it.ID,
		Rev:                card.Rev,
		ItemRev:            it.Revision,
		Kind:               kind,
		Title:              card.Title,
		Summary:            card.Body,
		Status:             it.Status,
		Tainted:            it.Tainted,
		Mutable:            card.Mutable,
		Connector:          it.Connector,
		Account:            it.Account,
		ThreadKey:          it.ThreadKey,
		EntityKey:          it.EntityKey,
		MuteKey:            card.MuteKey,
		Detector:           it.Detector,
		StartTaskTrustTier: StartTaskTrustTier(it),
		StartTaskRefs:      card.StartTaskRefs,
	}
}

func buildItemMeta(entry ItemEntry, kind string, matchLinkRuleURL func(string) (string, string, string, bool)) ItemMeta {
	it := entry.Item
	body := strings.TrimSpace(it.InShort)
	if body == "" {
		body = strings.TrimSpace(it.PrepSummary)
	}
	if body == "" {
		body = store.TruncateRunesWithSuffix(strings.TrimSpace(it.Summary), 280, "...")
	}
	return ItemMeta{
		ID:                 it.ID,
		Rev:                entry.Rev,
		ItemRev:            it.Revision,
		Kind:               kind,
		Title:              strings.TrimSpace(it.Title),
		Summary:            body,
		Status:             it.Status,
		Tainted:            it.Tainted,
		Connector:          it.Connector,
		Account:            it.Account,
		ThreadKey:          it.ThreadKey,
		EntityKey:          it.EntityKey,
		Detector:           it.Detector,
		StartTaskTrustTier: StartTaskTrustTier(it),
		StartTaskRefs:      ExtractStartTaskRefs(it, matchLinkRuleURL),
	}
}

func buildWaitMeta(ow kernel.OverdueWaitingSummary, card Card) ItemMeta {
	return ItemMeta{
		ID:                 card.ID,
		Rev:                card.Rev,
		Kind:               "wait",
		Title:              card.Title,
		Summary:            card.Body,
		Mutable:            true,
		GoalSlug:           ow.GoalSlug,
		WaitID:             ow.Waiting.ID,
		MuteKey:            card.MuteKey,
		Detector:           "D7:waiting_sla_breach",
		Connector:          ow.Waiting.Connector,
		Account:            ow.Waiting.Account,
		ThreadKey:          ow.Waiting.ThreadKey,
		StartTaskTrustTier: "untainted_trusted",
	}
}

func buildWorkspaceMeta(ws workspace.SurfaceEntry, needIDs []string, card Card) ItemMeta {
	return ItemMeta{
		ID:                 card.ID,
		Rev:                card.Rev,
		Kind:               "workspace",
		Title:              card.Title,
		Summary:            fmt.Sprintf("Review pending workspace changes on %s", card.Title),
		Mutable:            true,
		WSKey:              ws.Key,
		WSName:             card.Title,
		WSCreatedAt:        ws.CreatedAt,
		MuteKey:            card.MuteKey,
		Detector:           "D9:workspace_review_pulse",
		MutedChangeIDs:     needIDs,
		StartTaskTrustTier: "untainted_trusted",
	}
}

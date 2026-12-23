package webui

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/doctor"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func loadMobileDevicesQuiet(vaultDir string, now time.Time) []mobile.DeviceSummary {
	devs, err := mobile.ListDeviceSummaries(vaultDir, now)
	if err != nil {
		return nil
	}
	return devs
}

// SanitizeStateForMobile projects a cached DashboardState into a mobile-safe wire view (RFC-0043 MC-7).
// It never mutates the input slices in place, always scrubs host filesystem paths (VaultDir, $HOME, WorkDir),
// and applies strict_redacted clamping when configured or when third-party proxy headers (Cf-*) are present.
func SanitizeStateForMobile(in DashboardState, vaultDir string, cfg mobile.Config, strictRedacted bool) DashboardState {
	st := in
	st.VaultDir = ""
	st.MobileMode = true
	st.MobileStrictRedacted = strictRedacted
	st.MobileDesktopOnly = append([]string(nil), cfg.DesktopOnlyCategories...)
	st.RemoteControlURL = cfg.RemoteControlURL
	st.MobileDevices = nil

	homeDir, _ := hostpaths.ResolveHomeDir()
	cleanVault := filepath.Clean(strings.TrimSpace(vaultDir))

	scrubPathText := func(raw string) string {
		s := raw
		if cleanVault != "" && cleanVault != "." {
			s = strings.ReplaceAll(s, cleanVault, "<vault>")
		}
		if homeDir != "" {
			s = strings.ReplaceAll(s, homeDir, "~")
		}
		return s
	}

	relativizePath := func(raw string) string {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return ""
		}
		if cleanVault != "" && cleanVault != "." {
			if rel, err := filepath.Rel(cleanVault, trimmed); err == nil && !strings.HasPrefix(rel, "..") {
				return "<vault>/" + filepath.ToSlash(rel)
			}
		}
		return filepath.Base(trimmed)
	}

	if len(in.Worktrees) > 0 {
		wts := make([]string, len(in.Worktrees))
		for i, w := range in.Worktrees {
			wts[i] = relativizePath(w)
		}
		st.Worktrees = wts
	}

	sanitizeSurfaceEntry := func(e workspace.SurfaceEntry) workspace.SurfaceEntry {
		cp := e
		cp.Key = scrubPathText(e.Key)
		cp.WorkspaceID = scrubPathText(e.WorkspaceID)
		cp.Root = relativizePath(e.Root)
		cp.WorkDir = relativizePath(e.WorkDir)
		cp.Summary = scrubPathText(e.Summary)
		if len(e.BoundTasks) > 0 {
			cp.BoundTasks = append([]string(nil), e.BoundTasks...)
		}
		if len(e.Changes) > 0 {
			changes := make([]workspace.SurfaceChange, len(e.Changes))
			for j, ch := range e.Changes {
				cch := ch
				cch.Title = scrubPathText(ch.Title)
				changes[j] = cch
			}
			cp.Changes = changes
		}
		return cp
	}

	if len(in.Workspaces) > 0 {
		ws := make([]workspace.SurfaceEntry, len(in.Workspaces))
		for i, e := range in.Workspaces {
			ws[i] = sanitizeSurfaceEntry(e)
		}
		st.Workspaces = ws
	}

	// Deep-copy and scrub Tasks so workstation paths never leak and strict_redacted blanks LastSummary (MC-7 / RFC-0046 §2.3).
	if len(in.Tasks) > 0 {
		tasks := make([]kernel.ActiveTask, len(in.Tasks))
		for i, t := range in.Tasks {
			cp := t
			cp.Title = scrubPathText(t.Title)
			cp.WorktreeDir = relativizePath(t.WorktreeDir)
			cp.RepoRoot = relativizePath(t.RepoRoot)
			if len(t.WorktreeDirs) > 0 {
				dirs := make([]string, len(t.WorktreeDirs))
				for j, d := range t.WorktreeDirs {
					dirs[j] = relativizePath(d)
				}
				cp.WorktreeDirs = dirs
			}
			if len(t.Workspaces) > 0 {
				bindings := make([]workspace.Binding, len(t.Workspaces))
				for j, b := range t.Workspaces {
					cb := b
					cb.Key = scrubPathText(b.Key)
					cb.Root = relativizePath(b.Root)
					cb.WorkDir = relativizePath(b.WorkDir)
					bindings[j] = cb
				}
				cp.Workspaces = bindings
			}
			if len(t.SupersededConversationIDs) > 0 {
				cp.SupersededConversationIDs = append([]string(nil), t.SupersededConversationIDs...)
			}
			if len(t.EventIDs) > 0 {
				cp.EventIDs = append([]string(nil), t.EventIDs...)
			}
			if strictRedacted {
				cp.LastSummary = ""
			} else {
				cp.LastSummary = scrubPathText(t.LastSummary)
			}
			tasks[i] = cp
		}
		st.Tasks = tasks
	}

	if len(in.Health) > 0 {
		hs := make([]doctor.CheckResult, len(in.Health))
		for i, h := range in.Health {
			cp := h
			cp.Detail = scrubPathText(h.Detail)
			hs[i] = cp
		}
		st.Health = hs
	}

	if len(in.Pending) > 0 {
		ps := make([]approvals.Proposal, len(in.Pending))
		for i, p := range in.Pending {
			cp := p
			cp.WorkDir = ""
			if len(p.Metadata) > 0 {
				meta := make(map[string]string, len(p.Metadata))
				for k, v := range p.Metadata {
					if strictRedacted && len(p.RiskFlags) > 0 && (k == "draftPayload" || k == "bodyPreview") {
						continue
					}
					meta[k] = scrubPathText(v)
				}
				cp.Metadata = meta
			}
			ps[i] = cp
		}
		st.Pending = ps
	}

	// Copy and sanitize NeedsMeView SIGN rows, Decide cards, and FiledUpdates (strict_redacted hides
	// RiskFlags body previews & donor context text, scrubs Target, Donor, Decide, and FiledUpdates
	// host paths, forces DirectApproveEligible=false on mobile as defense-in-depth for MC-5, and
	// rebuilds ActionFeed strictly from sanitized copies so zero desktop pointers or unredacted
	// previews leak — MC-7 / RFC-0046 §2.3).
	nmv := in.NeedsMeView
	riskDonorIDs := make(map[string]bool)

	sanitizeUpdates := func(inUpdates []outbox.ItemUpdate) []outbox.ItemUpdate {
		if len(inUpdates) == 0 {
			return nil
		}
		out := make([]outbox.ItemUpdate, len(inUpdates))
		for i, u := range inUpdates {
			cu := u
			cu.Summary = scrubPathText(u.Summary)
			out[i] = cu
		}
		return out
	}
	sanitizeEvidence := func(inEv []outbox.EvidenceRef) []outbox.EvidenceRef {
		if len(inEv) == 0 {
			return nil
		}
		out := make([]outbox.EvidenceRef, len(inEv))
		for i, ev := range inEv {
			ce := ev
			ce.Label = scrubPathText(ev.Label)
			out[i] = ce
		}
		return out
	}
	sanitizeActions := func(inActs []needsme.CardAction) []needsme.CardAction {
		if len(inActs) == 0 {
			return nil
		}
		out := make([]needsme.CardAction, len(inActs))
		for i, a := range inActs {
			ca := a
			ca.Label = scrubPathText(a.Label)
			ca.StaticCLI = scrubPathText(a.StaticCLI)
			out[i] = ca
		}
		return out
	}
	sanitizeOutboxItem := func(it outbox.OutboxItem, redactBody bool) outbox.OutboxItem {
		ci := it
		ci.Title = scrubPathText(it.Title)
		ci.BriefRelPath = ""
		if redactBody {
			ci.InShort = ""
			ci.PrepSummary = ""
			ci.Summary = ""
			ci.WhyNow = ""
			ci.Updates = nil
			ci.Evidence = nil
		} else {
			ci.InShort = scrubPathText(it.InShort)
			ci.PrepSummary = scrubPathText(it.PrepSummary)
			ci.Summary = scrubPathText(it.Summary)
			ci.WhyNow = scrubPathText(it.WhyNow)
			ci.Updates = sanitizeUpdates(it.Updates)
			ci.Evidence = sanitizeEvidence(it.Evidence)
		}
		return ci
	}
	sanitizeItemEntry := func(d *needsme.ItemEntry, redactBody bool) *needsme.ItemEntry {
		if d == nil {
			return nil
		}
		cd := *d
		cd.Item = sanitizeOutboxItem(d.Item, redactBody)
		cd.SourceTag = scrubPathText(d.SourceTag)
		cd.TaskArchiveHint = scrubPathText(d.TaskArchiveHint)
		if len(d.SignalLabels) > 0 {
			cd.SignalLabels = append([]string(nil), d.SignalLabels...)
		}
		cd.InlineEvidence = sanitizeEvidence(d.InlineEvidence)
		cd.ExtraEvidence = sanitizeEvidence(d.ExtraEvidence)
		cd.Actions = sanitizeActions(d.Actions)
		if d.RouteAction != nil {
			ra := *d.RouteAction
			ra.Label = scrubPathText(ra.Label)
			ra.StaticCLI = scrubPathText(ra.StaticCLI)
			cd.RouteAction = &ra
		}
		if redactBody {
			cd.CleanWhyNow = ""
			cd.Recommendation = ""
			cd.LatestUpdate = nil
		} else {
			cd.CleanWhyNow = scrubPathText(d.CleanWhyNow)
			cd.Recommendation = scrubPathText(d.Recommendation)
			if d.LatestUpdate != nil {
				cu := *d.LatestUpdate
				cu.Summary = scrubPathText(cu.Summary)
				cd.LatestUpdate = &cu
			}
		}
		return &cd
	}
	sanitizeCard := func(c needsme.Card) needsme.Card {
		cc := c
		cc.Title = scrubPathText(c.Title)
		cc.Recommendation = scrubPathText(c.Recommendation)
		cc.Body = scrubPathText(c.Body)
		cc.WhyNow = scrubPathText(c.WhyNow)
		cc.MatchSummary = scrubPathText(c.MatchSummary)
		cc.ActiveTaskLabel = scrubPathText(c.ActiveTaskLabel)
		cc.MuteKey = scrubPathText(c.MuteKey)
		cc.AbsorbKey = scrubPathText(c.AbsorbKey)
		if len(c.SignalLabels) > 0 {
			cc.SignalLabels = append([]string(nil), c.SignalLabels...)
		}
		cc.InlineEvidence = sanitizeEvidence(c.InlineEvidence)
		cc.ExtraEvidence = sanitizeEvidence(c.ExtraEvidence)
		cc.Updates = sanitizeUpdates(c.Updates)
		if c.LatestUpdate != nil {
			cu := *c.LatestUpdate
			cu.Summary = scrubPathText(cu.Summary)
			cc.LatestUpdate = &cu
		}
		if c.Item != nil {
			ci := sanitizeOutboxItem(*c.Item, false)
			cc.Item = &ci
		}
		if c.Wait != nil {
			cw := *c.Wait
			cw.GoalTitle = scrubPathText(cw.GoalTitle)
			cw.Waiting.Summary = scrubPathText(cw.Waiting.Summary)
			cc.Wait = &cw
		}
		if c.Workspace != nil {
			wsCopy := sanitizeSurfaceEntry(*c.Workspace)
			cc.Workspace = &wsCopy
		}
		cc.Donor = sanitizeItemEntry(c.Donor, false)
		cc.Actions = sanitizeActions(c.Actions)
		if len(c.RouteCandidates) > 0 {
			cc.RouteCandidates = append([]needsme.RouteCandidate(nil), c.RouteCandidates...)
		}
		if len(c.StartTaskRefs) > 0 {
			cc.StartTaskRefs = append([]needsme.StartTaskRef(nil), c.StartTaskRefs...)
		}
		if c.InFlight != nil {
			inf := *c.InFlight
			inf.Error = scrubPathText(inf.Error)
			cc.InFlight = &inf
		}
		if c.StartTaskPreset != nil {
			pr := *c.StartTaskPreset
			cc.StartTaskPreset = &pr
		}
		return cc
	}
	sanitizeFiledUpdates := func(src map[string][]needsme.ItemEntry) map[string][]needsme.ItemEntry {
		if len(src) == 0 {
			return nil
		}
		out := make(map[string][]needsme.ItemEntry, len(src))
		for slug, list := range src {
			if len(list) == 0 {
				out[slug] = nil
				continue
			}
			cpList := make([]needsme.ItemEntry, len(list))
			for i := range list {
				e := list[i]
				cpList[i] = *sanitizeItemEntry(&e, strictRedacted || riskDonorIDs[e.Item.ID])
			}
			out[slug] = cpList
		}
		return out
	}

	sanitizeTaskLinkedCards := func(src map[string][]needsme.TaskLinkedCard) map[string][]needsme.TaskLinkedCard {
		if len(src) == 0 {
			return nil
		}
		out := make(map[string][]needsme.TaskLinkedCard, len(src))
		for slug, list := range src {
			if len(list) == 0 {
				out[slug] = nil
				continue
			}
			cpList := make([]needsme.TaskLinkedCard, len(list))
			for i, row := range list {
				cr := row
				cr.SourceTag = scrubPathText(row.SourceTag)
				if strictRedacted && riskDonorIDs[row.CardID] {
					cr.Title = "Redacted item"
				} else {
					cr.Title = scrubPathText(row.Title)
				}
				cpList[i] = cr
			}
			out[slug] = cpList
		}
		return out
	}

	if len(in.NeedsMeView.SignGroups) > 0 {
		groups := make([]needsme.SignGroup, len(in.NeedsMeView.SignGroups))
		for i, grp := range in.NeedsMeView.SignGroups {
			cg := grp
			groupHasRisk := false
			if len(grp.Rows) > 0 {
				rows := make([]needsme.SignCard, len(grp.Rows))
				for j, r := range grp.Rows {
					cr := r
					cr.DirectApproveEligible = false
					cr.Target = scrubPathText(r.Target)
					cr.DisplayCommand = scrubPathText(r.DisplayCommand)
					rowRisk := strictRedacted && len(r.RiskFlags) > 0
					if rowRisk {
						groupHasRisk = true
						cr.BodyPreview = ""
						if r.Donor != nil {
							riskDonorIDs[r.Donor.Item.ID] = true
						}
						if grp.Donor != nil {
							riskDonorIDs[grp.Donor.Item.ID] = true
						}
					}
					cr.Donor = sanitizeItemEntry(r.Donor, rowRisk)
					rows[j] = cr
				}
				cg.Rows = rows
			}
			cg.Donor = sanitizeItemEntry(grp.Donor, groupHasRisk)
			groups[i] = cg
		}
		nmv.SignGroups = groups
	}
	if len(in.NeedsMeView.Decide) > 0 {
		decide := make([]needsme.Card, len(in.NeedsMeView.Decide))
		for i, c := range in.NeedsMeView.Decide {
			decide[i] = sanitizeCard(c)
		}
		nmv.Decide = decide
	}
	if len(in.NeedsMeView.InProgress) > 0 {
		inProg := make([]needsme.Card, len(in.NeedsMeView.InProgress))
		for i, c := range in.NeedsMeView.InProgress {
			inProg[i] = sanitizeCard(c)
		}
		nmv.InProgress = inProg
	}
	if len(in.NeedsMeView.Stale) > 0 {
		stale := make([]needsme.ItemEntry, len(in.NeedsMeView.Stale))
		for i := range in.NeedsMeView.Stale {
			e := in.NeedsMeView.Stale[i]
			stale[i] = *sanitizeItemEntry(&e, strictRedacted || riskDonorIDs[e.Item.ID])
		}
		nmv.Stale = stale
	}
	sanitizeEligibleTasks := func(src []needsme.EligibleTaskOption) []needsme.EligibleTaskOption {
		if len(src) == 0 {
			return nil
		}
		out := make([]needsme.EligibleTaskOption, len(src))
		for i, et := range src {
			ce := et
			ce.Label = scrubPathText(et.Label)
			out[i] = ce
		}
		return out
	}
	nmv.EligibleTasks = sanitizeEligibleTasks(in.NeedsMeView.EligibleTasks)
	nmv.FiledUpdates = sanitizeFiledUpdates(in.NeedsMeView.FiledUpdates)
	nmv.TaskLinkedCards = sanitizeTaskLinkedCards(in.NeedsMeView.TaskLinkedCards)
	nmv.ActionFeed = needsme.BuildActionFeed(nmv.SignGroups, nmv.Decide)
	st.NeedsMeView = nmv

	// Scrub absolute host paths from NeedsMe.AvailableWorkspaces, MetaByID, and FiledUpdates (MC-7 + RFC-0042 + RFC-0045 + RFC-0046).
	if in.NeedsMe != nil {
		nmCopy := *in.NeedsMe
		if len(in.NeedsMe.AvailableWorkspaces) > 0 {
			opts := make([]WorkspaceOption, len(in.NeedsMe.AvailableWorkspaces))
			for i, opt := range in.NeedsMe.AvailableWorkspaces {
				cp := opt
				if strings.TrimSpace(cp.Key) != "" {
					cp.Key = opaqueWorkspaceOptionKey(cp.Key)
				}
				cp.Label = scrubPathText(cp.Label)
				opts[i] = cp
			}
			nmCopy.AvailableWorkspaces = opts
		}
		if len(in.NeedsMe.MetaByID) > 0 {
			metaCopy := make(map[string]needsme.ItemMeta, len(in.NeedsMe.MetaByID))
			for k, m := range in.NeedsMe.MetaByID {
				cm := m
				if strings.TrimSpace(cm.WSKey) != "" {
					cm.WSKey = opaqueWorkspaceOptionKey(cm.WSKey)
				}
				cm.Title = scrubPathText(cm.Title)
				if strictRedacted && riskDonorIDs[k] {
					cm.Summary = ""
				} else {
					cm.Summary = scrubPathText(cm.Summary)
				}
				if len(m.Candidates) > 0 {
					cands := make([]needsme.RouteCandidate, len(m.Candidates))
					for j, c := range m.Candidates {
						cc := c
						cc.Label = scrubPathText(c.Label)
						cands[j] = cc
					}
					cm.Candidates = cands
				}
				metaCopy[k] = cm
			}
			nmCopy.MetaByID = metaCopy
		}
		nmCopy.EligibleTasks = sanitizeEligibleTasks(in.NeedsMe.EligibleTasks)
		nmCopy.FiledUpdates = sanitizeFiledUpdates(in.NeedsMe.FiledUpdates)
		nmCopy.TaskLinkedCards = sanitizeTaskLinkedCards(in.NeedsMe.TaskLinkedCards)
		st.NeedsMe = &nmCopy
	}

	if len(in.RSIEvolution.Packets) > 0 {
		evoCopy := in.RSIEvolution
		pkts := append(in.RSIEvolution.Packets[:0:0], in.RSIEvolution.Packets...)
		for i := range pkts {
			pkts[i].RootCauseSummary = scrubPathText(pkts[i].RootCauseSummary)
			pkts[i].BeforeAfterSummary = scrubPathText(pkts[i].BeforeAfterSummary)
			pkts[i].BlastRadius = scrubPathText(pkts[i].BlastRadius)
			pkts[i].UnifiedDiffPreview = scrubPathText(pkts[i].UnifiedDiffPreview)
			pkts[i].SpawnPrompt = scrubPathText(pkts[i].SpawnPrompt)
			if strictRedacted {
				pkts[i].UnifiedDiffPreview = ""
				pkts[i].SpawnPrompt = ""
				pkts[i].SessionReceipts = nil
			}
		}
		evoCopy.Packets = pkts
		st.RSIEvolution = evoCopy
	}

	if strictRedacted {
		mem := in.Memory
		mem.ActivePriorities = nil
		mem.Facts = nil
		mem.Topics = nil
		mem.Entities = nil
		st.Memory = mem
		st.TodayTurns = nil
	}

	renderNeedsMeState(&st)
	return st
}

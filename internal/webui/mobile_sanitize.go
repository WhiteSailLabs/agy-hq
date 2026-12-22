package webui

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/doctor"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/needsme"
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

	if len(in.Workspaces) > 0 {
		ws := make([]workspace.SurfaceEntry, len(in.Workspaces))
		for i, e := range in.Workspaces {
			cp := e
			cp.Key = scrubPathText(e.Key)
			cp.WorkspaceID = scrubPathText(e.WorkspaceID)
			cp.Root = relativizePath(e.Root)
			cp.WorkDir = relativizePath(e.WorkDir)
			ws[i] = cp
		}
		st.Workspaces = ws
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

	// Copy and sanitize NeedsMeView SIGN rows (strict_redacted hides RiskFlags body previews &
	// donor context text, scrubs Target and Donor host paths, forces DirectApproveEligible=false
	// on mobile as defense-in-depth for MC-5, and rebuilds ActionFeed strictly from sanitized
	// copies so zero desktop pointers or unredacted previews leak — MC-7).
	nmv := in.NeedsMeView
	riskDonorIDs := make(map[string]bool)
	sanitizeDonor := func(d *needsme.ItemEntry, redactBody bool) *needsme.ItemEntry {
		if d == nil {
			return nil
		}
		cd := *d
		cd.Item.Title = scrubPathText(d.Item.Title)
		if redactBody {
			cd.Item.InShort = ""
			cd.Item.PrepSummary = ""
			cd.Item.Summary = ""
			cd.CleanWhyNow = ""
			cd.LatestUpdate = nil
		} else {
			cd.Item.InShort = scrubPathText(d.Item.InShort)
			cd.Item.PrepSummary = scrubPathText(d.Item.PrepSummary)
			cd.Item.Summary = scrubPathText(d.Item.Summary)
			cd.CleanWhyNow = scrubPathText(d.CleanWhyNow)
			if d.LatestUpdate != nil {
				cu := *d.LatestUpdate
				cu.Summary = scrubPathText(cu.Summary)
				cd.LatestUpdate = &cu
			}
		}
		return &cd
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
					cr.Donor = sanitizeDonor(r.Donor, rowRisk)
					rows[j] = cr
				}
				cg.Rows = rows
			}
			cg.Donor = sanitizeDonor(grp.Donor, groupHasRisk)
			groups[i] = cg
		}
		nmv.SignGroups = groups
	}
	if len(in.NeedsMeView.Decide) > 0 {
		nmv.Decide = append([]needsme.Card(nil), in.NeedsMeView.Decide...)
	}
	nmv.ActionFeed = needsme.BuildActionFeed(nmv.SignGroups, nmv.Decide)
	st.NeedsMeView = nmv

	// Scrub absolute host paths from NeedsMe.AvailableWorkspaces and MetaByID (MC-7 + RFC-0042 + RFC-0045).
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
				metaCopy[k] = cm
			}
			nmCopy.MetaByID = metaCopy
		}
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

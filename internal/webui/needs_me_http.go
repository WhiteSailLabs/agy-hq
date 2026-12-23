package webui

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/rsi"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

// NeedsMeClientPayload is the compact JSON payload served on GET /api/state alongside needsMeHTML/needsMeHash.
type NeedsMeClientPayload struct {
	Counts              needsme.Counts                      `json:"counts"`
	ClearedToday        needsme.ClearedToday                `json:"clearedToday"`
	MetaByID            map[string]needsme.ItemMeta         `json:"metaById,omitempty"`
	ActiveMutes         []pulse.Mute                        `json:"activeMutes,omitempty"`
	Hidden              map[string]int                      `json:"hidden,omitempty"`
	WouldAutoClose      int                                 `json:"wouldAutoClose"`
	EligibleTasks       []needsme.EligibleTaskOption        `json:"eligibleTasks,omitempty"`
	WouldRoute          []needsme.WouldRouteRow             `json:"wouldRoute,omitempty"`
	UnmatchedChanges    []string                            `json:"unmatchedChanges,omitempty"`
	FiledUpdates        map[string][]needsme.ItemEntry      `json:"filedUpdates,omitempty"`
	TaskLinkedCards     map[string][]needsme.TaskLinkedCard `json:"taskLinkedCards,omitempty"`
	SuppressedLinks     []kernel.TaskSuppress               `json:"suppressedLinks,omitempty"`
	FiledRules          []kernel.FiledRule                  `json:"filedRules,omitempty"`
	AvailableWorkspaces []WorkspaceOption                   `json:"availableWorkspaces,omitempty"`
	PipelineHealth      *kernel.PipelineHealthReport        `json:"pipelineHealth,omitempty"`
}

func buildNeedsMePayload(vaultDir string, v needsme.View, wsEntries []workspace.SurfaceEntry, ph kernel.PipelineHealthReport) *NeedsMeClientPayload {
	phCopy := ph
	return &NeedsMeClientPayload{
		Counts:              v.Counts,
		ClearedToday:        v.ClearedToday,
		MetaByID:            v.MetaByID,
		ActiveMutes:         v.ActiveMutes,
		Hidden:              v.Hidden,
		WouldAutoClose:      v.WouldAutoClose,
		EligibleTasks:       v.EligibleTasks,
		WouldRoute:          v.WouldRoute,
		UnmatchedChanges:    v.UnmatchedChanges,
		FiledUpdates:        v.FiledUpdates,
		TaskLinkedCards:     v.TaskLinkedCards,
		SuppressedLinks:     v.SuppressedLinks,
		FiledRules:          v.FiledRules,
		AvailableWorkspaces: ListAvailableStartTaskWorkspaces(vaultDir, wsEntries),
		PipelineHealth:      &phCopy,
	}
}

func loadTopicHints(vaultDir string) []needsme.TopicHint {
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "radar", "top_of_mind.json")); err != nil {
		return nil
	}
	tom := radar.LoadTopOfMind(vaultDir)
	if len(tom.Topics) == 0 {
		return nil
	}
	out := make([]needsme.TopicHint, 0, len(tom.Topics))
	for _, t := range tom.Topics {
		out = append(out, needsme.TopicHint{
			ConversationID: t.ConversationID,
			WorkspaceName:  t.WorkspaceName,
			GoalSlug:       t.GoalSlug,
			Label:          t.Label,
			Tokens:         t.Tokens,
			Weight:         t.Weight,
		})
	}
	return out
}

func shortHTMLHash(rendered []byte) string {
	sum := sha256.Sum256(rendered)
	return hex.EncodeToString(sum[:8])
}

func renderNeedsMeState(st *DashboardState) {
	if st == nil {
		return
	}
	if len(st.NeedsMeView.ActionFeed) == 0 && (len(st.NeedsMeView.SignGroups) > 0 || len(st.NeedsMeView.Decide) > 0) {
		st.NeedsMeView.ActionFeed = needsme.BuildActionFeed(st.NeedsMeView.SignGroups, st.NeedsMeView.Decide)
	}
	if strings.TrimSpace(st.VaultDir) != "" {
		st.ConfiguredLinkHosts = ConfiguredLinkHostsForVault(st.VaultDir, st.LinkRules)
	} else if len(st.ConfiguredLinkHosts) == 0 {
		st.ConfiguredLinkHosts = ConfiguredLinkHostsFromRules(st.LinkRules)
	}
	var liveBuf bytes.Buffer
	if err := pageTmpl.ExecuteTemplate(&liveBuf, "needs_me", *st); err == nil {
		st.NeedsMeHTML = liveBuf.String()
		st.NeedsMeHash = shortHTMLHash(liveBuf.Bytes())
	}
}

type vaultStateFingerprint [34]int64

func computeVaultStateFingerprint(vaultDir string) vaultStateFingerprint {
	var fp vaultStateFingerprint
	statAt := func(idx int, p string) {
		st, err := os.Stat(p)
		if err != nil {
			fp[idx] = -1
			return
		}
		fp[idx] = st.ModTime().UnixNano() ^ (st.Size() << 13)
	}
	mem := filepath.Join(vaultDir, "memory")
	now := time.Now()
	today := now.Format("2006-01-02")
	statAt(0, filepath.Join(mem, "pending"))
	statAt(1, filepath.Join(mem, "tasks.json"))
	statAt(2, filepath.Join(mem, "quota_state.json"))
	statAt(3, filepath.Join(mem, "outbox", "items.jsonl"))
	statAt(4, filepath.Join(mem, "goals.json"))
	statAt(5, filepath.Join(mem, "front_desk.json"))
	statAt(6, filepath.Join(mem, "trigger_cursors.json"))
	statAt(7, filepath.Join(mem, "space_overrides.json"))
	statAt(8, filepath.Join(vaultDir, "extensions.json"))
	statAt(9, filepath.Join(vaultDir, "worktrees"))
	statAt(10, filepath.Join(vaultDir, "config.yaml"))
	statAt(11, filepath.Join(mem, "journal", today))
	statAt(12, filepath.Join(mem, "channels"))
	statAt(13, filepath.Join(vaultDir, "private", "channels"))
	statAt(14, filepath.Join(mem, "workspaces.json"))
	statAt(15, filepath.Join(mem, "pulse", "mutes.json"))
	statAt(16, filepath.Join(mem, "pulse", "state.json"))
	statAt(17, filepath.Join(mem, "interventions.jsonl"))
	statAt(18, filepath.Join(mem, "task_links.json"))
	statAt(19, filepath.Join(mem, "radar", "top_of_mind.json"))
	statAt(20, filepath.Join(vaultDir, "private", "taint", "ledger.jsonl"))
	statAt(21, filepath.Join(vaultDir, "private", "taint"))
	statAt(22, filepath.Join(vaultDir, "private", "watch_stage", "threads"))
	fp[23] = now.Unix() / 60
	fp[24] = computeObsStateStamp(vaultDir) ^ computeMemoryStateStamp(vaultDir)
	statAt(25, filepath.Join(mem, "watcher", "state.json"))
	statAt(26, filepath.Join(mem, "dream", "run.json"))
	statAt(27, filepath.Join(mem, "dream_cursor.json"))
	statAt(28, filepath.Join(mem, "daemon.json"))
	statAt(29, filepath.Join(mem, "events.json"))
	statAt(30, filepath.Join(vaultDir, "triggers.yaml"))
	fp[31] = hashStringInt64(metrics.DailyFilesStamp(vaultDir, now))
	if mst, mErr := os.Stat(filepath.Join(vaultDir, "private", "mobile", "devices.json")); mErr == nil {
		fp[24] ^= mst.ModTime().UnixNano() ^ (mst.Size() << 7)
	}
	statAt(32, filepath.Join(mem, "events_archive.jsonl"))
	statAt(33, filepath.Join(mem, "findings", "findings.jsonl"))
	return fp
}

func isProposalAlreadyApproved(vaultDir, id string) bool {
	recs, err := approvals.LoadInterventions(vaultDir)
	if err != nil {
		return false
	}
	for i := len(recs) - 1; i >= 0; i-- {
		if strings.TrimSpace(recs[i].Proposal.ID) == id && recs[i].ExecutionSucceeded() {
			return true
		}
	}
	return false
}

func findPriorProposalExecutionProblem(vaultDir, id string) (detail string, outcome string, found bool) {
	recs, err := approvals.LoadInterventions(vaultDir)
	if err != nil {
		return "", "", false
	}
	for i := len(recs) - 1; i >= 0; i-- {
		if strings.TrimSpace(recs[i].Proposal.ID) != id {
			continue
		}
		if recs[i].ExecutionUnknown() || recs[i].ExecutionFailed() {
			d := strings.TrimSpace(recs[i].Error)
			if out := strings.TrimSpace(recs[i].Output); out != "" {
				if len(out) > 200 {
					out = out[:200] + "..."
				}
				if d != "" {
					d += ": " + out
				} else {
					d = out
				}
			}
			return d, recs[i].Outcome, true
		}
	}
	return "", "", false
}

func handleApproveProposalPost(vaultDir string, p postActionPayload) csrfPostResult {
	return handleApproveProposalPostWithSource(vaultDir, p, "desktop_console")
}

func handleApproveProposalPostWithSource(vaultDir string, p postActionPayload, source string) csrfPostResult {
	return finishApproveProposalPost(vaultDir, p.ID, func(id string) (string, error) {
		return approvals.ApproveFromTrustedDaemonWithSource(vaultDir, id, p.SHA256, source)
	})
}

func handleEditApproveProposalPost(vaultDir string, p postActionPayload) csrfPostResult {
	return finishApproveProposalPost(vaultDir, p.ID, func(id string) (string, error) {
		return approvals.ApproveOfferWithEditedBodyWithSource(vaultDir, id, p.SHA256, p.Body, "desktop_console")
	})
}

func finishApproveProposalPost(vaultDir, rawID string, run func(id string) (string, error)) csrfPostResult {
	id := strings.TrimSpace(rawID)
	var resumeOnDecide bool
	if prop, ok := approvals.LoadPendingByID(vaultDir, id); ok {
		resumeOnDecide = prop.ResumeOnDecide
	}
	out, err := run(id)
	if err == nil {
		now := time.Now()
		_, recErr := outbox.ReconcileSettledProposals(vaultDir, now)
		if !resumeOnDecide {
			_, _ = kernel.ReconcileAutoTasksWithOptions(vaultDir, now, false, kernel.ReconcileAutoOptions{})
		}
		msg := fmt.Sprintf("Approved %s", id)
		if strings.TrimSpace(out) != "" {
			msg += ": " + strings.TrimSpace(out)
		}
		if recErr != nil {
			msg += " (cleanup pending)"
		}
		return csrfPostResult{OK: true, Message: msg, Extra: map[string]interface{}{"output": out, "cleanupPending": recErr != nil}}
	}
	if errors.Is(err, approvals.ErrInvalidApprovalRequest) {
		msg := fmt.Sprintf("Error approving %s: %v", id, err)
		return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, Message: msg, ErrMsg: err.Error(), Extra: map[string]interface{}{"output": out}}
	}
	if errors.Is(err, approvals.ErrApprovalNotFound) || errors.Is(err, approvals.ErrApprovalConflict) {
		if isProposalAlreadyApproved(vaultDir, id) {
			_, _ = outbox.ReconcileSettledProposals(vaultDir, time.Now())
			return csrfPostResult{
				OK:             true,
				StatusCode:     http.StatusOK,
				Message:        fmt.Sprintf("Proposal %s was already approved", id),
				SyncOnConflict: true,
				Extra:          map[string]interface{}{"alreadyApproved": true, "output": out},
			}
		}
		if probDetail, probOutcome, foundProb := findPriorProposalExecutionProblem(vaultDir, id); foundProb {
			isUnknown := probOutcome == approvals.OutcomeUnknown
			errText := fmt.Sprintf("proposal %s previously failed execution", id)
			if isUnknown {
				errText = fmt.Sprintf("proposal %s timed out with uncertain delivery — verify whether it already sent before retrying", id)
			}
			if probDetail != "" {
				errText += " (" + probDetail + ")"
			}
			extra := map[string]interface{}{"conflict": true, "output": out}
			if isUnknown {
				extra["executionUnknown"] = true
			} else {
				extra["executionFailed"] = true
			}
			return csrfPostResult{
				OK:             false,
				StatusCode:     http.StatusConflict,
				Message:        errText,
				ErrMsg:         errText,
				SyncOnConflict: true,
				Extra:          extra,
			}
		}
	}
	status := http.StatusConflict
	if !errors.Is(err, approvals.ErrApprovalConflict) && !errors.Is(err, approvals.ErrApprovalNotFound) {
		status = http.StatusInternalServerError
	}
	msg := fmt.Sprintf("Error approving %s: %v", id, err)
	if strings.TrimSpace(out) != "" {
		msg += " (" + strings.TrimSpace(out) + ")"
	}
	extra := map[string]interface{}{"output": out}
	if status == http.StatusConflict {
		extra["conflict"] = true
	} else {
		extra["executionFailed"] = true
	}
	return csrfPostResult{
		OK:             false,
		StatusCode:     status,
		Message:        msg,
		ErrMsg:         err.Error(),
		SyncOnConflict: true,
		Extra:          extra,
	}
}

func handleRejectProposalPost(vaultDir string, p postActionPayload) csrfPostResult {
	id := strings.TrimSpace(p.ID)
	reason := strings.TrimSpace(p.Reason)
	if reason == "" {
		if p.AlreadyHandled {
			reason = "Already handled via HQ Console"
		} else {
			reason = "Rejected via HQ Console"
		}
	}
	// Pure read of pending/<id>.json covers both pending and newlyExpired before deletion.
	var rsiID string
	if prop, ok := approvals.LoadPendingByID(vaultDir, id); ok && prop.Metadata != nil {
		rsiID = strings.TrimSpace(prop.Metadata["rsiId"])
	}
	if p.AlreadyHandled && rsiID != "" {
		return csrfPostResult{
			OK:         false,
			StatusCode: http.StatusBadRequest,
			Message:    fmt.Sprintf("RSI proposal %s cannot be marked already handled; use Reject & tombstone.", id),
			ErrMsg:     "rsi_proposal_requires_reject",
		}
	}
	now := time.Now()
	closeDonor := p.CloseDonor || p.AlreadyHandled
	// Snapshot donor candidates before rejection/reconciliation (non-nested).
	var donorIDs []string
	if closeDonor {
		if view, vErr := needsme.LoadView(vaultDir, now, needsme.ViewOptions{}); vErr == nil {
			for _, cl := range view.Classified {
				if outbox.IsClosedStatus(cl.Item.Status) || strings.EqualFold(cl.Item.SourceSkill, "pulse") {
					continue
				}
				refs := cl.Result.ResolvedRefs
				if len(refs) == 0 {
					refs = outbox.RawProposalRefs(cl.Item)
				}
				for _, r := range refs {
					if r == id {
						donorIDs = append(donorIDs, cl.Item.ID)
						break
					}
				}
			}
		}
	}
	var err error
	if p.AlreadyHandled {
		_, err = approvals.ReconcileExternalProposal(vaultDir, id, reason, now)
	} else {
		err = approvals.RejectProposalWithOptions(vaultDir, id, approvals.RejectOptions{
			Reason:         reason,
			SuppressResume: !p.Resume,
			Source:         "desktop_console",
		})
	}
	if err != nil {
		verb := "rejecting"
		if p.AlreadyHandled {
			verb = "marking handled"
		}
		return csrfPostResult{
			OK:             false,
			StatusCode:     http.StatusConflict,
			Message:        fmt.Sprintf("Error %s %s: %v", verb, id, err),
			ErrMsg:         err.Error(),
			SyncOnConflict: true,
		}
	}
	if !p.AlreadyHandled && rsiID != "" {
		_ = rsi.RecordTombstone(vaultDir, rsiID, reason)
	}
	reconciledDonors, _ := outbox.ReconcileSettledProposals(vaultDir, now)
	if p.AlreadyHandled || !p.Resume {
		_, _ = kernel.ReconcileAutoTasksWithOptions(vaultDir, now, false, kernel.ReconcileAutoOptions{})
	}
	closedDonors := reconciledDonors
	donorNote := "Rejected draft and closed item"
	if p.AlreadyHandled {
		donorNote = reason
	}
	for _, did := range donorIDs {
		it, gErr := outbox.GetByID(vaultDir, did)
		if gErr != nil || outbox.IsClosedStatus(it.Status) {
			continue
		}
		if hasLive, _ := outbox.HasLivePendingProposal(vaultDir, it, now); hasLive {
			continue
		}
		// M15: close donor as acted_handled (not dismissed) so RSI noise is not inflated.
		if _, uErr := outbox.RecordDecisionOutcome(vaultDir, did, outbox.StatusActedHandled, "", "", "", donorNote, now); uErr == nil {
			closedDonors++
		}
	}
	var msg string
	if p.AlreadyHandled {
		msg = fmt.Sprintf("Marked %s done", id)
		if closedDonors > 0 {
			msg = fmt.Sprintf("Marked done (%s)", id)
		}
	} else {
		msg = fmt.Sprintf("Rejected %s", id)
		if closedDonors > 0 {
			msg = fmt.Sprintf("Rejected %s and closed %d item(s)", id, closedDonors)
		}
	}
	return csrfPostResult{
		OK:      true,
		Message: msg,
		Extra:   map[string]interface{}{"id": id, "reconciled": p.AlreadyHandled, "closedDonors": closedDonors, "tombstoned": !p.AlreadyHandled && rsiID != ""},
	}
}

func registerNeedsMeRoutes(mux *http.ServeMux, vaultDir, csrfToken string) {
	// POST /api/goals/mark-replied: marks an overdue D7 waiting-on obligation replied.
	mux.HandleFunc("/api/goals/mark-replied", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			GoalSlug string `json:"goalSlug"`
			WaitID   string `json:"waitId"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		g, err := kernel.MarkWaitingReplied(vaultDir, strings.TrimSpace(req.GoalSlug), strings.TrimSpace(req.WaitID), now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": "Marked replied", "goal": g})
	})

	// POST /api/outbox/wake: wakes a single snoozed item immediately.
	mux.HandleFunc("/api/outbox/wake", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		it, err := outbox.WakeItem(vaultDir, strings.TrimSpace(req.ID), now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": "Woke item " + it.ID, "item": it})
	})

	// POST /api/outbox/clear-stale: expires all currently ask_stale items cleanly without inflating RSI noise.
	mux.HandleFunc("/api/outbox/clear-stale", func(w http.ResponseWriter, r *http.Request) {
		if !decodePreparedJSONPost(w, r, csrfToken, nil) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		view, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		reasons := make(map[string]string, len(view.Stale))
		for _, s := range view.Stale {
			reasons[s.Item.ID] = "cleared_stale"
		}
		cleared, err := outbox.ExpireItemsByID(vaultDir, reasons, now)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":      true,
			"cleared": len(cleared),
			"message": fmt.Sprintf("Cleared %d outdated item(s)", len(cleared)),
		})
	})

	// POST /api/pulse/mute: adds a deterministic TTL-bounded mute or derived-row snooze.
	mux.HandleFunc("/api/pulse/mute", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ItemID             string   `json:"itemId"`
			Detector           string   `json:"detector"`
			Key                string   `json:"key"`
			Kind               string   `json:"kind"` // mute | snooze
			Label              string   `json:"label"`
			Duration           string   `json:"duration"`
			Until              string   `json:"until"`
			WakeOnSetChange    bool     `json:"wakeOnSetChange"`
			MutedChangeIDs     []string `json:"mutedChangeIds"`
			WorkspaceCreatedAt string   `json:"workspaceCreatedAt"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		var det, key, label, prevStatus string
		itemID := strings.TrimSpace(req.ItemID)
		if itemID != "" {
			it, err := outbox.GetByID(vaultDir, itemID)
			if err != nil {
				writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			if it.Tainted || it.Critical {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "tainted and critical items cannot be muted"})
				return
			}
			var kErr error
			det, key, kErr = pulse.DeriveMuteKeyFromOutbox(it.Detector, it.IncidentKey)
			if kErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": kErr.Error()})
				return
			}
			label = strings.TrimSpace(req.Label)
			if label == "" {
				label = it.Title
			}
			prevStatus = it.Status
		} else {
			var kErr error
			det, key, kErr = pulse.ValidateDerivedMuteKey(req.Detector, req.Key)
			if kErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": kErr.Error()})
				return
			}
			label = strings.TrimSpace(req.Label)
		}
		var ttl time.Duration
		if dStr := strings.TrimSpace(req.Duration); dStr != "" {
			if d, dErr := time.ParseDuration(dStr); dErr == nil && d > 0 {
				ttl = d
			}
		}
		kind := strings.ToLower(strings.TrimSpace(req.Kind))
		if kind == "" {
			kind = pulse.MuteKindMute
		}
		entry, err := pulse.AddMute(vaultDir, pulse.Mute{
			Key:                key,
			Detector:           det,
			Kind:               kind,
			Label:              label,
			Until:              strings.TrimSpace(req.Until),
			WakeOnSetChange:    req.WakeOnSetChange,
			MutedChangeIDs:     req.MutedChangeIDs,
			WorkspaceCreatedAt: strings.TrimSpace(req.WorkspaceCreatedAt),
			CreatedBy:          "console",
			SourceItemID:       itemID,
		}, ttl, now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		// Strictly non-nested RankOutbox update when muting a specific outbox item.
		if itemID != "" {
			if kind == pulse.MuteKindSnooze {
				_, _ = outbox.SnoozeWithPredicate(vaultDir, itemID, entry.Until, nil, now)
			} else {
				_, _ = outbox.RecordDecisionOutcome(vaultDir, itemID, outbox.StatusDismissed, "", "", "muted:"+entry.Key, "Muted via HQ Console", now)
			}
		}
		finishPreparedMutation(vaultDir, now)
		verb := "Muted"
		if kind == pulse.MuteKindSnooze {
			verb = "Snoozed"
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":             true,
			"message":        fmt.Sprintf("%s %s", verb, entry.Label),
			"mute":           entry,
			"previousStatus": prevStatus,
		})
	})

	// POST /api/pulse/unmute: removes a mute/snooze entry by exact key.
	mux.HandleFunc("/api/pulse/unmute", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Key string `json:"key"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		removed, err := pulse.RemoveMute(vaultDir, strings.TrimSpace(req.Key), now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":      true,
			"removed": removed,
			"message": fmt.Sprintf("Unmuted %s", strings.TrimSpace(req.Key)),
		})
	})
}

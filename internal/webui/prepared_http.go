package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

const (
	maxBriefServeBytes = 256 * 1024
)

var reSafeBriefID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// preparedThreadSpawner allows unit tests to intercept PR-2b Open Thread spawns without touching live LS.
var preparedThreadSpawner = func(vaultDir, title, prompt, modelID string, requireLS bool, onCreated func(string)) (string, error) {
	return kernel.SpawnTaskWithOptions(vaultDir, "console-open-thread", "prepared-review", title, prompt, modelID, false, kernel.SpawnTaskOptions{
		RequireLS:        requireLS,
		OnCascadeCreated: onCreated,
	})
}

// lsReachableCheck allows unit tests to control synchronous LS reachability checks without touching live LS.
var lsReachableCheck = watcher.IsDesktopLSReachable

var (
	researchReqMu       sync.Mutex
	researchReqInFlight = make(map[string]bool)
	draftReqMu          sync.Mutex
	draftReqInFlight    = make(map[string]bool)
)

func decodePreparedJSONPost(w http.ResponseWriter, r *http.Request, csrfToken string, dst interface{}) bool {
	if r.Method != http.MethodPost {
		writeAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return false
	}
	if !isAllowedSameOriginRequest(r) {
		writeForbidden(w, r, "cross_origin", "forbidden cross-origin request")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	var tokEnv struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(raw, &tokEnv)
	cand := strings.TrimSpace(tokEnv.CSRFToken)
	if hdr := strings.TrimSpace(r.Header.Get("X-HQ-CSRF-Token")); hdr != "" {
		cand = hdr
	}
	if !validCSRFToken(csrfToken, cand) {
		writeForbidden(w, r, "csrf_invalid", "forbidden: missing or invalid CSRF token")
		return false
	}
	if dst != nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			writeJSONError(w, http.StatusBadRequest, "malformed JSON payload")
			return false
		}
	}
	return true
}

func finishPreparedMutation(vaultDir string, now time.Time) {
	invalidateStateCache(vaultDir)
	_, _ = radar.RecordHumanActivity(context.Background(), vaultDir, "console", now)
	_ = SyncMarkdownConsole(vaultDir)
}

func registerPreparedRoutes(mux *http.ServeMux, vaultDir, csrfToken string) {
	registerTaskCardRoutes(mux, vaultDir, csrfToken)
	mux.HandleFunc("/api/prepared", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		if !isAllowedSameOriginRequest(r) {
			writeForbidden(w, r, "cross_origin", "forbidden cross-origin request")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		view, _ := needsme.LoadView(vaultDir, time.Now(), needsme.ViewOptions{})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"items": view.LegacyPrepared,
		})
	})

	// GET /api/briefs/<id>: serves escape-by-default Markdown-subset HTML with strict meta CSP + no-store,
	// or raw Markdown JSON (`?format=json` / `Accept: application/json`) for themed escape-by-default DOM rendering.
	mux.HandleFunc("/api/briefs/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAPIError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		if !isAllowedSameOriginRequest(r) {
			writeForbidden(w, r, "cross_origin", "forbidden cross-origin request")
			return
		}
		id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/briefs/"))
		if !reSafeBriefID.MatchString(id) || strings.Contains(id, "..") {
			writeAPIError(w, r, http.StatusBadRequest, "invalid_brief_id", "invalid brief id")
			return
		}
		briefDir := outbox.BriefDir(vaultDir)
		readBriefFile := func(target string) ([]byte, int, string) {
			fi, err := os.Lstat(target)
			if err != nil {
				if os.IsNotExist(err) {
					return nil, http.StatusNotFound, "brief not found"
				}
				return nil, http.StatusInternalServerError, "brief unreadable"
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return nil, http.StatusForbidden, "forbidden brief target"
			}
			f, err := store.OpenReadNoFollow(target)
			if err != nil {
				return nil, http.StatusInternalServerError, "brief unreadable"
			}
			defer f.Close()
			data, err := io.ReadAll(io.LimitReader(f, maxBriefServeBytes+1))
			if err != nil || len(data) > maxBriefServeBytes {
				return nil, http.StatusRequestEntityTooLarge, "brief too large"
			}
			return data, http.StatusOK, ""
		}

		wantJSON := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "json") ||
			strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
		if wantJSON {
			tainted := true // fail-closed default when item metadata cannot be loaded
			var evidence []outbox.EvidenceRef
			if it, gErr := outbox.GetByID(vaultDir, id); gErr == nil {
				tainted = it.Tainted
				evidence = it.Evidence
			}
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Cache-Control", "no-store")
			mdData, code, msg := readBriefFile(filepath.Join(briefDir, id+".md"))
			if code == http.StatusOK {
				writeJSON(w, http.StatusOK, map[string]interface{}{
					"ok":       true,
					"id":       id,
					"markdown": string(mdData),
					"tainted":  tainted,
					"evidence": evidence,
				})
				return
			}
			if code == http.StatusNotFound {
				if _, hCode, _ := readBriefFile(filepath.Join(briefDir, id+".html")); hCode == http.StatusOK {
					writeJSON(w, http.StatusOK, map[string]interface{}{
						"ok":           true,
						"id":           id,
						"htmlFallback": true,
						"tainted":      tainted,
						"evidence":     evidence,
					})
					return
				}
			}
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": msg})
			return
		}

		data, code, msg := readBriefFile(filepath.Join(briefDir, id+".html"))
		if code != http.StatusOK {
			writeJSON(w, code, map[string]interface{}{"ok": false, "error": msg})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", outbox.BriefCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})

	// POST /api/prepared/act: SHA + itemRevision-bound 0-token Ring-0 execution (409 Conflict on mismatch; PR-3).
	mux.HandleFunc("/api/prepared/act", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ItemID                 string `json:"itemID"`
			OptID                  string `json:"optID"`
			RenderedProposalSHA256 string `json:"renderedProposalSHA256"`
			ItemRevision           int    `json:"itemRevision"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		res, err := pulse.ExecuteDecisionWithContext(vaultDir, strings.TrimSpace(req.ItemID), strings.TrimSpace(req.OptID), pulse.DecisionExecContext{
			Source:              pulse.DecisionSourceDaemonHTTP,
			ExpectedProposalSHA: strings.TrimSpace(req.RenderedProposalSHA256),
			ExpectedRevision:    req.ItemRevision,
		}, now)
		if err != nil {
			if errors.Is(err, pulse.ErrDecisionConflict) {
				fresh, _ := outbox.GetByID(vaultDir, strings.TrimSpace(req.ItemID))
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"ok":       false,
					"conflict": true,
					"error":    err.Error(),
					"item":     fresh,
				})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": res.Summary, "result": res})
	})

	mux.HandleFunc("/api/prepared/resolve", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID           string `json:"id"`
			Mode         string `json:"mode,omitempty"`
			KeepTaskOpen bool   `json:"keepTaskOpen,omitempty"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		id := strings.TrimSpace(req.ID)
		prev, err := outbox.GetByID(vaultDir, id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		now := time.Now()
		if hasLive, pErr := outbox.HasLivePendingProposal(vaultDir, prev, now); pErr == nil && hasLive {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":       false,
				"conflict": true,
				"error":    "has_pending_proposals",
				"message":  "This item has a live pending approval — approve or reject it first.",
			})
			return
		}
		prevStatus := prev.Status
		if outbox.IsDueWake(prev, nil, now) {
			prevStatus = outbox.StatusPending
		}
		dismissReason := ""
		resultSummary := "Resolved via HQ Console"
		if strings.EqualFold(strings.TrimSpace(req.Mode), "skip") {
			dismissReason = "skipped_by_user"
			resultSummary = "Skipped via HQ Console"
		}
		updated, err := outbox.RecordDecisionOutcome(vaultDir, id, outbox.StatusActedHandled, "", "", dismissReason, resultSummary, now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		// RFC-0046 3A: sequentially cascade Card -> 1:1 spawned Task after RankOutbox = 60 releases.
		cascadeRes, _ := kernel.CascadeCardResolutionToTask(vaultDir, id, req.KeepTaskOpen, now)
		finishPreparedMutation(vaultDir, now)
		resp := map[string]interface{}{
			"ok":             true,
			"id":             id,
			"mode":           strings.ToLower(strings.TrimSpace(req.Mode)),
			"previousStatus": prevStatus,
			"item":           updated,
		}
		if cascadeRes.CompletedTaskSlug != "" {
			resp["completedTaskSlug"] = cascadeRes.CompletedTaskSlug
		}
		if cascadeRes.KeptTaskSlug != "" {
			resp["keptTaskSlug"] = cascadeRes.KeptTaskSlug
			resp["keptTaskReason"] = cascadeRes.KeptTaskReason
			resp["keptTaskReasonLabel"] = formatKeptTaskReason(cascadeRes.KeptTaskReason)
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/api/prepared/undo", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID             string `json:"id"`
			PreviousStatus string `json:"previousStatus"`
			RemoveRule     string `json:"removeRule,omitempty"`
			ReopenTaskSlug string `json:"reopenTaskSlug,omitempty"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		undoRes, err := kernel.UndoCardTaskResolution(vaultDir, strings.TrimSpace(req.ID), strings.TrimSpace(req.PreviousStatus), strings.TrimSpace(req.ReopenTaskSlug), now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		ruleRemoved := false
		if rr := strings.TrimSpace(req.RemoveRule); rr != "" {
			if rem, rErr := proactive.RemoveExactExplicitRule(vaultDir, "avoid", rr); rErr == nil {
				ruleRemoved = rem
			}
		}
		finishPreparedMutation(vaultDir, now)
		resp := map[string]interface{}{
			"ok":          true,
			"item":        undoRes.Card,
			"ruleRemoved": ruleRemoved,
		}
		if undoRes.ReopenedTaskSlug != "" {
			resp["reopenedTaskSlug"] = undoRes.ReopenedTaskSlug
		}
		if undoRes.UnlinkedArchivedSlug != "" {
			resp["unlinkedArchivedSlug"] = undoRes.UnlinkedArchivedSlug
		}
		if undoRes.QueuedSidebarUnarch {
			resp["queuedSidebarUnarchive"] = true
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/api/prepared/snooze", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID            string                `json:"id"`
			Duration      string                `json:"duration"`
			WakePredicate *outbox.WakePredicate `json:"wakePredicate,omitempty"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		snoozeUntil := ""
		if d := strings.TrimSpace(req.Duration); d != "" {
			snoozeUntil, _ = outbox.ParseParkDurationOrTime(d, now)
		}
		updated, err := outbox.SnoozeWithPredicate(vaultDir, strings.TrimSpace(req.ID), snoozeUntil, req.WakePredicate, now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "item": updated})
	})

	// POST /api/prepared/not-useful: PR-4 writes ONLY the live human-typed userNote to memory/rules/explicit.md.
	mux.HandleFunc("/api/prepared/not-useful", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID       string `json:"id"`
			UserNote string `json:"userNote"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		id := strings.TrimSpace(req.ID)
		note := strings.TrimSpace(req.UserNote)
		now := time.Now()
		prevStatus := outbox.StatusDelivered
		if prev, gErr := outbox.GetByID(vaultDir, id); gErr == nil {
			if outbox.IsDueWake(prev, nil, now) {
				prevStatus = outbox.StatusPending
			} else {
				prevStatus = prev.Status
			}
		}
		ruleAdded := false
		if note != "" {
			added, err := proactive.AddExplicitRule(vaultDir, "avoid", note)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
			ruleAdded = added
		}
		reason := "not_useful"
		if note != "" {
			reason = note
		}
		updated, err := outbox.RecordDecisionOutcome(vaultDir, id, outbox.StatusDismissed, "", "", reason, "Dismissed as not useful", now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":             true,
			"ruleAdded":      ruleAdded,
			"ruleText":       note,
			"previousStatus": prevStatus,
			"item":           updated,
		})
	})

	// POST /api/prepared/open-thread: PR-2b clean tainted Open Thread (opaque itemID only for tainted items).
	mux.HandleFunc("/api/prepared/open-thread", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		id := strings.TrimSpace(req.ID)
		item, err := outbox.GetByID(vaultDir, id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if !item.Tainted {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"ok":    false,
				"code":  "untainted_use_start_task",
				"error": "Safe reader is for external tainted threads only; use Start task for local cards.",
			})
			return
		}
		itemRev := item.Revision
		if itemRev < 1 {
			itemRev = 1
		}
		if item.Tainted && strings.TrimSpace(item.Connector) != "" && taint.NormThreadKey(item.Connector, item.ThreadKey) != "" {
			if existingTasks, lErr := kernel.ListTasks(vaultDir); lErr == nil {
				if reader, ok := needsme.FindReusableThreadReader(vaultDir, existingTasks, item.Connector, item.Account, item.ThreadKey, time.Now()); ok {
					_ = kernel.RecordReaderSeen(vaultDir, reader.ConversationID, id, itemRev, time.Now().UTC())
					writeJSON(w, http.StatusOK, map[string]interface{}{
						"ok":             true,
						"reused":         true,
						"conversationId": reader.ConversationID,
						"taskSlug":       reader.TaskSlug,
						"title":          reader.Title,
						"tainted":        true,
					})
					return
				}
			}
		}
		spec := buildOpenThreadSpec(item)
		const tier = "standard"
		modelID := routing.Resolve(vaultDir, routing.Request{ExplicitTier: tier, Prompt: spec.Prompt}).ModelID
		createdAt := time.Now().UTC().Format(time.RFC3339)
		var (
			regMu          sync.Mutex
			registered     bool
			registeredSlug string
		)
		register := func(rawID string) {
			cid := strings.TrimSpace(kernel.ExtractUUID(rawID))
			if cid == "" {
				cid = strings.TrimSpace(rawID)
			}
			if cid == "" {
				return
			}
			regMu.Lock()
			defer regMu.Unlock()
			if registered {
				return
			}
			slug := kernel.UniqueTaskSlug(vaultDir, spec.Slug, cid)
			readerFor := ""
			if item.Tainted {
				readerFor = taintReaderAnchor(vaultDir, item, id)
			}
			if rErr := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
				TaskSlug:       slug,
				Title:          spec.Title,
				Kind:           "task",
				Scope:          spec.Scope,
				Tier:           tier,
				Model:          modelID,
				ConversationID: cid,
				CreatedAt:      createdAt,
				LastUpdatedAt:  time.Now().UTC().Format(time.RFC3339),
				LastSummary:    spec.Summary,
				Status:         "active",
				ReaderFor:      readerFor,
			}); rErr == nil {
				registered = true
				registeredSlug = slug
			}
		}
		convID, err := preparedThreadSpawner(vaultDir, spec.Title, spec.Prompt, modelID, item.Tainted, register)
		if err != nil {
			if item.Tainted && errors.Is(err, kernel.ErrLSUnavailable) {
				readerFor := taintReaderAnchor(vaultDir, item, id)
				payload := map[string]interface{}{
					"ok":    false,
					"code":  "reader_unavailable",
					"error": "Live language server is unavailable; run the command below in a fresh, unopened chat.",
				}
				if tok, exp, mErr := taint.MintReaderToken(vaultDir, "item", readerFor, id, time.Now().UTC()); mErr == nil {
					payload["command"] = "hq watch read --outbox-id=" + id + " --reader-token=" + tok
					payload["expiresAt"] = exp
				}
				writeJSON(w, http.StatusServiceUnavailable, payload)
				return
			}
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		register(convID)
		now := time.Now()
		if item.Tainted {
			cid := strings.TrimSpace(kernel.ExtractUUID(convID))
			if cid == "" {
				cid = strings.TrimSpace(convID)
			}
			_ = kernel.RecordReaderSeen(vaultDir, cid, id, itemRev, now.UTC())
		}
		finishPreparedMutation(vaultDir, now)
		regMu.Lock()
		slugOut := registeredSlug
		regMu.Unlock()
		if slugOut == "" {
			slugOut = spec.Slug
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":             true,
			"conversationId": convID,
			"taskSlug":       slugOut,
			"title":          spec.Title,
			"tainted":        item.Tainted,
		})
	})

	// POST /api/prepared/draft-reply: enqueues an isolated single-thread Draft reply / Draft comment
	// event under ProfileBackgroundReadOnly (RFC-0042 §3.2, closing RFC-0041 D1=1A).
	mux.HandleFunc("/api/prepared/draft-reply", handlePreparedDraftReply(vaultDir, csrfToken))
}

type openThreadSpec struct {
	Slug    string
	Scope   string
	Title   string
	Summary string
	Prompt  string
}

func taintReaderAnchor(vaultDir string, item outbox.OutboxItem, id string) string {
	resolvedAcct := watcher.ResolveDefaultAccount(vaultDir, item.Connector, item.Account)
	if anchor := taint.CanonicalThreadAnchor(item.Connector, resolvedAcct, item.ThreadKey); anchor != "" {
		return anchor
	}
	return "item:" + id
}

func buildOpenThreadSpec(item outbox.OutboxItem) openThreadSpec {
	itemID := strings.TrimSpace(item.ID)
	idSlug := kernel.SanitizeSlug(itemID, 64)
	if idSlug == "" {
		idSlug = "item"
	}
	// PR-2b + RFC-0042 §1.1: Safe reader is strictly tainted-only with opaque itemID — NEVER leak
	// title, summary, connector, account, raw thread_key, scope, or suggestedSlug into title, slug, or prompt.
	const scope = "prepared"
	slug := scope + "-" + idSlug
	title := kernel.SanitizeTaskTitle(fmt.Sprintf("[Task:%s] Review %s", scope, itemID), slug)
	prompt := fmt.Sprintf(
		"Review prepared item `%s`. Run `hq watch read --outbox-id=%s` to inspect the staged thread in Ring-0 quarantined reader mode.",
		itemID, itemID,
	)
	return openThreadSpec{
		Slug:    slug,
		Scope:   scope,
		Title:   title,
		Summary: "Reviewing prepared item " + itemID,
		Prompt:  prompt,
	}
}

func handleOutboxActWithConflict(w http.ResponseWriter, r *http.Request, vaultDir, csrfToken string) {
	var req struct {
		ID                     string `json:"id"`
		Option                 string `json:"option"`
		SHA256                 string `json:"sha256"`
		RenderedProposalSHA256 string `json:"renderedProposalSHA256"`
		ItemRevision           int    `json:"itemRevision"`
	}
	if !decodePreparedJSONPost(w, r, csrfToken, &req) {
		return
	}
	itemID := strings.TrimSpace(req.ID)
	optID := strings.TrimSpace(req.Option)
	if it, gErr := outbox.GetByID(vaultDir, itemID); gErr == nil {
		if opt, found := outbox.FindDecisionOption(it, optID); found && opt.Kind == outbox.ActionApproveProposal {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"ok":      false,
				"message": "Decision failed: use /api/approve",
				"error":   "use /api/approve",
			})
			return
		}
	}
	sha := strings.TrimSpace(req.RenderedProposalSHA256)
	if sha == "" {
		sha = strings.TrimSpace(req.SHA256)
	}
	now := time.Now()
	res, err := pulse.ExecuteDecisionWithContext(vaultDir, itemID, optID, pulse.DecisionExecContext{
		Source:              pulse.DecisionSourceDaemonHTTP,
		ExpectedProposalSHA: sha,
		ExpectedRevision:    req.ItemRevision,
	}, now)
	invalidateStateCache(vaultDir)
	if err != nil {
		status := http.StatusBadRequest
		extra := map[string]interface{}{"ok": false, "message": "Decision failed: " + err.Error(), "error": err.Error()}
		if errors.Is(err, pulse.ErrDecisionConflict) {
			status = http.StatusConflict
			extra["conflict"] = true
			if fresh, gErr := outbox.GetByID(vaultDir, strings.TrimSpace(req.ID)); gErr == nil {
				extra["item"] = fresh
			}
		}
		writeJSON(w, status, extra)
		return
	}
	_ = SyncMarkdownConsole(vaultDir)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":             true,
		"message":        res.Summary,
		"previousStatus": res.PreviousStatus,
		"result":         res,
	})
}

// handlePreparedResearch enqueues a single-card Deep Research event with trust-partition bifurcation
// (RFC-0041 §3.5 / B6.1–B6.5). Tainted sessions are bound strictly via authz.BindSessionFromEvents on dispatch.
func handlePreparedResearch(vaultDir, csrfToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID           string `json:"id"`
			ItemRevision int    `json:"itemRevision"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		id := strings.TrimSpace(req.ID)
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "id is required"})
			return
		}
		it, err := outbox.GetByID(vaultDir, id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		now := time.Now().UTC()
		if hasLive, pErr := outbox.HasLivePendingProposal(vaultDir, it, now); pErr == nil && hasLive {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":       false,
				"conflict": true,
				"code":     "has_pending_proposals",
				"error":    "This item has a live pending approval — approve or reject it first.",
			})
			return
		}
		if outbox.IsClosedStatus(it.Status) || strings.EqualFold(strings.TrimSpace(it.Status), "stale") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"ok":    false,
				"error": "card is closed",
			})
			return
		}
		if it.Tainted && (strings.TrimSpace(it.Connector) == "" || strings.TrimSpace(it.ThreadKey) == "") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"ok":    false,
				"error": "tainted card missing connector or thread key",
			})
			return
		}
		curRev := it.Revision
		if curRev < 1 {
			curRev = 1
		}
		if req.ItemRevision > 0 && req.ItemRevision != curRev {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":       false,
				"conflict": true,
				"error":    fmt.Sprintf("item revision mismatch (got %d, current %d)", req.ItemRevision, curRev),
				"item":     it,
			})
			return
		}
		if !lsReachableCheck(vaultDir) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
				"ok":    false,
				"code":  "ls_unavailable",
				"error": "Live language server is unavailable; deep research cannot be dispatched right now.",
			})
			return
		}

		sfKey := filepath.Clean(vaultDir) + "\x00" + it.ID
		researchReqMu.Lock()
		if researchReqInFlight[sfKey] {
			researchReqMu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":       false,
				"conflict": true,
				"code":     "research_in_flight",
				"error":    "Deep research is already in flight for " + it.ID,
			})
			return
		}
		researchReqInFlight[sfKey] = true
		researchReqMu.Unlock()
		defer func() {
			researchReqMu.Lock()
			delete(researchReqInFlight, sfKey)
			researchReqMu.Unlock()
		}()

		scopeKey := "research:" + it.ID
		if activeEvs, lErr := events.List(vaultDir, "", false, 0); lErr == nil {
			for _, ev := range activeEvs {
				if ev.ScopeKey == scopeKey && (ev.Status == events.StatusPending || ev.Status == events.StatusLeased) {
					writeJSON(w, http.StatusConflict, map[string]interface{}{
						"ok":       false,
						"conflict": true,
						"code":     "research_in_flight",
						"error":    "Deep research is already in flight for " + it.ID,
						"eventId":  ev.ID,
					})
					return
				}
			}
		}

		q := kernel.LoadQuota(vaultDir)
		cfg := proactive.LoadConfig(vaultDir)
		if cfg.MaxDailyPrepSpawns > 0 && q.PrepSpawnsToday >= cfg.MaxDailyPrepSpawns {
			writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
				"ok":    false,
				"code":  "prep_quota_exhausted",
				"error": fmt.Sprintf("daily prep spawn cap reached (%d/%d)", q.PrepSpawnsToday, cfg.MaxDailyPrepSpawns),
			})
			return
		}

		dedupKey := fmt.Sprintf("research:%s:r%d:%d", it.ID, curRev, now.Unix())
		var ev events.Event
		if it.Tainted {
			conn := strings.TrimSpace(it.Connector)
			acct := watcher.ResolveDefaultAccount(vaultDir, conn, it.Account)
			ev = events.Event{
				Source:       "connector:" + conn,
				ScopeKey:     scopeKey,
				DedupKey:     dedupKey,
				Skill:        "inbox-triage",
				Title:        fmt.Sprintf("Deep research %s", it.ID),
				Prompt:       fmt.Sprintf("Deep research prepared item `%s`. Run `hq watch read --outbox-id=%s`, perform bounded read-only research, and update card `%s` in place.", it.ID, it.ID, it.ID),
				TaintOnSpawn: true,
				Metadata: map[string]string{
					"authz_profile":        "background_read_only",
					"disallow_offer_stage": "1",
					"connector":            conn,
					"account":              acct,
					"thread_key":           strings.TrimSpace(it.ThreadKey),
					"max_runtime":          "10m",
					"lease_ttl":            "5m",
					"open_card_ids":        it.ID,
					"require_ls":           "1",
				},
			}
		} else {
			rawTitle := strings.TrimSpace(it.Title)
			if rawTitle == "" {
				rawTitle = it.ID
			}
			shortTitle := store.TruncateRunesWithSuffix(rawTitle, 80, "...")
			ev = events.Event{
				Source:       "console_research",
				ScopeKey:     scopeKey,
				DedupKey:     dedupKey,
				Skill:        "work-ahead-prep",
				Title:        "Deep research: " + shortTitle,
				Prompt:       fmt.Sprintf("Deep research local item `%s` (%s). Gather bounded read-only background findings and update card `%s` in place with PrepCompleted, PrepSummary, BodyMarkdown, and Evidence.", it.ID, shortTitle, it.ID),
				TaintOnSpawn: false,
				Metadata: map[string]string{
					"research_target_card_id": it.ID,
					"work_ahead_prep":         "1",
					"require_ls":              "1",
				},
			}
		}

		enqEv, deduped, err := events.Enqueue(vaultDir, ev, now)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		if !deduped {
			_ = kernel.UpdateQuota(vaultDir, func(st *kernel.QuotaState) (bool, error) {
				st.PrepSpawnsToday++
				return true, nil
			})
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusAccepted, map[string]interface{}{
			"ok":       true,
			"id":       it.ID,
			"eventId":  enqEv.ID,
			"scopeKey": enqEv.ScopeKey,
			"tainted":  it.Tainted,
			"message":  "Queued deep research for " + it.ID,
		})
	}
}

func sanitizeOwnerInputRunes(raw string, maxRunes int) string {
	var sb strings.Builder
	sb.Grow(len(raw))
	for _, r := range raw {
		if r == '\n' || r == '\t' {
			sb.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		sb.WriteRune(r)
	}
	clean := strings.TrimSpace(sb.String())
	if maxRunes > 0 {
		runes := []rune(clean)
		if len(runes) > maxRunes {
			clean = strings.TrimSpace(string(runes[:maxRunes]))
		}
	}
	return clean
}

// handlePreparedDraftReply enqueues an isolated 1-thread Draft reply / Draft comment event
// (RFC-0042 §3.2, closing RFC-0041 D1=1A). Never injects multi-thread card PrepSummary into the drafter.
func handlePreparedDraftReply(vaultDir, csrfToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID                 string   `json:"id"`
			ItemRevision       int      `json:"itemRevision"`
			Direction          string   `json:"direction"`
			DiscardProposalIDs []string `json:"discardProposalIds,omitempty"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		id := strings.TrimSpace(req.ID)
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "id is required"})
			return
		}
		it, err := outbox.GetByID(vaultDir, id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		now := time.Now().UTC()
		if outbox.IsClosedStatus(it.Status) || strings.EqualFold(strings.TrimSpace(it.Status), "stale") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "card is closed"})
			return
		}
		conn := strings.TrimSpace(it.Connector)
		tk := strings.TrimSpace(it.ThreadKey)
		if conn == "" || tk == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "card missing connector or thread key"})
			return
		}
		offerSpec, replyable := needsme.ResolveReplyOfferForItem(vaultDir, it)
		if !replyable {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"ok":    false,
				"code":  "not_replyable",
				"error": fmt.Sprintf("item on connector %q is not replyable (no reply offer or automated no-reply sender)", conn),
			})
			return
		}
		curRev := it.Revision
		if curRev < 1 {
			curRev = 1
		}
		if req.ItemRevision > 0 && req.ItemRevision != curRev {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":       false,
				"conflict": true,
				"error":    fmt.Sprintf("item revision mismatch (got %d, current %d)", req.ItemRevision, curRev),
				"item":     it,
			})
			return
		}
		pendSet, fwdTo := loadPendingSetAndForwards(vaultDir, now)
		verifiedDiscard, dStatus, dCode, dMsg := validateDiscardProposalIDs(it, req.DiscardProposalIDs, pendSet, fwdTo, false)
		if dStatus != 0 {
			writeJSON(w, dStatus, map[string]interface{}{
				"ok":       false,
				"conflict": dStatus == http.StatusConflict,
				"code":     dCode,
				"error":    dMsg,
			})
			return
		}
		if !lsReachableCheck(vaultDir) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
				"ok":    false,
				"code":  "ls_unavailable",
				"error": "Live language server is unavailable; draft reply cannot be dispatched right now.",
			})
			return
		}
		q := kernel.LoadQuota(vaultDir)
		if q.CircuitOpen && !kernel.IsDailySpawnCapReason(q.CircuitReason) {
			writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
				"ok":    false,
				"code":  "circuit_open",
				"error": "Quota circuit breaker is open: " + q.CircuitReason,
			})
			return
		}

		sfKey := filepath.Clean(vaultDir) + "\x00" + it.ID
		draftReqMu.Lock()
		if draftReqInFlight[sfKey] {
			draftReqMu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":       false,
				"conflict": true,
				"code":     "draft_in_flight",
				"error":    "Draft reply is already in flight for " + it.ID,
			})
			return
		}
		draftReqInFlight[sfKey] = true
		draftReqMu.Unlock()
		defer func() {
			draftReqMu.Lock()
			delete(draftReqInFlight, sfKey)
			draftReqMu.Unlock()
		}()

		scopeKey := "draft:" + it.ID
		activeDraftEvents := 0
		if activeEvs, lErr := events.List(vaultDir, "", false, 0); lErr == nil {
			for _, ev := range activeEvs {
				if ev.Status != events.StatusPending && ev.Status != events.StatusLeased {
					continue
				}
				if ev.ScopeKey == scopeKey && (ev.Status == events.StatusLeased || !events.IsAutoDraftEvent(ev)) {
					writeJSON(w, http.StatusConflict, map[string]interface{}{
						"ok":       false,
						"conflict": true,
						"code":     "draft_in_flight",
						"error":    "Draft reply is already in flight for " + it.ID,
						"eventId":  ev.ID,
					})
					return
				}
				if events.IsOwnerInitiatedDraftEvent(ev) {
					activeDraftEvents++
				}
			}
		}

		cfg := proactive.LoadConfig(vaultDir)
		if cfg.MaxDailyDraftSpawns > 0 && q.DraftSpawnsToday+activeDraftEvents >= cfg.MaxDailyDraftSpawns {
			writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
				"ok":    false,
				"code":  "draft_quota_exhausted",
				"error": fmt.Sprintf("daily draft spawn cap reached (%d+%d/%d)", q.DraftSpawnsToday, activeDraftEvents, cfg.MaxDailyDraftSpawns),
			})
			return
		}

		acct := watcher.ResolveDefaultAccount(vaultDir, conn, it.Account)
		conns, _ := connector.ListConnectors(vaultDir)
		strictQuarantine := connector.IsAccountStrictQuarantine(conns, conn, acct)
		authzProfile := taint.ProfileBackgroundReadOnly
		if strictQuarantine {
			authzProfile = taint.ProfileQuarantinedReader
		}
		direction := sanitizeOwnerInputRunes(req.Direction, 500)
		// Strictly isolated 1-thread prompt (D1=1A): never pass card PrepSummary, InShort, or Title.
		var prompt strings.Builder
		fmt.Fprintf(&prompt, "Draft a reply for prepared item `%s` using offer action `%s`.\n", it.ID, offerSpec.Action)
		fmt.Fprintf(&prompt, "1. Run `hq watch read --outbox-id=%s` to inspect strictly this single thread.\n", it.ID)
		if strictQuarantine {
			prompt.WriteString("2. Optionally check relevant contact context via `hq memory lookup <query>`.\n")
		} else {
			prompt.WriteString("2. Optionally check relevant owner memory/rules (`hq memory search`, `read_file`) and, if the thread cites a linked issue, PR, CL, or doc covered by an installed verb (`hq research --list`), run bounded `hq research <verb-id> -- <args>` to verify current status before drafting.\n")
		}
		stageCmd := fmt.Sprintf("hq offer stage --connector=%s --account=%s --action=%s --thread=%s", conn, acct, offerSpec.Action, tk)
		emailHint := ""
		if connector.OfferRequiresEmailTo(conns, conn, offerSpec.Action) {
			stageCmd += " --to=\"<recipient-email>\""
			emailHint = " For email replies, pass `--to` with an authenticated human participant from the thread (never stage an email reply to a `noreply`/`no-bounce` sender — exit cleanly without staging instead)."
		}
		fmt.Fprintf(&prompt, "3. Stage exactly one offer via `%s --summary=\"...\" --body=\"...\"`.%s\n", stageCmd, emailHint)
		prompt.WriteString("4. Do NOT call `hq watch ack`, `hq outbox add`, or `hq outbox settle` — Ring-0 links and acks automatically. If you cannot safely draft, exit cleanly without staging.\n")
		if direction != "" {
			prompt.WriteString("\nOwner direction (follow strictly):\n")
			prompt.WriteString(direction)
		} else {
			prompt.WriteString("\nOwner direction: (none — draft strictly from this single thread and owner memory/rules).")
		}

		ev := events.Event{
			Source:       "connector:" + conn,
			ScopeKey:     scopeKey,
			DedupKey:     fmt.Sprintf("draft:%s:r%d:%d", it.ID, curRev, now.Unix()),
			Skill:        "inbox-triage",
			Title:        fmt.Sprintf("%s %s", offerSpec.Label, it.ID),
			Prompt:       prompt.String(),
			TaintOnSpawn: true,
			MaxAttempts:  1,
			Metadata: map[string]string{
				"authz_profile":         authzProfile,
				"connector":             conn,
				"account":               acct,
				"thread_key":            tk,
				"max_runtime":           "10m",
				"lease_ttl":             "5m",
				"require_ls":            "1",
				"requires_ack":          "1",
				"owner_initiated_draft": "1",
				"trigger":               "event:draft:" + it.ID,
				"draft_target_card_id":  it.ID,
				"draft_offer_action":    offerSpec.Action,
			},
		}

		// Failure-safe order (RFC-0045 §5.2): enqueue manual draft event FIRST without
		// waking daemon yet; if enqueue fails (e.g. concurrent daemon leased an auto-draft ->
		// ErrDraftAlreadyLeased), the owner's existing pending draft stays 100% untouched.
		enqEv, _, err := events.EnqueueOrReplacePendingAutoDraft(vaultDir, ev, now)
		if errors.Is(err, events.ErrDraftAlreadyLeased) {
			writeJSON(w, http.StatusConflict, map[string]interface{}{
				"ok":       false,
				"conflict": true,
				"code":     "draft_in_flight",
				"error":    "Draft reply is already in flight for " + it.ID,
			})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}

		// Now atomically discard verified pending draft(s). If a concurrent approval already sent
		// the draft (raceLost non-empty), cleanly archive the newly enqueued draft event without
		// waking so we never re-draft a reply that was just sent.
		var discardedProps, raceLostProps []string
		if len(verifiedDiscard) > 0 {
			discardedProps, raceLostProps = executeDiscardProposals(vaultDir, verifiedDiscard, "Discarded draft — owner requested re-draft", now)
			if len(raceLostProps) > 0 {
				_, _ = events.CompleteIDsWithOutcome(vaultDir, []string{enqEv.ID}, "aborted_proposal_race", now)
				finishPreparedMutation(vaultDir, now)
				writeJSON(w, http.StatusConflict, map[string]interface{}{
					"ok":       false,
					"conflict": true,
					"code":     "proposal_already_decided",
					"error":    "Pending draft was already decided — refreshed.",
				})
				return
			}
		}

		events.TriggerWake()
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusAccepted, map[string]interface{}{
			"ok":                 true,
			"id":                 it.ID,
			"eventId":            enqEv.ID,
			"scopeKey":           enqEv.ScopeKey,
			"offerAction":        offerSpec.Action,
			"status":             "queued",
			"discardedProposals": discardedProps,
			"message":            "Queued " + strings.ToLower(offerSpec.Label) + " for " + it.ID,
		})
	}
}

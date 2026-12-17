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
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	maxPreparedFeedItems = 10
	maxBriefServeBytes   = 256 * 1024
)

var reSafeBriefID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// preparedThreadSpawner allows unit tests to intercept PR-2b Open Thread spawns without touching live LS.
var preparedThreadSpawner = func(vaultDir, title, prompt, modelID string) (string, error) {
	return kernel.SpawnTask(vaultDir, "console-open-thread", "prepared-review", title, prompt, modelID, false)
}

func loadPreparedFeedItems(vaultDir string, now time.Time) []outbox.OutboxItem {
	all, err := outbox.List(vaultDir, "", "", now)
	if err != nil || len(all) == 0 {
		return nil
	}
	var out []outbox.OutboxItem
	for _, it := range all {
		if it.Status != outbox.StatusPending && it.Status != outbox.StatusDelivered {
			continue
		}
		if it.Tier == outbox.TierSilentLedger || it.Tier == outbox.TierIdeasFeed {
			continue
		}
		if !it.PrepCompleted && strings.TrimSpace(it.BriefRelPath) == "" {
			continue
		}
		if it.Revision < 1 {
			it.Revision = 1
		}
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		aCrit := a.Critical && !a.Tainted
		bCrit := b.Critical && !b.Tainted
		if aCrit != bCrit {
			return aCrit
		}
		if (a.DeadlineAt != "") != (b.DeadlineAt != "") {
			return a.DeadlineAt != ""
		}
		if a.DeadlineAt != "" && a.DeadlineAt != b.DeadlineAt {
			return a.DeadlineAt < b.DeadlineAt
		}
		if a.RelevanceScore != b.RelevanceScore {
			return a.RelevanceScore > b.RelevanceScore
		}
		return a.UpdatedAt > b.UpdatedAt
	})
	if len(out) > maxPreparedFeedItems {
		out = out[:maxPreparedFeedItems]
	}
	return out
}

func decodePreparedJSONPost(w http.ResponseWriter, r *http.Request, csrfToken string, dst interface{}) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !isAllowedSameOriginRequest(r) {
		http.Error(w, "forbidden cross-origin request", http.StatusForbidden)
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
		http.Error(w, "forbidden: missing or invalid CSRF token", http.StatusForbidden)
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
	mux.HandleFunc("/api/prepared", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedSameOriginRequest(r) {
			http.Error(w, "forbidden cross-origin request", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"items": loadPreparedFeedItems(vaultDir, time.Now()),
		})
	})

	// GET /api/briefs/<id>: serves escape-by-default Markdown-subset HTML with strict meta CSP + no-store.
	mux.HandleFunc("/api/briefs/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedSameOriginRequest(r) {
			http.Error(w, "forbidden cross-origin request", http.StatusForbidden)
			return
		}
		id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/briefs/"))
		if !reSafeBriefID.MatchString(id) || strings.Contains(id, "..") {
			http.Error(w, "invalid brief id", http.StatusBadRequest)
			return
		}
		briefDir := outbox.BriefDir(vaultDir)
		target := filepath.Join(briefDir, id+".html")
		fi, err := os.Lstat(target)
		if err != nil {
			if os.IsNotExist(err) {
				http.Error(w, "brief not found", http.StatusNotFound)
				return
			}
			http.Error(w, "brief unreadable", http.StatusInternalServerError)
			return
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			http.Error(w, "forbidden brief target", http.StatusForbidden)
			return
		}
		f, err := store.OpenReadNoFollow(target)
		if err != nil {
			http.Error(w, "brief unreadable", http.StatusInternalServerError)
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxBriefServeBytes+1))
		if err != nil || len(data) > maxBriefServeBytes {
			http.Error(w, "brief too large", http.StatusRequestEntityTooLarge)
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
			RequireExpectedSHA:  true,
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
			ID string `json:"id"`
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
		updated, err := outbox.RecordDecisionOutcome(vaultDir, id, outbox.StatusActedHandled, "", "", "", "Resolved via HQ Console", now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":             true,
			"id":             id,
			"previousStatus": prev.Status,
			"item":           updated,
		})
	})

	mux.HandleFunc("/api/prepared/undo", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID             string `json:"id"`
			PreviousStatus string `json:"previousStatus"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		updated, err := outbox.UndoResolve(vaultDir, strings.TrimSpace(req.ID), strings.TrimSpace(req.PreviousStatus), now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "item": updated})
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
		if note != "" {
			if err := proactive.AddExplicitRule(vaultDir, "avoid", note); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
				return
			}
		}
		reason := "not_useful"
		if note != "" {
			reason = note
		}
		now := time.Now()
		updated, err := outbox.RecordDecisionOutcome(vaultDir, id, outbox.StatusDismissed, "", "", reason, "Dismissed as not useful", now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "ruleAdded": note != "", "item": updated})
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
		title, prompt := buildOpenThreadPrompt(vaultDir, item)
		modelID := routing.Resolve(vaultDir, routing.Request{ExplicitTier: "standard", Prompt: prompt}).ModelID
		convID, err := preparedThreadSpawner(vaultDir, title, prompt, modelID)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		now := time.Now()
		finishPreparedMutation(vaultDir, now)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":             true,
			"conversationId": convID,
			"tainted":        item.Tainted,
		})
	})
}

func buildOpenThreadPrompt(vaultDir string, item outbox.OutboxItem) (title, prompt string) {
	if item.Tainted {
		// PR-2b: strictly opaque itemID only — NEVER leak title, summary, connector, account, or raw thread_key.
		title = "Review Prepared Item " + item.ID
		prompt = fmt.Sprintf(
			"Review prepared item `%s`. Run `hq watch read --outbox-id=%s` to inspect the staged thread in Ring-0 quarantined reader mode.",
			item.ID, item.ID,
		)
		return title, prompt
	}
	title = store.TruncateRunesWithSuffix(strings.TrimSpace(item.Title), 80, "...")
	if title == "" {
		title = "Prepared Item " + item.ID
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Continuing trusted local prepared item `%s`: **%s**\n\n", item.ID, title)
	if s := strings.TrimSpace(item.InShort); s != "" {
		fmt.Fprintf(&sb, "**In short:** %s\n\n", s)
	}
	if s := strings.TrimSpace(item.PrepSummary); s != "" {
		fmt.Fprintf(&sb, "**Prep summary:** %s\n\n", s)
	} else if s := strings.TrimSpace(item.Summary); s != "" {
		fmt.Fprintf(&sb, "%s\n\n", s)
	}
	if reSafeBriefID.MatchString(item.ID) && !strings.Contains(item.ID, "..") {
		mdPath := filepath.Join(outbox.BriefDir(vaultDir), item.ID+".md")
		if raw, err := os.ReadFile(mdPath); err == nil && len(raw) > 0 {
			sb.WriteString(store.TruncateRunesWithSuffix(strings.TrimSpace(string(raw)), 2000, "\n...(truncated)"))
		}
	}
	return title, strings.TrimSpace(sb.String())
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
	sha := strings.TrimSpace(req.RenderedProposalSHA256)
	if sha == "" {
		sha = strings.TrimSpace(req.SHA256)
	}
	now := time.Now()
	res, err := pulse.ExecuteDecisionWithContext(vaultDir, strings.TrimSpace(req.ID), strings.TrimSpace(req.Option), pulse.DecisionExecContext{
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
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "message": res.Summary, "result": res})
}

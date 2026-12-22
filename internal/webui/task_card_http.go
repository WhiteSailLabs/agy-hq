package webui

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
)

func formatKeptCardReason(code string) string {
	switch strings.TrimSpace(code) {
	case "pending_proposal":
		return "pending draft Ready to Send"
	case "new_update":
		return "new update"
	case "inflight_job", "in_flight":
		return "draft or research in progress"
	case "sibling_task":
		return "another active task"
	default:
		return "requires review"
	}
}

func formatKeptTaskReason(code string) string {
	switch strings.TrimSpace(code) {
	case "pinned":
		return "pinned"
	case "dirty_worktree":
		return "active worktree"
	case "dirty_workspace":
		return "active workspace"
	case "busy":
		return "running"
	case "multi_card":
		return "linked to other items"
	case "user_kept":
		return "kept open"
	default:
		return strings.TrimSpace(code)
	}
}

func formatTaskCascadeMessage(verb, slug string, res kernel.CardCascadeResult) string {
	base := fmt.Sprintf("%s %s", verb, slug)
	if len(res.ClosedCardIDs) == 1 {
		base += " · Cleared linked Needs Me card"
	} else if len(res.ClosedCardIDs) > 1 {
		base += fmt.Sprintf(" · Cleared %d linked Needs Me cards", len(res.ClosedCardIDs))
	}
	if len(res.KeptCardIDs) > 0 {
		firstID := res.KeptCardIDs[0]
		reason := formatKeptCardReason(res.KeptReasons[firstID])
		if len(res.KeptCardIDs) == 1 {
			base += fmt.Sprintf(" · Linked card kept open (%s)", reason)
		} else {
			base += fmt.Sprintf(" · %d linked cards kept open (%s)", len(res.KeptCardIDs), reason)
		}
	}
	return base
}

func handleCompleteTaskPost(vaultDir string, p postActionPayload) csrfPostResult {
	res, err := kernel.CompleteTaskWithCascade(vaultDir, p.Slug, "", time.Now().UTC())
	if err != nil {
		return csrfPostResult{
			OK:      false,
			Message: fmt.Sprintf("Error completing %s: %v", p.Slug, err),
		}
	}
	slug := res.TaskSlug
	if slug == "" {
		slug = p.Slug
	}
	extra := map[string]interface{}{
		"taskSlug": slug,
	}
	if len(res.ClosedCardIDs) > 0 {
		extra["closedCardIds"] = res.ClosedCardIDs
	}
	if len(res.KeptCardIDs) > 0 {
		extra["keptCardIds"] = res.KeptCardIDs
		extra["keptReasons"] = res.KeptReasons
	}
	return csrfPostResult{
		OK:      true,
		Message: formatTaskCascadeMessage("Completed", slug, res),
		Extra:   extra,
	}
}

func handleArchiveTaskPost(vaultDir string, p postActionPayload) csrfPostResult {
	_, res, err := kernel.ArchiveTaskWithCascade(vaultDir, p.Slug, kernel.ArchiveTaskOptions{}, time.Now().UTC())
	if err != nil {
		return csrfPostResult{
			OK:      false,
			Message: fmt.Sprintf("Error archiving %s: %v", p.Slug, err),
		}
	}
	slug := res.TaskSlug
	if slug == "" {
		slug = p.Slug
	}
	extra := map[string]interface{}{
		"taskSlug": slug,
	}
	if len(res.ClosedCardIDs) > 0 {
		extra["closedCardIds"] = res.ClosedCardIDs
	}
	if len(res.KeptCardIDs) > 0 {
		extra["keptCardIds"] = res.KeptCardIDs
		extra["keptReasons"] = res.KeptReasons
	}
	return csrfPostResult{
		OK:      true,
		Message: formatTaskCascadeMessage("Archived", slug, res),
		Extra:   extra,
	}
}

// registerTaskCardRoutes mounts RFC-0046 §5.1 card-task linkage HTTP endpoints.
func registerTaskCardRoutes(mux *http.ServeMux, vaultDir, csrfToken string) {
	mux.HandleFunc("/api/needs-me/unlink-card", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID       string `json:"id"`
			TaskSlug string `json:"taskSlug,omitempty"`
		}
		if !decodePreparedJSONPost(w, r, csrfToken, &req) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		cardID := strings.TrimSpace(req.ID)
		taskSlug := strings.TrimSpace(req.TaskSlug)
		if cardID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "card id is required"})
			return
		}
		now := time.Now().UTC()
		changed, err := kernel.UnlinkCardTask(vaultDir, cardID, taskSlug, now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		finishPreparedMutation(vaultDir, now)
		msg := "Unlinked task"
		if taskSlug != "" {
			msg = "Unlinked from " + taskSlug
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"ok":       true,
			"id":       cardID,
			"taskSlug": taskSlug,
			"unlinked": changed,
			"message":  msg,
		})
	})
}

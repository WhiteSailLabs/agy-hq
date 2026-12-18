package webui

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/pulse"
)

// NeedsMeClientPayload is the compact JSON payload served on GET /api/state alongside needsMeHTML/needsMeHash.
type NeedsMeClientPayload struct {
	Counts         needsme.Counts              `json:"counts"`
	ClearedToday   needsme.ClearedToday        `json:"clearedToday"`
	MetaByID       map[string]needsme.ItemMeta `json:"metaById,omitempty"`
	ActiveMutes    []pulse.Mute                `json:"activeMutes,omitempty"`
	Hidden         map[string]int              `json:"hidden,omitempty"`
	WouldAutoClose int                         `json:"wouldAutoClose"`
}

func buildNeedsMePayload(v needsme.View) *NeedsMeClientPayload {
	return &NeedsMeClientPayload{
		Counts:         v.Counts,
		ClearedToday:   v.ClearedToday,
		MetaByID:       v.MetaByID,
		ActiveMutes:    v.ActiveMutes,
		Hidden:         v.Hidden,
		WouldAutoClose: v.WouldAutoClose,
	}
}

type vaultStateFingerprint [20]int64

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
	fp[18] = now.Unix() / 60
	fp[19] = computeObsStateStamp(vaultDir) ^ computeMemoryStateStamp(vaultDir)
	return fp
}

func isProposalAlreadyApproved(vaultDir, id string) bool {
	recs, err := approvals.LoadInterventions(vaultDir)
	if err != nil {
		return false
	}
	for i := len(recs) - 1; i >= 0; i-- {
		if strings.TrimSpace(recs[i].Proposal.ID) == id && recs[i].Decision == "approved" {
			return true
		}
	}
	return false
}

func handleApproveProposalPost(vaultDir string, p postActionPayload) csrfPostResult {
	id := strings.TrimSpace(p.ID)
	out, err := approvals.ApproveFromTrustedDaemon(vaultDir, id, p.SHA256)
	if err == nil {
		msg := fmt.Sprintf("Approved %s", id)
		if strings.TrimSpace(out) != "" {
			msg += ": " + strings.TrimSpace(out)
		}
		return csrfPostResult{OK: true, Message: msg, Extra: map[string]interface{}{"output": out}}
	}
	if errors.Is(err, approvals.ErrInvalidApprovalRequest) {
		msg := fmt.Sprintf("Error approving %s: %v", id, err)
		return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, Message: msg, ErrMsg: err.Error(), Extra: map[string]interface{}{"output": out}}
	}
	if (errors.Is(err, approvals.ErrApprovalNotFound) || errors.Is(err, approvals.ErrApprovalConflict)) && isProposalAlreadyApproved(vaultDir, id) {
		return csrfPostResult{
			OK:             true,
			StatusCode:     http.StatusOK,
			Message:        fmt.Sprintf("Proposal %s was already approved", id),
			SyncOnConflict: true,
			Extra:          map[string]interface{}{"alreadyApproved": true, "output": out},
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
	}
	return csrfPostResult{
		OK:             false,
		StatusCode:     status,
		Message:        msg,
		ErrMsg:         err.Error(),
		SyncOnConflict: status == http.StatusConflict,
		Extra:          extra,
	}
}

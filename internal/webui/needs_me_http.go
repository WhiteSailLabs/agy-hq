package webui

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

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

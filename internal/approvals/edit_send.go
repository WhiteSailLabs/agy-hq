package approvals

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const maxEditedOfferBodyBytes = 16000

// ApproveOfferWithEditedBody atomically approves and executes an existing-thread Ring-0
// `connector_offer` reply/comment proposal with an owner-edited message body (0-LLM, desktop-only).
//
// Security invariants:
//   - Requires exact 64-char hex SHA-256 of the original pending proposal (prevents stale/swapped edits).
//   - Strictly limited to HashVersion >= 2 `connector_offer` reply/send_reply/comment offers with a
//     locked `TargetThreadKey`, zero `RiskFlags`, zero `rsiId`, and `--payload-file={{payload_file}}`.
//   - Preserves EVERY field in the payload envelope (`schema_version`, `connector`, `account`, `action`,
//     `verb`, `delivery_mode`, `thread_key`, `expected_head_item_id`, `params`) bit-for-bit untouched;
//     replaces ONLY `"body"` with the owner's edited text.
//   - Atomically claims `pending/<id>.json` via `os.Rename` before deleting and piping the edited
//     payload strictly via `/dev/fd/3` (zero double-send TOCTOU, zero disk residue).
func ApproveOfferWithEditedBody(vaultDir, id, expectedFullSHA, editedBody string) (string, error) {
	id = strings.TrimSpace(id)
	if err := ValidateProposalID(id); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidApprovalRequest, err)
	}
	normSHA := strings.ToLower(strings.TrimSpace(expectedFullSHA))
	if !reValidFullSHA.MatchString(normSHA) {
		return "", fmt.Errorf("%w: exact 64-character lowercase hex sha256 required", ErrInvalidApprovalRequest)
	}
	trimmedBody := strings.TrimSpace(editedBody)
	if trimmedBody == "" {
		return "", fmt.Errorf("%w: edited message body cannot be empty", ErrInvalidApprovalRequest)
	}
	if len(editedBody) > maxEditedOfferBodyBytes {
		return "", fmt.Errorf("%w: edited message body exceeds %d bytes", ErrInvalidApprovalRequest, maxEditedOfferBodyBytes)
	}
	if strings.ContainsRune(editedBody, '\x00') {
		return "", fmt.Errorf("%w: edited message body contains invalid NUL byte", ErrInvalidApprovalRequest)
	}

	pendingDir := filepath.Join(vaultDir, "memory", "pending")
	pendingPath := filepath.Join(pendingDir, id+".json")
	data, err := os.ReadFile(pendingPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("%w: read proposal %s: %v", ErrApprovalNotFound, id, err)
		}
		return "", fmt.Errorf("read proposal %s: %w", id, err)
	}
	var prop Proposal
	if err := json.Unmarshal(data, &prop); err != nil {
		return "", err
	}
	if prop.ID != id {
		return "", fmt.Errorf("%w: proposal ID mismatch: file=%s json=%s", ErrApprovalConflict, id, prop.ID)
	}
	now := time.Now()
	if prop.IsExpired(now) {
		_ = os.Remove(pendingPath)
		cleanupPendingArtifacts(vaultDir, prop)
		prop.Status = "expired"
		appendIntervention(vaultDir, InterventionRecord{
			Timestamp: now.Format(time.RFC3339),
			Decision:  "expired",
			Proposal:  prop,
			Error:     "attempted edit-and-send approval after TTL expiration",
		})
		return "", fmt.Errorf("%w: proposal %s expired at %s", ErrApprovalConflict, id, prop.ExpiresAt)
	}

	// Enforce strict eligibility before claiming the pending file.
	if !strings.EqualFold(strings.TrimSpace(prop.ActionType), "connector_offer") {
		return "", fmt.Errorf("%w: edit-and-send is only supported for connector_offer replies", ErrInvalidApprovalRequest)
	}
	if prop.HashVersion < 2 || strings.TrimSpace(prop.PayloadSHA256) == "" || strings.TrimSpace(prop.TargetThreadKey) == "" {
		return "", fmt.Errorf("%w: proposal %s is not a payload-verified existing-thread offer", ErrInvalidApprovalRequest, id)
	}
	if len(prop.RiskFlags) > 0 {
		return "", fmt.Errorf("%w: proposal %s has active risk flags and cannot use edit-and-send", ErrInvalidApprovalRequest, id)
	}
	if prop.Metadata != nil && strings.TrimSpace(prop.Metadata["rsiId"]) != "" {
		return "", fmt.Errorf("%w: RSI proposals cannot use edit-and-send", ErrInvalidApprovalRequest)
	}
	offerAct := ""
	if prop.Metadata != nil {
		offerAct = strings.ToLower(strings.TrimSpace(prop.Metadata["action"]))
	}
	switch offerAct {
	case "reply", "send_reply", "comment":
	default:
		return "", fmt.Errorf("%w: edit-and-send is restricted to reply/comment offers (got %q)", ErrInvalidApprovalRequest, offerAct)
	}
	needsPayloadPipe := false
	for _, a := range prop.CommandArgv {
		if strings.Contains(a, "{{payload_file}}") {
			needsPayloadPipe = true
			break
		}
	}
	if !needsPayloadPipe || len(prop.CommandArgv) == 0 || strings.TrimSpace(prop.CommandArgv[0]) == "" {
		return "", fmt.Errorf("%w: proposal %s does not use {{payload_file}} execution", ErrInvalidApprovalRequest, id)
	}
	if err := VerifyProposalHash(prop); err != nil {
		return "", fmt.Errorf("%w: %v", ErrApprovalConflict, err)
	}
	propSHALow := strings.ToLower(strings.TrimSpace(prop.SHA256))
	if len(propSHALow) != 64 || subtle.ConstantTimeCompare([]byte(propSHALow), []byte(normSHA)) != 1 {
		return "", fmt.Errorf("%w: sha256 mismatch for proposal %s", ErrApprovalConflict, id)
	}

	// Atomically claim the pending file prior to payload mutation and execution.
	claimPath := filepath.Join(pendingDir, ".executing-"+id+".json")
	if err := os.Rename(pendingPath, claimPath); err != nil {
		return "", fmt.Errorf("%w: claim proposal %s (already approved or removed): %v", ErrApprovalConflict, id, err)
	}
	defer func() {
		_ = os.Remove(claimPath)
		removePayloadArtifact(vaultDir, prop.ID)
	}()
	removeIdemMarker(vaultDir, prop.IdempotencyKey)
	CleanupApprovalArtifacts(vaultDir, prop.ID)

	pPath := payloadFilePath(vaultDir, prop.ID)
	st, lErr := os.Lstat(pPath)
	if lErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return "", fmt.Errorf("proposal %s payload artifact missing or irregular: %v", id, lErr)
	}
	rawPay, rErr := os.ReadFile(pPath)
	if rErr != nil {
		return "", fmt.Errorf("read proposal %s payload: %w", id, rErr)
	}
	origPaySum := sha256.Sum256(rawPay)
	if hex.EncodeToString(origPaySum[:]) != strings.ToLower(strings.TrimSpace(prop.PayloadSHA256)) {
		return "", fmt.Errorf("proposal %s payload SHA-256 mismatch (tampered on disk)", id)
	}
	_ = os.Remove(pPath) // Delete from disk before spawning subprocess; pass solely via /dev/fd/3 pipe.

	// Replace ONLY `"body"` while keeping all target/connector/thread/param fields untouched.
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(rawPay, &envelope); err != nil || envelope == nil {
		return "", fmt.Errorf("decode proposal %s payload envelope: %w", id, err)
	}
	bodyJSON, err := json.Marshal(trimmedBody)
	if err != nil {
		return "", fmt.Errorf("marshal edited body for %s: %w", id, err)
	}
	envelope["body"] = json.RawMessage(bodyJSON)
	editedPayload, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal edited payload for %s: %w", id, err)
	}
	editedPayload = append(editedPayload, '\n')
	editedPaySum := sha256.Sum256(editedPayload)

	if prop.Metadata == nil {
		prop.Metadata = map[string]string{}
	}
	prop.Metadata["originalSha256"] = prop.SHA256
	prop.Metadata["ownerEdited"] = "true"
	prop.Metadata["bodyPreview"] = trimmedBody
	prop.PayloadSHA256 = hex.EncodeToString(editedPaySum[:])

	if RegisteredApplyPrecondition != nil {
		if preErr := RegisteredApplyPrecondition(vaultDir, prop); preErr != nil {
			prop.Status = "stale_conflict"
			appendIntervention(vaultDir, InterventionRecord{
				Timestamp: now.Format(time.RFC3339),
				Decision:  "stale_conflict",
				Proposal:  prop,
				Error:     preErr.Error(),
			})
			return "", fmt.Errorf("%w: proposal %s blocked by apply precondition: %v", ErrApprovalConflict, id, preErr)
		}
	}

	execCtx, cancelExec := context.WithTimeout(context.Background(), defaultApprovalExecTimeout)
	defer cancelExec()

	argv := append([]string(nil), prop.CommandArgv...)
	pr, pw, pErr := os.Pipe()
	if pErr != nil {
		return "", fmt.Errorf("open payload pipe for %s: %w", id, pErr)
	}
	payloadCopy := editedPayload
	go func() {
		_, _ = pw.Write(payloadCopy)
		_ = pw.Close()
	}()
	for i := range argv {
		argv[i] = strings.ReplaceAll(argv[i], "{{payload_file}}", "/dev/fd/3")
	}

	cmd := exec.CommandContext(execCtx, argv[0], argv[1:]...)
	cmd.ExtraFiles = []*os.File{pr}
	if prop.WorkDir != "" {
		cmd.Dir = prop.WorkDir
	}
	cmd.Env = SanitizedApprovalEnv(vaultDir)

	outBytes, execErr := cmd.CombinedOutput()
	if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		execErr = fmt.Errorf("command timed out after %s: %w", defaultApprovalExecTimeout, execCtx.Err())
	}
	_ = pr.Close()
	cleanupForwardTempDir(prop)
	output := string(outBytes)

	prop.Status = "approved"
	rec := InterventionRecord{
		Timestamp: now.Format(time.RFC3339),
		Decision:  "approved",
		Proposal:  prop,
		Output:    output,
	}
	if execErr != nil {
		rec.Error = execErr.Error()
	}
	appendIntervention(vaultDir, rec)

	if prop.ResumeOnDecide && strings.TrimSpace(prop.ConversationID) != "" {
		enqueueApprovalDecisionEvent(vaultDir, prop, "approved", output, execErr, now)
	}
	return output, execErr
}

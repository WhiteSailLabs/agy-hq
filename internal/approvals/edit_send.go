package approvals

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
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
	return ApproveOfferWithEditedBodyWithSource(vaultDir, id, expectedFullSHA, editedBody, "desktop_console")
}

// ApproveOfferWithEditedBodyWithSource behaves like ApproveOfferWithEditedBody and records the caller surface source.
func ApproveOfferWithEditedBodyWithSource(vaultDir, id, expectedFullSHA, editedBody, source string) (string, error) {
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

	now := time.Now()
	prop, pendingPath, err := loadValidPendingProposal(vaultDir, id, "attempted edit-and-send approval after TTL expiration", now)
	if err != nil {
		return "", err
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
	if !proposalUsesPayloadFile(prop.CommandArgv) || len(prop.CommandArgv) == 0 || strings.TrimSpace(prop.CommandArgv[0]) == "" {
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
	pendingDir := filepath.Dir(pendingPath)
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

	rawPay, err := readAndConsumeVerifiedPayload(vaultDir, prop)
	if err != nil {
		return "", err
	}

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

	if strings.TrimSpace(source) == "" {
		source = "desktop_console"
	}
	return executeClaimedProposal(vaultDir, prop, editedPayload, true, source, now)
}

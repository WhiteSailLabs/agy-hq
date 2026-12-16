package approvals

import (
	"fmt"
	"strings"

	"github.com/zjshen14/agy-hq/internal/taint"
)

// IsUntrustedProposal reports whether p originates from an untrusted/quarantined
// provenance boundary (connector offer, target connector/account/thread scope,
// explicit offer/tainted metadata, or a tainted originating conversation).
func IsUntrustedProposal(vaultDir string, p Proposal) bool {
	if strings.TrimSpace(p.TargetConnector) != "" ||
		strings.TrimSpace(p.TargetAccount) != "" ||
		strings.TrimSpace(p.TargetThreadKey) != "" {
		return true
	}
	at := strings.ToLower(strings.TrimSpace(p.ActionType))
	if at == "connector_offer" || strings.HasPrefix(at, "offer_") || strings.HasPrefix(at, "connector_") {
		return true
	}
	if p.Metadata != nil {
		if strings.EqualFold(strings.TrimSpace(p.Metadata["source"]), "offer") ||
			strings.EqualFold(strings.TrimSpace(p.Metadata["tainted"]), "true") {
			return true
		}
	}
	if conv := strings.TrimSpace(p.ConversationID); conv != "" && strings.TrimSpace(vaultDir) != "" {
		if _, ok := taint.Check(vaultDir, conv); ok {
			return true
		}
	}
	return false
}

func isSafeBareShellWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '/' || c == ':' || c == '@' || c == '=' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}

// DisplayCommand returns the canonical human-readable command executed upon approval:
// shell-quoted CommandArgv when non-empty (matching execution precedence), else trimmed cmd.
func DisplayCommand(cmd string, argv []string) string {
	if len(argv) == 0 {
		return strings.TrimSpace(cmd)
	}
	parts := make([]string, len(argv))
	for i, a := range argv {
		if isSafeBareShellWord(a) {
			parts[i] = a
		} else {
			parts[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(parts, " ")
}

// ValidateProposeFlags validates raw `hq propose` flag combinations and reserved action types
// so callers cannot smuggle dual --cmd/-- <argv> payloads, combine --cmd/-- <argv> with
// --draft/--rsi-id, or spoof reserved preview-rendering action types without matching artifacts.
func ValidateProposeFlags(actionType string, hasCmd, hasArgv, hasDraft, hasRSI bool) error {
	if hasCmd && hasArgv {
		return fmt.Errorf("--cmd and -- <argv> are mutually exclusive")
	}
	if hasDraft && hasRSI {
		return fmt.Errorf("--draft and --rsi-id are mutually exclusive")
	}
	if (hasDraft || hasRSI) && (hasCmd || hasArgv) {
		return fmt.Errorf("--cmd and -- <argv> cannot be combined with --draft or --rsi-id")
	}
	normType := strings.ToLower(strings.TrimSpace(actionType))
	if normType == "" {
		normType = "external_action"
	}
	switch {
	case normType == "rsi_patch" || normType == "rsi_skill_patch" || normType == "rsi_overlay":
		if !hasRSI {
			return fmt.Errorf("reserved --type=%s requires --rsi-id=<hypothesis-id>", normType)
		}
	case normType == "gchat_send":
		if !hasDraft {
			return fmt.Errorf("reserved --type=gchat_send requires --draft=<draft-id> (use `hq gchat propose`)")
		}
	case normType == "gmail_send" || normType == "voice_call" || normType == "connector_offer" ||
		strings.HasPrefix(normType, "offer_") || strings.HasPrefix(normType, "connector_"):
		return fmt.Errorf("reserved --type=%s cannot be staged via raw `hq propose` (use its dedicated subcommand such as `hq offer stage` or `hq call propose`)", normType)
	}
	if hasDraft && normType != "external_action" && normType != "gchat_send" {
		return fmt.Errorf("--draft is only supported for --type=gchat_send (use `hq offer stage --connector=gmail` for Gmail)")
	}
	return nil
}

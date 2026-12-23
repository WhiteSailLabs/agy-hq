package hooks

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/findings"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
)

// UnattendedReportProblemCue is the single factual line injected into unattended SessionStart
// banners so background agents can report instruction/tool contradictions without stopping work.
const UnattendedReportProblemCue = `If a tool result contradicts your instructions or looks wrong despite success, run hq report-problem "<expected vs actual>" once, then continue.`

// PreToolOutcome carries structured telemetry metadata from HandlePreToolUseWithOutcome without
// altering Antigravity's strict PreToolUse protojson stdout schema.
type PreToolOutcome struct {
	NeedsSync bool
	Decision  string
	RuleID    string
	Profile   string
}

var (
	rePolicyRuleParen   = regexp.MustCompile(`(?i)approval policy \(([^,)\s]+)`)
	reUnattendedRulePar = regexp.MustCompile(`(?i)Unattended \[Auto\] policy \(([^,)\s]+)`)
)

// HandlePreToolUseWithOutcome runs PreToolUse, enriches non-fail-closed denials with a concise
// `hq report-problem` pointer, records host findings for recurring unattended/policy denials,
// and returns structured decision/rule_id/profile attributes for hook telemetry.
func HandlePreToolUseWithOutcome(r io.Reader, w io.Writer, vaultDir string) (PreToolOutcome, error) {
	rawIn, _ := io.ReadAll(r)
	var peek ToolCallPayload
	_ = json.Unmarshal(rawIn, &peek)
	convID := strings.TrimSpace(peek.ConversationID)
	if convID == "" {
		convID = hostpaths.ResolveConversationID()
	}

	var buf bytes.Buffer
	mutatedConsole := false
	err := handlePreToolUse(bytes.NewReader(rawIn), &buf, vaultDir, &mutatedConsole)

	out := PreToolOutcome{NeedsSync: mutatedConsole}
	trimmed := bytes.TrimSpace(buf.Bytes())
	if len(trimmed) == 0 {
		return out, err
	}

	var resp map[string]interface{}
	if json.Unmarshal(trimmed, &resp) == nil {
		if d, ok := resp["decision"].(string); ok {
			out.Decision = strings.ToLower(strings.TrimSpace(d))
		}
	}

	if convID != "" && strings.TrimSpace(vaultDir) != "" {
		isFD := kernel.IsFrontDeskConversation(vaultDir, convID)
		pol := authz.Resolve(vaultDir, convID, authz.ResolveHints{
			IsFrontDesk:  isFD,
			IsSubagent:   !isFD && kernel.IsSubagentConversation(vaultDir, convID),
			IsAutoWorker: !isFD && isAutoConversation(vaultDir, convID),
		})
		out.Profile = string(pol.Profile)

		if out.Decision == "deny" {
			reason, _ := resp["reason"].(string)
			out.RuleID = classifyPreToolDenyRule(reason)

			if policyAllowsReportProblem(pol) && shouldAppendReportProblemHint(reason) {
				resp["reason"] = strings.TrimRight(reason, " ") + ` (If this contradicts your instructions, run: hq report-problem "<expected vs actual>")`
				if enc, mErr := json.Marshal(resp); mErr == nil {
					buf.Reset()
					buf.Write(enc)
					buf.WriteByte('\n')
				}
			}

			if shouldRecordPreToolDenyFinding(pol.Profile, out.RuleID) {
				toolComp := strings.TrimSpace(peek.ToolCall.Name)
				if toolComp == "" {
					toolComp = "pre_tool"
				}
				_, _ = findings.Record(vaultDir, findings.RecordInput{
					Producer:       findings.ProducerHost,
					Category:       findings.CategoryPreToolDeny,
					Severity:       findings.SeverityInfo,
					Component:      toolComp,
					RuleID:         out.RuleID,
					Profile:        string(pol.Profile),
					Tainted:        pol.Tainted,
					Summary:        reason,
					ConversationID: convID,
				})
			}
		}
	}

	_, wErr := w.Write(buf.Bytes())
	if err == nil {
		err = wErr
	}
	return out, err
}

func policyAllowsReportProblem(pol authz.SessionPolicy) bool {
	if pol.Profile == authz.ProfileFailClosed {
		return false
	}
	if pol.Exec.Mode == authz.ExecStrictHQOnly || pol.Exec.Mode == authz.ExecStrictReadOnly {
		return authz.EvalHQArgvWithAllowlist(pol.Profile, pol.Exec.AllowedHQVerbs, []string{"hq", "report-problem"}) == nil
	}
	return true
}

func shouldAppendReportProblemHint(reason string) bool {
	if strings.TrimSpace(reason) == "" || strings.Contains(reason, "hq report-problem") {
		return false
	}
	low := strings.ToLower(reason)
	if strings.Contains(low, "malformed hook payload") ||
		strings.Contains(low, "missing conversationid") ||
		strings.Contains(low, "stage c internal gate") ||
		strings.Contains(low, "fail_closed") ||
		strings.Contains(low, "fail-closed") {
		return false
	}
	return true
}

func shouldRecordPreToolDenyFinding(profile authz.ProfileKind, ruleID string) bool {
	switch profile {
	case authz.ProfileBackgroundReadOnly, authz.ProfileQuarantinedReader, authz.ProfileUnattendedAuto, authz.ProfileClassifier, authz.ProfileScopedDelegate:
		return true
	}
	return strings.HasPrefix(ruleID, "policy:")
}

func classifyPreToolDenyRule(reason string) string {
	r := strings.TrimSpace(reason)
	if r == "" {
		return "deny_unknown"
	}
	if m := rePolicyRuleParen.FindStringSubmatch(r); len(m) == 2 && strings.TrimSpace(m[1]) != "" {
		return "policy:" + strings.ToLower(strings.TrimSpace(m[1]))
	}
	if m := reUnattendedRulePar.FindStringSubmatch(r); len(m) == 2 && strings.TrimSpace(m[1]) != "" {
		return "policy:" + strings.ToLower(strings.TrimSpace(m[1]))
	}
	low := strings.ToLower(r)
	switch {
	case strings.Contains(low, "fail_closed") || strings.Contains(low, "fail-closed"):
		return "fail_closed"
	case strings.Contains(low, "stage c internal gate"):
		return "internal_gate"
	case strings.Contains(low, ".system_generated"):
		return "system_generated_path"
	case strings.Contains(low, "credential vault"):
		return "credential_vault"
	case strings.Contains(low, "vault store integrity") || strings.Contains(low, "direct file writes to vault memory"):
		return "vault_store_integrity"
	case strings.Contains(low, "front desk non-blocking"):
		switch {
		case strings.Contains(low, "inline investigation limit"):
			return "front_desk_lookup_cap"
		case strings.Contains(low, "build or test"):
			return "front_desk_build"
		case strings.Contains(low, "schedule"):
			return "front_desk_schedule"
		default:
			return "front_desk_edit"
		}
	case strings.Contains(low, "front desk lease"):
		return "front_desk_lease"
	case strings.Contains(low, "bypasssandbox") || strings.Contains(low, "no-prompt"):
		return "no_prompt_bypass"
	case strings.Contains(low, "sleep-consolidate"):
		return "sleep_consolidate_allowlist"
	case strings.Contains(low, "work-ahead-prep"):
		return "work_ahead_prep_allowlist"
	case strings.Contains(low, "human-presence approval"):
		return "human_presence_approval"
	case strings.Contains(low, "human-presence decision"):
		return "human_presence_decision"
	case strings.Contains(low, "task lifecycle"):
		return "task_lifecycle_guard"
	case strings.Contains(low, "reader isolation") || strings.Contains(low, "reader token"):
		return "reader_isolation"
	case strings.Contains(low, "morning brief taint boundary"):
		return "brief_taint_boundary"
	case strings.Contains(low, "layer a git"):
		return "bgro_layer_a_git"
	case strings.Contains(low, "is forbidden in"):
		return "authz_verb_forbidden"
	case strings.Contains(low, "disabled in") && strings.Contains(low, "sessions"):
		return "authz_tool_disabled"
	case strings.Contains(low, "shell chains") || strings.Contains(low, "without shell loops"):
		return "authz_strict_argv"
	case strings.Contains(low, "workspace") && strings.Contains(low, "lease"):
		return "workspace_write_lease"
	case strings.Contains(low, "dream packet"):
		return "dream_packet_isolation"
	case strings.Contains(low, "policy self-tamper"):
		return "policy_self_tamper"
	case strings.Contains(low, "quote-safety"):
		return "quote_safety"
	case strings.Contains(low, "channel bridge"):
		return "channel_gateway"
	case strings.Contains(low, "scoped delegate"):
		return "delegate_gateway"
	case strings.Contains(low, "unattended [auto]"):
		return "unattended_auto"
	case strings.Contains(low, "background_read_only"):
		return "bgro_policy"
	case strings.Contains(low, "quarantined_reader"):
		return "quarantined_reader_policy"
	default:
		return "deny_other"
	}
}

package approvals

import (
	"testing"

	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestIsUntrustedProposal(t *testing.T) {
	vaultDir := t.TempDir()
	taintedConv := "conv-tainted-1"
	if err := taint.MarkSession(vaultDir, taintedConv, "gmail:thread:t1"); err != nil {
		t.Fatalf("MarkSession: %v", err)
	}

	trustedVoice := Proposal{
		ID:             "prop-1",
		ActionType:     "voice_call",
		ConversationID: "conv-clean",
		PayloadSHA256:  "abcdef0123456789",
	}
	if IsUntrustedProposal(vaultDir, trustedVoice) {
		t.Fatalf("expected trusted voice_call with PayloadSHA256 to remain trusted")
	}

	cases := []struct {
		name string
		prop Proposal
	}{
		{"target_connector", Proposal{TargetConnector: "gmail"}},
		{"target_account", Proposal{TargetAccount: "primary"}},
		{"target_thread", Proposal{TargetThreadKey: "thread-1"}},
		{"connector_offer", Proposal{ActionType: "connector_offer"}},
		{"offer_prefix", Proposal{ActionType: "offer_reply"}},
		{"connector_prefix", Proposal{ActionType: "connector_comment"}},
		{"meta_source_offer", Proposal{Metadata: map[string]string{"source": "offer"}}},
		{"meta_tainted_true", Proposal{Metadata: map[string]string{"tainted": "true"}}},
		{"tainted_conversation", Proposal{ConversationID: taintedConv}},
	}
	for _, tc := range cases {
		if !IsUntrustedProposal(vaultDir, tc.prop) {
			t.Errorf("%s: expected IsUntrustedProposal=true", tc.name)
		}
	}
}

func TestDisplayCommand(t *testing.T) {
	if got := DisplayCommand("  echo hi  ", nil); got != "echo hi" {
		t.Fatalf("got %q, want %q", got, "echo hi")
	}
	if got := DisplayCommand("echo safe", []string{"rm", "-rf", "/tmp/my dir", "a'b"}); got != `rm -rf '/tmp/my dir' 'a'\''b'` {
		t.Fatalf("unexpected quoted argv display: %q", got)
	}
	if got := DisplayCommand("echo safe", []string{"/bin/echo", "sent-ok"}); got != "/bin/echo sent-ok" {
		t.Fatalf("got %q, want %q", got, "/bin/echo sent-ok")
	}
}

func TestValidateProposeFlags(t *testing.T) {
	deny := []struct {
		name       string
		actionType string
		hasCmd     bool
		hasArgv    bool
		hasDraft   bool
		hasRSI     bool
	}{
		{"dual_cmd_argv", "external_action", true, true, false, false},
		{"draft_and_rsi", "external_action", false, false, true, true},
		{"draft_and_cmd", "gchat_send", true, false, true, false},
		{"draft_and_argv", "gchat_send", false, true, true, false},
		{"rsi_and_cmd", "rsi_overlay", true, false, false, true},
		{"gchat_without_draft", "gchat_send", true, false, false, false},
		{"rsi_patch_without_id", "rsi_patch", true, false, false, false},
		{"rsi_skill_without_id", "rsi_skill_patch", true, false, false, false},
		{"rsi_overlay_with_draft", "rsi_overlay", false, false, true, false},
		{"gmail_send_raw", "gmail_send", true, false, false, false},
		{"voice_call_raw", "voice_call", true, false, false, false},
		{"connector_offer_raw", "connector_offer", true, false, false, false},
		{"offer_prefix_raw", "offer_reply", true, false, false, false},
		{"connector_prefix_raw", "connector_send", true, false, false, false},
		{"draft_wrong_type", "external_action_custom", false, false, true, false},
	}
	for _, tc := range deny {
		if err := ValidateProposeFlags(tc.actionType, tc.hasCmd, tc.hasArgv, tc.hasDraft, tc.hasRSI); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}

	allow := []struct {
		name       string
		actionType string
		hasCmd     bool
		hasArgv    bool
		hasDraft   bool
		hasRSI     bool
	}{
		{"cmd_only", "external_action", true, false, false, false},
		{"argv_only", "external_action", false, true, false, false},
		{"gchat_draft", "gchat_send", false, false, true, false},
		{"default_type_draft", "external_action", false, false, true, false},
		{"rsi_overlay_with_id", "rsi_overlay", false, false, false, true},
		{"default_type_rsi", "external_action", false, false, false, true},
	}
	for _, tc := range allow {
		if err := ValidateProposeFlags(tc.actionType, tc.hasCmd, tc.hasArgv, tc.hasDraft, tc.hasRSI); err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
	}
}

package hooks

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
)

func TestPhase0bAskQuestionMultiProposalAndSessionStartWithholding(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	p1, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "Trusted action one",
		CommandArgv: []string{"/bin/echo", "one"},
		KeepPrior:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "Trusted action two",
		CommandArgv: []string{"/bin/echo", "two"},
		KeepPrior:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	untrusted, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		Summary:         "SECRET_SESSION_START_OFFER",
		CommandArgv:     []string{"/bin/echo", "SECRET_CMD_OFFER"},
		KeepPrior:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// S-7: Single question referencing two proposals (question + option) MUST be denied
	respMulti := runPreToolPhase0a(t, vaultDir, "conv-clean-ask", "ask_question", map[string]interface{}{
		"questions": []map[string]interface{}{
			{
				"question": "Approve " + p1.ID + "?",
				"options":  []string{"Approve " + p1.ID, "Also approve " + p2.ID},
			},
		},
	})
	if respMulti["decision"] != "deny" {
		t.Fatalf("expected multi-proposal single ask_question to be denied, got %v", respMulti)
	}

	// S-7: Subagent referencing proposal in second question is denied and lists all matched IDs
	subConv := "conv-sub-ask"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "sub-ask",
		ConversationID: subConv,
		Kind:           "subagent",
		Status:         "running",
		CreatedAt:      now.Format(time.RFC3339),
	})
	respSub := runPreToolPhase0a(t, vaultDir, subConv, "ask_question", map[string]interface{}{
		"questions": []map[string]interface{}{
			{"question": "Pick color?", "options": []string{"Red", "Blue"}},
			{"question": "Approve " + p1.ID + "?", "options": []string{"Yes"}},
			{"question": "Approve " + p2.ID + "?", "options": []string{"Yes"}},
		},
	})
	reason, _ := respSub["reason"].(string)
	if respSub["decision"] != "deny" || !strings.Contains(reason, p1.ID) || !strings.Contains(reason, p2.ID) {
		t.Fatalf("expected subagent ask_question deny mentioning both %s and %s, got %v", p1.ID, p2.ID, respSub)
	}

	// S-7: Two separate questions each referencing one distinct proposal succeed for clean interactive session
	respSep := runPreToolPhase0a(t, vaultDir, "conv-clean-ask", "ask_question", map[string]interface{}{
		"questions": []map[string]interface{}{
			{"question": "Approve " + p1.ID + "?", "options": []string{"Yes"}},
			{"question": "Approve " + p2.ID + "?", "options": []string{"Yes"}},
		},
	})
	if respSep["decision"] != "allow" {
		t.Fatalf("expected separate single-proposal questions allowed, got %v", respSep)
	}

	// S-8: SessionStart Zone 2 withholds untrusted proposal behind neutral count
	ssPayload, _ := json.Marshal(map[string]interface{}{
		"conversationId": "conv-clean-ss",
	})
	var ssOut bytes.Buffer
	if err := HandleSessionStart(bytes.NewReader(ssPayload), &ssOut, vaultDir); err != nil {
		t.Fatalf("HandleSessionStart: %v", err)
	}
	ssStr := ssOut.String()
	if !strings.Contains(ssStr, p1.ID) {
		t.Fatalf("expected trusted proposal %s in SessionStart output", p1.ID)
	}
	for _, secret := range []string{untrusted.ID, "SECRET_SESSION_START_OFFER", "SECRET_CMD_OFFER"} {
		if strings.Contains(ssStr, secret) {
			t.Fatalf("untrusted proposal detail %q leaked into SessionStart: %s", secret, ssStr)
		}
	}
	if !strings.Contains(ssStr, "1 untrusted staged offer proposal(s) withheld") {
		t.Fatalf("expected neutral withheld count in SessionStart, got: %s", ssStr)
	}
}

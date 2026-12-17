package hooks

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPhase2CInternalGateThreeHooksShortCircuit(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()
	convID := "gate-conv-123"
	if err := kernel.RegisterInternalGateConversation(vaultDir, convID, "editorial_gate", now); err != nil {
		t.Fatal(err)
	}

	var startOut, preOut, stopOut bytes.Buffer
	if err := HandleSessionStart(strings.NewReader(mustJSONLine(map[string]interface{}{"conversationId": convID})), &startOut, vaultDir); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(startOut.String()) != "{}" {
		t.Fatalf("expected {} from SessionStart on gate conv, got %q", startOut.String())
	}

	if err := HandlePreToolUse(strings.NewReader(mustJSONLine(map[string]interface{}{
		"conversationId": convID,
		"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": "echo hi"}},
	})), &preOut, vaultDir); err != nil {
		t.Fatal(err)
	}
	var preResp map[string]interface{}
	_ = json.Unmarshal(preOut.Bytes(), &preResp)
	if preResp["decision"] != "deny" {
		t.Fatalf("expected deny from PreToolUse on gate conv, got %+v", preResp)
	}

	if err := HandleStop(strings.NewReader(mustJSONLine(map[string]interface{}{
		"conversationId": convID,
		"lastUserInput":  "secret gate prompt",
	})), &stopOut, vaultDir); err != nil {
		t.Fatal(err)
	}
	var stopResp map[string]interface{}
	_ = json.Unmarshal(stopOut.Bytes(), &stopResp)
	if stopResp["decision"] != "stop" {
		t.Fatalf("expected stop from Stop hook on gate conv, got %+v", stopResp)
	}
	// Stop hook must NOT write a journal entry for a gate conversation.
	if entries, err := os.ReadDir(filepath.Join(vaultDir, "memory", "journal")); err == nil && len(entries) > 0 {
		t.Fatalf("expected zero journal entries written for internal gate conv")
	}
}

func TestPhase2CRulesCLIGatesInPreToolUse(t *testing.T) {
	vaultDir := t.TempDir()
	runCmd := func(convID, cmd string) string {
		var out bytes.Buffer
		_ = HandlePreToolUse(strings.NewReader(mustJSONLine(map[string]interface{}{
			"conversationId": convID,
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": cmd}},
		})), &out, vaultDir)
		var resp map[string]interface{}
		_ = json.Unmarshal(out.Bytes(), &resp)
		d, _ := resp["decision"].(string)
		return d
	}

	// Untainted interactive may run `hq rules add`, NOT `hq rules set-learned`.
	if d := runCmd("conv-clean", `hq rules add --focus="latency"`); d != "allow" {
		t.Errorf("expected interactive hq rules add allowed, got %q", d)
	}
	if d := runCmd("conv-clean", `hq rules set-learned --body-b64=U3VwcHJlc3M6IHgK`); d != "deny" {
		t.Errorf("expected interactive hq rules set-learned denied, got %q", d)
	}

	// Tainted session blocked from both.
	_ = taint.MarkSession(vaultDir, "conv-tainted", "gmail:work")
	if d := runCmd("conv-tainted", `hq rules add --focus="evil"`); d != "deny" {
		t.Errorf("expected tainted hq rules add denied, got %q", d)
	}
	if d := runCmd("conv-tainted", `hq rules set-learned --body-b64=U3VwcHJlc3M6IHgK`); d != "deny" {
		t.Errorf("expected tainted hq rules set-learned denied, got %q", d)
	}

	// sleep-consolidate [Auto] session allowed `hq rules set-learned`, blocked from `hq rules add`.
	sleepConv := "conv-sleep-auto"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-sleep-consolidate",
		Title:          "[Auto] sleep-consolidate",
		Kind:           "auto",
		ConversationID: sleepConv,
		Status:         "active",
	}); err != nil {
		t.Fatal(err)
	}
	if d := runCmd(sleepConv, `hq rules set-learned --body-b64=U3VwcHJlc3M6IHgK`); d != "allow" {
		t.Errorf("expected sleep-consolidate hq rules set-learned allowed, got %q", d)
	}
	if d := runCmd(sleepConv, `hq rules add --focus="sneaky"`); d != "deny" {
		t.Errorf("expected sleep-consolidate hq rules add denied, got %q", d)
	}
}

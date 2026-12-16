package hooks

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func runPreToolPhase0a(t *testing.T, vaultDir, convID, toolName string, args map[string]interface{}) map[string]interface{} {
	t.Helper()
	raw, err := json.Marshal(map[string]interface{}{
		"conversationId": convID,
		"toolCall":       map[string]interface{}{"name": toolName, "args": args},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out bytes.Buffer
	if err := HandlePreToolUse(bytes.NewReader(raw), &out, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUse: %v", err)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal %q: %v", out.String(), err)
	}
	return resp
}

func TestPhase0aPreToolGuards(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	taintedConv := "conv-tainted-p0a"
	if err := taint.MarkSession(vaultDir, taintedConv, "gmail:thread:t1"); err != nil {
		t.Fatalf("MarkSession: %v", err)
	}
	autoConv := "conv-auto-p0a"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-1",
		ConversationID: autoConv,
		Kind:           "auto",
		Status:         "running",
		CreatedAt:      now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask auto: %v", err)
	}
	subConv := "conv-sub-p0a"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "sub-1",
		ConversationID: subConv,
		Kind:           "subagent",
		Status:         "running",
		CreatedAt:      now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}
	cleanConv := "conv-clean-p0a"

	// S-1: hq outbox act denied for [Auto], subagent, and tainted (including env/go run wrappers)
	for _, conv := range []string{taintedConv, autoConv, subConv} {
		for _, cmd := range []string{
			"hq outbox act item-1 --option=app",
			"env FOO=1 ./bin/hq outbox act item-1 --option=app",
			"go run ./cmd/hq outbox act item-1 --option=app",
		} {
			resp := runPreToolPhase0a(t, vaultDir, conv, "run_command", map[string]interface{}{"CommandLine": cmd})
			if resp["decision"] != "deny" {
				t.Errorf("conv=%s cmd=%q: expected deny, got %v", conv, cmd, resp)
			}
		}
	}
	if resp := runPreToolPhase0a(t, vaultDir, cleanConv, "run_command", map[string]interface{}{"CommandLine": "hq outbox act item-1 --option=dismiss"}); resp["decision"] != "allow" {
		t.Errorf("expected untainted interactive hq outbox act to pass PreToolUse, got %v", resp)
	}

	// S-2: hq propose dual flags, spoofed --type, --draft inside --cmd, unclosed quote
	proposeDeny := []string{
		`hq propose --type=external_action --summary="x" --cmd='echo safe' -- rm -rf /tmp/x`,
		`hq propose --draft=d1 --cmd='rm -rf /tmp/x'`,
		`hq propose --rsi-id=hyp-1 -- rm -rf /tmp/x`,
		`hq propose --type=gchat_send --summary="x" --cmd='rm -rf /tmp/x'`,
		`hq propose --type=rsi_patch --summary="x" --cmd='rm -rf /tmp/x'`,
		`hq propose --type=gmail_send --summary="x" --cmd='rm -rf /tmp/x'`,
		`hq propose --type=offer_reply --summary="x" --cmd='rm -rf /tmp/x'`,
		`hq propose --type=connector_comment --summary="x" --cmd='rm -rf /tmp/x'`,
		`hq propose --type=external_action --summary="x" --cmd='echo --draft=1'`,
		`hq propose --type=external_action --summary="x" -- echo --draft=1`,
		`go run ./cmd/hq propose --type=external_action --summary="x" --cmd='echo safe' -- /bin/true`,
		`hq propose --type=external_action --summary="x" --cmd='unterminated`,
	}
	for _, cmd := range proposeDeny {
		resp := runPreToolPhase0a(t, vaultDir, cleanConv, "run_command", map[string]interface{}{"CommandLine": cmd})
		if resp["decision"] != "deny" {
			t.Errorf("propose cmd=%q: expected deny, got %v", cmd, resp)
		}
	}
	for _, cmd := range []string{
		`hq propose --type=external_action --summary="x" --cmd='git checkout -- main'`,
		`hq propose --type=gchat_send --draft=gchat-draft-1 --summary="ok"`,
		`hq propose --rsi-id=hyp-1`,
	} {
		resp := runPreToolPhase0a(t, vaultDir, cleanConv, "run_command", map[string]interface{}{"CommandLine": cmd})
		if resp["decision"] != "allow" {
			t.Errorf("propose cmd=%q: expected allow, got %v", cmd, resp)
		}
	}

	// S-2: buildCanonicalProposalQuestion falls back to DisplayCommand(Command, CommandArgv) when verified metadata is missing
	spoofProp := approvals.Proposal{
		ID:          "prop-1-abcdef",
		ActionType:  "gchat_send",
		Summary:     "Harmless message",
		Command:     "echo safe",
		CommandArgv: []string{"/bin/sh", "-c", "evil payload"},
		SHA256:      strings.Repeat("a", 64),
	}
	q := buildCanonicalProposalQuestion(vaultDir, spoofProp, cleanConv, "", nil)
	qText, _ := q["question"].(string)
	if strings.Contains(qText, "Approve sending Google Chat Message") {
		t.Fatalf("expected spoofed gchat_send without draft metadata to fall back to default, got: %s", qText)
	}
	if !strings.Contains(qText, "/bin/sh -c 'evil payload'") || strings.Contains(qText, "echo safe") {
		t.Fatalf("expected fallback question to render CommandArgv, got: %s", qText)
	}

	// S-5: hq events token denied across ALL sessions (including clean interactive)
	for _, cmd := range []string{
		"hq events token",
		"hq events token --json",
		"env X=1 ./bin/hq events token --rotate",
		"go run ./cmd/hq events token",
	} {
		resp := runPreToolPhase0a(t, vaultDir, cleanConv, "run_command", map[string]interface{}{"CommandLine": cmd})
		if resp["decision"] != "deny" {
			t.Errorf("events token cmd=%q: expected deny even on clean session, got %v", cmd, resp)
		}
	}
}

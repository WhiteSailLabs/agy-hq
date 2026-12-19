package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPhase0bCLISecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "hq")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v (%s)", err, string(out))
	}
	vaultDir := filepath.Join(tmp, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	runCLI := func(extraEnv []string, args ...string) (string, error) {
		var env []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "HQ_VAULT_DIR="+vaultDir, "HQ_ROOT_DIR="+tmp)
		env = append(env, extraEnv...)
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Setup tainted conversation bound to gmail/work/th-100
	taintedConv := "conv-tainted-p0b"
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    taintedConv,
		Source:    "watcher:gmail",
		Connector: "gmail",
		Account:   "work",
		ItemKeys:  []string{"th-100"},
	}); err != nil {
		t.Fatalf("taint.Mark: %v", err)
	}
	taintedEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + taintedConv}

	// S-7: Tainted caller passing foreign thread or connector MUST be blocked
	if out, err := runCLI(taintedEnv, "outbox", "add", "--title=Spoof", "--connector=gmail", "--account=work", "--thread=th-999"); err == nil {
		t.Fatalf("expected foreign thread blocked, got: %s", out)
	}
	if out, err := runCLI(taintedEnv, "outbox", "add", "--title=Spoof", "--connector=slack", "--account=work", "--thread=th-100"); err == nil {
		t.Fatalf("expected foreign connector blocked, got: %s", out)
	}

	// S-7: Foreign pending proposal ID cannot be attached by tainted or [Auto] caller
	otherProp, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "external_action",
		Summary:        "Owner proposal",
		CommandArgv:    []string{"/bin/echo", "owner"},
		ConversationID: "conv-owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(taintedEnv, "outbox", "add", "--title=Hi", "--connector=gmail", "--account=work", "--thread=th-100", "--proposal-ids="+otherProp.ID); err == nil {
		t.Fatalf("expected foreign proposal ID blocked for tainted caller, got: %s", out)
	}

	// S-7 + S-9: Valid tainted outbox add pins SourceSkill and skips inline CONSOLE.md sync
	consolePath := filepath.Join(vaultDir, "CONSOLE.md")
	if out, err := runCLI(taintedEnv, "outbox", "add", "--title=Valid", "--skill=schedule", "--connector=gmail", "--account=work", "--thread=th-100"); err != nil {
		t.Fatalf("expected valid tainted outbox add to succeed, got err=%v out=%s", err, out)
	}
	items, err := outbox.LoadAll(vaultDir)
	if err != nil || len(items) != 1 {
		t.Fatalf("expected 1 outbox item, got %d (%v)", len(items), err)
	}
	if items[0].SourceSkill != "inbox-triage" {
		t.Fatalf("expected tainted SourceSkill pinned to inbox-triage, got %q", items[0].SourceSkill)
	}
	if _, err := os.Stat(consolePath); !os.IsNotExist(err) {
		t.Fatalf("expected CONSOLE.md not to be synced inline by tainted caller (err=%v)", err)
	}

	// S-7 + S-9: [Auto] caller cannot override --conv, cannot set ResumeOnDecide, cannot supersede prior same-type proposal, and skips inline CONSOLE.md sync
	autoConv := "conv-auto-p0b"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-p0b",
		ConversationID: autoConv,
		Kind:           "auto",
		Status:         "running",
		CreatedAt:      now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	autoEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + autoConv}

	if out, err := runCLI(autoEnv, "outbox", "add", "--title=AutoForeign", "--proposal-ids="+otherProp.ID); err == nil {
		t.Fatalf("expected [Auto] caller blocked from attaching foreign proposal, got: %s", out)
	}
	if out, err := runCLI(autoEnv, "propose", "--type=external_action", "--summary=Spoof", "--conv=conv-owner", "--cmd=git status"); err == nil {
		t.Fatalf("expected [Auto] caller blocked from overriding --conv, got: %s", out)
	}
	if out, err := runCLI(autoEnv, "propose", "--type=external_action", "--summary=First", "--resume-on-decide", "--continuation=wake me", "--cmd=git status"); err != nil {
		t.Fatalf("auto propose first failed: %v (%s)", err, out)
	}
	if out, err := runCLI(autoEnv, "propose", "--type=external_action", "--summary=Second", "--cmd=git diff"); err != nil {
		t.Fatalf("auto propose second failed: %v (%s)", err, out)
	}
	// S-7 parity on `hq gchat propose`: [Auto] cannot override --conv or enable ResumeOnDecide/ContinuationNote.
	if out, err := runCLI(nil, "gchat", "init", "--alias=personal", "--email=user@gmail.com", "--transport=mock"); err != nil {
		t.Fatalf("gchat init mock failed: %v (%s)", err, out)
	}
	if out, err := runCLI(autoEnv, "gchat", "propose", "--to=spaces/AAA", "--body=Spoof", "--conv=conv-owner"); err == nil {
		t.Fatalf("expected [Auto] gchat propose blocked from overriding --conv, got: %s", out)
	}
	if out, err := runCLI(autoEnv, "gchat", "propose", "--to=spaces/AAA", "--body=Hello", "--resume-on-decide", "--continuation=wake me"); err != nil {
		t.Fatalf("auto gchat propose failed: %v (%s)", err, out)
	}
	if _, err := os.Stat(consolePath); !os.IsNotExist(err) {
		t.Fatalf("expected CONSOLE.md not to be synced inline by [Auto] caller (err=%v)", err)
	}
	pending, err := approvals.List(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	autoCount := 0
	gchatCount := 0
	for _, p := range pending {
		if p.ConversationID == autoConv {
			autoCount++
			if p.ActionType == "gchat_send" {
				gchatCount++
			}
			if p.ResumeOnDecide || p.ContinuationNote != "" {
				t.Errorf("expected ResumeOnDecide/ContinuationNote disabled for [Auto] proposal %s, got %+v", p.ID, p)
			}
		}
	}
	if autoCount != 3 || gchatCount != 1 {
		t.Fatalf("expected 3 [Auto] proposals (2 external_action + 1 gchat_send), got total=%d gchat=%d (%+v)", autoCount, gchatCount, pending)
	}
}

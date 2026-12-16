package main

import (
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

func TestPhase0aCLISecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "hq")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/hq: %v (%s)", err, string(out))
	}
	vaultDir := filepath.Join(tmp, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	now := time.Now().UTC()

	cleanEnv := func(extra ...string) []string {
		var env []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "HQ_VAULT_DIR="+vaultDir, "HQ_ROOT_DIR="+tmp)
		env = append(env, extra...)
		return env
	}
	runCLI := func(extraEnv []string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = cleanEnv(extraEnv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// S-5: hq events token denied when ANTIGRAVITY_SOURCE_METADATA or ANTIGRAVITY_TRAJECTORY_ID is set; succeeds outside agent session
	if out, err := runCLI([]string{`ANTIGRAVITY_SOURCE_METADATA={"tool":{"conversationId":"conv-meta-1"}}`}, "events", "token"); err == nil {
		t.Fatalf("expected hq events token denied under ANTIGRAVITY_SOURCE_METADATA, got: %s", out)
	}
	if out, err := runCLI([]string{`ANTIGRAVITY_TRAJECTORY_ID=traj-1`}, "events", "token"); err == nil {
		t.Fatalf("expected hq events token denied under ANTIGRAVITY_TRAJECTORY_ID, got: %s", out)
	}
	if out, err := runCLI(nil, "events", "token"); err != nil || strings.TrimSpace(out) == "" {
		t.Fatalf("expected hq events token to succeed in clean terminal env, got err=%v out=%q", err, out)
	}

	// S-1: hq outbox act refuses approve_proposal on CLI and refuses tainted caller via ANTIGRAVITY_SOURCE_METADATA
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "Echo",
		CommandArgv: []string{"/bin/echo", "hi"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}
	item, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "cli-act-1",
		SourceSkill: "pulse",
		Scope:       "general",
		Tier:        outbox.TierInterrupt,
		ProposalIDs: []string{prop.ID},
		Title:       "Test",
		Summary:     "Test",
		Decisions: []outbox.DecisionOption{
			{ID: "app", Label: "Approve", Kind: outbox.ActionApproveProposal, ProposalID: prop.ID},
			{ID: "done", Label: "Done", Kind: outbox.ActionDismissHandled},
		},
	}, now)
	if err != nil {
		t.Fatalf("outbox.Add: %v", err)
	}
	if out, err := runCLI(nil, "outbox", "act", item.ID, "--option=app"); err == nil {
		t.Fatalf("expected CLI hq outbox act approve_proposal to fail, got: %s", out)
	}
	taintedConv := "conv-tainted-cli"
	if err := taint.MarkSession(vaultDir, taintedConv, "gmail:thread:t9"); err != nil {
		t.Fatalf("MarkSession: %v", err)
	}
	if out, err := runCLI([]string{`ANTIGRAVITY_SOURCE_METADATA={"tool":{"conversationId":"` + taintedConv + `"}}`}, "outbox", "act", item.ID, "--option=done"); err == nil {
		t.Fatalf("expected tainted caller via ANTIGRAVITY_SOURCE_METADATA to be blocked from hq outbox act, got: %s", out)
	}

	// S-2: hq propose rejects dual --cmd + -- <argv> and reserved --type
	for _, args := range [][]string{
		{"propose", "--type=external_action", "--summary=x", "--cmd=git status", "--", "/bin/true"},
		{"propose", "--draft=d1", "--summary=x", "--cmd=git status"},
		{"propose", "--type=gmail_send", "--summary=x", "--cmd=git status"},
		{"propose", "--type=gchat_send", "--summary=x", "--cmd=git status"},
		{"propose", "--type=rsi_overlay", "--summary=x", "--cmd=git status"},
	} {
		if out, err := runCLI(nil, args...); err == nil {
			t.Errorf("expected hq %v to fail, got: %s", args, out)
		}
	}

	// S-6: hq ideas promote --spawn rejects tainted caller, [Auto], and tainted item WITHOUT mutating status from pending
	autoConv := "conv-auto-cli"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-cli",
		ConversationID: autoConv,
		Kind:           "auto",
		Status:         "running",
		CreatedAt:      now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}
	cleanIdea, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "idea-clean-1",
		SourceSkill: "pulse",
		Scope:       "general",
		Tier:        outbox.TierIdeasFeed,
		Title:       "Clean idea",
		Summary:     "Do something",
	}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("outbox.Add cleanIdea: %v", err)
	}
	if out, err := runCLI([]string{`ANTIGRAVITY_SOURCE_METADATA={"tool":{"conversationId":"` + autoConv + `"}}`}, "ideas", "promote", cleanIdea.ID, "--spawn", "--dry-run"); err == nil {
		t.Fatalf("expected [Auto] ideas promote --spawn to fail, got: %s", out)
	}
	if got, _ := outbox.GetByID(vaultDir, cleanIdea.ID); got.Status != outbox.StatusPending {
		t.Fatalf("expected cleanIdea status to remain pending after denied --spawn, got %q", got.Status)
	}

	taintedIdea, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "idea-tainted-1",
		SourceSkill: "inbox-triage",
		Scope:       "inbox",
		Tier:        outbox.TierIdeasFeed,
		Tainted:     true,
		Title:       "Tainted idea",
		Summary:     "Untrusted",
	}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("outbox.Add taintedIdea: %v", err)
	}
	if out, err := runCLI(nil, "ideas", "promote", taintedIdea.ID, "--spawn", "--dry-run"); err == nil {
		t.Fatalf("expected tainted item ideas promote --spawn to fail, got: %s", out)
	}
	if got, _ := outbox.GetByID(vaultDir, taintedIdea.ID); got.Status != outbox.StatusPending {
		t.Fatalf("expected taintedIdea status to remain pending after denied --spawn, got %q", got.Status)
	}
}

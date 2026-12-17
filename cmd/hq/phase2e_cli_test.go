package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/kernel"
)

func TestPhase2ERsiGradeOutcomesAndEvalCLI(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "hq")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v (%s)", err, string(out))
	}
	vaultDir := filepath.Join(tmp, "local")
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)

	runCLI := func(extra []string, args ...string) (string, error) {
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
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. 0 closed briefs -> skipped cleanly.
	out, err := runCLI(nil, "rsi", "grade-outcomes", "--no-llm", "--json")
	if err != nil {
		t.Fatalf("grade-outcomes empty failed: %v (%s)", err, out)
	}
	var rep struct {
		Skipped bool `json:"skipped"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || !rep.Skipped {
		t.Fatalf("expected skipped=true, got %q err=%v", out, err)
	}

	// 2. --apply-learned blocked for non-sleep-consolidate interactive caller.
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=conv-user"}, "rsi", "grade-outcomes", "--no-llm", "--apply-learned"); err == nil || !strings.Contains(out, "sleep-consolidate") {
		t.Fatalf("expected --apply-learned blocked for interactive caller, err=%v out=%q", err, out)
	}

	// 3. `hq rsi eval --json` includes `outcomes` object.
	evalOut, err := runCLI(nil, "rsi", "eval", "--json")
	if err != nil || !strings.Contains(evalOut, `"outcomes"`) {
		t.Fatalf("expected outcomes field in hq rsi eval --json, err=%v out=%q", err, evalOut)
	}

	// 4. PreToolUse allows `hq rsi grade-outcomes --json` for registered [Auto] sleep-consolidate.
	sleepConv := "conv-sleep-phase2e"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-sleep-consolidate",
		Title:          "[Auto] sleep-consolidate",
		Kind:           "auto",
		ConversationID: sleepConv,
		Status:         "active",
	}); err != nil {
		t.Fatal(err)
	}
	hookCmd := exec.Command(bin, "hook", "pre-tool")
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
			continue
		}
		env = append(env, kv)
	}
	hookCmd.Env = append(env, "HQ_VAULT_DIR="+vaultDir, "HQ_ROOT_DIR="+tmp)
	hookCmd.Stdin = strings.NewReader(`{"conversationId":"` + sleepConv + `","toolCall":{"name":"run_command","args":{"CommandLine":"hq rsi grade-outcomes --json"}}}`)
	hookOut, _ := hookCmd.CombinedOutput()
	if strings.Contains(string(hookOut), `"deny"`) {
		t.Fatalf("expected PreToolUse to allow sleep-consolidate `hq rsi grade-outcomes`, got %q", string(hookOut))
	}
}

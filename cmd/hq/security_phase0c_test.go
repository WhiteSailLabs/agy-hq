package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPhase0cCLIAgentSessionEnvParity(t *testing.T) {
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

	envVariants := [][]string{
		{`ANTIGRAVITY_SOURCE_METADATA={"tool":{"conversationId":"conv-meta-p0c"}}`},
		{"ANTIGRAVITY_TRAJECTORY_ID=traj-p0c-1"},
	}
	for _, extra := range envVariants {
		if out, err := runCLI(extra, "channel", "apply-config", "--bridge=pack/b", "--payload-file="+filepath.Join(tmp, "p.json")); err == nil || !strings.Contains(out, "refused") {
			t.Errorf("channel apply-config with %v: expected refused, got err=%v out=%q", extra, err, out)
		}
		if out, err := runCLI(extra, "delegate", "poll"); err == nil || !strings.Contains(out, "refused") {
			t.Errorf("delegate poll with %v: expected refused, got err=%v out=%q", extra, err, out)
		}
	}

	// [Auto] detection via ANTIGRAVITY_SOURCE_METADATA alone on migrated CLI verb.
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-cli-p0c",
		Title:          "[Auto] CLI Worker",
		Kind:           "auto",
		ConversationID: "conv-auto-cli-p0c",
		Status:         "active",
		CreatedAt:      now.Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	metaAuto := []string{`ANTIGRAVITY_SOURCE_METADATA={"tool":{"conversationId":"conv-auto-cli-p0c"}}`}
	if out, err := runCLI(metaAuto, "rsi", "apply", "rsi-1", "--expect-diff-sha256=abcdef123456"); err == nil || !strings.Contains(out, "autonomous [Auto] workers cannot directly apply RSI proposals") {
		t.Errorf("rsi apply via metadata: expected [Auto] denial, got err=%v out=%q", err, out)
	}

	// Direct taint.ResolveCallerConvID parity check.
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("HQ_STRICT_CALLER_ENV", "1")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", `{"tool":{"conversationId":"conv-taint-meta-p0c"}}`)
	if got, err := taint.ResolveCallerConvID(vaultDir, "ignored-flag"); err != nil || got != "conv-taint-meta-p0c" {
		t.Fatalf("ResolveCallerConvID = %q (err=%v), want conv-taint-meta-p0c", got, err)
	}
}

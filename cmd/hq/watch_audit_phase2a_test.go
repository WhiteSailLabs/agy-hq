package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPhase2AWatchAuditCLI(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "hq")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v (%s)", err, string(out))
	}
	vaultDir := filepath.Join(tmp, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatal(err)
	}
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

	if out, err := runCLI(nil, "watch", "audit"); err != nil || !strings.Contains(out, "No watcher poll audit entries") {
		t.Fatalf("expected clean empty audit, got err=%v out=%q", err, out)
	}
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{ConvID: "conv-tainted-audit", Source: "watcher:gmail"}); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=conv-tainted-audit"}, "watch", "audit"); err == nil {
		t.Fatalf("expected tainted caller blocked from watch audit, got: %s", out)
	}
}

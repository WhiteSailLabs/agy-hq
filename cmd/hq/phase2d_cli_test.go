package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/plugin"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPhase2DSidecarFastPathWatchOutboxIDAndBundleBin(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "hq")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v (%s)", err, string(out))
	}
	missingVault := filepath.Join(tmp, "never-created-vault")
	runEnv := func(extra ...string) []string {
		var env []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
				continue
			}
			env = append(env, kv)
		}
		return append(env, extra...)
	}

	// 1. Pre-Vault `hq sidecar console` refuses empty token without touching/creating missingVault.
	cmd1 := exec.Command(bin, "sidecar", "console", "--listen=127.0.0.1:0")
	cmd1.Env = runEnv("HQ_VAULT_DIR="+missingVault, "HQ_ROOT_DIR="+tmp)
	if out, err := cmd1.CombinedOutput(); err == nil || !strings.Contains(string(out), "ANTIGRAVITY_SIDECAR_UI_TOKEN") {
		t.Fatalf("expected empty token refusal, err=%v out=%q", err, string(out))
	}
	if _, err := os.Stat(missingVault); !os.IsNotExist(err) {
		t.Fatalf("sidecar fast-path must not create or touch vault directory")
	}

	// 2. Pre-Vault `hq sidecar console` refuses execution inside an agent session env.
	cmd2 := exec.Command(bin, "sidecar", "console", "--listen=127.0.0.1:0")
	cmd2.Env = runEnv("HQ_VAULT_DIR="+missingVault, "HQ_ROOT_DIR="+tmp, "ANTIGRAVITY_CONVERSATION_ID=conv-agent-1", "ANTIGRAVITY_SIDECAR_UI_TOKEN=tok")
	if out, err := cmd2.CombinedOutput(); err == nil || !strings.Contains(string(out), "agent session") {
		t.Fatalf("expected agent session refusal, err=%v out=%q", err, string(out))
	}

	// 3. PreToolUse denies `hq sidecar console` in LLM sessions.
	vaultDir := filepath.Join(tmp, "local")
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	cmdHook := exec.Command(bin, "hook", "pre-tool")
	cmdHook.Env = runEnv("HQ_VAULT_DIR="+vaultDir, "HQ_ROOT_DIR="+tmp)
	cmdHook.Stdin = strings.NewReader(`{"conversationId":"conv-llm-1","toolCall":{"name":"run_command","args":{"CommandLine":"hq sidecar console"}}}`)
	hookOut, _ := cmdHook.CombinedOutput()
	if !strings.Contains(string(hookOut), `"deny"`) {
		t.Fatalf("expected PreToolUse to deny hq sidecar console, got %q", string(hookOut))
	}

	// 4. `hq watch read --outbox-id` validation & taint propagation.
	now := time.Now().UTC()
	it, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:        "ob-opaque-1",
		Tier:      outbox.TierInterrupt,
		Tainted:   true,
		Connector: "gmail",
		Account:   "work",
		ThreadKey: "th-opaque-secret",
		Title:     "Opaque test",
		Summary:   "Test",
	}, outbox.AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	// Combining --outbox-id and --thread rejected.
	cmdComb := exec.Command(bin, "watch", "read", "--outbox-id="+it.ID, "--thread=x")
	cmdComb.Env = runEnv("HQ_VAULT_DIR="+vaultDir, "HQ_ROOT_DIR="+tmp)
	if out, err := cmdComb.CombinedOutput(); err == nil || !strings.Contains(string(out), "cannot be combined") {
		t.Fatalf("expected --outbox-id + --thread rejected, err=%v out=%q", err, string(out))
	}
	// Unknown --outbox-id rejected.
	cmdUnk := exec.Command(bin, "watch", "read", "--outbox-id=does-not-exist")
	cmdUnk.Env = runEnv("HQ_VAULT_DIR="+vaultDir, "HQ_ROOT_DIR="+tmp)
	if out, err := cmdUnk.CombinedOutput(); err == nil || !strings.Contains(string(out), "unknown outbox item") {
		t.Fatalf("expected unknown --outbox-id rejected, err=%v out=%q", err, string(out))
	}
	// Bare untainted conversation is blocked without bricking (RFC-0040 F8).
	cmdBare := exec.Command(bin, "watch", "read", "--outbox-id="+it.ID)
	cmdBare.Env = runEnv("HQ_VAULT_DIR="+vaultDir, "HQ_ROOT_DIR="+tmp, "ANTIGRAVITY_CONVERSATION_ID=conv-read-bare")
	if bareOut, bareErr := cmdBare.CombinedOutput(); bareErr == nil || !strings.Contains(string(bareOut), "self-tainting read blocked") {
		t.Fatalf("expected bare untainted --outbox-id rejected, err=%v out=%q", bareErr, string(bareOut))
	}
	if _, tainted := taint.Check(vaultDir, "conv-read-bare"); tainted {
		t.Fatalf("expected rejected --outbox-id caller to remain untainted")
	}
	// Known --outbox-id with matching ReaderFor task resolves through Ring-0 into watcher.ReadItems.
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "reader-opaque-1",
		Title:          "[Task:prepared] Review ob-opaque-1",
		Kind:           "task",
		Scope:          "prepared",
		Status:         "active",
		ConversationID: "conv-read-opaque",
		ReaderFor:      taint.CanonicalThreadAnchor("gmail", "work", "th-opaque-secret"),
		CreatedAt:      now.Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	cmdKnown := exec.Command(bin, "watch", "read", "--outbox-id="+it.ID)
	cmdKnown.Env = runEnv("HQ_VAULT_DIR="+vaultDir, "HQ_ROOT_DIR="+tmp, "ANTIGRAVITY_CONVERSATION_ID=conv-read-opaque")
	knownOut, _ := cmdKnown.CombinedOutput()
	if strings.Contains(string(knownOut), "unknown outbox item") || strings.Contains(string(knownOut), "cannot be combined") || strings.Contains(string(knownOut), "self-tainting read blocked") {
		t.Fatalf("expected --outbox-id resolved into watcher.ReadItems, got %q", string(knownOut))
	}

	// 5. Regular-file bin/hq bundling in standalone console sidecar (not a symlink).
	home := filepath.Join(tmp, "home")
	_ = os.MkdirAll(home, 0o755)
	t.Setenv("HOME", home)
	t.Setenv("HQ_HOME_DIR", home)
	t.Setenv("HQ_CONFIG_DIR", filepath.Join(home, ".gemini", "config"))
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", filepath.Join(home, ".gemini", "antigravity"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("HQ_SKIP_SYSTEMCTL", "1")
	t.Setenv("HQ_SKIP_LAUNCHCTL", "1")
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	res, err := plugin.Install(plugin.InstallOptions{
		PluginSrcDir:          filepath.Join(repoRoot, ".agents", "plugins", "agy-hq"),
		VaultDir:              vaultDir,
		ProjectDir:            tmp,
		BinDir:                filepath.Join(home, ".local", "bin"),
		InstallConsoleSidecar: true,
	})
	if err != nil {
		t.Fatalf("plugin.Install: %v", err)
	}
	bundledBin := filepath.Join(res.ConsoleSidecarDir, "bin", "hq")
	fi, err := os.Lstat(bundledBin)
	if err != nil {
		t.Fatalf("expected bundled regular bin/hq at %s: %v", bundledBin, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected regular executable bin/hq (no symlink), got mode=%v", fi.Mode())
	}
}

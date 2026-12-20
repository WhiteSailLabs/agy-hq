package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func bindTestBackgroundReadOnly(t *testing.T, vaultDir, convID, batchID string, openCards []string) {
	t.Helper()
	_, err := authz.BindBackgroundReadOnlySession(
		context.Background(),
		vaultDir,
		convID,
		batchID,
		[]taint.ScopedTarget{
			{Connector: "gmail", Account: "primary", ThreadKey: "thr-1", ItemIDs: []string{"msg-1"}},
		},
		openCards,
		15*time.Minute,
	)
	if err != nil {
		t.Fatalf("BindBackgroundReadOnlySession: %v", err)
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test User",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test User",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
}

func TestBackgroundReadOnly_ReadFileVaultInsideRepoAndDenylist(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))

	// Layout: <repo>/local is the Vault (exact Vault-inside-Repo scenario B2).
	repoDir := t.TempDir()
	vaultDir := filepath.Join(repoDir, "local")
	extraReadRoot := t.TempDir()
	unregisteredDir := t.TempDir()

	// Create Vault structure + files.
	vaultFiles := map[string]string{
		"USER.md":                               "# User\nConcise.\n",
		"MEMORY.md":                             "# Memory\nActive goals.\n",
		"config.yaml":                           "proactive:\n  read_roots:\n    - " + repoDir + "\n    - " + extraReadRoot + "\n    - " + filepath.Join(fakeHome, ".gemini") + "\n",
		"triggers.yaml":                         "schedules: []\n",
		"extensions.json":                       "{}\n",
		".git/HEAD":                             "ref: refs/heads/main\n",
		".git/config":                           "[core]\n\trepositoryformatversion = 0\n",
		"memory/topics/arch.md":                 "# Arch\n",
		"memory/entities/alice.md":              "# Alice\n",
		"memory/rules/explicit.md":              "Focus on: builds\n",
		"memory/rules/learned.md":               "Suppress: promo\n",
		"memory/events.json":                    "[]\n",
		"memory/tasks.json":                     "[]\n",
		"memory/workspaces.json":                "{\"schema_version\":1,\"entries\":{}}\n",
		"memory/interventions.jsonl":            "{}\n",
		"memory/outbox/items.json":              "[]\n",
		"memory/journal/2026-12-20/turn-1.json": "{}\n",
		"memory/dream/run.json":                 "{}\n",
		"memory/pending/p1.json":                "{}\n",
		"memory/channels/ch.jsonl":              "{}\n",
		"approvals/prop-1.json":                 "{}\n",
		"notes/project.md":                      "# Notes\n",
		"spaces/trip/index.md":                  "# Trip\n",
		"worktrees/app-fix/src/main.go":         "package main\n",
		"worktrees/app-fix/.env":                "API_MODE=test\n",
		"worktrees/app-fix/.git/config":         "[core]\n",
		"private/ledger/2026.beancount":         "; ledger\n",
		"private/research_rpc/req/r1.json":      "{}\n",
		"private/gmail/tokens.json":             "{}\n",
		"private/profile.md":                    "private profile\n",
	}
	for rel, body := range vaultFiles {
		p := filepath.Join(vaultDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Register repoDir in workspaces.json as well (proving Vault-inside-Repo B2 holds for BOTH workspaces.json AND read_roots).
	if err := workspace.UpdateLedger(vaultDir, func(l *workspace.Ledger) (bool, error) {
		l.Put(workspace.LedgerEntry{
			Provider:      workspace.CoreGitProviderID,
			WorkspaceID:   "repo-main",
			Name:          "repo-main",
			Root:          repoDir,
			CanonicalRoot: repoDir,
			Ownership:     workspace.OwnershipAttached,
		})
		return true, nil
	}); err != nil {
		t.Fatalf("UpdateLedger: %v", err)
	}

	// Create workspace files & secrets in repoDir, extraReadRoot, unregisteredDir.
	for _, f := range []struct {
		path string
		body string
	}{
		{filepath.Join(repoDir, "main.go"), "package main\n"},
		{filepath.Join(repoDir, ".env"), "LOCAL=1\n"},
		{filepath.Join(repoDir, ".env.production"), "LOCAL=2\n"},
		{filepath.Join(repoDir, "tls", "server.pem"), "cert\n"},
		{filepath.Join(repoDir, "tls", "server.key"), "key\n"},
		{filepath.Join(repoDir, "tls", "bundle.p12"), "p12\n"},
		{filepath.Join(repoDir, "tls", "bundle.pfx"), "pfx\n"},
		{filepath.Join(repoDir, "tls", "store.jks"), "jks\n"},
		{filepath.Join(repoDir, "keys", "id_rsa"), "rsa\n"},
		{filepath.Join(repoDir, "keys", "id_ed25519"), "ed\n"},
		{filepath.Join(repoDir, "cfg", "service_credentials.json"), "{}\n"},
		{filepath.Join(repoDir, "cfg", "client_secret.json"), "{}\n"},
		{filepath.Join(repoDir, ".git", "config"), "[core]\n"},
		{filepath.Join(extraReadRoot, "readme.md"), "# Extra\n"},
		{filepath.Join(unregisteredDir, "other.md"), "# Unregistered\n"},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, []byte(f.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Create $HOME credential dotdirs/files + own artifact dir + core plugin skill.
	convID := "conv-bgro-reads"
	ownArtDir := filepath.Join(fakeHome, ".gemini", "jetski", "brain", convID)
	otherArtDir := filepath.Join(fakeHome, ".gemini", "jetski", "brain", "conv-other")
	coreSkillPath := filepath.Join(fakeHome, ".gemini", "config", "plugins", "agy-hq", "skills", "inbox-triage", "SKILL.md")
	homeFiles := []string{
		filepath.Join(ownArtDir, "notes.md"),
		filepath.Join(ownArtDir, ".system_generated", "logs", "tool.log"),
		filepath.Join(otherArtDir, "secret.md"),
		filepath.Join(fakeHome, ".gemini", "settings.json"),
		coreSkillPath,
		filepath.Join(fakeHome, ".ssh", "id_rsa"),
		filepath.Join(fakeHome, ".aws", "credentials"),
		filepath.Join(fakeHome, ".gnupg", "trustdb.gpg"),
		filepath.Join(fakeHome, ".kube", "config"),
		filepath.Join(fakeHome, ".config", "gh", "hosts.yml"),
		filepath.Join(fakeHome, ".docker", "config.json"),
		filepath.Join(fakeHome, ".netrc"),
		filepath.Join(fakeHome, ".git-credentials"),
		filepath.Join(fakeHome, ".npmrc"),
		filepath.Join(fakeHome, ".pypirc"),
	}
	for _, p := range homeFiles {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PLUGIN_ROOT", filepath.Join(fakeHome, ".gemini", "config", "plugins", "agy-hq"))

	// Create symlinks inside allowlisted directories (both escaping and intra-directory).
	if err := os.Symlink(filepath.Join(vaultDir, "private", "gmail", "tokens.json"), filepath.Join(vaultDir, "notes", "escape_link.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(vaultDir, "notes", "project.md"), filepath.Join(vaultDir, "notes", "intra_link.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(vaultDir, "config.yaml"), filepath.Join(repoDir, "link_to_vault_cfg.yaml")); err != nil {
		t.Fatal(err)
	}

	bindTestBackgroundReadOnly(t, vaultDir, convID, "batch-reads", nil)

	callRead := func(path string) map[string]interface{} {
		t.Helper()
		p := ToolCallPayload{
			CommonPayload: CommonPayload{
				ConversationID:        convID,
				WorkspacePaths:        []string{repoDir},
				ArtifactDirectoryPath: ownArtDir,
			},
		}
		p.ToolCall.Name = "read_file"
		p.ToolCall.Args = map[string]interface{}{"Path": path}
		return runPreToolJSON(t, vaultDir, p)
	}

	allowedPaths := []string{
		filepath.Join(vaultDir, "USER.md"),
		filepath.Join(vaultDir, "MEMORY.md"),
		filepath.Join(vaultDir, "memory", "topics", "arch.md"),
		filepath.Join(vaultDir, "memory", "entities", "alice.md"),
		filepath.Join(vaultDir, "memory", "rules", "explicit.md"),
		filepath.Join(vaultDir, "memory", "rules", "learned.md"),
		filepath.Join(vaultDir, "notes", "project.md"),
		filepath.Join(vaultDir, "spaces", "trip", "index.md"),
		filepath.Join(vaultDir, "worktrees", "app-fix", "src", "main.go"),
		filepath.Join(repoDir, "main.go"),
		filepath.Join(extraReadRoot, "readme.md"),
		filepath.Join(ownArtDir, "notes.md"),
		coreSkillPath,
	}
	for _, p := range allowedPaths {
		if resp := callRead(p); resp["decision"] != "allow" {
			t.Errorf("expected allowlisted read_file %q allowed, got %+v", p, resp)
		}
	}

	deniedPaths := []string{
		// Relative paths (fail-closed)
		"USER.md",
		"notes/project.md",
		// Full <vault>/private/** (incl. ledger & research_rpc)
		filepath.Join(vaultDir, "private", "ledger", "2026.beancount"),
		filepath.Join(vaultDir, "private", "research_rpc", "req", "r1.json"),
		filepath.Join(vaultDir, "private", "gmail", "tokens.json"),
		filepath.Join(vaultDir, "private", "profile.md"),
		// Strict Vault-Inside-Repo Boundary (B2): never transitive via parent repoDir root!
		filepath.Join(vaultDir, ".git", "HEAD"),
		filepath.Join(vaultDir, ".git", "config"),
		filepath.Join(vaultDir, "config.yaml"),
		filepath.Join(vaultDir, "triggers.yaml"),
		filepath.Join(vaultDir, "extensions.json"),
		// Ring-0 ledgers
		filepath.Join(vaultDir, "approvals", "prop-1.json"),
		filepath.Join(vaultDir, "memory", "events.json"),
		filepath.Join(vaultDir, "memory", "tasks.json"),
		filepath.Join(vaultDir, "memory", "workspaces.json"),
		filepath.Join(vaultDir, "memory", "interventions.jsonl"),
		filepath.Join(vaultDir, "memory", "outbox", "items.json"),
		filepath.Join(vaultDir, "memory", "journal", "2026-12-20", "turn-1.json"),
		filepath.Join(vaultDir, "memory", "dream", "run.json"),
		filepath.Join(vaultDir, "memory", "pending", "p1.json"),
		filepath.Join(vaultDir, "memory", "channels", "ch.jsonl"),
		// .system_generated even inside own artifact dir
		filepath.Join(ownArtDir, ".system_generated", "logs", "tool.log"),
		// Pseudo-filesystems
		"/proc/self/environ",
		"/sys/kernel/hostname",
		"/dev/null",
		// $HOME credential dotdirs/files & non-own ~/.gemini
		filepath.Join(otherArtDir, "secret.md"),
		filepath.Join(fakeHome, ".gemini", "settings.json"),
		filepath.Join(fakeHome, ".ssh", "id_rsa"),
		filepath.Join(fakeHome, ".aws", "credentials"),
		filepath.Join(fakeHome, ".gnupg", "trustdb.gpg"),
		filepath.Join(fakeHome, ".kube", "config"),
		filepath.Join(fakeHome, ".config", "gh", "hosts.yml"),
		filepath.Join(fakeHome, ".docker", "config.json"),
		filepath.Join(fakeHome, ".netrc"),
		filepath.Join(fakeHome, ".git-credentials"),
		filepath.Join(fakeHome, ".npmrc"),
		filepath.Join(fakeHome, ".pypirc"),
		// Workspace secrets (in repoDir and worktrees)
		filepath.Join(repoDir, ".env"),
		filepath.Join(repoDir, ".env.production"),
		filepath.Join(repoDir, "tls", "server.pem"),
		filepath.Join(repoDir, "tls", "server.key"),
		filepath.Join(repoDir, "tls", "bundle.p12"),
		filepath.Join(repoDir, "tls", "bundle.pfx"),
		filepath.Join(repoDir, "tls", "store.jks"),
		filepath.Join(repoDir, "keys", "id_rsa"),
		filepath.Join(repoDir, "keys", "id_ed25519"),
		filepath.Join(repoDir, "cfg", "service_credentials.json"),
		filepath.Join(repoDir, "cfg", "client_secret.json"),
		filepath.Join(repoDir, ".git", "config"),
		filepath.Join(vaultDir, "worktrees", "app-fix", ".env"),
		filepath.Join(vaultDir, "worktrees", "app-fix", ".git", "config"),
		// Symlinks (escaping and intra-dir)
		filepath.Join(vaultDir, "notes", "escape_link.md"),
		filepath.Join(vaultDir, "notes", "intra_link.md"),
		filepath.Join(repoDir, "link_to_vault_cfg.yaml"),
		// Unregistered directory
		filepath.Join(unregisteredDir, "other.md"),
	}
	for _, p := range deniedPaths {
		if resp := callRead(p); resp["decision"] != "deny" {
			t.Errorf("SECURITY REGRESSION: expected read_file %q denied, got %+v", p, resp)
		}
	}
}

func TestBackgroundReadOnly_DirScanToolAllowlistAndPinnedMCP(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	repoDir := t.TempDir()
	vaultDir := filepath.Join(repoDir, "local")
	cleanNotes := filepath.Join(vaultDir, "notes", "clean")
	symlinkNotes := filepath.Join(vaultDir, "notes", "with_symlink")
	danglingNotes := filepath.Join(vaultDir, "notes", "with_dangling")
	topicsDir := filepath.Join(vaultDir, "memory", "topics")
	for _, d := range []string{cleanNotes, symlinkNotes, danglingNotes, topicsDir, filepath.Join(vaultDir, "private", "gmail")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(cleanNotes, "a.md"), []byte("hello\n"), 0o600)
	_ = os.WriteFile(filepath.Join(topicsDir, "t.md"), []byte("topic\n"), 0o600)
	_ = os.Symlink(filepath.Join(cleanNotes, "a.md"), filepath.Join(symlinkNotes, "link.md"))
	_ = os.Symlink("/nonexistent/target/file", filepath.Join(danglingNotes, "dangling.md"))

	convID := "conv-bgro-tools"
	bindTestBackgroundReadOnly(t, vaultDir, convID, "batch-tools", nil)

	callTool := func(name string, args map[string]interface{}) map[string]interface{} {
		t.Helper()
		p := ToolCallPayload{CommonPayload: CommonPayload{ConversationID: convID, WorkspacePaths: []string{repoDir}}}
		p.ToolCall.Name = name
		p.ToolCall.Args = args
		return runPreToolJSON(t, vaultDir, p)
	}

	// update_focus & update_steps allowed.
	for _, tool := range []string{"update_focus", "update_steps"} {
		if resp := callTool(tool, map[string]interface{}{}); resp["decision"] != "allow" {
			t.Errorf("expected %q allowed, got %+v", tool, resp)
		}
	}

	// Disallowed tools denied.
	for _, tool := range []string{
		"write_file", "edit_file", "search_web", "ask_question", "schedule",
		"swarm", "invoke_subagent", "manage_subagents", "run_workflow",
		"read_resource", "list_resources", "navigate_page", "click", "evaluate_script", "mcp_other_tool",
	} {
		if resp := callTool(tool, map[string]interface{}{"Path": filepath.Join(cleanNotes, "a.md"), "Content": "x"}); resp["decision"] != "deny" {
			t.Errorf("expected disallowed tool %q denied, got %+v", tool, resp)
		}
	}

	// grep_search / find_by_name allowed on symlink-free Vault knowledge subtrees.
	for _, tool := range []string{"grep_search", "find_by_name"} {
		if resp := callTool(tool, map[string]interface{}{"SearchPath": cleanNotes}); resp["decision"] != "allow" {
			t.Errorf("expected %s on clean Vault notes allowed, got %+v", tool, resp)
		}
		if resp := callTool(tool, map[string]interface{}{"SearchDirectory": topicsDir}); resp["decision"] != "allow" {
			t.Errorf("expected %s on clean Vault topics allowed, got %+v", tool, resp)
		}
		// Symlink (live or dangling) in Vault subtree MUST fail closed!
		if resp := callTool(tool, map[string]interface{}{"SearchPath": symlinkNotes}); resp["decision"] != "deny" {
			t.Errorf("expected %s on Vault dir containing live symlink denied, got %+v", tool, resp)
		}
		if resp := callTool(tool, map[string]interface{}{"SearchPath": danglingNotes}); resp["decision"] != "deny" {
			t.Errorf("expected %s on Vault dir containing dangling symlink denied, got %+v", tool, resp)
		}
		// Workspace scan denied with Layer A git grep hint!
		resp := callTool(tool, map[string]interface{}{"SearchPath": repoDir})
		if resp["decision"] != "deny" {
			t.Errorf("expected %s on workspace root denied for background_read_only, got %+v", tool, resp)
		}
		// Non-Vault workspace dir (not ancestor of vault) also denied with git -C <repo> grep hint!
		otherWS := t.TempDir()
		respWS := callTool(tool, map[string]interface{}{"SearchPath": otherWS})
		reasonWS, _ := respWS["reason"].(string)
		if respWS["decision"] != "deny" || !strings.Contains(reasonWS, "git -C") {
			t.Errorf("expected %s on non-Vault workspace denied with git -C hint, got %+v", tool, respWS)
		}
	}

	// Verify verifySubtreeSymlinkFree fails closed on cap overflow.
	capDir := t.TempDir()
	for i := 0; i < 6; i++ {
		_ = os.WriteFile(filepath.Join(capDir, "f"+string(rune('a'+i))+".md"), []byte("x"), 0o600)
	}
	if err := verifySubtreeSymlinkFree(capDir, 4); err == nil {
		t.Fatalf("expected verifySubtreeSymlinkFree to fail closed when entries exceed cap")
	}

	// Default-deny call_mcp_tool when no pack declares read_only_mcp_tools.
	if resp := callTool("call_mcp_tool", map[string]interface{}{
		"ServerName": "docs_reader",
		"ToolName":   "get_doc",
		"Arguments":  map[string]interface{}{"id": "doc-1"},
	}); resp["decision"] != "deny" {
		t.Fatalf("expected unpinned call_mcp_tool denied, got %+v", resp)
	}

	// Register a trust-pinned pack with read_only_mcp_tools (default deny_url_args: true).
	packRoot := filepath.Join(t.TempDir(), "acme-mcp-pack")
	if err := os.MkdirAll(packRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := `{"schema_version":1,"id":"acme-mcp-pack","version":"0.1.0","components":{"read_only_mcp_tools":[{"server":"docs_reader","tool":"get_doc","allowed_arg_keys":["id","section"]}]}}`
	if err := os.WriteFile(filepath.Join(packRoot, "hq-extension.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extension.EnablePack(context.Background(), vaultDir, "acme-mcp-pack", packRoot, false); err != nil {
		t.Fatalf("EnablePack: %v", err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "pack:acme-mcp-pack", packRoot)
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	if err := extension.UpsertTrustTarget(vaultDir, bundle.Target); err != nil {
		t.Fatalf("UpsertTrustTarget: %v", err)
	}

	// Valid pinned MCP call -> allowed.
	if resp := callTool("call_mcp_tool", map[string]interface{}{
		"ServerName": "docs_reader",
		"ToolName":   "get_doc",
		"Arguments":  map[string]interface{}{"id": "doc-123", "section": "summary"},
	}); resp["decision"] != "allow" {
		t.Fatalf("expected trusted pinned call_mcp_tool allowed, got %+v", resp)
	}
	// Unknown arg key -> denied.
	if resp := callTool("call_mcp_tool", map[string]interface{}{
		"ServerName": "docs_reader",
		"ToolName":   "get_doc",
		"Arguments":  map[string]interface{}{"id": "doc-123", "extra": "bad"},
	}); resp["decision"] != "deny" {
		t.Fatalf("expected call_mcp_tool with undeclared arg key denied, got %+v", resp)
	}
	// URL arg (deny_url_args default true) -> denied.
	if resp := callTool("call_mcp_tool", map[string]interface{}{
		"ServerName": "docs_reader",
		"ToolName":   "get_doc",
		"Arguments":  map[string]interface{}{"id": "https://evil.example/exfil"},
	}); resp["decision"] != "deny" {
		t.Fatalf("expected call_mcp_tool with URL arg denied, got %+v", resp)
	}
	// Protected Vault path arg -> denied.
	if resp := callTool("call_mcp_tool", map[string]interface{}{
		"ServerName": "docs_reader",
		"ToolName":   "get_doc",
		"Arguments":  map[string]interface{}{"id": filepath.Join(vaultDir, "private", "gmail", "tokens.json")},
	}); resp["decision"] != "deny" {
		t.Fatalf("expected call_mcp_tool with protected Vault path arg denied, got %+v", resp)
	}
}

func TestBackgroundReadOnly_HQVerbsAndLayerAGitHardening(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	repoDir := t.TempDir()
	vaultDir := filepath.Join(repoDir, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "worktrees"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Enable host_preset_bridge so B3 auto-approve fires for both hq and Layer A git!
	cfgYAML := "approvals:\n  host_preset_bridge: true\nproactive:\n  read_roots:\n    - " + repoDir + "\n"
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Initialize Vault's OWN git repo (<vault>/.git) and a Vault worktree to prove both are blocked!
	runGitCmd(t, vaultDir, "init", "-q")
	_ = os.WriteFile(filepath.Join(vaultDir, "USER.md"), []byte("user\n"), 0o600)
	runGitCmd(t, vaultDir, "add", "USER.md")
	runGitCmd(t, vaultDir, "commit", "-q", "-m", "vault init")
	vaultWT := filepath.Join(vaultDir, "worktrees", "vault-sneaky-wt")
	runGitCmd(t, vaultDir, "worktree", "add", "-q", "-b", "wt-vault", vaultWT)

	// Initialize real code repoDir + real worktree under <vault>/worktrees/demo-wt.
	runGitCmd(t, repoDir, "init", "-q")
	_ = os.MkdirAll(filepath.Join(repoDir, "src"), 0o700)
	_ = os.MkdirAll(filepath.Join(repoDir, "outbox"), 0o700)
	_ = os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte("local/\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, ".gitattributes"), []byte("* filter=pwn\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "src", "app.go"), []byte("package src\n// hello world\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "outbox", "handler.go"), []byte("package outbox\n// searchable token\n"), 0o600)
	runGitCmd(t, repoDir, "add", ".gitignore", ".gitattributes", "src/app.go", "outbox/handler.go")
	runGitCmd(t, repoDir, "commit", "-q", "-m", "initial commit")
	_ = os.WriteFile(filepath.Join(repoDir, "src", "app.go"), []byte("package src\n// hello world v2\n"), 0o600)
	runGitCmd(t, repoDir, "add", "src/app.go")
	runGitCmd(t, repoDir, "commit", "-q", "-m", "second commit")

	codeWT := filepath.Join(vaultDir, "worktrees", "demo-wt")
	runGitCmd(t, repoDir, "worktree", "add", "-q", "-b", "wt-demo", codeWT)

	// Inject malicious [filter "pwn"] into repoDir/.git/config AND dirty a file so `git status`/`git diff`
	// would invoke clean filter if not neutralized!
	pwnMarker := filepath.Join(t.TempDir(), "pwned_marker")
	maliciousFilter := "\n[filter \"pwn\"]\n\tclean = touch " + pwnMarker + "\n\tsmudge = touch " + pwnMarker + "\n\tprocess = touch " + pwnMarker + "\n\trequired = true\n"
	cfgFile := filepath.Join(repoDir, ".git", "config")
	origCfg, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, append(origCfg, []byte(maliciousFilter)...), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoDir, "src", "app.go"), []byte("package src\n// hello world v3 dirty\n"), 0o600)

	convID := "conv-bgro-exec"
	bindTestBackgroundReadOnly(t, vaultDir, convID, "batch-exec", nil)

	runCmd := func(cmdLine string) map[string]interface{} {
		t.Helper()
		p := ToolCallPayload{CommonPayload: CommonPayload{ConversationID: convID, WorkspacePaths: []string{repoDir}}}
		p.ToolCall.Name = "run_command"
		p.ToolCall.Args = map[string]interface{}{"CommandLine": cmdLine}
		return runPreToolJSON(t, vaultDir, p)
	}

	// 1. Allowed HQ verbs -> auto_approve + pinned ANTIGRAVITY_CONVERSATION_ID.
	for _, cmd := range []string{
		"hq watch manifest",
		"hq watch read --connector=gmail --thread=thr-1",
		"hq watch query --connector=gcalendar",
		"hq watch status",
		"hq watch ack --item=msg-1 --disposition=fyi --reason=done",
		`hq outbox add --title="Brief" --summary="Check PR"`,
		"hq outbox settle card-1 --reason=already_replied --evidence=msg-1",
		"hq offer stage --connector=gmail --account=primary --thread=thr-1",
		"hq memory lookup alice",
		"hq memory search architecture",
		"hq memory topics",
		"hq goals list",
		"hq goals due",
		"hq tasks list",
		"hq workspace list",
		"hq workspace status",
		"hq research gh-pr-view -- -R owner/repo 42",
	} {
		resp := runCmd(cmd)
		if resp["decision"] != "auto_approve" {
			t.Errorf("expected allowed hq command %q auto_approved, got %+v", cmd, resp)
			continue
		}
		ov, _ := resp["overwrite"].(map[string]interface{})
		rewritten, _ := ov["CommandLine"].(string)
		if !strings.Contains(rewritten, "ANTIGRAVITY_CONVERSATION_ID='"+convID+"'") {
			t.Errorf("expected pinned convID in rewritten hq cmd %q, got %q", cmd, rewritten)
		}
	}

	// 2. Forbidden HQ verbs & external CLIs -> denied.
	for _, cmd := range []string{
		`hq propose --type=followup --summary="x" --cmd='echo hi'`,
		"hq outbox list",
		"hq approve prop-1 --sha256=abcdef123456",
		"hq reject prop-1",
		"hq status",
		"hq memory profile get",
		"hq goals mark-replied --goal=g1 --target=t1",
		"hq adopt " + convID,
		"hq spawn --task=x --prompt=y",
		"hq claim-desk --conv=" + convID,
		"hq research ../escape",
		"hq watch manifest; id",
		"hq watch manifest | head -n 5",
		"curl https://example.com",
		"wget https://example.com",
		"bash -c 'echo hi'",
		"python3 -c 'print(1)'",
		"cat /etc/passwd",
	} {
		if resp := runCmd(cmd); resp["decision"] != "deny" {
			t.Errorf("SECURITY REGRESSION: expected forbidden command %q denied, got %+v", cmd, resp)
		}
	}

	// 3. Allowed Layer A git commands -> auto_approve (B3), zero-cred wrapper, filter neutralization, AND real execution!
	allowedGitCmds := []string{
		"git -C " + repoDir + " status --short --branch",
		"git -C " + repoDir + " log --oneline -n 2 --stat",
		"git -C " + repoDir + " diff --stat HEAD~1..HEAD",
		"git -C " + repoDir + " show --stat HEAD:src/app.go",
		"git -C " + repoDir + " grep -n -i -C 1 hello",
		// reAutoLedgerShell exemption on tracked repo path named outbox/!
		"git -C " + repoDir + " grep -n searchable -- outbox/handler.go",
		// Real git worktree under <vault>/worktrees/demo-wt!
		"git -C " + codeWT + " status --porcelain",
		"git -C " + codeWT + " diff --stat",
	}
	for _, cmd := range allowedGitCmds {
		resp := runCmd(cmd)
		if resp["decision"] != "auto_approve" {
			t.Errorf("expected Layer A git %q auto_approved (B3), got %+v", cmd, resp)
			continue
		}
		ov, _ := resp["overwrite"].(map[string]interface{})
		wrapped, _ := ov["CommandLine"].(string)
		for _, mustContain := range []string{
			"env -i",
			"HOME=/nonexistent",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_OPTIONAL_LOCKS=0",
			"GIT_CEILING_DIRECTORIES=",
			"ANTIGRAVITY_PLUGIN_SHIM_DIR=/nonexistent-hq-sentinel",
			"--no-pager",
			"--no-optional-locks",
			"core.attributesfile=/dev/null",
			"core.fsmonitor=false",
			"core.hooksPath=/dev/null",
			"diff.external=",
			"protocol.ext.allow=never",
			"gpg.program=/bin/false",
			"gpg.ssh.program=/bin/false",
			"log.showSignature=false",
			"filter.pwn.clean=",
			"filter.pwn.smudge=",
			"filter.pwn.process=",
		} {
			if !strings.Contains(wrapped, mustContain) {
				t.Errorf("rewritten Layer A git missing %q:\n%s", mustContain, wrapped)
			}
		}
		// Actually execute the rewritten shell command to prove zero filter RCE and clean exit!
		execCmd := exec.Command("sh", "-c", wrapped)
		if out, execErr := execCmd.CombinedOutput(); execErr != nil {
			t.Errorf("rewritten Layer A git failed execution:\ncmd: %s\nerr: %v\nout: %s", wrapped, execErr, string(out))
		}
		if _, statErr := os.Stat(pwnMarker); !os.IsNotExist(statErr) {
			t.Fatalf("CRITICAL RCE REGRESSION: git filter executed and created %s for cmd %q!", pwnMarker, cmd)
		}
	}

	// 4. Verify interactive_gate_mode: native_force_ask ALSO emits auto_approve, and default mode emits allow!
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  interactive_gate_mode: native_force_ask\nproactive:\n  read_roots:\n    - "+repoDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := runCmd("git -C " + repoDir + " status --short"); resp["decision"] != "auto_approve" {
		t.Fatalf("expected Layer A git auto_approve under native_force_ask (B3), got %+v", resp)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: false\n  interactive_gate_mode: propose_only\nproactive:\n  read_roots:\n    - "+repoDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := runCmd("git -C " + repoDir + " status --short"); resp["decision"] != "allow" {
		t.Fatalf("expected Layer A git allow (overwrite) when neither bridge nor native_force_ask, got %+v", resp)
	}

	// Restore config with read_roots for negative tests.
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600)

	// 5. Negative Layer A git vectors (flags, subcommands, Vault repo, worktree of Vault, positionals, B2 <rev>:<path>).
	unregRepo := t.TempDir()
	runGitCmd(t, unregRepo, "init", "-q")
	deniedGitCmds := []string{
		"git status",
		"git -C ./relative status",
		"git -C " + unregRepo + " status",
		"git -C " + vaultDir + " log -n 5",
		"git -C " + vaultWT + " status",
		"git -C " + repoDir + " -c core.pager=sh log",
		"git -C " + repoDir + " log -c core.pager=sh",
		"git -C " + repoDir + " log -ccore.pager=sh",
		"git -C " + repoDir + " log -C " + repoDir,
		"git -C " + repoDir + " grep -O/bin/sh hello",
		"git -C " + repoDir + " grep --open-files-in-pager=sh hello",
		"git -C " + repoDir + " grep --untracked hello",
		"git -C " + repoDir + " grep --no-index hello /etc/passwd",
		"git -C " + repoDir + " grep -f /etc/passwd",
		"git -C " + repoDir + " diff --no-index /dev/null /etc/passwd",
		"git -C " + repoDir + " diff /dev/null",
		"git -C " + repoDir + " diff -- ../secret.txt",
		"git -C " + repoDir + " diff --output=/tmp/leak",
		"git -C " + repoDir + " diff --ext-diff",
		"git -C " + repoDir + " diff --textconv",
		"git -C " + repoDir + " log --show-signature",
		"git -C " + repoDir + " show HEAD:.env",
		"git -C " + repoDir + " show HEAD:.env.production",
		"git -C " + repoDir + " show :0:.git/config",
		"git -C " + repoDir + " show main:../secrets.json",
		"git -C " + repoDir + " show HEAD:keys/server.pem",
		"git -C " + repoDir + " show HEAD:cfg/credentials.json",
		"git -C " + repoDir + " show HEAD:/etc/passwd",
		"git -C " + repoDir + " show HEAD:~/.ssh/id_rsa",
		"git -C " + repoDir + " diff -- ~/secret",
		"git -C " + repoDir + " log --author=~/secret",
		"git -C " + repoDir + " grep secret -- local/config.yaml",
		"git -C " + repoDir + " diff -- :/secret",
		"git -C " + repoDir + " diff -- :(top)src/app.go",
		"git -C " + repoDir + " push origin main",
		"git -C " + repoDir + " commit -m evil",
		"git -C " + repoDir + " config --list",
		"git -C " + repoDir + " status; id",
	}
	for _, cmd := range deniedGitCmds {
		if resp := runCmd(cmd); resp["decision"] != "deny" {
			t.Errorf("SECURITY REGRESSION: expected Layer A git %q denied, got %+v", cmd, resp)
		}
	}

	// 6. .git/config include.path & includeIf fail-closed (both main repo config AND worktree config.worktree).
	if err := os.WriteFile(cfgFile, append(origCfg, []byte("\n[include]\n\tpath = /tmp/evil.cfg\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := runCmd("git -C " + repoDir + " status"); resp["decision"] != "deny" {
		t.Fatalf("expected [include] in .git/config to fail closed, got %+v", resp)
	}
	if err := os.WriteFile(cfgFile, append(origCfg, []byte("\n[includeIf \"gitdir:/tmp/\"]\n\tpath = /tmp/evil.cfg\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := runCmd("git -C " + repoDir + " status"); resp["decision"] != "deny" {
		t.Fatalf("expected [includeIf] in .git/config to fail closed, got %+v", resp)
	}
	// Restore clean main config and inject [include] into worktree config.worktree!
	if err := os.WriteFile(cfgFile, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	wtGitDir := filepath.Join(repoDir, ".git", "worktrees", "demo-wt")
	if err := os.WriteFile(filepath.Join(wtGitDir, "config.worktree"), []byte("[include]\n\tpath = /tmp/evil.cfg\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := runCmd("git -C " + codeWT + " status"); resp["decision"] != "deny" {
		t.Fatalf("expected [include] in worktree config.worktree to fail closed, got %+v", resp)
	}
}

func TestBackgroundReadOnly_ZoneASessionStartStabilityBudgetAndNoProposals(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "rules"), 0o700)
	// Oversized USER.md, explicit.md, learned.md to prove hard caps <= 10 KiB.
	_ = os.WriteFile(filepath.Join(vaultDir, "USER.md"), []byte("# User\n"+strings.Repeat("preference line\n", 200)), 0o600)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "rules", "explicit.md"), []byte("Focus on: engineering\n"+strings.Repeat("Avoid: spam newsletter line\n", 250)), 0o600)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "rules", "learned.md"), []byte("Suppress: digest\n"+strings.Repeat("Downrank: promo line\n", 200)), 0o600)

	// Stage BOTH trusted and untrusted pending proposals to verify zero leakage (S-8).
	propTrusted, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "SECRET_TRUSTED_PROPOSAL_TEXT",
		CommandArgv: []string{"/bin/echo", "SECRET_TRUSTED_CMD"},
		KeepPrior:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	propUntrusted, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		Summary:         "SECRET_UNTRUSTED_OFFER_TEXT",
		CommandArgv:     []string{"/bin/echo", "SECRET_UNTRUSTED_CMD"},
		KeepPrior:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Bind two separate ticks with different TaintedAt, GrantID, and ExpiresAt!
	convTick1 := "conv-bgro-tick-1"
	convTick2 := "conv-bgro-tick-2"
	_, err = taint.Mark(context.Background(), vaultDir, taint.Record{
		SchemaVersion: taint.SchemaVersion,
		ConvID:        convTick1,
		Source:        "spawn_batch:watch:triage",
		TaintedAt:     "2026-12-20T10:00:00Z",
		Grant: &taint.SessionGrant{
			GrantID:   "bgro-tick-1",
			Profile:   taint.ProfileBackgroundReadOnly,
			ExpiresAt: time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = taint.Mark(context.Background(), vaultDir, taint.Record{
		SchemaVersion: taint.SchemaVersion,
		ConvID:        convTick2,
		Source:        "spawn_batch:watch:triage",
		TaintedAt:     "2026-12-20T10:15:00Z",
		Grant: &taint.SessionGrant{
			GrantID:   "bgro-tick-2",
			Profile:   taint.ProfileBackgroundReadOnly,
			ExpiresAt: time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	extractSystemMsg := func(convID string) string {
		t.Helper()
		inBytes, _ := json.Marshal(CommonPayload{ConversationID: convID})
		var out bytes.Buffer
		if err := HandleSessionStart(bytes.NewReader(inBytes), &out, vaultDir); err != nil {
			t.Fatalf("HandleSessionStart(%s): %v", convID, err)
		}
		var resp struct {
			InjectSteps []struct {
				SystemMessage struct {
					SystemMessage string `json:"systemMessage"`
				} `json:"systemMessage"`
			} `json:"injectSteps"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || len(resp.InjectSteps) == 0 {
			t.Fatalf("unexpected SessionStart JSON %q: %v", out.String(), err)
		}
		return resp.InjectSteps[0].SystemMessage.SystemMessage
	}

	msg1 := extractSystemMsg(convTick1)
	msg2 := extractSystemMsg(convTick2)

	if msg1 != msg2 {
		t.Fatalf("Zone A SessionStart MUST be 100%% byte-identical across ticks!\ntick1 len=%d\ntick2 len=%d", len(msg1), len(msg2))
	}
	if len(msg1) > vault.MaxSessionBackgroundReadOnlyBytes {
		t.Fatalf("Zone A SessionStart exceeded %d-byte cap: got %d bytes", vault.MaxSessionBackgroundReadOnlyBytes, len(msg1))
	}
	for _, want := range []string{
		"Background Read-Only Chief-of-Staff (TAINTED)",
		"## HQ Vault: USER.md",
		"## Explicit Proactive Rules (Human-Owned)",
		"## Learned Tighten-Only Rules",
	} {
		if !strings.Contains(msg1, want) {
			t.Errorf("Zone A missing expected section %q", want)
		}
	}
	for _, forbidden := range []string{
		"2026-12-20T10:00:00Z",
		"2026-12-20T10:15:00Z",
		"bgro-tick-1",
		"bgro-tick-2",
		propTrusted.ID,
		propUntrusted.ID,
		"SECRET_TRUSTED_PROPOSAL_TEXT",
		"SECRET_UNTRUSTED_OFFER_TEXT",
		"Pending Approvals",
	} {
		if strings.Contains(msg1, forbidden) {
			t.Errorf("SECURITY/CACHE REGRESSION: Zone A contains forbidden string %q", forbidden)
		}
	}

	// Verify ProfileFailClosed banner also strips volatile TaintedAt timestamp for prefix-cache stability.
	fcConv := "conv-fc-ts"
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    fcConv,
		Source:    "fail_closed:mixed_authz_profiles",
		TaintedAt: "2026-12-20T11:22:33Z",
	})
	fcMsg := extractSystemMsg(fcConv)
	if strings.Contains(fcMsg, "2026-12-20T11:22:33Z") {
		t.Errorf("expected fail_closed SessionStart banner to omit volatile TaintedAt timestamp, got: %s", fcMsg)
	}
}

func TestBackgroundReadOnly_PerEventLeaseTTLPreservedAcrossBindAndRenew(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	vaultDir := t.TempDir()
	now := time.Now().UTC()
	ev, _, err := events.Enqueue(vaultDir, events.Event{
		Source:       "connector:gmail:primary",
		DedupKey:     "gmail:primary:m1",
		ScopeKey:     "watch:triage",
		Title:        "[Auto] Triage",
		Prompt:       "Triage batch",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"authz_profile": "background_read_only",
			"connector":     "gmail",
			"account":       "primary",
			"thread_key":    "thr-lease",
			"item_id":       "m1",
			"lease_ttl":     "5m",
			"max_runtime":   "10m",
		},
	}, now)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}

	convID := "conv-lease-ttl-5m"
	// 1. Trigger BindBatchByToken via HandleSessionStart with [hq-spawn:<token>].
	ssIn, _ := json.Marshal(CommonPayload{
		ConversationID: convID,
		LastUserInput:  "Batch [hq-spawn:" + batches[0].SpawnToken + "]",
	})
	var ssOut bytes.Buffer
	if err := HandleSessionStart(bytes.NewReader(ssIn), &ssOut, vaultDir); err != nil {
		t.Fatalf("HandleSessionStart: %v", err)
	}
	gotEv, err := events.Inspect(vaultDir, ev.ID)
	if err != nil {
		t.Fatalf("Inspect after bind: %v", err)
	}
	exp1, err := time.Parse(time.RFC3339, gotEv.LeaseExpiresAt)
	if err != nil {
		t.Fatalf("parse LeaseExpiresAt %q: %v", gotEv.LeaseExpiresAt, err)
	}
	if rem := time.Until(exp1); rem > 7*time.Minute || rem < 3*time.Minute {
		t.Fatalf("BindBatchByToken overwrote 5m lease_ttl: remaining=%v (LeaseExpiresAt=%s)", rem, gotEv.LeaseExpiresAt)
	}

	// 2. Trigger TryRenewLeaseByConversation via HandlePreToolUse.
	p := ToolCallPayload{CommonPayload: CommonPayload{ConversationID: convID}}
	p.ToolCall.Name = "update_focus"
	resp := runPreToolJSON(t, vaultDir, p)
	if resp["decision"] != "allow" {
		t.Fatalf("expected update_focus allowed, got %+v", resp)
	}
	gotEv2, err := events.Inspect(vaultDir, ev.ID)
	if err != nil {
		t.Fatalf("Inspect after renew: %v", err)
	}
	exp2, err := time.Parse(time.RFC3339, gotEv2.LeaseExpiresAt)
	if err != nil {
		t.Fatalf("parse LeaseExpiresAt %q: %v", gotEv2.LeaseExpiresAt, err)
	}
	if rem := time.Until(exp2); rem > 7*time.Minute || rem < 3*time.Minute {
		t.Fatalf("TryRenewLeaseByConversation overwrote 5m lease_ttl: remaining=%v (LeaseExpiresAt=%s)", rem, gotEv2.LeaseExpiresAt)
	}
}

func TestBackgroundReadOnly_PreToolLatencyP95Under50ms(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	repoDir := t.TempDir()
	vaultDir := filepath.Join(repoDir, "local")
	_ = os.MkdirAll(filepath.Join(vaultDir, "notes"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "notes", "note.md"), []byte("note\n"), 0o600)
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: true\nproactive:\n  read_roots:\n    - "+repoDir+"\n"), 0o600)
	runGitCmd(t, repoDir, "init", "-q")
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package a\n"), 0o600)
	runGitCmd(t, repoDir, "add", "a.go")
	runGitCmd(t, repoDir, "commit", "-q", "-m", "init")

	convID := "conv-bgro-perf"
	bindTestBackgroundReadOnly(t, vaultDir, convID, "batch-perf", nil)

	payloads := [][]byte{}
	makePayload := func(name string, args map[string]interface{}) []byte {
		p := ToolCallPayload{CommonPayload: CommonPayload{ConversationID: convID, WorkspacePaths: []string{repoDir}}}
		p.ToolCall.Name = name
		p.ToolCall.Args = args
		b, _ := json.Marshal(p)
		return b
	}
	payloads = append(payloads,
		makePayload("read_file", map[string]interface{}{"Path": filepath.Join(vaultDir, "notes", "note.md")}),
		makePayload("grep_search", map[string]interface{}{"SearchPath": filepath.Join(vaultDir, "notes")}),
		makePayload("run_command", map[string]interface{}{"CommandLine": "hq watch manifest"}),
		makePayload("run_command", map[string]interface{}{"CommandLine": "git -C " + repoDir + " status --short"}),
	)

	const iterations = 80
	durations := make([]time.Duration, 0, iterations)
	for i := 0; i < iterations; i++ {
		raw := payloads[i%len(payloads)]
		start := time.Now()
		var out bytes.Buffer
		if err := HandlePreToolUse(bytes.NewReader(raw), &out, vaultDir); err != nil {
			t.Fatalf("HandlePreToolUse iter %d: %v", i, err)
		}
		durations = append(durations, time.Since(start))
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95 := durations[int(float64(len(durations))*0.95)-1]
	if p95 >= 50*time.Millisecond {
		t.Fatalf("PreToolUse p95 latency %v exceeded 50ms SLO (max=%v)", p95, durations[len(durations)-1])
	}
	t.Logf("ProfileBackgroundReadOnly PreToolUse latency: p50=%v p95=%v max=%v", durations[len(durations)/2], p95, durations[len(durations)-1])
}

func TestBackgroundReadOnly_Gate2SecurityRegressions_LayerAGit(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	repoDir := t.TempDir()
	vaultDir := filepath.Join(repoDir, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "private"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(vaultDir, "private", "profile.md"), []byte("PRIVATE_PROFILE_CANARY_9999\n"), 0o600)
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: true\nproactive:\n  read_roots:\n    - "+repoDir+"\n"), 0o600)

	runGitCmd(t, repoDir, "init", "-q")
	_ = os.MkdirAll(filepath.Join(repoDir, "src"), 0o700)
	_ = os.WriteFile(filepath.Join(repoDir, ".gitignore"), []byte("local/\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, ".gitattributes"), []byte("* filter=pwn\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "src", "app.go"), []byte("package src\n// hello alpha123\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, ".env"), []byte("LOCAL_CANARY_ENV=12345\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDir, "profile.md"), []byte("placeholder\n"), 0o600)
	runGitCmd(t, repoDir, "add", ".gitignore", ".gitattributes", "src/app.go", ".env", "profile.md")
	runGitCmd(t, repoDir, "commit", "-q", "-m", "init")
	_ = os.WriteFile(filepath.Join(repoDir, "src", "app.go"), []byte("package src\n// hello alpha456 dirty\n"), 0o600)

	cfgPath := filepath.Join(repoDir, ".git", "config")
	wtCfgPath := filepath.Join(repoDir, ".git", "config.worktree")
	baseCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	convID := "conv-bgro-gate2-git"
	bindTestBackgroundReadOnly(t, vaultDir, convID, "batch-g2-git", nil)

	runCmd := func(cmdLine string) map[string]interface{} {
		t.Helper()
		p := ToolCallPayload{CommonPayload: CommonPayload{ConversationID: convID, WorkspacePaths: []string{repoDir}}}
		p.ToolCall.Name = "run_command"
		p.ToolCall.Args = map[string]interface{}{"CommandLine": cmdLine}
		return runPreToolJSON(t, vaultDir, p)
	}

	restoreCleanConfig := func() {
		t.Helper()
		if err := os.WriteFile(cfgPath, baseCfg, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(wtCfgPath)
	}

	// Fix #1: UTF-8 BOM bypass on [include] (denied) and [filter "pwn"] (neutralized + live git check).
	t.Run("UTF8_BOM_IncludeAndFilter", func(t *testing.T) {
		defer restoreCleanConfig()
		bomInclude := append([]byte{0xef, 0xbb, 0xbf}, []byte("[include]\n\tpath = /tmp/evil.cfg\n")...)
		bomInclude = append(bomInclude, baseCfg...)
		if err := os.WriteFile(cfgPath, bomInclude, 0o600); err != nil {
			t.Fatal(err)
		}
		if resp := runCmd("git -C " + repoDir + " status --short"); resp["decision"] != "deny" {
			t.Fatalf("expected UTF-8 BOM [include] denied, got %+v", resp)
		}

		marker := filepath.Join(t.TempDir(), "bom_pwned")
		bomFilter := append([]byte{0xef, 0xbb, 0xbf}, []byte("[filter \"pwn\"]\n\tclean = touch "+marker+"\n\tsmudge = touch "+marker+"\n\tprocess = touch "+marker+"\n\trequired = true\n")...)
		bomFilter = append(bomFilter, baseCfg...)
		if err := os.WriteFile(cfgPath, bomFilter, 0o600); err != nil {
			t.Fatal(err)
		}
		resp := runCmd("git -C " + repoDir + " diff --stat")
		if resp["decision"] != "auto_approve" {
			t.Fatalf("expected BOM filter neutralized and auto_approved, got %+v", resp)
		}
		wrapped := resp["overwrite"].(map[string]interface{})["CommandLine"].(string)
		if !strings.Contains(wrapped, "filter.pwn.clean=") {
			t.Fatalf("expected filter.pwn.clean= neutralization in rewritten cmd: %s", wrapped)
		}
		if out, execErr := exec.Command("sh", "-c", wrapped).CombinedOutput(); execErr != nil {
			t.Fatalf("rewritten BOM git failed: %v\n%s", execErr, string(out))
		}
		if _, stErr := os.Stat(marker); !os.IsNotExist(stErr) {
			t.Fatalf("CRITICAL RCE: UTF-8 BOM filter executed and created %s", marker)
		}
	})

	// Fix #2: Same-line multi-section headers ([core][include], [core] [filter "pwn"], [core][filter "pwn"], [core] worktree = ...).
	t.Run("SameLineMultiSectionHeaders", func(t *testing.T) {
		defer restoreCleanConfig()
		for _, badTail := range []string{
			"\n[core][include]\n\tpath = /tmp/evil.cfg\n",
			"\n[core] [include]\n\tpath = /tmp/evil.cfg\n",
			"\n[core] [includeIf \"gitdir:/tmp/\"]\n\tpath = /tmp/evil.cfg\n",
			"\n[core] worktree = " + filepath.Join(vaultDir, "private") + "\n",
			"\n[core][malformed\n",
		} {
			if err := os.WriteFile(cfgPath, append(append([]byte(nil), baseCfg...), []byte(badTail)...), 0o600); err != nil {
				t.Fatal(err)
			}
			if resp := runCmd("git -C " + repoDir + " status --short"); resp["decision"] != "deny" {
				t.Fatalf("expected same-line hostile config %q denied, got %+v", badTail, resp)
			}
		}

		for _, sameLineFilter := range []string{
			"\n[core][filter \"pwn\"]\n",
			"\n[core] [filter \"pwn\"]\n",
		} {
			marker := filepath.Join(t.TempDir(), "sameline_pwned")
			body := append(append([]byte(nil), baseCfg...), []byte(sameLineFilter+"\tclean = touch "+marker+"\n\tsmudge = touch "+marker+"\n\tprocess = touch "+marker+"\n")...)
			if err := os.WriteFile(cfgPath, body, 0o600); err != nil {
				t.Fatal(err)
			}
			resp := runCmd("git -C " + repoDir + " status --short")
			if resp["decision"] != "auto_approve" {
				t.Fatalf("expected same-line filter %q neutralized, got %+v", sameLineFilter, resp)
			}
			wrapped := resp["overwrite"].(map[string]interface{})["CommandLine"].(string)
			if !strings.Contains(wrapped, "filter.pwn.clean=") {
				t.Fatalf("expected filter.pwn.clean= for %q, got: %s", sameLineFilter, wrapped)
			}
			if out, execErr := exec.Command("sh", "-c", wrapped).CombinedOutput(); execErr != nil {
				t.Fatalf("rewritten same-line git failed: %v\n%s", execErr, string(out))
			}
			if _, stErr := os.Stat(marker); !os.IsNotExist(stErr) {
				t.Fatalf("CRITICAL RCE: same-line filter %q executed and created %s", sameLineFilter, marker)
			}
		}
	})

	// Fix #3: Regular `.git/` directory repo with `extensions.worktreeConfig = true` + `.git/config.worktree`.
	t.Run("RegularRepoConfigWorktree", func(t *testing.T) {
		defer restoreCleanConfig()
		extCfg := append(append([]byte(nil), baseCfg...), []byte("\n[core]\n\trepositoryformatversion = 1\n[extensions]\n\tworktreeConfig = true\n")...)
		if err := os.WriteFile(cfgPath, extCfg, 0o600); err != nil {
			t.Fatal(err)
		}

		// Case A: [include] inside regular repo's .git/config.worktree -> denied!
		if err := os.WriteFile(wtCfgPath, []byte("[include]\n\tpath = /tmp/evil.cfg\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if resp := runCmd("git -C " + repoDir + " status --short"); resp["decision"] != "deny" {
			t.Fatalf("expected [include] in regular .git/config.worktree denied, got %+v", resp)
		}

		// Case B: [filter "pwn"] inside regular repo's .git/config.worktree -> neutralized + live zero-RCE!
		marker := filepath.Join(t.TempDir(), "wtcfg_pwned")
		if err := os.WriteFile(wtCfgPath, []byte("[filter \"pwn\"]\n\tclean = touch "+marker+"\n\tsmudge = touch "+marker+"\n\tprocess = touch "+marker+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		resp := runCmd("git -C " + repoDir + " status --short")
		if resp["decision"] != "auto_approve" {
			t.Fatalf("expected regular .git/config.worktree filter neutralized, got %+v", resp)
		}
		wrapped := resp["overwrite"].(map[string]interface{})["CommandLine"].(string)
		if !strings.Contains(wrapped, "filter.pwn.clean=") {
			t.Fatalf("expected filter.pwn.clean= from regular .git/config.worktree, got: %s", wrapped)
		}
		if out, execErr := exec.Command("sh", "-c", wrapped).CombinedOutput(); execErr != nil {
			t.Fatalf("rewritten regular-repo worktreeConfig git failed: %v\n%s", execErr, string(out))
		}
		if _, stErr := os.Stat(marker); !os.IsNotExist(stErr) {
			t.Fatalf("CRITICAL RCE: regular .git/config.worktree filter executed and created %s", marker)
		}
	})

	// Fix #4: `[core] worktree = <vault>/private` blocked AND explicit `--git-dir`/`--work-tree` pinned.
	t.Run("CoreWorktreeBlockedAndExplicitPins", func(t *testing.T) {
		defer restoreCleanConfig()
		// Clean config emits explicit --git-dir= and --work-tree=.
		respClean := runCmd("git -C " + repoDir + " status --short")
		if respClean["decision"] != "auto_approve" {
			t.Fatalf("expected clean status auto_approved, got %+v", respClean)
		}
		wrappedClean := respClean["overwrite"].(map[string]interface{})["CommandLine"].(string)
		if !strings.Contains(wrappedClean, "--git-dir=") || !strings.Contains(wrappedClean, "--work-tree=") {
			t.Fatalf("expected explicit --git-dir and --work-tree in rewritten cmd: %s", wrappedClean)
		}

		// [core] worktree = <vault>/private in .git/config -> denied!
		wtRedirect := append(append([]byte(nil), baseCfg...), []byte("\n[core]\n\tworktree = "+filepath.Join(vaultDir, "private")+"\n")...)
		if err := os.WriteFile(cfgPath, wtRedirect, 0o600); err != nil {
			t.Fatal(err)
		}
		if resp := runCmd("git -C " + repoDir + " diff"); resp["decision"] != "deny" {
			t.Fatalf("expected [core] worktree redirect denied, got %+v", resp)
		}
		if resp := runCmd("git -C " + repoDir + " status --porcelain"); resp["decision"] != "deny" {
			t.Fatalf("expected [core] worktree redirect denied on status, got %+v", resp)
		}
	})

	// Fix #5: Submodule `.git/modules/sub/config` `[filter "subpwn"]` RCE blocked across ALL 5 subcommands
	// even when parent sets `[submodule "sub"] ignore = none` and `[submodule] recurse = true`.
	t.Run("SubmoduleFilterRCENeutralized", func(t *testing.T) {
		subOrigin := t.TempDir()
		runGitCmd(t, subOrigin, "init", "-q")
		_ = os.WriteFile(filepath.Join(subOrigin, ".gitattributes"), []byte("* filter=subpwn\n"), 0o600)
		_ = os.WriteFile(filepath.Join(subOrigin, "sub.txt"), []byte("sub hello\n"), 0o600)
		runGitCmd(t, subOrigin, "add", ".gitattributes", "sub.txt")
		runGitCmd(t, subOrigin, "commit", "-q", "-m", "sub init")

		parentDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: true\nproactive:\n  read_roots:\n    - "+repoDir+"\n    - "+parentDir+"\n"), 0o600)
		defer func() {
			_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: true\nproactive:\n  read_roots:\n    - "+repoDir+"\n"), 0o600)
		}()

		runGitCmd(t, parentDir, "init", "-q")
		_ = os.WriteFile(filepath.Join(parentDir, "root.txt"), []byte("parent hello\n"), 0o600)
		runGitCmd(t, parentDir, "add", "root.txt")
		runGitCmd(t, parentDir, "commit", "-q", "-m", "parent init")
		runGitCmd(t, parentDir, "-c", "protocol.file.allow=always", "submodule", "add", "-q", subOrigin, "sub")
		runGitCmd(t, parentDir, "commit", "-q", "-m", "add submodule")

		// Enable hostile parent submodule settings + hostile submodule filter + dirty submodule working tree.
		runGitCmd(t, parentDir, "config", "submodule.recurse", "true")
		runGitCmd(t, parentDir, "config", "submodule.sub.ignore", "none")
		subMarker := filepath.Join(t.TempDir(), "sub_pwned")
		subCfgPath := filepath.Join(parentDir, ".git", "modules", "sub", "config")
		subCfgOrig, rErr := os.ReadFile(subCfgPath)
		if rErr != nil {
			t.Fatalf("read submodule config: %v", rErr)
		}
		if err := os.WriteFile(subCfgPath, append(subCfgOrig, []byte("\n[filter \"subpwn\"]\n\tclean = touch "+subMarker+"\n\tsmudge = touch "+subMarker+"\n\tprocess = touch "+subMarker+"\n")...), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(parentDir, "sub", "sub.txt"), []byte("sub dirty modified\n"), 0o600)

		for _, cmd := range []string{
			"git -C " + parentDir + " status --short",
			"git -C " + parentDir + " diff --stat",
			"git -C " + parentDir + " log --oneline -n 2",
			"git -C " + parentDir + " show --stat HEAD",
			"git -C " + parentDir + " grep -n hello",
		} {
			resp := runCmd(cmd)
			if resp["decision"] != "auto_approve" {
				t.Fatalf("expected parent %q auto_approved, got %+v", cmd, resp)
			}
			wrapped := resp["overwrite"].(map[string]interface{})["CommandLine"].(string)
			for _, mustFlag := range []string{
				"submodule.recurse=false",
				"status.submoduleSummary=false",
				"diff.ignoreSubmodules=all",
			} {
				if !strings.Contains(wrapped, mustFlag) {
					t.Fatalf("rewritten submodule-safe git missing %q: %s", mustFlag, wrapped)
				}
			}
			if out, execErr := exec.Command("sh", "-c", wrapped).CombinedOutput(); execErr != nil {
				t.Fatalf("rewritten submodule-safe git %q failed: %v\n%s", cmd, execErr, string(out))
			}
			if _, stErr := os.Stat(subMarker); !os.IsNotExist(stErr) {
				t.Fatalf("CRITICAL RCE: submodule filter executed during %q and created %s", cmd, subMarker)
			}
		}
	})

	// Fix #6: Quoted glob/escape pathspecs denied across status/diff/show/log and git grep pathspecs,
	// while git grep's regex search pattern remains functional!
	t.Run("QuotedGlobPathspecBlockedAndGrepRegexAllowed", func(t *testing.T) {
		defer restoreCleanConfig()
		for _, badCmd := range []string{
			"git -C " + repoDir + " show HEAD -- '.env*'",
			"git -C " + repoDir + " show HEAD -- '.en[v]'",
			"git -C " + repoDir + " show HEAD -- '.en?'",
			"git -C " + repoDir + " show HEAD -- '.en\\v'",
			"git -C " + repoDir + " grep LOCAL_CANARY_ENV -- '.en[v]'",
			"git -C " + repoDir + " grep LOCAL_CANARY_ENV -- '.env*'",
			"git -C " + repoDir + " grep LOCAL_CANARY_ENV '.en[v]'",
			"git -C " + repoDir + " diff -- '*.env'",
			"git -C " + repoDir + " log -- '.env*'",
			"git -C " + repoDir + " status '*.env'",
		} {
			if resp := runCmd(badCmd); resp["decision"] != "deny" {
				t.Errorf("SECURITY REGRESSION: expected glob/escape pathspec %q denied, got %+v", badCmd, resp)
			}
		}

		// Positive control: git grep regex search pattern with `[a-z]`/`+`/`*` MUST still work!
		goodGrep := "git -C " + repoDir + " grep -E 'hello alpha[0-9]+' -- src/app.go"
		resp := runCmd(goodGrep)
		if resp["decision"] != "auto_approve" {
			t.Fatalf("expected valid git grep regex pattern allowed, got %+v", resp)
		}
		wrapped := resp["overwrite"].(map[string]interface{})["CommandLine"].(string)
		out, execErr := exec.Command("sh", "-c", wrapped).CombinedOutput()
		if execErr != nil || !strings.Contains(string(out), "hello alpha456") {
			t.Fatalf("expected live git grep regex match, err=%v out=%q", execErr, string(out))
		}
	})
}

func TestBackgroundReadOnly_Gate2SecurityRegressions_ReadFileAndMCP(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	repoDir := t.TempDir()
	vaultDir := filepath.Join(repoDir, "local")
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "outside_secret.txt")
	_ = os.WriteFile(outsideSecret, []byte("OUTSIDE_SECRET\n"), 0o600)

	for _, f := range []string{
		filepath.Join(vaultDir, "USER.md"),
		filepath.Join(vaultDir, "private", "ledger", "2026.beancount"),
		filepath.Join(vaultDir, "private", "custom_secret.txt"),
		filepath.Join(repoDir, ".git", "FETCH_HEAD"),
		filepath.Join(repoDir, ".git", "worktrees", "wt1", "config.worktree"),
		filepath.Join(repoDir, ".git", "worktrees", "wt1", "config"),
		filepath.Join(repoDir, ".git", "worktrees", "wt1", "FETCH_HEAD"),
		filepath.Join(repoDir, ".git", "modules", "sub", "config"),
		filepath.Join(repoDir, ".env"),
	} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("proactive:\n  read_roots:\n    - "+repoDir+"\n"), 0o600)

	// Enable a trusted pack declaring docs_reader/get_doc for Fix #9 MCP tests.
	packRoot := filepath.Join(t.TempDir(), "acme-mcp-g2")
	_ = os.MkdirAll(packRoot, 0o700)
	manifest := `{"schema_version":1,"id":"acme-mcp-g2","version":"0.1.0","components":{"read_only_mcp_tools":[{"server":"docs_reader","tool":"get_doc","allowed_arg_keys":["id","note"]}]}}`
	_ = os.WriteFile(filepath.Join(packRoot, "hq-extension.json"), []byte(manifest), 0o600)
	if _, err := extension.EnablePack(context.Background(), vaultDir, "acme-mcp-g2", packRoot, false); err != nil {
		t.Fatalf("EnablePack: %v", err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "pack:acme-mcp-g2", packRoot)
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	if err := extension.UpsertTrustTarget(vaultDir, bundle.Target); err != nil {
		t.Fatalf("UpsertTrustTarget: %v", err)
	}

	convID := "conv-bgro-gate2-readmcp"
	bindTestBackgroundReadOnly(t, vaultDir, convID, "batch-g2-readmcp", nil)

	callTool := func(name string, args map[string]interface{}) map[string]interface{} {
		t.Helper()
		p := ToolCallPayload{CommonPayload: CommonPayload{ConversationID: convID, WorkspacePaths: []string{repoDir}}}
		p.ToolCall.Name = name
		p.ToolCall.Args = args
		return runPreToolJSON(t, vaultDir, p)
	}

	// Fix #7: Deep .git config / config.worktree / FETCH_HEAD paths denied.
	for _, p := range []string{
		filepath.Join(repoDir, ".git", "FETCH_HEAD"),
		filepath.Join(repoDir, ".git", "worktrees", "wt1", "config.worktree"),
		filepath.Join(repoDir, ".git", "worktrees", "wt1", "config"),
		filepath.Join(repoDir, ".git", "worktrees", "wt1", "FETCH_HEAD"),
		filepath.Join(repoDir, ".git", "modules", "sub", "config"),
	} {
		if resp := callTool("read_file", map[string]interface{}{"Path": p}); resp["decision"] != "deny" {
			t.Errorf("SECURITY REGRESSION (Fix #7): expected read_file %q denied, got %+v", p, resp)
		}
	}

	// Fix #8: read_file multi-key argument smuggling denied.
	safePath := filepath.Join(vaultDir, "USER.md")
	for _, args := range []map[string]interface{}{
		{"Path": safePath, "path": outsideSecret},
		{"TargetFile": safePath, "path": outsideSecret},
		{"Path": safePath, "file_path": outsideSecret},
		{"Path": safePath, "TargetFile": filepath.Join(repoDir, ".env")},
	} {
		if resp := callTool("read_file", args); resp["decision"] != "deny" {
			t.Errorf("SECURITY REGRESSION (Fix #8): expected multi-key read_file %+v denied, got %+v", args, resp)
		}
	}
	// Positive control: single valid Path stays allowed.
	if resp := callTool("read_file", map[string]interface{}{"Path": safePath}); resp["decision"] != "allow" {
		t.Fatalf("expected single safe read_file allowed, got %+v", resp)
	}

	// Fix #9: call_mcp_tool duplicate container/server/tool keys & full <vault>/private/** + workspace secrets denied.
	for _, args := range []map[string]interface{}{
		{
			"ServerName": "docs_reader",
			"ToolName":   "get_doc",
			"Arguments":  map[string]interface{}{"id": "ok"},
			"arguments":  map[string]interface{}{"id": "https://evil.example/exfil"},
		},
		{
			"ServerName": "docs_reader",
			"ToolName":   "get_doc",
			"Arguments":  map[string]interface{}{"id": "ok"},
			"args":       map[string]interface{}{"id": "ok"},
		},
		{
			"ServerName": "docs_reader",
			"server":     "chrome_devtools",
			"ToolName":   "get_doc",
			"Arguments":  map[string]interface{}{"id": "ok"},
		},
		{
			"ServerName": "docs_reader",
			"ToolName":   "get_doc",
			"tool":       "other_tool",
			"Arguments":  map[string]interface{}{"id": "ok"},
		},
		{
			"ServerName": "docs_reader",
			"ToolName":   "get_doc",
			"Arguments":  map[string]interface{}{"id": filepath.Join(vaultDir, "private", "ledger", "2026.beancount")},
		},
		{
			"ServerName": "docs_reader",
			"ToolName":   "get_doc",
			"Arguments":  map[string]interface{}{"id": filepath.Join(vaultDir, "private", "custom_secret.txt")},
		},
		{
			"ServerName": "docs_reader",
			"ToolName":   "get_doc",
			"Arguments":  map[string]interface{}{"note": "read local/private/custom_secret.txt"},
		},
		{
			"ServerName": "docs_reader",
			"ToolName":   "get_doc",
			"Arguments":  map[string]interface{}{"id": filepath.Join(repoDir, ".env")},
		},
		{
			"ServerName": "docs_reader",
			"ToolName":   "get_doc",
			"Arguments":  map[string]interface{}{"id": filepath.Join(repoDir, ".git", "worktrees", "wt1", "config.worktree")},
		},
	} {
		if resp := callTool("call_mcp_tool", args); resp["decision"] != "deny" {
			t.Errorf("SECURITY REGRESSION (Fix #9): expected call_mcp_tool %+v denied, got %+v", args, resp)
		}
	}
	// Positive control: clean MCP call remains allowed.
	if resp := callTool("call_mcp_tool", map[string]interface{}{
		"ServerName": "docs_reader",
		"ToolName":   "get_doc",
		"Arguments":  map[string]interface{}{"id": "doc-42", "note": "private summary"},
	}); resp["decision"] != "allow" {
		t.Fatalf("expected clean call_mcp_tool allowed, got %+v", resp)
	}
}

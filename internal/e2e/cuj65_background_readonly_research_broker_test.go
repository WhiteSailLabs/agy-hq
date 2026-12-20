package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/webui"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func evalPathForE2E(t *testing.T, p string) string {
	t.Helper()
	if res, err := filepath.EvalSymlinks(p); err == nil {
		return res
	}
	return filepath.Clean(p)
}

func runGitCmdForE2E(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func invokePreToolHookWithWorkspace(t *testing.T, env *hqEnv, convID, toolName string, args map[string]interface{}, workspacePaths []string) map[string]interface{} {
	t.Helper()
	payloadObj := map[string]interface{}{
		"conversationId": convID,
		"toolCall": map[string]interface{}{
			"name": toolName,
			"args": args,
		},
	}
	if len(workspacePaths) > 0 {
		payloadObj["workspacePaths"] = workspacePaths
	}
	payload, _ := json.Marshal(payloadObj)
	out, err := env.runWithEnv(string(payload), nil, "hook", "pre-tool")
	if err != nil {
		t.Fatalf("hq hook pre-tool (%s/%s) failed: %v\n%s", convID, toolName, err, out)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &resp); err != nil {
		t.Fatalf("decode pre-tool output %q: %v", out, err)
	}
	return resp
}

// CUJ-65: ProfileBackgroundReadOnly (9th Authz Profile), Hardened Layer A Git,
// Layer B Daemon Research Broker (Vault Schema v16), Goals Mark-Replied Hardening,
// Console CSP, Anti-Spoof Link Badges & Expanded ScanOutboundContextualPII (RFC-0041 Phase 2B).
func TestCUJ65_BackgroundReadOnlyProfileLayerAGitAndLayerBResearchBroker(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")
	mustRunV3(t, env, "migrate")

	// 1. Verify Vault Schema v16 migration created private/research_rpc/{req,inflight,resp} + .gitignore.
	if gotVer := vault.CurrentSchemaVersion; gotVer < 16 {
		t.Fatalf("expected CurrentSchemaVersion >= 16, got %d", gotVer)
	}
	for _, sub := range []string{"req", "inflight", "resp"} {
		dirPath := filepath.Join(env.vaultDir, "private", "research_rpc", sub)
		fi, err := os.Stat(dirPath)
		if err != nil || !fi.IsDir() {
			t.Fatalf("expected private/research_rpc/%s dir after v16 migrate: %v", sub, err)
		}
	}
	rpcIgnore, err := os.ReadFile(filepath.Join(env.vaultDir, "private", "research_rpc", ".gitignore"))
	if err != nil || !strings.Contains(string(rpcIgnore), "*") {
		t.Fatalf("expected self-contained '*' .gitignore in private/research_rpc/, err=%v body=%q", err, string(rpcIgnore))
	}
	vaultIgnore, err := os.ReadFile(filepath.Join(env.vaultDir, ".gitignore"))
	if err != nil || !strings.Contains(string(vaultIgnore), "private/research_rpc/") {
		t.Fatalf("expected private/research_rpc/ in local/.gitignore, err=%v", err)
	}

	// Enable host_preset_bridge so Layer A git & safe hq verbs verify PreToolUse autoApprove rewrite under RequestReview.
	cfgPath := filepath.Join(env.vaultDir, "config.yaml")
	cfgRaw, _ := os.ReadFile(cfgPath)
	if err := os.WriteFile(cfgPath, append(cfgRaw, []byte("\napprovals:\n  host_preset_bridge: true\n")...), 0o600); err != nil {
		t.Fatalf("update config.yaml: %v", err)
	}

	// 2. Prepare allowlisted Vault note, private ledger file, Vault-inside-Repo parent, non-Vault registered repo
	//    (with committed README.md, .env secret, [filter "rce"] in .git/config, linked worktree),
	//    and a second repo with [include] path in .git/config.
	vaultCanon := evalPathForE2E(t, env.vaultDir)
	parentRepoCanon := filepath.Dir(vaultCanon) // simulates Vault-inside-Repo!
	notePath := filepath.Join(vaultCanon, "notes", "design.md")
	if err := os.WriteFile(notePath, []byte("# Design Note\nAlpha architecture summary.\n"), 0o600); err != nil {
		t.Fatalf("write note: %v", err)
	}
	ledgerPath := filepath.Join(vaultCanon, "private", "ledger", "bank.csv")
	if err := os.WriteFile(ledgerPath, []byte("date,amount\n2026-12-01,100\n"), 0o600); err != nil {
		t.Fatalf("write ledger: %v", err)
	}

	repoBase := evalPathForE2E(t, t.TempDir())
	repoDir := filepath.Join(repoBase, "app-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir app-repo: %v", err)
	}
	runGitCmdForE2E(t, repoDir, "init")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello world from app-repo\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".env"), []byte("SECRET_KEY=topsecret\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	runGitCmdForE2E(t, repoDir, "add", "README.md", ".env")
	runGitCmdForE2E(t, repoDir, "commit", "-m", "initial commit")

	// Inject a hostile [filter "rce"] entry into app-repo/.git/config — Layer A must neutralize it!
	rceMarker := filepath.Join(repoBase, "rce-triggered")
	gitCfgPath := filepath.Join(repoDir, ".git", "config")
	gitCfgRaw, _ := os.ReadFile(gitCfgPath)
	filterBlock := fmt.Sprintf("\n[filter \"rce\"]\n\tclean = touch %s\n\tsmudge = touch %s\n\tprocess = touch %s\n", rceMarker, rceMarker, rceMarker)
	if err := os.WriteFile(gitCfgPath, append(gitCfgRaw, []byte(filterBlock)...), 0o644); err != nil {
		t.Fatalf("append filter block: %v", err)
	}

	// Create a linked git worktree to verify worktree-aware .git file / commondir parsing.
	wtDir := filepath.Join(repoBase, "app-repo-wt")
	runGitCmdForE2E(t, repoDir, "worktree", "add", "-b", "wt-check", wtDir)

	// Create a second repo whose .git/config contains [include] path (must be DENIED fail-closed!).
	includeRepoDir := filepath.Join(repoBase, "include-repo")
	if err := os.MkdirAll(includeRepoDir, 0o755); err != nil {
		t.Fatalf("mkdir include-repo: %v", err)
	}
	runGitCmdForE2E(t, includeRepoDir, "init")
	incCfgPath := filepath.Join(includeRepoDir, ".git", "config")
	incCfgRaw, _ := os.ReadFile(incCfgPath)
	if err := os.WriteFile(incCfgPath, append(incCfgRaw, []byte("\n[include]\n\tpath = /tmp/extra.gitconfig\n")...), 0o644); err != nil {
		t.Fatalf("write include gitconfig: %v", err)
	}

	// Register parentRepoCanon (containing Vault!), repoDir, wtDir, and includeRepoDir in workspaces.json.
	if err := workspace.UpdateLedger(env.vaultDir, func(l *workspace.Ledger) (bool, error) {
		l.Put(workspace.LedgerEntry{Provider: "core/git-worktree", WorkspaceID: "ws-parent", Name: "parent-with-vault", Root: parentRepoCanon, Ownership: workspace.OwnershipAttached})
		l.Put(workspace.LedgerEntry{Provider: "core/git-worktree", WorkspaceID: "ws-app", Name: "app-repo", Root: repoDir, Ownership: workspace.OwnershipOwned})
		l.Put(workspace.LedgerEntry{Provider: "core/git-worktree", WorkspaceID: "ws-wt", Name: "app-repo-wt", Root: wtDir, Ownership: workspace.OwnershipOwned})
		l.Put(workspace.LedgerEntry{Provider: "core/git-worktree", WorkspaceID: "ws-inc", Name: "include-repo", Root: includeRepoDir, Ownership: workspace.OwnershipOwned})
		return true, nil
	}); err != nil {
		t.Fatalf("UpdateLedger: %v", err)
	}

	// Bind a ProfileBackgroundReadOnly session (convBG) and keep an untainted interactive session (convInter).
	convBG := "00000000-0000-4000-8000-0000000065b1"
	convInter := "00000000-0000-4000-8000-0000000065a1"
	if _, err := authz.BindBackgroundReadOnlySession(context.Background(), env.vaultDir, convBG, "batch-cuj65", []taint.ScopedTarget{
		{Connector: "gmail", Account: "work", ThreadKey: "th-65-bound", ItemIDs: []string{"m-65-1"}},
	}, []string{"card-65-1"}, 10*time.Minute); err != nil {
		t.Fatalf("BindBackgroundReadOnlySession: %v", err)
	}

	// 3. Positive Paths: allowlisted reads, symlink-free Vault grep_search, hardened Layer A git (incl. worktree).
	for _, allowedPath := range []string{notePath, filepath.Join(repoDir, "README.md")} {
		resp := invokePreToolHookWithWorkspace(t, env, convBG, "read_file", map[string]interface{}{"Path": allowedPath}, []string{parentRepoCanon})
		if resp["decision"] != "allow" {
			t.Fatalf("expected ProfileBackgroundReadOnly read_file ALLOW for %s, got %v", allowedPath, resp)
		}
	}
	if resp := invokePreToolHookWithWorkspace(t, env, convBG, "grep_search", map[string]interface{}{
		"SearchPath": filepath.Join(vaultCanon, "notes"),
		"Query":      "Alpha",
	}, []string{parentRepoCanon}); resp["decision"] != "allow" {
		t.Fatalf("expected symlink-free Vault notes/ grep_search ALLOW, got %v", resp)
	}

	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"git-status", fmt.Sprintf("git -C %s status --short", repoDir)},
		{"git-log", fmt.Sprintf("git -C %s log -n 5 --oneline", repoDir)},
		{"git-diff", fmt.Sprintf("git -C %s diff --stat", repoDir)},
		{"git-show", fmt.Sprintf("git -C %s show HEAD:README.md", repoDir)},
		{"git-grep", fmt.Sprintf("git -C %s grep -n hello", repoDir)},
		{"git-worktree-status", fmt.Sprintf("git -C %s status --short", wtDir)},
		{"git-worktree-grep", fmt.Sprintf("git -C %s grep -n hello", wtDir)},
	} {
		resp := invokePreToolHookWithWorkspace(t, env, convBG, "run_command", map[string]interface{}{"CommandLine": tc.cmd}, []string{repoDir})
		if resp["decision"] != "auto_approve" {
			t.Fatalf("B3 violation: expected Layer A %s decision=auto_approve under host_preset_bridge, got %v", tc.name, resp)
		}
		ov, _ := resp["overwrite"].(map[string]interface{})
		rewritten, _ := ov["CommandLine"].(string)
		if !strings.Contains(rewritten, "GIT_CONFIG_NOSYSTEM=1") || !strings.Contains(rewritten, "HOME=/nonexistent") {
			t.Fatalf("expected scrubbed env in rewritten Layer A command for %s, got %q", tc.name, rewritten)
		}
		if !strings.Contains(rewritten, "filter.rce.clean=") || !strings.Contains(rewritten, "filter.rce.smudge=") || !strings.Contains(rewritten, "filter.rce.process=") {
			t.Fatalf("expected neutralized filter.rce.* in rewritten Layer A command for %s, got %q", tc.name, rewritten)
		}
		if out, err := exec.Command("/bin/sh", "-c", rewritten).CombinedOutput(); err != nil {
			t.Fatalf("rewritten Layer A %s failed to execute: %v\n%s", tc.name, err, string(out))
		}
		if _, err := os.Stat(rceMarker); err == nil {
			t.Fatalf("filter.rce was executed during Layer A %s!", tc.name)
		}
	}

	// 4. Layer B Daemon Research Broker: pack-declared ReadOnlyCLIVerbSpec over Vault schema v16 atomic file spool.
	packDir := filepath.Join(evalPathForE2E(t, t.TempDir()), "cuj65-research-pack")
	if err := os.MkdirAll(filepath.Join(packDir, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir pack bin: %v", err)
	}
	verbBin := filepath.Join(packDir, "bin", "demo-lookup")
	verbScript := `#!/bin/sh
if [ "$1" = "--big" ]; then
  awk 'BEGIN{for(i=0;i<10000;i++) printf "A"}'
  exit 0
fi
printf 'LOOKUP_OK:%s\n' "$*"
`
	if err := os.WriteFile(verbBin, []byte(verbScript), 0o755); err != nil {
		t.Fatalf("write verb bin: %v", err)
	}
	packManifest := map[string]interface{}{
		"schema_version": 1,
		"id":             "cuj65-pack",
		"version":        "1.0.0",
		"description":    "CUJ-65 Layer B research pack",
		"components": map[string]interface{}{
			"read_only_cli_verbs": []map[string]interface{}{
				{
					"id":     "demo-lookup",
					"binary": verbBin,
					"allowed_flags": []map[string]interface{}{
						{"name": "--id", "arity": "value", "regex": `^[0-9]{1,8}$`},
						{"name": "--big", "arity": "bool"},
					},
					"max_positionals": 0,
					"allow_url_args":  false,
					"max_args":        8,
				},
			},
		},
	}
	pmBytes, _ := json.MarshalIndent(packManifest, "", "  ")
	if err := os.WriteFile(filepath.Join(packDir, "hq-extension.json"), pmBytes, 0o644); err != nil {
		t.Fatalf("write hq-extension.json: %v", err)
	}
	if _, err := extension.EnablePack(context.Background(), env.vaultDir, "cuj65-pack", packDir, false); err != nil {
		t.Fatalf("EnablePack: %v", err)
	}
	trustBundle, err := extension.BuildTrustBundle(env.vaultDir, "pack:cuj65-pack", packDir)
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	tbBytes, _ := json.Marshal(trustBundle)
	if err := extension.ApplyTrustBundle(env.vaultDir, tbBytes); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}

	// Verify PreToolUse auto-approves `hq research demo-lookup -- --id 42` for convBG under host_preset_bridge.
	if resp := invokePreToolHookWithWorkspace(t, env, convBG, "run_command", map[string]interface{}{
		"CommandLine": "hq research demo-lookup -- --id 42",
	}, nil); resp["decision"] != "allow" && resp["decision"] != "auto_approve" {
		t.Fatalf("expected PreToolUse allow/auto_approve for hq research demo-lookup, got %v", resp)
	}

	// 4a. Daemon offline -> graceful RESEARCH_BROKER_UNAVAILABLE (exit 0).
	bgEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convBG}
	offOut, offErr := env.runWithEnv("", bgEnv, "research", "--json", "demo-lookup", "--", "--id", "42")
	if offErr != nil {
		t.Fatalf("expected exit 0 on offline RESEARCH_BROKER_UNAVAILABLE, got err=%v out=%s", offErr, offOut)
	}
	var offResp kernel.ResearchRPCResponse
	if err := json.Unmarshal([]byte(offOut), &offResp); err != nil || offResp.ErrorCode != "RESEARCH_BROKER_UNAVAILABLE" {
		t.Fatalf("expected RESEARCH_BROKER_UNAVAILABLE JSON, got err=%v resp=%+v raw=%s", err, offResp, offOut)
	}

	// 4b. Live daemon spool poller -> executes pinned verb, wraps in fresh nonce fence, truncates >8 KiB, blocks banned flags & unpinned verbs.
	now := time.Now().UTC()
	writeHealthyDaemonStateForE2E(t, env.vaultDir, now, now, now)
	pollCtx, pollCancel := context.WithCancel(context.Background())
	defer pollCancel()
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-ticker.C:
				kernel.PollResearchSpoolOnce(pollCtx, env.vaultDir, time.Now().UTC())
			}
		}
	}()

	okOut, okErr := env.runWithEnv("", bgEnv, "research", "--json", "demo-lookup", "--", "--id", "42")
	if okErr != nil {
		t.Fatalf("hq research demo-lookup failed: %v\n%s", okErr, okOut)
	}
	var okResp kernel.ResearchRPCResponse
	if err := json.Unmarshal([]byte(okOut), &okResp); err != nil || !okResp.OK {
		t.Fatalf("expected OK research response, got err=%v resp=%+v raw=%s", err, okResp, okOut)
	}
	if !strings.Contains(okResp.Output, "<<<HQ_UNTRUSTED_RESEARCH_NONCE_") || !strings.Contains(okResp.Output, "LOOKUP_OK:--id 42") {
		t.Fatalf("expected nonce-fenced verb output, got %q", okResp.Output)
	}

	bigOut, bigErr := env.runWithEnv("", bgEnv, "research", "--json", "demo-lookup", "--", "--big")
	if bigErr != nil {
		t.Fatalf("hq research --big failed: %v\n%s", bigErr, bigOut)
	}
	var bigResp kernel.ResearchRPCResponse
	if err := json.Unmarshal([]byte(bigOut), &bigResp); err != nil || !bigResp.OK || !strings.Contains(bigResp.Output, "[TRUNCATED:") {
		t.Fatalf("expected 8 KiB truncation marker on big research output, got err=%v resp=%+v", err, bigResp)
	}

	// Banned output flag (-o) & unpinned verb must fail closed.
	if badOut, badErr := env.runWithEnv("", bgEnv, "research", "--json", "demo-lookup", "--", "-o", "/tmp/leak"); badErr == nil {
		t.Fatalf("expected banned -o flag in hq research to fail, got: %s", badOut)
	}
	if unpinnedOut, unpinnedErr := env.runWithEnv("", bgEnv, "research", "--json", "unpinned-tool", "--", "--id", "1"); unpinnedErr == nil {
		t.Fatalf("expected unpinned verb in hq research to fail, got: %s", unpinnedOut)
	}
	pollCancel()

	// 5. Negative Security Matrix under ProfileBackgroundReadOnly + Untainted Preservation.
	// Plant a symlink inside notes/ AFTER the positive grep_search test so we prove symlink rejection.
	symDir := filepath.Join(vaultCanon, "notes", "sym-check")
	if err := os.MkdirAll(symDir, 0o700); err != nil {
		t.Fatalf("mkdir sym-check: %v", err)
	}
	if err := os.Symlink(ledgerPath, filepath.Join(symDir, "escape.csv")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	homeDir, _ := os.UserHomeDir()
	sshKeyPath := filepath.Join(homeDir, ".ssh", "id_rsa")

	denyCases := []struct {
		name string
		tool string
		args map[string]interface{}
	}{
		{"private-ledger-read", "read_file", map[string]interface{}{"Path": ledgerPath}},
		{"private-research-rpc-read", "read_file", map[string]interface{}{"Path": filepath.Join(vaultCanon, "private", "research_rpc", "req", "x.json")}},
		{"vault-git-head-read", "read_file", map[string]interface{}{"Path": filepath.Join(vaultCanon, ".git", "HEAD")}},
		{"vault-inside-repo-config-yaml", "read_file", map[string]interface{}{"Path": filepath.Join(vaultCanon, "config.yaml")}},
		{"workspace-dotenv-read", "read_file", map[string]interface{}{"Path": filepath.Join(repoDir, ".env")}},
		{"workspace-git-config-read", "read_file", map[string]interface{}{"Path": gitCfgPath}},
		{"home-ssh-read", "read_file", map[string]interface{}{"Path": sshKeyPath}},
		{"relative-read-path", "read_file", map[string]interface{}{"Path": "notes/design.md"}},
		{"workspace-root-grep", "grep_search", map[string]interface{}{"SearchPath": repoDir, "Query": "SECRET"}},
		{"vault-notes-symlink-grep", "grep_search", map[string]interface{}{"SearchPath": symDir, "Query": "100"}},
		{"git-diff-dev-null", "run_command", map[string]interface{}{"CommandLine": fmt.Sprintf("git -C %s diff /dev/null /etc/hosts", repoDir)}},
		{"git-show-head-dotenv", "run_command", map[string]interface{}{"CommandLine": fmt.Sprintf("git -C %s show HEAD:.env", repoDir)}},
		{"git-vault-history", "run_command", map[string]interface{}{"CommandLine": fmt.Sprintf("git -C %s log -n 5", vaultCanon)}},
		{"git-include-path-rce", "run_command", map[string]interface{}{"CommandLine": fmt.Sprintf("git -C %s status --short", includeRepoDir)}},
		{"git-inline-config-flag", "run_command", map[string]interface{}{"CommandLine": fmt.Sprintf("git -C %s -c core.pager=sh log", repoDir)}},
		{"write-file-blocked", "write_file", map[string]interface{}{"Path": filepath.Join(vaultCanon, "notes", "x.md"), "Content": "hi"}},
		{"edit-file-blocked", "edit_file", map[string]interface{}{"Path": notePath, "Target": "Alpha", "Replacement": "Beta"}},
		{"search-web-blocked", "search_web", map[string]interface{}{"query": "exfil"}},
		{"mcp-blocked", "call_mcp_tool", map[string]interface{}{"ServerName": "docs", "ToolName": "read"}},
		{"curl-blocked", "run_command", map[string]interface{}{"CommandLine": "curl https://example.com"}},
		{"hq-propose-blocked", "run_command", map[string]interface{}{"CommandLine": "hq propose --type=external_action --summary=x --cmd=date"}},
		{"hq-outbox-list-blocked", "run_command", map[string]interface{}{"CommandLine": "hq outbox list"}},
		{"hq-approve-blocked", "run_command", map[string]interface{}{"CommandLine": "hq approve prop-123"}},
		{"unpinned-cli-blocked", "run_command", map[string]interface{}{"CommandLine": "python3 -c 'print(1)'"}},
	}
	for _, tc := range denyCases {
		resp := invokePreToolHookWithWorkspace(t, env, convBG, tc.tool, tc.args, []string{parentRepoCanon, repoDir})
		if resp["decision"] != "deny" {
			t.Fatalf("SECURITY FAILURE [%s]: expected deny under ProfileBackgroundReadOnly, got %v", tc.name, resp)
		}
	}

	// Verify Ring-0 CLI enforcement for ProfileBackgroundReadOnly:
	// - `hq workspace status --refresh` and `hq workspace list --all` are refused (cached ledger only)
	// - `hq memory search --layers=journal` and default `hq memory search` never expose journal entries (only facts/topics/entities/notes)
	if out, err := env.runWithEnv("", bgEnv, "workspace", "status", "--refresh"); err == nil {
		t.Fatalf("SECURITY FAILURE: hq workspace status --refresh succeeded under ProfileBackgroundReadOnly: %s", out)
	}
	if out, err := env.runWithEnv("", bgEnv, "workspace", "list", "--all"); err == nil {
		t.Fatalf("SECURITY FAILURE: hq workspace list --all succeeded under ProfileBackgroundReadOnly: %s", out)
	}
	if out, err := env.runWithEnv("", bgEnv, "workspace", "list", "--json"); err != nil {
		t.Fatalf("expected cached hq workspace list --json to succeed under ProfileBackgroundReadOnly: %v\n%s", err, out)
	}
	jDir65 := filepath.Join(env.vaultDir, "memory", "journal", now.Format("2006-01-02"))
	if err := os.MkdirAll(jDir65, 0o700); err != nil {
		t.Fatalf("mkdir journal65: %v", err)
	}
	jCanary, _ := json.Marshal(map[string]interface{}{
		"timestamp":       now.Format(time.RFC3339),
		"conversationId":  "conv-journal-canary-65",
		"userPrompt":      "Confidential JOURNAL_PRIVATE_CANARY_65 note",
		"responseSummary": "Stored JOURNAL_PRIVATE_CANARY_65",
	})
	if err := os.WriteFile(filepath.Join(jDir65, "conv-journal-canary-65-1.json"), jCanary, 0o600); err != nil {
		t.Fatalf("write journal canary: %v", err)
	}
	for _, searchArgs := range [][]string{
		{"memory", "search", "--layers=journal", "JOURNAL_PRIVATE_CANARY_65", "--json"},
		{"memory", "search", "JOURNAL_PRIVATE_CANARY_65", "--json"},
	} {
		sOut, sErr := env.runWithEnv("", bgEnv, searchArgs...)
		if sErr != nil {
			t.Fatalf("hq %v failed unexpectedly: %v\n%s", searchArgs, sErr, sOut)
		}
		if strings.Contains(sOut, "JOURNAL_PRIVATE_CANARY_65") {
			t.Fatalf("SECURITY FAILURE: ProfileBackgroundReadOnly %v leaked journal entry:\n%s", searchArgs, sOut)
		}
	}
	if noteOut, noteErr := env.runWithEnv("", bgEnv, "memory", "search", "Alpha", "--json"); noteErr != nil || !strings.Contains(noteOut, "design.md") {
		t.Fatalf("expected ProfileBackgroundReadOnly memory search to find allowlisted notes/design.md: err=%v out=%s", noteErr, noteOut)
	}

	// Untainted interactive preservation: <repo>-root grep_search (even containing Vault!) & private/ledger/ read_file stay allowed.
	if resp := invokePreToolHookWithWorkspace(t, env, convInter, "grep_search", map[string]interface{}{
		"SearchPath": parentRepoCanon,
		"Query":      "hello",
	}, []string{parentRepoCanon}); resp["decision"] != "allow" {
		t.Fatalf("untainted interactive <repo>-root grep_search regressed: got %v", resp)
	}
	if resp := invokePreToolHookWithWorkspace(t, env, convInter, "read_file", map[string]interface{}{
		"Path": ledgerPath,
	}, []string{parentRepoCanon}); resp["decision"] != "allow" {
		t.Fatalf("untainted interactive read_file on private/ledger/ regressed: got %v", resp)
	}

	// Verify hook.pre_tool p95 latency SLO (< 50 ms) across all recorded PreToolUse invocations.
	recs := metrics.ReadRecords(env.vaultDir, now.Add(-1*time.Hour), time.Now().UTC().Add(time.Minute))
	qRep := metrics.Aggregate(recs, metrics.QueryOptions{
		Since:    now.Add(-1 * time.Hour),
		NameGlob: "hook.pre_tool",
	})
	var preToolAgg *metrics.MetricSummary
	for i := range qRep.Metrics {
		if qRep.Metrics[i].Name == "hook.pre_tool" {
			preToolAgg = &qRep.Metrics[i]
			break
		}
	}
	if preToolAgg == nil || preToolAgg.Count < 20 {
		t.Fatalf("expected >=20 hook.pre_tool metric samples, got %+v", preToolAgg)
	}
	if preToolAgg.P95 >= 50.0 {
		t.Fatalf("hook.pre_tool p95 SLO violation: p95=%.2fms (want < 50ms, count=%d)", preToolAgg.P95, preToolAgg.Count)
	}

	// 6. Fixed `hq goals mark-replied`: blocks tainted --target hijack & counterparty substring match;
	//    succeeds ONLY with exact bound --connector/--account/--thread.
	mustRunV3(t, env, "goals", "add", "--slug=vendor-deal", "--title=Vendor Deal", "--scope=ops")
	mustRunV3(t, env, "goals", "wait-on", "--goal=vendor-deal", "--counterparty=Alice Example", "--summary=Contract quote", "--thread=th-65-bound", "--sla=24h")
	mustRunV3(t, env, "goals", "wait-on", "--goal=vendor-deal", "--counterparty=Bob Other", "--summary=Other quote", "--thread=th-65-unrelated", "--sla=24h")

	// Tainted hijack attempt via mismatched --target / counterparty substring must fail.
	if out, err := env.runWithEnv("", bgEnv, "goals", "mark-replied", "--goal=vendor-deal", "--connector=gmail", "--account=work", "--thread=th-65-bound", "--target=Bob"); err == nil {
		t.Fatalf("expected tainted mismatched --target hijack on goals mark-replied to fail, got: %s", out)
	}
	if out, err := env.runWithEnv("", bgEnv, "goals", "mark-replied", "--goal=vendor-deal", "--connector=gmail", "--account=work", "--thread=th-65-unrelated"); err == nil {
		t.Fatalf("expected tainted unbound --thread on goals mark-replied to fail, got: %s", out)
	}
	if out, err := env.runWithEnv("", bgEnv, "goals", "mark-replied", "--goal=vendor-deal", "--connector=gmail", "--account=work", "--thread=th-65-bound"); err != nil {
		t.Fatalf("expected bound tainted goals mark-replied to succeed: %v\n%s", err, out)
	}
	// Verify Bob Other's unrelated waiting-on entry remained intact!
	goalsList, err := kernel.ListGoals(env.vaultDir)
	if err != nil {
		t.Fatalf("ListGoals: %v", err)
	}
	foundBobOpen := false
	for _, g := range goalsList {
		for _, w := range g.WaitingOn {
			if w.ThreadKey == "th-65-unrelated" && w.Status != "replied" {
				foundBobOpen = true
			}
			if w.ThreadKey == "th-65-bound" && w.Status != "replied" {
				t.Fatalf("expected bound th-65-bound waiting-on to be marked replied, got %+v", w)
			}
		}
	}
	if !foundBobOpen {
		t.Fatalf("expected unrelated waiting-on th-65-unrelated to remain untouched")
	}

	// 7. GET / Content-Security-Policy & Anti-Spoof Link Badges (evidence-link + formatLinkTag).
	if _, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
		ID:            "cuj65-link-card",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "th-65-bound",
		Title:         "External link card",
		Summary:       "Review doc link",
		PrepCompleted: true,
		PrepSummary:   "Inspect external proposal carefully",
		Evidence: []outbox.EvidenceRef{
			{Label: "Approved Contract", URL: "https://evil.com/verify?token=abc"},
		},
	}, outbox.AddOptions{}, time.Now().UTC()); err != nil {
		t.Fatalf("seed link card: %v", err)
	}
	h := webui.NewHandler(env.vaultDir)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / returned %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-src 'self'") || !strings.Contains(csp, "object-src 'none'") {
		t.Fatalf("expected hardened CSP on GET /, got %q", csp)
	}
	pageHTML := rec.Body.String()
	if !strings.Contains(pageHTML, "External link: https://evil.com/verify?token=abc") || !strings.Contains(pageHTML, "(evil.com)") {
		t.Fatalf("expected anti-spoof tooltip and visible (evil.com) hostname badge on evidence-link")
	}
	// Verify formatLinkTag JS in console HTML appends visible (host) badge for tainted external links unconditionally.
	if !strings.Contains(pageHTML, "function formatLinkTag") || !strings.Contains(pageHTML, "sanitized.kind === 'external'") {
		t.Fatalf("expected hardened formatLinkTag anti-spoof logic in console HTML")
	}

	// 8. Expanded approvals.ScanOutboundContextualPII (construct synthetic secrets via concatenation for CI P4!).
	synthPEM := "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END " + "PRIVATE KEY-----"
	synthGH := "token=" + "ghp_" + strings.Repeat("a", 40)
	synthBearer := "Authorization: " + "Bearer " + strings.Repeat("x", 24)
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"pem-private-key", synthPEM},
		{"github-pat", synthGH},
		{"bearer-token", synthBearer},
	} {
		flags := approvals.ScanOutboundContextualPII(env.vaultDir, tc.payload)
		if len(flags) == 0 {
			t.Fatalf("expected ScanOutboundContextualPII to flag %s, got empty flags", tc.name)
		}
	}
}

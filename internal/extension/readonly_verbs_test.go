package extension

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLintPackReadOnlyCLIVerbsAndMCPTools(t *testing.T) {
	t.Run("valid read_only_cli_verbs and read_only_mcp_tools pass", func(t *testing.T) {
		packDir := filepath.Join(t.TempDir(), "acme-research")
		writeBridgePackFiles(t, packDir,
			`{"name":"acme-research","version":"1.0.0"}`,
			`{
  "schema_version": 1,
  "id": "acme-research",
  "version": "1.0.0",
  "components": {
    "read_only_cli_verbs": [
      {
        "id": "issue-view",
        "binary": "./bin/acme-issue",
        "prefix_argv": ["view", "--json"],
        "allowed_flags": [
          {"name": "--format", "arity": "value", "regex": "^(json|short)$"},
          {"name": "--comments", "arity": "bool"}
        ],
        "positional_regex": "^[A-Z]+-[0-9]+$",
        "max_positionals": 2,
        "max_args": 12,
        "env_allow": ["ACME_API_ENDPOINT"]
      }
    ],
    "read_only_mcp_tools": [
      {
        "server": "docs_reader",
        "tool": "get_page",
        "allowed_arg_keys": ["doc_id", "section"]
      }
    ]
  }
}`,
		)
		if _, err := LintPack(packDir); err != nil {
			t.Fatalf("expected valid read-only verb/MCP pack to pass LintPack, got: %v", err)
		}
	})

	cases := []struct {
		name    string
		extJSON string
		wantSub string
	}{
		{
			name: "requires_desktop_session rejected on Layer B verb",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "./bin/acme-issue", "requires_desktop_session": true }] }
}`,
			wantSub: "requires_desktop_session=true",
		},
		{
			name: "shell binary rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "/bin/bash" }] }
}`,
			wantSub: "shell, generic interpreter, or hq itself",
		},
		{
			name: "python interpreter rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "python3" }] }
}`,
			wantSub: "shell, generic interpreter, or hq itself",
		},
		{
			name: "self hq binary rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "hq" }] }
}`,
			wantSub: "shell, generic interpreter, or hq itself",
		},
		{
			name: "blocked env_allow rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "./bin/acme-issue", "env_allow": ["ANTIGRAVITY_CSRF_TOKEN"] }] }
}`,
			wantSub: "protected host variable",
		},
		{
			name: "invalid env_allow key rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "./bin/acme-issue", "env_allow": ["bad-key"] }] }
}`,
			wantSub: "invalid env_allow",
		},
		{
			name: "invalid kebab-case id rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "Issue_View", "binary": "./bin/acme-issue" }] }
}`,
			wantSub: "expected lowercase kebab-case",
		},
		{
			name: "invalid flag arity rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "./bin/acme-issue", "allowed_flags": [{"name": "--limit", "arity": "multi"}] }] }
}`,
			wantSub: "invalid arity",
		},
		{
			name: "bool flag with regex rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "./bin/acme-issue", "allowed_flags": [{"name": "--raw", "arity": "bool", "regex": "^1$"}] }] }
}`,
			wantSub: "bool flag",
		},
		{
			name: "invalid flag value regex rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "./bin/acme-issue", "allowed_flags": [{"name": "--fmt", "arity": "value", "regex": "[unclosed"}] }] }
}`,
			wantSub: "invalid regex",
		},
		{
			name: "invalid positional_regex rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "./bin/acme-issue", "positional_regex": "(unclosed" }] }
}`,
			wantSub: "invalid positional_regex",
		},
		{
			name: "max_args above 32 rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [{ "id": "issue-view", "binary": "./bin/acme-issue", "max_args": 33 }] }
}`,
			wantSub: "max_args",
		},
		{
			name: "duplicate read_only_cli_verbs id rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_cli_verbs": [
    { "id": "issue-view", "binary": "./bin/acme-issue" },
    { "id": "issue-view", "binary": "./bin/acme-issue" }
  ] }
}`,
			wantSub: "duplicate read_only_cli_verbs id",
		},
		{
			name: "duplicate read_only_mcp_tools entry rejected",
			extJSON: `{
  "schema_version": 1, "id": "acme-research", "version": "1.0.0",
  "components": { "read_only_mcp_tools": [
    { "server": "docs_reader", "tool": "get_page" },
    { "server": "DOCS_READER", "tool": "GET_PAGE" }
  ] }
}`,
			wantSub: "duplicate read_only_mcp_tools",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			packDir := filepath.Join(t.TempDir(), "acme-research")
			writeBridgePackFiles(t, packDir, `{"name":"acme-research","version":"1.0.0"}`, tc.extJSON)
			_, err := LintPack(packDir)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, err)
			}
		})
	}

	// Unconditionally banned MCP server names (case-insensitive)
	bannedServers := []string{
		"chrome",
		"Chrome_Bridge",
		"browser-mcp",
		"playwright_runner",
		"puppeteer",
		"web-devtools",
		"shell-helper",
		"terminal_io",
		"remote_exec",
	}
	for _, srv := range bannedServers {
		t.Run("banned_mcp_server_"+srv, func(t *testing.T) {
			packDir := filepath.Join(t.TempDir(), "acme-research")
			extJSON := `{"schema_version":1,"id":"acme-research","version":"1.0.0","components":{"read_only_mcp_tools":[{"server":"` + srv + `","tool":"read"}]}}`
			writeBridgePackFiles(t, packDir, `{"name":"acme-research","version":"1.0.0"}`, extJSON)
			if _, err := LintPack(packDir); err == nil || !strings.Contains(err.Error(), "unconditionally banned") {
				t.Fatalf("expected banned MCP server %q to be rejected, got: %v", srv, err)
			}
		})
	}
}

func TestResolveTrustedReadOnlyCLIVerbAndMCPTool(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir vault: %v", err)
	}

	makePack := func(packID, verbID, binPayload string) (string, string) {
		packDir := filepath.Join(vaultDir, "packs", packID)
		binDir := filepath.Join(packDir, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatalf("mkdir bin: %v", err)
		}
		binPath := filepath.Join(binDir, packID+"-tool")
		if err := os.WriteFile(binPath, []byte(binPayload), 0o755); err != nil {
			t.Fatalf("write fake bin: %v", err)
		}
		writeBridgePackFiles(t, packDir,
			`{"name":"`+packID+`","version":"1.0.0"}`,
			`{
  "schema_version": 1,
  "id": "`+packID+`",
  "version": "1.0.0",
  "components": {
    "read_only_cli_verbs": [
      {
        "id": "`+verbID+`",
        "binary": "./bin/`+packID+`-tool",
        "prefix_argv": ["show"],
        "allowed_flags": [{"name": "--json", "arity": "bool"}],
        "positional_regex": "^[A-Z0-9-]+$",
        "max_positionals": 1
      }
    ],
    "read_only_mcp_tools": [
      {
        "server": "docs_reader",
        "tool": "get_page",
        "allowed_arg_keys": ["doc_id"]
      },
      {
        "server": "cal_reader",
        "tool": "list_events",
        "deny_url_args": false
      }
    ]
  }
}`,
		)
		return packDir, binPath
	}

	packDir, binPath := makePack("acme-research", "issue-view", "compiled-acme-issue-binary-v1")
	if _, err := EnablePack(context.Background(), vaultDir, "acme-research", packDir, false); err != nil {
		t.Fatalf("EnablePack: %v", err)
	}

	// Before trust ceremony: both CLI verb and MCP tool must fail closed.
	if _, _, _, ok, err := ResolveTrustedReadOnlyCLIVerb(vaultDir, "issue-view"); ok || err != nil {
		t.Fatalf("expected untrusted verb to return ok=false, got ok=%v err=%v", ok, err)
	}
	if _, ok := MatchTrustedReadOnlyMCPTool(vaultDir, "docs_reader", "get_page"); ok {
		t.Fatalf("expected untrusted MCP tool to fail closed")
	}

	// Trust ceremony pins binary + manifest SHA-256.
	bundle, err := BuildTrustBundle(vaultDir, "pack:acme-research", packDir)
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	if _, pinned := bundle.Target.Binaries["./bin/acme-research-tool"]; !pinned {
		t.Fatalf("expected BuildTrustBundle to pin read_only_cli_verb binary, got binaries=%+v", bundle.Target.Binaries)
	}
	rawBundle, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if err := ApplyTrustBundle(vaultDir, rawBundle); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}

	// Cold resolve stages into exec-cache and returns verified path.
	spec, execPath, packID, ok, err := ResolveTrustedReadOnlyCLIVerb(vaultDir, "issue-view")
	if err != nil || !ok || packID != "acme-research" || spec.ID != "issue-view" || !strings.Contains(execPath, "exec-cache") {
		t.Fatalf("ResolveTrustedReadOnlyCLIVerb(bare) = (%+v, %q, %q, %v, %v)", spec, execPath, packID, ok, err)
	}

	// Warm resolve via namespaced ID uses stat-cached SHA-256 well under 50ms.
	start := time.Now()
	spec2, execPath2, packID2, ok2, err2 := ResolveTrustedReadOnlyCLIVerb(vaultDir, "acme-research/issue-view")
	elapsed := time.Since(start)
	if err2 != nil || !ok2 || packID2 != "acme-research" || spec2.ID != "issue-view" || execPath2 != execPath {
		t.Fatalf("ResolveTrustedReadOnlyCLIVerb(fqid) = (%+v, %q, %q, %v, %v)", spec2, execPath2, packID2, ok2, err2)
	}
	if elapsed > 50*time.Millisecond {
		t.Fatalf("warm ResolveTrustedReadOnlyCLIVerb took %s (exceeds 50ms hot-path SLO)", elapsed)
	}

	// Trusted MCP tools resolve and honor fail-closed default DenyURLArgs.
	mt1, okMT1 := MatchTrustedReadOnlyMCPTool(vaultDir, "docs_reader", "get_page")
	if !okMT1 || !mt1.EffectiveDenyURLArgs() {
		t.Fatalf("expected docs_reader/get_page trusted with EffectiveDenyURLArgs=true, got (%+v, %v)", mt1, okMT1)
	}
	mt2, okMT2 := MatchTrustedReadOnlyMCPTool(vaultDir, "cal_reader", "list_events")
	if !okMT2 || mt2.EffectiveDenyURLArgs() {
		t.Fatalf("expected cal_reader/list_events trusted with EffectiveDenyURLArgs=false, got (%+v, %v)", mt2, okMT2)
	}
	if _, okBad := MatchTrustedReadOnlyMCPTool(vaultDir, "chrome", "get_page"); okBad {
		t.Fatalf("expected banned chrome MCP server to never match")
	}

	// Binary tampering on disk MUST fail closed immediately!
	time.Sleep(5 * time.Millisecond)
	if err := os.WriteFile(binPath, []byte("TAMPERED"), 0o755); err != nil {
		t.Fatalf("tamper binary: %v", err)
	}
	if _, _, _, okTamper, errTamper := ResolveTrustedReadOnlyCLIVerb(vaultDir, "issue-view"); okTamper || errTamper == nil {
		t.Fatalf("expected tampered binary to fail closed with error, got ok=%v err=%v", okTamper, errTamper)
	}

	// Restore binary, then tamper hq-extension.json -> both CLI verb and MCP tool fail closed!
	time.Sleep(5 * time.Millisecond)
	if err := os.WriteFile(binPath, []byte("compiled-acme-issue-binary-v1"), 0o755); err != nil {
		t.Fatalf("restore binary: %v", err)
	}
	if _, _, _, okRestored, errRestored := ResolveTrustedReadOnlyCLIVerb(vaultDir, "issue-view"); !okRestored || errRestored != nil {
		t.Fatalf("expected restored binary to resolve cleanly, got ok=%v err=%v", okRestored, errRestored)
	}
	time.Sleep(5 * time.Millisecond)
	idxPath := filepath.Join(packDir, "hq-extension.json")
	origIdx, _ := os.ReadFile(idxPath)
	if err := os.WriteFile(idxPath, append(origIdx, '\n', ' '), 0o644); err != nil {
		t.Fatalf("tamper manifest: %v", err)
	}
	if _, _, _, okMod, _ := ResolveTrustedReadOnlyCLIVerb(vaultDir, "issue-view"); okMod {
		t.Fatalf("expected tampered hq-extension.json to fail closed for CLI verb")
	}
	if _, okModMCP := MatchTrustedReadOnlyMCPTool(vaultDir, "docs_reader", "get_page"); okModMCP {
		t.Fatalf("expected tampered hq-extension.json to fail closed for MCP tool")
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func bindTestProfileBackgroundReadOnly(t *testing.T, vaultDir, convID string) {
	t.Helper()
	targets := []taint.ScopedTarget{{
		Connector: "gmail",
		Account:   "primary",
		ThreadKey: "th-1",
		ItemIDs:   []string{"msg-1"},
	}}
	if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convID, "batch-m4c", targets, []string{"out-1"}, 10*time.Minute); err != nil {
		t.Fatalf("BindBackgroundReadOnlySession: %v", err)
	}
}

func bindTestProfileQuarantinedReader(t *testing.T, vaultDir, convID string) {
	t.Helper()
	ev := events.Event{
		ID:           "evt-qr-1",
		Source:       "connector:gmail",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"connector":  "gmail",
			"account":    "primary",
			"thread_key": "th-qr-1",
			"item_id":    "msg-qr-1",
		},
	}
	_, bound, err := authz.BindSessionFromEvents(context.Background(), vaultDir, convID, []events.Event{ev})
	if err != nil || !bound {
		t.Fatalf("BindSessionFromEvents: bound=%v err=%v", bound, err)
	}
	pol := authz.Resolve(vaultDir, convID, authz.ResolveHints{})
	if pol.Profile != authz.ProfileQuarantinedReader {
		t.Fatalf("expected ProfileQuarantinedReader, got %s", pol.Profile)
	}
}

func TestRFC0041ParseResearchCLIArgs(t *testing.T) {
	// --json before verb-id enables JSON mode; --json after verb-id passes through to verbArgs.
	verb, args, asJSON, listOnly, help, err := parseResearchCLIArgs([]string{"--json", "gh-pr-view", "--", "-R", "acme/app", "--json", "title,state", "42"})
	if err != nil || help || listOnly || !asJSON || verb != "gh-pr-view" {
		t.Fatalf("unexpected parse: verb=%q args=%v asJSON=%v list=%v help=%v err=%v", verb, args, asJSON, listOnly, help, err)
	}
	if strings.Join(args, " ") != "-R acme/app --json title,state 42" {
		t.Fatalf("unexpected verbArgs: %v", args)
	}

	// Without leading --json, trailing --json belongs strictly to verbArgs.
	verb2, args2, asJSON2, listOnly2, _, err2 := parseResearchCLIArgs([]string{"gh-pr-view", "-R", "acme/app", "--json", "title", "7"})
	if err2 != nil || asJSON2 || listOnly2 || verb2 != "gh-pr-view" || strings.Join(args2, " ") != "-R acme/app --json title 7" {
		t.Fatalf("unexpected parse without leading --json: verb=%q args=%v asJSON=%v err=%v", verb2, args2, asJSON2, err2)
	}

	// --list / list discovery modes (both text and --json).
	if _, _, asJ, lOnly, _, lErr := parseResearchCLIArgs([]string{"--list"}); lErr != nil || !lOnly || asJ {
		t.Fatalf("expected --list to set listOnly=true, got asJSON=%v list=%v err=%v", asJ, lOnly, lErr)
	}
	if _, _, asJ, lOnly, _, lErr := parseResearchCLIArgs([]string{"--json", "--list"}); lErr != nil || !lOnly || !asJ {
		t.Fatalf("expected --json --list to set asJSON=true listOnly=true, got asJSON=%v list=%v err=%v", asJ, lOnly, lErr)
	}
	if _, _, asJ, lOnly, _, lErr := parseResearchCLIArgs([]string{"list"}); lErr != nil || !lOnly || asJ {
		t.Fatalf("expected 'list' to set listOnly=true, got asJSON=%v list=%v err=%v", asJ, lOnly, lErr)
	}

	if _, _, _, _, _, err := parseResearchCLIArgs([]string{"--unknown", "gh-pr-view"}); err == nil {
		t.Fatal("expected unknown leading flag error")
	}
	if _, _, _, _, _, err := parseResearchCLIArgs(nil); err == nil {
		t.Fatal("expected usage error on empty args")
	}

	// Offline `hq research --list --json` works without ANTIGRAVITY_CONVERSATION_ID and lists built-in gh-* verbs.
	var listOut, listErr bytes.Buffer
	if code := runResearchCLI(context.Background(), t.TempDir(), "", []string{"--json", "--list"}, &listOut, &listErr); code != 0 {
		t.Fatalf("expected exit 0 on --json --list, got %d stderr=%q", code, listErr.String())
	}
	if !strings.Contains(listOut.String(), `"gh-pr-view"`) || !strings.Contains(listOut.String(), `"gh-issue-view"`) {
		t.Fatalf("expected built-in gh-* verbs in --list JSON output, got %s", listOut.String())
	}
}

func TestRFC0041ResearchCLIOfflineUnavailableAndBrokerRoundTrip(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "schema_version.json"), []byte(`{"version":16}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Offline daemon -> graceful exit 0 with RESEARCH_BROKER_UNAVAILABLE (both human and --json).
	var out, errOut bytes.Buffer
	code := runResearchCLI(context.Background(), vaultDir, "conv-offline-cli", []string{"gh-pr-view", "--", "-R", "acme/app", "42"}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "RESEARCH_BROKER_UNAVAILABLE") {
		t.Fatalf("expected clean exit 0 with RESEARCH_BROKER_UNAVAILABLE, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = runResearchCLI(context.Background(), vaultDir, "conv-offline-cli", []string{"--json", "gh-pr-view", "--", "-R", "acme/app", "42"}, &out, &errOut)
	var offlineResp kernel.ResearchRPCResponse
	if code != 0 || json.Unmarshal(out.Bytes(), &offlineResp) != nil || offlineResp.OK || offlineResp.ErrorCode != "RESEARCH_BROKER_UNAVAILABLE" {
		t.Fatalf("expected JSON RESEARCH_BROKER_UNAVAILABLE exit 0, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 2. Live broker round-trip with trusted pack read_only_cli_verb.
	packDir := filepath.Join(t.TempDir(), "pack-research")
	binDir := filepath.Join(packDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	helperBin := filepath.Join(binDir, "ticket-read")
	if err := os.WriteFile(helperBin, []byte("#!/bin/sh\nprintf 'BROKER_CLI_OK:%s' \"$*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{
		"schema_version": 1,
		"id":             "research-pack",
		"version":        "1.0.0",
		"description":    "CLI round-trip read-only verb",
		"components": map[string]any{
			"read_only_cli_verbs": []map[string]any{
				{
					"id":               "ticket-view",
					"binary":           "./bin/ticket-read",
					"prefix_argv":      []string{"show"},
					"allowed_flags":    []map[string]any{{"name": "--format", "arity": "value", "regex": "^(json|text)$"}},
					"positional_regex": `^[A-Z]+-[0-9]+$`,
					"max_positionals":  1,
					"allow_url_args":   false,
					"max_args":         8,
				},
			},
		},
	}
	mBytes, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(packDir, "plugin.json"), []byte(`{"name":"research-pack","version":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, "hq-extension.json"), mBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := extension.EnablePack(context.Background(), vaultDir, "research-pack", packDir, false); err != nil {
		t.Fatalf("EnablePack: %v", err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "pack:research-pack", packDir)
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	rawBundle, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := extension.ApplyTrustBundle(vaultDir, rawBundle); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}

	convID := "conv-bgro-research"
	bindTestProfileBackgroundReadOnly(t, vaultDir, convID)
	if err := kernel.RecordDaemonStart(vaultDir, "127.0.0.1:4242"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kernel.RecordDaemonStop(vaultDir) })

	brokerCtx, cancelBroker := context.WithCancel(context.Background())
	defer cancelBroker()
	go kernel.StartResearchBroker(brokerCtx, vaultDir)

	out.Reset()
	errOut.Reset()
	code = runResearchCLI(context.Background(), vaultDir, convID, []string{"ticket-view", "--", "--format", "text", "PROJ-99"}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "<<<HQ_UNTRUSTED_RESEARCH_NONCE_") || !strings.Contains(out.String(), "BROKER_CLI_OK:show --format text PROJ-99") {
		t.Fatalf("expected fenced broker output exit 0, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = runResearchCLI(context.Background(), vaultDir, convID, []string{"--json", "ticket-view", "--", "--format", "json", "PROJ-100"}, &out, &errOut)
	var okResp kernel.ResearchRPCResponse
	if code != 0 || json.Unmarshal(out.Bytes(), &okResp) != nil || !okResp.OK || !strings.Contains(okResp.Output, "BROKER_CLI_OK:show --format json PROJ-100") {
		t.Fatalf("expected JSON broker output exit 0, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}

	// 3. Unauthorized conversation (no background_read_only grant) returns exit 1 with RESEARCH_FORBIDDEN.
	out.Reset()
	errOut.Reset()
	code = runResearchCLI(context.Background(), vaultDir, "conv-untainted-caller", []string{"ticket-view", "--", "PROJ-101"}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "RESEARCH_FORBIDDEN") {
		t.Fatalf("expected RESEARCH_FORBIDDEN exit 1, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestRFC0041MemoryCLIBackgroundReadOnlyIsolation(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "hq")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v (%s)", err, string(out))
	}
	vaultDir := filepath.Join(tmp, "local")
	for _, sub := range []string{
		filepath.Join("memory", "topics"),
		filepath.Join("memory", "entities"),
		filepath.Join("memory", "journal"),
		"notes",
		"private",
	} {
		if err := os.MkdirAll(filepath.Join(vaultDir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	topicBody := "# Alpha System\n> **Summary:** Alpha release guide\n\nDetailed alphaTopicCanary777 architecture notes.\n"
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "topics", "alpha.md"), []byte(topicBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.UpsertEntity(vaultDir, vault.EntityDossier{
		Slug:    "alice",
		Name:    "Alice Example",
		Kind:    "person",
		Emails:  []string{"alice@example.com"},
		Context: "Engineering partner",
	}, "Private coordination note"); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.SetProfileField(vaultDir, "self", "phone", "555-0100"); err != nil {
		t.Fatal(err)
	}
	// Seed a journal entry with a journal-only canary token that MUST NEVER leak to ProfileBackgroundReadOnly.
	jDayDir := filepath.Join(vaultDir, "memory", "journal", "2026-12-20")
	if err := os.MkdirAll(jDayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journalObj := `{"timestamp":"2026-12-20T10:00:00Z","conversationId":"conv-owner-1","executionNum":1,"userPrompt":"Discussed journalSecretCanary999 privately","responseSummary":"journalSecretCanary999"}` + "\n"
	if err := os.WriteFile(filepath.Join(jDayDir, "turn-1.json"), []byte(journalObj), 0o600); err != nil {
		t.Fatal(err)
	}

	bgConv := "conv-mem-bgro"
	qrConv := "conv-mem-qr"
	bindTestProfileBackgroundReadOnly(t, vaultDir, bgConv)
	bindTestProfileQuarantinedReader(t, vaultDir, qrConv)

	runCLI := func(convID string, args ...string) (string, error) {
		var env []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env,
			"HQ_VAULT_DIR="+vaultDir,
			"HQ_ROOT_DIR="+tmp,
			"ANTIGRAVITY_CONVERSATION_ID="+convID,
			"ANTIGRAVITY_SOURCE_METADATA=",
		)
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Untainted caller CAN find journalSecretCanary999 (sanity check that the journal fixture is indexed).
	if out, err := runCLI("conv-untainted", "memory", "search", "journalSecretCanary999", "--json"); err != nil || !strings.Contains(out, "journalSecretCanary999") {
		t.Fatalf("sanity check failed: untainted memory search should find journal canary: err=%v out=%q", err, out)
	}

	// ProfileBackgroundReadOnly: lookup, topics, and non-journal search allowed.
	if out, err := runCLI(bgConv, "memory", "topics"); err != nil || !strings.Contains(out, "alpha") {
		t.Fatalf("bgro memory topics failed: err=%v out=%q", err, out)
	}
	if out, err := runCLI(bgConv, "memory", "lookup", "alice"); err != nil || !strings.Contains(out, "Alice Example") {
		t.Fatalf("bgro memory lookup failed: err=%v out=%q", err, out)
	}
	if out, err := runCLI(bgConv, "memory", "search", "alphaTopicCanary777", "--json"); err != nil || !strings.Contains(out, "alphaTopicCanary777") {
		t.Fatalf("bgro memory search on topics failed: err=%v out=%q", err, out)
	}
	// Default search and explicit --layers=journal / --layers=topics,journal MUST NEVER return journal hits!
	for _, searchArgs := range [][]string{
		{"memory", "search", "journalSecretCanary999", "--json"},
		{"memory", "search", "journalSecretCanary999", "--layers=journal", "--json"},
		{"memory", "search", "journalSecretCanary999", "--layers=topics,journal", "--json"},
	} {
		out, err := runCLI(bgConv, searchArgs...)
		if err != nil {
			t.Fatalf("bgro %v unexpectedly errored: %v (%s)", searchArgs, err, out)
		}
		if strings.Contains(out, "journalSecretCanary999") || strings.Contains(out, `"journal"`) {
			t.Fatalf("bgro %v leaked journal content: %s", searchArgs, out)
		}
	}
	// --layers=topics,journal still finds allowed topic hits while stripping journal.
	if out, err := runCLI(bgConv, "memory", "search", "alphaTopicCanary777", "--layers=topics,journal", "--json"); err != nil || !strings.Contains(out, "alphaTopicCanary777") {
		t.Fatalf("bgro memory search --layers=topics,journal should still find topics: err=%v out=%q", err, out)
	}
	// Disallowed memory subcommands remain strictly denied under ProfileBackgroundReadOnly.
	for _, denied := range [][]string{
		{"memory", "profile", "get"},
		{"memory", "add-fact", "--topic=ops", "--statement=denied"},
		{"memory", "forget", "alpha"},
		{"memory", "dream", "status"},
		{"memory", "entities"},
	} {
		if out, err := runCLI(bgConv, denied...); err == nil {
			t.Fatalf("expected bgro %v denied, got ok: %s", denied, out)
		}
	}

	// Legacy ProfileQuarantinedReader: lookup allowed; search, topics, and profile get remain strictly denied.
	if out, err := runCLI(qrConv, "memory", "lookup", "alice"); err != nil || !strings.Contains(out, "Alice Example") {
		t.Fatalf("qr memory lookup failed: err=%v out=%q", err, out)
	}
	for _, denied := range [][]string{
		{"memory", "search", "alphaTopicCanary777"},
		{"memory", "topics"},
		{"memory", "profile", "get"},
	} {
		if out, err := runCLI(qrConv, denied...); err == nil {
			t.Fatalf("expected qr %v denied, got ok: %s", denied, out)
		}
	}
}

func TestRFC0041WorkspaceCLIBackgroundReadOnlyRelaxation(t *testing.T) {
	env := newCLIWorkspaceEnv(t)
	env.task("ws-task", "task")
	if code, _, errOut := env.run("create", cliFakeProviderID, "cached-ws", "--task=ws-task"); code != 0 {
		t.Fatalf("untainted create failed: %s", errOut)
	}
	// Create a fake worktree directory in <vault>/worktrees to ensure IncludeGit: false skips git worktrees.
	if err := os.MkdirAll(filepath.Join(env.vaultDir, "worktrees", "git-wt-ignored"), 0o755); err != nil {
		t.Fatal(err)
	}

	bgConv := "conv-ws-bgro"
	qrConv := "conv-ws-qr"
	bindTestProfileBackgroundReadOnly(t, env.vaultDir, bgConv)
	bindTestProfileQuarantinedReader(t, env.vaultDir, qrConv)

	// Under ProfileBackgroundReadOnly: cached list & status succeed; --all, --refresh, and other verbs fail.
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", bgConv)
	beforeStatusCalls := len(env.fake.callsWith("status:"))

	code, out, errOut := env.run("list", "--json")
	var rows []kernel.WorkspaceInventoryRow
	if code != 0 || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 1 || rows[0].Key != cliKey("cached-ws") {
		t.Fatalf("bgro workspace list --json failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut = env.run("list", "--all"); code != 1 || !strings.Contains(errOut, "--all") {
		t.Fatalf("bgro workspace list --all must be blocked: code=%d err=%q", code, errOut)
	}
	if code, out, errOut = env.run("status", cliKey("cached-ws"), "--json"); code != 0 || !strings.Contains(out, cliKey("cached-ws")) {
		t.Fatalf("bgro workspace status failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut = env.run("status", "--refresh"); code != 1 || !strings.Contains(errOut, "--refresh") {
		t.Fatalf("bgro workspace status --refresh must be blocked: code=%d err=%q", code, errOut)
	}
	if code, _, errOut = env.run("status", cliKey("cached-ws"), "--refresh"); code != 1 || !strings.Contains(errOut, "--refresh") {
		t.Fatalf("bgro workspace status <key> --refresh must be blocked: code=%d err=%q", code, errOut)
	}
	if gotCalls := len(env.fake.callsWith("status:")); gotCalls != beforeStatusCalls {
		t.Fatalf("bgro workspace list/status must never invoke provider refresh: before=%d after=%d", beforeStatusCalls, gotCalls)
	}
	for _, blocked := range [][]string{
		{"providers"},
		{"create", cliFakeProviderID, "new-ws"},
		{"handoff", cliKey("cached-ws"), "--to=ws-task"},
		{"unbind", cliKey("cached-ws"), "--task=ws-task"},
		{"remove", cliKey("cached-ws")},
		{"own", cliKey("cached-ws")},
		{"prune"},
	} {
		if code, _, _ := env.run(blocked...); code != 1 {
			t.Fatalf("bgro workspace %v must be blocked (got code=%d)", blocked, code)
		}
	}

	// Under legacy ProfileQuarantinedReader: list and status remain strictly blocked.
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", qrConv)
	for _, blocked := range [][]string{{"list"}, {"status"}, {"providers"}} {
		if code, _, errOut := env.run(blocked...); code != 1 || !strings.Contains(errOut, "quarantined") {
			t.Fatalf("qr workspace %v must remain blocked: code=%d err=%q", blocked, code, errOut)
		}
	}
}

func TestRFC0041InitCallbacksStatusParityAndDreamCommitClearsErrors(t *testing.T) {
	// 1. Verify init() registered all three acyclic callbacks.
	if kernel.RegisteredNeedsMeIndexProvider == nil {
		t.Fatal("kernel.RegisteredNeedsMeIndexProvider was not wired in init()")
	}
	if kernel.RegisteredPresenceLastIdleExitAt == nil {
		t.Fatal("kernel.RegisteredPresenceLastIdleExitAt was not wired in init()")
	}
	if kernel.RegisteredDreamLivenessEvaluator == nil {
		t.Fatal("kernel.RegisteredDreamLivenessEvaluator was not wired in init()")
	}

	tmp := t.TempDir()
	vaultDir := filepath.Join(tmp, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700); err != nil {
		t.Fatal(err)
	}

	// Verify RegisteredNeedsMeIndexProvider maps open Needs Me cards.
	now := time.Now().UTC().Truncate(time.Second)
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		Tier:          outbox.TierInterrupt,
		Title:         "Confirm deployment window",
		Summary:       "Release manager asked for sign-off",
		Connector:     "gmail",
		Account:       "primary",
		ThreadKey:     "th-deploy-1",
		PrepCompleted: true,
		PrepSummary:   "Approve 14:00 UTC window",
	}, now); err != nil {
		t.Fatal(err)
	}
	idxEntries, err := kernel.RegisteredNeedsMeIndexProvider(vaultDir, now)
	if err != nil || len(idxEntries) == 0 || idxEntries[0].Title != "Confirm deployment window" {
		t.Fatalf("RegisteredNeedsMeIndexProvider unexpected result: entries=%+v err=%v", idxEntries, err)
	}

	// Verify RegisteredPresenceLastIdleExitAt reflects idle -> active transition.
	t0 := now.Add(-6 * time.Hour)
	if _, err := radar.RecordHumanActivity(context.Background(), vaultDir, "console", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := radar.RecordHumanActivity(context.Background(), vaultDir, "console", now); err != nil {
		t.Fatal(err)
	}
	if exitAt := kernel.RegisteredPresenceLastIdleExitAt(vaultDir); exitAt.IsZero() || !exitAt.Equal(now) {
		t.Fatalf("RegisteredPresenceLastIdleExitAt=%v, want %v", exitAt, now)
	}

	// Verify RegisteredDreamLivenessEvaluator maps DreamRun + commit clears ConsecutiveErrors strictly on CommitDreamRunCAS success.
	gitInit := exec.Command("git", "init")
	gitInit.Dir = vaultDir
	if out, gErr := gitInit.CombinedOutput(); gErr != nil {
		t.Fatalf("git init: %v (%s)", gErr, string(out))
	}
	for _, cfg := range [][]string{
		{"config", "user.name", "Test User"},
		{"config", "user.email", "test@example.com"},
	} {
		cmd := exec.Command("git", cfg...)
		cmd.Dir = vaultDir
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v (%s)", cfg, cErr, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "MEMORY.md"), []byte("# Active Priorities\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.CommitVault(vaultDir, "initial"); err != nil {
		t.Fatalf("initial CommitVault: %v", err)
	}

	// Record 3 consecutive errors on sleep-consolidate so OBS-3 sees DREAM_STALLED prior to commit.
	for i := 0; i < 3; i++ {
		kernel.RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "simulated dream failure", now.Add(time.Duration(i)*time.Minute))
	}
	if cur := kernel.LoadTriggerCursors(vaultDir)["sleep-consolidate"]; cur.ConsecutiveErrors != 3 {
		t.Fatalf("expected 3 consecutive errors before commit, got %d", cur.ConsecutiveErrors)
	}

	dreamConv := "conv-dream-commit-m4c"
	if _, err := vault.BeginDreamRun(vaultDir, vault.BeginDreamRunOptions{
		HolderConvID:    dreamConv,
		PlanGeneratedAt: now.Format(time.RFC3339),
		SalientCount:    2,
		Now:             now,
	}); err != nil {
		t.Fatalf("BeginDreamRun: %v", err)
	}
	snapBefore := kernel.RegisteredDreamLivenessEvaluator(vaultDir, now)
	if !snapBefore.HasRun || snapBefore.RunState != vault.DreamRunStateActive || snapBefore.SalientCount != 2 {
		t.Fatalf("unexpected RegisteredDreamLivenessEvaluator snapshot: %+v", snapBefore)
	}

	// Build binary and invoke `hq memory dream commit` (and verify `hq status --json` pipelineHealth parity).
	bin := filepath.Join(tmp, "hq")
	if out, bErr := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); bErr != nil {
		t.Fatalf("go build: %v (%s)", bErr, string(out))
	}
	runBin := func(convID string, args ...string) (string, error) {
		var env []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env,
			"HQ_VAULT_DIR="+vaultDir,
			"HQ_ROOT_DIR="+tmp,
			"ANTIGRAVITY_CONVERSATION_ID="+convID,
			"ANTIGRAVITY_SOURCE_METADATA=",
		)
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Failed commit by non-holder [Auto] worker MUST NOT clear ConsecutiveErrors!
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-sleep-other",
		Title:          "[Auto] sleep-consolidate",
		Kind:           "auto",
		ConversationID: "conv-dream-not-holder",
		Status:         "active",
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := runBin("conv-dream-not-holder", "memory", "dream", "commit", "--verification=full", "--message=denied"); err == nil {
		t.Fatalf("expected non-holder dream commit refused, got ok: %s", out)
	}
	if curMid := kernel.LoadTriggerCursors(vaultDir)["sleep-consolidate"]; curMid.ConsecutiveErrors != 3 {
		t.Fatalf("expected failed dream commit to keep ConsecutiveErrors=3, got %+v", curMid)
	}

	// Commit dream run -> ConsecutiveErrors MUST reset to 0!
	if err := os.WriteFile(filepath.Join(vaultDir, "MEMORY.md"), []byte("# Active Priorities\n- Consolidated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runBin(dreamConv, "memory", "dream", "commit", "--verification=full", "--note=all-ok", "--message=nightly"); err != nil {
		t.Fatalf("hq memory dream commit failed: %v (%s)", err, out)
	}
	curAfter := kernel.LoadTriggerCursors(vaultDir)["sleep-consolidate"]
	if curAfter.ConsecutiveErrors != 0 || curAfter.LastStatus != "ok" {
		t.Fatalf("expected ConsecutiveErrors=0 and LastStatus=ok after dream commit, got %+v", curAfter)
	}
	snapAfter := kernel.RegisteredDreamLivenessEvaluator(vaultDir, now.Add(time.Minute))
	if !snapAfter.HasRun || snapAfter.RunState != vault.DreamRunStateCommitted || snapAfter.LastNote != "all-ok" {
		t.Fatalf("unexpected DreamLivenessSnapshot after commit: %+v", snapAfter)
	}

	// Verify `hq status --json` includes pipelineHealth and surfaces DAEMON_STOPPED breach when a gatekeeper schedule exists.
	triggersYAML := "schedules:\n  - id: gmail-inbox-watch\n    cron: \"*/15 * * * *\"\n    mode: daemon_gatekeeper\n    skill: inbox-triage\n    precheck_cmd: [\"hq\", \"watch\", \"precheck\", \"--json\"]\n"
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(triggersYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	statusJSONOut, err := runBin("conv-owner-status", "status", "--json")
	if err != nil {
		t.Fatalf("hq status --json failed: %v (%s)", err, statusJSONOut)
	}
	var parsedStatus map[string]json.RawMessage
	if err := json.Unmarshal([]byte(statusJSONOut), &parsedStatus); err != nil {
		t.Fatalf("unmarshal status --json: %v (%s)", err, statusJSONOut)
	}
	rawPH, ok := parsedStatus["pipelineHealth"]
	if !ok {
		t.Fatalf("status --json missing pipelineHealth field: %s", statusJSONOut)
	}
	var ph kernel.PipelineHealthReport
	if err := json.Unmarshal(rawPH, &ph); err != nil {
		t.Fatalf("unmarshal pipelineHealth: %v", err)
	}
	if ph.Healthy || ph.DaemonState != "STOPPED" {
		t.Fatalf("expected DAEMON_STOPPED breach in status --json pipelineHealth, got %+v", ph)
	}
	statusTextOut, err := runBin("conv-owner-status", "status")
	if err != nil {
		t.Fatalf("hq status failed: %v (%s)", err, statusTextOut)
	}
	if !strings.Contains(statusTextOut, "Pipeline Health:") || !strings.Contains(statusTextOut, "DAEMON_STOPPED") {
		t.Fatalf("expected Pipeline Health and DAEMON_STOPPED in human status output: %s", statusTextOut)
	}
}

func TestConnectorSetSpacesCLI(t *testing.T) {
	tmp := t.TempDir()
	vaultDir := filepath.Join(tmp, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700); err != nil {
		t.Fatal(err)
	}
	enabled := true
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		Connector:      "gchat",
		DefaultAccount: "primary",
		Accounts: map[string]connector.AccountInstance{
			"primary": {Enabled: &enabled, TransportKind: "cli"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	hqBin := filepath.Join(tmp, "hq")
	if out, bErr := exec.Command("go", "build", "-o", hqBin, ".").CombinedOutput(); bErr != nil {
		t.Fatalf("go build: %v (%s)", bErr, string(out))
	}
	runBin := func(convID string, args ...string) (string, error) {
		var env []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			if strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
				continue
			}
			env = append(env, kv)
		}
		cmd := exec.Command(hqBin, args...)
		cmd.Env = append(env,
			"HQ_VAULT_DIR="+vaultDir,
			"HQ_ROOT_DIR="+tmp,
			"ANTIGRAVITY_CONVERSATION_ID="+convID,
		)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. Valid set-spaces deduplicates and persists WatchSpaces.
	if out, err := runBin("conv-owner-spaces", "connector", "set-spaces", "gchat", "--spaces=spaces/AAA,spaces/BBB,spaces/AAA", "--json"); err != nil {
		t.Fatalf("connector set-spaces failed: %v (%s)", err, out)
	}
	ic, err := connector.LoadInstance(vaultDir, "gchat")
	if err != nil {
		t.Fatal(err)
	}
	got := ic.Accounts["primary"].WatchSpaces
	if len(got) != 2 || got[0] != "spaces/AAA" || got[1] != "spaces/BBB" {
		t.Fatalf("unexpected WatchSpaces: %+v", got)
	}

	// 2. Rejects flag-like or @file space IDs.
	for _, bad := range []string{"--evil", "@secret", "spaces/bad space"} {
		if out, err := runBin("conv-owner-spaces", "connector", "set-spaces", "gchat", "--spaces="+bad); err == nil {
			t.Fatalf("expected error for bad space %q, got: %s", bad, out)
		}
	}

	// 3. Tainted caller must be denied.
	bindTestProfileBackgroundReadOnly(t, vaultDir, "conv-tainted-spaces")
	if out, err := runBin("conv-tainted-spaces", "connector", "set-spaces", "gchat", "--spaces=spaces/CCC"); err == nil {
		t.Fatalf("expected tainted caller to be blocked from connector set-spaces, got: %s", out)
	}

	// 4. --clear clears WatchSpaces.
	if out, err := runBin("conv-owner-spaces", "connector", "set-spaces", "gchat", "--clear"); err != nil {
		t.Fatalf("connector set-spaces --clear failed: %v (%s)", err, out)
	}
	ic2, err := connector.LoadInstance(vaultDir, "gchat")
	if err != nil {
		t.Fatal(err)
	}
	if len(ic2.Accounts["primary"].WatchSpaces) != 0 {
		t.Fatalf("expected cleared WatchSpaces, got %+v", ic2.Accounts["primary"].WatchSpaces)
	}

	// 5. Auto-discover, excludes, and discovery budget knobs persist cleanly.
	if out, err := runBin("conv-owner-spaces", "connector", "set-spaces", "gchat", "--auto-discover=true", "--max-rooms=8", "--war-room-max-members=30", "--exclude-spaces=spaces/M1,spaces/M2", "--json"); err != nil {
		t.Fatalf("connector set-spaces --auto-discover failed: %v (%s)", err, out)
	}
	ic3, err := connector.LoadInstance(vaultDir, "gchat")
	if err != nil {
		t.Fatal(err)
	}
	acc3 := ic3.Accounts["primary"]
	if !acc3.IsAutoDiscoverSpaces() || acc3.MaxRoomsPerPoll != 8 || acc3.WarRoomMaxMembers != 30 || len(acc3.ExcludeSpaces) != 2 {
		t.Fatalf("unexpected auto-discover instance state: %+v", acc3)
	}
}

func TestDreamLivenessEvaluatorUsesActiveTimezone(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("attention:\n  quiet_hours:\n    tz: America/Los_Angeles\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "dream_cursor.json"), []byte(`{"lastCommittedAt":"2026-12-21T07:30:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Two interactive journal entries on the SAME PT day (Dec 21 15:00 PT = 23:00Z and Dec 21 17:00 PT = Dec 22 01:00Z)
	// span UTC midnight (2 UTC days), but must count as only 1 active local journal day in America/Los_Angeles.
	for _, entry := range []struct {
		dir string
		ts  string
		id  string
	}{
		{"2026-12-21", "2026-12-21T23:00:00Z", "c-pm1"},
		{"2026-12-22", "2026-12-22T01:00:00Z", "c-pm2"},
	} {
		jDir := filepath.Join(vaultDir, "memory", "journal", entry.dir)
		if err := os.MkdirAll(jDir, 0o700); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(vault.JournalRecord{
			Timestamp:      entry.ts,
			ConversationID: entry.id,
			ExecutionNum:   1,
			UserPrompt:     "review status",
		})
		if err := os.WriteFile(filepath.Join(jDir, entry.id+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	nowUTC := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC) // Dec 21 19:00 PT
	if utcRep := vault.EvaluateDreamLiveness(vaultDir, nowUTC); utcRep.ActiveJournalDaysSinceCommit != 2 {
		t.Fatalf("expected raw UTC evaluation to count 2 UTC days, got %+v", utcRep)
	}
	snap := kernel.RegisteredDreamLivenessEvaluator(vaultDir, nowUTC)
	if snap.ActiveJournalDaysSinceCommit != 1 {
		t.Fatalf("expected ActiveJournalDaysSinceCommit=1 in America/Los_Angeles (not 2 UTC days), got %+v", snap)
	}
}

package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func resolveRepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func newHermeticGitRunner(t *testing.T, repoDir string) func(args ...string) {
	t.Helper()
	return func(args ...string) {
		t.Helper()
		fullArgs := append([]string{
			"-c", "core.hooksPath=/dev/null",
			"-c", "commit.gpgsign=false",
			"-c", "tag.gpgsign=false",
			"-c", "init.templateDir=",
		}, args...)
		cmd := exec.Command("git", fullArgs...)
		cmd.Dir = repoDir
		rawEnv := os.Environ()
		cleanEnv := make([]string, 0, len(rawEnv)+4)
		for _, kv := range rawEnv {
			if strings.HasPrefix(kv, "GIT_") {
				continue
			}
			cleanEnv = append(cleanEnv, kv)
		}
		cleanEnv = append(cleanEnv,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_TERMINAL_PROMPT=0",
		)
		cmd.Env = cleanEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
}

func TestCheckPII_RealRepositoryClean(t *testing.T) {
	rootDir := resolveRepoRoot(t)
	violations, err := CheckPII(rootDir, false)
	if err != nil {
		t.Fatalf("CheckPII failed: %v", err)
	}
	if len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("unexpected PII violation in repo: %s", v.String())
		}
		t.Fatalf("expected 0 PII violations in tracked repo, got %d", len(violations))
	}
}

func TestCheckPII_AllFiveInvariantsDetected(t *testing.T) {
	tmpRepo := t.TempDir()
	runGit := newHermeticGitRunner(t, tmpRepo)

	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@agy-hq.local")
	runGit("config", "user.name", "Test")

	// Missing /local/ in .gitignore -> triggers P2-VaultIgnore
	_ = os.WriteFile(filepath.Join(tmpRepo, ".gitignore"), []byte("/bin/\n"), 0o644)

	// Forbidden tracked path in local/ -> triggers P1-ForbiddenPath
	_ = os.MkdirAll(filepath.Join(tmpRepo, "local"), 0o755)
	_ = os.WriteFile(filepath.Join(tmpRepo, "local", "notes.md"), []byte("secret vault note\n"), 0o644)

	// Tracked file containing P3 (workstation home path), P4 (OAuth token + GitHub PAT + SSN), and P5 (non-allowlisted personal email).
	// Concatenated at runtime so ci_test.go itself remains 100% free of literal PII/secret patterns when tracked by git.
	leakedSrc := strings.Join([]string{
		"package sample",
		`const wsPath = "/Users/"` + ` + "johndoe/Workspaces/secret"`,
		`const wsLiteral = "` + "/Users/" + "johndoe/Workspaces/secret" + `"`,
		`const oauthTok = "` + "ya29." + "a0AfH6SMBx1234567890abcdefghijklmnop" + `"`,
		`const ghPat = "` + "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyzABCD" + `"`,
		`const ssnVal = "` + "987-" + "65-4321" + `"`,
		`const personalEmail = "` + "johndoe.personal" + "@gmail.com" + `"`,
		`const allowedEmail = "alice@example.com"`,
	}, "\n") + "\n"
	_ = os.WriteFile(filepath.Join(tmpRepo, "leak.go"), []byte(leakedSrc), 0o644)

	runGit("add", "-f", ".gitignore", "local/notes.md", "leak.go")

	// 1. Test staged mode (`--staged`)
	stagedViolations, err := CheckPII(tmpRepo, true)
	if err != nil {
		t.Fatalf("CheckPII staged failed: %v", err)
	}
	if len(stagedViolations) < 5 {
		t.Fatalf("expected at least 5 staged PII violations, got %d: %+v", len(stagedViolations), stagedViolations)
	}

	// 2. Commit and test full tracked-tree mode
	runGit("commit", "-m", "seed violations")
	treeViolations, err := CheckPII(tmpRepo, false)
	if err != nil {
		t.Fatalf("CheckPII full tree failed: %v", err)
	}

	seenInvariants := make(map[string]bool)
	for _, v := range treeViolations {
		seenInvariants[v.Invariant] = true
	}
	for _, want := range []string{
		"P1-ForbiddenPath",
		"P2-VaultIgnore",
		"P3-WorkstationPath",
		"P4-SecretPattern",
		"P4-SSNPattern",
		"P5-EmailAllowlist",
	} {
		if !seenInvariants[want] {
			t.Errorf("expected invariant %s to be triggered, got violations: %+v", want, treeViolations)
		}
	}
}

func TestCheckHarness_RealRepositoryAndMutations(t *testing.T) {
	rootDir := resolveRepoRoot(t)

	// 1. Real repository must pass all harness gates (H1, H2-A, H2-B, H3)
	results, ok := CheckHarness(rootDir)
	if !ok {
		for _, r := range results {
			t.Logf("[%s] %s: passed=%v (%s)", r.Gate, r.Name, r.Passed, r.Detail)
		}
		t.Fatalf("expected CheckHarness to pass on real repository")
	}

	// 2. Test negative mutations in an isolated workspace copy
	badRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(badRoot, ".agents", "plugins", "agy-hq", "skills", "bad-skill"), 0o755)
	_ = os.MkdirAll(filepath.Join(badRoot, "templates"), 0o755)

	// Write drifted hooks.json files
	_ = os.WriteFile(filepath.Join(badRoot, ".agents", "hooks.json"), []byte(`{"hq-kernel":{}}`), 0o644)
	_ = os.WriteFile(filepath.Join(badRoot, ".agents", "plugins", "agy-hq", "hooks.json"), []byte(`{"drifted":true}`), 0o644)

	// Write SKILL.md with mismatched name in YAML frontmatter
	_ = os.WriteFile(filepath.Join(badRoot, ".agents", "plugins", "agy-hq", "skills", "bad-skill", "SKILL.md"),
		[]byte("---\nname: wrong-slug\ndescription: test\n---\n# Bad Skill\n"), 0o644)

	// Write triggers.yaml referencing a missing skill
	_ = os.WriteFile(filepath.Join(badRoot, "templates", "triggers.yaml"),
		[]byte("schedules:\n  - id: test-job\n    cron: \"30 7 * * *\"\n    skill: non-existent-skill\n"), 0o644)

	// Write go.mod with a forbidden external require directive -> triggers H4-A
	_ = os.WriteFile(filepath.Join(badRoot, "go.mod"),
		[]byte("module github.com/zjshen14/agy-hq\n\ngo 1.25.0\n\nrequire github.com/pkg/errors v0.9.1\n"), 0o644)

	// Write a Markdown file with a broken relative link -> triggers H4-B
	_ = os.WriteFile(filepath.Join(badRoot, "README.md"),
		[]byte("# Test\nSee [missing doc](docs/does-not-exist.md).\n"), 0o644)

	badResults, badOK := CheckHarness(badRoot)
	if badOK {
		t.Fatalf("expected CheckHarness to fail on mutated badRoot, got pass")
	}
	failedGates := make(map[string]bool)
	for _, r := range badResults {
		if !r.Passed {
			failedGates[r.Gate] = true
		}
	}
	for _, wantFail := range []string{"H1", "H2-A", "H2-C", "H3", "H4-A", "H4-B"} {
		if !failedGates[wantFail] {
			t.Errorf("expected gate %s to fail on mutated workspace, got results: %+v", wantFail, badResults)
		}
	}
}

func TestP6ContextualPIIAndLocalDenylist(t *testing.T) {
	tmpRepo := t.TempDir()
	runGit := newHermeticGitRunner(t, tmpRepo)

	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@agy-hq.local")

	_ = os.WriteFile(filepath.Join(tmpRepo, ".gitignore"), []byte("/local/\n/vault/\n"), 0o644)

	// Configure an untracked local/private/pii-denylist.txt
	privDir := filepath.Join(tmpRepo, "local", "private")
	_ = os.MkdirAll(privDir, 0o755)
	secretSlug := "secret" + "-family-calendar"
	_ = os.WriteFile(filepath.Join(privDir, "pii-denylist.txt"), []byte("# Local private terms\n"+secretSlug+"\n"), 0o644)

	// Synthetic space IDs and Workspaces/... paths should pass, while opaque space IDs and denylist terms fail
	opaqueSpace := "spaces/" + "OpaqueDm_77"
	content := strings.Join([]string{
		"package sample",
		`const okSpace1 = "spaces/AAAA_LAUNCH_01"`,
		`const okSpace2 = "spaces/TEST_DM_AAAAE"`,
		`const okRoute = "spaces/direct-messages"`,
		`const okWorkspace = "Workspaces/project-alpha"`,
		`const badSpace = "` + opaqueSpace + `"`,
		`const badTerm = "` + strings.ToUpper(secretSlug) + `"`,
	}, "\n") + "\n"
	_ = os.WriteFile(filepath.Join(tmpRepo, "sample.go"), []byte(content), 0o644)
	runGit("add", ".gitignore", "sample.go")
	runGit("commit", "-m", "test P6 invariants")

	violations, err := CheckPII(tmpRepo, false)
	if err != nil {
		t.Fatalf("CheckPII failed: %v", err)
	}
	if len(violations) != 2 {
		t.Fatalf("expected exactly 2 P6-ContextualPII violations (opaque space ID + denylist term), got %d: %+v", len(violations), violations)
	}
	for _, v := range violations {
		if v.Invariant != "P6-ContextualPII" {
			t.Errorf("expected P6-ContextualPII, got %+v", v)
		}
		if strings.Contains(strings.ToLower(v.Detail), secretSlug) {
			t.Errorf("expected denylist violation detail to redact full secret term, got %q", v.Detail)
		}
	}
}

func TestCheckPIIHistoryAndReplacementEngine(t *testing.T) {
	tmpRepo := t.TempDir()
	runGit := newHermeticGitRunner(t, tmpRepo)

	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@agy-hq.local")
	_ = os.WriteFile(filepath.Join(tmpRepo, ".gitignore"), []byte("/local/\n/vault/\n"), 0o644)

	leakedEmail := "historical.leak" + "@personal-mail.io"
	leakedSpace := "spaces/" + "OpaqueRm_99"

	// Commit 1: introduces historical PII
	_ = os.WriteFile(filepath.Join(tmpRepo, "notes.txt"),
		[]byte("Contact: "+leakedEmail+" in "+leakedSpace+"\n"), 0o644)
	runGit("add", ".gitignore", "notes.txt")
	runGit("commit", "-m", "initial commit with leak")

	// Commit 2: removes PII from HEAD
	_ = os.WriteFile(filepath.Join(tmpRepo, "notes.txt"),
		[]byte("Contact: alice@example.com in spaces/AAAA_LAUNCH_01\n"), 0o644)
	runGit("add", "notes.txt")
	runGit("commit", "-m", "scrubbed HEAD only")

	// HEAD tree check must be clean (0 violations)
	headViolations, err := CheckPII(tmpRepo, false)
	if err != nil || len(headViolations) != 0 {
		t.Fatalf("expected HEAD CheckPII to be clean, got %v (%v)", headViolations, err)
	}

	// Full history check must still catch Commit 1's leaked email and opaque space ID!
	histViolations, err := CheckPIIHistory(tmpRepo)
	if err != nil {
		t.Fatalf("CheckPIIHistory failed: %v", err)
	}
	if len(histViolations) < 2 {
		t.Fatalf("expected CheckPIIHistory to catch >=2 historical leaks from Commit 1, got %v", histViolations)
	}

	// Verify replacement rule parser & dry-run scrubber report
	rulesFile := filepath.Join(t.TempDir(), "replacements.txt")
	rulesContent := strings.Join([]string{
		"# Deterministic history replacement map",
		leakedEmail + "==>alice@example.com",
		"regex:spaces/" + "OpaqueRm_[A-Za-z0-9]+==>spaces/AAAA_LAUNCH_01",
	}, "\n") + "\n"
	_ = os.WriteFile(rulesFile, []byte(rulesContent), 0o644)

	rep, err := ScrubGitHistory(tmpRepo, rulesFile, false)
	if err != nil {
		t.Fatalf("ScrubGitHistory dry-run failed: %v", err)
	}
	if !rep.DryRun || rep.RuleCount != 2 || rep.MatchedCommits == 0 || rep.MatchedReplacements < 2 {
		t.Fatalf("unexpected dry-run ScrubGitHistory report: %+v", rep)
	}

	// Verify ApplyReplacementRulesToTree rewrites matching files in place
	treeDir := t.TempDir()
	targetFile := filepath.Join(treeDir, "doc.md")
	_ = os.WriteFile(targetFile, []byte("Send to "+leakedEmail+" and "+leakedSpace+"\n"), 0o644)
	modified, err := ApplyReplacementRulesToTree(treeDir, rulesFile)
	if err != nil || modified != 1 {
		t.Fatalf("expected ApplyReplacementRulesToTree to modify 1 file, got %d (%v)", modified, err)
	}
	updatedBytes, _ := os.ReadFile(targetFile)
	if string(updatedBytes) != "Send to alice@example.com and spaces/AAAA_LAUNCH_01\n" {
		t.Fatalf("unexpected scrubbed file content: %q", string(updatedBytes))
	}
}

func TestWorktreeAncestorPIIDenylistAndSkillURLGuard(t *testing.T) {
	base := t.TempDir()
	vaultDir := filepath.Join(base, "local")
	wtDir := filepath.Join(vaultDir, "worktrees", "headquarter-privacy-test")
	if err := os.MkdirAll(wtDir, 0o755); err != nil {
		t.Fatalf("mkdir wtDir: %v", err)
	}

	added, err := AddPIIDenylistTerms(vaultDir, []string{"synthetic-regional-club", "synthetic-city-weather"})
	if err != nil || added != 2 {
		t.Fatalf("expected AddPIIDenylistTerms to add 2 terms, got %d (%v)", added, err)
	}
	// Idempotent re-add should add 0
	addedAgain, err := AddPIIDenylistTerms(vaultDir, []string{"SYNTHETIC-REGIONAL-CLUB"})
	if err != nil || addedAgain != 0 {
		t.Fatalf("expected idempotent AddPIIDenylistTerms to add 0 terms, got %d (%v)", addedAgain, err)
	}

	runGit := newHermeticGitRunner(t, wtDir)
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@agy-hq.local")
	_ = os.WriteFile(filepath.Join(wtDir, ".gitignore"), []byte("/local/\n/vault/\n"), 0o644)

	skillDir := filepath.Join(wtDir, ".agents", "plugins", "agy-hq", "skills", "morning-brief")
	_ = os.MkdirAll(skillDir, 0o755)
	_ = os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(strings.Join([]string{
		"---",
		"name: morning-brief",
		"description: test skill",
		"---",
		"# Morning Brief",
		"Check https://www.local-venue-test.io/ and synthetic-city-weather.",
	}, "\n")+"\n"), 0o644)

	runGit("add", ".gitignore", ".agents/plugins/agy-hq/skills/morning-brief/SKILL.md")
	runGit("commit", "-m", "seed worktree skill")

	// 1. CheckPII inside `<vault>/worktrees/<slug>` must pick up `<vault>/private/pii-denylist.txt`
	violations, err := CheckPII(wtDir, false)
	if err != nil {
		t.Fatalf("CheckPII in worktree failed: %v", err)
	}
	if len(violations) != 1 || violations[0].Invariant != "P6-ContextualPII" {
		t.Fatalf("expected 1 P6-ContextualPII violation from parent Vault denylist, got %+v", violations)
	}

	// 2. Gate H1 must deterministically reject non-allowlisted external URLs in SKILL.md even on clean CI
	ok, detail := checkGateH1Skills(wtDir)
	if ok || !strings.Contains(detail, "non-allowlisted external URL host") {
		t.Fatalf("expected checkGateH1Skills to reject non-allowlisted external URL, got ok=%v detail=%q", ok, detail)
	}
}

func TestFixtureCommitsIgnoreGlobalGitHooks(t *testing.T) {
	globalHooksDir := t.TempDir()
	hookScript := filepath.Join(globalHooksDir, "pre-commit")
	if err := os.WriteFile(hookScript, []byte("#!/bin/sh\necho 'rejected by global secret scanner' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write global pre-commit hook: %v", err)
	}
	tmplHooksDir := filepath.Join(t.TempDir(), "hooks")
	if err := os.MkdirAll(tmplHooksDir, 0o755); err != nil {
		t.Fatalf("mkdir template hooks: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmplHooksDir, "pre-commit"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write template pre-commit hook: %v", err)
	}

	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	cfgBody := "[core]\n\thooksPath = " + globalHooksDir + "\n[init]\n\ttemplateDir = " + filepath.Dir(tmplHooksDir) + "\n[commit]\n\tgpgsign = true\n"
	if err := os.WriteFile(globalCfg, []byte(cfgBody), 0o600); err != nil {
		t.Fatalf("write global gitconfig: %v", err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_TEMPLATE_DIR", filepath.Dir(tmplHooksDir))

	// All synthetic PII/secret fixture commits must still succeed hermetically.
	TestCheckPII_AllFiveInvariantsDetected(t)
}

func TestGateH2CPostTagVersionGuard(t *testing.T) {
	tmpRepo := t.TempDir()
	runGit := newHermeticGitRunner(t, tmpRepo)
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@agy-hq.local")

	_ = os.WriteFile(filepath.Join(tmpRepo, "README.md"), []byte("init\n"), 0o644)
	runGit("add", "README.md")
	runGit("commit", "-m", "initial release")

	// 1. Before any release tag exists -> passes
	if err := checkGitTagVersionAlignment(tmpRepo, "0.2.0"); err != nil {
		t.Fatalf("expected untagged repo to pass checkGitTagVersionAlignment, got: %v", err)
	}

	// 2. Tagging HEAD as v0.2.0 while Version == "0.2.0" -> passes
	runGit("tag", "v0.2.0")
	if err := checkGitTagVersionAlignment(tmpRepo, "0.2.0"); err != nil {
		t.Fatalf("expected clean v0.2.0 tag at HEAD to pass, got: %v", err)
	}

	// 3. Mismatched version on tagged HEAD -> fails
	if err := checkGitTagVersionAlignment(tmpRepo, "0.1.9"); err == nil || !strings.Contains(err.Error(), "HEAD carries release tag") {
		t.Fatalf("expected mismatched tag on HEAD to fail, got: %v", err)
	}

	// 4. Staging new post-tag changes while Version is still frozen at "0.2.0" -> fails during pre-commit
	_ = os.WriteFile(filepath.Join(tmpRepo, "README.md"), []byte("post-tag edit\n"), 0o644)
	runGit("add", "README.md")
	if err := checkGitTagVersionAlignment(tmpRepo, "0.2.0"); err == nil || !strings.Contains(err.Error(), "new changes are staged without bumping") {
		t.Fatalf("expected staged post-tag changes with unbumped 0.2.0 to fail, got: %v", err)
	}
	// Staging with bumped "0.2.1-dev" -> passes during pre-commit even while HEAD still carries v0.2.0!
	if err := checkGitTagVersionAlignment(tmpRepo, "0.2.1-dev"); err != nil {
		t.Fatalf("expected staged post-tag bump to 0.2.1-dev to pass, got: %v", err)
	}

	// 5. Once post-tag commit lands, frozen "0.2.0" MUST fail while "0.2.1-dev" and "0.3.0" pass!
	runGit("commit", "-m", "post-tag feature")
	if err := checkGitTagVersionAlignment(tmpRepo, "0.2.0"); err == nil || !strings.Contains(err.Error(), "matches already-released git tag v0.2.0") {
		t.Fatalf("expected post-tag commit with unbumped 0.2.0 to fail, got: %v", err)
	}
	if err := checkGitTagVersionAlignment(tmpRepo, "0.2.1-dev"); err != nil {
		t.Fatalf("expected post-tag 0.2.1-dev to pass, got: %v", err)
	}
	if err := checkGitTagVersionAlignment(tmpRepo, "0.3.0"); err != nil {
		t.Fatalf("expected next release candidate 0.3.0 before tagging to pass, got: %v", err)
	}
}

// TestCIWorkflowAndTestHygieneContracts mechanically prevents recurring CI failure regressions:
// 1) ci.yml must diff the full push/PR range (never single-commit HEAD~1 HEAD) and enforce HQ_REQUIRE_BROWSER_E2E.
// 2) macos.yml must preserve full -race + TestCUJ coverage without using the starved macos-latest alias.
// 3) cmd/hq/*_test.go must share sharedTestHQBinary(t) instead of running redundant per-test `go build`.
// 4) internal/rsi/*_test.go must never mix hardcoded time.Date(...) fixtures with live-clock Evaluate(...).
func TestCIWorkflowAndTestHygieneContracts(t *testing.T) {
	root := resolveRepoRoot(t)

	ciBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/ci.yml: %v", err)
	}
	ciText := string(ciBytes)
	if strings.Contains(ciText, "git diff --name-only HEAD~1 HEAD") {
		t.Fatalf("ci.yml regressed to single-commit HEAD~1 HEAD diff; multi-commit pushes/PRs can silently skip tests")
	}
	if !strings.Contains(ciText, "HQ_REQUIRE_BROWSER_E2E") {
		t.Fatalf("ci.yml must enforce HQ_REQUIRE_BROWSER_E2E so headless Chrome E2E cannot silently skip")
	}
	for _, required := range []string{"go test -race -count=1", `^TestCUJ`, "darwin/arm64"} {
		if !strings.Contains(ciText, required) {
			t.Fatalf("ci.yml missing required coverage token %q", required)
		}
	}

	macBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "macos.yml"))
	if err != nil {
		t.Fatalf("read .github/workflows/macos.yml: %v", err)
	}
	macText := string(macBytes)
	if strings.Contains(macText, "runs-on: macos-latest") {
		t.Fatalf("macos.yml regressed to runs-on: macos-latest (starved macos-26-arm64 pool); pin an explicit ARM64 pool such as macos-15")
	}
	if strings.Contains(macText, `cron: "0 `) {
		t.Fatalf("macos.yml schedule uses congested top-of-hour (:00) cron; pick a non-zero off-peak minute to avoid GitHub Actions cron thundering herd")
	}
	for _, required := range []string{"go test -race -count=1", `^TestCUJ`, "push:", "pull_request:", "schedule:"} {
		if !strings.Contains(macText, required) {
			t.Fatalf("macos.yml missing required coverage/trigger token %q", required)
		}
	}

	cmdTests, err := filepath.Glob(filepath.Join(root, "cmd", "hq", "*_test.go"))
	if err != nil {
		t.Fatalf("glob cmd/hq/*_test.go: %v", err)
	}
	for _, p := range cmdTests {
		if filepath.Base(p) == "test_binary_helper_test.go" {
			continue
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			t.Fatalf("read %s: %v", p, rErr)
		}
		if strings.Contains(string(raw), `exec.Command("go", "build"`) {
			t.Fatalf("%s spawns ad-hoc `go build`; use sharedTestHQBinary(t) to avoid redundant CI compilation", filepath.Base(p))
		}
	}

	rsiTests, err := filepath.Glob(filepath.Join(root, "internal", "rsi", "*_test.go"))
	if err != nil {
		t.Fatalf("glob internal/rsi/*_test.go: %v", err)
	}
	for _, p := range rsiTests {
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			t.Fatalf("read %s: %v", p, rErr)
		}
		txt := string(raw)
		if strings.Contains(txt, "time.Date(202") && strings.Contains(txt, "Evaluate(") {
			t.Fatalf("%s mixes hardcoded time.Date(...) with live-clock Evaluate(...); use EvaluateAt(..., now) or relative time.Now() to prevent calendar time-bombs", filepath.Base(p))
		}
	}

	webuiTests, err := filepath.Glob(filepath.Join(root, "internal", "webui", "*_test.go"))
	if err != nil {
		t.Fatalf("glob internal/webui/*_test.go: %v", err)
	}
	for _, p := range webuiTests {
		base := filepath.Base(p)
		if base == "pipeline_health_http_test.go" || base == "webui_test.go" {
			// pipeline_health_http_test.go injects fake clock watchPollNow; webui_test.go only uses time.Date in pure FormatQuietHours unit test.
			continue
		}
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			t.Fatalf("read %s: %v", p, rErr)
		}
		txt := string(raw)
		usesLiveHandler := strings.Contains(txt, "NewHandler(") || strings.Contains(txt, "loadState(") || strings.Contains(txt, "newConsoleMux(") || strings.Contains(txt, "handlePreparedStartTask(")
		if strings.Contains(txt, "time.Date(202") && usesLiveHandler {
			t.Fatalf("%s mixes hardcoded time.Date(...) with live-clock webui handler/loadState; seed relative to time.Now().UTC() so fixtures cannot expire after 72h", base)
		}
	}
}

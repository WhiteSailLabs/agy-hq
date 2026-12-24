package ci

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// RunPreCommit executes the fast (<150ms) staged PII scan, hooks.json parity check,
// and Go formatting / Markdown integrity checks on staged files.
func RunPreCommit(rootDir string) error {
	violations, err := CheckPII(rootDir, true)
	if err != nil {
		return err
	}
	if len(violations) > 0 {
		var lines []string
		for _, v := range violations {
			lines = append(lines, "  - "+v.String())
		}
		return fmt.Errorf("pre-commit PII & Vault boundary check failed (%d violation(s)):\n%s", len(violations), strings.Join(lines, "\n"))
	}

	// Verify single-source plugin hooks.json & bundle parity if .agents/ exists
	_, hasLegacyHooks := os.Stat(filepath.Join(rootDir, ".agents", "hooks.json"))
	_, hasPluginDir := os.Stat(filepath.Join(rootDir, ".agents", "plugins", "agy-hq"))
	if hasLegacyHooks == nil || hasPluginDir == nil {
		if ok, detail := checkGateH2HooksJSONParity(rootDir); !ok {
			return fmt.Errorf("pre-commit hook contract check failed: %s", detail)
		}
		if ok, detail := checkGateH2CGlobalPluginBundle(rootDir, false); !ok {
			return fmt.Errorf("pre-commit global plugin bundle check failed: %s", detail)
		}
	}

	// Check staged .go files with `gofmt -s` and staged .md files for Markdown/Docs integrity
	namesOut, sErr := gitOutput(rootDir, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
	if sErr == nil && strings.TrimSpace(namesOut) != "" {
		var stagedGo []string
		hasMd := false
		for _, f := range strings.Split(namesOut, "\n") {
			f = strings.TrimSpace(filepath.ToSlash(f))
			if f == "" {
				continue
			}
			if strings.HasSuffix(f, ".go") {
				stagedGo = append(stagedGo, f)
			}
			if strings.HasSuffix(strings.ToLower(f), ".md") {
				hasMd = true
			}
		}
		if len(stagedGo) > 0 {
			if ok, detail := CheckGoFormatting(rootDir, stagedGo...); !ok {
				return fmt.Errorf("pre-commit Go formatting check failed: %s", detail)
			}
		}
		if hasMd {
			if ok, detail := checkGateH4BMarkdownAndDocsIntegrity(rootDir); !ok {
				return fmt.Errorf("pre-commit Markdown & Docs integrity check failed: %s", detail)
			}
		}
	}
	return nil
}

// RunPrePush executes the full tracked-tree PII scan, harness contract gates (H1-H5-H),
// and (unless skipTests is true) `go vet ./...` and `go test ./...`.
func RunPrePush(rootDir string, skipTests bool) error {
	fmt.Println("==> [pre-push 1/3] Auditing tracked repository tree for PII & Vault boundary leaks...")
	violations, err := CheckPII(rootDir, false)
	if err != nil {
		return err
	}
	if len(violations) > 0 {
		var lines []string
		for _, v := range violations {
			lines = append(lines, "  - "+v.String())
		}
		return fmt.Errorf("pre-push PII & Vault boundary audit failed (%d violation(s)):\n%s", len(violations), strings.Join(lines, "\n"))
	}
	fmt.Println("    [PASS] Zero PII, Vault boundary, or credential leaks in tracked files")

	fmt.Println("==> [pre-push 2/3] Verifying Agent Skills, Hook Parity, Security Matrix & Routing Contracts...")
	results, allOK := CheckHarness(rootDir)
	for _, r := range results {
		status := "PASS"
		if !r.Passed {
			status = "FAIL"
		}
		fmt.Printf("    [%s] %-4s %-52s %s\n", status, r.Gate, r.Name, r.Detail)
	}
	if !allOK {
		return fmt.Errorf("pre-push agent harness contract check failed")
	}

	if skipTests || os.Getenv("HQ_SKIP_PRE_PUSH_TESTS") == "1" {
		fmt.Println("==> [pre-push 3/3] Skipping `go test ./...` (--skip-tests / HQ_SKIP_PRE_PUSH_TESTS=1)")
		return nil
	}

	fmt.Println("==> [pre-push 3/3] Running `go vet ./...`, cross-OS compile check, and full CI-parity test suite...")
	var baseEnv []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_") ||
			strings.HasPrefix(kv, "ANTIGRAVITY_") ||
			strings.HasPrefix(kv, "HQ_VAULT_DIR=") ||
			strings.HasPrefix(kv, "HQ_ROOT_DIR=") ||
			strings.HasPrefix(kv, "HQ_HOME_DIR=") ||
			strings.HasPrefix(kv, "HQ_GEMINI_DIR=") ||
			strings.HasPrefix(kv, "HQ_CONFIG_DIR=") ||
			strings.HasPrefix(kv, "HQ_APP_DATA_DIR=") ||
			strings.HasPrefix(kv, "HQ_BRAIN_DIR=") ||
			strings.HasPrefix(kv, "HQ_APPROVAL_EXEC_ID=") ||
			strings.HasPrefix(kv, "HQ_APPROVAL_EXEC_TOKEN=") ||
			strings.HasPrefix(kv, "HQ_FORCE_CAP_CHECK=") {
			continue
		}
		baseEnv = append(baseEnv, kv)
	}
	baseEnv = append(baseEnv, "HQ_IN_PRE_PUSH=1")
	if strings.TrimSpace(os.Getenv("HQ_REQUIRE_BROWSER_E2E")) != "0" && hasLocalChromeBinary() {
		baseEnv = append(baseEnv, "HQ_REQUIRE_BROWSER_E2E=1")
	}

	vetCmd := exec.Command("go", "vet", "./...")
	vetCmd.Dir = rootDir
	vetCmd.Env = baseEnv
	if out, err := vetCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go vet ./... failed: %v\n%s", err, strings.TrimSpace(string(out)))
	}

	// Cross-OS static compile parity check so darwin/linux build-tag regressions are caught locally before push.
	crossOS, crossArch := "darwin", "arm64"
	if runtime.GOOS == "darwin" {
		crossOS, crossArch = "linux", "amd64"
	}
	crossOut, tmpErr := os.CreateTemp("", "hq-cross-check-*")
	if tmpErr == nil {
		crossPath := crossOut.Name()
		_ = crossOut.Close()
		defer os.Remove(crossPath)
		crossCmd := exec.Command("go", "build", "-o", crossPath, "./cmd/hq")
		crossCmd.Dir = rootDir
		crossCmd.Env = append(append([]string(nil), baseEnv...), "CGO_ENABLED=0", "GOOS="+crossOS, "GOARCH="+crossArch)
		if out, err := crossCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("cross-OS build (%s/%s) failed: %v\n%s", crossOS, crossArch, err, strings.TrimSpace(string(out)))
		}
	}

	// Match GitHub Actions CI split: unit/concurrency packages under `-race -count=1` + CUJ E2E `-count=1`.
	listCmd := exec.Command("go", "list", "./cmd/...", "./internal/...")
	listCmd.Dir = rootDir
	listCmd.Env = baseEnv
	listOut, err := listCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("go list failed: %v\n%s", err, strings.TrimSpace(string(listOut)))
	}
	var unitPkgs []string
	hasE2E := false
	for _, pkg := range strings.Split(strings.TrimSpace(string(listOut)), "\n") {
		pkg = strings.TrimSpace(pkg)
		if pkg == "" {
			continue
		}
		if strings.HasSuffix(pkg, "/internal/e2e") {
			hasE2E = true
			continue
		}
		unitPkgs = append(unitPkgs, pkg)
	}

	unitArgs := []string{"test"}
	if strings.TrimSpace(os.Getenv("HQ_PRE_PUSH_NO_RACE")) != "1" {
		unitArgs = append(unitArgs, "-race")
	}
	unitArgs = append(unitArgs, "-count=1")
	unitArgs = append(unitArgs, unitPkgs...)
	unitCmd := exec.Command("go", unitArgs...)
	unitCmd.Dir = rootDir
	unitCmd.Env = baseEnv
	if out, err := unitCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("unit tests (%s) failed: %v\n%s", strings.Join(unitArgs[:min(3, len(unitArgs))], " "), err, strings.TrimSpace(string(out)))
	}

	if hasE2E {
		e2eCmd := exec.Command("go", "test", "-count=1", "./internal/e2e", "-run", "^TestCUJ")
		e2eCmd.Dir = rootDir
		e2eCmd.Env = baseEnv
		if out, err := e2eCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("CUJ E2E tests failed: %v\n%s", err, strings.TrimSpace(string(out)))
		}
	}
	fmt.Println("    [PASS] Cross-OS build, unit (-race), and CUJ E2E tests passed!")
	return nil
}

func hasLocalChromeBinary() bool {
	for _, cand := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"} {
		if p, err := exec.LookPath(cand); err == nil && p != "" {
			return true
		}
	}
	for _, abs := range []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	} {
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/plugin"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func runUpgradeCLI(rootDir, vaultDir string, args []string) {
	fs := flag.NewFlagSet("upgrade", flag.ExitOnError)
	noPull := fs.Bool("no-pull", false, "Skip git pull on root repository (offline/test mode)")
	_ = fs.Parse(args)

	if _, sErr := os.Stat(filepath.Join(rootDir, "cmd", "hq")); sErr != nil {
		fmt.Fprintf(os.Stderr, "hq upgrade: %s is not an agy-hq source checkout (cd into your agy-hq repository or set HQ_ROOT_DIR)\n", rootDir)
		os.Exit(1)
	}

	// 1. Pre-upgrade snapshot of uncommitted private Vault changes.
	if vault.SnapshotVault(vaultDir, "hq upgrade") {
		fmt.Println("==> [1/6] Committed pre-upgrade restore point in Vault .git")
	} else {
		fmt.Println("==> [1/6] Private Vault working tree clean (or no uncommitted changes)")
	}

	// 2. Pull upstream Layer 1 root repo (and optional private Vault remote if configured).
	if !*noPull {
		fmt.Println("==> [2/6] Pulling latest agy-hq upstream commits...")
		pullCmd := vault.SanitizedGitCommand(rootDir, "pull", "--ff-only")
		if out, err := pullCmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "hq upgrade: git pull --ff-only failed (%v):\n%s\n", err, strings.TrimSpace(string(out)))
			os.Exit(1)
		} else {
			fmt.Printf("    %s\n", strings.TrimSpace(string(out)))
		}
		if err := vault.SanitizedGitCommand(vaultDir, "remote", "get-url", "origin").Run(); err == nil {
			_ = vault.SanitizedGitCommand(vaultDir, "pull", "--rebase", "origin", "main").Run()
		}
	} else {
		fmt.Println("==> [2/6] Skipping git pull (--no-pull)")
	}

	// 3. Recompile into a staging binary next to targetBin so the active binary and daemon remain untouched
	// until the NEW binary passes preflight validation (also avoids ETXTBSY on Linux).
	targetBin := filepath.Join(rootDir, "bin", "hq")
	if exe, err := os.Executable(); err == nil && hostpaths.IsTempPath(exe) {
		targetBin = exe
	}
	_ = os.MkdirAll(filepath.Dir(targetBin), 0o755)
	stagedBin := fmt.Sprintf("%s.upgrade-%d.tmp", targetBin, os.Getpid())
	defer func() {
		_ = os.Remove(stagedBin)
	}()

	fmt.Printf("==> [3/6] Rebuilding hq microkernel (%s -> staging)...\n", targetBin)
	buildArgs := []string{"build"}
	if out, cErr := vault.SanitizedGitCommand(rootDir, "rev-parse", "--short=12", "HEAD").Output(); cErr == nil {
		if sha := strings.TrimSpace(string(out)); sha != "" {
			buildArgs = append(buildArgs, "-ldflags", "-X github.com/zjshen14/agy-hq/internal/version.GitCommit="+sha)
		}
	}
	buildArgs = append(buildArgs, "-o", stagedBin, "./cmd/hq")
	buildCmd := exec.Command("go", buildArgs...)
	buildCmd.Dir = rootDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "hq upgrade: go build failed (%v):\n%s\n", err, string(out))
		os.Exit(1)
	}

	// 4. Run preflight with the NEW staged binary before swapping or restarting anything.
	fmt.Println("==> [4/6] Running preflight with newly built binary...")
	preflightCmd := exec.Command(stagedBin, "doctor", "--preflight")
	preflightCmd.Dir = rootDir
	preflightCmd.Env = append(os.Environ(), "HQ_ROOT_DIR="+rootDir, "HQ_VAULT_DIR="+vaultDir)
	if out, err := preflightCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "hq upgrade: preflight failed with new binary (aborted before swap/restart):\n%s\n", strings.TrimSpace(string(out)))
		os.Exit(1)
	} else {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line != "" {
				fmt.Printf("    %s\n", line)
			}
		}
	}

	// 5. Atomically swap binary, run Vault schema migration, sync global plugin/sidecar (fail loudly on error),
	// and ONLY THEN restart the daemon so it boots on the migrated state and synced plugin.
	if err := os.Rename(stagedBin, targetBin); err != nil {
		fmt.Fprintf(os.Stderr, "hq upgrade: atomic binary swap failed (%v)\n", err)
		os.Exit(1)
	}

	fmt.Println("==> [5/6] Migrating Vault, syncing plugin, and restarting daemon...")
	migCmd := exec.Command(targetBin, "migrate")
	migCmd.Dir = rootDir
	migCmd.Env = append(os.Environ(), "HQ_ROOT_DIR="+rootDir, "HQ_VAULT_DIR="+vaultDir)
	if out, err := migCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "hq upgrade: migrate failed (%v):\n%s\n", err, string(out))
		os.Exit(1)
	} else {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line != "" {
				fmt.Printf("    %s\n", line)
			}
		}
	}

	if !hostpaths.IsTempPath(targetBin) {
		if st, sErr := plugin.Status(vaultDir, rootDir); sErr == nil && st != nil && (st.GlobalPluginInstalled || st.SharedPluginInstalled || st.GlobalBinaryInstalled) {
			syncArgs := []string{"plugin", "install", "--vault-dir=" + vaultDir}
			if cfg, cErr := vault.LoadGlobalConfig(); cErr == nil && cfg != nil {
				if cfg.PluginScope == plugin.ScopeGlobal && st.GlobalPluginInstalled {
					syncArgs = append(syncArgs, "--global")
				} else if cfg.ConsoleSidecarInstalled {
					syncArgs = append(syncArgs, "--console-sidecar")
				}
			}
			syncCmd := exec.Command(targetBin, syncArgs...)
			syncCmd.Dir = rootDir
			syncCmd.Env = append(os.Environ(), "HQ_ROOT_DIR="+rootDir, "HQ_VAULT_DIR="+vaultDir)
			out, syncErr := syncCmd.CombinedOutput()
			if syncErr != nil {
				fmt.Fprintf(os.Stderr, "hq upgrade: plugin sync failed (%v):\n%s\n", syncErr, strings.TrimSpace(string(out)))
				os.Exit(1)
			}
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if line != "" {
					fmt.Printf("    %s\n", line)
				}
			}
		}

		restartUpgradeDaemon()
	}

	// 6. Run full health verification with the NEW binary and fail loudly if any check returns FAIL.
	fmt.Println("==> [6/6] Verifying system health with new binary (hq doctor --strict)...")
	docCmd := exec.Command(targetBin, "doctor", "--strict")
	docCmd.Dir = rootDir
	docCmd.Env = append(os.Environ(), "HQ_ROOT_DIR="+rootDir, "HQ_VAULT_DIR="+vaultDir)
	out, docErr := docCmd.CombinedOutput()
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			fmt.Printf("    %s\n", line)
		}
	}
	if docErr != nil {
		fmt.Fprintf(os.Stderr, "hq upgrade: post-upgrade doctor reported FAIL (%v)\n", docErr)
		os.Exit(1)
	}
}

func restartUpgradeDaemon() {
	switch runtime.GOOS {
	case "linux":
		if os.Getenv("HQ_SKIP_SYSTEMCTL") != "1" {
			if ctl, lErr := exec.LookPath("systemctl"); lErr == nil {
				if out, rErr := exec.Command(ctl, "--user", "try-restart", "agy-hq.service").CombinedOutput(); rErr != nil {
					fmt.Printf("    [WARN] systemctl --user try-restart agy-hq.service failed: %v (%s)\n", rErr, strings.TrimSpace(string(out)))
				} else if activeOut, aErr := exec.Command(ctl, "--user", "is-active", "agy-hq.service").Output(); aErr == nil && strings.TrimSpace(string(activeOut)) == "active" {
					fmt.Println("    Restarted agy-hq.service (systemd user daemon)")
				}
			}
		}
	case "darwin":
		if os.Getenv("HQ_SKIP_LAUNCHCTL") != "1" {
			if ctl, lErr := exec.LookPath("launchctl"); lErr == nil {
				target := fmt.Sprintf("gui/%d/com.antigravity.agy-hq", os.Getuid())
				if out, rErr := exec.Command(ctl, "kickstart", "-k", target).CombinedOutput(); rErr == nil {
					fmt.Println("    Restarted com.antigravity.agy-hq (launchd user daemon)")
				} else if strings.TrimSpace(string(out)) != "" && !strings.Contains(strings.ToLower(string(out)), "could not find service") {
					fmt.Printf("    [WARN] launchctl kickstart failed: %v (%s)\n", rErr, strings.TrimSpace(string(out)))
				}
			}
		}
	}
}

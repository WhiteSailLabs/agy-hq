package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateV15ToV16ResearchRPCSpool(t *testing.T) {
	vaultDir := initTestGitVault(t)
	memDir := filepath.Join(vaultDir, "memory")
	if err := os.MkdirAll(memDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(memDir, "schema_version.json"), []byte(`{"version":15,"appliedMigrations":["v15_live_radar_and_prep_dirs"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Pre-v16 .gitignore without private/research_rpc/.
	if err := os.WriteFile(filepath.Join(vaultDir, ".gitignore"), []byte("private/watch_stage/\nprivate/runtime/\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := Migrate(vaultDir, "")
	if err != nil {
		t.Fatalf("Migrate v15->v16 failed: %v", err)
	}
	if rep.PreviousVersion != 15 || rep.CurrentVersion != CurrentSchemaVersion || CurrentSchemaVersion != 16 {
		t.Fatalf("unexpected versions: prev=%d cur=%d const=%d", rep.PreviousVersion, rep.CurrentVersion, CurrentSchemaVersion)
	}

	rpcRoot := filepath.Join(vaultDir, "private", "research_rpc")
	for _, sub := range []string{"req", "inflight", "resp"} {
		dirPath := filepath.Join(rpcRoot, sub)
		info, sErr := os.Stat(dirPath)
		if sErr != nil || !info.IsDir() {
			t.Fatalf("expected %s dir created: err=%v", dirPath, sErr)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Errorf("expected %s perm 0700, got %04o", dirPath, perm)
		}
	}

	rpcIgnorePath := filepath.Join(rpcRoot, ".gitignore")
	rpcIgnoreInfo, err := os.Stat(rpcIgnorePath)
	if err != nil {
		t.Fatalf("expected private/research_rpc/.gitignore: %v", err)
	}
	if perm := rpcIgnoreInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("expected private/research_rpc/.gitignore perm 0600, got %04o", perm)
	}
	rpcIgnoreBytes, _ := os.ReadFile(rpcIgnorePath)
	if string(rpcIgnoreBytes) != "*\n" {
		t.Fatalf("expected private/research_rpc/.gitignore='*\\n', got %q", string(rpcIgnoreBytes))
	}

	rootIgnore, err := os.ReadFile(filepath.Join(vaultDir, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rootIgnore), "private/research_rpc/") {
		t.Fatalf("expected private/research_rpc/ merged into <vault>/.gitignore, got:\n%s", string(rootIgnore))
	}

	// Re-running Migrate must be idempotent and not duplicate private/research_rpc/.
	if _, err := Migrate(vaultDir, ""); err != nil {
		t.Fatalf("second Migrate failed: %v", err)
	}
	rootIgnore2, _ := os.ReadFile(filepath.Join(vaultDir, ".gitignore"))
	if cnt := strings.Count(string(rootIgnore2), "private/research_rpc/"); cnt != 1 {
		t.Fatalf("expected private/research_rpc/ exactly once in .gitignore, got %d:\n%s", cnt, string(rootIgnore2))
	}

	// Verify git ignores files dropped inside private/research_rpc/req/.
	if err := os.WriteFile(filepath.Join(rpcRoot, "req", "req-1.json"), []byte(`{"req_id":"req-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	statusOut, err := SanitizedGitCommand(vaultDir, "status", "--porcelain", "--", "private/research_rpc").Output()
	if err != nil {
		t.Fatalf("git status failed: %v", err)
	}
	if strings.TrimSpace(string(statusOut)) != "" {
		t.Fatalf("expected private/research_rpc/ to be ignored by git, got status: %s", string(statusOut))
	}
}

func TestFreshInitStampsSchemaV16AndScaffoldsResearchRPC(t *testing.T) {
	vaultDir := filepath.Join(t.TempDir(), "fresh-vault")
	if _, err := Init(vaultDir, ""); err != nil {
		t.Fatalf("Init fresh vault failed: %v", err)
	}

	// 1. Fresh Init stamps memory/schema_version.json directly to CurrentSchemaVersion (16).
	st := LoadSchemaState(vaultDir)
	if st.Version != CurrentSchemaVersion || CurrentSchemaVersion != 16 {
		t.Fatalf("expected fresh Init schema_version=%d (16), got %+v", CurrentSchemaVersion, st)
	}

	// 2. private/research_rpc/{req,inflight,resp} exist with mode 0700.
	rpcRoot := filepath.Join(vaultDir, "private", "research_rpc")
	for _, sub := range []string{"req", "inflight", "resp"} {
		dirPath := filepath.Join(rpcRoot, sub)
		info, err := os.Stat(dirPath)
		if err != nil || !info.IsDir() {
			t.Fatalf("expected %s dir created by Init: err=%v", dirPath, err)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Errorf("expected %s perm 0700, got %04o", dirPath, perm)
		}
	}

	// 3. private/research_rpc/.gitignore exists with "*\n" and mode 0600.
	rpcIgnorePath := filepath.Join(rpcRoot, ".gitignore")
	info, err := os.Stat(rpcIgnorePath)
	if err != nil {
		t.Fatalf("expected %s created by Init: %v", rpcIgnorePath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("expected %s perm 0600, got %04o", rpcIgnorePath, perm)
	}
	raw, err := os.ReadFile(rpcIgnorePath)
	if err != nil || string(raw) != "*\n" {
		t.Fatalf("expected private/research_rpc/.gitignore='*\\n', got %q (err=%v)", string(raw), err)
	}

	// 4. Vault git repo starts clean and ignores envelopes dropped into private/research_rpc/req/.
	if err := os.WriteFile(filepath.Join(rpcRoot, "req", "req-fresh.json"), []byte(`{"req_id":"req-fresh"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	statusOut, err := SanitizedGitCommand(vaultDir, "status", "--porcelain").Output()
	if err != nil {
		t.Fatalf("git status failed: %v", err)
	}
	if strings.TrimSpace(string(statusOut)) != "" {
		t.Fatalf("expected clean git status after Init + ignored research_rpc envelope, got:\n%s", string(statusOut))
	}

	// 5. Re-running Init on an existing older schema_version.json must NOT overwrite it.
	if err := os.WriteFile(schemaFilePath(vaultDir), []byte(`{"version":15,"appliedMigrations":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(vaultDir, ""); err != nil {
		t.Fatalf("second Init failed: %v", err)
	}
	if got := LoadSchemaState(vaultDir).Version; got != 15 {
		t.Fatalf("expected re-running Init not to overwrite existing schema_version.json (15), got %d", got)
	}
}

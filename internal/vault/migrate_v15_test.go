package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPhase2BMigrateV14ToV15(t *testing.T) {
	vaultDir := t.TempDir()
	memDir := filepath.Join(vaultDir, "memory")
	if err := os.MkdirAll(memDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(memDir, "schema_version.json"), []byte(`{"version":14,"appliedMigrations":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Migrate(vaultDir, "")
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if rep.PreviousVersion != 14 || rep.CurrentVersion != CurrentSchemaVersion {
		t.Fatalf("unexpected versions: prev=%d cur=%d (want %d)", rep.PreviousVersion, rep.CurrentVersion, CurrentSchemaVersion)
	}
	for _, rel := range []string{
		filepath.Join("memory", "radar"),
		filepath.Join("memory", "outbox", "briefs"),
		filepath.Join("memory", "rules"),
		filepath.Join("private", "watch_stage", "bundles"),
		filepath.Join("private", "watch_stage", "snapshots"),
		filepath.Join("private", "runtime", "internal_gates"),
	} {
		if info, sErr := os.Stat(filepath.Join(vaultDir, rel)); sErr != nil || !info.IsDir() {
			t.Errorf("expected dir %s created: err=%v", rel, sErr)
		}
	}
	expPath := filepath.Join(vaultDir, "memory", "rules", "explicit.md")
	if _, err := os.Stat(expPath); err != nil {
		t.Fatalf("expected explicit.md seeded: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "rules", "learned.md")); err != nil {
		t.Fatalf("expected learned.md seeded: %v", err)
	}
	// Re-running Migrate must not overwrite custom explicit.md.
	custom := "# custom\nFocus on: latency\n"
	if err := os.WriteFile(expPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Migrate(vaultDir, ""); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	got, _ := os.ReadFile(expPath)
	if string(got) != custom {
		t.Fatalf("Migrate overwrote explicit.md: got %q", string(got))
	}
}

package webui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/living"
)

func TestConsoleSyncRemovesRetiredStaticArtifactsAndKeepsUserSpaces(t *testing.T) {
	vaultDir := t.TempDir()
	artDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := kernel.SetFrontDesk(vaultDir, "fd-retire-test", artDir); err != nil {
		t.Fatal(err)
	}

	// Seed legacy retired static console files.
	legacyFiles := []string{
		filepath.Join(vaultDir, "CONSOLE.md"),
		filepath.Join(living.SpaceDir(vaultDir, ConsoleLivingSpaceSlug), "index.html"),
		filepath.Join(artDir, "hq_console.md"),
		filepath.Join(artDir, "hq_console.md.metadata.json"),
		filepath.Join(artDir, "hq_console_live.html"),
		filepath.Join(artDir, "hq_console_live.html.metadata.json"),
	}
	for _, p := range legacyFiles {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("legacy"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Seed a custom user Living Space and build it.
	now := time.Now().UTC()
	if _, err := living.Save(vaultDir, living.SpaceDoc{Slug: "trip-demo", Title: living.Text("Trip Demo")}, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := living.Build(vaultDir, "trip-demo"); err != nil {
		t.Fatal(err)
	}

	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
	for _, p := range legacyFiles {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected retired static file %s removed, err=%v", p, err)
		}
	}
	userSpaceArt := filepath.Join(artDir, "space_trip-demo.html")
	if _, err := os.Stat(userSpaceArt); err != nil {
		t.Fatalf("expected custom user Living Space artifact %s preserved/synced: %v", userSpaceArt, err)
	}
}

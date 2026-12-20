package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBackgroundReadOnlySearchLayersAndSymlinkSkipping(t *testing.T) {
	want := []string{"facts", "topics", "entities", "notes"}
	if !reflect.DeepEqual(BackgroundReadOnlySearchLayers, want) {
		t.Fatalf("BackgroundReadOnlySearchLayers = %v, want %v", BackgroundReadOnlySearchLayers, want)
	}

	vaultDir := t.TempDir()
	for _, rel := range []string{
		filepath.Join("memory", "topics"),
		filepath.Join("memory", "entities"),
		filepath.Join("memory", "progress"),
		filepath.Join("memory", "journal", "2026-12-10"),
		"notes",
		"private",
	} {
		if err := os.MkdirAll(filepath.Join(vaultDir, rel), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Seed matching content across all layers + a private secret file.
	if err := os.WriteFile(filepath.Join(vaultDir, "notes", "plan.md"), []byte("# Plan\nquasar-token-alpha in notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "topics", "topic.md"), []byte("# Topic\nquasar-token-alpha in topics\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "progress", "task.md"), []byte("# Progress\nquasar-token-alpha in progress\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jRec, _ := json.Marshal(JournalRecord{
		Timestamp:       "2026-12-10T10:00:00Z",
		ConversationID:  "conv-j1",
		ExecutionNum:    1,
		UserPrompt:      "quasar-token-alpha in journal",
		ResponseSummary: "journal secret",
	})
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "journal", "2026-12-10", "conv-j1-1.json"), jRec, 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant symlinks inside notes/ pointing to private secret file and private dir.
	privSecret := filepath.Join(vaultDir, "private", "secret.md")
	if err := os.WriteFile(privSecret, []byte("# Private\nquasar-token-alpha PRIVATE_LEAK_SENTINEL\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(privSecret, filepath.Join(vaultDir, "notes", "sym-file.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(vaultDir, "private"), filepath.Join(vaultDir, "notes", "sym-dir")); err != nil {
		t.Fatal(err)
	}
	// Replace entities dir with a symlink to private/ to test symlinked root skipping.
	entitiesDir := filepath.Join(vaultDir, "memory", "entities")
	if err := os.RemoveAll(entitiesDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(vaultDir, "private"), entitiesDir); err != nil {
		t.Fatal(err)
	}

	results, err := SearchMemory(vaultDir, SearchOptions{
		Query:  "quasar-token-alpha",
		Layers: BackgroundReadOnlySearchLayers,
		Limit:  20,
	})
	if err != nil {
		t.Fatalf("SearchMemory failed: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected exactly 2 results (notes + topics), got %d: %+v", len(results), results)
	}
	for _, r := range results {
		if r.Layer == "journal" || r.Layer == "progress" || r.Layer == "entities" {
			t.Fatalf("unexpected result from excluded/symlinked layer %q: %+v", r.Layer, r)
		}
		if r.Snippet == "" || r.RelPath == "notes/sym-file.md" {
			t.Fatalf("unexpected symlink result: %+v", r)
		}
	}
}

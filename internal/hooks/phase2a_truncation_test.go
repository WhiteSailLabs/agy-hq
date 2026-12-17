package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPhase2ASessionStartTruncationBanner(t *testing.T) {
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")
	vaultDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vaultDir, "USER.md"), []byte("u"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "MEMORY.md"), []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(vaultDir, "memory", "watcher", "state.json")
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		t.Fatal(err)
	}
	banner := "[TRUNCATED: showing 50 of 50+ items on gmail:work (max_pages reached)]"
	rawState, _ := json.Marshal(map[string]interface{}{
		"schema_version": 1,
		"accounts": map[string]interface{}{
			"gmail:work": map[string]interface{}{
				"connector":        "gmail",
				"account":          "work",
				"truncated":        true,
				"truncated_banner": banner,
			},
		},
	})
	if err := store.WriteAtomic(stateFile, rawState, 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := HandleSessionStart(strings.NewReader(`{"conversationId":"conv-clean-2a"}`), &out, vaultDir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), banner) {
		t.Fatalf("expected truncation banner in clean SessionStart, got: %s", out.String())
	}

	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{ConvID: "conv-tainted-2a", Source: "watcher:gmail"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := HandleSessionStart(strings.NewReader(`{"conversationId":"conv-tainted-2a"}`), &out, vaultDir); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Watcher Truncation Warnings") {
		t.Fatalf("expected truncation banner omitted in tainted SessionStart")
	}
}

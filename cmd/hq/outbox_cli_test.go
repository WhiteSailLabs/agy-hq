package main

import (
	"os"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestOutboxAddSummaryStdin(t *testing.T) {
	vaultDir := t.TempDir()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	payload := "Save $1,234.56 with \"$25 bonus\" — no shell expansion"
	if _, err := w.WriteString(payload); err != nil {
		t.Fatalf("write pipe: %v", err)
	}
	_ = w.Close()

	origStdin := os.Stdin
	os.Stdin = r
	defer func() {
		os.Stdin = origStdin
		_ = r.Close()
	}()

	runOutboxCLI(vaultDir, []string{
		"add",
		"--tier=silent_ledger",
		"--skill=inbox-triage",
		"--title=Promo $25",
		"--summary-stdin",
	})

	items, err := outbox.LoadAll(vaultDir)
	if err != nil {
		t.Fatalf("outbox.LoadAll: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 outbox item, got %d", len(items))
	}
	if !strings.Contains(items[0].Summary, "$1,234.56") || !strings.Contains(items[0].Summary, `"$25 bonus"`) {
		t.Fatalf("expected verbatim stdin summary preserved, got %q", items[0].Summary)
	}
}

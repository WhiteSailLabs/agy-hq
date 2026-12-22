package hooks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPreToolCompleteCallerTrustGuards(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}

	const (
		autoConv    = "00000000-0000-4000-8000-00000000046a"
		subConv     = "00000000-0000-4000-8000-00000000046b"
		taintedConv = "00000000-0000-4000-8000-00000000046c"
		taskConv    = "00000000-0000-4000-8000-00000000046d"
		fdConv      = "00000000-0000-4000-8000-00000000046e"
	)
	nowISO := time.Now().UTC().Format(time.RFC3339)

	for _, tk := range []kernel.ActiveTask{
		{TaskSlug: "auto-worker", Title: "[Auto] worker", Kind: "auto", ConversationID: autoConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "subagent-helper", Title: "[Subagent:core] Helper", Kind: "subagent", ParentConversationID: taskConv, ConversationID: subConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "reader-item", Title: "[Task:prepared] Review item", Kind: "task", ConversationID: taintedConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "interactive-work", Title: "[Task:core] Interactive work", Kind: "task", ConversationID: taskConv, Status: "active", LastUpdatedAt: nowISO},
	} {
		if err := kernel.RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}
	if err := kernel.SetFrontDesk(vaultDir, fdConv, ""); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    taintedConv,
		Source:    "watcher_read",
		Connector: "mail",
		ItemKeys:  []string{"th-1"},
		TaintedAt: nowISO,
	}); err != nil {
		t.Fatalf("taint.Mark: %v", err)
	}

	runCmd := func(convID, cmdLine string) map[string]interface{} {
		t.Helper()
		raw, _ := json.Marshal(map[string]interface{}{
			"conversationId": convID,
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": cmdLine},
			},
		})
		return runPreToolRaw(t, vaultDir, raw)
	}

	blockedCmds := []string{
		"hq complete interactive-work",
		`./bin/hq complete interactive-work --summary="done"`,
		"hq --vault=/tmp/v complete interactive-work",
		"hq 'complete' interactive-work && echo ok",
		"echo ok && hq complete interactive-work",
		"go run ./cmd/hq complete interactive-work",
		"go run -v ./cmd/hq complete interactive-work",
		"env FOO=1 hq complete interactive-work",
		"hq exec-sandboxed -- hq complete interactive-work",
		"hq exec-sandboxed -- go run -v ./cmd/hq complete interactive-work",
	}
	for _, caller := range []struct {
		name   string
		convID string
	}{
		{name: "auto", convID: autoConv},
		{name: "subagent", convID: subConv},
		{name: "tainted", convID: taintedConv},
	} {
		for _, cmd := range blockedCmds {
			resp := runCmd(caller.convID, cmd)
			if resp["decision"] != "deny" {
				t.Fatalf("expected deny for %s running %q, got: %v", caller.name, cmd, resp)
			}
			if reason, _ := resp["reason"].(string); !strings.Contains(reason, "hq complete") {
				// Tainted / [Auto] strict allowlists may deny earlier with profile policy; either way decision must be deny.
				if reason == "" {
					t.Fatalf("expected non-empty deny reason for %s running %q", caller.name, cmd)
				}
			}
		}
	}

	// Untainted interactive task and Front Desk MUST remain allowed to invoke `hq complete`.
	for _, caller := range []struct {
		name   string
		convID string
	}{
		{name: "interactive_task", convID: taskConv},
		{name: "front_desk", convID: fdConv},
	} {
		resp := runCmd(caller.convID, `hq complete interactive-work --summary="owner confirmed"`)
		if resp["decision"] == "deny" {
			t.Fatalf("expected %s to be allowed to run hq complete, got deny: %v", caller.name, resp)
		}
	}

	// Non-matching subcommands and prose containing `hq complete` MUST NOT false-positive for subagents.
	for _, benign := range []string{
		"hq status",
		`hq goals complete q4-launch`,
		`hq memory add-fact --topic="core" --statement="owner ran hq complete interactive-work"`,
	} {
		resp := runCmd(subConv, benign)
		if resp["decision"] == "deny" {
			if reason, _ := resp["reason"].(string); strings.Contains(reason, "Task Lifecycle policy") {
				t.Fatalf("unexpected Task Lifecycle policy false positive for subagent running %q: %v", benign, resp)
			}
		}
	}
}

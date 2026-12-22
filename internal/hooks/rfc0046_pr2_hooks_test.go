package hooks

import (
	"bytes"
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

func TestPreToolArchiveCallerTrustGuards(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}

	const (
		autoConv    = "00000000-0000-4000-8000-00000000047a"
		subConv     = "00000000-0000-4000-8000-00000000047b"
		taintedConv = "00000000-0000-4000-8000-00000000047c"
		taskConv    = "00000000-0000-4000-8000-00000000047d"
		fdConv      = "00000000-0000-4000-8000-00000000047e"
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
		"hq archive interactive-work",
		"./bin/hq archive interactive-work --no-sidebar",
		"hq --vault=/tmp/v archive interactive-work",
		"hq 'archive' interactive-work && echo ok",
		"go run -v ./cmd/hq archive interactive-work",
		"env FOO=1 hq archive interactive-work",
		"hq exec-sandboxed -- hq archive interactive-work",
		"hq exec-sandboxed -- go run -v ./cmd/hq archive interactive-work",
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
		}
	}

	// Untainted interactive task & Front Desk remain allowed.
	for _, caller := range []struct {
		name   string
		convID string
	}{
		{name: "interactive_task", convID: taskConv},
		{name: "front_desk", convID: fdConv},
	} {
		resp := runCmd(caller.convID, "hq archive interactive-work --no-sidebar")
		if resp["decision"] == "deny" {
			t.Fatalf("expected %s allowed to run hq archive, got deny: %v", caller.name, resp)
		}
	}

	// Benign subcommands containing "archive" must not false-positive in Task Lifecycle policy.
	for _, benign := range []string{
		"hq status",
		`hq memory add-fact --topic="core" --statement="owner ran hq archive interactive-work"`,
	} {
		if isBlockedArchiveShell(benign) {
			t.Fatalf("isBlockedArchiveShell false positive on %q", benign)
		}
		resp := runCmd(subConv, benign)
		if resp["decision"] == "deny" {
			if reason, _ := resp["reason"].(string); strings.Contains(reason, "Task Lifecycle policy") {
				t.Fatalf("unexpected Task Lifecycle policy false positive for subagent running %q: %v", benign, resp)
			}
		}
	}
}

func TestStopHookReactivatesCompletedTaskOnlyAfterCompletedAt(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}
	const convID = "55555555-5555-4555-8555-555555555501"
	compTime := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)

	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:        "reactivate-me",
		Title:           "[Task:core] Reactivate test",
		Kind:            "task",
		ConversationID:  convID,
		Status:          "completed",
		TurnCount:       2,
		CreatedAt:       compTime.Add(-1 * time.Hour).Format(time.RFC3339),
		LastUpdatedAt:   compTime.Format(time.RFC3339),
		CompletedAt:     compTime.Format(time.RFC3339),
		SidebarArchived: true,
	}); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}

	tpPath := filepath.Join(t.TempDir(), "transcript.jsonl")
	appendTranscriptStep := func(idx int, stepTime time.Time, userText string) {
		t.Helper()
		line, _ := json.Marshal(map[string]interface{}{
			"step_index": idx,
			"type":       "USER_INPUT",
			"status":     "DONE",
			"created_at": stepTime.UTC().Format(time.RFC3339),
			"content":    userText,
		})
		f, err := os.OpenFile(tpPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatalf("open transcript: %v", err)
		}
		defer f.Close()
		if _, err := f.Write(append(line, '\n')); err != nil {
			t.Fatalf("write transcript: %v", err)
		}
	}

	runStop := func(userInput string) {
		t.Helper()
		payload := map[string]interface{}{
			"conversationId": convID,
			"transcriptPath": tpPath,
			"lastUserInput":  userInput,
			"lastReplyText":  "Handled.",
		}
		raw, _ := json.Marshal(payload)
		var out bytes.Buffer
		if err := HandleStop(bytes.NewReader(raw), &out, vaultDir); err != nil {
			t.Fatalf("HandleStop: %v", err)
		}
		if !strings.Contains(out.String(), `"stop"`) {
			t.Fatalf("unexpected HandleStop output: %s", out.String())
		}
	}

	// 1. Same turn that ran `hq complete` mid-turn (CurrentTurnStartedAt < CompletedAt) MUST NOT self-reactivate!
	appendTranscriptStep(0, compTime.Add(-2*time.Minute), "Mark this complete")
	runStop("Mark this complete")
	tasks1, _ := kernel.ListTasks(vaultDir)
	if tasks1[0].Status != "completed" || !tasks1[0].SidebarArchived {
		t.Fatalf("expected task to remain completed+SidebarArchived on mid-turn stop, got %+v", tasks1[0])
	}
	if kernel.HasQueuedSidebarUnarchive(vaultDir, convID) {
		t.Fatalf("must not enqueue sidebar unarchive when task did not reactivate")
	}

	// 2. Follow-up user turn starting strictly AFTER CompletedAt MUST reactivate AND enqueue DesiredArchived=false!
	appendTranscriptStep(1, compTime.Add(5*time.Minute), "One more follow-up check please")
	runStop("One more follow-up check please")
	tasks2, _ := kernel.ListTasks(vaultDir)
	if tasks2[0].Status != "active" || tasks2[0].CompletedAt != "" || tasks2[0].SidebarArchived {
		t.Fatalf("expected task reactivated to active with cleared CompletedAt/SidebarArchived, got %+v", tasks2[0])
	}
	if !kernel.HasQueuedSidebarUnarchive(vaultDir, convID) {
		t.Fatalf("expected HasQueuedSidebarUnarchive=true after reactivating a SidebarArchived task")
	}
}

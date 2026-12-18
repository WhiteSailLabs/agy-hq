package kernel

import (
	"reflect"
	"testing"

	"github.com/zjshen14/agy-hq/internal/workspace"
)

func TestRegisterTaskReaderForSetOnceAndPreservesFields(t *testing.T) {
	vaultDir := t.TempDir()
	orig := ActiveTask{
		TaskSlug:                  "prepared-reader-1",
		Title:                     "[Task:prepared] Review item-1",
		Kind:                      "task",
		Scope:                     "prepared",
		Tier:                      "standard",
		Model:                     "test-model",
		ParentConversationID:      "parent-conv-1",
		WorktreeDir:               "/tmp/wt-1",
		WorktreeDirs:              []string{"/tmp/wt-2"},
		RepoRoot:                  "/tmp/repo",
		ConversationID:            "conv-reader-1",
		SupersededConversationIDs: []string{"conv-old-1"},
		TurnCount:                 3,
		Pinned:                    true,
		CreatedAt:                 "2026-12-18T00:00:00Z",
		LastUpdatedAt:             "2026-12-18T01:00:00Z",
		CompletedAt:               "2026-12-18T02:00:00Z",
		ArchivedAt:                "2026-12-18T03:00:00Z",
		FencedAt:                  "2026-12-18T04:00:00Z",
		FenceReason:               "manual",
		SidebarArchived:           true,
		SidebarSyncedAt:           "2026-12-18T05:00:00Z",
		EventIDs:                  []string{"ev-1"},
		LastSummary:               "kept summary",
		Status:                    "completed",
		Workspaces:                []workspace.Binding{{Key: "prov/ws-1"}},
		ReaderFor:                 "thread:mail:0123456789abcdef01234567",
	}
	if err := RegisterTask(vaultDir, orig); err != nil {
		t.Fatal(err)
	}
	// Re-register with minimal slug-only stub and a conflicting ReaderFor attempt.
	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:  orig.TaskSlug,
		ReaderFor: "thread:mail:ffffffffffffffffffffffff",
	}); err != nil {
		t.Fatal(err)
	}
	tasks, err := ListTasks(vaultDir)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("expected 1 task, got %d err=%v", len(tasks), err)
	}
	got := tasks[0]
	if got.ReaderFor != orig.ReaderFor {
		t.Fatalf("expected set-once ReaderFor=%q, got %q", orig.ReaderFor, got.ReaderFor)
	}
	// Reflection guard: any new persisted ActiveTask field must be explicitly accounted for in RegisterTask.
	// Ephemeral and LastUpdatedAt are intentionally omitted (RegisterTask resets LastUpdatedAt to incoming when empty).
	exempt := map[string]bool{
		"Ephemeral":     true,
		"LastUpdatedAt": true,
	}
	rvOrig := reflect.ValueOf(orig)
	rvGot := reflect.ValueOf(got)
	rt := rvOrig.Type()
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if !f.IsExported() || exempt[f.Name] {
			continue
		}
		if !reflect.DeepEqual(rvOrig.Field(i).Interface(), rvGot.Field(i).Interface()) {
			t.Errorf("RegisterTask dropped or mutated persisted field %s: want %#v, got %#v", f.Name, rvOrig.Field(i).Interface(), rvGot.Field(i).Interface())
		}
	}
}

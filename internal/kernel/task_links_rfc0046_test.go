package kernel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRFC0046CardTaskLinkSchemaMigrationAndZeroProse(t *testing.T) {
	vaultDir := t.TempDir()
	memDir := filepath.Join(vaultDir, "memory")
	if err := os.MkdirAll(memDir, 0o700); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}

	// Write legacy SchemaVersion=1 task_links.json.
	v1Raw := `{
  "schemaVersion": 1,
  "pins": {"thread:mail:abc123": {"taskSlug": "fix-legacy", "at": "2026-12-22T09:00:00Z"}},
  "suppress": {},
  "ledger": [],
  "readerSeen": {}
}
`
	if err := os.WriteFile(filepath.Join(memDir, "task_links.json"), []byte(v1Raw), 0o600); err != nil {
		t.Fatalf("write v1 task_links: %v", err)
	}

	tl, err := LoadTaskLinks(vaultDir)
	if err != nil {
		t.Fatalf("LoadTaskLinks v1: %v", err)
	}
	if tl.SchemaVersion != 2 {
		t.Fatalf("expected SchemaVersion upgraded to 2 on load, got %d", tl.SchemaVersion)
	}
	if tl.Pins["thread:mail:abc123"].TaskSlug != "fix-legacy" {
		t.Fatalf("expected existing v1 pins preserved, got %+v", tl.Pins)
	}

	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	saved, err := UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        "ob-card-1",
		CardKind:      "ask",
		TaskSlug:      "investigate-proj-123",
		Relation:      LinkRelationSpawned,
		CardContentAt: "2026-12-22T09:55:00Z",
		State:         LinkStateActive,
	}, t0)
	if err != nil {
		t.Fatalf("UpsertCardTaskLink: %v", err)
	}
	if saved.CreatedAt != t0.Format(time.RFC3339) || saved.UpdatedAt != t0.Format(time.RFC3339) {
		t.Fatalf("unexpected timestamps: %+v", saved)
	}

	// Idempotent update preserves original CreatedAt and updates watermark + UpdatedAt.
	t1 := t0.Add(10 * time.Minute)
	saved2, err := UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        "ob-card-1",
		CardKind:      "ask",
		TaskSlug:      "investigate-proj-123",
		Relation:      LinkRelationSpawned,
		CardContentAt: "2026-12-22T10:08:00Z",
		State:         LinkStateActive,
	}, t1)
	if err != nil {
		t.Fatalf("second UpsertCardTaskLink: %v", err)
	}
	if saved2.CreatedAt != t0.Format(time.RFC3339) || saved2.UpdatedAt != t1.Format(time.RFC3339) {
		t.Fatalf("expected CreatedAt preserved and UpdatedAt bumped, got %+v", saved2)
	}

	// Verify on-disk schemaVersion==2 and zero prose keys.
	raw, err := os.ReadFile(filepath.Join(memDir, "task_links.json"))
	if err != nil {
		t.Fatalf("read migrated task_links.json: %v", err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if int(parsed["schemaVersion"].(float64)) != 2 {
		t.Fatalf("expected persisted schemaVersion=2, got %v", parsed["schemaVersion"])
	}
	for _, forbidden := range []string{`"title"`, `"summary"`, `"prepSummary"`, `"notePreview"`, `"evidence"`} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("zero-prose violation: found %s in task_links.json", forbidden)
		}
	}
}

func TestRFC0046CardTaskLinkLifecycleHelpers(t *testing.T) {
	vaultDir := t.TempDir()
	t0 := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)

	// Seed a legacy task with sticky SourceCardID (no CardTaskLink row yet).
	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "legacy-task",
		Title:          "Legacy investigation",
		Kind:           "task",
		ConversationID: "conv-legacy-1",
		SourceCardID:   "ob-legacy-1",
		Status:         "active",
		CreatedAt:      t0.Add(-30 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  t0.Add(-10 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask legacy: %v", err)
	}

	// BumpCardTaskLinkContentAt materializes untombstoned legacy SourceCardID task.
	bumped, err := BumpCardTaskLinkContentAt(vaultDir, "ob-legacy-1", "legacy-task", t0.Format(time.RFC3339), "", t0)
	if err != nil || !bumped {
		t.Fatalf("expected legacy BumpCardTaskLinkContentAt=true, got bumped=%v err=%v", bumped, err)
	}
	tl, err := LoadTaskLinks(vaultDir)
	if err != nil {
		t.Fatalf("LoadTaskLinks: %v", err)
	}
	ln, ok := tl.FindCardTaskLink("ob-legacy-1", "legacy-task")
	if !ok || ln.State != LinkStateActive || ln.Relation != LinkRelationSpawned || ln.CardContentAt != t0.Format(time.RFC3339) {
		t.Fatalf("unexpected materialized legacy link: ok=%v %+v", ok, ln)
	}

	// BumpCardTaskLinkContentAt is strictly monotonic: stale/older timestamp MUST NOT move watermark backward.
	olderTS := t0.Add(-5 * time.Minute).Format(time.RFC3339)
	if bumpedOlder, err := BumpCardTaskLinkContentAt(vaultDir, "ob-legacy-1", "legacy-task", olderTS, "", t0.Add(1*time.Minute)); err != nil || !bumpedOlder {
		t.Fatalf("expected BumpCardTaskLinkContentAt call to succeed on active link: bumped=%v err=%v", bumpedOlder, err)
	}
	tlMono, _ := LoadTaskLinks(vaultDir)
	if lnMono, _ := tlMono.FindCardTaskLink("ob-legacy-1", "legacy-task"); lnMono.CardContentAt != t0.Format(time.RFC3339) {
		t.Fatalf("watermark regressed backward: want %s, got %s", t0.Format(time.RFC3339), lnMono.CardContentAt)
	}
	newerTS := t0.Add(2 * time.Minute).Format(time.RFC3339)
	if bumpedNewer, err := BumpCardTaskLinkContentAt(vaultDir, "ob-legacy-1", "legacy-task", newerTS, "", t0.Add(2*time.Minute)); err != nil || !bumpedNewer {
		t.Fatalf("expected newer BumpCardTaskLinkContentAt=true: bumped=%v err=%v", bumpedNewer, err)
	}
	tlMono2, _ := LoadTaskLinks(vaultDir)
	if lnMono2, _ := tlMono2.FindCardTaskLink("ob-legacy-1", "legacy-task"); lnMono2.CardContentAt != newerTS {
		t.Fatalf("expected monotonic advance to %s, got %s", newerTS, lnMono2.CardContentAt)
	}

	// Add explicit spawned + routed links and verify Settle/Reopen/Unlink semantics.
	if _, err := UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        "ob-card-2",
		TaskSlug:      "task-a",
		Relation:      LinkRelationSpawned,
		CardContentAt: t0.Format(time.RFC3339),
		State:         LinkStateActive,
	}, t0); err != nil {
		t.Fatalf("upsert ob-card-2: %v", err)
	}
	if _, err := UpsertCardTaskLink(vaultDir, CardTaskLink{
		CardID:        "ob-card-3",
		TaskSlug:      "task-a",
		Relation:      LinkRelationRouted,
		CardContentAt: t0.Format(time.RFC3339),
		State:         LinkStateActive,
	}, t0); err != nil {
		t.Fatalf("upsert ob-card-3: %v", err)
	}

	// SettleCardTaskLinksForCard with relationFilter="routed" settles only routed links.
	n, err := SettleCardTaskLinksForCard(vaultDir, "ob-card-3", "routed_to_task", LinkRelationRouted, t0.Add(1*time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("SettleCardTaskLinksForCard routed: n=%d err=%v", n, err)
	}
	// ReopenCardTaskLink refuses non-spawned routed links.
	if reopened, err := ReopenCardTaskLink(vaultDir, "ob-card-3", "task-a", "", t0.Add(2*time.Minute)); err != nil || reopened {
		t.Fatalf("expected routed link reopen refused, reopened=%v err=%v", reopened, err)
	}

	// SettleCardTaskLinksForTask settles active spawned link on task-a.
	n2, err := SettleCardTaskLinksForTask(vaultDir, "task-a", "task_completed", t0.Add(3*time.Minute))
	if err != nil || n2 != 1 {
		t.Fatalf("SettleCardTaskLinksForTask: n=%d err=%v", n2, err)
	}
	tl, _ = LoadTaskLinks(vaultDir)
	if !tl.IsCardTaskTombstoned("ob-card-2", "task-a") || tl.IsCardTaskUnlinked("ob-card-2", "task-a") {
		t.Fatalf("expected settled link tombstoned=true unlinked=false")
	}

	// ReopenCardTaskLink restores settled spawned link.
	reopened, err := ReopenCardTaskLink(vaultDir, "ob-card-2", "task-a", t0.Add(4*time.Minute).Format(time.RFC3339), t0.Add(4*time.Minute))
	if err != nil || !reopened {
		t.Fatalf("expected ReopenCardTaskLink=true, got reopened=%v err=%v", reopened, err)
	}
	tl, _ = LoadTaskLinks(vaultDir)
	ln2, ok := tl.FindCardTaskLink("ob-card-2", "task-a")
	if !ok || ln2.State != LinkStateActive || ln2.SettledBy != "" || ln2.CardContentAt != t0.Add(4*time.Minute).Format(time.RFC3339) {
		t.Fatalf("unexpected reopened link: %+v", ln2)
	}

	// UnlinkCardTask marks explicit link unlinked AND tombstones legacy SourceCardID tasks when taskSlug=="".
	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "legacy-task-2",
		Title:          "Legacy 2",
		Kind:           "task",
		ConversationID: "conv-legacy-2",
		SourceCardID:   "ob-legacy-2",
		Status:         "active",
		CreatedAt:      t0.Format(time.RFC3339),
		LastUpdatedAt:  t0.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask legacy-2: %v", err)
	}
	changed, err := UnlinkCardTask(vaultDir, "ob-legacy-2", "", t0.Add(5*time.Minute))
	if err != nil || !changed {
		t.Fatalf("expected legacy UnlinkCardTask=true, got changed=%v err=%v", changed, err)
	}
	tl, _ = LoadTaskLinks(vaultDir)
	if !tl.IsCardTaskUnlinked("ob-legacy-2", "legacy-task-2") || !tl.IsCardTaskTombstoned("ob-legacy-2", "legacy-task-2") {
		t.Fatalf("expected legacy task tombstoned as unlinked")
	}
	// ReopenCardTaskLink MUST refuse unlinked tombstones.
	if reopenedUnlinked, err := ReopenCardTaskLink(vaultDir, "ob-legacy-2", "legacy-task-2", "", t0.Add(6*time.Minute)); err != nil || reopenedUnlinked {
		t.Fatalf("expected ReopenCardTaskLink to refuse unlinked tombstone, got %v err=%v", reopenedUnlinked, err)
	}
	if len(tl.CardLinksForTask("task-a")) != 2 || len(tl.CardLinksForCard("ob-card-2")) != 1 {
		t.Fatalf("unexpected CardLinksForTask/Card counts: task-a=%d ob-card-2=%d", len(tl.CardLinksForTask("task-a")), len(tl.CardLinksForCard("ob-card-2")))
	}
}

func TestRFC0046CardTaskLinkActivePreservingPruning(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	t.Run("evicts_oldest_inactive_preserves_all_active", func(t *testing.T) {
		tl := newEmptyTaskLinks()
		// Add 60 active links with older timestamps than all settled links.
		for i := 0; i < 60; i++ {
			tl.Links = append(tl.Links, CardTaskLink{
				CardID:    fmt.Sprintf("act-%03d", i),
				CardKind:  "ask",
				TaskSlug:  fmt.Sprintf("task-act-%03d", i),
				Relation:  LinkRelationSpawned,
				State:     LinkStateActive,
				CreatedAt: now.Add(-48 * time.Hour).Format(time.RFC3339),
				UpdatedAt: now.Add(-48 * time.Hour).Format(time.RFC3339),
			})
		}
		// Add 500 inactive links (oldest 60 must be evicted).
		for i := 0; i < 500; i++ {
			ts := now.Add(time.Duration(i-500) * time.Minute).Format(time.RFC3339)
			tl.Links = append(tl.Links, CardTaskLink{
				CardID:    fmt.Sprintf("set-%03d", i),
				CardKind:  "ask",
				TaskSlug:  fmt.Sprintf("task-set-%03d", i),
				Relation:  LinkRelationRouted,
				State:     LinkStateSettled,
				SettledBy: "routed_to_task",
				CreatedAt: ts,
				UpdatedAt: ts,
			})
		}
		pruneTaskLinks(&tl, nil, now)
		if len(tl.Links) != maxCardTaskLinks {
			t.Fatalf("expected %d links after pruning, got %d", maxCardTaskLinks, len(tl.Links))
		}
		activeCount := 0
		for _, ln := range tl.Links {
			if ln.State == LinkStateActive {
				activeCount++
			}
			if ln.CardID == "set-000" || ln.CardID == "set-059" {
				t.Fatalf("expected oldest inactive link %s to be evicted", ln.CardID)
			}
		}
		if activeCount != 60 {
			t.Fatalf("expected all 60 active links preserved, got %d", activeCount)
		}
	})

	t.Run("never_evicts_active_even_above_cap", func(t *testing.T) {
		tl := newEmptyTaskLinks()
		for i := 0; i < maxCardTaskLinks+20; i++ {
			tl.Links = append(tl.Links, CardTaskLink{
				CardID:    fmt.Sprintf("act-%03d", i),
				CardKind:  "ask",
				TaskSlug:  fmt.Sprintf("task-act-%03d", i),
				Relation:  LinkRelationSpawned,
				State:     LinkStateActive,
				CreatedAt: now.Format(time.RFC3339),
				UpdatedAt: now.Format(time.RFC3339),
			})
		}
		for i := 0; i < 10; i++ {
			tl.Links = append(tl.Links, CardTaskLink{
				CardID:    fmt.Sprintf("old-%03d", i),
				CardKind:  "ask",
				TaskSlug:  fmt.Sprintf("task-old-%03d", i),
				Relation:  LinkRelationRouted,
				State:     LinkStateSettled,
				SettledBy: "routed_to_task",
				CreatedAt: now.Format(time.RFC3339),
				UpdatedAt: now.Format(time.RFC3339),
			})
		}
		pruneTaskLinks(&tl, nil, now)
		if len(tl.Links) != maxCardTaskLinks+20 {
			t.Fatalf("expected all %d active links preserved and inactive dropped, got %d", maxCardTaskLinks+20, len(tl.Links))
		}
	})
}

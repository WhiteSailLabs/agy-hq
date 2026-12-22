package needsme

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestRFC0046FindActiveSpawnedTaskTombstonesAndTieBreak(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	mkTask := func(slug, sourceCardID, lastUpdated, status string) kernel.ActiveTask {
		return kernel.ActiveTask{
			TaskSlug:       slug,
			Kind:           "task",
			ConversationID: "conv-" + slug,
			SourceCardID:   sourceCardID,
			Status:         status,
			CreatedAt:      now.Add(-2 * time.Hour).Format(time.RFC3339),
			LastUpdatedAt:  lastUpdated,
		}
	}

	// 1. Legacy SourceCardID without task_links entry still matches.
	t1 := mkTask("t-legacy", "card-1", now.Add(-10*time.Minute).Format(time.RFC3339), "active")
	if got := FindActiveSpawnedTask([]kernel.ActiveTask{t1}, kernel.TaskLinks{}, "card-1", now); got == nil || got.TaskSlug != "t-legacy" {
		t.Fatalf("expected legacy SourceCardID match, got %+v", got)
	}

	// 2. Explicit "unlinked" tombstone suppresses legacy SourceCardID.
	tlUnlinked := kernel.TaskLinks{
		Links: []kernel.CardTaskLink{{
			CardID:    "card-1",
			TaskSlug:  "t-legacy",
			Relation:  kernel.LinkRelationSpawned,
			State:     kernel.LinkStateUnlinked,
			SettledBy: "unlinked",
		}},
	}
	if got := FindActiveSpawnedTask([]kernel.ActiveTask{t1}, tlUnlinked, "card-1", now); got != nil {
		t.Fatalf("expected unlinked tombstone to suppress legacy SourceCardID, got %+v", got)
	}

	// 3. Explicit "settled" tombstone suppresses legacy SourceCardID.
	tlSettled := kernel.TaskLinks{
		Links: []kernel.CardTaskLink{{
			CardID:    "card-1",
			TaskSlug:  "t-legacy",
			Relation:  kernel.LinkRelationSpawned,
			State:     kernel.LinkStateSettled,
			SettledBy: "card_resolved",
		}},
	}
	if got := FindActiveSpawnedTask([]kernel.ActiveTask{t1}, tlSettled, "card-1", now); got != nil {
		t.Fatalf("expected settled tombstone to suppress legacy SourceCardID, got %+v", got)
	}

	// 4. Routed link never counts as spawned.
	tlRouted := kernel.TaskLinks{
		Links: []kernel.CardTaskLink{{
			CardID:   "card-1",
			TaskSlug: "t-legacy",
			Relation: kernel.LinkRelationRouted,
			State:    kernel.LinkStateActive,
		}},
	}
	if got := FindActiveSpawnedTask([]kernel.ActiveTask{t1}, tlRouted, "card-1", now); got != nil {
		t.Fatalf("expected routed link not to match as spawned, got %+v", got)
	}

	// 5. Explicit active spawned link wins over tombstoned sibling; tie-break by LastUpdatedAt desc, TaskSlug asc.
	tsSame := now.Add(-5 * time.Minute).Format(time.RFC3339)
	tA := mkTask("task-a", "", tsSame, "active")
	tB := mkTask("task-b", "", tsSame, "active")
	tDone := mkTask("task-done", "card-1", now.Format(time.RFC3339), "completed")
	tlMulti := kernel.TaskLinks{
		Links: []kernel.CardTaskLink{
			{CardID: "card-1", TaskSlug: "t-legacy", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateUnlinked, SettledBy: "unlinked"},
			{CardID: "card-1", TaskSlug: "task-b", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateActive},
			{CardID: "card-1", TaskSlug: "task-a", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateActive},
		},
	}
	got := FindActiveSpawnedTask([]kernel.ActiveTask{t1, tB, tA, tDone}, tlMulti, "card-1", now)
	if got == nil || got.TaskSlug != "task-a" {
		t.Fatalf("expected task-a via tie-break, got %+v", got)
	}

	// 6. Full LoadView(DeriveActions: true) verifies route.go honors "unlinked" tombstone.
	vaultDir := t.TempDir()
	item, cooled, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		SourceSkill:   "inbox-triage",
		Scope:         "triage",
		Tier:          outbox.TierInterrupt,
		Title:         "Investigate PROJ-789 outage",
		Summary:       "Check shard lag on PROJ-789",
		PrepCompleted: true,
		PrepSummary:   "Inspect replica lag metrics.",
		Tainted:       true,
		Connector:     "mail",
		Account:       "work",
		ThreadKey:     "th-proj-789",
	}, outbox.AddOptions{}, now.Add(-15*time.Minute))
	if err != nil || cooled {
		t.Fatalf("AddWithOptions failed: cooled=%v err=%v", cooled, err)
	}
	if err := kernel.RegisterTask(vaultDir, mkTask("investigate-proj-789", item.ID, now.Add(-5*time.Minute).Format(time.RFC3339), "active")); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}
	if _, err := kernel.UnlinkCardTask(vaultDir, item.ID, "investigate-proj-789", now); err != nil {
		t.Fatalf("UnlinkCardTask: %v", err)
	}
	view, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if len(view.Decide) != 1 {
		t.Fatalf("expected 1 Decide card, got %d", len(view.Decide))
	}
	if view.Decide[0].ActiveTaskSlug != "" {
		t.Fatalf("expected unlinked tombstone to clear ActiveTaskSlug in deriveViewRouting, got %q", view.Decide[0].ActiveTaskSlug)
	}
}

func TestRFC0046ClearedTodayAutoVsByYou(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	nowStr := now.Add(-10 * time.Minute).Format(time.RFC3339)

	items := []outbox.OutboxItem{
		{
			ID:               "ob-auto-followup",
			CreatedAt:        nowStr,
			UpdatedAt:        nowStr,
			ActedAt:          nowStr,
			AutoClosedAt:     nowStr,
			AutoClosedReason: "owner_replied_after",
			DismissReason:    "auto_resolved_by_followup",
			Status:           outbox.StatusActedHandled,
			Tier:             outbox.TierInterrupt,
			Title:            "Follow-up settled",
			Summary:          "Auto settled",
		},
		{
			ID:               "ob-auto-sidebar",
			CreatedAt:        nowStr,
			UpdatedAt:        nowStr,
			ActedAt:          nowStr,
			AutoClosedAt:     nowStr,
			AutoClosedReason: "sidebar_archived:fix-proj-1",
			DismissReason:    "sidebar_archived",
			Status:           outbox.StatusActedHandled,
			Tier:             outbox.TierInterrupt,
			Title:            "Sidebar archived",
			Summary:          "2A-Smart auto settled",
		},
		{
			ID:               "ob-auto-ext",
			CreatedAt:        nowStr,
			UpdatedAt:        nowStr,
			ActedAt:          nowStr,
			AutoClosedAt:     nowStr,
			AutoClosedReason: "external_corroborated:issue-closed",
			DismissReason:    "external_corroborated",
			Status:           outbox.StatusActedHandled,
			Tier:             outbox.TierInterrupt,
			Title:            "External corroborated",
			Summary:          "Corroborated",
		},
		{
			ID:            "ob-human-complete",
			CreatedAt:     nowStr,
			UpdatedAt:     nowStr,
			ActedAt:       nowStr,
			DismissReason: "linked_task_completed",
			Status:        outbox.StatusActedHandled,
			Tier:          outbox.TierInterrupt,
			Title:         "Task completed by user",
			Summary:       "Manual Work -> Complete",
		},
		{
			ID:               "ob-human-archive",
			CreatedAt:        nowStr,
			UpdatedAt:        nowStr,
			ActedAt:          nowStr,
			AutoClosedReason: "task_archived:fix-proj-2",
			DismissReason:    "linked_task_archived",
			Status:           outbox.StatusActedHandled,
			Tier:             outbox.TierInterrupt,
			Title:            "Task archived by user",
			Summary:          "Manual Work -> Archive",
		},
		{
			ID:            "ob-human-route",
			CreatedAt:     nowStr,
			UpdatedAt:     nowStr,
			ActedAt:       nowStr,
			DismissReason: "routed_to_task",
			Status:        outbox.StatusActedHandled,
			Tier:          outbox.TierInterrupt,
			Title:         "Routed to task",
			Summary:       "Manual route",
		},
	}
	if err := outbox.WithOutboxLock(vaultDir, func() error {
		return outbox.SaveCanonicalUnlocked(vaultDir, items)
	}); err != nil {
		t.Fatalf("seed outbox items: %v", err)
	}

	view, err := LoadView(vaultDir, now, ViewOptions{})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if view.ClearedToday.Auto != 3 {
		t.Fatalf("expected ClearedToday.Auto=3, got %d (%+v)", view.ClearedToday.Auto, view.ClearedToday)
	}
	if view.ClearedToday.ByYou != 3 {
		t.Fatalf("expected ClearedToday.ByYou=3, got %d (%+v)", view.ClearedToday.ByYou, view.ClearedToday)
	}
	if view.ClearedToday.Total != 6 {
		t.Fatalf("expected ClearedToday.Total=6, got %d", view.ClearedToday.Total)
	}
}

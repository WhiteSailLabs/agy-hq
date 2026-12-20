package kernel

import (
	"testing"
	"time"
)

func TestMarkWaitingRepliedWithOptionsStrictThreadKeyOnly(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

	g, err := AddGoal(vaultDir, "q4-launch", "Q4 Launch Readiness", "eng", "2026-12-31", now)
	if err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	_, w1, err := AddWaitingOnWithOptions(vaultDir, WaitingOnOptions{
		GoalSlug:     g.Slug,
		Counterparty: "Alice Chen",
		Connector:    "gmail",
		Account:      "primary",
		ThreadKey:    "gmail:thread:th-secret-99",
		Summary:      "Approve launch checklist",
		SLA:          24 * time.Hour,
	}, now)
	if err != nil {
		t.Fatalf("AddWaitingOnWithOptions: %v", err)
	}
	if w1.ID != "wait-1" {
		t.Fatalf("expected wait-1, got %s", w1.ID)
	}

	// Strict mode MUST reject w.ID, exact counterparty, counterparty substring, and empty target.
	for _, spoof := range []string{"wait-1", "Alice", "Alice Chen", "chen", "", "th-other"} {
		if _, err := MarkWaitingRepliedWithOptions(vaultDir, g.Slug, spoof, true, now.Add(time.Hour)); err == nil {
			t.Fatalf("strictThreadKeyOnly=true MUST reject target %q", spoof)
		}
	}

	// Verify item is still waiting.
	goals, _ := ListGoals(vaultDir)
	if len(goals) != 1 || goals[0].WaitingOn[0].Status != "waiting" {
		t.Fatalf("expected waiting-on item untouched after rejected strict calls, got %+v", goals)
	}

	// Strict mode MUST accept exact normalized thread key (both bare "th-secret-99" and prefixed "gmail:thread:th-secret-99").
	updated, err := MarkWaitingRepliedWithOptions(vaultDir, g.Slug, "th-secret-99", true, now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("strictThreadKeyOnly=true rejected valid normalized thread key: %v", err)
	}
	if updated.WaitingOn[0].Status != "replied" || updated.WaitingOn[0].RepliedAt == "" {
		t.Fatalf("expected status=replied after strict thread key match, got %+v", updated.WaitingOn[0])
	}

	// Second waiting item without thread key must NEVER be matched by strictThreadKeyOnly=true,
	// while legacy MarkWaitingReplied (strictThreadKeyOnly=false) continues matching by counterparty/ID.
	_, w2, err := AddWaitingOnWithOptions(vaultDir, WaitingOnOptions{
		GoalSlug:     g.Slug,
		Counterparty: "Bob Rivera",
		Channel:      "external",
		Summary:      "Sign contract",
		SLA:          24 * time.Hour,
	}, now)
	if err != nil {
		t.Fatalf("AddWaitingOnWithOptions w2: %v", err)
	}
	if _, err := MarkWaitingRepliedWithOptions(vaultDir, g.Slug, w2.ID, true, now.Add(3*time.Hour)); err == nil {
		t.Fatalf("strictThreadKeyOnly=true MUST reject wait-2 ID")
	}
	if _, err := MarkWaitingReplied(vaultDir, g.Slug, "Bob", now.Add(3*time.Hour)); err != nil {
		t.Fatalf("legacy MarkWaitingReplied should still match counterparty substring: %v", err)
	}
	goals, _ = ListGoals(vaultDir)
	if goals[0].WaitingOn[1].Status != "replied" {
		t.Fatalf("expected w2 replied via legacy MarkWaitingReplied, got %+v", goals[0].WaitingOn[1])
	}
}

func TestMarkWaitingRepliedScopedCrossConnectorAndAccountIsolation(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

	g, err := AddGoal(vaultDir, "cross-conn-test", "Cross Connector Isolation", "eng", "2026-12-31", now)
	if err != nil {
		t.Fatalf("AddGoal: %v", err)
	}

	// Seed 4 WaitingOn items sharing identical bare thread key "42" across connectors/accounts:
	// 1) github:work thread "42" (legacy Channel="github", Connector="")
	// 2) external thread "42" (Channel="external", no connector provenance)
	// 3) gmail:work thread "42"
	// 4) gmail:personal thread "42"
	_, _, err = AddWaitingOnWithOptions(vaultDir, WaitingOnOptions{
		GoalSlug: g.Slug, Counterparty: "GitHub Reviewer", Channel: "github", ThreadKey: "42", Summary: "PR #42 review", SLA: 24 * time.Hour,
	}, now)
	if err != nil {
		t.Fatalf("add github wait: %v", err)
	}
	_, _, err = AddWaitingOnWithOptions(vaultDir, WaitingOnOptions{
		GoalSlug: g.Slug, Counterparty: "External Contact", Channel: "external", ThreadKey: "42", Summary: "External #42", SLA: 24 * time.Hour,
	}, now)
	if err != nil {
		t.Fatalf("add external wait: %v", err)
	}

	// While only github & external exist, a strict gmail caller MUST fail closed (never cross-match github or external!).
	if _, err := MarkWaitingRepliedScoped(vaultDir, g.Slug, "42", "gmail", "work", true, now.Add(time.Minute)); err == nil {
		t.Fatalf("expected strict gmail caller to fail closed against github/external WaitingOn with threadKey=42")
	}

	// Now add gmail:work and gmail:personal items on thread "42".
	_, _, err = AddWaitingOnWithOptions(vaultDir, WaitingOnOptions{
		GoalSlug: g.Slug, Counterparty: "Work Colleague", Connector: "gmail", Account: "work", ThreadKey: "42", Summary: "Gmail work #42", SLA: 24 * time.Hour,
	}, now)
	if err != nil {
		t.Fatalf("add gmail work wait: %v", err)
	}
	_, _, err = AddWaitingOnWithOptions(vaultDir, WaitingOnOptions{
		GoalSlug: g.Slug, Counterparty: "Personal Friend", Connector: "gmail", Account: "personal", ThreadKey: "42", Summary: "Gmail personal #42", SLA: 24 * time.Hour,
	}, now)
	if err != nil {
		t.Fatalf("add gmail personal wait: %v", err)
	}

	// Strict gmail:personal caller MUST match ONLY gmail:personal (not github, not external, not gmail:work).
	updated, err := MarkWaitingRepliedScoped(vaultDir, g.Slug, "gmail:thread:42", "gmail", "personal", true, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("MarkWaitingRepliedScoped(gmail:personal): %v", err)
	}
	if updated.WaitingOn[0].Status != "waiting" {
		t.Fatalf("github item must remain waiting, got %+v", updated.WaitingOn[0])
	}
	if updated.WaitingOn[1].Status != "waiting" {
		t.Fatalf("external item must remain waiting, got %+v", updated.WaitingOn[1])
	}
	if updated.WaitingOn[2].Status != "waiting" {
		t.Fatalf("gmail:work item must remain waiting, got %+v", updated.WaitingOn[2])
	}
	if updated.WaitingOn[3].Status != "replied" {
		t.Fatalf("gmail:personal item should be marked replied, got %+v", updated.WaitingOn[3])
	}

	// Strict github caller matches legacy Channel="github" item (idx 0) cleanly!
	updatedGH, err := MarkWaitingRepliedScoped(vaultDir, g.Slug, "42", "core/github", "", true, now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("MarkWaitingRepliedScoped(github): %v", err)
	}
	if updatedGH.WaitingOn[0].Status != "replied" {
		t.Fatalf("expected github item marked replied, got %+v", updatedGH.WaitingOn[0])
	}
}

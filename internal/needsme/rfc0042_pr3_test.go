package needsme

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func TestRFC0042_PR3_SlotGrammarCasesAB1B2B3CDEZeroDuplicates(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	// Register tasks:
	// - started-ask-task: started from card "ask-b1"
	// - started-wait-task: started from wait "wait:g1:w1"
	// - source-task: untainted emitter of "ask-b3"
	// - writer-ws: active writer of workspace "ws-with-writer"
	for _, tk := range []kernel.ActiveTask{
		{
			TaskSlug: "started-ask-task", Title: "[Task:core] Started from ask", Kind: "task", Scope: "core",
			ConversationID: "conv-b1", Status: "active", SourceCardID: "ask-b1", LastUpdatedAt: now.Format(time.RFC3339),
		},
		{
			TaskSlug: "started-wait-task", Title: "[Task:core] Follow up wait", Kind: "task", Scope: "core",
			ConversationID: "conv-w1", Status: "active", SourceCardID: "wait:g1:w1", LastUpdatedAt: now.Format(time.RFC3339),
		},
		{
			TaskSlug: "source-task", Title: "[Task:core] Source emitter", Kind: "task", Scope: "core",
			ConversationID: "conv-b3", Status: "active", LastUpdatedAt: now.Format(time.RFC3339),
		},
		{
			TaskSlug: "writer-ws", Title: "[Task:core] WS writer", Kind: "task", Scope: "core",
			ConversationID: "conv-ws", Status: "active", LastUpdatedAt: now.Format(time.RFC3339),
		},
	} {
		if err := kernel.RegisterTask(vaultDir, tk); err != nil {
			t.Fatal(err)
		}
	}

	// Verify sticky SourceCardID survives a subsequent RegisterTask merge (e.g. Stop hook).
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "started-ask-task",
		Title:          "[Task:core] Started from ask",
		Kind:           "task",
		Scope:          "core",
		ConversationID: "conv-b1",
		Status:         "active",
		LastUpdatedAt:  now.Add(time.Minute).Format(time.RFC3339),
		// SourceCardID intentionally empty to simulate Stop hook update.
	}); err != nil {
		t.Fatal(err)
	}
	tasksAfterMerge, _ := kernel.ListTasks(vaultDir)
	if live := FindLiveTaskBySourceCard(tasksAfterMerge, "ask-b1", now.Add(2*time.Minute)); live == nil || live.TaskSlug != "started-ask-task" {
		t.Fatalf("sticky SourceCardID lost after RegisterTask merge: %+v", live)
	}

	// Seed Ask cards:
	// - ask-b1: tainted replyable gmail ask with live started task (Case B1)
	// - ask-b3: untainted ask from source-task (Case B3)
	// - ask-c-reply: unpinned tainted replyable gmail ask (Case C -> Start task + Draft reply)
	// - ask-c-local: unpinned untainted ask (Case C -> Start task + Deep Research, ZERO Safe reader!)
	for _, it := range []outbox.OutboxItem{
		{
			ID: "ask-b1", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
			Connector: "gmail", Account: "work", ThreadKey: "thr-b1", Title: "B1 thread",
		},
		{
			ID: "ask-b3", Tier: outbox.TierInterrupt, Tainted: false, EmitterClass: "daemon", PrepCompleted: true,
			SourceConvID: "conv-b3", Title: "B3 from source task",
		},
		{
			ID: "ask-c-reply", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
			Connector: "gmail", Account: "work", ThreadKey: "thr-c-reply", Title: "C replyable thread",
			ConnectorAnchors: []string{"change:github:org/repo#123", "change:github:42"},
		},
		{
			ID: "ask-c-local", Tier: outbox.TierInterrupt, Tainted: false, EmitterClass: "daemon", PrepCompleted: true,
			Title: "C local ask",
		},
	} {
		if _, _, err := outbox.Add(vaultDir, it, now); err != nil {
			t.Fatal(err)
		}
	}

	goals := []kernel.Goal{{
		Slug: "g1", Title: "Goal 1", Status: "active",
		WaitingOn: []kernel.WaitingOn{
			{ID: "w1", Counterparty: "Bob", Status: "waiting", FollowUpAfter: now.Add(-2 * time.Hour).Format(time.RFC3339)},
			{ID: "w2", Counterparty: "Cara", Status: "waiting", FollowUpAfter: now.Add(-2 * time.Hour).Format(time.RFC3339)},
		},
	}}
	wsEntries := []workspace.SurfaceEntry{
		{
			Key: "core/git:/tmp/ws-writer", Name: "ws-with-writer", WriterTask: "writer-ws", NeedsOwner: 1,
			Changes:     []workspace.SurfaceChange{{ID: "PR-1", NeedsOwner: true}},
			RefreshedAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
		{
			Key: "core/git:/tmp/ws-free", Name: "ws-free", NeedsOwner: 1,
			Changes:     []workspace.SurfaceChange{{ID: "PR-2", NeedsOwner: true}},
			RefreshedAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
	}

	v, err := LoadView(vaultDir, now, ViewOptions{
		DeriveActions: true,
		Snapshot: &Snapshot{
			Tasks:            tasksAfterMerge,
			TasksLoaded:      true,
			Goals:            goals,
			GoalsLoaded:      true,
			Workspaces:       wsEntries,
			WorkspacesLoaded: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	byID := map[string]Card{}
	allCards := append(append([]Card(nil), v.Decide...), v.InProgress...)
	for _, c := range allCards {
		byID[c.ID] = c
		// Invariant: at most 1 primary, at most 1 secondary, and zero duplicate (verb,targetSlug,optionId) across visible+overflow.
		primCnt, secCnt := 0, 0
		seenKey := map[string]bool{}
		for _, a := range c.Actions {
			if a.Slot == "primary" {
				primCnt++
			} else if a.Slot == "secondary" {
				secCnt++
			}
			if a.Slot == "primary" || a.Slot == "secondary" || a.Slot == "overflow" {
				k := a.Verb + "|" + a.TargetSlug + "|" + a.OptionID + "|" + a.TargetKey
				if seenKey[k] {
					t.Fatalf("card %s has duplicate action %q across slots: %+v", c.ID, k, c.Actions)
				}
				seenKey[k] = true
			}
		}
		if primCnt > 1 || secCnt > 1 {
			t.Fatalf("card %s violated 1+1 slot grammar (primary=%d secondary=%d): %+v", c.ID, primCnt, secCnt, c.Actions)
		}
	}
	// RFC-0046 1A: live 1:1 spawned-task cards (ask-b1, wait:g1:w1) move out of Decide into uncounted InProgress.
	if v.Counts.InProgress != 2 || len(v.InProgress) != 2 {
		t.Fatalf("expected 2 InProgress cards (ask-b1, wait:g1:w1), got counts=%d len=%d", v.Counts.InProgress, len(v.InProgress))
	}
	if !byID["ask-b1"].InProgress || !byID["wait:g1:w1"].InProgress {
		t.Fatalf("expected ask-b1 and wait:g1:w1 marked InProgress, got ask=%v wait=%v", byID["ask-b1"].InProgress, byID["wait:g1:w1"].InProgress)
	}

	slotVerb := func(c Card, slot string) (string, string) {
		for _, a := range c.Actions {
			if a.Slot == slot {
				return a.Verb, a.Label
			}
		}
		return "", ""
	}

	// Case B1 (ask): Open task primary, Draft reply secondary, ActiveTaskSlug set, Start another task in overflow.
	b1 := byID["ask-b1"]
	if b1.ActiveTaskSlug != "started-ask-task" || b1.ActiveTaskConvID != "conv-b1" {
		t.Fatalf("ask-b1 missing ActiveTask projection: %+v", b1)
	}
	if v1, _ := slotVerb(b1, "primary"); v1 != "open_task" {
		t.Fatalf("ask-b1 expected primary open_task, got %q", v1)
	}
	if v2, _ := slotVerb(b1, "secondary"); v2 != "draft_reply" {
		t.Fatalf("ask-b1 expected secondary draft_reply, got %q", v2)
	}

	// Case B3 (untainted SourceConvID): Open <source task> primary, Start task secondary.
	b3 := byID["ask-b3"]
	if v1, _ := slotVerb(b3, "primary"); v1 != "open_task" {
		t.Fatalf("ask-b3 expected primary open_task, got %q", v1)
	}
	if v2, _ := slotVerb(b3, "secondary"); v2 != "start_task" {
		t.Fatalf("ask-b3 expected secondary start_task, got %q", v2)
	}

	// Case C (replyable non-noreply gmail): 1-click Draft reply primary, Start task secondary, GitHub #123 chip extracted (bare digit 42 rejected).
	cr := byID["ask-c-reply"]
	if v1, _ := slotVerb(cr, "primary"); v1 != "draft_reply" {
		t.Fatalf("ask-c-reply expected primary draft_reply, got %q", v1)
	}
	if v2, _ := slotVerb(cr, "secondary"); v2 != "start_task" {
		t.Fatalf("ask-c-reply expected secondary start_task, got %q", v2)
	}
	if len(cr.StartTaskRefs) != 1 || cr.StartTaskRefs[0].Value != "org/repo#123" {
		t.Fatalf("ask-c-reply expected GitHub #123 chip (bare digit 42 rejected), got %+v", cr.StartTaskRefs)
	}

	// Case C (untainted local): Start task primary, Deep Research secondary, ZERO Safe reader!
	cl := byID["ask-c-local"]
	if v1, _ := slotVerb(cl, "primary"); v1 != "start_task" {
		t.Fatalf("ask-c-local expected primary start_task, got %q", v1)
	}
	if v2, _ := slotVerb(cl, "secondary"); v2 != "deep_research" {
		t.Fatalf("ask-c-local expected secondary deep_research, got %q", v2)
	}
	for _, a := range cl.Actions {
		if a.Verb == "open_thread" || a.Verb == "resume_review" {
			t.Fatalf("untainted card must not emit open_thread/Safe reader: %+v", a)
		}
	}

	// Case B1 (wait w1) & Case D (wait w2).
	w1 := byID["wait:g1:w1"]
	if w1.ActiveTaskSlug != "started-wait-task" {
		t.Fatalf("wait:g1:w1 expected ActiveTaskSlug=started-wait-task, got %q", w1.ActiveTaskSlug)
	}
	if v1, _ := slotVerb(w1, "primary"); v1 != "open_task" {
		t.Fatalf("wait:g1:w1 expected primary open_task, got %q", v1)
	}
	w2 := byID["wait:g1:w2"]
	if v1, _ := slotVerb(w2, "primary"); v1 != "start_task" {
		t.Fatalf("wait:g1:w2 expected primary start_task, got %q", v1)
	}
	if v2, _ := slotVerb(w2, "secondary"); v2 != "open_in_work" {
		t.Fatalf("wait:g1:w2 expected secondary open_in_work, got %q", v2)
	}
}

func TestRFC0042_PR3_CaseAWithPinnedTaskKeepsSendToPinnedInSecondary(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "task-pin-a", Title: "[Task:core] Pin A", Kind: "task", Scope: "core",
		ConversationID: "conv-pin-a", Status: "active", LastUpdatedAt: now.Format(time.RFC3339),
	})
	anchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-case-a")
	tl := kernel.TaskLinks{
		SchemaVersion: 1,
		Pins:          map[string]kernel.TaskPin{anchor: {TaskSlug: "task-pin-a", At: now.Format(time.RFC3339)}},
	}
	_, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "case-a-pin", Tier: outbox.TierInterrupt, Tainted: false, EmitterClass: "daemon", PrepCompleted: true,
		Connector: "gmail", Account: "work", ThreadKey: "thr-case-a", Title: "Stored decision + pinned",
		Decisions: []outbox.DecisionOption{
			{ID: "opt-1", Label: "Promote to Goal", Kind: outbox.ActionPromoteGoal, Recommended: true},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	v, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true, TaskLinks: &tl})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Decide) != 1 {
		t.Fatalf("expected 1 decide card, got %d", len(v.Decide))
	}
	var gotPrim, gotSecPin bool
	for _, a := range v.Decide[0].Actions {
		if a.Slot == "primary" && a.Verb == "outbox_act" {
			gotPrim = true
		}
		if a.Slot == "secondary" && a.Verb == "route_to_task" && a.TargetSlug == "task-pin-a" {
			gotSecPin = true
		}
	}
	if !gotPrim || !gotSecPin {
		t.Fatalf("Case A with pinned task must place Send to <pinned> in secondary, got %+v", v.Decide[0].Actions)
	}
}

func TestWave1B_NoReplyFilterAndEvidenceStartTaskRefs(t *testing.T) {
	for _, nr := range []string{
		"gmail|noreply@example.com",
		"gmail|no-reply@example.org",
		"gmail|comments-noreply@example.com",
		"gmail|tracker-system+noreply@example.com",
		"gmail|notifications@example.com|repo:acme/app",
		"gmail|mailer-daemon@example.com",
		"gmail|ci-helper[bot]@example.com",
	} {
		if !IsNoReplyActor(nr) {
			t.Fatalf("expected IsNoReplyActor(%q) == true", nr)
		}
	}
	for _, okActor := range []string{
		"gmail|alice@example.com",
		"gchat|spaces/AAAA1234",
		"github|octocat",
		"",
	} {
		if IsNoReplyActor(okActor) {
			t.Fatalf("expected IsNoReplyActor(%q) == false", okActor)
		}
	}

	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	_, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID: "ask-c-noreply", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "gmail", Account: "work", ThreadKey: "thr-nr-1", Title: "Automated doc comment notice",
		Summary: "Comment on design doc",
		Evidence: []outbox.EvidenceRef{
			{Label: "Evil prompt injection label", URL: "https://issues.example.com/browse/PROJ-555"},
			{Label: "Arbitrary untrusted URL", URL: "https://evil.example.net/pwn?x=1"},
			{Label: "Query-bearing URL rejected", URL: "https://issues.example.com/browse/PROJ-555?redirect=evil"},
		},
	}, outbox.AddOptions{AuthenticatedActor: "comments-noreply@example.com"}, now)
	if err != nil {
		t.Fatalf("add ask-c-noreply: %v", err)
	}
	matchURL := func(rawAnchor string) (string, string, string, bool) {
		if rawAnchor == "url:issues.example.com/browse/PROJ-555" {
			return "https://issues.example.com/browse/PROJ-555", "Issue · PROJ-555", "investigate", true
		}
		return "", "", "", false
	}
	v, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true, MatchLinkRuleURL: matchURL})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if len(v.Decide) != 1 {
		t.Fatalf("expected 1 decide card, got %d", len(v.Decide))
	}
	card := v.Decide[0]
	var pri, sec string
	for _, a := range card.Actions {
		if a.Slot == "primary" {
			pri = a.Verb
		}
		if a.Slot == "secondary" {
			sec = a.Verb
		}
		if a.Verb == "draft_reply" {
			t.Fatalf("no-reply email card must not offer draft_reply, got %+v", card.Actions)
		}
	}
	if pri != "start_task" {
		t.Fatalf("no-reply email card expected primary start_task, got %q (sec=%q)", pri, sec)
	}
	if len(card.StartTaskRefs) != 1 || card.StartTaskRefs[0].Value != "https://issues.example.com/browse/PROJ-555" || card.StartTaskRefs[0].Label != "Issue · PROJ-555" {
		t.Fatalf("expected strictly reverse-template-validated Evidence ref chip, got %+v", card.StartTaskRefs)
	}
}

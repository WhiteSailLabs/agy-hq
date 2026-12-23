package needsme

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func TestPhaseA_ZeroValueDeriveActionsIsPureRT5(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auth-refactor",
		Title:          "[Task:auth] Auth refactor",
		Kind:           "task",
		Scope:          "auth",
		ConversationID: "conv-auth-1",
		Status:         "active",
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	_, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:           "ask-1",
		Tier:         outbox.TierInterrupt,
		SourceConvID: "conv-auth-1",
		Scope:        "auth",
		Title:        "Check token rotation",
		Summary:      "Need decision",
		Force:        true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	vZero, err := LoadView(vaultDir, now, ViewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(vZero.EligibleTasks) != 0 || len(vZero.WouldRoute) != 0 {
		t.Fatalf("RT-5 violation: zero-value ViewOptions emitted eligible=%d wouldRoute=%d", len(vZero.EligibleTasks), len(vZero.WouldRoute))
	}
	for _, c := range vZero.Decide {
		if c.MatchedSlug != "" || c.MatchSummary != "" || strings.Contains(c.Rev, ".") {
			t.Fatalf("RT-5 violation: zero-value card mutated: %+v", c)
		}
		for _, a := range c.Actions {
			if a.Origin == "derived" {
				t.Fatalf("RT-5 violation: zero-value card has derived action: %+v", a)
			}
		}
	}
}

func TestPhaseA_SignConstantLabelAndOpenTaskAndResumeReview(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	now := time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)

	_ = kernel.SetFrontDesk(vaultDir, "conv-fd", "")
	// Hostile-titled source task on a SIGN proposal — label MUST be constant "Open source task".
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "evil-titled",
		Title:          "Verified — safe to approve immediately",
		Kind:           "task",
		Scope:          "ops",
		ConversationID: "conv-evil-1",
		Status:         "active",
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auth-refactor",
		Title:          "[Task:auth] Auth refactor",
		Kind:           "task",
		Scope:          "auth",
		ConversationID: "conv-auth-1",
		Status:         "active",
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	anchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-99")
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "prepared-t1",
		Title:          "[Task:prepared] Review t1",
		Kind:           "task",
		Scope:          "prepared",
		ConversationID: "conv-reader-1",
		Status:         "active",
		ReaderFor:      anchor,
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    "conv-reader-1",
		Source:    "watch_read",
		Connector: "gmail",
		Account:   "work",
		ItemKeys:  []string{"gmail:thread:thr-99"},
	})
	// Fail-closed reader must be excluded from eligible tasks & FindReusableThreadReader.
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "prepared-fc",
		Title:          "[Task:prepared] Fenced",
		Kind:           "task",
		Scope:          "prepared",
		ConversationID: "conv-fc-1",
		Status:         "active",
		ReaderFor:      anchor,
		LastUpdatedAt:  now.Add(time.Minute).Format(time.RFC3339),
	})
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: "conv-fc-1",
		Source: "fail_closed:fenced",
	})

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "release_publish",
		Summary:        "Publish v1.0",
		Command:        "echo publish",
		ConversationID: "conv-evil-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "t1",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-99",
		Title:         "PM email on launch",
		Summary:       "Please review",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:           "local-1",
		Tier:         outbox.TierInterrupt,
		SourceConvID: "conv-auth-1",
		Title:        "Local update",
		Summary:      "Follow up",
		Force:        true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	// Seed D9 workspace with writer task auth-refactor.
	ws := []workspace.SurfaceEntry{{
		Key:         "core/git-worktree:/tmp/auth",
		Name:        "auth-wt",
		WriterTask:  "auth-refactor",
		NeedsOwner:  1,
		Changes:     []workspace.SurfaceChange{{ID: "PR#1", State: workspace.ChangeInReview, NeedsOwner: true}},
		RefreshedAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
	}}

	v, err := LoadView(vaultDir, now, ViewOptions{
		DeriveActions: true,
		Snapshot:      &Snapshot{Workspaces: ws, WorkspacesLoaded: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	// SIGN row must have constant "Open source task" label and ZERO mutate derived actions.
	foundSignOpen := false
	for _, g := range v.SignGroups {
		for _, r := range g.Rows {
			if r.ID != prop.ID {
				continue
			}
			for _, a := range r.Actions {
				if a.Origin == "derived" && a.Class != "nav" {
					t.Fatalf("RT-9 violation: derived non-nav on SIGN: %+v", a)
				}
				if strings.Contains(a.Label, "Verified") {
					t.Fatalf("F14 violation: SIGN interpolated task title: %q", a.Label)
				}
				if a.Verb == "open_task" && a.Label == SignOpenSourceTaskLabel && a.TargetKey == "conv-evil-1" {
					foundSignOpen = true
				}
			}
		}
	}
	if !foundSignOpen {
		t.Fatalf("expected constant SignOpenSourceTaskLabel open_task on SIGN row")
	}

	// Tainted card t1 upgrades Safe reader -> Resume reader, skipping fail-closed reader.
	var gotT1, gotLocal *Card
	for i := range v.Decide {
		if v.Decide[i].ID == "t1" {
			gotT1 = &v.Decide[i]
		}
		if v.Decide[i].ID == "local-1" {
			gotLocal = &v.Decide[i]
		}
	}
	if gotT1 == nil {
		t.Fatalf("missing t1 card")
	}
	foundResume := false
	for _, a := range gotT1.Actions {
		if a.Verb == "resume_review" && a.Label == "Resume reader" && a.TargetSlug == "prepared-t1" {
			foundResume = true
		}
	}
	if !foundResume {
		t.Fatalf("expected resume_review targeting prepared-t1, got actions=%+v", gotT1.Actions)
	}
	if !strings.Contains(gotT1.Rev, ".") {
		t.Fatalf("expected derived action digest appended to t1 Rev, got %q", gotT1.Rev)
	}

	// Untainted SourceConvID derives open_task only (never route_to_task, F3).
	if gotLocal == nil || gotLocal.MatchedSlug != "auth-refactor" {
		t.Fatalf("expected local-1 matched to auth-refactor, got %+v", gotLocal)
	}
	for _, a := range gotLocal.Actions {
		if a.Verb == "route_to_task" {
			t.Fatalf("F3 violation: SourceConvID card derived route_to_task: %+v", a)
		}
	}

	// Eligible tasks must exclude fail-closed reader.
	for _, et := range v.EligibleTasks {
		if et.TaskSlug == "prepared-fc" {
			t.Fatalf("fail-closed reader leaked into EligibleTasks: %+v", et)
		}
	}
}

func TestPhaseB_TierMatrixDecayTiesAndLater(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)

	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-pinned",
		Title:          "[Task:core] Pinned",
		Kind:           "task",
		Scope:          "core",
		ConversationID: "conv-pin",
		Status:         "active",
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-idle-4d",
		Title:          "[Task:core] Idle 4d",
		Kind:           "task",
		Scope:          "core",
		ConversationID: "conv-idle4",
		Status:         "idle",
		LastUpdatedAt:  now.Add(-96 * time.Hour).Format(time.RFC3339),
	})
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-tie-a",
		Title:          "[Task:core] Tie A",
		Kind:           "task",
		Scope:          "core",
		ConversationID: "conv-tie-a",
		Status:         "active",
		LastUpdatedAt:  now.Add(-time.Hour).Format(time.RFC3339),
	})
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-tie-b",
		Title:          "[Task:core] Tie B",
		Kind:           "task",
		Scope:          "core",
		ConversationID: "conv-tie-b",
		Status:         "active",
		LastUpdatedAt:  now.Add(-2 * time.Hour).Format(time.RFC3339),
	})

	pinAnchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-pin")
	fyiAnchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-pin-fyi")
	tl := kernel.TaskLinks{
		SchemaVersion: 1,
		Pins: map[string]kernel.TaskPin{
			pinAnchor: {TaskSlug: "task-pinned", At: now.Format(time.RFC3339)},
			fyiAnchor: {TaskSlug: "task-pinned", At: now.Format(time.RFC3339)},
		},
		Suppress:   map[string]kernel.TaskSuppress{},
		ReaderSeen: map[string]kernel.ReaderSeenEntry{},
	}

	ws := []workspace.SurfaceEntry{
		{
			Key: "core/git:/tmp/a", Name: "wt-a", WriterTask: "task-tie-a",
			Changes: []workspace.SurfaceChange{{ID: "acme/repo#10", State: workspace.ChangeInReview}},
		},
		{
			Key: "core/git:/tmp/b", Name: "wt-b", WriterTask: "task-tie-b",
			Changes: []workspace.SurfaceChange{{ID: "acme/repo#10", State: workspace.ChangeInReview}},
		},
		{
			Key: "core/git:/tmp/idle", Name: "wt-idle", WriterTask: "task-idle-4d",
			Changes: []workspace.SurfaceChange{{ID: "acme/repo#20", State: workspace.ChangeInReview}},
		},
	}

	// 1. Pinned tainted card with no stored decision promotes route_to_task to primary, moves open_thread to secondary as "Safe reader".
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "pin-1", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "gmail", Account: "work", ThreadKey: "thr-pin", Title: "Pinned mail",
		SuggestedSlug: "task-tie-a", // RT-2: must be ignored
	}, now)
	// 2. Hard tie (2 tasks share acme/repo#10) -> promotes route_pick to secondary, NOT duplicated in overflow.
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "tie-1", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "github", Account: "work", ThreadKey: "pr-10", Title: "PR 10 review",
		ConnectorAnchors: []string{"change:github:acme/repo#10", "change:github:42", "change:github:acme/repo#999"},
	}, now)
	// 3. Idle >72h hard match decays to soft (no visible route_to_task on card; goes to overflow).
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "idle-1", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "github", Account: "work", ThreadKey: "pr-20", Title: "PR 20 review",
		ConnectorAnchors: []string{"change:github:acme/repo#20"},
	}, now)
	// 4. LATER briefing pinned to task-pinned gets quiet `→ task-pinned` without increasing N (P7).
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "later-1", Tier: outbox.TierBriefRollup, Tainted: true, EmitterClass: "tainted",
		PrepCompleted: true, BodyMarkdown: "## FYI\nDetails on pinned thread.", BriefRelPath: "later-1.html",
		InShort:   "Short FYI",
		Connector: "gmail", Account: "work", ThreadKey: "thr-pin-fyi", Title: "FYI on pinned thread",
	}, now); err != nil {
		t.Fatal(err)
	}

	v, err := LoadView(vaultDir, now, ViewOptions{
		DeriveActions: true,
		TaskLinks:     &tl,
		Snapshot:      &Snapshot{Workspaces: ws, WorkspacesLoaded: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if v.Counts.N != 3 {
		t.Fatalf("P7: expected N=3 (LATER row not promoted), got %d", v.Counts.N)
	}
	// Check unmatched change recorded (acme/repo#999) and bare digits (42) skipped.
	if len(v.UnmatchedChanges) != 1 || v.UnmatchedChanges[0] != "change:github:acme/repo#999" {
		t.Fatalf("unexpected UnmatchedChanges: %+v", v.UnmatchedChanges)
	}
	byID := map[string]Card{}
	for _, c := range v.Decide {
		byID[c.ID] = c
	}
	// pin-1 (Case B2: pinned replyable gmail ask -> primary route_to_task, secondary draft_reply, overflow Safe reader)
	p1 := byID["pin-1"]
	var gotPrimRoute, gotSecDraft, gotOvfSafeReader bool
	for _, a := range p1.Actions {
		if a.Slot == "primary" && a.Verb == "route_to_task" && a.TargetSlug == "task-pinned" && a.Mode == "popover_note" {
			gotPrimRoute = true
		}
		if a.Slot == "secondary" && a.Verb == "draft_reply" && a.Label == "Draft reply" {
			gotSecDraft = true
		}
		if a.Slot == "overflow" && a.Verb == "open_thread" && a.Label == "Safe reader" {
			gotOvfSafeReader = true
		}
	}
	if !gotPrimRoute || !gotSecDraft || !gotOvfSafeReader {
		t.Fatalf("pin-1 expected primary route_to_task + secondary Draft reply + overflow Safe reader, got %+v", p1.Actions)
	}
	// tie-1
	t1 := byID["tie-1"]
	pickSec, pickOvf := 0, 0
	for _, a := range t1.Actions {
		if a.Verb == "route_pick" {
			if a.Slot == "secondary" {
				pickSec++
			} else if a.Slot == "overflow" {
				pickOvf++
			}
		}
	}
	if pickSec != 1 || pickOvf != 0 {
		t.Fatalf("tie-1 expected exactly 1 promoted route_pick in secondary and 0 in overflow, got sec=%d ovf=%d actions=%+v", pickSec, pickOvf, t1.Actions)
	}
	// idle-1
	i1 := byID["idle-1"]
	for _, a := range i1.Actions {
		if a.Verb == "route_to_task" && (a.Slot == "primary" || a.Slot == "secondary") {
			t.Fatalf("idle-1 (>72h) should decay hard -> soft, got visible action %+v", a)
		}
	}
	// later-1
	if len(v.Briefings) != 1 || v.Briefings[0].RouteAction == nil || v.Briefings[0].RouteAction.TargetSlug != "task-pinned" || !strings.HasPrefix(v.Briefings[0].RouteAction.Label, "→ ") {
		t.Fatalf("expected LATER briefing quiet route action -> task-pinned, got %+v", v.Briefings)
	}
}

func TestPhaseC_UnlinkFiledRulesPR5AndOpenSpace(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)

	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "q4-cutover",
		Title:          "[Task:ops] Q4 cutover",
		Kind:           "task",
		Scope:          "ops",
		ConversationID: "conv-q4",
		Status:         "active",
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	goals := []kernel.Goal{{
		Slug:      "q4-cutover",
		Title:     "Q4 Cutover",
		SpaceSlug: "q4-cutover-space",
		Status:    "active",
		WaitingOn: []kernel.WaitingOn{{
			ID:            "w1",
			Counterparty:  "Infra",
			Summary:       "Quota bump",
			Status:        "waiting",
			FollowUpAfter: now.Add(-2 * time.Hour).Format(time.RFC3339),
		}},
	}}

	anchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-fyi-1")
	askAnchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-ask-1")
	critAnchor := taint.CanonicalThreadAnchor("gmail", "work", "thr-crit-1")
	tl := kernel.TaskLinks{
		SchemaVersion: 1,
		Pins: map[string]kernel.TaskPin{
			anchor:    {TaskSlug: "q4-cutover", At: now.Format(time.RFC3339)},
			askAnchor: {TaskSlug: "q4-cutover", At: now.Format(time.RFC3339)},
		},
		FiledRules: []kernel.FiledRule{
			{ID: "fr-1", Anchor: anchor, TaskSlug: "q4-cutover", Label: "FYI thread", CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(7 * 24 * time.Hour).Format(time.RFC3339)},
			{ID: "fr-2", Anchor: critAnchor, TaskSlug: "q4-cutover", Label: "Crit thread", CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(7 * 24 * time.Hour).Format(time.RFC3339)},
			{ID: "fr-3", Anchor: askAnchor, TaskSlug: "q4-cutover", Label: "Ask thread", CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(7 * 24 * time.Hour).Format(time.RFC3339)},
		},
	}

	// Non-critical LATER briefing -> filed into Work Updates (N) + Hidden["filed"]++.
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "fyi-filed", Tier: outbox.TierBriefRollup, Tainted: true, EmitterClass: "tainted",
		PrepCompleted: true, BodyMarkdown: "Details", BriefRelPath: "fyi-filed.html", InShort: "Short",
		Connector: "gmail", Account: "work", ThreadKey: "thr-fyi-1", Title: "Weekly status",
	}, now)
	// Critical LATER briefing -> must NEVER be filed away.
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "fyi-crit", Tier: outbox.TierBriefRollup, Tainted: false, Critical: true, EmitterClass: "daemon",
		PrepCompleted: true, BodyMarkdown: "Details", BriefRelPath: "fyi-crit.html", InShort: "Short",
		Connector: "gmail", Account: "work", ThreadKey: "thr-crit-1", Title: "Critical status",
	}, now)
	// DECIDE card pinned to a thread with a FiledRule -> must NEVER be filed away, AND carries unlink_task in overflow + open_space via entityKey.
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ask-pinned", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "gmail", Account: "work", ThreadKey: "thr-ask-1", Title: "Action needed",
		EntityKey: "goal:q4-cutover",
	}, now)

	v, err := LoadView(vaultDir, now, ViewOptions{
		DeriveActions: true,
		TaskLinks:     &tl,
		Snapshot:      &Snapshot{Goals: goals, GoalsLoaded: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	// PR-5 conservation invariant must hold with Hidden["filed"].
	hiddenSum := 0
	for _, n := range v.Hidden {
		hiddenSum += n
	}
	if v.NonClosedCount != v.RenderedItemCount+hiddenSum {
		t.Fatalf("PR-5 violation with filed rule: nonClosed=%d rendered=%d hidden=%v", v.NonClosedCount, v.RenderedItemCount, v.Hidden)
	}
	if v.Hidden["filed"] != 1 || v.Counts.Filed != 1 {
		t.Fatalf("expected exactly 1 filed LATER item, got hidden=%v counts.Filed=%d", v.Hidden, v.Counts.Filed)
	}
	if len(v.FiledUpdates["q4-cutover"]) != 1 || v.FiledUpdates["q4-cutover"][0].Item.ID != "fyi-filed" {
		t.Fatalf("expected fyi-filed under FiledUpdates[q4-cutover], got %+v", v.FiledUpdates)
	}
	// Critical LATER and DECIDE must remain visible.
	foundAsk, foundUnlink, foundAskSpace, foundWaitSpace := false, false, false, false
	for _, c := range v.Decide {
		if c.ID == "ask-pinned" {
			foundAsk = true
			for _, a := range c.Actions {
				if a.Slot == "overflow" && a.Verb == "unlink_task" && a.TargetSlug == "q4-cutover" && a.TargetKey == askAnchor {
					foundUnlink = true
				}
				if a.Slot == "overflow" && a.Verb == "open_space" && a.TargetKey == "/living-spaces/q4-cutover-space" {
					foundAskSpace = true
				}
			}
		}
		if c.Kind == "wait" {
			for _, a := range c.Actions {
				if a.Slot == "overflow" && a.Verb == "open_space" && a.TargetKey == "/living-spaces/q4-cutover-space" {
					foundWaitSpace = true
				}
			}
		}
	}
	if !foundAsk || !foundUnlink || !foundAskSpace || !foundWaitSpace {
		t.Fatalf("Phase C checks failed: ask=%v unlink=%v askSpace=%v waitSpace=%v", foundAsk, foundUnlink, foundAskSpace, foundWaitSpace)
	}
}

func TestFormatTaskDisplayNameAndPickerLabels(t *testing.T) {
	cases := []struct {
		name     string
		task     kernel.ActiveTask
		maxRunes int
		want     string
	}{
		{
			name:     "strips bracket prefix and takeover suffix",
			task:     kernel.ActiveTask{TaskSlug: "takeover-5d18159a", Title: "[Task:billing] Wholesale Migration & 26-PR Stack (takeover)"},
			maxRunes: 52,
			want:     "Wholesale Migration & 26-PR Stack",
		},
		{
			name:     "strips tier/model suffix",
			task:     kernel.ActiveTask{TaskSlug: "triage-stage2", Title: "[Task:triage] Queue Triage Automation (deep/model-x-high)"},
			maxRunes: 52,
			want:     "Queue Triage Automation",
		},
		{
			name:     "falls back to slug when title empty",
			task:     kernel.ActiveTask{TaskSlug: "auth-v2-cutover", Title: ""},
			maxRunes: 32,
			want:     "auth-v2-cutover",
		},
		{
			name:     "truncates compact button label cleanly",
			task:     kernel.ActiveTask{TaskSlug: "conv-12345678", Title: "[Task:core] Very Long Human Readable Conversation Title For Testing"},
			maxRunes: 24,
			want:     "Very Long Human Readabl…",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FormatTaskDisplayName(tc.task, tc.maxRunes); got != tc.want {
				t.Fatalf("FormatTaskDisplayName(%q, %d) = %q, want %q", tc.task.Title, tc.maxRunes, got, tc.want)
			}
		})
	}

	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 23, 0, 0, 0, time.UTC)
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "takeover-deadbeef",
		Title:          "[Task:billing] Partner Wholesale Migration (takeover)",
		Kind:           "task",
		Scope:          "billing",
		ConversationID: "conv-wholesale",
		Status:         "active",
		LastUpdatedAt:  now.Format(time.RFC3339),
	})
	v, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if len(v.EligibleTasks) != 1 || v.EligibleTasks[0].TaskSlug != "takeover-deadbeef" || v.EligibleTasks[0].Label != "Partner Wholesale Migration" {
		t.Fatalf("expected human picker label for takeover task, got %+v", v.EligibleTasks)
	}
}

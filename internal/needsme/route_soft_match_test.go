package needsme

import (
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestSameScopeAloneDoesNotMatchAndSoftUnlinkSuppressesAllGuesses(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)

	// Register two active tasks sharing scope "payments" on distinct topics.
	for _, tk := range []kernel.ActiveTask{
		{
			TaskSlug:       "ios-msrp-mismatch",
			Kind:           "task",
			Scope:          "payments",
			Title:          "[Task:payments] iOS MSRP Mismatch",
			ConversationID: "conv-msrp",
			Status:         "active",
			LastUpdatedAt:  now.Add(-10 * time.Minute).Format(time.RFC3339),
		},
		{
			TaskSlug:       "grove-untriaged-audit",
			Kind:           "task",
			Scope:          "payments",
			Title:          "[Task:payments] Audit Grove Untriaged Queue",
			ConversationID: "conv-grove",
			Status:         "active",
			LastUpdatedAt:  now.Add(-20 * time.Minute).Format(time.RFC3339),
		},
	} {
		if err := kernel.RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}

	// 1. Brand-new unrelated email with the SAME scope ("payments") and zero topic overlap
	//    MUST NOT match either task (no whack-a-mole `same scope (payments)` false matches).
	unrelated, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ob-unrelated-sox",
		SourceSkill:   "inbox-triage",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Scope:         "payments",
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "th-sox-unrelated",
		Title:         "SOX Follow-Up: Fix tuple comma typo",
		Summary:       "Check trailing comma in config file.",
		Force:         true,
	}, now)
	if err != nil {
		t.Fatalf("outbox.Add(unrelated): %v", err)
	}

	// 2. Card with real topic-token overlap (>= 2 tokens) against two tasks via TopicHints:
	//    it matches softly AND its `Not this task` button uses wildcard "*" so one click
	//    silences all heuristic guesses instead of cycling to the second task.
	related, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ob-related-grove",
		SourceSkill:   "inbox-triage",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Scope:         "payments",
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "th-grove-related",
		Title:         "Weekly untriaged grove queue follow-up",
		Summary:       "Untriaged grove audit checklist",
		Force:         true,
	}, now)
	if err != nil {
		t.Fatalf("outbox.Add(related): %v", err)
	}

	hints := []TopicHint{
		{ConversationID: "conv-grove", Tokens: []string{"grove", "untriaged", "queue", "audit"}, Weight: 1.0},
		{ConversationID: "conv-msrp", Tokens: []string{"grove", "untriaged", "msrp"}, Weight: 1.0},
	}

	v, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true, Hints: hints})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if len(v.Decide) != 2 {
		t.Fatalf("expected 2 decide cards, got %d", len(v.Decide))
	}
	byID := make(map[string]Card, len(v.Decide))
	for _, c := range v.Decide {
		byID[c.ID] = c
	}

	cUnrel := byID[unrelated.ID]
	if cUnrel.MatchTier != "" || cUnrel.MatchedSlug != "" || cUnrel.MatchSummary != "" {
		t.Fatalf("unrelated same-scope card must NOT produce a soft match, got tier=%q slug=%q summary=%q",
			cUnrel.MatchTier, cUnrel.MatchedSlug, cUnrel.MatchSummary)
	}
	for _, a := range cUnrel.Actions {
		if a.Verb == "unlink_task" {
			t.Fatalf("unrelated card must not render Not this task overflow action: %+v", a)
		}
	}

	cRel := byID[related.ID]
	if cRel.MatchTier != "soft" || cRel.MatchedSlug != "grove-untriaged-audit" {
		t.Fatalf("expected soft topic-overlap match to grove-untriaged-audit, got tier=%q slug=%q", cRel.MatchTier, cRel.MatchedSlug)
	}
	foundWildcardUnlink := false
	for _, a := range cRel.Actions {
		if a.Verb == "unlink_task" {
			if a.TargetSlug != "*" {
				t.Fatalf("expected soft match unlink_task to suppress wildcard '*', got %q", a.TargetSlug)
			}
			foundWildcardUnlink = true
		}
	}
	if !foundWildcardUnlink {
		t.Fatalf("expected unlink_task action on soft-matched card")
	}

	// Clicking Not this task once (suppressing wildcard "*") clears ALL soft guesses immediately
	// (must NOT fall back to ios-msrp-mismatch!).
	anchor := taint.CanonicalThreadAnchor("gmail", "work", "th-grove-related")
	if err := kernel.AddSuppress(vaultDir, anchor, "*", now); err != nil {
		t.Fatalf("AddSuppress: %v", err)
	}
	v2, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true, Hints: hints})
	if err != nil {
		t.Fatalf("LoadView after suppress: %v", err)
	}
	for _, c := range v2.Decide {
		if c.ID == related.ID && (c.MatchTier != "" || c.MatchedSlug != "") {
			t.Fatalf("expected wildcard soft suppress to stop guessing immediately, got tier=%q slug=%q", c.MatchTier, c.MatchedSlug)
		}
	}
}

func TestSoftMatchTracksLiveTaskTitleRenameAndCompoundTokens(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 23, 3, 20, 0, 0, time.UTC)

	// 1. Register an older (>72h, <14d) task with a hyphenated scope ("bundle-svod") not present in
	//    top_of_mind.json, plus an active task initially titled "[Task:billing] Wholesale Migration".
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "conv-older-svod",
		Kind:           "task",
		Scope:          "bundle-svod",
		Title:          "[Task:bundle-svod] Streaming SVOD Isolation Launch",
		ConversationID: "conv-svod",
		Status:         "active",
		LastUpdatedAt:  now.Add(-5 * 24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "takeover-bundle",
		Kind:           "task",
		Scope:          "billing",
		Title:          "[Task:billing] Wholesale Migration",
		ConversationID: "conv-bundle",
		Status:         "active",
		LastUpdatedAt:  now.Add(-15 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	item, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ob-bundle-schema",
		SourceSkill:   "inbox-triage",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Scope:         "bundle",
		Connector:     "gchat",
		Account:       "work",
		ThreadKey:     "spaces/S1/threads/T1",
		Title:         "Bundle Phase 2 Streaming Ad-Free schema alignment doc",
		Summary:       "Confirm bundle streaming launch requirements before work starts.",
		Force:         true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Before rename: stale top_of_mind hint reflects old title "[Task:billing] Wholesale Migration".
	// Even with ZERO hints for conv-older-svod, live compound scope ("bundle-svod" -> "bundle") +
	// title ("Streaming", "Launch") match ob-bundle-schema directly.
	staleHints := []TopicHint{
		{
			ConversationID: "conv-bundle",
			Label:          "[Task:billing] Wholesale Migration",
			Tokens:         []string{"billing", "wholesale", "migration"},
			Weight:         80,
		},
	}
	v1, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true, Hints: staleHints})
	if err != nil {
		t.Fatal(err)
	}
	if len(v1.Decide) != 1 {
		t.Fatalf("expected 1 decide card, got %d", len(v1.Decide))
	}
	c1 := v1.Decide[0]
	if c1.MatchedSlug != "conv-older-svod" || c1.MatchTier != "soft" {
		t.Fatalf("expected live title/compound-scope match to conv-older-svod before rename, got slug=%q tier=%q summary=%q",
			c1.MatchedSlug, c1.MatchTier, c1.MatchSummary)
	}

	// 2. Rename takeover-bundle to "[Task:bundle] Streaming Hard Bundle Launch" while top_of_mind.json
	//    still holds the STALE hint label "[Task:billing] Wholesale Migration".
	//    Card mapping must IMMEDIATELY flip to takeover-bundle (higher score via scope boost + recency)
	//    AND bump card.Rev so keyed DOM patching repaints cleanly.
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "takeover-bundle",
		Kind:           "task",
		Scope:          "bundle",
		Title:          "[Task:bundle] Streaming Hard Bundle Launch",
		ConversationID: "conv-bundle",
		Status:         "active",
		LastUpdatedAt:  now.Add(-15 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	v2, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true, Hints: staleHints})
	if err != nil {
		t.Fatal(err)
	}
	c2 := v2.Decide[0]
	if c2.MatchedSlug != "takeover-bundle" || c2.MatchTier != "soft" {
		t.Fatalf("expected immediate re-match to renamed takeover-bundle, got slug=%q tier=%q summary=%q",
			c2.MatchedSlug, c2.MatchTier, c2.MatchSummary)
	}
	if c2.Rev == c1.Rev {
		t.Fatalf("expected card Rev digest to change on MatchSummary/label update: %q", c2.Rev)
	}
	if !strings.Contains(c2.MatchSummary, "Streaming Hard Bundle Launch") {
		t.Fatalf("expected MatchSummary to display new task title, got %q", c2.MatchSummary)
	}

	// 3. Rename takeover-bundle AWAY to an unrelated topic while staleHints STILL carry old tokens:
	//    stale hint tokens must be ignored once Label diverges from live task Title.
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "takeover-bundle",
		Kind:           "task",
		Scope:          "infra",
		Title:          "[Task:infra] Kernel Memory Tuning",
		ConversationID: "conv-bundle",
		Status:         "active",
		LastUpdatedAt:  now.Add(-15 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	staleBundleHint := []TopicHint{
		{
			ConversationID: "conv-bundle",
			Label:          "[Task:bundle] Streaming Hard Bundle Launch",
			Tokens:         []string{"bundle", "streaming", "hard", "launch"},
			Weight:         95,
		},
	}
	v3, err := LoadView(vaultDir, now, ViewOptions{DeriveActions: true, Hints: staleBundleHint})
	if err != nil {
		t.Fatal(err)
	}
	c3 := v3.Decide[0]
	if c3.MatchedSlug == "takeover-bundle" {
		t.Fatalf("stale pre-rename TopicHint tokens must not keep matching renamed task %s (summary=%q)", item.ID, c3.MatchSummary)
	}
	if c3.MatchedSlug != "conv-older-svod" {
		t.Fatalf("expected fallback to remaining matching task conv-older-svod, got %q", c3.MatchedSlug)
	}
}

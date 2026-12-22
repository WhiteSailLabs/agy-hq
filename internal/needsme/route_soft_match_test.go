package needsme

import (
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

package needsme

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestRFC0041_RecommendationIndependentOfInShortAndLikelyHandledHint(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 15, 30, 0, 0, time.UTC)

	longPrep := "Recommendation: approve the Q4 rollout window after confirming canary latency stays under 50ms — " +
		strings.Repeat("日本語テスト", 20)
	if utf8.RuneCountInString(longPrep) <= 160 {
		t.Fatalf("test fixture PrepSummary must exceed 160 runes")
	}

	items := []outbox.OutboxItem{
		{
			ID:                  "ask-rec-1",
			Tier:                outbox.TierInterrupt,
			Status:              outbox.StatusPending,
			Tainted:             true,
			PrepCompleted:       true,
			Connector:           "gmail",
			Account:             "work",
			ThreadKey:           "thr-rec-1",
			Title:               "Q4 rollout sign-off",
			InShort:             "Short summary that must not shadow PrepSummary",
			PrepSummary:         longPrep,
			LikelyHandledHint:   true,
			LikelyHandledReason: "already_replied: follow-up detected in thread",
			CreatedAt:           now.Add(-30 * time.Minute).Format(time.RFC3339),
			UpdatedAt:           now.Add(-10 * time.Minute).Format(time.RFC3339),
		},
		{
			ID:            "ask-no-prep",
			Tier:          outbox.TierInterrupt,
			Status:        outbox.StatusPending,
			Tainted:       false,
			PrepCompleted: true,
			Title:         "InShort only ask",
			InShort:       "Secondary body text only",
			PrepSummary:   "   ",
			CreatedAt:     now.Add(-20 * time.Minute).Format(time.RFC3339),
			UpdatedAt:     now.Add(-5 * time.Minute).Format(time.RFC3339),
		},
		{
			ID:                "fyi-rec-1",
			Tier:              outbox.TierBriefRollup,
			Status:            outbox.StatusPending,
			Tainted:           true,
			PrepCompleted:     true,
			BriefRelPath:      "memory/outbox/briefs/fyi-rec-1.html",
			Title:             "Weekly digest",
			InShort:           "Digest short line",
			PrepSummary:       "Skim metrics table before Friday sync.",
			LikelyHandledHint: true,
			CreatedAt:         now.Add(-1 * time.Hour).Format(time.RFC3339),
			UpdatedAt:         now.Add(-1 * time.Hour).Format(time.RFC3339),
		},
		{
			ID:                "wait-donor-1",
			Tier:              outbox.TierInterrupt,
			Status:            outbox.StatusPending,
			SourceSkill:       "pulse",
			Detector:          "D7:waiting_sla_breach",
			IncidentKey:       "pulse:wait:launch-q4:w1",
			Title:             "Waiting on Alice",
			PrepSummary:       "Nudge Alice with updated benchmark numbers.",
			LikelyHandledHint: true,
			CreatedAt:         now.Add(-2 * time.Hour).Format(time.RFC3339),
			UpdatedAt:         now.Add(-1 * time.Hour).Format(time.RFC3339),
		},
	}
	if err := outbox.WithOutboxLock(vaultDir, func() error {
		return outbox.SaveCanonicalUnlocked(vaultDir, items)
	}); err != nil {
		t.Fatal(err)
	}

	goals := []kernel.Goal{{
		Slug:   "launch-q4",
		Title:  "Launch Q4",
		Status: "active",
		WaitingOn: []kernel.WaitingOn{{
			ID:            "w1",
			Counterparty:  "Alice",
			Summary:       "Benchmark review",
			Status:        "waiting",
			FollowUpAfter: now.Add(-1 * time.Hour).Format(time.RFC3339),
		}},
	}}

	view, err := LoadView(vaultDir, now, ViewOptions{
		Snapshot: &Snapshot{Goals: goals, GoalsLoaded: true, WorkspacesLoaded: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Single-formula Counts.N invariant preserved.
	if view.Counts.N != view.Counts.S+view.Counts.A {
		t.Fatalf("Counts.N invariant broken: N=%d S=%d A=%d", view.Counts.N, view.Counts.S, view.Counts.A)
	}

	byID := make(map[string]Card, len(view.Decide))
	for _, c := range view.Decide {
		byID[c.ID] = c
	}

	c1, ok := byID["ask-rec-1"]
	if !ok {
		t.Fatalf("missing ask-rec-1 in Decide")
	}
	if c1.Body != "Short summary that must not shadow PrepSummary" {
		t.Fatalf("expected Body to keep InShort intact, got %q", c1.Body)
	}
	if c1.Recommendation == "" || c1.Recommendation == c1.Body {
		t.Fatalf("expected Recommendation independently derived from PrepSummary, got %q", c1.Recommendation)
	}
	if utf8.RuneCountInString(c1.Recommendation) > 160 || !strings.HasSuffix(c1.Recommendation, "...") {
		t.Fatalf("expected Recommendation <= 160 runes with '...' suffix, got len=%d %q", utf8.RuneCountInString(c1.Recommendation), c1.Recommendation)
	}
	if !c1.LikelyHandledHint || !c1.MootHint {
		t.Fatalf("expected LikelyHandledHint=true and MootHint=true on ask-rec-1, got likely=%v moot=%v", c1.LikelyHandledHint, c1.MootHint)
	}

	c2, ok := byID["ask-no-prep"]
	if !ok {
		t.Fatalf("missing ask-no-prep in Decide")
	}
	if c2.Recommendation != "" {
		t.Fatalf("expected empty Recommendation when PrepSummary is blank, got %q", c2.Recommendation)
	}
	if c2.Body != "Secondary body text only" {
		t.Fatalf("expected InShort preserved in Body, got %q", c2.Body)
	}
	if c2.LikelyHandledHint {
		t.Fatalf("expected LikelyHandledHint=false when unset")
	}

	cw, ok := byID["wait:launch-q4:w1"]
	if !ok {
		t.Fatalf("missing wait:launch-q4:w1 in Decide")
	}
	if cw.Recommendation != "Nudge Alice with updated benchmark numbers." || !cw.LikelyHandledHint {
		t.Fatalf("expected wait card to surface donor Recommendation & LikelyHandledHint, got rec=%q likely=%v", cw.Recommendation, cw.LikelyHandledHint)
	}

	if len(view.Briefings) != 1 {
		t.Fatalf("expected 1 LATER briefing, got %d", len(view.Briefings))
	}
	if view.Briefings[0].Recommendation != "Skim metrics table before Friday sync." || !view.Briefings[0].LikelyHandledHint {
		t.Fatalf("unexpected LATER briefing recommendation/hint: rec=%q likely=%v", view.Briefings[0].Recommendation, view.Briefings[0].LikelyHandledHint)
	}
}

func TestRFC0041_DeepResearchActionScopeAndSignRT9Exclusion(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 15, 30, 0, 0, time.UTC)

	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "src-task",
		Title:          "[Task:core] Source",
		Kind:           "task",
		Scope:          "core",
		ConversationID: "conv-src-1",
		Status:         "active",
		LastUpdatedAt:  now.Format(time.RFC3339),
	})

	propStandalone, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "external_action",
		Summary:        "Standalone sign proposal",
		Command:        "hq status",
		ConversationID: "conv-src-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	propSingleDonor, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Reply with donor",
		Command:    "hq status",
	})
	if err != nil {
		t.Fatal(err)
	}
	propMultiA, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Multi draft A",
		Command:    "hq status",
	})
	if err != nil {
		t.Fatal(err)
	}
	propMultiB, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Multi draft B",
		Command:    "hq doctor",
	})
	if err != nil {
		t.Fatal(err)
	}

	items := []outbox.OutboxItem{
		{
			ID: "sign-donor-single", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, ProposalIDs: []string{propSingleDonor.ID},
			Title: "Single sign donor", Summary: "s",
			CreatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339),
			UpdatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339),
		},
		{
			ID: "sign-donor-multi", Tier: outbox.TierBriefRollup, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, ProposalIDs: []string{propMultiA.ID, propMultiB.ID},
			Title: "Multi sign donor", Summary: "s",
			CreatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339),
			UpdatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339),
		},
		{
			ID: "decide-ask-1", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Title: "Review architecture RFC", Summary: "s",
			CreatedAt: now.Add(-20 * time.Minute).Format(time.RFC3339),
			UpdatedAt: now.Add(-20 * time.Minute).Format(time.RFC3339),
		},
		{
			ID: "later-fyi-1", Tier: outbox.TierBriefRollup, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, BriefRelPath: "memory/outbox/briefs/later-fyi-1.html",
			Title: "FYI report", Summary: "s",
			CreatedAt: now.Add(-25 * time.Minute).Format(time.RFC3339),
			UpdatedAt: now.Add(-25 * time.Minute).Format(time.RFC3339),
		},
		{
			ID: "later-notice-1", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			SourceSkill: "pulse", Title: "Notice item", Summary: "s",
			Decisions: []outbox.DecisionOption{{ID: "ack", Label: "Got it", Kind: outbox.ActionDismissHandled}},
			CreatedAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
			UpdatedAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
		},
		{
			ID: "later-idea-1", Tier: outbox.TierIdeasFeed, Status: outbox.StatusPending,
			Title: "Idea item", Summary: "s",
			CreatedAt: now.Add(-35 * time.Minute).Format(time.RFC3339),
			UpdatedAt: now.Add(-35 * time.Minute).Format(time.RFC3339),
		},
		{
			ID: "later-snoozed-1", Tier: outbox.TierInterrupt, Status: outbox.StatusSnoozed,
			SnoozeUntil: now.Add(4 * time.Hour).Format(time.RFC3339),
			Tainted:     true, PrepCompleted: true, Title: "Snoozed item", Summary: "s",
			CreatedAt: now.Add(-40 * time.Minute).Format(time.RFC3339),
			UpdatedAt: now.Add(-40 * time.Minute).Format(time.RFC3339),
		},
		{
			ID: "wait-donor-dr", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			SourceSkill: "pulse", Detector: "D7:waiting_sla_breach", IncidentKey: "pulse:wait:g1:w-donor",
			Title: "Overdue wait donor", Summary: "s",
			CreatedAt: now.Add(-45 * time.Minute).Format(time.RFC3339),
			UpdatedAt: now.Add(-45 * time.Minute).Format(time.RFC3339),
		},
	}
	if err := outbox.WithOutboxLock(vaultDir, func() error {
		return outbox.SaveCanonicalUnlocked(vaultDir, items)
	}); err != nil {
		t.Fatal(err)
	}

	goals := []kernel.Goal{{
		Slug:   "g1",
		Title:  "Goal 1",
		Status: "active",
		WaitingOn: []kernel.WaitingOn{
			{ID: "w-donor", Counterparty: "Bob", Status: "waiting", FollowUpAfter: now.Add(-1 * time.Hour).Format(time.RFC3339)},
			{ID: "w-nodonor", Counterparty: "Cara", Status: "waiting", FollowUpAfter: now.Add(-1 * time.Hour).Format(time.RFC3339)},
		},
	}}

	findDeepResearch := func(actions []CardAction) *CardAction {
		for i := range actions {
			if actions[i].Verb == "deep_research" {
				return &actions[i]
			}
		}
		return nil
	}

	for _, derive := range []bool{false, true} {
		view, err := LoadView(vaultDir, now, ViewOptions{
			DeriveActions: derive,
			Snapshot:      &Snapshot{Goals: goals, GoalsLoaded: true, WorkspacesLoaded: true},
		})
		if err != nil {
			t.Fatalf("LoadView(derive=%v): %v", derive, err)
		}
		if view.Counts.S != 4 || view.Counts.N != view.Counts.S+view.Counts.A {
			t.Fatalf("derive=%v unexpected counts: %+v (standalone=%s)", derive, view.Counts, propStandalone.ID)
		}

		// RT-9: SIGN cards, donors, and related rows MUST NEVER have deep_research or any mutate verb.
		for _, g := range view.SignGroups {
			if g.Donor != nil && findDeepResearch(g.Donor.Actions) != nil {
				t.Fatalf("derive=%v RT-9 violation: SignGroup.Donor %s has deep_research", derive, g.Donor.Item.ID)
			}
			for _, rel := range g.Related {
				if findDeepResearch(rel.Actions) != nil {
					t.Fatalf("derive=%v RT-9 violation: SignGroup.Related %s has deep_research", derive, rel.Item.ID)
				}
			}
			for _, r := range g.Rows {
				for _, a := range r.Actions {
					if a.Verb == "deep_research" || a.Class == "mutate" {
						t.Fatalf("derive=%v RT-9 violation: SIGN row %s has forbidden action %+v", derive, r.ID, a)
					}
				}
				if r.Donor != nil && findDeepResearch(r.Donor.Actions) != nil {
					t.Fatalf("derive=%v RT-9 violation: SignCard.Donor %s has deep_research", derive, r.Donor.Item.ID)
				}
			}
		}

		// DECIDE cards (RFC-0042 §2.1): unpinned ask emits deep_research (secondary when non-replyable, else overflow);
		// derived D7 wait cards omit dead deep_research (routing to Start task / Open goal in Work instead).
		var checkedAsk, checkedWaitDonor, checkedWaitNoDonor bool
		for _, c := range view.Decide {
			dr := findDeepResearch(c.Actions)
			switch c.ID {
			case "decide-ask-1":
				checkedAsk = true
				if dr == nil || dr.Label != "Deep Research" || (dr.Slot != "secondary" && dr.Slot != "overflow") || dr.Class != "mutate" || dr.Origin != "builtin" || dr.TargetKey != "decide-ask-1" {
					t.Fatalf("derive=%v unexpected deep_research on decide-ask-1: %+v", derive, dr)
				}
			case "wait:g1:w-donor":
				checkedWaitDonor = true
				if dr != nil {
					t.Fatalf("derive=%v RFC-0042 Case D wait card must not emit dead deep_research: %+v", derive, dr)
				}
			case "wait:g1:w-nodonor":
				checkedWaitNoDonor = true
				if dr != nil {
					t.Fatalf("derive=%v wait card without outbox donor must not emit deep_research: %+v", derive, dr)
				}
			}
		}
		if !checkedAsk || !checkedWaitDonor || !checkedWaitNoDonor {
			t.Fatalf("derive=%v missing expected Decide cards: ask=%v waitDonor=%v waitNoDonor=%v", derive, checkedAsk, checkedWaitDonor, checkedWaitNoDonor)
		}

		// LATER cards: Briefings, Notices, Ideas, Snoozed all include deep_research.
		laterChecks := []struct {
			name    string
			entries []ItemEntry
			wantID  string
		}{
			{"Briefings", view.Briefings, "later-fyi-1"},
			{"Notices", view.Notices, "later-notice-1"},
			{"Ideas", view.Ideas, "later-idea-1"},
			{"Snoozed", view.Snoozed, "later-snoozed-1"},
		}
		for _, lc := range laterChecks {
			if len(lc.entries) != 1 || lc.entries[0].Item.ID != lc.wantID {
				t.Fatalf("derive=%v expected 1 %s entry (%s), got %+v", derive, lc.name, lc.wantID, lc.entries)
			}
			dr := findDeepResearch(lc.entries[0].Actions)
			if dr == nil || dr.Label != "Deep Research" || dr.Slot != "quiet" || dr.Class != "mutate" || dr.Origin != "builtin" || dr.TargetKey != lc.wantID {
				t.Fatalf("derive=%v unexpected deep_research on LATER %s: %+v", derive, lc.name, dr)
			}
		}
	}
}

func TestRFC0041_BuildOpenCardIndexOrderingCapAndS8Sanitization(t *testing.T) {
	now := time.Date(2026, 12, 20, 18, 45, 30, 0, time.UTC)

	// 1. Empty vault: lock-free nil result without creating memory/.
	emptyVault := t.TempDir()
	emptyIdx, err := BuildOpenCardIndex(emptyVault, now)
	if err != nil {
		t.Fatalf("BuildOpenCardIndex(empty): %v", err)
	}
	if len(emptyIdx) != 0 {
		t.Fatalf("expected empty index, got %+v", emptyIdx)
	}
	if _, err := os.Stat(filepath.Join(emptyVault, "memory")); !os.IsNotExist(err) {
		t.Fatalf("expected BuildOpenCardIndex empty fast path not to create memory dir, err=%v", err)
	}

	// 2. Populated vault verifying lane ordering, tie-break, date-only format, <=80 runes, S-8, and closed exclusions.
	vaultDir := t.TempDir()
	propStandalone, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "messaging",
		Summary:    "SECRET_STANDALONE_APPROVAL_CMD",
		Command:    "hq gchat send --to=spaces/TEST_SECRET --body=sensitive",
	})
	if err != nil {
		t.Fatal(err)
	}
	propWithDonor, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "messaging",
		Summary:    "Send draft reply to Alice",
		Command:    "hq gchat send --to=spaces/TEST_ROOM --body=reply",
	})
	if err != nil {
		t.Fatal(err)
	}
	propMulti1, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Multi approval 1",
		Command:    "hq status",
	})
	if err != nil {
		t.Fatal(err)
	}
	propMulti2, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Multi approval 2",
		Command:    "hq doctor",
	})
	if err != nil {
		t.Fatal(err)
	}

	longUnicodeTitle := "Quarterly launch readiness — " + strings.Repeat("更新確認", 25)
	advTitle := fmt.Sprintf("Follow up on\n\t%s sha %s prefix %s", propWithDonor.ID, propWithDonor.SHA256, propWithDonor.SHA256[:12])

	items := []outbox.OutboxItem{
		// DECIDE items (two share identical UpdatedAt to verify ascending ID tie-break).
		{
			ID: "dec-tie-b", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Connector: "gmail", Account: "work", ThreadKey: "thr-b",
			Title: longUnicodeTitle, Revision: 3,
			CreatedAt: "2026-12-19T08:00:00Z", UpdatedAt: "2026-12-20T10:00:00Z",
		},
		{
			ID: "dec-tie-a", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_1",
			Title: "Tie break alpha", Revision: 2,
			Decisions: []outbox.DecisionOption{{ID: "opt-secret", Label: "DECISION_PAYLOAD_SECRET", Kind: outbox.ActionPromoteGoal}},
			CreatedAt: "2026-12-19T09:00:00Z", UpdatedAt: "2026-12-20T10:00:00Z",
		},
		{
			ID: "dec-newest", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Connector: "github", Account: "work", ThreadKey: "acme/repo#42",
			Title: advTitle, Revision: 0, // tests Revision normalized to 1 + S-8 title scrub
			CreatedAt: "2026-12-20T12:00:00Z", UpdatedAt: "2026-12-20T16:15:45Z",
		},
		// SIGN donor cards (single + multi-proposal donor; multi donor must appear ONCE).
		{
			ID: "sign-donor-old", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Connector: "gmail", Account: "work", ThreadKey: "thr-sign-1",
			ProposalIDs: []string{propWithDonor.ID}, Title: "Draft reply for Alice", Revision: 2,
			CreatedAt: "2026-12-19T05:00:00Z", UpdatedAt: "2026-12-19T06:30:00Z",
		},
		{
			ID: "sign-donor-multi", Tier: outbox.TierBriefRollup, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Connector: "gmail", Account: "work", ThreadKey: "thr-sign-2",
			ProposalIDs: []string{propMulti1.ID, propMulti2.ID}, Title: "Two pending drafts thread", Revision: 4,
			CreatedAt: "2026-12-20T01:00:00Z", UpdatedAt: "2026-12-20T07:00:00Z",
		},
		// LATER items (FYI, Notice, Idea, Snoozed).
		{
			ID: "later-fyi", Tier: outbox.TierBriefRollup, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, BriefRelPath: "memory/outbox/briefs/later-fyi.html",
			Connector: "gmail", Account: "work", ThreadKey: "thr-fyi", Title: "FYI weekly",
			CreatedAt: "2026-12-20T05:00:00Z", UpdatedAt: "2026-12-20T05:00:00Z",
		},
		{
			ID: "later-snoozed", Tier: outbox.TierInterrupt, Status: outbox.StatusSnoozed,
			SnoozeUntil: now.Add(6 * time.Hour).Format(time.RFC3339),
			Tainted:     true, PrepCompleted: true, Connector: "gmail", Account: "work", ThreadKey: "thr-snz",
			Title:     "Snoozed follow-up",
			CreatedAt: "2026-12-19T12:00:00Z", UpdatedAt: "2026-12-20T14:00:00Z",
		},
		// Closed, dismissed, handled, expired, silent_ledger, stale -> MUST be excluded!
		{
			ID: "closed-dismissed", Tier: outbox.TierInterrupt, Status: outbox.StatusDismissed,
			Tainted: true, PrepCompleted: true, Title: "Dismissed card",
			CreatedAt: "2026-12-20T17:00:00Z", UpdatedAt: "2026-12-20T17:00:00Z",
		},
		{
			ID: "closed-handled", Tier: outbox.TierInterrupt, Status: outbox.StatusActedHandled,
			Tainted: true, PrepCompleted: true, Title: "Handled card",
			CreatedAt: "2026-12-20T17:00:00Z", UpdatedAt: "2026-12-20T17:00:00Z",
		},
		{
			ID: "closed-expired", Tier: outbox.TierInterrupt, Status: outbox.StatusExpired,
			Tainted: true, PrepCompleted: true, Title: "Expired card",
			CreatedAt: "2026-12-20T17:00:00Z", UpdatedAt: "2026-12-20T17:00:00Z",
		},
		{
			ID: "hidden-ledger", Tier: outbox.TierSilentLedger, Status: outbox.StatusDelivered,
			Title: "Silent ledger row", CreatedAt: "2026-12-20T17:00:00Z", UpdatedAt: "2026-12-20T17:00:00Z",
		},
		{
			ID: "stale-old-ask", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Title: "Stale 80h ask",
			CreatedAt: now.Add(-80 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
		},
	}
	if err := outbox.WithOutboxLock(vaultDir, func() error {
		return outbox.SaveCanonicalUnlocked(vaultDir, items)
	}); err != nil {
		t.Fatal(err)
	}

	idx, err := BuildOpenCardIndex(vaultDir, now)
	if err != nil {
		t.Fatalf("BuildOpenCardIndex: %v", err)
	}

	wantOrder := []struct {
		id   string
		lane string
		date string
	}{
		{"dec-newest", "DECIDE", "2026-12-20"},
		{"dec-tie-a", "DECIDE", "2026-12-20"},
		{"dec-tie-b", "DECIDE", "2026-12-20"},
		{"sign-donor-multi", "SIGN", "2026-12-20"},
		{"sign-donor-old", "SIGN", "2026-12-19"},
		{"later-snoozed", "LATER", "2026-12-20"},
		{"later-fyi", "LATER", "2026-12-20"},
	}
	if len(idx) != len(wantOrder) {
		t.Fatalf("expected %d entries, got %d: %+v", len(wantOrder), len(idx), idx)
	}

	reDateOnly := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	for i, w := range wantOrder {
		got := idx[i]
		if got.ID != w.id || got.Lane != w.lane || got.UpdatedDate != w.date {
			t.Fatalf("entry[%d]: want (%s, %s, %s), got (%s, %s, %s)", i, w.id, w.lane, w.date, got.ID, got.Lane, got.UpdatedDate)
		}
		if !reDateOnly.MatchString(got.UpdatedDate) {
			t.Fatalf("entry[%d] UpdatedDate must be YYYY-MM-DD only, got %q", i, got.UpdatedDate)
		}
		if utf8.RuneCountInString(got.Title) > 80 {
			t.Fatalf("entry[%d] Title exceeds 80 runes (%d): %q", i, utf8.RuneCountInString(got.Title), got.Title)
		}
		if strings.ContainsAny(got.Title, "\n\r\t") {
			t.Fatalf("entry[%d] Title contains control whitespace: %q", i, got.Title)
		}
		if got.Revision < 1 {
			t.Fatalf("entry[%d] expected Revision >= 1, got %d", i, got.Revision)
		}
	}
	// Check multi-byte truncation specifically on dec-tie-b.
	if !strings.HasSuffix(idx[2].Title, "...") || utf8.RuneCountInString(idx[2].Title) != 80 {
		t.Fatalf("expected dec-tie-b Title truncated to 80 runes with '...', got len=%d %q", utf8.RuneCountInString(idx[2].Title), idx[2].Title)
	}

	// Strict S-8 verification over entire serialized JSON payload.
	rawJSON, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	payload := string(rawJSON)
	for _, forbidden := range []string{
		propStandalone.ID,
		propStandalone.SHA256,
		propStandalone.SHA256[:12],
		propWithDonor.ID,
		propWithDonor.SHA256,
		propWithDonor.SHA256[:12],
		propMulti1.ID,
		propMulti1.SHA256,
		propMulti1.SHA256[:12],
		propMulti2.ID,
		propMulti2.SHA256,
		propMulti2.SHA256[:12],
		"SECRET_STANDALONE_APPROVAL_CMD",
		"hq gchat send",
		"DECISION_PAYLOAD_SECRET",
	} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("S-8 violation: BuildOpenCardIndex JSON leaked forbidden token %q in %s", forbidden, payload)
		}
	}

	// 3. Hard cap of 25 entries across >25 open cards (DECIDE prioritized over SIGN over LATER).
	capVault := t.TempDir()
	capProp, err := approvals.CreateWithOptions(capVault, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Cap test proposal",
		Command:    "hq status",
	})
	if err != nil {
		t.Fatal(err)
	}
	var capItems []outbox.OutboxItem
	// 15 DECIDE cards
	for i := 0; i < 15; i++ {
		ts := now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339)
		capItems = append(capItems, outbox.OutboxItem{
			ID: fmt.Sprintf("cap-dec-%02d", i), Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, Title: fmt.Sprintf("Decide %02d", i),
			CreatedAt: ts, UpdatedAt: ts,
		})
	}
	// 1 SIGN donor
	capItems = append(capItems, outbox.OutboxItem{
		ID: "cap-sign-00", Tier: outbox.TierInterrupt, Status: outbox.StatusPending,
		Tainted: true, PrepCompleted: true, ProposalIDs: []string{capProp.ID}, Title: "Sign donor",
		CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
	})
	// 20 LATER cards (total 36 open cards -> must cap at 25: 15 DECIDE + 1 SIGN + 9 newest LATER).
	for i := 0; i < 20; i++ {
		ts := now.Add(-time.Duration(i) * time.Minute).Format(time.RFC3339)
		capItems = append(capItems, outbox.OutboxItem{
			ID: fmt.Sprintf("cap-later-%02d", i), Tier: outbox.TierBriefRollup, Status: outbox.StatusPending,
			Tainted: true, PrepCompleted: true, BriefRelPath: fmt.Sprintf("memory/outbox/briefs/cap-later-%02d.html", i),
			Title: fmt.Sprintf("Later %02d", i), CreatedAt: ts, UpdatedAt: ts,
		})
	}
	if err := outbox.WithOutboxLock(capVault, func() error {
		return outbox.SaveCanonicalUnlocked(capVault, capItems)
	}); err != nil {
		t.Fatal(err)
	}

	capIdx, err := BuildOpenCardIndex(capVault, now)
	if err != nil {
		t.Fatalf("BuildOpenCardIndex(cap): %v", err)
	}
	if len(capIdx) != MaxOpenCardIndexEntries {
		t.Fatalf("expected cap=%d entries, got %d", MaxOpenCardIndexEntries, len(capIdx))
	}
	// First 15 must be DECIDE, index 15 must be SIGN, indices 16..24 must be newest 9 LATER (cap-later-00..08).
	for i := 0; i < 15; i++ {
		if capIdx[i].Lane != "DECIDE" || capIdx[i].ID != fmt.Sprintf("cap-dec-%02d", i) {
			t.Fatalf("capIdx[%d] = %+v, want DECIDE cap-dec-%02d", i, capIdx[i], i)
		}
	}
	if capIdx[15].Lane != "SIGN" || capIdx[15].ID != "cap-sign-00" {
		t.Fatalf("capIdx[15] = %+v, want SIGN cap-sign-00", capIdx[15])
	}
	for i := 0; i < 9; i++ {
		got := capIdx[16+i]
		if got.Lane != "LATER" || got.ID != fmt.Sprintf("cap-later-%02d", i) {
			t.Fatalf("capIdx[%d] = %+v, want LATER cap-later-%02d", 16+i, got, i)
		}
	}
}

package outbox

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
)

func TestCrossThreadAppendFreezeSnoozedProtectionAndIdempotency(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "messaging",
		Summary:     "Reply to vendor",
		Command:     "echo send",
		CommandArgv: []string{"echo", "send"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Create primary tainted card (Gmail) with all 15 immutable fields populated + snoozed.
	primary, cooled, err := AddWithOptions(vaultDir, OutboxItem{
		ID:               "card-inc-1",
		SourceSkill:      "inbox-triage",
		SourceConvID:     "conv-0",
		Tier:             TierInterrupt,
		Tainted:          true,
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "th-inc-1",
		Title:            "Q4 Release Freeze Sign-off",
		Summary:          "Original release freeze request.",
		PrepCompleted:    true,
		PrepSummary:      "Approve after QA check passes.",
		InShort:          "Release sign-off due today.",
		WhyNow:           "Cut window closes at 17:00 UTC.",
		DeadlineAt:       now.Add(5 * time.Hour).Format(time.RFC3339),
		RelevantUntil:    now.Add(6 * time.Hour).Format(time.RFC3339),
		BodyMarkdown:     "# Original brief",
		ProposalIDs:      []string{prop.ID},
		Decisions:        []DecisionOption{{ID: "app", Label: "Approve", Kind: ActionApproveProposal, ProposalID: prop.ID}},
		Evidence:         []EvidenceRef{{Label: "Release Doc", URL: "https://example.com/release"}},
		ConnectorAnchors: []string{"thread:gmail:111"},
		ProcessedItemIDs: []string{"gmail:work:m1"},
	}, AddOptions{}, now)
	if err != nil || cooled {
		t.Fatalf("Add primary: err=%v cooled=%v", err, cooled)
	}
	// Mark ConsoleSurfacedAt and StatusSnoozed to prove both FirstSurfacedAt and StatusSnoozed stay frozen!
	surfTS := now.Add(time.Minute).Format(time.RFC3339)
	snoozeTS := now.Add(4 * time.Hour).Format(time.RFC3339)
	if err := WithOutboxLock(vaultDir, func() error {
		all, _ := LoadAllUnlocked(vaultDir)
		all[0].ConsoleSurfacedAt = surfTS
		all[0].Status = StatusSnoozed
		all[0].SnoozeUntil = snoozeTS
		return SaveCanonicalUnlocked(vaultDir, all)
	}); err != nil {
		t.Fatal(err)
	}
	before, _ := GetByID(vaultDir, primary.ID)

	// 2. Crash-window idempotency: re-adding with already-recorded ProcessedItemID returns existing card as strict no-op.
	dupNoop, dupCooled, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:      "inbox-triage",
		SourceConvID:     "conv-1",
		Tier:             TierInterrupt,
		Tainted:          true,
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "th-inc-1",
		Title:            "Duplicate replay",
		Summary:          "Should be ignored",
		ProcessedItemIDs: []string{"gmail:work:m1"},
	}, AddOptions{UpdateExisting: true}, now.Add(2*time.Minute))
	if err != nil || dupCooled || dupNoop.ID != before.ID || dupNoop.Revision != before.Revision || len(dupNoop.Updates) != 0 {
		t.Fatalf("expected ProcessedItemIDs idempotent no-op, got item=%+v cooled=%v err=%v", dupNoop, dupCooled, err)
	}

	// 3. Merge 3 cross-connector follow-up items from ONE batch (conv-batch-1) into card-inc-1 via --target-card.
	//    Attempt to mutate ALL 15 frozen fields (Title, Summary, PrepSummary, InShort, WhyNow, DeadlineAt,
	//    RelevantUntil, Tier, Status, BodyMarkdown, ProposalIDs, Decisions, Evidence, Connector/Account/ThreadKey).
	followUps := []struct {
		conn, acct, th, itemID, anchor, sum string
	}{
		{"gchat", "work", "spaces/TEST_ROOM", "gchat:work:m2", "gchat:222", "QA confirmed green in chat"},
		{"github", "work", "org/repo#42", "github:work:m3", "thread:github:333", "Release PR #42 approved"},
		{"jira", "work", "REL-99", "jira:work:m4", "thread:jira:444", "Ticket REL-99 ready for sign-off"},
	}
	for idx, f := range followUps {
		upd, c, err := AddWithOptions(vaultDir, OutboxItem{
			SourceSkill:      "inbox-triage",
			SourceConvID:     "conv-batch-1",
			Tier:             TierSilentLedger, // MUST NOT downgrade Tier!
			Tainted:          true,
			Connector:        f.conn,
			Account:          f.acct,
			ThreadKey:        f.th,
			Title:            "POISONED TITLE",
			Summary:          "POISONED SUMMARY",
			PrepSummary:      "POISONED PREP",
			InShort:          "POISONED SHORT",
			WhyNow:           "POISONED WHY",
			DeadlineAt:       now.Add(1 * time.Minute).Format(time.RFC3339),
			RelevantUntil:    now.Add(1 * time.Minute).Format(time.RFC3339),
			BodyMarkdown:     "# POISONED BRIEF",
			ProposalIDs:      []string{"prop-poison"},
			Evidence:         []EvidenceRef{{Label: "Evil", URL: "https://example.com/evil"}},
			ConnectorAnchors: []string{f.anchor},
			ProcessedItemIDs: []string{f.itemID},
		}, AddOptions{
			UpdateExisting:    true,
			UpdateSummary:     f.sum,
			TargetCardID:      primary.ID,
			PinnedOpenCardIDs: []string{primary.ID},
		}, now.Add(time.Duration(3+idx)*time.Minute))
		if err != nil || c {
			t.Fatalf("cross-thread append %d (%s): err=%v cooled=%v", idx, f.conn, err, c)
		}
		if upd.Status != StatusSnoozed || upd.SnoozeUntil != snoozeTS {
			t.Fatalf("B5.3 violation: cross-thread append woke StatusSnoozed: status=%s snooze=%s", upd.Status, upd.SnoozeUntil)
		}
	}

	merged, _ := GetByID(vaultDir, primary.ID)
	// Verify all 15 frozen fields remained byte-identical!
	if merged.Title != before.Title || merged.Summary != before.Summary || merged.PrepSummary != before.PrepSummary ||
		merged.InShort != before.InShort || merged.WhyNow != before.WhyNow || merged.DeadlineAt != before.DeadlineAt ||
		merged.RelevantUntil != before.RelevantUntil || merged.Tier != before.Tier || merged.Status != StatusSnoozed ||
		merged.BriefRelPath != before.BriefRelPath || len(merged.ProposalIDs) != 1 || merged.ProposalIDs[0] != prop.ID ||
		len(merged.Decisions) != 1 || len(merged.Evidence) != 1 || merged.Evidence[0].URL != "https://example.com/release" ||
		merged.ConsoleSurfacedAt != surfTS || merged.Connector != "gmail" || merged.Account != "work" || merged.ThreadKey != "th-inc-1" {
		t.Fatalf("immutable fields mutated during cross-thread append:\nbefore=%+v\nafter=%+v", before, merged)
	}
	if len(merged.Updates) != 3 || len(merged.RelatedThreads) != 3 || len(merged.ConnectorAnchors) != 4 || len(merged.ProcessedItemIDs) != 4 {
		t.Fatalf("expected 3 updates, 3 relatedThreads, 4 anchors, 4 processedItemIDs; got u=%d rt=%v ca=%v pi=%v",
			len(merged.Updates), merged.RelatedThreads, merged.ConnectorAnchors, merged.ProcessedItemIDs)
	}
	if !strings.HasPrefix(merged.Updates[0].Summary, "[gchat:work spaces/TEST_ROOM]") {
		t.Fatalf("expected provenance tag on cross-thread update, got %q", merged.Updates[0].Summary)
	}

	// 4. Refusal checks: unpinned card, untainted card, duplicate same-conv/same-thread without ProcessedItemIDs, MaxItemUpdates.
	if _, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage", SourceConvID: "conv-x", Tier: TierInterrupt, Tainted: true,
		Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_OTHER", Title: "x", Summary: "y",
	}, AddOptions{TargetCardID: primary.ID, PinnedOpenCardIDs: []string{"other-card"}}, now.Add(10*time.Minute)); err == nil {
		t.Fatalf("expected unpinned target card refused")
	}

	untainted, _, err := Add(vaultDir, OutboxItem{
		ID: "card-clean-1", SourceSkill: "pulse", Tier: TierInterrupt, Title: "Clean card", Summary: "Trusted",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage", SourceConvID: "conv-x", Tier: TierInterrupt, Tainted: true,
		Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_OTHER", Title: "x", Summary: "y",
	}, AddOptions{TargetCardID: untainted.ID, PinnedOpenCardIDs: []string{untainted.ID}}, now.Add(10*time.Minute)); err == nil {
		t.Fatalf("expected cross-trust-partition --target-card refused")
	}

	// Same SourceConvID + same ThreadRef twice without ProcessedItemIDs -> 2nd refused.
	if _, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage", SourceConvID: "conv-dup", Tier: TierInterrupt, Tainted: true,
		Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_DUP", Title: "x", Summary: "first",
	}, AddOptions{TargetCardID: primary.ID, PinnedOpenCardIDs: []string{primary.ID}}, now.Add(11*time.Minute)); err != nil {
		t.Fatalf("first conv-dup append failed: %v", err)
	}
	if _, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage", SourceConvID: "conv-dup", Tier: TierInterrupt, Tainted: true,
		Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_DUP", Title: "x", Summary: "second",
	}, AddOptions{TargetCardID: primary.ID, PinnedOpenCardIDs: []string{primary.ID}}, now.Add(12*time.Minute)); err == nil {
		t.Fatalf("expected duplicate cross-thread merge from same SourceConvID+ThreadRef refused")
	}

	// Fill up to MaxItemUpdates (10) -> 11th refused.
	for i := 5; i <= MaxItemUpdates; i++ {
		if _, _, err := AddWithOptions(vaultDir, OutboxItem{
			SourceSkill: "inbox-triage", SourceConvID: fmt.Sprintf("conv-fill-%d", i), Tier: TierInterrupt, Tainted: true,
			Connector: "gchat", Account: "work", ThreadKey: fmt.Sprintf("spaces/TEST_FILL_%d", i), Title: "x", Summary: "fill",
		}, AddOptions{TargetCardID: primary.ID, PinnedOpenCardIDs: []string{primary.ID}}, now.Add(time.Duration(15+i)*time.Minute)); err != nil {
			t.Fatalf("fill update %d failed: %v", i, err)
		}
	}
	if _, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage", SourceConvID: "conv-overflow", Tier: TierInterrupt, Tainted: true,
		Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_FILL_OVER", Title: "x", Summary: "overflow",
	}, AddOptions{TargetCardID: primary.ID, PinnedOpenCardIDs: []string{primary.ID}}, now.Add(30*time.Minute)); err == nil {
		t.Fatalf("expected 11th cross-thread update past MaxItemUpdates refused")
	}
}

func TestSixRing0FloodActorWaveGuardrailsAndPromotionCharging(t *testing.T) {
	// 1. Per-batch cap (5) + rolling hourly (8) + same-thread LATER->DECIDE promotion charging (B5.1 & B5.2).
	t.Run("BatchHourlyAndPromotionCharging", func(t *testing.T) {
		vaultDir := t.TempDir()
		now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

		// Batch 1 emits 6 distinct known-sender urgent items -> 1..5 DECIDE, #6 spilled to LATER + 1 untainted overflow card.
		b1Actors := []string{
			"user1@example.com",
			"user2@example.org",
			"user3@example.net",
			"user4@partner.io",
			"user5@company.com",
			"user6@acme.com",
		}
		for i := 1; i <= 6; i++ {
			it, cooled, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill:   "inbox-triage",
				SourceConvID:  "batch-1",
				Tier:          TierInterrupt,
				Tainted:       true,
				Connector:     "gmail",
				Account:       "work",
				ThreadKey:     fmt.Sprintf("b1-th-%d", i),
				Title:         fmt.Sprintf("Urgent item %d", i),
				Summary:       "Action required",
				PrepCompleted: true,
			}, AddOptions{
				AuthenticatedActor: b1Actors[i-1],
				ActorDomainKnown:   true,
			}, now.Add(time.Duration(i)*time.Second))
			if err != nil || cooled {
				t.Fatalf("batch-1 item %d: err=%v cooled=%v", i, err, cooled)
			}
			if i <= 5 && it.Tier != TierInterrupt {
				t.Fatalf("expected item %d in TierInterrupt, got %s (%s)", i, it.Tier, it.DowngradedBy)
			}
			if i == 6 && (it.Tier != TierBriefRollup || it.DowngradedBy != "batch_interrupt_cap") {
				t.Fatalf("expected item 6 capped by batch_interrupt_cap, got tier=%s downgradedBy=%s", it.Tier, it.DowngradedBy)
			}
		}

		// Verify 1 untainted overflow card exists in DECIDE without lock-rank panic.
		all, err := LoadAll(vaultDir)
		if err != nil {
			t.Fatal(err)
		}
		foundBatchCard := false
		for _, ex := range all {
			if !ex.Tainted && ex.IncidentKey == "guardrail:batch_overflow:batch-1" && ex.Tier == TierInterrupt && ex.PrepCompleted {
				foundBatchCard = true
			}
		}
		if !foundBatchCard {
			t.Fatalf("expected untainted guardrail:batch_overflow:batch-1 DECIDE card")
		}

		// Batch 2 adds 2 more interrupts (hourly=7), then promotes a LATER item to DECIDE (hourly=8 -> permitted!),
		// then tries to promote a 2nd LATER item to DECIDE (hourly=8 >= 8 -> blocked by decide_budget_overflow!).
		b2Actors := []string{"b2user1@domain.com", "b2user2@yourdomain.com"}
		for i := 1; i <= 2; i++ {
			it, _, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill:   "inbox-triage",
				SourceConvID:  "batch-2",
				Tier:          TierInterrupt,
				Tainted:       true,
				Connector:     "gmail",
				Account:       "work",
				ThreadKey:     fmt.Sprintf("b2-th-%d", i),
				Title:         fmt.Sprintf("Batch 2 urgent %d", i),
				Summary:       "Action",
				PrepCompleted: true,
			}, AddOptions{
				AuthenticatedActor: b2Actors[i-1],
				ActorDomainKnown:   true,
			}, now.Add(2*time.Minute+time.Duration(i)*time.Second))
			if err != nil || it.Tier != TierInterrupt {
				t.Fatalf("batch-2 item %d: tier=%s err=%v", i, it.Tier, err)
			}
		}

		// Seed 2 LATER items on distinct threads.
		for i := 1; i <= 2; i++ {
			_, _, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill:  "inbox-triage",
				SourceConvID: "batch-2",
				Tier:         TierBriefRollup,
				Tainted:      true,
				Connector:    "gmail",
				Account:      "work",
				ThreadKey:    fmt.Sprintf("later-th-%d", i),
				Title:        fmt.Sprintf("Later item %d", i),
				Summary:      "Initially FYI",
			}, AddOptions{ActorDomainKnown: true}, now.Add(3*time.Minute+time.Duration(i)*time.Second))
			if err != nil {
				t.Fatal(err)
			}
		}
		// Promote later-th-1 -> consumes 8th hourly slot and succeeds!
		prom1, _, err := AddWithOptions(vaultDir, OutboxItem{
			SourceSkill:   "inbox-triage",
			SourceConvID:  "batch-2",
			Tier:          TierInterrupt,
			Tainted:       true,
			Connector:     "gmail",
			Account:       "work",
			ThreadKey:     "later-th-1",
			Title:         "Later item 1 escalated",
			Summary:       "Now urgent",
			PrepCompleted: true,
		}, AddOptions{
			UpdateExisting:     true,
			AuthenticatedActor: "esc1@fidelity.com",
			ActorDomainKnown:   true,
		}, now.Add(4*time.Minute))
		if err != nil || prom1.Tier != TierInterrupt || prom1.PromotedToDecideAt == "" {
			t.Fatalf("expected 8th hourly slot promotion to succeed, got tier=%s promAt=%q err=%v", prom1.Tier, prom1.PromotedToDecideAt, err)
		}
		// Promote later-th-2 -> 9th hourly slot -> BLOCKED by decide_budget_overflow!
		prom2, _, err := AddWithOptions(vaultDir, OutboxItem{
			SourceSkill:   "inbox-triage",
			SourceConvID:  "batch-2",
			Tier:          TierInterrupt,
			Tainted:       true,
			Connector:     "gmail",
			Account:       "work",
			ThreadKey:     "later-th-2",
			Title:         "Later item 2 escalated",
			Summary:       "Also urgent",
			PrepCompleted: true,
		}, AddOptions{
			UpdateExisting:     true,
			AuthenticatedActor: "esc2@example.com",
			ActorDomainKnown:   true,
		}, now.Add(5*time.Minute))
		if err != nil || prom2.Tier != TierBriefRollup || prom2.DowngradedBy != "decide_budget_overflow" {
			t.Fatalf("expected 9th hourly promotion blocked by decide_budget_overflow, got tier=%s downgradedBy=%s err=%v", prom2.Tier, prom2.DowngradedBy, err)
		}

		// Verify budget_capped metric recorded with reason=hourly and untainted budget overflow card exists.
		metrics.FlushVault(vaultDir)
		bRecs := metrics.ReadRecords(vaultDir, time.Now().UTC().Add(-time.Hour), time.Now().UTC().Add(time.Hour))
		sawBatchCap, sawHourlyCap := false, false
		for _, r := range bRecs {
			if r.Name == "proactive.funnel.budget_capped" {
				if r.Attrs["reason"] == "batch" {
					sawBatchCap = true
				}
				if r.Attrs["reason"] == "hourly" {
					sawHourlyCap = true
				}
			}
		}
		if !sawBatchCap || !sawHourlyCap {
			t.Fatalf("expected budget_capped metrics for batch & hourly, got batch=%v hourly=%v recs=%+v", sawBatchCap, sawHourlyCap, bRecs)
		}
		all2, _ := LoadAll(vaultDir)
		foundBudgetCard := false
		for _, ex := range all2 {
			if !ex.Tainted && ex.IncidentKey == "guardrail:decide_budget:2026-12-20" && ex.Tier == TierInterrupt {
				foundBudgetCard = true
			}
		}
		if !foundBudgetCard {
			t.Fatalf("expected untainted guardrail:decide_budget:2026-12-20 DECIDE card")
		}
	})

	// 2. Per-actor 2/h + forge bot per-repo partitioning + gchat per-room + webmail per-sender (no domain bundling).
	t.Run("PerActorForgeBotGChatAndWebmailPartitioning", func(t *testing.T) {
		vaultDir := t.TempDir()
		now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

		// Same actor 3x -> 3rd capped by sender_burst_cap.
		for i := 1; i <= 3; i++ {
			it, _, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill: "inbox-triage", SourceConvID: fmt.Sprintf("c-%d", i),
				Tier: TierInterrupt, Tainted: true, Connector: "gmail", Account: "work",
				ThreadKey: fmt.Sprintf("alice-th-%d", i), Title: fmt.Sprintf("Ping %d", i), Summary: "hi",
			}, AddOptions{
				AuthenticatedActor:  "alice@acme.com",
				ActorDomainKnown:    true,
				MaxTaintedDecideHr:  50,
				MaxTaintedDecideDay: 50,
			}, now.Add(time.Duration(i)*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if i <= 2 && it.Tier != TierInterrupt {
				t.Fatalf("expected actor item %d allowed, got %s (%s)", i, it.Tier, it.DowngradedBy)
			}
			if i == 3 && (it.Tier != TierBriefRollup || it.DowngradedBy != "sender_burst_cap") {
				t.Fatalf("expected 3rd same-actor item capped by sender_burst_cap, got %s (%s)", it.Tier, it.DowngradedBy)
			}
		}

		// Forge bot (noreply@github.com) across 3 distinct repos -> ALL 3 pass without crashing into 2/h or same-domain wave!
		for i := 1; i <= 3; i++ {
			it, _, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill: "inbox-triage", SourceConvID: fmt.Sprintf("gh-%d", i),
				Tier: TierInterrupt, Tainted: true, Connector: "github", Account: "work",
				Scope: fmt.Sprintf("org/repo%d", i), EntityKey: fmt.Sprintf("org/repo%d/pull/%d", i, i),
				ThreadKey: fmt.Sprintf("org/repo%d#%d", i, i), Title: fmt.Sprintf("PR review %d", i), Summary: "review",
			}, AddOptions{
				AuthenticatedActor:  "noreply@github.com",
				ActorDomainKnown:    true,
				MaxTaintedDecideHr:  50,
				MaxTaintedDecideDay: 50,
			}, now.Add(time.Duration(10+i)*time.Minute))
			if err != nil || it.Tier != TierInterrupt {
				t.Fatalf("expected forge bot repo %d allowed, got tier=%s downgradedBy=%s err=%v", i, it.Tier, it.DowngradedBy, err)
			}
		}

		// Shared public webmail (gmail.com): 3 distinct known senders -> ALL 3 pass without domain bundling!
		for i, sender := range []string{"alice@gmail.com", "bob@gmail.com", "sender@gmail.com"} {
			it, _, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill: "inbox-triage", SourceConvID: fmt.Sprintf("wm-%d", i),
				Tier: TierInterrupt, Tainted: true, Connector: "gmail", Account: "personal",
				ThreadKey: fmt.Sprintf("wm-th-%d", i), Title: fmt.Sprintf("Family note %d", i), Summary: "hello",
			}, AddOptions{
				AuthenticatedActor:  sender,
				ActorDomainKnown:    true,
				MaxTaintedDecideHr:  50,
				MaxTaintedDecideDay: 50,
			}, now.Add(time.Duration(20+i)*time.Minute))
			if err != nil || it.Tier != TierInterrupt {
				t.Fatalf("expected webmail sender %s allowed without domain bundling, got tier=%s downgradedBy=%s err=%v", sender, it.Tier, it.DowngradedBy, err)
			}
		}

		// GChat room partitioning: 3 messages across 2 rooms (2 in TEST_A, 1 in TEST_B) pass; 3rd in TEST_A caps!
		gchatCases := []struct {
			room string
			th   string
			want string
		}{
			{"spaces/TEST_A/threads/1", "spaces/TEST_A/threads/1", TierInterrupt},
			{"spaces/TEST_A/threads/2", "spaces/TEST_A/threads/2", TierInterrupt},
			{"spaces/TEST_B/threads/1", "spaces/TEST_B/threads/1", TierInterrupt},
			{"spaces/TEST_A/threads/3", "spaces/TEST_A/threads/3", TierBriefRollup},
		}
		for i, gc := range gchatCases {
			it, _, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill: "inbox-triage", SourceConvID: fmt.Sprintf("gc-%d", i),
				Tier: TierInterrupt, Tainted: true, Connector: "gchat", Account: "work",
				ThreadKey: gc.th, Title: fmt.Sprintf("Chat %d", i), Summary: "ping",
			}, AddOptions{
				AuthenticatedActor:  gc.room,
				ActorDomainKnown:    true,
				MaxTaintedDecideHr:  50,
				MaxTaintedDecideDay: 50,
			}, now.Add(time.Duration(30+i)*time.Minute))
			if err != nil || it.Tier != gc.want {
				t.Fatalf("gchat case %d (%s): want tier=%s, got tier=%s downgradedBy=%s err=%v", i, gc.room, gc.want, it.Tier, it.DowngradedBy, err)
			}
		}
	})

	// 3. Wave breaker: same non-webmail external domain (>=3 in 15m) & unseen external domains (#3+ in batch/15m), zero retroactive demotion!
	t.Run("WaveBreakerSameDomainAndUnseenDomains", func(t *testing.T) {
		vaultDir := t.TempDir()
		now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

		// 3a. Same non-webmail domain: #1 and #2 stay DECIDE, #3 held in LATER with domain_burst_cap + warning card.
		var firstTwoIDs []string
		for i := 1; i <= 3; i++ {
			it, _, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill: "inbox-triage", SourceConvID: "wave-1",
				Tier: TierInterrupt, Tainted: true, Connector: "gmail", Account: "work",
				ThreadKey: fmt.Sprintf("dom-th-%d", i), Title: fmt.Sprintf("Vendor promo %d", i), Summary: "sale",
			}, AddOptions{
				AuthenticatedActor: fmt.Sprintf("rep%d@evil.com", i),
				ActorDomain:        "evil.com",
				ActorDomainKnown:   true,
			}, now.Add(time.Duration(i)*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if i <= 2 {
				if it.Tier != TierInterrupt {
					t.Fatalf("expected #1/#2 in TierInterrupt, got %s", it.Tier)
				}
				firstTwoIDs = append(firstTwoIDs, it.ID)
			} else if it.Tier != TierBriefRollup || it.DowngradedBy != "domain_burst_cap" {
				t.Fatalf("expected #3 held by domain_burst_cap, got tier=%s downgradedBy=%s", it.Tier, it.DowngradedBy)
			}
		}
		// Zero retroactive demotion check: #1 and #2 must STILL be TierInterrupt!
		for _, id := range firstTwoIDs {
			got, _ := GetByID(vaultDir, id)
			if got.Tier != TierInterrupt {
				t.Fatalf("expected zero retroactive demotion on %s, got tier=%s", id, got.Tier)
			}
		}

		// 3b. Unseen external domains (#3+ in batch/15m): #1 and #2 from unknown school/clinic pass; #3 held!
		vault2 := t.TempDir()
		unseenDomains := []string{"example.com", "example.org", "example.net"}
		for i := 1; i <= 3; i++ {
			dom := unseenDomains[i-1]
			it, _, err := AddWithOptions(vault2, OutboxItem{
				SourceSkill: "inbox-triage", SourceConvID: "wave-unseen",
				Tier: TierInterrupt, Tainted: true, Connector: "gmail", Account: "personal",
				ThreadKey: fmt.Sprintf("un-th-%d", i), Title: fmt.Sprintf("External %d", i), Summary: "msg",
			}, AddOptions{
				AuthenticatedActor: "info@" + dom,
				ActorDomain:        dom,
				ActorDomainKnown:   false,
			}, now.Add(time.Duration(i)*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if i <= 2 && it.Tier != TierInterrupt {
				t.Fatalf("expected unseen #%d allowed in DECIDE, got %s (%s)", i, it.Tier, it.DowngradedBy)
			}
			if i == 3 && (it.Tier != TierBriefRollup || it.DowngradedBy != "domain_burst_cap") {
				t.Fatalf("expected unseen #3 held by domain_burst_cap, got tier=%s downgradedBy=%s", it.Tier, it.DowngradedBy)
			}
		}
	})

	// 4. Rolling daily tainted DECIDE budget (custom small cap=3 to test daily cap cleanly).
	t.Run("DailyDecideBudget", func(t *testing.T) {
		vaultDir := t.TempDir()
		now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
		dayActors := []string{"u1@example.com", "u2@example.org", "u3@example.net", "u4@partner.io"}
		for i := 1; i <= 4; i++ {
			// Spread 2h apart so hourly cap never trips, only daily cap (3) trips on #4!
			ts := now.Add(time.Duration(i*2) * time.Hour)
			it, _, err := AddWithOptions(vaultDir, OutboxItem{
				SourceSkill: "inbox-triage", SourceConvID: fmt.Sprintf("day-b-%d", i),
				Tier: TierInterrupt, Tainted: true, Connector: "gmail", Account: "work",
				ThreadKey: fmt.Sprintf("day-th-%d", i), Title: fmt.Sprintf("Day item %d", i), Summary: "hi",
			}, AddOptions{
				AuthenticatedActor:  dayActors[i-1],
				ActorDomainKnown:    true,
				MaxInterruptsBatch:  5,
				MaxTaintedDecideHr:  8,
				MaxTaintedDecideDay: 3,
			}, ts)
			if err != nil {
				t.Fatal(err)
			}
			if i <= 3 && it.Tier != TierInterrupt {
				t.Fatalf("expected day item %d allowed, got %s", i, it.Tier)
			}
			if i == 4 && (it.Tier != TierBriefRollup || it.DowngradedBy != "decide_budget_overflow") {
				t.Fatalf("expected 4th item hit daily decide_budget_overflow, got %s (%s)", it.Tier, it.DowngradedBy)
			}
		}
	})
}

func TestSettleCardCorroboratedUncorroboratedAndMootHint(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)

	// Untainted card must be refused by SettleCard.
	cleanCard, _, err := Add(vaultDir, OutboxItem{
		ID: "clean-settle", SourceSkill: "pulse", Tier: TierInterrupt, Title: "Clean", Summary: "s",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := SettleCard(vaultDir, cleanCard.ID, "already_replied", "ev", true, now); err == nil {
		t.Fatalf("expected SettleCard to refuse untainted card")
	}

	// Tainted card with live pending proposal must be refused by SettleCard.
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "messaging",
		Summary:     "Reply",
		Command:     "echo reply",
		CommandArgv: []string{"echo", "reply"},
	})
	if err != nil {
		t.Fatal(err)
	}
	propCard, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID: "tainted-prop", SourceSkill: "inbox-triage", Tier: TierInterrupt, Tainted: true,
		Connector: "gmail", Account: "work", ThreadKey: "th-prop", Title: "Has proposal", Summary: "s",
		ProposalIDs: []string{prop.ID}, PrepCompleted: true,
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := SettleCard(vaultDir, propCard.ID, "already_replied", "msg-1", true, now); err == nil {
		t.Fatalf("expected SettleCard to refuse card with live pending proposal")
	}

	// Uncorroborated SettleCard -> sets LikelyHandledHint + LikelyHandledReason (<=140 runes), Classify sets MootHint=true!
	cardHint, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID: "tainted-hint", SourceSkill: "inbox-triage", Tier: TierInterrupt, Tainted: true,
		Connector: "gmail", Account: "work", ThreadKey: "th-hint", Title: "Maybe handled", Summary: "s",
		PrepCompleted: true,
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	longEv := strings.Repeat("x", 200)
	hinted, settled, err := SettleCard(vaultDir, cardHint.ID, "already_replied", longEv, false, now.Add(time.Minute))
	if err != nil || settled || !hinted.LikelyHandledHint || hinted.Status != StatusPending {
		t.Fatalf("unexpected uncorroborated SettleCard: settled=%v item=%+v err=%v", settled, hinted, err)
	}
	if len([]rune(hinted.LikelyHandledReason)) > 140 {
		t.Fatalf("expected LikelyHandledReason <= 140 runes, got %d", len([]rune(hinted.LikelyHandledReason)))
	}
	cls := Classify(hinted, ClassifyContext{}, now.Add(2*time.Minute))
	if cls.Disposition != DispAsk || !cls.MootHint {
		t.Fatalf("expected Classify to keep DispAsk with MootHint=true for LikelyHandledHint, got %+v", cls)
	}

	// Corroborated SettleCard -> transitions to StatusActedHandled (undoable via PrevStatus) + emits settled_handled metric.
	cardCorr, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID: "tainted-corr", SourceSkill: "inbox-triage", Tier: TierInterrupt, Tainted: true,
		Connector: "github", Account: "work", ThreadKey: "org/repo#77", Title: "PR #77 review", Summary: "s",
		PrepCompleted: true,
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	closedCard, settled2, err := SettleCard(vaultDir, cardCorr.ID, "pr_merged", "PR #77 merged", true, now.Add(3*time.Minute))
	if err != nil || !settled2 || closedCard.Status != StatusActedHandled || closedCard.PrevStatus != StatusPending ||
		closedCard.DismissReason != "auto_resolved_by_followup" || closedCard.AutoClosedAt == "" || closedCard.ActionResult != "PR #77 merged" {
		t.Fatalf("unexpected corroborated SettleCard: settled=%v item=%+v err=%v", settled2, closedCard, err)
	}
	metrics.FlushVault(vaultDir)
	sRecs := metrics.ReadRecords(vaultDir, time.Now().UTC().Add(-time.Hour), time.Now().UTC().Add(time.Hour))
	settledCount := 0
	for _, r := range sRecs {
		if r.Name == "proactive.funnel.settled_handled" {
			settledCount += int(r.Value)
		}
	}
	if settledCount != 1 {
		t.Fatalf("expected proactive.funnel.settled_handled == 1, got %d", settledCount)
	}
	undone, err := UndoResolve(vaultDir, cardCorr.ID, closedCard.PrevStatus, now.Add(4*time.Minute))
	if err != nil || undone.Status != StatusPending {
		t.Fatalf("expected UndoResolve to restore settled card, got %+v err=%v", undone, err)
	}
}

func TestUntaintedDeepResearchPrepFieldsOnlyException(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)

	// Daemon-emitted untainted card WITHOUT IncidentKey/EntityKey.
	daemonCard, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID:           "daemon-card-1",
		SourceSkill:  "pulse",
		Tier:         TierInterrupt,
		Critical:     true,
		Title:        "Original Daemon Title",
		Summary:      "Original Daemon Summary",
		EmitterClass: "daemon",
		ProposalIDs:  []string{"prop-orig"},
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Regular auto caller WITHOUT ResearchTargetCardID must NOT overwrite daemon card.
	other, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:  "work-ahead-prep",
		Tier:         TierBriefRollup,
		Title:        "Auto Attempt",
		Summary:      "Should not touch daemon card",
		EmitterClass: "auto",
	}, AddOptions{UpdateExisting: true}, now.Add(time.Minute))
	if err != nil || other.ID == daemonCard.ID {
		t.Fatalf("expected auto caller without ResearchTargetCardID not to overwrite daemon card")
	}

	// 2. User-authorized Deep Research auto caller WITH ResearchTargetCardID updates ONLY prep fields!
	researched, cooled, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:   "work-ahead-prep",
		Tier:          TierSilentLedger, // MUST be ignored!
		Critical:      false,            // MUST be ignored!
		Title:         "MUTATED TITLE",  // MUST be ignored!
		Summary:       "MUTATED SUM",    // MUST be ignored!
		EmitterClass:  "auto",
		PrepCompleted: true,
		PrepSummary:   "Root cause traced to commit abc123.",
		BodyMarkdown:  "# Deep Research Findings\nDetailed trace.",
		Evidence:      []EvidenceRef{{Label: "Commit", URL: "https://github.com/org/repo/commit/abc123"}},
		ProposalIDs:   []string{"prop-injected"}, // MUST be ignored!
	}, AddOptions{
		UpdateExisting:       true,
		UpdateSummary:        "Completed deep research",
		ResearchTargetCardID: daemonCard.ID,
	}, now.Add(2*time.Minute))
	if err != nil || cooled || researched.ID != daemonCard.ID {
		t.Fatalf("Deep Research update failed: item=%+v cooled=%v err=%v", researched, cooled, err)
	}
	if researched.Title != "Original Daemon Title" || researched.Summary != "Original Daemon Summary" ||
		researched.Tier != TierInterrupt || !researched.Critical || researched.Status != StatusPending ||
		len(researched.ProposalIDs) != 1 || researched.ProposalIDs[0] != "prop-orig" {
		t.Fatalf("B6.4 violation: non-prep fields mutated on untainted daemon card: %+v", researched)
	}
	if !researched.PrepCompleted || researched.PrepSummary != "Root cause traced to commit abc123." ||
		researched.BriefRelPath == "" || len(researched.Evidence) != 1 || len(researched.Updates) != 1 {
		t.Fatalf("expected prep fields updated by Deep Research: %+v", researched)
	}
}

func TestOBS2FunnelMetricsEmissionWithoutDoubleCounting(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// Seed 3 interrupts: 1 surfaces, 1 dropped by learned_rule, 1 dropped by generic gate.
	for _, tc := range []struct {
		id, title string
	}{
		{"m-surf", "Surface me"},
		{"m-learned", "Learned suppress me"},
		{"m-gate", "Gate drop me"},
	} {
		if _, _, err := Add(vaultDir, OutboxItem{
			ID: tc.id, SourceSkill: "inbox-triage", Tier: TierInterrupt, Title: tc.title, Summary: "s",
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	prevGate := RegisteredEditorialGate
	defer func() { RegisteredEditorialGate = prevGate }()
	RegisteredEditorialGate = func(_ context.Context, _ string, it OutboxItem, _ time.Time) EditorialGateDecision {
		switch it.ID {
		case "m-learned":
			return EditorialGateDecision{Verdict: "drop", Reason: "learned_rule: Suppress: promo"}
		case "m-gate":
			return EditorialGateDecision{Verdict: "drop", Reason: "deterministic_drop"}
		default:
			return EditorialGateDecision{Verdict: "surface", Reason: "deterministic_pass"}
		}
	}

	del, err := DispatchPendingInterruptsUnified(vaultDir, now.Add(time.Second), func(OutboxItem, string) (DispatchSurfaceOutcome, error) {
		return DispatchSurfaceOutcome{ConsoleSurfaced: true}, nil
	})
	if err != nil || len(del) != 1 || del[0].ID != "m-surf" {
		t.Fatalf("expected 1 surfaced interrupt, got %+v err=%v", del, err)
	}

	metrics.FlushVault(vaultDir)
	recs := metrics.ReadRecords(vaultDir, now.Add(-time.Hour), now.Add(time.Hour))
	counts := make(map[string]int)
	for _, r := range recs {
		counts[r.Name] += int(r.Value)
	}
	if counts["proactive.funnel.surfaced_decide"] != 1 {
		t.Fatalf("expected surfaced_decide == 1 (no double-count), got %d (all=%v)", counts["proactive.funnel.surfaced_decide"], counts)
	}
	if counts["proactive.funnel.dropped_learned_rule"] != 1 {
		t.Fatalf("expected dropped_learned_rule == 1, got %d (all=%v)", counts["proactive.funnel.dropped_learned_rule"], counts)
	}
	if counts["proactive.funnel.dropped_gate"] != 1 {
		t.Fatalf("expected dropped_gate == 1, got %d (all=%v)", counts["proactive.funnel.dropped_gate"], counts)
	}
}

func TestCrossBatchLaterPromotionChargesPerBatchCap(t *testing.T) {
	vaultDir := t.TempDir()
	t0 := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	actors := []string{
		"s1@example.com",
		"s2@example.org",
		"s3@example.net",
		"s4@partner.io",
		"s5@company.com",
		"s6@acme.com",
		"s7@domain.com",
	}
	// Seed 7 LATER items created in distinct earlier batches.
	for i, actor := range actors {
		_, _, err := AddWithOptions(vaultDir, OutboxItem{
			Tier:         TierBriefRollup,
			SourceSkill:  "inbox-triage",
			SourceConvID: fmt.Sprintf("conv-earlier-%d", i+1),
			Tainted:      true,
			Connector:    "gmail",
			Account:      "primary",
			ThreadKey:    fmt.Sprintf("promo-cross-%02d", i+1),
			Title:        fmt.Sprintf("Earlier Later %02d", i+1),
			Summary:      "Initially FYI",
		}, AddOptions{
			AuthenticatedActor: actor,
			ActorDomainKnown:   true,
		}, t0.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("seed later %d: %v", i+1, err)
		}
	}

	// Promote all 7 in ONE new batch ("conv-batch-promote") with generous hourly/daily caps so
	// ONLY MaxInterruptsBatch (5) should trip on promotions #6 and #7.
	t1 := t0.Add(15 * time.Minute)
	promoted := 0
	batchCapped := 0
	for i, actor := range actors {
		it, _, err := AddWithOptions(vaultDir, OutboxItem{
			Tier:          TierInterrupt,
			SourceSkill:   "inbox-triage",
			SourceConvID:  "conv-batch-promote",
			Tainted:       true,
			Connector:     "gmail",
			Account:       "primary",
			ThreadKey:     fmt.Sprintf("promo-cross-%02d", i+1),
			Title:         fmt.Sprintf("Escalated %02d", i+1),
			Summary:       "Now urgent",
			PrepCompleted: true,
			PrepSummary:   "Act now",
		}, AddOptions{
			UpdateExisting:      true,
			AuthenticatedActor:  actor,
			ActorDomainKnown:    true,
			MaxInterruptsBatch:  5,
			MaxTaintedDecideHr:  20,
			MaxTaintedDecideDay: 50,
		}, t1.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("promote %d: %v", i+1, err)
		}
		if it.Tier == TierInterrupt {
			promoted++
			if it.PromotedByConvID != "conv-batch-promote" {
				t.Fatalf("expected PromotedByConvID=conv-batch-promote on promoted item %d, got %q", i+1, it.PromotedByConvID)
			}
		}
		if it.DowngradedBy == "batch_interrupt_cap" {
			batchCapped++
		}
	}
	if promoted != 5 || batchCapped != 2 {
		t.Fatalf("expected promoted=5 batchCapped=2 across cross-batch LATER->DECIDE promotions, got promoted=%d batchCapped=%d", promoted, batchCapped)
	}

	// Verify untainted guardrail:batch_overflow:conv-batch-promote overflow card was upserted.
	all, err := LoadAll(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	foundOverflow := false
	for _, ex := range all {
		if !ex.Tainted && ex.IncidentKey == "guardrail:batch_overflow:conv-batch-promote" && ex.Tier == TierInterrupt && ex.PrepCompleted {
			foundOverflow = true
		}
	}
	if !foundOverflow {
		t.Fatalf("expected untainted guardrail:batch_overflow:conv-batch-promote card to be upserted")
	}
}

func TestUnseenDomainWaveBreakerExcludesWebmailForgeBotAndGChat(t *testing.T) {
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

	// Case A: 3 different @gmail.com senders with ActorDomainKnown=false must NOT collide on domain_burst_cap.
	vGmail := t.TempDir()
	for i, sender := range []string{"alice@gmail.com", "bob@gmail.com", "sender@gmail.com"} {
		it, _, err := AddWithOptions(vGmail, OutboxItem{
			Tier:          TierInterrupt,
			SourceSkill:   "inbox-triage",
			SourceConvID:  "conv-wm",
			Tainted:       true,
			Connector:     "gmail",
			Account:       "primary",
			ThreadKey:     fmt.Sprintf("gm-unseen-%d", i),
			Title:         fmt.Sprintf("Personal urgent %d", i),
			Summary:       "Urgent",
			PrepCompleted: true,
		}, AddOptions{
			AuthenticatedActor: sender,
			ActorDomain:        "",
			ActorDomainKnown:   false,
		}, now.Add(time.Duration(i)*time.Minute))
		if err != nil || it.Tier != TierInterrupt {
			t.Fatalf("gmail #%d (%s): want TierInterrupt, got tier=%s down=%q err=%v", i+1, sender, it.Tier, it.DowngradedBy, err)
		}
	}

	// Case B: 3 noreply@github.com PRs across 3 different repos with ActorDomainKnown=false (with and without explicit ActorDomain="github.com") must NOT collide.
	for _, explicitDom := range []string{"", "github.com"} {
		vGH := t.TempDir()
		for i, repoTK := range []string{"acme/api#101", "acme/web#202", "acme/infra#303"} {
			it, _, err := AddWithOptions(vGH, OutboxItem{
				Tier:          TierInterrupt,
				SourceSkill:   "inbox-triage",
				SourceConvID:  "conv-gh",
				Tainted:       true,
				Connector:     "github",
				Account:       "primary",
				ThreadKey:     repoTK,
				EntityKey:     repoTK,
				Title:         "PR " + repoTK,
				Summary:       "Review requested",
				PrepCompleted: true,
			}, AddOptions{
				AuthenticatedActor: "noreply@github.com",
				ActorDomain:        explicitDom,
				ActorDomainKnown:   false,
			}, now.Add(time.Duration(i)*time.Minute))
			if err != nil || it.Tier != TierInterrupt {
				t.Fatalf("github (ActorDomain=%q) #%d (%s): want TierInterrupt, got tier=%s down=%q err=%v", explicitDom, i+1, repoTK, it.Tier, it.DowngradedBy, err)
			}
		}
	}

	// Case C: 3 different gchat rooms with ActorDomainKnown=false must NOT collide on domain_burst_cap.
	vChat := t.TempDir()
	for i, room := range []string{"spaces/TEST_R1/threads/1", "spaces/TEST_R2/threads/1", "spaces/TEST_R3/threads/1"} {
		it, _, err := AddWithOptions(vChat, OutboxItem{
			Tier:          TierInterrupt,
			SourceSkill:   "inbox-triage",
			SourceConvID:  "conv-chat",
			Tainted:       true,
			Connector:     "gchat",
			Account:       "work",
			ThreadKey:     room,
			Title:         fmt.Sprintf("Room ping %d", i),
			Summary:       "Need input",
			PrepCompleted: true,
		}, AddOptions{
			AuthenticatedActor: room,
			ActorDomain:        "",
			ActorDomainKnown:   false,
		}, now.Add(time.Duration(i)*time.Minute))
		if err != nil || it.Tier != TierInterrupt {
			t.Fatalf("gchat #%d (%s): want TierInterrupt, got tier=%s down=%q err=%v", i+1, room, it.Tier, it.DowngradedBy, err)
		}
	}

	// Case D: 3 unseen external domains STILL trigger domain_burst_cap on #3!
	vExt := t.TempDir()
	for i, dom := range []string{"example.com", "example.org", "example.net"} {
		it, _, err := AddWithOptions(vExt, OutboxItem{
			Tier:          TierInterrupt,
			SourceSkill:   "inbox-triage",
			SourceConvID:  "conv-ext",
			Tainted:       true,
			Connector:     "gmail",
			Account:       "primary",
			ThreadKey:     fmt.Sprintf("ext-unseen-%d", i),
			Title:         fmt.Sprintf("Cold outreach %d", i),
			Summary:       "Pitch",
			PrepCompleted: true,
		}, AddOptions{
			AuthenticatedActor: "info@" + dom,
			ActorDomain:        dom,
			ActorDomainKnown:   false,
		}, now.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 && it.Tier != TierInterrupt {
			t.Fatalf("unseen external #%d (%s): want TierInterrupt, got tier=%s down=%q", i+1, dom, it.Tier, it.DowngradedBy)
		}
		if i == 2 && (it.Tier != TierBriefRollup || it.DowngradedBy != "domain_burst_cap") {
			t.Fatalf("unseen external #3 (%s): want domain_burst_cap, got tier=%s down=%q", dom, it.Tier, it.DowngradedBy)
		}
	}
}

func TestCrossThreadAppendRefusesCrossCardProcessedItemReuseWhilePreservingSameCardIdempotency(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 17, 30, 0, 0, time.UTC)

	card1, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID:               "card-merge-1",
		SourceSkill:      "inbox-triage",
		SourceConvID:     "conv-0",
		Tier:             TierInterrupt,
		Tainted:          true,
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "th-merge-1",
		Title:            "Incident One",
		Summary:          "First incident",
		PrepCompleted:    true,
		ProcessedItemIDs: []string{"gmail:work:m1"},
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	card2, _, err := AddWithOptions(vaultDir, OutboxItem{
		ID:               "card-merge-2",
		SourceSkill:      "inbox-triage",
		SourceConvID:     "conv-0",
		Tier:             TierInterrupt,
		Tainted:          true,
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "th-merge-2",
		Title:            "Incident Two",
		Summary:          "Second incident",
		PrepCompleted:    true,
		ProcessedItemIDs: []string{"gmail:work:m2"},
	}, AddOptions{}, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	pinned := []string{card1.ID, card2.ID}

	// 1. Cross-thread append gchat:work:msg-99 onto card1 -> succeeds (Revision 1 -> 2).
	upd1, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:      "inbox-triage",
		SourceConvID:     "conv-merge-1",
		Tier:             TierInterrupt,
		Tainted:          true,
		Connector:        "gchat",
		Account:          "work",
		ThreadKey:        "spaces/TEST_MERGE/threads/t9",
		Summary:          "Related chat follow-up",
		ProcessedItemIDs: []string{"gchat:work:msg-99"},
	}, AddOptions{
		UpdateExisting:    true,
		TargetCardID:      card1.ID,
		PinnedOpenCardIDs: pinned,
	}, now.Add(time.Minute))
	if err != nil || upd1.ID != card1.ID || upd1.Revision != 2 || len(upd1.Updates) != 1 {
		t.Fatalf("first cross-thread append to card1 failed: item=%+v err=%v", upd1, err)
	}

	// 2. Crash-retry of the SAME cross-thread append targeting card1 -> idempotent no-op (Revision stays 2, Updates stays 1).
	retrySame, cooledSame, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:      "inbox-triage",
		SourceConvID:     "conv-merge-1",
		Tier:             TierInterrupt,
		Tainted:          true,
		Connector:        "gchat",
		Account:          "work",
		ThreadKey:        "spaces/TEST_MERGE/threads/t9",
		Summary:          "Related chat follow-up",
		ProcessedItemIDs: []string{"gchat:work:msg-99"},
	}, AddOptions{
		UpdateExisting:    true,
		TargetCardID:      card1.ID,
		PinnedOpenCardIDs: pinned,
	}, now.Add(2*time.Minute))
	if err != nil || cooledSame || retrySame.ID != card1.ID || retrySame.Revision != 2 || len(retrySame.Updates) != 1 {
		t.Fatalf("expected same-card crash-retry idempotent no-op, got item=%+v cooled=%v err=%v", retrySame, cooledSame, err)
	}

	// 3. Reusing the SAME leased item gchat:work:msg-99 against a DIFFERENT pinned card (card2) MUST be explicitly refused!
	if _, _, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:      "inbox-triage",
		SourceConvID:     "conv-merge-1",
		Tier:             TierInterrupt,
		Tainted:          true,
		Connector:        "gchat",
		Account:          "work",
		ThreadKey:        "spaces/TEST_MERGE/threads/t9",
		Summary:          "Attempt second cross-thread merge into card2",
		ProcessedItemIDs: []string{"gchat:work:msg-99"},
	}, AddOptions{
		UpdateExisting:    true,
		TargetCardID:      card2.ID,
		PinnedOpenCardIDs: pinned,
	}, now.Add(3*time.Minute)); err == nil || !strings.Contains(err.Error(), "already performed a cross-thread merge") {
		t.Fatalf("expected explicit cross-card merge refusal for reused ProcessedItemID, got err=%v", err)
	}
	card2After, _ := GetByID(vaultDir, card2.ID)
	if card2After.Revision != 1 || len(card2After.Updates) != 0 {
		t.Fatalf("expected card2 untouched after refused cross-card reuse, got rev=%d updates=%d", card2After.Revision, len(card2After.Updates))
	}

	// 4. Plain non-target-card retry (TargetCardID == "") with gchat:work:msg-99 still returns card1 as idempotent no-op.
	plainRetry, cooledPlain, err := AddWithOptions(vaultDir, OutboxItem{
		SourceSkill:      "inbox-triage",
		SourceConvID:     "conv-merge-1",
		Tier:             TierInterrupt,
		Tainted:          true,
		Connector:        "gchat",
		Account:          "work",
		ThreadKey:        "spaces/TEST_MERGE/threads/t9",
		Title:            "Duplicate",
		Summary:          "Plain crash retry",
		ProcessedItemIDs: []string{"gchat:work:msg-99"},
	}, AddOptions{}, now.Add(4*time.Minute))
	if err != nil || cooledPlain || plainRetry.ID != card1.ID || plainRetry.Revision != 2 {
		t.Fatalf("expected plain non-target-card crash-retry idempotent no-op returning card1, got item=%+v cooled=%v err=%v", plainRetry, cooledPlain, err)
	}
}

package needsme

import (
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestRFC0042_PR1_BodyIsRecommendationLosslessDedup(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

	longPrep := "Review the pull request diff carefully, verify that all edge cases in the migration path pass integration tests, and confirm the rollout checklist with the release team before merging into main branch by end of day."
	if len([]rune(longPrep)) <= 160 {
		t.Fatalf("test fixture must exceed 160 runes, got %d", len([]rune(longPrep)))
	}

	// Case 1: InShort empty, PrepSummary > 160 runes -> BodyIsRecommendation=true, full PrepSummary retained, ItemMeta.Summary preserved.
	_, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-long-prep",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-long",
		Title:         "Long prep recommendation",
		PrepSummary:   longPrep,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Case 2: Both InShort and PrepSummary empty -> Summary fallback in Body, BodyIsRecommendation=false.
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-summary-fallback",
		Tier:          outbox.TierInterrupt,
		Tainted:       false,
		PrepCompleted: true,
		Title:         "Summary fallback",
		Summary:       "Fallback summary body when PrepSummary is empty.",
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Case 3: Distinct InShort and PrepSummary -> BodyIsRecommendation=false, Recommendation truncated at 160 runes, Body=InShort.
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-both",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-both",
		Title:         "Distinct in-short and prep",
		InShort:       "Short card summary.",
		PrepSummary:   longPrep,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	v, err := LoadView(vaultDir, now, ViewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Card{}
	for _, c := range v.Decide {
		byID[c.ID] = c
	}

	c1 := byID["ask-long-prep"]
	if !c1.BodyIsRecommendation {
		t.Fatalf("ask-long-prep: expected BodyIsRecommendation=true")
	}
	if c1.Recommendation != longPrep {
		t.Fatalf("ask-long-prep: expected full untruncated PrepSummary in Recommendation, got %q", c1.Recommendation)
	}
	if c1.Body != longPrep {
		t.Fatalf("ask-long-prep: Body must not be cleared (preserves ItemMeta.Summary), got %q", c1.Body)
	}
	if meta := v.MetaByID["ask-long-prep"]; meta.Summary != longPrep {
		t.Fatalf("ask-long-prep: expected ItemMeta.Summary preserved, got %q", meta.Summary)
	}

	c2 := byID["ask-summary-fallback"]
	if c2.BodyIsRecommendation {
		t.Fatalf("ask-summary-fallback: expected BodyIsRecommendation=false")
	}
	if c2.Recommendation != "" {
		t.Fatalf("ask-summary-fallback: expected empty Recommendation, got %q", c2.Recommendation)
	}
	if !strings.Contains(c2.Body, "Fallback summary body") {
		t.Fatalf("ask-summary-fallback: expected Summary fallback in Body, got %q", c2.Body)
	}

	c3 := byID["ask-both"]
	if c3.BodyIsRecommendation {
		t.Fatalf("ask-both: expected BodyIsRecommendation=false when InShort is set")
	}
	if c3.Body != "Short card summary." {
		t.Fatalf("ask-both: expected Body=InShort, got %q", c3.Body)
	}
	if !strings.HasSuffix(c3.Recommendation, "...") || len([]rune(c3.Recommendation)) > 160 {
		t.Fatalf("ask-both: expected 160-rune truncated Recommendation, got len=%d %q", len([]rune(c3.Recommendation)), c3.Recommendation)
	}
}

func TestRFC0042_PR1_SafeReaderInspectThreadAndLaterActions(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Reply to sender",
		Command:         "hq watch offer-exec",
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-sign",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "sign-donor",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-sign",
		Title:         "Sign donor thread",
		ProposalIDs:   []string{prop.ID},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "tainted-ask",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-ask",
		Title:         "Tainted ask",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "fyi-tainted",
		Tier:          outbox.TierBriefRollup,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-fyi",
		Title:         "Tainted FYI",
		InShort:       "FYI note",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:      "idea-1",
		Tier:    outbox.TierIdeasFeed,
		Title:   "Idea item",
		Summary: "Consider improving X.",
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	v, err := LoadView(vaultDir, now, ViewOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// SIGN donor uses "Inspect thread" (nav-only, preserving RT-9).
	foundInspect := false
	for _, g := range v.SignGroups {
		for _, r := range g.Rows {
			for _, a := range r.Actions {
				if a.Class == "mutate" {
					t.Fatalf("RT-9 violation: SIGN card has mutate action %+v", a)
				}
				if a.Verb == "open_thread" && a.Label == "Inspect thread" && a.Class == "nav" {
					foundInspect = true
				}
			}
		}
	}
	if !foundInspect {
		t.Fatalf("expected Inspect thread nav action on SIGN card")
	}

	// Tainted DECIDE ask uses "Safe reader".
	foundSafeReader := false
	for _, c := range v.Decide {
		if c.ID == "tainted-ask" {
			for _, a := range c.Actions {
				if a.Verb == "open_thread" && a.Label == "Safe reader" {
					foundSafeReader = true
				}
			}
		}
	}
	if !foundSafeReader {
		t.Fatalf("expected Safe reader action on tainted DECIDE ask")
	}

	// LATER Briefings & Ideas emit complete .Actions lists.
	if len(v.Briefings) != 1 {
		t.Fatalf("expected 1 briefing, got %d", len(v.Briefings))
	}
	fyiVerbs := map[string]string{}
	for _, a := range v.Briefings[0].Actions {
		fyiVerbs[a.Verb] = a.Label
	}
	if fyiVerbs["open_thread"] != "Safe reader" || fyiVerbs["deep_research"] == "" || fyiVerbs["resolve_item"] == "" || fyiVerbs["not_useful"] == "" {
		t.Fatalf("unexpected LATER Briefing actions: %+v", v.Briefings[0].Actions)
	}
	if len(v.Ideas) != 1 {
		t.Fatalf("expected 1 idea, got %d", len(v.Ideas))
	}
	ideaVerbs := map[string]bool{}
	for _, a := range v.Ideas[0].Actions {
		ideaVerbs[a.Verb] = true
	}
	if !ideaVerbs["promote_idea"] || !ideaVerbs["snooze_idea"] || !ideaVerbs["dismiss_idea"] {
		t.Fatalf("unexpected LATER Idea actions: %+v", v.Ideas[0].Actions)
	}
}

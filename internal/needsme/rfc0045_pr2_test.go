package needsme

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestRFC0045BuildActionFeedFourTierPriorityAndCountsSubtitle(t *testing.T) {
	sgUrgent := SignGroup{ID: "sg-p1", Rows: []SignCard{{ID: "p1", Urgent: true}}}
	sgNormal := SignGroup{ID: "sg-p2", Rows: []SignCard{{ID: "p2", Urgent: false}}}
	sgMulti := SignGroup{ID: "sg-ob-multi", IsMulti: true, Rows: []SignCard{{ID: "p3"}, {ID: "p4"}}}
	cardUrgent := Card{ID: "ob-urg", Urgent: true}
	cardNormal := Card{ID: "ob-norm", Urgent: false}

	feed := BuildActionFeed([]SignGroup{sgNormal, sgUrgent, sgMulti}, []Card{cardNormal, cardUrgent})
	gotIDs := make([]string, len(feed))
	for i, f := range feed {
		gotIDs[i] = f.ID
	}
	want := []string{"p1", "ob-urg", "p2", "sg-ob-multi", "ob-norm"}
	if strings.Join(gotIDs, ",") != strings.Join(want, ",") {
		t.Fatalf("BuildActionFeed order mismatch: got %v, want %v", gotIDs, want)
	}

	// Exact 6-row zero-free Counts.Subtitle table (RFC-0045 §2.3).
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		in   Counts
		sub  string
		tone string
	}{
		{Counts{S: 2, A: 3, N: 5, U: 1}, "2 ready · 3 open · 1 urgent", "danger"},
		{Counts{S: 2, A: 3, N: 5, U: 0}, "2 ready to send · 3 open", "warn"},
		{Counts{S: 2, A: 0, N: 2, U: 0}, "2 ready to send", "warn"},
		{Counts{S: 2, A: 0, N: 2, U: 1}, "2 ready to send · 1 urgent", "danger"},
		{Counts{S: 0, A: 4, N: 4, U: 0}, "4 open", "warn"},
		{Counts{S: 0, A: 4, N: 4, U: 2}, "4 open · 2 urgent", "danger"},
		{Counts{N: 0, K: 3}, "Nothing waiting · 3 timed out", "warn"},
		{Counts{N: 0, K: 0}, "All clear", "ok"},
	}
	for _, tc := range cases {
		got := finalizeCounts(tc.in, now)
		if got.Subtitle != tc.sub || got.Tone != tc.tone {
			t.Errorf("finalizeCounts(%+v): got (%q, %q), want (%q, %q)", tc.in, got.Subtitle, got.Tone, tc.sub, tc.tone)
		}
		if strings.Contains(got.Subtitle, "0 sign") || strings.Contains(got.Subtitle, "0 ready") || strings.Contains(got.Subtitle, "0 open") {
			t.Errorf("zero-free subtitle violation: %q", got.Subtitle)
		}
	}
}

func TestRFC0045DirectApproveEligibleTargetRecipientsFullBodyAndContextUpdated(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	propCreated := now.Add(-10 * time.Minute).Format(time.RFC3339)

	baseOffer := approvals.Proposal{
		ID:              "prop-offer-1",
		ActionType:      "connector_offer",
		Summary:         "Reply to Alice",
		Command:         "hq watch status",
		SHA256:          strings.Repeat("a", 64),
		HashVersion:     2,
		PayloadSHA256:   strings.Repeat("b", 64),
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-1",
		CreatedAt:       propCreated,
		ExpiresAt:       now.Add(12 * time.Hour).Format(time.RFC3339),
		Metadata: map[string]string{
			"action":       "reply",
			"deliveryMode": "send",
			"recipients":   "alice@example.com, bob@example.com",
			"bodyPreview":  "Short preview...",
			"draftPayload": "Full reply body that is significantly longer than the short preview.",
		},
	}

	// Donor with Revision=2 (from LinkDraftOffer!) and NO newer update MUST NOT show ContextUpdated!
	donor := &ItemEntry{
		Rev: "2",
		Item: outbox.OutboxItem{
			ID:            "ob-donor-1",
			Revision:      2,
			Tainted:       true,
			SourceEventAt: now.Add(-15 * time.Minute).Format(time.RFC3339),
			Updates: []outbox.ItemUpdate{
				{Revision: 1, At: now.Add(-12 * time.Minute).Format(time.RFC3339), Summary: "Before draft"},
			},
		},
	}
	sc := buildSignCard(vaultDir, baseOffer, donor, nil, now)
	if !sc.DirectApproveEligible {
		t.Fatalf("expected verified existing-thread connector_offer reply to be DirectApproveEligible")
	}
	if sc.Target != "alice@example.com, bob@example.com" {
		t.Fatalf("expected Target from metadata[recipients], got %q", sc.Target)
	}
	if sc.BodyPreview != baseOffer.Metadata["draftPayload"] {
		t.Fatalf("expected full draftPayload preview, got %q", sc.BodyPreview)
	}
	if sc.Actions[0].Label != "Send reply" {
		t.Fatalf("expected primary label 'Send reply', got %q", sc.Actions[0].Label)
	}
	if sc.ContextUpdated {
		t.Fatalf("false-positive ContextUpdated on Revision=2 donor without newer update!")
	}

	// Adding an update strictly newer than prop.CreatedAt triggers ContextUpdated and populates donor.LatestUpdate.
	donor.Item.Updates = append(donor.Item.Updates, outbox.ItemUpdate{
		Revision: 3,
		At:       now.Add(-2 * time.Minute).Format(time.RFC3339),
		Summary:  "Alice sent a follow-up question",
	})
	sc2 := buildSignCard(vaultDir, baseOffer, donor, nil, now)
	if !sc2.ContextUpdated || sc2.Donor == nil || sc2.Donor.LatestUpdate == nil || sc2.Donor.LatestUpdate.Summary != "Alice sent a follow-up question" {
		t.Fatalf("expected ContextUpdated=true with LatestUpdate, got ctx=%v donor=%+v", sc2.ContextUpdated, sc2.Donor)
	}

	// draft_only mode gets honest label "Save reply draft" and stays DirectApproveEligible.
	draftOnly := baseOffer
	draftOnly.Metadata = map[string]string{
		"action": "reply", "deliveryMode": "draft_only", "recipients": "alice@example.com", "bodyPreview": "Hi Alice",
	}
	scDraft := buildSignCard(vaultDir, draftOnly, nil, nil, now)
	if !scDraft.DirectApproveEligible || scDraft.Actions[0].Label != "Save reply draft" {
		t.Fatalf("draft_only: eligible=%v label=%q", scDraft.DirectApproveEligible, scDraft.Actions[0].Label)
	}

	// Non-reply connector_offer action ("merge_pr") MUST NOT be DirectApproveEligible.
	mergeOffer := baseOffer
	mergeOffer.Metadata = map[string]string{"action": "merge_pr", "recipients": "repo", "bodyPreview": "Merge #42"}
	if scM := buildSignCard(vaultDir, mergeOffer, nil, nil, now); scM.DirectApproveEligible || scM.Actions[0].Label != "Approve" {
		t.Fatalf("merge_pr must not be DirectApproveEligible: eligible=%v label=%q", scM.DirectApproveEligible, scM.Actions[0].Label)
	}

	// RiskFlags disables DirectApproveEligible.
	riskOffer := baseOffer
	riskOffer.RiskFlags = []string{"ssn_like"}
	if buildSignCard(vaultDir, riskOffer, nil, nil, now).DirectApproveEligible {
		t.Fatalf("RiskFlags must disable DirectApproveEligible")
	}

	// Missing TargetThreadKey disables DirectApproveEligible.
	noThread := baseOffer
	noThread.TargetThreadKey = ""
	if buildSignCard(vaultDir, noThread, nil, nil, now).DirectApproveEligible {
		t.Fatalf("empty TargetThreadKey must disable DirectApproveEligible")
	}

	// Missing explicit recipient metadata on reply/send_reply offer (falling back Target to "gmail · work")
	// MUST disable DirectApproveEligible and fall back primary button label to "Approve" (never 1-click "Send reply").
	noRecip := baseOffer
	noRecip.TargetConnector = "gmail"
	noRecip.TargetAccount = "work"
	noRecip.Metadata = map[string]string{
		"action":       "reply",
		"deliveryMode": "direct_send",
		"bodyPreview":  "Hi, confirmed!",
	}
	scNoRecip := buildSignCard(vaultDir, noRecip, nil, nil, now)
	if scNoRecip.Target != "gmail · work" {
		t.Fatalf("expected display Target fallback 'gmail · work', got %q", scNoRecip.Target)
	}
	if scNoRecip.DirectApproveEligible {
		t.Fatalf("reply offer without explicit recipients must NOT be DirectApproveEligible")
	}
	if scNoRecip.Actions[0].Label != "Approve" {
		t.Fatalf("reply offer without explicit recipients must NOT show 'Send reply', got %q", scNoRecip.Actions[0].Label)
	}

	// Automated no-bounce / noreply email actors are non-replyable.
	for _, actor := range []string{"gmail|ticket-nobounce@example.com", "no-bounce@example.org", "alerts-no_bounce@example.net"} {
		if !IsNoReplyActor(actor) {
			t.Fatalf("expected IsNoReplyActor(%q) == true", actor)
		}
	}

	// gchat_send with existing threadId -> eligible ("Send message"); without threadId (new room message) -> NOT eligible.
	gcThread := approvals.Proposal{
		ID:         "prop-gc-1",
		ActionType: "gchat_send",
		Summary:    "Reply in thread",
		SHA256:     strings.Repeat("c", 64),
		Metadata: map[string]string{
			"draftId": "d-1", "contentHash": "h-1", "threadId": "spaces/S/threads/T",
			"spaceName": "Team Room", "draftPayload": "Sounds good, will do!",
		},
	}
	scGC := buildSignCard(vaultDir, gcThread, nil, nil, now)
	if !scGC.DirectApproveEligible || scGC.Actions[0].Label != "Send message" {
		t.Fatalf("gchat_send with threadId: eligible=%v label=%q", scGC.DirectApproveEligible, scGC.Actions[0].Label)
	}
	gcNewRoom := gcThread
	gcNewRoom.Metadata = map[string]string{
		"draftId": "d-2", "contentHash": "h-2", "spaceName": "Team Room", "draftPayload": "Brand new room message",
	}
	if buildSignCard(vaultDir, gcNewRoom, nil, nil, now).DirectApproveEligible {
		t.Fatalf("gchat_send without threadId (new conversation) must NOT be DirectApproveEligible")
	}
}

func TestRFC0045StartTaskPresetUnambiguousAndDeduplicatedLatestUpdate(t *testing.T) {
	// Generic link rule without explicit task_verb must NEVER produce a 1-click preset.
	genericOnly := []StartTaskRef{
		{Index: 0, Kind: "url", Label: "Doc · spec", Value: "https://docs.example.com/spec", ExplicitVerb: false},
	}
	if p := DeriveStartTaskPreset(genericOnly); p != nil {
		t.Fatalf("expected nil preset for generic URL without explicit task_verb, got %+v", p)
	}

	// Single change ref produces Review preset with <=28 runes label and Vault tooltip.
	it := outbox.OutboxItem{
		ID:               "ob-pr-1",
		ConnectorAnchors: []string{"change:github:org/repo#42"},
	}
	refs := ExtractStartTaskRefs(it, nil)
	preset := DeriveStartTaskPreset(refs)
	if preset == nil || preset.Verb != "review" || preset.RefIndex != 0 || preset.Tooltip != startTaskPresetVaultHint {
		t.Fatalf("expected Review preset for change:github, got %+v", preset)
	}
	if utf8.RuneCountInString(preset.Label) > maxStartTaskPresetRunes {
		t.Fatalf("preset label exceeded 28 runes: %q", preset.Label)
	}

	// Two competing same-priority investigate refs -> ambiguous -> nil!
	ambig := []StartTaskRef{
		{Index: 0, Kind: "url", Label: "Bug · 101", Value: "https://issues.example.com/101", TaskVerb: "investigate", ExplicitVerb: true, FromAnchor: true},
		{Index: 1, Kind: "url", Label: "Bug · 202", Value: "https://issues.example.com/202", TaskVerb: "investigate", ExplicitVerb: true, FromAnchor: true},
	}
	if p := DeriveStartTaskPreset(ambig); p != nil {
		t.Fatalf("expected nil preset on ambiguous same-priority tie, got %+v", p)
	}

	// Higher-priority review beats lower-priority investigate unambiguously.
	mixed := append(ambig, StartTaskRef{Index: 2, Kind: "change", Label: "PR #99", Value: "PR #99", TaskVerb: "review", ExplicitVerb: true, FromAnchor: true})
	win := DeriveStartTaskPreset(mixed)
	if win == nil || win.RefIndex != 2 || win.Verb != "review" {
		t.Fatalf("expected higher-priority review ref to win unambiguously, got %+v", win)
	}

	// Compact shorthand ref fits untruncated, and verbose "Open in ... · ID" preserves the ID.
	shortBug := DeriveStartTaskPreset([]StartTaskRef{
		{Index: 0, Kind: "url", Label: "t/581424433", Value: "https://issues.example.com/t/581424433", TaskVerb: "investigate", ExplicitVerb: true, FromAnchor: true},
	})
	if shortBug == nil || shortBug.Label != "Start: Investigate t/581424433" {
		t.Fatalf("expected untruncated shorthand preset label, got %+v", shortBug)
	}
	verboseBug := DeriveStartTaskPreset([]StartTaskRef{
		{Index: 0, Kind: "url", Label: "Open in Issue Tracker · 581424433", Value: "https://issues.example.com/t/581424433", TaskVerb: "investigate", ExplicitVerb: true, FromAnchor: true},
	})
	if verboseBug == nil || !strings.Contains(verboseBug.Label, "581424433") {
		t.Fatalf("expected verbose tooltip preset to preserve ID 581424433, got %+v", verboseBug)
	}

	// Deduplicated LatestUpdate on buildAskCard.
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	sameSummaryItem := outbox.OutboxItem{
		ID:          "ob-upd-1",
		PrepSummary: "Approve rollout",
		InShort:     "Approve rollout",
		Updates:     []outbox.ItemUpdate{{Revision: 2, At: now.Format(time.RFC3339), Summary: "Approve rollout"}},
	}
	cDup := buildAskCard(ItemEntry{Item: sameSummaryItem, Rev: "2"}, nil, now)
	if cDup.LatestUpdate != nil {
		t.Fatalf("expected verbatim duplicate same-thread update omitted from LatestUpdate, got %+v", cDup.LatestUpdate)
	}
	crossThreadItem := sameSummaryItem
	crossThreadItem.Updates = []outbox.ItemUpdate{{Revision: 2, At: now.Format(time.RFC3339), ThreadRef: "mail:work:th-2", Summary: "Pinged again in chat"}}
	cCross := buildAskCard(ItemEntry{Item: crossThreadItem, Rev: "2"}, nil, now)
	if cCross.LatestUpdate == nil || cCross.LatestUpdate.Summary != "Pinged again in chat" {
		t.Fatalf("expected cross-thread update surfaced in LatestUpdate, got %+v", cCross.LatestUpdate)
	}
}

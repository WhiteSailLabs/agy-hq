package watcher

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
)

func TestLoadRecentDMSiblingContextOnlySameDMSpaceWithinWindow(t *testing.T) {
	vaultDir := t.TempDir()
	// Seed v14 vault schema so SaveStagedThread succeeds.
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSONAtomic(filepath.Join(vaultDir, "memory", "schema_version.json"), map[string]int{"version": 14}, 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 22, 2, 4, 0, 0, time.UTC)
	saveMsg := func(tk, itemID, sender, ts, body string) {
		t.Helper()
		qt := connector.QuarantinedThread{
			Connector:                 "gchat",
			Account:                   "work",
			ThreadKey:                 tk,
			HeadItemID:                itemID,
			AuthenticatedParticipants: []string{strings.Split(tk, "/threads/")[0]},
			Messages: []connector.QuarantinedMessage{{
				ItemID:    itemID,
				Sender:    sender,
				Timestamp: ts,
				Body:      body,
			}},
		}
		if _, err := SaveStagedThread(vaultDir, "gchat", "work", tk, qt, now, now, "daemon_dispatch"); err != nil {
			t.Fatalf("SaveStagedThread(%s): %v", tk, err)
		}
	}

	// Earlier DM message (3m earlier in same 1:1 DM space) -> MUST be included.
	saveMsg("spaces/DM1/threads/earlier", "m-1", "alice@example.com", "2026-12-22T01:47:00Z", "Reviewer signed off on the launch doc after our 2pm sync.")
	// Too old DM message (2h earlier in same space) -> MUST be excluded.
	saveMsg("spaces/DM1/threads/old", "m-old", "alice@example.com", "2026-12-21T23:40:00Z", "Old unrelated message")
	// Different DM space at same timestamp -> MUST be excluded (zero cross-actor mixing).
	saveMsg("spaces/DM2/threads/other", "m-other", "bob@example.com", "2026-12-22T01:49:00Z", "Secret message from another DM")

	targetQT := connector.QuarantinedThread{
		Connector:                 "gchat",
		Account:                   "work",
		ThreadKey:                 "spaces/DM1/threads/target",
		HeadItemID:                "m-2",
		AuthenticatedParticipants: []string{"spaces/DM1"},
		Messages: []connector.QuarantinedMessage{{
			ItemID:    "m-2",
			Sender:    "alice@example.com",
			Timestamp: "2026-12-22T01:50:00Z",
			Body:      "We will have the launch review tomorrow at 10 AM as planned.",
		}},
	}

	rooms := map[string]RoomWatermark{
		"spaces/DM1": {RoomID: "spaces/DM1", Tier: RoomTierP0, Name: "Alice", SpaceType: "DIRECT_MESSAGE"},
		"spaces/RM1": {RoomID: "spaces/RM1", Tier: RoomTierP0, Name: "Team Room", SpaceType: "SPACE"},
	}

	spID, spType := enrichThreadFromRoomWatermarks(&targetQT, rooms)
	if spID != "spaces/DM1" || spType != "DIRECT_MESSAGE" || targetQT.SubjectOrRoom != "Alice" {
		t.Fatalf("unexpected room enrichment: spID=%q spType=%q subj=%q", spID, spType, targetQT.SubjectOrRoom)
	}

	sibs := loadRecentDMSiblingContext(vaultDir, "gchat", "work", spID, targetQT, now)
	if len(sibs) != 1 || sibs[0].ItemID != "m-1" || !strings.Contains(sibs[0].Body, "Reviewer signed off") {
		t.Fatalf("expected exactly 1 recent same-DM sibling message, got %+v", sibs)
	}

	rendered := renderQuarantinedThreadFenceWithContext(targetQT, nil, formatSpaceTypeLabel(spType), sibs)
	if !strings.Contains(rendered, "SpaceType: 1:1 Direct Message") {
		t.Fatalf("expected SpaceType header in fence, got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Adjacent 1:1 DM messages") || !strings.Contains(rendered, "Reviewer signed off") {
		t.Fatalf("expected sibling DM context inside untrusted fence, got:\n%s", rendered)
	}
	if strings.Contains(rendered, "Secret message from another DM") || strings.Contains(rendered, "Old unrelated message") {
		t.Fatalf("leaked cross-space or stale message into DM fence:\n%s", rendered)
	}

	// Multi-person SPACE never enriches SpaceType as DIRECT_MESSAGE.
	roomQT := connector.QuarantinedThread{
		Connector: "gchat", Account: "work", ThreadKey: "spaces/RM1/threads/t1",
		AuthenticatedParticipants: []string{"spaces/RM1"},
	}
	_, rmType := enrichThreadFromRoomWatermarks(&roomQT, rooms)
	if rmType == "DIRECT_MESSAGE" || roomQT.SubjectOrRoom != "Team Room" {
		t.Fatalf("unexpected space enrichment: type=%q subj=%q", rmType, roomQT.SubjectOrRoom)
	}
}

func TestFreshScheduleEventsGatedToBackgroundReadOnly(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	pulseDir := filepath.Join(vaultDir, "memory", "pulse")
	if err := os.MkdirAll(pulseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cacheJSON := `[
		{"id":"e1","title":"Design Review [Weekly]","startAt":"` + now.Add(2*time.Hour).Format(time.RFC3339) + `","endAt":"` + now.Add(3*time.Hour).Format(time.RFC3339) + `","attendees":["secret@example.com"],"location":"Room 1","eventType":"default","responseStatus":"accepted"},
		{"id":"e2","title":"Declined Sync","startAt":"` + now.Add(4*time.Hour).Format(time.RFC3339) + `","endAt":"` + now.Add(5*time.Hour).Format(time.RFC3339) + `","eventType":"default","responseStatus":"declined"},
		{"id":"e3","title":"Far Future Event","startAt":"` + now.Add(96*time.Hour).Format(time.RFC3339) + `","endAt":"` + now.Add(97*time.Hour).Format(time.RFC3339) + `","eventType":"default","responseStatus":"accepted"}
	]`
	if err := os.WriteFile(filepath.Join(pulseDir, "calendar_cache.json"), []byte(cacheJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	evts := loadFreshScheduleEvents(vaultDir, now)
	if len(evts) != 1 || evts[0].Title != "Design Review [Weekly]" || evts[0].ResponseStatus != "accepted" {
		t.Fatalf("expected only 1 upcoming non-declined event within 48h, got %+v", evts)
	}

	b := ContextBundle{
		Connector:      "gchat",
		Account:        "work",
		ThreadKey:      "spaces/DM1/threads/t1",
		FreebusySlots:  []FreebusySlot{{Start: now.Add(2 * time.Hour).Format(time.RFC3339), End: now.Add(3 * time.Hour).Format(time.RFC3339)}},
		ScheduleEvents: evts,
	}

	// Default FormatContextBundleSection (quarantined_reader) MUST omit titles!
	quarantinedOut := FormatContextBundleSection(b)
	if strings.Contains(quarantinedOut, "Design Review") {
		t.Fatalf("quarantined FormatContextBundleSection MUST NOT expose calendar titles:\n%s", quarantinedOut)
	}

	// Background read-only opt-in includes sanitized titles with explicit untrusted-data label and zero attendees/locations.
	bgOut := FormatContextBundleSectionWithOptions(b, true)
	if !strings.Contains(bgOut, "Design Review [Weekly] [accepted]") || !strings.Contains(bgOut, "untrusted event strings") {
		t.Fatalf("expected sanitized schedule title with untrusted label in bg_readonly bundle:\n%s", bgOut)
	}
	if strings.Contains(bgOut, "secret@example.com") || strings.Contains(bgOut, "Room 1") || strings.Contains(bgOut, "Declined Sync") {
		t.Fatalf("leaked attendee, location, or declined event into schedule bundle:\n%s", bgOut)
	}
}

func TestDirectMessageLookaheadAndSpaceLevelReconciliation(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSONAtomic(filepath.Join(vaultDir, "memory", "schema_version.json"), map[string]int{"version": 14}, 0o600); err != nil {
		t.Fatal(err)
	}
	// Configure gchat:work account with owner email so senderMatchesOwnerEmail succeeds.
	enabled := true
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  1,
		Connector:      "gchat",
		Enabled:        &enabled,
		DefaultAccount: "work",
		Accounts: map[string]connector.AccountInstance{
			"work": {Email: "owner@example.com"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Persist room watermarks: DM1 is DIRECT_MESSAGE; GRP1 is multi-person SPACE.
	if err := store.WriteJSONAtomic(roomWatermarksPath(vaultDir), RoomWatermarkStore{
		SchemaVersion: 1,
		Accounts: map[string]map[string]RoomWatermark{
			"work": {
				"spaces/DM1":  {RoomID: "spaces/DM1", Tier: RoomTierP0, Name: "Alice", SpaceType: "DIRECT_MESSAGE"},
				"spaces/GRP1": {RoomID: "spaces/GRP1", Tier: RoomTierP0, Name: "Team Room", SpaceType: "SPACE"},
			},
		},
	}, 0o600); err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 22, 1, 50, 0, 0, time.UTC)
	tDraft := time.Date(2026, 12, 22, 2, 4, 0, 0, time.UTC)
	tOwnerReply := time.Date(2026, 12, 22, 3, 19, 0, 0, time.UTC) // 89m after t0, 75m after tDraft
	tFollowupDraft := time.Date(2026, 12, 22, 3, 56, 0, 0, time.UTC)
	now := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)

	saveStaged := func(tk, itemID, sender string, ts time.Time, body string) {
		t.Helper()
		qt := connector.QuarantinedThread{
			Connector:                 "gchat",
			Account:                   "work",
			ThreadKey:                 tk,
			HeadItemID:                itemID,
			AuthenticatedParticipants: []string{strings.Split(tk, "/threads/")[0]},
			Messages: []connector.QuarantinedMessage{{
				ItemID:    itemID,
				Sender:    sender,
				Timestamp: ts.Format(time.RFC3339),
				Body:      body,
			}},
		}
		if _, err := SaveStagedThread(vaultDir, "gchat", "work", tk, qt, ts, now, "daemon_dispatch"); err != nil {
			t.Fatalf("SaveStagedThread(%s): %v", tk, err)
		}
	}

	// Stage counterparty DM message at t0 and owner reply in a NEW thread key 89m later.
	saveStaged("spaces/DM1/threads/msg-in", "m-in", "alice@example.com", t0, "Launch review tomorrow at 10 AM.")
	saveStaged("spaces/DM1/threads/msg-owner", "m-owner", "owner@example.com", tOwnerReply, "thanks for the due diligence!")
	// Stage group space message + owner reply in a DIFFERENT thread of the same group space.
	saveStaged("spaces/GRP1/threads/topic-a", "g-a", "alice@example.com", t0, "Can you review topic A?")
	saveStaged("spaces/GRP1/threads/topic-b", "g-b", "owner@example.com", tOwnerReply, "Sounds good on topic B!")

	// 1. Verify loadRecentDMSiblingContext lookahead reaches up to now (89m after t0).
	targetQT := connector.QuarantinedThread{
		Connector: "gchat", Account: "work", ThreadKey: "spaces/DM1/threads/msg-in",
		HeadItemID: "m-in", AuthenticatedParticipants: []string{"spaces/DM1"},
		Messages: []connector.QuarantinedMessage{{ItemID: "m-in", Sender: "alice@example.com", Timestamp: t0.Format(time.RFC3339), Body: "Launch review tomorrow at 10 AM."}},
	}
	sibs := loadRecentDMSiblingContext(vaultDir, "gchat", "work", "spaces/DM1", targetQT, now)
	if len(sibs) != 1 || sibs[0].ItemID != "m-owner" {
		t.Fatalf("expected 1:1 DM lookahead to include owner reply 89m later, got %+v", sibs)
	}

	createOffer := func(tk, expectedHead string, createdAt time.Time) approvals.Proposal {
		t.Helper()
		p, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
			ActionType:      "connector_offer",
			Summary:         "Reply on " + tk,
			Command:         "hq connector apply-offer",
			TargetConnector: "gchat",
			TargetAccount:   "work",
			TargetThreadKey: tk,
			Metadata: map[string]string{
				"action":             "reply",
				"expectedHeadItemId": expectedHead,
				"bodyPreview":        "Draft text",
			},
		})
		if err != nil {
			t.Fatalf("CreateWithOptions: %v", err)
		}
		// Backdate CreatedAt on disk to simulate historical draft time.
		pPath := filepath.Join(vaultDir, "memory", "pending", p.ID+".json")
		p.CreatedAt = createdAt.Format(time.RFC3339)
		if err := store.WriteJSONAtomic(pPath, p, 0o600); err != nil {
			t.Fatalf("backdate proposal: %v", err)
		}
		return p
	}

	// Case A: DM offer drafted BEFORE owner replied in sibling thread -> MUST reconcile & close donor.
	pDM := createOffer("spaces/DM1/threads/msg-in", "m-in", tDraft)
	cardDM, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ob-dm-reconcile", SourceSkill: "inbox-triage", Tier: outbox.TierInterrupt,
		Tainted: true, Connector: "gchat", Account: "work", ThreadKey: "spaces/DM1/threads/msg-in",
		Title: "DM launch review", Summary: "summary", SourceEventAt: t0.Format(time.RFC3339),
		ProposalIDs: []string{pDM.ID},
	}, tDraft)
	if err != nil {
		t.Fatalf("outbox.Add(cardDM): %v", err)
	}

	// Case B: Intentional follow-up DM offer drafted AFTER owner's earlier reply -> MUST stay pending.
	pDMFollowup := createOffer("spaces/DM1/threads/msg-in", "m-in", tFollowupDraft)

	// Case C: Group SPACE offer where owner spoke in a different thread -> MUST stay pending & open.
	pGrp := createOffer("spaces/GRP1/threads/topic-a", "g-a", tDraft)
	cardGrp, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "ob-grp-stay-open", SourceSkill: "inbox-triage", Tier: outbox.TierInterrupt,
		Tainted: true, Connector: "gchat", Account: "work", ThreadKey: "spaces/GRP1/threads/topic-a",
		Title: "Group topic A", Summary: "summary", SourceEventAt: t0.Format(time.RFC3339),
		ProposalIDs: []string{pGrp.ID},
	}, tDraft)
	if err != nil {
		t.Fatalf("outbox.Add(cardGrp): %v", err)
	}

	_ = AutoSettleCorroboratedCards(context.Background(), vaultDir, nil, false, now)

	pend, _, _ := approvals.ListReadOnly(vaultDir, now)
	pendByID := make(map[string]bool, len(pend))
	for _, p := range pend {
		pendByID[p.ID] = true
	}
	if pendByID[pDM.ID] {
		t.Fatalf("expected 1:1 DM offer %s reconciled after sibling-thread owner reply, still pending", pDM.ID)
	}
	if !pendByID[pDMFollowup.ID] {
		t.Fatalf("expected post-reply follow-up DM offer %s to remain pending", pDMFollowup.ID)
	}
	if !pendByID[pGrp.ID] {
		t.Fatalf("expected group SPACE offer %s to remain pending despite owner speaking in different thread", pGrp.ID)
	}

	gotDM, _ := outbox.GetByID(vaultDir, cardDM.ID)
	if !outbox.IsClosedStatus(gotDM.Status) {
		t.Fatalf("expected 1:1 DM donor card closed after external reconciliation, got status=%q", gotDM.Status)
	}
	gotGrp, _ := outbox.GetByID(vaultDir, cardGrp.ID)
	if outbox.IsClosedStatus(gotGrp.Status) {
		t.Fatalf("expected group SPACE donor card to remain open, got status=%q", gotGrp.Status)
	}
}

package watcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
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

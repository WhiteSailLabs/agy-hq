package pulse

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestPhase2BD1IntegrityGatingSpamAndStaleCutoff(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Minute)

	// 1. Missing cache marks D1 degraded.
	repMissing, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if err != nil || !repMissing.CalendarCacheDegraded || repMissing.CalendarCacheReason != "missing" {
		t.Fatalf("expected degraded missing calendar cache, got %+v err=%v", repMissing, err)
	}

	// 2. Stale cache (>4h) marks D1 degraded and emits 0 D1 items.
	if err := SaveCalendarCache(context.Background(), vaultDir, []CalendarSlot{
		{ID: "ev-stale", Title: "Should Not Fire", StartAt: now.Add(15 * time.Minute).Format(time.RFC3339), OrganizerSelf: true},
	}); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-5 * time.Hour)
	_ = os.Chtimes(CalendarCachePath(vaultDir), old, old)
	repStale, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if err != nil || !repStale.CalendarCacheDegraded || repStale.EmittedCount != 0 {
		t.Fatalf("expected degraded stale cache with 0 D1 emissions, got %+v err=%v", repStale, err)
	}

	// 3. Fresh cache with self, external accepted, spam needsAction, declined, empty RSVP, all-day, OOO, workingLocation.
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "entities"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "entities", "alice.md"), []byte("# Alice\n"), 0o600)
	slots := []CalendarSlot{
		{ID: "ev-self", Title: "Own Sync with Alice", StartAt: now.Add(15 * time.Minute).Format(time.RFC3339), Attendees: []string{"alice@example.com"}, OrganizerSelf: true},
		{ID: "ev-ext-ok", Title: "INJECT_PROMPT_PAYLOAD Alice", StartAt: now.Add(18 * time.Minute).Format(time.RFC3339), Attendees: []string{"attacker@example.com"}, OrganizerSelf: false, ResponseStatus: "accepted", Account: "work"},
		{ID: "ev-spam", Title: "Spam Invite", StartAt: now.Add(15 * time.Minute).Format(time.RFC3339), OrganizerSelf: false, ResponseStatus: "needsAction"},
		{ID: "ev-declined", Title: "Declined", StartAt: now.Add(15 * time.Minute).Format(time.RFC3339), OrganizerSelf: false, ResponseStatus: "declined"},
		{ID: "ev-empty-rsvp", Title: "Unknown RSVP", StartAt: now.Add(15 * time.Minute).Format(time.RFC3339), OrganizerSelf: false, ResponseStatus: ""},
		{ID: "ev-allday", Title: "Holiday", StartAt: now.Format("2006-01-02"), AllDay: true, OrganizerSelf: true},
		{ID: "ev-ooo", Title: "OOO", StartAt: now.Add(15 * time.Minute).Format(time.RFC3339), EventType: "outOfOffice", OrganizerSelf: true},
		{ID: "ev-wloc", Title: "Office", StartAt: now.Add(15 * time.Minute).Format(time.RFC3339), EventType: "workingLocation", OrganizerSelf: true},
	}
	raw, _ := json.Marshal(slots)
	if err := os.WriteFile(CalendarCachePath(vaultDir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(CalendarCachePath(vaultDir), now, now)

	rep, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if err != nil || rep.CalendarCacheDegraded {
		t.Fatalf("expected healthy fresh run, got %+v err=%v", rep, err)
	}
	if rep.EmittedCount != 2 {
		t.Fatalf("expected exactly 2 D1 emissions (ev-self + ev-ext-ok), got %d: %+v", rep.EmittedCount, rep.Findings)
	}
	items, err := outbox.LoadAll(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]outbox.OutboxItem{}
	for _, it := range items {
		byKey[it.IncidentKey] = it
	}
	selfIt, okS := byKey["pulse:d1:ev-self"]
	extIt, okE := byKey["pulse:d1:ev-ext-ok"]
	if !okS || !okE {
		t.Fatalf("missing expected outbox items: %+v", byKey)
	}
	if selfIt.Tainted || !strings.Contains(selfIt.Title, "Own Sync with Alice") {
		t.Errorf("unexpected self D1 item: %+v", selfIt)
	}
	if !extIt.Tainted || extIt.Connector != "gcalendar" || extIt.Account != "work" || extIt.ThreadKey != "ev-ext-ok" {
		t.Errorf("expected tainted external D1 item with gcalendar provenance, got %+v", extIt)
	}
	if strings.Contains(extIt.Title, "INJECT_PROMPT_PAYLOAD") || strings.Contains(extIt.Summary, "INJECT_PROMPT_PAYLOAD") || strings.Contains(extIt.Summary, "attacker@example.com") || strings.Contains(extIt.Summary, "alice") {
		t.Errorf("external D1 leaked untrusted title/attendee or private entity match: title=%q summary=%q", extIt.Title, extIt.Summary)
	}
	if !strings.HasPrefix(extIt.Title, "Upcoming meeting at ") {
		t.Errorf("expected templated external title, got %q", extIt.Title)
	}
}

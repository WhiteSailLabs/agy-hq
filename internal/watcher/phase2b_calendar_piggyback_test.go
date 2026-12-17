package watcher_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func TestPhase2BDesktopPollNeededCalendarCache(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      "gcalendar",
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {}},
	}); err != nil {
		t.Fatal(err)
	}
	// Missing calendar_cache.json -> gcalendar:work is due.
	due, needed := watcher.DesktopPollNeeded(vaultDir, 15*time.Minute, now)
	if !needed || len(due) != 1 || due[0] != "gcalendar:work" {
		t.Fatalf("expected gcalendar:work due when calendar_cache missing, got needed=%v due=%v", needed, due)
	}

	// Stage fresh freebusy query AND fresh calendar_cache.json -> suppressed for 30m.
	qDir := filepath.Join(vaultDir, "private", "watch_stage", "queries")
	_ = os.MkdirAll(qDir, 0o700)
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory", "pulse"), 0o700); err != nil {
		t.Fatal(err)
	}
	calPath := filepath.Join(vaultDir, "memory", "pulse", "calendar_cache.json")
	if err := os.WriteFile(calPath, []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(calPath, now, now)
	// Also stage fresh gcalendar.freebusy via mock so freebusy doesn't mask the calendar_cache check.
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "schema_version.json"), []byte(`{"version":15}`), 0o600)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "gcalendar"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "gcalendar", "mock.json"), []byte(`{"busy":[]}`), 0o600)
	if _, err := watcher.StageLowSensitivityQuery(context.Background(), vaultDir, "gcalendar", "work", "freebusy", true, now, "test"); err != nil {
		t.Fatal(err)
	}
	if dueFresh, neededFresh := watcher.DesktopPollNeeded(vaultDir, 15*time.Minute, now.Add(5*time.Minute)); neededFresh {
		t.Fatalf("expected suppressed when both freebusy and calendar_cache are fresh, got due=%v", dueFresh)
	}
	// Make calendar_cache older than 30m (while freebusy stays within 60m minInterval) -> due again!
	staleMod := now.Add(-35 * time.Minute)
	_ = os.Chtimes(calPath, staleMod, staleMod)
	if dueStale, neededStale := watcher.DesktopPollNeeded(vaultDir, 15*time.Minute, now.Add(5*time.Minute)); !neededStale || len(dueStale) != 1 || dueStale[0] != "gcalendar:work" {
		t.Fatalf("expected gcalendar:work due when calendar_cache stale, got needed=%v due=%v", neededStale, dueStale)
	}
}

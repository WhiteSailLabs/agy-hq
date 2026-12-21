package kernel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRFC0042_DraftQuotaFirstSpawnIsolationAndRollover(t *testing.T) {
	vaultDir := t.TempDir()

	// 1. Draft reply as the very first spawn of a fresh day must NEVER leak into AutoSpawnsToday.
	if err := UpdateQuota(vaultDir, func(st *QuotaState) (bool, error) {
		st.normalizeSpawnCounters()
		st.DraftSpawnsToday++
		st.SpawnsToday++
		st.Events = append(st.Events, SpawnEvent{
			Timestamp: time.Now().Format(time.RFC3339),
			Trigger:   "event:draft:card-1",
			Skill:     "inbox-triage",
			Outcome:   "ok",
		})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	loaded := LoadQuota(vaultDir)
	if loaded.DraftSpawnsToday != 1 || loaded.AutoSpawnsToday != 0 || loaded.EffectiveAutoSpawns() != 0 {
		t.Fatalf("DraftSpawnsToday leaked into AutoSpawnsToday: %+v (effective=%d)", loaded, loaded.EffectiveAutoSpawns())
	}

	// 2. Date rollover resets DraftSpawnsToday and PrepSpawnsToday to 0 cleanly.
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	stale := QuotaState{
		Date:             yesterday,
		SpawnsToday:      5,
		AutoSpawnsToday:  2,
		PrepSpawnsToday:  3,
		DraftSpawnsToday: 4,
		GateCallsToday:   2,
		MaxDailySpawns:   15,
	}
	raw, _ := json.Marshal(stale)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	_ = os.WriteFile(quotaFilePath(vaultDir, time.Now()), raw, 0o600)

	rolled := LoadQuota(vaultDir)
	if rolled.DraftSpawnsToday != 0 || rolled.PrepSpawnsToday != 0 || rolled.GateCallsToday != 0 || rolled.AutoSpawnsToday != 0 {
		t.Fatalf("date rollover failed to reset draft/prep/gate counters: %+v", rolled)
	}
}

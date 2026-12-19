package watcher

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPhase2CContextBundleRoundTripAndGC(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "radar"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "radar", "top_of_mind.json"),
		[]byte(`{"topics":[{"label":"Ship Billing Failover","tokens":["billing","failover"]}]}`), 0o600)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "goals.json"),
		[]byte(`[{"slug":"billing-cutover","title":"Billing Cutover","status":"active","targetDate":"2026-12-20"}]`), 0o600)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "entities"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "entities", "alice.md"),
		[]byte("# Alice\nPayments lead.\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "rules"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "rules", "explicit.md"),
		[]byte("# rules\nAvoid: legacy access requests\nFocus on: billing failover\n"), 0o600)
	_ = os.MkdirAll(watchStageQueriesDir(vaultDir), 0o700)
	fbEnv, _ := json.Marshal(StagedQueryEnvelope{
		SchemaVersion: WatchStageSchemaVersion,
		StagedAt:      now.Format(time.RFC3339),
		QueryName:     "freebusy",
		Busy:          []FreebusySlot{{Start: "2026-12-17T14:00:00Z", End: "2026-12-17T15:00:00Z"}},
	})
	_ = os.WriteFile(filepath.Join(watchStageQueriesDir(vaultDir), "gcal.json"), fbEnv, 0o600)

	p, err := BuildAndSaveContextBundle(vaultDir, "gmail", "work", "th-bill", "Billing failover review", "alice@example.com", map[string]string{"ci_state": "FAILURE"}, now)
	if err != nil || p == "" {
		t.Fatalf("BuildAndSaveContextBundle: path=%q err=%v", p, err)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), `"gzip+b64"`) {
		t.Fatalf("expected gzip+b64 envelope, got %s", string(raw))
	}

	loaded, ok := LoadContextBundle(vaultDir, "gmail", "work", "th-bill", now.Add(time.Hour))
	if !ok || len(loaded.TopOfMindHits) != 1 || len(loaded.GoalExcerpts) != 1 || len(loaded.EntityExcerpts) != 1 || len(loaded.ExplicitRules) != 2 || len(loaded.FreebusySlots) != 1 || loaded.ItemMeta["ci_state"] != "FAILURE" {
		t.Fatalf("unexpected loaded bundle: ok=%v bundle=%+v", ok, loaded)
	}
	sec := FormatContextBundleSection(loaded)
	if !strings.Contains(sec, "Trusted Daemon-Staged Context Bundle") || !strings.Contains(sec, "Ship Billing Failover") || !strings.Contains(sec, "Avoid: legacy access requests") {
		t.Fatalf("unexpected formatted bundle: %s", sec)
	}

	// Stale (>DefaultStagedThreadTTL) bundle is ignored on load and removed by PruneStagedPayloads.
	expired := now.Add(DefaultStagedThreadTTL + time.Hour)
	if _, ok := LoadContextBundle(vaultDir, "gmail", "work", "th-bill", expired); ok {
		t.Fatalf("expected stale bundle rejected")
	}
	if removed := PruneStagedPayloads(vaultDir, expired); removed == 0 {
		t.Fatalf("expected PruneStagedPayloads to remove stale bundle")
	}
}

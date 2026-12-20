package kernel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
)

func TestBuildBatchTriagePromptCapsDeterminismAndS8Sanitization(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory", "radar"), 0o700); err != nil {
		t.Fatal(err)
	}

	fakeSHA := strings.Repeat("a1b2c3d4", 8) // 64-char hex digest constructed dynamically
	// Seed 12 workstreams with raw filenames, proposal IDs, and SHA digests to verify cap (<=8), stripping, and deterministic order.
	var topicsJSON []string
	for i := 0; i < 12; i++ {
		topicsJSON = append(topicsJSON, fmt.Sprintf(
			`{"key":"ws-%02d","label":"Workstream %02d server.go prop-abc123 %s","source":"goal","weight":%d,"tokens":["tok%02d","handler.go","config.yaml","PR#%d","prop-leak99"]}`,
			i, i, fakeSHA, 100-i, i, 100+i,
		))
	}
	tomDoc := `{"schema_version":1,"topics":[` + strings.Join(topicsJSON, ",") + `]}`
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "radar", "top_of_mind.json"), []byte(tomDoc), 0o600); err != nil {
		t.Fatal(err)
	}

	origProvider := RegisteredNeedsMeIndexProvider
	t.Cleanup(func() { RegisteredNeedsMeIndexProvider = origProvider })

	// Provide 30 unsorted open cards (including RFC3339 timestamps, proposal IDs, and SHA digests in titles).
	RegisteredNeedsMeIndexProvider = func(_ string, _ time.Time) ([]OpenCardIndexEntry, error) {
		entries := make([]OpenCardIndexEntry, 0, 30)
		lanes := []string{"LATER", "DECIDE", "SIGN"}
		for i := 29; i >= 0; i-- {
			entries = append(entries, OpenCardIndexEntry{
				ID:          fmt.Sprintf("card-%02d", i),
				Lane:        lanes[i%3],
				Connector:   "gmail",
				Account:     "work",
				ThreadKey:   fmt.Sprintf("th-%02d", i),
				Title:       fmt.Sprintf("Card %02d follow-up prop-secret%02d %s %s", i, i, fakeSHA, strings.Repeat("detail ", 15)),
				Status:      "pending",
				Revision:    i%4 + 1,
				UpdatedDate: fmt.Sprintf("2026-12-%02dT14:35:22Z", (i%9)+1),
			})
		}
		return entries, nil
	}

	now1 := time.Date(2026, 12, 10, 15, 30, 12, 0, time.UTC)
	now2 := time.Date(2026, 12, 10, 15, 45, 59, 0, time.UTC)

	batch := events.LeasedBatch{
		LeaseID:  "lease-001",
		ScopeKey: "watch:triage",
		Events: []events.Event{
			{
				ID:       "evt-1",
				Source:   "connector:gmail",
				ScopeKey: "watch:triage",
				Title:    "UNTRUSTED SUBJECT SHOULD NOT APPEAR IN ZONE C",
				Prompt:   "UNTRUSTED BODY SHOULD NOT APPEAR IN ZONE C",
				Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-1"},
			},
			{
				ID:       "evt-2",
				Source:   "connector:gchat",
				ScopeKey: "watch:triage",
				Title:    "UNTRUSTED CHAT SUBJECT",
				Prompt:   "UNTRUSTED CHAT BODY",
				Metadata: map[string]string{"connector": "gchat", "account": "work", "thread_key": "sp-1"},
			},
		},
	}

	zoneB1, zoneC1, ids1 := BuildBatchTriagePrompt(vaultDir, batch, now1)
	zoneB2, zoneC2, ids2 := BuildBatchTriagePrompt(vaultDir, batch, now2)

	// 1. Byte caps
	if len(zoneB1) > MaxZoneBBytes {
		t.Fatalf("Zone B exceeded cap: %d > %d", len(zoneB1), MaxZoneBBytes)
	}
	if len(zoneC1) > MaxZoneCBytes {
		t.Fatalf("Zone C exceeded cap: %d > %d", len(zoneC1), MaxZoneCBytes)
	}

	// 2. Prefix-cache determinism: Zone B must be 100% byte-identical across different UTC minutes on the same day.
	if zoneB1 != zoneB2 {
		t.Fatalf("Zone B drifted across ticks:\n--- t1 ---\n%s\n--- t2 ---\n%s", zoneB1, zoneB2)
	}
	if strings.Join(ids1, ",") != strings.Join(ids2, ",") {
		t.Fatalf("openCardIDs order drifted across ticks: %v vs %v", ids1, ids2)
	}

	// 3. Open card cap <= 25 and exact match between returned openCardIDs and Zone B contents.
	if len(ids1) == 0 || len(ids1) > MaxZoneBOpenCards {
		t.Fatalf("expected 1..25 openCardIDs, got %d", len(ids1))
	}
	for _, cid := range ids1 {
		if !strings.Contains(zoneB1, "- "+cid+" |") {
			t.Fatalf("returned openCardID %q not rendered in Zone B", cid)
		}
	}

	// 4. Date-only YYYY-MM-DD (no HH:MM:SS timestamps), zero raw filenames, zero proposal IDs / SHA digests (S-8).
	for _, forbidden := range []string{"T14:35:22Z", "server.go", "handler.go", "config.yaml", "prop-abc123", "prop-leak99", "prop-secret", fakeSHA} {
		if strings.Contains(zoneB1, forbidden) {
			t.Fatalf("Zone B leaked forbidden token %q:\n%s", forbidden, zoneB1)
		}
	}
	if !strings.Contains(zoneB1, "PR#100") {
		t.Fatalf("expected semantic PR ref preserved in Zone B workstreams:\n%s", zoneB1)
	}
	// Verify lane priority ordering: SIGN appears before DECIDE, which appears before LATER.
	idxSign := strings.Index(zoneB1, "| SIGN |")
	idxDecide := strings.Index(zoneB1, "| DECIDE |")
	idxLater := strings.Index(zoneB1, "| LATER |")
	if idxSign < 0 || idxDecide < 0 || idxLater < 0 || !(idxSign < idxDecide && idxDecide < idxLater) {
		t.Fatalf("expected deterministic SIGN -> DECIDE -> LATER ordering (sign=%d decide=%d later=%d)", idxSign, idxDecide, idxLater)
	}

	// 5. Zone C: UTC minute, opaque batch counts/IDs, Step 1 instruction, zero untrusted title/body leakage.
	if !strings.Contains(zoneC1, "2026-12-10T15:30Z") || !strings.Contains(zoneC2, "2026-12-10T15:45Z") {
		t.Fatalf("expected UTC minute in Zone C, got:\n%s\n%s", zoneC1, zoneC2)
	}
	if !strings.Contains(zoneC1, "Events: 2 | Unique Threads: 2") || !strings.Contains(zoneC1, "hq watch manifest") {
		t.Fatalf("Zone C missing opaque counts or Step 1 instruction:\n%s", zoneC1)
	}
	if strings.Contains(zoneC1, "UNTRUSTED") {
		t.Fatalf("Zone C leaked untrusted event title/body:\n%s", zoneC1)
	}
}

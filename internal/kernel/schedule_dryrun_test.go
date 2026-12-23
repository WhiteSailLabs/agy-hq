package kernel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDryRunSchedulesIdleSleep_CatchesMissingIgnoreIdleAndHandlesFriday8dWindow(t *testing.T) {
	vaultDir := t.TempDir()
	// Weekday-only morning-brief missing ignore_idle: true, evaluated starting Friday afternoon.
	triggersYAML := `schedules:
  - id: morning-brief
    cron: "CRON_TZ=America/Los_Angeles 30 7 * * 1-5"
    mode: isolated_worker
    skill: morning-brief
    enabled: true
  - id: sleep-consolidate
    cron: "CRON_TZ=America/Los_Angeles 0 2 * * *"
    mode: isolated_worker
    skill: sleep-consolidate
    ignore_idle: true
    enabled: true
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(triggersYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// Friday 2026-12-25 16:00 PST (2026-12-26 00:00 UTC): a 24h window would see 0 weekday slots,
	// whereas the 8-day window catches all 6 upcoming weekday 07:30 slots!
	fridayPM := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	results := DryRunSchedulesIdleSleep(vaultDir, fridayPM, 8)
	if len(results) != 2 {
		t.Fatalf("expected 2 schedule dry-run results, got %+v", results)
	}

	byID := map[string]ScheduleIdleDryRunResult{}
	for _, r := range results {
		byID[r.ID] = r
	}
	mb := byID["morning-brief"]
	if !mb.CoreDaily || mb.EligibleSlots < 5 || mb.IdleSuppressedSlots != mb.EligibleSlots || !strings.Contains(mb.Issue, "ignore_idle: true") {
		t.Fatalf("expected morning-brief missing ignore_idle to flag all >=5 8d slots suppressed, got %+v", mb)
	}
	sc := byID["sleep-consolidate"]
	if !sc.CoreDaily || sc.EligibleSlots != 8 || sc.IdleSuppressedSlots != 0 || sc.Issue != "" {
		t.Fatalf("expected sleep-consolidate with ignore_idle=true to have 0 suppressed slots, got %+v", sc)
	}
}

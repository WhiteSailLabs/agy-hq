package kernel

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestPhase2DDispatchOutboxCalmFrontDeskAndHeadless(t *testing.T) {
	vaultDir := t.TempDir()
	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", t.TempDir())
	t.Setenv("HQ_CONFIG_DIR", t.TempDir())

	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)

	// Vacant desk + no LS: both critical & non-critical still pass through unified Pass 1 cleanly.
	crit, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:       "k-crit-1",
		Tier:     outbox.TierInterrupt,
		Critical: true,
		Title:    "Critical",
		Summary:  "Urgent",
	}, outbox.AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	nonCrit, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:          "k-norm-1",
		Tier:        outbox.TierInterrupt,
		SourceSkill: "inbox-triage",
		Title:       "Prepared reply",
		Summary:     "In console",
	}, outbox.AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	sched, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		ID:          "k-sched-1",
		Tier:        outbox.TierInterrupt,
		SourceSkill: "schedule",
		Title:       "Reminder",
		Summary:     "Standup",
	}, outbox.AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}

	n, err := DispatchOutboxToFrontDesk(vaultDir, now.Add(10*time.Minute), false)
	if err != nil || n != 3 {
		t.Fatalf("DispatchOutboxToFrontDesk headless: n=%d err=%v", n, err)
	}
	gCrit, _ := outbox.GetByID(vaultDir, crit.ID)
	gNorm, _ := outbox.GetByID(vaultDir, nonCrit.ID)
	gSched, _ := outbox.GetByID(vaultDir, sched.ID)
	if gCrit.Status != outbox.StatusDelivered || !gCrit.FrontDeskDeferred {
		t.Fatalf("expected critical delivered + deferred when headless: %+v", gCrit)
	}
	if gSched.Status != outbox.StatusDelivered || !gSched.FrontDeskDeferred {
		t.Fatalf("expected schedule reminder delivered + deferred when headless: %+v", gSched)
	}
	if gNorm.Status != outbox.StatusDelivered || gNorm.FrontDeskDeferred {
		t.Fatalf("expected non-critical delivered to Console only (not deferred to Front Desk): %+v", gNorm)
	}
}

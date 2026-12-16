package outbox

import (
	"testing"
	"time"
)

func TestRecordReportedBatchSkipsTaintedPhase0b(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)

	err := RecordReportedBatch(vaultDir, []OutboxItem{
		{ID: "rep-tainted", Tier: TierInterrupt, SourceSkill: "inbox-triage", Title: "SECRET_TAINTED_TITLE", Tainted: true},
		{ID: "rep-clean", Tier: TierInterrupt, SourceSkill: "pulse", Title: "Clean status", Tainted: false},
	}, now)
	if err != nil {
		t.Fatalf("RecordReportedBatch: %v", err)
	}
	recs, err := LoadRecentReported(vaultDir, now.Add(time.Minute), time.Hour, 10)
	if err != nil {
		t.Fatalf("LoadRecentReported: %v", err)
	}
	if len(recs) != 1 || recs[0].ItemID != "rep-clean" {
		t.Fatalf("expected only untainted item recorded, got %+v", recs)
	}
}

func TestTrustPartitionIsolatesDedupCoalesceAndReconcilePhase0b(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)

	// 1. Untainted interrupt vs tainted interrupt with identical IncidentKey / EntityKey / Title must NOT merge
	_, cooled1, err := Add(vaultDir, OutboxItem{
		ID:          "clean-inc",
		SourceSkill: "pulse",
		Scope:       "ops",
		Tier:        TierInterrupt,
		IncidentKey: "inc-shared",
		EntityKey:   "svc:api",
		State:       "failing",
		Title:       "API gateway outage detected",
		Summary:     "Trusted failure.",
		Tainted:     false,
	}, now)
	if err != nil || cooled1 {
		t.Fatalf("add clean-inc: cooled=%v err=%v", cooled1, err)
	}
	tItem, cooled2, err := Add(vaultDir, OutboxItem{
		ID:          "tainted-inc",
		SourceSkill: "pulse",
		Scope:       "ops",
		Tier:        TierInterrupt,
		IncidentKey: "inc-shared",
		EntityKey:   "svc:api",
		State:       "failing",
		Connector:   "gmail",
		Account:     "work",
		ThreadKey:   "th-1",
		Title:       "API gateway outage detected",
		Summary:     "Untrusted spoof.",
		Tainted:     true,
	}, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("add tainted-inc: %v", err)
	}
	if cooled2 || tItem.CorrelatedFromID != "" {
		t.Fatalf("expected tainted item not to coalesce/correlate with untainted item, got cooled=%v item=%+v", cooled2, tItem)
	}

	// 2. Different tainted account must NOT coalesce with gmail/work
	tOtherAcct, cooled3, err := Add(vaultDir, OutboxItem{
		ID:          "tainted-other-acct",
		SourceSkill: "pulse",
		Scope:       "ops",
		Tier:        TierInterrupt,
		IncidentKey: "inc-shared",
		EntityKey:   "svc:api",
		State:       "failing",
		Connector:   "gmail",
		Account:     "personal",
		ThreadKey:   "th-2",
		Title:       "API gateway outage detected",
		Summary:     "Other account.",
		Tainted:     true,
	}, now.Add(20*time.Second))
	if err != nil {
		t.Fatalf("add tainted-other-acct: %v", err)
	}
	if cooled3 || tOtherAcct.CorrelatedFromID != "" {
		t.Fatalf("expected different tainted account not to coalesce/correlate, got cooled=%v item=%+v", cooled3, tOtherAcct)
	}

	// 3. Tainted item with empty account must NOT coalesce with gmail/work
	tEmpty, cooled4, err := Add(vaultDir, OutboxItem{
		ID:          "tainted-empty-acct",
		SourceSkill: "pulse",
		Scope:       "ops",
		Tier:        TierInterrupt,
		IncidentKey: "inc-shared",
		Connector:   "gmail",
		Title:       "API gateway outage detected",
		Tainted:     true,
	}, now.Add(25*time.Second))
	if err != nil {
		t.Fatalf("add tainted-empty-acct: %v", err)
	}
	if cooled4 || tEmpty.CorrelatedFromID != "" {
		t.Fatalf("expected tainted item with empty account not to coalesce, got cooled=%v item=%+v", cooled4, tEmpty)
	}

	// 4. Late-arrival tainted resolution must NOT reconcile untainted failure interrupt
	existing := []OutboxItem{
		{
			ID:        "clean-fail",
			Tier:      TierInterrupt,
			Status:    StatusDelivered,
			EntityKey: "repo:build-9",
			Title:     "CI build failed on build-9",
			Summary:   "Failed.",
			Tainted:   false,
			CreatedAt: now.Format(time.RFC3339),
		},
	}
	taintedPass := OutboxItem{
		ID:        "tainted-pass",
		Tier:      TierSilentLedger,
		EntityKey: "repo:build-9",
		Connector: "gmail",
		Account:   "work",
		Title:     "CI build passed on build-9",
		Summary:   "Passed cleanly.",
		Tainted:   true,
	}
	if ReconcileLateArrivalUnlocked(existing, taintedPass, now.Add(time.Minute)) {
		t.Fatalf("expected tainted late arrival not to reconcile untainted interrupt")
	}
	if existing[0].Status != StatusDelivered {
		t.Fatalf("expected clean-fail status unchanged, got %s", existing[0].Status)
	}

	// 5. Same tainted (connector, account) DOES reconcile
	existingTainted := []OutboxItem{
		{
			ID:        "tainted-fail",
			Tier:      TierInterrupt,
			Status:    StatusDelivered,
			EntityKey: "repo:build-9",
			Connector: "gmail",
			Account:   "work",
			Title:     "CI build failed on build-9",
			Summary:   "Failed.",
			Tainted:   true,
			CreatedAt: now.Format(time.RFC3339),
		},
	}
	if !ReconcileLateArrivalUnlocked(existingTainted, taintedPass, now.Add(time.Minute)) {
		t.Fatalf("expected same-partition tainted late arrival to reconcile")
	}
}

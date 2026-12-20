package taint

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestTaintV2GrantImmutabilityAndLedgerFailoverClamp(t *testing.T) {
	vaultDir := t.TempDir()
	ctx := context.Background()

	// 1. Stage + Consume pending grant
	g := SessionGrant{
		GrantID:        "grant-001",
		Profile:        "scoped_delegate",
		SourceFQID:     "transport:acme-work-pack/team-peer-bot",
		CallerID:       "alice@example.com",
		PolicyID:       "workstream-status",
		RequestID:      "req-123",
		Tasks:          []string{"billing-v2"},
		AllowedHQVerbs: []string{"delegate read-request", "delegate read-task", "delegate reply", "delegate escalate"},
		EgressMode:     "auto_reply",
	}
	if err := StagePendingGrant(ctx, vaultDir, g); err != nil {
		t.Fatalf("StagePendingGrant: %v", err)
	}
	got, ok, err := ConsumePendingGrant(ctx, vaultDir, "grant-001")
	if err != nil || !ok || got.PolicyID != "workstream-status" {
		t.Fatalf("ConsumePendingGrant = (%+v, %v, %v)", got, ok, err)
	}
	// Second consume returns false
	if _, ok2, err2 := ConsumePendingGrant(ctx, vaultDir, "grant-001"); err2 != nil || ok2 {
		t.Fatalf("expected consumed grant to be removed, got (%v, %v)", ok2, err2)
	}

	// 2. Bind v2 record with Grant
	if _, err := Mark(ctx, vaultDir, Record{
		ConvID: "conv-delegate-1",
		Source: "spawn_batch:delegate",
		Grant:  &g,
	}); err != nil {
		t.Fatalf("Mark v2: %v", err)
	}

	// 3. Write-once immutability: cannot overwrite Grant or merge inbox connector keys
	g2 := g
	g2.GrantID = "grant-evil"
	if _, err := Mark(ctx, vaultDir, Record{ConvID: "conv-delegate-1", Source: "spawn_batch:delegate", Grant: &g2}); err == nil {
		t.Fatalf("expected overwrite of immutable grant to fail")
	}
	if _, err := Mark(ctx, vaultDir, Record{ConvID: "conv-delegate-1", Source: "gmail:thread:t1", Connector: "gmail", ItemKeys: []string{"gmail:thread:t1"}}); err == nil {
		t.Fatalf("expected cross-profile inbox merge onto granted session to fail")
	}

	// 4. Reverse direction: cannot attach Grant onto existing quarantined_reader
	if _, err := Mark(ctx, vaultDir, Record{ConvID: "conv-qr-1", Source: "gmail:thread:t1", Connector: "gmail", ItemKeys: []string{"gmail:thread:t1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Mark(ctx, vaultDir, Record{ConvID: "conv-qr-1", Source: "spawn_batch:delegate", Grant: &g}); err == nil {
		t.Fatalf("expected attaching grant onto existing quarantined_reader to fail")
	}

	// 5. P0-1 Ledger failover: deleting marker for v2 granted session MUST clamp to ProfileFailClosed (NOT quarantined_reader!)
	if err := os.Remove(markerPath(vaultDir, "conv-delegate-1")); err != nil {
		t.Fatal(err)
	}
	rec, tainted := Check(vaultDir, "conv-delegate-1")
	if !tainted || rec.Grant == nil || rec.Grant.Profile != ProfileFailClosed || !strings.HasPrefix(rec.Source, "fail_closed:") {
		t.Fatalf("expected v2 ledger failover to clamp to ProfileFailClosed, got %+v (tainted=%v)", rec, tainted)
	}

	// 6. Legacy v1 quarantined_reader still fails over cleanly with Grant == nil
	if err := os.Remove(markerPath(vaultDir, "conv-qr-1")); err != nil {
		t.Fatal(err)
	}
	recQR, taintedQR := Check(vaultDir, "conv-qr-1")
	if !taintedQR || recQR.Grant != nil || recQR.Connector != "gmail" {
		t.Fatalf("expected legacy v1 ledger failover to preserve quarantined_reader, got %+v", recQR)
	}
}

func TestBackgroundReadOnlyGrantIdempotentRebindAndCrossProfileRefusal(t *testing.T) {
	vaultDir := t.TempDir()
	ctx := context.Background()

	targets := []ScopedTarget{
		{Connector: "gmail", Account: "primary", ThreadKey: "thr-1", ItemIDs: []string{"msg-1"}},
		{Connector: "gchat", Account: "work", ThreadKey: "spaces/AAAA_1/threads/t1", ItemIDs: []string{"m-2"}},
	}
	cards := []string{"card-1", "card-2"}
	g := SessionGrant{
		GrantID:       "bgro-batch-1",
		Profile:       ProfileBackgroundReadOnly,
		ScopedTargets: targets,
		OpenCardIDs:   cards,
	}

	persisted, err := Mark(ctx, vaultDir, Record{
		ConvID:        "conv-bgro-1",
		Source:        "spawn_batch:connector:gmail",
		BatchID:       "batch-1",
		ScopedTargets: targets,
		OpenCardIDs:   cards,
		Grant:         &g,
	})
	if err != nil {
		t.Fatalf("Mark background_read_only: %v", err)
	}
	if persisted.SchemaVersion != SchemaVersion || persisted.Grant == nil || persisted.Grant.Profile != ProfileBackgroundReadOnly {
		t.Fatalf("unexpected persisted record: %+v", persisted)
	}
	if len(persisted.ScopedTargets) != 2 || len(persisted.OpenCardIDs) != 2 {
		t.Fatalf("expected ScopedTargets & OpenCardIDs persisted, got %+v", persisted)
	}

	// Idempotent re-bind with matching GrantID succeeds and does NOT mutate the immutable grant.
	rebound, err := Mark(ctx, vaultDir, Record{
		ConvID:    "conv-bgro-1",
		Source:    "watch_read",
		Connector: "gmail",
		ItemKeys:  []string{"thr-extra-ignored"},
		Grant: &SessionGrant{
			GrantID:     "bgro-batch-1",
			Profile:     ProfileBackgroundReadOnly,
			OpenCardIDs: []string{"card-mutated"},
		},
	})
	if err != nil {
		t.Fatalf("expected idempotent background_read_only re-bind to succeed, got %v", err)
	}
	if len(rebound.OpenCardIDs) != 2 || rebound.OpenCardIDs[0] != "card-1" || len(rebound.Grant.OpenCardIDs) != 2 {
		t.Fatalf("expected immutable grant preserved on re-bind, got %+v", rebound)
	}

	// Mismatched GrantID must be refused.
	if _, err := Mark(ctx, vaultDir, Record{
		ConvID: "conv-bgro-1",
		Source: "spawn_batch",
		Grant:  &SessionGrant{GrantID: "bgro-batch-2", Profile: ProfileBackgroundReadOnly},
	}); err == nil {
		t.Fatalf("expected mismatched GrantID overwrite to fail")
	}

	// Grantless inbox taint merge onto background_read_only must still be refused.
	if _, err := Mark(ctx, vaultDir, Record{
		ConvID:    "conv-bgro-1",
		Source:    "gmail:thread:thr-2",
		Connector: "gmail",
		ItemKeys:  []string{"thr-2"},
	}); err == nil {
		t.Fatalf("expected grantless inbox merge onto background_read_only to fail")
	}

	// Cross-profile merge onto classifier must remain refused.
	if _, err := Mark(ctx, vaultDir, Record{
		ConvID: "conv-cls-1",
		Source: "spawn_batch:delegate",
		Grant:  &SessionGrant{GrantID: "cls-1", Profile: "classifier"},
	}); err != nil {
		t.Fatalf("Mark classifier: %v", err)
	}
	if _, err := Mark(ctx, vaultDir, Record{
		ConvID:    "conv-cls-1",
		Source:    "gmail:thread:t1",
		Connector: "gmail",
		ItemKeys:  []string{"t1"},
	}); err == nil {
		t.Fatalf("expected cross-profile inbox merge onto classifier to fail")
	}

	// Removing marker for background_read_only must clamp to ProfileFailClosed via ledger failover.
	if err := os.Remove(markerPath(vaultDir, "conv-bgro-1")); err != nil {
		t.Fatal(err)
	}
	recFail, taintedFail := Check(vaultDir, "conv-bgro-1")
	if !taintedFail || !recFail.IsFailClosed() {
		t.Fatalf("expected v2 background_read_only ledger failover to clamp to ProfileFailClosed, got %+v", recFail)
	}
}

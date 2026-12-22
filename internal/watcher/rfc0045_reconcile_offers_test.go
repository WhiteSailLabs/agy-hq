package watcher_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func setProposalCreatedAt(t *testing.T, vaultDir, propID string, createdAt time.Time) {
	t.Helper()
	p := filepath.Join(vaultDir, "memory", "pending", propID+".json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read pending proposal %s: %v", propID, err)
	}
	var prop approvals.Proposal
	if err := json.Unmarshal(b, &prop); err != nil {
		t.Fatalf("unmarshal proposal: %v", err)
	}
	prop.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	nb, _ := json.MarshalIndent(prop, "", "  ")
	if err := os.WriteFile(p, nb, 0o600); err != nil {
		t.Fatalf("rewrite proposal: %v", err)
	}
}

func TestRFC0045Tier0ReconcilePendingConnectorOffers(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	propCreated := now.Add(-10 * time.Minute)

	// Mock connector returning 4 outbound items testing every RFC-0045 §6 guard:
	// 1. th-standalone: real server timestamp > CreatedAt+30s, ItemID != expectedHead -> RECONCILE!
	// 2. th-donor: real server timestamp > CreatedAt+30s, ItemID != expectedHead -> RECONCILE + settle donor!
	// 3. th-empty-ts: empty server timestamp (fallback would fabricate now!) -> DO NOT reconcile!
	// 4. th-same-head: ItemID == expectedHeadItemId -> DO NOT reconcile!
	// 5. th-skew: timestamp within 30s skew guard (CreatedAt+10s) -> DO NOT reconcile!
	script := `if [ "$1" = "outbound" ]; then
  cat <<'EOF'
{"items":[
  {"id":"out-standalone-2","thread":"th-standalone","ts":"2026-12-22T11:55:00Z","from":"owner@example.com"},
  {"id":"out-donor-2","thread":"th-donor","ts":"2026-12-22T11:56:00Z","from":"owner@example.com"},
  {"id":"out-empty-ts","thread":"th-empty-ts","ts":"","from":"owner@example.com"},
  {"id":"head-same-1","thread":"th-same-head","ts":"2026-12-22T11:57:00Z","from":"owner@example.com"},
  {"id":"out-skew-1","thread":"th-skew","ts":"2026-12-22T11:50:10Z","from":"owner@example.com"}
]}
EOF
  exit 0
fi
echo '{"items":[],"next_cursor":"c1"}'`

	setupCustomJSONMapConnector(t, vaultDir, "work-mail", script, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, map[string]interface{}{"outbound_verb": true})

	createOffer := func(tk, expectedHead string) approvals.Proposal {
		p, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
			ActionType:      "connector_offer",
			Summary:         "Draft reply " + tk,
			Command:         "hq watch status",
			TargetConnector: "work-mail",
			TargetAccount:   "work",
			TargetThreadKey: tk,
			Metadata: map[string]string{
				"action":             "reply",
				"expectedHeadItemId": expectedHead,
			},
		})
		if err != nil {
			t.Fatalf("CreateWithOptions(%s): %v", tk, err)
		}
		setProposalCreatedAt(t, vaultDir, p.ID, propCreated)
		return p
	}

	pStandalone := createOffer("th-standalone", "head-0")
	pDonor := createOffer("th-donor", "head-d0")
	pEmptyTS := createOffer("th-empty-ts", "head-e0")
	pSameHead := createOffer("th-same-head", "head-same-1")
	pSkew := createOffer("th-skew", "head-s0")
	pStaged := createOffer("th-staged", "head-st0")
	// Non-reply connector_offer (e.g. merge_pr) on th-standalone MUST NOT be reconciled by an outbound reply (P1-4).
	pNonReply, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Merge PR on th-standalone",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-standalone",
		Metadata: map[string]string{
			"action":             "merge_pr",
			"expectedHeadItemId": "head-0",
		},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(non-reply): %v", err)
	}
	setProposalCreatedAt(t, vaultDir, pNonReply.ID, propCreated)

	// Donor outbox card linked to pDonor.
	donorCard, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-donor",
		Title:       "Donor thread",
		Summary:     "summary",
		ProposalIDs: []string{pDonor.ID},
	}, propCreated.Add(-2*time.Minute))
	if err != nil {
		t.Fatalf("outbox.Add(donor): %v", err)
	}

	// Staged thread with owner-authored head strictly newer than propCreated for pStaged.
	_, err = watcher.SaveStagedThread(vaultDir, "work-mail", "work", "th-staged", connector.QuarantinedThread{
		HeadItemID: "msg-owner-staged",
		Messages: []connector.QuarantinedMessage{
			{ItemID: "head-st0", Sender: "alice@example.com", Timestamp: propCreated.Add(-2 * time.Minute).Format(time.RFC3339), Body: "Hi"},
			{ItemID: "msg-owner-staged", Sender: "Owner <owner@example.com>", Timestamp: propCreated.Add(4 * time.Minute).Format(time.RFC3339), Body: "Handled"},
		},
	}, now, now, "daemon_dispatch")
	if err != nil {
		t.Fatalf("SaveStagedThread: %v", err)
	}

	_ = watcher.AutoSettleCorroboratedCards(context.Background(), vaultDir, nil, false, now)

	pending, _, err := approvals.ListReadOnly(vaultDir, now)
	if err != nil {
		t.Fatalf("approvals.ListReadOnly: %v", err)
	}
	pendByID := make(map[string]bool, len(pending))
	for _, p := range pending {
		pendByID[p.ID] = true
	}

	// Should be reconciled: pStandalone, pDonor, pStaged.
	for name, id := range map[string]string{
		"standalone": pStandalone.ID,
		"donor":      pDonor.ID,
		"staged":     pStaged.ID,
	} {
		if pendByID[id] {
			t.Errorf("expected %s offer (%s) to be reconciled externally, still pending", name, id)
		}
	}

	// Should remain pending: pEmptyTS, pSameHead, pSkew, pNonReply.
	for name, id := range map[string]string{
		"empty-ts":  pEmptyTS.ID,
		"same-head": pSameHead.ID,
		"skew":      pSkew.ID,
		"non-reply": pNonReply.ID,
	} {
		if !pendByID[id] {
			t.Errorf("expected %s offer (%s) to stay pending (guard violation), but it was reconciled", name, id)
		}
	}

	// Donor card should be cleanly closed by ReconcileSettledProposals + SettleCard (zero DraftDiscarded badge).
	gotDonor, err := outbox.GetByID(vaultDir, donorCard.ID)
	if err != nil {
		t.Fatalf("outbox.GetByID(donor): %v", err)
	}
	if !outbox.IsClosedStatus(gotDonor.Status) {
		t.Fatalf("expected donor card settled cleanly after external offer reconciliation, got status=%q", gotDonor.Status)
	}

	// Verify interventions recorded reconciled_external (zero rejection penalty).
	recs, _ := approvals.LoadInterventions(vaultDir)
	reconciledCount := 0
	for _, r := range recs {
		if r.Decision == "reconciled_external" {
			reconciledCount++
		}
	}
	if reconciledCount != 3 {
		t.Fatalf("expected 3 reconciled_external records, got %d (%+v)", reconciledCount, recs)
	}
}

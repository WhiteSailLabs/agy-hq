package channels

import (
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestEnqueueTaskBlockedSuppressesTaintedAndUntrustedPhase0a(t *testing.T) {
	vaultDir, _, fqid := setupTrustedBridgeVault(t, "")
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	taintedConv := "conv-tainted-bridge-1"
	if err := taint.MarkSession(vaultDir, taintedConv, "gmail:thread:t42"); err != nil {
		t.Fatalf("MarkSession: %v", err)
	}

	// 1. Tainted conversation (hashed taint file) must be suppressed
	if err := EnqueueTaskBlocked(vaultDir, approvals.Proposal{
		ID:             "prop-tainted-conv",
		ConversationID: taintedConv,
		ActionType:     "external_action",
		Summary:        "Should not enqueue",
	}, now); err != nil {
		t.Fatalf("EnqueueTaskBlocked tainted conv: %v", err)
	}

	// 2. Untrusted connector_offer proposal from untainted conv must be suppressed
	if err := EnqueueTaskBlocked(vaultDir, approvals.Proposal{
		ID:              "prop-offer",
		ConversationID:  "conv-clean-bridge-1",
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		Summary:         "Offer reply",
	}, now.Add(time.Second)); err != nil {
		t.Fatalf("EnqueueTaskBlocked offer: %v", err)
	}

	if st, err := loadBridgeStateUnlocked(vaultDir, fqid); err == nil && len(st.RetryQueue) != 0 {
		t.Fatalf("expected 0 queued task_blocked notifications for tainted/untrusted proposals, got %d: %+v", len(st.RetryQueue), st.RetryQueue)
	}

	// 3. Trusted proposal from untainted conversation should enqueue
	if err := EnqueueTaskBlocked(vaultDir, approvals.Proposal{
		ID:             "prop-trusted",
		ConversationID: "conv-clean-bridge-2",
		ActionType:     "external_action",
		Summary:        "Trusted PR push",
	}, now.Add(2*time.Second)); err != nil {
		t.Fatalf("EnqueueTaskBlocked trusted: %v", err)
	}
	st, err := loadBridgeStateUnlocked(vaultDir, fqid)
	if err != nil {
		t.Fatalf("loadBridgeStateUnlocked: %v", err)
	}
	if len(st.RetryQueue) != 1 || st.RetryQueue[0].ItemKey != "proposal:prop-trusted" {
		t.Fatalf("expected exactly 1 queued notification for prop-trusted, got %+v", st.RetryQueue)
	}
}

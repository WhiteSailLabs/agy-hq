package offer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func TestStageOfferByItemIDResolvesTargetAndBlocksUnknownTimeoutRedraft(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	enabled := true
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      "gmail",
		Enabled:        &enabled,
		DefaultAccount: "work",
		Accounts: map[string]connector.AccountInstance{
			"work": {Email: "owner@example.com"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Stage thread with single human sender.
	if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", "thr-item-1", connector.QuarantinedThread{
		Connector:                 "gmail",
		Account:                   "work",
		ThreadKey:                 "thr-item-1",
		HeadItemID:                "msg-item-1",
		SubjectOrRoom:             "Rollout question",
		AuthenticatedParticipants: []string{"alice@example.com", "owner@example.com"},
		Messages: []connector.QuarantinedMessage{
			{ItemID: "msg-item-1", Sender: "Alice <alice@example.com>", Timestamp: now.Format(time.RFC3339), Body: "Ready?"},
		},
	}, now.Add(-time.Second), now, "watcher"); err != nil {
		t.Fatal(err)
	}

	item, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ob-item-1",
		SourceSkill:   "inbox-triage",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-item-1",
		Title:         "Rollout question",
		Summary:       "Alice asked if rollout is ready.",
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	convID := "conv-item-stage"
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: convID,
		Source: "background_read_only",
		Grant: &taint.SessionGrant{
			Profile:        taint.ProfileBackgroundReadOnly,
			ExpiresAt:      now.Add(15 * time.Minute).Format(time.RFC3339),
			AllowedHQVerbs: []string{"offer stage"},
			ScopedTargets:  []taint.ScopedTarget{{Connector: "gmail", Account: "work", ThreadKey: "thr-item-1", ItemIDs: []string{"msg-item-1"}}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Stage purely by --item=<id> without passing --connector, --account, --action, --thread, or --to!
	prop, err := StageOffer(context.Background(), vaultDir, StageRequest{
		ItemID:   item.ID,
		Body:     "Yes, ready to ship at 10am.",
		Summary:  "Confirm rollout timing to Alice",
		FlagConv: convID,
	})
	if err != nil {
		t.Fatalf("StageOffer(--item) failed: %v", err)
	}
	if prop.TargetConnector != "gmail" || prop.TargetAccount != "work" || prop.TargetThreadKey != "thr-item-1" {
		t.Fatalf("unexpected resolved target: %+v", prop)
	}
	if prop.Metadata["recipients"] != "alice@example.com" || prop.Metadata["replyTargetState"] != ReplyTargetResolved || prop.Metadata["sourceItemId"] != item.ID {
		t.Fatalf("unexpected offer metadata: %+v", prop.Metadata)
	}

	// 2. Conflicting --connector with --item MUST be rejected.
	if _, err := StageOffer(context.Background(), vaultDir, StageRequest{
		ItemID:    item.ID,
		Connector: "gchat",
		Body:      "Should fail",
		FlagConv:  convID,
	}); err == nil || !strings.Contains(err.Error(), "conflicting with --connector") {
		t.Fatalf("expected conflict error when --connector disagrees with --item, got %v", err)
	}

	// 3. Record an execution_unknown (timeout) intervention for msg-item-1 -> tainted re-draft MUST be blocked!
	rec := approvals.InterventionRecord{
		Timestamp: now.Add(time.Minute).Format(time.RFC3339),
		Decision:  "execution_unknown",
		Outcome:   approvals.OutcomeUnknown,
		Proposal:  prop,
		Error:     "command timed out after 2m0s: context deadline exceeded",
	}
	rawRec, _ := json.Marshal(rec)
	ivPath := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	_ = os.MkdirAll(filepath.Dir(ivPath), 0o700)
	if err := os.WriteFile(ivPath, append(rawRec, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StageOffer(context.Background(), vaultDir, StageRequest{
		ItemID:   item.ID,
		Body:     "Duplicate retry after timeout",
		FlagConv: convID,
	}); err == nil || !strings.Contains(err.Error(), "execution_unknown") {
		t.Fatalf("expected execution_unknown to block blind re-draft, got %v", err)
	}
}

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
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func seedStagedGmailForTest(t *testing.T, vaultDir, threadKey, headID, subject string, participants []string, msgs []connector.QuarantinedMessage) string {
	t.Helper()
	now := time.Now().UTC()
	qt := connector.QuarantinedThread{
		Connector:                 "gmail",
		Account:                   "work",
		ThreadKey:                 threadKey,
		HeadItemID:                headID,
		SubjectOrRoom:             subject,
		AuthenticatedParticipants: participants,
		Messages:                  msgs,
	}
	if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", threadKey, qt, now.Add(time.Second), now.Add(time.Second), "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread: %v", err)
	}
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
		t.Fatalf("SaveInstance(gmail): %v", err)
	}
	convID := "conv-offer-recip-" + threadKey
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    convID,
		Source:    "connector:gmail",
		Connector: "gmail",
		Account:   "work",
		ScopedTargets: []taint.ScopedTarget{{
			Connector: "gmail", Account: "work", ThreadKey: threadKey,
		}},
		Grant: &taint.SessionGrant{
			GrantID:        "bgro-recip-" + threadKey,
			Profile:        taint.ProfileBackgroundReadOnly,
			AllowedHQVerbs: []string{"watch read", "offer stage"},
			ScopedTargets:  []taint.ScopedTarget{{Connector: "gmail", Account: "work", ThreadKey: threadKey}},
		},
	}); err != nil {
		t.Fatalf("taint.Mark: %v", err)
	}
	return convID
}

func TestStageOffer_AutoResolvesHumanRecipientAndRejectsNoReplyNoBounce(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// 1. Omitted --to on a human Gmail thread safely auto-resolves --to and subject, passing verb validation.
	convHuman := seedStagedGmailForTest(t, vaultDir, "thr-human-1", "msg-h1", "Shipment ETA", []string{"alice@example.com", "owner@example.com"}, []connector.QuarantinedMessage{
		{ItemID: "msg-h1", Sender: "Alice <alice@example.com>", Timestamp: now.Format(time.RFC3339), Body: "Can you confirm delivery?"},
	})
	prop, err := StageOffer(context.Background(), vaultDir, StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "send_reply",
		ThreadKey: "thr-human-1",
		Body:      "Confirmed, today works!",
		FlagConv:  convHuman,
	})
	if err != nil {
		t.Fatalf("expected human gmail send_reply with auto-resolved --to to succeed, got: %v", err)
	}
	if prop.Metadata["recipients"] != "alice@example.com" {
		t.Fatalf("expected auto-resolved recipients metadata 'alice@example.com', got %q", prop.Metadata["recipients"])
	}
	payloadRaw, err := os.ReadFile(filepath.Join(vaultDir, "approvals", "payloads", prop.ID+".json"))
	if err != nil {
		t.Fatalf("read staged payload: %v", err)
	}
	var env connector.OfferApplyEnvelope
	if err := json.Unmarshal(payloadRaw, &env); err != nil {
		t.Fatalf("decode payload envelope: %v", err)
	}
	if env.Params["to"] != "alice@example.com" {
		t.Fatalf("expected envelope params[to]='alice@example.com', got %+v", env.Params)
	}
	if env.Params["subject"] != "Re: Shipment ETA" {
		t.Fatalf("expected derived subject 'Re: Shipment ETA', got %+v", env.Params)
	}

	// 2. Automated no-bounce / noreply sender MUST NOT be silently auto-filled (and explicit --to is also rejected).
	convNoBounce := seedStagedGmailForTest(t, vaultDir, "thr-nobounce-1", "msg-nb1", "Ticket update", []string{"ticket-nobounce@example.com", "owner@example.com"}, []connector.QuarantinedMessage{
		{ItemID: "msg-nb1", Sender: "Support System <ticket-nobounce@example.com>", Timestamp: now.Format(time.RFC3339), Body: "Ticket updated."},
	})
	if _, err := StageOffer(context.Background(), vaultDir, StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "send_reply",
		ThreadKey: "thr-nobounce-1",
		Body:      "Thanks!",
		FlagConv:  convNoBounce,
	}); err == nil || !strings.Contains(err.Error(), "automated/no-reply") {
		t.Fatalf("expected automated/no-reply refusal when omitting --to on ticket-nobounce sender, got: %v", err)
	}
	if _, err := StageOffer(context.Background(), vaultDir, StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "send_reply",
		ThreadKey: "thr-nobounce-1",
		Params:    map[string]string{"to": "ticket-nobounce@example.com"},
		Body:      "Thanks!",
		FlagConv:  convNoBounce,
	}); err == nil || !strings.Contains(err.Error(), "automated/no-reply") {
		t.Fatalf("expected explicit --to=ticket-nobounce@example.com to be rejected, got: %v", err)
	}

	// 3. Ambiguous multi-counterparty thread (latest msg from owner, 2 non-owner authenticated emails)
	// fails at stage time instead of guessing or staging an empty --to.
	convAmbig := seedStagedGmailForTest(t, vaultDir, "thr-ambig-1", "msg-a1", "Group sync", []string{"alice@example.com", "bob@example.com", "owner@example.com"}, []connector.QuarantinedMessage{
		{ItemID: "msg-a1", Sender: "owner@example.com", Timestamp: now.Format(time.RFC3339), Body: "Following up."},
	})
	if _, err := StageOffer(context.Background(), vaultDir, StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "send_reply",
		ThreadKey: "thr-ambig-1",
		Body:      "Sounds good.",
		FlagConv:  convAmbig,
	}); err == nil || !strings.Contains(err.Error(), `empty value for required parameter "to"`) {
		t.Fatalf("expected missing required verb param 'to' error at stage time, got: %v", err)
	}
}

func TestStageOffer_FailedPriorExecutionDoesNotBlockRestage(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()
	convID := seedStagedGmailForTest(t, vaultDir, "thr-retry-1", "msg-r1", "Retry check", []string{"alice@example.com"}, []connector.QuarantinedMessage{
		{ItemID: "msg-r1", Sender: "alice@example.com", Timestamp: now.Format(time.RFC3339), Body: "Please confirm."},
	})

	// Seed BOTH a legacy failed "approved" record (with non-empty Error) and a new "execution_failed" record.
	for _, rec := range []approvals.InterventionRecord{
		{
			Timestamp: now.Format(time.RFC3339),
			Decision:  "approved",
			Error:     "exit status 1",
			Proposal: approvals.Proposal{
				ID: "prop-legacy-fail", ActionType: "connector_offer",
				TargetConnector: "gmail", TargetAccount: "work", TargetThreadKey: "thr-retry-1",
				Metadata: map[string]string{"expectedHeadItemId": "msg-r1", "threadKey": "thr-retry-1"},
			},
		},
		{
			Timestamp: now.Add(time.Second).Format(time.RFC3339),
			Decision:  "execution_failed",
			Error:     "exit status 1",
			Proposal: approvals.Proposal{
				ID: "prop-new-fail", ActionType: "connector_offer",
				TargetConnector: "gmail", TargetAccount: "work", TargetThreadKey: "thr-retry-1",
				Metadata: map[string]string{"expectedHeadItemId": "msg-r1", "threadKey": "thr-retry-1"},
			},
		},
	} {
		b, _ := json.Marshal(rec)
		p := filepath.Join(vaultDir, "memory", "interventions.jsonl")
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
	}

	if _, err := StageOffer(context.Background(), vaultDir, StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "send_reply",
		ThreadKey: "thr-retry-1",
		Params:    map[string]string{"to": "alice@example.com"},
		Body:      "Confirmed.",
		FlagConv:  convID,
	}); err != nil {
		t.Fatalf("expected failed prior offer execution not to block re-staging on same head, got: %v", err)
	}
}

package offer_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/offer"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func setupGmailMockThread(t *testing.T, vaultDir, mockDir, threadID, headMsgID string) {
	t.Helper()
	privGmail := filepath.Join(vaultDir, "private", "gmail")
	if err := os.MkdirAll(privGmail, 0o700); err != nil {
		t.Fatalf("mkdir private/gmail: %v", err)
	}
	reg := map[string]interface{}{
		"defaultAccount": "work",
		"accounts": map[string]interface{}{
			"work": map[string]interface{}{
				"alias":   "work",
				"email":   "user@acme.com",
				"enabled": true,
			},
		},
	}
	regBytes, _ := json.MarshalIndent(reg, "", "  ")
	_ = os.WriteFile(filepath.Join(privGmail, "accounts.json"), regBytes, 0o600)

	threadsDir := filepath.Join(mockDir, "threads")
	_ = os.MkdirAll(threadsDir, 0o700)
	threadDoc := map[string]interface{}{
		"id": threadID,
		"messages": []map[string]interface{}{
			{
				"id":           headMsgID,
				"internalDate": "1731600000000",
				"snippet":      "Please confirm Q4 architecture review",
				"payload": map[string]interface{}{
					"headers": []map[string]string{
						{"name": "From", "value": "Alice Smith <alice@example.com>"},
						{"name": "To", "value": "user@acme.com"},
						{"name": "Subject", "value": "Q4 Architecture Review"},
						{"name": "Authentication-Results", "value": "mx.google.com; dkim=pass header.d=example.com; spf=pass"},
					},
				},
			},
		},
	}
	tBytes, _ := json.MarshalIndent(threadDoc, "", "  ")
	if err := os.WriteFile(filepath.Join(threadsDir, threadID+".json"), tBytes, 0o600); err != nil {
		t.Fatalf("write mock thread: %v", err)
	}
}

func TestOfferStageParticipantLockSupersedeAndPrecondition(t *testing.T) {
	vaultDir := t.TempDir()
	mockDir := t.TempDir()
	t.Setenv("HQ_GMAIL_MOCK_DIR", mockDir)

	setupGmailMockThread(t, vaultDir, mockDir, "th-500", "msg-501")

	convID := "conv-tainted-offer-1"
	_, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    convID,
		Source:    "watch_read:gmail:work:th-500",
		Connector: "gmail",
		Account:   "work",
		ItemKeys:  []string{"th-500"},
	})
	if err != nil {
		t.Fatalf("taint.Mark: %v", err)
	}

	// 1. Display-name smuggling `"alice@example.com" <x@evil.com>` MUST fail RFC 5322 participant_lock!
	_, spoofErr := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "reply",
		ThreadKey: "th-500",
		Params: map[string]string{
			"to":      `"alice@example.com" <x@evil.com>`,
			"subject": "Re: Q4 Architecture Review",
		},
		Body:     "Looks good.",
		FlagConv: convID,
	})
	if spoofErr == nil || !strings.Contains(spoofErr.Error(), "participant_lock violation") {
		t.Fatalf("expected display-name smuggling recipient to be rejected, got: %v", spoofErr)
	}

	// 2. Foreign thread `th-999` under tainted session MUST fail scope lock!
	_, foreignErr := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "reply",
		ThreadKey: "th-999",
		Params:    map[string]string{"to": "alice@example.com"},
		Body:      "Looks good.",
		FlagConv:  convID,
	})
	if foreignErr == nil || !strings.Contains(foreignErr.Error(), "scope violation") {
		t.Fatalf("expected foreign thread offer to fail scope lock, got: %v", foreignErr)
	}

	// 3. Valid reply to authenticated participant stages HashVersion: 2 proposal + SupersedePrior
	prop1, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "reply",
		ThreadKey: "th-500",
		Params: map[string]string{
			"to":      "Alice Smith <alice@example.com>",
			"subject": "Re: Q4 Architecture Review",
		},
		Body:     "Draft v1: Thursday 2pm works.",
		FlagConv: convID,
	})
	if err != nil {
		t.Fatalf("valid StageOffer failed: %v", err)
	}
	if prop1.HashVersion != 2 || prop1.PayloadSHA256 == "" || prop1.Metadata["expectedHeadItemId"] != "msg-501" {
		t.Fatalf("unexpected v2 proposal metadata: %+v", prop1)
	}
	if prop1.ResumeOnDecide {
		t.Fatalf("expected StageOffer to default ResumeOnDecide=false, got true")
	}

	// 4. Staging revised draft v2 on same thread supersedes prop1 automatically; tainted caller cannot force ResumeOnDecide/ContinuationNote
	wantResume := true
	prop2, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "reply",
		ThreadKey: "th-500",
		Params: map[string]string{
			"to":      "alice@example.com",
			"subject": "Re: Q4 Architecture Review",
		},
		Body:             "Draft v2: Friday 10am works.",
		ResumeOnDecide:   &wantResume,
		ContinuationNote: "must be stripped under taint",
		FlagConv:         convID,
	})
	if err != nil {
		t.Fatalf("second StageOffer failed: %v", err)
	}
	if prop2.ResumeOnDecide || prop2.ContinuationNote != "" {
		t.Fatalf("expected tainted StageOffer to force ResumeOnDecide=false and empty ContinuationNote, got %+v", prop2)
	}
	pending, _ := approvals.List(vaultDir)
	if len(pending) != 1 || pending[0].ID != prop2.ID {
		t.Fatalf("expected prop1 to be superseded leaving only prop2, got %+v", pending)
	}

	// 5. Simulate new message `msg-502` arriving on thread BEFORE human approves -> precondition MUST block!
	setupGmailMockThread(t, vaultDir, mockDir, "th-500", "msg-502")
	_, appErr := approvals.ApproveProposal(vaultDir, prop2.ID, prop2.SHA256[:12])
	if appErr == nil || !strings.Contains(appErr.Error(), "stale offer") {
		t.Fatalf("expected stale thread head precondition to block approval, got: %v", appErr)
	}

	// 6. Untainted caller also defaults ResumeOnDecide to false when unspecified.
	untaintedProp, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "reply",
		ThreadKey: "th-500",
		Params:    map[string]string{"to": "alice@example.com"},
		Body:      "Clean follow-up.",
		FlagConv:  "conv-untainted-offer-1",
	})
	if err != nil {
		t.Fatalf("untainted StageOffer failed: %v", err)
	}
	if untaintedProp.ResumeOnDecide {
		t.Fatalf("expected untainted StageOffer to default ResumeOnDecide=false, got true")
	}
}

func enqueueLeaseAndBindWatchEvents(t *testing.T, vaultDir, convID string, evs []events.Event, now time.Time) ([]events.Event, taint.Record) {
	t.Helper()
	if _, _, err := events.EnqueueBatch(vaultDir, evs, now.Add(-time.Minute)); err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	batches, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) == 0 {
		t.Fatalf("LeaseNextBatchesWithReaped: len=%d err=%v", len(batches), err)
	}
	var allIDs []string
	var bound []events.Event
	for _, b := range batches {
		allIDs = append(allIDs, b.EventIDs()...)
		bound = append(bound, b.Events...)
	}
	if err := events.BindBatchConversation(vaultDir, allIDs, convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}
	leased, err := events.ListLeasedByConversation(vaultDir, convID)
	if err != nil {
		t.Fatalf("ListLeasedByConversation: %v", err)
	}
	rec, marked, err := authz.BindSessionFromEvents(context.Background(), vaultDir, convID, leased)
	if err != nil || !marked {
		t.Fatalf("BindSessionFromEvents: marked=%v err=%v", marked, err)
	}
	return leased, rec
}

func appendInterventionFixture(t *testing.T, vaultDir string, rec approvals.InterventionRecord) {
	t.Helper()
	p := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal intervention: %v", err)
	}
	if err := store.AppendLineNoFollow(p, append(b, '\n'), 0o600); err != nil {
		t.Fatalf("append intervention: %v", err)
	}
}

func TestOfferStageBackgroundReadOnlySingleThreadSucceeds(t *testing.T) {
	vaultDir := t.TempDir()
	mockDir := t.TempDir()
	t.Setenv("HQ_GMAIL_MOCK_DIR", mockDir)

	setupGmailMockThread(t, vaultDir, mockDir, "th-600", "msg-602")

	// Bind 2 coalesced/sibling events belonging to the SAME single thread (th-600) under ProfileBackgroundReadOnly.
	// BindSessionFromEvents populates both ScopedTargets (1 thread) AND ItemKeys (3 strings: msg-601, msg-602, th-600).
	// Single-thread staging MUST succeed inline without false D1=1A rejection.
	now := time.Now().UTC()
	convID := "conv-bgro-single-1"
	_, rec := enqueueLeaseAndBindWatchEvents(t, vaultDir, convID, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Review part 1", Prompt: "Triage th-600", TaintOnSpawn: true,
			Metadata: map[string]string{
				"authz_profile":      taint.ProfileBackgroundReadOnly,
				"connector":          "gmail",
				"account":            "work",
				"thread_key":         "th-600",
				"item_id":            "msg-601",
				"item_key":           "msg-601",
				"coalesced_item_ids": "msg-601,msg-602",
			},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Review part 2", Prompt: "Triage th-600", TaintOnSpawn: true,
			Metadata: map[string]string{
				"authz_profile": taint.ProfileBackgroundReadOnly,
				"connector":     "gmail",
				"account":       "work",
				"thread_key":    "th-600",
				"item_id":       "msg-602",
				"item_key":      "msg-602",
			},
		},
	}, now)
	if rec.Grant == nil || rec.Grant.Profile != taint.ProfileBackgroundReadOnly {
		t.Fatalf("expected background_read_only grant, got %+v", rec)
	}
	if len(rec.ItemKeys) < 2 {
		t.Fatalf("expected multi-item single-thread ItemKeys fixture, got %v", rec.ItemKeys)
	}

	// participant_lock still enforced on single-thread background_read_only session.
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-600",
		Params: map[string]string{"to": "attacker@example.com"}, Body: "No.", FlagConv: convID,
	}); err == nil || !strings.Contains(err.Error(), "participant_lock violation") {
		t.Fatalf("expected participant_lock violation, got %v", err)
	}

	// Valid single-thread reply stages inline and flags contextual PII/secrets via ScanOutboundContextualPII.
	syntheticSecretBody := "Confirmed for Thursday. Debug header: " + "-----BEGIN " + "PRIVATE KEY-----"
	prop, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-600",
		Params:   map[string]string{"to": "alice@example.com", "subject": "Re: Q4 Architecture Review"},
		Body:     syntheticSecretBody,
		FlagConv: convID,
	})
	if err != nil {
		t.Fatalf("single-thread ProfileBackgroundReadOnly StageOffer failed: %v", err)
	}
	if prop.HashVersion != 2 || prop.Metadata["expectedHeadItemId"] != "msg-602" {
		t.Fatalf("unexpected staged proposal: %+v", prop)
	}
	if prop.RiskTier != "pii_warning" || len(prop.RiskFlags) == 0 {
		t.Fatalf("expected ScanOutboundContextualPII to flag synthetic PEM header, got tier=%q flags=%v", prop.RiskTier, prop.RiskFlags)
	}

	// Direct BindBackgroundReadOnlySession (without leased events) on 1 ScopedTarget also succeeds inline.
	convDirect := "conv-bgro-direct-single"
	if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convDirect, "batch-direct-1", []taint.ScopedTarget{
		{Connector: "gmail", Account: "work", ThreadKey: "th-600", ItemIDs: []string{"msg-602"}},
	}, nil, 10*time.Minute); err != nil {
		t.Fatalf("BindBackgroundReadOnlySession: %v", err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "gmail:thread:th-600",
		Params:   map[string]string{"to": "alice@example.com"},
		Body:     "Direct single-thread reply.",
		FlagConv: convDirect,
	}); err != nil {
		t.Fatalf("direct single-thread ScopedTarget StageOffer failed: %v", err)
	}
}

func TestOfferStageMultiThreadBatchRejectedD1_1A(t *testing.T) {
	vaultDir := t.TempDir()
	mockDir := t.TempDir()
	t.Setenv("HQ_GMAIL_MOCK_DIR", mockDir)

	setupGmailMockThread(t, vaultDir, mockDir, "th-a", "msg-a1")
	setupGmailMockThread(t, vaultDir, mockDir, "th-b", "msg-b1")

	const wantD1Err = "offer staging disabled in multi-thread batch (D1=1A): emit DECIDE card and delegate to isolated 1-thread drafter or manual Draft reply"
	now := time.Now().UTC()

	// 1. Multi-thread ProfileBackgroundReadOnly batch (2 threads on same gmail:work), targeting thread present in ScopedTargets.
	convSameConn := "conv-d1-same-conn"
	_, recSameConn := enqueueLeaseAndBindWatchEvents(t, vaultDir, convSameConn, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Thread A", Prompt: "Triage th-a", TaintOnSpawn: true,
			Metadata: map[string]string{"authz_profile": taint.ProfileBackgroundReadOnly, "connector": "gmail", "account": "work", "thread_key": "th-a", "item_id": "msg-a1"},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Thread B", Prompt: "Triage th-b", TaintOnSpawn: true,
			Metadata: map[string]string{"authz_profile": taint.ProfileBackgroundReadOnly, "connector": "gmail", "account": "work", "thread_key": "th-b", "item_id": "msg-b1"},
		},
	}, now)
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-a",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Reply A", FlagConv: convSameConn,
	}); err == nil || !strings.Contains(err.Error(), wantD1Err) {
		t.Fatalf("expected D1=1A rejection for 2-thread same-connector batch, got: %v", err)
	}
	// VerifyTaintedThreadScope (used by `hq outbox add`) MUST still allow valid threads in multi-thread batch.
	if err := offer.VerifyTaintedThreadScope(vaultDir, convSameConn, "gmail", "work", "th-a", recSameConn); err != nil {
		t.Fatalf("expected VerifyTaintedThreadScope to allow valid thread in multi-thread batch, got: %v", err)
	}

	// 2. Cross-connector batch sharing identical bare threadKey ("th-a" on gmail:work + "th-a" on gchat:work).
	convCrossConn := "conv-d1-cross-conn"
	if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convCrossConn, "batch-cross-conn", []taint.ScopedTarget{
		{Connector: "gmail", Account: "work", ThreadKey: "th-a", ItemIDs: []string{"msg-a1"}},
		{Connector: "gchat", Account: "work", ThreadKey: "th-a", ItemIDs: []string{"gc-1"}},
	}, nil, 10*time.Minute); err != nil {
		t.Fatalf("BindBackgroundReadOnlySession cross-conn: %v", err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-a",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Reply A", FlagConv: convCrossConn,
	}); err == nil || !strings.Contains(err.Error(), wantD1Err) {
		t.Fatalf("expected D1=1A rejection for cross-connector batch with same bare threadKey, got: %v", err)
	}

	// 3. Cross-account batch sharing identical bare threadKey ("th-a" on gmail:work + "th-a" on gmail:personal).
	convCrossAcct := "conv-d1-cross-acct"
	if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convCrossAcct, "batch-cross-acct", []taint.ScopedTarget{
		{Connector: "gmail", Account: "work", ThreadKey: "th-a", ItemIDs: []string{"msg-a1"}},
		{Connector: "gmail", Account: "personal", ThreadKey: "th-a", ItemIDs: []string{"msg-p1"}},
	}, nil, 10*time.Minute); err != nil {
		t.Fatalf("BindBackgroundReadOnlySession cross-acct: %v", err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-a",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Reply A", FlagConv: convCrossAcct,
	}); err == nil || !strings.Contains(err.Error(), wantD1Err) {
		t.Fatalf("expected D1=1A rejection for cross-account batch with same bare threadKey, got: %v", err)
	}

	// 4. Legacy v1 ProfileQuarantinedReader with 2 leased threads also rejected under D1=1A.
	vaultV1 := t.TempDir()
	setupGmailMockThread(t, vaultV1, mockDir, "th-a", "msg-a1")
	convV1Leased := "conv-d1-v1-leased"
	enqueueLeaseAndBindWatchEvents(t, vaultV1, convV1Leased, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "V1 A", Prompt: "Read th-a", TaintOnSpawn: true,
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-a", "item_id": "msg-a1"},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "V1 B", Prompt: "Read th-b", TaintOnSpawn: true,
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-b", "item_id": "msg-b1"},
		},
	}, now)
	if _, err := offer.StageOffer(context.Background(), vaultV1, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-a",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Reply A", FlagConv: convV1Leased,
	}); err == nil || !strings.Contains(err.Error(), wantD1Err) {
		t.Fatalf("expected D1=1A rejection for v1 multi-thread leased batch, got: %v", err)
	}

	// 5. Legacy v1 taint.Record without leased events having 2 distinct ItemKeys rejected under D1=1A.
	convV1Keys := "conv-d1-v1-keys"
	if _, err := taint.Mark(context.Background(), vaultV1, taint.Record{
		ConvID:    convV1Keys,
		Source:    "watch_read:gmail:work:th-a,th-b",
		Connector: "gmail",
		Account:   "work",
		ItemKeys:  []string{"th-a", "th-b"},
	}); err != nil {
		t.Fatalf("taint.Mark v1 keys: %v", err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultV1, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-a",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Reply A", FlagConv: convV1Keys,
	}); err == nil || !strings.Contains(err.Error(), wantD1Err) {
		t.Fatalf("expected D1=1A rejection for v1 multi-thread ItemKeys, got: %v", err)
	}
}

func TestVerifyTaintedThreadScopeScopedTargetsAndV1Fallback(t *testing.T) {
	vaultDir := t.TempDir()

	// Multi-connector ProfileBackgroundReadOnly grant.
	convBG := "conv-scope-bgro"
	bgRec, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convBG, "batch-scope-1", []taint.ScopedTarget{
		{Connector: "gmail", Account: "work", ThreadKey: "th-100", ItemIDs: []string{"msg-101"}},
		{Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_ROOM_1", ItemIDs: []string{"gc-msg-1"}},
	}, nil, 10*time.Minute)
	if err != nil {
		t.Fatalf("BindBackgroundReadOnlySession: %v", err)
	}

	for _, okCase := range []struct {
		conn, acct, tk string
	}{
		{"gmail", "work", "th-100"},
		{"gmail", "work", "gmail:thread:th-100"},
		{"gmail", "work", "msg-101"},
		{"gchat", "work", "spaces/TEST_ROOM_1"},
		{"gchat", "work", "gchat:space:spaces/TEST_ROOM_1"},
		{"GMAIL", "WORK", "th-100"},
	} {
		if err := offer.VerifyTaintedThreadScope(vaultDir, convBG, okCase.conn, okCase.acct, okCase.tk, bgRec); err != nil {
			t.Fatalf("expected %+v to pass ScopedTargets validation, got: %v", okCase, err)
		}
	}

	for _, badCase := range []struct {
		name           string
		conn, acct, tk string
	}{
		{"cross_connector", "gchat", "work", "th-100"},
		{"cross_account", "gmail", "personal", "th-100"},
		{"empty_account", "gmail", "", "th-100"},
		{"foreign_thread", "gmail", "work", "th-999"},
		{"wrong_connector_for_space", "gmail", "work", "spaces/TEST_ROOM_1"},
	} {
		if err := offer.VerifyTaintedThreadScope(vaultDir, convBG, badCase.conn, badCase.acct, badCase.tk, bgRec); err == nil {
			t.Fatalf("expected %s (%s:%s:%s) to fail ScopedTargets validation", badCase.name, badCase.conn, badCase.acct, badCase.tk)
		}
	}

	// ProfileBackgroundReadOnly with empty ScopedTargets fails closed.
	emptyBGRec := taint.Record{
		SchemaVersion: taint.SchemaVersion,
		ConvID:        "conv-empty-bgro",
		Source:        "spawn_batch:connector:gmail",
		Grant:         &taint.SessionGrant{GrantID: "bgro-empty", Profile: taint.ProfileBackgroundReadOnly},
	}
	if err := offer.VerifyTaintedThreadScope(vaultDir, "conv-empty-bgro", "gmail", "work", "th-100", emptyBGRec); err == nil {
		t.Fatalf("expected empty ScopedTargets background_read_only record to fail closed")
	}

	// Fail-closed taint record always fails.
	failRec := taint.Record{
		SchemaVersion: taint.SchemaVersion,
		ConvID:        "conv-fail-closed",
		Source:        "fail_closed:mixed_authz_profiles",
		Grant:         &taint.SessionGrant{Profile: taint.ProfileFailClosed},
	}
	if err := offer.VerifyTaintedThreadScope(vaultDir, "conv-fail-closed", "gmail", "work", "th-100", failRec); err == nil {
		t.Fatalf("expected fail_closed record to fail scope validation")
	}

	// Legacy v1 ProfileQuarantinedReader fallback continues working cleanly.
	v1Rec := taint.Record{
		SchemaVersion: 1,
		ConvID:        "conv-v1-qr",
		Source:        "watch_read:gmail:work:th-legacy",
		Connector:     "gmail",
		Account:       "work",
		ItemKeys:      []string{"gmail:thread:th-legacy"},
	}
	if err := offer.VerifyTaintedThreadScope(vaultDir, "conv-v1-qr", "gmail", "work", "th-legacy", v1Rec); err != nil {
		t.Fatalf("expected legacy v1 ProfileQuarantinedReader fallback to pass, got: %v", err)
	}
	if err := offer.VerifyTaintedThreadScope(vaultDir, "conv-v1-qr", "gchat", "work", "th-legacy", v1Rec); err == nil {
		t.Fatalf("expected legacy v1 cross-connector mismatch to fail")
	}
	if err := offer.VerifyTaintedThreadScope(vaultDir, "conv-v1-qr", "gmail", "personal", "th-legacy", v1Rec); err == nil {
		t.Fatalf("expected legacy v1 cross-account mismatch to fail")
	}
	if err := offer.VerifyTaintedThreadScope(vaultDir, "conv-v1-qr", "gmail", "", "th-legacy", v1Rec); err == nil {
		t.Fatalf("expected legacy v1 empty-account mismatch to fail")
	}
}

func writeOfflineStdioConnector(t *testing.T, vaultDir, id string) {
	t.Helper()
	binDir := filepath.Join(vaultDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	binPath := filepath.Join(binDir, id+"-driver")
	script := "#!/bin/sh\necho 'dial udp 127.0.0.1:53: connection refused' >&2\nexit 1\n"
	if err := os.WriteFile(binPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write offline driver: %v", err)
	}
	manifest := map[string]interface{}{
		"schema_version": 1,
		"id":             id,
		"description":    "Hermetic offline connector " + id,
		"driver": map[string]interface{}{
			"command": []string{binPath},
		},
		"transport": map[string]interface{}{
			"kind": "stdio",
		},
		"capabilities": map[string]interface{}{
			"poll":             map[string]interface{}{"enabled": true},
			"read_quarantined": map[string]interface{}{"enabled": true},
			"inspect_thread":   map[string]interface{}{"enabled": true},
			"offers": map[string]interface{}{
				"reply": map[string]interface{}{
					"verb":             "reply",
					"delivery_mode":    "draft_only",
					"recipient_params": map[string]string{"to": "email"},
				},
			},
		},
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	connDir := filepath.Join(vaultDir, "connectors", id)
	if err := os.MkdirAll(connDir, 0o700); err != nil {
		t.Fatalf("mkdir connector dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(connDir, "connector.json"), raw, 0o600); err != nil {
		t.Fatalf("write connector.json: %v", err)
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      id,
		DefaultAccount: "work",
		Accounts: map[string]connector.AccountInstance{
			"work": {Email: "user@acme.com"},
		},
	}); err != nil {
		t.Fatalf("SaveInstance(%s): %v", id, err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle(%s): %v", id, err)
	}
	bBytes, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, bBytes); err != nil {
		t.Fatalf("ApplyTrustBundle(%s): %v", id, err)
	}
}

func TestOfferStageWatchStageMissingCompositeAndLegacyBare(t *testing.T) {
	vaultDir := t.TempDir()
	writeOfflineStdioConnector(t, vaultDir, "mailoff")

	now := time.Now().UTC()
	convID := "conv-stage-missing-1"
	leased, _ := enqueueLeaseAndBindWatchEvents(t, vaultDir, convID, []events.Event{
		{
			Source: "connector:mailoff", ScopeKey: "watch:triage", Skill: "inbox-triage",
			Title: "Staged thread", Prompt: "Triage th-stage", TaintOnSpawn: true,
			Metadata: map[string]string{
				"authz_profile": taint.ProfileBackgroundReadOnly,
				"connector":     "mailoff",
				"account":       "work",
				"thread_key":    "th-stage",
				"item_id":       "msg-stage-1",
			},
		},
	}, now)
	evIDs := []string{leased[0].ID}

	// Save fresh staged thread payload on disk (strictly after event CreatedAt).
	qt := connector.QuarantinedThread{
		Connector:                 "mailoff",
		Account:                   "work",
		ThreadKey:                 "th-stage",
		HeadItemID:                "msg-stage-1",
		SubjectOrRoom:             "Staged Sync",
		AuthenticatedParticipants: []string{"alice@example.com"},
		Messages: []connector.QuarantinedMessage{
			{ItemID: "msg-stage-1", Sender: "alice@example.com", Timestamp: now.Format(time.RFC3339), Body: "Confirm?"},
		},
	}
	if _, err := watcher.SaveStagedThread(vaultDir, "mailoff", "work", "th-stage", qt, now.Add(time.Second), now.Add(time.Second), "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread: %v", err)
	}

	// 1. Baseline: no watch_stage_missing -> uses fresh staged payload cleanly while live inspect is offline.
	propOK, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "mailoff", Account: "work", Action: "reply", ThreadKey: "th-stage",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Confirmed via staged payload.", FlagConv: convID,
	})
	if err != nil {
		t.Fatalf("expected baseline staged StageOffer to succeed, got: %v", err)
	}
	if propOK.Metadata["inspectionSource"] != "staged" || propOK.Metadata["expectedHeadItemId"] != "msg-stage-1" {
		t.Fatalf("expected inspectionSource=staged, got: %+v", propOK.Metadata)
	}

	// 2. Composite watch_stage_missing for OTHER account/connector MUST NOT falsely invalidate mailoff:work:th-stage.
	if err := events.RecordEventMetadata(vaultDir, evIDs, map[string]string{
		"watch_stage_missing": "mailoff:personal:th-stage,gchat:work:th-stage",
	}, now); err != nil {
		t.Fatalf("RecordEventMetadata other composite: %v", err)
	}
	propOther, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "mailoff", Account: "work", Action: "reply", ThreadKey: "th-stage",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Still staged.", FlagConv: convID,
	})
	if err != nil || propOther.Metadata["inspectionSource"] != "staged" {
		t.Fatalf("expected unrelated composite watch_stage_missing not to block mailoff:work:th-stage, got err=%v meta=%+v", err, propOther.Metadata)
	}

	// 3. Composite watch_stage_missing ("mailoff:work:th-stage") forces staged bypass -> fail-closed refusal.
	if err := events.RecordEventMetadata(vaultDir, evIDs, map[string]string{
		"watch_stage_missing": events.FormatThreadRef("mailoff", "work", "th-stage"),
	}, now); err != nil {
		t.Fatalf("RecordEventMetadata composite: %v", err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "mailoff", Account: "work", Action: "reply", ThreadKey: "th-stage",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Should fail closed.", FlagConv: convID,
	}); err == nil || !strings.Contains(err.Error(), "no fresh staged payload and live inspect failed inside sandbox") {
		t.Fatalf("expected composite watch_stage_missing to bypass staged file and fail closed, got: %v", err)
	}

	// 4. Legacy bare watch_stage_missing ("th-stage") also forces staged bypass -> fail-closed refusal.
	if err := events.RecordEventMetadata(vaultDir, evIDs, map[string]string{
		"watch_stage_missing": "th-stage",
	}, now); err != nil {
		t.Fatalf("RecordEventMetadata bare: %v", err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "mailoff", Account: "work", Action: "reply", ThreadKey: "th-stage",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Should fail closed (bare).", FlagConv: convID,
	}); err == nil || !strings.Contains(err.Error(), "no fresh staged payload and live inspect failed inside sandbox") {
		t.Fatalf("expected legacy bare watch_stage_missing to bypass staged file and fail closed, got: %v", err)
	}
}

func TestOfferStageTaintedOnlyDecidedHeadGuard(t *testing.T) {
	vaultDir := t.TempDir()
	mockDir := t.TempDir()
	t.Setenv("HQ_GMAIL_MOCK_DIR", mockDir)

	setupGmailMockThread(t, vaultDir, mockDir, "th-700", "msg-701")

	taintedConv := "conv-decided-tainted"
	if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, taintedConv, "batch-decided-1", []taint.ScopedTarget{
		{Connector: "gmail", Account: "work", ThreadKey: "th-700", ItemIDs: []string{"msg-701", "msg-702", "msg-703"}},
	}, nil, 10*time.Minute); err != nil {
		t.Fatalf("BindBackgroundReadOnlySession: %v", err)
	}

	// 1. Tainted initial offer stages cleanly for head msg-701.
	prop1, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-700",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Draft 1", FlagConv: taintedConv,
	})
	if err != nil {
		t.Fatalf("initial StageOffer failed: %v", err)
	}

	// 2. Human rejects prop1 -> records "rejected" intervention for (gmail, work, th-700, msg-701).
	if err := approvals.RejectProposalWithOptions(vaultDir, prop1.ID, approvals.RejectOptions{
		Reason:         "Not needed",
		SuppressResume: true,
	}); err != nil {
		t.Fatalf("RejectProposalWithOptions: %v", err)
	}

	// 3. Tainted re-staging on same head msg-701 MUST be refused (both bare and prefixed threadKey).
	for _, tk := range []string{"th-700", "gmail:thread:th-700"} {
		if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
			Connector: "gmail", Account: "work", Action: "reply", ThreadKey: tk,
			Params: map[string]string{"to": "alice@example.com"}, Body: "Retry after reject", FlagConv: taintedConv,
		}); err == nil || !strings.Contains(err.Error(), "refusing to re-stage offer for already decided head item") || !strings.Contains(err.Error(), "rejected") {
			t.Fatalf("expected tainted re-stage after rejection (%q) to be refused, got: %v", tk, err)
		}
	}

	// 4. CRITICAL: Untainted interactive caller MUST NEVER be blocked from re-drafting on rejected head msg-701!
	untaintedConv := "conv-decided-interactive"
	untaintedAfterReject, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-700",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Human revised draft", FlagConv: untaintedConv,
	})
	if err != nil {
		t.Fatalf("expected untainted interactive caller to re-draft on previously rejected head, got: %v", err)
	}
	if untaintedAfterReject.Metadata["expectedHeadItemId"] != "msg-701" {
		t.Fatalf("unexpected untainted proposal metadata: %+v", untaintedAfterReject.Metadata)
	}

	// 5. Newer message msg-702 arrives on th-700 -> tainted caller IS allowed to stage for msg-702!
	setupGmailMockThread(t, vaultDir, mockDir, "th-700", "msg-702")
	prop2, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-700",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Reply to newer msg-702", FlagConv: taintedConv,
	})
	if err != nil {
		t.Fatalf("expected tainted StageOffer on newer head msg-702 to succeed, got: %v", err)
	}

	// 6. Record "approved" decision for (gmail, work, th-700, msg-702) -> tainted re-staging blocked, untainted allowed!
	appendInterventionFixture(t, vaultDir, approvals.InterventionRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Decision:  "approved",
		Proposal:  prop2,
	})
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-700",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Duplicate reply on approved head", FlagConv: taintedConv,
	}); err == nil || !strings.Contains(err.Error(), "refusing to re-stage offer for already decided head item") || !strings.Contains(err.Error(), "approved") {
		t.Fatalf("expected tainted re-stage after approval to be refused, got: %v", err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-700",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Human follow-up on same head", FlagConv: untaintedConv,
	}); err != nil {
		t.Fatalf("expected untainted caller to remain unblocked after approval, got: %v", err)
	}

	// 7. Non-decided interventions ("superseded", "expired") on msg-703 MUST NOT block tainted re-staging.
	setupGmailMockThread(t, vaultDir, mockDir, "th-700", "msg-703")
	for _, nonDecided := range []string{"superseded", "expired", "stale_conflict"} {
		appendInterventionFixture(t, vaultDir, approvals.InterventionRecord{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Decision:  nonDecided,
			Proposal: approvals.Proposal{
				ID:              "prop-nondecided-" + nonDecided,
				ActionType:      "connector_offer",
				TargetConnector: "gmail",
				TargetAccount:   "work",
				TargetThreadKey: "th-700",
				Metadata:        map[string]string{"expectedHeadItemId": "msg-703"},
			},
		})
	}
	if _, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-700",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Reply after supersede/expire", FlagConv: taintedConv,
	}); err != nil {
		t.Fatalf("expected superseded/expired/stale_conflict interventions not to block tainted StageOffer, got: %v", err)
	}
}

func TestOfferStageQuarantinedReaderDeferCannotBypassD1_1A(t *testing.T) {
	const wantD1Err = "offer staging disabled in multi-thread batch (D1=1A): emit DECIDE card and delegate to isolated 1-thread drafter or manual Draft reply"

	mockDir := t.TempDir()
	t.Setenv("HQ_GMAIL_MOCK_DIR", mockDir)

	now := time.Now().UTC()

	// 1. Challenger 1 Finding F5 reproducer: 2-thread strict_quarantine (ProfileQuarantinedReader)
	//    batch bound via BindSessionFromEvents -> defer thread 2 via events.DeferWatcherEvents ->
	//    StageOffer on remaining thread 1 MUST STILL be rejected by D1=1A.
	vaultQR := t.TempDir()
	setupGmailMockThread(t, vaultQR, mockDir, "th-f5-1", "msg-f5-1")
	setupGmailMockThread(t, vaultQR, mockDir, "th-f5-2", "msg-f5-2")

	convQR := "conv-f5-qr-defer"
	enqueueLeaseAndBindWatchEvents(t, vaultQR, convQR, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "QR Thread 1", Prompt: "Read th-f5-1", TaintOnSpawn: true,
			Metadata: map[string]string{
				"connector": "gmail", "account": "work",
				"thread_key": "th-f5-1", "item_id": "msg-f5-1", "item_key": "msg-f5-1",
				"requires_ack": "1",
			},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "QR Thread 2", Prompt: "Read th-f5-2", TaintOnSpawn: true,
			Metadata: map[string]string{
				"connector": "gmail", "account": "work",
				"thread_key": "th-f5-2", "item_id": "msg-f5-2", "item_key": "msg-f5-2",
				"requires_ack": "1",
			},
		},
	}, now)

	// Before defer: blocked by D1=1A.
	if _, err := offer.StageOffer(context.Background(), vaultQR, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-f5-1",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Pre-defer attempt", FlagConv: convQR,
	}); err == nil || !strings.Contains(err.Error(), wantD1Err) {
		t.Fatalf("expected D1=1A rejection before defer, got: %v", err)
	}

	// Defer thread 2 out of leased batch so only 1 leased event (th-f5-1) remains.
	deferred, _, err := events.DeferWatcherEvents(vaultQR, convQR, []string{"msg-f5-2"}, "defer_me", 5*time.Minute, 24*time.Hour, now)
	if err != nil || deferred != 1 {
		t.Fatalf("DeferWatcherEvents: deferred=%d err=%v", deferred, err)
	}
	remainingLeased, err := events.ListLeasedByConversation(vaultQR, convQR)
	if err != nil || len(remainingLeased) != 1 {
		t.Fatalf("expected exactly 1 remaining leased event after defer, got %d (err=%v)", len(remainingLeased), err)
	}

	// After defer: MUST STILL be rejected by D1=1A!
	if _, err := offer.StageOffer(context.Background(), vaultQR, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-f5-1",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Post-defer bypass attempt", FlagConv: convQR,
	}); err == nil || !strings.Contains(err.Error(), wantD1Err) {
		t.Fatalf("F5 regression: expected D1=1A rejection after deferring 2nd thread in strict_quarantine batch, got: %v", err)
	}

	// 2. Legacy v1 taint record created directly via taint.Mark WITHOUT ScopedTargets
	//    (covers pre-R1B records, watch_read records, and ledger failover):
	//    deferring thread 2 still cannot shrink uniqueBatchThreads to 1 because
	//    rec.ItemKeys retains th-f5-2/msg-f5-2 outside known leased items.
	vaultLegacy := t.TempDir()
	setupGmailMockThread(t, vaultLegacy, mockDir, "th-f5-1", "msg-f5-1")
	setupGmailMockThread(t, vaultLegacy, mockDir, "th-f5-2", "msg-f5-2")

	convLegacy := "conv-f5-legacy-no-scoped"
	if _, _, err := events.EnqueueBatch(vaultLegacy, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "Legacy 1", Prompt: "Read th-f5-1", TaintOnSpawn: true,
			Metadata: map[string]string{
				"connector": "gmail", "account": "work",
				"thread_key": "th-f5-1", "item_id": "msg-f5-1", "item_key": "msg-f5-1",
				"requires_ack": "1",
			},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "Legacy 2", Prompt: "Read th-f5-2", TaintOnSpawn: true,
			Metadata: map[string]string{
				"connector": "gmail", "account": "work",
				"thread_key": "th-f5-2", "item_id": "msg-f5-2", "item_key": "msg-f5-2",
				"requires_ack": "1",
			},
		},
	}, now.Add(-time.Minute)); err != nil {
		t.Fatalf("EnqueueBatch legacy: %v", err)
	}
	batches, _, _, err := events.LeaseNextBatchesWithReaped(vaultLegacy, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 2 {
		t.Fatalf("LeaseNextBatchesWithReaped legacy: batches=%d err=%v", len(batches), err)
	}
	if err := events.BindBatchConversation(vaultLegacy, batches[0].EventIDs(), convLegacy, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation legacy: %v", err)
	}
	if _, err := taint.Mark(context.Background(), vaultLegacy, taint.Record{
		ConvID:    convLegacy,
		Source:    "spawn_batch:connector:gmail",
		Connector: "gmail",
		Account:   "work",
		EventIDs:  batches[0].EventIDs(),
		ItemKeys:  []string{"th-f5-1", "msg-f5-1", "th-f5-2", "msg-f5-2"},
	}); err != nil {
		t.Fatalf("taint.Mark legacy: %v", err)
	}
	if deferred, _, err := events.DeferWatcherEvents(vaultLegacy, convLegacy, []string{"msg-f5-2"}, "defer_me", 5*time.Minute, 24*time.Hour, now); err != nil || deferred != 1 {
		t.Fatalf("DeferWatcherEvents legacy: deferred=%d err=%v", deferred, err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultLegacy, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-f5-1",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Legacy post-defer bypass attempt", FlagConv: convLegacy,
	}); err == nil || !strings.Contains(err.Error(), wantD1Err) {
		t.Fatalf("F5 legacy regression: expected D1=1A rejection without ScopedTargets after defer, got: %v", err)
	}

	// 3. Positive control: genuine 1-thread strict_quarantine batch with multiple messages/item IDs
	//    MUST STILL SUCCEED both via BindSessionFromEvents AND via legacy taint.Mark without ScopedTargets.
	vaultSingleA := t.TempDir()
	setupGmailMockThread(t, vaultSingleA, mockDir, "th-single-1", "msg-s3")
	convSingleA := "conv-f5-single-qr-bound"
	enqueueLeaseAndBindWatchEvents(t, vaultSingleA, convSingleA, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "Single Thread Msg 1", Prompt: "Read th-single-1", TaintOnSpawn: true,
			Metadata: map[string]string{
				"connector": "gmail", "account": "work",
				"thread_key": "th-single-1", "item_id": "msg-s1", "item_key": "msg-s1",
				"coalesced_item_ids": "msg-s1,msg-s2",
				"requires_ack":       "1",
			},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "Single Thread Msg 3", Prompt: "Read th-single-1", TaintOnSpawn: true,
			Metadata: map[string]string{
				"connector": "gmail", "account": "work",
				"thread_key": "th-single-1", "item_id": "msg-s3", "item_key": "msg-s3",
				"requires_ack": "1",
			},
		},
	}, now)
	if _, err := offer.StageOffer(context.Background(), vaultSingleA, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-single-1",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Legitimate single-thread QR reply", FlagConv: convSingleA,
	}); err != nil {
		t.Fatalf("expected genuine 1-thread multi-message strict_quarantine batch to succeed, got: %v", err)
	}

	vaultSingleB := t.TempDir()
	setupGmailMockThread(t, vaultSingleB, mockDir, "th-single-2", "msg-b3")
	convSingleB := "conv-f5-single-legacy-no-scoped"
	if _, _, err := events.EnqueueBatch(vaultSingleB, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:quarantined:gmail:work", Skill: "inbox-triage",
			Title: "Single Legacy Coalesced", Prompt: "Read th-single-2", TaintOnSpawn: true,
			Metadata: map[string]string{
				"connector": "gmail", "account": "work",
				"thread_key": "th-single-2", "item_id": "msg-b1", "item_key": "msg-b1",
				"coalesced_item_ids": "msg-b1,msg-b2,msg-b3",
				"requires_ack":       "1",
			},
		},
	}, now.Add(-time.Minute)); err != nil {
		t.Fatalf("EnqueueBatch single legacy: %v", err)
	}
	bSingle, _, _, err := events.LeaseNextBatchesWithReaped(vaultSingleB, now, events.DefaultLeaseTTL)
	if err != nil || len(bSingle) != 1 {
		t.Fatalf("LeaseNextBatchesWithReaped single legacy: batches=%d err=%v", len(bSingle), err)
	}
	if err := events.BindBatchConversation(vaultSingleB, bSingle[0].EventIDs(), convSingleB, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation single legacy: %v", err)
	}
	if _, err := taint.Mark(context.Background(), vaultSingleB, taint.Record{
		ConvID:    convSingleB,
		Source:    "spawn_batch:connector:gmail",
		Connector: "gmail",
		Account:   "work",
		EventIDs:  bSingle[0].EventIDs(),
		ItemKeys:  []string{"th-single-2", "msg-b1", "msg-b2", "msg-b3"},
	}); err != nil {
		t.Fatalf("taint.Mark single legacy: %v", err)
	}
	if _, err := offer.StageOffer(context.Background(), vaultSingleB, offer.StageRequest{
		Connector: "gmail", Account: "work", Action: "reply", ThreadKey: "th-single-2",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Legitimate single-thread legacy reply", FlagConv: convSingleB,
	}); err != nil {
		t.Fatalf("expected genuine 1-thread multi-message legacy v1 batch (without ScopedTargets) to succeed, got: %v", err)
	}
}

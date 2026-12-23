package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func setupReplyableTestConnector(t *testing.T, vaultDir, connID string, strictQuarantine bool) {
	t.Helper()
	binDir := filepath.Join(vaultDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	binPath := filepath.Join(binDir, connID+"-driver")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho '{}'\n"), 0o700); err != nil {
		t.Fatalf("write driver: %v", err)
	}
	connDir := filepath.Join(vaultDir, "connectors", connID)
	if err := os.MkdirAll(connDir, 0o755); err != nil {
		t.Fatalf("mkdir connDir: %v", err)
	}
	manifest := map[string]interface{}{
		"schema_version": 1,
		"id":             connID,
		"description":    "Test Mail " + connID,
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
					"delivery_mode":    "send",
					"recipient_params": map[string]string{"to": "email"},
				},
			},
		},
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(connDir, "connector.json"), mb, 0o600); err != nil {
		t.Fatalf("write connector.json: %v", err)
	}
	enabled := true
	inst := connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      connID,
		Enabled:        &enabled,
		DefaultAccount: "work",
		Accounts: map[string]connector.AccountInstance{
			"work": {
				Email:            "owner@example.com",
				StrictQuarantine: strictQuarantine,
			},
		},
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, inst); err != nil {
		t.Fatalf("SaveInstance(%s): %v", connID, err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	bBytes, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, bBytes); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}
	conns, err := connector.ListConnectors(vaultDir)
	if err != nil || len(conns) == 0 {
		t.Fatalf("ListConnectors(%s): len=%d err=%v", connID, len(conns), err)
	}
}

func TestRFC0045AutoDraftNineGatesAndD1ZeroProsePassthrough(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)

	setupReplyableTestConnector(t, vaultDir, "work-mail", false)
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(
		"proactive:\n  work_ahead_enabled: true\n  auto_draft_enabled: true\n  max_daily_auto_draft_spawns: 10\n",
	), 0o600)
	_ = kernel.SaveQuota(vaultDir, kernel.QuotaState{
		Date:           time.Now().Format("2006-01-02"),
		MaxDailySpawns: 20,
	})

	baseItem := outbox.OutboxItem{
		ID:          "ob-reply-1",
		Tier:        outbox.TierInterrupt,
		Status:      outbox.StatusPending,
		ActionKind:  outbox.ActionKindReply,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-1",
		Revision:    1,
		Title:       "SECRET_TITLE_DO_NOT_PASSTHROUGH",
		Summary:     "SECRET_SUMMARY_DO_NOT_PASSTHROUGH",
		PrepSummary: "SECRET_PREP_DO_NOT_PASSTHROUGH",
		InShort:     "SECRET_INSHORT_DO_NOT_PASSTHROUGH",
	}

	// Gate 2: cooledDown or cross-thread append must skip.
	if maybeEnqueueAutoDraft(vaultDir, baseItem, true, false, now) {
		t.Fatalf("Gate 2 failed: expected skip on cooledDown=true")
	}
	if maybeEnqueueAutoDraft(vaultDir, baseItem, false, true, now) {
		t.Fatalf("Gate 2 failed: expected skip on isCrossThreadAppend=true")
	}

	// Gate 3: non-interrupt or snoozed/closed must skip.
	briefItem := baseItem
	briefItem.Tier = outbox.TierBriefRollup
	if maybeEnqueueAutoDraft(vaultDir, briefItem, false, false, now) {
		t.Fatalf("Gate 3 failed: expected skip on brief_rollup")
	}

	// Gate 4: ActionKind != reply must skip.
	taskItem := baseItem
	taskItem.ActionKind = outbox.ActionKindTask
	if maybeEnqueueAutoDraft(vaultDir, taskItem, false, false, now) {
		t.Fatalf("Gate 4 failed: expected skip on actionKind=task")
	}

	// Gate 6: LikelyHandledHint must skip.
	handledItem := baseItem
	handledItem.LikelyHandledHint = true
	if maybeEnqueueAutoDraft(vaultDir, handledItem, false, false, now) {
		t.Fatalf("Gate 6 failed: expected skip on LikelyHandledHint=true")
	}

	// Happy path: enqueues isolated single-thread auto-draft with ZERO prose passthrough (D1=1A).
	if !maybeEnqueueAutoDraft(vaultDir, baseItem, false, false, now) {
		t.Fatalf("expected happy-path auto-draft enqueue to succeed")
	}
	evs, err := events.List(vaultDir, "", false, 0)
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 enqueued auto-draft event, got len=%d err=%v", len(evs), err)
	}
	ev := evs[0]
	if !events.IsAutoDraftEvent(ev) || events.IsOwnerInitiatedDraftEvent(ev) {
		t.Fatalf("expected IsAutoDraftEvent=true and IsOwnerInitiatedDraftEvent=false")
	}
	if ev.Metadata["authz_profile"] != taint.ProfileBackgroundReadOnly {
		t.Fatalf("expected background_read_only profile, got %q", ev.Metadata["authz_profile"])
	}
	if ev.Metadata["trigger"] != "event:autodraft:ob-reply-1" || !ev.DedupIncludesDropped {
		t.Fatalf("unexpected trigger/dedup metadata: trigger=%q dedupDropped=%v", ev.Metadata["trigger"], ev.DedupIncludesDropped)
	}
	for _, forbidden := range []string{baseItem.Title, baseItem.Summary, baseItem.PrepSummary, baseItem.InShort} {
		if strings.Contains(ev.Prompt, forbidden) || strings.Contains(ev.Title, forbidden) {
			t.Fatalf("D1=1A violation: tainted card prose %q leaked into draft event", forbidden)
		}
	}
	if !strings.Contains(ev.Prompt, `--to="<recipient-email>"`) || !strings.Contains(ev.Prompt, "no-bounce") {
		t.Fatalf("expected email auto-draft prompt to instruct --to and no-bounce handling, got:\n%s", ev.Prompt)
	}

	// Gate 7: duplicate enqueue while active must skip.
	if maybeEnqueueAutoDraft(vaultDir, baseItem, false, false, now) {
		t.Fatalf("Gate 7 failed: expected skip when active draft event already exists")
	}

	// Gate 6: card with live pending proposal must skip.
	prop, _ := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Existing draft",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-live",
	})
	livePropItem := baseItem
	livePropItem.ID = "ob-live-prop"
	livePropItem.ThreadKey = "th-live"
	livePropItem.ProposalIDs = []string{prop.ID}
	if maybeEnqueueAutoDraft(vaultDir, livePropItem, false, false, now) {
		t.Fatalf("Gate 6 failed: expected skip on live pending proposal")
	}

	// Gate 8: passive headroom reserve (EffectiveAutoSpawns >= MaxDailySpawns - 3) must skip.
	_ = kernel.SaveQuota(vaultDir, kernel.QuotaState{
		Date:            time.Now().Format("2006-01-02"),
		MaxDailySpawns:  10,
		AutoSpawnsToday: 7,
	})
	capItem := baseItem
	capItem.ID = "ob-cap"
	capItem.ThreadKey = "th-cap"
	if maybeEnqueueAutoDraft(vaultDir, capItem, false, false, now) {
		t.Fatalf("Gate 8 failed: expected skip on passive headroom reserve")
	}

	// Gate 9: strict_quarantine account gets ProfileQuarantinedReader and restricted prompt.
	_ = kernel.SaveQuota(vaultDir, kernel.QuotaState{
		Date:           time.Now().Format("2006-01-02"),
		MaxDailySpawns: 20,
	})
	setupReplyableTestConnector(t, vaultDir, "strict-mail", true)
	strictItem := baseItem
	strictItem.ID = "ob-strict-1"
	strictItem.Connector = "strict-mail"
	strictItem.ThreadKey = "th-strict-1"
	if !maybeEnqueueAutoDraft(vaultDir, strictItem, false, false, now) {
		t.Fatalf("Gate 9 failed: expected strict_quarantine auto-draft enqueue to succeed")
	}
	evs2, _ := events.List(vaultDir, "", false, 0)
	var strictEv *events.Event
	for i := range evs2 {
		if evs2[i].ScopeKey == "draft:ob-strict-1" {
			strictEv = &evs2[i]
		}
	}
	if strictEv == nil || strictEv.Metadata["authz_profile"] != taint.ProfileQuarantinedReader {
		t.Fatalf("expected authz_profile=quarantined_reader, got %+v", strictEv)
	}
	if strings.Contains(strictEv.Prompt, "hq research") || strings.Contains(strictEv.Prompt, "read_file") {
		t.Fatalf("strict_quarantine prompt must not instruct hq research/read_file: %s", strictEv.Prompt)
	}
}

func TestRFC0045OutboxAddActionKindFreezeAndS8Silence(t *testing.T) {
	vaultDir := t.TempDir()
	setupReplyableTestConnector(t, vaultDir, "work-mail", false)
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(
		"proactive:\n  work_ahead_enabled: true\n  auto_draft_enabled: true\n  max_daily_auto_draft_spawns: 10\n",
	), 0o600)

	// Capture stdout from `hq outbox add --action-kind=reply --json`:
	// verify S-8 silence (zero auto-draft/quota/proposal info in stdout) while events.json gets the draft event.
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	runOutboxCLI(vaultDir, []string{
		"add",
		"--tier=interrupt",
		"--skill=inbox-triage",
		"--connector=work-mail",
		"--account=work",
		"--thread=th-s8-1",
		"--action-kind=reply",
		"--title=Please confirm rollout time",
		"--summary=Alice asked to confirm the rollout time.",
		"--json",
	})
	_ = w.Close()
	os.Stdout = oldStdout
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	outStr := buf.String()

	for _, leaked := range []string{"autodraft", "auto_draft", "quota", "draft:"} {
		if strings.Contains(strings.ToLower(outStr), leaked) {
			t.Fatalf("S-8 violation: hq outbox add stdout leaked %q: %s", leaked, outStr)
		}
	}

	items, _ := outbox.LoadAll(vaultDir)
	if len(items) != 1 || items[0].ActionKind != outbox.ActionKindReply {
		t.Fatalf("expected 1 outbox item with actionKind=reply, got %+v", items)
	}
	evs, _ := events.List(vaultDir, "", false, 0)
	if len(evs) != 1 || evs[0].ScopeKey != "draft:"+items[0].ID {
		t.Fatalf("expected silent auto-draft enqueued for %s, got %+v", items[0].ID, evs)
	}

	// Cross-thread --target-card append MUST freeze prev.ActionKind (RFC-0041 B5.3 / RFC-0045 §3.1).
	now := time.Now().UTC()
	taskCard, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-task-parent",
		ActionKind:  outbox.ActionKindTask,
		Title:       "Review PR",
		Summary:     "Review PR #12",
	}, now)
	if err != nil {
		t.Fatalf("outbox.Add(taskCard): %v", err)
	}
	appended, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-untrusted-sibling",
		ActionKind:  outbox.ActionKindReply,
		Title:       "Sibling ping",
		Summary:     "Attempt to flip actionKind",
	}, outbox.AddOptions{
		TargetCardID:      taskCard.ID,
		PinnedOpenCardIDs: []string{taskCard.ID},
	}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("AddWithOptions(cross-thread): %v", err)
	}
	if appended.ActionKind != outbox.ActionKindTask {
		t.Fatalf("expected cross-thread append to freeze ActionKind=task, got %q", appended.ActionKind)
	}
}

func TestRFC0046AutoDraftHonorsUnlinkedTombstone(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)

	setupReplyableTestConnector(t, vaultDir, "work-mail", false)
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(
		"proactive:\n  work_ahead_enabled: true\n  auto_draft_enabled: true\n  max_daily_auto_draft_spawns: 10\n",
	), 0o600)

	item := outbox.OutboxItem{
		ID:          "ob-unlink-ad-1",
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-unlink-ad",
		ActionKind:  outbox.ActionKindReply,
		Title:       "Reply to Alex on PROJ-505",
		Summary:     "Needs quick reply",
	}

	// Register live task with sticky SourceCardID == item.ID -> Gate 6 skips auto-draft.
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "investigate-proj-505",
		Title:          "Investigate PROJ-505",
		Kind:           "task",
		ConversationID: "conv-505",
		SourceCardID:   item.ID,
		Status:         "active",
		CreatedAt:      now.Add(-15 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}
	if maybeEnqueueAutoDraft(vaultDir, item, false, false, now) {
		t.Fatalf("expected Gate 6 to skip auto-draft while spawned task is actively linked")
	}

	// Unlink tombstones the sticky SourceCardID while task stays live -> auto-draft MUST now enqueue!
	if changed, err := kernel.UnlinkCardTask(vaultDir, item.ID, "investigate-proj-505", now); err != nil || !changed {
		t.Fatalf("UnlinkCardTask failed: changed=%v err=%v", changed, err)
	}
	if !maybeEnqueueAutoDraft(vaultDir, item, false, false, now) {
		t.Fatalf("expected Gate 6 to allow auto-draft after UnlinkCardTask tombstones legacy SourceCardID")
	}
}

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/watcher"
	"github.com/zjshen14/agy-hq/internal/webui"
)

func writeCUJ66Connector(t *testing.T, vaultDir, id string, accounts map[string]connector.AccountInstance, defaultAcct string, script string) {
	t.Helper()
	binDir := filepath.Join(vaultDir, "testbin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir testbin: %v", err)
	}
	scriptPath := filepath.Join(binDir, id+"-driver.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write driver %s: %v", id, err)
	}
	manifest := map[string]interface{}{
		"schema_version":       1,
		"id":                   id,
		"description":          "CUJ-66 hermetic connector " + id,
		"participant_lock":     true,
		"allow_tainted_create": false,
		"driver":               map[string]interface{}{"command": []string{scriptPath}},
		"transport":            map[string]interface{}{"kind": "stdio"},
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
		DefaultAccount: defaultAcct,
		Accounts:       accounts,
	}); err != nil {
		t.Fatalf("SaveInstance(%s): %v", id, err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	bBytes, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, bBytes); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}
}

func wireNeedsMeIndexProviderForE2E(t *testing.T) {
	t.Helper()
	prev := kernel.RegisteredNeedsMeIndexProvider
	kernel.RegisteredNeedsMeIndexProvider = func(vaultDir string, now time.Time) ([]kernel.OpenCardIndexEntry, error) {
		entries, err := needsme.BuildOpenCardIndex(vaultDir, now)
		if err != nil {
			return nil, err
		}
		out := make([]kernel.OpenCardIndexEntry, 0, len(entries))
		for _, e := range entries {
			out = append(out, kernel.OpenCardIndexEntry{
				ID:          e.ID,
				Lane:        e.Lane,
				Connector:   e.Connector,
				Account:     e.Account,
				ThreadKey:   e.ThreadKey,
				Title:       e.Title,
				Status:      e.Status,
				Revision:    e.Revision,
				UpdatedDate: e.UpdatedDate,
			})
		}
		return out, nil
	}
	t.Cleanup(func() { kernel.RegisteredNeedsMeIndexProvider = prev })
}

// CUJ-66: Unified Windowed Batch Triage, Cross-Connector Merge (canCrossThreadAppend),
// Locked D1=1A Offer Isolation & Tainted Decided-Head Guard, Dual-Path 25-Thread Binary-Split Poison Isolation,
// 4-State Watch Ack, 6 Ring-0 Flood Guardrails, Tier-0 Settlement, Recommendation Cards & POST /api/prepared/research (RFC-0041 Phase 2C).
func TestCUJ66_UnifiedBatchTriagePoisonSplitGuardrailsAndRecommendationCards(t *testing.T) {
	wireNeedsMeIndexProviderForE2E(t)

	// 1. Unified ScopeKey="watch:triage" vs strict_quarantine isolation + 3-zone cacheable prompt +
	//    hq watch manifest + 4-message cross-connector incident merge into 1 live card + Snooze non-wake +
	//    composite ProcessedItemIDs idempotency + D1=1A offer isolation + tainted-only decided-head guard.
	t.Run("UnifiedScopeCrossConnectorMergeD1AAndDecidedHead", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")
		mustRunV3(t, env, "migrate")

		mailScript := `req=$(cat)
case "$req" in
  *'"op":"poll"'*)
    case "$req" in
      *'"account":"restricted"'*)
        echo '{"protocol_version":"v1","ok":true,"items":[{"item_id":"rm-1","thread_key":"th-rest-1","sender":"sec@acme.com","subject":"Restricted notice","snippet":"Confidential","timestamp":"2026-12-20T10:00:00Z"}],"next_cursor":"c-rest"}'
        ;;
      *)
        echo '{"protocol_version":"v1","ok":true,"items":[{"item_id":"m-inc-1","thread_key":"th-mail-inc1","sender":"alice@acme.com","subject":"Incident 911: DB failover","snippet":"Primary node errored","timestamp":"2026-12-20T10:00:00Z"},{"item_id":"m-inc-2","thread_key":"th-mail-inc2","sender":"bob@acme.com","subject":"Incident 911: Rollback ready","snippet":"PR #77 ready","timestamp":"2026-12-20T10:02:00Z"}],"next_cursor":"c-work"}'
        ;;
    esac
    ;;
  *'"op":"inspect_thread"'*)
    echo '{"protocol_version":"v1","ok":true,"inspection":{"thread_key":"th-mail-inc1","head_item_id":"m-inc-1","authenticated_participants":["alice@acme.com"]}}'
    ;;
  *'"op":"read_quarantined"'*)
    case "$req" in
      *'"th-mail-inc2"'*)
        echo '{"protocol_version":"v1","ok":true,"thread":{"connector":"mail66","account":"work","thread_key":"th-mail-inc2","head_item_id":"m-inc-2","subject_or_room":"Incident 911: Rollback ready","authenticated_participants":["bob@acme.com"],"messages":[{"item_id":"m-inc-2","sender":"bob@acme.com","timestamp":"2026-12-20T10:02:00Z","body":"Rollback PR #77 is green.","dkim_or_spf_aligned":true}]}}'
        ;;
      *'"th-rest-1"'*)
        echo '{"protocol_version":"v1","ok":true,"thread":{"connector":"mail66","account":"restricted","thread_key":"th-rest-1","head_item_id":"rm-1","subject_or_room":"Restricted notice","authenticated_participants":["sec@acme.com"],"messages":[{"item_id":"rm-1","sender":"sec@acme.com","timestamp":"2026-12-20T10:00:00Z","body":"Restricted item.","dkim_or_spf_aligned":true}]}}'
        ;;
      *)
        echo '{"protocol_version":"v1","ok":true,"thread":{"connector":"mail66","account":"work","thread_key":"th-mail-inc1","head_item_id":"m-inc-1","subject_or_room":"Incident 911: DB failover","authenticated_participants":["alice@acme.com"],"messages":[{"item_id":"m-inc-1","sender":"alice@acme.com","timestamp":"2026-12-20T10:00:00Z","body":"Primary DB node errored.","dkim_or_spf_aligned":true}]}}'
        ;;
    esac
    ;;
  *)
    echo '{"protocol_version":"v1","ok":true}'
    ;;
esac`
		chatScript := `req=$(cat)
case "$req" in
  *'"op":"poll"'*)
    echo '{"protocol_version":"v1","ok":true,"items":[{"item_id":"c-inc-3","thread_key":"spaces/TEST_INC3","sender":"carol@acme.com","subject":"Incident 911 chat","snippet":"Traffic shifted","timestamp":"2026-12-20T10:03:00Z"},{"item_id":"c-inc-4","thread_key":"spaces/TEST_INC4","sender":"dave@acme.com","subject":"Incident 911 follow-up","snippet":"Metrics stabilizing","timestamp":"2026-12-20T10:04:00Z"}],"next_cursor":"c-chat"}'
    ;;
  *'"op":"read_quarantined"'*)
    case "$req" in
      *'"spaces/TEST_INC4"'*)
        echo '{"protocol_version":"v1","ok":true,"thread":{"connector":"chat66","account":"work","thread_key":"spaces/TEST_INC4","head_item_id":"c-inc-4","subject_or_room":"Incident 911 follow-up","authenticated_participants":["spaces/TEST_INC4"],"messages":[{"item_id":"c-inc-4","sender":"dave@acme.com","timestamp":"2026-12-20T10:04:00Z","body":"Metrics stabilizing now.","dkim_or_spf_aligned":true}]}}'
        ;;
      *)
        echo '{"protocol_version":"v1","ok":true,"thread":{"connector":"chat66","account":"work","thread_key":"spaces/TEST_INC3","head_item_id":"c-inc-3","subject_or_room":"Incident 911 chat","authenticated_participants":["spaces/TEST_INC3"],"messages":[{"item_id":"c-inc-3","sender":"carol@acme.com","timestamp":"2026-12-20T10:03:00Z","body":"Traffic shifted to backup.","dkim_or_spf_aligned":true}]}}'
        ;;
    esac
    ;;
  *)
    echo '{"protocol_version":"v1","ok":true}'
    ;;
esac`
		writeCUJ66Connector(t, env.vaultDir, "mail66", map[string]connector.AccountInstance{
			"work":       {Email: "owner@example.com"},
			"restricted": {Email: "owner@example.com", StrictQuarantine: true},
		}, "work", mailScript)
		writeCUJ66Connector(t, env.vaultDir, "chat66", map[string]connector.AccountInstance{
			"work": {Email: "owner@example.com"},
		}, "work", chatScript)

		// Run unified precheck -> normal accounts land on ScopeKey="watch:triage" (background_read_only, lease_ttl=5m);
		// strict_quarantine lands on "watch:quarantined:mail66:restricted" (quarantined_reader).
		mustRunV3(t, env, "watch", "precheck", "--json")
		pending, err := events.List(env.vaultDir, string(events.StatusPending), false, 0)
		if err != nil {
			t.Fatalf("events.List pending: %v", err)
		}
		triageCount := 0
		strictCount := 0
		for _, ev := range pending {
			switch ev.ScopeKey {
			case "watch:triage":
				triageCount++
				if ev.Metadata["authz_profile"] != "background_read_only" || ev.Metadata["lease_ttl"] != "5m" {
					t.Fatalf("expected background_read_only + lease_ttl=5m on watch:triage event, got %+v", ev.Metadata)
				}
			case "watch:quarantined:mail66:restricted":
				strictCount++
				if ev.Metadata["authz_profile"] != "quarantined_reader" {
					t.Fatalf("expected quarantined_reader on strict_quarantine event, got %+v", ev.Metadata)
				}
			}
		}
		if triageCount != 4 || strictCount != 1 {
			t.Fatalf("expected 4 watch:triage events + 1 strict_quarantine event, got triage=%d strict=%d", triageCount, strictCount)
		}

		// Seed 1 open tainted DECIDE card (card-inc-root) + 1 snoozed tainted card (card-inc-snoozed)
		// + a Radar Workstream to verify 3-zone prompt & OpenCardIDs pinning.
		now := time.Now().UTC()
		rootCard, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
			ID:                "card-inc-root",
			Tier:              outbox.TierInterrupt,
			Tainted:           true,
			Connector:         "mail66",
			Account:           "work",
			ThreadKey:         "th-mail-origin",
			Title:             "Original Incident 911 Title",
			Summary:           "Original immutable summary",
			PrepCompleted:     true,
			PrepSummary:       "Original immutable recommendation",
			InShort:           "Original in-short",
			WhyNow:            "Original why-now",
			DeadlineAt:        now.Add(4 * time.Hour).Format(time.RFC3339),
			RelevantUntil:     now.Add(8 * time.Hour).Format(time.RFC3339),
			Evidence:          []outbox.EvidenceRef{{Label: "Runbook", URL: "https://example.com/runbook"}},
			ConsoleSurfacedAt: now.Add(-10 * time.Minute).Format(time.RFC3339),
			SourceSkill:       "inbox-triage",
			EmitterClass:      "tainted",
		}, outbox.AddOptions{}, now)
		if err != nil {
			t.Fatalf("seed rootCard: %v", err)
		}
		snoozedCard, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
			ID:            "card-inc-snoozed",
			Tier:          outbox.TierInterrupt,
			Tainted:       true,
			Connector:     "mail66",
			Account:       "work",
			ThreadKey:     "th-mail-snoozed",
			Title:         "Snoozed Incident Tracker",
			Summary:       "Snoozed summary",
			PrepCompleted: true,
			PrepSummary:   "Snoozed rec",
			SourceSkill:   "inbox-triage",
			EmitterClass:  "tainted",
		}, outbox.AddOptions{}, now)
		if err != nil {
			t.Fatalf("seed snoozedCard: %v", err)
		}
		if _, err := outbox.SnoozeWithPredicate(env.vaultDir, snoozedCard.ID, now.Add(6*time.Hour).Format(time.RFC3339), nil, now); err != nil {
			t.Fatalf("snooze card: %v", err)
		}

		// Lease batches -> locate the 4-event watch:triage batch.
		batches, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, now, 5*time.Minute)
		if err != nil {
			t.Fatalf("LeaseNextBatchesWithReaped: %v", err)
		}
		var triageBatch *events.LeasedBatch
		for i := range batches {
			if batches[i].ScopeKey == "watch:triage" {
				triageBatch = &batches[i]
				break
			}
		}
		if triageBatch == nil || len(triageBatch.Events) != 4 {
			t.Fatalf("expected 4-event watch:triage batch, got %+v", batches)
		}

		// Prestage all 4 threads, build 3-zone cacheable prompt, stamp open_card_ids on disk & memory, bind session.
		rep := watcher.PrestageBatch(context.Background(), env.vaultDir, *triageBatch, now)
		if rep.StagedThreads != 4 {
			t.Fatalf("expected 4 staged threads, got %+v", rep)
		}
		zoneB, zoneC, openIDs := kernel.BuildBatchTriagePrompt(env.vaultDir, *triageBatch, now)
		if !strings.Contains(zoneB, rootCard.ID) {
			t.Fatalf("expected Zone B open card index to include %s, got:\n%s", rootCard.ID, zoneB)
		}
		if strings.Contains(zoneB, "prop-") {
			t.Fatalf("S-8 violation: Zone B leaked proposal ID:\n%s", zoneB)
		}
		if len(zoneB) > kernel.MaxZoneBBytes || len(zoneC) > kernel.MaxZoneCBytes {
			t.Fatalf("Zone B/C budget exceeded: zoneB=%d zoneC=%d", len(zoneB), len(zoneC))
		}
		// Include snoozedCard.ID as well to verify cross-thread append does not wake StatusSnoozed.
		openIDs = append(openIDs, snoozedCard.ID)
		openIDsCSV := strings.Join(openIDs, ",")
		for i := range triageBatch.Events {
			if triageBatch.Events[i].Metadata == nil {
				triageBatch.Events[i].Metadata = map[string]string{}
			}
			triageBatch.Events[i].Metadata["open_card_ids"] = openIDsCSV
		}
		if err := events.RecordEventMetadata(env.vaultDir, triageBatch.EventIDs(), map[string]string{"open_card_ids": openIDsCSV}, now); err != nil {
			t.Fatalf("RecordEventMetadata open_card_ids: %v", err)
		}

		workerConv := "00000000-0000-4000-8000-0000000066b1"
		if err := events.BindBatchConversation(env.vaultDir, triageBatch.EventIDs(), workerConv, now, 5*time.Minute); err != nil {
			t.Fatalf("BindBatchConversation: %v", err)
		}
		if _, _, err := authz.BindSessionFromEvents(context.Background(), env.vaultDir, workerConv, triageBatch.Events); err != nil {
			t.Fatalf("BindSessionFromEvents: %v", err)
		}

		// Verify Zone A SessionStart banner <= MaxSessionBackgroundReadOnlyBytes (10240) and zero volatile TaintedAt!
		ssPayload, _ := json.Marshal(map[string]interface{}{"conversationId": workerConv})
		ssOut, err := env.run(string(ssPayload), "hook", "session-start")
		if err != nil {
			t.Fatalf("SessionStart hook failed: %v\n%s", err, ssOut)
		}
		if len(ssOut) > vault.MaxSessionBackgroundReadOnlyBytes {
			t.Fatalf("Zone A SessionStart exceeded %d B cap: len=%d", vault.MaxSessionBackgroundReadOnlyBytes, len(ssOut))
		}
		if !strings.Contains(ssOut, "Background Read-Only Chief-of-Staff (TAINTED)") {
			t.Fatalf("expected Background Read-Only Chief-of-Staff banner, got:\n%s", ssOut)
		}
		if strings.Contains(strings.ToLower(ssOut), "taintedat") {
			t.Fatalf("expected zero volatile TaintedAt timestamp in prefix-cached Zone A banner")
		}

		// Verify `hq watch manifest` renders nonce-fenced <= 12.5 KiB manifest covering all 4 composite items.
		workerEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + workerConv}
		manOut, err := env.runWithEnv("", workerEnv, "watch", "manifest", "--json")
		if err != nil {
			t.Fatalf("hq watch manifest failed: %v\n%s", err, manOut)
		}
		var manResp struct {
			Count    int    `json:"count"`
			Manifest string `json:"manifest"`
		}
		if err := json.Unmarshal([]byte(manOut), &manResp); err != nil || manResp.Count != 4 {
			t.Fatalf("unexpected watch manifest JSON: err=%v resp=%+v", err, manResp)
		}
		if len(manResp.Manifest) > 13500 || !strings.Contains(manResp.Manifest, "mail66:work") || !strings.Contains(manResp.Manifest, "chat66:work") {
			t.Fatalf("expected bounded multi-connector manifest, len=%d", len(manResp.Manifest))
		}

		// Merge all 4 cross-connector incident messages into 1 live card (card-inc-root) via canCrossThreadAppend!
		mergeSteps := []struct {
			conn, acct, tk, summary string
		}{
			{"mail66", "work", "th-mail-inc1", "DB failover alert from mail66"},
			{"mail66", "work", "th-mail-inc2", "Rollback PR #77 ready from mail66"},
			{"chat66", "work", "spaces/TEST_INC3", "Traffic shifted update from chat66"},
			{"chat66", "work", "spaces/TEST_INC4", "Metrics stabilizing update from chat66"},
		}
		for _, step := range mergeSteps {
			prepJSON, _ := json.Marshal(map[string]interface{}{
				"updateSummary": step.summary,
			})
			out, err := env.runWithEnv("", workerEnv, "outbox", "add",
				"--tier=interrupt",
				"--connector="+step.conn,
				"--account="+step.acct,
				"--thread="+step.tk,
				"--title=MUTATION_ATTEMPT_MUST_FREEZE",
				"--summary=MUTATION_SUMMARY_MUST_FREEZE",
				"--prep-summary=MUTATION_PREP_MUST_FREEZE",
				"--update-existing",
				"--target-card="+rootCard.ID,
				"--prep-json="+string(prepJSON),
			)
			if err != nil {
				t.Fatalf("cross-thread append (%s/%s) failed: %v\n%s", step.conn, step.tk, err, out)
			}
		}

		merged, err := outbox.GetByID(env.vaultDir, rootCard.ID)
		if err != nil {
			t.Fatalf("GetByID rootCard: %v", err)
		}
		// Assert immutable fields frozen!
		if merged.Title != rootCard.Title || merged.Summary != rootCard.Summary || merged.PrepSummary != rootCard.PrepSummary ||
			merged.InShort != rootCard.InShort || merged.WhyNow != rootCard.WhyNow || merged.DeadlineAt != rootCard.DeadlineAt ||
			merged.RelevantUntil != rootCard.RelevantUntil || merged.Tier != rootCard.Tier || merged.Status != rootCard.Status ||
			merged.Connector != rootCard.Connector || merged.Account != rootCard.Account || merged.ThreadKey != rootCard.ThreadKey ||
			merged.ConsoleSurfacedAt != rootCard.ConsoleSurfacedAt {
			t.Fatalf("15-field immutability freeze violated on cross-thread merge: got=%+v wantBase=%+v", merged, rootCard)
		}
		if len(merged.Updates) != 4 {
			t.Fatalf("expected 4 provenance-tagged Updates merged into 1 live card, got %d (%+v)", len(merged.Updates), merged.Updates)
		}
		if len(merged.RelatedThreads) < 4 {
			t.Fatalf("expected 4 RelatedThreads unioned, got %v", merged.RelatedThreads)
		}
		if len(merged.ProcessedItemIDs) < 4 {
			t.Fatalf("expected 4 composite ProcessedItemIDs stamped, got %v", merged.ProcessedItemIDs)
		}

		// Repeat emit for already-processed item -> Ring-0 composite ProcessedItemIDs idempotency (no-op, same Revision).
		revBefore := merged.Revision
		if out, err := env.runWithEnv("", workerEnv, "outbox", "add",
			"--tier=interrupt", "--connector=mail66", "--account=work", "--thread=th-mail-inc1",
			"--title=Dup", "--summary=Dup", "--update-existing", "--target-card="+rootCard.ID,
			`--prep-json={"updateSummary":"Dup"}`,
		); err != nil {
			t.Fatalf("idempotent repeat outbox add failed: %v\n%s", err, out)
		}
		mergedAfterDup, _ := outbox.GetByID(env.vaultDir, rootCard.ID)
		if mergedAfterDup.Revision != revBefore || len(mergedAfterDup.Updates) != 4 {
			t.Fatalf("ProcessedItemIDs idempotency violated: rev %d->%d updates=%d", revBefore, mergedAfterDup.Revision, len(mergedAfterDup.Updates))
		}

		// Verify cross-thread append onto snoozed card NEVER wakes StatusSnoozed (B5.3)!
		// Use a fresh worker bound to a new thread so ProcessedItemIDs doesn't no-op on th-mail-inc1.
		convSnooze := "00000000-0000-4000-8000-0000000066b2"
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), env.vaultDir, convSnooze, "batch-snooze", []taint.ScopedTarget{
			{Connector: "chat66", Account: "work", ThreadKey: "spaces/TEST_INC4", ItemIDs: []string{"c-inc-snooze-new"}},
		}, []string{snoozedCard.ID}, 10*time.Minute); err != nil {
			t.Fatalf("bind convSnooze: %v", err)
		}
		if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + convSnooze}, "outbox", "add",
			"--tier=interrupt", "--connector=chat66", "--account=work", "--thread=spaces/TEST_INC4",
			"--title=Append", "--summary=Append", "--update-existing", "--target-card="+snoozedCard.ID,
			`--prep-json={"updateSummary":"Quiet context note"}`,
		); err != nil {
			t.Fatalf("cross-thread append on snoozed card failed: %v\n%s", err, out)
		}
		snoozedAfter, _ := outbox.GetByID(env.vaultDir, snoozedCard.ID)
		if snoozedAfter.Status != outbox.StatusSnoozed {
			t.Fatalf("B5.3 violation: cross-thread append woke StatusSnoozed -> %s", snoozedAfter.Status)
		}

		// Locked D1=1A: hq offer stage MUST BE REFUSED on multi-thread batch (workerConv has 4 threads)!
		if out, err := env.runWithEnv("", workerEnv, "offer", "stage",
			"--connector=mail66", "--account=work", "--action=reply", "--thread=th-mail-inc1",
			"--to=alice@acme.com", "--body=Ack failover", "--summary=Reply to Alice",
		); err == nil {
			t.Fatalf("D1=1A violation: hq offer stage succeeded on 4-thread batch: %s", out)
		}

		// On a 1-thread batch, hq offer stage SUCCEEDS; after human rejects that head, tainted re-stage is BLOCKED
		// while untainted interactive caller SUCCEEDS!
		convSingle := "00000000-0000-4000-8000-0000000066b3"
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), env.vaultDir, convSingle, "batch-single", []taint.ScopedTarget{
			{Connector: "mail66", Account: "work", ThreadKey: "th-mail-inc1", ItemIDs: []string{"m-inc-1"}},
		}, nil, 10*time.Minute); err != nil {
			t.Fatalf("bind convSingle: %v", err)
		}
		singleEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convSingle}
		// Must read thread first so inspect_thread / staged thread is verified.
		if out, err := env.runWithEnv("", singleEnv, "watch", "read", "--connector=mail66", "--account=work", "--thread=th-mail-inc1"); err != nil {
			t.Fatalf("watch read 1-thread batch failed: %v\n%s", err, out)
		}
		stageOut, err := env.runWithEnv("", singleEnv, "offer", "stage", "--json",
			"--connector=mail66", "--account=work", "--action=reply", "--thread=th-mail-inc1",
			"--to=alice@acme.com", "--body=On it now", "--summary=Reply to Alice",
		)
		if err != nil {
			t.Fatalf("1-thread hq offer stage failed: %v\n%s", err, stageOut)
		}
		var stagedProp approvals.Proposal
		if err := json.Unmarshal([]byte(stageOut), &stagedProp); err != nil || stagedProp.ID == "" {
			t.Fatalf("decode staged offer: err=%v out=%s", err, stageOut)
		}
		// Human rejects the staged offer -> records decided head in interventions.jsonl.
		mustRunV3(t, env, "reject", stagedProp.ID, "--reason=Already handled manually")

		// Tainted re-stage on the decided head must be BLOCKED!
		if out, err := env.runWithEnv("", singleEnv, "offer", "stage",
			"--connector=mail66", "--account=work", "--action=reply", "--thread=th-mail-inc1",
			"--to=alice@acme.com", "--body=Try again", "--summary=Duplicate reply",
		); err == nil {
			t.Fatalf("tainted decided-head guard violation: re-staging succeeded: %s", out)
		}
		// Untainted interactive re-draft on the same head must SUCCEED!
		if out, err := env.run("", "offer", "stage", "--json",
			"--connector=mail66", "--account=work", "--action=reply", "--thread=th-mail-inc1",
			"--to=alice@acme.com", "--body=Manual interactive re-draft", "--summary=Interactive reply",
		); err != nil {
			t.Fatalf("untainted interactive re-draft was blocked by decided-head guard: %v\n%s", err, out)
		}
	})

	// 2. Dual-path (Stop + Reap) 25-thread binary-split poison isolation + Priority overflow leasing + 4-state watch ack.
	t.Run("DualPath25ThreadBinarySplitPriorityLeasingAnd4StateAck", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")
		now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

		// Enqueue 25 unique threads (thread 13 is a multi-event toxic thread with 2 events; thread 25 is P0 security_alert).
		var toEnqueue []events.Event
		for i := 1; i <= 25; i++ {
			tk := fmt.Sprintf("th-split-%02d", i)
			sf := ""
			if i == 25 {
				sf = "security_alert"
			}
			toEnqueue = append(toEnqueue, events.Event{
				Source: "connector:mail66", ScopeKey: "watch:triage", Skill: "inbox-triage",
				Title: fmt.Sprintf("Thread %02d", i), Prompt: "Triage", TaintOnSpawn: true, MaxAttempts: 3,
				Metadata: map[string]string{
					"connector": "mail66", "account": "work", "thread_key": tk,
					"item_id": fmt.Sprintf("item-%02d-a", i), "requires_ack": "1",
					"authz_profile": "background_read_only", "lease_ttl": "5m", "signal_flags": sf,
				},
			})
			if i == 13 {
				// Second event on the toxic thread (unique-thread binary split must keep both together!).
				toEnqueue = append(toEnqueue, events.Event{
					Source: "connector:mail66", ScopeKey: "watch:triage", Skill: "inbox-triage",
					Title: "Thread 13 second msg", Prompt: "Triage", TaintOnSpawn: true, MaxAttempts: 3,
					Metadata: map[string]string{
						"connector": "mail66", "account": "work", "thread_key": tk,
						"item_id": "item-13-b", "requires_ack": "1",
						"authz_profile": "background_read_only", "lease_ttl": "5m",
					},
				})
			}
		}
		if _, _, err := events.EnqueueBatchNoWake(env.vaultDir, toEnqueue, now.Add(-time.Minute)); err != nil {
			t.Fatalf("EnqueueBatchNoWake: %v", err)
		}

		// Simulate iterative leasing alternating between Stop-path crash and Reap-path crash whenever th-split-13 is present.
		ackedHealthy := make(map[string]bool)
		curTime := now
		sawPriorityFirst := false
		for iter := 0; iter < 40; iter++ {
			batches, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, curTime, 5*time.Minute)
			if err != nil {
				t.Fatalf("iter %d LeaseNextBatchesWithReaped: %v", iter, err)
			}
			if len(batches) == 0 {
				rem, _ := events.List(env.vaultDir, string(events.StatusPending), false, 0)
				if len(rem) == 0 {
					break
				}
				curTime = curTime.Add(6 * time.Minute)
				continue
			}
			b := batches[0]
			if iter == 0 && b.Events[0].Metadata["thread_key"] == "th-split-25" {
				sawPriorityFirst = true
			}
			convID := fmt.Sprintf("00000000-0000-4000-8000-000000066c%02d", iter)
			if err := events.BindBatchConversation(env.vaultDir, b.EventIDs(), convID, curTime, 5*time.Minute); err != nil {
				t.Fatalf("iter %d BindBatchConversation: %v", iter, err)
			}

			hasToxic := false
			for _, ev := range b.Events {
				if ev.Metadata["thread_key"] == "th-split-13" {
					hasToxic = true
					break
				}
			}
			if !hasToxic {
				// Healthy sub-batch: acknowledge all events cleanly!
				var ids []string
				for _, ev := range b.Events {
					ids = append(ids, ev.Metadata["item_id"])
					ackedHealthy[ev.Metadata["thread_key"]] = true
				}
				if _, err := events.AckWatcherEvents(env.vaultDir, convID, ids, curTime); err != nil {
					t.Fatalf("iter %d AckWatcherEvents: %v", iter, err)
				}
				if _, err := kernel.CompleteConversationEventsWithError(env.vaultDir, convID, "", curTime); err != nil {
					t.Fatalf("iter %d CompleteConversationEventsWithError: %v", iter, err)
				}
				curTime = curTime.Add(5 * time.Second)
				continue
			}

			// Toxic thread is in this batch: alternate Stop-path crash (even iters) and Reap-path expiry (odd iters)!
			if iter%2 == 0 {
				if _, err := kernel.CompleteConversationEventsWithError(env.vaultDir, convID, "simulated toxic crash", curTime); err != nil {
					t.Fatalf("iter %d Stop crash: %v", iter, err)
				}
				// Advance past retry backoff so requeued split/solo events become eligible on the next tick.
				curTime = curTime.Add(6 * time.Minute)
			} else {
				// Advance clock past lease_ttl (5m) so next LeaseNextBatchesWithReaped triggers reap-path binary split!
				curTime = curTime.Add(6 * time.Minute)
			}
		}

		if !sawPriorityFirst {
			t.Fatalf("expected priority overflow leasing to place P0 security_alert thread (th-split-25) first in batch")
		}
		if len(ackedHealthy) != 24 {
			t.Fatalf("expected all 24 healthy sibling threads preserved & acked, got %d", len(ackedHealthy))
		}
		if ackedHealthy["th-split-13"] {
			t.Fatalf("toxic thread th-split-13 should never have been acked")
		}
		// Verify only th-split-13's 2 events were dead-lettered (StatusDropped).
		allEvs, err := events.List(env.vaultDir, "", true, 100)
		if err != nil {
			t.Fatalf("events.List archive: %v", err)
		}
		droppedToxic := 0
		for _, ev := range allEvs {
			if ev.Status == events.StatusDropped {
				if ev.Metadata["thread_key"] != "th-split-13" {
					t.Fatalf("healthy sibling %s was wrongly dropped!", ev.Metadata["thread_key"])
				}
				droppedToxic++
			}
		}
		if droppedToxic != 2 {
			t.Fatalf("expected exactly 2 dropped events for toxic thread th-split-13, got %d", droppedToxic)
		}

		// 4-state `hq watch ack`: --all refused on multi-item batch, P0 --disposition=noise blocked,
		// --defer requeues without AttemptCount++, --fail increments AttemptCount++ on matched item only,
		// non-P0 --disposition=noise succeeds.
		// Anchor to live UTC clock because `hq watch ack` subprocess evaluates 24h defer TTL against time.Now().
		ackNow := time.Now().UTC().Truncate(time.Second)
		if _, _, err := events.EnqueueBatch(env.vaultDir, []events.Event{
			{
				Source: "connector:mail66", ScopeKey: "watch:triage", Skill: "inbox-triage",
				Title: "P0 Alert", Prompt: "Triage", TaintOnSpawn: true, MaxAttempts: 3,
				Metadata: map[string]string{
					"connector": "mail66", "account": "work", "thread_key": "th-ack-p0",
					"item_id": "ack-p0", "requires_ack": "1", "signal_flags": "security_alert",
					"authz_profile": "background_read_only",
				},
			},
			{
				Source: "connector:mail66", ScopeKey: "watch:triage", Skill: "inbox-triage",
				Title: "Low Noise", Prompt: "Triage", TaintOnSpawn: true, MaxAttempts: 3,
				Metadata: map[string]string{
					"connector": "mail66", "account": "work", "thread_key": "th-ack-low",
					"item_id": "ack-low", "requires_ack": "1",
					"authz_profile": "background_read_only",
				},
			},
			{
				Source: "connector:mail66", ScopeKey: "watch:triage", Skill: "inbox-triage",
				Title: "Defer Me", Prompt: "Triage", TaintOnSpawn: true, MaxAttempts: 3,
				Metadata: map[string]string{
					"connector": "mail66", "account": "work", "thread_key": "th-ack-def",
					"item_id": "ack-def", "requires_ack": "1",
					"authz_profile": "background_read_only",
				},
			},
			{
				Source: "connector:mail66", ScopeKey: "watch:triage", Skill: "inbox-triage",
				Title: "Fail Me", Prompt: "Triage", TaintOnSpawn: true, MaxAttempts: 3,
				Metadata: map[string]string{
					"connector": "mail66", "account": "work", "thread_key": "th-ack-fail",
					"item_id": "ack-fail", "requires_ack": "1",
					"authz_profile": "background_read_only",
				},
			},
		}, ackNow.Add(-time.Minute)); err != nil {
			t.Fatalf("enqueue 4-state ack events: %v", err)
		}
		ackBatches, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, ackNow, 5*time.Minute)
		if err != nil || len(ackBatches) != 1 {
			t.Fatalf("lease 4-state ack batch: len=%d err=%v", len(ackBatches), err)
		}
		ackConv := "00000000-0000-4000-8000-0000000066d1"
		if err := events.BindBatchConversation(env.vaultDir, ackBatches[0].EventIDs(), ackConv, ackNow, 5*time.Minute); err != nil {
			t.Fatalf("bind ackConv: %v", err)
		}
		ackEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + ackConv}
		if out, err := env.runWithEnv("", ackEnv, "watch", "ack", "--all"); err == nil {
			t.Fatalf("expected --all refusal on multi-item batch, got: %s", out)
		}
		if out, err := env.runWithEnv("", ackEnv, "watch", "ack", "--item=ack-p0", "--disposition=noise", "--reason=false alarm"); err == nil {
			t.Fatalf("expected P0 --disposition=noise block, got: %s", out)
		}
		if out, err := env.runWithEnv("", ackEnv, "watch", "ack", "--item=ack-low", "--disposition=noise", "--reason=automated marketing"); err != nil {
			t.Fatalf("expected non-P0 --disposition=noise to succeed: %v\n%s", err, out)
		}
		if out, err := env.runWithEnv("", ackEnv, "watch", "ack", "--defer=ack-def", "--fail=ack-fail", "--reason=transient parse issue"); err != nil {
			t.Fatalf("expected --defer and --fail to succeed: %v\n%s", err, out)
		}
		// Verify ack-def has AttemptCount==0 and ack-fail has AttemptCount==1.
		afterAckEvs, _ := events.List(env.vaultDir, string(events.StatusPending), false, 0)
		foundDef, foundFail := false, false
		for _, ev := range afterAckEvs {
			switch ev.Metadata["item_id"] {
			case "ack-def":
				foundDef = true
				if ev.AttemptCount != 0 {
					t.Fatalf("expected --defer to preserve AttemptCount=0, got %d", ev.AttemptCount)
				}
			case "ack-fail":
				foundFail = true
				if ev.AttemptCount != 1 {
					t.Fatalf("expected --fail to increment AttemptCount=1, got %d", ev.AttemptCount)
				}
			}
		}
		if !foundDef || !foundFail {
			t.Fatalf("expected both deferred and failed items back in pending (foundDef=%v foundFail=%v)", foundDef, foundFail)
		}
	})

	// 3. All 6 Ring-0 Flood Guardrails (synthetic spam wave -> visible untainted overflow cards, zero DECIDE flooding).
	t.Run("SixRing0FloodGuardrailsSpamWave", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")
		now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

		// (a) Per-actor (2/h): 3rd item from same actor spills with sender_burst_cap.
		for i := 1; i <= 3; i++ {
			it, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
				Tier: outbox.TierInterrupt, Tainted: true, SourceConvID: "conv-actor-wave",
				Connector: "gmail", Account: "work", ThreadKey: fmt.Sprintf("th-actor-%d", i),
				Title: fmt.Sprintf("Actor msg %d", i), Summary: "Burst", PrepCompleted: true, PrepSummary: "Rec",
				EmitterClass: "tainted", SourceSkill: "inbox-triage",
			}, outbox.AddOptions{
				AuthenticatedActor: "spammer@acme.com",
				ActorDomain:        "acme.com",
				ActorDomainKnown:   true,
				MaxInterruptsBatch: 5, MaxTaintedDecideHr: 8, MaxTaintedDecideDay: 20,
			}, now)
			if err != nil {
				t.Fatalf("actor item %d: %v", i, err)
			}
			if i <= 2 && it.Tier != outbox.TierInterrupt {
				t.Fatalf("expected actor item %d in DECIDE, got %s", i, it.Tier)
			}
			if i == 3 && (it.Tier != outbox.TierBriefRollup || it.DowngradedBy != "sender_burst_cap") {
				t.Fatalf("expected 3rd actor item spilled via sender_burst_cap, got tier=%s downgradedBy=%q", it.Tier, it.DowngradedBy)
			}
		}

		// (b) Unseen-domain wave breaker: #1-#2 stay in DECIDE, #3+ spill with domain_burst_cap + untainted warning card.
		unseenDomains := []string{"example.org", "example.net", "partner.io", "company.com"}
		var firstTwoIDs []string
		for i, dom := range unseenDomains {
			it, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
				Tier: outbox.TierInterrupt, Tainted: true, SourceConvID: "conv-unseen-wave",
				Connector: "gmail", Account: "work", ThreadKey: fmt.Sprintf("th-unseen-%d", i+1),
				Title: fmt.Sprintf("Cold outreach %d", i+1), Summary: "Promo", PrepCompleted: true, PrepSummary: "Ignore",
				EmitterClass: "tainted", SourceSkill: "inbox-triage",
			}, outbox.AddOptions{
				AuthenticatedActor: fmt.Sprintf("promo%d@%s", i+1, dom),
				ActorDomain:        dom,
				ActorDomainKnown:   false,
				MaxInterruptsBatch: 5, MaxTaintedDecideHr: 8, MaxTaintedDecideDay: 20,
			}, now.Add(time.Minute))
			if err != nil {
				t.Fatalf("unseen item %d: %v", i+1, err)
			}
			if i < 2 {
				if it.Tier != outbox.TierInterrupt {
					t.Fatalf("expected unseen item #%d to remain in DECIDE, got %s", i+1, it.Tier)
				}
				firstTwoIDs = append(firstTwoIDs, it.ID)
			} else if it.Tier != outbox.TierBriefRollup || it.DowngradedBy != "domain_burst_cap" {
				t.Fatalf("expected unseen item #%d spilled via domain_burst_cap, got tier=%s downgradedBy=%q", i+1, it.Tier, it.DowngradedBy)
			}
		}
		// Zero retroactive demotion of #1-#2!
		for _, id := range firstTwoIDs {
			got, _ := outbox.GetByID(env.vaultDir, id)
			if got.Tier != outbox.TierInterrupt {
				t.Fatalf("zero retroactive demotion violated for %s: tier=%s", id, got.Tier)
			}
		}

		// (c) Per-batch cap (5) & public webmail non-bundling: 7 distinct @gmail.com senders
		//     must NOT collide on domain_burst_cap; #1-#5 enter DECIDE and #6-#7 spill via batch_interrupt_cap
		//     with a visible untainted overflow card in DECIDE!
		envBatch := setupHQEnv(t)
		mustRunV3(t, envBatch, "init")
		webmailActors := []string{
			"alice@gmail.com", "bob@gmail.com", "user@gmail.com", "you@gmail.com",
			"me@gmail.com", "sender@gmail.com", "recipient@gmail.com",
		}
		spilledCount := 0
		for i, actor := range webmailActors {
			idx := i + 1
			it, _, err := outbox.AddWithOptions(envBatch.vaultDir, outbox.OutboxItem{
				Tier: outbox.TierInterrupt, Tainted: true, SourceConvID: "conv-flood-batch",
				Connector: "gmail", Account: "work", ThreadKey: fmt.Sprintf("th-flood-%d", idx),
				Title: fmt.Sprintf("Flood item %d", idx), Summary: "Urgent spam", PrepCompleted: true, PrepSummary: "Rec",
				EmitterClass: "tainted", SourceSkill: "inbox-triage",
			}, outbox.AddOptions{
				AuthenticatedActor: actor,
				ActorDomain:        "", // public webmail: per-sender only
				ActorDomainKnown:   true,
				MaxInterruptsBatch: 5, MaxTaintedDecideHr: 8, MaxTaintedDecideDay: 20,
			}, now)
			if err != nil {
				t.Fatalf("flood item %d: %v", idx, err)
			}
			if idx > 5 {
				if it.Tier != outbox.TierBriefRollup || it.DowngradedBy != "batch_interrupt_cap" {
					t.Fatalf("expected item %d spilled via batch_interrupt_cap, got tier=%s downgradedBy=%q", idx, it.Tier, it.DowngradedBy)
				}
				spilledCount++
			}
		}
		if spilledCount != 2 {
			t.Fatalf("expected 2 items spilled past batch cap 5, got %d", spilledCount)
		}
		view, err := needsme.LoadView(envBatch.vaultDir, now.Add(time.Minute), needsme.ViewOptions{})
		if err != nil {
			t.Fatalf("needsme.LoadView flood: %v", err)
		}
		foundOverflowCard := false
		taintedDecideCount := 0
		for _, c := range view.Decide {
			if c.Tainted {
				taintedDecideCount++
			} else if strings.Contains(strings.ToLower(c.Title), "overflow") || strings.Contains(strings.ToLower(c.Title), "capped") || strings.Contains(strings.ToLower(c.Title), "held") {
				foundOverflowCard = true
			}
		}
		if taintedDecideCount > 5 {
			t.Fatalf("DECIDE flooded past per-batch cap 5: got %d tainted DECIDE cards", taintedDecideCount)
		}
		if !foundOverflowCard {
			t.Fatalf("expected visible untainted guardrail overflow card in DECIDE, got %+v", view.Decide)
		}
	})

	// 4. Tier-0 auto-settlement + uncorroborated hq outbox settle -> LikelyHandledHint ("Likely handled") +
	//    collapsed Recommendation slot + trust-partition-bifurcated POST /api/prepared/research (tainted & untainted + SIGN RT-9).
	t.Run("Tier0SettlementLikelyHandledRecommendationAndPreparedResearch", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")
		mustRunV3(t, env, "migrate")

		now := time.Now().UTC()
		ownerReplyTS := now.Add(-2 * time.Minute).Format(time.RFC3339)
		inboundTS := now.Add(-15 * time.Minute).Format(time.RFC3339)
		cardCreatedAt := now.Add(-10 * time.Minute)
		settleScript := fmt.Sprintf(`req=$(cat)
case "$req" in
  *'"th-owner-replied"'*)
    printf '{"protocol_version":"v1","ok":true,"thread":{"connector":"mail66s","account":"work","thread_key":"th-owner-replied","head_item_id":"ms-2","subject_or_room":"Re: Budget","authenticated_participants":["alice@acme.com","owner@example.com"],"messages":[{"item_id":"ms-1","sender":"alice@acme.com","timestamp":%q,"body":"Can you approve?","dkim_or_spf_aligned":true},{"item_id":"ms-2","sender":"owner@example.com","timestamp":%q,"body":"Approved!","dkim_or_spf_aligned":true}]}}\n'
    ;;
  *)
    printf '{"protocol_version":"v1","ok":true,"thread":{"connector":"mail66s","account":"work","thread_key":"th-uncorrob","head_item_id":"mu-1","subject_or_room":"Open Question","authenticated_participants":["alice@acme.com"],"messages":[{"item_id":"mu-1","sender":"alice@acme.com","timestamp":%q,"body":"Still waiting on your reply.","dkim_or_spf_aligned":true}]}}\n'
    ;;
esac`, inboundTS, ownerReplyTS, inboundTS)
		writeCUJ66Connector(t, env.vaultDir, "mail66s", map[string]connector.AccountInstance{
			"work": {Email: "owner@example.com"},
		}, "work", settleScript)

		// Stage both threads via manual stage helper.
		if _, err := watcher.StageThreadsManual(context.Background(), env.vaultDir, "mail66s", "work", []string{"th-owner-replied", "th-uncorrob"}, false, now); err != nil {
			t.Fatalf("StageThreadsManual: %v", err)
		}

		// Create 2 tainted cards + 1 untainted card + 1 SIGN proposal.
		cardReplied, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
			ID: "card-replied", Tier: outbox.TierInterrupt, Tainted: true,
			Connector: "mail66s", Account: "work", ThreadKey: "th-owner-replied",
			Title: "Budget approval ask", Summary: "Alice asked", PrepCompleted: true,
			PrepSummary: "Approve Q4 budget line item", InShort: "Short summary",
			EmitterClass: "tainted", SourceSkill: "inbox-triage",
		}, outbox.AddOptions{}, cardCreatedAt)
		if err != nil {
			t.Fatalf("add cardReplied: %v", err)
		}
		cardUncorrob, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
			ID: "card-uncorrob", Tier: outbox.TierInterrupt, Tainted: true,
			Connector: "mail66s", Account: "work", ThreadKey: "th-uncorrob",
			Title: "Open vendor question", Summary: "Alice waiting", PrepCompleted: true,
			PrepSummary: "Reply with confirmed Tuesday slot", InShort: "InShort must not shadow Recommendation",
			EmitterClass: "tainted", SourceSkill: "inbox-triage",
		}, outbox.AddOptions{}, now)
		if err != nil {
			t.Fatalf("add cardUncorrob: %v", err)
		}
		cardLocal, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
			ID: "card-local", Tier: outbox.TierInterrupt, Tainted: false,
			Title: "Untainted Local Task", Summary: "Local context", PrepCompleted: true,
			PrepSummary: "Initial local prep", EmitterClass: "interactive", SourceSkill: "pulse",
		}, outbox.AddOptions{}, now)
		if err != nil {
			t.Fatalf("add cardLocal: %v", err)
		}
		if _, err := approvals.CreateWithOptions(env.vaultDir, approvals.CreateOptions{
			ActionType: "external_action", Summary: "Sign action", CommandArgv: []string{"/bin/echo", "ok"},
		}); err != nil {
			t.Fatalf("create sign proposal: %v", err)
		}

		// 4a. Tier-0 Auto-Settlement settles card-replied cleanly in 0 LLM tokens!
		settledCount := watcher.AutoSettleCorroboratedCards(context.Background(), env.vaultDir, nil, false, now)
		if settledCount != 1 {
			t.Fatalf("expected Tier-0 auto-settlement to settle 1 card, got %d", settledCount)
		}
		gotReplied, _ := outbox.GetByID(env.vaultDir, cardReplied.ID)
		if gotReplied.Status != outbox.StatusActedHandled || gotReplied.DismissReason != "auto_resolved_by_followup" {
			t.Fatalf("expected StatusActedHandled + auto_resolved_by_followup, got %+v", gotReplied)
		}

		// 4b. Uncorroborated tainted `hq outbox settle` demotes cleanly to LikelyHandledHint=true (non-destructive!).
		convSettle := "00000000-0000-4000-8000-0000000066e1"
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), env.vaultDir, convSettle, "batch-settle", []taint.ScopedTarget{
			{Connector: "mail66s", Account: "work", ThreadKey: "th-uncorrob", ItemIDs: []string{"mu-1"}},
		}, []string{cardUncorrob.ID}, 10*time.Minute); err != nil {
			t.Fatalf("bind convSettle: %v", err)
		}
		settleOut, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + convSettle},
			"outbox", "settle", cardUncorrob.ID, "--reason=already_replied", "--evidence=worker claim", "--json")
		if err != nil {
			t.Fatalf("hq outbox settle uncorroborated failed: %v\n%s", err, settleOut)
		}
		gotUncorrob, _ := outbox.GetByID(env.vaultDir, cardUncorrob.ID)
		if gotUncorrob.Status == outbox.StatusActedHandled || !gotUncorrob.LikelyHandledHint {
			t.Fatalf("expected uncorroborated settle to keep card open with LikelyHandledHint=true, got status=%s hint=%v", gotUncorrob.Status, gotUncorrob.LikelyHandledHint)
		}

		// 4c. Verify Needs Me card surfaces Recommendation slot, LikelyHandledHint ("Likely handled"),
		//     deep_research on DECIDE/LATER, and excludes deep_research from SIGN (RT-9)!
		view, err := needsme.LoadView(env.vaultDir, now, needsme.ViewOptions{})
		if err != nil {
			t.Fatalf("needsme.LoadView: %v", err)
		}
		for _, sg := range view.SignGroups {
			for _, row := range sg.Rows {
				for _, act := range row.Actions {
					if act.Verb == "deep_research" {
						t.Fatalf("RT-9 violation: deep_research leaked onto SIGN card %s", row.ID)
					}
				}
			}
		}
		foundRec := false
		for _, c := range view.Decide {
			if c.ID == cardUncorrob.ID {
				if c.Recommendation != "Reply with confirmed Tuesday slot" || !c.LikelyHandledHint {
					t.Fatalf("expected dedicated Recommendation + LikelyHandledHint on DECIDE card, got %+v", c)
				}
				hasResearch := false
				for _, a := range c.Actions {
					if a.Verb == "deep_research" {
						hasResearch = true
					}
				}
				if !hasResearch {
					t.Fatalf("expected deep_research action on DECIDE card %s", c.ID)
				}
				foundRec = true
			}
		}
		if !foundRec {
			t.Fatalf("card %s not found in DECIDE", cardUncorrob.ID)
		}

		// Verify rendered HTML shows "Likely handled" and dedicated Recommendation text.
		h := webui.NewHandler(env.vaultDir)
		recHTML := httptest.NewRecorder()
		h.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
		csrf := extractE2ECSRFToken(t, recHTML.Body.String())
		if !strings.Contains(recHTML.Body.String(), "Likely handled") || !strings.Contains(recHTML.Body.String(), "Reply with confirmed Tuesday slot") {
			t.Fatalf("expected 'Likely handled' chip and collapsed Recommendation text in GET / HTML")
		}

		// 4d. POST /api/prepared/research: 503 when LS unreachable, then 202 for both tainted & untainted cards
		//     once a hermetic loopback LS listener is recorded in private/runtime/ls_session.json!
		postResearch := func(id string, rev int) *httptest.ResponseRecorder {
			body, _ := json.Marshal(map[string]interface{}{"id": id, "itemRevision": rev})
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/prepared/research", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", "http://127.0.0.1:4242")
			req.Header.Set("X-HQ-CSRF-Token", csrf)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			return rr
		}
		if rr := postResearch(cardUncorrob.ID, gotUncorrob.Revision); rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 ls_unavailable when LS offline, got %d: %s", rr.Code, rr.Body.String())
		}

		// Start a hermetic loopback server to simulate reachable Language Server.
		fakeLS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer fakeLS.Close()
		rtDir := filepath.Join(env.vaultDir, "private", "runtime")
		if err := os.MkdirAll(rtDir, 0o700); err != nil {
			t.Fatalf("mkdir runtime: %v", err)
		}
		lsSess, _ := json.Marshal(map[string]string{"baseUrl": fakeLS.URL, "csrfToken": "hermetic-ls-token"})
		if err := os.WriteFile(filepath.Join(rtDir, "ls_session.json"), lsSess, 0o600); err != nil {
			t.Fatalf("write ls_session.json: %v", err)
		}

		// Tainted card -> 202 Accepted, enqueues Source="connector:mail66s", TaintOnSpawn=true, authz_profile=background_read_only.
		rrTainted := postResearch(cardUncorrob.ID, gotUncorrob.Revision)
		if rrTainted.Code != http.StatusAccepted {
			t.Fatalf("expected 202 for tainted POST /api/prepared/research, got %d: %s", rrTainted.Code, rrTainted.Body.String())
		}
		// Singleflight duplicate -> 409 Conflict!
		if rrDup := postResearch(cardUncorrob.ID, gotUncorrob.Revision); rrDup.Code != http.StatusConflict {
			t.Fatalf("expected 409 conflict for duplicate in-flight research, got %d: %s", rrDup.Code, rrDup.Body.String())
		}
		// Untainted card -> 202 Accepted, enqueues Source="console_research", TaintOnSpawn=false, research_target_card_id.
		rrUntainted := postResearch(cardLocal.ID, cardLocal.Revision)
		if rrUntainted.Code != http.StatusAccepted {
			t.Fatalf("expected 202 for untainted POST /api/prepared/research, got %d: %s", rrUntainted.Code, rrUntainted.Body.String())
		}

		resEvs, _ := events.List(env.vaultDir, string(events.StatusPending), false, 0)
		var taintedResEv, untaintedResEv *events.Event
		for i := range resEvs {
			switch resEvs[i].ScopeKey {
			case "research:" + cardUncorrob.ID:
				taintedResEv = &resEvs[i]
			case "research:" + cardLocal.ID:
				untaintedResEv = &resEvs[i]
			}
		}
		if taintedResEv == nil || !taintedResEv.TaintOnSpawn || taintedResEv.Source != "connector:mail66s" ||
			taintedResEv.Metadata["authz_profile"] != "background_read_only" || taintedResEv.Metadata["require_ls"] != "1" {
			t.Fatalf("unexpected tainted research event: %+v", taintedResEv)
		}
		if untaintedResEv == nil || untaintedResEv.TaintOnSpawn || untaintedResEv.Source != "console_research" ||
			untaintedResEv.Metadata["research_target_card_id"] != cardLocal.ID || untaintedResEv.Metadata["require_ls"] != "1" {
			t.Fatalf("unexpected untainted research event: %+v", untaintedResEv)
		}

		// Verify untainted manual Deep Research single-card prep-fields-only exception (B6.4):
		// lease & bind untaintedResEv to an [Auto] worker and run `hq outbox add --update-existing` via compiled CLI!
		resBatches, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, time.Now().UTC(), 5*time.Minute)
		if err != nil {
			t.Fatalf("lease research events: %v", err)
		}
		var localBatch *events.LeasedBatch
		for i := range resBatches {
			if resBatches[i].ScopeKey == "research:"+cardLocal.ID {
				localBatch = &resBatches[i]
				break
			}
		}
		if localBatch == nil {
			t.Fatalf("failed to lease untainted research event")
		}
		autoResConv := "00000000-0000-4000-8000-0000000066f1"
		if err := events.BindBatchConversation(env.vaultDir, localBatch.EventIDs(), autoResConv, time.Now().UTC(), 5*time.Minute); err != nil {
			t.Fatalf("bind autoResConv: %v", err)
		}
		updOut, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + autoResConv},
			"outbox", "add", "--tier=brief_rollup", "--title=Attempted Title Change", "--summary=Attempted Summary Change",
			"--prep-summary=Deep research found 3 relevant commits", "--update-existing",
			`--prep-json={"prepCompleted":true,"prepSummary":"Deep research found 3 relevant commits","updateSummary":"Added deep research findings"}`)
		if err != nil {
			t.Fatalf("untainted Deep Research prep-fields-only update failed: %v\n%s", err, updOut)
		}
		localAfter, _ := outbox.GetByID(env.vaultDir, cardLocal.ID)
		if localAfter.PrepSummary != "Deep research found 3 relevant commits" {
			t.Fatalf("expected updated PrepSummary on untainted card, got %+v", localAfter)
		}
		if localAfter.Title != cardLocal.Title || localAfter.Tier != cardLocal.Tier || localAfter.Tainted {
			t.Fatalf("B6.4 prep-fields-only freeze violated on untainted card: got %+v", localAfter)
		}
	})
}

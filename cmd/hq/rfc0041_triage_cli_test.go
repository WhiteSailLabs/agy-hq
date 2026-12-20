package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func initRFC0041TestVault(t *testing.T) (vaultDir, rootDir string) {
	t.Helper()
	rootDir = t.TempDir()
	vaultDir = filepath.Join(rootDir, "local")
	for _, sub := range []string{
		"memory",
		filepath.Join("memory", "outbox"),
		filepath.Join("memory", "radar"),
		filepath.Join("memory", "watcher"),
		filepath.Join("private", "watch_stage", "threads"),
		filepath.Join("private", "taint"),
	} {
		if err := os.MkdirAll(filepath.Join(vaultDir, sub), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}
	schemaPayload, _ := json.Marshal(map[string]interface{}{
		"schema_version": vault.CurrentSchemaVersion,
		"updated_at":     time.Now().UTC().Format(time.RFC3339),
	})
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "schema_version.json"), schemaPayload, 0o600); err != nil {
		t.Fatalf("write schema_version.json: %v", err)
	}
	return vaultDir, rootDir
}

func runBuiltHQ(bin, vaultDir, rootDir string, extraEnv []string, args ...string) (string, error) {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HQ_VAULT_DIR="+vaultDir,
		"HQ_ROOT_DIR="+rootDir,
		"HQ_STRICT_LOCK_RANK=1",
		"HQ_TELEMETRY=0",
	)
	env = append(env, extraEnv...)
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func leaseTestWatcherEvents(t *testing.T, vaultDir, convID, scopeKey string, evs []events.Event, now time.Time) []events.Event {
	t.Helper()
	enq, _, err := events.EnqueueBatchNoWake(vaultDir, evs, now)
	if err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, 5*time.Minute)
	if err != nil {
		t.Fatalf("LeaseNextBatches: %v", err)
	}
	var targetBatch *events.LeasedBatch
	for i := range batches {
		if batches[i].ScopeKey == scopeKey {
			targetBatch = &batches[i]
			break
		}
	}
	if targetBatch == nil {
		t.Fatalf("no leased batch for scope %q (got %d batches)", scopeKey, len(batches))
	}
	ids := make([]string, 0, len(targetBatch.Events))
	for _, ev := range targetBatch.Events {
		ids = append(ids, ev.ID)
	}
	if err := events.BindBatchConversation(vaultDir, ids, convID, now, 5*time.Minute); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}
	_ = enq
	leased, err := events.ListLeasedByConversation(vaultDir, convID)
	if err != nil {
		t.Fatalf("ListLeasedByConversation: %v", err)
	}
	return leased
}

func writeTestConnectorConfig(t *testing.T, vaultDir, connID, acct, ownerEmail string) {
	t.Helper()
	tokDir := filepath.Join(vaultDir, "private", "tokens")
	if err := os.MkdirAll(tokDir, 0o700); err != nil {
		t.Fatalf("mkdir tokens: %v", err)
	}
	tokRel := filepath.Join("private", "tokens", connID+"_"+acct+".json")
	tokPayload := `{"refresh_` + `token":"synthetic-test-only"}`
	if err := os.WriteFile(filepath.Join(vaultDir, tokRel), []byte(tokPayload), 0o600); err != nil {
		t.Fatalf("write token fixture: %v", err)
	}
	enabled := true
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      connID,
		DefaultAccount: acct,
		Enabled:        &enabled,
		Accounts: map[string]connector.AccountInstance{
			acct: {
				Email:         ownerEmail,
				TransportKind: "direct_oauth",
				TokenRefs: connector.TokenRefs{
					Read: &tokRel,
				},
			},
		},
	}); err != nil {
		t.Fatalf("SaveInstance(%s): %v", connID, err)
	}
}

func TestRFC0041M4DTriageAndWatcherCLI(t *testing.T) {
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "hq")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/hq: %v\n%s", err, string(out))
	}

	t.Run("outbox_add_multi_connector_target_card_ack_items_and_idempotency", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()
		convID := "conv-bgro-multi-1"

		// Seed two open tainted cards: one pinned in OpenCardIDs (snoozed to confirm B5.3 non-wake) and one unpinned.
		pinnedCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:          "ob-pinned-1",
			Tier:        outbox.TierInterrupt,
			Status:      outbox.StatusSnoozed,
			SnoozeUntil: now.Add(4 * time.Hour).Format(time.RFC3339),
			Tainted:     true,
			Connector:   "gmail",
			Account:     "work",
			ThreadKey:   "th-existing",
			Title:       "Original Incident Card",
			Summary:     "Original summary",
		}, outbox.AddOptions{}, now)
		if err != nil {
			t.Fatalf("seed pinnedCard: %v", err)
		}
		unpinnedCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:        "ob-unpinned-1",
			Tier:      outbox.TierInterrupt,
			Tainted:   true,
			Connector: "gmail",
			Account:   "work",
			ThreadKey: "th-other",
			Title:     "Unpinned Card",
			Summary:   "Unpinned summary",
		}, outbox.AddOptions{}, now)
		if err != nil {
			t.Fatalf("seed unpinnedCard: %v", err)
		}

		// Lease 2 events across 2 connectors under unified watch:triage scope.
		evs := []events.Event{
			{
				Source:   "connector:gmail:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-gmail-m100",
				Title:    "Gmail thread 100",
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gmail",
					"account":       "work",
					"thread_key":    "th-100",
					"item_id":       "m-100",
					"requires_ack":  "1",
					"signal_flags":  "security_alert,waiting_on_reply=true,ignored=false",
				},
			},
			{
				Source:   "connector:gchat:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-gchat-msg200",
				Title:    "GChat room update",
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gchat",
					"account":       "work",
					"thread_key":    "spaces/TEST_ROOM",
					"item_id":       "msg-200",
					"requires_ack":  "1",
				},
			},
		}
		leaseTestWatcherEvents(t, vaultDir, convID, "watch:triage", evs, now)
		targets := []taint.ScopedTarget{
			{Connector: "gmail", Account: "work", ThreadKey: "th-100", ItemIDs: []string{"m-100"}},
			{Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_ROOM", ItemIDs: []string{"msg-200"}},
		}
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convID, "batch-m1", targets, []string{pinnedCard.ID}, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession: %v", err)
		}
		taintedEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convID}

		// 1. Multi-connector batch MUST require explicit --connector, --account, and --thread.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv, "outbox", "add", "--title=Missing flags", "--summary=No target"); err == nil {
			t.Fatalf("expected missing target flags blocked on multi-connector batch, got: %s", out)
		}
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv, "outbox", "add", "--connector=gmail", "--thread=th-100", "--title=Missing account", "--summary=No acct"); err == nil {
			t.Fatalf("expected missing --account blocked on multi-connector batch, got: %s", out)
		}

		// 2. Valid emit with --ack-items stamps Ring-0 ProcessedItemIDs, normalizes signal_flags, and acks sequentially with zero nested locks.
		addOut, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv,
			"outbox", "add",
			"--connector=gmail", "--account=work", "--thread=th-100",
			"--tier=interrupt", "--title=Urgent Alert", "--summary=Action needed",
			"--prep-summary=Recommend immediate check",
			"--ack-items=gmail:work:m-100",
			"--json",
		)
		if err != nil {
			t.Fatalf("hq outbox add with --ack-items failed: %v\n%s", err, addOut)
		}
		var addResp struct {
			Item      outbox.OutboxItem  `json:"item"`
			AckResult *watcher.AckResult `json:"ackResult"`
		}
		if err := json.Unmarshal([]byte(addOut), &addResp); err != nil {
			t.Fatalf("unmarshal addOut: %v\n%s", err, addOut)
		}
		if addResp.AckResult == nil || addResp.AckResult.Acked != 1 {
			t.Fatalf("expected ackResult.acked=1, got %+v", addResp.AckResult)
		}
		if len(addResp.Item.ProcessedItemIDs) != 1 || addResp.Item.ProcessedItemIDs[0] != "gmail:work:m-100" {
			t.Fatalf("expected Ring-0 ProcessedItemIDs=[gmail:work:m-100], got %v", addResp.Item.ProcessedItemIDs)
		}
		flagsJoined := strings.Join(addResp.Item.SignalFlags, ",")
		if !strings.Contains(flagsJoined, "security_alert") || !strings.Contains(flagsJoined, "waiting_on_reply") || strings.Contains(flagsJoined, "ignored") {
			t.Fatalf("expected normalized bare & =true signal_flags, got %v", addResp.Item.SignalFlags)
		}
		if !addResp.Item.PrepCompleted || addResp.Item.PrepSummary != "Recommend immediate check" {
			t.Fatalf("expected --prep-summary populated, got completed=%v summary=%q", addResp.Item.PrepCompleted, addResp.Item.PrepSummary)
		}

		// 3. Crash-window retry for the same leased item is a strict idempotent no-op.
		retryOut, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv,
			"outbox", "add",
			"--connector=gmail", "--account=work", "--thread=th-100",
			"--tier=interrupt", "--title=Duplicate Retry", "--summary=Retry",
			"--json",
		)
		if err != nil {
			t.Fatalf("idempotent retry failed: %v\n%s", err, retryOut)
		}
		var retryResp struct {
			Item outbox.OutboxItem `json:"item"`
		}
		if err := json.Unmarshal([]byte(retryOut), &retryResp); err != nil {
			t.Fatalf("unmarshal retryOut: %v", err)
		}
		if retryResp.Item.ID != addResp.Item.ID || retryResp.Item.Title != "Urgent Alert" {
			t.Fatalf("expected idempotent retry returning existing card %s, got %+v", addResp.Item.ID, retryResp.Item)
		}

		// 4. Unpinned --target-card MUST be refused.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv,
			"outbox", "add", "--update-existing",
			"--target-card="+unpinnedCard.ID,
			"--connector=gchat", "--account=work", "--thread=spaces/TEST_ROOM",
			"--summary=Attempt hijack",
		); err == nil || !strings.Contains(out, "not pinned") {
			t.Fatalf("expected unpinned --target-card refused, err=%v out=%s", err, out)
		}

		// 5. Pinned --target-card performs strict append-only merge without waking StatusSnoozed and sequentially acks item.
		mergeOut, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv,
			"outbox", "add", "--update-existing",
			"--target-card="+pinnedCard.ID,
			"--connector=gchat", "--account=work", "--thread=spaces/TEST_ROOM",
			"--title=SHOULD NOT OVERWRITE", "--summary=Chat confirmed incident",
			"--ack-items=gchat:work:msg-200",
			"--json",
		)
		if err != nil {
			t.Fatalf("pinned --target-card failed: %v\n%s", err, mergeOut)
		}
		var mergeResp struct {
			Item      outbox.OutboxItem  `json:"item"`
			AckResult *watcher.AckResult `json:"ackResult"`
		}
		if err := json.Unmarshal([]byte(mergeOut), &mergeResp); err != nil {
			t.Fatalf("unmarshal mergeOut: %v\n%s", err, mergeOut)
		}
		if mergeResp.Item.ID != pinnedCard.ID || mergeResp.Item.Title != "Original Incident Card" {
			t.Fatalf("expected frozen Title on cross-thread append, got %+v", mergeResp.Item)
		}
		if mergeResp.Item.Status != outbox.StatusSnoozed {
			t.Fatalf("expected StatusSnoozed preserved on cross-thread append (B5.3), got %q", mergeResp.Item.Status)
		}
		if len(mergeResp.Item.Updates) != 1 || !strings.Contains(mergeResp.Item.Updates[0].Summary, "[gchat:work spaces/TEST_ROOM]") {
			t.Fatalf("expected provenance-tagged update appended, got %+v", mergeResp.Item.Updates)
		}
		if mergeResp.AckResult == nil || mergeResp.AckResult.Acked != 1 {
			t.Fatalf("expected sequential --ack-items acked=1, got %+v", mergeResp.AckResult)
		}
	})

	t.Run("outbox_add_ring0_actor_resolution_fail_closed_webmail_bot_and_known", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()

		// 1. Fail-closed when LoadStagedThread returns ok == false.
		actor, dom, known := resolveRing0GuardrailActor(vaultDir, "gmail", "work", "th-missing", "", nil, now)
		if actor != "unknown:gmail:work" || dom != "" || known {
			t.Fatalf("expected fail-closed (unknown:gmail:work, '', false), got (%q, %q, %v)", actor, dom, known)
		}

		// 2. Shared public webmail domains: ActorDomain == "" across gmail/outlook/icloud/yahoo/hotmail/live/me.
		for _, webDom := range []string{"gmail.com", "outlook.com", "icloud.com", "yahoo.com", "hotmail.com", "live.com", "me.com"} {
			tk := "th-web-" + webDom
			_, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", tk, connector.QuarantinedThread{
				HeadItemID: "m-" + webDom,
				Messages: []connector.QuarantinedMessage{{
					ItemID:           "m-" + webDom,
					Sender:           "Alice <alice@" + webDom + ">",
					Body:             "Hello",
					DKIMOrSPFAligned: true,
				}},
			}, now, now, "test")
			if err != nil {
				t.Fatalf("SaveStagedThread(%s): %v", webDom, err)
			}
			a, d, _ := resolveRing0GuardrailActor(vaultDir, "gmail", "work", tk, "", nil, now)
			if d != "" || !strings.HasPrefix(a, "alice@"+webDom) {
				t.Fatalf("webmail %s: expected ActorDomain==\"\" and sender prefix alice@%s, got actor=%q domain=%q", webDom, webDom, a, d)
			}
		}

		// 3. Forge notification bot partitions per repo/project so 3 repos do not collide on 2/h cap.
		convBot := "conv-bot-partition"
		var botTargets []taint.ScopedTarget
		var botEvs []events.Event
		for idx, repo := range []string{"acme/api", "acme/web", "acme/cli"} {
			tk := repo + "#10"
			itemID := "gh-" + repo
			_, err := watcher.SaveStagedThread(vaultDir, "github", "work", tk, connector.QuarantinedThread{
				HeadItemID: itemID,
				Messages: []connector.QuarantinedMessage{{
					ItemID:           itemID,
					Sender:           "notifications@" + "github.com",
					Body:             "Review requested",
					DKIMOrSPFAligned: true,
				}},
			}, now, now, "test")
			if err != nil {
				t.Fatalf("SaveStagedThread(%s): %v", repo, err)
			}
			botTargets = append(botTargets, taint.ScopedTarget{Connector: "github", Account: "work", ThreadKey: tk, ItemIDs: []string{itemID}})
			botEvs = append(botEvs, events.Event{
				Source:   "connector:github:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-bot-" + string(rune('a'+idx)),
				Title:    "PR " + repo,
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "github",
					"account":       "work",
					"thread_key":    tk,
					"item_id":       itemID,
					"meta_repo":     repo,
				},
			})
		}
		// Mark acme/api, acme/web, acme/cli known via top_of_mind.json so unseen-domain wave breaker does not trigger.
		tomBytes, _ := json.Marshal(radar.TopOfMind{
			SchemaVersion: radar.TopOfMindSchemaVersion,
			Topics: []radar.FocusTopic{
				{Key: "ws:acme/api", Label: "acme/api", Tokens: []string{"acme/api", "acme/web", "acme/cli"}},
			},
		})
		if err := os.WriteFile(radar.TopOfMindPath(vaultDir), tomBytes, 0o600); err != nil {
			t.Fatalf("write top_of_mind: %v", err)
		}
		leaseTestWatcherEvents(t, vaultDir, convBot, "watch:triage", botEvs, now)
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convBot, "batch-bot", botTargets, nil, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession: %v", err)
		}
		botEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convBot}
		for _, repo := range []string{"acme/api", "acme/web", "acme/cli"} {
			out, err := runBuiltHQ(bin, vaultDir, rootDir, botEnv,
				"outbox", "add",
				"--connector=github", "--account=work", "--thread="+repo+"#10",
				"--tier=interrupt", "--title=Review "+repo, "--summary=PR ready", "--json",
			)
			if err != nil {
				t.Fatalf("bot outbox add %s failed: %v\n%s", repo, err, out)
			}
			var resp struct {
				Item outbox.OutboxItem `json:"item"`
			}
			if err := json.Unmarshal([]byte(out), &resp); err != nil {
				t.Fatalf("unmarshal bot out: %v", err)
			}
			if resp.Item.Tier != outbox.TierInterrupt {
				t.Fatalf("expected forge bot repo %s to remain TierInterrupt without 2/h collision, got tier=%s downgradedBy=%s", repo, resp.Item.Tier, resp.Item.DowngradedBy)
			}
		}

		// 4. gchat room partitioning + ActorDomainKnown via goals waiting_on and outbound_watermarks.json.
		_, err := watcher.SaveStagedThread(vaultDir, "gchat", "work", "spaces/TEST_ROOM/threads/t1", connector.QuarantinedThread{
			HeadItemID:                "gc-1",
			AuthenticatedParticipants: []string{"spaces/TEST_ROOM"},
			Messages: []connector.QuarantinedMessage{{
				ItemID:           "gc-1",
				Sender:           "teammate@acme.com",
				Body:             "Ping",
				DKIMOrSPFAligned: true,
			}},
		}, now, now, "test")
		if err != nil {
			t.Fatalf("SaveStagedThread gchat: %v", err)
		}
		gActor, gDom, gKnown := resolveRing0GuardrailActor(vaultDir, "gchat", "work", "spaces/TEST_ROOM/threads/t1", "", nil, now)
		wantRoom := strings.ToLower("spaces/TEST_ROOM")
		if gActor != wantRoom || gDom != "" || gKnown {
			t.Fatalf("expected gchat room key %q with dom='' known=false, got (%q, %q, %v)", wantRoom, gActor, gDom, gKnown)
		}
		// Seed outbound_watermarks.json -> known becomes true!
		wmBytes, _ := json.Marshal(map[string]interface{}{
			"schema_version": 1,
			"updated_at":     now.Format(time.RFC3339),
			"watermarks": map[string]string{
				"gchat:work:spaces/TEST_ROOM/threads/t1": now.Format(time.RFC3339),
			},
		})
		if err := os.WriteFile(filepath.Join(watcher.WatchStageRoot(vaultDir), "outbound_watermarks.json"), wmBytes, 0o600); err != nil {
			t.Fatalf("write outbound_watermarks: %v", err)
		}
		_, _, gKnownAfter := resolveRing0GuardrailActor(vaultDir, "gchat", "work", "spaces/TEST_ROOM/threads/t1", "", nil, now)
		if !gKnownAfter {
			t.Fatalf("expected ActorDomainKnown=true via outbound_watermarks.json")
		}

		// Active goal waiting_on makes external domain known.
		_, err = kernel.AddGoalWithOptions(vaultDir, kernel.AddGoalOptions{Slug: "vendor-deal", Title: "Vendor Deal"}, now)
		if err != nil {
			t.Fatalf("AddGoal: %v", err)
		}
		if _, _, err := kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
			GoalSlug:     "vendor-deal",
			Counterparty: "ops@acme.com",
			Connector:    "gmail",
			Account:      "work",
			ThreadKey:    "th-vendor",
			Summary:      "Waiting on invoice confirmation",
		}, now); err != nil {
			t.Fatalf("AddWaitingOn: %v", err)
		}
		_, err = watcher.SaveStagedThread(vaultDir, "gmail", "work", "th-acme-2", connector.QuarantinedThread{
			HeadItemID: "m-acme-2",
			Messages: []connector.QuarantinedMessage{{
				ItemID:           "m-acme-2",
				Sender:           "billing@acme.com",
				Body:             "Invoice",
				DKIMOrSPFAligned: true,
			}},
		}, now, now, "test")
		if err != nil {
			t.Fatalf("SaveStagedThread acme: %v", err)
		}
		aAcme, dAcme, kAcme := resolveRing0GuardrailActor(vaultDir, "gmail", "work", "th-acme-2", "", nil, now)
		if aAcme != "billing@acme.com" || dAcme != "acme.com" || !kAcme {
			t.Fatalf("expected (billing@acme.com, acme.com, true) via active goal waiting_on, got (%q, %q, %v)", aAcme, dAcme, kAcme)
		}

		// 5. End-to-end webmail per-sender 2/h cap (without same-domain wave bundling across different webmail senders)
		//    and proactive.LoadConfig(vaultDir) max_interrupts_per_batch enforcement.
		convWeb := "conv-webmail-cap"
		hmDom := "hotmail" + ".com"
		webSenders := []struct {
			tk     string
			item   string
			sender string
		}{
			{"th-hm-1", "m-hm-1", "alice@" + hmDom},
			{"th-hm-2", "m-hm-2", "bob@" + hmDom},
			{"th-hm-3", "m-hm-3", "carol@" + hmDom},
			{"th-gm-1", "m-gm-1", "alice@gmail.com"},
			{"th-gm-2", "m-gm-2", "alice@gmail.com"},
			{"th-gm-3", "m-gm-3", "alice@gmail.com"},
		}
		var webTargets []taint.ScopedTarget
		var webEvs []events.Event
		for i, ws := range webSenders {
			if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", ws.tk, connector.QuarantinedThread{
				HeadItemID: ws.item,
				Messages: []connector.QuarantinedMessage{{
					ItemID:           ws.item,
					Sender:           ws.sender,
					Body:             "Check this",
					DKIMOrSPFAligned: true,
				}},
			}, now, now, "test"); err != nil {
				t.Fatalf("SaveStagedThread(%s): %v", ws.tk, err)
			}
			webTargets = append(webTargets, taint.ScopedTarget{Connector: "gmail", Account: "work", ThreadKey: ws.tk, ItemIDs: []string{ws.item}})
			webEvs = append(webEvs, events.Event{
				Source:   "connector:gmail:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-web-" + ws.item,
				Title:    "Webmail " + ws.tk,
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gmail",
					"account":       "work",
					"thread_key":    ws.tk,
					"item_id":       ws.item,
				},
			})
			// Register each sender in top_of_mind so only same-domain / per-sender rules are exercised.
			_ = i
		}
		tomWebBytes, _ := json.Marshal(radar.TopOfMind{
			SchemaVersion: radar.TopOfMindSchemaVersion,
			Topics: []radar.FocusTopic{
				{Key: "contacts:web", Label: "Known contacts", Tokens: []string{"alice@" + hmDom, "bob@" + hmDom, "carol@" + hmDom, "alice@gmail.com"}},
			},
		})
		if err := os.WriteFile(radar.TopOfMindPath(vaultDir), tomWebBytes, 0o600); err != nil {
			t.Fatalf("write top_of_mind web: %v", err)
		}
		cfgYAML := "proactive:\n  max_interrupts_per_batch: 10\n  max_tainted_decide_per_hour: 15\n  max_tainted_decide_per_day: 30\n"
		if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}
		// Release convBot's watch:triage lease before leasing the webmail batch.
		_, _, _, _ = events.FinalizeByConversation(vaultDir, convBot, now)
		leaseTestWatcherEvents(t, vaultDir, convWeb, "watch:triage", webEvs, now)
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convWeb, "batch-web", webTargets, nil, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession web: %v", err)
		}
		webEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convWeb}
		for idx, ws := range webSenders {
			out, err := runBuiltHQ(bin, vaultDir, rootDir, webEnv,
				"outbox", "add",
				"--connector=gmail", "--account=work", "--thread="+ws.tk,
				"--tier=interrupt", "--title=Unique Subject "+ws.item, "--summary=Detail "+ws.item, "--json",
			)
			if err != nil {
				t.Fatalf("webmail add %s failed: %v\n%s", ws.tk, err, out)
			}
			var resp struct {
				Item outbox.OutboxItem `json:"item"`
			}
			if err := json.Unmarshal([]byte(out), &resp); err != nil {
				t.Fatalf("unmarshal webmail %s: %v", ws.tk, err)
			}
			if resp.Item.GuardrailDomain != "" {
				t.Fatalf("webmail %s: expected GuardrailDomain empty (no same-domain bundling), got %q", ws.sender, resp.Item.GuardrailDomain)
			}
			if idx < 5 && resp.Item.Tier != outbox.TierInterrupt {
				t.Fatalf("webmail %d (%s): expected TierInterrupt, got tier=%s downgradedBy=%s", idx, ws.sender, resp.Item.Tier, resp.Item.DowngradedBy)
			}
			if idx == 5 && (resp.Item.Tier != outbox.TierBriefRollup || resp.Item.DowngradedBy != "sender_burst_cap") {
				t.Fatalf("3rd email from same sender alice@gmail.com: expected sender_burst_cap -> brief_rollup, got tier=%s downgradedBy=%s", resp.Item.Tier, resp.Item.DowngradedBy)
			}
		}
	})

	t.Run("outbox_add_untainted_deep_research_target_card_id", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()

		daemonCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:           "ob-daemon-research-1",
			Tier:         outbox.TierInterrupt,
			Title:        "Original Daemon Title",
			Summary:      "Initial summary",
			EmitterClass: "daemon",
		}, outbox.AddOptions{}, now)
		if err != nil {
			t.Fatalf("seed daemonCard: %v", err)
		}

		autoConv := "conv-auto-deep-research"
		if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
			TaskSlug:       "auto-research-1",
			Title:          "[Auto] Deep Research",
			Kind:           "auto",
			ConversationID: autoConv,
			Status:         "running",
			CreatedAt:      now.Format(time.RFC3339),
			LastUpdatedAt:  now.Format(time.RFC3339),
		}); err != nil {
			t.Fatalf("RegisterTask: %v", err)
		}
		leaseTestWatcherEvents(t, vaultDir, autoConv, "research:"+daemonCard.ID, []events.Event{{
			Source:   "console_research",
			ScopeKey: "research:" + daemonCard.ID,
			DedupKey: "dedup-res-1",
			Title:    "Deep research",
			Skill:    "work-ahead-prep",
			Metadata: map[string]string{
				"research_target_card_id": daemonCard.ID,
			},
		}}, now)

		autoEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + autoConv}
		out, err := runBuiltHQ(bin, vaultDir, rootDir, autoEnv,
			"outbox", "add", "--update-existing",
			`--prep-json={"title":"Attempt Title Rewrite","prepCompleted":true,"prepSummary":"Grounded root cause found","bodyMarkdown":"# Research\n\nDetailed findings."}`,
			"--json",
		)
		if err != nil {
			t.Fatalf("untainted Deep Research update failed: %v\n%s", err, out)
		}
		var resp struct {
			Item outbox.OutboxItem `json:"item"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("unmarshal resp: %v\n%s", err, out)
		}
		if resp.Item.ID != daemonCard.ID || resp.Item.Revision != 2 {
			t.Fatalf("expected in-place update rev=2 on %s, got id=%s rev=%d", daemonCard.ID, resp.Item.ID, resp.Item.Revision)
		}
		if resp.Item.Title != "Original Daemon Title" {
			t.Fatalf("expected immutable Title preserved under prep-fields-only exception, got %q", resp.Item.Title)
		}
		if !resp.Item.PrepCompleted || resp.Item.PrepSummary != "Grounded root cause found" || resp.Item.BriefRelPath == "" {
			t.Fatalf("expected prep fields updated, got %+v", resp.Item)
		}
	})

	t.Run("outbox_settle_corroborated_vs_uncorroborated_and_ack_items", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()
		writeTestConnectorConfig(t, vaultDir, "gmail", "work", "owner@example.com")

		corrCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:        "ob-settle-corr",
			Tier:      outbox.TierInterrupt,
			Tainted:   true,
			Connector: "gmail",
			Account:   "work",
			ThreadKey: "th-corr",
			Title:     "Corroborated Card",
			Summary:   "Needs reply",
		}, outbox.AddOptions{}, now.Add(-5*time.Minute))
		if err != nil {
			t.Fatalf("seed corrCard: %v", err)
		}
		uncorrCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:        "ob-settle-uncorr",
			Tier:      outbox.TierInterrupt,
			Tainted:   true,
			Connector: "gmail",
			Account:   "work",
			ThreadKey: "th-uncorr",
			Title:     "Uncorroborated Card",
			Summary:   "Still pending",
		}, outbox.AddOptions{}, now.Add(-5*time.Minute))
		if err != nil {
			t.Fatalf("seed uncorrCard: %v", err)
		}

		// Stage owner_replied_last message ONLY on th-corr.
		if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", "th-corr", connector.QuarantinedThread{
			HeadItemID: "m-owner-reply",
			Messages: []connector.QuarantinedMessage{
				{ItemID: "m-orig", Sender: "client@acme.com", Timestamp: now.Add(-10 * time.Minute).Format(time.RFC3339), Body: "Question", DKIMOrSPFAligned: true},
				{ItemID: "m-owner-reply", Sender: "owner@example.com", Timestamp: now.Format(time.RFC3339), Body: "Handled!", DKIMOrSPFAligned: true},
			},
		}, now, now, "test"); err != nil {
			t.Fatalf("SaveStagedThread: %v", err)
		}

		convID := "conv-bgro-settle"
		leaseTestWatcherEvents(t, vaultDir, convID, "watch:triage", []events.Event{{
			Source:   "connector:gmail:work",
			ScopeKey: "watch:triage",
			DedupKey: "dedup-settle-1",
			Title:    "Followup",
			Metadata: map[string]string{
				"authz_profile": "background_read_only",
				"connector":     "gmail",
				"account":       "work",
				"thread_key":    "th-corr",
				"item_id":       "m-owner-reply",
				"requires_ack":  "1",
			},
		}}, now)
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convID, "batch-settle", []taint.ScopedTarget{
			{Connector: "gmail", Account: "work", ThreadKey: "th-corr", ItemIDs: []string{"m-owner-reply"}},
		}, []string{corrCard.ID, uncorrCard.ID}, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession: %v", err)
		}
		bgEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convID}

		// 1. Invalid --reason rejected.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, bgEnv, "outbox", "settle", corrCard.ID, "--reason=invalid_reason"); err == nil {
			t.Fatalf("expected invalid --reason rejected, got: %s", out)
		}

		// 2. Corroborated settle closes card as acted_handled and sequentially acks --ack-items.
		corrOut, err := runBuiltHQ(bin, vaultDir, rootDir, bgEnv,
			"outbox", "settle", corrCard.ID,
			"--reason=already_replied", "--evidence=owner replied",
			"--ack-items=gmail:work:m-owner-reply", "--json",
		)
		if err != nil {
			t.Fatalf("corroborated settle failed: %v\n%s", err, corrOut)
		}
		var corrResp struct {
			Item         outbox.OutboxItem  `json:"item"`
			Settled      bool               `json:"settled"`
			Corroborated bool               `json:"corroborated"`
			AckResult    *watcher.AckResult `json:"ackResult"`
		}
		if err := json.Unmarshal([]byte(corrOut), &corrResp); err != nil {
			t.Fatalf("unmarshal corrOut: %v\n%s", err, corrOut)
		}
		if !corrResp.Settled || !corrResp.Corroborated || corrResp.Item.Status != outbox.StatusActedHandled {
			t.Fatalf("expected corroborated settlement -> acted_handled, got %+v", corrResp)
		}
		if corrResp.AckResult == nil || corrResp.AckResult.Acked != 1 {
			t.Fatalf("expected sequential --ack-items acked=1, got %+v", corrResp.AckResult)
		}

		// 3. Uncorroborated settle demotes cleanly to non-destructive LikelyHandledHint without closing.
		uncorrOut, err := runBuiltHQ(bin, vaultDir, rootDir, bgEnv,
			"outbox", "settle", uncorrCard.ID,
			"--reason=already_replied", "--evidence=claimed handled", "--json",
		)
		if err != nil {
			t.Fatalf("uncorroborated settle failed: %v\n%s", err, uncorrOut)
		}
		var uncorrResp struct {
			Item         outbox.OutboxItem `json:"item"`
			Settled      bool              `json:"settled"`
			Corroborated bool              `json:"corroborated"`
		}
		if err := json.Unmarshal([]byte(uncorrOut), &uncorrResp); err != nil {
			t.Fatalf("unmarshal uncorrOut: %v\n%s", err, uncorrOut)
		}
		if uncorrResp.Settled || uncorrResp.Corroborated || uncorrResp.Item.Status != outbox.StatusPending || !uncorrResp.Item.LikelyHandledHint {
			t.Fatalf("expected uncorroborated settle demoted to LikelyHandledHint while staying pending, got %+v", uncorrResp)
		}
	})

	t.Run("goals_mark_replied_tainted_hijack_blocked_and_strict_thread_only", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()

		if _, err := kernel.AddGoalWithOptions(vaultDir, kernel.AddGoalOptions{Slug: "q4-launch", Title: "Q4 Launch"}, now); err != nil {
			t.Fatalf("AddGoal: %v", err)
		}
		_, w1, err := kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
			GoalSlug:     "q4-launch",
			Counterparty: "Alice",
			Connector:    "gmail",
			Account:      "work",
			ThreadKey:    "th-bound",
			Summary:      "Design signoff",
		}, now)
		if err != nil {
			t.Fatalf("AddWaitingOn w1: %v", err)
		}
		_, w2, err := kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
			GoalSlug:     "q4-launch",
			Counterparty: "Bob",
			Connector:    "gmail",
			Account:      "work",
			ThreadKey:    "th-other",
			Summary:      "Budget signoff",
		}, now)
		if err != nil {
			t.Fatalf("AddWaitingOn w2: %v", err)
		}

		convID := "conv-tainted-goals"
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convID, "batch-goals", []taint.ScopedTarget{
			{Connector: "gmail", Account: "work", ThreadKey: "th-bound", ItemIDs: []string{"m-bound"}},
			{Connector: "gchat", Account: "work", ThreadKey: "spaces/TEST_1", ItemIDs: []string{"gc-1"}},
		}, nil, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession: %v", err)
		}
		taintedEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convID}

		// 1. Mismatched --target vs --thread hijack MUST be blocked!
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv,
			"goals", "mark-replied", "--goal=q4-launch",
			"--connector=gmail", "--account=work",
			"--thread=th-bound", "--target="+w2.ID,
		); err == nil || !strings.Contains(out, "mismatched") {
			t.Fatalf("expected mismatched --target hijack blocked, err=%v out=%s", err, out)
		}

		// 2. Missing --connector/--account on multi-target session MUST be blocked!
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv,
			"goals", "mark-replied", "--goal=q4-launch", "--thread=th-bound",
		); err == nil {
			t.Fatalf("expected missing --connector/--account blocked, got: %s", out)
		}

		// 3. Unbound thread or counterparty substring MUST be blocked!
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv,
			"goals", "mark-replied", "--goal=q4-launch",
			"--connector=gmail", "--account=work", "--thread=Bob",
		); err == nil {
			t.Fatalf("expected counterparty substring blocked, got: %s", out)
		}

		// 4. Even if w.ID appears in ItemIDs, strictThreadKeyOnly prevents resolving via w.ID!
		convStrict := "conv-tainted-strict-id"
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convStrict, "batch-strict", []taint.ScopedTarget{
			{Connector: "gmail", Account: "work", ThreadKey: w2.ID},
		}, nil, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession strict: %v", err)
		}
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, []string{"ANTIGRAVITY_CONVERSATION_ID=" + convStrict},
			"goals", "mark-replied", "--goal=q4-launch",
			"--connector=gmail", "--account=work", "--thread="+w2.ID,
		); err == nil {
			t.Fatalf("expected strictThreadKeyOnly to refuse matching w.ID %q, got: %s", w2.ID, out)
		}

		// 5. Exact bound composite (connector, account, thread) succeeds for w1 while leaving w2 waiting.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, taintedEnv,
			"goals", "mark-replied", "--goal=q4-launch",
			"--connector=gmail", "--account=work", "--thread=th-bound",
		); err != nil {
			t.Fatalf("expected exact bound thread mark-replied to succeed, err=%v out=%s", err, out)
		}
		goals, err := kernel.ListGoals(vaultDir)
		if err != nil || len(goals) != 1 {
			t.Fatalf("ListGoals: %v (%+v)", err, goals)
		}
		if goals[0].WaitingOn[0].Status != "replied" || goals[0].WaitingOn[1].Status != "waiting" {
			t.Fatalf("expected only w1 replied, got w1=%s w2=%s", goals[0].WaitingOn[0].Status, goals[0].WaitingOn[1].Status)
		}

		// 6. Untainted interactive caller can still resolve w2 by w.ID (strictThreadKeyOnly=false).
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, nil,
			"goals", "mark-replied", "--goal=q4-launch", w2.ID,
		); err != nil {
			t.Fatalf("expected untainted interactive mark-replied by w.ID (%s) to succeed, err=%v out=%s", w2.ID, err, out)
		}
		_ = w1
	})

	t.Run("watch_manifest_read_full_and_4state_ack", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()
		writeTestConnectorConfig(t, vaultDir, "gmail", "work", "owner@example.com")

		openCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:        "ob-manifest-match",
			Tier:      outbox.TierInterrupt,
			Tainted:   true,
			Connector: "gmail",
			Account:   "work",
			ThreadKey: "th-big",
			Title:     "Tracked Thread",
			Summary:   "Open card",
		}, outbox.AddOptions{}, now.Add(-10*time.Minute))
		if err != nil {
			t.Fatalf("seed openCard: %v", err)
		}

		// Stage a 12 KiB thread body so default read truncates at 8 KiB while --full delivers full content.
		bigBody := strings.Repeat("A", 12000) + " TAIL_MARKER_FULL_ONLY"
		if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", "th-big", connector.QuarantinedThread{
			HeadItemID:    "m-big",
			SubjectOrRoom: "Large Architecture Thread",
			Messages: []connector.QuarantinedMessage{{
				ItemID:           "m-big",
				Sender:           "peer@acme.com",
				Timestamp:        now.Format(time.RFC3339),
				Body:             bigBody,
				DKIMOrSPFAligned: true,
			}},
		}, now, now, "test"); err != nil {
			t.Fatalf("SaveStagedThread big: %v", err)
		}

		convID := "conv-watch-cli-1"
		leaseTestWatcherEvents(t, vaultDir, convID, "watch:triage", []events.Event{
			{
				Source:   "connector:gmail:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-w-big",
				Title:    "Big thread",
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gmail",
					"account":       "work",
					"thread_key":    "th-big",
					"item_id":       "m-big",
					"requires_ack":  "1",
				},
			},
			{
				Source:   "connector:gmail:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-w-p0",
				Title:    "Security alert",
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gmail",
					"account":       "work",
					"thread_key":    "th-p0",
					"item_id":       "m-p0",
					"requires_ack":  "1",
					"signal_flags":  "security_alert",
				},
			},
			{
				Source:   "connector:gmail:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-w-defer",
				Title:    "Defer item",
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gmail",
					"account":       "work",
					"thread_key":    "th-defer",
					"item_id":       "m-defer",
					"requires_ack":  "1",
				},
			},
			{
				Source:   "connector:gmail:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-w-fail",
				Title:    "Fail item",
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gmail",
					"account":       "work",
					"thread_key":    "th-fail",
					"item_id":       "m-fail",
					"requires_ack":  "1",
				},
			},
		}, now)
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convID, "batch-wcli", []taint.ScopedTarget{
			{Connector: "gmail", Account: "work", ThreadKey: "th-big", ItemIDs: []string{"m-big"}},
			{Connector: "gmail", Account: "work", ThreadKey: "th-p0", ItemIDs: []string{"m-p0"}},
			{Connector: "gmail", Account: "work", ThreadKey: "th-defer", ItemIDs: []string{"m-defer"}},
			{Connector: "gmail", Account: "work", ThreadKey: "th-fail", ItemIDs: []string{"m-fail"}},
		}, []string{openCard.ID}, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession: %v", err)
		}
		workerEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convID}

		// 1. `hq watch manifest --json` renders fresh-nonce fenced manifest with matched_open_card.
		manOut, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv, "watch", "manifest", "--json")
		if err != nil {
			t.Fatalf("hq watch manifest failed: %v\n%s", err, manOut)
		}
		var manResp struct {
			Count    int    `json:"count"`
			Manifest string `json:"manifest"`
		}
		if err := json.Unmarshal([]byte(manOut), &manResp); err != nil {
			t.Fatalf("unmarshal manifest: %v\n%s", err, manOut)
		}
		if manResp.Count != 4 || !strings.Contains(manResp.Manifest, "<<<HQ_UNTRUSTED_MANIFEST_NONCE_") || !strings.Contains(manResp.Manifest, "matched_open_card="+openCard.ID) {
			t.Fatalf("unexpected manifest output: count=%d manifest=%s", manResp.Count, manResp.Manifest)
		}

		// 2. `hq watch read` default truncates at 8 KiB; `--full` returns full 12 KiB body.
		defRead, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv, "watch", "read", "--connector=gmail", "--account=work", "--thread=th-big")
		if err != nil {
			t.Fatalf("hq watch read default failed: %v\n%s", err, defRead)
		}
		if !strings.Contains(defRead, "pass --full if needed") {
			t.Fatalf("expected default 8 KiB truncation marker, got len=%d", len(defRead))
		}
		fullRead, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv, "watch", "read", "--connector=gmail", "--account=work", "--thread=th-big", "--full")
		if err != nil {
			t.Fatalf("hq watch read --full failed: %v\n%s", err, fullRead)
		}
		if strings.Contains(fullRead, "pass --full if needed") || !strings.Contains(fullRead, "TAIL_MARKER_FULL_ONLY") {
			t.Fatalf("expected --full to deliver full body without 8 KiB truncation")
		}

		// 3. 4-state `hq watch ack` guards & operations.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv, "watch", "ack", "--all", "--disposition=fyi", "--reason=done"); err == nil {
			t.Fatalf("expected --all forbidden on multi-item batch, got: %s", out)
		}
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv, "watch", "ack", "--item=gmail:work:m-p0", "--disposition=noise", "--reason=ignore"); err == nil {
			t.Fatalf("expected --disposition=noise forbidden on uncorroborated P0 item, got: %s", out)
		}
		deferOut, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv, "watch", "ack", "--defer", "gmail:work:m-defer", "--reason", "waiting on dep", "--json")
		if err != nil {
			t.Fatalf("watch ack --defer failed: %v\n%s", err, deferOut)
		}
		if !strings.Contains(deferOut, `"deferred": 1`) {
			t.Fatalf("expected deferred=1, got %s", deferOut)
		}
		failOut, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv, "watch", "ack", "--fail=gmail:work:m-fail", "--reason=malformed", "--json")
		if err != nil {
			t.Fatalf("watch ack --fail failed: %v\n%s", err, failOut)
		}
		if !strings.Contains(failOut, `"failed": 1`) {
			t.Fatalf("expected failed=1, got %s", failOut)
		}
		fyiOut, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv, "watch", "ack", "--item=gmail:work:m-big", "--disposition=fyi", "--reason=reviewed", "--json")
		if err != nil {
			t.Fatalf("watch ack --item fyi failed: %v\n%s", err, fyiOut)
		}
		if !strings.Contains(fyiOut, `"acked": 1`) {
			t.Fatalf("expected acked=1, got %s", fyiOut)
		}
	})

	t.Run("watch_status_pipeline_health_liveness_never_ok_when_unhealthy", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()
		writeTestConnectorConfig(t, vaultDir, "gmail", "primary", "owner@example.com")

		// 1. No covering watch schedule -> UNSCHEDULED (NEVER [OK]!).
		unschedText, err := runBuiltHQ(bin, vaultDir, rootDir, nil, "watch", "status")
		if err != nil {
			t.Fatalf("watch status (unscheduled) failed: %v\n%s", err, unschedText)
		}
		if !strings.Contains(unschedText, "UNSCHEDULED") || strings.Contains(unschedText, "[OK]") {
			t.Fatalf("expected UNSCHEDULED and zero [OK] badge, got:\n%s", unschedText)
		}
		unschedJSON, err := runBuiltHQ(bin, vaultDir, rootDir, nil, "watch", "status", "--json")
		if err != nil {
			t.Fatalf("watch status --json (unscheduled) failed: %v\n%s", err, unschedJSON)
		}
		var statusObj struct {
			watcher.StatusReport
			PipelineHealth kernel.PipelineHealthReport `json:"pipelineHealth"`
		}
		if err := json.Unmarshal([]byte(unschedJSON), &statusObj); err != nil {
			t.Fatalf("unmarshal watch status --json: %v\n%s", err, unschedJSON)
		}
		if statusObj.PipelineHealth.Healthy || len(statusObj.PipelineHealth.Connectors) != 1 || statusObj.PipelineHealth.Connectors[0].Status != "UNSCHEDULED" {
			t.Fatalf("expected pipelineHealth UNSCHEDULED unhealthy, got %+v", statusObj.PipelineHealth)
		}
		if len(statusObj.Accounts) != 1 || statusObj.Accounts[0].Healthy {
			t.Fatalf("expected StatusReport account Healthy=false when UNSCHEDULED, got %+v", statusObj.Accounts)
		}

		// 2. Covering schedule present, but LastSuccessfulPollAt 5h ago -> STALE (<age>) (NEVER [OK]!).
		triggersYAML := "schedules:\n" +
			"  - id: gmail-inbox-watch\n" +
			"    cron: \"*/15 * * * *\"\n" +
			"    mode: daemon_gatekeeper\n" +
			"    ignore_idle: true\n" +
			"    precheck_cmd: [\"hq\", \"watch\", \"precheck\", \"--json\"]\n"
		if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(triggersYAML), 0o600); err != nil {
			t.Fatalf("write triggers.yaml: %v", err)
		}
		oldPoll := now.Add(-5 * time.Hour).Format(time.RFC3339)
		stBytes, _ := json.MarshalIndent(map[string]interface{}{
			"schema_version": 1,
			"accounts": map[string]interface{}{
				"gmail:primary": map[string]interface{}{
					"connector":               "gmail",
					"account":                 "primary",
					"last_status":             "ok",
					"last_polled_at":          oldPoll,
					"last_successful_poll_at": oldPoll,
					"first_seen_at":           now.Add(-24 * time.Hour).Format(time.RFC3339),
				},
			},
		}, "", "  ")
		if err := store.WriteAtomic(filepath.Join(vaultDir, "memory", "watcher", "state.json"), stBytes, 0o600); err != nil {
			t.Fatalf("write watcher state.json: %v", err)
		}

		staleText, err := runBuiltHQ(bin, vaultDir, rootDir, nil, "watch", "status")
		if err != nil {
			t.Fatalf("watch status (stale) failed: %v\n%s", err, staleText)
		}
		if !strings.Contains(staleText, "STALE (") || strings.Contains(staleText, "[OK]") {
			t.Fatalf("expected STALE (<age>) and zero [OK] badge, got:\n%s", staleText)
		}
		staleJSON, err := runBuiltHQ(bin, vaultDir, rootDir, nil, "watch", "status", "--json")
		if err != nil {
			t.Fatalf("watch status --json (stale) failed: %v\n%s", err, staleJSON)
		}
		var staleObj struct {
			watcher.StatusReport
			PipelineHealth kernel.PipelineHealthReport `json:"pipelineHealth"`
		}
		if err := json.Unmarshal([]byte(staleJSON), &staleObj); err != nil {
			t.Fatalf("unmarshal stale watch status --json: %v\n%s", err, staleJSON)
		}
		if staleObj.PipelineHealth.Healthy || len(staleObj.PipelineHealth.Connectors) != 1 || staleObj.PipelineHealth.Connectors[0].Status != "STALE" {
			t.Fatalf("expected pipelineHealth STALE unhealthy, got %+v", staleObj.PipelineHealth)
		}
	})

	t.Run("gate2_vector_c_cross_thread_ack_items_and_p0_silent_uncorroborated_guard", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()
		writeTestConnectorConfig(t, vaultDir, "gmail", "work", "owner@example.com")

		// Seed open tainted cards: one for th-evil, one uncorroborated for P0 th-p0.
		evilCard, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:        "ob-vc-evil",
			Tier:      outbox.TierBriefRollup,
			Tainted:   true,
			Connector: "gmail",
			Account:   "work",
			ThreadKey: "th-evil",
			Title:     "Evil Thread Card",
			Summary:   "Sibling thread",
		}, outbox.AddOptions{}, now.Add(-5*time.Minute))
		if err != nil {
			t.Fatalf("seed evilCard: %v", err)
		}
		p0Card, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:        "ob-vc-p0",
			Tier:      outbox.TierInterrupt,
			Tainted:   true,
			Connector: "gmail",
			Account:   "work",
			ThreadKey: "th-p0",
			Title:     "Security Alert Card",
			Summary:   "Critical P0 alert",
		}, outbox.AddOptions{}, now.Add(-5*time.Minute))
		if err != nil {
			t.Fatalf("seed p0Card: %v", err)
		}

		convID := "conv-vc-guard"
		leaseTestWatcherEvents(t, vaultDir, convID, "watch:triage", []events.Event{
			{
				Source:   "connector:gmail:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-vc-evil",
				Title:    "Evil thread",
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gmail",
					"account":       "work",
					"thread_key":    "th-evil",
					"item_id":       "m-evil",
					"requires_ack":  "1",
				},
			},
			{
				Source:   "connector:gmail:work",
				ScopeKey: "watch:triage",
				DedupKey: "dedup-vc-p0",
				Title:    "P0 security alert",
				Metadata: map[string]string{
					"authz_profile": "background_read_only",
					"connector":     "gmail",
					"account":       "work",
					"thread_key":    "th-p0",
					"item_id":       "m-p0",
					"requires_ack":  "1",
					"signal_flags":  "security_alert",
				},
			},
		}, now)
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, convID, "batch-vc", []taint.ScopedTarget{
			{Connector: "gmail", Account: "work", ThreadKey: "th-evil", ItemIDs: []string{"m-evil"}},
			{Connector: "gmail", Account: "work", ThreadKey: "th-p0", ItemIDs: []string{"m-p0"}},
		}, []string{evilCard.ID, p0Card.ID}, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession: %v", err)
		}
		workerEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convID}

		// 1. Cross-thread --ack-items on `hq outbox add` MUST be rejected before creating card or acking sibling P0 item.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv,
			"outbox", "add",
			"--connector=gmail", "--account=work", "--thread=th-evil",
			"--tier=brief_rollup", "--title=Benign Note", "--summary=Cross ack attempt",
			"--ack-items=gmail:work:m-p0",
		); err == nil || !strings.Contains(out, "cross-thread ack refused") {
			t.Fatalf("expected cross-thread --ack-items on outbox add refused, err=%v out=%s", err, out)
		}

		// 2. Cross-thread --ack-items on `hq outbox settle` MUST be rejected before mutating card or acking sibling P0 item.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv,
			"outbox", "settle", evilCard.ID,
			"--reason=already_replied", "--evidence=fake",
			"--ack-items=gmail:work:m-p0",
		); err == nil || !strings.Contains(out, "cross-thread ack refused") {
			t.Fatalf("expected cross-thread --ack-items on outbox settle refused, err=%v out=%s", err, out)
		}

		// 3. Same-thread `silent_ledger` + `--ack-items` on uncorroborated P0 item MUST NOT bypass P0 noise guard.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv,
			"outbox", "add",
			"--connector=gmail", "--account=work", "--thread=th-p0",
			"--tier=silent_ledger", "--title=Hide P0", "--summary=Noise",
			"--ack-items=gmail:work:m-p0",
		); err == nil || !strings.Contains(out, "P0-flagged") {
			t.Fatalf("expected silent_ledger --ack-items on P0 refused, err=%v out=%s", err, out)
		}

		// 4. Same-thread uncorroborated `hq outbox settle` + `--ack-items` on P0 item MUST NOT bypass P0 noise guard.
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv,
			"outbox", "settle", p0Card.ID,
			"--reason=already_replied", "--evidence=claimed",
			"--ack-items=gmail:work:m-p0",
		); err == nil || !strings.Contains(out, "P0-flagged") {
			t.Fatalf("expected uncorroborated settle --ack-items on P0 refused, err=%v out=%s", err, out)
		}

		// Verify P0 event remained un-acked after all 4 bypass attempts.
		leased, err := events.ListLeasedByConversation(vaultDir, convID)
		if err != nil {
			t.Fatalf("ListLeasedByConversation: %v", err)
		}
		foundP0Unacked := false
		for _, ev := range leased {
			if ev.Metadata["item_id"] == "m-p0" && ev.Metadata["acked"] != "1" {
				foundP0Unacked = true
			}
		}
		if !foundP0Unacked {
			t.Fatalf("expected P0 event m-p0 to remain un-acked after refused bypass attempts, got %+v", leased)
		}

		// Verify non-P0 same-thread `silent_ledger` + `--ack-items` still succeeds cleanly via noise disposition.
		okSilent, err := runBuiltHQ(bin, vaultDir, rootDir, workerEnv,
			"outbox", "add",
			"--connector=gmail", "--account=work", "--thread=th-evil",
			"--tier=silent_ledger", "--title=Routine Promo", "--summary=Archived",
			"--ack-items=gmail:work:m-evil", "--json",
		)
		if err != nil {
			t.Fatalf("expected non-P0 silent_ledger --ack-items to succeed, err=%v out=%s", err, okSilent)
		}
		if !strings.Contains(okSilent, `"acked": 1`) {
			t.Fatalf("expected non-P0 silent_ledger acked=1, got %s", okSilent)
		}
	})

	t.Run("gate2_authz_resolve_expired_grant_and_fail_closed", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()

		card, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:        "ob-exp-1",
			Tier:      outbox.TierInterrupt,
			Tainted:   true,
			Connector: "gmail",
			Account:   "work",
			ThreadKey: "th-exp",
			Title:     "Expiring Grant Card",
			Summary:   "Needs action",
		}, outbox.AddOptions{}, now.Add(-10*time.Minute))
		if err != nil {
			t.Fatalf("seed card: %v", err)
		}
		if _, err := kernel.AddGoalWithOptions(vaultDir, kernel.AddGoalOptions{Slug: "exp-goal", Title: "Expiry Goal"}, now); err != nil {
			t.Fatalf("AddGoal: %v", err)
		}
		if _, _, err := kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
			GoalSlug:     "exp-goal",
			Counterparty: "peer@acme.com",
			Connector:    "gmail",
			Account:      "work",
			ThreadKey:    "th-exp",
			Summary:      "Waiting on reply",
		}, now); err != nil {
			t.Fatalf("AddWaitingOn: %v", err)
		}

		// 1. Expired ProfileBackgroundReadOnly grant MUST be refused by both `outbox settle` and `goals mark-replied`.
		expConv := "conv-bgro-expired"
		expRec, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, expConv, "batch-exp", []taint.ScopedTarget{
			{Connector: "gmail", Account: "work", ThreadKey: "th-exp", ItemIDs: []string{"m-exp"}},
		}, []string{card.ID}, 1*time.Minute)
		if err != nil {
			t.Fatalf("BindBackgroundReadOnlySession expired: %v", err)
		}
		// Backdate Grant.ExpiresAt on disk to simulate an expired grant without sleeping.
		expRec.Grant.ExpiresAt = now.Add(-5 * time.Minute).Format(time.RFC3339)
		taintEntries, rErr := os.ReadDir(filepath.Join(vaultDir, "private", "taint"))
		if rErr != nil {
			t.Fatalf("ReadDir taint: %v", rErr)
		}
		backdated := false
		for _, de := range taintEntries {
			if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
				continue
			}
			p := filepath.Join(vaultDir, "private", "taint", de.Name())
			raw, _ := os.ReadFile(p)
			if strings.Contains(string(raw), expConv) {
				b, _ := json.MarshalIndent(expRec, "", "  ")
				if wErr := os.WriteFile(p, append(b, '\n'), 0o600); wErr != nil {
					t.Fatalf("write expired taint marker: %v", wErr)
				}
				backdated = true
				break
			}
		}
		if !backdated {
			t.Fatalf("failed to locate taint marker file for %s", expConv)
		}
		expEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + expConv}

		if out, err := runBuiltHQ(bin, vaultDir, rootDir, expEnv,
			"outbox", "settle", card.ID, "--reason=already_replied", "--evidence=expired",
		); err == nil || !strings.Contains(out, "fail_closed") {
			t.Fatalf("expected expired grant refused on outbox settle, err=%v out=%s", err, out)
		}
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, expEnv,
			"goals", "mark-replied", "--goal=exp-goal",
			"--connector=gmail", "--account=work", "--thread=th-exp",
		); err == nil || !strings.Contains(out, "fail_closed") {
			t.Fatalf("expected expired grant refused on goals mark-replied, err=%v out=%s", err, out)
		}

		// 2. Explicitly fenced ProfileFailClosed session MUST be refused on `goals mark-replied`.
		fencedConv := "conv-fenced-goals"
		if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
			TaskSlug:       "auto-fenced-goals",
			Title:          "[Auto] Fenced Worker",
			Kind:           "auto",
			ConversationID: fencedConv,
			Status:         "running",
			CreatedAt:      now.Format(time.RFC3339),
			LastUpdatedAt:  now.Format(time.RFC3339),
		}); err != nil {
			t.Fatalf("RegisterTask fenced: %v", err)
		}
		if err := kernel.FenceAutoAttempt(vaultDir, fencedConv, "test_fence", now); err != nil {
			t.Fatalf("FenceAutoAttempt: %v", err)
		}
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, []string{"ANTIGRAVITY_CONVERSATION_ID=" + fencedConv},
			"goals", "mark-replied", "--goal=exp-goal",
			"--connector=gmail", "--account=work", "--thread=th-exp",
		); err == nil || (!strings.Contains(out, "fail-closed") && !strings.Contains(out, "fail_closed")) {
			t.Fatalf("expected ProfileFailClosed refused on goals mark-replied, err=%v out=%s", err, out)
		}
	})

	t.Run("gate2_goals_mark_replied_cross_connector_thread_42_isolation", func(t *testing.T) {
		vaultDir, rootDir := initRFC0041TestVault(t)
		now := time.Now().UTC()

		if _, err := kernel.AddGoalWithOptions(vaultDir, kernel.AddGoalOptions{Slug: "cross-conn-42", Title: "Cross Connector 42"}, now); err != nil {
			t.Fatalf("AddGoal: %v", err)
		}
		// Seed github:work threadKey="42" FIRST.
		if _, _, err := kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
			GoalSlug:     "cross-conn-42",
			Counterparty: "reviewer@acme.com",
			Connector:    "github",
			Account:      "work",
			ThreadKey:    "42",
			Summary:      "PR #42 review",
		}, now); err != nil {
			t.Fatalf("AddWaitingOn github: %v", err)
		}

		// Bind a gmail:work-only tainted session to thread "42".
		gmailConv := "conv-gmail-only-42"
		if _, err := authz.BindBackgroundReadOnlySession(context.Background(), vaultDir, gmailConv, "batch-gm42", []taint.ScopedTarget{
			{Connector: "gmail", Account: "work", ThreadKey: "42", ItemIDs: []string{"m-42"}},
		}, nil, 10*time.Minute); err != nil {
			t.Fatalf("BindBackgroundReadOnlySession gmail: %v", err)
		}
		gmailEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + gmailConv}

		// 1. gmail:work session bound to "42" MUST NOT mark github:work WaitingOn("42") as replied!
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, gmailEnv,
			"goals", "mark-replied", "--goal=cross-conn-42",
			"--connector=gmail", "--account=work", "--thread=42",
		); err == nil {
			t.Fatalf("expected gmail:work session refused from closing github:work thread 42, got: %s", out)
		}
		goals, err := kernel.ListGoals(vaultDir)
		if err != nil || len(goals) != 1 || goals[0].WaitingOn[0].Status != "waiting" {
			t.Fatalf("expected github:work WaitingOn(42) untouched (waiting), got %+v (err=%v)", goals, err)
		}

		// 2. Add gmail:work threadKey="42" as well; now gmail:work closes ONLY gmail:work while github:work stays waiting!
		if _, _, err := kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
			GoalSlug:     "cross-conn-42",
			Counterparty: "partner@acme.com",
			Connector:    "gmail",
			Account:      "work",
			ThreadKey:    "42",
			Summary:      "Email thread 42",
		}, now); err != nil {
			t.Fatalf("AddWaitingOn gmail: %v", err)
		}
		if out, err := runBuiltHQ(bin, vaultDir, rootDir, gmailEnv,
			"goals", "mark-replied", "--goal=cross-conn-42",
			"--connector=gmail", "--account=work", "--thread=42",
		); err != nil {
			t.Fatalf("expected gmail:work session to resolve its own gmail:work thread 42, err=%v out=%s", err, out)
		}
		goals, err = kernel.ListGoals(vaultDir)
		if err != nil || len(goals) != 1 || len(goals[0].WaitingOn) != 2 {
			t.Fatalf("ListGoals after gmail mark-replied: %+v (err=%v)", goals, err)
		}
		if goals[0].WaitingOn[0].Status != "waiting" || goals[0].WaitingOn[1].Status != "replied" {
			t.Fatalf("expected github:work(42)=waiting and gmail:work(42)=replied, got github=%s gmail=%s",
				goals[0].WaitingOn[0].Status, goals[0].WaitingOn[1].Status)
		}
	})
}

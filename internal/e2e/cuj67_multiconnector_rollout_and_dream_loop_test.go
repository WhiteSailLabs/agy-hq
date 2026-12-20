package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/doctor"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/hooks"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func writeCUJ67MultiConnector(t *testing.T, vaultDir, id, acct, itemID, threadKey, sender, subject string, pollEnabled bool, queries map[string]interface{}) {
	t.Helper()
	binDir := filepath.Join(vaultDir, "testbin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir testbin: %v", err)
	}
	scriptPath := filepath.Join(binDir, id+"-driver.sh")
	var script string
	if pollEnabled {
		script = fmt.Sprintf(`#!/bin/sh
req=$(cat)
case "$req" in
  *'"op":"poll"'*)
    printf '{"protocol_version":"v1","ok":true,"items":[{"item_id":%q,"thread_key":%q,"sender":%q,"subject":%q,"snippet":"Active update","timestamp":"2026-12-20T15:00:00Z"}],"next_cursor":"cur-%s"}\n'
    ;;
  *'"op":"read_quarantined"'*)
    printf '{"protocol_version":"v1","ok":true,"thread":{"connector":%q,"account":%q,"thread_key":%q,"head_item_id":%q,"subject_or_room":%q,"authenticated_participants":[%q],"messages":[{"item_id":%q,"sender":%q,"timestamp":"2026-12-20T15:00:00Z","body":"Body for %s","dkim_or_spf_aligned":true}]}}\n'
    ;;
  *)
    echo '{"protocol_version":"v1","ok":true}'
    ;;
esac
`, itemID, threadKey, sender, subject, id, id, acct, threadKey, itemID, subject, sender, itemID, sender, id)
	} else {
		script = `#!/bin/sh
req=$(cat)
case "$req" in
  *'"op":"query"'*)
    echo '{"protocol_version":"v1","ok":true,"data":{"busy":[{"start":"2026-12-20T16:00:00Z","end":"2026-12-20T16:30:00Z"}]}}'
    ;;
  *)
    echo '{"protocol_version":"v1","ok":true}'
    ;;
esac
`
	}
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write driver %s: %v", id, err)
	}
	manifest := map[string]interface{}{
		"schema_version":       1,
		"id":                   id,
		"description":          "CUJ-67 multi-connector " + id,
		"participant_lock":     true,
		"allow_tainted_create": false,
		"driver":               map[string]interface{}{"command": []string{scriptPath}},
		"transport":            map[string]interface{}{"kind": "stdio"},
		"capabilities": map[string]interface{}{
			"poll":             map[string]interface{}{"enabled": pollEnabled},
			"read_quarantined": map[string]interface{}{"enabled": pollEnabled},
			"inspect_thread":   map[string]interface{}{"enabled": pollEnabled},
		},
	}
	if queries != nil {
		manifest["queries"] = queries
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	connDir := filepath.Join(vaultDir, "connectors", id)
	if err := os.MkdirAll(connDir, 0o700); err != nil {
		t.Fatalf("mkdir connector %s: %v", id, err)
	}
	if err := os.WriteFile(filepath.Join(connDir, "connector.json"), raw, 0o600); err != nil {
		t.Fatalf("write connector.json %s: %v", id, err)
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      id,
		DefaultAccount: acct,
		Accounts: map[string]connector.AccountInstance{
			acct: {Email: "owner@example.com"},
		},
	}); err != nil {
		t.Fatalf("SaveInstance %s: %v", id, err)
	}
}

// CUJ-67: Phase 2D Multi-Connector Rollout (hq-connector-protocol/v1 under Unified 15m Watch Precheck)
// and Nightly sleep-consolidate Memory Loop Closure (OBS-3).
func TestCUJ67_MultiConnectorUnifiedSensorAndNightlyDreamLivenessClosure(t *testing.T) {
	wirePipelineHealthCallbacksForE2E(t)

	env := setupHQEnv(t)
	mustRunV3(t, env, "init")
	mustRunV3(t, env, "migrate")

	// Fixed UTC timezone with quiet hours disabled so active-slot health assertions are deterministic.
	if err := os.WriteFile(filepath.Join(env.vaultDir, "config.yaml"), []byte("timezone: \"UTC\"\nattention:\n  mode: balanced\n  quiet_hours:\n    enabled: false\n"), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	// 1. Wire 5 pollable hq-connector-protocol/v1 connectors (chat, code-review, issue-tracker, github, gmail)
	//    + 1 query-only non-pollable gcalendar connector.
	pollableSpecs := []struct {
		id, acct, itemID, threadKey, sender, subject string
	}{
		{"chat", "work", "chat-1", "spaces/TEST_ENG_ROOM", "alice@acme.com", "Build alert"},
		{"code-review", "work", "cr-1", "review/1001", "bob@acme.com", "Review requested on CR-1001"},
		{"issue-tracker", "work", "iss-1", "issue/505", "carol@acme.com", "P1 bug assigned"},
		{"github", "home", "gh-1", "acme/app/pull/42", "noreply@github.com", "PR #42 needs review"},
		{"gmail", "home", "gm-1", "th-home-1", "dave@example.com", "Flight confirmation update"},
	}
	for _, s := range pollableSpecs {
		writeCUJ67MultiConnector(t, env.vaultDir, s.id, s.acct, s.itemID, s.threadKey, s.sender, s.subject, true, nil)
	}
	writeCUJ67MultiConnector(t, env.vaultDir, "gcalendar", "home", "", "", "", "", false, map[string]interface{}{
		"freebusy": map[string]interface{}{
			"sensitivity": "low",
			"prestage":    true,
			"params":      []string{"start", "end"},
		},
	})
	bundle, err := extension.BuildTrustBundle(env.vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	bBytes, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(env.vaultDir, bBytes); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}

	// Bring daemon state online past startup grace so all OBS checks evaluate cleanly.
	now := time.Now().UTC()
	writeHealthyDaemonStateForE2E(t, env.vaultDir, now.Add(-4*time.Hour), now.Add(-30*time.Second), now.Add(-1*time.Minute))

	// Run unified 15-minute `hq watch precheck --json` (no --connector filter) via compiled binary!
	precheckOut := mustRunV3(t, env, "watch", "precheck", "--json")
	var preSum watcher.PrecheckSummary
	if err := json.Unmarshal([]byte(precheckOut), &preSum); err != nil {
		t.Fatalf("decode watch precheck JSON: %v\n%s", err, precheckOut)
	}
	if preSum.EnqueuedTotal != 5 {
		t.Fatalf("expected 5 enqueued items across 5 pollable connectors, got %d (results=%+v)", preSum.EnqueuedTotal, preSum.Results)
	}
	polledConns := make(map[string]string)
	for _, r := range preSum.Results {
		polledConns[r.Connector] = r.Status
	}
	for _, s := range pollableSpecs {
		if polledConns[s.id] != "ok" {
			t.Fatalf("expected pollable connector %s status=ok, got %q (all=%+v)", s.id, polledConns[s.id], polledConns)
		}
	}
	if _, polledCal := polledConns["gcalendar"]; polledCal {
		t.Fatalf("query-only gcalendar must not be polled as a pollable watcher account")
	}

	// Verify all 5 enqueued events share unified ScopeKey="watch:triage".
	pending, err := events.List(env.vaultDir, string(events.StatusPending), false, 0)
	if err != nil {
		t.Fatalf("events.List: %v", err)
	}
	triageConns := make(map[string]bool)
	for _, ev := range pending {
		if ev.ScopeKey == "watch:triage" {
			triageConns[ev.Metadata["connector"]] = true
		}
	}
	for _, s := range pollableSpecs {
		if !triageConns[s.id] {
			t.Fatalf("missing unified watch:triage event for connector %s (got=%v)", s.id, triageConns)
		}
	}

	// Lease and cleanly triage the 5 unified watch:triage events so OBS-2c DISPATCH_STALL has triaged > 0 and 0 stale backlog.
	triageBatches, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, time.Now().UTC(), 5*time.Minute)
	if err != nil || len(triageBatches) != 1 || len(triageBatches[0].Events) != 5 {
		t.Fatalf("expected 1 unified 5-event watch:triage batch, got len=%d err=%v", len(triageBatches), err)
	}
	triageConv := "00000000-0000-4000-8000-0000000067t1"
	if err := events.BindBatchConversation(env.vaultDir, triageBatches[0].EventIDs(), triageConv, time.Now().UTC(), 5*time.Minute); err != nil {
		t.Fatalf("BindBatchConversation triageConv: %v", err)
	}
	var ackIDs []string
	for _, ev := range triageBatches[0].Events {
		ackIDs = append(ackIDs, ev.Metadata["item_id"])
	}
	if _, err := watcher.AckWithOptions(context.Background(), env.vaultDir, triageConv, watcher.AckOptions{
		ItemIDs:     ackIDs,
		Disposition: "fyi",
		Reason:      "triaged in cuj67",
	}, time.Now().UTC()); err != nil {
		t.Fatalf("AckWithOptions triage batch: %v", err)
	}
	if _, err := kernel.CompleteConversationEventsWithError(env.vaultDir, triageConv, "", time.Now().UTC()); err != nil {
		t.Fatalf("CompleteConversationEventsWithError triageConv: %v", err)
	}

	// Verify EvaluatePipelineHealth reports 0 OBS-1 breaches across all 5 pollable connectors
	// AND 0 false UNSCHEDULED/STALE alerts for query-only gcalendar!
	phAfterPoll := kernel.EvaluatePipelineHealth(env.vaultDir, time.Now().UTC())
	for _, b := range phAfterPoll.Breaches {
		if b.ID == "OBS-1" {
			t.Fatalf("unexpected OBS-1 breach after unified multi-connector poll: %+v", b)
		}
	}
	healthyRows := make(map[string]bool)
	for _, row := range phAfterPoll.Connectors {
		if row.Connector == "gcalendar" {
			t.Fatalf("query-only gcalendar must not appear in pollable OBS-1 connector rows: %+v", row)
		}
		if !row.Healthy || row.Status != "HEALTHY" {
			t.Fatalf("expected connector %s:%s HEALTHY after fresh poll, got %+v", row.Connector, row.Account, row)
		}
		healthyRows[row.Connector] = true
	}
	for _, s := range pollableSpecs {
		if !healthyRows[s.id] {
			t.Fatalf("missing OBS-1 connector liveness row for %s (got=%+v)", s.id, phAfterPoll.Connectors)
		}
	}

	// 2. Nightly sleep-consolidate OBS-3 Memory Loop Closure.
	// Seed an untainted interactive journal turn so DreamPlan.HasDelta == true.
	jDir := filepath.Join(env.vaultDir, "memory", "journal", now.Format("2006-01-02"))
	if err := os.MkdirAll(jDir, 0o700); err != nil {
		t.Fatalf("mkdir journal: %v", err)
	}
	jEntry := hooks.JournalEntry{
		Timestamp:       now.Add(-15 * time.Minute).Format(time.RFC3339),
		ConversationID:  "conv-interactive-67",
		UserPrompt:      "Shipped multi-connector unified sensor and updated playbook",
		ResponseSummary: "Completed unified sensor verification.",
	}
	jBytes, _ := json.Marshal(jEntry)
	if err := os.WriteFile(filepath.Join(jDir, "conv-interactive-67-1.json"), jBytes, 0o600); err != nil {
		t.Fatalf("write journal entry: %v", err)
	}

	// Simulate broken/errored sleep-consolidate (ConsecutiveErrors=3 + ConsecutiveSkippedVerifications=2) -> OBS-3 DREAM_STALLED.
	saveTriggerCursorErrorsForE2E(t, env.vaultDir, "sleep-consolidate", 3, "previous nightly attempt crashed", now)
	phBrokenDream := kernel.EvaluatePipelineHealth(env.vaultDir, time.Now().UTC())
	foundDreamStalled := false
	for _, b := range phBrokenDream.Breaches {
		if b.ID == "OBS-3" && b.Code == "DREAM_STALLED" {
			foundDreamStalled = true
			break
		}
	}
	if !foundDreamStalled || phBrokenDream.DreamState != "STALLED" {
		t.Fatalf("expected OBS-3 DREAM_STALLED breach, got dreamState=%s breaches=%+v", phBrokenDream.DreamState, phBrokenDream.Breaches)
	}

	// B7.6: Confirm an uncommitted clean Stop on a sleep-consolidate worker does NOT clear ConsecutiveErrors!
	evDreamUncommitted, _, err := events.Enqueue(env.vaultDir, events.Event{
		Source:   "gatekeeper:sleep-consolidate",
		ScopeKey: "gatekeeper:sleep-consolidate",
		Skill:    "sleep-consolidate",
		Title:    "Nightly sleep-consolidate attempt 1",
		Prompt:   "Run sleep-consolidate",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate", "delivery": "silent_ledger"},
	}, now.Add(-2*time.Minute))
	if err != nil {
		t.Fatalf("enqueue dream attempt 1: %v", err)
	}
	dreamBatches1, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, now, 5*time.Minute)
	if err != nil {
		t.Fatalf("lease dream attempt 1: %v", err)
	}
	var db1 *events.LeasedBatch
	for i := range dreamBatches1 {
		if dreamBatches1[i].ScopeKey == "gatekeeper:sleep-consolidate" {
			db1 = &dreamBatches1[i]
			break
		}
	}
	if db1 == nil {
		t.Fatalf("expected leased sleep-consolidate batch for attempt 1 (ev=%s)", evDreamUncommitted.ID)
	}
	convNoCommit := "00000000-0000-4000-8000-0000000067d1"
	if err := events.BindBatchConversation(env.vaultDir, db1.EventIDs(), convNoCommit, now, 5*time.Minute); err != nil {
		t.Fatalf("bind convNoCommit: %v", err)
	}
	if _, err := kernel.CompleteConversationEventsWithError(env.vaultDir, convNoCommit, "", now); err != nil {
		t.Fatalf("CompleteConversationEventsWithError uncommitted clean Stop: %v", err)
	}
	phStillStalled := kernel.EvaluatePipelineHealth(env.vaultDir, time.Now().UTC())
	stillStalled := false
	for _, b := range phStillStalled.Breaches {
		if b.ID == "OBS-3" && b.Code == "DREAM_STALLED" {
			stillStalled = true
			break
		}
	}
	if !stillStalled {
		t.Fatalf("B7.6 violation: uncommitted clean Stop cleared OBS-3 DREAM_STALLED! got %+v", phStillStalled)
	}

	// Now run the full consolidation cycle via compiled `hq`:
	// enqueue -> lease -> bind -> `hq memory dream begin` -> update MEMORY.md & learned.md -> `hq memory dream commit` (CommitDreamRunCAS).
	_, _, err = events.Enqueue(env.vaultDir, events.Event{
		Source:   "gatekeeper:sleep-consolidate",
		ScopeKey: "gatekeeper:sleep-consolidate",
		Skill:    "sleep-consolidate",
		Title:    "Nightly sleep-consolidate attempt 2",
		Prompt:   "Run sleep-consolidate",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate", "delivery": "silent_ledger"},
	}, time.Now().UTC().Add(-time.Second))
	if err != nil {
		t.Fatalf("enqueue dream attempt 2: %v", err)
	}
	dreamBatches2, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, time.Now().UTC(), 5*time.Minute)
	if err != nil {
		t.Fatalf("lease dream attempt 2: %v", err)
	}
	var db2 *events.LeasedBatch
	for i := range dreamBatches2 {
		if dreamBatches2[i].ScopeKey == "gatekeeper:sleep-consolidate" {
			db2 = &dreamBatches2[i]
			break
		}
	}
	if db2 == nil {
		t.Fatalf("expected leased sleep-consolidate batch for attempt 2")
	}
	convDream := "00000000-0000-4000-8000-0000000067d2"
	if err := events.BindBatchConversation(env.vaultDir, db2.EventIDs(), convDream, time.Now().UTC(), 5*time.Minute); err != nil {
		t.Fatalf("bind convDream: %v", err)
	}
	dreamEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + convDream}

	beginOut, err := env.runWithEnv("", dreamEnv, "memory", "dream", "begin", "--json")
	if err != nil {
		t.Fatalf("hq memory dream begin failed: %v\n%s", err, beginOut)
	}
	if err := os.WriteFile(filepath.Join(env.vaultDir, "MEMORY.md"), []byte("# Active Priorities\n- Unified multi-connector sensor healthy\n"), 0o600); err != nil {
		t.Fatalf("update MEMORY.md: %v", err)
	}
	rulesDir := filepath.Join(env.vaultDir, "memory", "rules")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		t.Fatalf("mkdir memory/rules: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "learned.md"), []byte("# Learned Rules\n- Downrank: weekly digest\n"), 0o600); err != nil {
		t.Fatalf("update learned.md: %v", err)
	}

	commitOut, err := env.runWithEnv("", dreamEnv, "memory", "dream", "commit", "--message=memory: cuj67 nightly consolidation", "--verification=full", "--note=clean nightly pass", "--json")
	if err != nil {
		t.Fatalf("hq memory dream commit failed: %v\n%s", err, commitOut)
	}
	var commitResp struct {
		Committed      bool            `json:"committed"`
		CursorAdvanced bool            `json:"cursorAdvanced"`
		DreamRun       *vault.DreamRun `json:"dreamRun"`
	}
	if err := json.Unmarshal([]byte(commitOut), &commitResp); err != nil || !commitResp.CursorAdvanced || commitResp.DreamRun == nil || commitResp.DreamRun.State != "committed" {
		t.Fatalf("unexpected dream commit response: err=%v resp=%+v raw=%s", err, commitResp, commitOut)
	}
	if commitResp.DreamRun.ConsecutiveSkippedVerifications != 0 {
		t.Fatalf("expected ConsecutiveSkippedVerifications=0 after full commit, got %d", commitResp.DreamRun.ConsecutiveSkippedVerifications)
	}
	cur := vault.LoadDreamCursor(env.vaultDir)
	if cur.LastCommittedAt == "" || cur.LastRunConvID != convDream {
		t.Fatalf("expected dream_cursor.json advanced for %s, got %+v", convDream, cur)
	}

	// Final check: 0 OBS-1 & 0 OBS-3 breaches in EvaluatePipelineHealth AND PASS in `hq doctor --json`!
	phFinal := kernel.EvaluatePipelineHealth(env.vaultDir, time.Now().UTC())
	if phFinal.DreamState != "HEALTHY" {
		t.Fatalf("expected DreamState=HEALTHY after CommitDreamRunCAS, got %+v", phFinal)
	}
	for _, b := range phFinal.Breaches {
		if b.ID == "OBS-1" || b.ID == "OBS-3" {
			t.Fatalf("expected 0 OBS-1/OBS-3 breaches after rollout + dream commit, got %+v", b)
		}
	}
	docOut := mustRunV3(t, env, "doctor", "--json")
	var checks []doctor.CheckResult
	if err := json.Unmarshal([]byte(docOut), &checks); err != nil {
		t.Fatalf("decode doctor --json: %v", err)
	}
	for _, c := range checks {
		if strings.Contains(strings.ToLower(c.Name), "pipeline liveness") && c.Status != "PASS" {
			t.Fatalf("expected PASS for Pipeline Liveness in hq doctor --json, got %+v", c)
		}
	}
}

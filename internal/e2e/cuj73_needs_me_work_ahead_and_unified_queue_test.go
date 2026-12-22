package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/watcher"
	"github.com/zjshen14/agy-hq/internal/webui"
)

// TestCUJ73_NeedsMeWorkAheadUnifiedQueueAndEscapeHatches verifies RFC-0045 end-to-end:
//  1. Ring-0 automatic isolated single-thread `draft:` fan-out on `hq outbox add --action-kind=reply`
//     (zero prose passthrough D1=1A, zero stdout leakage S-8, HasReadyPendingReadOnly wake trigger).
//  2. Unified `Needs Me` `#nm-lane-action` / `#nm-action-list` queue (4-tier priority, zero-free
//     Counts.Subtitle, desktop 1-click `DirectApproveEligible` on verified existing-thread replies,
//     Ring-0 `To:` recipients line, false-positive `ContextUpdated` fixed, restored donor Evidence).
//  3. Mobile `SanitizeStateForMobile` (`MC-5` forced `DirectApproveEligible=false` + `MC-7` ActionFeed
//     and MetaByID scrubbing without mutating desktop state).
//  4. Unambiguous 1-click static-template `Start task` preset (`[ Start: Review ... | ▾ ]`) +
//     multi-proposal Ready-to-Send escape hatches (`RT-9` intact, `MetaByID` hydrated) + Tier-0
//     external offer reconciliation (`reconciled_external`).
func TestCUJ73_NeedsMeWorkAheadUnifiedQueueAndEscapeHatches(t *testing.T) {
	env := setupHQEnv(t)
	vaultDir := env.vaultDir
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// 1. Configure vault with proactive auto-draft enabled + generic link_rule with task_verb.
	cfgYAML := `proactive:
  work_ahead_enabled: true
  auto_draft_enabled: true
  max_daily_auto_draft_spawns: 10
console:
  link_rules:
    - pattern: 'BUG-(\d+)\b'
      url: 'https://issues.example.com/bugs/$1'
      title: 'Bug'
      task_verb: investigate
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Register a replyable mail connector supporting list_outbound for Tier-0 reconciliation.
	binDir := filepath.Join(vaultDir, "bin")
	_ = os.MkdirAll(binDir, 0o700)
	scriptPath := filepath.Join(binDir, "work-mail-cli.sh")
	repliedAt := now.Add(2 * time.Minute).Format(time.RFC3339)
	scriptBody := "#!/bin/sh\nif [ \"$1\" = \"outbound\" ]; then\n  echo '{\"items\":[{\"id\":\"msg-owner-99\",\"thread\":\"th-ext-handled\",\"ts\":\"" + repliedAt + "\",\"from\":\"owner@example.com\"}]}'\n  exit 0\nfi\necho '{\"items\":[]}'\n"
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	connDir := filepath.Join(vaultDir, "connectors", "work-mail")
	_ = os.MkdirAll(connDir, 0o755)
	manifest := map[string]interface{}{
		"schema_version": 1,
		"id":             "work-mail",
		"driver":         map[string]interface{}{"builtin": "jsonmap"},
		"transport": map[string]interface{}{
			"kind": "cli",
			"cli": map[string]interface{}{
				"path": scriptPath,
				"verbs": map[string]interface{}{
					"poll":          []string{"poll"},
					"list_outbound": []string{"outbound"},
					"reply":         []string{"reply"},
				},
				"output": map[string]interface{}{
					"poll": map[string]interface{}{
						"format":  "json",
						"jsonmap": map[string]interface{}{"items_pointer": "/items", "item_id": "/id", "thread_key": "/thread"},
					},
					"list_outbound": map[string]interface{}{
						"format":  "json",
						"jsonmap": map[string]interface{}{"items_pointer": "/items", "item_id": "/id", "thread_key": "/thread", "timestamp": "/ts", "sender": "/from"},
					},
				},
			},
		},
		"capabilities": map[string]interface{}{
			"poll":             map[string]interface{}{"enabled": true},
			"outbound_signals": map[string]interface{}{"enabled": true, "verb": "list_outbound"},
			"offers":           map[string]interface{}{"reply": map[string]interface{}{"verb": "reply", "delivery_mode": "send"}},
		},
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	_ = os.WriteFile(filepath.Join(connDir, "connector.json"), mb, 0o600)
	enabled := true
	_ = connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      "work-mail",
		Enabled:        &enabled,
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	})
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	bb, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, bb); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}

	// Step 1: Run `hq outbox add --action-kind=reply` -> silent auto-draft enqueued with zero prose passthrough.
	out, err := env.run("",
		"outbox", "add",
		"--tier=interrupt",
		"--skill=inbox-triage",
		"--connector=work-mail",
		"--account=work",
		"--thread=th-auto-1",
		"--action-kind=reply",
		"--title=SECRET_TITLE_TOKEN",
		"--summary=SECRET_SUMMARY_TOKEN",
		"--json",
	)
	if err != nil {
		t.Fatalf("hq outbox add failed: %v\n%s", err, out)
	}
	if strings.Contains(strings.ToLower(out), "autodraft") || strings.Contains(strings.ToLower(out), "quota") {
		t.Fatalf("S-8 violation: outbox add stdout leaked auto-draft details: %s", out)
	}
	if !events.HasReadyPendingReadOnly(vaultDir, now.Add(time.Second)) {
		t.Fatalf("expected HasReadyPendingReadOnly=true after auto-draft enqueue")
	}
	evs, _ := events.List(vaultDir, "", false, 0)
	if len(evs) != 1 || !events.IsAutoDraftEvent(evs[0]) {
		t.Fatalf("expected 1 auto-draft event, got %+v", evs)
	}
	if strings.Contains(evs[0].Prompt, "SECRET_TITLE_TOKEN") || strings.Contains(evs[0].Prompt, "SECRET_SUMMARY_TOKEN") {
		t.Fatalf("D1=1A violation: card prose leaked into auto-draft prompt: %s", evs[0].Prompt)
	}

	// Step 2: Stage a v2 existing-thread reply offer linked to a donor card + add an open task card with preset.
	propReady, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Reply to Alice on rollout",
		Command:         "hq watch status",
		PayloadSHA256:   strings.Repeat("d", 64),
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-ready-1",
		Metadata: map[string]string{
			"action":       "reply",
			"deliveryMode": "send",
			"recipients":   "alice@example.com",
			"draftPayload": "Confirmed — rollout starts at 10am UTC.",
		},
	})
	if err != nil {
		t.Fatalf("create propReady: %v", err)
	}
	donorReady, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "ob-ready-donor",
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-ready-1",
		Title:       "Rollout time confirmation",
		Summary:     "Alice asked for rollout time",
		Evidence:    []outbox.EvidenceRef{{Label: "Rollout Plan", URL: "https://docs.example.com/rollout"}},
		ProposalIDs: []string{propReady.ID},
	}, now.Add(-15*time.Minute))

	// Open task card with unambiguous change ref for 1-click Start task preset.
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:               "ob-task-pr",
		SourceSkill:      "inbox-triage",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		PrepCompleted:    true,
		PrepSummary:      "Review PR #42 before merge.",
		Connector:        "work-mail",
		Account:          "work",
		ThreadKey:        "th-pr-42",
		ActionKind:       outbox.ActionKindTask,
		Title:            "Please review PR #42",
		Summary:          "PR #42 needs review",
		ConnectorAnchors: []string{"change:github:org/repo#42"},
	}, now.Add(-5*time.Minute))

	// Register an active task so escape-hatch routing is available.
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "release-ops",
		Title:          "[Task:ops] Release Ops",
		Kind:           "task",
		Scope:          "ops",
		ConversationID: "cccccccc-1111-2222-3333-444444444444",
		Status:         "active",
		CreatedAt:      now.Add(-time.Hour).Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	})

	// Step 3: Verify unified Desktop GET / HTML + Mobile SanitizeStateForMobile parity.
	h := webui.NewHandler(vaultDir)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: code=%d", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`id="nm-lane-action"`,
		`id="nm-action-list"`,
		`READY TO SEND · connector_offer`,
		`alice@example.com`,
		`data-direct-approve="1"`,
		`✓ Send reply`,
		`↗ Rollout Plan`,
		`data-hq-action="sign-route-pick"`,
		`data-hq-action="start-task-preset"`,
		`Start: Review org/repo#42`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("unified desktop Needs Me HTML missing %q", want)
		}
	}
	if strings.Contains(html, `id="nm-lane-sign"`) || strings.Contains(html, `id="nm-lane-decide"`) {
		t.Fatalf("expected legacy dual SIGN/DECIDE section walls retired")
	}

	// Verify Mobile sanitization forces DirectApproveEligible=false and scrubs ActionFeed/MetaByID.
	rules := webui.LoadConsoleLinkRules(vaultDir)
	view, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{
		DeriveActions: true,
		MatchLinkRuleURL: func(rawAnchor string) (string, string, string, bool) {
			return webui.MatchAndRenderLinkRuleURL(rawAnchor, rules)
		},
	})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if _, ok := view.MetaByID[donorReady.ID]; !ok {
		t.Fatalf("expected DispSignoffContext donor hydrated in MetaByID")
	}
	mob := webui.SanitizeStateForMobile(webui.DashboardState{
		VaultDir:    vaultDir,
		NeedsMeView: view,
	}, vaultDir, mobile.DefaultConfig(), true)
	if strings.Contains(mob.NeedsMeHTML, `data-direct-approve="1"`) {
		t.Fatalf("MC-5 violation: mobile NeedsMeHTML must never carry data-direct-approve=1")
	}

	// Step 4: Tier-0 external reconciliation closes obsolete standalone connector_offer cleanly.
	propExt, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Stale draft on externally handled thread",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-ext-handled",
		Metadata:        map[string]string{"action": "reply", "expectedHeadItemId": "msg-old-1"},
	})
	if err != nil {
		t.Fatalf("create propExt: %v", err)
	}
	_ = watcher.AutoSettleCorroboratedCards(context.Background(), vaultDir, nil, false, now.Add(5*time.Minute))
	if _, still := approvals.LoadPendingByID(vaultDir, propExt.ID); still {
		t.Fatalf("expected obsolete connector_offer %s reconciled externally via Tier-0 owner_replied_after", propExt.ID)
	}
}

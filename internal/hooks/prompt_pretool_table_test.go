package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
)

// TestPromptCommandsAgainstRealPreToolUse verifies that canonical CLI commands emitted by
// prompts/skills pass or fail-closed cleanly against real HandlePreToolUseWithOutcome across profiles.
func TestPromptCommandsAgainstRealPreToolUse(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	bgConv := "conv-tbl-bgro"
	if _, err := authz.BindBackgroundReadOnlySession(
		context.Background(),
		vaultDir,
		bgConv,
		"tbl-batch",
		[]taint.ScopedTarget{{Connector: "gmail", Account: "work", ThreadKey: "th-1", ItemIDs: []string{"m1"}}},
		[]string{"ob-1"},
		15*time.Minute,
	); err != nil {
		t.Fatal(err)
	}

	bgNarrowConv := "conv-tbl-bgro-narrow"
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: bgNarrowConv,
		Source: "background_read_only",
		Grant: &taint.SessionGrant{
			GrantID:        "bgro-narrow-legacy",
			Profile:        taint.ProfileBackgroundReadOnly,
			ExpiresAt:      now.Add(15 * time.Minute).Format(time.RFC3339),
			AllowedHQVerbs: []string{"watch read", "offer stage"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	qrConv := "conv-tbl-qr"
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: qrConv,
		Source: "quarantined_reader",
		Grant: &taint.SessionGrant{
			Profile:        taint.ProfileQuarantinedReader,
			ExpiresAt:      now.Add(15 * time.Minute).Format(time.RFC3339),
			AllowedHQVerbs: []string{"watch read", "offer stage", "report-problem"},
			ScopedTargets:  []taint.ScopedTarget{{Connector: "gmail", Account: "work", ThreadKey: "th-1"}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	fcConv := "conv-tbl-fc"
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: fcConv,
		Source: "fail_closed:test",
		Grant:  &taint.SessionGrant{Profile: taint.ProfileFailClosed},
	}); err != nil {
		t.Fatal(err)
	}

	fdConv := "conv-tbl-fd"
	if err := kernel.SetFrontDesk(vaultDir, fdConv, ""); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		convID    string
		cmd       string
		wantAllow bool
	}{
		{"bgro_offer_stage_item", bgConv, `hq offer stage --item=ob-1 --summary="Reply" --body="Confirmed"`, true},
		{"bgro_watch_read_outbox_id", bgConv, `hq watch read --outbox-id=ob-1`, true},
		{"bgro_research_list", bgConv, `hq research --list`, true},
		{"bgro_report_problem", bgConv, `hq report-problem "Expected output, got empty"`, true},
		{"bgro_narrow_legacy_report_problem", bgNarrowConv, `hq report-problem "Legacy grant still allows report-problem"`, true},
		{"bgro_outbox_add", bgConv, `hq outbox add --tier=interrupt --skill=inbox-triage --title="T" --summary="S"`, true},
		{"bgro_outbox_settle", bgConv, `hq outbox settle ob-1 --reason=already_replied --evidence="ref"`, true},
		{"bgro_watch_ack", bgConv, `hq watch ack --item=gmail:work:m1 --disposition=fyi --reason="ok"`, true},
		{"bgro_deny_propose", bgConv, `hq propose --type=followup --summary="x" --cmd='hq status'`, false},
		{"bgro_deny_shell_chain", bgConv, `hq watch manifest && hq report-problem "chained"`, false},
		{"qr_offer_stage_item", qrConv, `hq offer stage --item=ob-1 --summary="Reply" --body="Confirmed"`, true},
		{"qr_report_problem", qrConv, `hq report-problem "Missing recipient metadata"`, true},
		{"qr_deny_research", qrConv, `hq research --list`, false},
		{"fc_deny_report_problem", fcConv, `hq report-problem "must stay blocked"`, false},
		{"fd_allow_findings_list", fdConv, `hq findings list --json`, true},
		{"fd_allow_report_problem", fdConv, `hq report-problem "sidecar stale"`, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]interface{}{
				"conversationId": tc.convID,
				"toolCall": map[string]interface{}{
					"name": "run_command",
					"args": map[string]interface{}{"CommandLine": tc.cmd},
				},
			})
			var out bytes.Buffer
			outcome, err := HandlePreToolUseWithOutcome(bytes.NewReader(raw), &out, vaultDir)
			if err != nil {
				t.Fatalf("HandlePreToolUseWithOutcome: %v", err)
			}
			gotAllow := outcome.Decision == "allow" || outcome.Decision == "auto_approve"
			if gotAllow != tc.wantAllow {
				t.Fatalf("cmd=%q decision=%q (wantAllow=%v)\nraw=%s", tc.cmd, outcome.Decision, tc.wantAllow, out.String())
			}
		})
	}
}

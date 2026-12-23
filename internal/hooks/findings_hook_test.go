package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/findings"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPreToolOutcomeRuleIDAndReportProblemAllowlist(t *testing.T) {
	vaultDir := t.TempDir()
	bgConv := "conv-bgro-rp"
	if _, err := authz.BindBackgroundReadOnlySession(
		context.Background(),
		vaultDir,
		bgConv,
		"batch-rp",
		[]taint.ScopedTarget{{Connector: "gmail", Account: "work", ThreadKey: "th-1", ItemIDs: []string{"m1"}}},
		nil,
		15*time.Minute,
	); err != nil {
		t.Fatalf("BindBackgroundReadOnlySession: %v", err)
	}

	// 1. Disallowed command in background_read_only emits rule_id, report-problem hint, and host Finding.
	denyIn, _ := json.Marshal(map[string]interface{}{
		"conversationId": bgConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": "hq status"},
		},
	})
	var denyOut bytes.Buffer
	outcome, err := HandlePreToolUseWithOutcome(bytes.NewReader(denyIn), &denyOut, vaultDir)
	if err != nil {
		t.Fatalf("HandlePreToolUseWithOutcome(deny): %v", err)
	}
	if outcome.Decision != "deny" || outcome.RuleID != "authz_verb_forbidden" || outcome.Profile != string(authz.ProfileBackgroundReadOnly) {
		t.Fatalf("unexpected deny outcome: %+v", outcome)
	}
	if !strings.Contains(denyOut.String(), "hq report-problem") {
		t.Fatalf("expected denial reason to include hq report-problem hint, got: %s", denyOut.String())
	}
	open, err := findings.ListOpen(vaultDir, 10)
	if err != nil || len(open) == 0 {
		t.Fatalf("expected host pretool_deny finding recorded, err=%v open=%+v", err, open)
	}
	if open[0].Category != findings.CategoryPreToolDeny || open[0].RuleID != "authz_verb_forbidden" || open[0].Profile != string(authz.ProfileBackgroundReadOnly) {
		t.Fatalf("unexpected pretool_deny finding: %+v", open[0])
	}

	// 2. `hq report-problem "<expected vs actual>"` MUST be allowed in background_read_only.
	allowIn, _ := json.Marshal(map[string]interface{}{
		"conversationId": bgConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": `hq report-problem "Expected hq status to work, got forbidden"`},
		},
	})
	var allowOut bytes.Buffer
	allowOutcome, err := HandlePreToolUseWithOutcome(bytes.NewReader(allowIn), &allowOut, vaultDir)
	if err != nil {
		t.Fatalf("HandlePreToolUseWithOutcome(allow): %v", err)
	}
	if allowOutcome.Decision != "allow" && allowOutcome.Decision != "auto_approve" {
		t.Fatalf("expected hq report-problem allowed in background_read_only, got %+v (%s)", allowOutcome, allowOut.String())
	}

	// 3. `fail_closed` MUST still deny `hq report-problem` and omit the hint.
	fcConv := "conv-fc-rp"
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: fcConv,
		Source: "fail_closed:test",
		Grant:  &taint.SessionGrant{Profile: taint.ProfileFailClosed},
	}); err != nil {
		t.Fatalf("taint.Mark(fail_closed): %v", err)
	}
	fcIn, _ := json.Marshal(map[string]interface{}{
		"conversationId": fcConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": `hq report-problem "should be denied"`},
		},
	})
	var fcOut bytes.Buffer
	fcOutcome, err := HandlePreToolUseWithOutcome(bytes.NewReader(fcIn), &fcOut, vaultDir)
	if err != nil {
		t.Fatalf("HandlePreToolUseWithOutcome(fail_closed): %v", err)
	}
	if fcOutcome.Decision != "deny" || fcOutcome.Profile != string(authz.ProfileFailClosed) {
		t.Fatalf("expected fail_closed deny, got %+v", fcOutcome)
	}
	if strings.Contains(fcOut.String(), "hq report-problem") {
		t.Fatalf("fail_closed denial must not suggest hq report-problem: %s", fcOut.String())
	}

	// 4. SessionStart injects UnattendedReportProblemCue ONLY in unattended profiles, not fail_closed.
	bgBanner, _ := renderAuthzTaintedSessionBanner(vaultDir, authz.Resolve(vaultDir, bgConv, authz.ResolveHints{}), nil)
	if !strings.Contains(bgBanner, UnattendedReportProblemCue) {
		t.Fatalf("expected UnattendedReportProblemCue in background_read_only banner")
	}
	fcBanner, _ := renderAuthzTaintedSessionBanner(vaultDir, authz.Resolve(vaultDir, fcConv, authz.ResolveHints{}), nil)
	if strings.Contains(fcBanner, UnattendedReportProblemCue) {
		t.Fatalf("fail_closed banner must not contain UnattendedReportProblemCue")
	}
}

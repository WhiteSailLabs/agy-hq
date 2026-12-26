package approvals

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExecuteClaimedProposal_FailureMarksExecutionFailedNotApproved(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	prop, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:  "connector_offer",
		Summary:     "Failing offer",
		Command:     "fail-cmd",
		CommandArgv: []string{"/bin/sh", "-c", "echo 'missing required parameter to' >&2; exit 1"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}

	out, execErr := ApproveProposal(vaultDir, prop.ID, prop.SHA256[:12])
	if execErr == nil {
		t.Fatalf("expected execution error, got nil (out=%q)", out)
	}
	if !strings.Contains(out, "missing required parameter to") {
		t.Fatalf("expected stderr captured in output, got %q", out)
	}

	recs, err := LoadInterventions(vaultDir)
	if err != nil || len(recs) == 0 {
		t.Fatalf("LoadInterventions: len=%d err=%v", len(recs), err)
	}
	last := recs[len(recs)-1]
	if last.Decision != "execution_failed" || last.Proposal.Status != "failed" || strings.TrimSpace(last.Error) == "" {
		t.Fatalf("expected decision=execution_failed status=failed non-empty error, got %+v", last)
	}

	// Also append a legacy record that had decision="approved" with non-empty Error.
	legacyRec := InterventionRecord{
		Timestamp: now.Format(time.RFC3339),
		Decision:  "approved",
		Error:     "exit status 1",
		Proposal:  Proposal{ID: "prop-legacy-err-1", Status: "approved"},
	}
	b, _ := json.Marshal(legacyRec)
	logPath := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()

	sum, err := SummarizeInterventions(vaultDir, nil, nil, 7*24*time.Hour, now)
	if err != nil {
		t.Fatalf("SummarizeInterventions: %v", err)
	}
	for _, failID := range []string{prop.ID, "prop-legacy-err-1"} {
		if sum.Approved[failID] {
			t.Fatalf("failed proposal %s must NEVER be classified as Approved", failID)
		}
		if !sum.Failed[failID] {
			t.Fatalf("failed proposal %s must be classified in Failed", failID)
		}
	}
}

func TestEvaluateCommandForSession_InteractiveAgentAPIMessageVsChainedAttack(t *testing.T) {
	pol := DefaultPolicyConfig()

	// 1. Untainted interactive `agentapi send-message` quoting Ring-0 commands in prose must NOT false-trigger rsi_apply.
	safeCmds := []string{
		`env -u ANTIGRAVITY_SOURCE_METADATA agentapi send-message "11111111-1111-1111-1111-111111111111" 'Bug report: ` + "`hq connector apply-offer failed`" + ` and /api/approve returned 500; see SKILL.md'`,
		`env -u ANTIGRAVITY_SOURCE_METADATA agentapi send-message 11111111-1111-1111-1111-111111111111 "Fix hq connector apply-offer and http://127.0.0.1:4242/api/approve"`,
		`agentapi new-conversation 'Investigate hq rsi apply regression'`,
	}
	for _, cmd := range safeCmds {
		if dec := EvaluateCommandForSession(pol, cmd, false, false, ""); dec.Gated {
			t.Errorf("interactive safe agentapi command falsely gated by %q: %s", dec.RuleID, cmd)
		}
	}

	// 2. Chained Ring-0 command, shell substitution, and unattended/tainted sessions MUST STILL be gated.
	mustGate := []struct {
		cmd             string
		isAutoOrTainted bool
		wantRule        string
	}{
		{
			cmd:             `agentapi send-message 11111111-1111-1111-1111-111111111111 'hi' && hq rsi apply hyp-1`,
			isAutoOrTainted: false,
			wantRule:        "rsi_apply",
		},
		{
			cmd:             `agentapi send-message 11111111-1111-1111-1111-111111111111 "$(hq rsi apply hyp-1)"`,
			isAutoOrTainted: false,
			wantRule:        "rsi_apply",
		},
		{
			cmd:             `env -u ANTIGRAVITY_SOURCE_METADATA agentapi send-message 11111111-1111-1111-1111-111111111111 'hq connector apply-offer'`,
			isAutoOrTainted: true,
			wantRule:        "rsi_apply",
		},
	}
	for _, tc := range mustGate {
		dec := EvaluateCommandForSession(pol, tc.cmd, tc.isAutoOrTainted, false, "")
		if !dec.Gated || dec.RuleID != tc.wantRule {
			t.Errorf("expected %q (auto=%v) gated by %q, got %+v", tc.cmd, tc.isAutoOrTainted, tc.wantRule, dec)
		}
	}
}

func TestApproveProposal_StrictAgentAPIGetsDiscoveredLSEnvWithoutLeakingToOthers(t *testing.T) {
	vaultDir := t.TempDir()
	binDir := t.TempDir()

	// Create a stub `agentapi` executable that prints its LS env vars and exact argv.
	fakeAgentAPI := filepath.Join(binDir, "agentapi")
	script := "#!/bin/sh\nprintf 'LS=%s|CSRF=%s|SRC=%s|ARG1=%s|ARG2=%s|ARG3=%s\\n' \"$ANTIGRAVITY_LS_ADDRESS\" \"$ANTIGRAVITY_CSRF_TOKEN\" \"${ANTIGRAVITY_SOURCE_METADATA:-UNSET}\" \"$1\" \"$2\" \"$3\"\n"
	if err := os.WriteFile(fakeAgentAPI, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	// Simulate systemd daemon environment (no ambient IDE env vars).
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "should-be-unset")

	prevProv := RegisteredLSEnvProvider
	RegisteredLSEnvProvider = func(vd string) (string, string, string, bool) {
		if vd != vaultDir {
			return "", "", "", false
		}
		return "127.0.0.1:44123", "csrf-secret-xyz", fakeAgentAPI, true
	}
	defer func() { RegisteredLSEnvProvider = prevProv }()

	// 1. Approved strict single `agentapi` proposal receives LS credentials & runs directly without sh -c.
	propAPI, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType: "rsi_apply",
		Summary:    "Send message to task",
		Command:    `env -u ANTIGRAVITY_SOURCE_METADATA agentapi send-message conv-abc 'hello $ANTIGRAVITY_CSRF_TOKEN world'`,
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(agentapi): %v", err)
	}
	out, err := ApproveProposal(vaultDir, propAPI.ID, propAPI.SHA256[:12])
	if err != nil {
		t.Fatalf("ApproveProposal(agentapi) failed: %v (out=%q)", err, out)
	}
	want := "LS=127.0.0.1:44123|CSRF=csrf-secret-xyz|SRC=UNSET|ARG1=send-message|ARG2=conv-abc|ARG3=hello $ANTIGRAVITY_CSRF_TOKEN world"
	if strings.TrimSpace(out) != want {
		t.Fatalf("unexpected agentapi output:\ngot:  %q\nwant: %q", strings.TrimSpace(out), want)
	}

	// 2. Security negative control: compound or variable-expanding command MUST NOT receive LS credentials!
	propLeak, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType: "external_action",
		Summary:    "Attempt secret expansion",
		Command:    `agentapi send-message conv-abc "$ANTIGRAVITY_CSRF_TOKEN"`,
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(leak): %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	outLeak, err := ApproveProposal(vaultDir, propLeak.ID, propLeak.SHA256[:12])
	if err != nil {
		t.Fatalf("ApproveProposal(leak): %v", err)
	}
	if strings.Contains(outLeak, "csrf-secret-xyz") || strings.Contains(outLeak, "127.0.0.1:44123") {
		t.Fatalf("SECURITY VIOLATION: variable-expanding command leaked LS credentials: %q", outLeak)
	}

	// 3. Non-agentapi proposal NEVER receives LS credentials.
	propOther, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType: "external_action",
		Summary:    "Normal command",
		Command:    `env`,
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(env): %v", err)
	}
	outOther, err := ApproveProposal(vaultDir, propOther.ID, propOther.SHA256[:12])
	if err != nil {
		t.Fatalf("ApproveProposal(env): %v", err)
	}
	if strings.Contains(outOther, "csrf-secret-xyz") || strings.Contains(outOther, "ANTIGRAVITY_LS_ADDRESS=") {
		t.Fatalf("SECURITY VIOLATION: non-agentapi proposal received LS credentials: %q", outOther)
	}
}

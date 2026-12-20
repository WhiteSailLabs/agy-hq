package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestPhase2COutboxPrepRulesAndDoctorCLI(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "hq")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v (%s)", err, string(out))
	}
	vaultDir := filepath.Join(tmp, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgDir := filepath.Join(tmp, "cfg")
	appData := filepath.Join(tmp, "appdata")
	_ = os.MkdirAll(cfgDir, 0o755)
	_ = os.MkdirAll(appData, 0o755)

	runCLI := func(extraEnv []string, args ...string) (string, error) {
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
			"HQ_ROOT_DIR="+tmp,
			"HQ_CONFIG_DIR="+cfgDir,
			"ANTIGRAVITY_APP_DATA_DIR="+appData,
			"ANTIGRAVITY_SOURCE_METADATA=",
		)
		env = append(env, extraEnv...)
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. Mutual exclusion of --prep-json and --prep-b64.
	if out, err := runCLI(nil, "outbox", "add", "--prep-json={}", "--prep-b64=e30="); err == nil {
		t.Fatalf("expected mutual exclusion error, got: %s", out)
	}

	// 2. Reject --prep-json > 6 KiB.
	big := `{"title":"Big","summary":"` + strings.Repeat("a", 7000) + `"}`
	if out, err := runCLI(nil, "outbox", "add", "--prep-json="+big); err == nil {
		t.Fatalf("expected >6 KiB prep-json rejected, got: %s", out)
	}

	// 3. Reject unknown fields in --prep-json (including corroborated flags).
	if out, err := runCLI(nil, "outbox", "add", `--prep-json={"title":"X","relevanceScore":99}`); err == nil {
		t.Fatalf("expected unknown field relevanceScore rejected, got: %s", out)
	}
	if out, err := runCLI(nil, "outbox", "add", `--prep-json={"title":"X","relevantUntilCorroborated":true}`); err == nil {
		t.Fatalf("expected unknown field relevantUntilCorroborated rejected, got: %s", out)
	}
	if out, err := runCLI(nil, "outbox", "add", `--prep-json={"title":"EventHint","summary":"s","tier":"interrupt","prepCompleted":true,"relevantUntil":"2030-01-01T12:00:00Z"}`, "--json"); err != nil || !strings.Contains(out, `"relevantUntil": "2030-01-01T12:00:00Z"`) || strings.Contains(out, `"relevantUntilCorroborated": true`) {
		t.Fatalf("expected relevantUntil accepted uncorroborated, err=%v out=%s", err, out)
	}
	if out, err := runCLI(nil, "pulse", "mutes", "add", "d9:ws:*", "--for=240h"); err == nil {
		t.Fatalf("expected wildcard mute >7d rejected, got: %s", out)
	}
	if out, err := runCLI(nil, "pulse", "mutes", "add", "d6:proposal:p1", "--for=1h"); err == nil {
		t.Fatalf("expected d6 mute rejected, got: %s", out)
	}

	// 4. Plan-only (prepCompleted: false) downgrades interrupt -> brief_rollup.
	if out, err := runCLI(nil, "outbox", "add", `--prep-json={"title":"PlanOnly","summary":"Later","tier":"interrupt","prepCompleted":false}`); err != nil {
		t.Fatalf("plan-only outbox add failed: %v (%s)", err, out)
	}

	// 5. --prep-b64 stamps canonical ProposalSHA from Ring-0 approvals and writes brief.
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "messaging",
		Summary:     "Send reply to sender@example.com",
		Command:     "echo send",
		CommandArgv: []string{"echo", "send"},
	})
	if err != nil {
		t.Fatal(err)
	}
	payloadObj := map[string]interface{}{
		"title":         "PR Review Ready",
		"summary":       "Drafted response",
		"tier":          "interrupt",
		"incidentKey":   "inc-pr-42",
		"prepCompleted": true,
		"prepSummary":   "Checked CI and diff",
		"bodyMarkdown":  "# Brief\n\nAll green.",
		"proposalIds":   []string{prop.ID},
		"decisions": []map[string]interface{}{
			{
				"id":          "approve",
				"label":       "Send reply",
				"kind":        "approve_proposal",
				"proposalId":  prop.ID,
				"proposalSha": "00000000spoofed",
				"preview":     "spoofed preview",
			},
		},
	}
	rawPayload, _ := json.Marshal(payloadObj)
	b64Payload := base64.StdEncoding.EncodeToString(rawPayload)
	if out, err := runCLI(nil, "outbox", "add", "--prep-b64="+b64Payload); err != nil {
		t.Fatalf("prep-b64 outbox add failed: %v (%s)", err, out)
	}

	// 6. --update-existing bumps revision in place on matching incidentKey.
	updatePayload := `{"title":"PR Review Ready v2","summary":"Updated draft","tier":"interrupt","incidentKey":"inc-pr-42","prepCompleted":true,"updateSummary":"New comment"}`
	if out, err := runCLI(nil, "outbox", "add", "--update-existing", "--prep-json="+updatePayload); err != nil {
		t.Fatalf("update-existing outbox add failed: %v (%s)", err, out)
	}

	items, err := outbox.List(vaultDir, "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var foundPlan, foundPR *outbox.OutboxItem
	for i := range items {
		switch items[i].Title {
		case "PlanOnly":
			foundPlan = &items[i]
		case "PR Review Ready v2":
			foundPR = &items[i]
		}
	}
	if foundPlan == nil || foundPlan.Tier != outbox.TierBriefRollup || foundPlan.DowngradedBy != "plan_only_no_prep" {
		t.Fatalf("expected PlanOnly downgraded to brief_rollup, got %+v", foundPlan)
	}
	if foundPR == nil || foundPR.Revision != 2 || len(foundPR.Updates) != 1 || foundPR.BriefRelPath == "" {
		t.Fatalf("expected updated PR item rev=2 with brief, got %+v", foundPR)
	}
	if len(foundPR.Decisions) != 1 || foundPR.Decisions[0].ProposalSHA != prop.SHA256 || foundPR.Decisions[0].Preview == "spoofed preview" {
		t.Fatalf("expected canonical Ring-0 proposal SHA and preview, got %+v", foundPR.Decisions)
	}

	// 7. `hq rules add|show|remove` and `set-learned` trust enforcement.
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=conv-clean-rules"}, "rules", "add", "--focus=release blockers"); err != nil {
		t.Fatalf("rules add failed: %v (%s)", err, out)
	}
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=conv-clean-rules"}, "rules", "show"); err != nil || !strings.Contains(out, "release blockers") {
		t.Fatalf("rules show missing added rule: err=%v out=%q", err, out)
	}
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=conv-clean-rules"}, "rules", "remove", "--match=release"); err != nil || !strings.Contains(out, "Removed 1") {
		t.Fatalf("rules remove failed: err=%v out=%q", err, out)
	}
	// Tainted caller rejected from `rules add`.
	if err := taint.MarkSession(vaultDir, "conv-tainted-rules", "gmail:work"); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=conv-tainted-rules"}, "rules", "add", "--avoid=security"); err == nil {
		t.Fatalf("expected tainted rules add blocked, got: %s", out)
	}
	// Non-sleep-consolidate rejected from `rules set-learned`.
	learnedB64 := base64.StdEncoding.EncodeToString([]byte("Suppress: newsletter\n"))
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=conv-clean-rules"}, "rules", "set-learned", "--body-b64="+learnedB64); err == nil {
		t.Fatalf("expected non-sleep-consolidate rules set-learned blocked, got: %s", out)
	}
	// Registered [Auto] sleep-consolidate succeeds for valid tighten-only rules, rejects `Promote:`.
	sleepConv := "conv-sleep-cli"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-sleep-consolidate",
		Title:          "[Auto] sleep-consolidate",
		Kind:           "auto",
		ConversationID: sleepConv,
		Status:         "active",
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=" + sleepConv}, "rules", "set-learned", "--body-b64="+learnedB64); err != nil {
		t.Fatalf("expected sleep-consolidate rules set-learned allowed: %v (%s)", err, out)
	}
	badLearnedB64 := base64.StdEncoding.EncodeToString([]byte("Promote: everything\n"))
	if out, err := runCLI([]string{"ANTIGRAVITY_CONVERSATION_ID=" + sleepConv}, "rules", "set-learned", "--body-b64="+badLearnedB64); err == nil {
		t.Fatalf("expected Promote rule rejected in set-learned, got: %s", out)
	}

	// 8. `hq doctor --json` includes Internal Zero-Tool Prompt Isolation (RSI Outcome Grader) == PASS.
	docOut, _ := runCLI(nil, "doctor", "--json")
	startIdx := strings.Index(docOut, "[")
	endIdx := strings.LastIndex(docOut, "]")
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("expected JSON array from hq doctor --json, got: %s", docOut)
	}
	var checks []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal([]byte(docOut[startIdx:endIdx+1]), &checks); err != nil {
		t.Fatalf("unmarshal doctor --json: %v (%s)", err, docOut)
	}
	const wantCheck = "Internal Zero-Tool Prompt Isolation (RSI Outcome Grader)"
	matched := false
	for _, c := range checks {
		if c.Name == wantCheck {
			matched = true
			if c.Status != "PASS" {
				t.Fatalf("expected %s PASS, got %s (%s)", wantCheck, c.Status, c.Detail)
			}
		}
	}
	if !matched {
		t.Fatalf("%s check not found in doctor output: %s", wantCheck, docOut)
	}
}

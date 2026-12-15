package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func TestMorningBriefActiveLeaseBlocksDirectQuarantinedRead(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now()
	if _, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Scope:       "general",
		Tier:        outbox.TierBriefRollup,
		Title:       "Overnight summary",
		Summary:     "Routine item",
	}, now); err != nil {
		t.Fatalf("outbox.Add: %v", err)
	}
	if _, _, _, err := outbox.LeaseBriefItems(vaultDir, "conv-brief-synth", 20*time.Minute, now); err != nil {
		t.Fatalf("LeaseBriefItems: %v", err)
	}

	// 1. Brief synthesizer holding active lease MUST be denied `hq watch read` so it stays untainted.
	var outDeny bytes.Buffer
	payloadSynth := `{"conversationId":"conv-brief-synth","toolCall":{"name":"run_command","args":{"CommandLine":"hq watch read --connector=gmail --account=primary --thread=t-1"}}}`
	if err := HandlePreToolUse(strings.NewReader(payloadSynth), &outDeny, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUse(synth): %v", err)
	}
	var respDeny struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(outDeny.Bytes(), &respDeny); err != nil {
		t.Fatalf("unmarshal synth response: %v (%s)", err, outDeny.String())
	}
	if respDeny.Decision != "deny" || !strings.Contains(respDeny.Reason, "Morning Brief taint boundary") {
		t.Fatalf("expected Morning Brief taint boundary denial for brief lease holder, got %+v", respDeny)
	}

	// 2. Separate child reader subagent (not holding brief lease) IS allowed to run `hq watch read`.
	var outAllow bytes.Buffer
	payloadChild := `{"conversationId":"conv-brief-reader","toolCall":{"name":"run_command","args":{"CommandLine":"hq watch read --connector=gmail --account=primary --thread=t-1"}}}`
	if err := HandlePreToolUse(strings.NewReader(payloadChild), &outAllow, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUse(child): %v", err)
	}
	var respAllow struct {
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(outAllow.Bytes(), &respAllow); err != nil {
		t.Fatalf("unmarshal child response: %v (%s)", err, outAllow.String())
	}
	if respAllow.Decision != "allow" {
		t.Fatalf("expected isolated child subagent to be allowed, got %+v", respAllow)
	}
}

func TestNativeInvokeSubagentDownwardTierClamp(t *testing.T) {
	vaultDir := t.TempDir()
	dayDir := filepath.Join(vaultDir, "memory", "journal", time.Now().Format("2006-01-02"))
	if err := os.MkdirAll(dayDir, 0o755); err != nil {
		t.Fatalf("mkdir journal dir: %v", err)
	}
	writeParentModel := func(convID, model string) {
		rec := vault.JournalRecord{
			Timestamp:      time.Now().Format(time.RFC3339),
			ConversationID: convID,
			ModelName:      model,
		}
		b, _ := json.Marshal(rec)
		if err := os.WriteFile(filepath.Join(dayDir, convID+"-1.json"), b, 0o600); err != nil {
			t.Fatalf("write journal: %v", err)
		}
	}
	writeParentModel("conv-deep-parent", "gemini-4-carbon-high")
	writeParentModel("conv-quick-parent", "gemini-4-hydrogen-low")

	// 1. Deep parent + [quick] role + Model="inherit" -> clamped downward to flash_lite
	var out1 bytes.Buffer
	p1 := `{"conversationId":"conv-deep-parent","toolCall":{"name":"invoke_subagent","args":{"Role":"[quick] social: Reply Reader","Model":"inherit","Prompt":"Read replies"}}}`
	if err := HandlePreToolUse(strings.NewReader(p1), &out1, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUse(quick): %v", err)
	}
	var r1 struct {
		Decision  string                 `json:"decision"`
		Overwrite map[string]interface{} `json:"overwrite"`
	}
	if err := json.Unmarshal(out1.Bytes(), &r1); err != nil {
		t.Fatalf("unmarshal r1: %v", err)
	}
	if r1.Decision != "allow" || r1.Overwrite["Model"] != "flash_lite" {
		t.Fatalf("expected downward clamp to flash_lite, got %+v", r1)
	}

	// 2. Deep parent + [routine] role + unset Model -> clamped downward to flash
	var out2 bytes.Buffer
	p2 := `{"conversationId":"conv-deep-parent","toolCall":{"name":"invoke_subagent","args":{"Role":"[routine] brief: Morning Synthesizer","Prompt":"Build brief"}}}`
	if err := HandlePreToolUse(strings.NewReader(p2), &out2, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUse(routine): %v", err)
	}
	var r2 struct {
		Decision  string                 `json:"decision"`
		Overwrite map[string]interface{} `json:"overwrite"`
	}
	if err := json.Unmarshal(out2.Bytes(), &r2); err != nil {
		t.Fatalf("unmarshal r2: %v", err)
	}
	if r2.Decision != "allow" || r2.Overwrite["Model"] != "flash" {
		t.Fatalf("expected downward clamp to flash, got %+v", r2)
	}

	// 3. Explicit Model="pro" or [deep] tag on a quick parent MUST NOT overwrite (never upgrade).
	var out3 bytes.Buffer
	p3 := `{"conversationId":"conv-quick-parent","toolCall":{"name":"invoke_subagent","args":{"Role":"[deep] rfc: Auditor","Model":"inherit","Prompt":"Audit"}}}`
	if err := HandlePreToolUse(strings.NewReader(p3), &out3, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUse(no-upgrade): %v", err)
	}
	var r3 struct {
		Decision  string                 `json:"decision"`
		Overwrite map[string]interface{} `json:"overwrite"`
	}
	if err := json.Unmarshal(out3.Bytes(), &r3); err != nil {
		t.Fatalf("unmarshal r3: %v", err)
	}
	if r3.Decision != "allow" || len(r3.Overwrite) != 0 {
		t.Fatalf("expected no upward overwrite for [deep] on quick parent, got %+v", r3)
	}
}

func TestStrictArgvLiteralDollarAndInjectionRejection(t *testing.T) {
	// Allowed literal dollar amounts & escaped \$
	good := []struct {
		cmd  string
		want string
	}{
		{`hq outbox add --title="$25 bonus promo" --summary="Save $1,234.56 today"`, `Save $1,234.56 today`},
		{`hq outbox add --title="Escaped \$100" --summary="Costs $ 10 or $"`, `Costs $ 10 or $`},
	}
	for _, tc := range good {
		argv, err := strictArgv(tc.cmd)
		if err != nil {
			t.Fatalf("expected strictArgv to accept literal dollar command %q, got error: %v", tc.cmd, err)
		}
		if !strings.Contains(strings.Join(argv, " "), tc.want) {
			t.Fatalf("expected parsed argv to retain %q, got %v", tc.want, argv)
		}
	}

	// Rejected command/variable/special-parameter expansions inside double quotes
	bad := []string{
		`hq outbox add --title="$(id)"`,
		`hq outbox add --title="${HOME}"`,
		`hq outbox add --title="$HOME"`,
		`hq outbox add --title="$_var"`,
		`hq outbox add --title="$$"`,
		`hq outbox add --title="$?"`,
		`hq outbox add --title="$!"`,
		"hq outbox add --title=\"`id`\"",
	}
	for _, cmd := range bad {
		if argv, err := strictArgv(cmd); err == nil {
			t.Fatalf("expected strictArgv to reject expansion %q, got argv=%v", cmd, argv)
		}
	}

	// End-to-end tainted PreToolUse rewrite: "$25 bonus" MUST be rewritten with POSIX single quotes
	vaultDir := t.TempDir()
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    "conv-tainted-dollar",
		Source:    "watch_read",
		Connector: "gmail",
		Account:   "primary",
		ItemKeys:  []string{"thread-1"},
		TaintedAt: time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("taint.Mark: %v", err)
	}
	var out bytes.Buffer
	payload := `{"conversationId":"conv-tainted-dollar","toolCall":{"name":"run_command","args":{"CommandLine":"hq outbox add --tier=silent_ledger --title=\"Promo $25 bonus\" --summary=\"Offer $100 off\""}}}`
	if err := HandlePreToolUse(strings.NewReader(payload), &out, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUse(tainted dollar): %v", err)
	}
	var resp struct {
		Decision  string                 `json:"decision"`
		Overwrite map[string]interface{} `json:"overwrite"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal tainted resp: %v (%s)", err, out.String())
	}
	if resp.Decision != "allow" && resp.Decision != "auto_approve" {
		t.Fatalf("expected tainted literal-dollar command allowed with overwrite, got %+v", resp)
	}
	rewritten, _ := resp.Overwrite["CommandLine"].(string)
	if !strings.Contains(rewritten, "'--title=Promo $25 bonus'") || !strings.Contains(rewritten, "'--summary=Offer $100 off'") {
		t.Fatalf("expected POSIX single-quoted CommandLine overwrite preventing bash $2 expansion, got %q", rewritten)
	}
}

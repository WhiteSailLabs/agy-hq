package hooks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseTranscriptTurnMetrics_ExtractsInvokedSkills(t *testing.T) {
	txPath := filepath.Join(t.TempDir(), "tx-skills.jsonl")
	lines := []string{
		`{"step_index":0,"type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"hq dispatch resolve --skill=old-turn-skill"}}]}`,
		`{"step_index":1,"type":"USER_INPUT","content":"Run morning brief and check sleep-consolidate"}`,
		`{"step_index":2,"type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"run_command","args":{"CommandLine":"hq dispatch resolve --skill=morning-brief --json"}},{"name":"read_file","args":{"Path":"/workspace/.agents/plugins/agy-hq/skills/sleep-consolidate/SKILL.md"}}]}`,
	}
	if err := os.WriteFile(txPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// stepStartIdx=1 should capture ONLY current-turn skills (morning-brief, sleep-consolidate), not old-turn-skill.
	tm, _ := parseTranscriptTurnMetrics(txPath, 1)
	want := []string{"morning-brief", "sleep-consolidate"}
	if !slices.Equal(tm.InvokedSkills, want) {
		t.Fatalf("expected InvokedSkills=%v, got %v", want, tm.InvokedSkills)
	}
}

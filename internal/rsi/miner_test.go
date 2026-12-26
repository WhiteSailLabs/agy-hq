package rsi

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/transcript"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func TestCleanExitLoops(t *testing.T) {
	poll := transcript.Step{Type: "RUN_COMMAND", ToolName: "run_command", CmdLine: "hq status", Content: "pending\nCommand exited with code 0."}
	plan := transcript.Step{Type: "PLANNER_RESPONSE", ToolName: "run_command", CmdLine: poll.CmdLine, ToolCalls: []transcript.ToolCall{{Name: poll.ToolName, CmdLine: poll.CmdLine}}}
	check := func(t *testing.T, steps []transcript.Step, want int) {
		t.Helper()
		observed := map[string]bool{}
		var events []int
		mineTranscriptSteps(vault.JournalRecord{}, steps, false, "", "general", nil, false,
			func(cat FrictionCategory, fault AttributionFaultLayer, skill, tool, sig, excerpt, recovery, origin string, wasted int, conv, parent, model, ts string, tainted bool) {
				if cat != FrictionWorkflowBloat {
					return
				}
				events = append(events, wasted)
				if !observed[computeFingerprint(cat, skill, tool, sig)] {
					t.Error("loop fingerprint was not recorded")
				}
			}, observed)
		if (want == 0 && len(events) != 0) || (want > 0 && (len(events) != 1 || events[0] != want)) {
			t.Fatalf("wasted steps per event = %v, want %d total in at most one event", events, want)
		}
	}
	check(t, []transcript.Step{plan, poll, plan, poll, plan, poll, plan, poll}, 3)
	var long []transcript.Step
	for range 12 {
		long = append(long, plan, poll)
	}
	check(t, long, 11)
	check(t, []transcript.Step{poll, poll, plan, plan, plan, plan, plan, plan, poll}, 2)
	check(t, []transcript.Step{poll, poll}, 0)
	check(t, []transcript.Step{poll, poll, {ToolName: "edit_file", TargetPath: "main.go"}, poll, poll}, 0)
	for name, change := range map[string]func(*transcript.Step){
		"target":  func(s *transcript.Step) { s.TargetPath = "other.go" },
		"output":  func(s *transcript.Step) { s.Content = "ready\nCommand exited with code 0" },
		"user":    func(s *transcript.Step) { s.Type = "USER_INPUT" },
		"no exit": func(s *transcript.Step) { s.Content = "pending" },
	} {
		t.Run(name, func(t *testing.T) {
			other := poll
			change(&other)
			check(t, []transcript.Step{poll, poll, other, poll, poll}, 0)
			if name == "no exit" {
				check(t, []transcript.Step{other, other, other}, 0)
			}
		})
	}
}

func TestInterleavedLoops(t *testing.T) {
	poll := transcript.Step{ToolName: "run_command", CmdLine: "hq status", Content: "pending\nCommand exited with code 0."}
	sleep := poll
	sleep.CmdLine = "sleep 10"
	var steps []transcript.Step
	for _, duration := range []string{"1", "2", "3", "4"} {
		steps = append(steps, transcript.Step{Type: "PLANNER_RESPONSE", ToolCalls: []transcript.ToolCall{{Name: poll.ToolName, CmdLine: poll.CmdLine}}}, transcript.Step{ToolName: "update_focus"})
		s := poll
		s.Content = "Duration: " + duration + "s\nCreated At: 2026-12-01T00:00:0" + duration + "Z\n" + s.Content
		steps = append(steps, s, sleep)
	}
	check := func(steps []transcript.Step, want map[string]int) {
		t.Helper()
		seen := map[string]int{}
		forEachCleanExitLoop(steps, 8, 3, func(s transcript.Step, pattern string, wasted int) {
			if seen[pattern] != 0 {
				t.Errorf("duplicate event for %s", pattern)
			}
			seen[pattern] = wasted
		})
		if len(seen) != len(want) {
			t.Fatalf("got %v, want %v", seen, want)
		}
		for key, value := range want {
			if seen[key] != value {
				t.Errorf("got %v, want %v", seen, want)
			}
		}
	}
	check(steps, map[string]int{"hq status": 3})
	other := poll
	other.CmdLine = "check-b"
	check([]transcript.Step{poll, other, poll, other, poll, other}, map[string]int{"hq status": 2, "check-b": 2})
	check([]transcript.Step{poll, poll, sleep, sleep, sleep, sleep, sleep, sleep, poll}, nil)
	for _, tool := range []string{"read_file", "grep_search", "find_by_name"} {
		a := transcript.Step{ToolName: tool, TargetPath: "a.go", Status: "DONE"}
		b := a
		b.TargetPath = "b.go"
		check([]transcript.Step{a, sleep, a, sleep, a}, map[string]int{"a.go": 2})
		check([]transcript.Step{a, b, a, b, a}, map[string]int{"a.go": 2})
		check([]transcript.Step{a, a, {ToolName: "write_file", TargetPath: "a.go"}, a, a}, nil)
	}
}

func TestParsedPolls(t *testing.T) {
	type call struct{ tool, args, output string }
	cmd := func(line, out string) call {
		return call{"run_command", fmt.Sprintf(`{"CommandLine":%q}`, line), out + "\nCommand exited with code 0."}
	}
	repeat := func(c call) []call { return []call{c, c, c} }
	check := func(name string, calls []call, want int) {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			for i, c := range calls {
				fmt.Fprintf(&b, `{"step_index":%d,"type":"PLANNER_RESPONSE","tool_calls":[{"name":%q,"args":%s}]}`+"\n", 2*i, c.tool, c.args)
				out, _ := json.Marshal(fmt.Sprintf("Duration: %ds\nCreated At: 2026-12-01T00:00:0%dZ\n%s", i, i, c.output))
				fmt.Fprintf(&b, `{"step_index":%d,"type":"TOOL_RESULT","status":"DONE","content":%s}`+"\n", 2*i+1, out)
			}
			path := t.TempDir() + "/transcript_full.jsonl"
			if err := os.WriteFile(path, []byte(b.String()), 0600); err != nil {
				t.Fatal(err)
			}
			steps, _, err := transcript.ParseSteps(path, 0)
			if err != nil || len(steps) != 2*len(calls) {
				t.Fatal(err, len(steps))
			}
			got := 0
			forEachCleanExitLoop(steps, 8, 3, func(_ transcript.Step, sig string, n int) {
				if strings.Contains(sig, "sample-value") || strings.Contains(sig, "username") {
					t.Error("unsafe pattern")
				}
				got += n
			})
			if got != want {
				t.Fatalf("got %d wasted, want %d", got, want)
			}
		})
	}
	var pages, queries, ids, task []call
	for i := 1; i <= 3; i++ {
		pages = append(pages, call{"read_file", fmt.Sprintf(`{"Path":"f","StartLine":%d,"EndLine":%d}`, 800*i-799, 800*i), ""})
		queries = append(queries, call{"grep_search", fmt.Sprintf(`{"SearchPath":"src","Query":"word%d"}`, i), ""})
		ids = append(ids, cmd(fmt.Sprintf("hq memory verify-transcript 00000000-1234-4567-8901-%012d", i), "ok"))
		task = append(task, call{"manage_task", fmt.Sprintf(`{"Action":"status","Id":"1","toolSummary":"check %d"}`, i), "running"})
	}
	check("unchanged tests", repeat(cmd("go test ./...", "ok")), 2)
	wait := call{"run_command", `{"CommandLine":"sleep 30"}`, "Background task"}
	check("background", []call{cmd("hq status", "pending"), wait, cmd("hq status", "pending"), wait, cmd("hq status", "pending")}, 2)
	check("pages", pages, 0)
	check("queries", queries, 0)
	check("ids", ids, 0)
	check("task", task, 2)
	poll := cmd("sleep 30 && gh pr checks 55", "build\tpending")
	check("compound", append(repeat(poll), cmd("gh pr checks 55; sleep 1", "build\tpending")), 3)
	check("tabular", append(repeat(poll), cmd("gh pr checks 55", "build\tpass")), 0)
	check("json", append(repeat(cmd("gh run view", `{"status":"in_progress"}`)), cmd("gh run view", `{"status":"completed"}`)), 0)
	check("redaction", repeat(cmd("client --token sample-value /Users/username/file", "ok")), 2)
	check("segments", append(append(repeat(poll), call{"edit_file", "{}", ""}), repeat(poll)...), 4)
}

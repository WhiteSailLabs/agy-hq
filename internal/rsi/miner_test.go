package rsi

import (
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
		"target":      func(s *transcript.Step) { s.TargetPath = "other.go" },
		"output":      func(s *transcript.Step) { s.Content = "ready\nCommand exited with code 0" },
		"user":        func(s *transcript.Step) { s.Type = "USER_INPUT" },
		"no exit":     func(s *transcript.Step) { s.Content = "pending" },
		"development": func(s *transcript.Step) { s.CmdLine = "go test ./..." },
	} {
		t.Run(name, func(t *testing.T) {
			other := poll
			change(&other)
			check(t, []transcript.Step{poll, poll, other, poll, poll}, 0)
			if name == "development" || name == "no exit" {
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
		check([]transcript.Step{a, a, b, a, a}, nil)
		check([]transcript.Step{a, a, {ToolName: "write_file", TargetPath: "a.go"}, a, a}, nil)
	}
}

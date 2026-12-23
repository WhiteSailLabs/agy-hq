package rsi

import (
	"testing"

	"github.com/zjshen14/agy-hq/internal/transcript"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func TestCleanExitLoops(t *testing.T) {
	poll := transcript.Step{Type: "RUN_COMMAND", ToolName: "run_command", CmdLine: "hq status", Content: "pending\nCommand exited with code 0."}
	plan := transcript.Step{Type: "PLANNER_RESPONSE", ToolName: "run_command", CmdLine: poll.CmdLine}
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
	check(t, []transcript.Step{poll, poll, plan, plan, plan, plan, plan, plan, poll}, 0)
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

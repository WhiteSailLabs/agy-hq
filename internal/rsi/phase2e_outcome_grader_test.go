package rsi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
)

func appendInterventionLine(t *testing.T, vaultDir string, rec approvals.InterventionRecord) {
	t.Helper()
	p := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
}

func TestPhase2EOutcomeGraderArtifactsAndLearnedRules(t *testing.T) {
	vaultDir := t.TempDir()
	// Evaluate filters against the current time, so keep the fixture inside its seven-day window.
	now := time.Now().UTC().Truncate(time.Second)

	// 0 ungraded closed briefs -> skipped with 0 LLM calls.
	gateCalls := 0
	repEmpty, err := GradeClosedBriefs(context.Background(), vaultDir, GradeOptions{
		GateFn: func(context.Context, string) (string, error) {
			gateCalls++
			return "", nil
		},
	}, now)
	if err != nil || !repEmpty.Skipped || gateCalls != 0 {
		t.Fatalf("expected skipped with 0 gate calls, got %+v calls=%d err=%v", repEmpty, gateCalls, err)
	}

	// Seed interventions.jsonl across all 4 buckets (plus expired -> restaged -> superseded).
	ts := now.Add(-2 * time.Hour).Format(time.RFC3339)
	appendInterventionLine(t, vaultDir, approvals.InterventionRecord{Timestamp: ts, Decision: "approved", Proposal: approvals.Proposal{ID: "p-ok"}})
	appendInterventionLine(t, vaultDir, approvals.InterventionRecord{Timestamp: ts, Decision: "rejected", Proposal: approvals.Proposal{ID: "p-rej"}})
	appendInterventionLine(t, vaultDir, approvals.InterventionRecord{Timestamp: ts, Decision: "expired", Proposal: approvals.Proposal{ID: "p-exp"}})
	appendInterventionLine(t, vaultDir, approvals.InterventionRecord{Timestamp: ts, Decision: "expired", Proposal: approvals.Proposal{ID: "p-sup"}})
	appendInterventionLine(t, vaultDir, approvals.InterventionRecord{Timestamp: now.Add(-time.Hour).Format(time.RFC3339), Decision: "restaged", Proposal: approvals.Proposal{ID: "p-sup"}})

	art := VerifyProposalArtifacts(vaultDir, 24*time.Hour, now)
	if art.Total != 4 || art.ApprovedAndExecuted != 1 || art.Rejected != 1 || art.ExpiredUnused != 1 || art.Superseded != 1 {
		t.Fatalf("unexpected artifact stats: %+v", art)
	}

	// Add 12 closed briefs (verify <= 10 cap) + 1 tainted brief (verify title redacted in prompt).
	addClosed := func(id, skill, scope, status, title, reason string, tainted bool, propIDs []string, offset time.Duration) {
		it, _, aErr := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID:            id,
			SourceSkill:   skill,
			Scope:         scope,
			Tier:          outbox.TierInterrupt,
			Tainted:       tainted,
			Title:         title,
			Summary:       "summary",
			PrepCompleted: true,
			ProposalIDs:   propIDs,
		}, outbox.AddOptions{}, now.Add(offset))
		if aErr != nil {
			t.Fatal(aErr)
		}
		if _, rErr := outbox.RecordDecisionOutcome(vaultDir, it.ID, status, "", "", reason, "done", now.Add(offset+time.Minute)); rErr != nil {
			t.Fatal(rErr)
		}
	}
	for i := 0; i < 8; i++ {
		addClosed(fmt.Sprintf("b-old-%d", i), "pulse", "general", outbox.StatusActedHandled, "Old", "", false, nil, -time.Duration(20-i)*time.Hour)
	}
	addClosed("b-win", "inbox-triage", "work", outbox.StatusActedHandled, "SECRET_TAINTED_TITLE", "SECRET_TAINTED_REASON", true, []string{"p-ok"}, -3*time.Hour)
	addClosed("b-fp-1", "noisy-skill", "digest", outbox.StatusDismissed, "Digest 1", "not_useful", false, nil, -2*time.Hour)
	addClosed("b-fp-2", "noisy-skill", "digest", outbox.StatusDismissed, "Digest 2", "not_useful", false, nil, -90*time.Minute)
	addClosed("b-fp-3", "noisy-skill", "digest", outbox.StatusDismissed, "Digest 3", "not_useful", false, []string{"p-rej"}, -30*time.Minute)

	batch := CollectUngradedClosedBriefs(vaultDir, 0)
	if len(batch) != DefaultMaxGradedBriefsPerNight {
		t.Fatalf("expected batch capped at %d, got %d", DefaultMaxGradedBriefsPerNight, len(batch))
	}

	var seenPrompt string
	rep, err := GradeClosedBriefs(context.Background(), vaultDir, GradeOptions{
		ApplyLearnedRules: true,
		GateFn: func(_ context.Context, prompt string) (string, error) {
			gateCalls++
			seenPrompt = prompt
			// Return LLM grade for b-win, bogus enum for b-fp-1 (must drop & fall back), omit others.
			return `{"grades":[
				{"id":"b-win","outcomeGrade":"high_value_completed","failureStage":"none"},
				{"id":"b-fp-1","outcomeGrade":"not_a_real_grade","failureStage":"mining"}
			]}`, nil
		},
	}, now)
	if err != nil {
		t.Fatalf("GradeClosedBriefs: %v", err)
	}
	if gateCalls != 1 || !rep.UsedLLM || rep.GradedCount != DefaultMaxGradedBriefsPerNight {
		t.Fatalf("unexpected grade report: calls=%d rep=%+v", gateCalls, rep)
	}
	if strings.Contains(seenPrompt, "SECRET_TAINTED_TITLE") || strings.Contains(seenPrompt, "SECRET_TAINTED_REASON") {
		t.Fatalf("S-3/PR-1 leak: tainted prose appeared in grader prompt:\n%s", seenPrompt)
	}

	gotWin, _ := outbox.GetByID(vaultDir, "b-win")
	if gotWin.OutcomeGrade != OutcomeHighValueCompleted || gotWin.FailureStage != FailureStageNone {
		t.Fatalf("unexpected b-win grade: %+v", gotWin)
	}
	gotFP1, _ := outbox.GetByID(vaultDir, "b-fp-1")
	if gotFP1.OutcomeGrade != OutcomeFalsePositiveOrStale || gotFP1.FailureStage != FailureStageMining {
		t.Fatalf("expected deterministic fallback for b-fp-1, got %+v", gotFP1)
	}
	gotFP3, _ := outbox.GetByID(vaultDir, "b-fp-3")
	if gotFP3.OutcomeGrade != OutcomeUserCorrectedRejected || gotFP3.FailureStage != FailureStageWorkAhead {
		t.Fatalf("expected rejected-artifact grade for b-fp-3, got %+v", gotFP3)
	}

	// 3 false-positive/rejected outcomes on noisy-skill:digest with 0 wins -> Suppress: rule in learned.md.
	if !rep.AppliedLearnedRule {
		t.Fatalf("expected AppliedLearnedRule=true, suggested=%v", rep.SuggestedRules)
	}
	learned := proactive.LoadLearnedRules(vaultDir)
	if !strings.Contains(learned, "Suppress: noisy-skill:digest") {
		t.Fatalf("expected Suppress rule for noisy-skill:digest in learned.md, got %q", learned)
	}

	// `Evaluate` exposes graded outcomes and artifact counts.
	evRep, err := Evaluate(vaultDir, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if evRep.Outcomes.GradedCount != DefaultMaxGradedBriefsPerNight || evRep.Outcomes.Artifacts.ApprovedAndExecuted != 1 {
		t.Fatalf("unexpected Evaluate.Outcomes: %+v", evRep.Outcomes)
	}
}

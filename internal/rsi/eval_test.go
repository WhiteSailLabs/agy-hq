package rsi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/taint"
)

func seedEvalConversation(t *testing.T, vaultDir, brainDir, dateDir, ts, convID string, grossTokens int64, turns int) {
	t.Helper()
	if grossTokens > 0 {
		trDir := filepath.Join(brainDir, convID, ".system_generated", "logs")
		if err := os.MkdirAll(trDir, 0o700); err != nil {
			t.Fatalf("mkdir transcript dir: %v", err)
		}
		line := fmt.Sprintf(
			`{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":%q,"content":"run task"}`+"\n"+
				`{"step_index":1,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":%q,"input_tokens":%d,"output_tokens":0,"content":"done"}`+"\n",
			ts, ts, grossTokens,
		)
		if err := os.WriteFile(filepath.Join(trDir, "transcript.jsonl"), []byte(line), 0o600); err != nil {
			t.Fatalf("write transcript: %v", err)
		}
	}
	jDir := filepath.Join(vaultDir, "memory", "journal", dateDir)
	if err := os.MkdirAll(jDir, 0o755); err != nil {
		t.Fatalf("mkdir journal dir: %v", err)
	}
	for i := 1; i <= turns; i++ {
		rec, _ := json.Marshal(map[string]any{
			"timestamp":      ts,
			"conversationId": convID,
			"executionNum":   i,
			"userPrompt":     "check status",
		})
		name := fmt.Sprintf("%s-%d.json", convID, i)
		if err := os.WriteFile(filepath.Join(jDir, name), rec, 0o644); err != nil {
			t.Fatalf("write journal: %v", err)
		}
	}
}

func TestEvaluateRunawaySessionTailSpend(t *testing.T) {
	vaultDir := t.TempDir()
	brainDir := filepath.Join(t.TempDir(), "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	now := time.Now().UTC()
	dateDir := now.Format("2006-01-02")
	ts := now.Format(time.RFC3339)

	var heldIDs, selIDs []string
	for i := 0; len(heldIDs) < 20 || len(selIDs) < 10; i++ {
		cid := fmt.Sprintf("conv-eval-%03d", i)
		if IsHeldOutConversation(cid) {
			if len(heldIDs) < 20 {
				heldIDs = append(heldIDs, cid)
			}
		} else if len(selIDs) < 10 {
			selIDs = append(selIDs, cid)
		}
	}

	// HeldOut: 19 short sessions (5 turns each, 1k tokens) + 1 runaway session (1 turn, 500k tokens).
	runawayID := heldIDs[19]
	for _, cid := range heldIDs[:19] {
		seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, cid, 1000, 5)
	}
	seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, runawayID, 500000, 1)

	// Selection: 10 short sessions (2 turns each, 2k tokens).
	for _, cid := range selIDs {
		seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, cid, 2000, 2)
	}

	rep, err := Evaluate(vaultDir, 14*24*time.Hour)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	if rep.HeldOut.Conversations != 20 || rep.HeldOut.Turns != 96 {
		t.Fatalf("unexpected HeldOut counts: convs=%d turns=%d", rep.HeldOut.Conversations, rep.HeldOut.Turns)
	}
	if rep.HeldOut.MeanTokensPerTurn >= 10000 {
		t.Fatalf("expected MeanTokensPerTurn to be diluted by short turns (<10000), got %.2f", rep.HeldOut.MeanTokensPerTurn)
	}
	if rep.HeldOut.MaxTokensPerSession != 500000 {
		t.Fatalf("expected HeldOut MaxTokensPerSession=500000, got %d", rep.HeldOut.MaxTokensPerSession)
	}
	if rep.HeldOut.MaxTokensSessionID != runawayID {
		t.Fatalf("expected HeldOut MaxTokensSessionID=%q, got %q", runawayID, rep.HeldOut.MaxTokensSessionID)
	}
	if rep.HeldOut.P95TokensPerSession != 1000 {
		t.Fatalf("expected HeldOut P95TokensPerSession=1000 (19th of 20), got %d", rep.HeldOut.P95TokensPerSession)
	}
	if rep.HeldOut.P99TokensPerSession != 500000 {
		t.Fatalf("expected HeldOut P99TokensPerSession=500000 (20th of 20), got %d", rep.HeldOut.P99TokensPerSession)
	}

	if rep.Selection.Conversations != 10 || rep.Selection.Turns != 20 {
		t.Fatalf("unexpected Selection counts: convs=%d turns=%d", rep.Selection.Conversations, rep.Selection.Turns)
	}
	if rep.Selection.MaxTokensPerSession != 2000 || rep.Selection.P95TokensPerSession != 2000 || rep.Selection.P99TokensPerSession != 2000 {
		t.Fatalf("expected Selection tail spend all 2000, got %+v", rep.Selection)
	}
	if rep.Selection.MaxTokensSessionID != selIDs[0] {
		t.Fatalf("expected deterministic tie-break Selection MaxTokensSessionID=%q, got %q", selIDs[0], rep.Selection.MaxTokensSessionID)
	}

	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal EvalReport: %v", err)
	}
	var decoded struct {
		HeldOut map[string]any `json:"heldOut"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal EvalReport: %v", err)
	}
	for _, key := range []string{"maxTokensPerSession", "p95TokensPerSession", "p99TokensPerSession", "maxTokensSessionId"} {
		if _, ok := decoded.HeldOut[key]; !ok {
			t.Fatalf("expected JSON key %q in heldOut, got %v", key, decoded.HeldOut)
		}
	}
}

func TestPopulateSessionTokenTailEdgeCases(t *testing.T) {
	var empty EvalSplitMetrics
	populateSessionTokenTail(&empty, map[string]int64{"conv-zero": 0})
	if empty.MaxTokensPerSession != 0 || empty.P95TokensPerSession != 0 || empty.P99TokensPerSession != 0 || empty.MaxTokensSessionID != "" {
		t.Fatalf("expected all zeros for zero-token sessions, got %+v", empty)
	}

	convTokens := make(map[string]int64, 100)
	for i := 1; i <= 100; i++ {
		convTokens[fmt.Sprintf("conv-%03d", i)] = int64(i * 100)
	}
	var m EvalSplitMetrics
	populateSessionTokenTail(&m, convTokens)
	if m.MaxTokensPerSession != 10000 || m.MaxTokensSessionID != "conv-100" {
		t.Fatalf("expected max=10000 conv-100, got max=%d id=%q", m.MaxTokensPerSession, m.MaxTokensSessionID)
	}
	if m.P95TokensPerSession != 9500 || m.P99TokensPerSession != 9900 {
		t.Fatalf("expected p95=9500 p99=9900, got p95=%d p99=%d", m.P95TokensPerSession, m.P99TokensPerSession)
	}

	// Zero-token sessions stay in the percentile sample when at least one session is > 0.
	sparse := make(map[string]int64, 20)
	for i := 0; i < 19; i++ {
		sparse[fmt.Sprintf("conv-sparse-%02d", i)] = 0
	}
	sparse["conv-sparse-19"] = 50000
	var sm EvalSplitMetrics
	populateSessionTokenTail(&sm, sparse)
	if sm.MaxTokensPerSession != 50000 || sm.MaxTokensSessionID != "conv-sparse-19" {
		t.Fatalf("expected sparse max=50000 conv-sparse-19, got max=%d id=%q", sm.MaxTokensPerSession, sm.MaxTokensSessionID)
	}
	if sm.P95TokensPerSession != 0 || sm.P99TokensPerSession != 50000 {
		t.Fatalf("expected sparse p95=0 p99=50000 (N=20 denominator), got p95=%d p99=%d", sm.P95TokensPerSession, sm.P99TokensPerSession)
	}
}

func TestEvaluateSessionTailUsesConversationGrossTokens(t *testing.T) {
	vaultDir := t.TempDir()
	brainDir := filepath.Join(t.TempDir(), "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	now := time.Now().UTC()
	dateDir := now.Format("2006-01-02")
	ts := now.Format(time.RFC3339)

	var convID string
	for i := 0; convID == ""; i++ {
		cid := fmt.Sprintf("conv-gross-%03d", i)
		if IsHeldOutConversation(cid) {
			convID = cid
		}
	}

	seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, convID, 500000, 1)
	rec, _ := json.Marshal(map[string]any{
		"timestamp":          ts,
		"conversationId":     convID,
		"executionNum":       1,
		"userPrompt":         "check status",
		"turnUncachedTokens": 1200,
	})
	jPath := filepath.Join(vaultDir, "memory", "journal", dateDir, fmt.Sprintf("%s-1.json", convID))
	if err := os.WriteFile(jPath, rec, 0o644); err != nil {
		t.Fatalf("write journal: %v", err)
	}

	rep, err := Evaluate(vaultDir, 14*24*time.Hour)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if rep.HeldOut.MaxTokensPerSession != 500000 || rep.HeldOut.MaxTokensSessionID != convID {
		t.Fatalf("expected gross max=500000 id=%q, got max=%d id=%q", convID, rep.HeldOut.MaxTokensPerSession, rep.HeldOut.MaxTokensSessionID)
	}
	if rep.HeldOut.P95TokensPerSession != 500000 || rep.HeldOut.P99TokensPerSession != 500000 {
		t.Fatalf("expected gross p95/p99=500000, got p95=%d p99=%d", rep.HeldOut.P95TokensPerSession, rep.HeldOut.P99TokensPerSession)
	}
	if rep.HeldOut.MeanTokensPerTurn != 1200 || rep.HeldOut.MedianUncachedTokens != 1200 {
		t.Fatalf("expected uncached mean/median=1200, got mean=%.2f median=%.2f", rep.HeldOut.MeanTokensPerTurn, rep.HeldOut.MedianUncachedTokens)
	}
}

func firstHeldOutID(prefix string, start int) string {
	for i := start; ; i++ {
		cid := fmt.Sprintf("%s-%03d", prefix, i)
		if IsHeldOutConversation(cid) {
			return cid
		}
	}
}

func TestEvaluateExcludesTaintLedgerAndLaterTaintedTurns(t *testing.T) {
	vaultDir := t.TempDir()
	brainDir := filepath.Join(t.TempDir(), "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	now := time.Now().UTC()
	dateDir := now.Format("2006-01-02")
	ts := now.Format(time.RFC3339)

	ledgerTaintedID := firstHeldOutID("conv-taint-ledger", 0)
	laterTaintedID := firstHeldOutID("conv-taint-later", 10)
	cleanID := firstHeldOutID("conv-clean", 20)

	// Session 1: untainted journal record, but marked in authoritative taint ledger.
	seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, ledgerTaintedID, 900000, 1)
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: ledgerTaintedID,
		Source: "quarantined_read",
	}); err != nil {
		t.Fatalf("taint.Mark: %v", err)
	}

	// Session 2: Turn 1 untainted, Turn 2 taintedSession=true (no taint ledger entry).
	seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, laterTaintedID, 800000, 1)
	recT2, _ := json.Marshal(map[string]any{
		"timestamp":      ts,
		"conversationId": laterTaintedID,
		"executionNum":   2,
		"userPrompt":     "read external",
		"taintedSession": true,
	})
	jPathT2 := filepath.Join(vaultDir, "memory", "journal", dateDir, fmt.Sprintf("%s-2.json", laterTaintedID))
	if err := os.WriteFile(jPathT2, recT2, 0o644); err != nil {
		t.Fatalf("write Turn 2 journal: %v", err)
	}

	// Session 3: clean held-out conversation.
	seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, cleanID, 50000, 1)

	rep, err := Evaluate(vaultDir, 14*24*time.Hour)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if rep.HeldOut.Conversations != 1 || rep.HeldOut.Turns != 1 {
		t.Fatalf("expected only 1 clean HeldOut conv/turn, got convs=%d turns=%d", rep.HeldOut.Conversations, rep.HeldOut.Turns)
	}
	if rep.HeldOut.MaxTokensPerSession != 50000 || rep.HeldOut.MaxTokensSessionID != cleanID {
		t.Fatalf("expected clean session %q (50000) to win MaxTokensSessionID, got %q (%d)",
			cleanID, rep.HeldOut.MaxTokensSessionID, rep.HeldOut.MaxTokensPerSession)
	}
}

func TestEvaluateWindowScopedSessionTokens(t *testing.T) {
	vaultDir := t.TempDir()
	brainDir := filepath.Join(t.TempDir(), "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	now := time.Now().UTC()
	oldTS := now.Add(-48 * time.Hour).Format(time.RFC3339)
	recentTS := now.Add(-1 * time.Hour).Format(time.RFC3339)
	oldDate := now.Add(-48 * time.Hour).Format("2006-01-02")
	recentDate := now.Add(-1 * time.Hour).Format("2006-01-02")

	longLivedID := firstHeldOutID("conv-long", 0)
	recentRunawayID := firstHeldOutID("conv-recent", 10)

	// Long-lived thread: 900k tokens 48h ago (outside 24h) + 2k tokens 1h ago (inside 24h).
	trDir := filepath.Join(brainDir, longLivedID, ".system_generated", "logs")
	if err := os.MkdirAll(trDir, 0o700); err != nil {
		t.Fatalf("mkdir transcript dir: %v", err)
	}
	trLines := fmt.Sprintf(
		`{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":%q,"content":"old turn"}`+"\n"+
			`{"step_index":1,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":%q,"input_tokens":900000,"output_tokens":0,"content":"old"}`+"\n"+
			`{"step_index":2,"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":%q,"content":"new turn"}`+"\n"+
			`{"step_index":3,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":%q,"input_tokens":2000,"output_tokens":0,"content":"new"}`+"\n",
		oldTS, oldTS, recentTS, recentTS,
	)
	if err := os.WriteFile(filepath.Join(trDir, "transcript.jsonl"), []byte(trLines), 0o600); err != nil {
		t.Fatalf("write transcript: %v", err)
	}
	for _, entry := range []struct {
		dir string
		ts  string
		num int
	}{
		{oldDate, oldTS, 1},
		{recentDate, recentTS, 2},
	} {
		jDir := filepath.Join(vaultDir, "memory", "journal", entry.dir)
		if err := os.MkdirAll(jDir, 0o755); err != nil {
			t.Fatalf("mkdir journal dir: %v", err)
		}
		rec, _ := json.Marshal(map[string]any{
			"timestamp":      entry.ts,
			"conversationId": longLivedID,
			"executionNum":   entry.num,
			"userPrompt":     "ping",
		})
		if err := os.WriteFile(filepath.Join(jDir, fmt.Sprintf("%s-%d.json", longLivedID, entry.num)), rec, 0o644); err != nil {
			t.Fatalf("write journal: %v", err)
		}
	}

	// Recent runaway thread: 50k tokens 1h ago.
	seedEvalConversation(t, vaultDir, brainDir, recentDate, recentTS, recentRunawayID, 50000, 1)

	rep, err := Evaluate(vaultDir, 24*time.Hour)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if rep.HeldOut.Conversations != 2 {
		t.Fatalf("expected 2 HeldOut convs, got %d", rep.HeldOut.Conversations)
	}
	if rep.HeldOut.MaxTokensPerSession != 50000 || rep.HeldOut.MaxTokensSessionID != recentRunawayID {
		t.Fatalf("expected window-scoped max=50000 id=%q, got max=%d id=%q",
			recentRunawayID, rep.HeldOut.MaxTokensPerSession, rep.HeldOut.MaxTokensSessionID)
	}
	if rep.HeldOut.P95TokensPerSession != 50000 {
		t.Fatalf("expected p95=50000 (2nd of 2), got %d", rep.HeldOut.P95TokensPerSession)
	}
}

func TestEvaluateJournalFallbackAndPercentileDenominator(t *testing.T) {
	vaultDir := t.TempDir()
	brainDir := filepath.Join(t.TempDir(), "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	now := time.Now().UTC()
	dateDir := now.Format("2006-01-02")
	ts := now.Format(time.RFC3339)

	var heldIDs []string
	for i := 0; len(heldIDs) < 20; i++ {
		cid := fmt.Sprintf("conv-fallback-%03d", i)
		if IsHeldOutConversation(cid) {
			heldIDs = append(heldIDs, cid)
		}
	}

	// 19 zero-token conversations (no transcript, no journal token fields).
	for _, cid := range heldIDs[:19] {
		seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, cid, 0, 1)
	}

	// 1 conversation without a transcript, using turnGrossTokens on turn 1 and turnUncachedTokens on turn 2.
	fallbackID := heldIDs[19]
	jDir := filepath.Join(vaultDir, "memory", "journal", dateDir)
	for i, fields := range []map[string]any{
		{"timestamp": ts, "conversationId": fallbackID, "executionNum": 1, "turnGrossTokens": 10000},
		{"timestamp": ts, "conversationId": fallbackID, "executionNum": 2, "turnUncachedTokens": 4000},
	} {
		rec, _ := json.Marshal(fields)
		if err := os.WriteFile(filepath.Join(jDir, fmt.Sprintf("%s-%d.json", fallbackID, i+1)), rec, 0o644); err != nil {
			t.Fatalf("write fallback journal: %v", err)
		}
	}

	rep, err := Evaluate(vaultDir, 14*24*time.Hour)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if rep.HeldOut.Conversations != 20 {
		t.Fatalf("expected 20 HeldOut convs, got %d", rep.HeldOut.Conversations)
	}
	if rep.HeldOut.MaxTokensPerSession != 14000 || rep.HeldOut.MaxTokensSessionID != fallbackID {
		t.Fatalf("expected fallback max=14000 id=%q, got max=%d id=%q",
			fallbackID, rep.HeldOut.MaxTokensPerSession, rep.HeldOut.MaxTokensSessionID)
	}
	if rep.HeldOut.P95TokensPerSession != 0 {
		t.Fatalf("expected P95TokensPerSession=0 across 20 convs (19 zeros + 1 fallback), got %d", rep.HeldOut.P95TokensPerSession)
	}
	if rep.HeldOut.P99TokensPerSession != 14000 {
		t.Fatalf("expected P99TokensPerSession=14000, got %d", rep.HeldOut.P99TokensPerSession)
	}
}

func TestEvaluateCaseInsensitiveConversationIDNormalization(t *testing.T) {
	vaultDir := t.TempDir()
	brainDir := filepath.Join(t.TempDir(), "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	now := time.Now().UTC()
	dateDir := now.Format("2006-01-02")
	ts := now.Format(time.RFC3339)

	lowerID := firstHeldOutID("conv-mixedcase", 0)
	upperID := "CONV-MIXEDCASE-" + lowerID[len("conv-mixedcase-"):]

	// Transcript stored under lowercase dir; journals use mixed/upper case across turns.
	seedEvalConversation(t, vaultDir, brainDir, dateDir, ts, lowerID, 75000, 0)
	jDir := filepath.Join(vaultDir, "memory", "journal", dateDir)
	if err := os.MkdirAll(jDir, 0o755); err != nil {
		t.Fatalf("mkdir journal dir: %v", err)
	}
	for i, cid := range []string{upperID, " " + lowerID + " "} {
		rec, _ := json.Marshal(map[string]any{
			"timestamp":      ts,
			"conversationId": cid,
			"executionNum":   i + 1,
			"userPrompt":     "mixed case turn",
		})
		if err := os.WriteFile(filepath.Join(jDir, fmt.Sprintf("turn-%d.json", i+1)), rec, 0o644); err != nil {
			t.Fatalf("write mixed-case journal: %v", err)
		}
	}

	rep, err := Evaluate(vaultDir, 14*24*time.Hour)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if rep.HeldOut.Conversations != 1 || rep.HeldOut.Turns != 2 {
		t.Fatalf("expected 1 deduplicated HeldOut conv and 2 turns, got convs=%d turns=%d",
			rep.HeldOut.Conversations, rep.HeldOut.Turns)
	}
	if rep.HeldOut.MaxTokensPerSession != 75000 || rep.HeldOut.MaxTokensSessionID != lowerID {
		t.Fatalf("expected normalized max=75000 id=%q, got max=%d id=%q",
			lowerID, rep.HeldOut.MaxTokensPerSession, rep.HeldOut.MaxTokensSessionID)
	}
}

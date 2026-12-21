package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func initTestGitVault(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "memory", "journal"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "MEMORY.md"), []byte("# Memory\n"), 0o600)
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Test Bot"},
		{"config", "user.email", "test@example.com"},
		{"add", "-A"},
		{"commit", "-m", "initial"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	return dir
}

func TestBeginDreamRunLifecycleAndTakeover(t *testing.T) {
	vaultDir := t.TempDir()
	baseNow := time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)

	// 1. First holder acquires epoch 1.
	run1, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-1",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T07:30:00Z",
		Now:             baseNow,
	})
	if err != nil {
		t.Fatalf("BeginDreamRun 1 failed: %v", err)
	}
	if run1.Epoch != 1 || run1.State != DreamRunStateActive || run1.HolderConvID != "conv-auto-1" {
		t.Fatalf("unexpected run1: %+v", run1)
	}

	// 2. Same holder calling BeginDreamRun again idempotently refreshes heartbeat without bumping epoch.
	refreshed, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-1",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T07:31:00Z",
		Now:             baseNow.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("same-holder refresh failed: %v", err)
	}
	if refreshed.Epoch != 1 || refreshed.RunID != run1.RunID || refreshed.HeartbeatAt != "2026-12-03T07:32:00Z" {
		t.Fatalf("unexpected refreshed run: %+v", refreshed)
	}

	// 3. Another unfenced conversation is refused while heartbeat < 20m.
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-2",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T07:35:00Z",
		Now:             baseNow.Add(5 * time.Minute),
	}); !errors.Is(err, ErrDreamRunActive) {
		t.Fatalf("expected ErrDreamRunActive, got: %v", err)
	}

	// 4. Once conv-auto-1 is fenced, conv-auto-2 can take over immediately with Epoch++.
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-sleep-1",
		Title:          "[Auto] sleep-consolidate",
		Kind:           "auto",
		ConversationID: "conv-auto-1",
		Status:         "active",
	})
	if err := kernel.FenceAutoAttempt(vaultDir, "conv-auto-1", "lease_expired", baseNow.Add(6*time.Minute)); err != nil {
		t.Fatalf("FenceAutoAttempt failed: %v", err)
	}
	run2, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-2",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T07:37:00Z",
		Now:             baseNow.Add(7 * time.Minute),
	})
	if err != nil {
		t.Fatalf("takeover after fence failed: %v", err)
	}
	if run2.Epoch != 2 || run2.HolderConvID != "conv-auto-2" {
		t.Fatalf("expected epoch 2 for conv-auto-2, got %+v", run2)
	}

	// 5. After DefaultDreamRunStaleTTL (20m) of heartbeat inactivity, conv-auto-3 can take over.
	run3, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-3",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T08:00:00Z",
		Now:             baseNow.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("stale takeover failed: %v", err)
	}
	if run3.Epoch != 3 || run3.HolderConvID != "conv-auto-3" {
		t.Fatalf("expected epoch 3 for conv-auto-3, got %+v", run3)
	}
}

func TestCommitDreamRunCASAndRollback(t *testing.T) {
	vaultDir := initTestGitVault(t)
	baseNow := time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)

	// Seed initial cursor.
	initialCur := DreamCursor{LastCommittedAt: "2026-12-02T07:30:00Z", LastRunConvID: "conv-prev"}
	if err := store.WriteJSONAtomic(dreamCursorPath(vaultDir), initialCur, 0o600); err != nil {
		t.Fatalf("write initial cursor: %v", err)
	}

	// Start run1 with PlanGeneratedAt = 07:30:00Z.
	planTS := "2026-12-03T07:30:00Z"
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-holder",
		EventID:         "evt-1",
		PlanGeneratedAt: planTS,
		Now:             baseNow,
	}); err != nil {
		t.Fatalf("BeginDreamRun: %v", err)
	}

	// Non-holder commit fails with ErrDreamNotHolder.
	if _, _, err := CommitDreamRunCAS(vaultDir, "conv-other", "memory: wrong", "full", "", baseNow.Add(3*time.Minute)); !errors.Is(err, ErrDreamNotHolder) {
		t.Fatalf("expected ErrDreamNotHolder, got: %v", err)
	}

	// Mutate MEMORY.md so CommitVault actually produces a commit.
	_ = os.WriteFile(filepath.Join(vaultDir, "MEMORY.md"), []byte("# Memory\n- verified fact\n"), 0o600)

	// Commit at 07:35:00Z: cursor MUST advance strictly to PlanGeneratedAt (07:30:00Z), NOT wall-clock 07:35:00Z.
	committedRun, committed, err := CommitDreamRunCAS(vaultDir, "conv-holder", "memory: nightly consolidation", "full", "all verified\nwith newline\u200b", baseNow.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("CommitDreamRunCAS: %v", err)
	}
	if !committed || committedRun.State != DreamRunStateCommitted || committedRun.Verification != "full" {
		t.Fatalf("unexpected committedRun: committed=%v run=%+v", committed, committedRun)
	}
	if strings.ContainsAny(committedRun.Note, "\r\n\u200b") {
		t.Fatalf("expected sanitized single-line Note, got %q", committedRun.Note)
	}
	if health := FormatDreamRunHealth(vaultDir, baseNow.Add(10*time.Minute)); !strings.Contains(health, "committed") || strings.ContainsAny(health, "\r\n") {
		t.Fatalf("unexpected FormatDreamRunHealth: %q", health)
	}
	cur := LoadDreamCursor(vaultDir)
	if cur.LastCommittedAt != planTS || cur.LastRunConvID != "conv-holder" {
		t.Fatalf("expected cursor at PlanGeneratedAt=%s, got %+v", planTS, cur)
	}

	// Fenced holder MUST be refused inside CommitDreamRunCAS lock even while DreamRun.State == active.
	fencedConv := "conv-fenced-commit"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-fenced-commit", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: fencedConv, Status: "active",
	})
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID: fencedConv, EventID: "evt-fc", PlanGeneratedAt: "2026-12-03T12:00:00Z", Now: baseNow.Add(4 * time.Hour),
	}); err != nil {
		t.Fatalf("BeginDreamRun fenced: %v", err)
	}
	if err := kernel.FenceAutoAttempt(vaultDir, fencedConv, "lease_expired", baseNow.Add(4*time.Hour+time.Minute)); err != nil {
		t.Fatalf("FenceAutoAttempt: %v", err)
	}
	if _, _, err := CommitDreamRunCAS(vaultDir, fencedConv, "memory: fenced", "full", "", baseNow.Add(4*time.Hour+2*time.Minute)); !errors.Is(err, ErrDreamNotHolder) {
		t.Fatalf("expected ErrDreamNotHolder for fenced holder, got: %v", err)
	}

	// Cursor monotonicity: a plan whose PlanGeneratedAt precedes current cursor MUST be rejected with ErrDreamStalePlan (P1-2).
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID: "conv-rewind-check", EventID: "evt-rw", PlanGeneratedAt: "2026-12-02T00:00:00Z", Now: baseNow.Add(5 * time.Hour),
	}); err != nil {
		t.Fatalf("BeginDreamRun rewind: %v", err)
	}
	if _, _, err := CommitDreamRunCAS(vaultDir, "conv-rewind-check", "memory: rewind", "full", "", baseNow.Add(5*time.Hour+time.Minute)); !errors.Is(err, ErrDreamStalePlan) {
		t.Fatalf("expected ErrDreamStalePlan on backward cursor rewind (P1-2), got: %v", err)
	}

	// Now start run2, externally advance dream_cursor.json, and confirm CAS rejects with ErrDreamStalePlan.
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-holder-2",
		EventID:         "evt-2",
		PlanGeneratedAt: "2026-12-04T07:30:00Z",
		Now:             baseNow.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("BeginDreamRun 2: %v", err)
	}
	bumpedCur := DreamCursor{LastCommittedAt: "2026-12-03T20:00:00Z", LastRunConvID: "conv-racer"}
	_ = store.WriteJSONAtomic(dreamCursorPath(vaultDir), bumpedCur, 0o600)
	if _, _, err := CommitDreamRunCAS(vaultDir, "conv-holder-2", "memory: stale", "full", "", baseNow.Add(24*time.Hour+2*time.Minute)); !errors.Is(err, ErrDreamStalePlan) {
		t.Fatalf("expected ErrDreamStalePlan, got: %v", err)
	}
	if got := LoadDreamCursor(vaultDir); got.LastCommittedAt != bumpedCur.LastCommittedAt {
		t.Fatalf("stale CAS must not overwrite cursor, got %+v", got)
	}

	// Rollback test: break git repo (remove .git) and ensure CommitDreamRunCAS restores cursor & run state.
	noGitVault := t.TempDir()
	_ = os.MkdirAll(filepath.Join(noGitVault, "memory"), 0o755)
	_ = store.WriteJSONAtomic(dreamCursorPath(noGitVault), initialCur, 0o600)
	if _, err := BeginDreamRun(noGitVault, BeginDreamRunOptions{
		HolderConvID:    "conv-rollback",
		EventID:         "evt-rb",
		PlanGeneratedAt: "2026-12-05T07:30:00Z",
		Now:             baseNow,
	}); err != nil {
		t.Fatalf("BeginDreamRun rollback: %v", err)
	}
	if _, _, err := CommitDreamRunCAS(noGitVault, "conv-rollback", "memory: fail", "full", "", baseNow.Add(time.Minute)); err == nil {
		t.Fatalf("expected CommitVault failure in non-git dir")
	}
	if gotCur := LoadDreamCursor(noGitVault); gotCur.LastCommittedAt != initialCur.LastCommittedAt {
		t.Fatalf("expected cursor rollback to %s, got %+v", initialCur.LastCommittedAt, gotCur)
	}
	if gotRun, ok := LoadDreamRun(noGitVault); !ok || gotRun.State != DreamRunStateActive {
		t.Fatalf("expected run state rollback to active, got ok=%v run=%+v", ok, gotRun)
	}
}

func TestStageDreamPacketCapsRedactionAndPrune(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)

	fakeAPIKey := "sk-" + strings.Repeat("s", 32)
	// Create synthetic transcripts under temp dir.
	txDir := t.TempDir()
	makeTranscript := func(name string, cmdCount int) string {
		p := filepath.Join(txDir, name+".jsonl")
		var sb strings.Builder
		sb.WriteString(`{"step_index":0,"type":"USER_INPUT","content":"Old pre-cursor turn"}` + "\n")
		sb.WriteString(`{"step_index":5,"type":"USER_INPUT","content":"Ship nightly hardening with token ` + fakeAPIKey + `"}` + "\n")
		for i := 0; i < cmdCount; i++ {
			line := fmt.Sprintf(`{"step_index":%d,"type":"PLANNER_RESPONSE","content":"Running step %d","tool_calls":[{"id":"tc-%d","name":"run_command","args":{"CommandLine":"echo step-%d-%s"}}]}`,
				6+i, i, i, i, strings.Repeat("x", 140))
			sb.WriteString(line + "\n")
		}
		sb.WriteString(`{"step_index":99,"type":"COMMAND_STATUS","status":"ERROR","content":"Command exited with code 2: test failed"}` + "\n")
		sb.WriteString(`{"step_index":100,"type":"PLANNER_RESPONSE","content":"All fixed and tests pass."}` + "\n")
		if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
			t.Fatalf("write transcript: %v", err)
		}
		return p
	}

	writeJournal := func(convID, txPath string, stepStart int, ts time.Time) {
		jDir := filepath.Join(vaultDir, "memory", "journal", ts.Format("2006-01-02"))
		_ = os.MkdirAll(jDir, 0o700)
		rec := JournalRecord{
			ConversationID:  convID,
			ExecutionNum:    1,
			Timestamp:       ts.Format(time.RFC3339),
			TranscriptPath:  txPath,
			StepStartIdx:    stepStart,
			UserPrompt:      "Ship nightly hardening",
			ResponseSummary: "Implemented hardening",
			FilesModified:   []string{"internal/vault/dream_run.go"},
		}
		b, _ := json.Marshal(rec)
		_ = os.WriteFile(filepath.Join(jDir, convID+"-001.json"), b, 0o600)
	}

	txGood := makeTranscript("conv-good", 120)
	txTainted := makeTranscript("conv-tainted", 3)
	writeJournal("conv-good", txGood, 5, now.Add(-2*time.Hour))
	writeJournal("conv-tainted", txTainted, 5, now.Add(-1*time.Hour))

	// Also seed a cold-archived tainted journal (memory/journal/archive/YYYY-MM.jsonl); BuildDreamPlan must exclude it.
	coldDir := filepath.Join(vaultDir, "memory", "journal", "archive")
	_ = os.MkdirAll(coldDir, 0o700)
	coldTaintedRec := JournalRecord{
		ConversationID: "conv-cold-tainted",
		ExecutionNum:   1,
		Timestamp:      now.Add(-48 * time.Hour).Format(time.RFC3339),
		TaintedSession: true,
		UserPrompt:     "Tainted cold turn",
	}
	cb, _ := json.Marshal(coldTaintedRec)
	_ = os.WriteFile(filepath.Join(coldDir, now.Add(-48*time.Hour).Format("2006-01")+".jsonl"), append(cb, '\n'), 0o600)
	writeJournal("conv-cold-tainted", makeTranscript("conv-cold-tainted", 2), 5, now.Add(-30*time.Minute))

	// Mark conv-tainted as tainted so BuildDreamPlan & StageDreamPacket exclude it up front.
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: "conv-tainted",
		Source: "gmail:read-quarantined",
	})
	plan, err := BuildDreamPlan(vaultDir, DreamPlanOptions{Since: now.Add(-24 * time.Hour), Now: now, Limit: 15, Compact: true})
	if err != nil {
		t.Fatalf("BuildDreamPlan failed: %v", err)
	}
	for _, sc := range plan.SalientConversations {
		if sc.ConversationID == "conv-tainted" || sc.ConversationID == "conv-cold-tainted" {
			t.Fatalf("BuildDreamPlan leaked tainted conversation: %+v", sc)
		}
	}

	// Verify BuildTranscriptDigest never leaks pre-cursor FinalResponse into delta digest.
	preOnlyPath := filepath.Join(txDir, "pre-only.jsonl")
	_ = os.WriteFile(preOnlyPath, []byte(
		`{"step_index":0,"type":"PLANNER_RESPONSE","content":"Pre-cursor secret response"}`+"\n"+
			`{"step_index":5,"type":"USER_INPUT","content":"Post-cursor prompt only"}`+"\n",
	), 0o600)
	preDigest, dErr := BuildTranscriptDigest(vaultDir, "conv-pre-only", preOnlyPath, 5, MaxDreamDigestBytes, false)
	if dErr != nil {
		t.Fatalf("BuildTranscriptDigest pre-only: %v", dErr)
	}
	if preDigest.FinalResponse != "" {
		t.Fatalf("pre-cursor FinalResponse leaked into delta digest: %q", preDigest.FinalResponse)
	}

	// Verify BuildTranscriptDigest rejects transcripts containing quarantined read commands (P0-4)
	// and StageDreamPacket skips forged journals pointing to a foreign conversation's .system_generated dir.
	qPath := filepath.Join(txDir, "quarantined-cmd.jsonl")
	_ = os.WriteFile(qPath, []byte(
		`{"step_index":0,"type":"PLANNER_RESPONSE","content":"reading","tool_calls":[{"id":"q1","name":"run_command","args":{"CommandLine":"hq watch read --id=99"}}]}`,
	), 0o600)
	if _, qErr := BuildTranscriptDigest(vaultDir, "conv-q-cmd", qPath, 0, MaxDreamDigestBytes, false); qErr == nil {
		t.Fatalf("expected BuildTranscriptDigest to reject transcript containing quarantined read command (P0-4)")
	}
	foreignDir := filepath.Join(txDir, "conv-foreign-secret", ".system_generated", "logs")
	_ = os.MkdirAll(foreignDir, 0o700)
	foreignTx := filepath.Join(foreignDir, "transcript.jsonl")
	_ = os.WriteFile(foreignTx, []byte(`{"step_index":0,"type":"USER_INPUT","content":"Foreign secret"}`+"\n"), 0o600)
	writeJournal("conv-forged-alias", foreignTx, 0, now.Add(-15*time.Minute))

	manifest, pktDir, err := StageDreamPacket(vaultDir, StageDreamPacketOptions{
		EventID: "evt-stage-1",
		Since:   now.Add(-24 * time.Hour),
		Now:     now,
		RunObsReconcile: func() (int, error) {
			return 2, nil
		},
		RunRSIMine: func() (int, int, error) {
			return 3, 0, nil
		},
	})
	if err != nil {
		t.Fatalf("StageDreamPacket failed: %v", err)
	}
	if manifest.SchemaVersion != DreamPacketSchemaVersion || manifest.EventID != "evt-stage-1" {
		t.Fatalf("unexpected manifest header: %+v", manifest)
	}
	if !manifest.ObsReconcileRun || manifest.ObsReconciled != 2 || !manifest.RSIMineRun || manifest.RSIMinedCount != 3 {
		t.Fatalf("expected obs/rsi callbacks recorded, got %+v", manifest)
	}
	if len(manifest.Digests) != 1 || manifest.Digests[0].ConversationID != "conv-good" {
		t.Fatalf("expected 1 digest for conv-good, got %+v", manifest.Digests)
	}
	if manifest.SkippedReasons["conv-forged-alias"] != "transcript_conv_mismatch" {
		t.Fatalf("expected forged journal rejected as transcript_conv_mismatch (P0-4), got skipped=%+v", manifest.SkippedReasons)
	}
	if manifest.Digests[0].Bytes > MaxDreamDigestBytes {
		t.Fatalf("digest exceeded MaxDreamDigestBytes (%d > %d)", manifest.Digests[0].Bytes, MaxDreamDigestBytes)
	}
	if manifest.TotalBytes > MaxDreamPacketBytes {
		t.Fatalf("packet exceeded MaxDreamPacketBytes (%d > %d)", manifest.TotalBytes, MaxDreamPacketBytes)
	}

	// Verify LoadStagedDigest succeeds and enforces delta & secret scrubbing.
	loaded, ok := LoadStagedDigest(vaultDir, "conv-good", pktDir)
	if !ok || loaded == nil {
		t.Fatalf("LoadStagedDigest returned ok=%v", ok)
	}
	if loaded.Source != "staged" || loaded.SinceStepIdx != 5 {
		t.Fatalf("unexpected loaded digest metadata: %+v", loaded)
	}
	for _, inp := range loaded.UserInputs {
		if strings.Contains(inp, "Old pre-cursor turn") {
			t.Fatalf("pre-cursor step leaked into delta digest: %v", loaded.UserInputs)
		}
		if strings.Contains(inp, fakeAPIKey) {
			t.Fatalf("secret leaked unredacted into staged digest: %q", inp)
		}
	}

	// Path containment & strict preferredPacketDir fail-closed checks:
	// 1. Outside packetDir is rejected.
	if _, ok := LoadStagedDigest(vaultDir, "conv-good", t.TempDir()); ok {
		t.Fatalf("expected LoadStagedDigest to reject packetDir outside DreamPacketsRoot")
	}
	// 2. When preferredPacketDir is set and missing convID, NEVER fall back to an older unrelated packet.
	otherPkt := filepath.Join(DreamPacketsRoot(vaultDir), "evt-older")
	_ = os.MkdirAll(otherPkt, 0o700)
	_ = store.WriteJSONAtomic(filepath.Join(otherPkt, "manifest.json"), DreamPacketManifest{
		SchemaVersion: DreamPacketSchemaVersion,
		EventID:       "evt-older",
		StagedAt:      now.Add(-2 * time.Hour).Format(time.RFC3339),
		Digests:       []DreamPacketDigestEntry{{ConversationID: "conv-older-only", DigestFile: "conv-older-only.json"}},
	}, 0o600)
	_ = store.WriteJSONAtomic(filepath.Join(otherPkt, "conv-older-only.json"), DreamStagedDigest{ConversationID: "conv-older-only", Source: "staged"}, 0o600)
	if _, ok := LoadStagedDigest(vaultDir, "conv-older-only", pktDir); ok {
		t.Fatalf("expected LoadStagedDigest with explicit preferredPacketDir NOT to fall back to older packet")
	}

	// PruneOldDreamPackets removes packets older than 7 days and keeps fresh ones.
	oldDir := filepath.Join(DreamPacketsRoot(vaultDir), "evt-old-packet")
	_ = os.MkdirAll(oldDir, 0o700)
	oldMan := DreamPacketManifest{
		SchemaVersion: DreamPacketSchemaVersion,
		EventID:       "evt-old-packet",
		StagedAt:      now.Add(-9 * 24 * time.Hour).Format(time.RFC3339),
	}
	ob, _ := json.Marshal(oldMan)
	_ = os.WriteFile(filepath.Join(oldDir, "manifest.json"), ob, 0o600)
	pruned := PruneOldDreamPackets(vaultDir, DefaultDreamPacketRetentionDays*24*time.Hour, now)
	if pruned != 1 {
		t.Fatalf("expected 1 pruned packet, got %d", pruned)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("old packet dir still exists")
	}
	if _, err := os.Stat(pktDir); err != nil {
		t.Fatalf("fresh packet dir should be retained: %v", err)
	}
}

func TestMigrateV12ToV13PreservesEnabledAndCursor(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "schema_version.json"), []byte(`{"version": 12}`), 0o644)
	_ = os.WriteFile(filepath.Join(vaultDir, ".gitignore"), []byte("memory/journal/archive/\n"), 0o644)

	origCursor := `{"lastCommittedAt":"2026-12-01T07:30:00Z","lastRunConvId":"conv-keep"}`
	_ = os.WriteFile(dreamCursorPath(vaultDir), []byte(origCursor), 0o600)

	// v12->v13 MUST preserve triggers.yaml (including enabled: false and zero YAML prestage_cmd splicing).
	triggersYAML := `schedules:
  - id: sleep-consolidate
    enabled: false
    cron: "30 23 * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "memory", "dream-plan", "--precheck"]
    skill: sleep-consolidate
    delivery: silent_ledger
`
	_ = os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(triggersYAML), 0o600)

	tmplDir := filepath.Join("..", "..", "templates")
	report, err := Migrate(vaultDir, tmplDir)
	if err != nil {
		t.Fatalf("Migrate v12->v13 failed: %v", err)
	}
	if report.CurrentVersion != CurrentSchemaVersion {
		t.Fatalf("expected CurrentVersion=%d, got %d", CurrentSchemaVersion, report.CurrentVersion)
	}
	if st, err := os.Stat(filepath.Join(vaultDir, "private", "watch_stage", "threads")); err != nil || !st.IsDir() {
		t.Fatalf("expected private/watch_stage/threads created by v14 migration: err=%v", err)
	}
	if gi, err := os.ReadFile(filepath.Join(vaultDir, "private", "watch_stage", ".gitignore")); err != nil || string(gi) != "*\n" {
		t.Fatalf("expected private/watch_stage/.gitignore='*\\n', got %q err=%v", string(gi), err)
	}
	gotTrig, _ := os.ReadFile(filepath.Join(vaultDir, "triggers.yaml"))
	s := string(gotTrig)
	if !strings.Contains(s, "enabled: false") {
		t.Fatalf("migration mutated enabled: false!\n%s", s)
	}
	if strings.Contains(s, "prestage_cmd") {
		t.Fatalf("v12->v13 migration must not splice prestage_cmd into triggers.yaml:\n%s", s)
	}
	if st, err := os.Stat(filepath.Join(vaultDir, "memory", "dream")); err != nil || !st.IsDir() {
		t.Fatalf("expected memory/dream dir created by v13 migration: err=%v", err)
	}
	gotIgnore, _ := os.ReadFile(filepath.Join(vaultDir, ".gitignore"))
	if !strings.Contains(string(gotIgnore), "memory/dream/packets/") {
		t.Fatalf("expected memory/dream/packets/ in .gitignore, got:\n%s", string(gotIgnore))
	}
	gotCursor, _ := os.ReadFile(dreamCursorPath(vaultDir))
	if strings.TrimSpace(string(gotCursor)) != origCursor {
		t.Fatalf("migration must not touch dream_cursor.json, got: %s", string(gotCursor))
	}
}

func TestConsecutiveSkippedVerificationsCarryAndReset(t *testing.T) {
	vaultDir := initTestGitVault(t)
	base := time.Date(2026, 12, 10, 7, 30, 0, 0, time.UTC)

	// Run 1: commit with verification="skipped" -> ConsecutiveSkippedVerifications = 1.
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-dream-1",
		PlanGeneratedAt: base.Format(time.RFC3339),
		SalientCount:    3,
		Now:             base,
	}); err != nil {
		t.Fatalf("BeginDreamRun 1: %v", err)
	}
	run1, _, err := CommitDreamRunCAS(vaultDir, "conv-dream-1", "dream 1", "skipped", "skip 1", base.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("CommitDreamRunCAS 1: %v", err)
	}
	if run1.ConsecutiveSkippedVerifications != 1 {
		t.Fatalf("expected ConsecutiveSkippedVerifications=1, got %d", run1.ConsecutiveSkippedVerifications)
	}

	// Run 2: BeginDreamRun must carry forward 1, and another "skipped" commit increments to 2.
	b2, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-dream-2",
		PlanGeneratedAt: base.Add(24 * time.Hour).Format(time.RFC3339),
		SalientCount:    2,
		Now:             base.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("BeginDreamRun 2: %v", err)
	}
	if b2.ConsecutiveSkippedVerifications != 1 {
		t.Fatalf("expected BeginDreamRun 2 to carry forward 1, got %d", b2.ConsecutiveSkippedVerifications)
	}
	run2, _, err := CommitDreamRunCAS(vaultDir, "conv-dream-2", "dream 2", "skipped", "skip 2", base.Add(24*time.Hour+2*time.Minute))
	if err != nil {
		t.Fatalf("CommitDreamRunCAS 2: %v", err)
	}
	if run2.ConsecutiveSkippedVerifications != 2 {
		t.Fatalf("expected ConsecutiveSkippedVerifications=2, got %d", run2.ConsecutiveSkippedVerifications)
	}

	// Run 3: commit with verification="partial" resets to 0.
	b3, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-dream-3",
		PlanGeneratedAt: base.Add(48 * time.Hour).Format(time.RFC3339),
		SalientCount:    4,
		Now:             base.Add(48 * time.Hour),
	})
	if err != nil {
		t.Fatalf("BeginDreamRun 3: %v", err)
	}
	if b3.ConsecutiveSkippedVerifications != 2 {
		t.Fatalf("expected BeginDreamRun 3 to carry forward 2, got %d", b3.ConsecutiveSkippedVerifications)
	}
	run3, _, err := CommitDreamRunCAS(vaultDir, "conv-dream-3", "dream 3", "partial", "partial ok", base.Add(48*time.Hour+2*time.Minute))
	if err != nil {
		t.Fatalf("CommitDreamRunCAS 3: %v", err)
	}
	if run3.ConsecutiveSkippedVerifications != 0 {
		t.Fatalf("expected partial commit to reset ConsecutiveSkippedVerifications=0, got %d", run3.ConsecutiveSkippedVerifications)
	}

	// Run 4: increment back to 1 with "skipped", then reset to 0 with "full".
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-dream-4",
		PlanGeneratedAt: base.Add(72 * time.Hour).Format(time.RFC3339),
		SalientCount:    1,
		Now:             base.Add(72 * time.Hour),
	}); err != nil {
		t.Fatalf("BeginDreamRun 4: %v", err)
	}
	run4, _, err := CommitDreamRunCAS(vaultDir, "conv-dream-4", "dream 4", "skipped", "", base.Add(72*time.Hour+time.Minute))
	if err != nil || run4.ConsecutiveSkippedVerifications != 1 {
		t.Fatalf("expected skip=1 on run4: run=%+v err=%v", run4, err)
	}
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-dream-5",
		PlanGeneratedAt: base.Add(96 * time.Hour).Format(time.RFC3339),
		SalientCount:    1,
		Now:             base.Add(96 * time.Hour),
	}); err != nil {
		t.Fatalf("BeginDreamRun 5: %v", err)
	}
	run5, _, err := CommitDreamRunCAS(vaultDir, "conv-dream-5", "dream 5", "full", "", base.Add(96*time.Hour+time.Minute))
	if err != nil || run5.ConsecutiveSkippedVerifications != 0 {
		t.Fatalf("expected full commit to reset ConsecutiveSkippedVerifications=0: run=%+v err=%v", run5, err)
	}
}

func TestEvaluateDreamLivenessFilteringAndStaleDetection(t *testing.T) {
	vaultDir := initTestGitVault(t)
	cursorTime := time.Date(2026, 12, 10, 23, 30, 0, 0, time.UTC)

	// Seed a committed run with 2 consecutive skipped verifications and salient count 3.
	if err := store.WriteJSONAtomic(dreamCursorPath(vaultDir), DreamCursor{
		LastCommittedAt: cursorTime.Format(time.RFC3339),
		LastRunConvID:   "conv-prev",
	}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSONAtomic(DreamRunPath(vaultDir), DreamRun{
		RunID:                           "dream-1",
		Epoch:                           1,
		HolderConvID:                    "conv-prev",
		State:                           DreamRunStateCommitted,
		CommittedAt:                     cursorTime.Add(time.Minute).Format(time.RFC3339),
		HeartbeatAt:                     cursorTime.Add(time.Minute).Format(time.RFC3339),
		Verification:                    "skipped",
		ConsecutiveSkippedVerifications: 2,
		SalientCount:                    3,
		Note:                            "transcript unavailable",
	}, 0o600); err != nil {
		t.Fatal(err)
	}

	writeTurn := func(day, name string, rec JournalRecord) {
		jDir := filepath.Join(vaultDir, "memory", "journal", day)
		if err := os.MkdirAll(jDir, 0o700); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(rec)
		if err := os.WriteFile(filepath.Join(jDir, name+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Excluded turns:
	// 1. Before/at cursor timestamp (Dec 10 23:30:00Z).
	writeTurn("2026-12-10", "pre-1", JournalRecord{
		Timestamp:      "2026-12-10T23:30:00Z",
		ConversationID: "conv-pre",
		ExecutionNum:   1,
		UserPrompt:     "At cursor exact time",
	})
	// 2. TaintedSession=true on Dec 11.
	writeTurn("2026-12-11", "tainted-1", JournalRecord{
		Timestamp:      "2026-12-11T10:00:00Z",
		ConversationID: "conv-tainted-rec",
		ExecutionNum:   1,
		TaintedSession: true,
		UserPrompt:     "Tainted inbox turn",
	})
	// 3. Subagent turn (ParentConvID != "") on Dec 11.
	writeTurn("2026-12-11", "sub-1", JournalRecord{
		Timestamp:      "2026-12-11T11:00:00Z",
		ConversationID: "conv-sub",
		ParentConvID:   "conv-parent",
		ExecutionNum:   1,
		UserPrompt:     "Subagent work",
	})
	// 4. [Auto] prompt on Dec 11.
	writeTurn("2026-12-11", "auto-1", JournalRecord{
		Timestamp:      "2026-12-11T12:00:00Z",
		ConversationID: "conv-auto",
		ExecutionNum:   1,
		UserPrompt:     "[Auto] morning-brief",
	})
	// 5. [hq-spawn:...] prompt on Dec 11.
	writeTurn("2026-12-11", "spawn-1", JournalRecord{
		Timestamp:      "2026-12-11T13:00:00Z",
		ConversationID: "conv-spawn",
		ExecutionNum:   1,
		UserPrompt:     "Batch triage\n\n[hq-spawn:0123456789abcdef0123456789abcdef]",
	})
	// 6. Conversation marked tainted in taint store on Dec 11.
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: "conv-marked-taint",
		Source: "gmail:read-quarantined",
	})
	writeTurn("2026-12-11", "taint-mark-1", JournalRecord{
		Timestamp:      "2026-12-11T14:00:00Z",
		ConversationID: "conv-marked-taint",
		ExecutionNum:   1,
		UserPrompt:     "Normal prompt in marked tainted session",
	})

	// Valid interactive turns across 3 distinct calendar dates (Dec 12 x2, Dec 13, Dec 14):
	writeTurn("2026-12-12", "int-1a", JournalRecord{
		Timestamp:      "2026-12-12T09:00:00Z",
		ConversationID: "conv-int-1",
		ExecutionNum:   1,
		UserPrompt:     "Refactor connector polling",
	})
	writeTurn("2026-12-12", "int-1b", JournalRecord{
		Timestamp:      "2026-12-12T16:00:00Z",
		ConversationID: "conv-int-1",
		ExecutionNum:   2,
		UserPrompt:     "Run connector tests",
	})
	writeTurn("2026-12-13", "int-2", JournalRecord{
		Timestamp:      "2026-12-13T10:00:00Z",
		ConversationID: "conv-int-2",
		ExecutionNum:   1,
		UserPrompt:     "Review vault migration",
	})
	writeTurn("2026-12-14", "int-3", JournalRecord{
		Timestamp:      "2026-12-14T10:00:00Z",
		ConversationID: "conv-int-3",
		ExecutionNum:   1,
		UserPrompt:     "Check pipeline liveness",
	})

	now := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	rep := EvaluateDreamLiveness(vaultDir, now)
	if !rep.HasRun || rep.RunState != DreamRunStateCommitted {
		t.Fatalf("unexpected run state: %+v", rep)
	}
	if rep.LastCommittedAt != cursorTime.Format(time.RFC3339) {
		t.Fatalf("LastCommittedAt = %q, want %q", rep.LastCommittedAt, cursorTime.Format(time.RFC3339))
	}
	if rep.CommittedAt != cursorTime.Add(time.Minute).Format(time.RFC3339) {
		t.Fatalf("CommittedAt = %q, want %q", rep.CommittedAt, cursorTime.Add(time.Minute).Format(time.RFC3339))
	}
	if rep.StaleActiveRun {
		t.Fatalf("committed run must not be StaleActiveRun")
	}
	if rep.ConsecutiveSkippedVerifications != 2 || rep.SalientCount != 3 || rep.LastNote != "transcript unavailable" {
		t.Fatalf("unexpected run metadata in report: %+v", rep)
	}
	if rep.ActiveJournalDaysSinceCommit != 3 || !rep.HasDelta {
		t.Fatalf("expected ActiveJournalDaysSinceCommit=3 and HasDelta=true, got %+v", rep)
	}

	// Active run stale threshold (> 20m): fresh at 19m, stale at 21m.
	activeStart := time.Date(2026, 12, 15, 7, 30, 0, 0, time.UTC)
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-active",
		PlanGeneratedAt: activeStart.Format(time.RFC3339),
		SalientCount:    2,
		Now:             activeStart,
	}); err != nil {
		t.Fatalf("BeginDreamRun active: %v", err)
	}
	freshRep := EvaluateDreamLiveness(vaultDir, activeStart.Add(19*time.Minute))
	if freshRep.StaleActiveRun || freshRep.RunState != DreamRunStateActive || freshRep.CommittedAt != "" {
		t.Fatalf("expected fresh active run with empty CommittedAt at 19m, got %+v", freshRep)
	}
	staleRep := EvaluateDreamLiveness(vaultDir, activeStart.Add(21*time.Minute))
	if !staleRep.StaleActiveRun || staleRep.RunState != DreamRunStateActive {
		t.Fatalf("expected StaleActiveRun=true at 21m, got %+v", staleRep)
	}
}

func TestCommitDreamRunCAS_ResetsTriggerCursorAndExposesCommittedAt(t *testing.T) {
	vaultDir := initTestGitVault(t)
	planTime := time.Date(2026, 12, 16, 7, 30, 0, 0, time.UTC)
	commitTime := planTime.Add(12 * time.Minute)

	// Seed memory/trigger_cursors.json with a failing sleep-consolidate cursor + sibling cursor.
	cursorsPath := filepath.Join(vaultDir, "memory", "trigger_cursors.json")
	seedCursors := map[string]map[string]any{
		"sleep-consolidate": {
			"id":                "sleep-consolidate",
			"lastCheckedAt":     "2026-12-16T07:00:00Z",
			"lastCronSlot":      "2026-12-16T07:30",
			"lastLocalDate":     "2026-12-16",
			"lastTriggeredAt":   "2026-12-16T07:30:05Z",
			"lastStdoutSha256":  "abc123",
			"lastStatus":        "error",
			"skipsCount":        2,
			"consecutiveErrors": 3,
			"lastError":         "worker timeout",
			"lastErrorAt":       "2026-12-16T07:20:00Z",
			"customExtra":       "preserve-me",
		},
		"gmail-inbox-watch": {
			"id":                "gmail-inbox-watch",
			"lastStatus":        "error",
			"consecutiveErrors": 2,
			"lastError":         "sibling failure",
			"lastErrorAt":       "2026-12-16T07:15:00Z",
		},
	}
	if err := store.WriteJSONAtomic(cursorsPath, seedCursors, 0o600); err != nil {
		t.Fatalf("seed trigger_cursors.json: %v", err)
	}

	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-bug5",
		PlanGeneratedAt: planTime.Format(time.RFC3339),
		SalientCount:    1,
		Now:             planTime,
	}); err != nil {
		t.Fatalf("BeginDreamRun: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "MEMORY.md"), []byte("# Memory\n- updated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CommitDreamRunCAS(vaultDir, "conv-bug5", "memory: commit", "full", "ok", commitTime); err != nil {
		t.Fatalf("CommitDreamRunCAS: %v", err)
	}

	// 1. EvaluateDreamLiveness exposes wall-clock CommittedAt separately from PlanGeneratedAt LastCommittedAt.
	rep := EvaluateDreamLiveness(vaultDir, commitTime.Add(time.Minute))
	if rep.LastCommittedAt != planTime.Format(time.RFC3339) {
		t.Fatalf("LastCommittedAt = %q, want %q", rep.LastCommittedAt, planTime.Format(time.RFC3339))
	}
	if rep.CommittedAt != commitTime.Format(time.RFC3339) {
		t.Fatalf("CommittedAt = %q, want %q", rep.CommittedAt, commitTime.Format(time.RFC3339))
	}

	// 2. sleep-consolidate error fields were reset while preserving its other fields and sibling cursors.
	raw, err := os.ReadFile(cursorsPath)
	if err != nil {
		t.Fatalf("read trigger_cursors.json: %v", err)
	}
	var got map[string]map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal trigger_cursors.json: %v", err)
	}
	sleep := got["sleep-consolidate"]
	if sleep == nil {
		t.Fatalf("sleep-consolidate entry disappeared: %+v", got)
	}
	if sleep["consecutiveErrors"] != float64(0) || sleep["lastError"] != "" || sleep["lastErrorAt"] != "" || sleep["lastStatus"] != "ok" {
		t.Fatalf("expected sleep-consolidate error fields reset, got: %+v", sleep)
	}
	if sleep["lastCronSlot"] != "2026-12-16T07:30" || sleep["lastStdoutSha256"] != "abc123" || sleep["skipsCount"] != float64(2) || sleep["customExtra"] != "preserve-me" {
		t.Fatalf("expected non-error fields preserved on sleep-consolidate, got: %+v", sleep)
	}
	sibling := got["gmail-inbox-watch"]
	if sibling == nil || sibling["consecutiveErrors"] != float64(2) || sibling["lastError"] != "sibling failure" || sibling["lastStatus"] != "error" {
		t.Fatalf("expected sibling cursor untouched, got: %+v", sibling)
	}

	// 3. When CommitVault fails (non-git dir), CommitDreamRunCAS must NOT reset sleep-consolidate errors.
	noGitVault := t.TempDir()
	_ = os.MkdirAll(filepath.Join(noGitVault, "memory"), 0o700)
	noGitCursorsPath := filepath.Join(noGitVault, "memory", "trigger_cursors.json")
	if err := store.WriteJSONAtomic(noGitCursorsPath, seedCursors, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BeginDreamRun(noGitVault, BeginDreamRunOptions{
		HolderConvID:    "conv-fail",
		PlanGeneratedAt: planTime.Format(time.RFC3339),
		Now:             planTime,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CommitDreamRunCAS(noGitVault, "conv-fail", "memory: fail", "full", "", commitTime); err == nil {
		t.Fatalf("expected CommitDreamRunCAS failure in non-git dir")
	}
	failCursors := kernel.LoadTriggerCursors(noGitVault)
	if failCursors["sleep-consolidate"].ConsecutiveErrors != 3 {
		t.Fatalf("failed CommitDreamRunCAS must not clear consecutiveErrors, got %+v", failCursors["sleep-consolidate"])
	}

	// 4. When trigger_cursors.json does not exist, CommitDreamRunCAS must not create it.
	freshVault := initTestGitVault(t)
	if _, err := BeginDreamRun(freshVault, BeginDreamRunOptions{
		HolderConvID:    "conv-fresh",
		PlanGeneratedAt: planTime.Format(time.RFC3339),
		Now:             planTime,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CommitDreamRunCAS(freshVault, "conv-fresh", "memory: fresh", "full", "", commitTime); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(freshVault, "memory", "trigger_cursors.json")); !os.IsNotExist(err) {
		t.Fatalf("expected CommitDreamRunCAS not to create trigger_cursors.json when absent, err=%v", err)
	}
}

func TestBuildDreamPlanBatchExclusionParityAndTokensCoexistence(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	// Coexisting non-marker JSON in private/taint (e.g., brief_reader_tokens.json) must NOT trigger fail-closed.
	taintDir := filepath.Join(vaultDir, "private", "taint")
	if err := os.MkdirAll(taintDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taintDir, "brief_reader_tokens.json"), []byte(`{"tokens":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	writeHotJournal := func(convID string, ts time.Time, tainted bool) {
		jDir := filepath.Join(vaultDir, "memory", "journal", ts.Format("2006-01-02"))
		_ = os.MkdirAll(jDir, 0o700)
		b, _ := json.Marshal(JournalRecord{
			ConversationID: convID,
			ExecutionNum:   1,
			Timestamp:      ts.Format(time.RFC3339),
			TaintedSession: tainted,
			UserPrompt:     "Remember this architecture rule",
		})
		_ = os.WriteFile(filepath.Join(jDir, convID+".json"), b, 0o600)
	}

	// 1. Clean interactive conversation (must remain salient).
	writeHotJournal("conv-clean", now.Add(-1*time.Hour), false)
	// 2. Marker-tainted conversation (excluded).
	writeHotJournal("conv-marker-tainted", now.Add(-1*time.Hour), false)
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{ConvID: "conv-marker-tainted", Source: "gmail:read"}); err != nil {
		t.Fatal(err)
	}
	// 3. Ledger-only tainted conversation (marker removed; ledger failover must still exclude).
	writeHotJournal("conv-ledger-tainted", now.Add(-1*time.Hour), false)
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{ConvID: "conv-ledger-tainted", Source: "gchat:read"}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(taintDir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") && e.Name() != "brief_reader_tokens.json" {
			raw, _ := os.ReadFile(filepath.Join(taintDir, e.Name()))
			if strings.Contains(string(raw), "conv-ledger-tainted") {
				_ = os.Remove(filepath.Join(taintDir, e.Name()))
			}
		}
	}
	// 4. Cold-archived tainted journal (case-insensitive convID match).
	archDir := filepath.Join(vaultDir, "memory", "journal", "archive")
	_ = os.MkdirAll(archDir, 0o700)
	cb, _ := json.Marshal(JournalRecord{
		ConversationID: "CONV-ARCHIVE-TAINTED",
		ExecutionNum:   1,
		Timestamp:      now.Add(-72 * time.Hour).Format(time.RFC3339),
		TaintedSession: true,
	})
	_ = os.WriteFile(filepath.Join(archDir, "2026-12.jsonl"), append(cb, '\n'), 0o600)
	writeHotJournal("conv-archive-tainted", now.Add(-1*time.Hour), false)

	// 5. Cold-archived ephemeral task vs hot non-ephemeral override.
	writeHotJournal("conv-cold-ephemeral", now.Add(-1*time.Hour), false)
	writeHotJournal("conv-hot-wins", now.Add(-1*time.Hour), false)
	cold1, _ := json.Marshal(kernel.ActiveTask{TaskSlug: "t-cold-eph", ConversationID: "conv-cold-ephemeral", Ephemeral: true})
	cold2, _ := json.Marshal(kernel.ActiveTask{TaskSlug: "t-cold-override", ConversationID: "conv-hot-wins", Ephemeral: true})
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "tasks_archive.jsonl"), append(append(cold1, '\n'), append(cold2, '\n')...), 0o600)
	hotTasks, _ := json.Marshal([]kernel.ActiveTask{{TaskSlug: "t-hot-wins", ConversationID: "conv-hot-wins", Ephemeral: false, Status: "active"}})
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "tasks.json"), hotTasks, 0o600)

	plan, err := BuildDreamPlan(vaultDir, DreamPlanOptions{Since: now.Add(-24 * time.Hour), Now: now, Limit: 15, Compact: true})
	if err != nil {
		t.Fatalf("BuildDreamPlan failed: %v", err)
	}
	got := make(map[string]bool)
	for _, sc := range plan.SalientConversations {
		got[sc.ConversationID] = true
	}
	if !got["conv-clean"] || !got["conv-hot-wins"] {
		t.Fatalf("expected conv-clean and conv-hot-wins to be salient, got: %+v", plan.SalientConversations)
	}
	for _, forbidden := range []string{"conv-marker-tainted", "conv-ledger-tainted", "conv-archive-tainted", "conv-cold-ephemeral"} {
		if got[forbidden] {
			t.Fatalf("BuildDreamPlan leaked excluded conversation %q: %+v", forbidden, plan.SalientConversations)
		}
	}

	// Corrupt ledger.jsonl must fail closed in BatchChecker.
	if err := os.WriteFile(filepath.Join(taintDir, "ledger.jsonl"), []byte("{not-valid-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !taint.NewBatchChecker(vaultDir).IsTainted("conv-clean") {
		t.Fatalf("expected corrupt ledger.jsonl to fail closed in taint.BatchChecker")
	}
}

func TestCommitVaultReclaimsStaleIndexLockAndRespectsFreshLock(t *testing.T) {
	vaultDir := initTestGitVault(t)
	lockPath := filepath.Join(vaultDir, ".git", "index.lock")
	if err := os.WriteFile(filepath.Join(vaultDir, "MEMORY.md"), []byte("# Memory\n- updated\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Fresh index.lock (< DefaultStaleGitIndexLockTTL) must NOT be deleted and CommitVault must fail.
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CommitVault(vaultDir, "fresh-lock-should-fail"); err == nil {
		t.Fatalf("expected CommitVault to fail while a fresh .git/index.lock exists")
	}
	if _, err := os.Lstat(lockPath); err != nil {
		t.Fatalf("fresh .git/index.lock must not be removed: %v", err)
	}

	// 2. Symlink index.lock (even pointing to an old file) must NEVER be removed.
	_ = os.Remove(lockPath)
	decoy := filepath.Join(t.TempDir(), "old-decoy")
	if err := os.WriteFile(decoy, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	staleTS := time.Now().Add(-(DefaultStaleGitIndexLockTTL + 5*time.Minute))
	_ = os.Chtimes(decoy, staleTS, staleTS)
	if err := os.Symlink(decoy, lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := CommitVault(vaultDir, "symlink-lock-should-fail"); err == nil {
		t.Fatalf("expected CommitVault to fail when .git/index.lock is a symlink")
	}
	if info, err := os.Lstat(lockPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink .git/index.lock must remain untouched: info=%v err=%v", info, err)
	}
	_ = os.Remove(lockPath)

	// 3. Stale regular index.lock (>= DefaultStaleGitIndexLockTTL) is reclaimed and CommitVault succeeds.
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(lockPath, staleTS, staleTS); err != nil {
		t.Fatal(err)
	}
	committed, err := CommitVault(vaultDir, "chore(memory): recover stale index lock")
	if err != nil || !committed {
		t.Fatalf("expected CommitVault to reclaim stale index.lock and commit, committed=%v err=%v", committed, err)
	}
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale index.lock to be removed, err=%v", err)
	}
}

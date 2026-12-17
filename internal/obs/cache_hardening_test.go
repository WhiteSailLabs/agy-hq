package obs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
)

func TestObsDiskCachesPermissionsInPlaceInvalidationAndBrainFallback(t *testing.T) {
	forceDiskCachesForTest.Store(true)
	defer forceDiskCachesForTest.Store(false)

	vaultDir := t.TempDir()
	brainDir := filepath.Join(t.TempDir(), "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	// 1. Create a journal file in a date bucket, backdated past 50ms clock guard.
	dateDir := filepath.Join(vaultDir, "memory", "journal", "2026-12-01")
	if err := os.MkdirAll(dateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	jPath := filepath.Join(dateDir, "conv-a-1.json")
	convATr := filepath.Join(t.TempDir(), "transcript.jsonl")
	if err := os.WriteFile(convATr, []byte(`{"step_index":1,"type":"USER_INPUT","created_at":"2026-12-01T10:00:00Z","content":"hi"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeJournal := func(model string, mod time.Time) {
		raw, _ := json.Marshal(map[string]interface{}{
			"timestamp":      "2026-12-01T10:00:00Z",
			"conversationId": "conv-a",
			"executionNum":   1,
			"transcriptPath": convATr,
			"modelName":      model,
		})
		if err := os.WriteFile(jPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(jPath, mod, mod)
	}
	past := time.Now().Add(-5 * time.Second)
	writeJournal("gemini-4-hydrogen-medium", past)
	_ = os.Chtimes(dateDir, past, past)

	jCache := make(map[string]journalDateCacheEntry)
	aCache := make(map[string]journalArchiveCacheEntry)
	cands, dirty := discoverTranscriptsCached(vaultDir, jCache, aCache)
	if !dirty || len(cands) != 1 || cands[0].modelHint != "gemini-4-hydrogen-medium" {
		t.Fatalf("expected initial discovery with model hint, got dirty=%v cands=%+v", dirty, cands)
	}
	saveJournalHintsDiskCache(vaultDir, jCache, aCache)

	hintsPath := journalHintsCacheFilePath(vaultDir)
	st, err := os.Stat(hintsPath)
	if err != nil {
		t.Fatalf("expected journal_hints_cache.json to exist: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected journal_hints_cache.json mode 0600, got %04o", st.Mode().Perm())
	}

	// In-place rewrite (preserving dateDir mtime) must invalidate the cached bucket.
	t2 := time.Now().Add(-2 * time.Second)
	writeJournal("gemini-4-neon-high", t2)
	_ = os.Chtimes(dateDir, past, past)

	jCache2, aCache2 := loadJournalHintsDiskCache(vaultDir)
	cands2, dirty2 := discoverTranscriptsCached(vaultDir, jCache2, aCache2)
	if !dirty2 || len(cands2) != 1 || cands2[0].modelHint != "gemini-4-neon-high" {
		t.Fatalf("expected in-place journal rewrite to invalidate hints cache, got dirty=%v cands=%+v", dirty2, cands2)
	}

	// 2. Test GetFrontDeskContextStatus resolving via brainDir/<convID> when ArtifactDir is empty.
	fdConvID := "11111111-2222-3333-4444-555555555555"
	if err := kernel.SetFrontDesk(vaultDir, fdConvID, ""); err != nil {
		t.Fatal(err)
	}
	trDir := filepath.Join(brainDir, fdConvID, ".system_generated", "logs")
	if err := os.MkdirAll(trDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trFile := filepath.Join(trDir, "transcript.jsonl")
	trLines := `{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":"2026-12-05T10:00:00Z","content":"hello"}` + "\n" +
		`{"step_index":1,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-12-05T10:00:02Z","input_tokens":75000,"cache_read_tokens":100000,"output_tokens":500,"content":"done"}` + "\n"
	if err := os.WriteFile(trFile, []byte(trLines), 0o600); err != nil {
		t.Fatal(err)
	}
	toks, _, nudge := GetFrontDeskContextStatus(vaultDir, "")
	if toks < 160000 || nudge == "" {
		t.Fatalf("expected brainDir fallback to detect high context tokens (>=160k) and nudge, got toks=%d nudge=%q", toks, nudge)
	}

	// 3. Test summary_cache.json permissions (0600) and RuntimeMetrics cross-process visibility in daemon mode.
	stopDaemon := metrics.EnableDaemonMode(vaultDir, 50*time.Millisecond)
	defer stopDaemon()
	now := time.Now().UTC()
	if err := os.MkdirAll(metrics.MetricsDir(vaultDir), 0o700); err != nil {
		t.Fatal(err)
	}
	extRec := `{"ts":"` + now.Format("2006-01-02T15:04:05.000Z") + `","k":"timer","name":"hook.pre_tool","v":9.5,"u":"ms","ok":true}` + "\n"
	if err := os.WriteFile(metrics.DailyFilePath(vaultDir, now), []byte(extRec), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := BuildDashboardSummary(vaultDir, now)
	if sum.RuntimeMetrics == nil || sum.RuntimeMetrics.TotalRecords == 0 {
		t.Fatalf("expected BuildDashboardSummary to include cross-process disk metrics under daemon mode, got %+v", sum.RuntimeMetrics)
	}
	stSum, err := os.Stat(obsSummaryCacheFilePath(vaultDir))
	if err != nil {
		t.Fatalf("expected summary_cache.json to exist: %v", err)
	}
	if stSum.Mode().Perm() != 0o600 {
		t.Fatalf("expected summary_cache.json mode 0600, got %04o", stSum.Mode().Perm())
	}
}

func TestDaemonIndexModeDebouncesAndFlushes(t *testing.T) {
	vaultDir := t.TempDir()
	brainDir := filepath.Join(t.TempDir(), "brain")
	t.Setenv("HQ_BRAIN_DIR", brainDir)

	convID := "22222222-3333-4444-5555-666666666666"
	trDir := filepath.Join(brainDir, convID, ".system_generated", "logs")
	if err := os.MkdirAll(trDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trFile := filepath.Join(trDir, "transcript.jsonl")
	line1 := `{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":"2026-12-05T10:00:00Z","content":"one"}` + "\n"
	if err := os.WriteFile(trFile, []byte(line1), 0o600); err != nil {
		t.Fatal(err)
	}

	stop := EnableDaemonIndexMode(vaultDir, time.Hour)
	defer stop()

	// Initial index save runs immediately when index.json does not yet exist.
	if _, err := LoadOrRefreshIndex(vaultDir); err != nil {
		t.Fatalf("initial LoadOrRefreshIndex: %v", err)
	}
	idxPath := obsIndexFilePath(vaultDir)
	st1, err := os.Stat(idxPath)
	if err != nil {
		t.Fatalf("stat index.json after initial load: %v", err)
	}

	// Second transcript append updates in-memory index but defers disk rewrite within saveInterval.
	time.Sleep(15 * time.Millisecond)
	line2 := `{"step_index":1,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-12-05T10:00:02Z","input_tokens":1200,"output_tokens":300,"content":"two"}` + "\n"
	if err := os.WriteFile(trFile, []byte(line1+line2), 0o600); err != nil {
		t.Fatal(err)
	}
	idx2, err := LoadOrRefreshIndex(vaultDir)
	if err != nil {
		t.Fatalf("second LoadOrRefreshIndex: %v", err)
	}
	if got := idx2.Conversations[convID].Self.InputTokens; got != 1200 {
		t.Fatalf("expected live in-memory inputTokens=1200, got %d", got)
	}
	st2, err := os.Stat(idxPath)
	if err != nil {
		t.Fatalf("stat index.json after deferred load: %v", err)
	}
	if st2.ModTime().UnixNano() != st1.ModTime().UnixNano() || st2.Size() != st1.Size() {
		t.Fatalf("expected deferred index.json write within saveInterval (before=%d/%d after=%d/%d)", st1.Size(), st1.ModTime().UnixNano(), st2.Size(), st2.ModTime().UnixNano())
	}

	// Explicit flush persists the deferred update via streaming atomic write.
	if err := FlushDirtyIndexes(vaultDir); err != nil {
		t.Fatalf("FlushDirtyIndexes: %v", err)
	}
	diskIdx := loadCachedIndex(vaultDir)
	if got := diskIdx.Conversations[convID].Self.InputTokens; got != 1200 {
		t.Fatalf("expected flushed disk inputTokens=1200, got %d", got)
	}
}

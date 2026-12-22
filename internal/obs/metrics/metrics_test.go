package metrics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSpanCounterGaugeFlushAndAggregate(t *testing.T) {
	vaultDir := t.TempDir()

	// Emit timers with sub-phases and non-PII attributes (plus verify PII-like attrs are stripped).
	for i, ms := range []float64{10, 20, 30, 40, 100} {
		sp := Begin(vaultDir, "hook.stop",
			Attr("role", "task"),
			Attr("email_leak", "user@example.com"),
			Attr("path_leak", "/tmp/secret/file"),
		)
		sp.Mark("handler_ms", ms*0.3)
		sp.Mark("console_sync_ms", ms*0.7)
		sp.End(nil)
		// Also emit direct Observe for deterministic percentile test.
		Observe(vaultDir, "cli.status", ms, i < 4, Attr("cmd", "status"))
	}
	Count(vaultDir, "obs.summary_cache", 8, Attr("result", "hit"))
	Count(vaultDir, "obs.summary_cache", 2, Attr("result", "miss"))
	Gauge(vaultDir, "obs.index.bytes", 4200000, "bytes")

	FlushVault(vaultDir)

	now := time.Now().UTC()
	dayFile := DailyFilePath(vaultDir, now)
	if _, err := os.Stat(dayFile); err != nil {
		t.Fatalf("expected daily metrics file %s: %v", dayFile, err)
	}

	recs := ReadRecords(vaultDir, now.Add(-1*time.Hour), now)
	if len(recs) != 13 {
		t.Fatalf("expected 13 records, got %d", len(recs))
	}
	for _, r := range recs {
		if _, bad := r.Attrs["email_leak"]; bad {
			t.Fatalf("expected email-like attribute to be stripped: %+v", r.Attrs)
		}
		if _, bad := r.Attrs["path_leak"]; bad {
			t.Fatalf("expected path-like attribute to be stripped: %+v", r.Attrs)
		}
	}

	rep := Aggregate(recs, QueryOptions{
		Since:        now.Add(-1 * time.Hour),
		SlowestLimit: 3,
		SLORules:     DefaultSLORules(),
	})
	if rep.TotalRecords != 13 {
		t.Fatalf("expected TotalRecords=13, got %d", rep.TotalRecords)
	}

	var statusSum *MetricSummary
	var cacheSum *MetricSummary
	for i := range rep.Metrics {
		switch rep.Metrics[i].Name {
		case "cli.status":
			statusSum = &rep.Metrics[i]
		case "obs.summary_cache":
			cacheSum = &rep.Metrics[i]
		}
	}
	if statusSum == nil {
		t.Fatalf("missing cli.status summary")
	}
	if statusSum.P50 != 30 || statusSum.Max != 100 || statusSum.OKCount != 4 || statusSum.ErrorCount != 1 {
		t.Fatalf("unexpected cli.status stats: %+v", *statusSum)
	}
	if cacheSum == nil || cacheSum.Sum != 10 || cacheSum.ByAttr["result=hit"] != 8 {
		t.Fatalf("unexpected cache summary: %+v", cacheSum)
	}

	sloByID := make(map[string]SLOResult)
	for _, s := range rep.SLOs {
		sloByID[s.ID] = s
	}
	if sloByID["cli-status-p95"].Status != "WARN" {
		t.Fatalf("expected cli-status-p95 WARN (p95=88 > 50), got %+v", sloByID["cli-status-p95"])
	}
	// obs.summary_cache has 2 counter records (< MinSamples 5), so NO_DATA; test with explicit MinSamples=2:
	customSLOs := EvaluateSLOs(rep.Metrics, []SLORule{
		{ID: "cache-hit", Label: "Cache Hit", Metric: "obs.summary_cache", Kind: KindCounter, Stat: "ratio_min", Threshold: 80, Unit: "%", AttrKey: "result", AttrValue: "hit", MinSamples: 2},
	})
	if len(customSLOs) != 1 || customSLOs[0].Status != "PASS" || customSLOs[0].Observed != 80 {
		t.Fatalf("expected cache-hit PASS at 80%%, got %+v", customSLOs)
	}
}

func TestPruneOldFilesAndDaemonCrossProcessVisibility(t *testing.T) {
	vaultDir := t.TempDir()
	dir := MetricsDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	oldFile := filepath.Join(dir, "2026-11-10.jsonl")
	recentFile := filepath.Join(dir, "2026-12-04.jsonl")
	_ = os.WriteFile(oldFile, []byte("{}\n"), 0o600)
	_ = os.WriteFile(recentFile, []byte("{}\n"), 0o600)

	removed := PruneOldFiles(vaultDir, 14, now)
	if removed != 1 {
		t.Fatalf("expected 1 pruned file, got %d", removed)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatalf("expected old file removed")
	}
	if _, err := os.Stat(recentFile); err != nil {
		t.Fatalf("expected recent file kept: %v", err)
	}

	// Simulate an external hook process writing a record directly to disk while daemon mode is active.
	stop1 := EnableDaemonMode(vaultDir, 50*time.Millisecond)
	stop2 := EnableDaemonMode(vaultDir, 50*time.Millisecond)
	defer stop2()
	// Calling superseded stop1 must not cancel stop2.
	stop1()

	curNow := time.Now().UTC()
	todayFile := DailyFilePath(vaultDir, curNow)
	extLine := `{"ts":"` + curNow.Format("2006-01-02T15:04:05.000Z") + `","k":"timer","name":"hook.pre_tool","v":11.5,"u":"ms","ok":true}` + "\n"
	if err := os.WriteFile(todayFile, []byte(extLine), 0o600); err != nil {
		t.Fatal(err)
	}
	// Also emit an in-process daemon record (not yet flushed).
	Observe(vaultDir, "daemon.fast_tick", 12.5, true)

	// ReadRecords must see BOTH the external disk record AND the unflushed daemon record.
	recs := ReadRecords(vaultDir, curNow.Add(-1*time.Minute), curNow)
	seen := make(map[string]bool)
	for _, r := range recs {
		seen[r.Name] = true
	}
	if !seen["hook.pre_tool"] || !seen["daemon.fast_tick"] {
		t.Fatalf("expected both external hook.pre_tool and in-process daemon.fast_tick, got %+v", recs)
	}

	// Append an oversized (>512KB) corrupted line followed by a valid record and verify incremental tail cache survives.
	f, err := os.OpenFile(todayFile, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(strings.Repeat("x", maxMetricLineBytes+128) + "\n")
	_, _ = f.WriteString(`{"ts":"` + curNow.Add(time.Second).Format("2006-01-02T15:04:05.000Z") + `","k":"timer","name":"cli.status","v":14.2,"u":"ms","ok":true}` + "\n")
	_ = f.Close()

	recs2 := ReadRecords(vaultDir, curNow.Add(-1*time.Minute), curNow.Add(2*time.Second))
	foundCLI := false
	for _, r := range recs2 {
		if r.Name == "cli.status" {
			foundCLI = true
		}
	}
	if !foundCLI {
		t.Fatalf("expected cli.status after oversized line in incremental tail read, got %+v", recs2)
	}
}

func TestStrictAttrSanitizerAndTimestampOrdering(t *testing.T) {
	badVals := []string{
		"Jane Doe",              // space / name
		"+1-555-0100 ",          // '+' rejected
		"user@example.com",      // email
		"/tmp/example/secret",   // path
		"foo\x1b[31mbar",        // ANSI escape
		"abc\x00def",            // NUL
		"abc\u202edef",          // bidi override
		strings.Repeat("a", 49), // >48 bytes
		"valid_but_unicode_é",   // non-ASCII
	}
	for _, v := range badVals {
		if got := sanitizeAttrValue(v); got != "" {
			t.Fatalf("expected unsafe attr %q to be dropped, got %q", v, got)
		}
	}
	goodVals := []string{"task", "ls", "hit", "gchat:core-eng", "gemini-4-neon-medium", "v0.1.0"}
	for _, v := range goodVals {
		if got := sanitizeAttrValue(v); got != v {
			t.Fatalf("expected safe attr %q to pass unchanged, got %q", v, got)
		}
	}

	// Mixed timezone formats must order Latest chronologically, not lexicographically.
	rep := Aggregate([]Record{
		{Timestamp: "2026-12-05T10:00:00-08:00", Kind: KindGauge, Name: "agent.context.tokens", Value: 50000, Unit: "tokens"},
		{Timestamp: "2026-12-05T17:00:00Z", Kind: KindGauge, Name: "agent.context.tokens", Value: 20000, Unit: "tokens"},
	}, QueryOptions{})
	if len(rep.Metrics) != 1 || rep.Metrics[0].Latest != 50000 {
		t.Fatalf("expected Latest=50000 (18:00Z > 17:00Z), got %+v", rep.Metrics)
	}
}

func TestDisabledViaEnv(t *testing.T) {
	t.Setenv("HQ_TELEMETRY", "0")
	vaultDir := t.TempDir()
	Observe(vaultDir, "cli.status", 5.0, true)
	FlushVault(vaultDir)
	if recs := ReadRecords(vaultDir, time.Time{}, time.Now()); len(recs) != 0 {
		t.Fatalf("expected 0 records when disabled, got %d", len(recs))
	}
}

func TestTwoTierDailyCapProtectsCriticalMetricsAndEmitsSingleSentinel(t *testing.T) {
	origGen := generalDailyFileBytes
	origMax := maxDailyFileBytes
	generalDailyFileBytes = 1024
	maxDailyFileBytes = 2560
	t.Cleanup(func() {
		generalDailyFileBytes = origGen
		maxDailyFileBytes = origMax
	})

	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// 1. Fill past generalDailyFileBytes (1024 B) with non-critical lock_wait records.
	for i := 0; i < 12; i++ {
		Observe(vaultDir, "store.lock_wait", 12.5, true, Attr("rank", "40"))
	}
	FlushVault(vaultDir)

	dayPath := DailyFilePath(vaultDir, now)
	st, err := os.Stat(dayPath)
	if err != nil {
		t.Fatalf("stat day file: %v", err)
	}
	if st.Size() < generalDailyFileBytes {
		t.Fatalf("expected file size >= %d after initial fill, got %d", generalDailyFileBytes, st.Size())
	}
	if DailyGeneralCapHit(vaultDir, now) {
		t.Fatalf("expected DailyGeneralCapHit=false before any record is shed")
	}

	// 2. Subsequent flushes mixing non-critical and critical metrics:
	//    - non-critical records MUST be shed,
	//    - critical metrics (proactive.funnel.*, daemon.*, channel.*) MUST persist,
	//    - obs.metrics.cap_reached sentinel MUST be emitted exactly ONCE across multiple flushes.
	for round := 0; round < 3; round++ {
		Observe(vaultDir, "store.lock_wait", 99.0, true, Attr("rank", "40"))
		Observe(vaultDir, "hook.pre_tool", 15.0, true)
		Count(vaultDir, "proactive.funnel.enqueued", 1)
		Count(vaultDir, "proactive.funnel.triaged", 1)
		Observe(vaultDir, "daemon.fast_tick", 10.0, true)
		Count(vaultDir, "channel.inbound", 1)
		FlushVault(vaultDir)
	}

	if !DailyGeneralCapHit(vaultDir, now) {
		t.Fatalf("expected DailyGeneralCapHit=true after general cap shedding")
	}

	recs := ReadRecords(vaultDir, now.Add(-1*time.Hour), now.Add(time.Minute))
	counts := make(map[string]int)
	for _, r := range recs {
		counts[r.Name]++
	}
	if counts["store.lock_wait"] != 12 {
		t.Fatalf("expected non-critical store.lock_wait shed past general cap (stay 12), got %d", counts["store.lock_wait"])
	}
	if counts["hook.pre_tool"] != 0 {
		t.Fatalf("expected non-critical hook.pre_tool shed past general cap, got %d", counts["hook.pre_tool"])
	}
	if counts["proactive.funnel.enqueued"] != 3 || counts["proactive.funnel.triaged"] != 3 {
		t.Fatalf("expected all proactive.funnel.* records preserved in critical reserve, got %+v", counts)
	}
	if counts["daemon.fast_tick"] != 3 || counts["channel.inbound"] != 3 {
		t.Fatalf("expected daemon.* and channel.* preserved in critical reserve, got %+v", counts)
	}
	if counts["obs.metrics.cap_reached"] != 1 {
		t.Fatalf("expected obs.metrics.cap_reached emitted exactly ONCE, got %d", counts["obs.metrics.cap_reached"])
	}

	// 3. Exhaust hard ceiling (maxDailyFileBytes = 2560 B) -> fail-open drops even critical records.
	for i := 0; i < 20; i++ {
		Count(vaultDir, "proactive.funnel.polled", 1)
		FlushVault(vaultDir)
	}
	recsAfterHard := ReadRecords(vaultDir, now.Add(-1*time.Hour), now.Add(time.Minute))
	polledCount := 0
	for _, r := range recsAfterHard {
		if r.Name == "proactive.funnel.polled" {
			polledCount++
		}
	}
	if polledCount == 20 {
		t.Fatalf("expected hard ceiling maxDailyFileBytes to eventually stop writes, got all 20 records")
	}

	// 4. PruneOldFiles cleans up old .cap_hit markers alongside old .jsonl files without inflating removed count.
	dir := MetricsDir(vaultDir)
	oldDate := now.AddDate(0, 0, -20).Format("2006-01-02")
	oldJSONL := filepath.Join(dir, oldDate+".jsonl")
	oldCapHit := filepath.Join(dir, oldDate+".cap_hit")
	_ = os.WriteFile(oldJSONL, []byte("{}\n"), 0o600)
	_ = os.WriteFile(oldCapHit, []byte("2026-11-01T00:00:00Z\n"), 0o600)

	removed := PruneOldFiles(vaultDir, 14, now)
	if removed != 1 {
		t.Fatalf("expected PruneOldFiles removed=1 (.jsonl count), got %d", removed)
	}
	if _, err := os.Stat(oldCapHit); !os.IsNotExist(err) {
		t.Fatalf("expected old .cap_hit marker pruned alongside old .jsonl")
	}
	if !DailyGeneralCapHit(vaultDir, now) {
		t.Fatalf("expected today's .cap_hit marker preserved by PruneOldFiles")
	}
}

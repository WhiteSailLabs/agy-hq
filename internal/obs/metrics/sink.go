package metrics

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRetentionDays controls how many days of daily metrics JSONL files are retained.
	DefaultRetentionDays = 14
	// GeneralDailyFileBytes caps general/high-volume telemetry (hooks, lock waits, HTTP, console)
	// per UTC day file. Once reached, non-critical records are shed while low-volume critical
	// operational metrics continue writing into CriticalDailyReserveBytes.
	GeneralDailyFileBytes int64 = 28 * 1024 * 1024
	// CriticalDailyReserveBytes reserves dedicated daily headroom above GeneralDailyFileBytes
	// exclusively for low-volume critical metrics (proactive.funnel.*, daemon.*, channel.*, obs.metrics.*).
	CriticalDailyReserveBytes int64 = 4 * 1024 * 1024
	// MaxDailyFileBytes is the hard daily ceiling (GeneralDailyFileBytes + CriticalDailyReserveBytes)
	// preventing runaway disk growth (fail-open).
	MaxDailyFileBytes int64 = GeneralDailyFileBytes + CriticalDailyReserveBytes
	// batchAutoFlushCount triggers an automatic write when a process buffers this many records.
	batchAutoFlushCount = 64
)

type vaultBuffer struct {
	pending []Record
}

var (
	sinkMu                sync.Mutex
	flushMu               sync.Mutex
	pendingByV            = make(map[string]*vaultBuffer)
	daemonStopChs         = make(map[string]chan struct{})
	generalDailyFileBytes = GeneralDailyFileBytes
	maxDailyFileBytes     = MaxDailyFileBytes
	// OnCapReached is an optional host callback invoked once per UTC day when general telemetry shedding begins.
	OnCapReached func(vaultDir, tier, dateKey string)
)

// IsCriticalMetric reports whether name belongs to a low-volume operational/funnel metric family
// protected by CriticalDailyReserveBytes once GeneralDailyFileBytes is reached.
func IsCriticalMetric(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(n, "proactive.funnel.") ||
		strings.HasPrefix(n, "daemon.") ||
		strings.HasPrefix(n, "channel.") ||
		strings.HasPrefix(n, "obs.metrics.")
}

// DailyCapHitMarkerPath returns `<vault>/memory/obs/metrics/YYYY-MM-DD.cap_hit` for day.
func DailyCapHitMarkerPath(vaultDir string, day time.Time) string {
	return filepath.Join(MetricsDir(vaultDir), day.UTC().Format("2006-01-02")+".cap_hit")
}

// DailyGeneralCapHit reports whether general telemetry shedding occurred on day's UTC metrics file.
func DailyGeneralCapHit(vaultDir string, day time.Time) bool {
	if strings.TrimSpace(vaultDir) == "" {
		return false
	}
	if day.IsZero() {
		day = time.Now().UTC()
	}
	_, err := os.Stat(DailyCapHitMarkerPath(vaultDir, day))
	return err == nil
}

func claimCapReachedMarker(dir, dateKey string) bool {
	marker := filepath.Join(dir, dateKey+".cap_hit")
	f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	_, _ = f.WriteString(time.Now().UTC().Format(time.RFC3339) + "\n")
	_ = f.Close()
	return true
}

// MetricsDir returns `<vault>/memory/obs/metrics`.
func MetricsDir(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "obs", "metrics")
}

// DailyFilePath returns `<vault>/memory/obs/metrics/YYYY-MM-DD.jsonl` for day.
func DailyFilePath(vaultDir string, day time.Time) string {
	return filepath.Join(MetricsDir(vaultDir), day.UTC().Format("2006-01-02")+".jsonl")
}

func emitRecord(vaultDir string, rec Record) {
	cleanV := filepath.Clean(vaultDir)
	var toFlush []Record

	sinkMu.Lock()
	buf := pendingByV[cleanV]
	if buf == nil {
		buf = &vaultBuffer{}
		pendingByV[cleanV] = buf
	}
	buf.pending = append(buf.pending, rec)
	if len(buf.pending) >= batchAutoFlushCount {
		toFlush = buf.pending
		buf.pending = nil
	}
	sinkMu.Unlock()

	if len(toFlush) > 0 {
		flushMu.Lock()
		writeRecordsAppend(cleanV, toFlush)
		flushMu.Unlock()
	}
}

// Flush drains all buffered metric records across all vaults with a single atomic O_APPEND
// write per vault. Call via `defer metrics.Flush()` in CLI/hook entrypoints.
func Flush() {
	flushMu.Lock()
	defer flushMu.Unlock()

	sinkMu.Lock()
	if len(pendingByV) == 0 {
		sinkMu.Unlock()
		return
	}
	snapshot := make(map[string][]Record, len(pendingByV))
	for v, buf := range pendingByV {
		if buf != nil && len(buf.pending) > 0 {
			snapshot[v] = buf.pending
			buf.pending = nil
		}
	}
	sinkMu.Unlock()

	for v, recs := range snapshot {
		writeRecordsAppend(v, recs)
	}
}

// FlushVault drains buffered metric records for a specific vaultDir immediately.
func FlushVault(vaultDir string) {
	if strings.TrimSpace(vaultDir) == "" {
		return
	}
	cleanV := filepath.Clean(vaultDir)
	flushMu.Lock()
	defer flushMu.Unlock()

	sinkMu.Lock()
	var recs []Record
	if buf := pendingByV[cleanV]; buf != nil && len(buf.pending) > 0 {
		recs = buf.pending
		buf.pending = nil
	}
	sinkMu.Unlock()
	if len(recs) > 0 {
		writeRecordsAppend(cleanV, recs)
	}
}

// EnableDaemonMode activates periodic background flushing for long-lived `hq daemon` processes.
// Disk JSONL remains the single source of truth across all processes (hooks, CLI, daemon);
// ReadRecords uses an incremental byte-offset tail cache plus unflushed in-process buffers.
// Returns a stop function that flushes remaining records.
func EnableDaemonMode(vaultDir string, flushInterval time.Duration) func() {
	if strings.TrimSpace(vaultDir) == "" {
		return func() {}
	}
	if flushInterval <= 0 {
		flushInterval = 2 * time.Second
	}
	cleanV := filepath.Clean(vaultDir)

	sinkMu.Lock()
	if prev, ok := daemonStopChs[cleanV]; ok {
		close(prev)
		delete(daemonStopChs, cleanV)
	}
	stopCh := make(chan struct{})
	daemonStopChs[cleanV] = stopCh
	sinkMu.Unlock()

	go func() {
		ticker := time.NewTicker(flushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				FlushVault(cleanV)
			case <-stopCh:
				FlushVault(cleanV)
				return
			}
		}
	}()

	return func() {
		sinkMu.Lock()
		if ch, ok := daemonStopChs[cleanV]; ok && ch == stopCh {
			close(ch)
			delete(daemonStopChs, cleanV)
		}
		sinkMu.Unlock()
		FlushVault(cleanV)
	}
}

// writeRecordsAppend writes one batched O_APPEND payload per UTC date file.
// The daily cap check is intentionally a soft fail-open circuit breaker (no flock),
// assuming a local POSIX filesystem where small O_APPEND writes (< PIPE_BUF) are atomic.
// Once a daily file reaches generalDailyFileBytes, non-critical records are shed while
// critical low-volume metrics (IsCriticalMetric) continue writing up to maxDailyFileBytes.
func writeRecordsAppend(vaultDir string, recs []Record) {
	if len(recs) == 0 || vaultDir == "" {
		return
	}
	if _, err := os.Stat(vaultDir); err != nil {
		return
	}
	dir := MetricsDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	// Group records by UTC date (usually 1 date per batch).
	byDate := make(map[string][]Record, 1)
	for _, rec := range recs {
		dateKey := ""
		if len(rec.Timestamp) >= 10 {
			dateKey = rec.Timestamp[:10]
		} else {
			dateKey = time.Now().UTC().Format("2006-01-02")
		}
		byDate[dateKey] = append(byDate[dateKey], rec)
	}

	genCap := generalDailyFileBytes
	if genCap <= 0 {
		genCap = GeneralDailyFileBytes
	}
	hardCap := maxDailyFileBytes
	if hardCap < genCap {
		hardCap = genCap
	}

	for dateKey, dateRecs := range byDate {
		if len(dateRecs) == 0 {
			continue
		}
		path := filepath.Join(dir, dateKey+".jsonl")
		var curSize int64
		if st, err := os.Stat(path); err == nil {
			curSize = st.Size()
		}
		if curSize >= hardCap {
			continue // hard daily cap circuit breaker (fail-open)
		}
		overGeneral := curSize >= genCap

		var buf bytes.Buffer
		droppedNonCritical := false
		for _, rec := range dateRecs {
			if overGeneral && !IsCriticalMetric(rec.Name) {
				droppedNonCritical = true
				continue
			}
			b, err := json.Marshal(rec)
			if err != nil {
				continue
			}
			buf.Write(b)
			buf.WriteByte('\n')
		}
		if droppedNonCritical && claimCapReachedMarker(dir, dateKey) {
			sentinel := Record{
				Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
				Kind:      KindCounter,
				Name:      "obs.metrics.cap_reached",
				Value:     1,
				Unit:      "count",
				Attrs:     map[string]string{"tier": "general"},
			}
			if sb, err := json.Marshal(sentinel); err == nil {
				buf.Write(sb)
				buf.WriteByte('\n')
			}
			if cb := OnCapReached; cb != nil {
				cb(vaultDir, "general", dateKey)
			}
		}
		if buf.Len() == 0 {
			continue
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			continue
		}
		_, _ = f.Write(buf.Bytes())
		_ = f.Close()
	}
}

// PruneOldFiles removes daily metrics JSONL files (and companion .cap_hit markers) strictly older than keepDays (default 14).
func PruneOldFiles(vaultDir string, keepDays int, now time.Time) int {
	if strings.TrimSpace(vaultDir) == "" {
		return 0
	}
	if keepDays <= 0 {
		keepDays = DefaultRetentionDays
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cutoff := now.AddDate(0, 0, -keepDays).Format("2006-01-02")
	dir := MetricsDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".jsonl") {
			datePart := strings.TrimSuffix(name, ".jsonl")
			if len(datePart) == 10 && datePart < cutoff {
				if os.Remove(filepath.Join(dir, name)) == nil {
					removed++
				}
			}
		} else if strings.HasSuffix(name, ".cap_hit") {
			datePart := strings.TrimSuffix(name, ".cap_hit")
			if len(datePart) == 10 && datePart < cutoff {
				_ = os.Remove(filepath.Join(dir, name))
			}
		}
	}
	return removed
}

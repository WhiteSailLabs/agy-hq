package obs

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	currentJournalHintsCacheVersion = 2
	journalClockGuardWindow         = 50 * time.Millisecond
)

var forceDiskCachesForTest atomic.Bool

func diskCachesEnabled() bool {
	return !store.InGoTest() || forceDiskCachesForTest.Load()
}

func journalBucketCacheable(st store.JSONDirStamp, now time.Time) bool {
	if st.DirModNano == 0 {
		return false
	}
	latest := st.DirModNano
	if st.MaxFileModNano > latest {
		latest = st.MaxFileModNano
	}
	return now.UnixNano()-latest >= journalClockGuardWindow.Nanoseconds()
}

type journalHintDiskRecord struct {
	ConvID         string             `json:"c"`
	TranscriptPath string             `json:"tp,omitempty"`
	ModelHint      string             `json:"m,omitempty"`
	ExecNum        int                `json:"e,omitempty"`
	Spans          []JournalModelSpan `json:"s,omitempty"`
}

type journalDateDiskEntry struct {
	Stamp store.JSONDirStamp      `json:"st"`
	Hints []journalHintDiskRecord `json:"h,omitempty"`
}

type journalArchiveDiskEntry struct {
	Size    int64                   `json:"sz"`
	ModNano int64                   `json:"m"`
	Hints   []journalHintDiskRecord `json:"h,omitempty"`
}

type journalHintsCacheFile struct {
	Version  int                                `json:"version"`
	Dates    map[string]journalDateDiskEntry    `json:"dates,omitempty"`
	Archives map[string]journalArchiveDiskEntry `json:"archives,omitempty"`
}

type journalArchiveCacheEntry struct {
	size    int64
	modNano int64
	hints   []transcriptCandidate
}

func journalHintsCacheFilePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "obs", "journal_hints_cache.json")
}

func toDiskHints(cands []transcriptCandidate) []journalHintDiskRecord {
	if len(cands) == 0 {
		return nil
	}
	out := make([]journalHintDiskRecord, len(cands))
	for i, c := range cands {
		out[i] = journalHintDiskRecord{
			ConvID:         c.convID,
			TranscriptPath: c.transcriptPath,
			ModelHint:      c.modelHint,
			ExecNum:        c.execNum,
			Spans:          c.spans,
		}
	}
	return out
}

func fromDiskHints(recs []journalHintDiskRecord) []transcriptCandidate {
	if len(recs) == 0 {
		return []transcriptCandidate{}
	}
	out := make([]transcriptCandidate, len(recs))
	for i, r := range recs {
		out[i] = transcriptCandidate{
			convID:         r.ConvID,
			transcriptPath: r.TranscriptPath,
			modelHint:      r.ModelHint,
			execNum:        r.ExecNum,
			spans:          r.Spans,
		}
	}
	return out
}

func loadJournalHintsDiskCache(vaultDir string) (map[string]journalDateCacheEntry, map[string]journalArchiveCacheEntry) {
	dates := make(map[string]journalDateCacheEntry)
	archives := make(map[string]journalArchiveCacheEntry)
	if vaultDir == "" || !diskCachesEnabled() {
		return dates, archives
	}
	f, err := os.Open(journalHintsCacheFilePath(vaultDir))
	if err != nil {
		return dates, archives
	}
	defer f.Close()
	var disk journalHintsCacheFile
	if json.NewDecoder(bufio.NewReaderSize(f, 64*1024)).Decode(&disk) != nil || disk.Version != currentJournalHintsCacheVersion {
		return dates, archives
	}
	for k, v := range disk.Dates {
		dates[k] = journalDateCacheEntry{
			stamp: v.Stamp,
			hints: fromDiskHints(v.Hints),
		}
	}
	for k, v := range disk.Archives {
		archives[k] = journalArchiveCacheEntry{
			size:    v.Size,
			modNano: v.ModNano,
			hints:   fromDiskHints(v.Hints),
		}
	}
	return dates, archives
}

func saveJournalHintsDiskCache(vaultDir string, dates map[string]journalDateCacheEntry, archives map[string]journalArchiveCacheEntry) {
	if vaultDir == "" || !diskCachesEnabled() {
		return
	}
	disk := journalHintsCacheFile{
		Version:  currentJournalHintsCacheVersion,
		Dates:    make(map[string]journalDateDiskEntry, len(dates)),
		Archives: make(map[string]journalArchiveDiskEntry, len(archives)),
	}
	for k, v := range dates {
		disk.Dates[k] = journalDateDiskEntry{
			Stamp: v.stamp,
			Hints: toDiskHints(v.hints),
		}
	}
	for k, v := range archives {
		disk.Archives[k] = journalArchiveDiskEntry{
			Size:    v.size,
			ModNano: v.modNano,
			Hints:   toDiskHints(v.hints),
		}
	}
	_ = store.WriteAtomicStream(journalHintsCacheFilePath(vaultDir), 0o600, func(w io.Writer) error {
		bw := bufio.NewWriterSize(w, 64*1024)
		if err := json.NewEncoder(bw).Encode(disk); err != nil {
			return err
		}
		return bw.Flush()
	})
}

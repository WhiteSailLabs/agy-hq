package radar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/store"
)

const needsMeCountsMaxAge = 5 * time.Minute

type needsMeCountsCache struct {
	SchemaVersion int            `json:"schema_version"`
	UpdatedAt     string         `json:"updated_at"`
	Counts        needsme.Counts `json:"counts"`
}

// NeedsMeCountsPath returns `<vault>/memory/radar/needs_me_counts.json`.
func NeedsMeCountsPath(vaultDir string) string {
	return filepath.Join(radarDir(vaultDir), "needs_me_counts.json")
}

// SaveNeedsMeCounts persists the compact Needs Me summary under RankRadar = 33.
// Callers MUST compute `counts` strictly before invoking this helper (never nest RankPulse/RankOutbox inside RankRadar).
func SaveNeedsMeCounts(vaultDir string, counts needsme.Counts, now time.Time) error {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	rec := needsMeCountsCache{
		SchemaVersion: 1,
		UpdatedAt:     now.UTC().Format(time.RFC3339),
		Counts:        counts,
	}
	return store.With(context.Background(), store.RankRadar, radarLockPath(vaultDir), func(_ context.Context) error {
		if err := os.MkdirAll(radarDir(vaultDir), 0o755); err != nil {
			return err
		}
		return store.WriteJSONAtomic(NeedsMeCountsPath(vaultDir), rec, 0o600)
	})
}

// loadCachedNeedsMeCounts reads needs_me_counts.json via os.ReadFile (zero locks).
// Returns ok=false when missing, corrupt, or older than 5 minutes.
func loadCachedNeedsMeCounts(vaultDir string, now time.Time) (needsme.Counts, bool) {
	raw, err := os.ReadFile(NeedsMeCountsPath(vaultDir))
	if err != nil {
		return needsme.Counts{}, false
	}
	var rec needsMeCountsCache
	if err := json.Unmarshal(raw, &rec); err != nil || rec.SchemaVersion != 1 {
		return needsme.Counts{}, false
	}
	ts, err := time.Parse(time.RFC3339, strings.TrimSpace(rec.UpdatedAt))
	if err != nil || now.Sub(ts) > needsMeCountsMaxAge || now.Sub(ts) < -time.Minute {
		return needsme.Counts{}, false
	}
	return rec.Counts, true
}

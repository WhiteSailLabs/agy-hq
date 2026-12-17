package watcher

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	RoomTierP0 = "P0" // DMs, small groups (<= 5 members), or explicitly pinned rooms
	RoomTierP1 = "P1" // Starred rooms or active within the last 14 days
	RoomTierP2 = "P2" // Broadcast rooms (>= 200 members)
	RoomTierP3 = "P3" // Muted or inactive/skipped rooms (0 polls)

	roomP0MaxMembers     = 5
	roomP2BroadcastMin   = 200
	roomP1RecentActivity = 14 * 24 * time.Hour
)

// RoomMetadata describes a chat room returned by a connector's optional `list_rooms` verb.
type RoomMetadata struct {
	RoomID       string `json:"room_id"`
	Name         string `json:"name,omitempty"`
	IsDM         bool   `json:"is_dm,omitempty"`
	Pinned       bool   `json:"pinned,omitempty"`
	Starred      bool   `json:"starred,omitempty"`
	Muted        bool   `json:"muted,omitempty"`
	MemberCount  int    `json:"member_count,omitempty"`
	LastActiveAt string `json:"last_active_at,omitempty"` // RFC3339
}

// RoomWatermark records the persisted priority tier and last observed activity watermark for a room.
type RoomWatermark struct {
	RoomID       string `json:"room_id"`
	Tier         string `json:"tier"`
	LastActiveAt string `json:"last_active_at,omitempty"`
	LastPolledAt string `json:"last_polled_at,omitempty"`
}

// RoomWatermarkStore persists `<vault>/memory/watcher/room_watermarks.json` under `store.RankWatcher`.
type RoomWatermarkStore struct {
	SchemaVersion int                                 `json:"schema_version"`
	Accounts      map[string]map[string]RoomWatermark `json:"accounts"`
}

func roomWatermarksPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "watcher", "room_watermarks.json")
}

// ClassifyRoom assigns a chat room to P0, P1, P2, or P3 using metadata and static pins.
func ClassifyRoom(room RoomMetadata, pinnedSet map[string]bool, now time.Time) string {
	if room.Muted {
		return RoomTierP3
	}
	id := strings.TrimSpace(room.RoomID)
	if room.Pinned || (pinnedSet != nil && id != "" && pinnedSet[id]) {
		return RoomTierP0
	}
	if room.IsDM || (room.MemberCount > 0 && room.MemberCount <= roomP0MaxMembers) {
		return RoomTierP0
	}
	if room.MemberCount >= roomP2BroadcastMin {
		return RoomTierP2
	}
	if room.Starred {
		return RoomTierP1
	}
	if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(room.LastActiveAt)); err == nil {
		if now.IsZero() {
			now = time.Now()
		}
		if !ts.Before(now.Add(-roomP1RecentActivity)) {
			return RoomTierP1
		}
	}
	return RoomTierP2
}

// ShouldPollRoom reports whether a room needs a message-fetch RPC given its tier and watermarks.
// Muted (P3) rooms and unchanged rooms (currentLastActiveAt <= prevWatermark) require 0 message RPCs.
func ShouldPollRoom(tier, prevWatermark, currentLastActiveAt string) bool {
	if tier == RoomTierP3 {
		return false
	}
	prev := strings.TrimSpace(prevWatermark)
	cur := strings.TrimSpace(currentLastActiveAt)
	if prev == "" || cur == "" {
		return true
	}
	prevT, pErr := time.Parse(time.RFC3339, prev)
	curT, cErr := time.Parse(time.RFC3339, cur)
	if pErr == nil && cErr == nil {
		return curT.After(prevT)
	}
	return cur != prev
}

// FilterRoomsToPoll returns only the rooms whose tier and `last_active_at` watermark warrant a poll,
// along with each classified room's tier.
func FilterRoomsToPoll(rooms []RoomMetadata, pinnedSet map[string]bool, prev map[string]RoomWatermark, now time.Time) ([]RoomMetadata, map[string]string) {
	tiers := make(map[string]string, len(rooms))
	var due []RoomMetadata
	for _, r := range rooms {
		id := strings.TrimSpace(r.RoomID)
		if id == "" {
			continue
		}
		tier := ClassifyRoom(r, pinnedSet, now)
		tiers[id] = tier
		prevWM := ""
		if prev != nil {
			prevWM = prev[id].LastActiveAt
		}
		if ShouldPollRoom(tier, prevWM, r.LastActiveAt) {
			due = append(due, r)
		}
	}
	return due, tiers
}

// LoadRoomWatermarks reads `<vault>/memory/watcher/room_watermarks.json` under `store.RankWatcher`.
func LoadRoomWatermarks(ctx context.Context, vaultDir string) (RoomWatermarkStore, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var out RoomWatermarkStore
	err := store.With(ctx, store.RankWatcher, stateLockPath(vaultDir), func(_ context.Context) error {
		st, rErr := store.ReadJSONOrDefault(roomWatermarksPath(vaultDir), func() RoomWatermarkStore {
			return RoomWatermarkStore{SchemaVersion: 1, Accounts: map[string]map[string]RoomWatermark{}}
		})
		if rErr != nil {
			return rErr
		}
		if st.Accounts == nil {
			st.Accounts = map[string]map[string]RoomWatermark{}
		}
		st.SchemaVersion = 1
		out = st
		return nil
	})
	return out, err
}

// SaveRoomWatermarks atomically persists `<vault>/memory/watcher/room_watermarks.json` under `store.RankWatcher`.
func SaveRoomWatermarks(ctx context.Context, vaultDir string, st RoomWatermarkStore) error {
	if ctx == nil {
		ctx = context.Background()
	}
	st.SchemaVersion = 1
	if st.Accounts == nil {
		st.Accounts = map[string]map[string]RoomWatermark{}
	}
	return store.With(ctx, store.RankWatcher, stateLockPath(vaultDir), func(_ context.Context) error {
		return store.WriteJSONAtomic(roomWatermarksPath(vaultDir), st, 0o600)
	})
}

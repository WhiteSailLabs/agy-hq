package watcher

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	RoomTierP0 = "P0" // DMs, small groups / ad-hoc war rooms, or explicitly pinned rooms
	RoomTierP1 = "P1" // Starred or recently active mid-sized rooms
	RoomTierP2 = "P2" // Broadcast / announcement rooms (skipped by dynamic discovery unless pinned)
	RoomTierP3 = "P3" // Muted, avoided, bot-DM, or bridge-destination rooms (0 polls)

	roomP0MaxMembers             = 5
	DefaultWarRoomMaxMembers     = 30
	DefaultMaxRoomsPerPoll       = 8
	HardCapMaxRoomsPerPoll       = 20
	DefaultRoomBootstrapLookback = 48 * time.Hour
	roomP2BroadcastMin           = 200
	roomP1RecentActivity         = 14 * 24 * time.Hour
)

// RoomMetadata describes a chat room returned by a connector's optional `list_spaces` verb.
type RoomMetadata struct {
	RoomID       string `json:"room_id"`
	Name         string `json:"name,omitempty"`
	SpaceType    string `json:"space_type,omitempty"` // "DIRECT_MESSAGE" | "GROUP_CHAT" | "SPACE"
	IsDM         bool   `json:"is_dm,omitempty"`
	Pinned       bool   `json:"pinned,omitempty"`
	Starred      bool   `json:"starred,omitempty"`
	Muted        bool   `json:"muted,omitempty"`
	MemberCount  int    `json:"member_count,omitempty"`
	LastActiveAt string `json:"last_active_at,omitempty"` // RFC3339
}

// RoomDiscoveryOptions configures 4-tier dynamic room classification and per-tick polling caps.
type RoomDiscoveryOptions struct {
	PinnedSet         map[string]bool // Explicit watch_spaces treated as permanent P0 pins
	ExcludeSet        map[string]bool // Explicit exclude_spaces + explicit.md space: avoids -> P3
	BridgeDestSet     map[string]bool // Channel bridge destination spaces (always P3, even if pinned)
	AvoidRoomPhrases  []string        // Lowercased explicit.md room:"<phrase>" patterns -> P3
	WarRoomMaxMembers int             // Max members for automatic P0 ad-hoc/war-room tier (default 30)
	MaxRoomsPerPoll   int             // Hard per-tick cap on list_messages fetches (default 8, max 20)
	BootstrapLookback time.Duration   // Max age for unseen unpinned rooms on cold start (default 48h)
}

// RoomWatermark records the persisted priority tier and last observed activity watermark for a room.
type RoomWatermark struct {
	RoomID       string `json:"room_id"`
	Tier         string `json:"tier"`
	Name         string `json:"name,omitempty"`
	SpaceType    string `json:"space_type,omitempty"`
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

// IsAnnouncementRoomName reports whether a room display name marks a one-way broadcast/announcement channel.
func IsAnnouncementRoomName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	return strings.HasPrefix(low, "announce:") ||
		strings.HasPrefix(low, "[announce]") ||
		strings.HasPrefix(low, "announcements:") ||
		strings.HasSuffix(low, "-announce") ||
		strings.HasSuffix(low, " announce") ||
		strings.HasSuffix(low, "[announce]")
}

// ClassifyRoomWithOptions assigns a discovered room/DM/group to P0, P1, P2, or P3 using
// simulation-validated heuristics:
//   - Bridge destinations, muted rooms, explicit excludes, and Avoid room:"<phrase>" matches -> P3
//   - Explicitly pinned watch_spaces -> P0 (overrides broadcast/size caps)
//   - Bot/self 1-member DMs (MemberCount == 1) -> P3; human DMs (MemberCount == 0 or >= 2) -> P0
//   - Announcement-named rooms or broadcast rooms (>= 200 members) -> P2 (skipped unless pinned)
//   - Focused spaces & group chats (1..WarRoomMaxMembers, default 30) -> P0 (ad-hoc war rooms)
//   - Starred or recently active mid-sized rooms (<= 14d) -> P1; stale rooms -> P2
func ClassifyRoomWithOptions(room RoomMetadata, opts RoomDiscoveryOptions, now time.Time) string {
	id := strings.TrimSpace(room.RoomID)
	if id == "" || room.Muted {
		return RoomTierP3
	}
	// Never poll an agent's own channel bridge destination (prevents self-echo loops).
	if opts.BridgeDestSet != nil && opts.BridgeDestSet[id] {
		return RoomTierP3
	}
	if opts.ExcludeSet != nil && opts.ExcludeSet[id] {
		return RoomTierP3
	}
	nameLow := strings.ToLower(strings.TrimSpace(room.Name))
	if nameLow != "" {
		for _, phrase := range opts.AvoidRoomPhrases {
			if phrase != "" && strings.Contains(nameLow, phrase) {
				return RoomTierP3
			}
		}
	}
	if room.Pinned || (opts.PinnedSet != nil && opts.PinnedSet[id]) {
		return RoomTierP0
	}

	stype := strings.ToUpper(strings.TrimSpace(room.SpaceType))
	isDM := room.IsDM || stype == "DIRECT_MESSAGE"
	if isDM {
		// 1-member DMs represent bot/self DMs (e.g., automated notifier bots or agent bridges).
		if room.MemberCount == 1 {
			return RoomTierP3
		}
		return RoomTierP0
	}

	if IsAnnouncementRoomName(room.Name) || room.MemberCount >= roomP2BroadcastMin {
		return RoomTierP2
	}

	warMax := opts.WarRoomMaxMembers
	if warMax <= 0 {
		warMax = DefaultWarRoomMaxMembers
	}
	if warMax >= roomP2BroadcastMin {
		warMax = roomP2BroadcastMin - 1
	}
	if room.MemberCount > 0 && room.MemberCount <= warMax {
		return RoomTierP0
	}
	if room.Starred {
		return RoomTierP1
	}
	if ts, ok := parseRoomTimestamp(room.LastActiveAt); ok {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if !ts.Before(now.Add(-roomP1RecentActivity)) {
			return RoomTierP1
		}
	}
	return RoomTierP2
}

func parseRoomTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts, true
	}
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts, true
	}
	return time.Time{}, false
}

// SelectDiscoveredRoomsForPoll filters discovered rooms to only P0/P1 rooms whose `last_active_at`
// advanced past their persisted watermark (or within BootstrapLookback on cold start), ordered by
// P0 pinned -> P0 DM/WarRoom -> P1 mid-sized (newest activity first) and bounded by MaxRoomsPerPoll.
func SelectDiscoveredRoomsForPoll(rooms []RoomMetadata, opts RoomDiscoveryOptions, prev map[string]RoomWatermark, now time.Time) ([]RoomMetadata, map[string]string) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxRooms := opts.MaxRoomsPerPoll
	if maxRooms <= 0 {
		maxRooms = DefaultMaxRoomsPerPoll
	}
	if maxRooms > HardCapMaxRoomsPerPoll {
		maxRooms = HardCapMaxRoomsPerPoll
	}
	bootstrap := opts.BootstrapLookback
	if bootstrap <= 0 {
		bootstrap = DefaultRoomBootstrapLookback
	}

	type candidate struct {
		room   RoomMetadata
		tier   string
		pinned bool
		ts     time.Time
	}
	tiers := make(map[string]string, len(rooms))
	var cands []candidate

	for _, r := range rooms {
		id := strings.TrimSpace(r.RoomID)
		if id == "" {
			continue
		}
		tier := ClassifyRoomWithOptions(r, opts, now)
		tiers[id] = tier
		// Dynamic discovery skips broadcast (P2) and muted/avoided/bot (P3) rooms completely (0 RPCs).
		if tier != RoomTierP0 && tier != RoomTierP1 {
			continue
		}
		isPinned := r.Pinned || (opts.PinnedSet != nil && opts.PinnedSet[id])
		prevWM := ""
		if prev != nil {
			prevWM = strings.TrimSpace(prev[id].LastActiveAt)
		}
		curTS, hasCurTS := parseRoomTimestamp(r.LastActiveAt)
		if prevWM != "" {
			if prevTS, hasPrevTS := parseRoomTimestamp(prevWM); hasPrevTS && hasCurTS {
				if !curTS.After(prevTS) {
					continue
				}
			} else if strings.TrimSpace(r.LastActiveAt) == prevWM {
				continue
			}
		} else if !isPinned && hasCurTS && curTS.Before(now.Add(-bootstrap)) {
			// Cold-start safety: skip dormant historical rooms older than BootstrapLookback.
			continue
		}
		cands = append(cands, candidate{
			room:   r,
			tier:   tier,
			pinned: isPinned,
			ts:     curTS,
		})
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].tier != cands[j].tier {
			return cands[i].tier < cands[j].tier // "P0" < "P1"
		}
		if cands[i].pinned != cands[j].pinned {
			return cands[i].pinned
		}
		return cands[i].ts.After(cands[j].ts)
	})
	if len(cands) > maxRooms {
		cands = cands[:maxRooms]
	}
	due := make([]RoomMetadata, 0, len(cands))
	for _, c := range cands {
		due = append(due, c.room)
	}
	return due, tiers
}

// buildRoomDiscoveryOptions combines account pins/excludes/knobs, explicit.md structured
// connector_space/connector_room rules, and active channel-bridge destinations into RoomDiscoveryOptions.
func buildRoomDiscoveryOptions(connID string, acc connector.AccountInstance, rules []StructuredPrecheckRule, bridgeDestSpaces map[string]bool) RoomDiscoveryOptions {
	pinned := make(map[string]bool, len(acc.WatchSpaces))
	for _, sp := range acc.WatchSpaces {
		if trimmed := strings.TrimSpace(sp); trimmed != "" {
			pinned[trimmed] = true
		}
	}
	excludes := make(map[string]bool, len(acc.ExcludeSpaces))
	for _, sp := range acc.ExcludeSpaces {
		if trimmed := strings.TrimSpace(sp); trimmed != "" {
			excludes[trimmed] = true
		}
	}
	connLow := strings.ToLower(strings.TrimSpace(connID))
	var avoidPhrases []string
	seenPhrase := make(map[string]bool)
	for _, r := range rules {
		if r.Action != RuleActionDrop || r.Connector != connLow {
			continue
		}
		switch r.Kind {
		case "connector_space":
			if trimmed := strings.TrimSpace(r.Value); trimmed != "" {
				excludes[trimmed] = true
			}
		case "connector_room":
			p := strings.ToLower(strings.TrimSpace(r.Value))
			if p != "" && !seenPhrase[p] {
				seenPhrase[p] = true
				avoidPhrases = append(avoidPhrases, p)
			}
		}
	}
	return RoomDiscoveryOptions{
		PinnedSet:         pinned,
		ExcludeSet:        excludes,
		BridgeDestSet:     bridgeDestSpaces,
		AvoidRoomPhrases:  avoidPhrases,
		WarRoomMaxMembers: acc.WarRoomMaxMembers,
		MaxRoomsPerPoll:   acc.MaxRoomsPerPoll,
		BootstrapLookback: DefaultRoomBootstrapLookback,
	}
}

// UpdateRoomWatermarks merges per-account room watermark updates atomically under `store.RankWatcher`.
func UpdateRoomWatermarks(ctx context.Context, vaultDir string, updates map[string]map[string]RoomWatermark) error {
	if len(updates) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return store.With(ctx, store.RankWatcher, stateLockPath(vaultDir), func(_ context.Context) error {
		st, err := store.ReadJSONOrDefault(roomWatermarksPath(vaultDir), func() RoomWatermarkStore {
			return RoomWatermarkStore{SchemaVersion: 1, Accounts: map[string]map[string]RoomWatermark{}}
		})
		if err != nil {
			return err
		}
		if st.Accounts == nil {
			st.Accounts = map[string]map[string]RoomWatermark{}
		}
		st.SchemaVersion = 1
		for acctKey, rooms := range updates {
			if st.Accounts[acctKey] == nil {
				st.Accounts[acctKey] = make(map[string]RoomWatermark, len(rooms))
			}
			for rid, wm := range rooms {
				st.Accounts[acctKey][rid] = wm
			}
		}
		return store.WriteJSONAtomic(roomWatermarksPath(vaultDir), st, 0o600)
	})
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

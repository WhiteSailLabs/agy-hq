package watcher

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
)

const (
	dmSiblingLookback      = 30 * time.Minute
	dmSiblingLookahead     = 5 * time.Minute
	maxDMSiblingMessages   = 4
	maxDMSiblingTotalBytes = 3072
	maxDMSiblingScanFiles  = 256
)

type dmSiblingMessage struct {
	ThreadKey string
	ItemID    string
	Sender    string
	Timestamp string
	Body      string
	ts        time.Time
}

func loadRoomWatermarksReadOnly(vaultDir string) RoomWatermarkStore {
	if strings.TrimSpace(vaultDir) == "" {
		return RoomWatermarkStore{}
	}
	st, err := store.ReadJSONOrDefault(roomWatermarksPath(vaultDir), func() RoomWatermarkStore {
		return RoomWatermarkStore{SchemaVersion: 1, Accounts: map[string]map[string]RoomWatermark{}}
	})
	if err != nil || st.Accounts == nil {
		return RoomWatermarkStore{SchemaVersion: 1, Accounts: map[string]map[string]RoomWatermark{}}
	}
	return st
}

func extractChatSpaceID(threadKey string, authParticipants []string) string {
	tk := strings.TrimSpace(threadKey)
	if strings.HasPrefix(tk, "spaces/") {
		parts := strings.Split(tk, "/")
		if len(parts) >= 2 && parts[1] != "" {
			return parts[0] + "/" + parts[1]
		}
	}
	for _, p := range authParticipants {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "spaces/") {
			parts := strings.Split(p, "/")
			if len(parts) >= 2 && parts[1] != "" {
				return parts[0] + "/" + parts[1]
			}
		}
	}
	return ""
}

func formatSpaceTypeLabel(spaceType string) string {
	switch strings.ToUpper(strings.TrimSpace(spaceType)) {
	case "DIRECT_MESSAGE":
		return "1:1 Direct Message"
	case "GROUP_CHAT":
		return "Group Chat"
	case "SPACE":
		return "Space"
	default:
		return ""
	}
}

func enrichThreadFromRoomWatermarks(qt *connector.QuarantinedThread, rooms map[string]RoomWatermark) (spaceID, spaceType string) {
	if qt == nil {
		return "", ""
	}
	spaceID = extractChatSpaceID(qt.ThreadKey, qt.AuthenticatedParticipants)
	if spaceID == "" || len(rooms) == 0 {
		return spaceID, ""
	}
	rm, ok := rooms[spaceID]
	if !ok {
		return spaceID, ""
	}
	spaceType = strings.ToUpper(strings.TrimSpace(rm.SpaceType))
	if strings.TrimSpace(qt.SubjectOrRoom) == "" {
		if name := SanitizeBoundedSubject(rm.Name, 160); name != "" {
			qt.SubjectOrRoom = name
		} else if lbl := formatSpaceTypeLabel(spaceType); lbl != "" {
			qt.SubjectOrRoom = lbl
		}
	}
	return spaceID, spaceType
}

// loadRecentDMSiblingContext collects bounded recent messages from sibling threads in the exact
// same 1:1 DIRECT_MESSAGE space from offline watch_stage/threads/ snapshots. Strictly restricted
// to verified 1:1 DMs (single external counterparty, zero cross-actor mixing) so multi-message
// DM bursts split across separate thread IDs stay legible to isolated single-thread drafters.
func loadRecentDMSiblingContext(vaultDir, connID, account, spaceID string, qt connector.QuarantinedThread, now time.Time) []dmSiblingMessage {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(connID) == "" || strings.TrimSpace(spaceID) == "" {
		return nil
	}
	normTargetTK := taint.NormThreadKey(connID, qt.ThreadKey)
	spacePrefix := spaceID + "/threads/"
	if !strings.HasPrefix(normTargetTK, spacePrefix) {
		return nil
	}

	var minTS, maxTS time.Time
	seenIDs := make(map[string]bool, len(qt.Messages))
	for _, m := range qt.Messages {
		if id := strings.TrimSpace(m.ItemID); id != "" {
			seenIDs[id] = true
		}
		ts, err := parseStageTime(m.Timestamp)
		if err != nil {
			continue
		}
		if minTS.IsZero() || ts.Before(minTS) {
			minTS = ts
		}
		if maxTS.IsZero() || ts.After(maxTS) {
			maxTS = ts
		}
	}
	if minTS.IsZero() {
		return nil
	}
	winStart := minTS.Add(-dmSiblingLookback)
	winEnd := maxTS.Add(dmSiblingLookahead)

	dir := watchStageThreadsDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return nil
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var candidates []dmSiblingMessage
	scanned := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		scanned++
		if scanned > maxDMSiblingScanFiles {
			break
		}
		data, _, rErr := readStagedFileSafe(vaultDir, "threads", filepath.Join(dir, e.Name()), MaxStagedThreadBytes*2)
		if rErr != nil {
			continue
		}
		var env StagedThreadEnvelope
		if json.Unmarshal(data, &env) != nil || env.SchemaVersion != WatchStageSchemaVersion {
			continue
		}
		if !strings.EqualFold(env.Connector, connID) || !strings.EqualFold(env.Account, account) {
			continue
		}
		sibTK := taint.NormThreadKey(connID, env.ThreadKey)
		if sibTK == "" || sibTK == normTargetTK || !strings.HasPrefix(sibTK, spacePrefix) {
			continue
		}
		stagedAt, sErr := parseStageTime(env.StagedAt)
		if sErr != nil || !now.Before(stagedAt.Add(DefaultStagedThreadTTL)) {
			continue
		}
		sibQT, dErr := decodeThreadGzipB64(env.ThreadGzipB64)
		if dErr != nil {
			continue
		}
		for _, m := range sibQT.Messages {
			id := sanitizeStageHeaderToken(m.ItemID, 128)
			if id != "" && seenIDs[id] {
				continue
			}
			ts, tErr := parseStageTime(m.Timestamp)
			if tErr != nil || ts.Before(winStart) || ts.After(winEnd) {
				continue
			}
			body := strings.TrimSpace(SanitizeUntrustedBody(m.Body))
			if body == "" {
				continue
			}
			if id != "" {
				seenIDs[id] = true
			}
			candidates = append(candidates, dmSiblingMessage{
				ThreadKey: sanitizeStageHeaderToken(sibTK, 160),
				ItemID:    id,
				Sender:    SanitizeBoundedSubject(m.Sender, 160),
				Timestamp: sanitizeStageHeaderToken(m.Timestamp, 64),
				Body:      body,
				ts:        ts,
			})
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].ts.Equal(candidates[j].ts) {
			return candidates[i].ts.Before(candidates[j].ts)
		}
		return candidates[i].ItemID < candidates[j].ItemID
	})
	if len(candidates) > maxDMSiblingMessages {
		candidates = candidates[len(candidates)-maxDMSiblingMessages:]
	}
	// Allocate byte budget newest-first so the messages immediately preceding the reply target stay intact.
	rem := maxDMSiblingTotalBytes
	for i := len(candidates) - 1; i >= 0; i-- {
		body := candidates[i].Body
		if len(body) <= rem {
			rem -= len(body)
			continue
		}
		if rem <= 0 {
			candidates[i].Body = ""
			continue
		}
		cut := rem
		for cut > 0 && !utf8.RuneStart(body[cut]) {
			cut--
		}
		candidates[i].Body = strings.TrimSpace(body[:cut]) + "…"
		rem = 0
	}
	out := make([]dmSiblingMessage, 0, len(candidates))
	for _, c := range candidates {
		if c.Body != "" {
			out = append(out, c)
		}
	}
	return out
}

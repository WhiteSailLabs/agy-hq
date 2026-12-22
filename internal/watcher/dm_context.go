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
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/outbox"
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
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	winStart := minTS.Add(-dmSiblingLookback)
	winEnd := maxTS.Add(dmSiblingLookahead)
	if now.After(winEnd) {
		winEnd = now.Add(dmSiblingLookahead)
	}

	dir := watchStageThreadsDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return nil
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

type dmOutboundFact struct {
	ItemID          string
	ServerTimestamp string
}

// dmSpacePrefixIfVerified returns (spaceID, "<spaceID>/threads/", true) strictly when
// roomWMs confirms that the target chat space is a verified 1:1 DIRECT_MESSAGE space.
// Multi-person SPACE / GROUP_CHAT rooms and unknown space types always return false so
// space-level DM reply reconciliation can never cross-close unrelated group threads.
func dmSpacePrefixIfVerified(conn, acct, threadKey string, roomWMs RoomWatermarkStore) (string, string, bool) {
	if !strings.EqualFold(strings.TrimSpace(conn), "gchat") || len(roomWMs.Accounts) == 0 {
		return "", "", false
	}
	spaceID := extractChatSpaceID(threadKey, nil)
	if spaceID == "" {
		return "", "", false
	}
	rooms := roomWMs.Accounts[acct]
	if rooms == nil {
		for k, rmMap := range roomWMs.Accounts {
			if strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(acct)) {
				rooms = rmMap
				break
			}
		}
	}
	if rooms == nil {
		return "", "", false
	}
	rm, ok := rooms[spaceID]
	if !ok || !strings.EqualFold(strings.TrimSpace(rm.SpaceType), "DIRECT_MESSAGE") {
		return "", "", false
	}
	return spaceID, spaceID + "/threads/", true
}

func findLatestLiveDMOutboundFact(conn, acct, spaceID string, facts map[string]dmOutboundFact) (dmOutboundFact, bool) {
	if len(facts) == 0 || strings.TrimSpace(spaceID) == "" {
		return dmOutboundFact{}, false
	}
	refPrefix := events.FormatThreadRef(conn, acct, spaceID+"/threads/")
	var best dmOutboundFact
	var bestTS time.Time
	hasBest := false
	for ref, fact := range facts {
		if !strings.HasPrefix(ref, refPrefix) || strings.TrimSpace(fact.ServerTimestamp) == "" || strings.TrimSpace(fact.ItemID) == "" {
			continue
		}
		ts, err := parseStageTime(fact.ServerTimestamp)
		if err != nil {
			continue
		}
		if !hasBest || ts.After(bestTS) {
			best = fact
			bestTS = ts
			hasBest = true
		}
	}
	return best, hasBest
}

func findLatestDMOutboundWatermark(conn, acct, spaceID string, watermarks map[string]string) (string, time.Time, bool) {
	if len(watermarks) == 0 || strings.TrimSpace(spaceID) == "" {
		return "", time.Time{}, false
	}
	refPrefix := events.FormatThreadRef(conn, acct, spaceID+"/threads/")
	var bestRaw string
	var bestTS time.Time
	hasBest := false
	for ref, rawTS := range watermarks {
		if !strings.HasPrefix(ref, refPrefix) || strings.TrimSpace(rawTS) == "" {
			continue
		}
		ts, err := parseStageTime(rawTS)
		if err != nil {
			continue
		}
		if !hasBest || ts.After(bestTS) {
			bestRaw = rawTS
			bestTS = ts
			hasBest = true
		}
	}
	return bestRaw, bestTS, hasBest
}

func findLatestStagedOwnerDMReply(vaultDir, conn, acct, spaceID, ownerEmail string, now time.Time) (string, string, time.Time, bool) {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(spaceID) == "" || strings.TrimSpace(ownerEmail) == "" {
		return "", "", time.Time{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	dir := watchStageThreadsDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return "", "", time.Time{}, false
	}
	spacePrefix := spaceID + "/threads/"
	var bestID, bestRawTS string
	var bestTS time.Time
	hasBest := false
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
		if !strings.EqualFold(env.Connector, conn) || !strings.EqualFold(env.Account, acct) {
			continue
		}
		sibTK := taint.NormThreadKey(conn, env.ThreadKey)
		if !strings.HasPrefix(sibTK, spacePrefix) {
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
			if !senderMatchesOwnerEmail(m.Sender, ownerEmail) {
				continue
			}
			ts, tErr := parseStageTime(m.Timestamp)
			if tErr != nil {
				continue
			}
			id := strings.TrimSpace(m.ItemID)
			if id == "" {
				continue
			}
			if !hasBest || ts.After(bestTS) {
				bestID = id
				bestRawTS = strings.TrimSpace(m.Timestamp)
				bestTS = ts
				hasBest = true
			}
		}
	}
	return bestID, bestRawTS, bestTS, hasBest
}

func cardContainsProcessedItemID(card outbox.OutboxItem, conn, acct, itemID string) bool {
	if itemID == "" {
		return false
	}
	comp := strings.ToLower(strings.TrimSpace(conn)) + ":" + strings.ToLower(strings.TrimSpace(acct)) + ":" + itemID
	for _, pid := range card.ProcessedItemIDs {
		p := strings.TrimSpace(pid)
		if p == itemID || strings.EqualFold(p, comp) {
			return true
		}
	}
	return false
}

// checkVerifiedDMCorroboration checks whether the owner sent a reply in any thread of a verified
// 1:1 DIRECT_MESSAGE space strictly after the card's baseline (covering Google Chat flat 1:1 DM
// streams where each top-level reply gets a fresh threadKey).
func checkVerifiedDMCorroboration(
	vaultDir, conn, acct, normTK string,
	card outbox.OutboxItem,
	baseTime time.Time,
	liveOutbound, persistedWM map[string]string,
	snap *corroborationSnapshot,
	now time.Time,
) (bool, string) {
	var roomWMs RoomWatermarkStore
	if snap != nil && len(snap.roomWMs.Accounts) > 0 {
		roomWMs = snap.roomWMs
	} else {
		roomWMs = loadRoomWatermarksReadOnly(vaultDir)
	}
	spaceID, _, isDM := dmSpacePrefixIfVerified(conn, acct, normTK, roomWMs)
	if !isDM {
		return false, ""
	}
	for _, wm := range []map[string]string{liveOutbound, persistedWM} {
		if rawTS, outTS, ok := findLatestDMOutboundWatermark(conn, acct, spaceID, wm); ok {
			if baseTime.IsZero() || !outTS.Before(baseTime) {
				return true, "dm_outbound_watermark:" + rawTS
			}
		}
	}
	var rc connector.ResolvedConnector
	var okRC bool
	if snap != nil {
		rc, okRC = snap.connectors[conn]
	} else if resolved, err := connector.Resolve(vaultDir, conn); err == nil {
		rc = resolved
		okRC = true
	}
	if !okRC {
		return false, ""
	}
	realAcct, accCfg, _ := lookupAccountInstanceCI(rc, acct)
	ownerEmail := strings.ToLower(strings.TrimSpace(accCfg.Email))
	if ownerEmail == "" {
		return false, ""
	}
	itemID, _, latestTS, ok := findLatestStagedOwnerDMReply(vaultDir, conn, acct, spaceID, ownerEmail, now)
	if !ok && realAcct != acct {
		itemID, _, latestTS, ok = findLatestStagedOwnerDMReply(vaultDir, conn, realAcct, spaceID, ownerEmail, now)
	}
	if !ok || cardContainsProcessedItemID(card, conn, acct, itemID) {
		return false, ""
	}
	if !baseTime.IsZero() && latestTS.Before(baseTime) {
		return false, ""
	}
	return true, "owner_replied_dm:" + itemID
}

// matchVerifiedDMOfferReconciliation checks for a newer owner reply across sibling threads of a
// verified 1:1 DIRECT_MESSAGE space strictly after propCreatedAt + skewGuard.
func matchVerifiedDMOfferReconciliation(
	vaultDir, conn, acct, normTK, expectedHead, ownerEmail string,
	propCreatedAt time.Time,
	skewGuard time.Duration,
	liveFacts map[string]dmOutboundFact,
	roomWMs RoomWatermarkStore,
	now time.Time,
) string {
	spaceID, _, isDM := dmSpacePrefixIfVerified(conn, acct, normTK, roomWMs)
	if !isDM {
		return ""
	}
	if fact, okFact := findLatestLiveDMOutboundFact(conn, acct, spaceID, liveFacts); okFact && fact.ItemID != expectedHead {
		if outTS, tErr := parseStageTime(fact.ServerTimestamp); tErr == nil && outTS.After(propCreatedAt.Add(skewGuard)) {
			return "owner_replied_externally (1:1 DM " + fact.ItemID + " at " + fact.ServerTimestamp + ")"
		}
	}
	if ownerEmail != "" {
		if latestID, latestRawTS, latestTS, ok := findLatestStagedOwnerDMReply(vaultDir, conn, acct, spaceID, ownerEmail, now); ok && latestID != expectedHead && latestTS.After(propCreatedAt.Add(skewGuard)) {
			return "owner_replied_externally (1:1 DM staged " + latestID + " at " + latestRawTS + ")"
		}
	}
	return ""
}

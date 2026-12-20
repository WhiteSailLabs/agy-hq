package watcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

// SilentZeroProbeThreshold is the minimum active weekday duration (72h / 3 weekdays)
// without a non-empty poll before OBS-1c runs a 0-token cursorless sanity probe.
const SilentZeroProbeThreshold = 72 * time.Hour

// SilentZeroProbeOutcome classifies the result of an OBS-1c silent-zero sanity probe.
type SilentZeroProbeOutcome struct {
	Status      string `json:"status"` // "ok" | "auth_expired" | "cursor_drift" | "error"
	Error       string `json:"error,omitempty"`
	DriftItemID string `json:"drift_item_id,omitempty"`
}

// ActiveWeekdayDuration accumulates elapsed wall-clock time strictly across Monday–Friday
// segments in loc (defaulting to UTC when loc is nil).
func ActiveWeekdayDuration(from, to time.Time, loc *time.Location) time.Duration {
	if !to.After(from) {
		return 0
	}
	if loc == nil {
		loc = time.UTC
	}
	cur := from.In(loc)
	end := to.In(loc)
	var total time.Duration
	for cur.Before(end) {
		y, m, d := cur.Date()
		nextMidnight := time.Date(y, m, d+1, 0, 0, 0, 0, loc)
		if !nextMidnight.After(cur) {
			nextMidnight = cur.Add(24 * time.Hour)
		}
		segEnd := nextMidnight
		if end.Before(segEnd) {
			segEnd = end
		}
		wd := cur.Weekday()
		if wd != time.Saturday && wd != time.Sunday {
			total += segEnd.Sub(cur)
		}
		cur = segEnd
	}
	return total
}

// NeedsSilentZeroProbe reports whether acc warrants an OBS-1c 0-token silent-zero probe at now.
// Triggers when (>= 72h active weekday time since LastNonEmptyPollAt with ConsecutiveZeroPolls > 0)
// OR (LastNonEmptyPollAt == "" and >= 72h active weekday time since FirstSeenAt),
// strictly gated on now - AuthVerifiedAt >= 72h to avoid repeated probes on quiet accounts.
func NeedsSilentZeroProbe(acc AccountWatchState, now time.Time, loc *time.Location) bool {
	if now.IsZero() {
		now = time.Now()
	}
	if loc == nil {
		loc = time.UTC
	}
	if raw := strings.TrimSpace(acc.AuthVerifiedAt); raw != "" {
		if authAt, err := parseStageTime(raw); err == nil && now.Sub(authAt) < SilentZeroProbeThreshold {
			return false
		}
	}
	if raw := strings.TrimSpace(acc.LastNonEmptyPollAt); raw != "" {
		if acc.ConsecutiveZeroPolls <= 0 {
			return false
		}
		if lastNonEmpty, err := parseStageTime(raw); err == nil {
			return ActiveWeekdayDuration(lastNonEmpty, now, loc) >= SilentZeroProbeThreshold
		}
		return false
	}
	if raw := strings.TrimSpace(acc.FirstSeenAt); raw != "" {
		if firstSeen, err := parseStageTime(raw); err == nil {
			return ActiveWeekdayDuration(firstSeen, now, loc) >= SilentZeroProbeThreshold
		}
	}
	return false
}

func isAuthExpiredProbeError(err error) bool {
	if err == nil {
		return false
	}
	var pe *connector.ProtocolError
	if errors.As(err, &pe) && pe != nil {
		if strings.EqualFold(strings.TrimSpace(pe.Code), "auth_expired") {
			return true
		}
	}
	low := strings.ToLower(err.Error())
	for _, kw := range []string{"auth_expired", "unauthorized", "invalid_grant", "token expired", "re-authenticate", "401", "403"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func resolveWatcherLocation(vaultDir string, now time.Time) *time.Location {
	homeTZ := ""
	if strings.TrimSpace(vaultDir) != "" {
		if raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml")); err == nil {
			for _, line := range yamlmini.Lines(string(raw)) {
				clean := yamlmini.StripComment(line)
				if clean == "" || yamlmini.LeadingIndent(line) != 0 {
					continue
				}
				if k, v, ok := yamlmini.SplitKV(clean); ok && k == "timezone" {
					homeTZ = yamlmini.UnquoteScalar(v)
					break
				}
			}
		}
	}
	if outbox.RegisteredActiveTimezoneResolver != nil {
		if loc := outbox.RegisteredActiveTimezoneResolver(vaultDir, homeTZ, now); loc != nil {
			return loc
		}
	}
	if homeTZ != "" {
		if loc, err := time.LoadLocation(homeTZ); err == nil {
			return loc
		}
	}
	return time.UTC
}

// RunSilentZeroProbe executes an OBS-1c 0-token cursorless max=1 peek without advancing PollCursor.
// Returns:
//   - "auth_expired" on auth failure
//   - "error" on non-auth probe failure
//   - "cursor_drift" when a returned item is newer than LastSuccessfulPollAt, unacked/unpoisoned, and not filtered
//   - "ok" otherwise, refreshing AuthVerifiedAt under store.RankWatcher.
func RunSilentZeroProbe(ctx context.Context, vaultDir string, rc connector.ResolvedConnector, acct string, accState AccountWatchState, allowDesktop bool, now time.Time) SilentZeroProbeOutcome {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	probeCtx, cancel := context.WithTimeout(ctx, PrecheckPerConnectorTimeout)
	defer cancel()

	var params map[string]string
	if rc.Manifest.Capabilities.Poll != nil && len(rc.Manifest.Capabilities.Poll.Views) > 0 {
		for _, v := range rc.Manifest.Capabilities.Poll.Views {
			if tv := strings.TrimSpace(v); tv != "" {
				params = map[string]string{"view": tv}
				break
			}
		}
	}

	resp, err := connector.PollWithParams(probeCtx, vaultDir, rc.FQID, acct, "", "", 1, params, allowDesktop)
	if err != nil {
		msg := connector.SanitizeStderr(err.Error())
		if isAuthExpiredProbeError(err) {
			return SilentZeroProbeOutcome{Status: "auth_expired", Error: msg}
		}
		return SilentZeroProbeOutcome{Status: "error", Error: msg}
	}

	lastOKStr := strings.TrimSpace(accState.LastSuccessfulPollAt)
	if lastOKStr == "" {
		lastOKStr = strings.TrimSpace(accState.LastPolledAt)
	}
	lastOK, hasLastOK := time.Time{}, false
	if lastOKStr != "" {
		if parsed, pErr := parseStageTime(lastOKStr); pErr == nil {
			lastOK = parsed
			hasLastOK = true
		}
	}
	lastNonEmptyStr := strings.TrimSpace(accState.LastNonEmptyPollAt)
	lastNonEmpty, hasLastNonEmpty := time.Time{}, false
	if lastNonEmptyStr != "" {
		if parsed, pErr := parseStageTime(lastNonEmptyStr); pErr == nil {
			lastNonEmpty = parsed
			hasLastNonEmpty = true
		}
	}
	firstSeenStr := strings.TrimSpace(accState.FirstSeenAt)
	firstSeen, hasFirstSeen := time.Time{}, false
	if firstSeenStr != "" {
		if parsed, pErr := parseStageTime(firstSeenStr); pErr == nil {
			firstSeen = parsed
			hasFirstSeen = true
		}
	}

	ackedSet := sliceSet(accState.AckedItemIDs)
	poisonSet := sliceSet(accState.PoisonedItems)
	excludePatterns := loadExcludePatterns(vaultDir)
	structRules := LoadStructuredPrecheckRules(vaultDir)

	for _, item := range resp.Items {
		itemID := strings.TrimSpace(item.ItemID)
		if itemID == "" {
			continue
		}
		if ackedSet[itemID] || poisonSet[itemID] {
			continue
		}
		if matchesExcludePatterns(item, excludePatterns) {
			continue
		}
		if _, matched := MatchStructuredPrecheckRule(rc.ID, item, structRules); matched {
			continue
		}
		itemTS, pErr := parseStageTime(item.Timestamp)
		if pErr != nil {
			continue
		}
		if hasLastOK && itemTS.After(lastOK) {
			return SilentZeroProbeOutcome{
				Status:      "cursor_drift",
				DriftItemID: itemID,
				Error:       fmt.Sprintf("cursorless peek found newer item %s (%s > %s)", itemID, item.Timestamp, lastOKStr),
			}
		}
		if accState.ConsecutiveZeroPolls > 0 && hasLastNonEmpty && itemTS.After(lastNonEmpty) {
			return SilentZeroProbeOutcome{
				Status:      "cursor_drift",
				DriftItemID: itemID,
				Error:       fmt.Sprintf("cursorless peek found missed item %s (%s > %s)", itemID, item.Timestamp, lastNonEmptyStr),
			}
		}
		if !hasLastNonEmpty && hasFirstSeen && itemTS.After(firstSeen) {
			return SilentZeroProbeOutcome{
				Status:      "cursor_drift",
				DriftItemID: itemID,
				Error:       fmt.Sprintf("cursorless peek found missed item %s (%s > first_seen %s)", itemID, item.Timestamp, firstSeenStr),
			}
		}
	}

	nowStr := now.UTC().Format(time.RFC3339)
	aKey := accountKey(rc.ID, acct)
	_ = store.With(ctx, store.RankWatcher, stateLockPath(vaultDir), func(_ context.Context) error {
		st, lErr := loadStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		cur := st.Accounts[aKey]
		cur.Connector = rc.ID
		cur.Account = acct
		if strings.TrimSpace(cur.FirstSeenAt) == "" {
			cur.FirstSeenAt = nowStr
		}
		cur.AuthVerifiedAt = nowStr
		st.Accounts[aKey] = cur
		return saveStateUnlocked(vaultDir, st)
	})
	return SilentZeroProbeOutcome{Status: "ok"}
}

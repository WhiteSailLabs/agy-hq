package events

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// DefaultAutoMaxRuntime is the default hard runtime ceiling for a single [Auto] attempt (RFC-0033 §3.1.3).
const DefaultAutoMaxRuntime = 45 * time.Minute

// ReapedLease records an expired or max_runtime-reaped worker lease so callers can
// fence superseded conversations strictly before spawning a replacement (RFC-0033 NI-6).
// When CompletedAcked is true, the lease belonged to an already-acknowledged watcher event
// finalized during lease reaping (ConvID is intentionally empty so completed workers are never fenced).
type ReapedLease struct {
	EventID        string `json:"eventId"`
	LeaseID        string `json:"leaseId,omitempty"`
	ConvID         string `json:"convId,omitempty"`
	ScopeKey       string `json:"scopeKey,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Dropped        bool   `json:"dropped,omitempty"`
	CompletedAcked bool   `json:"completedAcked,omitempty"`
	Connector      string `json:"connector,omitempty"`
	Account        string `json:"account,omitempty"`
	ThreadKey      string `json:"threadKey,omitempty"`
}

func resolveEventMaxRuntime(ev Event) time.Duration {
	if ev.Metadata != nil {
		if raw := strings.TrimSpace(ev.Metadata["max_runtime"]); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil && d > 0 {
				return d
			}
		}
	}
	return DefaultAutoMaxRuntime
}

func resolveEventLeaseTTL(ev Event, fallback time.Duration) time.Duration {
	if fallback <= 0 {
		fallback = DefaultLeaseTTL
	}
	if ev.Metadata != nil {
		if raw := strings.TrimSpace(ev.Metadata["lease_ttl"]); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil && d > 0 {
				return d
			}
		}
	}
	return fallback
}

// shouldReapLeasedEvent checks whether a StatusLeased event should be reaped for lease expiry
// or (for background [Auto] events where SessionID == "") exceeding max_runtime.
func shouldReapLeasedEvent(ev Event, now time.Time) (reason string, reap bool) {
	if ev.Status != StatusLeased {
		return "", false
	}
	// Hard max_runtime applies strictly to background [Auto] events (never interactive SessionID wakes).
	if strings.TrimSpace(ev.SessionID) == "" {
		startRaw := strings.TrimSpace(ev.LeasedAt)
		if startRaw == "" {
			startRaw = strings.TrimSpace(ev.CreatedAt)
		}
		if startTS, err := parseEventTime(startRaw); err == nil {
			if now.Sub(startTS) >= resolveEventMaxRuntime(ev) {
				return "max_runtime", true
			}
		}
	}
	if ev.LeaseExpiresAt != "" {
		if exp, err := parseEventTime(ev.LeaseExpiresAt); err == nil && now.After(exp) {
			return "lease_expired", true
		}
	}
	return "", false
}

// RecordEventMetadata merges metadata keys onto active events matching eventIDs under RankEvents
// (used to persist immutable pre-stage packet paths/status across retries).
func RecordEventMetadata(vaultDir string, eventIDs []string, meta map[string]string, now time.Time) error {
	if len(eventIDs) == 0 || len(meta) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	idSet := make(map[string]bool, len(eventIDs))
	for _, id := range eventIDs {
		idSet[id] = true
	}
	return withEventsLock(vaultDir, func() error {
		active, err := loadActiveUnlocked(vaultDir)
		if err != nil || len(active) == 0 {
			return err
		}
		nowStr := now.UTC().Format(time.RFC3339)
		changed := false
		for i := range active {
			if !idSet[active[i].ID] {
				continue
			}
			if active[i].Metadata == nil {
				active[i].Metadata = make(map[string]string, len(meta))
			}
			evChanged := false
			for k, v := range meta {
				if active[i].Metadata[k] != v {
					active[i].Metadata[k] = v
					evChanged = true
				}
			}
			if evChanged {
				active[i].UpdatedAt = nowStr
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return saveActiveUnlocked(vaultDir, active)
	})
}

func recordReapedConvMeta(meta map[string]string, convID string) {
	convID = strings.TrimSpace(convID)
	if meta == nil || convID == "" {
		return
	}
	meta["last_leased_conv_id"] = convID
	existing := strings.TrimSpace(meta["reaped_conv_ids"])
	if existing == "" {
		meta["reaped_conv_ids"] = convID
		return
	}
	for _, part := range strings.Split(existing, ",") {
		if strings.EqualFold(strings.TrimSpace(part), convID) {
			return
		}
	}
	meta["reaped_conv_ids"] = existing + "," + convID
}

// AppendReapedConvIDs merges convIDs into Metadata["reaped_conv_ids"] on active eventIDs under RankEvents
// so spawn-error or superseded conversations are guaranteed to be verified by NI-6 on retries.
func AppendReapedConvIDs(vaultDir string, eventIDs []string, convIDs []string, now time.Time) error {
	if len(eventIDs) == 0 || len(convIDs) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	idSet := make(map[string]bool, len(eventIDs))
	for _, id := range eventIDs {
		idSet[id] = true
	}
	return withEventsLock(vaultDir, func() error {
		active, err := loadActiveUnlocked(vaultDir)
		if err != nil || len(active) == 0 {
			return err
		}
		nowStr := now.UTC().Format(time.RFC3339)
		changed := false
		for i := range active {
			if !idSet[active[i].ID] {
				continue
			}
			if active[i].Metadata == nil {
				active[i].Metadata = make(map[string]string)
			}
			before := active[i].Metadata["reaped_conv_ids"]
			for _, cid := range convIDs {
				recordReapedConvMeta(active[i].Metadata, cid)
			}
			if active[i].Metadata["reaped_conv_ids"] != before {
				active[i].UpdatedAt = nowStr
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return saveActiveUnlocked(vaultDir, active)
	})
}

func autoEventReferencesConv(ev Event, convID string) bool {
	// Never classify interactive SessionID-targeted wakes or Front Desk channel_inbound bootstraps as [Auto] (RFC-0033 P0-5).
	if strings.TrimSpace(ev.SessionID) != "" || strings.EqualFold(strings.TrimSpace(ev.Source), "channel_inbound") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(ev.LeaseConvID), convID) {
		return true
	}
	if ev.Metadata == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(ev.Metadata["last_leased_conv_id"]), convID) {
		return true
	}
	for _, part := range strings.Split(ev.Metadata["reaped_conv_ids"], ",") {
		if strings.EqualFold(strings.TrimSpace(part), convID) {
			return true
		}
	}
	return false
}

func isPlainJSONFilterASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

// bytesContainsFoldASCII performs a zero-allocation ASCII case-insensitive substring check.
// needleLower must already be lowercase ASCII.
func bytesContainsFoldASCII(haystack, needleLower []byte) bool {
	nLen := len(needleLower)
	if nLen == 0 {
		return true
	}
	if len(haystack) < nLen {
		return false
	}
	first := needleLower[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	limit := len(haystack) - nLen
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c != first && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < nLen; j++ {
			hc := haystack[i+j]
			if hc >= 'A' && hc <= 'Z' {
				hc += 'a' - 'A'
			}
			if hc != needleLower[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// HasAutoConversationInHistory reports whether convID was ever leased for a background [Auto]
// event (SessionID == "", non-channel_inbound) in active events.json or recent events_archive.jsonl.
// Lock-free: reads atomically-replaced events.json first, then scans the tail of events_archive.jsonl.
// Because every active->archive transition appends to events_archive.jsonl strictly before updating
// events.json, checking active first then archive cannot miss an event in flight across the transition.
func HasAutoConversationInHistory(vaultDir, convID string) bool {
	convID = strings.TrimSpace(convID)
	if convID == "" || strings.TrimSpace(vaultDir) == "" {
		return false
	}
	if active, err := loadActiveUnlocked(vaultDir); err == nil {
		for _, ev := range active {
			if autoEventReferencesConv(ev, convID) {
				return true
			}
		}
	}
	lines := readArchivedTailLinesUnlocked(vaultDir, 1000)
	if len(lines) == 0 {
		return false
	}
	useFastFilter := isPlainJSONFilterASCII(convID)
	var convNeedle []byte
	if useFastFilter {
		convNeedle = []byte(strings.ToLower(convID))
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if useFastFilter && !bytesContainsFoldASCII(lines[i], convNeedle) {
			continue
		}
		var ev Event
		if json.Unmarshal(lines[i], &ev) == nil && autoEventReferencesConv(ev, convID) {
			return true
		}
	}
	return false
}

// HasSilentDeliveryForConversation reports whether convID is bound to (or was recently archived from)
// a background [Auto] event carrying Metadata["delivery"]=="silent_ledger" (RFC-0033 SD-1).
// Lock-free: reads atomically-replaced events.json first, then scans the tail of events_archive.jsonl.
func HasSilentDeliveryForConversation(vaultDir, convID string) (string, bool) {
	convID = strings.TrimSpace(convID)
	if convID == "" || strings.TrimSpace(vaultDir) == "" {
		return "", false
	}
	check := func(ev Event) bool {
		if !autoEventReferencesConv(ev, convID) || ev.Metadata == nil {
			return false
		}
		return strings.EqualFold(strings.TrimSpace(ev.Metadata["delivery"]), "silent_ledger")
	}
	if active, err := loadActiveUnlocked(vaultDir); err == nil {
		for i := len(active) - 1; i >= 0; i-- {
			if check(active[i]) {
				return active[i].ID, true
			}
		}
	}
	lines := readArchivedTailLinesUnlocked(vaultDir, 500)
	if len(lines) == 0 {
		return "", false
	}
	useFastFilter := isPlainJSONFilterASCII(convID)
	var convNeedle []byte
	if useFastFilter {
		convNeedle = []byte(strings.ToLower(convID))
	}
	silentNeedle := []byte("silent_ledger")
	for i := len(lines) - 1; i >= 0; i-- {
		if !bytesContainsFoldASCII(lines[i], silentNeedle) {
			continue
		}
		if useFastFilter && !bytesContainsFoldASCII(lines[i], convNeedle) {
			continue
		}
		var ev Event
		if json.Unmarshal(lines[i], &ev) == nil && check(ev) {
			return ev.ID, true
		}
	}
	return "", false
}

// WithActiveEventsLock runs fn while holding RankEvents (40) with a fresh read-only snapshot
// of active events in memory/events.json. Callers must NOT acquire any other store lock inside fn.
func WithActiveEventsLock(vaultDir string, fn func(active []Event) error) error {
	if fn == nil {
		return nil
	}
	return withEventsLock(vaultDir, func() error {
		active, err := loadActiveUnlocked(vaultDir)
		if err != nil {
			return err
		}
		return fn(active)
	})
}

func watcherTripleFromEvent(ev Event) (connID, account, threadKey string) {
	if !strings.HasPrefix(ev.Source, "connector:") {
		return "", "", ""
	}
	rest := strings.TrimPrefix(ev.Source, "connector:")
	cPart, aPart, hasColon := strings.Cut(rest, ":")
	connID = strings.TrimSpace(cPart)
	account = "default"
	if hasColon && strings.TrimSpace(aPart) != "" {
		account = strings.TrimSpace(aPart)
	}
	if ev.Metadata != nil {
		if c := strings.TrimSpace(ev.Metadata["connector"]); c != "" {
			connID = c
		}
		if a := strings.TrimSpace(ev.Metadata["account"]); a != "" {
			account = a
		}
		threadKey = strings.TrimSpace(ev.Metadata["thread_key"])
	}
	return connID, account, threadKey
}

// reapReasonSummary formats the LastError recorded when an event is reaped.
func reapReasonSummary(reason string, dropped bool, attempts int) string {
	if dropped {
		return fmt.Sprintf("worker %s after %d attempts", reason, attempts)
	}
	return fmt.Sprintf("worker %s; requeued for retry", reason)
}

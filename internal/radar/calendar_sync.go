package radar

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/pulse"
)

const (
	calendarLookback  = 1 * time.Hour
	calendarLookahead = 72 * time.Hour
)

// CalendarSyncOptions configures `SyncCalendarCache`.
type CalendarSyncOptions struct {
	Now               time.Time
	AllowDesktopScope bool
	DesktopOnly       bool
	Force             bool
}

// CalendarSyncReport summarizes one `SyncCalendarCache` pass.
type CalendarSyncReport struct {
	Synced          bool     `json:"synced"`
	SlotCount       int      `json:"slot_count"`
	AccountsQueried int      `json:"accounts_queried"`
	SkippedReason   string   `json:"skipped_reason,omitempty"`
	Errors          []string `json:"errors,omitempty"`
}

// SyncCalendarCache refreshes `<vault>/memory/pulse/calendar_cache.json` ([now-1h, now+72h])
// from enabled calendar connectors declaring the high-sensitivity `events` query (never `freebusy`).
// If all queried accounts fail, the existing cache is preserved so it ages out cleanly at 4h.
func SyncCalendarCache(ctx context.Context, vaultDir string, opts CalendarSyncOptions) (CalendarSyncReport, error) {
	var rep CalendarSyncReport
	if strings.TrimSpace(vaultDir) == "" {
		rep.SkippedReason = "empty_vault"
		return rep, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	cfg := LoadConfig(vaultDir)
	if !opts.Force {
		if info, err := os.Stat(pulse.CalendarCachePath(vaultDir)); err == nil && now.Sub(info.ModTime()) < cfg.CalendarTTL {
			rep.SkippedReason = "fresh"
			return rep, nil
		}
	}
	conns, err := connector.ListConnectors(vaultDir)
	if err != nil {
		return rep, err
	}
	startStr := now.Add(-calendarLookback).UTC().Format(time.RFC3339)
	endStr := now.Add(calendarLookahead).UTC().Format(time.RFC3339)
	seen := make(map[string]bool)
	var slots []pulse.CalendarSlot
	succeeded := 0

	for _, rc := range conns {
		if !rc.Instance.IsEnabled() {
			continue
		}
		if rc.ID != "gcalendar" && !strings.EqualFold(strings.TrimSpace(rc.Manifest.ChannelKind), "calendar") {
			continue
		}
		if _, hasEvents := rc.Manifest.Queries["events"]; !hasEvents {
			continue
		}
		accts := configuredConnectorAccounts(rc)
		for _, acct := range accts {
			reqDesk := rc.EffectiveRequiresDesktopSession(vaultDir, acct)
			if opts.DesktopOnly && !reqDesk {
				continue
			}
			if !opts.AllowDesktopScope && reqDesk {
				continue
			}
			rep.AccountsQueried++
			data, qErr := connector.QueryContext(ctx, vaultDir, rc.FQID, acct, "events", map[string]string{
				"start": startStr,
				"end":   endStr,
			}, false, opts.AllowDesktopScope)
			if qErr != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%s:%s: %s", rc.ID, acct, connector.SanitizeStderr(qErr.Error())))
				continue
			}
			succeeded++
			rawList := extractEventList(data)
			for _, elem := range rawList {
				m, ok := elem.(map[string]interface{})
				if !ok {
					continue
				}
				slot, valid := decodeCalendarSlot(m, acct)
				if !valid {
					continue
				}
				dedupKey := acct + "\x00" + slot.ID + "\x00" + slot.StartAt
				if seen[dedupKey] {
					continue
				}
				seen[dedupKey] = true
				slots = append(slots, slot)
			}
		}
	}
	if rep.AccountsQueried == 0 {
		rep.SkippedReason = "no_eligible_calendar"
		return rep, nil
	}
	if succeeded == 0 {
		rep.SkippedReason = "all_failed_cache_preserved"
		return rep, nil
	}
	sort.Slice(slots, func(i, j int) bool {
		if slots[i].StartAt == slots[j].StartAt {
			return slots[i].ID < slots[j].ID
		}
		return slots[i].StartAt < slots[j].StartAt
	})
	if err := pulse.SaveCalendarCache(ctx, vaultDir, slots); err != nil {
		return rep, err
	}
	rep.Synced = true
	rep.SlotCount = len(slots)
	return rep, nil
}

func configuredConnectorAccounts(rc connector.ResolvedConnector) []string {
	if len(rc.Instance.Accounts) == 0 {
		def := strings.TrimSpace(rc.Instance.DefaultAccount)
		if def == "" {
			def = "default"
		}
		return []string{def}
	}
	accts := make([]string, 0, len(rc.Instance.Accounts))
	for k := range rc.Instance.Accounts {
		if strings.TrimSpace(k) != "" {
			accts = append(accts, k)
		}
	}
	sort.Strings(accts)
	return accts
}

func extractEventList(data map[string]interface{}) []interface{} {
	if data == nil {
		return nil
	}
	for _, key := range []string{"items", "events"} {
		if arr, ok := data[key].([]interface{}); ok {
			return arr
		}
	}
	return nil
}

func decodeCalendarTimeField(v interface{}) (string, bool) {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		return s, pulse.IsDateOnly(s)
	case map[string]interface{}:
		if dt := strings.TrimSpace(connector.StringifyJSONValue(x["dateTime"])); dt != "" {
			return dt, false
		}
		if d := strings.TrimSpace(connector.StringifyJSONValue(x["date"])); d != "" {
			return d, true
		}
	}
	return "", false
}

func boolField(v interface{}) bool {
	b, ok := v.(bool)
	return ok && b
}

func decodeCalendarSlot(m map[string]interface{}, account string) (pulse.CalendarSlot, bool) {
	id := strings.TrimSpace(connector.StringifyJSONValue(m["id"]))
	if id == "" {
		id = strings.TrimSpace(connector.StringifyJSONValue(m["item_id"]))
	}
	title := strings.TrimSpace(connector.StringifyJSONValue(m["summary"]))
	if title == "" {
		title = strings.TrimSpace(connector.StringifyJSONValue(m["title"]))
	}
	startAt, startDateOnly := decodeCalendarTimeField(m["start"])
	if startAt == "" {
		startAt, startDateOnly = decodeCalendarTimeField(m["startAt"])
	}
	if startAt == "" {
		return pulse.CalendarSlot{}, false
	}
	endAt, endDateOnly := decodeCalendarTimeField(m["end"])
	if endAt == "" {
		endAt, endDateOnly = decodeCalendarTimeField(m["endAt"])
	}
	allDay := boolField(m["allDay"]) || startDateOnly || (endDateOnly && endAt != "" && pulse.IsDateOnly(startAt))
	eventType := strings.TrimSpace(connector.StringifyJSONValue(m["eventType"]))
	if eventType == "" {
		eventType = "default"
	}
	orgSelf := boolField(m["organizerSelf"])
	if org, ok := m["organizer"].(map[string]interface{}); ok && boolField(org["self"]) {
		orgSelf = true
	}
	creatorSelf := boolField(m["creatorSelf"])
	if cr, ok := m["creator"].(map[string]interface{}); ok && boolField(cr["self"]) {
		creatorSelf = true
	}
	respStatus := strings.TrimSpace(connector.StringifyJSONValue(m["responseStatus"]))
	var attendees []string
	if rawAtt, ok := m["attendees"].([]interface{}); ok {
		for _, elem := range rawAtt {
			switch a := elem.(type) {
			case string:
				if s := strings.TrimSpace(a); s != "" {
					attendees = append(attendees, s)
				}
			case map[string]interface{}:
				if respStatus == "" && boolField(a["self"]) {
					respStatus = strings.TrimSpace(connector.StringifyJSONValue(a["responseStatus"]))
				}
				label := strings.TrimSpace(connector.StringifyJSONValue(a["email"]))
				if label == "" {
					label = strings.TrimSpace(connector.StringifyJSONValue(a["displayName"]))
				}
				if label != "" {
					attendees = append(attendees, label)
				}
			}
		}
	}
	updatedAt := strings.TrimSpace(connector.StringifyJSONValue(m["updated"]))
	if updatedAt == "" {
		updatedAt = strings.TrimSpace(connector.StringifyJSONValue(m["updatedAt"]))
	}
	if id == "" {
		id = startAt + ":" + eventType
	}
	return pulse.CalendarSlot{
		ID:             id,
		Title:          title,
		StartAt:        startAt,
		EndAt:          endAt,
		Attendees:      attendees,
		Location:       strings.TrimSpace(connector.StringifyJSONValue(m["location"])),
		Account:        account,
		AllDay:         allDay,
		EventType:      eventType,
		ResponseStatus: respStatus,
		OrganizerSelf:  orgSelf,
		CreatorSelf:    creatorSelf,
		UpdatedAt:      updatedAt,
	}, true
}

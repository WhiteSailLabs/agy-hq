package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// DefaultListSpacesLimit caps the number of recent spaces requested during dynamic room discovery.
const DefaultListSpacesLimit = 60

// DiscoveredSpace is the normalized room/DM metadata returned by a connector's `list_spaces` verb.
type DiscoveredSpace struct {
	RoomID       string `json:"room_id"`
	Name         string `json:"name,omitempty"`
	SpaceType    string `json:"space_type,omitempty"` // "DIRECT_MESSAGE" | "GROUP_CHAT" | "SPACE"
	MemberCount  int    `json:"member_count,omitempty"`
	LastActiveAt string `json:"last_active_at,omitempty"` // RFC3339
	Starred      bool   `json:"starred,omitempty"`
	Muted        bool   `json:"muted,omitempty"`
}

// SupportsListSpaces reports whether rc declares a CLI `list_spaces` verb for dynamic room discovery.
func (rc ResolvedConnector) SupportsListSpaces() bool {
	return rc.Manifest.Transport.CLI != nil && len(rc.Manifest.Transport.CLI.Verbs["list_spaces"]) > 0
}

// ListDiscoveredSpaces executes the connector's `list_spaces` CLI verb and normalizes the returned
// space/room/DM metadata across common chat API JSON shapes.
func ListDiscoveredSpaces(ctx context.Context, vaultDir string, rc ResolvedConnector, account string, limit int, allowDesktopScope bool) ([]DiscoveredSpace, error) {
	if !rc.SupportsListSpaces() {
		return nil, fmt.Errorf("connector %s does not declare a list_spaces verb", rc.ID)
	}
	if limit <= 0 {
		limit = DefaultListSpacesLimit
	}
	if limit > 200 {
		limit = 200
	}
	params := map[string]string{
		"max": strconv.Itoa(limit),
	}
	stdout, err := ExecCLIVerb(ctx, vaultDir, rc.FQID, account, "list_spaces", params, nil, nil, allowDesktopScope)
	if err != nil {
		return nil, err
	}
	return ParseDiscoveredSpacesJSON(stdout)
}

// ParseDiscoveredSpacesJSON decodes raw `list_spaces` JSON (either a top-level array or an object
// carrying a `spaces`/`conversations`/`rooms`/`channels`/`items` array) into normalized DiscoveredSpace items.
func ParseDiscoveredSpacesJSON(raw []byte) ([]DiscoveredSpace, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
		var wrapper map[string]json.RawMessage
		if wErr := json.Unmarshal([]byte(trimmed), &wrapper); wErr != nil {
			return nil, fmt.Errorf("decode list_spaces JSON: %w", err)
		}
		found := false
		for _, key := range []string{"spaces", "conversations", "rooms", "channels", "items"} {
			if arrRaw, ok := wrapper[key]; ok {
				if uErr := json.Unmarshal(arrRaw, &rows); uErr != nil {
					return nil, fmt.Errorf("decode list_spaces.%s: %w", key, uErr)
				}
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("decode list_spaces JSON: unrecognized root object")
		}
	}

	out := make([]DiscoveredSpace, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		id := firstNonEmptyString(row, "room_id", "name", "conversationId", "conversation_id", "id")
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		sp := DiscoveredSpace{
			RoomID:       id,
			Name:         firstNonEmptyString(row, "display_name", "displayName", "title"),
			SpaceType:    normalizeSpaceType(firstNonEmptyString(row, "space_type", "spaceType", "conversationType", "conversation_type", "type")),
			MemberCount:  firstPositiveInt(row, "membership_count", "membershipCount", "member_count", "memberCount"),
			LastActiveAt: firstNonEmptyString(row, "last_active_time", "lastActiveTime", "lastActiveTimestamp", "last_active_at", "updated_at"),
			Starred:      firstBool(row, "starred"),
			Muted:        firstBool(row, "muted"),
		}
		if sp.SpaceType == "" && firstBool(row, "is_dm", "isDM") {
			sp.SpaceType = "DIRECT_MESSAGE"
		}
		out = append(out, sp)
	}
	return out, nil
}

func firstNonEmptyString(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					return t
				}
			}
		}
	}
	return ""
}

func firstPositiveInt(m map[string]interface{}, keys ...string) int {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch n := v.(type) {
		case float64:
			if int(n) > 0 {
				return int(n)
			}
		case int:
			if n > 0 {
				return n
			}
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && parsed > 0 {
				return parsed
			}
		}
	}
	return 0
}

func firstBool(m map[string]interface{}, keys ...string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if b, ok := v.(bool); ok && b {
				return true
			}
		}
	}
	return false
}

func normalizeSpaceType(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	switch s {
	case "DIRECT_MESSAGE", "DM", "IM":
		return "DIRECT_MESSAGE"
	case "GROUP_CHAT", "GROUP", "MPIM":
		return "GROUP_CHAT"
	case "SPACE", "NAMED_SPACE", "CHANNEL", "ROOM":
		return "SPACE"
	default:
		return s
	}
}

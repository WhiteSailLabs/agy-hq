package needsme

import (
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
)

// InFlightInfo projects live non-blocking background draft/research status onto a DECIDE card
// from lock-free reads of events.json + the 64 KiB tail of events_archive.jsonl (RFC-0042 §4).
type InFlightInfo struct {
	Kind   string `json:"kind"`            // draft_reply | deep_research
	Status string `json:"status"`          // queued | running | waiting_desktop | circuit_open | failed
	Error  string `json:"error,omitempty"` // bounded error summary for failed/deferred tooltip
	At     string `json:"at,omitempty"`
}

// ReplyOfferSpec describes the resolved reply-thread offer action and UI button label for a connector.
type ReplyOfferSpec struct {
	Action string
	Label  string
}

// IsNoReplyActor reports whether a canonical actor key (e.g., "gmail|comments-noreply@example.com"
// or bare "no-reply@example.com") represents an automated/no-reply email address that cannot receive
// meaningful human email replies. Non-email actors (no '@') always return false.
func IsNoReplyActor(actorKey string) bool {
	s := strings.ToLower(strings.TrimSpace(actorKey))
	if s == "" {
		return false
	}
	// Strip canonical "<connector>|" prefix and optional "|repo:..." suffix from GuardrailActorKey.
	if parts := strings.Split(s, "|"); len(parts) >= 2 {
		s = strings.TrimSpace(parts[1])
	}
	local, _, hasAt := strings.Cut(s, "@")
	if !hasAt || local == "" {
		return false
	}
	switch local {
	case "noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "do_not_reply",
		"mailer-daemon", "postmaster", "bounce", "bounces", "notifications", "notification",
		"automated", "auto-reply", "autoreply":
		return true
	}
	for _, frag := range []string{"noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "[bot]"} {
		if strings.Contains(local, frag) {
			return true
		}
	}
	for _, pref := range []string{"notifications+", "notification+", "mailer-daemon+", "bounce+", "bounces+"} {
		if strings.HasPrefix(local, pref) {
			return true
		}
	}
	return false
}

// ResolveReplyOfferForItem resolves whether a specific outbox item is genuinely replyable
// (connector declares a reply-thread offer AND email-channel items are not from a no-reply actor).
func ResolveReplyOfferForItem(vaultDir string, it outbox.OutboxItem) (ReplyOfferSpec, bool) {
	connID := strings.TrimSpace(it.Connector)
	if connID == "" {
		return ReplyOfferSpec{}, false
	}
	conns, err := connector.ListConnectors(vaultDir)
	if err != nil {
		return ReplyOfferSpec{}, false
	}
	return ResolveReplyOfferForItemFromConnectors(conns, it)
}

// ResolveReplyOfferForItemFromConnectors resolves whether it is genuinely replyable from a
// pre-loaded connector slice, filtering automated/no-reply senders on email connectors.
func ResolveReplyOfferForItemFromConnectors(conns []connector.ResolvedConnector, it outbox.OutboxItem) (ReplyOfferSpec, bool) {
	spec, ok := ResolveReplyOfferFromConnectors(conns, it.Connector)
	if !ok {
		return ReplyOfferSpec{}, false
	}
	if isEmailConnector(conns, it.Connector) && IsNoReplyActor(it.GuardrailActorKey) {
		return ReplyOfferSpec{}, false
	}
	return spec, true
}

func isEmailConnector(conns []connector.ResolvedConnector, connID string) bool {
	target := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(connID), "core/"))
	if target == "" {
		return false
	}
	if target == "gmail" {
		return true
	}
	for _, rc := range conns {
		rcID := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rc.ID), "core/"))
		rcFQ := strings.ToLower(strings.TrimSpace(rc.FQID))
		if rcID == target || rcFQ == target {
			return strings.EqualFold(strings.TrimSpace(rc.Manifest.ChannelKind), "email")
		}
	}
	return false
}

// ResolveReplyOffer inspects installed/builtin connector manifests in vaultDir to determine whether
// connID declares a reply-thread offer capability (`RequiresReplyThread == nil || *RequiresReplyThread`).
func ResolveReplyOffer(vaultDir, connID string) (ReplyOfferSpec, bool) {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return ReplyOfferSpec{}, false
	}
	conns, err := connector.ListConnectors(vaultDir)
	if err != nil {
		return ReplyOfferSpec{}, false
	}
	return ResolveReplyOfferFromConnectors(conns, connID)
}

// ResolveReplyOfferFromConnectors resolves the preferred reply-thread offer for connID from a
// pre-loaded connector slice (avoids repeated manifest scans during LoadView).
func ResolveReplyOfferFromConnectors(conns []connector.ResolvedConnector, connID string) (ReplyOfferSpec, bool) {
	target := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(connID), "core/"))
	if target == "" {
		return ReplyOfferSpec{}, false
	}
	for _, rc := range conns {
		rcID := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rc.ID), "core/"))
		rcFQ := strings.ToLower(strings.TrimSpace(rc.FQID))
		if rcID != target && rcFQ != target {
			continue
		}
		if len(rc.Manifest.Capabilities.Offers) == 0 {
			return ReplyOfferSpec{}, false
		}
		var replyActions []string
		for name, spec := range rc.Manifest.Capabilities.Offers {
			if spec.RequiresReplyThread != nil && !*spec.RequiresReplyThread {
				continue
			}
			replyActions = append(replyActions, strings.TrimSpace(name))
		}
		if len(replyActions) == 0 {
			return ReplyOfferSpec{}, false
		}
		sort.Strings(replyActions)
		for _, pref := range []string{"reply", "send_reply", "comment"} {
			for _, cand := range replyActions {
				if strings.EqualFold(cand, pref) {
					return ReplyOfferSpec{
						Action: cand,
						Label:  draftOfferLabel(cand),
					}, true
				}
			}
		}
		return ReplyOfferSpec{
			Action: replyActions[0],
			Label:  draftOfferLabel(replyActions[0]),
		}, true
	}
	return ReplyOfferSpec{}, false
}

func draftOfferLabel(action string) string {
	if strings.EqualFold(strings.TrimSpace(action), "comment") {
		return "Draft comment"
	}
	return "Draft reply"
}

func loadInFlightByCard(vaultDir string, now time.Time) map[string]InFlightInfo {
	active, recentDropped := events.ListInFlightReadOnly(vaultDir, now, 10*time.Minute)
	if len(active) == 0 && len(recentDropped) == 0 {
		return nil
	}
	out := make(map[string]InFlightInfo)

	parseScope := func(scope string) (kind, cardID string, ok bool) {
		s := strings.TrimSpace(scope)
		low := strings.ToLower(s)
		switch {
		case strings.HasPrefix(low, "draft:"):
			cardID = strings.TrimSpace(s[len("draft:"):])
			return "draft_reply", cardID, cardID != ""
		case strings.HasPrefix(low, "research:"):
			cardID = strings.TrimSpace(s[len("research:"):])
			return "deep_research", cardID, cardID != ""
		default:
			return "", "", false
		}
	}

	activeStatus := func(ev events.Event) string {
		if ev.Status == events.StatusLeased {
			return "running"
		}
		lowErr := strings.ToLower(strings.TrimSpace(ev.LastError))
		if (ev.Metadata != nil && strings.EqualFold(strings.TrimSpace(ev.Metadata["watch_stage_status"]), "desktop_deferred")) ||
			strings.Contains(lowErr, "desktop credential scope") || strings.Contains(lowErr, "desktop_deferred") {
			return "waiting_desktop"
		}
		if strings.Contains(lowErr, "circuit breaker") || strings.Contains(lowErr, "429") {
			return "circuit_open"
		}
		return "queued"
	}

	for _, ev := range active {
		if ev.Status != events.StatusPending && ev.Status != events.StatusLeased {
			continue
		}
		kind, cardID, ok := parseScope(ev.ScopeKey)
		if !ok {
			continue
		}
		// Active draft_reply takes precedence over active deep_research if both exist.
		if prev, exists := out[cardID]; exists && prev.Kind == "draft_reply" && kind != "draft_reply" {
			continue
		}
		at := strings.TrimSpace(ev.UpdatedAt)
		if at == "" {
			at = strings.TrimSpace(ev.CreatedAt)
		}
		out[cardID] = InFlightInfo{
			Kind:   kind,
			Status: activeStatus(ev),
			Error:  store.TruncateRunes(strings.TrimSpace(ev.LastError), 160),
			At:     at,
		}
	}

	for _, ev := range recentDropped {
		if events.IsAutoDraftEvent(ev) {
			// RFC-0045 §3.4: auto-draft declines/drops never paint a red Failed chip on the card.
			continue
		}
		kind, cardID, ok := parseScope(ev.ScopeKey)
		if !ok {
			continue
		}
		if prev, exists := out[cardID]; exists && prev.Status != "failed" {
			continue
		}
		at := strings.TrimSpace(ev.UpdatedAt)
		if at == "" {
			at = strings.TrimSpace(ev.CreatedAt)
		}
		if prev, exists := out[cardID]; exists && prev.At >= at {
			continue
		}
		errSummary := store.TruncateRunes(strings.TrimSpace(ev.LastError), 160)
		if errSummary == "" {
			errSummary = "worker exited without staging a draft"
		}
		out[cardID] = InFlightInfo{
			Kind:   kind,
			Status: "failed",
			Error:  errSummary,
			At:     at,
		}
	}
	return out
}

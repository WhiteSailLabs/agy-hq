package needsme

import (
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

// StartTaskRef is a server-validated structured reference chip eligible for inclusion in a
// Start task launch envelope (RFC-0042 §3.1). Clients submit only integer Indices (refIndices),
// never raw URLs or strings.
type StartTaskRef struct {
	Index int    `json:"index"`
	Kind  string `json:"kind"`  // "change" | "url"
	Label string `json:"label"` // server-generated display label (never untrusted EvidenceRef.Label)
	Value string `json:"value"` // canonical change ID or reverse-template-rebuilt HTTPS URL
}

const maxStartTaskRefs = 6

// ExtractStartTaskRefs derives the exact ordered list of whitelisted structured reference chips
// for an ask card from `item.ConnectorAnchors` and strictly reverse-template-validated
// `item.Evidence[].URL` entries:
//
//	(a) `change:<provider>:<id>` matching reAnchorChange (including GitHub `#` refs, rejecting bare digits);
//	(b) `url:<host>/<path>` (from ConnectorAnchors or strict https:// Evidence[].URL) validated and
//	    re-rendered strictly via matchURL (owner `console.link_rules` reverse templates, captures
//	    restricted to [A-Za-z0-9._-]{1,64}).
//
// Zero unvalidated URLs, zero `EvidenceRef.Label` strings, and zero prose matches are admitted.
func ExtractStartTaskRefs(it outbox.OutboxItem, matchURL func(rawAnchor string) (canonicalURL, label string, ok bool)) []StartTaskRef {
	if len(it.ConnectorAnchors) == 0 && (len(it.Evidence) == 0 || matchURL == nil) {
		return nil
	}
	type cand struct {
		kind  string
		label string
		value string
	}
	seen := make(map[string]bool)
	var list []cand
	addURLAnchor := func(rawAnchor string) {
		if matchURL == nil {
			return
		}
		if canon, lbl, ok := matchURL(rawAnchor); ok && canon != "" {
			key := "url:" + canon
			if seen[key] {
				return
			}
			seen[key] = true
			if strings.TrimSpace(lbl) == "" {
				lbl = canon
			}
			list = append(list, cand{kind: "url", label: lbl, value: canon})
		}
	}
	for _, raw := range it.ConnectorAnchors {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		if reAnchorChange.MatchString(a) {
			parts := strings.SplitN(a, ":", 3)
			if len(parts) != 3 {
				continue
			}
			id := strings.TrimSpace(parts[2])
			if id == "" || reBareDigits.MatchString(id) {
				continue
			}
			key := "change:" + strings.ToLower(id)
			if seen[key] {
				continue
			}
			seen[key] = true
			list = append(list, cand{kind: "change", label: id, value: id})
			continue
		}
		if strings.HasPrefix(a, "url:") {
			addURLAnchor(a)
		}
	}
	if matchURL != nil {
		for _, ev := range it.Evidence {
			rawURL := strings.TrimSpace(ev.URL)
			if rawURL == "" {
				continue
			}
			u, err := url.Parse(rawURL)
			if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.Path == "" {
				continue
			}
			addURLAnchor("url:" + strings.ToLower(u.Host) + u.Path)
		}
	}
	if len(list) == 0 {
		return nil
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].kind != list[j].kind {
			return list[i].kind < list[j].kind // "change" before "url"
		}
		return list[i].value < list[j].value
	})
	if len(list) > maxStartTaskRefs {
		list = list[:maxStartTaskRefs]
	}
	out := make([]StartTaskRef, len(list))
	for i, c := range list {
		out[i] = StartTaskRef{
			Index: i,
			Kind:  c.kind,
			Label: c.label,
			Value: c.value,
		}
	}
	return out
}

// FindLiveTaskBySourceCard returns the deterministic live untainted task launched from cardID
// (active or idle, non-archived/completed/cancelled/fenced, non-reader). When multiple live tasks
// share SourceCardID (via overflow "Start another task"), the most recently updated live task wins
// with tie-break by TaskSlug ascending (RFC-0042 §3.1 item 5).
func FindLiveTaskBySourceCard(tasks []kernel.ActiveTask, cardID string, now time.Time) *kernel.ActiveTask {
	cardID = strings.TrimSpace(cardID)
	if cardID == "" || len(tasks) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var best *kernel.ActiveTask
	for i := range tasks {
		tk := tasks[i]
		if strings.TrimSpace(tk.SourceCardID) != cardID {
			continue
		}
		if tk.EffectiveKind() != "task" || tk.Ephemeral {
			continue
		}
		if strings.TrimSpace(tk.ConversationID) == "" || strings.TrimSpace(tk.FencedAt) != "" || strings.TrimSpace(tk.ReaderFor) != "" {
			continue
		}
		st := tk.EffectiveStatus(now)
		if st != "active" && st != "idle" {
			continue
		}
		if best == nil || tk.LastUpdatedAt > best.LastUpdatedAt || (tk.LastUpdatedAt == best.LastUpdatedAt && tk.TaskSlug < best.TaskSlug) {
			cp := tk
			best = &cp
		}
	}
	return best
}

// StartTaskTrustTier classifies an outbox item into RFC-0042 §3.1's 3-tier popover trust classes:
// "tainted", "untainted_auto", or "untainted_trusted".
func StartTaskTrustTier(it outbox.OutboxItem) string {
	if it.Tainted {
		return "tainted"
	}
	ec := outbox.EffectiveEmitterClass(it)
	if ec == "daemon" || ec == "interactive" {
		return "untainted_trusted"
	}
	return "untainted_auto"
}

// CanAutoPinThreadTask evaluates the shared 4-guard predicate extracted from route_http.go:325-328
// determining whether an ask card's threadAnchor may be pinned to targetTask (RFC-0042 §3.1 item 5).
func CanAutoPinThreadTask(it outbox.OutboxItem, threadAnchor string, targetTask kernel.ActiveTask) bool {
	if strings.TrimSpace(threadAnchor) == "" {
		return false
	}
	if strings.TrimSpace(targetTask.ReaderFor) != "" {
		return false
	}
	emitter := outbox.EffectiveEmitterClass(it)
	return it.Tainted || emitter == "daemon"
}

package needsme

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

// StartTaskRef is a server-validated structured reference chip eligible for inclusion in a
// Start task launch envelope (RFC-0042 §3.1, RFC-0045 §4.2). Clients submit only integer Indices
// (refIndices or presetRefIndex), never raw URLs or strings.
type StartTaskRef struct {
	Index        int    `json:"index"`
	Kind         string `json:"kind"`                   // "change" | "url"
	Label        string `json:"label"`                  // server-generated display label (never untrusted EvidenceRef.Label)
	Value        string `json:"value"`                  // canonical change ID or reverse-template-rebuilt HTTPS URL
	TaskVerb     string `json:"taskVerb,omitempty"`     // "" | "review" | "investigate" | "inspect"
	ExplicitVerb bool   `json:"explicitVerb,omitempty"` // true for change refs or link rules declaring task_verb
	FromAnchor   bool   `json:"-"`                      // true when extracted from ConnectorAnchors (preferred over Evidence[])
}

// StartTaskPreset describes a single unambiguous server-certified 1-click static-template Start task
// action (RFC-0045 §4.2). Always spawns in Vault (default); ambiguous multi-ref ties emit nil.
type StartTaskPreset struct {
	RefIndex int    `json:"refIndex"`
	Verb     string `json:"verb"` // "review" | "investigate" | "inspect"
	Label    string `json:"label"`
	Tooltip  string `json:"tooltip,omitempty"`
}

const (
	maxStartTaskRefs          = 6
	startTaskPresetVaultHint  = "Starts in Vault — use ▾ to choose workspace"
	maxStartTaskPresetRunes   = 34
	maxStartTaskPresetRefShow = 22
)

func taskVerbForChangeProvider(provider string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	switch p {
	case "github", "gitlab", "gerrit", "phabricator", "bitbucket", "pr", "cl", "review", "code-review":
		return "review"
	}
	if strings.Contains(p, "review") || strings.Contains(p, "git") || strings.HasSuffix(p, "-pr") || strings.HasSuffix(p, "-cl") {
		return "review"
	}
	return "inspect"
}

func normalizeStartTaskVerb(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "review", "investigate", "inspect":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func startTaskVerbPriority(verb string) int {
	switch verb {
	case "review":
		return 3
	case "investigate":
		return 2
	case "inspect":
		return 1
	default:
		return 0
	}
}

func capitalizeStartTaskVerb(verb string) string {
	switch verb {
	case "review":
		return "Review"
	case "investigate":
		return "Investigate"
	case "inspect":
		return "Inspect"
	default:
		return "Inspect"
	}
}

// DeriveStartTaskPreset computes an unambiguous 1-click static-template Start task preset (RFC-0045 §4.2).
// Eligible refs are strictly `Kind == "change"` OR `ExplicitVerb == true` (generic link rules without
// `task_verb` never hijack 1-click). Returns nil whenever zero eligible refs exist OR multiple
// same-priority refs compete (preserving standard `Start task` popover).
func DeriveStartTaskPreset(refs []StartTaskRef) *StartTaskPreset {
	var eligible []StartTaskRef
	maxPrio := 0
	for _, r := range refs {
		if r.Kind != "change" && !r.ExplicitVerb {
			continue
		}
		verb := normalizeStartTaskVerb(r.TaskVerb)
		if verb == "" {
			if r.Kind == "change" {
				verb = "inspect"
			} else {
				continue
			}
		}
		cp := r
		cp.TaskVerb = verb
		prio := startTaskVerbPriority(verb)
		if prio > maxPrio {
			maxPrio = prio
		}
		eligible = append(eligible, cp)
	}
	if len(eligible) == 0 || maxPrio == 0 {
		return nil
	}
	var top []StartTaskRef
	for _, r := range eligible {
		if startTaskVerbPriority(r.TaskVerb) == maxPrio {
			top = append(top, r)
		}
	}
	if len(top) > 1 {
		var anchorOnly []StartTaskRef
		for _, r := range top {
			if r.FromAnchor {
				anchorOnly = append(anchorOnly, r)
			}
		}
		if len(anchorOnly) == 1 {
			top = anchorOnly
		} else {
			return nil
		}
	}
	if len(top) != 1 {
		return nil
	}
	win := top[0]
	verbTitle := capitalizeStartTaskVerb(win.TaskVerb)
	prefix := "Start: " + verbTitle + " "
	rawRef := strings.TrimSpace(win.Label)
	if rawRef == "" {
		rawRef = strings.TrimSpace(win.Value)
	}
	if head, tail, hasSep := strings.Cut(rawRef, " · "); hasSep {
		headLow := strings.ToLower(strings.TrimSpace(head))
		tailTrim := strings.TrimSpace(tail)
		if tailTrim != "" && (strings.HasPrefix(headLow, "open ") || strings.HasPrefix(headLow, "view ") || strings.HasPrefix(headLow, "go to ") || len([]rune(prefix+rawRef)) > maxStartTaskPresetRunes) {
			rawRef = tailTrim
		}
	}
	refDisplay := store.TruncateRunes(rawRef, maxStartTaskPresetRefShow)
	label := store.TruncateRunes(prefix+refDisplay, maxStartTaskPresetRunes)
	return &StartTaskPreset{
		RefIndex: win.Index,
		Verb:     win.TaskVerb,
		Label:    label,
		Tooltip:  startTaskPresetVaultHint,
	}
}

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
func ExtractStartTaskRefs(it outbox.OutboxItem, matchURL func(rawAnchor string) (canonicalURL, label, taskVerb string, ok bool)) []StartTaskRef {
	if len(it.ConnectorAnchors) == 0 && (len(it.Evidence) == 0 || matchURL == nil) {
		return nil
	}
	type cand struct {
		kind         string
		label        string
		value        string
		taskVerb     string
		explicitVerb bool
		fromAnchor   bool
	}
	seen := make(map[string]int) // key -> index in list
	var list []cand
	addURLAnchor := func(rawAnchor string, fromAnchor bool) {
		if matchURL == nil {
			return
		}
		if canon, lbl, tv, ok := matchURL(rawAnchor); ok && canon != "" {
			key := "url:" + canon
			if idx, exists := seen[key]; exists {
				if fromAnchor {
					list[idx].fromAnchor = true
				}
				return
			}
			if strings.TrimSpace(lbl) == "" {
				lbl = canon
			}
			normTV := normalizeStartTaskVerb(tv)
			seen[key] = len(list)
			list = append(list, cand{
				kind:         "url",
				label:        lbl,
				value:        canon,
				taskVerb:     normTV,
				explicitVerb: normTV != "",
				fromAnchor:   fromAnchor,
			})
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
			provider := strings.TrimSpace(parts[1])
			id := strings.TrimSpace(parts[2])
			if id == "" || reBareDigits.MatchString(id) {
				continue
			}
			key := "change:" + strings.ToLower(id)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = len(list)
			list = append(list, cand{
				kind:         "change",
				label:        id,
				value:        id,
				taskVerb:     taskVerbForChangeProvider(provider),
				explicitVerb: true,
				fromAnchor:   true,
			})
			continue
		}
		if strings.HasPrefix(a, "url:") {
			addURLAnchor(a, true)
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
			addURLAnchor("url:"+strings.ToLower(u.Host)+u.Path, false)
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
			Index:        i,
			Kind:         c.kind,
			Label:        c.label,
			Value:        c.value,
			TaskVerb:     c.taskVerb,
			ExplicitVerb: c.explicitVerb,
			FromAnchor:   c.fromAnchor,
		}
	}
	return out
}

// FindActiveSpawnedTask returns the deterministic live untainted spawned task for cardID,
// honoring explicit CardTaskLink rows in task_links.json — including "unlinked" and "settled"
// tombstones that supersede the legacy sticky ActiveTask.SourceCardID fallback (RFC-0046 §3.2).
// When multiple live spawned tasks exist, the most recently updated wins (tie-break TaskSlug ascending).
func FindActiveSpawnedTask(tasks []kernel.ActiveTask, tl kernel.TaskLinks, cardID string, now time.Time) *kernel.ActiveTask {
	cardID = strings.TrimSpace(cardID)
	if cardID == "" || len(tasks) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	explicitActive := make(map[string]bool)
	for _, ln := range tl.Links {
		if ln.CardID == cardID && ln.Relation == kernel.LinkRelationSpawned && ln.State == kernel.LinkStateActive {
			explicitActive[ln.TaskSlug] = true
		}
	}
	var best *kernel.ActiveTask
	for i := range tasks {
		tk := tasks[i]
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
		linked := explicitActive[tk.TaskSlug]
		if !linked {
			if strings.TrimSpace(tk.SourceCardID) != cardID {
				continue
			}
			if tl.IsCardTaskTombstoned(cardID, tk.TaskSlug) {
				continue
			}
		}
		if best == nil || tk.LastUpdatedAt > best.LastUpdatedAt || (tk.LastUpdatedAt == best.LastUpdatedAt && tk.TaskSlug < best.TaskSlug) {
			cp := tk
			best = &cp
		}
	}
	return best
}

// FindLiveTaskBySourceCard returns the deterministic live untainted task launched from cardID
// (active or idle, non-archived/completed/cancelled/fenced, non-reader). When multiple live tasks
// share SourceCardID (via overflow "Start another task"), the most recently updated live task wins
// with tie-break by TaskSlug ascending (RFC-0042 §3.1 item 5).
func FindLiveTaskBySourceCard(tasks []kernel.ActiveTask, cardID string, now time.Time) *kernel.ActiveTask {
	return FindActiveSpawnedTask(tasks, kernel.TaskLinks{}, cardID, now)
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

// ComputeWorkspaceNeedIDsSig returns a 12-hex SHA-256 digest of the sorted unique NeedsOwner change IDs
// on se, or "" when se has no NeedsOwner changes (RFC-0046 §3.1 / §4.2).
func ComputeWorkspaceNeedIDsSig(se *workspace.SurfaceEntry) string {
	if se == nil || len(se.Changes) == 0 {
		return ""
	}
	seen := make(map[string]bool, len(se.Changes))
	var ids []string
	for _, ch := range se.Changes {
		if !ch.NeedsOwner {
			continue
		}
		id := strings.TrimSpace(ch.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return ""
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return hex.EncodeToString(sum[:6])
}

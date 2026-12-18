package needsme

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

const (
	// SignOpenSourceTaskLabel is a closed Go constant label for SIGN lane open_task actions (RT-9, F14).
	// Never interpolate agent-authored task titles onto signing sheets.
	SignOpenSourceTaskLabel = "Open source task"

	routeIdleDecayAfter  = 72 * time.Hour
	routePickerOnlyAfter = 14 * 24 * time.Hour
)

var (
	reSoftChangeRef = regexp.MustCompile(`\b(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d{1,7}|PR\s*#\d{1,7}|#\d{2,7}|[A-Z]{2,10}-\d{1,7})\b`)
	reRouteToken    = regexp.MustCompile(`[a-z0-9][a-z0-9._-]{2,31}`)
	reAnchorURL     = regexp.MustCompile(`^url:[a-z0-9.-]+/.+$`)
	reAnchorChange  = regexp.MustCompile(`^change:[a-z0-9_.-]+:[A-Za-z0-9_./#-]{2,128}$`)
)

type eligibleTask struct {
	task          kernel.ActiveTask
	slug          string
	convID        string
	status        string
	isReader      bool
	tainted       bool
	taintRec      taint.Record
	lastUpdatedAt time.Time
	idleAge       time.Duration
	idleOver72h   bool
	idleOver14d   bool
}

type routeIndex struct {
	vaultDir       string
	now            time.Time
	knownFD        map[string]bool
	bySlug         map[string]*eligibleTask
	byConv         map[string]*eligibleTask
	untainted      []*eligibleTask
	readers        []*eligibleTask
	changeToSlugs  map[string][]string // normalized change key -> sorted untainted slugs
	urlToSlugs     map[string][]string // normalized url:<host>/<path> -> sorted untainted slugs
	wsToSlugs      map[string][]string // lower workspace name -> sorted untainted slugs
	wsTokensBySlug map[string]map[string]bool
	hintBySlug     map[string]map[string]bool
	goalBySlug     map[string]kernel.Goal
	acctCache      map[string]string
}

// IsTaskEligibleForRouting checks the RFC-0040 §4.4 eligibility predicate for a task snapshot.
func IsTaskEligibleForRouting(vaultDir string, tk kernel.ActiveTask, knownFD map[string]bool, now time.Time) bool {
	if tk.EffectiveKind() != "task" {
		return false
	}
	st := tk.EffectiveStatus(now)
	if st != "active" && st != "idle" {
		return false
	}
	cid := strings.TrimSpace(tk.ConversationID)
	if cid == "" || tk.Ephemeral || strings.TrimSpace(tk.FencedAt) != "" {
		return false
	}
	if strings.TrimSpace(tk.TaskSlug) == "" {
		return false
	}
	if knownFD[strings.ToLower(cid)] || knownFD[cid] {
		return false
	}
	if _, fenced := kernel.IsConversationFenced(vaultDir, cid); fenced {
		return false
	}
	return true
}

func isSupersededConv(tasks []kernel.ActiveTask) map[string]bool {
	sup := make(map[string]bool)
	for _, t := range tasks {
		for _, old := range t.SupersededConversationIDs {
			if s := strings.ToLower(strings.TrimSpace(old)); s != "" {
				sup[s] = true
			}
		}
	}
	return sup
}

func buildRouteIndex(vaultDir string, tasks []kernel.ActiveTask, wsEntries []workspace.SurfaceEntry, goals []kernel.Goal, hints []TopicHint, now time.Time) *routeIndex {
	knownFD := kernel.GetKnownFrontDeskIDSet(vaultDir)
	superseded := isSupersededConv(tasks)
	idx := &routeIndex{
		vaultDir:       vaultDir,
		now:            now,
		knownFD:        knownFD,
		bySlug:         make(map[string]*eligibleTask),
		byConv:         make(map[string]*eligibleTask),
		changeToSlugs:  make(map[string][]string),
		urlToSlugs:     make(map[string][]string),
		wsToSlugs:      make(map[string][]string),
		wsTokensBySlug: make(map[string]map[string]bool),
		hintBySlug:     make(map[string]map[string]bool),
		goalBySlug:     make(map[string]kernel.Goal, len(goals)),
		acctCache:      make(map[string]string),
	}
	for _, g := range goals {
		if slug := strings.TrimSpace(g.Slug); slug != "" {
			idx.goalBySlug[slug] = g
		}
	}
	for _, tk := range tasks {
		if !IsTaskEligibleForRouting(vaultDir, tk, knownFD, now) {
			continue
		}
		cid := strings.TrimSpace(tk.ConversationID)
		if superseded[strings.ToLower(cid)] {
			continue
		}
		tRec, isTainted := taint.Check(vaultDir, cid)
		if isTainted && (tRec.IsFailClosed() || tRec.Grant != nil || tRec.SchemaVersion >= taint.SchemaVersion) {
			// Fenced / granted / v2-tainted sessions are never routing targets (§3.2, §4.4).
			continue
		}
		ts, okTS := parseTS(tk.LastUpdatedAt)
		if !okTS {
			ts, _ = parseTS(tk.CreatedAt)
		}
		var idleAge time.Duration
		if !ts.IsZero() && now.After(ts) {
			idleAge = now.Sub(ts)
		}
		isReader := strings.TrimSpace(tk.ReaderFor) != "" || isTainted
		et := &eligibleTask{
			task:          tk,
			slug:          strings.TrimSpace(tk.TaskSlug),
			convID:        cid,
			status:        tk.EffectiveStatus(now),
			isReader:      isReader,
			tainted:       isTainted,
			taintRec:      tRec,
			lastUpdatedAt: ts,
			idleAge:       idleAge,
			idleOver72h:   idleAge > routeIdleDecayAfter,
			idleOver14d:   idleAge > routePickerOnlyAfter,
		}
		idx.bySlug[et.slug] = et
		idx.byConv[strings.ToLower(cid)] = et
		if isReader {
			idx.readers = append(idx.readers, et)
		} else {
			idx.untainted = append(idx.untainted, et)
		}
	}
	sort.SliceStable(idx.untainted, func(i, j int) bool {
		if !idx.untainted[i].lastUpdatedAt.Equal(idx.untainted[j].lastUpdatedAt) {
			return idx.untainted[i].lastUpdatedAt.After(idx.untainted[j].lastUpdatedAt)
		}
		return idx.untainted[i].slug < idx.untainted[j].slug
	})
	sort.SliceStable(idx.readers, func(i, j int) bool {
		if !idx.readers[i].lastUpdatedAt.Equal(idx.readers[j].lastUpdatedAt) {
			return idx.readers[i].lastUpdatedAt.After(idx.readers[j].lastUpdatedAt)
		}
		return idx.readers[i].slug < idx.readers[j].slug
	})

	// Index all open ChangeRefs and workspace names against eligible untainted tasks (F13).
	addUnique := func(m map[string][]string, k, slug string) {
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" || slug == "" {
			return
		}
		for _, prev := range m[k] {
			if prev == slug {
				return
			}
		}
		m[k] = append(m[k], slug)
	}
	for _, ws := range wsEntries {
		var slugs []string
		seenSlug := make(map[string]bool)
		addSlug := func(raw string) {
			s := strings.TrimSpace(raw)
			if s == "" || seenSlug[s] {
				return
			}
			if et := idx.bySlug[s]; et != nil && !et.isReader {
				seenSlug[s] = true
				slugs = append(slugs, s)
			}
		}
		addSlug(ws.WriterTask)
		for _, bt := range ws.BoundTasks {
			addSlug(bt)
		}
		if len(slugs) == 0 {
			continue
		}
		sort.Strings(slugs)
		wsName := strings.TrimSpace(ws.Name)
		if wsName == "" {
			wsName = strings.TrimSpace(ws.WorkspaceID)
		}
		for _, s := range slugs {
			if wsName != "" {
				addUnique(idx.wsToSlugs, wsName, s)
				tokSet := idx.wsTokensBySlug[s]
				if tokSet == nil {
					tokSet = make(map[string]bool)
					idx.wsTokensBySlug[s] = tokSet
				}
				for _, tok := range extractRouteTokens(wsName) {
					tokSet[tok] = true
				}
			}
		}
		for _, ch := range ws.Changes {
			if ch.State == workspace.ChangeLanded || ch.State == workspace.ChangeAbandoned {
				continue
			}
			cid := strings.TrimSpace(ch.ID)
			if cid != "" {
				for _, s := range slugs {
					addUnique(idx.changeToSlugs, cid, s)
					if prov := strings.ToLower(strings.TrimSpace(ws.ProviderShort)); prov != "" {
						addUnique(idx.changeToSlugs, "change:"+prov+":"+cid, s)
					}
					if provFull := strings.ToLower(strings.TrimSpace(ws.Provider)); provFull != "" {
						addUnique(idx.changeToSlugs, "change:"+provFull+":"+cid, s)
					}
				}
			}
			if nu := normalizeURLAnchor(ch.URL); nu != "" {
				for _, s := range slugs {
					addUnique(idx.urlToSlugs, nu, s)
				}
			}
		}
	}

	// Index injected soft FocusTopic hints by conversation ID / workspace name.
	for _, h := range hints {
		if len(h.Tokens) == 0 {
			continue
		}
		var targetSlugs []string
		if cid := strings.ToLower(strings.TrimSpace(h.ConversationID)); cid != "" {
			if et := idx.byConv[cid]; et != nil && !et.isReader {
				targetSlugs = append(targetSlugs, et.slug)
			}
		}
		if wn := strings.ToLower(strings.TrimSpace(h.WorkspaceName)); wn != "" {
			targetSlugs = append(targetSlugs, idx.wsToSlugs[wn]...)
		}
		for _, s := range targetSlugs {
			set := idx.hintBySlug[s]
			if set == nil {
				set = make(map[string]bool)
				idx.hintBySlug[s] = set
			}
			for _, tok := range h.Tokens {
				lt := strings.ToLower(strings.TrimSpace(tok))
				if len(lt) >= 4 {
					set[lt] = true
				}
			}
		}
	}
	return idx
}

func (idx *routeIndex) resolveAccount(conn, acct string) string {
	c := strings.ToLower(strings.TrimSpace(conn))
	a := strings.TrimSpace(acct)
	if a != "" {
		return a
	}
	if c == "" {
		return ""
	}
	if cached, ok := idx.acctCache[c]; ok {
		return cached
	}
	res := watcher.ResolveDefaultAccount(idx.vaultDir, c, "")
	idx.acctCache[c] = res
	return res
}

func normalizeURLAnchor(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return ""
	}
	p := strings.TrimRight(u.EscapedPath(), "/")
	if p == "" || p == "/" {
		return ""
	}
	return "url:" + strings.ToLower(u.Hostname()) + p
}

func extractRouteTokens(text string) []string {
	matches := reRouteToken.FindAllString(strings.ToLower(text), -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) < 4 || isRouteStopword(m) || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}

var routeStopwords = map[string]bool{
	"with": true, "from": true, "that": true, "this": true, "have": true,
	"will": true, "your": true, "about": true, "review": true, "update": true,
	"task": true, "general": true, "prepared": true, "main": true, "work": true,
	"thread": true, "item": true, "brief": true, "needs": true, "https": true,
	"http": true, "default": true, "gmail": true, "gchat": true, "email": true,
}

func isRouteStopword(s string) bool { return routeStopwords[s] }

func displayTaskLabel(et *eligibleTask) string {
	if et == nil {
		return ""
	}
	if et.isReader || et.tainted {
		return "review thread"
	}
	return store.TruncateRunesWithSuffix(et.slug, 28, "…")
}

// FindReusableThreadReader locates the most recently updated live eligible side reader
// covering normalized (conn, acct, threadKey) for idempotent open-thread / resume_review (RFC-0040 §3.3).
// Requires non-empty conn and threadKey.
func FindReusableThreadReader(vaultDir string, tasks []kernel.ActiveTask, conn, acct, threadKey string, now time.Time) (kernel.ActiveTask, bool) {
	c := strings.TrimSpace(conn)
	tk := taint.NormThreadKey(c, threadKey)
	if c == "" || tk == "" {
		return kernel.ActiveTask{}, false
	}
	resolvedAcct := watcher.ResolveDefaultAccount(vaultDir, c, acct)
	anchor := taint.CanonicalThreadAnchor(c, resolvedAcct, tk)
	knownFD := kernel.GetKnownFrontDeskIDSet(vaultDir)
	superseded := isSupersededConv(tasks)

	var best kernel.ActiveTask
	var bestTS time.Time
	found := false
	for _, t := range tasks {
		if !IsTaskEligibleForRouting(vaultDir, t, knownFD, now) {
			continue
		}
		cid := strings.TrimSpace(t.ConversationID)
		if superseded[strings.ToLower(cid)] {
			continue
		}
		tRec, isTainted := taint.Check(vaultDir, cid)
		if isTainted && (tRec.IsFailClosed() || tRec.Grant != nil || tRec.SchemaVersion >= taint.SchemaVersion) {
			continue
		}
		matchesReaderFor := strings.TrimSpace(t.ReaderFor) != "" && strings.EqualFold(strings.TrimSpace(t.ReaderFor), anchor)
		matchesTaint := taint.IsQualifyingQuarantinedReader(tRec, isTainted, c, resolvedAcct, tk)
		if !matchesReaderFor && !matchesTaint {
			continue
		}
		ts, _ := parseTS(t.LastUpdatedAt)
		if !found || ts.After(bestTS) || (ts.Equal(bestTS) && t.TaskSlug < best.TaskSlug) {
			best = t
			bestTS = ts
			found = true
		}
	}
	return best, found
}

func (idx *routeIndex) findReusableReader(conn, acct, threadKey string) (*eligibleTask, bool) {
	c := strings.TrimSpace(conn)
	tk := taint.NormThreadKey(c, threadKey)
	if c == "" || tk == "" {
		return nil, false
	}
	resolvedAcct := idx.resolveAccount(c, acct)
	anchor := taint.CanonicalThreadAnchor(c, resolvedAcct, tk)
	for _, et := range idx.readers {
		if strings.TrimSpace(et.task.ReaderFor) != "" && strings.EqualFold(strings.TrimSpace(et.task.ReaderFor), anchor) {
			return et, true
		}
		if taint.IsQualifyingQuarantinedReader(et.taintRec, et.tainted, c, resolvedAcct, tk) {
			return et, true
		}
	}
	return nil, false
}

func (idx *routeIndex) softMatches(it outbox.OutboxItem) []RouteCandidate {
	type hit struct {
		score  int
		reason string
		et     *eligibleTask
	}
	hits := make(map[string]*hit)
	add := func(et *eligibleTask, score int, reason string) {
		if et == nil || et.isReader || et.idleOver14d {
			return
		}
		h := hits[et.slug]
		if h == nil {
			hits[et.slug] = &hit{score: score, reason: reason, et: et}
			return
		}
		h.score += score
		if h.reason == "" {
			h.reason = reason
		}
	}
	text := strings.TrimSpace(it.Title + " " + it.InShort + " " + it.PrepSummary + " " + it.Summary)
	// 1. Regex PR/issue refs in text matched against open workspace changes.
	for _, ref := range reSoftChangeRef.FindAllString(text, 8) {
		normRef := strings.ToLower(strings.TrimSpace(ref))
		for _, slug := range idx.changeToSlugs[normRef] {
			add(idx.bySlug[slug], 30, "mentions "+ref)
		}
	}
	// 2. Worker-supplied entityKey / incidentKey tokens against workspace/slug.
	for _, rawKey := range []string{it.EntityKey, it.IncidentKey} {
		lk := strings.ToLower(strings.TrimSpace(rawKey))
		if lk == "" {
			continue
		}
		for _, et := range idx.untainted {
			if strings.Contains(lk, strings.ToLower(et.slug)) {
				add(et, 20, "key matches task")
			}
		}
	}
	// 3. Scope equality (excluding generic "general" / "prepared").
	itemScope := strings.ToLower(strings.TrimSpace(it.Scope))
	if itemScope != "" && itemScope != "general" && itemScope != "prepared" {
		for _, et := range idx.untainted {
			if strings.EqualFold(et.task.EffectiveScope(), itemScope) {
				add(et, 10, "same scope ("+itemScope+")")
			}
		}
	}
	// 4. Token overlap with injected FocusTopic hints and workspace names.
	toks := extractRouteTokens(text)
	if len(toks) > 0 {
		for _, et := range idx.untainted {
			overlap := 0
			hSet := idx.hintBySlug[et.slug]
			wSet := idx.wsTokensBySlug[et.slug]
			for _, tok := range toks {
				if hSet[tok] || wSet[tok] {
					overlap++
				}
			}
			if overlap >= 2 {
				add(et, overlap*8, "topic overlap")
			}
		}
	}
	if len(hits) == 0 {
		return nil
	}
	list := make([]*hit, 0, len(hits))
	for _, h := range hits {
		list = append(list, h)
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].score != list[j].score {
			return list[i].score > list[j].score
		}
		if !list[i].et.lastUpdatedAt.Equal(list[j].et.lastUpdatedAt) {
			return list[i].et.lastUpdatedAt.After(list[j].et.lastUpdatedAt)
		}
		return list[i].et.slug < list[j].et.slug
	})
	if len(list) > 3 {
		list = list[:3]
	}
	out := make([]RouteCandidate, 0, len(list))
	for _, h := range list {
		out = append(out, RouteCandidate{
			TaskSlug:      h.et.slug,
			Label:         displayTaskLabel(h.et),
			Tier:          "soft",
			Mode:          "popover_note",
			Reason:        h.reason,
			IdleSinceAt:   h.et.task.LastUpdatedAt,
			IdleDecayed:   h.et.idleOver72h,
			LastUpdatedAt: h.et.task.LastUpdatedAt,
		})
	}
	return out
}

func derivedActionDigest(actions []CardAction) string {
	var parts []string
	for _, a := range actions {
		if a.Origin != "derived" && a.Verb != "resume_review" {
			continue
		}
		parts = append(parts, strings.Join([]string{a.Verb, a.Mode, a.Slot, a.TargetSlug, a.Tier, a.Label}, "|"))
	}
	if len(parts) == 0 {
		return ""
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:4])
}

func appendDerivedDigest(rev string, actions []CardAction) string {
	ad := derivedActionDigest(actions)
	if ad == "" {
		return rev
	}
	return rev + "." + ad
}

func deriveViewRouting(
	vaultDir string,
	view *View,
	tasks []kernel.ActiveTask,
	wsEntries []workspace.SurfaceEntry,
	goals []kernel.Goal,
	_ map[string]bool,
	opts ViewOptions,
	now time.Time,
) {
	idx := buildRouteIndex(vaultDir, tasks, wsEntries, goals, opts.Hints, now)

	// Populate EligibleTasks for the Route to… picker (untainted first, then readers).
	for _, et := range idx.untainted {
		view.EligibleTasks = append(view.EligibleTasks, EligibleTaskOption{
			TaskSlug:      et.slug,
			Label:         displayTaskLabel(et),
			Scope:         et.task.EffectiveScope(),
			Status:        et.status,
			LastUpdatedAt: et.task.LastUpdatedAt,
			IdleOver14d:   et.idleOver14d,
		})
	}
	for _, et := range idx.readers {
		view.EligibleTasks = append(view.EligibleTasks, EligibleTaskOption{
			TaskSlug:      et.slug,
			Label:         displayTaskLabel(et),
			Scope:         et.task.EffectiveScope(),
			Status:        et.status,
			IsReader:      true,
			ReaderFor:     strings.TrimSpace(et.task.ReaderFor),
			LastUpdatedAt: et.task.LastUpdatedAt,
			IdleOver14d:   et.idleOver14d,
		})
	}

	// 1. SIGN lane: strictly nav-only `open_task` with constant label SignOpenSourceTaskLabel (RT-9, F14).
	for gi := range view.SignGroups {
		for ri := range view.SignGroups[gi].Rows {
			row := &view.SignGroups[gi].Rows[ri]
			cid := strings.ToLower(strings.TrimSpace(row.Proposal.ConversationID))
			if cid == "" {
				continue
			}
			et := idx.byConv[cid]
			if et == nil {
				continue
			}
			// Constant label only; never interpolate agent-authored task titles onto SIGN.
			row.Actions = append(row.Actions, CardAction{
				Verb:      "open_task",
				Label:     SignOpenSourceTaskLabel,
				Slot:      "quiet",
				Class:     "nav",
				Origin:    "derived",
				Mode:      "client_nav",
				TargetKey: et.convID,
			})
			row.Rev = appendDerivedDigest(row.Rev, row.Actions)
		}
	}

	// 2. DECIDE lane (Phase A: read-only open_task + idempotent resume_review + soft Ops dry-run).
	for ci := range view.Decide {
		card := &view.Decide[ci]
		switch card.Kind {
		case "workspace":
			if card.Workspace == nil {
				continue
			}
			wsSlug := strings.TrimSpace(card.Workspace.WriterTask)
			if et := idx.bySlug[wsSlug]; et != nil && !et.isReader {
				card.Actions = append(card.Actions, CardAction{
					Verb:       "open_task",
					Label:      "Open " + displayTaskLabel(et),
					Slot:       "secondary",
					Class:      "nav",
					Origin:     "derived",
					Mode:       "client_nav",
					TargetSlug: et.slug,
					TargetKey:  et.convID,
				})
				card.MatchSummary = "writer task (" + displayTaskLabel(et) + ")"
				card.MatchedSlug = et.slug
				view.WouldRoute = append(view.WouldRoute, WouldRouteRow{
					CardID:   card.ID,
					Lane:     "DECIDE",
					Title:    card.Title,
					TaskSlug: et.slug,
					Tier:     "hard",
					Reason:   "workspace writer task",
					Verb:     "open_task",
					Mode:     "client_nav",
				})
			}
		case "ask":
			if card.Item == nil {
				continue
			}
			it := *card.Item
			resolvedAcct := idx.resolveAccount(it.Connector, it.Account)
			threadAnchor := taint.CanonicalThreadAnchor(it.Connector, resolvedAcct, it.ThreadKey)
			if m, ok := view.MetaByID[card.ID]; ok {
				m.ThreadAnchor = threadAnchor
				view.MetaByID[card.ID] = m
			}
			// Idempotent resume_review upgrade for live same-thread reader (Phase A).
			if it.Tainted && strings.TrimSpace(it.Connector) != "" && taint.NormThreadKey(it.Connector, it.ThreadKey) != "" {
				if reader, ok := idx.findReusableReader(it.Connector, it.Account, it.ThreadKey); ok {
					for ai := range card.Actions {
						if card.Actions[ai].Verb == "open_thread" {
							card.Actions[ai].Verb = "resume_review"
							card.Actions[ai].Label = "Resume review"
							card.Actions[ai].Origin = "derived"
							card.Actions[ai].Mode = "direct"
							card.Actions[ai].TargetSlug = reader.slug
							break
						}
					}
					view.WouldRoute = append(view.WouldRoute, WouldRouteRow{
						CardID:   card.ID,
						Lane:     "DECIDE",
						Title:    card.Title,
						Tainted:  true,
						TaskSlug: reader.slug,
						Tier:     "reader",
						Reason:   "existing same-thread reader",
						Anchor:   threadAnchor,
						Verb:     "resume_review",
						Mode:     "direct",
					})
				}
			}
			// Untainted SourceConvID derives open_task only (never route_to_task, F3).
			if !it.Tainted && strings.TrimSpace(it.SourceConvID) != "" {
				if et := idx.byConv[strings.ToLower(strings.TrimSpace(it.SourceConvID))]; et != nil && !et.isReader {
					slot := "secondary"
					for _, a := range card.Actions {
						if a.Slot == "secondary" {
							slot = "overflow"
							break
						}
					}
					card.Actions = append(card.Actions, CardAction{
						Verb:       "open_task",
						Label:      "Open " + displayTaskLabel(et),
						Slot:       slot,
						Class:      "nav",
						Origin:     "derived",
						Mode:       "client_nav",
						TargetSlug: et.slug,
						TargetKey:  et.convID,
					})
					card.MatchSummary = "source task (" + displayTaskLabel(et) + ")"
					card.MatchedSlug = et.slug
				}
			}
			// Soft matches (recorded for Ops dry-run + overflow open_task hint in Phase A).
			soft := idx.softMatches(it)
			if len(soft) > 0 {
				card.RouteCandidates = soft
				if m, ok := view.MetaByID[card.ID]; ok {
					m.Candidates = soft
					view.MetaByID[card.ID] = m
				}
				top := soft[0]
				if card.MatchedSlug == "" {
					view.WouldRoute = append(view.WouldRoute, WouldRouteRow{
						CardID:   card.ID,
						Lane:     "DECIDE",
						Title:    card.Title,
						Tainted:  it.Tainted,
						TaskSlug: top.TaskSlug,
						Tier:     "soft",
						Reason:   top.Reason,
						Anchor:   threadAnchor,
						Verb:     "open_task",
						Mode:     "popover_note",
					})
				}
			}
		}
		card.Rev = appendDerivedDigest(card.Rev, card.Actions)
		if m, ok := view.MetaByID[card.ID]; ok {
			m.Rev = card.Rev
			m.MatchSummary = card.MatchSummary
			m.MatchedSlug = card.MatchedSlug
			m.MatchedAnchor = card.MatchedAnchor
			view.MetaByID[card.ID] = m
		}
	}
	// Keep keep-alive references on regexes used in Phase B.
	_ = reAnchorURL
	_ = reAnchorChange
}

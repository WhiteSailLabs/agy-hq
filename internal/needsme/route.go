package needsme

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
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
	reSoftChangeRef           = regexp.MustCompile(`\b(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d{1,7}|PR\s*#\d{1,7}|#\d{2,7}|[A-Z]{2,10}-\d{1,7})\b`)
	reRouteToken              = regexp.MustCompile(`[a-z0-9][a-z0-9._-]{2,31}`)
	reAnchorURL               = regexp.MustCompile(`^url:[a-z0-9.-]+/.+$`)
	reAnchorChange            = regexp.MustCompile(`^change:[a-z0-9_.-]+:[A-Za-z0-9_./#-]{2,128}$`)
	reBareDigits              = regexp.MustCompile(`^[0-9]+$`)
	reTaskTitleBracketPrefix  = regexp.MustCompile(`(?i)^\[(?:task|subagent):[^\]]+\]\s*`)
	reTaskTitleModelSuffix    = regexp.MustCompile(`(?i)\s*\((?:quick|routine|standard|heavy|deep-medium|deep)/[^)]+\)$`)
	reTaskTitleTakeoverSuffix = regexp.MustCompile(`(?i)\s*\(takeover\)$`)
)

// RouteTargetDecision records whether a specific eligible taskSlug may receive a routed
// message from an item and with what trust-enforced delivery mode.
type RouteTargetDecision struct {
	TaskSlug       string
	ConversationID string
	Mode           string // direct | popover_note
	Tier           string // pinned | hard | soft | reader | manual
	Anchor         string
	IsReader       bool
	FreshReader    bool
	Reason         string
}

// ItemRoutePlan is the single-source routing projection shared between read-time View
// rendering and POST /api/needs-me/route re-derivation (RFC-0040 §3.4, F12).
type ItemRoutePlan struct {
	HasPending       bool
	ThreadAnchor     string
	ResolvedAccount  string
	MatchTier        string // pinned | hard | soft | reader | ""
	MatchedSlug      string
	MatchedAnchor    string
	MatchSummary     string
	Primary          *CardAction
	Secondary        *CardAction
	Overflow         []CardAction
	LaterRoute       *CardAction
	Candidates       []RouteCandidate
	WouldRoute       *WouldRouteRow
	UnmatchedChanges []string
	ReuseReader      *kernel.ActiveTask
	ReaderBehindRev  bool
	AllowedTargets   map[string]RouteTargetDecision
}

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
	vaultDir         string
	now              time.Time
	knownFD          map[string]bool
	bySlug           map[string]*eligibleTask
	byConv           map[string]*eligibleTask
	untainted        []*eligibleTask
	readers          []*eligibleTask
	changeToSlugs    map[string][]string // normalized change key -> sorted untainted slugs
	urlToSlugs       map[string][]string // normalized url:<host>/<path> -> sorted untainted slugs
	wsToSlugs        map[string][]string // lower workspace name -> sorted untainted slugs
	wsTokensBySlug   map[string]map[string]bool
	taskTokensBySlug map[string]map[string]bool
	hintBySlug       map[string]map[string]bool
	goalBySlug       map[string]kernel.Goal
	acctCache        map[string]string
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
		vaultDir:         vaultDir,
		now:              now,
		knownFD:          knownFD,
		bySlug:           make(map[string]*eligibleTask),
		byConv:           make(map[string]*eligibleTask),
		changeToSlugs:    make(map[string][]string),
		urlToSlugs:       make(map[string][]string),
		wsToSlugs:        make(map[string][]string),
		wsTokensBySlug:   make(map[string]map[string]bool),
		taskTokensBySlug: make(map[string]map[string]bool),
		hintBySlug:       make(map[string]map[string]bool),
		goalBySlug:       make(map[string]kernel.Goal, len(goals)),
		acctCache:        make(map[string]string),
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
		ts, okTS := store.ParseRFC3339(tk.LastUpdatedAt)
		if !okTS {
			ts, _ = store.ParseRFC3339(tk.CreatedAt)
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
			// Index live cleaned task title and non-generic scope directly so sidebar renames
			// and active tasks outside radar's 72h journal window re-match immediately.
			tSet := make(map[string]bool)
			for _, tok := range extractRouteTokens(formatTaskDisplayTitleString(tk.Title)) {
				tSet[tok] = true
			}
			effScope := strings.ToLower(strings.TrimSpace(tk.EffectiveScope()))
			if effScope != "" && effScope != "general" && effScope != "prepared" && effScope != "task" {
				for _, tok := range extractRouteTokens(effScope) {
					tSet[tok] = true
				}
			}
			if len(tSet) > 0 {
				idx.taskTokensBySlug[et.slug] = tSet
			}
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
				if !isHintStaleForRenamedTask(h.Label, et.task) {
					targetSlugs = append(targetSlugs, et.slug)
				}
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
				for _, expanded := range extractRouteTokens(tok) {
					set[expanded] = true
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
	addTok := func(tok string) {
		if len(tok) < 4 || isRouteStopword(tok) || seen[tok] {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	for _, m := range matches {
		addTok(m)
		if strings.ContainsAny(m, "-_.") {
			for _, part := range strings.FieldsFunc(m, func(r rune) bool {
				return r == '-' || r == '_' || r == '.'
			}) {
				if reBareDigits.MatchString(part) {
					continue
				}
				addTok(part)
			}
		}
	}
	return out
}

func formatTaskDisplayTitleString(rawTitle string) string {
	s := strings.TrimSpace(rawTitle)
	if s == "" {
		return ""
	}
	s = reTaskTitleBracketPrefix.ReplaceAllString(s, "")
	for i := 0; i < 2; i++ {
		next := reTaskTitleModelSuffix.ReplaceAllString(s, "")
		next = reTaskTitleTakeoverSuffix.ReplaceAllString(next, "")
		if next == s {
			break
		}
		s = next
	}
	return strings.Join(strings.Fields(s), " ")
}

func extractBracketScopeLower(rawTitle string) string {
	s := strings.TrimSpace(rawTitle)
	if !strings.HasPrefix(strings.ToLower(s), "[task:") {
		return ""
	}
	rest := s[len("[task:"):]
	idx := strings.Index(rest, "]")
	if idx <= 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(rest[:idx]))
}

// isHintStaleForRenamedTask reports whether a cached FocusTopic label predates a task rename
// (different display title or [Task:<scope>]) so stale pre-rename tokens don't linger in soft matching.
func isHintStaleForRenamedTask(hintLabel string, tk kernel.ActiveTask) bool {
	hl := strings.TrimSpace(hintLabel)
	if hl == "" {
		return false
	}
	if hScope := extractBracketScopeLower(hl); hScope != "" {
		if curScope := strings.ToLower(strings.TrimSpace(tk.EffectiveScope())); curScope != "" && hScope != curScope {
			return true
		}
	}
	a := strings.ToLower(formatTaskDisplayTitleString(hl))
	b := strings.ToLower(formatTaskDisplayTitleString(tk.Title))
	if a == "" || b == "" || a == b {
		return false
	}
	trimA := strings.TrimRight(a, ".…")
	if trimA != "" && strings.HasPrefix(b, trimA) {
		return false
	}
	return true
}

var routeStopwords = map[string]bool{
	"with": true, "from": true, "that": true, "this": true, "have": true,
	"will": true, "your": true, "about": true, "review": true, "update": true,
	"task": true, "general": true, "prepared": true, "main": true, "work": true,
	"thread": true, "item": true, "brief": true, "needs": true, "https": true,
	"http": true, "default": true, "gmail": true, "gchat": true, "email": true,
}

func isRouteStopword(s string) bool { return routeStopwords[s] }

// FormatTaskDisplayName derives a clean human-readable display name from ActiveTask.Title
// (stripping leading `[Task:<scope>]` prefixes and trailing `(takeover)` / `(tier/model)` tags),
// falling back to TaskSlug when Title is empty.
func FormatTaskDisplayName(tk kernel.ActiveTask, maxRunes int) string {
	s := formatTaskDisplayTitleString(tk.Title)
	if s == "" {
		s = strings.TrimSpace(tk.TaskSlug)
	}
	if maxRunes > 0 {
		return store.TruncateRunesWithSuffix(s, maxRunes, "…")
	}
	return s
}

func displayTaskLabel(et *eligibleTask) string {
	if et == nil {
		return ""
	}
	if et.isReader || et.tainted {
		return "review thread"
	}
	return FormatTaskDisplayName(et.task, 32)
}

func displayTaskPickerLabel(et *eligibleTask) string {
	if et == nil {
		return ""
	}
	if et.isReader || et.tainted {
		return "review thread"
	}
	return FormatTaskDisplayName(et.task, 52)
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
		ts, _ := store.ParseRFC3339(t.LastUpdatedAt)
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
	// 3. Token overlap with live task title/scope, FocusTopic hints, and workspace names.
	toks := extractRouteTokens(text)
	if len(toks) > 0 {
		for _, et := range idx.untainted {
			overlap := 0
			tSet := idx.taskTokensBySlug[et.slug]
			hSet := idx.hintBySlug[et.slug]
			wSet := idx.wsTokensBySlug[et.slug]
			for _, tok := range toks {
				if tSet[tok] || hSet[tok] || wSet[tok] {
					overlap++
				}
			}
			if overlap >= 2 {
				add(et, overlap*8, "topic overlap")
			}
		}
	}
	// 4. Scope equality acts strictly as a tie-breaker boost for tasks that already
	// matched a concrete signal (mentions ref, key match, or >=2 topic token overlap).
	// Never create standalone "same scope" soft matches across unrelated threads.
	itemScope := strings.ToLower(strings.TrimSpace(it.Scope))
	if itemScope != "" && itemScope != "general" && itemScope != "prepared" {
		for _, et := range idx.untainted {
			if hits[et.slug] != nil && strings.EqualFold(et.task.EffectiveScope(), itemScope) {
				hits[et.slug].score += 10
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
			Label:         displayTaskPickerLabel(h.et),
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

func derivedActionDigest(actions []CardAction, inFlight *InFlightInfo, activeTaskSlug string) string {
	var parts []string
	for _, a := range actions {
		if a.Origin != "derived" && a.Verb != "resume_review" {
			continue
		}
		parts = append(parts, strings.Join([]string{a.Verb, a.Mode, a.Slot, a.TargetSlug, a.Tier, a.Label}, "|"))
	}
	if inFlight != nil {
		parts = append(parts, "inflight|"+inFlight.Kind+"|"+inFlight.Status)
	}
	if strings.TrimSpace(activeTaskSlug) != "" {
		parts = append(parts, "intask|"+strings.TrimSpace(activeTaskSlug))
	}
	if len(parts) == 0 {
		return ""
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:4])
}

func appendDerivedDigest(rev string, actions []CardAction, inFlight *InFlightInfo, activeTaskSlug string) string {
	ad := derivedActionDigest(actions, inFlight, activeTaskSlug)
	if ad == "" {
		return rev
	}
	return rev + "." + ad
}

// ResolveStagedReaderMode checks whether a fresh (<72h and covering SourceEventAt/UpdatedAt)
// staged thread snapshot exists for `it` so a qualifying same-thread reader may receive a
// `direct` wake-up instead of requiring an owner-typed `popover_note`.
func ResolveStagedReaderMode(vaultDir string, it outbox.OutboxItem, now time.Time) (bool, string) {
	conn := strings.TrimSpace(it.Connector)
	tk := taint.NormThreadKey(conn, it.ThreadKey)
	if vaultDir == "" || conn == "" || tk == "" {
		return false, "popover_note"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	acct := watcher.ResolveDefaultAccount(vaultDir, conn, it.Account)
	env, _, ok := watcher.LoadStagedThread(vaultDir, conn, acct, tk, now)
	if !ok {
		return false, "popover_note"
	}
	minTSRaw := strings.TrimSpace(it.SourceEventAt)
	if minTSRaw == "" {
		minTSRaw = strings.TrimSpace(it.UpdatedAt)
	}
	minFetchAt, _ := store.ParseRFC3339(minTSRaw)
	if !watcher.IsStagedThreadFreshForEvents(env, minFetchAt) {
		return false, "popover_note"
	}
	if fs, okFS := store.ParseRFC3339(env.FetchStartedAt); okFS && now.Sub(fs) >= 72*time.Hour {
		return false, "popover_note"
	}
	return true, "direct"
}

// LiveProposalRefsForItem returns the deduplicated live pending proposal IDs currently
// linked to it (resolving forwarded restage chains cleanly, RFC-0045 §5.2).
func LiveProposalRefsForItem(it outbox.OutboxItem, pendingSet map[string]bool, forwardedTo map[string]string) []string {
	if len(pendingSet) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var live []string
	for _, r := range outbox.RawProposalRefs(it) {
		if pendingSet[r] {
			if !seen[r] {
				seen[r] = true
				live = append(live, r)
			}
			continue
		}
		if len(forwardedTo) > 0 {
			if fwd, cycle := outbox.ResolveProposalRef(r, forwardedTo); !cycle && pendingSet[fwd] {
				if !seen[fwd] {
					seen[fwd] = true
					live = append(live, fwd)
				}
			}
		}
	}
	sort.Strings(live)
	return live
}

// HasPendingProposalRef reports whether `it` references any pending proposal (direct or forwarded).
func HasPendingProposalRef(it outbox.OutboxItem, pendingSet map[string]bool, forwardedTo map[string]string) bool {
	return len(LiveProposalRefsForItem(it, pendingSet, forwardedTo)) > 0
}

// DeriveItemRoutePlan computes the authoritative routing plan for a single OutboxItem using the
// exact same routeIndex and taint-matrix logic as LoadView (RFC-0040 §3.4, F12).
func DeriveItemRoutePlan(
	vaultDir string,
	it outbox.OutboxItem,
	lane string,
	hasLiveConsequential bool,
	tasks []kernel.ActiveTask,
	wsEntries []workspace.SurfaceEntry,
	goals []kernel.Goal,
	pendingSet map[string]bool,
	forwardedTo map[string]string,
	tl kernel.TaskLinks,
	hints []TopicHint,
	now time.Time,
) ItemRoutePlan {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	idx := buildRouteIndex(vaultDir, tasks, wsEntries, goals, hints, now)
	return idx.planItem(it, lane, hasLiveConsequential, pendingSet, forwardedTo, tl)
}

func (idx *routeIndex) findQualifyingReader(conn, resolvedAcct, threadKey string) (*eligibleTask, bool) {
	c := strings.TrimSpace(conn)
	tk := taint.NormThreadKey(c, threadKey)
	if c == "" || tk == "" {
		return nil, false
	}
	for _, et := range idx.readers {
		if taint.IsQualifyingQuarantinedReader(et.taintRec, et.tainted, c, resolvedAcct, tk) {
			return et, true
		}
	}
	return nil, false
}

func (idx *routeIndex) planItem(
	it outbox.OutboxItem,
	lane string,
	hasLiveConsequential bool,
	pendingSet map[string]bool,
	forwardedTo map[string]string,
	tl kernel.TaskLinks,
) ItemRoutePlan {
	conn := strings.TrimSpace(it.Connector)
	tk := taint.NormThreadKey(conn, it.ThreadKey)
	resolvedAcct := idx.resolveAccount(conn, it.Account)
	threadAnchor := taint.CanonicalThreadAnchor(conn, resolvedAcct, tk)
	plan := ItemRoutePlan{
		ThreadAnchor:    threadAnchor,
		ResolvedAccount: resolvedAcct,
		AllowedTargets:  make(map[string]RouteTargetDecision),
	}

	if it.Tainted && conn != "" && tk != "" {
		if reuse, ok := idx.findReusableReader(conn, it.Account, tk); ok {
			cp := reuse.task
			plan.ReuseReader = &cp
		}
	}

	if HasPendingProposalRef(it, pendingSet, forwardedTo) {
		plan.HasPending = true
		return plan
	}

	emitter := outbox.EffectiveEmitterClass(it)
	sourceConvLower := strings.ToLower(strings.TrimSpace(it.SourceConvID))
	isSelfSource := func(et *eligibleTask) bool {
		return !it.Tainted && sourceConvLower != "" && strings.EqualFold(et.convID, sourceConvLower)
	}
	isSuppressed := func(anchor, slug string) bool {
		if anchor == "" || slug == "" || len(tl.Suppress) == 0 {
			return false
		}
		_, ok := tl.Suppress[anchor+"|"+slug]
		return ok
	}
	untaintedMode := "popover_note"
	if !it.Tainted && (emitter == "daemon" || emitter == "interactive") {
		untaintedMode = "direct"
	}

	for _, et := range idx.untainted {
		if isSelfSource(et) {
			continue
		}
		plan.AllowedTargets[et.slug] = RouteTargetDecision{
			TaskSlug:       et.slug,
			ConversationID: et.convID,
			Mode:           untaintedMode,
			Tier:           "manual",
			IsReader:       false,
		}
	}

	var qualReader *eligibleTask
	var readerMode string
	var readerFresh bool
	if it.Tainted && conn != "" && tk != "" {
		if qr, ok := idx.findQualifyingReader(conn, resolvedAcct, tk); ok {
			qualReader = qr
			readerFresh, readerMode = ResolveStagedReaderMode(idx.vaultDir, it, idx.now)
			rev := it.Revision
			if rev < 1 {
				rev = 1
			}
			lastSeen := 0
			if tl.ReaderSeen != nil {
				lastSeen = tl.ReaderSeen[qr.convID+"|"+it.ID].LastSeenRev
			}
			plan.ReaderBehindRev = rev > lastSeen
			plan.AllowedTargets[qr.slug] = RouteTargetDecision{
				TaskSlug:       qr.slug,
				ConversationID: qr.convID,
				Mode:           readerMode,
				Tier:           "reader",
				Anchor:         threadAnchor,
				IsReader:       true,
				FreshReader:    readerFresh,
				Reason:         "same-thread reader",
			}
		}
	}

	type anchorHit struct {
		et     *eligibleTask
		anchor string
		reason string
		tier   string // pinned | hard | soft | picker
	}
	var pinnedHits []anchorHit
	var hardHits []anchorHit
	var decayedSoft []RouteCandidate
	claimed := make(map[string]bool)

	applyDecay := func(baseTier string, et *eligibleTask) string {
		if et.idleOver14d {
			return "picker"
		}
		if et.idleOver72h {
			if baseTier == "pinned" {
				return "hard"
			}
			return "soft"
		}
		return baseTier
	}

	// 1. Pinned thread anchor (only for tainted or daemon emitters, never suppressed).
	if threadAnchor != "" && (it.Tainted || emitter == "daemon") && len(tl.Pins) > 0 {
		if pin, ok := tl.Pins[threadAnchor]; ok && !isSuppressed(threadAnchor, pin.TaskSlug) {
			if et := idx.bySlug[pin.TaskSlug]; et != nil && !et.isReader && !isSelfSource(et) {
				eff := applyDecay("pinned", et)
				claimed[et.slug] = true
				switch eff {
				case "pinned":
					pinnedHits = append(pinnedHits, anchorHit{et: et, anchor: threadAnchor, reason: "pinned thread", tier: "pinned"})
				case "hard":
					hardHits = append(hardHits, anchorHit{et: et, anchor: threadAnchor, reason: "pinned thread (idle >72h)", tier: "hard"})
				default:
					decayedSoft = append(decayedSoft, RouteCandidate{
						TaskSlug: et.slug, Label: displayTaskPickerLabel(et), Tier: "soft", Mode: untaintedMode,
						Reason: "pinned thread (idle >14d)", Anchor: threadAnchor,
						IdleSinceAt: et.task.LastUpdatedAt, IdleDecayed: true, LastUpdatedAt: et.task.LastUpdatedAt,
					})
				}
			}
		}
	}

	// 2. Hard Ring-0 anchors: verified ConnectorAnchors (provider_api) and daemon EntityKey.
	addHard := func(slug, anchor, reason string) {
		if claimed[slug] || isSuppressed(anchor, slug) {
			return
		}
		et := idx.bySlug[slug]
		if et == nil || et.isReader || isSelfSource(et) {
			return
		}
		claimed[slug] = true
		eff := applyDecay("hard", et)
		switch eff {
		case "hard":
			hardHits = append(hardHits, anchorHit{et: et, anchor: anchor, reason: reason, tier: "hard"})
		case "soft":
			decayedSoft = append(decayedSoft, RouteCandidate{
				TaskSlug: et.slug, Label: displayTaskPickerLabel(et), Tier: "soft", Mode: untaintedMode,
				Reason: reason + " (idle >72h)", Anchor: anchor,
				IdleSinceAt: et.task.LastUpdatedAt, IdleDecayed: true, LastUpdatedAt: et.task.LastUpdatedAt,
			})
		default:
			decayedSoft = append(decayedSoft, RouteCandidate{
				TaskSlug: et.slug, Label: displayTaskPickerLabel(et), Tier: "soft", Mode: untaintedMode,
				Reason: reason + " (idle >14d)", Anchor: anchor,
				IdleSinceAt: et.task.LastUpdatedAt, IdleDecayed: true, LastUpdatedAt: et.task.LastUpdatedAt,
			})
		}
	}

	seenUnmatched := make(map[string]bool)
	for _, rawAnchor := range it.ConnectorAnchors {
		a := strings.TrimSpace(rawAnchor)
		if a == "" {
			continue
		}
		if reAnchorChange.MatchString(a) {
			parts := strings.SplitN(a, ":", 3)
			if len(parts) != 3 || reBareDigits.MatchString(parts[2]) {
				continue
			}
			suffix := parts[2]
			var slugs []string
			slugs = append(slugs, idx.changeToSlugs[strings.ToLower(a)]...)
			slugs = append(slugs, idx.changeToSlugs[strings.ToLower(suffix)]...)
			if len(slugs) == 0 {
				if !seenUnmatched[a] {
					seenUnmatched[a] = true
					plan.UnmatchedChanges = append(plan.UnmatchedChanges, a)
				}
				continue
			}
			for _, s := range slugs {
				addHard(s, a, "open change "+suffix)
			}
		} else if reAnchorURL.MatchString(a) {
			for _, s := range idx.urlToSlugs[strings.ToLower(a)] {
				addHard(s, a, "matches change URL")
			}
		}
	}

	if !it.Tainted && emitter == "daemon" {
		if ek := strings.TrimSpace(it.EntityKey); ek != "" {
			anchor := "entity:" + ek
			lek := strings.ToLower(ek)
			if et := idx.bySlug[ek]; et != nil {
				addHard(et.slug, anchor, "matches entity key")
			} else if strings.HasPrefix(lek, "task:") {
				if et := idx.bySlug[strings.TrimSpace(ek[5:])]; et != nil {
					addHard(et.slug, anchor, "matches entity key")
				}
			}
			for _, s := range idx.changeToSlugs[lek] {
				addHard(s, anchor, "matches entity change")
			}
			for _, s := range idx.wsToSlugs[lek] {
				addHard(s, anchor, "matches workspace")
			}
		}
	}

	sort.SliceStable(hardHits, func(i, j int) bool {
		if !hardHits[i].et.lastUpdatedAt.Equal(hardHits[j].et.lastUpdatedAt) {
			return hardHits[i].et.lastUpdatedAt.After(hardHits[j].et.lastUpdatedAt)
		}
		return hardHits[i].et.slug < hardHits[j].et.slug
	})

	// 3. Soft matches (never SuggestedSlug; exclude self-source, claimed, and suppressed).
	// Wildcard suppression (anchor, "*") silences all heuristic soft guesses on this thread
	// in one click so unrelated new issues never whack-a-mole through secondary candidates.
	var softHits []RouteCandidate
	if !isSuppressed(threadAnchor, "*") {
		rawSoft := idx.softMatches(it)
		softHits = append(softHits, decayedSoft...)
		for _, sc := range rawSoft {
			if claimed[sc.TaskSlug] {
				continue
			}
			if et := idx.bySlug[sc.TaskSlug]; et == nil || isSelfSource(et) {
				continue
			}
			if isSuppressed(threadAnchor, sc.TaskSlug) {
				continue
			}
			sc.Mode = untaintedMode
			sc.Anchor = threadAnchor
			softHits = append(softHits, sc)
		}
	}

	// Build ranked Candidates (cap 3) and enrich AllowedTargets metadata.
	var cands []RouteCandidate
	for _, h := range pinnedHits {
		cands = append(cands, RouteCandidate{
			TaskSlug: h.et.slug, Label: displayTaskPickerLabel(h.et), Tier: "pinned", Mode: untaintedMode,
			Reason: h.reason, Anchor: h.anchor, IdleSinceAt: h.et.task.LastUpdatedAt, LastUpdatedAt: h.et.task.LastUpdatedAt,
		})
		if d, ok := plan.AllowedTargets[h.et.slug]; ok {
			d.Tier, d.Anchor, d.Reason = "pinned", h.anchor, h.reason
			plan.AllowedTargets[h.et.slug] = d
		}
	}
	for _, h := range hardHits {
		cands = append(cands, RouteCandidate{
			TaskSlug: h.et.slug, Label: displayTaskPickerLabel(h.et), Tier: "hard", Mode: untaintedMode,
			Reason: h.reason, Anchor: h.anchor, IdleSinceAt: h.et.task.LastUpdatedAt, IdleDecayed: h.et.idleOver72h, LastUpdatedAt: h.et.task.LastUpdatedAt,
		})
		if d, ok := plan.AllowedTargets[h.et.slug]; ok {
			d.Tier, d.Anchor, d.Reason = "hard", h.anchor, h.reason
			plan.AllowedTargets[h.et.slug] = d
		}
	}
	for _, sc := range softHits {
		cands = append(cands, sc)
		if d, ok := plan.AllowedTargets[sc.TaskSlug]; ok && d.Tier == "manual" {
			d.Tier, d.Anchor, d.Reason = "soft", sc.Anchor, sc.Reason
			plan.AllowedTargets[sc.TaskSlug] = d
		}
	}
	if len(cands) > 3 {
		cands = cands[:3]
	}
	plan.Candidates = cands

	mkRouteBtn := func(et *eligibleTask, tier, mode, slot string) *CardAction {
		lbl := "Send to " + displayTaskLabel(et)
		if et.isReader {
			lbl = "Send update to review thread"
		}
		return &CardAction{
			Verb:       "route_to_task",
			Label:      lbl,
			Slot:       slot,
			Class:      "mutate",
			Origin:     "derived",
			Mode:       mode,
			Tier:       tier,
			TargetSlug: et.slug,
			TargetKey:  it.ID,
		}
	}

	if lane == "LATER" {
		if len(pinnedHits) == 1 {
			h := pinnedHits[0]
			plan.MatchTier, plan.MatchedSlug, plan.MatchedAnchor = "pinned", h.et.slug, h.anchor
			plan.LaterRoute = &CardAction{
				Verb: "route_to_task", Label: "→ " + displayTaskLabel(h.et), Slot: "quiet",
				Class: "mutate", Origin: "derived", Mode: untaintedMode, Tier: "pinned",
				TargetSlug: h.et.slug, TargetKey: it.ID,
			}
			plan.WouldRoute = &WouldRouteRow{
				CardID: it.ID, Lane: "LATER", Title: it.Title, Tainted: it.Tainted,
				TaskSlug: h.et.slug, Tier: "pinned", Reason: h.reason, Anchor: h.anchor,
				Verb: "route_to_task", Mode: untaintedMode,
			}
		} else if len(hardHits) == 1 {
			h := hardHits[0]
			plan.MatchTier, plan.MatchedSlug, plan.MatchedAnchor = "hard", h.et.slug, h.anchor
			plan.LaterRoute = &CardAction{
				Verb: "route_to_task", Label: "→ " + displayTaskLabel(h.et), Slot: "quiet",
				Class: "mutate", Origin: "derived", Mode: untaintedMode, Tier: "hard",
				TargetSlug: h.et.slug, TargetKey: it.ID,
			}
			plan.WouldRoute = &WouldRouteRow{
				CardID: it.ID, Lane: "LATER", Title: it.Title, Tainted: it.Tainted,
				TaskSlug: h.et.slug, Tier: "hard", Reason: h.reason, Anchor: h.anchor,
				Verb: "route_to_task", Mode: untaintedMode,
			}
		}
		return plan
	}

	// DECIDE lane slot placement (§2.4): at most 1 visible derived mutate button per card.
	promotedPicker := false
	hasVisibleMutate := false
	switch {
	case len(pinnedHits) == 1:
		h := pinnedHits[0]
		plan.MatchTier, plan.MatchedSlug, plan.MatchedAnchor = "pinned", h.et.slug, h.anchor
		plan.MatchSummary = h.reason + " (" + displayTaskLabel(h.et) + ")"
		if !hasLiveConsequential {
			plan.Primary = mkRouteBtn(h.et, "pinned", untaintedMode, "primary")
		} else {
			plan.Secondary = mkRouteBtn(h.et, "pinned", untaintedMode, "secondary")
		}
		hasVisibleMutate = true
		plan.WouldRoute = &WouldRouteRow{
			CardID: it.ID, Lane: "DECIDE", Title: it.Title, Tainted: it.Tainted,
			TaskSlug: h.et.slug, Tier: "pinned", Reason: h.reason, Anchor: h.anchor,
			Verb: "route_to_task", Mode: untaintedMode,
		}
	case len(hardHits) == 1:
		h := hardHits[0]
		plan.MatchTier, plan.MatchedSlug, plan.MatchedAnchor = "hard", h.et.slug, h.anchor
		plan.MatchSummary = h.reason + " (" + displayTaskLabel(h.et) + ")"
		plan.Secondary = mkRouteBtn(h.et, "hard", untaintedMode, "secondary")
		hasVisibleMutate = true
		plan.WouldRoute = &WouldRouteRow{
			CardID: it.ID, Lane: "DECIDE", Title: it.Title, Tainted: it.Tainted,
			TaskSlug: h.et.slug, Tier: "hard", Reason: h.reason, Anchor: h.anchor,
			Verb: "route_to_task", Mode: untaintedMode,
		}
	case len(hardHits) >= 2:
		plan.MatchTier = "hard"
		plan.MatchSummary = fmt.Sprintf("%d matching tasks", len(hardHits))
		plan.Secondary = &CardAction{
			Verb: "route_pick", Label: "Route to… ▾", Slot: "secondary",
			Class: "mutate", Origin: "derived", Tier: "hard", TargetKey: it.ID,
		}
		promotedPicker = true
		hasVisibleMutate = true
		plan.WouldRoute = &WouldRouteRow{
			CardID: it.ID, Lane: "DECIDE", Title: it.Title, Tainted: it.Tainted,
			TaskSlug: hardHits[0].et.slug, Tier: "hard", Reason: plan.MatchSummary, Anchor: hardHits[0].anchor,
			Verb: "route_pick", Mode: untaintedMode,
		}
	case qualReader != nil && plan.ReaderBehindRev:
		plan.MatchTier, plan.MatchedSlug, plan.MatchedAnchor = "reader", qualReader.slug, threadAnchor
		plan.MatchSummary = "new update for existing review thread"
		plan.Secondary = mkRouteBtn(qualReader, "reader", readerMode, "secondary")
		hasVisibleMutate = true
		plan.WouldRoute = &WouldRouteRow{
			CardID: it.ID, Lane: "DECIDE", Title: it.Title, Tainted: it.Tainted,
			TaskSlug: qualReader.slug, Tier: "reader", Reason: "behind-revision reader", Anchor: threadAnchor,
			Verb: "route_to_task", Mode: readerMode,
		}
	case len(softHits) > 0:
		top := softHits[0]
		plan.MatchTier, plan.MatchedSlug, plan.MatchedAnchor = "soft", top.TaskSlug, threadAnchor
		plan.MatchSummary = "possible match: " + top.Reason + " (" + top.Label + ")"
		plan.WouldRoute = &WouldRouteRow{
			CardID: it.ID, Lane: "DECIDE", Title: it.Title, Tainted: it.Tainted,
			TaskSlug: top.TaskSlug, Tier: "soft", Reason: top.Reason, Anchor: threadAnchor,
			Verb: "route_to_task", Mode: top.Mode,
		}
	}

	if !promotedPicker && len(plan.AllowedTargets) > 0 {
		plan.Overflow = append(plan.Overflow, CardAction{
			Verb: "route_pick", Label: "Route to… ▾", Slot: "overflow",
			Class: "mutate", Origin: "derived", TargetKey: it.ID,
		})
	}
	if !hasVisibleMutate && len(softHits) > 0 {
		top := softHits[0]
		plan.Overflow = append(plan.Overflow, CardAction{
			Verb: "route_to_task", Label: "Send to " + store.TruncateRunesWithSuffix(top.Label, 32, "…") + "…", Slot: "overflow",
			Class: "mutate", Origin: "derived", Mode: top.Mode, Tier: "soft",
			TargetSlug: top.TaskSlug, TargetKey: it.ID,
		})
	}
	return plan
}

func insertOverflowBeforeCopyID(actions []CardAction, extra []CardAction) []CardAction {
	if len(extra) == 0 {
		return actions
	}
	idx := len(actions)
	for i, a := range actions {
		if a.Slot == "overflow" && a.Verb == "copy_id" {
			idx = i
			break
		}
	}
	out := make([]CardAction, 0, len(actions)+len(extra))
	out = append(out, actions[:idx]...)
	out = append(out, extra...)
	out = append(out, actions[idx:]...)
	return out
}

func deriveViewRouting(
	vaultDir string,
	view *View,
	tasks []kernel.ActiveTask,
	wsEntries []workspace.SurfaceEntry,
	goals []kernel.Goal,
	pendingSet map[string]bool,
	forwardedTo map[string]string,
	tl kernel.TaskLinks,
	opts ViewOptions,
	now time.Time,
) {
	idx := buildRouteIndex(vaultDir, tasks, wsEntries, goals, opts.Hints, now)
	conns, _ := connector.ListConnectors(vaultDir)
	inFlightByCard := loadInFlightByCard(vaultDir, now)
	unmatchedSet := make(map[string]bool)

	// Populate EligibleTasks for the Route to… picker (untainted first, then readers).
	for _, et := range idx.untainted {
		view.EligibleTasks = append(view.EligibleTasks, EligibleTaskOption{
			TaskSlug:      et.slug,
			Label:         displayTaskPickerLabel(et),
			Scope:         et.task.EffectiveScope(),
			Status:        et.status,
			LastUpdatedAt: et.task.LastUpdatedAt,
			IdleOver14d:   et.idleOver14d,
		})
	}
	for _, et := range idx.readers {
		view.EligibleTasks = append(view.EligibleTasks, EligibleTaskOption{
			TaskSlug:      et.slug,
			Label:         displayTaskPickerLabel(et),
			Scope:         et.task.EffectiveScope(),
			Status:        et.status,
			IsReader:      true,
			ReaderFor:     strings.TrimSpace(et.task.ReaderFor),
			LastUpdatedAt: et.task.LastUpdatedAt,
			IdleOver14d:   et.idleOver14d,
		})
	}

	// 1. SIGN lane: strictly nav-only `open_task` with constant label SignOpenSourceTaskLabel (RT-9, F14),
	//    plus read-only MetaByID donor hydration for Ready-to-Send escape hatches (RFC-0045 §5.1).
	//    NEVER add mutate verbs to SignCard.Actions (RT-9 preserved).
	for gi := range view.SignGroups {
		grp := &view.SignGroups[gi]
		groupPropIDs := make([]string, 0, len(grp.Rows))
		for ri := range grp.Rows {
			row := &grp.Rows[ri]
			groupPropIDs = append(groupPropIDs, row.ID)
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
			row.Rev = appendDerivedDigest(row.Rev, row.Actions, nil, "")
		}
		grp.GroupProposalIDs = groupPropIDs
		if grp.Donor != nil {
			dItem := grp.Donor.Item
			if strings.TrimSpace(dItem.Connector) != "" && strings.TrimSpace(dItem.ThreadKey) != "" {
				_, grp.DonorReplyable = ResolveReplyOfferForItemFromConnectors(conns, dItem)
			}
			if inf, ok := inFlightByCard[dItem.ID]; ok {
				cpInf := inf
				grp.DonorInFlight = &cpInf
				// Fold DonorInFlight into every row's Rev so keyed patching refreshes chips.
				for ri := range grp.Rows {
					grp.Rows[ri].Rev = appendDerivedDigest(grp.Rows[ri].Rev, grp.Rows[ri].Actions, grp.DonorInFlight, "")
				}
			}
			// Build effectivePendSet omitting this group's own live proposals so idx.planItem
			// computes real routing Candidates & ThreadAnchor instead of early-returning HasPending=true.
			effectivePendSet := make(map[string]bool, len(pendingSet))
			for k, v := range pendingSet {
				effectivePendSet[k] = v
			}
			for _, pid := range groupPropIDs {
				delete(effectivePendSet, pid)
			}
			plan := idx.planItem(dItem, "DECIDE", false, effectivePendSet, forwardedTo, tl)
			startRefs := ExtractStartTaskRefs(dItem, opts.MatchLinkRuleURL)
			dRev := dItem.Revision
			if dRev < 1 {
				dRev = 1
			}
			dSummary := strings.TrimSpace(dItem.InShort)
			if dSummary == "" {
				dSummary = strings.TrimSpace(dItem.PrepSummary)
			}
			if dSummary == "" {
				dSummary = store.TruncateRunesWithSuffix(strings.TrimSpace(dItem.Summary), 280, "...")
			}
			view.MetaByID[dItem.ID] = ItemMeta{
				ID:                 dItem.ID,
				Rev:                grp.Donor.Rev,
				ItemRev:            dRev,
				Kind:               "signoff_context",
				Title:              strings.TrimSpace(dItem.Title),
				Summary:            dSummary,
				Status:             dItem.Status,
				Tainted:            dItem.Tainted,
				Connector:          strings.TrimSpace(dItem.Connector),
				Account:            strings.TrimSpace(dItem.Account),
				ThreadKey:          strings.TrimSpace(dItem.ThreadKey),
				EntityKey:          strings.TrimSpace(dItem.EntityKey),
				MatchSummary:       plan.MatchSummary,
				MatchedSlug:        plan.MatchedSlug,
				MatchedAnchor:      plan.MatchedAnchor,
				ThreadAnchor:       plan.ThreadAnchor,
				Candidates:         plan.Candidates,
				StartTaskTrustTier: StartTaskTrustTier(dItem),
				StartTaskRefs:      startRefs,
				PendingProposalIDs: append([]string(nil), groupPropIDs...),
			}
		}
	}

	// 2. DECIDE & InProgress lanes: Cases A, B1, B2, B3, C, D, E + RFC-0046 re-promotion/archived actions
	// (strict 1 primary + <=1 secondary + 0 duplicate verbs).
	routeCardSlice := func(cards []Card) {
		for ci := range cards {
			card := &cards[ci]
			startedTask := FindActiveSpawnedTask(tasks, tl, card.ID, now)
			startedLabel := ""
			if startedTask != nil {
				startedLabel = FormatTaskDisplayName(*startedTask, 32)
				card.ActiveTaskSlug = startedTask.TaskSlug
				card.ActiveTaskLabel = startedLabel
				card.ActiveTaskConvID = startedTask.ConversationID
				card.ActiveTaskStatus = startedTask.EffectiveStatus(now)
				card.ActiveTaskTurns = startedTask.TurnCount
				card.ActiveTaskUpdated = startedTask.LastUpdatedAt
			}
			unlinkCardAct := func() *CardAction {
				if startedTask == nil {
					return nil
				}
				return &CardAction{
					Verb: "unlink_card", Label: "Unlink task", Slot: "overflow",
					Class: "mutate", Origin: "derived",
					TargetKey: card.ID, TargetSlug: startedTask.TaskSlug,
				}
			}
			switch card.Kind {
			case "workspace":
				if card.Workspace == nil {
					continue
				}
				if startedTask != nil {
					// Case B1 (workspace): Primary = Open task, Secondary = Open in Work, Overflow = Unlink task + Start another task + Copy workspace.
					var quiet, ovf []CardAction
					for _, a := range card.Actions {
						if a.Slot == "quiet" {
							quiet = append(quiet, a)
						} else if a.Slot == "overflow" {
							ovf = append(ovf, a)
						}
					}
					rebuilt := []CardAction{
						{
							Verb:       "open_task",
							Label:      "Open task",
							Slot:       "primary",
							Class:      "nav",
							Origin:     "derived",
							Mode:       "client_nav",
							TargetSlug: startedTask.TaskSlug,
							TargetKey:  startedTask.ConversationID,
						},
						{
							Verb:      "open_in_work",
							Label:     "Open in Work",
							Slot:      "secondary",
							Class:     "nav",
							Origin:    "builtin",
							TargetKey: card.Workspace.Key,
						},
					}
					rebuilt = append(rebuilt, quiet...)
					if ul := unlinkCardAct(); ul != nil {
						rebuilt = append(rebuilt, *ul)
					}
					rebuilt = append(rebuilt, startTaskAction(card.ID, "allow_another", "overflow", "Start another task"))
					rebuilt = append(rebuilt, ovf...)
					card.Actions = rebuilt
					card.MatchSummary = "started task (" + startedLabel + ")"
					card.MatchedSlug = startedTask.TaskSlug
				} else {
					wsSlug := strings.TrimSpace(card.Workspace.WriterTask)
					if et := idx.bySlug[wsSlug]; et != nil && !et.isReader {
						// Case E with live writer task: replace Start task in secondary with Open <writer-task>.
						replaced := false
						for ai := range card.Actions {
							if card.Actions[ai].Slot == "secondary" {
								card.Actions[ai] = CardAction{
									Verb:       "open_task",
									Label:      "Open " + displayTaskLabel(et),
									Slot:       "secondary",
									Class:      "nav",
									Origin:     "derived",
									Mode:       "client_nav",
									TargetSlug: et.slug,
									TargetKey:  et.convID,
								}
								replaced = true
								break
							}
						}
						if !replaced {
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
						}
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
				}
			case "wait":
				if startedTask != nil {
					// Case B1 (wait): Primary = Open task, Secondary = Open goal in Work, Overflow = expired reply (if any) + Unlink task + Start another task + Open space + Copy ID.
					var quiet, ovf []CardAction
					var restageAct *CardAction
					for _, a := range card.Actions {
						switch {
						case a.Verb == "restage_proposal":
							cp := a
							cp.Slot = "overflow"
							restageAct = &cp
						case a.Slot == "quiet":
							quiet = append(quiet, a)
						case a.Slot == "overflow" && a.Verb != "start_task":
							ovf = append(ovf, a)
						}
					}
					goalTarget := ""
					if card.Wait != nil {
						goalTarget = "goal:" + card.Wait.GoalSlug
					}
					rebuilt := []CardAction{
						{
							Verb:       "open_task",
							Label:      "Open task",
							Slot:       "primary",
							Class:      "nav",
							Origin:     "derived",
							Mode:       "client_nav",
							TargetSlug: startedTask.TaskSlug,
							TargetKey:  startedTask.ConversationID,
						},
						{
							Verb:      "open_in_work",
							Label:     "Open goal in Work",
							Slot:      "secondary",
							Class:     "nav",
							Origin:    "builtin",
							TargetKey: goalTarget,
						},
					}
					rebuilt = append(rebuilt, quiet...)
					if restageAct != nil {
						rebuilt = append(rebuilt, *restageAct)
					}
					if ul := unlinkCardAct(); ul != nil {
						rebuilt = append(rebuilt, *ul)
					}
					rebuilt = append(rebuilt, startTaskAction(card.ID, "allow_another", "overflow", "Start another task"))
					rebuilt = append(rebuilt, ovf...)
					card.Actions = rebuilt
					card.MatchSummary = "started task (" + startedLabel + ")"
					card.MatchedSlug = startedTask.TaskSlug
				} else if card.TaskNotice == TaskNoticeArchivedNoReply {
					// Archived unengaged task on wait card: Primary = Done (mark_replied), Secondary = Start task.
					var quiet, ovf []CardAction
					for _, a := range card.Actions {
						if a.Slot == "quiet" && a.Verb != "mark_replied" {
							quiet = append(quiet, a)
						} else if a.Slot == "overflow" && a.Verb != "start_task" {
							ovf = append(ovf, a)
						}
					}
					rebuilt := []CardAction{
						{Verb: "mark_replied", Label: "Done", Slot: "primary", Class: "mutate", Origin: "builtin", TargetKey: card.ID},
						startTaskAction(card.ID, "wait", "secondary", "Start task"),
					}
					rebuilt = append(rebuilt, quiet...)
					rebuilt = append(rebuilt, ovf...)
					card.Actions = rebuilt
				}
				if card.Wait != nil {
					if g, ok := idx.goalBySlug[strings.TrimSpace(card.Wait.GoalSlug)]; ok {
						if sp := strings.TrimSpace(g.SpaceSlug); sp != "" {
							card.Actions = insertOverflowBeforeCopyID(card.Actions, []CardAction{{
								Verb: "open_space", Label: "Open space", Slot: "overflow",
								Class: "nav", Origin: "derived", Mode: "client_nav",
								TargetKey: "/living-spaces/" + sp,
							}})
						}
					}
				}
			case "ask":
				if card.Item == nil {
					continue
				}
				it := *card.Item
				var storedCons []CardAction
				var quietActs, extraEvActs []CardAction
				var muteAct, copyAct *CardAction
				for _, a := range card.Actions {
					switch {
					case a.Origin == "stored" && a.Verb == "outbox_act":
						storedCons = append(storedCons, a)
					case a.Slot == "quiet":
						quietActs = append(quietActs, a)
					case a.Verb == "open_source":
						extraEvActs = append(extraEvActs, a)
					case a.Verb == "mute_pulse":
						cp := a
						muteAct = &cp
					case a.Verb == "copy_id":
						cp := a
						copyAct = &cp
					}
				}
				hasLiveCons := len(storedCons) > 0
				plan := idx.planItem(it, "DECIDE", hasLiveCons, pendingSet, forwardedTo, tl)
				for _, u := range plan.UnmatchedChanges {
					unmatchedSet[u] = true
				}
				if plan.MatchSummary != "" {
					card.MatchSummary = plan.MatchSummary
					card.MatchedSlug = plan.MatchedSlug
					card.MatchedAnchor = plan.MatchedAnchor
					card.MatchTier = plan.MatchTier
				}
				if len(plan.Candidates) > 0 {
					card.RouteCandidates = plan.Candidates
				}
				if plan.ReuseReader != nil && plan.WouldRoute == nil {
					view.WouldRoute = append(view.WouldRoute, WouldRouteRow{
						CardID: card.ID, Lane: "DECIDE", Title: card.Title, Tainted: true,
						TaskSlug: plan.ReuseReader.TaskSlug, Tier: "reader",
						Reason: "existing same-thread reader", Anchor: plan.ThreadAnchor,
						Verb: "resume_review", Mode: "direct",
					})
				}
				if plan.WouldRoute != nil {
					view.WouldRoute = append(view.WouldRoute, *plan.WouldRoute)
				}

				var replySpec ReplyOfferSpec
				replyable := false
				if !plan.HasPending && strings.TrimSpace(it.Connector) != "" && strings.TrimSpace(it.ThreadKey) != "" {
					replySpec, replyable = ResolveReplyOfferForItemFromConnectors(conns, it)
				}
				var sourceET *eligibleTask
				if !it.Tainted && strings.TrimSpace(it.SourceConvID) != "" {
					if et := idx.byConv[strings.ToLower(strings.TrimSpace(it.SourceConvID))]; et != nil && !et.isReader {
						sourceET = et
						if plan.MatchedSlug == "" {
							card.MatchSummary = "source task (" + displayTaskLabel(et) + ")"
							card.MatchedSlug = et.slug
						}
					}
				}
				var openSpaceAct *CardAction
				for _, gCand := range []string{strings.TrimSpace(it.Scope), strings.TrimPrefix(strings.TrimSpace(it.EntityKey), "goal:")} {
					if gCand == "" {
						continue
					}
					if g, ok := idx.goalBySlug[gCand]; ok && strings.TrimSpace(g.SpaceSlug) != "" {
						openSpaceAct = &CardAction{
							Verb: "open_space", Label: "Open space", Slot: "overflow",
							Class: "nav", Origin: "derived", Mode: "client_nav",
							TargetKey: "/living-spaces/" + strings.TrimSpace(g.SpaceSlug),
						}
						break
					}
				}

				mkDraft := func(slot string) CardAction {
					return CardAction{
						Verb: "draft_reply", Label: replySpec.Label, Slot: slot,
						Class: "mutate", Origin: "derived", TargetKey: it.ID,
					}
				}
				mkReader := func(slot string) *CardAction {
					if !hasSafeReader(it) {
						return nil
					}
					if plan.ReuseReader != nil {
						return &CardAction{
							Verb: "resume_review", Label: "Resume reader", Slot: slot,
							Class: "nav", Origin: "derived", Mode: "direct",
							TargetSlug: plan.ReuseReader.TaskSlug, TargetKey: it.ID,
							StaticCLI: "Review prepared item " + it.ID,
						}
					}
					return &CardAction{
						Verb: "open_thread", Label: "Safe reader", Slot: slot,
						Class: "nav", Origin: "builtin", TargetKey: it.ID,
						StaticCLI: "Review prepared item " + it.ID,
					}
				}
				var primaryAct CardAction
				var secondaryAct *CardAction
				var overflowActs []CardAction

				addOvfUnique := func(a CardAction) {
					a.Slot = "overflow"
					if primaryAct.Verb == a.Verb && primaryAct.TargetSlug == a.TargetSlug && primaryAct.OptionID == a.OptionID {
						return
					}
					if secondaryAct != nil && secondaryAct.Verb == a.Verb && secondaryAct.TargetSlug == a.TargetSlug && secondaryAct.OptionID == a.OptionID {
						return
					}
					for _, ex := range overflowActs {
						if ex.Verb == a.Verb && ex.TargetSlug == a.TargetSlug && ex.OptionID == a.OptionID && ex.TargetKey == a.TargetKey {
							return
						}
					}
					overflowActs = append(overflowActs, a)
				}

				switch {
				case hasLiveCons:
					// Case A: Stored consequential DecisionOption.
					primaryAct = storedCons[0]
					primaryAct.Slot = "primary"
					if plan.Primary != nil {
						sec := *plan.Primary
						sec.Slot = "secondary"
						secondaryAct = &sec
					} else if plan.Secondary != nil && (plan.MatchTier == "pinned" || plan.MatchTier == "hard") {
						sec := *plan.Secondary
						sec.Slot = "secondary"
						secondaryAct = &sec
					} else {
						sec := startTaskAction(it.ID, "ask", "secondary", "Start task")
						secondaryAct = &sec
					}
					for _, extra := range storedCons[1:] {
						addOvfUnique(extra)
					}
					if startedTask != nil {
						addOvfUnique(CardAction{
							Verb: "open_task", Label: "Open task", Slot: "overflow",
							Class: "nav", Origin: "derived", Mode: "client_nav",
							TargetSlug: startedTask.TaskSlug, TargetKey: startedTask.ConversationID,
						})
						if ul := unlinkCardAct(); ul != nil {
							addOvfUnique(*ul)
						}
					} else {
						addOvfUnique(startTaskAction(it.ID, "ask", "overflow", "Start task"))
					}
					if replyable {
						addOvfUnique(mkDraft("overflow"))
					}
					for _, oa := range plan.Overflow {
						addOvfUnique(oa)
					}
					addOvfUnique(deepResearchAction(it.ID, "overflow"))
					if rAct := mkReader("overflow"); rAct != nil {
						addOvfUnique(*rAct)
					}

				case startedTask != nil && card.TaskNotice == TaskNoticeNewUpdate:
					// RFC-0046 §4.2 Re-promoted 1:1 card with new inbound reply: Primary = Send update to <task>, Secondary = Open task.
					routeMode := "direct"
					if it.Tainted {
						routeMode = "popover_note"
					}
					primaryAct = CardAction{
						Verb: "route_to_task", Label: "Send update to " + startedLabel, Slot: "primary",
						Class: "mutate", Origin: "derived", Mode: routeMode, Tier: "pinned",
						TargetSlug: startedTask.TaskSlug, TargetKey: it.ID,
					}
					sec := CardAction{
						Verb: "open_task", Label: "Open task", Slot: "secondary",
						Class: "nav", Origin: "derived", Mode: "client_nav",
						TargetSlug: startedTask.TaskSlug, TargetKey: startedTask.ConversationID,
					}
					secondaryAct = &sec
					if replyable {
						addOvfUnique(mkDraft("overflow"))
					}
					if len(plan.AllowedTargets) > 0 {
						addOvfUnique(CardAction{
							Verb: "route_pick", Label: "Route to… ▾", Slot: "overflow",
							Class: "mutate", Origin: "derived", TargetKey: it.ID,
						})
					}
					addOvfUnique(deepResearchAction(it.ID, "overflow"))
					if rAct := mkReader("overflow"); rAct != nil {
						addOvfUnique(*rAct)
					}
					if ul := unlinkCardAct(); ul != nil {
						addOvfUnique(*ul)
					}
					addOvfUnique(startTaskAction(it.ID, "allow_another", "overflow", "Start another task"))
					if card.MatchSummary == "" {
						card.MatchSummary = "started task (" + startedLabel + ")"
						card.MatchedSlug = startedTask.TaskSlug
					}

				case startedTask != nil:
					// Case B1: Live task started from this card (In Progress drawer or re-promoted stalled/overdue).
					primaryAct = CardAction{
						Verb: "open_task", Label: "Open task", Slot: "primary",
						Class: "nav", Origin: "derived", Mode: "client_nav",
						TargetSlug: startedTask.TaskSlug, TargetKey: startedTask.ConversationID,
					}
					if replyable {
						sec := mkDraft("secondary")
						secondaryAct = &sec
					} else {
						sec := deepResearchAction(it.ID, "secondary")
						secondaryAct = &sec
					}
					routeMode := "direct"
					if it.Tainted {
						routeMode = "popover_note"
					}
					addOvfUnique(CardAction{
						Verb: "route_to_task", Label: "Send note to " + startedLabel, Slot: "overflow",
						Class: "mutate", Origin: "derived", Mode: routeMode, Tier: "pinned",
						TargetSlug: startedTask.TaskSlug, TargetKey: it.ID,
					})
					if len(plan.AllowedTargets) > 0 {
						addOvfUnique(CardAction{
							Verb: "route_pick", Label: "Route to… ▾", Slot: "overflow",
							Class: "mutate", Origin: "derived", TargetKey: it.ID,
						})
					}
					addOvfUnique(deepResearchAction(it.ID, "overflow"))
					if rAct := mkReader("overflow"); rAct != nil {
						addOvfUnique(*rAct)
					}
					if ul := unlinkCardAct(); ul != nil {
						addOvfUnique(*ul)
					}
					addOvfUnique(startTaskAction(it.ID, "allow_another", "overflow", "Start another task"))
					if card.MatchSummary == "" {
						card.MatchSummary = "started task (" + startedLabel + ")"
						card.MatchedSlug = startedTask.TaskSlug
					}

				case card.TaskNotice == TaskNoticeArchivedNoReply:
					// RFC-0046 §4.2 Archived unengaged task: Primary = Done, Secondary = Start task.
					primaryAct = CardAction{
						Verb: "resolve_item", Label: "Done", Slot: "primary",
						Class: "mutate", Origin: "builtin", TargetKey: it.ID,
					}
					sec := startTaskAction(it.ID, "ask", "secondary", "Start task")
					secondaryAct = &sec
					// Remove duplicate resolve_item from quietActs so Done renders cleanly once in Primary.
					filteredQuiet := make([]CardAction, 0, len(quietActs))
					for _, qa := range quietActs {
						if qa.Verb != "resolve_item" {
							filteredQuiet = append(filteredQuiet, qa)
						}
					}
					quietActs = filteredQuiet
					if replyable {
						addOvfUnique(mkDraft("overflow"))
					}
					for _, oa := range plan.Overflow {
						addOvfUnique(oa)
					}
					addOvfUnique(deepResearchAction(it.ID, "overflow"))
					if rAct := mkReader("overflow"); rAct != nil {
						addOvfUnique(*rAct)
					}

				case plan.Primary != nil:
					// Case B2: Pinned to another active task (no started task).
					primaryAct = *plan.Primary
					primaryAct.Slot = "primary"
					switch {
					case replyable:
						sec := mkDraft("secondary")
						secondaryAct = &sec
					case plan.ReuseReader != nil && hasSafeReader(it):
						secondaryAct = mkReader("secondary")
					default:
						sec := startTaskAction(it.ID, "ask", "secondary", "Start task")
						secondaryAct = &sec
					}
					addOvfUnique(startTaskAction(it.ID, "ask", "overflow", "Start task"))
					for _, oa := range plan.Overflow {
						addOvfUnique(oa)
					}
					addOvfUnique(deepResearchAction(it.ID, "overflow"))
					if rAct := mkReader("overflow"); rAct != nil {
						addOvfUnique(*rAct)
					}

				case sourceET != nil:
					// Case B3: Untainted card emitted by live task (SourceConvID).
					primaryAct = CardAction{
						Verb: "open_task", Label: "Open " + displayTaskLabel(sourceET), Slot: "primary",
						Class: "nav", Origin: "derived", Mode: "client_nav",
						TargetSlug: sourceET.slug, TargetKey: sourceET.convID,
					}
					if replyable {
						sec := mkDraft("secondary")
						secondaryAct = &sec
					} else {
						sec := startTaskAction(it.ID, "ask", "secondary", "Start task")
						secondaryAct = &sec
					}
					addOvfUnique(startTaskAction(it.ID, "ask", "overflow", "Start task"))
					for _, oa := range plan.Overflow {
						addOvfUnique(oa)
					}
					addOvfUnique(deepResearchAction(it.ID, "overflow"))

				default:
					// Case C: Action-Kind-Aware Unpinned Open Ask (RFC-0045 §4.2).
					// Split presets live strictly in the Primary slot (never duplicate start_task in Overflow).
					ak := strings.ToLower(strings.TrimSpace(it.ActionKind))
					mkStartPrimary := func() CardAction {
						if card.StartTaskPreset != nil {
							return CardAction{
								Verb:      "start_task",
								Label:     card.StartTaskPreset.Label,
								Slot:      "primary",
								Class:     "mutate",
								Origin:    "builtin",
								Mode:      "preset",
								TargetKey: fmt.Sprintf("%d:%s", card.StartTaskPreset.RefIndex, card.StartTaskPreset.Verb),
							}
						}
						return startTaskAction(it.ID, "ask", "primary", "Start task")
					}
					switch {
					case ak == outbox.ActionKindTask || !replyable:
						primaryAct = mkStartPrimary()
						switch {
						case plan.Secondary != nil && plan.MatchTier == "hard" && plan.Secondary.Verb == "route_to_task":
							sec := *plan.Secondary
							sec.Slot = "secondary"
							secondaryAct = &sec
						case plan.Secondary != nil && plan.MatchTier == "hard" && plan.Secondary.Verb == "route_pick":
							sec := *plan.Secondary
							sec.Slot = "secondary"
							secondaryAct = &sec
						case replyable:
							sec := mkDraft("secondary")
							sec.Mode = "popover"
							secondaryAct = &sec
						case plan.ReuseReader != nil && hasSafeReader(it):
							secondaryAct = mkReader("secondary")
						default:
							sec := deepResearchAction(it.ID, "secondary")
							secondaryAct = &sec
						}
						if replyable {
							addOvfUnique(mkDraft("overflow"))
						}
					case ak == outbox.ActionKindDecision && replyable:
						primaryAct = mkDraft("primary")
						primaryAct.Mode = "popover"
						primaryAct.Label += "…"
						switch {
						case plan.Secondary != nil && plan.MatchTier == "hard" && plan.Secondary.Verb == "route_to_task":
							sec := *plan.Secondary
							sec.Slot = "secondary"
							secondaryAct = &sec
						case plan.Secondary != nil && plan.MatchTier == "hard" && plan.Secondary.Verb == "route_pick":
							sec := *plan.Secondary
							sec.Slot = "secondary"
							secondaryAct = &sec
						default:
							sec := startTaskAction(it.ID, "ask", "secondary", "Start task")
							secondaryAct = &sec
						}
						addOvfUnique(startTaskAction(it.ID, "ask", "overflow", "Start task"))
					default:
						primaryAct = mkDraft("primary")
						switch {
						case plan.Secondary != nil && plan.MatchTier == "hard" && plan.Secondary.Verb == "route_to_task":
							sec := *plan.Secondary
							sec.Slot = "secondary"
							secondaryAct = &sec
						case plan.Secondary != nil && plan.MatchTier == "hard" && plan.Secondary.Verb == "route_pick":
							sec := *plan.Secondary
							sec.Slot = "secondary"
							secondaryAct = &sec
						default:
							sec := startTaskAction(it.ID, "ask", "secondary", "Start task")
							secondaryAct = &sec
						}
						addOvfUnique(startTaskAction(it.ID, "ask", "overflow", "Start task"))
					}
					if plan.Secondary != nil && plan.MatchTier == "reader" {
						addOvfUnique(*plan.Secondary)
					}
					for _, oa := range plan.Overflow {
						addOvfUnique(oa)
					}
					addOvfUnique(deepResearchAction(it.ID, "overflow"))
					if rAct := mkReader("overflow"); rAct != nil {
						addOvfUnique(*rAct)
					}
				}

				// Shared overflow tail: unlink_task (Not this task), extra evidence, mute_pulse, open_space, copy_id.
				if card.MatchedAnchor != "" && card.MatchedSlug != "" && card.MatchTier != "" && card.MatchTier != "reader" {
					unlinkSlug := card.MatchedSlug
					if card.MatchTier == "soft" {
						unlinkSlug = "*"
					}
					addOvfUnique(CardAction{
						Verb: "unlink_task", Label: "Not this task", Slot: "overflow",
						Class: "mutate", Origin: "derived",
						TargetKey: card.MatchedAnchor, TargetSlug: unlinkSlug,
					})
				}
				for _, evAct := range extraEvActs {
					addOvfUnique(evAct)
				}
				if muteAct != nil {
					addOvfUnique(*muteAct)
				}
				if openSpaceAct != nil {
					addOvfUnique(*openSpaceAct)
				}
				if copyAct != nil {
					overflowActs = append(overflowActs, *copyAct)
				}

				rebuilt := []CardAction{primaryAct}
				if secondaryAct != nil {
					rebuilt = append(rebuilt, *secondaryAct)
				}
				rebuilt = append(rebuilt, quietActs...)
				rebuilt = append(rebuilt, overflowActs...)
				card.Actions = rebuilt

				if inf, ok := inFlightByCard[card.ID]; ok {
					cpInf := inf
					card.InFlight = &cpInf
				}
				if m, ok := view.MetaByID[card.ID]; ok {
					m.ThreadAnchor = plan.ThreadAnchor
					m.Candidates = plan.Candidates
					view.MetaByID[card.ID] = m
				}
			}
			card.Rev = appendDerivedDigest(card.Rev, card.Actions, card.InFlight, cardTaskDigestSeed(*card))
			if m, ok := view.MetaByID[card.ID]; ok {
				m.Rev = card.Rev
				m.MatchSummary = card.MatchSummary
				m.MatchedSlug = card.MatchedSlug
				m.MatchedAnchor = card.MatchedAnchor
				m.ActiveTaskSlug = card.ActiveTaskSlug
				m.ActiveTaskConvID = card.ActiveTaskConvID
				view.MetaByID[card.ID] = m
			}
		}
	}
	routeCardSlice(view.Decide)
	routeCardSlice(view.InProgress)
	view.TaskLinkedCards = buildTaskLinkedCards(view, tasks, wsEntries, goals, conns, pendingSet, forwardedTo, tl)

	// Active unexpired LATER filing rules indexed by anchor (Phase C; never hides SIGN/Critical/DECIDE).
	activeFiledByAnchor := make(map[string]kernel.FiledRule)
	for _, r := range tl.FiledRules {
		if r.ExpiresAt != "" {
			if exp, okExp := store.ParseRFC3339(r.ExpiresAt); okExp && !now.Before(exp) {
				continue
			}
		}
		if a := strings.TrimSpace(r.Anchor); a != "" && strings.TrimSpace(r.TaskSlug) != "" {
			activeFiledByAnchor[a] = r
			view.FiledRules = append(view.FiledRules, r)
		}
	}
	sort.SliceStable(view.FiledRules, func(i, j int) bool {
		return view.FiledRules[i].CreatedAt > view.FiledRules[j].CreatedAt
	})
	for _, s := range tl.Suppress {
		view.SuppressedLinks = append(view.SuppressedLinks, s)
	}
	sort.SliceStable(view.SuppressedLinks, func(i, j int) bool {
		if view.SuppressedLinks[i].At != view.SuppressedLinks[j].At {
			return view.SuppressedLinks[i].At > view.SuppressedLinks[j].At
		}
		return view.SuppressedLinks[i].Anchor < view.SuppressedLinks[j].Anchor
	})

	// 3. LATER drawers (Briefings, Notices, Ideas): quiet `→ <slug>` at pinned/hard only (P7: never moves lane or N),
	//    and Phase C TTL-bounded filing of non-critical LATER items into Hidden["filed"] + Work tab Updates (N).
	filedIDs := make(map[string]bool)
	applyLater := func(entries []ItemEntry) []ItemEntry {
		kept := entries[:0]
		for i := range entries {
			e := entries[i]
			plan := idx.planItem(e.Item, "LATER", false, pendingSet, forwardedTo, tl)
			for _, u := range plan.UnmatchedChanges {
				unmatchedSet[u] = true
			}
			if !e.Item.Critical && !plan.HasPending && plan.ThreadAnchor != "" {
				if rule, ok := activeFiledByAnchor[plan.ThreadAnchor]; ok {
					if et := idx.bySlug[rule.TaskSlug]; et != nil && !et.isReader {
						if view.FiledUpdates == nil {
							view.FiledUpdates = make(map[string][]ItemEntry)
						}
						view.FiledUpdates[rule.TaskSlug] = append(view.FiledUpdates[rule.TaskSlug], e)
						view.Hidden["filed"]++
						view.RenderedItemCount--
						filedIDs[e.Item.ID] = true
						delete(view.MetaByID, e.Item.ID)
						continue
					}
				}
			}
			if plan.LaterRoute != nil {
				e.RouteAction = plan.LaterRoute
				e.MatchedSlug = plan.MatchedSlug
				if !e.Item.Critical && strings.HasPrefix(plan.ThreadAnchor, "thread:") {
					e.FileAnchor = plan.ThreadAnchor
				}
				e.Rev = appendDerivedDigest(e.Rev, []CardAction{*plan.LaterRoute}, nil, "")
				if plan.WouldRoute != nil {
					view.WouldRoute = append(view.WouldRoute, *plan.WouldRoute)
				}
			}
			if m, ok := view.MetaByID[e.Item.ID]; ok {
				m.Rev = e.Rev
				m.ThreadAnchor = plan.ThreadAnchor
				m.MatchedSlug = plan.MatchedSlug
				m.MatchedAnchor = plan.MatchedAnchor
				m.Candidates = plan.Candidates
				view.MetaByID[e.Item.ID] = m
			}
			kept = append(kept, e)
		}
		return kept
	}
	view.Briefings = applyLater(view.Briefings)
	view.Notices = applyLater(view.Notices)
	view.Ideas = applyLater(view.Ideas)
	if len(filedIDs) > 0 {
		if len(view.IdeaItems) > 0 {
			keptIdeas := view.IdeaItems[:0]
			for _, ii := range view.IdeaItems {
				if !filedIDs[ii.ID] {
					keptIdeas = append(keptIdeas, ii)
				}
			}
			view.IdeaItems = keptIdeas
		}
		view.Counts.Briefings = len(view.Briefings)
		view.Counts.Notices = len(view.Notices)
		view.Counts.Ideas = len(view.Ideas)
		view.Counts.L = view.Counts.Briefings + view.Counts.Notices + view.Counts.Ideas
		view.Counts.Filed = view.Hidden["filed"]
		view.Counts = finalizeCounts(view.Counts, now)
	}

	if len(unmatchedSet) > 0 {
		for u := range unmatchedSet {
			view.UnmatchedChanges = append(view.UnmatchedChanges, u)
		}
		sort.Strings(view.UnmatchedChanges)
	}
}

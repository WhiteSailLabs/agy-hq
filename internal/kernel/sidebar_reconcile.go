package kernel

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

const reverseSidebarReopenGrace = 30 * time.Second

// SidebarReconcileReport summarizes one positive-only Reverse Sidebar Archive & Title Sync pass (RFC-0046 §5.5).
type SidebarReconcileReport struct {
	CheckedTasks      int               `json:"checkedTasks"`
	RenamedSlugs      []string          `json:"renamedSlugs,omitempty"`
	CompletedSlugs    []string          `json:"completedSlugs,omitempty"`
	ArchivedSlugs     []string          `json:"archivedSlugs,omitempty"`
	ClosedCardIDs     []string          `json:"closedCardIds,omitempty"`
	RePromotedCardIDs []string          `json:"rePromotedCardIds,omitempty"`
	SkippedReasons    map[string]string `json:"skippedReasons,omitempty"`
}

// Changed reports whether any task title/scope, status, or card link changed during this reconcile pass.
func (r SidebarReconcileReport) Changed() bool {
	return len(r.RenamedSlugs) > 0 || len(r.CompletedSlugs) > 0 || len(r.ArchivedSlugs) > 0 || len(r.ClosedCardIDs) > 0 || len(r.RePromotedCardIDs) > 0
}

// CardTaskReconcileReport summarizes one Path 3 external corroboration / SIGN approval back-propagation
// pass over active spawned CardTaskLinks (RFC-0046 §5.4).
type CardTaskReconcileReport struct {
	CheckedLinks       int               `json:"checkedLinks"`
	CompletedTaskSlugs []string          `json:"completedTaskSlugs,omitempty"`
	SettledOnlyCards   []string          `json:"settledOnlyCards,omitempty"`
	KeptTaskReasons    map[string]string `json:"keptTaskReasons,omitempty"`
}

// Changed reports whether any task or link changed during this Path 3 reconcile pass.
func (r CardTaskReconcileReport) Changed() bool {
	return len(r.CompletedTaskSlugs) > 0 || len(r.SettledOnlyCards) > 0
}

func isFrontDeskTaskOrSummary(cid, fdID, vaultTitle string, sum LSTrajectorySummary) bool {
	if fdID != "" && cid == fdID {
		return true
	}
	for _, title := range []string{vaultTitle, sum.Summary, sum.Annotations.Title} {
		if strings.HasPrefix(strings.TrimSpace(title), "[HQ] Front Desk") {
			return true
		}
	}
	return false
}

func isPlaceholderSidebarTitle(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "new conversation", "untitled", "untitled conversation", "untitled task":
		return true
	}
	return false
}

func extractTaskBracketScope(title string) string {
	s := strings.TrimSpace(title)
	if !strings.HasPrefix(strings.ToLower(s), "[task:") {
		return ""
	}
	rest := s[len("[task:"):]
	idx := strings.Index(rest, "]")
	if idx <= 0 {
		return ""
	}
	scope := strings.TrimSpace(rest[:idx])
	if scope == "" || scope == "." || scope == ".." {
		return ""
	}
	return scope
}

func firstCleanSidebarTitleLine(raw string) string {
	s := CleanSystemMessageEnvelope(raw)
	for _, line := range strings.Split(s, "\n") {
		l := strings.Join(strings.Fields(strings.ReplaceAll(strings.TrimSpace(line), "|", "-")), " ")
		if l != "" {
			return l
		}
	}
	return ""
}

// reconcileSidebarTitleAndScope mirrors human sidebar renames (and any updated [Task:<scope>]
// prefix or invalid "." scope) from a live trajectory summary into Vault task metadata without
// modifying LastUpdatedAt or task lifecycle state.
func reconcileSidebarTitleAndScope(tk ActiveTask, sum LSTrajectorySummary) (string, string, bool) {
	if strings.TrimSpace(tk.ReaderFor) != "" {
		return "", "", false
	}
	rawLive := strings.TrimSpace(sum.Annotations.Title)
	if rawLive == "" {
		rawLive = strings.TrimSpace(sum.Summary)
	}
	if rawLive == "" {
		return "", "", false
	}
	cleaned := firstCleanSidebarTitleLine(rawLive)
	if isPlaceholderSidebarTitle(cleaned) {
		return "", "", false
	}
	low := strings.ToLower(cleaned)
	if strings.HasPrefix(low, "[hq]") || strings.HasPrefix(low, "[auto]") || strings.HasPrefix(low, "[subagent:") {
		return "", "", false
	}

	hasExplicitTaskBracket := strings.HasPrefix(low, "[task:")
	var normTitle string
	if hasExplicitTaskBracket {
		closeIdx := strings.Index(cleaned, "]")
		if closeIdx <= len("[task:") || isPlaceholderSidebarTitle(cleaned[closeIdx+1:]) {
			return "", "", false
		}
		// Canonicalize lowercase "[task:" so SanitizeTaskTitle never double-prefixes it.
		canonical := "[Task:" + cleaned[len("[task:"):]
		normTitle = SanitizeTaskTitle(canonical, tk.TaskSlug)
	} else {
		effScope := tk.EffectiveScope()
		normTitle = SanitizeTaskTitle(fmt.Sprintf("[Task:%s] %s", effScope, cleaned), tk.TaskSlug)
	}

	curScope := strings.TrimSpace(tk.Scope)
	normScope := curScope
	if bracketScope := extractTaskBracketScope(normTitle); bracketScope != "" {
		if hasExplicitTaskBracket || curScope == "" || curScope == "." || curScope == ".." {
			normScope = bracketScope
		}
	} else if curScope == "" || curScope == "." || curScope == ".." {
		normScope = tk.EffectiveScope()
	}

	if normTitle == tk.Title && normScope == tk.Scope {
		return "", "", false
	}
	return normTitle, normScope, true
}

func passesReverseSidebarTimestampGuard(sum LSTrajectorySummary, taskUpdated, now time.Time) (bool, string) {
	if rawArchTS := strings.TrimSpace(sum.Annotations.ArchivalStatusTimestamp); rawArchTS != "" {
		if archTS, ok := store.ParseRFC3339(rawArchTS); ok {
			if !taskUpdated.IsZero() && archTS.Before(taskUpdated) {
				return false, "stale_archival_ts"
			}
			return true, ""
		}
	}
	if !taskUpdated.IsZero() && now.Sub(taskUpdated) < reverseSidebarReopenGrace {
		return false, "reopen_grace_30s"
	}
	return true, ""
}

type fileStatStamp struct {
	exists  bool
	modNano int64
	size    int64
}

// SidebarAnnotationWatcher tracks cheap metadata-only os.Stat fingerprints of host IDE
// `<appDataDir>/annotations/<uuid>.pbtxt` files for active/idle Layer-1 tasks (zero file reads,
// zero RPCs when idle) so `hq daemon` triggers ReconcileSidebarArchives within ~2s of a sidebar
// rename or archive instead of waiting for the 60s monitor tick.
type SidebarAnnotationWatcher struct {
	mu             sync.Mutex
	vaultDir       string
	annotationsDir string // optional test override; empty resolves from hostpaths.Resolve
	initialized    bool
	tasksModNano   int64
	tasksSize      int64
	activeIDs      []string
	stamps         map[string]fileStatStamp
}

// NewSidebarAnnotationWatcher returns a metadata-only sidebar annotation watcher for vaultDir.
func NewSidebarAnnotationWatcher(vaultDir string) *SidebarAnnotationWatcher {
	return &SidebarAnnotationWatcher{
		vaultDir: strings.TrimSpace(vaultDir),
		stamps:   make(map[string]fileStatStamp),
	}
}

func (w *SidebarAnnotationWatcher) resolveAnnotationsDir() string {
	if strings.TrimSpace(w.annotationsDir) != "" {
		return strings.TrimSpace(w.annotationsDir)
	}
	if w.vaultDir == "" {
		return ""
	}
	roots := hostpaths.Resolve(w.vaultDir)
	appDir := strings.TrimSpace(roots.AppDataDir)
	if appDir == "" {
		return ""
	}
	if hostpaths.IsTempPath(w.vaultDir) && !hostpaths.IsTempPath(appDir) {
		return ""
	}
	annDir := filepath.Join(appDir, "annotations")
	if st, err := os.Stat(annDir); err != nil || !st.IsDir() {
		return ""
	}
	return annDir
}

func (w *SidebarAnnotationWatcher) refreshActiveIDsLocked() {
	if w.vaultDir == "" {
		w.activeIDs = nil
		return
	}
	tasksPath := filepath.Join(w.vaultDir, "memory", "tasks.json")
	st, err := os.Stat(tasksPath)
	if err != nil {
		w.tasksModNano, w.tasksSize = 0, 0
		w.activeIDs = nil
		return
	}
	modNano := st.ModTime().UnixNano()
	size := st.Size()
	if w.initialized && modNano == w.tasksModNano && size == w.tasksSize {
		return
	}
	tasks, lErr := ListTasks(w.vaultDir)
	if lErr != nil {
		return
	}
	w.tasksModNano = modNano
	w.tasksSize = size
	var fdID string
	if fd, ok := GetFrontDesk(w.vaultDir); ok {
		fdID = normalizeUUID(fd.ConversationID)
	}
	seen := make(map[string]bool)
	ids := make([]string, 0, len(tasks))
	for _, tk := range tasks {
		if tk.EffectiveKind() != "task" || tk.Ephemeral || tk.SidebarArchived {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(tk.Status))
		if status != "active" && status != "idle" {
			continue
		}
		cid := normalizeUUID(tk.ConversationID)
		if !IsCanonicalUUID(cid) || seen[cid] {
			continue
		}
		if (fdID != "" && cid == fdID) || strings.HasPrefix(strings.TrimSpace(tk.Title), "[HQ] Front Desk") {
			continue
		}
		seen[cid] = true
		ids = append(ids, cid)
	}
	w.activeIDs = ids
}

// PollChangedIDs stats the annotation files of active/idle Layer-1 tasks and returns canonical
// UUIDs whose annotation mtime or size changed since the previous poll. The initial call seeds
// the baseline and returns nil.
func (w *SidebarAnnotationWatcher) PollChangedIDs() []string {
	if w == nil || w.vaultDir == "" {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	annDir := w.resolveAnnotationsDir()
	if annDir == "" {
		return nil
	}
	w.refreshActiveIDsLocked()

	activeSet := make(map[string]bool, len(w.activeIDs))
	var changed []string
	for _, cid := range w.activeIDs {
		activeSet[cid] = true
		var cur fileStatStamp
		if st, err := os.Stat(filepath.Join(annDir, cid+".pbtxt")); err == nil && !st.IsDir() {
			cur = fileStatStamp{exists: true, modNano: st.ModTime().UnixNano(), size: st.Size()}
		}
		prev, hasPrev := w.stamps[cid]
		w.stamps[cid] = cur
		if w.initialized && hasPrev && cur != prev {
			changed = append(changed, cid)
		}
	}
	for cid := range w.stamps {
		if !activeSet[cid] {
			delete(w.stamps, cid)
		}
	}
	w.initialized = true
	return changed
}

// ReconcileSidebarArchives implements RFC-0046 §5.5's positive-only 2A-Smart Reverse Sidebar Archive Sync:
//   - Reads live Antigravity sidebar annotations via ResolveTopLevelTrajectories (0 LLM tokens).
//   - Strictly positive-only: acts ONLY when hasSum && sum.Annotations.Archived == true (NEVER infers
//     deletion when !hasSum; aborts with zero mutations if LS is offline or returns an RPC error).
//   - Enforces all 5 safety guards and NEVER deletes git worktrees or provider workspaces.
//   - Branch A (TurnCount >= 2 on active 1:1 spawned "ask" link): marks task completed + SidebarArchived=true,
//     then runs CascadeTaskClosureToCards(..., "sidebar_archived", now) sequentially after releasing RankTasks.
//   - Branch B (TurnCount <= 1, non-"ask" wait:/ws:, or unlinked task): marks task completed (if dirty)
//     or archived (if clean) + SidebarArchived=true; settles any active spawned link with "sidebar_archived_idle"
//     without closing the card so it re-surfaces in Action Required with "Task archived (no reply) · Done?".
func ReconcileSidebarArchives(vaultDir string, cfg SidebarSyncConfig, now time.Time) (SidebarReconcileReport, error) {
	return ReconcileSidebarArchivesForIDs(vaultDir, cfg, nil, now)
}

// ReconcileSidebarArchivesForIDs runs ReconcileSidebarArchives scoped to onlyConvIDs when non-empty
// (avoiding a full Jetbox stream fallback when a single RAM-loaded sidebar thread was renamed).
func ReconcileSidebarArchivesForIDs(vaultDir string, cfg SidebarSyncConfig, onlyConvIDs []string, now time.Time) (SidebarReconcileReport, error) {
	var rep SidebarReconcileReport
	if strings.TrimSpace(vaultDir) == "" {
		return rep, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var onlySet map[string]bool
	if len(onlyConvIDs) > 0 {
		onlySet = make(map[string]bool, len(onlyConvIDs))
		for _, raw := range onlyConvIDs {
			if cid := normalizeUUID(raw); IsCanonicalUUID(cid) {
				onlySet[cid] = true
			}
		}
		if len(onlySet) == 0 {
			return rep, nil
		}
	}

	tasks, err := ListTasks(vaultDir)
	if err != nil || len(tasks) == 0 {
		return rep, err
	}
	var fdID string
	if fd, ok := GetFrontDesk(vaultDir); ok {
		fdID = normalizeUUID(fd.ConversationID)
	}

	var candidates []ActiveTask
	var candidateIDs []string
	seenID := make(map[string]bool)
	for _, tk := range tasks {
		if tk.EffectiveKind() != "task" || tk.Ephemeral || tk.SidebarArchived {
			continue
		}
		st := strings.ToLower(strings.TrimSpace(tk.Status))
		if st != "active" && st != "idle" {
			continue
		}
		cid := normalizeUUID(tk.ConversationID)
		if !IsCanonicalUUID(cid) || seenID[cid] {
			continue
		}
		if len(onlySet) > 0 && !onlySet[cid] {
			continue
		}
		if (fdID != "" && cid == fdID) || strings.HasPrefix(strings.TrimSpace(tk.Title), "[HQ] Front Desk") {
			continue
		}
		seenID[cid] = true
		candidates = append(candidates, tk)
		candidateIDs = append(candidateIDs, cid)
	}
	rep.CheckedTasks = len(candidates)
	if len(candidates) == 0 {
		return rep, nil
	}

	if strings.TrimSpace(cfg.BaseURL) == "" && !HasReachableLSSession(vaultDir) {
		return rep, nil
	}
	client := newSidebarSyncClientForVault(vaultDir, cfg)
	if !client.Available() {
		return rep, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	summaries, rpcErr := client.ResolveTopLevelTrajectories(ctx, candidateIDs)
	if rpcErr != nil {
		// Fail closed on offline/errored LS: zero state transitions.
		return rep, rpcErr
	}

	recordSkip := func(slug, reason string) {
		if rep.SkippedReasons == nil {
			rep.SkippedReasons = make(map[string]string)
		}
		rep.SkippedReasons[slug] = reason
	}

	type titleUpdate struct {
		slug     string
		newTitle string
		newScope string
	}
	type verifiedTarget struct {
		slug  string
		cid   string
		sum   LSTrajectorySummary
		clean bool
	}
	wsComp := &workspaceCompaction{vaultDir: vaultDir, now: now}
	var titleUpdates []titleUpdate
	var verified []verifiedTarget
	for _, tk := range candidates {
		cid := normalizeUUID(tk.ConversationID)
		sum, hasSum := summaries[cid]
		// Guard 1: Positive-only detection (never infer deletion from missing/unloaded !hasSum).
		if !hasSum {
			continue
		}
		// Guard 3: Never touch Front Desk (checked against Vault + LS summary titles).
		if isFrontDeskTaskOrSummary(cid, fdID, tk.Title, sum) {
			if sum.Annotations.Archived {
				recordSkip(tk.TaskSlug, "front_desk")
			}
			continue
		}
		// Reverse Sidebar Title & Scope Sync: pull live sidebar renames into Vault metadata
		// without bumping LastUpdatedAt (preserving idle/dormant/reopen timestamps).
		if newTitle, newScope, changed := reconcileSidebarTitleAndScope(tk, sum); changed {
			titleUpdates = append(titleUpdates, titleUpdate{
				slug:     tk.TaskSlug,
				newTitle: newTitle,
				newScope: newScope,
			})
		}
		if !sum.Annotations.Archived {
			continue
		}
		// Guard 2: Never archive a task actively streaming/running a turn.
		if isTrajectoryBusy(sum) {
			recordSkip(tk.TaskSlug, "busy")
			continue
		}
		// Guard 4: Respect pending DesiredArchived == false unarchive queue entries.
		if HasQueuedSidebarUnarchive(vaultDir, cid) {
			recordSkip(tk.TaskSlug, "queued_unarchive")
			continue
		}
		// Guard 5: Reopen-race timestamp guard.
		if okTS, reason := passesReverseSidebarTimestampGuard(sum, tk.UpdatedTime(), now); !okTS {
			recordSkip(tk.TaskSlug, reason)
			continue
		}
		clean := areAllTaskWorktreesCleanOrAbsent(vaultDir, tk) && wsComp.eligible(tk, false)
		verified = append(verified, verifiedTarget{
			slug:  tk.TaskSlug,
			cid:   cid,
			sum:   sum,
			clean: clean,
		})
	}
	if len(verified) == 0 && len(titleUpdates) == 0 {
		return rep, nil
	}

	// Commit sidebar title/scope sync and archive transitions atomically under RankTasks = 75,
	// re-verifying TOCTOU guards against live in-lock state. Never deletes worktrees or workspaces.
	nowStr := now.UTC().Format(time.RFC3339)
	var branchATasks []ActiveTask
	err = withTasksLock(vaultDir, func() error {
		curTasks, lErr := ListTasks(vaultDir)
		if lErr != nil {
			return lErr
		}
		var tl TaskLinks
		if len(verified) > 0 {
			var tlErr error
			tl, tlErr = loadTaskLinksUnlocked(vaultDir)
			if tlErr != nil {
				return tlErr
			}
		}

		tasksDirty := false
		linksDirty := false
		for _, tu := range titleUpdates {
			idx := -1
			for i := range curTasks {
				if curTasks[i].TaskSlug == tu.slug {
					idx = i
					break
				}
			}
			if idx < 0 {
				continue
			}
			tk := &curTasks[idx]
			st := strings.ToLower(strings.TrimSpace(tk.Status))
			if (st != "active" && st != "idle") || tk.SidebarArchived || strings.TrimSpace(tk.ReaderFor) != "" {
				continue
			}
			if tk.Title == tu.newTitle && tk.Scope == tu.newScope {
				continue
			}
			tk.Title = tu.newTitle
			if tu.newScope != "" {
				tk.Scope = tu.newScope
			}
			tasksDirty = true
			rep.RenamedSlugs = append(rep.RenamedSlugs, tk.TaskSlug)
		}
		for _, vt := range verified {
			idx := -1
			for i := range curTasks {
				if curTasks[i].TaskSlug == vt.slug {
					idx = i
					break
				}
			}
			if idx < 0 {
				continue
			}
			tk := &curTasks[idx]
			st := strings.ToLower(strings.TrimSpace(tk.Status))
			if (st != "active" && st != "idle") || tk.SidebarArchived {
				continue
			}
			if HasQueuedSidebarUnarchive(vaultDir, vt.cid) {
				recordSkip(tk.TaskSlug, "queued_unarchive")
				continue
			}
			if okTS, reason := passesReverseSidebarTimestampGuard(vt.sum, tk.UpdatedTime(), now); !okTS {
				recordSkip(tk.TaskSlug, reason)
				continue
			}

			// Collect active spawned links for this task (plus untombstoned legacy SourceCardID).
			var activeSpawned []taskClosureCandidate
			seenCard := make(map[string]bool)
			hasActiveAsk := false
			for _, ln := range tl.Links {
				if ln.TaskSlug != tk.TaskSlug || ln.Relation != LinkRelationSpawned || ln.State != LinkStateActive {
					continue
				}
				if seenCard[ln.CardID] {
					continue
				}
				seenCard[ln.CardID] = true
				if ln.CardKind == "ask" {
					hasActiveAsk = true
				}
				activeSpawned = append(activeSpawned, taskClosureCandidate{
					CardID:        ln.CardID,
					CardKind:      ln.CardKind,
					CardContentAt: ln.CardContentAt,
					CardStateSig:  ln.CardStateSig,
					CreatedAt:     ln.CreatedAt,
				})
			}
			if srcCard := strings.TrimSpace(tk.SourceCardID); srcCard != "" && !seenCard[srcCard] && !tl.IsCardTaskTombstoned(srcCard, tk.TaskSlug) {
				kind := inferCardKindFromID(srcCard)
				if kind == "ask" {
					hasActiveAsk = true
				}
				activeSpawned = append(activeSpawned, taskClosureCandidate{
					CardID:        srcCard,
					CardKind:      kind,
					CardContentAt: strings.TrimSpace(tk.CreatedAt),
					CreatedAt:     strings.TrimSpace(tk.CreatedAt),
				})
			}

			if tk.TurnCount >= 2 && hasActiveAsk {
				// Branch A (2A-Smart engaged 1:1 ask): mark completed + SidebarArchived=true;
				// leave link active for CascadeTaskClosureToCards (which runs after lock release).
				tk.Status = "completed"
				tk.CompletedAt = nowStr
				tk.SidebarArchived = true
				tk.SidebarSyncedAt = nowStr
				tk.LastUpdatedAt = nowStr
				tasksDirty = true
				rep.CompletedSlugs = append(rep.CompletedSlugs, tk.TaskSlug)
				branchATasks = append(branchATasks, *tk)
			} else {
				// Branch B (TurnCount <= 1, wait:/ws:, or unlinked): protect dirty worktrees as completed,
				// clean tasks as archived; settle spawned links as sidebar_archived_idle without closing cards.
				tk.SidebarArchived = true
				tk.SidebarSyncedAt = nowStr
				tk.LastUpdatedAt = nowStr
				if !vt.clean {
					tk.Status = "completed"
					if tk.CompletedAt == "" {
						tk.CompletedAt = nowStr
					}
					rep.CompletedSlugs = append(rep.CompletedSlugs, tk.TaskSlug)
				} else {
					tk.Status = "archived"
					if tk.CompletedAt == "" {
						tk.CompletedAt = nowStr
					}
					tk.ArchivedAt = nowStr
					rep.ArchivedSlugs = append(rep.ArchivedSlugs, tk.TaskSlug)
				}
				tasksDirty = true
				if len(activeSpawned) > 0 {
					if settleClosedTaskLinksUnlocked(&tl, tk.TaskSlug, "sidebar_archived_idle", activeSpawned, now) {
						linksDirty = true
					}
					for _, c := range activeSpawned {
						rep.RePromotedCardIDs = append(rep.RePromotedCardIDs, c.CardID)
					}
				}
			}
		}

		if tasksDirty {
			if sErr := saveTasksUnlocked(vaultDir, curTasks); sErr != nil {
				return sErr
			}
		}
		if linksDirty {
			if sErr := saveTaskLinksUnlocked(vaultDir, tl, curTasks, now); sErr != nil {
				return sErr
			}
		}
		return nil
	})
	if err != nil {
		return rep, err
	}

	// Sequentially execute Branch A Task -> Card cascades strictly AFTER releasing RankTasks = 75.
	for _, tk := range branchATasks {
		if cRes, cErr := CascadeTaskClosureToCards(vaultDir, tk, "sidebar_archived", now); cErr == nil && len(cRes.ClosedCardIDs) > 0 {
			rep.ClosedCardIDs = append(rep.ClosedCardIDs, cRes.ClosedCardIDs...)
		}
	}
	return rep, nil
}

// ReconcileCardTaskLinks implements RFC-0046 §5.4 (Path 3): an idempotent 0-LLM daemon reconciler
// that sweeps active spawned CardTaskLinks whose source card closed externally (Tier-0 corroboration,
// READY TO SEND approval, replied goal wait:, or cleared ws: NeedsOwner) and transitions clean,
// unpinned, idle 1:1 tasks to Status = "completed" (retaining 24h CompactTasks grace).
func ReconcileCardTaskLinks(vaultDir string, now time.Time) (CardTaskReconcileReport, error) {
	var rep CardTaskReconcileReport
	if strings.TrimSpace(vaultDir) == "" {
		return rep, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tasks, err := ListTasks(vaultDir)
	if err != nil || len(tasks) == 0 {
		return rep, err
	}
	tl, err := LoadTaskLinks(vaultDir)
	if err != nil {
		return rep, err
	}

	taskBySlug := make(map[string]ActiveTask, len(tasks))
	for _, tk := range tasks {
		taskBySlug[strings.TrimSpace(tk.TaskSlug)] = tk
	}

	type activeCard struct {
		cardID   string
		cardKind string
	}
	seenCard := make(map[string]bool)
	var candidates []activeCard
	needAsk, needWait, needWS := false, false, false

	addCandidate := func(cardID, cardKind string) {
		cardID = strings.TrimSpace(cardID)
		if cardID == "" || seenCard[cardID] {
			return
		}
		if cardKind == "" {
			cardKind = inferCardKindFromID(cardID)
		}
		seenCard[cardID] = true
		candidates = append(candidates, activeCard{cardID: cardID, cardKind: cardKind})
		switch cardKind {
		case "ask":
			needAsk = true
		case "wait":
			needWait = true
		case "workspace":
			needWS = true
		}
	}

	for _, ln := range tl.Links {
		if ln.Relation != LinkRelationSpawned || ln.State != LinkStateActive {
			continue
		}
		if tk, ok := taskBySlug[ln.TaskSlug]; ok && isTaskLiveForLink(tk, now) {
			addCandidate(ln.CardID, ln.CardKind)
		}
	}
	for _, tk := range tasks {
		srcCard := strings.TrimSpace(tk.SourceCardID)
		if srcCard == "" || !isTaskLiveForLink(tk, now) {
			continue
		}
		if tl.IsCardTaskTombstoned(srcCard, tk.TaskSlug) {
			continue
		}
		addCandidate(srcCard, inferCardKindFromID(srcCard))
	}

	rep.CheckedLinks = len(candidates)
	if len(candidates) == 0 {
		return rep, nil
	}

	// Load only the external truth stores needed for candidate kinds, strictly outside all locks.
	var outboxByID map[string]outbox.OutboxItem
	outboxLoaded := false
	if needAsk {
		if items, oErr := outbox.LoadAll(vaultDir); oErr == nil {
			outboxByID = make(map[string]outbox.OutboxItem, len(items))
			for _, it := range items {
				outboxByID[it.ID] = it
			}
			outboxLoaded = true
		}
	}

	var goalsBySlug map[string]Goal
	goalsLoaded := false
	if needWait {
		if goals, gErr := ListGoals(vaultDir); gErr == nil {
			goalsBySlug = make(map[string]Goal, len(goals))
			for _, g := range goals {
				goalsBySlug[g.Slug] = g
			}
			goalsLoaded = true
		}
	}

	var wsByKey map[string]workspace.SurfaceEntry
	wsLoaded := false
	if needWS {
		if _, wErr := workspace.LoadSurfaceEntries(vaultDir); wErr == nil {
			entries := UnifiedSurfaceEntries(vaultDir, now)
			wsByKey = make(map[string]workspace.SurfaceEntry, len(entries))
			for _, se := range entries {
				wsByKey[se.Key] = se
			}
			wsLoaded = true
		}
	}

	for _, cand := range candidates {
		resolved := false
		settledBy := ""

		switch cand.cardKind {
		case "ask":
			if !outboxLoaded {
				continue
			}
			if it, ok := outboxByID[cand.cardID]; ok && outbox.IsClosedStatus(it.Status) {
				resolved = true
				settledBy = "tier0_corroborated"
			}
		case "wait":
			if !goalsLoaded {
				continue
			}
			parts := strings.SplitN(strings.TrimPrefix(cand.cardID, "wait:"), ":", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
				continue
			}
			g, hasGoal := goalsBySlug[parts[0]]
			if !hasGoal || g.Status == "completed" || g.Status == "archived" {
				resolved = true
				settledBy = "wait_replied"
			} else {
				foundWait := false
				for _, w := range g.WaitingOn {
					if w.ID == parts[1] {
						foundWait = true
						if strings.EqualFold(strings.TrimSpace(w.Status), "replied") {
							resolved = true
							settledBy = "wait_replied"
						}
						break
					}
				}
				if !foundWait {
					resolved = true
					settledBy = "wait_replied"
				}
			}
		case "workspace":
			if !wsLoaded {
				continue
			}
			wsKey := strings.TrimSpace(strings.TrimPrefix(cand.cardID, "ws:"))
			if wsKey == "" {
				continue
			}
			se, foundWS := wsByKey[wsKey]
			if !foundWS {
				resolved = true
				settledBy = "workspace_cleared"
			} else if !se.RefreshError && se.NeedsOwner == 0 {
				resolved = true
				settledBy = "workspace_cleared"
			}
		}

		if !resolved {
			continue
		}
		res, cErr := cascadeCardResolutionWithReason(vaultDir, cand.cardID, settledBy, false, now)
		if cErr != nil {
			continue
		}
		if res.CompletedTaskSlug != "" {
			rep.CompletedTaskSlugs = append(rep.CompletedTaskSlugs, res.CompletedTaskSlug)
		} else {
			rep.SettledOnlyCards = append(rep.SettledOnlyCards, cand.cardID)
			if res.KeptTaskSlug != "" && res.KeptTaskReason != "" {
				if rep.KeptTaskReasons == nil {
					rep.KeptTaskReasons = make(map[string]string)
				}
				rep.KeptTaskReasons[res.KeptTaskSlug] = res.KeptTaskReason
			}
		}
	}

	return rep, nil
}

package kernel

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/channels"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
)

// CardCascadeResult reports the Ring-0 card closure outcome after completing, archiving,
// or reverse-sidebar-archiving a Layer-1 task (RFC-0046 §5.2).
type CardCascadeResult struct {
	TaskSlug      string            `json:"taskSlug,omitempty"`
	ClosedCardIDs []string          `json:"closedCardIds,omitempty"`
	KeptCardIDs   []string          `json:"keptCardIds,omitempty"`
	KeptReasons   map[string]string `json:"keptReasons,omitempty"`
}

// CardResolutionTaskResult reports the Ring-0 3A task auto-complete outcome after resolving
// a Needs Me card (RFC-0046 §5.3).
type CardResolutionTaskResult struct {
	CompletedTaskSlug string `json:"completedTaskSlug,omitempty"`
	KeptTaskSlug      string `json:"keptTaskSlug,omitempty"`
	KeptTaskReason    string `json:"keptTaskReason,omitempty"`
}

// UndoCardTaskResult reports the Ring-0 paired [Undo] outcome across card + task (RFC-0046 §5.3 Step 4).
type UndoCardTaskResult struct {
	Card                 outbox.OutboxItem `json:"item"`
	ReopenedTaskSlug     string            `json:"reopenedTaskSlug,omitempty"`
	UnlinkedArchivedSlug string            `json:"unlinkedArchivedSlug,omitempty"`
	QueuedSidebarUnarch  bool              `json:"queuedSidebarUnarchive,omitempty"`
}

// taskBusyProbe inspects whether convID is currently executing a live turn in Antigravity LS.
// Package-level var so unit tests can exercise the "busy" guard deterministically without live LS.
var taskBusyProbe = func(vaultDir, convID string) bool {
	cid := normalizeUUID(convID)
	if !IsCanonicalUUID(cid) || !HasReachableLSSession(vaultDir) {
		return false
	}
	client := newSidebarSyncClientForVault(vaultDir, SidebarSyncConfig{})
	if !client.Available() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	summaries, err := client.ResolveTopLevelTrajectories(ctx, []string{cid})
	if err != nil {
		return false
	}
	sum, hasSum := summaries[cid]
	return hasSum && isTrajectoryBusy(sum)
}

func isTaskLiveForLink(tk ActiveTask, now time.Time) bool {
	if tk.EffectiveKind() != "task" || tk.Ephemeral {
		return false
	}
	if strings.TrimSpace(tk.ConversationID) == "" || strings.TrimSpace(tk.FencedAt) != "" || strings.TrimSpace(tk.ReaderFor) != "" {
		return false
	}
	st := tk.EffectiveStatus(now)
	return st == "active" || st == "idle"
}

func hasLivePendingProposalRef(it outbox.OutboxItem, pendSet map[string]bool, fwdTo map[string]string) bool {
	if len(pendSet) == 0 {
		return false
	}
	for _, r := range outbox.RawProposalRefs(it) {
		if pendSet[r] {
			return true
		}
		if len(fwdTo) > 0 {
			if fwd, cycle := outbox.ResolveProposalRef(r, fwdTo); !cycle && pendSet[fwd] {
				return true
			}
		}
	}
	return false
}

func loadPendingProposalLookup(vaultDir string, now time.Time) (map[string]bool, map[string]string) {
	pendSet := make(map[string]bool)
	pending, newlyExp, err := approvals.ListReadOnly(vaultDir, now)
	if err == nil {
		for _, p := range pending {
			if strings.EqualFold(strings.TrimSpace(p.Status), "pending") && strings.TrimSpace(p.ID) != "" {
				pendSet[strings.TrimSpace(p.ID)] = true
			}
		}
	}
	var fwdTo map[string]string
	expWin := time.Duration(outbox.ExpiredProposalLookbackDays) * 24 * time.Hour
	if intSum, sErr := approvals.SummarizeInterventions(vaultDir, pending, newlyExp, expWin, now); sErr == nil {
		fwdTo = intSum.ForwardedTo
	}
	return pendSet, fwdTo
}

func loadInFlightCardEventSet(vaultDir string) map[string]bool {
	inFlight := make(map[string]bool)
	evs, err := events.List(vaultDir, "", false, 0)
	if err != nil {
		return inFlight
	}
	for _, ev := range evs {
		if ev.Status != events.StatusPending && ev.Status != events.StatusLeased {
			continue
		}
		sk := strings.TrimSpace(ev.ScopeKey)
		if strings.HasPrefix(sk, "draft:") {
			if cid := strings.TrimSpace(strings.TrimPrefix(sk, "draft:")); cid != "" {
				inFlight[cid] = true
			}
		} else if strings.HasPrefix(sk, "research:") {
			if cid := strings.TrimSpace(strings.TrimPrefix(sk, "research:")); cid != "" {
				inFlight[cid] = true
			}
		}
		if ev.Metadata != nil {
			for _, key := range []string{"draft_target_card_id", "research_target_card_id"} {
				if cid := strings.TrimSpace(ev.Metadata[key]); cid != "" {
					inFlight[cid] = true
				}
			}
		}
	}
	return inFlight
}

type taskClosureCandidate struct {
	CardID        string
	CardKind      string
	CardContentAt string
	CardStateSig  string
	CreatedAt     string
}

// CascadeTaskClosureToCards executes RFC-0046 §5.2's non-nested Ring-0 Task -> Card cascade after a
// Layer-1 task transitions to completed, archived, or sidebar_archived.
// Strictly acquires at most one store lock at a time: RankTasks(75) -> unlocked reads -> RankOutbox(60) -> RankTasks(75).
// Only closes 1:1 spawned "ask" cards via outbox.CloseIfFresh; never touches pending SIGN proposals (RT-9),
// active draft:/research: jobs, sibling live tasks, routed N:1 links, goals.json, or workspaces.json.
func CascadeTaskClosureToCards(vaultDir string, task ActiveTask, triggerReason string, now time.Time) (CardCascadeResult, error) {
	res := CardCascadeResult{TaskSlug: strings.TrimSpace(task.TaskSlug)}
	if strings.TrimSpace(vaultDir) == "" || res.TaskSlug == "" {
		return res, nil
	}
	if task.EffectiveKind() != "task" || strings.TrimSpace(task.ReaderFor) != "" {
		return res, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	triggerReason = strings.TrimSpace(triggerReason)
	if triggerReason == "" {
		triggerReason = "task_completed"
	}

	// Phase 1 (RankTasks = 75): snapshot active spawned links for task.TaskSlug + live sibling map.
	var candidates []taskClosureCandidate
	hasSibling := make(map[string]bool)
	if err := withTasksLock(vaultDir, func() error {
		tasks, err := ListTasks(vaultDir)
		if err != nil {
			return err
		}
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		seenCard := make(map[string]bool)
		for _, ln := range tl.Links {
			if ln.TaskSlug != res.TaskSlug || ln.Relation != LinkRelationSpawned || ln.State != LinkStateActive {
				continue
			}
			if seenCard[ln.CardID] {
				continue
			}
			seenCard[ln.CardID] = true
			candidates = append(candidates, taskClosureCandidate{
				CardID:        ln.CardID,
				CardKind:      ln.CardKind,
				CardContentAt: ln.CardContentAt,
				CardStateSig:  ln.CardStateSig,
				CreatedAt:     ln.CreatedAt,
			})
		}
		if srcCard := strings.TrimSpace(task.SourceCardID); srcCard != "" && !seenCard[srcCard] && !tl.IsCardTaskTombstoned(srcCard, res.TaskSlug) {
			seenCard[srcCard] = true
			candidates = append(candidates, taskClosureCandidate{
				CardID:        srcCard,
				CardKind:      inferCardKindFromID(srcCard),
				CardContentAt: strings.TrimSpace(task.CreatedAt),
				CreatedAt:     strings.TrimSpace(task.CreatedAt),
			})
		}
		if len(candidates) == 0 {
			return nil
		}

		// Detect any sibling live spawned task for the same CardID (1:N sibling guard).
		taskBySlug := make(map[string]ActiveTask, len(tasks))
		for _, tk := range tasks {
			taskBySlug[strings.TrimSpace(tk.TaskSlug)] = tk
		}
		for _, cand := range candidates {
			for _, ln := range tl.Links {
				if ln.CardID != cand.CardID || ln.TaskSlug == res.TaskSlug || ln.Relation != LinkRelationSpawned || ln.State != LinkStateActive {
					continue
				}
				if sib, ok := taskBySlug[ln.TaskSlug]; ok && isTaskLiveForLink(sib, now) {
					hasSibling[cand.CardID] = true
					break
				}
			}
			if hasSibling[cand.CardID] {
				continue
			}
			for _, other := range tasks {
				otherSlug := strings.TrimSpace(other.TaskSlug)
				if otherSlug == "" || otherSlug == res.TaskSlug || strings.TrimSpace(other.SourceCardID) != cand.CardID {
					continue
				}
				if isTaskLiveForLink(other, now) && !tl.IsCardTaskTombstoned(cand.CardID, otherSlug) {
					hasSibling[cand.CardID] = true
					break
				}
			}
		}
		return nil
	}); err != nil {
		return res, err
	}
	if len(candidates) == 0 {
		return res, nil
	}

	// Phase 2 (strictly outside all locks): load pending SIGN proposals (RT-9) and in-flight draft:/research: jobs.
	pendSet, fwdTo := loadPendingProposalLookup(vaultDir, now)
	inFlightCards := loadInFlightCardEventSet(vaultDir)
	hasPendingFn := func(cur outbox.OutboxItem) bool {
		return hasLivePendingProposalRef(cur, pendSet, fwdTo)
	}

	dismissReason := "linked_task_completed"
	autoClosedReason := ""
	resultSummary := "Completed linked task " + res.TaskSlug
	switch triggerReason {
	case "task_archived":
		dismissReason = "linked_task_archived"
		resultSummary = "Archived linked task " + res.TaskSlug
	case "sidebar_archived":
		dismissReason = "sidebar_archived"
		autoClosedReason = "sidebar_archived:" + res.TaskSlug
		resultSummary = "Archived linked task " + res.TaskSlug + " in sidebar"
	}

	recordKept := func(cardID, reason string) {
		res.KeptCardIDs = append(res.KeptCardIDs, cardID)
		if res.KeptReasons == nil {
			res.KeptReasons = make(map[string]string)
		}
		res.KeptReasons[cardID] = reason
	}

	// Phase 3 (RankOutbox = 60, strictly "ask" cards only): guarded closure via outbox.CloseIfFresh.
	for _, cand := range candidates {
		if cand.CardKind != "ask" {
			continue
		}
		if hasSibling[cand.CardID] {
			recordKept(cand.CardID, "sibling_task")
			continue
		}
		if inFlightCards[cand.CardID] {
			recordKept(cand.CardID, "inflight_job")
			continue
		}
		cur, gErr := outbox.GetByID(vaultDir, cand.CardID)
		if gErr != nil || outbox.IsClosedStatus(cur.Status) {
			continue
		}
		closed, cErr := outbox.CloseIfFresh(vaultDir, cand.CardID, cand.CardContentAt, dismissReason, autoClosedReason, resultSummary, hasPendingFn, now)
		if cErr != nil {
			recordKept(cand.CardID, "close_error")
			continue
		}
		if closed {
			res.ClosedCardIDs = append(res.ClosedCardIDs, cand.CardID)
			continue
		}
		if latest, lErr := outbox.GetByID(vaultDir, cand.CardID); lErr == nil && !outbox.IsClosedStatus(latest.Status) {
			switch {
			case hasPendingFn(latest):
				recordKept(cand.CardID, "pending_proposal")
			case outbox.HasInboundContentAfter(latest, cand.CardContentAt):
				recordKept(cand.CardID, "new_update")
			default:
				recordKept(cand.CardID, "watermark_unverified")
			}
		}
	}

	// Phase 4 (RankTasks = 75): settle processed spawned links for this closing task slug,
	// strictly preserving any owner "unlinked" tombstones written concurrently since Phase 1.
	_ = withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		if !settleClosedTaskLinksUnlocked(&tl, res.TaskSlug, triggerReason, candidates, now) {
			return nil
		}
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})

	return res, nil
}

func settleClosedTaskLinksUnlocked(tl *TaskLinks, taskSlug, triggerReason string, candidates []taskClosureCandidate, now time.Time) bool {
	changed := false
	for _, cand := range candidates {
		if cur, ok := tl.FindCardTaskLink(cand.CardID, taskSlug); ok && cur.State == LinkStateUnlinked {
			continue
		}
		if _, uErr := upsertCardTaskLinkUnlocked(tl, CardTaskLink{
			CardID:        cand.CardID,
			CardKind:      cand.CardKind,
			TaskSlug:      taskSlug,
			Relation:      LinkRelationSpawned,
			CardContentAt: cand.CardContentAt,
			CardStateSig:  cand.CardStateSig,
			State:         LinkStateSettled,
			CreatedAt:     cand.CreatedAt,
			SettledBy:     triggerReason,
		}, now); uErr == nil {
			changed = true
		}
	}
	return changed
}

// CompleteTaskWithCascade marks slugOrConvID completed in tasks.json and executes RFC-0046 §5.2's
// guarded Task -> Card cascade sequentially after releasing RankTasks = 75.
func CompleteTaskWithCascade(vaultDir, slugOrConvID, summary string, now time.Time) (CardCascadeResult, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var completedTask ActiveTask
	err := UpdateTasks(vaultDir, func(tasks []ActiveTask) ([]ActiveTask, bool, error) {
		nowStr := now.UTC().Format(time.RFC3339)
		for i := range tasks {
			if tasks[i].TaskSlug == slugOrConvID || tasks[i].ConversationID == slugOrConvID {
				tasks[i].Status = "completed"
				tasks[i].LastUpdatedAt = nowStr
				tasks[i].CompletedAt = nowStr
				if strings.TrimSpace(summary) != "" {
					tasks[i].LastSummary = strings.TrimSpace(summary)
				}
				completedTask = tasks[i]
				return tasks, true, nil
			}
		}
		return tasks, false, fmt.Errorf("task %q not found in local/memory/tasks.json", slugOrConvID)
	})
	if err != nil {
		return CardCascadeResult{}, err
	}
	if completedTask.EffectiveKind() == "task" && !IsNestedSubagentConversation(vaultDir, completedTask.ConversationID) {
		_ = channels.EnqueueTaskDone(vaultDir, completedTask.TaskSlug, completedTask.Title, completedTask.LastSummary, completedTask.CompletedAt, now)
	}
	cascadeRes, _ := CascadeTaskClosureToCards(vaultDir, completedTask, "task_completed", now)
	return cascadeRes, nil
}

// ArchiveTaskWithCascade archives target in tasks.json (handling worktrees, provider workspaces,
// and Antigravity sidebar sync) and executes RFC-0046 §5.2's guarded Task -> Card cascade sequentially.
func ArchiveTaskWithCascade(vaultDir, target string, opts ArchiveTaskOptions, now time.Time) (SidebarSingleSyncResult, CardCascadeResult, error) {
	if now.IsZero() {
		now = time.Now()
	}
	tasks, err := ListTasks(vaultDir)
	if err != nil {
		return SidebarSingleSyncResult{}, CardCascadeResult{}, err
	}
	matchedIdx := -1
	for i := range tasks {
		if tasks[i].TaskSlug == target || tasks[i].ConversationID == target {
			matchedIdx = i
			break
		}
	}
	if matchedIdx < 0 {
		return SidebarSingleSyncResult{}, CardCascadeResult{}, fmt.Errorf("task %q not found in local/memory/tasks.json", target)
	}
	cand := tasks[matchedIdx]
	if cand.Pinned && !opts.Force {
		return SidebarSingleSyncResult{}, CardCascadeResult{}, fmt.Errorf("refusing to archive %q: task is pinned (unpin first or pass --force)", target)
	}
	if err := validateTaskWorktreesForArchive(vaultDir, target, cand, opts.Force); err != nil {
		return SidebarSingleSyncResult{}, CardCascadeResult{}, err
	}
	wsSteps, err := planTaskWorkspaceArchive(vaultDir, target, cand, opts.Force, now)
	if err != nil {
		return SidebarSingleSyncResult{}, CardCascadeResult{}, err
	}
	if err := removeTaskWorktrees(vaultDir, &cand, opts.Force, true); err != nil {
		return SidebarSingleSyncResult{}, CardCascadeResult{}, err
	}
	for _, note := range executeTaskWorkspaceArchive(vaultDir, cand.TaskSlug, wsSteps) {
		if opts.WorkspaceNote != nil {
			opts.WorkspaceNote(note)
		}
	}

	nowStr := now.UTC().Format(time.RFC3339)
	var archivedTask ActiveTask
	if err := UpdateTasks(vaultDir, func(cur []ActiveTask) ([]ActiveTask, bool, error) {
		for i := range cur {
			if cur[i].TaskSlug == target || cur[i].ConversationID == target {
				cur[i].WorktreeDir = cand.WorktreeDir
				cur[i].WorktreeDirs = cand.WorktreeDirs
				cur[i].Status = "archived"
				cur[i].LastUpdatedAt = nowStr
				cur[i].ArchivedAt = nowStr
				archivedTask = cur[i]
				return cur, true, nil
			}
		}
		return cur, false, fmt.Errorf("task %q not found in local/memory/tasks.json", target)
	}); err != nil {
		return SidebarSingleSyncResult{}, CardCascadeResult{}, err
	}

	var syncRes SidebarSingleSyncResult
	if opts.NoSidebar {
		syncRes = SidebarSingleSyncResult{SkippedReason: "no_sidebar"}
	} else {
		syncRes = syncSingleTaskArchiveState(context.Background(), vaultDir, &archivedTask, true, true, opts.Force, opts.SidebarConfig)
		if syncRes.Synced || syncRes.AlreadySynced {
			syncTaskSidebarFields(vaultDir, archivedTask)
		}
	}
	cascadeRes, _ := CascadeTaskClosureToCards(vaultDir, archivedTask, "task_archived", now)
	return syncRes, cascadeRes, nil
}

func hasActiveFiledRuleForTask(tl TaskLinks, slug string, now time.Time) bool {
	for _, fr := range tl.FiledRules {
		if strings.TrimSpace(fr.TaskSlug) != slug {
			continue
		}
		if fr.ExpiresAt != "" {
			if exp, ok := store.ParseRFC3339(fr.ExpiresAt); ok && !now.Before(exp) {
				continue
			}
		}
		return true
	}
	return false
}

// EvaluateTaskAutoCompleteSafety evaluates the 4 Ring-0 safety guards shared by 3A manual Done
// (RFC-0046 §5.3) and Path 3 Tier-0 reconciler (§5.4). Returns "" when safe to transition tk to
// Status = "completed", or a machine-readable keep reason ("multi_card", "pinned", "dirty_worktree",
// "dirty_workspace", "busy") when tk must remain active.
func EvaluateTaskAutoCompleteSafety(vaultDir string, tk ActiveTask, tl TaskLinks, resolvingCardID string, now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	slug := strings.TrimSpace(tk.TaskSlug)
	resolvingCardID = strings.TrimSpace(resolvingCardID)

	// Guard 1: Strictly 1:1 (no other active links and no active unexpired FiledRules).
	for _, ln := range tl.Links {
		if ln.TaskSlug == slug && ln.State == LinkStateActive && ln.CardID != resolvingCardID {
			return "multi_card"
		}
	}
	if hasActiveFiledRuleForTask(tl, slug, now) {
		return "multi_card"
	}

	// Guard 2: Unpinned.
	if tk.Pinned {
		return "pinned"
	}

	// Guard 3: Clean/absent git worktrees and eligible provider workspaces.
	if !areAllTaskWorktreesCleanOrAbsent(vaultDir, tk) {
		return "dirty_worktree"
	}
	wsComp := &workspaceCompaction{vaultDir: vaultDir, now: now}
	if !wsComp.eligible(tk, false) {
		return "dirty_workspace"
	}

	// Guard 4: Not executing a live turn in Antigravity LS (500ms budget when reachable).
	if strings.TrimSpace(tk.ConversationID) != "" && taskBusyProbe(vaultDir, tk.ConversationID) {
		return "busy"
	}
	return ""
}

// CascadeCardResolutionToTask executes RFC-0046 §5.3's 3A guarded Card -> Task cascade strictly
// AFTER RankOutbox = 60 has closed cardID. Clean, unpinned, idle 1:1 spawned tasks transition to
// Status = "completed" (retaining 24h CompactTasks grace, never deleting worktrees or sidebar);
// routed N:1 tasks and guarded/keepTaskOpen tasks stay open with an explicit keep reason.
func CascadeCardResolutionToTask(vaultDir, cardID string, keepTaskOpen bool, now time.Time) (CardResolutionTaskResult, error) {
	return cascadeCardResolutionWithReason(vaultDir, cardID, "card_resolved", keepTaskOpen, now)
}

func cascadeCardResolutionWithReason(vaultDir, cardID, settledBy string, keepTaskOpen bool, now time.Time) (CardResolutionTaskResult, error) {
	var res CardResolutionTaskResult
	cardID = strings.TrimSpace(cardID)
	settledBy = strings.TrimSpace(settledBy)
	if settledBy == "" {
		settledBy = "card_resolved"
	}
	if strings.TrimSpace(vaultDir) == "" || cardID == "" {
		return res, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Phase 1 (unlocked pre-check): identify active spawned/routed links and run slow/IO safety guards outside locks.
	tasks, err := ListTasks(vaultDir)
	if err != nil {
		return res, err
	}
	tl, err := LoadTaskLinks(vaultDir)
	if err != nil {
		return res, err
	}

	taskBySlug := make(map[string]ActiveTask, len(tasks))
	for _, tk := range tasks {
		taskBySlug[strings.TrimSpace(tk.TaskSlug)] = tk
	}

	hasAnyActive := false
	seenSpawned := make(map[string]bool)
	var liveSpawned []ActiveTask
	for _, ln := range tl.Links {
		if ln.CardID != cardID || ln.State != LinkStateActive {
			continue
		}
		hasAnyActive = true
		if ln.Relation == LinkRelationSpawned && !seenSpawned[ln.TaskSlug] {
			seenSpawned[ln.TaskSlug] = true
			if tk, ok := taskBySlug[ln.TaskSlug]; ok && isTaskLiveForLink(tk, now) {
				liveSpawned = append(liveSpawned, tk)
			}
		}
	}
	var legacySpawned []ActiveTask
	for _, tk := range tasks {
		slug := strings.TrimSpace(tk.TaskSlug)
		if slug == "" || strings.TrimSpace(tk.SourceCardID) != cardID || seenSpawned[slug] {
			continue
		}
		if tl.IsCardTaskTombstoned(cardID, slug) {
			continue
		}
		hasAnyActive = true
		seenSpawned[slug] = true
		legacySpawned = append(legacySpawned, tk)
		if isTaskLiveForLink(tk, now) {
			liveSpawned = append(liveSpawned, tk)
		}
	}
	if !hasAnyActive {
		return res, nil
	}

	var targetSlug, keptReason string
	switch len(liveSpawned) {
	case 1:
		targetSlug = liveSpawned[0].TaskSlug
		if keepTaskOpen {
			keptReason = "user_kept"
		} else {
			keptReason = EvaluateTaskAutoCompleteSafety(vaultDir, liveSpawned[0], tl, cardID, now)
		}
	default:
		if len(liveSpawned) > 1 {
			targetSlug = liveSpawned[0].TaskSlug
			keptReason = "multi_card"
		}
	}

	// Phase 2 (RankTasks = 75): atomically settle card links and, when safe, mark the 1:1 task "completed".
	nowStr := now.UTC().Format(time.RFC3339)
	err = withTasksLock(vaultDir, func() error {
		curTasks, lErr := ListTasks(vaultDir)
		if lErr != nil {
			return lErr
		}
		curTL, tlErr := loadTaskLinksUnlocked(vaultDir)
		if tlErr != nil {
			return tlErr
		}

		// Re-verify inside RankTasks = 75 that (cardID, targetSlug) is STILL an active spawned link
		// (not concurrently unlinked/settled) and no concurrent pin, extra active link, or unexpired
		// FiledRule appeared since Phase 1.
		if targetSlug != "" {
			stillSpawnedLinked := false
			if ln, ok := curTL.FindCardTaskLink(cardID, targetSlug); ok {
				stillSpawnedLinked = ln.Relation == LinkRelationSpawned && ln.State == LinkStateActive
			} else {
				for _, curTk := range curTasks {
					if curTk.TaskSlug == targetSlug && strings.TrimSpace(curTk.SourceCardID) == cardID && !curTL.IsCardTaskTombstoned(cardID, targetSlug) {
						stillSpawnedLinked = true
						break
					}
				}
			}
			if !stillSpawnedLinked {
				targetSlug = ""
				keptReason = ""
			}
		}

		completeSlug := ""
		if targetSlug != "" && keptReason == "" {
			for _, ln := range curTL.Links {
				if ln.TaskSlug == targetSlug && ln.State == LinkStateActive && ln.CardID != cardID {
					keptReason = "multi_card"
					break
				}
			}
			if keptReason == "" && hasActiveFiledRuleForTask(curTL, targetSlug, now) {
				keptReason = "multi_card"
			}
		}
		tasksChanged := false
		if targetSlug != "" && keptReason == "" {
			for i := range curTasks {
				if curTasks[i].TaskSlug != targetSlug {
					continue
				}
				if curTasks[i].Pinned {
					keptReason = "pinned"
					break
				}
				if !isTaskLiveForLink(curTasks[i], now) {
					break
				}
				curTasks[i].Status = "completed"
				curTasks[i].CompletedAt = nowStr
				curTasks[i].LastUpdatedAt = nowStr
				tasksChanged = true
				completeSlug = targetSlug
				break
			}
		}

		linksChanged := false
		for i := range curTL.Links {
			if curTL.Links[i].CardID == cardID && curTL.Links[i].State == LinkStateActive {
				curTL.Links[i].State = LinkStateSettled
				curTL.Links[i].SettledBy = settledBy
				curTL.Links[i].UpdatedAt = nowStr
				linksChanged = true
			}
		}
		for _, leg := range legacySpawned {
			if _, exists := curTL.FindCardTaskLink(cardID, leg.TaskSlug); exists {
				continue
			}
			if _, uErr := upsertCardTaskLinkUnlocked(&curTL, CardTaskLink{
				CardID:        cardID,
				CardKind:      inferCardKindFromID(cardID),
				TaskSlug:      leg.TaskSlug,
				Relation:      LinkRelationSpawned,
				CardContentAt: strings.TrimSpace(leg.CreatedAt),
				State:         LinkStateSettled,
				CreatedAt:     strings.TrimSpace(leg.CreatedAt),
				SettledBy:     settledBy,
			}, now); uErr == nil {
				linksChanged = true
			}
		}

		if tasksChanged {
			if sErr := saveTasksUnlocked(vaultDir, curTasks); sErr != nil {
				return sErr
			}
		}
		if linksChanged {
			if sErr := saveTaskLinksUnlocked(vaultDir, curTL, curTasks, now); sErr != nil {
				return sErr
			}
		}
		if completeSlug != "" {
			res.CompletedTaskSlug = completeSlug
		} else if targetSlug != "" && keptReason != "" {
			res.KeptTaskSlug = targetSlug
			res.KeptTaskReason = keptReason
		}
		return nil
	})
	return res, err
}

// UndoCardTaskResolution executes RFC-0046 §5.3 Step 4's unified paired [Undo]:
//   - Phase 1 (RankOutbox = 60): restores the closed card via outbox.UndoResolve.
//   - Phase 2 (RankTasks = 75): if reopenTaskSlug matches a spawned link settled within 24h by
//     {"card_resolved", "task_completed", "sidebar_archived"} and task.Status == "completed",
//     restores task to "active" + link to "active". For "task_archived", unlinks the card only
//     (leaving torn-down worktrees untouched unless the owner uses Work -> Reopen).
//   - Phase 3 (strictly after releasing RankTasks = 75): when wasSidebarArchived is true,
//     enqueues DesiredArchived = false via EnqueueSidebarSync so ReconcileSidebarArchives does
//     not re-archive the thread on the next 60s tick.
func UndoCardTaskResolution(vaultDir, cardID, restoreStatus, reopenTaskSlug string, now time.Time) (UndoCardTaskResult, error) {
	var res UndoCardTaskResult
	cardID = strings.TrimSpace(cardID)
	reopenTaskSlug = strings.TrimSpace(reopenTaskSlug)
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Phase 1 (RankOutbox = 60): restore card.
	updatedCard, err := outbox.UndoResolve(vaultDir, cardID, restoreStatus, now)
	if err != nil {
		return res, err
	}
	res.Card = updatedCard
	if reopenTaskSlug == "" {
		return res, nil
	}

	// Phase 2 (RankTasks = 75): paired task/link restoration.
	var (
		wasSidebarArchived bool
		reopenedConvID     string
	)
	nowStr := now.UTC().Format(time.RFC3339)
	cardContentAt := outbox.InboundContentAt(updatedCard)
	err = withTasksLock(vaultDir, func() error {
		tasks, lErr := ListTasks(vaultDir)
		if lErr != nil {
			return lErr
		}
		tl, tlErr := loadTaskLinksUnlocked(vaultDir)
		if tlErr != nil {
			return tlErr
		}
		linkIdx := -1
		for i := len(tl.Links) - 1; i >= 0; i-- {
			if tl.Links[i].CardID == cardID && tl.Links[i].TaskSlug == reopenTaskSlug {
				linkIdx = i
				break
			}
		}
		if linkIdx < 0 {
			return nil
		}
		ln := &tl.Links[linkIdx]
		if ln.Relation != LinkRelationSpawned || ln.State != LinkStateSettled {
			return nil
		}

		// Card-only undo for Work -> Archive (never auto-recreate torn-down worktrees).
		if ln.SettledBy == "task_archived" {
			ln.State = LinkStateUnlinked
			ln.SettledBy = "unlinked"
			ln.UpdatedAt = nowStr
			if sErr := saveTaskLinksUnlocked(vaultDir, tl, tasks, now); sErr != nil {
				return sErr
			}
			res.UnlinkedArchivedSlug = reopenTaskSlug
			return nil
		}

		switch ln.SettledBy {
		case "card_resolved", "task_completed", "sidebar_archived":
		default:
			return nil
		}
		updTS, okTS := store.ParseRFC3339(ln.UpdatedAt)
		if !okTS || now.Sub(updTS) > 24*time.Hour {
			return nil
		}

		taskIdx := -1
		for i := range tasks {
			if tasks[i].TaskSlug == reopenTaskSlug {
				taskIdx = i
				break
			}
		}
		if taskIdx < 0 || !strings.EqualFold(strings.TrimSpace(tasks[taskIdx].Status), "completed") {
			return nil
		}

		wasSidebarArchived = tasks[taskIdx].SidebarArchived || ln.SettledBy == "sidebar_archived"
		reopenedConvID = strings.TrimSpace(tasks[taskIdx].ConversationID)

		tasks[taskIdx].Status = "active"
		tasks[taskIdx].CompletedAt = ""
		tasks[taskIdx].SidebarArchived = false
		tasks[taskIdx].LastUpdatedAt = nowStr

		ln.State = LinkStateActive
		ln.SettledBy = ""
		if inTS, okIn := store.ParseRFC3339(cardContentAt); okIn {
			if curTS, okCur := store.ParseRFC3339(ln.CardContentAt); !okCur || inTS.After(curTS) {
				ln.CardContentAt = cardContentAt
			}
		}
		ln.UpdatedAt = nowStr

		if sErr := saveTasksUnlocked(vaultDir, tasks); sErr != nil {
			return sErr
		}
		if sErr := saveTaskLinksUnlocked(vaultDir, tl, tasks, now); sErr != nil {
			return sErr
		}
		res.ReopenedTaskSlug = reopenTaskSlug
		return nil
	})
	if err != nil {
		return res, err
	}

	// Phase 3 (strictly after releasing RankTasks = 75): enqueue sidebar unarchive if needed.
	if wasSidebarArchived && IsCanonicalUUID(normalizeUUID(reopenedConvID)) {
		if eqErr := EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{
			ConversationID:  reopenedConvID,
			TaskSlug:        reopenTaskSlug,
			DesiredArchived: false,
			NextRetryAt:     now.UTC().Format(time.RFC3339),
			LastError:       "undo_card_task_resolution",
		}, now); eqErr == nil {
			res.QueuedSidebarUnarch = true
		}
	}
	return res, nil
}

// settleDormantCompactedLinksUnlocked runs inside CompactTasks's existing RankTasks = 75 commit
// to record "compact_dormant_idle" (TurnCount <= 1) vs "compact_dormant" (TurnCount >= 2) while
// each task's TurnCount is still in memory before cold rotation (RFC-0046 §5.6). Never closes outbox cards.
func settleDormantCompactedLinksUnlocked(vaultDir string, mergedHot, preCompact []ActiveTask, dormantBySlug map[string]string, now time.Time) {
	if len(dormantBySlug) == 0 {
		return
	}
	tl, err := loadTaskLinksUnlocked(vaultDir)
	if err != nil {
		return
	}
	nowStr := now.UTC().Format(time.RFC3339)
	changed := false
	seenLegacy := make(map[string]bool)
	for i := range tl.Links {
		settledBy, ok := dormantBySlug[tl.Links[i].TaskSlug]
		if !ok || tl.Links[i].Relation != LinkRelationSpawned || tl.Links[i].State != LinkStateActive {
			continue
		}
		tl.Links[i].State = LinkStateSettled
		tl.Links[i].SettledBy = settledBy
		tl.Links[i].UpdatedAt = nowStr
		seenLegacy[tl.Links[i].CardID+"|"+tl.Links[i].TaskSlug] = true
		changed = true
	}
	for _, tk := range preCompact {
		settledBy, ok := dormantBySlug[tk.TaskSlug]
		if !ok {
			continue
		}
		srcCard := strings.TrimSpace(tk.SourceCardID)
		if srcCard == "" || seenLegacy[srcCard+"|"+tk.TaskSlug] || tl.IsCardTaskTombstoned(srcCard, tk.TaskSlug) {
			continue
		}
		if _, uErr := upsertCardTaskLinkUnlocked(&tl, CardTaskLink{
			CardID:        srcCard,
			CardKind:      inferCardKindFromID(srcCard),
			TaskSlug:      tk.TaskSlug,
			Relation:      LinkRelationSpawned,
			CardContentAt: strings.TrimSpace(tk.CreatedAt),
			State:         LinkStateSettled,
			CreatedAt:     strings.TrimSpace(tk.CreatedAt),
			SettledBy:     settledBy,
		}, now); uErr == nil {
			changed = true
		}
	}
	if changed {
		_ = saveTaskLinksUnlocked(vaultDir, tl, mergedHot, now)
	}
}

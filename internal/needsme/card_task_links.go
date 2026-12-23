package needsme

import (
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

const (
	// TaskNoticeNewUpdate marks a card re-promoted to Action Required because newer inbound content
	// (or a new workspace NeedsOwner change) arrived after the linked task started.
	TaskNoticeNewUpdate = "new_update"
	// TaskNoticeStalledNoReply marks a card re-promoted after >=24h when the spawned task has TurnCount <= 1.
	TaskNoticeStalledNoReply = "stalled_no_reply"
	// TaskNoticeArchivedNoReply marks a card whose spawned task was archived with TurnCount <= 1.
	TaskNoticeArchivedNoReply = "archived_no_reply"
	// TaskNoticeOverdueInTask marks a card kept in Action Required because a corroborated deadline is overdue.
	TaskNoticeOverdueInTask = "overdue_in_task"

	inProgressStalledThreshold = 24 * time.Hour
	maxTaskLinkedCardsPerTask  = 10
)

// TaskLinkedCard projects one Needs Me card linked to a Layer-1 task for display on the Work tab (RFC-0046 §4.3).
// Strictly projected at read time from items.jsonl / goals.json / workspaces.json; never persisted in tasks.json
// or task_links.json (RT-1).
type TaskLinkedCard struct {
	CardID      string `json:"cardId"`
	CardKind    string `json:"cardKind"` // "ask" | "wait" | "workspace"
	Relation    string `json:"relation"` // "spawned" | "routed"
	State       string `json:"state"`    // "active" | "settled"
	SettledBy   string `json:"settledBy,omitempty"`
	Title       string `json:"title"`
	SourceTag   string `json:"sourceTag,omitempty"`
	Tainted     bool   `json:"tainted,omitempty"`
	StatusBadge string `json:"statusBadge"` // "in_progress" | "new_update" | "ready_to_send" | "action_required" | "handled" | "routed"
	JumpCardID  string `json:"jumpCardId,omitempty"`
	HasBrief    bool   `json:"hasBrief,omitempty"`
	Replyable   bool   `json:"replyable,omitempty"`
	ReplyLabel  string `json:"replyLabel,omitempty"`
	ItemRev     int    `json:"itemRev,omitempty"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
}

// findSpawnedLinkForTask returns the explicit CardTaskLink for (cardID, taskSlug), or a virtual
// fallback link for an untombstoned legacy ActiveTask.SourceCardID task.
func findSpawnedLinkForTask(tl kernel.TaskLinks, card Card, tk kernel.ActiveTask) kernel.CardTaskLink {
	if ln, ok := tl.FindCardTaskLink(card.ID, tk.TaskSlug); ok && ln.Relation == kernel.LinkRelationSpawned && ln.State == kernel.LinkStateActive {
		return ln
	}
	contentAt := strings.TrimSpace(tk.CreatedAt)
	if contentAt == "" {
		contentAt = strings.TrimSpace(tk.LastUpdatedAt)
	}
	return kernel.CardTaskLink{
		CardID:        card.ID,
		CardKind:      card.Kind,
		TaskSlug:      tk.TaskSlug,
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: contentAt,
		State:         kernel.LinkStateActive,
		CreatedAt:     strings.TrimSpace(tk.CreatedAt),
		UpdatedAt:     strings.TrimSpace(tk.LastUpdatedAt),
	}
}

// latestSpawnedLinkForCard returns the newest stored spawned CardTaskLink for cardID (by UpdatedAt descending).
func latestSpawnedLinkForCard(tl kernel.TaskLinks, cardID string) (kernel.CardTaskLink, bool) {
	var best kernel.CardTaskLink
	found := false
	for _, ln := range tl.CardLinksForCard(cardID) {
		if ln.Relation != kernel.LinkRelationSpawned {
			continue
		}
		if !found || ln.UpdatedAt > best.UpdatedAt || (ln.UpdatedAt == best.UpdatedAt && ln.TaskSlug < best.TaskSlug) {
			best = ln
			found = true
		}
	}
	return best, found
}

// partitionCardTaskStates partitions view.Decide into Action Required (view.Decide), uncounted
// In Progress (view.InProgress), and 48h dormant ask Stale (view.Stale) strictly before Counts
// computation (RFC-0046 §4.1–§4.2).
//
// RT-5 purity: when deriveActions == false, card.ActiveTask* and card.TaskNotice* stay empty so
// zero-value ViewOptions callers (LoadCounts, BuildOpenCardIndex) never leak task slugs or states
// while still computing single-source Counts.A / Counts.N / Counts.InProgress / Counts.Stale.
func partitionCardTaskStates(
	view *View,
	tasks []kernel.ActiveTask,
	tl kernel.TaskLinks,
	pendingSet map[string]bool,
	forwardedTo map[string]string,
	deriveActions bool,
	now time.Time,
) {
	if view == nil || len(view.Decide) == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	keptDecide := make([]Card, 0, len(view.Decide))
	for i := range view.Decide {
		card := view.Decide[i]
		startedTask := FindActiveSpawnedTask(tasks, tl, card.ID, now)
		if startedTask != nil {
			ln := findSpawnedLinkForTask(tl, card, *startedTask)
			hasPending := card.Item != nil && HasPendingProposalRef(*card.Item, pendingSet, forwardedTo)

			hasNewContent := false
			corruptWatermark := false
			switch card.Kind {
			case "ask":
				if card.Item != nil {
					if wm := strings.TrimSpace(ln.CardContentAt); wm != "" {
						if _, ok := store.ParseRFC3339(wm); !ok {
							corruptWatermark = true
						} else {
							hasNewContent = outbox.HasInboundContentAfter(*card.Item, wm)
						}
					}
				}
			case "workspace":
				if sig := strings.TrimSpace(ln.CardStateSig); sig != "" && card.Workspace != nil {
					hasNewContent = ComputeWorkspaceNeedIDsSig(card.Workspace) != sig
				}
			}

			overdueCorroborated := card.Kind == "ask" && card.Item != nil && card.Item.DeadlineCorroborated && !card.Tainted && card.Overdue

			stalledNoReply := false
			if startedTask.TurnCount <= 1 {
				anchorTS := strings.TrimSpace(ln.CreatedAt)
				if anchorTS == "" {
					anchorTS = strings.TrimSpace(startedTask.CreatedAt)
				}
				if ts, ok := store.ParseRFC3339(anchorTS); ok && now.Sub(ts) >= inProgressStalledThreshold {
					stalledNoReply = true
				}
			}

			stampLiveTask := func(c *Card) {
				if !deriveActions {
					return
				}
				c.ActiveTaskSlug = startedTask.TaskSlug
				c.ActiveTaskLabel = FormatTaskDisplayName(*startedTask, 32)
				c.ActiveTaskConvID = startedTask.ConversationID
				c.ActiveTaskStatus = startedTask.EffectiveStatus(now)
				c.ActiveTaskTurns = startedTask.TurnCount
				c.ActiveTaskUpdated = startedTask.LastUpdatedAt
			}

			if !hasPending && !hasNewContent && !corruptWatermark && !overdueCorroborated && !stalledNoReply {
				card.InProgress = true
				stampLiveTask(&card)
				view.InProgress = append(view.InProgress, card)
				continue
			}

			stampLiveTask(&card)
			if deriveActions {
				switch {
				case hasNewContent:
					card.TaskNotice = TaskNoticeNewUpdate
				case overdueCorroborated:
					card.TaskNotice = TaskNoticeOverdueInTask
				case stalledNoReply:
					card.TaskNotice = TaskNoticeStalledNoReply
				}
			}
			keptDecide = append(keptDecide, card)
			continue
		}

		// No live spawned task: inspect the latest stored spawned link for archived/dormant states.
		if latest, ok := latestSpawnedLinkForCard(tl, card.ID); ok && latest.State == kernel.LinkStateSettled {
			switch latest.SettledBy {
			case "sidebar_archived_idle", "compact_dormant_idle":
				if deriveActions {
					card.TaskNotice = TaskNoticeArchivedNoReply
					card.TaskNoticeSlug = latest.TaskSlug
				}
				keptDecide = append(keptDecide, card)
				continue
			case "compact_dormant":
				// Strictly ask-only routing into view.Stale so POST /api/outbox/clear-stale never sees wait:/ws: IDs.
				if card.Kind == "ask" && card.Item != nil {
					entry := buildItemEntry(*card.Item, outbox.ClassifyResult{
						Disposition: outbox.DispAskStale,
						Reason:      "compact_dormant",
					}, now)
					if deriveActions && strings.TrimSpace(latest.TaskSlug) != "" {
						entry.TaskArchiveHint = "Linked task " + latest.TaskSlug + " archived after 48h idle"
					}
					view.Stale = append(view.Stale, entry)
					staleMeta := buildItemMeta(entry, "stale", nil)
					staleMeta.StartTaskRefs = card.StartTaskRefs
					view.MetaByID[card.ID] = staleMeta
					continue
				}
			}
		}

		keptDecide = append(keptDecide, card)
	}
	view.Decide = keptDecide
}

// cardTaskDigestSeed returns a compact digest key capturing RFC-0046 task-link display state
// so keyed DOM patching always re-renders when active status, turns, notice, or InProgress changes.
func cardTaskDigestSeed(card Card) string {
	var b strings.Builder
	if slug := strings.TrimSpace(card.ActiveTaskSlug); slug != "" {
		b.WriteString(slug)
		if lbl := strings.TrimSpace(card.ActiveTaskLabel); lbl != "" && lbl != slug {
			b.WriteByte('|')
			b.WriteString(lbl)
		}
		b.WriteByte('|')
		b.WriteString(card.ActiveTaskStatus)
		b.WriteByte('|')
		if card.ActiveTaskTurns > 0 {
			b.WriteString(itoaSmall(card.ActiveTaskTurns))
		}
	}
	if card.InProgress {
		b.WriteString("|inprog")
	}
	if card.TaskNotice != "" {
		b.WriteByte('|')
		b.WriteString(card.TaskNotice)
		if card.TaskNoticeSlug != "" {
			b.WriteByte(':')
			b.WriteString(card.TaskNoticeSlug)
		}
	}
	if ms := strings.TrimSpace(card.MatchSummary); ms != "" {
		b.WriteString("|match:")
		b.WriteString(strings.TrimSpace(card.MatchedSlug))
		b.WriteByte(':')
		b.WriteString(ms)
	}
	return b.String()
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// buildTaskLinkedCards constructs read-time TaskLinkedCards projections for Work tab task cards
// strictly when DeriveActions == true (RFC-0046 §4.3, RT-1/RT-5).
func buildTaskLinkedCards(
	view *View,
	tasks []kernel.ActiveTask,
	wsEntries []workspace.SurfaceEntry,
	allGoals []kernel.Goal,
	conns []connector.ResolvedConnector,
	pendingSet map[string]bool,
	forwardedTo map[string]string,
	tl kernel.TaskLinks,
) map[string][]TaskLinkedCard {
	if view == nil || len(tasks) == 0 {
		return nil
	}

	itemsByID := make(map[string]outbox.OutboxItem, len(view.AllItems))
	for _, it := range view.AllItems {
		itemsByID[it.ID] = it
	}
	wsByKey := make(map[string]workspace.SurfaceEntry, len(wsEntries))
	for _, ws := range wsEntries {
		wsByKey[ws.Key] = ws
	}
	type waitLookup struct {
		goalTitle string
		waiting   kernel.WaitingOn
	}
	waitByID := make(map[string]waitLookup)
	for _, g := range allGoals {
		for _, w := range g.WaitingOn {
			waitByID["wait:"+g.Slug+":"+w.ID] = waitLookup{goalTitle: g.Title, waiting: w}
		}
	}

	signJumpByDonor := make(map[string]string)
	for _, grp := range view.SignGroups {
		jumpID := grp.ID
		if !grp.IsMulti && len(grp.Rows) > 0 {
			jumpID = grp.Rows[0].ID
		}
		if grp.Donor != nil {
			signJumpByDonor[grp.Donor.Item.ID] = jumpID
		}
		for _, r := range grp.Rows {
			if r.Donor != nil {
				signJumpByDonor[r.Donor.Item.ID] = jumpID
			}
		}
	}
	decideByID := make(map[string]Card, len(view.Decide))
	for _, c := range view.Decide {
		decideByID[c.ID] = c
	}
	inProgByID := make(map[string]Card, len(view.InProgress))
	for _, c := range view.InProgress {
		inProgByID[c.ID] = c
	}

	out := make(map[string][]TaskLinkedCard)
	for _, tk := range tasks {
		if tk.EffectiveKind() != "task" || strings.TrimSpace(tk.TaskSlug) == "" {
			continue
		}
		slug := tk.TaskSlug
		links := make([]kernel.CardTaskLink, 0)
		seenCard := make(map[string]bool)
		for _, ln := range tl.CardLinksForTask(slug) {
			if ln.State == kernel.LinkStateUnlinked {
				continue
			}
			links = append(links, ln)
			seenCard[ln.CardID] = true
		}
		if srcID := strings.TrimSpace(tk.SourceCardID); srcID != "" && !seenCard[srcID] && !tl.IsCardTaskTombstoned(srcID, slug) {
			kind := "ask"
			if strings.HasPrefix(srcID, "wait:") {
				kind = "wait"
			} else if strings.HasPrefix(srcID, "ws:") {
				kind = "workspace"
			}
			links = append(links, kernel.CardTaskLink{
				CardID:    srcID,
				CardKind:  kind,
				TaskSlug:  slug,
				Relation:  kernel.LinkRelationSpawned,
				State:     kernel.LinkStateActive,
				CreatedAt: tk.CreatedAt,
				UpdatedAt: tk.LastUpdatedAt,
			})
		}
		if len(links) == 0 {
			continue
		}

		var rows []TaskLinkedCard
		for _, ln := range links {
			row := TaskLinkedCard{
				CardID:    ln.CardID,
				CardKind:  ln.CardKind,
				Relation:  ln.Relation,
				State:     ln.State,
				SettledBy: ln.SettledBy,
				UpdatedAt: ln.UpdatedAt,
			}
			if row.UpdatedAt == "" {
				row.UpdatedAt = ln.CreatedAt
			}
			switch ln.CardKind {
			case "wait":
				row.SourceTag = "goal · waiting"
				if wl, ok := waitByID[ln.CardID]; ok {
					cp := strings.TrimSpace(wl.waiting.Counterparty)
					sum := strings.TrimSpace(wl.waiting.Summary)
					if cp != "" && sum != "" {
						row.Title = "Waiting on " + cp + " — " + sum
					} else if cp != "" {
						row.Title = "Waiting on " + cp
					} else if wl.goalTitle != "" {
						row.Title = wl.goalTitle
					}
				}
				if row.Title == "" {
					row.Title = ln.CardID
				}
			case "workspace":
				row.SourceTag = "workspace"
				wsKey := strings.TrimPrefix(ln.CardID, "ws:")
				if ws, ok := wsByKey[wsKey]; ok {
					if strings.TrimSpace(ws.Name) != "" {
						row.Title = ws.Name
					} else {
						row.Title = ws.Key
					}
				} else {
					row.Title = wsKey
				}
			default: // "ask"
				it, ok := itemsByID[ln.CardID]
				if !ok {
					continue
				}
				row.Title = strings.TrimSpace(it.Title)
				if row.Title == "" {
					row.Title = it.ID
				}
				row.SourceTag = formatOutboxSourceTag(it)
				row.Tainted = it.Tainted
				row.HasBrief = outbox.HasBrief(it)
				rev := it.Revision
				if rev < 1 {
					rev = 1
				}
				row.ItemRev = rev
				if !HasPendingProposalRef(it, pendingSet, forwardedTo) && strings.TrimSpace(it.Connector) != "" && strings.TrimSpace(it.ThreadKey) != "" {
					if spec, okReply := ResolveReplyOfferForItemFromConnectors(conns, it); okReply {
						row.Replyable = true
						row.ReplyLabel = spec.Label
					}
				}
			}

			if jumpID, ok := signJumpByDonor[ln.CardID]; ok {
				row.StatusBadge = "ready_to_send"
				row.JumpCardID = jumpID
			} else if c, ok := decideByID[ln.CardID]; ok {
				if c.TaskNotice == TaskNoticeNewUpdate {
					row.StatusBadge = "new_update"
				} else {
					row.StatusBadge = "action_required"
				}
				row.JumpCardID = c.ID
			} else if c, ok := inProgByID[ln.CardID]; ok {
				row.StatusBadge = "in_progress"
				row.JumpCardID = c.ID
			} else if ln.Relation == kernel.LinkRelationRouted {
				row.StatusBadge = "routed"
			} else {
				row.StatusBadge = "handled"
			}
			rows = append(rows, row)
		}
		if len(rows) == 0 {
			continue
		}
		sort.SliceStable(rows, func(i, j int) bool {
			ai := rows[i].Relation == kernel.LinkRelationSpawned && rows[i].State == kernel.LinkStateActive
			aj := rows[j].Relation == kernel.LinkRelationSpawned && rows[j].State == kernel.LinkStateActive
			if ai != aj {
				return ai
			}
			if rows[i].UpdatedAt != rows[j].UpdatedAt {
				return rows[i].UpdatedAt > rows[j].UpdatedAt
			}
			return rows[i].CardID < rows[j].CardID
		})
		if len(rows) > maxTaskLinkedCardsPerTask {
			rows = rows[:maxTaskLinkedCardsPerTask]
		}
		out[slug] = rows
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func formatOutboxSourceTag(it outbox.OutboxItem) string {
	tag := strings.TrimSpace(it.Connector)
	if tag != "" && strings.TrimSpace(it.Account) != "" && !strings.EqualFold(it.Account, "default") {
		tag += " · " + strings.TrimSpace(it.Account)
	}
	if tag == "" {
		tag = strings.TrimSpace(it.SourceSkill)
	}
	if tag == "" {
		tag = "local"
	}
	return tag
}

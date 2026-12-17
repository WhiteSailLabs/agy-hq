package kernel

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
)

const (
	// DefaultAutoWrapUpFraction sends one soft wrap-up message at 80% of an [Auto] worker's max_runtime (RFC-0038 §4.7).
	DefaultAutoWrapUpFraction = 0.80
	// DefaultOrphanAutoCascadeAge archives orphaned terminal [Auto] cascades older than 2h (RFC-0038 §4.7).
	DefaultOrphanAutoCascadeAge = 2 * time.Hour
	autoWrapUpSentMetaKey       = "wrap_up_sent_at"
)

// WrapUpSendFunc delivers a soft wrap-up message to an active [Auto] worker conversation.
type WrapUpSendFunc func(convID, message string) error

func resolveAutoEventMaxRuntime(ev events.Event) time.Duration {
	if ev.Metadata != nil {
		if raw := strings.TrimSpace(ev.Metadata["max_runtime"]); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil && d > 0 {
				return d
			}
		}
	}
	return events.DefaultAutoMaxRuntime
}

// SweepAutoWorkerWrapUps sends at most one soft wrap-up message when an active background `[Auto]`
// worker (SessionID == "") hits 80% of its lease max_runtime (before hard reaping at 100%).
// Never touches Front Desk or interactive SessionID wakes.
func SweepAutoWorkerWrapUps(vaultDir string, now time.Time, dryRun bool, sendFn WrapUpSendFunc) ([]string, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	leased, err := events.List(vaultDir, string(events.StatusLeased), false, 0)
	if err != nil || len(leased) == 0 {
		return nil, err
	}
	fdCID := ""
	if fd, ok := GetFrontDesk(vaultDir); ok {
		fdCID = strings.TrimSpace(fd.ConversationID)
	}
	type convGroup struct {
		eventIDs   []string
		earliestAt time.Time
		maxRuntime time.Duration
		already    bool
	}
	groups := make(map[string]*convGroup)
	for _, ev := range leased {
		if strings.TrimSpace(ev.SessionID) != "" {
			continue
		}
		cid := strings.TrimSpace(ev.LeaseConvID)
		if cid == "" || (fdCID != "" && strings.EqualFold(cid, fdCID)) {
			continue
		}
		startRaw := strings.TrimSpace(ev.LeasedAt)
		if startRaw == "" {
			startRaw = strings.TrimSpace(ev.CreatedAt)
		}
		startTS, pErr := time.Parse(time.RFC3339, startRaw)
		if pErr != nil {
			continue
		}
		g := groups[cid]
		if g == nil {
			g = &convGroup{earliestAt: startTS, maxRuntime: resolveAutoEventMaxRuntime(ev)}
			groups[cid] = g
		}
		g.eventIDs = append(g.eventIDs, ev.ID)
		if startTS.Before(g.earliestAt) {
			g.earliestAt = startTS
		}
		if mr := resolveAutoEventMaxRuntime(ev); mr < g.maxRuntime {
			g.maxRuntime = mr
		}
		if ev.Metadata != nil && strings.TrimSpace(ev.Metadata[autoWrapUpSentMetaKey]) != "" {
			g.already = true
		}
	}

	cids := make([]string, 0, len(groups))
	for cid := range groups {
		cids = append(cids, cid)
	}
	sort.Strings(cids)

	nowStr := now.UTC().Format(time.RFC3339)
	var warned []string
	for _, cid := range cids {
		g := groups[cid]
		if g.already || g.maxRuntime <= 0 {
			continue
		}
		elapsed := now.Sub(g.earliestAt)
		threshold := time.Duration(float64(g.maxRuntime) * DefaultAutoWrapUpFraction)
		if elapsed < threshold || elapsed >= g.maxRuntime {
			continue
		}
		remaining := (g.maxRuntime - elapsed).Round(time.Minute)
		if remaining < time.Minute {
			remaining = time.Minute
		}
		msg := fmt.Sprintf("[HQ Soft Wrap-Up] You have used >=80%% of your %s runtime lease (~%s remaining). "+
			"Finish or checkpoint your current work, acknowledge processed items, or emit a concise outbox brief now so progress is preserved before lease expiry.",
			g.maxRuntime, remaining)
		if !dryRun {
			var sErr error
			if sendFn != nil {
				sErr = sendFn(cid, msg)
			} else {
				_, sErr = DeliverMessageToSession(vaultDir, cid, "[HQ Soft Wrap-Up]", msg, false)
			}
			if sErr != nil {
				continue
			}
			_ = events.RecordEventMetadata(vaultDir, g.eventIDs, map[string]string{autoWrapUpSentMetaKey: nowStr}, now)
		}
		warned = append(warned, cid)
	}
	return warned, nil
}

// SweepOrphanAutoCascades archives orphaned `[Auto]` cascades older than minAge (default 2h) whose
// bound events are all terminal and which have no pending resumable approval.
// Never touches Front Desk, pinned tasks, or interactive (non-auto) threads (RFC-0038 §4.7).
func SweepOrphanAutoCascades(vaultDir string, minAge time.Duration, now time.Time, dryRun bool) ([]string, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return nil, nil
	}
	if minAge <= 0 {
		minAge = DefaultOrphanAutoCascadeAge
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tasks, err := ListTasks(vaultDir)
	if err != nil || len(tasks) == 0 {
		return nil, err
	}
	fdCID := ""
	if fd, ok := GetFrontDesk(vaultDir); ok {
		fdCID = strings.TrimSpace(fd.ConversationID)
	}
	nowISO := now.UTC().Format(time.RFC3339)
	var archived []string
	for _, t := range tasks {
		if t.EffectiveKind() != "auto" || t.Pinned || t.SidebarArchived {
			continue
		}
		convID := strings.TrimSpace(t.ConversationID)
		if convID == "" || (fdCID != "" && strings.EqualFold(convID, fdCID)) {
			continue
		}
		if HasQueuedSidebarArchive(vaultDir, convID) || hasPendingResumableApprovalForConv(vaultDir, convID) {
			continue
		}
		refTS := t.UpdatedTime()
		if refTS.IsZero() && strings.TrimSpace(t.CreatedAt) != "" {
			refTS, _ = time.Parse(time.RFC3339, strings.TrimSpace(t.CreatedAt))
		}
		if refTS.IsZero() || now.Sub(refTS) < minAge {
			continue
		}
		if finished, _ := events.AreEventIDsFinishedOrAcked(vaultDir, t.EventIDs, convID, 0, now); !finished {
			continue
		}
		if !dryRun {
			if strings.ToLower(strings.TrimSpace(t.Status)) != "archived" {
				tCopy := t
				tCopy.Status = "archived"
				if tCopy.CompletedAt == "" {
					tCopy.CompletedAt = nowISO
				}
				if tCopy.ArchivedAt == "" {
					tCopy.ArchivedAt = nowISO
				}
				tCopy.LastUpdatedAt = nowISO
				if strings.TrimSpace(tCopy.LastSummary) == "" {
					tCopy.LastSummary = "Archived by orphan [Auto] cascade GC (>2h terminal)."
				}
				_ = RegisterTask(vaultDir, tCopy)
			}
			_ = EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{
				ConversationID:  convID,
				TaskSlug:        t.TaskSlug,
				DesiredArchived: true,
				NextRetryAt:     now.Add(3 * time.Second).UTC().Format(time.RFC3339),
				LastError:       "orphan_auto_gc_2h",
			}, now)
		}
		archived = append(archived, convID)
	}
	return archived, nil
}

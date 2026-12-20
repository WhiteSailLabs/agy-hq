package kernel

import (
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
)

const (
	// DefaultAutoAckGracePeriod gives an active `[Auto]` worker that just ran `hq watch ack`
	// time to finish its turn normally via `HandleStop` before daemon reconciliation archives it.
	DefaultAutoAckGracePeriod   = 2 * time.Minute
	DefaultAutoSpawnGracePeriod = 5 * time.Second
)

// ReconcileAutoOptions configures optional Language Server probing during auto-task reconciliation.
type ReconcileAutoOptions struct {
	IncludeLSProbe bool
}

func isAutoTaskReadyToArchive(vaultDir string, t ActiveTask, ackGrace time.Duration, now time.Time) (ready bool, ackedToComplete []string) {
	if now.IsZero() {
		now = time.Now()
	}
	if t.EffectiveKind() != "auto" || strings.ToLower(strings.TrimSpace(t.Status)) != "active" {
		return false, nil
	}
	convID := strings.TrimSpace(t.ConversationID)
	updated := t.UpdatedTime()
	age := time.Duration(0)
	if !updated.IsZero() && now.After(updated) {
		age = now.Sub(updated)
	}
	if convID == "" && age < DefaultAutoSpawnGracePeriod {
		return false, nil
	}
	if len(t.EventIDs) == 0 {
		minAge := ackGrace
		if convID == "" || minAge < events.DefaultLeaseTTL {
			minAge = events.DefaultLeaseTTL
		}
		if age < minAge {
			return false, nil
		}
	}
	return events.AreEventIDsFinishedOrAcked(vaultDir, t.EventIDs, convID, ackGrace, now)
}

// ReconcileAutoTasks transitions stuck `active` `kind == "auto"` tasks to `archived` (or `completed` when pinned)
// and enqueues sidebar archive sync when their bound EventIDs have completed/expired/acked without a `Stop` hook firing,
// or when the Language Server reports an immediate 2-step CORTEX_STEP_TYPE_ERROR_MESSAGE executor failure.
func ReconcileAutoTasks(vaultDir string, now time.Time, dryRun bool) ([]string, error) {
	return ReconcileAutoTasksWithOptions(vaultDir, now, dryRun, ReconcileAutoOptions{IncludeLSProbe: true})
}

// ReconcileAutoTasksWithOptions reconciles stuck `active` `kind == "auto"` tasks.
// When opts.IncludeLSProbe is false, it runs strictly against local disk state with zero LS discovery or RPCs.
func ReconcileAutoTasksWithOptions(vaultDir string, now time.Time, dryRun bool, opts ReconcileAutoOptions) ([]string, error) {
	if now.IsZero() {
		now = time.Now()
	}
	tasks, err := ListTasks(vaultDir)
	if err != nil || len(tasks) == 0 {
		return nil, err
	}
	hasActiveAuto := false
	for _, t := range tasks {
		if t.EffectiveKind() == "auto" && strings.ToLower(strings.TrimSpace(t.Status)) == "active" {
			hasActiveAuto = true
			break
		}
	}
	if !hasActiveAuto {
		return nil, nil
	}
	var creds lsCredentials
	var hasLS bool
	lsChecked := false
	nowISO := now.UTC().Format(time.RFC3339)
	var reconciled []string
	for _, t := range tasks {
		ready, ackedIDs := isAutoTaskReadyToArchive(vaultDir, t, DefaultAutoAckGracePeriod, now)
		step1ErrMsg := ""
		sidebarErrReason := "auto_reconciled"
		if !ready && opts.IncludeLSProbe && t.EffectiveKind() == "auto" && strings.ToLower(strings.TrimSpace(t.Status)) == "active" {
			if convID := strings.TrimSpace(t.ConversationID); convID != "" {
				if !lsChecked {
					creds, hasLS = discoverLSCredentials(vaultDir)
					lsChecked = true
				}
				if hasLS {
					if traj, supported, tErr := inspectCascadeTrajectory(creds.BaseURL, creds.CSRFToken, convID, 2*time.Second); supported && tErr == nil {
						if errMsg, failed := isImmediateStep1ExecutorError(traj); failed {
							ready = true
							step1ErrMsg = errMsg
							sidebarErrReason = "auto_step1_error"
						}
					}
				}
			}
		}
		if !ready {
			continue
		}
		newStatus := "archived"
		if t.Pinned {
			newStatus = "completed"
		}
		if !dryRun {
			if step1ErrMsg != "" {
				if leasedEvs, lErr := events.ListLeasedByConversation(vaultDir, strings.TrimSpace(t.ConversationID)); lErr == nil && len(leasedEvs) > 0 {
					leasedIDs := make([]string, 0, len(leasedEvs))
					hasWatcher := false
					hasSleepConsolidate := false
					for _, ev := range leasedEvs {
						leasedIDs = append(leasedIDs, ev.ID)
						if isWatcherOrTriageEvent(ev) {
							hasWatcher = true
						}
						if isSleepConsolidateEvent(ev) {
							hasSleepConsolidate = true
						}
					}
					newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, leasedIDs, step1ErrMsg, isQuotaDeferralMessage(step1ErrMsg), now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					if hasWatcher {
						metrics.Count(vaultDir, "proactive.funnel.worker_error", 1, metrics.Attr("source", "reconcile_step1"))
					}
					if hasSleepConsolidate {
						RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "step1 error: "+step1ErrMsg, now)
					}
				}
			} else if len(ackedIDs) > 0 {
				if completedEvs, cErr := events.CompleteIDs(vaultDir, ackedIDs, now); cErr == nil && len(completedEvs) > 0 {
					for _, ev := range completedEvs {
						if isWatcherOrTriageEvent(ev) {
							metrics.Count(vaultDir, "proactive.funnel.worker_ok", 1, metrics.Attr("source", "reconcile_acked"))
							break
						}
					}
				}
			}
			completedAt := t.CompletedAt
			if completedAt == "" {
				completedAt = nowISO
			}
			archivedAt := t.ArchivedAt
			if newStatus == "archived" && archivedAt == "" {
				archivedAt = nowISO
			}
			summary := t.LastSummary
			if step1ErrMsg != "" {
				summary = "Executor error at step 1: " + step1ErrMsg
			} else if strings.TrimSpace(summary) == "" {
				summary = "Auto task reconciled after event completion."
			}
			_ = RegisterTask(vaultDir, ActiveTask{
				TaskSlug:                  t.TaskSlug,
				Title:                     t.Title,
				Kind:                      "auto",
				Scope:                     t.EffectiveScope(),
				ParentConversationID:      t.ParentConversationID,
				Tier:                      t.Tier,
				Model:                     t.Model,
				WorktreeDir:               t.WorktreeDir,
				WorktreeDirs:              t.WorktreeDirs,
				RepoRoot:                  t.RepoRoot,
				ConversationID:            t.ConversationID,
				SupersededConversationIDs: t.SupersededConversationIDs,
				EventIDs:                  t.EventIDs,
				Status:                    newStatus,
				TurnCount:                 t.TurnCount,
				Pinned:                    t.Pinned,
				CreatedAt:                 t.CreatedAt,
				LastUpdatedAt:             nowISO,
				CompletedAt:               completedAt,
				ArchivedAt:                archivedAt,
				SidebarArchived:           t.SidebarArchived,
				SidebarSyncedAt:           t.SidebarSyncedAt,
				LastSummary:               summary,
			})
			if newStatus == "archived" && !t.Pinned && !t.SidebarArchived && strings.TrimSpace(t.ConversationID) != "" &&
				!HasQueuedSidebarArchive(vaultDir, t.ConversationID) {
				_ = EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{
					ConversationID:  t.ConversationID,
					TaskSlug:        t.TaskSlug,
					DesiredArchived: true,
					NextRetryAt:     now.Add(3 * time.Second).UTC().Format(time.RFC3339),
					LastError:       sidebarErrReason,
				}, now)
			}
		}
		reconciled = append(reconciled, t.TaskSlug)
	}
	return reconciled, nil
}

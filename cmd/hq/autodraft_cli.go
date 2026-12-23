package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/offer"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

// maybeEnqueueAutoDraft implements RFC-0045 §3.3's 9-gate Ring-0 automatic isolated single-thread
// `draft:` fan-out, closing RFC-0041 D1=1A starvation on multi-thread triage batches.
//
// Invariants:
//   - Called strictly AFTER outbox.AddWithOptions (RankOutbox) and watcher.AckWithOptions
//     (RankEvents/RankWatcher) have released all locks (zero nested locks).
//   - Strictly S-8 silent: NEVER writes proposals, task slugs, interventions, or quota details
//     to stdout/stderr/--json back to a tainted caller; records funnel counters on disk only.
//   - Zero prose passthrough (D1=1A): never injects item.Title, item.PrepSummary, item.InShort,
//     or item.Summary into the isolated single-thread drafter prompt.
func maybeEnqueueAutoDraft(vaultDir string, item outbox.OutboxItem, cooledDown bool, isCrossThreadAppend bool, now time.Time) bool {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(item.ID) == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Gate 1: Config enabled.
	cfg := proactive.LoadConfig(vaultDir)
	if !cfg.WorkAheadEnabled || !cfg.AutoDraftEnabled || cfg.MaxDailyAutoDraftSpawns <= 0 {
		return false
	}

	// Gate 2: Not cooled down and never triggered by cross-thread --target-card append.
	if cooledDown || isCrossThreadAppend {
		return false
	}

	// Gate 3: Post-guardrail returned Tier must be active open interrupt (non-closed, non-snoozed).
	if !strings.EqualFold(strings.TrimSpace(item.Tier), outbox.TierInterrupt) {
		return false
	}
	if outbox.IsClosedStatus(item.Status) || strings.EqualFold(strings.TrimSpace(item.Status), outbox.StatusSnoozed) || strings.EqualFold(strings.TrimSpace(item.Status), "stale") {
		return false
	}

	// Gate 4: Explicit closed enum ActionKind == "reply" (zero prose passthrough).
	if strings.ToLower(strings.TrimSpace(item.ActionKind)) != outbox.ActionKindReply {
		return false
	}

	// Gate 5: Replyable non-noreply connector target.
	conn := strings.TrimSpace(item.Connector)
	tk := strings.TrimSpace(item.ThreadKey)
	if conn == "" || tk == "" {
		return false
	}
	conns, cErr := connector.ListConnectors(vaultDir)
	if cErr != nil {
		return false
	}
	offerSpec, replyable := needsme.ResolveReplyOfferForItemFromConnectors(conns, item)
	if !replyable {
		return false
	}
	acct := watcher.ResolveDefaultAccount(vaultDir, conn, item.Account)

	// Gate 6: No conflicting live pending proposal, live started task, or LikelyHandledHint.
	if item.LikelyHandledHint {
		return false
	}
	if hasLive, pErr := outbox.HasLivePendingProposal(vaultDir, item, now); pErr != nil || hasLive {
		return false
	}
	if tasks, tErr := kernel.ListTasks(vaultDir); tErr == nil {
		tl, _ := kernel.LoadTaskLinks(vaultDir)
		if needsme.FindActiveSpawnedTask(tasks, tl, item.ID, now) != nil {
			return false
		}
	}

	// Gate 7: Per-revision & decided-head idempotency (lock-free staged head pre-check).
	scopeKey := "draft:" + item.ID
	activeAutoDrafts := 0
	if activeEvs, lErr := events.List(vaultDir, "", false, 0); lErr == nil {
		for _, ev := range activeEvs {
			if ev.Status != events.StatusPending && ev.Status != events.StatusLeased {
				continue
			}
			if ev.ScopeKey == scopeKey {
				return false
			}
			if events.IsAutoDraftEvent(ev) {
				activeAutoDrafts++
			}
		}
	}
	if _, sqt, okStaged := watcher.LoadStagedThread(vaultDir, conn, acct, tk, now); okStaged && strings.TrimSpace(sqt.HeadItemID) != "" {
		if _, decided, dErr := offer.HasDecidedHeadForThread(vaultDir, conn, acct, tk, sqt.HeadItemID); dErr == nil && decided {
			metrics.Count(vaultDir, "proactive.funnel.auto_draft_skipped_decided_head", 1)
			return false
		}
	}

	// Gate 8: Dedicated auto-draft quota & passive headroom reserve (never starve triage or trip CircuitOpen).
	q := kernel.LoadQuota(vaultDir)
	if q.CircuitOpen {
		metrics.Count(vaultDir, "proactive.funnel.auto_draft_quota_skipped", 1)
		return false
	}
	if q.AutoDraftSpawnsToday+activeAutoDrafts >= cfg.MaxDailyAutoDraftSpawns {
		metrics.Count(vaultDir, "proactive.funnel.auto_draft_quota_skipped", 1)
		return false
	}
	if q.MaxDailySpawns > 0 {
		passiveLimit := q.MaxDailySpawns - proactive.AutoDraftPassiveReserve
		if passiveLimit < 0 {
			passiveLimit = 0
		}
		if q.EffectiveAutoSpawns() >= passiveLimit {
			metrics.Count(vaultDir, "proactive.funnel.auto_draft_quota_skipped", 1)
			return false
		}
	}

	// Gate 9: Account strict_quarantine v2 grant fidelity.
	strictQuarantine := connector.IsAccountStrictQuarantine(conns, conn, acct)
	authzProfile := taint.ProfileBackgroundReadOnly
	if strictQuarantine {
		authzProfile = taint.ProfileQuarantinedReader
	}

	curRev := item.Revision
	if curRev < 1 {
		curRev = 1
	}

	var prompt strings.Builder
	fmt.Fprintf(&prompt, "Proactively draft a reply for item `%s` using offer action `%s`.\n", item.ID, offerSpec.Action)
	fmt.Fprintf(&prompt, "1. Run `hq watch read --outbox-id=%s` to inspect strictly this single thread.\n", item.ID)
	if strictQuarantine {
		prompt.WriteString("2. Optionally check relevant contact context via `hq memory lookup <query>`.\n")
	} else {
		prompt.WriteString("2. Optionally check relevant owner memory/rules (`hq memory search`, `read_file`) and, if this single thread cites a linked issue, PR, CL, or doc covered by an installed verb (`hq research --list`), run bounded `hq research <verb-id> -- <args>` to verify current status before drafting.\n")
	}
	stageCmd := fmt.Sprintf("hq offer stage --connector=%s --account=%s --action=%s --thread=%s", conn, acct, offerSpec.Action, tk)
	emailHint := ""
	if connector.OfferRequiresEmailTo(conns, conn, offerSpec.Action) {
		stageCmd += " --to=\"<recipient-email>\""
		emailHint = " For email replies, pass `--to` with an authenticated human participant from the thread (never stage an email reply to a `noreply`/`no-bounce` sender — exit cleanly without staging instead)."
	}
	fmt.Fprintf(&prompt, "3. If there is a clear, unambiguous reply to send, stage exactly one offer via `%s --summary=\"...\" --body=\"...\"`.%s\n", stageCmd, emailHint)
	prompt.WriteString("4. Do NOT call `hq watch ack`, `hq outbox add`, or `hq outbox settle` — Ring-0 links and acks automatically. If the thread has genuine policy/priority ambiguity requiring an owner decision before replying, or is already handled, exit cleanly without staging an offer.")

	ev := events.Event{
		Source:               "connector:" + conn,
		ScopeKey:             scopeKey,
		DedupKey:             fmt.Sprintf("autodraft:%s:r%d", item.ID, curRev),
		DedupIncludesDropped: true,
		Skill:                "inbox-triage",
		Title:                fmt.Sprintf("Auto-%s %s", strings.ToLower(offerSpec.Label), item.ID),
		Prompt:               prompt.String(),
		TaintOnSpawn:         true,
		MaxAttempts:          1,
		Metadata: map[string]string{
			"authz_profile":        authzProfile,
			"connector":            conn,
			"account":              acct,
			"thread_key":           tk,
			"max_runtime":          "10m",
			"lease_ttl":            "5m",
			"require_ls":           "1",
			"requires_ack":         "1",
			"auto_draft":           "1",
			"trigger":              "event:autodraft:" + item.ID,
			"draft_target_card_id": item.ID,
			"draft_offer_action":   offerSpec.Action,
		},
	}

	_, deduped, err := events.Enqueue(vaultDir, ev, now)
	if err != nil || deduped {
		return false
	}
	metrics.Count(vaultDir, "proactive.funnel.auto_draft_enqueued", 1)
	return true
}

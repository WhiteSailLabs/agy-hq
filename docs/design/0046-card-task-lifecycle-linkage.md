# RFC-0046: Bidirectional Card–Task Lifecycle Linkage, Unified `CardTaskLink` & Reverse Sidebar Archive Sync

- **Status:** Implemented (PR 1–3 + CUJ-74 Shipped)
- **Date:** `2026-12-22`
- **Baseline:** `agy-hq` `main` @ `2ddd002` · Pure Go stdlib (`0` external deps)
- **Research Basis:** [Research Audit 38](../research/38_card_task_lifecycle_linkage_audit.md)
- **Amends / Completes:** [RFC-0016](./0016-sidebar-conversation-archive-sync.md), [RFC-0039](./0039-needs-me-redesign.md), [RFC-0040](./0040-needs-me-dynamic-actions-and-routing.md), [RFC-0042](./0042-needs-me-card-actions-and-task-launch.md), [RFC-0043](./0043-mobile-console-access.md), [RFC-0045](./0045-needs-me-work-ahead-and-unified-action-queue.md)

---

## 1. Executive Summary & Approved Product Decisions

RFC-0042 and RFC-0045 made launching a dedicated task from a `Needs Me` card a 1-click gesture (`Start: Investigate <ref>`), and RFC-0040 added `Route to task`, but live dogfooding exposed a broken end-to-end lifecycle loop:

1. **Double-booking (`RFC-0042 D1`):** Clicking `Start: Investigate PROJ-123` spawns an `active` task in `Work` (`ActiveTask.SourceCardID = card.ID`), yet keeps the source card inside **`Action Required` (`Counts.N`)** — nagging the owner for work they are actively doing.
2. **Inverted completion bug (`internal/needsme/start_task.go:295-320`):** `FindLiveTaskBySourceCard` only matches `active` or `idle` tasks, and neither `kernel.CompleteTask` (`internal/kernel/kernel.go:870`) nor `kernel.ArchiveTaskWithOptions` (`kernel.go:963`) updates `outbox/items.jsonl`. Completing or archiving a spawned task causes its `In task: <slug>` chip to disappear and the card to **silently revert back to `Start: Investigate PROJ-123`**.
3. **One-way `Done` stranding (`internal/webui/prepared_http.go:242-289`):** Clicking `Done` on a `Needs Me` card never inspects `tasks.json`, stranding the finished 1:1 task `active` in `Work` for 6h (`idle`) + 48h (`CompactTasks`), or indefinitely if pinned/dirty.
4. **One-way Sidebar Sync (`internal/kernel/sidebar_sync.go`):** Users finish 3-turn interactive chats by archiving the thread in Antigravity's sidebar — almost never by typing `hq complete`. Today `SyncSidebar` only pushes `Vault → Antigravity` and never reads `Annotations.Archived` back into the Vault.
5. **Tier-0 corroboration & `Work` blindness:** External resolution (`watcher.AutoSettleCorroboratedCards`, `outbox.ReconcileSettledProposals`, cleared `workspaces.json`, replied `goals.json`) settles the card and stops without completing clean 1:1 spawned tasks; meanwhile `Work` (`internal/webui/assets/console.html:705-745, 4961-4996`) renders only `Filed LATER updates` and is completely blind to `SourceCardID` and routed `Needs Me` cards.

### Locked Product Decisions

| # | Decision | Locked Contract |
|---|---|---|
| **1A** | **`t=0` Home for `Start task` Cards** | Move 1:1 `Start task` cards immediately out of `Action Required` (`Counts.N--`) into an uncounted **`In Progress (k)`** drawer in `Needs Me` (collapsed when `N > 0` and on Mobile; auto-expanded when `N == 0 && k <= 3` on Desktop) **plus** bidirectional task-side visibility in `Work` (`From Needs Me` on 1:1, unified `Linked items (N)` on N:1). `Route to task` stays `routed_to_task` at `t=0` and attaches a durable breadcrumb in `Work`. |
| **2A-Smart** | **Reverse Sidebar Archive Sync** | Positive-only LS detection (`hasSum && sum.Annotations.Archived == true` + safety guards; zero sidebar-delete inference, zero worktree deletion). If `TurnCount >= 2` on a 1:1 `ask` card (no inbound content after `CardContentAt`, no live `SIGN` draft, no in-flight job, no sibling task) → mark task `completed` (`SidebarArchived: true`) and settle the linked card via `outbox.CloseIfFresh` (`AutoClosedReason = "sidebar_archived:<slug>"`, undoable). If `TurnCount <= 1` (abandoned kickoff) or `wait:`/`ws:` → mark task `archived` (or `completed` if dirty) locally and re-promote card to `Action Required` (`Task archived (no reply) · Done?`). Passive 48h `CompactTasks` **never** auto-closes cards. |
| **3A** | **Manual `Done` (Card → Task)** | Guarded 1-click paired cascade on 1:1 `spawned` cards: auto-completes clean, unpinned, idle 1:1 tasks (`Status = "completed"`, preserving 24h `CompactTasks` grace) with **`[Undo]`** restoring both card and task + `⋯ → Done (keep task open)`. Dirty, pinned, busy, or N:1 tasks remain open with an honest toast. |
| **Path 3** | **Tier-0 / `SIGN` Approval Back-Propagation** | Idempotent 60s daemon reconciler (`kernel.ReconcileCardTaskLinks`) transitions clean, unpinned, idle 1:1 `spawned` tasks to `Status = "completed"` when their source card closes externally or via `READY TO SEND` approval — retaining the existing 24h `CompactTasks` sidebar grace period so the chat remains visible for reference before archiving. |

### Ring-0 Non-Negotiable Constraints

- **Zero LLM auto-closing & zero `RT-1` leakage:** Do **not** inject `sourceCardId` or card prose into untainted `SessionStart` (`ProfileInteractiveTask` can read `items.jsonl` / `briefs/*.md` without triggering `taint.Mark`), do **not** add `Stop`-hook LLM completion heuristics, and store **zero** card prose in `task_links.json`.
- **Zero `RT-9` / `MC-5` bypass:** Completing, archiving, or sidebar-archiving a task **never** approves, rejects, discards, hides, or orphans a live pending `READY TO SEND` (`SIGN`) proposal (`prop-*`).
- **Zero nested locks & zero new lock ranks:** Reuse existing `task_links.json` (`RankTasks = 75`, already in `H5-C` and `fp[18]`). All cross-store cascades (`RankTasks = 75` ↔ `RankOutbox = 60`) execute strictly sequentially.
- **Zero `H5-F` / `H5-G` regressions:** New code lives in dedicated files (`internal/kernel/task_card_lifecycle.go`, `internal/kernel/sidebar_reconcile.go`, `internal/needsme/card_task_links.go`) keeping all 5 monoliths within LOC ceilings and keeping `internal/needsme` a strict leaf package.

---

## 2. Prerequisites (PR 0 — Mandatory Live Security & Correctness Fixes)

Three pre-existing live codebase gaps discovered during audit directly amplify under tighter Card–Task linkage and **must** land before any cascade logic is enabled:

### 2.1 Live P0 — Tainted `thread_cooldown` Silent Drop After `StatusActedHandled` (`internal/outbox/outbox.go:949, 1026-1052, 2030`)

- **Defect:** `AddWithOptions` calls `evaluateDeliveryInternal(existing, cfg, now, item, opts.ReArmOnUpdate && !item.Tainted)` (`outbox.go:2030`), so `skipClosedCooldown` is **always `false` for tainted items**. When a tainted card closes as `StatusActedHandled` (via `Route to task`, `Done`, or our new task-completion cascade), `canUpdateExistingItem` (`outbox.go:1607`) skips it because `isClosedOutboxStatus(prev.Status)` is `true`, and lines `1041-1050` match `prev` on `(Connector, Account, ThreadKey)` within `CooldownPerTopic` (`4h`), silently downgrading a brand-new urgent inbound reply to `TierSilentLedger` (`DowngradedBy = "thread_cooldown"`).
- **Fix:** Inside `evaluateDeliveryInternal` (`outbox.go:1026-1052`), skip `prev` for `thread_cooldown` when ALL of:
  1. `prev.Status == StatusActedHandled` (never exempt `StatusDismissed`, `StatusExpired`, or muted items — preserving suppression of dismissed/noisy threads),
  2. Incoming `item.SourceEventAt` parses cleanly and is **strictly after** `prev.ActedAt` (parsed RFC3339; fallback `prev.UpdatedAt`), AND
  3. Incoming `item.ProcessedItemIDs` is non-empty and **disjoint** from `prev.ProcessedItemIDs` (guaranteeing a genuinely new message, never a replayed duplicate event).

### 2.2 Live P1 — `hq complete` Missing Caller-Trust Guards (`cmd/hq/tasks_cli.go:344-360`, `internal/hooks/pre_tool.go:821-836`)

- **Defect:** Unlike `runArchiveCLI` (`tasks_cli.go:362-367`, which calls `denyIfCallerTainted` and `workspaceCallerBlockedAsAuto`) and `hq outbox resolve` (`cmd/hq/proactive_cli.go:645`, `denyIfCallerRestricted`), `runCompleteCLI` has **zero caller-trust checks**, and `PreToolUse` (`internal/hooks/pre_tool.go:821-836`) does not block `hq complete` for `[Auto]` or subagent callers. Wiring Task→Card closure into `CompleteTask` without guarding callers would allow an `[Auto]` worker, subagent, or tainted session to bypass Tier-0 corroboration and close owner `Needs Me` cards.
- **Fix:**
  1. In `cmd/hq/tasks_cli.go:runCompleteCLI`: enforce `denyIfCallerTainted(vaultDir, "complete")` AND block `[Auto]` / subagent callers via `denyIfCallerRestricted(vaultDir, "complete")` (matching `hq outbox resolve`), allowing only untainted interactive human/terminal sessions.
  2. In `internal/hooks/pre_tool.go:821-836`: add `hqVerb == "complete"` (plus regex fallback `reHQCompleteCmd` in the non-strict shell branch) denying `ctx.isSubagent() || isUnattended || isTaintedForTamper`.

### 2.3 Live P1 (`MC-7`) — `SanitizeStateForMobile` Missing `Tasks`, `Decide` & `FiledUpdates` Scrub (`internal/webui/mobile_sanitize.go:27-250`)

- **Defect:** `SanitizeStateForMobile` currently leaves `st.Tasks` uncloned/unscrubbed (exposing raw `$HOME`/`<vault>` paths in `WorktreeDir`, `WorktreeDirs`, `RepoRoot`, `Workspaces[].{Root,WorkDir}`, plus unredacted `LastSummary` under `strict_redacted` even while `TodayTurns` is nilled at `:245`), only shallow-copies `NeedsMeView.Decide` (`:175-177`), and leaves `NeedsMe.FiledUpdates` untouched (`:180-217`).
- **Fix:** Extend `SanitizeStateForMobile` to:
  1. Deep-copy `in.Tasks`: relativize `WorktreeDir`, `WorktreeDirs`, `RepoRoot`, and `Workspaces[].{Root,WorkDir}`; `scrubPathText` on `Title` and `LastSummary`; **blank `LastSummary` when `strictRedacted == true`**.
  2. Deep-copy `in.NeedsMeView.Decide` **and** `in.NeedsMeView.InProgress`: `scrubPathText` on `Title`, `Body`, `Recommendation`, `WhyNow`, `LatestUpdate.Summary`, `Workspace.{Root,WorkDir}`, and any projected task summary (blanking task summary under `strictRedacted`).
  3. Deep-copy `in.NeedsMe.FiledUpdates` **and** new `in.NeedsMe.TaskLinkedCards`: `scrubPathText` on `Title`/`Summary`, never serialize `BriefRelPath` or host paths, and omit card body/summary snippets for `RiskFlags` donors or when `strictRedacted == true`.

---

## 3. Data Model: Minimal Zero-Prose `CardTaskLink` in `task_links.json`

### 3.1 Schema (`internal/kernel/task_links.go`)

Extend `<vault>/memory/task_links.json` (`SchemaVersion: 1 → 2`, strictly additive and backward-compatible) under existing `store.RankTasks = 75`:

```go
const (
    taskLinksSchemaVersion = 2
    maxCardTaskLinks       = 500

    LinkRelationSpawned = "spawned" // 1:1 dedicated task created by Start task
    LinkRelationRouted  = "routed"  // N:1 existing task receiving Route to task

    LinkStateActive   = "active"   // Live linkage governing In Progress & cascades
    LinkStateSettled  = "settled"  // Terminal historical breadcrumb (shown in Work)
    LinkStateUnlinked = "unlinked" // Owner-severed link (tombstones legacy SourceCardID fallback)
)

// CardTaskLink records one durable, zero-prose relationship between a Needs Me card and a Layer-1 task.
// Strictly omits card Title, Summary, PrepSummary, Evidence, and route notes (RT-1 / MC-7).
type CardTaskLink struct {
    CardID        string `json:"cardId"`                  // outbox ID | "wait:<goal>:<id>" | "ws:<key>"
    CardKind      string `json:"cardKind"`                // "ask" | "wait" | "workspace"
    TaskSlug      string `json:"taskSlug"`                // owning Layer-1 ActiveTask.TaskSlug
    Relation      string `json:"relation"`                // "spawned" | "routed"
    CardContentAt string `json:"cardContentAt,omitempty"` // RFC3339 outbox.InboundContentAt(it) watermark at spawn/last sync (immune to LinkDraftOffer/Snooze/Undo/prep Revision bumps)
    CardStateSig  string `json:"cardStateSig,omitempty"`  // 12-hex SHA-256 of sorted NeedsOwner IDs for ws: cards
    State         string `json:"state"`                   // "active" | "settled" | "unlinked"
    CreatedAt     string `json:"createdAt"`               // RFC3339 UTC
    UpdatedAt     string `json:"updatedAt"`               // RFC3339 UTC
    SettledBy     string `json:"settledBy,omitempty"`     // task_completed | task_archived | sidebar_archived | sidebar_archived_idle | card_resolved | tier0_corroborated | compact_dormant | compact_dormant_idle | routed_to_task | unlinked
}
```

Add `Links []CardTaskLink `json:"links,omitempty"`` onto `TaskLinks` (`task_links.go:69-77`), and add an optional `Kind string `json:"kind,omitempty"`` tag onto `outbox.ItemUpdate` (`internal/outbox/outbox.go:82-89`) tagging Deep Research `prepFieldsOnly` updates (`outbox.go:1861`) with `Kind: "prep"` and snooze auto-wakes (`internal/outbox/wake.go:156`) with `Kind: "wake"`.

**Why `CardContentAt` instead of `Revision`:** `outbox.LinkDraftOffer` (`internal/outbox/reconcile.go:156-160`), `outbox.SnoozeWithPredicate` (`internal/outbox/decisions.go:254-258`), and `outbox.UndoResolve` (`internal/outbox/decisions.go:297-301`) all increment `it.Revision++` with **zero** inbound reply. Keying freshness on `it.Revision` would permanently trap an `In Progress` card in `Action Required` (and permanently fail `CloseIfRevision`) whenever the user clicks `Draft reply` and later discards the draft. Mirroring RFC-0045's `donorContextUpdatedAfter` (`internal/needsme/actions.go:406`), new helpers **`outbox.InboundContentAt(it OutboxItem) string`** and **`outbox.HasInboundContentAfter(it OutboxItem, watermark string) bool`** compute the RFC3339 max across `it.SourceEventAt` (same-thread `UpdateExisting` at `outbox.go:1934-1935` and `burst_coalesced` at `:2045-2046`), inbound `it.Updates[i].At` (covering cross-thread `--target-card` at `outbox.go:1804`, same-thread updates at `:1951`, and daemon updates at `:1367`, while excluding `Kind ∈ {"prep", "wake"}` and legacy `"Woken automatically ("` wakes), and `it.CoalescedItems[i].CreatedAt` (`:2034-2038`), falling back to `it.CreatedAt` only when all three are empty.

### 3.2 Key Storage & Compatibility Invariants

1. **Zero tainted prose (`RT-1`):** `CardTaskLink` stores strictly opaque Ring-0 IDs, closed enums, RFC3339 watermarks/timestamps, and 12-hex digests — **zero** card text (`Title`/`Summary`/`Evidence`) and **zero** free-text notes. `Work` renders linked card titles purely at read time from `items.jsonl` / `goals.json` / `workspaces.json` with strict `escapeHTML` + `EXTERNAL` cue.
2. **Atomic co-persistence (`RankTasks = 75`):** `tasks.json` and `task_links.json` share `withTasksLock` (`RankTasks = 75`, already in `H5-C` `lockRankedVaultJSONFiles` at `internal/ci/slop.go:25-26` and `computeVaultStateFingerprint` at `internal/webui/needs_me_http.go:142` `fp[18]`). Mutations touching both files execute atomically under one lock acquisition (mirroring `InsertOfflineReaderTask` at `task_links.go:603`).
3. **Zero-downtime legacy migration & tombstone-aware lookup:** Keep `ActiveTask.SourceCardID` sticky in `RegisterTask` (`kernel.go:773-774`) for backward compatibility with RFC-0042 and existing tests. At read time, if a live `ActiveTask` has `SourceCardID != ""` and **no** `CardTaskLink` row exists for `(SourceCardID, TaskSlug)` (in any state, including `"unlinked"`), synthesize a virtual `Relation: "spawned", State: "active", CardContentAt: task.CreatedAt` link. Once an explicit `"unlinked"` or `"settled"` row exists in `Links`, it **tombstones** the sticky `SourceCardID` fallback cleanly. Update **all** live-spawned-task call sites (`internal/webui/start_task_http.go:326`, `cmd/hq/autodraft_cli.go:86`, and `internal/needsme/route.go:1254`) from `FindLiveTaskBySourceCard` to a `task_links`-aware **`needsme.FindActiveSpawnedTask(tasks, tl, cardID, now)`** that honors `"unlinked"` and `"settled"` tombstones (preventing `409 already_started` after `Unlink task` and avoiding false auto-draft skips).
4. **Stop-hook immunity:** Because `Stop` (`internal/hooks/stop.go:323-350`) rebuilds `ActiveTask` field-by-field, storing lifecycle state in `task_links.json` rather than adding more fields to `ActiveTask` eliminates silent-drop bugs across `Stop` and `auto_reconcile.go`.
5. **Bounded pruning (`pruneTaskLinks`, `task_links.go:138`):** Enforce `maxCardTaskLinks = 500`. **Never evict `State == "active"`**; evict oldest `State == "settled"` / `"unlinked"` entries by `UpdatedAt` ascending (tie-break by `CardID`, `TaskSlug`).
6. **No new `OutboxItem.Status`:** `outbox/items.jsonl` keeps its existing 8 closed statuses (`StatusPending` .. `StatusExpired`). `In Progress` is a **pure read-time projection** over open outbox items + `tasks.json` + `task_links.json`, eliminating dual-store split-brain and leaving `AutoSettleCorroboratedCards`, `AddWithOptions(UpdateExisting)`, `Sweep`, and RSI `ComputeSkillDismissalStats` untouched.

---

## 4. Read-Time Projection, `Counts.N` Purity & Surface Design

### 4.1 `LoadView` & `Counts.N` Single-Source Purity (`internal/needsme/needsme.go`)

Today `LoadView` loads `tasks.json` and `task_links.json` only inside `if opts.DeriveActions` (`needsme.go:753-766`), whereas `LoadCounts` (`needsme.go:375`) and `BuildOpenCardIndex` (`needsme.go:1124`) call `LoadView(vaultDir, now, ViewOptions{})` (`DeriveActions: false`).

**Required refactor:**
1. Load `tasks` and `tl` (`TaskLinks`) **before** computing `Counts.A` / `Counts.N` regardless of `opts.DeriveActions`, gated by lock-free `os.Stat` and reusing `opts.Snapshot.Tasks` / `opts.TaskLinks` whenever supplied (zero extra disk reads on cached/HTTP paths).
2. Add `InProgress int `json:"inProgress"`` to `needsme.Counts` and `InProgress []Card `json:"inProgress,omitempty"`` to `needsme.View` (plus `TaskLinkedCards map[string][]TaskLinkedCard `json:"taskLinkedCards,omitempty"`` populated strictly when `opts.DeriveActions == true`).
3. **`RT-5` zero-oracle purity:** When `opts.DeriveActions == false`:
   - Partition `Decide` vs `InProgress` so `Counts.A = len(view.Decide)` and `Counts.N = Counts.S + Counts.A` are 100% identical across `LoadCounts`, `SessionStart` radar, `hq outbox list --needs-me`, Desktop `:4242`, and Mobile `:4244`.
   - Keep `ActiveTaskSlug`, `ActiveTaskConvID`, `RouteCandidates`, `EligibleTasks`, `TaskLinkedCards`, and derived `Actions` **empty/omitted** when `DeriveActions == false`.
   - In `BuildOpenCardIndex` (`needsme.go:1203`): scan **both** `view.Decide` and `view.InProgress`, emitting `InProgress` cards with **`Lane: "DECIDE"`** (zero `"IN_PROGRESS"` oracle exposed to tainted `inbox-triage` prompts; guarantees `inbox-triage` merges new inbound replies onto the existing open card via `--update-existing` / `--target-card` so `InboundContentAt` advances and pops the card back to `Action Required`!).
4. **`PR-5` conservation & `ClearedToday` accounting (`needsme.go:592-606`):** `view.RenderedItemCount` includes `ask` cards in `view.InProgress`, preserving `NonClosedCount == RenderedItemCount + sum(Hidden)`. In the `DispClosed` loop (`needsme.go:596-604`), count `StatusActedHandled` with `strings.TrimSpace(it.AutoClosedReason) != ""` (covering `"auto_resolved_by_followup"` and automatic `2A-Smart` `"sidebar_archived:<slug>"`) under **`ClearedToday.Auto++`**, while explicit human closures (`AutoClosedReason == ""`, including `Work → Complete`/`Archive` and manual `Done`) count under **`ClearedToday.ByYou++`**.

### 4.2 Exact `In Progress (k)` Eligibility & Re-Promotion Predicate (`internal/needsme/card_task_links.go`)

For each candidate `Card` in `Decide` (`ask`, `wait`, or `workspace`), evaluate `resolveCardTaskState(card, tasks, tl, pendingSet, forwardedTo, now)`:

A card projects into **`InProgress`** **iff ALL 6 hold:**
1. **Active 1:1 `spawned` link:** At least one `CardTaskLink` with `CardID == card.ID`, `Relation == "spawned"`, `State == "active"` (or untombstoned legacy `ActiveTask.SourceCardID == card.ID`). If multiple live tasks exist (`Start another task`), pick the most recently updated live task (tie-break `TaskSlug` ascending).
2. **Linked task is live:** `tk.EffectiveKind() == "task"`, `tk.EffectiveStatus(now)` ∈ `{"active", "idle"}`, `!tk.Ephemeral`, `tk.FencedAt == ""`, `tk.ReaderFor == ""`, `tk.ConversationID != ""`.
3. **No live `READY TO SEND` draft (`RT-9`):** `!HasPendingProposalRef` (cards with live proposals already route to `DispSignoffContext` / `SignGroups` in `Action Required`).
4. **No unseen post-link update:**
   - For `ask`: `link.CardContentAt == "" || card.Item == nil || !outbox.HasInboundContentAfter(*card.Item, link.CardContentAt)`.
   - For `workspace`: `link.CardStateSig == "" || computeNeedIDsSig(card.Workspace) == link.CardStateSig`.
   - For `wait`: always fresh while wait remains open.
5. **No 24h zero-engagement abandonment:** NOT `(tk.TurnCount <= 1 && linkAge >= 24*time.Hour)`.
6. **No corroborated overdue deadline:** NOT `(card.Kind == "ask" && card.Item != nil && card.Item.DeadlineCorroborated && !card.Tainted && card.Overdue)`.

**Deterministic Re-Promotion & Archived-Task States (Fixing the Inverted Completion Bug):**

| Condition When `InProgress` Predicate Fails | Placement | Visual Cue & Primary Action |
|---|---|---|
| Live `spawned` task exists, **`outbox.HasInboundContentAfter(it, link.CardContentAt)`** (or `ws:` new `NeedsOwner` ID) | **`Action Required` (`N++`)** | Chip: `New update · In task: <slug>` · Primary: **`Send update to <slug>`** (bumping `CardContentAt` and returning card to `In Progress`) · Secondary: `Open task` |
| Live `spawned` task exists, **`TurnCount <= 1` at `>= 24h`** or corroborated overdue deadline | **`Action Required` (`N++`)** | Chip: `Started 24h+ ago · No reply in task` (or `Overdue · In task: <slug>`) · Primary: **`Open task`** · Right: `Done` |
| Latest `spawned` link has `SettledBy == "sidebar_archived_idle"` OR **`SettledBy == "compact_dormant_idle"`** (recorded while `tk` was live with `TurnCount <= 1`, surviving cold rotation to `tasks_archive.jsonl`) | **`Action Required` (`N++`)** | Chip: `Task archived (no reply) · Done?` · Primary: **`Done`** · Secondary: `Start task` (never silently reverts to `Start: Investigate` without context!) |
| Latest `spawned` link has **`SettledBy == "compact_dormant"`** (`TurnCount >= 2` recorded before rotation) on **`card.Kind == "ask"` ONLY** | **`Probably outdated` (`view.Stale`, uncounted in `N`)** | Routed to `view.Stale` **before** `Counts.Stale = len(view.Stale)` so `POST /api/outbox/clear-stale` (`needs_me_http.go:399-410`) only ever expires real `outbox` `ask` IDs (never `wait:`/`ws:`, which stay in `Action Required` under live `goals`/`workspaces` truth). Subtitle: `Linked task <slug> archived after 48h idle` · Actions: `Done`, `Start task`. |
| Latest `spawned` link has `State == "unlinked"` | **`Action Required` (`N++`)** | Standard unpinned Case C (`Start task` / `Draft reply`) |

### 4.3 Surface Layout (`Needs Me`, `Work`, Summary Bar & Mobile `:4244`)

1. **`Needs Me` (`internal/webui/assets/needs_me.partial.html` & `console.html`):**
   - **Summary bar (`needsme.go:finalizeCounts`):** `Needs you: 0 · 2 in progress · 13 later` (only showing `in progress` when `Counts.InProgress > 0`; KPI tile stays green **`0 · All clear`** when `N == 0`).
   - **Placement:** Render `<details class="nm-drawer nm-in-progress" data-drawer-id="in-progress" id="nm-in-progress-drawer">` **only when `Counts.InProgress > 0`**, directly below `#nm-lane-action` / `#nm-calm-state` and above `Timed out` / `Probably outdated` / `LATER`.
   - **Default open/closed:** Collapsed when `N > 0` or on Mobile (`<= 640px`); auto-expanded on Desktop when `N == 0 && Counts.InProgress <= 3`.
   - **Card anatomy (compact):** Eyebrow (`sourceTag`, `EXTERNAL`/`LOCAL`, live task pill `● active 2m · 3 turns` or `⏸ idle 8h`), title + `▸ Brief` toggle + clickable evidence links, Primary **`Open task`**, Secondary **`Draft reply`** (when replyable), Right **`Done`** (1-click `3A` guarded cascade), Overflow `⋯` (`Done (keep task open)`, `Send note to <slug>`, `Safe reader`, `Unlink task`, `Start another task`).
2. **`Work` Tab (`internal/webui/assets/console.html:705-745, 4961-4996`):**
   - Project `TaskLinkedCards map[string][]TaskLinkedCard` on `NeedsMeClientPayload` (strictly read-time from `items.jsonl` / `goals.json` / `workspaces.json`, capped at 10 newest per task).
   - **1:1 `spawned` task:** Compact strip under task metadata: `From Needs Me:` + `[EXTERNAL|LOCAL]` badge + escaped title (`escapeHTML`, **never** `renderRichHTML(..., {tainted: false})`) + status pill (`In progress` / amber `New update` / blue `Ready to send` → jumps to `Needs Me` card) + quick `Brief` / `Draft reply` (when replyable).
   - **N:1 `routed` + `FiledUpdates`:** Unify existing `Updates (N) Filed LATER updates` into one collapsed `<details>` per task: **`Linked items (N)`** combining routed card breadcrumbs (`routed_to_task`) and active filed LATER updates, all strictly `escapeHTML`-escaped.
3. **Mobile `:4244` (`RFC-0043`):**
   - `In Progress (k)` defaults collapsed on mobile; `In Progress → Done`, `In Progress → Draft reply → Passkey Send`, and `Work → Complete/Archive` execute as pure Go Vault mutations even when `IDE Off`.
   - All new endpoints (`/api/needs-me/unlink-card`) added to `mobileAllowedPostRoutes` (`mobile_gateway.go:77-105`) under 4-gate CSRF (`MC-4`); `/api/approve` Passkey (`MC-5`) untouched.

---

## 5. Exact Lock-Ordered State Machines & Cascades (Zero Nested Locks)

**Lock Hierarchy Reference (`internal/store/store.go:29-51`):**
`RankWatcher (30)` < `RankEvents (40)` < `RankGoals (50)` < `RankOutbox (60)` < `RankTaint (70)` < `RankTasks (75)` < `RankWorkspaces (76)` < `RankMemory (78)` < `RankMobile (79)`.
`store.With` panics in `go test` on any acquisition with `rank <= heldRank`. **Every flow below acquires at most ONE store lock at a time (zero nested locks).**

### 5.1 `t = 0`: `Start task` & `Route to task`

| Action | Sequential Lock Steps | Exact Mutation |
|---|---|---|
| **`Start task`** (`POST /api/prepared/start-task`, `start_task_http.go`) | 1. Unlocked read `outbox`/`approvals`/`tasks`/`task_links` (using tombstone-aware `FindActiveSpawnedTask` at `start_task_http.go:326`) + LS `SpawnTask`<br>2. **`RankTasks (75)`** (single atomic lock): `RegisterTask` (`SourceCardID = cardID`) + append `CardTaskLink{CardID, CardKind, TaskSlug, Relation: "spawned", CardContentAt: outbox.InboundContentAt(askItem), CardStateSig: wsSig, State: "active"}` + `UpsertTaskPinNoOverwrite` | Card stays open in `items.jsonl` (`StatusPending`/`Delivered`), projects immediately into `In Progress (k)` (`N--`). |
| **`Route to task`** (`POST /api/needs-me/route`, `route_http.go`) | 1. **`RankTasks (75)`**: `ReserveRoute` (`Send note` from `In Progress` passes **`forceResend: true`** at `route_http.go:122, 239` so deliberate follow-up notes on the same `rev` do not hit `409 alreadyRouted`)<br>2. Unlocked LS `DeliverMessage` (`WhenIdle`)<br>3. **`RankTasks (75)`**: `FinalizeRoute` + check if `(id, taskSlug)` has an active `spawned` link:<br>&nbsp;&nbsp;• **If active `spawned` link (re-promoted `Send update` or `In Progress → Send note`):** bump `link.CardContentAt = outbox.InboundContentAt(it)` (or `CardStateSig` for `ws:`), `UpdatedAt = now`; **skip Step 4** (card stays/returns cleanly to `In Progress`, preserving reply bridge!).<br>&nbsp;&nbsp;• **Else (N:1 route):** upsert `CardTaskLink{CardID: id, CardKind: "ask", TaskSlug: taskSlug, Relation: "routed", CardContentAt: outbox.InboundContentAt(it), State: "settled", SettledBy: "routed_to_task"}`.<br>4. **`RankOutbox (60)`** (N:1 only): `CloseIfRevision(id, rev, "routed_to_task", ...)` | Re-promoted 1:1 updates & notes keep card in `In Progress`; N:1 routes close card (`N--`) and attach durable `Work` breadcrumb. |
| **`Unlink task`** (`POST /api/needs-me/unlink-card`, new) | 1. **`RankTasks (75)`**: set matching `spawned` link `State = "unlinked"`, `SettledBy = "unlinked"`, `UpdatedAt = now` (if no row existed for legacy `SourceCardID`, insert explicit `"unlinked"` tombstone row). | Card returns immediately to `Action Required`; `FindActiveSpawnedTask` honors the tombstone so re-clicking `Start task` succeeds instead of `409 already_started`; task remains untouched in `Work`. |

### 5.2 Task → Card Cascade (`CompleteTaskWithCascade` / `ArchiveTaskWithCascade` / Reverse Sidebar Archive)

Implemented once in **`internal/kernel/task_card_lifecycle.go`** (`CascadeTaskClosureToCards`, `CompleteTaskWithCascade`, `ArchiveTaskWithCascade`). To preserve 100% backward compatibility with existing signatures (`CompleteTask(vaultDir, slugOrConvID, summary string) error` at `kernel.go:870` and `ArchiveTaskWithOptions(vaultDir, target string, opts ArchiveTaskOptions) (SidebarSingleSyncResult, error)` at `kernel.go:963`), those existing functions delegate to the new `*WithCascade` wrappers returning `CardCascadeResult { TaskSlug string; ClosedCardIDs []string; KeptCardIDs []string; KeptReasons map[string]string }`, which HTTP handlers (`/api/tasks/complete`, `/api/tasks/archive`) serialize directly for the UI toast. Because `internal/kernel` already imports `internal/outbox`, `internal/approvals`, and `internal/events` (and never `internal/needsme`, obeying `H5-G`), **CLI, Desktop `:4242`, Mobile `:4244`, and Daemon share one identical Ring-0 cascade path.**

**New `outbox.CloseIfFresh` helper (`internal/outbox/outbox.go`, alongside existing `CloseIfRevision` at `:2209`):**
```go
// CloseIfFresh atomically marks itemID StatusActedHandled under RankOutbox = 60 iff !IsClosedStatus,
// !HasInboundContentAfter(cur, maxContentAt), and hasPending(cur) is false.
// Stamps AutoClosedAt/AutoClosedReason ONLY when autoClosedReason != "" (e.g., 2A-Smart "sidebar_archived:<slug>"),
// so ClearedToday.Auto vs ClearedToday.ByYou accounting stays exact (needsme.go:592-606).
func CloseIfFresh(vaultDir, itemID, maxContentAt, dismissReason, autoClosedReason, resultSummary string, hasPending func(OutboxItem) bool, now time.Time) (bool, error)
```

**Sequential Lock Order & 6 Mandatory Guards:**
1. **`RankTasks (75)` (Phase 1):** Update task status in `tasks.json`. Load `task_links.json`; collect active `spawned` links for `taskSlug` (plus untombstoned legacy `task.SourceCardID` using `task.CreatedAt` as effective `CardContentAt`), skipping if `task.ReaderFor != ""`. Also check for any **sibling live (`active`/`idle`) task** holding an active `spawned` link for the same `CardID` (`1:N` sibling guard). Release `RankTasks`.
2. **Unlocked Reads (Phase 2):**
   - Load `approvals.ListReadOnly` + `approvals.SummarizeInterventions` (`pendSet`, `forwardedTo`) — `RT-9` guard.
   - Load active (`StatusPending`/`StatusLeased`) events from `events.List` — `draft:<cardID>` / `research:<cardID>` in-flight guard (`reconcile.go:115` safety).
3. **`RankOutbox (60)` (Phase 3 — strictly `CardKind == "ask"` only):**
   - **Never** sweep `Pins` or `Ledger`, **never** auto-close `routed` links, and **never** mutate `goals.json` (`wait:`) or `workspaces.json` (`ws:`).
   - For each eligible 1:1 `spawned` `ask` link where `siblingCount == 0` and no active `draft:`/`research:` event exists:
     - Call `outbox.CloseIfFresh(vaultDir, link.CardID, link.CardContentAt, dismissReason, autoClosedReason, resultSummary, hasLivePendingFn, now)` — where `dismissReason` is `"linked_task_completed"` / `"linked_task_archived"` / `"sidebar_archived"`, and `autoClosedReason` is `""` for explicit human `Work → Complete`/`Archive` (counting as `ClearedToday.ByYou`) or `"sidebar_archived:<taskSlug>"` for automatic `2A-Smart` (counting as `ClearedToday.Auto`), preserving `PrevStatus` for Undo and never using `StatusDismissed`.
     - If `CloseIfFresh` returns `closed == false` (newer inbound content arrived after `CardContentAt` or live pending `SIGN` proposal exists), record `KeptReasons[cardID]` (`"new_update"` or `"pending_proposal"`) and leave card open!
4. **`RankTasks (75)` (Phase 4):** Mark processed links `State = "settled"`, `SettledBy = triggerReason` (preserving `"active"` only if another live sibling owns it).

**Response & Undo contract:** `POST /api/tasks/complete` and `POST /api/tasks/archive` return `{ ok, closedCardIds, keptCardIds, keptReasons }` so the UI displays `"Completed <slug> · Cleared linked Needs Me card [Undo]"` (or `"Completed <slug> · Linked card kept open (pending draft Ready to Send)"`). Clicking `[Undo]` calls `POST /api/prepared/undo` (`§5.3` Step 4): for `Work → Complete` (`SettledBy == "task_completed"`), `[Undo]` restores **both** card and task; for `Work → Archive` (`SettledBy == "task_archived"`), `[Undo]` restores **only the linked `Needs Me` card** (marking the link `"unlinked"` so it returns to `Action Required` without silently recreating a torn-down worktree; users who also want the archived task back use `Work → Reopen` via `ReopenTaskWithOptions` at `kernel.go:1068`).

### 5.3 Card → Task Cascade (`3A` Manual `Done` & `Undo`)

Implemented in **`internal/kernel/task_card_lifecycle.go`** (`CascadeCardResolutionToTask`, `UndoCardTaskResolution`), invoked sequentially from `POST /api/prepared/resolve` (`prepared_http.go:242-289`) and `cmd/hq/proactive_cli.go:645` (`hq outbox resolve`).

**Sequential Lock Order & 4 Task-Auto-Complete Safety Guards:**
1. **`RankOutbox (60)` (Phase 1):** Existing `outbox.RecordDecisionOutcome(..., StatusActedHandled, ...)` closes the card (already guarded against `HasLivePendingProposal`). Release `RankOutbox`.
2. **Unlocked Pre-Check (Phase 2):** Inspect `tasks.json` + `task_links.json` for links with `CardID == id && State == "active"`.
   - For any `Relation == "routed"` link: settle link only — **NEVER complete or archive an N:1 task**.
   - For a `Relation == "spawned"` link (skipped if client passed `keepTaskOpen: true` via `⋯ → Done (keep task open)`): evaluate the **4 Task-Auto-Complete Safety Guards**:
     1. **Strictly 1:1:** Task has zero other `State == "active"` links (`spawned` or `routed`) and zero active `FiledRules`.
     2. **Unpinned:** `!task.Pinned`.
     3. **Clean / No Worktrees & Workspaces:** `areAllTaskWorktreesCleanOrAbsent(vaultDir, task)` AND `wsCompaction.eligible(task, false)` (never touch dirty/unmerged worktrees or open provider changes!).
     4. **Not Busy in LS:** If `HasReachableLSSession(vaultDir)` is true, single-call `ResolveTopLevelTrajectories(ctx, []string{task.ConversationID})` with 500ms budget confirms `!isTrajectoryBusy(sum)` (fail-open to leaving task open if busy; fail-safe on offline LS allows mobile/offline `Done` to complete zero-worktree tasks cleanly).
3. **`RankTasks (75)` (Phase 3):**
   - If all 4 guards pass: set `task.Status = "completed"`, `task.CompletedAt = now`, `task.LastUpdatedAt = now` (non-destructive — **never** `archived`, **never** deletes worktrees, retains existing 24h `CompactTasks` sidebar grace!), and mark link `State = "settled"`, `SettledBy = "card_resolved"`. Return `completedTaskSlug` in HTTP JSON.
   - If any guard fails or `keepTaskOpen == true`: mark link `State = "settled"`, `SettledBy = "card_resolved"` (so card doesn't re-link on undo unless explicitly reopened), leave task `active`, and return `keptTaskSlug` + `keptTaskReason` (`"pinned" | "dirty_worktree" | "busy" | "multi_card" | "user_kept"`) for an honest toast (`"Done · Kept task <slug> active (has worktree)"`).
4. **Paired `[Undo]` (`POST /api/prepared/undo` → `UndoCardTaskResolution`):**
   - Accepts optional `reopenTaskSlug string`.
   - Phase 1 (`RankOutbox = 60`): existing `outbox.UndoResolve` restores card (`Revision++`, clears `AutoClosedAt`/`AutoClosedReason`, returning `updatedCard`). Release `RankOutbox`.
   - Phase 2 (`RankTasks = 75`):
     - If `reopenTaskSlug != ""` AND a `spawned` link `(id, reopenTaskSlug)` exists with **`SettledBy ∈ {"card_resolved", "task_completed", "sidebar_archived"}`** (within `24h` of `link.UpdatedAt`) AND the task currently has `Status == "completed"`: record `wasSidebarArchived := task.SidebarArchived || link.SettledBy == "sidebar_archived"`, restore `task.Status = "active"`, `task.CompletedAt = ""`, `task.SidebarArchived = false`, `task.LastUpdatedAt = now`, and restore link `State = "active"`, `SettledBy = ""`, `CardContentAt = outbox.InboundContentAt(updatedCard)`.
     - If the link has `SettledBy == "task_archived"` (card-only undo after `Work → Archive`): set link `State = "unlinked"`, `SettledBy = "unlinked"`, leaving the archived task and its worktree state untouched.
   - Phase 3 (strictly **after** releasing `RankTasks = 75`): if `wasSidebarArchived && task.ConversationID != ""`, call **`kernel.EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{ConversationID: task.ConversationID, TaskSlug: task.TaskSlug, DesiredArchived: false, ...}, now)`** so Antigravity unarchives the conversation and `HasQueuedSidebarUnarchive` (`§5.5` Guard #4) blocks `ReconcileSidebarArchives` from re-archiving it 30–60s later even when LS omits `ArchivalStatusTimestamp`!

### 5.4 Tier-0 External Corroboration & `SIGN` Approval Reconciler (`kernel.ReconcileCardTaskLinks`)

Runs in `hq daemon`'s existing 60s `monitorTicker` (`cmd/hq/ops_cli.go:436`) with zero cross-package import cycles (`internal/watcher` never imports `internal/kernel`!):

1. Lock-free fast path: `os.Stat(taskLinksPath)` + scan hot `tasks.json`; return immediately in `<0.1ms` when zero active `spawned` links exist.
2. Snapshot open/closed state outside all locks:
   - `outbox.LoadAll` (for `ask` cards: checks `outbox.IsClosedStatus(it.Status)` — covers `tier0_auto_settled`, `proposal_approved`, `proposal_reconciled`, `auto_resolved_by_followup`, and manual CLI closures),
   - `kernel.ListGoals` (for `wait:<goal>:<id>`: checks `w.Status == "replied"`),
   - `kernel.UnifiedSurfaceEntries` (for `ws:<key>`: checks `NeedsOwner == 0` or workspace absent).
3. For each active 1:1 `spawned` link whose source card is now closed/resolved:
   - Run the exact same **4 Task-Auto-Complete Safety Guards** (1:1, `!Pinned`, clean/no worktrees & workspaces, `!isTrajectoryBusy`).
   - Under `RankTasks (75)`: if all 4 pass, transition task to `Status = "completed"` (retaining the existing 24h `CompactTasks` sidebar grace period) and mark link `State = "settled"`, `SettledBy = "tier0_corroborated"`. If a guard blocks (e.g., investigation grew into a dirty feature worktree), mark link `SettledBy = "tier0_corroborated"` and keep the task `active`!

### 5.5 Positive-Only Reverse Sidebar Archive Sync (`internal/kernel/sidebar_reconcile.go`)

Runs in `hq daemon`'s existing 60s `monitorTicker` (`cmd/hq/ops_cli.go:436`) right before `ReconcileCardTaskLinks`:

1. **Fast gate:** Collect hot `Kind == "task"` entries with `Status ∈ {"active", "idle"}`, `ConversationID != ""`, `!SidebarArchived`, and `cid != frontDesk.ConversationID`. If empty OR `!HasReachableLSSession(vaultDir)` → return immediately (0 RPCs, 0ms).
2. **Single local ConnectRPC read:** Call existing `client.ResolveTopLevelTrajectories(ctx, candidateConvIDs)` (`sidebar_sync.go:461-494`, ~10ms loopback HTTP/JSON, 0 LLM tokens). If LS returns any error (offline/timeout) → **abort cleanly** (zero state transitions!).
3. **Strict Positive-Only Archive Detection (Zero Sidebar-Delete Inference):**
   - If `!hasSum` (missing/unloaded/evicted) → **SKIP** (never infer deletion from absence).
   - Require **ALL 5** guards before acting on `sum.Annotations.Archived == true`:
     1. `hasSum && sum.Annotations.Archived == true`.
     2. `!isTrajectoryBusy(sum)` (`sidebar_sync.go:567`).
     3. Not Front Desk (`cid != fdID` and title not `[HQ] Front Desk`).
     4. `!HasQueuedSidebarUnarchive(vaultDir, cid)` — **new** companion helper in `internal/kernel/sidebar_sync.go` right next to existing `HasQueuedSidebarArchive` (`sidebar_sync.go:837`), returning `true` when `sidebar_sync_queue.json` holds a pending `DesiredArchived == false` entry (e.g., from `hq reopen`, `[Undo]`, or `stop.go` reactivation).
     5. **Reopen-race timestamp guard:** If `sum.Annotations.ArchivalStatusTimestamp` parses as RFC3339, require `!archTS.Before(task.UpdatedTime())`; if empty, require `now.Sub(task.UpdatedTime()) >= 30*time.Second`.
4. **Locked `2A-Smart` Transition (NEVER deletes git worktrees or provider workspaces!):**
   - **Check worktrees/workspaces:** `clean := areAllTaskWorktreesCleanOrAbsent(vaultDir, task) && wsCompaction.eligible(task, false)`.
   - **Branch A — Engaged 1:1 `ask` (`task.TurnCount >= 2`):**
     - Under `RankTasks (75)`: set `task.Status = "completed"`, `task.CompletedAt = now`, `task.SidebarArchived = true`, `task.SidebarSyncedAt = now` (moves immediately out of `Work` Tier-1 Active while keeping 24h Completed visibility + 1-click Reopen and never deleting worktrees!).
     - Fire `CascadeTaskClosureToCards` (`§5.2`) with `dismissReason = "sidebar_archived"` and `autoClosedReason = "sidebar_archived:<slug>"` → settles 1:1 `spawned` `ask` card via `outbox.CloseIfFresh(CardContentAt)` iff zero live `SIGN` proposals (`RT-9`), zero active `draft:`/`research:` jobs, zero sibling live tasks, and no newer inbound content (`HasInboundContentAfter == false`).
   - **Branch B — Unengaged / Abandoned Kickoff (`task.TurnCount <= 1`) OR non-`ask` (`wait:`/`ws:`) OR no linked card:**
     - Under `RankTasks (75)`: set `task.Status = "completed"` (if `!clean`, protecting dirty worktrees) else `"archived"`, `task.SidebarArchived = true`, `task.SidebarSyncedAt = now`.
     - If linked to a `spawned` card: mark link `State = "settled"`, `SettledBy = "sidebar_archived_idle"` (do **NOT** close the card!). Card re-surfaces in `Action Required` with `Task archived (no reply) · Done?` (`§4.2`).

### 5.6 Passive 48h `CompactTasks` & Follow-Up User Turn Reactivation (`stop.go:294`)

1. **48h `CompactTasks` (`kernel.go:1317-1319`):** When `CompactTasks` auto-archives a clean dormant `Kind == "task"`, it **never** calls `outbox.CloseIfFresh`. Instead, inside the same `RankTasks = 75` commit (`kernel.go:1444`, while `tk.TurnCount` is still in memory before any cold rotation to `tasks_archive.jsonl`), it marks any active `spawned` link for that slug `State = "settled"` with **`SettledBy = "compact_dormant_idle"`** if `tk.TurnCount <= 1` (returns to `Action Required`) or **`SettledBy = "compact_dormant"`** if `tk.TurnCount >= 2` (`ask` cards move to uncounted `view.Stale` before `Counts.Stale = len(view.Stale)`; `wait:`/`ws:` stay in `Action Required` per `§4.2`).
2. **Follow-up user turn on a `completed` task (`internal/hooks/stop.go:294`):** When `Kind == "task"` and `matchedTask.Status == "completed"`, if `tm.CurrentTurnStartedAt` parses cleanly and is strictly after `matchedTask.CompletedAt` (ensuring the turn that executed `hq complete` mid-turn does not self-reactivate!), capture `wasSidebarArchived := matchedTask.SidebarArchived`, set `newStatus = "active"`, `completedAt = ""`, and clear `SidebarArchived = false`. Strictly **after** releasing `RankTasks = 75`, if `wasSidebarArchived && matchedTask.ConversationID != ""`, call **`kernel.EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{ConversationID: matchedTask.ConversationID, TaskSlug: matchedTask.TaskSlug, DesiredArchived: false, ...}, now)`** so Antigravity unarchives the thread and `HasQueuedSidebarUnarchive` (`§5.5` Guard #4) prevents `ReconcileSidebarArchives` from re-archiving it 30–60s later!

---

## 6. Security, Lock-Rank & CI Gate Verification Matrix

### 6.1 Security Invariant Checklist

| Invariant | Enforcement Mechanism |
|---|---|
| **`RT-1` Air-Gap** | Zero card prose or `sourceCardId` injected into untainted `SessionStart` or `Stop`; `CardTaskLink` stores zero prose; `Work` renders tainted card titles strictly via `escapeHTML` + `EXTERNAL` badge at read time (never persisted onto `ActiveTask.{Title,LastSummary}`). |
| **`RT-5` Zero Oracle** | `LoadView(..., ViewOptions{DeriveActions: false})` partitions `Counts.N` accurately without populating `ActiveTaskSlug` / `TaskLinkedCards`; `BuildOpenCardIndex` emits `InProgress` cards with `Lane: "DECIDE"`. |
| **`RT-9` & `MC-5` Signing Integrity** | Task completion, archival, and reverse sidebar archive **never** touch pending proposals (`prop-*`) and block card closure whenever `HasPendingProposalRef` is true; mobile `/api/approve` Passkey step-up is untouched. |
| **`MC-7` Mobile Scrub** | `SanitizeStateForMobile` deep-copies and scrubs `Tasks`, `Decide`, `InProgress`, `FiledUpdates`, and `TaskLinkedCards`, blanking `LastSummary` and `RiskFlags` snippets under `strict_redacted`. |
| **Caller Trust (`hq complete`)** | `runCompleteCLI` + `PreToolUse` block tainted, `[Auto]`, and subagent callers before Task→Card cascades run. |

### 6.2 CI Gate Compliance (`H5-C`, `H5-F`, `H5-G`)

- **Gate `H5-C`:** `task_links.json` and `tasks.json` are already registered in `lockRankedVaultJSONFiles` (`internal/ci/slop.go:25-26`); all writes go through `withTasksLock` + `store.WriteAtomic`.
- **Gate `H5-G`:** `internal/needsme` remains a strict leaf package; `outbox`, `kernel`, `pulse`, and `proactive` never import `internal/needsme`, and `watcher` never imports `internal/kernel`.
- **Gate `H5-F` Monolith LOC Budget (verified @ `2ddd002`):**

| Monolith File | Current LOC | `H5-F` Ceiling | Headroom | Planned Delta | Where New Logic Lives |
|---|---|---|---|---|---|
| `internal/kernel/kernel.go` | `1960` | `2015` | `55` | `<= +10 LOC` | `internal/kernel/task_card_lifecycle.go`, `internal/kernel/sidebar_reconcile.go` |
| `internal/webui/webui.go` | `1066` | `1115` | `49` | `<= +12 LOC` | `internal/webui/task_card_http.go` |
| `internal/hooks/hooks.go` | `400` | `415` | `15` | `+0 LOC` | `internal/hooks/stop.go`, `internal/hooks/pre_tool.go` |
| `cmd/hq/main.go` | `559` | `615` | `56` | `+0 LOC` | `cmd/hq/tasks_cli.go`, `cmd/hq/ops_cli.go`, `cmd/hq/proactive_cli.go` |
| `internal/kernel/workspace_lifecycle.go` | `1056` | `1075` | `19` | `+0 LOC` | Unchanged |

---

## 7. Phased Implementation Plan & CUJ-74 Acceptance Criteria

### PR 1: Prerequisites & Unified `CardTaskLink` Store
- Fix live P0 tainted `thread_cooldown` on `StatusActedHandled` (`internal/outbox/outbox.go:1026-1052`).
- Fix live P1 `runCompleteCLI` (`cmd/hq/tasks_cli.go:344-360`) and `PreToolUse` (`internal/hooks/pre_tool.go:821-836`) caller-trust guards.
- Fix live P1 `MC-7` `SanitizeStateForMobile` deep-copy & redaction for `Tasks`, `Decide`, and `FiledUpdates` (`internal/webui/mobile_sanitize.go`).
- Add `ItemUpdate.Kind` (`"prep"` / `"wake"`), `outbox.InboundContentAt`, `outbox.HasInboundContentAfter`, and `outbox.CloseIfFresh` in `internal/outbox/` (plus `ClearedToday.Auto` vs `ByYou` update at `needsme.go:592-606`).
- Add zero-prose `Links []CardTaskLink` (`SchemaVersion: 2`, cap `500`, active-preserving pruning, `CardContentAt` watermark) and atomic helpers in `internal/kernel/task_links.go`; add tombstone-aware `needsme.FindActiveSpawnedTask` across `start_task_http.go:326`, `autodraft_cli.go:86`, and `route.go:1254`; wire link creation in `start_task_http.go`, `ops_cli.go`, and `route_http.go` (including `forceResend: true` + `CardContentAt` bump for re-promoted 1:1 `Send update` / `In Progress → Send note`).
- **Tests:** `thread_cooldown` post-`acted_handled` new-reply vs. replay/dismissed matrix, `hq complete` caller-trust denial for `[Auto]`/subagent/tainted, `MC-7` mobile scrubbing, `InboundContentAt` immunity to `LinkDraftOffer`/`Snooze`/`Undo`/Deep Research `prepFieldsOnly`, `CardTaskLink` CRUD/eviction/legacy `SourceCardID` tombstoning (including post-`Unlink` `Start task` succeeding).

### PR 2: Read-Time `In Progress (k)` Projection, `Work` Bidirectional UI & Manual Cascades (`3A`)
- Refactor `needsme.LoadView` to load `tasks.json` + `task_links.json` before `Counts` regardless of `DeriveActions` (preserving `RT-5` purity in `BuildOpenCardIndex` and `MetaByID`).
- Implement `internal/needsme/card_task_links.go` (`InProgress` projection, re-promotion on `HasInboundContentAfter` / new `ws:` change / 24h zero-engagement / archived task cues, `compact_dormant_idle` vs `ask`-only `compact_dormant` → `view.Stale`, and `TaskLinkedCards` for `Work`).
- Implement `internal/kernel/task_card_lifecycle.go` (`CascadeTaskClosureToCards`, `CompleteTaskWithCascade`, `ArchiveTaskWithCascade`, `CascadeCardResolutionToTask`, `UndoCardTaskResolution` supporting `card_resolved`/`task_completed`/`sidebar_archived` + `EnqueueSidebarSync(..., DesiredArchived: false)`) and wire into `CompleteTask`, `ArchiveTaskWithOptions`, `POST /api/prepared/resolve`, `POST /api/prepared/undo`, `POST /api/needs-me/unlink-card`, `hq outbox resolve`, and `CompactTasks` (`compact_dormant_idle` / `compact_dormant`).
- Fix `internal/hooks/stop.go:294` follow-up user turn reactivation after `CompletedAt` (including `EnqueueSidebarSync(..., DesiredArchived: false)` when `SidebarArchived == true`).
- Render `In Progress (k)` drawer in `needs_me.partial.html` + `From Needs Me` & unified `Linked items (N)` in `console.html` (strict `escapeHTML` + `EXTERNAL` cue) + Mobile `:4244` parity (`mobile_gateway.go` + `mobile_sanitize.go`).
- **Tests:** `Counts.N` parity across `LoadCounts`/UI/CLI, `PR-5` conservation, `RT-5` `BuildOpenCardIndex`, `RT-9` pending-`SIGN` non-closure, `1:N` sibling & in-flight `draft:` guards, `N:1` non-destruction, `3A` paired `Done` + `[Undo]` and `Work → Complete`/`Archive` `[Undo]` round-trips, `48h` `CompactTasks` cold-rotation split (`compact_dormant_idle` vs `ask`-only `view.Stale` safety with `/api/outbox/clear-stale`).

### PR 3: Positive-Only Reverse Sidebar Archive (`2A-Smart`), Tier-0 Task Reconciler & CUJ-74
- Add `HasQueuedSidebarUnarchive` (`internal/kernel/sidebar_sync.go`, companion to `HasQueuedSidebarArchive` at `:837`), implement `internal/kernel/sidebar_reconcile.go` (`ReconcileSidebarArchives`, positive-only `Annotations.Archived == true`, 5 safety guards, zero delete inference, zero worktree deletion, `2A-Smart` `TurnCount >= 2` vs `<= 1` split) and `ReconcileCardTaskLinks` (Path 3 Tier-0 / `SIGN` approval / cleared workspace / replied wait → clean 1:1 `completed` task).
- Wire both into `hq daemon`'s 60s `monitorTicker` (`cmd/hq/ops_cli.go:436`).
- Add black-box E2E suite **`CUJ-74`** (`TestCUJ74_CardTaskLifecycleLinkageAndReverseSidebarSync` in `internal/e2e/cuj74_card_task_lifecycle_test.go`) and document it in `docs/product/0003-critical-user-journeys.md` (Gate `H5-E`).

### CUJ-74 Acceptance Criteria (Black-Box E2E)
1. **End-to-End 3-Turn Dogfooding Loop (`Start task` → `In Progress` → Reverse Sidebar Archive `2A-Smart` → `[Undo]`):** Launching `Start: Investigate PROJ-123` decrements `Counts.N`, places the card in `In Progress (1)` with `CardContentAt`, and shows `From Needs Me` on `Work`; after 2+ turns (`Stop` hook `TurnCount >= 2`), positive LS `Annotations.Archived == true` transitions the task to `completed` (`SidebarArchived: true`, zero worktree deletion) and settles the card via `outbox.CloseIfFresh` (`AutoClosedReason = "sidebar_archived:<slug>"`, `ClearedToday.Auto++`) — zero manual double-clicking; clicking `[Undo]` or sending a follow-up turn in the chat reactivates the task and enqueues `DesiredArchived: false` so the next 60s tick does not re-archive it.
2. **Abandoned Kickoff (`TurnCount <= 1`), `LinkDraftOffer` Immunity, New-Reply Re-Promotion & `thread_cooldown` P0 Fix:** Archiving a `TurnCount <= 1` task re-promotes the card (`Task archived (no reply) · Done?`) without closing it; `LinkDraftOffer` / `Snooze` / Deep Research `prepFieldsOnly` `Revision++` does **not** falsely re-promote or block `CloseIfFresh`; a genuine inbound reply advances `InboundContentAt > CardContentAt` and re-promotes the card to `Action Required` (where `Send update` bumps `CardContentAt` and returns it to `In Progress`); and a new inbound reply `<4h` after `acted_handled` closure is **not** dropped by `thread_cooldown`.
3. **Guarded Bidirectional Cascades, `RT-9` `SIGN` Immunity, `N:1` Isolation, Tier-0 Path 3 & Mobile `MC-7`:** `Done` on a clean 1:1 card auto-completes the task with working `[Undo]` (while keeping dirty/pinned/N:1 tasks open); `Unlink task` tombstones legacy `SourceCardID` so re-clicking `Start task` succeeds cleanly; `hq complete` denies `[Auto]`/subagent/tainted callers and never closes cards with live pending `SIGN` proposals (`RT-9`); Tier-0 external settlement auto-completes a clean 1:1 spawned task to `completed`; and Mobile `:4244` scrubs `Tasks`, `InProgress`, and `TaskLinkedCards` cleanly under `strict_redacted` (`MC-7`).

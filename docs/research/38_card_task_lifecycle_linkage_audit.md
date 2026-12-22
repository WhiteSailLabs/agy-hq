# Research Audit 38: `Needs Me` ↔ `Work` Card–Task Lifecycle Disconnects, Taint Boundaries & Zero-Friction Closure

- **Date:** `2026-12-22`
- **Baseline:** `agy-hq` `main` @ `2ddd002` (post RFC-0042, RFC-0043, RFC-0045)
- **Scope:** First-principles UX mental-model audit, primary-source codebase & lock-rank inspection across `internal/kernel/`, `internal/needsme/`, `internal/outbox/`, `internal/watcher/`, `internal/webui/`, `internal/hooks/`, `internal/authz/`, and `cmd/hq/`, plus adversarial security/taint evaluation. Strictly zero personal or private Vault data.
- **Companion Design:** [RFC-0046](../design/0046-card-task-lifecycle-linkage.md)
- **Related Designs:** [RFC-0009](../design/0009-task-board-redesign.md), [RFC-0016](../design/0016-sidebar-conversation-archive-sync.md), [RFC-0039](../design/0039-needs-me-redesign.md), [RFC-0040](../design/0040-needs-me-dynamic-actions-and-routing.md), [RFC-0042](../design/0042-needs-me-card-actions-and-task-launch.md), [RFC-0043](../design/0043-mobile-console-access.md), [RFC-0045](../design/0045-needs-me-work-ahead-and-unified-action-queue.md)

---

## 1. Executive Summary & Dogfooding Diagnosis

After shipping RFC-0042 (`Start task` with sticky `ActiveTask.SourceCardID`) and RFC-0045 (Unified `Action Required` queue and 1-click `[ Start: <Verb> <Ref> | ▾ ]` launch), real daily usage surfaced a fundamental lifecycle disconnect between **`Needs Me`**, **`Work`**, and **Antigravity interactive chat threads**:

1. **Double-booking at launch (`t = 0`):** Clicking 1-click `Start: Investigate PROJ-123` on an `Action Required` card spawns a dedicated interactive task conversation (`status: "active"` in `Work`) while keeping the card open inside **`Action Required` (`Counts.N`)** under RFC-0042 D1. The owner is nagged by an amber/red `Action Required` badge for work already underway.
2. **The "interactive chat never ends" gap (`t = done`):** Real IDE users resolve an issue over 3–5 interactive chat turns and then switch tabs or archive the chat in the left sidebar — they almost never type `hq complete <slug>`. Returning to HQ Console shows double-zombie state: `Needs Me` still demands a manual `Done (handled)` click, and after clicking `Done`, the spawned task remains stranded `status: "active"` in `Work` for 48 hours.
3. **One-way blindness on `Work`:** `Work` (`internal/webui/assets/console.html:705-745, 4961-4995`) renders `Filed LATER updates` only — it completely ignores `ActiveTask.SourceCardID` and `Route to task` items.
4. **Inverted completion bug (`internal/needsme/start_task.go:295-320`):** `FindLiveTaskBySourceCard` matches only tasks whose `EffectiveStatus` is `"active"` or `"idle"`. If a disciplined owner *does* click `Complete` in `Work` or run `hq complete`, `FindLiveTaskBySourceCard` returns `nil` and the `Needs Me` card does **not** close — instead, its `In task: <slug>` chip vanishes and the primary button **reverts back to `Start: Investigate PROJ-123`** as if no work had ever started.

Solving this requires aligning the **UX mental model**, the **Card ↔ Task data model**, **deterministic 0-LLM closure signals**, and **three pre-existing live P0/P1 security/reliability gaps** without breaking `RT-1`, `RT-5`, `RT-9`, `MC-5`/`MC-7`, lock ranks, or `H5-F`/`H5-G` architectural invariants.

---

## 2. First-Principles Mental Model & `Start` vs. `Route` Asymmetry

### 2.1 Semantic Boundary Across the Three Surfaces

| Surface | Human Question Answered | Ownership Model | Target Steady State |
|---|---|---|---|
| **`Needs Me` (`Action Required`)** | *"What is **unowned** or **blocked on my decision/signature** right now?"* | Unclaimed triage inbox + Ring-0 `READY TO SEND` signing sheet. | **`0`** (Inbox Zero reward). |
| **`Work`** | *"What am I **actively working on or tracking across sessions**?"* | Claimed, ongoing execution (`ActiveTask`, `Workspace`, `Goal`, `Space`). | Calm small portfolio (3–10 items); non-zero is healthy. |
| **Antigravity Chat Thread (Sidebar)** | *"Where am I **actually thinking/editing** right now?"* | Ephemeral conversational runtime. Humans finish chats by switching tabs or archiving in the sidebar, not by running CLI bookkeeping. | Fluid; zero mandatory CLI close commands for short chats. |

**Why RFC-0042 D1 kept started cards open — and how to resolve the tension:**
- Keeping `Start task` cards inside `Action Required (N)` causes nagging and double-bookkeeping.
- Hard-closing `Start task` cards immediately into `acted_handled` (like `Route to task` does today) creates two real regressions: (1) forgotten launches when distracted before Turn 1, and (2) **loss of the `RT-1` reply/context bridge** — because the spawned untainted `⊤` task is air-gapped from external email/chat prose, the original `Needs Me` card holds the owner's `Brief`, external links, `Safe reader`, and `Draft reply` trigger.
- **Clean resolution:** Separate **Triage (`Action Required`, counted in `N`)** from **In Progress (owned by a live 1:1 task, uncounted in `N`)** from **Closed (`Done` / settled)**.

### 2.2 `Start task` (1:1) vs. `Route to task` (N:1): Symmetric at `t=0`, Asymmetric at `t=done`

| Dimension | `Start task` (1:1 Dedicated Spawn) | `Route to task` (N:1 Existing Workstream) |
|---|---|---|
| **Cardinality** | **1 Card → 1 Task** (created solely to resolve this card). | **N Cards → 1 Long-Lived Task** (e.g., multiple emails routed over weeks into `auth-refactor`). |
| **`t = 0` Triage Relief** | **Symmetric:** Immediately leaves `Action Required` (`N--`) → projects into uncounted **`In Progress (k)`** + attaches `From Needs Me` strip on the task in `Work`. | **Symmetric:** Immediately leaves `Action Required` (`N--`) → closes as `routed_to_task` + surfaces under collapsed **`Linked items (N)`** on the target task in `Work`. |
| **Why `Route` stays closed** | A freshly spawned 1:1 chat has not yet resolved the obligation and still owns the reply bridge. | Forwarding a human note into a multi-week project task discharges triage; leaving routed emails open in `In Progress` for weeks would turn `In Progress` into a graveyard. |
| **`t = done` Cascade** | **Tightly coupled (1:1, guarded):** Completing/archiving the 1:1 task settles the `ask` card; closing the card (manual `Done`, `SIGN` approval, or Tier-0 corroboration) auto-completes the clean, unpinned 1:1 task. | **Decoupled task survival (N:1):** Closing/settling a routed card **never** completes or archives the shared project task; completing the project task **never** sweeps `Pins`/`Ledger` to close unrelated follow-up cards. |

---

## 3. Codebase Audit: Six Lifecycle Disconnects & Three Live P0/P1 Gaps (Verified @ `2ddd002`)

### 3.1 Six Existing Lifecycle Disconnects

| # | Disconnect | Primary-Source Evidence (`2ddd002`) | User-Visible Failure |
|---|---|---|---|
| **D1** | **Inverted completion bug** | `internal/needsme/start_task.go:295-320` (`FindLiveTaskBySourceCard`); `internal/kernel/kernel.go:870,963,1227` (`CompleteTask`, `ArchiveTaskWithOptions`, `CompactTasks`); `internal/webui/webui.go:541-557` | Completing or archiving a spawned task drops `In task: <slug>` and reverts the `Needs Me` card back to `Start: Investigate PROJ-123` instead of settling it. |
| **D2** | **One-way `Done` stranding** | `internal/webui/prepared_http.go:242-292` (`/api/prepared/resolve`); `cmd/hq/proactive_cli.go:646-668` (`hq outbox resolve`) | Clicking `Done` on a `Needs Me` card never checks `tasks.json` for `SourceCardID == id`; the 1:1 spawned task stays `active` in `Work` until 48h `CompactTasks`. |
| **D3** | **One-way Sidebar Sync** | `internal/kernel/sidebar_sync.go:295,324,461-494,567` (`ResolveTopLevelTrajectories`, `isTrajectoryBusy`) | RFC-0016 only pushes Vault `archived` → Antigravity sidebar. Archiving a finished chat in the Antigravity sidebar never updates `tasks.json` or any linked card, even though `ResolveTopLevelTrajectories` already reads `Annotations.Archived` and `ArchivalStatusTimestamp` over loopback ConnectRPC. |
| **D4** | **Tier-0 corroboration stops at the card** | `internal/watcher/rule_filter.go:1118,1323-1332` (`AutoSettleCorroboratedCards`); `internal/outbox/reconcile.go:172` (`ReconcileSettledProposals`) | External resolution (owner replied, PR merged, issue closed, `READY TO SEND` draft approved) settles the `Needs Me` card via `outbox.SettleCard` (`internal/outbox/outbox.go:2106`), but leaves any 1:1 spawned task `active` (`watcher` does not import `kernel`). |
| **D5** | **Missing inbound-content watermark (`CardContentAt`) & `Work` linkage** | `internal/kernel/task_links.go:69-77,138` (`TaskLinks`, FIFO-evicted `Ledger`); `internal/webui/route_http.go:395-415`; `internal/webui/assets/console.html:705-745,4961-4995`; `internal/outbox/reconcile.go:155-160` (`LinkDraftOffer`); `internal/outbox/decisions.go:255-259,301-305` | `Start task` stores no launch-time inbound-content watermark (`CardContentAt`, immune to non-inbound `Revision++` bumps from `LinkDraftOffer`/`SnoozeWithPredicate`/`UndoResolve`) to detect post-launch replies or cross-thread appends; `Route to task` leaves only a FIFO transport log invisible in `Work`. |
| **D6** | **`LoadCounts` / `Stop` hook drift** | `internal/needsme/needsme.go:375,404,755-769` (`LoadView` loads `tasks.json`/`task_links.json` only when `opts.DeriveActions == true`); `internal/hooks/stop.go:294,323-350` | Moving `In Progress` out of `Counts.N` requires reading `tasks.json`/`task_links.json` regardless of `DeriveActions` so Desktop `:4242`, Mobile `:4244`, Radar, and CLI stay single-source-of-truth. Separately, `stop.go:294` preserves `matchedTask.Status` without reactivating a `completed` task on a genuinely new user turn. |

### 3.2 Three Pre-Existing Live P0/P1 Codebase Gaps Amplified by Tighter Linkage

Any card–task closure cascade MUST close these three live bugs as prerequisites:

| Severity | Live Gap | Exact Code Location (`2ddd002`) | Failure Mode Without Fix |
|---|---|---|---|
| **P0** | **Tainted `thread_cooldown` silently drops follow-up replies after `acted_handled`** | `internal/outbox/outbox.go:949,1026-1052,1607-1610,2030` | `AddWithOptions` passes `skipClosedCooldown = opts.ReArmOnUpdate && !item.Tainted`, which is **always `false`** for tainted cards. Once a tainted card closes as `acted_handled` (via `Route to task`, `Done`, or Task→Card completion), `canUpdateExistingItem` (`:1607`) skips it and any brand-new urgent inbound reply on the same thread within `CooldownPerTopic` (`4h`) is silently downgraded to `TierSilentLedger` (`DowngradedBy = "thread_cooldown"`). **Fix:** Exempt `prev.Status == StatusActedHandled` (non-dismissed, non-muted) from `thread_cooldown` when incoming `SourceEventAt > prev.ActedAt` and `ProcessedItemIDs` are disjoint. |
| **P1** | **`hq complete` lacks caller-trust guards** | `cmd/hq/tasks_cli.go:344-360` (`runCompleteCLI`, cf. `runArchiveCLI` at `:362-367`); `internal/hooks/pre_tool.go:820-858` | Unlike `runArchiveCLI` and `hq outbox resolve` (`cmd/hq/proactive_cli.go:646`), `runCompleteCLI` has no `denyIfCallerTainted` or `[Auto]`/subagent check, and `PreToolUse` does not block `hq complete` for `[Auto]` or subagent callers. Wiring Task→Card cascade onto `CompleteTask` without guarding callers would allow an `[Auto]` worker or subagent to close owner cards bypassing Ring-0 corroboration. |
| **P1** | **`SanitizeStateForMobile` (`MC-7`) skips `st.Tasks`, `Decide`, and `FiledUpdates`** | `internal/webui/mobile_sanitize.go:27-249` (shallow copy of `Decide` at `:175-177`; `TodayTurns = nil` at `:245` while `st.Tasks` is never cloned/scrubbed) | Raw workstation paths in `Tasks[].{WorktreeDir,WorktreeDirs,RepoRoot,Workspaces}` and unredacted `Tasks[].LastSummary` leak over `:4244` (even under `strict_redacted`), and any new `InProgress` or `Work` `TaskLinkedCards` projection would inherit the gap unless deep-copied and scrubbed. |

---

## 4. Security, Taint & Lock-Order Invariants (`RT-1`, `RT-5`, `RT-9`, `MC-5`/`MC-7`)

### 4.1 Why Injecting `sourceCardId` or Completion Prompts into Untainted `SessionStart` Violates `RT-1`

- `ProfileInteractiveTask` (`internal/authz/authz.go:29,562`) grants `HostFS: true`, `VaultMemory: true`, and `ExecInteractiveShell` — allowing unrestricted `hq outbox list --json` and `read_file` on `local/memory/outbox/briefs/<id>.md`, **neither of which invokes `taint.Mark`**.
- RFC-0042 (`internal/webui/start_task_http.go:205-225`) intentionally omits `source card: <id>` from `buildStartTaskEnvelope` so an untainted `⊤` task cannot dereference tainted external prose and self-launder indirect prompt injection.
- Injecting either `sourceCardId` OR a proactive `"run hq complete when the owner confirms resolution"` instruction into `SessionStart` creates two hazards: (1) eager LLM self-laundering of tainted card files, and (2) premature LLM self-closure on casual mid-session replies (e.g., *"thanks, now let's also check..."*).
- **Required boundary:**
  - **LLM-visible (`SessionStart` / `Stop` / `ActiveTask.{Title,TaskSlug,LastSummary}` / `task_links.json`):** **Zero** tainted card prose (`Title`, `Summary`, `InShort`, `PrepSummary`, `WhyNow`, `Updates`, `Evidence`, `Sender`, `ThreadKey`) and **zero** dereferenceable `sourceCardId` in prompts. Ring-0 resolves `CardTaskLink` internally inside Go when the owner completes a task.
  - **Human-only Console UI (`Work` tab):** Read-time projection of linked card titles directly from `items.jsonl`, rendered with strict `escapeHTML` + `EXTERNAL` cue (never persisted onto `ActiveTask` fields that `SelectSessionStartTasks` re-injects into future untainted sessions, and never passed to untainted `renderRichHTML`).

### 4.2 `RT-9`, `RT-5`, Cardinality & Lock-Hierarchy Contracts

1. **`RT-9` & `MC-5` (`READY TO SEND` non-touch rule):** Completing, archiving, or reverse-sidebar-archiving a task MUST NEVER approve, reject, discard, expire, or orphan a live pending proposal (`prop-*`). Every Task→Card close MUST check a fresh `HasPendingProposalRef` guard inside an atomic `RankOutbox = 60` freshness-checked closer (`outbox.CloseIfFresh`, alongside `outbox.CloseIfRevision` at `internal/outbox/outbox.go:2209`) so donor context stays attached to live `SIGN` cards (and Mobile `:4244` Passkey signing under `MC-5` cannot be bypassed).
2. **`RT-5` `BuildOpenCardIndex` purity (`internal/needsme/needsme.go:1124-1208`):** When `LoadView` reads `tasks.json` + `task_links.json` with `DeriveActions: false` to compute single-source `Counts.N`, it MUST still omit `ActiveTaskSlug` / `TaskLinkedCards` from non-derived views AND keep `In Progress` cards indexed in `BuildOpenCardIndex` under `Lane: "DECIDE"` (preserving `inbox-triage` `UpdateExisting` merges without exposing a tainted `IN_PROGRESS` oracle).
3. **1:N & Derived-Card Safety:** Task→Card closure applies strictly to `Relation == "spawned"` **`ask`** cards with `task.ReaderFor == ""`, zero other live `spawned` sibling tasks (`Start another task`), zero live pending proposals, zero active `draft:`/`research:` events, and **no newer inbound content past `link.CardContentAt`** (`max(it.SourceEventAt, latestInboundUpdateAt(it))`, mirroring RFC-0045 §6 `ContextUpdated` so unseen replies and cross-thread appends block closure while `LinkDraftOffer`/`Snooze`/`Undo` revision bumps never break it). It NEVER auto-closes `wait:` goals or mutes `ws:` workspaces.
4. **Zero Nested Locks & `H5-F`/`H5-G` Budgets:** `internal/store/store.go:30-50` defines `RankWatcher (30) < RankEvents (40) < RankGoals (50) < RankOutbox (60) < RankTaint (70) < RankTasks (75) < RankWorkspaces (76)`. Cross-store cascades MUST execute strictly sequentially (`RankTasks 75` → release → unlocked `approvals.ListReadOnly` → `RankOutbox 60` → release → `RankTasks 75`). `internal/needsme` remains a strict leaf (`H5-G`), and new kernel/webui logic goes in dedicated sibling files to protect monolith `H5-F` ceilings (`internal/ci/slop.go:64-70`: `kernel.go` `1960/2015`, `main.go` `559/615`, `hooks.go` `400/415`, `webui.go` `1066/1115`, `workspace_lifecycle.go` `1056/1075`).

---

## 5. Architecture & Closure Trade-Off Analysis

### 5.1 Data Model Options

| Option | Verdict | Rationale |
|---|---|---|
| **Option 1: Pure read-time over `ActiveTask.SourceCardID` + `Ledger`** | **Reject** | Lacks `CardContentAt` (cannot distinguish post-launch inbound replies from `LinkDraftOffer`/`Snooze`/`Undo` revision bumps), leaves `Route to task` invisible on `Work` (`Ledger` is FIFO-evicted), has no `Unlink` tombstone, and loses link history once tasks rotate to `tasks_archive.jsonl`. |
| **Option 2A: Minimal zero-prose `Links []CardTaskLink` in `task_links.json` + Read-Time `In Progress` Projection** | **Selected** | **Zero new files, zero new lock ranks** (`RankTasks = 75`, already in `H5-C` at `internal/ci/slop.go:24` and ETag fingerprint slot `fp[18]` at `internal/webui/needs_me_http.go:142`), zero new persisted `OutboxItem.Status`, zero tainted bytes stored, unifies `spawned` (1:1) and `routed` (N:1), survives hot→cold archive rotation, and is immune to `stop.go:323-350` field rebuilds. |
| **Option 2B: `CardTaskLink` + Persisted `OutboxItem.Status = "delegated"`** | **Reject** | Creates dual-write split-brain across `RankOutbox (60)` and `RankTasks (75)`, requires touching `Classify` / `AddWithOptions` / `sweep` / RSI grading switches, and leaves ghost statuses when tasks compact or reopen. |
| **Option 3: First-class `Workstream` / `Matter` entity** | **Reject** | Already rejected in RFC-0040 §4.1; adds a new lock rank, overlaps `Goal` and `LivingSpace`, and creates a 3-way sync hazard. |

### 5.2 Solving "Interactive Chat Never Ends" (0-LLM Deterministic Closure Signals)

Unreliable LLM `Stop`-hook completion heuristics are **rejected** because false closure destroys user trust in `Needs Me`. Instead, four deterministic Ring-0 mechanisms eliminate double-clicking across every real workflow:

| Mechanism | Trigger | Guardrails | Effect |
|---|---|---|---|
| **1. Immediate `t = 0` Triage Relief** | `Start task` / `Route to task` | `latestInboundContentAt(card) <= link.CardContentAt && !HasLivePendingProposal` | Card immediately leaves `Action Required (N--)`. `Start task` projects into uncounted `In Progress (k)` + `Work` origin strip; any new inbound reply or cross-thread append (`latestInboundContentAt > CardContentAt`) or staged `READY TO SEND` draft immediately re-promotes it to `Action Required` (immune to `LinkDraftOffer`/`Snooze`/`Undo` revision bumps). |
| **2. Positive-Only Reverse Sidebar Archive (`2A-Smart`)** | 60s `monitorTicker` via `ResolveTopLevelTrajectories` (`sidebar_sync.go:461-494`) | Positive `hasSum && sum.Annotations.Archived == true` ONLY (zero missing-summary deletion inference, zero worktree deletion), `!isTrajectoryBusy`, `!FrontDesk`, no pending `hq reopen`, `ArchivalStatusTimestamp >= task.LastUpdatedAt` | **`TurnCount >= 2` + `ask` + all Task→Card guards:** marks task `completed` (`SidebarArchived = true`) and settles card (`sidebar_archived:<slug>`, undoable/reopenable). **`TurnCount <= 1` (abandoned kickoff) or `wait:`/`ws:`:** marks task `archived` locally and re-promotes card with `"Task archived (no reply) · Done?"`. |
| **3. Tier-0 & `SIGN` Back-Propagation** | 60s `ReconcileCardTaskLinks` sweep (or post-settle) | Strictly 1:1 `spawned` task + `!Pinned` + clean/no worktrees & workspaces + no other active links + `!isTrajectoryBusy` | External closure (owner replied, PR merged, issue closed, `SIGN` draft approved, workspace cleared, wait replied) sets the clean 1:1 task to non-destructive `Status = "completed"` (retaining the 24h `CompactTasks` sidebar grace period). |
| **4. Guarded 1-Click Paired `Done` / `Complete` (`3A`)** | Desktop `:4242`, Mobile `:4244` (offline-safe), or guarded human `hq complete` | Same 4-check safety guardrail on Card→Task; `CloseIfFresh` (`CardContentAt`) + `RT-9` + sibling/in-flight checks on Task→Card | 1 click on *either* surface closes *both* cleanly with `[Undo]` restoring both (plus `⋯ → Done (keep task open)` escape hatch). Dirty/pinned/multi-card tasks stay open with an honest toast. |

**Why passive 48h `CompactTasks` must NEVER auto-close cards:** A Friday 5 PM launch untouched until Sunday 5 PM hits 48 hours over a normal weekend. Passive dormancy compaction archives only the clean dormant task (recording `compact_dormant_idle` for `TurnCount <= 1` vs `compact_dormant` for `TurnCount >= 2` so status survives cold archive rotation) so the card resurfaces cleanly rather than silently vanishing.

---

## 6. Locked Owner Decisions Carried Into RFC-0046

All product trade-offs were explicitly locked for [RFC-0046](../design/0046-card-task-lifecycle-linkage.md):

1. **`t = 0` Placement (`1A`):** Uncounted **`In Progress (k)`** collapsible drawer in `Needs Me` (rendered only when `k > 0`; auto-expanded on Desktop when `N == 0 && k <= 3`, collapsed when `N > 0` and on Mobile `<= 640px`) paired with bidirectional `Work` tab linkage (`From Needs Me` on 1:1 tasks + unified collapsed `Linked items (N)` for routed/filed items on N:1 tasks).
2. **Reverse Sidebar Archive (`2A-Smart`):** Positive-only `Annotations.Archived == true` (never inferred deletion, never deleting worktrees); auto-settles clean 1:1 `ask` cards when `TurnCount >= 2` (guarded by `CloseIfFresh` against `CardContentAt`, `RT-9`, sibling, and in-flight checks) and re-promotes `TurnCount <= 1` or `wait:`/`ws:` cards with `"Task archived (no reply) · Done?"`.
3. **Manual `Done` Cascade (`3A`):** Guarded 1-click paired closure on clean, unpinned 1:1 `spawned` tasks (non-destructive `Status = "completed"`, `[Undo]` restoring both, `⋯ → Done (keep task open)` escape hatch, honest toast when guardrails keep a heavyweight task open).
4. **Tier-0 / Approval Back-Propagation (Path 3):** Idempotent 60s `kernel.ReconcileCardTaskLinks` transitions clean 1:1 `spawned` tasks to `Status = "completed"` when their linked card/surface settles externally or via `READY TO SEND` approval, preserving the existing 24h `CompactTasks` sidebar-archive grace period.

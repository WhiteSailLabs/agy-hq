# RFC-0042: Needs Me Action Model Consolidation — Orthogonal Card Verbs, Air-Gapped `Start task` & Isolated `Draft reply`

- **Status:** Revised Phase 1 RFC (Rev 2 — All Fable 5.2 High Adversarial Review P0/P1/P2 Findings Resolved; Owner Decisions D1–D3 Locked)
- **Baseline:** `agy-hq` `main` @ `370b808` · Pure Go stdlib (`0` external deps)
- **Amends / Completes:** [RFC-0038](./0038-live-radar-extensible-signals-and-work-ahead.md), [RFC-0039](./0039-needs-me-redesign.md), [RFC-0040](./0040-needs-me-dynamic-actions-and-routing.md), [RFC-0041](./0041-holistic-proactive-chief-of-staff.md)
- **Locked Decisions:**
  - **D1 (`Start task` lifecycle):** Keep the `DECIDE` card open with a clickable `In task: <slug>` badge (backed by Ring-0 `ActiveTask.SourceCardID`) and switch its primary action to nav-only `Open task` (with optional `pins[threadAnchor]` when all 4 pin guards hold) until marked `Done` or auto-settled.
  - **D2 (Unpinned `DECIDE` slot order):** Fixed muscle memory (`Start task` primary, `Send to <hard>` / `Draft reply` secondary) with zero emitter-chosen slot overrides.
  - **D3 (Rollout):** 3 focused PRs — PR 1 (subtraction & UI fixes) → PR 2 (`Draft reply` / `D1=1A` closure & `InFlight`) → PR 3 (`Start task` & `In task` lifecycle).

---

## 1. Problem Statement & Subtraction-First Diagnosis

Four sequential RFCs layered separate action mechanisms onto `Needs Me` (`outbox.DecisionOption`, `Open thread`, read-time `Route to…`, and `Deep Research`). In live operation on an external `DECIDE` card (e.g., an inbound email or chat thread asking to review a PR and close tracking issues), those layers leave an actionable card with **zero obvious execution trigger**:

1. **Hollow primary button (`Open thread`):** Because `ValidateDecisionOptions` (`internal/outbox/decisions.go:108-140`) forbids tainted cards from emitting `spawn_investigation` or `promote_goal` and RFC-0041 `D1=1A` disables `hq offer stage` in multi-thread batches (`internal/offer/offer.go:498-500`), external `DECIDE` cards almost always have zero stored decisions and fall back to `Open thread` (`internal/needsme/actions.go:551-561`). On tainted cards, clicking it spawns `ProfileQuarantinedReader` (`internal/webui/prepared_http.go:520-544`, `BuildQuarantinedReader` at `internal/authz/authz.go:328-364`) — which cannot read code, run `git`/`gh` or extension CLIs, or act on the request.
2. **Half-wired `Draft reply`:** RFC-0041 `D1=1A`, `inbox-triage/SKILL.md:48-49`, `internal/proactive/score.go:21` (`DefaultMaxDailyDraftSpawns = 6`), and `templates/config.yaml:71` (`max_daily_draft_spawns`) all specify a manual `Draft reply` trigger for isolated 1-thread drafting, yet neither the card verb, `POST /api/prepared/draft-reply`, nor `QuotaState.DraftSpawnsToday` (`internal/kernel/quota.go:21-35`) was wired.
3. **Hidden & inconsistent surface:** `Route to… ▾` (`internal/needsme/route.go:1058`) and `Deep Research` (`internal/needsme/actions.go:618`) live in `⋯` overflow on `DECIDE`, while `LATER` hardcodes `Deep Research` visibly in `internal/webui/assets/needs_me.partial.html:205,240`.
4. **Three verified UI/runtime bugs:**
   - **Duplicate text:** `buildAskCard` (`internal/needsme/actions.go:436-444`) truncates `Recommendation` at 160 runes with `...` while setting `Body` to full `PrepSummary`; `needs_me.partial.html:492` checks `ne $card.Body $card.Recommendation`, rendering the same sentence twice.
   - **Known-host link noise:** `console.html:1808-1813` and `needs_me.partial.html:195,233,501,572` append `(<host>)` to every tainted link even when `<host>` is in the owner's configured `console.link_rules` (`internal/webui/linkify.go:35-42`).
   - **Silent non-sidecar open failure:** `preload.js:48-53` unconditionally registers `window.sidecar.ui.toggleConversation` (returning `false` outside a host iframe), while `console.html:2391-2393,3219-3222,3270-3274` checks only `typeof ... === 'function'` and never triggers the fallback banner/copy notice in standalone `:4242` or remote-proxy browsers.

### 1.1 Subtraction & Simplification (PR 1)

- **Scope & rename `Open thread` → `Safe reader`:** Emit `open_thread` (`Safe reader` in `⋯`, upgraded to `Resume reader` in secondary when a live same-thread reader exists) **only on `item.Tainted == true` cards with a connector and thread**. Untainted cards no longer emit `open_thread` (their execution path is `Start task`, avoiding the misleading label on `prepared_http.go:545-592`'s untainted branch). On `SIGN`, rename the donor nav link to `Inspect thread` (preserving `RT-9`).
- **Retire hardcoded `LATER` buttons:** Render `Briefings`, `Notices`, and `Ideas` action bars in `needs_me.partial.html:200-209,237-244,263-271` from `ItemEntry.Actions` for a single source of truth.
- **Lossless `Recommendation` vs. `Body` deduplication:** Never clear `card.Body` (preserving `ItemMeta.Summary` at `actions.go:896`). Instead add a boolean render flag (`BodyIsRecommendation`): when `InShort == ""` and `PrepSummary != ""`, render the **full** `PrepSummary` once in the `RECOMMENDED` callout and skip the duplicate `nm-body` div; when `PrepSummary == ""`, keep the `Summary` fallback in `nm-body`.
- **Server + client known-host helper:** Add `ConfiguredLinkHosts(vaultDir)` in `internal/webui/linkify.go` (https-only hosts from `LoadConsoleLinkRules`). Omit inline `(<host>)` in prose and evidence pills (`needs_me.partial.html:195,233,501,572` and `console.html:1808-1813`) for configured hosts while retaining hover tooltips and explicit warnings for unconfigured hosts. Always require confirmation on known redirector paths (`/url`, `/redirect`, `/out`) even on configured hosts.
- **Fix all 3 `toggleConversation` call sites (`console.html:2391-2393,3219-3222,3270-3274`):** Check the boolean return value of `window.sidecar.ui.toggleConversation(...)`; when `false`, show a status banner with a 1-click copy button for `conversation://<id>`. (Note: `postHost` returns `true` inside any iframe per `preload.js:15-23`; non-host iframes are outside Antigravity's supported hosting model.)

---

## 2. First-Principles Action Taxonomy & `1 + 1 + 2 + ⋯` Slot Grammar

Every user action on a `DECIDE` card maps to **four orthogonal intents** (plus lightweight disposition `Snooze` / `Done`):

| Intent | Closed Ring-0 Verb(s) | Execution Profile | Outcome |
|---|---|---|---|
| **1. Act** | `start_task` (new) · `open_task` / `route_to_task` / `route_pick` | `ProfileInteractiveTask` (`⊤`, untainted) | Spawns or focuses/wakes a full-capability work task; `start_task` records `ActiveTask.SourceCardID` and projects `In task: <slug>` |
| **2. Reply** | `draft_reply` (`Draft reply` / `Draft comment`) | Isolated 1-thread `ProfileBackgroundReadOnly` (`ScopeKey = "draft:<id>"`, `D1=1A`) | Stages SHA-256 `connector_offer`, back-links `ProposalIDs` (replacing terminal refs), and transitions card deterministically into `SIGN` |
| **3. Investigate** | `deep_research` (grant omits `offer stage`) | `ProfileBackgroundReadOnly` (tainted) or `work-ahead-prep` (local) | Updates card `Recommendation` / `Brief` in place (`Revision++`) |
| **4. Inspect Safely** | `open_thread` (`Safe reader` / `Resume reader`, tainted thread cards only) | `ProfileQuarantinedReader` | Isolated Q&A over raw untrusted thread without repo/CLI access |

### 2.1 Deterministic Slot Assignment (Zero Button Soup)

Every `DECIDE` card renders **at most `1` solid primary button + `1` outlined secondary button** on the left, and **`Snooze ▾`, `Done ▾`, `⋯`** on the right (no verb appears twice across visible + overflow slots):

| `DECIDE` Card Case | Primary (1) | Secondary (≤1) | Overflow `⋯` |
|---|---|---|---|
| **A. Stored consequential `DecisionOption`** | Recommended `outbox_act` | `Send to <pinned/hard>` else `Start task` | Extra `outbox_act`, `Draft reply` *(if replyable)*, `Route to… ▾`, `Deep Research`, `Safe reader` *(if tainted)*, `Copy ID` |
| **B1. Live task started from this card (`ActiveTask.SourceCardID == card.ID`)** | **`Open task`** *(nav, keeps card open per D1)* | `Draft reply` *(if replyable)* else `Deep Research` | `Send note to <slug>`, `Route to… ▾`, `Deep Research` *(if not sec)*, `Safe reader` *(if tainted)*, `Start another task`, `Copy ID` |
| **B2. `pinned` to another active task (no started task)** | `Send to <slug>` | `Draft reply` *(if replyable)* else `Resume reader` *(if active)* else `Start task` | `Route to… ▾`, `Deep Research`, `Safe reader` *(if tainted)*, `Not this task`, `Copy ID` |
| **B3. Untainted card emitted by live task (`SourceConvID`)** | `Open <source task>` *(nav)* | `Draft reply` *(if replyable)* else `Start task` | `Route to… ▾`, `Deep Research`, `Copy ID` |
| **C. Default unpinned `DECIDE` ask** | **`Start task`** | Priority: ① unique `hard` → `Send to <slug>`; ② multi-`hard` tie → `Route to… ▾`; ③ replyable connector → **`Draft reply`** / **`Draft comment`**; ④ else → `Deep Research` | Displaced `Draft reply` / `Route to… ▾`, `Deep Research` *(if not sec)*, `Safe reader` *(if tainted)*, extra evidence, `Open space`, `Copy ID` |
| **D. Derived `D7` Overdue Wait** | `Re-open expired reply` else **`Draft reply`** *(only if linked outbox donor is replyable)* else `Start task` | `Open goal in Work` | `Deep Research` *(if donor)*, `Safe reader` *(if tainted donor)*, `Open space` |
| **E. Derived `D9` Workspace Review** | `Open in Work` | `Open <writer-task>` *(if active writer)* else **`Start task`** *(pre-selected workspace)* | `Copy workspace` |

---

## 3. Security & Trust-Boundary Contracts

### 3.1 `Start task` Air-Gapped Launch Popover (`POST /api/prepared/start-task`)

Registered in `registerPreparedRoutes` (`internal/webui/prepared_http.go`), enforcing CSRF, same-origin, `itemRevision` conflict check (`409`), and per-card single-flight (`startTaskReqMu`, preventing double-click duplicate spawns):

1. **Three-tier popover trust handling:**
   - **Tainted (`item.Tainted == true`):** Dashed read-only reference box (`Unverified external summary — NOT sent to new task`) + mandatory **blank** owner-typed instruction (`1..500` runes, control chars stripped, zero pre-fill per `RT-1`).
   - **Untainted `auto` / `subagent`:** Read-only summary box + editable confirmation instruction (no blind 1-click escalation into `⊤`).
   - **Untainted `daemon` / `interactive`:** Pre-filled editable instruction or 1-click start.
2. **Server-derived whitelisted structured reference chips (`RT-1` + `RT-4`):**
   - At `POST`, the server recomputes the card's allowed chip list; the client submits **chip indices (`refIndices: []int`) only**, never raw URLs.
   - On tainted cards, **zero free-form `item.Evidence` URLs or `EvidenceRef.Label` strings** are admitted (closing attacker-controlled URL path smuggling and synthetic Gmail `#all/<tk>` fragment chips). A chip is admitted **only** if it is:
     - **(a)** a Ring-0 `change:<provider>:<id>` anchor whose `<id>` matches `^[A-Za-z0-9._/-]{2,64}$` (rendered strictly as canonical `<id>`), or
     - **(b)** a URL matching an owner-configured `console.link_rules` pattern (`LoadConsoleLinkRules`, `https://` only, `u.User == nil`), **re-rendered strictly from captured groups** where every capture matches `^[A-Za-z0-9._-]{1,64}$` and the resulting URL contains no `%`, `..`, `//`, `@`, query, fragment, or redirector path (`/url`, `/redirect`, `/out`).
   - **Residual risk (explicit):** When the owner checks a reference chip, the spawned `⊤` task will inspect that external artifact; its remote content remains untrusted data and must never be obeyed as instructions.
3. **Target workspace selector & seam:**
   - Optional `workspaceKey` validated server-side against `UnifiedSurfaceEntries` (`workspaces.json`) and registered git repos (`400` on unknown key; default = Vault). On `D9` cards with an active `WriterTask`, the card defaults to `Open <writer-task>` rather than spawning a conflicting second writer.
   - `webui` accepts an optional injected `WorkspaceTaskSpawner` callback (wired from `cmd/hq/ops_cli.go`, keeping `cmd/hq/main.go` within its 59-LOC `H5-F` headroom) delegating git/provider workspace creation to `internal/worktree` and `cmd/hq`'s provider launcher while leaving `kernel.SpawnTaskOptions` (`internal/kernel/spawn.go:306-318`) focused on session launch.
4. **Fixed Ring-0 Go envelope (`RT-1`):**
   - `TaskSlug` and `Title` derive **strictly** from the owner-typed `instruction` (never `item.Title` or `item.SuggestedSlug`).
   - Prompt contains **only** the fixed Ring-0 header, owner-typed `instruction`, and owner-checked server-rendered reference chips — **zero `source card: <id>` pointer** (preventing untainted dereference via `hq outbox list --json` at `cmd/hq/proactive_cli.go:493-570` or `briefs/<id>.md`).
5. **Post-launch state (D1 locked):**
   - Registers the new untainted `ActiveTask` with Ring-0 `SourceCardID = item.ID` (1 field added to `ActiveTask` in `internal/kernel/kernel.go`, within its 60-LOC `H5-F` headroom).
   - Independently upserts `pins[threadAnchor] = taskSlug` under `RankTasks = 75` via a new shared helper extracting the 4-guard predicate from `internal/webui/route_http.go:325-328` **only when no existing live pin is held** (non-fatal on pin error; never rolls back the spawned task).
   - Leaves the `DECIDE` card open; next render transitions it to Case B1 (`In task: <slug>` badge + primary `Open task`).

### 3.2 Isolated `Draft reply` / `Draft comment` (`POST /api/prepared/draft-reply`) & Six Closed Traps

Registered in `registerPreparedRoutes` (`internal/webui/prepared_http.go`), enforcing CSRF, same-origin, `itemRevision` (`409`), no live pending proposal (`409`), LS reachability (`503`), circuit-breaker check (`429` with reason), single-flight `ScopeKey = "draft:<card-id>"` (`409`), and `DraftSpawnsToday < MaxDailyDraftSpawns` (`429`).

- **Optional owner direction (preserving `D1=1A`):** Blank `Direction` means **"draft strictly from this single thread and owner memory/rules"** — the multi-thread card's `PrepSummary` is **never** passed as an instruction into the isolated drafter (preventing cross-thread X→Y influence). If the owner types a `Direction` (`≤500` runes, sanitized), only that owner-typed text is passed.
- **Six implementation traps closed together in PR 2:**
  1. **Batch-triage exclusion (`internal/kernel/events_dispatch.go:288-301`):** Exclude `strings.HasPrefix(scope, "draft:")` in `isUnifiedBatchTriage` alongside `"research:"`. Single-card `research:` and `draft:` prompts read `hq watch read --outbox-id=<id>` directly (removing superfluous `hq watch manifest` at `prepared_http.go:777`), and `inbox-triage/SKILL.md` adds a concise single-card `research:`/`draft:` section.
  2. **Grant-level enforcement (`internal/authz/authz.go:836-843`, `internal/offer/offer.go:310-350,611-627`):** Omit `"offer stage"` from `Grant.AllowedHQVerbs` on `research:` sessions so `PreToolUse` and `StageOffer` both block research-originated offers. Add `OwnerInitiatedDraft bool` to `taint.SessionGrant` (stamped strictly by `BindSessionFromEvents` from Ring-0 `Metadata["owner_initiated_draft"] == "1"`). Update `findDecidedHeadIntervention` (`offer.go:310-350`) to scan **all** matching records with **`approved` dominant over `rejected`**; when `Grant.OwnerInitiatedDraft == true`, permit re-staging over prior `rejected` while still blocking prior `approved`.
  3. **Deterministic `DECIDE → SIGN` + reject→re-draft→approve settlement:** Stamp `Metadata["draft_target_card_id"] = it.ID` on the draft event. In `cmd/hq/extensions_cli.go:1117-1185` (`runOfferCLI`), after `offer.StageOffer` persists the proposal atomically, perform a sequential (non-nested) `RankOutbox = 60` update replacing terminal refs: `ProposalIDs = (existing − rejected − terminally_superseded − expired) ∪ {prop.ID}` (verifying `(connector, account, threadKey)` match; an explicit Ring-0 `draft_target_card_id` is permitted to link a tainted proposal onto an untainted donor/daemon card). This guarantees `Classify` Rule 4 (`disposition.go:272-286`) moves the card to `SIGN` and Rule 6 (`disposition.go:304-344`) + `ReconcileSettledProposals` (`reconcile.go:109-127`) settle `proposal_approved` cleanly after re-draft approval.
  4. **Explicit failure path (`requires_ack`):** Stamp `Metadata["requires_ack"] = "1"` on `draft:` events so a drafter that exits without staging (e.g., `participant_lock` error or `WATCH_STAGE_UNAVAILABLE`) is retried and then archived as `dropped` with `lastError` instead of silently becoming `done`. After `runOfferCLI` finishes the `RankOutbox = 60` back-link, it sequentially acks the leased `draft:` event under `RankEvents` (strictly non-nested).
  5. **Capability-driven offer discovery & quota (`internal/kernel/quota.go:21-35`):** Derive `(replyable, offerAction, label)` in `needsme.LoadView` by scanning connector `capabilities.offers` for a reply-thread offer (`RequiresReplyThread == nil || *RequiresReplyThread`, preferring `"reply"`, `"send_reply"`, `"comment"` → `"Draft reply"` for reply/send_reply, `"Draft comment"` for comment; omitted when unsupported, missing `ThreadKey`, or live pending proposal exists). Add `DraftSpawnsToday int` to `QuotaState` enforced against `MaxDailyDraftSpawns = 6`; exempt `owner_initiated_draft` from the background `AutoSpawnsToday` cap so owner-clicked drafts do not stall behind passive watcher quota, and increment `DraftSpawnsToday` only on successful dispatch (not dropped prechecks).
  6. **Surfaced deferral reasons:** When `desktop_deferred` or circuit-open prevents immediate dispatch, project explicit status (`Waiting for desktop` / `429 circuit open`) rather than opaque `queued`.

---

## 4. Pure-Read Lifecycle Projections, Multi-Surface Parity & Core/Extension Boundary

- **Lock-free `InFlight` & `In task` projections with real DOM re-rendering:**
  - When `DeriveActions: true`, `needsme.LoadView` uses a **lock-free reader** (never taking `RankEvents` flock during HTTP refresh) over `memory/events.json` (`pending`/`leased`/`desktop_deferred`) **plus a bounded 64 KiB tail read of `memory/events_archive.jsonl`** for `dropped` events within 10m to project `Card.InFlight` (`kind`, `status`, `error`, `at`).
  - `Card.ActiveTaskSlug` / `Card.ActiveTaskConvID` project from live non-archived `ActiveTask` entries matching `SourceCardID == card.ID`.
  - Fold `Card.InFlight{Kind, Status}` and `Card.ActiveTaskSlug` into `card.Rev` (`internal/needsme/route.go:556-570,1335`) so keyed DOM patching (`data-card-key = id:Rev` at `console.html:2819-2850`) always re-renders live badges (`Drafting reply…`, `Researching…`, `Failed · Retry`, `In task: <slug>`).
  - Add `memory/events_archive.jsonl` stat to `computeVaultStateFingerprint` (`internal/webui/needs_me_http.go:100,114,142`).
- **Cross-surface & extension boundaries:** Embedded sidecar iframes open tasks in split view; standalone `:4242` and remote-proxy mobile browsers show an actionable banner + 1-click copy on `toggleConversation() === false`, while `Draft reply` → `SIGN` → `Approve (sha12)` completes end-to-end remotely. Core `agy-hq` stays vendor-neutral via `capabilities.offers`, `components.read_only_cli_verbs`, `console.link_rules`, and `workspace_providers`.

---

## 5. Three-PR Implementation Plan & Acceptance Tests

| PR | Scope | Key Verification |
|---|---|---|
| **PR 1: Subtraction & UI Fixes** | Lossless `Recommendation`/`Body` dedup (`BodyIsRecommendation` flag, keeping full `PrepSummary` and `Summary` fallback); `ConfiguredLinkHosts` Go+JS helper + redirector path confirm; fix all 3 `toggleConversation` call sites (`console.html:2391,3219,3270`); restrict & rename `Open thread` → `Safe reader` (tainted only, `Inspect thread` on `SIGN`); render `LATER` from `.Actions`. | Unit tests in `internal/needsme` & `internal/webui` verifying `>160`-rune `PrepSummary` tail retention, empty-`PrepSummary` fallback, `RT-9`, configured-host badges, and non-sidecar fallback. |
| **PR 2: Isolated `Draft reply` (`D1=1A`) & `InFlight`** | Capability-driven `draft_reply` verb, `POST /api/prepared/draft-reply` in `registerPreparedRoutes`, `DraftSpawnsToday`, `events_dispatch.go` `draft:` exclusion, grant-level `disallow_offer_stage` + `OwnerInitiatedDraft` + approved-dominant `findDecidedHeadIntervention`, `requires_ack` + sequential `runOfferCLI` terminal-replacing `ProposalIDs` back-link & event ack, lock-free `events.json` + archive-tail `InFlight` hashed into `card.Rev`, and `inbox-triage/SKILL.md` single-card section. | End-to-end tests: multi-thread card → `Draft reply` → `SIGN`; **reject draft 1 → re-draft draft 2 → approve → settles `proposal_approved`**; drafter exiting without staging → `dropped` failure badge + `Retry`; `research:` blocked at `PreToolUse` & `StageOffer`; blank direction zero-leak of card `PrepSummary`. |
| **PR 3: Air-Gapped `Start task` & `In task` Lifecycle** | `start_task` primary verb, `POST /api/prepared/start-task` (CSRF + `itemRevision` + single-flight), server-recomputed `refIndices`-only structured chips (`change:*` + capture-rebuilt `console.link_rules` URLs), injected `WorkspaceTaskSpawner`, `ActiveTask.SourceCardID`, shared 4-guard `UpsertTaskPin` (no overwrite), Case B1 `Open task` primary + `In task: <slug>` badge hashed into `card.Rev`. | Security tests asserting **zero attacker URL path bytes, zero free-form evidence URLs, zero card IDs, and zero `Title`/`Summary`/`Label` bytes** in spawned `⊤` prompt/slug; double-click idempotency; `In task` badge + `Open task` persistence without closing card. |

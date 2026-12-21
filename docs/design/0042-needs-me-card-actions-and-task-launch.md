# RFC-0042: Needs Me Action Model Consolidation — Orthogonal Card Verbs, Air-Gapped `Start task` & Isolated `Draft reply`

- **Status:** Proposed Phase 1 RFC (Owner Decisions D1–D3 Locked — Ready for Final Skim & 3-PR Implementation)
- **Baseline:** `agy-hq` `main` @ `370b808` · Pure Go stdlib (`0` external deps)
- **Amends / Completes:** [RFC-0038](./0038-live-radar-extensible-signals-and-work-ahead.md), [RFC-0039](./0039-needs-me-redesign.md), [RFC-0040](./0040-needs-me-dynamic-actions-and-routing.md), [RFC-0041](./0041-holistic-proactive-chief-of-staff.md)
- **Locked Decisions:**
  - **D1 (`Start task` lifecycle):** Keep the `DECIDE` card open with a clickable `In task: <slug>` badge and auto-pin `pins[threadAnchor] = taskSlug` (until marked `Done` or auto-settled).
  - **D2 (Unpinned `DECIDE` slot order):** Fixed muscle memory (`Start task` primary, `Draft reply` / `Send to <hard>` secondary), preserving `RT-2` so untrusted content never reorders buttons.
  - **D3 (Rollout):** 3 focused PRs — PR 1 (subtraction & UI bug fixes) → PR 2 (`Draft reply` / `D1=1A` closure) → PR 3 (`Start task` & live in-flight projections).

---

## 1. Problem Statement & Subtraction-First Diagnosis

Four sequential RFCs layered separate action mechanisms onto `Needs Me` (`outbox.DecisionOption`, `Open thread` quarantined reader, read-time `Route to…`, and `Deep Research`). In live operation on an external `DECIDE` card (e.g., an inbound email or chat thread asking to review a PR and close tracking issues), those layers leave an actionable card with **zero obvious execution trigger**:

1. **Hollow primary button (`Open thread`):** Because `ValidateDecisionOptions` (`internal/outbox/decisions.go:108-140`) forbids tainted cards from emitting `spawn_investigation` or `promote_goal` and RFC-0041 `D1=1A` disables `hq offer stage` in multi-thread batches (`internal/offer/offer.go:498-500`), external `DECIDE` cards almost always have zero stored decisions and fall back to `Open thread` (`internal/needsme/actions.go:551-561`). Clicking it spawns a `ProfileQuarantinedReader` (`internal/webui/prepared_http.go:520-544`, `internal/authz/authz.go:290-322`) that cannot read code, run `git`/`gh` or extension CLIs, or act on the request.
2. **Half-wired `Draft reply`:** RFC-0041 `D1=1A`, `inbox-triage/SKILL.md:48-49`, `internal/proactive/score.go:21` (`DefaultMaxDailyDraftSpawns = 6`), and `templates/config.yaml:71` (`max_daily_draft_spawns`) all specify a manual `Draft reply` trigger for isolated 1-thread drafting, but neither the card verb, `POST /api/prepared/draft-reply`, nor `QuotaState.DraftSpawnsToday` (`internal/kernel/quota.go:21-35`) was wired.
3. **Hidden & inconsistent surface:** `Route to… ▾` (`internal/needsme/route.go:1058`) and `Deep Research` (`internal/needsme/actions.go:618`) live in `⋯` overflow on `DECIDE`, while `LATER` hardcodes `Deep Research` visibly in `internal/webui/assets/needs_me.partial.html:202`.
4. **Three verified UI/runtime bugs:**
   - **Duplicate text:** `buildAskCard` (`internal/needsme/actions.go:436-444`) truncates `Recommendation` at 160 runes with `...` while setting `Body` to full `PrepSummary`; `needs_me.partial.html:490` checks `ne $card.Body $card.Recommendation`, rendering the same sentence twice.
   - **Known-host link noise:** `console.html:1808-1813` and `needs_me.partial.html:496` append `(<host>)` to every tainted inline link even when `<host>` is in the owner's configured `console.link_rules` (`internal/webui/linkify.go:35-42`).
   - **Silent non-sidecar open failure:** `preload.js:48-53` unconditionally registers `window.sidecar.ui.toggleConversation` (returning `false` outside a host iframe), while `console.html:2391-2393,3270-3274` only checks `typeof ... === 'function'` and never falls back to a copy/notice toast in standalone `:4242` or remote-proxy browsers.

### 1.1 Subtraction & Simplification (Before Adding New Verbs)

- **Demote & rename `Open thread` → `Safe reader`** (moved to `⋯` overflow; promoted to secondary as `Resume reader` only when an active same-thread `ReaderFor` task already exists). On `SIGN`, rename the nav button to `Inspect thread` (preserving `RT-9` zero-mutate invariant).
- **Retire hardcoded `LATER` action buttons** in `needs_me.partial.html:196-209,225-234` and render from `ItemEntry.Actions` for a single source of truth.
- **Deduplicate `Recommendation` vs. `Body`:** Suppress `Body` when `InShort` is empty or equals/prefixes `Recommendation` (normalized whitespace).
- **Tighten link anti-spoofing signal:** Omit inline `(<host>)` in prose for hosts in `configuredLinkHosts` (keeping hover tooltip and redirect checks); keep bold/explicit `(<host>)` warnings for unconfigured external hosts. Always confirm known redirector paths (`/url`, `/redirect`, `/out`) even on configured hosts.
- **Fix standalone/remote `toggleConversation` fallback:** Inspect the boolean return value of `window.sidecar.ui.toggleConversation(...)`; when `false`, show a clear status banner with a 1-click copy action for `conversation://<id>`.

---

## 2. First-Principles Action Taxonomy & `1 + 1 + 2 + ⋯` Slot Grammar

Every user action on a `DECIDE` card maps to **four orthogonal intents** (plus lightweight disposition `Snooze` / `Done`):

| Intent | Closed Ring-0 Verb(s) | Execution Profile | Outcome |
|---|---|---|---|
| **1. Act** | `start_task` (new) · `route_to_task` / `route_pick` (existing) | `ProfileInteractiveTask` (`⊤`, untainted) | Spawns or wakes a full-capability work task; `start_task` pins `threadAnchor` and attaches `In task: <slug>` badge |
| **2. Reply** | `draft_reply` (label `Draft reply` or `Draft comment`) | Isolated 1-thread `ProfileBackgroundReadOnly` (`ScopeKey = "draft:<id>"`, `D1=1A`) | Stages SHA-256 `connector_offer` and transitions card deterministically into `SIGN` |
| **3. Investigate** | `deep_research` (strictly no `offer stage`) | `ProfileBackgroundReadOnly` (tainted) or `work-ahead-prep` (local) | Updates card `Recommendation` / `Brief` in place (`Revision++`) |
| **4. Inspect Safely** | `open_thread` (relabeled `Safe reader` / `Resume reader`) | `ProfileQuarantinedReader` | Isolated Q&A over raw untrusted thread without repo/CLI access |

### 2.1 Deterministic Slot Assignment (Zero Button Soup)

Every `DECIDE` card renders **at most `1` solid primary button + `1` outlined secondary button** on the left, and **`Snooze ▾`, `Done ▾`, `⋯`** on the right (`RT-2` preserved: external input never alters slot order):

| `DECIDE` Card Case | Primary (1) | Secondary (≤1) | Overflow `⋯` |
|---|---|---|---|
| **A. Stored consequential `DecisionOption`** | Recommended `outbox_act` | `Send to <pinned/hard>` else `Start task` | Extra `outbox_act`, `Route to… ▾`, `Deep Research`, `Copy ID` |
| **B. `pinned` to active task** (incl. post-`Start task`) | `Send to <slug>` | `Draft reply` *(if replyable)* else `Resume reader` *(if active)* else `Start task` | `Start task`, `Route to… ▾`, `Deep Research`, `Safe reader`, `Not this task`, `Copy ID` |
| **C. Default unpinned `DECIDE` ask** | **`Start task`** | Priority: ① unique `hard` → `Send to <slug>`; ② multi-`hard` tie → `Route to… ▾`; ③ replyable connector → **`Draft reply`** / **`Draft comment`**; ④ else → `Deep Research` | Displaced `Draft reply` / `Route to… ▾`, `Deep Research`, `Safe reader`, extra evidence, `Open space`, `Copy ID` |
| **D. Derived `D7` Overdue Wait** | `Re-open expired reply` else `Draft follow-up` *(if replyable)* else `Start task` | `Open goal in Work` | `Deep Research`, `Safe reader`, `Open space` |
| **E. Derived `D9` Workspace Review** | `Open in Work` | `Open <writer-task>` else `Start task` *(pre-selected workspace)* | `Copy workspace` |

---

## 3. Security & Trust-Boundary Contracts

### 3.1 `Start task` Air-Gapped Launch Popover (`POST /api/prepared/start-task`)

Pre-filling `item.Title` or `item.PrepSummary` into an untainted `ProfileInteractiveTask` (`⊤`) prompt would allow indirect prompt injection via rubber-stamped confirmation (violating RFC-0040 `RT-1`). `POST /api/prepared/start-task` enforces an **air-gapped popover**:

1. **Visual reference only (never submitted):** For `item.Tainted == true`, the inline popover displays the unverified card summary in a dashed read-only reference box labeled `Unverified external summary (NOT sent to new task)`.
2. **Mandatory human-authored goal (`RT-1`):** Blank textarea requiring `1..500` runes (control characters stripped). **Zero pre-filled external text.** For trusted local cards (`!item.Tainted && emitter ∈ {daemon, interactive}`), an editable pre-fill or 1-click start is allowed.
3. **Whitelisted structured reference chips (opt-in checkboxes, zero untrusted `Label`):**
   - Ring-0 `item.ConnectorAnchors` (`change:*` or `url:host/path`), plus
   - `item.Evidence` URLs satisfying **all** of: `https://` scheme, `u.User == nil`, `hostname ∈ configuredLinkHosts`, with `?query` and `#fragment` stripped before display and submission. Rendered solely as normalized ID/`host/path` (never `EvidenceRef.Label`). Unconfigured external URLs are excluded.
4. **Target workspace selector:** Populated from registered `workspaces.json` entries / local repos (defaulting to the Vault workspace).
5. **Fixed Ring-0 Go envelope & `RT-5` isolation:**
   - `TaskSlug` and `Title` are derived **solely** from the owner-typed `instruction` (never `item.Title` or `item.SuggestedSlug`).
   - Prompt envelope contains only the fixed Ring-0 header, owner-typed `instruction`, owner-checked sanitized reference URLs (marked untrusted external artifacts), and `source card: <id>` with explicit instruction not to invoke `hq watch read` in the workspace task.
6. **Post-launch state (D1 locked):** Spawns via `kernel.SpawnTaskWithOptions` (`TaintOnSpawn: false`), records `pins[threadAnchor] = taskSlug` under `RankTasks = 75` (honoring the existing 4-guard pin checks in `internal/kernel/task_links.go`), leaves the `DECIDE` card open, and projects `In task: <slug>` (clicking opens the task).

### 3.2 `Draft reply` / `Draft comment` (`POST /api/prepared/draft-reply`) & Four Mandatory Code Fixes

Clicking `Draft reply` opens an inline popover displaying the card's `Recommended` direction and an **optional** `Direction (optional, ≤500 chars)` input (blank = follow recommendation). The endpoint validates CSRF, same-origin, `itemRevision`, no live pending proposal (`409`), LS reachability (`503`), single-flight `ScopeKey = "draft:<card-id>"` (`409`), and `DraftSpawnsToday < MaxDailyDraftSpawns` (`429`), then enqueues a strictly single-thread `ProfileBackgroundReadOnly` event (`TaintOnSpawn: true`, `Metadata["connector/account/thread_key"]`, `open_card_ids: it.ID`, `lease_ttl: 5m`, `max_runtime: 10m`).

Four audited implementation traps are closed together in PR 2:

1. **Prevent batch-triage hijack (`internal/kernel/events_dispatch.go:288-301`):** Exclude `strings.HasPrefix(scope, "draft:")` in `isUnifiedBatchTriage` alongside `"research:"`. Single-card `research:` and `draft:` prompts invoke `hq watch read --outbox-id=<id>` directly (dropping the superfluous `hq watch manifest` call in `internal/webui/prepared_http.go:777`).
2. **Allow re-drafting after `Reject draft` (`internal/offer/offer.go:606-618`):** Stamp `Metadata["owner_initiated_draft"] = "1"` from Ring-0 `POST /api/prepared/draft-reply` (unforgeable by tainted workers). In `offer.StageOffer`, when the caller's leased event carries `owner_initiated_draft == "1"`, permit re-staging over a prior `rejected` head intervention while still blocking accidental re-staging over a prior `approved` head.
3. **Deterministic `DECIDE → SIGN` linking (zero orphan cards):** Stamp `Metadata["draft_target_card_id"] = it.ID` on the draft event. After `offer.StageOffer` persists the proposal and releases `RankApprovals`, `cmd/hq/offer_cli.go` performs a sequential (non-nested) `RankOutbox = 60` update appending `prop.ID` to that card's `ProposalIDs` (after verifying matching `Tainted` partition and `(connector, account, threadKey)`). Rule 4 (`internal/outbox/disposition.go:258-277`) then moves the card into `SIGN` deterministically without relying on a second LLM tool call.
4. **Capability-driven offer labels, strict `research:` isolation & quota:**
   - Derive `(replyable, offerAction, label)` in `needsme.LoadView` from connector `capabilities.offers` in priority order `["reply", "comment"]` (`"reply"` → `Draft reply`, `"comment"` → `Draft comment`; omitted when unsupported, missing `ThreadKey`, or a pending proposal exists).
   - Stamp `Metadata["disallow_offer_stage"] = "1"` on `research:` events and enforce it in `offer.StageOffer` so `Deep Research` never stages outbound offers.
   - Add `DraftSpawnsToday int` to `kernel.QuotaState` (`internal/kernel/quota.go:21-35`) enforced against `proactive.Config.MaxDailyDraftSpawns` (`6/day`).

---

## 4. Pure-Read Lifecycle Projections, Multi-Surface Parity & Core/Extension Boundary

- **Zero new stores, zero new lock ranks:** When `DeriveActions: true`, `needsme.LoadView` reads `events.json` once to project `Card.InFlight` (`kind: "research" | "draft"`, `status: "queued" | "running" | "failed"`, `error`, `at` within 10m for failures) and reads `task_links.json` `Pins` + `tasks.json` to project `Card.ActiveTaskSlug` (`In task: <slug>` badge). Because `computeVaultStateFingerprint` (`internal/webui/needs_me_http.go:131`) already watches `events.json` and `tasks.json`, cards update live (`Drafting reply…` → transitions to `SIGN`; `Researching…` → refreshes `Brief`; failure → inline `Retry`).
- **Cross-surface parity:** In embedded sidecar iframes, `Start task` / `In task: <slug>` opens the conversation directly in split view via `window.sidecar.ui.toggleConversation`. In standalone `:4242` and remote-proxy mobile browsers, `toggleConversation` returning `false` triggers a visible banner with 1-click copy, while `Draft reply` → `SIGN` → `Approve (sha12)` completes end-to-end remotely with zero desktop split dependency.
- **Generic Core vs. Extension Packs:** `agy-hq` core remains 100% vendor-neutral via four declarative seams: `capabilities.offers` (`Draft reply`/`Draft comment`), `components.read_only_cli_verbs` (Layer B `hq research` for PRs/issues/docs), `console.link_rules` (known-host allowlist + `Start task` reference chips), and `workspace_providers` (`Start task` workspace selector).

---

## 5. Three-PR Implementation Plan & Acceptance Tests

| PR | Scope | Key Verification |
|---|---|---|
| **PR 1: Subtraction & UI Fixes** | Deduplicate `Recommendation`/`Body`; omit `(<host>)` on `configuredLinkHosts` + confirm redirector paths; fix `preload.js` / `console.html` `toggleConversation` fallback; demote `Open thread` → `Safe reader` (`Resume reader` when active, `Inspect thread` on `SIGN`); render `LATER` from `.Actions`. | Unit tests in `internal/needsme` & `internal/webui` verifying `RT-9`, dedup, link host badge rules, and fallback JS. |
| **PR 2: Isolated `Draft reply` (`D1=1A`)** | Connector-capability `draft_reply` verb (`Draft reply`/`Draft comment`), `POST /api/prepared/draft-reply`, `DraftSpawnsToday`, `events_dispatch.go` `draft:` exclusion, `owner_initiated_draft` prior-reject override, `disallow_offer_stage` on `research:`, Ring-0 `ProposalIDs` back-link, and `Card.InFlight` (`Drafting reply…` / `Researching…`). | Unit + HTTP + E2E tests covering multi-thread card → `Draft reply` → `SIGN` transition, re-draft after `Reject`, `research:` offer block, and quota cap. |
| **PR 3: `Start task` & `In task` Lifecycle** | `start_task` primary verb, Air-Gapped Launch Popover (`POST /api/prepared/start-task`), `RT-1`/`RT-5` fixed Go envelope, whitelisted structured reference chips, workspace selector, auto-`pins[threadAnchor]`, and `In task: <slug>` clickable badge on open `DECIDE` card. | Security tests proving zero attacker title/summary/label/query bytes enter spawned untainted prompt or slug, pin creation, and `In task` badge rendering. |

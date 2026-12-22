# RFC-0045: Proactive Work-Ahead Auto-Drafting, Unified `Needs Me` Action Queue & True 1-Click Execution

- **Status:** Implemented (Rev 3 — Hardened Across Two Rounds of Independent Adversarial Review; PR 1–3 + CUJ-73 Shipped)
- **Date:** `2026-12-21`
- **Baseline:** `agy-hq` `main` @ `08bf4fb` · Pure Go stdlib (`0` external deps)
- **Research Basis:** [Research Audit 37](../research/37_needs_me_work_ahead_and_unified_action_queue_audit.md)
- **Amends / Completes:** [RFC-0039](./0039-needs-me-redesign.md), [RFC-0040](./0040-needs-me-dynamic-actions-and-routing.md), [RFC-0041](./0041-holistic-proactive-chief-of-staff.md), [RFC-0042](./0042-needs-me-card-actions-and-task-launch.md), [RFC-0043](./0043-mobile-console-access.md)

---

## 1. Executive Summary & Product Alignment

RFC-0041 and RFC-0042 solved cross-thread prompt-injection isolation (`D1=1A`), read-only research (`hq research`), and air-gapped task launch (`Start task`), but left `Needs Me` feeling **reactive and pull-based**:

- **Empirical root cause:** In live multi-connector operation, **`83.9%`** of unified `watch:triage` batches (`98.2%` of events) and **`100%` (`4/4`) of `DECIDE` cards** originate in multi-thread batches (`len > 1`). Because `D1=1A` disables `hq offer stage` in multi-thread batches (`internal/offer/offer.go:522-524`) and only the manual half of `"delegate to isolated 1-thread drafter or manual Draft reply"` was built, **`0` auto-staged reply drafts** reached `SIGN` even though daily `DECIDE` volume is only **4–7 cards/day**.
- **UX mismatch:** Owners expect **Proactive Work-Ahead** — when they open `Needs Me`, researched replies are already drafted and ready for **1-click send**, coding/review asks offer **1-click launch**, dissatisfaction on any pre-drafted card offers a **direct 1-flow escape hatch** (`Route to task…`, `Re-draft with note…`, `Start new task…`), and all 2–6 active items sit in **one calm unified list** rather than split across `SIGN` and `DECIDE` section headers.

RFC-0045 delivers **five cohesive upgrades** while preserving **100%** of Ring-0's security invariants (`D1=1A`, `RT-1`, `RT-9`, `S-8`, `MC-5`, `MC-7`, atomic approval claims, non-nested lock ranks, and CI Gates `H1`–`H5-H`):

| Pillar | What Changes | Preserved Security Invariant |
|---|---|---|
| **1. Unified `Needs Me` Queue** | Merge `SIGN` and `DECIDE` sections visually into one prioritized `#nm-action-list` (with zero-free KPI subtitle, restored clickable `InlineEvidence` in donor context, and full `SanitizeStateForMobile` deep-copy of `ActionFeed` + `MetaByID`); keep `LATER` collapsed below | Card-level Ring-0 boundary: `READY TO SEND · Ring-0` badge, solid accent rail, preview above dashed unverified-context divider, constant button labels (`RT-9`), zero mobile PII/path leak (`MC-7`) |
| **2. Ring-0 Auto Single-Thread `draft:` Fan-Out** | Closed 3-value `ActionKind` enum (`reply \| task \| decision`) on `OutboxItem`; Ring-0 automatically enqueues isolated 1-thread `draft:<id>` (`auto_draft: "1"`) under a dedicated 10/day budget with passive-quota headroom reserve, zero-network host-daemon wake, `strict_quarantine` v2 grant fidelity, and clean `StatusDone` (`declined`) exits | `D1=1A` untouched: multi-thread batch never stages offers and passes **zero prose** to drafter; `IsAutoDraftEvent` never gets `Grant.OwnerInitiatedDraft` (cannot override owner rejection); zero `S-8` stdout leakage from `hq outbox add` |
| **3. True 1-Click Execution** | (a) Desktop 1-click `✓ Send reply` / `✓ Send comment` / `✓ Save reply draft` on server-certified Ring-0 payload-verified `DirectApproveEligible` cards (with verified `recipients` rendered visibly above preview and full un-truncated body); (b) Action-kind-aware Primary slot + 1-click static-template `[ Start: <Verb> <Ref> \| ▾ ]` on unambiguous validated refs | Exact 64-hex SHA-256 on `/api/approve`; arbitrary/non-reply/PII-flagged/unpreviewed/brand-new-recipient cards keep desktop confirmation; Mobile ALWAYS requires WebAuthn Passkey (`MC-5`); zero tainted prose enters `⊤` tasks (`RT-1`) |
| **4. Ready-to-Send Escape Hatches** | Hydrate `MetaByID` for `DispSignoffContext` donors (with filtered `effectivePendSet`); upgrade Ready-to-Send `⋯` to row-scoped & group-scoped constant-label menus (`Route to task…`, `Re-draft with note…`, `Start new task…`, `Copy proposal ID`) backed by failure-safe `discardProposalIds` and atomic `os.Rename` rejection claims | Constant labels (`RT-9`, zero `mutate` verbs in `SignCard.Actions`); ownership + completeness verification on `discardProposalIds`; delivery/spawn executes **before** discarding draft on `route`/`start-task`; atomic claim closes concurrent-approve TOCTOU; zero nested locks |
| **5. Card Freshness & Draft Reconciliation** | Fix false-positive `ContextUpdated` (timestamp-based `> prop.CreatedAt`, never `Revision > 1`); render deduplicated `Latest update` visibly under frozen `PrepSummary`; auto-reconcile stale `connector_offer` drafts via `"reconciled_external"` on verified Tier-0 `owner_replied_after` before `SettleCard` | RFC-0041 B5.3 cross-thread immutability intact; auto-reconcile requires real server timestamp (never fabricated `now`), `outboundItemID != expectedHeadItemId`, and clock-skew guard; zero RSI noise inflation |

---

## 2. Pillar 1: Unified `Needs Me` Action Queue (Retiring Dual `SIGN` / `DECIDE` Sections)

### 2.1 Data Model, Backward Compatibility & Mobile Sanitization (`MC-7`)

Keep all existing fields on `needsme.View` (`SignGroups`, `Decide`, `TimedOut`, `Stale`, `Counts.{S,A,N,U,K,L,M}`) unchanged so existing Go/JSON/Ops/Mobile callers continue inspecting exact proposal vs. obligation counts, and keep `BuildOpenCardIndex` (`internal/needsme/needsme.go:1088,1131`) and `WouldRouteRow.Lane` using `"SIGN"` / `"DECIDE"` / `"LATER"` for `inbox-triage` and Ops diagnostics compatibility.

Add a pre-sorted presentation projection built strictly **at the end of `LoadView`** (after `deriveViewRouting` finishes enriching `SignGroups` and `Decide`):

```go
// ActionFeedItem represents one top-level card in the unified Needs Me action queue (RFC-0045).
type ActionFeedItem struct {
    Kind      string     `json:"kind"` // "sign_group" | "card"
    ID        string     `json:"id"`   // exact DOM data-card-id: grp.Rows[0].ID (single), grp.ID (multi), or card.ID
    Urgent    bool       `json:"urgent,omitempty"`
    SignGroup *SignGroup `json:"signGroup,omitempty"`
    Card      *Card      `json:"card,omitempty"`
}
```

**Mandatory Mobile Sanitization (`internal/webui/mobile_sanitize.go`, closing P0 `MC-7`):**
1. Deep-copy `in.NeedsMeView.SignGroups` into sanitized `groups` (scrubbing `DisplayCommand`, blanking `BodyPreview` when `strictRedacted && len(r.RiskFlags) > 0`, and forcing **`cr.DirectApproveEligible = false`** on every mobile copy as defense-in-depth for `MC-5`), and shallow-copy `in.NeedsMeView.Decide`.
2. Rebuild `nmv.ActionFeed = needsme.BuildActionFeed(nmv.SignGroups, nmv.Decide)` directly from the already-sanitized `nmv.SignGroups` + `nmv.Decide` slices — **NEVER** re-bind by `ActionFeedItem.ID` (`p.ID` ≠ `SignGroup.ID` `"sg-" + p.ID`) or retain pointers into the cached desktop `in.NeedsMeView.SignGroups`!
3. Deep-copy `in.NeedsMe.MetaByID` into a new map, scrubbing `WSKey` via `opaqueWorkspaceOptionKey` and applying `scrubPathText` to `Title`/`Summary` (omitting `Summary` when `strictRedacted` and linked to a `RiskFlags` proposal).
4. In `renderNeedsMeState` (`internal/webui/needs_me_http.go`), add a defensive fallback: if `len(st.NeedsMeView.ActionFeed) == 0 && (len(st.NeedsMeView.SignGroups) > 0 || len(st.NeedsMeView.Decide) > 0)`, synthesize `ActionFeed` on the fly via `needsme.BuildActionFeed(st.NeedsMeView.SignGroups, st.NeedsMeView.Decide)` so hand-constructed `DashboardState` test fixtures (e.g., `internal/webui/needs_me_phase2_test.go:28-170`) remain 100% compatible.

### 2.2 Deterministic 4-Tier Unified Priority Order

`needsme.BuildActionFeed(signGroups, decide)` merges `SignGroups` and `Decide` in strict 4-tier priority (breaking ties by existing earliest-expiry `SignGroups` order and `sortDecideCards` order):

1. **Tier 1 — Urgent Ready-to-Send proposals:** `SignGroup` where any row has `Urgent == true` (`ExpiresAt <= 2h`).
2. **Tier 2 — Urgent Tasks & Decisions:** `Decide` card where `c.Urgent == true` (overdue, trusted-critical, or corroborated deadline `<= 2h` — symmetric with Tier 1).
3. **Tier 3 — Remaining Ready-to-Send proposals:** Non-urgent `SignGroup` entries (earliest `ExpiresAt` first).
4. **Tier 4 — Remaining Tasks & Decisions:** Remaining `Decide` cards in existing `sortDecideCards` order.

### 2.3 Single-Section Template, In-Place DOM Patching & Restored Evidence Links

1. **Template (`internal/webui/assets/needs_me.partial.html`):**
   - Replace `#nm-lane-sign` (`SIGN (S)`) and `#nm-lane-decide` (`DECIDE (A)`) with ONE section:
     - `#nm-lane-action` (`data-lane="action"`), heading `Action Required (<span id="action-count">{{$c.N}}</span>)` (omitting internal subtitles `SHA-256 Outbound Authorization` / `Live Obligations & Reviews`).
     - Single card container `#nm-action-list` rendering the first **8** `View.ActionFeed` items, with remaining items inside one `<details class="nm-more" data-lane-more="action">Show {{sub (len $v.ActionFeed) 8}} more</details>`.
     - Immediately below `#nm-lane-action` (or `#nm-calm-state` when `N == 0`): `Timed out unsent` drawer (`data-drawer-id="timed-out"`, when `K > 0`), `Probably outdated` drawer (`data-drawer-id="stale"`, when `Stale > 0`), and collapsed `LATER` drawer (`data-drawer-id="later"`, unchanged).
   - **Card-level visual distinction (no section wall needed):**
     - **Ready-to-Send card (`nm-sign-card` / `nm-sign-group`):** Solid accent left rail (`nm-rail-solid nm-tone-accent`), eyebrow badge **`READY TO SEND · {{$r.ActionType}}`** + `Ring-0` pill + `expires <time>` + `sha <sha12>`, Ring-0 verified recipient/target line **above** the full quoted `BodyPreview` / `DisplayCommand` (both strictly above the dashed `Context from external source (unverified)` divider), and green primary button (`✓ Send reply` / `✓ Send comment` / `✓ Save reply draft` / `✓ Approve`).
     - **Open Task / Decision card (`nm-card`):** Standard dashed external / solid local rail, `RECOMMENDED:` block, deduplicated `Latest update` (when applicable), clickable evidence links, blue primary button (`Start: <Verb> <Ref>` / `Start task` / `Send to <task>` / `Draft reply`).
   - **Fix omitted `InlineEvidence` inside `nm_donor_block`:** Thread `KnownHosts` through `nm_sign_group` → `nm_sign_row_body` → `nm_donor_block` (`needs_me.partial.html:451-466`) and render `$d.InlineEvidence` clickable chips (with `needsExtConfirm` / `showExtHost` parity) so issue/PR/email links never vanish when a card receives a draft.
2. **Keyed DOM patching (`internal/webui/assets/console.html`):**
   - Update `patchNeedsMe` (`console.html:3214-3256`) to:
     - Update `#action-count` and patch `#nm-action-list` via `patchCardContainer(curWrap, nextWrap, '#nm-action-list')`.
     - Also reconcile `<details class="nm-more" data-lane-more="action">` (when unpinned) and `#nm-calm-state` whenever `N` crosses `0 ↔ >0` (even when a drawer or card is pinned).
     - Insert `#nm-lane-action` strictly **after `#nm-pipeline-health-banner`** (if present) else after `#nm-summary-bar`, and remove `#nm-calm-state` when `#nm-lane-action` is inserted.
     - Explicitly unpin the acted card (`unpinCard(cardEl)`) before calling `refreshState()` on user-initiated `Reject`, `Re-draft`, `Route`, and `Start task` actions so transitioning between `ob-<id>` and `prop-<id>` never leaves a pinned `"Cleared — Refresh"` duplicate beside the new card.
     - Call `applyMobileRuntimeState(latestState)` inside `flushPendingCard` (`console.html:1645-1658`) so mobile `Approve on Desktop` guards stay intact after flushing pinned updates.
     - Replace hardcoded `"in SIGN"` strings in `submitDraftReply` / `openDraftReplyPopover` (`console.html:3566-3580`) with `"Ready to send"`.
3. **Zero-free KPI subtitle, Radar & CLI (`internal/needsme/needsme.go`, `internal/radar/radar.go`, `cmd/hq/proactive_cli.go`):**
   - Exact deterministic 6-row table in `finalizeCounts` (`needsme.go:754-775`, always `≤ 3` segments, never emitting `"0 sign"`):

| Condition | `Counts.Subtitle` | `Counts.Tone` |
|---|---|---|
| `S > 0 && A > 0 && U > 0` | `"%d ready · %d open · %d urgent"` | `"danger"` |
| `S > 0 && A > 0 && U == 0` | `"%d ready to send · %d open"` | `"warn"` |
| `S > 0 && A == 0` | `"%d ready to send"` (+ `" · %d urgent"` if `U > 0`) | `"danger"` if `U > 0` else `"warn"` |
| `S == 0 && A > 0` | `"%d open"` (+ `" · %d urgent"` if `U > 0`) | `"danger"` if `U > 0` else `"warn"` |
| `N == 0 && K > 0` | `"Nothing waiting · %d timed out"` | `"warn"` |
| `N == 0 && K == 0` | `"All clear"` | `"ok"` |

   - `internal/radar/radar.go:825`: render `Needs Me: %d (%s) — open HQ Console` using `counts.Subtitle` when non-empty (falling back to `fmt.Sprintf("%d ready · %d open", counts.S, counts.A)` only if `counts.Subtitle == ""` on stale cached structs).
   - `cmd/hq/proactive_cli.go:535-555` (`hq outbox list --needs-me`): render one unified `NEEDS ME (N):` section prefixing each row with `[READY TO SEND]` or `[OPEN]`.

---

## 3. Pillar 2: Ring-0 Automatic Isolated Single-Thread `draft:` Fan-Out (`D1=1A` Closure)

### 3.1 Closed `ActionKind` Enum on `OutboxItem` (Zero Prose Passthrough)

Add one optional closed-enum field to `outbox.OutboxItem` (`internal/outbox/outbox.go`):

```go
const (
    ActionKindReply    = "reply"    // Recommended next step is sending a reply/comment in this thread
    ActionKindTask     = "task"     // Recommended next step is local/interactive work (review PR/CL, investigate, edit code/doc)
    ActionKindDecision = "decision" // Genuine policy/priority ambiguity requiring human choice before acting
)

// On OutboxItem:
ActionKind string `json:"actionKind,omitempty"` // "" | "reply" | "task" | "decision"
```

**Ring-0 persistence rules (`internal/outbox/outbox.go`):**
- `hq outbox add` accepts `--action-kind=reply|task|decision` (and optional `"actionKind"` in `--prep-json`; CLI flag wins if both set). Any unrecognized non-empty value fails fast with exit `1` on CLI and is normalized/rejected in `AddWithOptions`.
- **Immutable on cross-thread append & untainted Deep Research:** Both `--target-card` cross-thread append (`outbox.go:1738-1796`, RFC-0041 B5.3) and `prepFieldsOnly` Deep Research updates (`outbox.go:1810-1845`) **freeze `prev.ActionKind`** so an untrusted sibling thread cannot flip a card to `"reply"` to trigger auto-drafting.
- **Mutable on same-thread `--update-existing`:** Same-thread revision updates (`outbox.go:1848-1925`) MAY update `prev.ActionKind` when incoming `item.ActionKind != ""`.
- **Skill contract (`.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md`):** Instruct `inbox-triage` to always pass `--action-kind=reply|task|decision` on every `TierInterrupt` card (defaulting to `decision` when genuinely ambiguous).

### 3.2 Three-Way Draft Event Predicate Split & Complete Call-Site Audit

Split `internal/events/events.go:1222` into three explicit predicates so manual owner overrides and automatic background fan-out never conflate privileges, budgets, or operational alarms:

| Predicate | Exact Condition | Complete Call-Site Coverage |
|---|---|---|
| `IsDraftEvent(ev)` | `strings.HasPrefix(lowScope, "draft:") \|\| meta["owner_initiated_draft"] == "1" \|\| meta["auto_draft"] == "1"` | `isUnifiedBatchTriage` exclusion (`events_dispatch.go:288`); `BindSessionFromEvents` verb stripping (`authz.go:844`); `linkAndAckDraftOffer` (`extensions_cli.go:1196`); **`events.AckDraftEvent` (`events.go:1316`)**; poisoned-drop/alert skips (**`events.go:718`**, **`events.go:1920`**, **`watcher.go:2847`**, **`events_dispatch.go:448`**); **`isWatcherEvent` (`internal/events/batch_split.go:29`, covering both `events.go:2256` & `:2286`)** and **`isWatcherOrTriageEvent` (`events_dispatch.go:258`)** exclusions so draft drops never trip `OBS-2 DISPATCH_STALL` or `WORKER_CRASH_LOOP` |
| `IsOwnerInitiatedDraftEvent(ev)` | `meta["owner_initiated_draft"] == "1" && meta["auto_draft"] != "1"` | `Grant.OwnerInitiatedDraft = true` (`authz.go:836` → allows re-staging over prior `"rejected"` head in `offer.go:644`); manual quota lane (`DraftSpawnsToday < MaxDailyDraftSpawns`, exempt from passive `MaxDailySpawns`); active manual draft counting (`prepared_http.go:936`); surfacing `Failed · Retry` chip on drop (`needsme/draft.go:236`) |
| `IsAutoDraftEvent(ev)` | `meta["auto_draft"] == "1" && meta["owner_initiated_draft"] != "1"` | Dedicated auto-draft quota lane (`AutoDraftSpawnsToday < MaxDailyAutoDraftSpawns` **AND** passive `EffectiveAutoSpawns() < MaxDailySpawns - AutoDraftPassiveReserve`); `Grant.OwnerInitiatedDraft = false` (cannot override owner `"rejected"` head); clean `StatusDone` (`draft_outcome=declined`) finalization on unacked `Stop` (`events.go:1859`); omitted from `Failed · Retry` in `loadInFlightByCard` (`needsme/draft.go:236`) |

### 3.3 Auto-Draft Fan-Out Seam, 9 Eligibility Gates & `strict_quarantine` v2 Grant

Implement the Ring-0 auto-draft fan-out helper in **`cmd/hq/autodraft_cli.go`** (zero edits to monolith `cmd/hq/main.go` or `internal/kernel/kernel.go` per Gate `H5-F`, and zero reverse imports of `internal/needsme` per Gate `H5-G`!). Invoke `maybeEnqueueAutoDraft(vaultDir, item, cooledDown, targetCardID != "", now)` sequentially from `cmd/hq/proactive_cli.go` **strictly AFTER** `outbox.AddWithOptions` (`RankOutbox = 60`) and `watcher.AckWithOptions` (`RankEvents = 40` / `RankWatcher = 30`) have released all locks.

**Strict `S-8` Silence Contract:** `maybeEnqueueAutoDraft` MUST produce **zero** stdout, stderr, or `--json` output exposing pending proposal IDs, active task slugs, prior interventions, or quota state back to the tainted `hq outbox add` caller (record funnel counters silently via `internal/obs/metrics` on disk only).

**Configuration & Quota Wiring (`internal/proactive/score.go`, `internal/kernel/quota.go`, `internal/kernel/spawn.go`, `internal/kernel/events_dispatch.go`, `templates/config.yaml`):**
- `proactive.auto_draft_enabled`: `bool` (default `true` when `work_ahead_enabled: true`).
- `proactive.max_daily_auto_draft_spawns`: `int` (default `10`, vs. empirical 4–7 `DECIDE` cards/day; `0` disables auto-draft fan-out).
- `QuotaState.AutoDraftSpawnsToday int` (`quota.go:28`), reset to `0` on midnight rollover in `LoadQuota` (`quota.go:259`).
- **Explicit trigger & `SpawnTaskOptions` plumbing:**
  - Set `Metadata["trigger"] = "event:draft:" + item.ID` on manual drafts (`prepared_http.go:978`) and `Metadata["trigger"] = "event:autodraft:" + item.ID` on auto-drafts (`autodraft_cli.go`); update `batchTriggerName` (`events_dispatch.go:220`) to honor `Metadata["trigger"]` when set.
  - Add `IsAutoDraft bool` to `kernel.SpawnTaskOptions` (`spawn.go:305`): on successful auto-draft dispatch, increment **both** `AutoDraftSpawnsToday` and `AutoSpawnsToday` (never `DraftSpawnsToday`!).
  - **Passive quota headroom reserve (`AutoDraftPassiveReserve = 3`):** Both enqueue Gate 8 and dispatch (`events_dispatch.go:628`) enforce `q.MaxDailySpawns <= 0 || q.EffectiveAutoSpawns() < max(0, q.MaxDailySpawns - 3)` so background auto-drafts **never** starve watcher triage or trip `CircuitOpen`. At dispatch time (`events_dispatch.go:628`), if an `IsAutoDraftEvent` hits `MaxDailyAutoDraftSpawns`, `AutoDraftPassiveReserve`, or `CircuitOpen`, **archive it cleanly as `StatusDone` (`Metadata["draft_outcome"] = "quota_skipped"`)** instead of 30s-deferring via `DeferBatchOnSpawnError` (preventing 30s spin-leasing and stuck `Drafting reply…` / `429 circuit open` chips).

**9 Eligibility Gates (ALL must hold before `events.Enqueue`):**

1. **Enabled:** `cfg.WorkAheadEnabled && cfg.AutoDraftEnabled && cfg.MaxDailyAutoDraftSpawns > 0`.
2. **Not cooled down & not cross-thread append:** `!cooledDown && !isCrossThreadAppend`.
3. **Post-guardrail active `interrupt` card:** Check the **returned** `item.Tier` from `AddWithOptions` (post flood-guardrail & quiet-hours downgrade!): `item.Tier == outbox.TierInterrupt && !outbox.IsClosedStatus(item.Status) && item.Status != outbox.StatusSnoozed`.
4. **Explicit reply intent:** `item.ActionKind == outbox.ActionKindReply`.
5. **Replyable non-noreply target:** `conn != "" && tk != ""` and `needsme.ResolveReplyOfferForItem(vaultDir, item)` returns `replyable == true`.
6. **No conflicting live state:** `!outbox.HasLivePendingProposal(vaultDir, item, now)`, `needsme.FindLiveTaskBySourceCard(tasks, item.ID, now) == nil`, and `!item.LikelyHandledHint`.
7. **Per-revision & decided-head idempotency:**
   - No active (`pending` / `leased`) event with `ScopeKey == "draft:" + item.ID` in `events.json`.
   - `DedupKey = fmt.Sprintf("autodraft:%s:r%d", item.ID, curRev)` with **`DedupIncludesDropped: true`** (`events.go:332`) so neither a clean decline (`StatusDone`) nor a crash (`StatusDropped`) can re-spawn on the same revision.
   - Lock-free pre-check: load `sqt, ok := watcher.LoadStagedThread(vaultDir, conn, acct, tk)` — if `ok && sqt.HeadItemID != ""` and `offer.HasDecidedHeadForThread(vaultDir, conn, acct, tk, sqt.HeadItemID)` is `true` (`approved` or `rejected`), skip enqueue before spending any LLM tokens (if no staged thread exists yet, allow enqueue and rely on `offer.StageOffer`'s live-inspect guard).
8. **Quota & headroom budget:** `!q.CircuitOpen`, `q.AutoDraftSpawnsToday + activeAutoDraftEvents < cfg.MaxDailyAutoDraftSpawns` (counting strictly `IsAutoDraftEvent`), and `q.MaxDailySpawns <= 0 || q.EffectiveAutoSpawns() < max(0, q.MaxDailySpawns - 3)`.
9. **Account `strict_quarantine` v2 Grant Fidelity (Closing P0-4 & Round-2 P0-1):**
   - Look up `AccountInstance.StrictQuarantine` for `(conn, acct)` via `connector.ListConnectors` in **both** `autodraft_cli.go` and manual `handlePreparedDraftReply` (`prepared_http.go:978`).
   - When `StrictQuarantine == true`, set `Metadata["authz_profile"] = "quarantined_reader"` and emit the **strict-quarantine prompt** (allowing ONLY `hq watch read --outbox-id=<id>`, optional `hq memory lookup`, and `hq offer stage` — omitting `hq memory search`, `read_file`, and `hq research`).
   - Define `taint.ProfileQuarantinedReader = "quarantined_reader"` in `internal/taint/taint.go`.
   - Extend `authz.BindSessionFromEvents` (`authz.go:810-904`), `authz.ResolveAt` (`authz.go:589`), and `authz.BuildQuarantinedReader` (`authz.go:329-366`) so a single-event `IsDraftEvent` with `singleProfile == taint.ProfileQuarantinedReader` builds a v2 `taint.SessionGrant` with deterministic `GrantID: "qr-" + gidSuffix` (passing `taint.go:379` idempotent `taint.Mark`), `Profile: taint.ProfileQuarantinedReader`, `ContextProjection: ContextNone`, `ExecMode: ExecStrictHQOnly`, narrowing `AllowedHQVerbs` against `quarantinedReaderVerbs` to strip `"watch ack"`, `"outbox add"`, `"outbox settle"`, `"timers set"`, and `"goals mark-replied"` (validating every verb is a subset of `quarantinedReaderVerbs` and clamping to `BuildFailClosed` on any violation, attaching `p.Grant = rec.Grant`), and setting `OwnerInitiatedDraft = events.IsOwnerInitiatedDraftEvent(bound[0])`.
   - **Critical `hq watch read` & `offer.StageOffer` v2 grant compatibility:**
     - In `internal/watcher/watcher.go:2245,2279-2290`, guard the grantless v1 `taint.Mark` skip on `hasImmutableV2Grant := alreadyTainted && taintRec.Grant != nil && (taintRec.Grant.Profile == taint.ProfileBackgroundReadOnly || taintRec.Grant.Profile == taint.ProfileQuarantinedReader)` (keeping `isBgReadOnly` strictly for the selective-read budget) so `hq watch read --outbox-id=<id>` never collides with `taint.go:382-384` (`refusing cross-profile inbox taint merge onto granted session`).
     - In `internal/offer/offer.go:406`, extend the empty-`ScopedTargets` fail-closed check to v2 `taint.ProfileQuarantinedReader` as well.

### 3.4 Isolated Prompt, Zero-Network Sub-Second Daemon Wake, Clean Declines & Atomic Manual Supersede

- **Zero-prose-passthrough prompt (`D1=1A` intact):** Never pass `item.Title`, `item.PrepSummary`, `item.InShort`, or `item.Summary` into the draft event prompt. Standard `background_read_only` prompt instructs `hq watch read --outbox-id=<id>`, optional owner memory/rules + bounded `hq research <verb-id>`, and `hq offer stage`, ending with the **honest-decline clause**:
  > *"Do NOT call `hq watch ack`, `hq outbox add`, or `hq outbox settle`. If the thread has genuine policy/priority ambiguity requiring an owner decision before replying, or is already handled, exit cleanly without staging an offer."*
- **Zero-network sub-second daemon wake without wake storms (Closing P0-3 & Round-2 P1-4):**
  - Sandboxed `hq outbox add` NEVER dials loopback HTTP or reads `private/daemon_token` — it simply commits to `events.json` on disk.
  - Add a pure lock-free helper `events.HasReadyPendingReadOnly(vaultDir string, now time.Time) bool` returning `true` iff `events.json` holds at least one `StatusPending` event with `AvailableAt <= now` whose `ScopeKey` has no currently `StatusLeased` sibling.
  - On the **unsandboxed host side**:
    1. In `cmd/hq/ops_cli.go:278-360` (`hq daemon` loop — `+0 LOC` to `cmd/hq/main.go`), run a 1-second `os.Stat("memory/events.json")` `(mtime, size)` check: **only** when `(mtime, size)` changed since the last observed stamp (refreshed immediately after `DispatchPendingEvents` returns) **AND** `events.HasReadyPendingReadOnly(vaultDir, now)` is `true`, call `events.TriggerWake()`. This avoids wake storms from `PreToolUse` lease renewals (`pre_tool.go:381`) and daemon self-writes while dispatching auto-drafts in `<1s` mid-batch!
    2. Unsandboxed `hq hook stop` (`cmd/hq/telemetry_cli.go:137`) passes `?wake_events=1` via `SyncMarkdownConsoleForHook` → `RequestDaemonConsoleSyncWithOptions` **only** when `events.HasReadyPendingReadOnly(vaultDir, now)` is `true`; `/api/console-sync` (`console_sync_async.go:159`) calls `events.TriggerWake()` **synchronously after bearer-token auth** (before the 250ms render debounce).
- **Clean `StatusDone` (`draft_outcome=declined`) for honest auto-draft declines (Closing P0-5 & Round-2 P1-1):**
  - Add `events.FinalizeByConversationWithError(vaultDir, convID, errMsg string, now time.Time)` (with `FinalizeByConversation` delegating `errMsg=""`) and call it from `kernel.CompleteConversationEventsWithError` (`internal/kernel/events_dispatch.go:1093-1149`, receiving `stopErrMsg` from `internal/hooks/stop.go:453-458`).
  - Finalize an unacked `IsAutoDraftEvent` as **`StatusDone`** with `ev.Metadata["draft_outcome"] = "declined"` **strictly when `strings.TrimSpace(errMsg) == ""`** (emitting `proactive.funnel.auto_draft_declined`); when `errMsg != ""` or on lease-reap/timeout, finalize as `StatusDropped`.
  - Exclude `events.IsDraftEvent(ev)` in both `isWatcherOrTriageEvent` (`events_dispatch.go:258`) and `isWatcherEvent` (`internal/events/batch_split.go:29`, covering both `events.go:2256` and `:2286`) so draft drops or honest declines NEVER trip `OBS-2 WORKER_CRASH_LOOP` or `DISPATCH_STALL`.
  - In `needsme.loadInFlightByCard` (`needsme/draft.go:236`): show calm `Drafting reply…` / `Waiting for desktop` while active, and skip `IsAutoDraftEvent(ev)` in `recentDropped` so auto-draft never paints a red `Failed · Retry` chip (manual `IsOwnerInitiatedDraftEvent` failures keep `Failed · Retry`).
- **Single-lock atomic supersede on manual custom-direction click (Closing P1-5 & Round-2 P1-3):**
  - Narrow `handlePreparedDraftReply`'s conflict pre-check (`internal/webui/prepared_http.go:929`) to `if ev.ScopeKey == scopeKey && (ev.Status == events.StatusLeased || !events.IsAutoDraftEvent(ev))` so unleased (`StatusPending`) auto-drafts are NOT prematurely blocked with `409 draft_in_flight` while `StatusLeased` conflicts are still rejected *before* `executeDiscardProposals`.
  - Add `events.EnqueueOrReplacePendingAutoDraft(vaultDir, manualEv, now)` executing under one `withEventsLock` (`RankEvents = 40`): if an unleased (`StatusPending`) `IsAutoDraftEvent` with matching `ScopeKey == manualEv.ScopeKey` exists, atomically archive/replace it with `manualEv` (zero race window where `hq daemon` could lease both); if a `StatusLeased` draft is already running, return `409 draft_in_flight`.

---

## 4. Pillar 3: True 1-Click Execution Across Both Card Morphologies

### 4.1 Desktop 1-Click `✓ Send` on Ring-0 Payload-Verified Ready-to-Send Cards (Closing P0-2 & P0-6)

1. **Fix hidden verified email recipients & truncated `gchat_send` preview (`internal/needsme/actions.go:398-420`, `cmd/hq/messaging_cli.go:22`):**
   - Scan `p.Metadata["recipients"]` (plural, written by `offer.go:735`!) first when populating `SignCard.Target` (`{"recipients", "spaceName", "recipient", "to", "target", "spaceId", "targetFiles"}`), and render Ring-0 verified `Target` prominently above the message preview box (visually distinct from LLM-authored `Summary`).
   - For `gchat_send` (and whenever `draftPayload` is present and longer than `bodyPreview`), render the **full un-truncated `draftPayload`** in `SignCard.BodyPreview` (fixing `actions.go:399` priority so `draftPayload` wins over the 500-byte truncated `bodyPreview`, and making `truncateBytePreview` in `messaging_cli.go:22` rune-safe).
2. **Strict closed `SignCard.DirectApproveEligible` predicate (`internal/needsme/actions.go`):**
   `DirectApproveEligible = true` **iff ALL 5 conditions hold:**
   1. **Ring-0 payload-verified message type ONLY** (never unreserved `"messaging"`, dead `"gmail_reply"`, `"gmail_send"`, `release_publish`, `extension_trust`, `rsi_apply`, `external_action`, `workspace_*`, `voice_call`, `forge_git`):
      - **Case A (`ActionType == "connector_offer"`):** `p.HashVersion >= 2 && strings.TrimSpace(p.PayloadSHA256) != ""`, `strings.ToLower(p.Metadata["action"])` ∈ `{"reply", "send_reply", "comment"}` (actual metadata key from `offer.go:781`), AND `strings.TrimSpace(p.TargetThreadKey) != ""` (existing-thread reply/comment ONLY — never `allow_tainted_create` or non-reply connector actions like `merge_pr`/`close_issue`).
      - **Case B (`ActionType == "gchat_send"` — see Owner Judgment Call #1):** `p.Metadata["draftId"] != "" && p.Metadata["contentHash"] != ""`, `!untrusted`, AND full un-truncated `draftPayload` is rendered.
   2. `strings.TrimSpace(bodyPreview) != ""` (full message body visibly rendered right above the button).
   3. `len(p.RiskFlags) == 0` (zero PII/secret warnings).
   4. `rsiID == ""`.
   5. Server-verified `Target != ""` (recipient/space visibly rendered on the card).
3. **Honest constant Ring-0 primary labels (`RT-9`):**
   - `connector_offer` with `p.Metadata["deliveryMode"] == "draft_only"`: `"Save comment draft"` (`action == "comment"`) or `"Save reply draft"` (`reply`/`send_reply`).
   - `connector_offer` with `deliveryMode != "draft_only"`: `"Send comment"` (`action == "comment"`) or `"Send reply"` (`reply`/`send_reply`).
   - `gchat_send` (if DirectApproveEligible): `"Send message"`.
   - All other proposals: `"Approve"`.
   - `sha12` remains visibly displayed in the card header pill and on the button's `title` / `aria-label`.
4. **Click execution contract (`internal/webui/assets/console.html`):**
   - **Mobile (`MOBILE_MODE == true`):** ALWAYS ignores `data-direct-approve` (and server forces `DirectApproveEligible = false` in `SanitizeStateForMobile`) → opens `openMobilePasskeyApproveSheet` (`MC-5` unchanged).
   - **Desktop + `data-direct-approve="1"`:** Calls `closeInlinePopover()`, guards against double-click via an in-flight proposal ID `Set` (persisting across re-renders), sets button disabled (`Sending…` / `Saving…`), and submits `POST /api/approve` with exact 64-hex `sha256` (`subtle.ConstantTimeCompare` unchanged).
   - **Desktop + `data-direct-approve != "1"`:** Keeps existing `hqInlineConfirm` (`Approve & Execute`).

### 4.2 Action-Kind-Aware Primary Slot & 1-Click Static-Template `Start task` (`RT-1` Preserved)

1. **Vendor-neutral `task_verb` on `ConsoleLinkRule` & provider preservation (`internal/webui/linkify.go`, `internal/needsme/start_task.go`):**
   - Add optional `TaskVerb string` (`yaml:"task_verb"`: closed enum `"" | "review" | "investigate" | "inspect"`) to `ConsoleLinkRule`.
   - Update `MatchLinkRuleURL` / `MatchAndRenderLinkRuleURL` across all 6 call sites (`needsme.go:113`, `actions.go:633`, `start_task.go:35`, `route_http.go:228`, `start_task_http.go:347`, `webui.go:832`) to return `(canonicalURL, label, taskVerb string, ok bool)`.
   - In `ExtractStartTaskRefs` (`start_task.go:67-80`), preserve `<provider>` (`parts[1]`) on `change:<provider>:<id>` to set `StartTaskRef.TaskVerb` (`"review"` for code-review/PR providers, else `"inspect"`) and `StartTaskRef.ExplicitVerb = true`; for `url:` refs, set `ExplicitVerb = (taskVerb != "")` and propagate `TaskVerb`.
2. **Unambiguous `Card.StartTaskPreset` derivation (preventing lexicographical URL hijack, closing P1-3):**
   - Filter `StartTaskRefs` to **preset-eligible** refs: `Kind == "change"` OR `ExplicitVerb == true` (generic link rules without an explicit `task_verb` NEVER hijack the 1-click button!).
   - Rank eligible refs by verb priority (`review` > `investigate` > `inspect`), preferring `ConnectorAnchors` over `Evidence[]`.
   - **Unambiguous threshold (see Owner Judgment Call #2):** Derive `Card.StartTaskPreset` ONLY when there is a single unambiguous top-priority candidate (1 eligible ref, or 1 highest-priority `review`/`change` ref above lower-priority refs). When multiple same-priority refs compete, omit the 1-click preset and keep standard `Start task` (opening the pre-populated ref-checkbox popover).
   - `Label`: `"Start: " + capitalize(Verb) + " " + truncate(ref.Label, 20)` (capped `≤ 28` runes with CSS ellipsis for narrow mobile/sidecar viewports; tooltip `"Starts in Vault — use ▾ to choose workspace"`).
3. **Action-Kind-Aware Case C Slot Grammar (`internal/needsme/route.go:1564-1607`):**
   - Keep split-button presets **strictly in the Primary slot** (never two wide split buttons side by side; plain `Start task` in Secondary across Cases A/B2/B3/C-reply; omit `Start task` from Overflow when a split `start_task` preset is Primary so `rfc0042_pr3_test.go:135` unique-verb invariant holds!):

| Card Condition (Case C — Unpinned Open Ask) | Primary (Left, Solid) | Secondary (Left, Outlined, ≤1) | Overflow `⋯` |
|---|---|---|---|
| `ActionKind == "task"` OR `!replyable` | If `StartTaskPreset != nil`: split **`[ Start: <Verb> <Ref> \| ▾ ]`** (left = 1-click preset; `▾` = full popover); else **`Start task`** | ① unique `hard` → `Send to <slug>`; ② multi-`hard` → `Route to… ▾`; ③ `replyable` → `Draft reply`; ④ `ReuseReader` → `Resume reader`; ⑤ else → `Deep Research` | Displaced actions (no duplicate `start_task`) + `Route to… ▾` + `Deep Research` + `Safe reader` + `Copy ID` |
| `ActionKind == "reply"` AND `replyable` *(while auto-draft in flight, declined, or capped)* | Split **`[ Draft reply \| ▾ ]`** (left = instant 1-click; `▾` = custom note) | ① unique `hard` → `Send to <slug>`; ② multi-`hard` → `Route to… ▾`; ③ `Start task` | Displaced actions + `Route to… ▾` + `Deep Research` + `Safe reader` + `Copy ID` |
| `ActionKind == "decision"` AND `replyable` | **`Draft reply…`** *(opens note popover directly so owner chooses A vs. B)* | ① unique `hard` → `Send to <slug>`; ② multi-`hard` → `Route to… ▾`; ③ `Start task` | Displaced actions + `Route to… ▾` + `Deep Research` + `Safe reader` + `Copy ID` |
| Legacy `ActionKind == ""` | If `replyable`: `[ Draft reply \| ▾ ]` (Wave 1B compat); else preset/plain `Start task` | Same priority order | Same |

4. **Server-side 1-click preset handler (`POST /api/prepared/start-task`, `internal/webui/start_task_http.go`):**
   - Evaluate `presetRefIndex != nil` **before** the `instruction == ""` `422` check (`start_task_http.go:254`).
   - Enforce strict mutual exclusion when `presetRefIndex != nil`: require `kind == "ask"`, `strings.TrimSpace(req.Instruction) == ""`, and `len(req.RefIndices) == 0` (else `400 invalid_preset_request`).
   - Recompute `refs := needsme.ExtractStartTaskRefs(item, matchURL)` server-side; verify `presetRefIndex` is in bounds, eligible (`Kind == "change" || ExplicitVerb`), and `presetVerb` ∈ `{"review", "investigate", "inspect"}` matches `ref.TaskVerb` (else `400`).
   - Synthesize fixed Ring-0 Go instruction `fmt.Sprintf("%s %s", verbTitle, ref.Value)`, derive `TaskSlug`/`Title` strictly from that static string, attach ONLY `[ref]` with the untrusted-data warning, and spawn in `Vault (default)` through the existing single-flight + `409 already_started` + sticky `SourceCardID` + 4-guard auto-pin path (`RT-1` 100% preserved).

---

## 5. Pillar 4: Ready-to-Send Escape Hatches (`⋯` Menu) & Atomic Draft Discard

### 5.1 Donor Metadata Hydration & Scoped Constant-Label `⋯` Menus (`RT-9` Compliant, Closing P0-3 & P0-6)

1. **Hydrate `MetaByID` for Ready-to-Send Donors (`internal/needsme/needsme.go`, `route.go`):**
   - In `deriveViewRouting`, for every `SignGroup` where `grp.Donor != nil`:
     - Construct `effectivePendSet` = shallow copy of `pendingSet` **omitting** that group's own live proposal IDs (`groupPropIDs`), so `idx.planItem(grp.Donor.Item, "DECIDE", false, effectivePendSet, forwardedTo, tl)` computes real `Candidates` and `ThreadAnchor` instead of early-returning `HasPending = true`!
     - Compute `StartTaskRefs` for `grp.Donor.Item`, attach `DonorInFlight *InFlightInfo` onto `SignGroup` if `inFlightByCard[grp.Donor.Item.ID]` exists, and populate `view.MetaByID[grp.Donor.Item.ID]` (including `ItemRev`, `Tainted`, `StartTaskTrustTier`, `StartTaskRefs`, `Candidates`, `ThreadAnchor`, and `PendingProposalIDs: groupPropIDs`).
   - **Strict `RT-9` guarantee:** Ready-to-Send escape hatches render directly in `needs_me.partial.html` from `Donor` / `MetaByID` using strictly constant labels and **NEVER** add `mutate` entries to `SignCard.Actions` (preserving existing `RT-9` tests `needsme_test.go:142` and `rfc0042_test.go:196`).
2. **Row-scoped vs. Group-scoped `⋯` menus (`needs_me.partial.html`, `console.html:4024-4039`):**
   - Fix `console.html:4025-4026` `card-overflow` lookup to:
     ```js
     const scope = btn.closest('.nm-sign-subrow, .nm-sign-donor-actions, [data-card-id]');
     const tpl = scope ? scope.querySelector(':scope > .nm-overflow-items') : null;
     ```
     and emit `data-id="{{$r.ID}}"` on every Ready-to-Send `⋯` button (plus `joinCSV` without spaces or `.split(',').map(s => s.trim()).filter(Boolean)` when parsing `data-discard-proposals`).
   - **Single-proposal Ready-to-Send card (`IsMulti == false`):** `⋯` menu contains:
     - When `Donor != nil && len(EligibleTasks) > 0`: **`Route to task… ▾`** (`sign-route-pick`, `discardProposalIds: [row.ID]`).
     - When `Donor != nil && replyable`: **`Re-draft with note…`** (`sign-redraft`, `discardProposalIds: [row.ID]`).
     - When `Donor != nil`: **`Start new task…`** (`sign-start-task`, `discardProposalIds: [row.ID]`).
     - Always: **`Copy proposal ID`**.
   - **Multi-proposal `SignGroup` (`IsMulti == true`):**
     - Per-row `⋯` contains strictly row-scoped items: **`Re-draft with note…`** (`discardProposalIds: [row.ID]`) and **`Copy proposal ID`** (never accidentally wiping sibling drafts!).
     - Donor footer (`nm_donor_block`) renders group-scoped **`Route to task…`** and **`Start new task…`** clearly labeled `"Discards all N pending drafts"`, passing all `groupPropIDs`, AND renders `DonorInFlight` (`Drafting reply…`) when a row re-draft is in progress!
   - **Direct-mode route warning & undo copy (`console.html:2790-2796`):** Plumb `discardProposalIds` AND display `"Discards pending draft(s) upon submit"` inside `openRoutePickerPopover` itself (covering direct-mode candidates that skip `openRouteNotePopover`), and show `"Reopen card (draft stays discarded)"` in the undo toast when `discardProposalIds` was used.

### 5.2 Atomic Proposal Rejection Claim & Failure-Safe Backend Discard (`internal/webui/sign_escape.go`)

1. **Atomic `os.Rename` Claim in `approvals.RejectProposalWithOptions` (`internal/approvals/approvals.go:952-985`, closing P0-7):**
   - Before reading/removing `pending/<id>.json`, atomically claim it via `os.Rename(pendingPath, filepath.Join(pendingDir, ".rejecting-"+id+".json"))` (mirroring `ApproveProposal`'s `os.Rename` at `approvals.go:810`, with `defer os.Remove(claimPath)` for crash/error cleanup; note `forEachPendingProposal` at `approvals.go:520` already skips dotfiles so `.rejecting-*.json` is never scanned by `ListReadOnly`).
   - If `os.Rename` loses a race against concurrent `ApproveProposal` (`os.IsNotExist`), wrap and return `ErrApprovalNotFound` — never logging a contradictory `"rejected"` record after an outbound message was sent.
2. **Shared Ring-0 helpers (`internal/webui/sign_escape.go` — zero LOC added to `webui.go`):**
   - `validateDiscardProposalIDs(vaultDir, it, reqIDs, pendSet, forwardedTo, requireAll)`:
     - Computes `liveRefs := liveProposalRefsForItem(it, pendSet, forwardedTo)`.
     - If `len(liveRefs) == 0 && len(reqIDs) > 0` → `409 proposal_already_decided`.
     - If `len(liveRefs) > 0 && len(reqIDs) == 0` → `409 has_pending_proposals` (backward compatible!).
     - Every ID in `reqIDs` MUST be in `liveRefs` (else `400 invalid_discard_proposal`).
     - When `requireAll == true` (`route` and `start-task`), `set(reqIDs)` MUST equal `set(liveRefs)` (else `409 proposal_set_changed`).
   - `executeDiscardProposals(vaultDir, ids, reason, now)` (strictly non-nested locks):
     1. Pre-read `rsiId` per ID via `approvals.LoadPendingByID`.
     2. Atomically reject via `approvals.RejectProposalWithOptions(..., SuppressResume: true)` (tracking any race-lost IDs cleanly).
     3. If `rsiId != ""`, call `rsi.RecordTombstone` (`RankMemory = 78`).
     4. Call `outbox.ReconcileSettledProposals` (`RankOutbox = 60`).
3. **Failure-safe execution order per endpoint (NEVER destroy a draft before confirming the replacement succeeds):**
   - **`POST /api/needs-me/route` (`route_http.go`):**
     1. Validate CSRF, `itemRevision`, `validateDiscardProposalIDs(..., requireAll=true)`.
     2. Build `effectivePendSet` omitting `verified` → call `needsme.DeriveItemRoutePlan(..., effectivePendSet, ...)` (closing P0-2/P0-6!), validate `targetSlug`, `note`, `refIndices`, `lsReachableCheck`, `kernel.ReserveRoute` (`RankTasks = 75`).
     3. Re-verify `verified` proposals are still pending immediately before delivery.
     4. Execute `DeliverMessageToSessionWithOptions` (`WhenIdle`). **If delivery fails → return error with draft 100% untouched!**
     5. Call `executeDiscardProposals(vaultDir, verified, "Discarded draft — routed to "+taskSlug, finNow)`.
     6. Call `kernel.FinalizeRoute` (`RankTasks = 75`) → `outbox.CloseIfRevision` (`RankOutbox = 60`, checking `HasPendingProposalRef` fresh). If concurrent approval won during delivery, `CloseIfRevision` keeps the card open honestly and returns `200 OK` with `"Sent to <slug> (draft already decided — refreshed)"`.
   - **`POST /api/prepared/start-task` (`start_task_http.go`):**
     1. Validate CSRF, `itemRevision`, `validateDiscardProposalIDs(..., requireAll=true)`, `instruction` / `presetRefIndex`, `refIndices`, `workspaceKey`, single-flight, `409 already_started` (preserving existing `startTaskDefaultSpawner` test seam without forcing live LS in unit tests).
     2. Spawn task + register `ActiveTask` with sticky `SourceCardID` FIRST. **If spawn fails → draft 100% untouched!**
     3. Call `executeDiscardProposals(vaultDir, verified, "Discarded draft — started task "+taskSlug, finNow)`.
     4. Upsert 4-guard auto-pin (`RankTasks = 75`); card transitions cleanly to `In task: <slug>` + `Open task`.
   - **`POST /api/prepared/draft-reply` (`prepared_http.go`, `Re-draft with note…`):**
     1. Validate CSRF, `itemRevision`, `replyable`, `lsReachableCheck`, `circuit_open`, single-flight, `MaxDailyDraftSpawns`, `validateDiscardProposalIDs(..., requireAll=false)`.
     2. Call `executeDiscardProposals(vaultDir, verified, "Discarded draft — owner requested re-draft", now)`.
     3. Call `events.EnqueueOrReplacePendingAutoDraft` (`RankEvents = 40`) with manual `owner_initiated_draft: "1"` event + `events.TriggerWake()`.
4. **Mobile parity (`RFC-0043`):** All 3 endpoints (`/api/needs-me/route`, `/api/prepared/draft-reply`, `/api/prepared/start-task`) are already in `mobileAllowedPostRoutes` (`mobile_gateway.go:96-98`); hardware Passkey on `/api/approve` (`MC-5`) is untouched.

---

## 6. Pillar 5: Card Freshness & Pending-Draft Staleness Hygiene

1. **Fix false-positive `ContextUpdated` badge (`internal/needsme/actions.go:436-441`, closing P0-5):**
   - Replace `donor.Item.Revision > 1` (which fires on 100% of drafts because `LinkDraftOffer` bumps `Revision++`!) with a true content-change check: `ContextUpdated = true` **iff** `donor.Item` has a `Updates[last].At` or `SourceEventAt` timestamp strictly `After(prop.CreatedAt)` (parsed RFC3339).
   - Compute and pass `Updated` to `nm_donor_block` on multi-proposal `SignGroup`s (`needs_me.partial.html:371`) as well.
2. **Deduplicated visible `Latest update` (Preserving RFC-0041 B5.3):**
   - Keep `prev.PrepSummary` **frozen** on cross-thread `--target-card` append (`outbox.go:1770`).
   - On `needsme.Card`: populate `LatestUpdate *outbox.ItemUpdate` ONLY when `len(it.Updates) > 0 && !it.LikelyHandledHint` AND (the newest update has `u.ThreadRef != ""` OR normalized `u.Summary` differs from both `Recommendation` and `Body`) — avoiding verbatim duplicate lines after same-thread `--update-existing` or Deep Research!
   - On `needsme.ItemEntry` (for `nm_donor_block`): populate `LatestUpdate` ONLY when `u.At` is strictly `After(prop.CreatedAt)`.
   - Render as a compact 1-line callout (`Latest update (<reltime>): <summary>`, tainted-escaped via `data-hq-md="inline" data-hq-tainted="1"`) right under `RECOMMENDED:` (or inside `nm_donor_block`), keeping the full history inside `Updates (N)`.
3. **Tier-0 Auto-Reconciliation of Obsolete `connector_offer` Drafts When Owner Replies Externally (Closing P1-1, P1-5 & Round-2 P1-2):**
   - Add `approvals.ReconcileExternalProposal(vaultDir, id, reason, now)` using the same atomic `os.Rename` claim (`.reconciling-<id>.json` with `defer os.Remove(claimPath)`, wrapping `os.IsNotExist` with `ErrApprovalNotFound`), recording the codebase's existing first-class **`Decision: "reconciled_external"`** (`approvals/reconcile.go:330`, `outbox/disposition.go:335`, `outbox/reconcile.go:249` — zero RSI dismissal penalty, zero `DraftDiscarded` badge, settles donor cards cleanly as `proposal_reconciled`!).
   - Execute **inside `watcher.AutoSettleCorroboratedCards`** (`internal/watcher/rule_filter.go:1107-1200`) **strictly BEFORE** the `outbox.SettleCard` loop:
     - Load pending `connector_offer` proposals via `approvals.ListReadOnly(vaultDir, now)` **before** the early-returns at `rule_filter.go:1116` and `:1132`, add their `(conn, ResolveDefaultAccount(acct))` pairs to `needOutboundPairs`, and only early-return when `len(openTainted) == 0 && len(pendingOffers) == 0`.
     - Capture a dedicated `liveOutboundFacts[ref] = outboundFact{ItemID, ServerTimestamp}` map directly from `resp.Items` **before** line 1158's fallback `now.UTC()` fabrication so real server timestamps and `oit.ItemID` are preserved intact.
     - Require ALL 4 strict corroboration guards:
       1. `p.ActionType == "connector_offer"` and normalized `(p.TargetConnector, ResolveDefaultAccount(p.TargetAccount), taint.NormThreadKey(p.TargetThreadKey))` matches `liveOutboundFacts[ref]` exactly.
       2. `fact.ServerTimestamp` is a **real non-empty RFC3339 server timestamp** (strictly never fabricated `now.UTC()`!).
       3. `fact.ItemID != "" && fact.ItemID != p.Metadata["expectedHeadItemId"]` (`offer.go:788`, never self-matching the pre-existing head!).
       4. `outTS.After(propCreatedAt.Add(30*time.Second))` (30-second clock-skew guard) OR verified staged-thread head advance where the newest message is owner-authored.
   - Then `outbox.ReconcileSettledProposals` + `outbox.SettleCard` close the donor cleanly in the same 0-token pass and emit `proactive.funnel.auto_draft_superseded_by_owner`.

---

## 7. Lock-Rank Safety, CI Gate Compliance & File Budget Plan

### 7.1 Lock-Rank Audit (Zero New Lock Ranks, Zero Nested Locks)

| Flow | Sequential Lock Order | Nested Locks? |
|---|---|---|
| `hq outbox add` + auto-draft fan-out | `RankOutbox (60)` → release → `RankEvents (40)`/`RankWatcher (30)` ack → release → lock-free reads (`approvals`, `tasks`, `quota`, staged thread) → `RankEvents (40)` enqueue → host daemon 1s `stat` / unsandboxed `Stop` hook wakes | **None** |
| `POST /api/needs-me/route` with `discardProposalIds` | Read `outbox`/`approvals` → `RankTasks (75)` `ReserveRoute` → LS `DeliverMessage` → atomic `os.Rename` `approvals.Reject` → (`RankMemory (78)` tombstone if RSI) → `RankOutbox (60)` reconcile → `RankTasks (75)` `FinalizeRoute` → `RankOutbox (60)` `CloseIfRevision` | **None** |
| `POST /api/prepared/start-task` with `discardProposalIds` | Read `outbox`/`approvals`/`tasks` → LS `SpawnTask` + `RankTasks (75)` register → atomic `os.Rename` `approvals.Reject` → `RankOutbox (60)` reconcile → `RankTasks (75)` auto-pin | **None** |
| `POST /api/prepared/draft-reply` with `discardProposalIds` | Read `outbox`/`approvals`/`events`/`quota` → atomic `os.Rename` `approvals.Reject` → `RankOutbox (60)` reconcile → `RankEvents (40)` `EnqueueOrReplacePendingAutoDraft` | **None** |
| Tier-0 `owner_replied_after` pending-offer reconcile | Collect outbound facts → release `RankWatcher (30)` → atomic `os.Rename` `approvals.ReconcileExternalProposal` → `RankOutbox (60)` reconcile → `RankOutbox (60)` `SettleCard` | **None** |

### 7.2 CI Gate Compliance (`H5-F` LOC Ceilings & `H5-G` Import Direction)

- **Monolith LOC ceilings (`internal/ci/slop.go:64-70`, verified @ `08bf4fb`):**
  - `internal/kernel/kernel.go` (`1960 / 2015`): **+0 LOC**.
  - `cmd/hq/main.go` (`559 / 615`): **+0 LOC**.
  - `internal/hooks/hooks.go` (`400 / 415`): **+0 LOC**.
  - `internal/webui/webui.go` (`1060 / 1115`): **+0 LOC** (escape-hatch helpers live in new `internal/webui/sign_escape.go`).
  - `internal/kernel/workspace_lifecycle.go` (`1056 / 1075`): **+0 LOC**.
- **Import direction (`H5-G`):** `internal/needsme` stays a strict leaf aggregator. Auto-draft fan-out lives in `cmd/hq/autodraft_cli.go` (never imported by `outbox`, `kernel`, `pulse`, or `proactive`).
- **Zero-leak OSS hygiene (`P1`–`P6`):** `task_verb` on `console.link_rules` is 100% generic (`review | investigate | inspect`); zero vendor/internal hostnames, prefixes, or examples in code or tests.

---

## 8. Phased Implementation Plan & Acceptance Verification

### PR 1: Auto-Draft Fan-Out, `ActionKind` Enum, `strict_quarantine` v2 Grant & Tier-0 Offer Reconciliation
- Add `ActionKind` (`reply | task | decision`) to `outbox.OutboxItem`, `hq outbox add --action-kind`, and `inbox-triage/SKILL.md` (frozen on cross-thread append and `prepFieldsOnly`).
- Split `events.IsDraftEvent` / `IsOwnerInitiatedDraftEvent` / `IsAutoDraftEvent` across all call sites (`events.go:718,1316,1920`, `batch_split.go:29` covering `events.go:2256,2286`, `watcher.go:2847`, `events_dispatch.go:258,448,1093-1149`); add `events.FinalizeByConversationWithError` finalizing clean (`errMsg == ""`) unacked `Stop` auto-draft exits as `StatusDone` (`draft_outcome=declined`); add atomic `events.EnqueueOrReplacePendingAutoDraft` and narrow `prepared_http.go:929` conflict pre-check.
- Add `QuotaState.AutoDraftSpawnsToday` (with midnight reset), `SpawnTaskOptions.IsAutoDraft`, explicit `Metadata["trigger"]` (`event:draft:` / `event:autodraft:`), `AutoDraftPassiveReserve = 3` (dispatch-time soft-skip archives as `StatusDone` `quota_skipped`), and v2 `taint.ProfileQuarantinedReader` draft grant in `taint.go`, `authz.go`, `watcher.go:2245,2279`, and `offer.go:406`.
- Implement 9-gate `maybeEnqueueAutoDraft` in `cmd/hq/autodraft_cli.go` (strict `S-8` zero stdout leakage) + `events.HasReadyPendingReadOnly`-gated 1s `events.json` stat wake in `cmd/hq/ops_cli.go:278-360` + unsandboxed `Stop`-hook `?wake_events=1` synchronous wake in `console_sync_async.go`.
- Harden `approvals.RejectProposalWithOptions` with atomic `os.Rename` claim (`defer os.Remove`), add `approvals.ReconcileExternalProposal`, and wire verified Tier-0 `owner_replied_after` reconciliation (capturing `liveOutboundFacts` before `rule_filter.go:1158` fallback and scanning standalone pending offers before `:1116`/`:1132`) ahead of `outbox.SettleCard` in `internal/watcher/rule_filter.go`.
- **Tests:** All 9 auto-draft gates, `D1=1A` zero-prose-passthrough, `S-8` zero stdout leakage, `strict_quarantine` `hq watch read` + manual re-draft + verb stripping, clean `StatusDone` decline vs. error `StatusDropped` (zero `OBS-2 DISPATCH_STALL`/`WORKER_CRASH_LOOP` and zero `Failed · Retry`), dispatch-time `quota_skipped` archive, `HasReadyPendingReadOnly` wake gating, atomic `os.Rename` reject-vs-approve race, and Tier-0 `owner_replied_after` reconciliation (standalone + donor, rejecting fabricated `now` timestamps).

### PR 2: Unified `Needs Me` Queue, Mobile `ActionFeed` Sanitization, Desktop 1-Click `✓ Send`, Static `Start task` Presets & Freshness
- Build `View.ActionFeed` (4-tier unified priority + `renderNeedsMeState` fallback), exact 6-row `Counts.Subtitle`, Radar/CLI updates, `SanitizeStateForMobile` rebuilding `nmv.ActionFeed = needsme.BuildActionFeed(nmv.SignGroups, nmv.Decide)` from sanitized copies + scrubbed `MetaByID` + forced `DirectApproveEligible = false`.
- Fix `SignCard.Target` `"recipients"` scan, full `draftPayload` preview, `ContextUpdated` timestamp check (`> prop.CreatedAt`), `SignCard.DirectApproveEligible` + constant `Send`/`Save draft`/`Approve` labels, `ConsoleLinkRule.TaskVerb` across all 6 call sites, unambiguous `StartTaskPreset` + `POST /api/prepared/start-task` preset mode, deduplicated `LatestUpdate`, and restored `nm_donor_block` `InlineEvidence`.
- Unify `needs_me.partial.html` into `#nm-lane-action` / `#nm-action-list`, update `console.html` `patchNeedsMe` (reconciling `.nm-more` & `#nm-calm-state`, proper insertion after `#nm-pipeline-health-banner`, explicit unpin on transitions, `applyMobileRuntimeState` in `flushPendingCard`, desktop 1-click `data-direct-approve` with double-click `Set` guard, split `[ Start: <Verb> <Ref> | ▾ ]`, updated `"Ready to send"` copy).
- Update `webui_test.go`, `radar_test.go`, `phase2d_prepared_test.go`, `mobile_gateway_test.go`, and `needs_me_phase2_test.go`.
- **Tests:** 4-tier ordering, `MC-7` mobile `ActionFeed`/`MetaByID` redaction without mutating desktop state, `DirectApproveEligible` matrix (verified reply vs. `draft_only` vs. non-reply offer action vs. PII vs. `messaging` vs. mobile), `StartTaskPreset` unambiguous eligibility & air-gap rejection, false-positive `ContextUpdated` regression, deduplicated `LatestUpdate`, and donor `InlineEvidence` rendering.

### PR 3: Ready-to-Send Escape Hatches (`⋯` Menu + Failure-Safe Atomic `discardProposalIds`) & E2E CUJs
- Hydrate `MetaByID` for `DispSignoffContext` donors using filtered `effectivePendSet` + `DonorInFlight` on `SignGroup` (strictly zero `mutate` verbs in `SignCard.Actions` per `RT-9`).
- Add `internal/webui/sign_escape.go` (`validateDiscardProposalIDs`, `executeDiscardProposals`) and wire failure-safe `discardProposalIds` into `/api/needs-me/route` (using `effectivePendSet`), `/api/prepared/draft-reply`, and `/api/prepared/start-task`.
- Upgrade Ready-to-Send `⋯` menu in `needs_me.partial.html` (row-scoped vs. multi-proposal group-scoped donor footer) + fixed `:scope > .nm-overflow-items` lookup + `openRoutePickerPopover` direct-mode warning & undo toast copy in `console.html`.
- Add E2E CUJ test (`CUJ-73`: Auto-Draft Fan-Out → Unified 1-Click Send + Multi-Proposal Row/Group Escape Hatches + Static `Start task` Preset + Mobile `MC-5`/`MC-7` Parity) and register in `docs/product/0003-critical-user-journeys.md` (Gate `H5-E`).

---

## 9. Judgment Calls for Owner Lock-Down

Both independent adversarial reviews surfaced **3 genuine product judgment calls** (all security/concurrency bugs are already resolved above):

1. **Desktop 1-click `✓ Send` on brand-new outbound messages (`gchat_send` without an existing `threadId`):**
   - *Context:* Existing-thread replies (`connector_offer` with `TargetThreadKey != ""` + Ring-0 verified `recipients`/space + full preview + zero `RiskFlags`) are clearly bounded to one active conversation. By contrast, an untainted `hq gchat propose` (`gchat_send`, which records existing thread replies via `p.Metadata["threadId"]`) can target a large team room or start a brand-new message.
   - *Recommendation:* Restrict desktop 1-click (zero confirm popover) strictly to **existing-thread replies/comments** (`connector_offer` with `TargetThreadKey != ""`, and optionally `gchat_send` with non-empty `p.Metadata["threadId"]`), while keeping 1-tap inline confirmation for brand-new outbound conversations/rooms.
2. **1-click `[ Start: <Verb> <Ref> | ▾ ]` on cards with multiple whitelisted refs:**
   - *Context:* If a card mentions 2+ peer refs of the same priority (e.g., two different issues or two different PRs), 1-click guessing `[0]` could launch the wrong ref.
   - *Recommendation:* Enable 1-click split preset ONLY when there is a **single unambiguous top-priority ref** (and always start in `Vault (default)` with tooltip `"Starts in Vault — use ▾ to choose workspace"` so 1 click never silently creates an unwanted worktree); when multiple same-priority refs exist, keep `Start task` opening the pre-populated checkbox popover.
3. **Auto-draft daily budget & passive headroom:**
   - *Context:* Measured daily `DECIDE` volume is `4–7/day`.
   - *Recommendation:* `proactive.max_daily_auto_draft_spawns: 10`, with a `3`-spawn passive headroom reserve (`EffectiveAutoSpawns() < MaxDailySpawns - 3`) so background auto-draft never starves watcher triage or trips `CircuitOpen`, while manual `Draft reply` keeps its separate protected `6/day` lane.

---

## 10. Post-Launch Refinements (Implemented)

Following live dogfooding after PRs 1–3, six targeted refinements shipped on top of the locked design:

1. **First-class neutral `Done` on non-RSI `READY TO SEND` cards:** Non-RSI `READY TO SEND` rows expose a direct neutral `Done` button (`POST /api/reject` with `alreadyHandled: true`) calling `approvals.ReconcileExternalProposal` (`reconciled_external`) and closing the donor card as `acted_handled` without inflating RSI noise; RSI proposals continue requiring explicit `Reject & tombstone`.
2. **Desktop-only Ring-0 0-LLM `✎ Edit & send` (`POST /api/approve/edit`):** For `DirectApproveEligible` payload-verified existing-thread `connector_offer` replies on Desktop (`:4242` / sidecar only; hidden and HTTP `403` on Mobile `:4244` preserving `MC-5`), owners can tweak draft wording inline and send in 0 LLM tokens via `approvals.ApproveOfferWithEditedBody`, which preserves every non-`"body"` envelope field (`connector`, `account`, `action`, `thread_key`, `params`) bit-for-bit untouched and pipes the edited payload strictly over `/dev/fd/3`.
3. **Verified 1:1 DM (`DIRECT_MESSAGE`) space-level auto-reconciliation & sibling context:** `internal/watcher/dm_context.go` scopes multi-thread DM bursts (lookahead extended up to `now`) and Tier-0 `owner_replied_after` reconciliation across threads strictly within verified 1:1 `DIRECT_MESSAGE` spaces (`room_watermarks.json` `SpaceType == "DIRECT_MESSAGE"`, backfilled on quiet precheck ticks; multi-person spaces remain strict per-thread).
4. **Neutral `Done ▾ → Skip (won't do)` (`POST /api/prepared/resolve {"mode":"skip"}`):** Gives owners a dedicated non-penalizing opt-out for items they intentionally choose not to handle (`StatusActedHandled` + `DismissReason: "skipped_by_user"`, 5s Undo, zero RSI noise or Avoid-rule mutation).
5. **Precision soft workstream matching & wildcard suppression:** Demoted `same scope` from a standalone soft-match reason to a tie-breaker boost (`+10`) when another signal already matched, and upgraded `Not this task` on soft matches to suppress `(anchor, "*")` so one click clears false soft suggestions cleanly instead of cascading through weaker guesses.
6. **Sandbox-resilient Layer B `hq research` broker & CLI ergonomics:** Added Linux PID-namespace heartbeat fallback (`daemon.json` `HeartbeatAt` <= 60s) when `kill(pid, 0)` returns `ESRCH` across namespaces, unblocked `hq research --list` / `--help` in `ProfileBackgroundReadOnly`, added `hq tasks list` alias, and tightened `Start:` preset button labels for compact desktop/sidecar rendering.

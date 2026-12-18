# Product & Architecture Redesign: `Needs Me` Tab (`agy-hq` Console)

- **Status:** Implemented (Phases 0–4 shipped; Judgment Calls #1–#3 accepted and Call #4 static console retirement shipped — see [§12](#12-open-judgment-calls))
- **Baseline:** `agy-hq` `main` @ `dd75592` · Pure Go stdlib (`0` external deps)
- **Live-Vault Snapshot:** `2026-12-17T23:40Z` (anonymized counts/shapes only; strictly read-only)
- **Stance:** Decisive product redesign merging **Prepared for You** (RFC-0038) and **Quick Decisions** (RFC-0027) into one honest, obligation-based surface. Zero repository files or `<vault>/` state were modified.
- **Co-Design & Review:** Developed across two live external-family deep-tier reviewer rounds — Round 1 independent critique and design, followed by a fresh Round 2 adversarial review (`M1`–`M17` all resolved below). See [§9 Independent Reviewer Collaboration Ledger](#9-independent-reviewer-collaboration-ledger).
- **Builds On:** [RFC-0027](0027-muse-proactive-actions.md), [RFC-0038](0038-live-radar-extensible-signals-and-work-ahead.md) (`PR-1`–`PR-6`) *(sibling relative paths for `docs/design/` placement per Gate `H4-B`)*

---

## 1. Executive Summary & Verdict

`Needs Me` is broken at the **data-model level**, not the visual-polish level. Today it answers *"which outbox rows happen to have a brief or a button?"* when the user opens it asking *"what is blocked on me right now?"* Those are different sets, and on the live vault they barely overlap.

Six core design calls carry the redesign:

1. **Tier is the contract; `PrepCompleted` is a reading affordance, not an obligation.** `brief_rollup` never enters `Needs Me` as an ask or increments `Action Required`, even when it has a completed brief. The defect is `internal/webui/prepared_http.go:54-59` admitting `brief_rollup`, not `inbox-triage` generating briefs ahead of the Morning Brief.
2. **Every pending proposal renders exactly once — as its own signing sheet.** `SIGN` sits at the top of `Needs Me` with **Ring-0 facts** (action type, target, `RiskFlags`, full payload preview, canonical command, SHA-256, live expiry) **above a labelled divider over unverified donor narrative**. Outbox items referencing a proposal donate context and never render standalone; `approve_proposal` never executes from a decision button, and HTTP approval enforces **exact 64-hex SHA-256** inside `approvals.ApproveFromTrustedDaemon`.
3. **State-derived obligations render from live state, not event cards.** Workspaces waiting on the owner (`D9`) and overdue counterparty waits (`D7`) are computed live from the workspace ledger and `goals.json`. Their outbox items (`D6`/`D7`/`D9`) act strictly as push transport (and button donors for `D7`).
4. **Two clocks: "due" escalates, "moot" retires.** Past `deadlineAt` is **overdue** (escalates). Past a new optional `relevantUntil` is **moot** (retires for untainted items; demotes to a visible, collapsed `probably outdated` group for tainted items **only when corroborated by a trusted writer**, never on uncorroborated LLM or regex extraction, so an attacker in a thread cannot hide a legitimate ask). Tainted freshness and sort use immutable `firstSurfacedAt`, never sender-bumpable `UpdatedAt`.
5. **Every button tells the truth.** Dissolve the 5–9 flat grey buttons into a `1 + 1 + 2 + overflow` hierarchy. Back `Mute` with a real, deterministic, TTL-bounded `<vault>/memory/pulse/mutes.json` store enforced by `pulse.RunPrecheck` (never mutable for `Critical`, `D6`, or tainted items). Fix `reject_proposal` so rejecting a draft records `acted_handled` instead of inflating RSI noise, introduce a dedicated `expired` status for auto-closure, and return `409` if `Done` races a live pending proposal.
6. **One classifier, one renderer, four surfaces.** A pure `outbox.Classify` plus a neutral `internal/needsme` package (zero import cycles, zero new lock ranks) feeds one server-side Go `html/template` partial patched into the live DOM by **keyed per-card patching** (`data-card-key="<id>:<rev>"`), rendered directly for SSR and offline `StaticMode`, and summarized identically into `CONSOLE.md` and the SessionStart radar line.

### 1.1 Empirical Grounding: Live-Vault Dry-Run (`2026-12-17T23:40Z`)

At the snapshot, `items.jsonl` holds **`13,407` rows (`6.94 MB` / `6.62 MiB`)** (`13,393` open: `15` `pending`, `13,378` `delivered`; `14` closed). Pending approvals: **`0`**. Interventions (`≤ 2026-12-17T23:40:00Z`): **`134`** (`99` `approved`, `26` `rejected`, `6` `expired` [all `19–24d` old; `0` `≤7d`], `3` `superseded` [all `3` have `supersededBy` set and `restagedFrom` empty; all `3` replacements `approved`]). Active goals: **`0`**. Active workspaces: **`26`** (`15` non-landed changes, **`1` currently needing owner**).

Today the top `Action Required` tile displays **`18`** (`10` silently capped prepared items + `8` quick decisions) with the contradictory subtitle `0 pending · 0 ideas`. Executing the exact [§4.1](#41-outboxclassifyit-ctx-now-first-match-wins) classifier across all `13,407` rows joined against the workspace ledger and `interventions.jsonl` yields:

| Source Bucket (Current Vault) | Rows | Current `Needs Me` | New Disposition (`Reason`) | New Surface | Counted in `N`? |
|---|---:|---|---|---|---|
| `silent_ledger` (`delivered`, incl. `6` with `prepCompleted` + `1` `briefRelPath`-only) | `12,385` | Hidden (`6` inflate `CountActivePrepared`) | `12,385` `ledger(silent_ledger)` | `Ops` stats only | No |
| `brief_rollup` without brief (`799` `delivered`, `2` `pending` [both `inbox-triage`, `<1h`]; `678` `>7d`; incl. `12` with `decisions`†) | `801` | Hidden | `795` `ledger(other)` · `4` `absorbed(pulse_state)`† · `1` `settled(condition_cleared)` · `1` `settled(proposal_approved)` | `Ops` stats only (except `4` `pulse:ws:*` absorbed into `1` derived row) | No |
| `brief_rollup` **with brief**, `0` `proposalIds` (all `≤9h`: `12` `pending`, `1` `delivered`) | `13` | `Prepared for You` (capped at `10`, no `+5 more`) | `13` `fyi` | `LATER → Briefings` | No (`L`) |
| `brief_rollup` **with brief**, settled `proposalIds` (`1` `delivered` [1 ref], `1` `pending` [2 raw / `1` unique duplicate ref]; all `≤9h`)* | `2` | `Prepared for You` | `2` `settled(proposal_approved)` | Hidden (`settled`) | No |
| `interrupt` `D9` workspace pulse (`4` distinct keys, multiplicities `[3, 2, 1, 1]`, `3` `>7d`; all `delivered`) | `7` | `Quick Decisions` (`7` cards!) | `3` `absorbed(pulse_state)`† (multiplicity-`3` live ws) · `4` `settled(condition_cleared)` | `1` derived `DECIDE` row (after dwell)† | **`1`†** (or `0` `<30m` dwell) |
| `interrupt` `D6:proposal_ttl` (`delivered`, `>7d`, proposal `rejected`) | `1` | `Quick Decisions` (`1` card!) | `1` `settled(condition_cleared)` | Hidden (`settled`) | No |
| `interrupt` orphan (`!prep`, `0` decisions, all `delivered`; `183` tainted [`182` `inbox-triage`, `1` `general` `27.2d`], `1` untainted [`general`, `26.2d`]; `159` `>7d`; `7` carry `proposalIds` [`2` approved, `5` rejected]) | `184` | Invisible | `181` `ledger(delivered_no_ask)` · `2` `settled(proposal_approved)` · `1` `ask_stale(aged)` | `Ops` / hidden (`settled`) / `probably outdated` | No |
| Closed rows (`acted_handled: 8`, `dismissed: 5`, `promoted: 1`) | `14` | Hidden | `14` `closed` | None | No |
| **Total** | **`13,407`** | **`18` shown (`23` eligible)** | — | **`0` sign · `0–1` decide · `13` later** | **`1`†** (was `18`) |

**Exact disposition reconciliation (sum = `13,407`, dwell met):** `13,361` `ledger` (`12,385` `silent_ledger` + `795` `other` + `181` `delivered_no_ask`) + `14` `closed` (`8` `acted_handled` + `5` `dismissed` + `1` `promoted`) + `13` `fyi` (**exact `L = 13`**) + `7` `absorbed(pulse_state)` (`3` `D9` `interrupt` + `4` `D9` `brief_rollup`, all `7` collapsed into `1` derived row; or `7` `pending_dwell` if `<30m`) + `6` `settled(condition_cleared)` (`4` `D9` `interrupt` + `1` `D9` `brief_rollup` + `1` `D6`) + `5` `settled(proposal_approved)` (`2` prepared `brief_rollup` + `2` `interrupt` orphan + `1` `sleep-consolidate` `brief_rollup`) + `1` `ask_stale(aged)` = **`13,407`**.

*\*Read-only join against `<vault>/memory/interventions.jsonl` (`≤ 2026-12-17T23:40:00Z`) confirms both unique proposals referenced by the `2` prepared `brief_rollup` rows were `approved` on `2026-12-17` (the `pending` row lists the same proposal ID twice: `2` raw refs, `1` unique). Rule 6 settles both as `settled(proposal_approved)`, leaving **`13` `fyi`** (`L = 13`).*

*†Live workspace ledger shows `1` workspace needing owner; it matches the multiplicity-`3` bucket of the `7` `D9` `interrupt` rows (`3` `absorbed` + `4` `settled(condition_cleared)`). With the proposed `30m` shared dwell threshold ([§8.4](#84-d9-and-d6-pulse-hygiene)), it counts as `1` once waiting `≥30m` (absorbing `7` rows total across both tiers) and `0` while `<30m` (all `7` become `pending_dwell`, visible on `Work`). The `12` open non-prep `brief_rollup` rows that carry `decisions` (subset of the `801` above) are all **untainted** (`0` tainted, `0` `D6`/`D7`/`D8`/`D5`/delegate queue) and `delivered`: `5` `pulse` `D9` rows (`pulse:ws:*`, downgraded by `quiet_hours` → `4` `absorbed(pulse_state)` + `1` `settled(condition_cleared)` under Rule 7), `6` `sleep-consolidate` advisory rows (`rsi-adv:*`, `spawn_investigation` + `dismiss_noisy` → `6` `ledger(other)`), and `1` `sleep-consolidate` proposal row (`rsi-prop:*`, `approve_proposal` + `reject_proposal`, `approved` `2026-12-01` → `1` `settled(proposal_approved)`).*

> [!WARNING]
> **Critical Recall Caveat — Verify Before Shipping Phase 1:** Across the entire vault history, **`29 / 29`** brief-bearing (`prepCompleted || briefRelPath != ""`) items (`28` with `prepCompleted: true` + `1` `briefRelPath`-only `silent_ledger` row downgraded by `thread_cooldown`) are `brief_rollup` (`22`: `13` pending, `2` delivered, `7` `acted_handled`) or `silent_ledger` (`7`, delivered) — **`0` are `interrupt`**. On the `15` open prepared items, `relevanceScore` is `0` (`9` items) or `25` (`6` items), `3` carry `editorialVerdict=rollup` (downgraded by `dispatcher.go:336-352` because `EvaluateDeterministicGate` at `internal/proactive/score.go:21, 306-308` drops passive tainted items below `75`), `8` contain explicit FYI cues (`no action / optional / informational / digest / no urgent / no reply`; `7` zero-ref + `1` approved-ref), and **`7` lack FYI cues** (`6` zero-ref landing in `LATER → Briefings`, plus `1` approved-ref settled under Rule 6). That means Rule 9's external-ask branch has **never fired on live data**. Before locking Phase 1 without a promotion rule, spot-check those `7` non-FYI items (especially the `6` landing in `LATER`; see [Judgment Call #1](#12-open-judgment-calls)).

### 1.2 Summary of Verified Defects Addressed

| # | Defect | Primary-Source Evidence |
|---|---|---|
| D1 | `Prepared` admits all `brief_rollup` rows and silently truncates at `10` (violating `PR-5`) | `internal/webui/prepared_http.go:28, 54-59, 83-85`; `skills/inbox-triage/SKILL.md:31` |
| D2 | `Prepared` items ranked `11+` leak into `Quick Decisions` without their brief | `internal/webui/living_spaces_http.go:40-57` (`preparedIDs` built after slice cap) |
| D3 | `Action Required` KPI subtitle contradicts headline (`18` vs `0 pending · 0 ideas`); omits `OverdueWaits`; traps `ConsoleDefaultTab` | `internal/webui/obs_view.go:24-37`; `console.html:450-454, 2739, 2758-2759` |
| D4 | **Three divergent counts** across Go SSR, JS, and Front Desk radar (`pending`-only) | `obs_view.go:24`; `console.html:2739`; `internal/radar/radar.go:768-784` |
| D5 | `Quick Decisions` executes `approve_proposal` with `RequireExpectedSHA: false`, no confirm, no payload preview, no `RiskFlags`, and no SSR `data-sha`/`data-rev` | `prepared_http.go:556-560`; `internal/pulse/act.go:68-116`; `console.html:594, 2841` |
| D6 | Even `Prepared`'s SHA-bound confirm shows only a 160-char preview — no `RiskFlags` and no message body | `internal/outbox/decisions.go:183-187`; `console.html:2054, 2188` |
| D7 | One proposal can appear simultaneously in `Pending Approvals`, `Quick Decisions` (`D6`), and `Prepared` (and twice when expired) | `console.html:517-601`; `internal/pulse/pulse.go:791-873` |
| D8 | No path closes outbox items when a proposal settles outside `pulse/act.go` (`approvals` cannot import `outbox`) | `internal/webui/webui.go:470-496`; `internal/approvals/` |
| D9 | `Resolve` and `dismiss_handled` leave live pending proposals alive, manufacturing future `D6` expiring/expired alerts | `prepared_http.go:248`; `internal/pulse/act.go:195-197` |
| D10 | `Mute Workspace Nudges` is dishonest — sets `dismissed` + RSI stats only; `pulse` enforces zero mutes | `pulse.go:995`; `act.go:203-217`; `internal/rsi/miner.go:908-925` |
| D11 | `reject_proposal` records `StatusDismissed`, inflating RSI `InterruptNoisyCount` | `act.go:152`; `internal/outbox/outbox.go:1595-1601` |
| D12 | `D9` embeds count in `dedupKey` (`d9:ws-needs:<k>:<needs>`), never upserts, never auto-resolves, and suppresses `1→2→1→2` for 30 days | `pulse.go:978-981, 1063, 1081-1085` |
| D13 | Zero `DeadlineAt` calls in `pulse.go`; `D6` bakes frozen relative minutes (`"Expiring in %dm"`) into `Title` | `pulse.go:815`; repo grep (`0` occurrences) |
| D14 | Ack-only buttons (`Got It — Dismiss`, `Acknowledged`, goalless `Park 4h`) qualify `TierInterrupt` cards as `Quick Decisions`; `Quick Decisions` lacks `external` badge, Undo, Snooze, `Open Thread`, brief | `living_spaces_http.go:48`; `pulse.go:367-377, 425-446, 675-681, 732-738, 993-995`; `console.html:580-601, 2833-2852` |
| D15 | `Prepared` renders 5–9 flat grey buttons with no hierarchy, no relative age, no source tag, and raw `precheck: ...` jargon | `console.html:2025-2077`; `2026-12-17T23:15Z` screenshots |
| D16 | `5s` poll wipes open inline popovers/inputs via `innerHTML`; `showUndoToast` is single-slot; `goals-waits-section` never refreshes on poll | `console.html:1307-1319, 1364, 2725-2875, 3024-3052` |
| D17 | Snooze popover puts UTC into `datetime-local`, shows raw `snake_case` enums, and looks up only `preparedItems` | `console.html:1956-2014` |
| D18 | `StaticMode` strips `proactiveV3` from bootstrap JSON; SSR `Prepared` has zero buttons, hidden items `4–10` with no reveal, dead `prepared-*` static commands, copies refused `hq outbox act` for approve, and emits nonexistent `hq approvals dismiss-expired` (CLI implements `dismiss` only) | `obs_view.go:57-67`; `console.html:499-512, 1880-1900`; `cmd/hq/proactive_cli.go:36-76`; `cmd/hq/proactive_v3_cli.go:439`; `cmd/hq/main.go:503` |
| D19 | `CONSOLE.md` omits `PreparedItems`, prints `DecisionCards` `Title`/`Summary` without checking `Tainted`, and suggests `hq outbox act` for `approve_proposal` | `internal/webui/console_md.go:170-181` |
| D20 | `sanitizeEvidence` checks `https://` prefix without `net/url` userinfo check (`https://trusted@evil.com` passes) | `internal/outbox/outbox.go:1000-1024` |
| D21 | `CountActivePrepared` counts `brief_rollup` + `silent_ledger` with `PrepCompleted` (`15 + 6 = 21 >= 10`, latent cap starvation once wired; line `210` ignores `BriefRelPath`) | `internal/proactive/score.go:207-218` |
| D22 | `outbox.List` is called `3×` per cache-miss state load (`6.94 MB` each) and can rewrite `items.jsonl` on GET to wake snoozes; `approvals.List` also calls `ExpireStaleProposals` on GET; every click parses `items.jsonl` `≥3×`; `computeVaultStateFingerprint` omits `pulse/mutes.json`, `pulse/state.json`, and `interventions.jsonl` (`workspaces.json` is already checked at `webui.go:702`) | `webui.go:676-705, 784, 838`; `approvals.go:580`; `living_spaces_http.go:40, 45`; `outbox.go:1281-1295`; `decisions.go:192-204` |
| D23 | Prepared pending `brief_rollup` rows double-surface (in `Prepared` and in the next Morning Brief via `PeekBriefItems`) | `outbox.go:1325-1341` |

---

## 2. Wireframes (~780 px Side-Pane Width)

### 2.1 Busy State (Active Sign-Offs, Derived Obligations, Undo Tray & Pinned Card)

```text
+------------------------------------------------------------------------------+
|  agy-hq Console  v0.5.0-dev            (*) LIVE   Updated 14:22   [Refresh]  |
+------------------------------------------------------------------------------+
| +------------------+ +------------------+ +----------------+ +-------------+ |
| | ACTION REQUIRED! | | ACTIVE WORK      | | TODAY UNCACHED | | EST. COST   | |
| | 6                | | 18               | | 124M · 90%     | | ~$310.00    | |
| | 2 sign · 4 decide| | 26 ws · 2 goals  | | 1.2B gross     | | Saved $820  | |
| | · 3 urgent       | |                  | |                | |             | |
| +------------------+ +------------------+ +----------------+ +-------------+ |
|  (border: danger)                                                            |
|                                                                              |
|  [Needs Me (6!)]  [Work (18)]  [Memory (54)]  [Tokens (124M)]  [Ops (3)]     |
+------------------------------------------------------------------------------+
|  Stacked Undo Tray (outside #panel-needs_me; up to 5; pauses on hover/focus) |
|  [ Not useful · added "Avoid: release digest"   [Undo & remove] (8s)   x ]   |
+------------------------------------------------------------------------------+
|  Needs you: 6   ·   1 timed out   ·   13 later   ·   1 muted                 |
|                                                                              |
|  SIGN (2)                                     SHA-256 Outbound Authorization |
|  +=+=======================================================================+ |
|  |#| SIGN · connector_reply             (!) expires in 47m   sha a1b2c3d4..| |
|  |#| Send reply to vendor@example.com via mail · work          [Ring-0]    | |
|  |#| [!] Contextual PII warning: phone_number                              | |
|  |#| +--- Message preview (max 160px scroll) ----------------------------+ | |
|  |#| | Hi — confirming Thursday 3pm works for the security review.       | | |
|  |#| +-------------------------------------------------------------------+ | |
|  |#| $ hq offer send --id prop-901                                         | |
|  |#| - - - Context from external source (unverified) - - - - - - - - - - - | |
|  |#| > [Brief] Reply needed: security review scheduling    [context upd.]  | |
|  |#|   Why now: you are listed as the reviewer on this thread.             | |
|  |#|                                                                       | |
|  |#| [ v Approve (a1b2c3d4e5f6) ]  [ x Reject v ]  Open thread        ...  | |
|  +=+=======================================================================+ |
|  |#| SIGN · external_action                   expires in 19h sha 9f8e7d6c..| |
|  |#| Post weekly rollout status to #eng-updates                            | |
|  |#| $ hq gchat send --to "#eng-updates" --body "Rollout at 50%."          | |
|  |#|                                                                       | |
|  |#| [ v Approve (9f8e7d6c5b4a) ]  [ x Reject ]                       ...  | |
|  +-+-----------------------------------------------------------------------+ |
|  > 1 timed out unsent                                    Re-open 24h / Drop  |
|                                                                              |
|  DECIDE (4)                                      Live Obligations & Reviews  |
|  +-+-----------------------------------------------------------------------+ |
|  |#| [mail · work]  LOCAL  3d ago               [overdue 1d] (solid/danger)| |
|  |#| > [Brief] Finalize Q1 capacity numbers                                | |
|  |#|   Owner sign-off needed before capacity lock; sheet link attached.    | |
|  |#|   Why now: linked to active goal Q1 Planning.                         | |
|  |#|   [> PR #412]  [> Capacity sheet]   [Updates (2) >]                   | |
|  |#|                                                                       | |
|  |#| [ Open thread ]  [ Mark ready ]             Snooze v   Done v    ...  | |
|  +-+-----------------------------------------------------------------------+ |
|  |:| [mail · work]  EXTERNAL  2h ago    [claimed due Fri] (dashed/neutral) | |
|  |:| v [Brief] Contract redlines on clause 4       [Updated — Refresh]     | |
|  |:|   Counterparty asks whether indemnification cap stays at 12 months.   | |
|  |:|   Why now: direct question addressed to you.                          | |
|  |:|   +--- <iframe sandbox=""> srcdoc (pinned while open) --------------+ | |
|  |:|   | ### Clause 4 diff summary ...                                   | | |
|  |:|   +-----------------------------------------------------------------+ | |
|  |:| [ Open thread ]                             Snooze v   Done v    ...  | |
|  +-+-----------------------------------------------------------------------+ |
|  |#| [goal · waiting]  LOCAL  1d ago            [overdue 6h]               | |
|  |#| Waiting on Alex (alex@example.com) — API quota exception              | |
|  |#|   Goal: q1-launch · via mail · prior draft expired 18h ago            | |
|  |#|                                                                       | |
|  |#| [ Re-open expired reply ]  [ Open thread ]  Snooze v   Done v    ...  | |
|  +-+-----------------------------------------------------------------------+ |
|  |#| [workspace]  LOCAL  2h waiting             [3 changes waiting]        | |
|  |#| feature-auth-refactor                                                 | |
|  |#|   · PR #801 — Add token rotation guard  (needs you)                   | |
|  |#|   · PR #802 — Wire rotation config      (needs you)                   | |
|  |#|   · PR #803 — Rotation integration test (needs you)                   | |
|  |#|                                                                       | |
|  |#| [ Open in Work ]                            Snooze v   Mute v    ...  | |
|  +-+-----------------------------------------------------------------------+ |
|  > 2 probably outdated (excluded from count)                   [Clear all]   |
|                                                                              |
|  > LATER (13)  —  11 in next brief · 2 recent · 0 ideas · (1 snoozed)        |
|                                                                              |
|  Cleared today: 3 by you · 2 auto >   Hidden: 2 stale · 1 muted · 1 snoozed  |
+------------------------------------------------------------------------------+
  Legend: |#| = 3px solid rail (local/trusted)   |:| = 3px dashed rail (external)
          Note: a single item linked to 2 pending proposals renders one group
          header with 2 independent signing rows ("1 of 2", "2 of 2"), both in S.
```

### 2.2 Calm / Inbox-Zero State (`N = 0`)

```text
Case A — Truly clear (N = 0, timed out = 0):
  KPI tile: [ ACTION REQUIRED | 0 | All clear ]  (border: ok)
  Default tab on fresh open: `Work` (if active tasks > 0), else `Needs Me`.

  Inside `Needs Me`:
  +----------------------------------------------------------------------------+
  |  (v) Nothing needs you right now.                                          |
  |      Active tasks and goals live in Work.                                  |
  +----------------------------------------------------------------------------+
  |  > LATER (13)  —  11 in next brief · 2 recent · 0 ideas · (0 snoozed)      |
  |                                                                            |
  |  Cleared today: 5 by you · 1 auto >   Hidden: 2 stale · 1 muted            |
  +----------------------------------------------------------------------------+

Case B — No live asks, but unsent timed-out approvals exist (N = 0, k = 2):
  KPI tile: [ ACTION REQUIRED | 0 | Nothing waiting · 2 timed out ] (border: warn)
  (Never prints "All clear · 2 timed out" — expired unsent drafts are failures.)

  Inside `Needs Me`:
  |  SIGN (0)                                                                  |
  |  > 2 timed out unsent                                  Re-open 24h / Drop  |
  |  +-----------------------------------------------------------------------+ |
  |  |  Nothing else waiting on you.                                         | |
  |  +-----------------------------------------------------------------------+ |
  |  > LATER (13)  —  11 in next brief · 2 recent · 0 ideas                    |

StaticMode (offline hq_console_live.html) adds a top banner:
  [ SNAPSHOT · as of 14:22 · Buttons copy CLI commands (no live actions) ]
  and replaces `Show k more` with plain HTML `<details><summary>...</summary>`.
```

---

## 3. Product Contract, Information Architecture & Routing

### 3.1 Admission Contract

> **`Needs Me`** is the set of **live obligations that only the owner can discharge**, each shown **once**, each with an honest primary verb that completes or advances it.

Every counted row in `SIGN ∪ DECIDE` must pass four tests:

| Test | Meaning | Excluded Today-Noise |
|---|---|---|
| **Owner-only** | Requires the owner's authority (sign), judgment (choose), or hands (reply/review) | FYI digests, optional meeting recaps, `"no actions assigned to you"` (`8/15` live prepared) |
| **Live** | True right now, re-derived against current ledgers | `D9` cards for resolved workspaces (`4/7` `interrupt` rows settled; the other `3/7` all point to the `1` live workspace and collapse into `1` derived row); `D6` card for settled proposal (`1/1` live) |
| **Actionable here** | Carries a verb beyond `"acknowledge"` (sign, reply, follow up, review, choose) | Ack-only `TierInterrupt` pulse cards: `D1` `"Pre-Meeting Prep — Got It — Dismiss"` (when no expired draft, `pulse.go:367-377, 425-446`), `D4` `"Window Started — Got It"` (`pulse.go:670-683`), and `D5` `"Schedule Conflict — Acknowledged"` (`pulse.go:727-740`) |
| **Once** | One counted row per real-world obligation | Same proposal appearing in `Pending Approvals`, `Quick Decisions`, and `Prepared` |

`Needs Me` is **not** a notification archive, a Morning Brief replica, a goals dashboard, an ideas inbox, or an ops health monitor. The calm empty state must be reachable whenever `N == 0` (no permanently rendered empty `Pending Approvals` or `Ideas` boxes).

### 3.2 Information Architecture: Two Lanes, One Collapsed Drawer, No New Tab

| Current Surface | New Destination | Counted in `N`? | Rationale |
|---|---|---:|---|
| `Pending Approvals` | **`SIGN` lane (top)** | Yes (`S`, 1 per proposal) | Highest-consequence action; stops sitting below FYI digests |
| `Prepared` / outbox items referencing a pending proposal | **Donor context inside the `SIGN` card** | No (counted via proposal) | Eliminates double/triple-counting and enforces one signing ceremony |
| `Timed-Out Approvals Unsent` (`≤7d`) | **Collapsed row inside `SIGN`** (renders even when `S == 0`) | No (shown in subtitle if `N == 0` & in-panel bar) | Keeps expired unsent drafts visible without permanent badge inflation |
| `Prepared` on `interrupt` (passing Rule 9) | **`DECIDE` lane** | Yes (`A`, 1 per card) | Real asks with attached brief |
| `Quick Decisions` | **Dissolved:** proposal kinds → `SIGN`; `D9`/`D7` → derived rows; consequential non-proposal `interrupt` → `DECIDE`; ack-only → `LATER` / `ledger` | Only `SIGN` / `DECIDE` | `"Has a button"` is not `"is a decision"` |
| `OverdueWaits` (from `goals.json`) | **`DECIDE` lane (derived row)**; open `D7` donates buttons | Yes (`A`, 1 per wait) | Live obligation; previously had no actions and wasn't refreshed on poll |
| Workspace `NeedsOwner > 0` (`≥30m` dwell) | **`DECIDE` lane (derived row, 1 per workspace)**; `<30m` stays on `Work` | Yes (`A`, 1 per workspace) | Always live; matches card count `N`; change count shown on badge |
| `ask_stale` (aged `72h–14d` or tainted moot) | **Collapsed `▸ j probably outdated` row inside `DECIDE`** | No | Keeps stale items recoverable with bulk `Clear` without polluting `N` |
| `Prepared` on `brief_rollup` (`pending` or delivered `≤48h`, created `≤7d`) | **`LATER → Briefings (FYI)`** (collapsed drawer) | No (`L`) | Explicit reading room for next Morning Brief (`In next brief` vs `Delivered in brief`) |
| Non-ask `interrupt` (`pending` `≤7d` or delivered `≤24h`) | **`LATER → Recent notices (24h)`** | No (`L`) | Catches scrolled-away Front Desk nudges and quiet-hours-pending notices (bounded at `7d` while pending) |
| `Proactive Ideas Feed` (`ideas_feed`, `pending`, incl. `D10` stale drafts) | **`LATER → Ideas`** | No (`L`) | Optional by definition; removes permanent empty card (delivered `D10` falls to `ledger` and expires only once absent from a verified snapshot: `exists && valid && !stale` via `LoadDraftsCacheWithStatus`) |
| Active `Snoozed` items (not yet due) | **`LATER → Snoozed`** (with wake time + `Wake now`) | No (excluded from `L`) | Lets owner inspect/override snoozes without raising counts |
| Active non-overdue `Goals` | **`Work` tab** (above/alongside Active Workspaces) | No | Ongoing state, not an immediate ask |
| `silent_ledger`, `delivered` rollups `>48h`, `>24h` notices | **`Ops` ledger summary** (`hq outbox list --disposition=ledger`) | No | Never belongs in an attention surface |

**Why no 6th tab:** At ~780 px, the 5-tab bar already spans nearly the full width. Adding a `"Feed"` or `"Digest"` tab creates a second badge competing for the same glance and duplicates the Morning Brief. A collapsed, uncounted `LATER` drawer keeps every briefing one click away without demanding attention.

### 3.3 Canonical Proposal Deduplication

Let `refs(I)` be `I.ProposalIDs ∪ {d.ProposalID | d ∈ I.Decisions, d.ProposalID != ""}`, rewriting each ID through a single cycle-guarded **`ForwardedTo` map (`P_old → P_new`)** derived from **both**:
- **`restagedFrom`:** `Proposal.Metadata["restagedFrom"] → p.ID` across `pending/*.json` and `interventions.jsonl` (`approvals/restage.go:25,35`), and
- **`supersededBy`:** `p.ID → p.SupersededBy` across `Decision == "superseded"` records in `interventions.jsonl` (written by `SupersedeByThread` at `approvals.go:533-556` and `SupersedeByConvAndType` at `reconcile.go:23-43` — note those records set `SupersededBy`, not `Metadata["restagedFrom"]`, and `--update-existing` at `outbox.go:1146-1148` appends `ProposalIDs` without removing superseded IDs). *(A `"superseded"` record with empty `SupersededBy` lands in `SupersededTerminal`; a rewrite cycle fails closed to `settled(unknown_ref)`.)*

Rewriting keeps donor context attached when a proposal is restaged or superseded (even if `P_new` was not appended to `I.ProposalIDs`) and prevents a donor holding `[P1_superseded, P2_rejected]` from vanishing as `settled(unknown_ref)`.

1. **One row per pending proposal `P`.** Every `P ∈ Pending` gets a signing row in `SIGN`, ordered by `ExpiresAt` ascending (earliest first, missing last).
2. **One context donor per `P`.** Open non-`pulse` items (`SourceSkill != "pulse"`, excluding `D1`/`D6`/`D7` proposal-bearing rows and any future proposal-linked detector such as `D10` — **`M10`**) with `P ∈ refs(I)` attach as `signoff_context` and never render standalone. The single donor is chosen by: `PrepCompleted` > `Tier == interrupt` > earliest `firstSurfacedAt` (or newest for untainted). Other attached non-pulse items collapse to `+k related notices ▸`. If no non-pulse donor exists, the `SIGN` card renders **Ring-0 facts only**. *(RSI proposal cards `rsi-prop:*` emitted by `sleep-consolidate` at `internal/rsi/proposer.go:293, 741-767` attach as non-pulse donors and retain their `rsi.RecordTombstone` contract via `POST /api/reject` and `StaticMode`; see [§5.3](#53-honest-backend-contract-per-verb).)*
3. **Multi-proposal item (`|refs(I) ∩ Pending| > 1`).** Renders as one group header (carrying the donor narrative below a divider) enclosing `k` independent signing rows (`1 of 2`, `2 of 2`). Each signing row has its own SHA-256 `Approve` / `Reject` buttons and counts as `1` in `S`.
4. **Expired (`≤7d`).** Same donor attachment applies to the collapsed `▸ k timed out unsent` row inside `SIGN`.
5. **Strict snapshot read order (`M7`).** Always read **`items.jsonl` first**, then **`pending/` + `interventions.jsonl`**. A proposal approved concurrently between reads appears in `Approved` rather than falling into limbo.
6. **Settled vs. unknown refs (`M7`).** Classify every `Decision` written by `internal/approvals/` (`approved`, `reconciled_external` [`reconcile.go:330`], `rejected`, `stale_conflict` [`approvals.go:764`], `expired`, `expired_dismissed`/`dismissed` [`restage.go:21,200`], `restaged`, `superseded`):
   - Every ref in `Approved ∪ Reconciled` → `settled(proposal_approved)` (if all in `Approved`) or `settled(proposal_reconciled)` (if any `reconciled_external`; hidden, sweepable).
   - At least one ref absent from `Pending ∪ ExpiredAll ∪ Approved ∪ Reconciled ∪ Rejected ∪ SupersededTerminal` (e.g., pruned history, corrupted ID, or rewrite cycle) → `settled(unknown_ref)` (never falsely prints `"draft discarded"`). *(Note: `Expired7d` excludes `restaged`, `expired_dismissed`, `dismissed`, and `superseded`, matching `restage.go:19-29`, while `ExpiredAll` retains `expired`, `expired_dismissed`, and `dismissed`.)*
   - Otherwise (all refs positively known, none pending/expired-7d, and at least one in `Rejected ∪ ExpiredAll ∪ SupersededTerminal`, where `Rejected` includes `stale_conflict`) → strip dead proposal buttons, attach `"draft discarded"` chip, and fall through to normal classification (rejecting or losing a bad draft does not automatically discharge an underlying obligation to reply).

---

## 4. Pure Classifier & Two-Clock Staleness

### 4.1 `outbox.Classify(it, ctx, now)` (First Match Wins)

Implemented in a new pure file `internal/outbox/disposition.go` (zero I/O, zero locks). `ClassifyContext` holds `Pending`, `Expired7d`, `ExpiredAll`, `Approved`, `Reconciled`, `Rejected` (incl. `stale_conflict`), `SupersededTerminal`, `ForwardedTo` (`map[string]string`, merging `restagedFrom` and `supersededBy`), `RenderedAbsorbKeys` (the exact set of keys whose absorbing card is actually rendered/paged in `NeedsMeView` — **`M8`**), `MutedAbsorbKeys` (derived keys currently hidden by an active mute/snooze), and `DwellAbsorbKeys` (derived `D9` keys currently below the `30m` dwell threshold).

Helpers:
- `isClosed(I)`: `status ∈ {dismissed, acted_handled, promoted, expired}`.
- `isDueWake(I, now)`: `status == snoozed && SnoozeUntil != "" && parse(SnoozeUntil) <= now` (derived on read; no write on GET). *(Note: `ValidateWakePredicate` at `wake.go:61-67` already requires `FallbackAt`, and `SnoozeWithPredicate` at `decisions.go:242-244` copies it to `SnoozeUntil`. Legacy rows with `status == snoozed && SnoozeUntil == ""` return `false` and remain `snoozed` until woken by the daemon's `WakeSnoozedItems`.)*
- `firstSurfacedAt(I)`: `ConsoleSurfacedAt` if non-empty, else `CreatedAt` (**immutable** — never bumped by `--update-existing` — **`M6`**).
- `freshClock(I)`: `firstSurfacedAt(I)` when `I.Tainted`; `UpdatedAt` (fallback `CreatedAt`) when `!I.Tainted` (**`M6`**).
- `deliveredClock(I)`: `firstNonEmpty(DeliveredAt, FrontDeskDeliveredAt, MobileQueuedAt, ConsoleSurfacedAt)`; if all are empty (legacy rows created before `DeliveredAt` — today `OutboxItem` at `outbox.go:100-146` has no generic `DeliveredAt`, only `FrontDeskDeliveredAt` at line `140`, and `0/1,008` open non-`silent_ledger` rows have any of the three set), `CreatedAt` when `I.Tainted` (cannot be extended by sender `--update-existing`) and `UpdatedAt` (fallback `CreatedAt`) when `!I.Tainted`.
- `consequential(d)`: `kind ∈ {approve_proposal, reject_proposal, restage_proposal, skip_checklist, promote_goal, spawn_investigation}` or (`park_until` with `GoalSlug != ""`). Ack-only: `dismiss_handled`, `dismiss_noisy`, `park_until` without `GoalSlug`.
- `live(I)`: `I.Decisions` minus proposal options targeting raw `d.ProposalID`s not in `Pending` (or `Expired7d` for `restage_proposal`) — stale buttons targeting a superseded/restaged `P_old` are stripped even while donor context forwards to `P_new`.
- `isAckOnly(I)`: `len(live(I)) > 0 && !hasConsequential(live(I))`. *(Untainted items with `0` live decisions — e.g., `voice-call` takeover/question prompts, `scoped-delegate` egress blocks, `monitor` alerts, manual `hq outbox add --tier=interrupt`, or a rejected-draft donor whose `[approve_proposal, reject_proposal]` buttons were stripped — return `false`.)*
- `notDowngraded(I)`: `DowngradedBy == ""` and `EditorialVerdict ∉ {rollup, drop}`.

| Rule | Condition | Disposition (`Reason`) | Surface |
|---:|---|---|---|
| 0a | `isClosed(I)` | `closed` | None |
| 0b | `status == snoozed && !isDueWake(I, now)` | `snoozed` (**`M9`**) | `LATER → Snoozed` |
| 1 | `Tier == silent_ledger` | `ledger` | `Ops` only |
| 2 | `Tier == ideas_feed && (pending \|\| isDueWake)` | `idea` | `LATER → Ideas` |
| 3 | `D6` pulse family (`Detector ∈ {D6:proposal_ttl, D6:proposal_expired}` or `pulse:proposal:` prefix) | If key ∈ `RenderedAbsorbKeys`: `absorbed(d6)`; else `settled(condition_cleared)` | Absorbed into `SIGN` / timed-out, or hidden |
| 4 | `refs(I) ∩ Pending ≠ ∅` | If `SourceSkill == "pulse"`: `absorbed(pulse_proposal)`; else `signoff_context` (**`M10`**) | `SIGN` donor (if non-pulse) |
| 5 | `refs(I) ∩ Expired7d ≠ ∅` | If `SourceSkill == "pulse"`: `absorbed(pulse_expired)`; else `expired_context` | Timed-out row donor (if non-pulse) |
| 6 | `refs(I) ≠ ∅` | Rewrite cycle or any ref outside `Pending ∪ ExpiredAll ∪ Approved ∪ Reconciled ∪ Rejected ∪ SupersededTerminal` → `settled(unknown_ref)`; all in `Approved ∪ Reconciled` → `settled(proposal_approved)` / `settled(proposal_reconciled)` (**`M7`**); else strip dead buttons + set `"draft discarded"` flag and **fall through** | Hidden or falls through |
| 7 | Derived stateful pulse families (`D7` wait `pulse:wait:`, `D9` workspace `pulse:ws:`) | If key ∈ `RenderedAbsorbKeys`: `absorbed(pulse_state)`; elif key ∈ `MutedAbsorbKeys`: `muted`; elif key ∈ `DwellAbsorbKeys`: `pending_dwell`; else `settled(condition_cleared)` (**`M8`**) | Derived row, or hidden with exact bucket |
| 8 | `RelevantUntil != ""` and `now > RelevantUntil` | If `!Tainted`: `settled(moot)`; elif `Tainted && RelevantUntilCorroborated && !hasFlag(relative_time_inferred)` and would pass Rule 9: `ask_stale(moot_claimed)`; else (uncorroborated tainted `RelevantUntil`, whether LLM-extracted or regex-inferred) **chip only**, fall through (**`M5`**) | Hidden, `probably outdated`, or hint chip |
| 9 | `Tier == interrupt && notDowngraded(I) && ((!Tainted && (!isAckOnly(I) \|\| Critical)) \|\| PrepCompleted \|\| hasConsequential(live(I)))` | Fresh if (`DeadlineCorroborated && now ≤ DeadlineAt + 7d`) or `now ≤ freshClock(I) + 72h` → `ask`; else `ask_stale(aged)` (**`M6`**) | `DECIDE`, or `probably outdated` |
| 10 | `Tier == interrupt` (no ask) | If `pending \|\| isDueWake`: `notice` if `now ≤ firstSurfacedAt(I) + 7d`, else `ledger(pending_no_ask_expired)`. Else (`delivered`): `notice` if `now ≤ deliveredClock(I) + 24h`, else `ledger(delivered_no_ask)` (**`M9`**) | `LATER → Recent notices`, or `Ops` |
| 11 | `Tier == brief_rollup && hasBrief(I) && now ≤ CreatedAt + 7d && (pending \|\| isDueWake \|\| now ≤ deliveredClock(I) + 48h)` | `fyi` | `LATER → Briefings` |
| 12 | Anything else | `ledger` | `Ops` only |

*Why `D1`/`D4`/`D5` and `D8`/`D10` match [§3.1](#31-admission-contract):* Because Rule 9 requires `!isAckOnly(I)` on untainted interrupts without `Critical`, `PrepCompleted`, or a consequential live button, ack-only `pulse` interrupts (`D1:pre_meeting_prep` at `pulse.go:425-446` when `expiredID == ""`, plus the `Tainted: true` branch at `pulse.go:354-380`; `D4:window_transition_ping` at `pulse.go:670-683`; and `D5:interval_conflict` at `pulse.go:727-740`) drop to Rule 10 (`notice` / `ledger`) unless later given a consequential verb or `PrepCompleted` brief. `D5:coverage_gap` (`pulse.go:771-784`) and `D8:parked_horizon_wakeup` (`pulse.go:936-950`, which carries consequential `park_until(GoalSlug)`) already emit at `TierBriefRollup` and bypass Rule 9 by tier.

*Why `D10` is excluded from Rule 7:* `D10:stale_unsent_draft` (`pulse.go:1035-1048`) emits at `TierIdeasFeed` with no `ProposalIDs` and no derived `DECIDE` row. Pending `D10` exits at Rule 2 (`idea`), delivered `D10` falls to Rule 12 (`ledger`, never falsely marked `settled(condition_cleared)` while the draft exists), and the daemon pulse tick expires `D10` only once `dr.ID` disappears from a verified snapshot (`exists && valid && !stale`) returned by a new `LoadDraftsCacheWithStatus` helper (replacing `loadDraftsCache` at `pulse.go:178-186`, which silently returns `nil` on missing/empty/corrupt files with no TTL and currently has no production writer in the repo; see [§8.3](#83-new-status-expired-countactiveprepared--settle-reconcile)).

*Conservation invariant (`PR-5` + `M8`):* For any fixture, `len(nonClosedItems) == len(renderedOrPaged) + sum(Hidden[reason])`, **and** every `absorbed` item's target key must exist in `RenderedAbsorbKeys` (asserted in unit tests — an item can never be absorbed into nothing).

*Derived snooze wake without `409` (`M9`):* When `isDueWake(I, now)` is true while disk still holds `status = snoozed`, `/api/outbox/act` and `/api/prepared/*` treat it as open. In **Phase 1** (so plain snoozes from `Snooze 1h/4h`, `Park 4h`, and `SnoozeIdea` at `outbox.go:1489` are not stuck `snoozed` once GET drops `outbox.List` at `outbox.go:1284-1295`), update `outbox.WakeSnoozedItems` (`internal/outbox/wake.go:119-160`, called at `cmd/hq/ops_cli.go:343`) to wake plain `SnoozeUntil != ""` rows when `it.WakePredicate == nil` (removing the skip at `wake.go:133`) and omit `it.Revision++` (`wake.go:143`), writing `status = pending, snoozeUntil = ""` so the first click never hits `409`. Run `approvals.ExpireStaleProposals` and `WakeSnoozedItems` in `cmd/hq/ops_cli.go:319-324` **before** the `radar.ShouldRunRoutineSweep` (`internal/radar/presence.go:393-417`) early return (`idle_sleep`, `quiet_backoff`, OOO), syncing `CONSOLE.md` on changes while respecting quiet hours and OOO for push dispatch.

### 4.2 Two Clocks & Default Half-Lives

| Field | Meaning | After It Passes | Authority & Security |
|---|---|---|---|
| `deadlineAt` (existing) | Action is **due** | **Overdue**: escalates, red solid chip, sorts first, counted in `N` & `U` for `7d` | Authoritative only when `DeadlineCorroborated == true` (`!Tainted`). Tainted `deadlineAt` renders as dashed `"claimed due …"`, never extends freshness past `72h`, and never alters sort or `U` (**`M6`**). |
| `relevantUntil` (new, `omitempty`) | Card is **moot** (e.g., meeting already started) | Untainted → `settled(moot)`. Tainted with `RelevantUntilCorroborated == true` (non-regex) → `ask_stale(moot_claimed)` (never hides/closes). Uncorroborated tainted → hint chip only, never demotes. | Mirrors `DeadlineCorroborated` (`outbox.go:130, 1067-1071`): Ring-0 forces `RelevantUntilCorroborated = false` on any tainted item/writer; only a trusted Ring-0 path (never quarantined `inbox-triage`) may set it. Tainted `--update-existing` (`outbox.go:1033-1036, 1134-1139`) cannot set `RelevantUntilCorroborated` or overwrite an already-corroborated `RelevantUntil` (merge only when `!prev.RelevantUntilCorroborated \|\| (!prev.Tainted && !item.Tainted && item.RelevantUntilCorroborated)`). |

**Handling time-bound cards with no anchor** (e.g., `"starts in ~30 minutes"` still visible 4.5h later):
1. **Source contract:** `pulse` detectors `D1`–`D5` must populate `DeadlineAt` (for cutoffs/deadlines) and `RelevantUntil` (for `D1` `startAt + 30m`, `D6` `ExpiresAt`, etc.) and stop baking relative minutes into `Title` (`pulse.go:815`). Quarantined `inbox-triage/SKILL.md` may populate `deadlineAt` / `relevantUntil` as **display hints only** — extend `outboxPrepPayload` (`cmd/hq/proactive_cli.go:80-99`, where line `129` calls `dec.DisallowUnknownFields()` enforced by `cmd/hq/phase2c_cli_test.go:68`) with `RelevantUntil string` (`` `json:"relevantUntil,omitempty"` ``) and copy it at lines `180-205` (**omit** `RelevantUntilCorroborated` and `DeadlineCorroborated` from `outboxPrepPayload` and CLI flags at lines `41-66` so `DisallowUnknownFields()` rejects them from CLI), and merge `prev.RelevantUntil` in `AddWithOptions` (`outbox.go:1134-1139`) while preserving corroborated values. Ring-0 clears both corroboration flags on tainted items at `outbox.go:1067-1071`, so only a trusted writer may demote (`M5`).
2. **Narrow Ring-0 start-verb inference at `outbox.Add` (`M5`):** When neither `DeadlineAt` nor `RelevantUntil` is set, match **only** ephemeral start-proximity cues:
   `\b(?:starts?|begins?|starting|beginning|kicks?\s+off|goes?\s+live)\s+in\s+(?:about\s+|~\s*)?(\d+)\s*(m|min|mins|minutes?|h|hr|hrs|hours?)\b`
   setting `RelevantUntil = createdAt + horizon + 60m` and appending `relative_time_inferred` to `SignalFlags`. **Explicitly excluded:** expire verbs (`"token expires in 2h"` becomes *urgent*, not moot!), `"tonight"`, `"tomorrow"`, `"by Friday"`, and `"due in"`. For **tainted** items, `relative_time_inferred` (and any uncorroborated `RelevantUntil`) is a visual hint chip only — it never triggers Rule 8 demotion (so a quoted `"webinar starts in 10 min"` or hostile reply cannot push a real ask into `probably outdated`).
3. **Render-time age honesty:** Every card displays `<time datetime>` (hydrated to relative age), so `"starts in ~30m · 4h ago"` is self-evidently stale even if layers 1 and 2 fail.

**Default Half-Lives (in `internal/outbox/disposition.go`):**

| Class | Fresh Window | After Fresh Window | Daemon Auto-Expire (`StatusExpired`) |
|---|---|---|---|
| Ask, no corroborated deadline | `72h` since `freshClock` | `ask_stale` (collapsed, not in `N`) | `14d` since `freshClock` (see [Call #2](#12-open-judgment-calls)) |
| Ask with corroborated `deadlineAt` | Until `deadlineAt`, then overdue `7d` | `ask_stale` (`7d–14d` past deadline) | `14d` past `deadlineAt` |
| Non-ask `interrupt` (`notice`) | `pending` `≤7d` since `firstSurfacedAt`, or `24h` since `deliveredClock` | `ledger` | `24h` since `deliveredClock`, or `7d` since `firstSurfacedAt` if still `pending` |
| FYI briefing (`brief_rollup` + brief) | `pending` (capped at `7d` since `CreatedAt`), or `48h` since `deliveredClock` | `ledger` | `48h` since `deliveredClock`, or `7d` since `CreatedAt` |

### 4.3 `DECIDE` Sort Order

1. Trusted/corroborated **overdue** (most overdue first — earliest `DeadlineAt`)
2. Trusted/corroborated **due `≤24h`** (earliest `DeadlineAt` first)
3. **`Critical && !Tainted`**
4. All remaining items (and derived waits/workspaces without overdue status) by `freshClock` descending (`firstSurfacedAt` for tainted, `UpdatedAt` for untainted — **`M6`**).
5. `RelevanceScore` as tiebreak only (on the live vault it takes only `0` and `25`).

Untrusted content **cannot** raise its own sort rank or keep itself pinned at the top via repeated replies.

---

## 5. Unified Card Anatomy & Honest Action Grammar

### 5.1 Visual Anatomy (~780 px Side Pane & Dark/Light Parity)

- **Left rail (`3px`):** Solid = local/trusted; **dashed = external/tainted**. Color uses existing theme-adaptive CSS vars (`console.html:22-51`): `--hq-accent` (`SIGN`), `--hq-danger-fg` (overdue or `Critical ∧ ¬Tainted`), `--hq-warn-fg` (due/expiring `≤2h`–`24h`), neutral `--hq-border` otherwise.
- **Taint signaling (never color alone):** Dashed rail + `EXTERNAL` badge + connector·account tag. Tainted Markdown blocks keep `data-hq-tainted="1"` so `renderRichHTML` (`dd75592`) enforces `https://`-only + spoof-host suffix.
- **`SIGN` security divider:** Ring-0 facts (`ActionType`, target, `RiskFlags`, full `draftPayload`/`bodyPreview` inside a 160px scrollable box, canonical `approvals.DisplayCommand`, `sha12`, live expiry `<time>`) **always** sit above a labelled dashed divider (`Context from external source (unverified)` when donor is tainted). Unverified prose never frames the payload above it.
- **Timestamps:** Always emit `<time datetime="RFC3339">2026-12-17 14:22</time>` (time-stable markup so `needsMeHash` does not churn every minute — **`M16`**); client JS hydrates to relative text (`2h ago`, `in 47m`, `overdue 6h`).
- **Brief toggle:** When `briefRelPath != ""`, the title renders as `<button aria-expanded="false">` with a `▸`/`▾` chevron and subtle `Brief` tag, eliminating the standalone `View Brief` button while keeping the isolated `<iframe sandbox="">` `srcdoc` fetch path. Otherwise the title is plain `<strong>`.
- **`whyNow` hygiene:** One plain-English sentence. Update `inbox-triage/SKILL.md` not to echo raw precheck flags; as a display/ingest cleanup, strip only `(precheck: [a-z0-9_,\s]+)` parentheticals and trailing `precheck: ...` clauses — **not** bare `snake_case` identifiers (preserving legitimate code symbols in local engineering briefs). Machine signals stay in `SignalFlags` and render through a closed label map (unknown flags hidden).
- **Inline `Updates (N)` & `Evidence`:** Keep `Updates (N) ▸` inline below `whyNow` when `> 0`, and render up to **`2`** validated `Evidence` `https://` chips inline (overflow into `⋯`) so verification stays 1-click.
- **Touch targets:** `28px` button height on desktop; `36px` under `@media (pointer: coarse)`.

### 5.2 Action Grammar (`1 + 1 + 2 + overflow`)

| Lane | Primary (filled, 1) | Secondary (outlined, ≤1) | Quiet (right-aligned) | Overflow `⋯` |
|---|---|---|---|---|
| **`SIGN`** *(no `Snooze`)* | `Approve (sha12)` | `Reject ▾` (`Reject draft` / `Reject & close item` when donor exists; plain `Reject` otherwise; labelled `Reject & tombstone` when `Metadata["rsiId"] != ""`) | `Open thread` (if donor) | Copy proposal ID, donor updates |
| **`DECIDE` (outbox)** | Recommended live consequential decision, else `Open thread` | Next live consequential decision (if any) | `Snooze ▾` · `Done ▾` | 3rd/4th decisions, extra evidence, copy ID |
| **`DECIDE` (derived `D7` wait)** | `Re-open expired reply` (if `D7` offers one), else `Open thread` | — | `Snooze ▾` · `Done` (marks replied) | Open goal in `Work` |
| **`DECIDE` (derived `D9` workspace)** | `Open in Work` (switches to `Work` tab & scrolls to workspace) | — | `Snooze ▾` · `Mute ▾` | Copy workspace name |

*No `Snooze` on `SIGN` cards:* Pending proposals have no `SnoozeUntil` field and expire in 24h; hiding an expiring outbound action creates silent expiry failures.

*`Done ▾` split button:* Plain click = handled (`acted_handled`). Caret menu = `Not useful…` and `Mute…` (rendered **only** on eligible non-tainted, non-critical, non-`D6` items).

### 5.3 Honest Backend Contract per Verb

| Verb | Endpoint | Exact Effect | Undo | Static-Mode Copied CLI |
|---|---|---|---|---|
| **Approve** | `POST /api/approve` *(exact 64-hex SHA-256; no `itemRevision`)* | Calls `approvals.ApproveFromTrustedDaemon` (enforces exact 64-hex + `subtle.ConstantTimeCompare`), then `outbox.ReconcileSettledProposals`. Sets `csrfPostResult.StatusCode` to `400` (missing/non-64-hex SHA or invalid ID) or `409` (SHA mismatch, expired/superseded/missing, or `stale_conflict`). If approve succeeds and reconcile fails → `200 OK` (`"Approved; cleanup pending"`). If already approved → calm `200 OK` (`alreadyApproved: true`). | None (irreversible; requires inline `hqInlineConfirm` naming action, target, SHA-12) | `hq approve <pid> --sha256=<sha64>` |
| **Reject draft** | `POST /api/reject` (`closeDonor: false`) | Delegated to `needs_me_http.go`: reads `Metadata["rsiId"]` via pure-read `approvals.ListReadOnly` before deletion, calls `RejectProposalWithOptions` (`SuppressResume: !p.Resume`), invokes idempotent `rsi.RecordTombstone` (`internal/rsi/proposer.go:518-554`, `RankMemory = 78`, non-nested) when `rsiId != ""`, then runs `ReconcileSettledProposals` (`RankOutbox = 60`, non-nested). Donor stays open with `"draft discarded"` chip and reclassifies per [§4.1](#41-outboxclassifyit-ctx-now-first-match-wins) (`S−1, A+1` if it passes Rule 9 as fresh `ask` — incl. tainted `PrepCompleted` or consequential-button interrupts; `LATER → Recent notices` / `Briefings` via Rules 10–11 if unprepped tainted/downgraded/ack-only interrupt or brief-bearing `brief_rollup`; `ask_stale`/`ledger` if aged; stays `signoff_context` if another pending proposal remains). | None | `hq reject <pid> --dismiss` *(or `hq reject <pid> --dismiss --tombstone` [new flag, `cmd/hq/messaging_cli.go:250, 268`] when `Metadata["rsiId"] != ""` — suppresses resume while tombstoning, leaving plain `--dismiss` non-tombstoning)* |
| **Reject & close item** | `POST /api/reject` (`closeDonor: true`) | Same (incl. `rsi.RecordTombstone` when `Metadata["rsiId"] != ""`), plus marks the donor item `acted_handled` (**not** `dismissed`, avoiding RSI noise inflation — **`M15`**). | None | *(live Console only)* |
| **Re-open 24h / Drop** | `/api/approvals/restage`, `/dismiss-expired` | Existing handlers + `ReconcileSettledProposals` (`restage` forwards donor via `restagedFrom`). | None | `hq approvals restage <pid>` / `hq approvals dismiss <pid>` *(canonical subcommand at `cmd/hq/proactive_v3_cli.go:439`; fixes pre-existing `dismiss-expired` typo at `console.html:1893` & `cmd/hq/main.go:503`)* |
| **Decision (non-proposal)** | `POST /api/outbox/act` (with `itemRevision`) | `pulse.ExecuteDecisionWithContext`. `reject_proposal` writes `StatusActedHandled` (not `StatusDismissed`). `approve_proposal` returns **`400 use /api/approve`**. | Stacked Undo tray (`5s`) for reversible kinds only (never `reject_proposal` or `spawn_investigation`) | `hq outbox act <id> --option=<opt>` |
| **Open thread** | `POST /api/prepared/open-thread` | Unchanged (`PR-2b`: opaque `itemID` only for tainted items → `hq watch read --outbox-id=<id>`). | None | `Review prepared item <id>` (prompt text) |
| **Snooze (outbox)** | `POST /api/prepared/snooze` | Existing `SnoozeWithPredicate` (works on any item ID; no `isPrepared` check at `prepared_http.go:281-303`). | `Wake now` in `LATER → Snoozed` | `hq outbox snooze <id> --for=4h` *(new)* |
| **Snooze / Mute (derived or pulse)** | `POST /api/pulse/mute` *(new)* | Writes `<vault>/memory/pulse/mutes.json` under `RankPulse = 32`; if a matching open pulse outbox row exists, updates it via a separate non-nested `RankOutbox` write. | Stacked Undo tray (`8s`, pauses on hover/focus) | **Omitted in static mode** (no rule/mute-creating CLI copied; see [§7.3](#73-staticmode-hq_console_livehtml)) |
| **Done** | `POST /api/prepared/resolve` | Marks `acted_handled`. If item currently has a **live pending proposal** (race — `SIGN` cards have no `Done`), returns **`409 has_pending_proposals`** and re-renders rather than silently discarding an unseen draft (**`M15`**). | Stacked Undo tray (`5s`) | `hq outbox resolve <id>` *(new)* |
| **Not useful…** | `POST /api/prepared/not-useful` | Marks `dismissed`. Optional human-typed `userNote` calls `proactive.AddExplicitRule(vaultDir, "avoid", note)` returning `(added bool, err error)`. | Stacked Undo tray (`8s`); offers `Undo & remove rule` **only if `added == true`**, calling exact-line `RemoveExactExplicitRule` | `hq outbox dismiss <id>` *(new; **no** `--avoid-rule` flag)* |

*Note on `Not useful` undo:* `proactive.RemoveExplicitRule` (`internal/proactive/rules.go:134`) uses substring `strings.Contains`, so undoing `"Avoid: sync"` would delete `"Avoid: sync-with-billing"`. Add `RemoveExactExplicitRule` (case-insensitive trimmed whole-line match) and return `added: bool` from `AddExplicitRule` so undoing a duplicate note never deletes a pre-existing rule.

### 5.4 Honest `Mute` & Derived-Row Snooze (`mutes.json`)

Today `Mute Workspace Nudges` (`pulse.go:995`, `act.go:203-217`) only sets `status = dismissed` and feeds RSI stats (`miner.go:908-925`); `pulse` never reads mutes, `explicit.md`, or `learned.md`.

| Aspect | Specification |
|---|---|
| **Store** | `<vault>/memory/pulse/mutes.json`, mode `0600`. Protected automatically by whole-subtree `<vault>/memory/**` default-deny (RFC-0038 `S-10`). Register `"pulse/mutes.json"` in `internal/ci/slop.go:24-49` (`lockRankedVaultJSONFiles`). |
| **Locking (`M11`)** | **Zero new lock ranks.** Because `store.go:118, 168` panics on same-rank nested acquire (`rank <= h.Rank`), `mutes.json` **shares `stateLockPath(vaultDir)` (`RankPulse = 32`)** with `state.json`. `pulse.RunPrecheck` reads both in a single Phase 1 snapshot (`LoadStateAndMutes`). `POST /api/pulse/mute` uses strictly non-nested snapshot-then-commit (never holds `RankOutbox = 60` while acquiring `RankPulse = 32`). |
| **Schema** | `{key, detector, kind ("mute"\|"snooze"), label, createdAt, until, wakeOnSetChange, mutedChangeIds ([]string, cap 50), workspaceCreatedAt, createdBy, sourceItemId, hitCount, lastHitAt}` |
| **Key derivation** | Ring-0 derived from `Detector` + `IncidentKey` (never worker text). Accepts `itemId` (for outbox cards) **or** validated derived `(detector, key)` — `d9:ws:<wsKey>`, `d9:ws:*`, or `d7:wait:<goal>:<waitId>` — so Snooze/Mute works even when **no** `D9`/`D7` outbox row exists yet (and `D7` snooze avoids `ParkGoal`, which would park the entire goal). Bind `d9:ws:<wsKey>` to `workspaceCreatedAt` (when available) so delete-and-recreate clears the mute. |
| **Wake on new change (`M11`)** | Derived `D9` `Snooze` defaults to `4h` with `wakeOnSetChange: true` and stores the sorted `mutedChangeIds` slice (not a hash). It wakes early **only when `current ⊄ mutedChangeIds`** (so a shrink when one change merges does **not** cause a spurious wake). |
| **TTL caps** | Per-entity `Mute`: `24h`, **`7d` (default)**, or `30d`. Wildcard `d9:ws:*` `Mute`: **capped at `7d` max** (prevents silent month-long class kills). No permanent 1-tap mute. |
| **Never mutable** | `Critical` items, `D6` (approval expiry is security-relevant), and **any `Tainted` item**. On tainted items, `dismiss_noisy` keeps its current dismiss + RSI semantics and renders strictly as **"Not useful"**. |
| **Enforcement & writes (`M11`)** | `pulse.RunPrecheck` skips muted candidates before `outbox.Add` and increments `hitCount`/`lastHitAt` **only during the pulse tick — never on `GET /api/state`**. `NeedsMeView` hides muted derived rows from `A` and names them in `Hidden: muted` and the `Work` tab (`Work` still shows `"needs you"`). |
| **Inspect / Unmute** | `Ops` tab `"Muted & Snoozed Nudges (N)"` table with `Unmute`; `hq pulse mutes list\|add\|rm` (refuses `[Auto]` and tainted callers via `denyIfCallerRestricted`). |
| **Relation to rule files** | `explicit.md` (human prose for LLM gates) and `learned.md` (tighten-only, `sleep-consolidate`-only) remain untouched. `mutes.json` is strictly deterministic, typed, time-limited, and human-initiated. |

### 5.5 Snooze Popover & Multi-Slot Undo Tray Fixes

- **Snooze popover (`console.html:1956-2014`):**
  - Format `datetime-local` from **local** date components (not UTC `.toISOString().slice(0, 16)`).
  - Map `WakePredicate` kinds to plain English and **show only satisfiable predicates**: `When they reply` (requires `threadKey`), `When CI changes` / `When there is review activity` (requires `entityKey`), `When the workspace changes`, `When the goal is due`, `At a specific time`.
  - Presets: `1h`, `4h`, `Tomorrow 9:00`, `Next Mon 9:00`.
  - Look up item metadata from `state.needsMe.metaById` across all lanes (not only `preparedItems`).
- **Multi-slot Undo tray (`console.html:1356-1373`):**
  - Render the stacked tray (max `5` concurrent entries, evicting the oldest only when `> 5`) inside a **dedicated sibling container** `<div id="undo-tray-container" aria-live="polite">` adjacent to `#flash-container` (`console.html:436-443`, still outside `#panel-needs_me` so panel patching never wipes it), and remove `container.innerHTML = ''` in `showUndoToast` (`console.html:1364`). Do **not** mount Undo toasts inside `#flash-container`: `showFlash` (`console.html:1769-1782`, called by `hqPost` at line `1869` on every POST and `copyTextWithFlash` at line `1904`) executes `container.innerHTML = ''` and would immediately wipe prior Undo toasts on the next click.
  - Each entry owns an independent timer (`5s` for `Done`, `8s` for `Mute` / `Not useful`), **pauses on hover/focus**, and never displays for irreversible actions (approve, reject, spawn).

---

## 6. KPI Strip, Tab Badge, Default Tab & `PR-5` Accounting

### 6.1 Single-Source Formulas (Uncapped, Computed Once in Go)

```text
S = count of unique pending signing rows in SIGN
A = count of fresh `ask` items + overdue waits + qualifying workspaces (NeedsOwner > 0, dwell >= 30m)
    − muted/snoozed derived rows
N = S + A                        // invariant: N == total counted rows in SIGN + DECIDE
U = rows in S ∪ A that are overdue, or due/expiring <= 2h on a trusted/corroborated clock,
    or (Critical && !Tainted)
K = count of unrestaged expired proposals <= 7d
L = count of `fyi` briefings + `notice` (24h) + `idea` items   // excludes `snoozed`
```

*Why per-workspace (not per-change) for `D9`:* A stack of 5 dependent PRs in one workspace is 1 review session and 1 card in `DECIDE`. Counting per-change would display badge `5` next to `1` card — recreating the exact counter-vs-screen distrust the redesign exists to kill. The exact change count (`5 changes waiting`) sits prominently on the workspace card badge.

### 6.2 Compact ~780 px Tile Subtitle & Tone

Each KPI tile in the 4-column strip is only `~160–180 px` wide at `780 px` total width. Keep the subtitle to **at most 3 short segments**; move `timed out` (when `N > 0`), `later`, and `muted` to the **in-panel summary bar** and the tile's `title`/`aria-label`.

| Condition | Tile Number | Tile Subtitle | Tile Tone | Tab Badge |
|---|---:|---|---|---|
| `N > 0, U > 0` | `N` | `{S} sign · {A} decide · {U} urgent` | `tone-danger` | `N` (danger) |
| `N > 0, U == 0` | `N` | `{S} sign · {A} decide` | `tone-warn` | `N` (warn) |
| `N == 0, K > 0` | `0` | `Nothing waiting · {K} timed out` | `tone-warn` | `0` (warn) |
| `N == 0, K == 0` | `0` | `All clear` | `tone-ok` | `0` (neutral) |

*`ConsoleDefaultTab`:* `needs_me` if `N > 0`; else `work` if `TaskSelection.ActiveCount > 0`; else `needs_me`. (`LATER` never traps the default tab; saved `sessionStorage` tab continues to override on reload.)

*In-panel summary bar:* `Needs you: N · {K} timed out · {L} later · {M} muted` (omitting `0` secondary segments except `later` when `N == 0 && L > 0`).

### 6.3 Four Consumers, One Count (`M12`, `M14`)

- **Console SSR / `StaticMode`:** reads `DashboardState.NeedsMe.Counts`.
- **Console live JS:** reads `state.needsMe.counts` (deletes JS sum recomputation at `console.html:2739`).
- **`CONSOLE.md`:** prints `Needs you: N (S sign · A decide · U urgent)` from the same struct.
- **SessionStart Radar (`internal/radar/radar.go:768-844`):** Rather than adding 4–5 file reads to the `SessionStart` hot path (which promises zero lock acquisitions when empty), `SyncMarkdownConsole` and the daemon pulse tick write a tiny `~200 B` summary `<vault>/memory/radar/needs_me_counts.json` under `RankRadar = 33` (registered in `lockRankedVaultJSONFiles` at `internal/ci/slop.go:24-49` alongside `radar/top_of_mind.json` and `radar/presence.json`; always building `NeedsMeView` **before** acquiring `RankRadar = 33` to avoid `RankRadar(33) → RankPulse(32)` inversion). `FormatZone2Section` reads that single file via `os.ReadFile` (falling back to `needsme.LoadCounts` only when absent or stale `>5m`, also strictly outside `RankRadar`). Rename the injected Zone-2 line from `Prepared Queue: N ready` to `Needs Me: N (S sign · A decide) — open HQ Console` so the changed semantics are explicit.

### 6.4 `PR-5` Zero Silent Truncation Without Flooding

- Each lane displays up to **`5`** rows by default; remaining rows render inside plain HTML `<details data-lane-more="<lane>"><summary>Show k more</summary>...</details>` (works with zero JS in `StaticMode`; replaces the `display:none` trap at `console.html:500`).
- **Footer `Hidden:`** prints **only non-ledger buckets**: `Hidden: {stale} stale · {muted} muted · {snoozed} snoozed · {settled} settled · {dwell} warming → hq outbox list --disposition=<d>`. The `~13,3xx` `ledger` rows stay out of the footer (tracked in `NeedsMeView.Hidden["ledger"]` for the conservation test and shown in `Ops`).
- **Footer `Cleared today:`** reads **persisted** timestamps only (`M12`): `x by you` = rows with `ActedAt` today in `{acted_handled, dismissed, promoted}` **excluding** `DismissReason == "auto_resolved_by_followup"`; `y auto` = rows with `AutoClosedAt` today in `{expired}` **plus** `acted_handled` rows with `DismissReason == "auto_resolved_by_followup"` and `ActedAt` today (set by `ReconcileLateArrivalUnlocked` at `internal/outbox/corroborate.go:479-484`, keeping `StatusActedHandled` intact for `cuj_live_monitors_test.go:306` / `corroborate_test.go:157`). In Phase 2, stamp `it.ActedAt = nowStr` inside `PromoteIdea` (`outbox.go:1480-1486`) and `DismissIdea` (`outbox.go:1501-1510`) — neither nor `mutateItem` (`1512-1540`) sets it today (`0/6` live closed ideas have `actedAt`; do not stamp blindly in `mutateItem`, which `UndoResolve` shares). Before Phase 4's sweeper is enabled, `y` reflects only persisted `auto_resolved_by_followup` closures (while `Ops` shows `"would auto-close: k"` during the 7-day dry-run soak).

---

## 7. Security, Taint & Cross-Surface Parity

### 7.1 Hardening Approval Execution (`M1`, `M2`, `M3`)

1. **Harden the actual signing function & HTTP error codes (`M1`, `M3`):** `POST /api/approve` (`webui.go:470-480`) calls `approvals.ApproveFromTrustedDaemon` (`internal/approvals/presence.go:471-473`) → `ApproveProposal` (`approvals.go:670-725`), which today checks `reValidSHAPrefix` (minimum 8 lowercase hex chars) and never enters `pulse/act.go`. Update `ApproveFromTrustedDaemon` to require **exact 64 lowercase hex characters** and verify against `prop.SHA256` with `subtle.ConstantTimeCompare` (no 12-hex compatibility window on HTTP — console JS ships embedded with the server; `internal/channels/callback.go:290` already passes `rec.FullSHA256`, and `internal/pulse/act.go:117` passes full `pendingSHA`). Also update `/api/approve` (`webui.go:470-480`), where `csrfPostResult.StatusCode` is currently unset so `registerCSRFPost` (`webui.go:241-244`) returns HTTP `200 OK` with `ok: false`: return `400 Bad Request` (missing/non-64-hex `sha256` or invalid ID) or `409 Conflict` (SHA mismatch, expired/superseded/missing pending proposal unless already approved [`200 OK`, `alreadyApproved: true`], or `stale_conflict`) via typed/sentinel errors mapped outside `webui.go`. CLI `ApproveProposal` keeps `>= 8` hex; static-mode commands emit full 64-hex.
2. **Harden & retire decision-card approve (`M1`):** Delete the opt-in `RequireExpectedSHA` field from `pulse.DecisionExecContext` (`act.go:43`). Inside `ExecuteDecisionWithContext`, require non-empty exact 64-hex `ExpectedProposalSHA` and `ExpectedRevision >= 1` for `approve_proposal` across **every** `DecisionSource` (CLI already refuses `approve_proposal` at line 93). Have `/api/outbox/act` return **`400 Bad Request` (`use /api/approve`)** for `approve_proposal`. Keep `/api/prepared/act` enforcing exact 64-hex + `ExpectedRevision >= 1` (deprecated alias for one release so `TestPhase2DPreparedFeedEndpointsAndSecurity` passes unchanged) — the UI never invokes it; any `approve_proposal` decision renders as `Review & sign ▸` scrolling to the canonical `SIGN` card.
3. **Do NOT bind `itemRevision` on `/api/approve` (`M2`):** The donor item is tainted and its `Revision` increments on every `--update-existing` for that `threadKey`. Rejecting `/api/approve` with `409` on donor `itemRevision` mismatch would hand a remote sender a DoS veto over signing until the 24h TTL expires. The 64-hex SHA-256 already binds everything Ring-0 signs; if the donor updates while displayed, show a non-blocking `[context updated]` chip.
4. **Evidence URL & XSS verification (`M4`):**
   - Verified `console.html:2088` sets `frame.setAttribute('sandbox', '')` and `brief_html.go:47-49` embeds `<meta http-equiv="Content-Security-Policy" content="...">` inside `srcdoc` HTML. Keep literal `sandbox=""` in the template/JS and add a unit test asserting `sandbox=""` on every `.brief-frame`.
   - Upgrade `sanitizeEvidence` (`outbox.go:1000-1024`) to parse via `net/url`, enforcing `u.Scheme == "https"`, `u.Hostname() != ""`, and **`u.User == nil`** (rejecting `https://trusted@evil.com`).
   - Add hostile XSS test fixtures (`<img onerror>`, `</script>` in `Title`/`InShort`, `javascript:`, userinfo URLs) rendered through `/api/state` → `needsMeHTML` → DOM.

### 7.2 One Renderer + Keyed Per-Card Patching (`M16`)

Today SSR (`console.html:491-648`) and CSR (`renderPreparedFeed` + 4 inline loops in `renderAllFromState`, `~300 LOC`) have drifted. Replace both with **one Go `html/template` partial** (`internal/webui/assets/needs_me.partial.html`, embedded via `//go:embed`):

- **SSR & `StaticMode`:** execute `{{template "needs_me" .}}` directly inside `<section id="panel-needs_me">`. `StaticMode` omits `needsMeHTML` and `proactiveV3` from `StateBootstrapJSON` (`obs_view.go:57-67`). In the **live-mode** branch (`internal/webui/obs_view.go:69-72`, serialized into `#hq-bootstrap-state` at `console.html:1287`), which copies all of `DashboardState`, explicitly set `cp.NeedsMeHTML = ""` so `GET /` never double-embeds rendered HTML (keeping `NeedsMeHTML` on `GET /api/state` and initializing `lastNeedsMeHash` from `needsMeHash`).
- **Live mode:** `/api/state` includes `needsMe` (counts + lightweight `metaById`), `needsMeHTML`, and `needsMeHash` (16-hex SHA-256 over the time-stable rendered markup).
- **Why keyed patching instead of whole-panel `innerHTML` or iframe detach/re-attach (`M16`):** Removing an `<iframe>` from the DOM destroys its browsing context and reloads `srcdoc` (losing scroll state). Instead:
  1. If `state.needsMeHash === lastNeedsMeHash`, do nothing (zero DOM churn).
  2. Parse `state.needsMeHTML` into a detached `<template>`.
  3. Patch lane headers, counts, summary bar, footer, and `<details>` containers (preserving `open` state by `data-lane-more` / `data-drawer-id`).
  4. Within each lane, reconcile cards by `data-card-id` and `data-card-key="<id>:<rev>"`:
     - Unchanged `data-card-key` → leave existing DOM node untouched.
     - Changed or removed, **while the card is pinned** (contains an open `.brief-frame`, open `.hq-popover`, focused `input`/`select`/`textarea`, or active non-empty `window.getSelection()`) → keep the DOM node in place, display an inline `[Updated — Refresh]` pill on that card (and stash its replacement node), applying on popover close / brief collapse / click.
     - Otherwise → replace/insert/remove the card and re-run `hydrateRichText` + `<time>` hydration on the patched card only.

### 7.3 `StaticMode` (`hq_console_live.html`)

- Complete server-rendered cards with full button hierarchy and `<details>` pagination; `"Snapshot as of HH:MM"` banner at the top. Emit `<meta name="hq-needs-me-hash" content="{{.StaticNeedsMeHash}}">` in `console.html` (hash of static-rendered `needs_me.partial.html`) and update `SyncConsoleLiveArtifact` (`internal/webui/obs_view.go:99, 114`, called from `internal/webui/console_md.go:583, 607`) to require **both** `unchangedBody` (on `CONSOLE.md`) **and** a matching hash prefix in existing `index.html` / `hq_console_live.html` before skipping rewrite — preventing stale snapshots when `LATER` or withheld tainted `DECIDE` text changes while `CONSOLE.md` is unchanged.
- `SIGN` cards render full `RiskFlags`, payload preview, and `displayCmd` (owner decides before pasting).
- **Locked-down copyable commands only:** `StaticMode` emits **only** `hq approve <pid> --sha256=<sha64>`, `hq reject <pid> --dismiss` (or `hq reject <pid> --dismiss --tombstone` when `Metadata["rsiId"] != ""`, toggled via server-set `data-rsi="1"` with no user-text argument so Ring-0 reads `rsiId` from `pending/<pid>.json` while preserving non-tombstoning plain `--dismiss`), `hq outbox resolve <id>`, `hq outbox snooze <id> --for=4h`, `hq outbox dismiss <id>`, `hq outbox act <id> --option=<opt>` (non-proposal only), `hq approvals restage|dismiss <pid>` (canonical subcommand at `cmd/hq/proactive_v3_cli.go:439`, fixing `console.html:1893` & `cmd/hq/main.go:503`), and the opaque prompt `Review prepared item <id>` — each assembled strictly from regex-validated IDs. **Zero** rule- or mute-creating commands (`mutes add`, `rules add`) and zero untrusted text interpolated into any copyable command.
- **Briefs:** Body HTML stays excluded from the offline artifact (keep file compact); `Open thread` copies the opaque prompt.
- **Known trust boundary (see [Judgment Call #4](#12-open-judgment-calls)):** `hq_console_live.html` lives in the Front Desk artifact directory for human Artifact Pane viewing and today contains HTML-escaped external titles/previews (unlike `CONSOLE.md`, which is read by LLMs).

### 7.4 `CONSOLE.md` & New CLI Subcommands

- **`CONSOLE.md` (`internal/webui/console_md.go:170-181`):**
  - Apply the exact same withholding pattern used for untrusted proposals (`console_md_security_test.go:71-76`): tainted `DECIDE` items render **only** as a neutral count (`N external item(s) — open HQ Console`), never leaking `Title` or `Summary`.
  - **Never** emit a ready-to-run `hq approve` line for any proposal with tainted origin **or** tainted donor.
  - Fix the dead-end `./bin/hq outbox act` hint for `approve_proposal`; print `hq approve <pid> --sha256=<sha12>` for trusted proposals only.
  - Add the unified counts line and trusted `DECIDE` rows (title + 160-char `inShort` + CLI options). Preserve `Pending Approvals (\`0\` items)` (or update `cuj_e2e_test.go:5597` explicitly) and the withheld-count strings asserted by `console_md_security_test.go:71-76`. Because `CONSOLE.md` omits `LATER` and tainted text, `SyncConsoleLiveArtifact` (`console_md.go:583, 607`) also checks `StaticNeedsMeHash` alongside `unchangedBody` ([§7.3](#73-staticmode-hq_console_livehtml)).
- **New CLI subcommands** (all mutating commands gated by `denyIfCallerRestricted`, `cmd/hq/proactive_cli.go:392`; `approve_proposal` remains refused on `hq outbox act`):
  - `hq outbox list --needs-me [--json]` — renders the exact `NeedsMeView` (parity & testing).
  - `hq outbox list --disposition=<d>` — `PR-5` escape hatch for hidden buckets.
  - `hq outbox resolve <id>` — returns error if item has live pending proposals (`409` parity).
  - `hq outbox dismiss <id> [--reason=...]` — marks `dismissed` (**no** `--avoid-rule` flag).
  - `hq outbox snooze <id> --for=<dur> | --until=<t> [--wake=<kind> --fallback=<t>]`
  - `hq outbox reopen <id>` — restores `acted_handled`, `dismissed`, or `expired`.
  - `hq outbox sweep [--dry-run] [--apply] [--undo=<ts>]` — Phase 4 opt-in, journaled sweeper.
  - `hq pulse mutes list|add|rm` — deterministic mute management (`add` refuses `[Auto]`, tainted, `Critical`, `D6`, and wildcards `>7d`).

---

## 8. Package Architecture, Lock Ranks, Performance & Migration

### 8.1 Acyclic Package Graph (`M14`)

```text
internal/store, internal/yamlmini
        ^
internal/approvals  (imports taint, store, events, extension, hostpaths)
        ^
internal/outbox     (imports approvals, store, yamlmini)  <-- Classify() + Disposition + StatusExpired
        ^
        +--- internal/proactive  (CountActivePrepared takes outbox.ClassifyContext -> NO cycle with kernel!)
        +--- internal/workspace
        +--- internal/kernel     (imports approvals, outbox, proactive, workspace)
        +--- internal/pulse      (imports approvals, events, kernel, outbox, rsi, store, workspace)
                                  <-- EvaluateWorkspaceWaiting() + mutes.json (RankPulse = 32)
        ^
internal/needsme    (NEW neutral package: imports approvals, kernel, outbox, pulse, store, workspace)
        ^
        +--- internal/webui      (needs_me_http.go [imports rsi for tombstones] + needs_me.partial.html; webui.go <= +10 LOC)
        +--- internal/radar      (reads needs_me_counts.json; fallback needsme.LoadCounts outside RankRadar)
        +--- cmd/hq              (hq outbox list --needs-me)
```

*Lock ranks:* **Zero new ranks.** `mutes.json` shares `stateLockPath(vaultDir)` under `RankPulse = 32`. `needs_me_counts.json` shares `RankRadar = 33`. `internal/webui` importing `internal/rsi` (which reaches neither `webui`, `pulse`, `radar`, nor `needsme`) is acyclic; `rsi.RecordTombstone` acquires `RankMemory = 78` strictly non-nested. Strict snapshot-then-commit discipline (zero nested locks across `RankPulse=32`, `RankRadar=33`, `RankGoals=50`, `RankOutbox=60`, `RankWorkspaces=76`, `RankMemory=78`). Add a CI import-direction guard ensuring `outbox`, `kernel`, `pulse`, and `proactive` never import `needsme`.

### 8.2 Performance & Single-Pass Reads (`M12`, `D22`)

- **Single `LoadAll` + pure-read `ListReadOnly` + single `SummarizeInterventions` per cache miss:** `needsme.LoadView` reads `items.jsonl` once via `outbox.LoadAll` (never `outbox.List`), then calls a new pure-read **`approvals.ListReadOnly(vaultDir, now)`** (built on `forEachPendingProposal` at `approvals.go:480-505`, partitioning `p.IsExpired(now)` into in-memory `newlyExpired` merged into `Expired7d` [if `≤7d` past `ExpiresAt`] / `ExpiredAll` instead of `approvals.List` at `approvals.go:580`, which calls `ExpireStaleProposals`, deletes `pending/*.json`, and appends `"expired"` to `interventions.jsonl`) + `approvals.LoadInterventions` once via `approvals.SummarizeInterventions` (extracting `expired7d`, `expiredAll`, `approved`, `reconciled`, `rejected`, `supersededTerminal`, and `forwardedTo` [`restagedFrom` + `supersededBy`], avoiding `ListExpiredProposals`'s double read at `restage.go:15,31`). Reuse `ListReadOnly`'s pending slice in `loadStateWithObsMaxAgeTimed` (`webui.go:784`) so GET performs zero writes and drops 2 of 3 `6.94 MB` parses.
- **Fingerprint cache extension (`webui.go:676-705`):** `loadStateCached` (`webui.go:728-760`) already provides 15s singleflight + `computeVaultStateFingerprint` (which **already** stats `memory/workspaces.json` in `fp[14]` at `webui.go:702`). Add `memory/pulse/mutes.json`, `memory/pulse/state.json` (which stores `WorkspaceFirstNeedsAt` for the [§8.4](#84-d9-and-d6-pulse-hygiene) `30m` `D9` dwell timer), `memory/interventions.jsonl`, and a minute bucket (`now.Unix()/60`) — folded via a helper in `needs_me_http.go` into `fp[15]` (or widened array) so `webui.go` stays within its `H5-F` ceiling and clock transitions (`snoozeUntil`, dwell, `≤2h` urgency) never stall past 15s/60s.
- **Hot/cold `items.jsonl` split (Phase 5, separate RFC):** Moving `silent_ledger` (`12,385` rows) and long-closed rows to an append-only cold archive (mirroring `tasks_archive.jsonl`) requires a dedicated RFC because dedup windows and `ComputeSkillDismissalStats` scan history.

### 8.3 New Status `expired`, `CountActivePrepared` & Settle Reconcile

- **`StatusExpired = "expired"`:** Automatic closures must never reuse `dismissed` (inflates `InterruptNoisyCount` at `outbox.go:1595-1601`) or `acted_handled` (inflates engagement). Add `StatusExpired` to `isClosedOutboxStatus` (`internal/outbox/brief_html.go:260-266`) so brief files GC after 14d, and to `outbox.UndoResolve` (`decisions.go:264-282`). Leave `ComputeSkillDismissalStats` and `rsi/outcome_grader.go:210-220` (`isClosedForGrading`) ignoring it (so routine auto-expired items neither skew noise stats nor burn Flash grading tokens).
- **Additive `omitempty` fields on `OutboxItem`:** `RelevantUntil`, `RelevantUntilCorroborated` (forced `false` by Ring-0 on tainted items/writers; only a trusted Ring-0 path may set it), `DeliveredAt` (immutable once stamped on first transition to `StatusDelivered` in `outbox.go` / `dispatcher.go`), `DispatchEpoch` (monotonic `int`, incremented only when untainted `ReArmOnUpdate` re-arms a delivered/downgraded row; never accepted on CLI), `Detector`, `AutoClosedAt`, `AutoClosedReason`, `PrevStatus`. Older binaries ignore them and already treat `expired` as non-open (they match `pending`/`delivered` explicitly).
- **`CountActivePrepared` (`internal/proactive/score.go:207-218`, `M13`):** Delegate to `outbox.Classify` and count items with `PrepCompleted == true` whose disposition is **`ask`, `signoff_context`, or `fyi`**. Excluding `ledger` (`6` `silent_ledger` with `PrepCompleted`; the 7th brief-bearing row is `briefRelPath`-only and already skipped by `score.go:210`) and `settled` drops phantom inflation while **keeping `fyi`** ensures `DefaultMaxActivePrepared = 10` still binds so background prep cannot pile up unbounded unread briefings.
- **`outbox.ReconcileSettledProposals` (`M15`):** Because `approvals` cannot import `outbox`, call it at the HTTP/CLI/daemon boundary after `/api/approve`, `/api/reject`, `/api/approvals/restage`, `/api/approvals/dismiss-expired`, `hq approve`, `hq reject`, and on the 15m daemon pulse tick. Because `Classify` already hides/handles settled refs on read, a missed call is strictly hygiene, never a display bug.
- **Daemon pulse tick as sole writer (`M12`):** Every 15m tick runs (a) `approvals.ExpireStaleProposals` and `outbox.WakeSnoozedItems` (incl. plain `SnoozeUntil != ""` rows with `WakePredicate == nil`, without bumping `Revision`) **before** `radar.ShouldRunRoutineSweep` (`cmd/hq/ops_cli.go:319-324`) so expired `pending/*.json` files and due plain snoozes persist during `idle_sleep`/`quiet_backoff`/OOO (syncing `CONSOLE.md` on changes while respecting quiet hours and OOO for pushes), (b) during unsuppressed ticks, cleared `D6`/`D7`/`D9` rows plus `D10` rows absent from a verified `LoadDraftsCacheWithStatus` snapshot (`exists && valid && !stale`, mirroring `LoadCalendarCacheWithStatus` at `pulse.go:138-153, 295` with `4h` `DraftsCacheMaxAge`, non-empty strict `json.Unmarshal` check, and `DraftsCacheDegraded` on `PrecheckReport`; safe no-op while `drafts_cache.json` has no production writer), and (c) after Phase 4's soak, stale/moot auto-expirations to `StatusExpired` with `AutoClosedAt`.

### 8.4 `D9` and `D6` Pulse Hygiene

- **Shared `D9` predicate (`pulse.EvaluateWorkspaceWaiting`, `M8`):** Track `WorkspaceFirstNeedsAt map[string]string` in `pulse.State`. A workspace enters `Needs Me` `DECIDE` and qualifies for `D9` push only once `NeedsOwner > 0` for `≥ pulse.workspace_needs_dwell` (default `30m`, configurable via `d >= 0` in `internal/pulse/config.go:49-80` over `DefaultConfig()`'s `30m` — unlike existing durations' `d > 0` check — so unset stays `30m` while explicit `0s` disables dwell in legacy tests). Before dwell passes, it appears on the `Work` tab only — preventing permanent amber `tone-warn` on transient review churn across 26 workspaces.
- **Set-based `D9` dedup, upsert & re-arm (`D12`):** Replace count-based `d9:ws-needs:%s:%d` with sorted `WorkspaceNeedsIDs map[string][]string` in `pulse.State`. When `current ⊄ prev` (fixing over-firing on `5→6→7` and under-firing on `1→2→1→2`), call `outbox.AddWithOptions(..., AddOptions{UpdateExisting: true, ReArmOnUpdate: true})` on `IncidentKey = "pulse:ws:" + k`. Plain `UpdateExisting` (`outbox.go:1106-1188`) only resets `StatusSnoozed → StatusPending`, leaving `StatusDelivered` (`12/12` live `D9`) and `TierBriefRollup`/`DowngradedBy` (`5/12` `quiet_hours`) untouched before `EvaluateDelivery` (`1192`), so `DispatchPendingInterruptsUnified` (`internal/outbox/dispatcher.go:218`) and `DispatchDeferredFrontDesk` (`437, 486`) skip pushing. `ReArmOnUpdate` (`outbox.go:66-70`, Go-API-only, ignored if `prev.Tainted || item.Tainted`) resets `Status = StatusPending`, `SnoozeUntil = ""`, `Tier = normalizeTier(item.Tier)`, `DowngradedBy = ""`, `EditorialVerdict = ""`, clears transient delivery fields (`DispatchClaimUntil`, `FrontDeskDeliveredAt`, `FrontDeskDeferred`, `NextAttemptAt`, `LastDeliveryError`, `AvailableForDispatchAt`, `DeliveryAttempts = 0`), preserves immutable `CreatedAt`/`ConsoleSurfacedAt`/`DeliveredAt`/`MobileQueuedAt`, increments `DispatchEpoch` when transitioning from `StatusDelivered` or downgraded (so `internal/channels/dispatcher.go:1025-1028` keys mobile idempotency `"outbox:" + id + ":e<N>"` when `> 0`, preserving `"outbox:" + id` at `0`), and re-applies the extracted quiet-hours/`focused`/`scope_rule` gate (`outbox.go:874-897`, skipping stale cooldowns). Transition to `StatusExpired` (`condition_cleared`) when `current` is empty and ledger refresh succeeded.
- **`D6`:** Push-only; never rendered standalone or as a `SIGN` donor. Remove frozen `"in %dm"` from `Title` (`pulse.go:815`); populate `DeadlineAt` / `RelevantUntil` from `p.ExpiresAt`.

### 8.5 Non-Destructive Migration & Backward Compatibility

- **Phase 1 fixes the screen with zero write-on-GET and zero bulk migration writes to `items.jsonl`.** Existing rows are reclassified strictly at read time (while the daemon pulse tick persists due plain snooze wakes and `ExpireStaleProposals` outside `ShouldRunRoutineSweep`).
- **Opt-in, reversible sweep (Phase 4):** `hq outbox sweep` defaults to `--dry-run` (prints counts by reason). `--apply` copies `items.jsonl` to a `0600` backup, marks eligible stale/orphan/settled rows (`193` on the snapshot: `181` `ledger(delivered_no_ask)` + `1` `ask_stale(aged)` + `6` `settled(condition_cleared)` [`4` `D9` `interrupt`, `1` `D9` `brief_rollup`, `1` `D6`] + `5` `settled(proposal_approved)`; leaves `silent_ledger`, `795` `brief_rollup` `ledger(other)`, `13` `fyi`, and `7` `absorbed` rows untouched) as `expired`, and logs `(id, prevStatus, reason)` to `<vault>/memory/outbox/sweeps/<ts>.jsonl` under `RankOutbox = 60` so `--undo=<ts>` restores byte-for-byte status. After 7 days of dry-run counts shown in `Ops`, enable automatic sweeping in the daemon pulse tick.
- **API compatibility:** Keep `proactiveV3.preparedItems` and `proactiveV3.decisionCards` populated (deprecated) in `/api/state` for one release alongside `needsMe`, `needsMeHTML`, and `needsMeHash`. Keep `/api/prepared/*` and `/api/outbox/act` routes intact (only tightening `approve_proposal` preconditions).

---

## 9. Independent Reviewer Collaboration Ledger

Two live external-family deep-tier reviewer subagent runs participated (strictly read-only):
- **Round 1 (Independent Critique & Co-Design):** 497 lines, primary-source verified against `dd75592`.
- **Round 2 (Fresh Adversarial Reviewer — no sunk-cost anchor):** 179 lines, 4 targeted read-only spot-checks, surfacing `M1`–`M17`.

### 9.1 Core Agreements
- Dissolve `Quick Decisions` and merge `Needs Me` into **`SIGN` + `DECIDE` + collapsed `LATER` drawer** (no 6th tab).
- Tier is the contract (`brief_rollup` never enters `N`); keep `inbox-triage` setting `prepCompleted: true`.
- Two distinct clocks (`deadlineAt` = due/escalate vs. `relevantUntil` = moot/retire); ack-only buttons are not decisions.
- One canonical `SIGN` card per pending proposal with Ring-0 facts above a labelled divider over unverified donor narrative.
- State-derived `D7` / `D9` rows from live ledgers; `D6`/`D7`/`D9` outbox rows as push transport.
- Dedicated `StatusExpired` terminal status (never `dismissed` for auto-closure) + `reject_proposal` → `StatusActedHandled`.
- Real `<vault>/memory/pulse/mutes.json` under existing `RankPulse = 32` (zero new lock ranks), never mutable for `Critical`, `D6`, or tainted items.
- Read-side-first migration (Phase 1 = 0 write-on-GET and 0 bulk migration writes to `items.jsonl`; separate RFC for Phase 5 hot/cold `items.jsonl` split).

### 9.2 Where the external-family reviewer Changed the Design (13 R1 Blind Spots + Key Reversals)
- **Caught 13 defects missed in the initial brief:** no outbox settle path outside `pulse/act.go`; `Resolve` leaking live pending proposals; `Prepared`'s confirm showing only a 160-char preview without `RiskFlags`/body; `radar.go:768-784` as a 3rd divergent count; `reject_proposal` inflating `InterruptNoisyCount`; `PeekBriefItems` double-delivering pending prepared `brief_rollup`s; `D9` count key *under-firing* on `1→2→1→2`; zero `DeadlineAt` in `pulse.go` + frozen relative minutes in `D6`; static mode dead `prepared-*` commands and refused `hq outbox act` copy; `Prepared` items ranked `11+` leaking into `Quick Decisions` without briefs; single-slot `showUndoToast`; `outbox.List` write-on-GET + 3× parse per click; ack-only decision buttons inflating `Quick Decisions`.
- **Two coordinator pushbacks that Reviewer R2 proved *made R1 worse* (and were reversed):**
  1. **`/api/approve` spec text (`M1`, `M2`):** Coordinator initially aimed fail-closed hardening at `pulse/act.go` (which `/api/approve` never calls) and added `itemRevision → 409` on `/api/approve` (giving a tainted sender a DoS veto over signing). Reversed: harden `approvals.ApproveFromTrustedDaemon` (exact 64-hex) AND drop `itemRevision` from `/api/approve`.
  2. **Iframe detach/re-attach (`M16`):** Coordinator proposed caching/re-attaching detached `<iframe class="brief-frame">` nodes across `needsMeHTML` swaps; Reviewer R2 correctly noted browsers destroy browsing contexts on detach (only Chromium `moveBefore()` preserves state). Replaced with keyed per-card patching (`data-card-key="<id>:<rev>"`) + pinning.
- **Additional coordinator changes accepted/refined by Reviewer R2:**
  - *Accepted:* per-workspace counting (1 row = 1 in `N`; clarified SIGN groups have `k` counted rows), dropping `Snooze` from `SIGN`, narrow `whyNow` stripping, keeping `Updates`/`Evidence` inline, multi-slot Undo tray + `RemoveExactExplicitRule` (adding `added: bool` + hover-pause + 8s for mute/rule), `mutes.json` backing derived snooze.
  - *Refined/tightened:* `D6` precedence widened to exclude *all* `pulse` items from SIGN donors (`M10`); `mutedSetHash` replaced by bounded sorted `mutedChangeIds` + wildcard TTL capped at `7d` + shared `RankPulse` lock path (`M11`); Layer-2 regex stripped of expire verbs and all uncorroborated tainted `relevantUntil` kept chip-only (`M5`); `CountActivePrepared` changed from `ask+signoff` to `ask+signoff+fyi` (`M13`); static-mode CLI `Mute` locked off (not left as an open call); top KPI subtitle trimmed to ≤3 segments (`M17`/§6.2); Stage C recall caveat elevated from follow-up footnote to headline open question ([Call #1](#12-open-judgment-calls)).

### 9.3 Round 2 Must-Fix Checklist (`M1`–`M17`)

| ID | Summary | Resolution in This Spec |
|---|---|---|
| `M1` | Approve hardening missed `ApproveFromTrustedDaemon` & HTTP error codes | [§7.1](#71-hardening-approval-execution-m1-m2-m3) (harden both + `400`/`409` `StatusCode` on `/api/approve` + `400` on `/api/outbox/act`) |
| `M2` | `itemRevision` on `/api/approve` gives sender DoS veto | [§7.1](#71-hardening-approval-execution-m1-m2-m3) (dropped; non-blocking chip) |
| `M3` | `≥12` hex compat on HTTP unnecessary | [§7.1](#71-hardening-approval-execution-m1-m2-m3) (exact 64-hex on HTTP & static CLI) |
| `M4` | Prove iframe `sandbox=""`, meta CSP, evidence URL userinfo, XSS fixtures | [§7.1](#71-hardening-approval-execution-m1-m2-m3) (verified `console.html:2088` & `brief_html.go:47-49`; `net/url` fix + tests) |
| `M5` | Expire verbs set `relevantUntil` (moot when urgent); untrusted/regex demotes | [§4.1](#41-outboxclassifyit-ctx-now-first-match-wins), [§4.2](#42-two-clocks--default-half-lives) (start verbs only; tainted requires trusted-writer `RelevantUntilCorroborated` — uncorroborated is chip only) |
| `M6` | Tainted freshness/sort used sender-controlled `UpdatedAt` / `deadlineAt` | [§4.1](#41-outboxclassifyit-ctx-now-first-match-wins), [§4.3](#43-decide-sort-order) (immutable `firstSurfacedAt`; corroborated-only `deadlineAt`) |
| `M7` | Unknown ref labeled `"draft discarded"`; snapshot skew | [§3.3](#33-canonical-proposal-deduplication), [§4.1](#41-outboxclassifyit-ctx-now-first-match-wins) (`settled(unknown_ref)` + `items → pending → interventions` order + `ForwardedTo` [`restagedFrom` + `supersededBy`] + `reconciled_external`/`stale_conflict`) |
| `M8` | `absorbed` into nothing; `D9` vs ledger disagreement | [§4.1](#41-outboxclassifyit-ctx-now-first-match-wins), [§8.4](#84-d9-and-d6-pulse-hygiene) (`RenderedAbsorbKeys` check + shared `EvaluateWorkspaceWaiting`) |
| `M9` | Missing `snoozed` disposition; derived-wake `409`; pending no-ask notice dropped | [§4.1](#41-outboxclassifyit-ctx-now-first-match-wins) (Rule 0b, `WakeSnoozedItems` plain-snooze + no `Revision` bump, Rule 10 includes `pending` `≤7d` + immutable `deliveredClock`) |
| `M10` | Pulse items (beyond `D6`, e.g., proposal-bearing `D1`/`D7` or future `D10`) could narrate `SIGN` cards | [§3.3](#33-canonical-proposal-deduplication), [§4.1](#41-outboxclassifyit-ctx-now-first-match-wins) (all `SourceSkill == "pulse"` excluded as donors) |
| `M11` | `mutedSetHash` wakes on shrink; GET `hitCount`; same-rank lock panic; ws recreate | [§5.4](#54-honest-mute--derived-row-snooze-mutesjson) (`mutedChangeIds`, pulse-only `hitCount`, shared `RankPulse` lock path, `workspaceCreatedAt`, 7d wildcard cap) |
| `M12` | No writer for `y auto` / `StatusExpired`; `radar` hot-path reads & rank inversion; `approvals.List` write-on-GET | [§6.3](#63-four-consumers-one-count-m12-m14), [§8.2](#82-performance--single-pass-reads-m12-d22), [§8.3](#83-new-status-expired-countactiveprepared--settle-reconcile) (`AutoClosedAt`, pure-read `approvals.ListReadOnly`, `ExpireStaleProposals` + `WakeSnoozedItems` before `ShouldRunRoutineSweep`, cached `needs_me_counts.json`, fingerprint extension) |
| `M13` | `CountActivePrepared` without `fyi` never binds | [§8.3](#83-new-status-expired-countactiveprepared--settle-reconcile) (`ask + signoff_context + fyi`) |
| `M14` | `ClassifyContext` builder package would cycle | [§8.1](#81-acyclic-package-graph-m14) (neutral `internal/needsme` + CI import check) |
| `M15` | Reject/Done asymmetry; `discardProposals: true` race | [§5.3](#53-honest-backend-contract-per-verb) (`Reject & close item`, `409 has_pending_proposals`, reconcile on all transitions, idempotent `alreadyApproved`) |
| `M16` | Detach/re-attach reloads iframe; time-unstable `needsMeHash` | [§7.2](#72-one-renderer--keyed-per-card-patching-m16) (keyed per-card patching, pinning, `<time datetime>` stability) |
| `M17` | Hand-computed `"15 later"` conflicted with `2/15` settled `proposalIds` | [§1.1](#11-empirical-grounding-live-vault-dry-run-2026-12-17t2340z) (exact dry-run table across all `13,407` rows joined with `interventions.jsonl` and the workspace ledger; exact `L = 13`) |

### 9.4 Residual Unresolved Tension
- **`D9` dwell threshold vs. immediate feedback:** Adding a `30m` dwell stops transient review churn from flashing the `Needs Me` tile amber across 26 workspaces, at the cost of a `30m` delay before a freshly requested change leaves `Work` and enters `Needs Me` (and pushes to Front Desk). Mitigated by making `pulse.workspace_needs_dwell` configurable (default `30m`).
- **Stage C / `inbox-triage` recall vs. strict `Tier == interrupt`:** Tracked explicitly in [Judgment Call #1](#12-open-judgment-calls) — cannot be resolved by architecture alone without checking the 7/15 unlabelled non-FYI live items.

---

## 10. Rejected Alternatives & Failure Modes

| Alternative | Why Rejected |
|---|---|
| **Add a 6th tab (`Digest` / `Feed`) for FYI** | Crowds the ~780 px tab bar, adds a second competing badge, and turns Morning Brief's reading room into a second inbox to empty. |
| **Fix via skill prompt ("stop setting `prepCompleted` on `brief_rollup`")** | Relies on LLM compliance, loses ready-to-read briefs for Morning Brief, and fixes zero pulse, `D6`, orphan, or dedup bugs. |
| **Keep `Prepared` + `Quick Decisions` separate and only fix `D9` + `RequireExpectedSHA`** | Leaves duplicate signing surfaces (with 160-char preview lacking `RiskFlags`/body), keeps `15` FYI rollups inflating `N`, leaves `11+` leakage, and leaves SSR/CSR/Static parity broken. |
| **Single flat feed ranked by `RelevanceScore`** | Live scores take only `0` and `25` (cannot rank), mixes signing ceremonies with triage, and risks placing unverified external text above pending signatures. |
| **Auto-close anything past `deadlineAt`** | Hides the most overdue obligations instead of escalating them. Due and moot are separate clocks. |
| **One-time bulk `dismiss` of rows `>7d`** | Sludge regrows within a week, and writing `StatusDismissed` poisons RSI `InterruptNoisyCount`. |
| **Write mutes into `explicit.md` or add a new lock rank** | `explicit.md` is unstructured prose for LLM gates (not deterministic for Go `pulse`); a new lock rank is unnecessary when `mutes.json` shares `RankPulse = 32`'s lock file. |
| **Whole-panel `innerHTML` swap with iframe detach/re-attach** | Browsers destroy iframe browsing contexts on detach (reloading `srcdoc` and losing scroll) and wipe open popovers/selection every 5s. |

---

## 11. Phased Implementation Sketch

> **`H5-F` monolith budget (`internal/ci/slop.go:58-64`):** `internal/webui/webui.go` is `1075 / 1115` LOC (`40` LOC headroom). Keep `webui.go` changes to `≤ +10` LOC (delegate `/api/approve` & `/api/reject` to 1-line helpers, fingerprint helper call, `ListReadOnly` swap, `DashboardState` fields, and `CloseDonor` field); place all new web UI Go logic in `internal/webui/needs_me_http.go` and `internal/webui/living_spaces_http.go`.

| Phase | Scope | Exact Files | Writes to `items.jsonl`? | Risk |
|---|---|---|---|---|
| **Phase 0: Security Hotfix** *(ship alone)* | Enforce exact 64-hex SHA-256 + `subtle.ConstantTimeCompare` in `ApproveFromTrustedDaemon`; map `/api/approve` failures to `csrfPostResult.StatusCode` (`400`/`409`) via typed/sentinel errors; remove `RequireExpectedSHA` in `act.go` (fail-closed across all sources); return `400` on `/api/outbox/act` `approve_proposal`; `CONSOLE.md` taint withholding + fix `hq outbox act` approve hint; `sanitizeEvidence` `net/url` userinfo check; `console.html` sends full 64-hex on `/api/approve`. | `internal/approvals/{presence,approvals}.go`, `internal/pulse/act.go`, `internal/webui/{webui,prepared_http,console_md}.go`, `internal/outbox/outbox.go`, `internal/webui/assets/console.html` | None | Minimal |
| **Phase 1: Pure Read Model & Neutral Package** | `StatusExpired`, `RelevantUntilCorroborated`, `DeliveredAt` (stamped once on first `StatusDelivered`), `outbox.Classify` + conservation invariant, `approvals.ListReadOnly` (pure-read partition via `forEachPendingProposal`, reused at `webui.go:784` so GET never calls `ExpireStaleProposals`), `approvals.SummarizeInterventions` (`restagedFrom` + `supersededBy` forwarding, `reconciled_external`, `stale_conflict`, `expired_dismissed`), `internal/needsme` (single `LoadAll`, strict `items → pending → interventions` read order), move `WakeSnoozedItems` plain-`SnoozeUntil` wake (`wake.go:133`, no `Revision` bump at `143`) + `ExpireStaleProposals` before `ShouldRunRoutineSweep` (`cmd/hq/ops_cli.go:319-324`), `computeVaultStateFingerprint` slots (`pulse/mutes.json`, `pulse/state.json`, `interventions.jsonl`, minute bucket), `needs_me_counts.json` (registered in `lockRankedVaultJSONFiles` at `internal/ci/slop.go:24-49`) + `radar.go` line rename, `CountActivePrepared` update (`ask+signoff+fyi`), CI import-direction check. | `internal/outbox/disposition.go` *(new)*, `internal/outbox/{outbox,dispatcher,brief_html,decisions,wake}.go`, `internal/approvals/{approvals,restage}.go`, `internal/needsme/` *(new)*, `internal/webui/{living_spaces_http,obs_view,webui}.go`, `internal/radar/radar.go`, `internal/proactive/score.go`, `internal/ci/slop.go`, `cmd/hq/ops_cli.go` | **None on GET** *(tick persists due snooze wakes)* | Low |
| **Phase 2: Single Renderer, Card Anatomy & CLI** | Embedded `needs_me.partial.html` (`SIGN`/`DECIDE`/`LATER`, `<details>` paging, `<time datetime>`, literal `sandbox=""`, `<span>`-wrapped `<h2>`), `needsMeHTML` + time-stable `needsMeHash`, clear `cp.NeedsMeHTML = ""` in live `StateBootstrapJSON` (`obs_view.go:69-72`), check `<meta name="hq-needs-me-hash">` alongside `unchangedBody` in `SyncConsoleLiveArtifact` (`console_md.go:583, 607`, `obs_view.go:114`), keyed per-card patching + pinning + `[Updated — Refresh]`, delete `~300` LOC of duplicate JS renderers, move `Goals` to `Work`, dedicated sibling `#undo-tray-container` (outside `#flash-container` so `showFlash` at `console.html:1779` never wipes active toasts; hover-pause, `RemoveExactExplicitRule` + `AddExplicitRule` returning `(bool, error)`), Snooze popover fixes, stamp `ActedAt` in `PromoteIdea`/`DismissIdea` (`outbox.go:1480-1510`), symmetric `Reject ▾` (calling `rsi.RecordTombstone` in `needs_me_http.go` when `Metadata["rsiId"] != ""`) + `hq reject --tombstone` (`messaging_cli.go:250, 268`) + `Done` `409` + idempotent `Approve`, locked-down `StaticMode` copyable commands (fixing `dismiss-expired` typo to canonical `hq approvals dismiss <pid>` at `console.html:1893` & `cmd/hq/main.go:503`), new `hq outbox` CLI verbs (`list --needs-me`, `--disposition`, `resolve`, `dismiss`, `snooze`, `reopen`). | `internal/webui/assets/needs_me.partial.html` *(new)*, `internal/webui/assets/console.html`, `internal/webui/needs_me_http.go` *(new)*, `internal/webui/{prepared_http,webui,obs_view,console_md}.go`, `internal/outbox/outbox.go`, `internal/proactive/rules.go`, `cmd/hq/{main,messaging_cli,proactive_cli,radar_cli}.go` | User actions only | Medium |
| **Phase 3: Emitter Hygiene & Honest `Mute`** | `mutes.json` (shared `RankPulse = 32` lock path, registered in `lockRankedVaultJSONFiles`, `mutedChangeIds`, `workspaceCreatedAt`, 7d wildcard cap, `POST /api/pulse/mute`, `Ops` unmute table, `hq pulse mutes list\|add\|rm` in `runPulseCLI`), shared `pulse.EvaluateWorkspaceWaiting` (`30m` dwell; `d >= 0` parsing in `pulse/config.go:49-80` for explicit `0s`), `D9` set-based dedup + `AddOptions{UpdateExisting: true, ReArmOnUpdate: true}` (untainted-only re-arm, quiet-hours/`focused`/`scope_rule` gate helper, `DispatchEpoch` in `internal/channels/dispatcher.go:1025`), `D1`–`D6` `DeadlineAt`/`RelevantUntil` (drop frozen `"in %dm"` titles), add `RelevantUntil` to `outboxPrepPayload` (`cmd/hq/proactive_cli.go:80-99, 180-205`, omitting `RelevantUntilCorroborated` under `DisallowUnknownFields()` at line `129`) + corroborated-preserving merge in `outbox.go:1134-1139`, `Detector` stamping, narrowed Layer-2 start-verb regex + `precheck:` strip, `reject_proposal` → `StatusActedHandled`, `outbox.ReconcileSettledProposals` wired on approve/reject/restage/dismiss-expired/pulse, `D10` expiry via `LoadDraftsCacheWithStatus` (`exists && valid && !stale`, `pulse.go:178-186`; safe no-op without a writer), `inbox-triage/SKILL.md` cleanup (hint-only `deadlineAt`/`relevantUntil`). | `internal/pulse/{pulse,mutes,act,config}.go`, `internal/outbox/{outbox,reconcile}.go`, `internal/channels/dispatcher.go`, `internal/webui/{needs_me_http,living_spaces_http}.go`, `internal/ci/slop.go`, `cmd/hq/{proactive_cli,proactive_v3_cli,ops_cli,messaging_cli}.go`, `.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md` | New rows + user/tick transitions | Medium |
| **Phase 4: Reversible Sweep** | `hq outbox sweep --dry-run\|--apply\|--undo=<ts>` (`0600` backup + journal in `memory/outbox/sweeps/`), `Ops` `"would auto-close: k"` panel during 7-day soak, then enable automatic `StatusExpired` + `AutoClosedAt` sweeping in daemon pulse tick (feeding `Cleared today: y auto`). | `internal/outbox/sweep.go` *(new)*, `cmd/hq/proactive_cli.go`, `internal/pulse/pulse.go`, `internal/webui/assets/console.html` | Opt-in, then tick | Low |
| **Phase 5: Storage Split** *(separate RFC)* | Archive `silent_ledger` and long-closed rows out of hot `items.jsonl` (reconciling dedup windows and `ComputeSkillDismissalStats`). | Deferred to dedicated RFC | Compaction | Medium |

### Existing Tests Requiring Deliberate Updates
- `internal/webui/webui_test.go:120` — currently submits `prop.SHA256[:12]` to `POST /api/approve`; update to full 64-hex `prop.SHA256` and assert HTTP `400` on empty/short SHA and `409` on mismatch/expired.
- `internal/webui/phase2d_prepared_test.go:95` — asserts `"Prepared for You"` in `GET /` (also add `sandbox=""`, hostile XSS, `400` on `/api/outbox/act` `approve_proposal`, and `Done` `409` tests).
- `internal/webui/webui_test.go:605-633` (`TestConsoleHTMLHeadingsWrapMixedFlexContent`) — line `626` asserts ``<h2><span>Proactive Ideas Feed (<span id="ideas-count">{{len .Ideas}}</span>)</span></h2>``; update for `LATER` and keep all new `<h2>`s `<span>`-wrapped.
- `internal/pulse/act_security_test.go:87-90` — passes `prop.SHA256[:12]` without `ExpectedRevision`; update to exact 64-hex + `ExpectedRevision: 1` (and assert short/empty SHA + missing revision fail).
- `internal/webui/console_md_security_test.go:71-76` — preserve withheld-proposal strings and add assertion that tainted `DECIDE` item `Title`/`Summary` and tainted-donor `hq approve` lines never appear in `CONSOLE.md`.
- `internal/e2e/cuj_e2e_test.go:5597` — preserves ``Pending Approvals (`0` items)`` in `CONSOLE.md` (keep or update explicitly if heading text changes).
- `internal/radar/radar_test.go:202` — the sole assertion on `"Prepared Queue: 1 ready"` (`internal/hooks/` has `0` matches); update for `Needs Me:`.
- `internal/proactive/proactive_test.go:95,98,101` — update `AddExplicitRule` callers for the new `(bool, error)` return signature (and add tests for `CountActivePrepared`, which currently has `0` callers across `internal/` and `cmd/`).
- `internal/outbox/phase2c_brief_wake_test.go:215-232` — add Phase 1 coverage for plain `SnoozeUntil` wake (`WakePredicate == nil`) and unchanged `Revision` in `WakeSnoozedItems` (plus a unit test asserting `approvals.ListReadOnly` makes zero disk mutations on expired pending files).
- `internal/pulse/pulse_test.go:133` & `internal/e2e/cuj_proactive_v3_test.go:112` — both assert `D9:workspace_review_pulse` fires on the first `RunPrecheck` / `hq pulse precheck` under default config; configure `workspace_needs_dwell: 0s` (exercising `d >= 0` in `pulse/config.go:49-80`) or advance two ticks by `≥30m`, and add a dwell-suppression test asserting `0` `D9` emissions before `30m`.
- `cmd/hq/phase2c_cli_test.go:68` — verify `--prep-json` accepts `relevantUntil` (stored uncorroborated) while still rejecting `relevantUntilCorroborated` via `DisallowUnknownFields()`.
- `internal/e2e/cuj_rsi_v2_test.go:178-189` & `internal/e2e/cuj_e2e_test.go:5435-5440` — preserve both, and add coverage for `POST /api/reject` recording an RSI tombstone and `hq reject --dismiss --tombstone` tombstoning without resuming (while plain `hq reject --dismiss` still skips tombstoning).
- `internal/webui/console_space_test.go:19` — assert `SyncConsoleLiveArtifact` rewrites `hq_console_live.html` when `NeedsMeHash` changes with `unchangedBody == true`, and that live `GET /` `#hq-bootstrap-state` omits `needsMeHTML`.

---

## 12. Open Judgment Calls

1. **Headline — Recall on the 7/15 non-FYI prepared `brief_rollup` items (Stage A/C calibration):**  
   Because `EvaluateDeterministicGate` (`score.go:306-308`) drops passive tainted items below `75` and all `15` live prepared items scored `0` or `25` (`0` prepared interrupts in vault history), strict `Tier == interrupt` settles `2` (approved proposals under Rule 6) and puts the remaining `13` into `LATER → Briefings`.  
   - **Recommendation:** Before implementing Phase 1, run a 2-minute label pass on the `7` live prepared items lacking FYI cues (`6` landing in `LATER`, plus `1` already settled via an approved proposal; `real ask of me: yes/no`). If **any** is `yes`, include a minimal promotion rule in Phase 1 (e.g., an explicit `direct_ask` flag on `prepCompleted` `brief_rollup` renders in `DECIDE` as an `EXTERNAL` ask, still unable to spoof urgency, or tune `PassiveTaintedSurfaceThreshold` / `inbox-triage` scoring). If all are `no`, ship strict `Tier == interrupt` as specified.

2. **Undated external asks — auto-expire at 14 days vs. demote-only forever:**  
   - **Recommendation:** Demote to collapsed `probably outdated` at `72h` (excluded from `N`), and auto-expire to `StatusExpired` at `14d` via the Phase 4 daemon sweeper, emitting a single weekly `"expired unactioned: N"` line in the Morning Brief.  
   - **Alternative:** Demote-only forever (zero risk of losing a forgotten ask, at the cost of a permanently growing `probably outdated` row).

3. **Non-ask `interrupt` notices (`24h`) in `LATER`:**  
   - **Recommendation:** Include `(pending ≤7d ∨ delivered ≤24h)` non-ask interrupts in `LATER → Recent notices` so scrolled-away Front Desk nudges and quiet-hours-pending notices stay glanceable without counting in `N`.  
   - **Alternative:** Drop them entirely (strictest contract: a delivered nudge belongs solely in chat; simpler drawer, less `"what did I miss this morning"` glanceability).

4. **Static-mode (`hq_console_live.html`) tainted-narrative boundary:**  
   Today `hq_console_live.html` sits in the Front Desk artifact directory for human Artifact Pane viewing and includes HTML-escaped external titles/previews (convenient on mobile, but one `read_file` away from an agent — a convention, not a mechanical boundary like `CONSOLE.md`).  
   - **Recommendation:** Withhold tainted narrative in `hq_console_live.html` behind neutral counts (matching `CONSOLE.md` and `PR-2b`), **or** explicitly document and accept the existing Artifact Pane risk if you rely on reading external email/offer previews offline on mobile. *(Leaning: accept/document only if mobile offline preview is actively used, otherwise withhold.)*


---

## 13. Pre-Implementation Audit Resolutions (`R3-1`–`R3-7`) & Locked Decisions

- **Judgment Calls:** Calls #1 (strict `Tier == interrupt` in Phase 1), #2 (`72h` demote / `14d` auto-expire with weekly count), and #3 (recent non-ask notices in `LATER`) are **approved**. Call #4 (retiring `hq_console_live.html`, `CONSOLE.md`, `hq_console.md`, and `StaticMode` in favor of the live interactive Console) is now **shipped**; `SyncMarkdownConsole` now invalidates the live cache, reconciles Front Desk/approvals, refreshes `needs_me_counts.json`, removes legacy static console files, and mirrors custom user Living Spaces (`space_<slug>.html`).
- **`R3-1` (`ListReadOnly` expiry window):** `RestageExpiredProposal` and `DismissExpiredProposal` invoke `ExpireStaleProposals` before reading `interventions.jsonl` so items visible via `ListReadOnly`'s in-memory `newlyExpired` can be restaged/dismissed immediately; `POST /api/reject` searches both `pending` and `newlyExpired` (or reads `pending/<id>.json` directly) before deletion so `rsi.RecordTombstone` is never skipped.
- **`R3-2` (`D9` `1→0→1` re-emission & `DispatchEpoch`):** Untainted `ReArmOnUpdate` bypasses cooldown/semantic-dedup against closed rows on `1→0→1` re-emission; `DispatchEpoch` increments whenever a re-armed row was previously delivered, snoozed after delivery, or already had `MobileQueuedAt != ""`.
- **`R3-3` (`StaticMode` CLI-refused commands & Undo allowlist):** `StaticMode` marks `promote_goal` and `spawn_investigation` live-Console-only alongside `approve_proposal`. The Undo tray applies strictly to actions reversible via `UndoResolve` (`acted_handled`/`dismissed`/`expired`), plain snoozes, and `mutes.json` entries — never `reject_proposal`, `spawn_investigation`, `promote_goal`, `skip_checklist`, or `restage_proposal`.
- **`R3-4` (Explicit HTTP routes & response fields):** Added `/api/goals/mark-replied` (`D7` `Done`), `/api/outbox/wake`, `/api/outbox/clear-stale`, `/api/pulse/mute`, and `/api/pulse/unmute`; `POST /api/prepared/not-useful` and `POST /api/outbox/act` return `previousStatus` (`ruleAdded` returns `added` boolean); `POST /api/prepared/undo` supports `removeRule` calling `RemoveExactExplicitRule`.
- **`R3-5` (`registerCSRFPost` `409` sync & `ErrMsg`):** `registerCSRFPost` runs `SyncMarkdownConsole` when `SyncOnConflict` is set on `409 Conflict` (after `/api/approve` removes an expired or `stale_conflict` proposal) and always sets `ErrMsg` (mapped to JSON `error`).
- **`R3-6` (Residual write-on-GET & `M7` read order):** `GET /api/prepared` switches to pure-read `needsme.LoadView` (never mutating `outbox.List`); `loadStateWithObsMaxAgeTimed` invokes `needsme.LoadView` in `items → pending → interventions` order after `wsEntries` and `allGoals`, supplying `pending`, `ideas`, `ExpiredProposals`, and deprecated `PreparedItems`/`DecisionCards`.
- **`R3-7` (`ops_cli.go` guards, `isDueWake`, `radar` fast path):** Moving `ExpireStaleProposals`/`WakeSnoozedItems` before `ShouldRunRoutineSweep` preserves `!*dryRun` and `isHealthy`, and syncs console state when `expiredCount > 0` or pulse clears rows. `isDueWake` respects `WakePredicate` `connector_degraded` gating via fallback checks; `needsme.LoadCounts` uses a lock-free `os.Stat` fast path when vault source files are absent.
- **Approved RFC-0040 minimal seam (~45 LOC, behavior-neutral):** Phases 1–2 include four forward-compatible seams for the deferred dynamic-actions & routing RFC: (1) `needsme.CardAction` (9 fields: `Verb, Label, Slot, Class, Origin, OptionID, ProposalID, StaticCLI, TargetKey`) as the partial's sole action source with a template test asserting `SIGN` renders only `sign|nav`, (2) opaque `Card.Rev string` compared strictly as a string by the keyed patcher, (3) `needsme.LoadView(vaultDir, now, ViewOptions{})` with zero-value `DeriveActions: false` and optional pre-loaded `*Snapshot` (`LoadCounts` stays optionless), and (4) set-once `ActiveTask.ReaderFor` (stamped on tainted `open-thread` spawns) plus untainted `OutboxItem.SourceConvID` stamping in `hq outbox add`.

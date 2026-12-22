# Research Audit 37: Proactive Work-Ahead Starvation, Unified `Needs Me` Queue & 1-Click Execution Gaps

- **Date:** `2026-12-21`
- **Baseline:** `agy-hq` `main` @ `08bf4fb` (post RFC-0041, RFC-0042, RFC-0043, RFC-0044)
- **Scope:** Empirical live-vault production audit (strictly anonymized metrics and shapes; zero personal data) + primary-source code audit of `internal/offer/`, `internal/needsme/`, `internal/events/`, `internal/outbox/`, `internal/webui/`, and `cmd/hq/`.
- **Companion Design:** [RFC-0045](../design/0045-needs-me-work-ahead-and-unified-action-queue.md)

---

## 1. Executive Summary

After shipping RFC-0041 (Unified Multi-Connector Batch Triage + `D1=1A` offer isolation) and RFC-0042 (Orthogonal `Needs Me` verbs + manual `Draft reply` + air-gapped `Start task`), live owner usage surfaced a persistent product-experience gap:

> When the agent surfaces a concrete recommendation on `Needs Me`, the owner still cannot complete it in 1 click. Ready-to-send drafts are empty (`0 sign`), clicking `Draft reply` turns into a 3-click + 30–60s async wait loop (or pops an empty direction box), task cards still show `Draft reply` as Primary, cards with ready drafts lack direct routing escape hatches to existing tasks, and splitting 2–6 cards across separate `SIGN` and `DECIDE` sections leaks internal authorization plumbing into daily UX.

Primary-source telemetry and code inspection prove this is **not** a UI polish defect — it stems from **five concrete architectural omissions**:

1. **RFC-0041 `D1=1A` starved `SIGN` to zero (`0` auto-staged drafts):** `83.9%` of unified `watch:triage` batches (`98.2%` of events) and **`100%` (`4/4`) of `DECIDE` cards** originate in multi-thread batches (`len > 1`), where `offer.go:522-524` blocks `hq offer stage` and directs the system to `"delegate to isolated 1-thread drafter or manual Draft reply"`. Only the manual half was built; automatic isolated 1-thread fan-out was never wired.
2. **Pull-based 2-phase drafting contradicts Proactive Work-Ahead:** Even with split-button instant `Draft reply`, agreeing with a recommended reply still requires `Draft reply` → wait 30–60s → `✓ Approve` → `Approve & Execute` (3 clicks + async wait), whereas daily `DECIDE` volume is only **4–7 cards/day** — easily affordable for automatic background work-ahead drafting.
3. **Dual `SIGN` vs. `DECIDE` sections became redundant once both card types converge on 1-click execution:** When reply cards arrive pre-drafted (1-click send) and task cards offer 1-click static-template launch (`Start: Review <ref>`), splitting 2–6 active items across two titled lanes creates visual clutter, `0 sign · N decide` confusion, and jarring card teleportation across sections on draft/reject transitions.
4. **Desktop second confirmation on low-risk previewed replies adds zero security:** Cryptographic integrity (`subtle.ConstantTimeCompare` 64-hex SHA-256), cross-thread isolation (`D1=1A`), and local transport isolation (`AF_UNIX` / same-origin CSRF) are enforced in Ring-0; repeating `"Approve and execute?"` over an already-visible, non-PII message preview is pure friction.
5. **Missing Ready-to-Send escape hatches, hidden evidence links, and frozen cross-thread recommendations:** `SIGN` cards currently lack direct `Route to task…` / `Re-draft with note…` / `Start new task…` escape hatches (`route_http.go:152` rejects routing when any proposal is live, and `needsme.go:607` skips `MetaByID` hydration for `DispSignoffContext` donors); `nm_donor_block` omits clickable `InlineEvidence` links populated at `actions.go:469`; and cross-thread `Updates` (`outbox.go:1770`) leave stale `PrepSummary` text visually dominant above collapsed updates.

---

## 2. Empirical Vault Audit (`2026-12-20T20:08Z` → `2026-12-21T21:16Z`)

Measured read-only over production `events_archive.jsonl`, `outbox/items.jsonl`, `interventions.jsonl`, and `quota-*.json` across the first 25 hours after RFC-0041 landed (with 7-day volume baseline):

| Metric | Measured Value | Architectural Implication |
|---|---:|---|
| Unified `watch:triage` batches | **31 batches** (`277` events) | Multi-connector 15m batching collapses nearly all traffic into multi-thread batches |
| Multi-thread batches (`len > 1`) | **26 / 31 (83.9%)** | Covers **272 / 277 events (98.2%)**; median 6, max 26 events/batch |
| Single-thread batches (`len == 1`) | **5 / 31 (16.1%)** | Covers only **5 / 277 events (1.8%)** — incidental lone messages |
| `DECIDE` cards emitted post-RFC-0041 | **4 cards** | **4 / 4 (100%)** came from `len > 1` batches (sizes `26`, `10`, `3`, `11`) |
| Auto-staged `connector_offer` proposals post-RFC-0041 | **0 proposals** | `D1=1A` + missing auto fan-out starved `SIGN` completely (`0 sign`) |
| Historical daily `DECIDE` volume | **4–7 cards/day** | Sampled active workdays: `6`, `7`, `4` cards/day — low enough to auto-draft every replyable ask within a 10/day budget |
| `draft:*` / `research:*` spawns consumed | **0 / 0** (`29 / 100` auto spawns) | Substantial unused background quota headroom |

---

## 3. Code-Level Gap Inventory (Verified at `08bf4fb`)

| # | Gap / Trap | Exact Primary-Source Location | Impact |
|---|---|---|---|
| **G1** | No automatic isolated 1-thread `draft:` fan-out after `hq outbox add` | `cmd/hq/proactive_cli.go:462-502`, `internal/offer/offer.go:522-524` | 100% of multi-thread `DECIDE` cards require manual pull drafting |
| **G2** | `IsOwnerInitiatedDraftEvent` conflates all `draft:` scopes with owner-initiated overrides | `internal/events/events.go:1222-1227`, `internal/authz/authz.go:836-856`, `internal/offer/offer.go:644`, `cmd/hq/extensions_cli.go:1196` | Auto-draft cannot safely share `draft:` scope without splitting `IsDraftEvent` vs `IsOwnerInitiatedDraftEvent` vs `IsAutoDraftEvent` (decided-head guard, separate quota lane, silent decline vs red `Failed · Retry`) |
| **G3** | `strict_quarantine` accounts not respected by `draft:` enqueue | `internal/webui/prepared_http.go:978`, `internal/watcher/watcher.go:100` | Accounts opting into `strict_quarantine: true` must stay on `quarantined_reader` rather than upgrading to `background_read_only` |
| **G4** | Unconditional `Draft reply` Primary on all replyable cards regardless of action intent | `internal/needsme/route.go:1568-1586` | Code-review / issue-investigation threads show `Draft reply` as Primary instead of 1-click task launch |
| **G5** | No 1-click static-template `Start task` preset for whitelisted refs | `internal/needsme/start_task.go:16-35`, `internal/webui/start_task_http.go:205-245` | Launching a task for a validated PR/issue ref still forces typing into a blank box despite `RT-1` allowing server-validated refs |
| **G6** | Dual `SIGN` / `DECIDE` sections + `0 sign · N decide` subtitle | `internal/webui/assets/needs_me.partial.html:41-155`, `internal/needsme/needsme.go:754-775`, `internal/radar/radar.go:825` | Leaks internal proposal state as a top-level taxonomy; causes cards to jump sections on draft/reject |
| **G7** | `SIGN` cards have no `Route to task…` / `Re-draft` / `Start new task` escape hatches & drop `MetaByID` + `InlineEvidence` | `internal/webui/assets/needs_me.partial.html:369-396,451-466`, `internal/needsme/needsme.go:607-621`, `internal/webui/route_http.go:152-161` | Owner must reject draft → hunt in `DECIDE` → route; clickable evidence links vanish once a draft is staged |
| **G8** | Desktop `✓ Approve` always runs `hqInlineConfirm` even for low-risk previewed replies | `internal/webui/assets/console.html:3897-3900`, `internal/approvals/trust.go:13-22` | Extra confirmation click adds zero cryptographic security on desktop (`IsUntrustedProposal` is always `true` for `connector_offer`, so eligibility must key on allowlisted reply action + non-empty `BodyPreview` + zero `RiskFlags`) |
| **G9** | Frozen `PrepSummary` hides newer cross-thread `Updates` & external owner replies leave stale pending offers | `internal/outbox/outbox.go:1770-1795`, `internal/webui/assets/needs_me.partial.html:525-531` | Collapsed `Updates (N)` conceals newer context (including owner's own replies) while outdated `RECOMMENDED:` stays visually dominant |
| **G10** | CLI-enqueued auto-draft events wait up to 15s for next daemon poll (sandboxed `hq outbox add` cannot use loopback HTTP) | `internal/events/events.go:109`, `internal/webui/console_sync_async.go:159`, `internal/authz/bg_readonly.go:95` | Host daemon needs zero-network 1s `events.json` mtime watch + unsandboxed `Stop`-hook `?wake_events=1` wake |

---

## 4. Design Implications Carried Into RFC-0045

1. **Preserve every Ring-0 security invariant without compromise:** Keep `D1=1A` (multi-thread triage never stages offers and never passes tainted prose to the single-thread drafter), `RT-1` (zero tainted prose enters untainted `⊤` tasks), `RT-9` (constant Ring-0 button labels on outbound-signing cards), `MC-5` (mobile hardware Passkey mandatory on `/api/approve`), and strict non-nested lock ordering (`RankEvents = 40` < `RankOutbox = 60` < `RankTasks = 75` < `RankQuota = 85`).
2. **Close `D1=1A` with Ring-0 auto fan-out keyed strictly on a closed 3-value `ActionKind` enum (`reply | task | decision`),** separate `IsAutoDraftEvent` quota/decline semantics, and immediate daemon wake via `/api/console-sync`.
3. **Unify `SIGN` and `DECIDE` visually into one prioritized `Needs Me` action list** while retaining `Counts.S` / `Counts.A` / `SignGroups` / `Decide` in Go for backward compatibility, using unmistakable per-card visual boundaries (`READY TO SEND · Ring-0` rail + message preview above dashed unverified-context divider + green primary button vs. blue task/decision cards).
4. **Deliver true 1-click execution on both morphologies** (desktop 1-click `✓ Send` on non-PII previewed replies; 1-click static-template `[ Start: <Verb> <Ref> | ▾ ]` on validated refs) plus failure-safe atomic escape hatches (`Route to task…`, `Re-draft with note…`, `Start new task…`) directly from Ready-to-Send cards.

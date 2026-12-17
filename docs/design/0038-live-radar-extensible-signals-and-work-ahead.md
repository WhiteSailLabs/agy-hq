# RFC-0038: Live Top-of-Mind Radar, Extensible Multi-Channel Signal Bus & Prep-First Proactive Work-Ahead

- **Status:** Draft — Rev 13 (Decisions Locked on 2026-12-16; Independent Security & Architecture Review Applied; Phase 0a/0b/0c Merged on `main`; Phase 2A Ready)
- **Created:** 2026-12-15
- **Updated:** 2026-12-16 (Rev 13 — Applied independent security & architecture review fixes: renamed companion audit to Research 33 after `origin/main` `56dd092`; split Phase 0 into `0a` [`S-1`–`S-6`], `0b` [`S-7`–`S-9`], `0c` [`S-10`]; extended existing high-sensitivity `queries.events` with `organizer.self`/`creator.self` integrity gating, skipped `needsAction` spam, added `4h` stale-cache cutoff, and narrowed Decision 3 to `D7`/`D9`/self-organized `D1`; required `(itemID, optID, renderedProposalSHA256, itemRevision)` with `409 Conflict` on `approve_proposal` and Ring-0-stamped `ProposalSHA`; replaced HTML sanitizer with escape-by-default Markdown-subset `brief_html.go` rendered in `<iframe sandbox="">` `srcdoc` + strict meta CSP + outer-card `Evidence` links + `Cache-Control: no-store` + brief GC; removed `hq_sidecar_session` cookie and hardened sidecar proxy to fail-closed header-only `X-Sidecar-Token` + exact `Host`/`Origin` `403` allowlist; deferred Remote PWA to a follow-up RFC; kept hooks ON for Stage C with `internal_gates/<id>` as primary control, dropped raw internal RPC wire field names, added `hq doctor` zero-tool check, and shipped Stage C off by default; made `Open Thread` opaque-`itemID`-only; ignored untrusted `deadlineAt` bypasses; added `--prep-json='...'` alongside `--prep-b64` at `6 KiB` cap; moved presence/topic writes out of `Stop` onto the daemon's `90s` debounced wake; moved `IsUntrustedProposal` to `internal/approvals` and injected Stage C as a callback; clarified `403` `rate_limited` ordering, `thread_key > 128` warning, `S-1` CLI refusal, mechanical tighten-only `learned.md` grammar, and `c.sock` path/supervision; renumbered to RFC-0038 / Research 34 on rebase onto `85141d2` to avoid collision with pending RFC-0037)
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 34 — Forensic Audit: Why `agy-hq` Feels Reactive During the Day](../research/34_live_top_of_mind_radar_and_proactive_work_ahead_audit.md)
- **Builds On:** [RFC-0014](0014-proactive-engine-and-living-context.md), [RFC-0016](0016-sidebar-conversation-archive-sync.md), [RFC-0017a](0017a-connector-protocol-and-watcher-engine.md), [RFC-0017b](0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](0017d-enterprise-extensibility-and-portability.md), [RFC-0021](0021-customizable-approval-policy-and-ux.md), [RFC-0023](0023-front-desk-channel-bridge.md), [RFC-0026](0026-declarative-scoped-delegates.md), [RFC-0027](0027-muse-proactive-actions.md), [RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md), [RFC-0031](0031-live-monitors-and-verify-before-interrupt.md), [RFC-0033](0033-nightly-consolidation-hardening.md), [RFC-0035](0035-generic-telemetry-and-hot-path-optimization.md), [RFC-0036](0036-watcher-daemon-prestaging.md)

---

## 1. One-Page Summary

`agy-hq` already has strong Ring-0 primitives (0-token daemon, SHA-256 cryptographic approvals, monotonic tainting, daemon pre-staging, 4-layer memory, 1-tap `outbox` decisions, and SHA-256-pinned extension packs), yet daily use still feels **reactive**:

1. **Intraday awareness freezes between 3 AM and 7:30 AM:** transcripts are digested once nightly, `hq pulse` watches only manually registered goals/monitors/workspaces (and **no production code writes `memory/pulse/calendar_cache.json`**), and non-email channels (code reviews, issue trackers, docs, active chat rooms) are either missing on home setups or polled once a day during Morning Brief.
2. **Notifications stop at alerting instead of preparing:** when `watcher` (`inbox-triage`) or `hq pulse` fires, `agy-hq` drops a passive notification into `[HQ] Front Desk` and waits for the user to ask it to investigate — rather than joining live intraday focus, doing reversible read-only prep first, and surfacing a ready-to-approve briefing.
3. **Polling, dispatch, and sandbox friction erode trust:** connectors lack `rate_limited` (`429`) cooldowns, chat relies on static `watch_spaces` with fail-fast abort, pagination truncates silently at `max_pages`, fixed 24/7 tickers ignore idle/OOO state, headless desktop-closed `front_desk.json` drops mobile push, and `agy-hq-console` needs `AF_UNIX` + `rp.Rewrite` hardening for strict Linux sidecar sandboxing.

**RFC-0038** turns `agy-hq` into a **self-contained, home-and-enterprise proactive brain** — **zero split-brain second outbox**, **zero host IDE changes**, **zero external Go dependencies**, **only one new lock rank (`RankRadar = 33`)**, and **no new semi-trusted authz tier**:

| Phase / Pillar | What It Solves | Key Mechanism | LLM Cost |
|---|---|---|---|
| **Phase 0: Ring-0 Security Hardening** *(Split into `0a`/`0b`/`0c` PRs)* | Closes pre-existing Ring-0 bugs on `origin/main` (`56dd092`) surfaced during Phase 1 probing. | **`0a` (`S-1`–`S-6`):** `hq outbox act` CLI refusal + caller/source checks, `hq propose` dual `--cmd`/`-- <argv>` + reserved `--type`, `ResolveTier1Target` traversal + tainted RSI dismissal stats, `channels/dispatcher.go:1212` unhashed taint check, `hq events token` oracle + bearer-only `/api/events`, outbox decision taint & `PromoteIdea` guards. **`0b` (`S-7`–`S-9`):** cross-thread/conv spoofing, `approvals.IsUntrustedProposal` Zone-2/`brief`/`D1`/`D6`/restage leaks, cross-trust merging. **`0c` (`S-10`):** repo-wide `ResolveConversationID`, lineage order, `pathHasPrefix`, `<vault>/memory/**` & `[Auto]` tool/Loopback guards. | `0` |
| **Pillar 1: Live Top-of-Mind Radar & Presence** (`internal/radar/`) | Intraday blind spot, empty `calendar_cache.json`, 24/7 polling during idle/OOO. | `0`-fsync `Stop` (daemon `90s` debounced wake reads existing journal + `15m` refresh → `top_of_mind.json`, `RankRadar = 33`, Zone-2 `<= 550 B`); existing high-sensitivity `queries.events` (`organizer.self` integrity gating, `4h` stale cutoff) → `calendar_cache.json`; `4h` idle sleep, active-TZ Calendar OOO suppression, `15m → 45m` quiet-streak jitter. | `0` |
| **Pillar 2: Extensible Multi-Channel Bus** (`internal/connector/`, `internal/watcher/`) | Siloed connectors, static chat, `429` storms, silent truncation, no home PR/issue channel. | `channel_kind`, dynamic `templates.FS` `ListConnectors`, multi-view `poll.views`, `jsonmap` `ChildItems` + `bounded_id:128` + `{!/ptr}` + `reStrictPrefixedURLVal`, shared `resolveCLIVerbAndParams`, `outbound_signals`, 4-tier `room_priority` delta cache, `rate_limited`-before-`403` cooldowns, anti-truncation (`thread_key > 128` warning), home `github` GraphQL CI starter. | `0` |
| **Pillar 3: Unified Prep-First Pipeline** (`internal/outbox/`, `internal/proactive/`) | Passive notifications without cross-source prep or editorial filtering. | Single store on `internal/outbox/` (`RankOutbox = 60`, off-row `briefs/<id>.{md,html}` escape-by-default Markdown-subset, `14d`/200-file GC). **Stage A** `0`-token scorer → **Stage B** provenance-scoped prep (`inbox-triage` via `--prep-json`/`--prep-b64` `<= 6 KiB` + local `work-ahead-prep` for `D7`/`D9`/self-organized `D1`) → **Stage C** optional hidden zero-tool LS Editorial Gate (**off by default**, hooks ON with `internal_gates/<id>` primary control; deterministic fallback default). | `~100–200k` Flash/active day |
| **Pillar 4: Split Rule Authority** (`memory/rules/`) | Background consolidation shares trust tier with human rules; editing `USER.md` busts Zone-1 cache. | `explicit.md` (`<= 4 KB`, human/Console-only) vs. `learned.md` (`<= 2.5 KB`, `sleep-consolidate`-only, mechanical tighten-only grammar), enforced across whole-subtree `<vault>/memory/**` + `PreToolUse` + `cmd/hq`. | `0` |
| **Pillar 5: Console-Primary Surfacing & Headless Dispatch** (`internal/webui/`, `internal/outbox/`) | Front Desk scrollback clutter; dropped mobile push when desktop closes; broken live sidecar clicks & remote access. | Top-of-Console **"Prepared for You"** feed (`3` visible, up to `10`, SHA+revision-bound 1-click `0`-token Ring-0 approve via inline DOM confirm/input, `<iframe sandbox="">` `srcdoc` briefs, in-place `Updates (N)`, 5s Undo, typed `WakePredicate` snooze, `Not Useful → why?`, opaque-`itemID` `Open Thread`, `toggleConversation` split jump, `SIDECAR_UI_ENTRYPOINT_SIDEBAR` + `show_in_toolbar`). Calm Front Desk default. Unified `DispatchPendingInterrupts` + `DispatchDeferredFrontDesk` catch-up. Signed 1-tap chat bridge for remote (standalone PWA deferred to a follow-up RFC). | `0` |
| **Pillar 6: Outcome Grading, Orphan GC & Sidecar Sandbox** (`internal/rsi/`, `internal/extension/`) | Coarse dismissal counts; lingering `[Auto]` cascades; Console sidecar sandbox blockers. | Single batched nightly Outcome Grader (`failure_stage`) + artifact verification; `80%`-lease wrap-up + `> 2h` orphan GC; zero-exception `"sandbox": {}` `AF_UNIX` `c.sock` + `rp.Rewrite` (`VC-10` clean, cookieless fail-closed `X-Sidecar-Token` proxy) + pre-Vault `sidecar` fast-path. | `~4k` Flash/night |

---

## 2. Goals, Non-Goals & Core Invariants

### Goals
1. **Home-First, Enterprise-Extensible Core:** Deliver full multi-channel proactivity out of the box on a home machine (Gmail, Calendar, GitHub PRs/CI/Issues, local Git, Antigravity transcripts), while enterprise packs ([RFC-0017d](0017d-enterprise-extensibility-and-portability.md)) plug in proprietary chat, code-review, issue-tracker, and doc channels through the exact same declarative Ring-0 schema.
2. **Single-Source Unification:** Extend `internal/outbox/` + `internal/pulse/act.go` + `internal/channels/` rather than building a competing work-ahead store.
3. **Strict Binary Authz Model (No Third `TaintedOrigin` Tier):** Keep `agy-hq`'s interactive security boundary cleanly binary: **Untainted Interactive** vs. **`ProfileQuarantinedReader`** (plus `ProfileUnattendedAuto` strictly for trusted local triggers).
4. **Zero Host IDE Edits & Pure Go Stdlib:** Use only Antigravity hooks, Language Server ConnectRPC, AuxPane sidecar, `<agent-embed>`, and channel bridges; keep `go.mod` at `0` external deps ([ADR-0002](../decisions/0002-go-microkernel-binary.md)).

### Non-Goals
- No host IDE frontend patches or private host-only sidebar APIs.
- No intermediate `ActiveTask.TaintedOrigin` semi-trusted interactive profile in v1 (see §2 `PR-2b` and §6).
- No replacement of Ring-0 `hq approve` with LLM-executed Turn-2 shell commands.
- No 24/7 always-on multi-agent swarm burning tokens when idle, OOO, or quiet.
- No standalone remote PWA listener or tunnel-proxy auth model in v1 (deferred to a dedicated follow-up RFC; v1 relies on the existing signed 1-tap chat bridge when a host's `/remote` disables sidecars or binds iframes to `localhost`).
- No autonomous external writes, sends, PR merges, or ticket mutations without explicit human approval.

### Non-Negotiable Invariants
- **`PR-1` (Trusted-Only Top-of-Mind, Calendar Integrity & Zone-2 Hygiene):** `top_of_mind.json` ingests **only** trusted owner-authored signals (untainted interactive turns scrubbed via `redact.ScrubForUntrustedOutput`, owned workspaces, `goals.json`, and owner-authored `outbound_signals`). Raw untrusted inbound prose, externally organized calendar titles, tainted `OutboxItem` titles/summaries, and untrusted proposals never enter `top_of_mind.json`, `goals.json`, `reported.jsonl`, `brief.go`, or `SessionStart` Zone 1/2. `freebusy` remains the **sole** `sensitivity: "low"`, `prestage: true` calendar query; the existing `queries.events` query stays `sensitivity: "high"`, `prestage: false`, and calendar events are treated as owner-authored (`Tainted: false`) **only** when `organizer.self == true`.
- **`PR-2` (Monotonic Provenance Containment):** Every prep worker touching an untrusted channel item runs under `authz.ProfileQuarantinedReader` (`NI-5`, monotonic taint fsynced first, zero network, zero `write_file`), reads daemon-staged Context Bundles from `<vault>/private/watch_stage/bundles/`, and submits via `hq outbox add --prep-json='...'` (or `--prep-b64=<b64>`, `<= 6 KiB` decoded) + `hq offer stage` (`participant_lock`).
- **`PR-2b` (Clean Tainted `Open Thread` & Isolated Briefs — Zero Semi-Trusted Tier):** Tainted briefs (`Tainted == true`) **never** auto-spawn sidebar threads and **never** inject untrusted prose, titles, or raw `thread_key`s into an untainted interactive thread. In `HQ Console`, users read escape-by-default Markdown-subset HTML fetched via `window.sidecar.fetch('/api/briefs/<id>')` into an `<iframe sandbox="">` (`null` origin, zero allowances, strict meta CSP, plain non-clickable URLs; clickable `https://` `Evidence` links live in the outer trusted Console card via `window.sidecar.ui.openExternal`). Users then either click **1-tap `0`-token `Approve & Execute`** (for `hq offer`) or click **`Open Thread`**, which opens a clean thread referencing **only** the opaque outbox `itemID` (never raw `thread_key`, since repository/PR slugs can carry attacker-chosen text); running `hq watch read --outbox-id=<id>` resolves `(connector, account, thread_key)` inside Ring-0 and immediately engages `ProfileQuarantinedReader`. Only trusted local briefs (`Tainted == false`, e.g., `D7`, `D9`, or self-organized `D1`) pre-load their body into a Ready Thread.
- **`PR-3` (Ring-0 Approval Determinism & Rendered-SHA Binding):** Clicking **Approve & Execute** in Console posts `(itemID, optID, renderedProposalSHA256, itemRevision)` (returning `409 Conflict` on mismatch) and executes `approvals.ApproveFromTrustedDaemon` in Go (`0` LLM tokens, SHA-256 + `PayloadSHA256` + live stale-head `InspectThread`). Ring-0 stamps `DecisionOption.ProposalSHA` from `approvals.LoadPending` at add/update time, ignoring any worker-supplied value. CLI `hq outbox act` refuses `approve_proposal` outright (users run `hq approve <id> --sha256=<prefix>` with human-presence `--cap` proof, or approve in Console).
- **`PR-4` (Immutable Human Rules vs. Tighten-Only Learned Notes):** `<vault>/memory/rules/explicit.md` is strictly read-only to all `[Auto]` and tainted sessions (3-layer enforcement: filesystem/shell + `PreToolUse` + `cmd/hq`). `<vault>/memory/rules/learned.md` (`<= 2.5 KB`) is writable solely by `sleep-consolidate` and is mechanically **tighten-only** (only `Suppress:`, `Downrank:`, and `Cooldown:` lines; `Promote:`, `Allow:`, `Bypass:`, and `Never suppress:` are rejected). `Not Useful` popovers write only the live human-typed note (`Avoid: <note>`), never untrusted titles or `opt.Reason`.
- **`PR-5` (Zero Silent Truncation & Degraded-Source Safety):** Pagination/context slices that stop before exhausting upstream items attach explicit `Truncated`/`HasMore` markers. Failed or rate-limited sources carry forward prior cursors/hashes and never trigger false auto-retirements or `WakePredicate` wakes.
- **`PR-6` (Lock-Rank Order & `H5-F` Ceilings):** Only one new lock rank (`RankRadar = 33`, between `RankPulse = 32` and `RankTimers = 35`). Snapshot-then-commit discipline (zero locks held across subprocess/network/LLM I/O). All new logic stays in dedicated packages/files below `H5-F` monolith ceilings.

---

## 3. Phase 0 — Prerequisite Ring-0 Security Hardening PRs (`0a` / `0b` / `0c`)

Adversarial live-binary probing against `origin/main` (`f4baa81`, rebased on `56dd092`) uncovered pre-existing Ring-0 vulnerabilities that exist **today**, independent of RFC-0038. To keep reviews focused and ship critical fixes first, Phase 0 is split into three standalone prerequisite PRs before RFC-0038 feature code: **Phase 0a (`S-1`–`S-6`)**, **Phase 0b (`S-7`–`S-9`)**, and **Phase 0c (`S-10`)**:

| ID | PR | Severity | Primary-Source Location | Defect | Exact Phase 0 Fix |
|---|---|---|---|---|---|
| **S-1** | `0a` | Critical | `cmd/hq/proactive_cli.go:198-219`; `internal/pulse/act.go:50-73`; `internal/hooks/pre_tool.go:575-673` | `hq outbox act` lacks caller checks and calls raw `approvals.ApproveProposal` (bypassing `--cap` proof). | Decouple `pulse.ExecuteDecisionWithContext` (`DecisionSourceDaemonHTTP` vs. `DecisionSourceCLI`); **refuse `approve_proposal` from `hq outbox act` CLI outright** (no `--cap` flag — direct callers to `hq approve <id> --sha256=<prefix>` or Console HTTP); verify pending/expected SHA and call `approvals.ApproveFromTrustedDaemon` on `DecisionSourceDaemonHTTP`; block `hq outbox act` for `[Auto]`/subagent/tainted in `PreToolUse` + CLI. |
| **S-2** | `0a` | Critical | `cmd/hq/messaging_cli.go:48-58,108-123`; `internal/hooks/propose_guards.go:221-229,478-542`; `internal/webui/webui.go:639-671` | `hq propose` accepts `--cmd` and `-- <argv>` simultaneously (surfaces render `Command`, execution runs `CommandArgv`), keeps `--cmd` with `--draft`, allows spoofed reserved `--type` hiding commands, and `enrichPendingDraftPayload` scrapes `--draft` from `p.Command`. | Make `--cmd` and `-- <argv>` mutually exclusive; forbid both with `--draft`/`--rsi-id`; reject reserved `--type` values (`rsi_*`, `gchat_send`, `gmail_send`, `voice_call`, `connector_offer`, `offer_*`/`connector_*`) without matching flags (or unconditionally for raw-CLI-only types); render canonical `approvals.DisplayCommand` (`CommandArgv` when non-empty); fall through to explicit `default` preview when verified metadata is missing; restrict `enrichPendingDraftPayload` to verified `gchat_send` metadata (removing `extractFlagValue`). |
| **S-3** | `0a` | Critical | `internal/rsi/mutator.go:276-293`; `internal/rsi/tcb.go:18-55,172-207`; `internal/rsi/miner.go:848-942`; `internal/outbox/outbox.go:1274-1403` | `ResolveTier1Target` lacks path-traversal checks (`--skill=../../rules/explicit` escapes `local/memory/rsi/rules/`); `ComputeSkillDismissalStats` / `miner.go` hardcode `Tainted: false`; `act.go:76,147` copies worker `opt.Reason`. | Enforce strict skill-slug regex + `local/memory/rsi/rules/` confinement and protect `local/memory/rules/` + `local/USER.md` in `tcb.go`; propagate `Tainted` (and omit untrusted reasons/output) in `ComputeSkillDismissalStats` & `miner.go`; ignore worker `opt.Reason` for tainted items. |
| **S-4** | `0a` | Critical | `internal/channels/dispatcher.go:1212` | `EnqueueTaskBlocked` stats raw `private/taint/<propConv>.json` instead of hashed `taint.Check` (`<sha256(lower(convID))>.json`). | Replace with `taint.Check(vaultDir, propConv)` (0 cycles) and suppress `EnqueueTaskBlocked` via `approvals.IsUntrustedProposal`. |
| **S-5** | `0a` | Critical | `cmd/hq/proactive_cli.go:1022-1041`; `internal/webui/webui.go:327-338` | `hq events token` checks only `denyIfCallerTainted`, leaking raw `daemon_token` to `[Auto]` workers; `POST /api/events` lacks bearer-only auth. | Ban `hq events token` across all LLM sessions (`PreToolUse` + CLI when `hostpaths.HasAgentSessionEnv()`); require `requireDaemonBearer` on `POST /api/events` (removing CSRF fallback and updating `hooks_test.go:673`). |
| **S-6** | `0a` | Critical | `internal/outbox/decisions.go:120-123`; `internal/pulse/act.go:172-218`; `cmd/hq/proactive_cli.go:268-274` | Tainted items allow `ActionSpawnInvestigation` (`TaintOnSpawn: false`), `ActionPromoteGoal` (tainted title → `goals.json`), `ActionParkUntil(goalSlug)`, and `outbox.PromoteIdea` mutates before checking `--spawn`. | Forbid `spawn_investigation`, `promote_goal`, `skip_checklist`, and `park_until(goalSlug)` on `Tainted == true` in `ValidateDecisionOptions` + `act.go`; restrict `spawn_investigation`/`promote_goal` to `DecisionSourceDaemonHTTP`; guard `PromoteIdea` (caller & `existing.Tainted`) before mutating. |
| **S-7** | `0b` | High | `cmd/hq/proactive_cli.go:56-139`; `cmd/hq/messaging_cli.go:46-198`; `internal/hooks/propose_guards.go:581-597`; `internal/approvals/presence.go:504-561` | `proactive_cli.go` fills tainted `Connector`/`Account`/`ThreadKey` only when empty and skips `ProposalIDs` ownership; `messaging_cli.go` allows `--conv=<FrontDesk> --resume-on-decide` + `SupersedeConvType`; `askQuestionsReferenceProposal` checks only the first matched question; `ApproveFromCLI` deletes `capPath` before checking ownership. | Unconditionally validate tainted `(Connector, Account, ThreadKey)` via `offer.VerifyTaintedThreadScope`, pin `SourceSkill`/`OriginSkill`, verify `ProposalIDs` via `approvals.LoadPending` for all restricted callers, pin `--conv` & disable `ResumeOnDecide`/`SupersedeConvType` for `[Auto]`/subagent, check all matched proposals in `ask_question`, and peek-before-claim `capPath` in `ApproveFromCLI`. |
| **S-8** | `0b` | High | `internal/outbox/reported.go:61`; `internal/hooks/session_start.go:537-547`; `internal/brief/brief.go:281-350`; `internal/pulse/pulse.go:299-306,633-693`; `internal/approvals/restage.go:129-135` | Tainted titles leak via `RecordReportedBatch`; untrusted proposals leak verbatim into `SessionStart` Zone 2 & `hq brief collect`; `pulse` `D6` launders untrusted proposals into untainted interrupts; `D1` attaches unrelated expired untrusted offers; `RestageExpiredProposal` copies stale `meta["expiresAt"]`. | Skip `it.Tainted` in `RecordReportedBatch`; reuse shared `approvals.IsUntrustedProposal` (`internal/approvals/trust.go`) to withhold untrusted proposals behind neutral counts in `SessionStart`, `brief.go`, and `hq_console.md`; stamp untrusted `D6` as `Tainted: true, TierBriefRollup` with scrubbed titles; skip untrusted offers in `D1`; `delete(meta, "expiresAt")` on restage. |
| **S-9** | `0b` | High | `cmd/hq/{messaging_cli.go:161,186,proactive_cli.go:132,extensions_cli.go:801}`; `internal/outbox/outbox.go:754-1005`; `internal/outbox/corroborate.go:427-484` | Inline `webui.SyncMarkdownConsole` runs on restricted callers; `outbox.Add` coalescing/dedup and `ReconcileLateArrivalUnlocked` cross `Tainted` boundaries. | Skip inline `SyncMarkdownConsole` for restricted callers; enforce `prev.Tainted == item.Tainted` (+ matching non-empty `Connector`/`Account` for tainted items) across all `outbox.go` loops and `corroborate.go`. |
| **S-10** | `0c` | Medium | `internal/hostpaths/hostpaths.go` + 58 `os.Getenv("ANTIGRAVITY_CONVERSATION_ID")` sites; `internal/hooks/{session_start.go:149-155,hooks.go:105-110,pre_tool.go:344-401,748-784}`; `internal/approvals/policy.go:177` | Env checks ignore `ANTIGRAVITY_SOURCE_METADATA`; `detectNestedDescendant` is skipped on literal `"[Auto]"` prompt text; `pathHasPrefix(canonVault, "/")` returns `false`; `protectedStores` omits `memory/{reported,goals,monitors,progress,daemon,tz_override}`; `[Auto]` workers can call MCP/browser tools and bypass advisory regex `internal/approvals/policy.go:177` on loopback Console, sidecar port, or `c.sock`. | Migrate **all** remaining non-test `ANTIGRAVITY_CONVERSATION_ID` sites repo-wide to `hostpaths.ResolveConversationID()` / `HasAgentSessionEnv()` (0 cycles); order `detectNestedDescendant` before `"[Auto]"` prompt heuristics; fix trailing-separator `pathHasPrefix`; upgrade `protectedStores` to whole-subtree `<vault>/memory/**` default-deny (outside `topics/`/`entities/`); block MCP/browser tools on `[Auto]` workers; pair advisory regex hardening in `internal/approvals/policy.go:177` (covering Console `/api/*`, sidecar port, and `c.sock`) with an argv-level allowlist for `work-ahead-prep`. |

---

## 4. Architecture & Detailed Design (RFC-0038)

### 4.1 System Overview

```mermaid
flowchart TD
    subgraph Trusted["Plane 1: Trusted Outbound Signals (0 LLM Tokens)"]
        TR["Existing Turn Journal\n(0 extra Stop fsyncs; untainted)"]
        WS["Workspace Ledger\n(Git / pluggable providers)"]
        GL["goals.json & Approved History"]
        OUT["Connector outbound_signals\n(sent mail/chat, authored PRs)"]
    end

    subgraph Channels["Plane 2: Extensible Multi-Channel Bus (hq-connector/v1)"]
        EM["email (Gmail / IMAP)"]
        CH["chat (4-tier room_priority delta)"]
        CR["code_review (GitHub PRs / pack)"]
        IS["issue_tracker (GitHub Issues / pack)"]
        DC["docs & calendar"]
    end

    subgraph Daemon["hq daemon (Unsandboxed, Presence + OOO Gated)"]
        RAD["internal/radar (RankRadar=33)\ntop_of_mind.json · presence.json"]
        CAL["calendar_sync -> calendar_cache.json\n(queries.events: high-sens, organizer.self)"]
        WAT["internal/watcher\n429 Cooldowns · Delta Poll · Bundles"]
        SCR["Stage A: Opportunity Scorer\n(0-Token Cross-Source Join)"]
        STG["private/watch_stage/bundles/\n(0700/0600 gzip+b64)"]
    end

    subgraph Prep["Plane 3: Unified Prep-First Funnel & Editorial Gate"]
        QW["Quarantined Prep (inbox-triage)\nProfileQuarantinedReader · --prep-json/b64"]
        TW["Trusted Prep (work-ahead-prep)\nProfileUnattendedAuto (D7/D9/self D1)"]
        OB["Unified internal/outbox (RankOutbox=60)\nitems.jsonl + briefs/{id}.{md,html}"]
        EG["Stage C: Opt-In Zero-Tool LS Gate\n(ls_gate.go · hooks ON · off by default)"]
    end

    subgraph Surfaces["Plane 4: Single-Gravity Surfacing (Zero Host Edits)"]
        CON["HQ Console AuxPane (Primary)\nAF_UNIX c.sock · 0-Token Ring-0 Approve"]
        BRG["Mobile / Chat Bridge\nwhen_away / critical / headless"]
        FD["[HQ] Front Desk\nZone-2 Radar (<=550B) · Calm Default"]
        THR["On-Demand Thread\n(Tainted: opaque ref only | Trusted: pre-loaded)"]
    end

    Trusted --> RAD
    DC --> CAL
    CAL --> RAD
    Channels --> WAT
    RAD -->|"Zone 2 <=550B"| FD
    RAD --> SCR
    WAT --> SCR
    CAL --> SCR
    WAT -->|"Pre-stage bundle"| STG
    SCR -->|"Untrusted >= 45"| QW
    SCR -->|"Trusted D7/D9/self D1 >= 45"| TW
    STG -.->|"hq watch read (post-taint)"| QW
    QW -->|"hq outbox add --prep-json/b64 + hq offer"| OB
    TW -->|"hq outbox add --prep-json/b64 + hq propose"| OB
    OB -->|"Unified DispatchPendingInterrupts"| EG
    EG --> CON
    EG --> BRG
    EG -->|"critical / schedule only"| FD
    CON -.->|"User click"| THR
```

---

### 4.2 Pillar 1 — Live Top-of-Mind Radar, Calendar Cache & Presence (`internal/radar/`)

#### Daemon-Derived Top-of-Mind Index (`<vault>/memory/radar/top_of_mind.json`, `RankRadar = 33`)
Because `store.WriteAtomic` performs both file and directory `fsync` (`internal/store/store.go:331,345`), `HandleStop` performs **zero extra `fsync`s** ([RFC-0035](0035-generic-telemetry-and-hot-path-optimization.md)):
1. **`HandleStop` (`0` new disk writes):** Continues appending its existing turn-journal entry unchanged.
2. **`hq daemon` (`90s` debounced wake + `15m` refresh):** Runs `radar.RefreshTopOfMind` (snapshot-then-commit), deriving `presence.json` (`LastHumanActivityAt`) and per-conversation topics directly from newly appended untainted interactive journal entries — explicitly excluding daemon-delivered turns such as `[HQ Interrupt] ` (`internal/kernel/events_dispatch.go:960-961`). Extracts tracked task title + `Scope`, modified file basenames, strict entity refs (`PR #N`, `[A-Z]{2,10}-\d+`), and `redact.ScrubForUntrustedOutput`-scrubbed domain nouns from the first `240` runes of human `userPrompt` (dropping code fences, JSON/log dumps `> 300` chars, and hashes), then joins `tasks.json`, `workspaces.json` (dirty/owner-blocked `< 48h`), active `goals.json`, and cached owner-authored `outbound_signals` (`30m` TTL). Decays weights (`24h` half-life) and keeps the top `12` `FocusTopic` entries (`key`, `label <= 80` runes, `source`, `weight`, up to `8` `tokens`, `last_active_at`, optional `conversation_id`/`workspace_name`/`goal_slug`).

```go
type FocusTopic struct {
	Key            string   `json:"key"`
	Label          string   `json:"label"`          // <= 80 runes scrubbed
	Source         string   `json:"source"`         // "turn" | "workspace" | "goal" | "outbound_connector"
	Weight         float64  `json:"weight"`         // recency-decayed 0..100
	Tokens         []string `json:"tokens"`         // max 8 scrubbed keywords/IDs
	LastActiveAt   string   `json:"last_active_at"` // RFC3339
	ConversationID string   `json:"conversation_id,omitempty"`
	WorkspaceName  string   `json:"workspace_name,omitempty"`
	GoalSlug       string   `json:"goal_slug,omitempty"`
}
```

**`SessionStart` Zone 2 Injection:** Keeps Zone 1 (`USER.md` + `MEMORY.md`) byte-stable. Inserts `## Live Top-of-Mind Radar (Last 24h)` (`<= 550 B`, top 5 trusted topics + `Prepared Queue: N ready — open HQ Console`) above `## Active Vault Facts` (trimming `Recently Reported` cap `900 B → 650 B` when present). Omitted for `leanAuto` and all tainted sessions.

#### Production Calendar-Cache Producer (`internal/radar/calendar_sync.go`, `RankPulse = 32`)
- Extend `pulse.CalendarSlot` (`internal/pulse/pulse.go:22-30`) with `AllDay`, `EventType` (`default` | `outOfOffice` | `focusTime` | `workingLocation`), `ResponseStatus`, `OrganizerSelf`, `CreatorSelf`, and `UpdatedAt`.
- Keep `queries.freebusy` as the **sole** `sensitivity: "low"`, `prestage: true` query (strictly `start`/`end` busy intervals for quarantined workers).
- **Extend existing `queries.events`** (`templates/connectors/gcalendar/connector.json:31-35`, already `sensitivity: "high"`, `prestage: false`) rather than duplicating a second `schedule_slots` query. Add `items_pointer` (auto-fallback `data["items"]` → `data["events"]`) and wire-compatible `item_project_fields` (`id`, `title`, `summary`, `start`, `end`, `startAt`, `endAt`, `allDay`, `eventType`, `responseStatus`, `organizer` [`self`], `creator` [`self`], `attendees` [projected to `email`/`displayName`/`self`/`responseStatus`, stripping `comment`], `location`, `updated`, `updatedAt` — stripping `description`/`body`/`notes`/`attachments`).
- Extend `evalBuiltinGCalendar` mock mode to decode `events` maps under the same `QueryContext` projection so tests and production behave identically.
- Untainted `hq daemon` (`30m` TTL) and `cmd/hq/extensions_cli.go:508-512` (`--desktop-only`, triggered via local `os.Stat` staleness check in `watcher.DesktopPollNeeded` with **no `internal/radar` import**) write `[now - 1h, now + 72h]` into `<vault>/memory/pulse/calendar_cache.json` under `RankPulse = 32`.
- **Integrity gating & spam filtering in `D1: pre_meeting_prep` (`internal/pulse/pulse.go:332`):** Because `pulse.go:332` currently places raw `slot.Title` into an untainted `TierInterrupt` title, treat a calendar slot as owner-authored (`Tainted: false`) **only** when `OrganizerSelf == true`. For externally organized events (`!OrganizerSelf`), emit a Ring-0 templated title (e.g., `"Upcoming meeting at HH:MM"` — never raw `slot.Title` in untainted surfaces), stamp `Tainted: true`, and route through `PR-2b` (quarantined or `0`-token prep). Fire `D1` **only** for `accepted`, `tentative`, or self-organized events — skipping `needsAction` invite spam, `declined`, `AllDay || isDateOnly(StartAt)`, `outOfOffice`, and `workingLocation`, parsing times in `kernel.ResolveActiveTimezone(vaultDir, "", now).Timezone`.
- **Stale-cache cutoff (`4h`):** If `calendar_cache.json` is missing or its `ModTime` is older than `4h`, disable OOO suppression (fail open for urgent user awareness) and mark `D1` degraded rather than acting on stale calendar state.

#### Presence-Gated Idle Sleep & Calendar OOO (`internal/radar/presence.go`)
- Persists `presence.json` (`RankRadar = 33`) tracking latest human activity (`hook`, `console`, `approval`, `channel_reply`, `outbound_connector`), rolling 10-sample weekday start minutes, and `QuietStreak`.
- **Idle sleep (`4h` default):** Pauses routine LLM proactive sweeps while continuing `0`-token triggers tagged `ignore_idle: true`.
- **Timezone-aware OOO suppression:** Reads `calendar_cache.json` in `ResolveActiveTimezone` (skipped if cache age `> 4h`); treats Google Calendar's exclusive all-day `end.date` as local midnight in active TZ; suppresses morning warmups and routine prep while OOO.
- **Adaptive warmup & jitter:** On non-OOO weekdays after sleep, runs one warmup `30m` before learned median start (`06:00–11:00` local) or first timed non-declined meeting, whichever is earlier. Widens quiet cadence `15m → 30m → 45m` after `3` unchanged sweeps with `±25%` jitter.

---

### 4.3 Pillar 2 — Extensible Multi-Channel Signal Bus & Poll Resilience (`internal/connector/`, `internal/watcher/`)

#### Additive `hq-connector/v1` Extensions
All fields are optional and backward-compatible (`ParseManifestStrict` keeps `DisallowUnknownFields()`):
1. **`channel_kind`:** `email` | `chat` | `code_review` | `issue_tracker` | `docs` | `calendar`.
2. **Dynamic `ListConnectors` (`internal/connector/manifest.go:684-689`):** Replace the hardcoded 3-entry map with `fs.ReadDir(templates.FS, "connectors")` (starters stay dormant until enabled in `<vault>/private/connectors/<id>/instance.json`).
3. **Isolated multi-view polling (`capabilities.poll.views []string`):** Runs each named view (e.g., `poll_reviews`, `poll_authored_prs`, `poll_assigned_issues`) independently with per-view cooldowns and `ViewName` tags.
4. **`jsonmap` extensions (`internal/connector/jsonmap.go`):**
   - `trim_prefix:<str>`, `trim_suffix:<str>`, and `bounded_id:128` (strips chars outside `[A-Za-z0-9._:@/-]`, ensures leading alphanumeric, hash-truncates `> 128` chars to `prefix + ":" + sha256[:16]` — applied to `item_id` and comment `/id`, never to reconstructible URL `thread_key`s).
   - Required-pointer templates `template:{!/url}@root:{/updatedAt}` (returns `""` if any `{!/ptr}` is missing/empty so empty `{}` GraphQL nodes are skipped cleanly).
   - `meta_pointers` → `NormalizedItem.Meta` (e.g., `ci_state`, `review_decision`) for `0`-token Stage A scoring.
   - `child_items` (`pointer`, `item_id`, `timestamp`, `sender`, `body`) expanding single-object PR/issue responses (`comments[]`) so `QuarantinedThread.Messages` carries full comment history and `HeadItemID` tracks the latest comment for `ExpectedHeadItemID` stale-head checks.
5. **Shared `resolveCLIVerbAndParams`:** Called by **both** `evalJSONMapConnector` and `ApplyOfferPayload` (`opKey = "offer:" + env.Action`). Applies `verb_routes` (e.g., `/pull/` → `read_pr` / `comment_pr`, `/issues/` → `read_issue` / `comment_issue`) and `param_prefixes` (`thread_url = "https://github.com/" + thread_key`), validated against `reStrictPrefixedURLVal` (`<= 256` chars, identical safe charset) so `110..128`-char `thread_key`s never fail `ExpandVerbArgv`. Also populates `AuthenticatedParticipants` in `evalJSONMapConnector` so offline `hq offer stage` passes `participant_lock: true`.
6. **`outbound_signals` & 4-tier `room_priority`:** Optional `list_outbound` verb (`30m` cache) feeds `top_of_mind.json`. Optional `list_rooms` verb lets `internal/watcher/room_priority.go` tier chat rooms (`P0` DMs/small groups/static pins, `P1` starred/14d active, `P2` broadcast `>= 200`, `P3` muted/skipped) and persist `last_active_at` watermarks (**`0` message RPCs on unchanged rooms**).

#### Pure-Declarative Home `github` Connector Starter (`templates/connectors/github/connector.json`)
Uses standard `gh` CLI (`driver.builtin: "jsonmap"`, zero custom Go GitHub code):
- Keeps `thread_key` stable and un-hashed (`org/repo/pull/142` or `org/repo/issues/88`), while qualifying poll `item_id` by revision/state via `bounded_id:128` so `AckedItemIDs` (`watcher.go:739-760`) never drops subsequent CI failures or review changes:
  - `poll_reviews`: `gh search prs --review-requested=@me --state=open` (`item_id`: `org/repo/pull/N@rev:<updatedAt>`).
  - `poll_authored_prs`: single-call `gh api graphql` fetching `url`, `title`, `updatedAt`, `reviewDecision`, and `statusCheckRollup.state` (`item_id`: `org/repo/pull/N@ci:<state>:rd:<decision>:at:<updatedAt>`, guarded by `{!/url}` + `nonempty` predicate).
  - `poll_assigned_issues`: `gh search issues --assignee=@me --state=open` (`item_id`: `org/repo/issues/N@rev:<updatedAt>`).
- `read_quarantined` / `inspect_thread` / `offer:comment` route via `verb_routes` + `param_prefixes` to `gh pr|issue view|comment`, expanding `/comments` via `child_items` with `@root:<updatedAt>` fallback head ID.
- Enterprise packs plug in proprietary chat, code-review, issue-tracker, and doc connectors using this exact same schema via `hq-extension.json`.

#### Poll Resilience & Zero Silent Truncation (`internal/watcher/resilience.go`)
- **`rate_limited` error class (`builtin_drivers.go:148-167`):** Check `rate_limited` (`429` / `too many requests` / `resource_exhausted` / `rate limit`) **before** the existing `"403"` check at `builtin_drivers.go:156` so secondary/quota `403` rate limits (e.g., GitHub API) classify as `rate_limited` rather than permanent auth failure.
- **Escalating `CooldownUntil`:** Per-account and per-scope (`ScopeCooldowns`): `rate_limited: [15m, 30m, 60m]`, `auth_expired: [30m, 60m]`, `transient: [2m, 5m, 15m, 30m]`.
- **Partial-failure isolation:** Per-room/per-view errors record `DegradedScopes` without aborting siblings; exit-0 stderr warnings set `PartialFailure: true`; degraded scopes preserve prior `PollCursor` and `LastPollHash` (`PR-5`).
- **Anti-truncation, long `thread_key` & exclusion:** Flag `Truncated`/`HasMore` when pagination hits `max_pages` with non-empty `NextPageToken`; emit an explicit `DegradedScopes`/`Truncated` warning when a `thread_key` exceeds `128` chars (`internal/watcher/watcher.go:753`) instead of silently skipping; persist full unclipped snapshots to `<vault>/private/watch_stage/snapshots/` and emit explicit `[TRUNCATED: showing N of M+ ...]` banners across watcher, `hq brief collect`, and `SessionStart`. Support configurable `watcher.exclude_patterns` in `<vault>/config.yaml` and a rolling 7d `poll_audit.jsonl` (`hq watch audit`).

---

### 4.4 Pillar 3 — Unified Prep-First Pipeline on `internal/outbox/`

**Zero parallel store:** Extends `outbox.OutboxItem` (`RankOutbox = 60`) with compact metadata (`Revision`, `PrepCompleted`, `PrepSummary`, `InShort`, `WhyNow`, `DeadlineAt`, `DeadlineCorroborated`, `Evidence[]`, `BriefRelPath`, `RelevanceScore`, `EditorialVerdict`, `WakePredicate`, `Updates[]` [cap 10], `ConsoleSurfacedAt`, `MobileQueuedAt`, `FrontDeskDeliveredAt`, `FrontDeskDeferred`, `OutcomeGrade`, `FailureStage`) while storing markdown + escape-by-default Markdown-subset HTML off-row at `<vault>/memory/outbox/briefs/<id>.{md,html}` (GC: `14d` TTL on closed items, max `200` brief files).

1. **Stage A — `0`-Token Opportunity Scorer (`internal/proactive/score.go`):** Joins incoming channel deltas and `pulse` findings against `top_of_mind.json` (`+30`), `goals.json`/`WaitingOn` (`+25`), direct ask/review-requested/`@mention` (`+25`), `Meta` signals (`ci_state == "FAILURE"`: `+30`; `CHANGES_REQUESTED`: `+25`), and deadlines (`< 24h`: `+25`; `24–48h`: `+15`). Items `< 45` stay `0`-token (`brief_rollup`/`silent_ledger`). Items `>= 45` route to Stage B within `proactive.max_daily_prep_spawns: 12` (sub-cap of `quota.max_daily_spawns`) and `max_active_prepared: 10`.
2. **Stage B — Provenance-Scoped Reversible Prep:**
   - **Untrusted channel triggers (`inbox-triage`, `ProfileQuarantinedReader`, `NI-5`):** Reads daemon pre-staged Context Bundle (`private/watch_stage/bundles/<hash>.json`: staged thread + matching `top_of_mind` labels + `goals`/`entities` excerpts + `freebusy` + linked PR/issue metadata). Stages replies via `hq offer stage` and submits **all** structured/free-text fields (`title`, `summary`, `decisions`, `proposalIds`, `prepCompleted`, `prepSummary`, `inShort`, `whyNow`, `deadlineAt`, `evidence`, `bodyMarkdown`, `updateSummary`) via either `hq outbox add --prep-json='...'` (using `strictArgv`'s single-quote branch at `internal/hooks/quarantine.go:198-208`, which accepts `$`, backticks, and `"` with `'` escaped as `\u0027`, matching `--decisions-json`) or `--prep-b64=<b64>` (strictly `[A-Za-z0-9+/=]`), capped at **`6 KiB` decoded** and decoded before `proactive_cli.go:56`'s title check. Worker-supplied `deadlineAt` on tainted items is stored for display only (`DeadlineCorroborated: false`) and **never** bypasses Stage C or the deterministic fallback; only Ring-0-corroborated deadlines qualify.
   - **Trusted local triggers (`work-ahead-prep`, `ProfileUnattendedAuto`, `NI-5`):** Receives **only** untainted findings from the positive detector allowlist `{"D1:pre_meeting_prep" (self-organized only), "D7:waiting_sla_breach", "D9:workspace_review_pulse"}` (never externally organized `D1`, `D6`, or delegate queues). Scoped by a strict positive tool allowlist (no MCP/browser/subagent tools) and minimal positive `hq` CLI allowlist (`internal/authz/hq_allowlist.go`, subcommand-only `args` matching `authz.EvalHQArgv`), pinned to its leased `events.Event.{Skill,ScopeKey,Metadata["entity_key"]}`.
   - **In-place `--update-existing` & validation gate:** Checked *before* `EvaluateDelivery` cooldowns (so updates aren't dropped by `thread_cooldown`), strictly partitioned by `prev.Tainted == item.Tainted` + matching Ring-0-verified `(Connector, Account, ThreadKey)`, incrementing `Revision` on each mutation. Plan-only items (`!PrepCompleted`) downgrade to `brief_rollup`. Ring-0 stamps `DecisionOption.ProposalSHA` from `approvals.LoadPending` at add/update time (ignoring worker-supplied `proposalSha`) and syncs previews deterministically from `memory/pending/<id>.json` + payload artifact (`PR-3`). `internal/outbox/brief_html.go` is an **escape-by-default Markdown-subset generator** (headings, lists, emphasis, code spans, fences, tables, blockquotes) that escapes **all** raw HTML (zero hand-rolled HTML sanitizer, zero external tokenizer dependency) and renders URLs as plain non-clickable text (clickable `https://` `Evidence` links render in the outer trusted Console card).
3. **Stage C — Opt-In Hidden Zero-Tool Editorial Gate (`internal/kernel/ls_gate.go`, Off by Default):**
   - Ships **off by default** (`proactive.editorial_gate_enabled: false`); the deterministic fail-closed fallback below is the default gate until explicitly opted in.
   - When enabled, runs **only** on non-critical, non-corroborated-`<24h`-deadline `TierInterrupt` promotions inside `DispatchPendingInterrupts` Phase B via a callback injected from `internal/kernel` (~3–8 calls/day, own `proactive.max_daily_gate_calls: 30` cap).
   - Starts a hidden session (`hideFromConversationList: true`), writes a `0600` marker `<vault>/private/runtime/internal_gates/<cascadeId>.json` *before* sending, and keeps **hooks ON** (disabling hooks would disable the backstop itself!). Sets host-supported empty-tool/no-MCP session options as defense-in-depth, while **all-3-hook short-circuits** are the **primary** control: `kernel.IsInternalGateConversation` at the very top of `HandleSessionStart` (`{}`), `HandlePreToolUse` (fail-closed deny-all), and `HandleStop` (`stop`). `hq doctor` includes a self-test verifying zero tools execute inside a gate conversation.
   - Returns `{"verdict": "surface"|"rollup"|"drop", "reason": "..."}` against `DEVALUE` rubric + `top_of_mind.json` + `rules/{explicit,learned}.md`. **Deterministic fail-closed gate (default when Stage C is disabled, LS is closed/headless, or gate times out):** passes `Critical`, Ring-0-corroborated `DeadlineAt < 24h` (`DeadlineCorroborated == true`), or `active_goal_match`/`waiting_on_reply`; downgrades passive tainted items `< 75` to `brief_rollup`.

---

### 4.5 Pillar 4 — Split Rule Authority (`memory/rules/`)

- Separate from `USER.md` so editing proactive triage rules never busts Zone-1 prompt caches on coding turns.
- **`<vault>/memory/rules/explicit.md` (`<= 4,000 B`):** Human/Front-Desk-owned (`Focus on:`, `Avoid:`). Modified strictly via untainted interactive `hq rules add|remove` or authenticated Console `Not Useful` popover (human-entered `UserNote` only).
- **`<vault>/memory/rules/learned.md` (`<= 2,500 B`):** Agent-distilled calibration notes updated **solely** by `sleep-consolidate` via `hq rules set-learned --body-b64=<b64>`. Validated against a **mechanical tighten-only grammar**: every non-empty, non-comment line must start with `Suppress:`, `Downrank:`, or `Cooldown:` (explicitly rejecting `Promote:`, `Allow:`, `Bypass:`, and `Never suppress:`).
- Enforced across all 3 layers: whole-subtree `<vault>/memory/**` default-deny + `reAutoLedgerShell`, `PreToolUse` CLI verb gate, and Ring-0 `cmd/hq/radar_cli.go`.

---

### 4.6 Pillar 5 — Console-Primary Surfacing & Unified Headless Dispatch

- **Single-Gravity Surface Policy:**
  - **`HQ Console` AuxPane & Sidebar (Primary Desktop):** Register both `SIDECAR_UI_ENTRYPOINT_AUX_PANE` (with `show_in_toolbar: true` + `plugin.json` `logo`) and `SIDECAR_UI_ENTRYPOINT_SIDEBAR` (full-pane left-sidebar tab, with canonical `sidecar://agy-hq/agy-hq-console/` links). Set `Cache-Control: no-store` on Console HTML responses. Top **"Prepared for You"** feed (`3` visible rows + `Show N More` up to `10`). Displays conclusion-first title, absolute `<time>` deadline chip, `Ready: <Action>` tag, expandable brief fetched via `window.sidecar.fetch('/api/briefs/<id>')` into `<iframe sandbox="">` (`null` origin, zero allowances) `srcdoc` with `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">` (plain non-clickable URLs inside the iframe; clickable `https://` `Evidence` links in the outer trusted Console card via `window.sidecar.ui.openExternal`), in-place `Updates (N)`, **1-click `0`-token `Approve & Execute`** posting `(itemID, optID, renderedProposalSHA256, itemRevision)` (handling `409 Conflict` by refreshing the card), **`Resolve` + 5s Undo toast**, **Snooze** (duration or typed `0`-token `WakePredicate`: `thread_reply` | `ci_status_change` | `review_activity` | `workspace_change` | `goal_due` | `time`, with mandatory `fallback_at` TTL), **`Not Useful → why?`** popover, and **`Open Thread`** (opaque outbox `itemID` only for tainted items per `PR-2b`, resolved via `hq watch read --outbox-id=<id>`; pre-loaded brief for trusted local items; calls `window.sidecar.ui.toggleConversation(id, {split: 'right'})` when jumping to an existing conversation). Replace all `window.confirm()` / `window.prompt()` calls in `console.html` (`Approve`, `Reject`, `Dismiss`, `Prune`) with inline DOM confirm/input popovers so clicks never silently return `false`/`null` inside sandboxed remote iframes that omit `allow-modals`.
  - **Interactive Sidecar Compatibility & Global Install:** Because host sidecar managers discover process-level sidecars only from global installs (`~/.gemini/config/plugins/` or `~/.gemini/config/sidecars/`, ignoring workspace `.agents/plugins/`), `hq doctor` verifies global installation (`hq plugin install --global`) and warns clearly when only the static `hq_console_live.html` snapshot is available.
  - **`[HQ] Front Desk` (Calm Default, `proactive.console_primary_surface: true`):** Receives only `critical: true` untainted breaches, `it.SourceSkill == "schedule" && !it.Tainted` reminders, and the 1-line Zone-2 `Prepared Queue: N ready` counter.
  - **Mobile / Chat Bridge (`internal/channels/`):** Pushes when `!hasReachableLS || !hasFD || idle > 10m` (`when_away`, default) or `critical: true`, with existing 1-tap signed callbacks. Where a host's `/remote` client disables embedded sidecar panes or binds sidecar iframe URLs strictly to `localhost`, v1 uses this existing signed chat bridge; a standalone remote-proxy PWA listener is **deferred to a dedicated follow-up RFC** so its auth, tunnel, and CSRF threat model can be specified independently.
- **Unified 2-Pass Dispatch (`internal/outbox/dispatcher.go` + `internal/kernel/events_dispatch.go:949-972`):**
  1. **Pass 1 (`DispatchPendingInterrupts`):** Retires the vacant-desk early bypass so **both** leased and vacant `StatusPending` interrupts run once through corroboration + Stage C. Commits `StatusDelivered` alongside `ConsoleSurfacedAt`, `MobileQueuedAt`, `FrontDeskDeliveredAt`, and `FrontDeskDeferred` (independent of LS reachability — zero `delivery_retry_exhausted` mobile drops and zero 15s Stage C re-gating!).
  2. **Pass 2 (`DispatchDeferredFrontDesk`):** Runs only when `hasFD && hasReachableLS` to deliver `FrontDeskDeferred && FrontDeskDeliveredAt == ""` items `< 24h` old (skipping corroboration, Stage C, mobile re-push, and already-acted items).

---

### 4.7 Pillar 6 — Outcome Grading, Orphan GC & Sidecar Sandbox Hardening

- **Nightly Batched Outcome Grader (`internal/rsi/outcome_grader.go`):** One batched zero-tool `ls_gate.go` call per night inside `sleep-consolidate` (`<= 10` closed briefs, `~4k` Flash tokens) assigning `OutcomeGrade` (`high_value_completed` | `useful_info_only` | `partially_helpful` | `ignored_or_abandoned` | `user_corrected_or_rejected` | `false_positive_or_stale`) and `FailureStage` (`none` | `mining` | `title_hook` | `timing` | `work_ahead` | `briefing`), paired with deterministic proposal/offer outcome verification (`approved_and_executed` vs. `rejected` vs. `expired_unused` vs. `superseded`) feeding `hq rsi eval` and `rules/learned.md`.
- **Reverse LS Orphan GC (`internal/kernel/reconcile.go`):** Sends one soft wrap-up message when an `[Auto]` worker hits `80%` of its lease `max_runtime`, and archives orphaned `[Auto]` cascades `> 2h` whose event is terminal (never touching Front Desk, pinned, or interactive threads).
- **Zero-Exception `AF_UNIX` Sidecar Sandbox (`agy-hq-console`):**
  - Pre-Vault `cmd/hq/main.go:29` `if os.Args[1] == "sidecar"` fast-path (`--supervise=false`, zero Vault/config I/O; daemon lifecycle itself remains managed by `systemd`/`launchd` outside the sandbox) with zero-I/O `hostpaths.HasAgentSessionEnv()` denial (plus identical guard in `main.mjs` and `PreToolUse` `hq sidecar` ban).
  - Dual-listener `hq daemon` (`127.0.0.1:4242` TCP + `0600` `AF_UNIX` `c.sock`, guarded by `len(sockPath) <= 100` for POSIX `sun_path`, universally blocked from LLM shell tools via `extraCredTargets()` + `protectedBareShellPatterns`). Because `hq daemon` does not inherit the sidecar's `PLUGIN_DATA` env var, it derives the socket path in precedence order: explicit `--console-socket` flag → `consoleSocket` persisted in `<vault>/memory/daemon.json` → resolved `<pluginDataDir>/c.sock` (derived from `hostpaths`).
  - **Fail-closed, cookieless sidecar proxy:** Replace `httputil.NewSingleHostReverseProxy` (`Director`, which injects `X-Forwarded-For` — as does the host's own sidecar gateway — causing `VC-10` `HTTP 403` on every request) with `&httputil.ReverseProxy{ Rewrite: ... }` deleting all 5 `VC-10` proxy headers across both Go `sidecar.go` and Node `main.mjs`.
    - **Refuse empty token:** If `ANTIGRAVITY_SIDECAR_UI_TOKEN` is empty, refuse to listen (in explicit no-token test mode, **never** normalize `Origin`/`Sec-Fetch-Site` headers).
    - **Delete `hq_sidecar_session` cookie:** Remove the ambient session cookie entirely (`hqFetch` already sends `X-Sidecar-Token`).
    - **Header-only API auth:** Require constant-time `X-Sidecar-Token` header **only** on all `/api/*` (`GET` and `POST`) and all non-`GET` requests (no `?token=`, no cookie). Gate `GET /` (which carries the CSRF meta tag) by `X-Sidecar-Token` header or a single-use `?token=` query parameter (static `/preload.js` and `/favicon.svg` remain unauthenticated `GET`).
    - **Strict `Host` & `Origin` allowlist:** Validate `Host` against loopback + exact `console.allowed_hosts`. Reject non-allowlisted `Origin` headers with `403` (never blindly strip). Normalize `Origin`/`Sec-Fetch-Site` on the proxy hop **only** for exact-allowlisted origins **after** constant-time header-token verification passes, keeping `:4242` strictly `VC-10` fail-closed.
  - Set Node `server.keepAliveTimeout = 100_000` ms / `headersTimeout = 105_000` ms (Go `IdleTimeout: 100s`) above Go `http.DefaultTransport`'s `90s` `IdleConnTimeout` to avoid `502` races on `POST`.
  - Resolve the host's official `sidecar_sdk/preload.js` (also checking `ANTIGRAVITY_EXECUTABLE_DATA_DIR`'s ancestor `lib/node_modules/sidecar_sdk` and `NODE_PATH` before falling back) and upgrade embedded `fallbackPreloadJS` to read `window.__ANTIGRAVITY_SIDECAR_CONFIG__` / `window.__ANTIGRAVITY_SIDECAR_SEARCH__` (for isolated `blob:` frames where `window.location.search` is empty) and expose `window.sidecar.ui` (`toggleConversation`, `toggleAuxPane`, `openExternal`).
  - Bundle regular-file `bin/hq` (`0755`, no outside-root symlink) in both plugin mode (`${PLUGIN_ROOT}/bin/hq`) and standalone sidecar mode (`<consoleSidecarDir>/bin/hq`); restrict `launch.sh` to sandbox-contained paths; declare `"sandbox": {}` with zero network/path exceptions; add `sidecar-sandbox` and global-plugin-install checks to `hq doctor`.

---

## 5. Token, Latency & Quota Economics

| Component | Cadence (Active Workday) | Daily Calls | Est. Tokens / Day | Guardrail |
|---|---|---|---|---|
| **Plane 1 + 2 (`radar`, `calendar_sync`, `watcher`, `pulse`, `Stage A`)** | `90s` debounced wake + `15m` (`→ 45m` quiet; `0` idle/OOO); `0` extra `Stop` fsyncs | `0` | **`0`** | `429` escalating cooldowns |
| **Stage B Prep (`inbox-triage` + `work-ahead-prep`)** | Deltas `>= 45`, batched per scope | `4–10` | `~100–200k` Flash | `max_daily_prep_spawns: 12`; `max_active_prepared: 10` |
| **Stage C Editorial Gate (`ls_gate.go`, opt-in)** | Off by default; non-critical `TierInterrupt` when enabled | `0` (`3–8` opt-in) | **`0`** (`~12k` opt-in) | `proactive.editorial_gate_enabled: false`; cap `30`/day |
| **Nightly Outcome Grader** | `1×` nightly (`<= 10` closed briefs) | `1` | `~4k` Flash | Skipped if `0` closed briefs |
| **Console / Mobile UI Actions** | Per click | `0` | **`0`** | Pure Ring-0 Go (`< 15 ms`) |
| **Total** | Active workday (`0` idle/OOO) | `4–10` spawns + `1` grader | **`~100–200k` Flash/day** (`~115–220k` w/ Stage C) | `< 20%` of one heavy coding turn |

---

## 6. Alternatives Considered & Rejected

| Alternative | Why Rejected |
|---|---|
| **1. Separate `internal/workahead/state.json` store (`RankWorkAhead = 36`)** | Creates split-brain state against `internal/outbox/` (`Decisions`, `Corroboration`, `channels/`, `rsi/`). Extending `OutboxItem` + off-row `briefs/<id>.{md,html}` saves a lock rank and unifies all surfaces. |
| **2. Intermediate `ActiveTask.TaintedOrigin` semi-trusted interactive tier** | Evaluated across 9 adversarial rounds. Carving out a third interactive tier that holds untrusted prose while retaining `hq propose`/`run_command`/`write_file` expands the attack surface across dozens of CLI/Vault/UI seams. Keeping the model strictly binary (isolated `<iframe sandbox="">` Console card + SHA-bound 1-tap `0`-token `Approve` + clean opaque-`itemID` `Open Thread` engaging `ProfileQuarantinedReader` on read) delivers the same 95% UX with far simpler, auditable security. |
| **3. Mark full calendar event queries as `sensitivity: "low"`, or add duplicate `schedule_slots`** | `authz.go:159` + `builtin_drivers.go:1790` expose all low-sensitivity queries to quarantined readers (leaking private meeting titles/attendees), `stage.go:1032` routes them to freebusy-only extraction, and `gcalendar/connector.json:31-35` already defines high-sensitivity `queries.events`. Extending `queries.events` with `organizer.self` projection avoids duplication and fixes external-invite integrity. |
| **4. Quarantined `hq workahead submit --file` or raw `--title`/`--decisions-json` / hand-rolled HTML sanitizer** | `ProfileQuarantinedReader` blocks `write_file` and redirects; raw argv trips `strictArgv` without quoting, whereas `--prep-json='...'` (single-quote branch with `\u0027` escaping) and `--prep-b64=<b64>` (`<= 6 KiB` decoded) pass `strictArgv` unrelaxed. Similarly, with `0` external Go deps, an escape-by-default Markdown-subset renderer inside `<iframe sandbox="">` avoids brittle hand-rolled HTML sanitization. |
| **5. Stage C before Stage B on raw subjects, or LLM Turn-2 approval execution** | Raw subjects misclassify urgency and miss actual prep quality; Turn-2 LLM execution is a severe security regression vs. `0`-token SHA-256 Ring-0 Go execution. |
| **6. TCP `:4242` with sandbox exceptions or `rp.Director`** | Linux sidecar sandbox blocks arbitrary localhost TCP, and `rp.Director` injects `X-Forwarded-For` (`VC-10` `HTTP 403`). `AF_UNIX` `c.sock` + `rp.Rewrite` achieves `"sandbox": {}`. |

---

## 7. Migration, Compatibility & `H5-F` File Placement (`v14 → v15`)

- **Vault Schema `v14 → v15` (`internal/vault/migrate.go`):** Non-destructive creation of `memory/radar/`, `memory/outbox/briefs/` (`0700`), `memory/rules/{explicit,learned}.md`, `private/watch_stage/bundles/` (`0700`), and `private/runtime/internal_gates/` (`0700`).
- **Backward Compatibility:** All new JSON fields are optional (`omitempty`). Existing connectors and `pulse` detectors continue working unchanged; `proactive.work_ahead_enabled: false` acts as a clean rollback toggle.
- **`H5-F` Monolith Ceilings (`internal/ci/slop.go:55-61`):** `kernel.go` untouched (`<= 0` LOC; new `ls_gate.go`, `reconcile.go`), `main.go` `<= +6` LOC (pre-Vault `sidecar` fast-path + `radar`/`rules` dispatch), `hooks.go` `<= +4` LOC (`pathHasPrefix` fix), `webui.go` `<= 0` net LOC (new `prepared_http.go`, `console_socket.go`; removing unused `extractFlagValue` in Phase 0a), `workspace_lifecycle.go` untouched.
- **Zero Import Cycles:** `hostpaths` holds env-only `ResolveConversationID()` + `HasAgentSessionEnv()`; `approvals` holds `IsUntrustedProposal` and `DisplayCommand` (`internal/approvals/trust.go`; `approvals → taint` is acyclic since `taint` imports only `hostpaths` and `store`, and `channels` already imports `approvals`); `channels` imports `taint`; `kernel` injects Stage C into `outbox.DispatchPendingInterrupts` as a callback (no `outbox → kernel`); `watcher/desktop_piggyback.go` checks `calendar_cache.json` `ModTime` via `os.Stat` (no `radar` import); `kernel/events_dispatch.go` reads `presence.json` via a local 1-field struct; `proactive/{score,rules}.go` imports only `outbox` and `store`.

---

## 8. Phased Implementation Plan

1. **Phase 0 (Prerequisite PRs — Ring-0 Security Hardening, split into 3 PRs):**
   - **Phase 0a (`S-1`–`S-6`):** `hq outbox act` CLI refusal + caller/source checks, `hq propose` dual `--cmd`/`-- <argv>` + reserved `--type` + previews, RSI traversal & tainted dismissal stats, `EnqueueTaskBlocked` hashed `taint.Check`, `hq events token` ban + bearer-only `POST /api/events`, and outbox decision taint / `PromoteIdea` guards (with dedicated unit/regression tests).
   - **Phase 0b (`S-7`–`S-9`):** Cross-thread/conv spoofing & `ApproveFromCLI` peek-before-claim, Zone-2/`brief`/`D1`/`D6`/restage leaks via `approvals.IsUntrustedProposal`, skip inline `SyncMarkdownConsole`, and cross-trust outbox merging guards.
   - **Phase 0c (`S-10`):** Repo-wide `ANTIGRAVITY_CONVERSATION_ID` migration, `detectNestedDescendant` ordering, `pathHasPrefix` fix, whole-subtree `<vault>/memory/**` default-deny, and `[Auto]` MCP/browser + `policy.go:177` + `work-ahead-prep` argv allowlist hardening.
2. **Phase 2A (Poll Resilience, Extensible Connectors & Home `github` Starter):** `rate_limited`-before-`403` cooldowns, per-room/per-view isolation, degraded cursors, anti-truncation (`thread_key > 128` warning), `exclude_patterns`, `poll_audit.jsonl`, dynamic `ListConnectors`, `jsonmap` (`trim_prefix`, `bounded_id:128`, `{!/ptr}`, `ChildItems`, `meta_pointers`), shared `resolveCLIVerbAndParams` + `reStrictPrefixedURLVal`, `room_priority`, and `templates/connectors/github/connector.json`.
3. **Phase 2B (Live Top-of-Mind Radar, Calendar Cache & Presence/OOO):** `internal/radar/{radar,presence,calendar_sync}.go`, `RankRadar = 33`, `v14 → v15` migration, `0`-fsync `Stop` (daemon `90s` debounced wake deriving presence/topics from existing journal, excluding daemon-delivered turns), Zone-2 `<= 550 B` injection, extended high-sensitivity `queries.events` (`organizer.self` integrity gating, `needsAction`/`AllDay`-safe `D1`, `4h` stale-cache cutoff) → `calendar_cache.json`, `4h` idle sleep, active-TZ OOO suppression, and quiet-streak jitter.
4. **Phase 2C (Unified Prep-First Pipeline, Context Bundles, Opt-In Stage C & Split Rules):** `internal/proactive/`, `outbox` brief extensions (`Revision`, `DeadlineCorroborated`, Ring-0-stamped `ProposalSHA`, `14d`/200-file brief GC) + escape-by-default Markdown-subset `brief_html.go`, Context Bundles, `--prep-json='...'` + `--prep-b64` (`<= 6 KiB` decoded), upgraded `inbox-triage` + new `work-ahead-prep` skill (`D7`/`D9`/self-organized `D1` allowlist + minimal positive `hq` CLI allowlist), Stage C `ls_gate.go` (**off by default**, hooks ON with `internal_gates/<id>` primary control + `hq doctor` zero-tool check + deterministic fallback default, injected via callback), `memory/rules/{explicit,learned}.md` (mechanical tighten-only grammar), and typed `WakePredicate`.
5. **Phase 2D (Console-Primary Feed, Unified Dispatch & `AF_UNIX` Sidecar Sandbox):** Top-of-Console **"Prepared for You"** feed (`prepared_http.go`, `Cache-Control: no-store`, `<iframe sandbox="">` `srcdoc` briefs + strict meta CSP + outer-card `Evidence` links, SHA+revision-bound `approve_proposal` with `409 Conflict`, inline DOM confirm/input popovers replacing `confirm()`/`prompt()`), `SIDECAR_UI_ENTRYPOINT_SIDEBAR` + `show_in_toolbar: true`, `toggleConversation` split jump, unified `DispatchPendingInterrupts` + `DispatchDeferredFrontDesk`, opaque-`itemID` `PR-2b` `Open Thread` (`hq watch read --outbox-id`), cookieless fail-closed sidecar proxy (empty token refused, header-only `X-Sidecar-Token` on `/api/*` + non-`GET`, `GET /` header or single-use `?token=`, exact `Host`/`Origin` `403` allowlist, `VC-10` header stripping, `100s` keep-alive, full `preload.js` bootstrap), and zero-exception `"sandbox": {}` `AF_UNIX` `c.sock` sidecar hardening (`--console-socket` / `daemon.json` / `<pluginDataDir>/c.sock`, `systemd`/`launchd` supervision under `--supervise=false`). *(Interactive sidecar proxy + inline-popover + sidebar entrypoint fixes may land early right after Phase 0; standalone remote-proxy PWA is deferred to a follow-up RFC.)*
6. **Phase 2E (Outcome Grading, Artifact Verification & Orphan GC):** Nightly batched `outcome_grader.go`, proposal/offer artifact verifier feeding `hq rsi eval` + `rules/learned.md`, `80%`-lease wrap-up, and `> 2h` orphan `[Auto]` cascade GC.

---

## 9. Test Plan (`CUJ-64`..`CUJ-69`)

- **`CUJ-64` (Connector Resilience & Anti-Truncation):** Per-room `429` and `403` rate-limit classification (checked before auth `403`), escalating `CooldownUntil`, degraded cursor preservation, explicit `Truncated` notice on `max_pages` and `thread_key > 128`, and `exclude_patterns` drops.
- **`CUJ-65` (Live Radar, Calendar Cache & Presence/OOO):** `0`-fsync `Stop` + daemon `90s` wake (excluding `[HQ Interrupt] `) → `top_of_mind.json` → Zone-2 injection; extended high-sensitivity `queries.events` populates `calendar_cache.json` while blocked under taint; externally organized events (`!organizer.self`) emit templated `Tainted: true` titles; `needsAction` and `AllDay` skipped in `D1`; `> 4h` cache disables OOO suppression and marks `D1` degraded; active-TZ OOO + `4h` idle sleep suppress routine sweeps while preserving `ignore_idle: true` monitors.
- **`CUJ-66` (Prep-First Work-Ahead, Stage C & SHA-Bound Ring-0 Approve):** Untrusted email + Top-of-Mind match → Context Bundle → quarantined `inbox-triage` (`--prep-json` and `--prep-b64`, `<= 6 KiB` decoded, worker `deadlineAt` cannot bypass gate) → `hq offer stage` → Ring-0 stamps `ProposalSHA` (ignoring worker value) → deterministic default gate + opt-in Stage C hidden gate (hooks ON, `internal_gates/<id>` short-circuit & fail-closed deny-all, `hq doctor` zero-tool check) → `0`-token `Approve & Execute` via Console HTTP returning `409 Conflict` on stale SHA/revision.
- **`CUJ-67` (In-Place Updates, Condition Snooze, Rules & Opaque `PR-2b` `Open Thread`):** Same-thread follow-up updates card in place before cooldowns and bumps `Revision`; `WakePredicate` wakes only when backing connector is healthy; `Not Useful` writes only human `UserNote` to `rules/explicit.md` (`[Auto]` write-blocked); `rules/learned.md` accepts only `Suppress:`/`Downrank:`/`Cooldown:` and rejects `Promote:`/`Allow:`/`Bypass:`/`Never suppress:`; `Open Thread` on tainted item passes opaque `itemID` only (no raw `thread_key`, resolved via `hq watch read --outbox-id=<id>`).
- **`CUJ-68` (Home `github` GraphQL CI Starter & Headless Mobile Push):** PR `PENDING → FAILURE` emits fresh state-qualified `item_id` past `AckedItemIDs`; empty `{}` GraphQL nodes skipped; `115`-char `thread_key` succeeds via `reStrictPrefixedURLVal`; `ChildItems` expands `comments[]`; desktop-closed leased `front_desk.json` pushes straight to mobile bridge and skips stale desktop replay once acted on mobile.
- **`CUJ-69` (Outcome Grading, Orphan GC & Sidecar Sandbox):** Nightly batched grader records `outcome_grade`/`failure_stage` + artifact stats into RSI v2; orphaned `[Auto]` cascade `> 2h` is archived; `agy-hq-console` `sidecar.json` passes `H5-D` parity, empty `ANTIGRAVITY_SIDECAR_UI_TOKEN` refusal, zero `hq_sidecar_session` cookie, header-only `X-Sidecar-Token` on `/api/*` & non-`GET`, `GET /` single-use `?token=`, `403` on non-allowlisted `Host`/`Origin`, `VC-10` header stripping, post-token `Origin` normalization only for exact-allowlisted origins (while direct `:4242` stays `403`), `<iframe sandbox="">` `srcdoc` + meta CSP + `Cache-Control: no-store`, inline confirm/input popovers without `confirm()`/`prompt()`, and `AF_UNIX` `c.sock` proxy tests.

*(Phase 0a/0b/0c PRs include dedicated regression tests covering every row `S-1`–`S-10` in §3, including CLI refusal of `hq outbox act` `approve_proposal`/`spawn_investigation`/`promote_goal`, dual `--cmd`/`-- <argv>` & reserved `--type` rejection, `ResolveTier1Target` traversal & tainted dismissal stats propagation, `taint.Check` in `EnqueueTaskBlocked`, `hq events token` denial + bearer-only `POST /api/events`, and `ANTIGRAVITY_SOURCE_METADATA` parity.)*

---

## 10. Locked Decisions (`2026-12-16`)

1. **Scope Split & Binary Authz Model:** **Locked.** Pre-existing `origin/main` Ring-0 security bugs (§3) ship first as three standalone prerequisite PRs (**Phase 0a** `S-1`–`S-6`, **Phase 0b** `S-7`–`S-9`, **Phase 0c** `S-10`). `ActiveTask.TaintedOrigin` is **dropped** from RFC-0038 v1 in favor of `PR-2b` (isolated `<iframe sandbox="">` Console card + SHA-bound 1-tap `0`-token `Approve & Execute` + opaque-`itemID` `Open Thread` engaging `ProfileQuarantinedReader` on read; only trusted local briefs pre-load body text).
2. **Primary Desktop Surface & Remote Access:** **Locked.** `proactive.console_primary_surface: true` (Console-primary + Calm Front Desk + `when_away`/headless mobile push via signed chat bridge). Standalone remote-proxy PWA is **deferred to a follow-up RFC**.
3. **Daily Prep Budget & Local `pulse` Scope:** **Locked (Narrowed in Rev 13).** `proactive.max_daily_prep_spawns: 12`/day (sub-cap of `quota.max_daily_spawns`), covering both high-score channel deltas (`inbox-triage`) and trusted local `pulse` triggers: **`D7: waiting_sla_breach`**, **`D9: workspace_review_pulse`**, and **self-organized `D1: pre_meeting_prep`** (`organizer.self == true`) only. Externally organized calendar invites are marked `Tainted: true` and routed through `PR-2b`.
4. **Stage C Editorial Gate & Pillar 6 Sequencing:** **Locked.** Stage C ships **off by default** (`proactive.editorial_gate_enabled: false`, deterministic fallback as default, hooks ON with `internal_gates/<id>` as primary control). Execute **Phase 0a → 0b → 0c → Phase 2A + 2B** first for immediate daily value, then **2C → 2D** (landing `AF_UNIX` sidecar hardening alongside the new Console feed; interactive proxy fixes may land earlier) **→ 2E**.

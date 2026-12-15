# RFC-0037: Live Top-of-Mind Radar, Extensible Multi-Channel Signal Bus & Prep-First Proactive Work-Ahead

- **Status:** Draft — Rev 5 (Phase 1 Exhaustively Audited Against Live Codebase & Executable Probes; Ready for Review & Approval)
- **Created:** 2026-12-15
- **Updated:** 2026-12-15 (Rev 5 — Closed all 4 Round-3 blockers plus 3 adjacent escape surfaces verified against live `hq` binary & Go source: (1) decoupled trusted daemon Console HTTP `POST /api/outbox/act` (`DecisionSourceDaemonHTTP` → `approvals.ApproveFromTrustedDaemon`) from untrusted CLI `hq outbox act` (`DecisionSourceCLI` → `approvals.ApproveFromCLI` requiring `--cap`, rejecting `ActionNotUseful`/`ActionOpenReadyThread`/`ActionUndoResolve` from CLI and from stored `Decisions[]`), blocked `hq outbox act` in `PreToolUse` + `cmd/hq/proactive_cli.go` for `[Auto]`/subagent/tainted/`TaintedOrigin`, and extended `policy.go:177` `rsi_apply` to block loopback `/api/(?:approve|reject|outbox/act|approvals/restage)`; (2) defined explicit `TaintedOriginFloorRuleIDs` covering all 9 built-in default rules (`forge_git`, `pr_merge`, plus all 7 `CoreNonDisableablePackRules`) evaluating built-in regexes even under `mode: never` or narrowed `commands:`, forced `*parentConv = callerConv` + rejected spoofed `--parent` in `tasks_cli.go:440,580` & `PreToolUse`, blocked `run_workflow`, `manage_subagents`, `hq ideas promote --spawn`, and `reAutoLedgerShell` (`tasks.json` self-clear) for `isTaintedOrigin`, and replaced non-existent `approvals.Load` with `approvals.LoadPending`; (3) separated stable `github` `thread_key` (`org/repo/pull/N`) from state/revision-qualified `item_id` (`@ci:<state>:rd:<decision>:at:<updatedAt>` on `poll_authored_prs` & `@rev:<updatedAt>` on reviews/issues) so `watcher.go:756` `AckedItemIDs` never drops CI/review updates, replaced illegal `#root:` with `@root:` on trimmed `thread_key`, and added `bounded_id:128` satisfying BOTH `watcher.reValidItemKey` and `connector.reStrictScalarVal`; (4) added `QuerySpec.ItemsPointer` (`items`/`events` fallback) + wire-compatible `schedule_slots` `ItemProjectFields` (`summary`/`title`/`start`/`end`/`startAt`/`endAt` + nested `start.dateTime`/`start.date` normalization & attendee `comment`/event `description` stripping) + `evalBuiltinGCalendar` raw `schedule_slots`/`events` mock projection)
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 32 — Forensic Audit: Why `agy-hq` Feels Reactive During the Day](../research/32_live_top_of_mind_radar_and_proactive_work_ahead_audit.md)
- **Builds On:** [RFC-0014](0014-proactive-engine-and-living-context.md), [RFC-0016](0016-sidebar-conversation-archive-sync.md), [RFC-0017a](0017a-connector-protocol-and-watcher-engine.md), [RFC-0017b](0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](0017d-enterprise-extensibility-and-portability.md), [RFC-0021](0021-customizable-approval-policy-and-ux.md), [RFC-0023](0023-front-desk-channel-bridge.md), [RFC-0024](0024-memory-v2-prediction-and-eval.md), [RFC-0026](0026-declarative-scoped-delegates.md), [RFC-0027](0027-muse-proactive-actions.md), [RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md), [RFC-0031](0031-live-monitors-and-verify-before-interrupt.md), [RFC-0033](0033-nightly-consolidation-hardening.md), [RFC-0035](0035-generic-telemetry-and-hot-path-optimization.md), [RFC-0036](0036-watcher-daemon-prestaging.md)

---

## 1. One-Page Summary

Today, `agy-hq` has strong Ring-0 primitives (0-token daemon, cryptographic SHA-256 approvals, monotonic provenance tainting, daemon pre-staging, 4-layer memory, 1-tap `outbox` decision execution, and pluggable extension packs), yet daily operation still feels **reactive**:

1. **Intraday awareness freezes between 3 AM and 7:30 AM:** transcripts are digested once nightly, `hq pulse` watches only manually registered goals/monitors/workspaces (and has zero production writer populating `memory/pulse/calendar_cache.json`), and non-email channels (code reviews, issue trackers, docs, active chat rooms) are either absent on home machines or polled only once a day during Morning Brief.
2. **Notifications stop at alerting instead of preparing:** when `watcher` (`inbox-triage`) or `hq pulse` fires, `agy-hq` drops a passive alert card into `[HQ] Front Desk` and waits for the user to ask it to investigate or prepare — rather than joining live intraday focus, completing reversible read-only prep first, and surfacing a ready-to-approve briefing.
3. **Polling, surfacing, and sandbox friction erode trust:** connectors lack `rate_limited` (`429`) cooldowns, chat relies on brittle static `watch_spaces` with fail-fast abort, pagination stops silently at `max_pages`, fixed 24/7 tickers ignore human idle/OOO state, `DispatchOutboxToFrontDesk` fails to push to mobile when desktop LS closes while `front_desk.json` remains leased (and bypasses corroboration/Console/status commits when vacant), routine alerts clutter Front Desk scrollback, and `agy-hq-console` (`launch.sh` → Go `hq sidecar console` / `main.mjs`) breaks under Linux sidecar sandboxing due to `127.0.0.1:4242` TCP, `httputil.ReverseProxy` `X-Forwarded-For` (`VC-10` HTTP 403), pre-dispatch Vault/appDataDir I/O in `cmd/hq/main.go`, outside-root binary symlinks/probes, refused `preload.js` reads, and `systemctl`/`launchctl` spawning.

**RFC-0037** transforms `agy-hq` into a **self-contained, home-and-enterprise proactive brain** — **without creating a split-brain second outbox**, **without host IDE modifications**, **without external Go dependencies**, and **without relaxing any Ring-0 security boundary**:

| Pillar | Gap Today | RFC-0037 Hardened Design | LLM Tokens |
|---|---|---|---|
| **1. Live Top-of-Mind Radar, Calendar Cache & Presence (`internal/radar/`)** | Context updates once at 3 AM; `calendar_cache.json` has zero production writers; tickers fire 24/7 even when idle or OOO. | Maintain `<vault>/memory/radar/{top_of_mind,presence}.json` (`RankRadar = 33`): `O(1)` (`<= 2 ms`) incremental touch in `Stop` (using already-parsed `tm` + `redact.ScrubForUntrustedOutput`, zero multi-transcript scan) + `15m` daemon cross-source refresh (workspaces, active goals, owner-authored `outbound_signals`). Keep `freebusy` (`templates/connectors/gcalendar/connector.json:24-30`) as the SOLE low-sensitivity pre-staged query, and add untainted `sensitivity: "high"`, `prestage: false` `queries.schedule_slots` (`ItemsPointer` `items`/`events` fallback + wire-compatible `ItemProjectFields` retaining `title`/`summary`/`start`/`end`/`startAt`/`endAt` while stripping `description` & attendee `comment`) powering `radar.RefreshCalendarCache` (`30m` TTL + `DesktopPollNeeded` piggyback) into metadata-only `memory/pulse/calendar_cache.json` (`RankPulse = 32`). Inject `<= 550 B` trusted focus slice + prepared count (zero tainted titles) into `SessionStart` Zone 2 above Facts. Add `4h` idle sleep, Calendar OOO suppression, quiet-streak backoff (`15m → 45m`), and `±25%` jitter. | `0` |
| **2. Extensible Multi-Channel Bus & Poll Resilience (`internal/connector/`, `internal/watcher/`)** | Built-ins hardcode only Gmail/Calendar/static Chat (`ListConnectors`); no `429` cooldowns; silent `max_pages` truncation; `jsonmap` lacks multi-view, `trim_prefix`, `bounded_id:128`, nested `comments[]`, keyed verb routing across `ApplyOfferPayload`, and `AuthenticatedParticipants`; no home PR/issue connector. | Add additive `hq-connector/v1` capabilities: `channel_kind` (`email` \| `chat` \| `code_review` \| `issue_tracker` \| `docs` \| `calendar`), dynamic `templates.FS` discovery in `ListConnectors`, isolated multi-view `poll.views`, `outbound_signals`, 4-tier `room_priority` (`list_rooms` + `last_active_at` delta cache), `jsonmap` `trim_prefix`/`trim_suffix`/`bounded_id:128`/`template`/`meta_pointers` + declarative `ChildItems` nested `comments[]` expansion (dynamic `@root:<updatedAt>` or sanitized comment head `ItemID` satisfying both `watcher.reValidItemKey` & `connector.reStrictScalarVal`), shared `resolveCLIVerbAndParams` (`verb_routes` + validated `param_prefixes`) called by **both** `evalJSONMapConnector` and `ApplyOfferPayload`, and `evalJSONMapConnector` `AuthenticatedParticipants` population. Add `rate_limited` escalating `CooldownUntil`, per-room/per-view isolation, degraded cursor preservation, explicit `Truncated`/`HasMore` notices, `watcher.exclude_patterns`, `poll_audit.jsonl`, and a pure-declarative `templates/connectors/github/` starter (distinct stable `thread_key` vs state/revision-qualified poll `item_id` so `AckedItemIDs` never drops CI/review changes + `gh api graphql` CI polling + `gh pr/issue view|comment`). | `0` |
| **3. Unified Prep-First Pipeline on `internal/outbox/` (`internal/proactive/`, `internal/outbox/`, `internal/pulse/`, `cmd/hq/proactive_cli.go`)** | `inbox-triage` & `pulse` drop bare alerts; `proactive_cli.go` trusts explicit `--thread`/`--proposal-ids` under taint and exposes zero-cap `hq outbox act`; raw `--title`/`--decisions-json` fail `strictArgv`; separate store would split-brain Console, Mobile, and RSI. | **Zero parallel store** (no `RankWorkAhead`). Unify `watcher` + `pulse` into one funnel: **Stage A** (`0`-token cross-source scorer in `internal/proactive/score.go`) → **Stage B** (upgraded quarantined `inbox-triage` + trusted `work-ahead-prep` submitting self-contained `strictArgv`-immune `hq outbox add --prep-b64=<b64>` carrying `title`/`summary`/`decisions`/`proposalIds` + Ring-0 tainted `(Connector, Account, ThreadKey)` and `approvals.LoadPending` `ProposalIDs` ownership verification in `cmd/hq/proactive_cli.go` + provenance-partitioned `--update-existing` + off-row sanitized `memory/outbox/briefs/<id>.html`) → **Stage C** (hidden zero-tool `quick`-tier LS Editorial Gate with full `customizationDiscoveryConfig` + `effectiveGrants.deny` + `internal_gates/<id>` short-circuit across **all 3 hooks**: `SessionStart`, `PreToolUse` fail-closed deny-all, `Stop`, ONLY on non-critical `TierInterrupt` promotion, with fail-closed fallback & honest headless behavior). Decouple `pulse.ExecuteDecisionWithContext` (`DecisionSourceDaemonHTTP` vs fail-closed `DecisionSourceCLI` → `approvals.ApproveFromCLI` + Console-only `ActionNotUseful`/`ActionOpenReadyThread`/`ActionUndoResolve`), block `hq outbox act` in `PreToolUse` + `proactive_cli.go`, and extend `policy.go:177` `rsi_apply` to `/api/(?:approve\|reject\|outbox/act\|approvals/restage)`. | `0` when quiet; `~115–220k` Flash tokens/active workday |
| **4. Split Rule Authority (`rules/{explicit,learned}.md`)** | Background consolidation writes playbooks in the same trust tier as human rules; non-`sleep-consolidate` `[Auto]` workers bypass `isAllowedSleepConsolidateHQArgv` at `pre_tool.go:575-583`; `hq outbox act` lacks caller gating; mutating `USER.md` busts Zone-1 prompt caches. | Lock `<vault>/memory/rules/` across **all 3 layers**: (a) filesystem/shell (`pre_tool.go` `protectedStores` + `noprompt.go` `reAutoLedgerShell` + `isProtectedPolicyFilePath`/`isProtectedPolicyShellMutation` + `dream_guard.go`), (b) `PreToolUse` `handlePreToolRunCommand` (blocking `hq rules set-learned` unless `IsSleepConsolidateAutoAttempt`, blocking `hq rules add\|remove` and `hq outbox act` for `[Auto]`/subagent/tainted/`TaintedOrigin`), and (c) Ring-0 `cmd/hq` (`runRulesCLI` + `proactive_cli.go` `outbox act` + `pulse.ExecuteDecisionWithContext` requiring `DecisionSourceDaemonHTTP` with live human `UserNote` for `ActionNotUseful`). Keep `explicit.md` (`<= 4 KB`) human/Front-Desk-only and `learned.md` (`<= 2.5 KB`, tighten-only) `sleep-consolidate`-only, out of Zone-1 coding prompts. | `0` |
| **5. Single-Gravity Surfacing, Unified Headless Dispatch & `PR-2b` Containment (`internal/webui/`, `internal/outbox/`, `internal/kernel/`, `internal/channels/`)** | Alerts spam Front Desk scrollback; leased desktop-closed `front_desk.json` drops mobile push while vacant desk bypasses Stage C/Console/status; naive `Open Ready Thread` allows policy/ledger self-tamper, `--parent` / `run_workflow` / `ideas promote --spawn` / `outbox act` escapes, or `mode: never` bypass on `forge_git`/`pr_merge`. | **Desktop primary = top-of-Console "Prepared for You" feed** (`3` rows default, up to `10`, backed directly by `outbox.OutboxItem` + `POST /api/outbox/act` `DecisionSourceDaemonHTTP` 0-token Ring-0 approve, in-place `Updates (N)`, 5s Undo, typed `0`-token `WakePredicate` snooze, inline `Not Useful → why?`). Unify vacant + leased paths inside `outbox.DispatchPendingInterrupts` (committing `StatusDelivered` once surfaced/routed so Stage C never re-runs, decoupling `when_away` mobile push from LS reachability) + dedicated `outbox.DispatchDeferredFrontDesk` catch-up pass when desktop LS returns. Tainted briefs **never** auto-spawn sidebar threads; explicit `Open Ready Thread` sets `ActiveTask.TaintedOrigin = true` blocking `config.yaml`/`triggers.yaml`/`tasks.json` self-tamper (`reAutoLedgerShell`), blocking `hq spawn`/`adopt`/`claim-desk`/`release-desk`/`ideas promote --spawn`/`outbox act`/`subagent --parent=<other>`/`agentapi`/`run_workflow`/`manage_subagents`/`schedule`/`swarm`, and enforcing explicit `TaintedOriginFloorRuleIDs` (all 9 built-in default rules including `forge_git` & `pr_merge`, evaluating built-in regexes even under `mode: never` or narrowed `commands:`) (`PR-2b`). | `0` on UI/approve |
| **6. Closed-Loop Grading, Orphan GC & Zero-Exception `AF_UNIX` Sidecar Sandbox (`internal/rsi/`, `internal/kernel/`, `internal/extension/`, `internal/plugin/`, `internal/hostpaths/`, `cmd/hq/`)** | RSI sees coarse counts only; orphan `[Auto]` cascades linger; Console sidecar breaks under Linux sandbox via TCP `:4242`, `ReverseProxy` `X-Forwarded-For` (`VC-10` 403), pre-dispatch `cmd/hq/main.go` Vault reads, symlinked/unbundled `bin/hq`, refused `preload.js` probes, and `systemctl`. | Single batched nightly zero-tool Outcome Grader (`<= 10` closed briefs, `failure_stage` attribution) + proposal/offer outcome verification feeding `hq rsi eval`; reverse LS orphan `[Auto]` GC + `80%`-lease soft wrap-up; dual-listener `hq daemon` (`127.0.0.1:4242` TCP + `AF_UNIX` `c.sock` `0600` in `PLUGIN_DATA` / `ANTIGRAVITY_EXECUTABLE_DATA_DIR` with `<= 100`-byte `sun_path` guard), `rp.Rewrite` stripping `X-Forwarded-For` (`VC-10` compliant) across Go + Node, pre-Vault `cmd/hq/main.go:29` `sidecar` fast-path + `--supervise=false` in `extensions_cli.go`, regular-file `bin/hq` bundled in **both** plugin & standalone modes, sandbox-contained `launch.sh`, embedded `preload.js`, and `"sandbox": {}`. | `~4k` Flash tokens/night |

---

## 2. Goals, Non-Goals & Non-Negotiable Invariants

### Goals
1. **Home-First Parity, Enterprise-Extensible Core:** Deliver live intraday Top-of-Mind awareness, live metadata-only calendar caching, continuous multi-channel delta polling (Gmail/IMAP, Calendar, GitHub PRs/Issues with GraphQL CI status & nested comments, local Git repos, Antigravity transcripts), and Prep-First briefings out of the box on personal workstations while letting enterprise extension packs ([RFC-0017d](0017d-enterprise-extensibility-and-portability.md)) plug in proprietary chat, code-review, issue-tracker, and doc channels via the exact same declarative Ring-0 protocol.
2. **Single-Source Unification (No Split-Brain):** Extend `internal/outbox/` + `internal/pulse/act.go` + `internal/channels/` rather than introducing a competing work-ahead store, so Console AuxPane, CLI (`hq outbox act`), Mobile Channel Bridges, `Verify-Before-Interrupt` corroboration, and RSI v2 all share one ground-truth lifecycle.
3. **True "Prep-First" Proactivity Without Alert Fatigue:** Replace passive notifications with verified, cross-source `PreparedBrief` cards that complete reversible legwork before surfacing, routed through a single-gravity Console-first UX with unified headless mobile push.
4. **Preserve Every Ring-0 Security & Portability Guarantee:** Keep deterministic Go SHA-256 approval execution (`0` LLM tokens on approve), monotonic taint propagation, `NI-5` no-bypass containment, `go.mod` pure Go stdlib ([ADR-0002](../decisions/0002-go-microkernel-binary.md)), zero host IDE modifications ([ADR-0001](../decisions/0001-option-1.5-hybrid-on-antigravity.md)), and Vault sovereignty ([ADR-0003](../decisions/0003-two-layer-oss-and-private-vault.md)).

### Non-Goals
- No host IDE frontend patches or private host-only sidebar APIs.
- No replacement of Ring-0 `hq approve` / `pulse.ExecuteDecision` with LLM-executed Turn-2 shell commands.
- No continuous 24/7 always-on multi-agent coordinator swarm burning tokens when signals are unchanged or the user is idle/OOO.
- No autonomous external writes, sends, PR merges, or ticket mutations without explicit human approval (`RFC-0003` / `RFC-0021`).
- No third-party Go dependencies in `go.mod`.

### Non-Negotiable Invariants
- **`PR-1` (Trusted-Only Top-of-Mind Ingress, High-Sensitivity Calendar Isolation & Zone-2 Hygiene):**
  - `top_of_mind.json` MUST be derived exclusively from owner-authored/local-trusted signals (untainted interactive sessions scrubbed via `redact.ScrubForUntrustedOutput`, owned workspaces, `goals.json`, and owner-authored `outbound_signals`). Raw untrusted inbound prose and tainted brief titles MUST NEVER enter `top_of_mind.json` or `SessionStart` Zone 1/2.
  - **`freebusy` (`templates/connectors/gcalendar/connector.json:24-30`) remains the SOLE low-sensitivity pre-staged calendar query** (strictly `start`/`end` busy intervals only — zero meeting titles, zero attendees, zero locations ever exposed to `ProfileQuarantinedReader`, preserving `internal/connector/builtin_drivers.go:1623` and `internal/watcher/stage.go:1032,1182`).
  - `queries.schedule_slots` MUST declare `sensitivity: "high"` and `prestage: false` so `connector.QueryContext` (`builtin_drivers.go:1790`) hard-blocks quarantined readers and `watcher.ShouldPrestageQuery` never passes event arrays to freebusy-only `StageLowSensitivityQuery`. Only untainted `hq daemon` and `desktop_piggyback.go` may invoke `schedule_slots`, extracting items via `ItemsPointer` (defaulting to `items` then `events`), strictly projecting safe wire fields via `ItemProjectFields` (stripping event `description`/`body`/`notes`/`attachments`/`conferenceData` and attendee `comment` text), and normalizing flat or nested `start`/`end` fields + scrubbing `title <= 120` runes / `location <= 80` runes via `outbox.SanitizeAntiCue` into `memory/pulse/calendar_cache.json`.
- **`PR-2` (Monotonic Provenance Containment, `strictArgv`-Safe `--prep-b64` & Verified Provenance Binding):**
  - Any prep worker touching an untrusted inbound channel item MUST run under `authz.ProfileQuarantinedReader` (`NI-5` no-bypass, monotonic taint fsynced first, zero network, zero `write_file`). It consumes daemon-staged Context Bundles from `<vault>/private/watch_stage/bundles/` and submits ALL free-text and structured brief fields (`title`, `summary`, `decisions`, `proposalIds`, `prepCompleted`, `prepSummary`, `inShort`, `whyNow`, `deadlineAt`, `evidence`, `bodyMarkdown`, `updateSummary`) via already-allowlisted `hq outbox add --prep-b64=<base64>` (decoded `<= 16 KiB`, strictly `[A-Za-z0-9+/=]` so `quarantine.go:185-267` `strictArgv` never trips on apostrophes, `$`, newlines, or JSON braces — keeping `strictArgv` 100% unrelaxed!) + `hq offer stage` (`participant_lock` + live `InspectThread` at approve time).
  - **Ring-0 Provenance Verification in `cmd/hq/proactive_cli.go`:** Whenever `isTainted == true`, `cmd/hq/proactive_cli.go` MUST NOT trust arbitrary caller-supplied `--connector`, `--account`, `--thread`, or `--proposal-ids`: it resolves defaults from `taintRec`/leased batch and **unconditionally validates** `(Connector, Account, ThreadKey)` via shared `offer.VerifyTaintedThreadScope` (mirroring `internal/offer/offer.go:92-131` `verifyTaintedOfferScope`), failing closed (`OUTBOX_PROVENANCE_SCOPE_VIOLATION`) on any mismatch! Every attached `ProposalID` (in `ProposalIDs` or `Decisions`) is likewise verified via new helper `approvals.LoadPending(vaultDir, pid)` (`internal/approvals/approvals.go`, validating `ValidateProposalID` + `VerifyProposalHash` on `<vault>/memory/pending/<pid>.json`, falling back cleanly to `approvals.List(vaultDir)` lookup) asserting `prop.ConversationID == taintRec.ConvID` AND matching `(TargetConnector, TargetAccount, TargetThreadKey)` — failing closed (`PROPOSAL_PROVENANCE_MISMATCH`) on any unrelated proposal.
  - **Provenance-Partitioned `--update-existing`:** Inside `outbox.Add` (`WithOutboxLock`, before `EvaluateDelivery`), a tainted caller (`Tainted == true`) may ONLY update an existing open `prev` where `prev.Tainted == true` AND exact verified `(Connector, Account, ThreadKey)` (plus `EntityKey` when set) match — targeting any untainted (`prev.Tainted == false`) item or mismatched provenance fails closed (`PROVENANCE_MISMATCH`). Untainted `ProfileUnattendedAuto` is restricted strictly to purely local/trusted triggers.
- **`PR-2b` (Zero Cross-Session Taint Laundering, Zero Self-Tamper & Zero Scope-Escape):**
  1. `Tainted == true` briefs MUST NEVER auto-materialize interactive `[Ready]` sidebar conversations.
  2. Expanded brief HTML (`memory/outbox/briefs/<id>.html`) is compiled exclusively by Ring-0 Go through a strict tag/attribute/`https://`-only allowlist and rendered script-free (`CSP: script-src 'none'`, sandboxed viewer).
  3. Explicit human click on **`Open Ready Thread`** for a `Tainted == true` brief MUST NOT inject raw untrusted body prose or auto-execute Turn-1 tools: it seeds ONLY an anti-cue-scrubbed (`outbox.SanitizeAntiCue`), cryptographically nonce-fenced brief summary (`<= 1,200` runes) + opaque `outbox_id`/`proposal_id`, opens with the user's explicit steer/intent, and sets **`ActiveTask.TaintedOrigin = true`** (`internal/kernel/kernel.go:99-125`).
  4. **Complete `isTaintedOrigin` Containment Matrix (`internal/hooks/pre_tool.go` + `internal/approvals/policy.go` + `cmd/hq`):** Define `ctx.isTaintedOrigin()` = `kernel.IsTaintedOriginTask(vaultDir, convID) || hasTaintedOriginAncestor(vaultDir, convID)` (kept separate from `isUnattendedOrDescendant`/`hasAutoOrTaintedAncestor` so human-opened threads still allow local worktree edits, builds/tests, and interactive `ask_question`, while failing closed on unknown parent or ancestry depth > 16):
     - **Policy, Rules & Ledger Self-Tamper Block:** Wire `isTaintedOrigin` into `handlePreToolProtectedWrites` (`pre_tool.go:790-794` `isProtectedPolicyFilePath`), `handlePreToolRunCommand` (`pre_tool.go:678` `isProtectedPolicyShellMutation`), AND **`pre_tool.go:644` (`reAutoLedgerShell`)** — denying `write_file`/`edit_file`/shell edits to `config.yaml`, `triggers.yaml`, `hq-extension.json`, `memory/rules/*`, `memory/tasks.json`, `memory/nested_conversations.json`, and `memory/pending/*` so a tainted-origin thread can NEVER weaken approval modes to `mode: never` or erase its own `taintedOrigin: true` flag via shell!
     - **Scope-Escape & Parent-Spoofing Block:** Wire `isTaintedOrigin` into `handlePreToolRunCommand` (`pre_tool.go:612-647`) to DENY `hq spawn`, `hq adopt`, `hq claim-desk`, `hq release-desk`, `hq rules *`, `hq outbox act`, `hq ideas promote --spawn`, `hq subagent` with spoofed `--parent` (`!= payload.ConversationID`), `ANTIGRAVITY_CONVERSATION_ID` env mutation (`reConvIDEnvMutation`), and raw `agentapi new-conversation` / `agentapi send-message` (`pre_tool.go:487`); AND deny **`run_workflow`** (`pre_tool.go:482-484`), **`manage_subagents`** (`pre_tool.go:492-519`), **`schedule`** (`pre_tool.go:521`), and **`swarm`** (`pre_tool.go:548`) — plus Ring-0 defense-in-depth `kernel.IsTaintedOriginOrDescendant` checks inside `cmd/hq/tasks_cli.go` (`spawn`/`adopt`/`claim-desk`/`release-desk`, AND forcing `*parentConv = callerConv` + rejecting spoofed `--parent` in `runSubagentCLI` at `tasks_cli.go:580-582` and `runSpawnCLI` at `tasks_cli.go:440-446`) and `cmd/hq/proactive_cli.go` (`outbox act` and `ideas promote --spawn`). (Native `invoke_subagent` at `pre_tool.go:477` and `hq subagent` without spoofed `--parent` remain usable for local work and transitively inherit `TaintedOrigin` via unspoofable `ParentConversationID` / `hasTaintedOriginAncestor`.)
     - **Explicit Non-Disableable Outbound Approval Floor (`TaintedOriginFloorRuleIDs`):** Because `CoreNonDisableablePackRules` (`internal/approvals/policy.go:59-67`) intentionally omits `forge_git` and `pr_merge`, define an explicit **`TaintedOriginFloorRuleIDs`** set covering **all 9 built-in default rules** (`forge_git`, `pr_merge`, plus all 7 `CoreNonDisableablePackRules`: `messaging`, `release_publish`, `rsi_apply`, `voice_call`, `workspace_remove`, `workspace_own`, `workspace_auto_guard`). Inside `handlePreToolRunCommand` (`pre_tool.go:702-732`), `isTaintedOrigin` forces `isRestricted = true`, `isUntaintedInteractiveSubagent = false`, and `taintedOriginFloor = true` into `approvals.EvaluateCommandForSession` (`policy.go:1917-1999`), which evaluates **both** `pol.Rules` (promoting any `TaintedOriginFloorRuleIDs` entry from `ModeNever`/`ModeAutoOnly`/`ModeThirdPartyOnly` to `ModeAlways`, never skipping at `policy.go:1925`) **and** built-in `DefaultRules()` command regexes for `TaintedOriginFloorRuleIDs` (closing even pre-existing `config.yaml` `mode: never` or narrowed `commands:` overrides!) — enforcing cryptographic `hq propose` + `ask_question` (human-presence verified `hq approve`) across all external mutations including `owned_repos` with zero `InteractiveGateNativeForceAsk` downgrade.
- **`PR-3` (Ring-0 Approval Determinism, Decoupled `ExecuteDecision` Trust Boundary & Single-Source Preview Sync):**
  - **Decouple Daemon Console HTTP from CLI `hq outbox act` (`internal/pulse/act.go`, `internal/webui/living_spaces_http.go:159`, `cmd/hq/proactive_cli.go:198-219`, `internal/hooks/pre_tool.go`, `internal/approvals/policy.go:177`):** Live binary probes confirmed that existing `cmd/hq/proactive_cli.go:198-219` calls `pulse.ExecuteDecision` with zero caller check and zero `--cap`, and `internal/pulse/act.go:50-73` invokes raw `approvals.ApproveProposal` directly (bypassing `approvals.ApproveFromCLI` at `presence.go:504-561`!). RFC-0037 closes this across **all 3 layers**:
    1. **Typed Caller Context (`internal/pulse/act.go`):** Introduce `pulse.DecisionCallerContext { Source: DecisionSourceDaemonHTTP | DecisionSourceCLI, CapToken, CallerConvID, UserNote, SteerPrompt, WakePredicate }` and `pulse.ExecuteDecisionWithContext(...)` (keeping 4-arg `ExecuteDecision` as a **fail-closed `DecisionSourceCLI` wrapper**). `POST /api/outbox/act` (`living_spaces_http.go:159`, protected by CSRF + loopback + `VC-10`) passes `DecisionSourceDaemonHTTP` → `ActionApproveProposal` calls `approvals.ApproveFromTrustedDaemon(vaultDir, opt.ProposalID, sha)` (`0` LLM tokens, SHA-256 + `PayloadSHA256` + stale-head check, identical to `POST /api/approve` at `webui.go:476`). Any non-daemon `DecisionSourceCLI` call on `ActionApproveProposal` ALWAYS routes through **`approvals.ApproveFromCLI(vaultDir, opt.ProposalID, sha, caller.CapToken)`** (NEVER raw `approvals.ApproveProposal`), failing closed without a minted `--cap`; and `ActionNotUseful`, `ActionOpenReadyThread`, and `ActionUndoResolve` require **`DecisionSourceDaemonHTTP`** (`OUTBOX_ACT_CONSOLE_ONLY` on CLI; never accepted from worker-authored `OutboxItem.Decisions[]`).
    2. **`PreToolUse` + Ring-0 Loopback API Guard:** Block `hq outbox act` in `handlePreToolRunCommand` (`pre_tool.go:611-647`, both `isStrictHQ` and fallback regex `reHQOutboxActCmd`) for `isUnattended || ctx.isSubagent() || isTaintedForTamper || isTaintedOrigin`; AND extend `internal/approvals/policy.go:177` (`rsi_apply`, non-disableable `Ring0ProposeOnlyRuleIDs`) from `/api/(?:approve|reject)\b` to **`/api/(?:approve|reject|outbox/act|approvals/restage)\b`** so no LLM session can `curl` local Console decision endpoints over loopback.
    3. **Ring-0 CLI Authority Gate (`cmd/hq/proactive_cli.go:198-219`):** Enforce `denyIfCallerTainted(vaultDir, "outbox act")` and reject `kernel.IsAutoAttempt`, `kernel.IsSubagentConversation`, and `kernel.IsTaintedOriginOrDescendant` before invoking `ExecuteDecisionWithContext(..., DecisionCallerContext{Source: DecisionSourceCLI, CapToken: *capFlag, CallerConvID: callerConv}, now)`.
  - Whenever a brief attaches a `ProposalID`, Ring-0 Go deterministically overwrites the card's `ProposalSHA` and preview text from the staged proposal (`approvals.LoadPending`) + payload file and enforces `outbox.ValidateDecisionOptions` + tainted proposal-ownership verification.
- **`PR-4` (Immutable Human Rules vs. Tighten-Only Learned Notes — 3-Layer Enforcement):**
  1. **Filesystem/Shell Layer:** Register `<vault>/memory/rules` (alongside `memory/radar` and `memory/pulse/calendar_cache.json`) in `pre_tool.go:748-784` `protectedStores` (blocking `write_file`/`edit_file` across ALL profiles), `noprompt.go:19` `reAutoLedgerShell` (enforced on `isUnattended || isTaintedForTamper || isTaintedOrigin`), `isProtectedPolicyFilePath` (`noprompt.go:195-207`), `isProtectedPolicyShellMutation` (`noprompt.go:209-218`), and `dream_guard.go`.
  2. **`PreToolUse` Command Gate (`handlePreToolRunCommand` at `pre_tool.go:611-647`):** Because non-`sleep-consolidate` `ProfileUnattendedAuto` workers (`work-ahead-prep`) bypass `isAllowedSleepConsolidateHQArgv` and fall through to `pre_tool.go:575-583`, add explicit `hq rules` AND `hq outbox act` gating in BOTH `isStrictHQ` AND fallback regexes (`reHQRulesCmd`, `reHQOutboxActCmd`):
     - `hq rules set-learned`: **DENY** for EVERY session unless `kernel.IsSleepConsolidateAutoAttempt(vaultDir, payload.ConversationID)` is true (blocking `work-ahead-prep`, other `[Auto]` workers, `quarantined_reader`, subagents, `TaintedOrigin`, and ad-hoc shells); add `rules set-learned` to `isAllowedSleepConsolidateHQArgv` (`noprompt.go:72-143`) so `sleep-consolidate` itself passes.
     - `hq rules add` / `hq rules remove` AND `hq outbox act`: **DENY** for ALL `isUnattended`, `ctx.isSubagent()`, `isTaintedForTamper`, and `isTaintedOrigin` sessions (permitting ONLY untainted interactive human / Front Desk sessions).
  3. **Ring-0 CLI & Decision Gate (`cmd/hq/radar_cli.go` `runRulesCLI` + `internal/pulse/act.go`):** Independently enforce caller authority in Go: `hq rules set-learned --body-b64=<b64>` rejects tainted callers (`denyIfCallerTainted`) and **requires** `kernel.IsSleepConsolidateAutoAttempt(vaultDir, callerConv)` (failing closed with `RULES_LEARNED_SLEEP_CONSOLIDATE_ONLY`), validating `<= 2,500 B` and **tighten-only** directives; `hq rules add|remove` rejects `denyIfCallerTainted`, `kernel.IsAutoAttempt`, `kernel.IsSubagentConversation`, and `kernel.IsTaintedOriginOrDescendant` callers; and `ActionNotUseful` is restricted strictly to `DecisionSourceDaemonHTTP` (`POST /api/outbox/act`), writing ONLY the live human-entered popover `UserNote` (never `opt.Reason` or `item.Title`) into `rules/explicit.md <= 4,000 B`.
- **`PR-5` (Zero Silent Truncation & Degraded-Source Safety):** Any connector pagination or prompt slice that stops before exhaustion MUST emit explicit `Truncated`/`HasMore` markers + full-snapshot recovery path/command. Rate-limited, auth-expired, or partially failed scopes MUST carry forward prior cursors/hashes and MUST NEVER trigger false auto-retirements or `WakePredicate` wakes.
- **`PR-6` (Single New Lock Rank, Snapshot-Then-Commit & `H5-F` Compliance):** Only ONE new lock rank is added (`store.RankRadar = 33`, between `RankPulse = 32` and `RankTimers = 35`); `calendar_cache.json` stays under `store.RankPulse = 32` and all brief/outbox state stays under `store.RankOutbox = 60`. Zero locks are held across subprocess, network, or LS RPC I/O. All new code lives in dedicated packages/files clear of `H5-F` monolith ceilings (`kernel.go <= 2015`, `main.go <= 615`, `hooks.go <= 415`, `webui.go <= 1115`, `workspace_lifecycle.go <= 1075`).

---

## 3. Architecture & Detailed Design

### 3.1 End-to-End Unified Architecture

```mermaid
flowchart TD
    subgraph Trusted["Plane 1: Trusted Outbound & Calendar Signals (0 LLM Tokens)"]
        STOP["Interactive Stop Hook (<=2ms O(1))\npresence touch + current-turn topic"]
        WS["Workspace Ledger (Git / pack providers)"]
        GL["goals.json & Approved History"]
        OUT["Connector outbound_signals\n(owner-authored mail/chat/PRs)"]
        CAL["radar.RefreshCalendarCache (30m + piggyback)\nschedule_slots (sensitivity=high, prestage=false)\n-> metadata-only memory/pulse/calendar_cache.json"]
    end

    subgraph Channels["Plane 2: Extensible Multi-Channel Bus (hq-connector/v1)"]
        EM["email (Gmail / IMAP)"]
        CH["chat (4-tier room_priority delta poll)"]
        CR["code_review (GitHub GraphQL CI + ChildItems PRs / pack)"]
        IS["issue_tracker (GitHub Issues / pack)"]
        DC["docs & calendar (Drive / CalDAV / pack)"]
    end

    subgraph Daemon["hq daemon (Unsandboxed · Presence + OOO Gated)"]
        RAD["internal/radar (RankRadar=33)\ntop_of_mind.json · presence.json"]
        WAT["internal/watcher (RankWatcher=30)\n429 Cooldowns · Multi-View · Exclude Filter\nContext Bundle Pre-Staging"]
        PLS["internal/pulse (RankPulse=32)\nD1-D10 Local Look-Ahead + WakePredicate"]
        SCR["Stage A: internal/proactive/score.go\n0-Token Cross-Source Scorer (no lock rank)"]
        STG["private/watch_stage/bundles/\n(0700/0600 gzip+b64)"]
    end

    subgraph Prep["Plane 3: Unified Prep-First Funnel & Editorial Gate"]
        QW["Quarantined Prep Worker (inbox-triage)\nProfileQuarantinedReader · NI-5 · --prep-b64\nproactive_cli.go Ring-0 Scope + Proposal Check"]
        TW["Trusted Prep Worker (work-ahead-prep)\nProfileUnattendedAuto (local/owned only)"]
        EG["Stage C: Hidden Zero-Tool LS Gate\n(ls_gate.go · customizationDiscoveryConfig\n+ internal_gates/<id> on SessionStart/PreToolUse/Stop)"]
        OB["Unified internal/outbox (RankOutbox=60)\nitems.jsonl + briefs/<id>.{md,html}\nProvenance-Partitioned Update + ExecuteDecisionWithContext"]
    end

    subgraph Surfaces["Plane 4: Unified Single-Gravity Surfacing (Zero Host Edits)"]
        CON["HQ Console AuxPane (Primary Desktop)\nAF_UNIX c.sock (rp.Rewrite + pre-Vault fast-path)\nPrepared Feed · 0-Token Approve · Undo · Snooze"]
        BRG["Mobile / Chat Bridge (internal/channels/)\nUnified DispatchPendingInterrupts -> when_away / critical"]
        FD["[HQ] Front Desk\nZone-2 Radar (<=550B) + Critical/Deferred Catch-Up"]
        THR["On-Demand Open Ready Thread\n(PR-2b nonce-fenced + ActiveTask.TaintedOrigin Floor)"]
    end

    Trusted --> RAD
    CAL --> PLS
    CAL --> RAD
    Channels --> WAT
    RAD -->|"Zone 2 <=550B (trusted only)"| FD
    RAD --> SCR
    WAT --> SCR
    PLS --> SCR
    WAT -->|"Pre-stage bundle"| STG
    SCR -->|"Untrusted delta >= MinPrepScore"| QW
    SCR -->|"Trusted local >= MinPrepScore"| TW
    SCR -->|"Low score (< MinPrepScore)"| OB
    STG -.->|"hq watch read (post-taint)"| QW
    QW -->|"hq outbox add --prep-b64 + hq offer stage"| OB
    TW -->|"hq outbox add --prep-b64 + hq propose"| OB
    OB -->|"Unified DispatchPendingInterrupts (vacant & leased)"| EG
    EG -->|"StatusDelivered + ConsoleSurfacedAt"| CON
    EG -->|"StatusDelivered + MobileQueuedAt"| BRG
    EG -->|"critical/schedule (or DispatchDeferredFrontDesk)"| FD
    CON -.->|"Explicit human click"| THR
```

---

### 3.2 Pillar 1 — Live Top-of-Mind Radar, Live Calendar Cache & Presence-Gated Scheduler (`internal/radar/`)

#### 3.2.1 Zero-Latency Incremental `Stop` Touch + `15m` Daemon Refresh (`RankRadar = 33`)

To avoid regressing `Stop` hook latency (which RFC-0035 specifically trimmed by moving heavy transcript scans off `HandleStop` in `internal/hooks/stop.go:477-483`), `top_of_mind.json` uses a **two-speed update model**:

1. **In `HandleStop` (`<= 2 ms`, `O(1)`, untainted interactive turns only):**
   - Touches `<vault>/memory/radar/presence.json` (`LastHumanActivityAt = now`, `LastHumanActivitySrc = "hook"`).
   - Upserts ONLY the **current conversation's** focus entry directly from `tm` (already parsed by `HandleStop` at `stop.go:75` — zero scanning of other transcripts!): tracked task title + `Scope`, modified file package/directory basenames (`tm.TurnFilesModified`), strict-regex entity refs (PR/issue IDs, repo slugs, `[A-Z]{2,10}-\d+`), and `redact.ScrubForUntrustedOutput(vaultDir, ...)`-scrubbed (`internal/redact/redact.go:221`) domain nouns from the first `240` runes of human `userPrompt` (dropping lines with code blocks, JSON/log dumps `> 300` chars, hex hashes, or secret patterns).
2. **In `hq daemon` (`15m` cadence + debounced `90s` wake after `Stop`):**
   - Runs `radar.RefreshTopOfMind(ctx, vaultDir, now)` under **snapshot-then-commit discipline**: reads `tasks.json`, `workspaces.json`, `goals.json`, and cached `outbound_signals` unlocked (each store acquires/releases its own leaf lock), decays stale topic weights (`24h` half-life), caps at `12` topics (`<= 80`-rune labels, max `8` tokens/topic), and commits `<vault>/memory/radar/top_of_mind.json` (`0600`) under `store.RankRadar = 33`.

```go
type FocusTopic struct {
	Key            string   `json:"key"`            // normalized slug, e.g. "watcher-rate-limit"
	Label          string   `json:"label"`          // <= 80 runes scrubbed human/project label
	Source         string   `json:"source"`         // "turn" | "workspace" | "goal" | "outbound_connector"
	Weight         float64  `json:"weight"`         // recency-decayed effort score (0..100)
	Tokens         []string `json:"tokens"`         // max 8 scrubbed lowercase keywords / entity slugs
	LastActiveAt   string   `json:"last_active_at"` // RFC3339
	ConversationID string   `json:"conversation_id,omitempty"`
	WorkspaceName  string   `json:"workspace_name,omitempty"`
	GoalSlug       string   `json:"goal_slug,omitempty"`
}

type TopOfMindSnapshot struct {
	SchemaVersion int          `json:"schema_version"`
	UpdatedAt     string       `json:"updated_at"`
	Topics        []FocusTopic `json:"topics"` // capped at 12, sorted by Weight desc
}
```

**Signal weights (strictly trusted/outbound per `PR-1`):**
- **Interactive Turns (`40–100`):** Excludes `[Auto]`, subagent, and tainted conversations; boosts multi-turn depth + files modified so a 10-turn engineering/planning session outranks a 1-turn question.
- **Active Workspaces (`35–75`):** Dirty branches, `NeedsOwner` changes, and repos touched in `< 48h` from `internal/workspace` ledger.
- **Active Goals & Counterparty SLAs (`30–70`):** Unparked active goals and imminent deadlines from `goals.json`.
- **Owner-Authored Connector Outbound Signals (`25–65`):** Optional `outbound_signals` poll (`30m` cache TTL), verified owner-authored only, scrubbed via `redact.ScrubForUntrustedOutput` and truncated to `<= 80`-rune topic labels (`0` raw inbound prose).

**`SessionStart` Zone 2 Budget & Placement (`internal/hooks/session_start.go`):**
- Keeps Zone 1 (`USER.md` + `MEMORY.md` + Topic Index) byte-stable for prompt caching.
- Places `## Live Top-of-Mind Radar (Last 24h)` (**`<= 550 B`**, top 5 trusted topics + aggregate prepared counter `Prepared Queue: N ready — open HQ Console`, **zero tainted titles per `PR-1`**) in Zone 2 **above `## Active Vault Facts`** (trimming `Recently Reported` cap slightly from `900 B → 650 B` when Radar is present so total stays comfortably inside the `12 KB` ceiling without tail starvation). Omitted for `leanAuto` and all tainted profiles.
- `radar/top_of_mind.json`, `radar/presence.json`, and `pulse/calendar_cache.json` are registered in `internal/ci/slop.go` (`lockRankedVaultJSONFiles`) and `internal/hooks/pre_tool.go` (`protectedStores`).

#### 3.2.2 Production Calendar-Cache Producer (`internal/radar/calendar_sync.go`, `RankPulse = 32`)

Primary-source audit confirmed four interacting codebase facts:
1. `internal/pulse/pulse.go:22-30` (`CalendarSlot`) lacks `EventType`/`AllDay`/`ResponseStatus`, and zero production code writes `<vault>/memory/pulse/calendar_cache.json`.
2. `internal/authz/authz.go:159` allowlists `watch query` for `ProfileQuarantinedReader` and `internal/connector/builtin_drivers.go:1790` permits ANY `sensitivity == "low"` query under taint — so marking full calendar event queries as low-sensitivity would leak private meeting titles, attendees, and locations to prompt-injected quarantined workers (directly violating `builtin_drivers.go:1623` and `PR-1`).
3. `watcher.ShouldPrestageQuery` + `RefreshStagedQueries` (`internal/watcher/stage.go:1032,1182,1322,1342`) automatically run `StageLowSensitivityQuery` → `extractTypedFreebusySlots(data)` (expecting `data["busy"]`) on EVERY `sensitivity == "low" && prestage == true` query.
4. `evalJSONMapConnector` (`builtin_drivers.go:680-689`) returns raw unmapped CLI JSON on `Op == "query"` (wrapping bare arrays under `{"items": arr}`, while leaving object payloads such as `{"events": [...]}` under `"events"` and preserving wire keys like `summary`/`start`/`end`, including nested `start.dateTime`/`start.date`, and `connector_test.go:598`'s `title`/`start`/`end`). Running strict `ProjectFields` (`builtin_drivers.go:1824-1832`) against top-level `data[f]` drops `"items"`/`"events"`, while projecting only normalized `startAt`/`endAt` strips raw wire `summary`/`start`/`end` (leaving `StartAt == ""`, skipped by `pulse.go:258`). Moreover, `evalBuiltinGCalendar` mock mode (`builtin_drivers.go:1617-1644`) ignores `query_name` (always returning `mockObj.Busy`) and unmarshals `mockObj.Events` as `[]NormalizedItem` (`jsonmap.go:43-58`), which discards `eventType`, `responseStatus`, `allDay`, `endAt`, `location`, and `attendees`.

**Clean Zero-Contradiction Design:**
1. **Extend `pulse.CalendarSlot` (`internal/pulse/pulse.go:22-30`):**
   ```go
   type CalendarSlot struct {
   	ID             string   `json:"id"`
   	Title          string   `json:"title"`                    // <= 120 runes SanitizeAntiCue
   	StartAt        string   `json:"startAt"`                  // RFC3339 or YYYY-MM-DD
   	EndAt          string   `json:"endAt,omitempty"`
   	AllDay         bool     `json:"allDay,omitempty"`
   	EventType      string   `json:"eventType,omitempty"`      // "default" | "outOfOffice" | "focusTime" | "workingLocation"
   	ResponseStatus string   `json:"responseStatus,omitempty"` // "accepted" | "tentative" | "needsAction" | "declined"
   	Attendees      []string `json:"attendees,omitempty"`      // capped at 20 emails/names
   	Scope          string   `json:"scope,omitempty"`
   	Location       string   `json:"location,omitempty"`       // <= 80 runes scrubbed
   	UpdatedAt      string   `json:"updatedAt,omitempty"`
   }
   ```
2. **Keep `freebusy` (existing low-sensitivity pre-staging) Strictly Separate from `schedule_slots` (`sensitivity: "high"`, `prestage: false`):**
   - `queries.freebusy` (`templates/connectors/gcalendar/connector.json:24-30`) remains the **SOLE** low-sensitivity pre-staged calendar query (returning strictly `start`/`end` `busy[]` slots for quarantined `hq watch query` and `StageLowSensitivityQuery`).
   - Add `queries.schedule_slots` (`templates/connectors/gcalendar/connector.json` and any `channel_kind: "calendar"` connector) with **`sensitivity: "high"`**, **`prestage: false`**, `verb: "events"`, `allowed_params: ["start", "end"]`, additive optional `items_pointer` (auto-falling back to `data["items"]` then `data["events"]`), and wire-compatible **`item_project_fields: ["id", "title", "summary", "start", "end", "startAt", "endAt", "allDay", "eventType", "responseStatus", "attendees", "location", "updated", "updatedAt"]`**:
     - Because `sensitivity == "high"`, `connector.QueryContext(..., callerTainted: true)` (`builtin_drivers.go:1790`) **hard-blocks** `ProfileQuarantinedReader` from ever reading titles/attendees/locations under taint (`PR-1`), and `watcher.ShouldPrestageQuery` (`stage.go:1032`) skips it cleanly (zero collision with freebusy-only `StageLowSensitivityQuery`).
     - Extend `connector.QuerySpec` with additive `ItemsPointer string` (`json:"items_pointer,omitempty"`) and `ItemProjectFields []string` (`json:"item_project_fields,omitempty"`), and update `connector.QueryContext` (`builtin_drivers.go:1824-1834`): when `len(qSpec.ItemProjectFields) > 0`, resolve the raw list via `qSpec.ItemsPointer` (`EvalJSONPointer`, or auto-fallback `data["items"]` → `data["events"]`), project each item object strictly to `qSpec.ItemProjectFields` (additionally projecting any `attendees` object entries to `email`/`displayName`/`self`/`responseStatus` only, stripping attendee `comment` text alongside event `description`/`body`/`notes`/`attachments`/`conferenceData`), and return canonical `QueryData["items"]` (preserving top-level `ProjectFields` for object queries like `freebusy`).
     - Update `evalBuiltinGCalendar` (`builtin_drivers.go:1616-1657`) mock schema cleanly without breaking existing `[]NormalizedItem` tests: add `ScheduleSlots []map[string]interface{}` (`json:"schedule_slots"`) plus raw `json.RawMessage` fallback decoding `"events"` into `[]map[string]interface{}` whenever `req.Op == "query" && req.Params["query_name"] == "schedule_slots"`, returning `QueryData: {"items": rawSlots}` so `QueryContext`'s `ItemProjectFields` runs identically over mock and live CLI outputs (preserving `eventType`, `responseStatus`, `allDay`, `endAt`, `location`, and `attendees` while stripping `description`/`body`!), whereas `"freebusy"` continues returning strict `start`/`end`-only `mockObj.Busy` (`builtin_drivers.go:1623`).
3. **Untainted Daemon + Desktop-Piggyback Producer (`radar.RefreshCalendarCache`):**
   - Runs strictly from **untainted** `hq daemon` (`callerTainted: false`, `30m` TTL) covering `[now - 1h, now + 72h]`, normalizing all three wire shapes (`connector_test.go:598` `title`/`start`/`end`, standard Google Calendar API `summary`/`start.dateTime`/`start.date`/`end`/`attendees[self=true].responseStatus`/`updated`, and pre-normalized `startAt`/`endAt`/`allDay`/`responseStatus`) into typed `pulse.CalendarSlot` (setting `AllDay = true` for date-only `YYYY-MM-DD` values, scrubbing `Title <= 120` runes & `Location <= 80` runes via `outbox.SanitizeAntiCue`, capping `Attendees <= 20`) and committing `<vault>/memory/pulse/calendar_cache.json` (`0600`) under `store.RankPulse = 32` (zero new lock rank!).
   - Extend `watcher.DesktopPollNeeded` (`internal/watcher/desktop_piggyback.go:83-95`) to ALSO check `radar.IsCalendarCacheStale(vaultDir, 30*time.Minute, now)` for enabled desktop-session connectors declaring `channel_kind: "calendar"` and `queries.schedule_slots` — so `hq watch precheck --desktop-only` refreshes BOTH low-sensitivity `freebusy` (`RefreshStagedQueries`) AND untainted metadata-only `calendar_cache.json` (`radar.RefreshCalendarCache`) without ever staging `schedule_slots` into `private/watch_stage/queries/`.
   - `pulse.go` `D1: pre_meeting_prep` is updated to skip slots with `ResponseStatus == "declined"` or `EventType` in `{"outOfOffice", "workingLocation"}`.

#### 3.2.3 Presence-Gated Idle Sleep, Calendar OOO & Adaptive Backoff (`internal/radar/presence.go`)

Persisted in `<vault>/memory/radar/presence.json` (`RankRadar = 33`):
- **Human Activity Sources:** `HandleStop` interactive turns (`"hook"`), Console HTTP actions (`"console"`), `hq approve` (`"approval"`), inbound channel replies (`"channel_reply"`), and owner-authored `outbound_signals` timestamps (`"outbound_connector"`).
- **Idle Sleep (`proactive.idle_sleep_hours: 4`):** When `now - LastHumanActivityAt >= 4h`, `hq daemon` sleeps routine LLM proactive sweeps (`work-ahead` prep, non-critical `pulse` prep, non-urgent channel triage batches) while continuing `0`-token monitors/delegates marked `ignore_idle: true`.
- **Calendar OOO Suppression:** Reads daemon-populated `memory/pulse/calendar_cache.json` for active slots matching `EventType == "outOfOffice"` (or `AllDay == true` / `>= 3h` `"OOO"` / `"Out of office"` blocks with `ResponseStatus != "declined"`) to set `ActiveOOOUntil`; suppresses weekday morning warmups and routine prep sweeps while OOO.
- **Adaptive Morning Warmup:** On non-OOO weekdays after idle sleep, runs one warmup scan `30m` before the learned median workday start (rolling 10-sample local/active TZ clamped `06:00–11:00`) or first non-declined, non-`AllDay` timed meeting in `calendar_cache.json`, whichever is earlier.
- **Quiet-Streak Widening & Jitter:** After `3` consecutive unchanged poll sweeps (`QuietStreak >= 3`), widens poll cadence (`15m → 30m → 45m`, resetting immediately on human activity or material delta) and applies deterministic-seedable `±25%` jitter.

---

### 3.3 Pillar 2 — Extensible Multi-Channel Signal Bus & Poll Resilience (`internal/connector/`, `internal/watcher/`)

#### 3.3.1 Additive `hq-connector/v1` Capabilities & `jsonmap` Engine Extensions (`internal/connector/`)

All extensions are optional additive fields in `ConnectorManifest` (`ParseManifestStrict` keeps `DisallowUnknownFields()`, `LintManifest` keeps fused-flag / post-`--` positional template security rules intact, and `ConnectorSchemaVersion = 1` stays backward-compatible):

```go
const (
	ChannelKindEmail        = "email"
	ChannelKindChat         = "chat"
	ChannelKindCodeReview   = "code_review"
	ChannelKindIssueTracker = "issue_tracker"
	ChannelKindDocs         = "docs"
	ChannelKindCalendar     = "calendar"
)

// Additive CLITransportSpec fields for heterogeneous entity routing without custom Go drivers:
type VerbRouteSpec struct {
	Op       string `json:"op"`                  // "read_quarantined" | "inspect_thread" | "offer:<action>"
	Contains string `json:"contains,omitempty"`  // e.g. "/pull/" or "/issues/" matched against thread_key
	Prefix   string `json:"prefix,omitempty"`
	Verb     string `json:"verb"`                // target key in CLITransportSpec.Verbs
}

type ParamPrefixSpec struct {
	From   string `json:"from"`   // source param validated via reStrictScalarVal (e.g. "thread_key")
	Prefix string `json:"prefix"` // constant trusted prefix (e.g. "https://github.com/")
}

// Additive JSONMapSpec child-array expansion for single-object PR/issue/ticket responses:
type ChildItemsSpec struct {
	Pointer   string `json:"pointer"`              // e.g. "/comments"
	ItemID    string `json:"item_id"`              // e.g. "/id"
	Timestamp string `json:"timestamp,omitempty"`  // e.g. "/createdAt"
	Sender    string `json:"sender,omitempty"`     // e.g. "/author/login"
	Body      string `json:"body,omitempty"`       // e.g. "/body"
}
```

1. **`ChannelKind string`** (`json:"channel_kind,omitempty"`): defaults from built-in driver (`gmail → email`, `gchat → chat`, `gcalendar → calendar`).
2. **Dynamic Builtin Connector Discovery (`internal/connector/manifest.go:684-689`):**
   - Replace the hardcoded `{"gmail", "gchat", "gcalendar"}` map in `ListConnectors` by dynamically scanning embedded `templates.FS` (`fs.ReadDir(templates.FS, "connectors")`, registering every subdirectory containing `connector.json` matching `reValidConnID`). Embedded starters like `github` remain disabled until an account/instance is enabled in `<vault>/private/connectors/<id>/instance.json` (zero noise on hosts without `gh`), while automatically appearing in `ListConnectors` and `watcher.RunPrecheck` once configured.
3. **Isolated Multi-View Polling (`Capabilities.Poll.Views []string`):**
   - Allows ONE declarative `jsonmap` or `stdio` connector to declare multiple named read-only poll verbs (e.g., `["poll_reviews", "poll_authored_prs", "poll_assigned_issues"]`).
   - Core Go executes each view independently with per-view error isolation and per-view cooldowns — a `429` or timeout on one view never aborts sibling views, and each view's items carry `ViewName` for Stage A scoring.
4. **`jsonmap` Declarative Transforms, Multi-Pointer Templates, Identifier Bounds, Metadata & Nested `ChildItems` (`internal/connector/jsonmap.go`):**
   - Extend `applyTransforms` (`jsonmap.go:222-254`) with `trim_prefix:<str>`, `trim_suffix:<str>`, and **`bounded_id:<maxLen>`** (default `128`): strips/replaces any character outside `[A-Za-z0-9._:@/-]` (removing legacy base64 `=` padding on GitHub comment IDs and forbidding `#`), ensures a leading `[A-Za-z0-9]`, and when `len(s) > maxLen` deterministically truncates to `s[:maxLen-17] + ":" + sha256Hex(s)[:16]` — guaranteeing **every** synthesized `item_id` and `thread_key` satisfies the exact intersection `^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$` of BOTH `watcher.reValidItemKey` (`watcher.go:41`) and `connector.reStrictScalarVal` (`manifest.go:28`)!
   - Add `template:<lit>{/ptr1}<lit>{/ptr2}` multi-pointer field synthesis in `MapCLIOutput` (evaluated before `spec.Transforms[fieldKey]`, e.g., `template:{/url}@root:{/updatedAt}` + `["trim_prefix:https://github.com/", "bounded_id:128"]` → `org/repo/pull/142@root:2026-12-15T20:10:00Z` — strictly using `@` and `:`, NEVER `#`!).
   - Add `MetaPointers map[string]string` on `JSONMapSpec` → `NormalizedItem.Meta map[string]string` (e.g., `ci_state`, `review_decision`) so Stage A scores structured channel metadata in `0` tokens without custom Go code.
   - Add declarative **`ChildItems *ChildItemsSpec`** (`jsonmap.go:324-428`): when a single-object thread response (`gh pr view` / `gh issue view` / ticket detail) declares `child_items`, `MapCLIOutput` emits Item `0` for the parent PR/issue body (with dynamic `ItemID` synthesized on the trimmed `thread_key`, e.g. `template:{/url}@root:{/updatedAt}` + `["trim_prefix:https://github.com/", "bounded_id:128"]` → `org/repo/pull/142@root:2026-12-15T20:10:00Z`) followed by Items `1..K` for every entry in `/comments` (inheriting parent `ThreadKey`, `SubjectOrRoom`, and `Permalink`, with each comment's `/id` normalized via `bounded_id:128`, `/author/login`, `/createdAt`, and `/body`). Because `evalJSONMapConnector` (`builtin_drivers.go:724-743`) appends all items to `QuarantinedThread.Messages` and sets `HeadItemID = items[len(items)-1].ItemID`, quarantined prep sees the full comment thread AND `offer.StageOffer`'s `ExpectedHeadItemID` stale-head check detects any newly posted PR/issue comment or edit at `hq approve` time!
5. **Shared `resolveCLIVerbAndParams` (`verb_routes` + `param_prefixes`) Across `evalJSONMapConnector` AND `ApplyOfferPayload` (`internal/connector/builtin_drivers.go:468,627-775,1837-1886`):**
   - Extract one shared helper `resolveCLIVerbAndParams(rc ResolvedConnector, opKey, verb string, params map[string]string) (string, map[string]string, error)` called by **BOTH** `evalJSONMapConnector` (for `read_quarantined` / `inspect_thread`) **AND** `ApplyOfferPayload` (`builtin_drivers.go:1862-1877`, passing `opKey = "offer:" + env.Action` and `params["thread_key"] = env.ThreadKey`) right before `execResolvedCLIVerb`!
   - `verb_routes` dispatches `read_quarantined`, `inspect_thread`, AND `offer:<action>` (e.g., `offer:comment` → `comment_pr` vs `comment_issue`) by `thread_key` segment match, while `param_prefixes` synthesizes derived URL params (`thread_url = "https://github.com/" + validated(thread_key)`) **after** validating the source param against `reStrictScalarVal` and confirming the synthesized value remains `<= 128` chars matching `reStrictScalarVal` (passing `LintManifest`'s post-`--` positional `{{thread_url}}` rule verbatim at both read time and `hq approve` apply time!). `LintManifest` also validates every `verb_routes[].verb` exists in `Transport.CLI.Verbs` and every `param_prefixes[].prefix` is a safe constant prefix without whitespace/shell metacharacters.
   - **Offline `participant_lock` Parity:** Update `evalJSONMapConnector` (`builtin_drivers.go:714-775`) to populate `AuthenticatedParticipants` deterministically on BOTH `QuarantinedThread` (`read_quarantined`) and `ThreadInspection` (`inspect_thread`) from mapped `it.AuthenticatedParticipants` (`JSONMapSpec.Participants`), every item's `Sender` (including expanded `ChildItems` commenters), and the inspected `thread_key` (`tKey`). Because `internal/offer/offer.go:250,287-298` checks `len(sqt.AuthenticatedParticipants) > 0` and populates `authChannelSet`, quarantined offline `hq offer stage` (`offers.comment` targeting the inspected PR/issue `thread_key`) passes cleanly under default `participant_lock: true` even when `accCfg.Email` is empty.
6. **Owner-Authored Outbound Signals (`Capabilities.OutboundSignals *OutboundSignalsCapSpec`):**
   - Declares a fast read-only verb (e.g., `list_outbound`) returning owner-authored titles/entity keys/timestamps (`30m` cache TTL, `0` LLM tokens) feeding `radar/top_of_mind.json`.
7. **Generic 4-Tier Chat `RoomPriority` (`Capabilities.RoomPriority *RoomPriorityCapSpec`):**
   - Optional `list_rooms` verb returning normalized `RoomDescriptor` (`RoomID`, `Name`, `RoomKind: "dm"|"group"|"channel"`, `MemberCount`, `Muted`, `Starred`, `LastActiveAt`, `LastOwnerPostAt`).
   - Core Go (`internal/watcher/room_priority.go`) tiers rooms: `P0` (DMs, small groups `<= 8`, static `watch_spaces` pins), `P1` (starred or owner-active in `14d`), `P2` (mention-only / large channels `>= 200` members), `P3` (muted, skipped).
   - Persists per-room metadata & `last_active_at` watermarks in `<vault>/memory/watcher/room_priority/<conn>_<acct>.json` (`7d` metadata TTL, **`0` message RPCs for rooms whose `last_active_at` did not advance**). Connectors without `list_rooms` fall back cleanly to static `watch_spaces[]` with per-room failure isolation.

#### 3.3.2 Pure-Declarative Home `github` Connector Starter (`templates/connectors/github/connector.json`)

Ships out of the box using standard `gh` CLI (`driver.builtin: "jsonmap"`, `transport.kind: "cli"`, `path: "gh"`, `auto_install_plugin: false`, zero custom Go GitHub code, `LintManifest`-clean, auto-discovered by `ListConnectors` via `templates.FS`). **Crucial `AckedItemIDs` Invariant (`watcher.go:739-760`):** Because `watcher.RunPrecheck` permanently skips previously acked `item_id`s (`ackedSet[itemID]`), every `github` poll view keeps `thread_key` stable (`org/repo/pull/142` or `org/repo/issues/88`, for `WaitingOn`, `hq watch read`, and `--update-existing` card merging) while qualifying **`item_id`** by revision/CI/review state via `trim_prefix:https://github.com/` + `bounded_id:128` (strictly matching both `watcher.reValidItemKey` `^[A-Za-z0-9._:@/-]{1,128}$` and `connector.reStrictScalarVal` — zero `#`, zero silent permanent drop when CI fails or reviews change!):
- `channel_kind: "code_review"`, `capabilities.poll.views: ["poll_reviews", "poll_authored_prs", "poll_assigned_issues"]`:
  - `poll_reviews`: `["search", "prs", "--review-requested=@me", "--state=open", "--json", "url,title,author,updatedAt,repository,number"]` (`thread_key: "/url"` → `org/repo/pull/142`; `item_id: "template:{/url}@rev:{/updatedAt}"` + `["trim_prefix:https://github.com/", "bounded_id:128"]` → `org/repo/pull/142@rev:2026-12-15T20:10:00Z`).
  - `poll_authored_prs`: **Single-call `gh api graphql`** (`["api", "graphql", "-f", "query=query { search(query: \"is:pr is:open author:@me\", type: ISSUE, first: 20) { nodes { ... on PullRequest { url title updatedAt reviewDecision author { login } commits(last: 1) { nodes { commit { statusCheckRollup { state } } } } } } } }"]`) — because `gh search prs --json` omits CI status AND GitHub commit check transitions (`PENDING → FAILURE`) do not always bump PR `updatedAt`, GraphQL returns `url`, `title`, `updatedAt`, `reviewDecision`, AND `statusCheckRollup.state` in **one** API call (`thread_key: "/url"` → `org/repo/pull/142`; `item_id: "template:{/url}@ci:{/commits/nodes/0/commit/statusCheckRollup/state}:rd:{/reviewDecision}:at:{/updatedAt}"` + `["trim_prefix:https://github.com/", "bounded_id:128"]` → `org/repo/pull/142@ci:FAILURE:rd:CHANGES_REQUESTED:at:2026-12-15T20:10:00Z`; `meta_pointers: { ci_state: "/commits/nodes/0/commit/statusCheckRollup/state", review_decision: "/reviewDecision" }`) — so a `PENDING → FAILURE` transition ALWAYS emits a fresh `item_id` past `AckedItemIDs` while unchanged ticks deduplicate at `0` noise!
  - `poll_assigned_issues`: `["search", "issues", "--assignee=@me", "--state=open", "--json", "url,title,author,updatedAt,repository,number"]` (`thread_key: "/url"` → `org/repo/issues/88`; `item_id: "template:{/url}@rev:{/updatedAt}"` + `["trim_prefix:https://github.com/", "bounded_id:128"]` → `org/repo/issues/88@rev:2026-12-15T20:10:00Z`).
- `outbound_signals`: `list_outbound` (`gh search prs --author=@me --sort=updated --limit=10 --json url,title,updatedAt`) feeding `top_of_mind.json`.
- `param_prefixes`: `{ "thread_url": { "from": "thread_key", "prefix": "https://github.com/" } }`.
- `verb_routes` (resolved identically by `resolveCLIVerbAndParams` in both `evalJSONMapConnector` and `ApplyOfferPayload`):
  - `read_quarantined` & `inspect_thread`: `contains: "/pull/" → read_pr` (`["pr", "view", "--json", "url,title,body,author,comments,statusCheckRollup,reviewDecision,updatedAt", "--", "{{thread_url}}"]`); `contains: "/issues/" → read_issue` (`["issue", "view", "--json", "url,title,body,author,comments,updatedAt", "--", "{{thread_url}}"]`). Both output specs declare `thread_key: "/url"` (`trim_prefix:https://github.com/`), `item_id: "template:{/url}@root:{/updatedAt}"` (`["trim_prefix:https://github.com/", "bounded_id:128"]` → `org/repo/pull/142@root:2026-12-15T20:10:00Z`, zero `#`!), and `child_items: { pointer: "/comments", item_id: "/id", timestamp: "/createdAt", sender: "/author/login", body: "/body" }` (comment `/id` normalized via `bounded_id:128`) so PR/issue comment threads expand cleanly into `QuarantinedThread.Messages` and `HeadItemID` tracks the latest comment ID (or trimmed `@root:<updatedAt>`) for stale-head verification!
  - `offer:comment`: `contains: "/pull/" → comment_pr` (`["pr", "comment", "--body-file={{payload_file}}", "--", "{{thread_url}}"]`); `contains: "/issues/" → comment_issue` (`["issue", "comment", "--body-file={{payload_file}}", "--", "{{thread_url}}"]`).
- `offers.comment`: approval-bound PR/issue comment staging (`hq offer stage`, offline-verified via `evalJSONMapConnector`'s `AuthenticatedParticipants` + `participant_lock: true`, executed via `ApplyOfferPayload` → `resolveCLIVerbAndParams` + SHA-256 + live `ExpectedHeadItemID` stale-head check at `hq approve` time).

Enterprise extension packs plug in proprietary code-review, issue-tracker, chat, and document connectors using the **exact same** `channel_kind` + `poll.views` + `ChildItems` + `verb_routes` + `param_prefixes` + `outbound_signals` + `room_priority` schema via SHA-256-pinned `hq-extension.json`.

#### 3.3.3 Poll Resilience, Degraded Cursor Preservation & Zero Silent Truncation (`internal/watcher/resilience.go`)

1. **`rate_limited` Error Classification (`internal/connector/builtin_drivers.go:148-167`):** Classify HTTP `429`, `too many requests`, `resource_exhausted`, and `rate limit` as `Code: "rate_limited"` (separate from `"transient"`).
2. **Escalating Per-Account & Per-Scope `CooldownUntil` (`internal/watcher/watcher.go`):**
   - Extend `AccountWatchState` with `CooldownUntil`, `CooldownStreak`, `ScopeCooldowns map[string]ScopeCooldown`, and `LastPollHash`.
   - Schedules: `rate_limited: [15m, 30m, 60m]`, `auth_expired: [30m, 60m]`, `transient: [2m, 5m, 15m, 30m]`.
   - `RunPrecheck` skips accounts/scopes where `now < CooldownUntil` (unless `--force`), avoiding API hammering while keeping single-episode auth alerts intact.
3. **Per-Room / Per-View Partial-Failure Isolation & Degraded Cursor Safety (`PR-5`):**
   - Refactor `evalBuiltinGChat` (`builtin_drivers.go:1468-1485`) and multi-view loops so room/view `i` errors record `DegradedScopes` + per-scope cooldown without aborting rooms/views `i+1..N`.
   - Capture stderr warnings on exit-0 CLI calls (`PartialFailure: true`).
   - Whenever `PartialFailure == true` or `len(DegradedScopes) > 0`, **preserve the prior `PollCursor` / `LastPollHash`** for degraded scopes so missed items are never skipped and `WakePredicate` never misfires.
4. **Zero Silent Truncation Contract (`PR-5`):**
   - When `watcher.RunPrecheck` stops at `page == maxPages` with non-empty `resp.NextPageToken`, set `AccountPrecheckResult.Truncated = true` and `HasMore = true`.
   - Persist full unclipped brief/watch snapshots to `<vault>/private/watch_stage/snapshots/<key>.txt` (`0600`, inside `protectedPrivateSubs`) and append explicit inline markers (`[TRUNCATED: showing N of M+ items; run <cmd> / read <path>. Do NOT treat as exhaustive.]`) across watcher output, `hq brief collect`, and `SessionStart` trims (`internal/hooks/truncate.go`).
5. **Deterministic Exclusion Filter (`watcher.exclude_patterns`):** Optional `<vault>/config.yaml` regex/label deny-list evaluated in `watcher.RunPrecheck` *before* staging or enqueueing so sensitive personal/HR/legal/noisy domains never enter `watch_stage`, `outbox`, or memory.
6. **Rolling Poll Audit Log (`<vault>/memory/watcher/poll_audit.jsonl`, 7d retention):** One structured JSONL audit stream recording per-tick source status, cooldown skips, truncation/degraded flags, Stage A scores, and `no_op_reason`, queryable via `hq watch audit` / `hq radar audit`.

---

### 3.4 Pillar 3 — Unified Prep-First Pipeline on `internal/outbox/`

#### 3.4.1 Why Zero Parallel Store (`outbox.OutboxItem` as Single Source of Truth)

Primary-source inspection confirms `internal/outbox/outbox.go`, `internal/outbox/decisions.go`, `internal/pulse/act.go`, `internal/channels/dispatcher.go`, and `internal/webui/living_spaces_http.go` **already implement**:
- `EntityKey`, `IncidentKey`, `State`, `Decisions []DecisionOption`, `ProposalIDs`, `Tainted`, `Corroboration`, `QuietHours`, `SnoozeUntil`, `ParkHorizon`, `Status`, `DismissReason`, `ActionResult`,
- `POST /api/outbox/act` → `pulse.ExecuteDecision()` executing `ApproveProposal`, `RejectProposal`, `RestageProposal`, `ParkUntil`, `DismissHandled`, `DismissNoisy`, `PromoteGoal`, and `SpawnInvestigation` in `0` LLM tokens,
- Mobile bridge push + signed callbacks (`internal/channels/`), and RSI dismissal/expiry metrics (`internal/rsi/`).

Therefore, **RFC-0037 adds ZERO parallel `internal/workahead/state.json` store and ZERO `RankWorkAhead = 36` lock.** Instead, we extend `outbox.OutboxItem` with compact additive metadata while storing rich markdown + sanitized HTML off-row under `<vault>/memory/outbox/briefs/<id>.{md,html}` (`0600`):

```go
type BriefUpdate struct {
	At      string `json:"at"`                // RFC3339
	Summary string `json:"summary"`           // <= 200 runes anti-cue scrubbed
	Source  string `json:"source,omitempty"`
}

type EvidenceRef struct {
	Label  string `json:"label"`           // <= 60 runes
	Detail string `json:"detail"`          // <= 200 runes scrubbed fact
	URL    string `json:"url,omitempty"`   // strict https:// allowlist
}

// Closed-enum 0-token wake condition evaluated by hq daemon (no free-text NLP).
type WakePredicate struct {
	Kind       string `json:"kind"`                 // "thread_reply" | "ci_status_change" | "review_activity" | "workspace_change" | "goal_due" | "time"
	Connector  string `json:"connector,omitempty"`
	Account    string `json:"account,omitempty"`
	ThreadKey  string `json:"thread_key,omitempty"`
	EntityKey  string `json:"entity_key,omitempty"`
	Baseline   string `json:"baseline,omitempty"`   // head_item_id or CI state at snooze time
	FallbackAt string `json:"fallback_at"`          // mandatory max TTL (default 7d)
}

// Additive fields on outbox.OutboxItem (items.jsonl stays lean; body/HTML live in briefs/<id>.{md,html}):
//   PrepCompleted            bool           `json:"prepCompleted,omitempty"`
//   PrepSummary              string         `json:"prepSummary,omitempty"`
//   InShort                  string         `json:"inShort,omitempty"`         // <= 220 runes 2-line hook
//   WhyNow                   string         `json:"whyNow,omitempty"`          // Top-of-Mind / stake tie-in
//   DeadlineAt               string         `json:"deadlineAt,omitempty"`      // RFC3339 absolute timestamp
//   Evidence                 []EvidenceRef  `json:"evidence,omitempty"`
//   BriefRelPath             string         `json:"briefRelPath,omitempty"`    // "briefs/<id>.html"
//   RelevanceScore           int            `json:"relevanceScore,omitempty"`  // 0..100
//   EditorialVerdict         string         `json:"editorialVerdict,omitempty"` // "surface" | "rollup" | "drop" | "fallback_surface" | "fallback_rollup"
//   WakePredicate            *WakePredicate `json:"wakePredicate,omitempty"`
//   Updates                  []BriefUpdate  `json:"updates,omitempty"`         // in-place live timeline (capped at 10)
//   ConsoleSurfacedAt        string         `json:"consoleSurfacedAt,omitempty"`
//   MobileQueuedAt           string         `json:"mobileQueuedAt,omitempty"`
//   FrontDeskDeliveredAt     string         `json:"frontDeskDeliveredAt,omitempty"`
//   FrontDeskDeferred        bool           `json:"frontDeskDeferred,omitempty"`
//   DeferredDeliveryAttempts int            `json:"deferredDeliveryAttempts,omitempty"`
//   ReadyConversationID      string         `json:"readyConversationId,omitempty"`
//   OutcomeGrade             string         `json:"outcomeGrade,omitempty"`
//   FailureStage             string         `json:"failureStage,omitempty"`
```

#### 3.4.2 Three-Stage Unified Funnel

##### Stage A: `0`-Token Cross-Source Opportunity Scorer (`internal/proactive/score.go`)
Pure-logic scorer invoked by `hq daemon` after `watcher.RunPrecheck`, `pulse.RunPrecheck`, and `radar.RefreshTopOfMind` (no new lock rank):
- Scores incoming channel deltas and `pulse` local findings against:
  - `radar/top_of_mind.json` overlap (`+30` if matching top-5 active topic from last 24h),
  - `goals.json` / `WaitingOn` match (`+25`),
  - Direct human ask / review-requested / `@mention` / assignee change (`+25`),
  - Structured metadata alerts from `NormalizedItem.Meta` (e.g., authored PR `ci_state == "FAILURE"` or `"ERROR"`: `+30`; `review_decision == "CHANGES_REQUESTED"`: `+25`),
  - Concrete deadline (`< 24h`: `+25`; `24–48h`: `+15`),
  - Existing open/snoozed `OutboxItem` with matching provenance-partitioned key (`update_existing` fast path: appends a deduplicated `BriefUpdate` in place and re-renders `<id>.html` instead of spawning a duplicate alert).
- **Routing thresholds:**
  - `< MinPrepScore` (`default: 45`): `0` LLM tokens (`brief_rollup` or `silent_ledger`).
  - `>= MinPrepScore` (subject to `proactive.max_daily_prep_spawns: 12` and `proactive.max_active_prepared: 10`, with preemption only when `score >= lowest_active + 15`): routes to Stage B.

##### Stage B: Provenance-Scoped Reversible Prep (`inbox-triage` + `work-ahead-prep`) & Hardened `cmd/hq/proactive_cli.go`
- **Untrusted channel triggers (`email`, `chat`, external `code_review`/`issue_tracker`/`docs`):**
  - Upgrades existing **`inbox-triage`** skill (no competing channel worker!) running under **`authz.ProfileQuarantinedReader`** (`NI-5`, monotonic taint fsynced first, zero network, zero `write_file`).
  - Reads daemon pre-staged **Context Bundle** (`<vault>/private/watch_stage/bundles/<hash>.json`, extending RFC-0036 `stage.go` with `0700`/`0600`, `gzip+base64`, `protectedPrivateSubs`): staged thread + matching `top_of_mind` labels + matching `goals`/`entities` excerpts + `freebusy` + linked PR/issue metadata.
  - Submits its completed brief via **already-allowlisted `hq outbox add`** using a single self-contained base64 JSON envelope **`--prep-b64=<base64>`** (decoded `<= 16 KiB`, strictly `[A-Za-z0-9+/=]`):
    ```json
    {
      "title": "...",
      "summary": "...",
      "prepCompleted": true,
      "prepSummary": "...",
      "inShort": "...",
      "whyNow": "...",
      "deadlineAt": "2026-12-16T17:00:00Z",
      "evidence": [{"label": "...", "detail": "...", "url": "https://..."}],
      "decisions": [{"id": "opt-1", "label": "Approve Bob's $500 quote", "kind": "approve_proposal", "proposalId": "prop-..."}],
      "proposalIds": ["prop-..."],
      "bodyMarkdown": "...",
      "updateSummary": "..."
    }
    ```
    alongside strictly ASCII scalar flags (`--tier=interrupt --skill=inbox-triage --scope=... --connector=... --account=... --thread=... --entity-key=... [--update-existing]`) + `hq offer stage` (`participant_lock`).
  - **100% `strictArgv` Immunity (`cmd/hq/proactive_cli.go` + `inbox-triage/SKILL.md`):** Because `title`, `summary`, `decisions`, `proposalIds`, `evidence`, and `bodyMarkdown` all ride inside `--prep-b64=<base64>`, quarantined `hq outbox add` calls NEVER pass raw `--title`, `--summary`, or `--decisions-json` on argv! `cmd/hq/proactive_cli.go:56` is updated to decode `--prep-b64` (plus optional `--title-b64`/`--summary-b64`/`--decisions-b64`) **before** asserting `obItem.Title != "" || obItem.Summary != ""`. Base64 uses strictly `[A-Za-z0-9+/=]`, so `quarantine.go:185-267` `strictArgv` never denies apostrophes (`Bob's`), `$500`, newlines, or JSON braces — keeping `strictArgv` 100% unrelaxed!
- **Purely trusted local triggers (`pulse` `D1: pre_meeting_prep` over local Vault notes/dossiers, `D6: proposal_ttl`/`proposal_expired`, `D7: waiting_sla_breach`, `D9: workspace_review_pulse` for owned dirty/owner-blocked workspaces):**
  - Runs **`work-ahead-prep`** skill under **`authz.ProfileUnattendedAuto`** (`NI-5`, mutating CLIs hard-blocked by `PreToolUse`, direct writes to `memory/rules/` hard-blocked by `protectedStores`, `hq rules *` hard-blocked by `handlePreToolRunCommand` and `runRulesCLI`).
  - Inspects local Vault notes/dossiers/git diffs (read-only or ephemeral branch), stages a Ring-0 `hq propose` card when appropriate, and submits via `hq outbox add --prep-b64=<base64> ...`.
- **Mandatory Ring-0 Provenance Binding & Proposal Ownership Check in `cmd/hq/proactive_cli.go:90-103` (`PR-2`):**
  - Live codebase audit proved `cmd/hq/proactive_cli.go:90-103` currently fills `Connector`/`Account`/`ThreadKey` from `taintRec` **only when CLI flags are empty**, allowing a tainted caller bound to `thread-spam-999` to pass `--thread=thread-victim-001`!
  - **Fix:** Whenever `isTainted == true` in `cmd/hq/proactive_cli.go`:
    1. Fill empty `Connector`/`Account`/`ThreadKey` from `taintRec` (or single leased watcher event).
    2. **Unconditionally verify** the resolved `(obItem.Connector, obItem.Account, obItem.ThreadKey)` against `events.ListLeasedByConversation(vaultDir, taintRec.ConvID)` and `taintRec` via shared `offer.VerifyTaintedThreadScope` (exported from `internal/offer/offer.go:92-131` `verifyTaintedOfferScope`). Any explicit `--connector`, `--account`, or `--thread` outside the caller's leased batch / `taintRec.ItemKeys` fails closed (`OUTBOX_PROVENANCE_SCOPE_VIOLATION`, non-zero exit) **before** `outbox.Add`!
    3. For every `pid` in `obItem.ProposalIDs` (and `Decisions[].ProposalID`), load `prop` via new helper **`approvals.LoadPending(vaultDir, pid)`** (`internal/approvals/approvals.go`, validating `ValidateProposalID(pid)` and reading `<vault>/memory/pending/<pid>.json` with `VerifyProposalHash`, or scanning `approvals.List(vaultDir)`) and verify `prop.ConversationID == taintRec.ConvID` AND `(prop.TargetConnector, prop.TargetAccount, prop.TargetThreadKey)` matches `(obItem.Connector, obItem.Account, obItem.ThreadKey)` — failing closed (`PROPOSAL_PROVENANCE_MISMATCH`) on any unrelated proposal ID!
- **Provenance-Partitioned In-Place Update & Cooldown Handling (`internal/outbox/outbox.go:943-1012`):**
  - Inside `outbox.Add`'s `WithOutboxLock` — **BEFORE `EvaluateDelivery`** — when `UpdateExisting == true`:
    1. Search `existing` for an active/open/snoozed match (`Status` in `{StatusPending, StatusDelivered, StatusSnoozed}` — terminal items are never mutated):
       - **If `item.Tainted == true`:** ONLY match `prev` where `prev.Tainted == true` **AND** exact Ring-0-verified `(prev.Connector == item.Connector && prev.Account == item.Account && prev.ThreadKey == item.ThreadKey)` (plus `EntityKey` equality when set). Targeting any untainted (`prev.Tainted == false`) item or mismatched provenance fails closed with `PROVENANCE_MISMATCH` (zero mutation, zero taint downgrade!).
       - **If `item.Tainted == false`:** ONLY match `prev` where `prev.Tainted == false` AND exact `(SourceSkill, Scope, EntityKey)`.
    2. When an authorized open `prev` matches: **short-circuit `EvaluateDelivery`** (preventing `outbox.go:749-807`'s `entity_state_cooldown` and `thread_cooldown` from dropping legitimate in-place updates to `TierSilentLedger`!), append the deduplicated anti-cue-scrubbed `BriefUpdate` (capped at 10), merge any newly verified `ProposalIDs`/`Decisions` (re-running `ValidateDecisionOptions` + `PR-3` SHA sync), re-compile `briefs/<prev.ID>.{md,html}`, update `prev.UpdatedAt`, and **preserve `prev.Status` and `prev.Tier`** (zero push spam; only a matched `WakePredicate` transitions `StatusSnoozed → StatusPending`).
    3. If no open target matches, fall through to normal `EvaluateDelivery` (preserving `entity_state_cooldown` and `thread_cooldown` against duplicate card creation).
- **Ring-0 Deterministic Validation Gate inside `hq outbox add` (`0` tokens):**
  1. If `--tier=interrupt` claims `PrepCompleted == false` or empty `PrepSummary` on a work-ahead run, downgrades automatically to `brief_rollup` (eliminating "plan-only" non-prep spam).
  2. Runs existing `outbox.ValidateDecisionOptions` (blocking tainted cross-proposal smuggling and `skip_checklist`).
  3. Whenever a decision references `ProposalID`, loads `approvals/<id>.json` + payload artifact to deterministically sync `ProposalSHA` and preview text (`PR-3`).
  4. Applies an **`[EXTERNAL]` recipient confidentiality check** (extending `approvals.ScanOutboundContextualPII`) stripping agent attribution footers and flagging local/internal identifiers when targeting external recipients.
  5. Compiles `<vault>/memory/outbox/briefs/<id>.html` in Go through a **strict pure-Go allowlist sanitizer** (headings, lists, tables, `<details>`, `<time datetime="...">`, `https://` links only; zero `<script>`, `<iframe>`, `javascript:`, inline `on*`, or hardcoded light/dark colors — using host CSS variables only).

##### Stage C: Hidden Zero-Tool Flash Editorial Gate (`internal/kernel/ls_gate.go`)
- **Exact Placement (Why Post-Stage B, Pre-Interrupt):** Stage A is `0`-token metadata scoring (no LLM has read the body yet); Stage B reads the staged Context Bundle and already demotes obvious noise to `brief_rollup`/`silent_ledger`. Stage C runs **exclusively when an item is promoted to `TierInterrupt` (non-critical, non-`<24h`-deadline)** inside `outbox.DispatchPendingInterrupts` Phase B (unlocked!), right alongside existing `VerifyPendingInterrupt` Mode A/B corroboration! This judges the *actual* completed brief quality, title hook, and real findings at **~3–8 tiny calls/day**.
- **Exact LS ConnectRPC Contract (`internal/kernel/ls_gate.go`, aligned with `internal/kernel/ls_client.go:553-654`):**
  1. `StartCascade`:
     ```json
     {
       "source": "CORTEX_TRAJECTORY_SOURCE_AGENT_API",
       "trajectoryType": "CORTEX_TRAJECTORY_TYPE_CASCADE",
       "requestedModel": "<quickModelEnum>",
       "sourceMetadata": { "hideFromConversationList": true }
     }
     ```
     (resolved via `routing.Resolve(vaultDir, routing.Request{ExplicitTier: "quick"})`).
  2. **Pre-Send Gate Registration (`0` lock rank):** Immediately upon receiving `cascadeId` from `StartCascade` — **BEFORE** calling `SendUserCascadeMessage` — write a tiny `0600` marker `<vault>/private/runtime/internal_gates/<cascadeId>.json` (`defer os.Remove(...)`, stale `> 10m` markers reaped on daemon sweep).
  3. `SendUserCascadeMessage` with complete Layer-1 + Layer-2 zero-tool & zero-customization isolation (so neither user/workspace rules nor MCP tools nor hooks load into the gate call):
     ```json
     {
       "cascadeId": "<cascadeId>",
       "items": [{ "text": "[hq-internal-gate]\n<rubric + rules + scrubbed brief>" }],
       "cascadeConfig": {
         "plannerConfig": {
           "planModel": "<quickModelEnum>",
           "requestedModel": { "model": "<quickModelEnum>" },
           "customAgent": { "excludeDefaultComponents": true, "toolNames": [] },
           "customizationDiscoveryConfig": {
             "skills":    { "inheritUser": false },
             "agents":    { "inheritUser": false },
             "mcp":       { "inheritUser": false },
             "plugins":   { "inheritUser": false },
             "rules":     { "inheritUser": false },
             "hooks":     { "inheritUser": false },
             "workflows": { "inheritUser": false },
             "kindEnablement": { "mcp": false, "hooks": false }
           },
           "toolConfig": {
             "mcp":            { "forceDisable": true },
             "internalSearch": { "forceDisable": true },
             "permissionConfig": {
               "effectiveGrants": {
                 "deny": [
                   "read_file(*)", "write_file(*)", "command(*)", "unsandboxed(*)",
                   "read_url(*)", "execute_url(*)", "download_url(*)", "mcp(*)", "escalate_admin(*)"
                 ]
               }
             }
           }
         },
         "executorConfig": {
           "maxConsecutiveEmptyOutputRetries": 2,
           "maxGeneratorInvocations": 1
         }
       }
     }
     ```
     Prompt carries strictly the scrubbed brief summary + `top_of_mind` labels + `rules/explicit.md` + `rules/learned.md` + `DEVALUE` rubric requesting strict JSON `{"verdict":"surface"|"rollup"|"drop","reason":"..."}`.
  4. Bounded poll (`GetCascadeTrajectory`, `15s` timeout) until `CASCADE_RUN_STATUS_IDLE`, followed by immediate hidden-cascade cleanup/archive and `internal_gates/<cascadeId>.json` removal.
  5. **Defense-in-Depth All-Hook Short-Circuiting Across ALL 3 Registered Hooks (`hooks.json`):**
     - `customizationDiscoveryConfig` (`hooks: { inheritUser: false }`, `kindEnablement: { hooks: false }`) is the primary Layer-1 block preventing hooks and user rules from firing at all.
     - As Layer-2 defense-in-depth (in case a host build ignores `customAgent`/`toolConfig` and still invokes hooks), `internal/hooks/hooks.go:19-46` (`CommonPayload`/`StopPayload`) does **NOT** receive `hideFromConversationList`/`sourceMetadata` — so we NEVER rely on those fields. Instead, check `kernel.IsInternalGateConversation(vaultDir, payload.ConversationID)` (`O(1)` `os.Stat` on `private/runtime/internal_gates/<convID>.json`, works even when `LastUserInput` is omitted!) plus `[hq-internal-gate]` prefix fallback at the **VERY TOP of ALL THREE hook handlers** before ANY Vault read/write or `RecordLiveLSSession`:
       - **`HandleSessionStart`** (`internal/hooks/session_start.go:85`, BEFORE `PersistFromLiveEnv`/`RecordLiveLSSession`/`vault.Init`): return `{}` immediately (zero Vault injection/writes, zero `quota.max_daily_spawns` decrement).
       - **`HandlePreToolUse`** (`internal/hooks/pre_tool.go:323`, BEFORE `RecordLiveLSSession`/`bindSpawnTokenFromTranscript`/lease renewal): return immediate **fail-closed deny-all** (`writePreToolDeny(w, "Blocked by agy-hq internal gate policy: zero-tool gate conversations cannot execute tools.")`), guaranteeing a gate cascade can NEVER execute any tool even if a host build ignores `toolConfig`/`customAgent`!
       - **`HandleStop`** (`internal/hooks/stop.go:48`, BEFORE `RecordLiveLSSession`/`GetFrontDesk`/journal writes): return `{"decision":"stop"}` immediately (zero journal/task/radar writes).
     - Tracked under dedicated `proactive.max_daily_gate_calls: 30` (never consuming `quota.max_daily_spawns`).
- **Honest Headless / Desktop-Closed Semantics & Fail-Closed Fallback:**
  - When Antigravity LS is **reachable**: full Stage B + Stage C run with zero extra API keys.
  - When Antigravity LS is **unreachable** (e.g., home laptop with IDE closed), or if the gate times out / returns unparseable output:
    - `0`-token plane (`watcher` poll + pre-staging, `pulse`, `monitors`, `radar`, mobile `0`-token approval callbacks) keeps running unaffected; pending Stage B events stay safely queued (`DeferBatchOnSpawnError`, no poisoning) until LS returns.
    - Stage C executes its **fail-closed degraded fallback**: allows items with `Critical == true`, `DeadlineAt < 24h`, or `active_goal_match`/`waiting_on_reply`; **fails closed (`fallback_rollup` → `TierBriefRollup`)** on passive tainted items with `RelevanceScore < 75` so outages never trigger alert storms.
    - Clean `EditorialBackend` Go interface allows an optional future `proactive.headless_llm` pure-stdlib HTTPS backend if a user later wants 24/7 desktop-closed LLM gating without requiring API keys by default.

---

### 3.5 Pillar 4 — Split Rule Authority (`rules/{explicit,learned}.md`)

- **Why separate from `<vault>/USER.md`:** `USER.md` sits in `SessionStart` Zone 1 (byte-stable prompt-cache prefix shared across every coding/writing turn). Writing `Avoid: ...` proactive triage preferences into `USER.md` would bust prompt caches across active sessions and bloat coding prompts with alert-triage rules.
- **3-Layer Mechanical Confinement (`PR-4`, Zero `[Auto]` & `hq outbox act` Passthrough Bypass):**
  1. **Filesystem & Shell Guards:** Register `<vault>/memory/rules` (alongside `memory/radar` and `memory/pulse/calendar_cache.json`) inside **`pre_tool.go:748-784` `protectedStores`** (blocking direct `write_file`/`edit_file` on BOTH `explicit.md` and `learned.md` across ALL session profiles), **`noprompt.go:19` `reAutoLedgerShell`** (enforced on `isUnattended || isTaintedForTamper || isTaintedOrigin`), `isProtectedPolicyFilePath` (`noprompt.go:195-207`), `isProtectedPolicyShellMutation` (`noprompt.go:209-218`), and `dream_guard.go`.
  2. **`PreToolUse` CLI Verb Gate (`handlePreToolRunCommand` at `pre_tool.go:611-647`):** Live executable probes proved that non-`sleep-consolidate` `ProfileUnattendedAuto` workers (`work-ahead-prep`) bypass `isAllowedSleepConsolidateHQArgv` (`pre_tool.go:561`) and fall through to `pre_tool.go:575-583`, which allows any single `hq ...` verb not explicitly gated in `handlePreToolRunCommand`. Therefore, `handlePreToolRunCommand` adds explicit `hq rules` AND `hq outbox act` gating in BOTH `isStrictHQ` AND fallback regexes (`reHQRulesCmd`, `reHQOutboxActCmd`):
     - `hq rules set-learned`: **DENY** unless `kernel.IsSleepConsolidateAutoAttempt(vaultDir, payload.ConversationID)` is true (blocking `work-ahead-prep`, all other `[Auto]` workers, `quarantined_reader`, subagents, `TaintedOrigin`, and interactive shells); add `rules set-learned` to `isAllowedSleepConsolidateHQArgv` (`noprompt.go:72-143`) so `sleep-consolidate` itself passes its positive allowlist.
     - `hq rules add` / `hq rules remove` AND `hq outbox act`: **DENY** whenever `isUnattended || ctx.isSubagent() || isTaintedForTamper || isTaintedOrigin` (permitting ONLY untainted interactive human / Front Desk sessions).
  3. **Ring-0 CLI & Decision Gate (`cmd/hq/radar_cli.go` `runRulesCLI`, `cmd/hq/proactive_cli.go` `outbox act`, `internal/pulse/act.go`):** Independently enforces caller authority inside Go:
     - `hq rules set-learned --body-b64=<b64>` checks `denyIfCallerTainted` and **requires** `kernel.IsSleepConsolidateAutoAttempt(vaultDir, callerConv)` (failing closed with `RULES_LEARNED_SLEEP_CONSOLIDATE_ONLY`), then validates `<= 2,500 B` and **tighten-only** directives before atomic `0600` write.
     - `hq rules add|remove` and `hq outbox act` reject `denyIfCallerTainted`, `kernel.IsAutoAttempt`, `kernel.IsSubagentConversation`, and `kernel.IsTaintedOriginOrDescendant` callers; furthermore `pulse.ExecuteDecisionWithContext` restricts `ActionNotUseful` strictly to `DecisionSourceDaemonHTTP` (`POST /api/outbox/act`) using ONLY the live human-typed popover `UserNote` (never `opt.Reason` or `item.Title`).
- **`<vault>/memory/rules/explicit.md` (`<= 4,000` B):** Human/Front-Desk-owned explicit attention rules (`Focus on:`, `Avoid:`), modified strictly via interactive `hq rules add|remove` or authenticated Console `POST /api/outbox/act` `Not Useful` popover (human note only; LLM/untrusted titles stripped per `PR-4`).
- **`<vault>/memory/rules/learned.md` (`<= 2,500` B):** Agent-distilled proactive calibration rules updated strictly by `sleep-consolidate` via `hq rules set-learned --body-b64=<b64>` (tighten-only: can raise the bar on noisy categories, never weaken explicit rules or approval policies).
- Register `"radar"` and `"rules"` in `internal/ci/harness.go:298` `validHQTopSubcmd` so skill validation passes Gate `H1`. Both files are read **only** by Stage C Editorial Gate and proactive prep prompts — never injected into Zone 1 of general coding sessions.

---

### 3.6 Pillar 5 — Single-Gravity High-Gravity Surfacing & Unified Headless Dispatch (`internal/webui/`, `internal/outbox/`, `internal/kernel/`, `internal/channels/`)

#### 3.6.1 Single-Gravity Surface Policy

To prevent 4-channel notification fatigue, RFC-0037 enforces a **Single-Gravity Surface Policy**:

| Surface | Role | Default Delivery Rule |
|---|---|---|
| **1. `HQ Console` AuxPane — "Prepared for You" Top Feed** (`internal/webui/prepared_http.go`, `console.html`) | **Primary Desktop Surface** | Default top section above Tasks/Workspaces/Obs (`3` rows visible + `Show N More` up to `10`). Displays all `surface`-verdict `OutboxItem` briefs (`PrepCompleted == true` first, followed by actionable `pulse` cards). |
| **2. `[HQ] Front Desk` Chat Scrollback** | **Calm Conversational Coordinator** | When `proactive.console_primary_surface: true` (default), stops dumping routine channel/`pulse` alerts into Front Desk chat! Receives **only** `critical: true` untainted breach alerts and explicit user-scheduled reminders, plus the compact Zone-2 `Radar + Prepared Queue (N ready)` counter. |
| **3. Mobile / Chat Bridge (`internal/channels/`)** | **Away-from-Desk & Headless Push** | Pushes `surface`-verdict `TierInterrupt` briefs when **`!HasReachableLSSession(vaultDir)` OR `!hasFD` OR `now - LastHumanActivityAt > 10m` (`when_away`, default) OR `critical: true`** (configurable: `when_away` \| `always` \| `critical_only`), with existing 1-tap signed `Approve` / `Snooze` / `Dismiss` callbacks. |
| **4. Antigravity Sidebar `[Ready]` Threads** | **Deep-Dive On-Demand** | **On-demand click (`Open Ready Thread`) by default.** Optional auto-materialization (`proactive.auto_materialize_threshold`, default `0` = off) applies **strictly to `Tainted == false` trusted briefs** (`PR-2b`), auto-archived via RFC-0016 on resolve/expiry. |

#### 3.6.2 Unified Vacant/Leased `DispatchOutboxToFrontDesk` & `DispatchDeferredFrontDesk` State Machine

Primary-source inspection of `internal/kernel/events_dispatch.go:949-972`, `internal/outbox/dispatcher.go:132-310`, and `internal/channels/dispatcher.go:1099-1113` exposed **two coupled state-machine defects**:
1. **Leased Desktop-Closed Dead-End (`events_dispatch.go:959-966`):** Whenever `front_desk.json` holds an active lease while desktop Antigravity is closed (`!HasReachableLSSession`), `DeliverMessageToSession` fails, `delivered` stays empty, `channels.EnqueueOutboxInterrupts` is skipped, and after 5 retries `dispatcher.go:276-279` downgrades the alert to `TierBriefRollup` (`delivery_retry_exhausted`) — dropping mobile push completely.
2. **Vacant-Desk Pipeline Bypass (`events_dispatch.go:953-958`) & Deferred Re-Selection Ambiguity (`dispatcher.go:165,289`):** When `front_desk.json` is vacant, calling `channels.EnqueuePendingInterruptsWhenDeskVacant` bypasses `DispatchPendingInterrupts`, `VerifyPendingInterrupt`, Stage C, `ConsoleSurfacedAt`, `RecordReportedBatch`, and `StatusDelivered`. Conversely, inside `DispatchPendingInterrupts`, Phase A selects ONLY `StatusPending` and Phase C commits `StatusDelivered` — so a `FrontDeskDeferred = true` item cannot remain `StatusPending` (which would re-run corroboration + Stage C every 15s!) yet needs an explicit catch-up mechanism once `Status` becomes `StatusDelivered`.

**Clean Unified 2-Pass State Machine (`internal/outbox/dispatcher.go` + `internal/kernel/events_dispatch.go:949-972`):**
1. **Pass 1 — Single Unified `outbox.DispatchPendingInterrupts` (BOTH Leased & Vacant Desk):**
   - **Retire the vacant-desk early bypass** (`channels.EnqueuePendingInterruptsWhenDeskVacant` is superseded; `fd, hasFD := GetFrontDesk(vaultDir)` is resolved inside per-surface routing, never before `DispatchPendingInterrupts`!).
   - Every `StatusPending` `TierInterrupt` ALWAYS enters `DispatchPendingInterrupts` (Phase A claim under `RankOutbox` → Phase B unlocked `VerifyPendingInterrupt` + optional Stage C `RegisteredEditorialGate` → Phase C commit under `RankOutbox`). Items downgraded by corroboration or Stage C (`rollup`/`drop`) transition cleanly without touching any surface.
   - For `surface`/`fallback_surface` items, Phase B calls the per-surface router returning a typed `SurfaceDeliveryResult { ConsoleSurfacedAt, MobileQueuedAt, FrontDeskDeliveredAt, FrontDeskDeferred }` (failing only on fatal/retryable non-Front-Desk errors):
     - **Console (`ConsoleSurfacedAt = nowStr`):** Always succeeds immediately in `0` tokens (`HQ Console` reads `items.jsonl` directly).
     - **Mobile Bridge (`needMobile`):** True if a bridge is enabled and (`mobile_push_policy == "always"` || (`when_away` && (`!hasReachableLS` || `!hasFD` || `idle > 10m`)) || (`it.Critical && !it.Tainted`)). Enqueues via `channels.EnqueueOutboxInterrupts(vaultDir, fd.ConversationID, []OutboxItem{it}, now)` (empty `deskCID` when vacant) + `channels.SyncAndFlush` and sets `MobileQueuedAt = nowStr` — **100% independent of `hasFD` and `HasReachableLSSession`!**
     - **Front Desk Chat (`needFrontDesk`):** True ONLY if `!console_primary_surface` || (`it.Critical && !it.Tainted`) || `it.SourceSkill == "schedule"`.
       - If `!needFrontDesk` (Calm Front Desk default): `FrontDeskDeferred = false`; zero `DeliverMessageToSession` RPC.
       - If `needFrontDesk && hasFD && hasReachableLS`: call `DeliverMessageToSession(fd.ConversationID)`; on success set `FrontDeskDeliveredAt = nowStr`, `FrontDeskDeferred = false`; on transient LS error set `FrontDeskDeferred = true` (never failing Console/Mobile!).
       - If `needFrontDesk && (!hasFD || !hasReachableLS)`: set `FrontDeskDeferred = true` immediately (zero LS retry storm, zero `delivery_retry_exhausted` downgrade!).
   - **Phase C Commit (Zero Re-Gating):** Once Console (+ Mobile if needed) succeeds, Phase C ALWAYS commits **`it.Status = StatusDelivered`** alongside `ConsoleSurfacedAt`, `MobileQueuedAt`, `FrontDeskDeliveredAt`, `FrontDeskDeferred`, and `EditorialVerdict`, and invokes `RecordReportedBatch`! Because `Status` is now `StatusDelivered`, `DispatchPendingInterrupts` **NEVER re-runs corroboration or Stage C** on future 15s ticks!
2. **Pass 2 — Dedicated Lightweight `outbox.DispatchDeferredFrontDesk` Catch-Up:**
   - Runs at the end of `kernel.DispatchOutboxToFrontDesk` **ONLY when `hasFD && HasReachableLSSession`**.
   - Under `RankOutbox`, selects items matching `it.Tier == TierInterrupt && it.Status == StatusDelivered && it.FrontDeskDeferred && it.FrontDeskDeliveredAt == ""` (note: if the user already acted/resolved/snoozed on Console or Mobile, `RecordDecisionOutcome` changed `Status` and cleared `FrontDeskDeferred = false`, preventing stale catch-up!). Items older than `24h` clear `FrontDeskDeferred = false` cleanly.
   - Delivers unlocked to `fd.ConversationID` via `DeliverMessageToSession` (**skipping `VerifyPendingInterrupt`, Stage C, and Mobile enqueue completely!**), and under `RankOutbox` commits `FrontDeskDeliveredAt = nowStr`, `FrontDeskDeferred = false` (or increments bounded `DeferredDeliveryAttempts` backoff up to 5 without ever reverting `Status` or re-triggering Stage C/Mobile).
   - Quiet-exempt bridges (`respect_quiet_hours: false`) continue checking `InQuietHoursForVault` and filter `it.MobileQueuedAt == ""` to prevent double-pushing.

#### 3.6.3 Console Micro-UX & Hardened Actions (extending `POST /api/outbox/act` + `pulse.ExecuteDecisionWithContext`)
- **Conclusion-First Card + Absolute Deadline Chip (`<time datetime="...">`) + `Ready: <Action>` Badge:** Clicking expands `<vault>/memory/outbox/briefs/<id>.html` inside a script-free viewer (`CSP: script-src 'none'`).
- **In-Place Live Updates (`Updates (N)`):** Matching provenance-partitioned deltas append a deduplicated `BriefUpdate` and re-render `<id>.html` in place — zero duplicate cards.
- **1-Click `Approve & Execute` (Decoupled Daemon vs. CLI Trust Boundary):** Console `POST /api/outbox/act` (CSRF + loopback + `VC-10`, protected from loopback `curl` via `policy.go:177` `rsi_apply` covering `/api/(?:approve|reject|outbox/act|approvals/restage)`) invokes `pulse.ExecuteDecisionWithContext` with `DecisionSourceDaemonHTTP` → `approvals.ApproveFromTrustedDaemon` (`0` LLM tokens). Any CLI `hq outbox act` call passes `DecisionSourceCLI` → `approvals.ApproveFromCLI` (requiring `--cap`, never raw `ApproveProposal`), and `hq outbox act` is hard-blocked in both `PreToolUse` and `cmd/hq/proactive_cli.go` for `[Auto]`, subagent, tainted, and `TaintedOrigin` callers (`PR-3`).
- **`Resolve` + 5-Second Undo Toast (`ActionUndoResolve`, Console `DecisionSourceDaemonHTTP`-only):** Soft-transitions to `acted_handled` with a 5s reversible undo button and collapsible `Resolved (48h)` drawer.
- **Snooze (Fixed or Typed `0`-Token `WakePredicate`):** `2h`, `Tomorrow 9 AM`, `Next week`, or structured wake predicate (`On reply`, `On CI status change`, `On PR review`, `On workspace change`, mandatory `7d` fallback TTL, gated by `PR-5` healthy-connector check).
- **`Not Useful → why?` Popover (`ActionNotUseful`, Console `DecisionSourceDaemonHTTP`-only):** Quick tags (`Already handled`, `Too noisy`, `Wrong timing`) + optional free-text note passed in the live authenticated POST body (`caller.UserNote`, never stored `opt.Reason` or `item.Title`) → writes sanitized `Avoid: <user_note>` to `rules/explicit.md` (`PR-4`; CLI callers rejected with `OUTBOX_ACT_CONSOLE_ONLY`).
- **`Open Ready Thread` (`ActionOpenReadyThread`, Console `DecisionSourceDaemonHTTP`-only):** Enforces `PR-2b` (trusted briefs open normal interactive task; tainted briefs open nonce-fenced `<= 1,200`-rune passive summary with explicit human steer and `ActiveTask.TaintedOrigin = true` locking policy/trigger/ledger edits including `tasks.json`, blocking `hq spawn`/`adopt`/`claim-desk`/`release-desk`/`ideas promote --spawn`/`outbox act`/`subagent --parent=<other>`/`agentapi`/`run_workflow`/`manage_subagents`/`schedule`/`swarm`, and enforcing explicit `TaintedOriginFloorRuleIDs` across all 9 built-in default rules including `forge_git` & `pr_merge`).

---

### 3.7 Pillar 6 — Closed-Loop Outcome Grading, Orphan GC & Zero-Exception `AF_UNIX` Sidecar Sandbox Hardening

#### 3.7.1 Nightly Outcome Grader & Artifact Verification (`internal/rsi/outcome_grader.go`, `internal/outbox/artifacts.go`)
- Runs once nightly during `sleep-consolidate` as **one batched zero-tool `quick`-tier `ls_gate.go` call** covering up to `10` recently closed `OutboxItem` briefs (~4k Flash tokens/night), classifying:
  - `OutcomeGrade`: `high_value_completed` | `useful_info_only` | `partially_helpful` | `ignored_or_abandoned` | `user_corrected_or_rejected` | `false_positive_or_stale`
  - `FailureStage`: `none` | `mining` | `title_hook` | `timing` | `work_ahead` | `briefing`.
- Deterministic Ring-0 artifact verifier checks linked proposal/offer outcomes (`approved_and_executed` vs `rejected` vs `expired_unused` vs `superseded`), emits non-PII counters to `internal/obs/metrics`, and feeds `hq rsi eval` ([RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md)) + bounded `hq rules set-learned --body-b64=<b64>` distillation.

#### 3.7.2 Reverse LS Orphan GC & Soft Wrap-Up (`internal/kernel/reconcile.go`)
- Heartbeat inspects active `[Auto]` conversations against `GetAllCascadeTrajectories` (with an `updateTime`-keyed tail cache so idle ticks issue `0` trajectory RPCs):
  - Sends a single soft wrap-up message when an `[Auto]` worker crosses `80%` of its lease `max_runtime` so it checkpoints cleanly before hard RFC-0033 lease fencing.
  - Enqueues RFC-0016 sidebar archive for orphaned `[Auto]` cascades older than `2h` whose event is terminal (`done`/`dropped`), never touching Front Desk, pinned, or interactive threads.

#### 3.7.3 Zero-Exception `AF_UNIX` Sidecar Sandbox Hardening (`agy-hq-console`)

Primary-source inspection and live compiled `hq sidecar console` → `hq daemon` probes revealed **seven concrete runtime blockers** in the existing `agy-hq-console` sidecar stack that ALL must be resolved together for Linux sidecar sandboxing (`"sandbox": {}`):
1. **Live `VC-10` `X-Forwarded-For` HTTP 403:** `internal/extension/sidecar.go:203-208` uses `httputil.NewSingleHostReverseProxy(targetURL)` with `rp.Director` (no `rp.Rewrite`), so Go automatically injects `X-Forwarded-For: 127.0.0.1` — causing `internal/webui/webui.go:597` (`HasForwardedProxyHeaders` in `internal/webui/calls.go:18`) to reject **every** proxied request with `HTTP 403 Forbidden (VC-10)`! (`main.mjs:223` similarly passes through incoming `x-forwarded-*` headers.)
2. **Pre-Dispatch Refused Vault/appDataDir I/O in `cmd/hq/main.go:31-45` & `cmd/hq/extensions_cli.go:914,918`:** Before reaching `runSidecarCLI`, `cmd/hq/main.go` unconditionally calls `vault.ResolveRoot()`, `vault.ResolveVaultDirWithSource()` (reading refused `appDataDir/hq/config.json`), `beginCLITelemetry`, `BackfillFrontDeskProjectID`, `RecordLiveLSSession`, and `denyIfCallerFailClosed`, and `extensions_cli.go:914,918` runs `denyIfCallerTainted` and defaults `--supervise=true`!
3. **Go vs. Node Entrypoint & TCP `:4242`:** `.agents/plugins/agy-hq/sidecars/agy-hq-console/sidecar.json` runs `sh launch.sh` → Go `hq sidecar console` (`sidecar.go:192-217`, raw TCP `127.0.0.1:4242`) and falls back to `main.mjs` (also TCP `:4242`).
4. **Outside-Root Symlink & Unbundled Standalone Binary:** `internal/plugin/plugin.go:626-635` creates `${PLUGIN_ROOT}/bin/hq` as an `os.Symlink` to `~/.local/bin/hq` (unreachable under `"sandbox": {}`), standalone sidecar mode (`plugin.go:814-821`, `~/.gemini/config/sidecars/agy-hq-console`) never bundles `hq` inside the sidecar folder at all, and `launch.sh:14-19` probes outside-root/refused paths (`$SCRIPT_DIR/../../../../../bin/hq`, `$SCRIPT_DIR/../../bin/hq`, `$HOME_DIR/.local/bin/hq`).
5. **`hostpaths.Roots` Missing Sidecar/Plugin Data Dirs & `sun_path` Cap:** `internal/hostpaths/hostpaths.go:15-24` lacks `PluginDataDir`/`SidecarDataDir`, standalone mode sets `ANTIGRAVITY_EXECUTABLE_DATA_DIR` without `PLUGIN_DATA`, and POSIX `AF_UNIX` `sockaddr_un.sun_path` caps at **108B Linux / 104B macOS**.
6. **Refused `preload.js` / `config.json` Probes:** Both `sidecar.go:84-96` and `main.mjs:27-45,97-110` probe refused `configDir`/`appDataDir` paths.
7. **In-Sidecar Daemon Spawning:** Both `sidecar.go:111-178` and `main.mjs:135-209` invoke `systemctl`/`launchctl`/`hq daemon`, which fail under sandbox isolation.

**Complete Zero-Exception Hardened Design:**
1. **Pre-Vault Sidecar Fast-Path (`cmd/hq/main.go:29` + `cmd/hq/extensions_cli.go:908-932`):**
   - Dispatch `if os.Args[1] == "sidecar" { runSidecarCLI(os.Args[2:]); return }` at `cmd/hq/main.go:29` **BEFORE** `vault.ResolveRoot()`, `ResolveVaultDirWithSource()`, `beginCLITelemetry`, `BackfillFrontDeskProjectID`, `RecordLiveLSSession`, and `denyIfCallerFailClosed` (`+3` LOC, well inside `H5-F`'s `615` LOC ceiling).
   - Refactor `runSidecarCLI(args []string)` in `cmd/hq/extensions_cli.go:908-932` to require **zero `vaultDir`**, remove `denyIfCallerTainted`, default **`--supervise=false`**, add `--socket=<path>`, and perform **zero** Vault / `appDataDir` / `configDir` reads or writes.
2. **Canonical Short Socket Name (`c.sock`), `hostpaths.Roots` Discovery & `sun_path` Guard (`internal/hostpaths/hostpaths.go`, `internal/webui/console_socket.go`):**
   - Extend `hostpaths.Roots` with `PluginDataDir string` (`json:"pluginDataDir,omitempty"`, captured from `PLUGIN_DATA` / `HQ_PLUGIN_DATA_DIR` in `PersistFromLiveEnv`, defaulting to `filepath.Join(appDataDir, "plugin_data", "agy-hq")`) and `SidecarDataDir string` (`json:"sidecarDataDir,omitempty"`, defaulting to `filepath.Join(appDataDir, "sidecar_data")`).
   - Use canonical short filename **`c.sock`** (6 chars) so paths fit comfortably under the 104/108-byte `sun_path` ceiling on standard hosts:
     - **Plugin sidecar mode:** `<PluginDataDir>/c.sock` (inside sandbox: `${PLUGIN_DATA}/c.sock` — bind-mounted read/write by default).
     - **Standalone sidecar mode (`plugin.go:814-821`, `PLUGIN_DATA` unset):** `<SidecarDataDir>/agy-hq-console/data/c.sock` (inside sandbox: `${ANTIGRAVITY_EXECUTABLE_DATA_DIR}/c.sock` — also bind-mounted read/write by default).
   - **`hq daemon` Dual-Listener (`cmd/hq/ops_cli.go`, `internal/webui/console_socket.go`):** Continues serving `127.0.0.1:4242` TCP (browser/CLI/`curl`) **and** binds `AF_UNIX` (`0600`, stale-socket cleanup on start, same `webui.NewHandler` + CSRF + `VC-10` host check) on active canonical socket path(s) whose parent directory exists and passes `len(sockPath) <= 100`. Records active listener path(s) in `<vault>/private/runtime/console_socket.json` (`0600`) for `hq doctor`.
   - **Deep-Home `sun_path` Overflow Fallback (`len(sockPath) > 100`):** Refuses silent `ENAMETOOLONG` failure, logs a clear `hq doctor` diagnostic, and supports an explicit short path `<home>/.cache/agy-hq/c.sock` (strictly outside `appDataDir`, `configDir`, private `/tmp`, and `/run/user` which triggers sandbox credential-overlap warnings) with a single opt-in `read_write_paths` entry (`0` network exceptions).
3. **`VC-10`-Compliant `rp.Rewrite` + `AF_UNIX` Transport Across BOTH Go `sidecar.go` AND Node `main.mjs`:**
   - **Go `hq sidecar console` (`internal/extension/sidecar.go:192-218`):** Add `ConsoleSidecarOptions.SocketPath` resolving purely from env: `HQ_DAEMON_SOCK` → `${PLUGIN_DATA}/c.sock` → `${ANTIGRAVITY_EXECUTABLE_DATA_DIR}/c.sock` (falling back to TCP `127.0.0.1:4242` only when unsandboxed/no socket exists). Configure `rp.Transport` with `DialContext: func(ctx, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", socketPath) }`. **Replace `httputil.NewSingleHostReverseProxy` + `rp.Director` with `&httputil.ReverseProxy{ Rewrite: ... }`** (explicitly NOT calling `pr.SetXForwarded()`, setting `pr.SetURL(targetURL)`, `pr.Out.Host = "127.0.0.1:4242"`, and deleting `"X-Forwarded-For"`, `"Forwarded"`, `"Cf-Connecting-Ip"`, `"Cf-Ray"`, and `"Tailscale-User-Login"` from `pr.Out.Header`) — guaranteeing `HTTP 200` through `webui.go:597` (`HasForwardedProxyHeaders`) while keeping `VC-10` public-tunnel defense 100% intact!
   - **Node fallback (`main.mjs`):** Identical env probe order (`HQ_DAEMON_SOCK` → `join(PLUGIN_DATA, 'c.sock')` → `join(ANTIGRAVITY_EXECUTABLE_DATA_DIR, 'c.sock')` → unsandboxed `127.0.0.1:4242`) using `http.request({ socketPath, headers: cleanHeaders })` with `host: '127.0.0.1:4242'` and all 5 `VC-10` forwarding headers explicitly stripped.
   - **Zero Refused `configDir`/`appDataDir` Probes:** Delete `configDir`/`appDataDir` `preload.js` reads in `sidecar.go:84-96` and `main.mjs:97-110` (plus `resolveDefaultCwd()` reading `appDataDir/hq/config.json` in `main.mjs:27-45`). Serve embedded `fallbackPreloadJS` directly (checking only `filepath.Join(scriptDir, "preload.js")` inside the sidecar/plugin folder if present).
4. **Self-Contained Regular-File `bin/hq` in BOTH Plugin & Standalone Modes + Sandbox-Clean `launch.sh` (`internal/plugin/plugin.go:626-635,814-821`, `launch.sh`):**
   - **Plugin mode:** Replace `os.Symlink` in `ensureConvenienceBinSymlink` (`plugin.go:626-635`, renamed `ensureBundledPluginBinary`) with atomic regular-file copy (`copyFileMode(targetBin, dst, 0o755)`) into `${PLUGIN_ROOT}/bin/hq`.
   - **Standalone sidecar mode (`plugin.go:814-821`):** Also copy a regular executable (`0755`) into `<consoleSidecarDir>/bin/hq` (`~/.gemini/config/sidecars/agy-hq-console/bin/hq`, inside the sidecar's own execution folder!).
   - **`launch.sh` (parity-synced with `templates/sidecars/agy-hq-console/launch.sh` under Gate `H5-D`):** Probe **ONLY** sandbox-contained paths in order: (1) `${HQ_BIN_PATH}` override, (2) `$SCRIPT_DIR/bin/hq` (standalone bundled binary), (3) `${PLUGIN_ROOT:+$PLUGIN_ROOT/bin/hq}` (plugin bundled binary), and otherwise `exec node "$SCRIPT_DIR/main.mjs"` directly — **removing all outside-root/refused probes** (`$SCRIPT_DIR/../../../../../bin/hq`, `$SCRIPT_DIR/../../bin/hq`, `$HOME_DIR/.local/bin/hq`, `/opt/homebrew/bin/hq`, `/usr/local/bin/hq`).
5. **Zero-Exception `sidecar.json` & No In-Sidecar Daemon Spawning (`H5-D` Parity):**
   - Declare minimal `"sandbox": {}` in `.agents/plugins/agy-hq/sidecars/agy-hq-console/sidecar.json` (byte-identical to `templates/sidecars/agy-hq-console/sidecar.json`) — **ZERO `allowed_http_hosts`, ZERO `allow_unrestricted_network`, ZERO `allow_unrestricted_rpcs`, ZERO `disable_sandbox`**.
   - Remove `systemctl`/`launchctl`/`hq daemon` subprocess spawning from `sidecar.go` (`SuperviseDaemon` default `false`) and `main.mjs`; daemon lifecycle stays strictly in `hq daemon install`, `hq doctor --fix`, and `SessionStart` (outside the sidecar sandbox). Render a clean non-crashing diagnostic card (`hq daemon start` / `hq doctor`) when `c.sock` is unavailable.
   - Add a `sidecar-sandbox` readiness check to `internal/doctor/doctor.go` and **empirically verify under Linux sidecar sandbox + `sidecar.log` zero-denial inspection** during Phase 2D before marking complete.

---

## 4. Token, Latency & Quota Economics

| Component | Frequency (Active Workday) | Daily Spawns / Calls | Est. Tokens / Day | Quota Cap & Guardrail |
|---|---|---|---|---|
| **Plane 1 + 2 (`radar`, `calendar_sync`, `watcher`, `pulse`, `Stage A`)** | Every `15m` (`→ 45m` quiet; `0` during `4h` idle / OOO) + `30m` calendar cache + `<= 2ms` `Stop` touch | `0` spawns | **`0`** | `0` LLM cost; `429` cooldowns protect external APIs |
| **Stage B: Provenance-Scoped Prep (`inbox-triage` + `work-ahead-prep`)** | Only on deltas `>= MinPrepScore (45)`, batched per scope | `4–10` spawns (`quick`/`routine`) | `~100–200k` Flash | `proactive.max_daily_prep_spawns: 12` (sub-cap within `quota.max_daily_spawns`); `max_active_prepared: 10` |
| **Stage C: Hidden Zero-Tool Editorial Gate (`ls_gate.go`)** | Only on non-critical, non-`<24h`-deadline `TierInterrupt` | `3–8` 1-turn calls (`~1–2s` each) | `~12k` Flash | Exempt from `max_daily_spawns`; own `proactive.max_daily_gate_calls: 30` cap; `customizationDiscoveryConfig` + all-3-hook short-circuit ensures `0` rules/tools/Vault injection |
| **Nightly Batched Outcome Grader** | `1×` nightly inside `sleep-consolidate` (`<= 10` closed briefs) | `1` 1-turn call | `~4k` Flash | Single batched prompt; skipped if `0` closed briefs |
| **UI Actions (`Approve`, `Snooze`, `Resolve`, `Undo`, `Not Useful`)** | Per human click | `0` calls | **`0`** | Pure Ring-0 Go execution (`< 15 ms` local over `c.sock`) |
| **Total Incremental Budget** | Active workday (0 on idle/OOO days) | `4–10` spawns + `4–9` tiny gates | **`~115–220k` Flash tokens/day** | Less than `20%` of one heavy coding turn |

---

## 5. Concrete Day-in-the-Life Walkthroughs (Home vs. Enterprise Pack)

### 5.1 Home Workstation (macOS / Linux — Gmail + Calendar + GitHub + Local Git)
- **07:00 AM (Adaptive Morning Warmup):** User typically starts at `08:30`; untainted `radar.RefreshCalendarCache` queries `schedule_slots` (`sensitivity: "high"`, `prestage: false`, `ItemsPointer` + wire-compatible `ItemProjectFields` stripping `description` & attendee `comment`) and confirms no `outOfOffice` slot in `memory/pulse/calendar_cache.json`. `hq daemon` wakes from `4h` overnight idle sleep, runs `0`-token `watcher` (`gmail` + auto-discovered `github` multi-view `poll_reviews` / GraphQL `poll_authored_prs` / `poll_assigned_issues`), `pulse`, and `radar`. One authored GitHub PR (`thread_key: org/repo/pull/42`, previously acked at `ci_state: PENDING`) transitions to `ci_state: FAILURE` in `poll_authored_prs`'s single GraphQL query, emitting a fresh state-qualified `item_id` (`org/repo/pull/42@ci:FAILURE:rd::at:...`) past `AckedItemIDs`; Stage A scores it `75` (`top_of_mind` repo match `+30`, `ci_state == "FAILURE"` `+30`, open authored PR `+15`). Daemon pre-stages the PR description (`@root:<updatedAt>`) + expanded nested `comments[]` (`ChildItems`, `bounded_id:128` dynamic `HeadItemID`) via `resolveCLIVerbAndParams` → `read_pr` into a Context Bundle. Stage B runs quarantined `inbox-triage` (`ProfileQuarantinedReader`), submits via `strictArgv`-safe `hq outbox add --prep-b64=<b64>` (validated by `cmd/hq/proactive_cli.go`'s Ring-0 scope & `approvals.LoadPending` checks), clears Stage C (`surface`), and `DispatchPendingInterrupts` commits `StatusDelivered` + `ConsoleSurfacedAt` placing the brief at the top of `HQ Console`.
- **08:35 AM (Desktop Open):** User opens Antigravity. `SessionStart` Zone 2 injects `Live Top-of-Mind Radar` + `Prepared Queue: 1 ready — open HQ Console`. Front Desk chat stays completely clean. User opens `HQ Console` (served over `${PLUGIN_DATA}/c.sock` via pre-Vault sandboxed `hq sidecar console` using `rp.Rewrite` with zero `X-Forwarded-For` `VC-10` rejections), reads the expanded brief in 10 seconds, clicks **`Open Ready Thread`** with steer *"fix the failing test"* (`ActiveTask.TaintedOrigin = true` blocks `config.yaml`/`triggers.yaml`/`tasks.json` edits and `hq spawn`/`subagent --parent=<other>`/`outbox act`/`run_workflow`/`agentapi` escapes, enforces `TaintedOriginFloorRuleIDs` `hq propose` across all 9 built-in default rules including `forge_git` & `owned_repos`, while allowing full local editing and tests in an isolated worktree).
- **02:15 PM (Active Workday — In-Place Update & 0-Token Approve):** An email arrives matching an active `WaitingOn` goal asking to reschedule tomorrow's 3 PM call. Stage B reads the pre-staged thread + low-sensitivity `freebusy` (zero meeting titles/attendees leaked!), stages a `participant_lock` reply via `hq offer stage`, and submits a `PreparedBrief` (including `title`, `summary`, `decisions`, and `proposalIds`) via `--prep-b64`. Stage C passes (`surface`). Ten minutes later, a follow-up email on the **same** Ring-0-verified `(Connector, Account, ThreadKey)` clarifies the room link — `outbox.Add` executes its provenance-partitioned `--update-existing` path *before* `EvaluateDelivery` cooldowns, appending an in-place `Updates (1)` entry to the existing Console card (no duplicate and no push spam!). User clicks **1-Click `Approve & Execute`** in Console → Go verifies SHA-256 + live `InspectThread` (`ExpectedHeadItemID`) and sends via `ApplyOfferPayload` → `resolveCLIVerbAndParams` in `0` LLM tokens.
- **06:45 PM (Laptop Closed / Away > 10m):** Desktop Antigravity is closed (`!HasReachableLSSession`) while `front_desk.json` remains leased. `hq daemon` keeps polling `0`-token monitors and `calendar_cache.json`; a `<24h` deadline `pulse` alert passes Stage C's degraded fallback. `DispatchPendingInterrupts` immediately commits `StatusDelivered` + `ConsoleSurfacedAt` + `MobileQueuedAt` (pushing straight to mobile bridge without LS retries!) and sets `FrontDeskDeferred = true` only if `needFrontDesk`. If the user acts via 1-tap `Snooze → Tomorrow 9 AM` on mobile (`0` tokens), `RecordDecisionOutcome` clears `FrontDeskDeferred = false` so desktop never replays a stale card upon reopening.

### 5.2 Enterprise Extension Pack (Same Core + SHA-256-Pinned `hq-extension.json` Pack)
- The user installs a companion enterprise pack registering connectors for `chat` (`list_rooms` + 4-tier `room_priority`), `code_review` (`poll.views: ["incoming", "outgoing"]` + `ChildItems` comment expansion), `issue_tracker` (`poll.views: ["assigned", "mentions"]`), `docs`, `calendar` (low-sensitivity `freebusy` + high-sensitivity `schedule_slots`), and a non-Git workspace provider ([RFC-0025](0025-pluggable-workspace-providers.md)).
- Zero core `agy-hq` Go changes are required:
  - `radar.RefreshTopOfMind` automatically ingests the pack's non-Git workspace status + owner-authored `outbound_signals`; `desktop_piggyback.go` (`DesktopPollNeeded`) keeps desktop-scoped `calendar_cache.json` fresh alongside low-sensitivity `freebusy` without exposing `schedule_slots` to tainted readers.
  - `room_priority` skips `P3` muted rooms and issues `0` message RPCs on quiet `P0`/`P1` rooms; a `429` on one room isolates only that room under `[15m, 30m, 60m]` cooldown while preserving its cursor (`PR-5`).
  - A reviewer comment on an active change matching today's Top-of-Mind topic pre-stages a Context Bundle, runs quarantined prep (`--prep-b64`), passes Stage C against `rules/explicit.md`, surfaces at the top of `HQ Console` with `[EXTERNAL]` confidentiality checks, and lets the user snooze with typed `WakePredicate { kind: "review_activity" }` or click `Not Useful → "Skip automated bot pings"` (writing `Avoid: Skip automated bot pings` to `rules/explicit.md`).

---

## 6. Alternatives Considered & Rejected

| Alternative | Why Rejected (Primary-Source Grounded) |
|---|---|
| **1. Separate `internal/workahead/state.json` store (`RankWorkAhead = 36`)** | Creates split-brain truth against `internal/outbox/` (`items.jsonl`, `Decisions`, `Corroboration`, `pulse.ExecuteDecision`, `internal/channels/`, `internal/rsi/`). Extending `OutboxItem` + off-row `briefs/<id>.{md,html}` eliminates an entire lock rank and unifies all surfaces for free. |
| **2. Quarantined `hq workahead submit --file=...` or raw `--title`/`--decisions-json` flags** | `--file=...` is physically impossible under `ProfileQuarantinedReader` (`pre_tool.go:404-431` blocks `write_file`, `strictArgv` blocks redirects/pipes), and live `hq hook pre-tool` probes proved `quarantine.go:185-267` `strictArgv` denies raw `--decisions-json`/`--in-short` carrying apostrophes (`Bob's`), `$500`, or `\n`. Folding `title`, `summary`, `decisions`, `proposalIds`, `evidence`, and `bodyMarkdown` into single base64 `--prep-b64=<b64>` on already-allowlisted `hq outbox add` passes `strictArgv` 100% without weakening quarantine. |
| **3. Mark full calendar event queries as low-sensitivity / pre-staged, or project only normalized `startAt`/`endAt` keys** | Live codebase audit proved 4 compounding breakages: (a) `authz.go:159` + `builtin_drivers.go:1790` expose any low-sensitivity query to prompt-injected quarantined workers, leaking meeting titles, attendees, and locations (violating `builtin_drivers.go:1623` & `PR-1`); (b) `stage.go:1032,1182,1342` auto-routes all low-sensitivity pre-staged queries into freebusy-only `extractTypedFreebusySlots(data["busy"])`; (c) `builtin_drivers.go:680-689` returns raw unmapped wire JSON (`{"events": [...]}` or `title`/`summary`/`start`/`end`), so projecting only `startAt`/`endAt` strips `start`/`end`/`summary` on live CLIs and `connector_test.go:598`; (d) `evalBuiltinGCalendar` mock mode unmarshals `mockObj.Events` as `[]NormalizedItem`, discarding `eventType`/`responseStatus`/`allDay`/`endAt`/`location`/`attendees`. Keeping `freebusy` as the sole low-sensitivity pre-staged query and locking `schedule_slots` to `sensitivity: "high"`, `prestage: false` with `ItemsPointer` (`items`/`events` fallback), wire-compatible `ItemProjectFields` (stripping `description` & attendee `comment`), `radar.RefreshCalendarCache` normalization, and raw mock map projection eliminates all 4 bugs cleanly. |
| **4. Auto-materialize `[Ready]` sidebar threads for tainted items, leave `hq outbox act` unguarded, or gate `TaintedOrigin` only via `CoreNonDisableablePackRules`** | Auto-materializing causes Cross-Session Taint Laundering; live probes proved: (a) `cmd/hq/proactive_cli.go:198-219` + `pulse/act.go:50-73` allowed `[Auto]`/`TaintedOrigin` callers to self-approve staged proposals via `hq outbox act` with zero `--cap` (and `policy.go:177` omitted `/api/outbox/act`); (b) `CoreNonDisableablePackRules` (`policy.go:59-67`) omits `forge_git` and `pr_merge`; (c) `tasks_cli.go:580-582` (`hq subagent --parent`), `pre_tool.go:482-484` (`run_workflow`), `proactive_cli.go:274` (`ideas promote --spawn`), and `pre_tool.go:644` (`tasks.json` shell write) all allowed `TaintedOrigin` escape. Decoupling `ExecuteDecisionWithContext` (`DecisionSourceDaemonHTTP` vs fail-closed `DecisionSourceCLI`), defining explicit `TaintedOriginFloorRuleIDs` (all 9 built-in default rules + built-in regexes), forcing `*parentConv = callerConv`, and closing every spawn/ledger/API vector makes `PR-2b`/`PR-3`/`PR-4` watertight. |
| **5. Run Stage C Editorial Gate *before* Stage B on raw subjects, or omit `HandlePreToolUse` Layer-2 short-circuit** | Judging raw subjects drops urgent items behind vague subjects and passes fluff behind alarming subjects; omitting `HandlePreToolUse` allows tool execution if a host ignores `toolConfig`. Running Stage C on `TierInterrupt` promotion with `customizationDiscoveryConfig` + `effectiveGrants.deny` + `internal_gates/<id>` short-circuit across ALL 3 hooks (`SessionStart`, `PreToolUse` deny-all, `Stop`) achieves watertight isolation at ~3–8 tiny calls/day. |
| **6. Keep `httputil.NewSingleHostReverseProxy` `Director`, `cmd/hq/main.go` pre-dispatch Vault reads, or TCP `:4242` with sandbox exceptions** | Live probes proved `rp.Director` injects `X-Forwarded-For` triggering `HTTP 403 (VC-10)` on every proxied request, `cmd/hq/main.go:31-45` touches refused `appDataDir/hq/config.json` and Vault telemetry before `runSidecarCLI`, and outside-root symlinks/probes break under `"sandbox": {}`. Pre-Vault `sidecar` fast-path + `rp.Rewrite` (stripping `X-Forwarded-*`) + dual-listener `c.sock` + regular-file bundled `bin/hq` (plugin & standalone) + embedded `preload.js` achieves zero network/path exceptions. |
| **7. Always-on 24/7 multi-agent coordinator swarm or Turn-2 LLM approval execution** | High continuous token burn + severe security regression. Stage A `0`-token scoring + presence/OOO sleep + targeted Stage B prep + ~12k/day Stage C + `0`-token Ring-0 Go approval achieves cross-source proactivity at `< 20%` of one heavy coding turn/day. |

---

## 7. Migration, Compatibility & `H5-F` File Placement (`v14 → v15`)

- **Vault Schema `v14 → v15` (`internal/vault/migrate.go`):** Non-destructive migration creating:
  - `<vault>/memory/radar/` (`top_of_mind.json`, `presence.json`),
  - `<vault>/memory/outbox/briefs/` (`0700`, companion sanitized `.md`/`.html` brief artifacts),
  - `<vault>/memory/rules/` (`explicit.md`, `learned.md` — seeded empty with header comments),
  - `<vault>/private/watch_stage/bundles/` (`0700`, covered by existing `private/watch_stage/.gitignore`),
  - `<vault>/private/runtime/internal_gates/` (`0700`, ephemeral Stage C gate UUID markers).
- **Backward Compatibility:** All new `connector.json`, `pulse.CalendarSlot`, `kernel.ActiveTask`, and `OutboxItem` fields are optional (`omitempty`); existing connectors, `hq pulse` detectors (`D1`–`D10`), and `hq outbox act` work with zero config changes. `proactive.work_ahead_enabled` defaults `true` with an explicit `false` kill switch in `<vault>/config.yaml`.
- **`H5-F` Monolith Ceiling Compliance (`internal/ci/slop.go:55-61`):**
  - `internal/kernel/kernel.go` (ceiling `2015`, currently `1963` LOC): `<= 2` LOC additive `TaintedOrigin bool` field on `ActiveTask`; add new `internal/kernel/ls_gate.go` & `internal/kernel/reconcile.go`.
  - `cmd/hq/main.go` (ceiling `615`, currently `542` LOC): `<= 7` LOC total (3-line pre-Vault `sidecar` fast-path at line `29` + `radar`/`rules` dispatch); add new `cmd/hq/radar_cli.go`.
  - `internal/hooks/hooks.go` (ceiling `415`): untouched; add new `internal/hooks/truncate.go` + surgical calls in `session_start.go` / `stop.go` / `pre_tool.go`.
  - `internal/webui/webui.go` (ceiling `1115`): `<= 2` LOC route registration; add new `internal/webui/prepared_http.go` & `internal/webui/console_socket.go`.
  - `internal/kernel/workspace_lifecycle.go` (ceiling `1075`): untouched.

---

## 8. Phased Implementation Plan (Phase 2 — After Approval)

- **Phase 2A — Poll Resilience, Multi-View `hq-connector/v1`, `jsonmap` + `ApplyOfferPayload` Extensions, Dynamic `ListConnectors`, Anti-Truncation & Home `github` Starter:**
  - `internal/connector/{manifest.go,builtin_drivers.go,jsonmap.go}`, `internal/watcher/{resilience.go,room_priority.go,watcher.go}`, `internal/hooks/truncate.go`, `templates/connectors/github/connector.json`.
  - Ships `rate_limited` (`429`) escalating `CooldownUntil`, `channel_kind`, dynamic `templates.FS` scanning in `ListConnectors`, isolated multi-view `poll.views`, `jsonmap` `trim_prefix`/`trim_suffix`/`bounded_id:128`/`template`/`meta_pointers` + `ChildItems` nested `comments[]` expansion (dynamic `@root:<updatedAt>` or sanitized comment head `ItemID` satisfying both `watcher.reValidItemKey` & `connector.reStrictScalarVal`), shared `resolveCLIVerbAndParams` (`verb_routes` + validated `param_prefixes`) called by BOTH `evalJSONMapConnector` and `ApplyOfferPayload`, `evalJSONMapConnector` `AuthenticatedParticipants` population (unlocking offline `hq offer stage` under `participant_lock: true`), `room_priority` delta cache, degraded cursor preservation, explicit `Truncated`/`HasMore` markers, `watcher.exclude_patterns`, `poll_audit.jsonl`, and the pure-declarative home `github` connector (distinct stable `thread_key` vs state/revision-qualified poll `item_id` so `AckedItemIDs` never drops CI/review changes + `gh api graphql` CI polling + `gh pr/issue view|comment`).
- **Phase 2B — Live Top-of-Mind Radar, High-Sensitivity Calendar Cache & Presence/OOO Scheduler (`internal/radar/`):**
  - `internal/radar/{radar.go,presence.go,calendar_sync.go}`, `internal/pulse/pulse.go` (extended `CalendarSlot` + `D1` declined/OOO skip), `templates/connectors/gcalendar/connector.json` (`schedule_slots` with `sensitivity: "high"`, `prestage: false`, wire-compatible `item_project_fields`), `internal/connector/{manifest.go,builtin_drivers.go}` (`QuerySpec.{ItemsPointer,ItemProjectFields}` + `QueryContext` `items`/`events` list projection & attendee `comment` stripping + `evalBuiltinGCalendar` raw `schedule_slots`/`events` mock projection), `internal/watcher/desktop_piggyback.go` (`DesktopPollNeeded` staleness hook), `internal/store/store.go` (`RankRadar = 33`), `internal/ci/{slop.go,harness.go}` (`lockRankedVaultJSONFiles` + `validHQTopSubcmd`), `internal/vault/migrate.go` (`v14 → v15`), `internal/hooks/{stop.go,session_start.go,pre_tool.go}`, `cmd/hq/{main.go,ops_cli.go,radar_cli.go}`.
  - Ships `<= 2ms` `Stop` touch (`redact.ScrubForUntrustedOutput`) + `15m` daemon refresh, `outbound_signals`, `30m` untainted metadata-only `calendar_cache.json` producer (keeping `freebusy` as the sole `low`+`prestage` query), Zone-2 `<= 550 B` injection above Facts, `4h` idle sleep, Calendar OOO suppression, adaptive morning warmup, and quiet-streak jitter.
- **Phase 2C — Unified Prep-First Pipeline, Context Bundles, Hidden Zero-Tool Gate, Hardened `proactive_cli.go` & `ExecuteDecisionWithContext`, `PR-2b` & 3-Layer `PR-4` Split Rules:**
  - `internal/proactive/{score.go,brief_html.go,rules.go}`, `internal/outbox/{outbox.go,decisions.go,dispatcher.go}`, `internal/offer/offer.go` (exported `VerifyTaintedThreadScope`), `internal/approvals/{approvals.go,policy.go}` (`LoadPending`, `TaintedOriginFloorRuleIDs`, `policy.go:177` `/api/(?:approve|reject|outbox/act|approvals/restage)`), `cmd/hq/{proactive_cli.go,tasks_cli.go,radar_cli.go}`, `internal/pulse/{pulse.go,act.go}` (`DecisionCallerContext` / `ExecuteDecisionWithContext`), `internal/webui/living_spaces_http.go` (`DecisionSourceDaemonHTTP`), `internal/watcher/stage.go` (Context Bundles), `internal/kernel/{kernel.go,ls_gate.go}`, `internal/hooks/{pre_tool.go,noprompt.go,dream_guard.go,session_start.go,stop.go}`, updated `.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md` + `templates/skills/work-ahead-prep/SKILL.md`.
  - Ships Stage A scoring, `strictArgv`-immune self-contained `hq outbox add --prep-b64=<b64>` (`title`/`summary`/`decisions`/`proposalIds`) + `proactive_cli.go` Ring-0 tainted `(Connector, Account, ThreadKey)` & `approvals.LoadPending` `ProposalIDs` ownership verification, provenance-partitioned `--update-existing` pre-cooldown hook, decoupled `ExecuteDecisionWithContext` (zero-cap CLI self-approval closure + Console-only `ActionNotUseful`/`ActionOpenReadyThread`/`ActionUndoResolve`), single-source Ring-0 preview sync, `[EXTERNAL]` confidentiality check, pure-Go HTML sanitizer, Stage C hidden zero-tool LS gate (`customizationDiscoveryConfig` + `effectiveGrants.deny` + `internal_gates/<id>` top-of-hook short-circuit across **all 3 hooks**: `SessionStart`, `PreToolUse` fail-closed deny-all, `Stop` + fail-closed fallback), 3-layer `PR-4` `memory/rules` confinement (`protectedStores` + `reAutoLedgerShell` + `handlePreToolRunCommand` `hq rules`/`hq outbox act` gating + `runRulesCLI` `IsSleepConsolidateAutoAttempt` guard), complete `PR-2b` `ActiveTask.TaintedOrigin` containment (policy/trigger/`tasks.json` self-tamper lock + `hq spawn`/`adopt`/`claim-desk`/`release-desk`/`ideas promote --spawn`/`outbox act`/`subagent --parent=<other>`/`agentapi`/`run_workflow`/`manage_subagents`/`schedule`/`swarm` block + explicit `TaintedOriginFloorRuleIDs` covering all 9 built-in default rules), and typed `0`-token `WakePredicate`.
- **Phase 2D — Single-Gravity Console Feed, Unified Headless Dispatch & Zero-Exception `AF_UNIX` Sidecar Sandbox Hardening:**
  - `internal/webui/{prepared_http.go,console_socket.go}`, `internal/webui/assets/console.html`, `internal/kernel/events_dispatch.go`, `internal/outbox/dispatcher.go` (`DispatchDeferredFrontDesk`), `internal/channels/`, `internal/hostpaths/hostpaths.go`, `internal/plugin/plugin.go` (regular-file `bin/hq` bundling in both plugin & standalone modes), `internal/extension/sidecar.go` (`rp.Rewrite` `VC-10` `X-Forwarded-For` stripping + `AF_UNIX` transport), `cmd/hq/{main.go,extensions_cli.go}` (pre-Vault `sidecar` fast-path + `--supervise=false`), `.agents/plugins/agy-hq/sidecars/agy-hq-console/{launch.sh,main.mjs,sidecar.json}` + `templates/sidecars/agy-hq-console/`, `internal/doctor/doctor.go`.
  - Ships top-of-Console **"Prepared for You"** feed (`0`-token Approve, `Open Ready Thread` with `PR-2b`, 5s Undo, typed `WakePredicate` snooze, `Not Useful → why?`, in-place `Updates (N)`), unified vacant/leased `DispatchPendingInterrupts` (`StatusDelivered` single-pass commit + `when_away` mobile push) + `DispatchDeferredFrontDesk` catch-up pass, and zero-exception `AF_UNIX` `c.sock` sidecar sandbox compliance verified under live Linux sidecar sandbox (`HTTP 200` past `VC-10` + zero `sidecar.log` denials).
- **Phase 2E — Nightly Outcome Grading, Artifact Verification & LS Orphan GC:**
  - `internal/rsi/outcome_grader.go`, `internal/outbox/artifacts.go`, `internal/kernel/reconcile.go`.
  - Ships single batched nightly zero-tool Outcome Grader + proposal/offer outcome verifier feeding `hq rsi eval` and `hq rules set-learned --body-b64`, plus `80%`-lease soft wrap-up and `> 2h` orphan `[Auto]` cascade GC.

---

## 9. Test Plan

### Unit & Contract Tests
- `internal/radar/*_test.go`: `Stop` `O(1)` incremental update (`redact.ScrubForUntrustedOutput` secret stripping, log-dump filtering), `15m` cross-source weighting, `RefreshCalendarCache` untainted `schedule_slots` (`sensitivity: "high"`, `prestage: false`, `ItemsPointer` `items`/`events` resolution, wire-compatible `ItemProjectFields` retaining `title`/`summary`/`start`/`end`/`start.dateTime`/`start.date` while stripping `description` & attendee `comment`, `evalBuiltinGCalendar` raw `schedule_slots`/`events` mock projection, proving `ProfileQuarantinedReader` is hard-blocked on `schedule_slots` while `freebusy` stays `low`+`prestage`), `4h` idle sleep, Calendar OOO suppression, first-meeting non-declined warmup, quiet-streak backoff, and `HQ_STRICT_LOCK_RANK=1` checks.
- `internal/connector/*_test.go` & `internal/watcher/resilience_test.go`: dynamic `templates.FS` `ListConnectors` discovery (`github`), `jsonmap` `trim_prefix`/`trim_suffix`/`bounded_id:128`/`template`/`meta_pointers` + `ChildItems` nested `comments[]` expansion & dynamic `@root:<updatedAt>` / sanitized comment head `ItemID` (proving **every** emitted `item_id` and `thread_key` matches both `watcher.reValidItemKey` and `connector.reStrictScalarVal`, and proving `poll_authored_prs` emits a new `item_id` past `AckedItemIDs` on `PENDING → FAILURE` even when `updatedAt` is unchanged!), shared `resolveCLIVerbAndParams` (`verb_routes` + `param_prefixes`) verified in BOTH `evalJSONMapConnector` AND `ApplyOfferPayload` (`offer:comment` → `comment_pr`/`comment_issue` + `ExpectedHeadItemID` stale-head rejection on new comment), `evalJSONMapConnector` `AuthenticatedParticipants` offline `hq offer stage` under `participant_lock: true`, `429` → `rate_limited` escalating cooldowns, per-room & per-view partial-failure isolation, degraded cursor carry-forward (`PR-5`), `room_priority` `last_active_at` zero-RPC skip, `Truncated`/`HasMore` flags, `exclude_patterns`, and `poll_audit.jsonl` rotation.
- `internal/proactive/*_test.go`, `internal/outbox/*_test.go`, `internal/pulse/act_test.go`, `cmd/hq/proactive_cli_test.go`, `internal/hooks/pre_tool_test.go`, `internal/approvals/policy_test.go`: Stage A scoring + `ci_state == "FAILURE"`, `cmd/hq/proactive_cli.go` Ring-0 tainted `(Connector, Account, ThreadKey)` spoof rejection (`OUTBOX_PROVENANCE_SCOPE_VIOLATION`) and `approvals.LoadPending` unrelated `ProposalIDs` rejection (`PROPOSAL_PROVENANCE_MISMATCH`), provenance-partitioned `--update-existing` (`PROVENANCE_MISMATCH` on cross-trust target vs authorized same-thread update past `thread_cooldown`), `PrepCompleted == false` downgrade, `ProfileQuarantinedReader` `strictArgv` `hq outbox add --prep-b64` carrying `title`/`summary`/`decisions`/`proposalIds` with apostrophes/`$500`/`\n`/JSON (zero raw `--title`/`--decisions-json` needed; `write_file` denied), decoupled `pulse.ExecuteDecisionWithContext` & `hq outbox act` security matrix (under `HQ_FORCE_CAP_CHECK=1`, proving `[Auto]`, subagent, tainted, and `TaintedOrigin` callers are denied at BOTH `PreToolUse` and `cmd/hq/proactive_cli.go`, interactive CLI `hq outbox act` cannot execute `ActionApproveProposal` without `--cap` or execute Console-only `ActionNotUseful`/`ActionOpenReadyThread`/`ActionUndoResolve`, `outbox.ValidateDecisionOptions` rejects worker-authored `ActionNotUseful`, `curl http://127.0.0.1:4242/api/outbox/act` is gated by `policy.go:177` `rsi_apply`, while authenticated `POST /api/outbox/act` `DecisionSourceDaemonHTTP` succeeds), single-source `ProposalSHA`/preview sync, pure-Go HTML sanitizer XSS fuzz suite, complete `PR-2b` `ActiveTask.TaintedOrigin` containment matrix (proving `write_file config.yaml mode: never`, shell `triggers.yaml`/`tasks.json` edits via `reAutoLedgerShell`, `hq spawn`, `hq adopt`, `hq claim-desk`, `hq release-desk`, `hq ideas promote --spawn`, `hq outbox act`, `hq subagent --parent=<untainted_fd>`, raw `agentapi`, `run_workflow`, `manage_subagents`, `schedule`, and `swarm` are ALL denied, while `TaintedOriginFloorRuleIDs` enforces `hq propose` across all 9 built-in default rules including `forge_git` & `pr_merge` even when `config.yaml` sets `mode: never` or narrows `commands:`, with child subagent inheritance), Stage C `customizationDiscoveryConfig` payload + `internal_gates/<id>` top-of-hook short-circuit across **ALL 3 hooks** (`SessionStart`, `PreToolUse` fail-closed deny-all, `Stop`) + fail-closed degraded fallback, 3-layer `PR-4` `memory/rules` matrix (proving `work-ahead-prep` `[Auto]` is denied on `write_file`, shell, `PreToolUse` `hq rules set-learned`/`add` & `hq outbox act`, AND CLI `runRulesCLI`, while `sleep-consolidate` passes `hq rules set-learned --body-b64`), and typed `0`-token `WakePredicate` evaluation.
- `internal/extension/sidecar_test.go`, `internal/kernel/events_dispatch_test.go`, `internal/rsi/outcome_grader_test.go`, `internal/kernel/reconcile_test.go`: live `hq sidecar console` → real `hq daemon` (`webui.NewHandler`) `HTTP 200` over `AF_UNIX` `c.sock` & loopback proving `rp.Rewrite` strips `X-Forwarded-For` (`VC-10` passes), pre-Vault `cmd/hq/main.go:29` fast-path zero Vault/`appDataDir` file touches + `--supervise=false`, `sun_path <= 100`B guard, regular-file `bin/hq` bundling in BOTH plugin and standalone modes, sandbox-clean `launch.sh`, unified `DispatchOutboxToFrontDesk` across BOTH leased desktop-closed AND vacant-desk states (proving Stage C runs once, `StatusDelivered` commits cleanly, mobile pushes immediately, and `DispatchDeferredFrontDesk` catches up once LS returns without re-running Stage C or re-pushing mobile, skipping already-acted items), batched outcome grade parsing, artifact outcome transitions, soft wrap-up, and LS orphan GC safety gates.

### Critical User Journey E2E Suite (`internal/e2e/`)
- **`CUJ-64` (Connector Resilience, Multi-View & Anti-Truncation):** Simulated `429` storm on one chat room/view isolates failure without dropping sibling rooms/views, arms escalating `CooldownUntil`, preserves degraded cursors, and emits explicit `Truncated` notice on `max_pages` overflow.
- **`CUJ-65` (Live Top-of-Mind Radar, High-Sensitivity Calendar Cache & Presence/OOO Sleep):** Untainted interactive `Stop` updates `top_of_mind.json` in `<= 2ms` via `redact.ScrubForUntrustedOutput` and injects `<= 550 B` into Zone 2 (omitting tainted brief titles); untainted `radar.RefreshCalendarCache` invokes `schedule_slots` (`sensitivity: "high"`, `prestage: false`, `ItemsPointer` `items`/`events` resolution + wire-compatible `ItemProjectFields` over raw `evalBuiltinGCalendar` mock `schedule_slots`/`events` and live CLI `summary`/`start.dateTime`/`start.date`/`title`/`start`/`end` fixtures stripping `description` & attendee `comment`) to write `calendar_cache.json`, while quarantined `ProfileQuarantinedReader` is hard-blocked on `schedule_slots` and still consumes low-sensitivity `freebusy`; drives `D1` non-declined filtering, Calendar OOO suppression, and `4h` idle sleep while preserving `ignore_idle: true` monitors.
- **`CUJ-66` (Provenance-Safe Prep-First Unified Outbox, Zero-Cap `outbox act` Closure, Complete `PR-2b` & All-Hook Stage C Isolation):** Inbound untrusted email matching Top-of-Mind pre-stages a Context Bundle, runs strictly under `ProfileQuarantinedReader` (`strictArgv`-safe `hq outbox add --prep-b64` carrying `title`, `summary`, `decisions` with apostrophes/`$500`/`\n`, and `proposalIds` + offline `hq offer stage`), proves `proactive_cli.go` rejects spoofed `--thread` and `approvals.LoadPending`-verified unrelated `--proposal-ids`, proves under `HQ_FORCE_CAP_CHECK=1` that `[Auto]`, subagent, tainted, and `TaintedOrigin` callers are blocked from `hq outbox act` at BOTH `PreToolUse` and CLI (and interactive CLI `hq outbox act` cannot bypass `--cap` or `curl /api/outbox/act`), clears hidden zero-tool Stage C gate (verifying `customizationDiscoveryConfig` + `internal_gates/<id>` short-circuit across `SessionStart`, `PreToolUse` deny-all, and `Stop`), executes in `0` tokens on authenticated `POST /api/outbox/act` (`DecisionSourceDaemonHTTP`), and proves `Open Ready Thread` on a tainted brief sets `ActiveTask.TaintedOrigin = true` denying `config.yaml` `mode: never`, shell `tasks.json` self-clear, `hq spawn`, `hq subagent --parent=<untainted_fd>`, `hq ideas promote --spawn`, `run_workflow`, `manage_subagents`, and direct `forge_git`/`pr_merge`/`owned_repos` mutations under `TaintedOriginFloorRuleIDs`.
- **`CUJ-67` (Provenance-Partitioned In-Place Updates, Typed `WakePredicate` Snooze & 3-Layer `PR-4` Rule Isolation):** Authorized same-thread follow-up updates existing tainted `OutboxItem` in place (`Updates (1)`) past `thread_cooldown` while cross-trust tainted update targeting an untainted `pulse` `EntityKey` fails closed (`PROVENANCE_MISMATCH`); typed `WakePredicate` wakes in `0` tokens only when backing connector is healthy; 5s Undo restores resolved card via `DecisionSourceDaemonHTTP`; authenticated Console `Not Useful` writes only sanitized `Avoid: <user_note>` to `rules/explicit.md` (while CLI `hq outbox act` and worker-authored `Decisions[]` cannot invoke `ActionNotUseful`); and `work-ahead-prep` `[Auto]` is denied across `write_file`, shell, `PreToolUse` (`hq rules set-learned`/`add` & `hq outbox act`), and CLI `runRulesCLI`, while `sleep-consolidate` succeeds via `hq rules set-learned --body-b64`.
- **`CUJ-68` (Home Multi-Channel `github` Starter, State-Qualified `AckedItemIDs` Safety, Calm Front Desk & Unified Headless Mobile Push):** Auto-discovered declarative `github` connector (`ListConnectors`) polls `poll_reviews` + GraphQL `poll_authored_prs` (proving a PR acked at `ci_state: PENDING` immediately fires a new `item_id` when CI transitions `PENDING → FAILURE` even with unchanged `updatedAt`, updating the card in place via stable `thread_key`!) + `poll_assigned_issues`, populates `top_of_mind.json`, expands PR description (`@root:<updatedAt>`, zero `#`) + nested `comments[]` (`ChildItems` with `bounded_id:128` dynamic `HeadItemID` satisfying both `watcher.reValidItemKey` & `connector.reStrictScalarVal`), stages an offline `offers.comment` under `participant_lock: true` and applies via `ApplyOfferPayload` → `resolveCLIVerbAndParams` (`comment_pr` + `thread_url`, failing closed if a new comment advances `HeadItemID`), keeps Front Desk scrollback calm while surfacing in Console, and proves both desktop-closed leased `front_desk.json` AND vacant-desk `<24h` deadline alerts run through unified `DispatchPendingInterrupts`, commit `StatusDelivered`, push to mobile without retry exhaustion, and catch up once via `DispatchDeferredFrontDesk` when LS returns (unless already acted).
- **`CUJ-69` (Outcome Grading, Orphan GC & Zero-Exception `AF_UNIX` Sidecar Sandbox):** Batched nightly Outcome Grader records `outcome_grade`/`failure_stage` into RSI v2; orphaned `[Auto]` cascade `> 2h` is archived cleanly; real `hq sidecar console` (pre-Vault `main.go:29` fast-path, `--supervise=false`, zero Vault/`appDataDir` touches) + `main.mjs` proxy real `hq daemon` over `AF_UNIX` `c.sock` returning `HTTP 200` past `VC-10` `HasForwardedProxyHeaders` (`rp.Rewrite`), with regular-file `bin/hq` bundled in both plugin and standalone modes, sandbox-contained `launch.sh`, embedded `preload.js`, `H5-D` parity, and `"sandbox": {}`.

---

## 10. Irreducible Product Decisions (For Final Sign-Off Before Phase 2)

All internal architectural, security, and runtime-contract questions (unified `outbox` vs parallel store, `strictArgv`-immune self-contained `--prep-b64`, `proactive_cli.go` Ring-0 scope & `approvals.LoadPending` proposal ownership verification, decoupled `ExecuteDecisionWithContext` closing zero-cap `hq outbox act` & loopback `/api/outbox/act` self-approval, provenance-partitioned `--update-existing`, high-sensitivity `schedule_slots` with `ItemsPointer` + wire-compatible `ItemProjectFields` + raw mock projection keeping `freebusy` as sole low-sensitivity prestaged query, complete `PR-2b` `ActiveTask.TaintedOrigin` containment with explicit `TaintedOriginFloorRuleIDs` + `--parent`/`run_workflow`/`tasks.json` closure, 3-layer `PR-4` `memory/rules` confinement, Stage C `customizationDiscoveryConfig` + all-3-hook `internal_gates/<id>` short-circuit, unified vacant/leased `DispatchPendingInterrupts` + `DispatchDeferredFrontDesk`, distinct stable `thread_key` vs state/revision-qualified `github` `item_id` (`@root:`, `bounded_id:128`) + shared `resolveCLIVerbAndParams` across `ApplyOfferPayload` + dynamic `ListConnectors` + `ChildItems`, and `VC-10`-safe pre-Vault `AF_UNIX` `c.sock` sidecar sandbox hardening) are locked above on primary-source engineering grounds. Only **three genuine product/preference trade-offs** remain for owner sign-off before Phase 2 coding begins:

1. **Primary Desktop Surface & Calm Front Desk Default (`proactive.console_primary_surface`):**
   - **Recommended:** **`true` (Console-primary + Calm Front Desk)** — route all non-critical `Prepared` cards to top-of-Console + unified `when_away`/headless mobile bridge, reserving `[HQ] Front Desk` chat scrollback strictly for `critical: true` untainted breaches and user-scheduled reminders (plus the compact Zone-2 `Prepared Queue: N ready` counter).
   - *Alternative:* Keep mirroring every `TierInterrupt` brief into `[HQ] Front Desk` chat scrollback (higher visibility if you rarely keep `HQ Console` open, at the cost of chat scrollback clutter).
2. **Default Daily Prep Budget (`proactive.max_daily_prep_spawns`) & Local `pulse` Prep Scope:**
   - **Recommended:** Cap background Stage B prep workers at **`12`/day** (sub-budget inside `quota.max_daily_spawns`), and enable Stage B prep for **both** high-score channel deltas (`inbox-triage`) and `pulse` local triggers (**`D1: pre_meeting_prep`** over local Vault notes/dossiers + **`D9: workspace_review_pulse`** for owned workspaces with changes waiting on owner).
   - *Alternative:* Start strictly channel-only (`inbox-triage` prep) and keep `pulse` (`D1`–`D10`) purely `0`-token deterministic cards until Stage B signal quality is calibrated.
3. **Standalone Early PR for Pillar 6 (`AF_UNIX` Sidecar Sandbox Hardening) vs. Bundling in Phase 2D:**
   - **Recommended:** **Pull Pillar 6 forward as a standalone prerequisite PR** if Linux sidecar sandboxing is already active on your primary workstation today; otherwise ship **Phase 2A + 2B first** (immediate `429`/polling relief + home `github` GraphQL CI connector + live Top-of-Mind Radar & `calendar_cache.json` OOO/presence) and land sidecar sandbox hardening cleanly alongside the new Console feed in **Phase 2D**.

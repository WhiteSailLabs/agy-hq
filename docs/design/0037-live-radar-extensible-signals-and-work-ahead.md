# RFC-0037: Live Top-of-Mind Radar, Extensible Multi-Channel Signal Bus & Prep-First Proactive Work-Ahead

- **Status:** Draft — Rev 3 (Phase 1 Deeply Audited Against Live Codebase; Awaiting Review & Approval)
- **Created:** 2026-12-15
- **Updated:** 2026-12-15 (Rev 3 — Fixed all 9 codebase-audit defects: real `ActiveTask.TaintedOrigin` + `PreToolUse` `isRestricted` gating; exact `pulse.go` detector IDs `D1`–`D10`; provenance-partitioned `--update-existing` pre-cooldown hook; full Go+Node `AF_UNIX` `c.sock` sidecar sandbox hardening + bundled binary + embedded `preload.js` + `sun_path` guard; complete Stage C ConnectRPC `customizationDiscoveryConfig` + `internal_gates/<id>` hook short-circuit; general `jsonmap` `trim_prefix`/`verb_routes`/`param_prefixes`/`AuthenticatedParticipants` + `gh api graphql` CI polling; decoupled headless/Calm Front Desk `DispatchOutboxToFrontDesk`; live `radar.RefreshCalendarCache` producer; `protectedStores` `memory/rules` + `redact.ScrubForUntrustedOutput` + `strictArgv`-immune `--prep-b64`)
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 32 — Forensic Audit: Why `agy-hq` Feels Reactive During the Day](../research/32_live_top_of_mind_radar_and_proactive_work_ahead_audit.md)
- **Builds On:** [RFC-0014](0014-proactive-engine-and-living-context.md), [RFC-0016](0016-sidebar-conversation-archive-sync.md), [RFC-0017a](0017a-connector-protocol-and-watcher-engine.md), [RFC-0017b](0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](0017d-enterprise-extensibility-and-portability.md), [RFC-0021](0021-customizable-approval-policy-and-ux.md), [RFC-0023](0023-front-desk-channel-bridge.md), [RFC-0024](0024-memory-v2-prediction-and-eval.md), [RFC-0026](0026-declarative-scoped-delegates.md), [RFC-0027](0027-muse-proactive-actions.md), [RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md), [RFC-0031](0031-live-monitors-and-verify-before-interrupt.md), [RFC-0033](0033-nightly-consolidation-hardening.md), [RFC-0035](0035-generic-telemetry-and-hot-path-optimization.md), [RFC-0036](0036-watcher-daemon-prestaging.md)

---

## 1. One-Page Summary

Today, `agy-hq` has strong Ring-0 primitives (0-token daemon, cryptographic SHA-256 approvals, monotonic provenance tainting, daemon pre-staging, 4-layer memory, 1-tap `outbox` decision execution, and pluggable extension packs), yet daily operation still feels **reactive**:

1. **Intraday awareness freezes between 3 AM and 7:30 AM:** transcripts are digested once nightly, `hq pulse` watches only manually registered goals/monitors/workspaces (and has zero production writer populating `memory/pulse/calendar_cache.json`), and non-email channels (code reviews, issue trackers, docs, active chat rooms) are either absent on home machines or polled only once a day during Morning Brief.
2. **Notifications stop at alerting instead of preparing:** when `watcher` (`inbox-triage`) or `hq pulse` fires, `agy-hq` drops a passive alert card into `[HQ] Front Desk` and waits for the user to ask it to investigate or prepare — rather than joining live intraday focus, completing reversible read-only prep first, and surfacing a ready-to-approve briefing.
3. **Polling, surfacing, and sandbox friction erode trust:** connectors lack `rate_limited` (`429`) cooldowns, chat relies on brittle static `watch_spaces` with fail-fast abort, pagination stops silently at `max_pages`, fixed 24/7 tickers ignore human idle/OOO state, `DispatchOutboxToFrontDesk` fails to push to mobile when desktop LS closes while `front_desk.json` remains leased, routine alerts clutter Front Desk scrollback, and `agy-hq-console` (`launch.sh` → Go `hq sidecar console` / `main.mjs`) relies on host `127.0.0.1:4242` TCP, an outside-root binary symlink, refused `configDir`/`appDataDir` `preload.js` probes, and `systemctl`/`launchctl` spawning that all break under Linux sidecar sandboxing.

**RFC-0037** transforms `agy-hq` into a **self-contained, home-and-enterprise proactive brain** — **without creating a split-brain second outbox**, **without host IDE modifications**, **without external Go dependencies**, and **without relaxing any Ring-0 security boundary**:

| Pillar | Gap Today | RFC-0037 Hardened Design | LLM Tokens |
|---|---|---|---|
| **1. Live Top-of-Mind Radar, Calendar Cache & Presence (`internal/radar/`)** | Context updates once at 3 AM; `calendar_cache.json` has zero production writers; tickers fire 24/7 even when idle or OOO. | Maintain `<vault>/memory/radar/{top_of_mind,presence}.json` (`RankRadar = 33`): `O(1)` (`<= 2 ms`) incremental touch in `Stop` (using already-parsed `tm` + `redact.ScrubForUntrustedOutput`, zero multi-transcript scan) + `15m` daemon cross-source refresh (workspaces, active goals, owner-authored `outbound_signals`). Add `radar.RefreshCalendarCache` (`30m` TTL + RFC-0036 desktop piggyback) writing metadata-only `memory/pulse/calendar_cache.json` (`RankPulse = 32`, zero descriptions). Inject `<= 550 B` trusted focus slice + prepared count (zero tainted titles) into `SessionStart` Zone 2 above Facts. Add `4h` idle sleep, Calendar OOO suppression, quiet-streak backoff (`15m → 45m`), and `±25%` jitter. | `0` |
| **2. Extensible Multi-Channel Bus & Poll Resilience (`internal/connector/`, `internal/watcher/`)** | Built-ins cover only Gmail/Calendar/static Chat; no `429` cooldowns; silent `max_pages` truncation; `jsonmap` lacks multi-view, `trim_prefix`, keyed verb routing, and `AuthenticatedParticipants`; no home PR/issue connector. | Add additive `hq-connector/v1` capabilities: `channel_kind` (`email` \| `chat` \| `code_review` \| `issue_tracker` \| `docs` \| `calendar`), isolated multi-view `poll.views`, `outbound_signals`, 4-tier `room_priority` (`list_rooms` + `last_active_at` delta cache), `jsonmap` `trim_prefix`/`trim_suffix`/`template`/`meta_pointers`, keyed `verb_routes` + validated `param_prefixes`, and `evalJSONMapConnector` `AuthenticatedParticipants` population. Add `rate_limited` escalating `CooldownUntil`, per-room/per-view isolation, degraded cursor preservation, explicit `Truncated`/`HasMore` notices, `watcher.exclude_patterns`, `poll_audit.jsonl`, and a pure-declarative `templates/connectors/github/` starter (`gh api graphql` CI polling + `gh pr/issue view|comment`). | `0` |
| **3. Unified Prep-First Pipeline on `internal/outbox/` (`internal/proactive/`, `internal/outbox/`, `internal/pulse/`)** | `inbox-triage` & `pulse` drop bare alerts; separate store would split-brain Console, Mobile, and RSI; raw JSON/text CLI flags fail `strictArgv`. | **Zero parallel store** (no `RankWorkAhead`). Unify `watcher` + `pulse` into one funnel: **Stage A** (`0`-token cross-source scorer in `internal/proactive/score.go`) → **Stage B** (upgraded quarantined `inbox-triage` + trusted `work-ahead-prep` submitting prep envelopes via `strictArgv`-immune `hq outbox add --prep-b64=<b64>` + provenance-partitioned `--update-existing` + off-row sanitized `memory/outbox/briefs/<id>.html`) → **Stage C** (hidden zero-tool `quick`-tier LS Editorial Gate with full `customizationDiscoveryConfig` + `effectiveGrants.deny` + `internal_gates/<id>` hook short-circuit, ONLY on non-critical `TierInterrupt` promotion, with fail-closed fallback & honest headless behavior). | `0` when quiet; `~115–220k` Flash tokens/active workday |
| **4. Split Rule Authority (`rules/{explicit,learned}.md`)** | Background consolidation writes playbooks in the same trust tier as human rules; `memory/rules` outside `protectedStores` allows `[Auto]` direct writes; mutating `USER.md` busts Zone-1 prompt caches. | Protect the entire `<vault>/memory/rules/` directory inside `pre_tool.go` `protectedStores` + `noprompt.go` `reAutoLedgerShell` + `isProtectedPolicyFilePath`/`isProtectedPolicyShellMutation` + `dream_guard.go`. Separate `<vault>/memory/rules/explicit.md` (human/Front-Desk-only via `hq rules add\|remove` or Console `Not Useful`) from `<vault>/memory/rules/learned.md` (`<= 2.5 KB`, updated strictly by `sleep-consolidate` via `hq rules set-learned --body-b64=<b64>`, **tighten-only**). Kept out of Zone-1 coding prompts. | `0` |
| **5. Single-Gravity Surfacing, Decoupled Headless Dispatch & `PR-2b` Taint Safety (`internal/webui/`, `internal/outbox/`, `internal/kernel/`, `internal/channels/`)** | Alerts spam Front Desk scrollback; desktop-closed leased `front_desk.json` blocks mobile push until retry exhaustion; naive `Open Ready Thread` risks taint laundering. | **Desktop primary = top-of-Console "Prepared for You" feed** (`3` rows default, up to `10`, backed directly by `outbox.OutboxItem` + `POST /api/outbox/act` 0-token Ring-0 approve, in-place `Updates (N)`, 5s Undo, typed `0`-token `WakePredicate` snooze, inline `Not Useful → why?`). Decouple `kernel.DispatchOutboxToFrontDesk` per-surface delivery so Calm Front Desk skips routine chat posts AND headless desktop-closed alerts push straight to mobile (`when_away`). Tainted briefs **never** auto-spawn sidebar threads; explicit `Open Ready Thread` sets `ActiveTask.TaintedOrigin = true` → `PreToolUse` `isRestricted = true` (`PR-2b`). | `0` on UI/approve |
| **6. Closed-Loop Grading, Orphan GC & Zero-Exception `AF_UNIX` Sidecar Sandbox (`internal/rsi/`, `internal/kernel/`, `internal/extension/`, `internal/plugin/`, `internal/hostpaths/`)** | RSI sees coarse counts only; orphan `[Auto]` cascades linger; Console sidecar (`launch.sh` → `hq sidecar console` / `main.mjs`) breaks under Linux sandbox via TCP `:4242`, symlinked `bin/hq`, refused `preload.js` reads, and `systemctl`. | Single batched nightly zero-tool Outcome Grader (`<= 10` closed briefs, `failure_stage` attribution) + proposal/offer outcome verification feeding `hq rsi eval`; reverse LS orphan `[Auto]` GC + `80%`-lease soft wrap-up; dual-listener `hq daemon` (`127.0.0.1:4242` TCP + `AF_UNIX` `c.sock` `0600` in `PLUGIN_DATA` / `ANTIGRAVITY_EXECUTABLE_DATA_DIR` with `<= 100`-byte `sun_path` guard), updating BOTH Go `extension.NewConsoleSidecarHandler` and `main.mjs`, bundling regular-file `${PLUGIN_ROOT}/bin/hq`, serving embedded `preload.js` directly, and removing in-sidecar daemon spawning for **zero network sandbox exceptions**. | `~4k` Flash tokens/night |

---

## 2. Goals, Non-Goals & Non-Negotiable Invariants

### Goals
1. **Home-First Parity, Enterprise-Extensible Core:** Deliver live intraday Top-of-Mind awareness, live metadata-only calendar caching, continuous multi-channel delta polling (Gmail/IMAP, Calendar, GitHub PRs/Issues with CI status, local Git repos, Antigravity transcripts), and Prep-First briefings out of the box on personal workstations while letting enterprise extension packs ([RFC-0017d](0017d-enterprise-extensibility-and-portability.md)) plug in proprietary chat, code-review, issue-tracker, and doc channels via the exact same declarative Ring-0 protocol.
2. **Single-Source Unification (No Split-Brain):** Extend `internal/outbox/` + `internal/pulse/act.go` + `internal/channels/` rather than introducing a competing work-ahead store, so Console AuxPane, CLI (`hq outbox act`), Mobile Channel Bridges, `Verify-Before-Interrupt` corroboration, and RSI v2 all share one ground-truth lifecycle.
3. **True "Prep-First" Proactivity Without Alert Fatigue:** Replace passive notifications with verified, cross-source `PreparedBrief` cards that complete reversible legwork before surfacing, routed through a single-gravity Console-first UX with decoupled headless mobile push.
4. **Preserve Every Ring-0 Security & Portability Guarantee:** Keep deterministic Go SHA-256 approval execution (`0` LLM tokens on approve), monotonic taint propagation, `NI-5` no-bypass containment, `go.mod` pure Go stdlib ([ADR-0002](../decisions/0002-go-microkernel-binary.md)), zero host IDE modifications ([ADR-0001](../decisions/0001-option-1.5-hybrid-on-antigravity.md)), and Vault sovereignty ([ADR-0003](../decisions/0003-two-layer-oss-and-private-vault.md)).

### Non-Goals
- No host IDE frontend patches or private host-only sidebar APIs.
- No replacement of Ring-0 `hq approve` / `pulse.ExecuteDecision` with LLM-executed Turn-2 shell commands.
- No continuous 24/7 always-on multi-agent coordinator swarm burning tokens when signals are unchanged or the user is idle/OOO.
- No autonomous external writes, sends, PR merges, or ticket mutations without explicit human approval (`RFC-0003` / `RFC-0021`).
- No third-party Go dependencies in `go.mod`.

### Non-Negotiable Invariants
- **`PR-1` (Trusted-Only Top-of-Mind Ingress & Zone-2 Hygiene):** `top_of_mind.json` MUST be derived exclusively from owner-authored/local-trusted signals (untainted interactive sessions scrubbed via `redact.ScrubForUntrustedOutput`, owned workspaces, `goals.json`, and owner-authored `outbound_signals`). Calendar cache ingestion (`calendar_cache.json`) MUST project strictly typed metadata (`id`, anti-cue-scrubbed `title <= 120` runes, timestamps, `allDay`, `eventType`, `responseStatus`, attendees, `location <= 80` runes) and MUST NEVER ingest raw external event descriptions/bodies. Raw untrusted inbound prose and tainted brief titles MUST NEVER enter `top_of_mind.json` or `SessionStart` Zone 1/2.
- **`PR-2` (Monotonic Provenance Containment, `strictArgv`-Safe Base64 Transport & Partitioned Updates):** Any prep worker touching an untrusted inbound channel item MUST run under `authz.ProfileQuarantinedReader` (`NI-5` no-bypass, monotonic taint fsynced first, zero network, zero `write_file`). It consumes daemon-staged Context Bundles from `<vault>/private/watch_stage/bundles/` and submits structured prep metadata strictly via already-allowlisted `hq outbox add` using base64-encoded single-argv transport (`--prep-b64=<base64>`, decoded `<= 16 KiB`, strictly `[A-Za-z0-9+/=]` so `quarantine.go:185-267` `strictArgv` never trips on apostrophes, `$`, newlines, or JSON braces) + `hq offer stage` (`participant_lock` + live `InspectThread` at approve time). In-place updates (`--update-existing`) MUST enforce strict taint/provenance partitioning: a tainted caller (`Tainted == true`) may ONLY update an existing open `prev` where `prev.Tainted == true` AND exact `(Connector, Account, ThreadKey)` (plus `EntityKey` when set) match — targeting any untainted (`prev.Tainted == false`) item or mismatched provenance is hard-rejected (`PROVENANCE_MISMATCH`). Untainted `ProfileUnattendedAuto` is restricted strictly to purely local/trusted triggers.
- **`PR-2b` (Zero Cross-Session Taint Laundering):**
  1. `Tainted == true` briefs MUST NEVER auto-materialize interactive `[Ready]` sidebar conversations.
  2. Expanded brief HTML (`memory/outbox/briefs/<id>.html`) is compiled exclusively by Ring-0 Go through a strict tag/attribute/`https://`-only allowlist and rendered script-free (`CSP: script-src 'none'`, sandboxed viewer).
  3. Explicit human click on **`Open Ready Thread`** for a `Tainted == true` brief MUST NOT inject raw untrusted body prose or auto-execute Turn-1 tools: it seeds ONLY an anti-cue-scrubbed (`outbox.SanitizeAntiCue`), cryptographically nonce-fenced brief summary (`<= 1,200` runes) + opaque `outbox_id`/`proposal_id`, opens with the user's explicit steer/intent, and sets **`ActiveTask.TaintedOrigin = true`** (`internal/kernel/kernel.go:99-125`). In `handlePreToolRunCommand` (`internal/hooks/pre_tool.go:702-732`), a dedicated `isTaintedOrigin` check (`isTaintedOriginTask` || dedicated `hasTaintedOriginAncestor`, kept separate from `isUnattendedOrDescendant`/`hasAutoOrTaintedAncestor` so interactive child subagents are not misclassified as unattended `[Auto]`) forces `isRestricted = true` and `isUntaintedInteractiveSubagent = false` into `approvals.EvaluateCommandForSession` (`internal/approvals/policy.go:1917-1999`), which enforces full fail-closed `hq propose` + `ask_question` gating across `ModeAlways`, `ModeAutoOnly` (`forge_git`, `mutating_external_http`), AND `ModeThirdPartyOnly` (including `approvals.owned_repos`), and prevents `pre_tool.go:728` from downgrading to `InteractiveGateNativeForceAsk`.
- **`PR-3` (Ring-0 Approval Determinism & Single-Source Preview Sync):** Clicking **Approve & Execute** invokes `POST /api/outbox/act` → `pulse.ExecuteDecision` → `approvals.ApproveProposal` in Go (`0` LLM tokens, SHA-256 + `PayloadSHA256` + stale-head check). Whenever a brief attaches a `ProposalID`, Ring-0 Go deterministically overwrites the card's `ProposalSHA` and preview text from the staged proposal + payload file and enforces `outbox.ValidateDecisionOptions` (blocking tainted cross-proposal smuggling).
- **`PR-4` (Immutable Human Rules vs. Tighten-Only Learned Notes):** The entire `<vault>/memory/rules/` directory is registered in `pre_tool.go:748-784` `protectedStores` (blocking direct `write_file`/`edit_file` across ALL profiles, including non-`sleep-consolidate` `ProfileUnattendedAuto` workers like `work-ahead-prep`) AND in `noprompt.go:19` `reAutoLedgerShell`, `isProtectedPolicyFilePath`, `isProtectedPolicyShellMutation`, and `dream_guard.go`. `<vault>/memory/rules/explicit.md` (`<= 4,000` B) is modified strictly by interactive human/Front-Desk commands (`hq rules add|remove`) or Console `Not Useful` popover (human-entered note only; LLM/untrusted titles stripped). `<vault>/memory/rules/learned.md` (`<= 2,500` B) is updated strictly by `sleep-consolidate` via canonical CLI `hq rules set-learned --body-b64=<b64>` (added ONLY to `isAllowedSleepConsolidateHQArgv`), validated in Ring-0 Go for size and **tighten-only** directives.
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
        CAL["radar.RefreshCalendarCache (30m + piggyback)\nmetadata-only memory/pulse/calendar_cache.json"]
    end

    subgraph Channels["Plane 2: Extensible Multi-Channel Bus (hq-connector/v1)"]
        EM["email (Gmail / IMAP)"]
        CH["chat (4-tier room_priority delta poll)"]
        CR["code_review (GitHub GraphQL CI + PRs / pack)"]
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
        QW["Quarantined Prep Worker (inbox-triage)\nProfileQuarantinedReader · NI-5 · --prep-b64"]
        TW["Trusted Prep Worker (work-ahead-prep)\nProfileUnattendedAuto (local/owned only)"]
        EG["Stage C: Hidden Zero-Tool LS Gate\n(ls_gate.go · customizationDiscoveryConfig\n+ internal_gates/<id> hook short-circuit)"]
        OB["Unified internal/outbox (RankOutbox=60)\nitems.jsonl + briefs/<id>.{md,html}\nProvenance-Partitioned Update + ExecuteDecision"]
    end

    subgraph Surfaces["Plane 4: Decoupled Single-Gravity Surfacing (Zero Host Edits)"]
        CON["HQ Console AuxPane (Primary Desktop)\nAF_UNIX c.sock (Go sidecar.go + main.mjs)\nPrepared Feed · 0-Token Approve · Undo · Snooze"]
        BRG["Mobile / Chat Bridge (internal/channels/)\nDecoupled from FD · when_away / headless / critical"]
        FD["[HQ] Front Desk\nZone-2 Radar (<=550B) + Critical Breaches Only"]
        THR["On-Demand Open Ready Thread\n(PR-2b nonce-fenced + ActiveTask.TaintedOrigin)"]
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
    OB -->|"TierInterrupt promotion"| EG
    EG -->|"surface (0-token)"| CON
    EG -->|"when_away / headless / critical"| BRG
    EG -->|"critical / schedule only (if LS up)"| FD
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

Primary-source audit confirmed that `internal/pulse/pulse.go:22-30` (`CalendarSlot`) currently lacks `EventType`/`AllDay`/`ResponseStatus` AND zero production code populates `<vault>/memory/pulse/calendar_cache.json` (only tests write it). To make `D1: pre_meeting_prep`, Calendar OOO suppression, and first-meeting adaptive warmup live in production without violating `PR-1`:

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
2. **Metadata-Only `schedule_slots` Query (`templates/connectors/gcalendar/connector.json` + `evalBuiltinGCalendar`):**
   - Add an additive `queries.schedule_slots` spec (`sensitivity: "low"`, `prestage: true`, `project_fields: ["id", "title", "startAt", "endAt", "allDay", "eventType", "responseStatus", "attendees", "location"]`) backed by the existing `events` verb (`list --start={{start}} --end={{end}} --json`) — strictly stripping event `description`/body prose and scrubbing `title`/`location` via `outbox.SanitizeAntiCue` before persistence (`PR-1`).
   - Any home or enterprise connector declaring `channel_kind: "calendar"` and `queries.schedule_slots` (Google Calendar CLI/OAuth, CalDAV, or pack calendar connector) participates automatically.
3. **Daemon + Desktop-Piggyback Producer (`radar.RefreshCalendarCache`):**
   - Runs in `hq daemon` on a **`30m` TTL** covering `[now - 1h, now + 72h]`, committing `<vault>/memory/pulse/calendar_cache.json` (`0600`) under `store.RankPulse = 32` (zero new lock rank!).
   - Whenever a calendar connector sets `requires_desktop_session: true` (such as `templates/connectors/gcalendar/connector.json:7`), `desktop_piggyback.go` invokes `radar.RefreshCalendarCache` alongside RFC-0036's `RefreshStagedQueries` on interactive `SessionStart`/`Stop` (rate-limited by the same `30m` TTL) so desktop-scoped credentials keep `calendar_cache.json` fresh without stalling unattended runs.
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
```

1. **`ChannelKind string`** (`json:"channel_kind,omitempty"`): defaults from built-in driver (`gmail → email`, `gchat → chat`, `gcalendar → calendar`).
2. **Isolated Multi-View Polling (`Capabilities.Poll.Views []string`):**
   - Allows ONE declarative `jsonmap` or `stdio` connector to declare multiple named read-only poll verbs (e.g., `["poll_reviews", "poll_authored_prs", "poll_assigned_issues"]`).
   - Core Go executes each view independently with per-view error isolation and per-view cooldowns — a `429` or timeout on one view never aborts sibling views, and each view's items carry `ViewName` for Stage A scoring.
3. **`jsonmap` Declarative Transforms, Multi-Pointer Templates & Metadata (`internal/connector/jsonmap.go`):**
   - Extend `applyTransforms` (`jsonmap.go:222-254`) with `trim_prefix:<str>` and `trim_suffix:<str>` (e.g., `trim_prefix:https://github.com/` converts `https://github.com/org/repo/pull/142` losslessly into `org/repo/pull/142`, satisfying `watcher.go:41`'s `reValidItemKey` `^[A-Za-z0-9._:@/-]{1,128}$`).
   - Add `template:<lit>{/ptr1}<lit>{/ptr2}` multi-pointer field synthesis in `MapCLIOutput` for APIs that lack a single canonical URL field (e.g., `{/repository/nameWithOwner}/pull/{/number}`).
   - Add `MetaPointers map[string]string` on `JSONMapSpec` → `NormalizedItem.Meta map[string]string` (e.g., `ci_state`, `review_decision`) so Stage A scores structured channel metadata in `0` tokens without custom Go code.
4. **Keyed `verb_routes`, Validated `param_prefixes` & `AuthenticatedParticipants` in `evalJSONMapConnector` (`internal/connector/builtin_drivers.go:627-775`):**
   - `verb_routes` dispatches `read_quarantined`, `inspect_thread`, and `offer:<action>` by `thread_key` segment match (e.g., `/pull/` vs `/issues/`), while `param_prefixes` synthesizes derived URL params (`thread_url = "https://github.com/" + validated(thread_key)`) **after** validating the source param against `reStrictScalarVal` (preventing option injection and passing `LintManifest`'s post-`--` positional `{{thread_url}}` rule verbatim).
   - **Offline `participant_lock` Parity:** Update `evalJSONMapConnector` (`builtin_drivers.go:714-775`) to populate `AuthenticatedParticipants` deterministically on BOTH `QuarantinedThread` (`read_quarantined`) and `ThreadInspection` (`inspect_thread`) from mapped `it.AuthenticatedParticipants` (`JSONMapSpec.Participants`), `it.Sender`, and the inspected `thread_key` (`tKey`). Because `internal/offer/offer.go:250,287-298` checks `len(sqt.AuthenticatedParticipants) > 0` and populates `authChannelSet`, this allows quarantined offline `hq offer stage` (e.g., `offers.comment` targeting the inspected PR/issue `thread_key`) to pass under default `participant_lock: true` even when `accCfg.Email` is empty!
5. **Owner-Authored Outbound Signals (`Capabilities.OutboundSignals *OutboundSignalsCapSpec`):**
   - Declares a fast read-only verb (e.g., `list_outbound`) returning owner-authored titles/entity keys/timestamps (`30m` cache TTL, `0` LLM tokens) feeding `radar/top_of_mind.json`.
6. **Generic 4-Tier Chat `RoomPriority` (`Capabilities.RoomPriority *RoomPriorityCapSpec`):**
   - Optional `list_rooms` verb returning normalized `RoomDescriptor` (`RoomID`, `Name`, `RoomKind: "dm"|"group"|"channel"`, `MemberCount`, `Muted`, `Starred`, `LastActiveAt`, `LastOwnerPostAt`).
   - Core Go (`internal/watcher/room_priority.go`) tiers rooms: `P0` (DMs, small groups `<= 8`, static `watch_spaces` pins), `P1` (starred or owner-active in `14d`), `P2` (mention-only / large channels `>= 200` members), `P3` (muted, skipped).
   - Persists per-room metadata & `last_active_at` watermarks in `<vault>/memory/watcher/room_priority/<conn>_<acct>.json` (`7d` metadata TTL, **`0` message RPCs for rooms whose `last_active_at` did not advance**). Connectors without `list_rooms` fall back cleanly to static `watch_spaces[]` with per-room failure isolation.

#### 3.3.2 Pure-Declarative Home `github` Connector Starter (`templates/connectors/github/connector.json`)

Ships out of the box using standard `gh` CLI (`driver.builtin: "jsonmap"`, `transport.kind: "cli"`, `path: "gh"`, `auto_install_plugin: false`, zero custom Go GitHub code, `LintManifest`-clean):
- `channel_kind: "code_review"`, `capabilities.poll.views: ["poll_reviews", "poll_authored_prs", "poll_assigned_issues"]`:
  - `poll_reviews`: `["search", "prs", "--review-requested=@me", "--state=open", "--json", "url,title,author,updatedAt,repository,number"]` (maps `/url` via `trim_prefix:https://github.com/` → `org/repo/pull/142`).
  - `poll_authored_prs`: **Single-call `gh api graphql`** (`["api", "graphql", "-f", "query=query { search(query: \"is:pr is:open author:@me\", type: ISSUE, first: 20) { nodes { ... on PullRequest { url title updatedAt reviewDecision author { login } commits(last: 1) { nodes { commit { statusCheckRollup { state } } } } } } } }"]`) — because `gh search prs --json` does NOT expose CI status, GraphQL returns `url`, `title`, `updatedAt`, `reviewDecision`, AND `statusCheckRollup.state` (`FAILURE`/`ERROR`/`SUCCESS`/`PENDING`) in **one** API call (`meta_pointers: { ci_state: "/commits/nodes/0/commit/statusCheckRollup/state", review_decision: "/reviewDecision" }`)!
  - `poll_assigned_issues`: `["search", "issues", "--assignee=@me", "--state=open", "--json", "url,title,author,updatedAt,repository,number"]` (maps `/url` via `trim_prefix:https://github.com/` → `org/repo/issues/88`).
- `outbound_signals`: `list_outbound` (`gh search prs --author=@me --sort=updated --limit=10 --json url,title,updatedAt`) feeding `top_of_mind.json`.
- `param_prefixes`: `{ "thread_url": { "from": "thread_key", "prefix": "https://github.com/" } }`.
- `verb_routes`:
  - `read_quarantined` & `inspect_thread`: `contains: "/pull/" → read_pr` (`["pr", "view", "--json", "url,title,body,author,comments,statusCheckRollup,reviewDecision,updatedAt", "--", "{{thread_url}}"]`); `contains: "/issues/" → read_issue` (`["issue", "view", "--json", "url,title,body,author,comments,updatedAt", "--", "{{thread_url}}"]`).
  - `offer:comment`: `contains: "/pull/" → comment_pr` (`["pr", "comment", "--body-file={{payload_file}}", "--", "{{thread_url}}"]`); `contains: "/issues/" → comment_issue` (`["issue", "comment", "--body-file={{payload_file}}", "--", "{{thread_url}}"]`).
- `offers.comment`: approval-bound PR/issue comment staging (`hq offer stage`, offline-verified via `evalJSONMapConnector`'s `AuthenticatedParticipants` + `participant_lock: true`, executed by SHA-256 + `hq approve`).

Enterprise extension packs plug in proprietary code-review, issue-tracker, chat, and document connectors using the **exact same** `channel_kind` + `poll.views` + `verb_routes` + `param_prefixes` + `outbound_signals` + `room_priority` schema via SHA-256-pinned `hq-extension.json`.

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
- `EntityKey`, `IncidentKey`, `State`, `Decisions []DecisionOption` (with tainted cross-proposal smuggling checks), `ProposalIDs`, `Tainted`, `Corroboration`, `QuietHours`, `SnoozeUntil`, `ParkHorizon`, `Status`, `DismissReason`, `ActionResult`,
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
//   PrepCompleted        bool           `json:"prepCompleted,omitempty"`
//   PrepSummary          string         `json:"prepSummary,omitempty"`
//   InShort              string         `json:"inShort,omitempty"`         // <= 220 runes 2-line hook
//   WhyNow               string         `json:"whyNow,omitempty"`          // Top-of-Mind / stake tie-in
//   DeadlineAt           string         `json:"deadlineAt,omitempty"`      // RFC3339 absolute timestamp
//   Evidence             []EvidenceRef  `json:"evidence,omitempty"`
//   BriefRelPath         string         `json:"briefRelPath,omitempty"`    // "briefs/<id>.html"
//   RelevanceScore       int            `json:"relevanceScore,omitempty"`  // 0..100
//   EditorialVerdict     string         `json:"editorialVerdict,omitempty"` // "surface" | "rollup" | "drop" | "fallback_surface" | "fallback_rollup"
//   WakePredicate        *WakePredicate `json:"wakePredicate,omitempty"`
//   Updates              []BriefUpdate  `json:"updates,omitempty"`         // in-place live timeline (capped at 10)
//   ConsoleSurfacedAt    string         `json:"consoleSurfacedAt,omitempty"`
//   MobileQueuedAt       string         `json:"mobileQueuedAt,omitempty"`
//   FrontDeskDeliveredAt string         `json:"frontDeskDeliveredAt,omitempty"`
//   FrontDeskDeferred    bool           `json:"frontDeskDeferred,omitempty"`
//   ReadyConversationID  string         `json:"readyConversationId,omitempty"`
//   OutcomeGrade         string         `json:"outcomeGrade,omitempty"`
//   FailureStage         string         `json:"failureStage,omitempty"`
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

##### Stage B: Provenance-Scoped Reversible Prep (`inbox-triage` + `work-ahead-prep`)
- **Untrusted channel triggers (`email`, `chat`, external `code_review`/`issue_tracker`/`docs`):**
  - Upgrades existing **`inbox-triage`** skill (no competing channel worker!) running under **`authz.ProfileQuarantinedReader`** (`NI-5`, monotonic taint fsynced first, zero network, zero `write_file`).
  - Reads daemon pre-staged **Context Bundle** (`<vault>/private/watch_stage/bundles/<hash>.json`, extending RFC-0036 `stage.go` with `0700`/`0600`, `gzip+base64`, `protectedPrivateSubs`): staged thread + matching `top_of_mind` labels + matching `goals`/`entities` excerpts + `freebusy` + linked PR/issue metadata.
  - Submits its completed brief via **already-allowlisted `hq outbox add`** using a single base64-encoded JSON envelope flag (`--prep-b64=<base64>`, decoded `<= 16 KiB` carrying `{prepCompleted, prepSummary, inShort, whyNow, deadlineAt, evidence, bodyMarkdown, updateSummary}`, plus optional `--title-b64=<base64>`) alongside strict scalar flags (`--tier=interrupt --scope=... --entity-key=... --update-existing`) + `hq offer stage` (`participant_lock`). Because base64 uses strictly `[A-Za-z0-9+/=]`, it **never** collides with `quarantine.go:185-267` `strictArgv` denials on apostrophes, `$500`, newlines, or JSON braces — keeping `strictArgv` 100% unrelaxed!
- **Purely trusted local triggers (`pulse` `D1: pre_meeting_prep` over local Vault notes/dossiers, `D6: proposal_ttl`/`proposal_expired`, `D7: waiting_sla_breach`, `D9: workspace_review_pulse` for owned dirty/owner-blocked workspaces):**
  - Runs **`work-ahead-prep`** skill under **`authz.ProfileUnattendedAuto`** (`NI-5`, mutating CLIs hard-blocked by `PreToolUse`, direct writes to `memory/rules/` hard-blocked by `protectedStores`).
  - Inspects local Vault notes/dossiers/git diffs (read-only or ephemeral branch), stages a Ring-0 `hq propose` card when appropriate, and submits via `hq outbox add --prep-b64=<base64> ...`.
- **Provenance-Partitioned In-Place Update & Cooldown Handling (`internal/outbox/outbox.go:943-1012`):**
  - Inside `outbox.Add`'s `WithOutboxLock` — **BEFORE `EvaluateDelivery`** — when `UpdateExisting == true`:
    1. Search `existing` for an active/open/snoozed match (`Status` in `{StatusPending, StatusDelivered, StatusSnoozed}` — terminal items are never mutated):
       - **If `item.Tainted == true`:** ONLY match `prev` where `prev.Tainted == true` **AND** exact `(prev.Connector == item.Connector && prev.Account == item.Account && prev.ThreadKey == item.ThreadKey)` (plus `EntityKey` equality when set), where `(Connector, Account, ThreadKey)` are bound from the caller's Ring-0 taint/lease metadata. If `--update-existing` names an `EntityKey` owned by an untainted (`prev.Tainted == false`) item or mismatched provenance, **fail closed with `PROVENANCE_MISMATCH`** (zero mutation, zero taint downgrade!).
       - **If `item.Tainted == false`:** ONLY match `prev` where `prev.Tainted == false` AND exact `(SourceSkill, Scope, EntityKey)`.
    2. When an authorized open `prev` matches: **short-circuit `EvaluateDelivery`** (preventing `outbox.go:749-807`'s `entity_state_cooldown` and `thread_cooldown` from dropping legitimate in-place updates to `TierSilentLedger`!), append the deduplicated anti-cue-scrubbed `BriefUpdate` (capped at 10), merge any newly validated `ProposalIDs`/`Decisions` (re-running `ValidateDecisionOptions` + `PR-3` SHA sync), re-compile `briefs/<prev.ID>.{md,html}`, update `prev.UpdatedAt`, and **preserve `prev.Status` and `prev.Tier`** (zero push spam; only a matched `WakePredicate` transitions `StatusSnoozed → StatusPending`).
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
  5. **Defense-in-Depth Hook Short-Circuiting (Zero Reliance on Non-Existent Hook Stdin Fields):**
     - `customizationDiscoveryConfig` (`hooks: { inheritUser: false }`, `kindEnablement: { hooks: false }`) is the primary Layer-1 block preventing hooks and user rules from firing at all.
     - As Layer-2 defense-in-depth (in case a host build still invokes hooks), `internal/hooks/hooks.go:19-46` (`CommonPayload`/`StopPayload`) does **NOT** receive `hideFromConversationList`/`sourceMetadata` — so we NEVER rely on those fields. Instead, at the **very top** of `HandleSessionStart` (`session_start.go:85`, **BEFORE** `PersistFromLiveEnv`, `RecordLiveLSSession`, `bindSpawnTokenFromTranscript`, or `vault.Init`) AND at the **very top** of `HandleStop` (`stop.go:48`, **BEFORE** `RecordLiveLSSession`, `GetFrontDesk`, or journal writes), check `kernel.IsInternalGateConversation(vaultDir, payload.ConversationID)` (`O(1)` `os.Stat` on `private/runtime/internal_gates/<convID>.json`, works even when `LastUserInput` is omitted!) plus `[hq-internal-gate]` prefix fallback. When matched, return immediately (`{}` / `{"decision":"stop"}`) with zero Vault injection, zero journal/task writes, and zero `quota.max_daily_spawns` decrements (tracked under `proactive.max_daily_gate_calls: 30`).
- **Honest Headless / Desktop-Closed Semantics & Fail-Closed Fallback:**
  - When Antigravity LS is **reachable**: full Stage B + Stage C run with zero extra API keys.
  - When Antigravity LS is **unreachable** (e.g., home laptop with IDE closed), or if the gate times out / returns unparseable output:
    - `0`-token plane (`watcher` poll + pre-staging, `pulse`, `monitors`, `radar`, mobile `0`-token approval callbacks) keeps running unaffected; pending Stage B events stay safely queued (`DeferBatchOnSpawnError`, no poisoning) until LS returns.
    - Stage C executes its **fail-closed degraded fallback**: allows items with `Critical == true`, `DeadlineAt < 24h`, or `active_goal_match`/`waiting_on_reply`; **fails closed (`fallback_rollup` → `TierBriefRollup`)** on passive tainted items with `RelevanceScore < 75` so outages never trigger alert storms.
    - Clean `EditorialBackend` Go interface allows an optional future `proactive.headless_llm` pure-stdlib HTTPS backend if a user later wants 24/7 desktop-closed LLM gating without requiring API keys by default.

---

### 3.5 Pillar 4 — Split Rule Authority (`rules/{explicit,learned}.md`)

- **Why separate from `<vault>/USER.md`:** `USER.md` sits in `SessionStart` Zone 1 (byte-stable prompt-cache prefix shared across every coding/writing turn). Writing `Avoid: ...` proactive triage preferences into `USER.md` would bust prompt caches across active sessions and bloat coding prompts with alert-triage rules.
- **Complete Write-Guard Coverage Across ALL Profiles (`PR-4`):**
  - Register `filepath.Join(canonVault, "memory", "rules")` (alongside `memory/radar` and `memory/pulse/calendar_cache.json`) inside **`pre_tool.go:748-784` `protectedStores`** — blocking direct `write_file`/`edit_file` on BOTH `rules/explicit.md` and `rules/learned.md` across ALL session profiles (closing the gap where non-`sleep-consolidate` `ProfileUnattendedAuto` workers like `work-ahead-prep` bypassed `dream_guard.go:41-43`!).
  - Add `rules|radar` to **`noprompt.go:19` `reAutoLedgerShell`** AND add `rules/explicit.md` + `rules/learned.md` to `isProtectedPolicyFilePath` (`noprompt.go:195-207`), `isProtectedPolicyShellMutation` (`noprompt.go:209-218`), and `dream_guard.go`.
- **`<vault>/memory/rules/explicit.md` (`<= 4,000` B):** Human/Front-Desk-owned explicit attention rules (`Focus on:`, `Avoid:`). Modified strictly via interactive `hq rules add|remove` (refused by `cmd/hq` for `[Auto]`/tainted sessions; NOT in `isAllowedSleepConsolidateHQArgv`) or Console `Not Useful` popover (human note only; LLM/untrusted titles stripped per `PR-4`).
- **`<vault>/memory/rules/learned.md` (`<= 2,500` B):** Agent-distilled proactive calibration rules updated during `sleep-consolidate` strictly via canonical CLI `hq rules set-learned --body-b64=<b64>` (added ONLY to `isAllowedSleepConsolidateHQArgv` in `noprompt.go:72-143`, never allowlisted for `work-ahead-prep` or `quarantined_reader`), validated in Go to enforce `<= 2,500` B and **tighten-only** directives (can raise the bar on noisy categories, never weaken explicit rules or approval policies).
- Both files are read **only** by Stage C Editorial Gate and proactive prep prompts — never injected into Zone 1 of general coding sessions.

---

### 3.6 Pillar 5 — Single-Gravity High-Gravity Surfacing & Decoupled Headless Dispatch (`internal/webui/`, `internal/outbox/`, `internal/kernel/`, `internal/channels/`)

#### 3.6.1 Single-Gravity Surface Policy

To prevent 4-channel notification fatigue, RFC-0037 enforces a **Single-Gravity Surface Policy**:

| Surface | Role | Default Delivery Rule |
|---|---|---|
| **1. `HQ Console` AuxPane — "Prepared for You" Top Feed** (`internal/webui/prepared_http.go`, `console.html`) | **Primary Desktop Surface** | Default top section above Tasks/Workspaces/Obs (`3` rows visible + `Show N More` up to `10`). Displays all `surface`-verdict `OutboxItem` briefs (`PrepCompleted == true` first, followed by actionable `pulse` cards). |
| **2. `[HQ] Front Desk` Chat Scrollback** | **Calm Conversational Coordinator** | When `proactive.console_primary_surface: true` (default), stops dumping routine channel/`pulse` alerts into Front Desk chat! Receives **only** `critical: true` untainted breach alerts and explicit user-scheduled reminders, plus the compact Zone-2 `Radar + Prepared Queue (N ready)` counter. |
| **3. Mobile / Chat Bridge (`internal/channels/`)** | **Away-from-Desk & Headless Push** | Pushes `surface`-verdict `TierInterrupt` briefs when **`!HasReachableLSSession(vaultDir)` OR `now - LastHumanActivityAt > 10m` (`when_away`, default) OR `critical: true`** (configurable: `when_away` \| `always` \| `critical_only`), with existing 1-tap signed `Approve` / `Snooze` / `Dismiss` callbacks. |
| **4. Antigravity Sidebar `[Ready]` Threads** | **Deep-Dive On-Demand** | **On-demand click (`Open Ready Thread`) by default.** Optional auto-materialization (`proactive.auto_materialize_threshold`, default `0` = off) applies **strictly to `Tainted == false` trusted briefs** (`PR-2b`), auto-archived via RFC-0016 on resolve/expiry. |

#### 3.6.2 Decoupling `kernel.DispatchOutboxToFrontDesk` for Calm Front Desk & Headless Mobile Push

Primary-source inspection of `internal/kernel/events_dispatch.go:949-972` and `internal/outbox/dispatcher.go:132-310` uncovered a fatal coupling: whenever `front_desk.json` holds an active lease while desktop Antigravity is closed (`!HasReachableLSSession`), `DispatchOutboxToFrontDesk` calls `DeliverMessageToSession(fd.ConversationID)`, fails on unreachable LS, leaves `delivered` empty, skips `channels.EnqueueOutboxInterrupts`, and downgrades the alert to `TierBriefRollup` (`delivery_retry_exhausted`) after 5 retries — **dropping headless mobile pushes completely**! It also unconditionally posts every `TierInterrupt` into Front Desk scrollback.

**Clean Refactor (`internal/outbox/dispatcher.go` + `internal/kernel/events_dispatch.go:949-972`):**
1. Run `VerifyPendingInterrupt` + optional Stage C Editorial Gate hook (`RegisteredEditorialGate`) inside `outbox.DispatchPendingInterrupts` Phase B (unlocked). Items downgraded by corroboration or Stage C (`rollup`/`drop`) transition directly without touching any surface.
2. For `surface`/`fallback_surface` items, evaluate independent per-surface routing inside `kernel.DispatchOutboxToFrontDesk` using `ConsoleSurfacedAt`, `MobileQueuedAt`, `FrontDeskDeliveredAt`, and `FrontDeskDeferred` on `OutboxItem`:
   - **Console (`needConsole = true`):** Always succeeds immediately in `0` tokens (`ConsoleSurfacedAt = nowStr`; `HQ Console` reads `items.jsonl` directly).
   - **Mobile Bridge (`needMobile`):** True if a bridge is enabled and (`mobile_push_policy == "always"` || (`when_away` && (`!HasReachableLSSession` || `idle > 10m`)) || (`it.Critical && !it.Tainted`)). Enqueues directly to `channels.EnqueueOutboxInterrupts` + `channels.SyncAndFlush` whenever `it.MobileQueuedAt == ""` — **100% independent of whether Front Desk LS is reachable!**
   - **Front Desk Chat (`needFrontDesk`):** True ONLY if `!console_primary_surface` || (`it.Critical && !it.Tainted`) || `it.SourceSkill == "schedule"`.
     - If `needFrontDesk == false` (Calm Front Desk default): skip `DeliverMessageToSession` completely; commit `StatusDelivered` once Console + Mobile (if needed) succeed.
     - If `needFrontDesk == true && HasReachableLSSession`: deliver via `DeliverMessageToSession(fd.ConversationID)` and set `FrontDeskDeliveredAt = nowStr`.
     - If `needFrontDesk == true && !HasReachableLSSession` (desktop closed): **do NOT block Mobile push and do NOT spin 5 retries into `delivery_retry_exhausted`!** Commit `ConsoleSurfacedAt` + `MobileQueuedAt` immediately, set `FrontDeskDeferred = true`, and catch up cleanly on the next tick when `HasReachableLSSession` returns (if the item is still open/unacted) or via `SessionStart` Zone-2 banner.

#### 3.6.3 Console Micro-UX & Unified Actions (extending `POST /api/outbox/act` + `pulse.ExecuteDecision`)
- **Conclusion-First Card + Absolute Deadline Chip (`<time datetime="...">`) + `Ready: <Action>` Badge:** Clicking expands `<vault>/memory/outbox/briefs/<id>.html` inside a script-free viewer (`CSP: script-src 'none'`).
- **In-Place Live Updates (`Updates (N)`):** Matching provenance-partitioned deltas append a deduplicated `BriefUpdate` and re-render `<id>.html` in place — zero duplicate cards.
- **1-Click `Approve & Execute`:** Existing `ActionApproveProposal` → `approvals.ApproveProposal` in Go (`0` LLM tokens).
- **`Resolve` + 5-Second Undo Toast (`ActionUndoResolve`):** Soft-transitions to `acted_handled` with a 5s reversible undo button and collapsible `Resolved (48h)` drawer.
- **Snooze (Fixed or Typed `0`-Token `WakePredicate`):** `2h`, `Tomorrow 9 AM`, `Next week`, or structured wake predicate (`On reply`, `On CI status change`, `On PR review`, `On workspace change`, mandatory `7d` fallback TTL, gated by `PR-5` healthy-connector check).
- **`Not Useful → why?` Popover (`ActionNotUseful`):** Quick tags (`Already handled`, `Too noisy`, `Wrong timing`) + optional free-text note → writes sanitized `Avoid: <user_note>` to `rules/explicit.md` (`PR-4`).
- **`Open Ready Thread` (`ActionOpenReadyThread`):** Enforces `PR-2b` (trusted briefs open normal interactive task; tainted briefs open nonce-fenced `<= 1,200`-rune passive summary with explicit human steer and `ActiveTask.TaintedOrigin = true` → `PreToolUse` `isRestricted = true` forcing `hq propose` across all external mutations including `owned_repos`).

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

Primary-source inspection revealed **four concrete runtime blockers** in the existing `agy-hq-console` sidecar stack that ALL must be resolved together for Linux sidecar sandboxing (`"sandbox": {}`):
1. `.agents/plugins/agy-hq/sidecars/agy-hq-console/sidecar.json` launches `sh launch.sh`, which runs Go `hq sidecar console` (`internal/extension/sidecar.go:192-217`, currently raw TCP `127.0.0.1:4242`!) and only falls back to `main.mjs` when `hq` is absent.
2. `internal/plugin/plugin.go:626-635` (`ensureConvenienceBinSymlink`) creates `${PLUGIN_ROOT}/bin/hq` as an `os.Symlink` to `~/.local/bin/hq` — which lies **outside `${PLUGIN_ROOT}`** and fails with `ENOENT`/`EACCES` under `"sandbox": {}`.
3. `internal/hostpaths/hostpaths.go:15-24` (`Roots`) has no `PluginDataDir`/`SidecarDataDir`, standalone sidecar mode (`plugin.go:814-821`, `~/.gemini/config/sidecars/agy-hq-console`) has `ANTIGRAVITY_EXECUTABLE_DATA_DIR` set without `PLUGIN_DATA`, and POSIX `AF_UNIX` `sockaddr_un.sun_path` is strictly capped at **108 bytes on Linux / 104 bytes on macOS**.
4. Both `internal/extension/sidecar.go:84-96` and `main.mjs:27-45,97-110` probe `configDir`/`appDataDir` for `preload.js` (and `config.json`), which are **refused paths** under Linux sidecar sandboxing and emit `sidecar.log` denials.

**Complete Zero-Exception Hardened Design:**
1. **Canonical Short Socket Name (`c.sock`), `hostpaths.Roots` Discovery & `sun_path` Guard (`internal/hostpaths/hostpaths.go`, `internal/webui/console_socket.go`):**
   - Extend `hostpaths.Roots` with `PluginDataDir string` (`json:"pluginDataDir,omitempty"`, captured from `PLUGIN_DATA` / `HQ_PLUGIN_DATA_DIR` in `PersistFromLiveEnv`, defaulting to `filepath.Join(appDataDir, "plugin_data", "agy-hq")`) and `SidecarDataDir string` (`json:"sidecarDataDir,omitempty"`, defaulting to `filepath.Join(appDataDir, "sidecar_data")`).
   - Use canonical short filename **`c.sock`** (6 chars) so paths fit comfortably under the 104/108-byte `sun_path` ceiling on standard hosts:
     - **Plugin sidecar mode:** `<PluginDataDir>/c.sock` (inside sandbox: `${PLUGIN_DATA}/c.sock` — bind-mounted read/write by default!).
     - **Standalone sidecar mode (`plugin.go:814-821`, `PLUGIN_DATA` unset):** `<SidecarDataDir>/agy-hq-console/data/c.sock` (inside sandbox: `${ANTIGRAVITY_EXECUTABLE_DATA_DIR}/c.sock` — also bind-mounted read/write by default!).
   - **`hq daemon` Dual-Listener (`cmd/hq/ops_cli.go`, `internal/webui/console_socket.go`):** Continues serving `127.0.0.1:4242` TCP (browser/CLI/`curl`) **and** binds `AF_UNIX` (`0600`, stale-socket cleanup on start, same `webui.NewHandler` + CSRF + `VC-10` host check) on the active canonical socket path(s) whose parent directory exists and passes `len(sockPath) <= 100`. Records active listener path(s) in `<vault>/private/runtime/console_socket.json` (`0600`) for `hq doctor`.
   - **Deep-Home `sun_path` Overflow Fallback (`len(sockPath) > 100`):** If a host has an extraordinarily deep home path exceeding 100 bytes for `c.sock`, `hq daemon` refuses silent `ENAMETOOLONG` failure, logs a clear `hq doctor` diagnostic, and supports an explicit short path `<home>/.cache/agy-hq/c.sock` (strictly outside `appDataDir`, `configDir`, private `/tmp`, and `/run/user` which triggers sandbox credential-overlap warnings) with a single opt-in `read_write_paths` entry (`0` network exceptions).
2. **Update BOTH Go `internal/extension/sidecar.go` AND Node Fallback `main.mjs`:**
   - **Go `hq sidecar console` (`internal/extension/sidecar.go`):** Add `ConsoleSidecarOptions.SocketPath` resolving in order: `HQ_DAEMON_SOCK` → `${PLUGIN_DATA}/c.sock` → `${ANTIGRAVITY_EXECUTABLE_DATA_DIR}/c.sock` (falling back to TCP `127.0.0.1:4242` only when unsandboxed/no socket exists). Configure `rp.Transport` with a custom `net.Dialer{}.DialContext(ctx, "unix", socketPath)` while keeping `req.Host = "127.0.0.1:4242"` for `VC-10` host validation.
   - **Node fallback (`main.mjs`):** Identical probe order (`HQ_DAEMON_SOCK` → `join(PLUGIN_DATA, 'c.sock')` → `join(ANTIGRAVITY_EXECUTABLE_DATA_DIR, 'c.sock')` → unsandboxed `127.0.0.1:4242`) using `http.request({ socketPath, headers: { host: '127.0.0.1:4242' } })`.
   - **Zero Refused `configDir`/`appDataDir` Probes:** Delete `configDir`/`appDataDir` `preload.js` reads in `sidecar.go:84-96` and `main.mjs:97-110` (plus `resolveDefaultCwd()` reading `appDataDir/hq/config.json` in `main.mjs:27-45`). Serve the self-contained embedded `fallbackPreloadJS` directly (checking only `filepath.Join(scriptDir, "preload.js")` inside `${PLUGIN_ROOT}` if present).
3. **Self-Contained Bundled Binary inside `${PLUGIN_ROOT}` (`internal/plugin/plugin.go:626-635`, `launch.sh`):**
   - Replace `os.Symlink(targetBin, linkPath)` in `ensureConvenienceBinSymlink` (`plugin.go:626-635`, renamed `ensureBundledPluginBinary`) with an atomic regular-file copy (`copyFileMode(targetBin, dst, 0o755)`) into `${PLUGIN_ROOT}/bin/hq` during `hq plugin install` / `hq upgrade` (never a symlink escaping `${PLUGIN_ROOT}`!).
   - Update `launch.sh` to check `$SCRIPT_DIR/../../bin/hq` (inside `${PLUGIN_ROOT}`) **first** and immediately `exec "$HQ_BIN" sidecar console` without probing refused `$HOME/.local/bin/hq` paths when the bundled binary is present (falling back cleanly to system `node "$SCRIPT_DIR/main.mjs"` if unbuilt in a dev checkout).
4. **Zero-Exception `sidecar.json` & No In-Sidecar Daemon Spawning (`H5-D` Parity):**
   - Declare minimal `"sandbox": {}` in `.agents/plugins/agy-hq/sidecars/agy-hq-console/sidecar.json` (byte-identical to `templates/sidecars/agy-hq-console/sidecar.json`, plus matching `launch.sh`/`main.mjs` parity under Gate `H5-D`) — **ZERO `allowed_http_hosts`, ZERO `allow_unrestricted_network`, ZERO `allow_unrestricted_rpcs`, ZERO `disable_sandbox`**.
   - Remove `systemctl`/`launchctl`/`hq daemon` subprocess spawning from `sidecar.go:111-178` (`SuperviseDaemon` default `false`) and `main.mjs:135-241`; daemon lifecycle stays strictly in `hq daemon install`, `hq doctor --fix`, and `SessionStart` (outside the sidecar sandbox). Render a clean non-crashing diagnostic card (`hq daemon start` / `hq doctor`) when `c.sock` is unavailable.
   - Add a `sidecar-sandbox` readiness check to `internal/doctor/doctor.go` and **empirically verify under Linux sidecar sandbox + `sidecar.log` zero-denial inspection** during Phase 2D before marking complete.

---

## 4. Token, Latency & Quota Economics

| Component | Frequency (Active Workday) | Daily Spawns / Calls | Est. Tokens / Day | Quota Cap & Guardrail |
|---|---|---|---|---|
| **Plane 1 + 2 (`radar`, `calendar_sync`, `watcher`, `pulse`, `Stage A`)** | Every `15m` (`→ 45m` quiet; `0` during `4h` idle / OOO) + `30m` calendar cache + `<= 2ms` `Stop` touch | `0` spawns | **`0`** | `0` LLM cost; `429` cooldowns protect external APIs |
| **Stage B: Provenance-Scoped Prep (`inbox-triage` + `work-ahead-prep`)** | Only on deltas `>= MinPrepScore (45)`, batched per scope | `4–10` spawns (`quick`/`routine`) | `~100–200k` Flash | `proactive.max_daily_prep_spawns: 12` (sub-cap within `quota.max_daily_spawns`); `max_active_prepared: 10` |
| **Stage C: Hidden Zero-Tool Editorial Gate (`ls_gate.go`)** | Only on non-critical, non-`<24h`-deadline `TierInterrupt` | `3–8` 1-turn calls (`~1–2s` each) | `~12k` Flash | Exempt from `max_daily_spawns`; own `proactive.max_daily_gate_calls: 30` cap; `customizationDiscoveryConfig` ensures `0` rules/hooks/Vault injection |
| **Nightly Batched Outcome Grader** | `1×` nightly inside `sleep-consolidate` (`<= 10` closed briefs) | `1` 1-turn call | `~4k` Flash | Single batched prompt; skipped if `0` closed briefs |
| **UI Actions (`Approve`, `Snooze`, `Resolve`, `Undo`, `Not Useful`)** | Per human click | `0` calls | **`0`** | Pure Ring-0 Go execution (`< 15 ms` local over `c.sock`) |
| **Total Incremental Budget** | Active workday (0 on idle/OOO days) | `4–10` spawns + `4–9` tiny gates | **`~115–220k` Flash tokens/day** | Less than `20%` of one heavy coding turn |

---

## 5. Concrete Day-in-the-Life Walkthroughs (Home vs. Enterprise Pack)

### 5.1 Home Workstation (macOS / Linux — Gmail + Calendar + GitHub + Local Git)
- **07:00 AM (Adaptive Morning Warmup):** User typically starts at `08:30`; `radar.RefreshCalendarCache` confirms no `outOfOffice` slot in `memory/pulse/calendar_cache.json`. `hq daemon` wakes from `4h` overnight idle sleep, runs `0`-token `watcher` (`gmail` + `github` multi-view `poll_reviews` / GraphQL `poll_authored_prs` / `poll_assigned_issues`), `pulse`, and `radar`. One authored GitHub PR (`org/repo/pull/42`) returned `ci_state: "FAILURE"` in `poll_authored_prs`'s single GraphQL query; Stage A scores it `75` (`top_of_mind` repo match `+30`, `ci_state == "FAILURE"` `+30`, open authored PR `+15`). Daemon pre-stages the PR details via `verb_routes` → `read_pr` (`gh pr view --json ... -- https://github.com/org/repo/pull/42`) into a Context Bundle. Stage B runs quarantined `inbox-triage` (`ProfileQuarantinedReader`), submits via `strictArgv`-safe `hq outbox add --prep-b64=<b64>`, clears Stage C (`surface`), and places the brief at the top of `HQ Console`.
- **08:35 AM (Desktop Open):** User opens Antigravity. `SessionStart` Zone 2 injects `Live Top-of-Mind Radar` + `Prepared Queue: 1 ready — open HQ Console`. Front Desk chat stays completely clean. User opens `HQ Console` (served over `${PLUGIN_DATA}/c.sock` via sandboxed `hq sidecar console`), reads the expanded brief in 10 seconds, clicks **`Open Ready Thread`** with steer *"fix the failing test"* (`ActiveTask.TaintedOrigin = true` enforces `hq propose` on any external push/comment while allowing full local editing and tests in an isolated worktree).
- **02:15 PM (Active Workday — In-Place Update & 0-Token Approve):** An email arrives matching an active `WaitingOn` goal asking to reschedule tomorrow's 3 PM call. Stage B reads the pre-staged thread + `freebusy`, stages a `participant_lock` reply via `hq offer stage`, and submits a `PreparedBrief` via `--prep-b64`. Stage C passes (`surface`). Ten minutes later, a follow-up email on the **same** `(Connector, Account, ThreadKey)` clarifies the room link — `outbox.Add` executes its provenance-partitioned `--update-existing` path *before* `EvaluateDelivery` cooldowns, appending an in-place `Updates (1)` entry to the existing Console card (no duplicate and no push spam!). User clicks **1-Click `Approve & Execute`** in Console → Go verifies SHA-256 + live `InspectThread` and sends in `0` LLM tokens.
- **06:45 PM (Laptop Closed / Away > 10m):** Desktop Antigravity is closed (`!HasReachableLSSession`) while `front_desk.json` remains leased. `hq daemon` keeps polling `0`-token monitors and `calendar_cache.json`; a `<24h` deadline `pulse` alert passes Stage C's degraded fallback. Because `kernel.DispatchOutboxToFrontDesk` decouples mobile bridge fan-out from Front Desk LS delivery, it immediately marks `ConsoleSurfacedAt` and pushes to the user's configured mobile channel bridge (`when_away`) without spinning retries against the closed IDE; 1-tap `Snooze → Tomorrow 9 AM` runs in `0` tokens. Routine non-urgent emails stay staged and wait cleanly in `events.json` until desktop LS returns.

### 5.2 Enterprise Extension Pack (Same Core + SHA-256-Pinned `hq-extension.json` Pack)
- The user installs a companion enterprise pack registering connectors for `chat` (`list_rooms` + 4-tier `room_priority`), `code_review` (`poll.views: ["incoming", "outgoing"]`), `issue_tracker` (`poll.views: ["assigned", "mentions"]`), `docs`, `calendar` (`schedule_slots`), and a non-Git workspace provider ([RFC-0025](0025-pluggable-workspace-providers.md)).
- Zero core `agy-hq` Go changes are required:
  - `radar.RefreshTopOfMind` automatically ingests the pack's non-Git workspace status + owner-authored `outbound_signals`; `radar.RefreshCalendarCache` syncs OOO/meeting metadata via `desktop_piggyback.go` when desktop-scoped credentials are required.
  - `room_priority` skips `P3` muted rooms and issues `0` message RPCs on quiet `P0`/`P1` rooms; a `429` on one room isolates only that room under `[15m, 30m, 60m]` cooldown while preserving its cursor (`PR-5`).
  - A reviewer comment on an active change matching today's Top-of-Mind topic pre-stages a Context Bundle, runs quarantined prep (`--prep-b64`), passes Stage C against `rules/explicit.md`, surfaces at the top of `HQ Console` with `[EXTERNAL]` confidentiality checks, and lets the user snooze with typed `WakePredicate { kind: "review_activity" }` or click `Not Useful → "Skip automated bot pings"` (writing `Avoid: Skip automated bot pings` to `rules/explicit.md`).

---

## 6. Alternatives Considered & Rejected

| Alternative | Why Rejected (Primary-Source Grounded) |
|---|---|
| **1. Separate `internal/workahead/state.json` store (`RankWorkAhead = 36`)** | Creates split-brain truth against `internal/outbox/` (`items.jsonl`, `Decisions`, `Corroboration`, `pulse.ExecuteDecision`, `internal/channels/`, `internal/rsi/`). Extending `OutboxItem` + off-row `briefs/<id>.{md,html}` eliminates an entire lock rank and unifies all surfaces for free. |
| **2. Quarantined `hq workahead submit --file=...` or raw multi-field `--evidence-json` flags** | `--file=...` is physically impossible under `ProfileQuarantinedReader` (`pre_tool.go:404-431` blocks `write_file`, `strictArgv` blocks redirects/pipes), and live `hq hook pre-tool` probes proved `quarantine.go:185-267` `strictArgv` denies raw `--evidence-json`/`--in-short` carrying apostrophes, `$500`, or `\n`. Base64 `--prep-b64=<b64>` on already-allowlisted `hq outbox add` passes `strictArgv` 100% without weakening quarantine. |
| **3. Auto-materialize `[Ready]` sidebar threads for tainted channel items** | Introduces **Cross-Session Taint Laundering** (untrusted inbound prose injected into an untainted `ProfileInteractiveTask` with full shell/FS access). Forbidden by `PR-2b`; tainted items stay in Console/Mobile until explicit human click with nonce fencing + `ActiveTask.TaintedOrigin = true` → `PreToolUse` `isRestricted = true` forcing `hq propose` even on `owned_repos`. |
| **4. Run Stage C Editorial Gate *before* Stage B on raw subjects** | Stage A is `0`-token metadata only (no LLM has read the body yet). Judging subjects alone drops urgent items behind vague subjects ("Quick question") and passes empty fluff behind alarming subjects. Running Stage C on `TierInterrupt` promotion (with full `customizationDiscoveryConfig` + `effectiveGrants.deny` + `internal_gates/<id>` short-circuit) judges real finished prep at ~3–8 tiny calls/day. |
| **5. Keep `agy-hq-console` proxying `127.0.0.1:4242` with `allow_unrestricted_network` or `disable_sandbox`, or update only `main.mjs`** | Violates Antigravity sidecar hardening policy and breaks under Linux network-namespace isolation; `sidecar.json` runs `launch.sh` → Go `hq sidecar console` (`sidecar.go`), symlinked `bin/hq` escapes `${PLUGIN_ROOT}`, and `preload.js` probes touch refused `configDir`/`appDataDir`. Dual-listening on short `c.sock` (`AF_UNIX` `0600`) across both `sidecar.go` and `main.mjs` with bundled `bin/hq` and embedded `preload.js` achieves zero network exceptions. |
| **6. Always-on 24/7 multi-agent coordinator swarm** | High continuous token burn and poor fit for personal/home quota caps. Stage A `0`-token scoring + presence/OOO sleep + targeted Stage B prep + ~12k/day Stage C achieves cross-source proactivity at `< 20%` of one heavy coding turn/day. |
| **7. Replace Ring-0 `hq approve` with Turn-2 LLM execution** | Severe security regression. Ring-0 Go execution preserves `0`-token determinism, SHA-256 binding, 60s human-presence nonces, and live stale-head verification. |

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
  - `cmd/hq/main.go` (ceiling `615`): `<= 4` LOC dispatch lines; add new `cmd/hq/radar_cli.go`.
  - `internal/hooks/hooks.go` (ceiling `415`): untouched; add new `internal/hooks/truncate.go` + surgical calls in `session_start.go` / `stop.go` / `pre_tool.go`.
  - `internal/webui/webui.go` (ceiling `1115`): `<= 2` LOC route registration; add new `internal/webui/prepared_http.go` & `internal/webui/console_socket.go`.
  - `internal/kernel/workspace_lifecycle.go` (ceiling `1075`): untouched.

---

## 8. Phased Implementation Plan (Phase 2 — After Approval)

- **Phase 2A — Poll Resilience, Multi-View `hq-connector/v1`, `jsonmap` Extensions, Anti-Truncation & Home `github` Starter:**
  - `internal/connector/{manifest.go,builtin_drivers.go,jsonmap.go}`, `internal/watcher/{resilience.go,room_priority.go,watcher.go}`, `internal/hooks/truncate.go`, `templates/connectors/github/connector.json`.
  - Ships `rate_limited` (`429`) escalating `CooldownUntil`, `channel_kind`, isolated multi-view `poll.views`, `jsonmap` `trim_prefix`/`trim_suffix`/`template`/`meta_pointers`, keyed `verb_routes` + validated `param_prefixes`, `evalJSONMapConnector` `AuthenticatedParticipants` population (unlocking offline `hq offer stage` under `participant_lock: true`), `room_priority` delta cache, degraded cursor preservation, explicit `Truncated`/`HasMore` markers, `watcher.exclude_patterns`, `poll_audit.jsonl`, and the pure-declarative home `github` connector (`gh api graphql` CI polling + `gh pr/issue view|comment`).
- **Phase 2B — Live Top-of-Mind Radar, Production Calendar Cache & Presence/OOO Scheduler (`internal/radar/`):**
  - `internal/radar/{radar.go,presence.go,calendar_sync.go}`, `internal/pulse/pulse.go` (extended `CalendarSlot` + `D1` declined/OOO skip), `templates/connectors/gcalendar/connector.json` (`schedule_slots`), `internal/connector/builtin_drivers.go` (`evalBuiltinGCalendar`), `internal/watcher/desktop_piggyback.go`, `internal/store/store.go` (`RankRadar = 33`), `internal/ci/slop.go` (`lockRankedVaultJSONFiles`), `internal/vault/migrate.go` (`v14 → v15`), `internal/hooks/{stop.go,session_start.go,pre_tool.go}`, `cmd/hq/{ops_cli.go,radar_cli.go}`.
  - Ships `<= 2ms` `Stop` touch (`redact.ScrubForUntrustedOutput`) + `15m` daemon refresh, `outbound_signals`, `30m` metadata-only `calendar_cache.json` producer, Zone-2 `<= 550 B` injection above Facts, `4h` idle sleep, Calendar OOO suppression, adaptive morning warmup, and quiet-streak jitter.
- **Phase 2C — Unified Prep-First Pipeline, Context Bundles, Hidden Zero-Tool Gate & Split Rules:**
  - `internal/proactive/{score.go,brief_html.go,rules.go}`, `internal/outbox/{outbox.go,decisions.go,dispatcher.go}`, `internal/pulse/{pulse.go,act.go}`, `internal/watcher/stage.go` (Context Bundles), `internal/kernel/{kernel.go,ls_gate.go}`, `internal/hooks/{pre_tool.go,noprompt.go,dream_guard.go,session_start.go,stop.go}`, updated `.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md` + `templates/skills/work-ahead-prep/SKILL.md`.
  - Ships Stage A scoring, `strictArgv`-immune `hq outbox add --prep-b64=<b64>` submission, provenance-partitioned `--update-existing` pre-cooldown hook, single-source Ring-0 preview sync, `[EXTERNAL]` confidentiality check, pure-Go HTML sanitizer, Stage C hidden zero-tool LS gate (`customizationDiscoveryConfig` + `effectiveGrants.deny` + `internal_gates/<id>` top-of-hook short-circuit + fail-closed fallback), `memory/rules` `protectedStores` + `reAutoLedgerShell` isolation + `hq rules set-learned --body-b64`, `ActiveTask.TaintedOrigin` → `isRestricted` gating, and typed `0`-token `WakePredicate`.
- **Phase 2D — Single-Gravity Console Feed, Decoupled Headless Dispatch & `AF_UNIX` Sidecar Sandbox Hardening:**
  - `internal/webui/{prepared_http.go,console_socket.go}`, `internal/webui/assets/console.html`, `internal/kernel/events_dispatch.go`, `internal/channels/`, `internal/hostpaths/hostpaths.go`, `internal/plugin/plugin.go` (`ensureBundledPluginBinary`), `internal/extension/sidecar.go`, `.agents/plugins/agy-hq/sidecars/agy-hq-console/{launch.sh,main.mjs,sidecar.json}` + `templates/sidecars/agy-hq-console/`, `internal/doctor/doctor.go`.
  - Ships top-of-Console **"Prepared for You"** feed (`0`-token Approve, `Open Ready Thread` with `PR-2b`, 5s Undo, typed `WakePredicate` snooze, `Not Useful → why?`, in-place `Updates (N)`), decoupled `DispatchOutboxToFrontDesk` (calm Front Desk + headless `when_away` mobile push), and dual-listener `AF_UNIX` `c.sock` sandbox compliance across Go + Node verified under live Linux sidecar sandbox.
- **Phase 2E — Nightly Outcome Grading, Artifact Verification & LS Orphan GC:**
  - `internal/rsi/outcome_grader.go`, `internal/outbox/artifacts.go`, `internal/kernel/reconcile.go`.
  - Ships single batched nightly zero-tool Outcome Grader + proposal/offer outcome verifier feeding `hq rsi eval` and `hq rules set-learned --body-b64`, plus `80%`-lease soft wrap-up and `> 2h` orphan `[Auto]` cascade GC.

---

## 9. Test Plan

### Unit & Contract Tests
- `internal/radar/*_test.go`: `Stop` `O(1)` incremental update (`redact.ScrubForUntrustedOutput` secret stripping, log-dump filtering), `15m` cross-source weighting, `RefreshCalendarCache` metadata projection (verifying event descriptions are stripped), `4h` idle sleep, Calendar OOO suppression, first-meeting non-declined warmup, quiet-streak backoff, and `HQ_STRICT_LOCK_RANK=1` checks.
- `internal/connector/*_test.go` & `internal/watcher/resilience_test.go`: `jsonmap` `trim_prefix`/`trim_suffix`/`template`/`meta_pointers`, `verb_routes` + `param_prefixes` `LintManifest` compliance, `evalJSONMapConnector` `AuthenticatedParticipants` offline `hq offer stage` under `participant_lock: true`, `429` → `rate_limited` escalating cooldowns, per-room & per-view partial-failure isolation, degraded cursor carry-forward (`PR-5`), `room_priority` `last_active_at` zero-RPC skip, `Truncated`/`HasMore` flags, `exclude_patterns`, and `poll_audit.jsonl` rotation.
- `internal/proactive/*_test.go` & `internal/outbox/*_test.go`: Stage A scoring + `ci_state == "FAILURE"`, provenance-partitioned `--update-existing` (proving tainted caller targeting untainted `OutboxItem` is rejected with `PROVENANCE_MISMATCH` while authorized same-thread tainted update bypasses `thread_cooldown` without push spam), `PrepCompleted == false` downgrade, `ProfileQuarantinedReader` `strictArgv` `hq outbox add --prep-b64` acceptance on apostrophes/`$500`/`\n`/JSON (and `write_file` denial), tainted cross-proposal smuggling block, single-source `ProposalSHA`/preview sync, pure-Go HTML sanitizer XSS fuzz suite, `PR-2b` tainted `Open Ready Thread` (`ActiveTask.TaintedOrigin = true` → `PreToolUse` `isRestricted = true` blocking `owned_repos` & `forge_git` without `InteractiveGateNativeForceAsk` downgrade + child subagent inheritance + zero auto-materialization), Stage C `customizationDiscoveryConfig` payload + `internal_gates/<id>` top-of-hook short-circuit + fail-closed degraded fallback, `memory/rules/{explicit,learned}.md` write-denial matrix across `ProfileUnattendedAuto` (`work-ahead-prep`), `sleep-consolidate`, `quarantined_reader`, file/shell/`dream_guard`, and typed `WakePredicate` `0`-token evaluation.
- `internal/extension/sidecar_test.go`, `internal/kernel/events_dispatch_test.go`, `internal/rsi/outcome_grader_test.go`, `internal/kernel/reconcile_test.go`: Go `NewConsoleSidecarHandler` Unix `c.sock` proxying + zero `configDir`/`appDataDir` file reads + `sun_path` `<= 100`B guard + regular-file `ensureBundledPluginBinary`, headless `DispatchOutboxToFrontDesk` mobile push with leased `front_desk.json` and closed LS, batched outcome grade parsing, artifact outcome transitions, soft wrap-up, and LS orphan GC safety gates.

### Critical User Journey E2E Suite (`internal/e2e/`)
- **`CUJ-64` (Connector Resilience, Multi-View & Anti-Truncation):** Simulated `429` storm on one chat room/view isolates failure without dropping sibling rooms/views, arms escalating `CooldownUntil`, preserves degraded cursors, and emits explicit `Truncated` notice on `max_pages` overflow.
- **`CUJ-65` (Live Top-of-Mind Radar, Live Calendar Cache & Presence/OOO Sleep):** Untainted interactive `Stop` updates `top_of_mind.json` in `<= 2ms` via `redact.ScrubForUntrustedOutput` and injects `<= 550 B` into Zone 2 (omitting tainted brief titles); `radar.RefreshCalendarCache` writes metadata-only `calendar_cache.json` (zero descriptions), driving `D1` non-declined filtering, Calendar OOO suppression, and `4h` idle sleep while allowing `ignore_idle: true` monitors.
- **`CUJ-66` (Provenance-Safe Prep-First Unified Outbox & `PR-2b`):** Inbound untrusted email matching Top-of-Mind pre-stages a Context Bundle, runs strictly under `ProfileQuarantinedReader` (`strictArgv`-safe `hq outbox add --prep-b64` carrying apostrophes/`$500`/`\n` + offline `hq offer stage`), clears hidden zero-tool Stage C gate (verifying `customizationDiscoveryConfig` + `internal_gates/<id>` zero-contamination short-circuit), executes in `0` tokens on `POST /api/outbox/act`, and proves `Open Ready Thread` on a tainted brief sets `ActiveTask.TaintedOrigin = true` forcing `PreToolUse` `isRestricted = true` (`hq propose` required even on `owned_repos`).
- **`CUJ-67` (Provenance-Partitioned In-Place Updates, Typed `WakePredicate` Snooze & `PR-4` Rule Isolation):** Authorized same-thread follow-up updates existing tainted `OutboxItem` in place (`Updates (1)`) past `thread_cooldown` while cross-trust tainted update targeting an untainted `pulse` `EntityKey` fails closed (`PROVENANCE_MISMATCH`); typed `WakePredicate` wakes in `0` tokens only when backing connector is healthy; 5s Undo restores resolved card; `Not Useful` writes only sanitized `Avoid: <user_note>` to `rules/explicit.md`, and direct writes to BOTH `rules/explicit.md` and `rules/learned.md` are denied across `ProfileUnattendedAuto` (`work-ahead-prep`), `sleep-consolidate`, and tainted sessions.
- **`CUJ-68` (Home Multi-Channel `github` Starter, Calm Front Desk & Decoupled Headless Mobile Push):** Mock declarative `github` connector polls `poll_reviews` + GraphQL `poll_authored_prs` (`ci_state: "FAILURE"`) + `poll_assigned_issues`, populates `top_of_mind.json`, reads PR details via `verb_routes`/`param_prefixes`, stages an offline `offers.comment` under `participant_lock: true`, keeps Front Desk scrollback calm while surfacing in Console, and proves desktop-closed (`!HasReachableLSSession`) `<24h` deadline alerts with a leased `front_desk.json` immediately push to the mobile bridge without retry exhaustion.
- **`CUJ-69` (Outcome Grading, Orphan GC & Zero-Exception `AF_UNIX` Sidecar Sandbox):** Batched nightly Outcome Grader records `outcome_grade`/`failure_stage` into RSI v2; orphaned `[Auto]` cascade `> 2h` is archived cleanly; dual-listener `c.sock` serves Console API through Go `NewConsoleSidecarHandler` and `main.mjs` with bundled non-symlink `bin/hq`, embedded `preload.js` (zero refused host reads), `H5-D` parity, and `"sandbox": {}`.

---

## 10. Irreducible Product Decisions (For Final Sign-Off Before Phase 2)

All internal architectural tensions (unified `outbox` vs parallel store, `strictArgv`-immune `--prep-b64` quarantine submission, provenance-partitioned `--update-existing`, `PR-2b` `ActiveTask.TaintedOrigin` + `isRestricted` gating, Stage C `customizationDiscoveryConfig` + `internal_gates/<id>` hook isolation, decoupled headless/Calm Front Desk dispatch, live metadata-only `calendar_cache.json` producer, Go+Node `AF_UNIX` `c.sock` sidecar sandbox hardening, and typed `0`-token `WakePredicate`) are locked above on primary-source engineering grounds. Only **three genuine product/preference trade-offs** remain for owner sign-off before Phase 2 coding begins:

1. **Primary Desktop Surface & Calm Front Desk Default (`proactive.console_primary_surface`):**
   - **Recommended:** **`true` (Console-primary + Calm Front Desk)** — route all non-critical `Prepared` cards to top-of-Console + decoupled `when_away`/headless mobile bridge, reserving `[HQ] Front Desk` chat scrollback strictly for `critical: true` untainted breaches and user-scheduled reminders (plus the compact Zone-2 `Prepared Queue: N ready` counter).
   - *Alternative:* Keep mirroring every `TierInterrupt` brief into `[HQ] Front Desk` chat scrollback (higher visibility if you rarely keep `HQ Console` open, at the cost of chat scrollback clutter).
2. **Default Daily Prep Budget (`proactive.max_daily_prep_spawns`) & Local `pulse` Prep Scope:**
   - **Recommended:** Cap background Stage B prep workers at **`12`/day** (sub-budget inside `quota.max_daily_spawns`), and enable Stage B prep for **both** high-score channel deltas (`inbox-triage`) and `pulse` local triggers (**`D1: pre_meeting_prep`** over local Vault notes/dossiers + **`D9: workspace_review_pulse`** for owned workspaces with changes waiting on owner).
   - *Alternative:* Start strictly channel-only (`inbox-triage` prep) and keep `pulse` (`D1`–`D10`) purely `0`-token deterministic cards until Stage B signal quality is calibrated.
3. **Standalone Early PR for Pillar 6 (`AF_UNIX` Sidecar Sandbox Hardening) vs. Bundling in Phase 2D:**
   - **Recommended:** **Pull Pillar 6 forward as a standalone prerequisite PR** if Linux sidecar sandboxing is already active on your primary workstation today; otherwise ship **Phase 2A + 2B first** (immediate `429`/polling relief + home `github` GraphQL CI connector + live Top-of-Mind Radar & `calendar_cache.json` OOO/presence) and land sidecar sandbox hardening cleanly alongside the new Console feed in **Phase 2D**.

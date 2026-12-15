# RFC-0037: Live Top-of-Mind Radar, Extensible Multi-Channel Signal Bus & Prep-First Proactive Work-Ahead

- **Status:** Draft — Rev 2 (Phase 1 Adversarially Stress-Tested; Awaiting Review & Approval)
- **Created:** 2026-12-15
- **Updated:** 2026-12-15 (Rev 2 — Unified `outbox` store, `PR-2b` cross-session taint-laundering defense, hidden zero-tool LS gate spec, `AF_UNIX` sidecar sandbox IPC, declarative multi-view polling, typed `WakePredicate`, and token/quota economics)
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 32 — Forensic Audit: Why `agy-hq` Feels Reactive During the Day](../research/32_live_top_of_mind_radar_and_proactive_work_ahead_audit.md)
- **Builds On:** [RFC-0014](0014-proactive-engine-and-living-context.md), [RFC-0016](0016-sidebar-conversation-archive-sync.md), [RFC-0017a](0017a-connector-protocol-and-watcher-engine.md), [RFC-0017b](0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](0017d-enterprise-extensibility-and-portability.md), [RFC-0021](0021-customizable-approval-policy-and-ux.md), [RFC-0023](0023-front-desk-channel-bridge.md), [RFC-0024](0024-memory-v2-prediction-and-eval.md), [RFC-0026](0026-declarative-scoped-delegates.md), [RFC-0027](0027-muse-proactive-actions.md), [RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md), [RFC-0031](0031-live-monitors-and-verify-before-interrupt.md), [RFC-0033](0033-nightly-consolidation-hardening.md), [RFC-0035](0035-generic-telemetry-and-hot-path-optimization.md), [RFC-0036](0036-watcher-daemon-prestaging.md)

---

## 1. One-Page Summary

Today, `agy-hq` has strong Ring-0 primitives (0-token daemon, cryptographic SHA-256 approvals, monotonic provenance tainting, daemon pre-staging, 4-layer memory, 1-tap `outbox` decision execution, and pluggable extension packs), yet daily operation still feels **reactive**:

1. **Intraday awareness freezes between 3 AM and 7:30 AM:** transcripts are digested once nightly, `hq pulse` watches only manually registered goals/monitors/workspaces, and non-email channels (code reviews, issue trackers, docs, active chat rooms) are either absent on home machines or polled only once a day during Morning Brief.
2. **Notifications stop at alerting instead of preparing:** when `watcher` (`inbox-triage`) or `hq pulse` fires, `agy-hq` drops a passive alert card into `[HQ] Front Desk` and waits for the user to ask it to investigate or prepare — rather than joining live intraday focus, completing reversible read-only prep first, and surfacing a ready-to-approve briefing.
3. **Polling, surfacing, and sandbox friction erode trust:** connectors lack `rate_limited` (`429`) cooldowns, chat relies on brittle static `watch_spaces` with fail-fast abort, pagination stops silently at `max_pages`, fixed 24/7 tickers ignore human idle/OOO state, routine alerts clutter Front Desk scrollback, and `agy-hq-console` assumes host `127.0.0.1:4242` TCP + `systemctl`/`launchctl` spawning that breaks under Linux sidecar sandboxing.

**RFC-0037** transforms `agy-hq` into a **self-contained, home-and-enterprise proactive brain** — **without creating a split-brain second outbox**, **without host IDE modifications**, **without external Go dependencies**, and **without relaxing any Ring-0 security boundary**:

| Pillar | Gap Today | RFC-0037 Hardened Design | LLM Tokens |
|---|---|---|---|
| **1. Live Top-of-Mind Radar & Presence (`internal/radar/`)** | Context updates once at 3 AM; tickers fire 24/7 even when idle or OOO. | Maintain `<vault>/memory/radar/{top_of_mind,presence}.json` (`RankRadar = 33`): `O(1)` (`<= 2 ms`) incremental touch in `Stop` (using already-parsed turn metadata + `internal/redact`, zero multi-transcript scan) + `15m` daemon cross-source refresh (workspaces, active goals, owner-authored `outbound_signals`). Inject `<= 550 B` trusted focus slice + prepared count (zero tainted titles) into `SessionStart` Zone 2 above Facts. Add `4h` idle sleep, Calendar OOO suppression, quiet-streak backoff (`15m → 45m`), and `±25%` jitter. | `0` |
| **2. Extensible Multi-Channel Bus & Poll Resilience (`internal/connector/`, `internal/watcher/`)** | Built-ins cover only Gmail/Calendar/static Chat; no `429` cooldowns; silent `max_pages` truncation; no home PR/issue connector. | Add additive `hq-connector/v1` capabilities: `channel_kind` (`email` \| `chat` \| `code_review` \| `issue_tracker` \| `docs` \| `calendar`), isolated multi-view `poll.views`, `outbound_signals`, and 4-tier `room_priority` (`list_rooms` + `last_active_at` delta cache). Add `rate_limited` escalating `CooldownUntil`, per-room/per-view partial-failure isolation, degraded cursor preservation, explicit `Truncated`/`HasMore` notices, `watcher.exclude_patterns`, rolling `poll_audit.jsonl`, and a pure-declarative `templates/connectors/github/` starter. | `0` |
| **3. Unified Prep-First Pipeline on `internal/outbox/` (`internal/proactive/`, `internal/outbox/`, `internal/pulse/`)** | `inbox-triage` & `pulse` drop bare alerts; separate store would split-brain Console, Mobile, and RSI. | **Zero parallel store** (no `RankWorkAhead`). Unify `watcher` + `pulse` into one funnel: **Stage A** (`0`-token cross-source scorer in `internal/proactive/score.go`) → **Stage B** (upgraded quarantined `inbox-triage` + trusted `work-ahead-prep` submitting prep metadata via existing `strictArgv`-compatible `hq outbox add` + off-row sanitized `memory/outbox/briefs/<id>.html`) → **Stage C** (hidden zero-tool `quick`-tier LS Editorial Gate ONLY on non-critical `TierInterrupt` promotion, with fail-closed fallback & honest headless behavior). | `0` when quiet; `~115–220k` Flash tokens/active workday |
| **4. Split Rule Authority (`rules/{explicit,learned}.md`)** | Background consolidation writes playbooks in the same trust tier as human rules; mutating `USER.md` busts Zone-1 prompt caches. | Separate `<vault>/memory/rules/explicit.md` (human/Front-Desk-only, write-blocked across `PreToolUse` file, shell, and `dream_guard`) from `<vault>/memory/rules/learned.md` (`<= 2.5 KB`, written strictly via `hq rules set-learned`, **tighten-only**). Kept out of Zone-1 coding prompts. | `0` |
| **5. Single-Gravity Surfacing & `PR-2b` Taint Safety (`internal/webui/`, `internal/outbox/`, `internal/channels/`)** | Alerts spam Front Desk scrollback; no in-place card updates, undo, or typed condition snooze; naive `Open Ready Thread` risks taint laundering. | **Desktop primary = top-of-Console "Prepared for You" feed** (`3` rows default, up to `10`, backed directly by `outbox.OutboxItem` + `POST /api/outbox/act` 0-token Ring-0 approve, in-place `Updates (N)`, 5s Undo, typed `0`-token `WakePredicate` snooze, inline `Not Useful → why?`). Front Desk scrollback stays calm (`critical: true` breaches + user schedules only). Mobile push defaults to `when_away` (`>10m` idle). Tainted briefs **never** auto-spawn sidebar threads (`PR-2b`). | `0` on UI/approve |
| **6. Closed-Loop Grading, Orphan GC & `AF_UNIX` Sidecar Sandbox (`internal/rsi/`, `internal/kernel/`, `internal/extension/`)** | RSI sees coarse counts only; orphan `[Auto]` cascades linger; Console `:4242` TCP proxy + `systemctl` breaks under Linux sidecar sandbox. | Single batched nightly zero-tool Outcome Grader (`<= 10` closed briefs, `failure_stage` attribution) + staged offer/proposal outcome verification feeding `hq rsi eval`; reverse LS orphan `[Auto]` GC + `80%`-lease soft wrap-up; dual-listener `hq daemon` (`127.0.0.1:4242` TCP + `${PLUGIN_DATA}/console.sock` `AF_UNIX` `0600`) removing in-sidecar `systemctl` spawning and requiring **zero network sandbox exceptions**. | `~4k` Flash tokens/night |

---

## 2. Goals, Non-Goals & Non-Negotiable Invariants

### Goals
1. **Home-First Parity, Enterprise-Extensible Core:** Deliver live intraday Top-of-Mind awareness, continuous multi-channel delta polling (Gmail/IMAP, Calendar, GitHub PRs/Issues, local Git repos, Antigravity transcripts), and Prep-First briefings out of the box on personal workstations while letting enterprise extension packs ([RFC-0017d](0017d-enterprise-extensibility-and-portability.md)) plug in proprietary chat, code-review, issue-tracker, and doc channels via the exact same declarative Ring-0 protocol.
2. **Single-Source Unification (No Split-Brain):** Extend `internal/outbox/` + `internal/pulse/act.go` + `internal/channels/` rather than introducing a competing work-ahead store, so Console AuxPane, CLI (`hq outbox act`), Mobile Channel Bridges, `Verify-Before-Interrupt` corroboration, and RSI v2 all share one ground-truth lifecycle.
3. **True "Prep-First" Proactivity Without Alert Fatigue:** Replace passive notifications with verified, cross-source `PreparedBrief` cards that complete reversible legwork before surfacing, routed through a single-gravity Console-first UX.
4. **Preserve Every Ring-0 Security & Portability Guarantee:** Keep deterministic Go SHA-256 approval execution (`0` LLM tokens on approve), monotonic taint propagation, `NI-5` no-bypass containment, `go.mod` pure Go stdlib ([ADR-0002](../decisions/0002-go-microkernel-binary.md)), zero host IDE modifications ([ADR-0001](../decisions/0001-option-1.5-hybrid-on-antigravity.md)), and Vault sovereignty ([ADR-0003](../decisions/0003-two-layer-oss-and-private-vault.md)).

### Non-Goals
- No host IDE frontend patches or private host-only sidebar APIs.
- No replacement of Ring-0 `hq approve` / `pulse.ExecuteDecision` with LLM-executed Turn-2 shell commands.
- No continuous 24/7 always-on multi-agent coordinator swarm burning tokens when signals are unchanged or the user is idle/OOO.
- No autonomous external writes, sends, PR merges, or ticket mutations without explicit human approval (`RFC-0003` / `RFC-0021`).
- No third-party Go dependencies in `go.mod`.

### Non-Negotiable Invariants
- **`PR-1` (Trusted-Only Top-of-Mind Ingress & Zone-2 Hygiene):** `top_of_mind.json` MUST be derived exclusively from owner-authored/local-trusted signals (untainted interactive sessions scrubbed by `internal/redact`, owned workspaces, `goals.json`, and owner-authored `outbound_signals`). Raw untrusted inbound prose and tainted brief titles MUST NEVER enter `top_of_mind.json` or `SessionStart` Zone 1/2.
- **`PR-2` (Monotonic Provenance Containment & `strictArgv` Compatibility):** Any prep worker touching an untrusted inbound channel item MUST run under `authz.ProfileQuarantinedReader` (`NI-5` no-bypass, monotonic taint fsynced first, zero network, zero `write_file`). It consumes daemon-staged Context Bundles from `<vault>/private/watch_stage/bundles/` and submits structured prep metadata strictly via single-argv `hq outbox add` (already allowlisted) + `hq offer stage` (`participant_lock` + live `InspectThread` at approve time). Untainted `ProfileUnattendedAuto` is restricted strictly to purely local/trusted triggers.
- **`PR-2b` (Zero Cross-Session Taint Laundering):**
  1. `Tainted == true` briefs MUST NEVER auto-materialize interactive `[Ready]` sidebar conversations.
  2. Expanded brief HTML (`memory/outbox/briefs/<id>.html`) is compiled exclusively by Ring-0 Go through a strict tag/attribute/`https://`-only allowlist and rendered script-free (`CSP: script-src 'none'`, sandboxed viewer).
  3. Explicit human click on **`Open Ready Thread`** for a `Tainted == true` brief MUST NOT inject raw untrusted body prose or auto-execute Turn-1 tools: it seeds ONLY an anti-cue-scrubbed (`SanitizeAntiCue`), cryptographically nonce-fenced brief summary (`<= 1,200` runes) + opaque `outbox_id`/`proposal_id`, opens with the user's explicit steer/intent, and marks `TaintedOrigin: true` on the task so `PreToolUse` enforces `InteractiveGateAlwaysPropose` (requiring `hq propose` + `ask_question` on every external mutation, including `owned_repos`).
- **`PR-3` (Ring-0 Approval Determinism & Single-Source Preview Sync):** Clicking **Approve & Execute** invokes `POST /api/outbox/act` → `pulse.ExecuteDecision` → `approvals.ApproveProposal` in Go (`0` LLM tokens, SHA-256 + `PayloadSHA256` + stale-head check). Whenever a brief attaches a `ProposalID`, Ring-0 Go deterministically overwrites the card's `ProposalSHA8` and preview text from the staged proposal + payload file and enforces `outbox.ValidateDecisionOptions` (blocking tainted cross-proposal smuggling).
- **`PR-4` (Immutable Human Rules vs. Tighten-Only Learned Notes):** `<vault>/memory/rules/explicit.md` (`<= 4,000` B) is strictly read-only to all `[Auto]` and tainted sessions across `PreToolUse` file guards (`isProtectedPolicyFilePath`), shell guards (`isProtectedPolicyShellMutation` + `reAutoLedgerShell`), and `dream_guard.go`. `<vault>/memory/rules/learned.md` (`<= 2,500` B) is updated strictly via `hq rules set-learned` under a deterministic tighten-only validator. `Not Useful` UI feedback writes only the human-entered note (`Avoid: <user_note>`), stripping all LLM/untrusted titles.
- **`PR-5` (Zero Silent Truncation & Degraded-Source Safety):** Any connector pagination or prompt slice that stops before exhaustion MUST emit explicit `Truncated`/`HasMore` markers + full-snapshot recovery path/command. Rate-limited, auth-expired, or partially failed scopes MUST carry forward prior cursors/hashes and MUST NEVER trigger false auto-retirements or `WakePredicate` wakes.
- **`PR-6` (Single New Lock Rank, Snapshot-Then-Commit & `H5-F` Compliance):** Only ONE new lock rank is added (`store.RankRadar = 33`, between `RankPulse = 32` and `RankTimers = 35`); all brief/outbox state stays under `store.RankOutbox = 60`. Zero locks are held across subprocess, network, or LS RPC I/O. All new code lives in dedicated packages/files clear of `H5-F` monolith ceilings (`kernel.go <= 2015`, `main.go <= 615`, `hooks.go <= 415`, `webui.go <= 1115`, `workspace_lifecycle.go <= 1075`).

---

## 3. Architecture & Detailed Design

### 3.1 End-to-End Unified Architecture

```mermaid
flowchart TD
    subgraph Trusted["Plane 1: Trusted Outbound Signals (0 LLM Tokens)"]
        STOP["Interactive Stop Hook (<=2ms O(1))\npresence touch + current-turn topic"]
        WS["Workspace Ledger (Git / pack providers)"]
        GL["goals.json & Approved History"]
        OUT["Connector outbound_signals\n(owner-authored mail/chat/PRs)"]
    end

    subgraph Channels["Plane 2: Extensible Multi-Channel Bus (hq-connector/v1)"]
        EM["email (Gmail / IMAP)"]
        CH["chat (4-tier room_priority delta poll)"]
        CR["code_review (GitHub PRs / pack)"]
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
        QW["Quarantined Prep Worker (inbox-triage)\nProfileQuarantinedReader · NI-5 · strictArgv"]
        TW["Trusted Prep Worker (work-ahead-prep)\nProfileUnattendedAuto (local/owned only)"]
        EG["Stage C: Hidden Zero-Tool LS Gate\n(ls_gate.go · non-critical interrupts only)\n+ rules/{explicit,learned}.md"]
        OB["Unified internal/outbox (RankOutbox=60)\nitems.jsonl + briefs/<id>.{md,html}\nVerify-Before-Interrupt + ExecuteDecision"]
    end

    subgraph Surfaces["Plane 4: Single-Gravity Surfacing (Zero Host Edits)"]
        CON["HQ Console AuxPane (Primary Desktop)\nAF_UNIX ${PLUGIN_DATA}/console.sock\nPrepared Feed · 0-Token Approve · Undo · Snooze"]
        BRG["Mobile / Chat Bridge (internal/channels/)\nDefault: when_away (>10m idle) or critical"]
        FD["[HQ] Front Desk\nZone-2 Radar (<=550B) + Critical Breaches Only"]
        THR["On-Demand Open Ready Thread\n(PR-2b nonce-fenced + AlwaysPropose if tainted)"]
    end

    Trusted --> RAD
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
    QW -->|"hq outbox add + hq offer stage"| OB
    TW -->|"hq outbox add + hq propose"| OB
    OB -->|"TierInterrupt promotion"| EG
    EG -->|"surface"| CON
    EG -->|"when_away / critical"| BRG
    EG -->|"critical only"| FD
    CON -.->|"Explicit human click"| THR
```

---

### 3.2 Pillar 1 — Live Top-of-Mind Radar & Presence-Gated Scheduler (`internal/radar/`)

#### 3.2.1 Zero-Latency Incremental `Stop` Touch + `15m` Daemon Refresh (`RankRadar = 33`)

To avoid regressing `Stop` hook latency (which RFC-0035 specifically trimmed by moving heavy transcript scans off `HandleStop` in `internal/hooks/stop.go:477-483`), `top_of_mind.json` uses a **two-speed update model**:

1. **In `HandleStop` (`<= 2 ms`, `O(1)`, untainted interactive turns only):**
   - Touches `<vault>/memory/radar/presence.json` (`LastHumanActivityAt = now`, `LastHumanActivitySrc = "hook"`).
   - Upserts ONLY the **current conversation's** focus entry directly from `tm` (already parsed by `HandleStop` at `stop.go:75` — zero scanning of other transcripts!): tracked task title + `Scope`, modified file package/directory basenames (`tm.TurnFilesModified`), strict-regex entity refs (PR/issue IDs, repo slugs, `[A-Z]{2,10}-\d+`), and `redact.Redact`-scrubbed domain nouns from the first `240` runes of human `userPrompt` (dropping lines with code blocks, JSON/log dumps `> 300` chars, hex hashes, or secret patterns).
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
- **Owner-Authored Connector Outbound Signals (`25–65`):** Optional `outbound_signals` poll (`30m` cache TTL), verified owner-authored only, scrubbed via `internal/redact` and truncated to `<= 80`-rune topic labels (`0` raw inbound prose).

**`SessionStart` Zone 2 Budget & Placement (`internal/hooks/session_start.go`):**
- Keeps Zone 1 (`USER.md` + `MEMORY.md` + Topic Index) byte-stable for prompt caching.
- Places `## Live Top-of-Mind Radar (Last 24h)` (**`<= 550 B`**, top 5 trusted topics + aggregate prepared counter `Prepared Queue: N ready — open HQ Console`, **zero tainted titles per `PR-1`**) in Zone 2 **above `## Active Vault Facts`** (trimming `Recently Reported` cap slightly from `900 B → 650 B` when Radar is present so total stays comfortably inside the `12 KB` ceiling without tail starvation). Omitted for `leanAuto` and all tainted profiles.
- Both `radar/top_of_mind.json` and `radar/presence.json` are registered in `internal/ci/slop.go` (`lockRankedVaultJSONFiles`) and `internal/hooks/pre_tool.go` (`protectedStores`).

#### 3.2.2 Presence-Gated Idle Sleep, Calendar OOO & Adaptive Backoff (`internal/radar/presence.go`)

Persisted in `<vault>/memory/radar/presence.json` (`RankRadar = 33`):
- **Human Activity Sources:** `HandleStop` interactive turns (`"hook"`), Console HTTP actions (`"console"`), `hq approve` (`"approval"`), inbound channel replies (`"channel_reply"`), and owner-authored `outbound_signals` timestamps (`"outbound_connector"`).
- **Idle Sleep (`proactive.idle_sleep_hours: 4`):** When `now - LastHumanActivityAt >= 4h`, `hq daemon` sleeps routine LLM proactive sweeps (`work-ahead` prep, non-critical `pulse` prep, non-urgent channel triage batches) while continuing `0`-token monitors/delegates marked `ignore_idle: true`.
- **Calendar OOO Suppression:** Inspects cached calendar slots (`eventType == "outOfOffice"` or all-day / `>= 3h` `"OOO"` / `"Out of office"` blocks) to set `ActiveOOOUntil`; suppresses weekday morning warmups and routine prep sweeps while OOO.
- **Adaptive Morning Warmup:** On non-OOO weekdays after idle sleep, runs one warmup scan `30m` before the learned median workday start (rolling 10-sample local/active TZ clamped `06:00–11:00`) or first non-declined timed meeting, whichever is earlier.
- **Quiet-Streak Widening & Jitter:** After `3` consecutive unchanged poll sweeps (`QuietStreak >= 3`), widens poll cadence (`15m → 30m → 45m`, resetting immediately on human activity or material delta) and applies deterministic-seedable `±25%` jitter.

---

### 3.3 Pillar 2 — Extensible Multi-Channel Signal Bus & Poll Resilience (`internal/connector/`, `internal/watcher/`)

#### 3.3.1 Additive `hq-connector/v1` Capabilities (`internal/connector/manifest.go`)

All extensions are optional additive fields in `ConnectorManifest` (`ParseManifestStrict` keeps `DisallowUnknownFields()` and `ConnectorSchemaVersion = 1` stays backward-compatible):

```go
const (
	ChannelKindEmail        = "email"
	ChannelKindChat         = "chat"
	ChannelKindCodeReview   = "code_review"
	ChannelKindIssueTracker = "issue_tracker"
	ChannelKindDocs         = "docs"
	ChannelKindCalendar     = "calendar"
)
```

1. **`ChannelKind string`** (`json:"channel_kind,omitempty"`): defaults from built-in driver (`gmail → email`, `gchat → chat`, `gcalendar → calendar`).
2. **Isolated Multi-View Polling (`Capabilities.Poll.Views []string`):**
   - Allows ONE declarative `jsonmap` or `stdio` connector to declare multiple named read-only poll verbs (e.g., `["poll_reviews", "poll_authored_prs", "poll_assigned_issues"]`).
   - Core Go executes each view independently with per-view error isolation and per-view cooldowns — a `429` or timeout on one view never aborts sibling views, and each view's items carry `ViewName` for Stage A scoring!
3. **Owner-Authored Outbound Signals (`Capabilities.OutboundSignals *OutboundSignalsCapSpec`):**
   - Declares a fast read-only verb (e.g., `list_outbound`) returning owner-authored titles/entity keys/timestamps (`30m` cache TTL, `0` LLM tokens) feeding `radar/top_of_mind.json`.
4. **Generic 4-Tier Chat `RoomPriority` (`Capabilities.RoomPriority *RoomPriorityCapSpec`):**
   - Optional `list_rooms` verb returning normalized `RoomDescriptor` (`RoomID`, `Name`, `RoomKind: "dm"|"group"|"channel"`, `MemberCount`, `Muted`, `Starred`, `LastActiveAt`, `LastOwnerPostAt`).
   - Core Go (`internal/watcher/room_priority.go`) tiers rooms: `P0` (DMs, small groups `<= 8`, static `watch_spaces` pins), `P1` (starred or owner-active in `14d`), `P2` (mention-only / large channels `>= 200` members), `P3` (muted, skipped).
   - Persists per-room metadata & `last_active_at` watermarks in `<vault>/memory/watcher/room_priority/<conn>_<acct>.json` (`7d` metadata TTL, **`0` message RPCs for rooms whose `last_active_at` did not advance**). Connectors without `list_rooms` fall back cleanly to static `watch_spaces[]` with per-room failure isolation.

#### 3.3.2 Pure-Declarative Home `github` Connector Starter (`templates/connectors/github/connector.json`)

Ships out of the box using standard `gh` CLI (`driver.builtin: "jsonmap"`, `transport.kind: "cli"`, `auto_install_plugin: false`, zero custom Go GitHub code):
- `channel_kind: "code_review"`, `capabilities.poll.views: ["poll_reviews", "poll_authored_prs", "poll_assigned_issues"]`:
  - `poll_reviews`: `gh search prs --review-requested=@me --state=open --json ...`
  - `poll_authored_prs`: `gh search prs --author=@me --state=open --json ...`
  - `poll_assigned_issues`: `gh search issues --assignee=@me --state=open --json ...`
- `outbound_signals`: `list_outbound` (`gh search prs --author=@me --sort=updated --limit=10 --json ...`) feeding `top_of_mind.json`.
- `read_quarantined`: `gh pr view` / `gh issue view` (daemon-staged into `private/watch_stage/` for offline quarantined inspection).
- `offers.comment`: approval-bound PR/issue comment staging (`hq offer stage`, verified by SHA-256 + `hq approve`).
- **Identifier compliance (`reValidItemKey`):** All `item_id`/`thread_key` values use slash/colon syntax (e.g., `org/repo/pull/142`, `org/repo/issues/88`) matching `watcher.go:41`'s `^[A-Za-z0-9._:@/-]{1,128}$` (never `#`!).

Enterprise extension packs plug in proprietary code-review, issue-tracker, chat, and document connectors using the **exact same** `channel_kind` + `poll.views` + `outbound_signals` + `room_priority` schema via SHA-256-pinned `hq-extension.json`.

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
//   PrepCompleted       bool           `json:"prepCompleted,omitempty"`
//   PrepSummary         string         `json:"prepSummary,omitempty"`
//   InShort             string         `json:"inShort,omitempty"`         // <= 220 runes 2-line hook
//   WhyNow              string         `json:"whyNow,omitempty"`          // Top-of-Mind / stake tie-in
//   DeadlineAt          string         `json:"deadlineAt,omitempty"`      // RFC3339 absolute timestamp
//   Evidence            []EvidenceRef  `json:"evidence,omitempty"`
//   BriefRelPath        string         `json:"briefRelPath,omitempty"`    // "briefs/<id>.html"
//   RelevanceScore      int            `json:"relevanceScore,omitempty"`  // 0..100
//   EditorialVerdict    string         `json:"editorialVerdict,omitempty"` // "surface" | "rollup" | "drop" | "fallback_surface" | "fallback_rollup"
//   WakePredicate       *WakePredicate `json:"wakePredicate,omitempty"`
//   Updates             []BriefUpdate  `json:"updates,omitempty"`         // in-place live timeline (capped at 10)
//   ReadyConversationID string         `json:"readyConversationId,omitempty"`
//   OutcomeGrade        string         `json:"outcomeGrade,omitempty"`
//   FailureStage        string         `json:"failureStage,omitempty"`
```

#### 3.4.2 Three-Stage Unified Funnel

##### Stage A: `0`-Token Cross-Source Opportunity Scorer (`internal/proactive/score.go`)
Pure-logic scorer invoked by `hq daemon` after `watcher.RunPrecheck`, `pulse.RunPrecheck`, and `radar.RefreshTopOfMind` (no new lock rank):
- Scores incoming channel deltas and `pulse` local findings against:
  - `radar/top_of_mind.json` overlap (`+30` if matching top-5 active topic from last 24h),
  - `goals.json` / `WaitingOn` match (`+25`),
  - Direct human ask / review-requested / `@mention` / assignee change (`+25`),
  - Concrete deadline (`< 24h`: `+25`; `24–48h`: `+15`),
  - Existing open/snoozed `OutboxItem` with matching `EntityKey` (`update_existing` fast path: appends a deduplicated `BriefUpdate` in place and re-renders `<id>.html` instead of spawning a duplicate alert!).
- **Routing thresholds:**
  - `< MinPrepScore` (`default: 45`): `0` LLM tokens (`brief_rollup` or `silent_ledger`).
  - `>= MinPrepScore` (subject to `proactive.max_daily_prep_spawns: 12` and `proactive.max_active_prepared: 10`, with preemption only when `score >= lowest_active + 15`): routes to Stage B.

##### Stage B: Provenance-Scoped Reversible Prep (`inbox-triage` + `work-ahead-prep`)
- **Untrusted channel triggers (`email`, `chat`, external `code_review`/`issue_tracker`/`docs`):**
  - Upgrades existing **`inbox-triage`** skill (no competing channel worker!) running under **`authz.ProfileQuarantinedReader`** (`NI-5`, monotonic taint fsynced first, zero network, zero `write_file`).
  - Reads daemon pre-staged **Context Bundle** (`<vault>/private/watch_stage/bundles/<hash>.json`, extending RFC-0036 `stage.go` with `0700`/`0600`, `gzip+base64`, `protectedPrivateSubs`): staged thread + matching `top_of_mind` labels + matching `goals`/`entities` excerpts + `freebusy` + linked PR/issue metadata.
  - Submits its completed brief via **existing allowlisted `hq outbox add`** (`strictArgv`-compatible single-argv flags: `--prep-completed --prep-summary=... --in-short=... --why-now=... --deadline=... --evidence-json=... --body-b64=... --entity-key=... --update-existing`, bounded `<= 16 KiB`) + `hq offer stage` (`participant_lock`).
- **Purely trusted local triggers (`pulse` `D1` pre-meeting over local notes/dossiers, `D3` dirty owned workspace, `D4` overdue `WaitingOn`, `D7` expired own proposals):**
  - Runs **`work-ahead-prep`** skill under **`authz.ProfileUnattendedAuto`** (`NI-5`, mutating CLIs hard-blocked by `PreToolUse`).
  - Inspects local Vault notes/dossiers/git diffs (read-only or ephemeral branch), stages a Ring-0 `hq propose` card when appropriate, and submits via `hq outbox add --prep-completed ...`.
- **Ring-0 Deterministic Validation Gate inside `hq outbox add` (`0` tokens):**
  1. If `--tier=interrupt` claims `PrepCompleted == false` or empty `PrepSummary` on a work-ahead run, downgrades automatically to `brief_rollup` (eliminating "plan-only" non-prep spam).
  2. Runs existing `outbox.ValidateDecisionOptions` (blocking tainted cross-proposal smuggling and `skip_checklist`).
  3. Whenever a decision references `ProposalID`, loads `approvals/<id>.json` + payload artifact to deterministically sync `ProposalSHA` and preview text (`PR-3`).
  4. Applies an **`[EXTERNAL]` recipient confidentiality check** (extending `approvals.ScanOutboundContextualPII`) stripping agent attribution footers and flagging local/internal identifiers when targeting external recipients.
  5. Compiles `<vault>/memory/outbox/briefs/<id>.html` in Go through a **strict pure-Go allowlist sanitizer** (headings, lists, tables, `<details>`, `<time datetime="...">`, `https://` links only; zero `<script>`, `<iframe>`, `javascript:`, inline `on*`, or hardcoded light/dark colors — using host CSS variables only).

##### Stage C: Hidden Zero-Tool Flash Editorial Gate (`internal/kernel/ls_gate.go`)
- **Exact Placement (Why Post-Stage B, Pre-Interrupt):** Stage A is `0`-token metadata scoring (no LLM has read the body yet); Stage B reads the staged Context Bundle and already demotes obvious noise to `brief_rollup`/`silent_ledger`. Stage C runs **exclusively when an item is promoted to `TierInterrupt` (non-critical, non-`<24h`-deadline)** inside `outbox.DispatchPendingInterrupts` Phase B (unlocked!), right alongside existing `VerifyPendingInterrupt` Mode A/B corroboration! This judges the *actual* completed brief quality, title hook, and real findings at **~3–8 tiny calls/day**.
- **Exact LS ConnectRPC Contract (`ls_gate.go`):**
  1. `StartCascade` with `source: "CORTEX_TRAJECTORY_SOURCE_AGENT_API"`, `sourceMetadata: { hideFromConversationList: true }`, `tags: ["hq_internal_gate"]`, resolved to `quick` tier (`routing.Resolve(..., ExplicitTier: "quick")`).
  2. `SendUserCascadeMessage` with strict zero-tool config: `cascadeConfig.plannerConfig.customAgent = { excludeDefaultComponents: true, toolNames: [] }`, `toolConfig.mcp.forceDisable = true`, `toolConfig.internalSearch.forceDisable = true`, `executorConfig.maxGeneratorInvocations = 1`, prompt prefixed with `[hq-internal-gate]` containing the scrubbed brief summary + `top_of_mind` labels + `rules/explicit.md` + `rules/learned.md` + `DEVALUE` rubric (strict JSON output `{"verdict":"surface"|"rollup"|"drop","reason":"..."}`).
  3. Bounded poll (`GetCascadeTrajectory`, `15s` timeout) until `CASCADE_RUN_STATUS_IDLE`, followed by immediate hidden-cascade cleanup/archive.
  4. **Hook Short-Circuiting (Zero Contamination):** Both `internal/hooks/session_start.go` and `internal/hooks/stop.go` detect `[hq-internal-gate]` / `hideFromConversationList` and immediately return without injecting Vault memory, writing `memory/journal/`, registering `tasks.json`, or decrementing `quota.max_daily_spawns` (tracked under its own `proactive.max_daily_gate_calls: 30` counter).
- **Honest Headless / Desktop-Closed Semantics & Fail-Closed Fallback:**
  - When Antigravity LS is **reachable**: full Stage B + Stage C run with zero extra API keys.
  - When Antigravity LS is **unreachable** (e.g., home laptop with IDE closed), or if the gate times out / returns unparseable output:
    - `0`-token plane (`watcher` poll + pre-staging, `pulse`, `monitors`, `radar`, mobile `0`-token approval callbacks) keeps running unaffected; pending Stage B events stay safely queued (`DeferBatchOnSpawnError`, no poisoning) until LS returns.
    - Stage C executes its **fail-closed degraded fallback**: allows items with `Critical == true`, `DeadlineAt < 24h`, or `active_goal_match`/`waiting_on_reply`; **fails closed (`fallback_rollup` → `TierBriefRollup`)** on passive tainted items with `RelevanceScore < 75` so outages never trigger alert storms.
    - Clean `EditorialBackend` Go interface allows an optional future `proactive.headless_llm` pure-stdlib HTTPS backend if a user later wants 24/7 desktop-closed LLM gating without requiring API keys by default.

---

### 3.5 Pillar 4 — Split Rule Authority (`rules/{explicit,learned}.md`)

- **Why separate from `<vault>/USER.md`:** `USER.md` sits in `SessionStart` Zone 1 (byte-stable prompt-cache prefix shared across every coding/writing turn). Writing `Avoid: ...` proactive triage preferences into `USER.md` would bust prompt caches across active sessions and bloat coding prompts with alert-triage rules.
- **`<vault>/memory/rules/explicit.md` (`<= 4,000` B):** Human/Front-Desk-owned explicit attention rules (`Focus on:`, `Avoid:`). Hard write-blocked to all `[Auto]` and tainted sessions in `isProtectedPolicyFilePath` (`noprompt.go`), `isProtectedPolicyShellMutation` (`noprompt.go`), `reAutoLedgerShell` (`noprompt.go`), AND `dream_guard.go`. Editable via `hq rules add` or Console `Not Useful` popover (human note only; LLM/untrusted titles stripped per `PR-4`).
- **`<vault>/memory/rules/learned.md` (`<= 2,500` B):** Agent-distilled proactive calibration rules updated during `sleep-consolidate` strictly via canonical CLI `hq rules set-learned` (added to `isAllowedSleepConsolidateHQArgv` in `noprompt.go:72-143`), validated in Go to enforce `<= 2,500` B and **tighten-only** directives (can raise the bar on noisy categories, never weaken explicit rules or approval policies).
- Both files are read **only** by Stage C Editorial Gate and proactive prep prompts — never injected into Zone 1 of general coding sessions.

---

### 3.6 Pillar 5 — Single-Gravity High-Gravity Surfacing (`internal/webui/`, `internal/outbox/`, `internal/channels/`)

To prevent 4-channel notification fatigue, RFC-0037 enforces a **Single-Gravity Surface Policy**:

| Surface | Role | Default Delivery Rule |
|---|---|---|
| **1. `HQ Console` AuxPane — "Prepared for You" Top Feed** (`internal/webui/prepared_http.go`, `console.html`) | **Primary Desktop Surface** | Default top section above Tasks/Workspaces/Obs (`3` rows visible + `Show N More` up to `10`). Displays all `surface`-verdict `OutboxItem` briefs (`PrepCompleted == true` first, followed by actionable `pulse` cards). |
| **2. `[HQ] Front Desk` Chat Scrollback** | **Calm Conversational Coordinator** | When `proactive.console_primary_surface: true` (default), stops dumping routine channel/`pulse` alerts into Front Desk chat! Receives **only** `critical: true` untainted breach alerts and explicit user-scheduled reminders, plus the compact Zone-2 `Radar + Prepared Queue (N ready)` counter. |
| **3. Mobile / Chat Bridge (`internal/channels/`)** | **Away-from-Desk & Mobile Push** | Pushes `surface`-verdict `TierInterrupt` briefs **only when `now - LastHumanActivityAt > 10m` (`when_away`, default) or `critical: true`** (configurable: `when_away` \| `always` \| `critical_only`), with existing 1-tap signed `Approve` / `Snooze` / `Dismiss` callbacks. |
| **4. Antigravity Sidebar `[Ready]` Threads** | **Deep-Dive On-Demand** | **On-demand click (`Open Ready Thread`) by default.** Optional auto-materialization (`proactive.auto_materialize_threshold`, default `0` = off) applies **strictly to `Tainted == false` trusted briefs** (`PR-2b`), auto-archived via RFC-0016 on resolve/expiry. |

**Console Micro-UX & Unified Actions (extending `POST /api/outbox/act` + `pulse.ExecuteDecision`):**
- **Conclusion-First Card + Absolute Deadline Chip (`<time datetime="...">`) + `Ready: <Action>` Badge:** Clicking expands `<vault>/memory/outbox/briefs/<id>.html` inside a script-free viewer (`CSP: script-src 'none'`).
- **In-Place Live Updates (`Updates (N)`):** Matching `EntityKey` deltas append a deduplicated `BriefUpdate` and re-render `<id>.html` in place — zero duplicate cards.
- **1-Click `Approve & Execute`:** Existing `ActionApproveProposal` → `approvals.ApproveProposal` in Go (`0` LLM tokens).
- **`Resolve` + 5-Second Undo Toast (`ActionUndoResolve`):** Soft-transitions to `acted_handled` with a 5s reversible undo button and collapsible `Resolved (48h)` drawer.
- **Snooze (Fixed or Typed `0`-Token `WakePredicate`):** `2h`, `Tomorrow 9 AM`, `Next week`, or structured wake predicate (`On reply`, `On CI status change`, `On PR review`, `On workspace change`, mandatory `7d` fallback TTL, gated by `PR-5` healthy-connector check).
- **`Not Useful → why?` Popover (`ActionNotUseful`):** Quick tags (`Already handled`, `Too noisy`, `Wrong timing`) + optional free-text note → writes sanitized `Avoid: <user_note>` to `rules/explicit.md` (`PR-4`).
- **`Open Ready Thread` (`ActionOpenReadyThread`):** Enforces `PR-2b` (trusted briefs open normal interactive task; tainted briefs open nonce-fenced `<= 1,200`-rune passive summary with explicit human steer and `TaintedOrigin: true` → `InteractiveGateAlwaysPropose`).

---

### 3.7 Pillar 6 — Closed-Loop Outcome Grading, Orphan GC & `AF_UNIX` Sidecar Sandbox Hardening

#### 3.7.1 Nightly Outcome Grader & Artifact Verification (`internal/rsi/outcome_grader.go`, `internal/outbox/artifacts.go`)
- Runs once nightly during `sleep-consolidate` as **one batched zero-tool `quick`-tier `ls_gate.go` call** covering up to `10` recently closed `OutboxItem` briefs (~4k Flash tokens/night), classifying:
  - `OutcomeGrade`: `high_value_completed` | `useful_info_only` | `partially_helpful` | `ignored_or_abandoned` | `user_corrected_or_rejected` | `false_positive_or_stale`
  - `FailureStage`: `none` | `mining` | `title_hook` | `timing` | `work_ahead` | `briefing`.
- Deterministic Ring-0 artifact verifier checks linked proposal/offer outcomes (`approved_and_executed` vs `rejected` vs `expired_unused` vs `superseded`), emits non-PII counters to `internal/obs/metrics`, and feeds `hq rsi eval` ([RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md)) + bounded `hq rules set-learned` distillation.

#### 3.7.2 Reverse LS Orphan GC & Soft Wrap-Up (`internal/kernel/reconcile.go`)
- Heartbeat inspects active `[Auto]` conversations against `GetAllCascadeTrajectories` (with an `updateTime`-keyed tail cache so idle ticks issue `0` trajectory RPCs):
  - Sends a single soft wrap-up message when an `[Auto]` worker crosses `80%` of its lease `max_runtime` so it checkpoints cleanly before hard RFC-0033 lease fencing.
  - Enqueues RFC-0016 sidebar archive for orphaned `[Auto]` cascades older than `2h` whose event is terminal (`done`/`dropped`), never touching Front Desk, pinned, or interactive threads.

#### 3.7.3 Sidecar Sandbox Hardening via `AF_UNIX` Dual-Listener (`agy-hq-console`)
Under Linux sidecar sandboxing, network-namespace isolation separates the sandbox's `127.0.0.1` from the host's `127.0.0.1:4242`, `appDataDir` paths are refused, and spawning `systemctl`/`launchctl`/`hq daemon` inside the sandbox either fails or traps the daemon inside the sandbox.

**Hardened Zero-Exception Design:**
1. **Dual-Listener `hq daemon` (`internal/webui/`, `cmd/hq/ops_cli.go`):**
   - Continues listening on `127.0.0.1:4242` TCP (browser, CLI, `curl`) **and** binds a companion `AF_UNIX` pathname socket at `<plugin_data>/agy-hq/console.sock` (mode `0600`, stale-socket cleanup on start, same `webui.NewHandler` + CSRF + `VC-10` host-header check).
   - Because Linux `AF_UNIX` pathname sockets resolve via VFS inode across network namespaces and `PLUGIN_DATA` is already bind-mounted read/write into the sidecar sandbox by default, **`main.mjs` proxies over `http.request({ socketPath: join(PLUGIN_DATA, 'console.sock'), headers: { host: '127.0.0.1:4242' } })`** (falling back to `127.0.0.1:4242` when unsandboxed on macOS/dev).
2. **Zero-Exception `sidecar.json` (`H5-D` byte-parity across `.agents/plugins/agy-hq/sidecars/agy-hq-console/` and `templates/sidecars/agy-hq-console/`):**
   - Declares an explicit minimal `"sandbox": {}` block — **ZERO `allowed_http_hosts`, ZERO `allow_unrestricted_network`, ZERO `allow_unrestricted_rpcs`, ZERO `read_write_paths` outside `PLUGIN_DATA`, and ZERO `disable_sandbox`**!
3. **Remove In-Sidecar Daemon Spawning (`main.mjs`, `internal/extension/sidecar.go`):**
   - Move `systemctl --user` / `launchctl` daemon auto-start strictly to `hq daemon install`, `hq doctor --fix`, and `SessionStart` (outside the sidecar sandbox).
   - When both `console.sock` and `127.0.0.1:4242` are unreachable, render a crisp non-crashing diagnostic card (`hq daemon start` / `hq doctor`) instead of spawning blocked subprocesses.
   - Add a `sidecar-sandbox` readiness check to `internal/doctor/doctor.go` and **empirically verify under Linux sidecar sandbox + `sidecar.log` zero-denial inspection** during Phase 2D before marking complete.

---

## 4. Token, Latency & Quota Economics

| Component | Frequency (Active Workday) | Daily Spawns / Calls | Est. Tokens / Day | Quota Cap & Guardrail |
|---|---|---|---|---|
| **Plane 1 + 2 (`radar`, `watcher`, `pulse`, `Stage A`)** | Every `15m` (`→ 45m` quiet; `0` during `4h` idle / OOO) + `<= 2ms` `Stop` touch | `0` spawns | **`0`** | `0` LLM cost; `429` cooldowns protect external APIs |
| **Stage B: Provenance-Scoped Prep (`inbox-triage` + `work-ahead-prep`)** | Only on deltas `>= MinPrepScore (45)`, batched per scope | `4–10` spawns (`quick`/`routine`) | `~100–200k` Flash | `proactive.max_daily_prep_spawns: 12` (sub-cap within `quota.max_daily_spawns`); `max_active_prepared: 10` |
| **Stage C: Hidden Zero-Tool Editorial Gate (`ls_gate.go`)** | Only on non-critical, non-`<24h`-deadline `TierInterrupt` | `3–8` 1-turn calls (`~1–2s` each) | `~12k` Flash | Exempt from `max_daily_spawns`; own `proactive.max_daily_gate_calls: 30` cap; `0` Vault injection |
| **Nightly Batched Outcome Grader** | `1×` nightly inside `sleep-consolidate` (`<= 10` closed briefs) | `1` 1-turn call | `~4k` Flash | Single batched prompt; skipped if `0` closed briefs |
| **UI Actions (`Approve`, `Snooze`, `Resolve`, `Undo`, `Not Useful`)** | Per human click | `0` calls | **`0`** | Pure Ring-0 Go execution (`< 15 ms` local) |
| **Total Incremental Budget** | Active workday (0 on idle/OOO days) | `4–10` spawns + `4–9` tiny gates | **`~115–220k` Flash tokens/day** | Less than `20%` of one heavy coding turn |

---

## 5. Concrete Day-in-the-Life Walkthroughs (Home vs. Enterprise Pack)

### 5.1 Home Workstation (macOS / Linux — Gmail + Calendar + GitHub + Local Git)
- **07:00 AM (Adaptive Morning Warmup):** User typically starts at `08:30`; no OOO block on Calendar. `hq daemon` wakes from `4h` overnight idle sleep, runs `0`-token `watcher` (`gmail` + `github` multi-view `poll_reviews`/`poll_authored_prs`/`poll_assigned_issues`), `pulse`, and `radar`. One authored GitHub PR (`org/repo/pull/42`) failed CI overnight; Stage A scores it `75` (`top_of_mind` repo match + authored PR CI failure). Stage B runs quarantined `inbox-triage` over the pre-staged PR/CI bundle, prepares a 5-bullet root-cause brief, clears Stage C (`surface`), and places it at the top of `HQ Console`.
- **08:35 AM (Desktop Open):** User opens Antigravity. `SessionStart` Zone 2 injects `Live Top-of-Mind Radar` + `Prepared Queue: 1 ready — open HQ Console`. Front Desk chat stays completely clean. User opens `HQ Console` (served over `console.sock`), reads the expanded brief in 10 seconds, clicks **`Open Ready Thread`** with steer *"fix the failing test"*, and works in an isolated worktree.
- **02:15 PM (Active Workday — In-Place Update & 0-Token Approve):** An email arrives matching an active `WaitingOn` goal asking to reschedule tomorrow's 3 PM call. Stage B reads the pre-staged thread + `freebusy`, stages a `participant_lock` reply via `hq offer stage`, and submits a `PreparedBrief`. Stage C passes (`surface`). Ten minutes later, a follow-up email clarifies the room link — `hq daemon` appends an in-place `Updates (1)` entry to the existing Console card (no duplicate!). User clicks **1-Click `Approve & Execute`** in Console → Go verifies SHA-256 + live `InspectThread` and sends in `0` LLM tokens.
- **06:45 PM (Laptop Closed / Away > 10m):** Desktop Antigravity is closed (`!HasReachableLSSession`). `hq daemon` keeps polling `0`-token monitors and calendar; a `<24h` deadline `pulse` alert passes Stage C's degraded fallback and pushes to the user's configured mobile channel bridge (`when_away`), where 1-tap `Snooze → Tomorrow 9 AM` runs in `0` tokens. Routine non-urgent emails stay staged and wait cleanly in `events.json` until desktop LS returns.

### 5.2 Enterprise Extension Pack (Same Core + SHA-256-Pinned `hq-extension.json` Pack)
- The user installs a companion enterprise pack registering connectors for `chat` (`list_rooms` + 4-tier `room_priority`), `code_review` (`poll.views: ["incoming", "outgoing"]`), `issue_tracker` (`poll.views: ["assigned", "mentions"]`), `docs`, and a non-Git workspace provider ([RFC-0025](0025-pluggable-workspace-providers.md)).
- Zero core `agy-hq` Go changes are required:
  - `radar.RefreshTopOfMind` automatically ingests the pack's non-Git workspace status + owner-authored `outbound_signals`.
  - `room_priority` skips `P3` muted rooms and issues `0` message RPCs on quiet `P0`/`P1` rooms; a `429` on one room isolates only that room under `[15m, 30m, 60m]` cooldown while preserving its cursor (`PR-5`).
  - A reviewer comment on an active change matching today's Top-of-Mind topic pre-stages a Context Bundle, runs quarantined prep, passes Stage C against `rules/explicit.md`, surfaces at the top of `HQ Console` with `[EXTERNAL]` confidentiality checks, and lets the user snooze with typed `WakePredicate { kind: "review_activity" }` or click `Not Useful → "Skip automated bot pings"` (writing `Avoid: Skip automated bot pings` to `rules/explicit.md`).

---

## 6. Alternatives Considered & Rejected

| Alternative | Why Rejected (Primary-Source Grounded) |
|---|---|
| **1. Separate `internal/workahead/state.json` store (`RankWorkAhead = 36`)** | Creates split-brain truth against `internal/outbox/` (`items.jsonl`, `Decisions`, `Corroboration`, `pulse.ExecuteDecision`, `internal/channels/`, `internal/rsi/`). Extending `OutboxItem` + off-row `briefs/<id>.{md,html}` eliminates an entire lock rank and unifies all surfaces for free. |
| **2. Quarantined `hq workahead submit --file=...`** | Physically impossible under `ProfileQuarantinedReader` (`internal/hooks/pre_tool.go:404-431` blocks `write_file` and `strictArgv` blocks shell redirects/pipes). Extending already-allowlisted `hq outbox add` with bounded single-argv flags preserves zero-write quarantine. |
| **3. Auto-materialize `[Ready]` sidebar threads for tainted channel items** | Introduces **Cross-Session Taint Laundering** (untrusted inbound prose injected into an untainted `ProfileInteractiveTask` with full shell/FS access). Forbidden by `PR-2b`; tainted items stay in Console/Mobile until explicit human click with nonce fencing + `InteractiveGateAlwaysPropose`. |
| **4. Run Stage C Editorial Gate *before* Stage B on raw subjects** | Stage A is `0`-token metadata only (no LLM has read the body yet). Judging subjects alone drops urgent items behind vague subjects ("Quick question") and passes empty fluff behind alarming subjects. Running Stage C on `TierInterrupt` promotion judges real finished prep at ~3–8 tiny calls/day. |
| **5. Keep `agy-hq-console` proxying `127.0.0.1:4242` with `allow_unrestricted_network` or `disable_sandbox`** | Violates Antigravity sidecar hardening policy and breaks under Linux network-namespace isolation. Dual-listening on `${PLUGIN_DATA}/console.sock` (`AF_UNIX` `0600`) works across netns inside default sandbox permissions with zero network exceptions. |
| **6. Always-on 24/7 multi-agent coordinator swarm** | High continuous token burn and poor fit for personal/home quota caps. Stage A `0`-token scoring + presence/OOO sleep + targeted Stage B prep + ~12k/day Stage C achieves cross-source proactivity at `< 20%` of one heavy coding turn/day. |
| **7. Replace Ring-0 `hq approve` with Turn-2 LLM execution** | Severe security regression. Ring-0 Go execution preserves `0`-token determinism, SHA-256 binding, 60s human-presence nonces, and live stale-head verification. |

---

## 7. Migration, Compatibility & `H5-F` File Placement (`v14 → v15`)

- **Vault Schema `v14 → v15` (`internal/vault/migrate.go`):** Non-destructive migration creating:
  - `<vault>/memory/radar/` (`top_of_mind.json`, `presence.json`),
  - `<vault>/memory/outbox/briefs/` (`0700`, companion sanitized `.md`/`.html` brief artifacts),
  - `<vault>/memory/rules/` (`explicit.md`, `learned.md` — seeded empty with header comments),
  - `<vault>/private/watch_stage/bundles/` (`0700`, covered by existing `private/watch_stage/.gitignore`).
- **Backward Compatibility:** All new `connector.json` and `OutboxItem` fields are optional (`omitempty`); existing connectors, `hq pulse` detectors (`D1`–`D10`), and `hq outbox act` work with zero config changes. `proactive.work_ahead_enabled` defaults `true` with an explicit `false` kill switch in `<vault>/config.yaml`.
- **`H5-F` Monolith Ceiling Compliance (`internal/ci/slop.go:55-61`):**
  - `internal/kernel/kernel.go` (ceiling `2015`): untouched; add new `internal/kernel/ls_gate.go` & `internal/kernel/reconcile.go`.
  - `cmd/hq/main.go` (ceiling `615`): `<= 4` LOC dispatch lines; add new `cmd/hq/radar_cli.go`.
  - `internal/hooks/hooks.go` (ceiling `415`): untouched; add new `internal/hooks/truncate.go` + surgical calls in `session_start.go` / `stop.go`.
  - `internal/webui/webui.go` (ceiling `1115`): `<= 2` LOC route registration; add new `internal/webui/prepared_http.go`.
  - `internal/kernel/workspace_lifecycle.go` (ceiling `1075`): untouched.

---

## 8. Phased Implementation Plan (Phase 2 — After Approval)

- **Phase 2A — Poll Resilience, Multi-View `hq-connector/v1`, Anti-Truncation & Home `github` Starter:**
  - `internal/connector/{manifest.go,builtin_drivers.go,jsonmap.go}`, `internal/watcher/{resilience.go,room_priority.go,watcher.go}`, `internal/hooks/truncate.go`, `templates/connectors/github/connector.json`.
  - Ships `rate_limited` (`429`) escalating `CooldownUntil`, `channel_kind`, isolated multi-view `poll.views`, `room_priority` delta cache, degraded cursor preservation, explicit `Truncated`/`HasMore` markers, `watcher.exclude_patterns`, `poll_audit.jsonl`, and the pure-declarative home `github` connector.
- **Phase 2B — Live Top-of-Mind Radar & Presence/OOO Scheduler (`internal/radar/`):**
  - `internal/radar/{radar.go,presence.go}`, `internal/store/store.go` (`RankRadar = 33`), `internal/ci/slop.go` (`lockRankedVaultJSONFiles`), `internal/vault/migrate.go` (`v14 → v15`), `internal/hooks/{stop.go,session_start.go,pre_tool.go}`, `cmd/hq/{ops_cli.go,radar_cli.go}`.
  - Ships `<= 2ms` `Stop` touch + `15m` daemon refresh, `outbound_signals`, Zone-2 `<= 550 B` injection above Facts, `4h` idle sleep, Calendar OOO suppression, adaptive morning warmup, and quiet-streak jitter.
- **Phase 2C — Unified Prep-First Pipeline, Context Bundles, Hidden Zero-Tool Gate & Split Rules:**
  - `internal/proactive/{score.go,brief_html.go,rules.go}`, `internal/outbox/{outbox.go,decisions.go,dispatcher.go}`, `internal/pulse/{pulse.go,act.go}`, `internal/watcher/stage.go` (Context Bundles), `internal/kernel/ls_gate.go`, `internal/hooks/{pre_tool.go,noprompt.go,dream_guard.go}`, updated `.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md` + `templates/skills/work-ahead-prep/SKILL.md`.
  - Ships Stage A scoring, `strictArgv`-safe `hq outbox add` prep submission, single-source Ring-0 preview sync, `[EXTERNAL]` confidentiality check, pure-Go HTML sanitizer, Stage C hidden zero-tool LS gate + hook short-circuit + fail-closed fallback, `rules/{explicit,learned}.md` isolation, and typed `0`-token `WakePredicate`.
- **Phase 2D — Single-Gravity Console Feed, `PR-2b` Ready Thread & `AF_UNIX` Sidecar Sandbox Hardening:**
  - `internal/webui/prepared_http.go`, `internal/webui/assets/console.html`, `internal/channels/`, `.agents/plugins/agy-hq/sidecars/agy-hq-console/{main.mjs,sidecar.json}` + `templates/sidecars/agy-hq-console/{main.mjs,sidecar.json}`, `internal/extension/sidecar.go`, `internal/doctor/doctor.go`.
  - Ships top-of-Console **"Prepared for You"** feed (`0`-token Approve, `Open Ready Thread` with `PR-2b`, 5s Undo, typed `WakePredicate` snooze, `Not Useful → why?`, in-place `Updates (N)`), calm Front Desk + `when_away` mobile policy, and dual-listener `AF_UNIX` `console.sock` sandbox compliance verified under live Linux sidecar sandbox.
- **Phase 2E — Nightly Outcome Grading, Artifact Verification & LS Orphan GC:**
  - `internal/rsi/outcome_grader.go`, `internal/outbox/artifacts.go`, `internal/kernel/reconcile.go`.
  - Ships single batched nightly zero-tool Outcome Grader + proposal/offer outcome verifier feeding `hq rsi eval` and `hq rules set-learned`, plus `80%`-lease soft wrap-up and `> 2h` orphan `[Auto]` cascade GC.

---

## 9. Test Plan

### Unit & Contract Tests
- `internal/radar/*_test.go`: `Stop` `O(1)` incremental update (`redact.Redact` secret stripping, log-dump filtering), `15m` cross-source weighting, `4h` idle sleep, Calendar OOO suppression, quiet-streak backoff, and `HQ_STRICT_LOCK_RANK=1` checks.
- `internal/watcher/resilience_test.go`: `429` → `rate_limited` escalating cooldowns, per-room & per-view partial-failure isolation, degraded cursor carry-forward (`PR-5`), `room_priority` `last_active_at` zero-RPC skip, `Truncated`/`HasMore` flags, `exclude_patterns`, and `poll_audit.jsonl` rotation.
- `internal/proactive/*_test.go` & `internal/outbox/*_test.go`: Stage A scoring + `update_existing` dedup, `PrepCompleted == false` downgrade, `ProfileQuarantinedReader` `strictArgv` `hq outbox add` acceptance (and `write_file` denial), tainted cross-proposal smuggling block, single-source `ProposalSHA`/preview sync, pure-Go HTML sanitizer XSS fuzz suite, `PR-2b` tainted `Open Ready Thread` (`TaintedOrigin` → `InteractiveGateAlwaysPropose` + zero auto-materialization), Stage C `[hq-internal-gate]` hook short-circuit + fail-closed degraded fallback, `rules/explicit.md` write-denial matrix across file/shell/`dream_guard`, and typed `WakePredicate` `0`-token evaluation.
- `internal/rsi/outcome_grader_test.go` & `internal/kernel/reconcile_test.go`: batched outcome grade parsing, artifact outcome transitions, soft wrap-up, and LS orphan GC safety gates.

### Critical User Journey E2E Suite (`internal/e2e/`)
- **`CUJ-64` (Connector Resilience, Multi-View & Anti-Truncation):** Simulated `429` storm on one chat room/view isolates failure without dropping sibling rooms/views, arms escalating `CooldownUntil`, preserves degraded cursors, and emits explicit `Truncated` notice on `max_pages` overflow.
- **`CUJ-65` (Live Top-of-Mind Radar & Presence/OOO Sleep):** Untainted interactive `Stop` updates `top_of_mind.json` in `<= 2ms` with secret redaction and injects `<= 550 B` into Zone 2 (omitting tainted brief titles); Calendar OOO + `4h` idle suppresses routine sweeps while allowing `ignore_idle: true` monitors.
- **`CUJ-66` (Provenance-Safe Prep-First Unified Outbox & `PR-2b`):** Inbound untrusted email matching Top-of-Mind pre-stages a Context Bundle, runs strictly under `ProfileQuarantinedReader` (`strictArgv` `hq outbox add` + `hq offer stage`), clears hidden zero-tool Stage C gate (verifying zero `SessionStart`/journal contamination), executes in `0` tokens on `POST /api/outbox/act`, and proves `Open Ready Thread` on a tainted brief enforces nonce fencing + `InteractiveGateAlwaysPropose`.
- **`CUJ-67` (In-Place Live Updates, Typed `WakePredicate` Snooze & `Not Useful` Rule Isolation):** Follow-up message updates existing `OutboxItem` in place (`Updates (1)`); typed `WakePredicate` wakes in `0` tokens only when backing connector is healthy; 5s Undo restores resolved card; `Not Useful` writes only sanitized `Avoid: <user_note>` to `rules/explicit.md`, and `[Auto]`/`sleep-consolidate` workers remain write-blocked on `rules/explicit.md`.
- **`CUJ-68` (Home Multi-Channel `github` Starter, Single-Gravity Routing & Headless Fallback):** Mock declarative `github` connector polls `poll_reviews` + `poll_authored_prs` + `poll_assigned_issues`, populates `top_of_mind.json`, keeps Front Desk scrollback calm while surfacing in Console + `when_away` mobile bridge, and verifies fail-closed degraded fallback when LS is unreachable.
- **`CUJ-69` (Outcome Grading, Orphan GC & `AF_UNIX` Sidecar Sandbox):** Batched nightly Outcome Grader records `outcome_grade`/`failure_stage` into RSI v2; orphaned `[Auto]` cascade `> 2h` is archived cleanly; dual-listener `console.sock` serves Console API with `H5-D` parity and zero-exception `sandbox` config.

---

## 10. Irreducible Product Decisions (For Final Sign-Off Before Phase 2)

All internal architectural tensions (unified `outbox` vs parallel store, `strictArgv` quarantine submission, `PR-2b` cross-session taint laundering, Stage C post-prep placement + hook isolation, `AF_UNIX` sidecar sandbox IPC, typed `0`-token `WakePredicate`) are locked above on engineering grounds. Only **three genuine product/preference trade-offs** remain for owner sign-off before Phase 2 coding begins:

1. **Primary Desktop Surface & Calm Front Desk Default (`proactive.console_primary_surface`):**
   - **Recommended:** **`true` (Console-primary + Calm Front Desk)** — route all non-critical `Prepared` cards to top-of-Console + `when_away` mobile bridge, reserving `[HQ] Front Desk` chat scrollback strictly for `critical: true` untainted breaches and user-scheduled reminders (plus the compact Zone-2 `Prepared Queue: N ready` counter).
   - *Alternative:* Keep mirroring every `TierInterrupt` brief into `[HQ] Front Desk` chat scrollback (higher visibility if you rarely keep `HQ Console` open, at the cost of chat scrollback clutter).
2. **Default Daily Prep Budget (`proactive.max_daily_prep_spawns`) & Pre-Meeting Prep Scope:**
   - **Recommended:** Cap background Stage B prep workers at **`12`/day** (sub-budget inside `quota.max_daily_spawns`), and enable Stage B prep for **both** high-score channel deltas (`inbox-triage`) and `pulse` local triggers (`D1` pre-meeting prep over local Vault notes/dossiers + `D3` dirty workspaces needing action).
   - *Alternative:* Start strictly channel-only (`inbox-triage` prep) and keep `pulse` (`D1`–`D10`) purely `0`-token deterministic cards until Stage B signal quality is calibrated.
3. **Standalone Early PR for Pillar 6 (`AF_UNIX` Sidecar Sandbox Hardening) vs. Bundling in Phase 2D:**
   - **Recommended:** **Bundle into Phase 2A/early standalone PR if Linux sidecar sandboxing is already active on your primary workstation**; otherwise ship **Phase 2A + 2B first** (immediate 429/polling relief + home `github` connector + live Top-of-Mind Radar & presence/OOO) and land sidecar sandbox hardening cleanly alongside the new Console feed in **Phase 2D**.

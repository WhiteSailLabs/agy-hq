# RFC-0037: Live Top-of-Mind Radar, Extensible Multi-Channel Signal Bus & Prep-First Proactive Work-Ahead

- **Status:** Draft (Phase 1 — Awaiting Review & Approval)
- **Created:** 2026-12-15
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 32 — Forensic Audit: Why `agy-hq` Feels Reactive During the Day](../research/32_live_top_of_mind_radar_and_proactive_work_ahead_audit.md)
- **Builds On:** [RFC-0014](0014-proactive-engine-and-living-context.md), [RFC-0016](0016-sidebar-conversation-archive-sync.md), [RFC-0017a](0017a-connector-protocol-and-watcher-engine.md), [RFC-0017b](0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](0017d-enterprise-extensibility-and-portability.md), [RFC-0020](0020-proactive-ambient-synthesis-and-mobile-push.md), [RFC-0021](0021-customizable-approval-policy-and-ux.md), [RFC-0027](0027-muse-proactive-actions.md), [RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md), [RFC-0031](0031-live-monitors-and-verify-before-interrupt.md), [RFC-0033](0033-nightly-consolidation-hardening.md), [RFC-0036](0036-watcher-daemon-prestaging.md)

---

## 1. One-Page Summary

Today, `agy-hq` has strong Ring-0 primitives (0-token daemon, cryptographic SHA-256 approvals, monotonic tainting, daemon pre-staging, 4-layer memory, and pluggable connectors), yet daily operation still feels **reactive**:

1. **Intraday awareness freezes between 3 AM and 7:30 AM:** transcripts are digested once nightly, `hq pulse` only watches manually registered goals/monitors, and non-email channels (code reviews, issue trackers, docs, active chat rooms) are either absent at home or polled only once a day during Morning Brief.
2. **Notifications stop at alerting instead of preparing:** when a channel event or pulse rule fires, `agy-hq` drops a short notification into `[HQ] Front Desk` or `outbox/items.jsonl` and waits for the user to ask it to investigate or act — rather than joining live context, doing reversible read-only prep first, and surfacing a ready-to-approve briefing.
3. **Polling & surfacing friction erodes trust:** connectors lack `rate_limited` (`429`) cooldowns, chat requires brittle manual room lists, pagination truncates silently at `max_pages`, fixed 24/7 tickers ignore user idle/OOO state, and `agy-hq-console`'s `sidecar.json` has no declared sandbox permissions.

**RFC-0037** transforms `agy-hq` into a **self-contained, home-and-work proactive brain** using only the infrastructure `agy-hq` already controls — **zero host IDE changes**, **zero external Go dependencies**, and **zero compromise on Ring-0 security**:

| Pillar | Gap Today | RFC-0037 Design | LLM Tokens |
|---|---|---|---|
| **1. Live Top-of-Mind Radar & Presence (`internal/radar/`)** | Context updates once at 3 AM; tickers run 24/7 even when idle or OOO. | Refresh `<vault>/memory/radar/top_of_mind.json` (`RankRadar = 33`) every `15m` + on `Stop` from trusted outbound signals (human-typed transcripts, dirty workspaces, active goals, owner-authored connector items). Inject `<= 800 B` live slice into `SessionStart` Zone 2. Add `4h` idle sleep, Calendar OOO suppression, quiet-streak backoff (`15m → 45m`), and `±25%` jitter. | `0` |
| **2. Extensible Multi-Channel Bus & Poll Resilience (`internal/connector/`, `internal/watcher/`)** | Built-ins only cover Gmail/Calendar/static Chat; no `429` cooldowns; silent `max_pages` truncation; no home PR/issue connector. | Generalize `connector.json` with `channel_kind` (`email` \| `chat` \| `code_review` \| `issue_tracker` \| `docs` \| `calendar`), `outbound_signals`, `room_priority` / `delta_poll`, `rate_limited` escalating `CooldownUntil`, per-room failure isolation, degraded-source hash carry-forward, explicit `Truncated`/`HasMore` markers, `watcher.exclude_patterns`, rolling `poll_audit.jsonl`, and a built-in home `templates/connectors/github/` starter. | `0` |
| **3. Prep-First Proactive Work-Ahead (`internal/workahead/`)** | Channel triage & `hq pulse` drop bare notifications without cross-source synthesis or reversible prep. | Two-stage pipeline (`RankWorkAhead = 36`): **Stage A** (`0`-token cross-source opportunity scorer joining deltas with `top_of_mind.json` + `goals`) → **Stage B** (provenance-scoped reversible prep worker producing a sanitized `PreparedBrief` + Ring-0 staged `hq offer` / `hq propose` artifact) → **Stage C** (~1–2s zero-tool Flash Editorial Gate with `DEVALUE` bar & fail-closed fallback). | `0` when quiet; `quick`/`routine` only on scored deltas |
| **4. Split Rule Authority (`rules/{explicit,learned}.md`)** | Background consolidation writes playbooks in the same trust tier as human rules. | Mechanically separate `<vault>/memory/rules/explicit.md` (human/Front-Desk-only, write-blocked to `[Auto]`/tainted workers) from `<vault>/memory/rules/learned.md` (`<= 2.5 KB`, agent-distilled, **tighten-only**). | `0` |
| **5. High-Gravity Surfacing (`internal/webui/`, `internal/outbox/`, `internal/channels/`)** | Alerts bury in Front Desk scrollback or below ops tables; no in-place updates or condition snooze. | Promote a crisp 3–10 card **"Prepared for You"** feed to the top of `HQ Console` (expandable sanitized HTML brief, 1-click **0-token Ring-0 Approve**, `Open Ready Thread`, `Resolve` + 5s Undo, condition-based `wake_on` snooze, inline `Not Useful → why?` popover, in-place live updates); optional high-bar `[Ready]` sidebar threads (`score >= 85`) + mobile channel bridge push. | `0` on UI/approve |
| **6. Closed-Loop Grading, Orphan GC & Sidecar Hardening** | RSI sees coarse dismissal counts only; expired `[Auto]` cascades linger in LS; Console `sidecar.json` lacks sandbox config. | Nightly zero-tool post-close Outcome Grader (`failure_stage` attribution) + staged draft/proposal real-world outcome check feeding `hq rsi eval`; reverse LS orphan `[Auto]` GC + soft wrap-up; explicit minimal `sandbox` stanza for `agy-hq-console`. | Minimal nightly `quick` |

---

## 2. Goals, Non-Goals & Invariants

### Goals
1. **Home-First Parity, Enterprise-Extensible Core:** Deliver the full Top-of-Mind Radar + Multi-Channel Signal Bus + Prep-First Work-Ahead experience out of the box on a personal/home workstation (Gmail/IMAP, Calendar, GitHub PRs/Issues, local Git repos, Antigravity transcripts) while allowing enterprise extension packs ([RFC-0017d](0017d-enterprise-extensibility-and-portability.md)) to plug in additional chat, code-review, issue-tracker, and document channels through the exact same Ring-0 protocol.
2. **True "Prep-First" Proactivity:** Replace passive notification dumps with verified, cross-source `PreparedBrief` cards that already have reversible legwork completed (context gathered, collisions/blockers verified, pre-meeting brief written, or Ring-0 reply/action proposal staged) before requesting human attention.
3. **Preserve Every Ring-0 Security & Portability Guarantee:** Keep deterministic Go SHA-256 approval execution (`0` LLM tokens on approve), monotonic taint propagation, `NI-5` no-bypass containment, `go.mod` pure Go stdlib ([ADR-0002](../decisions/0002-go-microkernel-binary.md)), and Vault sovereignty ([ADR-0003](../decisions/0003-two-layer-oss-and-private-vault.md)).
4. **Zero Host IDE Modifications:** Operate strictly via supported Antigravity primitives (lifecycle hooks, Language Server ConnectRPC, AuxPane sidecar, `<agent-embed>`, and channel bridges).

### Non-Goals
- No host IDE frontend patches or private host-only sidebar APIs.
- No replacement of Ring-0 `hq approve` with LLM-executed Turn-2 shell commands.
- No continuous 24/7 always-on multi-agent swarm burning tokens when no signals changed or the user is idle/OOO.
- No autonomous external writes, sends, PR merges, or ticket mutations without explicit human approval (`RFC-0003` / `RFC-0021`).
- No third-party Go dependencies in `go.mod`.

### Non-Negotiable Invariants
- **`PR-1` (Trusted-Only Top-of-Mind Ingress):** `top_of_mind.json` MUST be derived exclusively from owner-authored/local-trusted signals (`USER_INPUT` transcript steps, owned workspaces, `goals.json`, approved actions, and owner-authored `outbound_signals`). Raw untrusted inbound prose MUST NEVER enter `top_of_mind.json` or `SessionStart` Zone 1/2.
- **`PR-2` (Monotonic Provenance Containment on Work-Ahead):** Any work-ahead trigger touching an untrusted inbound channel item MUST run under `authz.ProfileQuarantinedReader` (network-isolated sandbox, `NI-5` no-bypass, monotonic taint fsynced before reading daemon-staged bundles from `private/watch_stage/`). Untainted `ProfileUnattendedAuto` is restricted strictly to purely local/trusted triggers.
- **`PR-3` (Ring-0 Approval Determinism):** Clicking **Approve & Execute** on a `PreparedBrief` executes `approvals.ApproveProposal` in Go (`0` LLM tokens, SHA-256 + `PayloadSHA256` + stale-head verification) — never via an LLM follow-up turn.
- **`PR-4` (Immutable Human Rules vs. Tighten-Only Learned Notes):** `<vault>/memory/rules/explicit.md` is strictly read-only to all `[Auto]` and tainted sessions (enforced in `PreToolUse`). `<vault>/memory/rules/learned.md` is bounded (`<= 2,500` bytes) and semantically tighten-only; `Not Useful` popovers write only the human-entered note (`Avoid: <note>`), stripping untrusted LLM candidate titles.
- **`PR-5` (Zero Silent Truncation & Degraded-Source Safety):** Any connector pagination or context slice that stops before exhausting upstream items MUST attach explicit `Truncated`/`HasMore` metadata. Failed or rate-limited connectors MUST carry forward previous hashes/cursors and MUST NEVER trigger false auto-retirements or condition wakes.
- **`PR-6` (Strict Lock-Rank Hierarchy & H5-F Ceilings):** New stores use `RankRadar = 33` and `RankWorkAhead = 36` under snapshot-then-commit discipline (zero locks held across subprocess/network/LLM I/O). All new logic lives in dedicated packages/files clear of `H5-F` monolith ceilings.

---

## 3. Architecture & Detailed Design

### 3.1 End-to-End Two-Plane Architecture

```mermaid
flowchart TD
    subgraph Trusted["Plane 1: Trusted Outbound Signals (0 LLM Tokens)"]
        TR["Antigravity Transcripts\n(USER_INPUT steps only, 24h)"]
        WS["Workspace Ledger\n(Git / pluggable providers)"]
        GL["goals.json & Approved History"]
        OUT["Connector outbound_signals\n(sent mail/chat, authored PRs)"]
    end

    subgraph Channels["Plane 2: Extensible Multi-Channel Bus (hq-connector/v1)"]
        EM["email\n(Gmail / IMAP)"]
        CH["chat\n(Room-prioritized delta poll)"]
        CR["code_review\n(GitHub PRs / pack)"]
        IS["issue_tracker\n(GitHub Issues / Linear / pack)"]
        DC["docs & calendar\n(Drive / Notion / CalDAV)"]
    end

    subgraph Daemon["hq daemon (Unsandboxed, Presence + OOO Gated)"]
        RAD["internal/radar\nTop-of-Mind Index (RankRadar=33)\nPresence & OOO Gate"]
        WAT["internal/watcher\n429 Cooldowns · Delta Poll\nExclude Filter · Context Pre-Staging"]
        SCR["Stage A: Opportunity Scorer\n(0-Token Cross-Source Join)"]
        STG["private/watch_stage/bundles/\n(0700/0600 gzip+b64)"]
    end

    subgraph Prep["Plane 3: Prep-First Work-Ahead & Editorial Gate"]
        QW["Quarantined Prep Worker\n(ProfileQuarantinedReader, NI-5)\nUntrusted Channel Triggers"]
        TW["Trusted Prep Worker\n(ProfileUnattendedAuto)\nLocal/Owned Triggers Only"]
        EG["Stage C: Zero-Tool Flash\nEditorial Gate (DEVALUE Bar)\n+ rules/{explicit,learned}.md"]
        WA["internal/workahead\nPreparedBrief Store (RankWorkAhead=36)\nPure-Go HTML Sanitizer"]
    end

    subgraph Surfaces["Plane 4: High-Gravity Surfacing (Zero Host Edits)"]
        CON["HQ Console AuxPane\n'Prepared for You' Top Feed\n1-Click 0-Token Ring-0 Approve"]
        THR["Optional [Ready] Sidebar Thread\n(score >= 85, <agent-embed>)\nAuto-Archived via RFC-0016"]
        BRG["Mobile / Chat Bridge\n(internal/channels/)\n1-Tap Approve & Snooze"]
        FD["[HQ] Front Desk\nSessionStart Top-of-Mind Slice\n(No Passive Notification Dumps)"]
    end

    Trusted --> RAD
    Channels --> WAT
    RAD -->|"Zone 2 <=800B"| FD
    RAD --> SCR
    WAT --> SCR
    WAT -->|"Pre-stage bundle"| STG
    SCR -->|"Untrusted delta"| QW
    SCR -->|"Trusted local trigger"| TW
    STG -.->|"Read after taint.Mark"| QW
    QW -->|"PreparedBrief + hq offer"| EG
    TW -->|"PreparedBrief + hq propose"| EG
    EG -->|"surface"| WA
    EG -.->|"rollup / drop"| FD
    WA --> CON
    WA --> THR
    WA --> BRG
```

---

### 3.2 Pillar 1 — Live Top-of-Mind Radar & Presence-Gated Scheduler (`internal/radar/`)

#### 3.2.1 Outbound Top-of-Mind Index (`<vault>/memory/radar/top_of_mind.json`)

Every `15m` (on `pulseTicker`) and asynchronously after interactive `Stop` hooks (debounced at `90s`), `radar.RefreshTopOfMind(ctx, vaultDir, now)` builds a deterministic, `0`-token focus profile persisted under `store.RankRadar = 33`:

```go
type FocusTopic struct {
	Key            string   `json:"key"`             // normalized slug, e.g. "auth-token-refresh"
	Label          string   `json:"label"`           // <= 80 runes human-readable label
	Source         string   `json:"source"`          // "transcript" | "workspace" | "goal" | "outbound_connector"
	Weight         float64  `json:"weight"`          // recency-decayed outbound effort score (0..100)
	Tokens         []string `json:"tokens"`          // extracted lowercase matching keywords & entity IDs (PR/issue/repo slugs)
	LastActiveAt   string   `json:"last_active_at"`  // RFC3339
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

**Signal sources & weighting (strictly outbound/trusted per `PR-1`):**
1. **Recent Interactive Transcripts (`weight: 40–100`):** Scans `<appDataDir>/brain/*/logs/transcript.jsonl` via `internal/obs/parser.go`'s bounded stat-cached reader (`256 KiB` tail, `24h` window). Excludes `[Auto]`, subagent, and tainted conversations. Scores by blended recency decay + human `USER_INPUT` turn depth so a 10-turn engineering/planning conversation outranks a 1-turn lookup. Extracts only sanitized title + bounded `USER_INPUT` topic tokens (never tool outputs or untrusted file bodies).
2. **Active Workspaces (`weight: 35–75`):** Reads `internal/workspace` ledger for dirty branches, active PR/change refs, and recently modified repo slugs (`< 48h`).
3. **Active Goals & Counterparty SLAs (`weight: 30–70`):** Reads `goals.json` (`status == "active"`, unparked) + imminent target windows.
4. **Owner-Authored Connector Outbound Signals (`weight: 25–65`):** Optional `outbound_signals` poll from configured connectors (e.g., emails/chat messages sent by the owner in last `24h`, PRs authored by the owner) — strictly filtered to verified owner authorship and reduced to bounded `<= 80`-rune topic labels (`0` raw inbound content).

**`SessionStart` Zone 2 Injection (`internal/hooks/session_start.go`):**
- Keeps Zone 1 (`USER.md` + `MEMORY.md`) byte-stable for prompt caching.
- Appends a compact `## Live Top-of-Mind Radar (Last 24h)` section (`<= 800 B`, top 5 topics + active prepared-brief count) to Zone 2 for `[HQ] Front Desk` and interactive tasks (omitted for `leanAuto` / `quarantined_reader`).

#### 3.2.2 Presence-Gated Idle Sleep, Calendar OOO & Adaptive Backoff (`internal/radar/presence.go`)

Persisted in `<vault>/memory/radar/presence.json` under `store.RankRadar = 33`:

```go
type PresenceState struct {
	SchemaVersion          int            `json:"schema_version"`
	LastHumanActivityAt    string         `json:"last_human_activity_at"`
	LastHumanActivitySrc   string         `json:"last_human_activity_src"` // "hook" | "channel_reply" | "approval" | "outbound_connector"
	WeekdayStartMinutes    map[string]int `json:"weekday_start_minutes,omitempty"` // rolling 10-sample local workday start
	LastMorningWarmupDate  string         `json:"last_morning_warmup_date,omitempty"`
	QuietStreak            int            `json:"quiet_streak"`
	ActiveOOOUntil         string         `json:"active_ooo_until,omitempty"`
}
```

- **Idle Sleep:** When `now - LastHumanActivityAt >= 4h` (configurable via `proactive.idle_sleep_hours`), daemon pauses routine LLM proactive sweeps (`workahead` synthesis, non-critical `pulse` prep, non-urgent `inbox-triage` batches) while continuing `0`-token triggers tagged `ignore_idle: true` (e.g., critical `hq monitor` watches, urgent `delegates`).
- **Calendar OOO Suppression:** Inspects cached calendar events (`eventType == "outOfOffice"` or all-day / `>= 3h` `"OOO"` / `"Out of office"` blocks) to set `ActiveOOOUntil`; suppresses weekday morning warmup and routine prep sweeps while OOO.
- **Adaptive Morning Warmup:** On non-OOO weekdays after idle sleep, triggers one warmup scan `30m` before the learned median workday start (clamped `06:00–11:00` local/active TZ) or first non-declined timed meeting, whichever is earlier.
- **Quiet-Streak Widening & Jitter:** After `3` consecutive unchanged poll sweeps (`QuietStreak >= 3`), widens background poll cadence proportionally (`15m → 30m → 45m`, resetting immediately on any human activity or material delta) and applies deterministic-seedable `±25%` timer jitter.

---

### 3.3 Pillar 2 — Extensible Multi-Channel Signal Bus & Poll Resilience (`internal/connector/`, `internal/watcher/`)

#### 3.3.1 Generalized Channel Taxonomy (`internal/connector/manifest.go`)

Extend `ConnectorManifest` and `CapabilitiesSpec` with backward-compatible optional fields so **both home connectors and enterprise extension packs** participate uniformly in continuous 15-minute delta collection:

```go
// Supported vendor-agnostic channel families for cross-source scoring & work-ahead routing.
const (
	ChannelKindEmail        = "email"
	ChannelKindChat         = "chat"
	ChannelKindCodeReview   = "code_review"
	ChannelKindIssueTracker = "issue_tracker"
	ChannelKindDocs         = "docs"
	ChannelKindCalendar     = "calendar"
)
```

Additions to `ConnectorManifest` / `CapabilitiesSpec`:
- `ChannelKind string` (`json:"channel_kind,omitempty"`): defaults from built-in driver (`gmail → email`, `gchat → chat`, `gcalendar → calendar`).
- `Capabilities.OutboundSignals *OutboundSignalsCapSpec`: declares a fast read-only verb (e.g., `list_sent`, `list_authored`) returning owner-authored titles/timestamps for `top_of_mind.json` (`0` LLM tokens, `30m` cache TTL).
- `Capabilities.RoomPriority *RoomPriorityCapSpec`: optional auto-discovery and 4-tier prioritization for `chat` connectors:
  - `P0`: direct messages, small group chats, explicit `@mentions`.
  - `P1`: starred/pinned channels, recently user-active rooms (`14d` outbound participation).
  - `P2`: mention-only / large broadcast channels (`>= 200` members).
  - `P3`: muted / off rooms (skipped during background delta polls).
  - Persists per-room metadata & `last_active_time` watermarks in `<vault>/memory/watcher/room_priority/<conn>_<acct>.json` (`7d` pref TTL, `0` message RPCs for rooms whose `last_active_time` did not advance!). Static `watch_spaces` remains supported as an explicit `P0` pin/override.

#### 3.3.2 Home-Ready Built-In `github` Connector Template (`templates/connectors/github/connector.json`)

Ship a first-class open-source starter template using the standard `gh` CLI (`transport.kind: "cli"`, `auto_install_plugin: false`):
- `channel_kind: "code_review"` (plus secondary `issue_tracker` queries):
  - `poll` verbs: PRs requesting user's review (`review-requested:@me is:open`), authored PRs with new comments or failing CI checks (`author:@me is:open`), and assigned open issues (`assignee:@me is:open`).
  - `outbound_signals` verb: recently authored/commented PRs (`author:@me updated:>=-2d`) feeding `top_of_mind.json`.
  - `read_quarantined` verb: PR diff summary, review comments, and CI check-run status (daemon-staged into `private/watch_stage/` for offline quarantined inspection).
  - `offers.comment`: approval-bound PR/issue comment staging (`hq offer stage`, verified by SHA-256 + `hq approve`).

With `github` + `gmail` + `gcalendar` + `gchat` (and optional Slack/IMAP/CalDAV templates), **a home user gets full multi-channel proactivity immediately after `hq init`**, while enterprise packs can override or add proprietary code-review, issue-tracker, chat, and doc connectors via `hq-extension.json`.

#### 3.3.3 Connector Poll Resilience & Zero Silent Truncation (`internal/watcher/resilience.go`)

1. **First-Class `rate_limited` Error Classification (`internal/connector/builtin_drivers.go`):**
   - Extend `classifyErrCode` to detect HTTP `429`, `too many requests`, `resource_exhausted`, and `rate limit` → return `Code: "rate_limited"`.
2. **Per-Account Escalating `CooldownUntil` (`internal/watcher/watcher.go`):**
   - Add `CooldownUntil string`, `CooldownStreak int`, and `LastPollHash string` to `AccountWatchState`.
   - Escalating cooldown schedules:
     - `rate_limited`: `[15m, 30m, 60m]`
     - `auth_expired`: `[30m, 60m]` (stops hammering expired tokens every cron tick while preserving single-episode auth notice)
     - `transient`: `[2m, 5m, 15m, 30m]`
   - `RunPrecheck` skips accounts where `now < CooldownUntil` (unless `--force`), recording `status: "cooldown (rate_limited until ...)"`.
3. **Per-Room Partial-Failure Isolation & Degraded-Source Carry-Forward:**
   - Refactor `evalBuiltinGChat` (and multi-room `room_priority` loops) so an error on room `i` records room `i` in `ProtocolResponse.DegradedScopes` with its own per-room cooldown instead of aborting rooms `i+1..N`.
   - Any degraded account or scope carries forward its prior `PollCursor` and `LastPollHash` (`PR-5`), preventing downstream work-ahead/outbox logic from misinterpreting missing items as externally resolved.
4. **Silent Partial-Fetch Detection & Zero Silent Truncation:**
   - Capture stderr warnings on exit-0 CLI responses (e.g., per-message fetch failure warnings) and surface `PartialFailure: true` on `ProtocolResponse` so caches do not lock in incomplete snapshots.
   - When `watcher.RunPrecheck` hits `page == maxPages` while `resp.NextPageToken != ""`, set `AccountPrecheckResult.Truncated = true` and `HasMore = true`.
   - Persist full unclipped brief/watch snapshots to `<vault>/private/watch_stage/snapshots/<key>.txt` (protected by `protectedPrivateSubs`) and append explicit inline notices (`[TRUNCATED: showing N of M+ items; remaining omitted. Do NOT treat as exhaustive.]`) across watcher output, `hq brief collect`, and `SessionStart` trims (`internal/hooks/hooks.go`).
5. **Configurable Sensitive-Domain Exclusion Filter (`watcher.exclude_patterns`):**
   - Optional `<vault>/config.yaml` list of regex/label rules evaluated in `watcher.RunPrecheck` before staging or enqueueing, allowing users to deterministically exclude sensitive domains (e.g., personal medical, legal, HR, or noisy labels) so they never enter `watch_stage`, `outbox`, or `MEMORY.md`.
6. **Rolling Poll Audit Log (`<vault>/memory/watcher/poll_audit.jsonl`, 7d retention):**
   - Single structured JSONL trail recording per-tick source status, byte counts, cooldown skips, truncation flags, opportunity scores, and `no_op_reason`, inspectable via `hq watch audit` / `hq radar audit`.

---

### 3.4 Pillar 3 — Prep-First Proactive Work-Ahead Engine (`internal/workahead/`)

#### 3.4.1 Replacing Passive Notifications with a Three-Stage Pipeline

Today, `watcher.RunPrecheck` enqueues raw channel batches for isolated `inbox-triage`, and `pulse.RunPrecheck` drops bare text alerts into `outbox`. RFC-0037 upgrades both into a unified **Opportunity → Reversible Prep → Editorial Gate** pipeline under `store.RankWorkAhead = 36`:

##### Stage A: `0`-Token Cross-Source Opportunity Scoring (`internal/workahead/score.go`)
Runs inside `hq daemon` after `watcher.RunPrecheck`, `pulse.RunPrecheck`, and `radar.RefreshTopOfMind`:
- Joins incoming deltas (email, chat, code_review, issue_tracker, docs, calendar, dirty workspaces, expiring proposals, overdue `WaitingOn` SLAs) against:
  - `radar/top_of_mind.json` (`+30` if matching an active top-5 topic from the last 24h),
  - `goals.json` (`+25` if matching an active Goal or `WaitingOn` counterparty),
  - Direct human ask / review-requested / `@mention` / assignee change (`+25`),
  - Concrete imminent deadline (`< 24h`: `+25`; `24–48h`: `+15`),
  - Active open `PreparedBrief` match (`update_existing` fast path — updates card in place instead of creating a duplicate!).
- Items below `MinPrepScore` (`default: 45`) stay `0`-token (`brief_rollup` or `silent_ledger`), preserving `agy-hq`'s low token burn.
- Items `>= MinPrepScore` enter Stage B (respecting `quota.max_daily_spawns` and `workahead.max_active_prepared`, default `10`).

##### Stage B: Provenance-Scoped Reversible Prep (`internal/workahead/prep.go`)

**Strict Provenance Split (`PR-2`):**

| Trigger Source | Worker Authz Profile | Network & Filesystem Boundary | Context Input | Allowed Prep Deliverables |
|---|---|---|---|---|
| **Any untrusted channel item** (`email`, `chat`, external `code_review`/`issue_tracker`/`docs`) | `authz.ProfileQuarantinedReader` (`NI-5` no-bypass, monotonic taint fsynced first) | Network-isolated sandbox; cannot touch Vault memory writes, external CLIs, or raw `hq propose` | Daemon pre-staged read-only **Context Bundle** (`private/watch_stage/bundles/<id>.json`): staged thread + matching `top_of_mind` labels + matching `goals`/`entities` excerpts + `freebusy` + related PR/issue metadata | Structured `PreparedBrief` JSON + `hq offer stage` (verified `participant_lock` draft/reply) + `hq goals mark-replied` |
| **Purely trusted local trigger** (dirty owned workspace, expiring own proposal, owned calendar pre-meeting prep over local Vault notes/dossiers) | `authz.ProfileUnattendedAuto` (`NI-5` no-bypass; mutating CLIs hard-blocked by `PreToolUse`) | Isolated read-only or ephemeral workspace branch (`hq workspace create`); zero external writes | Local Vault (`goals`, `entities`, `topics`, `top_of_mind`), local git/workspace status | Structured `PreparedBrief` JSON + `hq propose` (typed SHA-256 action card) + isolated read-only diff/test summary |

**Hard Prep-First Schema (`PreparedBrief`):**
A prep worker writes its structured deliverable via `hq workahead submit --file=...` (validated deterministically in Go before acceptance):

```go
type EvidenceRef struct {
	Label  string `json:"label"`            // e.g. "PR #142", "Email thread", "Goal: q4-launch"
	Detail string `json:"detail"`           // <= 200 runes verified fact
	URL    string `json:"url,omitempty"`    // strict https:// allowlist only
}

type ActionSpec struct {
	Kind           string            `json:"kind"`                      // "approve_proposal" | "open_thread" | "restage_proposal" | "snooze" | "dismiss"
	Label          string            `json:"label"`                     // <= 40 runes atomic CTA
	ProposalID     string            `json:"proposal_id,omitempty"`     // Ring-0 staged proposal/offer ID
	ProposalSHA8   string            `json:"proposal_sha8,omitempty"`   // verified against proposals/<id>.json at render time
	PreviewText    string            `json:"preview_text,omitempty"`    // deterministically synced from staged proposal payload!
	ExternalTarget bool              `json:"external_target,omitempty"` // triggers external confidentiality check
}

type PreparedBrief struct {
	ID                   string            `json:"id"`
	EntityKey            string            `json:"entity_key"`            // stable cross-tick dedup key (e.g. "github:org/repo#142")
	Status               string            `json:"status"`                // "ready" | "snoozed" | "acted" | "resolved" | "dismissed"
	Tainted              bool              `json:"tainted"`
	Title                string            `json:"title"`                 // <= 72 runes conclusion-first catchline
	InShort              string            `json:"in_short"`              // <= 220 runes 2-line hover/summary hook
	WhyNow               string            `json:"why_now"`               // concrete stake / Top-of-Mind tie-in
	DeadlineAt           string            `json:"deadline_at,omitempty"` // RFC3339 absolute timestamp (never relative prose)
	PrepCompleted        bool              `json:"prep_completed"`        // MUST be true; rejected if false
	PrepSummary          string            `json:"prep_summary"`          // concrete reversible artifact produced
	BodyMarkdown         string            `json:"body_markdown"`         // <= 6 KB sanitized brief body
	Evidence             []EvidenceRef     `json:"evidence"`
	PrimaryAction        *ActionSpec       `json:"primary_action,omitempty"`
	Decisions            []outbox.DecisionOption `json:"decisions"`
	WakeCondition        string            `json:"wake_condition,omitempty"` // optional condition snooze predicate
	RelevanceScore       int               `json:"relevance_score"`       // 0..100
	EditorialVerdict     string            `json:"editorial_verdict"`     // "surface" | "rollup" | "drop"
	Updates              []BriefUpdate     `json:"updates,omitempty"`     // in-place live timeline
	ReadyConversationID  string            `json:"ready_conversation_id,omitempty"`
	SourceConnector      string            `json:"source_connector,omitempty"`
	CreatedAt            string            `json:"created_at"`
	UpdatedAt            string            `json:"updated_at"`
}
```

**Deterministic Structural Gate (in Go, `0` tokens):**
- Rejects `PrepCompleted == false` or empty `PrepSummary` ("plan-only" non-prep alerts are downgraded to `brief_rollup`, never surfaced as prepared cards).
- When `PrimaryAction.ProposalID` is set, **deterministically loads the staged Ring-0 proposal & payload artifact** to synchronize `ProposalSHA8` and `PreviewText` from single source of truth — preventing summary/command drift (`PR-3`).
- Applies an **`[EXTERNAL]` recipient confidentiality check** (extending `approvals.ScanOutboundContextualPII`) that strips agent attribution footers and blocks accidental leakage of local/internal identifiers when `ExternalTarget == true`.
- Renders `<vault>/memory/workahead/<id>.html` through a **pure-Go allowlist HTML sanitizer** (allowing only semantic typography, tables, `<details>`, `<time datetime="...">`, and `https://` links; zero `<script>`, zero inline event handlers, zero hardcoded light/dark colors — using host semantic CSS variables only).

##### Stage C: Zero-Tool Editorial Gate & Split Rule Authority (`internal/workahead/editorial.go`)

1. **Split Rule Files (`PR-4`):**
   - `<vault>/memory/rules/explicit.md` (max `4,000` bytes): human/Front-Desk-owned explicit preferences (`Focus on:`, `Avoid:`, style rules). Added to `isProtectedPolicyFilePath` in `internal/hooks/noprompt.go` and write-denied in `internal/hooks/pre_tool.go` for all `[Auto]` and tainted sessions.
   - `<vault>/memory/rules/learned.md` (max `2,500` bytes): agent-distilled observations updated during nightly consolidation/RSI — strictly **tighten-only** (can raise the bar on noisy categories, never relax explicit rules or safety policies).
2. **Zero-Tool Flash Editorial Gate:**
   - Runs a single tool-less `quick`-tier evaluation (~1–2s, zero tool calls, bounded prompt) scoring each `PreparedBrief` as `surface` | `rollup` | `drop` against:
     - `DEVALUE` rubric (*"factually true, but not worth interrupting right now"*),
     - Cold-call bar (concrete user impact or imminent `< 48h` decision vs. routine noise or already-active WIP `< 3h`),
     - `top_of_mind.json` alignment, and `rules/explicit.md` + `rules/learned.md`.
   - **Degraded Fail-Closed Fallback:** If the gate times out, returns unparseable output, or quota is tight:
     - Allow through items backed by `DeadlineAt < 24h`, `critical: true`, or direct `active_goal_match` / `waiting_on_reply`.
     - **Fail closed** (`rollup`) on passive tainted items with `RelevanceScore < 75` so outages never cause alert storms.

---

### 3.5 Pillar 4 — High-Gravity Surfacing Without Host Modifications

1. **Top-of-Console "Prepared for You" Feed (`internal/webui/workahead_http.go`, `console.html`):**
   - Rendered as the **default top section** of `HQ Console` AuxPane above Tasks/Workspaces/Obs (`3` visible rows by default + single-click `Show N More` up to `max_active_prepared = 10`).
   - Each card shows a clean conclusion-first title, absolute deadline chip (`Due Dec 16, 5:00 PM` via `<time>`), and `Ready: <Action Label>` tag.
   - Clicking expands the sanitized HTML brief in place with:
     - **1-Click `Approve & Execute`** → CSRF-protected `POST /api/workahead/approve` calling `approvals.ApproveProposal` directly in Go (`0` LLM tokens, SHA-256 verified, stale-head checked).
     - **`Open Ready Thread`** → materializes (or opens existing) Antigravity conversation pre-loaded with the `PreparedBrief` context via `StartCascade` + `SendUserCascadeMessage`.
     - **`Resolve` (with 5-second Undo toast)** → marks `resolved`, keeps visible under a collapsible `Resolved (48h)` toggle, never deletes underlying thread history.
     - **`Snooze`** → fixed durations (`2h`, `Tomorrow 9 AM`, `Next week`) **OR** condition-based `wake_on` (e.g., *"when counterparty replies"*, *"when CI fails/passes"*, *"when PR gets review"*).
     - **`Not Useful`** → inline reason popover (`Already handled`, `Too noisy`, `Wrong timing`, or free-text note) that immediately appends sanitized `Avoid: <user_note>` to `rules/explicit.md` (strictly omitting any untrusted LLM candidate title per `PR-4`).
2. **In-Place Live Updates & Condition-Based Waking (`internal/workahead/updates.go`):**
   - When new channel deltas arrive for an existing open/snoozed `PreparedBrief` matching `EntityKey`, `hq daemon` appends a deduplicated `BriefUpdate` entry to the existing card (`Updates (N)`) and re-renders `<id>.html` in place — eliminating duplicate notification spam.
   - Condition-snoozed cards evaluate `WakeCondition` only when their backing connector is healthy (never while degraded per `PR-5`) and transition back to `ready` with a `Condition met` badge.
3. **Optional High-Bar Ready Sidebar Threads (`proactive.materialize_sidebar_threshold: 85`):**
   - For high-scoring prepared briefs (opt-in or `RelevanceScore >= 85`), `hq daemon` can proactively create a ready conversation (`[Ready] <Title>`) via `StartCascade` + `<agent-embed>` + `UpdateConversationAnnotations` (zero Turn-1 tool calls), and automatically archive it via `SidebarSyncClient` ([RFC-0016](0016-sidebar-conversation-archive-sync.md)) when resolved or expired.
4. **Mobile & Chat Bridge Escalation (`internal/channels/`):**
   - Pushes `surface`-verdict `PreparedBrief` summaries + 1-tap `Approve` / `Snooze` / `Dismiss` controls over configured `hq-channel-bridge/v1` transports — delivering proactive prep on mobile and at home even when desktop Antigravity is closed.
5. **Clean `[HQ] Front Desk` Discipline:**
   - Passive `brief_rollup` items stay out of Front Desk chat scrollback. Front Desk receives only `Live Top-of-Mind Radar` + `Prepared Queue (N ready)` in `SessionStart` / `hq_console.md`, and true urgent `PreparedBrief` cards that already carry a staged Proposal ID for 1-tap confirmation.

---

### 3.6 Pillar 5 — Closed-Loop Outcome Grading, Artifact Verification & Orphan GC

1. **Post-Close Outcome Grader (`internal/rsi/outcome_grader.go`):**
   - Runs nightly during `sleep-consolidate` (capped at `<= 10` recently closed `PreparedBrief` items per night, zero-tool `quick`-tier prompt) classifying each item into:
     - `high_value_completed` | `useful_info_only` | `partially_helpful` | `ignored_or_abandoned` | `user_corrected_or_rejected` | `false_positive_or_stale`
     - plus earliest `failure_stage`: `none` | `mining` | `title_hook` | `timing` | `work_ahead` | `briefing`.
2. **Real-World Artifact Verification (`internal/workahead/artifacts.go`):**
   - Tracks Ring-0 staged proposals/offers linked to each `PreparedBrief` (`approved_and_executed` vs `rejected` vs `expired_unused` vs `superseded`) and optional read-only draft/PR outcome checks during heartbeat, writing non-PII metrics to `internal/obs/metrics` and feeding `hq rsi eval` ([RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md)) + bounded `rules/learned.md` distillation.
3. **Reverse LS Orphan Reconciliation & Soft Wrap-Up (`internal/kernel/reconcile.go`):**
   - Heartbeat inspects active `[Auto]` task conversations against `GetAllCascadeTrajectories` (with an `updateTime`-keyed tail cache so unchanged threads issue `0` trajectory RPCs):
     - Sends a soft wrap-up message when an `[Auto]` worker crosses `80%` of its lease `max_runtime` so it checkpoints cleanly instead of colliding with hard lease fencing ([RFC-0033](0033-nightly-consolidation-hardening.md)).
     - Archives orphaned `[Auto]` cascades older than `2h` whose event is already terminal (`done`/`poisoned`), keeping the user's sidebar clutter-free.

---

### 3.7 Pillar 6 — Sidecar Sandbox Hardening (`agy-hq-console`)

To remain compatible with strict host sidecar sandboxing (enforcing on Linux today and expanding across platforms):

1. **Explicit Minimal `sandbox` Block in `sidecar.json`** (kept byte-identical between `.agents/plugins/agy-hq/sidecars/agy-hq-console/sidecar.json` and `templates/sidecars/agy-hq-console/sidecar.json` per Gate `H5-D`):
   - Declare only the minimal required `read_only_paths` / `read_write_paths` (resolved Vault path / `PLUGIN_DATA` bridge) and loopback Console API access — **never** `disable_sandbox`, `allow_unrestricted_network`, or `allow_unrestricted_rpcs`.
2. **Decouple Sidecar UI Serving from OS Service-Manager Spawning (`internal/extension/sidecar.go`):**
   - Move `systemctl --user` / `launchctl` daemon auto-start strictly to `hq daemon install` / `hq doctor --fix` / `SessionStart` (outside the sidecar sandbox).
   - When the daemon HTTP server (`127.0.0.1:4242`) is unreachable from inside a sandboxed sidecar, render a clear non-crashing status card with a 1-line `hq daemon start` / `hq doctor` diagnostic instead of failing silently on blocked subprocess calls.
   - Add a `sidecar-sandbox` readiness probe to `internal/doctor/doctor.go`.

---

## 4. Alternatives Considered

| Alternative | Why Rejected |
|---|---|
| **1. Patch host IDE UI to add native sidebar rows** | Violates `agy-hq`'s portability and zero-host-fork architecture ([ADR-0001](../decisions/0001-option-1.5-hybrid-on-antigravity.md)). `HQ Console` AuxPane + optional high-bar `[Ready]` threads + mobile channel bridge deliver ~85% of the UX gravity with zero host coupling and work at home on any Antigravity version. |
| **2. Replace `hq approve` with LLM Turn-2 command execution** | Severe security regression. Keeping `approvals.ApproveProposal` in Ring-0 Go guarantees `0`-token deterministic execution, SHA-256 command+payload integrity, 60s human-presence nonces, and live stale-head verification — strictly stronger than prompting an LLM to run a prepared shell string. |
| **3. Always-on 24/7 multi-agent coordinator swarm on every poll** | High continuous token burn, complex coordinator state recovery, and poor fit for home/personal quota budgets. Stage A `0`-token opportunity scoring + presence/OOO sleep + targeted Stage B prep workers achieves cross-source intelligence at a fraction of the token cost. (Selective warm per-goal workers can be evaluated later as a separate opt-in RFC.) |
| **4. Give quarantined prep workers direct network access to fetch cross-source context** | Reintroduces the Lethal Trifecta (`untrusted prose + live network/credentials`, audited in [Research 31](../research/31_quarantined_watcher_sandbox_network_isolation_audit.md)). Extending RFC-0036's unsandboxed daemon pre-staging to **read-only Context Bundles** preserves strict network isolation while giving prep workers rich multi-source context. |

---

## 5. Security, Privacy & Containment Analysis

1. **Breaking the Lethal Trifecta Across Multi-Source Prep (`PR-1`, `PR-2`):**
   - Untrusted inbound channel payloads NEVER enter `top_of_mind.json` (`PR-1`).
   - Any Stage B prep worker touching untrusted channel data executes under `authz.ProfileQuarantinedReader` (`NI-5`, no network, no Vault memory writes, no raw `hq propose`), reading only daemon-staged context bundles from `<vault>/private/watch_stage/bundles/` (`0700`/`0600`, `protectedPrivateSubs`, `store.OpenReadNoFollow`) after `taint.Mark` fsyncs to disk.
   - Any outbound reply staged by a quarantined worker goes strictly through `hq offer stage` (RFC 5322 authenticated `participant_lock` + live `InspectThread` stale-head check at `hq approve`).
2. **Defense Against Preference & Policy Poisoning (`PR-4`):**
   - `rules/explicit.md` is added to `isProtectedPolicyFilePath` and `PreToolUse` write-denial guards so neither tainted nor `[Auto]` workers can weaken user rules.
   - `Not Useful` UI feedback writes only the human-entered reason string (`Avoid: <note>`) — never the LLM-generated card title or untrusted message subject.
3. **HTML & XSS Safety on `PreparedBrief` Rendering:**
   - `<vault>/memory/workahead/<id>.html` is generated exclusively by `hq` in Go using a strict tag/attribute/URL-scheme (`https://` only) allowlist with full HTML escaping — zero `<script>`, `<iframe>`, `javascript:`, or inline `on*` handlers.
4. **Lock-Rank Deadlock Proof (`PR-6`):**
   - `RankRadar = 33` sits strictly between `RankPulse = 32` and `RankTimers = 35`.
   - `RankWorkAhead = 36` sits strictly between `RankTimers = 35` and `RankCalls = 38` / `RankEvents = 40` / `RankOutbox = 60`.
   - All network, subprocess, and LLM calls execute strictly unlocked (snapshot-then-commit), verified by `HQ_STRICT_LOCK_RANK=1` in tests.
5. **External-Recipient Confidentiality & Open-Source Hygiene:**
   - `ActionSpec.ExternalTarget` enforces attribution stripping and contextual PII scanning before staging external replies.
   - Zero proprietary/vendor-internal paths, endpoints, or identifiers exist in `agy-hq` core; enterprise connectors plug in strictly through SHA-256-pinned `hq-extension.json` packs ([RFC-0017d](0017d-enterprise-extensibility-and-portability.md)).

---

## 6. Migration, Compatibility & Vault Schema (`v14 → v15`)

- **Vault Schema `v14 → v15` (`internal/vault/migrate.go`):** Non-destructive migration creating:
  - `<vault>/memory/radar/` (`top_of_mind.json`, `presence.json`),
  - `<vault>/memory/workahead/` (`state.json`, `<id>.json`, `<id>.html`),
  - `<vault>/memory/rules/` (`explicit.md`, `learned.md` — seeded empty with header comments),
  - `<vault>/private/watch_stage/bundles/` (`0700`, covered by existing `private/watch_stage/.gitignore`).
- **Backward Compatibility:**
  - Existing `connector.json` and `instance.json` files continue working with zero edits (`channel_kind`, `outbound_signals`, `room_priority` are optional).
  - Existing `hq pulse` detectors (`D1`–`D9`) continue firing deterministically and feed cleanly into Stage A opportunity scoring; `proactive.work_ahead_enabled` defaults `true` with an explicit `false` rollback toggle in `<vault>/config.yaml`.
  - All new CLI verbs (`hq radar status|refresh|audit`, `hq workahead list|show|submit|resolve|snooze|dismiss`, `hq rules show|add`) follow existing `--json` and taint-guard conventions.

---

## 7. Phased Implementation Plan (Phase 2 — After Approval)

All new code lives in dedicated packages/files to keep `kernel.go`, `main.go`, `hooks.go`, `webui.go`, and `workspace_lifecycle.go` safely below `H5-F` monolith LOC ceilings:

- **Phase 2A — Poll Resilience, Anti-Truncation & Home `github` Connector (Low Risk, Immediate Relief):**
  - `internal/connector/builtin_drivers.go`, `internal/watcher/resilience.go`, `internal/watcher/watcher.go`, `internal/hooks/hooks.go`, `templates/connectors/github/connector.json`.
  - Ships `rate_limited` (`429`) escalating `CooldownUntil`, per-room partial-failure isolation, degraded-source carry-forward, explicit `Truncated`/`HasMore` markers, `watcher.exclude_patterns`, `poll_audit.jsonl`, and the home `github` starter connector.
- **Phase 2B — Live Top-of-Mind Radar & Presence/OOO Scheduler (`internal/radar/`):**
  - `internal/radar/{radar.go,presence.go}`, `internal/store/store.go` (`RankRadar = 33`), `internal/vault/migrate.go` (`v14 → v15`), `internal/hooks/session_start.go` (Zone 2 `<= 800 B` injection), `cmd/hq/ops_cli.go`, `cmd/hq/radar_cli.go`.
  - Ships 15m + `Stop`-hook `top_of_mind.json`, `outbound_signals` connector hook, `4h` idle sleep, Calendar OOO suppression, adaptive quiet-streak widening, and `±25%` jitter.
- **Phase 2C — Prep-First Work-Ahead Pipeline, Context Bundles & Editorial Gate (`internal/workahead/`):**
  - `internal/workahead/{types.go,score.go,prep.go,editorial.go,html.go,updates.go}`, `internal/store/store.go` (`RankWorkAhead = 36`), `internal/watcher/stage.go` (Context Bundles), `internal/hooks/{pre_tool.go,noprompt.go}` (`rules/explicit.md` write guard), updated `inbox-triage` skill.
  - Ships Stage A opportunity scoring, provenance-scoped Stage B prep workers, Ring-0 single-source `ActionSpec` preview sync, pure-Go HTML sanitizer, Stage C zero-tool Editorial Gate + fail-closed fallback, and in-place live updates / condition-based waking.
- **Phase 2D — High-Gravity Surfacing & Sidecar Sandbox Hardening (`internal/webui/`, `internal/extension/`):**
  - `internal/webui/workahead_http.go`, `internal/webui/assets/console.html`, `internal/channels/`, `.agents/plugins/agy-hq/sidecars/agy-hq-console/sidecar.json` + `templates/sidecars/agy-hq-console/sidecar.json`, `internal/extension/sidecar.go`, `internal/doctor/doctor.go`.
  - Ships the top-of-Console **"Prepared for You"** feed (1-click 0-token Ring-0 approve, `Open Ready Thread`, 5s Undo, `Not Useful` popover, condition snooze), optional high-bar `[Ready]` sidebar threads, mobile bridge push, and sandbox-hardened Console sidecar.
- **Phase 2E — Closed-Loop Outcome Grading, Artifact Verification & LS Orphan GC (`internal/rsi/`, `internal/kernel/`):**
  - `internal/rsi/outcome_grader.go`, `internal/workahead/artifacts.go`, `internal/kernel/reconcile.go`.
  - Ships nightly post-close outcome/stage grading + draft/proposal outcome tracking feeding `hq rsi eval` and `rules/learned.md`, plus soft wrap-up and orphan `[Auto]` cascade GC.

---

## 8. Test Plan

### Unit & Contract Tests
- `internal/radar/*_test.go`: transcript `USER_INPUT`-only extraction (proving untrusted tool output never enters `top_of_mind.json`), recency+depth weighting, `4h` idle sleep, Calendar OOO suppression, quiet-streak backoff, and `HQ_STRICT_LOCK_RANK=1` checks.
- `internal/watcher/resilience_test.go`: `429` → `rate_limited` escalating cooldowns, per-room partial-failure isolation, degraded-source hash carry-forward, `Truncated`/`HasMore` pagination flags, `exclude_patterns` drops, and `poll_audit.jsonl` rotation.
- `internal/workahead/*_test.go`: Stage A scoring, `PrepCompleted == false` rejection, single-source Ring-0 `ActionSpec` preview sync, pure-Go HTML sanitizer XSS fuzz vectors, Editorial Gate fail-closed fallback on timeout/error, `rules/explicit.md` `PreToolUse` write-denial matrix, and in-place update deduplication.
- `internal/rsi/outcome_grader_test.go` & `internal/kernel/reconcile_test.go`: outcome grade parsing, artifact tracking state transitions, and LS orphan cascade GC safety gates (never archiving Front Desk, pinned, or active interactive threads).

### Critical User Journey E2E Suite (`internal/e2e/`)
- **`CUJ-64` (Connector Resilience & Anti-Truncation):** Simulated `429` storm on one chat room isolates failure without dropping sibling rooms, arms escalating `CooldownUntil`, preserves degraded hashes, and surfaces explicit `Truncated` notice on `max_pages` overflow.
- **`CUJ-65` (Live Top-of-Mind Radar & Presence/OOO Sleep):** Interactive transcript activity updates `top_of_mind.json` in `0` LLM tokens and injects into Front Desk `SessionStart` Zone 2; Calendar OOO block + `4h` idle suppresses routine sweeps while allowing `ignore_idle: true` monitors.
- **`CUJ-66` (Provenance-Safe Prep-First Work-Ahead):** Inbound untrusted email + matching Top-of-Mind topic scores above threshold, pre-stages a read-only Context Bundle, runs strictly under `ProfileQuarantinedReader` (`NI-5`), emits a sanitized `PreparedBrief` + Ring-0 `hq offer`, clears the Editorial Gate, and executes in `0` tokens on `POST /api/workahead/approve`.
- **`CUJ-67` (In-Place Live Updates, Condition Snooze & `Not Useful` Rule Isolation):** Follow-up message updates the existing `PreparedBrief` in place (no duplicate alert); condition snooze wakes only when backing connector is healthy; `Not Useful` writes only sanitized `Avoid: <user_note>` to `rules/explicit.md` (stripping untrusted titles), and `[Auto]` workers remain write-blocked on `rules/explicit.md`.
- **`CUJ-68` (Home Multi-Channel `github` Starter & Mobile Push):** Mock `github` connector polls PR review request + authored PR CI failure, populates `top_of_mind.json`, runs Prep-First work-ahead, surfaces in Console + channel bridge, and verifies zero external-leak/PII compliance.
- **`CUJ-69` (Outcome Grading, Artifact Tracking, Orphan GC & Sidecar Sandbox):** Closed/expired `PreparedBrief` records accurate `outcome_grade`/`failure_stage` into RSI v2; orphaned `[Auto]` cascade `> 2h` is archived cleanly; `agy-hq-console` `sidecar.json` passes `H5-D` parity and sandbox validation.

---

## 9. Open Decisions for Review (Before Phase 2 Implementation)

1. **High-Bar Sidebar Thread Materialization (`proactive.materialize_sidebar_threshold`):** Should `[Ready]` sidebar conversations be **opt-in** (Console AuxPane + mobile bridge by default, creating a sidebar thread only when the user clicks `Open Ready Thread`) or **auto-materialized for `score >= 85`** (with automatic RFC-0016 archive on resolve/expiry)? *(Recommended: opt-in by default to keep the sidebar calm, with a 1-line config toggle `auto_materialize_threshold: 85`.)*
2. **Phase 2 Sequencing:** Start with **Phase 2A + 2B** together (immediate polling/429 relief + home `github` connector + live Top-of-Mind Radar & presence/OOO), followed immediately by **Phase 2C + 2D** (Prep-First Work-Ahead + "Prepared for You" Console Feed)?
3. **Zero-Tool Editorial Gate Runtime Path:** Should Stage C (`editorial.go`) call a lightweight ephemeral tool-less LS cascade on the `quick` tier (consistent with existing `internal/kernel/ls_client.go`, zero extra API keys required on home or work machines) or support an optional direct REST fast-path when a user configures an API key? *(Recommended: LS ConnectRPC `quick`-tier tool-less cascade by default for zero-config portability, with optional direct REST hook later.)*
4. **Sidecar Sandbox Scope (Phase 2D):** Should we split Pillar 6 (Console `sidecar.json` sandbox hardening) into an immediate standalone PR if host sidecar sandboxing is already active on your workstation, or land it inside Phase 2D alongside the new Console feed?

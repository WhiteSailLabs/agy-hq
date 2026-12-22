# Implementation Roadmap & Action Tracker

This file is the **single source of truth** for tracking what is done, what is in progress right now, and what comes next across all design docs (`PRD`, `RFC`, and `ADR`).

- **How we use this file:**
  1. **Top-of-File "Up Next" Queue:** Always shows the immediate next 1–3 concrete tasks so we never have to hunt across multiple design docs to know what to build next.
  2. **Granular Milestone Checklists (`M0` → `M4`):** Every engineering task is a `- [ ]` checkbox linked to its governing `RFC`/`PRD` spec and target file path.
  3. **Commit-by-Commit Updates:** As we complete each item, we check it off (`- [x]`) in the same commit as the code change.

---

## 🎯 Up Next (Immediate Action Queue)

> Full external competitive landscape, 7-day telemetry audit, and **RAID (Risks, Assumptions, Issues & Dependencies)** register: [Research 32 — Late-2026 Personal Agent Frontier & `v0.5`–`v0.7` Strategic Roadmap](research/32_personal_agent_frontier_and_v05_roadmap_synthesis.md).

1. **`[M4 — v0.5 Flagship]`** **Pocket Front Desk, Stateless Watch Capsules & Always-On Split Continuity:** Ship the official Telegram `hq-channel-bridge/v1` pack (`owner_chat_id` lock, tainted-forward guard, `bca_`/`bcr_` 1-tap SHA-256 buttons), replace stateful watch thread re-wakes (`~65%` of 7d uncached burn) with `<= 8 KB` taint-fenced Watch Capsules (`hq watch checkpoint` + optional 0-token Stage-0 probes + per-wake ceilings), and enable 24/7 laptop-closed continuity via headless `agy -p --sandbox` / `agy --remote-agent` + pull-only cloud-agent dispatch (`RFC-0028` / `PR #36`).
2. **`[M5 — v0.6]`** **`"Teach-a-Task"` Demonstration-to-Routine Compiler (`hq teach`) & Eval-Gated Discipline:** Compile one interactive workflow demonstration into a `SKILL.md` + stateless capsule schema + optional Stage-0 probe + least-privilege capability manifest, gated by `hq eval pass^3`, paired with in-tree `internal/kernel` decomposition and 30-day CLI subcommand usage telemetry.
3. **`[M6 — v0.7+]`** **Portfolio Chief-of-Staff, Cross-Stream Anticipation & Ecosystem Surfaces:** Unify `Goals`, `Living Spaces`, `Entities`, `Timers`, and evidence packets into **Portfolio Matters** (`<= 5 KB` resume capsules), detect cross-stream schedule/travel/deadline contradictions & backward away-window ripples under a calibrated attention budget (`PSIVal`-style `hq eval --horizon`), render inline `generative_ui` / `MCP Apps` decision views, and layer opportunistic extensions (bot-free personal-call copilot, `Poppy`/`WebMCP`/scoped-token purchase proposals, SQLite FTS5, and `hq mcp serve`).

---

## Milestone Checklists

### M0: Foundation Spikes & Safety Prerequisites
*Goal: Prove the Antigravity hook/sidecar/CLI integration points in isolation and lock down sandbox settings before running any autonomous tasks.*
- **Specs:** [RFC-0001](design/0001-vault-and-task-isolation.md), [RFC-0003](design/0003-approval-bound-execution.md), [ADR-0001](decisions/0001-option-1.5-hybrid-on-antigravity.md)

- [x] **M0.0:** Initialize `agy-hq` git repository, `.gitignore` Vault protections, `.git/hooks/pre-commit` PII guard, and modular `docs/` hierarchy (`PRD` / `RFC` / `ADR`).
- [x] **M0.1:** Scaffold `go.mod` (`github.com/zjshen14/agy-hq`) and `cmd/hq/main.go` with subcommands (`init`, `hook`, `propose`, `approve`, `reject`, `worktree`, `status`, `doctor`).
- [x] **M0.2:** Smoke-test `.agents/hooks.json` (`SessionStart`, `PreToolUse`, `Stop`) to confirm stdin JSON payload parsing (`conversationId`, `transcriptPath`, `workspacePaths`) and stdout JSON responses. *(Since consolidated into `.agents/plugins/agy-hq/hooks.json` in RFC-0015)*
- [x] **M0.3:** Implement `SpawnFlashTask` (`agentapi new-conversation --model=flash`) in `internal/kernel/kernel.go` with daily spawn quota enforcement and `RESOURCE_EXHAUSTED` circuit-breaker detection.
- [x] **M0.4:** Add `hq doctor` check that inspects `~/.gemini/config/config.json` and warns if `Turbo` mode is active (recommending `Default` or `Auto` so macOS Seatbelt `sandbox-exec` is enforced) and confirms Remote Control status.

---

### M1: Core `hq` Microkernel, Private Vault & Starter Skills
*Goal: Deliver a working daily-driver assistant in Antigravity with persistent memory injection, 0-token turn journaling, approval-bound execution, the right-hand HQ Console, and starter skills.*
- **Specs:** [RFC-0001](design/0001-vault-and-task-isolation.md), [RFC-0002](design/0002-memory-and-consolidation.md), [RFC-0003](design/0003-approval-bound-execution.md), [PRD-0002](product/0002-open-workflows-and-skills.md)

- [x] **M1.1 (`hq init`, `hq worktree` & Templates):** Build `internal/vault`, `internal/worktree`, and `templates/` so `bin/hq init` creates the `local/` directory tree (`USER.md`, `MEMORY.md`, `config.yaml`, `triggers.yaml`, `inbox/`, `notes/`, `worktrees/`, `repos/`, `private/`, `memory/{journal,pending,outbox,proposals}`) and initializes `local/.git`.
- [x] **M1.2 (`hq hook session-start`):** Inject `local/USER.md`, `local/MEMORY.md`, and active facts from `local/memory/facts.jsonl` (`valid_to == null`) as a `systemMessage` in `<10ms`.
- [x] **M1.3 (`hq hook stop`):** Read `transcriptPath` directly in Go (0 LLM tokens) when a turn ends and write an immutable turn summary to `local/memory/journal/YYYY-MM-DD/<convId>-<stepIdx>.json`.
- [x] **M1.4 (`hq hook pre-tool` & `hq propose` / `approve` / `reject`):**
  - Hard-deny direct outbound/irreversible commands (`gws gmail send`, `gh pr merge`, `gh release create`, `vercel --prod`) in `PreToolUse`, prompting the agent to stage them via `./bin/hq propose`.
  - Implement `./bin/hq propose`, `./bin/hq approve --sha256=<prefix>`, and `./bin/hq reject` with SHA-256 verification and `local/memory/interventions.jsonl` audit logging.
- [x] **M1.5 (`hq daemon` & Right-Hand `HQ Console`):**
  - Implement `internal/webui` HTTP server (`127.0.0.1:4242`) and `hq daemon` / `hq webui`.
  - Render the **Pending Approvals Queue** (`[Approve (sha256)]` / `[Reject]`) and execute approved commands deterministically in Go with zero LLM in the loop.
  - Render the **Active Worktrees**, **Today's Turn Journal**, and **System Health** views.
- [x] **M1.6 (Starter Skills Bundle):** Author the public-safe starter skills in `.agents/plugins/agy-hq/skills/*/SKILL.md` *(6 domain/channel starter skills moved to `templates/skills/` → `<vault>/skills/` in RFC-0019)*:
  - [x] `morning-brief/SKILL.md`
  - [x] `sleep-consolidate/SKILL.md`
  - [x] `inbox-triage/SKILL.md`
  - [x] `ledger-ingest/SKILL.md`
  - [x] `tax-prep/SKILL.md`
  - [x] `thesis-check/SKILL.md`
  - [x] `filing-diff/SKILL.md`
  - [x] `swe-pulse/SKILL.md`

---

### M2: Proactive Loop, 0-Token Gatekeeper & Production Capabilities
*Goal: Turn `agy-hq` from a reactive assistant into an always-on proactive agent OS with automated scheduling, robust Front Desk coordination, decoupled Gmail integration, and 4-layer memory hierarchy.*
- **Specs:** [PRD-0001](product/0001-vision-and-ux.md), [PRD-0003](product/0003-critical-user-journeys.md), [RFC-0004](design/0004-heartbeat-and-channels.md), [RFC-0005](design/0005-gmail-integration.md), [RFC-0006](design/0006-memory-engine-upgrade.md), [RFC-0007](design/0007-front-desk-initialization-hardening.md)

- [x] **M2.1 (`local/inbox/` Drop Router & Quota):** Scan `local/inbox/` in `internal/kernel/kernel.go`, classify dropped files (`ledger-ingest`, `tax-prep`, `thesis-check`, or `inbox-triage` fallback), move to `local/inbox/queued/`, and dispatch background tasks with daily spawn quota circuit breaker.
- [x] **M2.2 (30m Zero-Token Heartbeat Gatekeeper & Dead-Man's Switch):** Run deterministic pre-checks (`./bin/hq heartbeat` & background loop in `hq daemon`); record `HEARTBEAT_OK (0 LLM tokens)` when idle, enforce `max_daily_spawns: 15`, and alert if `brief-YYYY-MM-DD.md` is missing after 08:00 AM.
- [x] **M2.3 (Background Daemon Service — `systemd` / `launchd`):** Implement `./bin/hq daemon install`, `status`, and `uninstall` managing LaunchAgent on macOS and systemd user services on Linux for true 24/7 autonomous monitoring.
- [x] **M2.4 (Front Desk Initialization Hardening & Auto-Arm Daemon — RFC-0007):**
  - Persistent Turn-1 initialization directive in `SessionStart` until live status artifact card (`hq_console.md`, *later retired in RFC-0039 Call #4*) is pinned.
  - Automatically arm all declared cron schedules in `local/triggers.yaml` (`morning-brief`, `edgar-close-watch`, `sleep-consolidate`).
  - Track `schedule` and `manage_task` calls in `PreToolUse` and reconcile armed triggers.
  - Exempt Turn-1 initialization housekeeping reads from the Front Desk lookup cap.
- [x] **M2.5 (Task Conversation Lifecycle & Native Subagent Tracking):**
  - Full task state machine (`active` → `completed` → `archived` / `reopen`) managed via `tasks.json` and CLI (`hq complete`, `hq archive`, `hq reopen`).
  - Track native `invoke_subagent` calls, quota increments, task board registration, and completion/cancellation via `PreToolUse` and `Stop` hooks.
  - Mechanical non-blocking Front Desk guardrails blocking direct source/worktree edits and heavy test suites, with a 3-lookup per-turn cap.
- [x] **M2.6 (Decoupled Gmail Integration — RFC-0005, superseded by RFC-0017a Gmail connector):**
  - Historical native Gmail primitives (`hq gmail`) later consolidated onto the `gmail` plugin & modular CLI connector (`templates/connectors/gmail/`, `hq watch`, `hq offer stage`) under RFC-0017a.
- [x] **M2.7 (Four-Layer Memory Engine & Dreaming Falsification — RFC-0006):**
  - 4-layer stack: Roadmap Index (`MEMORY.md` < 2,500 tokens, *later tightened to `<= 40 lines / 2,200 bytes` in RFC-0024*), Knowledge Wiki (`local/memory/topics/*.md`), bi-temporal facts (`local/memory/facts.jsonl`), and raw transcripts.
  - CLI fact management (`hq memory add-fact`, `prune-fact`, `compact`, `topics`).
  - Ground-truth dreaming verification (`hq memory verify-transcript`) preventing unverified or optimistic self-reports from compounding in long-term memory.
- [x] **M2.8 (End-to-End Black-Box Test Suite — CUJs 1–20):**
  - Full black-box regression suite in `internal/e2e/cuj_e2e_test.go` verifying all 20 Critical User Journeys against the compiled `bin/hq` binary (100% passing).

---

### M3: Production Integrations, Platform Extensibility, Security Lattice & Proactive v3
*Goal: Scale `agy-hq` with hybrid Google Chat transport, tiered task board management, embedded sidecar console, recursive self-improvement, CI defense-in-depth, global plugin packaging, modular connectors/bridges/workspaces, Memory v2, unified `authz` & scoped delegates, Muse proactive actions, live voice bridge, unified telemetry, and watcher daemon pre-staging.*
- **Specs:** [RFC-0008](design/0008-gchat-integration.md)–[RFC-0046](design/0046-card-task-lifecycle-linkage.md) (`RFC-0020` superseded by `RFC-0027`)

- [x] **M3.1 (Decoupled Google Chat Integration — RFC-0008):**
  - Hybrid transport in `internal/gchat/`: Workspace OAuth REST API v1 + personal `@gmail.com` `--headless=new` Chrome CDP WebSocket transport (`127.0.0.1:9222`) with network jail and isolated profile in `local/private/gchat/chrome-profile`.
  - 1-step outbound proposal staging: `./bin/hq gchat propose --to="..." --body="..."` with fuzzy name/space resolution and composer tab pre-warming.
  - Quarantined reader gate (`hq gchat read-quarantined`) with session tainting (`local/memory/tainted_sessions.json`, *later hardened to `local/private/taint/` and `hq offer stage` in RFC-0017b*) to neutralize prompt injection.
  - Guided 1-time Chrome login with remote phone prompt support (`hq gchat login --remote`).
- [x] **M3.2 (Scalable Task Board & Layer-1 Hierarchy — RFC-0009):**
  - Layer-1 invariant: only top-level tasks and direct Front Desk subagents tracked in `tasks.json` and `hq_console.md` *(static artifact later retired in RFC-0039 Call #4)*; child subagents tracked ephemerally in `nested_conversations.json`.
  - Two-tier hot/cold storage (`tasks.json` + `tasks_archive.jsonl`) with seamless cold recall via `hq reopen`.
  - CLI management: `hq tasks`, `hq tasks stats`, `hq tasks compact`, `hq tasks pin/unpin`.
- [x] **M3.3 (Interactive Web UI Console & Antigravity Sidecar):**
  - Embedded Go HTTP server on `127.0.0.1:4242` serving both browser dashboard and Antigravity Aux Pane (`sidecar://agy-hq-console/`).
  - Real-time Task Board, pending approval buttons with SHA-256 verification, git worktree status, and daemon health telemetry.
  - Zero-token Markdown sync (`webui.SyncMarkdownConsole`) updating `CONSOLE.md` and `hq_console.md` on every hook and heartbeat tick *(static artifacts later retired in RFC-0039 Call #4; `SyncMarkdownConsole` now refreshes live cache and Radar counts)*.
- [x] **M3.4 (Custom Domain Watchdogs & Structured Vault Ledgers):**
  - Declarative custom schedules in `local/triggers.yaml` (e.g., `edgar-close-watch`, deal-flow or filing monitors) paired with domain notes in `local/notes/investing/`.
  - Quarantined prospectus/filing extraction and structured retrospective ledgers without user prompting.
- [x] **M3.5 (Bounded Agent Recursive Self-Improvement — RFC-0010):**
  - 4-stage pipeline in `internal/rsi/`: 0-token friction trace mining (`hq rsi mine`), ACE delta hypotheses (`hq rsi hypothesize`), 4-gate sandboxed verification harness (`hq rsi verify`), and 1-tap approval staging (`hq rsi propose`).
  - Multi-tier canary tracking and automatic rollback on post-merge friction regression.
- [x] **M3.6 (Automated CI/CD Pipeline & Regression Harness — RFC-0011):**
  - Two-tier defense-in-depth: local pre-commit/pre-push hooks (`hq ci install-hooks`) and GitHub Actions workflow (`.github/workflows/ci.yml`).
  - Mathematical 6-invariant PII scanner (`hq ci check-pii [--history]`) and Harness contract verifier (`hq ci check-harness`).
  - Accelerated CUJ E2E suite (`internal/e2e/cuj*_test.go`, sharing a `sync.Once` binary build across all `74` `TestCUJ*` tests for CUJs 1–74).
- [x] **M3.7 (End-to-End Token & Context Observability — RFC-0012):**
  - Stat-cached transcript token/latency ingestion, ground-truth parent-child subagent DAG reconciliation, and `./bin/hq obs` CLI (`tokens`, `top`, `inspect`, `anomalies`, `budget`, `reconcile`).
  - Automated `SessionStart` 160k Front Desk `/compact` nudge and daily uncached/deep token budget circuit breakers.
- [x] **M3.8 (Open-Source Readiness, Governance & 5-Minute `--demo` Onboarding — RFC-0013):**
  - Contextual PII invariant (`P6-ContextualPII`), optional `local/private/pii-denylist.txt`, full commit history scanner (`hq ci check-pii --history`), deterministic history scrubber (`hq ci scrub-history`), and subprocess `GIT_DIR` sanitization.
  - Apache License 2.0 (`LICENSE`), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub templates, and opt-in synthetic sample dataset (`./bin/hq init --demo` / `./scripts/bootstrap.sh --demo`).
- [x] **M3.9 (Proactive Engine v2 & Living Context — RFC-0014):**
  - 0-token cursor gatekeepers (`trigger_cursors.json`), 10-minute triage coalescer, and daemon-aware trigger arming eliminating cold-cache Front Desk wakeups.
  - 4-tier Attention Router (`internal/outbox`: `interrupt`, `brief_rollup`, `ideas_feed`, `silent_ledger`), Quiet Hours gate, `./bin/hq outbox` + `./bin/hq ideas`, and RSI `proactive_noise` dismissal mining.
  - Stateful multi-day `Goals` & `WaitingOn` SLA sweep (`./bin/hq goals`), schedule-aware Console `Spaces` (`./bin/hq spaces` + `:4242` tabs), on-demand Entity Dossiers (`./bin/hq memory lookup`), and 4-layer surgical `./bin/hq memory forget [--block-pii]`.
  - Universal credential vault read-guard across all sessions (`local/private/{gmail,gchat,credentials,pii-denylist.txt}`), `24h` proposal expiration (`ExpiresAt`), outbound contextual-PII warning badges (`RiskFlags`), and `CUJ-21`..`CUJ-24` E2E tests.
- [x] **M3.10 (Global Plugin Packaging & Standalone Vault — RFC-0015):**
  - Global plugin bundle (`~/.gemini/config/plugins/agy-hq/`), `hq plugin` / `hq version` / `hq vault-path`, `//go:embed` templates, and single-source `.agents/plugins/agy-hq/hooks.json`.
- [x] **M3.11 (Sidebar Conversation Archive Sync — RFC-0016):**
  - `hq tasks sync-sidebar`, ConnectRPC `UpdateConversationAnnotations` mirroring, and offline retry queue.
- [x] **M3.12 (Modular Connectors, Taint, Brief & Extensions — RFC-0017a–0017d):**
  - Modular connectors & 0-token watchers (`hq connector`, `hq watch`), fail-closed `O_EXCL` taint & `/dev/fd/3` `hq offer stage` + `--cap`, two-phase `hq brief collect --lease`/`commit`, companion `hq-extension.json` packs, `private/trust.json`, `hq dispatch resolve`, and pure-Go `hq sidecar console`.
- [x] **M3.13 (Always-On Agent Runtime Hardening — RFC-0018):**
  - Crash-safe `hq events`, durable `hq timers`, `hq progress` checkpoints, `hq exec-sandboxed`, `reported.jsonl`, and `hq outbox eval`.
- [x] **M3.14 (Two-Tier RSI & Vault Skill Split — RFC-0019):**
  - Split `.agents/plugins/agy-hq/skills/` (`3` Core OS skills) from `local/skills/` + `6` `templates/skills/` starters (`hq skill`), with Tier-1 Vault overlays (`hq rsi export --upstream`, `migrate-overlays`).
- [x] **M3.15 (Customizable Approval Policy & UX Hardening — RFC-0021):**
  - Data-driven `approvals.rules`, `owned_repos`, `24h` `ask_ttl`, `--dismiss`, and 0-token `Reject`/git-ref reconciliation.
- [x] **M3.16 (Vendor-Neutral Front Desk Channel Bridge — RFC-0023):**
  - `hq-channel-bridge/v1` (`internal/channels/`, `hq channel`), Front Desk rotation tunneling (`bind-desk`), and signed `bca_`/`bcr_` callbacks.
- [x] **M3.17 (Memory Engine v2, Prediction & Eval — RFC-0024):**
  - Dual-capped `MEMORY.md` (`<= 40L / 2.2 KB`), scoped `facts.jsonl`, `1:1` `## Active Playbook`, pure-Go BM25 `hq memory search`, `dream-plan --precheck`, and `hq memory eval` (`F1`–`F4`).
- [x] **M3.18 (Pluggable Workspace Providers — RFC-0025):**
  - `internal/workspace` provider seam (`hq-workspace-provider/v1`), `hq workspace`, `hq spawn --workspace`, `workspaces.json`, and `W1`–`W4` hygiene.
- [x] **M3.19 (Unified Authz Lattice & Scoped Delegates — RFC-0026):**
  - 5-axis `internal/authz` Lattice (`NI-1`–`NI-4`), `approvals.interactive_preset`, and Declarative Scoped Delegates (`internal/delegates`, `internal/redact`, `hq delegate`, CaMeL `queue_only` / `spawn_sandboxed_worker`).
- [x] **M3.20 (Muse Proactive Actions & Living Spaces — RFC-0027, superseding RFC-0020):**
  - 0-token `internal/pulse` look-ahead (`hq pulse`, `D1`–`D10`), 1-tap `DecisionOption` cards (`hq outbox act`, `hq cancel`, `hq approvals restage`), 3-state Goal checklists, and composable Living Spaces (`internal/living`, `hq space`).
- [x] **M3.21 (Harness Anti-Slop Gates & Round-3 Compaction):**
  - Static CI gates `H5-A`–`H5-F`, `CUJs 1–47` (`49` `TestCUJ*` E2E tests), and CLI/template/doc compaction.
- [x] **M3.22 (RSI Engine v2 — RFC-0029, `CUJ-49`):**
  - Shared `internal/transcript` spine, impact-weighted multi-signal mining, Critic 1–2 safety gating, risk-tiered 6-case behavioral probes, held-out ratchet (`hq rsi eval`), `stage-nightly`, tombstones, and `hq rsi compact`.
- [x] **M3.23 (Token Observability Calibration & Unified 5-Tab Console UX — RFC-0030, `CUJ-48`):**
  - Per-turn multi-model attribution & USD cost formatting, `512k` context ceiling calibration, unified 5-tab `console.html` (Needs Me, Work, Memory, Tokens, Ops) in Live & Static Artifact (`hq_console_live.html`) modes, and `0`-read `{{HQ_SYNC}}` dual-artifact lifecycle sync *(static snapshot mode & `{{HQ_SYNC}}` later retired in RFC-0039 Call #4)*.
- [x] **M3.24 (Active Timezone, Ephemeral Live Monitors, Corroboration & Family Intake — RFC-0031, `CUJ-50`–`CUJ-53`):**
  - Travel-aware `hq tz` (`CRON_TZ=ACTIVE` + `quiet_hours.follow_active_tz`), SSRF-firewalled `internal/monitors/` (`hq monitor`, `hq goals watch`), Phase B `Verify-Before-Interrupt` connector corroboration & late-arrival auto-reconciliation, and 1-step `hq goals update-leg` / `hq space note` family intake.
- [x] **M3.25 (Model-Agnostic Multi-Agent Routing & Round-4 Compaction — RFC-0032, `CUJ-54`):**
  - Unified `routing.ParseModelID`, `hq models [list|pin|unpin]`, streamlined `heavy` coordinator tier, `0`-hook `/swarm` lineage, `--model=inherit`, `80%/95%` `StepDown` + `60%` context watermark guards, and Round-4 codebase compaction across `56` `TestCUJ*` tests (`CUJs 1–54`).
- [x] **M3.26 (Nightly Consolidation Hardening & `[Auto]` Sandbox/Lease Safety — RFC-0033, `CUJ-56`–`CUJ-59`):**
  - Unattended No-Prompt invariant (`NI-5` denying `BypassSandbox` across all non-interactive profiles) + `strict_hq_only` on `[Auto]` `sleep-consolidate`, pre-spawn fence-before-respawn (`NI-6`, `fail_closed:superseded:*`, recursive child fencing, hard `max_runtime` reaping, CLI-wide fail-closed gate), single-committer `DreamRun` + CAS `hq memory commit` (`planGeneratedAt` cursor), in-process `RegisteredDreamPrestage` Dream Packet + unified bounded `verify-transcript` + `SANDBOX_DEGRADED` telemetry, silent delivery ceiling + nightly health line + `hq triggers` two-layer display, and schema `v13` migration (`61` `TestCUJ*` tests across `CUJs 1–59`).
- [x] **M3.27 (Gemini Live Voice-Call Bridge — RFC-0034, `CUJ-60`):**
  - Zero-dep RFC 6455 `internal/ws` + `internal/voice` (`NativeLiveEngine` on `models/gemini-3.8-live` + opt-in `--voice=my-voice` `ReplicatedVoiceEngine`), macOS Continuity `ProcessTap` + `BlackHole 2ch` helper, Twilio Media Streams `<Conference>` transport, and `HQ_APPROVAL_EXEC_*` `voice_call` gate.
- [x] **M3.28 (Unified Telemetry & Hot-Path Optimization — RFC-0035, `CUJ-61`):**
  - Pure-stdlib `internal/obs/metrics` unified with transcript tokens & turn latency waterfalls (`hq obs metrics|latency|tokens`), async daemon console sync, parallel/cached `InspectWorktrees`, and persisted FD/obs/journal caches.
- [x] **M3.29 (Daemon Pre-Staging for Quarantined Watcher Reads — RFC-0036, `CUJ-62`–`CUJ-63`):**
  - Protected `<vault>/private/watch_stage/{threads,queries}/` (`NI-4`, opaque `gzip+base64` at rest, schema `v14`), synchronous `RegisteredWatchPrestage` + `desktop_piggyback.go` refresh, and offline sandbox `hq watch read` / `hq offer stage` / `hq watch query freebusy`.
- [x] **M3.30 (Front Desk Native `schedule` Guardrail & `hq timers` Upgrade):**
  - `PreToolUse` blocks UI-blocking native `schedule` calls on `[HQ] Front Desk`, routing durable follow-ups and recurring watches through `hq timers set` (`WhenIdle` delivery + console rendering).
- [x] **M3.31 (Ring-0 Phase 0a–0c, Live Radar & Prep-First Work-Ahead — RFC-0038):**
  - Shipped Phase 0a–0c Ring-0 security hardening (`S-1`–`S-10`), `internal/radar/` intraday focus & calendar presence gating, `internal/proactive/` prep-first scorer & split rules (`hq rules`), `work-ahead-prep` starter skill, `github` GraphQL connector starter, sandboxed `AF_UNIX` console sidecar (`c.sock`), and outcome grader / orphan GC.
- [x] **M3.32 (Unified `Needs Me` Redesign & Static Console Retirement — RFC-0039):**
  - Unified `Prepared for You` and `Quick Decisions` into `SIGN` / `DECIDE` / `LATER` backed by pure `outbox.Classify`, neutral `internal/needsme/` (Gate `H5-G`), `needs_me.partial.html` keyed patching, exact 64-hex constant-time HTTP approval verification, deterministic `pulse/mutes.json`, and reversible `hq outbox sweep`; retired static `CONSOLE.md`, `hq_console.md`, `hq_console_live.html`, `living_spaces/hq-console/index.html`, and `StaticMode` (Call #4).
- [x] **M3.33 (Dynamic Actions, Workstream Routing & Bounded `ObsIndex` RSS — RFC-0040):**
  - Added read-time workstream routing over `memory/task_links.json`, taint-safe `popover_note` forwarding with strict `WhenIdle` delivery, `hq reader open|mint-token` + `brief_reader_tokens.json` / `reader_tokens.json`, CI Gate `H5-H` (`taint.Mark*` allowlist), Phase C `unlink_task` / `LATER` filing rules / `open_space`, and bounded `ObsIndex` RSS (`PruneOldTurns`, `ReleaseIdleIndexes`, `MemoryHigh=2G`/`MemoryMax=4G`).
- [x] **M3.34 (Holistic Proactive Chief-of-Staff, Layer B Research Broker & Pipeline Liveness — RFC-0041, `CUJ-64`–`CUJ-67`):**
  - Retired arithmetic `DECIDE` vetoes, Stage C editorial gating, and filename-token radar noise; shipped `ProfileBackgroundReadOnly`, hardened Layer A offline `git`, atomic file-spool Layer B `hq research` broker (Vault `v16`), unified 15m `watch:triage` 25-thread batching with dual-path binary-split poison isolation, non-destructive quiet-hours hold, 6 flood guardrails, `hq outbox settle`, and `OBS-0`–`OBS-4` pipeline liveness observability.
- [x] **M3.35 (Needs Me Action Model Consolidation, Air-Gapped `Start task` & Isolated `Draft reply` — RFC-0042):**
  - Consolidated `Needs Me` card actions into 4 orthogonal intents (`1 + 1 + 2 + ⋯`), added air-gapped human-confirmed `Start task` (`kind: ask|wait|workspace`, `refIndices`-only chips, sticky `SourceCardID`), and closed `D1=1A` single-thread `Draft reply` / `Draft comment` isolation.
- [x] **M3.36 (Secure Mobile Live Console Access & Pure-Go Passkey Signing — RFC-0043, `CUJ-70`–`CUJ-71`):**
  - Shipped opt-in Tailscale Serve `:4244` Mobile PWA (`hq mobile setup|pair|revoke`, `RankMobile = 79`), 4-gate CSRF, pure-Go stdlib WebAuthn `ES256` Passkey signing (`MC-5`), wire PII redaction (`MC-7`), and `ETag` `304` polling while preserving `:4242` `VC-10` isolation.
- [x] **M3.37 (Multi-Horizon RSI Evolution & Offline Paired Replay — RFC-0044, `CUJ-72`):**
  - Replaced nightly RSI prompt micro-patching and nightly `SIGN` staging with a 3-clock Multi-Horizon Evolution loop (daily mining + compaction, weekly persistence low-pass filter + structural substrate priority + offline paired counterfactual replay, and bi-weekly `Ops -> Evolution` Decision Packets with 30-day cooldowns & 1-click Undo/Tombstone).
- [x] **M3.38 (Proactive Work-Ahead Auto-Drafting, Unified `Needs Me` Action Queue & 1-Click Execution — RFC-0045, `CUJ-73`):**
  - Shipped 9-gate Ring-0 single-thread auto-draft fan-out (`ActionKind: reply|task|decision`), unified `#nm-lane-action` queue merging `READY TO SEND` and open decisions, desktop 1-click `✓ Send` & desktop-only Ring-0 0-LLM `✎ Edit & send`, first-class neutral `Done` (`reconciled_external`) & `Done ▾ → Skip (won't do)` (`skipped_by_user`), static `Start task` presets, failure-safe `discardProposalIds` escape hatches, verified 1:1 DM space-level auto-reconciliation, and `same scope` tie-breaker-only soft matching with wildcard suppression.
- [x] **M3.39 (Bidirectional Card–Task Lifecycle Linkage, Unified `CardTaskLink` & Reverse Sidebar Archive Sync — RFC-0046, `CUJ-74`):**
  - Added zero-prose `Links []CardTaskLink` in `task_links.json` (`SchemaVersion: 2`, `CardContentAt` inbound watermark immune to `LinkDraftOffer`/`Snooze`/`Undo`/prep `Revision++`), read-time uncounted **`In Progress (k)`** drawer (`Counts.N` & `RT-5` zero-oracle purity) + `Work` tab `From Needs Me` & unified `Linked items (N)` (strict `escapeHTML` + `EXTERNAL` badge), guarded non-nested bidirectional cascades (`CompleteTaskWithCascade`/`ArchiveTaskWithCascade`, `3A` paired `Done` + `[Undo]` + `Done (keep task open)`, `Unlink task` tombstones, 60s Tier-0 `ReconcileCardTaskLinks`), positive-only `2A-Smart` Reverse Sidebar Archive Sync (`ReconcileSidebarArchives`), `hq complete`/`hq archive` caller-trust symmetry, tainted `thread_cooldown` post-`acted_handled` fix, and Mobile `MC-7` scrubbing of `Tasks`/`Decide`/`InProgress`/`Stale`/`FiledUpdates`/`TaskLinkedCards`.

---

### `v0.4.x` Reliability & Hygiene Queue (Pre-`v0.5`, No RFC Required)
*Goal: Close the 6 empirical last-mile seams audited in [Research 32 §5 (`I1`–`I6`)](research/32_personal_agent_frontier_and_v05_roadmap_synthesis.md) before starting `v0.5` feature work.*

- [x] **H4.1 (`/morning-brief` Two-Phase Taint Split — `I1`):** Decouple Stage-1 `quarantined_reader` digest extraction (`hq brief format-quarantined`) from Stage-2 untainted brief synthesis off `[HQ] Front Desk` so `/morning-brief` workers never self-taint mid-run.
- [x] **H4.2 (`gcalendar` Manifest & `doctor` Tests — `I2`):** Fix `templates/connectors/gcalendar/connector.json` to invoke `readonly events` / `readonly freebusy` and add connector-contract + `internal/doctor` unit tests.
- [x] **H4.3 (Model Family Depth & Subagent Tier Clamps — `I3`):** Clamp requested depth within the same model family (`opus` `xhigh` → `claude-opus-5-5-high`) in `internal/kernel/ls_client.go`, and clamp native `invoke_subagent` `[quick]`/`[routine]` roles to `flash_lite`/`flash` in `PreToolUse` when `Model` is unset/`inherit` on a heavier parent.
- [x] **H4.4 (`strictArgv` Literal-`$` Canonicalization — `I4`):** Permit literal `$<digit|space>` and `\$` while denying `$(`, backticks, `${`, and `$[A-Za-z_]`, rewrite approved argv via POSIX single-quoting (`wrapScrubbedArgvCommand`), and add `--summary-stdin` to `hq outbox add`.
- [x] **H4.5 (RSI Attribution & Self-Echo Hygiene — `I5`):** Attribute modified files per turn rather than cumulatively in `internal/rsi/miner.go`, and strip quoted `"Blocked by agy-hq"` self-echoes when mining `hq memory verify-transcript` output.
- [x] **H4.6 (Overdue `Goal` Escalation — `I6`):** Surface active `Goals` that cross `targetDate` deterministically in `hq pulse` and `hq brief collect`.

---

### M4 (`v0.5` Flagship): Pocket Front Desk, Stateless Watch Capsules & Always-On Split Continuity
*Goal: Break `agy-hq` out of the IDE sidebar into a 24/7 pocket assistant while cutting recurring watch `ColdCacheThrash` (`~65%` of 7d uncached spend) via taint-fenced stateless capsules.*
- **Specs:** [ADR-0004](decisions/0004-remote-control-first-pluggable-channels.md), [RFC-0023](design/0023-front-desk-channel-bridge.md), [RFC-0026](design/0026-declarative-scoped-delegates.md), [Research 32](research/32_personal_agent_frontier_and_v05_roadmap_synthesis.md) *(Phase-1 `v0.5` RFC required before implementation)*

- [ ] **M4.1 (Telegram Companion Bridge Pack):** Ship an official Telegram `hq-channel-bridge/v1` pack (extending `internal/channels/`) with proactive outbound alerts, natural horizon holds, signed 36-byte `bca_`/`bcr_` 1-tap SHA-256 approval buttons, strict `owner_chat_id` trust, and automatic tainting of forwarded/group/external-link ingress (`R2`).
- [ ] **M4.2 (Stateless Watch Capsules & `hq watch checkpoint`):** Replace stateful `--session=<convId>` watch re-wakes with stateless ephemeral runs hydrated from schema-validated `<= 8 KB` Watch Capsules (`hq watch checkpoint`, `R1`), paired with optional 0-token Stage-0 probes (`gmail`, `gcalendar`, `xurl`, `gh`, JSON/HTTP), adaptive quiet-tick backoff, per-wake token ceilings (`#43`, `#51`), and sliding-window exit-0 loop detection (`#50`).
- [ ] **M4.3 (Always-On Split Continuity & Cloud Federation):** Validate and ship 24/7 laptop-closed continuity using headless `agy -p --output-format json --json-schema --sandbox` / `agy --remote-agent` (`A1`) alongside pull-only external cloud-agent interop (`RFC-0028` / `PR #36`), keeping `<vault>/private/` strictly local and queuing workshop-only tasks cleanly when the workstation sleeps.

---

### M5 (`v0.6`): `"Teach-a-Task"` Demonstration Compiler & Eval-Gated Discipline
*Goal: Compile demonstrated interactive workflows into least-privilege stateless routines and enforce `pass^3` scenario replay before promoting behavioral or routing changes.*
- **Specs:** [ADR-0002](decisions/0002-go-microkernel-binary.md), [RFC-0024](design/0024-memory-v2-prediction-and-eval.md), [RFC-0029](design/0029-rsi-v2-trace-eval-and-heldout-ratchet.md), [Research 32](research/32_personal_agent_frontier_and_v05_roadmap_synthesis.md)

- [ ] **M5.1 (`hq teach <conv-id>` Demonstration Compiler):** Compile a completed interactive trajectory into a `SKILL.md`, a Stateless Watch/Task Capsule schema, an optional Stage-0 CLI/HTTP/`WebMCP` probe, and a `PreToolUse`-enforced least-privilege capability manifest (tools, hosts, taint profile, token cap).
- [ ] **M5.2 (`hq eval` `pass^3` Replay Gate):** Extend `hq memory eval` into a general `hq eval` runner (`pass^3`) gating compiled routines, `SKILL.md` edits, and model-routing changes (demoting open-ended RSI auto-patching to human-reviewed weekly advisories plus `#49` guardrail provenance).
- [ ] **M5.3 (In-Tree `internal/kernel` Decomposition & Usage Telemetry):** Instrument per-subcommand usage in `internal/obs/metrics` (`R5`) and decompose the `18.7K`-LOC `internal/kernel` package in-tree while preserving single-binary `bin/hq` distribution.

---

### M6 (`v0.7+`): Portfolio Chief-of-Staff, Cross-Stream Anticipation & Ecosystem Surfaces
*Goal: Target the multi-week horizon & discretion gap (`PSIVal` / `PARE-Bench`) with unified Portfolio Matters, cross-stream contradiction detection, rich inline `generative_ui` views, and portable Vault/MCP adapters.*
- **Specs:** [RFC-0024](design/0024-memory-v2-prediction-and-eval.md), [RFC-0027](design/0027-muse-proactive-actions.md), [RFC-0031](design/0031-live-monitors-and-verify-before-interrupt.md), [RFC-0034](design/0034-voice-call-bridge.md), [Research 22](research/22_muse_proactive_actions_and_living_artifacts_audit.md), [Research 32](research/32_personal_agent_frontier_and_v05_roadmap_synthesis.md)

- [ ] **M6.1 (Durable Portfolio `Matters` & Resume Capsules):** Unify `Goals`, `Living Spaces`, `Entities`, `Timers`, and Vault evidence folders into stateful case files with `<= 5 KB` Resume Capsules, hard deadline state machines, and packet generators.
- [ ] **M6.2 (Cross-Stream Contradiction Joiner, Attention Budget & `hq eval --horizon`):** Detect schedule/transit/lodging collisions and backward away-window deadline ripples, frame new opportunities relative to the active portfolio and kill criteria, enforce a daily interruption budget, and benchmark on a local `PSIVal`-style multi-week simulation suite (`hq eval --horizon`).
- [ ] **M6.3 (Inline `Generative UI` / `MCP Apps` Surfaces):** Render interactive CSP-isolated HTML decision cards, side-by-side approval diffs, comparison matrices, and Matter readiness timelines via Antigravity `generative_ui` and mobile Telegram Mini App views.
- [ ] **M6.4 (Opportunistic Frontier Adapters — Call Copilot, Commerce, FTS5 & `hq mcp serve`):**
  - *Bot-Free Personal-Call Copilot:* Reuse [RFC-0034](design/0034-voice-call-bridge.md) audio tap + `internal/ws` Live for explicit-consent personal calls (`R4`) that update Matter capsules and stage follow-up actions.
  - *Agentic Commerce & Discovery:* Integrate `/.well-known/poppy.json`, `WebMCP`, and single-use scoped payment tokens behind `hq propose --type=purchase`.
  - *Archive Scale & Portable Safety Kernel:* Add optional `<vault>/memory/index.sqlite` FTS5 (`A3`), rule-vs-memory contradiction audits (`#44`), and **`hq mcp serve`** (read + `hq propose` only) exposing the Two-Layer Vault and SHA-256 approval gate to Claude Code, Gemini CLI, Codex, and OpenClaw.

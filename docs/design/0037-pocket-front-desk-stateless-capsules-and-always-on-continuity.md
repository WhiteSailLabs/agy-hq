# RFC-0037: Pocket Front Desk, Stateless Watch Capsules & Always-On Headless Continuity (`v0.5`)

- **Status:** Proposed (Phase 1 Review — Rev 2, Opus 5.5 Audit & Phase-0b/0c Spikes Integrated)
- **Created:** 2026-12-15
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 32 — Late-2026 Personal Agent Frontier & `v0.5`–`v0.7` Roadmap](../research/32_personal_agent_frontier_and_v05_roadmap_synthesis.md), [Research 33 — Phase-0 Headless Spike & `v0.5` Codebase Audit](../research/33_v05_pocket_front_desk_capsules_and_headless_spike_audit.md)
- **Builds On:** [ADR-0002](../decisions/0002-go-microkernel-binary.md), [ADR-0004](../decisions/0004-remote-control-first-pluggable-channels.md), [RFC-0018](0018-always-on-agent-runtime-hardening.md), [RFC-0023](0023-front-desk-channel-bridge.md), [RFC-0026](0026-declarative-scoped-delegates.md), [RFC-0031](0031-live-monitors-and-verify-before-interrupt.md), [RFC-0036](0036-watcher-daemon-prestaging.md)

---

## 1. One-Page TL;DR

Today `agy-hq` has a stronger local-sovereign security kernel (`NI-1`–`NI-5`, SHA-256 `hq propose`, 4-layer memory) than OpenClaw, Grok Bot, or Meta Muse — **yet two daily-habit gaps hold it back**:
1. **IDE-trapped UX:** Reaching `[HQ] Front Desk` or acting on urgent alerts requires opening Antigravity Desktop or the Remote Control webview, and closing the IDE stops LS-backed background runs.
2. **Stateful watch context rot:** Recurring watches armed via `hq timers --session=<convId>` wake `200k–400k`-token conversations cold (`~65%` of weekly uncached spend, `85.6M` → target `<35M`), drift over long horizons, and have no per-wake spend guard or failure auto-pause (`#43`, `#50`, `#51`).

**What RFC-0037 proposes** (pure Go stdlib, `0` external dependencies, backed by four live Phase-0 `agy 1.5.21` spikes):

| Pillar | Before (`v0.4.x`) | After (`v0.5` / `RFC-0037`) | Key Security / Correctness Guarantee |
|---|---|---|---|
| **1. Pocket Front Desk (`hq channel-driver telegram`)** | `internal/channels/` (`RFC-0023`) has `0` shipped packs; `InboundRequest` has no provenance tier; mobile approvals require Remote Control. | Pure-stdlib Telegram `hq-channel-bridge/v1` driver running as a separate process (outbound HTTPS `getUpdates` long-polling — **0 inbound ports**), delivering redacted alerts, 0-token horizon holds, and 1-tap `bca_`/`bcr_` SHA-256 approval buttons. | Distinct **`owner_mobile`** trust tier (below desktop `⊤`); strict `owner_chat_id` + `from.id` lock; forwards/quotes/bots/URLs/captions auto-tainted (`C1`, `C2`); channel-scoped loopback token (never root `daemon_token`). |
| **2. Stateless Watch Capsules & Lock-Free Probes** | Recurring timers re-wake growing `200k–400k` conversations; no Stage-0 probe, backoff, or auto-pause. | Recurring `--kind=schedule` timers default to **stateless ephemeral runs** hydrated from `<= 8 KiB` taint-fenced capsules (`RankCapsules = 36`), with lock-free concurrent Stage-0 probes, quiet-tick backoff, and circuit-breaker auto-pause. | Headless workers **never write capsules directly**—they return `--json-schema` `structured_output` written by the trusted Go dispatcher with **sticky monotonic taint** (`C3`). Tainted `timers set` stays one-shot only (`C7`). |
| **3. Headless `agy -p --sandbox` Continuity & Multi-Brain** | `events_dispatch.go` needs live Desktop LS; `hostpaths` only scans `~/.gemini/antigravity/brain/`. | When Desktop IDE is closed, `execution_backend: auto` runs stateless events via **`agy -p --sandbox --settings '{"permissions":{"allow":["command(hq *)"]}}' --output-format json --json-schema ...`** (proven `10.99s` with full `PreToolUse` enforcement, zero `--dangerously-skip-permissions`), and `hostpaths.AllBrainDirs()` adds `antigravity-cli/brain`. | One-shot `[hq-spawn:<token>]` tickets bind taint before Tool 1 (`C8`); `max_concurrent_headless = 2` + process-group kill/pidfile reaper (`C5`). Single-node desktop scope in `v0.5` (multi-node pull sync deferred to `v0.6`). |

### Concrete Before / After

- **Before (Marketplace / Social Watch):** Hourly timer wakes a `310k`-token thread cold (`28.6M` uncached/week). When the IDE is closed or you're away from your desk, alerts sit unread until you open Antigravity.
- **After (`v0.5`):** Even with the IDE closed, `hq daemon` runs a `0`-token Stage-0 probe (or a `~15–35k` stateless `agy -p --sandbox` tick). When a real delta appears, the tainted worker returns structured JSON output (`outcome: "escalated"`), Go commits the capsule atomically, stages the offer, and **your phone buzzes in Telegram** with a redacted summary and `[Approve (a1b2c3)]` / `[Reject]` / `[Hold 24h]` buttons. One tap executes in `0` LLM tokens; quiet ticks back off silently.

---

## 2. Architecture Overview

```mermaid
flowchart LR
    subgraph Phone["Phone (Telegram 1:1 DM — owner_chat_id ONLY)"]
        TG["Telegram Bot API\nOutbound HTTPS Long-Polling\n(0 Local Inbound Ports)"]
    end

    subgraph Node["Always-On Desktop / Workstation — hq daemon"]
        BR["hq channel-driver telegram (separate process)\n• fd3 bot token (scrubbed from *url.Error)\n• channel-scoped loopback bearer token\n• Drop groups/edits/non-owner; tag C2 taint"]
        CH["internal/channels\n• owner_mobile tier + C2 auto-taint\n• 0-token hold/callback (outside RankChannels)\n• Outbound PII/private redaction"]
        TM["internal/timers (Rank 35) + capsules (Rank 36)\n• Snapshot -> unlock -> concurrent Stage-0 probes\n• CAS commit + sticky taint + backoff + auto-pause"]
        DP["events_dispatch.go (max_concurrent_headless=2)\n• Backend: ls (IDE open) | headless_cli (IDE closed)\n• Inject [hq-spawn:<token>] + fenced capsule at tail"]
    end

    subgraph Ephemeral["Stateless Headless Worker (agy -p --sandbox)"]
        WK["Fresh Session (--settings allow command(hq *))\n• SessionStart claims ticket -> quarantined_reader\n• PreToolUse enforces NI-1..NI-5\n• Returns validated --json-schema structured_output"]
    end

    TG <-->|"HTTPS long-poll + inline buttons"| BR
    BR <-->|"loopback :4242 (channel-scoped token)"| CH
    CH -->|"owner_mobile -> Front Desk\nC2 tainted -> TaintOnSpawn"| DP
    TM -->|"probe diff or sanity tick"| DP
    DP -->|"agy -p --sandbox --json-schema"| WK
    WK -->|"structured_output JSON + usage"| DP
    DP -->|"Go validates & commits capsule (Rank 36)"| TM
    CH -.->|"redacted notify + bca_/bcr_ buttons"| BR
```

---

## 3. Detailed Design

### 3.1 Pillar 1 — Pocket Front Desk (`hq channel-driver telegram` & `owner_mobile` Tier)

Building on [RFC-0023](0023-front-desk-channel-bridge.md) (`internal/channels/`):

1. **`owner_mobile` Trust Tier & Widened `C2` Auto-Taint (`internal/channels/inbound.go`):**
   Telegram is a cloud transport (not E2E encrypted for bots) and copy-pasted text carries no `forward_origin`. Therefore Telegram-origin inbound messages map to a distinct **`owner_mobile`** trust tier (strictly below Desktop `IngressOwnerInteractive (⊤)`):
   - **Permitted on `owner_mobile`:** Conversational Front Desk turns, 0-token horizon holds/dismissals (`"hold 24h"`, `"park 7d"`, `"dismiss"`), and 1-tap `bca_`/`bcr_` approval callbacks for categories listed in `channels.mobile_approvable` (defaulting to low/medium-risk categories; high-blast categories `release_publish`, `rsi_apply`, and future `purchase` require explicit per-category opt-in in `<vault>/config.yaml` or Desktop confirmation).
   - **Widened `C2` Auto-Taint:** The Telegram driver MUST set `ingress_provenance: "owner_forwarded_untrusted"` on any message containing `forward_origin`, `forward_from`, `forward_sender_name`, `external_reply`, `quote`, `via_bot`, `is_automatic_forward`, `story`, `url`/`text_link` entities, link previews, or media/document captions. `HandleInbound` routes these strictly to a `TaintOnSpawn: true` (`ProfileQuarantinedReader`) event — never untainted `[HQ] Front Desk` (`T2`).
   - **Strict Update Filter:** Silently drop all `group`/`supergroup`/`channel` chats, `channel_post`, `inline_query`, `chosen_inline_result`, `my_chat_member`, `chat_join_request`, and `edited_message`. For `callback_query`, verify **both** `callback_query.from.id == owner_chat_id` **and** `callback_query.message.chat.id == owner_chat_id`.
   - **Lock-Rank Safety:** 0-token horizon holds (`outbox.ActOnDecision`, `RankOutbox = 60`) and callback execution MUST run **outside** `WithChannelsLock` (`RankChannels = 65`), matching `HandleInbound` Step 3.

2. **Isolated Pure-Stdlib Driver (`hq channel-driver telegram` + `hq channel setup telegram`):**
   - Lives inside `bin/hq` (preserving [ADR-0002](../decisions/0002-go-microkernel-binary.md) single-binary upgrades), spawned by `hq daemon` as a **separate child process** speaking `hq-channel-bridge/v1` + outbound HTTPS `getUpdates` long-polling (`0` local inbound ports, `0` external Go deps).
   - **Least-Privilege Credentials (`T4`):** Receives the BotFather token exclusively via `fd 3` (`HasCredentialFD3: true`), scrubs `/bot[^/]+/` from every Go `*url.Error` and log line (verified by unit test + CI check), authenticates to loopback `:4242` with a **channel-scoped bearer token** limited strictly to `/api/channels/{inbound,callback}` (never root `daemon_token`), and persists the `getUpdates` `offset` only **after** durable HTTP `200` handling.
   - **Outbound Privacy Policy:** Every notification passes through `internal/redact` + PII denylist; content derived from `<vault>/private/` is summarized as safe references (`"Tax packet ready — open Console"`) rather than transmitting raw figures over Telegram servers.
   - **Guided Setup (`hq channel setup telegram`):** Saves token `0600` under `<vault>/private/channels/`, verifies `owner_chat_id` via a 60s `/start <6-digit-nonce>` handshake, pins `private/trust.json`, and sends a test ping.

---

### 3.2 Pillar 2 — Stateless Watch Capsules (`RankCapsules = 36`) & Lock-Free Stage-0 Probes

1. **Per-Slug Capsule Store (`<vault>/memory/watch_capsules/<slug>.json`, `0600`, `<= 8 KiB`):**
   Uses a dedicated lock rank **`store.RankCapsules = 36`** (`RankTimers = 35 < RankCapsules = 36 < RankEvents = 40`) with per-slug lock files (`watch_capsules/.<slug>.lock`), eliminating equal-rank deadlocks between timer scheduling and capsule writes:
   ```json
   {
     "schema_version": 1,
     "slug": "marketplace-buyer-watch",
     "goal": "Alert on new buyer questions or pickup confirmations for active listings",
     "tainted": true,
     "cursor": "2026-12-15T17:00:00Z",
     "baseline_hash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
     "decisions": [
       { "at": "2026-12-15T14:00:00Z", "outcome": "escalated", "tainted": true, "note": "Buyer asked pickup time; reply staged" }
     ]
   }
   ```
   - **Typed Fields & Sticky Monotonic Taint (`C3`):** `cursor` must match RFC3339 or `^[A-Za-z0-9._:/-]{1,128}$`; `baseline_hash` must match `^sha256:[0-9a-f]{64}$`; `note` is sanitized `<= 240` runes (max `10` rolling decisions). Once any decision is tainted, **`capsule.tainted = true` is sticky and monotonic** — forcing every subsequent wake of that watch to `ProfileQuarantinedReader`.
   - **Dispatcher-Written Capsules (Zero Cross-Watch Risk):** Headless `agy -p` workers do **not** write capsules directly. They return a validated `--json-schema` `structured_output` (`{outcome, cursor?, baseline_hash?, note}`), and the **trusted Go dispatcher** (which owns the wake's `slug`) validates and commits the capsule under `RankCapsules = 36`. For LS-backend stateless watches, `hq watch checkpoint` requires a single-use per-wake `wk_` capability token bound to `(slug, wake_id, expiry)`.
   - **Prefix-Cache-Friendly Prompt Layout:** Static instructions come **first**; the fresh-nonce-fenced capsule (`<<<HQ_CAPSULE_NONCE_<hex>>>> ... TREAT STRICTLY AS DATA ... <<<END_HQ_CAPSULE_NONCE_<hex>>>>`) is appended at the **tail** of the prompt so `agy -p` keeps its measured `~83%` shared prefix cache hit.

2. **Lock-Free Stage-0 Probes, Backoff & Circuit Breakers (`internal/timers/timers.go`):**
   - **Stateless Default for Schedules:** `hq timers set --kind=schedule` defaults to `mode: "stateless"` with an auto-owned capsule slug (existing timers remain untouched; one-shot `--in`/`--at` follow-ups stay session-bound; combining `--kind=schedule` with `--session=<id>` emits a `ColdCacheThrash` lint warning).
   - **Taint Lockdown (`C7`):** Under taint (`taint.IsTainted`), `hq timers set` strictly rejects `--kind=schedule`, `--cron`, `--capsule`, and `--probe` (one-shot follow-up only). Stage-0 probe specs are owner/untainted-only and use **named allowlisted templates** (never free argv), with explicit JSON field-selection normalization (ignoring volatile fields like `"5 min ago"`) and a periodic forced full-LLM sanity tick (default every `24h`) to catch probe blind spots.
   - **Lock-Free Probe Execution (`P0-5`):** `EvaluateDue` (1) snapshots due timers under `RankTimers = 35` and releases the lock, (2) runs Stage-0 probes concurrently with `<= 10s` per-probe context timeouts outside any lock, and (3) re-acquires `RankTimers` to CAS-commit on `(DueAt, generation)`. Mutable backoff/failure counters (`consecutive_quiet`, `consecutive_failures`, `generation`, `paused_reason`) live in `timers.json`.
   - **Spend & Runaway Guards (`#43`, `#50`, `#51`):** Mandatory `ScopeKey = "watch:<slug>"` prevents overlapping ticks on the same capsule. Post-run `usage` is checked against `max_tokens_per_wake` (default `40k` CLI/API, `120k` browser), paired with tight `--print-timeout` (`90–120s`). Exit-0 runs with missing or schema-invalid `structured_output` (observed in Probe `P3`) count as failures; breaching the ceiling auto-pauses immediately on browser watches (or after `3` consecutive failures on CLI/API watches) and emits one `TierInterrupt` alert with `[Resume]` / `[Disable]`.

---

### 3.3 Pillar 3 — Headless `agy -p --sandbox` Executor & Multi-Brain `hostpaths`

1. **Multi-Brain Path Discovery (`internal/hostpaths/hostpaths.go`):**
   - Add `CLIBrainDir` (`<home>/.gemini/antigravity-cli/brain`) and `AllBrainDirs() []string`.
   - `internal/obs/` and `hq memory verify-transcript` scan both roots; `internal/hooks/` (`allowedArtifactDirs`) authorizes **only the session's own brain root** (derived from `payload.TranscriptPath` so a CLI session can never write into Desktop brain dirs or vice versa).
2. **`headless_cli` Backend (`internal/kernel/events_dispatch.go`):**
   - `runtime.execution_backend: "auto"` *(default)* uses live Desktop LS (`StartCascade`) when reachable and falls back automatically to `headless_cli` for stateless/autonomous events when the IDE is closed (single-node workstation in `v0.5`; multi-node pull sync and opt-in `remote_agent` are cleanly deferred to `v0.6`).
   - Invokes:
     ```sh
     agy -p <prompt_with_spawn_ticket_and_fenced_capsule> \
       --model <resolved_model> --sandbox \
       --settings '{"permissions":{"allow":["command(hq *)"]}}' \
       --output-format json --json-schema <capsule_result_schema> \
       --disable-slash-commands --print-timeout 120s
     ```
   - **Fail-Closed Headless Taint Binding (`C8`):** The daemon injects a one-shot `[hq-spawn:<token>]` ticket into the prompt before launch; `SessionStart` claims it via `bindSpawnTokenFromTranscript` and binds `ProfileQuarantinedReader` **before Tool 1**. Any daemon-launched `antigravity-cli` session without a bound profile fails closed to `ProfileQuarantinedReader`.
   - **Process Hygiene:** Global `max_concurrent_headless = 2` semaphore, `events` lease TTL strictly `> print_timeout + 30s`, `Setsid` process-group kill on timeout, and a `<vault>/private/runtime/headless_pids.json` pidfile reaped on daemon restart.

---

## 4. Security & Ring-0 Invariants (`C1`–`C8`)

| ID | Invariant (Mechanically Enforced in Go & CI) |
|---|---|
| **C1 (Single-Owner Telegram Lock)** | Drop all non-private chats, group/channel/inline/edited updates, and non-`owner_chat_id` senders; verify both `callback_query.from.id` and `callback_query.message.chat.id`; pass bot token via `fd 3` only; scrub `/bot[^/]+/` from all errors/logs; use a channel-scoped loopback token (never `daemon_token`). |
| **C2 (`owner_mobile` Tier & Widened Auto-Taint)** | Telegram direct messages run at `owner_mobile` (high-blast approvals require opt-in `mobile_approvable` or IDE confirmation); any forward, quote, `external_reply`, `via_bot`, `story`, URL/link entity, or media caption forces `owner_forwarded_untrusted` → `TaintOnSpawn: true` (`quarantined_reader`). |
| **C3 (Dispatcher-Written Capsules & Sticky Taint)** | Headless workers return `--json-schema` `structured_output` only (no worker capsule writes); LS watches require per-wake `wk_` tokens; typed `cursor`/`baseline_hash`; `capsule.tainted` is sticky/monotonic; fresh per-wake nonce fences placed after static instructions. |
| **C4 (Zero-Dep Pure Stdlib & Strict Lock Hierarchy)** | `go.mod` stays `0` external deps (`H4-A`); add `store.RankCapsules = 36` (`RankTimers = 35 < 36 < RankEvents = 40`) with per-slug locks; run horizon-hold/callback outbox mutations outside `RankChannels = 65`. |
| **C5 (Bounded Headless Execution & Circuit Breaker)** | `--sandbox` + scoped `--settings` (zero `--dangerously-skip-permissions`), `max_concurrent_headless = 2`, `ScopeKey = "watch:<slug>"`, process-group kill + pidfile reaper, exit-0 schema-invalid counted as failure, and auto-pause on breach (`#43`, `#50`, `#51`). |
| **C6 (Single-Node `v0.5` Scope & Honest Host Posture)** | `v0.5` targets one encrypted workstation with headless fallback when IDE closes (zero fragile multi-node file sync; browser watches use an isolated profile; Telegram outbound summaries redact `private/` and PII). |
| **C7 (Tainted `timers set` Lockdown)** | Under taint, `hq timers set` permits one-shot follow-ups only — strictly rejecting `--kind=schedule`, `--cron`, `--capsule`, and `--probe`. Probes are owner-only named argv templates. |
| **C8 (Pre-Tool-1 Headless Taint Binding)** | Daemon-spawned `headless_cli` runs carry one-shot `[hq-spawn:<token>]` tickets claimed in `SessionStart` before Tool 1; unbound daemon CLI sessions fail closed to `ProfileQuarantinedReader`. |

---

## 5. Phased Implementation & Verification Plan

| Phase | Scope | Verification & CUJs |
|---|---|---|
| **Phase 2A: Capsules, Probes & Headless Executor** | `hostpaths.AllBrainDirs()` (per-session root isolation), `store.RankCapsules = 36` + `<vault>/memory/watch_capsules/`, `timers` stateless default + taint lockdown (`C7`) + lock-free concurrent Stage-0 probes with CAS commit + backoff/auto-pause, `headless_cli` (`agy -p --sandbox --settings --json-schema`) with spawn-ticket binding (`C8`), `max_concurrent_headless = 2`, and pidfile/PGID reaper. | Unit tests + **`CUJ-66`** (stateless capsule tick + dispatcher-written `structured_output` + sticky taint + `C7` tainted `timers set` denial + auto-pause) + **`CUJ-67`** (`headless_cli` mock executor + `antigravity-cli/brain` obs/hook isolation). |
| **Phase 2B: Pocket Front Desk (`Telegram` Driver)** | `owner_mobile` tier + widened `C2` auto-taint + lock-safe 0-token horizon holds in `internal/channels/inbound.go`, channel-scoped loopback token, outbound redaction, `hq channel-driver telegram` (`fd 3` + `*url.Error` token scrubber), `hq channel setup telegram`, and `hq doctor` checks. | Unit tests (mock Telegram Bot API + token-leak scrubber test) + **`CUJ-68`** (`owner_mobile` inbound → Front Desk; group/edit/non-owner drop; forwarded/URL/caption → tainted worker; dual-ID `callback_query` `bca_`/`bcr_` 0-token execution). |
| **Phase 2C: Migration, Guide & 7-Day Telemetry Verification** | `hq timers convert-stateless`, operator guide (`docs/guides/pocket-front-desk.md`), and live 7-day uncached token verification (`85.6M -> <35M` target). *(Multi-node single-writer pull sync cleanly deferred to `v0.6`.)* | Full `./bin/hq ci pre-push` green + `hq upgrade` live verification. |

---

## 6. Decisions Locked & Open Questions for Your Sign-Off

1. **Packaging (Recommended & Locked in Rev 2):** `hq channel-driver telegram` inside `bin/hq` (single-binary `ADR-0002`), executed by `hq daemon` as an isolated child process with `fd 3` bot token + channel-scoped loopback token.
2. **Always-On Scope (Recommended & Locked in Rev 2):** Single always-on desktop workstation for `v0.5` (seamless `headless_cli` fallback when the IDE is closed), deferring multi-node pull sync to `v0.6` so we never hack file sync over flock'd stores.
3. **Need your call before Phase 2A coding starts:**
   - **Q1 (`mobile_approvable` default):** Which approval categories should be 1-tap approvable from Telegram `owner_mobile` by default — **only `messaging` + `workspace_*`** (leaving `release_publish` and `rsi_apply` IDE-only), or **opt-in per category** starting with zero auto-enabled?
   - **Q2 (Default schedule mode):** Confirm `hq timers set --kind=schedule` defaults to `mode: "stateless"` (requiring explicit `--session=<id>` + emitting a `ColdCacheThrash` lint warning if someone opts into stateful cron).

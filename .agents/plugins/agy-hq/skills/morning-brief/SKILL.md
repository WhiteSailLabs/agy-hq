---
name: morning-brief
description: >-
  Generate the daily Morning Brief across configured connectors, inbox rollups,
  pending approvals, active engineering worktrees, pipeline health, and watchlist
  alerts. Use when the user asks for a morning brief, daily digest, or status overview.
---

# Morning Brief (`/morning-brief`)

> **Model Routing:** Scheduled/background runs resolve via the **`routine` tier** (`--tier=routine` / `hq dispatch resolve --skill=morning-brief`, configured in `local/config.yaml` `routing.tiers`) for structured multi-source synthesis.

Produce a concise, vendor-neutral daily brief across pipeline health, active connectors, structured extensions, goals/SLAs, engineering worktrees, and watchlist updates without leaking untrusted raw bodies into `[HQ] Front Desk`.

## Steps

0. **Dispatch, Overlay & Schedule Guard:**
   - Run `hq dispatch resolve --skill=morning-brief --trigger=core/morning-brief --json`: if `enabled == false`, stop cleanly with zero chat output; if `overridden == true`, activate the resolved companion skill (`skill_path`) and stop following this file; if `has_overlay == true` with non-empty `overlay_rules`, apply those active personal rules for this run without reading extra files.
1. **Lease-Based Non-Destructive Collection:**
   - Run `hq brief collect --lease --json` to lease overnight `brief_rollup` items (20m TTL, zero loss on crash), load fresh Vault `active_priorities` (kept current after `/compact` since `SessionStart` does not re-run post-compaction), `pipelineHealth` (`brief.Packet.PipelineHealth` for `OBS-0`–`OBS-4`), `nightly_consolidation` health status, TTL-annotated pending proposals (`expires_soon` when `< 4h` remaining, plus unrestaged `expired` proposals recoverable via `hq approvals restage <id>`), due goals (3-state `confirmed/open/skipped` readiness & unparked wakeups)/overdue `WaitingOn` SLAs, active worktrees, stat-cached 24h token telemetry, and bounded connector/extension digests.
   - Run `hq ideas list` to surface top pending `ideas_feed` suggestions, `hq space list` to link active Living Spaces, and check `local/inbox/` for unprocessed file drops.
2. **Pipeline Health (`OBS-4` Top-of-Brief Surface):**
   - Inspect `pipelineHealth` (`brief.Packet.PipelineHealth`): when non-empty with `healthy == false` or `breaches` present, place a concise **`## Pipeline Health`** section at the **very top** of the Morning Brief surfacing each active breach (stopped/stalled daemon, unscheduled/stale/cursor-drift/auth-expired connectors, funnel/gate/worker/dispatch stalls, nightly consolidation stalls, or backlog overflow) with target, detail, and recovery cue (`hq watch status`, `hq doctor`, or Console `[Poll now]`).
   - When `pipelineHealth` is absent or `healthy == true` with zero breaches, **omit** the `Pipeline Health` section cleanly so healthy briefs carry zero extra noise.
3. **Two-Phase Quarantined Unread Delta Summarization (Optional):**
   - **Never call `hq watch read` inside the brief synthesizer session** (or on `[HQ] Front Desk`): `hq watch read` monotonically taints the calling session into `quarantined_reader` and blocks writing `local/notes/general/brief-YYYY-MM-DD.md` and running `hq brief commit` (enforced mechanically by `PreToolUse` whenever this session holds an active brief lease).
   - If `brief_reader_batches` is non-empty, spawn one **separate isolated child subagent** per batch via `invoke_subagent` (`Model="flash_lite"`, `Role="[quick] brief: Quarantined Digest Reader"`) passing that batch's `token`, `connector`, `account`, and `thread_ids`; each child runs `hq watch read --connector=<connector> --account=<account> --thread=<ids> --brief-reader-token=<token>` + `hq brief format-quarantined` and returns only that strict schema JSON digest back to the untainted synthesizer.
4. **Trusted Checklists, Engineering & Watchlists:**
   - Execute any `trust.json`-verified checklists returned in `trusted_checklists` (`local/brief.d/*.md`) and review active project/watchlist notes in `local/notes/`.
   - For active worktrees in `local/worktrees/`, optionally summarize open PR/CI status when relevant tooling is configured.
5. **Save Brief, Commit Lease & Present 1-Tap Approvals:**
   - Write the dated brief to `local/notes/general/brief-YYYY-MM-DD.md`, then immediately commit the leased outbox items via `hq brief commit --lease=<lease_token> --brief-file=local/notes/general/brief-YYYY-MM-DD.md`.
   - Output the executive summary directly in chat (leading with `Pipeline Health` whenever degraded) and, if any proposals are pending (highlighting `expires_soon` items first), render the full payload preview as a markdown blockquote and call `ask_question` for 1-tap approval or rejection.
   - **Silent Memory & Ledger Operations:** Never mention internal bookkeeping files (`MEMORY.md`, `facts.jsonl`, `tasks.json`) in the brief.

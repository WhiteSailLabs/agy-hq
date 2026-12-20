# RFC-0041: Holistic Proactive Chief-of-Staff — Capability-Bounded Read-Only Research, Unified Multi-Connector Batch Sensor & Pipeline Liveness Observability

- **Status:** Draft (Phase 1 — Awaiting Review)
- **Updates / Simplifies:** [RFC-0026](./0026-declarative-scoped-delegates.md), [RFC-0035](./0035-generic-telemetry-and-hot-path-optimization.md), [RFC-0038](./0038-live-radar-extensible-signals-and-work-ahead.md), [RFC-0039](./0039-needs-me-redesign.md)

---

## 1. Why Previous Iterations Kept Oscillating (And What We Delete First)

Live operation after RFC-0038/0039/0040 exposed four structural flaws that caused the proactive experience to swing repeatedly between noisy clutter and `Needs you: 0 · 41 later`:

1. **Arithmetic Vetoes Overriding Semantic Judgment:** `EvaluateDeterministicGate` ([score.go](../../internal/proactive/score.go)) rejected tainted `interrupt` cards whose header-derived `ScoreOpportunity` fell below a static threshold (`75`, later `50`). Because email headers carry no CI/review/corroborated-deadline metadata, `top_of_mind.json` extracted source-code filenames (`*.go`, `*.py`, `*.tmp`) rather than human project topics, and static VIP lists inevitably miss peers and ops tickets, genuinely urgent items were deterministically crushed to `LATER` while VIP meeting reschedules surfaced.
2. **Sender-Based Blindfolding (`ProfileQuarantinedReader`):** Treating every inbound channel message as a hostile payload that forbids reading *any* other context trapped `inbox-triage` into paraphrasing a 3-line email. It could never read a referenced design doc, check live issue/PR state, cross-check a family calendar, or inspect local notes—making real proactive recommendations structurally impossible at both Home and Work.
3. **Fragmented Single-Message Cold Spawns & Half-Wired 15-Minute Sensor:** The 15-minute `watch precheck` schedule was hardcoded to a single connector (`--connector=gmail`), leaving other enabled connectors (chat, code-review, issue trackers, GitHub) unpolled during the day. Worse, spawning one stateless `[Auto]` worker per inbound message split multi-email incidents (e.g., four messages about one lost-device ticket) into disconnected cards or dropped follow-ups into `thread_cooldown`.
4. **Silent Pipeline Stalls (Zero Liveness Observability):** `watcher.InspectStatus` ([watcher.go](../../internal/watcher/watcher.go)) only checked `LastStatus`, `PoisonedItems`, and `DegradedScopes`—it **never checked `now.Sub(LastPolledAt)`** or whether an enabled connector was even covered by an active schedule. As a result, a connector could go unpolled for 30+ days and still report `[OK]`, `sleep-consolidate` could fail repeatedly for weeks, and Stage C could drop 100% of interrupts with zero visible alert on `Needs Me`.

### Subtraction-First Mandate (Delete Before Building)

Before adding new capabilities, this RFC explicitly **removes or retires** brittle rule layers:

| Remove / Retire | Why |
|---|---|
| `EvaluateDeterministicGate` `passive_tainted_score < threshold` veto & `ScoreOpportunity` gating on `DECIDE` | Deterministic math cannot replace semantic triage; deterministic code should govern rate limits, dedup, hard blocks, and Ring-0 safety—not semantic priority. |
| Single-message 1:1 cold `inbox-triage` spawns | Replaced by one unified, windowed multi-connector batch turn that sees open cards and merges related events. |
| Filename-token extraction in `internal/radar/` (`top_of_mind.json`) | Strip code/temp filenames (`*.go`, `*.py`, `*.tmp`, `*.json`) in favor of semantic Workstream titles and active branch/PR/conversation topics. |
| Freeze RFC-0040 routing expansion | Do not add more card-routing complexity until upstream card quality is consistently high. |

---

## 2. Pillar 1 — Holistic Capability-Bounded Security (`ProfileBackgroundReadOnly`)

### 2.1 Core Principle: Isolate by *Action Capability & Secret Tier*, Not by *Who Sent the Email*

Breaking the Lethal Trifecta (`Untrusted Input × Private Context × Unapproved Mutation/Exfiltration`) by blindfolding Leg 2 ("never read any other context") works poorly in enterprise settings and completely breaks at Home—where nearly every actionable email (schools, clinics, airlines, contractors, banks, OSS collaborators) arrives from an external sender not on any pre-maintained allowlist.

Instead, `agy-hq` governs **all** autonomous background triage and research with **one generic, environment-neutral security contract** identical at Home and at Work—zero sender allowlists and zero org-domain coupling:

1. **Two Generic Data Tiers (Already Modeled in the Vault):**
   - **Normal Read-Only Context (Readable by Background Research):** The user's configured read-only services and local workspaces—calendar, email/chat history, docs/notes, `MEMORY.md`, goals, active tasks, local repositories, and issue/PR trackers.
   - **High-Sensitivity Private Vault (`local/private/` — Physically Unreadable by Background Agents):** OAuth tokens, cookies, credentials, tax returns, financial statements, and private secrets. Existing `PreToolUse` credential-vault guards ([pre_tool.go](../../internal/hooks/pre_tool.go)) already block `local/private/` across all sessions; `ProfileBackgroundReadOnly` extends this unconditionally to the entire `local/private/` subtree.

2. **One Universal Autonomous Profile (`ProfileBackgroundReadOnly` in `internal/authz`):**

| Axis | Policy |
|---|---|
| **Reads** | Adaptive multi-step read-only inspection across normal local context (`read_file`, `grep_search`, `find_by_name`, excluding `local/private/` and `.system_generated`) **plus** configured authenticated read-only connectors and pack-declared read-only CLI/MCP verbs (`read_only_cli_verbs` in `hq-extension.json`). |
| **Writes** | **Zero mutations** to user repos, notes, config, `MEMORY.md`, `explicit.md`, or external services. Only triage-ledger writes (`hq outbox add/update`, `hq watch ack`, `hq goals mark-replied`). |
| **Exec** | `ExecStrictReadOnly` — single canonical `hq` commands plus pack-declared read-only CLI verbs (verified by argv prefix, zero shell chaining/pipes/redirects, zero `@file` inclusion, zero `BypassSandbox`). **Strictly blocks** `curl`, `wget`, arbitrary `python`/`node`/shell, browsers, and any generic web fetch of attacker-supplied third-party URLs. |
| **Egress** | Output goes **only** to: (a) Console `Needs Me` cards rendered strictly for the user (escape-by-default DOM, `img-src data:` blocking pixel exfil, anti-spoof external link tooltips, zero auto-navigation); and (b) Ring-0 SHA-256 human-approved `hq offer stage` / `hq propose` drafts (`participant_lock` + `ScanOutboundContextualPII` + full literal body preview before human approval). |

3. **Pack Read-Only Tool Declaration (`hq-extension.json`):**
   Companion packs (e.g., an enterprise pack or home pack) optionally declare read-only CLI verb prefixes (`read_only_cli_verbs`, e.g., `["my-cli docs read", "my-cli issues get", "my-cli reviews diff"]`) whose binary is SHA-256-pinned in `private/trust.json` (`VerifyTrustedBinary`) and whose verb list is audited at `hq extension trust` time. Core `agy-hq` includes built-in read-only verbs (`git status/log/diff/show`, `gh pr/issue view/list`, `hq status/goals/tasks/workspace/memory/watch`).

4. **Strict Opt-In Fallback:** `ProfileQuarantinedReader` remains available for untrusted public code execution or explicit per-account `strict_quarantine: true` opt-in, rather than crippling every normal inbox message.

### 2.2 Honest Residual Risk Analysis

| Potential Attack | Why It Cannot Succeed / Worst-Case Blast Radius |
|---|---|
| Prompt injection tries to `curl` or fetch an attacker URL with leaked data | **Blocked at Ring-0:** `ExecStrictReadOnly` forbids `curl`/shell/browsers/generic URL fetchers; only authenticated reads against the user's own configured services are permitted. |
| Prompt injection tries to read tokens, cookies, or tax/bank records | **Blocked at Ring-0:** Entire `local/private/` tree is denied to `read_file`/`grep_search`/`find_by_name`/CLI. |
| Prompt injection tries to mutate a repo, comment on a PR/Doc, or send an email | **Blocked at Ring-0:** Zero write tools; all outbound mutations require SHA-256 human approval. |
| Prompt injection tries to smuggle a normal note into a staged reply draft | **Mitigated by human review + Ring-0:** Cannot auto-send; `participant_lock` prevents changing recipients; `ScanOutboundContextualPII` flags sensitive fields; full literal body is displayed in `SIGN` before the human clicks Approve. |
| Prompt injection tries to exfiltrate via Markdown image pixel in Console | **Blocked at Ring-0:** Console renders escaped Markdown without `<img>` tags and enforces `img-src data:`. |

---

## 3. Pillar 2 — Unified Multi-Connector 15-Minute Batch Sensor & Stateful Chief-of-Staff

Rather than building a parallel daytime sensor, this RFC fixes and generalizes the existing 15-minute `hq watch precheck` loop:

1. **Poll All Enabled Connectors by Default:**
   - Replace hardcoded `["hq", "watch", "precheck", "--connector=gmail", "--json"]` in default and existing `triggers.yaml` schedules with `["hq", "watch", "precheck", "--json"]` (polling every enabled connector that has configured accounts).
   - Standardize non-mail daytime sources (chat delta-cache, code-review queues, issue trackers, GitHub PRs/issues) as standard `hq-connector/v1` connectors (built-in for Home, companion pack for Work) so Home and Work share **one** 15-minute real-time sensor, **one** 429/cooldown state machine, and **one** health surface.
2. **0-Token `explicit.md` / `learned.md` Hard Filter Before LLM:**
   - Before enqueueing items into the batch, Ring-0 checks deterministic `Suppress:` rules in `learned.md` and explicit sender/group patterns derived from `explicit.md` `Avoid:` lines so known recurring noise (e.g., former-team access notifications, automated newsletters) costs **0 LLM tokens** and never pollutes `LATER`.
3. **Windowed Batch Dispatch & Event Merging (No More 1-Email Cold Threads):**
   - Each 15-minute tick with new deltas dispatches **one** unified `ProfileBackgroundReadOnly` triage-and-research turn (reusing a compact prompt prefix for high cache hit rate) containing:
     - All new deltas across all connectors from this window;
     - A compact index of currently open `Needs Me` cards (`id`, `title`, `connector/threadKey`, `status`, `updatedAt`);
     - 5–8 **semantic** active Workstreams (project/task titles + active branch/change summaries, zero raw code filenames);
     - Human-owned `explicit.md` (`Focus on:` / `Avoid:`).
   - **Natural Incident Merging:** When 4 messages arrive for the same ticket or thread across email/chat/issue-tracker, the single batch turn sees them alongside the existing open card and merges updates in place (`--update-existing`) instead of fragmenting into 4 cards or getting swallowed by `thread_cooldown`.
4. **Adaptive Read-Only Research, `ALREADY HANDLED?` & Recommendation-First Cards:**
   - For items that look genuinely actionable or ambiguous, the worker immediately uses its read-only tools in the same bounded turn (or spawns a focused `ProfileBackgroundReadOnly` helper for deep multi-doc/code reviews) to:
     1. Read the actual referenced doc, issue, PR/change diff, calendar window, or local notes;
     2. Check **`ALREADY HANDLED?`** (did the user already reply, approve, merge, or resolve the issue? If yes → auto-settle the card instead of nagging);
     3. Emit a **Recommendation-first** card:
        - **Collapsed card face (`DECIDE`):** Conclusion-first title + **1-line `Recommendation` (`PrepSummary`)** + verified clickable `Evidence` chips (`Open Doc ↗`, `Open Issue ↗`, `Open in Gmail ↗`);
        - **Expanded `.brief-panel`:** Concise **Background findings** + **Suggested next step**;
        - **Optional `SIGN` draft (`hq offer stage`):** Staged *only* when an outbound reply is explicitly requested and unambiguous—never unsolicited draft spam.

---

## 4. Pillar 3 — Semantic Surfacing Without Arithmetic Vetoes

- **Deterministic layer owns mechanics, not judgment:** Rate limits / 429 cooldowns, deduplication, idle/OOO sleep (`presence.go`), `explicit.md` / `learned.md` hard suppressions, daily spawn caps, and Ring-0 security enforcement.
- **Model owns priority:** Because the batch chief-of-staff worker has actually read the full message, the referenced artifact, active Workstreams, and `explicit.md`, its classification (`interrupt` → `DECIDE`, `brief_rollup` → `LATER`, `silent_ledger` → archive) is trusted directly without an arithmetic header-score veto.
- **Optional Verification Gate (Fail-Open for Verified Direct/Deadline Asks, Loud Failure Logging):** If `editorial_gate_enabled` is used for extra noise tightening, gate errors/timeouts are recorded in `internal/obs/metrics` (`proactive.funnel.gate_error`) and **never** silently downgrade items to `LATER` via an opaque `score < 50/75` rule.

---

## 5. Pillar 4 — End-to-End Pipeline Liveness & Stall Observability (`OBS-1`–`OBS-4`)

A proactive assistant that **silently stops watching a channel or silently drops 100% of items** is worse than no assistant at all, because the user assumes coverage is active. This RFC makes pipeline stalls **impossible to miss** via four 0-token observability invariants:

| ID | What It Monitors | Exact Breach Condition | Remediation / Visibility |
|---|---|---|---|
| **`OBS-1` Connector Freshness & Schedule Coverage** | Every enabled connector with `>= 1` configured account in `watcher.InspectStatus` ([watcher.go](../../internal/watcher/watcher.go)) | **(a) Unscheduled:** connector is enabled with accounts, yet no enabled schedule in `triggers.yaml` covers it (catches hardcoded `--connector=gmail` leaving `gchat` orphaned);<br>**(b) Stale:** during active hours (outside quiet hours, weekday schedule, idle/OOO sleep), `now - LastPolledAt > max(4 * interval, 2h)` (or `LastPolledAt == ""`). | Marks `Healthy = false` with explicit status **`UNSCHEDULED`** or **`STALE (33d)`** (never `[OK]`). Surfaces in `hq watch status`, `hq doctor`, and the Console `Needs Me` banner. |
| **`OBS-2` Funnel Conversion & Zero-Flow Anomaly** | End-to-end daily counters in `internal/obs/metrics`: `proactive.funnel.{polled, precheck_filtered, enqueued, triaged, surfaced_decide, rolled_up_later, dropped_gate, settled_handled, gate_error}` | **(a) Zero-Flow Stall:** `>= 1` enabled scheduled connector had `0` successful polls across an active `>= 4h` window;<br>**(b) 100% Gate-Kill Anomaly:** `triaged_interrupts >= 3` over rolling 24h while `surfaced_decide == 0` (catches misconfigured gates/thresholds immediately). | Emits `WARN` in `hq doctor` + `Ops` funnel summary table + triggers the `Needs Me` health banner. |
| **`OBS-3` Memory & Consolidation Liveness** | `sleep-consolidate` consecutive error count + `MEMORY.md` / `learned.md` mtime | Schedule enabled with `>= 3` consecutive errors, OR `MEMORY.md` stale `> 3` active days while journal turns occurred. | Emits `WARN` in `hq doctor` + `Needs Me` health banner with exact last error snippet. |
| **`OBS-4` Proactive Self-Healing Banner (Zero Silent Failures)** | Live union of `OBS-1`, `OBS-2`, `OBS-3` | Any active breach above. | Renders a compact, **uncounted** (does not inflate `Needs you: N`) **Pipeline Health Banner** at the top of `Needs Me` (e.g., `⚠ Pipeline degraded: chat:work unscheduled (last polled 33d ago) · [Poll now] [View Ops]`), includes a 1-line `Pipeline Health` note in `morning-brief`, and **auto-clears** the moment the underlying check returns healthy. |

---

## 6. Phased Implementation Plan & Falsification Gates

| Phase | Scope | Key Files | Live-Data Falsification Gate |
|---|---|---|---|
| **Phase 2A — Subtraction & Pipeline Liveness (`OBS-1`–`OBS-4`)** | 1. Delete arithmetic `< threshold` veto from `EvaluateDeterministicGate` / `ScoreOpportunity` gating on `DECIDE`;<br>2. Fix `internal/radar/` to strip code/temp filenames from `top_of_mind.json`;<br>3. Implement `OBS-1`–`OBS-4` (`InspectStatus` staleness & schedule coverage, funnel counters, `Needs Me` auto-clearing Pipeline Health Banner + `Poll now` action);<br>4. Fix `triggers.yaml` default to poll all enabled connectors (drop `--connector=gmail`). | `internal/proactive/score.go`, `internal/radar/`, `internal/watcher/watcher.go`, `internal/doctor/doctor.go`, `internal/obs/`, `internal/webui/` | Replay 48h live events: urgent items surface in `DECIDE` with `0` arithmetic drops; simulating an unscheduled or `>2h`-stale connector immediately turns `Healthy=false` and renders the `Needs Me` banner, then auto-clears on recovery. |
| **Phase 2B — `ProfileBackgroundReadOnly` Capability Lattice** | 1. Add `ProfileBackgroundReadOnly` to `internal/authz/` (`ExecStrictReadOnly`, full `local/private/` block, zero writes, zero arbitrary shell/network/browser/third-party URL fetch);<br>2. Support `read_only_cli_verbs` in `hq-extension.json` with `trust.json` SHA-256 pinning;<br>3. Update `PreToolUse` (`internal/hooks/pre_tool.go`) + security probe matrix (`H2-B`). | `internal/authz/`, `internal/extension/pack.go`, `internal/hooks/pre_tool.go`, `internal/ci/` | Automated security tests prove `ProfileBackgroundReadOnly` can read normal notes/repos and pinned read-only verbs while mechanically blocking `local/private/`, `write_file`/`edit_file`, `curl`/arbitrary bash, `hq approve`, and unpinned CLIs. |
| **Phase 2C — Unified Windowed Batch Triage & Recommendation-First Cards** | 1. Coalesce 15-minute watch deltas across connectors into one batched `ProfileBackgroundReadOnly` turn with open-card index + semantic Workstreams + `explicit.md`;<br>2. Add 0-token `explicit.md` `Avoid:` precheck filter;<br>3. Surface 1-line `Recommendation` (`PrepSummary`) on collapsed `DECIDE` cards + `ALREADY HANDLED?` auto-settlement + manual `Deep Research` button (`POST /api/prepared/research`). | `internal/watcher/`, `internal/kernel/events_dispatch.go`, `internal/needsme/`, `internal/webui/`, `.agents/plugins/agy-hq/skills/inbox-triage/` | Real multi-email incident (4 messages on 1 ticket) merges into **1** live card; doc/PR/issue review requests produce concrete recommendations grounded in the actual artifact rather than email summaries; already-handled items auto-settle. |
| **Phase 2D — Multi-Connector Rollout & Memory Loop Closure** | 1. Fix chat delta polling and wire companion-pack code-review & issue-tracker connectors (and Home GitHub + Gmail + Calendar) into the same 15-minute `watch precheck`;<br>2. Repair `sleep-consolidate` so `MEMORY.md` and `learned.md` refresh nightly and feed back into `OBS-3`. | `internal/watcher/`, `internal/connector/`, companion extension pack, `templates/` | All enabled Home/Work connectors show fresh `<15m` polls during active hours with `0` `OBS-1` warnings; `sleep-consolidate` completes cleanly and updates `MEMORY.md` + `learned.md`. |

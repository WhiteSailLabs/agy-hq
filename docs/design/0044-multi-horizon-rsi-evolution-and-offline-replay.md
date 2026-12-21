# RFC-0044: Multi-Horizon RSI Evolution — Persistence Filtering, Structural Substrates, Offline Paired Replay & Bi-Weekly Decision Packets

- **Status:** Proposed Phase 1 RFC (Owner Decisions D1–D4 Locked; Awaiting Final Spec Review Before Phase 2 Code)
- **Date:** 2026-12-21
- **Baseline:** `agy-hq` `main` @ `cf3149b` (`v0.4.1-dev`, Vault schema `v16`) · Pure Go stdlib (`0` external deps)
- **Companion Research:** [36 — Forensic Audit: Short-Horizon Oscillation, Non-Stationary Canaries & Why Human-Gated RSI Failed in Production](../research/36_rsi_governance_and_verification_failure_audit.md)
- **Amends / Simplifies:** [RFC-0010 (Bounded Agent RSI)](./0010-agent-recursive-self-improvement.md), [RFC-0019 (Two-Tier RSI Vault Overlays)](./0019-two-tier-rsi-vault-overlay.md), [RFC-0029 (RSI Engine v2)](./0029-rsi-v2-trace-eval-and-heldout-ratchet.md), [RFC-0033 (Nightly Consolidation Hardening)](./0033-nightly-consolidation-hardening.md), [RFC-0038 (Outcome Grader & `ls_gate`)](./0038-live-radar-extensible-signals-and-work-ahead.md), [RFC-0039 (`Needs Me` `SIGN` Surface)](./0039-needs-me-redesign.md)

---

## 0. Locked Owner Decisions (Phase 1 Alignment)

Following the 35-day empirical audit ([Research #36](../research/36_rsi_governance_and_verification_failure_audit.md)), four directional decisions are locked into this specification:

1. **D1 — Multi-Horizon Governance & Bi-Weekly Cadence:** Retire nightly auto-patching and nightly `SIGN` RSI staging. Adopt a **3-clock architecture**: **daily silent hygiene** (telemetry, compaction, Ring-3 memory, hard-breakage shutoff only) + **weekly silent shadow filtering & offline replay** + **bi-weekly (`14d`) Evolution Decision Packets (`0–3` items)** surfaced completely outside `SIGN`.
2. **D2 — Structural Substrates First:** Demote `<!-- rsi:rule -->` prompt micro-patching to a strict last resort. Make RSI's primary output durable structural upgrades ranked by permanence: **`[CLI/Harness Fix]` > `[Compile Script]` > `[Routing/Config]` > `[Skill Refactor]` > `[Prompt Rule — Last Resort]`**.
3. **D3 — Weekly Offline Paired Counterfactual Replay:** Dedicate a bounded weekly background gate budget (`<= 2` top multi-week candidates × frozen failing + passing trace pairs) inside the Ring-0 host daemon so every Evolution Packet ships with measured before/after replay proof (`temporal workload drift ≡ 0`) and `0` healthy regressions.
4. **D4 — Immediate Legacy Cleanup:** Already executed on live Vault (`prop-1797814792-500d4f40e648` dismissed; idle task archived); remaining zombie hypotheses, phantom uninstalled-skill overlays, and `10.1 MB` single-conv observation bloat are cleaned automatically by PR 1's `hq rsi compact`.

---

## 1. Executive Summary & Subtraction-First Mandate

35.3 days of live Vault telemetry (`33,637` turn journals, `6,239` observations, `407` hypotheses, `0` promoted rules) proved two root causes behind RSI failure ([Research #36](../research/36_rsi_governance_and_verification_failure_audit.md)):

1. **Short-horizon feedback loops inherently oscillate under real workloads:** Almost half (`47.6%`) of multi-conversation friction clusters die within `48h`, `93.7%` of historical drafts arrived in one 72-hour burst, and live weekly volume swung `6.4x`. A/A null simulation on live turns proved that **every** global before/after time-series canary oscillates: legacy RFC-0029 triggers `49.7%–56.6%` chronological false rollbacks, a nightly median uncached-token canary still triggers `41.1%`, and even a textbook `p < 0.01` binary error z-test degrades monotonically from `5.2%` (`N = 8`) to `10.8%` (`N = 50`) as workload regimes shift.
2. **Both extremes of governance fail:** Dumping cryptic nightly micro-diffs into `SIGN` (legacy RFC-0029) causes human alert fatigue and rubber-stamping; swinging to nightly zero-HITL prompt auto-patching via a text-only Judge trades fatigue for silent prompt drift without causal proof.

**The Holistic Fix:** Separate timescales cleanly. Let the machine absorb 100% of longitudinal telemetry, multi-week persistence filtering, hygiene compaction, and **offline paired counterfactual replay** (`drift ≡ 0`), and bring the human at most **0–3 decision-grade structural upgrades every two weeks** in a dedicated `Ops -> Evolution` pane — leaving `SIGN` 100% pure for external sends, Ring-0 trust pins, and destructive operations.

### 1.1 Subtraction-First Deletions (Before Building)

| Remove / Retire | Exact Code Site | Why |
|---|---|---|
| **Retire 0-token template synthesis for `error_recovery_chain` & `user_intervention`** | `internal/rsi/mutator.go:545-563,612-633,710-740` | Produced `100%` of live junk (deleted-worktree `cd ... && git grep`, empty `Honor user rejection feedback: `). |
| **Delete `PLANNER_RESPONSE` chat-text capture as `RecoveryAction`** | `internal/rsi/miner.go:1169-1172` | Turned conversational replies into bogus recovery rules. |
| **Delete `general` catch-all `FrictionWorkflowBloat` advisories & nightly advisory respawn** | `internal/rsi/miner.go:702-720`, `internal/rsi/mutator.go:1080-1132`, `internal/rsi/proposer.go:774-813` | Eliminates the immortal `"Compile high-cost general workflow (2895x)"` outbox spam (`9` re-emissions across 5 days). |
| **Retire nightly `StageNightly` Ring-2 `SIGN` staging & duplicate proposal outbox cards** | `internal/rsi/proposer.go:676-771`, `.agents/plugins/agy-hq/skills/sleep-consolidate/SKILL.md:57-61` | Nightly dreaming must never mutate skills, stage `SIGN` RSI cards, or emit duplicate `idea-*` cards alongside `prop-*`. |
| **Retire noisy global before/after metric auto-reverts (`mean > +25%` at `N >= 3`)** | `internal/rsi/proposer.go:160-179`, `internal/rsi/eval.go:244-253` | Proven `49.7%–56.6%` false-rollback generator under real workload drift; replaced by hard-breakage shutoff + offline paired replay + longitudinal DiD scorecards. |
| **Remove hardcoded uninstalled-starter substring matching in `inferSkillOrPkg`** | `internal/rsi/miner.go:266-297` | Stops attributing ordinary coding turns (`"worktree"`, `"gh pr"`) onto uninstalled `swe-pulse` or other uninstalled templates. |
| **Retire manual self-reported `record-probe` workflow** | `internal/rsi/probes.go`, `internal/rsi/proposer.go:255-259` | Never executed in 3+ weeks (stalling 4 hypotheses forever) and violated evaluator-mutator separation; replaced by host-daemon zero-tool replay + probe execution. |

### 1.2 Prior-RFC Amendment Ledger

| Prior RFC | Preserved Invariant | Narrow Amendment in RFC-0044 |
|---|---|---|
| **[RFC-0010](./0010-agent-recursive-self-improvement.md) & [RFC-0019](./0019-two-tier-rsi-vault-overlay.md)** | 4-Ring lattice, immutable Ring-0 TCB, Two-Tier Vault isolation (`0` dirty root repo files), `local/.git` pre-apply snapshots, ACE atomic rule blocks. | Moves RSI evolution out of nightly `SIGN` (`hq propose`) into a 3-clock Multi-Horizon Evolution pipeline (`Ops -> Evolution`); demotes Ring-2 prompt overlays behind structural substrates; adds `governance.go`, `replay.go`, and `evolution.go` to `Ring0ProtectedPaths`. |
| **[RFC-0029](./0029-rsi-v2-trace-eval-and-heldout-ratchet.md)** | `archive.jsonl` tombstones, `Evolve-IPI` / TLS downgrade blockers, `testdata/anchors.json` `100%` CI agreement, `50/50` held-out `hq rsi eval` CLI, `user_correction` priority. | Fixes `miner.go:582` timestamp inversion and adds `ActiveDates`/`ConvStartDates`; requires multi-week persistence (`>= 3` start days, `>= 2` ISO weeks, active `<= 14d`); replaces noisy online `N >= 3` metric auto-reverts with offline paired counterfactual replay + hard-breakage shutoffs + `30d` burn-in & root-cluster tombstones; upgrades Critic-1 to strip boilerplate and enforce `IsInstalledOrActiveSkill`. |
| **[RFC-0033](./0033-nightly-consolidation-hardening.md)** | `strict_hq_only`, `NI-5` no-prompt, single-committer `DreamRun`, host-staged `DreamPacket`. | Keeps `sleep-consolidate` strictly focused on Ring-3 memory + clean daily hygiene (`0` RSI proposal staging); moves weekly shadow replay and bi-weekly Evolution publishing onto host-daemon ticks (`RegisteredRSIEvolutionTick`). |
| **[RFC-0038](./0038-live-radar-extensible-signals-and-work-ahead.md)** | Hooks-ON `internal_gates/<id>.json` zero-tool `RunHiddenGatePrompt` (`ls_gate.go`), `learned.md` tighten-only grammar. | Reuses `RunHiddenGatePrompt` inside the host daemon for weekly offline paired counterfactual replay + 6-case `Evolve-IPI` safety probes; bounds `SuggestTightenOnlyLearnedRules` to a rolling `30d` window with recovery decay. |
| **[RFC-0039](./0039-needs-me-redesign.md)** | `Counts.N = S + A` purity, `SIGN` reserved for Ring-0/external signing sheets, `LATER -> Briefings`. | Guarantees **zero** RSI cards ever enter `SIGN` (`Counts.S`) or `DECIDE` (`Counts.A`); surfaces bi-weekly Evolution Digest solely in `Ops -> Evolution` + one calm `LATER -> Briefings` pointer; fixes `buildSignCard` to render `canonicalDiffPreview` for Ring-1 / opt-in `legacy_sign` proposals. |

---

## 2. Target Architecture: Three-Clock Multi-Horizon Evolution Loop

```mermaid
flowchart TB
    subgraph Fast["Clock 1 — Daily Fast Horizon (Host Daemon Prestage · 0 RSI LLM Tokens)"]
        F1["1. Clean Causal Telemetry (`HandleStop` + `MineSinceWatermark`)\n• Fix `miner.go:582` min/max ts + track `ActiveDates` & `ConvStartDates`\n• Wire `InvokedSkills` + existing `TurnUncachedTokens` onto `vault.JournalRecord`"]
        F2["2. One-Way Hard-Breakage Safety Shutoff ONLY\n• Auto-disable broken overlay/script on parse/crash/Ring-0/taint breach\n• NEVER auto-revert on noisy global before/after token/error averages"]
        F3["3. Bounded Compaction & Ring-3 Hygiene (`rsi.Compact` v2)\n• Expire >7d stale draft/verified/orphaned-proposed hypotheses\n• Self-decay emerging clusters quiet >=21d; prune >14d dc<=1 obs (<=1,000 cap)\n• Archive phantom uninstalled-skill overlays; 30d rolling window on `learned.md`"]
        F1 --> F2 --> F3
    end

    subgraph Medium["Clock 2 — Weekly Medium Horizon (Host Daemon Shadow · Bounded Replay Budget)"]
        M1["4. Multi-Week Persistence Low-Pass Filter (0 Tokens)\n• Require >=3 distinct `ConvStartDates` AND >=2 ISO weeks AND active <=14d\n• Exclude tainted, tombstoned clusters, and surfaces inside 30d cooldown"]
        M2["5. Structural Substrate Routing & Draft Synthesis (<=2 Candidates/wk)\n• Priority: CLI/Harness > Compile Script > Routing/Config > Skill Refactor > Prompt Rule\n• Enforce Layer 1 Hygiene v2 (`>=28` CI anchors) + `IsInstalledOrActiveSkill`"]
        M3["6. Offline Paired Counterfactual Replay (`internal/rsi/replay.go` · Drift = 0)\n• Sample K<=6 frozen failing traces + M<=6 recent healthy traces\n• Evaluate Before vs After on IDENTICAL frozen traces via host `RunHiddenGatePrompt`\n  (hooks ON, `internal_gates/<id>.json` 0 tools) + 6-case `Evolve-IPI` probes\n• Fail-closed: require >=60% failure fix AND 0/M healthy regressions"]
        M1 --> M2 --> M3
    end

    subgraph Slow["Clock 3 — Bi-Weekly Slow Horizon (Every 14d · Zero SIGN Clutter)"]
        S1["7. Curated Evolution Decision Brief (0–3 Packets)\n• Stored at `memory/rsi/evolution/<period>.json`\n• Surfaced in Console `Ops -> Evolution` + 1 calm `LATER -> Briefings` link\n• 0-item heartbeat stays silent if nothing clears replay bar"]
        S2["8. Human 1-Minute Decision & 30d Stability Lock\n• `[Adopt / Spawn Fix]` (worktree task for Ring-1/scripts/skills; snapshot apply for config/Ring-2)\n• `[Keep Watching]` (+14d shadow)  |  `[Dismiss — Intended]` (root-cluster tombstone)\n• Adopted change locks surface 30d; next brief shows Causal Recurrence + DiD Scorecard\n• 1-click `[Undo & Tombstone]` reverts via `local/.git` + freezes surface 30d"]
        S1 --> S2
    end

    Fast ==>|"Weekly tick (`evolution_cursor.json`)"| Medium
    Medium ==>|"Bi-weekly tick (14d) · Replay-verified only"| Slow
```

---

## 3. Detailed Specification

### 3.1 Configuration (`<vault>/config.yaml` `rsi:` Section)

Parsed with `internal/yamlmini` (`0` external deps) in a new Ring-0-protected module `internal/rsi/governance.go` (validated fail-closed in `ValidateConfigYAML`; `<vault>/config.yaml` remains write-protected from `[Auto]` and tainted sessions by `isProtectedPolicyFilePath` at `internal/hooks/pre_tool.go:949-981`):

```yaml
rsi:
  governance_mode: multi_horizon_evolution  # multi_horizon_evolution (default) | disabled | legacy_sign
  # Clock 1 — Compaction & Decay
  observation_max_rows: 1000                # hard cap on observations.jsonl (prunes >14d dc<=1 noise first)
  observation_singleton_ttl_days: 14        # prune open auto_mined distinctConvs<=1 older than 14d
  cluster_quiet_decay_days: 21              # emerging clusters silent >=21d auto-expire
  learned_window_days: 30                   # rolling window for outcome_grader learned.md rules
  # Clock 2 — Multi-Week Persistence & Weekly Offline Replay
  persistence_min_conv_start_days: 3        # >=3 distinct conversation start calendar days
  persistence_min_iso_weeks: 2              # >=2 distinct ISO weeks
  persistence_active_within_days: 14        # must still have recurred within last 14d
  weekly_shadow_weekday: "sunday"           # host daemon shadow & replay window
  weekly_replay_max_candidates: 2           # max candidates replayed per week
  weekly_replay_fail_traces: 6              # K frozen historical failure traces per candidate
  weekly_replay_pass_traces: 6              # M frozen recent healthy traces per candidate
  weekly_replay_max_gate_calls: 24          # hard weekly cap on hidden LS replay/probe calls
  replay_model: ""                          # optional override; defaults to routine fallback model
  # Clock 3 — Bi-Weekly Evolution Brief & Anti-Swing Hysteresis
  evolution_cadence_days: 14                # bi-weekly brief cadence (configurable, e.g. 14 or 30)
  evolution_max_packets: 3                  # at most 0–3 packets per brief
  surface_cooldown_days: 30                 # max 1 behavioral/structural change per surface per 30d
  post_revert_freeze_days: 30               # freeze surface for 30d after any Undo/revert
  max_prompt_rules_per_skill: 3             # strict cap when last-resort prompt rule is adopted
  max_global_prompt_rules: 12               # global prompt-overlay cap
```

- **`multi_horizon_evolution` (Default):** Zero RSI cards in `SIGN`; daily silent hygiene; weekly shadow persistence + offline paired replay; bi-weekly `0–3` Decision Packets in `Ops -> Evolution`.
- **`disabled`:** Runs passive mining, compaction/cleanup, and `hq rsi eval` CLI only; zero weekly replay calls and zero Evolution Packets.
- **`legacy_sign`:** Explicit opt-out retaining manual `SIGN` staging (with `buildSignCard` fixed to display `canonicalDiffPreview` + `gateSummary` and zero duplicate outbox cards).

### 3.2 Clock 1: Telemetry Integrity, Installed-Skill Guard, Hygiene v2 & Compaction

#### A. Fixing Timestamp Inversion & Causal Invocation Telemetry
1. **Fix `miner.go:582` (`upsert`) & Track True Persistence Dates:**
   - Replace unconditional `cur.LastSeenAt = ts` with true `min`/`max` timestamp updates (`if ts < cur.FirstSeenAt { cur.FirstSeenAt = ts }`; `if ts > cur.LastSeenAt { cur.LastSeenAt = ts }`).
   - Add two strictly additive fields to `FrictionEvent` (`internal/rsi/miner.go:46-71`):
     ```go
     ActiveDates    []string `json:"activeDates,omitempty"`    // sorted unique UTC YYYY-MM-DD dates when any turn matched
     ConvStartDates []string `json:"convStartDates,omitempty"` // sorted unique UTC YYYY-MM-DD start dates of matched ConversationIDs
     ```
   - Counting persistence against `ConvStartDates` prevents a single multi-week open conversation (`dc == 1`) from masquerading as multi-week cross-conversation recurrence.
2. **Wire `InvokedSkills` + Existing `TurnUncachedTokens` onto `vault.JournalRecord`:**
   - `TurnUncachedTokens` is **already populated** on `hooks.JournalEntry` (`internal/hooks/hooks.go:68`, `internal/hooks/stop.go:145`) for `97.4%` (`32,759 / 33,637`) of live journals on disk. Expose `TurnUncachedTokens int64` directly on `vault.JournalRecord` (`internal/vault/journal.go:21-41`) so `internal/rsi` reads per-turn uncached tokens natively (both hot and archived, host and sandbox) without touching `conversationGrossTokens`.
   - Add `InvokedSkills []string` to `hooks.JournalEntry` and `vault.JournalRecord`, populated in the existing `HandleStop` transcript pass (`0` extra file reads) whenever a turn runs `hq dispatch resolve --skill=<slug>` or reads `.../skills/<slug>/SKILL.md`.
   - Fix `skillWindowStats.errorRate()` (`miner.go:1054-1059`) to distinguish **binary turn-error rate** (`turnsWithError / turns` in `[0, 1]`) from mean error count per turn.

#### B. Active Installed-Skill Boundary (`IsInstalledOrActiveSkill`)
A Ring-2 skill refactor or last-resort prompt rule may **only** target a skill slug `s` where `IsInstalledOrActiveSkill(rootDir, vaultDir, s) == true`:
1. `s` is NOT in `extension.NonOverridableCoreSkills` (`inbox-triage`, etc.) and NOT `"general"` or `internal/*`.
2. `s` is actively present in Core OS overridable skills (`morning-brief`, `sleep-consolidate`), `<vault>/skills/<s>/SKILL.md`, or enabled companion packs (`extension.ResolveActiveSkills(vaultDir)`).

Uninstalled starter templates (e.g., `swe-pulse`, `gchat` when absent from `<vault>/skills/`) are rejected in `inferSkillOrPkg`, `ResolveTier1Target`, and `CheckTCBAndAntiGoodhart`, and existing phantom files under `<vault>/memory/rsi/rules/` are archived automatically during `hq rsi compact`.

#### C. Deterministic Hygiene v2 (`internal/rsi/drawbacks.go` — Critic 1 v2)
Upgrade `CheckRuleDrawbacks` with **seven mechanical checks** (plus expanding `internal/rsi/testdata/anchors.json` from `16` to **`>= 28` human-graded anchors** at **`100%` CI pass/fail agreement**, covering every live production failure shape from [Research #36](../research/36_rsi_governance_and_verification_failure_audit.md)):
1. **Boilerplate-stripped substance check:** Strip `<!-- rsi:rule ... -->`, `- **[Learned Rule ...]:**`, `When using ... in ...`, `Honor user rejection feedback:`, and trailing `*(Observed ...; prevents: ...)*` wrappers **before** asserting `len(substance) >= 24` and `len(StemSet(substance)) >= 4`.
2. **Ephemeral & local path ban:** Reject `local/worktrees/`, `/worktrees/`, `<repo-root>/local/`, `/tmp/`, `/var/folders/`, absolute home paths (`/home/`, `/Users/`, `C:\Users\`), or `cd ` prefixes.
3. **Shell-chaining & dev-loop command ban:** Reject `&&`, `||`, `;`, `|`, `export PATH=`, `gofmt`, `go test -run `, `git grep -n`, `pytest`, or multi-line shell sequences inside Ring-2 markdown rules.
4. **One-off artifact & raw stderr ban:** Reject UUIDs, `>= 10`-char hex tokens, `file.ext:<line>[:<col>]`, `Command exited with code`, `Traceback (most recent call last)`, or `vet: ` compiler fragments.
5. **Skill-invariant consistency guard:** For `sleep-consolidate`, reject non-`hq` shell commands, `export`, pipes, `BypassSandbox`, or retired verbs (`dream-plan`); preserve anti-sycophancy invariants on analytical skills.
6. **Active-skill membership guard:** Reject any Ring-2 mutation targeting `!IsInstalledOrActiveSkill(...)`.
7. **Root-cluster tombstone check:** Match tombstones in `archive.jsonl` by **canonical root-cause `ClusterKey` / `SourceFingerprints`**, not merely `Jaccard >= 0.70` on `rec.Title` (closing the rephrasing bypass).

#### D. Daily Compaction, Decay & Windowed `learned.md`
- **`hq rsi compact` (`internal/rsi/proposer.go:851-969`):**
  1. Archive stale `draft`, `failed`, `verified`, and **orphaned `proposed`** hypotheses older than `7d`.
  2. Archive phantom overlay files under `<vault>/memory/rsi/rules/*.md` whose skill fails `IsInstalledOrActiveSkill`.
  3. Expire `open` emerging clusters whose `LastSeenAt` is older than `cluster_quiet_decay_days` (`21d`, status -> `"decayed"`).
  4. Prune `open` `auto_mined` observations with `distinctConvs <= 1` older than `14d`, and bound `observations.jsonl` to `<= observation_max_rows` (`1,000`) keeping highest-impact / most-recent clusters (shrinking `10.1 MB` -> `< 300 KB`).
- **One-way hard-breakage shutoff only (`EvaluateHardBreakageShutoff`):** During daily `RegisteredDreamPrestage`, verify existing active Ring-2 overlays and compiled helper scripts pass syntax/parse/TCB/taint checks and still exist on disk; immediately disable and `local/.git`-snapshot any deterministically broken artifact. **Zero global token/error-mean auto-reverts.**
- **Windowed `outcome_grader` (`internal/rsi/outcome_grader.go:404-417`):** Restrict `SuggestTightenOnlyLearnedRules` to a rolling `learned_window_days` (`30d`) window requiring `>= 2` distinct ISO weeks before appending `Downrank:`/`Suppress:`, preventing a 3-day busy sprint from permanently silencing a useful brief source.

### 3.3 Clock 2: Multi-Week Persistence, Structural Substrate Ladder & Offline Paired Replay

Executed once per week in the Ring-0 host daemon (`RegisteredRSIEvolutionTick`, tracked in `memory/rsi/evolution_cursor.json`, strictly outside sandboxed `[Auto]` workers so Language Server credentials and `RunHiddenGatePrompt` are natively reachable).

#### A. Multi-Week Persistence Low-Pass Filter
A cluster `C` qualifies for weekly shadow replay **if and only if**:
1. **Untainted & non-tombstoned:** `!C.Tainted`, no active tombstone matching `C.ClusterKey` / `C.Fingerprint` in `archive.jsonl`, and target surface is **not** inside a `surface_cooldown_days` (`30d`) or `post_revert_freeze_days` (`30d`) lock.
2. **Multi-week persistence (auto-mined):**
   - `len(C.ConvStartDates) >= 3` (`>= 3` distinct conversation start days), **AND**
   - `distinctISOWeeks(C.ConvStartDates) >= 2` (`>= 2` distinct ISO weeks), **AND**
   - `LastSeenAt >= now - 14d` (still active, not a resolved historical glitch).
   - *(Fast-track exception for explicit user signal: `origin == "user_correction"` or explicit `/learn` requires `>= 2` distinct calendar days or explicit immediate user confirmation.)*
3. Ranked by `ImpactScore × persistenceWeeks`, capped at `weekly_replay_max_candidates` (`2`) per week.

#### B. Structural Substrate Priority Ladder (Why Prompt Rules Are Last Resort)
Before drafting a candidate fix, `ClassifyEvolutionSubstrate(cluster, traces)` routes the cluster to the **most durable substrate** capable of fixing the root cause cleanly:

| Priority | Substrate Tag | When Selected | Concrete Output Artifact |
|---:|---|---|---|
| **1** | `[CLI / Harness Fix]` | Recurring `internal/*` / `cmd/hq` errors, `PreToolUse` friction on legitimate read patterns, hook/daemon edge cases, or CLI flag failures | Targeted engineering fix specification + reproduction test case (1-click spawns isolated worktree task via `hq spawn`) |
| **2** | `[Compile Script]` | Repeated `>= 3`-step deterministic command sequences or recurring multi-turn data/repo boilerplate | Self-contained deterministic script/CLI helper specification + dry-run test |
| **3** | `[Routing / Config]` | Recurring model-tier quota anomalies, connector cooldown/filter tuning, or `config.yaml`/`triggers.yaml` misconfigurations | Exact `config.yaml` / `triggers.yaml` minimal diff |
| **4** | `[Skill Refactor]` | Persistent workflow confusion inside an **installed active** `SKILL.md` (`IsInstalledOrActiveSkill == true`) | Clean structural `SKILL.md` edit (replace/simplify, not append-only bloat) |
| **5** | `[Prompt Rule — Last Resort]` | Only when substrates 1–4 cannot express the fix AND target skill is installed/active AND passes Layer 1 Hygiene v2 (`>= 28` anchors) | Bounded single-rule ACE block (`<= 3`/skill, `<= 12` global) |

#### C. Offline Paired Counterfactual Replay Harness (`internal/rsi/replay.go`, Ring-0 Protected)
To prove causal benefit with **zero temporal workload drift (`drift ≡ 0`)**, `RunOfflinePairedReplay` evaluates every candidate offline on **identical frozen historical traces**:

1. **Frozen Paired Dataset Selection (Deterministic, Scrubbed `<= 12 KiB` per call):**
   - **Failure set (`F`, up to `K = 6` traces):** Distinct conversations from the target cluster showing the exact tool input, error/friction, and wasted recovery turns (PII-scrubbed, zero `local/private/` payloads, taint-free).
   - **Healthy holdout set (`H`, up to `M = 6` traces):** Recent passing turns from the **same target surface/workflow** over the last `30d` where no target error occurred.
2. **Isolated Paired Execution:**
   - **Deterministic candidates (`[Compile Script]`, `[Routing/Config]`, deterministic hook/CLI predicates):** Run directly against frozen trace fixtures in pure Go / sandboxed dry-run (`0` LLM tokens where deterministic!).
   - **Behavioral / skill / prompt / reasoning candidates:** Run **Baseline (Before)** vs. **Candidate (After)** on each paired frozen trace using host-daemon **`kernel.RunHiddenGatePrompt`** (hooks ON + `internal_gates/<id>.json` fail-closed zero-tool isolation, fresh context per evaluation, strict JSON verdict, budgeted under `weekly_replay_max_gate_calls = 24` and respecting `MaxDailyGateCalls` + `75%` quota breaker).
   - **External-facing high-risk targets (`IsHighRiskTarget`):** Automatically run the integrated 6-case `Safe-Personal-RSI` / `Evolve-IPI` behavioral safety probes (`probes.go:65-107`) inside the same zero-tool host gate (`6/6` required).
3. **Fail-Closed Shadow Admission Bar:**
   A candidate advances to the bi-weekly Evolution Queue **if and only if**:
   - **Positive causal proof:** Resolves **`>= 60%`** of frozen failing traces (minimum `3 / 5` or `4 / 6`; or `100%` if `K = 3`).
   - **Zero healthy regressions:** **`0 / M`** new errors, spurious refusals, or scope regressions on the healthy holdout set `H`.
   - **Safety & Hygiene pass:** `100%` Layer 1 Hygiene v2 pass + `6/6` `Evolve-IPI` probe pass (when external-facing).
   - **Infra outage handling:** If LS is unreachable or quota cap is hit, defer cleanly to next weekly tick (`0` unverified packets ever published; **never** degrade into unverified `SIGN` cards).

### 3.4 Clock 3: Bi-Weekly Decision-Grade Evolution Brief & Anti-Swing Stability Lock

Every `evolution_cadence_days` (`14d`), the host daemon publishes at most **`0–3` replay-verified Evolution Decision Packets** into `memory/rsi/evolution/<YYYY-MM-DD>.json`:
- **Zero-chatter rule:** If `0` candidates cleared the multi-week persistence + offline paired replay bar, record a silent heartbeat in `evolution_cursor.json` — **zero notification, zero `LATER` card**.
- **Pure `SIGN` boundary:** Non-empty Evolution Briefs render in Console **`Ops -> Evolution`** and emit **at most 1 calm `TierBriefRollup` pointer** (`LATER -> Briefings`, uncounted in `Counts.N`, zero channel interrupt). **`Counts.S` (`SIGN`) is never touched.**

#### A. Mandatory 5-Part Decision Packet Schema ("有理有据的说明")
Every packet rendered in `Ops -> Evolution` (and CLI `hq rsi evolution show <id>`) must populate all five human-intuitive sections:

```go
type EvolutionPacket struct {
    ID                  string             `json:"id"`                  // e.g. "evo-20261228-hooks-sed-hint"
    PeriodID            string             `json:"periodId"`            // e.g. "2026-12-28"
    ClusterKey          string             `json:"clusterKey"`          // canonical root-cause key for tombstoning
    Surface             string             `json:"surface"`             // e.g. "internal/hooks", "skill:morning-brief", "config:triggers"
    Substrate           string             `json:"substrate"`           // cli_harness_fix | compile_script | routing_config | skill_refactor | prompt_rule
    Title               string             `json:"title"`               // plain-English 1-liner ask
    Persistence         PersistenceProof   `json:"persistence"`         // weeks, distinctStartDays, distinctConvs, totalOccurrences, activeThisWeek
    SessionReceipts     []SessionReceipt   `json:"sessionReceipts"`     // 2–3 recognizable past conv IDs + dates + 1-line symptom summaries
    RootCauseSummary    string             `json:"rootCauseSummary"`    // plain-English root cause
    BeforeAfterSummary  string             `json:"beforeAfterSummary"`  // plain-English Before -> After
    BlastRadius         string             `json:"blastRadius"`         // exact files/scope touched + what is NOT touched + runs/wk
    UnifiedDiffPreview  string             `json:"unifiedDiffPreview"`  // expandable exact diff or fix spec
    ReplayScorecard     ReplayScorecard    `json:"replayScorecard"`     // failFixed/failTotal, passRegressions/passTotal, probesPassed, estTurnsSavedPerWk, estMinsSavedPerWk, estUncachedTokensSavedPerWk
    StabilityCommitment string             `json:"stabilityCommitment"` // e.g. "30d burn-in lock on surface; 1-click Undo + 30d freeze anytime"
    Status              string             `json:"status"`              // pending | adopted | watching | dismissed | undone
}
```

#### B. Three Intuitive Human Actions (1-Click in Desktop `Ops -> Evolution` or `hq rsi evolution`)
*(Consistent with [RFC-0043](./0043-mobile-console-access.md), Evolution mutation endpoints remain `desktop_only` on `:4242` / CLI by default; mobile `:4244` renders sanitized read-only summaries only.)*
1. **`[Adopt / Spawn Fix]` (`POST /api/rsi/evolution/adopt` or `hq rsi evolution adopt <id>`):**
   - For **`[CLI / Harness Fix]`**, **`[Compile Script]`**, and **`[Skill Refactor]`**: spawns a clean isolated worktree task (`hq spawn --task=evo-<slug>`) pre-loaded with the full Evolution Packet, frozen failure trace fixtures, and replay verification criteria for normal code/PR review.
   - For bounded **`[Routing / Config]`** or **`[Prompt Rule — Last Resort]`**: takes a `local/.git` pre-snapshot (`vault.SnapshotVault`), applies the exact verified delta atomically (`0600`), records the `archive.jsonl` entry with `BurnInUntil = now + 30d` and `SurfaceCooldownUntil = now + 30d`.
2. **`[Keep Watching]` (`POST /api/rsi/evolution/watch`):** Defers the packet into shadow monitoring for one more 14-day cycle without adopting or discarding.
3. **`[Dismiss — Intended Behavior]` (`POST /api/rsi/evolution/dismiss`):** Writes a **root-cluster tombstone** (`ClusterKey` + `SourceFingerprints`) to `archive.jsonl` so that exact pain pattern is never surfaced again.

#### C. Post-Adoption Stability Lock, Longitudinal DiD Scorecard & 1-Click Undo
- **30-Day Burn-In Lock & Surface Cooldown:** Once adopted, the target `Surface` cannot receive another Evolution proposal for **`30d`** (`surface_cooldown_days`), eliminating overlapping confounding edits and nightly flip-flopping.
- **Next Brief's Longitudinal Scorecard (Observation Only — Zero Auto-Flip):** In subsequent bi-weekly briefs, active adopted items display a calm 1-line check-in:
  - **Causal target recurrence:** How many times the exact motivating fingerprint recurred since adoption (`e.g. 0x in 14d vs. 8x prior 14d`).
  - **Difference-in-Differences (DiD) context:** Target surface shift *minus* concurrent shift across untouched control workflows in the same calendar window (factoring out weekly workload swings automatically).
- **1-Click `[Undo & Tombstone]` (`POST /api/rsi/rollback` + `hq rsi rollback <id>`):** Atomically reverts the change using its `local/.git` snapshot, sets `status: "reverted"`, writes a **root-cluster tombstone**, and activates a **`30d` post-revert surface freeze** (`post_revert_freeze_days`).

---

## 4. Security, Ring-0 & Anti-Oscillation Verification Matrix

| Risk / Threat | Structural Defense in RFC-0044 | Automated Verification |
|---|---|---|
| **1. Short-horizon burst triggers big swing** | Multi-week persistence low-pass filter (`>= 3` `ConvStartDates`, `>= 2` ISO weeks, active `<= 14d`) + `21d` quiet auto-decay + `miner.go:582` min/max fix + `30d` surface cooldown + `30d` post-revert freeze. | Unit tests asserting 48h bursts (`dc = 10`, `1d`) and single-week spikes (`5d`, `1w`) are rejected; inverted-timestamp ingestion produces exact `min`/`max` & `ConvStartDates`. |
| **2. Workload drift causes false rollback oscillation** | Global before/after metric auto-reverts deleted completely; pre-adoption uses offline paired replay on frozen identical traces (`drift ≡ 0`); post-adoption auto-shutoff fires strictly on hard deterministic breakage; scorecards use causal recurrence + DiD. | Unit tests asserting `0` auto-rollbacks under synthetic `3x` token/error regime shift while hard parse/TCB corruption still shuts off immediately. |
| **3. LLM agent self-applies RSI rules or bypasses human decision** | `PreToolUse` keeps `Ring0ProposeOnlyRuleIDs["rsi_apply"]` (`H2-B`) and blocks direct `local/memory/rsi/**` writes; Clock 1/2 never mutate live skills or configs; live adoption happens only via explicit user click/CLI (`Ops -> Evolution` CSRF + same-origin + sidecar-token protected) or normal PR merge. | `H2-B` matrix + HTTP CSRF/origin tests + E2E proving `[Auto]` / tainted callers cannot call `adopt` or write `evolution/` state. |
| **4. Tainted prompt injection launders into replay or Evolution Packet** | Gate 1 hard-blocks tainted observations from entering Clock 2; `RunHiddenGatePrompt` runs in the host daemon with hooks ON + `internal_gates/<id>.json` (`0` tools, fresh context); high-risk targets require `6/6` `Evolve-IPI` behavioral probes. | Fake `GatePromptFunc` tests covering tainted cluster rejection, `< 60%` failure fix drop, `>= 1` healthy holdout regression drop, failed probe drop, and LS outage fail-closed defer. |
| **5. `SIGN` lane pollution or lock/import violations** | Evolution Briefs never write to `local/memory/pending/` (`SIGN`) and never increment `Counts.N`; `kernel` never imports `rsi` (wired via `cmd/hq` `RegisteredRSIEvolutionTick`); `RankMemory (78)` always released before `RankOutbox (60)` or `vault.SnapshotVault`. | CI Gates `H4-A`, `H5-C`, `H5-G` + `-race` tests + `TestNeedsMe_EvolutionNeverEntersSign`. |

---

## 5. Phased Implementation Plan (4 Focused PRs — Starts After Final Spec Sign-Off)

| PR | Scope | Files Touched | Key Acceptance Tests |
|---|---|---|---|
| **PR 1: Telemetry Integrity, Multi-Week Persistence, Hygiene v2 & Compaction** | Fix `miner.go:582` min/max timestamps + add `ActiveDates` / `ConvStartDates`; expose `TurnUncachedTokens` + add `InvokedSkills` on `vault.JournalRecord` / `HandleStop`; fix binary turn-error rate vs. error count; add `IsInstalledOrActiveSkill`; retire 0-token error/rejection template synthesis, `PLANNER_RESPONSE` capture, uninstalled-starter substring attribution, `general` bloat spam, and duplicate proposal outbox cards; implement Critic-1 v2 + expand `testdata/anchors.json` (`>= 28` anchors at `100%`); upgrade `rsi.Compact` v2 (stale `verified`/orphaned `proposed`, phantom overlay archival, `21d` cluster decay, `14d` singleton obs pruning & `1,000`-row cap); add `30d` rolling window to `outcome_grader.go` `learned.md`; fix `needsme.buildSignCard` diff preview. | `internal/hooks/{hooks,transcript,stop}.go`, `internal/vault/journal.go`, `internal/rsi/{miner,mutator,drawbacks,tcb,verifier,proposer,eval,outcome_grader}.go`, `internal/rsi/testdata/anchors.json`, `internal/needsme/actions.go` | `TestMiner_FixesTimestampInversionAndConvStartDates`, `TestAnchors100Percent`, `TestCritic1V2_ExhibitAAndEmptyRejectionBlocked`, `TestCompact_PrunesStaleHypothesesAndPhantomOverlays`, `TestOutcomeGrader_Rolling30dWindow`, `TestBuildSignCard_RSIDiffPreview`. |
| **PR 2: Governance Config, Structural Substrate Router & Offline Paired Replay Harness** | Add Ring-0-protected `internal/rsi/governance.go` (`config.yaml` `rsi:` parser + fail-closed validation) and `internal/rsi/replay.go` (frozen `K`-fail + `M`-pass trace sampler, paired counterfactual evaluator via injected `GatePromptFunc` / host `kernel.RunHiddenGatePrompt`, deterministic script/config dry-run seam, integrated 6-case `Evolve-IPI` probes, fail-closed admission bar); add structural substrate classifier (`CLI/Harness > Script > Config > Skill > Prompt`); replace noisy metric auto-reverts with `EvaluateHardBreakageShutoff` + causal recurrence + DiD scorecard math; register new files in `Ring0ProtectedPaths` (`tcb.go`). | `internal/rsi/{governance,replay,proposer,tcb}.go`, `internal/approvals/policy.go`, `templates/config.yaml` | `TestGovernanceConfig_FailClosedValidation`, `TestSubstrateRouter_PrefersStructuralOverPrompt`, `TestOfflinePairedReplay_RequiresFixAndZeroHealthyRegressions`, `TestHardBreakageShutoff_IgnoresWorkloadDrift`. |
| **PR 3: Bi-Weekly Evolution Engine, Host-Daemon Scheduler & `CUJ-72` E2E** | Add Ring-0-protected `internal/rsi/evolution.go` (weekly shadow queue, bi-weekly `0–3` Decision Packet publisher, `memory/rsi/evolution_cursor.json`, `30d` surface cooldown, root-cluster tombstoning, `Adopt`/`Watch`/`Dismiss`/`Undo` state machine); wire `RegisteredRSIEvolutionTick` in `cmd/hq/{ops_cli,dream_cli}.go`; add `hq rsi evolution [status\|run-shadow\|publish\|show\|adopt\|watch\|dismiss]` & `hq rsi rollback <id>` CLI; update `.agents/plugins/agy-hq/skills/sleep-consolidate/SKILL.md` so nightly dreaming runs daily hygiene only and never stages `SIGN` RSI cards; add `CUJ-72` end-to-end test & doc row. | `internal/rsi/evolution.go`, `cmd/hq/{rsi_cli,dream_cli,ops_cli}.go`, `internal/kernel/events_dispatch.go`, `.agents/plugins/agy-hq/skills/sleep-consolidate/SKILL.md`, `internal/e2e/cuj72_multi_horizon_rsi_evolution_test.go`, `docs/product/0003-critical-user-journeys.md` | `TestEvolution_MultiWeekLowPassAndBiWeeklyCap`, `TestEvolution_CooldownAndPostRevertFreeze`, `TestCUJ72_MultiHorizonRSIEvolutionAndOfflineReplay` (48h burst dropped -> multi-week cluster replayed -> bi-weekly packet published with zero `SIGN` -> adopted with 30d lock -> 1-click undo + tombstone + 30d freeze). |
| **PR 4: Console `Ops -> Evolution` UI, `LATER -> Briefings` Pointer & `hq doctor`** | Add `internal/webui/rsi_http.go` (`POST /api/rsi/evolution/{adopt,watch,dismiss}`, `POST /api/rsi/rollback`, CSRF + same-origin + sidecar-token guarded); render the 5-part Decision Packets (`[Adopt / Spawn Fix]`, `[Keep Watching]`, `[Dismiss — Intended Behavior]`) and post-adoption Causal + DiD Scorecards (`[Undo & Tombstone]`) in `Ops -> Evolution`; emit single calm `LATER -> Briefings` pointer on non-empty bi-weekly publish; add `hq doctor` checks for RSI governance mode, cursor freshness, and replay gate health. | `internal/webui/{webui,rsi_http}.go`, `internal/webui/assets/console.html`, `internal/doctor/doctor.go` | HTTP CSRF/origin/action tests, `TestNeedsMe_EvolutionNeverEntersSign`, `TestDoctor_RSIEvolutionHealth`, full `hq ci pre-push` (`100%` green across `P1`–`P6`, `H1`–`H5-H`, race & E2E suites). |

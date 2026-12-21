# 36 — Forensic Audit: Short-Horizon Oscillation, Non-Stationary Canaries & Why Human-Gated RSI Failed in Production (35-Day Telemetry & Code Audit)

> **Status:** Complete — Phase 1 Forensic Audit (Feeds [RFC-0044](../design/0044-multi-horizon-rsi-evolution-and-offline-replay.md))
> **Date:** 2026-12-21
> **Baseline:** `agy-hq` `main` @ `cf3149b` (`v0.4.1-dev`, Vault schema `v16`) across `internal/{rsi,approvals,needsme,hooks,kernel,outbox,proactive,vault,webui,ci}` and `cmd/hq/`.
> **Extends:** [07 — Agent Recursive Self-Improvement (RSI)](07_agent_recursive_self_improvement.md), [15 — Two-Tier RSI & Vault Skill Overlay Audit](15_two_tier_rsi_vault_overlay.md), [24 — The 2026 RSI Research Frontier & 17-Day Production Evidence](24_rsi_2026_frontier_and_vault_eval_audit.md)
> **Privacy Note:** Purely open-source architectural and anonymized telemetry audit against tracked `agy-hq` engine code. Zero personal data, user identifiers, private Vault contents, or proprietary/internal tool details are included.

---

## 1. Executive Summary

After **35.3 days of live production operation** (including 3+ weeks after shipping [RFC-0029 (RSI v2)](../design/0029-rsi-v2-trace-eval-and-heldout-ratchet.md)), auditing **33,637 turn journals** (archive + hot stores), **29,859 conversations** (`obs/index.json`), **6,239 observations (`10.1 MB`)**, **407 total hypotheses (`399` archived, `8` active)**, **14,041 outbox items**, **31 dynamic advisories**, and the full `internal/rsi/` + `internal/approvals/` + `internal/needsme/` + `internal/hooks/` codebase reveals a deeper diagnosis than a single bad rule or noisy approval sheet:

- **Zero useful rules promoted in 35 days (`0` promoted, `0` semantic `--from-json` hypotheses ever synthesized).**
- **100% of active non-approved hypotheses (`6 / 6`) are degenerate artifacts** — yet all re-passed **all 4 deterministic verification gates (`allPassed: true`)** on Day 35.
- **Short-horizon overreaction is built into every stage:** `47.6%` of multi-conversation friction clusters (`50.1%` by conversation start timestamp) live and die within `<= 48h`, `52.7%` within a single ISO week, and `93.7%` (`374 / 399`) of archived legacy drafts were minted inside a single 72-hour coding sprint.
- **Online before/after time-series canaries oscillate under real workload drift — at ANY sample size:** Because live weekly turn volume swung `6.4x` across weeks, A/A null simulation (`true effect = 0`) on real live turns shows **`49.7%–56.6%` chronological false rollbacks** under legacy RFC-0029, **`41.1%` chronological false rollbacks** even under an improved median uncached-token canary with nightly peeking, and **`5.2% -> 8.6% -> 10.8%` monotonically rising false positives** even for a textbook `p < 0.01` binary error z-test as $N$ grows from `8` to `50`.
- **Nightly prompt-rule micro-patching is the wrong primary substrate:** Across 35 days, Ring-2 prompt overlays yielded **`0` wins** (and `0 / 50` surviving multi-week open clusters belong to modifiable installed Core/pack skills), whereas Ring-3 structured memory compounded cleanly (`77` verified facts, `12` concise Active Playbook bullets across `4` topics) and the real multi-week pain lives in **CLI/hook boundaries, MCP/tool retries, compiled scripts, and workflow/config friction**.
- **Human-in-the-Loop (HITL) failed because of WHAT was sent and WHEN, not because humans shouldn't steer evolution:** Pushing cryptic nightly micro-diffs into `SIGN` (with `canonicalDiffPreview` stripped by `buildSignCard`) caused rubber-stamping and alert fatigue. Conversely, swinging to *zero-HITL nightly auto-patching via a text-only LLM Judge* (our rejected v1 draft) trades alert fatigue for **silent prompt drift** and **41% canary oscillation**.

**Core Conclusion:** Solving RSI requires **decoupling timescales** (fast daily silent hygiene -> weekly multi-week persistence filtering + **offline paired counterfactual replay** where temporal workload drift is identically `0` -> slow **bi-weekly decision-grade Evolution Packets** of `0–3` structural upgrades kept completely out of `SIGN`).

---

## 2. Exhibit A: End-to-End Forensic Anatomy of a Production Failure

On Day 35, nightly consolidation surfaced a `SIGN` proposal (`rsi_overlay`, 24h TTL) requesting manual human approval to revert the sole active Ring-2 canary rule in `local/memory/rsi/rules/swe-pulse.md`:

- **Card summary shown in `Needs Me` (`SIGN`):**
  > `[Ring 2 (Skill / Trigger Delta)] Revert regressed RSI rule rsi-rule-swe-pulse-97bd82 (skill "swe-pulse" mean tokens regressed 94894481 -> 128388778 (>25%)) (rsi:rsi-20261221-revert-rsi-rule-swe-pulse-97bd82 · diff:682eb3f604ff)`
- **Actual rule text hidden behind that card** (omitted from `SIGN` because `buildSignCard` ignores `canonicalDiffPreview`):
  ```markdown
  <!-- rsi:rule id="rsi-rule-swe-pulse-97bd82" source="obs-20261121-97bd8258" model_scope="auto" added="2026-11-21" helpful="0" harmful="0" -->
  - **[Learned Rule · worker_aci_or_skill]:** When using `run_command` in `swe-pulse`, cd <repo-root>/local/worktrees/agy-hq-scoped-delegates && git grep -n "Active Task Progress Checkpoint\|ChannelBridges" internal/hooks/session_start.go internal/webui/webui.go internal/webui/console_md.go *(Observed 1x; prevents: Command exited with code 1. Command output: # <module>/internal/delegates vet: internal/delegates/config.go:894:57: too many arguments in call to authz.BuildSco...)*
  ```

Tracing Exhibit A across the pipeline exposes **six compounding bugs in one rule**:

| Stage | What Happened in Exhibit A | Exact Code Defect |
|---|---|---|
| **1. Non-causal mining** | A `go vet` compile error failed (`exit 1`); the agent's next shell command happened to be a `git grep` in that worktree, which `miner.go` recorded as `RecoveryAction`. | `internal/rsi/miner.go:1160-1173` grabs the next non-error `CmdLine` or `PLANNER_RESPONSE` chat text with zero causal check; `isDevTDDOrBenignNoMatch` (`:160-192`) misses multi-command / `go vet` failures. |
| **2. Phantom skill attribution** | `local/skills/` was empty (`[]`), and `hq dispatch resolve --skill=swe-pulse` was called **`0` times** across live journals. Yet the rule was routed to `local/memory/rsi/rules/swe-pulse.md`. | `internal/rsi/miner.go:295` matches any turn containing substring `"worktree"` or `"gh pr"` to `"swe-pulse"`; `ResolveTier1Target` (`internal/rsi/mutator.go:295-323`) never verifies whether the target skill is installed or active. |
| **3. Broken 0-token synthesis & Critic-1 bypass** | The deleted-worktree `cd ... && git grep` rule passed **all 4 verification gates** (`allPassed: true`) even upon re-verification. | `CheckRuleDrawbacks` (`internal/rsi/drawbacks.go:22-136`) has no detectors for ephemeral worktree paths, `cd ... &&` chains, dev commands, or stderr dumps; `isCleanSingleLineFlagRepair` (`mutator.go:545-563`) compares `filepath.Base("cd") == filepath.Base("cd")` -> **`true`**. |
| **4. Blind human `SIGN` rubber-stamp** | The rule was approved on Day 14 without seeing the rule text, then sat in `canary` for 20 days. | `internal/needsme/actions.go:270-282` populates `SignCard.BodyPreview` from `bodyPreview`/`draftPayload`, ignoring `p.Metadata["canonicalDiffPreview"]`, `gateSummary`, and `targetFiles`. |
| **5. Bogus canary math (`94.9M -> 128.4M`)** | Despite `swe-pulse.md` never being loaded at runtime, `updateCanaryRecords` credited `helpfulCount: 3`, then tripped `+35.3%` token regression (`94.9M -> 128.4M`). | `computeSkillPreApplyBaseline` (`proposer.go:357`), `MineWithStats` (`miner.go:693`), and `Evaluate` (`eval.go:117`) call `conversationGrossTokens(obsIdx, cid)` — summing **whole-conversation lifetime gross tokens (including cache reads)** once per turn at $N \ge 3$. |
| **6. Human-blocked rollback & notification storm** | Regret detection staged a `SIGN` proposal, emitted a duplicate outbox card, triggered a 6-retry channel failure alert, and spawned a 27-step (`~95k`-token) manual investigation task. | `stageAutoRevertHypothesis` (`proposer.go:191-240`) routes reverts through `StageNightly` -> `Propose` -> `SIGN` + redundant `outbox.Add` (`:741-770`) because `hq rsi apply` is locked in `Ring0ProposeOnlyRuleIDs["rsi_apply"]` (`internal/approvals/policy.go:71-74,175-186`). |

---

## 3. Full 35-Day Empirical Audit: Horizon Dynamics, Workload Drift & Code Defects

### 3.1 Funnel Collapse & Lifecycle Timeline (`local/memory/rsi/`)

| Artifact / Stage | Live 35-Day State | Forensic Finding |
|---|---|---|
| **Turn journals (`archive` + hot)** | `33,637` turns (`29,859` convs in `obs/index.json`) | Spans `2026-11-16` -> `2026-12-21` (`35.31d = 5.04 weeks`); weekly volume swung **`6.4x`** (`14,014` W47 -> `2,205` W48 -> `3,552` W49 -> `6,984` W50 -> `6,383` W51). |
| **Observations (`observations.jsonl`)** | `6,239` (`5,992` open · `10.1 MB`) | `90.8%` (`5,668`) are `distinctConvs <= 1` one-offs; `23.2%` (`1,447`) embed `worktrees/`, `cd `, or `/tmp/` in `recoveryAction`; `10.1 MB` file size slows `hq memory compact` past `10s`. |
| **Archived legacy drafts (`hypotheses/archived/`)** | `399` archived (`388` retired `general.md`) | **`374 / 399` (`93.7%`) were minted inside a single 72-hour burst** (`Nov 21: 112`, `Nov 22: 175`, `Nov 23: 87`), proving empirically how count-only nightly mining turns coding bursts into rule churn. |
| **Active `verified` hypotheses (`4` total, 32d old)** | `4` targeting uninstalled `gchat.md` | **All 4 re-passed `Verify()` (`allPassed: true`) on Day 35:** **3 of 4** are empty rejection templates (`Honor user rejection feedback:  *(Observed 1x; prevents: ...)*`) that defeat `CheckRuleDrawbacks` (`drawbacks.go:35-66`) via wrapper length; the **4th** is a deleted-worktree `gofmt`/`go test` command misattributed to `gchat`. Permanently stalled because manual `record-probe` was never called and `rsi.Compact` (`proposer.go:863`) ignores `verified`. |
| **Active zombie `proposed` hypothesis (`1` expired)** | `1` targeting `sleep-consolidate.md` (`25d` old) | Injects a 5-line `export PATH=... && hq memory dream-plan` paste that violates RFC-0033's `strict_hq_only` invariant; pending proposal expired `24d` ago yet hypothesis stays `proposed` forever because `Compact` ignores orphaned `proposed` records. |
| **Applied / Promoted rules (`archive.jsonl`)** | `2` applied · `0` promoted · `0` tombstones | Entry #1 retired with `general.md`; Entry #2 is Exhibit A (`swe-pulse.md`). `0` tombstones ever recorded despite `11` user proposal rejections in `interventions.jsonl`. |
| **Dynamic advisories & outbox respawn (`31` total)** | `9` live `Compile high-cost general workflow` outbox cards across 5 days | `0 / 9` were ever dismissed (`7` delivered, `2` pending): they respawned nightly because `StageNightly` (`proposer.go:774-813`) has no RSI-side per-advisory emission cooldown and `internal/outbox` only suppresses repeats inside `4h` (`CooldownPerTopic`, `outbox.go:333`) / `12h` (`SemanticDedupWindow`, `outbox.go:51`). |
| **Ring-3 memory comparison** | `4` topic wikis (`12` Active Playbook bullets) + `77` verified facts | Proves structured, slower-moving memory compounded cleanly while Ring-2 nightly prompt micro-patching produced `0` value. |

### 3.2 Most Multi-Conversation Friction Dies Within 48 Hours (+ `miner.go:582` Timestamp Bug)

Joining all `6,239` observations (`2026-11-16` -> `2026-12-21`, `35.01d`) against all recorded conversation turn timestamps across `local/memory/journal/` (falling back to `obs/index.json` `startedAt`):

| Population | Count | `<= 48h` Burst | Single Day (`1d`) | Single ISO Week (`1w`) | Persistent `>= 7d` | Persistent `>= 14d` |
|---|---:|---:|---:|---:|---:|---:|
| All observations | `6,239` | — (`90.8%` / `5,668` are `dc <= 1`) | — | — | — | — |
| `distinctConvs >= 2` (current trigger) | `571` (`9.2%`) | **`272` (`47.6%`)** | `99` (`17.3%`) | **`301` (`52.7%`)** | `149` (`26.1%`) | `121` (`21.2%`) |
| `distinctConvs >= 3` | `356` | **`156` (`43.8%`)** | `28` (`7.9%`) | `165` (`46.3%`) | `83` (`23.3%`) | `68` (`19.1%`) |
| `distinctConvs >= 5` | `251` | **`106` (`42.2%`)** | `7` (`2.8%`) | `110` (`43.8%`) | `41` (`16.3%`) | `35` (`13.9%`) |
| `error_recovery_chain` (`dc >= 2`) | `478` | **`237` (`49.6%`)** | `79` (`16.5%`) | **`257` (`53.8%`)** | `114` (`23.8%`) | `94` (`19.7%`) |

*(Measuring strictly by each conversation's start timestamp — `conv_start` — is even sharper: at `dc >= 2`, `286` [`50.1%`] stay inside `<= 48h`, `319` [`55.9%`] stay inside `1` ISO week, and only `98` [`17.2%`] span `>= 14d`.)*

- **Why `distinctConvs` fails as a horizon filter:** Parallel subagent bursts and focused debugging sprints routinely spawn `3–10` conversations in one afternoon. Requiring true cross-conversation multi-week persistence (**`>= 3` distinct conversation start days AND `>= 2` ISO weeks**, active within the last `14d`, untainted and open) collapses all **`6,239` raw observations down to just `50` open clusters** (`32` `ring3_memory` [e.g., `PreToolUse` integrity blocks on raw shell reads, code-search/MCP/edit retries], `10` `compile_script_or_route` [high-step workflows & quota anomalies], `6` `ring2_skill_or_overlay` [**`0 / 50` on modifiable installed Core or pack skills**], and `2` `ring1_cli_triage` [`internal/hooks`, `internal/kernel`]).
- **Hidden timestamp-inversion bug (`internal/rsi/miner.go:582`):** **`55 / 571` (`9.6%`)** live multi-conversation observations have **`lastSeenAt < firstSeenAt`** because `upsert` unconditionally executes `cur.LastSeenAt = ts` without checking `min`/`max` during out-of-order multi-source ingestion. Any persistence gate must fix `miner.go:582` and record explicit `ActiveDates` / `ConvStartDates`.

### 3.3 Real Skill Cadence vs. Statistical Power (The Sample-Size Paradox)

Across all `33,637` live turns (`5.04 weeks`), installed Core OS skills and enabled companion-pack skills exhibit low weekly invocation counts:

| Skill Class | Modifiable? | Turns (`5.04w`) | Turns / wk | Distinct Convs | Weeks to `N = 30` Turns |
|---|---|---:|---:|---:|---:|
| `inbox-triage` (Core Quarantine) | No (Frozen) | `966` | `191.5` | `772` | N/A |
| `morning-brief` (Core) | Yes | `54` | `10.7` | `8` | `~2.8 wks` |
| `sleep-consolidate` (Core) | Yes | `43` | `8.5` | `33` | `~3.5 wks` |
| Active companion-pack skills (3 installed) | Yes | `19–53` | `3.8–10.5` | `2–9` | `~2.9–8.0 wks` |

Filtering `observations.jsonl` (`dc >= 2`, non-bloat) strictly to **installed** Core + pack skills yields only **`17` observations in 35 days**: `15 / 17` belong to frozen `inbox-triage`, and the **only `2`** on any modifiable skill (`sleep-consolidate`) are `sh: line 1: hq: command not found` — a shell `PATH` defect, not a prompt rule. All other modifiable installed skills produced **`0` non-bloat multi-conv Ring-2 observations in 35 days**.

Meanwhile, live workload distributions are strongly heavy-tailed:
- **Per-turn uncached tokens:** `36,576` non-zero samples in `obs/index.json` have **`p50 = 106k`, `p90 = 287k`, `p99 = 634k`, `mean = 135k`, `CV = 1.26`** (untainted journals full archive+hot `n = 31,942`: **`p50 = 121.3k`**; note `TurnUncachedTokens` is **already populated** on `hooks.JournalEntry` at `internal/hooks/hooks.go:68` & `stop.go:145` for `32,759 / 33,637` journals, and only missing from `vault.JournalRecord` at `internal/vault/journal.go:21-41`!).
- **Per-turn error counts:** `32,812` untainted turns have **`mean = 0.544`, `std = 1.363`, `max = 28` (`CV = 2.51`)**, while binary `P(turn has >= 1 error) = 25.8%`.

### 3.4 A/A Null Test & Chronological Drift Test: Proof That Online Canaries Oscillate

Running a **2,000-trial i.i.d. A/A null test** (`B = 200`, seed `42`) and a **chronological sliding-window drift test** (`B = 200`, step `28` across `~1,134–1,165` real sequential time windows) on live untainted turns with **zero rule change (`true effect = 0`)**:

| Evaluation Setup (True Effect = `0`) | Legacy RFC-0029 (`mean > +25%` gross tok OR err count) | Nightly Autonomous Median Draft (`p50 unc > +35% & +50k` OR `errCount > +0.15 & > 1.35x`) | Textbook Binary Error Z-Test (`P(err>=1)`, `z > 2.33`, `+15pp`) |
|---|---|---|---|
| **All clean turns, i.i.d. `N = 3`** | `49.2%` false revert | `37.9%` false revert | `1.6%` |
| **All clean turns, i.i.d. `N = 8`** | `55.1%` false revert | `31.2%` false revert | `1.4%` |
| **All clean turns, i.i.d. `N = 50`** | `45.2%` false revert | `20.1%` false revert | `1.2%` |
| **Within `morning-brief` (`N = 8`, `B = 30`)** | `42.0%` false revert | `49.5%` false revert | `1.4%` |
| **Chronological real-time drift (`N = 8`)** | `49.7%` false revert | `35.4%` false revert | **`5.2%`** |
| **Chronological real-time drift (`N = 20`)** | `55.3%` false revert | `34.1%` false revert | **`8.6%`** |
| **Chronological real-time drift (`N = 50`)** | `56.6%` false revert | `31.8%` false revert | **`10.8%`** |
| **Nightly peeking (`N = 8..10`)** | — | **`38.3%` i.i.d. / `41.1%` chrono** | — |

**Three mathematical consequences that reshape the architecture:**
1. **Hidden count-vs-rate bug:** `skillWindowStats.errorRate()` (`miner.go:1054-1059`) and `computeSkillPreApplyBaseline()` (`proposer.go:356-365`) compute **mean error count per turn** (`0..28`, `CV = 2.51`), not binary turn-error rate (`0..1`).
2. **Sequential nightly peeking multiplies swings:** Checking every night over `N = 8..10` inflates false rollbacks to **`41.1%`** under real drift.
3. **Even a textbook binary z-test degrades monotonically with $N$ under real workload drift (`5.2% -> 8.6% -> 10.8%`):** Because real engineering weeks are non-stationary (heavy refactoring vs. planning/research), larger $N$ gives a naive before/after test *more statistical power to falsely blame an RSI change for a normal workload shift*. **Therefore:**
   - **Global online before/after averages must NEVER trigger automatic rollbacks.**
   - **Pre-adoption causal proof MUST use offline paired counterfactual replay on frozen identical traces (`temporal drift ≡ 0`).**
   - **Post-adoption scorecards MUST use causal target-fingerprint recurrence + Difference-in-Differences (DiD) against concurrent control workflows, reserving instant auto-shutoff strictly for hard deterministic breakage.**

### 3.5 Complete Audit of Short-Horizon Thresholds in `internal/rsi/`

| Subsystem | Current Constant / Predicate | Code Location | Stability Defect |
|---|---|---|---|
| **Nightly coupling** | `30 23 * * *` runs `StageNightly` every night (`<= 2` proposals + `2` advisories) | `templates/triggers.yaml:25-26`, `proposer.go:676-785` | Couples nightly memory consolidation directly to nightly behavioral mutation & staging. |
| **Mining timestamp upsert** | Unconditional `cur.LastSeenAt = ts` | `internal/rsi/miner.go:582` | Out-of-order ingestion inverts spans (`lastSeenAt < firstSeenAt`) on `55 / 571` multi-conv obs. |
| **Synthesis trigger** | `distinctConvs >= 2` (or `>= 1` for corrections/interventions) | `internal/rsi/mutator.go:545-563,612-633` | Zero minimum calendar days/weeks; `47.6%` of triggers die within `48h`. |
| **Advisory trigger** | `distinctConvs >= 2 \|\| OccurrenceCount >= 2` | `internal/rsi/mutator.go:1083-1086` | Even a single conversation with 2 repeats fires an advisory; zero RSI-side emission/dismissal cooldown. |
| **Canary & regret window** | `TargetCanaryRuns = 3` (rare) / `15` (std); GUARD at `Turns >= 3`, `> 1.25x` mean error count or gross tokens; hot-only `14d` baseline | `internal/rsi/proposer.go:74-86,160-179,338-357` | `49–57%` false revert rate; `14d` hot-only baseline misses archived low-frequency skill history. |
| **Held-out eval** | `preTurns >= 2 && postTurns >= 2` & `ErrDeltaPct > 25%` | `internal/rsi/eval.go:244-253` | Coin-flip noise at $N=2$ on heavy-tailed error counts. |
| **Outcome grader (`learned.md`)** | Unwindowed `allAfter`; `falsePos >= 3` -> `Suppress:`, `falsePos + ignored >= 3` -> `Downrank:` | `internal/rsi/outcome_grader.go:404-417` | 3 ignored briefs during one busy 3-day sprint permanently downranks a `(skill, scope)` with zero decay. |
| **Tombstone dedup** | Exact fingerprint or `Jaccard >= 0.70` on `rec.Title` | `internal/rsi/drawbacks.go:116-129` | Rephrased rule on the same root cause bypasses tombstone the next night; zero per-surface cooldown. |
| **Sandbox-blocked LS calls** | `PreToolUse` scrubs LS env vars inside `[Auto] sleep-consolidate` | `internal/hooks/pre_tool.go`, `kernel/ls_gate.go` | `grade-outcomes` ran with `usedLLM: false` and `eval` reported `0` tokens/turn; any isolated replay/judge call must run in the **host daemon**. |

---

## 4. Holistic Design Space Evaluation (Four Paradigms)

| Paradigm | Cadence | Autonomous Scope | Human-in-the-Loop Scope | Swing Risk | Silent Drift | Empirical Fit (35-Day Telemetry) |
|---|---|---|---|---|---|---|
| **A. Legacy Nightly `SIGN`** (current code) | Nightly | Mining + template drafting | Every cryptic micro-rule & revert in `SIGN` | **Very High** (`49–57%` chrono FP) | Low | Proven broken (`0` wins, `399` burst drafts, `4` zombies). |
| **B. Autonomous Nightly Ring-2 LLM Judge** *(rejected v1 draft)* | Nightly (`<= 1`/d) | Ring-2 prompt adds + metric rollbacks via text Judge | Passive 1-line notice + undo only | **High** (`41.1%` std peeking FP) | **High** | Over-engineered for a substrate with `0` hits in 35d; text Judge guesses causality without replay proof. |
| **C. Pure Slow-Horizon Evidence-Backed HITL** | Bi-weekly / Monthly | Telemetry, multi-week filter, offline replay, hygiene, hard-breakage shutoff | **All** behavioral & structural upgrades via Decision Packets (never in `SIGN`) | **Very Low** | **Zero** | Clean and grounded; pairs naturally with Ring-3 memory hygiene. |
| **D. Tiered Multi-Horizon Split + Structural Substrates + Offline Paired Replay** *(Recommended)* | Fast daily hygiene / Weekly shadow replay / Bi-weekly Evolution Brief | **Strictly non-behavioral / reversible hygiene:**<br>• Telemetry (`miner.go:582` fix, `InvokedSkills`) & compaction<br>• Ring-3 factual memory consolidation & windowed `learned.md`<br>• One-way **hard-breakage** shutoff (zero noisy metric reverts)<br>• Weekly shadow persistence filtering + **offline paired replay** | **All live behavioral & structural upgrades** — prioritizing **CLI/Hook fixes > Compiled scripts > Config/routing > Skill refactors > Last-resort prompt rules** — via a **Bi-Weekly Evolution Brief (`0–3` replay-verified packets)** in `Ops -> Evolution` (zero `SIGN` clutter) + on-demand `/learn`. | **Very Low** (paired replay `drift ≡ 0`, 30d burn-in & post-revert freeze) | **Near Zero** | **Strongest fit:** machine absorbs 100% of longitudinal mining & counterfactual proof; human makes rare, 1-minute, high-ROI structural decisions. |

---

## 5. Key Architectural Invariants Handed Off to RFC-0044

1. **Three-Clock Timescale Separation:** Never couple daily observation to daily behavioral mutation. Fast clock (`daily`) handles hygiene + hard-breakage shutoffs only; medium clock (`weekly`) filters multi-week persistence (`>= 3` start days, `>= 2` ISO weeks, active `<= 14d`, auto-decay after `21d` quiet) and runs offline paired counterfactual replay; slow clock (`bi-weekly`, `14d`) publishes `0–3` decision-grade Evolution Packets.
2. **Offline Paired Counterfactual Replay (`drift ≡ 0`):** Every candidate must prove itself on frozen historical traces (`K` real failures fixed + `0 / M` healthy regressions) inside the Ring-0 host daemon (`RunHiddenGatePrompt` with hooks ON + `internal_gates/<id>.json` zero-tool isolation, bounded weekly budget) before ever reaching the user.
3. **Structural Substrates First:** Prioritize durable fixes (**CLI/Hook > Compiled Script > Routing/Config > Installed Skill Refactor**) and demote `<!-- rsi:rule -->` prompt bullets to a strict last resort gated by Critic-1 v2 (`>= 28` CI anchors at `100%`) and `IsInstalledOrActiveSkill`.
4. **Pure `SIGN` Lane & Decision-Grade Feedback:** Ring-2/Evolution items never enter `Needs Me -> SIGN` (`Counts.S` stays strictly reserved for Ring-0 trust pins and irreversible external actions). Every Evolution Packet clearly answers **What action**, **Why (multi-week persistence + recognizable session receipts)**, and **Expected benefit (human units backed by offline replay + 30d burn-in stability lock)**.
5. **Ring-0 TCB, Lock-Order & Zero-Dep Hygiene (`H2-B`, `H4-A`, `H5-C`, `H5-G`):** Pure Go stdlib (`0` external deps), Ring-0 TCB protection over `governance.go`/`replay.go`/`evolution.go`, acyclic `cmd/hq` daemon hook wiring (no `kernel -> rsi` import), `RankMemory (78)` released before `RankOutbox (60)` or `SnapshotVault`, and automatic cleanup of legacy zombie hypotheses, phantom overlays, and `10.1 MB` observation bloat.

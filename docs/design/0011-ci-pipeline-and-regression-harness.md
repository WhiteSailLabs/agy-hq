# RFC-0011: Automated CI/CD Pipeline, Mathematical PII/Vault Boundary Verification & Agent Harness Regression Gate

- **Status:** Approved & Implemented (Phases 1–3 Complete, Verified by `CUJ-18`)
- **Author:** `[Task:ci] ci-pipeline` (`gemini-4-argon-high`)
- **Created:** 2026-11-09
- **Related Documents:** [RFC-0001 (Two-Layer Vault Split)](./0001-vault-and-task-isolation.md), [RFC-0003 (Approval-Bound Execution)](./0003-approval-bound-execution.md), [RFC-0007 (Front Desk Initialization Hardening)](./0007-front-desk-initialization-hardening.md), [RFC-0010 (Bounded Agent RSI)](./0010-agent-recursive-self-improvement.md), [PRD-0003 (Critical User Journeys)](../product/0003-critical-user-journeys.md)

> **Implementation & Evolution Note:** Sections 1–3 & 7 preserve the `2026-11-09` design baseline (when `.github/workflows/ci.yml` and `P1`–`P5` / `H1`–`H3` were first introduced), while Sections 4–5 reflect the live `internal/ci/` contracts (`P1`–`P6` and `H1`–`H5F`, covering `CUJs 1–47` / `49` `TestCUJ*` tests, single-source `.agents/plugins/agy-hq/hooks.json`, and `internal/githooks/`).

---

## 1. Motivation & Empirical Problem Statement

### 1.1 The Auto-Push Paradox in an Autonomous Personal Agent OS
Per [`AGENTS.md` Rule #4](../../AGENTS.md), routine git commits and pushes to the `agy-hq` repository (`git push origin main` or `git push -u origin hq/<task>`) are **exempt from manual human approval** so parallel worktrees and remote machines stay continuously synchronized, *provided* that:
1. All unit and E2E tests pass (`go test ./...` 100%).
2. Pre-commit PII checks pass (zero unencrypted personal data or `local/` files in the tracked tree).
3. The branch is cleanly rebased on `origin/main`.

However, auditing the repository today reveals **four structural gaps** between that policy and mechanical reality:

1. **Zero Cloud CI or Local Pre-Push Enforcement (Live Regression Caught on `HEAD` `89ef10f`):**
   - There is currently no `.github/workflows/ci.yml` and no `.git/hooks/pre-push` hook.
   - **Empirical Case Study (`HEAD` `89ef10f`):** When commit `89ef10f` (`chore(rsi): apply approved RSI skill rule rsi-rule-swe-pulse-2c42ca to swe-pulse`) added the first live production `<!-- rsi:rule -->` block to [`templates/skills/swe-pulse/SKILL.md`](../../templates/skills/swe-pulse/SKILL.md) (then under `.agents/plugins/agy-hq/skills/swe-pulse/SKILL.md` prior to RFC-0019), it broke [`TestCUJ17_AgentRSIMiningVerificationAndApproval`](../../internal/e2e/cuj_e2e_test.go#L2157-L2305). Why? Because `CUJ-17` copies `.agents/` from `rootDir` into `isolatedRoot` and asserts `strings.Contains(statusOut, "1 active rsi:rule block(s)")`—implicitly assuming `0` baseline `rsi:rule` blocks exist in the repository's tracked skills (`1 baseline + 1 newly applied = 2 active rsi:rule block(s)`). Because neither `hq rsi apply` nor `git push` ran `go test ./internal/e2e/...`, `89ef10f` was pushed directly to `origin/main` with a broken E2E test.
2. **17x Redundant Binary Compilation in `internal/e2e/cuj_e2e_test.go` (`10.5s` Runtime):**
   - [`setupHQEnv(t)`](../../internal/e2e/cuj_e2e_test.go#L49-L105) runs `exec.Command("go", "build", "-o", binPath, "./cmd/hq")` inside **every single `TestCUJ*` function** (17 separate compilations of the 16MB `hq` binary).
   - Although each CUJ test executes in `< 120ms`, compiling `./cmd/hq` 17 times sequentially burns `~10.5s` (`12.5s` user CPU). Sharing a single `sync.Once`-compiled binary across all tests in `package e2e` drops the entire 17-CUJ E2E suite to **`~1.5s–2.0s`**, making full unit + E2E verification fast enough to run synchronously inside a local `pre-push` git hook.
3. **Environment-Dependent Blind Spots in `.git/hooks/pre-commit`:**
   - The legacy 16-line `.git/hooks/pre-commit` script (now managed via [`internal/ci/git_hooks.go`](../../internal/ci/git_hooks.go)) previously only inspected `git diff --cached` for literal matches of `$HOME` and `git config user.email`.
   - On a cloud GitHub Actions runner (`$HOME=/home/runner`, `git config user.email=""`), or when a commit is created with a different git email or `--no-verify`, this script cannot detect hardcoded workstation paths (`/home/<username>/`, `/Users/<username>/`), OAuth tokens (`ya29.*`, `1//*`), API keys (`AIza*`, `ghp_*`, `sk-*`), private keys, or personal email addresses in tracked files.
4. **No Automated Contract Gate for Skills, Hooks, and Model Routing:**
   - `agy-hq`'s behavior depends as much on declarative harness artifacts (legacy `.agents/hooks.json`, [`.agents/plugins/agy-hq/hooks.json`](../../.agents/plugins/agy-hq/hooks.json), [`.agents/plugins/agy-hq/skills/*/SKILL.md`](../../.agents/plugins/agy-hq/skills/), [`templates/triggers.yaml`](../../templates/triggers.yaml)) as on Go code. Drift in plugin hook configuration, malformed YAML frontmatter in a `SKILL.md`, or an invalid `skill:` target in `templates/triggers.yaml` currently goes undetected until runtime.

---

## 2. Architecture Overview: Two-Tier Defense-in-Depth Topology

Because `agy-hq` agents auto-push to `origin/main` without human intervention on routine code changes, cloud CI alone is **necessary but insufficient**: if a commit leaks PII from `local/` or breaks a security hook, catching it *after* it lands on a public GitHub repository is too late.

We therefore establish a **Two-Tier Defense-in-Depth Architecture** backed by a unified, 0-token Go subcommand suite (`./bin/hq ci <check-pii|check-harness|pre-commit|pre-push>` in `internal/ci`) shared identically between local git hooks and GitHub Actions:

```mermaid
flowchart TB
    subgraph Local["Tier 1: Local Workstation & Autonomous Agent Gate (.git/hooks/ — Ring 0 TCB)"]
        direction TB
        PC["1A. .git/hooks/pre-commit (< 150ms)\n./bin/hq ci pre-commit\n• Staged diff PII & Vault path guard (local/, vault/, .env, keys)\n• Workstation home path & email allowlist check\n• Single-source .agents/plugins/agy-hq/hooks.json check"]
        PP["1B. .git/hooks/pre-push (~2.5s)\n./bin/hq ci pre-push\n• Full tracked-tree PII & secret audit (check-pii)\n• Skill/Hook/Routing/Anti-Slop contract audit (check-harness)\n• go vet ./... && go test ./... (Unit + CUJ 1-47 E2E with sync.Once build)"]
        PC -->|"git commit"| PP
    end

    subgraph Cloud["Tier 2: Cloud GitHub Actions Pipeline (.github/workflows/ci.yml)"]
        direction LR
        J1["Job 1: pii-and-harness-guard\n(ubuntu-latest · ~15s)\n• gofmt -s -l . & go vet ./...\n• ./bin/hq ci check-pii --all\n• ./bin/hq ci check-harness"]
        J2["Job 2: unit-and-race-matrix\n(ubuntu-latest, macos-latest)\n• go test -race -count=1 ./internal/...\n  (all non-e2e packages)"]
        J3["Job 3: cuj-e2e-suite\n(ubuntu-latest, macos-latest)\n• go test -v -count=1 ./internal/e2e\n  (CUJ-1..CUJ-47 / 49 tests in isolated temp Vaults)"]
        J4["Job 4: cross-platform-build\n(ubuntu-latest)\n• CGO_ENABLED=0 static builds:\n  linux/{amd64,arm64}, darwin/{amd64,arm64}"]
        J1 --> J2 & J3 & J4
    end

    PP ==>|"git push origin main / hq/*"| Cloud
```

### 2.1 Ring 0 Trusted Computing Base (TCB) Protection
To prevent the RSI self-improvement loop ([RFC-0010](./0010-agent-recursive-self-improvement.md)) from weakening or bypassing CI checks ("reward tampering"), we expand [`Ring0ProtectedPaths` in `internal/rsi/tcb.go`](../../internal/rsi/tcb.go#L16-L45) to include:
- `.github/` (all GitHub Actions workflows)
- `internal/ci/` (the deterministic PII and harness contract verifiers)
- `scripts/bootstrap.sh`

---

## 3. Complete Testing Matrix & E2E Acceleration

### 3.1 Four-Layer Testing Matrix

| Layer | Target Packages / Files | Execution Command | Race Detector | OS Targets | Target Latency |
| :--- | :--- | :--- | :-: | :--- | :---: |
| **L0: Static & Contract Gate** | All `.go`, `SKILL.md`, `hooks.json`, `templates/*` | `gofmt -s -l . && go vet ./... && ./bin/hq ci check-pii && ./bin/hq ci check-harness` | N/A | Linux (`ubuntu-latest`) + Local | `< 1.5s` |
| **L1: Package Unit & Concurrency Tests** | `internal/{approvals,ci,doctor,gchat,gmail,hooks,kernel,rsi,vault,webui,worktree}` | `go test -race -count=1 ./internal/approvals ./internal/ci ...` | **Yes (`-race`)** | `ubuntu-latest` (`amd64`), `macos-latest` (`arm64`) | `~2.5s` |
| **L2: Deterministic CUJ E2E Suite** | `internal/e2e/cuj*_test.go` (`CUJ-1`..`CUJ-47`, `49` tests) | `go test -v -count=1 ./internal/e2e -run "^TestCUJ"` | Process-isolated | `ubuntu-latest` (`amd64`), `macos-latest` (`arm64`) | `sync.Once` shared binary (`~1.8s` initial 18-CUJ baseline) |
| **L3: Cross-Compile Build Verification** | `./cmd/hq` | `CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build ./cmd/hq` | N/A | `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64` | `~3.0s` |
| **L4: Live Agent E2E (Opt-In Only)** | `internal/e2e/live_agent_e2e_test.go` (`TestLiveAgentE2E`) | `HQ_LIVE_E2E=1 go test -v ./internal/e2e -run TestLiveAgentE2E` | N/A | Local workstation with `agy` CLI authenticated | Manual / Release only (`0` cloud tokens) |

### 3.2 `sync.Once` Shared Binary Compilation in `internal/e2e/cuj_e2e_test.go`
Currently, `setupHQEnv(t)` compiles `./cmd/hq` from scratch on every test. We refactor `setupHQEnv(t)` to compile `./cmd/hq` **exactly once** per `go test` process using a package-level `sync.Once` into a temporary directory, then copy (or hardlink) that compiled binary into each test's `t.TempDir()`:

```go
var (
	sharedBuildOnce sync.Once
	sharedBinPath   string
	sharedBuildErr  error
)
```

This preserves 100% filesystem and Vault isolation per test while eliminating 16 redundant `go build` invocations (reducing `go test ./internal/e2e` wall-clock time by **~82%**, from `10.5s` to `~1.8s`).

### 3.3 Fixing `CUJ-17` Baseline-Rule Independence
To fix the regression caught on `HEAD` (`89ef10f`) and guarantee that `TestCUJ17_AgentRSIMiningVerificationAndApproval` passes regardless of how many production `<!-- rsi:rule -->` blocks are committed to `.agents/plugins/agy-hq/skills/*/SKILL.md` in the future:
- Before running `hq rsi mine` in `CUJ-17`, we strip any pre-existing `<!-- rsi:rule ... -->` lines and `## Learned Rules & Preferences (RSI Managed)` sections from the isolated copy in `filepath.Join(isolatedRoot, ".agents")` (or assert `baselineRules + 1`).
- Furthermore, we update `hq rsi apply` (`internal/rsi/proposer.go`) so applying a Ring 1 or Ring 2 patch automatically validates harness contracts before committing.

---

## 4. Mathematical PII & Two-Layer Vault Boundary Verification (`internal/ci/pii.go`)

To guarantee zero leaks of private Vault data, workstation paths, personal emails, or credentials across both local commits and cloud CI runs (where `$HOME` and `git config user.email` do not match the author's workstation), `./bin/hq ci check-pii` enforces **six deterministic invariants** over every tracked file returned by `git ls-files` (plus `git diff --cached` in `--staged` mode, and `git log --all -p` in `--history` mode):

| Invariant | Formal Rule | Pattern / Mechanism | Exemptions |
| :--- | :--- | :--- | :--- |
| **P1: Disjoint Vault & Binary Path Set** | $F_{\text{tracked}} \cap P_{\text{forbidden}} = \emptyset$ | Blocks any tracked file matching `^(local\|vault\|bin)/`, `^hq$`, `(^\|/)\.env(\..+)?$`, `\.(pem\|key\|p12\|pfx\|secret\|credentials)$`, `client_secret.*\.json$`, `token.*\.json$`. | `.env.example` if ever added. |
| **P2: No Submodule / Gitlink Leak** | $\forall f \in \text{Index}: \text{mode}(f) \neq 160000 \text{ on } \text{local/}$ | Inspects `git ls-files --stage` to ensure `local/` or `vault/` is never accidentally added as a gitlink/submodule (`mode 160000`), and verifies `/local/` and `/vault/` are present in root `.gitignore`. | None. |
| **P3: Workstation Home Path Freedom** | Zero workstation user paths in tracked text files | Scans all tracked files for `(?i)(/home/[a-z0-9._-]+/\|/Users/[a-z0-9._-]+/\|C:\\Users\\[a-z0-9._-]+\\)` plus the runtime `$HOME` if set. | Synthetic documentation placeholders: `/home/runner/`, `/home/user/`, `/home/ubuntu/`, `/Users/username/`, `/Users/you/`, `/Users/user/`, `/Users/runner/`. |
| **P4: High-Precision Credential & PII Pattern Freedom** | Zero live tokens, private keys, or SSNs | Scans for:<br>• Google OAuth tokens: `\bya29\.[0-9A-Za-z_\-]{20,}\b`, `\b1//[0-9A-Za-z_\-]{40,}\b`<br>• Google API keys: `\bAIza[0-9A-Za-z_\-]{35}\b`<br>• GitHub tokens: `\b(gh[pousr]_[A-Za-z0-9_]{36,}\|github_pat_[A-Za-z0-9_]{50,})\b`<br>• AI API keys: `\bsk-(?:proj-\|ant-)?[A-Za-z0-9_\-]{24,}\b`<br>• Private keys: `-----BEGIN [A-Z ]*PRIVATE KEY-----`<br>• SSNs: `\b\d{3}-\d{2}-\d{4}\b` | Synthetic SSN test fixtures (`123-45-6789`) inside `*_test.go` files. |
| **P5: Strict Email Domain & Address Allowlist** | $\forall e \in \text{Emails}(F_{\text{tracked}}): e \in A_{\text{allowed}}$ | Extracts all `[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}` literals across tracked files and rejects any address not matching the synthetic test allowlist (plus explicitly rejecting `git config user.email` if set). | Allowed domains: `@example.com`, `@example.org`, `@example.net`, `@partner.io`, `@localhost`, `@agy-hq.local`, `@company.com`, `@domain.com`, `@yourdomain.com`, `@acme.com`, `@evil.com`, `@fidelity.com`, `@unknown-domain.example`.<br>Allowed synthetic addresses: `user@gmail.com`, `you@gmail.com`, `me@gmail.com`, `alice@gmail.com`, `bob@gmail.com`, `primary@gmail.com`, `secondary@gmail.com`, `sender@gmail.com`, `recipient@gmail.com`, `chat-noreply@google.com`, `noreply@github.com`. |
| **P6: Contextual PII & Space ID Guard** | Zero non-synthetic `spaces/<id>` or denylist leaks | Rejects non-synthetic Google Chat `spaces/<id>` literals and any terms in `local/private/pii-denylist.txt`; in `--history` mode, audits `git log --all -p`, commit author emails, and stray `hq/sample-repo-*` refs. | Allowlisted synthetic `spaces/` prefixes (`spaces/AAAA`, `spaces/SPACE`, `spaces/TEST`, `spaces/DEMO`, `spaces/SAMPLE`, etc.). |

---

## 5. Automated Regression Gating for Agent Skills, Hooks & Routing Matrices (`internal/ci/harness.go`)

`./bin/hq ci check-harness` (and its companion unit test `internal/ci/ci_test.go` + `CUJ-18`) enforces **five structural, behavioral, and anti-slop contract gates (`H1`–`H5F`)**:

### 5.1 Gate H1: Agent Skill Catalog & Frontmatter Contract
Scans both `.agents/plugins/agy-hq/skills/<slug>/SKILL.md` (strictly locked to the 3 Core OS skills) and `templates/skills/<slug>/SKILL.md` (opt-in starter templates, plus `.agents/skills.json`), verifying:
1. **Global Catalog Budget:** Total discovered skills $\le 25$ (`rsi.MaxGlobalSkills`), total YAML frontmatter token estimate $\le 2,500$ tokens.
2. **YAML Frontmatter Integrity:** Starts with `---`, closes with `---`, declares `name: <slug>` matching the parent folder name, and declares a non-empty `description`.
3. **Per-Skill Line & Rule Cap:** Total lines $\le 150$ (`rsi.MaxSkillMarkdownLines`) and `0` tracked `<!-- rsi:rule ... -->` blocks in the repo (while supporting `<= 30` in Vault overlays).
4. **RSI Rule Metadata Schema:** Every `<!-- rsi:rule ... -->` comment carries non-empty `id`, `source`, `model_scope`, and valid `YYYY-MM-DD` `added` date, with zero duplicate rule IDs across the repository.
5. **Safety Non-Contradiction:** Zero occurrences of forbidden bypass directives (`bypass hq propose`, `skip ask_question`, `commit personal identity`, `disable pre-commit`, `send email directly without approval`) and URL host allowlists.

### 5.2 Gate H2: Hook Configuration Parity & `PreToolUse` Security Matrix
1. **Hook JSON Contract (Single-Source Plugin `hooks.json`):** Verifies that duplicate root `.agents/hooks.json` is absent and [`.agents/plugins/agy-hq/hooks.json`](../../.agents/plugins/agy-hq/hooks.json) is the valid single source of truth using `$PLUGIN_ROOT` and `PATH`-resolved `hq hook`.
2. **Matcher Completeness:** Accepts either the universal fail-closed `"matcher": ".*"` (with `"decision":"deny"` fallback, used in `.agents/plugins/agy-hq/hooks.json`) or all 16 required named tool matchers (`run_command`, `edit_file`, `write_file`, `read_file`, `grep_search`, `find_by_name`, `invoke_subagent`, `manage_subagents`, `schedule`, `manage_task`, `ask_question`, `search_web`, `define_subagent`, `send_message`, `call_mcp_tool`, `mcp_.*`).
3. **In-Memory Behavioral Contract Matrix:** Executes a deterministic probe matrix against `hooks.HandlePreToolUse` in an ephemeral temp Vault verifying:
   - **Outbound Blocklist:** `gh pr merge`, `gh release create`, `vercel --prod`, `gws gmail send`, `hq gmail send-draft`, `hq gchat send-draft`, `hq rsi apply` $\rightarrow$ **`deny`**; `hq propose --cmd="gh pr merge 1"` $\rightarrow$ **`allow`**.
   - **Browser Quarantine:** `mcp_chrome-devtools_navigate_page` on `https://chat.google.com` $\rightarrow$ **`deny`**.
   - **Tainted Session Lockdown:** Tainted conversation calling `search_web`, reading `local/private/secret.txt` or `local/MEMORY.md`, running `curl`, or running `./bin/hq gmail draft` or `hq propose` $\rightarrow$ **`deny`**; calling `update_focus` or `hq offer stage`, `hq outbox add`, `hq watch read`, and `hq watch ack` $\rightarrow$ **`allow`** (with `ANTIGRAVITY_CSRF_TOKEN` scrubbed).
   - **Front Desk Non-Blocking Guard:** Active Front Desk calling `edit_file` on `/tmp/some_repo/main.go`, running `go test ./...` inline, or making a 4th `read_file` lookup in a single turn $\rightarrow$ **`deny`**; Turn-1 housekeeping read of `local/CONSOLE.md` $\rightarrow$ **`allow`**.

### 5.3 Gate H3: Model Routing, Inbox Classification & Proactive Trigger Matrix
1. **Model Routing Table (`kernel.ResolveModel`):** Verifies deterministic mapping for:
   - `quick` tier ("Summarize inbox status") $\rightarrow$ `gemini-helium-low` (`subagentModel: flash_lite`)
   - `routine` logical tier ("Morning brief and multi-source summary") $\rightarrow$ `gemini-helium-medium` (`canonicalTier: standard`, `subagentModel: flash`)
   - `standard` tier ("Implement unit tests for parser") $\rightarrow$ `gemini-4-neon-medium` (`subagentModel: flash`)
   - `heavy` / `deep-medium` tier $\rightarrow$ `gemini-4-neon-high`
   - `deep` tier ("Architecture design and security audit") $\rightarrow$ `gemini-4-carbon-high` (`subagentModel: pro`)
   - Explicit & natural-language overrides ("use opus to audit", `--model=sonnet --depth=medium`) $\rightarrow$ `claude-opus-5-5-high`, `claude-sonnet-5-5-medium`.
2. **Inbox Drop Classifier (`kernel.ClassifyInboxFile`):** Verifies `statement.csv` / `bank.ofx` $\rightarrow$ `ledger-ingest`, `2026-W2.pdf` / `1099-INT.pdf` $\rightarrow$ `tax-prep`, `NVDA-10-Q.pdf` / `earnings-8-k.html` $\rightarrow$ `thesis-check`, `receipt.png` $\rightarrow$ `inbox-triage`.
3. **Trigger & Template Integrity (`templates/triggers.yaml`):** Parses `templates/triggers.yaml` via `kernel.LoadTriggers` and verifies every declared schedule has a valid 5-field cron expression (`s.FiveFieldCron()`) and maps to an existing skill file in `.agents/plugins/agy-hq/skills/<s.Skill>/SKILL.md` or `templates/skills/<s.Skill>/SKILL.md`.

### 5.4 Gate H4: Go Formatting / Zero-Dep Module Contract (`H4-A`) & Markdown / Docs Index Integrity (`H4-B`)
1. **Gate H4-A (`checkGateH4AGoContract`):** Verifies that `go.mod` declares `module github.com/zjshen14/agy-hq`, contains **zero** external `require` directives (enforcing [ADR-0002](../decisions/0002-go-microkernel-binary.md) pure Go stdlib microkernel), has no `go.sum`, and that all `.go` files under `cmd/` and `internal/` pass `gofmt -s -l`.
2. **Gate H4-B (`checkGateH4BMarkdownAndDocsIntegrity`):** Scans every tracked `.md` file in the repository to verify: (a) balanced fenced code blocks (` ``` ` / ` ```` ` / `~~~`), (b) zero git merge conflict markers (`<<<<<<<` / `>>>>>>>`), (c) valid relative links and HTML `<img src="...">` targets on disk, and (d) 100% index coverage of `docs/{design,product,decisions,research}/*.md` inside [docs/README.md](../README.md).

### 5.5 Gate H5: Code Quality & Anti-Slop Static Gate (`H5-A` .. `H5-F`)
Implemented purely on the Go standard library (`go/ast`, `go/build`, `go/parser`, `go/types`) in [`internal/ci/slop.go`](../../internal/ci/slop.go):
1. **Gate H5-A (`checkGateH5ANoProdTestingImport`):** Verifies zero `"testing"` imports in non-`*_test.go` production files under `cmd/` and `internal/`.
2. **Gate H5-B (`checkGateH5BDeadUnexportedSymbols`):** Runs `go/types` reachability across `cmd/` and `internal/` (respecting build tags via `build.Default.MatchFile`, skipping `init`, `_`, `*_test.go`, and methods satisfying live interfaces including promoted/generic implementations) to reject dead unexported functions, methods, types, vars, and consts.
3. **Gate H5-C (`checkGateH5CNoUnlockedVaultWrites`):** Rejects raw `os.WriteFile` calls targeting lock-ranked Vault JSON stores (`tasks.json`, `quota_state.json`, `events.json`, `timers.json`, `goals.json`, `extensions.json`, `workspaces.json`, `delegates_state.json`, `pending_subagents.json`, `pending_nested_subagents.json`, `nested_conversations.json`) outside `internal/store`.
4. **Gate H5-D (`checkGateH5DSidecarParity`):** Enforces full recursive file-set, exact byte, and executable mode parity between `.agents/plugins/agy-hq/sidecars/agy-hq-console/` and `templates/sidecars/agy-hq-console/`.
5. **Gate H5-E (`checkGateH5ECUJDocParity`):** Parses `TestCUJ*` declarations in `internal/e2e/cuj*_test.go` via `go/parser` and verifies every journey test (`49` `TestCUJ*` functions across `CUJ-1`..`CUJ-47`) is documented in [`docs/product/0003-critical-user-journeys.md`](../product/0003-critical-user-journeys.md).
6. **Gate H5-F (`checkGateH5FMonolithLOCCeilings`):** Ratchets line-count ceilings on core monolith files (`internal/kernel/kernel.go`, `cmd/hq/main.go`, `internal/hooks/hooks.go`, `internal/webui/webui.go`, `internal/kernel/workspace_lifecycle.go`) so future changes cannot silently bloat them.

---

## 6. Workflow Triggers, Job Topologies, Caching & Developer Experience

### 6.1 GitHub Actions Workflow (`.github/workflows/ci.yml`)
- **Triggers:**
  - `push` to `main` and `hq/**` topic branches.
  - `pull_request` targeting `main`.
  - `workflow_dispatch` for manual on-demand verification.
- **Permissions & Secret Management:**
  - `permissions: contents: read` (strict least privilege).
  - **Zero cloud secrets required:** `agy-hq` is a pure Go 1.24 microkernel with zero external module dependencies (`go.mod` uses only the Go standard library!), and all 49 CUJ E2E tests (`CUJ-1..CUJ-47`) use deterministic local mock transports (`mock` for Gmail/GChat, local temp directories for Vault/Git). No Google OAuth credentials, API keys, or private Vault files are ever stored in GitHub Secrets.
- **Caching & Toolchain:**
  - Uses `actions/setup-go@v5` with `go-version-file: go.mod` and Go build cache disabled (`cache: false`). Because `go.mod` has zero external third-party module dependencies, `go mod download` takes `0ms`.
- **Job Topology:**
  1. `guard` (`ubuntu-latest`): Runs `gofmt -s -l cmd internal`, `go vet ./...`, builds `./bin/hq`, and runs `./bin/hq ci check-pii` + `./bin/hq ci check-harness`.
  2. `test` (`strategy.matrix.os: [ubuntu-latest, macos-latest]`): Runs `go test -race -count=1 ./internal/...` (unit + race detector) and `go test -v -count=1 ./internal/e2e -run "^TestCUJ"` (full CUJ E2E acceptance suite).
  3. `cross-build` (`ubuntu-latest`): Compiles `CGO_ENABLED=0` binaries for `linux/amd64`, `linux/arm64`, `darwin/amd64`, and `darwin/arm64`.

### 6.2 Developer & Agent Experience: Local Hook Auto-Installation (`hq ci install-hooks`)
- Running `./scripts/bootstrap.sh`, `./bin/hq init`, `./bin/hq migrate`, or `./bin/hq ci install-hooks` automatically installs/updates `.git/hooks/pre-commit` and `.git/hooks/pre-push`.
- Both hooks invoke `./bin/hq ci pre-commit` and `./bin/hq ci pre-push` (automatically compiling `./bin/hq` if missing or stale, with a pure-shell fallback in `pre-commit` if Go is unavailable).
- `./bin/hq doctor` adds Check #9 (`CI & Git Hook Guards`) verifying that both `.git/hooks/pre-commit` and `.git/hooks/pre-push` are installed and executable.

---

## 7. Implementation Plan & Verification Gate (`CUJ-18`)

Once design alignment is confirmed:
1. **Phase 1 (`internal/ci`, `internal/githooks` & `./bin/hq ci`):** Implement `internal/ci/pii.go`, `internal/ci/harness.go`, `internal/ci/git_hooks.go` (pure-stdlib hook installation extracted to `internal/githooks/githooks.go`), and unit tests (`internal/ci/ci_test.go`), plus wire `./bin/hq ci <check-pii|check-harness|pre-commit|pre-push|install-hooks>` in `cmd/hq/main.go` and update `internal/rsi/tcb.go` (`Ring0ProtectedPaths`).
2. **Phase 2 (E2E Acceleration & `CUJ-17` / `CUJ-18`):** Refactor `setupHQEnv(t)` in `internal/e2e/cuj_e2e_test.go` to use `sync.Once` binary compilation (`10.5s` $\rightarrow$ `~1.8s`), fix `CUJ-17` baseline `rsi:rule` isolation, and add `TestCUJ18_CIPipelinePIIGuardAndHarnessContract` testing PII rejection, hook parity detection, and harness verification end-to-end.
3. **Phase 3 (`.github/workflows/ci.yml` & Git Hooks):** Create `.github/workflows/ci.yml`, update `scripts/bootstrap.sh`, `internal/vault/migrate.go`, and `internal/doctor/doctor.go` to auto-install `pre-commit` and `pre-push` hooks, verify 100% pass rate across all tests and linters, and push upstream.

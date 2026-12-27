package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/doctor"
	"github.com/zjshen14/agy-hq/internal/githooks"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/plugin"
	"github.com/zjshen14/agy-hq/internal/rsi"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/version"
	"github.com/zjshen14/agy-hq/internal/webui"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	if os.Args[1] == "sidecar" {
		runSidecarFastPath(os.Args[2:])
		return
	}
	cliStart := time.Now()

	rootDir, err := vault.ResolveRoot()
	dieIfErr("hq: resolve root", err)
	vaultDir, vaultSource, err := vault.ResolveVaultDirWithSource()
	dieIfErr("hq: resolve vault", err)
	beginCLITelemetry(vaultDir, os.Args[1], cliStart)
	defer finishCLITelemetry(true)
	isPreToolHook := os.Args[1] == "hook" && len(os.Args) >= 3 && (os.Args[2] == "pre-tool" || os.Args[2] == "pre-tool-use")
	if !isPreToolHook {
		kernel.BackfillFrontDeskProjectID(vaultDir)
	}
	registerDreamKernelHooks(rootDir)
	if os.Args[1] != "hook" {
		_ = kernel.RecordLiveLSSession(vaultDir)
		denyIfCallerFailClosed(vaultDir, os.Args[1])
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		fs, asJSON := newJSONFlagSet("version")
		_ = fs.Parse(os.Args[2:])
		if *asJSON {
			printJSON(map[string]interface{}{
				"version":            version.Version,
				"gitCommit":          version.EffectiveCommit(),
				"vaultSchemaVersion": vault.CurrentSchemaVersion,
				"vaultDir":           vaultDir,
				"vaultSource":        vaultSource,
			})
			return
		}
		fmt.Printf("hq v%s (commit %s, vault-schema v%d)\n", version.Version, version.EffectiveCommit(), vault.CurrentSchemaVersion)

	case "vault-path":
		fs, asJSON := newJSONFlagSet("vault-path")
		_ = fs.Parse(os.Args[2:])
		if *asJSON {
			printJSON(map[string]string{
				"vaultDir": vaultDir,
				"source":   vaultSource,
			})
			return
		}
		fmt.Println(vaultDir)

	case "plugin":
		runPluginCLI(rootDir, vaultDir, os.Args[2:])

	case "channel":
		runChannelCLI(rootDir, vaultDir, os.Args[2:])

	case "skill", "skills":
		runSkillCLI(rootDir, vaultDir, os.Args[2:])

	case "init":
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		demo := fs.Bool("demo", false, "Seed synthetic [Sample] ACME 10-Q inbox filing, thesis, tasks, approval, and facts")
		withSample := fs.Bool("with-sample-data", false, "Alias for --demo: seed synthetic [Sample] dataset")
		globalVault := fs.Bool("global-vault", false, "Initialize and register the canonical global Vault (~/.gemini/antigravity/hq/vault)")
		attachPlugin := fs.Bool("attach-plugin", false, "Write .agents/plugins.json and .agents/skills.json in the current directory")
		startersFlag := fs.String("starters", "", "Comma-separated starter skills to install (or 'all')")
		allStarters := fs.Bool("all-starters", false, "Install all available starter skill templates into <vault>/skills/")
		_ = fs.Parse(os.Args[2:])
		if *globalVault {
			if gv, gErr := vault.DefaultGlobalVaultDir(); gErr == nil && gv != "" {
				vaultDir = gv
			}
		}
		templateDir := resolveTemplateDir(rootDir)
		created, err := vault.Init(vaultDir, templateDir)
		dieIfErr("hq init failed", err)
		var starterSlugs []string
		if *allStarters || strings.EqualFold(strings.TrimSpace(*startersFlag), "all") {
			starterSlugs = append(starterSlugs, vault.StarterSkillSlugs...)
		} else if strings.TrimSpace(*startersFlag) != "" {
			starterSlugs = append(starterSlugs, splitCSV(*startersFlag)...)
		}
		for _, slug := range starterSlugs {
			changed, dst, sErr := vault.AddStarterSkill(vaultDir, templateDir, slug, false)
			dieIfErr(fmt.Sprintf("hq init starter skill %q failed", slug), sErr)
			if changed {
				created = append(created, dst+" (--starters)")
			}
		}
		if *globalVault {
			_ = vault.SaveGlobalConfig(vault.GlobalConfig{
				VaultDir:    vaultDir,
				PluginScope: plugin.ScopeProject,
				UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
			})
		}
		if *attachPlugin {
			if wd, wErr := os.Getwd(); wErr == nil && wd != "" {
				if mPath, aErr := plugin.AttachProjectPlugin(wd, ""); aErr == nil && mPath != "" {
					created = append(created, mPath+" (project-scoped plugin)")
				}
				if !vault.IsAgyHQRepo(wd) {
					if sPath, sErr := plugin.AttachProjectVaultSkills(wd, vaultDir); sErr == nil && sPath != "" {
						created = append(created, sPath+" (vault skills)")
					}
				}
			}
		}
		if *demo || *withSample {
			demoSeeded, dErr := vault.SeedDemoData(vaultDir)
			dieIfErr("hq init --demo failed", dErr)
			for _, ds := range demoSeeded {
				created = append(created, ds+" (--demo)")
			}
		}
		if convID := vault.ResolveConversationID(); convID != "" {
			if _, ok := kernel.GetFrontDesk(vaultDir); !ok {
				artDir := vault.ResolveArtifactDir(convID)
				_ = kernel.SetFrontDesk(vaultDir, convID, artDir)
			}
		}
		if vault.IsAgyHQRepo(rootDir) {
			_, _ = githooks.Install(rootDir)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		fmt.Printf("Initialized agy-hq private Vault at %s\n", vaultDir)
		for _, item := range created {
			fmt.Printf("  + %s\n", item)
		}
		fmt.Printf("\n%s\n", kernel.FormatFrontDeskPinTip())

	case "console":
		fs := flag.NewFlagSet("console", flag.ExitOnError)
		_ = fs.Parse(os.Args[2:])
		dieIfErr("hq console sync failed", webui.SyncMarkdownConsole(vaultDir))
		fmt.Printf("Refreshed live HQ Console state and Radar counts (%s)\n", hostpaths.ConsoleSidecarURL(vaultDir))

	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ExitOnError)
		quiet := fs.Bool("quiet", false, "Suppress normal migration output")
		_ = fs.Parse(os.Args[2:])
		templateDir := resolveTemplateDir(rootDir)
		rep, err := vault.Migrate(vaultDir, templateDir)
		dieIfErr("hq migrate failed", err)
		var rsiMig *rsi.OverlayMigrationReport
		if vault.IsAgyHQRepo(rootDir) {
			_, _ = githooks.Install(rootDir)
			if mr, mErr := rsi.MigrateOverlays(rootDir, vaultDir); mErr == nil {
				rsiMig = mr
			}
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if !*quiet {
			fmt.Printf("Vault Schema Migration: v%d -> v%d (snapshotCommitted=%v)\n", rep.PreviousVersion, rep.CurrentVersion, rep.SnapshotCommitted)
			for _, step := range rep.AppliedSteps {
				fmt.Printf("  [step] %s\n", step)
			}
			for _, item := range rep.CreatedItems {
				fmt.Printf("  [new]  %s\n", item)
			}
			for _, key := range rep.AddedConfigKeys {
				fmt.Printf("  [cfg]  added missing top-level key %s\n", key)
			}
			if rsiMig != nil && rsiMig.ExtractedRules > 0 {
				fmt.Printf("  [rsi]  extracted %d legacy tracked rule(s) into Vault overlays (%s)\n", rsiMig.ExtractedRules, strings.Join(rsiMig.UpdatedTargets, ", "))
			}
		}

	case "upgrade":
		runUpgradeCLI(rootDir, vaultDir, os.Args[2:])

	case "doctor":
		fs, asJSON := newJSONFlagSet("doctor")
		strict := fs.Bool("strict", false, "Exit non-zero if any doctor check returns FAIL")
		preflight := fs.Bool("preflight", false, "Run fast pre-swap preflight checks and exit non-zero on FAIL")
		_ = fs.Parse(os.Args[2:])
		var results []doctor.CheckResult
		if *preflight {
			results = doctor.RunPreflight(vaultDir)
		} else {
			results = doctor.RunWithObs(vaultDir, nil)
		}
		if *asJSON {
			printJSON(results)
		} else {
			for _, r := range results {
				fmt.Printf("[%s] %-30s %s\n", r.Status, r.Name, r.Detail)
			}
		}
		if (*strict || *preflight) && doctor.HasFailures(results) {
			os.Exit(1)
		}

	case "status":
		runStatusCLI(vaultDir, os.Args[2:])

	case "hook":
		if len(os.Args) < 3 {
			fatalf("usage: hq hook <session-start|pre-tool|stop>")
		}
		runHookCommandTimed(vaultDir, os.Args[2])

	case "propose":
		runProposeCLI(rootDir, vaultDir, os.Args[2:])

	case "approve":
		runApproveCLI(vaultDir, os.Args[2:])

	case "reject":
		runRejectCLI(vaultDir, os.Args[2:])

	case "worktree":
		runWorktreeCLI(vaultDir, os.Args[2:])

	case "heartbeat":
		runHeartbeatCLI(vaultDir, os.Args[2:])

	case "claim-desk":
		runClaimDeskCLI(vaultDir, os.Args[2:])

	case "release-desk":
		runReleaseDeskCLI(vaultDir)

	case "adopt":
		runAdoptCLI(vaultDir, os.Args[2:])

	case "complete":
		runCompleteCLI(vaultDir, os.Args[2:])

	case "archive":
		runArchiveCLI(vaultDir, os.Args[2:])

	case "reopen":
		runReopenTaskCLI(vaultDir, os.Args[2:])

	case "workspace":
		if code := runWorkspaceCLI(rootDir, vaultDir, os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			os.Exit(code)
		}

	case "spawn":
		runSpawnCLI(rootDir, vaultDir, os.Args[2:])

	case "subagent":
		runSubagentCLI(rootDir, vaultDir, os.Args[2:])

	case "gchat":
		runGChatCLI(rootDir, vaultDir, os.Args[2:])

	case "call":
		runCallCLI(rootDir, vaultDir, os.Args[2:])

	case "daemon", "webui":
		runDaemonCLI(rootDir, vaultDir, os.Args[1], os.Args[2:])

	case "memory":
		runMemoryCLI(rootDir, vaultDir, os.Args[2:])

	case "tasks":
		runTasksCLI(vaultDir, os.Args[2:])

	case "outbox":
		runOutboxCLI(vaultDir, os.Args[2:])

	case "events":
		runEventsCLI(vaultDir, os.Args[2:])

	case "timers":
		runTimersCLI(vaultDir, os.Args[2:])

	case "progress":
		runProgressCLI(vaultDir, os.Args[2:])

	case "exec-sandboxed":
		runExecSandboxedCLI(vaultDir, os.Args[2:])

	case "ideas":
		runIdeasCLI(vaultDir, os.Args[2:])

	case "goals":
		runGoalsCLI(vaultDir, os.Args[2:])

	case "spaces":
		runSpacesCLI(vaultDir, os.Args[2:])

	case "obs":
		runObsCLI(vaultDir, os.Args[2:])

	case "rsi":
		runRSICLI(rootDir, vaultDir, os.Args[2:])

	case "ci":
		runCICLI(rootDir, os.Args[2:])

	case "triggers":
		runTriggersCLI(vaultDir, os.Args[2:])

	case "dispatch":
		runDispatchCLI(vaultDir, os.Args[2:])

	case "extension":
		runExtensionCLI(rootDir, vaultDir, os.Args[2:])

	case "connector":
		runConnectorCLI(vaultDir, os.Args[2:])

	case "connector-driver":
		runConnectorDriverCLI(vaultDir, os.Args[2:])

	case "watch":
		runWatchCLI(vaultDir, os.Args[2:])

	case "reader":
		runReaderCLI(vaultDir, os.Args[2:])

	case "offer":
		runOfferCLI(vaultDir, os.Args[2:])

	case "brief":
		runBriefCLI(vaultDir, os.Args[2:])

	case "delegate":
		runDelegateCLI(vaultDir, os.Args[2:])

	case "pulse", "space", "cancel", "approvals":
		runProactiveV3CLI(vaultDir, os.Args[1], os.Args[2:])
	case "radar":
		runRadarCLI(vaultDir, os.Args[2:])
	case "rules":
		runRulesCLI(vaultDir, os.Args[2:])
	case "research":
		cmdResearch(vaultDir, os.Args[2:])
	case "tz":
		runTimezoneCLI(vaultDir, os.Args[2:])
	case "monitor":
		runMonitorCLI(vaultDir, os.Args[2:])
	case "models":
		runModelsCLI(vaultDir, os.Args[2:])
	case "mobile":
		runMobileCLI(vaultDir, os.Args[2:])
	case "report-problem":
		runReportProblemCLI(vaultDir, os.Args[2:])
	case "findings":
		runFindingsCLI(vaultDir, os.Args[2:])

	case "completion":
		runCompletionCLI(os.Args[2:])

	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`Usage: hq <command> [args]

Commands:
  version [--json]                    Show hq binary SemVer, git commit, and Vault schema version
  vault-path [--json]                 Print the resolved private Vault path and resolution source
  plugin <install|uninstall|status|validate>  Manage project-scoped (default) or --global plugin & hq binary
  skill <list|add|remove>             Manage opt-in Vault user-space skills (<vault>/skills/)
  init [--demo] [--global-vault] [--attach-plugin] [--starters=...|all-starters]  Initialize private Vault
  upgrade [--no-pull]                 Pull latest agy-hq commits, rebuild hq, sync plugin & migrate Vault
  migrate [--quiet]                   Run non-destructive Vault schema & template migrations
  doctor [--json]                     Check Antigravity sandbox, CLI, plugin sync, and Vault health
  status [--quiet] [--json]           Show pending approvals and active worktrees
  tasks [--active|--all|--archive|--kind=|--scope=|--search=]  Query tiered Task Board & cold archive
  tasks <stats|compact|sync-sidebar|pin|unpin>  Task Board telemetry, compaction, sidebar archive sync, and pinning
  goals <list|add|milestone|check-off|wait-on|mark-replied|due|complete|watch|update-leg>  Stateful multi-day goals, counterparty SLAs & live watches
  tz <status|set|clear>               Inspect or override active travel/location timezone (RFC-0031)
  monitor <list|status|add|check|pause|resume|remove>  Deterministic 0-token live-state monitors & corroboration (RFC-0031)
  outbox <add|list|act|resolve|dismiss|snooze|reopen|sweep|eval>  4-tier attention outbox, Needs Me verbs & eval
  pulse <precheck|status|mutes>       Deterministic 0-token proactive pulse loop, mutes & decision execution
  radar <status|refresh|sync-calendar|presence>  Intraday top-of-mind radar & calendar presence cache
  rules <show|add|remove|set-learned> Manage explicit & learned proactive attention rules
  cancel <id-or-scope>                Reverse or undo a recent proactive action (RFC-0027)
  approvals <list|expired|restage|dismiss>  Inspect and restage pending or expired approval proposals
  events <enqueue|list|inspect|retry|drop|dispatch|token>  Durable crash-safe Event Inbox & webhook token
  timers <set|list|cancel>            Durable one-shot Follow-Up & recurring Schedule timers
  triggers <list|pause|resume|fire|remove>   Inspect, pause, resume, fire, or remove schedules/chat crons
  dispatch resolve <skill>            Resolve active core, Vault skill, or RSI overlay rules
  extension <list|lint|enable|disable|refresh|trust|doctor>  Manage companion extension packs & trust hashes
  channel <list|status|test|pause|resume|audit|configure>  Manage Front Desk channel bridges & SHA-256 audit log
  delegate <list|show|validate|configure|test|ack-nudge|audit>  Manage declarative scoped peer delegates (RFC-0026)
  connector <list|lint|migrate|doctor|test|set-spaces>  Manage modular JSON-RPC/CLI connectors & fixtures
  watch <precheck|read|query|ack>     Proactive watcher precheck, tainted read/query, and event ack
  research <verb-id> [-- <args...>]   Daemon-brokered read-only CLI research (ProfileBackgroundReadOnly)
  reader <open|mint-token>            Open a dedicated quarantined reader or mint a host-only offline token
  offer stage --connector=...         Stage taint-safe outbound offers with participant_lock & /dev/fd/3
  brief <collect|commit|format-quarantined>  Lease-based Morning Brief packet assembly & commit
  console [sync|open]                 Sync or open the live HQ Console (Web UI / Sidecar)
  mobile <setup|enable|disable|status|pair|devices|revoke>  Guided mobile Live Console setup & Passkey pairing (optional, host-TTY only)
  sidecar console                     Run native Go stdio JSON-RPC console sidecar
  progress <save|show|list|archive>   Structured cross-run & pre-compaction task checkpoints
  exec-sandboxed [--net-isolated] -- <cmd>  Execute subprocess inside OS credential sandbox
  ideas <list|promote|snooze|dismiss> Triage non-interrupting proactive suggestions
  spaces <list|active|pin|hide|auto>  Manage schedule-aware Console Spaces
  space <create|list|show|build|refresh|sync-goal|note|export-artifact|export>  Persistent interactive Living Spaces (RFC-0027)
  obs <tokens|top|inspect|anomalies|budget|reconcile|metrics|latency>  Token, prefix cache, latency & context observability
  models [list|pin|unpin] [--json]    Inspect live Antigravity models, 7d cache hit rates & Vault tier pins
  memory <status|topics|add-fact|prune-fact|forget|entities|add-entity|lookup|profile|dream|dream-plan|dream-stage|compact|verify-transcript|commit>  4-layer living memory engine
  rsi <mine|record-correction|hypothesize|calibrate|verify|probes|record-probe|propose|apply|stage-nightly|eval|ablate|export|migrate-overlays|status>  Two-Tier 4-Stage Agent Recursive Self-Improvement engine
  ci <check-pii|check-harness|scrub-history|pre-commit|pre-push|install-hooks>  CI/CD PII & Harness verification
  completion <bash|zsh|fish>          Print a shell completion script for hq
  heartbeat [--dry-run]               Run 0-token gatekeeper pre-check and inbox router once
  daemon [install|uninstall|status]   Run or manage the HQ Console background daemon service
  webui [--addr=127.0.0.1:4242] [--no-heartbeat] [--read-only]  Start interactive Web UI Console & Antigravity Sidecar
  hook <session-start|pre-tool|stop>  Antigravity hooks.json handlers
  propose --type=... --summary=... --cmd=...  Stage an outbound action for 1-tap approval
  approve <id> [--sha256=<prefix>]    Verify SHA-256 and deterministically execute proposal
  reject <id> [--reason=...] [--dismiss] [--tombstone]  Reject (or dismiss/tombstone) a pending proposal
  worktree <add|list|attach|remove|prune>  Manage isolated git worktrees & prune merged orphans in <vault>/worktrees/
  workspace <providers|list|create|adopt|status|handoff|unbind|remove|own|prune>  Manage pluggable provider workspaces (RFC-0025)
  gchat <init|accounts|login|logout|restore-session|spaces|search|read-quarantined|draft|propose|send-draft|precheck|triage-result>  Layer 1 Google Chat primitives & sidecar precheck
  call <init|use|voice|setup|doctor|propose|status|transcript|listen|steer|takeover|hangup>  Gemini Live voice-call bridge (RFC-0034)
  spawn --task=<slug> [--tier=quick|routine|standard|heavy|deep-medium|deep] --prompt="..."  Spawn a dedicated Task Conversation in an isolated worktree
  subagent --role="..." [--tier=...] [--model=...] --prompt="..."  Spawn a nested child subagent under the current conversation
  complete <task-slug-or-conv-id>     Mark an active task as completed
  archive <task-slug-or-conv-id>      Archive a completed task conversation
  reopen <task-slug-or-conv-id>       Reopen an archived task conversation (recalls from cold archive if needed)
  adopt --conv=<id> --task=<slug>     Adopt an existing conversation (or demote Front Desk to a Task)
  claim-desk --conv=<id>              Claim the single active [HQ] Front Desk intake lease
  release-desk                        Release Front Desk lease so next new conversation claims it`)
}

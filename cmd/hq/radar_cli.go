package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func init() {
	kernel.RegisteredPresenceSuppressed = radar.ShouldSuppressRoutineSchedule
	outbox.RegisteredEditorialGate = evaluateStageCEditorialGate
}

func evaluateStageCEditorialGate(ctx context.Context, vaultDir string, item outbox.OutboxItem, now time.Time) outbox.EditorialGateDecision {
	cfg := proactive.LoadConfig(vaultDir)
	learned := proactive.LoadLearnedRules(vaultDir)
	det := proactive.EvaluateDeterministicGate(item, learned, cfg, now)
	if !cfg.EditorialGateEnabled {
		return det
	}
	// Deterministic critical/corroborated-deadline/goal passes stay 0-token; call LS gate only for borderline items.
	if det.Reason == "critical_untainted" || det.Reason == "corroborated_deadline_lt_24h" {
		return det
	}
	tom := radar.LoadTopOfMind(vaultDir)
	var labels []string
	for i, ft := range tom.Topics {
		if i >= 5 {
			break
		}
		labels = append(labels, ft.Label)
	}
	explicit := proactive.LoadExplicitRules(vaultDir)
	prompt := proactive.BuildEditorialGatePrompt(item, labels, explicit, learned)
	reply, err := kernel.RunHiddenGatePrompt(ctx, vaultDir, prompt, cfg.MaxDailyGateCalls, now)
	if err != nil {
		return det
	}
	if parsed, ok := proactive.ParseEditorialGateJSON(reply); ok {
		return parsed
	}
	return det
}

func runRadarCLI(vaultDir string, args []string) {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	now := time.Now()
	switch sub {
	case "status":
		denyIfCallerTainted(vaultDir, "radar status")
		fs := flag.NewFlagSet("radar status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		tom := radar.LoadTopOfMind(vaultDir)
		pres := radar.LoadPresence(vaultDir)
		cfg := radar.LoadConfig(vaultDir)
		ooo, oooReason := radar.IsOOO(vaultDir, now)
		idle := radar.IsIdle(pres, now, cfg.IdleAfter)
		if *asJSON {
			printJSON(map[string]interface{}{
				"top_of_mind": tom,
				"presence":    pres,
				"idle":        idle,
				"ooo":         ooo,
				"ooo_reason":  oooReason,
			})
			return
		}
		fmt.Printf("Radar: topics=%d updated=%s idle=%v ooo=%v quiet_streak=%d last_human=%s\n",
			len(tom.Topics), tom.UpdatedAt, idle, ooo, pres.QuietStreak, pres.LastHumanActivityAt)
		for _, t := range tom.Topics {
			fmt.Printf("  - [%.0f] %s (%s) tokens=%s\n", t.Weight, t.Label, t.Source, strings.Join(t.Tokens, ","))
		}

	case "refresh":
		denyIfCallerTainted(vaultDir, "radar refresh")
		fs := flag.NewFlagSet("radar refresh", flag.ExitOnError)
		skipOutbound := fs.Bool("skip-outbound", false, "Skip connector outbound_signals refresh")
		forceOutbound := fs.Bool("force-outbound", false, "Force connector outbound_signals refresh ignoring TTL")
		dryRun := fs.Bool("dry-run", false, "Compute without writing top_of_mind.json or presence.json")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		ctx, cancel := context.WithTimeout(context.Background(), watcher.BatchPrestageTimeout)
		defer cancel()
		rep, err := radar.RefreshTopOfMind(ctx, vaultDir, radar.RefreshOptions{
			Now:               now,
			AllowDesktopScope: connector.HasActiveDesktopPluginScope(vaultDir),
			SkipOutbound:      *skipOutbound,
			ForceOutbound:     *forceOutbound,
			DryRun:            *dryRun,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq radar refresh failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		fmt.Printf("Radar refreshed: topics=%d journal_turns=%d skipped_turns=%d outbound_refreshed=%v last_human=%s\n",
			rep.TopicCount, rep.JournalTurnsUsed, rep.JournalTurnsSkipped, rep.OutboundRefreshed, rep.LastHumanActivityAt)

	case "sync-calendar":
		denyIfCallerTainted(vaultDir, "radar sync-calendar")
		fs := flag.NewFlagSet("radar sync-calendar", flag.ExitOnError)
		desktopOnly := fs.Bool("desktop-only", false, "Query only calendar connectors requiring a desktop session")
		force := fs.Bool("force", false, "Refresh even if calendar_cache.json is within TTL")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		allowDesktop := *desktopOnly || connector.HasActiveDesktopPluginScope(vaultDir)
		ctx, cancel := context.WithTimeout(context.Background(), watcher.BatchPrestageTimeout)
		defer cancel()
		rep, err := radar.SyncCalendarCache(ctx, vaultDir, radar.CalendarSyncOptions{
			Now:               now,
			AllowDesktopScope: allowDesktop,
			DesktopOnly:       *desktopOnly,
			Force:             *force,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq radar sync-calendar failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		fmt.Printf("Calendar sync: synced=%v slots=%d accounts=%d skipped=%s\n",
			rep.Synced, rep.SlotCount, rep.AccountsQueried, rep.SkippedReason)

	case "presence":
		denyIfCallerTainted(vaultDir, "radar presence")
		fs := flag.NewFlagSet("radar presence", flag.ExitOnError)
		record := fs.String("record", "", "Optional activity source to record (console|approval|channel_reply|hook)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		var pres radar.PresenceState
		if strings.TrimSpace(*record) != "" {
			var err error
			pres, err = radar.RecordHumanActivity(context.Background(), vaultDir, *record, now)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hq radar presence failed: %v\n", err)
				os.Exit(1)
			}
		} else {
			pres = radar.LoadPresence(vaultDir)
		}
		if *asJSON {
			printJSON(pres)
			return
		}
		fmt.Printf("Presence: last_human=%s source=%s quiet_streak=%d next_sweep=%s samples=%d\n",
			pres.LastHumanActivityAt, pres.LastActivitySource, pres.QuietStreak, pres.NextSweepAfter, len(pres.WeekdayStartMinutes))

	default:
		fmt.Fprintf(os.Stderr, "unknown radar subcommand %q (expected status, refresh, sync-calendar, presence)\n", sub)
		os.Exit(1)
	}
}

var reStrictRulesB64 = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)

func runRulesCLI(vaultDir string, args []string) {
	sub := "show"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	switch sub {
	case "show":
		denyIfCallerTainted(vaultDir, "rules show")
		fs := flag.NewFlagSet("rules show", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		exp := proactive.LoadExplicitRules(vaultDir)
		lrn := proactive.LoadLearnedRules(vaultDir)
		if *asJSON {
			printJSON(map[string]string{
				"explicit": exp,
				"learned":  lrn,
			})
			return
		}
		fmt.Println("=== memory/rules/explicit.md ===")
		fmt.Print(exp)
		if !strings.HasSuffix(exp, "\n") && exp != "" {
			fmt.Println()
		}
		fmt.Println("=== memory/rules/learned.md ===")
		fmt.Print(lrn)
		if !strings.HasSuffix(lrn, "\n") && lrn != "" {
			fmt.Println()
		}

	case "add":
		_, isTainted, isAuto, isSubagent := callerTrustState(vaultDir)
		if isTainted || isAuto || isSubagent {
			fmt.Fprintln(os.Stderr, "hq rules add blocked (PR-4): only untainted interactive sessions may edit memory/rules/explicit.md")
			os.Exit(1)
		}
		fs := flag.NewFlagSet("rules add", flag.ExitOnError)
		focus := fs.String("focus", "", "Add a `Focus on: <text>` rule")
		avoid := fs.String("avoid", "", "Add an `Avoid: <text>` rule")
		_ = fs.Parse(rest)
		kind, text := "", ""
		if strings.TrimSpace(*focus) != "" {
			kind, text = "focus", *focus
		} else if strings.TrimSpace(*avoid) != "" {
			kind, text = "avoid", *avoid
		}
		if kind == "" {
			fmt.Fprintln(os.Stderr, "usage: hq rules add --focus=\"...\" | --avoid=\"...\"")
			os.Exit(1)
		}
		if _, err := proactive.AddExplicitRule(vaultDir, kind, text); err != nil {
			fmt.Fprintf(os.Stderr, "hq rules add failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Added %s rule to memory/rules/explicit.md\n", kind)

	case "remove":
		_, isTainted, isAuto, isSubagent := callerTrustState(vaultDir)
		if isTainted || isAuto || isSubagent {
			fmt.Fprintln(os.Stderr, "hq rules remove blocked (PR-4): only untainted interactive sessions may edit memory/rules/explicit.md")
			os.Exit(1)
		}
		fs := flag.NewFlagSet("rules remove", flag.ExitOnError)
		match := fs.String("match", "", "Case-insensitive substring matching rule line(s) to remove")
		_ = fs.Parse(rest)
		n, err := proactive.RemoveExplicitRule(vaultDir, *match)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rules remove failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Removed %d rule line(s) from memory/rules/explicit.md\n", n)

	case "set-learned":
		callerConv, isTainted, _, _ := callerTrustState(vaultDir)
		if isTainted || callerConv == "" || !kernel.IsSleepConsolidateAutoAttempt(vaultDir, callerConv) {
			fmt.Fprintln(os.Stderr, "hq rules set-learned blocked (PR-4): only `sleep-consolidate` may update memory/rules/learned.md")
			os.Exit(1)
		}
		fs := flag.NewFlagSet("rules set-learned", flag.ExitOnError)
		bodyB64 := fs.String("body-b64", "", "Strict base64-encoded tighten-only rules body (<= 2,500 bytes decoded)")
		_ = fs.Parse(rest)
		rawB64 := strings.TrimSpace(*bodyB64)
		if rawB64 == "" || !reStrictRulesB64.MatchString(rawB64) {
			fmt.Fprintln(os.Stderr, "hq rules set-learned: --body-b64 is required and must contain strictly [A-Za-z0-9+/=]")
			os.Exit(1)
		}
		decoded, err := base64.StdEncoding.DecodeString(rawB64)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rules set-learned: invalid base64: %v\n", err)
			os.Exit(1)
		}
		if err := proactive.SetLearnedRules(vaultDir, string(decoded)); err != nil {
			fmt.Fprintf(os.Stderr, "hq rules set-learned failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Updated memory/rules/learned.md")

	default:
		fmt.Fprintf(os.Stderr, "unknown rules subcommand %q (expected show, add, remove, set-learned)\n", sub)
		os.Exit(1)
	}
}

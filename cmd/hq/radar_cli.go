package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func init() {
	kernel.RegisteredPresenceSuppressed = radar.ShouldSuppressRoutineSchedule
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

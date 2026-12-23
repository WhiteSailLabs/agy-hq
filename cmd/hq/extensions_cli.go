package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/brief"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/findings"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/offer"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/watcher"
	"github.com/zjshen14/agy-hq/internal/webui"
)

func runExtensionCLI(rootDir, vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")

	switch sub {
	case "list":
		fs := flag.NewFlagSet("extension list", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		packs, err := extension.DiscoverPacks(vaultDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq extension list failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(packs)
			return
		}
		if len(packs) == 0 {
			fmt.Println("No companion extension packs discovered.")
			return
		}
		for _, dp := range packs {
			fmt.Printf("- %-24s v%-10s enabled=%-5v trusted=%-5v (%s)\n", dp.ID, dp.Version, dp.Enabled, dp.Trusted, dp.Path)
		}

	case "lint":
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("extension lint", flag.ExitOnError)
		pathFlag := fs.String("path", "", "Path to companion extension pack directory")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		targetDir := strings.TrimSpace(*pathFlag)
		if targetDir == "" && len(pos) > 0 {
			targetDir = pos[0]
		}
		if targetDir == "" {
			targetDir = "."
		}
		warnings, err := extension.LintPack(targetDir)
		if *asJSON {
			out := map[string]interface{}{
				"ok":       err == nil,
				"path":     targetDir,
				"warnings": warnings,
			}
			if err != nil {
				out["error"] = err.Error()
			}
			printJSON(out)
			if err != nil {
				os.Exit(1)
			}
			return
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq extension lint FAILED (%s): %v\n", targetDir, err)
			os.Exit(1)
		}
		fmt.Printf("Extension pack lint PASSED (%s)\n", targetDir)
		for _, w := range warnings {
			fmt.Printf("  [WARN] %s\n", w)
		}

	case "enable":
		denyIfCallerTainted(vaultDir, "extension enable")
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("extension enable", flag.ExitOnError)
		pathFlag := fs.String("path", "", "Optional explicit directory path to companion pack")
		usePackRouting := fs.Bool("use-pack-routing", false, "Opt into pack routing_defaults.tiers")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		if len(pos) == 0 {
			fmt.Fprintln(os.Stderr, "usage: hq extension enable <pack-id> [--path=...] [--use-pack-routing] [--json]")
			os.Exit(1)
		}
		m, err := extension.EnablePack(context.Background(), vaultDir, pos[0], *pathFlag, *usePackRouting)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq extension enable failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(m)
			return
		}
		fmt.Printf("Enabled companion extension pack %s@%s in extensions.json (run '%s extension trust %s' to pin SHA-256 trust)\n",
			m.ID, m.Version, displayHQCmd(rootDir), m.ID)

	case "refresh":
		denyIfCallerTainted(vaultDir, "extension refresh")
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("extension refresh", flag.ExitOnError)
		pathFlag := fs.String("path", "", "Optional explicit source path or symlink to re-resolve (defaults to remembered source_path/path)")
		usePackRouting := fs.Bool("use-pack-routing", false, "Override opt-in for pack routing_defaults.tiers")
		convFlag := fs.String("conv", "", "Optional conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		if len(pos) == 0 {
			fmt.Fprintln(os.Stderr, "usage: hq extension refresh <pack-id> [--path=...] [--use-pack-routing] [--conv=...] [--json]")
			os.Exit(1)
		}
		var routingOverride *bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "use-pack-routing" {
				v := *usePackRouting
				routingOverride = &v
			}
		})
		convID := strings.TrimSpace(*convFlag)
		if convID == "" {
			convID = vault.ResolveConversationID()
		}
		m, prop, bundle, err := extension.RefreshPack(context.Background(), vaultDir, pos[0], *pathFlag, routingOverride, convID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq extension refresh failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{
				"manifest": m,
				"proposal": prop,
				"bundle":   bundle,
			})
			return
		}
		fmt.Printf("Refreshed %s@%s and staged trust proposal %s (sha256:%s)\n", m.ID, m.Version, prop.ID, shortPrefix(prop.SHA256, 12))
		for _, ln := range bundle.SummaryLines {
			fmt.Printf("  %s\n", ln)
		}
		fmt.Printf("  Approve with: %s approve %s --sha256=%s\n", displayHQCmd(rootDir), prop.ID, shortPrefix(prop.SHA256, 12))

	case "disable":
		denyIfCallerTainted(vaultDir, "extension disable")
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("extension disable", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		if len(pos) == 0 {
			fmt.Fprintln(os.Stderr, "usage: hq extension disable <pack-id> [--json]")
			os.Exit(1)
		}
		if err := extension.DisablePack(context.Background(), vaultDir, pos[0]); err != nil {
			fmt.Fprintf(os.Stderr, "hq extension disable failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{"id": pos[0], "enabled": false})
			return
		}
		fmt.Printf("Disabled companion extension pack %s\n", pos[0])

	case "trust":
		denyIfCallerTainted(vaultDir, "extension trust")
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("extension trust", flag.ExitOnError)
		pathFlag := fs.String("path", "", "Optional explicit pack path")
		convFlag := fs.String("conv", "", "Optional conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		targetSpec := "vault"
		if len(pos) > 0 && strings.TrimSpace(pos[0]) != "" {
			targetSpec = strings.TrimSpace(pos[0])
		}
		convID := strings.TrimSpace(*convFlag)
		if convID == "" {
			convID = vault.ResolveConversationID()
		}
		prop, bundle, err := extension.StageTrustProposal(vaultDir, targetSpec, *pathFlag, convID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq extension trust failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{
				"proposal": prop,
				"bundle":   bundle,
			})
			return
		}
		fmt.Printf("Staged extension trust proposal %s for %s (sha256:%s)\n", prop.ID, bundle.Target.SourceID, shortPrefix(prop.SHA256, 12))
		for _, ln := range bundle.SummaryLines {
			fmt.Printf("  %s\n", ln)
		}
		fmt.Printf("  Approve with: %s approve %s --sha256=%s\n", displayHQCmd(rootDir), prop.ID, shortPrefix(prop.SHA256, 12))

	case "apply-trust":
		denyIfCallerTainted(vaultDir, "extension apply-trust")
		fs := flag.NewFlagSet("extension apply-trust", flag.ExitOnError)
		payloadFile := fs.String("payload-file", "", "Path or /dev/fd/3 pipe containing TrustBundle JSON")
		_ = fs.Parse(rest)
		if strings.TrimSpace(*payloadFile) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq extension apply-trust --payload-file=/dev/fd/3")
			os.Exit(1)
		}
		raw, err := os.ReadFile(strings.TrimSpace(*payloadFile))
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq extension apply-trust read failed: %v\n", err)
			os.Exit(1)
		}
		if err := extension.ApplyTrustBundle(vaultDir, raw); err != nil {
			fmt.Fprintf(os.Stderr, "hq extension apply-trust failed: %v\n", err)
			os.Exit(1)
		}
		for _, r := range offer.ValidateLiveOfferContracts(vaultDir) {
			if !r.OK {
				fmt.Fprintf(os.Stderr, "[WARN] broken connector offer contract %s:%s: %s\n", r.Connector, r.Action, r.Detail)
				_, _ = findings.Record(vaultDir, findings.RecordInput{
					Producer:  findings.ProducerHost,
					Category:  "offer_contract",
					Severity:  findings.SeverityCritical,
					Component: "connector:" + r.Connector,
					RuleID:    r.Action,
					Source:    "extension_trust",
					Summary:   fmt.Sprintf("Live connector offer contract %s:%s invalid after trust update: %s", r.Connector, r.Action, r.Detail),
				})
			}
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		fmt.Println("Applied SHA-256 trust bundle to private/trust.json")

	case "doctor":
		fs := flag.NewFlagSet("extension doctor", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		items := extension.DoctorPacks(vaultDir)
		hasFail := false
		for _, it := range items {
			if it.Status == "FAIL" {
				hasFail = true
			}
		}
		if *asJSON {
			printJSON(items)
			if hasFail {
				os.Exit(1)
			}
			return
		}
		for _, it := range items {
			fmt.Printf("[%s] %-28s %s\n", it.Status, it.Name, it.Detail)
		}
		if hasFail {
			os.Exit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown extension subcommand %q (expected list, lint, enable, disable, trust, apply-trust, doctor)\n", sub)
		os.Exit(1)
	}
}

func runConnectorCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")

	switch sub {
	case "list":
		fs := flag.NewFlagSet("connector list", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		conns, err := connector.ListConnectors(vaultDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq connector list failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(conns)
			return
		}
		for _, rc := range conns {
			fmt.Printf("- %-18s fqid=%-22s source=%-14s enabled=%-5v accounts=%d\n",
				rc.ID, rc.FQID, rc.SourceID, rc.Instance.IsEnabled(), len(rc.Instance.Accounts))
		}

	case "lint":
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("connector lint", flag.ExitOnError)
		sourceID := fs.String("source", "vault", "Manifest origin (vault or pack:<id>)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		if len(pos) == 0 {
			fmt.Fprintln(os.Stderr, "usage: hq connector lint <connector.json> [--source=vault|pack:<id>] [--json]")
			os.Exit(1)
		}
		raw, err := os.ReadFile(pos[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq connector lint read failed: %v\n", err)
			os.Exit(1)
		}
		m, lErr := connector.LintManifest(raw, *sourceID)
		if *asJSON {
			out := map[string]interface{}{"ok": lErr == nil, "id": m.ID}
			if lErr != nil {
				out["error"] = lErr.Error()
			}
			printJSON(out)
			if lErr != nil {
				os.Exit(1)
			}
			return
		}
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "hq connector lint FAILED (%s): %v\n", pos[0], lErr)
			os.Exit(1)
		}
		fmt.Printf("Connector manifest lint PASSED: %s (schema v%d)\n", m.ID, m.SchemaVersion)

	case "migrate":
		denyIfCallerTainted(vaultDir, "connector migrate")
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("connector migrate", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		target := "all"
		if len(pos) > 0 && strings.TrimSpace(pos[0]) != "" {
			target = pos[0]
		}
		migrated, err := connector.MigrateLegacyAccounts(context.Background(), vaultDir, target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq connector migrate failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{"target": target, "migrated": migrated})
			return
		}
		if len(migrated) == 0 {
			fmt.Println("No legacy connector accounts found to migrate.")
			return
		}
		for _, m := range migrated {
			fmt.Printf("Migrated %s\n", m)
		}

	case "doctor":
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("connector doctor", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		filter := ""
		if len(pos) > 0 {
			filter = pos[0]
		}
		items := connector.DoctorConnectors(vaultDir, filter)
		hasFail := false
		for _, it := range items {
			if it.Status == "FAIL" {
				hasFail = true
			}
		}
		if *asJSON {
			printJSON(items)
			if hasFail {
				os.Exit(1)
			}
			return
		}
		for _, it := range items {
			fmt.Printf("[%s] %-26s %s\n", it.Status, it.Name, it.Detail)
		}
		if hasFail {
			os.Exit(1)
		}

	case "test":
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("connector test", flag.ExitOnError)
		fixtures := fs.String("fixtures", "", "Directory containing poll.stdout / poll.json / poll.ndjson")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		if len(pos) == 0 || strings.TrimSpace(*fixtures) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq connector test <connector-id> --fixtures=<dir> [--json]")
			os.Exit(1)
		}
		items, err := connector.TestConnectorFixture(vaultDir, pos[0], *fixtures)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq connector test failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(items)
			return
		}
		fmt.Printf("Connector fixture test PASSED (%s): mapped %d NormalizedItem(s)\n", pos[0], len(items))
		for _, it := range items {
			fmt.Printf("  - item=%s thread=%s sender=%s\n", it.ItemID, it.ThreadKey, it.Sender)
		}

	case "apply-offer":
		denyIfCallerTainted(vaultDir, "connector apply-offer")
		fs := flag.NewFlagSet("connector apply-offer", flag.ExitOnError)
		payloadFile := fs.String("payload-file", "", "Path or /dev/fd/3 pipe containing OfferApplyEnvelope JSON")
		_ = fs.Parse(rest)
		if strings.TrimSpace(*payloadFile) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq connector apply-offer --payload-file=/dev/fd/3")
			os.Exit(1)
		}
		raw, err := os.ReadFile(strings.TrimSpace(*payloadFile))
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq connector apply-offer read failed: %v\n", err)
			os.Exit(1)
		}
		allowDesktop := connector.HasActiveDesktopPluginScope(vaultDir)
		out, err := connector.ApplyOfferPayload(context.Background(), vaultDir, raw, allowDesktop)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq connector apply-offer failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(out)

	case "set-spaces":
		denyIfCallerRestricted(vaultDir, "connector set-spaces")
		pos, fl := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("connector set-spaces", flag.ExitOnError)
		acctFlag := fs.String("account", "", "Account alias (defaults to connector default_account)")
		spacesFlag := fs.String("spaces", "", "Comma-separated watch_spaces list (permanent P0 pins when --auto-discover=true)")
		clearFlag := fs.Bool("clear", false, "Clear watch_spaces for the target account")
		autoDiscoverFlag := fs.String("auto-discover", "", "Enable or disable dynamic room discovery via list_spaces (true|false)")
		excludeFlag := fs.String("exclude-spaces", "", "Comma-separated space IDs permanently muted (P3) during dynamic discovery")
		clearExcludesFlag := fs.Bool("clear-excludes", false, "Clear exclude_spaces for the target account")
		maxRoomsFlag := fs.Int("max-rooms", 0, "Per-tick cap on discovered rooms fetched via list_messages (1..20)")
		warRoomMaxFlag := fs.Int("war-room-max-members", 0, "Max members for automatic P0 ad-hoc/war-room tier (1..199)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		hasSpacesUpdate := *clearFlag || strings.TrimSpace(*spacesFlag) != ""
		hasExcludeUpdate := *clearExcludesFlag || strings.TrimSpace(*excludeFlag) != ""
		hasAutoDiscover := strings.TrimSpace(*autoDiscoverFlag) != ""
		hasKnobs := *maxRoomsFlag != 0 || *warRoomMaxFlag != 0
		if len(pos) == 0 || (!hasSpacesUpdate && !hasExcludeUpdate && !hasAutoDiscover && !hasKnobs) {
			fmt.Fprintln(os.Stderr, "usage: hq connector set-spaces <connector-id> [--account=<acct>] [--spaces=<s1,s2,...> | --clear] [--auto-discover=true|false] [--exclude-spaces=<s1,...> | --clear-excludes] [--max-rooms=N] [--war-room-max-members=N] [--json]")
			os.Exit(1)
		}
		connID := strings.TrimSpace(pos[0])
		ic, err := connector.LoadInstance(vaultDir, connID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq connector set-spaces load failed: %v\n", err)
			os.Exit(1)
		}
		acct := strings.TrimSpace(*acctFlag)
		if acct == "" {
			acct = strings.TrimSpace(ic.DefaultAccount)
		}
		if acct == "" && len(ic.Accounts) == 1 {
			for k := range ic.Accounts {
				acct = k
			}
		}
		if acct == "" {
			fmt.Fprintf(os.Stderr, "hq connector set-spaces: --account is required (connector %q has no default_account)\n", connID)
			os.Exit(1)
		}
		acc, ok := ic.Accounts[acct]
		if !ok {
			fmt.Fprintf(os.Stderr, "hq connector set-spaces: account %q not found on connector %q\n", acct, connID)
			os.Exit(1)
		}
		parseSpaceCSV := func(rawCSV string) ([]string, error) {
			var parsed []string
			seen := make(map[string]bool)
			for _, raw := range strings.Split(rawCSV, ",") {
				sp := strings.TrimSpace(raw)
				if sp == "" {
					continue
				}
				if strings.HasPrefix(sp, "-") || strings.HasPrefix(sp, "@") || strings.ContainsAny(sp, " \t\r\n") {
					return nil, fmt.Errorf("invalid space identifier %q", sp)
				}
				if !seen[sp] {
					seen[sp] = true
					parsed = append(parsed, sp)
				}
			}
			return parsed, nil
		}
		if hasSpacesUpdate {
			if *clearFlag {
				acc.WatchSpaces = nil
			} else {
				spaces, pErr := parseSpaceCSV(*spacesFlag)
				if pErr != nil {
					fmt.Fprintf(os.Stderr, "hq connector set-spaces: %v\n", pErr)
					os.Exit(1)
				}
				if len(spaces) == 0 {
					fmt.Fprintln(os.Stderr, "hq connector set-spaces: at least one valid space identifier is required (or pass --clear)")
					os.Exit(1)
				}
				acc.WatchSpaces = spaces
			}
		}
		if hasExcludeUpdate {
			if *clearExcludesFlag {
				acc.ExcludeSpaces = nil
			} else {
				excludes, pErr := parseSpaceCSV(*excludeFlag)
				if pErr != nil {
					fmt.Fprintf(os.Stderr, "hq connector set-spaces: %v\n", pErr)
					os.Exit(1)
				}
				acc.ExcludeSpaces = excludes
			}
		}
		if hasAutoDiscover {
			switch strings.ToLower(strings.TrimSpace(*autoDiscoverFlag)) {
			case "true":
				v := true
				acc.AutoDiscoverSpaces = &v
			case "false":
				v := false
				acc.AutoDiscoverSpaces = &v
			default:
				fmt.Fprintf(os.Stderr, "hq connector set-spaces: --auto-discover must be true or false (got %q)\n", *autoDiscoverFlag)
				os.Exit(1)
			}
		}
		if *maxRoomsFlag != 0 {
			if *maxRoomsFlag < 1 || *maxRoomsFlag > watcher.HardCapMaxRoomsPerPoll {
				fmt.Fprintf(os.Stderr, "hq connector set-spaces: --max-rooms must be between 1 and %d\n", watcher.HardCapMaxRoomsPerPoll)
				os.Exit(1)
			}
			acc.MaxRoomsPerPoll = *maxRoomsFlag
		}
		if *warRoomMaxFlag != 0 {
			if *warRoomMaxFlag < 1 || *warRoomMaxFlag >= 200 {
				fmt.Fprintln(os.Stderr, "hq connector set-spaces: --war-room-max-members must be between 1 and 199")
				os.Exit(1)
			}
			acc.WarRoomMaxMembers = *warRoomMaxFlag
		}
		ic.Accounts[acct] = acc
		if err := connector.SaveInstance(context.Background(), vaultDir, ic); err != nil {
			fmt.Fprintf(os.Stderr, "hq connector set-spaces save failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{
				"connector":            connID,
				"account":              acct,
				"watch_spaces":         acc.WatchSpaces,
				"auto_discover_spaces": acc.IsAutoDiscoverSpaces(),
				"exclude_spaces":       acc.ExcludeSpaces,
				"max_rooms_per_poll":   acc.MaxRoomsPerPoll,
				"war_room_max_members": acc.WarRoomMaxMembers,
			})
			return
		}
		fmt.Printf("Updated %s:%s (watch_spaces=%d, auto_discover=%v, exclude_spaces=%d)\n",
			connID, acct, len(acc.WatchSpaces), acc.IsAutoDiscoverSpaces(), len(acc.ExcludeSpaces))

	default:
		fmt.Fprintf(os.Stderr, "unknown connector subcommand %q (expected list, lint, migrate, doctor, test, apply-offer, set-spaces)\n", sub)
		os.Exit(1)
	}
}

func runConnectorDriverCLI(vaultDir string, args []string) {
	if len(args) == 0 || args[0] != "jsonmap" {
		fmt.Fprintln(os.Stderr, "usage: hq connector-driver jsonmap")
		os.Exit(1)
	}
	if err := connector.RunJSONMapDriverStdio(context.Background(), vaultDir, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "hq connector-driver jsonmap failed: %v\n", err)
		os.Exit(1)
	}
}

func runWatchCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "precheck")

	switch sub {
	case "status":
		fs := flag.NewFlagSet("watch status", flag.ExitOnError)
		connFlag := fs.String("connector", "", "Optional connector ID filter")
		acctFlag := fs.String("account", "", "Optional account alias filter")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		now := time.Now()
		rep, err := watcher.InspectStatus(context.Background(), vaultDir, *connFlag, *acctFlag, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch status failed: %v\n", err)
			os.Exit(1)
		}
		ph := kernel.EvaluatePipelineHealth(vaultDir, now)
		livenessByKey := make(map[string]kernel.ConnectorLivenessRow, len(ph.Connectors))
		for _, row := range ph.Connectors {
			key := strings.ToLower(strings.TrimSpace(row.Connector)) + ":" + strings.ToLower(strings.TrimSpace(row.Account))
			livenessByKey[key] = row
		}
		for i := range rep.Accounts {
			a := &rep.Accounts[i]
			key := strings.ToLower(strings.TrimSpace(a.Connector)) + ":" + strings.ToLower(strings.TrimSpace(a.Account))
			if row, ok := livenessByKey[key]; ok && !row.Healthy {
				a.Healthy = false
				rep.HasWarnings = true
				if detail := strings.TrimSpace(row.Detail); detail != "" && !strings.Contains(a.Warning, detail) {
					if a.Warning != "" {
						a.Warning += "; " + detail
					} else {
						a.Warning = detail
					}
				}
			}
		}
		if !ph.Healthy {
			rep.HasWarnings = true
		}
		if *asJSON {
			printJSON(struct {
				watcher.StatusReport
				PipelineHealth kernel.PipelineHealthReport `json:"pipelineHealth"`
			}{
				StatusReport:   rep,
				PipelineHealth: ph,
			})
			return
		}
		fmt.Printf("Channel Watcher Status (desktopLSReachable=%v, desktopScopeReady=%v, stagedThreads=%d, stagedQueries=%d, stagedBytes=%d):\n",
			rep.DesktopLSReachable, rep.DesktopScopeReady, rep.StagedThreads, rep.StagedQueries, rep.StagedBytes)
		fmt.Printf("Pipeline Health: daemon=%s · dream=%s · breaches=%d — %s\n",
			ph.DaemonState, ph.DreamState, ph.BreachCount, ph.SummaryLine)
		if len(rep.Accounts) == 0 {
			fmt.Println("  No pollable connector accounts configured.")
			return
		}
		for _, a := range rep.Accounts {
			key := strings.ToLower(strings.TrimSpace(a.Connector)) + ":" + strings.ToLower(strings.TrimSpace(a.Account))
			row, hasRow := livenessByKey[key]
			livenessLabel := formatWatchLivenessLabel(row, hasRow, a)
			healthy := a.Healthy && (!hasRow || row.Healthy)
			badge := "WARN"
			if healthy {
				if hasRow && livenessLabel != "HEALTHY" {
					badge = livenessLabel
				} else if !hasRow && strings.HasPrefix(a.LastStatus, "paused") {
					badge = "PAUSED"
				} else {
					badge = "OK"
				}
			} else if hasRow && !row.Healthy && livenessLabel != "" {
				badge = livenessLabel
			}
			polled := a.LastPolledAt
			if polled == "" {
				polled = "never"
			}
			lastOK := a.LastSuccessfulPollAt
			if lastOK == "" {
				lastOK = "never"
			}
			fmt.Printf("  [%s] %s:%s — liveness=%s · status=%s · lastPolled=%s · lastSuccess=%s · acked=%d · poisoned=%d\n",
				badge, a.Connector, a.Account, livenessLabel, a.LastStatus, polled, lastOK, a.AckedCount, a.PoisonedCount)
			if a.Warning != "" {
				fmt.Printf("         warning: %s\n", a.Warning)
			} else if hasRow && strings.TrimSpace(row.Detail) != "" && !healthy {
				fmt.Printf("         detail: %s\n", row.Detail)
			}
		}

	case "manifest":
		fs := flag.NewFlagSet("watch manifest", flag.ExitOnError)
		convFlag := fs.String("conv", "", "Test-only conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		convID, err := taint.ResolveCallerConvID(vaultDir, *convFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch manifest failed: %v\n", err)
			os.Exit(1)
		}
		now := time.Now().UTC()
		openIdx, _ := needsme.BuildOpenCardIndex(vaultDir, now)
		hints := make([]watcher.OpenCardHint, 0, len(openIdx))
		for _, entry := range openIdx {
			hints = append(hints, watcher.OpenCardHint{
				ID:        entry.ID,
				Connector: entry.Connector,
				Account:   entry.Account,
				ThreadKey: entry.ThreadKey,
				Title:     entry.Title,
			})
		}
		manifest, count, err := watcher.BuildWatchManifest(vaultDir, convID, hints, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch manifest failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{
				"convId":   convID,
				"count":    count,
				"manifest": manifest,
			})
			return
		}
		fmt.Print(manifest)

	case "precheck":
		denyIfCallerTainted(vaultDir, "watch precheck")
		fs := flag.NewFlagSet("watch precheck", flag.ExitOnError)
		connFlag := fs.String("connector", "", "Optional connector ID filter")
		acctFlag := fs.String("account", "", "Optional account alias filter")
		desktopOnly := fs.Bool("desktop-only", false, "Poll only connectors with requires_desktop_session=true")
		dryRun := fs.Bool("dry-run", false, "Poll without writing watcher state or enqueuing events")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		allowDesktop := *desktopOnly || connector.HasActiveDesktopPluginScope(vaultDir)
		now := time.Now()
		sum, err := watcher.RunPrecheck(context.Background(), vaultDir, watcher.PrecheckOptions{
			ConnectorFilter:   *connFlag,
			AccountFilter:     *acctFlag,
			DesktopOnly:       *desktopOnly,
			AllowDesktopScope: allowDesktop,
			DryRun:            *dryRun,
			Now:               now,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch precheck failed: %v\n", err)
			os.Exit(1)
		}
		// RFC-0036 P1-4: refresh low-sensitivity prestage queries (e.g., non-pollable gcalendar.freebusy)
		// even when zero pollable desktop connectors exist.
		if *desktopOnly && allowDesktop && !*dryRun {
			qCtx, qCancel := context.WithTimeout(context.Background(), watcher.BatchPrestageTimeout)
			_ = watcher.RefreshStagedQueries(qCtx, vaultDir, true, true, now, "desktop_piggyback")
			_, _ = radar.SyncCalendarCache(qCtx, vaultDir, radar.CalendarSyncOptions{
				Now:               now,
				AllowDesktopScope: true,
				DesktopOnly:       true,
			})
			qCancel()
		}
		if *asJSON {
			printJSON(sum)
			return
		}
		if sum.EnqueuedTotal == 0 && sum.RollupTotal == 0 {
			// Exit 0 with empty stdout when 0 new items so gatekeepers stay silent when idle unless status printed?
			// Print concise human summary only when non-empty or when errors/pauses occurred:
			for _, r := range sum.Results {
				if r.Status != "ok" {
					fmt.Fprintf(os.Stderr, "watch %s:%s -> %s\n", r.Connector, r.Account, r.Status)
				}
			}
			return
		}
		fmt.Printf("Watcher precheck: enqueued=%d, briefRollups=%d\n", sum.EnqueuedTotal, sum.RollupTotal)

	case "read":
		var threadFlags repeatFlag
		var itemFlags repeatFlag
		fs := flag.NewFlagSet("watch read", flag.ExitOnError)
		connFlag := fs.String("connector", "", "Connector ID")
		acctFlag := fs.String("account", "", "Optional account alias")
		outboxIDFlag := fs.String("outbox-id", "", "Opaque outbox item ID to resolve (connector, account, thread_key) inside Ring-0 (PR-2b)")
		fs.Var(&threadFlags, "thread", "Thread or item key(s) (repeatable or comma-separated)")
		fs.Var(&itemFlags, "item", "Alias for --thread (repeatable or comma-separated)")
		spawnTok := fs.String("spawn-token", "", "Optional single-use [hq-spawn:<token>]")
		briefTok := fs.String("brief-reader-token", "", "Optional single-use Morning Brief batch reader token (RFC-0040)")
		readerTok := fs.String("reader-token", "", "Optional single-use offline/503 reader token for a fresh chat (RFC-0040)")
		fullFlag := fs.Bool("full", false, "Allow up to 32 KiB body rendering per thread (max 2 --full threads per batch under background_read_only)")
		convFlag := fs.String("conv", "", "Test-only conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		var keys []string
		for _, raw := range append([]string(threadFlags), itemFlags...) {
			keys = append(keys, splitCSV(raw)...)
		}
		var (
			outboxItemID  string
			outboxItemRev int
			minFetchAt    time.Time
		)
		if oid := strings.TrimSpace(*outboxIDFlag); oid != "" {
			if strings.TrimSpace(*connFlag) != "" || len(keys) > 0 {
				fmt.Fprintln(os.Stderr, "hq watch read: --outbox-id cannot be combined with --connector or --thread/--item")
				os.Exit(1)
			}
			item, gErr := outbox.GetByID(vaultDir, oid)
			if gErr != nil {
				fmt.Fprintf(os.Stderr, "hq watch read: unknown outbox item %q: %v\n", oid, gErr)
				os.Exit(1)
			}
			if strings.TrimSpace(item.Connector) == "" || strings.TrimSpace(item.ThreadKey) == "" {
				fmt.Fprintf(os.Stderr, "hq watch read: outbox item %q has no connector/thread target\n", oid)
				os.Exit(1)
			}
			*connFlag = strings.TrimSpace(item.Connector)
			*acctFlag = strings.TrimSpace(item.Account)
			keys = []string{taint.NormThreadKey(*connFlag, item.ThreadKey)}
			outboxItemID = oid
			outboxItemRev = item.Revision
			if outboxItemRev < 1 {
				outboxItemRev = 1
			}
			tsRaw := strings.TrimSpace(item.SourceEventAt)
			if tsRaw == "" {
				tsRaw = strings.TrimSpace(item.UpdatedAt)
			}
			if ts, pErr := time.Parse(time.RFC3339, tsRaw); pErr == nil {
				minFetchAt = ts
			} else if ts, pErr := time.Parse(time.RFC3339Nano, tsRaw); pErr == nil {
				minFetchAt = ts
			}
		}
		if strings.TrimSpace(*connFlag) == "" || len(keys) == 0 {
			fmt.Fprintln(os.Stderr, "usage: hq watch read (--outbox-id=<id> | --connector=<id> [--account=<acct>] --thread=<t1>[,<t2>...]) [--full] [--spawn-token=...] [--brief-reader-token=...] [--reader-token=...]")
			os.Exit(1)
		}
		resolvedConn := resolveConnectorID(vaultDir, *connFlag)
		resolvedAcct := watcher.ResolveDefaultAccount(vaultDir, resolvedConn, *acctFlag)
		targetKey := ""
		if len(keys) == 1 {
			targetKey = taint.CanonicalThreadAnchor(resolvedConn, resolvedAcct, keys[0])
		}
		extraBatchKeys, resolvedConv, authErr := authorizeSelfTaintRead(vaultDir, *convFlag, "watch", resolvedConn, resolvedAcct, targetKey, outboxItemID, outboxItemRev, keys, *spawnTok, *briefTok, *readerTok)
		if authErr != nil {
			fmt.Fprintf(os.Stderr, "hq watch read failed: %v\n", authErr)
			os.Exit(1)
		}
		fenced, threads, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, *connFlag, *acctFlag, keys, *spawnTok, *convFlag, watcher.ReadItemsOptions{
			BatchKeys:  extraBatchKeys,
			MinFetchAt: minFetchAt,
			Full:       *fullFlag,
		})
		if err != nil {
			var unavail *watcher.WatchStageUnavailableError
			if errors.As(err, &unavail) {
				fmt.Fprintln(os.Stderr, unavail.Error())
				os.Exit(3)
			}
			fmt.Fprintf(os.Stderr, "hq watch read failed: %v\n", err)
			os.Exit(1)
		}
		if outboxItemID != "" && resolvedConv != "" {
			_ = kernel.RecordReaderSeen(vaultDir, resolvedConv, outboxItemID, outboxItemRev, time.Now().UTC())
		}
		if *asJSON {
			payload := map[string]interface{}{
				"fenced":  fenced,
				"threads": threads,
			}
			if len(threads) > 0 {
				payload["thread"] = threads[0]
			}
			printJSON(payload)
			return
		}
		fmt.Print(fenced)

	case "query":
		var kvFlags repeatFlag
		fs := flag.NewFlagSet("watch query", flag.ExitOnError)
		connFlag := fs.String("connector", "", "Connector ID")
		acctFlag := fs.String("account", "", "Optional account alias")
		queryName := fs.String("query", "", "Declared query name (e.g. freebusy)")
		startFlag := fs.String("start", "", "Optional start parameter")
		endFlag := fs.String("end", "", "Optional end parameter")
		fs.Var(&kvFlags, "param", "Repeatable key=value parameter")
		convFlag := fs.String("conv", "", "Test-only conversation ID")
		asJSON := fs.Bool("json", true, "Output JSON")
		_ = fs.Parse(rest)
		if strings.TrimSpace(*connFlag) == "" || strings.TrimSpace(*queryName) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq watch query --connector=<id> [--account=<acct>] --query=<name> [--start=...] [--end=...] [--param=k=v]")
			os.Exit(1)
		}
		params := map[string]string{}
		if *startFlag != "" {
			params["start"] = *startFlag
		}
		if *endFlag != "" {
			params["end"] = *endFlag
		}
		_, _ = parseKVFlags(params, kvFlags, false)
		data, err := watcher.Query(context.Background(), vaultDir, *connFlag, *acctFlag, *queryName, params, *convFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch query failed: %v\n", err)
			os.Exit(1)
		}
		_ = asJSON
		printJSON(data)

	case "ack":
		var items repeatFlag
		var deferItems repeatFlag
		var failItems repeatFlag
		pos, fl := splitArgsWithValueFlags(rest, map[string]bool{
			"item": true, "thread": true, "defer": true, "fail": true,
			"disposition": true, "reason": true, "conv": true,
		})
		fs := flag.NewFlagSet("watch ack", flag.ExitOnError)
		fs.Var(&items, "item", "Item or thread ID(s) to acknowledge (repeatable or comma-separated)")
		fs.Var(&items, "thread", "Alias for --item (thread ID(s) to acknowledge)")
		fs.Var(&deferItems, "defer", "Item or thread ID(s) to defer back to pending (+5m delay, repeatable or comma-separated)")
		fs.Var(&failItems, "fail", "Item or thread ID(s) to mark failed (AttemptCount++ on matched items only, repeatable or comma-separated)")
		ackAll := fs.Bool("all", false, "Acknowledge all leased watcher events bound to the caller conversation (single-item batches only)")
		disposition := fs.String("disposition", "", "Non-outbox ack disposition (noise, fyi, already_handled)")
		reason := fs.String("reason", "", "Reason for ack disposition, --defer, or --fail")
		convFlag := fs.String("conv", "", "Test-only conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(fl)
		var allIDs []string
		if !*ackAll {
			for _, raw := range append([]string(items), pos...) {
				allIDs = append(allIDs, splitCSV(raw)...)
			}
		}
		var allDeferIDs []string
		for _, raw := range deferItems {
			allDeferIDs = append(allDeferIDs, splitCSV(raw)...)
		}
		var allFailIDs []string
		for _, raw := range failItems {
			allFailIDs = append(allFailIDs, splitCSV(raw)...)
		}
		res, err := watcher.AckWithOptions(context.Background(), vaultDir, *convFlag, watcher.AckOptions{
			ItemIDs:     allIDs,
			DeferIDs:    allDeferIDs,
			FailIDs:     allFailIDs,
			All:         *ackAll,
			Disposition: strings.TrimSpace(*disposition),
			Reason:      strings.TrimSpace(*reason),
			FromOutbox:  false,
		}, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch ack failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{
				"acked":         res.Acked,
				"deferred":      res.Deferred,
				"failed":        res.Failed,
				"dropped":       res.Dropped,
				"items":         allIDs,
				"deferredItems": allDeferIDs,
				"failedItems":   allFailIDs,
			})
			return
		}
		if res.Deferred > 0 || res.Failed > 0 || res.Dropped > 0 {
			fmt.Printf("Watcher ack: acked=%d, deferred=%d, failed=%d, dropped=%d\n", res.Acked, res.Deferred, res.Failed, res.Dropped)
			return
		}
		fmt.Printf("Acknowledged %d watcher event(s)\n", res.Acked)

	case "prune-backlog":
		denyIfCallerTainted(vaultDir, "watch prune-backlog")
		fs := flag.NewFlagSet("watch prune-backlog", flag.ExitOnError)
		connFlag := fs.String("connector", "", "Optional connector ID filter")
		acctFlag := fs.String("account", "", "Optional account alias filter")
		reclassify := fs.Bool("reclassify", true, "Re-poll unread items and route non-urgent automated alerts to 0-token brief_rollup")
		dedupThreads := fs.Bool("dedup-threads", true, "Collapse duplicate pending events sharing the same thread_key into 1 event per thread")
		dryRun := fs.Bool("dry-run", false, "Preview backlog pruning without mutating events or outbox")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		rep, err := watcher.PruneBacklog(context.Background(), vaultDir, watcher.PruneBacklogOptions{
			ConnectorFilter:   *connFlag,
			AccountFilter:     *acctFlag,
			Reclassify:        *reclassify,
			DedupThreads:      *dedupThreads,
			AllowDesktopScope: connector.HasActiveDesktopPluginScope(vaultDir),
			DryRun:            *dryRun,
			Now:               time.Now(),
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch prune-backlog failed: %v\n", err)
			os.Exit(1)
		}
		if !*dryRun && (rep.AutomatedPruned > 0 || rep.DuplicatesCoalesced > 0) {
			_ = webui.SyncMarkdownConsole(vaultDir)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		prefix := "Pruned watcher backlog"
		if *dryRun {
			prefix = "[DRY-RUN] Would prune watcher backlog"
		}
		fmt.Printf("%s: evaluated=%d, automatedRollups=%d (cards=%d), threadDuplicatesCoalesced=%d, remainingPending=%d\n",
			prefix, rep.EvaluatedPending, rep.AutomatedPruned, rep.RollupsEmitted, rep.DuplicatesCoalesced, rep.RemainingPending)
		for _, w := range rep.Warnings {
			fmt.Fprintf(os.Stderr, "  warning: %s\n", w)
		}

	case "stage":
		denyIfCallerTainted(vaultDir, "watch stage")
		if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
			fmt.Fprintf(os.Stderr, "hq watch stage blocked: autonomous [Auto] conversation %s cannot invoke `hq watch stage`\n", callerConv)
			os.Exit(1)
		}
		var threadFlags repeatFlag
		fs := flag.NewFlagSet("watch stage", flag.ExitOnError)
		connFlag := fs.String("connector", "", "Connector ID")
		acctFlag := fs.String("account", "", "Optional account alias")
		fs.Var(&threadFlags, "thread", "Thread key(s) to stage (repeatable or comma-separated)")
		pruneFlag := fs.Bool("prune", false, "Prune expired staged payloads and stale .tmp-* files")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		now := time.Now()
		if *pruneFlag {
			pruned := watcher.PruneStagedPayloads(vaultDir, now)
			if *asJSON {
				printJSON(map[string]interface{}{"pruned": pruned})
				return
			}
			fmt.Printf("Pruned %d expired/stale watch_stage file(s).\n", pruned)
			return
		}
		var keys []string
		for _, raw := range threadFlags {
			keys = append(keys, splitCSV(raw)...)
		}
		if strings.TrimSpace(*connFlag) == "" || len(keys) == 0 {
			fmt.Fprintln(os.Stderr, "usage: hq watch stage --connector=<id> [--account=<acct>] --thread=<t1>[,<t2>...] [--json] | hq watch stage --prune [--json]")
			os.Exit(1)
		}
		allowDesktop := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CREDENTIAL_SCOPE")) != "" || connector.HasActiveDesktopPluginScope(vaultDir)
		envs, err := watcher.StageThreadsManual(context.Background(), vaultDir, *connFlag, *acctFlag, keys, allowDesktop, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch stage failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{"staged": len(envs), "envelopes": envs})
			return
		}
		fmt.Printf("Staged %d thread(s) for %s.\n", len(envs), *connFlag)

	case "reset-poisoned":
		denyIfCallerTainted(vaultDir, "watch reset-poisoned")
		fs := flag.NewFlagSet("watch reset-poisoned", flag.ExitOnError)
		connFlag := fs.String("connector", "", "Optional connector ID filter")
		acctFlag := fs.String("account", "", "Optional account alias filter")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		clearedItems, clearedEvents, err := watcher.ResetPoisoned(context.Background(), vaultDir, *connFlag, *acctFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch reset-poisoned failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{
				"cleared_items":  clearedItems,
				"cleared_events": clearedEvents,
			})
			return
		}
		fmt.Printf("Cleared %d poisoned watcher item(s) and %d dropped archive event(s).\n", clearedItems, clearedEvents)

	case "audit":
		denyIfCallerTainted(vaultDir, "watch audit")
		fs := flag.NewFlagSet("watch audit", flag.ExitOnError)
		limitFlag := fs.Int("limit", 50, "Maximum number of recent poll audit entries to return")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		entries, err := watcher.ReadPollAudit(context.Background(), vaultDir, *limitFlag, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq watch audit failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(entries)
			return
		}
		if len(entries) == 0 {
			fmt.Println("No watcher poll audit entries in the last 7 days.")
			return
		}
		for _, e := range entries {
			fmt.Printf("%s  %s:%s  status=%s  polled=%d  enqueued=%d  rollups=%d  excluded=%d  truncated=%v  partial=%v\n",
				e.Timestamp, e.Connector, e.Account, e.Status, e.PolledItems, e.EnqueuedItems, e.RollupItems, e.ExcludedItems, e.Truncated, e.PartialFailure)
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown watch subcommand %q (expected status, manifest, precheck, stage, read, query, ack, audit, prune-backlog, reset-poisoned)\n", sub)
		os.Exit(1)
	}
}

func formatWatchLivenessLabel(row kernel.ConnectorLivenessRow, hasRow bool, a watcher.AccountStatusSummary) string {
	if hasRow {
		st := strings.TrimSpace(row.Status)
		if st == "STALE" && strings.TrimSpace(row.StaleAge) != "" {
			return fmt.Sprintf("STALE (%s)", strings.TrimSpace(row.StaleAge))
		}
		if st != "" {
			return st
		}
	}
	if !a.Healthy {
		return "ERROR"
	}
	if strings.HasPrefix(a.LastStatus, "paused") {
		return "PAUSED_BY_USER"
	}
	return "HEALTHY"
}

func runOfferCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "stage")
	if sub != "stage" {
		fmt.Fprintf(os.Stderr, "unknown offer subcommand %q (expected stage)\n", sub)
		os.Exit(1)
	}

	var kvFlags repeatFlag
	fs := flag.NewFlagSet("offer stage", flag.ExitOnError)
	itemFlag := fs.String("item", "", "Outbox item ID (derives connector, account, action, thread, and reply target in Ring-0)")
	connFlag := fs.String("connector", "", "Connector ID")
	acctFlag := fs.String("account", "", "Optional account alias")
	actionFlag := fs.String("action", "", "Declared offer action (defaults to connector reply action when --item is set, else reply)")
	threadFlag := fs.String("thread", "", "Thread key")
	toFlag := fs.String("to", "", "Optional To recipient(s)")
	ccFlag := fs.String("cc", "", "Optional Cc recipient(s)")
	subjFlag := fs.String("subject", "", "Optional subject")
	spaceFlag := fs.String("space", "", "Optional chat space/channel")
	fs.Var(&kvFlags, "param", "Repeatable key=value offer parameter")
	bodyFlag := fs.String("body", "", "Plain-text message body")
	summaryFlag := fs.String("summary", "", "Human-readable proposal summary")
	idemFlag := fs.String("idempotency-key", "", "Optional idempotency key")
	supersedeFlag := fs.Bool("supersede", true, "Supersede prior pending offers on the same thread")
	skillFlag := fs.String("skill", "inbox-triage", "Originating skill")
	convFlag := fs.String("conv", "", "Test-only conversation ID")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(rest)

	params := map[string]string{}
	if *toFlag != "" {
		params["to"] = *toFlag
	}
	if *ccFlag != "" {
		params["cc"] = *ccFlag
	}
	if *subjFlag != "" {
		params["subject"] = *subjFlag
	}
	if *spaceFlag != "" {
		params["space"] = *spaceFlag
	}
	_, _ = parseKVFlags(params, kvFlags, false)
	sup := *supersedeFlag
	resumeOnDecide := false
	prop, err := offer.StageOffer(context.Background(), vaultDir, offer.StageRequest{
		ItemID:         *itemFlag,
		Connector:      *connFlag,
		Account:        *acctFlag,
		Action:         *actionFlag,
		ThreadKey:      *threadFlag,
		Params:         params,
		Body:           *bodyFlag,
		Summary:        *summaryFlag,
		IdempotencyKey: *idemFlag,
		SupersedePrior: &sup,
		ResumeOnDecide: &resumeOnDecide,
		OriginSkill:    *skillFlag,
		FlagConv:       *convFlag,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "hq offer stage failed: %v\n", err)
		os.Exit(1)
	}
	linkAndAckDraftOffer(vaultDir, *convFlag, prop, time.Now())
	syncConsoleIfAllowed(vaultDir)
	if *asJSON {
		printJSON(prop)
		return
	}
	fmt.Printf("Staged offer proposal %s [connector=%s, thread=%s, sha256=%s]\n",
		prop.ID, prop.TargetConnector, prop.TargetThreadKey, shortPrefix(prop.SHA256, 12))
}

// linkAndAckDraftOffer sequentially back-links an owner-initiated Draft reply offer onto its
// target DECIDE card (RankOutbox = 60, pruning terminal proposal refs) and acks the leased
// draft:* event (RankEvents) without ever nesting locks (RFC-0042 §3.2).
func linkAndAckDraftOffer(vaultDir, flagConv string, prop approvals.Proposal, now time.Time) {
	convID, err := taint.ResolveCallerConvID(vaultDir, flagConv)
	if err != nil || strings.TrimSpace(convID) == "" {
		return
	}
	leased, err := events.ListLeasedByConversation(vaultDir, convID)
	if err != nil || len(leased) == 0 {
		return
	}
	for _, ev := range leased {
		if !events.IsDraftEvent(ev) {
			continue
		}
		targetCardID := ""
		if ev.Metadata != nil {
			targetCardID = strings.TrimSpace(ev.Metadata["draft_target_card_id"])
		}
		if targetCardID != "" {
			_, _ = outbox.LinkDraftOffer(vaultDir, targetCardID, prop, now)
		}
		_, _ = events.AckDraftEvent(vaultDir, convID, ev.ID, now)
		return
	}
}

func runBriefCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "collect")

	switch sub {
	case "collect":
		denyIfCallerTainted(vaultDir, "brief collect")
		fs := flag.NewFlagSet("brief collect", flag.ExitOnError)
		lease := fs.Bool("lease", false, "Acquire non-destructive caller-bound lease over overnight brief_rollup items")
		ttlStr := fs.String("ttl", "20m", "Lease TTL duration when --lease is set")
		timeoutStr := fs.String("timeout", "15s", "Overall wall-clock timeout for parallel connector/extension collection")
		convFlag := fs.String("conv", "", "Test-only conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		ttl, err := time.ParseDuration(*ttlStr)
		if err != nil || ttl <= 0 {
			ttl = 20 * time.Minute
		}
		overallTimeout, tErr := time.ParseDuration(*timeoutStr)
		if tErr != nil || overallTimeout <= 0 {
			overallTimeout = brief.DefaultOverallTimeout
		}
		pkt, err := brief.Collect(context.Background(), vaultDir, brief.CollectOptions{
			Lease:             *lease,
			TTL:               ttl,
			FlagConv:          *convFlag,
			AllowDesktopScope: connector.HasActiveDesktopPluginScope(vaultDir),
			OverallTimeout:    overallTimeout,
			Now:               time.Now(),
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq brief collect failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(pkt)
			return
		}
		fmt.Printf("Morning Brief Packet [mode=%s, outbox=%d, proposals=%d, connectors=%d, extensions=%d, unurged=%d]\n",
			pkt.Mode, len(pkt.OutboxItems), len(pkt.Proposals), len(pkt.Connectors), len(pkt.Extensions), len(pkt.UnurgedQuarantinedIDs))
		if pkt.LeaseToken != "" {
			fmt.Printf("  LeaseToken: %s (expires %s)\n", pkt.LeaseToken, pkt.LeaseExpiresAt)
		}

	case "commit":
		denyIfCallerTainted(vaultDir, "brief commit")
		fs := flag.NewFlagSet("brief commit", flag.ExitOnError)
		leaseTok := fs.String("lease", "", "Active blease_<hex> token from 'hq brief collect --lease'")
		briefFile := fs.String("brief-file", "", "Path to saved brief markdown inside <vault>/notes/")
		convFlag := fs.String("conv", "", "Test-only conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		res, err := brief.Commit(context.Background(), vaultDir, *leaseTok, *briefFile, *convFlag, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq brief commit failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(res)
			return
		}
		fmt.Printf("Committed brief lease (%d outbox item(s) marked delivered; brief=%s)\n", res.CommittedCount, res.BriefFile)

	case "format-quarantined":
		fs := flag.NewFlagSet("brief format-quarantined", flag.ExitOnError)
		jsonIn := fs.String("json-input", "", "Inline JSON array of QuarantinedDigestEntry")
		fileIn := fs.String("file", "", "Optional JSON file path")
		_ = fs.Parse(rest)
		var raw []byte
		var err error
		if strings.TrimSpace(*jsonIn) != "" {
			raw = []byte(*jsonIn)
		} else if strings.TrimSpace(*fileIn) != "" {
			if _, isTainted := checkCallerTaintedEnv(vaultDir); isTainted {
				fmt.Fprintln(os.Stderr, "hq brief format-quarantined: --file is forbidden in quarantined sessions; pass --json-input or stdin")
				os.Exit(1)
			}
			raw, err = os.ReadFile(*fileIn)
		} else {
			raw, err = io.ReadAll(io.LimitReader(os.Stdin, 256*1024))
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq brief format-quarantined read failed: %v\n", err)
			os.Exit(1)
		}
		fenced, err := brief.FormatQuarantinedSummaries(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq brief format-quarantined failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(fenced)

	default:
		fmt.Fprintf(os.Stderr, "unknown brief subcommand %q (expected collect, commit, format-quarantined)\n", sub)
		os.Exit(1)
	}
}

// runSidecarFastPath executes `hq sidecar console` BEFORE any Vault/config/telemetry/LS I/O
// so it runs cleanly under a zero-exception sidecar sandbox (RFC-0038 §4.7).
func runSidecarFastPath(args []string) {
	if hostpaths.HasAgentSessionEnv() && !hostpaths.IsConsoleSidecarHostEnv() {
		fmt.Fprintln(os.Stderr, "hq sidecar console refused: cannot run inside an agent session environment")
		os.Exit(1)
	}
	sub, rest := splitSubcommand(args, "console")
	if sub != "console" {
		fmt.Fprintf(os.Stderr, "unknown sidecar subcommand %q (expected console)\n", sub)
		os.Exit(1)
	}
	fs := flag.NewFlagSet("sidecar console", flag.ExitOnError)
	listenAddr := fs.String("listen", "", "Optional listen address override (defaults to 127.0.0.1:$ANTIGRAVITY_SIDECAR_WEB_PORT)")
	targetAddr := fs.String("target", "", "Optional daemon target TCP address override (defaults to $HQ_DAEMON_ADDR or 127.0.0.1:4242)")
	sockFlag := fs.String("socket", "", "Optional AF_UNIX console socket path (defaults to $HQ_CONSOLE_SOCKET or $PLUGIN_DATA/c.sock)")
	allowedHostsRaw := fs.String("allowed-hosts", "", "Optional comma-separated exact Host/Origin allowlist (defaults to $HQ_CONSOLE_ALLOWED_HOSTS)")
	supervise := fs.Bool("supervise", false, "Automatically start and supervise local hq daemon (disabled by default inside sandbox)")
	_ = fs.Parse(rest)

	sockPath := strings.TrimSpace(*sockFlag)
	if sockPath == "" {
		sockPath = strings.TrimSpace(os.Getenv("HQ_CONSOLE_SOCKET"))
	}
	if sockPath == "" && strings.TrimSpace(*targetAddr) == "" {
		for _, base := range []string{os.Getenv("PLUGIN_DATA"), os.Getenv("ANTIGRAVITY_EXECUTABLE_DATA_DIR")} {
			if b := strings.TrimSpace(base); b != "" {
				cand := filepath.Join(filepath.Clean(b), "c.sock")
				if len(cand) <= hostpaths.MaxUnixSocketPathLen {
					if _, err := os.Stat(cand); err == nil {
						sockPath = cand
						break
					}
				}
			}
		}
	}
	rawAllowed := strings.TrimSpace(*allowedHostsRaw)
	if rawAllowed == "" {
		rawAllowed = strings.TrimSpace(os.Getenv("HQ_CONSOLE_ALLOWED_HOSTS"))
	}
	var allowedHosts []string
	if rawAllowed != "" {
		allowedHosts = splitCSV(rawAllowed)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := extension.RunConsoleSidecar(ctx, extension.ConsoleSidecarOptions{
		ListenAddr:      *listenAddr,
		TargetAddr:      *targetAddr,
		SocketPath:      sockPath,
		AllowedHosts:    allowedHosts,
		SuperviseDaemon: *supervise,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "hq sidecar console failed: %v\n", err)
		os.Exit(1)
	}
}

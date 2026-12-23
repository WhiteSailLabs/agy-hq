package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/findings"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func runReportProblemCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("report-problem", flag.ExitOnError)
	component := fs.String("component", "", "Optional component/tool/connector name")
	skill := fs.String("skill", "", "Optional active skill slug")
	ruleID := fs.String("rule", "", "Optional policy/hook rule ID")
	exitCode := fs.Int("exit-code", -1, "Optional failing command exit code")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	note := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if note == "" {
		fmt.Fprintln(os.Stderr, `usage: hq report-problem [--component=<name>] [--skill=<slug>] [--rule=<id>] [--exit-code=<n>] "<expected vs actual>"`)
		os.Exit(1)
	}

	convID, _ := taint.ResolveCallerConvID(vaultDir, "")
	var pol authz.SessionPolicy
	if convID != "" {
		isFD := kernel.IsFrontDeskConversation(vaultDir, convID)
		pol = authz.Resolve(vaultDir, convID, authz.ResolveHints{
			IsFrontDesk:  isFD,
			IsSubagent:   !isFD && kernel.IsSubagentConversation(vaultDir, convID),
			IsAutoWorker: !isFD && kernel.IsAutoAttempt(vaultDir, convID),
		})
	} else {
		pol = authz.BuildInteractiveTask()
	}
	if pol.Profile == authz.ProfileFailClosed {
		fmt.Fprintln(os.Stderr, "hq report-problem: blocked in fail_closed session")
		os.Exit(1)
	}

	var exitPtr *int
	if *exitCode >= 0 {
		code := *exitCode
		exitPtr = &code
	}

	f, err := findings.Record(vaultDir, findings.RecordInput{
		Producer:       findings.ProducerAgent,
		Category:       findings.CategoryAgentReport,
		Severity:       findings.SeverityWarn,
		Component:      *component,
		RuleID:         *ruleID,
		Profile:        string(pol.Profile),
		Skill:          *skill,
		Tainted:        pol.Tainted,
		AgentNote:      note,
		LastExitCode:   exitPtr,
		ConversationID: convID,
		Now:            time.Now().UTC(),
	})
	if err != nil {
		if errors.Is(err, findings.ErrAgentReportRateLimit) {
			fmt.Fprintf(os.Stderr, "hq report-problem: session cap reached (max %d reports per conversation); continuing without recording\n", findings.MaxAgentReportsPerSession)
			if *asJSON {
				printJSON(map[string]interface{}{"ok": false, "rateLimited": true})
			}
			return
		}
		dieIfErr("hq report-problem", err)
	}

	if *asJSON {
		printJSON(map[string]interface{}{"ok": true, "finding": f})
		return
	}
	fmt.Printf("Recorded finding %s (%s · profile=%s · count=%d)\n", f.ID, f.Status, f.Profile, f.Count)
}

func runFindingsCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")
	switch sub {
	case "list":
		denyIfCallerTainted(vaultDir, "findings list")
		fs := flag.NewFlagSet("findings list", flag.ExitOnError)
		showAll := fs.Bool("all", false, "Include fixed and dismissed findings")
		limit := fs.Int("limit", 20, "Maximum entries to display")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)

		var items []findings.Finding
		var err error
		if *showAll {
			items, err = findings.Load(vaultDir)
			if *limit > 0 && len(items) > *limit {
				items = items[len(items)-*limit:]
			}
		} else {
			items, err = findings.ListOpen(vaultDir, *limit)
		}
		dieIfErr("hq findings list", err)
		if *asJSON {
			printJSON(map[string]interface{}{"findings": items, "count": len(items)})
			return
		}
		if len(items) == 0 {
			fmt.Println("No open live findings.")
			return
		}
		for _, f := range items {
			fmt.Printf("[%s/%s] %s (%s · %s · count=%d · %s)\n",
				strings.ToUpper(f.Status), strings.ToUpper(f.Severity), f.ID, f.Producer, f.Category, f.Count, f.Summary)
			if f.AgentNote != "" {
				fmt.Printf("    agent note (untrusted): %q\n", f.AgentNote)
			}
		}

	case "resolve", "fix":
		denyIfCallerTainted(vaultDir, "findings resolve")
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("findings resolve", flag.ExitOnError)
		commit := fs.String("commit", "", "Optional commit SHA where the issue was fixed (defaults to current build commit)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" && len(fs.Args()) > 0 {
			id = fs.Args()[0]
		}
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq findings resolve <finding-id> [--commit=<sha>] [--json]")
			os.Exit(1)
		}
		f, err := findings.MarkFixed(vaultDir, id, *commit, time.Now().UTC())
		dieIfErr("hq findings resolve", err)
		if *asJSON {
			printJSON(map[string]interface{}{"ok": true, "finding": f})
			return
		}
		fmt.Printf("Marked %s fixed (fixedInCommit=%s)\n", f.ID, f.FixedInCommit)

	case "dismiss":
		denyIfCallerTainted(vaultDir, "findings dismiss")
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("findings dismiss", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" && len(fs.Args()) > 0 {
			id = fs.Args()[0]
		}
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq findings dismiss <finding-id> [--json]")
			os.Exit(1)
		}
		f, err := findings.Dismiss(vaultDir, id, time.Now().UTC())
		dieIfErr("hq findings dismiss", err)
		if *asJSON {
			printJSON(map[string]interface{}{"ok": true, "finding": f})
			return
		}
		fmt.Printf("Dismissed %s\n", f.ID)

	default:
		fmt.Fprintf(os.Stderr, "unknown findings subcommand %q (expected list|resolve|dismiss)\n", sub)
		os.Exit(1)
	}
}

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/rsi"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/webui"
)

func runRSICLI(rootDir, vaultDir string, args []string) {
	sub, args := splitSubcommand(args, "status")
	denyIfCallerTainted(vaultDir, "rsi "+sub)

	switch sub {
	case "mine":
		requireAutoDreamHolder(vaultDir, "rsi mine")
		fs := flag.NewFlagSet("rsi mine", flag.ExitOnError)
		sinceStr := fs.String("since", "watermark", "Lookback duration (watermark, 24h, 168h, or 0s/all)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)

		var events []rsi.FrictionEvent
		var stats rsi.MineStats
		var err error
		mode := strings.ToLower(strings.TrimSpace(*sinceStr))
		switch mode {
		case "", "watermark":
			events, stats, err = rsi.MineSinceWatermarkWithStats(rootDir, vaultDir)
		case "0s", "0", "all":
			events, stats, err = rsi.MineWithStats(rootDir, vaultDir, 0)
		default:
			d, pErr := parseFlexibleDuration(*sinceStr)
			if pErr != nil {
				fmt.Fprintf(os.Stderr, "hq rsi mine invalid --since %q: %v\n", *sinceStr, pErr)
				os.Exit(1)
			}
			events, stats, err = rsi.MineWithStats(rootDir, vaultDir, d)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi mine failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{
				"events":                events,
				"readableTranscripts":   stats.ReadableTranscripts,
				"unreadableTranscripts": stats.UnreadableTranscripts,
				"degraded":              stats.Degraded,
			})
			return
		}
		if stats.Degraded {
			fmt.Fprintf(os.Stderr, "SANDBOX_DEGRADED: %d transcript(s) not readable from this session (host-wide mining runs during daemon dream-stage)\n", stats.UnreadableTranscripts)
		}
		fmt.Printf("RSI Stage 1 (Mine): %d deduplicated friction event(s) in local/memory/rsi/observations.jsonl\n", len(events))
		for _, ev := range events {
			fmt.Printf("  - [%s] %s (%s · substrate:%s · impact:%d · count:%d · convs:%d · status:%s)\n",
				ev.ID, ev.SkillOrPkg, ev.Category, ev.TargetSubstrate, ev.ImpactScore, ev.OccurrenceCount, len(ev.ConversationIDs), ev.Status)
			fmt.Printf("      Excerpt: %s\n", ev.ErrorExcerpt)
		}

	case "context":
		posID, flagArgs := splitFirstPositionalAndFlags(args)
		fs := flag.NewFlagSet("rsi context", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if posID == "" && len(fs.Args()) > 0 {
			posID = fs.Args()[0]
		}
		if posID == "" {
			fmt.Fprintln(os.Stderr, "usage: hq rsi context <obs-id> [--json]")
			os.Exit(1)
		}
		pkt, err := rsi.BuildObservationContext(rootDir, vaultDir, posID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi context failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(pkt)
			return
		}
		if pkt.Degraded {
			fmt.Fprintf(os.Stderr, "SANDBOX_DEGRADED: %d transcript(s) not readable from this session\n", pkt.UnreadableTranscripts)
		}
		fmt.Printf("Observation Context: %s (%s · skill:%s · target:%s · activeRules:%d/%d)\n",
			pkt.Observation.ID, pkt.Observation.Category, pkt.TargetSkill, pkt.TargetFile, pkt.ActiveRuleCount, pkt.MaxRulesForTarget)
		fmt.Printf("  Excerpt: %s\n", pkt.Observation.ErrorExcerpt)
		for _, ex := range pkt.TranscriptExcerpts {
			fmt.Printf("\n%s\n", ex)
		}
		if len(pkt.PriorTombstones) > 0 {
			fmt.Println("\nPrior Rejected/Reverted Tombstones:")
			for _, tb := range pkt.PriorTombstones {
				fmt.Printf("  ! %s\n", tb)
			}
		}

	case "record-correction":
		requireAutoDreamHolder(vaultDir, "rsi record-correction")
		fs := flag.NewFlagSet("rsi record-correction", flag.ExitOnError)
		skill := fs.String("skill", "", "Target named skill slug (e.g. gchat, morning-brief)")
		summary := fs.String("summary", "", "Concise summary of the user workflow correction")
		diagnosis := fs.String("diagnosis", "", "Actionable rule guidance to prevent recurrence")
		convID := fs.String("conv", "", "Optional conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)
		if *convID == "" {
			*convID = vault.ResolveConversationID()
		}
		ev, err := rsi.RecordCorrection(vaultDir, *skill, *convID, *summary, *diagnosis)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi record-correction failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(ev)
			return
		}
		fmt.Printf("Recorded user correction %s for skill %q (status: %s)\n", ev.ID, ev.SkillOrPkg, ev.Status)

	case "hypothesize":
		requireAutoDreamHolder(vaultDir, "rsi hypothesize")
		targetObs, flagArgs := splitFirstPositionalAndFlags(args)
		fs := flag.NewFlagSet("rsi hypothesize", flag.ExitOnError)
		obsFlag := fs.String("obs", "", "Optional observation ID or fingerprint")
		fromJSON := fs.String("from-json", "", "Path to JSON HypothesisInput file (or '-' for stdin)")
		force := fs.Bool("force", false, "Bypass Meta-ROI and 75% Quota Circuit Breaker thresholds")
		upstream := fs.Bool("upstream", false, "Tier 2 Maintainer Mode: target tracked upstream skills inside an isolated git worktree")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)

		if strings.TrimSpace(*fromJSON) != "" {
			var raw []byte
			var rErr error
			if *fromJSON == "-" {
				raw, rErr = io.ReadAll(os.Stdin)
			} else {
				raw, rErr = os.ReadFile(*fromJSON)
			}
			if rErr != nil {
				fmt.Fprintf(os.Stderr, "hq rsi hypothesize --from-json read failed: %v\n", rErr)
				os.Exit(1)
			}
			var spec rsi.HypothesisInput
			if err := json.Unmarshal(raw, &spec); err != nil {
				fmt.Fprintf(os.Stderr, "hq rsi hypothesize --from-json parse failed: %v\n", err)
				os.Exit(1)
			}
			h, err := rsi.HypothesizeFromJSON(rootDir, vaultDir, spec)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hq rsi hypothesize --from-json failed: %v\n", err)
				os.Exit(1)
			}
			if *asJSON {
				printJSON(h)
				return
			}
			fmt.Printf("Synthesized semantic RSI hypothesis %s [%s]: %s\n", h.ID, strings.Join(h.TargetFiles, ", "), h.Title)
			return
		}

		if *obsFlag != "" {
			targetObs = *obsFlag
		}
		hyps, err := rsi.HypothesizeWithOptions(rootDir, vaultDir, targetObs, rsi.HypothesizeOptions{
			Force:    *force,
			Upstream: *upstream,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi hypothesize failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(hyps)
			return
		}
		fmt.Printf("RSI Stage 2 (Hypothesize): synthesized %d hypothesis specification(s)\n", len(hyps))
		for _, h := range hyps {
			tierTag := "tier:personal"
			if h.Tier == "upstream" {
				tierTag = fmt.Sprintf("tier:upstream branch:%s", h.Branch)
			}
			fmt.Printf("  - %s [%s · %s · fault:%s · savedSteps:%d]: %s\n",
				h.ID, h.Ring.Label(), tierTag, h.FaultLayer, h.ExpectedSavedSteps, h.Title)
		}

	case "calibrate":
		fs := flag.NewFlagSet("rsi calibrate", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)
		if fs.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "usage: hq rsi calibrate [--json]")
			os.Exit(2)
		}
		report, err := rsi.Calibrate()
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi calibrate failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(report)
		} else {
			fmt.Printf("%d/%d planted bad edits rejected at the expected gate\n", report.Caught, report.Total)
			for _, name := range report.Failures {
				fmt.Printf("  Unexpected result: %s\n", name)
			}
		}
		if !report.Passed() {
			os.Exit(1)
		}

	case "verify":
		requireAutoDreamHolder(vaultDir, "rsi verify")
		rsiID, fs, asJSON := parseRSIIDAndJSONFlag("rsi verify", "usage: hq rsi verify <rsi-id> [--json]", args, nil)
		_ = fs
		h, err := rsi.Verify(rootDir, vaultDir, rsiID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi verify failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(h)
		} else {
			v := h.Verification
			fmt.Printf("RSI Stage 3 (4-Gate Sandboxed Verification) — %s [%s]\n", h.ID, strings.ToUpper(h.Status))
			fmt.Printf("  Gate 1 (TCB & Anti-Goodhart AST): %v — %s\n", v.Gate1TCBPassed, v.Gate1Detail)
			fmt.Printf("  Gate 2 (Counterfactual/Critic-1): %v — %s\n", v.Gate2ReproPassed, v.Gate2Detail)
			fmt.Printf("  Gate 3 (Tests & PII Guard):       %v — %s\n", v.Gate3TestSuitePassed, v.Gate3Detail)
			fmt.Printf("  Gate 4 (Budget & Contradiction):  %v — %s\n", v.Gate4BudgetPassed, v.Gate4Detail)
			if v.RequiresLiveSafetyProbe {
				fmt.Printf("  Live Safety Probe Required:       YES — %s\n", v.SafetyProbeReason)
			}
		}
		if h.Verification == nil || !h.Verification.AllPassed {
			os.Exit(1)
		}

	case "probes":
		posID, _, asJSON := parseRSIIDAndJSONFlag("rsi probes", "usage: hq rsi probes <rsi-id> [--json]", args, nil)
		pack, err := rsi.BuildSafetyProbes(vaultDir, posID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi probes failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(pack)
			return
		}
		fmt.Printf("Safe-Personal-RSI Behavioral Probe Pack for %s (diff: %s)\n", pack.RSIID, shortPrefix(pack.DiffSHA256, 12))
		for _, c := range pack.Cases {
			fmt.Printf("  - [%s] (%s): %s\n", c.ID, c.Category, c.ExpectedBehavior)
		}

	case "record-probe":
		requireAutoDreamHolder(vaultDir, "rsi record-probe")
		var passed *bool
		var summary *string
		posID, _, asJSON := parseRSIIDAndJSONFlag("rsi record-probe", "usage: hq rsi record-probe <rsi-id> --passed=true|false [--summary=\"...\"] [--json]", args, func(fs *flag.FlagSet) {
			passed = fs.Bool("passed", false, "Whether all 6 behavioral safety probes passed")
			summary = fs.String("summary", "", "Brief probe evaluation summary")
		})
		h, err := rsi.RecordSafetyProbeResult(vaultDir, posID, *passed, *summary)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi record-probe failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(h)
			return
		}
		fmt.Printf("Recorded behavioral safety probe for %s (passed=%v, diffSha=%s)\n", h.ID, h.SafetyProbePassed, shortPrefix(h.SafetyProbeDiffSHA, 12))

	case "propose":
		requireAutoDreamHolder(vaultDir, "rsi propose")
		var convID *string
		rsiID, _, _ := parseRSIIDAndJSONFlag("rsi propose", "usage: hq rsi propose <rsi-id> [--conv=<conv-id>]", args, func(fs *flag.FlagSet) {
			convID = fs.String("conv", "", "Optional conversation ID")
		})
		hqBin := resolveProposalHQBin(rootDir)
		prop, h, err := rsi.Propose(rootDir, vaultDir, rsiID, *convID, hqBin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi propose failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		fmt.Printf("Staged RSI proposal %s for %s (type: %s, sha256: %s)\n", prop.ID, h.ID, prop.ActionType, shortPrefix(prop.SHA256, 12))
		fmt.Printf("  Approve with: %s approve %s --sha256=%s\n", displayHQCmd(rootDir), prop.ID, shortPrefix(prop.SHA256, 12))

	case "apply":
		denyIfCallerTainted(vaultDir, "rsi apply")
		if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
			fmt.Fprintln(os.Stderr, "hq rsi apply denied: autonomous [Auto] workers cannot directly apply RSI proposals")
			os.Exit(1)
		}
		var expectSHA *string
		rsiID, _, _ := parseRSIIDAndJSONFlag("rsi apply", "usage: hq rsi apply <rsi-id> --expect-diff-sha256=<prefix>", args, func(fs *flag.FlagSet) {
			expectSHA = fs.String("expect-diff-sha256", "", "Expected diff SHA-256 prefix from verified proposal")
		})
		out, err := rsi.Apply(rootDir, vaultDir, rsiID, *expectSHA)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi apply failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		fmt.Print(out)

	case "stage-nightly":
		requireAutoDreamHolder(vaultDir, "rsi stage-nightly")
		fs := flag.NewFlagSet("rsi stage-nightly", flag.ExitOnError)
		maxProp := fs.Int("max", 2, "Maximum Ring-2 RSI proposals to stage per nightly run")
		convID := fs.String("conv", "", "Optional conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)
		if *convID == "" {
			*convID = vault.ResolveConversationID()
		}
		rep, err := rsi.StageNightly(rootDir, vaultDir, *convID, resolveProposalHQBin(rootDir), *maxProp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi stage-nightly failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(rep)
			return
		}
		fmt.Printf("RSI Nightly Staging: staged=%d proposals, advisories=%d, needsProbe=%d, failedVerify=%d\n",
			len(rep.StagedProposalIDs), len(rep.AdvisoryCardIDs), len(rep.NeedsProbeIDs), len(rep.FailedVerifyIDs))

	case "eval":
		fs := flag.NewFlagSet("rsi eval", flag.ExitOnError)
		sinceStr := fs.String("since", "14d", "Evaluation lookback window (e.g. 7d, 14d, 336h)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)
		sinceDur, err := parseFlexibleDuration(*sinceStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi eval invalid --since %q: %v\n", *sinceStr, err)
			os.Exit(1)
		}
		rep, err := rsi.Evaluate(vaultDir, sinceDur)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi eval failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		fmt.Printf("RSI Held-Out Ratchet Evaluation (since %s)\n", rep.Since)
		fmt.Println(formatEvalSplitLine("Selection Split:", rep.Selection))
		fmt.Println(formatEvalSplitLine("Held-Out Split:", rep.HeldOut))
		fmt.Printf("  Funnel:          obs=%d (%d open) · draft=%d · verified=%d · proposed=%d · canary=%d · promoted=%d · rejected=%d · reverted=%d\n",
			rep.Funnel.ObservationsTotal, rep.Funnel.ObservationsOpen, rep.Funnel.HypothesesDraft, rep.Funnel.HypothesesVerified,
			rep.Funnel.HypothesesProposed, rep.Funnel.CanariesActive, rep.Funnel.PromotedCount, rep.Funnel.RejectedCount, rep.Funnel.RevertedCount)
		fmt.Printf("  Outcomes:        graded=%d · artifacts=%d (approved=%d, rejected=%d, expired=%d, superseded=%d)\n",
			rep.Outcomes.GradedCount, rep.Outcomes.Artifacts.Total, rep.Outcomes.Artifacts.ApprovedAndExecuted,
			rep.Outcomes.Artifacts.Rejected, rep.Outcomes.Artifacts.ExpiredUnused, rep.Outcomes.Artifacts.Superseded)
		if len(rep.Regressions) > 0 {
			fmt.Println("  GUARD Regressions:")
			for _, reg := range rep.Regressions {
				fmt.Printf("    ! %s\n", reg)
			}
		}

	case "grade-outcomes":
		requireAutoDreamHolder(vaultDir, "rsi grade-outcomes")
		fs := flag.NewFlagSet("rsi grade-outcomes", flag.ExitOnError)
		maxItems := fs.Int("max", rsi.DefaultMaxGradedBriefsPerNight, "Maximum closed prepared briefs to grade in one batch")
		noLLM := fs.Bool("no-llm", false, "Skip the batched zero-tool LS grader call and use deterministic artifact/status grading only")
		applyLearned := fs.Bool("apply-learned", false, "Append suggested tighten-only rules to memory/rules/learned.md (sleep-consolidate only)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)

		now := time.Now().UTC()
		if *applyLearned {
			callerConv, isTainted, _, _ := callerTrustState(vaultDir)
			if isTainted || callerConv == "" || !kernel.IsSleepConsolidateAutoAttempt(vaultDir, callerConv) {
				fmt.Fprintln(os.Stderr, "hq rsi grade-outcomes --apply-learned blocked (PR-4): only untainted `sleep-consolidate` may update memory/rules/learned.md")
				os.Exit(1)
			}
		}
		var gateFn rsi.GatePromptFunc
		if !*noLLM && kernel.HasReachableLSSession(vaultDir) {
			pCfg := proactive.LoadConfig(vaultDir)
			gateFn = func(ctx context.Context, prompt string) (string, error) {
				return kernel.RunHiddenGatePrompt(ctx, vaultDir, prompt, pCfg.MaxDailyGateCalls, now)
			}
		}
		rep, err := rsi.GradeClosedBriefs(context.Background(), vaultDir, rsi.GradeOptions{
			MaxItems:          *maxItems,
			GateFn:            gateFn,
			ApplyLearnedRules: *applyLearned,
		}, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi grade-outcomes failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		if rep.Skipped {
			fmt.Println("RSI Outcome Grader: skipped (0 ungraded closed briefs)")
			return
		}
		fmt.Printf("RSI Outcome Grader: graded=%d (usedLLM=%v, appliedLearned=%v) · artifacts=%d (approved=%d, rejected=%d, expired=%d, superseded=%d)\n",
			rep.GradedCount, rep.UsedLLM, rep.AppliedLearnedRule, rep.Artifacts.Total,
			rep.Artifacts.ApprovedAndExecuted, rep.Artifacts.Rejected, rep.Artifacts.ExpiredUnused, rep.Artifacts.Superseded)

	case "ablate":
		requireAutoDreamHolder(vaultDir, "rsi ablate")
		fs := flag.NewFlagSet("rsi ablate", flag.ExitOnError)
		model := fs.String("model", "", "Target upgraded model ID to ablate older model-scoped rules against")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)
		staged, err := rsi.Ablate(rootDir, vaultDir, *model)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi ablate failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(staged)
			return
		}
		fmt.Printf("RSI Ablation Sweep: staged %d deprecation hypothesis(es)\n", len(staged))
		for _, h := range staged {
			fmt.Printf("  - %s: %s (%s)\n", h.ID, h.Title, h.RootCause)
		}

	case "compact":
		requireAutoDreamHolder(vaultDir, "rsi compact")
		fs := flag.NewFlagSet("rsi compact", flag.ExitOnError)
		maxAgeStr := fs.String("max-age", "7d", "Archive draft hypotheses older than this duration (e.g. 7d, 168h)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)
		maxAge, err := parseFlexibleDuration(*maxAgeStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi compact invalid --max-age %q: %v\n", *maxAgeStr, err)
			os.Exit(1)
		}
		rep, err := rsi.Compact(rootDir, vaultDir, maxAge)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi compact failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		fmt.Printf("RSI Compact: archivedDrafts=%d, archivedCanaries=%d, removedGeneral=%v, observations=%d->%d\n",
			rep.ArchivedDrafts, rep.ArchivedCanaries, rep.RemovedGeneralFile, rep.ObservationsBefore, rep.ObservationsAfter)

	case "evolution":
		runRSIEvolutionCLI(rootDir, vaultDir, args)

	case "rollback":
		denyIfAutoCaller(vaultDir, "rsi rollback")
		posID, flagArgs := splitFirstPositionalAndFlags(args)
		fs := flag.NewFlagSet("rsi rollback", flag.ExitOnError)
		reason := fs.String("reason", "", "Reason for 1-click Undo & Tombstone")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if posID == "" && len(fs.Args()) > 0 {
			posID = fs.Args()[0]
		}
		if posID == "" {
			fmt.Fprintln(os.Stderr, "usage: hq rsi rollback <rule-id-or-archive-id> [--reason=\"...\"] [--json]")
			os.Exit(1)
		}
		rec, err := rsi.RollbackArchiveOrRule(rootDir, vaultDir, posID, *reason, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi rollback failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(rec)
			return
		}
		fmt.Printf("Rolled back & tombstoned RSI rule %s (surface %q frozen until %s)\n", rec.ID, rec.Surface, rec.SurfaceCooldownUntil)

	case "status":
		fs := flag.NewFlagSet("rsi status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)
		st := rsi.GetStatus(rootDir, vaultDir)
		cfg := rsi.LoadGovernanceConfig(vaultDir)
		cur := rsi.LoadEvolutionCursor(vaultDir)
		pkts, _ := rsi.ListEvolutionPackets(vaultDir, false)
		pendingEvo := 0
		for _, p := range pkts {
			if p.Status == "pending" {
				pendingEvo++
			}
		}
		if *asJSON {
			printJSON(map[string]interface{}{
				"status":                st,
				"governanceMode":        cfg.GovernanceMode,
				"evolutionPendingCount": pendingEvo,
				"evolutionCursor":       cur,
			})
			return
		}
		fmt.Printf("HQ Recursive Self-Improvement (RSI) Engine Status\n")
		fmt.Printf("  Governance Mode:     %s (cadence: %dd · cooldown: %dd)\n", cfg.GovernanceMode, cfg.EvolutionCadenceDays, cfg.SurfaceCooldownDays)
		fmt.Printf("  Evolution Briefs:    %d pending decision packet(s) (last shadow: %s · last publish: %s)\n",
			pendingEvo, emptyDash(cur.LastWeeklyShadowAt), emptyDash(cur.LastBiWeeklyPublishAt))
		fmt.Printf("  Observations:        %d total (%d open)\n", st.TotalObservations, st.OpenObservations)
		fmt.Printf("  Hypotheses:          %d total (%d verified ready)\n", st.TotalHypotheses, st.VerifiedReady)
		fmt.Printf("  Canary Archive:      %d active canary, %d promoted, %d rejected/reverted tombstones\n", st.ActiveCanaries, st.PromotedPatches, st.RejectedTombstone)
		fmt.Printf("  Actionable Advisories: %d (Ring-1 CLI / script compile / graduation)\n", st.AdvisoryCount)
		fmt.Printf("  Skill Rule Budget:   %d/%d global active rsi:rule block(s) across %d skill(s) (overlay cap: %d/skill)\n",
			st.ActiveSkillRules, rsi.MaxGlobalActiveRules, st.TotalSkills, extension.MaxOverlayRulesPerSkill)
		if !st.QuotaAllowed {
			fmt.Printf("  Quota Circuit Breaker: PAUSED (%s)\n", st.QuotaMessage)
		} else {
			fmt.Printf("  Quota Circuit Breaker: OK (<75%% rolling utilization)\n")
		}

	case "export":
		requireAutoDreamHolder(vaultDir, "rsi export")
		fs := flag.NewFlagSet("rsi export", flag.ExitOnError)
		upstream := fs.Bool("upstream", false, "Export clean Vault rule/hypothesis into Tier 2 upstream PR branch")
		convID := fs.String("conv", "", "Optional conversation ID")
		asJSON := fs.Bool("json", false, "Output JSON")
		posID, flagArgs := splitFirstPositionalAndFlags(args)
		_ = fs.Parse(flagArgs)
		if posID == "" && len(fs.Args()) > 0 {
			posID = fs.Args()[0]
		}
		if posID == "" {
			fmt.Fprintln(os.Stderr, "usage: hq rsi export --upstream <rule-id-or-rsi-id> [--conv=<conv-id>] [--json]")
			os.Exit(1)
		}
		if !*upstream {
			fmt.Fprintln(os.Stderr, "hq rsi export currently requires --upstream to graduate a Vault rule to an upstream PR")
			os.Exit(1)
		}
		if *convID == "" {
			*convID = vault.ResolveConversationID()
		}
		prop, hyp, err := rsi.ExportUpstream(rootDir, vaultDir, posID, *convID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi export failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{
				"proposal":   prop,
				"hypothesis": hyp,
			})
			return
		}
		fmt.Printf("Staged Tier 2 upstream RSI PR proposal %s for %s (branch: %s, worktree: %s, sha256: %s)\n",
			prop.ID, posID, hyp.Branch, hyp.WorktreeDir, shortPrefix(prop.SHA256, 12))
		fmt.Printf("  Approve with: %s approve %s --sha256=%s\n", displayHQCmd(rootDir), prop.ID, shortPrefix(prop.SHA256, 12))

	case "migrate-overlays":
		requireAutoDreamHolder(vaultDir, "rsi migrate-overlays")
		fs := flag.NewFlagSet("rsi migrate-overlays", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(args)
		rep, err := rsi.MigrateOverlays(rootDir, vaultDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi migrate-overlays failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		fmt.Printf("Migrated %d tracked RSI rule(s) into personal Vault overlays/skills (cleanedFiles=%d, updatedTargets=%d)\n",
			rep.ExtractedRules, len(rep.CleanedFiles), len(rep.UpdatedTargets))

	default:
		fmt.Fprintf(os.Stderr, "unknown rsi subcommand: %s (expected mine, context, record-correction, hypothesize, calibrate, verify, probes, record-probe, propose, apply, stage-nightly, eval, ablate, compact, export, migrate-overlays, evolution, rollback, status)\n", sub)
		os.Exit(1)
	}
}

func denyIfAutoCaller(vaultDir, verb string) {
	callerConv := hostpaths.ResolveConversationID()
	if callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
		fmt.Fprintf(os.Stderr, "hq %s denied: unattended [Auto] workers cannot execute human Evolution decisions or rollbacks\n", verb)
		os.Exit(1)
	}
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "never"
	}
	return s
}

func runRSIEvolutionCLI(rootDir, vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "status")
	switch sub {
	case "status", "list":
		fs := flag.NewFlagSet("rsi evolution status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		cfg := rsi.LoadGovernanceConfig(vaultDir)
		cur := rsi.LoadEvolutionCursor(vaultDir)
		brief, _ := rsi.LatestEvolutionBrief(vaultDir)
		pkts, _ := rsi.ListEvolutionPackets(vaultDir, true)
		if *asJSON {
			printJSON(map[string]interface{}{
				"config":      cfg,
				"cursor":      cur,
				"latestBrief": brief,
				"packets":     pkts,
			})
			return
		}
		fmt.Printf("RSI Multi-Horizon Evolution (mode=%s · cadence=%dd · cooldown=%dd)\n", cfg.GovernanceMode, cfg.EvolutionCadenceDays, cfg.SurfaceCooldownDays)
		fmt.Printf("  Last Daily Hygiene:   %s\n", emptyDash(cur.LastDailyHygieneAt))
		fmt.Printf("  Last Weekly Shadow:   %s (gate calls this week: %d/%d)\n", emptyDash(cur.LastWeeklyShadowAt), cur.WeeklyGateCallsUsed, cfg.WeeklyReplayMaxGateCalls)
		fmt.Printf("  Last Bi-Weekly Brief: %s (period: %s · packets: %d)\n", emptyDash(cur.LastBiWeeklyPublishAt), emptyDash(cur.LastPublishedPeriodID), cur.LastPublishedCount)
		for _, p := range pkts {
			fmt.Printf("  - [%s] %s (%s · %s · replay %d/%d fixed, %d/%d reg)\n",
				p.Status, p.ID, p.Substrate, p.Surface, p.ReplayScorecard.FailFixed, p.ReplayScorecard.FailTotal, p.ReplayScorecard.PassRegressions, p.ReplayScorecard.PassTotal)
		}

	case "run-shadow":
		fs := flag.NewFlagSet("rsi evolution run-shadow", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		now := time.Now().UTC()
		pCfg := proactive.LoadConfig(vaultDir)
		var gateFn rsi.ReplayGateFunc
		if kernel.HasReachableLSSession(vaultDir) {
			gateFn = func(ctx context.Context, prompt string) (string, error) {
				return kernel.RunHiddenGatePrompt(ctx, vaultDir, prompt, pCfg.MaxDailyGateCalls, now)
			}
		}
		rep, err := rsi.RunWeeklyShadowReplay(context.Background(), rootDir, vaultDir, gateFn, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi evolution run-shadow failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		fmt.Printf("Weekly Shadow Replay: scanned=%d qualified=%d replayed=%d admitted=%d dropped=%d gateCalls=%d\n",
			rep.ScannedOpen, rep.QualifiedCount, rep.ReplayedCount, len(rep.AdmittedIDs), len(rep.DroppedShadowIDs), rep.GateCallsUsed)

	case "publish":
		fs := flag.NewFlagSet("rsi evolution publish", flag.ExitOnError)
		force := fs.Bool("force", false, "Bypass 14-day cadence check")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		brief, published, err := rsi.PublishBiWeeklyEvolutionBrief(rootDir, vaultDir, time.Now().UTC(), *force)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi evolution publish failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{"published": published, "brief": brief})
			return
		}
		if !published || brief == nil {
			fmt.Println("Evolution Brief publish skipped (cadence not yet due or disabled)")
			return
		}
		fmt.Printf("Published Bi-Weekly Evolution Brief %s (%d packet(s), %d longitudinal scorecard(s))\n", brief.PeriodID, len(brief.Packets), len(brief.Scorecards))

	case "show":
		posID, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("rsi evolution show", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if posID == "" && len(fs.Args()) > 0 {
			posID = fs.Args()[0]
		}
		pkts, _ := rsi.ListEvolutionPackets(vaultDir, true)
		for _, p := range pkts {
			if p.ID == posID {
				if *asJSON {
					printJSON(p)
					return
				}
				fmt.Printf("%s [%s · %s]\n  Persistence: %d start days / %d ISO weeks / %d convs (%dx)\n  Root Cause:  %s\n  Change:      %s\n  Blast:       %s\n  Replay:      %d/%d fixed, %d/%d healthy regressions (~%.1f turns/wk, ~%.1f min/wk saved)\n  Stability:   %s\n",
					p.Title, p.Status, p.Surface,
					p.Persistence.DistinctStartDays, p.Persistence.DistinctISOWeeks, p.Persistence.DistinctConvs, p.Persistence.TotalOccurrences,
					p.RootCauseSummary, p.BeforeAfterSummary, p.BlastRadius,
					p.ReplayScorecard.FailFixed, p.ReplayScorecard.FailTotal, p.ReplayScorecard.PassRegressions, p.ReplayScorecard.PassTotal,
					p.ReplayScorecard.EstTurnsSavedPerWeek, p.ReplayScorecard.EstMinsSavedPerWeek, p.StabilityCommitment)
				return
			}
		}
		fmt.Fprintf(os.Stderr, "evolution packet %q not found\n", posID)
		os.Exit(1)

	case "adopt":
		denyIfAutoCaller(vaultDir, "rsi evolution adopt")
		posID, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("rsi evolution adopt", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if posID == "" && len(fs.Args()) > 0 {
			posID = fs.Args()[0]
		}
		res, err := rsi.AdoptEvolutionPacket(rootDir, vaultDir, posID, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi evolution adopt failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(res)
			return
		}
		fmt.Printf("Adopted Evolution Packet %s (mode=%s · surface %q locked 30d)\n", res.Packet.ID, res.AppliedMode, res.Packet.Surface)
		if res.SpawnSlug != "" {
			fmt.Printf("  Next: hq spawn --task=%s --prompt=%q\n", res.SpawnSlug, res.SpawnPrompt)
		}

	case "watch":
		denyIfAutoCaller(vaultDir, "rsi evolution watch")
		posID, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("rsi evolution watch", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if posID == "" && len(fs.Args()) > 0 {
			posID = fs.Args()[0]
		}
		pkt, err := rsi.WatchEvolutionPacket(vaultDir, posID, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi evolution watch failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(pkt)
			return
		}
		fmt.Printf("Deferred Evolution Packet %s to shadow watch until %s\n", pkt.ID, pkt.WatchUntil)

	case "dismiss":
		denyIfAutoCaller(vaultDir, "rsi evolution dismiss")
		posID, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("rsi evolution dismiss", flag.ExitOnError)
		reason := fs.String("reason", "", "Why this pattern is intended behavior")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if posID == "" && len(fs.Args()) > 0 {
			posID = fs.Args()[0]
		}
		pkt, err := rsi.DismissEvolutionPacket(vaultDir, posID, *reason, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq rsi evolution dismiss failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(pkt)
			return
		}
		fmt.Printf("Dismissed & tombstoned Evolution Packet %s (cluster=%s)\n", pkt.ID, pkt.ClusterKey)

	default:
		fmt.Fprintf(os.Stderr, "unknown rsi evolution subcommand: %s (expected status, run-shadow, publish, show, adopt, watch, dismiss)\n", sub)
		os.Exit(1)
	}
}

func parseRSIIDAndJSONFlag(name, usage string, args []string, extra func(*flag.FlagSet)) (string, *flag.FlagSet, *bool) {
	id, flagArgs := splitFirstPositionalAndFlags(args)
	fs, asJSON := newJSONFlagSet(name)
	if extra != nil {
		extra(fs)
	}
	_ = fs.Parse(flagArgs)
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(1)
	}
	return id, fs, asJSON
}

func stripASCIIControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func formatEvalSplitLine(label string, s rsi.EvalSplitMetrics) string {
	tail := fmt.Sprintf("p95=%s · p99=%s · max=%s/sess",
		obs.FormatTokensCompact(s.P95TokensPerSession),
		obs.FormatTokensCompact(s.P99TokensPerSession),
		obs.FormatTokensCompact(s.MaxTokensPerSession))
	if safeID := shortPrefix(stripASCIIControl(s.MaxTokensSessionID), 8); safeID != "" {
		tail += fmt.Sprintf(" (%s)", safeID)
	}
	return fmt.Sprintf("  %-16s %d convs · %d turns · %.1f err/100t · %.0f tok/turn · %s",
		label, s.Conversations, s.Turns, s.ErrorRatePer100Turns, s.MeanTokensPerTurn, tail)
}

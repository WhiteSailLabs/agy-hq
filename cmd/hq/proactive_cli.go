package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/offer"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/sandbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/timers"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/watcher"
	"github.com/zjshen14/agy-hq/internal/webui"
)

func runOutboxCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")
	now := time.Now()

	switch sub {
	case "add":
		fs := flag.NewFlagSet("outbox add", flag.ExitOnError)
		tier := fs.String("tier", outbox.TierBriefRollup, "Delivery tier (interrupt, brief_rollup, ideas_feed, silent_ledger)")
		scope := fs.String("scope", "general", "Topic/task scope")
		skill := fs.String("skill", "", "Originating skill name")
		title := fs.String("title", "", "Concise item title")
		summary := fs.String("summary", "", "Detailed summary or rationale")
		summaryStdin := fs.Bool("summary-stdin", false, "Read detailed summary from stdin (avoids shell quoting of $, quotes, or newlines)")
		slug := fs.String("slug", "", "Optional suggested task/topic slug")
		connectorFlag := fs.String("connector", "", "Optional originating connector ID")
		accountFlag := fs.String("account", "", "Optional originating account alias")
		threadFlag := fs.String("thread", "", "Optional originating thread/item key for per-thread interrupt cooldown")
		incidentKey := fs.String("incident-key", "", "Optional incident correlation / burst coalescing key")
		entityKey := fs.String("entity-key", "", "Optional structured entity key for state-aware dedupe (e.g. pr:42:build)")
		stateFlag := fs.String("state", "", "Optional entity state (e.g. failing, passing) for transition-safe dedupe")
		decisionsJSON := fs.String("decisions-json", "", "Optional JSON array of DecisionOption buttons (max 4)")
		prepJSON := fs.String("prep-json", "", "Optional RFC-0038 structured prep payload JSON (<= 6 KiB)")
		prepB64 := fs.String("prep-b64", "", "Optional RFC-0038 base64-encoded structured prep payload JSON (<= 6 KiB decoded)")
		prepSummaryFlag := fs.String("prep-summary", "", "Optional concise recommendation/prep summary (<= 600 runes)")
		actionKindFlag := fs.String("action-kind", "", "Optional closed recommended next-step morphology: reply | task | decision")
		updateExisting := fs.Bool("update-existing", false, "Update an existing open outbox item in place (checked before cooldowns, trust-partitioned)")
		targetCardFlag := fs.String("target-card", "", "Optional pinned open card ID for strict append-only cross-thread merge")
		ackItemsFlag := fs.String("ack-items", "", "Optional comma-separated watcher item/event IDs to acknowledge sequentially after outbox add")
		proposalIDsRaw := fs.String("proposal-ids", "", "Optional comma-separated proposal IDs linked to this outbox item")
		corrDomain := fs.String("corroborate-domain", "", "Optional sender/merchant domain for Mode B pre-interrupt corroboration")
		corrTokensRaw := fs.String("corroborate-tokens", "", "Optional comma-separated entity/amount tokens for Mode B corroboration")
		corrAfter := fs.String("after", "", "Optional RFC3339 original alert timestamp for Mode B corroboration")
		noCorroborate := fs.Bool("no-corroborate", false, "Opt out of automatic Mode B failure corroboration")
		critical := fs.Bool("critical", false, "Critical breach override (bypasses quiet-hours hold)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		if *summaryStdin {
			b, rErr := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
			if rErr != nil {
				fmt.Fprintf(os.Stderr, "hq outbox add: read --summary-stdin failed: %v\n", rErr)
				os.Exit(1)
			}
			if !utf8.Valid(b) {
				fmt.Fprintln(os.Stderr, "hq outbox add: --summary-stdin must be valid UTF-8")
				os.Exit(1)
			}
			*summary = strings.TrimSpace(string(b))
		}
		type outboxPrepPayload struct {
			Title         string                  `json:"title,omitempty"`
			Summary       string                  `json:"summary,omitempty"`
			Tier          string                  `json:"tier,omitempty"`
			Scope         string                  `json:"scope,omitempty"`
			IncidentKey   string                  `json:"incidentKey,omitempty"`
			EntityKey     string                  `json:"entityKey,omitempty"`
			State         string                  `json:"state,omitempty"`
			Decisions     []outbox.DecisionOption `json:"decisions,omitempty"`
			ProposalIDs   []string                `json:"proposalIds,omitempty"`
			PrepCompleted bool                    `json:"prepCompleted,omitempty"`
			PrepSummary   string                  `json:"prepSummary,omitempty"`
			ActionKind    string                  `json:"actionKind,omitempty"`
			InShort       string                  `json:"inShort,omitempty"`
			WhyNow        string                  `json:"whyNow,omitempty"`
			DeadlineAt    string                  `json:"deadlineAt,omitempty"`
			RelevantUntil string                  `json:"relevantUntil,omitempty"`
			Evidence      []outbox.EvidenceRef    `json:"evidence,omitempty"`
			BodyMarkdown  string                  `json:"bodyMarkdown,omitempty"`
			UpdateSummary string                  `json:"updateSummary,omitempty"`
			WakePredicate *outbox.WakePredicate   `json:"wakePredicate,omitempty"`
		}
		var prep outboxPrepPayload
		usedPrepFlag := strings.TrimSpace(*prepJSON) != "" || strings.TrimSpace(*prepB64) != ""
		if strings.TrimSpace(*prepJSON) != "" && strings.TrimSpace(*prepB64) != "" {
			fmt.Fprintln(os.Stderr, "hq outbox add: --prep-json and --prep-b64 are mutually exclusive")
			os.Exit(1)
		}
		const maxPrepDecodedBytes = 6 * 1024
		if usedPrepFlag {
			var rawPrep []byte
			if strings.TrimSpace(*prepB64) != "" {
				b64 := strings.TrimSpace(*prepB64)
				if !regexp.MustCompile(`^[A-Za-z0-9+/=]+$`).MatchString(b64) {
					fmt.Fprintln(os.Stderr, "hq outbox add: --prep-b64 must contain strictly base64 characters [A-Za-z0-9+/=]")
					os.Exit(1)
				}
				decBytes, dErr := base64.StdEncoding.DecodeString(b64)
				if dErr != nil {
					fmt.Fprintf(os.Stderr, "hq outbox add: invalid --prep-b64: %v\n", dErr)
					os.Exit(1)
				}
				rawPrep = decBytes
			} else {
				rawPrep = []byte(strings.TrimSpace(*prepJSON))
			}
			if len(rawPrep) > maxPrepDecodedBytes {
				fmt.Fprintf(os.Stderr, "hq outbox add: decoded prep payload exceeds %d-byte cap (%d bytes)\n", maxPrepDecodedBytes, len(rawPrep))
				os.Exit(1)
			}
			dec := json.NewDecoder(bytes.NewReader(rawPrep))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&prep); err != nil {
				fmt.Fprintf(os.Stderr, "hq outbox add: invalid prep payload JSON: %v\n", err)
				os.Exit(1)
			}
			if strings.TrimSpace(*title) == "" && strings.TrimSpace(prep.Title) != "" {
				*title = strings.TrimSpace(prep.Title)
			}
			if strings.TrimSpace(*summary) == "" && strings.TrimSpace(prep.Summary) != "" {
				*summary = strings.TrimSpace(prep.Summary)
			}
			if strings.TrimSpace(prep.Tier) != "" {
				*tier = strings.TrimSpace(prep.Tier)
			}
			if *scope == "general" && strings.TrimSpace(prep.Scope) != "" {
				*scope = strings.TrimSpace(prep.Scope)
			}
			if strings.TrimSpace(*incidentKey) == "" && strings.TrimSpace(prep.IncidentKey) != "" {
				*incidentKey = strings.TrimSpace(prep.IncidentKey)
			}
			if strings.TrimSpace(*entityKey) == "" && strings.TrimSpace(prep.EntityKey) != "" {
				*entityKey = strings.TrimSpace(prep.EntityKey)
			}
			if strings.TrimSpace(*stateFlag) == "" && strings.TrimSpace(prep.State) != "" {
				*stateFlag = strings.TrimSpace(prep.State)
			}
		}
		if strings.TrimSpace(*prepSummaryFlag) != "" {
			if strings.TrimSpace(prep.PrepSummary) == "" {
				prep.PrepSummary = strings.TrimSpace(*prepSummaryFlag)
			}
			if !usedPrepFlag {
				prep.PrepCompleted = true
			}
		}
		targetCardID := strings.TrimSpace(*targetCardFlag)
		if strings.TrimSpace(*title) == "" {
			allowNoTitle := (targetCardID != "" || *updateExisting) &&
				(strings.TrimSpace(*summary) != "" || strings.TrimSpace(prep.UpdateSummary) != "" || strings.TrimSpace(prep.PrepSummary) != "" || strings.TrimSpace(prep.BodyMarkdown) != "")
			if !allowNoTitle {
				fmt.Fprintln(os.Stderr, "usage: hq outbox add --title=\"...\" [--tier=brief_rollup|ideas_feed|interrupt|silent_ledger] [--scope=...] [--skill=...] [--summary=\"...\" | --summary-stdin] [--prep-json='...' | --prep-b64=...] [--prep-summary=\"...\"] [--update-existing] [--target-card=<id>] [--ack-items=<id,...>] [--incident-key=...] [--decisions-json='[...]'] [--critical]")
				os.Exit(1)
			}
		}
		var decisions []outbox.DecisionOption
		if len(prep.Decisions) > 0 {
			decisions = append(decisions, prep.Decisions...)
		}
		if strings.TrimSpace(*decisionsJSON) != "" {
			if err := json.Unmarshal([]byte(*decisionsJSON), &decisions); err != nil {
				fmt.Fprintf(os.Stderr, "hq outbox add: invalid --decisions-json: %v\n", err)
				os.Exit(1)
			}
		}
		var propIDs []string
		if len(prep.ProposalIDs) > 0 {
			propIDs = append(propIDs, prep.ProposalIDs...)
		}
		if strings.TrimSpace(*proposalIDsRaw) != "" {
			propIDs = append(propIDs, splitCSV(*proposalIDsRaw)...)
		}
		taintRec, _ := checkCallerTaintedEnv(vaultDir)
		callerConv, isTainted, isAuto, isSubagent := callerTrustState(vaultDir)
		isRestricted := isTainted || isAuto || isSubagent
		rawActionKind := strings.TrimSpace(*actionKindFlag)
		if rawActionKind == "" {
			rawActionKind = strings.TrimSpace(prep.ActionKind)
		}
		normActionKind, akErr := outbox.NormalizeActionKind(rawActionKind)
		if akErr != nil {
			fmt.Fprintf(os.Stderr, "hq outbox add: %v\n", akErr)
			os.Exit(1)
		}
		obItem := outbox.OutboxItem{
			SourceSkill:   *skill,
			Scope:         *scope,
			Tier:          *tier,
			Title:         *title,
			Summary:       *summary,
			IncidentKey:   strings.TrimSpace(*incidentKey),
			EntityKey:     strings.TrimSpace(*entityKey),
			State:         strings.TrimSpace(*stateFlag),
			Decisions:     decisions,
			ProposalIDs:   propIDs,
			SuggestedSlug: *slug,
			Connector:     strings.TrimSpace(*connectorFlag),
			Account:       strings.TrimSpace(*accountFlag),
			ThreadKey:     strings.TrimSpace(*threadFlag),
			Tainted:       isTainted,
			Critical:      *critical,
			PrepCompleted: prep.PrepCompleted,
			PrepSummary:   prep.PrepSummary,
			ActionKind:    normActionKind,
			InShort:       prep.InShort,
			WhyNow:        prep.WhyNow,
			DeadlineAt:    strings.TrimSpace(prep.DeadlineAt),
			RelevantUntil: strings.TrimSpace(prep.RelevantUntil),
			Evidence:      prep.Evidence,
			WakePredicate: prep.WakePredicate,
			BodyMarkdown:  prep.BodyMarkdown,
		}
		if !isTainted && strings.TrimSpace(callerConv) != "" {
			obItem.SourceConvID = strings.TrimSpace(callerConv)
		}
		switch {
		case isTainted:
			obItem.EmitterClass = "tainted"
		case isAuto:
			obItem.EmitterClass = "auto"
		case isSubagent:
			obItem.EmitterClass = "subagent"
		default:
			obItem.EmitterClass = "interactive"
		}
		ackItems := splitCSV(*ackItemsFlag)
		var (
			authenticatedActor   string
			actorDomain          string
			actorDomainKnown     bool
			pinnedOpenCardIDs    []string
			researchTargetCardID string
			allLeased            []events.Event
			matchedLeased        []events.Event
		)
		if isTainted {
			authzPol := authz.Resolve(vaultDir, taintRec.ConvID, authz.ResolveHints{})
			if authzPol.Profile == authz.ProfileFailClosed {
				fmt.Fprintf(os.Stderr, "hq outbox add blocked: tainted session %s resolved to fail_closed (%s)\n", taintRec.ConvID, authzPol.TaintReason)
				os.Exit(1)
			}
			obItem.Critical = false
			obItem.Force = false
			obItem.SourceConvID = taintRec.ConvID
			scopedTargets := effectiveTaintScopedTargets(taintRec)
			pinnedOpenCardIDs = effectiveTaintOpenCardIDs(taintRec)
			requireExplicitTarget := len(scopedTargets) > 1 ||
				strings.TrimSpace(taintRec.Connector) == "" ||
				strings.TrimSpace(taintRec.Account) == ""
			if requireExplicitTarget {
				if obItem.Connector == "" || obItem.Account == "" || obItem.ThreadKey == "" {
					fmt.Fprintf(os.Stderr, "hq outbox add blocked: multi-connector/scoped tainted session %s requires explicit --connector, --account, and --thread flags\n", taintRec.ConvID)
					os.Exit(1)
				}
			} else {
				if obItem.Connector == "" {
					obItem.Connector = taintRec.Connector
				}
				if obItem.Account == "" {
					obItem.Account = taintRec.Account
				}
				if obItem.ThreadKey == "" && len(taintRec.ItemKeys) > 0 {
					obItem.ThreadKey = taintRec.ItemKeys[0]
				}
			}
			if sErr := offer.VerifyTaintedThreadScope(vaultDir, taintRec.ConvID, obItem.Connector, obItem.Account, obItem.ThreadKey, taintRec); sErr != nil {
				fmt.Fprintf(os.Stderr, "hq outbox add blocked: %v\n", sErr)
				os.Exit(1)
			}
			if obItem.Connector != "" && obItem.ThreadKey != "" {
				obItem.ThreadKey = taint.NormThreadKey(obItem.Connector, obItem.ThreadKey)
			}
			if pinned := resolvePinnedCallerSkill(vaultDir, callerConv); pinned != "" {
				obItem.SourceSkill = pinned
			} else {
				obItem.SourceSkill = "inbox-triage"
			}
			// Copy Ring-0-computed urgency flags, SourceEventAt, verified ConnectorAnchors,
			// and composite ProcessedItemIDs from the caller's leased events (never worker-supplied).
			if leased, lErr := events.ListLeasedByConversation(vaultDir, callerConv); lErr == nil {
				allLeased = leased
				matchedLeased = filterLeasedEventsForThread(leased, obItem.Connector, obItem.Account, obItem.ThreadKey)
				var maxEvTS time.Time
				for _, ev := range matchedLeased {
					if evTS, tErr := time.Parse(time.RFC3339, strings.TrimSpace(ev.CreatedAt)); tErr == nil && evTS.After(maxEvTS) {
						maxEvTS = evTS
					} else if evTS, tErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(ev.CreatedAt)); tErr == nil && evTS.After(maxEvTS) {
						maxEvTS = evTS
					}
					if sf := strings.TrimSpace(ev.Metadata["signal_flags"]); sf != "" {
						for _, part := range strings.Split(sf, ",") {
							tok := strings.TrimSpace(part)
							if tok == "" {
								continue
							}
							if k, v, ok := strings.Cut(tok, "="); ok {
								k = strings.TrimSpace(k)
								v = strings.TrimSpace(v)
								if k != "" && strings.EqualFold(v, "true") {
									obItem.SignalFlags = store.AppendUniqueTrimmed(obItem.SignalFlags, k)
								}
								continue
							}
							obItem.SignalFlags = store.AppendUniqueTrimmed(obItem.SignalFlags, tok)
						}
					}
					for _, pid := range collectLeasedCompositeItemIDs(obItem.Connector, obItem.Account, ev) {
						obItem.ProcessedItemIDs = store.AppendUniqueTrimmed(obItem.ProcessedItemIDs, pid)
					}
					obItem.ConnectorAnchors = extractVerifiedConnectorAnchors(vaultDir, obItem.Connector, ev.Metadata, obItem.ConnectorAnchors)
				}
				if !maxEvTS.IsZero() {
					obItem.SourceEventAt = maxEvTS.UTC().Format(time.RFC3339)
				}
			}
			// Vector C Guard (RFC-0041 §2.6): validate BEFORE AddWithOptions that every --ack-items key
			// belongs strictly to the emitted card's exact (connector, account, normThreadKey).
			if len(ackItems) > 0 {
				if vErr := validateTaintedAckItemsForThread(ackItems, obItem.Connector, obItem.Account, obItem.ThreadKey, allLeased, matchedLeased); vErr != nil {
					fmt.Fprintf(os.Stderr, "hq outbox add blocked: %v\n", vErr)
					os.Exit(1)
				}
				if strings.EqualFold(strings.TrimSpace(obItem.Tier), outbox.TierSilentLedger) {
					if p0Err := checkUncorroboratedP0AckItems(vaultDir, "silent_ledger", obItem, ackItems, matchedLeased, now); p0Err != nil {
						fmt.Fprintf(os.Stderr, "hq outbox add blocked: %v\n", p0Err)
						os.Exit(1)
					}
				}
			}
			// Ring-0 Authenticated Actor & Domain Resolution (RFC-0041 §4.2):
			// strictly resolved from private pre-staged thread envelope, failing closed to "unknown:<conn>:<acct>".
			authenticatedActor, actorDomain, actorDomainKnown = resolveRing0GuardrailActor(
				vaultDir, obItem.Connector, obItem.Account, obItem.ThreadKey, obItem.EntityKey, matchedLeased, now,
			)
		} else {
			if obItem.Connector != "" && obItem.ThreadKey != "" {
				obItem.ThreadKey = taint.NormThreadKey(obItem.Connector, obItem.ThreadKey)
			}
			if isAuto || isSubagent {
				if pinned := resolvePinnedCallerSkill(vaultDir, callerConv); pinned != "" {
					obItem.SourceSkill = pinned
				}
			}
			// RFC-0041 B6.4: For untainted [Auto] manual Deep Research callers, resolve the single-card
			// prep-fields-only target strictly from Ring-0 leased event metadata (never from a CLI flag).
			if isAuto && strings.TrimSpace(callerConv) != "" {
				if leased, lErr := events.ListLeasedByConversation(vaultDir, callerConv); lErr == nil {
					for _, ev := range leased {
						if ev.Metadata == nil {
							continue
						}
						if rtID := strings.TrimSpace(ev.Metadata["research_target_card_id"]); rtID != "" {
							researchTargetCardID = rtID
							break
						}
					}
				}
			}
		}
		if isRestricted && len(obItem.ProposalIDs) > 0 {
			pending, pErr := approvals.List(vaultDir)
			if pErr != nil {
				fmt.Fprintf(os.Stderr, "hq outbox add blocked: failed to verify proposal ownership: %v\n", pErr)
				os.Exit(1)
			}
			byID := make(map[string]approvals.Proposal, len(pending))
			for _, p := range pending {
				byID[p.ID] = p
			}
			for _, pid := range obItem.ProposalIDs {
				prop, ok := byID[pid]
				if !ok {
					fmt.Fprintf(os.Stderr, "hq outbox add blocked: proposal %q is not a pending proposal\n", pid)
					os.Exit(1)
				}
				if callerConv == "" || !strings.EqualFold(strings.TrimSpace(prop.ConversationID), callerConv) {
					fmt.Fprintf(os.Stderr, "hq outbox add blocked: proposal %q does not belong to caller conversation\n", pid)
					os.Exit(1)
				}
				if isTainted {
					if tc := strings.TrimSpace(prop.TargetConnector); tc != "" && !strings.EqualFold(tc, obItem.Connector) {
						fmt.Fprintf(os.Stderr, "hq outbox add blocked: proposal %q connector %q mismatches outbox connector %q\n", pid, tc, obItem.Connector)
						os.Exit(1)
					}
					if ta := strings.TrimSpace(prop.TargetAccount); ta != "" && obItem.Account != "" && !strings.EqualFold(ta, obItem.Account) {
						fmt.Fprintf(os.Stderr, "hq outbox add blocked: proposal %q account %q mismatches outbox account %q\n", pid, ta, obItem.Account)
						os.Exit(1)
					}
					if tt := strings.TrimSpace(prop.TargetThreadKey); tt != "" && taint.NormThreadKey(obItem.Connector, tt) != taint.NormThreadKey(obItem.Connector, obItem.ThreadKey) {
						fmt.Fprintf(os.Stderr, "hq outbox add blocked: proposal %q thread %q mismatches outbox thread %q\n", pid, tt, obItem.ThreadKey)
						os.Exit(1)
					}
				}
			}
		}
		if *noCorroborate {
			obItem.Corroboration = &outbox.CorroborationSpec{Disabled: true}
		} else if strings.TrimSpace(*corrDomain) != "" || strings.TrimSpace(*corrTokensRaw) != "" || strings.TrimSpace(*corrAfter) != "" {
			obItem.Corroboration = &outbox.CorroborationSpec{
				Mode:           outbox.VerifyModeConnectorCorroborate,
				Connector:      obItem.Connector,
				Account:        obItem.Account,
				SenderDomain:   strings.TrimSpace(*corrDomain),
				EntityTokens:   splitCSV(*corrTokensRaw),
				AfterTimestamp: strings.TrimSpace(*corrAfter),
				HoldWindow:     outbox.DefaultCorroborationHoldWindow.String(),
			}
		}
		if callerConv != "" {
			if evID, isSilent := kernel.HasSilentDeliveryAutoAttempt(vaultDir, callerConv); isSilent {
				if evID == "sleep-consolidate" {
					if dr, ok := vault.LoadDreamRun(vaultDir); ok && strings.TrimSpace(dr.EventID) != "" {
						evID = strings.TrimSpace(dr.EventID)
					}
				}
				outbox.ApplySilentDeliveryCeiling(&obItem, "silent_ledger", evID)
			}
		}
		pCfg := proactive.LoadConfig(vaultDir)
		item, cooledDown, err := outbox.AddWithOptions(vaultDir, obItem, outbox.AddOptions{
			UpdateExisting:       *updateExisting,
			UpdateSummary:        prep.UpdateSummary,
			EnforcePrepGate:      usedPrepFlag,
			TargetCardID:         targetCardID,
			PinnedOpenCardIDs:    pinnedOpenCardIDs,
			AuthenticatedActor:   authenticatedActor,
			ActorDomain:          actorDomain,
			ActorDomainKnown:     actorDomainKnown,
			ResearchTargetCardID: researchTargetCardID,
			MaxInterruptsBatch:   pCfg.MaxInterruptsPerBatch,
			MaxTaintedDecideHr:   pCfg.MaxTaintedDecidePerHr,
			MaxTaintedDecideDay:  pCfg.MaxTaintedDecidePerDay,
		}, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox add failed: %v\n", err)
			os.Exit(1)
		}
		// Sequentially acknowledge paired watcher items strictly AFTER AddWithOptions releases RankOutbox (zero nested locks).
		// Do NOT set FromOutbox: true on silent_ledger emits so P0 noise guards and acked_noise auditing still apply.
		var ackRes *watcher.AckResult
		if len(ackItems) > 0 {
			isSilentEmit := strings.EqualFold(strings.TrimSpace(obItem.Tier), outbox.TierSilentLedger) ||
				(!cooledDown && strings.EqualFold(strings.TrimSpace(item.Tier), outbox.TierSilentLedger))
			ackOpts := watcher.AckOptions{
				ItemIDs:    ackItems,
				FromOutbox: !isSilentEmit,
			}
			if isSilentEmit {
				ackOpts.Disposition = "noise"
				ackOpts.Reason = "silent_ledger"
			}
			ar, aErr := watcher.AckWithOptions(context.Background(), vaultDir, callerConv, ackOpts, now)
			if aErr != nil {
				fmt.Fprintf(os.Stderr, "hq outbox add: saved %s, but --ack-items failed: %v\n", item.ID, aErr)
				os.Exit(1)
			}
			ackRes = &ar
		}
		// RFC-0045 §3.3: Ring-0 automatic isolated single-thread draft fan-out runs strictly AFTER
		// outbox.AddWithOptions and watcher.AckWithOptions release all locks (zero nested locks,
		// strictly S-8 silent — emits zero stdout/stderr/--json details back to tainted callers).
		_ = maybeEnqueueAutoDraft(vaultDir, item, cooledDown, targetCardID != "", now)
		syncConsoleIfAllowed(vaultDir)
		if *asJSON {
			outObj := map[string]interface{}{"item": item, "cooledDown": cooledDown}
			if ackRes != nil {
				outObj["ackResult"] = ackRes
			}
			printJSON(outObj)
			return
		}
		if ackRes != nil {
			fmt.Printf("Added outbox item %s [tier=%s, status=%s, cooledDown=%v, downgradedBy=%s, acked=%d]\n", item.ID, item.Tier, item.Status, cooledDown, item.DowngradedBy, ackRes.Acked)
			return
		}
		fmt.Printf("Added outbox item %s [tier=%s, status=%s, cooledDown=%v, downgradedBy=%s]\n", item.ID, item.Tier, item.Status, cooledDown, item.DowngradedBy)

	case "list":
		fs := flag.NewFlagSet("outbox list", flag.ExitOnError)
		tier := fs.String("tier", "", "Optional tier filter")
		status := fs.String("status", "", "Optional status filter (pending, delivered, promoted, snoozed, dismissed, expired)")
		needsMeFlag := fs.Bool("needs-me", false, "Render the unified RFC-0039 Needs Me view")
		disposition := fs.String("disposition", "", "Filter by RFC-0039 classifier disposition (ask, ask_stale, fyi, notice, idea, snoozed, muted, dwell, settled, absorbed, ledger, closed)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		if *needsMeFlag || strings.TrimSpace(*disposition) != "" {
			view, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{})
			if err != nil {
				fmt.Fprintf(os.Stderr, "hq outbox list failed: %v\n", err)
				os.Exit(1)
			}
			if wantDisp := strings.ToLower(strings.TrimSpace(*disposition)); wantDisp != "" {
				if wantDisp == "dwell" {
					wantDisp = outbox.DispPendingDwell
				}
				var matched []needsme.ItemEntry
				for _, cl := range view.Classified {
					if cl.Result.Disposition == wantDisp || (wantDisp == "stale" && cl.Result.Disposition == outbox.DispAskStale) {
						matched = append(matched, cl)
					}
				}
				if *asJSON {
					printJSON(matched)
					return
				}
				if len(matched) == 0 {
					fmt.Printf("No outbox items with disposition %q.\n", *disposition)
					return
				}
				for _, cl := range matched {
					fmt.Printf("- [%s] (%s:%s · %s/%s) %s\n", cl.Item.ID, cl.Result.Disposition, cl.Result.Reason, cl.Item.Tier, cl.Item.Status, cl.Item.Title)
				}
				return
			}
			if *asJSON {
				printJSON(view)
				return
			}
			fmt.Printf("%s — %s\n", view.Counts.SummaryBar, view.Counts.Subtitle)
			if view.Counts.N > 0 {
				fmt.Printf("\nNEEDS ME (%d):\n", view.Counts.N)
				for _, item := range view.ActionFeed {
					if item.Kind == "sign_group" && item.SignGroup != nil {
						for _, r := range item.SignGroup.Rows {
							fmt.Printf("  - [READY TO SEND] [%s] (%s · sha %s) %s\n", r.ID, r.ActionType, r.SHA12, r.Summary)
						}
					} else if item.Card != nil {
						c := item.Card
						fmt.Printf("  - [OPEN] [%s] (%s · %s) %s\n", c.ID, c.Kind, c.SourceTag, c.Title)
					}
				}
			}
			if view.Counts.K > 0 {
				fmt.Printf("\nTimed out unsent: %d (run `hq approvals expired`)\n", view.Counts.K)
			}
			return
		}
		items, err := outbox.List(vaultDir, *tier, *status, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox list failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(items)
			return
		}
		if len(items) == 0 {
			fmt.Println("No matching outbox items.")
			return
		}
		for _, it := range items {
			fmt.Printf("- [%s] (%s/%s) %s — %s\n", it.ID, it.Tier, it.Status, it.Title, it.Summary)
		}

	case "eval":
		fs := flag.NewFlagSet("outbox eval", flag.ExitOnError)
		fixturesPath := fs.String("fixtures", "", "Optional newline-delimited JSON EvalFixture file (defaults to built-in 10-case calibration corpus)")
		asJSON := fs.Bool("json", false, "Output JSON report")
		_ = fs.Parse(rest)
		var fixtures []outbox.EvalFixture
		if strings.TrimSpace(*fixturesPath) != "" {
			loaded, err := outbox.LoadEvalFixturesFromFile(strings.TrimSpace(*fixturesPath))
			if err != nil {
				fmt.Fprintf(os.Stderr, "hq outbox eval failed to load %s: %v\n", *fixturesPath, err)
				os.Exit(1)
			}
			fixtures = loaded
		}
		rep := outbox.RunEvalSuite(fixtures)
		if *asJSON {
			printJSON(rep)
			if !rep.AllThresholdsMet {
				os.Exit(1)
			}
			return
		}
		fmt.Printf("Outbox Signal-to-Noise Evaluation: %d/%d passed (allThresholdsMet=%v)\n", rep.PassedCases, rep.TotalCases, rep.AllThresholdsMet)
		fmt.Printf("  urgentRecall=%.1f%% · quietHoursSuppression=%.1f%% · duplicateSuppression=%.1f%% · falseInterruptRate=%.1f%%\n",
			rep.UrgentInterruptRecall*100.0, rep.QuietHoursSuppression*100.0, rep.DuplicateSuppressionRate*100.0, rep.FalseInterruptRate*100.0)
		for _, c := range rep.Cases {
			mark := "PASS"
			if !c.Passed {
				mark = "FAIL"
			}
			fmt.Printf("  [%s] %-36s got=%s (cooled=%v) want=%s (cooled=%v)\n", mark, c.Name, c.GotTier, c.GotCooled, c.ExpectTier, c.ExpectCooled)
		}
		if !rep.AllThresholdsMet {
			os.Exit(1)
		}

	case "act":
		denyIfCallerRestricted(vaultDir, "outbox act")
		itemID, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("outbox act", flag.ExitOnError)
		optID := fs.String("option", "", "DecisionOption ID to execute in 0 LLM tokens")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if strings.TrimSpace(itemID) == "" || strings.TrimSpace(*optID) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq outbox act <item-id> --option=<opt-id> [--json]")
			os.Exit(1)
		}
		res, err := pulse.ExecuteDecisionWithContext(vaultDir, itemID, *optID, pulse.DecisionExecContext{Source: pulse.DecisionSourceCLI}, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox act failed: %v\n", err)
			os.Exit(1)
		}
		syncConsoleIfAllowed(vaultDir)
		if *asJSON {
			printJSON(res)
			return
		}
		fmt.Printf("Executed decision %s/%s (%s): %s\n", res.ItemID, res.OptionID, res.Kind, res.Summary)

	case "resolve":
		denyIfCallerRestricted(vaultDir, "outbox resolve")
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("outbox resolve", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		keepTask := fs.Bool("keep-task", false, "Keep any linked 1:1 spawned task open instead of auto-completing")
		_ = fs.Parse(flagArgs)
		if strings.TrimSpace(id) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq outbox resolve <item-id> [--keep-task] [--json]")
			os.Exit(1)
		}
		it, err := outbox.GetByID(vaultDir, id)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox resolve failed: %v\n", err)
			os.Exit(1)
		}
		if hasLive, pErr := outbox.HasLivePendingProposal(vaultDir, it, now); pErr == nil && hasLive {
			fmt.Fprintf(os.Stderr, "hq outbox resolve blocked: item %s has a live pending proposal (approve or reject it first)\n", id)
			os.Exit(1)
		}
		updated, err := outbox.RecordDecisionOutcome(vaultDir, id, outbox.StatusActedHandled, "", "", "", "Resolved via CLI", now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox resolve failed: %v\n", err)
			os.Exit(1)
		}
		taskRes, _ := kernel.CascadeCardResolutionToTask(vaultDir, id, *keepTask, now)
		syncConsoleIfAllowed(vaultDir)
		if *asJSON {
			printJSON(updated)
			return
		}
		if taskRes.CompletedTaskSlug != "" {
			fmt.Printf("Resolved outbox item %s (status=%s; completed linked task %s)\n", updated.ID, updated.Status, taskRes.CompletedTaskSlug)
		} else if taskRes.KeptTaskSlug != "" {
			fmt.Printf("Resolved outbox item %s (status=%s; kept linked task %s open: %s)\n", updated.ID, updated.Status, taskRes.KeptTaskSlug, taskRes.KeptTaskReason)
		} else {
			fmt.Printf("Resolved outbox item %s (status=%s)\n", updated.ID, updated.Status)
		}

	case "settle":
		taintRec, isTainted := checkCallerTaintedEnv(vaultDir)
		callerConv, _, isAuto, isSubagent := callerTrustState(vaultDir)
		if isTainted {
			authzPol := authz.Resolve(vaultDir, callerConv, authz.ResolveHints{})
			if authzPol.Profile != authz.ProfileBackgroundReadOnly {
				fmt.Fprintf(os.Stderr, "hq outbox settle blocked: tainted session %s profile %s does not hold active %s grant\n", taintRec.ConvID, authzPol.Profile, authz.ProfileBackgroundReadOnly)
				os.Exit(1)
			}
		} else if isAuto || isSubagent {
			fmt.Fprintln(os.Stderr, "hq outbox settle blocked: only ProfileBackgroundReadOnly workers or untainted interactive users may settle cards")
			os.Exit(1)
		}
		pos, flagArgs := splitArgsWithValueFlags(rest, map[string]bool{
			"reason": true, "evidence": true, "ack-items": true,
		})
		fs := flag.NewFlagSet("outbox settle", flag.ExitOnError)
		reasonFlag := fs.String("reason", "", "Settlement reason (already_replied, pr_merged, issue_closed, superseded)")
		evidenceFlag := fs.String("evidence", "", "Concise evidence or reference note")
		ackItemsFlag := fs.String("ack-items", "", "Optional comma-separated watcher item/event IDs to acknowledge sequentially after settle")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		cardID := ""
		if len(pos) > 0 {
			cardID = strings.TrimSpace(pos[0])
		}
		reason := strings.ToLower(strings.TrimSpace(*reasonFlag))
		if cardID == "" || reason == "" {
			fmt.Fprintln(os.Stderr, "usage: hq outbox settle <card-id> --reason=<already_replied|pr_merged|issue_closed|superseded> --evidence=\"<ref>\" [--ack-items=<id,...>] [--json]")
			os.Exit(1)
		}
		switch reason {
		case "already_replied", "pr_merged", "issue_closed", "superseded":
		default:
			fmt.Fprintf(os.Stderr, "hq outbox settle: invalid --reason %q (expected already_replied, pr_merged, issue_closed, or superseded)\n", reason)
			os.Exit(1)
		}
		card, err := outbox.GetByID(vaultDir, cardID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox settle failed: %v\n", err)
			os.Exit(1)
		}
		ackItems := splitCSV(*ackItemsFlag)
		var settleMatchedLeased []events.Event
		if isTainted && len(ackItems) > 0 {
			allLeased, _ := events.ListLeasedByConversation(vaultDir, callerConv)
			cardAcct := strings.TrimSpace(card.Account)
			if cardAcct == "" && strings.TrimSpace(card.Connector) != "" {
				cardAcct = watcher.ResolveDefaultAccount(vaultDir, card.Connector, "")
			}
			settleMatchedLeased = filterLeasedEventsForThread(allLeased, card.Connector, cardAcct, card.ThreadKey)
			if vErr := validateTaintedAckItemsForThread(ackItems, card.Connector, cardAcct, card.ThreadKey, allLeased, settleMatchedLeased); vErr != nil {
				fmt.Fprintf(os.Stderr, "hq outbox settle blocked: %v\n", vErr)
				os.Exit(1)
			}
		}
		evidence := strings.TrimSpace(*evidenceFlag)
		corroborated := true
		corrDetail := ""
		if isTainted {
			corroborated, corrDetail = watcher.VerifyCardSettlementCorroboration(vaultDir, card, now)
			if corroborated && corrDetail != "" {
				if evidence == "" {
					evidence = corrDetail
				} else {
					evidence = evidence + " (" + corrDetail + ")"
				}
			}
			if !corroborated && len(ackItems) > 0 {
				if p0Err := checkUncorroboratedP0AckItems(vaultDir, "uncorroborated settle", card, ackItems, settleMatchedLeased, now); p0Err != nil {
					fmt.Fprintf(os.Stderr, "hq outbox settle blocked: %v\n", p0Err)
					os.Exit(1)
				}
			}
		}
		updated, settledClosed, err := outbox.SettleCard(vaultDir, cardID, reason, evidence, corroborated, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox settle failed: %v\n", err)
			os.Exit(1)
		}
		// Sequentially acknowledge paired watcher items strictly AFTER SettleCard releases RankOutbox (zero nested locks).
		// Only corroborated settlements may pass FromOutbox: true; uncorroborated settlements MUST NOT bypass P0 noise guards.
		var ackRes *watcher.AckResult
		if len(ackItems) > 0 {
			ackOpts := watcher.AckOptions{
				ItemIDs:    ackItems,
				FromOutbox: corroborated && settledClosed,
			}
			if !ackOpts.FromOutbox {
				ackOpts.Disposition = "noise"
				ackOpts.Reason = "uncorroborated_settle:" + reason
			}
			ar, aErr := watcher.AckWithOptions(context.Background(), vaultDir, callerConv, ackOpts, now)
			if aErr != nil {
				fmt.Fprintf(os.Stderr, "hq outbox settle: card %s updated, but --ack-items failed: %v\n", updated.ID, aErr)
				os.Exit(1)
			}
			ackRes = &ar
		}
		syncConsoleIfAllowed(vaultDir)
		if *asJSON {
			payload := map[string]interface{}{
				"item":         updated,
				"settled":      settledClosed,
				"corroborated": corroborated,
			}
			if corrDetail != "" {
				payload["corroborationDetail"] = corrDetail
			}
			if ackRes != nil {
				payload["ackResult"] = ackRes
			}
			printJSON(payload)
			return
		}
		if settledClosed {
			fmt.Printf("Settled outbox item %s (status=%s, reason=%s)\n", updated.ID, updated.Status, reason)
			return
		}
		fmt.Printf("Flagged outbox item %s as likely handled (uncorroborated; reason=%s)\n", updated.ID, updated.LikelyHandledReason)

	case "dismiss":
		denyIfCallerRestricted(vaultDir, "outbox dismiss")
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("outbox dismiss", flag.ExitOnError)
		reason := fs.String("reason", "dismissed_cli", "Optional dismissal reason")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if strings.TrimSpace(id) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq outbox dismiss <item-id> [--reason=\"...\"] [--json]")
			os.Exit(1)
		}
		updated, err := outbox.RecordDecisionOutcome(vaultDir, id, outbox.StatusDismissed, "", "", strings.TrimSpace(*reason), "Dismissed via CLI", now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox dismiss failed: %v\n", err)
			os.Exit(1)
		}
		syncConsoleIfAllowed(vaultDir)
		if *asJSON {
			printJSON(updated)
			return
		}
		fmt.Printf("Dismissed outbox item %s\n", updated.ID)

	case "snooze":
		denyIfCallerRestricted(vaultDir, "outbox snooze")
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("outbox snooze", flag.ExitOnError)
		forDur := fs.String("for", "", "Relative duration (e.g. 1h, 4h, 24h)")
		untilStr := fs.String("until", "", "RFC3339 timestamp or YYYY-MM-DD")
		wakeKind := fs.String("wake", "", "Optional WakePredicate kind")
		fallbackStr := fs.String("fallback", "", "Mandatory RFC3339 fallback TTL when --wake is set")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if strings.TrimSpace(id) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq outbox snooze <item-id> (--for=<dur> | --until=<t>) [--wake=<kind> --fallback=<t>]")
			os.Exit(1)
		}
		snoozeUntil := ""
		if strings.TrimSpace(*untilStr) != "" {
			snoozeUntil, _ = outbox.ParseParkDurationOrTime(*untilStr, now)
		} else if strings.TrimSpace(*forDur) != "" {
			snoozeUntil, _ = outbox.ParseParkDurationOrTime(*forDur, now)
		}
		var pred *outbox.WakePredicate
		if strings.TrimSpace(*wakeKind) != "" {
			fb := strings.TrimSpace(*fallbackStr)
			if fb == "" {
				fb = snoozeUntil
			}
			pred = &outbox.WakePredicate{Kind: strings.TrimSpace(*wakeKind), FallbackAt: fb}
		}
		updated, err := outbox.SnoozeWithPredicate(vaultDir, id, snoozeUntil, pred, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox snooze failed: %v\n", err)
			os.Exit(1)
		}
		syncConsoleIfAllowed(vaultDir)
		if *asJSON {
			printJSON(updated)
			return
		}
		fmt.Printf("Snoozed outbox item %s until %s\n", updated.ID, updated.SnoozeUntil)

	case "reopen":
		denyIfCallerRestricted(vaultDir, "outbox reopen")
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("outbox reopen", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if strings.TrimSpace(id) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq outbox reopen <item-id> [--json]")
			os.Exit(1)
		}
		updated, err := outbox.UndoResolve(vaultDir, id, "", now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq outbox reopen failed: %v\n", err)
			os.Exit(1)
		}
		syncConsoleIfAllowed(vaultDir)
		if *asJSON {
			printJSON(updated)
			return
		}
		fmt.Printf("Reopened outbox item %s (status=%s)\n", updated.ID, updated.Status)

	case "sweep":
		fs := flag.NewFlagSet("outbox sweep", flag.ExitOnError)
		dryRun := fs.Bool("dry-run", false, "Preview counts by reason without modifying items.jsonl (default)")
		apply := fs.Bool("apply", false, "Back up items.jsonl, expire eligible rows, and write an undo journal")
		undoTS := fs.String("undo", "", "Restore rows expired by a prior sweep timestamp (YYYYMMDDTHHMMSSZ)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		_ = dryRun
		if *apply && strings.TrimSpace(*undoTS) != "" {
			fatalf("hq outbox sweep: --apply and --undo are mutually exclusive")
		}
		if ts := strings.TrimSpace(*undoTS); ts != "" {
			denyIfCallerRestricted(vaultDir, "outbox sweep --undo")
			restored, err := outbox.UndoSweep(vaultDir, ts, now)
			dieIfErr("hq outbox sweep --undo failed", err)
			if restored > 0 {
				syncConsoleIfAllowed(vaultDir)
			}
			if *asJSON {
				printJSON(map[string]interface{}{"timestamp": ts, "restored": restored})
				return
			}
			fmt.Printf("Restored %d outbox item(s) from sweep %s\n", restored, ts)
			return
		}
		if *apply {
			denyIfCallerRestricted(vaultDir, "outbox sweep --apply")
		}
		view, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{})
		dieIfErr("hq outbox sweep failed", err)
		rep, err := outbox.Sweep(vaultDir, view.SweepEligible, *apply, now)
		dieIfErr("hq outbox sweep failed", err)
		if *apply && rep.Total > 0 {
			syncConsoleIfAllowed(vaultDir)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		mode := "DRY-RUN"
		if rep.Applied {
			mode = "APPLIED"
		}
		fmt.Printf("Outbox sweep [%s] ts=%s total=%d\n", mode, rep.Timestamp, rep.Total)
		var reasons []string
		for r := range rep.ByReason {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		for _, r := range reasons {
			fmt.Printf("  - %s: %d\n", r, rep.ByReason[r])
		}
		if rep.Applied && rep.Total > 0 {
			fmt.Printf("Undo with: hq outbox sweep --undo=%s\n", rep.Timestamp)
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown outbox subcommand: %s (expected add, list, act, resolve, settle, dismiss, snooze, reopen, sweep, or eval)\n", sub)
		os.Exit(1)
	}
}

func runIdeasCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")
	now := time.Now()

	switch sub {
	case "list":
		fs := flag.NewFlagSet("ideas list", flag.ExitOnError)
		status := fs.String("status", outbox.StatusPending, "Status filter (pending, promoted, snoozed, dismissed, or all)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		stFilter := *status
		if stFilter == "all" {
			stFilter = ""
		}
		items, err := outbox.List(vaultDir, outbox.TierIdeasFeed, stFilter, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq ideas list failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(items)
			return
		}
		if len(items) == 0 {
			fmt.Println("No matching proactive ideas.")
			return
		}
		for _, it := range items {
			fmt.Printf("- [%s] (%s · skill=%s) %s — %s\n", it.ID, it.Status, it.SourceSkill, it.Title, it.Summary)
		}

	case "promote":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("ideas promote", flag.ExitOnError)
		spawn := fs.Bool("spawn", false, "Also spawn a dedicated Task Conversation from the promoted idea")
		dryRun := fs.Bool("dry-run", false, "Dry-run spawn when --spawn is set")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq ideas promote <idea-id> [--spawn] [--dry-run] [--json]")
			os.Exit(1)
		}
		if *spawn {
			denyIfCallerRestricted(vaultDir, "ideas promote --spawn")
			existing, gErr := outbox.GetByID(vaultDir, id)
			if gErr != nil {
				fmt.Fprintf(os.Stderr, "hq ideas promote failed: %v\n", gErr)
				os.Exit(1)
			}
			if existing.Tainted {
				fmt.Fprintf(os.Stderr, "hq ideas promote --spawn denied: tainted item %s cannot spawn an interactive task conversation\n", id)
				os.Exit(1)
			}
		}
		item, err := outbox.PromoteIdea(vaultDir, id, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq ideas promote failed: %v\n", err)
			os.Exit(1)
		}
		var spawnOut string
		if *spawn {
			slug := item.SuggestedSlug
			if slug == "" {
				slug = item.Scope + "-" + strings.ToLower(item.ID)
			}
			scope := item.Scope
			if scope == "" {
				scope = "general"
			}
			title := fmt.Sprintf("[Task:%s] %s", scope, item.Title)
			prompt := fmt.Sprintf("%s\n\n%s", item.Title, item.Summary)
			resolvedModel, resolvedTier, _ := kernel.ResolveVaultModel(vaultDir, prompt, "", "", "")
			createdAt := now.UTC().Format(time.RFC3339)
			_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
				TaskSlug:      slug,
				Title:         title,
				Kind:          "task",
				Scope:         scope,
				Tier:          resolvedTier,
				Model:         resolvedModel,
				CreatedAt:     createdAt,
				LastUpdatedAt: createdAt,
				LastSummary:   item.Summary,
				Status:        "active",
			})
			spawnOut, _ = kernel.SpawnTask(vaultDir, "idea-promote:"+item.ID, item.SourceSkill, title, prompt, resolvedModel, *dryRun, false)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{"item": item, "spawnOutput": spawnOut})
			return
		}
		fmt.Printf("Promoted idea %s (%s)\n", item.ID, item.Title)
		if spawnOut != "" {
			fmt.Println(spawnOut)
		}

	case "snooze":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("ideas snooze", flag.ExitOnError)
		durStr := fs.String("duration", "24h", "Snooze duration (e.g. 24h, 72h)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq ideas snooze <idea-id> [--duration=24h]")
			os.Exit(1)
		}
		dur, err := time.ParseDuration(*durStr)
		if err != nil || dur <= 0 {
			dur = 24 * time.Hour
		}
		item, err := outbox.SnoozeIdea(vaultDir, id, dur, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq ideas snooze failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(item)
			return
		}
		fmt.Printf("Snoozed idea %s until %s\n", item.ID, item.SnoozeUntil)

	case "dismiss":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("ideas dismiss", flag.ExitOnError)
		reason := fs.String("reason", "", "Optional dismissal reason for RSI feedback")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq ideas dismiss <idea-id> [--reason=\"...\"]")
			os.Exit(1)
		}
		item, err := outbox.DismissIdea(vaultDir, id, *reason, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq ideas dismiss failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(item)
			return
		}
		fmt.Printf("Dismissed idea %s\n", item.ID)

	default:
		fmt.Fprintf(os.Stderr, "unknown ideas subcommand: %s (expected list, promote, snooze, or dismiss)\n", sub)
		os.Exit(1)
	}
}

func runGoalsCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")
	now := time.Now()

	switch sub {
	case "list":
		fs := flag.NewFlagSet("goals list", flag.ExitOnError)
		all := fs.Bool("all", false, "Include completed/paused goals")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		goals, err := kernel.ListGoals(vaultDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals list failed: %v\n", err)
			os.Exit(1)
		}
		var out []kernel.Goal
		for _, g := range goals {
			if !*all && g.Status != "active" {
				continue
			}
			out = append(out, g)
		}
		if *asJSON {
			printJSON(out)
			return
		}
		if len(out) == 0 {
			fmt.Println("No matching goals.")
			return
		}
		for _, g := range out {
			done := 0
			for _, m := range g.Milestones {
				if m.Done {
					done++
				}
			}
			fmt.Printf("- [%s] (%s · scope=%s) %s — %d/%d milestones, %d waiting-on (target=%s)\n",
				g.Slug, g.Status, g.Scope, g.Title, done, len(g.Milestones), len(g.WaitingOn), g.TargetDate)
		}

	case "add":
		fs := flag.NewFlagSet("goals add", flag.ExitOnError)
		slug := fs.String("slug", "", "Optional goal slug")
		title := fs.String("title", "", "Goal title")
		scope := fs.String("scope", "", "Goal scope (e.g. engineering, investing, admin)")
		target := fs.String("target", "", "Target completion date (YYYY-MM-DD)")
		winStart := fs.String("window-start", "", "Optional event/window start (YYYY-MM-DD or RFC3339)")
		winEnd := fs.String("window-end", "", "Optional event/window end (YYYY-MM-DD or RFC3339)")
		tz := fs.String("tz", "", "Optional IANA timezone")
		blocksAvail := fs.Bool("blocks-availability", false, "Mark this window as unavailable (travel, offsite, release freeze)")
		covTag := fs.String("coverage-tag", "", "Optional required daily coverage tag (e.g. oncall, lodging)")
		parkedUntil := fs.String("parked-until", "", "Optional park horizon (YYYY-MM-DD, RFC3339, or after:<goal-slug>)")
		spaceSlug := fs.String("space", "", "Optional linked Living Space slug")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		g, err := kernel.AddGoalWithOptions(vaultDir, kernel.AddGoalOptions{
			Slug:                *slug,
			Title:               *title,
			Scope:               *scope,
			TargetDate:          *target,
			WindowStartAt:       *winStart,
			WindowEndAt:         *winEnd,
			Timezone:            *tz,
			BlocksAvailability:  *blocksAvail,
			RequiredCoverageTag: *covTag,
			ParkedUntil:         *parkedUntil,
			SpaceSlug:           *spaceSlug,
		}, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals add failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(g)
			return
		}
		fmt.Printf("Saved goal %q (%s)\n", g.Slug, g.Title)

	case "milestone":
		fs := flag.NewFlagSet("goals milestone", flag.ExitOnError)
		goalSlug := fs.String("goal", "", "Goal slug")
		title := fs.String("title", "", "Milestone title")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		g, ms, err := kernel.AddMilestone(vaultDir, *goalSlug, *title, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals milestone failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{"goal": g, "milestone": ms})
			return
		}
		fmt.Printf("Added milestone %s (%s) to goal %s\n", ms.ID, ms.Title, g.Slug)

	case "check-off", "check":
		pos, flagArgs := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("goals check-off", flag.ExitOnError)
		goalSlug := fs.String("goal", "", "Goal slug")
		msTarget := fs.String("milestone", "", "Milestone ID or title substring")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if *goalSlug == "" && len(pos) >= 1 {
			*goalSlug = pos[0]
		}
		if *msTarget == "" && len(pos) >= 2 {
			*msTarget = pos[1]
		}
		g, err := kernel.CheckMilestone(vaultDir, *goalSlug, *msTarget, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals check-off failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(g)
			return
		}
		fmt.Printf("Checked off milestone %q on goal %s\n", *msTarget, g.Slug)

	case "wait-on":
		denyIfCallerTainted(vaultDir, "goals wait-on")
		fs := flag.NewFlagSet("goals wait-on", flag.ExitOnError)
		goalSlug := fs.String("goal", "", "Goal slug")
		counterparty := fs.String("counterparty", "", "Counterparty name, handle, or email")
		channel := fs.String("channel", "gmail", "Channel (gmail, gchat, external)")
		connFlag := fs.String("connector", "", "Optional canonical connector ID")
		acctFlag := fs.String("account", "", "Optional connector account alias")
		thread := fs.String("thread", "", "Optional thread or space ID")
		lastItem := fs.String("last-item", "", "Optional head item ID at send time")
		priority := fs.Bool("priority", false, "Escalate watcher triage tier when thread receives reply")
		summary := fs.String("summary", "", "What we are waiting on")
		slaStr := fs.String("sla", "48h", "Follow-up SLA duration (e.g. 24h, 48h, 72h)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		sla, err := time.ParseDuration(*slaStr)
		if err != nil || sla <= 0 {
			sla = 48 * time.Hour
		}
		g, w, err := kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
			GoalSlug:      *goalSlug,
			Counterparty:  *counterparty,
			Channel:       *channel,
			Connector:     *connFlag,
			Account:       *acctFlag,
			ThreadKey:     *thread,
			ThreadOrSpace: *thread,
			LastItemID:    *lastItem,
			Priority:      *priority,
			Summary:       *summary,
			SLA:           sla,
		}, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals wait-on failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{"goal": g, "waitingOn": w})
			return
		}
		fmt.Printf("Registered waiting-on %s for %s on goal %s (followUpAfter=%s)\n", w.ID, w.Counterparty, g.Slug, w.FollowUpAfter)

	case "mark-replied":
		pos, flagArgs := splitArgsWithValueFlags(rest, map[string]bool{
			"goal": true, "target": true, "thread": true, "connector": true, "account": true,
		})
		fs := flag.NewFlagSet("goals mark-replied", flag.ExitOnError)
		goalSlug := fs.String("goal", "", "Optional goal slug filter")
		target := fs.String("target", "", "Waiting-on ID or counterparty name")
		threadFlag := fs.String("thread", "", "Optional bound thread key")
		connFlag := fs.String("connector", "", "Optional connector ID (required for multi-connector tainted sessions)")
		acctFlag := fs.String("account", "", "Optional account alias (required for multi-connector tainted sessions)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		explicitTarget := strings.TrimSpace(*target)
		if explicitTarget == "" && len(pos) >= 1 {
			explicitTarget = strings.TrimSpace(pos[0])
		}
		explicitThread := strings.TrimSpace(*threadFlag)
		effectiveTarget := explicitTarget
		if effectiveTarget == "" && explicitThread != "" {
			effectiveTarget = explicitThread
		}
		strictThreadOnly := false
		var resolvedConn, resolvedAcct string
		if tRec, isTainted := checkCallerTaintedEnv(vaultDir); isTainted {
			authzPol := authz.Resolve(vaultDir, tRec.ConvID, authz.ResolveHints{})
			if authzPol.Profile == authz.ProfileFailClosed {
				fmt.Fprintf(os.Stderr, "hq goals mark-replied blocked: tainted session %s resolved to fail_closed (%s)\n", tRec.ConvID, authzPol.TaintReason)
				os.Exit(1)
			}
			strictThreadOnly = true
			wantThread := explicitThread
			if wantThread == "" {
				wantThread = explicitTarget
			}
			if wantThread == "" {
				fmt.Fprintf(os.Stderr, "hq goals mark-replied blocked: tainted session %s requires --thread\n", tRec.ConvID)
				os.Exit(1)
			}
			conn := strings.TrimSpace(*connFlag)
			acct := strings.TrimSpace(*acctFlag)
			scopedTargets := effectiveTaintScopedTargets(tRec)
			if len(scopedTargets) > 0 {
				if len(scopedTargets) > 1 || strings.TrimSpace(tRec.Connector) == "" || strings.TrimSpace(tRec.Account) == "" {
					if conn == "" || acct == "" {
						fmt.Fprintf(os.Stderr, "hq goals mark-replied blocked: multi-connector/scoped tainted session %s requires explicit --connector and --account\n", tRec.ConvID)
						os.Exit(1)
					}
				} else {
					if conn == "" {
						conn = strings.TrimSpace(tRec.Connector)
					}
					if acct == "" {
						acct = strings.TrimSpace(tRec.Account)
					}
				}
			} else {
				if conn == "" {
					conn = strings.TrimSpace(tRec.Connector)
				}
				if acct == "" {
					acct = strings.TrimSpace(tRec.Account)
				}
			}
			// Reject mismatched --target when both --target and --thread are supplied; force target = wantThread.
			if explicitTarget != "" && explicitThread != "" {
				normT := explicitTarget
				normTh := explicitThread
				if conn != "" {
					normT = taint.NormThreadKey(conn, explicitTarget)
					normTh = taint.NormThreadKey(conn, explicitThread)
				}
				if explicitTarget != explicitThread && normT != normTh {
					fmt.Fprintf(os.Stderr, "hq goals mark-replied blocked: tainted session %s cannot pass mismatched --target %q and --thread %q\n", tRec.ConvID, explicitTarget, explicitThread)
					os.Exit(1)
				}
			}
			normWant := wantThread
			if conn != "" {
				normWant = taint.NormThreadKey(conn, wantThread)
			}
			allowed := false
			if len(scopedTargets) > 0 {
				for _, st := range scopedTargets {
					if !strings.EqualFold(strings.TrimSpace(st.Connector), conn) {
						continue
					}
					if !strings.EqualFold(strings.TrimSpace(st.Account), acct) {
						continue
					}
					if normWant != "" && taint.NormThreadKey(conn, st.ThreadKey) == normWant {
						allowed = true
						break
					}
					for _, id := range st.ItemIDs {
						if strings.TrimSpace(id) == wantThread || (normWant != "" && taint.NormThreadKey(conn, id) == normWant) {
							allowed = true
							break
						}
					}
					if allowed {
						break
					}
				}
			} else {
				// Legacy v1 fallback to ItemKeys only when ScopedTargets is empty.
				if strings.TrimSpace(*connFlag) != "" && strings.TrimSpace(tRec.Connector) != "" && !strings.EqualFold(conn, tRec.Connector) {
					fmt.Fprintf(os.Stderr, "hq goals mark-replied blocked: tainted session %s cannot target connector %q\n", tRec.ConvID, conn)
					os.Exit(1)
				}
				if strings.TrimSpace(*acctFlag) != "" && strings.TrimSpace(tRec.Account) != "" && !strings.EqualFold(acct, tRec.Account) {
					fmt.Fprintf(os.Stderr, "hq goals mark-replied blocked: tainted session %s cannot target account %q\n", tRec.ConvID, acct)
					os.Exit(1)
				}
				for _, ik := range tRec.ItemKeys {
					if ik == wantThread || (conn != "" && normWant != "" && taint.NormThreadKey(conn, ik) == normWant) {
						allowed = true
						break
					}
				}
			}
			if !allowed {
				fmt.Fprintf(os.Stderr, "hq goals mark-replied blocked: quarantined session %s cannot resolve unbound thread %q\n", tRec.ConvID, wantThread)
				os.Exit(1)
			}
			resolvedConn = conn
			resolvedAcct = acct
			if normWant != "" {
				effectiveTarget = normWant
			} else {
				effectiveTarget = wantThread
			}
		}
		var (
			g   kernel.Goal
			err error
		)
		if strictThreadOnly {
			g, err = kernel.MarkWaitingRepliedScoped(vaultDir, *goalSlug, effectiveTarget, resolvedConn, resolvedAcct, true, now)
		} else {
			g, err = kernel.MarkWaitingRepliedWithOptions(vaultDir, *goalSlug, effectiveTarget, false, now)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals mark-replied failed: %v\n", err)
			os.Exit(1)
		}
		syncConsoleIfAllowed(vaultDir)
		if *asJSON {
			printJSON(g)
			return
		}
		fmt.Printf("Marked waiting-on %q replied on goal %s\n", effectiveTarget, g.Slug)

	case "due":
		fs := flag.NewFlagSet("goals due", flag.ExitOnError)
		withinStr := fs.String("within", "72h", "Lookahead horizon (e.g. 24h, 72h, 168h)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		within, err := time.ParseDuration(*withinStr)
		if err != nil || within <= 0 {
			within = 72 * time.Hour
		}
		dueGoals, dueWaits, err := kernel.DueGoals(vaultDir, within, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals due failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]interface{}{"dueGoals": dueGoals, "dueWaitingOn": dueWaits})
			return
		}
		fmt.Printf("Goals Due / SLAs Expiring within %s: %d goal(s), %d waiting-on SLA(s)\n", within, len(dueGoals), len(dueWaits))
		for _, g := range dueGoals {
			fmt.Printf("  - Goal [%s] %s (target=%s)\n", g.Slug, g.Title, g.TargetDate)
		}
		for _, w := range dueWaits {
			fmt.Printf("  - SLA [%s/%s] %s: %s (deadline=%s, status=%s)\n",
				w.GoalSlug, w.Waiting.ID, w.Waiting.Counterparty, w.Waiting.Summary, w.Waiting.FollowUpAfter, w.Waiting.Status)
		}

	case "complete":
		goalSlug, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("goals complete", flag.ExitOnError)
		slugFlag := fs.String("goal", "", "Goal slug")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if goalSlug == "" {
			goalSlug = *slugFlag
		}
		g, err := kernel.CompleteGoal(vaultDir, goalSlug, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals complete failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(g)
			return
		}
		fmt.Printf("Completed goal %s (%s)\n", g.Slug, g.Title)

	case "checklist":
		cSub, cRest := splitSubcommand(rest, "list")
		switch cSub {
		case "add":
			fs := flag.NewFlagSet("goals checklist add", flag.ExitOnError)
			goalSlug := fs.String("goal", "", "Goal slug")
			itemID := fs.String("id", "", "Optional checklist item ID")
			title := fs.String("title", "", "Checklist item title")
			tag := fs.String("tag", "", "Optional category/coverage tag")
			status := fs.String("status", kernel.ChecklistOpen, "Initial status (open|confirmed|skipped)")
			winStart := fs.String("window-start", "", "Optional window start")
			winEnd := fs.String("window-end", "", "Optional window end")
			cutoff := fs.String("cutoff", "", "Optional cutoff timestamp")
			mustBefore := fs.Bool("must-complete-before-window", false, "Flag before unavailable window")
			group := fs.String("group", "", "Optional filter group")
			extRef := fs.String("ref", "", "Optional external reference (PR#, confirmation code)")
			note := fs.String("note", "", "Optional status note")
			urlFlag := fs.String("url", "", "Optional action URL")
			asJSON := fs.Bool("json", false, "Output JSON")
			_ = fs.Parse(cRest)
			g, ci, err := kernel.AddChecklistItem(vaultDir, *goalSlug, kernel.ChecklistItemOptions{
				ID: *itemID, Title: *title, Tag: *tag, Status: *status,
				WindowStartAt: *winStart, WindowEndAt: *winEnd, CutoffAt: *cutoff,
				MustCompleteBeforeWindow: *mustBefore, Group: *group, ExternalRef: *extRef,
				StatusNote: *note, ActionURL: *urlFlag,
			}, now)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hq goals checklist add failed: %v\n", err)
				os.Exit(1)
			}
			_ = webui.SyncMarkdownConsole(vaultDir)
			if *asJSON {
				printJSON(map[string]interface{}{"goal": g, "item": ci})
				return
			}
			fmt.Printf("Saved checklist item %s/%s [%s]: %s\n", g.Slug, ci.ID, ci.Status, ci.Title)
		case "confirm":
			fs := flag.NewFlagSet("goals checklist confirm", flag.ExitOnError)
			goalSlug := fs.String("goal", "", "Goal slug")
			itemID := fs.String("id", "", "Checklist item ID or title")
			extRef := fs.String("ref", "", "Optional external reference")
			note := fs.String("note", "", "Optional confirmation note")
			asJSON := fs.Bool("json", false, "Output JSON")
			_ = fs.Parse(cRest)
			g, ci, err := kernel.ConfirmChecklistItem(vaultDir, *goalSlug, *itemID, *extRef, *note, now)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hq goals checklist confirm failed: %v\n", err)
				os.Exit(1)
			}
			_ = webui.SyncMarkdownConsole(vaultDir)
			if *asJSON {
				printJSON(map[string]interface{}{"goal": g, "item": ci})
				return
			}
			prog := g.Readiness()
			fmt.Printf("Confirmed %s/%s (%d/%d ready, %d skipped)\n", g.Slug, ci.ID, prog.Confirmed, prog.Active, prog.Skipped)
		case "skip":
			fs := flag.NewFlagSet("goals checklist skip", flag.ExitOnError)
			goalSlug := fs.String("goal", "", "Goal slug")
			itemID := fs.String("id", "", "Checklist item ID or title")
			reason := fs.String("reason", "", "Reason for skipping (persisted tombstone)")
			asJSON := fs.Bool("json", false, "Output JSON")
			_ = fs.Parse(cRest)
			g, ci, err := kernel.SkipChecklistItem(vaultDir, *goalSlug, *itemID, *reason, now)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hq goals checklist skip failed: %v\n", err)
				os.Exit(1)
			}
			_ = webui.SyncMarkdownConsole(vaultDir)
			if *asJSON {
				printJSON(map[string]interface{}{"goal": g, "item": ci})
				return
			}
			fmt.Printf("Skipped %s/%s (won't re-suggest): %s\n", g.Slug, ci.ID, ci.SkipReason)
		default:
			goalSlug, flagArgs := splitFirstPositionalAndFlags(cRest)
			fs := flag.NewFlagSet("goals checklist list", flag.ExitOnError)
			gFlag := fs.String("goal", "", "Goal slug")
			asJSON := fs.Bool("json", false, "Output JSON")
			_ = fs.Parse(flagArgs)
			if goalSlug == "" {
				goalSlug = *gFlag
			}
			goals, _ := kernel.ListGoals(vaultDir)
			for _, g := range goals {
				if g.Slug == goalSlug {
					if *asJSON {
						printJSON(g.Checklist)
						return
					}
					prog := g.Readiness()
					fmt.Printf("Checklist %s (%d/%d ready, %d skipped):\n", g.Slug, prog.Confirmed, prog.Active, prog.Skipped)
					for _, ci := range g.Checklist {
						fmt.Printf("  - [%s] %s: %s\n", ci.Status, ci.ID, ci.Title)
					}
					return
				}
			}
			fmt.Fprintf(os.Stderr, "goal %q not found\n", goalSlug)
			os.Exit(1)
		}

	case "park":
		goalSlug, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("goals park", flag.ExitOnError)
		until := fs.String("until", "", "Park horizon (YYYY-MM-DD, RFC3339, or after:<goal-slug>)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		g, err := kernel.ParkGoal(vaultDir, goalSlug, *until, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals park failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(g)
			return
		}
		fmt.Printf("Parked goal %s until %s\n", g.Slug, g.ParkedUntil)

	case "unpark":
		goalSlug, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("goals unpark", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		g, err := kernel.UnparkGoal(vaultDir, goalSlug, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq goals unpark failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(g)
			return
		}
		fmt.Printf("Unparked goal %s\n", g.Slug)

	case "watch":
		runGoalsWatchCLI(vaultDir, rest)

	case "update-leg":
		runGoalsUpdateLegCLI(vaultDir, rest)

	default:
		fmt.Fprintf(os.Stderr, "unknown goals subcommand: %s (expected list, add, milestone, check-off, checklist, watch, update-leg, park, unpark, wait-on, mark-replied, due, or complete)\n", sub)
		os.Exit(1)
	}
}

func runSpacesCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")
	now := time.Now()

	switch sub {
	case "list":
		fs := flag.NewFlagSet("spaces list", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		spaces, err := webui.ListSpaces(vaultDir, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq spaces list failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(spaces)
			return
		}
		if len(spaces) == 0 {
			fmt.Println("No Console Spaces configured.")
			return
		}
		for _, sp := range spaces {
			fmt.Printf("- [%s] %s (schedule=%q, activeNow=%v, override=%q)\n", sp.ID, sp.Title, sp.Schedule, sp.ActiveNow, sp.OverrideMode)
		}

	case "active":
		fs := flag.NewFlagSet("spaces active", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		spaces, err := webui.ActiveSpaces(vaultDir, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq spaces active failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(spaces)
			return
		}
		if len(spaces) == 0 {
			fmt.Println("No Console Spaces active right now.")
			return
		}
		for _, sp := range spaces {
			fmt.Printf("🗂️ %s (%s)\n", sp.Title, sp.ID)
			for _, c := range sp.RenderedCards {
				fmt.Printf("  [%s] %s\n", c.Title, strings.Join(c.Lines, " | "))
			}
		}

	case "pin", "hide", "auto":
		if len(rest) < 1 {
			fmt.Fprintf(os.Stderr, "usage: hq spaces %s <space-id>\n", sub)
			os.Exit(1)
		}
		id := rest[0]
		if err := webui.SetSpaceOverride(vaultDir, id, sub); err != nil {
			fmt.Fprintf(os.Stderr, "hq spaces %s failed: %v\n", sub, err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		fmt.Printf("Set Console Space %q override to %q\n", id, sub)

	default:
		fmt.Fprintf(os.Stderr, "unknown spaces subcommand: %s (expected list, active, pin, hide, or auto)\n", sub)
		os.Exit(1)
	}
}

func runEventsCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")

	switch sub {
	case "enqueue", "add":
		denyIfCallerTainted(vaultDir, "events "+sub)
		fs := flag.NewFlagSet("events enqueue", flag.ExitOnError)
		source := fs.String("source", "cli", "Event source (cli, webhook, timer, inbox_drop, gatekeeper)")
		dedup := fs.String("dedup", "", "Optional idempotency dedup key")
		scope := fs.String("scope", "", "Serialization scope key")
		session := fs.String("session", "", "Optional target conversation ID to wake")
		skill := fs.String("skill", "", "Optional skill to invoke")
		model := fs.String("model", "", "Optional model override")
		title := fs.String("title", "", "Event title")
		prompt := fs.String("prompt", "", "Event prompt")
		availAt := fs.String("available-at", "", "Optional earliest dispatch timestamp (RFC3339)")
		nowStr := fs.String("now", "", "Optional reference timestamp (RFC3339)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		if strings.TrimSpace(*title) == "" && strings.TrimSpace(*prompt) == "" {
			fmt.Fprintln(os.Stderr, "usage: hq events enqueue --title=\"...\" --prompt=\"...\" [--scope=...] [--session=...] [--skill=...] [--dedup=...]")
			os.Exit(1)
		}
		if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
			if _, isSilent := kernel.HasSilentDeliveryAutoAttempt(vaultDir, callerConv); isSilent {
				fmt.Fprintln(os.Stderr, "hq events enqueue denied: silent-delivery [Auto] worker cannot enqueue background events")
				os.Exit(1)
			}
			if targetSess := strings.TrimSpace(*session); targetSess != "" && !strings.EqualFold(targetSess, callerConv) {
				fmt.Fprintf(os.Stderr, "hq events enqueue denied: [Auto] worker %s cannot target another conversation %s\n", callerConv, targetSess)
				os.Exit(1)
			}
		}
		now := parseOptionalNowFlag(*nowStr)
		ev, deduped, err := events.Enqueue(vaultDir, events.Event{
			Source:      *source,
			DedupKey:    *dedup,
			ScopeKey:    *scope,
			SessionID:   *session,
			Skill:       *skill,
			Model:       *model,
			Title:       *title,
			Prompt:      *prompt,
			AvailableAt: *availAt,
		}, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq events enqueue failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{"event": ev, "deduplicated": deduped})
			return
		}
		fmt.Printf("Enqueued event %s [scope=%s, status=%s, deduplicated=%v]\n", ev.ID, ev.ScopeKey, ev.Status, deduped)

	case "list":
		fs := flag.NewFlagSet("events list", flag.ExitOnError)
		status := fs.String("status", "", "Status filter (pending, leased, done, dropped)")
		archived := fs.Bool("archived", false, "Include recent archived events")
		limit := fs.Int("limit", 50, "Maximum archived events to include")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		items, err := events.List(vaultDir, *status, *archived, *limit)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq events list failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(items)
			return
		}
		if len(items) == 0 {
			fmt.Println("No matching events in durable inbox.")
			return
		}
		for _, ev := range items {
			fmt.Printf("- [%s] (%s · source=%s · scope=%s · attempts=%d/%d) %s\n",
				ev.ID, ev.Status, ev.Source, ev.ScopeKey, ev.AttemptCount, ev.MaxAttempts, ev.Title)
		}

	case "inspect":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("events inspect", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq events inspect <event-id> [--json]")
			os.Exit(1)
		}
		ev, err := events.Inspect(vaultDir, id)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq events inspect failed: %v\n", err)
			os.Exit(1)
		}
		printJSON(ev)
		_ = asJSON

	case "retry":
		denyIfCallerTainted(vaultDir, "events retry")
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("events retry", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq events retry <event-id> [--json]")
			os.Exit(1)
		}
		ev, err := events.Retry(vaultDir, id, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq events retry failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(ev)
			return
		}
		fmt.Printf("Reset event %s to pending\n", ev.ID)

	case "drop":
		denyIfCallerTainted(vaultDir, "events drop")
		if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
			fmt.Fprintf(os.Stderr, "hq events drop denied: [Auto] worker %s cannot drop durable inbox events\n", callerConv)
			os.Exit(1)
		}
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("events drop", flag.ExitOnError)
		reason := fs.String("reason", "Dropped via CLI", "Drop reason")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq events drop <event-id> [--reason=\"...\"] [--json]")
			os.Exit(1)
		}
		ev, err := events.Drop(vaultDir, id, *reason, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq events drop failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(ev)
			return
		}
		fmt.Printf("Dropped event %s\n", ev.ID)

	case "dispatch":
		denyIfCallerTainted(vaultDir, "events dispatch")
		fs := flag.NewFlagSet("events dispatch", flag.ExitOnError)
		dryRun := fs.Bool("dry-run", false, "Simulate spawns/continuations without executing")
		nowStr := fs.String("now", "", "Optional reference timestamp (RFC3339)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		now := parseOptionalNowFlag(*nowStr)
		dueFired, _ := timers.EvaluateDue(vaultDir, now)
		_ = kernel.EnqueueInboxFiles(vaultDir, now)
		actions, err := kernel.DispatchPendingEvents(vaultDir, now, *dryRun)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq events dispatch failed: %v\n", err)
			os.Exit(1)
		}
		outboxCount, _ := kernel.DispatchOutboxToFrontDesk(vaultDir, now, *dryRun)
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{
				"timersFired":     len(dueFired),
				"actions":         actions,
				"outboxDelivered": outboxCount,
			})
			return
		}
		fmt.Printf("Dispatched %d event batch(es) (timersFired=%d, outboxDelivered=%d)\n", len(actions), len(dueFired), outboxCount)
		for _, a := range actions {
			fmt.Printf("  - %s\n", a)
		}

	case "token":
		denyIfCallerTainted(vaultDir, "events token")
		if hostpaths.HasAgentSessionEnv() {
			fmt.Fprintln(os.Stderr, "hq events token blocked: daemon_token cannot be read or rotated inside an agent session")
			os.Exit(1)
		}
		fs := flag.NewFlagSet("events token", flag.ExitOnError)
		rotate := fs.Bool("rotate", false, "Regenerate local/private/daemon_token")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		if *rotate {
			_ = os.Remove(filepath.Join(vaultDir, "private", "daemon_token"))
		}
		tok, err := events.EnsureDaemonToken(vaultDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq events token failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]string{"token": tok})
			return
		}
		fmt.Println(tok)

	default:
		fmt.Fprintf(os.Stderr, "unknown events subcommand: %s (expected enqueue, list, inspect, retry, drop, dispatch, or token)\n", sub)
		os.Exit(1)
	}
}

func resolveTimerSessionArg(vaultDir, rawSession string, defaultToEnv bool) (string, error) {
	s := strings.TrimSpace(rawSession)
	if s == "" {
		if defaultToEnv {
			return hostpaths.ResolveConversationID(), nil
		}
		return "", nil
	}
	switch strings.ToLower(s) {
	case "self", "current":
		envID := hostpaths.ResolveConversationID()
		if envID == "" {
			return "", fmt.Errorf("ANTIGRAVITY_CONVERSATION_ID is not set in environment")
		}
		return envID, nil
	case "front-desk", "front_desk", "frontdesk":
		fd, ok := kernel.GetFrontDesk(vaultDir)
		if !ok || strings.TrimSpace(fd.ConversationID) == "" {
			return "", fmt.Errorf("no active Front Desk lease found")
		}
		return strings.TrimSpace(fd.ConversationID), nil
	default:
		return s, nil
	}
}

func runTimersCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")

	switch sub {
	case "set", "add":
		fs := flag.NewFlagSet("timers set", flag.ExitOnError)
		kind := fs.String("kind", string(timers.TimerFollowUp), "Timer category (follow_up or schedule)")
		inDur := fs.String("in", "", "Relative duration for follow_up (e.g. 2m, 4h)")
		atStr := fs.String("at", "", "Absolute RFC3339 timestamp for follow_up")
		id := fs.String("id", "", "Schedule ID when --kind=schedule")
		cronExpr := fs.String("cron", "", "5-field cron expression (with optional CRON_TZ=) when --kind=schedule")
		scope := fs.String("scope", "", "Optional serialization scope key")
		session := fs.String("session", "", "Target conversation ID (or 'self' / 'front-desk'; follow_up defaults to ANTIGRAVITY_CONVERSATION_ID unless --no-session, schedule defaults to isolated [Auto] unless set)")
		noSession := fs.Bool("no-session", false, "Do not bind timer to a conversation session")
		skill := fs.String("skill", "", "Optional skill to invoke")
		model := fs.String("model", "", "Optional model override")
		title := fs.String("title", "", "Optional timer title")
		prompt := fs.String("prompt", "", "Follow-up or schedule instructions")
		reasonFlag := fs.String("reason", "", "Concise single-line follow-up reason (<= 200 runes; required for quarantined callers)")
		itemFlag := fs.String("item", "", "Optional watched item key for quarantined follow-ups")
		nowStr := fs.String("now", "", "Optional reference timestamp (RFC3339)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		now := parseOptionalNowFlag(*nowStr)
		taintRec, isTainted := checkCallerTaintedEnv(vaultDir)

		var tm timers.Timer
		var err error
		if isTainted {
			var forbiddenFlag string
			fs.Visit(func(f *flag.Flag) {
				switch f.Name {
				case "kind", "in", "reason", "item", "now", "json":
				default:
					if forbiddenFlag == "" {
						forbiddenFlag = f.Name
					}
				}
			})
			if forbiddenFlag != "" {
				fmt.Fprintf(os.Stderr, "hq timers set blocked: quarantined session cannot pass --%s (allowed: --kind=follow_up --in=<dur> --reason=\"...\" [--item=<key>])\n", forbiddenFlag)
				os.Exit(1)
			}
			if strings.ToLower(strings.TrimSpace(*kind)) != string(timers.TimerFollowUp) {
				fmt.Fprintln(os.Stderr, "hq timers set blocked: quarantined session can only arm --kind=follow_up timers")
				os.Exit(1)
			}
			dur, pErr := time.ParseDuration(strings.TrimSpace(*inDur))
			if pErr != nil || dur <= 0 {
				fmt.Fprintf(os.Stderr, "hq timers set blocked: quarantined follow_up requires valid --in=<dur>\n")
				os.Exit(1)
			}
			reason := strings.TrimSpace(*reasonFlag)
			if reason == "" || utf8.RuneCountInString(reason) > 200 || strings.ContainsAny(reason, "\r\n") {
				fmt.Fprintln(os.Stderr, "hq timers set blocked: quarantined follow_up requires single-line --reason (<= 200 runes)")
				os.Exit(1)
			}
			itemKey := strings.TrimSpace(*itemFlag)
			if itemKey == "" && len(taintRec.ItemKeys) > 0 {
				itemKey = taintRec.ItemKeys[0]
			}
			scopeKey := "watch-followup"
			if taintRec.Connector != "" {
				scopeKey = fmt.Sprintf("watch-followup:%s:%s", taintRec.Connector, taintRec.Account)
			}
			tm, err = timers.SetFollowUp(vaultDir, timers.FollowUpRequest{
				InDuration:      dur,
				ScopeKey:        scopeKey,
				SessionID:       "",
				Skill:           "inbox-triage",
				Title:           "Quarantined follow-up: " + reason,
				Prompt:          fmt.Sprintf("Follow up on watched item %q (%s). Operate strictly inside Quarantined Reader invariants.", itemKey, reason),
				Tainted:         true,
				CreatedByConvID: taintRec.ConvID,
			}, now)
		} else if strings.ToLower(strings.TrimSpace(*kind)) == string(timers.TimerSchedule) {
			if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
				fmt.Fprintf(os.Stderr, "hq timers set denied: [Auto] worker %s cannot upsert cron schedules\n", callerConv)
				os.Exit(1)
			}
			sessID := ""
			if !*noSession {
				sessID, err = resolveTimerSessionArg(vaultDir, *session, false)
				if err != nil {
					fmt.Fprintf(os.Stderr, "hq timers set invalid --session %q: %v\n", *session, err)
					os.Exit(1)
				}
			}
			tm, err = timers.SetSchedule(vaultDir, timers.ScheduleRequest{
				ID:              *id,
				CronExpr:        *cronExpr,
				ScopeKey:        *scope,
				SessionID:       sessID,
				Skill:           *skill,
				Model:           *model,
				Title:           *title,
				Prompt:          *prompt,
				CreatedByConvID: hostpaths.ResolveConversationID(),
			}, now)
		} else {
			if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
				if _, isSilent := kernel.HasSilentDeliveryAutoAttempt(vaultDir, callerConv); isSilent {
					fmt.Fprintln(os.Stderr, "hq timers set denied: silent-delivery [Auto] worker cannot arm follow-up timers")
					os.Exit(1)
				}
				if targetSess := strings.TrimSpace(*session); targetSess != "" && !strings.EqualFold(targetSess, callerConv) {
					fmt.Fprintf(os.Stderr, "hq timers set denied: [Auto] worker %s cannot target another conversation %s\n", callerConv, targetSess)
					os.Exit(1)
				}
			}
			var dur time.Duration
			if strings.TrimSpace(*inDur) != "" {
				dur, err = time.ParseDuration(strings.TrimSpace(*inDur))
				if err != nil {
					fmt.Fprintf(os.Stderr, "hq timers set invalid --in %q: %v\n", *inDur, err)
					os.Exit(1)
				}
			}
			var dueAt time.Time
			if strings.TrimSpace(*atStr) != "" {
				dueAt, err = time.Parse(time.RFC3339, strings.TrimSpace(*atStr))
				if err != nil {
					fmt.Fprintf(os.Stderr, "hq timers set invalid --at %q: %v\n", *atStr, err)
					os.Exit(1)
				}
			}
			sessID := ""
			if !*noSession {
				sessID, err = resolveTimerSessionArg(vaultDir, *session, true)
				if err != nil {
					fmt.Fprintf(os.Stderr, "hq timers set invalid --session %q: %v\n", *session, err)
					os.Exit(1)
				}
			}
			effPrompt := *prompt
			if strings.TrimSpace(effPrompt) == "" && strings.TrimSpace(*reasonFlag) != "" {
				effPrompt = strings.TrimSpace(*reasonFlag)
			}
			effTitle := *title
			if strings.TrimSpace(effTitle) == "" && strings.TrimSpace(*reasonFlag) != "" {
				effTitle = strings.TrimSpace(*reasonFlag)
			}
			tm, err = timers.SetFollowUp(vaultDir, timers.FollowUpRequest{
				DueAt:           dueAt,
				InDuration:      dur,
				ScopeKey:        *scope,
				SessionID:       sessID,
				Skill:           *skill,
				Model:           *model,
				Title:           effTitle,
				Prompt:          effPrompt,
				CreatedByConvID: hostpaths.ResolveConversationID(),
			}, now)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq timers set failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(tm)
			return
		}
		fmt.Printf("Armed %s timer %s [dueAt=%s, scope=%s, session=%s]\n", tm.Category, tm.ID, tm.DueAt, tm.ScopeKey, tm.SessionID)

	case "list":
		fs := flag.NewFlagSet("timers list", flag.ExitOnError)
		all := fs.Bool("all", false, "Include fired and cancelled timers")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		list, err := timers.List(vaultDir, *all)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq timers list failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(list)
			return
		}
		if len(list) == 0 {
			fmt.Println("No matching timers.")
			return
		}
		for _, t := range list {
			if strings.TrimSpace(t.CronExpr) != "" {
				fmt.Printf("- [%s] (%s/%s · cron=%q · due=%s · session=%s) %s\n",
					t.ID, t.Category, t.Status, t.CronExpr, t.DueAt, t.SessionID, t.Title)
			} else {
				fmt.Printf("- [%s] (%s/%s · due=%s · session=%s) %s\n",
					t.ID, t.Category, t.Status, t.DueAt, t.SessionID, t.Title)
			}
		}

	case "cancel", "rm", "remove":
		denyIfCallerTainted(vaultDir, "timers cancel")
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("timers cancel", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if id == "" {
			fmt.Fprintln(os.Stderr, "usage: hq timers cancel <timer-id> [--json]")
			os.Exit(1)
		}
		tm, err := timers.Cancel(vaultDir, id, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq timers cancel failed: %v\n", err)
			os.Exit(1)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(tm)
			return
		}
		fmt.Printf("Cancelled timer %s\n", tm.ID)

	default:
		fmt.Fprintf(os.Stderr, "unknown timers subcommand: %s (expected set, list, or cancel)\n", sub)
		os.Exit(1)
	}
}

func runProgressCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")

	resolveDefaultSlug := func(explicit string) string {
		if s := strings.TrimSpace(explicit); s != "" {
			return s
		}
		if convID := hostpaths.ResolveConversationID(); convID != "" {
			if t, ok := kernel.FindTaskByConversationID(vaultDir, convID); ok && t.TaskSlug != "" {
				return t.TaskSlug
			}
		}
		return ""
	}

	switch sub {
	case "save":
		fs := flag.NewFlagSet("progress save", flag.ExitOnError)
		taskSlug := fs.String("task", "", "Task slug (defaults to active task for ANTIGRAVITY_CONVERSATION_ID)")
		goal := fs.String("goal", "", "Current task goal")
		done := fs.String("done", "", "Completed & verified milestones")
		next := fs.String("next", "", "Remaining next steps")
		pointers := fs.String("pointers", "", "Key file/commit/PR pointers")
		publicStatus := fs.String("public-status", "", "Curated shareable Public Status visible to authorized scoped delegates")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		slug := resolveDefaultSlug(*taskSlug)
		if slug == "" {
			fmt.Fprintln(os.Stderr, "usage: hq progress save --task=<slug> --goal=\"...\" --done=\"...\" --next=\"...\" [--pointers=\"...\"] [--public-status=\"...\"]")
			os.Exit(1)
		}
		cp, err := vault.SaveProgress(vaultDir, vault.ProgressCheckpoint{
			TaskSlug:     slug,
			Goal:         *goal,
			Completed:    *done,
			NextSteps:    *next,
			Pointers:     *pointers,
			PublicStatus: *publicStatus,
		}, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq progress save failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(cp)
			return
		}
		fmt.Printf("Saved progress checkpoint for %q (%s)\n", cp.TaskSlug, cp.Path)

	case "show", "get":
		posSlug, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("progress show", flag.ExitOnError)
		taskSlug := fs.String("task", "", "Task slug")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		slug := resolveDefaultSlug(*taskSlug)
		if slug == "" {
			slug = posSlug
		}
		if slug == "" {
			fmt.Fprintln(os.Stderr, "usage: hq progress show <task-slug> [--json]")
			os.Exit(1)
		}
		cp, raw, found, err := vault.LoadProgress(vaultDir, slug)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq progress show failed: %v\n", err)
			os.Exit(1)
		}
		if !found {
			fmt.Fprintf(os.Stderr, "no active progress checkpoint for %q\n", slug)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(cp)
			return
		}
		fmt.Print(raw)

	case "list":
		fs := flag.NewFlagSet("progress list", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		list, err := vault.ListProgress(vaultDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq progress list failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(list)
			return
		}
		if len(list) == 0 {
			fmt.Println("No active task progress checkpoints.")
			return
		}
		for _, cp := range list {
			fmt.Printf("- [%s] updated=%s — goal=%s | next=%s\n", cp.TaskSlug, cp.UpdatedAt, cp.Goal, cp.NextSteps)
		}

	case "archive", "clear":
		posSlug, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("progress archive", flag.ExitOnError)
		taskSlug := fs.String("task", "", "Task slug")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		slug := resolveDefaultSlug(*taskSlug)
		if slug == "" {
			slug = posSlug
		}
		if slug == "" {
			fmt.Fprintln(os.Stderr, "usage: hq progress archive <task-slug>")
			os.Exit(1)
		}
		dst, err := vault.ArchiveProgress(vaultDir, slug, time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq progress archive failed: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(map[string]string{"taskSlug": slug, "archivedTo": dst})
			return
		}
		fmt.Printf("Archived progress checkpoint %q -> %s\n", slug, dst)

	default:
		fmt.Fprintf(os.Stderr, "unknown progress subcommand: %s (expected save, show, list, or archive)\n", sub)
		os.Exit(1)
	}
}

func runExecSandboxedCLI(vaultDir string, args []string) {
	var flagPart []string
	var cmdArgv []string
	for i, a := range args {
		if a == "--" {
			cmdArgv = args[i+1:]
			break
		}
		if !strings.HasPrefix(a, "-") {
			cmdArgv = args[i:]
			break
		}
		flagPart = append(flagPart, a)
	}

	fs := flag.NewFlagSet("exec-sandboxed", flag.ExitOnError)
	workDir := fs.String("workdir", "", "Optional working directory")
	netIsolated := fs.Bool("net-isolated", false, "Unshare/deny network inside OS sandbox when supported")
	statusOnly := fs.Bool("status", false, "Print OS credential sandbox capability and config without running a command")
	asJSON := fs.Bool("json", false, "Output JSON when --status is set")
	_ = fs.Parse(flagPart)
	if len(cmdArgv) == 0 && fs.NArg() > 0 {
		cmdArgv = fs.Args()
	}

	if *statusOnly {
		cfg := sandbox.LoadConfig(vaultDir)
		cap := sandbox.DetectCapability()
		if *asJSON {
			printJSON(map[string]interface{}{
				"mode":       cfg.Mode,
				"capability": cap,
			})
			return
		}
		fmt.Printf("OS Credential Sandbox: mode=%s, available=%v, backend=%s — %s\n", cfg.Mode, cap.Available, cap.Backend, cap.Detail)
		return
	}

	if len(cmdArgv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: hq exec-sandboxed [--workdir=...] [--net-isolated] -- <command> [args...]")
		os.Exit(1)
	}
	denyIfCallerTainted(vaultDir, "exec-sandboxed")
	cmd, _, err := sandbox.BuildCommand(context.Background(), vaultDir, *workDir, *netIsolated, cmdArgv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hq exec-sandboxed error: %v\n", err)
		os.Exit(1)
	}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if runErr := cmd.Run(); runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "hq exec-sandboxed failed: %v\n", runErr)
		os.Exit(1)
	}
}

func runTriggersCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")
	now := time.Now()

	switch sub {
	case "list":
		fs := flag.NewFlagSet("triggers list", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		cfg, _ := kernel.LoadEffectiveTriggers(vaultDir)
		if cfg == nil {
			cfg = &kernel.TriggersConfig{}
		}
		if *asJSON {
			printJSON(cfg)
			return
		}
		if len(cfg.Schedules) == 0 {
			fmt.Println("No declarative schedules configured.")
		} else {
			for _, s := range cfg.Schedules {
				state := "enabled"
				if !s.IsEnabled() {
					state = "PAUSED"
				}
				label := s.FQID()
				if s.HasScheduleOverride && s.DeclaredEnabled != nil && *s.DeclaredEnabled != s.IsEnabled() {
					declLabel := "enabled"
					if !*s.DeclaredEnabled {
						declLabel = "disabled"
					}
					label += fmt.Sprintf(" (override; declared: %s)", declLabel)
				}
				tier := s.Tier
				if tier == "" {
					tier = "-"
				}
				src := s.Source
				if src == "" {
					src = "core"
				}
				fmt.Printf("- [%s] %-24s  mode=%-17s  tier=%-12s  cron=%q  source=%s\n",
					state, label, s.EffectiveMode(), tier, s.Cron, src)
			}
		}
		if fd, ok := kernel.GetFrontDesk(vaultDir); ok && len(fd.AdHocCrons) > 0 {
			for _, ac := range fd.AdHocCrons {
				label := kernel.ShortTaskID(ac.TaskID)
				if label == "" {
					label = "ad-hoc-cron"
				}
				state := "chat cron"
				extra := ""
				if stale, reason := kernel.EvaluateChatCronStaleness(ac.Cron, ac.ArmedAt, now); stale {
					state = "STALE"
					extra = "  (" + reason + ")"
				}
				fmt.Printf("- [%s] %-24s  cron=%q  armedAt=%s%s\n", state, label, ac.Cron, ac.ArmedAt, extra)
			}
		}

	case "pause", "resume":
		denyIfCallerTainted(vaultDir, "triggers "+sub)
		if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
			fmt.Fprintf(os.Stderr, "hq triggers %s denied: autonomous [Auto] workers cannot mutate schedule state\n", sub)
			os.Exit(1)
		}
		targetID, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("triggers "+sub, flag.ExitOnError)
		reason := fs.String("reason", "", "Optional pause reason")
		catchUp := fs.String("catch-up", "", "Optional catch-up policy on resume (none or last)")
		dropQueued := fs.Bool("drop-queued", false, "Also drop any pending unleased events for this schedule")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if targetID == "" {
			fmt.Fprintf(os.Stderr, "usage: hq triggers %s <schedule-id> [--reason=...] [--catch-up=none|last] [--drop-queued] [--json]\n", sub)
			os.Exit(1)
		}
		paused := sub == "pause"
		fqid, ov, err := extension.SetSchedulePaused(context.Background(), vaultDir, targetID, paused, *reason, *catchUp, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq triggers %s failed: %v\n", sub, err)
			os.Exit(1)
		}
		dropped := 0
		if paused && *dropQueued {
			dropReason := *reason
			if dropReason == "" {
				dropReason = "paused via hq triggers pause --drop-queued"
			}
			dropped, _ = events.DropPendingBySchedule(vaultDir, fqid, dropReason, now)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{
				"fqid":          fqid,
				"paused":        paused,
				"override":      ov,
				"droppedQueued": dropped,
			})
			return
		}
		if paused {
			fmt.Printf("Paused schedule %s (droppedQueued=%d)\n", fqid, dropped)
		} else {
			fmt.Printf("Resumed schedule %s (catch_up=%s)\n", fqid, ov.CatchUp)
		}

	case "fire":
		denyIfCallerTainted(vaultDir, "triggers fire")
		if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
			fmt.Fprintln(os.Stderr, "hq triggers fire denied: autonomous [Auto] workers cannot manually trigger schedules")
			os.Exit(1)
		}
		targetID, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("triggers fire", flag.ExitOnError)
		bypassPrecheck := fs.Bool("bypass-precheck", false, "Bypass 0-token precheck and enqueue immediately")
		scheduled := fs.Bool("scheduled", false, "Respect pause/enabled state, cron schedule, and Front Desk lease")
		dryRun := fs.Bool("dry-run", false, "Simulate dispatch without spawning a live conversation")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if targetID == "" {
			fmt.Fprintln(os.Stderr, "usage: hq triggers fire <schedule-id> [--scheduled] [--bypass-precheck] [--dry-run] [--json]")
			os.Exit(1)
		}
		if *scheduled {
			actions, skipReason, err := kernel.TickScheduleOnce(vaultDir, targetID, *dryRun, now)
			dieIfErr("hq triggers fire --scheduled failed", err)
			if *asJSON {
				printJSON(map[string]interface{}{
					"schedule":   targetID,
					"skipped":    skipReason != "",
					"skipReason": skipReason,
					"actions":    actions,
				})
				return
			}
			if skipReason != "" {
				return
			}
			for _, act := range actions {
				fmt.Println(act)
			}
			return
		}
		actions, err := kernel.FireScheduleOnce(vaultDir, targetID, *bypassPrecheck, *dryRun, now)
		dieIfErr("hq triggers fire failed", err)
		if *asJSON {
			printJSON(map[string]interface{}{
				"schedule": targetID,
				"actions":  actions,
			})
			return
		}
		if len(actions) == 0 {
			fmt.Printf("Checked schedule %s (0-token precheck yielded no new work)\n", targetID)
			return
		}
		for _, act := range actions {
			fmt.Println(act)
		}

	case "remove", "delete", "dismiss":
		denyIfCallerTainted(vaultDir, "triggers "+sub)
		if callerConv := hostpaths.ResolveConversationID(); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
			fmt.Fprintf(os.Stderr, "hq triggers %s denied: autonomous [Auto] workers cannot modify Front Desk triggers\n", sub)
			os.Exit(1)
		}
		var ids []string
		var flagArgs []string
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				flagArgs = append(flagArgs, a)
			} else if trimmed := strings.TrimSpace(a); trimmed != "" {
				ids = append(ids, trimmed)
			}
		}
		fs := flag.NewFlagSet("triggers "+sub, flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if len(ids) == 0 {
			fmt.Fprintf(os.Stderr, "usage: hq triggers %s <task-id|schedule-id>... [--json]\n", sub)
			os.Exit(1)
		}
		var removed []kernel.RemovedFrontDeskTrigger
		for _, id := range ids {
			res, err := kernel.RemoveFrontDeskTrigger(vaultDir, id)
			if err != nil {
				fmt.Fprintf(os.Stderr, "hq triggers %s failed: %v\n", sub, err)
				os.Exit(1)
			}
			removed = append(removed, res)
		}
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(map[string]interface{}{
				"removed": removed,
			})
			return
		}
		for _, r := range removed {
			if r.TaskID != "" && r.TaskID != r.ID {
				fmt.Printf("Removed %s %s (%s) from Front Desk\n", r.Kind, r.ID, r.TaskID)
			} else {
				fmt.Printf("Removed %s %s from Front Desk\n", r.Kind, r.ID)
			}
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown triggers subcommand %q (expected list, pause, resume, fire, remove)\n", sub)
		os.Exit(1)
	}
}

func runDispatchCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "resolve")
	switch sub {
	case "resolve":
		posSkill, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("dispatch resolve", flag.ExitOnError)
		skillFlag := fs.String("skill", "", "Logical core skill name")
		triggerFlag := fs.String("trigger", "", "Optional schedule trigger FQID (e.g. core/morning-brief)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		skillName := strings.TrimSpace(*skillFlag)
		if skillName == "" {
			skillName = strings.TrimSpace(posSkill)
		}
		trigID := strings.TrimSpace(*triggerFlag)
		if skillName == "" && trigID != "" {
			if cfg, _ := kernel.LoadEffectiveTriggers(vaultDir); cfg != nil {
				wantFQ := extension.NormalizeScheduleFQID(trigID)
				for _, s := range cfg.Schedules {
					if s.FQID() == wantFQ || s.ID == trigID {
						skillName = s.Skill
						if skillName == "" {
							skillName = extension.BareCoreScheduleID(s.ID)
						}
						break
					}
				}
			}
			if skillName == "" {
				skillName = extension.BareCoreScheduleID(trigID)
			}
		}
		if skillName == "" {
			fmt.Fprintln(os.Stderr, "usage: hq dispatch resolve [<skill>|--skill=<name>] [--trigger=<fqid>] [--json]")
			os.Exit(1)
		}
		res := extension.ResolveSkillDispatch(vaultDir, skillName)
		tier := "routine"
		if skillName == "sleep-consolidate" {
			tier = "deep-medium"
		}
		if trigID == "" {
			if cfg, _ := kernel.LoadEffectiveTriggers(vaultDir); cfg != nil {
				for _, s := range cfg.Schedules {
					if s.Skill == skillName && s.Tier != "" {
						tier = s.Tier
						break
					}
				}
			}
		}
		if trigID != "" {
			wantFQ := extension.NormalizeScheduleFQID(trigID)
			res.FQID = wantFQ
			if cfg, _ := kernel.LoadEffectiveTriggers(vaultDir); cfg != nil {
				for _, s := range cfg.Schedules {
					if s.FQID() == wantFQ || s.ID == trigID {
						res.Enabled = s.IsEnabled()
						if !res.Enabled && res.Reason == "" {
							res.Reason = "schedule_paused"
						}
						if s.Tier != "" {
							tier = s.Tier
						}
						break
					}
				}
			}
			if st, err := extension.LoadVaultState(vaultDir); err == nil {
				res.Enabled = st.IsScheduleEnabled(wantFQ, res.Enabled)
				if res.Enabled {
					res.Reason = ""
				} else if ov, ok := st.LookupScheduleOverride(wantFQ); ok && ov.PausedReason != "" {
					res.Reason = ov.PausedReason
				} else if res.Reason == "" {
					res.Reason = "schedule_paused"
				}
			}
		}
		rModel := routing.Resolve(vaultDir, routing.Request{ExplicitTier: tier})
		res.Tier = rModel.LogicalTier
		res.Model = rModel.ModelID
		if *asJSON {
			printJSON(res)
			return
		}
		stateTag := "enabled"
		if !res.Enabled {
			stateTag = "PAUSED"
		}
		if res.Overridden {
			fmt.Printf("[%s] %s -> %s (override: %s, model=%s)\n", stateTag, res.LogicalSkill, res.ActiveTarget, res.SkillPath, res.Model)
		} else {
			fmt.Printf("[%s] %s -> %s (model=%s)\n", stateTag, res.LogicalSkill, res.ActiveTarget, res.Model)
		}
		if res.HasOverlay && len(res.OverlayRules) > 0 {
			fmt.Printf("Overlay: %s (%d active rule(s)):\n%s\n", res.OverlayPath, len(res.OverlayRules), strings.Join(res.OverlayRules, "\n\n"))
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown dispatch subcommand %q (expected resolve)\n", sub)
		os.Exit(1)
	}
}

func splitArgsWithValueFlags(args []string, valueFlags map[string]bool) (pos []string, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return pos, flags
}

func effectiveTaintScopedTargets(rec taint.Record) []taint.ScopedTarget {
	if rec.Grant != nil && len(rec.Grant.ScopedTargets) > 0 {
		return rec.Grant.ScopedTargets
	}
	if len(rec.ScopedTargets) > 0 {
		return rec.ScopedTargets
	}
	return nil
}

func effectiveTaintOpenCardIDs(rec taint.Record) []string {
	if rec.Grant != nil && len(rec.Grant.OpenCardIDs) > 0 {
		return append([]string(nil), rec.Grant.OpenCardIDs...)
	}
	if len(rec.OpenCardIDs) > 0 {
		return append([]string(nil), rec.OpenCardIDs...)
	}
	return nil
}

func collectLeasedCompositeItemIDs(conn, acct string, ev events.Event) []string {
	c := strings.ToLower(strings.TrimSpace(conn))
	a := strings.ToLower(strings.TrimSpace(acct))
	if a == "" && ev.Metadata != nil {
		a = strings.ToLower(strings.TrimSpace(ev.Metadata["account"]))
	}
	if a == "" {
		a = "default"
	}
	var rawIDs []string
	if ev.Metadata != nil {
		for _, k := range []string{"item_id", "item_key"} {
			if v := strings.TrimSpace(ev.Metadata[k]); v != "" {
				rawIDs = append(rawIDs, v)
			}
		}
		for _, cid := range strings.Split(ev.Metadata["coalesced_item_ids"], ",") {
			if v := strings.TrimSpace(cid); v != "" {
				rawIDs = append(rawIDs, v)
			}
		}
	}
	if len(rawIDs) == 0 && strings.TrimSpace(ev.ID) != "" {
		rawIDs = append(rawIDs, strings.TrimSpace(ev.ID))
	}
	prefix := c + ":" + a + ":"
	var out []string
	for _, raw := range rawIDs {
		formatted := raw
		if c != "" {
			if strings.HasPrefix(strings.ToLower(raw), prefix) {
				formatted = prefix + raw[len(prefix):]
			} else {
				formatted = prefix + raw
			}
		}
		out = store.AppendUniqueTrimmed(out, formatted)
		if len(out) >= outbox.MaxProcessedItemIDs {
			break
		}
	}
	return out
}

func parseCleanActorIdentity(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if emails, err := connector.ParseRFC5322Emails(s); err == nil && len(emails) > 0 {
		return strings.ToLower(strings.TrimSpace(emails[0]))
	}
	return strings.ToLower(s)
}

func extractRoomKeyFromRaw(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(s, "/threads/"); idx > 0 {
		s = s[:idx]
	}
	if idx := strings.Index(s, "/messages/"); idx > 0 {
		s = s[:idx]
	}
	return s
}

func isRing0ForgeBot(conn, actor, domain string) bool {
	if actor == "" {
		return false
	}
	isBotAddr := actor == "noreply@github.com" ||
		strings.Contains(actor, "[bot]") ||
		strings.HasPrefix(actor, "noreply@") ||
		strings.HasPrefix(actor, "no-reply@") ||
		strings.HasPrefix(actor, "notifications@") ||
		strings.HasPrefix(actor, "bot@")
	if !isBotAddr {
		return false
	}
	switch conn {
	case "github", "gitlab", "jira", "gerrit", "linear":
		return true
	}
	return domain == "github.com" || domain == "gitlab.com" ||
		strings.Contains(domain, "jira") || strings.Contains(domain, "gerrit")
}

func extractRing0ForgeRepoKey(normThread, entityKey, subject string, leased []events.Event) string {
	for _, ev := range leased {
		if ev.Metadata == nil {
			continue
		}
		for _, key := range []string{"meta_repo", "repo", "repository", "meta_project", "project"} {
			if v := strings.ToLower(strings.TrimSpace(ev.Metadata[key])); v != "" {
				return v
			}
		}
	}
	for _, raw := range []string{entityKey, normThread} {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if idx := strings.IndexAny(s, "#:"); idx > 0 {
			cand := s[:idx]
			if strings.Count(cand, "/") == 1 {
				return strings.ToLower(cand)
			}
		}
		if parts := strings.Split(s, "/"); len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return strings.ToLower(parts[0] + "/" + parts[1])
		}
		if idx := strings.IndexByte(s, '-'); idx >= 2 && idx <= 10 {
			prefix := s[:idx]
			rest := s[idx+1:]
			allAlpha := true
			for _, r := range prefix {
				if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
					allAlpha = false
					break
				}
			}
			allDigits := len(rest) > 0
			for _, r := range rest {
				if r < '0' || r > '9' {
					allDigits = false
					break
				}
			}
			if allAlpha && allDigits {
				return strings.ToLower(prefix)
			}
		}
	}
	if subj := strings.TrimSpace(subject); strings.HasPrefix(subj, "[") {
		if end := strings.IndexByte(subj, ']'); end > 1 {
			inner := strings.ToLower(strings.TrimSpace(subj[1:end]))
			if strings.Count(inner, "/") == 1 && !strings.ContainsAny(inner, " \t") {
				return inner
			}
		}
	}
	return ""
}

func isRing0SharedWebmailDomain(domain string) (shared bool, needsActorWebmailSuffix bool) {
	switch strings.ToLower(strings.TrimSpace(domain)) {
	case "gmail.com", "googlemail.com", "outlook.com", "icloud.com", "yahoo.com":
		return true, false
	case "hotmail.com", "live.com", "me.com":
		return true, true
	default:
		return false, false
	}
}

func resolveRing0GuardrailActor(vaultDir, conn, acct, normThread, entityKey string, leased []events.Event, now time.Time) (canonicalActor, actorDomain string, domainKnown bool) {
	connTrim := strings.TrimSpace(conn)
	acctTrim := strings.TrimSpace(acct)
	c := strings.ToLower(connTrim)
	a := strings.ToLower(acctTrim)
	if acctTrim == "" && connTrim != "" {
		acctTrim = strings.TrimSpace(watcher.ResolveDefaultAccount(vaultDir, connTrim, acctTrim))
		a = strings.ToLower(acctTrim)
	}
	failClosed := fmt.Sprintf("unknown:%s:%s", c, a)

	_, qt, ok := watcher.LoadStagedThread(vaultDir, connTrim, acctTrim, normThread, now)
	if !ok && (connTrim != c || acctTrim != a) {
		_, qt, ok = watcher.LoadStagedThread(vaultDir, c, a, normThread, now)
	}
	if !ok {
		return failClosed, "", false
	}

	var ownerEmail string
	if rc, rErr := connector.Resolve(vaultDir, c); rErr == nil {
		ownerEmail = strings.ToLower(strings.TrimSpace(rc.Instance.Accounts[a].Email))
	}

	// gchat rooms (spaces/...) partition strictly per room.
	if c == "gchat" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(normThread)), "spaces/") {
		roomKey := ""
		for _, p := range qt.AuthenticatedParticipants {
			lp := strings.ToLower(strings.TrimSpace(p))
			if strings.HasPrefix(lp, "spaces/") {
				roomKey = extractRoomKeyFromRaw(lp)
				break
			}
		}
		if roomKey == "" {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(qt.ThreadKey)), "spaces/") {
				roomKey = extractRoomKeyFromRaw(qt.ThreadKey)
			} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(normThread)), "spaces/") {
				roomKey = extractRoomKeyFromRaw(normThread)
			}
		}
		if roomKey == "" {
			return failClosed, "", false
		}
		latestSender := ""
		for i := len(qt.Messages) - 1; i >= 0; i-- {
			if !qt.Messages[i].DKIMOrSPFAligned {
				continue
			}
			cand := parseCleanActorIdentity(qt.Messages[i].Sender)
			if cand != "" && cand != ownerEmail {
				latestSender = cand
				break
			}
		}
		known := isActorOrDomainKnown(vaultDir, c, a, normThread, roomKey, "", "", latestSender, now)
		return roomKey, "", known
	}

	// Non-gchat: resolve authenticated external sender from latest DKIM/SPF-aligned message or AuthenticatedParticipants.
	rawActor := ""
	for i := len(qt.Messages) - 1; i >= 0; i-- {
		if !qt.Messages[i].DKIMOrSPFAligned {
			continue
		}
		cand := parseCleanActorIdentity(qt.Messages[i].Sender)
		if cand != "" && (ownerEmail == "" || cand != ownerEmail) {
			rawActor = cand
			break
		}
	}
	if rawActor == "" {
		for _, p := range qt.AuthenticatedParticipants {
			cand := parseCleanActorIdentity(p)
			if cand != "" && (ownerEmail == "" || cand != ownerEmail) {
				rawActor = cand
				break
			}
		}
	}
	if rawActor == "" {
		for i := len(qt.Messages) - 1; i >= 0; i-- {
			if !qt.Messages[i].DKIMOrSPFAligned {
				continue
			}
			if cand := parseCleanActorIdentity(qt.Messages[i].Sender); cand != "" {
				rawActor = cand
				break
			}
		}
	}
	if rawActor == "" && len(qt.AuthenticatedParticipants) > 0 {
		rawActor = parseCleanActorIdentity(qt.AuthenticatedParticipants[0])
	}
	if rawActor == "" {
		return failClosed, "", false
	}

	rawDomain := ""
	if _, dom, hasAt := strings.Cut(rawActor, "@"); hasAt {
		rawDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dom)), ".")
	}

	// Forge/tracker notification bots partition per repo/project so reviews across repos never collide.
	if isRing0ForgeBot(c, rawActor, rawDomain) {
		repoKey := extractRing0ForgeRepoKey(normThread, entityKey, qt.SubjectOrRoom, leased)
		canon := rawActor
		if repoKey != "" {
			canon = rawActor + "|repo:" + repoKey
		}
		known := isActorOrDomainKnown(vaultDir, c, a, normThread, "", "", repoKey, rawActor, now)
		return canon, "", known
	}

	// Shared public webmail domains enforce per-sender 2/h cap with ActorDomain = "" (zero same-domain wave bundling).
	if shared, needsSuffix := isRing0SharedWebmailDomain(rawDomain); shared {
		canon := rawActor
		if needsSuffix {
			canon = rawActor + ":webmail"
		}
		known := isActorOrDomainKnown(vaultDir, c, a, normThread, "", "", "", rawActor, now)
		return canon, "", known
	}

	known := isActorOrDomainKnown(vaultDir, c, a, normThread, "", rawDomain, "", rawActor, now)
	return rawActor, rawDomain, known
}

func isActorOrDomainKnown(vaultDir, conn, acct, normThread, roomKey, extDomain, repoKey, rawActor string, now time.Time) bool {
	matchesText := func(raw string) bool {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			return false
		}
		if rawActor != "" && strings.Contains(low, rawActor) {
			return true
		}
		if extDomain != "" && (low == extDomain || strings.Contains(low, "@"+extDomain) || strings.HasSuffix(low, "."+extDomain)) {
			return true
		}
		if roomKey != "" && (low == roomKey || strings.HasPrefix(low, roomKey+"/")) {
			return true
		}
		if repoKey != "" && strings.Contains(low, repoKey) {
			return true
		}
		return false
	}

	// 1. Active goals (waiting_on).
	if goals, err := kernel.ListGoals(vaultDir); err == nil {
		for _, g := range goals {
			if g.Status != "" && !strings.EqualFold(g.Status, "active") {
				continue
			}
			if repoKey != "" && (matchesText(g.Title) || matchesText(g.Slug)) {
				return true
			}
			for _, w := range g.WaitingOn {
				if matchesText(w.Counterparty) || matchesText(w.ThreadKey) || matchesText(w.ThreadOrSpace) {
					return true
				}
				if repoKey != "" && matchesText(w.Summary) {
					return true
				}
			}
		}
	}

	// 2. top_of_mind.json & radar outbound signals.
	tom := radar.LoadTopOfMind(vaultDir)
	for _, topicList := range [][]radar.FocusTopic{tom.Topics, tom.OutboundTopics} {
		for _, t := range topicList {
			if matchesText(t.Key) || matchesText(t.Label) {
				return true
			}
			for _, tok := range t.Tokens {
				lt := strings.ToLower(strings.TrimSpace(tok))
				if lt == "" {
					continue
				}
				if (rawActor != "" && lt == rawActor) ||
					(extDomain != "" && lt == extDomain) ||
					(roomKey != "" && lt == roomKey) ||
					(repoKey != "" && lt == repoKey) {
					return true
				}
			}
		}
	}

	// 3. outbound_watermarks.json (Ring-0 private staged outbound signals).
	wmPath := filepath.Join(watcher.WatchStageRoot(vaultDir), "outbound_watermarks.json")
	if fi, err := os.Lstat(wmPath); err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() {
		if f, oErr := store.OpenReadNoFollow(wmPath); oErr == nil {
			defer f.Close()
			if stat, sErr := f.Stat(); sErr == nil && store.VerifyOwnedPrivateFile(stat) && stat.Size() <= 256*1024 {
				var doc struct {
					Watermarks map[string]string `json:"watermarks"`
				}
				if json.NewDecoder(f).Decode(&doc) == nil && len(doc.Watermarks) > 0 {
					cutoff := now.Add(-7 * 24 * time.Hour)
					wantRef := events.FormatThreadRef(conn, acct, normThread)
					roomPrefix := ""
					if roomKey != "" {
						roomPrefix = conn + ":" + acct + ":" + roomKey
					}
					for k, tsRaw := range doc.Watermarks {
						ts, tErr := time.Parse(time.RFC3339, strings.TrimSpace(tsRaw))
						if tErr != nil {
							ts, tErr = time.Parse(time.RFC3339Nano, strings.TrimSpace(tsRaw))
						}
						if tErr != nil || ts.Before(cutoff) {
							continue
						}
						if k == wantRef {
							return true
						}
						if roomPrefix != "" && (k == roomPrefix || strings.HasPrefix(k, roomPrefix+"/")) {
							return true
						}
						if repoKey != "" && strings.Contains(strings.ToLower(k), repoKey) {
							return true
						}
					}
				}
			}
		}
	}

	return false
}

func eventMatchesAckKey(ev events.Event, rawKey string) bool {
	k := strings.TrimSpace(rawKey)
	if k == "" {
		return false
	}
	if ev.ID == k {
		return true
	}
	if ev.Metadata == nil {
		return false
	}
	c := strings.ToLower(strings.TrimSpace(ev.Metadata["connector"]))
	if c == "" && strings.HasPrefix(ev.Source, "connector:") {
		rest := strings.TrimPrefix(ev.Source, "connector:")
		cPart, _, _ := strings.Cut(rest, ":")
		c = strings.ToLower(strings.TrimSpace(cPart))
	}
	a := strings.ToLower(strings.TrimSpace(ev.Metadata["account"]))
	if a == "" && strings.HasPrefix(ev.Source, "connector:") {
		rest := strings.TrimPrefix(ev.Source, "connector:")
		if _, aPart, ok := strings.Cut(rest, ":"); ok {
			a = strings.ToLower(strings.TrimSpace(aPart))
		}
	}
	if a == "" {
		a = "default"
	}
	matchCandidate := func(cand string) bool {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			return false
		}
		if cand == k {
			return true
		}
		if c != "" {
			if c+":"+a+":"+cand == k || events.FormatThreadRef(c, a, cand) == k {
				return true
			}
		}
		return false
	}
	if matchCandidate(ev.Metadata["thread_key"]) {
		return true
	}
	for _, field := range []string{"item_key", "item_id"} {
		if matchCandidate(ev.Metadata[field]) {
			return true
		}
	}
	for _, cid := range strings.Split(ev.Metadata["coalesced_item_ids"], ",") {
		if matchCandidate(cid) {
			return true
		}
	}
	return false
}

func filterLeasedEventsForThread(leased []events.Event, conn, acct, threadKey string) []events.Event {
	normTK := taint.NormThreadKey(conn, threadKey)
	wantAcct := strings.TrimSpace(acct)
	if wantAcct == "" {
		wantAcct = "default"
	}
	var matched []events.Event
	for _, ev := range leased {
		if ev.Metadata == nil {
			continue
		}
		evConn := strings.TrimSpace(ev.Metadata["connector"])
		evAcct := strings.TrimSpace(ev.Metadata["account"])
		if evAcct == "" {
			evAcct = "default"
		}
		evTK := strings.TrimSpace(ev.Metadata["thread_key"])
		if evTK == "" {
			evTK = strings.TrimSpace(ev.Metadata["item_key"])
		}
		if evTK == "" {
			evTK = strings.TrimSpace(ev.Metadata["item_id"])
		}
		if !strings.EqualFold(evConn, conn) ||
			!strings.EqualFold(evAcct, wantAcct) ||
			taint.NormThreadKey(conn, evTK) != normTK {
			continue
		}
		matched = append(matched, ev)
	}
	return matched
}

func validateTaintedAckItemsForThread(ackItems []string, conn, acct, threadKey string, allLeased, matchedLeased []events.Event) error {
	if len(ackItems) == 0 {
		return nil
	}
	normTK := taint.NormThreadKey(conn, threadKey)
	if len(matchedLeased) == 0 {
		return fmt.Errorf("--ack-items requires an active leased watcher event matching (%s:%s:%s)", conn, acct, normTK)
	}
	matchedIDs := make(map[string]bool, len(matchedLeased))
	for _, ev := range matchedLeased {
		matchedIDs[ev.ID] = true
	}
	for _, rawKey := range ackItems {
		hitTarget := false
		for _, ev := range matchedLeased {
			if eventMatchesAckKey(ev, rawKey) {
				hitTarget = true
				break
			}
		}
		if !hitTarget {
			return fmt.Errorf("--ack-items key %q does not belong to target thread (%s:%s:%s); cross-thread ack refused", rawKey, conn, acct, normTK)
		}
		for _, ev := range allLeased {
			if matchedIDs[ev.ID] {
				continue
			}
			if eventMatchesAckKey(ev, rawKey) {
				return fmt.Errorf("--ack-items key %q ambiguously matches sibling leased event %s outside target thread (%s:%s:%s); qualify as <connector>:<account>:<item_id>", rawKey, ev.ID, conn, acct, normTK)
			}
		}
	}
	return nil
}

func firstP0FlagOnLeasedEvent(ev events.Event) string {
	if ev.Metadata == nil {
		return ""
	}
	raw := strings.TrimSpace(ev.Metadata["signal_flags"])
	if raw == "" {
		return ""
	}
	flags := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok == "" {
			continue
		}
		if k, v, ok := strings.Cut(tok, "="); ok {
			if k != "" && v == "true" {
				flags[k] = true
			}
			continue
		}
		flags[tok] = true
	}
	for _, p0 := range []string{"security_alert", "waiting_on_reply", "priority_rule", "matched_open_card"} {
		if flags[p0] {
			return p0
		}
	}
	return ""
}

func checkUncorroboratedP0AckItems(vaultDir, contextLabel string, card outbox.OutboxItem, ackItems []string, matchedLeased []events.Event, now time.Time) error {
	for _, ev := range matchedLeased {
		p0 := firstP0FlagOnLeasedEvent(ev)
		if p0 == "" {
			continue
		}
		matched := false
		for _, k := range ackItems {
			if eventMatchesAckKey(ev, k) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if ok, _ := watcher.VerifyCardSettlementCorroboration(vaultDir, card, now); !ok {
			return fmt.Errorf("refusing %s --ack-items on P0-flagged item %s (%s) without Ring-0 corroboration", contextLabel, ev.ID, p0)
		}
	}
	return nil
}

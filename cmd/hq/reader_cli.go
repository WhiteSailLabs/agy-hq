package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/gchat"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/voice"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

var (
	reReaderSlugNonAlnum = regexp.MustCompile(`[^a-z0-9]+`)
	reCLIBareDigits      = regexp.MustCompile(`^\d+$`)
	reCLIAnchorChange    = regexp.MustCompile(`^change:[a-z0-9_.-]+:[A-Za-z0-9_./#-]{2,128}$`)
)

// authorizeSelfTaintRead enforces the RFC-0040 §3.3 5-branch self-taint allowlist so a normal
// untainted work conversation or Front Desk cannot accidentally brick itself by reading raw
// untrusted external content without being a dedicated quarantined reader or leased worker.
func authorizeSelfTaintRead(
	vaultDir, flagConv, kind, conn, acct, targetKey, itemID string,
	itemRev int,
	requestedKeys []string,
	rawSpawnTok, rawBriefTok, rawReaderTok string,
) (extraBatchKeys []string, resolvedConv string, err error) {
	convID, err := taint.ResolveCallerConvID(vaultDir, flagConv)
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	knownFD := kernel.GetKnownFrontDeskIDSet(vaultDir)
	if knownFD[convID] || knownFD[strings.ToLower(convID)] || kernel.IsFrontDeskConversation(vaultDir, convID) {
		return nil, "", errors.New("self-tainting read blocked: Front Desk may never read raw untrusted external content (use 'hq reader open' to spawn an isolated reader)")
	}
	if outbox.HasActiveBriefLease(vaultDir, convID, now) || taint.HasActiveBriefReaderIssuer(vaultDir, convID, now) {
		return nil, "", errors.New("self-tainting read blocked: active Morning Brief synthesizer sessions may never read raw threads directly (delegate to an isolated child with --brief-reader-token)")
	}

	rawSpawnTok = strings.TrimSpace(rawSpawnTok)
	rawBriefTok = strings.TrimSpace(rawBriefTok)
	rawReaderTok = strings.TrimSpace(rawReaderTok)
	targetKey = strings.TrimSpace(targetKey)
	kind = strings.ToLower(strings.TrimSpace(kind))

	// Branch #5: already-tainted callers rely on downstream exact-scope checks (never expand scope via tokens).
	if _, alreadyTainted := taint.Check(vaultDir, convID); alreadyTainted {
		if rawBriefTok != "" || rawReaderTok != "" {
			return nil, "", errors.New("--brief-reader-token and --reader-token may only be used in a fresh, untainted conversation")
		}
		return nil, convID, nil
	}

	leased, _ := events.ListLeasedByConversation(vaultDir, convID)
	hasWatcherLease := false
	for _, ev := range leased {
		if strings.HasPrefix(ev.Source, "connector:") {
			hasWatcherLease = true
			break
		}
	}

	// Branch #3: Morning Brief ephemeral child reader batch token (watch read only).
	if rawBriefTok != "" {
		if kind != "watch" {
			return nil, "", errors.New("--brief-reader-token is only valid for 'hq watch read'")
		}
		if rawReaderTok != "" || rawSpawnTok != "" {
			return nil, "", errors.New("--brief-reader-token cannot be combined with --reader-token or --spawn-token")
		}
		if hasWatcherLease {
			return nil, "", errors.New("--brief-reader-token cannot be consumed by a watcher-leased conversation")
		}
		if tk, ok := kernel.FindTaskByConversationID(vaultDir, convID); ok && tk.EffectiveKind() == "task" {
			return nil, "", errors.New("--brief-reader-token cannot be consumed by a registered task conversation")
		}
		if _, _, _, found := kernel.FindTaskAttemptAnywhere(vaultDir, convID); found {
			return nil, "", errors.New("--brief-reader-token cannot be consumed by an existing task or auto attempt")
		}
		rec, cErr := taint.ConsumeBriefReaderToken(vaultDir, rawBriefTok, convID, conn, acct, requestedKeys, now)
		if cErr != nil {
			return nil, "", cErr
		}
		return rec.ThreadIDs, convID, nil
	}

	// Branch #4: single-use, 10-minute, target-scoped offline/503 reader token in a fresh unopened chat.
	if rawReaderTok != "" {
		if rawSpawnTok != "" || hasWatcherLease {
			return nil, "", errors.New("--reader-token cannot be used in a watcher-leased conversation or with --spawn-token")
		}
		if targetKey == "" {
			return nil, "", errors.New("--reader-token requires a single canonical target")
		}
		if kernel.IsAutoAttempt(vaultDir, convID) ||
			kernel.IsSubagentConversation(vaultDir, convID) ||
			kernel.IsNestedSubagentConversation(vaultDir, convID) ||
			kernel.HasQueuedSidebarArchive(vaultDir, convID) {
			return nil, "", errors.New("--reader-token may only be consumed in a fresh, unopened user chat (not an auto attempt, subagent, or archived session)")
		}
		if _, ok := kernel.FindTaskByConversationID(vaultDir, convID); ok {
			return nil, "", errors.New("--reader-token may only be consumed in a fresh, unopened chat; this conversation is already registered")
		}
		if _, _, _, found := kernel.FindTaskAttemptAnywhere(vaultDir, convID); found {
			return nil, "", errors.New("--reader-token may only be consumed in a fresh, unopened chat; this conversation already has a task record")
		}
		// Sequential locks only: RankTaint (ConsumeReaderToken) completes before RankTasks (InsertOfflineReaderTask).
		rec, cErr := taint.ConsumeReaderToken(vaultDir, rawReaderTok, targetKey, now)
		if cErr != nil {
			return nil, "", cErr
		}
		effItemID := strings.TrimSpace(itemID)
		if effItemID == "" {
			effItemID = strings.TrimSpace(rec.ItemID)
		}
		shortID := effItemID
		if shortID == "" {
			parts := strings.Split(targetKey, ":")
			shortID = parts[len(parts)-1]
		}
		readerKind := kind
		if readerKind == "watch" {
			readerKind = "item"
		}
		if _, iErr := kernel.InsertOfflineReaderTask(vaultDir, convID, readerKind, shortID, targetKey, effItemID, itemRev, now); iErr != nil {
			return nil, "", iErr
		}
		return nil, convID, nil
	}

	// Branch #1: watcher-leased worker or pending spawn-token (validated & bound downstream).
	if (kind == "watch" && rawSpawnTok != "") || hasWatcherLease {
		return nil, convID, nil
	}

	// Branch #2: dedicated task stamped with matching ReaderFor anchor.
	if targetKey != "" {
		if tk, ok := kernel.FindTaskByConversationID(vaultDir, convID); ok {
			if strings.TrimSpace(tk.ReaderFor) != "" && strings.EqualFold(strings.TrimSpace(tk.ReaderFor), targetKey) {
				st := tk.EffectiveStatus(now)
				if tk.EffectiveKind() == "task" && (st == "active" || st == "idle") && strings.TrimSpace(tk.FencedAt) == "" {
					return nil, convID, nil
				}
			}
		}
	}

	return nil, "", errors.New("self-tainting read blocked (RFC-0040): this conversation is not an authorized quarantined reader. Open a dedicated reader with 'hq reader open ...' (or if the host runtime is offline, run 'hq reader mint-token ...' in a host terminal and paste the printed command into a fresh, unopened chat)")
}

type readerTargetSpec struct {
	Kind      string
	TargetKey string
	ItemID    string
	ItemRev   int
	Conn      string
	Acct      string
	ThreadKey string
	MintArgs  string
	ReadCmd   string
	Slug      string
	Title     string
	Prompt    string
}

func sanitizeReaderSlug(raw string) string {
	s := reReaderSlugNonAlnum.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "-")
	s = strings.Trim(s, "-")
	if len(s) > 40 {
		s = strings.TrimRight(s[:40], "-")
	}
	if s == "" {
		return "target"
	}
	return s
}

func resolveConnectorID(vaultDir, rawConn string) string {
	c := strings.TrimSpace(rawConn)
	if c == "" {
		return ""
	}
	if rc, err := connector.Resolve(vaultDir, c); err == nil && strings.TrimSpace(rc.ID) != "" {
		return strings.TrimSpace(rc.ID)
	}
	return c
}

func resolveReaderTarget(vaultDir, itemID, callID, gchatSpace, gchatAcct, gchatThread string) (readerTargetSpec, error) {
	itemID = strings.TrimSpace(itemID)
	callID = strings.TrimSpace(callID)
	gchatSpace = strings.TrimSpace(gchatSpace)
	gchatAcct = strings.TrimSpace(gchatAcct)
	gchatThread = strings.TrimSpace(gchatThread)

	count := 0
	if itemID != "" {
		count++
	}
	if callID != "" {
		count++
	}
	if gchatSpace != "" {
		count++
	}
	if count != 1 {
		return readerTargetSpec{}, errors.New("specify exactly one of --item=<id>, --call=<id>, or --gchat=<space>")
	}

	if itemID != "" {
		item, err := outbox.GetByID(vaultDir, itemID)
		if err != nil {
			return readerTargetSpec{}, fmt.Errorf("unknown outbox item %q: %w", itemID, err)
		}
		conn := resolveConnectorID(vaultDir, item.Connector)
		tk := taint.NormThreadKey(conn, item.ThreadKey)
		if conn == "" || tk == "" {
			return readerTargetSpec{}, fmt.Errorf("outbox item %q has no connector/thread target", itemID)
		}
		acct := watcher.ResolveDefaultAccount(vaultDir, conn, item.Account)
		anchor := taint.CanonicalThreadAnchor(conn, acct, tk)
		rev := item.Revision
		if rev < 1 {
			rev = 1
		}
		slug := "reader-item-" + sanitizeReaderSlug(itemID)
		return readerTargetSpec{
			Kind:      "item",
			TargetKey: anchor,
			ItemID:    itemID,
			ItemRev:   rev,
			Conn:      conn,
			Acct:      acct,
			ThreadKey: tk,
			MintArgs:  fmt.Sprintf("--item=%s", itemID),
			ReadCmd:   fmt.Sprintf("hq watch read --outbox-id=%s", itemID),
			Slug:      slug,
			Title:     kernel.SanitizeTaskTitle(fmt.Sprintf("[Task:prepared] Review %s", itemID), slug),
			Prompt:    fmt.Sprintf("Review prepared item `%s`. Run `hq watch read --outbox-id=%s` to inspect the staged thread in Ring-0 quarantined reader mode.", itemID, itemID),
		}, nil
	}

	if callID != "" {
		rec, err := voice.GetCallRecord(vaultDir, callID)
		if err != nil {
			return readerTargetSpec{}, fmt.Errorf("unknown call %q: %w", callID, err)
		}
		slug := "reader-call-" + sanitizeReaderSlug(rec.CallID)
		return readerTargetSpec{
			Kind:      "call",
			TargetKey: "call:" + rec.CallID,
			MintArgs:  fmt.Sprintf("--call=%s", rec.CallID),
			ReadCmd:   fmt.Sprintf("hq call transcript --call=%s", rec.CallID),
			Slug:      slug,
			Title:     kernel.SanitizeTaskTitle(fmt.Sprintf("[Task:prepared] Review call %s", rec.CallID), slug),
			Prompt:    fmt.Sprintf("Review call transcript `%s`. Run `hq call transcript --call=%s` to inspect it in quarantined reader mode.", rec.CallID, rec.CallID),
		}, nil
	}

	alias, spaceID, err := gchat.ResolveReadTarget(vaultDir, gchatAcct, gchatSpace)
	if err != nil {
		return readerTargetSpec{}, err
	}
	anchor := taint.CanonicalGChatAnchor(alias, spaceID, gchatThread)
	cmd := fmt.Sprintf("hq gchat read-quarantined --account=%q --space=%q", alias, spaceID)
	mintArgs := fmt.Sprintf("--gchat=%q --account=%q", spaceID, alias)
	if gchatThread != "" {
		cmd += fmt.Sprintf(" --thread=%q", gchatThread)
		mintArgs += fmt.Sprintf(" --thread=%q", gchatThread)
	}
	short := strings.TrimPrefix(anchor, "gchat:")
	if len(short) > 12 {
		short = short[:12]
	}
	slug := "reader-gchat-" + short
	return readerTargetSpec{
		Kind:      "gchat",
		TargetKey: anchor,
		MintArgs:  mintArgs,
		ReadCmd:   cmd,
		Slug:      slug,
		Title:     kernel.SanitizeTaskTitle(fmt.Sprintf("[Task:prepared] Review chat %s", short), slug),
		Prompt:    fmt.Sprintf("Review quarantined chat thread. Run `%s` to inspect it in Ring-0 quarantined reader mode.", cmd),
	}, nil
}

func uniqueReaderTaskSlug(vaultDir, baseSlug, convID string) string {
	tasks, err := kernel.ListTasks(vaultDir)
	if err != nil {
		return baseSlug
	}
	taken := func(slug string) bool {
		for _, t := range tasks {
			if t.TaskSlug == slug && t.ConversationID != "" && !strings.EqualFold(strings.TrimSpace(t.ConversationID), strings.TrimSpace(convID)) {
				return true
			}
		}
		return false
	}
	if !taken(baseSlug) {
		return baseSlug
	}
	short := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(convID), "-", ""))
	if len(short) > 8 {
		short = short[:8]
	}
	if short != "" {
		if cand := baseSlug + "-" + short; !taken(cand) {
			return cand
		}
	}
	for i := 2; ; i++ {
		if cand := fmt.Sprintf("%s-%d", baseSlug, i); !taken(cand) {
			return cand
		}
	}
}

func runReaderCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "")
	switch sub {
	case "open":
		_, isTainted, isAuto, isSubagent := callerTrustState(vaultDir)
		if isTainted || isAuto || isSubagent {
			fmt.Fprintln(os.Stderr, "hq reader open blocked: tainted, [Auto], and subagent sessions cannot open new quarantined readers")
			os.Exit(1)
		}
		fs := flag.NewFlagSet("reader open", flag.ExitOnError)
		itemID := fs.String("item", "", "Outbox item ID")
		callID := fs.String("call", "", "Voice call ID")
		gchatSpace := fs.String("gchat", "", "Chat space name or ID")
		account := fs.String("account", "", "Optional account alias for --gchat")
		thread := fs.String("thread", "", "Optional thread ID for --gchat")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)

		spec, err := resolveReaderTarget(vaultDir, *itemID, *callID, *gchatSpace, *account, *thread)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq reader open failed: %v\n", err)
			os.Exit(1)
		}
		now := time.Now().UTC()
		if spec.Kind == "item" {
			if existing, lErr := kernel.ListTasks(vaultDir); lErr == nil {
				if reader, ok := needsme.FindReusableThreadReader(vaultDir, existing, spec.Conn, spec.Acct, spec.ThreadKey, now); ok {
					_ = kernel.RecordReaderSeen(vaultDir, reader.ConversationID, spec.ItemID, spec.ItemRev, now)
					if *asJSON {
						printJSON(map[string]interface{}{
							"ok":             true,
							"reused":         true,
							"conversationId": reader.ConversationID,
							"taskSlug":       reader.TaskSlug,
							"readerFor":      spec.TargetKey,
						})
						return
					}
					fmt.Printf("Reused existing quarantined reader %s (conversation=%s)\n", reader.TaskSlug, reader.ConversationID)
					return
				}
			}
		}

		const tier = "standard"
		modelID := routing.Resolve(vaultDir, routing.Request{ExplicitTier: tier, Prompt: spec.Prompt}).ModelID
		createdAt := now.Format(time.RFC3339)
		var (
			regMu          sync.Mutex
			registered     bool
			registeredSlug string
		)
		register := func(rawID string) {
			cid := strings.TrimSpace(kernel.ExtractUUID(rawID))
			if cid == "" {
				cid = strings.TrimSpace(rawID)
			}
			if cid == "" {
				return
			}
			regMu.Lock()
			defer regMu.Unlock()
			if registered {
				return
			}
			slug := uniqueReaderTaskSlug(vaultDir, spec.Slug, cid)
			if rErr := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
				TaskSlug:       slug,
				Title:          spec.Title,
				Kind:           "task",
				Scope:          "prepared",
				Tier:           tier,
				Model:          modelID,
				ConversationID: cid,
				CreatedAt:      createdAt,
				LastUpdatedAt:  time.Now().UTC().Format(time.RFC3339),
				LastSummary:    "Quarantined reader session",
				Status:         "active",
				ReaderFor:      spec.TargetKey,
			}); rErr == nil {
				registered = true
				registeredSlug = slug
			}
		}
		convID, err := kernel.SpawnTaskWithOptions(vaultDir, "reader-open", "prepared-review", spec.Title, spec.Prompt, modelID, false, kernel.SpawnTaskOptions{
			RequireLS:        true,
			OnCascadeCreated: register,
		})
		if err != nil {
			if errors.Is(err, kernel.ErrLSUnavailable) {
				fmt.Fprintf(os.Stderr, "hq reader open: live language server unavailable (%v).\nRun in a host terminal:\n  hq reader mint-token %s\nand paste the printed command into a fresh, unopened chat.\n", err, spec.MintArgs)
				os.Exit(2)
			}
			fmt.Fprintf(os.Stderr, "hq reader open failed: %v\n", err)
			os.Exit(1)
		}
		register(convID)
		if spec.ItemID != "" {
			_ = kernel.RecordReaderSeen(vaultDir, convID, spec.ItemID, spec.ItemRev, time.Now().UTC())
		}
		regMu.Lock()
		slugOut := registeredSlug
		regMu.Unlock()
		if slugOut == "" {
			slugOut = spec.Slug
		}
		if *asJSON {
			printJSON(map[string]interface{}{
				"ok":             true,
				"reused":         false,
				"conversationId": convID,
				"taskSlug":       slugOut,
				"readerFor":      spec.TargetKey,
			})
			return
		}
		fmt.Printf("Opened quarantined reader %s (conversation=%s)\n", slugOut, convID)

	case "mint-token":
		denyIfCallerTainted(vaultDir, "reader mint-token")
		if hostpaths.HasAgentSessionEnv() || strings.TrimSpace(hostpaths.ResolveConversationID()) != "" {
			fmt.Fprintln(os.Stderr, "hq reader mint-token blocked: must be executed directly from a host terminal, not inside an agent conversation")
			os.Exit(1)
		}
		if !isInteractiveTTY() {
			fmt.Fprintln(os.Stderr, "hq reader mint-token blocked: requires an interactive host TTY")
			os.Exit(1)
		}
		// Intentionally NO --conv flag: mint-token is host-terminal-only and target-scoped.
		fs := flag.NewFlagSet("reader mint-token", flag.ExitOnError)
		itemID := fs.String("item", "", "Outbox item ID")
		callID := fs.String("call", "", "Voice call ID")
		gchatSpace := fs.String("gchat", "", "Chat space name or ID")
		account := fs.String("account", "", "Optional account alias for --gchat")
		thread := fs.String("thread", "", "Optional thread ID for --gchat")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)

		spec, err := resolveReaderTarget(vaultDir, *itemID, *callID, *gchatSpace, *account, *thread)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq reader mint-token failed: %v\n", err)
			os.Exit(1)
		}
		tok, exp, err := taint.MintReaderToken(vaultDir, spec.Kind, spec.TargetKey, spec.ItemID, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq reader mint-token failed: %v\n", err)
			os.Exit(1)
		}
		fullCmd := spec.ReadCmd + " --reader-token=" + tok
		if *asJSON {
			printJSON(map[string]interface{}{
				"ok":        true,
				"kind":      spec.Kind,
				"targetKey": spec.TargetKey,
				"command":   fullCmd,
				"expiresAt": exp,
			})
			return
		}
		fmt.Println(fullCmd)
		fmt.Fprintf(os.Stderr, "Expires: %s. Single-use — paste into a fresh, unopened chat.\n", exp)

	default:
		fmt.Fprintln(os.Stderr, "usage: hq reader <open|mint-token> (--item=<id> | --call=<id> | --gchat=<space> [--account=...] [--thread=...]) [--json]")
		os.Exit(1)
	}
}

func extractVerifiedConnectorAnchors(vaultDir, connID string, meta map[string]string, existing []string) []string {
	if len(meta) == 0 || strings.TrimSpace(connID) == "" || len(existing) >= 8 {
		return existing
	}
	rc, err := connector.Resolve(vaultDir, connID)
	if err != nil || !strings.EqualFold(strings.TrimSpace(rc.Manifest.AnchorAuthenticity), "provider_api") {
		return existing
	}
	seen := make(map[string]bool, len(existing))
	for _, a := range existing {
		seen[strings.ToLower(strings.TrimSpace(a))] = true
	}
	out := append([]string(nil), existing...)
	add := func(cand string) {
		cand = strings.TrimSpace(cand)
		if cand == "" || len(out) >= 8 {
			return
		}
		lc := strings.ToLower(cand)
		if seen[lc] {
			return
		}
		seen[lc] = true
		out = append(out, cand)
	}
	prov := strings.ToLower(strings.TrimSpace(rc.ID))
	for _, key := range []string{"meta_change_id", "meta_pr_id", "meta_cl_id", "meta_issue_id"} {
		val := strings.TrimSpace(meta[key])
		if val == "" || reCLIBareDigits.MatchString(val) {
			continue
		}
		cand := val
		if !strings.HasPrefix(strings.ToLower(cand), "change:") {
			cand = "change:" + prov + ":" + val
		}
		if reCLIAnchorChange.MatchString(cand) {
			add(cand)
		}
	}
	if rawURL := strings.TrimSpace(meta["meta_url"]); rawURL != "" {
		if u, uErr := url.Parse(rawURL); uErr == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil {
			p := strings.TrimRight(u.EscapedPath(), "/")
			if p != "" && p != "/" {
				add("url:" + strings.ToLower(u.Hostname()) + p)
			}
		}
	}
	return out
}

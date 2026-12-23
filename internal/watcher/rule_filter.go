package watcher

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
)

// StructuredRuleAction classifies what a 0-token precheck rule does to a matched item.
type StructuredRuleAction string

const (
	RuleActionDrop   StructuredRuleAction = "drop"
	RuleActionRollup StructuredRuleAction = "rollup"

	minStructuredSubjectRunes = 4
	minStructuredRoomRunes    = 3
	maxOutboundWatermarks     = 512
	outboundWatermarksTTL     = 7 * 24 * time.Hour
)

// StructuredPrecheckRule represents one strictly typed 0-token precheck selector parsed
// from memory/rules/explicit.md or memory/rules/learned.md.
type StructuredPrecheckRule struct {
	Source    string               `json:"source"`              // "explicit" | "learned"
	Directive string               `json:"directive"`           // "avoid" | "suppress" | "downrank" | "cooldown"
	Action    StructuredRuleAction `json:"action"`              // "drop" | "rollup"
	Kind      string               `json:"kind"`                // "from" | "domain" | "subject" | "connector_space"
	Value     string               `json:"value"`               // lowercased addr, domain, phrase, or space key
	Connector string               `json:"connector,omitempty"` // connector ID when Kind == "connector_space"
	Cooldown  time.Duration        `json:"cooldown,omitempty"`  // > 0 when Directive == "cooldown"
	RawLine   string               `json:"raw_line"`
}

func parseCompactRuleDuration(raw string) (time.Duration, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, false
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d, d > 0
	}
	if strings.HasSuffix(s, "d") && len(s) >= 2 {
		if days, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil && days > 0 {
			return time.Duration(days) * 24 * time.Hour, true
		}
	}
	return 0, false
}

func parseTypedPrecheckSelector(raw string) (kind, connID, val string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", false
	}
	low := strings.ToLower(s)

	switch {
	case strings.HasPrefix(low, "from:"):
		addr := strings.TrimSpace(s[len("from:"):])
		if addr == "" || strings.ContainsAny(addr, " \t\r\n") {
			return "", "", "", false
		}
		if emails, err := connector.ParseRFC5322Emails(addr); err == nil && len(emails) == 1 {
			return "from", "", emails[0], true
		}
		return "from", "", strings.ToLower(addr), true

	case strings.HasPrefix(low, "domain:"):
		dom := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s[len("domain:"):]), "@"))
		dom = strings.TrimSuffix(dom, ".")
		if dom == "" || strings.ContainsAny(dom, " \t\r\n") || !strings.Contains(dom, ".") {
			return "", "", "", false
		}
		return "domain", "", dom, true

	case strings.HasPrefix(low, "subject:"):
		rest := strings.TrimSpace(s[len("subject:"):])
		if len(rest) < 2 || rest[0] != '"' || rest[len(rest)-1] != '"' {
			return "", "", "", false
		}
		inner := strings.TrimSpace(rest[1 : len(rest)-1])
		if strings.ContainsRune(inner, '"') {
			return "", "", "", false
		}
		if len([]rune(inner)) < minStructuredSubjectRunes {
			return "", "", "", false
		}
		return "subject", "", strings.ToLower(inner), true

	case strings.HasPrefix(low, "connector:"):
		cPart, rest, hasRest := strings.Cut(s, " ")
		if !hasRest {
			return "", "", "", false
		}
		rest = strings.TrimSpace(rest)
		if !strings.HasPrefix(strings.ToLower(cPart), "connector:") || rest == "" {
			return "", "", "", false
		}
		c := strings.ToLower(strings.TrimSpace(cPart[len("connector:"):]))
		if c == "" {
			return "", "", "", false
		}
		restLow := strings.ToLower(rest)
		if strings.HasPrefix(restLow, "space:") {
			sp := strings.TrimSpace(rest[len("space:"):])
			if sp == "" || strings.ContainsAny(sp, " \t\r\n") {
				return "", "", "", false
			}
			return "connector_space", c, sp, true
		}
		if strings.HasPrefix(restLow, "room:") {
			quoted := strings.TrimSpace(rest[len("room:"):])
			if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
				return "", "", "", false
			}
			inner := strings.TrimSpace(quoted[1 : len(quoted)-1])
			if strings.ContainsRune(inner, '"') || len([]rune(inner)) < minStructuredRoomRunes {
				return "", "", "", false
			}
			return "connector_room", c, strings.ToLower(inner), true
		}
		return "", "", "", false
	}
	return "", "", "", false
}

// ParseStructuredPrecheckRules extracts ONLY strictly typed selectors from explicit.md
// (`Avoid: from:<addr>`, `Avoid: domain:<dom>`, `Avoid: subject:"<phrase>"` min 4 chars,
// `Avoid: connector:<id> space:<key>`) and learned.md (`Suppress:`, `Downrank:`,
// `Cooldown: <selector> <dur>`). Free-form prose lines are ignored at precheck.
func ParseStructuredPrecheckRules(explicitMD, learnedMD string) []StructuredPrecheckRule {
	var out []StructuredPrecheckRule

	for _, rawLine := range strings.Split(strings.ReplaceAll(explicitMD, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := strings.ToLower(line)
		if !strings.HasPrefix(low, "avoid:") {
			continue
		}
		body := strings.TrimSpace(line[len("avoid:"):])
		kind, connID, val, ok := parseTypedPrecheckSelector(body)
		if !ok {
			continue
		}
		out = append(out, StructuredPrecheckRule{
			Source:    "explicit",
			Directive: "avoid",
			Action:    RuleActionDrop,
			Kind:      kind,
			Value:     val,
			Connector: connID,
			RawLine:   line,
		})
	}

	for _, rawLine := range strings.Split(strings.ReplaceAll(learnedMD, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var (
			directive string
			action    StructuredRuleAction
			body      string
			cdDur     time.Duration
		)
		switch {
		case strings.HasPrefix(line, "Suppress:"):
			directive = "suppress"
			action = RuleActionDrop
			body = strings.TrimSpace(strings.TrimPrefix(line, "Suppress:"))
		case strings.HasPrefix(line, "Downrank:"):
			directive = "downrank"
			action = RuleActionRollup
			body = strings.TrimSpace(strings.TrimPrefix(line, "Downrank:"))
		case strings.HasPrefix(line, "Cooldown:"):
			directive = "cooldown"
			action = RuleActionRollup
			rest := strings.TrimSpace(strings.TrimPrefix(line, "Cooldown:"))
			idx := strings.LastIndexAny(rest, " \t")
			if idx <= 0 {
				continue
			}
			dur, okDur := parseCompactRuleDuration(rest[idx+1:])
			if !okDur {
				continue
			}
			cdDur = dur
			body = strings.TrimSpace(rest[:idx])
		default:
			continue
		}
		kind, connID, val, ok := parseTypedPrecheckSelector(body)
		if !ok {
			continue
		}
		out = append(out, StructuredPrecheckRule{
			Source:    "learned",
			Directive: directive,
			Action:    action,
			Kind:      kind,
			Value:     val,
			Connector: connID,
			Cooldown:  cdDur,
			RawLine:   line,
		})
	}
	return out
}

// LoadStructuredPrecheckRules loads and parses typed precheck rules from explicit.md and learned.md.
func LoadStructuredPrecheckRules(vaultDir string) []StructuredPrecheckRule {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	return ParseStructuredPrecheckRules(proactive.LoadExplicitRules(vaultDir), proactive.LoadLearnedRules(vaultDir))
}

func extractNormalizedSenderAddresses(rawSender string) (addrs []string, domains []string) {
	trimmed := strings.TrimSpace(rawSender)
	if trimmed == "" {
		return nil, nil
	}
	addrSeen := make(map[string]bool)
	domSeen := make(map[string]bool)
	addAddr := func(a string) {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || addrSeen[a] {
			return
		}
		addrSeen[a] = true
		addrs = append(addrs, a)
		if _, dom, ok := strings.Cut(a, "@"); ok {
			dom = strings.TrimSuffix(strings.TrimSpace(dom), ".")
			if dom != "" && !domSeen[dom] {
				domSeen[dom] = true
				domains = append(domains, dom)
			}
		}
	}
	if parsed, err := connector.ParseRFC5322Emails(trimmed); err == nil && len(parsed) > 0 {
		for _, e := range parsed {
			addAddr(e)
		}
	} else {
		addAddr(trimmed)
	}
	return addrs, domains
}

// MatchStructuredPrecheckRule tests item against parsed structured precheck rules.
// Never suppresses item.HasSecurityOverride unless rule.Kind == "from" exact-matched.
func MatchStructuredPrecheckRule(connID string, item connector.NormalizedItem, rules []StructuredPrecheckRule) (StructuredPrecheckRule, bool) {
	if len(rules) == 0 {
		return StructuredPrecheckRule{}, false
	}
	addrs, domains := extractNormalizedSenderAddresses(item.Sender)
	subjLower := strings.ToLower(strings.TrimSpace(item.SubjectOrRoom))
	tk := strings.TrimSpace(item.ThreadKey)
	if tk == "" {
		tk = strings.TrimSpace(item.ItemID)
	}
	tkLower := strings.ToLower(tk)
	connLower := strings.ToLower(strings.TrimSpace(connID))

	for _, rule := range rules {
		if item.HasSecurityOverride && rule.Kind != "from" {
			continue
		}
		switch rule.Kind {
		case "from":
			for _, a := range addrs {
				if a == rule.Value {
					return rule, true
				}
			}
		case "domain":
			for _, d := range domains {
				if d == rule.Value || strings.HasSuffix(d, "."+rule.Value) {
					return rule, true
				}
			}
		case "subject":
			if subjLower != "" && strings.Contains(subjLower, rule.Value) {
				return rule, true
			}
		case "connector_space":
			if connLower != rule.Connector {
				continue
			}
			spaceLower := strings.ToLower(rule.Value)
			if tkLower == spaceLower || strings.HasPrefix(tkLower, spaceLower+"/") || subjLower == spaceLower {
				return rule, true
			}
		case "connector_room":
			if connLower != rule.Connector {
				continue
			}
			if subjLower != "" && strings.Contains(subjLower, rule.Value) {
				return rule, true
			}
		}
	}
	return StructuredPrecheckRule{}, false
}

// --- Tier-0 Corroborated Auto-Settlement & Card-Bound Ring-0 Verification ---

type outboundWatermarkFile struct {
	SchemaVersion int               `json:"schema_version"`
	UpdatedAt     string            `json:"updated_at"`
	Watermarks    map[string]string `json:"watermarks"` // FormatThreadRef(conn, acct, tk) -> RFC3339
}

func outboundWatermarksPath(vaultDir string) string {
	return filepath.Join(WatchStageRoot(vaultDir), "outbound_watermarks.json")
}

func loadOutboundWatermarks(vaultDir string, now time.Time) map[string]string {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	p := outboundWatermarksPath(vaultDir)
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil
	}
	f, err := store.OpenReadNoFollow(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !store.VerifyOwnedPrivateFile(stat) || stat.Size() > 256*1024 {
		return nil
	}
	var doc outboundWatermarkFile
	if json.NewDecoder(f).Decode(&doc) != nil || len(doc.Watermarks) == 0 {
		return nil
	}
	cutoff := now.Add(-outboundWatermarksTTL)
	out := make(map[string]string, len(doc.Watermarks))
	for k, v := range doc.Watermarks {
		if ts, pErr := parseStageTime(v); pErr == nil && !ts.Before(cutoff) {
			out[k] = v
		}
	}
	return out
}

func saveOutboundWatermarks(vaultDir string, updates map[string]string, now time.Time) {
	if strings.TrimSpace(vaultDir) == "" || len(updates) == 0 {
		return
	}
	if err := checkVaultSchemaForStage(vaultDir); err != nil {
		return
	}
	if err := EnsureWatchStageDirs(vaultDir); err != nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	merged := loadOutboundWatermarks(vaultDir, now)
	if merged == nil {
		merged = make(map[string]string, len(updates))
	}
	for k, v := range updates {
		if prev, ok := merged[k]; ok {
			pT, e1 := parseStageTime(prev)
			nT, e2 := parseStageTime(v)
			if e1 == nil && e2 == nil && !nT.After(pT) {
				continue
			}
		}
		merged[k] = v
	}
	// Bound total entries to maxOutboundWatermarks by evicting oldest timestamps.
	if len(merged) > maxOutboundWatermarks {
		type kv struct {
			k string
			t time.Time
		}
		all := make([]kv, 0, len(merged))
		for k, v := range merged {
			ts, _ := parseStageTime(v)
			all = append(all, kv{k: k, t: ts})
		}
		for len(all) > maxOutboundWatermarks {
			minIdx := 0
			for i := 1; i < len(all); i++ {
				if all[i].t.Before(all[minIdx].t) {
					minIdx = i
				}
			}
			delete(merged, all[minIdx].k)
			all[minIdx] = all[len(all)-1]
			all = all[:len(all)-1]
		}
	}
	doc := outboundWatermarkFile{
		SchemaVersion: 1,
		UpdatedAt:     now.UTC().Format(time.RFC3339),
		Watermarks:    merged,
	}
	_ = store.WriteJSONAtomic(outboundWatermarksPath(vaultDir), doc, 0o600)
}

func isClosedOutboxCardStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case outbox.StatusDismissed, outbox.StatusActedHandled, outbox.StatusPromoted:
		return true
	default:
		return false
	}
}

func isTerminalItemMeta(meta map[string]string) (string, bool) {
	if len(meta) == 0 {
		return "", false
	}
	for _, key := range []string{"state", "pr_state", "issue_state", "status", "review_decision", "merge_state"} {
		val := strings.ToUpper(strings.TrimSpace(meta[key]))
		switch val {
		case "MERGED", "CLOSED", "APPROVED":
			return fmt.Sprintf("terminal_metadata:%s=%s", key, val), true
		}
	}
	return "", false
}

func senderMatchesOwnerEmail(sender, ownerEmail string) bool {
	ownerEmail = strings.ToLower(strings.TrimSpace(ownerEmail))
	if ownerEmail == "" || strings.TrimSpace(sender) == "" {
		return false
	}
	addrs, _ := extractNormalizedSenderAddresses(sender)
	for _, a := range addrs {
		if a == ownerEmail {
			return true
		}
	}
	return false
}

func cardBaselineTime(card outbox.OutboxItem) time.Time {
	var base time.Time
	for _, raw := range []string{card.SourceEventAt, card.CreatedAt} {
		if ts, err := parseStageTime(raw); err == nil && ts.After(base) {
			base = ts
		}
	}
	return base
}

func lookupAccountInstanceCI(rc connector.ResolvedConnector, acct string) (string, connector.AccountInstance, bool) {
	if acc, ok := rc.Instance.Accounts[acct]; ok {
		return acct, acc, true
	}
	for k, acc := range rc.Instance.Accounts {
		if strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(acct)) {
			return k, acc, true
		}
	}
	return acct, connector.AccountInstance{}, false
}

type corroborationGoalWait struct {
	goalID    string
	conn      string
	acct      string
	normTK    string
	repliedAt time.Time
	hasTS     bool
}

type corroborationWSChange struct {
	id         string
	idLow      string
	urlLow     string
	stateLow   string
	needsOwner bool
	updatedAt  time.Time
	hasTS      bool
}

// corroborationSnapshot preloads shared vault ledgers once for batch AutoSettleCorroboratedCards
// (avoiding O(cards * ledger_size) repeated disk/JSON unmarshaling across hundreds of open cards).
type corroborationSnapshot struct {
	connectors        map[string]connector.ResolvedConnector
	persistedOutbound map[string]string
	roomWMs           RoomWatermarkStore
	interventions     map[string][]approvals.InterventionRecord // "<conn>:<normTK>" -> approved records (newest-first)
	repliedGoals      map[string][]corroborationGoalWait        // "<conn>:<normTK>" -> replied waiting-on records
	wsChanges         []corroborationWSChange
}

func loadCorroborationSnapshot(vaultDir string, now time.Time) *corroborationSnapshot {
	snap := &corroborationSnapshot{
		connectors:        make(map[string]connector.ResolvedConnector),
		persistedOutbound: loadOutboundWatermarks(vaultDir, now),
		roomWMs:           loadRoomWatermarksReadOnly(vaultDir),
		interventions:     make(map[string][]approvals.InterventionRecord),
		repliedGoals:      make(map[string][]corroborationGoalWait),
	}
	if conns, err := connector.ListConnectors(vaultDir); err == nil {
		for _, rc := range conns {
			snap.connectors[strings.ToLower(strings.TrimSpace(rc.ID))] = rc
		}
	}
	if recs, err := approvals.LoadInterventions(vaultDir); err == nil && len(recs) > 0 {
		for i := len(recs) - 1; i >= 0; i-- {
			rec := recs[i]
			if rec.Decision != "approved" || strings.TrimSpace(rec.Error) != "" {
				continue
			}
			c := strings.ToLower(strings.TrimSpace(rec.Proposal.TargetConnector))
			if c == "" {
				continue
			}
			ntk := taint.NormThreadKey(c, rec.Proposal.TargetThreadKey)
			if ntk == "" {
				continue
			}
			key := c + ":" + ntk
			snap.interventions[key] = append(snap.interventions[key], rec)
		}
	}
	goalsPath := filepath.Join(vaultDir, "memory", "goals.json")
	goalsLock := filepath.Join(vaultDir, "memory", ".goals.lock")
	if _, err := os.Stat(goalsPath); err == nil {
		_ = store.With(context.Background(), store.RankGoals, goalsLock, func(_ context.Context) error {
			raw, rErr := os.ReadFile(goalsPath)
			if rErr != nil || len(raw) == 0 {
				return nil
			}
			var goals []struct {
				ID        string `json:"id"`
				Slug      string `json:"slug"`
				WaitingOn []struct {
					Status        string `json:"status"`
					Connector     string `json:"connector"`
					Channel       string `json:"channel"`
					Account       string `json:"account"`
					ThreadKey     string `json:"threadKey"`
					ThreadOrSpace string `json:"threadOrSpace"`
					RepliedAt     string `json:"repliedAt"`
				} `json:"waitingOn"`
			}
			if json.Unmarshal(raw, &goals) != nil {
				return nil
			}
			for _, g := range goals {
				gid := strings.TrimSpace(g.ID)
				if gid == "" {
					gid = strings.TrimSpace(g.Slug)
				}
				for _, w := range g.WaitingOn {
					if !strings.EqualFold(strings.TrimSpace(w.Status), "replied") {
						continue
					}
					wConn := strings.ToLower(strings.TrimSpace(w.Connector))
					if wConn == "" {
						wConn = strings.ToLower(strings.TrimSpace(w.Channel))
					}
					if wConn == "" {
						continue
					}
					wTK := strings.TrimSpace(w.ThreadKey)
					if wTK == "" {
						wTK = strings.TrimSpace(w.ThreadOrSpace)
					}
					ntk := taint.NormThreadKey(wConn, wTK)
					if ntk == "" {
						continue
					}
					rTS, pErr := parseStageTime(w.RepliedAt)
					key := wConn + ":" + ntk
					snap.repliedGoals[key] = append(snap.repliedGoals[key], corroborationGoalWait{
						goalID:    gid,
						conn:      wConn,
						acct:      strings.TrimSpace(w.Account),
						normTK:    ntk,
						repliedAt: rTS,
						hasTS:     pErr == nil,
					})
				}
			}
			return nil
		})
	}
	wsPath := filepath.Join(vaultDir, "memory", "workspaces.json")
	wsLock := filepath.Join(vaultDir, "memory", ".workspaces.lock")
	if _, err := os.Stat(wsPath); err == nil {
		_ = store.With(context.Background(), store.RankWorkspaces, wsLock, func(_ context.Context) error {
			raw, rErr := os.ReadFile(wsPath)
			if rErr != nil || len(raw) == 0 {
				return nil
			}
			var ledger struct {
				Entries map[string]struct {
					Status struct {
						Changes []struct {
							ID         string `json:"id"`
							State      string `json:"state"`
							NeedsOwner bool   `json:"needs_owner"`
							URL        string `json:"url"`
							UpdatedAt  string `json:"updated_at"`
						} `json:"changes"`
					} `json:"status"`
				} `json:"entries"`
			}
			if json.Unmarshal(raw, &ledger) != nil {
				return nil
			}
			for _, entry := range ledger.Entries {
				for _, ch := range entry.Status.Changes {
					if ch.NeedsOwner {
						continue
					}
					uTS, pErr := parseStageTime(ch.UpdatedAt)
					snap.wsChanges = append(snap.wsChanges, corroborationWSChange{
						id:         ch.ID,
						idLow:      strings.ToLower(strings.TrimSpace(ch.ID)),
						urlLow:     strings.ToLower(strings.TrimSpace(ch.URL)),
						stateLow:   strings.ToLower(strings.TrimSpace(ch.State)),
						needsOwner: ch.NeedsOwner,
						updatedAt:  uTS,
						hasTS:      pErr == nil && strings.TrimSpace(ch.UpdatedAt) != "",
					})
				}
			}
			return nil
		})
	}
	return snap
}

func checkStagedOwnerRepliedLast(vaultDir, conn, acct, normTK string, baseTime time.Time, now time.Time, snap *corroborationSnapshot) (bool, string) {
	var rc connector.ResolvedConnector
	var okRC bool
	if snap != nil {
		rc, okRC = snap.connectors[conn]
	} else if resolved, err := connector.Resolve(vaultDir, conn); err == nil {
		rc = resolved
		okRC = true
	}
	if !okRC {
		return false, ""
	}
	realAcct, accCfg, _ := lookupAccountInstanceCI(rc, acct)
	ownerEmail := strings.ToLower(strings.TrimSpace(accCfg.Email))
	if ownerEmail == "" {
		return false, ""
	}
	_, qt, ok := LoadStagedThread(vaultDir, conn, acct, normTK, now)
	if !ok && realAcct != acct {
		_, qt, ok = LoadStagedThread(vaultDir, conn, realAcct, normTK, now)
	}
	if !ok || len(qt.Messages) == 0 {
		return false, ""
	}
	latest := qt.Messages[len(qt.Messages)-1]
	latestTS, latestErr := parseStageTime(latest.Timestamp)
	hasLatestTS := latestErr == nil
	for _, m := range qt.Messages {
		if ts, pErr := parseStageTime(m.Timestamp); pErr == nil {
			if !hasLatestTS || ts.After(latestTS) {
				latest = m
				latestTS = ts
				hasLatestTS = true
			}
		}
	}
	if !senderMatchesOwnerEmail(latest.Sender, ownerEmail) {
		return false, ""
	}
	if !baseTime.IsZero() && (!hasLatestTS || latestTS.Before(baseTime)) {
		return false, ""
	}
	return true, fmt.Sprintf("owner_replied_last:%s", latest.ItemID)
}

func checkInterventionCorroboration(vaultDir, conn, acct, normTK string, proposalIDs []string, baseTime time.Time, snap *corroborationSnapshot) (bool, string) {
	var recs []approvals.InterventionRecord
	if snap != nil {
		recs = snap.interventions[conn+":"+normTK]
		if len(recs) == 0 {
			return false, ""
		}
		propSet := sliceSet(proposalIDs)
		for _, rec := range recs {
			recAcct := strings.TrimSpace(rec.Proposal.TargetAccount)
			if recAcct != "" && acct != "" && !strings.EqualFold(recAcct, acct) {
				continue
			}
			if propSet[rec.Proposal.ID] {
				return true, "intervention_approved:" + rec.Proposal.ID
			}
			if baseTime.IsZero() {
				return true, "intervention_approved:" + rec.Proposal.ID
			}
			if ts, pErr := parseStageTime(rec.Timestamp); pErr == nil && !ts.Before(baseTime) {
				return true, "intervention_approved:" + rec.Proposal.ID
			}
		}
		return false, ""
	}
	var err error
	recs, err = approvals.LoadInterventions(vaultDir)
	if err != nil || len(recs) == 0 {
		return false, ""
	}
	propSet := sliceSet(proposalIDs)
	for i := len(recs) - 1; i >= 0; i-- {
		rec := recs[i]
		if rec.Decision != "approved" || strings.TrimSpace(rec.Error) != "" {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(rec.Proposal.TargetConnector), conn) {
			continue
		}
		recAcct := strings.TrimSpace(rec.Proposal.TargetAccount)
		if recAcct != "" && acct != "" && !strings.EqualFold(recAcct, acct) {
			continue
		}
		if taint.NormThreadKey(conn, rec.Proposal.TargetThreadKey) != normTK {
			continue
		}
		if propSet[rec.Proposal.ID] {
			return true, "intervention_approved:" + rec.Proposal.ID
		}
		if baseTime.IsZero() {
			return true, "intervention_approved:" + rec.Proposal.ID
		}
		if ts, pErr := parseStageTime(rec.Timestamp); pErr == nil && !ts.Before(baseTime) {
			return true, "intervention_approved:" + rec.Proposal.ID
		}
	}
	return false, ""
}

func checkGoalsRepliedCorroboration(vaultDir, conn, acct, normTK string, baseTime time.Time, snap *corroborationSnapshot) (bool, string) {
	if snap != nil {
		waits := snap.repliedGoals[conn+":"+normTK]
		for _, w := range waits {
			if w.acct != "" && acct != "" && !strings.EqualFold(w.acct, acct) {
				continue
			}
			if !baseTime.IsZero() && (!w.hasTS || w.repliedAt.Before(baseTime)) {
				continue
			}
			return true, "goal_waiting_replied:" + w.goalID
		}
		return false, ""
	}
	goalsPath := filepath.Join(vaultDir, "memory", "goals.json")
	goalsLock := filepath.Join(vaultDir, "memory", ".goals.lock")
	if _, err := os.Stat(goalsPath); err != nil {
		return false, ""
	}
	var matched bool
	var evidence string
	_ = store.With(context.Background(), store.RankGoals, goalsLock, func(_ context.Context) error {
		raw, err := os.ReadFile(goalsPath)
		if err != nil || len(raw) == 0 {
			return nil
		}
		var goals []struct {
			ID        string `json:"id"`
			Slug      string `json:"slug"`
			WaitingOn []struct {
				Status        string `json:"status"`
				Connector     string `json:"connector"`
				Channel       string `json:"channel"`
				Account       string `json:"account"`
				ThreadKey     string `json:"threadKey"`
				ThreadOrSpace string `json:"threadOrSpace"`
				RepliedAt     string `json:"repliedAt"`
			} `json:"waitingOn"`
		}
		if json.Unmarshal(raw, &goals) != nil {
			return nil
		}
		for _, g := range goals {
			for _, w := range g.WaitingOn {
				if !strings.EqualFold(strings.TrimSpace(w.Status), "replied") {
					continue
				}
				wConn := strings.TrimSpace(w.Connector)
				if wConn == "" {
					wConn = strings.TrimSpace(w.Channel)
				}
				if wConn != "" && !strings.EqualFold(wConn, conn) {
					continue
				}
				wAcct := strings.TrimSpace(w.Account)
				if wAcct != "" && acct != "" && !strings.EqualFold(wAcct, acct) {
					continue
				}
				wTK := strings.TrimSpace(w.ThreadKey)
				if wTK == "" {
					wTK = strings.TrimSpace(w.ThreadOrSpace)
				}
				if taint.NormThreadKey(conn, wTK) != normTK {
					continue
				}
				if !baseTime.IsZero() {
					rTS, pErr := parseStageTime(w.RepliedAt)
					if pErr != nil || rTS.Before(baseTime) {
						continue
					}
				}
				gid := strings.TrimSpace(g.ID)
				if gid == "" {
					gid = strings.TrimSpace(g.Slug)
				}
				matched = true
				evidence = "goal_waiting_replied:" + gid
				return nil
			}
		}
		return nil
	})
	return matched, evidence
}

func checkWorkspacesCorroboration(vaultDir, normTK string, anchors []string, baseTime time.Time, snap *corroborationSnapshot) (bool, string) {
	if snap != nil {
		if len(snap.wsChanges) == 0 {
			return false, ""
		}
		targetTokens := make(map[string]bool, 1+len(anchors))
		if normTK != "" {
			targetTokens[strings.ToLower(normTK)] = true
		}
		for _, a := range anchors {
			if ta := strings.ToLower(strings.TrimSpace(a)); ta != "" {
				targetTokens[ta] = true
			}
		}
		for _, ch := range snap.wsChanges {
			if !targetTokens[ch.idLow] && (ch.urlLow == "" || !targetTokens[ch.urlLow]) {
				hit := false
				if ch.urlLow != "" {
					for tok := range targetTokens {
						if len(tok) >= 4 && strings.HasSuffix(ch.urlLow, "/"+tok) {
							hit = true
							break
						}
					}
				}
				if !hit {
					continue
				}
			}
			switch ch.stateLow {
			case "landed", "abandoned", "approved":
				if !baseTime.IsZero() && ch.hasTS && ch.updatedAt.Before(baseTime) {
					continue
				}
				return true, fmt.Sprintf("workspace_change_%s:%s", ch.stateLow, ch.id)
			default:
				if !baseTime.IsZero() && ch.hasTS && !ch.updatedAt.Before(baseTime) {
					return true, fmt.Sprintf("workspace_needs_owner_cleared:%s", ch.id)
				}
			}
		}
		return false, ""
	}
	wsPath := filepath.Join(vaultDir, "memory", "workspaces.json")
	wsLock := filepath.Join(vaultDir, "memory", ".workspaces.lock")
	if _, err := os.Stat(wsPath); err != nil {
		return false, ""
	}
	targetTokens := make(map[string]bool, 1+len(anchors))
	if normTK != "" {
		targetTokens[strings.ToLower(normTK)] = true
	}
	for _, a := range anchors {
		if ta := strings.ToLower(strings.TrimSpace(a)); ta != "" {
			targetTokens[ta] = true
		}
	}
	var matched bool
	var evidence string
	_ = store.With(context.Background(), store.RankWorkspaces, wsLock, func(_ context.Context) error {
		raw, err := os.ReadFile(wsPath)
		if err != nil || len(raw) == 0 {
			return nil
		}
		var ledger struct {
			Entries map[string]struct {
				Status struct {
					Changes []struct {
						ID         string `json:"id"`
						State      string `json:"state"`
						NeedsOwner bool   `json:"needs_owner"`
						URL        string `json:"url"`
						UpdatedAt  string `json:"updated_at"`
					} `json:"changes"`
				} `json:"status"`
			} `json:"entries"`
		}
		if json.Unmarshal(raw, &ledger) != nil {
			return nil
		}
		for _, entry := range ledger.Entries {
			for _, ch := range entry.Status.Changes {
				idLow := strings.ToLower(strings.TrimSpace(ch.ID))
				urlLow := strings.ToLower(strings.TrimSpace(ch.URL))
				if !targetTokens[idLow] && (urlLow == "" || !targetTokens[urlLow]) {
					// Also match trailing path suffixes like owner/repo/pull/9 against https://github.com/owner/repo/pull/9
					hit := false
					if urlLow != "" {
						for tok := range targetTokens {
							if len(tok) >= 4 && strings.HasSuffix(urlLow, "/"+tok) {
								hit = true
								break
							}
						}
					}
					if !hit {
						continue
					}
				}
				if ch.NeedsOwner {
					continue
				}
				st := strings.ToLower(strings.TrimSpace(ch.State))
				switch st {
				case "landed", "abandoned", "approved":
					if !baseTime.IsZero() && strings.TrimSpace(ch.UpdatedAt) != "" {
						if uTS, pErr := parseStageTime(ch.UpdatedAt); pErr == nil && uTS.Before(baseTime) {
							continue
						}
					}
					matched = true
					evidence = fmt.Sprintf("workspace_change_%s:%s", st, ch.ID)
					return nil
				default:
					if !baseTime.IsZero() && strings.TrimSpace(ch.UpdatedAt) != "" {
						if uTS, pErr := parseStageTime(ch.UpdatedAt); pErr == nil && !uTS.Before(baseTime) {
							matched = true
							evidence = fmt.Sprintf("workspace_needs_owner_cleared:%s", ch.ID)
							return nil
						}
					}
				}
			}
		}
		return nil
	})
	return matched, evidence
}

func verifyCardCorroborationInternal(vaultDir string, card outbox.OutboxItem, liveOutbound map[string]string, liveItemMeta map[string]map[string]string, snap *corroborationSnapshot, now time.Time) (bool, string) {
	if !card.Tainted || strings.TrimSpace(card.Connector) == "" || strings.TrimSpace(card.ThreadKey) == "" {
		return false, ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	conn := strings.ToLower(strings.TrimSpace(card.Connector))
	acct := strings.TrimSpace(card.Account)
	if acct == "" {
		if snap != nil {
			if rc, ok := snap.connectors[conn]; ok && strings.TrimSpace(rc.Instance.DefaultAccount) != "" {
				acct = strings.TrimSpace(rc.Instance.DefaultAccount)
			} else {
				acct = "default"
			}
		} else {
			acct = ResolveDefaultAccount(vaultDir, conn, card.Account)
		}
	}
	normTK := taint.NormThreadKey(conn, card.ThreadKey)
	if normTK == "" {
		return false, ""
	}
	ref := events.FormatThreadRef(conn, acct, normTK)
	baseTime := cardBaselineTime(card)

	// 1. Live polled item terminal metadata (MERGED / CLOSED / APPROVED).
	if liveItemMeta != nil {
		if meta, ok := liveItemMeta[ref]; ok {
			if ev, term := isTerminalItemMeta(meta); term {
				return true, ev
			}
		}
	}

	// 2. owner_replied_last from staged QuarantinedThread.Messages + account email.
	if ok, ev := checkStagedOwnerRepliedLast(vaultDir, conn, acct, normTK, baseTime, now, snap); ok {
		return true, ev
	}

	// 3. list_outbound watermarks (live or persisted under private/watch_stage/outbound_watermarks.json).
	checkOutbound := func(wm map[string]string) (bool, string) {
		if wm == nil {
			return false, ""
		}
		rawTS, ok := wm[ref]
		if !ok {
			return false, ""
		}
		outTS, pErr := parseStageTime(rawTS)
		if pErr != nil {
			return false, ""
		}
		if baseTime.IsZero() || !outTS.Before(baseTime) {
			return true, "outbound_watermark:" + rawTS
		}
		return false, ""
	}
	if ok, ev := checkOutbound(liveOutbound); ok {
		return true, ev
	}
	persistedWM := map[string]string(nil)
	if snap != nil {
		persistedWM = snap.persistedOutbound
	} else {
		persistedWM = loadOutboundWatermarks(vaultDir, now)
	}
	if ok, ev := checkOutbound(persistedWM); ok {
		return true, ev
	}
	if ok, ev := checkVerifiedDMCorroboration(vaultDir, conn, acct, normTK, card, baseTime, liveOutbound, persistedWM, snap, now); ok {
		return true, ev
	}

	// 4. Staged ContextBundle terminal metadata.
	if bundle, ok := LoadContextBundle(vaultDir, conn, acct, normTK, now); ok {
		bundleFresh := true
		if !baseTime.IsZero() {
			if stTS, pErr := parseStageTime(bundle.StagedAt); pErr == nil && stTS.Before(baseTime) {
				bundleFresh = false
			}
		}
		if bundleFresh {
			if ev, term := isTerminalItemMeta(bundle.ItemMeta); term {
				return true, ev
			}
		}
	}

	// 5. interventions.jsonl approved/reconciled for exact (conn, acct, normTK).
	if ok, ev := checkInterventionCorroboration(vaultDir, conn, acct, normTK, card.ProposalIDs, baseTime, snap); ok {
		return true, ev
	}

	// 6. goals.json waitingOn marked replied for exact (conn, acct, normTK).
	if ok, ev := checkGoalsRepliedCorroboration(vaultDir, conn, acct, normTK, baseTime, snap); ok {
		return true, ev
	}

	// 7. workspaces.json change with NeedsOwner == false & terminal/resolved state.
	if ok, ev := checkWorkspacesCorroboration(vaultDir, normTK, card.ConnectorAnchors, baseTime, snap); ok {
		return true, ev
	}

	return false, ""
}

// VerifyCardSettlementCorroboration performs card-bound Ring-0 re-verification strictly against
// card's exact (Connector, Account, ThreadKey) across staged threads, outbound watermarks,
// terminal metadata, interventions.jsonl, goals.json, and workspaces.json (RFC-0041 §3.5).
// Must be called strictly outside store.RankWatcher and store.RankOutbox.
func VerifyCardSettlementCorroboration(vaultDir string, card outbox.OutboxItem, now time.Time) (bool, string) {
	return verifyCardCorroborationInternal(vaultDir, card, nil, nil, nil, now)
}

func hasTier0CorroborationForThread(vaultDir, conn, acct, threadKey, eventCreatedAt string, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	baseTS := strings.TrimSpace(eventCreatedAt)
	if baseTS == "" {
		baseTS = now.UTC().Format(time.RFC3339)
	} else if _, err := parseStageTime(baseTS); err != nil {
		baseTS = now.UTC().Format(time.RFC3339)
	}
	synthetic := outbox.OutboxItem{
		Tainted:       true,
		Connector:     conn,
		Account:       acct,
		ThreadKey:     threadKey,
		CreatedAt:     baseTS,
		SourceEventAt: baseTS,
	}
	ok, _ := verifyCardCorroborationInternal(vaultDir, synthetic, nil, nil, nil, now)
	return ok
}

// AutoSettleCorroboratedCards performs 0-token Tier-0 auto-settlement of open tainted cards
// and Tier-0 external reconciliation of obsolete pending `connector_offer` drafts when the owner
// replies externally (`owner_replied_after`), using staged threads, optional list_outbound
// watermarks, terminal metadata, interventions.jsonl, goals.json, and workspaces.json.
// Must be called strictly OUTSIDE store.RankWatcher and store.RankEvents.
func AutoSettleCorroboratedCards(ctx context.Context, vaultDir string, liveItemMeta map[string]map[string]string, allowDesktop bool, now time.Time) int {
	if strings.TrimSpace(vaultDir) == "" {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	items, _ := outbox.LoadAll(vaultDir)
	pendingProps, _, _ := approvals.ListReadOnly(vaultDir, now)

	var openTainted []outbox.OutboxItem
	needOutboundPairs := make(map[string][2]string)
	for _, it := range items {
		if !it.Tainted || isClosedOutboxCardStatus(it.Status) {
			continue
		}
		if strings.TrimSpace(it.Connector) == "" || strings.TrimSpace(it.ThreadKey) == "" {
			continue
		}
		openTainted = append(openTainted, it)
		c := strings.ToLower(strings.TrimSpace(it.Connector))
		a := ResolveDefaultAccount(vaultDir, c, it.Account)
		needOutboundPairs[c+":"+a] = [2]string{c, a}
	}

	var pendingOffers []approvals.Proposal
	for _, p := range pendingProps {
		if !strings.EqualFold(strings.TrimSpace(p.ActionType), "connector_offer") {
			continue
		}
		offerAct := ""
		if p.Metadata != nil {
			offerAct = strings.ToLower(strings.TrimSpace(p.Metadata["action"]))
		}
		switch offerAct {
		case "reply", "send_reply", "comment":
		default:
			continue
		}
		c := strings.ToLower(strings.TrimSpace(p.TargetConnector))
		tk := strings.TrimSpace(p.TargetThreadKey)
		if c == "" || tk == "" {
			continue
		}
		pendingOffers = append(pendingOffers, p)
		a := ResolveDefaultAccount(vaultDir, c, p.TargetAccount)
		needOutboundPairs[c+":"+a] = [2]string{c, a}
	}
	if len(openTainted) == 0 && len(pendingOffers) == 0 {
		return 0
	}

	// Best-effort fetch list_outbound watermarks for connectors supporting OutboundSignals.
	liveOutbound := make(map[string]string)
	liveOutboundFacts := make(map[string]dmOutboundFact)
	roomWMs := loadRoomWatermarksReadOnly(vaultDir)
	connMap := make(map[string]connector.ResolvedConnector)
	if conns, cErr := connector.ListConnectors(vaultDir); cErr == nil {
		for _, rc := range conns {
			connMap[strings.ToLower(rc.ID)] = rc
		}
		for _, pair := range needOutboundPairs {
			rc, ok := connMap[pair[0]]
			if !ok || !rc.Instance.IsEnabled() || rc.Manifest.Capabilities.OutboundSignals == nil || !rc.Manifest.Capabilities.OutboundSignals.Enabled {
				continue
			}
			if !allowDesktop && rc.EffectiveRequiresDesktopSession(vaultDir, pair[1]) {
				continue
			}
			outCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			resp, lErr := connector.ListOutbound(outCtx, vaultDir, rc.FQID, pair[1], 25, allowDesktop)
			cancel()
			if lErr != nil {
				continue
			}
			for _, oit := range resp.Items {
				tk := strings.TrimSpace(oit.ThreadKey)
				if tk == "" {
					tk = strings.TrimSpace(oit.ItemID)
				}
				if tk == "" {
					continue
				}
				ref := events.FormatThreadRef(rc.ID, pair[1], tk)
				rawTS := strings.TrimSpace(oit.Timestamp)
				if rawTS != "" {
					if nT, e2 := parseStageTime(rawTS); e2 == nil {
						prevFact, hasPrev := liveOutboundFacts[ref]
						shouldUpdateFact := !hasPrev
						if hasPrev {
							if pT, e1 := parseStageTime(prevFact.ServerTimestamp); e1 != nil || nT.After(pT) {
								shouldUpdateFact = true
							}
						}
						if shouldUpdateFact {
							liveOutboundFacts[ref] = dmOutboundFact{
								ItemID:          strings.TrimSpace(oit.ItemID),
								ServerTimestamp: rawTS,
							}
						}
					}
				}
				ts := rawTS
				if ts == "" {
					ts = now.UTC().Format(time.RFC3339)
				}
				if prev, exists := liveOutbound[ref]; exists {
					pT, e1 := parseStageTime(prev)
					nT, e2 := parseStageTime(ts)
					if e1 == nil && e2 == nil && !nT.After(pT) {
						continue
					}
				}
				liveOutbound[ref] = ts
			}
		}
	}
	if len(liveOutbound) > 0 {
		saveOutboundWatermarks(vaultDir, liveOutbound, now)
	}

	// RFC-0045 §6: Reconcile obsolete pending connector_offer drafts strictly BEFORE outbox.SettleCard
	// when Tier-0 corroborates an authenticated owner outbound reply strictly newer than the draft.
	const externalReplySkewGuard = 30 * time.Second
	reconciledOffers := 0
	for _, p := range pendingOffers {
		propCreatedAt, errCreated := parseStageTime(p.CreatedAt)
		if errCreated != nil {
			continue
		}
		conn := strings.ToLower(strings.TrimSpace(p.TargetConnector))
		acct := ResolveDefaultAccount(vaultDir, conn, p.TargetAccount)
		normTK := taint.NormThreadKey(conn, p.TargetThreadKey)
		ref := events.FormatThreadRef(conn, acct, normTK)
		expectedHead := ""
		if p.Metadata != nil {
			expectedHead = strings.TrimSpace(p.Metadata["expectedHeadItemId"])
		}
		matchedReason := ""
		if fact, okFact := liveOutboundFacts[ref]; okFact && fact.ServerTimestamp != "" && fact.ItemID != "" && fact.ItemID != expectedHead {
			if outTS, tErr := parseStageTime(fact.ServerTimestamp); tErr == nil && outTS.After(propCreatedAt.Add(externalReplySkewGuard)) {
				matchedReason = fmt.Sprintf("owner_replied_externally (%s at %s)", fact.ItemID, fact.ServerTimestamp)
			}
		}
		if matchedReason == "" {
			rc, okRC := connMap[conn]
			if !okRC {
				if resolved, rErr := connector.Resolve(vaultDir, conn); rErr == nil {
					rc = resolved
					okRC = true
				}
			}
			if okRC {
				realAcct, accCfg, _ := lookupAccountInstanceCI(rc, acct)
				ownerEmail := strings.ToLower(strings.TrimSpace(accCfg.Email))
				if ownerEmail != "" {
					_, sqt, okStaged := LoadStagedThread(vaultDir, conn, acct, normTK, now)
					if !okStaged && realAcct != acct {
						_, sqt, okStaged = LoadStagedThread(vaultDir, conn, realAcct, normTK, now)
					}
					if okStaged && len(sqt.Messages) > 0 {
						latest := sqt.Messages[len(sqt.Messages)-1]
						latestTS, latestErr := parseStageTime(latest.Timestamp)
						hasLatestTS := latestErr == nil
						for _, m := range sqt.Messages {
							if ts, pErr := parseStageTime(m.Timestamp); pErr == nil {
								if !hasLatestTS || ts.After(latestTS) {
									latest = m
									latestTS = ts
									hasLatestTS = true
								}
							}
						}
						latestID := strings.TrimSpace(latest.ItemID)
						if senderMatchesOwnerEmail(latest.Sender, ownerEmail) && expectedHead != "" && latestID != "" && latestID != expectedHead && hasLatestTS && latestTS.After(propCreatedAt.Add(externalReplySkewGuard)) {
							matchedReason = fmt.Sprintf("owner_replied_externally (staged head %s at %s)", latestID, latest.Timestamp)
						}
					}
					if matchedReason == "" {
						matchedReason = matchVerifiedDMOfferReconciliation(vaultDir, conn, acct, normTK, expectedHead, ownerEmail, propCreatedAt, externalReplySkewGuard, liveOutboundFacts, roomWMs, now)
						if matchedReason == "" && realAcct != acct {
							matchedReason = matchVerifiedDMOfferReconciliation(vaultDir, conn, realAcct, normTK, expectedHead, ownerEmail, propCreatedAt, externalReplySkewGuard, liveOutboundFacts, roomWMs, now)
						}
					}
				}
			}
		}
		if matchedReason == "" {
			matchedReason = matchVerifiedDMOfferReconciliation(vaultDir, conn, acct, normTK, expectedHead, "", propCreatedAt, externalReplySkewGuard, liveOutboundFacts, roomWMs, now)
		}
		if matchedReason == "" {
			continue
		}
		if _, rErr := approvals.ReconcileExternalProposal(vaultDir, p.ID, matchedReason, now); rErr == nil {
			reconciledOffers++
		}
	}
	if reconciledOffers > 0 {
		_, _ = outbox.ReconcileSettledProposals(vaultDir, now)
		metrics.Count(vaultDir, "proactive.funnel.auto_draft_superseded_by_owner", float64(reconciledOffers))
	}

	snap := loadCorroborationSnapshot(vaultDir, now)
	settled := 0
	for _, card := range openTainted {
		if ok, evidence := verifyCardCorroborationInternal(vaultDir, card, liveOutbound, liveItemMeta, snap, now); ok {
			if _, closed, sErr := outbox.SettleCard(vaultDir, card.ID, "tier0_auto_settled", evidence, true, now); sErr == nil && closed {
				settled++
			}
		}
	}
	return settled
}

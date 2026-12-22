package radar

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/redact"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/workspace"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

const (
	TopOfMindSchemaVersion = 1
	DefaultJournalDebounce = 90 * time.Second
	DefaultRefreshInterval = 15 * time.Minute
	DefaultIdleAfter       = 4 * time.Hour
	DefaultHalfLife        = 24 * time.Hour
	DefaultOutboundTTL     = 30 * time.Minute
	DefaultCalendarTTL     = 30 * time.Minute
	DefaultZone2MaxBytes   = 550
	maxFocusTopics         = 12
	maxZone2Topics         = 5
	maxTopicTokens         = 8
	maxTopicLabelRunes     = 80
	maxPromptScanRunes     = 240
	journalLookback        = 72 * time.Hour
	workspaceLookback      = 48 * time.Hour
	zone2RecencyWindow     = 24 * time.Hour
)

// FocusTopic captures a single trusted, recency-decayed owner focus signal (RFC-0038 §4.2).
type FocusTopic struct {
	Key            string   `json:"key"`
	Label          string   `json:"label"`          // <= 80 runes scrubbed
	Source         string   `json:"source"`         // "turn" | "workspace" | "goal" | "outbound_connector"
	Weight         float64  `json:"weight"`         // recency-decayed 0..100
	Tokens         []string `json:"tokens"`         // max 8 scrubbed keywords/IDs
	LastActiveAt   string   `json:"last_active_at"` // RFC3339
	ConversationID string   `json:"conversation_id,omitempty"`
	WorkspaceName  string   `json:"workspace_name,omitempty"`
	GoalSlug       string   `json:"goal_slug,omitempty"`
}

// TopOfMind persists `<vault>/memory/radar/top_of_mind.json` under `store.RankRadar = 33`.
type TopOfMind struct {
	SchemaVersion    int          `json:"schema_version"`
	UpdatedAt        string       `json:"updated_at,omitempty"`
	OutboundCachedAt string       `json:"outbound_cached_at,omitempty"`
	OutboundTopics   []FocusTopic `json:"outbound_topics,omitempty"`
	Topics           []FocusTopic `json:"topics"`
}

// Config holds optional settings parsed from the `radar:` block of `<vault>/config.yaml`.
type Config struct {
	Enabled     bool
	IdleAfter   time.Duration
	HalfLife    time.Duration
	OutboundTTL time.Duration
	CalendarTTL time.Duration
}

// RefreshOptions configures `RefreshTopOfMind`.
type RefreshOptions struct {
	Now               time.Time
	AllowDesktopScope bool
	SkipOutbound      bool
	ForceOutbound     bool
	DryRun            bool
}

// RefreshReport summarizes one `RefreshTopOfMind` run.
type RefreshReport struct {
	TopicCount          int    `json:"topic_count"`
	JournalTurnsUsed    int    `json:"journal_turns_used"`
	JournalTurnsSkipped int    `json:"journal_turns_skipped"`
	OutboundRefreshed   bool   `json:"outbound_refreshed,omitempty"`
	LastHumanActivityAt string `json:"last_human_activity_at,omitempty"`
	DryRun              bool   `json:"dry_run,omitempty"`
}

var (
	reCodeFence     = regexp.MustCompile("(?s)```.*?```")
	reEntityRef     = regexp.MustCompile(`\b(?:PR\s*#[0-9]+|#[0-9]{2,7}|[A-Z]{2,10}-[0-9]+)\b`)
	reWordToken     = regexp.MustCompile(`[A-Za-z][A-Za-z0-9._-]{2,31}`)
	reFilenameToken = regexp.MustCompile(`(?i)\.(?:go|py|js|ts|tsx|jsx|rs|java|c|cc|cpp|h|hpp|rb|sh|sql|yaml|yml|json|toml|tmp|bak|log|lock|md|txt|html|css|xml|csv|env)$`)
	reHexHash       = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	reInlineHex     = regexp.MustCompile(`\b[0-9a-fA-F]{8,}\b`)
	radarStopSet    = map[string]bool{
		"the": true, "and": true, "for": true, "that": true, "this": true, "with": true, "from": true,
		"have": true, "has": true, "had": true, "are": true, "was": true, "were": true, "will": true,
		"would": true, "could": true, "should": true, "can": true, "may": true, "might": true, "must": true,
		"not": true, "but": true, "you": true, "your": true, "our": true, "their": true, "they": true,
		"them": true, "into": true, "onto": true, "over": true, "under": true, "about": true, "after": true,
		"before": true, "when": true, "where": true, "what": true, "which": true, "who": true, "why": true,
		"how": true, "please": true, "thanks": true, "thank": true, "just": true, "also": true, "only": true,
		"then": true, "than": true, "more": true, "some": true, "any": true, "all": true, "each": true,
		"both": true, "been": true, "being": true, "does": true, "did": true, "done": true, "doing": true,
		"let": true, "lets": true, "make": true, "need": true, "want": true, "check": true, "look": true,
		"update": true, "fix": true, "add": true, "use": true, "run": true, "get": true, "set": true,
		"yes": true, "sure": true, "okay": true, "ahead": true, "now": true, "here": true, "there": true,
		"still": true, "next": true, "keep": true, "file": true, "files": true, "code": true, "work": true,
		"http": true, "https": true, "www": true, "com": true, "true": true, "false": true, "null": true,
		"redacted": true,
	}
)

// TopOfMindPath returns `<vault>/memory/radar/top_of_mind.json`.
func TopOfMindPath(vaultDir string) string {
	return filepath.Join(radarDir(vaultDir), "top_of_mind.json")
}

// LoadConfig reads the optional `radar:` section from `<vault>/config.yaml`.
func LoadConfig(vaultDir string) Config {
	cfg := Config{
		Enabled:     true,
		IdleAfter:   DefaultIdleAfter,
		HalfLife:    DefaultHalfLife,
		OutboundTTL: DefaultOutboundTTL,
		CalendarTTL: DefaultCalendarTTL,
	}
	if strings.TrimSpace(vaultDir) == "" {
		return cfg
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return cfg
	}
	inRadar := false
	for _, line := range yamlmini.Lines(string(raw)) {
		clean := yamlmini.StripComment(line)
		if clean == "" {
			continue
		}
		if yamlmini.LeadingIndent(line) == 0 && !strings.HasPrefix(clean, "-") {
			inRadar = strings.HasPrefix(clean, "radar:")
			continue
		}
		if !inRadar {
			continue
		}
		k, rv, ok := yamlmini.SplitKV(clean)
		if !ok {
			continue
		}
		v := yamlmini.UnquoteScalar(rv)
		switch k {
		case "enabled":
			cfg.Enabled = !strings.EqualFold(v, "false")
		case "idle_after":
			if d, pErr := time.ParseDuration(v); pErr == nil && d > 0 {
				cfg.IdleAfter = d
			}
		case "half_life":
			if d, pErr := time.ParseDuration(v); pErr == nil && d > 0 {
				cfg.HalfLife = d
			}
		case "outbound_ttl":
			if d, pErr := time.ParseDuration(v); pErr == nil && d > 0 {
				cfg.OutboundTTL = d
			}
		case "calendar_ttl":
			if d, pErr := time.ParseDuration(v); pErr == nil && d > 0 {
				cfg.CalendarTTL = d
			}
		}
	}
	return cfg
}

// LoadTopOfMind reads `<vault>/memory/radar/top_of_mind.json` with a zero-lock os.Stat fast-path.
func LoadTopOfMind(vaultDir string) TopOfMind {
	if strings.TrimSpace(vaultDir) == "" {
		return TopOfMind{SchemaVersion: TopOfMindSchemaVersion}
	}
	p := TopOfMindPath(vaultDir)
	if _, err := os.Stat(p); err != nil {
		return TopOfMind{SchemaVersion: TopOfMindSchemaVersion}
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return TopOfMind{SchemaVersion: TopOfMindSchemaVersion}
	}
	var tom TopOfMind
	if json.Unmarshal(raw, &tom) != nil {
		return TopOfMind{SchemaVersion: TopOfMindSchemaVersion}
	}
	if tom.SchemaVersion == 0 {
		tom.SchemaVersion = TopOfMindSchemaVersion
	}
	return tom
}

// JournalStamp returns a cheap directory-metadata fingerprint for today's and yesterday's hot journal
// directories (zero file reads) so `hq daemon` can debounce radar refreshes for 90s without extra Stop fsyncs.
func JournalStamp(vaultDir string, now time.Time) string {
	if strings.TrimSpace(vaultDir) == "" {
		return ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	var b strings.Builder
	for _, offset := range []int{-1, 0} {
		day := now.AddDate(0, 0, offset).Format("2006-01-02")
		dir := filepath.Join(vaultDir, "memory", "journal", day)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var maxNano int64
		count := 0
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			count++
			if info, iErr := e.Info(); iErr == nil {
				if ns := info.ModTime().UnixNano(); ns > maxNano {
					maxNano = ns
				}
			}
		}
		fmt.Fprintf(&b, "%s:%d:%d;", day, count, maxNano)
	}
	return b.String()
}

func isDaemonOrAutoPrompt(prompt string) bool {
	p := strings.TrimSpace(prompt)
	if p == "" {
		return false
	}
	for _, prefix := range []string{"[HQ Interrupt] ", "[HQ Interrupt]", "[Auto]", "🔔 ", "🚨 "} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return strings.Contains(p, "[hq-spawn:") || strings.Contains(p, "[hq-trigger:")
}

func decayWeight(base float64, ts, now time.Time, halfLife time.Duration) float64 {
	if halfLife <= 0 {
		halfLife = DefaultHalfLife
	}
	if ts.IsZero() || !now.After(ts) {
		return math.Min(100, base)
	}
	age := now.Sub(ts).Hours()
	hl := halfLife.Hours()
	w := base * math.Pow(0.5, age/hl)
	if w < 0 {
		return 0
	}
	return math.Min(100, math.Round(w*10)/10)
}

func cleanPromptSnippet(vaultDir, raw string) string {
	s := reCodeFence.ReplaceAllString(raw, " ")
	var kept []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if len(t) > 300 && (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") || strings.Count(t, ":") > 8 || strings.Count(t, "\t") > 4) {
			continue
		}
		kept = append(kept, t)
	}
	joined := strings.Join(kept, " ")
	joined = reInlineHex.ReplaceAllStringFunc(joined, func(tok string) string {
		if len(tok) >= 10 || strings.ContainsAny(tok, "0123456789") {
			return ""
		}
		return tok
	})
	joined = strings.Join(strings.Fields(joined), " ")
	if utf8.RuneCountInString(joined) > maxPromptScanRunes {
		joined = store.TruncateRunes(joined, maxPromptScanRunes)
	}
	return strings.TrimSpace(redact.ScrubForUntrustedOutput(vaultDir, joined))
}

func extractTokens(vaultDir string, extras []string, text string, maxCount int) []string {
	if maxCount <= 0 {
		maxCount = maxTopicTokens
	}
	seen := make(map[string]bool, maxCount)
	out := make([]string, 0, maxCount)
	add := func(tok string) {
		if len(out) >= maxCount {
			return
		}
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return
		}
		tok = strings.Trim(tok, ".,;:!?()[]{}\"'`")
		if len(tok) < 3 || len(tok) > 36 {
			return
		}
		if reHexHash.MatchString(tok) || reFilenameToken.MatchString(tok) {
			return
		}
		low := strings.ToLower(tok)
		if radarStopSet[low] || seen[low] {
			return
		}
		seen[low] = true
		out = append(out, tok)
	}
	scrubbed := redact.ScrubForUntrustedOutput(vaultDir, text)
	for _, ref := range reEntityRef.FindAllString(scrubbed, -1) {
		add(strings.ReplaceAll(ref, " ", ""))
	}
	for _, ex := range extras {
		add(redact.ScrubForUntrustedOutput(vaultDir, ex))
	}
	for _, w := range reWordToken.FindAllString(scrubbed, -1) {
		if len(out) >= maxCount {
			break
		}
		hasLetter := false
		for _, r := range w {
			if unicode.IsLetter(r) {
				hasLetter = true
				break
			}
		}
		if !hasLetter {
			continue
		}
		add(strings.ToLower(w))
	}
	return out
}

func sanitizeLabel(vaultDir, raw string) string {
	s := strings.Join(strings.Fields(redact.ScrubForUntrustedOutput(vaultDir, raw)), " ")
	if utf8.RuneCountInString(s) > maxTopicLabelRunes {
		s = store.TruncateRunes(s, maxTopicLabelRunes)
	}
	return strings.TrimSpace(s)
}

func mergeTopic(m map[string]FocusTopic, cand FocusTopic) {
	if cand.Key == "" || cand.Label == "" || cand.Weight <= 0 {
		return
	}
	prev, ok := m[cand.Key]
	if !ok {
		if len(cand.Tokens) > maxTopicTokens {
			cand.Tokens = cand.Tokens[:maxTopicTokens]
		}
		m[cand.Key] = cand
		return
	}
	if cand.Weight > prev.Weight {
		prev.Weight = cand.Weight
	}
	if cand.LastActiveAt > prev.LastActiveAt {
		prev.LastActiveAt = cand.LastActiveAt
		if cand.Label != "" {
			prev.Label = cand.Label
		}
	}
	seen := make(map[string]bool, len(prev.Tokens))
	for _, t := range prev.Tokens {
		seen[strings.ToLower(t)] = true
	}
	for _, t := range cand.Tokens {
		if len(prev.Tokens) >= maxTopicTokens {
			break
		}
		if !seen[strings.ToLower(t)] {
			seen[strings.ToLower(t)] = true
			prev.Tokens = append(prev.Tokens, t)
		}
	}
	if prev.ConversationID == "" {
		prev.ConversationID = cand.ConversationID
	}
	if prev.WorkspaceName == "" {
		prev.WorkspaceName = cand.WorkspaceName
	}
	if prev.GoalSlug == "" {
		prev.GoalSlug = cand.GoalSlug
	}
	m[cand.Key] = prev
}

// RefreshTopOfMind derives `<vault>/memory/radar/top_of_mind.json` and presence activity timestamps
// strictly from trusted owner-authored sources using snapshot-then-commit discipline (zero locks held
// during journal walks, task/goal reads, or optional outbound connector calls).
func RefreshTopOfMind(ctx context.Context, vaultDir string, opts RefreshOptions) (RefreshReport, error) {
	var rep RefreshReport
	if strings.TrimSpace(vaultDir) == "" {
		return rep, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	rep.DryRun = opts.DryRun
	cfg := LoadConfig(vaultDir)
	_, loc := activeLocation(vaultDir, now)

	// 1. Snapshot prior state lock-free (fast read).
	prevTOM := LoadTopOfMind(vaultDir)
	prevPres := LoadPresence(vaultDir)

	// 2. Load trusted tasks, workspaces, and goals outside RankRadar.
	tasks, _ := kernel.ListTasks(vaultDir)
	taskByConv := make(map[string]kernel.ActiveTask, len(tasks))
	for _, t := range tasks {
		if cid := strings.ToLower(strings.TrimSpace(t.ConversationID)); cid != "" {
			taskByConv[cid] = t
		}
	}
	wsLedger, _ := workspace.LoadLedger(vaultDir)
	goals, _ := kernel.ListGoals(vaultDir)

	topicMap := make(map[string]FocusTopic)
	var latestHumanAt time.Time
	var latestHumanSource string
	if prevTS, err := time.Parse(time.RFC3339, prevPres.LastHumanActivityAt); err == nil {
		latestHumanAt = prevTS
		latestHumanSource = prevPres.LastActivitySource
	}
	var humanTurnTimes []time.Time

	// 3. Walk recent untainted interactive hot journals (excluding daemon-delivered & [Auto] turns).
	since := now.Add(-journalLookback)
	_ = vault.WalkJournals(vaultDir, since, false, func(_ string, rec vault.JournalRecord) bool {
		if rec.TaintedSession || strings.TrimSpace(rec.ParentConvID) != "" {
			rep.JournalTurnsSkipped++
			return true
		}
		cid := strings.TrimSpace(rec.ConversationID)
		if cid == "" {
			rep.JournalTurnsSkipped++
			return true
		}
		if _, tainted := taint.Check(vaultDir, cid); tainted {
			rep.JournalTurnsSkipped++
			return true
		}
		if isDaemonOrAutoPrompt(rec.UserPrompt) || kernel.IsAutoAttempt(vaultDir, cid) || kernel.IsSubagentConversation(vaultDir, cid) {
			rep.JournalTurnsSkipped++
			return true
		}
		ts, err := time.Parse(time.RFC3339, strings.TrimSpace(rec.Timestamp))
		if err != nil {
			ts = now
		}
		rep.JournalTurnsUsed++
		humanTurnTimes = append(humanTurnTimes, ts)
		if ts.After(latestHumanAt) {
			latestHumanAt = ts
			latestHumanSource = "hook"
		}

		matchedTask, hasTask := taskByConv[strings.ToLower(cid)]
		if hasTask && (matchedTask.EffectiveKind() == "auto" || matchedTask.EffectiveKind() == "subagent") {
			return true
		}
		snippet := cleanPromptSnippet(vaultDir, rec.UserPrompt)
		var extras []string
		if hasTask && strings.TrimSpace(matchedTask.Scope) != "" && matchedTask.Scope != "general" {
			extras = append(extras, matchedTask.Scope)
		}
		label := ""
		baseWeight := 80.0
		if hasTask {
			label = sanitizeLabel(vaultDir, kernel.SanitizeTaskTitle(matchedTask.Title, matchedTask.TaskSlug))
			baseWeight = 90.0
		}
		if label == "" {
			label = sanitizeLabel(vaultDir, snippet)
		}
		if label == "" && len(extras) > 0 {
			label = sanitizeLabel(vaultDir, strings.Join(extras, ", "))
		}
		if label == "" {
			return true
		}
		if len(rec.FilesModified) > 0 {
			baseWeight = math.Min(98, baseWeight+5)
		}
		tokens := extractTokens(vaultDir, extras, label+" "+snippet, maxTopicTokens)
		mergeTopic(topicMap, FocusTopic{
			Key:            "turn:" + strings.ToLower(cid),
			Label:          label,
			Source:         "turn",
			Weight:         decayWeight(baseWeight, ts, now, cfg.HalfLife),
			Tokens:         tokens,
			LastActiveAt:   ts.UTC().Format(time.RFC3339),
			ConversationID: cid,
		})
		return true
	})

	// 4. Join owned workspaces that are dirty or have NeedsOwner changes (< 48h).
	for _, entry := range wsLedger.Entries {
		if entry.Ownership != workspace.OwnershipOwned {
			continue
		}
		needsOwner := 0
		var extras []string
		var latestWS time.Time
		if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(entry.Status.RefreshedAt)); err == nil {
			latestWS = ts
		}
		for _, ch := range entry.Status.Changes {
			if ch.NeedsOwner {
				needsOwner++
				if ch.ID != "" {
					extras = append(extras, ch.ID)
				}
			}
			if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(ch.UpdatedAt)); err == nil && ts.After(latestWS) {
				latestWS = ts
			}
		}
		isDirty := entry.Status.State != "" && entry.Status.State != workspace.StateClean
		if !isDirty && needsOwner == 0 {
			continue
		}
		if !latestWS.IsZero() && now.Sub(latestWS) > workspaceLookback {
			continue
		}
		if latestWS.IsZero() {
			latestWS = now
		}
		wsName := strings.TrimSpace(entry.Name)
		if wsName == "" {
			wsName = entry.WorkspaceID
		}
		label := sanitizeLabel(vaultDir, wsName)
		if needsOwner > 0 {
			label = sanitizeLabel(vaultDir, fmt.Sprintf("%s (%d needs owner)", wsName, needsOwner))
		}
		baseW := 68.0
		if needsOwner > 0 {
			baseW = 78.0
		}
		mergeTopic(topicMap, FocusTopic{
			Key:           "ws:" + strings.ToLower(wsName),
			Label:         label,
			Source:        "workspace",
			Weight:        decayWeight(baseW, latestWS, now, cfg.HalfLife),
			Tokens:        extractTokens(vaultDir, append([]string{wsName}, extras...), label, maxTopicTokens),
			LastActiveAt:  latestWS.UTC().Format(time.RFC3339),
			WorkspaceName: wsName,
		})
	}

	// 5. Join active, non-parked goals.
	for _, g := range goals {
		if g.Status != "active" || g.IsParked(goals, now) {
			continue
		}
		baseW := 70.0
		var extras []string
		if strings.TrimSpace(g.Scope) != "" {
			extras = append(extras, g.Scope)
		}
		openWait := false
		for _, w := range g.WaitingOn {
			if w.Status != "replied" {
				openWait = true
				if cp := strings.TrimSpace(w.Counterparty); cp != "" {
					extras = append(extras, cp)
				}
			}
		}
		if openWait {
			baseW += 10
		}
		if g.TargetDate != "" {
			if tgt, ok := kernel.ParseFlexibleEndTime(g.TargetDate, g.Timezone); ok && tgt.After(now) && tgt.Sub(now) <= 7*24*time.Hour {
				baseW += 12
			}
		}
		label := sanitizeLabel(vaultDir, g.Title)
		if label == "" {
			label = sanitizeLabel(vaultDir, g.Slug)
		}
		mergeTopic(topicMap, FocusTopic{
			Key:          "goal:" + strings.ToLower(g.Slug),
			Label:        label,
			Source:       "goal",
			Weight:       math.Min(95, baseW),
			Tokens:       extractTokens(vaultDir, append([]string{g.Slug}, extras...), label, maxTopicTokens),
			LastActiveAt: now.UTC().Format(time.RFC3339),
			GoalSlug:     g.Slug,
		})
	}

	// 6. Optional owner-authored outbound_signals cache (30m TTL).
	outboundTopics := prevTOM.OutboundTopics
	outboundCachedAt := prevTOM.OutboundCachedAt
	needOutbound := !opts.SkipOutbound && (opts.ForceOutbound || outboundCachedAt == "")
	if !needOutbound && !opts.SkipOutbound {
		if ts, err := time.Parse(time.RFC3339, outboundCachedAt); err != nil || now.Sub(ts) >= cfg.OutboundTTL {
			needOutbound = true
		}
	}
	if needOutbound {
		fetched, anyEligible, latestOut := fetchOutboundTopics(ctx, vaultDir, now, cfg.HalfLife, opts.AllowDesktopScope)
		if anyEligible {
			outboundTopics = fetched
			outboundCachedAt = now.UTC().Format(time.RFC3339)
			rep.OutboundRefreshed = true
			if latestOut.After(latestHumanAt) {
				latestHumanAt = latestOut
				latestHumanSource = "outbound_connector"
			}
		}
	}
	for _, ot := range outboundTopics {
		ts, _ := time.Parse(time.RFC3339, ot.LastActiveAt)
		ot.Weight = decayWeight(62.0, ts, now, cfg.HalfLife)
		mergeTopic(topicMap, ot)
	}

	topics := make([]FocusTopic, 0, len(topicMap))
	for _, ft := range topicMap {
		topics = append(topics, ft)
	}
	sort.Slice(topics, func(i, j int) bool {
		if topics[i].Weight == topics[j].Weight {
			return topics[i].Key < topics[j].Key
		}
		return topics[i].Weight > topics[j].Weight
	})
	if len(topics) > maxFocusTopics {
		topics = topics[:maxFocusTopics]
	}
	rep.TopicCount = len(topics)
	if !latestHumanAt.IsZero() {
		rep.LastHumanActivityAt = latestHumanAt.UTC().Format(time.RFC3339)
	}
	if opts.DryRun {
		return rep, nil
	}

	// 7. Commit top_of_mind.json and presence.json under RankRadar = 33.
	sort.Slice(humanTurnTimes, func(i, j int) bool { return humanTurnTimes[i].Before(humanTurnTimes[j]) })
	err := store.With(ctx, store.RankRadar, radarLockPath(vaultDir), func(_ context.Context) error {
		tom := TopOfMind{
			SchemaVersion:    TopOfMindSchemaVersion,
			UpdatedAt:        now.UTC().Format(time.RFC3339),
			OutboundCachedAt: outboundCachedAt,
			OutboundTopics:   outboundTopics,
			Topics:           topics,
		}
		if wErr := store.WriteJSONAtomic(TopOfMindPath(vaultDir), tom, 0o600); wErr != nil {
			return wErr
		}
		pres := LoadPresence(vaultDir)
		changed := false
		if !latestHumanAt.IsZero() {
			prevTS, pErr := time.Parse(time.RFC3339, pres.LastHumanActivityAt)
			if pErr != nil || latestHumanAt.After(prevTS) {
				if IsIdle(pres, now, cfg.IdleAfter) && now.Sub(latestHumanAt) < cfg.IdleAfter {
					pres.LastIdleExitAt = now.UTC().Format(time.RFC3339)
				}
				pres.LastHumanActivityAt = latestHumanAt.UTC().Format(time.RFC3339)
				pres.LastActivitySource = latestHumanSource
				pres.QuietStreak = 0
				pres.NextSweepAfter = ""
				changed = true
			}
		}
		for _, ht := range humanTurnTimes {
			if recordWeekdayStartSample(&pres, ht, loc) {
				changed = true
			}
		}
		if changed {
			pres.UpdatedAt = now.UTC().Format(time.RFC3339)
			return savePresenceUnlocked(vaultDir, pres)
		}
		return nil
	})
	return rep, err
}

func fetchOutboundTopics(ctx context.Context, vaultDir string, now time.Time, halfLife time.Duration, allowDesktop bool) ([]FocusTopic, bool, time.Time) {
	conns, err := connector.ListConnectors(vaultDir)
	if err != nil {
		return nil, false, time.Time{}
	}
	var out []FocusTopic
	var latest time.Time
	anyEligible := false
	for _, rc := range conns {
		if !rc.Instance.IsEnabled() || rc.Manifest.Capabilities.OutboundSignals == nil || !rc.Manifest.Capabilities.OutboundSignals.Enabled {
			continue
		}
		for _, acct := range configuredConnectorAccounts(rc) {
			if !allowDesktop && rc.EffectiveRequiresDesktopSession(vaultDir, acct) {
				continue
			}
			anyEligible = true
			resp, lErr := connector.ListOutbound(ctx, vaultDir, rc.FQID, acct, 10, allowDesktop)
			if lErr != nil {
				continue
			}
			for _, it := range resp.Items {
				label := sanitizeLabel(vaultDir, it.SubjectOrRoom)
				if label == "" {
					label = sanitizeLabel(vaultDir, it.ThreadKey)
				}
				if label == "" {
					continue
				}
				ts, tErr := time.Parse(time.RFC3339, strings.TrimSpace(it.Timestamp))
				if tErr != nil {
					ts = now
				}
				if now.Sub(ts) > journalLookback {
					continue
				}
				if ts.After(latest) {
					latest = ts
				}
				key := strings.TrimSpace(it.ThreadKey)
				if key == "" {
					key = strings.TrimSpace(it.ItemID)
				}
				out = append(out, FocusTopic{
					Key:          fmt.Sprintf("out:%s:%s", rc.ID, strings.ToLower(key)),
					Label:        label,
					Source:       "outbound_connector",
					Weight:       decayWeight(62.0, ts, now, halfLife),
					Tokens:       extractTokens(vaultDir, []string{rc.ID}, label, maxTopicTokens),
					LastActiveAt: ts.UTC().Format(time.RFC3339),
				})
			}
		}
	}
	return out, anyEligible, latest
}

// FormatZone2Section renders the bounded Zone-2 `## Live Top-of-Mind Radar (Last 24h)` block
// (<= maxBytes, default 550 B) for trusted, non-lean SessionStart contexts.
// Returns "" with zero lock acquisitions when there are no recent topics, no Needs Me items,
// and no active Pipeline Health breaches.
func FormatZone2Section(vaultDir string, now time.Time, maxBytes int) string {
	if strings.TrimSpace(vaultDir) == "" {
		return ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	if maxBytes <= 0 {
		maxBytes = DefaultZone2MaxBytes
	}
	tom := LoadTopOfMind(vaultDir)
	counts, ok := loadCachedNeedsMeCounts(vaultDir, now)
	if !ok {
		counts = needsme.LoadCounts(vaultDir, now)
	}
	var recent []FocusTopic
	for _, ft := range tom.Topics {
		if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(ft.LastActiveAt)); err == nil && now.Sub(ts) > zone2RecencyWindow {
			continue
		}
		recent = append(recent, ft)
		if len(recent) >= maxZone2Topics {
			break
		}
	}
	ph := kernel.EvaluatePipelineHealth(vaultDir, now)
	hasBreach := ph.HasBreaches()
	if len(recent) == 0 && counts.N == 0 && !hasBreach {
		return ""
	}
	header := "## Live Top-of-Mind Radar (Last 24h)"
	var pLine string
	if hasBreach {
		pLine = formatZone2PipelineLine(ph, maxBytes-len(header))
	}
	reserved := len(pLine)
	var b strings.Builder
	b.WriteString(header)
	for _, ft := range recent {
		lbl := store.TruncateRunes(strings.TrimSpace(ft.Label), 48)
		tokStr := ""
		if len(ft.Tokens) > 0 {
			limit := 3
			if len(ft.Tokens) < limit {
				limit = len(ft.Tokens)
			}
			tokStr = " (" + strings.Join(ft.Tokens[:limit], ", ") + ")"
		}
		line := fmt.Sprintf("\n- **%s**%s", lbl, tokStr)
		if b.Len()+len(line)+reserved > maxBytes {
			break
		}
		b.WriteString(line)
	}
	if counts.N > 0 {
		sub := strings.TrimSpace(counts.Subtitle)
		if sub == "" {
			sub = fmt.Sprintf("%d ready · %d open", counts.S, counts.A)
		}
		qLine := fmt.Sprintf("\n- Needs Me: %d (%s) — open HQ Console", counts.N, sub)
		if b.Len()+len(qLine)+reserved <= maxBytes {
			b.WriteString(qLine)
		}
	}
	if pLine != "" && b.Len()+len(pLine) <= maxBytes {
		b.WriteString(pLine)
	}
	res := b.String()
	if res == header {
		return ""
	}
	return res
}

func formatZone2PipelineLine(ph kernel.PipelineHealthReport, budget int) string {
	const prefix = "\n- ⚠ Pipeline: "
	const maxSummaryBytes = 120
	if budget <= len(prefix) {
		return ""
	}
	summaryBudget := budget - len(prefix)
	if summaryBudget > maxSummaryBytes {
		summaryBudget = maxSummaryBytes
	}
	summary := strings.Join(strings.Fields(strings.TrimSpace(ph.SummaryLine)), " ")
	if summary == "" {
		summary = "degraded (run hq doctor)"
	}
	summary = truncateUTF8Bytes(summary, summaryBudget)
	if summary == "" {
		return ""
	}
	return prefix + summary
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const suffix = "..."
	if maxBytes <= len(suffix) {
		n := maxBytes
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		return s[:n]
	}
	n := maxBytes - len(suffix)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.TrimRight(s[:n], " ,;:-") + suffix
}

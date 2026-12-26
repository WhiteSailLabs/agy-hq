package findings

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/redact"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/version"
)

const (
	ProducerHost  = "host"
	ProducerAgent = "agent"

	CategoryApprovalFailed  = "approval_failed"
	CategoryApprovalTimeout = "approval_timeout"
	CategoryWebUIError      = "webui_error"
	CategoryCronSkipped     = "cron_skipped"
	CategoryMetricsCap      = "metrics_cap"
	CategoryPreToolDeny     = "pretool_deny"
	CategoryAgentReport     = "agent_report"

	SeverityCritical = "critical"
	SeverityWarn     = "warn"
	SeverityInfo     = "info"

	StatusOpen      = "open"
	StatusFixed     = "fixed"
	StatusReopened  = "reopened"
	StatusDismissed = "dismissed"

	MaxAgentReportsPerSession = 3
	maxLedgerEntries          = 200
	maxSummaryRunes           = 240
	maxAgentNoteRunes         = 280
	maxTrackedConvIDs         = 5
)

// ErrAgentReportRateLimit is returned when a conversation exceeds MaxAgentReportsPerSession.
var ErrAgentReportRateLimit = errors.New("findings: agent report rate limit reached for this session")

// ErrFindingNotFound is returned when no finding matches the requested ID.
var ErrFindingNotFound = errors.New("findings: finding not found")

// Finding represents a deduplicated live operational or harness failure stored in
// `<vault>/memory/findings/findings.jsonl` completely outside the general metrics cap.
//
// Security invariant:
//   - Fingerprint deduplication and routing use Ring-0 fields ONLY (never AgentNote).
//   - AgentNote is strictly untrusted diagnostic text redacted on ingest, displayed quoted in UI,
//     and never interpolated into LLM prompts or Morning Brief packets.
type Finding struct {
	ID              string         `json:"id"`
	Fingerprint     string         `json:"fingerprint"`
	Producer        string         `json:"producer"` // "host" | "agent"
	Category        string         `json:"category"`
	Severity        string         `json:"severity"` // "critical" | "warn" | "info"
	Component       string         `json:"component,omitempty"`
	RuleID          string         `json:"ruleId,omitempty"`
	Profile         string         `json:"profile,omitempty"`
	Skill           string         `json:"skill,omitempty"`
	Source          string         `json:"source,omitempty"`
	Tainted         bool           `json:"tainted,omitempty"`
	Summary         string         `json:"summary"`
	AgentNote       string         `json:"agentNote,omitempty"`
	LastExitCode    *int           `json:"lastExitCode,omitempty"`
	BuildCommit     string         `json:"buildCommit,omitempty"`
	Status          string         `json:"status"` // "open" | "fixed" | "reopened" | "dismissed"
	FixedInCommit   string         `json:"fixedInCommit,omitempty"`
	Count           int            `json:"count"`
	FirstSeenAt     string         `json:"firstSeenAt"`
	LastSeenAt      string         `json:"lastSeenAt"`
	FixedAt         string         `json:"fixedAt,omitempty"`
	ReopenedAt      string         `json:"reopenedAt,omitempty"`
	ConversationIDs []string       `json:"conversationIds,omitempty"`
	SessionHits     map[string]int `json:"sessionHits,omitempty"`
}

// RecordInput carries the structured fields used to record or increment a Finding.
type RecordInput struct {
	Producer       string
	Category       string
	Severity       string
	Component      string
	RuleID         string
	Profile        string
	Skill          string
	Source         string
	Tainted        bool
	Summary        string
	AgentNote      string
	LastExitCode   *int
	BuildCommit    string
	ConversationID string
	Now            time.Time
}

// BriefFindingSummary is the strict Ring-0 projection safe to include in Morning Brief packets
// (deliberately excludes untrusted AgentNote free text).
type BriefFindingSummary struct {
	ID        string `json:"id"`
	Producer  string `json:"producer"`
	Category  string `json:"category"`
	Severity  string `json:"severity"`
	Component string `json:"component,omitempty"`
	RuleID    string `json:"rule_id,omitempty"`
	Profile   string `json:"profile,omitempty"`
	Status    string `json:"status"`
	Count     int    `json:"count"`
	Summary   string `json:"summary"`
	LastSeen  string `json:"last_seen"`
}

// LedgerPath returns `<vault>/memory/findings/findings.jsonl`.
func LedgerPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "findings", "findings.jsonl")
}

func lockPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "findings", ".findings.lock")
}

func sanitizeEnum(raw string, maxLen int) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' || ch == ':' || ch == '/' {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func normalizeProducer(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), ProducerAgent) {
		return ProducerAgent
	}
	return ProducerHost
}

func normalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case SeverityCritical:
		return SeverityCritical
	case SeverityInfo:
		return SeverityInfo
	default:
		return SeverityWarn
	}
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case SeverityCritical:
		return 3
	case SeverityWarn:
		return 2
	default:
		return 1
	}
}

func sanitizeText(vaultDir, raw string, maxRunes int) string {
	s := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
	if s == "" {
		return ""
	}
	s = redact.ScrubForUntrustedOutput(vaultDir, s)
	return store.TruncateRunesWithSuffix(s, maxRunes, "...")
}

// ComputeFingerprint derives a deterministic dedupe fingerprint strictly from Ring-0 fields.
func ComputeFingerprint(producer, category, component, ruleID, profile string) string {
	key := strings.Join([]string{
		normalizeProducer(producer),
		sanitizeEnum(category, 48),
		sanitizeEnum(component, 64),
		sanitizeEnum(ruleID, 64),
		sanitizeEnum(profile, 48),
	}, "|")
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

func normalizeCommit(raw string) string {
	c := strings.TrimSpace(raw)
	if c == "" {
		c = strings.TrimSpace(version.EffectiveCommit())
	}
	return sanitizeEnum(c, 32)
}

func shouldAutoReopen(existing Finding, curCommit string, now time.Time) bool {
	if existing.Status != StatusFixed {
		return false
	}
	fixedCommit := strings.TrimSpace(existing.FixedInCommit)
	if fixedCommit != "" && curCommit != "" {
		return !strings.EqualFold(fixedCommit, curCommit)
	}
	if fixedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(existing.FixedAt)); err == nil {
		return now.Sub(fixedAt) >= time.Hour
	}
	return true
}

func appendBoundedConv(ids []string, convID string) []string {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return ids
	}
	for _, existing := range ids {
		if existing == convID {
			return ids
		}
	}
	out := append(ids, convID)
	if len(out) > maxTrackedConvIDs {
		out = out[len(out)-maxTrackedConvIDs:]
	}
	return out
}

func countAgentReportsForConv(all []Finding, convID string) int {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return 0
	}
	total := 0
	for _, f := range all {
		if f.Producer != ProducerAgent {
			continue
		}
		if n := f.SessionHits[convID]; n > 0 {
			total += n
			continue
		}
		for _, c := range f.ConversationIDs {
			if c == convID {
				total++
				break
			}
		}
	}
	return total
}

func recordSessionHit(hits map[string]int, convID string) map[string]int {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return hits
	}
	if hits == nil {
		hits = make(map[string]int, 1)
	}
	hits[convID]++
	if len(hits) > maxTrackedConvIDs*2 {
		// Keep map bounded without affecting current session's count.
		for k := range hits {
			if k != convID {
				delete(hits, k)
				if len(hits) <= maxTrackedConvIDs*2 {
					break
				}
			}
		}
	}
	return hits
}

func loadUnlocked(vaultDir string) ([]Finding, error) {
	var out []Finding
	err := store.ScanJSONL[Finding](LedgerPath(vaultDir), 512*1024, func(f Finding) bool {
		if strings.TrimSpace(f.ID) != "" {
			out = append(out, f)
		}
		return true
	})
	return out, err
}

func saveUnlocked(vaultDir string, items []Finding) error {
	if len(items) > maxLedgerEntries {
		items = trimLedger(items, maxLedgerEntries)
	}
	dir := filepath.Dir(LedgerPath(vaultDir))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return store.WriteJSONLAtomic(LedgerPath(vaultDir), items, 0o600)
}

func trimLedger(items []Finding, max int) []Finding {
	if len(items) <= max {
		return items
	}
	var active, closed []Finding
	for _, f := range items {
		if f.Status == StatusOpen || f.Status == StatusReopened {
			active = append(active, f)
		} else {
			closed = append(closed, f)
		}
	}
	sortFindingsPriority(active)
	sort.Slice(closed, func(i, j int) bool {
		return closed[i].LastSeenAt > closed[j].LastSeenAt
	})
	if len(active) >= max {
		return active[:max]
	}
	keepClosed := max - len(active)
	if keepClosed > len(closed) {
		keepClosed = len(closed)
	}
	return append(active, closed[:keepClosed]...)
}

func sortFindingsPriority(items []Finding) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Status != items[j].Status {
			// Reopened regressions sort above open findings.
			if items[i].Status == StatusReopened {
				return true
			}
			if items[j].Status == StatusReopened {
				return false
			}
		}
		ri, rj := severityRank(items[i].Severity), severityRank(items[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		if items[i].LastSeenAt != items[j].LastSeenAt {
			return items[i].LastSeenAt > items[j].LastSeenAt
		}
		return items[i].ID < items[j].ID
	})
}

// Record creates or updates a Finding in `<vault>/memory/findings/findings.jsonl`.
// It is fail-safe for callers when vaultDir is empty.
func Record(vaultDir string, in RecordInput) (Finding, error) {
	vaultDir = strings.TrimSpace(vaultDir)
	if vaultDir == "" {
		return Finding{}, nil
	}
	if _, err := os.Stat(vaultDir); err != nil {
		return Finding{}, nil
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowStr := now.Format(time.RFC3339)

	producer := normalizeProducer(in.Producer)
	category := sanitizeEnum(in.Category, 48)
	if category == "" {
		if producer == ProducerAgent {
			category = CategoryAgentReport
		} else {
			category = "host_error"
		}
	}
	component := sanitizeEnum(in.Component, 64)
	ruleID := sanitizeEnum(in.RuleID, 64)
	profile := sanitizeEnum(in.Profile, 48)
	skill := sanitizeEnum(in.Skill, 64)
	source := sanitizeEnum(in.Source, 64)
	severity := normalizeSeverity(in.Severity)
	commit := normalizeCommit(in.BuildCommit)
	convID := strings.TrimSpace(in.ConversationID)

	summary := sanitizeText(vaultDir, in.Summary, maxSummaryRunes)
	agentNote := sanitizeText(vaultDir, in.AgentNote, maxAgentNoteRunes)
	if producer == ProducerAgent {
		// Ring-0 structured summary so untrusted agent text stays isolated in AgentNote.
		if summary == "" {
			if component != "" {
				summary = fmt.Sprintf("Agent reported issue in %s (%s)", component, nonEmptyOr(profile, "session"))
			} else {
				summary = fmt.Sprintf("Agent reported issue (%s)", nonEmptyOr(profile, "session"))
			}
		}
	} else if summary == "" {
		summary = fmt.Sprintf("%s in %s", category, nonEmptyOr(component, "harness"))
	}

	fp := ComputeFingerprint(producer, category, component, ruleID, profile)
	if producer == ProducerAgent && convID != "" && component == "" && ruleID == "" {
		// Distinguish up to MaxAgentReportsPerSession distinct untagged reports within one session
		// while still deduplicating strictly on Ring-0 metadata across identical (profile, skill, rule).
		fp = ComputeFingerprint(producer, category, nonEmptyOr(skill, "general"), ruleID, profile)
	}

	var result Finding
	err := store.With(context.Background(), store.RankFindings, lockPath(vaultDir), func(context.Context) error {
		items, lErr := loadUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		if producer == ProducerAgent && convID != "" {
			// Enforce per-session agent report cap across all agent findings.
			sessionCount := countAgentReportsForConv(items, convID)
			// Also count repeated increments on the same fingerprint from this convID.
			if sessionCount >= MaxAgentReportsPerSession {
				return ErrAgentReportRateLimit
			}
		}

		idx := -1
		for i := range items {
			if items[i].Fingerprint == fp {
				idx = i
				break
			}
		}

		if idx >= 0 {
			f := items[idx]
			f.Count++
			f.LastSeenAt = nowStr
			if commit != "" {
				f.BuildCommit = commit
			}
			if severityRank(severity) > severityRank(f.Severity) {
				f.Severity = severity
			}
			if source != "" {
				f.Source = source
			}
			if skill != "" && f.Skill == "" {
				f.Skill = skill
			}
			if in.Tainted {
				f.Tainted = true
			}
			if summary != "" {
				f.Summary = summary
			}
			if agentNote != "" {
				f.AgentNote = agentNote
			}
			if in.LastExitCode != nil {
				code := *in.LastExitCode
				f.LastExitCode = &code
			}
			f.ConversationIDs = appendBoundedConv(f.ConversationIDs, convID)
			if producer == ProducerAgent {
				f.SessionHits = recordSessionHit(f.SessionHits, convID)
			}

			switch f.Status {
			case StatusFixed:
				if shouldAutoReopen(f, commit, now) {
					f.Status = StatusReopened
					f.ReopenedAt = nowStr
				}
			case StatusDismissed:
				// Stay dismissed on the same build; reopen critical host findings on a newer build.
				if producer == ProducerHost && f.Severity == SeverityCritical && commit != "" && f.BuildCommit != "" && f.FixedInCommit != "" && !strings.EqualFold(f.FixedInCommit, commit) {
					f.Status = StatusReopened
					f.ReopenedAt = nowStr
				}
			}
			items[idx] = f
			result = f
		} else {
			f := Finding{
				ID:              "fnd-" + fp[:12],
				Fingerprint:     fp,
				Producer:        producer,
				Category:        category,
				Severity:        severity,
				Component:       component,
				RuleID:          ruleID,
				Profile:         profile,
				Skill:           skill,
				Source:          source,
				Tainted:         in.Tainted,
				Summary:         summary,
				AgentNote:       agentNote,
				BuildCommit:     commit,
				Status:          StatusOpen,
				Count:           1,
				FirstSeenAt:     nowStr,
				LastSeenAt:      nowStr,
				ConversationIDs: appendBoundedConv(nil, convID),
			}
			if in.LastExitCode != nil {
				code := *in.LastExitCode
				f.LastExitCode = &code
			}
			if producer == ProducerAgent {
				f.SessionHits = recordSessionHit(f.SessionHits, convID)
			}
			items = append(items, f)
			result = f
		}
		return saveUnlocked(vaultDir, items)
	})
	return result, err
}

func nonEmptyOr(s, fallback string) string {
	if strings.TrimSpace(s) != "" {
		return s
	}
	return fallback
}

// Load returns all persisted findings without mutating disk state.
func Load(vaultDir string) ([]Finding, error) {
	vaultDir = strings.TrimSpace(vaultDir)
	if vaultDir == "" {
		return nil, nil
	}
	return loadUnlocked(vaultDir)
}

// ListOpen returns all open and reopened findings ordered by priority (reopened -> critical -> count -> recency).
// If limit > 0, at most limit entries are returned.
func ListOpen(vaultDir string, limit int) ([]Finding, error) {
	all, err := Load(vaultDir)
	if err != nil {
		return nil, err
	}
	var open []Finding
	for _, f := range all {
		if f.Status == StatusOpen || f.Status == StatusReopened {
			open = append(open, f)
		}
	}
	sortFindingsPriority(open)
	if limit > 0 && len(open) > limit {
		open = open[:limit]
	}
	return open, nil
}

// ListNewOrReopenedSince returns Ring-0 safe summaries for open/reopened findings created or
// reopened since `since` (or all open/reopened findings when `since` is zero).
// Tainted AgentNote text is deliberately omitted so untrusted free text never enters prompts.
func ListNewOrReopenedSince(vaultDir string, since time.Time, limit int) ([]BriefFindingSummary, error) {
	open, err := ListOpen(vaultDir, 0)
	if err != nil {
		return nil, err
	}
	var out []BriefFindingSummary
	for _, f := range open {
		if !since.IsZero() {
			ts := strings.TrimSpace(f.FirstSeenAt)
			if f.Status == StatusReopened && strings.TrimSpace(f.ReopenedAt) != "" {
				ts = strings.TrimSpace(f.ReopenedAt)
			}
			if parsed, pErr := time.Parse(time.RFC3339, ts); pErr == nil && parsed.Before(since) {
				continue
			}
		}
		out = append(out, BriefFindingSummary{
			ID:        f.ID,
			Producer:  f.Producer,
			Category:  f.Category,
			Severity:  f.Severity,
			Component: f.Component,
			RuleID:    f.RuleID,
			Profile:   f.Profile,
			Status:    f.Status,
			Count:     f.Count,
			Summary:   f.Summary,
			LastSeen:  f.LastSeenAt,
		})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

// MarkFixed marks finding id as fixed at fixedCommit (defaulting to current build commit).
// If the same Ring-0 fingerprint recurs on a newer build commit, Record() will auto-reopen it.
func MarkFixed(vaultDir, id, fixedCommit string, now time.Time) (Finding, error) {
	return updateStatus(vaultDir, id, StatusFixed, fixedCommit, now)
}

// Dismiss marks finding id as dismissed.
func Dismiss(vaultDir, id string, now time.Time) (Finding, error) {
	return updateStatus(vaultDir, id, StatusDismissed, "", now)
}

func updateStatus(vaultDir, id, nextStatus, fixedCommit string, now time.Time) (Finding, error) {
	vaultDir = strings.TrimSpace(vaultDir)
	id = strings.TrimSpace(id)
	if vaultDir == "" || id == "" {
		return Finding{}, ErrFindingNotFound
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	commit := normalizeCommit(fixedCommit)
	var updated Finding
	err := store.With(context.Background(), store.RankFindings, lockPath(vaultDir), func(context.Context) error {
		items, lErr := loadUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		found := false
		for i := range items {
			if items[i].ID == id {
				items[i].Status = nextStatus
				if nextStatus == StatusFixed {
					items[i].FixedAt = now.Format(time.RFC3339)
					if commit != "" {
						items[i].FixedInCommit = commit
					}
				} else if nextStatus == StatusDismissed && commit != "" {
					items[i].FixedInCommit = commit
				}
				updated = items[i]
				found = true
				break
			}
		}
		if !found {
			return ErrFindingNotFound
		}
		return saveUnlocked(vaultDir, items)
	})
	return updated, err
}

package rsi

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/store"
)

const DefaultMaxGradedBriefsPerNight = 10

// Closed RFC-0038 §4.7 outcome grades assigned to closed prepared briefs.
const (
	OutcomeHighValueCompleted    = "high_value_completed"
	OutcomeUsefulInfoOnly        = "useful_info_only"
	OutcomePartiallyHelpful      = "partially_helpful"
	OutcomeIgnoredOrAbandoned    = "ignored_or_abandoned"
	OutcomeUserCorrectedRejected = "user_corrected_or_rejected"
	OutcomeFalsePositiveOrStale  = "false_positive_or_stale"
)

// Closed RFC-0038 §4.7 failure stages identifying where an unhelpful brief degraded.
const (
	FailureStageNone      = "none"
	FailureStageMining    = "mining"
	FailureStageTitleHook = "title_hook"
	FailureStageTiming    = "timing"
	FailureStageWorkAhead = "work_ahead"
	FailureStageBriefing  = "briefing"
)

// Closed deterministic proposal/offer artifact verification outcomes (RFC-0038 §4.7).
const (
	ArtifactApprovedAndExecuted = "approved_and_executed"
	ArtifactRejected            = "rejected"
	ArtifactExpiredUnused       = "expired_unused"
	ArtifactSuperseded          = "superseded"
)

var validOutcomeGrades = map[string]bool{
	OutcomeHighValueCompleted:    true,
	OutcomeUsefulInfoOnly:        true,
	OutcomePartiallyHelpful:      true,
	OutcomeIgnoredOrAbandoned:    true,
	OutcomeUserCorrectedRejected: true,
	OutcomeFalsePositiveOrStale:  true,
}

var validFailureStages = map[string]bool{
	FailureStageNone:      true,
	FailureStageMining:    true,
	FailureStageTitleHook: true,
	FailureStageTiming:    true,
	FailureStageWorkAhead: true,
	FailureStageBriefing:  true,
}

// IsValidOutcomeGrade reports whether g belongs to the closed RFC-0038 outcome grade enum.
func IsValidOutcomeGrade(g string) bool {
	return validOutcomeGrades[strings.ToLower(strings.TrimSpace(g))]
}

// IsValidFailureStage reports whether s belongs to the closed RFC-0038 failure stage enum.
func IsValidFailureStage(s string) bool {
	return validFailureStages[strings.ToLower(strings.TrimSpace(s))]
}

// ArtifactVerificationStats summarizes deterministic proposal/offer outcomes from interventions.jsonl.
type ArtifactVerificationStats struct {
	Total               int               `json:"total"`
	ApprovedAndExecuted int               `json:"approvedAndExecuted"`
	Rejected            int               `json:"rejected"`
	ExpiredUnused       int               `json:"expiredUnused"`
	Superseded          int               `json:"superseded"`
	ByProposalID        map[string]string `json:"-"`
}

// OutcomeGradeSummary aggregates graded brief outcomes and verified artifact stats for `hq rsi eval`.
type OutcomeGradeSummary struct {
	GradedCount           int                       `json:"gradedCount"`
	ByGrade               map[string]int            `json:"byGrade,omitempty"`
	ByFailureStage        map[string]int            `json:"byFailureStage,omitempty"`
	Artifacts             ArtifactVerificationStats `json:"artifacts"`
	SuggestedLearnedRules []string                  `json:"suggestedLearnedRules,omitempty"`
}

// GradedOutcomeEntry records one (id, outcomeGrade, failureStage) tuple produced by the nightly grader.
type GradedOutcomeEntry struct {
	ID              string `json:"id"`
	OutcomeGrade    string `json:"outcomeGrade"`
	FailureStage    string `json:"failureStage"`
	ArtifactOutcome string `json:"artifactOutcome,omitempty"`
	UsedLLM         bool   `json:"usedLlm,omitempty"`
}

// GatePromptFunc executes a single batched hidden zero-tool prompt (injected from cmd/hq -> kernel.RunHiddenGatePrompt).
type GatePromptFunc func(ctx context.Context, prompt string) (string, error)

// GradeOptions configures GradeClosedBriefs.
type GradeOptions struct {
	MaxItems          int
	GateFn            GatePromptFunc
	ApplyLearnedRules bool
}

// GradeReport summarizes one nightly GradeClosedBriefs execution.
type GradeReport struct {
	Skipped            bool                      `json:"skipped,omitempty"`
	UsedLLM            bool                      `json:"usedLlm,omitempty"`
	GradedCount        int                       `json:"gradedCount"`
	Entries            []GradedOutcomeEntry      `json:"entries,omitempty"`
	Artifacts          ArtifactVerificationStats `json:"artifacts"`
	SuggestedRules     []string                  `json:"suggestedRules,omitempty"`
	AppliedLearnedRule bool                      `json:"appliedLearnedRule,omitempty"`
	LLMError           string                    `json:"llmError,omitempty"`
}

func classifyInterventionDecision(decision string) string {
	switch strings.ToLower(strings.TrimSpace(decision)) {
	case "approved", "approved_and_executed":
		return ArtifactApprovedAndExecuted
	case "rejected":
		return ArtifactRejected
	case "superseded", "restaged":
		return ArtifactSuperseded
	case "expired", "expired_dismissed", "dismissed":
		return ArtifactExpiredUnused
	default:
		return ""
	}
}

// VerifyProposalArtifacts deterministically classifies proposal/offer outcomes from interventions.jsonl
// into approved_and_executed, rejected, expired_unused, and superseded (latest record per proposal ID wins).
func VerifyProposalArtifacts(vaultDir string, since time.Duration, now time.Time) ArtifactVerificationStats {
	stats := ArtifactVerificationStats{ByProposalID: make(map[string]string)}
	if strings.TrimSpace(vaultDir) == "" {
		return stats
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var cutoff time.Time
	if since > 0 {
		cutoff = now.Add(-since)
	}
	recs, err := approvals.LoadInterventions(vaultDir)
	if err != nil || len(recs) == 0 {
		return stats
	}
	for _, rec := range recs {
		pid := strings.TrimSpace(rec.Proposal.ID)
		if pid == "" {
			continue
		}
		if !cutoff.IsZero() && strings.TrimSpace(rec.Timestamp) != "" {
			if ts, pErr := time.Parse(time.RFC3339, strings.TrimSpace(rec.Timestamp)); pErr == nil && ts.Before(cutoff) {
				continue
			}
		}
		outcome := classifyInterventionDecision(rec.Decision)
		if outcome == "" {
			continue
		}
		// Keep latest terminal classification per proposal ID (e.g. expired -> restaged becomes superseded).
		stats.ByProposalID[pid] = outcome
	}
	for _, outcome := range stats.ByProposalID {
		stats.Total++
		switch outcome {
		case ArtifactApprovedAndExecuted:
			stats.ApprovedAndExecuted++
		case ArtifactRejected:
			stats.Rejected++
		case ArtifactExpiredUnused:
			stats.ExpiredUnused++
		case ArtifactSuperseded:
			stats.Superseded++
		}
	}
	return stats
}

func primaryArtifactOutcome(it outbox.OutboxItem, artByID map[string]string) string {
	if len(artByID) == 0 || len(it.ProposalIDs) == 0 {
		return ""
	}
	priority := []string{ArtifactApprovedAndExecuted, ArtifactRejected, ArtifactSuperseded, ArtifactExpiredUnused}
	seen := make(map[string]bool)
	for _, pid := range it.ProposalIDs {
		if o := artByID[strings.TrimSpace(pid)]; o != "" {
			seen[o] = true
		}
	}
	for _, p := range priority {
		if seen[p] {
			return p
		}
	}
	return ""
}

func isClosedForGrading(it outbox.OutboxItem) bool {
	if !it.PrepCompleted && strings.TrimSpace(it.BriefRelPath) == "" {
		return false
	}
	switch it.Status {
	case outbox.StatusActedHandled, outbox.StatusDismissed, outbox.StatusPromoted:
		return true
	default:
		return false
	}
}

func itemClosedTS(it outbox.OutboxItem) string {
	if s := strings.TrimSpace(it.ActedAt); s != "" {
		return s
	}
	if s := strings.TrimSpace(it.UpdatedAt); s != "" {
		return s
	}
	return strings.TrimSpace(it.CreatedAt)
}

// CollectUngradedClosedBriefs returns up to maxItems (default 10) newest closed prepared briefs
// lacking an OutcomeGrade.
func CollectUngradedClosedBriefs(vaultDir string, maxItems int) []outbox.OutboxItem {
	if maxItems <= 0 {
		maxItems = DefaultMaxGradedBriefsPerNight
	}
	all, err := outbox.LoadAll(vaultDir)
	if err != nil || len(all) == 0 {
		return nil
	}
	var out []outbox.OutboxItem
	for _, it := range all {
		if strings.TrimSpace(it.OutcomeGrade) != "" {
			continue
		}
		if !isClosedForGrading(it) {
			continue
		}
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return itemClosedTS(out[i]) > itemClosedTS(out[j])
	})
	if len(out) > maxItems {
		out = out[:maxItems]
	}
	return out
}

// DeterministicGradeOutcome assigns a conservative (outcomeGrade, failureStage) tuple without LLM tokens.
func DeterministicGradeOutcome(it outbox.OutboxItem, artByID map[string]string) (string, string) {
	switch primaryArtifactOutcome(it, artByID) {
	case ArtifactApprovedAndExecuted:
		return OutcomeHighValueCompleted, FailureStageNone
	case ArtifactRejected:
		return OutcomeUserCorrectedRejected, FailureStageWorkAhead
	case ArtifactExpiredUnused:
		return OutcomeIgnoredOrAbandoned, FailureStageTiming
	case ArtifactSuperseded:
		return OutcomePartiallyHelpful, FailureStageTiming
	}
	switch it.Status {
	case outbox.StatusActedHandled, outbox.StatusPromoted:
		return OutcomeUsefulInfoOnly, FailureStageNone
	case outbox.StatusDismissed:
		lowReason := strings.ToLower(strings.TrimSpace(it.DismissReason))
		lowRes := strings.ToLower(strings.TrimSpace(it.ActionResult))
		if strings.Contains(lowReason, "not_useful") || strings.Contains(lowReason, "not useful") ||
			strings.Contains(lowReason, "false") || strings.Contains(lowReason, "stale") ||
			strings.Contains(lowReason, "noise") || strings.Contains(lowRes, "not useful") {
			return OutcomeFalsePositiveOrStale, FailureStageMining
		}
		return OutcomeIgnoredOrAbandoned, FailureStageTiming
	default:
		return OutcomeUsefulInfoOnly, FailureStageNone
	}
}

// BuildOutcomeGraderPrompt renders one compact batched zero-tool grading prompt (<= 10 closed briefs).
// For tainted items, untrusted title/summary/reason prose is withheld (metadata + verified artifact outcome only)
// to prevent prompt-injection laundering into RSI metrics (RFC-0038 S-3 / PR-1).
func BuildOutcomeGraderPrompt(items []outbox.OutboxItem, artByID map[string]string) string {
	type row struct {
		ID              string   `json:"id"`
		SourceSkill     string   `json:"sourceSkill"`
		Scope           string   `json:"scope,omitempty"`
		Status          string   `json:"status"`
		Tainted         bool     `json:"tainted"`
		ArtifactOutcome string   `json:"artifactOutcome,omitempty"`
		RelevanceScore  int      `json:"relevanceScore,omitempty"`
		Revision        int      `json:"revision,omitempty"`
		SignalFlags     []string `json:"signalFlags,omitempty"`
		Title           string   `json:"title,omitempty"`
		DismissReason   string   `json:"dismissReason,omitempty"`
	}
	rows := make([]row, 0, len(items))
	for _, it := range items {
		r := row{
			ID:              it.ID,
			SourceSkill:     it.SourceSkill,
			Scope:           it.Scope,
			Status:          it.Status,
			Tainted:         it.Tainted,
			ArtifactOutcome: primaryArtifactOutcome(it, artByID),
			RelevanceScore:  it.RelevanceScore,
			Revision:        it.Revision,
			SignalFlags:     it.SignalFlags,
		}
		if !it.Tainted {
			r.Title = store.TruncateRunesWithSuffix(strings.TrimSpace(it.Title), 80, "...")
			r.DismissReason = store.TruncateRunesWithSuffix(strings.TrimSpace(it.DismissReason), 120, "...")
		}
		rows = append(rows, r)
	}
	encoded, _ := json.Marshal(rows)
	return "Grade each closed proactive brief below. Do NOT call any tools. Respond with STRICT JSON only matching:\n" +
		`{"grades":[{"id":"...","outcomeGrade":"high_value_completed|useful_info_only|partially_helpful|ignored_or_abandoned|user_corrected_or_rejected|false_positive_or_stale","failureStage":"none|mining|title_hook|timing|work_ahead|briefing"}]}` +
		"\nItems:\n" + string(encoded)
}

// ParseOutcomeGraderJSON extracts and strictly validates batched grader tuples from an LLM reply.
func ParseOutcomeGraderJSON(raw string) ([]GradedOutcomeEntry, bool) {
	txt := strings.TrimSpace(raw)
	if txt == "" {
		return nil, false
	}
	start := strings.Index(txt, "{")
	end := strings.LastIndex(txt, "}")
	if start < 0 || end <= start {
		return nil, false
	}
	var env struct {
		Grades []GradedOutcomeEntry `json:"grades"`
	}
	if err := json.Unmarshal([]byte(txt[start:end+1]), &env); err != nil || len(env.Grades) == 0 {
		return nil, false
	}
	var valid []GradedOutcomeEntry
	for _, g := range env.Grades {
		g.ID = strings.TrimSpace(g.ID)
		g.OutcomeGrade = strings.ToLower(strings.TrimSpace(g.OutcomeGrade))
		g.FailureStage = strings.ToLower(strings.TrimSpace(g.FailureStage))
		if g.ID == "" || !IsValidOutcomeGrade(g.OutcomeGrade) || !IsValidFailureStage(g.FailureStage) {
			continue
		}
		valid = append(valid, g)
	}
	return valid, len(valid) > 0
}

// DefaultLearnedWindowDays bounds outcome-grader calibration to a rolling 30-day window (RFC-0044).
const DefaultLearnedWindowDays = 30

// SuggestTightenOnlyLearnedRules derives conservative `Downrank:` / `Suppress:` candidates strictly
// from repeated negative-outcome (skill, scope) buckets with zero high_value_completed wins.
func SuggestTightenOnlyLearnedRules(items []outbox.OutboxItem) []string {
	return SuggestTightenOnlyLearnedRulesWindowed(items, 0, time.Time{})
}

// SuggestTightenOnlyLearnedRulesWindowed enforces a rolling lookback window (e.g. 30d) and requires
// passive `ignored`-driven `Downrank:` candidates to span >= 2 distinct ISO weeks so a single busy
// sprint cannot permanently silence a useful brief source (RFC-0044). Explicit negative feedback
// (`false_positive_or_stale` / `user_corrected_or_rejected`, >= 3 within window) still calibrates promptly.
func SuggestTightenOnlyLearnedRulesWindowed(items []outbox.OutboxItem, window time.Duration, now time.Time) []string {
	type bucket struct {
		falsePos int
		ignored  int
		wins     int
		isoWeeks map[string]bool
	}
	var cutoff time.Time
	if window > 0 {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		cutoff = now.Add(-window)
	}
	counts := make(map[string]*bucket)
	for _, it := range items {
		grade := strings.ToLower(strings.TrimSpace(it.OutcomeGrade))
		if grade == "" {
			continue
		}
		var closedTS time.Time
		if tsStr := itemClosedTS(it); tsStr != "" {
			if parsed, pErr := time.Parse(time.RFC3339, tsStr); pErr == nil {
				closedTS = parsed.UTC()
			}
		}
		if !cutoff.IsZero() && !closedTS.IsZero() && closedTS.Before(cutoff) {
			continue
		}
		key := strings.TrimSpace(it.SourceSkill)
		if sc := strings.TrimSpace(it.Scope); sc != "" && sc != "general" {
			key += ":" + sc
		}
		if key == "" {
			continue
		}
		b := counts[key]
		if b == nil {
			b = &bucket{isoWeeks: make(map[string]bool)}
			counts[key] = b
		}
		if !closedTS.IsZero() {
			yr, wk := closedTS.ISOWeek()
			b.isoWeeks[fmt.Sprintf("%04d-W%02d", yr, wk)] = true
		}
		switch grade {
		case OutcomeFalsePositiveOrStale, OutcomeUserCorrectedRejected:
			b.falsePos++
		case OutcomeIgnoredOrAbandoned:
			b.ignored++
		case OutcomeHighValueCompleted:
			b.wins++
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		b := counts[k]
		if b.wins > 0 {
			continue
		}
		var cand string
		if b.falsePos >= 3 {
			cand = fmt.Sprintf("Suppress: %s (auto-calibrated: %d false-positive/rejected, 0 completed)", k, b.falsePos)
		} else if b.falsePos+b.ignored >= 3 {
			// When windowed (production 30d path), require >= 2 distinct ISO weeks for passive-ignore Downrank.
			if cutoff.IsZero() || len(b.isoWeeks) >= 2 {
				cand = fmt.Sprintf("Downrank: %s (auto-calibrated: %d low-value outcomes, 0 completed)", k, b.falsePos+b.ignored)
			}
		}
		if cand != "" && proactive.ValidateLearnedRules(cand) == nil {
			out = append(out, cand)
		}
	}
	return out
}

// SummarizeGradedOutcomes computes 0-token graded brief + artifact verification stats for `hq rsi eval`.
func SummarizeGradedOutcomes(vaultDir string, since time.Duration, now time.Time) OutcomeGradeSummary {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var cutoff time.Time
	if since > 0 {
		cutoff = now.Add(-since)
	}
	sum := OutcomeGradeSummary{
		ByGrade:        make(map[string]int),
		ByFailureStage: make(map[string]int),
		Artifacts:      VerifyProposalArtifacts(vaultDir, since, now),
	}
	all, err := outbox.LoadAll(vaultDir)
	if err != nil || len(all) == 0 {
		return sum
	}
	var windowed []outbox.OutboxItem
	for _, it := range all {
		g := strings.ToLower(strings.TrimSpace(it.OutcomeGrade))
		if g == "" {
			continue
		}
		if !cutoff.IsZero() {
			if tsStr := itemClosedTS(it); tsStr != "" {
				if ts, pErr := time.Parse(time.RFC3339, tsStr); pErr == nil && ts.Before(cutoff) {
					continue
				}
			}
		}
		sum.GradedCount++
		sum.ByGrade[g]++
		if fs := strings.ToLower(strings.TrimSpace(it.FailureStage)); fs != "" {
			sum.ByFailureStage[fs]++
		}
		windowed = append(windowed, it)
	}
	sum.SuggestedLearnedRules = SuggestTightenOnlyLearnedRules(windowed)
	return sum
}

// GradeClosedBriefs runs at most one batched zero-tool grading call for up to 10 ungraded closed briefs,
// falls back deterministically when GateFn is nil or fails, persists OutcomeGrade/FailureStage under RankOutbox,
// and optionally appends suggested tighten-only lines to memory/rules/learned.md.
func GradeClosedBriefs(ctx context.Context, vaultDir string, opts GradeOptions, now time.Time) (GradeReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	artStats := VerifyProposalArtifacts(vaultDir, 30*24*time.Hour, now)
	candidates := CollectUngradedClosedBriefs(vaultDir, opts.MaxItems)
	rep := GradeReport{Artifacts: artStats}
	if len(candidates) == 0 {
		rep.Skipped = true
		return rep, nil
	}

	llmByID := make(map[string]GradedOutcomeEntry)
	if opts.GateFn != nil {
		prompt := BuildOutcomeGraderPrompt(candidates, artStats.ByProposalID)
		rawReply, gErr := opts.GateFn(ctx, prompt)
		if gErr != nil {
			rep.LLMError = gErr.Error()
		} else if parsed, ok := ParseOutcomeGraderJSON(rawReply); ok {
			rep.UsedLLM = true
			for _, e := range parsed {
				e.UsedLLM = true
				llmByID[e.ID] = e
			}
		} else {
			rep.LLMError = "unparseable grader JSON response"
		}
	}

	assigned := make(map[string]GradedOutcomeEntry, len(candidates))
	for _, it := range candidates {
		artOut := primaryArtifactOutcome(it, artStats.ByProposalID)
		if e, ok := llmByID[it.ID]; ok {
			e.ArtifactOutcome = artOut
			assigned[it.ID] = e
			rep.Entries = append(rep.Entries, e)
			continue
		}
		g, fs := DeterministicGradeOutcome(it, artStats.ByProposalID)
		e := GradedOutcomeEntry{
			ID:              it.ID,
			OutcomeGrade:    g,
			FailureStage:    fs,
			ArtifactOutcome: artOut,
		}
		assigned[it.ID] = e
		rep.Entries = append(rep.Entries, e)
	}

	nowStr := now.UTC().Format(time.RFC3339)
	if err := outbox.WithOutboxLock(vaultDir, func() error {
		all, lErr := outbox.LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		dirty := false
		for i := range all {
			if e, ok := assigned[all[i].ID]; ok && strings.TrimSpace(all[i].OutcomeGrade) == "" {
				all[i].OutcomeGrade = e.OutcomeGrade
				all[i].FailureStage = e.FailureStage
				all[i].UpdatedAt = nowStr
				dirty = true
			}
		}
		if !dirty {
			return nil
		}
		return outbox.SaveCanonicalUnlocked(vaultDir, all)
	}); err != nil {
		return rep, err
	}
	rep.GradedCount = len(rep.Entries)

	allAfter, _ := outbox.LoadAll(vaultDir)
	rep.SuggestedRules = SuggestTightenOnlyLearnedRulesWindowed(allAfter, DefaultLearnedWindowDays*24*time.Hour, now)
	if opts.ApplyLearnedRules && len(rep.SuggestedRules) > 0 {
		existing := proactive.LoadLearnedRules(vaultDir)
		var lines []string
		seen := make(map[string]bool)
		for _, ln := range strings.Split(existing, "\n") {
			tr := strings.TrimSpace(ln)
			if tr == "" {
				continue
			}
			lines = append(lines, tr)
			seen[strings.ToLower(tr)] = true
		}
		added := false
		for _, cand := range rep.SuggestedRules {
			if seen[strings.ToLower(cand)] {
				continue
			}
			lines = append(lines, cand)
			seen[strings.ToLower(cand)] = true
			added = true
		}
		if added {
			merged := strings.Join(lines, "\n") + "\n"
			if proactive.SetLearnedRules(vaultDir, merged) == nil {
				rep.AppliedLearnedRule = true
			}
		}
	}
	return rep, nil
}

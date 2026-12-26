package rsi

import (
	"crypto/sha256"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
)

// EvalSplitMetrics summarizes ground-truth reliability & token efficiency on one deterministic
// conversation partition (Selection or HeldOut).
type EvalSplitMetrics struct {
	Conversations         int     `json:"conversations"`
	Turns                 int     `json:"turns"`
	TotalErrors           int     `json:"totalErrors"`
	ErrorTurns            int     `json:"errorTurns,omitempty"`
	PreToolDenials        int     `json:"preToolDenials"`
	ErrorRatePer100Turns  float64 `json:"errorRatePer100Turns"`
	BinaryErrorRatePct    float64 `json:"binaryErrorRatePct,omitempty"`
	DenialRatePer100Turns float64 `json:"denialRatePer100Turns"`
	MeanTokensPerTurn     float64 `json:"meanTokensPerTurn"`
	MedianUncachedTokens  float64 `json:"medianUncachedTokens,omitempty"`
	MaxTokensPerSession   int64   `json:"maxTokensPerSession"`
	P95TokensPerSession   int64   `json:"p95TokensPerSession"`
	P99TokensPerSession   int64   `json:"p99TokensPerSession"`
	MaxTokensSessionID    string  `json:"maxTokensSessionId,omitempty"`
}

// MutationEvalDelta compares pre- vs. post-apply held-out telemetry for an applied RSI rule.
type MutationEvalDelta struct {
	RSIID                string  `json:"rsiId"`
	RuleID               string  `json:"ruleId,omitempty"`
	TargetSkill          string  `json:"targetSkill"`
	Status               string  `json:"status"`
	PreHeldOutTurns      int     `json:"preHeldOutTurns"`
	PostHeldOutTurns     int     `json:"postHeldOutTurns"`
	PreHeldOutErrPer100  float64 `json:"preHeldOutErrPer100"`
	PostHeldOutErrPer100 float64 `json:"postHeldOutErrPer100"`
	ErrDeltaPct          float64 `json:"errDeltaPct"`
	Regressed            bool    `json:"regressed"`
}

// EvalFunnelMetrics summarizes the RSI pipeline funnel state.
type EvalFunnelMetrics struct {
	ObservationsTotal  int `json:"observationsTotal"`
	ObservationsOpen   int `json:"observationsOpen"`
	HypothesesDraft    int `json:"hypothesesDraft"`
	HypothesesVerified int `json:"hypothesesVerified"`
	HypothesesProposed int `json:"hypothesesProposed"`
	CanariesActive     int `json:"canariesActive"`
	PromotedCount      int `json:"promotedCount"`
	RejectedCount      int `json:"rejectedCount"`
	RevertedCount      int `json:"revertedCount"`
}

// EvalReport is the deterministic, 0-token, held-out ratchet evaluation emitted by `hq rsi eval`.
type EvalReport struct {
	GeneratedAt    string              `json:"generatedAt"`
	Since          string              `json:"since"`
	Selection      EvalSplitMetrics    `json:"selection"`
	HeldOut        EvalSplitMetrics    `json:"heldOut"`
	Funnel         EvalFunnelMetrics   `json:"funnel"`
	MutationDeltas []MutationEvalDelta `json:"mutationDeltas,omitempty"`
	Regressions    []string            `json:"regressions,omitempty"`
	Advisories     int                 `json:"advisories"`
	Outcomes       OutcomeGradeSummary `json:"outcomes"`
}

// IsHeldOutConversation deterministically assigns 50% of conversations to the Held-Out split
// using SHA-256(lowercase(convID))[0] & 1 == 1 so selection vs. validation never leak across runs.
func IsHeldOutConversation(convID string) bool {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(convID))))
	return (sum[0] & 1) == 1
}

// Evaluate computes the deterministic 0-token held-out RSI evaluation report across journals,
// token observability telemetry, hypotheses, and archive records as of the current UTC clock.
func Evaluate(vaultDir string, since time.Duration) (*EvalReport, error) {
	return EvaluateAt(vaultDir, since, time.Now().UTC())
}

// EvaluateAt computes the deterministic 0-token held-out RSI evaluation report as of an
// explicit reference clock `now` (falling back to time.Now().UTC() when zero).
func EvaluateAt(vaultDir string, since time.Duration, now time.Time) (*EvalReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if since <= 0 {
		since = 14 * 24 * time.Hour
	}
	cutoff := now.Add(-since)

	var obsIdx *obs.ObsIndex
	if idx, err := obs.LoadOrRefreshIndex(vaultDir); err == nil && idx != nil {
		obsIdx = idx
	}

	vaultSkills := listInstalledVaultSkillSlugs(vaultDir)

	type turnSample struct {
		ts               time.Time
		convID           string
		heldOut          bool
		skill            string
		errors           int
		denials          int
		tokens           int64
		turnUncachedToks int64
		journalToks      int64
	}
	var samples []turnSample
	selConvs := make(map[string]int64)
	heldConvs := make(map[string]int64)

	taintChecker := taint.NewBatchChecker(vaultDir)
	taintCache := make(map[string]bool)
	isLedgerTainted := func(rawCID, normCID string) bool {
		if normCID == "" {
			return false
		}
		if v, ok := taintCache[normCID]; ok {
			return v
		}
		v := taintChecker.IsTainted(rawCID)
		taintCache[normCID] = v
		return v
	}
	taintedConvs := make(map[string]bool)

	var sel, held EvalSplitMetrics
	var selTokSum, heldTokSum int64
	var selTokTurns, heldTokTurns int
	var selUncached, heldUncached []int64

	_ = vault.WalkJournals(vaultDir, cutoff, true, func(_ string, rec vault.JournalRecord) bool {
		rawCID := strings.TrimSpace(rec.ConversationID)
		cid := strings.ToLower(rawCID)
		if cid == "" {
			return true
		}
		if taintedConvs[cid] || rec.TaintedSession || isLedgerTainted(rawCID, cid) {
			taintedConvs[cid] = true
			return true
		}
		ts, _ := time.Parse(time.RFC3339, rec.Timestamp)
		isHeld := IsHeldOutConversation(cid)
		errs := turnErrorCount(rec)
		toks := turnUncachedOrGrossTokens(rec, obsIdx)
		skill := ""
		if len(rec.InvokedSkills) > 0 {
			skill = rec.InvokedSkills[0]
		}
		if skill == "" {
			skill = inferSkillOrPkg(rec.UserPrompt+" "+rec.ResponseSummary, rec.FilesModified, vaultSkills)
		}
		samples = append(samples, turnSample{
			ts:               ts,
			convID:           cid,
			heldOut:          isHeld,
			skill:            skill,
			errors:           errs,
			denials:          rec.PreToolDenials,
			tokens:           toks,
			turnUncachedToks: rec.TurnUncachedTokens,
			journalToks:      journalTurnTokens(rec),
		})
		return true
	})

	// Evict any earlier untainted turns belonging to sessions marked tainted on a later turn.
	filteredSamples := samples[:0]
	for _, s := range samples {
		if taintedConvs[s.convID] {
			continue
		}
		filteredSamples = append(filteredSamples, s)
		if s.heldOut {
			heldConvs[s.convID] += s.journalToks
			held.Turns++
			held.TotalErrors += s.errors
			if s.errors > 0 {
				held.ErrorTurns++
			}
			held.PreToolDenials += s.denials
			if s.tokens > 0 {
				heldTokSum += s.tokens
				heldTokTurns++
			}
			if s.turnUncachedToks > 0 {
				heldUncached = append(heldUncached, s.turnUncachedToks)
			}
		} else {
			selConvs[s.convID] += s.journalToks
			sel.Turns++
			sel.TotalErrors += s.errors
			if s.errors > 0 {
				sel.ErrorTurns++
			}
			sel.PreToolDenials += s.denials
			if s.tokens > 0 {
				selTokSum += s.tokens
				selTokTurns++
			}
			if s.turnUncachedToks > 0 {
				selUncached = append(selUncached, s.turnUncachedToks)
			}
		}
	}
	samples = filteredSamples

	for cid := range selConvs {
		if wTok := conversationWindowGrossTokens(obsIdx, cid, cutoff); wTok > 0 {
			selConvs[cid] = wTok
		}
	}
	for cid := range heldConvs {
		if wTok := conversationWindowGrossTokens(obsIdx, cid, cutoff); wTok > 0 {
			heldConvs[cid] = wTok
		}
	}

	sel.Conversations = len(selConvs)
	held.Conversations = len(heldConvs)
	if sel.Turns > 0 {
		sel.ErrorRatePer100Turns = roundEval2(100.0 * float64(sel.TotalErrors) / float64(sel.Turns))
		sel.BinaryErrorRatePct = roundEval2(100.0 * float64(sel.ErrorTurns) / float64(sel.Turns))
		sel.DenialRatePer100Turns = roundEval2(100.0 * float64(sel.PreToolDenials) / float64(sel.Turns))
	}
	if selTokTurns > 0 {
		sel.MeanTokensPerTurn = roundEval2(float64(selTokSum) / float64(selTokTurns))
	}
	if len(selUncached) > 0 {
		sel.MedianUncachedTokens = roundEval2(medianInt64(selUncached))
	}
	if held.Turns > 0 {
		held.ErrorRatePer100Turns = roundEval2(100.0 * float64(held.TotalErrors) / float64(held.Turns))
		held.BinaryErrorRatePct = roundEval2(100.0 * float64(held.ErrorTurns) / float64(held.Turns))
		held.DenialRatePer100Turns = roundEval2(100.0 * float64(held.PreToolDenials) / float64(held.Turns))
	}
	if heldTokTurns > 0 {
		held.MeanTokensPerTurn = roundEval2(float64(heldTokSum) / float64(heldTokTurns))
	}
	if len(heldUncached) > 0 {
		held.MedianUncachedTokens = roundEval2(medianInt64(heldUncached))
	}
	populateSessionTokenTail(&sel, selConvs)
	populateSessionTokenTail(&held, heldConvs)

	// Funnel metrics
	obsList, _ := LoadObservations(vaultDir)
	hyps, _ := ListHypotheses(vaultDir)
	arch, _ := LoadArchive(vaultDir)

	var funnel EvalFunnelMetrics
	funnel.ObservationsTotal = len(obsList)
	for _, o := range obsList {
		if o.Status == "open" {
			funnel.ObservationsOpen++
		}
	}
	for _, h := range hyps {
		switch h.Status {
		case "draft":
			funnel.HypothesesDraft++
		case "verified":
			funnel.HypothesesVerified++
		case "proposed":
			funnel.HypothesesProposed++
		}
	}
	for _, a := range arch {
		switch a.Status {
		case "canary":
			funnel.CanariesActive++
		case "promoted":
			funnel.PromotedCount++
		case "rejected":
			funnel.RejectedCount++
		case "reverted":
			funnel.RevertedCount++
		}
	}

	// Pre- vs. Post-apply held-out directional regret evaluation for applied mutations
	var deltas []MutationEvalDelta
	var regressions []string
	for _, a := range arch {
		if a.Status != "canary" && a.Status != "promoted" {
			continue
		}
		appliedTS, err := time.Parse(time.RFC3339, a.AppliedAt)
		if err != nil {
			continue
		}
		skill := targetSkillFromFiles(a.TargetFiles)
		if skill == "" {
			continue
		}
		var preTurns, preErrs, postTurns, postErrs int
		for _, s := range samples {
			if !s.heldOut || s.skill != skill || s.ts.IsZero() {
				continue
			}
			if s.ts.Before(appliedTS) {
				preTurns++
				preErrs += s.errors
			} else {
				postTurns++
				postErrs += s.errors
			}
		}
		d := MutationEvalDelta{
			RSIID:            a.ID,
			RuleID:           a.RuleID,
			TargetSkill:      skill,
			Status:           a.Status,
			PreHeldOutTurns:  preTurns,
			PostHeldOutTurns: postTurns,
		}
		if preTurns > 0 {
			d.PreHeldOutErrPer100 = roundEval2(100.0 * float64(preErrs) / float64(preTurns))
		}
		if postTurns > 0 {
			d.PostHeldOutErrPer100 = roundEval2(100.0 * float64(postErrs) / float64(postTurns))
		}
		if preTurns >= 2 && postTurns >= 2 {
			if d.PreHeldOutErrPer100 > 0 {
				d.ErrDeltaPct = roundEval2(100.0 * (d.PostHeldOutErrPer100 - d.PreHeldOutErrPer100) / d.PreHeldOutErrPer100)
				if d.ErrDeltaPct > 25.0 {
					d.Regressed = true
				}
			} else if d.PostHeldOutErrPer100 > 25.0 {
				d.ErrDeltaPct = 100.0
				d.Regressed = true
			}
		}
		if d.Regressed {
			regressions = append(regressions, fmt.Sprintf("%s (%s): held-out error rate regressed %.1f -> %.1f per 100 turns (+%.1f%%)", a.ID, skill, d.PreHeldOutErrPer100, d.PostHeldOutErrPer100, d.ErrDeltaPct))
		}
		deltas = append(deltas, d)
	}

	return &EvalReport{
		GeneratedAt:    now.UTC().Format(time.RFC3339),
		Since:          cutoff.UTC().Format(time.RFC3339),
		Selection:      sel,
		HeldOut:        held,
		Funnel:         funnel,
		MutationDeltas: deltas,
		Regressions:    regressions,
		Advisories:     len(ListAdvisories(vaultDir)),
		Outcomes:       SummarizeGradedOutcomes(vaultDir, since, now),
	}, nil
}

func targetSkillFromFiles(targetFiles []string) string {
	for _, tf := range targetFiles {
		slash := strings.TrimPrefix(strings.TrimSpace(tf), "./")
		if strings.HasSuffix(slash, "/SKILL.md") {
			parts := strings.Split(slash, "/")
			if len(parts) >= 2 {
				return parts[len(parts)-2]
			}
		}
		if strings.HasPrefix(slash, "local/memory/rsi/rules/") && strings.HasSuffix(slash, ".md") {
			return strings.TrimSuffix(strings.TrimPrefix(slash, "local/memory/rsi/rules/"), ".md")
		}
	}
	return ""
}

func roundEval2(v float64) float64 {
	return math.Round(v*100) / 100
}

func journalTurnTokens(rec vault.JournalRecord) int64 {
	if rec.TurnGrossTokens > 0 {
		return rec.TurnGrossTokens
	}
	if rec.TurnUncachedTokens > 0 {
		return rec.TurnUncachedTokens
	}
	return 0
}

func conversationWindowGrossTokens(obsIdx *obs.ObsIndex, normCID string, cutoff time.Time) int64 {
	if obsIdx == nil || normCID == "" {
		return 0
	}
	cm, ok := obsIdx.Conversations[normCID]
	if !ok {
		return 0
	}
	var sum int64
	for _, t := range cm.Turns {
		ts := obs.TurnEffectiveTime(t)
		if !cutoff.IsZero() && (ts.IsZero() || ts.Before(cutoff)) {
			continue
		}
		tok := t.GrossTokens
		if tok <= 0 {
			tok = t.InputTokens + t.CacheReadTokens + t.OutputTokens
		}
		if tok > 0 {
			sum += tok
		}
	}
	return sum
}

func populateSessionTokenTail(m *EvalSplitMetrics, convTokens map[string]int64) {
	if len(convTokens) == 0 {
		return
	}
	totals := make([]int64, 0, len(convTokens))
	var maxTok int64
	var maxCID string
	for cid, toks := range convTokens {
		if toks < 0 {
			toks = 0
		}
		totals = append(totals, toks)
		if toks > 0 && (toks > maxTok || (toks == maxTok && (maxCID == "" || cid < maxCID))) {
			maxTok = toks
			maxCID = cid
		}
	}
	if maxTok <= 0 {
		return
	}
	slices.Sort(totals)
	m.MaxTokensPerSession = maxTok
	m.MaxTokensSessionID = maxCID
	m.P95TokensPerSession = nearestRankPercentile(totals, 95)
	m.P99TokensPerSession = nearestRankPercentile(totals, 99)
}

func nearestRankPercentile(sorted []int64, p int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int((int64(p)*int64(len(sorted))+99)/100 - 1)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

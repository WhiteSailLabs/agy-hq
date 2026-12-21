package rsi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/vault"
)

// SessionReceipt points the user to a concrete past conversation illustrating a recurring pain cluster.
type SessionReceipt struct {
	ConversationID string `json:"conversationId"`
	Date           string `json:"date"`
	Title          string `json:"title"`
	Summary        string `json:"summary"`
}

// EvolutionPacket is a decision-grade, replay-verified bi-weekly upgrade proposal (RFC-0044 §3.4.A).
// EvolutionPackets are rendered in `Ops -> Evolution` and NEVER enter `Needs Me -> SIGN`.
type EvolutionPacket struct {
	ID                  string           `json:"id"`
	PeriodID            string           `json:"periodId,omitempty"`
	ClusterKey          string           `json:"clusterKey"`
	Surface             string           `json:"surface"`
	Substrate           string           `json:"substrate"` // cli_harness_fix | compile_script | routing_config | skill_refactor | prompt_rule
	Title               string           `json:"title"`
	Persistence         PersistenceProof `json:"persistence"`
	SessionReceipts     []SessionReceipt `json:"sessionReceipts,omitempty"`
	RootCauseSummary    string           `json:"rootCauseSummary"`
	BeforeAfterSummary  string           `json:"beforeAfterSummary"`
	BlastRadius         string           `json:"blastRadius"`
	UnifiedDiffPreview  string           `json:"unifiedDiffPreview,omitempty"`
	TargetFiles         []string         `json:"targetFiles,omitempty"`
	SourceFingerprints  []string         `json:"sourceFingerprints,omitempty"`
	ProposedRuleID      string           `json:"proposedRuleId,omitempty"`
	ProposedRuleBlock   string           `json:"proposedRuleBlock,omitempty"`
	ReplayScorecard     ReplayScorecard  `json:"replayScorecard"`
	StabilityCommitment string           `json:"stabilityCommitment"`
	SpawnPrompt         string           `json:"spawnPrompt,omitempty"`
	Status              string           `json:"status"` // shadow_ready | pending | adopted | watching | dismissed | undone
	CreatedAt           string           `json:"createdAt"`
	DecidedAt           string           `json:"decidedAt,omitempty"`
	AdoptedArchiveID    string           `json:"adoptedArchiveId,omitempty"`
	WatchUntil          string           `json:"watchUntil,omitempty"`
	DismissReason       string           `json:"dismissReason,omitempty"`
}

// EvolutionBrief bundles 0–3 bi-weekly EvolutionPackets plus post-adoption LongitudinalScorecards.
type EvolutionBrief struct {
	PeriodID    string                  `json:"periodId"`
	PublishedAt string                  `json:"publishedAt"`
	CadenceDays int                     `json:"cadenceDays"`
	Packets     []EvolutionPacket       `json:"packets"`
	Scorecards  []LongitudinalScorecard `json:"scorecards,omitempty"`
}

// EvolutionCursor tracks the 3-clock multi-horizon state in `<vault>/memory/rsi/evolution_cursor.json`.
type EvolutionCursor struct {
	LastDailyHygieneAt     string `json:"lastDailyHygieneAt,omitempty"`
	LastWeeklyShadowAt     string `json:"lastWeeklyShadowAt,omitempty"`
	LastBiWeeklyPublishAt  string `json:"lastBiWeeklyPublishAt,omitempty"`
	LastPublishedPeriodID  string `json:"lastPublishedPeriodId,omitempty"`
	LastPublishedCount     int    `json:"lastPublishedCount"`
	WeeklyGateCallsUsed    int    `json:"weeklyGateCallsUsed"`
	WeeklyGateCallsISOWeek string `json:"weeklyGateCallsIsoWeek,omitempty"`
	LastError              string `json:"lastError,omitempty"`
}

// ShadowRunReport summarizes a Clock 2 weekly shadow filter + offline paired replay pass.
type ShadowRunReport struct {
	RunAt            string   `json:"runAt"`
	Skipped          bool     `json:"skipped,omitempty"`
	SkipReason       string   `json:"skipReason,omitempty"`
	ScannedOpen      int      `json:"scannedOpen"`
	QualifiedCount   int      `json:"qualifiedCount"`
	ReplayedCount    int      `json:"replayedCount"`
	AdmittedIDs      []string `json:"admittedIds,omitempty"`
	DroppedShadowIDs []string `json:"droppedShadowIds,omitempty"`
	GateCallsUsed    int      `json:"gateCallsUsed"`
}

// EvolutionTickReport summarizes one host-daemon multi-horizon scheduler tick.
type EvolutionTickReport struct {
	DailyHygieneRan   bool             `json:"dailyHygieneRan"`
	ShutoffsTriggered int              `json:"shutoffsTriggered,omitempty"`
	WeeklyShadowRan   bool             `json:"weeklyShadowRan"`
	ShadowReport      *ShadowRunReport `json:"shadowReport,omitempty"`
	BiWeeklyPublished bool             `json:"biWeeklyPublished"`
	PublishedPeriodID string           `json:"publishedPeriodId,omitempty"`
	PublishedPackets  int              `json:"publishedPackets,omitempty"`
}

// AdoptEvolutionResult describes the result of adopting an EvolutionPacket.
type AdoptEvolutionResult struct {
	Packet       EvolutionPacket  `json:"packet"`
	Archive      RSIArchiveRecord `json:"archive"`
	AppliedMode  string           `json:"appliedMode"` // "spawn_task" | "vault_overlay_applied"
	SpawnSlug    string           `json:"spawnSlug,omitempty"`
	SpawnPrompt  string           `json:"spawnPrompt,omitempty"`
	TargetFile   string           `json:"targetFile,omitempty"`
	SnapshotUsed bool             `json:"snapshotUsed,omitempty"`
}

// EvolutionDir returns `<vault>/memory/rsi/evolution`.
func EvolutionDir(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "rsi", "evolution")
}

// EvolutionCursorPath returns `<vault>/memory/rsi/evolution_cursor.json`.
func EvolutionCursorPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "rsi", "evolution_cursor.json")
}

func shadowQueuePath(vaultDir string) string {
	return filepath.Join(EvolutionDir(vaultDir), "shadow_queue.json")
}

// LoadEvolutionCursor reads `evolution_cursor.json` cleanly (defaulting to empty cursor if missing).
func LoadEvolutionCursor(vaultDir string) EvolutionCursor {
	cur, err := store.ReadJSONOrDefault(EvolutionCursorPath(vaultDir), func() EvolutionCursor {
		return EvolutionCursor{}
	})
	if err != nil {
		return EvolutionCursor{}
	}
	return cur
}

// SaveEvolutionCursor atomically persists `evolution_cursor.json` under store.RankMemory.
func SaveEvolutionCursor(vaultDir string, cur EvolutionCursor) error {
	return withRSILock(vaultDir, func() error {
		return store.WriteJSONAtomic(EvolutionCursorPath(vaultDir), cur, 0o600)
	})
}

func loadShadowQueue(vaultDir string) []EvolutionPacket {
	q, err := store.ReadJSONOrDefault(shadowQueuePath(vaultDir), func() []EvolutionPacket {
		return nil
	})
	if err != nil {
		return nil
	}
	return q
}

func saveShadowQueue(vaultDir string, q []EvolutionPacket) error {
	return withRSILock(vaultDir, func() error {
		return store.WriteJSONAtomic(shadowQueuePath(vaultDir), q, 0o600)
	})
}

// ListEvolutionBriefs returns all published bi-weekly briefs sorted newest-first.
func ListEvolutionBriefs(vaultDir string) ([]EvolutionBrief, error) {
	dir := EvolutionDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []EvolutionBrief
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || e.Name() == "shadow_queue.json" {
			continue
		}
		b, rErr := store.ReadJSONOrDefault(filepath.Join(dir, e.Name()), func() EvolutionBrief { return EvolutionBrief{} })
		if rErr == nil && b.PeriodID != "" {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PeriodID != out[j].PeriodID {
			return out[i].PeriodID > out[j].PeriodID
		}
		return out[i].PublishedAt > out[j].PublishedAt
	})
	return out, nil
}

// LatestEvolutionBrief returns the most recent published EvolutionBrief (or nil if none exist).
func LatestEvolutionBrief(vaultDir string) (*EvolutionBrief, error) {
	briefs, err := ListEvolutionBriefs(vaultDir)
	if err != nil || len(briefs) == 0 {
		return nil, err
	}
	cp := briefs[0]
	return &cp, nil
}

// ListEvolutionPackets returns all packets across published briefs (newest-first), plus shadow_ready items if includeShadow is true.
func ListEvolutionPackets(vaultDir string, includeShadow bool) ([]EvolutionPacket, error) {
	briefs, err := ListEvolutionBriefs(vaultDir)
	if err != nil {
		return nil, err
	}
	var out []EvolutionPacket
	seen := make(map[string]bool)
	for _, b := range briefs {
		for _, p := range b.Packets {
			if p.ID != "" && !seen[p.ID] {
				seen[p.ID] = true
				out = append(out, p)
			}
		}
	}
	if includeShadow {
		for _, p := range loadShadowQueue(vaultDir) {
			if p.ID != "" && !seen[p.ID] {
				seen[p.ID] = true
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// RunWeeklyShadowReplay executes Clock 2: filters open observations through the multi-week
// persistence low-pass gate, routes survivors to the most durable structural substrate, runs
// offline paired counterfactual replay (drift == 0), and queues passing candidates in shadow_queue.json.
func RunWeeklyShadowReplay(
	ctx context.Context,
	rootDir, vaultDir string,
	gateFn ReplayGateFunc,
	now time.Time,
) (*ShadowRunReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cfg := LoadGovernanceConfig(vaultDir)
	rep := &ShadowRunReport{RunAt: now.UTC().Format(time.RFC3339)}
	if cfg.GovernanceMode == ModeDisabled {
		rep.Skipped = true
		rep.SkipReason = "rsi.governance_mode is disabled"
		return rep, nil
	}

	cur := LoadEvolutionCursor(vaultDir)
	yr, wk := now.UTC().ISOWeek()
	isoWeek := fmt.Sprintf("%04d-W%02d", yr, wk)
	if cur.WeeklyGateCallsISOWeek != isoWeek {
		cur.WeeklyGateCallsISOWeek = isoWeek
		cur.WeeklyGateCallsUsed = 0
	}

	obsList, err := LoadObservations(vaultDir)
	if err != nil {
		return rep, err
	}
	arch, _ := LoadArchive(vaultDir)
	existingPackets, _ := ListEvolutionPackets(vaultDir, true)
	activeClusters := make(map[string]bool)
	for _, p := range existingPackets {
		if p.Status == "shadow_ready" || p.Status == "pending" || p.Status == "adopted" {
			activeClusters[p.ClusterKey] = true
		}
		if p.Status == "watching" && p.WatchUntil != "" {
			if until, pErr := time.Parse(time.RFC3339, p.WatchUntil); pErr == nil && until.After(now) {
				activeClusters[p.ClusterKey] = true
			}
		}
	}

	type scoredCluster struct {
		ev        FrictionEvent
		proof     PersistenceProof
		substrate string
		surface   string
		rank      int
		score     int64
	}
	var qualified []scoredCluster
	for _, ev := range obsList {
		if ev.Status != "open" {
			continue
		}
		rep.ScannedOpen++
		ck := CanonicalClusterKey(ev)
		if activeClusters[ck] {
			continue
		}
		ok, proof, _ := QualifiesForShadowReplay(vaultDir, ev, cfg, arch, now)
		if !ok {
			continue
		}
		sub, surf, rank := ClassifyEvolutionSubstrate(vaultDir, ev)
		// Prompt rules require actively installed target skills; never queue phantom skills.
		if (sub == SubstratePromptRule || sub == SubstrateSkillRefactor) && !IsInstalledOrActiveSkill(vaultDir, ev.SkillOrPkg) {
			sub = SubstrateCLIHarnessFix
			surf = "cli:" + strings.TrimSpace(ev.ToolName)
			rank = 1
		}
		weeks := int64(proof.DistinctISOWeeks)
		if weeks < 1 {
			weeks = 1
		}
		qualified = append(qualified, scoredCluster{
			ev:        ev,
			proof:     proof,
			substrate: sub,
			surface:   surf,
			rank:      rank,
			score:     ev.ImpactScore * weeks,
		})
	}
	rep.QualifiedCount = len(qualified)

	sort.SliceStable(qualified, func(i, j int) bool {
		if qualified[i].rank != qualified[j].rank {
			return qualified[i].rank < qualified[j].rank
		}
		if qualified[i].score != qualified[j].score {
			return qualified[i].score > qualified[j].score
		}
		return qualified[i].ev.ID < qualified[j].ev.ID
	})

	queue := loadShadowQueue(vaultDir)
	tasksByConv := make(map[string]kernel.ActiveTask)
	if tasks, tErr := kernel.ListTasks(vaultDir); tErr == nil {
		for _, t := range tasks {
			if t.ConversationID != "" {
				tasksByConv[t.ConversationID] = t
			}
		}
	}

	maxCands := cfg.WeeklyReplayMaxCandidates
	if maxCands <= 0 {
		maxCands = 2
	}

	for _, sc := range qualified {
		if rep.ReplayedCount >= maxCands {
			break
		}
		if cfg.WeeklyReplayMaxGateCalls > 0 && cur.WeeklyGateCallsUsed >= cfg.WeeklyReplayMaxGateCalls {
			break
		}

		pkt, cand := buildCandidateEvolutionPacket(rootDir, vaultDir, sc.ev, sc.proof, sc.substrate, sc.surface, cfg, tasksByConv, now)
		scorecard, rErr := RunOfflinePairedReplay(ctx, rootDir, vaultDir, cand, cfg, gateFn, now)
		rep.ReplayedCount++
		rep.GateCallsUsed += scorecard.GateCallsUsed
		cur.WeeklyGateCallsUsed += scorecard.GateCallsUsed

		if rErr != nil {
			cur.LastError = rErr.Error()
			rep.DroppedShadowIDs = append(rep.DroppedShadowIDs, pkt.ID)
			continue
		}
		if !scorecard.Passed {
			rep.DroppedShadowIDs = append(rep.DroppedShadowIDs, pkt.ID)
			continue
		}
		pkt.ReplayScorecard = scorecard
		pkt.Status = "shadow_ready"
		queue = append(queue, pkt)
		rep.AdmittedIDs = append(rep.AdmittedIDs, pkt.ID)
		activeClusters[pkt.ClusterKey] = true
	}

	if err := saveShadowQueue(vaultDir, queue); err != nil {
		return rep, err
	}
	cur.LastWeeklyShadowAt = now.UTC().Format(time.RFC3339)
	if len(rep.AdmittedIDs) > 0 || rep.ReplayedCount == 0 {
		cur.LastError = ""
	}
	_ = SaveEvolutionCursor(vaultDir, cur)
	return rep, nil
}

func buildCandidateEvolutionPacket(
	rootDir, vaultDir string,
	ev FrictionEvent,
	proof PersistenceProof,
	substrate, surface string,
	cfg GovernanceConfig,
	tasksByConv map[string]kernel.ActiveTask,
	now time.Time,
) (EvolutionPacket, ReplayCandidate) {
	ck := CanonicalClusterKey(ev)
	hSum := sha256.Sum256([]byte(ck))
	shortID := hex.EncodeToString(hSum[:])[:8]
	pktID := fmt.Sprintf("evo-%s-%s", now.UTC().Format("20060102"), shortID)

	receipts := collectSessionReceipts(vaultDir, ev, tasksByConv, 3)

	var targetFiles []string
	var proposedRuleID, proposedRuleBlock, diffPreview, beforeAfter, blastRadius, spawnPrompt string
	var hyp *RSIHypothesis
	skill := strings.TrimSpace(ev.SkillOrPkg)

	switch substrate {
	case SubstratePromptRule:
		if relTgt, absTgt, _, rErr := ResolveTier1Target(vaultDir, skill); rErr == nil {
			targetFiles = []string{relTgt}
			proposedRuleID = fmt.Sprintf("rsi-rule-%s-%s", sanitizeBranchToken(skill), shortID[:6])
			guidance := sanitizePIIForTrackedSkill(rootDir, ev.RecoveryAction)
			if len(guidance) < minRuleBodyChars {
				guidance = fmt.Sprintf("Prevent recurring `%s` failure on `%s` by validating preconditions before invoking `%s`.", ev.ToolName, skill, ev.ToolName)
			}
			proposedRuleBlock = fmt.Sprintf(
				"<!-- rsi:rule id=%q source=%q model_scope=%q added=%q helpful=\"0\" harmful=\"0\" -->\n- **[Learned Rule]:** %s",
				proposedRuleID, ev.ID, "all", now.UTC().Format("2006-01-02"), guidance,
			)
			beforeContent, _ := EnsureOverlaySkeletonContent(absTgt, relTgt)
			if afterContent, aErr := ApplyACEDelta(beforeContent, ACEDeltaOp{
				Op: "add_skill_rule", RuleID: proposedRuleID, Section: LearnedRulesHeading, Content: proposedRuleBlock, ModelScope: "all",
			}); aErr == nil {
				diffPreview = BuildUnifiedDiff(relTgt, beforeContent, afterContent)
			}
			hyp = &RSIHypothesis{
				ID:                 pktID,
				ClusterKey:         ck,
				ObservationIDs:     []string{ev.ID},
				SourceFingerprints: []string{ev.Fingerprint},
				Ring:               Ring2SkillTrigger,
				TargetFiles:        targetFiles,
				DeltaOp:            &ACEDeltaOp{Op: "add_skill_rule", RuleID: proposedRuleID, Section: LearnedRulesHeading, Content: proposedRuleBlock},
				ProposedDiff:       diffPreview,
				Tier:               "personal",
			}
			beforeAfter = fmt.Sprintf("Before: `%s` repeatedly hits `%s`. After: adds one bounded directive in `%s`.", skill, scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 120), relTgt)
			blastRadius = fmt.Sprintf("Only affects `%s` (~%d occurrences across %d weeks). Front Desk, approvals, and all other skills untouched.", relTgt, proof.TotalOccurrences, proof.DistinctISOWeeks)
		}
	case SubstrateSkillRefactor:
		if relTgt, _, _, rErr := ResolveTier1Target(vaultDir, skill); rErr == nil {
			targetFiles = []string{relTgt}
		}
		beforeAfter = fmt.Sprintf("Before: `%s` workflow incurs repeated `%s` friction (%dx across %d weeks). After: structurally simplify `%s` to eliminate the failure path.", skill, scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 100), proof.TotalOccurrences, proof.DistinctISOWeeks, skill)
		blastRadius = fmt.Sprintf("Scoped to installed skill `%s` (`%s`). Spawns an isolated worktree PR for normal review; Front Desk and approvals untouched.", skill, strings.Join(targetFiles, ", "))
		spawnPrompt = fmt.Sprintf("Refactor installed skill %q to structurally eliminate recurring multi-week friction %s (%d convs across %d weeks): %s. Verify against frozen failure traces and keep all existing skill contracts green.", skill, ev.ID, proof.DistinctConvs, proof.DistinctISOWeeks, scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 160))
	case SubstrateCompileScript:
		beforeAfter = fmt.Sprintf("Before: agent spends ~%d wasted steps repeating `%s` manually. After: compile into a single deterministic helper command/script.", ev.WastedSteps, scrubBoundReplayText(vaultDir, ev.CommandPattern, 100))
		blastRadius = fmt.Sprintf("Adds one isolated deterministic helper for `%s`. Zero changes to existing prompts, approvals, or Ring-0 hooks.", surface)
		spawnPrompt = fmt.Sprintf("Compile recurring multi-week workflow friction %s (%dx across %d weeks, surface=%s) into a deterministic helper script or CLI subcommand with unit tests: %s.", ev.ID, proof.TotalOccurrences, proof.DistinctISOWeeks, surface, scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 160))
	case SubstrateRoutingConfig:
		beforeAfter = fmt.Sprintf("Before: recurring `%s` friction on `%s` (%dx across %d weeks). After: tune routing/config thresholds cleanly in `<vault>/config.yaml`.", ev.Category, surface, proof.TotalOccurrences, proof.DistinctISOWeeks)
		blastRadius = fmt.Sprintf("Scoped strictly to `%s` config parameters; zero changes to code, skills, or approval rules.", surface)
		spawnPrompt = fmt.Sprintf("Tune configuration/routing for recurring multi-week observation %s (surface=%s, %dx across %d weeks): %s.", ev.ID, surface, proof.TotalOccurrences, proof.DistinctISOWeeks, scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 160))
	default: // SubstrateCLIHarnessFix
		beforeAfter = fmt.Sprintf("Before: recurring `%s` tool/CLI failure on `%s` (%dx across %d weeks). After: fix root cause deterministically in Go + add regression unit test.", ev.ToolName, surface, proof.TotalOccurrences, proof.DistinctISOWeeks)
		blastRadius = fmt.Sprintf("Targeted Ring-1 Go fix + unit test in `%s` via isolated worktree PR. Zero prompt rules added; Ring-0 TCB untouched.", surface)
		spawnPrompt = fmt.Sprintf("Investigate and fix recurring multi-week friction %s (surface=%s, %d convs across %d weeks, tool=%s): %s. Include a deterministic regression test.", ev.ID, surface, proof.DistinctConvs, proof.DistinctISOWeeks, ev.ToolName, scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 160))
	}

	title := fmt.Sprintf("[%s] Resolve recurring %s friction on %s (%dx / %dw)", substrateLabel(substrate), ev.ToolName, surface, proof.TotalOccurrences, proof.DistinctISOWeeks)
	stability := fmt.Sprintf("Locked for %dd burn-in & surface cooldown (max 1 change/surface/%dd; zero nightly metric flip-flopping). Evaluated in next Evolution Brief via causal recurrence + DiD scorecard; 1-click Undo + %dd freeze anytime.",
		cfg.SurfaceCooldownDays, cfg.SurfaceCooldownDays, cfg.PostRevertFreezeDays)

	pkt := EvolutionPacket{
		ID:                  pktID,
		ClusterKey:          ck,
		Surface:             surface,
		Substrate:           substrate,
		Title:               title,
		Persistence:         proof,
		SessionReceipts:     receipts,
		RootCauseSummary:    scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 240),
		BeforeAfterSummary:  beforeAfter,
		BlastRadius:         blastRadius,
		UnifiedDiffPreview:  diffPreview,
		TargetFiles:         targetFiles,
		SourceFingerprints:  []string{ev.Fingerprint},
		ProposedRuleID:      proposedRuleID,
		ProposedRuleBlock:   proposedRuleBlock,
		StabilityCommitment: stability,
		SpawnPrompt:         spawnPrompt,
		Status:              "shadow_ready",
		CreatedAt:           now.UTC().Format(time.RFC3339),
	}

	cand := ReplayCandidate{
		ID:             pktID,
		ClusterKey:     ck,
		Surface:        surface,
		Substrate:      substrate,
		Title:          title,
		RootCause:      pkt.RootCauseSummary,
		ProposedChange: beforeAfter + "\n" + diffPreview,
		TargetFiles:    targetFiles,
		Observation:    ev,
		Hypothesis:     hyp,
	}
	return pkt, cand
}

func substrateLabel(sub string) string {
	switch sub {
	case SubstrateCLIHarnessFix:
		return "CLI/Harness Fix"
	case SubstrateCompileScript:
		return "Compile Script"
	case SubstrateRoutingConfig:
		return "Routing/Config"
	case SubstrateSkillRefactor:
		return "Skill Refactor"
	case SubstratePromptRule:
		return "Prompt Rule — Last Resort"
	default:
		return sub
	}
}

func collectSessionReceipts(vaultDir string, ev FrictionEvent, tasksByConv map[string]kernel.ActiveTask, maxReceipts int) []SessionReceipt {
	if maxReceipts <= 0 {
		maxReceipts = 3
	}
	convSet := make(map[string]bool, len(ev.ConversationIDs))
	for _, cid := range ev.ConversationIDs {
		if cid != "" {
			convSet[cid] = true
		}
	}
	var out []SessionReceipt
	seen := make(map[string]bool)
	_ = vault.WalkJournals(vaultDir, time.Time{}, true, func(_ string, rec vault.JournalRecord) bool {
		if len(out) >= maxReceipts {
			return false
		}
		if rec.TaintedSession || !convSet[rec.ConversationID] || seen[rec.ConversationID] {
			return true
		}
		seen[rec.ConversationID] = true
		title := rec.ConversationID
		if len(title) > 12 {
			title = "conv:" + title[:8]
		}
		if t, ok := tasksByConv[rec.ConversationID]; ok && strings.TrimSpace(t.Title) != "" {
			title = scrubBoundReplayText(vaultDir, t.Title, 80)
		}
		summary := scrubBoundReplayText(vaultDir, rec.UserPrompt, 120)
		if summary == "" {
			summary = scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 120)
		}
		out = append(out, SessionReceipt{
			ConversationID: rec.ConversationID,
			Date:           utcDateFromTS(rec.Timestamp),
			Title:          title,
			Summary:        summary,
		})
		return true
	})
	for _, cid := range ev.ConversationIDs {
		if len(out) >= maxReceipts {
			break
		}
		if cid == "" || seen[cid] {
			continue
		}
		seen[cid] = true
		out = append(out, SessionReceipt{
			ConversationID: cid,
			Date:           utcDateFromTS(ev.LastSeenAt),
			Title:          "conv:" + cid[:min(8, len(cid))],
			Summary:        scrubBoundReplayText(vaultDir, ev.ErrorExcerpt, 120),
		})
	}
	return out
}

// PublishBiWeeklyEvolutionBrief executes Clock 3: promotes up to 0–3 replay-verified shadow packets
// into a bi-weekly EvolutionBrief in `<vault>/memory/rsi/evolution/<YYYY-MM-DD>.json`, attaches
// observation-only LongitudinalScorecards, and emits at most 1 calm `LATER -> Briefings` pointer
// (never touching `SIGN` or `Counts.N`). Zero-item periods stay completely silent.
func PublishBiWeeklyEvolutionBrief(rootDir, vaultDir string, now time.Time, force bool) (*EvolutionBrief, bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cfg := LoadGovernanceConfig(vaultDir)
	if cfg.GovernanceMode == ModeDisabled {
		return nil, false, nil
	}
	cur := LoadEvolutionCursor(vaultDir)
	cadence := time.Duration(cfg.EvolutionCadenceDays) * 24 * time.Hour
	if cadence <= 0 {
		cadence = 14 * 24 * time.Hour
	}
	if !force && cur.LastBiWeeklyPublishAt != "" {
		if lastPub, err := time.Parse(time.RFC3339, cur.LastBiWeeklyPublishAt); err == nil && now.Sub(lastPub) < cadence {
			return nil, false, nil
		}
	}

	arch, _ := LoadArchive(vaultDir)
	queue := loadShadowQueue(vaultDir)
	periodID := now.UTC().Format("2006-01-02")

	var eligible []EvolutionPacket
	var remaining []EvolutionPacket
	usedSurfaces := make(map[string]bool)
	maxPkts := cfg.EvolutionMaxPackets
	if maxPkts <= 0 {
		maxPkts = 3
	}

	sort.SliceStable(queue, func(i, j int) bool {
		ri := SubstrateDurabilityRank(queue[i].Substrate)
		rj := SubstrateDurabilityRank(queue[j].Substrate)
		if ri != rj {
			return ri < rj
		}
		return queue[i].ReplayScorecard.EstTurnsSavedPerWeek > queue[j].ReplayScorecard.EstTurnsSavedPerWeek
	})

	for _, pkt := range queue {
		if pkt.Status != "shadow_ready" || !pkt.ReplayScorecard.Passed {
			continue
		}
		if locked, _ := IsSurfaceInCooldown(arch, pkt.Surface, now); locked {
			remaining = append(remaining, pkt)
			continue
		}
		if tomb, _ := IsClusterTombstoned(arch, FrictionEvent{Fingerprint: firstSliceElem(pkt.SourceFingerprints), SkillOrPkg: pkt.Surface}); tomb {
			continue
		}
		if len(eligible) >= maxPkts || usedSurfaces[strings.ToLower(pkt.Surface)] {
			remaining = append(remaining, pkt)
			continue
		}
		pkt.PeriodID = periodID
		pkt.Status = "pending"
		usedSurfaces[strings.ToLower(pkt.Surface)] = true
		eligible = append(eligible, pkt)
	}

	// Build longitudinal DiD scorecards for active adopted archive records.
	var scorecards []LongitudinalScorecard
	for _, r := range arch {
		if r.Status == "canary" || r.Status == "promoted" {
			scorecards = append(scorecards, ComputeLongitudinalScorecard(vaultDir, r, now))
		}
	}

	brief := &EvolutionBrief{
		PeriodID:    periodID,
		PublishedAt: now.UTC().Format(time.RFC3339),
		CadenceDays: cfg.EvolutionCadenceDays,
		Packets:     eligible,
		Scorecards:  scorecards,
	}

	if err := withRSILock(vaultDir, func() error {
		if err := os.MkdirAll(EvolutionDir(vaultDir), 0o700); err != nil {
			return err
		}
		if len(eligible) > 0 || len(scorecards) > 0 {
			if err := store.WriteJSONAtomic(filepath.Join(EvolutionDir(vaultDir), periodID+".json"), brief, 0o600); err != nil {
				return err
			}
		}
		return store.WriteJSONAtomic(shadowQueuePath(vaultDir), remaining, 0o600)
	}); err != nil {
		return nil, false, err
	}

	cur.LastBiWeeklyPublishAt = now.UTC().Format(time.RFC3339)
	cur.LastPublishedPeriodID = periodID
	cur.LastPublishedCount = len(eligible)
	_ = SaveEvolutionCursor(vaultDir, cur)

	// Zero-chatter rule: emit 1 calm LATER -> Briefings pointer ONLY when >= 1 packet cleared replay;
	// emitted strictly AFTER releasing store.RankMemory so RankMemory (78) never nests RankOutbox (60).
	if len(eligible) > 0 {
		var titles []string
		for _, p := range eligible {
			titles = append(titles, p.Title)
		}
		_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
			SourceSkill: "rsi-evolution",
			Scope:       "rsi",
			Tier:        outbox.TierBriefRollup,
			Title:       fmt.Sprintf("Bi-Weekly Evolution Brief (%s): %d replay-verified upgrade(s)", periodID, len(eligible)),
			Summary:     fmt.Sprintf("Review in Ops -> Evolution (zero SIGN items): %s", strings.Join(titles, " · ")),
			IncidentKey: "rsi-evo:" + periodID,
		}, now)
	}

	_ = rootDir
	return brief, true, nil
}

// RunScheduledEvolutionTick executes due Clock 1/2/3 tasks inside the host daemon.
// Sub-millisecond no-op when cursors are not due.
func RunScheduledEvolutionTick(ctx context.Context, rootDir, vaultDir string, gateFn ReplayGateFunc, now time.Time) (EvolutionTickReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var rep EvolutionTickReport
	cfg := LoadGovernanceConfig(vaultDir)
	if cfg.GovernanceMode != ModeMultiHorizonEvolution {
		return rep, nil
	}
	cur := LoadEvolutionCursor(vaultDir)

	// Clock 1: Daily hygiene (hard-breakage shutoff + compaction) once per 24h.
	dailyDue := cur.LastDailyHygieneAt == ""
	if !dailyDue {
		if ts, err := time.Parse(time.RFC3339, cur.LastDailyHygieneAt); err == nil && now.Sub(ts) >= 24*time.Hour {
			dailyDue = true
		}
	}
	if dailyDue {
		if shutoffs, err := EvaluateHardBreakageShutoff(rootDir, vaultDir, now); err == nil {
			rep.ShutoffsTriggered = len(shutoffs)
		}
		_, _ = Compact(rootDir, vaultDir, 7*24*time.Hour)
		cur.LastDailyHygieneAt = now.UTC().Format(time.RFC3339)
		_ = SaveEvolutionCursor(vaultDir, cur)
		rep.DailyHygieneRan = true
	}

	// Clock 2: Weekly shadow persistence filter + offline paired replay.
	targetDay, _ := parseWeekdayName(cfg.WeeklyShadowWeekday)
	weeklyDue := false
	if cur.LastWeeklyShadowAt == "" {
		weeklyDue = now.UTC().Weekday() == targetDay
	} else if ts, err := time.Parse(time.RFC3339, cur.LastWeeklyShadowAt); err == nil {
		if now.Sub(ts) >= 6*24*time.Hour && (now.UTC().Weekday() == targetDay || now.Sub(ts) >= 7*24*time.Hour) {
			weeklyDue = true
		}
	}
	if weeklyDue {
		sRep, _ := RunWeeklyShadowReplay(ctx, rootDir, vaultDir, gateFn, now)
		rep.WeeklyShadowRan = true
		rep.ShadowReport = sRep
	}

	// Clock 3: Bi-weekly Evolution Brief publication.
	cadence := time.Duration(cfg.EvolutionCadenceDays) * 24 * time.Hour
	publishDue := false
	if cur.LastBiWeeklyPublishAt == "" {
		if len(loadShadowQueue(vaultDir)) > 0 {
			publishDue = true
		}
	} else if ts, err := time.Parse(time.RFC3339, cur.LastBiWeeklyPublishAt); err == nil && now.Sub(ts) >= cadence {
		publishDue = true
	}
	if publishDue {
		brief, published, _ := PublishBiWeeklyEvolutionBrief(rootDir, vaultDir, now, false)
		if published && brief != nil {
			rep.BiWeeklyPublished = true
			rep.PublishedPeriodID = brief.PeriodID
			rep.PublishedPackets = len(brief.Packets)
		}
	}

	return rep, nil
}

// AdoptEvolutionPacket records human adoption of an EvolutionPacket:
//   - Structural substrates (cli_harness_fix, compile_script, skill_refactor, routing_config) return a
//     grounded worktree spawn payload for normal PR/review while locking the surface for 30d.
//   - Last-resort prompt_rule substrates re-verify Layer 1 hygiene + installed skill, snapshot local/.git,
//     apply the ACE rule block atomically, and lock the surface for 30d.
func AdoptEvolutionPacket(rootDir, vaultDir, packetID string, now time.Time) (*AdoptEvolutionResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cfg := LoadGovernanceConfig(vaultDir)
	pkt, briefPath, err := findEvolutionPacket(vaultDir, packetID)
	if err != nil {
		return nil, err
	}
	if pkt.Status == "adopted" {
		return nil, fmt.Errorf("evolution packet %s is already adopted", packetID)
	}
	if pkt.Status == "dismissed" {
		return nil, fmt.Errorf("evolution packet %s was dismissed", packetID)
	}

	arch, _ := LoadArchive(vaultDir)
	if locked, reason := IsSurfaceInCooldown(arch, pkt.Surface, now); locked {
		return nil, fmt.Errorf("cannot adopt %s: %s", packetID, reason)
	}

	res := &AdoptEvolutionResult{Packet: pkt}
	cooldownUntil := now.AddDate(0, 0, cfg.SurfaceCooldownDays).UTC().Format(time.RFC3339)

	if pkt.Substrate == SubstratePromptRule && pkt.ProposedRuleBlock != "" && len(pkt.TargetFiles) > 0 {
		skill := targetSkillFromFiles(pkt.TargetFiles)
		if !IsInstalledOrActiveSkill(vaultDir, skill) {
			return nil, fmt.Errorf("refusing prompt_rule adoption: skill %q is not installed or active", skill)
		}
		absPath, pErr := ResolveHypothesisTargetPath(rootDir, vaultDir, nil, pkt.TargetFiles[0])
		if pErr != nil {
			return nil, pErr
		}
		// Re-verify Layer 1 hygiene & TCB before touching disk.
		checkHyp := &RSIHypothesis{
			ID:                 pkt.ID,
			ClusterKey:         pkt.ClusterKey,
			SourceFingerprints: pkt.SourceFingerprints,
			Ring:               Ring2SkillTrigger,
			TargetFiles:        pkt.TargetFiles,
			DeltaOp:            &ACEDeltaOp{Op: "add_skill_rule", RuleID: pkt.ProposedRuleID, Section: LearnedRulesHeading, Content: pkt.ProposedRuleBlock},
			ProposedDiff:       pkt.UnifiedDiffPreview,
			Tier:               "personal",
		}
		if ok, reason := CheckTCBAndAntiGoodhart(rootDir, vaultDir, checkHyp, nil); !ok {
			return nil, fmt.Errorf("Gate 1 re-check failed: %s", reason)
		}
		if ok, reason := CheckRuleDrawbacks(rootDir, vaultDir, checkHyp); !ok {
			return nil, fmt.Errorf("Critic-1 v2 re-check failed: %s", reason)
		}

		res.SnapshotUsed = vault.SnapshotVault(vaultDir, "pre-rsi-evo-adopt-"+pkt.ID)
		before, cErr := EnsureOverlaySkeletonContent(absPath, pkt.TargetFiles[0])
		if cErr != nil {
			return nil, cErr
		}
		after, aErr := ApplyACEDelta(before, ACEDeltaOp{
			Op: "add_skill_rule", RuleID: pkt.ProposedRuleID, Section: LearnedRulesHeading, Content: pkt.ProposedRuleBlock, ModelScope: "all",
		})
		if aErr != nil {
			return nil, aErr
		}
		if err := store.WriteAtomic(absPath, []byte(after), 0o600); err != nil {
			return nil, err
		}
		res.AppliedMode = "vault_overlay_applied"
		res.TargetFile = pkt.TargetFiles[0]
	} else {
		res.AppliedMode = "spawn_task"
		res.SpawnSlug = "evo-" + sanitizeBranchToken(pkt.ID)
		res.SpawnPrompt = pkt.SpawnPrompt
		if res.SpawnPrompt == "" {
			res.SpawnPrompt = fmt.Sprintf("Implement Evolution Packet %s (%s): %s\n\n%s", pkt.ID, pkt.Substrate, pkt.Title, pkt.BeforeAfterSummary)
		}
	}

	diffSum := sha256.Sum256([]byte(pkt.UnifiedDiffPreview + pkt.BeforeAfterSummary))
	rec := RSIArchiveRecord{
		ID:                   pkt.ID,
		ClusterKey:           pkt.ClusterKey,
		Surface:              pkt.Surface,
		RuleID:               pkt.ProposedRuleID,
		Origin:               "evolution",
		Ring:                 int(Ring2SkillTrigger),
		Title:                pkt.Title,
		TargetFiles:          pkt.TargetFiles,
		SourceFingerprints:   pkt.SourceFingerprints,
		DiffSHA256:           hex.EncodeToString(diffSum[:]),
		AppliedAt:            now.UTC().Format(time.RFC3339),
		BurnInUntil:          cooldownUntil,
		SurfaceCooldownUntil: cooldownUntil,
		ReplaySummary:        &pkt.ReplayScorecard,
		Status:               "promoted",
	}
	if pkt.Substrate == SubstrateCLIHarnessFix || pkt.Substrate == SubstrateCompileScript {
		rec.Ring = int(Ring1KernelCode)
	}
	arch = append(arch, rec)
	if err := SaveArchive(vaultDir, arch); err != nil {
		return nil, err
	}

	pkt.Status = "adopted"
	pkt.DecidedAt = now.UTC().Format(time.RFC3339)
	pkt.AdoptedArchiveID = rec.ID
	if err := updatePacketInBrief(vaultDir, briefPath, pkt); err != nil {
		return nil, err
	}
	res.Packet = pkt
	res.Archive = rec
	return res, nil
}

// WatchEvolutionPacket defers an EvolutionPacket for one more 14-day observation cycle.
func WatchEvolutionPacket(vaultDir, packetID string, now time.Time) (*EvolutionPacket, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pkt, briefPath, err := findEvolutionPacket(vaultDir, packetID)
	if err != nil {
		return nil, err
	}
	pkt.Status = "watching"
	pkt.DecidedAt = now.UTC().Format(time.RFC3339)
	pkt.WatchUntil = now.AddDate(0, 0, 14).UTC().Format(time.RFC3339)
	if err := updatePacketInBrief(vaultDir, briefPath, pkt); err != nil {
		return nil, err
	}
	return &pkt, nil
}

// DismissEvolutionPacket rejects an EvolutionPacket and persists a root-cluster tombstone
// in archive.jsonl so the exact underlying pain pattern does not resurface.
func DismissEvolutionPacket(vaultDir, packetID, reason string, now time.Time) (*EvolutionPacket, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(reason) == "" {
		reason = "User dismissed as intended behavior"
	}
	pkt, briefPath, err := findEvolutionPacket(vaultDir, packetID)
	if err != nil {
		return nil, err
	}
	arch, _ := LoadArchive(vaultDir)
	arch = append(arch, RSIArchiveRecord{
		ID:                 pkt.ID,
		ClusterKey:         pkt.ClusterKey,
		Surface:            pkt.Surface,
		RuleID:             pkt.ProposedRuleID,
		Origin:             "evolution_dismissed",
		Title:              pkt.Title,
		TargetFiles:        pkt.TargetFiles,
		SourceFingerprints: pkt.SourceFingerprints,
		AppliedAt:          now.UTC().Format(time.RFC3339),
		RejectionReason:    strings.TrimSpace(reason),
		Status:             "rejected",
	})
	if err := SaveArchive(vaultDir, arch); err != nil {
		return nil, err
	}
	pkt.Status = "dismissed"
	pkt.DecidedAt = now.UTC().Format(time.RFC3339)
	pkt.DismissReason = strings.TrimSpace(reason)
	if err := updatePacketInBrief(vaultDir, briefPath, pkt); err != nil {
		return nil, err
	}
	return &pkt, nil
}

// RollbackArchiveOrRule performs a 1-click risk-reducing Undo & Tombstone:
// snapshots Vault via local/.git, removes the rule block from disk (if present), marks the archive
// entry reverted, writes a root-cluster tombstone, enforces a 30d post-revert surface freeze, and
// marks any linked EvolutionPacket "undone".
func RollbackArchiveOrRule(rootDir, vaultDir, idOrRuleID, reason string, now time.Time) (*RSIArchiveRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	target := strings.TrimSpace(idOrRuleID)
	if target == "" {
		return nil, fmt.Errorf("rule ID or archive ID is required")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "User initiated 1-click Undo & Tombstone"
	}
	cfg := LoadGovernanceConfig(vaultDir)
	recs, err := LoadArchive(vaultDir)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range recs {
		if recs[i].ID == target || (recs[i].RuleID != "" && recs[i].RuleID == target) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("no RSI archive record found matching %q", target)
	}
	r := &recs[idx]
	if r.Status == "reverted" {
		return r, nil
	}

	// Snapshot Vault outside RankMemory lock before mutating disk.
	_ = vault.SnapshotVault(vaultDir, "pre-rsi-rollback-"+r.ID)
	if r.RuleID != "" && len(r.TargetFiles) > 0 {
		if absPath, pErr := ResolveHypothesisTargetPath(rootDir, vaultDir, nil, r.TargetFiles[0]); pErr == nil {
			if rawBytes, rErr := os.ReadFile(absPath); rErr == nil {
				if after, dErr := ApplyACEDelta(string(rawBytes), ACEDeltaOp{Op: "deprecate_skill_rule", RuleID: r.RuleID}); dErr == nil {
					_ = store.WriteAtomic(absPath, []byte(after), 0o600)
				}
			}
		}
	}

	freezeUntil := now.AddDate(0, 0, cfg.PostRevertFreezeDays).UTC().Format(time.RFC3339)
	r.Status = "reverted"
	r.RejectionReason = strings.TrimSpace(reason)
	r.SurfaceCooldownUntil = freezeUntil
	if r.Surface == "" {
		if sk := targetSkillFromFiles(r.TargetFiles); sk != "" {
			r.Surface = "skill:" + sk
		}
	}
	if err := SaveArchive(vaultDir, recs); err != nil {
		return nil, err
	}

	// Mark linked EvolutionPacket undone if present.
	if pkt, briefPath, pErr := findEvolutionPacket(vaultDir, r.ID); pErr == nil {
		pkt.Status = "undone"
		pkt.DecidedAt = now.UTC().Format(time.RFC3339)
		pkt.DismissReason = strings.TrimSpace(reason)
		_ = updatePacketInBrief(vaultDir, briefPath, pkt)
	}
	cp := *r
	return &cp, nil
}

func findEvolutionPacket(vaultDir, packetID string) (EvolutionPacket, string, error) {
	id := strings.TrimSpace(packetID)
	if id == "" {
		return EvolutionPacket{}, "", fmt.Errorf("packet ID is required")
	}
	dir := EvolutionDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return EvolutionPacket{}, "", fmt.Errorf("evolution packet %q not found", id)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || e.Name() == "shadow_queue.json" {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, rErr := store.ReadJSONOrDefault(p, func() EvolutionBrief { return EvolutionBrief{} })
		if rErr != nil {
			continue
		}
		for _, pkt := range b.Packets {
			if pkt.ID == id {
				return pkt, p, nil
			}
		}
	}
	return EvolutionPacket{}, "", fmt.Errorf("evolution packet %q not found", id)
}

func updatePacketInBrief(vaultDir, briefPath string, updated EvolutionPacket) error {
	return withRSILock(vaultDir, func() error {
		b, err := store.ReadJSONOrDefault(briefPath, func() EvolutionBrief { return EvolutionBrief{} })
		if err != nil || b.PeriodID == "" {
			return fmt.Errorf("read evolution brief %s: %w", briefPath, err)
		}
		for i := range b.Packets {
			if b.Packets[i].ID == updated.ID {
				b.Packets[i] = updated
				return store.WriteJSONAtomic(briefPath, b, 0o600)
			}
		}
		return fmt.Errorf("packet %s missing from %s", updated.ID, briefPath)
	})
}

func firstSliceElem(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

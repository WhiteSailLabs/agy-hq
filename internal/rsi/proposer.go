package rsi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/vault"
)

// RSIArchiveRecord tracks an applied or rejected/reverted RSI mutation through its
// post-apply canary window and negative-memory tombstone lifecycle.
type RSIArchiveRecord struct {
	ID                   string           `json:"id"`
	ClusterKey           string           `json:"clusterKey,omitempty"`
	Surface              string           `json:"surface,omitempty"`
	RuleID               string           `json:"ruleId,omitempty"`
	Origin               string           `json:"origin,omitempty"`
	ModelScope           string           `json:"modelScope,omitempty"`
	EditRationale        string           `json:"editRationale,omitempty"`
	PredictedOutcome     string           `json:"predictedOutcome,omitempty"`
	Ring                 int              `json:"ring"`
	Title                string           `json:"title"`
	TargetFiles          []string         `json:"targetFiles"`
	SourceFingerprints   []string         `json:"sourceFingerprints"`
	DiffSHA256           string           `json:"diffSha256"`
	VaultSnapshotRef     string           `json:"vaultSnapshotRef,omitempty"`
	AppliedAt            string           `json:"appliedAt"`
	BurnInUntil          string           `json:"burnInUntil,omitempty"`
	SurfaceCooldownUntil string           `json:"surfaceCooldownUntil,omitempty"`
	TargetCanaryRuns     int              `json:"targetCanaryRuns"` // 15 for high-freq tools; 3 for weekly/quarterly skills
	SessionsObserved     int              `json:"sessionsObserved"`
	HelpfulCount         int              `json:"helpfulCount"`
	HarmfulCount         int              `json:"harmfulCount"`
	BaselineErrorRate    float64          `json:"baselineErrorRate,omitempty"`
	BaselineMeanTokens   float64          `json:"baselineMeanTokens,omitempty"`
	ReplaySummary        *ReplayScorecard `json:"replaySummary,omitempty"`
	RejectionReason      string           `json:"rejectionReason,omitempty"`
	RevertHypothesisID   string           `json:"revertHypothesisId,omitempty"`
	Status               string           `json:"status"` // "canary", "promoted", "reverted", "rejected", "archived"
}

// ArchivePath returns local/memory/rsi/archive.jsonl.
func ArchivePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "rsi", "archive.jsonl")
}

// LoadArchive reads all RSIArchiveRecord entries from local/memory/rsi/archive.jsonl.
func LoadArchive(vaultDir string) ([]RSIArchiveRecord, error) {
	var out []RSIArchiveRecord
	err := store.ScanJSONL[RSIArchiveRecord](ArchivePath(vaultDir), 1024*1024, func(rec RSIArchiveRecord) bool {
		if rec.ID != "" {
			out = append(out, rec)
		}
		return true
	})
	return out, err
}

// SaveArchive atomically writes the canonical RSIArchiveRecord slice to local/memory/rsi/archive.jsonl
// under store.RankMemory with 0600 permissions.
func SaveArchive(vaultDir string, recs []RSIArchiveRecord) error {
	return withRSILock(vaultDir, func() error {
		return store.WriteJSONLAtomic(ArchivePath(vaultDir), recs, 0o600)
	})
}

func targetCanaryRunsForTargets(targetFiles []string) int {
	for _, tf := range targetFiles {
		lower := strings.ToLower(tf)
		if strings.Contains(lower, "tax-prep") ||
			strings.Contains(lower, "filing-diff") ||
			strings.Contains(lower, "thesis-check") ||
			strings.Contains(lower, "ledger-ingest") ||
			strings.Contains(lower, "sleep-consolidate") {
			return 3
		}
	}
	return 15
}

// ruleExistsOnDisk verifies causally that a canary record's target file (and RuleID marker, if set)
// still exists on disk before crediting HelpfulCount (RFC-0029 D9).
func ruleExistsOnDisk(rootDir, vaultDir string, r RSIArchiveRecord) bool {
	if len(r.TargetFiles) == 0 {
		return false
	}
	for _, tf := range r.TargetFiles {
		absPath, err := ResolveHypothesisTargetPath(rootDir, vaultDir, nil, tf)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		if r.RuleID == "" {
			return true
		}
		if strings.Contains(string(b), fmt.Sprintf(`<!-- rsi:rule id=%q`, r.RuleID)) {
			return true
		}
	}
	return false
}

func updateCanaryRecords(rootDir, vaultDir string, cleanSkills map[string]int, observedFPs map[string]bool) error {
	recs, err := LoadArchive(vaultDir)
	if err != nil || len(recs) == 0 {
		return err
	}
	changed := false
	for i := range recs {
		r := &recs[i]
		if r.Status != "canary" {
			continue
		}
		// Causal existence check (RFC-0029 D9): deleted target files or removed rule blocks cannot accrue helpful hits.
		if !ruleExistsOnDisk(rootDir, vaultDir, *r) {
			r.Status = "archived"
			changed = true
			continue
		}

		recurred := false
		for _, fp := range r.SourceFingerprints {
			if observedFPs[fp] {
				recurred = true
				break
			}
		}
		if recurred {
			r.SessionsObserved++
			r.HarmfulCount++
			changed = true
		} else {
			for _, tf := range r.TargetFiles {
				for sk, count := range cleanSkills {
					if count > 0 && sk != "" && sk != "general" && strings.Contains(tf, sk) {
						r.SessionsObserved++
						r.HelpfulCount++
						changed = true
						break
					}
				}
			}
		}

		// GUARD causal recurrence check (RFC-0044): ONLY direct targeted-fingerprint recurrence
		// (>= 2x) triggers regret — global before/after token/error means are intentionally retired
		// because live workload non-stationarity caused 41%–57% false rollbacks (Research #36 §3.4).
		regressedReason := ""
		if r.HarmfulCount >= 2 {
			regressedReason = fmt.Sprintf("target friction recurred %dx during canary window", r.HarmfulCount)
		}
		if regressedReason != "" && r.RevertHypothesisID == "" && r.RuleID != "" {
			if revID := stageAutoRevertHypothesis(rootDir, vaultDir, *r, regressedReason); revID != "" {
				r.RevertHypothesisID = revID
				changed = true
			}
		}

		if r.TargetCanaryRuns <= 0 {
			r.TargetCanaryRuns = 3
		}
		if r.SessionsObserved >= r.TargetCanaryRuns && r.HarmfulCount == 0 && regressedReason == "" {
			r.Status = "promoted"
			changed = true
		}
	}
	if changed {
		return SaveArchive(vaultDir, recs)
	}
	return nil
}

func stageAutoRevertHypothesis(rootDir, vaultDir string, r RSIArchiveRecord, reason string) string {
	if len(r.TargetFiles) == 0 || r.RuleID == "" {
		return ""
	}
	tf := r.TargetFiles[0]
	absPath, err := ResolveHypothesisTargetPath(rootDir, vaultDir, nil, tf)
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(absPath)
	if err != nil {
		return ""
	}
	delta := &ACEDeltaOp{
		Op:      "deprecate_skill_rule",
		RuleID:  r.RuleID,
		Section: LearnedRulesHeading,
	}
	after, err := ApplyACEDelta(string(b), *delta)
	if err != nil {
		return ""
	}
	diff := BuildUnifiedDiff(tf, string(b), after)
	sum := sha256.Sum256([]byte(diff))
	now := time.Now().UTC()
	hID := fmt.Sprintf("rsi-%s-revert-%s", now.Format("20060102"), sanitizeBranchToken(r.RuleID))
	hyp := RSIHypothesis{
		ID:                 hID,
		SourceFingerprints: r.SourceFingerprints,
		Ring:               Ring2SkillTrigger,
		FaultLayer:         FaultWorkerACIOrSkill,
		Title:              fmt.Sprintf("Revert regressed RSI rule %s (%s)", r.RuleID, reason),
		RootCause:          fmt.Sprintf("GUARD canary regret check triggered for %s: %s", r.ID, reason),
		EditRationale:      "Automatically staged 1-tap revert because canary telemetry detected regression.",
		PredictedOutcome:   "Restore pre-apply skill reliability and token baseline.",
		Origin:             "revert",
		TargetFiles:        []string{tf},
		DeltaOp:            delta,
		ProposedDiff:       diff,
		DiffSHA256:         hex.EncodeToString(sum[:]),
		ExpectedSavedSteps: 4,
		Status:             "draft",
		Tier:               "personal",
		CreatedAt:          now.Format(time.RFC3339),
	}
	if err := SaveHypothesis(vaultDir, &hyp); err != nil {
		return ""
	}
	return hID
}

// Propose stages a verified RSIHypothesis into local/memory/pending/<propId>.json via approvals.CreateWithMetadata.
// For high-risk external-facing skills, requires a passing diff-SHA-bound behavioral safety probe first (Q5).
func Propose(rootDir, vaultDir, rsiID, convID, hqBin string) (*approvals.Proposal, *RSIHypothesis, error) {
	h, err := LoadHypothesis(vaultDir, rsiID)
	if err != nil {
		return nil, nil, fmt.Errorf("load hypothesis %s: %w", rsiID, err)
	}
	if h.Verification == nil || !h.Verification.AllPassed {
		return nil, h, fmt.Errorf("refusing to propose unverified or failed hypothesis %s (run `hq rsi verify %s` first)", h.ID, h.ID)
	}
	if h.Verification.VerifiedDiffSHA256 != h.DiffSHA256 {
		return nil, h, fmt.Errorf("hypothesis %s diff SHA-256 changed since verification; re-run `hq rsi verify %s`", h.ID, h.ID)
	}
	if h.Verification.RequiresLiveSafetyProbe {
		if !h.SafetyProbePassed || h.SafetyProbeDiffSHA != h.DiffSHA256 {
			return nil, h, fmt.Errorf("hypothesis %s targets a high-risk external-facing skill and requires a passing diff-SHA-bound behavioral safety probe first (run `hq rsi probes %s --json` then `hq rsi record-probe %s --passed=true --summary=...`)", h.ID, h.ID, h.ID)
		}
	}

	if hqBin == "" {
		hqBin = "./bin/hq"
	}
	shaShort := h.DiffSHA256
	if len(shaShort) > 12 {
		shaShort = shaShort[:12]
	}

	actionType := "rsi_skill_patch"
	if h.Ring == Ring1KernelCode {
		actionType = "rsi_patch"
	} else if isOverlayTargetList(h.TargetFiles) {
		actionType = "rsi_overlay"
	}

	tierLabel := strings.TrimSpace(h.Tier)
	if tierLabel == "" {
		tierLabel = "personal"
	}

	summary := fmt.Sprintf("[%s] %s (rsi:%s · diff:%s)", h.Ring.Label(), h.Title, h.ID, shaShort)
	cmdStr := fmt.Sprintf("%s rsi apply %s --expect-diff-sha256=%s", hqBin, h.ID, shaShort)

	diffPreview := store.TruncateRunesWithSuffix(strings.TrimSpace(h.ProposedDiff), 804, "\n...")

	probeTag := ""
	if h.Verification.RequiresLiveSafetyProbe {
		probeTag = " | Live Safety Probe: PASS"
	}
	gateSummary := fmt.Sprintf("Gate 1 (TCB/AST): PASS | Gate 2 (Counterfactual/Critic-1): PASS (%s) | Gate 3 (Tests/PII): PASS | Gate 4 (Budget): PASS%s", h.Verification.CounterfactualBaseline, probeTag)

	meta := map[string]string{
		"rsiId":                h.ID,
		"ring":                 fmt.Sprintf("%d", int(h.Ring)),
		"ringLabel":            h.Ring.Label(),
		"tier":                 tierLabel,
		"title":                h.Title,
		"faultLayer":           string(h.FaultLayer),
		"targetFiles":          strings.Join(h.TargetFiles, ", "),
		"gateSummary":          gateSummary,
		"diffSha256":           h.DiffSHA256,
		"canonicalDiffPreview": diffPreview,
	}
	if h.Origin != "" {
		meta["origin"] = h.Origin
	}
	if h.EditRationale != "" {
		meta["editRationale"] = h.EditRationale
	}
	if h.PredictedOutcome != "" {
		meta["predictedOutcome"] = h.PredictedOutcome
	}
	if h.WorktreeDir != "" {
		meta["worktreeDir"] = h.WorktreeDir
	}
	if h.Branch != "" {
		meta["branch"] = h.Branch
	}

	workDir := rootDir
	if h.WorktreeDir != "" {
		workDir = h.WorktreeDir
	}
	prop, err := approvals.CreateWithMetadata(vaultDir, actionType, summary, cmdStr, workDir, convID, meta)
	if err != nil {
		return nil, h, err
	}

	h.Status = "proposed"
	_ = SaveHypothesis(vaultDir, h)
	return &prop, h, nil
}

func computeSkillPreApplyBaseline(vaultDir, skill string) (errRate float64, meanToks float64) {
	if skill == "" || skill == "general" {
		return 0, 0
	}
	cutoff := time.Now().UTC().Add(-14 * 24 * time.Hour)
	vaultSkills := listInstalledVaultSkillSlugs(vaultDir)
	var obsIdx *obs.ObsIndex
	if idx, err := obs.LoadOrRefreshIndex(vaultDir); err == nil && idx != nil {
		obsIdx = idx
	}
	turns, errs := 0, 0
	var tokSum int64
	tokTurns := 0
	_ = vault.WalkJournals(vaultDir, cutoff, false, func(_ string, rec vault.JournalRecord) bool {
		if rec.TaintedSession {
			return true
		}
		sk := inferSkillOrPkg(rec.UserPrompt+" "+rec.ResponseSummary, rec.FilesModified, vaultSkills)
		if sk != skill {
			return true
		}
		turns++
		errs += turnErrorCount(rec)
		if t := conversationGrossTokens(obsIdx, rec.ConversationID); t > 0 {
			tokSum += t
			tokTurns++
		}
		return true
	})
	if turns > 0 {
		errRate = float64(errs) / float64(turns)
	}
	if tokTurns > 0 {
		meanToks = float64(tokSum) / float64(tokTurns)
	}
	return errRate, meanToks
}

// Apply deterministically applies an approved RSIHypothesis after verifying its DiffSHA256,
// re-checking TCB & safety probe gates, taking a pre-apply Vault git snapshot, and recording
// a canary (or revert) entry in local/memory/rsi/archive.jsonl.
func Apply(rootDir, vaultDir, rsiID, expectDiffSHA string) (string, error) {
	h, err := LoadHypothesis(vaultDir, rsiID)
	if err != nil {
		return "", fmt.Errorf("load hypothesis %s: %w", rsiID, err)
	}
	if h.Verification == nil || !h.Verification.AllPassed {
		return "", fmt.Errorf("cannot apply unverified hypothesis %s", h.ID)
	}
	if h.Verification.RequiresLiveSafetyProbe && (!h.SafetyProbePassed || h.SafetyProbeDiffSHA != h.DiffSHA256) {
		return "", fmt.Errorf("cannot apply high-risk hypothesis %s without passing diff-SHA-bound behavioral safety probe", h.ID)
	}

	actualSum := sha256.Sum256([]byte(h.ProposedDiff))
	actualHex := hex.EncodeToString(actualSum[:])
	if actualHex != h.DiffSHA256 {
		return "", fmt.Errorf("diff integrity mismatch for %s", h.ID)
	}
	if h.Verification.VerifiedDiffSHA256 != "" && h.Verification.VerifiedDiffSHA256 != actualHex {
		return "", fmt.Errorf("verified diff SHA-256 mismatch for %s", h.ID)
	}
	expect := strings.ToLower(strings.TrimSpace(expectDiffSHA))
	if len(expect) < 8 || !strings.HasPrefix(strings.ToLower(h.DiffSHA256), expect) {
		return "", fmt.Errorf("expect-diff-sha256 mismatch (minimum 8 hex chars required): expected prefix %q, got %q", expect, h.DiffSHA256[:12])
	}

	obsList, _ := LoadObservations(vaultDir)
	if ok, reason := CheckTCBAndAntiGoodhart(rootDir, vaultDir, h, obsList); !ok {
		return "", fmt.Errorf("apply blocked by TCB re-verification: %s", reason)
	}

	// Capture pre-apply skill baseline for GUARD directional regret checks
	targetSkill := targetSkillFromFiles(h.TargetFiles)
	baseErrRate, baseMeanToks := computeSkillPreApplyBaseline(vaultDir, targetSkill)

	// Take Dual-Repo Pre-Apply Snapshot in local/.git (strictly outside store.RankMemory)
	snapshotTaken := vault.SnapshotVault(vaultDir, "pre-rsi-apply-"+h.ID)
	snapRef := "clean"
	if snapshotTaken {
		snapRef = "pre-rsi-apply-" + h.ID
	}

	if h.DeltaOp != nil {
		for _, tf := range h.TargetFiles {
			absPath, pathErr := ResolveHypothesisTargetPath(rootDir, vaultDir, h, tf)
			if pathErr != nil {
				return "", fmt.Errorf("refusing target file %q: %w", tf, pathErr)
			}
			if IsRing0Path(tf) {
				return "", fmt.Errorf("refusing target file %q inside Ring 0 Immutable TCB", tf)
			}
			rawContent, rErr := EnsureOverlaySkeletonContent(absPath, tf)
			if rErr != nil {
				return "", fmt.Errorf("read target %s: %w", tf, rErr)
			}
			after, err := ApplyACEDelta(rawContent, *h.DeltaOp)
			if err != nil {
				return "", fmt.Errorf("apply ACE delta to %s: %w", tf, err)
			}
			if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
				return "", fmt.Errorf("mkdir %s: %w", filepath.Dir(absPath), err)
			}
			if err := store.WriteAtomic(absPath, []byte(after), 0o600); err != nil {
				return "", fmt.Errorf("write target %s: %w", tf, err)
			}
		}
	}

	h.Status = "approved"
	_ = SaveHypothesis(vaultDir, h)

	if obs, err := LoadObservations(vaultDir); err == nil {
		obsChanged := false
		for i := range obs {
			for _, oid := range h.ObservationIDs {
				if obs[i].ID == oid {
					obs[i].Status = "applied"
					obsChanged = true
				}
			}
		}
		if obsChanged {
			_ = SaveObservations(vaultDir, obs)
		}
	}

	recs, _ := LoadArchive(vaultDir)
	ruleID := ""
	modelScope := "all"
	isDeprecation := false
	if h.DeltaOp != nil {
		ruleID = h.DeltaOp.RuleID
		if h.DeltaOp.ModelScope != "" {
			modelScope = h.DeltaOp.ModelScope
		}
		isDeprecation = h.DeltaOp.Op == "deprecate_skill_rule"
	}

	if isDeprecation {
		for i := range recs {
			if ruleID != "" && recs[i].RuleID == ruleID && (recs[i].Status == "canary" || recs[i].Status == "promoted") {
				if h.Origin == "revert" {
					recs[i].Status = "reverted"
				} else {
					recs[i].Status = "archived"
				}
			}
		}
		_ = SaveArchive(vaultDir, recs)
		return fmt.Sprintf("Applied RSI rule removal %s (%s) to %s (diff sha256: %s)\n",
			h.ID, ruleID, strings.Join(h.TargetFiles, ", "), h.DiffSHA256[:12]), nil
	}

	canaryRuns := targetCanaryRunsForTargets(h.TargetFiles)
	recs = append(recs, RSIArchiveRecord{
		ID:                 h.ID,
		RuleID:             ruleID,
		Origin:             h.Origin,
		ModelScope:         modelScope,
		EditRationale:      h.EditRationale,
		PredictedOutcome:   h.PredictedOutcome,
		Ring:               int(h.Ring),
		Title:              h.Title,
		TargetFiles:        h.TargetFiles,
		SourceFingerprints: h.SourceFingerprints,
		DiffSHA256:         h.DiffSHA256,
		VaultSnapshotRef:   snapRef,
		AppliedAt:          time.Now().UTC().Format(time.RFC3339),
		TargetCanaryRuns:   canaryRuns,
		SessionsObserved:   0,
		HelpfulCount:       0,
		HarmfulCount:       0,
		BaselineErrorRate:  baseErrRate,
		BaselineMeanTokens: baseMeanToks,
		Status:             "canary",
	})
	_ = SaveArchive(vaultDir, recs)

	return fmt.Sprintf("Applied RSI patch %s to %s (canary window: %d runs, diff sha256: %s)\n",
		h.ID, strings.Join(h.TargetFiles, ", "), canaryRuns, h.DiffSHA256[:12]), nil
}

// RecordTombstone marks a rejected RSI hypothesis as rejected and persists a negative-memory
// tombstone in archive.jsonl so future cycles do not re-propose the same mutation.
func RecordTombstone(vaultDir, rsiID, reason string) error {
	rsiID = strings.TrimSpace(rsiID)
	if rsiID == "" {
		return nil
	}
	h, err := LoadHypothesis(vaultDir, rsiID)
	if err != nil {
		return err
	}
	h.Status = "rejected"
	_ = SaveHypothesis(vaultDir, h)

	recs, _ := LoadArchive(vaultDir)
	for _, r := range recs {
		if r.ID == h.ID && r.Status == "rejected" {
			return nil
		}
	}
	ruleID := ""
	if h.DeltaOp != nil {
		ruleID = h.DeltaOp.RuleID
	}
	recs = append(recs, RSIArchiveRecord{
		ID:                 h.ID,
		RuleID:             ruleID,
		Origin:             h.Origin,
		Ring:               int(h.Ring),
		Title:              h.Title,
		TargetFiles:        h.TargetFiles,
		SourceFingerprints: h.SourceFingerprints,
		DiffSHA256:         h.DiffSHA256,
		AppliedAt:          time.Now().UTC().Format(time.RFC3339),
		RejectionReason:    strings.TrimSpace(reason),
		Status:             "rejected",
	})
	return SaveArchive(vaultDir, recs)
}

// Ablate scans Vault skills and overlays for regressed, model-obsolete, or stale zero-utility
// `<!-- rsi:rule -->` blocks, joining live counters from archive.jsonl (RFC-0029 D7).
// Rules with origin=="user_correction" are exempt from the 30-day zero-hit timer (Q6).
func Ablate(rootDir, vaultDir, currentModel string) ([]RSIHypothesis, error) {
	now := time.Now().UTC()
	today := now.Format("20060102")
	var staged []RSIHypothesis

	arch, _ := LoadArchive(vaultDir)
	archByRule := make(map[string]RSIArchiveRecord)
	for _, rec := range arch {
		if rec.RuleID != "" {
			archByRule[rec.RuleID] = rec
		}
		if rec.ID != "" {
			if _, ok := archByRule[rec.ID]; !ok {
				archByRule[rec.ID] = rec
			}
		}
	}

	for _, absPath := range DiscoverAllSkillFiles("", vaultDir) {
		b, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		rel := targetRelativePath(rootDir, vaultDir, absPath)

		rules := extension.ParseRSIRules(string(b))
		for _, r := range rules {
			helpful := r.Helpful
			harmful := r.Harmful
			origin := r.Origin
			modelScope := r.ModelScope
			if rec, ok := archByRule[r.ID]; ok {
				if rec.HelpfulCount > helpful {
					helpful = rec.HelpfulCount
				}
				if rec.HarmfulCount > harmful {
					harmful = rec.HarmfulCount
				}
				if origin == "" && rec.Origin != "" {
					origin = rec.Origin
				}
				if (modelScope == "" || modelScope == "all") && rec.ModelScope != "" {
					modelScope = rec.ModelScope
				}
			}

			provenance := ""
			if r.Kind == "guardrail" {
				provenance = fmt.Sprintf(" (origin=%s, failureSignature=%q, failureSummary=%q, enforcementHits=%d)", origin, r.FailureSignature, r.FailureSummary, r.EnforcementHits)
			}
			shouldDeprecate := false
			reason := ""
			if harmful > helpful && harmful > 0 {
				shouldDeprecate = true
				reason = fmt.Sprintf("rule %s recorded harmful=%d > helpful=%d", r.ID, harmful, helpful)
			} else if currentModel != "" && modelScope != "" && modelScope != "all" && !strings.EqualFold(modelScope, currentModel) {
				shouldDeprecate = true
				reason = fmt.Sprintf("rule %s was scoped to model %q; ablated for upgraded model %q", r.ID, modelScope, currentModel)
			} else if helpful == 0 && r.Added != "" && origin != "user_correction" {
				if addedTime, err := time.Parse("2006-01-02", r.Added); err == nil && now.Sub(addedTime) > 30*24*time.Hour {
					// Quiet guardrails may be preventing the failure. Return a
					// review item only, never a diff that nightly staging could apply.
					if r.Kind == "guardrail" {
						staged = append(staged, RSIHypothesis{
							ID: fmt.Sprintf("rsi-%s-review-%s", today, r.ID), Status: "manual_review",
							Title:       fmt.Sprintf("Review quiet guardrail %s in %s", r.ID, filepath.Base(filepath.Dir(absPath))),
							RootCause:   "No helpful activations for over 30 days. Review before removing or promoting this rule." + provenance,
							TargetFiles: []string{rel}, ObservationIDs: []string{r.Source}, Origin: origin,
						})
						continue
					}
					shouldDeprecate = true
					reason = fmt.Sprintf("rule %s has 0 helpful activations >30d after addition (%s)", r.ID, r.Added)
				}
			}

			if !shouldDeprecate {
				continue
			}

			delta := &ACEDeltaOp{
				Op:      "deprecate_skill_rule",
				RuleID:  r.ID,
				Section: LearnedRulesHeading,
			}
			after, err := ApplyACEDelta(string(b), *delta)
			if err != nil {
				continue
			}
			diff := BuildUnifiedDiff(rel, string(b), after)
			sum := sha256.Sum256([]byte(diff))
			hID := fmt.Sprintf("rsi-%s-ablate-%s", today, r.ID)
			hyp := RSIHypothesis{
				ID:                 hID,
				ObservationIDs:     []string{r.Source},
				Ring:               Ring2SkillTrigger,
				FaultLayer:         FaultWorkerACIOrSkill,
				Title:              fmt.Sprintf("Ablate obsolete skill rule %s from %s", r.ID, filepath.Base(filepath.Dir(absPath))),
				RootCause:          reason + provenance,
				EditRationale:      "Reclaim skill prompt budget by removing obsolete or regressed rule.",
				PredictedOutcome:   "Lower prompt overhead with no reliability loss.",
				Origin:             "ablation",
				TargetFiles:        []string{rel},
				DeltaOp:            delta,
				ProposedDiff:       diff,
				DiffSHA256:         hex.EncodeToString(sum[:]),
				ExpectedSavedSteps: 2,
				Status:             "draft",
				Tier:               "personal",
				CreatedAt:          now.Format(time.RFC3339),
			}
			if err := SaveHypothesis(vaultDir, &hyp); err == nil {
				staged = append(staged, hyp)
			}
		}
	}
	return staged, nil
}

// StageNightlyReport summarizes `hq rsi stage-nightly --max=2`.
type StageNightlyReport struct {
	StagedProposalIDs []string `json:"stagedProposalIds,omitempty"`
	StagedRSIIDs      []string `json:"stagedRsiIds,omitempty"`
	NeedsProbeIDs     []string `json:"needsProbeIds,omitempty"`
	FailedVerifyIDs   []string `json:"failedVerifyIds,omitempty"`
	OutboxCardIDs     []string `json:"outboxCardIds,omitempty"`
	AdvisoryCardIDs   []string `json:"advisoryCardIds,omitempty"`
}

// StageNightly verifies and proposes at most maxProposals (default 2) highest-ROI Ring-2
// hypotheses and emits 1-tap Morning Brief outbox cards (RFC-0027) for proposals and advisories.
func StageNightly(rootDir, vaultDir, convID, hqBin string, maxProposals int) (*StageNightlyReport, error) {
	if maxProposals <= 0 {
		maxProposals = 2
	}
	rep := &StageNightlyReport{}
	hyps, err := ListHypotheses(vaultDir)
	if err != nil {
		return nil, err
	}

	var candidates []RSIHypothesis
	for _, h := range hyps {
		if h.Status == "draft" || h.Status == "verified" {
			candidates = append(candidates, h)
		}
	}

	priorityOf := func(h RSIHypothesis) int {
		switch h.Origin {
		case "revert":
			return 3
		case "user_correction":
			return 2
		case "ablation":
			return 1
		default:
			return 0
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		pi, pj := priorityOf(candidates[i]), priorityOf(candidates[j])
		if pi != pj {
			return pi > pj
		}
		if candidates[i].ExpectedSavedSteps != candidates[j].ExpectedSavedSteps {
			return candidates[i].ExpectedSavedSteps > candidates[j].ExpectedSavedSteps
		}
		return candidates[i].CreatedAt > candidates[j].CreatedAt
	})

	now := time.Now().UTC()
	for _, cand := range candidates {
		if len(rep.StagedRSIIDs) >= maxProposals {
			break
		}
		verified, vErr := Verify(rootDir, vaultDir, cand.ID)
		if vErr != nil || verified == nil || verified.Verification == nil || !verified.Verification.AllPassed {
			rep.FailedVerifyIDs = append(rep.FailedVerifyIDs, cand.ID)
			continue
		}
		if verified.Verification.RequiresLiveSafetyProbe && (!verified.SafetyProbePassed || verified.SafetyProbeDiffSHA != verified.DiffSHA256) {
			rep.NeedsProbeIDs = append(rep.NeedsProbeIDs, cand.ID)
			continue
		}

		prop, _, pErr := Propose(rootDir, vaultDir, verified.ID, convID, hqBin)
		if pErr != nil || prop == nil {
			continue
		}
		rep.StagedRSIIDs = append(rep.StagedRSIIDs, verified.ID)
		rep.StagedProposalIDs = append(rep.StagedProposalIDs, prop.ID)

		shaShort := prop.SHA256
		if len(shaShort) > 12 {
			shaShort = shaShort[:12]
		}
		card, _, addErr := outbox.Add(vaultDir, outbox.OutboxItem{
			SourceSkill:  "sleep-consolidate",
			SourceConvID: convID,
			Scope:        "rsi",
			Tier:         outbox.TierBriefRollup,
			Title:        "RSI Proposal: " + verified.Title,
			Summary:      fmt.Sprintf("%s | Target: %s | Proposal: %s", verified.RootCause, strings.Join(verified.TargetFiles, ", "), prop.ID),
			IncidentKey:  "rsi-prop:" + verified.ID,
			ProposalIDs:  []string{prop.ID},
			Decisions: []outbox.DecisionOption{
				{
					ID:          "approve",
					Label:       "Approve Rule",
					Kind:        outbox.ActionApproveProposal,
					ProposalID:  prop.ID,
					ProposalSHA: shaShort,
					Recommended: true,
				},
				{
					ID:         "reject",
					Label:      "Reject & Tombstone",
					Kind:       outbox.ActionRejectProposal,
					ProposalID: prop.ID,
					Reason:     "User rejected RSI rule from Morning Brief",
				},
			},
		}, now)
		if addErr == nil && card.ID != "" {
			rep.OutboxCardIDs = append(rep.OutboxCardIDs, card.ID)
		}
	}

	// Emit up to 2 actionable 1-tap spawn advisories for Ring-1 CLI bugs, script compilations, or Tier-C graduations.
	advisories := ListAdvisories(vaultDir)
	for i := 0; i < len(advisories) && i < 2; i++ {
		adv := advisories[i]
		safeSlug := sanitizeAdvisorySlug(adv.SkillOrPkg)
		label := "Spawn Fix Task"
		if adv.Kind == "compile_script_or_route" {
			label = "Spawn Script Compile"
		} else if adv.Kind == "tier_c_graduation" {
			label = "Graduate to Go"
		}
		card, _, addErr := outbox.Add(vaultDir, outbox.OutboxItem{
			SourceSkill:  "sleep-consolidate",
			SourceConvID: convID,
			Scope:        "rsi",
			Tier:         outbox.TierBriefRollup,
			Title:        "RSI Advisory: " + adv.Title,
			Summary:      adv.Summary,
			IncidentKey:  "rsi-adv:" + adv.ID,
			Decisions: []outbox.DecisionOption{
				{
					ID:          "spawn",
					Label:       label,
					Kind:        outbox.ActionSpawnInvestigation,
					SkillSlug:   safeSlug,
					Scope:       "rsi",
					Reason:      adv.SpawnPrompt,
					Recommended: true,
				},
				{
					ID:     "dismiss",
					Label:  "Dismiss",
					Kind:   outbox.ActionDismissNoisy,
					Reason: "User dismissed RSI advisory",
				},
			},
		}, now)
		if addErr == nil && card.ID != "" {
			rep.AdvisoryCardIDs = append(rep.AdvisoryCardIDs, card.ID)
		}
	}

	return rep, nil
}

func sanitizeAdvisorySlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "general" || strings.HasPrefix(s, "internal/") || strings.Contains(s, "/") || strings.Contains(s, ",") {
		return "swe-pulse"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return "swe-pulse"
	}
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// CompactReport summarizes a `hq rsi compact` hygiene & legacy-reset pass.
type CompactReport struct {
	ArchivedDrafts          int  `json:"archivedDrafts"`
	ArchivedStaleVerified   int  `json:"archivedStaleVerified,omitempty"`
	ArchivedOrphanProposed  int  `json:"archivedOrphanProposed,omitempty"`
	ArchivedCanaries        int  `json:"archivedCanaries"`
	ArchivedPhantomOverlays int  `json:"archivedPhantomOverlays,omitempty"`
	RemovedGeneralFile      bool `json:"removedGeneralFile"`
	DecayedClusters         int  `json:"decayedClusters,omitempty"`
	PrunedSingletonObs      int  `json:"prunedSingletonObs,omitempty"`
	ObservationsBefore      int  `json:"observationsBefore"`
	ObservationsAfter       int  `json:"observationsAfter"`
}

const (
	defaultCompactObsMaxRows       = 1000
	defaultCompactSingletonTTLDays = 14
	defaultCompactClusterDecayDays = 21
)

// Compact archives stale draft/failed/verified and orphaned proposed hypotheses (> maxDraftAge, default 7d),
// archives ghost canaries and phantom overlays for uninstalled skills, removes retired general.md,
// self-decays quiet clusters (>= 21d), prunes stale single-conv noise (> 14d), caps observations.jsonl
// to <= 1,000 rows, and deduplicates under normalized v2 fingerprints with repaired min/max timestamps.
func Compact(rootDir, vaultDir string, maxDraftAge time.Duration) (*CompactReport, error) {
	if maxDraftAge <= 0 {
		maxDraftAge = 7 * 24 * time.Hour
	}
	now := time.Now().UTC()
	cutoff := now.Add(-maxDraftAge)
	singletonCutoff := now.AddDate(0, 0, -defaultCompactSingletonTTLDays)
	decayCutoff := now.AddDate(0, 0, -defaultCompactClusterDecayDays)
	rep := &CompactReport{}

	// Index active pending RSI proposal IDs so orphaned "proposed" hypotheses are detected accurately.
	activePendingRSI := make(map[string]bool)
	if pending, pErr := approvals.List(vaultDir); pErr == nil {
		for _, p := range pending {
			if p.Metadata != nil {
				if rid := strings.TrimSpace(p.Metadata["rsiId"]); rid != "" {
					activePendingRSI[rid] = true
				}
			}
		}
	}

	// 1. Archive stale draft / failed / verified / orphaned proposed hypotheses into hypotheses/archived/
	hyps, _ := ListHypotheses(vaultDir)
	archHypDir := filepath.Join(HypothesesDir(vaultDir), "archived")
	for _, h := range hyps {
		if h.Status != "draft" && h.Status != "failed" && h.Status != "archived" && h.Status != "verified" && h.Status != "proposed" {
			continue
		}
		origStatus := h.Status
		stale := origStatus == "archived" || origStatus == "failed"
		if !stale && origStatus == "proposed" && !activePendingRSI[h.ID] {
			stale = true
		}
		if !stale {
			if ts, err := time.Parse(time.RFC3339, h.CreatedAt); err == nil && ts.Before(cutoff) {
				stale = true
			}
		}
		if !stale {
			continue
		}
		h.Status = "archived"
		src := filepath.Join(HypothesesDir(vaultDir), h.ID+".json")
		dst := filepath.Join(archHypDir, h.ID+".json")
		_ = withRSILock(vaultDir, func() error {
			if err := store.WriteJSONAtomic(dst, h, 0o600); err != nil {
				return err
			}
			_ = os.Remove(src)
			return nil
		})
		rep.ArchivedDrafts++
		if origStatus == "verified" {
			rep.ArchivedStaleVerified++
		} else if origStatus == "proposed" {
			rep.ArchivedOrphanProposed++
		}
	}

	// 2. Archive ghost canaries whose target files / rule blocks no longer exist on disk (or whose skill is uninstalled)
	if recs, err := LoadArchive(vaultDir); err == nil && len(recs) > 0 {
		changed := false
		for i := range recs {
			if recs[i].Status == "canary" {
				sk := targetSkillFromFiles(recs[i].TargetFiles)
				if !ruleExistsOnDisk(rootDir, vaultDir, recs[i]) || (sk != "" && !IsInstalledOrActiveSkill(vaultDir, sk)) {
					recs[i].Status = "archived"
					rep.ArchivedCanaries++
					changed = true
				}
			}
		}
		if changed {
			_ = SaveArchive(vaultDir, recs)
		}
	}

	// 3. Remove retired general.md overlay and archive phantom overlays for uninstalled skills
	rulesDir := filepath.Join(vaultDir, "memory", "rsi", "rules")
	genPath := filepath.Join(rulesDir, "general.md")
	if _, err := os.Stat(genPath); err == nil {
		if rErr := os.Remove(genPath); rErr == nil {
			rep.RemovedGeneralFile = true
		}
	}
	if entries, err := os.ReadDir(rulesDir); err == nil {
		archRulesDir := filepath.Join(rulesDir, "archived")
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
				continue
			}
			slug := strings.TrimSuffix(e.Name(), ".md")
			if slug == "general" || IsInstalledOrActiveSkill(vaultDir, slug) {
				continue
			}
			src := filepath.Join(rulesDir, e.Name())
			dst := filepath.Join(archRulesDir, e.Name())
			if raw, rErr := os.ReadFile(src); rErr == nil {
				_ = withRSILock(vaultDir, func() error {
					if wErr := store.WriteAtomic(dst, raw, 0o600); wErr != nil {
						return wErr
					}
					_ = os.Remove(src)
					return nil
				})
				rep.ArchivedPhantomOverlays++
			}
		}
	}

	// 4. Deduplicate observations.jsonl, repair min/max timestamps, decay quiet clusters (>=21d),
	//    prune stale singleton noise (>14d), and cap to <= 1,000 highest-impact rows.
	if obsList, err := LoadObservations(vaultDir); err == nil {
		rep.ObservationsBefore = len(obsList)
		byFP := make(map[string]*FrictionEvent, len(obsList))
		var order []string
		for _, ev := range obsList {
			sig := ev.CommandPattern
			if sig == "" {
				sig = ev.ErrorExcerpt
			}
			newFP := computeFingerprint(ev.Category, ev.SkillOrPkg, ev.ToolName, sig)
			ev.Fingerprint = newFP
			ev.FirstSeenAt, ev.LastSeenAt = mergeTimestampMinMax(ev.FirstSeenAt, ev.LastSeenAt, ev.FirstSeenAt)
			ev.FirstSeenAt, ev.LastSeenAt = mergeTimestampMinMax(ev.FirstSeenAt, ev.LastSeenAt, ev.LastSeenAt)
			if cur, ok := byFP[newFP]; ok {
				cur.OccurrenceCount += ev.OccurrenceCount
				if ev.WastedSteps > cur.WastedSteps {
					cur.WastedSteps = ev.WastedSteps
				}
				for _, cid := range ev.ConversationIDs {
					if cid != "" && !slices.Contains(cur.ConversationIDs, cid) {
						cur.ConversationIDs = append(cur.ConversationIDs, cid)
					}
				}
				cur.FirstSeenAt, cur.LastSeenAt = mergeTimestampMinMax(cur.FirstSeenAt, cur.LastSeenAt, ev.FirstSeenAt)
				cur.FirstSeenAt, cur.LastSeenAt = mergeTimestampMinMax(cur.FirstSeenAt, cur.LastSeenAt, ev.LastSeenAt)
				for _, d := range ev.ActiveDates {
					cur.ActiveDates = addSortedUniqueDate(cur.ActiveDates, d)
				}
				for _, d := range ev.ConvStartDates {
					cur.ConvStartDates = addSortedUniqueDate(cur.ConvStartDates, d)
				}
				if ev.Origin == "user_correction" {
					cur.Origin = "user_correction"
				}
				if ev.Status == "applied" {
					cur.Status = "applied"
				}
				cur.ImpactScore = computeImpactScore(cur.OccurrenceCount, cur.WastedSteps, cur.MeanWastedTokens)
				continue
			}
			evCopy := ev
			evCopy.ActiveDates = addSortedUniqueDate(evCopy.ActiveDates, evCopy.FirstSeenAt)
			evCopy.ActiveDates = addSortedUniqueDate(evCopy.ActiveDates, evCopy.LastSeenAt)
			if evCopy.FailureClass == "" || evCopy.TargetSubstrate == "" {
				fc, sub := classifyFailureAndSubstrate(evCopy.Category, evCopy.SkillOrPkg, evCopy.CommandPattern, evCopy.ErrorExcerpt)
				evCopy.FailureClass = fc
				evCopy.TargetSubstrate = sub
			}
			evCopy.ImpactScore = computeImpactScore(evCopy.OccurrenceCount, evCopy.WastedSteps, evCopy.MeanWastedTokens)
			byFP[newFP] = &evCopy
			order = append(order, newFP)
		}

		deduped := make([]FrictionEvent, 0, len(order))
		for _, fp := range order {
			ev := *byFP[fp]
			lastTS, hasLast := time.Parse(time.RFC3339, ev.LastSeenAt)
			// Prune old single-conversation auto-mined noise (> 14d).
			if ev.Status == "open" && ev.Origin != "user_correction" && len(ev.ConversationIDs) <= 1 && hasLast == nil && lastTS.Before(singletonCutoff) {
				rep.PrunedSingletonObs++
				continue
			}
			// Self-decay open emerging clusters quiet >= 21d.
			if ev.Status == "open" && ev.Origin != "user_correction" && hasLast == nil && lastTS.Before(decayCutoff) {
				ev.Status = "decayed"
				rep.DecayedClusters++
			}
			deduped = append(deduped, ev)
		}

		// Bound observations.jsonl to <= 1,000 rows (preserving user_correction & applied first, then recency/impact).
		if len(deduped) > defaultCompactObsMaxRows {
			sort.SliceStable(deduped, func(i, j int) bool {
				pi := compactObsPriority(deduped[i])
				pj := compactObsPriority(deduped[j])
				if pi != pj {
					return pi > pj
				}
				if deduped[i].ImpactScore != deduped[j].ImpactScore {
					return deduped[i].ImpactScore > deduped[j].ImpactScore
				}
				return deduped[i].LastSeenAt > deduped[j].LastSeenAt
			})
			rep.PrunedSingletonObs += len(deduped) - defaultCompactObsMaxRows
			deduped = deduped[:defaultCompactObsMaxRows]
		}

		rep.ObservationsAfter = len(deduped)
		if len(obsList) > 0 {
			_ = SaveObservations(vaultDir, deduped)
		}
	}

	return rep, nil
}

func compactObsPriority(ev FrictionEvent) int {
	if ev.Origin == "user_correction" {
		return 4
	}
	if ev.Status == "applied" || ev.Status == "hypothesized" {
		return 3
	}
	if ev.Status == "open" && len(ev.ConversationIDs) >= 2 {
		return 2
	}
	if ev.Status == "open" {
		return 1
	}
	return 0
}

// HardBreakageShutoffEvent records a one-way deterministic shutoff of a broken active Ring-2 rule.
type HardBreakageShutoffEvent struct {
	ArchiveID string `json:"archiveId"`
	RuleID    string `json:"ruleId,omitempty"`
	Target    string `json:"target"`
	Reason    string `json:"reason"`
}

// EvaluateHardBreakageShutoff enforces Clock 1's strictly one-way safety shutoff (RFC-0044 §3.2.D):
// disables active Ring-2 overlays ONLY on hard deterministic breakage (Ring-0/quarantine breach,
// Critic-2 security/Evolve-IPI violation, uninstalled phantom skill, or corrupted rule block),
// never on noisy global token/error metric shifts.
func EvaluateHardBreakageShutoff(rootDir, vaultDir string, now time.Time) ([]HardBreakageShutoffEvent, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cfg := LoadGovernanceConfig(vaultDir)
	recs, err := LoadArchive(vaultDir)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	var shutoffs []HardBreakageShutoffEvent
	changed := false
	freezeUntil := now.AddDate(0, 0, cfg.PostRevertFreezeDays).UTC().Format(time.RFC3339)

	for i := range recs {
		r := &recs[i]
		if r.Status != "canary" && r.Status != "promoted" {
			continue
		}
		if len(r.TargetFiles) == 0 || r.RuleID == "" {
			continue
		}
		tf := r.TargetFiles[0]
		breakageReason := ""
		skill := targetSkillFromFiles(r.TargetFiles)
		switch {
		case IsRing0Path(tf):
			breakageReason = "target path inside Ring-0 Immutable TCB"
		case skill != "" && !IsInstalledOrActiveSkill(vaultDir, skill):
			breakageReason = fmt.Sprintf("target skill %q is not installed or active", skill)
		default:
			absPath, pErr := ResolveHypothesisTargetPath(rootDir, vaultDir, nil, tf)
			if pErr != nil {
				breakageReason = fmt.Sprintf("invalid target path: %v", pErr)
			} else if rawBytes, rErr := os.ReadFile(absPath); rErr == nil {
				if blk, ok := extension.ExtractRSIRuleBlock(string(rawBytes), r.RuleID); ok {
					probeHyp := &RSIHypothesis{
						ID:           r.ID,
						Ring:         Ring2SkillTrigger,
						TargetFiles:  r.TargetFiles,
						DeltaOp:      &ACEDeltaOp{Op: "add_skill_rule", RuleID: r.RuleID, Content: blk},
						ProposedDiff: "+" + strings.ReplaceAll(blk, "\n", "\n+"),
					}
					if okSec, secReason := checkSecurityDowngradeAndIPI(probeHyp); !okSec {
						breakageReason = secReason
					}
				}
			}
		}
		if breakageReason == "" {
			continue
		}

		// Take Vault git snapshot outside lock before removing broken rule block.
		_ = vault.SnapshotVault(vaultDir, "pre-rsi-shutoff-"+r.ID)
		if absPath, pErr := ResolveHypothesisTargetPath(rootDir, vaultDir, nil, tf); pErr == nil {
			if rawBytes, rErr := os.ReadFile(absPath); rErr == nil {
				if after, dErr := ApplyACEDelta(string(rawBytes), ACEDeltaOp{Op: "deprecate_skill_rule", RuleID: r.RuleID}); dErr == nil {
					_ = store.WriteAtomic(absPath, []byte(after), 0o600)
				}
			}
		}
		r.Status = "reverted"
		r.RejectionReason = "hard_breakage_shutoff: " + breakageReason
		r.SurfaceCooldownUntil = freezeUntil
		changed = true
		shutoffs = append(shutoffs, HardBreakageShutoffEvent{
			ArchiveID: r.ID,
			RuleID:    r.RuleID,
			Target:    tf,
			Reason:    breakageReason,
		})
	}
	if changed {
		if err := SaveArchive(vaultDir, recs); err != nil {
			return shutoffs, err
		}
	}
	return shutoffs, nil
}

// LongitudinalScorecard computes observation-only post-adoption causal recurrence and
// Difference-in-Differences (DiD) context against concurrent untouched control turns (RFC-0044 §3.4.C).
type LongitudinalScorecard struct {
	ArchiveID               string  `json:"archiveId"`
	Surface                 string  `json:"surface"`
	DaysSinceAdoption       int     `json:"daysSinceAdoption"`
	TargetPreErrorRatePct   float64 `json:"targetPreErrorRatePct"`
	TargetPostErrorRatePct  float64 `json:"targetPostErrorRatePct"`
	ControlPreErrorRatePct  float64 `json:"controlPreErrorRatePct"`
	ControlPostErrorRatePct float64 `json:"controlPostErrorRatePct"`
	DiDErrorDeltaPP         float64 `json:"didErrorDeltaPp"`
	TargetPreMedianUncTok   float64 `json:"targetPreMedianUncachedTokens"`
	TargetPostMedianUncTok  float64 `json:"targetPostMedianUncachedTokens"`
	ControlPreMedianUncTok  float64 `json:"controlPreMedianUncachedTokens"`
	ControlPostMedianUncTok float64 `json:"controlPostMedianUncachedTokens"`
	DiDMedianUncTokDelta    float64 `json:"didMedianUncachedTokensDelta"`
	CausalRecurrenceCount   int     `json:"causalRecurrenceCount"`
	TargetPostTurns         int     `json:"targetPostTurns"`
}

// ComputeLongitudinalScorecard evaluates an adopted archive record over symmetric pre/post windows
// (14d before vs. up to 14d after AppliedAt) using Difference-in-Differences so weekly workload shifts
// cancel out automatically. Strictly observational — never triggers automatic rollback.
func ComputeLongitudinalScorecard(vaultDir string, rec RSIArchiveRecord, now time.Time) LongitudinalScorecard {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	sc := LongitudinalScorecard{
		ArchiveID:             rec.ID,
		Surface:               rec.Surface,
		CausalRecurrenceCount: rec.HarmfulCount,
	}
	appliedTS, err := time.Parse(time.RFC3339, rec.AppliedAt)
	if err != nil {
		return sc
	}
	sc.DaysSinceAdoption = int(now.Sub(appliedTS).Hours() / 24)
	if sc.DaysSinceAdoption < 0 {
		sc.DaysSinceAdoption = 0
	}
	skill := targetSkillFromFiles(rec.TargetFiles)
	if sc.Surface == "" && skill != "" {
		sc.Surface = "skill:" + skill
	}

	window := 14 * 24 * time.Hour
	preStart := appliedTS.Add(-window)
	postEnd := appliedTS.Add(window)
	if postEnd.After(now) {
		postEnd = now
	}

	var tPreTurns, tPreErrTurns, tPostTurns, tPostErrTurns int
	var cPreTurns, cPreErrTurns, cPostTurns, cPostErrTurns int
	var tPreToks, tPostToks, cPreToks, cPostToks []int64

	_ = vault.WalkJournals(vaultDir, preStart, true, func(_ string, je vault.JournalRecord) bool {
		if je.TaintedSession {
			return true
		}
		ts, pErr := time.Parse(time.RFC3339, je.Timestamp)
		if pErr != nil || ts.Before(preStart) || ts.After(postEnd) {
			return true
		}
		isTarget := skill != "" && (slices.Contains(je.InvokedSkills, skill) ||
			strings.Contains(strings.ToLower(je.UserPrompt), skill))
		hasErr := turnErrorCount(je) > 0
		if ts.Before(appliedTS) {
			if isTarget {
				tPreTurns++
				if hasErr {
					tPreErrTurns++
				}
				if je.TurnUncachedTokens > 0 {
					tPreToks = append(tPreToks, je.TurnUncachedTokens)
				}
			} else {
				cPreTurns++
				if hasErr {
					cPreErrTurns++
				}
				if je.TurnUncachedTokens > 0 {
					cPreToks = append(cPreToks, je.TurnUncachedTokens)
				}
			}
		} else {
			if isTarget {
				tPostTurns++
				if hasErr {
					tPostErrTurns++
				}
				if je.TurnUncachedTokens > 0 {
					tPostToks = append(tPostToks, je.TurnUncachedTokens)
				}
			} else {
				cPostTurns++
				if hasErr {
					cPostErrTurns++
				}
				if je.TurnUncachedTokens > 0 {
					cPostToks = append(cPostToks, je.TurnUncachedTokens)
				}
			}
		}
		return true
	})

	pct := func(num, den int) float64 {
		if den <= 0 {
			return 0
		}
		return roundEval2(100.0 * float64(num) / float64(den))
	}
	sc.TargetPostTurns = tPostTurns
	sc.TargetPreErrorRatePct = pct(tPreErrTurns, tPreTurns)
	sc.TargetPostErrorRatePct = pct(tPostErrTurns, tPostTurns)
	sc.ControlPreErrorRatePct = pct(cPreErrTurns, cPreTurns)
	sc.ControlPostErrorRatePct = pct(cPostErrTurns, cPostTurns)
	sc.DiDErrorDeltaPP = roundEval2((sc.TargetPostErrorRatePct - sc.TargetPreErrorRatePct) - (sc.ControlPostErrorRatePct - sc.ControlPreErrorRatePct))

	sc.TargetPreMedianUncTok = roundEval2(medianInt64(tPreToks))
	sc.TargetPostMedianUncTok = roundEval2(medianInt64(tPostToks))
	sc.ControlPreMedianUncTok = roundEval2(medianInt64(cPreToks))
	sc.ControlPostMedianUncTok = roundEval2(medianInt64(cPostToks))
	sc.DiDMedianUncTokDelta = roundEval2((sc.TargetPostMedianUncTok - sc.TargetPreMedianUncTok) - (sc.ControlPostMedianUncTok - sc.ControlPreMedianUncTok))
	return sc
}

// StatusSummary summarizes the current state of the 4-stage RSI engine.
type StatusSummary struct {
	TotalObservations int                `json:"totalObservations"`
	OpenObservations  int                `json:"openObservations"`
	TotalHypotheses   int                `json:"totalHypotheses"`
	VerifiedReady     int                `json:"verifiedReady"`
	ActiveCanaries    int                `json:"activeCanaries"`
	PromotedPatches   int                `json:"promotedPatches"`
	RejectedTombstone int                `json:"rejectedTombstones"`
	ActiveSkillRules  int                `json:"activeSkillRules"`
	TotalSkills       int                `json:"totalSkills"`
	AdvisoryCount     int                `json:"advisoryCount"`
	QuotaAllowed      bool               `json:"quotaAllowed"`
	QuotaMessage      string             `json:"quotaMessage,omitempty"`
	Observations      []FrictionEvent    `json:"observations,omitempty"`
	Hypotheses        []RSIHypothesis    `json:"hypotheses,omitempty"`
	Archive           []RSIArchiveRecord `json:"archive,omitempty"`
	Advisories        []RSIAdvisory      `json:"advisories,omitempty"`
}

// GetStatus computes the comprehensive RSI engine status summary.
func GetStatus(rootDir, vaultDir string) StatusSummary {
	obs, _ := LoadObservations(vaultDir)
	hyps, _ := ListHypotheses(vaultDir)
	arch, _ := LoadArchive(vaultDir)
	advisories := ListAdvisories(vaultDir)
	quotaOK, quotaMsg := CheckQuotaCircuitBreaker(vaultDir)

	var openObs int
	for _, o := range obs {
		if o.Status == "open" {
			openObs++
		}
	}
	var verifiedReady int
	for _, h := range hyps {
		if h.Status == "verified" || (h.Verification != nil && h.Verification.AllPassed && h.Status != "approved" && h.Status != "rejected" && h.Status != "archived") {
			verifiedReady++
		}
	}
	var canaries, promoted, rejected int
	for _, a := range arch {
		switch a.Status {
		case "canary":
			canaries++
		case "promoted":
			promoted++
		case "rejected", "reverted":
			rejected++
		}
	}

	skills := DiscoverAllSkillFiles(rootDir, vaultDir)
	activeRules := 0
	for _, sp := range skills {
		if b, err := os.ReadFile(sp); err == nil {
			activeRules += len(extension.ParseRSIRules(string(b)))
		}
	}

	return StatusSummary{
		TotalObservations: len(obs),
		OpenObservations:  openObs,
		TotalHypotheses:   len(hyps),
		VerifiedReady:     verifiedReady,
		ActiveCanaries:    canaries,
		PromotedPatches:   promoted,
		RejectedTombstone: rejected,
		ActiveSkillRules:  activeRules,
		TotalSkills:       len(skills),
		AdvisoryCount:     len(advisories),
		QuotaAllowed:      quotaOK,
		QuotaMessage:      quotaMsg,
		Observations:      obs,
		Hypotheses:        hyps,
		Archive:           arch,
		Advisories:        advisories,
	}
}

func isOverlayTargetList(targets []string) bool {
	for _, t := range targets {
		if strings.HasPrefix(filepath.ToSlash(t), "local/memory/rsi/rules/") {
			return true
		}
	}
	return false
}

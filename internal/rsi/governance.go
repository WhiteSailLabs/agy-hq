package rsi

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

// GovernanceMode selects the RFC-0044 RSI evolution operating mode in <vault>/config.yaml.
const (
	ModeMultiHorizonEvolution = "multi_horizon_evolution"
	ModeDisabled              = "disabled"
	ModeLegacySign            = "legacy_sign"
)

// Substrate kinds ranked strictly by durability (RFC-0044 §3.3.B).
const (
	SubstrateCLIHarnessFix = "cli_harness_fix"
	SubstrateCompileScript = "compile_script"
	SubstrateRoutingConfig = "routing_config"
	SubstrateSkillRefactor = "skill_refactor"
	SubstratePromptRule    = "prompt_rule"
)

// GovernanceConfig holds all configurable multi-horizon thresholds parsed from <vault>/config.yaml `rsi:`.
type GovernanceConfig struct {
	GovernanceMode string `json:"governanceMode"`

	// Clock 1 — Daily hygiene & compaction
	ObservationMaxRows          int `json:"observationMaxRows"`
	ObservationSingletonTTLDays int `json:"observationSingletonTtlDays"`
	ClusterQuietDecayDays       int `json:"clusterQuietDecayDays"`
	LearnedWindowDays           int `json:"learnedWindowDays"`

	// Clock 2 — Multi-week persistence & weekly offline paired replay
	PersistenceMinConvStartDays int    `json:"persistenceMinConvStartDays"`
	PersistenceMinISOWeeks      int    `json:"persistenceMinIsoWeeks"`
	PersistenceActiveWithinDays int    `json:"persistenceActiveWithinDays"`
	WeeklyShadowWeekday         string `json:"weeklyShadowWeekday"`
	WeeklyReplayMaxCandidates   int    `json:"weeklyReplayMaxCandidates"`
	WeeklyReplayFailTraces      int    `json:"weeklyReplayFailTraces"`
	WeeklyReplayPassTraces      int    `json:"weeklyReplayPassTraces"`
	WeeklyReplayMaxGateCalls    int    `json:"weeklyReplayMaxGateCalls"`
	ReplayModel                 string `json:"replayModel,omitempty"`

	// Clock 3 — Bi-weekly Evolution Brief & anti-swing hysteresis
	EvolutionCadenceDays   int `json:"evolutionCadenceDays"`
	EvolutionMaxPackets    int `json:"evolutionMaxPackets"`
	SurfaceCooldownDays    int `json:"surfaceCooldownDays"`
	PostRevertFreezeDays   int `json:"postRevertFreezeDays"`
	MaxPromptRulesPerSkill int `json:"maxPromptRulesPerSkill"`
	MaxGlobalPromptRules   int `json:"maxGlobalPromptRules"`
}

// DefaultGovernanceConfig returns the RFC-0044 baseline multi-horizon configuration.
func DefaultGovernanceConfig() GovernanceConfig {
	return GovernanceConfig{
		GovernanceMode:              ModeMultiHorizonEvolution,
		ObservationMaxRows:          1000,
		ObservationSingletonTTLDays: 14,
		ClusterQuietDecayDays:       21,
		LearnedWindowDays:           30,
		PersistenceMinConvStartDays: 3,
		PersistenceMinISOWeeks:      2,
		PersistenceActiveWithinDays: 14,
		WeeklyShadowWeekday:         "sunday",
		WeeklyReplayMaxCandidates:   2,
		WeeklyReplayFailTraces:      6,
		WeeklyReplayPassTraces:      6,
		WeeklyReplayMaxGateCalls:    24,
		EvolutionCadenceDays:        14,
		EvolutionMaxPackets:         3,
		SurfaceCooldownDays:         30,
		PostRevertFreezeDays:        30,
		MaxPromptRulesPerSkill:      3,
		MaxGlobalPromptRules:        12,
	}
}

// LoadGovernanceConfig reads `<vault>/config.yaml` and parses the `rsi:` section.
// Missing files or absent sections fall back to DefaultGovernanceConfig; invalid config fails closed
// by returning defaults so a malformed edit never weakens safety invariants.
func LoadGovernanceConfig(vaultDir string) GovernanceConfig {
	if strings.TrimSpace(vaultDir) == "" {
		return DefaultGovernanceConfig()
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return DefaultGovernanceConfig()
	}
	cfg, pErr := ParseAndValidateGovernanceConfig(string(raw))
	if pErr != nil {
		return DefaultGovernanceConfig()
	}
	return cfg
}

// ParseAndValidateGovernanceConfig parses and validates the top-level `rsi:` block of a config.yaml string.
func ParseAndValidateGovernanceConfig(raw string) (GovernanceConfig, error) {
	cfg := DefaultGovernanceConfig()
	inRSI := false
	rsiIndent := -1

	parsePosInt := func(key, val string, minVal, maxVal int) (int, error) {
		n, err := strconv.Atoi(strings.TrimSpace(yamlmini.UnquoteScalar(val)))
		if err != nil {
			return 0, fmt.Errorf("rsi.%s must be an integer (got %q)", key, val)
		}
		if n < minVal || n > maxVal {
			return 0, fmt.Errorf("rsi.%s=%d out of allowed bounds [%d, %d]", key, n, minVal, maxVal)
		}
		return n, nil
	}

	for _, rawLine := range yamlmini.Lines(raw) {
		clean := yamlmini.StripComment(rawLine)
		if strings.TrimSpace(clean) == "" {
			continue
		}
		indent := yamlmini.LeadingIndent(rawLine)
		if !inRSI {
			if indent == 0 {
				if k, v, ok := yamlmini.SplitKV(clean); ok && k == "rsi" && strings.TrimSpace(v) == "" {
					inRSI = true
					rsiIndent = 0
				}
			}
			continue
		}
		if indent <= rsiIndent {
			break
		}
		k, v, ok := yamlmini.SplitKV(clean)
		if !ok {
			continue
		}
		uv := strings.TrimSpace(yamlmini.UnquoteScalar(v))
		var err error
		switch k {
		case "governance_mode":
			mode := strings.ToLower(uv)
			switch mode {
			case ModeMultiHorizonEvolution, ModeDisabled, ModeLegacySign:
				cfg.GovernanceMode = mode
			default:
				return cfg, fmt.Errorf("invalid rsi.governance_mode %q (want %s | %s | %s)", uv, ModeMultiHorizonEvolution, ModeDisabled, ModeLegacySign)
			}
		case "observation_max_rows":
			cfg.ObservationMaxRows, err = parsePosInt(k, v, 50, 10000)
		case "observation_singleton_ttl_days":
			cfg.ObservationSingletonTTLDays, err = parsePosInt(k, v, 1, 90)
		case "cluster_quiet_decay_days":
			cfg.ClusterQuietDecayDays, err = parsePosInt(k, v, 7, 120)
		case "learned_window_days":
			cfg.LearnedWindowDays, err = parsePosInt(k, v, 7, 180)
		case "persistence_min_conv_start_days":
			cfg.PersistenceMinConvStartDays, err = parsePosInt(k, v, 1, 30)
		case "persistence_min_iso_weeks":
			cfg.PersistenceMinISOWeeks, err = parsePosInt(k, v, 1, 12)
		case "persistence_active_within_days":
			cfg.PersistenceActiveWithinDays, err = parsePosInt(k, v, 1, 60)
		case "weekly_shadow_weekday":
			day := strings.ToLower(uv)
			if _, ok := parseWeekdayName(day); !ok {
				return cfg, fmt.Errorf("invalid rsi.weekly_shadow_weekday %q", uv)
			}
			cfg.WeeklyShadowWeekday = day
		case "weekly_replay_max_candidates":
			cfg.WeeklyReplayMaxCandidates, err = parsePosInt(k, v, 1, 10)
		case "weekly_replay_fail_traces":
			cfg.WeeklyReplayFailTraces, err = parsePosInt(k, v, 2, 20)
		case "weekly_replay_pass_traces":
			cfg.WeeklyReplayPassTraces, err = parsePosInt(k, v, 2, 20)
		case "weekly_replay_max_gate_calls":
			cfg.WeeklyReplayMaxGateCalls, err = parsePosInt(k, v, 1, 100)
		case "replay_model":
			cfg.ReplayModel = uv
		case "evolution_cadence_days":
			cfg.EvolutionCadenceDays, err = parsePosInt(k, v, 7, 60)
		case "evolution_max_packets":
			cfg.EvolutionMaxPackets, err = parsePosInt(k, v, 1, 10)
		case "surface_cooldown_days":
			cfg.SurfaceCooldownDays, err = parsePosInt(k, v, 7, 180)
		case "post_revert_freeze_days":
			cfg.PostRevertFreezeDays, err = parsePosInt(k, v, 7, 180)
		case "max_prompt_rules_per_skill":
			cfg.MaxPromptRulesPerSkill, err = parsePosInt(k, v, 1, 10)
		case "max_global_prompt_rules":
			cfg.MaxGlobalPromptRules, err = parsePosInt(k, v, 1, 30)
		}
		if err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func parseWeekdayName(day string) (time.Weekday, bool) {
	switch strings.ToLower(strings.TrimSpace(day)) {
	case "sunday", "sun":
		return time.Sunday, true
	case "monday", "mon":
		return time.Monday, true
	case "tuesday", "tue":
		return time.Tuesday, true
	case "wednesday", "wed":
		return time.Wednesday, true
	case "thursday", "thu":
		return time.Thursday, true
	case "friday", "fri":
		return time.Friday, true
	case "saturday", "sat":
		return time.Saturday, true
	default:
		return time.Sunday, false
	}
}

// PersistenceProof summarizes the longitudinal multi-week recurrence evidence for an observation cluster.
type PersistenceProof struct {
	DistinctStartDays int    `json:"distinctStartDays"`
	DistinctISOWeeks  int    `json:"distinctIsoWeeks"`
	DistinctConvs     int    `json:"distinctConvs"`
	TotalOccurrences  int    `json:"totalOccurrences"`
	FirstSeenDate     string `json:"firstSeenDate"`
	LastSeenDate      string `json:"lastSeenDate"`
	ActiveRecently    bool   `json:"activeRecently"`
}

// ComputePersistenceProof evaluates true cross-conversation start-date and ISO-week persistence.
func ComputePersistenceProof(ev FrictionEvent, cfg GovernanceConfig, now time.Time) PersistenceProof {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dates := ev.ConvStartDates
	if len(dates) == 0 {
		dates = ev.ActiveDates
	}
	if len(dates) == 0 {
		if d := utcDateFromTS(ev.FirstSeenAt); d != "" {
			dates = addSortedUniqueDate(dates, d)
		}
		if d := utcDateFromTS(ev.LastSeenAt); d != "" {
			dates = addSortedUniqueDate(dates, d)
		}
	}

	weeks := make(map[string]bool)
	for _, d := range dates {
		if parsed, err := time.Parse("2006-01-02", d); err == nil {
			yr, wk := parsed.ISOWeek()
			weeks[fmt.Sprintf("%04d-W%02d", yr, wk)] = true
		}
	}
	distinctConvs := len(ev.ConversationIDs)
	if distinctConvs == 0 && ev.OccurrenceCount > 0 {
		distinctConvs = 1
	}

	activeWindow := time.Duration(cfg.PersistenceActiveWithinDays) * 24 * time.Hour
	if activeWindow <= 0 {
		activeWindow = 14 * 24 * time.Hour
	}
	activeRecently := false
	if ts, err := time.Parse(time.RFC3339, ev.LastSeenAt); err == nil {
		activeRecently = !ts.Before(now.Add(-activeWindow))
	}

	firstDate := utcDateFromTS(ev.FirstSeenAt)
	lastDate := utcDateFromTS(ev.LastSeenAt)
	if firstDate == "" && len(dates) > 0 {
		firstDate = dates[0]
	}
	if lastDate == "" && len(dates) > 0 {
		lastDate = dates[len(dates)-1]
	}

	return PersistenceProof{
		DistinctStartDays: len(dates),
		DistinctISOWeeks:  len(weeks),
		DistinctConvs:     distinctConvs,
		TotalOccurrences:  ev.OccurrenceCount,
		FirstSeenDate:     firstDate,
		LastSeenDate:      lastDate,
		ActiveRecently:    activeRecently,
	}
}

// CanonicalClusterKey builds a stable root-cause cluster identifier used for root-cluster tombstoning.
func CanonicalClusterKey(ev FrictionEvent) string {
	surface := strings.ToLower(strings.TrimSpace(ev.SkillOrPkg))
	if surface == "" {
		surface = "general"
	}
	fp := strings.TrimSpace(ev.Fingerprint)
	if fp == "" {
		sig := ev.CommandPattern
		if sig == "" {
			sig = ev.ErrorExcerpt
		}
		fp = computeFingerprint(ev.Category, surface, ev.ToolName, sig)
	}
	return fmt.Sprintf("%s:%s:%s", ev.Category, surface, fp)
}

// SubstrateDurabilityRank orders evolution substrates from most durable (1) to last resort (5).
func SubstrateDurabilityRank(substrate string) int {
	switch substrate {
	case SubstrateCLIHarnessFix:
		return 1
	case SubstrateCompileScript:
		return 2
	case SubstrateRoutingConfig:
		return 3
	case SubstrateSkillRefactor:
		return 4
	case SubstratePromptRule:
		return 5
	default:
		return 6
	}
}

// ClassifyEvolutionSubstrate routes a FrictionEvent onto the most durable structural substrate
// capable of resolving the root cause, demoting prompt rules strictly to last resort (RFC-0044 §3.3.B).
func ClassifyEvolutionSubstrate(vaultDir string, ev FrictionEvent) (substrate string, surface string, durabilityRank int) {
	skill := strings.TrimSpace(ev.SkillOrPkg)
	lowerCmd := strings.ToLower(strings.TrimSpace(ev.CommandPattern))
	lowerErr := strings.ToLower(strings.TrimSpace(ev.ErrorExcerpt))

	// Priority 1: CLI / Harness / Hook code fixes (Ring 1)
	if strings.HasPrefix(skill, "internal/") || ev.TargetSubstrate == "ring1_cli_triage" ||
		isOwnedHQCommand(ev.CommandPattern) || ev.Category == FrictionPreTool {
		surf := skill
		if surf == "" || surf == "general" {
			surf = "cli:" + strings.TrimSpace(ev.ToolName)
		}
		if surf == "cli:" {
			surf = "cli:hq"
		}
		return SubstrateCLIHarnessFix, surf, 1
	}

	// Priority 2: Compiled deterministic helper scripts (repeated multi-step workflows / shell pipelines)
	if ev.Category == FrictionWorkflowBloat || ev.TargetSubstrate == "compile_script_or_route" ||
		strings.Contains(lowerCmd, "python") || strings.Contains(lowerCmd, "jq ") ||
		strings.Contains(lowerCmd, "curl ") || ev.WastedSteps >= 5 {
		surf := "workflow:" + skill
		if skill == "" || skill == "general" {
			surf = "workflow:" + strings.TrimSpace(ev.ToolName)
		}
		return SubstrateCompileScript, surf, 2
	}

	// Priority 3: Routing / Config / Proactive threshold tuning
	if ev.Category == FrictionQuotaAnomaly || ev.Category == FrictionProactiveNoise ||
		strings.Contains(lowerErr, "rate limit") || strings.Contains(lowerErr, "429") ||
		strings.Contains(lowerErr, "cooldown") {
		surf := "config:" + skill
		if skill == "" || skill == "general" {
			surf = "config:routing"
		}
		return SubstrateRoutingConfig, surf, 3
	}

	// Priority 4: Installed active Skill structural refactor (preferred over append-only prompt bullets)
	if IsInstalledOrActiveSkill(vaultDir, skill) {
		if ev.Category == FrictionDraftEdited || ev.WastedSteps >= 3 || ev.OccurrenceCount >= 5 {
			return SubstrateSkillRefactor, "skill:" + skill, 4
		}
		// Priority 5: Prompt Rule — strict last resort on installed active skills only
		return SubstratePromptRule, "skill:" + skill, 5
	}

	// Uninstalled or generic friction cannot mutate a phantom skill; route to CLI/script triage.
	return SubstrateCLIHarnessFix, "cli:" + strings.TrimSpace(ev.ToolName), 1
}

// IsSurfaceInCooldown reports whether surface has an active burn-in, surface cooldown, or post-revert
// freeze window in archive.jsonl.
func IsSurfaceInCooldown(arch []RSIArchiveRecord, surface string, now time.Time) (bool, string) {
	surf := strings.ToLower(strings.TrimSpace(surface))
	if surf == "" {
		return false, ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, r := range arch {
		recSurf := strings.ToLower(strings.TrimSpace(r.Surface))
		if recSurf == "" {
			if sk := targetSkillFromFiles(r.TargetFiles); sk != "" {
				recSurf = "skill:" + strings.ToLower(sk)
			}
		}
		if recSurf != surf {
			continue
		}
		for _, lockTS := range []string{r.SurfaceCooldownUntil, r.BurnInUntil} {
			if lockTS == "" {
				continue
			}
			if until, err := time.Parse(time.RFC3339, lockTS); err == nil && until.After(now) {
				return true, fmt.Sprintf("surface %q locked until %s by %s (%s)", surface, until.UTC().Format("2006-01-02"), r.ID, r.Status)
			}
		}
	}
	return false, ""
}

// IsClusterTombstoned checks whether ev's root cluster or fingerprint was previously dismissed/reverted.
func IsClusterTombstoned(arch []RSIArchiveRecord, ev FrictionEvent) (bool, string) {
	ck := CanonicalClusterKey(ev)
	for _, r := range arch {
		if r.Status != "rejected" && r.Status != "reverted" {
			continue
		}
		if r.ClusterKey != "" && r.ClusterKey == ck {
			return true, fmt.Sprintf("root cluster %s tombstoned by %s (%s)", ck, r.ID, r.Status)
		}
		if ev.Fingerprint != "" && slices.Contains(r.SourceFingerprints, ev.Fingerprint) {
			return true, fmt.Sprintf("fingerprint %s tombstoned by %s (%s)", ev.Fingerprint, r.ID, r.Status)
		}
	}
	return false, ""
}

// QualifiesForShadowReplay applies the RFC-0044 Clock 2 multi-week persistence low-pass filter.
// Short-lived bursts (<=48h or single ISO week) are dropped silently in shadow without surfacing.
func QualifiesForShadowReplay(vaultDir string, ev FrictionEvent, cfg GovernanceConfig, arch []RSIArchiveRecord, now time.Time) (bool, PersistenceProof, string) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	proof := ComputePersistenceProof(ev, cfg, now)
	if ev.Status != "open" {
		return false, proof, fmt.Sprintf("status is %q (not open)", ev.Status)
	}
	if ev.Tainted {
		return false, proof, "observation originated in tainted session"
	}
	if tomb, reason := IsClusterTombstoned(arch, ev); tomb {
		return false, proof, reason
	}
	_, surface, _ := ClassifyEvolutionSubstrate(vaultDir, ev)
	if locked, reason := IsSurfaceInCooldown(arch, surface, now); locked {
		return false, proof, reason
	}

	if !proof.ActiveRecently {
		return false, proof, fmt.Sprintf("inactive beyond %dd window (last seen %s)", cfg.PersistenceActiveWithinDays, proof.LastSeenDate)
	}

	// Explicit user corrections fast-track after >= 2 distinct days (still preventing 1-off momentary noise).
	if ev.Origin == "user_correction" {
		if proof.DistinctStartDays < 2 {
			return false, proof, fmt.Sprintf("user_correction requires >=2 distinct days (have %d)", proof.DistinctStartDays)
		}
		return true, proof, "qualified (explicit user_correction across >=2 days)"
	}

	minDays := cfg.PersistenceMinConvStartDays
	if minDays <= 0 {
		minDays = 3
	}
	minWeeks := cfg.PersistenceMinISOWeeks
	if minWeeks <= 0 {
		minWeeks = 2
	}
	if proof.DistinctConvs < minDays {
		return false, proof, fmt.Sprintf("insufficient distinct conversations (%d < %d)", proof.DistinctConvs, minDays)
	}
	if proof.DistinctStartDays < minDays {
		return false, proof, fmt.Sprintf("short-horizon burst: %d distinct start days < %d required", proof.DistinctStartDays, minDays)
	}
	if proof.DistinctISOWeeks < minWeeks {
		return false, proof, fmt.Sprintf("single-week spike: %d distinct ISO weeks < %d required", proof.DistinctISOWeeks, minWeeks)
	}
	return true, proof, fmt.Sprintf("qualified (%d start days across %d ISO weeks, %d convs)", proof.DistinctStartDays, proof.DistinctISOWeeks, proof.DistinctConvs)
}

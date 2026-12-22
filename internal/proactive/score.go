package proactive

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

const (
	DefaultMaxDailyPrepSpawns      = 12
	DefaultMaxActivePrepared       = 10
	DefaultMaxDailyGateCalls       = 30
	DefaultMaxInterruptsPerBatch   = 5
	DefaultMaxTaintedDecidePerHr   = 8
	DefaultMaxTaintedDecidePerDay  = 20
	DefaultMaxDailyDraftSpawns     = 6
	DefaultMaxDailyAutoDraftSpawns = 10
	AutoDraftPassiveReserve        = 3
)

// Config holds optional settings parsed from the `proactive:` block of `<vault>/config.yaml`.
type Config struct {
	WorkAheadEnabled        bool
	AutoDraftEnabled        bool
	ConsolePrimarySurface   bool
	MobilePushPolicy        string
	MaxDailyPrepSpawns      int
	MaxActivePrepared       int
	MaxDailyGateCalls       int
	MaxInterruptsPerBatch   int
	MaxTaintedDecidePerHr   int
	MaxTaintedDecidePerDay  int
	MaxDailyDraftSpawns     int
	MaxDailyAutoDraftSpawns int
	ReadRoots               []string
}

// DefaultConfig returns the default proactive Chief-of-Staff pipeline configuration.
func DefaultConfig() Config {
	return Config{
		WorkAheadEnabled:        true,
		AutoDraftEnabled:        true,
		ConsolePrimarySurface:   true,
		MobilePushPolicy:        "when_away",
		MaxDailyPrepSpawns:      DefaultMaxDailyPrepSpawns,
		MaxActivePrepared:       DefaultMaxActivePrepared,
		MaxDailyGateCalls:       DefaultMaxDailyGateCalls,
		MaxInterruptsPerBatch:   DefaultMaxInterruptsPerBatch,
		MaxTaintedDecidePerHr:   DefaultMaxTaintedDecidePerHr,
		MaxTaintedDecidePerDay:  DefaultMaxTaintedDecidePerDay,
		MaxDailyDraftSpawns:     DefaultMaxDailyDraftSpawns,
		MaxDailyAutoDraftSpawns: DefaultMaxDailyAutoDraftSpawns,
	}
}

// LoadConfig reads the optional `proactive:` section from `<vault>/config.yaml`.
// Legacy keys (`editorial_gate_enabled`, `prep_score_threshold`, `passive_tainted_surface_threshold`)
// are silently ignored for backward compatibility with existing vaults.
func LoadConfig(vaultDir string) Config {
	cfg := DefaultConfig()
	if strings.TrimSpace(vaultDir) == "" {
		return cfg
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return cfg
	}
	content := string(raw)
	inProactive := false
	for _, line := range yamlmini.Lines(content) {
		clean := yamlmini.StripComment(line)
		if clean == "" {
			continue
		}
		if yamlmini.LeadingIndent(line) == 0 && !strings.HasPrefix(clean, "-") {
			inProactive = strings.HasPrefix(clean, "proactive:")
			continue
		}
		if !inProactive || strings.HasPrefix(clean, "-") {
			continue
		}
		k, rv, ok := yamlmini.SplitKV(clean)
		if !ok {
			continue
		}
		v := yamlmini.UnquoteScalar(rv)
		switch k {
		case "work_ahead_enabled":
			cfg.WorkAheadEnabled = !strings.EqualFold(v, "false")
		case "auto_draft_enabled":
			cfg.AutoDraftEnabled = !strings.EqualFold(v, "false")
		case "console_primary_surface":
			cfg.ConsolePrimarySurface = !strings.EqualFold(v, "false")
		case "mobile_push_policy":
			switch strings.ToLower(v) {
			case "when_away", "always", "never":
				cfg.MobilePushPolicy = strings.ToLower(v)
			}
		case "max_daily_prep_spawns":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.MaxDailyPrepSpawns = n
			}
		case "max_active_prepared":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.MaxActivePrepared = n
			}
		case "max_daily_gate_calls":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.MaxDailyGateCalls = n
			}
		case "max_interrupts_per_batch":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.MaxInterruptsPerBatch = n
			}
		case "max_tainted_decide_per_hour":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.MaxTaintedDecidePerHr = n
			}
		case "max_tainted_decide_per_day":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.MaxTaintedDecidePerDay = n
			}
		case "max_daily_draft_spawns":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.MaxDailyDraftSpawns = n
			}
		case "max_daily_auto_draft_spawns":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				cfg.MaxDailyAutoDraftSpawns = n
			}
		}
	}
	cfg.ReadRoots = yamlmini.ExtractSectionStringList(content, "proactive", "read_roots")
	return cfg
}

// IsAllowedWorkAheadDetector enforces the RFC-0038 positive detector allowlist for trusted local
// `work-ahead-prep` workers: `D7:waiting_sla_breach`, `D9:workspace_review_pulse`, and
// self-organized `D1:pre_meeting_prep` (`organizerSelf == true`) only (never tainted items or D6).
func IsAllowedWorkAheadDetector(detector string, organizerSelf, tainted bool) bool {
	if tainted {
		return false
	}
	switch strings.TrimSpace(detector) {
	case "D7:waiting_sla_breach", "D9:workspace_review_pulse":
		return true
	case "D1:pre_meeting_prep":
		return organizerSelf
	default:
		return false
	}
}

// CountActivePrepared counts Stage B prepped OutboxItems classified as ask, signoff_context, or fyi (RFC-0039 M13).
func CountActivePrepared(items []outbox.OutboxItem, ctx outbox.ClassifyContext, now time.Time) int {
	n := 0
	for _, it := range items {
		if !it.PrepCompleted {
			continue
		}
		switch outbox.Classify(it, ctx, now).Disposition {
		case outbox.DispAsk, outbox.DispSignoffContext, outbox.DispFYI:
			n++
		}
	}
	return n
}

// CanSpawnPrep checks the daily Stage B prep spawn sub-cap and active prepared queue cap.
func CanSpawnPrep(prepSpawnsToday, activePrepared int, cfg Config) bool {
	if !cfg.WorkAheadEnabled {
		return false
	}
	if cfg.MaxDailyPrepSpawns > 0 && prepSpawnsToday >= cfg.MaxDailyPrepSpawns {
		return false
	}
	if cfg.MaxActivePrepared > 0 && activePrepared >= cfg.MaxActivePrepared {
		return false
	}
	return true
}

func parseCompactDuration(s string) (time.Duration, bool) {
	t := strings.ToLower(strings.TrimSpace(s))
	if t == "" {
		return 0, false
	}
	if d, err := time.ParseDuration(t); err == nil {
		return d, true
	}
	if strings.HasSuffix(t, "d") && len(t) >= 2 {
		if days, err := strconv.Atoi(strings.TrimSuffix(t, "d")); err == nil {
			return time.Duration(days) * 24 * time.Hour, true
		}
	}
	return 0, false
}

func parseCooldownSelector(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if idx := strings.LastIndexAny(s, " \t"); idx > 0 {
		tail := strings.TrimSpace(s[idx+1:])
		if d, ok := parseCompactDuration(tail); ok {
			if d <= 0 {
				return "", false
			}
			return strings.TrimSpace(s[:idx]), true
		}
	}
	return s, true
}

func normalizeLearnedSelector(raw string) string {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	for _, pref := range []string{"subject:", "from:", "domain:", "connector:"} {
		if strings.HasPrefix(low, pref) {
			s = strings.TrimSpace(s[len(pref):])
			s = strings.Trim(s, `"'`)
			break
		}
	}
	return strings.TrimSpace(s)
}

// matchLearnedTighten checks tighten-only Suppress:/Downrank:/Cooldown: directives from rules/learned.md.
// Because these rules can only demote (never promote), matching title/scope/skill/connector is strictly fail-closed.
func matchLearnedTighten(learnedRules string, item outbox.OutboxItem) (verdict string, matchedLine string) {
	if strings.TrimSpace(learnedRules) == "" {
		return "", ""
	}
	hay := strings.ToLower(strings.Join([]string{item.SourceSkill, item.Scope, item.EntityKey, item.Connector, item.ThreadKey, item.Title}, " "))
	for _, raw := range yamlmini.Lines(learnedRules) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var target, v string
		switch {
		case strings.HasPrefix(line, "Suppress:"):
			target = normalizeLearnedSelector(strings.TrimPrefix(line, "Suppress:"))
			v = "drop"
		case strings.HasPrefix(line, "Downrank:"):
			target = normalizeLearnedSelector(strings.TrimPrefix(line, "Downrank:"))
			v = "rollup"
		case strings.HasPrefix(line, "Cooldown:"):
			sel, ok := parseCooldownSelector(strings.TrimPrefix(line, "Cooldown:"))
			if !ok {
				continue
			}
			target = normalizeLearnedSelector(sel)
			v = "rollup"
		default:
			continue
		}
		if len(target) >= 3 && strings.Contains(hay, strings.ToLower(target)) {
			return v, line
		}
	}
	return "", ""
}

// EvaluateDeterministicGate executes the purely deterministic Stage C editorial gate (RFC-0041 D3=3B):
// untainted criticals, corroborated <24h deadlines, active goal/waiting matches, and security alerts
// always surface; tighten-only rules in rules/learned.md may drop or roll up; no arithmetic score veto.
func EvaluateDeterministicGate(item outbox.OutboxItem, learnedRules string, _ Config, now time.Time) outbox.EditorialGateDecision {
	if now.IsZero() {
		now = time.Now()
	}
	if item.Critical && !item.Tainted {
		return outbox.EditorialGateDecision{Verdict: "surface", Reason: "critical_untainted"}
	}
	if outbox.HasCorroboratedImminentDeadline(item, now) {
		return outbox.EditorialGateDecision{Verdict: "surface", Reason: "corroborated_deadline_lt_24h"}
	}
	if outbox.HasSignalFlag(item, "active_goal_match") || outbox.HasSignalFlag(item, "waiting_on_reply") {
		return outbox.EditorialGateDecision{Verdict: "surface", Reason: "goal_or_waiting_match"}
	}
	if outbox.HasSignalFlag(item, "security_alert") {
		return outbox.EditorialGateDecision{Verdict: "surface", Reason: "security_alert"}
	}
	if v, line := matchLearnedTighten(learnedRules, item); v != "" {
		return outbox.EditorialGateDecision{Verdict: v, Reason: "learned_rule: " + line}
	}
	return outbox.EditorialGateDecision{Verdict: "surface", Reason: "deterministic_pass"}
}

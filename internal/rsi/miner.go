package rsi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/redact"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/transcript"
	"github.com/zjshen14/agy-hq/internal/vault"
)

// FrictionCategory classifies the type of agentic friction observed in ground-truth telemetry.
type FrictionCategory string

const (
	FrictionErrorRecovery    FrictionCategory = "error_recovery_chain"
	FrictionPreTool          FrictionCategory = "pretool_friction"
	FrictionUserIntervention FrictionCategory = "user_intervention"
	FrictionDraftEdited      FrictionCategory = "draft_edited"
	FrictionQuotaAnomaly     FrictionCategory = "quota_anomaly"
	FrictionProactiveNoise   FrictionCategory = "proactive_noise"
	FrictionWorkflowBloat    FrictionCategory = "workflow_bloat"
)

// AttributionFaultLayer identifies where in a multi-agent hierarchy a failure originated (Who&When).
type AttributionFaultLayer string

const (
	FaultWorkerACIOrSkill AttributionFaultLayer = "worker_aci_or_skill"
	FaultDelegationPrompt AttributionFaultLayer = "delegation_prompt"
	FaultModelRouting     AttributionFaultLayer = "model_routing"
)

// FrictionEvent is an immutable ground-truth observation persisted in local/memory/rsi/observations.jsonl.
type FrictionEvent struct {
	ID               string                `json:"id"`
	Fingerprint      string                `json:"fingerprint"`
	Category         FrictionCategory      `json:"category"`
	FaultLayer       AttributionFaultLayer `json:"faultLayer"`
	FailureClass     string                `json:"failureClass,omitempty"`    // "process" | "content"
	TargetSubstrate  string                `json:"targetSubstrate,omitempty"` // "ring1_cli_triage" | "compile_script_or_route" | "ring2_skill_or_overlay" | "ring3_memory"
	Origin           string                `json:"origin,omitempty"`          // "auto_mined" | "user_correction"
	SkillOrPkg       string                `json:"skillOrPkg"`
	ToolName         string                `json:"toolName"`
	CommandPattern   string                `json:"commandPattern,omitempty"`
	ErrorExcerpt     string                `json:"errorExcerpt"`
	RecoveryAction   string                `json:"recoveryAction,omitempty"`
	WastedSteps      int                   `json:"wastedSteps"`
	MeanWastedTokens int64                 `json:"meanWastedTokens,omitempty"`
	ImpactScore      int64                 `json:"impactScore,omitempty"`
	OccurrenceCount  int                   `json:"occurrenceCount"`
	ConversationIDs  []string              `json:"conversationIds"`
	ParentConvID     string                `json:"parentConversationId,omitempty"`
	ModelName        string                `json:"modelName,omitempty"`
	FirstSeenAt      string                `json:"firstSeenAt"`
	LastSeenAt       string                `json:"lastSeenAt"`
	ActiveDates      []string              `json:"activeDates,omitempty"`
	ConvStartDates   []string              `json:"convStartDates,omitempty"`
	Tainted          bool                  `json:"tainted"`
	Status           string                `json:"status"` // "open", "hypothesized", "applied", "ignored", "decayed"
}

func withRSILock(vaultDir string, fn func() error) error {
	memDir := filepath.Join(vaultDir, "memory")
	if err := os.MkdirAll(memDir, 0o700); err != nil {
		return err
	}
	return store.With(context.Background(), store.RankMemory, filepath.Join(memDir, ".memory.lock"), func(context.Context) error {
		return fn()
	})
}

// ObservationsPath returns local/memory/rsi/observations.jsonl.
func ObservationsPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "rsi", "observations.jsonl")
}

// LoadObservations reads all FrictionEvent records from local/memory/rsi/observations.jsonl.
func LoadObservations(vaultDir string) ([]FrictionEvent, error) {
	var out []FrictionEvent
	err := store.ScanJSONL[FrictionEvent](ObservationsPath(vaultDir), 1024*1024, func(ev FrictionEvent) bool {
		if ev.ID != "" {
			out = append(out, ev)
		}
		return true
	})
	return out, err
}

// SaveObservations atomically writes the canonical FrictionEvent slice to local/memory/rsi/observations.jsonl
// under store.RankMemory with 0600 permissions.
func SaveObservations(vaultDir string, events []FrictionEvent) error {
	return withRSILock(vaultDir, func() error {
		return store.WriteJSONLAtomic(ObservationsPath(vaultDir), events, 0o600)
	})
}

var (
	reNormRFC3339  = regexp.MustCompile(`\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b`)
	reNormUUID     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reNormFlagID   = regexp.MustCompile(`(--(?:thread|id|conv|proposal|sha256|expect-diff-sha256)=)[^\s"']+`)
	reNormPrefixed = regexp.MustCompile(`\b(?:prop|obs|rsi|conv|task|msg|thread|draft)-[A-Za-z0-9_-]{4,}\b`)
	reNormLongHex  = regexp.MustCompile(`\b[0-9a-fA-F]{10,}\b`)
	reNormTmpPath  = regexp.MustCompile(`/tmp/[^\s"']+`)
	reNormLineNum  = regexp.MustCompile(`:\d+(?::\d+)?\b`)
	reNormMultiSpc = regexp.MustCompile(`\s+`)
)

// NormalizeForFingerprint strips volatile timestamps, UUIDs, thread/proposal IDs, and local paths
// so identical recurring root causes collapse into one canonical fingerprint (RFC-0029 D12).
func NormalizeForFingerprint(s string) string {
	s = transcript.StripTimestampPrefix(s)
	s = reNormRFC3339.ReplaceAllString(s, "<ts>")
	s = reNormUUID.ReplaceAllString(s, "<uuid>")
	s = reNormFlagID.ReplaceAllString(s, "$1<id>")
	s = reNormPrefixed.ReplaceAllString(s, "<id>")
	s = reNormLongHex.ReplaceAllString(s, "<hex>")
	s = redact.HomeDirPathPattern().ReplaceAllString(s, "<path>")
	s = reNormTmpPath.ReplaceAllString(s, "<tmp>")
	s = reNormLineNum.ReplaceAllString(s, ":<n>")
	s = reNormMultiSpc.ReplaceAllString(strings.TrimSpace(s), " ")
	if runes := []rune(s); len(runes) > 120 {
		s = string(runes[:120])
	}
	return strings.ToLower(s)
}

func computeFingerprint(cat FrictionCategory, skillOrPkg, toolName, normalizedSig string) string {
	norm := NormalizeForFingerprint(normalizedSig)
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", cat, skillOrPkg, toolName, norm)))
	return hex.EncodeToString(h[:])[:16]
}

func computeImpactScore(occ, wasted int, meanTokens int64) int64 {
	if occ <= 0 {
		occ = 1
	}
	if wasted <= 0 {
		wasted = 1
	}
	stepScore := int64(occ*wasted) * 100
	tokenScore := (meanTokens * int64(occ)) / 1000
	return stepScore + tokenScore
}

func isDevTDDOrBenignNoMatch(cmdLine, errExcerpt string) bool {
	c := strings.ToLower(strings.TrimSpace(cmdLine))
	e := strings.ToLower(strings.TrimSpace(errExcerpt))
	if c == "" {
		return false
	}
	// Strip leading cd ... && prefix when inspecting the actual command.
	lastSeg := c
	if idx := strings.LastIndex(c, "&&"); idx >= 0 {
		lastSeg = strings.TrimSpace(c[idx+2:])
	}
	// Normal engineering TDD / build / CI runs are expected to fail while iterating.
	for _, devPrefix := range []string{
		"go test", "go build", "go vet", "gofmt",
		"./bin/hq ci ", "bin/hq ci ", "hq ci ",
		"npm test", "pnpm test", "yarn test", "pytest", "cargo test", "cargo check", "make test",
	} {
		if strings.HasPrefix(lastSeg, devPrefix) || strings.HasPrefix(c, devPrefix) {
			return true
		}
	}
	// Compiler/vet errors wrapped in compound shell commands.
	if strings.Contains(e, "vet: ") || strings.Contains(e, "too many arguments in call to ") || strings.Contains(e, "undefined: ") {
		if strings.Contains(c, "go vet") || strings.Contains(c, "go build") || strings.Contains(c, "go test") {
			return true
		}
	}
	// Benign grep/rg exit-1 no-match (not a usage/syntax/permission error).
	if strings.HasPrefix(lastSeg, "grep ") || strings.HasPrefix(lastSeg, "rg ") || strings.HasPrefix(lastSeg, "git grep ") {
		if strings.Contains(e, "command exited with code 1") &&
			!strings.Contains(e, "invalid option") &&
			!strings.Contains(e, "unrecognized option") &&
			!strings.Contains(e, "no such file") &&
			!strings.Contains(e, "permission denied") {
			return true
		}
	}
	return false
}

func isOwnedHQCommand(cmdLine string) bool {
	c := strings.ToLower(strings.TrimSpace(cmdLine))
	if idx := strings.LastIndex(c, "&&"); idx >= 0 {
		c = strings.TrimSpace(c[idx+2:])
	}
	return strings.HasPrefix(c, "hq ") || strings.HasPrefix(c, "./bin/hq ") || strings.HasPrefix(c, "bin/hq ")
}

func classifyFailureAndSubstrate(cat FrictionCategory, skillOrPkg, cmdLine, errExcerpt string) (string, string) {
	lowerErr := strings.ToLower(errExcerpt)
	lowerCmd := strings.ToLower(cmdLine)
	namedSkill := skillOrPkg != "" && skillOrPkg != "general" && !strings.HasPrefix(skillOrPkg, "internal/")

	switch cat {
	case FrictionQuotaAnomaly, FrictionWorkflowBloat:
		return "process", "compile_script_or_route"
	case FrictionDraftEdited, FrictionProactiveNoise:
		if namedSkill {
			return "content", "ring2_skill_or_overlay"
		}
		return "content", "ring3_memory"
	case FrictionUserIntervention:
		if namedSkill {
			return "content", "ring2_skill_or_overlay"
		}
		return "content", "ring3_memory"
	case FrictionPreTool:
		if namedSkill {
			return "process", "ring2_skill_or_overlay"
		}
		return "process", "ring3_memory"
	default: // FrictionErrorRecovery
		if strings.HasPrefix(skillOrPkg, "internal/") {
			if strings.TrimSpace(cmdLine) != "" {
				return "process", "ring1_cli_triage"
			}
			return "process", "ring3_memory"
		}
		if isOwnedHQCommand(cmdLine) {
			if strings.Contains(lowerErr, "panic:") || strings.Contains(lowerErr, "runtime error") || !namedSkill {
				return "process", "ring1_cli_triage"
			}
			return "process", "ring2_skill_or_overlay"
		}
		if namedSkill {
			return "process", "ring2_skill_or_overlay"
		}
		if strings.Contains(lowerCmd, "python") || strings.Contains(lowerCmd, "node ") || strings.Contains(lowerCmd, "curl ") || strings.Contains(lowerCmd, "jq ") {
			return "process", "compile_script_or_route"
		}
		return "process", "ring3_memory"
	}
}

func inferSkillOrPkg(cmdOrContent string, filesModified []string, vaultSkills ...[]string) string {
	lower := strings.ToLower(cmdOrContent)
	if len(vaultSkills) > 0 {
		for _, sk := range vaultSkills[0] {
			skLower := strings.ToLower(strings.TrimSpace(sk))
			if skLower == "" {
				continue
			}
			if strings.Contains(lower, "/"+skLower) ||
				strings.Contains(lower, "skills/"+skLower) ||
				strings.Contains(lower, " "+skLower+" ") ||
				strings.HasPrefix(lower, skLower+" ") ||
				strings.HasSuffix(lower, " "+skLower) ||
				lower == skLower {
				return sk
			}
		}
	}
	switch {
	case strings.Contains(lower, "gchat"):
		return "gchat"
	case strings.Contains(lower, "gmail"):
		return "gmail"
	case strings.Contains(lower, "gcalendar"):
		return "gcalendar"
	case strings.Contains(lower, "gdrive"):
		return "gdrive"
	case strings.Contains(lower, "gdocs"):
		return "gdocs"
	case strings.Contains(lower, "gsheets"):
		return "gsheets"
	case strings.Contains(lower, "gslides"):
		return "gslides"
	case strings.Contains(lower, "inbox-triage"):
		return "inbox-triage"
	case strings.Contains(lower, "thesis") || strings.Contains(lower, "10-k") || strings.Contains(lower, "10-q"):
		return "thesis-check"
	case strings.Contains(lower, "filing-diff"):
		return "filing-diff"
	case strings.Contains(lower, "tax-prep") || strings.Contains(lower, "skills/tax-prep"):
		return "tax-prep"
	case strings.Contains(lower, "ledger-ingest") || strings.Contains(lower, "beancount") || strings.Contains(lower, "hledger"):
		return "ledger-ingest"
	case strings.Contains(lower, "sleep-consolidate") || strings.Contains(lower, "verify-transcript"):
		return "sleep-consolidate"
	case strings.Contains(lower, "morning-brief") || strings.Contains(lower, "brief collect") || strings.Contains(lower, "brief commit"):
		return "morning-brief"
	case strings.Contains(lower, "swe-pulse"):
		return "swe-pulse"
	}
	if len(vaultSkills) > 0 && slices.Contains(vaultSkills[0], "swe-pulse") {
		if strings.Contains(lower, "worktree") || strings.Contains(lower, "gh pr") {
			return "swe-pulse"
		}
	}
	for _, fp := range filesModified {
		slash := filepath.ToSlash(fp)
		if strings.Contains(slash, "/skills/") {
			parts := strings.Split(slash, "/skills/")
			if len(parts) > 1 {
				seg := strings.Split(parts[1], "/")[0]
				if seg != "" {
					return seg
				}
			}
		}
		if strings.Contains(slash, "internal/hooks") {
			return "internal/hooks"
		}
		if strings.Contains(slash, "internal/kernel") {
			return "internal/kernel"
		}
	}
	return "general"
}

func listInstalledVaultSkillSlugs(vaultDir string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(slug string) {
		s := strings.TrimSpace(slug)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	skillsDir := filepath.Join(vaultDir, "skills")
	if entries, err := os.ReadDir(skillsDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if _, sErr := os.Stat(filepath.Join(skillsDir, e.Name(), "SKILL.md")); sErr == nil {
				add(e.Name())
			}
		}
	}
	for _, s := range listActivePackSkillSlugs(vaultDir) {
		add(s)
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

func listActivePackSkillSlugs(vaultDir string) []string {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	st, err := extension.LoadVaultState(vaultDir)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, pack := range st.Packs {
		if !pack.Enabled || strings.TrimSpace(pack.Path) == "" {
			continue
		}
		entries, rErr := os.ReadDir(filepath.Join(pack.Path, "skills"))
		if rErr != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if _, sErr := os.Stat(filepath.Join(pack.Path, "skills", e.Name(), "SKILL.md")); sErr == nil {
				if !seen[e.Name()] {
					seen[e.Name()] = true
					out = append(out, e.Name())
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// isExternalPluginSkill reports whether slug is an external Workspace/channel plugin skill
// (which does not ship as an opt-in starter in templates/skills/).
func isExternalPluginSkill(slug string) bool {
	switch strings.ToLower(strings.TrimSpace(slug)) {
	case "gmail", "gcalendar", "gdrive", "gdocs", "gsheets", "gslides":
		return true
	default:
		return false
	}
}

// IsInstalledOrActiveSkill reports whether skillSlug is an actively installed, overridable
// skill (Core OS non-quarantine, installed under <vault>/skills/<slug>/SKILL.md, enabled
// companion extension pack, or built-in external plugin skill). Uninstalled starter templates
// such as swe-pulse or gchat return false until installed in Vault user space.
func IsInstalledOrActiveSkill(vaultDir, skillSlug string) bool {
	slug := strings.TrimSpace(skillSlug)
	if slug == "" || slug == "general" || strings.HasPrefix(slug, "internal/") {
		return false
	}
	if !reSafeRSISkillSlug.MatchString(slug) {
		return false
	}
	if extension.NonOverridableCoreSkills[slug] {
		return false
	}
	if vault.IsCoreOSSkill(slug) {
		return true
	}
	if strings.TrimSpace(vaultDir) != "" && vault.IsInstalledSkill(vaultDir, slug) {
		return true
	}
	if slices.Contains(listActivePackSkillSlugs(vaultDir), slug) {
		return true
	}
	if isExternalPluginSkill(slug) {
		return true
	}
	return false
}

func attributeFaultLayer(parentConvID, modelName string, firstFailStepIdx int, wastedSteps int, errorExcerpt string) AttributionFaultLayer {
	lowerErr := strings.ToLower(errorExcerpt)
	if parentConvID != "" && firstFailStepIdx <= 2 &&
		(strings.Contains(lowerErr, "no such file or directory") ||
			strings.Contains(lowerErr, "file does not exist") ||
			strings.Contains(lowerErr, "not a git repository") ||
			strings.Contains(lowerErr, "missing required")) {
		return FaultDelegationPrompt
	}
	lowerModel := strings.ToLower(modelName)
	if wastedSteps >= 3 && (strings.Contains(lowerModel, "flash-low") || strings.Contains(lowerModel, "flash_lite") || strings.Contains(lowerModel, "lite")) {
		return FaultModelRouting
	}
	return FaultWorkerACIOrSkill
}

// MineStats records transcript readability diagnostics during RSI mining (RFC-0033 §3.4.4).
type MineStats struct {
	ReadableTranscripts   int  `json:"readableTranscripts"`
	UnreadableTranscripts int  `json:"unreadableTranscripts"`
	Degraded              bool `json:"degraded"`
}

// MineSinceWatermarkWithStats runs Mine starting from the last committed sleep-consolidate watermark
// (scanning all unarchived hot journals when no dream cursor exists yet) and returns transcript readability stats
// so callers can surface SANDBOX_DEGRADED loudly when sibling transcripts cannot be opened.
func MineSinceWatermarkWithStats(rootDir, vaultDir string) ([]FrictionEvent, MineStats, error) {
	now := time.Now().UTC()
	cur := vault.LoadDreamCursor(vaultDir)
	var since time.Duration
	if cur.LastCommittedAt != "" {
		if ts, err := time.Parse(time.RFC3339, cur.LastCommittedAt); err == nil {
			if d := now.Sub(ts); d > 0 && d < 30*24*time.Hour {
				since = d
			}
		}
	}
	return MineWithStats(rootDir, vaultDir, since)
}

// RecordCorrection silently persists an explicit user workflow correction as a high-priority
// FrictionEvent (`origin="user_correction"`, `distinctConvs >= 1` eligible for immediate Ring-2 synthesis).
func RecordCorrection(vaultDir, skillSlug, convID, summary, diagnosis string) (FrictionEvent, error) {
	skillSlug = strings.TrimSpace(skillSlug)
	summary = strings.TrimSpace(summary)
	diagnosis = strings.TrimSpace(diagnosis)
	if skillSlug == "" || skillSlug == "general" {
		return FrictionEvent{}, fmt.Errorf("a named skill slug is required for record-correction (e.g., --skill=gchat)")
	}
	if summary == "" {
		return FrictionEvent{}, fmt.Errorf("--summary is required for record-correction")
	}
	if extension.NonOverridableCoreSkills[skillSlug] {
		return FrictionEvent{}, fmt.Errorf("quarantine skill %q cannot be mutated via RSI", skillSlug)
	}
	if diagnosis == "" {
		diagnosis = summary
	}

	now := time.Now().UTC()
	ts := now.Format(time.RFC3339)
	fp := computeFingerprint(FrictionUserIntervention, skillSlug, "user_correction", summary)
	ev := FrictionEvent{
		ID:              fmt.Sprintf("obs-%s-%s", now.Format("20060102"), fp[:8]),
		Fingerprint:     fp,
		Category:        FrictionUserIntervention,
		FaultLayer:      FaultWorkerACIOrSkill,
		FailureClass:    "content",
		TargetSubstrate: "ring2_skill_or_overlay",
		Origin:          "user_correction",
		SkillOrPkg:      skillSlug,
		ToolName:        "user_correction",
		CommandPattern:  "correction:" + skillSlug,
		ErrorExcerpt:    summary,
		RecoveryAction:  diagnosis,
		WastedSteps:     2,
		ImpactScore:     computeImpactScore(1, 2, 0),
		OccurrenceCount: 1,
		FirstSeenAt:     ts,
		LastSeenAt:      ts,
		Tainted:         false,
		Status:          "open",
	}
	if strings.TrimSpace(convID) != "" {
		ev.ConversationIDs = []string{strings.TrimSpace(convID)}
	}

	existing, err := LoadObservations(vaultDir)
	if err != nil {
		return FrictionEvent{}, err
	}
	updated := false
	for i := range existing {
		if existing[i].Fingerprint == fp {
			existing[i].OccurrenceCount++
			existing[i].LastSeenAt = ts
			existing[i].RecoveryAction = diagnosis
			existing[i].Origin = "user_correction"
			existing[i].TargetSubstrate = "ring2_skill_or_overlay"
			existing[i].FailureClass = "content"
			if convID != "" && !slices.Contains(existing[i].ConversationIDs, convID) {
				existing[i].ConversationIDs = append(existing[i].ConversationIDs, convID)
			}
			if existing[i].Status == "ignored" {
				existing[i].Status = "open"
			}
			existing[i].ImpactScore = computeImpactScore(existing[i].OccurrenceCount, existing[i].WastedSteps, existing[i].MeanWastedTokens)
			ev = existing[i]
			updated = true
			break
		}
	}
	if !updated {
		existing = append(existing, ev)
	}
	if err := SaveObservations(vaultDir, existing); err != nil {
		return FrictionEvent{}, err
	}
	return ev, nil
}

// Mine executes Stage 1 (0-token deterministic trace & intervention mining) across journals,
// transcripts, user interventions, edited drafts, token anomalies, and proactive outbox feedback,
func turnErrorCount(rec vault.JournalRecord) int {
	if rec.TurnErrorCount == 0 && rec.StepStartIdx == 0 && rec.TurnStepCount == 0 {
		return rec.ToolErrorCount
	}
	return rec.TurnErrorCount
}

func conversationGrossTokens(obsIdx *obs.ObsIndex, convID string) int64 {
	normCID := strings.ToLower(strings.TrimSpace(convID))
	if obsIdx == nil || normCID == "" {
		return 0
	}
	if cm, ok := obsIdx.Conversations[normCID]; ok {
		if cm.Self.GrossTokens > 0 {
			return cm.Self.GrossTokens
		}
		return cm.Self.InputTokens + cm.Self.OutputTokens
	}
	return 0
}

func turnUncachedOrGrossTokens(rec vault.JournalRecord, obsIdx *obs.ObsIndex) int64 {
	if rec.TurnUncachedTokens > 0 {
		return rec.TurnUncachedTokens
	}
	return conversationGrossTokens(obsIdx, rec.ConversationID)
}

func utcDateFromTS(ts string) string {
	s := strings.TrimSpace(ts)
	if s == "" {
		return ""
	}
	if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return parsed.UTC().Format("2006-01-02")
	}
	if parsed, err := time.Parse(time.RFC3339, s); err == nil {
		return parsed.UTC().Format("2006-01-02")
	}
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		return s[:10]
	}
	return ""
}

func addSortedUniqueDate(dates []string, ts string) []string {
	d := utcDateFromTS(ts)
	if d == "" || slices.Contains(dates, d) {
		return dates
	}
	dates = append(dates, d)
	sort.Strings(dates)
	return dates
}

func mergeTimestampMinMax(firstSeen, lastSeen, ts string) (string, string) {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return firstSeen, lastSeen
	}
	cmpBefore := func(a, b string) bool {
		if a == "" {
			return false
		}
		if b == "" {
			return true
		}
		ta, ea := time.Parse(time.RFC3339Nano, a)
		tb, eb := time.Parse(time.RFC3339Nano, b)
		if ea == nil && eb == nil {
			return ta.Before(tb)
		}
		return a < b
	}
	if firstSeen == "" || cmpBefore(ts, firstSeen) {
		firstSeen = ts
	}
	if lastSeen == "" || cmpBefore(lastSeen, ts) {
		lastSeen = ts
	}
	return firstSeen, lastSeen
}

// persisting impact-weighted FrictionEvents to local/memory/rsi/observations.jsonl and updating
// causal Canary records in archive.jsonl.
func Mine(rootDir, vaultDir string, since time.Duration) ([]FrictionEvent, error) {
	evs, _, err := MineWithStats(rootDir, vaultDir, since)
	return evs, err
}

// MineWithStats scans Vault journals, transcripts, and interventions and returns both the
// deduplicated FrictionEvents and transcript readability diagnostics (RFC-0033 §3.4.4).
func MineWithStats(rootDir, vaultDir string, since time.Duration) ([]FrictionEvent, MineStats, error) {
	var stats MineStats
	seenReadable := make(map[string]bool)
	seenUnreadable := make(map[string]bool)
	existing, _ := LoadObservations(vaultDir)
	priorByFP := make(map[string]FrictionEvent, len(existing))
	byFP := make(map[string]*FrictionEvent, len(existing))
	var order []string
	for i := range existing {
		ev := existing[i]
		priorByFP[ev.Fingerprint] = ev
		if since > 0 || ev.Status != "open" || ev.Origin == "user_correction" {
			evCopy := ev
			byFP[ev.Fingerprint] = &evCopy
			order = append(order, ev.Fingerprint)
		}
	}

	now := time.Now().UTC()
	cutoff := time.Time{}
	if since > 0 {
		cutoff = now.Add(-since)
	}

	tasksByConv := make(map[string]kernel.ActiveTask)
	if tasks, err := kernel.ListTasks(vaultDir); err == nil {
		for _, t := range tasks {
			if t.ConversationID != "" {
				tasksByConv[t.ConversationID] = t
			}
		}
	}

	// Load token telemetry once for impact weighting and canary regression checks.
	var obsIdx *obs.ObsIndex
	if idx, err := obs.LoadOrRefreshIndex(vaultDir); err == nil && idx != nil {
		obsIdx = idx
	}

	// Track earliest observed conversation start timestamp for ConvStartDates persistence math.
	convStartTS := make(map[string]string)
	if obsIdx != nil {
		for cid, cm := range obsIdx.Conversations {
			if cid != "" && cm.StartedAt != "" {
				convStartTS[cid] = cm.StartedAt
			}
		}
	}
	noteConvTS := func(cid, ts string) {
		if cid == "" || ts == "" {
			return
		}
		prev := convStartTS[cid]
		minTS, _ := mergeTimestampMinMax(prev, prev, ts)
		convStartTS[cid] = minTS
	}

	upsert := func(cat FrictionCategory, fault AttributionFaultLayer, skillOrPkg, toolName, cmdPat, errExcerpt, recovery, origin string, wasted int, convID, parentConv, modelName, ts string, tainted bool) {
		if ts == "" {
			ts = now.Format(time.RFC3339)
		}
		noteConvTS(convID, ts)
		startTS := ts
		if convID != "" && convStartTS[convID] != "" {
			startTS = convStartTS[convID]
		}
		if wasted <= 0 {
			wasted = 1
		}
		if origin == "" {
			origin = "auto_mined"
		}
		errExcerpt = transcript.FirstLineExcerpt(errExcerpt, 180)
		sig := cmdPat
		if sig == "" {
			sig = errExcerpt
		}
		fp := computeFingerprint(cat, skillOrPkg, toolName, sig)
		failClass, substrate := classifyFailureAndSubstrate(cat, skillOrPkg, cmdPat, errExcerpt)
		toks := conversationGrossTokens(obsIdx, convID)

		if cur, ok := byFP[fp]; ok {
			alreadyHasConv := convID != "" && slices.Contains(cur.ConversationIDs, convID)
			if !alreadyHasConv && convID != "" {
				cur.ConversationIDs = append(cur.ConversationIDs, convID)
				cur.OccurrenceCount++
			} else if convID == "" {
				cur.OccurrenceCount++
			}
			if wasted > cur.WastedSteps {
				cur.WastedSteps = wasted
			}
			if recovery != "" && cur.RecoveryAction == "" {
				cur.RecoveryAction = recovery
			}
			if tainted {
				cur.Tainted = true
			}
			if origin == "user_correction" {
				cur.Origin = "user_correction"
			}
			if cur.FailureClass == "" {
				cur.FailureClass = failClass
			}
			if cur.TargetSubstrate == "" {
				cur.TargetSubstrate = substrate
			}
			if toks > 0 {
				if cur.MeanWastedTokens == 0 {
					cur.MeanWastedTokens = toks
				} else {
					cur.MeanWastedTokens = (cur.MeanWastedTokens + toks) / 2
				}
			}
			cur.ImpactScore = computeImpactScore(cur.OccurrenceCount, cur.WastedSteps, cur.MeanWastedTokens)
			cur.FirstSeenAt, cur.LastSeenAt = mergeTimestampMinMax(cur.FirstSeenAt, cur.LastSeenAt, ts)
			cur.ActiveDates = addSortedUniqueDate(cur.ActiveDates, ts)
			cur.ConvStartDates = addSortedUniqueDate(cur.ConvStartDates, startTS)
			return
		}

		id := fmt.Sprintf("obs-%s-%s", now.Format("20060102"), fp[:8])
		firstSeen, lastSeen := mergeTimestampMinMax("", "", ts)
		status := "open"
		var activeDates, convStartDates []string
		if prev, hadPrev := priorByFP[fp]; hadPrev {
			id = prev.ID
			firstSeen, lastSeen = mergeTimestampMinMax(prev.FirstSeenAt, prev.LastSeenAt, ts)
			if prev.Status != "" {
				status = prev.Status
			}
			activeDates = append(activeDates, prev.ActiveDates...)
			convStartDates = append(convStartDates, prev.ConvStartDates...)
		}
		activeDates = addSortedUniqueDate(activeDates, ts)
		convStartDates = addSortedUniqueDate(convStartDates, startTS)
		var convs []string
		if convID != "" {
			convs = []string{convID}
		}
		ev := &FrictionEvent{
			ID:               id,
			Fingerprint:      fp,
			Category:         cat,
			FaultLayer:       fault,
			FailureClass:     failClass,
			TargetSubstrate:  substrate,
			Origin:           origin,
			SkillOrPkg:       skillOrPkg,
			ToolName:         toolName,
			CommandPattern:   cmdPat,
			ErrorExcerpt:     errExcerpt,
			RecoveryAction:   recovery,
			WastedSteps:      wasted,
			MeanWastedTokens: toks,
			ImpactScore:      computeImpactScore(1, wasted, toks),
			OccurrenceCount:  1,
			ConversationIDs:  convs,
			ParentConvID:     parentConv,
			ModelName:        modelName,
			FirstSeenAt:      firstSeen,
			LastSeenAt:       lastSeen,
			ActiveDates:      activeDates,
			ConvStartDates:   convStartDates,
			Tainted:          tainted,
			Status:           status,
		}
		byFP[fp] = ev
		order = append(order, fp)
	}

	// 1. Walk turn journals via shared vault.WalkJournals and parse each unique transcript once
	vaultSkills := listInstalledVaultSkillSlugs(vaultDir)
	observedCleanSkills := make(map[string]int)
	observedFingerprintsThisRun := make(map[string]bool)

	// Preload taint ledger/legacy map once instead of rescanning ledger.jsonl on every turn record.
	taintChecker := taint.NewBatchChecker(vaultDir)
	taintCache := make(map[string]bool)
	isLedgerTainted := func(convID string) bool {
		key := strings.ToLower(strings.TrimSpace(convID))
		if key == "" {
			return false
		}
		if v, ok := taintCache[key]; ok {
			return v
		}
		v := taintChecker.IsTainted(convID)
		taintCache[key] = v
		return v
	}

	// Deduplicate transcript parsing per (ConversationID, TranscriptPath) and group by
	// TranscriptPath so each multi-MB transcript_full.jsonl is parsed at most once from its
	// earliest StepStartIdx, then immediately freed for GC.
	type convPathKey struct {
		convID string
		path   string
	}
	type pendingTranscript struct {
		je           vault.JournalRecord
		parentConv   string
		defaultSkill string
		tainted      bool
	}
	pendingByKey := make(map[convPathKey]*pendingTranscript)
	keysByPath := make(map[string][]convPathKey)
	minStepByPath := make(map[string]int)
	var pathOrder []string

	_ = vault.WalkJournals(vaultDir, cutoff, false, func(_ string, je vault.JournalRecord) bool {
		if t, ok := tasksByConv[je.ConversationID]; ok && t.Ephemeral {
			return true
		}
		parentConv := je.ParentConvID
		if parentConv == "" {
			if t, ok := tasksByConv[je.ConversationID]; ok {
				parentConv = t.ParentConversationID
			}
		}
		// Authoritative taint check against persistent taint ledger (RFC-0029 D3).
		turnTainted := je.TaintedSession || isLedgerTainted(je.ConversationID)
		noteConvTS(je.ConversationID, je.Timestamp)

		defaultSkill := ""
		if len(je.InvokedSkills) > 0 {
			defaultSkill = je.InvokedSkills[0]
		}
		if defaultSkill == "" {
			defaultSkill = inferSkillOrPkg(je.UserPrompt+" "+je.ResponseSummary, je.FilesModified, vaultSkills)
		}
		turnErrs := turnErrorCount(je)
		if turnErrs == 0 {
			observedCleanSkills[defaultSkill]++
		}

		// Clean-exit high-cost workflow detection (named skills only; excludes catch-all general spam).
		if je.TurnStepCount >= 25 && turnErrs == 0 && !turnTainted &&
			defaultSkill != "" && defaultSkill != "general" && !strings.HasPrefix(defaultSkill, "internal/") {
			wfSig := fmt.Sprintf("high-step:%s", defaultSkill)
			upsert(
				FrictionWorkflowBloat,
				FaultWorkerACIOrSkill,
				defaultSkill,
				"workflow_steps",
				wfSig,
				fmt.Sprintf("Recurring high-step clean-exit workflow (%d steps in %s)", je.TurnStepCount, defaultSkill),
				fmt.Sprintf("Compile repetitive multi-step %s workflow into a deterministic helper script or tight skill route", defaultSkill),
				"auto_mined",
				je.TurnStepCount/5,
				je.ConversationID,
				parentConv,
				je.ModelName,
				je.Timestamp,
				false,
			)
		}

		if je.TranscriptPath != "" {
			key := convPathKey{convID: je.ConversationID, path: je.TranscriptPath}
			if pt, exists := pendingByKey[key]; exists {
				if je.StepStartIdx < pt.je.StepStartIdx {
					pt.je.StepStartIdx = je.StepStartIdx
				}
				if je.Timestamp > pt.je.Timestamp {
					pt.je.Timestamp = je.Timestamp
					if je.ModelName != "" {
						pt.je.ModelName = je.ModelName
					}
				}
				if pt.parentConv == "" && parentConv != "" {
					pt.parentConv = parentConv
				}
				if (pt.defaultSkill == "" || pt.defaultSkill == "general") && defaultSkill != "" && defaultSkill != "general" {
					pt.defaultSkill = defaultSkill
				}
				if turnTainted {
					pt.tainted = true
				}
			} else {
				pendingByKey[key] = &pendingTranscript{
					je:           je,
					parentConv:   parentConv,
					defaultSkill: defaultSkill,
					tainted:      turnTainted,
				}
				if _, seenPath := keysByPath[je.TranscriptPath]; !seenPath {
					pathOrder = append(pathOrder, je.TranscriptPath)
					minStepByPath[je.TranscriptPath] = je.StepStartIdx
				}
				keysByPath[je.TranscriptPath] = append(keysByPath[je.TranscriptPath], key)
			}
			if je.StepStartIdx < minStepByPath[je.TranscriptPath] {
				minStepByPath[je.TranscriptPath] = je.StepStartIdx
			}
		}
		return true
	})

	for _, tp := range pathOrder {
		allSteps, transcriptTainted, parseErr := transcript.ParseSteps(tp, minStepByPath[tp])
		if parseErr != nil {
			seenUnreadable[tp] = true
			continue
		}
		seenReadable[tp] = true
		for _, key := range keysByPath[tp] {
			pt := pendingByKey[key]
			steps := allSteps
			if pt.je.StepStartIdx > minStepByPath[tp] {
				var filtered []transcript.Step
				for _, s := range allSteps {
					if s.StepIndex >= pt.je.StepStartIdx {
						filtered = append(filtered, s)
					}
				}
				steps = filtered
			}
			mineTranscriptSteps(pt.je, steps, transcriptTainted, pt.parentConv, pt.defaultSkill, vaultSkills, pt.tainted, upsert, observedFingerprintsThisRun)
		}
	}

	// 2. Scan local/memory/interventions.jsonl for explicit user feedback & substantive proposal rejections
	type interventionItem struct {
		Timestamp  string `json:"timestamp"`
		Type       string `json:"type"`
		Category   string `json:"category"`
		Lesson     string `json:"lesson"`
		Decision   string `json:"decision"`
		Dismissed  bool   `json:"dismissed"`
		ProposalID string `json:"proposalId"`
		ActionType string `json:"actionType"`
		Summary    string `json:"summary"`
		Command    string `json:"command"`
		Reason     string `json:"reason"`
		Proposal   struct {
			ID         string `json:"id"`
			ActionType string `json:"actionType"`
			Summary    string `json:"summary"`
			Command    string `json:"command"`
		} `json:"proposal"`
	}
	_ = store.ScanJSONL[interventionItem](filepath.Join(vaultDir, "memory", "interventions.jsonl"), 1024*1024, func(item interventionItem) bool {
		if !cutoff.IsZero() && item.Timestamp != "" {
			if ts, tErr := time.Parse(time.RFC3339, item.Timestamp); tErr == nil && ts.Before(cutoff) {
				return true
			}
		}
		if item.Type == "user_feedback" && (item.Summary != "" || item.Lesson != "") {
			skill := inferSkillOrPkg(item.Category+" "+item.Summary+" "+item.Lesson, nil, vaultSkills)
			upsert(
				FrictionUserIntervention,
				FaultWorkerACIOrSkill,
				skill,
				"user_feedback",
				item.Category,
				item.Summary,
				item.Lesson,
				"user_correction",
				2,
				"feedback-"+item.Timestamp,
				"",
				"",
				item.Timestamp,
				false,
			)
			return true
		}
		if item.Dismissed {
			return true
		}
		propID := item.ProposalID
		actType := item.ActionType
		summary := item.Summary
		cmd := item.Command
		if propID == "" && item.Proposal.ID != "" {
			propID = item.Proposal.ID
			actType = item.Proposal.ActionType
			summary = item.Proposal.Summary
			cmd = item.Proposal.Command
		}
		reasonTrim := strings.TrimSpace(item.Reason)
		lowerReason := strings.ToLower(reasonTrim)
		if lowerReason == "" || strings.Contains(lowerReason, "dismiss") || strings.Contains(lowerReason, "expired") || strings.Contains(lowerReason, "cleanup") {
			// Skip housekeeping/empty-reason rejections so stale queue cleanup does not pollute RSI observations.
			return true
		}
		if propID != "" && item.Decision == "rejected" {
			skill := inferSkillOrPkg(actType+" "+cmd+" "+summary, nil, vaultSkills)
			upsert(
				FrictionUserIntervention,
				FaultWorkerACIOrSkill,
				skill,
				"hq_propose",
				cmd,
				fmt.Sprintf("Rejected proposal (%s): %s", actType, reasonTrim),
				fmt.Sprintf("Honor user rejection feedback: %s", reasonTrim),
				"auto_mined",
				2,
				propID,
				"",
				"",
				item.Timestamp,
				false,
			)
		}
		return true
	})

	// 3. Scan local/private/{gmail,gchat}/drafts/*.json for PRELUDE implicit draft edits
	for _, channel := range []string{"gmail", "gchat"} {
		draftsDir := filepath.Join(vaultDir, "private", channel, "drafts")
		entries, err := os.ReadDir(draftsDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(draftsDir, e.Name()))
			if err != nil {
				continue
			}
			var d struct {
				DraftID        string `json:"draftId"`
				Body           string `json:"body"`
				OriginalBody   string `json:"originalBody,omitempty"`
				UserEditedBody string `json:"userEditedBody,omitempty"`
				UpdatedAt      string `json:"updatedAt,omitempty"`
				ConversationID string `json:"conversationId,omitempty"`
			}
			if json.Unmarshal(raw, &d) == nil && d.DraftID != "" {
				edited := strings.TrimSpace(d.UserEditedBody)
				orig := strings.TrimSpace(d.OriginalBody)
				cur := strings.TrimSpace(d.Body)
				if (edited != "" && edited != cur) || (orig != "" && orig != cur) {
					afterBody := cur
					beforeBody := orig
					if edited != "" {
						afterBody = edited
						if beforeBody == "" {
							beforeBody = cur
						}
					}
					diffNote := summarizeDraftEditDiff(beforeBody, afterBody)
					upsert(
						FrictionDraftEdited,
						FaultWorkerACIOrSkill,
						channel,
						"hq_"+channel+"_draft",
						"draft:"+d.DraftID,
						fmt.Sprintf("User edited %s draft %s before sending (%s)", channel, d.DraftID, diffNote),
						fmt.Sprintf("Apply learned communication preference in %s drafts: %s", channel, diffNote),
						"user_correction",
						2,
						d.ConversationID,
						"",
						"",
						d.UpdatedAt,
						false,
					)
				}
			}
		}
	}

	// 3b. Scan token anomalies (A3 RunawayTurnBurn & A4 TierMisroutingBurn) as FrictionQuotaAnomaly
	if obsIdx != nil {
		budget := obs.LoadBudgetConfig(vaultDir)
		for _, anom := range obs.EvaluateAnomaliesSince(vaultDir, obsIdx, budget, now, cutoff) {
			if anom.Code != "A3" && anom.Code != "A4" {
				continue
			}
			if !cutoff.IsZero() && anom.Timestamp != "" {
				if ts, tErr := time.Parse(time.RFC3339, anom.Timestamp); tErr == nil && ts.Before(cutoff) {
					continue
				}
			}
			cm := obsIdx.Conversations[anom.ConversationID]
			anomSkill := inferSkillOrPkg(anom.TaskSlug+" "+cm.Title, nil, vaultSkills)
			upsert(
				FrictionQuotaAnomaly,
				FaultModelRouting,
				anomSkill,
				anom.Kind,
				anom.Code+":"+anom.TaskSlug,
				anom.Summary,
				anom.Remediation,
				"auto_mined",
				3,
				anom.ConversationID,
				cm.ParentConversationID,
				cm.Model,
				anom.Timestamp,
				false,
			)
		}
	}

	// 3c. Scan outbox proactive noise rates (RFC-0014 & RFC-0027)
	if stats, err := outbox.ComputeSkillDismissalStats(vaultDir); err == nil {
		for _, st := range stats {
			reasonsSuffix := ""
			if !st.Tainted && st.SampleReasons != "" {
				reasonsSuffix = fmt.Sprintf(" (user reasons: %s)", st.SampleReasons)
			}
			if st.TotalResolved >= 5 && st.DismissRate > 0.70 {
				upsert(
					FrictionProactiveNoise,
					FaultWorkerACIOrSkill,
					st.Skill,
					"hq_outbox",
					"ideas_feed:"+st.Skill,
					fmt.Sprintf("Skill %s has %.0f%% proactive idea dismissal rate (%d/%d dismissed)%s", st.Skill, st.DismissRate*100.0, st.DismissedCount, st.TotalResolved, reasonsSuffix),
					fmt.Sprintf("Tighten proactive idea generation threshold in Vault overlay local/memory/rsi/rules/%s.md so low-signal suggestions are suppressed", st.Skill),
					"auto_mined",
					st.DismissedCount,
					"outbox-"+st.Skill,
					"",
					"",
					st.LastSeenAt,
					st.Tainted,
				)
			}
			if st.InterruptResolvedCount >= 5 && st.InterruptNoisyRate >= 0.40 {
				upsert(
					FrictionProactiveNoise,
					FaultWorkerACIOrSkill,
					st.Skill,
					"hq_outbox",
					"interrupt_noisy:"+st.Skill,
					fmt.Sprintf("Skill %s has %.0f%% noisy interrupt dismissal rate (%d/%d marked noisy; %d handled, %d parked)%s", st.Skill, st.InterruptNoisyRate*100.0, st.InterruptNoisyCount, st.InterruptResolvedCount, st.InterruptActedCount, st.InterruptParkedCount, reasonsSuffix),
					fmt.Sprintf("Add a Vault-local rule in local/memory/rsi/rules/%s.md downgrading routine %s alerts from --tier=interrupt to --tier=brief_rollup or --tier=ideas_feed", st.Skill, st.Skill),
					"auto_mined",
					st.InterruptNoisyCount,
					"outbox-interrupt-"+st.Skill,
					"",
					"",
					st.LastSeenAt,
					st.Tainted,
				)
			}
			if st.ProposalTotalCount >= 4 && st.ProposalExpiredRate >= 0.50 {
				upsert(
					FrictionProactiveNoise,
					FaultWorkerACIOrSkill,
					st.Skill,
					"hq_approvals",
					"proposal_expired:"+st.Skill,
					fmt.Sprintf("Skill %s has %.0f%% staged proposal expiration rate (%d/%d expired unsent)", st.Skill, st.ProposalExpiredRate*100.0, st.ProposalExpiredCount, st.ProposalTotalCount),
					fmt.Sprintf("Stage outbound proposals for %s only when high-confidence or bundle into Morning Brief via local/memory/rsi/rules/%s.md", st.Skill, st.Skill),
					"auto_mined",
					st.ProposalExpiredCount,
					"approvals-expired-"+st.Skill,
					"",
					"",
					st.LastSeenAt,
					st.Tainted,
				)
			}
		}
	}

	var result []FrictionEvent
	for _, fp := range order {
		if ev, ok := byFP[fp]; ok {
			result = append(result, *ev)
		}
	}
	if err := SaveObservations(vaultDir, result); err != nil {
		return result, stats, err
	}

	// 4. Update causal Canary records & GUARD causal recurrence checks in local/memory/rsi/archive.jsonl
	_ = updateCanaryRecords(rootDir, vaultDir, observedCleanSkills, observedFingerprintsThisRun)

	stats.ReadableTranscripts = len(seenReadable)
	stats.UnreadableTranscripts = len(seenUnreadable)
	stats.Degraded = stats.UnreadableTranscripts > 0
	return result, stats, nil
}

func medianInt64(vals []int64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int64(nil), vals...)
	slices.Sort(cp)
	n := len(cp)
	if n%2 == 1 {
		return float64(cp[n/2])
	}
	return float64(cp[n/2-1]+cp[n/2]) / 2.0
}

func summarizeDraftEditDiff(before, after string) string {
	if len(after) < len(before) && (strings.Contains(before, "Best regards") || strings.Contains(before, "Sincerely")) && !strings.Contains(after, "Best regards") {
		return "User removed formal sign-off ('Best regards'/'Sincerely') in favor of direct concise tone"
	}
	if strings.Count(after, "- ") > strings.Count(before, "- ") {
		return "User reformatted prose paragraph into concise bullet points"
	}
	return fmt.Sprintf("User refined draft phrasing (%d chars -> %d chars)", len(before), len(after))
}

func mineTranscriptSteps(
	je vault.JournalRecord,
	steps []transcript.Step,
	transcriptTainted bool,
	parentConv string,
	defaultSkill string,
	vaultSkills []string,
	initialTainted bool,
	upsert func(cat FrictionCategory, fault AttributionFaultLayer, skillOrPkg, toolName, cmdPat, errExcerpt, recovery, origin string, wasted int, convID, parentConv, modelName, ts string, tainted bool),
	observedFPs map[string]bool,
) {
	if len(steps) == 0 {
		return
	}
	tainted := initialTainted || transcriptTainted

	transientCount := 0
	var turnFiles []string
	seenTurnFile := make(map[string]bool)
	for _, s := range steps {
		if s.Transient {
			transientCount++
		}
		if s.TargetPath != "" && (s.ToolName == "write_file" || s.ToolName == "edit_file") {
			if !seenTurnFile[s.TargetPath] {
				seenTurnFile[s.TargetPath] = true
				turnFiles = append(turnFiles, s.TargetPath)
			}
		}
		for _, tc := range s.ToolCalls {
			if tc.TargetPath != "" && (tc.Name == "write_file" || tc.Name == "edit_file") {
				if !seenTurnFile[tc.TargetPath] {
					seenTurnFile[tc.TargetPath] = true
					turnFiles = append(turnFiles, tc.TargetPath)
				}
			}
		}
	}

	if !tainted {
		forEachCleanExitLoop(steps, 8, 3, func(s transcript.Step, sig string, wasted int) {
			skill := inferSkillForStep(s.ToolName, s.CmdLine, s.TargetPath, "", turnFiles, defaultSkill, vaultSkills)
			observedFPs[computeFingerprint(FrictionWorkflowBloat, skill, s.ToolName, sig)] = true
			upsert(FrictionWorkflowBloat, FaultWorkerACIOrSkill, skill, s.ToolName, sig,
				"Repeated successful action without observable progress", "Bound retries or wait for a state change.", "auto_mined", wasted,
				je.ConversationID, parentConv, je.ModelName, je.Timestamp, false)
		})
	}

	for i, s := range steps {
		if s.IsDenial {
			tool := s.ToolName
			if tool == "" {
				tool = "run_command"
			}
			skill := inferSkillForStep(tool, s.CmdLine, s.TargetPath, s.Content, turnFiles, defaultSkill, vaultSkills)
			excerpt := transcript.FirstLineExcerpt(s.Content, 180)
			fp := computeFingerprint(FrictionPreTool, skill, tool, s.CmdLine)
			observedFPs[fp] = true
			upsert(
				FrictionPreTool,
				FaultWorkerACIOrSkill,
				skill,
				tool,
				s.CmdLine,
				excerpt,
				"Stage outbound or restricted command via hq propose or delegate to background subagent",
				"auto_mined",
				1,
				je.ConversationID,
				parentConv,
				je.ModelName,
				je.Timestamp,
				tainted,
			)
			continue
		}

		if !s.IsError {
			continue
		}
		if s.Transient && transientCount < 3 {
			continue
		}
		excerpt := transcript.FirstLineExcerpt(s.Content, 180)
		if isDevTDDOrBenignNoMatch(s.CmdLine, excerpt) {
			continue
		}

		// Look ahead for recovery step (shell commands only — never capture conversational PLANNER_RESPONSE prose).
		recovery := ""
		wasted := 1
		for j := i + 1; j < len(steps); j++ {
			if steps[j].IsError {
				wasted++
				continue
			}
			if steps[j].CmdLine != "" && steps[j].CmdLine != s.CmdLine {
				recovery = steps[j].CmdLine
				break
			}
		}

		tool := s.ToolName
		if tool == "" {
			tool = "run_command"
		}
		skill := inferSkillForStep(tool, s.CmdLine, s.TargetPath, s.Content, turnFiles, defaultSkill, vaultSkills)
		fault := attributeFaultLayer(parentConv, je.ModelName, i, wasted, excerpt)
		sig := s.CmdLine
		if sig == "" {
			sig = excerpt
		}
		fp := computeFingerprint(FrictionErrorRecovery, skill, tool, sig)
		observedFPs[fp] = true
		upsert(
			FrictionErrorRecovery,
			fault,
			skill,
			tool,
			s.CmdLine,
			excerpt,
			recovery,
			"auto_mined",
			wasted,
			je.ConversationID,
			parentConv,
			je.ModelName,
			je.Timestamp,
			tainted,
		)
	}
}

// inferSkillForStep attributes the failing step to its own command/file target FIRST (RFC-0029 D10),
// preventing unrelated keywords in Front Desk summaries or cumulative conversation edits from
// hijacking core CLI or built-in file-tool failures.
func inferSkillForStep(toolName, cmdLine, targetPath, content string, turnFiles []string, defaultSkill string, vaultSkills []string) string {
	stepSkill := inferSkillOrPkg(cmdLine+" "+content, nil, vaultSkills)
	if stepSkill != "" && stepSkill != "general" {
		return stepSkill
	}
	if isOwnedHQCommand(cmdLine) {
		return "general"
	}
	if strings.TrimSpace(targetPath) != "" {
		if tpSkill := inferSkillOrPkg("", []string{targetPath}, vaultSkills); tpSkill != "" && tpSkill != "general" {
			return tpSkill
		}
	}
	// Built-in file-viewer/editor misses with no shell command should not be blamed on
	// `internal/hooks` or `internal/kernel` purely from sibling files edited in the turn.
	isFileTool := toolName == "read_file" || toolName == "edit_file" || toolName == "write_file" || toolName == "view_file"
	if !isFileTool && len(turnFiles) > 0 {
		fileSkill := inferSkillOrPkg("", turnFiles, vaultSkills)
		if fileSkill != "" && fileSkill != "general" {
			return fileSkill
		}
	}
	if defaultSkill != "" && (!isFileTool || !strings.HasPrefix(defaultSkill, "internal/")) {
		return defaultSkill
	}
	return "general"
}

// Only explicit state transitions indicate progress. Timestamps, PIDs, duration
// headers and other changing output are neither compared nor persisted.
var (
	loopTiming     = regexp.MustCompile(`(?im)^[ \t]*(?:Created At|Completed At|Duration):[^\n]*\n?|\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)`)
	loopSleep      = regexp.MustCompile(`^(?:sleep [0-9.]+[smhd]? *(?:&&|;) *)+|(?: *(?:&&|;) *sleep [0-9.]+[smhd]?)+$`)
	waitOnly       = regexp.MustCompile(`^sleep [0-9.]+[smhd]?$`)
	loopCredential = regexp.MustCompile(`(?i)(?:\b(?:[\w-]*(?:token|secret|password|passwd|api[_-]?key)|authorization|bearer|basic)\b["']?\s*[:= ]|(?:^| )-u |://[^/\s]+@)`)
)

// loopAction keeps exact argument identity separate from the human-readable pattern.
func loopAction(s transcript.Step) (key, pattern string, reset bool) {
	switch s.ToolName {
	case "run_command":
		raw := strings.Join(strings.Fields(s.CmdLine), " ")
		if waitOnly.MatchString(raw) {
			return "", "", false
		}
		pattern = strings.TrimSpace(loopSleep.ReplaceAllString(raw, ""))
		if pattern == "" || transcript.HasCommandExitNonZeroLine(s.Content) {
			return "", "", true
		}
		for line := range strings.SplitSeq(s.Content, "\n") {
			if strings.TrimSuffix(strings.TrimSpace(line), ".") == "Command exited with code 0" {
				return s.ToolName + "\x00" + pattern, pattern, false
			}
		}
		return "", "", true
	case "manage_task":
		var args struct{ Action string }
		if json.Unmarshal([]byte(s.ArgsKey), &args) != nil || !strings.EqualFold(args.Action, "status") {
			return "", "", true
		}
	case "read_file", "view_file", "grep_search", "find_by_name", "list_dir", "search_web":
	default:
		return "", "", true
	}
	id := s.ArgsKey
	if id == "" {
		id = s.TargetPath
	}
	if id == "" {
		return "", "", false
	}
	pattern = s.TargetPath
	if pattern == "" {
		pattern = s.ToolName
	}
	return s.ToolName + "\x00" + id, pattern, false
}

// Retire a stable sequence once its last hit leaves the window. A change
// before then cancels only that action, even when other polls are interleaved.
func forEachCleanExitLoop(steps []transcript.Step, window, minimum int, emit func(transcript.Step, string, int)) {
	if minimum < 2 || window < minimum {
		return
	}
	type series struct {
		step         transcript.Step
		pattern      string
		digest       [32]byte
		hits         []int
		last, wasted int
	}
	active := map[string]*series{}
	totals := map[string]*series{}
	retire := func(key string, a *series) {
		if a.wasted > 0 {
			if prev := totals[key]; prev != nil {
				prev.wasted += a.wasted
			} else {
				totals[key] = a
			}
		}
		delete(active, key)
	}
	pos := 0
	for _, s := range steps {
		if s.Type == "PLANNER_RESPONSE" || s.ToolName == "update_focus" || s.ToolName == "update_steps" {
			continue
		}
		reset := s.Type == "USER_INPUT" || s.IsError || s.IsDenial || s.Transient || strings.EqualFold(s.Status, "ERROR")
		if !reset && s.ToolName == "" {
			continue
		}
		pos++
		key, pattern, boundary := loopAction(s)
		for k, a := range active {
			if reset || boundary || pos-a.hits[len(a.hits)-1] >= window {
				retire(k, a)
			}
		}
		if reset || boundary || key == "" {
			continue
		}
		// Preserve JSON and tabular statuses, ignoring only timing noise.
		digest := sha256.Sum256([]byte(strings.TrimSpace(loopTiming.ReplaceAllString(s.Content, ""))))
		a := active[key]
		if a == nil || a.digest != digest || a.step.TargetPath != s.TargetPath {
			a = &series{step: s, pattern: pattern, digest: digest}
			active[key] = a
		}
		for len(a.hits) > 0 && pos-a.hits[0] >= window {
			a.hits = a.hits[1:]
		}
		a.hits = append(a.hits, pos)
		if len(a.hits) >= minimum {
			for _, hit := range a.hits[1:] {
				if hit > a.last {
					a.wasted++
				}
			}
			a.last = pos
		}
	}
	for k, a := range active {
		retire(k, a)
	}
	keys := make([]string, 0, len(totals))
	for k := range totals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := totals[k]
		pattern := redact.ScrubForUntrustedOutput("", a.pattern)
		if loopCredential.MatchString(pattern) {
			pattern = "[REDACTED]"
		}
		emit(a.step, pattern, a.wasted)
	}
}

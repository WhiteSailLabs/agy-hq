package outbox

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

// Supported attention delivery tiers.
const (
	TierInterrupt    = "interrupt"
	TierBriefRollup  = "brief_rollup"
	TierIdeasFeed    = "ideas_feed"
	TierSilentLedger = "silent_ledger"
)

// Supported outbox lifecycle states.
const (
	StatusPending      = "pending"
	StatusDispatching  = "dispatching"
	StatusDelivered    = "delivered"
	StatusPromoted     = "promoted"
	StatusSnoozed      = "snoozed"
	StatusDismissed    = "dismissed"
	StatusActedHandled = "acted_handled"
	StatusExpired      = "expired"
)

// Closed ActionKind enum describing the recommended next-step morphology on an OutboxItem (RFC-0045 §3.1).
const (
	ActionKindReply    = "reply"
	ActionKindTask     = "task"
	ActionKindDecision = "decision"
)

// NormalizeActionKind validates and normalizes an optional ActionKind enum value.
func NormalizeActionKind(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", ActionKindReply, ActionKindTask, ActionKindDecision:
		return v, nil
	default:
		return "", fmt.Errorf("invalid action_kind %q (expected reply, task, or decision)", raw)
	}
}

const (
	SemanticDedupWindow = 12 * time.Hour
	DispatchingClaimTTL = 2 * time.Minute
	MaxItemUpdates      = 10
)

// EvidenceRef links a prepared brief to a verifiable external https:// URL rendered in the outer trusted Console card.
type EvidenceRef struct {
	Label string `json:"label"`
	URL   string `json:"url"`
	Kind  string `json:"kind,omitempty"`
}

// ItemUpdateKind constants tag synthetic non-inbound updates so InboundContentAt stays immune
// to Deep Research prepFieldsOnly merges and automatic snooze wakes (RFC-0046 §3.1).
const (
	ItemUpdateKindPrep = "prep"
	ItemUpdateKindWake = "wake"
)

// ItemUpdate records one in-place revision entry appended via `--update-existing` or WakePredicate wakeup.
type ItemUpdate struct {
	At           string `json:"at"`
	Summary      string `json:"summary"`
	Revision     int    `json:"revision"`
	Kind         string `json:"kind,omitempty"`
	SourceConvID string `json:"sourceConvId,omitempty"`
	ThreadRef    string `json:"threadRef,omitempty"`
	ItemRef      string `json:"itemRef,omitempty"`
}

// AddOptions configures optional RFC-0038/RFC-0041 persistence, cross-thread append, and Ring-0 flood guardrails on `AddWithOptions`.
type AddOptions struct {
	UpdateExisting       bool
	UpdateSummary        string
	EnforcePrepGate      bool
	ReArmOnUpdate        bool
	TargetCardID         string
	PinnedOpenCardIDs    []string
	AuthenticatedActor   string
	ActorDomain          string
	ActorDomainKnown     bool
	ResearchTargetCardID string
	MaxInterruptsBatch   int
	MaxTaintedDecideHr   int
	MaxTaintedDecideDay  int
}

// CoalescedBullet captures a secondary alert merged into a pending burst OutboxItem.
type CoalescedBullet struct {
	Title     string `json:"title"`
	Summary   string `json:"summary,omitempty"`
	CreatedAt string `json:"createdAt,omitempty"`
}

// OutboxItem represents a proactive insight, rollup item, or actionable idea persisted
// in local/memory/outbox/items.jsonl.
type OutboxItem struct {
	ID                        string             `json:"id"`
	CreatedAt                 string             `json:"createdAt"`
	SourceSkill               string             `json:"sourceSkill"`
	SourceConvID              string             `json:"sourceConvId,omitempty"`
	Scope                     string             `json:"scope,omitempty"`
	Tier                      string             `json:"tier"` // interrupt | brief_rollup | ideas_feed | silent_ledger
	Title                     string             `json:"title"`
	Summary                   string             `json:"summary"`
	IncidentKey               string             `json:"incidentKey,omitempty"`
	EntityKey                 string             `json:"entityKey,omitempty"`
	State                     string             `json:"state,omitempty"`
	AvailableForDispatchAt    string             `json:"availableForDispatchAt,omitempty"`
	CorrelatedFromID          string             `json:"correlatedFromId,omitempty"`
	CorrelatedCount           int                `json:"correlatedCount,omitempty"`
	CoalescedItems            []CoalescedBullet  `json:"coalescedItems,omitempty"`
	Decisions                 []DecisionOption   `json:"decisions,omitempty"`
	ProposalIDs               []string           `json:"proposalIds,omitempty"`
	SuggestedSlug             string             `json:"suggestedSlug,omitempty"`
	Critical                  bool               `json:"critical,omitempty"`
	Force                     bool               `json:"force,omitempty"`
	Tainted                   bool               `json:"tainted,omitempty"`
	Connector                 string             `json:"connector,omitempty"`
	Account                   string             `json:"account,omitempty"`
	ThreadKey                 string             `json:"threadKey,omitempty"`
	BriefLeaseID              string             `json:"briefLeaseId,omitempty"`
	BriefLeaseExpiresAt       string             `json:"briefLeaseExpiresAt,omitempty"`
	BriefLeaseConvID          string             `json:"briefLeaseConvId,omitempty"`
	DispatchClaimUntil        string             `json:"dispatchClaimUntil,omitempty"`
	Status                    string             `json:"status"` // pending | dispatching | delivered | promoted | snoozed | dismissed | acted_handled
	DismissReason             string             `json:"dismissReason,omitempty"`
	ActionResult              string             `json:"actionResult,omitempty"`
	ActedAt                   string             `json:"actedAt,omitempty"`
	SnoozeUntil               string             `json:"snoozeUntil,omitempty"`
	ParkHorizon               string             `json:"parkHorizon,omitempty"`
	DowngradedBy              string             `json:"downgradedBy,omitempty"`
	Corroboration             *CorroborationSpec `json:"corroboration,omitempty"`
	ProvenanceNote            string             `json:"provenanceNote,omitempty"`
	ReconciledByID            string             `json:"reconciledById,omitempty"`
	CoalescedCount            int                `json:"coalescedCount,omitempty"`
	DeliveryAttempts          int                `json:"deliveryAttempts,omitempty"`
	NextAttemptAt             string             `json:"nextAttemptAt,omitempty"`
	LastDeliveryError         string             `json:"lastDeliveryError,omitempty"`
	Revision                  int                `json:"revision,omitempty"`
	PrepCompleted             bool               `json:"prepCompleted,omitempty"`
	PrepSummary               string             `json:"prepSummary,omitempty"`
	InShort                   string             `json:"inShort,omitempty"`
	WhyNow                    string             `json:"whyNow,omitempty"`
	DeadlineAt                string             `json:"deadlineAt,omitempty"`
	DeadlineCorroborated      bool               `json:"deadlineCorroborated,omitempty"`
	RelevantUntil             string             `json:"relevantUntil,omitempty"`
	RelevantUntilCorroborated bool               `json:"relevantUntilCorroborated,omitempty"`
	DeliveredAt               string             `json:"deliveredAt,omitempty"`
	DispatchEpoch             int                `json:"dispatchEpoch,omitempty"`
	Detector                  string             `json:"detector,omitempty"`
	AutoClosedAt              string             `json:"autoClosedAt,omitempty"`
	AutoClosedReason          string             `json:"autoClosedReason,omitempty"`
	PrevStatus                string             `json:"prevStatus,omitempty"`
	Evidence                  []EvidenceRef      `json:"evidence,omitempty"`
	BriefRelPath              string             `json:"briefRelPath,omitempty"`
	RelevanceScore            int                `json:"relevanceScore,omitempty"`
	SignalFlags               []string           `json:"signalFlags,omitempty"`
	EditorialVerdict          string             `json:"editorialVerdict,omitempty"`
	WakePredicate             *WakePredicate     `json:"wakePredicate,omitempty"`
	Updates                   []ItemUpdate       `json:"updates,omitempty"`
	ConsoleSurfacedAt         string             `json:"consoleSurfacedAt,omitempty"`
	MobileQueuedAt            string             `json:"mobileQueuedAt,omitempty"`
	FrontDeskDeliveredAt      string             `json:"frontDeskDeliveredAt,omitempty"`
	FrontDeskDeferred         bool               `json:"frontDeskDeferred,omitempty"`
	OutcomeGrade              string             `json:"outcomeGrade,omitempty"`
	FailureStage              string             `json:"failureStage,omitempty"`
	EmitterClass              string             `json:"emitterClass,omitempty"`        // daemon | interactive | auto | subagent | tainted (Ring-0 stamped, RFC-0040 F2)
	ConnectorAnchors          []string           `json:"connectorAnchors,omitempty"`    // cap 8, Ring-0-only from provider_api meta_* allowlist (RFC-0040 F1)
	SourceEventAt             string             `json:"sourceEventAt,omitempty"`       // RFC3339 max leased ev.CreatedAt freshness watermark (RFC-0040 §4.3)
	ProcessedItemIDs          []string           `json:"processedItemIds,omitempty"`    // cap 16, composite conn:acct:item_id (Ring-0 stamped, RFC-0041 §3.3)
	RelatedThreads            []string           `json:"relatedThreads,omitempty"`      // cap 8, composite conn:acct:threadKey (RFC-0041 §2.6)
	LikelyHandledHint         bool               `json:"likelyHandledHint,omitempty"`   // non-destructive Tier-1 hint -> MootHint (RFC-0041 §3.5)
	LikelyHandledReason       string             `json:"likelyHandledReason,omitempty"` // <= 140 runes
	GuardrailActorKey         string             `json:"guardrailActorKey,omitempty"`   // canonical (connector, actor) partition key for 2/h cap
	GuardrailDomain           string             `json:"guardrailDomain,omitempty"`     // non-webmail external domain for 15m wave breaker
	GuardrailDomainNew        bool               `json:"guardrailDomainNew,omitempty"`  // true when !ActorDomainKnown at ingest
	PromotedToDecideAt        string             `json:"promotedToDecideAt,omitempty"`  // RFC3339 timestamp when promoted LATER->DECIDE
	PromotedByConvID          string             `json:"promotedByConvId,omitempty"`    // promoting batch SourceConvID for per-batch cap accounting
	ActionKind                string             `json:"actionKind,omitempty"`          // "" | "reply" | "task" | "decision" (RFC-0045 §3.1)
	BodyMarkdown              string             `json:"-"`                             // persisted off-row at memory/outbox/briefs/<id>.{md,html}
	UpdatedAt                 string             `json:"updatedAt"`
}

const (
	MaxConnectorAnchors        = 8
	MaxProcessedItemIDs        = 16
	MaxRelatedThreads          = 8
	DefaultMaxInterruptsBatch  = 5
	DefaultMaxTaintedDecideHr  = 8
	DefaultMaxTaintedDecideDay = 20
	MaxPerActorPerHour         = 2
	WaveBreakerThreshold       = 3
	WaveBreakerWindow          = 15 * time.Minute
)

// EffectiveEmitterClass evaluates legacy empty EmitterClass fail-closed at read/POST time (RFC-0040 F16).
func EffectiveEmitterClass(it OutboxItem) string {
	if it.Tainted {
		return "tainted"
	}
	switch strings.ToLower(strings.TrimSpace(it.EmitterClass)) {
	case "daemon", "interactive", "auto", "subagent", "tainted":
		return strings.ToLower(strings.TrimSpace(it.EmitterClass))
	default:
		return "auto"
	}
}

func unionBoundedStrings(existing, incoming []string, maxLen, maxCap int) []string {
	if len(existing) == 0 && len(incoming) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, list := range [][]string{existing, incoming} {
		for _, raw := range list {
			s := strings.TrimSpace(raw)
			if s == "" || (maxLen > 0 && len(s) > maxLen) || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
			if maxCap > 0 && len(out) >= maxCap {
				return out
			}
		}
	}
	return out
}

func unionConnectorAnchors(existing, incoming []string) []string {
	return unionBoundedStrings(existing, incoming, 256, MaxConnectorAnchors)
}

func maxRFC3339(a, b string) string {
	sa, sb := strings.TrimSpace(a), strings.TrimSpace(b)
	if sa == "" {
		return sb
	}
	if sb == "" {
		return sa
	}
	ta, ea := time.Parse(time.RFC3339, sa)
	tb, eb := time.Parse(time.RFC3339, sb)
	if ea != nil {
		return sb
	}
	if eb != nil {
		return sa
	}
	if tb.After(ta) {
		return sb
	}
	return sa
}

// RegisteredActiveTimezoneResolver resolves a Vault's active travel/goal IANA timezone (RFC-0031 §3.2)
// without introducing an import cycle from internal/outbox to internal/kernel.
var RegisteredActiveTimezoneResolver func(vaultDir, homeTZ string, now time.Time) *time.Location

// QuietHoursConfig configures DND quiet hours for proactive interrupts.
type QuietHoursConfig struct {
	Enabled             bool   `json:"enabled"`
	Start               string `json:"start"`    // HH:MM (24-hour)
	End                 string `json:"end"`      // HH:MM (24-hour)
	Timezone            string `json:"timezone"` // IANA timezone, e.g. America/Los_Angeles
	FollowActiveTZ      *bool  `json:"followActiveTz,omitempty"`
	AllowCriticalBreach bool   `json:"allowCriticalBreach"`
}

// EffectiveFollowActiveTZ reports whether quiet hours should shift to the Vault's Active Timezone (default true).
func (q QuietHoursConfig) EffectiveFollowActiveTZ() bool {
	if q.FollowActiveTZ != nil {
		return *q.FollowActiveTZ
	}
	return true
}

// ScopeAttentionRule downgrades non-critical interrupts for matching scopes during a schedule window.
type ScopeAttentionRule struct {
	Scopes                 []string `json:"scopes"`
	Schedule               string   `json:"schedule"`                        // e.g. "weekdays 09:00-17:30 America/Los_Angeles"
	DowngradeNonCriticalTo string   `json:"downgradeNonCriticalInterruptTo"` // brief_rollup | ideas_feed | silent_ledger
}

// AttentionConfig governs the 4-tier attention budget, quiet hours, dedup cooldown, burst coalescing, and scope rules.
type AttentionConfig struct {
	Mode                      string               `json:"mode"` // focused | balanced | proactive
	QuietHours                QuietHoursConfig     `json:"quietHours"`
	CooldownPerTopic          time.Duration        `json:"cooldownPerTopic"`
	CoalesceWindow            time.Duration        `json:"coalesceWindow"`
	IncidentCorrelationWindow time.Duration        `json:"incidentCorrelationWindow"`
	CoalesceWindowRaw         string               `json:"coalesceWindowRaw,omitempty"`
	CorroborationResolvedTier string               `json:"corroborationResolvedTier,omitempty"`
	ScopeRules                []ScopeAttentionRule `json:"scopeRules,omitempty"`
}

// SkillDismissalStat summarizes user feedback on proactive ideas, interrupts, and outbound proposals emitted by a skill.
type SkillDismissalStat struct {
	Skill                  string  `json:"skill"`
	TotalResolved          int     `json:"totalResolved"`
	PromotedCount          int     `json:"promotedCount"`
	DismissedCount         int     `json:"dismissedCount"`
	ApprovedCount          int     `json:"approvedCount,omitempty"`
	RejectedCount          int     `json:"rejectedCount,omitempty"`
	DismissRate            float64 `json:"dismissRate"`
	InterruptActedCount    int     `json:"interruptActedCount,omitempty"`
	InterruptParkedCount   int     `json:"interruptParkedCount,omitempty"`
	InterruptNoisyCount    int     `json:"interruptNoisyCount,omitempty"`
	InterruptResolvedCount int     `json:"interruptResolvedCount,omitempty"`
	InterruptNoisyRate     float64 `json:"interruptNoisyRate,omitempty"`
	ProposalExpiredCount   int     `json:"proposalExpiredCount,omitempty"`
	ProposalTotalCount     int     `json:"proposalTotalCount,omitempty"`
	ProposalExpiredRate    float64 `json:"proposalExpiredRate,omitempty"`
	SampleReasons          string  `json:"sampleReasons,omitempty"`
	LastSeenAt             string  `json:"lastSeenAt,omitempty"`
	Tainted                bool    `json:"tainted,omitempty"`
}

// DefaultAttentionConfig returns safe defaults when local/config.yaml has no attention: block.
func DefaultAttentionConfig() AttentionConfig {
	return AttentionConfig{
		Mode: "balanced",
		QuietHours: QuietHoursConfig{
			Enabled:             false,
			Start:               "22:00",
			End:                 "07:30",
			Timezone:            "America/Los_Angeles",
			AllowCriticalBreach: true,
		},
		CooldownPerTopic:          4 * time.Hour,
		CoalesceWindow:            0,
		IncidentCorrelationWindow: 30 * time.Minute,
	}
}

// ParseAttentionConfig parses the top-level `attention:` block from YAML content.
func ParseAttentionConfig(content string) AttentionConfig {
	cfg := DefaultAttentionConfig()
	inAttention := false
	inQuietHours := false
	inScopeRules := false
	curRuleIdx := -1

	for _, rawLine := range yamlmini.Lines(content) {
		clean := yamlmini.StripComment(rawLine)
		if clean == "" {
			continue
		}
		indent := yamlmini.LeadingIndent(rawLine)
		if indent == 0 {
			inAttention = strings.HasPrefix(clean, "attention:")
			inQuietHours = false
			inScopeRules = false
			curRuleIdx = -1
			continue
		}
		if !inAttention {
			continue
		}
		if indent == 2 {
			inQuietHours = false
			inScopeRules = false
			curRuleIdx = -1
			key, rawVal, ok := yamlmini.SplitKV(clean)
			if !ok {
				continue
			}
			val := yamlmini.UnquoteScalar(rawVal)
			switch key {
			case "mode":
				m := strings.ToLower(val)
				if m == "focused" || m == "balanced" || m == "proactive" {
					cfg.Mode = m
				}
			case "quiet_hours":
				inQuietHours = true
				// Presence of an explicit `quiet_hours:` block enables quiet hours by default unless `enabled: false` is set.
				cfg.QuietHours.Enabled = true
			case "scope_rules":
				inScopeRules = true
			case "cooldown_per_topic":
				if d, err := time.ParseDuration(val); err == nil && d >= 0 {
					cfg.CooldownPerTopic = d
				}
			case "coalesce_window":
				if d, err := time.ParseDuration(val); err == nil && d >= 0 {
					cfg.CoalesceWindow = d
					cfg.CoalesceWindowRaw = val
				}
			case "incident_correlation_window":
				if d, err := time.ParseDuration(val); err == nil && d >= 0 {
					cfg.IncidentCorrelationWindow = d
				}
			case "corroboration_resolved_tier":
				if val != "" {
					cfg.CorroborationResolvedTier = normalizeTier(val)
				}
			}
			continue
		}
		if inQuietHours && indent >= 4 {
			key, rawVal, ok := yamlmini.SplitKV(clean)
			if !ok {
				continue
			}
			val := yamlmini.UnquoteScalar(rawVal)
			switch key {
			case "enabled":
				cfg.QuietHours.Enabled = strings.EqualFold(val, "true") || val == "1" || strings.EqualFold(val, "yes")
			case "start":
				if val != "" {
					cfg.QuietHours.Start = val
				}
			case "end":
				if val != "" {
					cfg.QuietHours.End = val
				}
			case "timezone", "tz":
				if val != "" {
					cfg.QuietHours.Timezone = val
				}
			case "follow_active_tz":
				b := strings.EqualFold(val, "true") || val == "1" || strings.EqualFold(val, "yes")
				cfg.QuietHours.FollowActiveTZ = &b
			case "allow_critical_breach":
				cfg.QuietHours.AllowCriticalBreach = strings.EqualFold(val, "true") || val == "1" || strings.EqualFold(val, "yes")
			}
			continue
		}
		if inScopeRules && indent >= 4 {
			line := clean
			if rest, isItem := yamlmini.TrimListItem(line); isItem {
				cfg.ScopeRules = append(cfg.ScopeRules, ScopeAttentionRule{DowngradeNonCriticalTo: TierBriefRollup})
				curRuleIdx = len(cfg.ScopeRules) - 1
				line = rest
			}
			if curRuleIdx < 0 {
				continue
			}
			key, rawVal, ok := yamlmini.SplitKV(line)
			if !ok {
				continue
			}
			val := yamlmini.UnquoteScalar(rawVal)
			switch key {
			case "scopes":
				if arr, isArr := yamlmini.ParseInlineList(rawVal); isArr {
					cfg.ScopeRules[curRuleIdx].Scopes = arr
				} else {
					var scopes []string
					for _, part := range strings.Split(rawVal, ",") {
						if v := yamlmini.UnquoteScalar(part); v != "" {
							scopes = append(scopes, v)
						}
					}
					cfg.ScopeRules[curRuleIdx].Scopes = scopes
				}
			case "schedule":
				cfg.ScopeRules[curRuleIdx].Schedule = val
			case "downgrade_non_critical_interrupt_to", "downgrade_to":
				if val != "" {
					cfg.ScopeRules[curRuleIdx].DowngradeNonCriticalTo = normalizeTier(val)
				}
			}
		}
	}
	return cfg
}

// LoadAttentionConfig reads local/config.yaml from vaultDir (returning defaults if absent).
func LoadAttentionConfig(vaultDir string) AttentionConfig {
	data, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return DefaultAttentionConfig()
	}
	return ParseAttentionConfig(string(data))
}

// ParseHHMM parses a 24-hour "HH:MM" clock string into hour and minute components.
func ParseHHMM(s string) (hour, minute int, ok bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, false
	}
	return h, m, true
}

// ParseHHMMMinutes parses a 24-hour "HH:MM" clock string into total minutes since midnight.
func ParseHHMMMinutes(s string) (int, bool) {
	h, m, ok := ParseHHMM(s)
	if !ok {
		return 0, false
	}
	return h*60 + m, true
}

// InQuietHours returns true if reference time now falls within the configured DND quiet window.
func InQuietHours(cfg AttentionConfig, now time.Time) bool {
	return InQuietHoursAt(cfg, nil, now)
}

// InQuietHoursAt evaluates quiet hours using overrideLoc when non-nil, else cfg.QuietHours.Timezone.
func InQuietHoursAt(cfg AttentionConfig, overrideLoc *time.Location, now time.Time) bool {
	if !cfg.QuietHours.Enabled {
		return false
	}
	startMin, ok1 := ParseHHMMMinutes(cfg.QuietHours.Start)
	endMin, ok2 := ParseHHMMMinutes(cfg.QuietHours.End)
	if !ok1 || !ok2 {
		return false
	}
	loc := overrideLoc
	if loc == nil {
		loc = now.Location()
		if tz := strings.TrimSpace(cfg.QuietHours.Timezone); tz != "" {
			if l, err := time.LoadLocation(tz); err == nil {
				loc = l
			}
		}
	}
	localNow := now.In(loc)
	curMin := localNow.Hour()*60 + localNow.Minute()
	if startMin == endMin {
		return false
	}
	if startMin < endMin {
		return curMin >= startMin && curMin < endMin
	}
	// Overnight window (e.g. 22:00 -> 07:30)
	return curMin >= startMin || curMin < endMin
}

// ResolveAttentionConfigForVault loads <vault>/config.yaml attention settings and applies
// the Vault's Active Timezone to QuietHours.Timezone when follow_active_tz is enabled.
func ResolveAttentionConfigForVault(vaultDir string, now time.Time) AttentionConfig {
	cfg := LoadAttentionConfig(vaultDir)
	if strings.TrimSpace(vaultDir) != "" && cfg.QuietHours.Enabled && cfg.QuietHours.EffectiveFollowActiveTZ() && RegisteredActiveTimezoneResolver != nil {
		if loc := RegisteredActiveTimezoneResolver(vaultDir, cfg.QuietHours.Timezone, now); loc != nil && loc.String() != "" {
			cfg.QuietHours.Timezone = loc.String()
		}
	}
	return cfg
}

// InQuietHoursForVault resolves the Vault's Active Timezone (when follow_active_tz is true)
// before checking DND quiet hours (RFC-0031 §3.2).
func InQuietHoursForVault(vaultDir string, cfg AttentionConfig, now time.Time) bool {
	if !cfg.QuietHours.Enabled {
		return false
	}
	var overrideLoc *time.Location
	if strings.TrimSpace(vaultDir) != "" && cfg.QuietHours.EffectiveFollowActiveTZ() && RegisteredActiveTimezoneResolver != nil {
		overrideLoc = RegisteredActiveTimezoneResolver(vaultDir, cfg.QuietHours.Timezone, now)
	}
	return InQuietHoursAt(cfg, overrideLoc, now)
}

func itemsFilePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "outbox", "items.jsonl")
}

func outboxLockPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "outbox", ".outbox.lock")
}

// WithOutboxLock executes fn while holding RankOutbox on <vault>/memory/outbox/.outbox.lock.
func WithOutboxLock(vaultDir string, fn func() error) error {
	return store.With(context.Background(), store.RankOutbox, outboxLockPath(vaultDir), func(_ context.Context) error {
		return fn()
	})
}

func generateID(now time.Time) string {
	return fmt.Sprintf("idea-%d-%s", now.Unix(), store.RandomHex(4))
}

func normalizeTier(tier string) string {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case TierInterrupt:
		return TierInterrupt
	case TierBriefRollup:
		return TierBriefRollup
	case TierIdeasFeed:
		return TierIdeasFeed
	case TierSilentLedger:
		return TierSilentLedger
	default:
		return TierBriefRollup
	}
}

// LoadAll reads and deduplicates all OutboxItems from local/memory/outbox/items.jsonl under RankOutbox.
func LoadAll(vaultDir string) ([]OutboxItem, error) {
	var out []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		var lErr error
		out, lErr = LoadAllUnlocked(vaultDir)
		return lErr
	})
	return out, err
}

// LoadAllUnlocked reads items.jsonl when RankOutbox is already held by the caller.
func LoadAllUnlocked(vaultDir string) ([]OutboxItem, error) {
	f, err := os.Open(itemsFilePath(vaultDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var order []string
	byID := make(map[string]OutboxItem)
	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item OutboxItem
		if err := json.Unmarshal([]byte(line), &item); err != nil || strings.TrimSpace(item.ID) == "" {
			continue
		}
		if _, seen := byID[item.ID]; !seen {
			order = append(order, item.ID)
		}
		byID[item.ID] = item
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	out := make([]OutboxItem, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	return out, nil
}

// SaveCanonicalUnlocked atomically writes items.jsonl via store.WriteAtomic when RankOutbox is held.
func SaveCanonicalUnlocked(vaultDir string, items []OutboxItem) error {
	p := itemsFilePath(vaultDir)
	var sb strings.Builder
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			continue
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	return store.WriteAtomic(p, []byte(sb.String()), 0o600)
}

func topicDedupKey(it OutboxItem) string {
	return strings.ToLower(strings.TrimSpace(it.SourceSkill)) + "|" +
		strings.ToLower(strings.TrimSpace(it.Scope)) + "|" +
		strings.ToLower(strings.Join(strings.Fields(it.Title), " "))
}

var (
	reNonTokenChar = regexp.MustCompile(`[^a-z0-9\-]+`)
	titleStopwords = map[string]bool{
		"a": true, "an": true, "and": true, "are": true, "at": true, "by": true,
		"for": true, "from": true, "has": true, "in": true, "is": true, "of": true,
		"on": true, "or": true, "the": true, "to": true, "with": true, "new": true,
	}
)

func extractTitleTokensAndIDs(title string) (tokens map[string]bool, idSig string) {
	tokens = make(map[string]bool)
	var ids []string
	cleaned := reNonTokenChar.ReplaceAllString(strings.ToLower(title), " ")
	for _, raw := range strings.Fields(cleaned) {
		tok := strings.Trim(raw, "-")
		if tok == "" || titleStopwords[tok] {
			continue
		}
		hasDigit := false
		for _, r := range tok {
			if unicode.IsDigit(r) {
				hasDigit = true
				break
			}
		}
		if hasDigit {
			ids = append(ids, tok)
		}
		// Normalize simple gerund/noun variants ("failing" -> "fail", "failure" -> "fail")
		norm := tok
		if !hasDigit {
			switch {
			case strings.HasSuffix(norm, "ing") && len(norm) > 5:
				norm = strings.TrimSuffix(norm, "ing")
			case strings.HasSuffix(norm, "ure") && len(norm) > 5:
				norm = strings.TrimSuffix(norm, "ure")
			case strings.HasSuffix(norm, "s") && len(norm) > 4:
				norm = strings.TrimSuffix(norm, "s")
			}
		}
		tokens[norm] = true
	}
	sort.Strings(ids)
	return tokens, strings.Join(ids, "|")
}

func titlePolarity(tokens map[string]bool) int {
	hasNeg, hasPos := false, false
	for tok := range tokens {
		switch {
		case tok == "fail" || tok == "failed" || tok == "error" || tok == "down" || tok == "red" ||
			tok == "broken" || tok == "crash" || tok == "crashed" || tok == "timeout" ||
			tok == "degraded" || tok == "outage" || tok == "unhealthy" ||
			strings.HasPrefix(tok, "fail") || strings.HasPrefix(tok, "err"):
			hasNeg = true
		case tok == "pass" || tok == "passed" || tok == "green" || tok == "ok" || tok == "fix" ||
			tok == "fixed" || tok == "healthy" || tok == "cleared" || tok == "restored" ||
			strings.HasPrefix(tok, "pass") || strings.HasPrefix(tok, "recover") || strings.HasPrefix(tok, "resolv"):
			hasPos = true
		}
	}
	if hasNeg && !hasPos {
		return -1
	}
	if hasPos && !hasNeg {
		return 1
	}
	return 0
}

func isNearDuplicateTitle(a, b OutboxItem) bool {
	if !strings.EqualFold(strings.TrimSpace(a.SourceSkill), strings.TrimSpace(b.SourceSkill)) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(a.Scope), strings.TrimSpace(b.Scope)) {
		return false
	}
	ekA, ekB := strings.TrimSpace(a.EntityKey), strings.TrimSpace(b.EntityKey)
	if ekA != "" && ekB != "" {
		if !strings.EqualFold(ekA, ekB) {
			return false
		}
		stA, stB := strings.TrimSpace(a.State), strings.TrimSpace(b.State)
		if stA != "" && stB != "" && !strings.EqualFold(stA, stB) {
			return false
		}
	}
	tokA, idA := extractTitleTokensAndIDs(a.Title)
	tokB, idB := extractTitleTokensAndIDs(b.Title)
	// Distinct numeric/entity IDs (e.g. PR #42 vs PR #43, noisy-1 vs noisy-2) are never duplicates.
	if idA != idB {
		return false
	}
	// Opposing status polarity (e.g. failing vs passing, down vs recovered) can never match.
	polA, polB := titlePolarity(tokA), titlePolarity(tokB)
	if polA != 0 && polB != 0 && polA != polB {
		return false
	}
	if len(tokA) < 2 || len(tokB) < 2 {
		return false
	}
	inter := 0
	union := make(map[string]bool, len(tokA)+len(tokB))
	for k := range tokA {
		union[k] = true
		if tokB[k] {
			inter++
		}
	}
	for k := range tokB {
		union[k] = true
	}
	if len(union) == 0 {
		return false
	}
	return float64(inter)/float64(len(union)) >= 0.80
}

// MatchesScopeSchedule evaluates a schedule expression like "weekdays 09:00-17:30 America/Los_Angeles"
// or "daily 08:00-18:00 UTC" or "weekends 10:00-20:00 America/New_York".
func MatchesScopeSchedule(schedule string, now time.Time) bool {
	fields := strings.Fields(strings.TrimSpace(schedule))
	if len(fields) < 2 {
		return false
	}
	daySpec := strings.ToLower(fields[0])
	timeRange := fields[1]
	loc := now.Location()
	if len(fields) >= 3 {
		if l, err := time.LoadLocation(fields[2]); err == nil {
			loc = l
		}
	}
	localNow := now.In(loc)
	wd := localNow.Weekday()
	dayMatch := false
	switch daySpec {
	case "daily", "everyday", "*":
		dayMatch = true
	case "weekdays", "mon-fri":
		dayMatch = wd >= time.Monday && wd <= time.Friday
	case "weekends", "sat-sun":
		dayMatch = wd == time.Saturday || wd == time.Sunday
	default:
		dayMap := map[string]time.Weekday{
			"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday,
			"wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
		}
		for _, tok := range strings.Split(daySpec, ",") {
			if target, ok := dayMap[strings.TrimSpace(tok)]; ok && target == wd {
				dayMatch = true
				break
			}
		}
	}
	if !dayMatch {
		return false
	}
	parts := strings.SplitN(timeRange, "-", 2)
	if len(parts) != 2 {
		return false
	}
	startMin, ok1 := ParseHHMMMinutes(parts[0])
	endMin, ok2 := ParseHHMMMinutes(parts[1])
	if !ok1 || !ok2 || startMin == endMin {
		return false
	}
	curMin := localNow.Hour()*60 + localNow.Minute()
	if startMin < endMin {
		return curMin >= startMin && curMin < endMin
	}
	return curMin >= startMin || curMin < endMin
}

func matchScopeRule(cfg AttentionConfig, scope string, now time.Time) (string, bool) {
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" || len(cfg.ScopeRules) == 0 {
		return "", false
	}
	for _, rule := range cfg.ScopeRules {
		matchedScope := false
		for _, s := range rule.Scopes {
			pat := strings.ToLower(strings.TrimSpace(s))
			if pat == "*" || pat == scope || (strings.HasSuffix(pat, "*") && strings.HasPrefix(scope, strings.TrimSuffix(pat, "*"))) {
				matchedScope = true
				break
			}
		}
		if !matchedScope {
			continue
		}
		if MatchesScopeSchedule(rule.Schedule, now) {
			target := normalizeTier(rule.DowngradeNonCriticalTo)
			if target == TierInterrupt {
				target = TierBriefRollup
			}
			return target, true
		}
	}
	return "", false
}

var reRelativeStartTime = regexp.MustCompile(`(?i)\b(?:starts?|begins?|starting|beginning|kicks?\s+off|goes?\s+live)\s+in\s+(?:about\s+|~\s*)?(\d+)\s*(m|min|mins|minutes?|h|hr|hrs|hours?)\b`)

func inferRelativeStartRelevantUntil(title, summary string, now time.Time) string {
	m := reRelativeStartTime.FindStringSubmatch(title + " " + summary)
	if len(m) != 3 {
		return ""
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return ""
	}
	var horizon time.Duration
	if strings.HasPrefix(strings.ToLower(m[2]), "h") {
		if n > 720 {
			return ""
		}
		horizon = time.Duration(n) * time.Hour
	} else {
		if n > 43200 {
			return ""
		}
		horizon = time.Duration(n) * time.Minute
	}
	return now.Add(horizon + 60*time.Minute).UTC().Format(time.RFC3339)
}

func applyDeliveryAttentionGates(cfg AttentionConfig, now time.Time, item *OutboxItem) {
	// Note (RFC-0041 D2=2A): Quiet hours no longer destructively downgrades TierInterrupt -> TierBriefRollup
	// on ingest; DispatchPendingInterruptsUnified suppresses overnight delivery while urgent items remain
	// TierInterrupt + StatusPending for morning DECIDE.

	// 3. Focused attention mode: downgrade non-critical interrupts to brief_rollup
	if item.Tier == TierInterrupt && strings.EqualFold(cfg.Mode, "focused") && !item.Critical {
		item.Tier = TierBriefRollup
		if item.DowngradedBy == "" {
			item.DowngradedBy = "focused_mode"
		}
	}

	// 4. Scope-specific quiet/focus rules (e.g. quiet personal alerts during weekday coding blocks)
	if item.Tier == TierInterrupt && !item.Critical {
		if targetTier, matched := matchScopeRule(cfg, item.Scope, now); matched {
			item.Tier = targetTier
			if item.DowngradedBy == "" {
				item.DowngradedBy = "scope_rule"
			}
		}
	}
}

// EvaluateDelivery applies attention mode, quiet-hours hold, scope rules, exact topic cooldown,
// 12h semantic Jaccard dedup, burst coalescing hold, and incident correlation deterministically in Go.
func EvaluateDelivery(existing []OutboxItem, cfg AttentionConfig, now time.Time, item OutboxItem) (OutboxItem, bool) {
	return evaluateDeliveryInternal(existing, cfg, now, item, false)
}

func evaluateDeliveryInternal(existing []OutboxItem, cfg AttentionConfig, now time.Time, item OutboxItem, skipClosedCooldown bool) (OutboxItem, bool) {
	if now.IsZero() {
		now = time.Now()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	item.Tier = normalizeTier(item.Tier)
	if item.Status == "" {
		item.Status = StatusPending
	}
	if item.Tainted {
		// Tainted workers can never force cooldown bypasses or critical quiet-hour breaches.
		item.Force = false
		item.Critical = false
		item.DeadlineCorroborated = false
		item.RelevantUntilCorroborated = false
	}
	if item.Tier == TierSilentLedger {
		markDelivered(&item, nowStr)
		return item, false
	}

	// 1. Structured (SourceSkill, Scope, EntityKey, State) dedupe & ongoing-state downgrade,
	//    exact per-topic dedup cooldown, tainted (connector, account, threadKey) dedup, + 12h semantic Jaccard dedup (unless --force)
	if !item.Force && (item.Tier == TierInterrupt || item.Tier == TierBriefRollup || item.Tier == TierIdeasFeed) {
		key := topicDedupKey(item)
		semWindow := SemanticDedupWindow
		if cfg.CooldownPerTopic > semWindow {
			semWindow = cfg.CooldownPerTopic
		}
		entityKey := strings.TrimSpace(item.EntityKey)
		entityState := strings.TrimSpace(item.State)
		if entityKey != "" {
			cooldown := cfg.CooldownPerTopic
			if cooldown <= 0 {
				cooldown = SemanticDedupWindow
			}
			for i := len(existing) - 1; i >= 0; i-- {
				prev := existing[i]
				if skipClosedCooldown && isClosedOutboxStatus(prev.Status) {
					continue
				}
				if !sameTrustPartition(prev, item) {
					continue
				}
				if prev.DowngradedBy == "topic_cooldown" || prev.DowngradedBy == "semantic_dedup" || prev.DowngradedBy == "thread_cooldown" || prev.DowngradedBy == "entity_state_cooldown" || prev.DowngradedBy == "burst_coalesced" {
					continue
				}
				if !strings.EqualFold(strings.TrimSpace(prev.SourceSkill), strings.TrimSpace(item.SourceSkill)) ||
					!strings.EqualFold(strings.TrimSpace(prev.Scope), strings.TrimSpace(item.Scope)) ||
					!strings.EqualFold(strings.TrimSpace(prev.EntityKey), entityKey) {
					continue
				}
				ts, err := time.Parse(time.RFC3339, prev.CreatedAt)
				if err != nil || now.Sub(ts) < 0 {
					continue
				}
				prevState := strings.TrimSpace(prev.State)
				if entityState != "" && prevState != "" && !strings.EqualFold(prevState, entityState) {
					// State transitioned (e.g. failing -> passing): allow immediately without cooldown or ongoing downgrade.
					break
				}
				if strings.EqualFold(prevState, entityState) {
					if now.Sub(ts) < cooldown {
						item.DowngradedBy = "entity_state_cooldown"
						item.Tier = TierSilentLedger
						markDelivered(&item, nowStr)
						return item, true
					}
					if item.Tier == TierInterrupt {
						item.Tier = TierBriefRollup
						item.DowngradedBy = "ongoing_state"
					}
					break
				}
			}
		}

		for i := len(existing) - 1; i >= 0; i-- {
			prev := existing[i]
			if skipClosedCooldown && isClosedOutboxStatus(prev.Status) {
				continue
			}
			if !sameTrustPartition(prev, item) {
				continue
			}
			if isNewInboundAfterActedHandled(prev, item) {
				continue
			}
			if prev.DowngradedBy == "topic_cooldown" || prev.DowngradedBy == "semantic_dedup" || prev.DowngradedBy == "thread_cooldown" || prev.DowngradedBy == "entity_state_cooldown" || prev.DowngradedBy == "burst_coalesced" {
				continue
			}
			ts, err := time.Parse(time.RFC3339, prev.CreatedAt)
			if err != nil || now.Sub(ts) < 0 {
				continue
			}
			if item.Tainted && taint.NormThreadKey(item.Connector, item.ThreadKey) != "" && cfg.CooldownPerTopic > 0 && now.Sub(ts) < cfg.CooldownPerTopic {
				if strings.EqualFold(strings.TrimSpace(prev.Connector), strings.TrimSpace(item.Connector)) &&
					strings.EqualFold(strings.TrimSpace(prev.Account), strings.TrimSpace(item.Account)) &&
					taint.NormThreadKey(prev.Connector, prev.ThreadKey) == taint.NormThreadKey(item.Connector, item.ThreadKey) {
					item.DowngradedBy = "thread_cooldown"
					item.Tier = TierSilentLedger
					markDelivered(&item, nowStr)
					return item, true
				}
			}
			if entityKey == "" && cfg.CooldownPerTopic > 0 && topicDedupKey(prev) == key && now.Sub(ts) < cfg.CooldownPerTopic {
				item.DowngradedBy = "topic_cooldown"
				item.Tier = TierSilentLedger
				markDelivered(&item, nowStr)
				return item, true
			}
			if entityKey == "" && now.Sub(ts) < semWindow && isNearDuplicateTitle(prev, item) {
				item.DowngradedBy = "semantic_dedup"
				item.Tier = TierSilentLedger
				markDelivered(&item, nowStr)
				return item, true
			}
		}
	}

	applyDeliveryAttentionGates(cfg, now, &item)

	// 5. Burst coalescing hold & 30m incident correlation for interrupts sharing IncidentKey
	if item.Tier == TierInterrupt {
		incKey := strings.TrimSpace(item.IncidentKey)
		if incKey != "" {
			// 5a. If an undispatched pending interrupt with the same IncidentKey is still in its CoalesceWindow, merge into it.
			if cfg.CoalesceWindow > 0 && !item.Critical && !item.Force {
				for i := len(existing) - 1; i >= 0; i-- {
					prev := existing[i]
					if !sameTrustPartition(prev, item) || prev.Tier != TierInterrupt || prev.Status != StatusPending {
						continue
					}
					if !strings.EqualFold(strings.TrimSpace(prev.IncidentKey), incKey) {
						continue
					}
					if ts, err := time.Parse(time.RFC3339, prev.CreatedAt); err == nil && now.Sub(ts) >= 0 && now.Sub(ts) <= cfg.CoalesceWindow {
						item.DowngradedBy = "burst_coalesced"
						item.CorrelatedFromID = prev.ID
						item.Tier = TierSilentLedger
						markDelivered(&item, nowStr)
						return item, true
					}
				}
			}
			// 5b. If a prior interrupt with the same IncidentKey was already delivered within IncidentCorrelationWindow, link it.
			corrWin := cfg.IncidentCorrelationWindow
			if corrWin <= 0 {
				corrWin = 30 * time.Minute
			}
			corrCount := 0
			var lastID string
			for i := len(existing) - 1; i >= 0; i-- {
				prev := existing[i]
				if !sameTrustPartition(prev, item) || prev.Tier != TierInterrupt || prev.DowngradedBy == "burst_coalesced" {
					continue
				}
				if !strings.EqualFold(strings.TrimSpace(prev.IncidentKey), incKey) {
					continue
				}
				if ts, err := time.Parse(time.RFC3339, prev.CreatedAt); err == nil && now.Sub(ts) >= 0 && now.Sub(ts) <= corrWin {
					corrCount++
					if lastID == "" {
						lastID = prev.ID
					}
				}
			}
			if corrCount > 0 {
				item.CorrelatedFromID = lastID
				item.CorrelatedCount = corrCount + 1
			}
		}
		// 5c. Apply burst-coalescing hold for non-critical, non-force interrupts when CoalesceWindow > 0.
		if cfg.CoalesceWindow > 0 && !item.Critical && !item.Force && strings.TrimSpace(item.AvailableForDispatchAt) == "" {
			item.AvailableForDispatchAt = now.Add(cfg.CoalesceWindow).UTC().Format(time.RFC3339)
		}
		// 5d. RFC-0031 Mode B auto-inferred CorroborationSpec & independent smart HoldWindow.
		if spec := InferCorroborationSpec(item, now); spec != nil {
			item.Corroboration = spec
			if !item.Critical && !item.Force && strings.TrimSpace(item.AvailableForDispatchAt) == "" {
				if holdUntil := ComputeCorroborationHoldUntil(spec, now); holdUntil != "" {
					item.AvailableForDispatchAt = holdUntil
				}
			}
		}
	}

	// 6. Per-run coalescing for pending brief_rollup notes sharing an explicit IncidentKey (RFC-0033 §3.5).
	if item.Tier == TierBriefRollup && strings.TrimSpace(item.IncidentKey) != "" && !item.Force {
		incKey := strings.TrimSpace(item.IncidentKey)
		corrWin := cfg.IncidentCorrelationWindow
		if corrWin < 60*time.Minute {
			corrWin = 60 * time.Minute
		}
		for i := len(existing) - 1; i >= 0; i-- {
			prev := existing[i]
			if !sameTrustPartition(prev, item) || prev.Tier != TierBriefRollup || prev.Status != StatusPending {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(prev.IncidentKey), incKey) {
				continue
			}
			if ts, err := time.Parse(time.RFC3339, prev.CreatedAt); err == nil && now.Sub(ts) >= 0 && now.Sub(ts) <= corrWin {
				item.DowngradedBy = "burst_coalesced"
				item.CorrelatedFromID = prev.ID
				item.Tier = TierSilentLedger
				markDelivered(&item, nowStr)
				return item, true
			}
		}
	}

	return item, false
}

func appendBoundedUpdate(updates []ItemUpdate, u ItemUpdate) []ItemUpdate {
	updates = append(updates, u)
	if len(updates) > MaxItemUpdates {
		updates = updates[len(updates)-MaxItemUpdates:]
	}
	return updates
}

func sanitizeEvidence(raw []EvidenceRef) []EvidenceRef {
	if len(raw) == 0 {
		return nil
	}
	out := make([]EvidenceRef, 0, len(raw))
	for _, ev := range raw {
		if len(out) >= 12 {
			break
		}
		u := strings.TrimSpace(ev.URL)
		if !strings.HasPrefix(u, "https://") || len(u) > 512 || strings.ContainsAny(u, " \t\r\n<>\"'") {
			continue
		}
		parsed, pErr := url.Parse(u)
		if pErr != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
			continue
		}
		lbl := SanitizeAntiCue(ev.Label, 100)
		if lbl == "" {
			lbl = u
		}
		out = append(out, EvidenceRef{
			Label: lbl,
			URL:   u,
			Kind:  SanitizeAntiCue(ev.Kind, 32),
		})
	}
	return out
}

func formatCompositeThreadRef(conn, acct, threadKey string) string {
	c := strings.ToLower(strings.TrimSpace(conn))
	a := strings.ToLower(strings.TrimSpace(acct))
	tk := taint.NormThreadKey(c, threadKey)
	if c == "" || tk == "" {
		return ""
	}
	return c + ":" + a + ":" + tk
}

func formatCrossThreadTag(conn, acct, threadKey string) string {
	c := strings.ToLower(strings.TrimSpace(conn))
	a := strings.ToLower(strings.TrimSpace(acct))
	tk := taint.NormThreadKey(c, threadKey)
	if c == "" && tk == "" {
		return ""
	}
	head := c
	if a != "" {
		head = c + ":" + a
	}
	if tk != "" {
		if head != "" {
			return "[" + head + " " + tk + "]"
		}
		return "[" + tk + "]"
	}
	return "[" + head + "]"
}

func isSharedPublicWebmailDomain(domain string) bool {
	switch strings.ToLower(strings.TrimSpace(domain)) {
	case "gmail.com", "googlemail.com", "outlook.com", "icloud.com", "yahoo.com":
		return true
	default:
		return false
	}
}

func isForgeNotificationBot(conn, actor string) bool {
	c := strings.ToLower(strings.TrimSpace(conn))
	a := strings.ToLower(strings.TrimSpace(actor))
	if a == "" {
		return false
	}
	if a == "noreply@github.com" ||
		strings.Contains(a, "[bot]") || strings.HasPrefix(a, "noreply@") ||
		strings.HasPrefix(a, "no-reply@") || strings.HasPrefix(a, "notifications@") ||
		strings.HasPrefix(a, "bot@") {
		if c == "github" || c == "gitlab" || c == "jira" || c == "gerrit" || c == "linear" ||
			strings.HasSuffix(a, "@github.com") || strings.HasSuffix(a, "@gitlab.com") ||
			strings.Contains(a, "jira") || strings.Contains(a, "gerrit") {
			return true
		}
	}
	return false
}

func extractForgeRepoPartition(item OutboxItem) string {
	for _, raw := range []string{item.EntityKey, item.ThreadKey} {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if idx := strings.IndexAny(s, "#:"); idx > 0 {
			cand := s[:idx]
			if strings.Count(cand, "/") == 1 {
				return strings.ToLower(cand)
			}
		}
		parts := strings.Split(s, "/")
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return strings.ToLower(parts[0] + "/" + parts[1])
		}
	}
	if sc := strings.ToLower(strings.TrimSpace(item.Scope)); sc != "" {
		return sc
	}
	return ""
}

func extractGChatRoomKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(s, "/threads/"); idx > 0 {
		return s[:idx]
	}
	if idx := strings.Index(s, "/messages/"); idx > 0 {
		return s[:idx]
	}
	return s
}

func canonicalGuardrailActorKey(item OutboxItem, authenticatedActor string) string {
	actor := strings.ToLower(strings.TrimSpace(authenticatedActor))
	if actor == "" {
		return ""
	}
	conn := strings.ToLower(strings.TrimSpace(item.Connector))
	if conn == "gchat" || strings.HasPrefix(actor, "spaces/") {
		return conn + "|" + extractGChatRoomKey(actor)
	}
	if isForgeNotificationBot(conn, actor) {
		if repo := extractForgeRepoPartition(item); repo != "" {
			return conn + "|" + actor + "|repo:" + repo
		}
	}
	return conn + "|" + actor
}

func normalizeGuardrailDomain(item OutboxItem, actorDomain, authenticatedActor string) string {
	if isForgeNotificationBot(item.Connector, authenticatedActor) {
		domTrim := strings.ToLower(strings.TrimSpace(actorDomain))
		actorTrim := strings.ToLower(strings.TrimSpace(authenticatedActor))
		if domTrim == "" || strings.HasSuffix(actorTrim, "@"+domTrim) {
			return ""
		}
	}
	dom := strings.ToLower(strings.TrimSpace(actorDomain))
	if dom == "" {
		a := strings.ToLower(strings.TrimSpace(authenticatedActor))
		if _, after, ok := strings.Cut(a, "@"); ok {
			dom = strings.TrimSpace(after)
		}
	}
	if dom == "" || strings.ContainsAny(dom, " /:@") {
		return ""
	}
	if isSharedPublicWebmailDomain(dom) {
		return ""
	}
	return dom
}

func decideBudgetTime(it OutboxItem) (time.Time, bool) {
	if raw := strings.TrimSpace(it.PromotedToDecideAt); raw != "" {
		if ts, err := time.Parse(time.RFC3339, raw); err == nil {
			return ts, true
		}
	}
	if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(it.CreatedAt)); err == nil {
		return ts, true
	}
	return time.Time{}, false
}

func upsertGuardrailCardUnlocked(existing *[]OutboxItem, incidentKey, title, summary string, now time.Time, nowStr string) {
	inc := strings.TrimSpace(incidentKey)
	if inc == "" || existing == nil {
		return
	}
	items := *existing
	for i := len(items) - 1; i >= 0; i-- {
		ex := &items[i]
		if ex.Tainted || isClosedOutboxStatus(ex.Status) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(ex.IncidentKey), inc) {
			continue
		}
		if ex.Revision < 1 {
			ex.Revision = 1
		}
		ex.Revision++
		ex.Title = title
		ex.Summary = summary
		ex.PrepCompleted = true
		ex.PrepSummary = SanitizeAntiCue(summary, 280)
		ex.CoalescedCount++
		ex.Updates = appendBoundedUpdate(ex.Updates, ItemUpdate{
			At:       nowStr,
			Summary:  SanitizeAntiCue(summary, 280),
			Revision: ex.Revision,
		})
		ex.UpdatedAt = nowStr
		return
	}
	*existing = append(items, OutboxItem{
		ID:             generateID(now),
		CreatedAt:      nowStr,
		UpdatedAt:      nowStr,
		SourceSkill:    "guardrail",
		Scope:          "proactive",
		Tier:           TierInterrupt,
		Status:         StatusPending,
		Title:          title,
		Summary:        summary,
		PrepCompleted:  true,
		PrepSummary:    SanitizeAntiCue(summary, 280),
		IncidentKey:    inc,
		Tainted:        false,
		EmitterClass:   "daemon",
		Revision:       1,
		CoalescedCount: 1,
	})
}

// evaluateTaintedGuardrailsUnlocked enforces RFC-0041 §4.2 Ring-0 flood/actor/wave guardrails
// strictly inside an already-held WithOutboxLock (mutating existing in memory, never acquiring locks recursively).
func evaluateTaintedGuardrailsUnlocked(existing *[]OutboxItem, item *OutboxItem, opts AddOptions, now time.Time, nowStr string) (downgradedBy string, metricReason string) {
	if existing == nil || item == nil || !item.Tainted {
		return "", ""
	}
	maxBatch := opts.MaxInterruptsBatch
	if maxBatch <= 0 {
		maxBatch = DefaultMaxInterruptsBatch
	}
	maxHr := opts.MaxTaintedDecideHr
	if maxHr <= 0 {
		maxHr = DefaultMaxTaintedDecideHr
	}
	maxDay := opts.MaxTaintedDecideDay
	if maxDay <= 0 {
		maxDay = DefaultMaxTaintedDecideDay
	}

	convID := strings.TrimSpace(item.SourceConvID)
	actorKey := canonicalGuardrailActorKey(*item, opts.AuthenticatedActor)
	domain := normalizeGuardrailDomain(*item, opts.ActorDomain, opts.AuthenticatedActor)
	domainUnseen := !opts.ActorDomainKnown && domain != ""

	batchCount := 0
	hourlyCount := 0
	dailyCount := 0
	actorHourCount := 0
	sameDomainCount := 0
	unseenDomainCount := 0

	for _, ex := range *existing {
		if !ex.Tainted || ex.Tier != TierInterrupt {
			continue
		}
		effectiveConvID := strings.TrimSpace(ex.PromotedByConvID)
		if effectiveConvID == "" {
			effectiveConvID = strings.TrimSpace(ex.SourceConvID)
		}
		if convID != "" && strings.EqualFold(effectiveConvID, convID) {
			batchCount++
		}
		ts, okTS := decideBudgetTime(ex)
		age := time.Duration(-1)
		if okTS {
			age = now.Sub(ts)
		}
		if okTS && age >= 0 && age < time.Hour {
			hourlyCount++
			if actorKey != "" && ex.GuardrailActorKey == actorKey {
				actorHourCount++
			}
		}
		if okTS && age >= 0 && age < 24*time.Hour {
			dailyCount++
		}
		if okTS && age >= 0 && age < WaveBreakerWindow {
			if domain != "" && ex.GuardrailDomain == domain {
				sameDomainCount++
			}
		}
		if domainUnseen && ex.GuardrailDomainNew {
			sameConv := convID != "" && strings.EqualFold(effectiveConvID, convID)
			withinWin := okTS && age >= 0 && age < WaveBreakerWindow
			if sameConv || withinWin {
				unseenDomainCount++
			}
		}
	}

	// 1. Per-actor 2/h cap (partitioned by connector + canonical actor; forge bots per repo, gchat per room, webmail per sender).
	if actorKey != "" && actorHourCount >= MaxPerActorPerHour {
		return "sender_burst_cap", "sender"
	}

	// 2. Wave breaker (zero retroactive demotion): >=3 in 15m from same non-webmail external domain.
	if domain != "" && sameDomainCount >= WaveBreakerThreshold-1 {
		upsertGuardrailCardUnlocked(
			existing,
			"guardrail:wave_breaker:domain:"+domain,
			fmt.Sprintf("Inbound surge held from %s", domain),
			fmt.Sprintf("Held additional urgent items from %s in Later after %d alerts in 15m; earlier cards remain in Decide.", domain, sameDomainCount),
			now,
			nowStr,
		)
		return "domain_burst_cap", "burst"
	}

	// 3. Wave breaker (zero retroactive demotion): #3+ in batch/15m from unseen external domains.
	if domainUnseen && unseenDomainCount >= WaveBreakerThreshold-1 {
		upsertGuardrailCardUnlocked(
			existing,
			"guardrail:wave_breaker:unseen:"+now.UTC().Format("2006-01-02"),
			"Inbound surge held from unseen external domains",
			fmt.Sprintf("Held additional urgent items from unseen external domains in Later after %d alerts in 15m/batch; earlier cards remain in Decide.", unseenDomainCount),
			now,
			nowStr,
		)
		return "domain_burst_cap", "burst"
	}

	// 4. Per-batch new/promoted interrupt cap (default 5 per SourceConvID).
	if convID != "" && batchCount >= maxBatch {
		upsertGuardrailCardUnlocked(
			existing,
			"guardrail:batch_overflow:"+convID,
			"Batch Decide overflow held in Later",
			fmt.Sprintf("Triage batch reached the per-batch cap (%d); additional items were held in Later (zero silent drops).", maxBatch),
			now,
			nowStr,
		)
		return "batch_interrupt_cap", "batch"
	}

	// 5. Rolling hourly tainted DECIDE budget (default 8/h).
	if hourlyCount >= maxHr {
		upsertGuardrailCardUnlocked(
			existing,
			"guardrail:decide_budget:"+now.UTC().Format("2006-01-02"),
			"Hourly Decide budget reached",
			fmt.Sprintf("Tainted Decide hourly budget (%d/h) reached; additional items were held in Later (zero silent drops).", maxHr),
			now,
			nowStr,
		)
		return "decide_budget_overflow", "hourly"
	}

	// 6. Rolling daily tainted DECIDE budget (default 20/d).
	if dailyCount >= maxDay {
		upsertGuardrailCardUnlocked(
			existing,
			"guardrail:decide_budget:"+now.UTC().Format("2006-01-02"),
			"Daily Decide budget reached",
			fmt.Sprintf("Tainted Decide daily budget (%d/d) reached; additional items were held in Later (zero silent drops).", maxDay),
			now,
			nowStr,
		)
		return "decide_budget_overflow", "daily"
	}

	item.GuardrailActorKey = actorKey
	item.GuardrailDomain = domain
	item.GuardrailDomainNew = domainUnseen
	return "", ""
}

// canCrossThreadAppend enforces RFC-0041 §2.6 strict append-only cross-thread merge gating for `--target-card`.
func canCrossThreadAppend(prev, incoming OutboxItem, opts AddOptions, existing []OutboxItem) (bool, string) {
	targetID := strings.TrimSpace(opts.TargetCardID)
	if targetID == "" || prev.ID != targetID {
		return false, "target card id mismatch"
	}
	if !prev.Tainted || !incoming.Tainted {
		return false, "cross-thread append cannot cross tainted/untainted trust boundary"
	}
	if isClosedOutboxStatus(prev.Status) || prev.Status == StatusDispatching {
		return false, fmt.Sprintf("target card %q is not open (status=%s)", prev.ID, prev.Status)
	}
	if !slices.Contains(opts.PinnedOpenCardIDs, prev.ID) {
		return false, fmt.Sprintf("target card %q is not pinned in SessionGrant.OpenCardIDs", prev.ID)
	}
	if len(prev.Updates) >= MaxItemUpdates {
		return false, fmt.Sprintf("target card %q reached MaxItemUpdates (%d)", prev.ID, MaxItemUpdates)
	}

	convID := strings.TrimSpace(incoming.SourceConvID)
	inThreadRef := formatCompositeThreadRef(incoming.Connector, incoming.Account, incoming.ThreadKey)
	inItemSet := make(map[string]bool, len(incoming.ProcessedItemIDs))
	for _, pid := range incoming.ProcessedItemIDs {
		if p := strings.TrimSpace(pid); p != "" {
			inItemSet[p] = true
		}
	}

	// Cap 1 cross-thread merge per leased item across all open cards, and prevent duplicate updates
	// from the same SourceConvID for the same leased item/thread.
	if len(inItemSet) > 0 {
		for _, ex := range existing {
			if !ex.Tainted || isClosedOutboxStatus(ex.Status) {
				continue
			}
			for _, u := range ex.Updates {
				if u.ItemRef != "" && inItemSet[u.ItemRef] {
					return false, fmt.Sprintf("leased item %q already performed a cross-thread merge", u.ItemRef)
				}
			}
		}
	} else if convID != "" {
		for _, u := range prev.Updates {
			if !strings.EqualFold(strings.TrimSpace(u.SourceConvID), convID) {
				continue
			}
			if inThreadRef == "" || strings.TrimSpace(u.ThreadRef) == "" || strings.EqualFold(strings.TrimSpace(u.ThreadRef), inThreadRef) {
				return false, fmt.Sprintf("conversation %q already appended a cross-thread update for this item to %q", convID, prev.ID)
			}
		}
		if inThreadRef != "" {
			for _, ex := range existing {
				if ex.ID == prev.ID || !ex.Tainted || isClosedOutboxStatus(ex.Status) {
					continue
				}
				for _, u := range ex.Updates {
					if strings.EqualFold(strings.TrimSpace(u.SourceConvID), convID) && strings.EqualFold(strings.TrimSpace(u.ThreadRef), inThreadRef) {
						return false, fmt.Sprintf("leased thread %q already performed a cross-thread merge", inThreadRef)
					}
				}
			}
		}
	}
	return true, ""
}

func canUpdateExistingItem(prev, incoming OutboxItem, researchTargetID string) (ok bool, prepFieldsOnly bool) {
	if isClosedOutboxStatus(prev.Status) || prev.Status == StatusDispatching {
		return false, false
	}
	if !sameTrustPartition(prev, incoming) {
		return false, false
	}
	if incoming.Tainted {
		tk := taint.NormThreadKey(incoming.Connector, incoming.ThreadKey)
		return tk != "" && taint.NormThreadKey(prev.Connector, prev.ThreadKey) == tk, false
	}
	// RFC-0041 §3.5 B6.4: narrow user-authorized single-card prep-fields-only exception for untainted Deep Research.
	if rtID := strings.TrimSpace(researchTargetID); rtID != "" {
		if prev.ID == rtID && !prev.Tainted && !incoming.Tainted {
			return true, true
		}
		return false, false
	}
	// Prevent lower-trust untainted auto/subagent callers from overwriting daemon/interactive items (RFC-0040 F2/F16).
	prevCls := EffectiveEmitterClass(prev)
	inCls := EffectiveEmitterClass(incoming)
	if (prevCls == "daemon" || prevCls == "interactive") && (inCls == "auto" || inCls == "subagent") {
		return false, false
	}
	if inc := strings.TrimSpace(incoming.IncidentKey); inc != "" && strings.EqualFold(strings.TrimSpace(prev.IncidentKey), inc) {
		return true, false
	}
	if ek := strings.TrimSpace(incoming.EntityKey); ek != "" && strings.EqualFold(strings.TrimSpace(prev.EntityKey), ek) {
		return true, false
	}
	return false, false
}

// Add evaluates attention delivery rules and appends an OutboxItem to local/memory/outbox/items.jsonl.
func Add(vaultDir string, item OutboxItem, now time.Time) (OutboxItem, bool, error) {
	return AddWithOptions(vaultDir, item, AddOptions{}, now)
}

// AddWithOptions evaluates attention delivery rules and persists an OutboxItem, supporting
// RFC-0038/RFC-0041 in-place updates, ProcessedItemIDs idempotency, strict append-only cross-thread
// `--target-card` merges, Ring-0 flood/actor/wave guardrails, ProposalSHA stamping, off-row brief HTML
// rendering, and the plan-only prep gate.
func AddWithOptions(vaultDir string, item OutboxItem, opts AddOptions, now time.Time) (OutboxItem, bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if strings.TrimSpace(item.Title) == "" && strings.TrimSpace(item.Summary) == "" && strings.TrimSpace(opts.UpdateSummary) == "" {
		return OutboxItem{}, false, fmt.Errorf("outbox item requires --title or --summary")
	}
	if strings.TrimSpace(item.Title) == "" {
		fallback := item.Summary
		if strings.TrimSpace(fallback) == "" {
			fallback = opts.UpdateSummary
		}
		item.Title = store.TruncateRunesWithSuffix(fallback, 72, "...")
	}
	if strings.TrimSpace(item.SourceSkill) == "" {
		item.SourceSkill = "general"
	}
	if item.Tainted {
		item.Force = false
		item.Critical = false
		item.DeadlineCorroborated = false
		item.RelevantUntilCorroborated = false
		item.DispatchEpoch = 0
		item.EmitterClass = "tainted"
	} else if strings.TrimSpace(item.EmitterClass) == "" {
		// In-process callers default to "daemon" so internal emitters are not misclassified as "auto" (R3-D6).
		// CLI callers in cmd/hq explicitly stamp "interactive" | "auto" | "subagent" | "tainted".
		item.EmitterClass = "daemon"
	}
	if strings.TrimSpace(item.Connector) != "" && strings.TrimSpace(item.ThreadKey) != "" {
		item.ThreadKey = taint.NormThreadKey(item.Connector, item.ThreadKey)
	}
	item.ConnectorAnchors = unionConnectorAnchors(nil, item.ConnectorAnchors)
	item.ProcessedItemIDs = unionBoundedStrings(nil, item.ProcessedItemIDs, 256, MaxProcessedItemIDs)
	item.RelatedThreads = unionBoundedStrings(nil, item.RelatedThreads, 256, MaxRelatedThreads)
	item.LikelyHandledReason = SanitizeAntiCue(item.LikelyHandledReason, 140)
	if normAK, akErr := NormalizeActionKind(item.ActionKind); akErr != nil {
		return OutboxItem{}, false, akErr
	} else {
		item.ActionKind = normAK
	}
	if err := ValidateDecisionOptions(&item); err != nil {
		return OutboxItem{}, false, err
	}
	if err := ValidateWakePredicate(item.WakePredicate); err != nil {
		return OutboxItem{}, false, err
	}
	StampDecisionProposals(vaultDir, &item)
	item.Evidence = sanitizeEvidence(item.Evidence)
	item.PrepSummary = SanitizeAntiCue(item.PrepSummary, 600)
	item.InShort = SanitizeAntiCue(item.InShort, 280)
	item.WhyNow = SanitizeAntiCue(item.WhyNow, 280)
	if opts.EnforcePrepGate && !item.PrepCompleted && normalizeTier(item.Tier) == TierInterrupt {
		item.Tier = TierBriefRollup
		item.DowngradedBy = "plan_only_no_prep"
	}

	bodyMD := strings.TrimSpace(item.BodyMarkdown)
	item.BodyMarkdown = ""

	cfg := ResolveAttentionConfigForVault(vaultDir, now)
	nowStr := now.UTC().Format(time.RFC3339)
	if strings.TrimSpace(item.ID) == "" {
		item.ID = generateID(now)
	}
	item.CreatedAt = nowStr
	item.UpdatedAt = nowStr
	if strings.TrimSpace(item.DeadlineAt) == "" && strings.TrimSpace(item.RelevantUntil) == "" {
		if inferred := inferRelativeStartRelevantUntil(item.Title, item.Summary, now); inferred != "" {
			item.RelevantUntil = inferred
			item.SignalFlags = store.AppendUniqueTrimmed(item.SignalFlags, "relative_time_inferred")
		}
	}

	type guardrailMetric struct {
		name   string
		reason string
	}
	var guardrailMetrics []guardrailMetric
	rolledUpIngestCount := 0

	var evaluated OutboxItem
	var cooled bool
	err := WithOutboxLock(vaultDir, func() error {
		existing, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}

		// 0. Crash-window idempotency (RFC-0041 §3.3): if incoming is tainted and any ProcessedItemID
		//    already exists on an open tainted card, return that existing card as a strict no-op —
		//    EXCEPT when TargetCardID targets a DIFFERENT open card, in which case explicitly refuse
		//    cross-card reuse of the same leased item (RFC-0041 §2.6 1 cross-thread merge per leased item).
		targetID := strings.TrimSpace(opts.TargetCardID)
		if item.Tainted && len(item.ProcessedItemIDs) > 0 {
			inIDs := make(map[string]bool, len(item.ProcessedItemIDs))
			for _, pid := range item.ProcessedItemIDs {
				inIDs[pid] = true
			}
			for i := len(existing) - 1; i >= 0; i-- {
				prev := existing[i]
				if !prev.Tainted || isClosedOutboxStatus(prev.Status) || len(prev.ProcessedItemIDs) == 0 {
					continue
				}
				for _, existingPID := range prev.ProcessedItemIDs {
					if inIDs[existingPID] {
						if targetID != "" && prev.ID != targetID {
							return fmt.Errorf("outbox: cross-thread append refused: leased item %q already performed a cross-thread merge", existingPID)
						}
						evaluated = prev
						cooled = false
						return nil
					}
				}
			}
		}

		// 1. Dedicated strict append-only cross-thread merge (--target-card=<id>, RFC-0041 §2.6, B5.3).
		if targetID != "" {
			for i := len(existing) - 1; i >= 0; i-- {
				if existing[i].ID != targetID {
					continue
				}
				allowed, rejectReason := canCrossThreadAppend(existing[i], item, opts, existing)
				if !allowed {
					return fmt.Errorf("outbox: cross-thread append refused: %s", rejectReason)
				}
				prev := &existing[i]
				if prev.Revision < 1 {
					prev.Revision = 1
				}
				prev.Revision++

				tag := formatCrossThreadTag(item.Connector, item.Account, item.ThreadKey)
				rawSum := SanitizeAntiCue(opts.UpdateSummary, 240)
				if rawSum == "" {
					rawSum = SanitizeAntiCue(item.Summary, 240)
				}
				if rawSum == "" {
					rawSum = SanitizeAntiCue(item.Title, 240)
				}
				if rawSum == "" {
					rawSum = "Related update"
				}
				uSum := rawSum
				if tag != "" && !strings.HasPrefix(uSum, tag) {
					uSum = SanitizeAntiCue(tag+" "+uSum, 280)
				}
				threadRef := formatCompositeThreadRef(item.Connector, item.Account, item.ThreadKey)
				primaryThreadRef := formatCompositeThreadRef(prev.Connector, prev.Account, prev.ThreadKey)
				primaryItemRef := ""
				if len(item.ProcessedItemIDs) > 0 {
					primaryItemRef = item.ProcessedItemIDs[0]
				}
				// Append 1 provenance-tagged update while freezing ALL 15 immutable fields (incl. Tier and Status!).
				prev.Updates = append(prev.Updates, ItemUpdate{
					At:           nowStr,
					Summary:      uSum,
					Revision:     prev.Revision,
					SourceConvID: strings.TrimSpace(item.SourceConvID),
					ThreadRef:    threadRef,
					ItemRef:      primaryItemRef,
				})
				if threadRef != "" && threadRef != primaryThreadRef {
					prev.RelatedThreads = unionBoundedStrings(prev.RelatedThreads, []string{threadRef}, 256, MaxRelatedThreads)
				}
				prev.ConnectorAnchors = unionConnectorAnchors(prev.ConnectorAnchors, item.ConnectorAnchors)
				prev.ProcessedItemIDs = unionBoundedStrings(prev.ProcessedItemIDs, item.ProcessedItemIDs, 256, MaxProcessedItemIDs)
				prev.UpdatedAt = nowStr
				evaluated = *prev
				cooled = false
				// Return immediately BEFORE same-thread update / StatusSnoozed wake logic (B5.3).
				return SaveCanonicalUnlocked(vaultDir, existing)
			}
			return fmt.Errorf("outbox: cross-thread target card %q not found", targetID)
		}

		if opts.UpdateExisting {
			for i := len(existing) - 1; i >= 0; i-- {
				canUpd, prepFieldsOnly := canUpdateExistingItem(existing[i], item, opts.ResearchTargetCardID)
				if !canUpd {
					continue
				}
				prev := &existing[i]
				if prev.Revision < 1 {
					prev.Revision = 1
				}
				prev.Revision++

				// RFC-0041 B6.4: Untainted Deep Research prep-fields-only update leaves immutable card metadata untouched.
				if prepFieldsOnly {
					if item.PrepCompleted {
						prev.PrepCompleted = true
					}
					if item.PrepSummary != "" {
						prev.PrepSummary = item.PrepSummary
					}
					if len(item.Evidence) > 0 {
						prev.Evidence = item.Evidence
					}
					if bodyMD != "" {
						if rel, wErr := WriteBriefFiles(vaultDir, prev.ID, bodyMD); wErr == nil {
							prev.BriefRelPath = rel
						}
					}
					uSum := SanitizeAntiCue(opts.UpdateSummary, 280)
					if uSum == "" {
						uSum = SanitizeAntiCue(item.PrepSummary, 280)
					}
					if uSum == "" {
						uSum = "Updated Deep Research brief"
					}
					prev.Updates = appendBoundedUpdate(prev.Updates, ItemUpdate{
						At:       nowStr,
						Summary:  uSum,
						Revision: prev.Revision,
						Kind:     ItemUpdateKindPrep,
					})
					prev.UpdatedAt = nowStr
					evaluated = *prev
					cooled = false
					if bodyMD != "" {
						_ = PruneBriefFiles(vaultDir, existing, now)
					}
					return SaveCanonicalUnlocked(vaultDir, existing)
				}

				if strings.TrimSpace(item.Title) != "" {
					prev.Title = item.Title
				}
				if strings.TrimSpace(item.Summary) != "" {
					prev.Summary = item.Summary
				}
				if item.PrepCompleted {
					prev.PrepCompleted = true
				}
				if item.PrepSummary != "" {
					prev.PrepSummary = item.PrepSummary
				}
				if item.InShort != "" {
					prev.InShort = item.InShort
				}
				if item.WhyNow != "" {
					prev.WhyNow = item.WhyNow
				}
				if item.ActionKind != "" {
					prev.ActionKind = item.ActionKind
				}
				if strings.TrimSpace(item.DeadlineAt) != "" {
					prev.DeadlineAt = strings.TrimSpace(item.DeadlineAt)
					if !prev.Tainted && item.DeadlineCorroborated {
						prev.DeadlineCorroborated = true
					}
				}
				if ru := strings.TrimSpace(item.RelevantUntil); ru != "" {
					if !prev.RelevantUntilCorroborated || (!prev.Tainted && !item.Tainted && item.RelevantUntilCorroborated) {
						prev.RelevantUntil = ru
						if !prev.Tainted && !item.Tainted && item.RelevantUntilCorroborated {
							prev.RelevantUntilCorroborated = true
						}
					}
				}
				if prev.Detector == "" && strings.TrimSpace(item.Detector) != "" {
					prev.Detector = strings.TrimSpace(item.Detector)
				}
				for _, sf := range item.SignalFlags {
					prev.SignalFlags = store.AppendUniqueTrimmed(prev.SignalFlags, sf)
				}
				if len(item.Evidence) > 0 {
					prev.Evidence = item.Evidence
				}
				if len(item.Decisions) > 0 {
					prev.Decisions = item.Decisions
				}
				for _, pid := range item.ProposalIDs {
					prev.ProposalIDs = store.AppendUniqueTrimmed(prev.ProposalIDs, pid)
				}
				if item.WakePredicate != nil {
					prev.WakePredicate = item.WakePredicate
				}
				if item.RelevanceScore > prev.RelevanceScore {
					prev.RelevanceScore = item.RelevanceScore
				}
				// Union Ring-0 ConnectorAnchors (cap 8), ProcessedItemIDs (cap 16), and maintain SourceEventAt watermark.
				prev.ConnectorAnchors = unionConnectorAnchors(prev.ConnectorAnchors, item.ConnectorAnchors)
				prev.ProcessedItemIDs = unionBoundedStrings(prev.ProcessedItemIDs, item.ProcessedItemIDs, 256, MaxProcessedItemIDs)
				if strings.TrimSpace(item.SourceEventAt) != "" {
					prev.SourceEventAt = maxRFC3339(prev.SourceEventAt, item.SourceEventAt)
				} else if item.Tainted {
					prev.SourceEventAt = ""
				}
				if bodyMD != "" {
					if rel, wErr := WriteBriefFiles(vaultDir, prev.ID, bodyMD); wErr == nil {
						prev.BriefRelPath = rel
					}
				}
				uSum := SanitizeAntiCue(opts.UpdateSummary, 280)
				if uSum == "" {
					uSum = SanitizeAntiCue(item.Summary, 280)
				}
				if uSum == "" {
					uSum = "Updated prepared brief"
				}
				prev.Updates = appendBoundedUpdate(prev.Updates, ItemUpdate{
					At:       nowStr,
					Summary:  uSum,
					Revision: prev.Revision,
				})

				// RFC-0041 B5.2: Tainted same-thread LATER -> DECIDE promotion must pass all Ring-0 flood/actor/wave guardrails.
				if prev.Tainted && item.Tainted && prev.Tier == TierBriefRollup && normalizeTier(item.Tier) == TierInterrupt {
					promCandidate := item
					if strings.TrimSpace(promCandidate.SourceConvID) == "" {
						promCandidate.SourceConvID = prev.SourceConvID
					}
					downBy, mReason := evaluateTaintedGuardrailsUnlocked(&existing, &promCandidate, opts, now, nowStr)
					// Re-resolve prev pointer in case upsertGuardrailCardUnlocked appended to existing.
					prev = &existing[i]
					if downBy != "" {
						prev.Tier = TierBriefRollup
						prev.DowngradedBy = downBy
						guardrailMetrics = append(guardrailMetrics, guardrailMetric{name: "proactive.funnel.budget_capped", reason: mReason})
						rolledUpIngestCount++
					} else {
						prev.Tier = TierInterrupt
						prev.DowngradedBy = ""
						prev.EditorialVerdict = ""
						prev.PromotedToDecideAt = nowStr
						prev.PromotedByConvID = strings.TrimSpace(promCandidate.SourceConvID)
						prev.GuardrailActorKey = promCandidate.GuardrailActorKey
						prev.GuardrailDomain = promCandidate.GuardrailDomain
						prev.GuardrailDomainNew = promCandidate.GuardrailDomainNew
						if prev.Status == StatusDelivered {
							prev.Status = StatusPending
						}
					}
				}

				if opts.ReArmOnUpdate && !prev.Tainted && !item.Tainted {
					if prev.Status == StatusDelivered || prev.DowngradedBy != "" ||
						(prev.Status == StatusSnoozed && (prev.DeliveredAt != "" || prev.MobileQueuedAt != "")) ||
						prev.MobileQueuedAt != "" {
						prev.DispatchEpoch++
					}
					prev.Status = StatusPending
					prev.SnoozeUntil = ""
					if item.WakePredicate == nil {
						prev.WakePredicate = nil
					}
					prev.Tier = normalizeTier(item.Tier)
					prev.DowngradedBy = ""
					prev.EditorialVerdict = ""
					prev.DispatchClaimUntil = ""
					prev.FrontDeskDeliveredAt = ""
					prev.FrontDeskDeferred = false
					prev.NextAttemptAt = ""
					prev.LastDeliveryError = ""
					prev.AvailableForDispatchAt = ""
					prev.DeliveryAttempts = 0
					applyDeliveryAttentionGates(cfg, now, prev)
				} else if prev.Status == StatusSnoozed {
					prev.Status = StatusPending
					prev.SnoozeUntil = ""
					if item.WakePredicate == nil {
						prev.WakePredicate = nil
					}
					prev.EditorialVerdict = ""
				} else {
					prev.EditorialVerdict = "" // re-evaluate on next dispatch if pending
				}
				prev.UpdatedAt = nowStr
				evaluated = *prev
				cooled = false
				if bodyMD != "" {
					_ = PruneBriefFiles(vaultDir, existing, now)
				}
				return SaveCanonicalUnlocked(vaultDir, existing)
			}
		}
		if item.Revision < 1 {
			item.Revision = 1
		}
		evaluated, cooled = evaluateDeliveryInternal(existing, cfg, now, item, opts.ReArmOnUpdate && !item.Tainted)
		if cooled && evaluated.DowngradedBy == "burst_coalesced" && evaluated.CorrelatedFromID != "" {
			for i := len(existing) - 1; i >= 0; i-- {
				if existing[i].ID == evaluated.CorrelatedFromID && sameTrustPartition(existing[i], item) {
					existing[i].CoalescedCount++
					existing[i].CoalescedItems = append(existing[i].CoalescedItems, CoalescedBullet{
						Title:     SanitizeAntiCue(item.Title, 160),
						Summary:   SanitizeAntiCue(item.Summary, 400),
						CreatedAt: nowStr,
					})
					for _, pid := range item.ProposalIDs {
						existing[i].ProposalIDs = store.AppendUniqueTrimmed(existing[i].ProposalIDs, pid)
					}
					existing[i].ConnectorAnchors = unionConnectorAnchors(existing[i].ConnectorAnchors, item.ConnectorAnchors)
					existing[i].ProcessedItemIDs = unionBoundedStrings(existing[i].ProcessedItemIDs, item.ProcessedItemIDs, 256, MaxProcessedItemIDs)
					if strings.TrimSpace(item.SourceEventAt) != "" {
						existing[i].SourceEventAt = maxRFC3339(existing[i].SourceEventAt, item.SourceEventAt)
					}
					existing[i].UpdatedAt = nowStr
					evaluated = existing[i]
					return SaveCanonicalUnlocked(vaultDir, existing)
				}
			}
		}
		if cooled && evaluated.DowngradedBy == "semantic_dedup" {
			for i := len(existing) - 1; i >= 0; i-- {
				if sameTrustPartition(existing[i], item) && isNearDuplicateTitle(existing[i], item) {
					existing[i].CoalescedCount++
					existing[i].UpdatedAt = nowStr
					break
				}
			}
		}
		// Enforce all 6 Ring-0 flood/actor/wave guardrails on new tainted TierInterrupt inserts (B5.1).
		if !cooled && evaluated.Tainted && evaluated.Tier == TierInterrupt {
			downBy, mReason := evaluateTaintedGuardrailsUnlocked(&existing, &evaluated, opts, now, nowStr)
			if downBy != "" {
				evaluated.Tier = TierBriefRollup
				evaluated.DowngradedBy = downBy
				guardrailMetrics = append(guardrailMetrics, guardrailMetric{name: "proactive.funnel.budget_capped", reason: mReason})
			}
		}
		if !cooled && evaluated.Tier == TierBriefRollup {
			rolledUpIngestCount++
		}
		if bodyMD != "" {
			if rel, wErr := WriteBriefFiles(vaultDir, evaluated.ID, bodyMD); wErr == nil {
				evaluated.BriefRelPath = rel
			}
		}
		// RFC-0031 §5.4: Auto-reconcile any prior open/delivered failure interrupt matched by a late-arriving receipt/resolution.
		_ = ReconcileLateArrivalUnlocked(existing, evaluated, now)
		existing = append(existing, evaluated)
		if bodyMD != "" {
			_ = PruneBriefFiles(vaultDir, existing, now)
		}
		return SaveCanonicalUnlocked(vaultDir, existing)
	})
	if err != nil {
		return OutboxItem{}, false, err
	}
	// Emit collected Ring-0 guardrail & rollup metrics strictly AFTER RankOutbox releases (B5.1).
	for _, gm := range guardrailMetrics {
		metrics.Count(vaultDir, gm.name, 1, metrics.Attr("reason", gm.reason))
	}
	if rolledUpIngestCount > 0 {
		metrics.Count(vaultDir, "proactive.funnel.rolled_up_later", float64(rolledUpIngestCount), metrics.Attr("source", "ingest"))
	}
	return evaluated, cooled, nil
}

// SettleCard resolves or flags an open tainted card after Ring-0 corroboration checks (RFC-0041 §3.5).
// Strictly checks HasLivePendingProposal outside RankOutbox before mutating under RankOutbox.
// When corroborated is true, transitions to StatusActedHandled (undoable via PrevStatus) and emits
// proactive.funnel.settled_handled after releasing RankOutbox.
// When corroborated is false, sets non-destructive LikelyHandledHint = true + LikelyHandledReason (<= 140 runes).
func SettleCard(vaultDir, cardID, reason, evidence string, corroborated bool, now time.Time) (OutboxItem, bool, error) {
	cardID = strings.TrimSpace(cardID)
	if strings.TrimSpace(vaultDir) == "" || cardID == "" {
		return OutboxItem{}, false, fmt.Errorf("outbox: vaultDir and cardID are required")
	}
	if now.IsZero() {
		now = time.Now()
	}

	// Step 1: Load and verify live pending proposals strictly OUTSIDE RankOutbox.
	target, err := GetByID(vaultDir, cardID)
	if err != nil {
		return OutboxItem{}, false, err
	}
	if !target.Tainted {
		return OutboxItem{}, false, fmt.Errorf("outbox: settle is only permitted on tainted cards (card %q is untainted)", cardID)
	}
	if isClosedOutboxStatus(target.Status) {
		return OutboxItem{}, false, fmt.Errorf("outbox: card %q is already closed (%s)", cardID, target.Status)
	}
	hasLive, pErr := HasLivePendingProposal(vaultDir, target, now)
	if pErr != nil {
		return OutboxItem{}, false, fmt.Errorf("outbox: failed to verify pending proposals for %q: %w", cardID, pErr)
	}
	if hasLive {
		return OutboxItem{}, false, fmt.Errorf("outbox: cannot settle card %q while a pending proposal is live", cardID)
	}
	checkedRefsSig := strings.Join(RawProposalRefs(target), ",")

	// Step 2: Mutate atomically under RankOutbox.
	nowStr := now.UTC().Format(time.RFC3339)
	var updated OutboxItem
	settledClosed := false
	err = WithOutboxLock(vaultDir, func() error {
		existing, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		for i := range existing {
			if existing[i].ID != cardID {
				continue
			}
			cur := &existing[i]
			if !cur.Tainted {
				return fmt.Errorf("outbox: settle is only permitted on tainted cards (card %q is untainted)", cardID)
			}
			if isClosedOutboxStatus(cur.Status) {
				return fmt.Errorf("outbox: card %q is already closed (%s)", cardID, cur.Status)
			}
			if strings.Join(RawProposalRefs(*cur), ",") != checkedRefsSig {
				return fmt.Errorf("outbox: card %q proposal refs changed concurrently; retry settle", cardID)
			}
			if corroborated {
				cur.PrevStatus = cur.Status
				cur.Status = StatusActedHandled
				cur.DismissReason = "auto_resolved_by_followup"
				cur.AutoClosedAt = nowStr
				cur.AutoClosedReason = SanitizeAntiCue(reason, 160)
				if cur.AutoClosedReason == "" {
					cur.AutoClosedReason = "auto_resolved_by_followup"
				}
				cur.ActionResult = SanitizeAntiCue(evidence, 240)
				cur.ActedAt = nowStr
				cur.SnoozeUntil = ""
				cur.WakePredicate = nil
				cur.UpdatedAt = nowStr
				settledClosed = true
			} else {
				hint := strings.TrimSpace(reason)
				if ev := strings.TrimSpace(evidence); ev != "" {
					if hint != "" {
						hint = hint + ": " + ev
					} else {
						hint = ev
					}
				}
				if hint == "" {
					hint = "Likely handled based on follow-up activity"
				}
				cur.LikelyHandledHint = true
				cur.LikelyHandledReason = SanitizeAntiCue(hint, 140)
				cur.UpdatedAt = nowStr
				settledClosed = false
			}
			updated = *cur
			return SaveCanonicalUnlocked(vaultDir, existing)
		}
		return fmt.Errorf("outbox item %q not found", cardID)
	})
	if err != nil {
		return OutboxItem{}, false, err
	}

	// Step 3: Emit funnel metric strictly AFTER releasing RankOutbox.
	if settledClosed {
		metrics.Count(vaultDir, "proactive.funnel.settled_handled", 1)
	}
	return updated, settledClosed, nil
}

// CloseIfRevision atomically marks itemID `acted_handled` under `RankOutbox = 60` only when its
// current Revision matches expectedRev and hasPending(it) is false (RFC-0040 §3.4 step 5, F4).
// Returns (false, nil) when the item moved to a newer revision or now carries a pending proposal.
func CloseIfRevision(vaultDir, itemID string, expectedRev int, reason, resultSummary string, hasPending func(OutboxItem) bool, now time.Time) (bool, error) {
	itemID = strings.TrimSpace(itemID)
	if vaultDir == "" || itemID == "" || expectedRev < 1 {
		return false, fmt.Errorf("outbox: itemID and expectedRev>=1 are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	closed := false
	err := WithOutboxLock(vaultDir, func() error {
		existing, err := LoadAllUnlocked(vaultDir)
		if err != nil {
			return err
		}
		for i := range existing {
			if existing[i].ID != itemID {
				continue
			}
			cur := &existing[i]
			rev := cur.Revision
			if rev < 1 {
				rev = 1
			}
			if rev != expectedRev || isClosedOutboxStatus(cur.Status) {
				return nil
			}
			if hasPending != nil && hasPending(*cur) {
				return nil
			}
			nowStr := now.UTC().Format(time.RFC3339)
			cur.PrevStatus = cur.Status
			cur.Status = StatusActedHandled
			cur.DismissReason = strings.TrimSpace(reason)
			cur.ActionResult = strings.TrimSpace(resultSummary)
			cur.ActedAt = nowStr
			cur.UpdatedAt = nowStr
			closed = true
			return SaveCanonicalUnlocked(vaultDir, existing)
		}
		return nil
	})
	return closed, err
}

// isNewInboundAfterActedHandled reports whether a tainted incoming item represents a genuinely new
// reply on a thread whose prior card was explicitly closed as StatusActedHandled (RFC-0046 §2.1).
// Never exempts StatusDismissed, StatusExpired, replayed/overlapping ProcessedItemIDs, or stale events.
func isNewInboundAfterActedHandled(prev, item OutboxItem) bool {
	if !item.Tainted || !prev.Tainted || prev.Status != StatusActedHandled {
		return false
	}
	tk := taint.NormThreadKey(item.Connector, item.ThreadKey)
	if tk == "" ||
		!strings.EqualFold(strings.TrimSpace(prev.Connector), strings.TrimSpace(item.Connector)) ||
		!strings.EqualFold(strings.TrimSpace(prev.Account), strings.TrimSpace(item.Account)) ||
		taint.NormThreadKey(prev.Connector, prev.ThreadKey) != tk {
		return false
	}
	incTS, okInc := store.ParseRFC3339(item.SourceEventAt)
	if !okInc {
		return false
	}
	actedRaw := strings.TrimSpace(prev.ActedAt)
	if actedRaw == "" {
		actedRaw = strings.TrimSpace(prev.UpdatedAt)
	}
	actedTS, okActed := store.ParseRFC3339(actedRaw)
	if !okActed || !incTS.After(actedTS) {
		return false
	}
	prevIDs := make(map[string]bool, len(prev.ProcessedItemIDs))
	for _, pid := range prev.ProcessedItemIDs {
		if s := strings.TrimSpace(pid); s != "" {
			prevIDs[s] = true
		}
	}
	hasIncoming := false
	for _, pid := range item.ProcessedItemIDs {
		s := strings.TrimSpace(pid)
		if s == "" {
			continue
		}
		hasIncoming = true
		if prevIDs[s] {
			return false
		}
	}
	return hasIncoming
}

// InboundContentAt returns the RFC3339 watermark of the latest genuine inbound content on it:
// max of SourceEventAt, inbound Updates[i].At (excluding synthetic "prep"/"wake" updates and legacy
// "Woken automatically (" wakes), and CoalescedItems[i].CreatedAt — falling back to CreatedAt only
// when all three are absent. Immune to LinkDraftOffer, SnoozeWithPredicate, UndoResolve, and Deep
// Research prepFieldsOnly Revision increments (RFC-0046 §3.1).
func InboundContentAt(it OutboxItem) string {
	var bestTS time.Time
	bestRaw := ""
	consider := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		ts, ok := store.ParseRFC3339(raw)
		if !ok {
			return
		}
		if bestRaw == "" || ts.After(bestTS) {
			bestTS = ts
			if ts.Nanosecond() != 0 {
				bestRaw = ts.UTC().Format(time.RFC3339Nano)
			} else {
				bestRaw = ts.UTC().Format(time.RFC3339)
			}
		}
	}
	consider(it.SourceEventAt)
	for _, u := range it.Updates {
		k := strings.ToLower(strings.TrimSpace(u.Kind))
		if k == ItemUpdateKindPrep || k == ItemUpdateKindWake {
			continue
		}
		if k == "" && strings.HasPrefix(strings.TrimSpace(u.Summary), "Woken automatically (") {
			continue
		}
		consider(u.At)
	}
	for _, c := range it.CoalescedItems {
		consider(c.CreatedAt)
	}
	if bestRaw == "" {
		consider(it.CreatedAt)
	}
	return bestRaw
}

// HasInboundContentAfter reports whether it has genuine inbound content strictly newer than watermark.
// Returns false when either timestamp is empty or unparseable.
func HasInboundContentAfter(it OutboxItem, watermark string) bool {
	wmTS, okWM := store.ParseRFC3339(watermark)
	if !okWM {
		return false
	}
	contentTS, okContent := store.ParseRFC3339(InboundContentAt(it))
	if !okContent {
		return false
	}
	return contentTS.After(wmTS)
}

// CloseIfFresh atomically marks itemID StatusActedHandled under RankOutbox = 60 iff the item is
// still open, !HasInboundContentAfter(cur, maxContentAt), and hasPending(cur) is false (RFC-0046 §5.2).
// Stamps AutoClosedAt and AutoClosedReason ONLY when autoClosedReason != "" (e.g. automatic 2A-Smart
// "sidebar_archived:<slug>"), leaving them blank for explicit human closures so ClearedToday.Auto vs
// ClearedToday.ByYou accounting stays exact. Fails closed when maxContentAt is empty or unparseable.
func CloseIfFresh(vaultDir, itemID, maxContentAt, dismissReason, autoClosedReason, resultSummary string, hasPending func(OutboxItem) bool, now time.Time) (bool, error) {
	itemID = strings.TrimSpace(itemID)
	if strings.TrimSpace(vaultDir) == "" || itemID == "" {
		return false, fmt.Errorf("outbox: vaultDir and itemID are required")
	}
	maxContentAt = strings.TrimSpace(maxContentAt)
	if _, ok := store.ParseRFC3339(maxContentAt); !ok {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	closed := false
	err := WithOutboxLock(vaultDir, func() error {
		existing, err := LoadAllUnlocked(vaultDir)
		if err != nil {
			return err
		}
		for i := range existing {
			if existing[i].ID != itemID {
				continue
			}
			cur := &existing[i]
			if isClosedOutboxStatus(cur.Status) {
				return nil
			}
			if HasInboundContentAfter(*cur, maxContentAt) {
				return nil
			}
			if hasPending != nil && hasPending(*cur) {
				return nil
			}
			nowStr := now.UTC().Format(time.RFC3339)
			cur.PrevStatus = cur.Status
			cur.Status = StatusActedHandled
			cur.DismissReason = strings.TrimSpace(dismissReason)
			if acr := SanitizeAntiCue(autoClosedReason, 160); acr != "" {
				cur.AutoClosedAt = nowStr
				cur.AutoClosedReason = acr
			} else {
				cur.AutoClosedAt = ""
				cur.AutoClosedReason = ""
			}
			cur.ActionResult = SanitizeAntiCue(resultSummary, 240)
			cur.ActedAt = nowStr
			cur.SnoozeUntil = ""
			cur.WakePredicate = nil
			cur.UpdatedAt = nowStr
			closed = true
			return SaveCanonicalUnlocked(vaultDir, existing)
		}
		return nil
	})
	return closed, err
}

// sameTrustPartition ensures dedup, coalescing, incident correlation, and late-arrival
// reconciliation never cross tainted/untainted boundaries or unrelated tainted connector accounts.
func sameTrustPartition(a, b OutboxItem) bool {
	if a.Tainted != b.Tainted {
		return false
	}
	if !a.Tainted {
		return true
	}
	ac, bc := strings.TrimSpace(a.Connector), strings.TrimSpace(b.Connector)
	aa, ba := strings.TrimSpace(a.Account), strings.TrimSpace(b.Account)
	if ac == "" || bc == "" || aa == "" || ba == "" {
		return false
	}
	return strings.EqualFold(ac, bc) && strings.EqualFold(aa, ba)
}

// List returns OutboxItems filtered by tier and status, automatically waking expired snoozes.
func List(vaultDir, tierFilter, statusFilter string, now time.Time) ([]OutboxItem, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var items []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		var lErr error
		items, lErr = LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		dirty := false
		nowStr := now.UTC().Format(time.RFC3339)
		for i := range items {
			if items[i].Status == StatusSnoozed && items[i].SnoozeUntil != "" {
				if wakeAt, pErr := time.Parse(time.RFC3339, items[i].SnoozeUntil); pErr == nil && !now.Before(wakeAt) {
					items[i].Status = StatusPending
					items[i].SnoozeUntil = ""
					items[i].UpdatedAt = nowStr
					dirty = true
				}
			}
		}
		if dirty {
			return SaveCanonicalUnlocked(vaultDir, items)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	var out []OutboxItem
	for _, it := range items {
		if tierFilter != "" && !strings.EqualFold(it.Tier, tierFilter) {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(it.Status, statusFilter) {
			continue
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

func hashBriefLeaseToken(rawTok string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawTok)))
	return hex.EncodeToString(sum[:])
}

// PeekBriefItems returns all pending brief_rollup items (plus quiet-hours-held items) WITHOUT mutating
// items.jsonl or reported.jsonl (100% zero-write computed view; expired leases are treated as available).
func PeekBriefItems(vaultDir string, now time.Time) ([]OutboxItem, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var out []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		for _, it := range items {
			if it.Tier == TierBriefRollup && it.Status == StatusPending && !hasActiveBriefLease(it, now) {
				out = append(out, it)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out, nil
}

// LeaseBriefItems acquires a non-destructive caller-bound lease over all unleased pending brief_rollup items,
// storing only SHA-256(leaseToken) in items.jsonl so readable outbox files never expose raw lease tokens.
func LeaseBriefItems(vaultDir, callerConvID string, ttl time.Duration, now time.Time) (string, string, []OutboxItem, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if ttl <= 0 {
		ttl = 20 * time.Minute
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", "", nil, err
	}
	rawTok := "blease_" + hex.EncodeToString(rnd[:])
	tokHash := hashBriefLeaseToken(rawTok)
	expStr := now.Add(ttl).UTC().Format(time.RFC3339)
	callerConvID = strings.TrimSpace(callerConvID)

	var leased []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		dirty := false
		nowStr := now.UTC().Format(time.RFC3339)
		for i := range items {
			if items[i].Tier == TierBriefRollup && items[i].Status == StatusPending && !hasActiveBriefLease(items[i], now) {
				items[i].BriefLeaseID = tokHash
				items[i].BriefLeaseConvID = callerConvID
				items[i].BriefLeaseExpiresAt = expStr
				items[i].UpdatedAt = nowStr
				leased = append(leased, items[i])
				dirty = true
			}
		}
		if dirty {
			return SaveCanonicalUnlocked(vaultDir, items)
		}
		return nil
	})
	if err != nil {
		return "", "", nil, err
	}
	return rawTok, expStr, leased, nil
}

// HasActiveBriefLease reports whether callerConvID currently holds an unexpired Morning Brief lease.
func HasActiveBriefLease(vaultDir, callerConvID string, now time.Time) bool {
	callerConvID = strings.TrimSpace(callerConvID)
	if strings.TrimSpace(vaultDir) == "" || callerConvID == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	found := false
	_ = WithOutboxLock(vaultDir, func() error {
		items, err := LoadAllUnlocked(vaultDir)
		if err != nil {
			return nil
		}
		for _, it := range items {
			if it.Tier == TierBriefRollup && it.Status == StatusPending &&
				hasActiveBriefLease(it, now) &&
				strings.EqualFold(strings.TrimSpace(it.BriefLeaseConvID), callerConvID) {
				found = true
				return nil
			}
		}
		return nil
	})
	return found
}

// CommitBriefLease atomically marks all items matching rawLeaseToken (and callerConvID when non-empty)
// as delivered and appends fenced entries to reported.jsonl.
func CommitBriefLease(vaultDir, rawLeaseToken, callerConvID string, now time.Time) ([]OutboxItem, error) {
	rawLeaseToken = strings.TrimSpace(rawLeaseToken)
	if !strings.HasPrefix(rawLeaseToken, "blease_") || len(rawLeaseToken) < 16 {
		return nil, fmt.Errorf("invalid brief lease token")
	}
	if now.IsZero() {
		now = time.Now()
	}
	wantHash := hashBriefLeaseToken(rawLeaseToken)
	callerConvID = strings.TrimSpace(callerConvID)

	var committed []OutboxItem
	var convMismatch bool
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		nowStr := now.UTC().Format(time.RFC3339)
		for i := range items {
			if items[i].Status != StatusPending || len(items[i].BriefLeaseID) != len(wantHash) {
				continue
			}
			if subtle.ConstantTimeCompare([]byte(items[i].BriefLeaseID), []byte(wantHash)) != 1 {
				continue
			}
			if items[i].BriefLeaseConvID != "" && items[i].BriefLeaseConvID != callerConvID {
				convMismatch = true
				continue
			}
			markDelivered(&items[i], nowStr)
			items[i].BriefLeaseID = ""
			items[i].BriefLeaseExpiresAt = ""
			items[i].UpdatedAt = nowStr
			committed = append(committed, items[i])
		}
		if convMismatch && len(committed) == 0 {
			return fmt.Errorf("brief lease belongs to a different conversation")
		}
		if len(committed) > 0 {
			return SaveCanonicalUnlocked(vaultDir, items)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	_ = RecordReportedBatch(vaultDir, committed, now)
	return committed, nil
}

// PromoteIdea marks an OutboxItem as promoted so the caller can launch or register a task.
func PromoteIdea(vaultDir, id string, now time.Time) (OutboxItem, error) {
	return mutateItem(vaultDir, id, now, func(it *OutboxItem, nowStr string) {
		it.Status = StatusPromoted
		it.SnoozeUntil = ""
		it.ActedAt = nowStr
		it.UpdatedAt = nowStr
	})
}

// SnoozeIdea hides an OutboxItem until now + dur.
func SnoozeIdea(vaultDir, id string, dur time.Duration, now time.Time) (OutboxItem, error) {
	if dur <= 0 {
		dur = 24 * time.Hour
	}
	return mutateItem(vaultDir, id, now, func(it *OutboxItem, nowStr string) {
		it.Status = StatusSnoozed
		it.SnoozeUntil = now.Add(dur).UTC().Format(time.RFC3339)
		it.UpdatedAt = nowStr
	})
}

// DismissIdea marks an OutboxItem as dismissed and records the user's dismissal reason for RSI mining.
func DismissIdea(vaultDir, id, reason string, now time.Time) (OutboxItem, error) {
	return mutateItem(vaultDir, id, now, func(it *OutboxItem, nowStr string) {
		it.Status = StatusDismissed
		if strings.TrimSpace(reason) != "" {
			it.DismissReason = strings.TrimSpace(reason)
		}
		it.SnoozeUntil = ""
		it.ActedAt = nowStr
		it.UpdatedAt = nowStr
	})
}

// WakeItem immediately wakes a single snoozed item back to StatusPending without bumping Revision.
func WakeItem(vaultDir, id string, now time.Time) (OutboxItem, error) {
	return mutateItem(vaultDir, id, now, func(it *OutboxItem, nowStr string) {
		if it.Status != StatusSnoozed {
			return
		}
		it.Status = StatusPending
		it.SnoozeUntil = ""
		it.WakePredicate = nil
		it.UpdatedAt = nowStr
	})
}

// markDelivered transitions an item to StatusDelivered and stamps immutable DeliveredAt on first delivery.
func markDelivered(it *OutboxItem, nowStr string) {
	if it == nil {
		return
	}
	it.Status = StatusDelivered
	if strings.TrimSpace(it.DeliveredAt) == "" && strings.TrimSpace(nowStr) != "" {
		it.DeliveredAt = strings.TrimSpace(nowStr)
	}
}

func mutateItem(vaultDir, id string, now time.Time, fn func(it *OutboxItem, nowStr string)) (OutboxItem, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return OutboxItem{}, fmt.Errorf("outbox item id is required")
	}
	if now.IsZero() {
		now = time.Now()
	}
	var updated OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		nowStr := now.UTC().Format(time.RFC3339)
		for i := range items {
			if items[i].ID == id {
				fn(&items[i], nowStr)
				if sErr := SaveCanonicalUnlocked(vaultDir, items); sErr != nil {
					return sErr
				}
				updated = items[i]
				return nil
			}
		}
		return fmt.Errorf("outbox item %q not found", id)
	})
	return updated, err
}

// ComputeSkillDismissalStats aggregates promoted/approved vs. dismissed/rejected resolution rates per skill
// across both ideas_feed items and outbound approval interventions so `hq rsi mine` detects noisy skills.
func ComputeSkillDismissalStats(vaultDir string) ([]SkillDismissalStat, error) {
	items, err := LoadAll(vaultDir)
	if err != nil {
		return nil, err
	}
	type acc struct {
		stat    SkillDismissalStat
		reasons []string
	}
	bySkill := make(map[string]*acc)
	var skills []string

	ensureSkill := func(rawSkill string) *acc {
		sk := strings.TrimSpace(rawSkill)
		if sk == "" {
			sk = "general"
		}
		entry, ok := bySkill[sk]
		if !ok {
			entry = &acc{stat: SkillDismissalStat{Skill: sk}}
			bySkill[sk] = entry
			skills = append(skills, sk)
		}
		return entry
	}

	for _, it := range items {
		if it.Tier == TierInterrupt {
			switch it.Status {
			case StatusActedHandled, StatusPromoted:
				entry := ensureSkill(it.SourceSkill)
				if it.Tainted {
					entry.stat.Tainted = true
				}
				entry.stat.InterruptActedCount++
				entry.stat.InterruptResolvedCount++
				if it.UpdatedAt > entry.stat.LastSeenAt {
					entry.stat.LastSeenAt = it.UpdatedAt
				}
			case StatusSnoozed:
				if strings.TrimSpace(it.ParkHorizon) != "" || strings.TrimSpace(it.SnoozeUntil) != "" {
					entry := ensureSkill(it.SourceSkill)
					if it.Tainted {
						entry.stat.Tainted = true
					}
					entry.stat.InterruptParkedCount++
					entry.stat.InterruptResolvedCount++
					if it.UpdatedAt > entry.stat.LastSeenAt {
						entry.stat.LastSeenAt = it.UpdatedAt
					}
				}
			case StatusDismissed:
				entry := ensureSkill(it.SourceSkill)
				if it.Tainted {
					entry.stat.Tainted = true
				}
				entry.stat.InterruptNoisyCount++
				entry.stat.InterruptResolvedCount++
				if !it.Tainted {
					if r := strings.TrimSpace(it.DismissReason); r != "" && len(entry.reasons) < 3 {
						entry.reasons = append(entry.reasons, r)
					}
				}
				if it.UpdatedAt > entry.stat.LastSeenAt {
					entry.stat.LastSeenAt = it.UpdatedAt
				}
			}
		}
		if it.Status != StatusPromoted && it.Status != StatusDismissed {
			continue
		}
		entry := ensureSkill(it.SourceSkill)
		if it.Tainted {
			entry.stat.Tainted = true
		}
		entry.stat.TotalResolved++
		if it.Status == StatusPromoted {
			entry.stat.PromotedCount++
		} else if it.Status == StatusDismissed {
			entry.stat.DismissedCount++
			if !it.Tainted {
				if r := strings.TrimSpace(it.DismissReason); r != "" && len(entry.reasons) < 3 {
					entry.reasons = append(entry.reasons, r)
				}
			}
		}
		if it.UpdatedAt > entry.stat.LastSeenAt {
			entry.stat.LastSeenAt = it.UpdatedAt
		}
	}

	// Join approved/rejected/expired proposals carrying explicit OriginSkill attribution from interventions.jsonl
	if interventions, iErr := approvals.LoadInterventions(vaultDir); iErr == nil {
		for _, rec := range interventions {
			if rec.Decision != "approved" && rec.Decision != "rejected" && rec.Decision != "expired" {
				continue
			}
			if rec.Decision == "approved" && strings.TrimSpace(rec.Error) != "" {
				continue
			}
			origin := strings.TrimSpace(rec.Proposal.OriginSkill)
			if origin == "" && rec.Proposal.Metadata != nil {
				origin = strings.TrimSpace(rec.Proposal.Metadata["originSkill"])
			}
			if origin == "" {
				continue
			}
			entry := ensureSkill(origin)
			untrustedProp := approvals.IsUntrustedProposal(vaultDir, rec.Proposal)
			if untrustedProp {
				entry.stat.Tainted = true
			}
			entry.stat.ProposalTotalCount++
			switch rec.Decision {
			case "approved":
				entry.stat.TotalResolved++
				entry.stat.ApprovedCount++
			case "rejected":
				entry.stat.TotalResolved++
				entry.stat.RejectedCount++
				entry.stat.DismissedCount++
				if !untrustedProp {
					if r := strings.TrimSpace(rec.Output); r != "" && len(entry.reasons) < 3 {
						entry.reasons = append(entry.reasons, r)
					}
				}
			case "expired":
				entry.stat.ProposalExpiredCount++
			}
			if rec.Timestamp > entry.stat.LastSeenAt {
				entry.stat.LastSeenAt = rec.Timestamp
			}
		}
	}

	sort.Strings(skills)
	out := make([]SkillDismissalStat, 0, len(skills))
	for _, sk := range skills {
		entry := bySkill[sk]
		if entry.stat.TotalResolved > 0 {
			entry.stat.DismissRate = float64(entry.stat.DismissedCount) / float64(entry.stat.TotalResolved)
		}
		if entry.stat.InterruptResolvedCount > 0 {
			entry.stat.InterruptNoisyRate = float64(entry.stat.InterruptNoisyCount) / float64(entry.stat.InterruptResolvedCount)
		}
		if entry.stat.ProposalTotalCount > 0 {
			entry.stat.ProposalExpiredRate = float64(entry.stat.ProposalExpiredCount) / float64(entry.stat.ProposalTotalCount)
		}
		if !entry.stat.Tainted && len(entry.reasons) > 0 {
			entry.stat.SampleReasons = strings.Join(entry.reasons, "; ")
		}
		out = append(out, entry.stat)
	}
	return out, nil
}

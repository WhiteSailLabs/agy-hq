// Package needsme is the neutral, read-only aggregator backing RFC-0039's unified
// `Needs Me` surface across Console SSR, live JSON, StaticMode, CONSOLE.md,
// SessionStart radar, and `hq outbox list --needs-me`.
//
// It performs zero disk writes, acquires zero nested locks, and must never be
// imported by outbox, kernel, pulse, or proactive (enforced by CI Gate H5-G).
package needsme

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

// CardAction is the read-time action seam rendered by needs_me.partial.html.
// Endpoint resolution stays server-side; SHA and Revision stay card-level.
type CardAction struct {
	Verb       string `json:"verb"`
	Label      string `json:"label"`
	Slot       string `json:"slot"`   // primary | secondary | quiet | overflow
	Class      string `json:"class"`  // sign | nav | mutate
	Origin     string `json:"origin"` // stored | builtin | derived
	Mode       string `json:"mode,omitempty"`
	Tier       string `json:"tier,omitempty"`
	TargetSlug string `json:"targetSlug,omitempty"`
	OptionID   string `json:"optionId,omitempty"`
	ProposalID string `json:"proposalId,omitempty"`
	StaticCLI  string `json:"staticCli,omitempty"`
	TargetKey  string `json:"targetKey,omitempty"`
}

// TopicHint passes soft, recency-decayed focus signals from webui (radar.FocusTopic)
// without creating a needsme -> radar import cycle (RFC-0040 §4.4).
type TopicHint struct {
	ConversationID string
	WorkspaceName  string
	GoalSlug       string
	Tokens         []string
	Weight         float64
}

// RouteCandidate summarizes a single ranked routing target for picker UI and Ops dry-run inspection.
type RouteCandidate struct {
	TaskSlug      string `json:"taskSlug"`
	Label         string `json:"label"`
	Tier          string `json:"tier"` // pinned | hard | soft | reader
	Mode          string `json:"mode"` // direct | popover_note
	Reason        string `json:"reason"`
	Anchor        string `json:"anchor,omitempty"`
	IsReader      bool   `json:"isReader,omitempty"`
	IdleSinceAt   string `json:"idleSinceAt,omitempty"`
	IdleDecayed   bool   `json:"idleDecayed,omitempty"`
	LastUpdatedAt string `json:"lastUpdatedAt,omitempty"`
}

// EligibleTaskOption describes one eligible task row exposed to the Route to… picker.
type EligibleTaskOption struct {
	TaskSlug      string `json:"taskSlug"`
	Label         string `json:"label"`
	Scope         string `json:"scope,omitempty"`
	Status        string `json:"status"`
	IsReader      bool   `json:"isReader,omitempty"`
	ReaderFor     string `json:"readerFor,omitempty"`
	LastUpdatedAt string `json:"lastUpdatedAt,omitempty"`
	IdleOver14d   bool   `json:"idleOver14d,omitempty"`
}

// WouldRouteRow records a dry-run routing match for the Ops "Would Route" table (RFC-0040 Phase A).
type WouldRouteRow struct {
	CardID   string `json:"cardId"`
	Lane     string `json:"lane"`
	Title    string `json:"title"`
	Tainted  bool   `json:"tainted,omitempty"`
	TaskSlug string `json:"taskSlug"`
	Tier     string `json:"tier"`
	Reason   string `json:"reason"`
	Anchor   string `json:"anchor,omitempty"`
	Verb     string `json:"verb"`
	Mode     string `json:"mode,omitempty"`
}

// Snapshot carries optional pre-loaded read-only inputs so callers like
// loadStateWithObsMaxAgeTimed avoid re-reading tasks, workspaces, or goals twice.
type Snapshot struct {
	Workspaces       []workspace.SurfaceEntry
	WorkspacesLoaded bool
	Goals            []kernel.Goal
	GoalsLoaded      bool
	Tasks            []kernel.ActiveTask
	TasksLoaded      bool
}

// ViewOptions configures LoadView. The zero value sets DeriveActions=false so
// LoadCounts and zero-value callers never emit derived route targets (RT-5).
type ViewOptions struct {
	DeriveActions      bool
	Snapshot           *Snapshot
	Hints              []TopicHint
	TaskLinks          *kernel.TaskLinks
	IsConnectorHealthy outbox.ConnectorHealthFunc
	EnrichProposal     func(*approvals.Proposal)
}

// Counts holds the single-source-of-truth KPI formulas computed once in Go (RFC-0039 §6.1).
type Counts struct {
	S           int    `json:"s"`          // unique pending signing rows in SIGN
	A           int    `json:"a"`          // DECIDE rows (asks + overdue waits + qualifying workspaces)
	N           int    `json:"n"`          // S + A
	U           int    `json:"u"`          // urgent rows in S U A
	K           int    `json:"k"`          // unrestaged expired proposals <= 7d
	L           int    `json:"l"`          // fyi + notice + idea (excludes snoozed)
	M           int    `json:"m"`          // active mutes/snoozes in mutes.json
	Briefings   int    `json:"briefings"`  // L sub-count
	Notices     int    `json:"notices"`    // L sub-count
	Ideas       int    `json:"ideas"`      // L sub-count
	Snoozed     int    `json:"snoozed"`    // LATER -> Snoozed (excluded from L)
	Stale       int    `json:"stale"`      // collapsed probably outdated rows in DECIDE
	Muted       int    `json:"muted"`      // hidden pulse rows muted/snoozed
	Settled     int    `json:"settled"`    // hidden settled rows
	Dwell       int    `json:"dwell"`      // hidden D9 rows below dwell threshold
	Ledger      int    `json:"ledger"`     // hidden ledger rows (Ops only)
	Absorbed    int    `json:"absorbed"`   // hidden rows absorbed into rendered cards
	Filed       int    `json:"filed"`      // hidden LATER rows folded into task Updates (N) (RFC-0040 Phase C)
	Subtitle    string `json:"subtitle"`   // compact <=3-segment KPI subtitle
	Tone        string `json:"tone"`       // danger | warn | ok
	SummaryBar  string `json:"summaryBar"` // in-panel bar string
	GeneratedAt string `json:"generatedAt,omitempty"`
}

// ClearedToday records persisted same-day closures (RFC-0039 §6.4).
type ClearedToday struct {
	ByYou int `json:"byYou"`
	Auto  int `json:"auto"`
	Total int `json:"total"`
}

// ItemEntry wraps a classified OutboxItem with display-ready helpers.
type ItemEntry struct {
	Item           outbox.OutboxItem     `json:"item"`
	Result         outbox.ClassifyResult `json:"result"`
	Rev            string                `json:"rev"`
	CleanWhyNow    string                `json:"cleanWhyNow,omitempty"`
	SignalLabels   []string              `json:"signalLabels,omitempty"`
	SourceTag      string                `json:"sourceTag,omitempty"`
	AgeAt          string                `json:"ageAt,omitempty"` // RFC3339 for <time datetime>
	AgeFallback    string                `json:"ageFallback,omitempty"`
	HasBrief       bool                  `json:"hasBrief,omitempty"`
	InNextBrief    bool                  `json:"inNextBrief,omitempty"`
	InlineEvidence []outbox.EvidenceRef  `json:"inlineEvidence,omitempty"`
	ExtraEvidence  []outbox.EvidenceRef  `json:"extraEvidence,omitempty"`
	RouteAction    *CardAction           `json:"routeAction,omitempty"`
	MatchedSlug    string                `json:"matchedSlug,omitempty"`
	FileAnchor     string                `json:"fileAnchor,omitempty"`
}

// SignCard represents one pending outbound proposal signing row in SIGN.
type SignCard struct {
	ID             string               `json:"id"`
	Rev            string               `json:"rev"` // opaque string for keyed patching
	Proposal       approvals.Proposal   `json:"proposal"`
	IndexInGroup   int                  `json:"indexInGroup,omitempty"` // 1-based when GroupSize > 1
	GroupSize      int                  `json:"groupSize,omitempty"`
	ActionType     string               `json:"actionType"`
	Summary        string               `json:"summary"`
	Target         string               `json:"target,omitempty"`
	RiskTier       string               `json:"riskTier,omitempty"`
	RiskFlags      []string             `json:"riskFlags,omitempty"`
	BodyPreview    string               `json:"bodyPreview,omitempty"`
	DisplayCommand string               `json:"displayCommand,omitempty"`
	SHA256         string               `json:"sha256"`
	SHA12          string               `json:"sha12"`
	ExpiresAt      string               `json:"expiresAt,omitempty"`
	ExpiresLabel   string               `json:"expiresLabel,omitempty"`
	Urgent         bool                 `json:"urgent,omitempty"`
	Untrusted      bool                 `json:"untrusted,omitempty"`
	RSIID          string               `json:"rsiId,omitempty"`
	Donor          *ItemEntry           `json:"donor,omitempty"`
	DonorTainted   bool                 `json:"donorTainted,omitempty"`
	ContextUpdated bool                 `json:"contextUpdated,omitempty"`
	Related        []ItemEntry          `json:"related,omitempty"`
	Actions        []CardAction         `json:"actions,omitempty"`
	Evidence       []outbox.EvidenceRef `json:"evidence,omitempty"`
}

// SignGroup encloses 1 (standalone) or >1 (multi-proposal donor) independent signing rows.
type SignGroup struct {
	ID           string      `json:"id"`
	IsMulti      bool        `json:"isMulti,omitempty"`
	Donor        *ItemEntry  `json:"donor,omitempty"`
	DonorTainted bool        `json:"donorTainted,omitempty"`
	Rows         []SignCard  `json:"rows"`
	Related      []ItemEntry `json:"related,omitempty"`
}

// TimedOutCard represents one unrestaged expired proposal (<= 7d).
type TimedOutCard struct {
	ID          string                       `json:"id"`
	Record      approvals.InterventionRecord `json:"record"`
	ActionType  string                       `json:"actionType"`
	Summary     string                       `json:"summary"`
	ExpiredAt   string                       `json:"expiredAt"`
	ExpiredText string                       `json:"expiredText"`
	Untrusted   bool                         `json:"untrusted,omitempty"`
	Donor       *ItemEntry                   `json:"donor,omitempty"`
	Actions     []CardAction                 `json:"actions,omitempty"`
}

// Card represents one counted row in the DECIDE lane (outbox ask, derived wait, or derived workspace).
type Card struct {
	ID              string                        `json:"id"`
	Kind            string                        `json:"kind"` // ask | wait | workspace
	Rev             string                        `json:"rev"`  // opaque string for keyed patching (<rev>.<ad>)
	ItemRev         int                           `json:"itemRev,omitempty"`
	Title           string                        `json:"title"`
	Body            string                        `json:"body,omitempty"`
	WhyNow          string                        `json:"whyNow,omitempty"`
	SourceTag       string                        `json:"sourceTag,omitempty"`
	Tainted         bool                          `json:"tainted,omitempty"`
	Critical        bool                          `json:"critical,omitempty"`
	RailTone        string                        `json:"railTone"` // danger | warn | neutral
	Overdue         bool                          `json:"overdue,omitempty"`
	DueSoon         bool                          `json:"dueSoon,omitempty"`
	Urgent          bool                          `json:"urgent,omitempty"`
	DeadlineAt      string                        `json:"deadlineAt,omitempty"`
	DeadlineText    string                        `json:"deadlineText,omitempty"`
	DeadlineChip    string                        `json:"deadlineChip,omitempty"` // overdue | due | claimed
	MootHint        bool                          `json:"mootHint,omitempty"`
	DraftDiscarded  bool                          `json:"draftDiscarded,omitempty"`
	AgeAt           string                        `json:"ageAt,omitempty"`
	AgeFallback     string                        `json:"ageFallback,omitempty"`
	HasBrief        bool                          `json:"hasBrief,omitempty"`
	BriefItemID     string                        `json:"briefItemId,omitempty"`
	SignalLabels    []string                      `json:"signalLabels,omitempty"`
	InlineEvidence  []outbox.EvidenceRef          `json:"inlineEvidence,omitempty"`
	ExtraEvidence   []outbox.EvidenceRef          `json:"extraEvidence,omitempty"`
	Updates         []outbox.ItemUpdate           `json:"updates,omitempty"`
	Status          string                        `json:"status,omitempty"`
	Mutable         bool                          `json:"mutable,omitempty"`
	MuteKey         string                        `json:"muteKey,omitempty"`
	AbsorbKey       string                        `json:"absorbKey,omitempty"`
	Item            *outbox.OutboxItem            `json:"item,omitempty"`
	Wait            *kernel.OverdueWaitingSummary `json:"wait,omitempty"`
	Workspace       *workspace.SurfaceEntry       `json:"workspace,omitempty"`
	Donor           *ItemEntry                    `json:"donor,omitempty"`
	Actions         []CardAction                  `json:"actions,omitempty"`
	MatchSummary    string                        `json:"matchSummary,omitempty"`
	MatchedSlug     string                        `json:"matchedSlug,omitempty"`
	MatchedAnchor   string                        `json:"matchedAnchor,omitempty"`
	MatchTier       string                        `json:"matchTier,omitempty"`
	RouteCandidates []RouteCandidate              `json:"routeCandidates,omitempty"`

	// Sort keys (unexported).
	sortOverdue   bool
	sortDueSoon   bool
	sortDeadline  time.Time
	sortCritTrust bool
	sortFresh     time.Time
	sortRelevance int
}

// ItemMeta holds lightweight client-side popover metadata across all lanes.
type ItemMeta struct {
	ID             string           `json:"id"`
	Rev            string           `json:"rev"`
	ItemRev        int              `json:"itemRev,omitempty"`
	Kind           string           `json:"kind"` // ask | wait | workspace | stale | fyi | notice | idea | snoozed
	Title          string           `json:"title,omitempty"`
	Summary        string           `json:"summary,omitempty"`
	Status         string           `json:"status,omitempty"`
	Tainted        bool             `json:"tainted,omitempty"`
	Mutable        bool             `json:"mutable,omitempty"`
	Connector      string           `json:"connector,omitempty"`
	Account        string           `json:"account,omitempty"`
	ThreadKey      string           `json:"threadKey,omitempty"`
	EntityKey      string           `json:"entityKey,omitempty"`
	GoalSlug       string           `json:"goalSlug,omitempty"`
	WaitID         string           `json:"waitId,omitempty"`
	WSKey          string           `json:"wsKey,omitempty"`
	WSName         string           `json:"wsName,omitempty"`
	WSCreatedAt    string           `json:"wsCreatedAt,omitempty"`
	MuteKey        string           `json:"muteKey,omitempty"`
	Detector       string           `json:"detector,omitempty"`
	MutedChangeIDs []string         `json:"mutedChangeIds,omitempty"`
	MatchSummary   string           `json:"matchSummary,omitempty"`
	MatchedSlug    string           `json:"matchedSlug,omitempty"`
	MatchedAnchor  string           `json:"matchedAnchor,omitempty"`
	ThreadAnchor   string           `json:"threadAnchor,omitempty"`
	Candidates     []RouteCandidate `json:"candidates,omitempty"`
}

// View is the complete pure-read Needs Me projection.
type View struct {
	Counts            Counts                         `json:"counts"`
	ClearedToday      ClearedToday                   `json:"clearedToday"`
	SignGroups        []SignGroup                    `json:"signGroups,omitempty"`
	TimedOut          []TimedOutCard                 `json:"timedOut,omitempty"`
	Decide            []Card                         `json:"decide,omitempty"`
	Stale             []ItemEntry                    `json:"stale,omitempty"`
	Briefings         []ItemEntry                    `json:"briefings,omitempty"`
	Notices           []ItemEntry                    `json:"notices,omitempty"`
	Ideas             []ItemEntry                    `json:"ideas,omitempty"`
	Snoozed           []ItemEntry                    `json:"snoozed,omitempty"`
	ActiveMutes       []pulse.Mute                   `json:"activeMutes,omitempty"`
	Hidden            map[string]int                 `json:"hidden,omitempty"` // non-rendered dispositions only (PR-5)
	MetaByID          map[string]ItemMeta            `json:"metaById,omitempty"`
	EligibleTasks     []EligibleTaskOption           `json:"eligibleTasks,omitempty"`
	WouldRoute        []WouldRouteRow                `json:"wouldRoute,omitempty"`
	UnmatchedChanges  []string                       `json:"unmatchedChanges,omitempty"`
	FiledUpdates      map[string][]ItemEntry         `json:"filedUpdates,omitempty"`
	SuppressedLinks   []kernel.TaskSuppress          `json:"suppressedLinks,omitempty"`
	FiledRules        []kernel.FiledRule             `json:"filedRules,omitempty"`
	SweepEligible     map[string]string              `json:"-"`
	NonClosedCount    int                            `json:"nonClosedCount"`
	RenderedItemCount int                            `json:"renderedItemCount"`
	WouldAutoClose    int                            `json:"wouldAutoClose"`
	Classified        []ItemEntry                    `json:"-"` // all non-closed + closed for CLI --disposition
	ClassifyCtx       outbox.ClassifyContext         `json:"-"`
	Pending           []approvals.Proposal           `json:"-"`
	NewlyExpired      []approvals.Proposal           `json:"-"`
	ExpiredRecords    []approvals.InterventionRecord `json:"-"`
	IdeaItems         []outbox.OutboxItem            `json:"-"`
	OverdueWaits      []kernel.OverdueWaitingSummary `json:"-"`
	LegacyPrepared    []outbox.OutboxItem            `json:"-"`
	LegacyDecisions   []outbox.OutboxItem            `json:"-"`
	AllItems          []outbox.OutboxItem            `json:"-"`
}

// LoadCounts returns the optionless Counts summary with a lock-free os.Stat fast path
// when vault source files are absent (RFC-0039 R3-7).
func LoadCounts(vaultDir string, now time.Time) Counts {
	if strings.TrimSpace(vaultDir) == "" {
		return finalizeCounts(Counts{}, now)
	}
	mem := filepath.Join(vaultDir, "memory")
	anyExists := false
	for _, p := range []string{
		filepath.Join(mem, "outbox", "items.jsonl"),
		filepath.Join(mem, "pending"),
		filepath.Join(mem, "goals.json"),
		filepath.Join(mem, "workspaces.json"),
	} {
		if _, err := os.Stat(p); err == nil {
			anyExists = true
			break
		}
	}
	if !anyExists {
		return finalizeCounts(Counts{}, now)
	}
	v, err := LoadView(vaultDir, now, ViewOptions{})
	if err != nil {
		return finalizeCounts(Counts{}, now)
	}
	return v.Counts
}

// LoadView builds the complete Needs Me projection in strict items -> pending -> interventions
// read order with zero disk writes and zero nested locks (RFC-0039 M7, R3-6).
func LoadView(vaultDir string, now time.Time, opts ViewOptions) (View, error) {
	if now.IsZero() {
		now = time.Now()
	}
	// Step 1: items.jsonl (pure read, never outbox.List).
	items, err := outbox.LoadAll(vaultDir)
	if err != nil {
		return View{}, err
	}
	// Step 2: pending/*.json (pure read, never approvals.List).
	pending, newlyExpired, err := approvals.ListReadOnly(vaultDir, now)
	if err != nil {
		return View{}, err
	}
	if opts.EnrichProposal != nil {
		for i := range pending {
			opts.EnrichProposal(&pending[i])
		}
	}
	// Step 3: interventions.jsonl (single pass).
	expWin := time.Duration(outbox.ExpiredProposalLookbackDays) * 24 * time.Hour
	intSum, err := approvals.SummarizeInterventions(vaultDir, pending, newlyExpired, expWin, now)
	if err != nil {
		return View{}, err
	}
	// Step 4: pulse state + mutes (single RankPulse lock, skipped if both absent).
	pulseState := pulse.State{
		FiredKeys:             map[string]string{},
		WorkspaceNeedsOwner:   map[string]int{},
		WorkspaceFirstNeedsAt: map[string]string{},
		WorkspaceNeedsIDs:     map[string][]string{},
	}
	var muteStore pulse.MuteStore
	pulseDir := filepath.Join(vaultDir, "memory", "pulse")
	_, errPS := os.Stat(filepath.Join(pulseDir, "state.json"))
	_, errPM := os.Stat(filepath.Join(pulseDir, "mutes.json"))
	if errPS == nil || errPM == nil {
		if ps, ms, pErr := pulse.LoadStateAndMutes(vaultDir); pErr == nil {
			pulseState = ps
			muteStore = ms
		}
	}
	pulseCfg := pulse.LoadConfig(vaultDir)
	activeMutes := pulse.ActiveMutes(muteStore, now)

	// Step 5: workspaces + goals (reuse caller snapshot when provided).
	var wsEntries []workspace.SurfaceEntry
	if opts.Snapshot != nil && opts.Snapshot.WorkspacesLoaded {
		wsEntries = opts.Snapshot.Workspaces
	} else if _, sErr := os.Stat(filepath.Join(vaultDir, "memory", "workspaces.json")); sErr == nil {
		wsEntries = kernel.UnifiedSurfaceEntries(vaultDir, now)
	}
	var allGoals []kernel.Goal
	if opts.Snapshot != nil && opts.Snapshot.GoalsLoaded {
		allGoals = opts.Snapshot.Goals
	} else if _, sErr := os.Stat(filepath.Join(vaultDir, "memory", "goals.json")); sErr == nil {
		allGoals, _ = kernel.ListGoals(vaultDir)
	}

	// Build ClassifyContext absorption sets.
	pendingSet := make(map[string]bool, len(pending))
	renderedAbsorb := make(map[string]bool)
	mutedAbsorb := make(map[string]bool)
	dwellAbsorb := make(map[string]bool)
	for _, p := range pending {
		pid := strings.TrimSpace(p.ID)
		if pid != "" {
			pendingSet[pid] = true
			renderedAbsorb["pulse:proposal:"+pid] = true
		}
	}
	for _, rec := range intSum.ExpiredRecords {
		pid := strings.TrimSpace(rec.Proposal.ID)
		if pid != "" {
			renderedAbsorb["pulse:proposal:"+pid] = true
		}
	}

	// Derive overdue D7 waits.
	var overdueWaits []kernel.OverdueWaitingSummary
	var visibleWaits []kernel.OverdueWaitingSummary
	for _, g := range allGoals {
		if g.Status != "active" {
			continue
		}
		for _, wItem := range g.WaitingOn {
			if wItem.Status == "replied" {
				continue
			}
			isOverdue := wItem.Status == "nudge_queued" || wItem.Status == "overdue"
			if wItem.FollowUpAfter != "" {
				if ft, pErr := time.Parse(time.RFC3339, wItem.FollowUpAfter); pErr == nil && !now.Before(ft) {
					isOverdue = true
				}
			}
			if !isOverdue {
				continue
			}
			ow := kernel.OverdueWaitingSummary{
				GoalSlug:  g.Slug,
				GoalTitle: g.Title,
				Scope:     g.Scope,
				Waiting:   wItem,
			}
			overdueWaits = append(overdueWaits, ow)
			aKey := "pulse:wait:" + g.Slug + ":" + wItem.ID
			if _, muted := pulse.MatchWaitMute(muteStore, g.Slug, wItem.ID, now); muted {
				mutedAbsorb[aKey] = true
			} else {
				renderedAbsorb[aKey] = true
				visibleWaits = append(visibleWaits, ow)
			}
		}
	}

	// Derive qualifying D9 workspaces.
	type wsQual struct {
		entry     workspace.SurfaceEntry
		needIDs   []string
		firstSeen time.Time
	}
	var visibleWorkspaces []wsQual
	for _, ws := range wsEntries {
		if ws.NeedsOwner <= 0 {
			continue
		}
		needIDs := surfaceNeedChangeIDs(ws)
		aKey := "pulse:ws:" + ws.Key
		if _, muted := pulse.MatchWorkspaceMute(muteStore, ws.Key, ws.CreatedAt, needIDs, now); muted {
			mutedAbsorb[aKey] = true
			continue
		}
		qualifies, firstSeen, _ := pulse.EvaluateWorkspaceWaiting(ws.Key, ws.NeedsOwner, pulseState, pulseCfg, now)
		if !qualifies {
			dwellAbsorb[aKey] = true
			continue
		}
		renderedAbsorb[aKey] = true
		visibleWorkspaces = append(visibleWorkspaces, wsQual{
			entry:     ws,
			needIDs:   needIDs,
			firstSeen: firstSeen,
		})
	}

	ctx := outbox.ClassifyContext{
		Pending:            pendingSet,
		Expired7d:          intSum.Expired7d,
		ExpiredAll:         intSum.ExpiredAll,
		Approved:           intSum.Approved,
		Reconciled:         intSum.Reconciled,
		Rejected:           intSum.Rejected,
		SupersededTerminal: intSum.SupersededTerminal,
		ForwardedTo:        intSum.ForwardedTo,
		RenderedAbsorbKeys: renderedAbsorb,
		MutedAbsorbKeys:    mutedAbsorb,
		DwellAbsorbKeys:    dwellAbsorb,
		IsConnectorHealthy: opts.IsConnectorHealthy,
	}

	view := View{
		ActiveMutes:    activeMutes,
		Hidden:         make(map[string]int),
		MetaByID:       make(map[string]ItemMeta),
		SweepEligible:  make(map[string]string),
		ClassifyCtx:    ctx,
		Pending:        pending,
		NewlyExpired:   newlyExpired,
		ExpiredRecords: intSum.ExpiredRecords,
		OverdueWaits:   overdueWaits,
		AllItems:       items,
	}
	todayStr := now.Format("2006-01-02")
	signDonorsByProp := make(map[string][]ItemEntry)
	expDonorsByProp := make(map[string][]ItemEntry)
	var multiPropDonors []ItemEntry
	multiPropDonorIDs := make(map[string]bool)
	waitDonorByKey := make(map[string]ItemEntry)

	for _, it := range items {
		if it.Revision < 1 {
			it.Revision = 1
		}
		res := outbox.Classify(it, ctx, now)
		entry := buildItemEntry(it, res, now)
		view.Classified = append(view.Classified, entry)

		if res.Disposition == outbox.DispClosed {
			st := strings.ToLower(strings.TrimSpace(it.Status))
			if st == outbox.StatusExpired {
				if isSameDay(it.AutoClosedAt, todayStr, now.Location()) {
					view.ClearedToday.Auto++
				}
			} else if st == outbox.StatusActedHandled && strings.TrimSpace(it.DismissReason) == "auto_resolved_by_followup" {
				if isSameDay(it.ActedAt, todayStr, now.Location()) {
					view.ClearedToday.Auto++
				}
			} else if st == outbox.StatusActedHandled || st == outbox.StatusDismissed || st == outbox.StatusPromoted {
				if isSameDay(it.ActedAt, todayStr, now.Location()) {
					view.ClearedToday.ByYou++
				}
			}
			continue
		}

		view.NonClosedCount++
		if isSweepEligible(it, res, now) {
			view.WouldAutoClose++
			if strings.TrimSpace(res.Reason) != "" {
				view.SweepEligible[it.ID] = string(res.Disposition) + "(" + strings.TrimSpace(res.Reason) + ")"
			} else {
				view.SweepEligible[it.ID] = string(res.Disposition)
			}
		}

		switch res.Disposition {
		case outbox.DispAsk:
			view.RenderedItemCount++
			card := buildAskCard(entry, muteStore, now)
			view.Decide = append(view.Decide, card)
			view.MetaByID[card.ID] = buildAskMeta(entry, card, "ask")
		case outbox.DispAskStale:
			view.RenderedItemCount++
			view.Stale = append(view.Stale, entry)
			view.MetaByID[it.ID] = buildItemMeta(entry, "stale")
		case outbox.DispSignoffContext:
			view.RenderedItemCount++
			var pendRefs []string
			for _, r := range res.ResolvedRefs {
				if pendingSet[r] {
					pendRefs = append(pendRefs, r)
				}
			}
			if len(pendRefs) > 1 {
				multiPropDonors = append(multiPropDonors, entry)
				multiPropDonorIDs[it.ID] = true
			}
			for _, r := range pendRefs {
				signDonorsByProp[r] = append(signDonorsByProp[r], entry)
			}
		case outbox.DispExpiredContext:
			view.RenderedItemCount++
			for _, r := range res.ResolvedRefs {
				if intSum.Expired7d[r] {
					expDonorsByProp[r] = append(expDonorsByProp[r], entry)
				}
			}
		case outbox.DispFYI:
			view.RenderedItemCount++
			view.Briefings = append(view.Briefings, entry)
			view.MetaByID[it.ID] = buildItemMeta(entry, "fyi")
		case outbox.DispNotice:
			view.RenderedItemCount++
			view.Notices = append(view.Notices, entry)
			view.MetaByID[it.ID] = buildItemMeta(entry, "notice")
		case outbox.DispIdea:
			view.RenderedItemCount++
			view.Ideas = append(view.Ideas, entry)
			view.IdeaItems = append(view.IdeaItems, it)
			view.MetaByID[it.ID] = buildItemMeta(entry, "idea")
		case outbox.DispSnoozed:
			view.RenderedItemCount++
			view.Snoozed = append(view.Snoozed, entry)
			view.MetaByID[it.ID] = buildItemMeta(entry, "snoozed")
		case outbox.DispAbsorbed:
			view.Hidden["absorbed"]++
			if strings.HasPrefix(res.AbsorbKey, "pulse:wait:") {
				if prev, exists := waitDonorByKey[res.AbsorbKey]; !exists || it.UpdatedAt > prev.Item.UpdatedAt {
					waitDonorByKey[res.AbsorbKey] = entry
				}
			}
		case outbox.DispSettled:
			view.Hidden["settled"]++
		case outbox.DispMuted:
			view.Hidden["muted"]++
		case outbox.DispPendingDwell:
			view.Hidden["dwell"]++
		default: // DispLedger
			view.Hidden["ledger"]++
		}
	}
	view.ClearedToday.Total = view.ClearedToday.ByYou + view.ClearedToday.Auto

	// Build SIGN groups ordered by earliest ExpiresAt.
	view.SignGroups = buildSignGroups(vaultDir, pending, pendingSet, signDonorsByProp, multiPropDonors, multiPropDonorIDs, now)
	// Build TimedOut rows.
	view.TimedOut = buildTimedOutCards(vaultDir, intSum.ExpiredRecords, expDonorsByProp, now)

	// Append derived D7 waits and D9 workspaces to DECIDE.
	for _, ow := range visibleWaits {
		var donor *ItemEntry
		if d, ok := waitDonorByKey["pulse:wait:"+ow.GoalSlug+":"+ow.Waiting.ID]; ok {
			cp := d
			donor = &cp
		}
		card := buildWaitCard(ow, donor, now)
		view.Decide = append(view.Decide, card)
		view.MetaByID[card.ID] = buildWaitMeta(ow, card)
	}
	for _, wq := range visibleWorkspaces {
		card := buildWorkspaceCard(wq.entry, wq.needIDs, wq.firstSeen, now)
		view.Decide = append(view.Decide, card)
		view.MetaByID[card.ID] = buildWorkspaceMeta(wq.entry, wq.needIDs, card)
	}

	// Sort DECIDE per §4.3.
	sortDecideCards(view.Decide)
	sortItemEntriesNewest(view.Stale)
	sortItemEntriesNewest(view.Briefings)
	sortItemEntriesNewest(view.Notices)
	sortItemEntriesNewest(view.Ideas)
	sort.SliceStable(view.Snoozed, func(i, j int) bool {
		return view.Snoozed[i].Item.SnoozeUntil < view.Snoozed[j].Item.SnoozeUntil
	})

	// Legacy compatibility slices (ProactiveV3.PreparedItems / DecisionCards).
	view.LegacyPrepared, view.LegacyDecisions = buildLegacyCompatibilitySlices(items, ctx, now)

	// Compute single-source Counts (§6.1–§6.2).
	var counts Counts
	for _, g := range view.SignGroups {
		counts.S += len(g.Rows)
		for _, r := range g.Rows {
			if r.Urgent {
				counts.U++
			}
		}
	}
	counts.A = len(view.Decide)
	for _, c := range view.Decide {
		if c.Urgent {
			counts.U++
		}
	}
	counts.N = counts.S + counts.A
	counts.K = len(view.TimedOut)
	counts.Briefings = len(view.Briefings)
	counts.Notices = len(view.Notices)
	counts.Ideas = len(view.Ideas)
	counts.L = counts.Briefings + counts.Notices + counts.Ideas
	counts.Snoozed = len(view.Snoozed)
	counts.Stale = len(view.Stale)
	counts.M = len(activeMutes)
	counts.Muted = view.Hidden["muted"]
	counts.Settled = view.Hidden["settled"]
	counts.Dwell = view.Hidden["dwell"]
	counts.Ledger = view.Hidden["ledger"]
	counts.Absorbed = view.Hidden["absorbed"]
	view.Counts = finalizeCounts(counts, now)
	if opts.DeriveActions {
		var tasks []kernel.ActiveTask
		if opts.Snapshot != nil && opts.Snapshot.TasksLoaded {
			tasks = opts.Snapshot.Tasks
		} else if _, sErr := os.Stat(filepath.Join(vaultDir, "memory", "tasks.json")); sErr == nil {
			tasks, _ = kernel.ListTasks(vaultDir)
		}
		var tl kernel.TaskLinks
		if opts.TaskLinks != nil {
			tl = *opts.TaskLinks
		} else if _, sErr := os.Stat(filepath.Join(vaultDir, "memory", "task_links.json")); sErr == nil {
			tl, _ = kernel.LoadTaskLinks(vaultDir)
		}
		deriveViewRouting(vaultDir, &view, tasks, wsEntries, allGoals, pendingSet, intSum.ForwardedTo, tl, opts, now)
	}
	return view, nil
}

// IsSweepEligible reports whether a non-closed classified item qualifies for Phase 4 auto-expiry.
func IsSweepEligible(it outbox.OutboxItem, res outbox.ClassifyResult, now time.Time) bool {
	return isSweepEligible(it, res, now)
}

func isSweepEligible(it outbox.OutboxItem, res outbox.ClassifyResult, now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	switch res.Disposition {
	case outbox.DispSettled:
		return res.Reason == "condition_cleared" || res.Reason == "proposal_approved" ||
			res.Reason == "proposal_reconciled" || res.Reason == "moot" || res.Reason == "unknown_ref"
	case outbox.DispAskStale:
		if it.DeadlineCorroborated {
			if dl, ok := parseTS(it.DeadlineAt); ok {
				return now.After(dl.Add(outbox.AskAutoExpireWindow))
			}
		}
		if fc, ok := outbox.FreshClock(it); ok {
			return now.After(fc.Add(outbox.AskAutoExpireWindow))
		}
		return false
	case outbox.DispLedger:
		if res.Reason == "delivered_no_ask" || res.Reason == "pending_no_ask_expired" {
			return true
		}
		// Expired brief_rollup FYI briefings (>7d created or >48h delivered with brief).
		if strings.EqualFold(it.Tier, outbox.TierBriefRollup) && outbox.HasBrief(it) {
			return true
		}
		return false
	default:
		return false
	}
}

func finalizeCounts(c Counts, now time.Time) Counts {
	if !now.IsZero() {
		c.GeneratedAt = now.UTC().Format(time.RFC3339)
	}
	switch {
	case c.N > 0 && c.U > 0:
		c.Subtitle = fmt.Sprintf("%d sign · %d decide · %d urgent", c.S, c.A, c.U)
		c.Tone = "danger"
	case c.N > 0:
		c.Subtitle = fmt.Sprintf("%d sign · %d decide", c.S, c.A)
		c.Tone = "warn"
	case c.K > 0:
		c.Subtitle = fmt.Sprintf("Nothing waiting · %d timed out", c.K)
		c.Tone = "warn"
	default:
		c.Subtitle = "All clear"
		c.Tone = "ok"
	}
	parts := []string{fmt.Sprintf("Needs you: %d", c.N)}
	if c.K > 0 {
		parts = append(parts, fmt.Sprintf("%d timed out", c.K))
	}
	if c.L > 0 {
		parts = append(parts, fmt.Sprintf("%d later", c.L))
	}
	if c.M > 0 {
		parts = append(parts, fmt.Sprintf("%d muted", c.M))
	}
	c.SummaryBar = strings.Join(parts, " · ")
	return c
}

func sortDecideCards(cards []Card) {
	sort.SliceStable(cards, func(i, j int) bool {
		a, b := cards[i], cards[j]
		if a.sortOverdue != b.sortOverdue {
			return a.sortOverdue
		}
		if a.sortOverdue && b.sortOverdue && !a.sortDeadline.Equal(b.sortDeadline) {
			return a.sortDeadline.Before(b.sortDeadline)
		}
		if a.sortDueSoon != b.sortDueSoon {
			return a.sortDueSoon
		}
		if a.sortDueSoon && b.sortDueSoon && !a.sortDeadline.Equal(b.sortDeadline) {
			return a.sortDeadline.Before(b.sortDeadline)
		}
		if a.sortCritTrust != b.sortCritTrust {
			return a.sortCritTrust
		}
		if !a.sortFresh.Equal(b.sortFresh) {
			return a.sortFresh.After(b.sortFresh)
		}
		if a.sortRelevance != b.sortRelevance {
			return a.sortRelevance > b.sortRelevance
		}
		return a.ID < b.ID
	})
}

func sortItemEntriesNewest(entries []ItemEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		ti, _ := outbox.FreshClock(entries[i].Item)
		tj, _ := outbox.FreshClock(entries[j].Item)
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return entries[i].Item.ID < entries[j].Item.ID
	})
}

func buildLegacyCompatibilitySlices(items []outbox.OutboxItem, ctx outbox.ClassifyContext, now time.Time) ([]outbox.OutboxItem, []outbox.OutboxItem) {
	var prepared []outbox.OutboxItem
	for _, it := range items {
		dueWake := outbox.IsDueWake(it, ctx.IsConnectorHealthy, now)
		if it.Status != outbox.StatusPending && it.Status != outbox.StatusDelivered && !dueWake {
			continue
		}
		if it.Tier == outbox.TierSilentLedger || it.Tier == outbox.TierIdeasFeed {
			continue
		}
		if !outbox.HasBrief(it) {
			continue
		}
		if it.Revision < 1 {
			it.Revision = 1
		}
		prepared = append(prepared, it)
	}
	sort.SliceStable(prepared, func(i, j int) bool {
		a, b := prepared[i], prepared[j]
		aCrit := a.Critical && !a.Tainted
		bCrit := b.Critical && !b.Tainted
		if aCrit != bCrit {
			return aCrit
		}
		if (a.DeadlineAt != "") != (b.DeadlineAt != "") {
			return a.DeadlineAt != ""
		}
		if a.DeadlineAt != "" && a.DeadlineAt != b.DeadlineAt {
			return a.DeadlineAt < b.DeadlineAt
		}
		if a.RelevanceScore != b.RelevanceScore {
			return a.RelevanceScore > b.RelevanceScore
		}
		return a.UpdatedAt > b.UpdatedAt
	})
	if len(prepared) > 10 {
		prepared = prepared[:10]
	}
	prepIDs := make(map[string]bool, len(prepared))
	for _, p := range prepared {
		prepIDs[p.ID] = true
	}
	var decisions []outbox.OutboxItem
	for _, it := range items {
		dueWake := outbox.IsDueWake(it, ctx.IsConnectorHealthy, now)
		if it.Tier != outbox.TierInterrupt || prepIDs[it.ID] || len(it.Decisions) == 0 {
			continue
		}
		if it.Status == outbox.StatusPending || it.Status == outbox.StatusDelivered || dueWake {
			decisions = append(decisions, it)
			if len(decisions) >= 10 {
				break
			}
		}
	}
	return prepared, decisions
}

// CanonicalThreadAnchor returns `thread:<connector>:<24-hex>` for the RFC-0040 ReaderFor seam.
func CanonicalThreadAnchor(conn, acct, threadKey string) string {
	return taint.CanonicalThreadAnchor(conn, acct, threadKey)
}

var (
	rePrecheckParen = regexp.MustCompile(`(?i)\s*\(precheck:\s*[a-z0-9_,\s]+\)`)
	rePrecheckTrail = regexp.MustCompile(`(?i)(?:[\s—–-]+|,\s*|\.\s+)precheck:\s*[a-z0-9_,\s]+\.?$`)
	rePrecheckLead  = regexp.MustCompile(`(?i)^precheck:\s*[a-z0-9_,\s]+[.;:—–-]*\s*`)
)

// StripPrecheckWhyNow removes raw precheck flag parentheticals/clauses without touching bare snake_case symbols.
func StripPrecheckWhyNow(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = rePrecheckParen.ReplaceAllString(s, "")
	s = rePrecheckTrail.ReplaceAllString(s, "")
	s = rePrecheckLead.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

var signalFlagLabels = map[string]string{
	"direct_ask":             "Direct ask",
	"vip_sender":             "VIP",
	"top_of_mind":            "Top of mind",
	"needs_review":           "Needs review",
	"deadline_near":          "Time-sensitive",
	"relative_time_inferred": "Relative time",
	"thread_reply":           "Reply",
	"action_required":        "Action needed",
}

func mapSignalFlags(flags []string) []string {
	if len(flags) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, f := range flags {
		key := strings.ToLower(strings.TrimSpace(f))
		lbl, ok := signalFlagLabels[key]
		if !ok || seen[lbl] {
			continue
		}
		seen[lbl] = true
		out = append(out, lbl)
	}
	return out
}

func surfaceNeedChangeIDs(ws workspace.SurfaceEntry) []string {
	var ids []string
	for _, ch := range ws.Changes {
		if ch.NeedsOwner {
			ids = append(ids, ch.ID)
		}
	}
	return pulse.NormalizeSortedChangeIDs(ids)
}

func parseTS(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func isSameDay(rawTS, todayStr string, loc *time.Location) bool {
	ts, ok := parseTS(rawTS)
	if !ok {
		return false
	}
	if loc != nil {
		ts = ts.In(loc)
	}
	return ts.Format("2006-01-02") == todayStr
}

func formatStableTime(ts time.Time, loc *time.Location) string {
	if ts.IsZero() {
		return ""
	}
	if loc != nil {
		ts = ts.In(loc)
	}
	return ts.Format("2006-01-02 15:04")
}

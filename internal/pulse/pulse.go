package pulse

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

// CalendarCacheMaxAge is the RFC-0038 stale-cache cutoff for `memory/pulse/calendar_cache.json`.
// When missing or older than this window, OOO suppression fails open and D1 is marked degraded.
const CalendarCacheMaxAge = 4 * time.Hour

// DraftsCacheMaxAge is the RFC-0039 stale-cache cutoff for `memory/pulse/drafts_cache.json`.
const DraftsCacheMaxAge = 4 * time.Hour

// CalendarSlot represents a cached upcoming calendar event for D1 pre-meeting prep and OOO checks.
type CalendarSlot struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	StartAt        string   `json:"startAt"` // RFC3339 or YYYY-MM-DD
	EndAt          string   `json:"endAt,omitempty"`
	Attendees      []string `json:"attendees,omitempty"`
	Scope          string   `json:"scope,omitempty"`
	Location       string   `json:"location,omitempty"`
	Account        string   `json:"account,omitempty"`
	AllDay         bool     `json:"allDay,omitempty"`
	EventType      string   `json:"eventType,omitempty"`      // default | outOfOffice | focusTime | workingLocation
	ResponseStatus string   `json:"responseStatus,omitempty"` // accepted | tentative | needsAction | declined
	OrganizerSelf  bool     `json:"organizerSelf,omitempty"`
	CreatorSelf    bool     `json:"creatorSelf,omitempty"`
	UpdatedAt      string   `json:"updatedAt,omitempty"`
}

// DraftEntry represents a cached standalone unsent draft for D10 stale-draft checks.
type DraftEntry struct {
	ID        string `json:"id"`
	Connector string `json:"connector,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	Subject   string `json:"subject"`
	UpdatedAt string `json:"updatedAt"` // RFC3339
}

// State persists deduplication watermarks for `hq pulse` under RankPulse = 32.
type State struct {
	SchemaVersion         int                 `json:"schemaVersion"`
	LastRunAt             string              `json:"lastRunAt,omitempty"`
	FiredKeys             map[string]string   `json:"firedKeys,omitempty"`           // dedupKey -> RFC3339
	WorkspaceNeedsOwner   map[string]int      `json:"workspaceNeedsOwner,omitempty"` // wsKey -> last seen NeedsOwner count
	WorkspaceFirstNeedsAt map[string]string   `json:"workspaceFirstNeedsAt,omitempty"`
	WorkspaceNeedsIDs     map[string][]string `json:"workspaceNeedsIds,omitempty"`
}

// PrecheckOptions configures `RunPrecheck`.
type PrecheckOptions struct {
	Now    time.Time
	DryRun bool
}

// Finding describes one triggered detector observation.
type Finding struct {
	Detector string `json:"detector"`
	DedupKey string `json:"dedupKey"`
	Tier     string `json:"tier"`
	Title    string `json:"title"`
	OutboxID string `json:"outboxId,omitempty"`
}

// PrecheckReport summarizes a single `hq pulse precheck` tick.
type PrecheckReport struct {
	CheckedAt             string    `json:"checkedAt"`
	DryRun                bool      `json:"dryRun,omitempty"`
	Disabled              bool      `json:"disabled,omitempty"`
	EmittedCount          int       `json:"emittedCount"`
	SkippedCount          int       `json:"skippedCount"`
	ClearedCount          int       `json:"clearedCount,omitempty"`
	CalendarCacheDegraded bool      `json:"calendarCacheDegraded,omitempty"`
	CalendarCacheReason   string    `json:"calendarCacheReason,omitempty"`
	DraftsCacheDegraded   bool      `json:"draftsCacheDegraded,omitempty"`
	DraftsCacheReason     string    `json:"draftsCacheReason,omitempty"`
	Findings              []Finding `json:"findings,omitempty"`
	ZeroTokenSave         bool      `json:"zeroTokenSave"`
}

func statePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "pulse", "state.json")
}

func stateLockPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "pulse", ".pulse.lock")
}

func readStateUnlocked(vaultDir string) (State, error) {
	st, rErr := store.ReadJSONOrDefault(statePath(vaultDir), func() State {
		return State{
			SchemaVersion:         1,
			FiredKeys:             make(map[string]string),
			WorkspaceNeedsOwner:   make(map[string]int),
			WorkspaceFirstNeedsAt: make(map[string]string),
			WorkspaceNeedsIDs:     make(map[string][]string),
		}
	})
	if rErr != nil {
		return st, rErr
	}
	if st.FiredKeys == nil {
		st.FiredKeys = make(map[string]string)
	}
	if st.WorkspaceNeedsOwner == nil {
		st.WorkspaceNeedsOwner = make(map[string]int)
	}
	if st.WorkspaceFirstNeedsAt == nil {
		st.WorkspaceFirstNeedsAt = make(map[string]string)
	}
	if st.WorkspaceNeedsIDs == nil {
		st.WorkspaceNeedsIDs = make(map[string][]string)
	}
	return st, nil
}

// LoadState reads <vault>/memory/pulse/state.json under RankPulse.
func LoadState(vaultDir string) (State, error) {
	var st State
	err := store.With(context.Background(), store.RankPulse, stateLockPath(vaultDir), func(_ context.Context) error {
		var rErr error
		st, rErr = readStateUnlocked(vaultDir)
		return rErr
	})
	return st, err
}

func saveState(vaultDir string, st State) error {
	if st.SchemaVersion == 0 {
		st.SchemaVersion = 1
	}
	return store.With(context.Background(), store.RankPulse, stateLockPath(vaultDir), func(_ context.Context) error {
		return store.WriteJSONAtomic(statePath(vaultDir), st, 0o600)
	})
}

// CalendarCachePath returns `<vault>/memory/pulse/calendar_cache.json`.
func CalendarCachePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "pulse", "calendar_cache.json")
}

// LoadCalendarCacheWithStatus reads cached calendar slots and reports whether the cache file exists
// and whether its ModTime exceeds CalendarCacheMaxAge (4h) relative to `now`.
func LoadCalendarCacheWithStatus(vaultDir string, now time.Time) (slots []CalendarSlot, exists bool, stale bool) {
	p := CalendarCachePath(vaultDir)
	info, err := os.Stat(p)
	if err != nil {
		return nil, false, true
	}
	if !now.IsZero() && now.Sub(info.ModTime()) > CalendarCacheMaxAge {
		return nil, true, true
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return nil, true, false
	}
	_ = json.Unmarshal(raw, &slots)
	return slots, true, false
}

// SaveCalendarCache atomically persists calendar slots to `<vault>/memory/pulse/calendar_cache.json`
// under RankPulse = 32 (`0600`).
func SaveCalendarCache(ctx context.Context, vaultDir string, slots []CalendarSlot) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if slots == nil {
		slots = []CalendarSlot{}
	}
	return store.With(ctx, store.RankPulse, stateLockPath(vaultDir), func(_ context.Context) error {
		return store.WriteJSONAtomic(CalendarCachePath(vaultDir), slots, 0o600)
	})
}

// IsDateOnly reports whether raw is a trimmed YYYY-MM-DD calendar date.
func IsDateOnly(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// DraftsCachePath returns `<vault>/memory/pulse/drafts_cache.json`.
func DraftsCachePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "pulse", "drafts_cache.json")
}

// LoadDraftsCacheWithStatus reads cached standalone drafts and reports whether the cache file
// exists, parsed as valid non-empty JSON, and is stale (> DraftsCacheMaxAge relative to `now`).
func LoadDraftsCacheWithStatus(vaultDir string, now time.Time) (drafts []DraftEntry, exists bool, valid bool, stale bool) {
	p := DraftsCachePath(vaultDir)
	info, err := os.Stat(p)
	if err != nil {
		return nil, false, false, true
	}
	if !now.IsZero() && now.Sub(info.ModTime()) > DraftsCacheMaxAge {
		return nil, true, false, true
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, true, false, false
	}
	if err := json.Unmarshal(raw, &drafts); err != nil {
		return nil, true, false, false
	}
	return drafts, true, true, false
}

func loadEntityNames(vaultDir string) []string {
	entries, err := os.ReadDir(filepath.Join(vaultDir, "memory", "entities"))
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		base := strings.TrimSuffix(e.Name(), ".md")
		if base != "" {
			names = append(names, base)
		}
	}
	return names
}

type pendingDelegateMsg struct {
	QueueFile string
	ID        string
	From      string
	Summary   string
	CreatedAt time.Time
}

func loadUnackedDelegateMessages(vaultDir string) []pendingDelegateMsg {
	qDir := filepath.Join(vaultDir, "memory", "delegates_queues")
	entries, err := os.ReadDir(qDir)
	if err != nil {
		return nil
	}
	var out []pendingDelegateMsg
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		f, oErr := os.Open(filepath.Join(qDir, e.Name()))
		if oErr != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var raw struct {
				ID        string `json:"id"`
				From      string `json:"from"`
				Summary   string `json:"summary"`
				Status    string `json:"status"`
				Acked     bool   `json:"acked"`
				CreatedAt string `json:"createdAt"`
			}
			if json.Unmarshal(sc.Bytes(), &raw) != nil || raw.ID == "" {
				continue
			}
			if raw.Acked || strings.EqualFold(raw.Status, "acked") || strings.EqualFold(raw.Status, "done") {
				continue
			}
			ts, _ := time.Parse(time.RFC3339, raw.CreatedAt)
			out = append(out, pendingDelegateMsg{
				QueueFile: e.Name(),
				ID:        raw.ID,
				From:      raw.From,
				Summary:   raw.Summary,
				CreatedAt: ts,
			})
		}
		_ = f.Close()
	}
	return out
}

type candidateEmission struct {
	detector     string
	dedupKey     string
	skipFiredKey bool
	item         outbox.OutboxItem
	addOpts      outbox.AddOptions
	unpark       string // optional goal slug to unpark after emission
}

// RunPrecheck executes all 10 deterministic 0-token RFC-0027 detectors (`D1`–`D10`) using a
// snapshot-then-commit lock discipline (RankPulse is never held while reading/writing other stores).
func RunPrecheck(ctx context.Context, vaultDir string, opts PrecheckOptions) (PrecheckReport, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	cfg := LoadConfig(vaultDir)
	rep := PrecheckReport{
		CheckedAt:     now.UTC().Format(time.RFC3339),
		DryRun:        opts.DryRun,
		ZeroTokenSave: true,
	}
	if !cfg.Enabled {
		rep.Disabled = true
		return rep, nil
	}

	// Phase 1: Snapshot Pulse state and mutes in a single RankPulse = 32 lock, then release immediately.
	state, muteStore, err := LoadStateAndMutes(vaultDir)
	if err != nil {
		return rep, err
	}
	muteHits := make(map[string]int)
	nowStr := now.UTC().Format(time.RFC3339)

	// Phase 2: Lock-free reads of Goals, Approvals, Workspaces, Delegates, Calendar & Drafts caches.
	goals, goalsErr := kernel.ListGoals(vaultDir)
	pendingProps, _ := approvals.List(vaultDir)
	expiredProps, _ := approvals.ListExpiredProposals(vaultDir, 0, now)
	wsLedger, _ := workspace.LoadLedger(vaultDir)
	calSlots, calExists, calStale := LoadCalendarCacheWithStatus(vaultDir, now)
	if !calExists {
		rep.CalendarCacheDegraded = true
		rep.CalendarCacheReason = "missing"
	} else if calStale {
		rep.CalendarCacheDegraded = true
		rep.CalendarCacheReason = "stale (>4h)"
	}
	activeTZ := kernel.ResolveActiveTimezone(vaultDir, "", now).Timezone
	activeLoc := time.UTC
	if activeTZ != "" {
		if l, lErr := time.LoadLocation(activeTZ); lErr == nil {
			activeLoc = l
		}
	}
	draftEntries, draftsExists, draftsValid, draftsStale := LoadDraftsCacheWithStatus(vaultDir, now)
	draftsVerified := draftsExists && draftsValid && !draftsStale
	if !draftsExists {
		rep.DraftsCacheDegraded = true
		rep.DraftsCacheReason = "missing"
	} else if draftsStale {
		rep.DraftsCacheDegraded = true
		rep.DraftsCacheReason = "stale (>4h)"
	} else if !draftsValid {
		rep.DraftsCacheDegraded = true
		rep.DraftsCacheReason = "invalid"
	}
	entityNames := loadEntityNames(vaultDir)
	delegateMsgs := loadUnackedDelegateMessages(vaultDir)

	var candidates []candidateEmission
	alreadyFired := func(key string) bool {
		_, ok := state.FiredKeys[key]
		return ok
	}

	// --- D1: pre_meeting_prep (RFC-0038: skip when calendar cache missing/stale; gate on organizer.self & RSVP) ---
	for _, slot := range calSlots {
		if slot.AllDay || IsDateOnly(slot.StartAt) {
			continue
		}
		eventType := strings.ToLower(strings.TrimSpace(slot.EventType))
		if eventType == "outofoffice" || eventType == "workinglocation" {
			continue
		}
		respStatus := strings.ToLower(strings.TrimSpace(slot.ResponseStatus))
		if respStatus == "declined" || respStatus == "needsaction" {
			continue
		}
		if !slot.OrganizerSelf && respStatus != "accepted" && respStatus != "tentative" {
			continue
		}
		startAt, ok := kernel.ParseFlexibleTime(slot.StartAt, activeTZ)
		if !ok {
			continue
		}
		until := startAt.Sub(now)
		if until < 5*time.Minute || until > cfg.PreMeetingLead {
			continue
		}
		dk := fmt.Sprintf("d1:meeting:%s:%s", slot.ID, startAt.UTC().Format("20060102T1504"))
		if alreadyFired(dk) {
			rep.SkippedCount++
			continue
		}
		scope := slot.Scope
		if scope == "" {
			scope = "work"
		}
		startLocal := startAt.In(activeLoc).Format("15:04 MST")
		startRFC := startAt.UTC().Format(time.RFC3339)
		mootRFC := startAt.Add(30 * time.Minute).UTC().Format(time.RFC3339)
		if !slot.OrganizerSelf {
			// PR-1 / PR-2b: externally organized invites are untrusted; never copy raw title/attendees
			// into untainted outbox surfaces or join against private Vault entities/proposals.
			acct := strings.TrimSpace(slot.Account)
			if acct == "" {
				acct = "default"
			}
			candidates = append(candidates, candidateEmission{
				detector: "D1:pre_meeting_prep",
				dedupKey: dk,
				item: outbox.OutboxItem{
					SourceSkill:   "pulse",
					Scope:         scope,
					Tier:          outbox.TierInterrupt,
					IncidentKey:   "pulse:d1:" + slot.ID,
					Tainted:       true,
					Connector:     "gcalendar",
					Account:       acct,
					ThreadKey:     slot.ID,
					DeadlineAt:    startRFC,
					RelevantUntil: mootRFC,
					Title:         fmt.Sprintf("Upcoming meeting at %s", startLocal),
					Summary:       fmt.Sprintf("Externally organized meeting starts at %s. Inspect inside HQ Console or via quarantined read.", startLocal),
					Decisions: []outbox.DecisionOption{
						{ID: "handled", Label: "Got It — Dismiss", Kind: outbox.ActionDismissHandled, Recommended: true},
					},
				},
			})
			continue
		}
		var ctxBullets []string
		matchedText := strings.ToLower(slot.Title + " " + strings.Join(slot.Attendees, " "))
		for _, ent := range entityNames {
			if strings.Contains(matchedText, strings.ToLower(strings.ReplaceAll(ent, "-", " "))) || strings.Contains(matchedText, strings.ToLower(ent)) {
				ctxBullets = append(ctxBullets, fmt.Sprintf("Contact dossier matched: `%s`", ent))
			}
		}
		for _, g := range goals {
			if g.Status != "active" || g.IsParked(goals, now) {
				continue
			}
			for _, w := range g.WaitingOn {
				if w.Status != "replied" && strings.Contains(matchedText, strings.ToLower(strings.TrimSpace(w.Counterparty))) {
					ctxBullets = append(ctxBullets, fmt.Sprintf("Open WaitingOn (%s): %s", w.Counterparty, w.Summary))
				}
			}
		}
		for _, entry := range wsLedger.Entries {
			needs := 0
			for _, ch := range entry.Status.Changes {
				if ch.NeedsOwner {
					needs++
				}
			}
			if needs > 0 && (slot.Scope == "" || strings.Contains(matchedText, strings.ToLower(entry.Name)) || strings.Contains(matchedText, "1:1") || strings.Contains(matchedText, "sync")) {
				ctxBullets = append(ctxBullets, fmt.Sprintf("Workspace `%s` has %d change(s) needing owner action", entry.Name, needs))
			}
		}
		var expiredID string
		for _, rec := range expiredProps {
			if approvals.IsUntrustedProposal(vaultDir, rec.Proposal) {
				continue
			}
			if strings.Contains(matchedText, strings.ToLower(rec.Proposal.Summary)) || (rec.Proposal.TargetThreadKey != "" && len(ctxBullets) > 0) {
				expiredID = rec.Proposal.ID
				ctxBullets = append(ctxBullets, fmt.Sprintf("Prior staged draft `%s` expired unsent", expiredID))
				break
			}
		}
		summary := fmt.Sprintf("Starts in %dm (%s).", int(until.Minutes()), startLocal)
		if len(ctxBullets) > 0 {
			summary += "\n- " + strings.Join(ctxBullets, "\n- ")
		}
		decs := []outbox.DecisionOption{
			{ID: "handled", Label: "Got It — Dismiss", Kind: outbox.ActionDismissHandled, Recommended: true},
		}
		if expiredID != "" {
			decs = append([]outbox.DecisionOption{
				{ID: "restage", Label: "Re-open Timed-Out Draft", Kind: outbox.ActionRestageProposal, ProposalID: expiredID, Recommended: true},
			}, decs...)
			decs[1].Recommended = false
		}
		candidates = append(candidates, candidateEmission{
			detector: "D1:pre_meeting_prep",
			dedupKey: dk,
			item: outbox.OutboxItem{
				SourceSkill:               "pulse",
				Scope:                     scope,
				Tier:                      outbox.TierInterrupt,
				IncidentKey:               "pulse:d1:" + slot.ID,
				DeadlineAt:                startRFC,
				DeadlineCorroborated:      true,
				RelevantUntil:             mootRFC,
				RelevantUntilCorroborated: true,
				Title:                     fmt.Sprintf("Pre-Meeting Prep: %s", slot.Title),
				Summary:                   summary,
				Decisions:                 decs,
			},
		})
	}

	// --- D2: horizon_countdown & cutoff_lead ---
	for _, g := range goals {
		if g.Status != "active" || g.IsParked(goals, now) {
			continue
		}
		prog := g.Readiness()
		anchorStr := g.WindowStartAt
		if anchorStr == "" {
			anchorStr = g.TargetDate
		}
		if anchor, ok := kernel.ParseFlexibleTime(anchorStr, g.Timezone); ok && anchor.After(now) {
			rem := anchor.Sub(now)
			sortedH := append([]time.Duration(nil), cfg.CountdownHorizons...)
			sort.Slice(sortedH, func(i, j int) bool { return sortedH[i] < sortedH[j] })
			for _, h := range sortedH {
				if rem <= h && rem > 0 {
					hLabel := fmt.Sprintf("%dh", int(h.Hours()))
					dk := fmt.Sprintf("d2:goal:%s:%s", g.Slug, hLabel)
					if alreadyFired(dk) {
						rep.SkippedCount++
						break
					}
					tier := outbox.TierBriefRollup
					if h <= 72*time.Hour && prog.Open > 0 {
						tier = outbox.TierInterrupt
					}
					summary := fmt.Sprintf("Starts in %dh (%s). Readiness: %d/%d confirmed (%d open, %d skipped). Ignore if already handled.",
						int(rem.Hours()), anchorStr, prog.Confirmed, prog.Active, prog.Open, prog.Skipped)
					candidates = append(candidates, candidateEmission{
						detector: "D2:horizon_countdown",
						dedupKey: dk,
						item: outbox.OutboxItem{
							SourceSkill:               "pulse",
							Scope:                     g.Scope,
							Tier:                      tier,
							IncidentKey:               "pulse:goal:" + g.Slug,
							DeadlineAt:                anchor.UTC().Format(time.RFC3339),
							DeadlineCorroborated:      true,
							RelevantUntil:             anchor.Add(6 * time.Hour).UTC().Format(time.RFC3339),
							RelevantUntilCorroborated: true,
							Title:                     fmt.Sprintf("Horizon (%s): %s — %d open item(s)", hLabel, g.Title, prog.Open),
							Summary:                   summary,
							SuggestedSlug:             g.Slug,
							Decisions: []outbox.DecisionOption{
								{ID: "handled", Label: "Already Handled — Dismiss", Kind: outbox.ActionDismissHandled, Recommended: true},
								{ID: "park", Label: "Park 24h", Kind: outbox.ActionParkUntil, GoalSlug: g.Slug, ParkHorizon: "24h"},
							},
						},
					})
					break // emit only the single tightest horizon bucket
				}
			}
		}
		// D2b: overdue active goal escalation (progressive buckets: 1d, 3d, 7d, 14d, 30d)
		if g.TargetDate != "" {
			if targetEnd, ok := kernel.ParseFlexibleEndTime(g.TargetDate, g.Timezone); ok && now.After(targetEnd) {
				windowStillActive := false
				if g.WindowEndAt != "" {
					if winEnd, wOK := kernel.ParseFlexibleEndTime(g.WindowEndAt, g.Timezone); wOK && !now.After(winEnd) {
						windowStillActive = true
					}
				}
				if !windowStillActive {
					daysOverdue := int(now.Sub(targetEnd).Hours()/24) + 1
					if daysOverdue < 1 {
						daysOverdue = 1
					}
					bucket := overdueGoalBucket(daysOverdue)
					dk := fmt.Sprintf("d2:overdue:%s:%s", g.Slug, bucket)
					if alreadyFired(dk) {
						rep.SkippedCount++
					} else {
						openMilestones := 0
						for _, m := range g.Milestones {
							if !m.Done {
								openMilestones++
							}
						}
						summary := fmt.Sprintf("Goal %q is %d day(s) past target (%s). Open milestones: %d; checklist: %d/%d confirmed (%d open). Complete, update target, or park.",
							g.Title, daysOverdue, g.TargetDate, openMilestones, prog.Confirmed, prog.Active, prog.Open)
						candidates = append(candidates, candidateEmission{
							detector: "D2:goal_overdue",
							dedupKey: dk,
							item: outbox.OutboxItem{
								SourceSkill:          "pulse",
								Scope:                g.Scope,
								Tier:                 outbox.TierInterrupt,
								IncidentKey:          "pulse:overdue:" + g.Slug,
								DeadlineAt:           targetEnd.UTC().Format(time.RFC3339),
								DeadlineCorroborated: true,
								Title:                fmt.Sprintf("Overdue Goal (%dd): %s", daysOverdue, g.Title),
								Summary:              summary,
								SuggestedSlug:        g.Slug,
								Decisions: []outbox.DecisionOption{
									{ID: "handled", Label: "Already Handled — Dismiss", Kind: outbox.ActionDismissHandled, Recommended: true},
									{ID: "park", Label: "Park 7d", Kind: outbox.ActionParkUntil, GoalSlug: g.Slug, ParkHorizon: "168h"},
								},
							},
						})
					}
				}
			}
		}
		// Checklist CutoffAt - cutoff_lead
		for _, item := range g.Checklist {
			if item.Status != kernel.ChecklistOpen || item.CutoffAt == "" {
				continue
			}
			cutoff, ok := kernel.ParseFlexibleEndTime(item.CutoffAt, g.Timezone)
			if !ok {
				continue
			}
			rem := cutoff.Sub(now)
			if rem > 0 && rem <= cfg.CutoffLead {
				dk := fmt.Sprintf("d2:cutoff:%s:%s", g.Slug, item.ID)
				if alreadyFired(dk) {
					rep.SkippedCount++
					continue
				}
				candidates = append(candidates, candidateEmission{
					detector: "D2:cutoff_lead",
					dedupKey: dk,
					item: outbox.OutboxItem{
						SourceSkill:               "pulse",
						Scope:                     g.Scope,
						Tier:                      outbox.TierInterrupt,
						IncidentKey:               "pulse:cutoff:" + g.Slug,
						DeadlineAt:                cutoff.UTC().Format(time.RFC3339),
						DeadlineCorroborated:      true,
						RelevantUntil:             cutoff.Add(24 * time.Hour).UTC().Format(time.RFC3339),
						RelevantUntilCorroborated: true,
						Title:                     fmt.Sprintf("Cutoff: %s (%s)", item.Title, g.Title),
						Summary:                   fmt.Sprintf("Checklist item %q reaches cutoff at %s. Ignore if already handled.", item.Title, item.CutoffAt),
						SuggestedSlug:             g.Slug,
						Decisions: []outbox.DecisionOption{
							{ID: "handled", Label: "Done — Dismiss", Kind: outbox.ActionDismissHandled, Recommended: true},
							{ID: "skip", Label: "Skip Permanently", Kind: outbox.ActionSkipChecklist, GoalSlug: g.Slug, ChecklistItemID: item.ID, Reason: "Skipped via pulse cutoff card"},
						},
					},
				})
			}
		}
	}

	// --- D3: blocking_window_ripple ---
	for _, blk := range goals {
		if blk.Status != "active" || !blk.BlocksAvailability || blk.WindowStartAt == "" || blk.WindowEndAt == "" {
			continue
		}
		winStart, ok1 := kernel.ParseFlexibleTime(blk.WindowStartAt, blk.Timezone)
		winEnd, ok2 := kernel.ParseFlexibleEndTime(blk.WindowEndAt, blk.Timezone)
		if !ok1 || !ok2 {
			continue
		}
		if winStart.Sub(now) > 72*time.Hour || now.After(winEnd) {
			continue
		}
		rippleEnd := winEnd.Add(48 * time.Hour)
		for _, other := range goals {
			if other.Status != "active" || other.Slug == blk.Slug || other.IsParked(goals, now) {
				continue
			}
			if td, ok := kernel.ParseFlexibleEndTime(other.TargetDate, other.Timezone); ok && !td.Before(winStart) && !td.After(rippleEnd) {
				dk := fmt.Sprintf("d3:ripple:%s:%s", blk.Slug, other.Slug)
				if !alreadyFired(dk) {
					candidates = append(candidates, candidateEmission{
						detector: "D3:blocking_window_ripple",
						dedupKey: dk,
						item: outbox.OutboxItem{
							SourceSkill:               "pulse",
							Scope:                     other.Scope,
							Tier:                      outbox.TierInterrupt,
							IncidentKey:               "pulse:ripple:" + blk.Slug,
							DeadlineAt:                winStart.UTC().Format(time.RFC3339),
							DeadlineCorroborated:      true,
							RelevantUntil:             winEnd.UTC().Format(time.RFC3339),
							RelevantUntilCorroborated: true,
							Title:                     fmt.Sprintf("Complete before %s: %s (due %s)", blk.Title, other.Title, other.TargetDate),
							Summary:                   fmt.Sprintf("Goal %q is due %s, which collides with your unavailable window %q (%s to %s). Handle early or park until after.", other.Title, other.TargetDate, blk.Title, blk.WindowStartAt, blk.WindowEndAt),
							SuggestedSlug:             other.Slug,
							Decisions: []outbox.DecisionOption{
								{ID: "handled", Label: "Already Handled", Kind: outbox.ActionDismissHandled, Recommended: true},
								{ID: "park", Label: "Park Until After Window", Kind: outbox.ActionParkUntil, GoalSlug: other.Slug, ParkHorizon: "after:" + blk.Slug},
							},
						},
					})
				} else {
					rep.SkippedCount++
				}
			}
			for _, ci := range other.Checklist {
				if ci.Status != kernel.ChecklistOpen || !ci.MustCompleteBeforeWindow {
					continue
				}
				dk := fmt.Sprintf("d3:ripple-item:%s:%s:%s", blk.Slug, other.Slug, ci.ID)
				if !alreadyFired(dk) {
					candidates = append(candidates, candidateEmission{
						detector: "D3:blocking_window_ripple",
						dedupKey: dk,
						item: outbox.OutboxItem{
							SourceSkill:               "pulse",
							Scope:                     other.Scope,
							Tier:                      outbox.TierInterrupt,
							IncidentKey:               "pulse:ripple:" + blk.Slug,
							DeadlineAt:                winStart.UTC().Format(time.RFC3339),
							DeadlineCorroborated:      true,
							RelevantUntil:             winEnd.UTC().Format(time.RFC3339),
							RelevantUntilCorroborated: true,
							Title:                     fmt.Sprintf("Pre-window blocker (%s): %s", blk.Title, ci.Title),
							Summary:                   fmt.Sprintf("Open checklist item %q on %q is marked mustCompleteBeforeWindow ahead of %q (%s).", ci.Title, other.Title, blk.Title, blk.WindowStartAt),
							Decisions: []outbox.DecisionOption{
								{ID: "handled", Label: "Done — Dismiss", Kind: outbox.ActionDismissHandled, Recommended: true},
								{ID: "skip", Label: "Skip Item", Kind: outbox.ActionSkipChecklist, GoalSlug: other.Slug, ChecklistItemID: ci.ID, Reason: "Skipped ahead of unavailable window"},
							},
						},
					})
				}
			}
		}
	}

	// --- D4: window_transition_ping ---
	for _, g := range goals {
		if g.Status != "active" || g.WindowStartAt == "" {
			continue
		}
		startAt, ok := kernel.ParseFlexibleTime(g.WindowStartAt, g.Timezone)
		if !ok {
			continue
		}
		since := now.Sub(startAt)
		if since >= 0 && since <= 6*time.Hour {
			dk := fmt.Sprintf("d4:transition:%s:%s", g.Slug, startAt.UTC().Format("20060102"))
			if !alreadyFired(dk) {
				spaceHint := ""
				if g.SpaceSlug != "" {
					spaceHint = fmt.Sprintf(" Open Living Space: `%s`.", g.SpaceSlug)
				}
				candidates = append(candidates, candidateEmission{
					detector: "D4:window_transition_ping",
					dedupKey: dk,
					item: outbox.OutboxItem{
						SourceSkill:               "pulse",
						Scope:                     g.Scope,
						Tier:                      outbox.TierInterrupt,
						IncidentKey:               "pulse:transition:" + g.Slug,
						RelevantUntil:             startAt.Add(24 * time.Hour).UTC().Format(time.RFC3339),
						RelevantUntilCorroborated: true,
						Title:                     fmt.Sprintf("Window Started: %s", g.Title),
						Summary:                   fmt.Sprintf("%q has begun (%s).%s", g.Title, g.WindowStartAt, spaceHint),
						Decisions: []outbox.DecisionOption{
							{ID: "handled", Label: "Got It", Kind: outbox.ActionDismissHandled, Recommended: true},
						},
					},
				})
			} else {
				rep.SkippedCount++
			}
		}
	}

	// --- D5: interval_and_coverage_conflict ---
	for _, g := range goals {
		if g.Status != "active" || g.IsParked(goals, now) {
			continue
		}
		// 5a: Confirmed timed slots overlap or gap < MinSlotBuffer
		type timedSlot struct {
			item  kernel.ChecklistItem
			start time.Time
			end   time.Time
		}
		var slots []timedSlot
		for _, ci := range g.Checklist {
			if ci.Status != kernel.ChecklistConfirmed || ci.WindowStartAt == "" || ci.WindowEndAt == "" {
				continue
			}
			// Only compare explicit timestamps containing 'T' (time-of-day) for buffer checks
			if !strings.Contains(ci.WindowStartAt, "T") || !strings.Contains(ci.WindowEndAt, "T") {
				continue
			}
			st, ok1 := kernel.ParseFlexibleTime(ci.WindowStartAt, g.Timezone)
			en, ok2 := kernel.ParseFlexibleTime(ci.WindowEndAt, g.Timezone)
			if ok1 && ok2 && en.After(st) {
				slots = append(slots, timedSlot{item: ci, start: st, end: en})
			}
		}
		sort.Slice(slots, func(i, j int) bool { return slots[i].start.Before(slots[j].start) })
		for i := 0; i+1 < len(slots); i++ {
			gap := slots[i+1].start.Sub(slots[i].end)
			if gap < cfg.MinSlotBuffer {
				dk := fmt.Sprintf("d5:buffer:%s:%s:%s", g.Slug, slots[i].item.ID, slots[i+1].item.ID)
				if !alreadyFired(dk) {
					kind := fmt.Sprintf("only %dm buffer", int(gap.Minutes()))
					if gap < 0 {
						kind = fmt.Sprintf("overlaps by %dm", int((-gap).Minutes()))
					}
					candidates = append(candidates, candidateEmission{
						detector: "D5:interval_conflict",
						dedupKey: dk,
						item: outbox.OutboxItem{
							SourceSkill:               "pulse",
							Scope:                     g.Scope,
							Tier:                      outbox.TierInterrupt,
							IncidentKey:               "pulse:conflict:" + g.Slug,
							DeadlineAt:                slots[i+1].start.UTC().Format(time.RFC3339),
							DeadlineCorroborated:      true,
							RelevantUntil:             slots[i+1].end.UTC().Format(time.RFC3339),
							RelevantUntilCorroborated: true,
							Title:                     fmt.Sprintf("Schedule Conflict (%s): %s -> %s", kind, slots[i].item.Title, slots[i+1].item.Title),
							Summary:                   fmt.Sprintf("In %q, %q ends %s and %q starts %s (%s; minimum buffer %dm).", g.Title, slots[i].item.Title, slots[i].end.Format("15:04"), slots[i+1].item.Title, slots[i+1].start.Format("15:04"), kind, int(cfg.MinSlotBuffer.Minutes())),
							Decisions: []outbox.DecisionOption{
								{ID: "handled", Label: "Acknowledged", Kind: outbox.ActionDismissHandled, Recommended: true},
							},
						},
					})
				}
			}
		}
		// 5b: RequiredCoverageTag daily gap check
		if reqTag := strings.TrimSpace(g.RequiredCoverageTag); reqTag != "" && g.WindowStartAt != "" && g.WindowEndAt != "" {
			wStart, ok1 := kernel.ParseFlexibleTime(g.WindowStartAt, g.Timezone)
			wEnd, ok2 := kernel.ParseFlexibleTime(g.WindowEndAt, g.Timezone)
			if ok1 && ok2 && wEnd.After(wStart) {
				var missingDays []string
				for day := wStart.Truncate(24 * time.Hour); day.Before(wEnd); day = day.Add(24 * time.Hour) {
					covered := false
					for _, ci := range g.Checklist {
						if ci.Status != kernel.ChecklistConfirmed || !strings.EqualFold(strings.TrimSpace(ci.Tag), reqTag) {
							continue
						}
						cs, okS := kernel.ParseFlexibleTime(ci.WindowStartAt, g.Timezone)
						ce, okE := kernel.ParseFlexibleEndTime(ci.WindowEndAt, g.Timezone)
						if okS && okE && !day.Before(cs.Truncate(24*time.Hour)) && !day.After(ce) {
							covered = true
							break
						}
					}
					if !covered {
						missingDays = append(missingDays, day.Format("2006-01-02"))
					}
				}
				if len(missingDays) > 0 {
					dk := fmt.Sprintf("d5:coverage:%s:%s:%s", g.Slug, reqTag, strings.Join(missingDays, ","))
					if !alreadyFired(dk) {
						candidates = append(candidates, candidateEmission{
							detector: "D5:coverage_gap",
							dedupKey: dk,
							item: outbox.OutboxItem{
								SourceSkill:               "pulse",
								Scope:                     g.Scope,
								Tier:                      outbox.TierBriefRollup,
								IncidentKey:               "pulse:coverage:" + g.Slug,
								DeadlineAt:                wStart.UTC().Format(time.RFC3339),
								DeadlineCorroborated:      true,
								RelevantUntil:             wEnd.UTC().Format(time.RFC3339),
								RelevantUntilCorroborated: true,
								Title:                     fmt.Sprintf("Coverage Gap (%s) in %s: %d day(s) uncovered", reqTag, g.Title, len(missingDays)),
								Summary:                   fmt.Sprintf("No confirmed `%s` item covers: %s.", reqTag, strings.Join(missingDays, ", ")),
								Decisions: []outbox.DecisionOption{
									{ID: "handled", Label: "Got It", Kind: outbox.ActionDismissHandled, Recommended: true},
								},
							},
						})
					}
				}
			}
		}
	}

	// --- D6: proposal_ttl_and_expiry ---
	for _, p := range pendingProps {
		if p.ExpiresAt == "" {
			continue
		}
		expAt, pErr := time.Parse(time.RFC3339, p.ExpiresAt)
		if pErr != nil {
			continue
		}
		rem := expAt.Sub(now)
		if rem > 0 && rem <= 2*time.Hour {
			dk := "d6:expiring:" + p.ID
			if !alreadyFired(dk) {
				untrusted := approvals.IsUntrustedProposal(vaultDir, p)
				item := outbox.OutboxItem{
					SourceSkill:               "pulse",
					Scope:                     "approvals",
					Tier:                      outbox.TierInterrupt,
					IncidentKey:               "pulse:proposal:" + p.ID,
					ProposalIDs:               []string{p.ID},
					DeadlineAt:                p.ExpiresAt,
					DeadlineCorroborated:      !untrusted,
					RelevantUntil:             p.ExpiresAt,
					RelevantUntilCorroborated: !untrusted,
					Title:                     fmt.Sprintf("Approval Expiring Soon: %s", p.Summary),
					Summary:                   fmt.Sprintf("Staged proposal `%s` (%s) expires at %s.", p.ID, p.ActionType, p.ExpiresAt),
					Decisions: []outbox.DecisionOption{
						{ID: "approve", Label: "Approve & Execute", Kind: outbox.ActionApproveProposal, ProposalID: p.ID, ProposalSHA: p.SHA256, Recommended: true},
						{ID: "reject", Label: "Reject / Dismiss", Kind: outbox.ActionRejectProposal, ProposalID: p.ID},
					},
				}
				if untrusted {
					item.Tainted = true
					item.Tier = outbox.TierBriefRollup
					item.Connector = strings.TrimSpace(p.TargetConnector)
					item.Account = strings.TrimSpace(p.TargetAccount)
					item.ThreadKey = strings.TrimSpace(p.TargetThreadKey)
					item.SourceConvID = strings.TrimSpace(p.ConversationID)
					item.Title = fmt.Sprintf("Staged Offer Expiring Soon (%s)", p.ActionType)
				}
				candidates = append(candidates, candidateEmission{
					detector: "D6:proposal_ttl",
					dedupKey: dk,
					item:     item,
				})
			}
		}
	}
	for _, rec := range expiredProps {
		dk := "d6:expired:" + rec.Proposal.ID
		if !alreadyFired(dk) {
			untrusted := approvals.IsUntrustedProposal(vaultDir, rec.Proposal)
			item := outbox.OutboxItem{
				SourceSkill: "pulse",
				Scope:       "approvals",
				Tier:        outbox.TierInterrupt,
				IncidentKey: "pulse:proposal:" + rec.Proposal.ID,
				ProposalIDs: []string{rec.Proposal.ID},
				Title:       fmt.Sprintf("Staged Approval Expired Unsent: %s", rec.Proposal.Summary),
				Summary:     fmt.Sprintf("Proposal `%s` (%s) expired at %s without being sent. Re-open a fresh 24h approval card or dismiss if no longer needed.", rec.Proposal.ID, rec.Proposal.ActionType, rec.Timestamp),
				Decisions: []outbox.DecisionOption{
					{ID: "restage", Label: "Re-open Timed-Out Card", Kind: outbox.ActionRestageProposal, ProposalID: rec.Proposal.ID, Recommended: true},
					{ID: "handled", Label: "No Longer Needed — Dismiss", Kind: outbox.ActionDismissHandled},
				},
			}
			if untrusted {
				item.Tainted = true
				item.Tier = outbox.TierBriefRollup
				item.Connector = strings.TrimSpace(rec.Proposal.TargetConnector)
				item.Account = strings.TrimSpace(rec.Proposal.TargetAccount)
				item.ThreadKey = strings.TrimSpace(rec.Proposal.TargetThreadKey)
				item.SourceConvID = strings.TrimSpace(rec.Proposal.ConversationID)
				item.Title = fmt.Sprintf("Staged Offer Expired Unsent (%s)", rec.Proposal.ActionType)
			}
			candidates = append(candidates, candidateEmission{
				detector: "D6:proposal_expired",
				dedupKey: dk,
				item:     item,
			})
		} else {
			rep.SkippedCount++
		}
	}

	// --- D7: waiting_sla_breach (with expired-proposal annotation) ---
	activeWaitIncidents := make(map[string]bool)
	for _, g := range goals {
		if g.Status != "active" || g.IsParked(goals, now) {
			continue
		}
		for _, w := range g.WaitingOn {
			if w.Status != "waiting" {
				continue
			}
			activeWaitIncidents["pulse:wait:"+g.Slug+":"+w.ID] = true
			if w.FollowUpAfter == "" {
				continue
			}
			dueAt, pErr := time.Parse(time.RFC3339, w.FollowUpAfter)
			if pErr != nil || now.Before(dueAt) {
				continue
			}
			if m, muted := MatchWaitMute(muteStore, g.Slug, w.ID, now); muted {
				muteHits[m.Key]++
				rep.SkippedCount++
				continue
			}
			dk := fmt.Sprintf("d7:wait:%s:%s", g.Slug, w.ID)
			if alreadyFired(dk) {
				rep.SkippedCount++
				continue
			}
			tk := w.ThreadKey
			if tk == "" {
				tk = w.ThreadOrSpace
			}
			expNote := ""
			decs := []outbox.DecisionOption{
				{ID: "handled", Label: "Already Followed Up", Kind: outbox.ActionDismissHandled, Recommended: true},
				{ID: "park", Label: "Park 24h", Kind: outbox.ActionParkUntil, GoalSlug: g.Slug, ParkHorizon: "24h"},
			}
			if exp := approvals.FindUnrestagedExpiredOfferForThread(vaultDir, w.Connector, w.Account, tk, 30*24*time.Hour, now); exp != nil {
				expNote = fmt.Sprintf(" Note: prior staged reply `%s` expired unsent on %s.", exp.Proposal.ID, exp.Timestamp)
				decs = append([]outbox.DecisionOption{
					{ID: "restage", Label: "Re-open Expired Reply", Kind: outbox.ActionRestageProposal, ProposalID: exp.Proposal.ID, Recommended: true},
				}, decs...)
				decs[1].Recommended = false
			}
			candidates = append(candidates, candidateEmission{
				detector: "D7:waiting_sla_breach",
				dedupKey: dk,
				item: outbox.OutboxItem{
					SourceSkill:          "pulse",
					Scope:                g.Scope,
					Tier:                 outbox.TierBriefRollup,
					IncidentKey:          "pulse:wait:" + g.Slug + ":" + w.ID,
					DeadlineAt:           w.FollowUpAfter,
					DeadlineCorroborated: true,
					Title:                fmt.Sprintf("Waiting-On SLA Overdue: %s (%s)", w.Counterparty, g.Title),
					Summary:              fmt.Sprintf("Waiting on %s for %q (SLA %s).%s", w.Counterparty, w.Summary, w.FollowUpAfter, expNote),
					Decisions:            decs,
				},
			})
		}
	}

	// --- D8: parked_horizon_wakeup ---
	for _, g := range goals {
		if g.Status != "active" || strings.TrimSpace(g.ParkedUntil) == "" {
			continue
		}
		if g.IsParked(goals, now) {
			continue
		}
		dk := fmt.Sprintf("d8:wakeup:%s:%s", g.Slug, g.ParkedUntil)
		if !alreadyFired(dk) {
			candidates = append(candidates, candidateEmission{
				detector: "D8:parked_horizon_wakeup",
				dedupKey: dk,
				unpark:   g.Slug,
				item: outbox.OutboxItem{
					SourceSkill:   "pulse",
					Scope:         g.Scope,
					Tier:          outbox.TierBriefRollup,
					IncidentKey:   "pulse:wakeup:" + g.Slug,
					Title:         fmt.Sprintf("Parked Goal Resurfaced: %s", g.Title),
					Summary:       fmt.Sprintf("Hold `%s` has elapsed for %q; goal is active again.", g.ParkedUntil, g.Title),
					SuggestedSlug: g.Slug,
					Decisions: []outbox.DecisionOption{
						{ID: "handled", Label: "Acknowledge", Kind: outbox.ActionDismissHandled, Recommended: true},
						{ID: "park", Label: "Park Another 48h", Kind: outbox.ActionParkUntil, GoalSlug: g.Slug, ParkHorizon: "48h"},
					},
				},
			})
		}
	}

	// --- D9: workspace_and_review_pulse (shared dwell + set-based dedup + untainted re-arm) ---
	nextWSCounts := make(map[string]int, len(wsLedger.Entries))
	nextWSFirstSeen := make(map[string]string, len(wsLedger.Entries))
	nextWSIDs := make(map[string][]string, len(wsLedger.Entries))
	clearedIncidents := make(map[string]string)
	var wsKeys []string
	for k := range wsLedger.Entries {
		wsKeys = append(wsKeys, k)
	}
	sort.Strings(wsKeys)
	for _, k := range wsKeys {
		entry := wsLedger.Entries[k]
		var rawNeedIDs []string
		var needTitles []string
		for _, ch := range entry.Status.Changes {
			if ch.NeedsOwner {
				rawNeedIDs = append(rawNeedIDs, ch.ID)
				lbl := ch.ID
				if ch.Title != "" {
					lbl += " (" + ch.Title + ")"
				}
				needTitles = append(needTitles, lbl)
			}
		}
		needIDs := NormalizeSortedChangeIDs(rawNeedIDs)
		needs := len(needIDs)
		nextWSCounts[k] = needs
		if needs == 0 {
			if strings.TrimSpace(entry.Status.Error) == "" {
				clearedIncidents["pulse:ws:"+k] = "condition_cleared"
			}
			continue
		}
		first := strings.TrimSpace(state.WorkspaceFirstNeedsAt[k])
		if first == "" {
			first = nowStr
		}
		nextWSFirstSeen[k] = first
		prevIDs := intersectSortedChangeIDs(state.WorkspaceNeedsIDs[k], needIDs)
		qualifies, _, _ := EvaluateWorkspaceWaiting(k, needs, state, cfg, now)
		if !qualifies {
			if len(prevIDs) > 0 {
				nextWSIDs[k] = prevIDs
			}
			rep.SkippedCount++
			continue
		}
		if HasNewChangeID(needIDs, prevIDs) {
			if m, muted := MatchWorkspaceMute(muteStore, k, entry.CreatedAt, needIDs, now); muted {
				muteHits[m.Key]++
				rep.SkippedCount++
				if len(prevIDs) > 0 {
					nextWSIDs[k] = prevIDs
				}
				continue
			}
			nextWSIDs[k] = needIDs
			candidates = append(candidates, candidateEmission{
				detector:     "D9:workspace_review_pulse",
				dedupKey:     "d9:ws:" + k + ":" + strings.Join(needIDs, ","),
				skipFiredKey: true,
				addOpts:      outbox.AddOptions{UpdateExisting: true, ReArmOnUpdate: true},
				item: outbox.OutboxItem{
					SourceSkill: "pulse",
					Scope:       "engineering",
					Tier:        outbox.TierInterrupt,
					IncidentKey: "pulse:ws:" + k,
					Title:       fmt.Sprintf("Workspace Needs Action (%d): %s", needs, entry.Name),
					Summary:     fmt.Sprintf("Owned workspace `%s` (%s) has %d change(s) waiting on owner: %s.", entry.Name, entry.Provider, needs, strings.Join(needTitles, ", ")),
					Decisions: []outbox.DecisionOption{
						{ID: "handled", Label: "I'm On It — Dismiss", Kind: outbox.ActionDismissHandled, Recommended: true},
						{ID: "park", Label: "Park 4h", Kind: outbox.ActionParkUntil, ParkHorizon: "4h"},
						{ID: "noisy", Label: "Mute Workspace Nudges", Kind: outbox.ActionDismissNoisy},
					},
				},
			})
		} else if len(prevIDs) > 0 {
			nextWSIDs[k] = prevIDs
		}
	}
	for _, dm := range delegateMsgs {
		if !dm.CreatedAt.IsZero() && now.Sub(dm.CreatedAt) < 15*time.Minute {
			continue
		}
		dk := "d9:delegate:" + dm.ID
		if !alreadyFired(dk) {
			candidates = append(candidates, candidateEmission{
				detector: "D9:delegate_queue",
				dedupKey: dk,
				item: outbox.OutboxItem{
					SourceSkill: "pulse",
					Scope:       "delegates",
					Tier:        outbox.TierBriefRollup,
					IncidentKey: "pulse:delegate:" + dm.QueueFile,
					Title:       fmt.Sprintf("Unacked Delegate Item from %s", dm.From),
					Summary:     fmt.Sprintf("Queued delegate message `%s`: %s", dm.ID, dm.Summary),
					Decisions: []outbox.DecisionOption{
						{ID: "handled", Label: "Handled", Kind: outbox.ActionDismissHandled, Recommended: true},
					},
				},
			})
		}
	}

	// --- D10: stale_unsent_draft ---
	activeDraftIncidents := make(map[string]bool, len(draftEntries))
	if draftsVerified {
		for _, dr := range draftEntries {
			if strings.TrimSpace(dr.ID) != "" {
				activeDraftIncidents["pulse:draft:"+strings.TrimSpace(dr.ID)] = true
			}
			updAt, ok := kernel.ParseFlexibleTime(dr.UpdatedAt, "")
			if !ok || now.Sub(updAt) < cfg.StaleDraftAge {
				continue
			}
			dk := "d10:draft:" + dr.ID
			if !alreadyFired(dk) {
				candidates = append(candidates, candidateEmission{
					detector: "D10:stale_unsent_draft",
					dedupKey: dk,
					item: outbox.OutboxItem{
						SourceSkill: "pulse",
						Scope:       "drafts",
						Tier:        outbox.TierIdeasFeed,
						IncidentKey: "pulse:draft:" + dr.ID,
						Title:       fmt.Sprintf("Stale Unsent Draft (%dh old): %s", int(now.Sub(updAt).Hours()), dr.Subject),
						Summary:     fmt.Sprintf("Draft `%s` to %s has been sitting unsent since %s.", dr.ID, dr.Recipient, dr.UpdatedAt),
						Decisions: []outbox.DecisionOption{
							{ID: "handled", Label: "Dismiss", Kind: outbox.ActionDismissHandled, Recommended: true},
						},
					},
				})
			}
		}
	}

	// Phase 3: Emit candidates outside RankPulse, then reconcile & commit state under RankPulse.
	_ = ctx
	for _, cand := range candidates {
		cand.item.Detector = cand.detector
		if !cand.item.Critical && !cand.item.Tainted && cand.detector != "D9:workspace_review_pulse" && cand.detector != "D7:waiting_sla_breach" && IsMutableDetector(cand.detector, cand.item.IncidentKey) {
			if _, mk, mErr := DeriveMuteKeyFromOutbox(cand.detector, cand.item.IncidentKey); mErr == nil {
				if m, muted := MatchKeyMute(muteStore, mk, now); muted {
					muteHits[m.Key]++
					rep.SkippedCount++
					continue
				}
			}
		}
		f := Finding{
			Detector: cand.detector,
			DedupKey: cand.dedupKey,
			Tier:     cand.item.Tier,
			Title:    cand.item.Title,
		}
		if !opts.DryRun {
			added, _, addErr := outbox.AddWithOptions(vaultDir, cand.item, cand.addOpts, now)
			if addErr == nil {
				f.OutboxID = added.ID
				f.Tier = added.Tier
			}
			if cand.unpark != "" {
				_, _ = kernel.UnparkGoal(vaultDir, cand.unpark, now)
			}
			if !cand.skipFiredKey {
				state.FiredKeys[cand.dedupKey] = nowStr
			}
		}
		rep.Findings = append(rep.Findings, f)
		rep.EmittedCount++
	}

	if !opts.DryRun {
		if n, rErr := outbox.ReconcileSettledProposals(vaultDir, now); rErr == nil {
			rep.ClearedCount += n
		}
		if n, cErr := outbox.ExpireClearedPulseItems(vaultDir, clearedIncidents, goalsErr == nil, activeWaitIncidents, draftsVerified, activeDraftIncidents, now); cErr == nil {
			rep.ClearedCount += n
		}
		_ = RecordMuteHits(vaultDir, muteHits, now)
		state.LastRunAt = nowStr
		state.WorkspaceNeedsOwner = nextWSCounts
		state.WorkspaceFirstNeedsAt = nextWSFirstSeen
		state.WorkspaceNeedsIDs = nextWSIDs
		// Prune FiredKeys older than 30 days to keep state.json compact
		for k, v := range state.FiredKeys {
			if ts, pErr := time.Parse(time.RFC3339, v); pErr == nil && now.Sub(ts) > 30*24*time.Hour {
				delete(state.FiredKeys, k)
			}
		}
		if err := saveState(vaultDir, state); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func intersectSortedChangeIDs(prev, current []string) []string {
	if len(prev) == 0 || len(current) == 0 {
		return nil
	}
	curSet := make(map[string]bool, len(current))
	for _, id := range current {
		curSet[strings.TrimSpace(id)] = true
	}
	var out []string
	for _, id := range prev {
		id = strings.TrimSpace(id)
		if id != "" && curSet[id] {
			out = append(out, id)
		}
	}
	return NormalizeSortedChangeIDs(out)
}

func overdueGoalBucket(days int) string {
	switch {
	case days >= 30:
		return "30d"
	case days >= 14:
		return "14d"
	case days >= 7:
		return "7d"
	case days >= 3:
		return "3d"
	default:
		return "1d"
	}
}

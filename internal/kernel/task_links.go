package kernel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	taskLinksSchemaVersion = 2
	maxTaskPins            = 200
	maxTaskSuppress        = 200
	maxRouteLedgerEntries  = 500
	maxReaderSeenEntries   = 500
	maxFiledRules          = 200
	maxCardTaskLinks       = 500
	routeLeaseTTL          = 30 * time.Second

	LinkRelationSpawned = "spawned" // 1:1 dedicated task created by Start task
	LinkRelationRouted  = "routed"  // N:1 existing task receiving Route to task

	LinkStateActive   = "active"   // Live linkage governing In Progress & cascades
	LinkStateSettled  = "settled"  // Terminal historical breadcrumb (shown in Work)
	LinkStateUnlinked = "unlinked" // Owner-severed link (tombstones legacy SourceCardID fallback)
)

// CardTaskLink records one durable, zero-prose relationship between a Needs Me card and a Layer-1 task.
// Strictly omits card Title, Summary, PrepSummary, Evidence, and route notes (RFC-0046 §3.1, RT-1 / MC-7).
type CardTaskLink struct {
	CardID        string `json:"cardId"`                  // outbox ID | "wait:<goal>:<id>" | "ws:<key>"
	CardKind      string `json:"cardKind"`                // "ask" | "wait" | "workspace"
	TaskSlug      string `json:"taskSlug"`                // owning Layer-1 ActiveTask.TaskSlug
	Relation      string `json:"relation"`                // "spawned" | "routed"
	CardContentAt string `json:"cardContentAt,omitempty"` // RFC3339 outbox.InboundContentAt watermark at spawn/last sync
	CardStateSig  string `json:"cardStateSig,omitempty"`  // 12-hex SHA-256 of sorted NeedsOwner IDs for ws: cards
	State         string `json:"state"`                   // "active" | "settled" | "unlinked"
	CreatedAt     string `json:"createdAt"`               // RFC3339 UTC
	UpdatedAt     string `json:"updatedAt"`               // RFC3339 UTC
	SettledBy     string `json:"settledBy,omitempty"`     // task_completed | task_archived | sidebar_archived | sidebar_archived_idle | card_resolved | tier0_corroborated | compact_dormant | compact_dormant_idle | routed_to_task | unlinked
}

// TaskPin maps a canonical Ring-0 anchor (e.g. `thread:<conn>:<24-hex>`) to a single untainted work task.
type TaskPin struct {
	TaskSlug string `json:"taskSlug"`
	At       string `json:"at"`
}

// TaskSuppress records a reversible owner dismissal of an `(anchor, taskSlug)` routing suggestion.
type TaskSuppress struct {
	Anchor   string `json:"anchor"`
	TaskSlug string `json:"taskSlug"`
	At       string `json:"at"`
}

// RouteEntry records one two-phase delivery attempt keyed by (ItemID, ItemRevision, TaskSlug).
type RouteEntry struct {
	ItemID       string `json:"itemId"`
	ItemRevision int    `json:"itemRevision"`
	TaskSlug     string `json:"taskSlug"`
	Status       string `json:"status"` // pending | accepted | failed | unknown_delivery | aborted_taint_race
	At           string `json:"at"`
	UpdatedAt    string `json:"updatedAt,omitempty"`
	LeaseUntil   string `json:"leaseUntil,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ReaderSeenEntry monotonically tracks the latest item revision delivered to/seen by a side reader.
type ReaderSeenEntry struct {
	LastSeenRev int    `json:"lastSeenRev"`
	At          string `json:"at"`
}

// FiledRule folds matching LATER rollups into a task's Work-tab Updates (N) drawer until ExpiresAt (Phase C).
type FiledRule struct {
	ID        string `json:"id"`
	Anchor    string `json:"anchor"`
	TaskSlug  string `json:"taskSlug"`
	Label     string `json:"label,omitempty"`
	CreatedAt string `json:"createdAt"`
	ExpiresAt string `json:"expiresAt"`
}

// TaskLinks persists RFC-0040 routing pins, suppressions, two-phase route ledger, readerSeen watermarks,
// TTL-bounded LATER filing rules, and RFC-0046 zero-prose CardTaskLink lifecycle records at
// `<vault>/memory/task_links.json` under `RankTasks = 75`.
type TaskLinks struct {
	SchemaVersion int                        `json:"schemaVersion"`
	Pins          map[string]TaskPin         `json:"pins"`
	Suppress      map[string]TaskSuppress    `json:"suppress"`
	Ledger        []RouteEntry               `json:"ledger"`
	ReaderSeen    map[string]ReaderSeenEntry `json:"readerSeen"`
	FiledRules    []FiledRule                `json:"filedRules,omitempty"`
	Links         []CardTaskLink             `json:"links,omitempty"`
}

func taskLinksPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "task_links.json")
}

func newEmptyTaskLinks() TaskLinks {
	return TaskLinks{
		SchemaVersion: taskLinksSchemaVersion,
		Pins:          make(map[string]TaskPin),
		Suppress:      make(map[string]TaskSuppress),
		ReaderSeen:    make(map[string]ReaderSeenEntry),
	}
}

func loadTaskLinksUnlocked(vaultDir string) (TaskLinks, error) {
	tl := newEmptyTaskLinks()
	raw, err := os.ReadFile(taskLinksPath(vaultDir))
	if err != nil {
		if os.IsNotExist(err) {
			return tl, nil
		}
		return tl, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return tl, nil
	}
	if err := json.Unmarshal(raw, &tl); err != nil {
		return tl, err
	}
	if tl.SchemaVersion < taskLinksSchemaVersion {
		tl.SchemaVersion = taskLinksSchemaVersion
	}
	if tl.Pins == nil {
		tl.Pins = make(map[string]TaskPin)
	}
	if tl.Suppress == nil {
		tl.Suppress = make(map[string]TaskSuppress)
	}
	if tl.ReaderSeen == nil {
		tl.ReaderSeen = make(map[string]ReaderSeenEntry)
	}
	return tl, nil
}

// LoadTaskLinks performs a lock-free read of `<vault>/memory/task_links.json`.
func LoadTaskLinks(vaultDir string) (TaskLinks, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return newEmptyTaskLinks(), nil
	}
	return loadTaskLinksUnlocked(vaultDir)
}

func saveTaskLinksUnlocked(vaultDir string, tl TaskLinks, tasks []ActiveTask, now time.Time) error {
	if tl.SchemaVersion < taskLinksSchemaVersion {
		tl.SchemaVersion = taskLinksSchemaVersion
	}
	pruneTaskLinks(&tl, tasks, now)
	data, err := json.MarshalIndent(tl, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteAtomic(taskLinksPath(vaultDir), append(data, '\n'), 0o600)
}

func pruneTaskLinks(tl *TaskLinks, tasks []ActiveTask, now time.Time) {
	if len(tl.Pins) > maxTaskPins {
		archived := make(map[string]bool)
		for _, t := range tasks {
			st := t.EffectiveStatus(now)
			if st == "archived" || st == "completed" || st == "cancelled" {
				archived[t.TaskSlug] = true
			}
		}
		type kv struct {
			k    string
			arch bool
			at   string
		}
		items := make([]kv, 0, len(tl.Pins))
		for k, v := range tl.Pins {
			items = append(items, kv{k: k, arch: archived[v.TaskSlug], at: v.At})
		}
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].arch != items[j].arch {
				return items[i].arch // evict archived first
			}
			if items[i].at != items[j].at {
				return items[i].at < items[j].at // oldest first
			}
			return items[i].k < items[j].k
		})
		for i := 0; i < len(items)-maxTaskPins; i++ {
			delete(tl.Pins, items[i].k)
		}
	}
	if len(tl.Suppress) > maxTaskSuppress {
		type kv struct{ k, at string }
		items := make([]kv, 0, len(tl.Suppress))
		for k, v := range tl.Suppress {
			items = append(items, kv{k: k, at: v.At})
		}
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].at != items[j].at {
				return items[i].at < items[j].at
			}
			return items[i].k < items[j].k
		})
		for i := 0; i < len(items)-maxTaskSuppress; i++ {
			delete(tl.Suppress, items[i].k)
		}
	}
	if len(tl.ReaderSeen) > maxReaderSeenEntries {
		type kv struct{ k, at string }
		items := make([]kv, 0, len(tl.ReaderSeen))
		for k, v := range tl.ReaderSeen {
			items = append(items, kv{k: k, at: v.At})
		}
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].at != items[j].at {
				return items[i].at < items[j].at
			}
			return items[i].k < items[j].k
		})
		for i := 0; i < len(items)-maxReaderSeenEntries; i++ {
			delete(tl.ReaderSeen, items[i].k)
		}
	}
	// Prune ledger never evicting "pending"; evict accepted/failed/aborted before unknown_delivery.
	for len(tl.Ledger) > maxRouteLedgerEntries {
		evictIdx := -1
		for i, e := range tl.Ledger {
			if e.Status != "pending" && e.Status != "unknown_delivery" {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			for i, e := range tl.Ledger {
				if e.Status == "unknown_delivery" {
					evictIdx = i
					break
				}
			}
		}
		if evictIdx < 0 {
			break // all pending; never evict pending
		}
		tl.Ledger = append(tl.Ledger[:evictIdx], tl.Ledger[evictIdx+1:]...)
	}
	// Prune expired filed rules and enforce cap.
	if len(tl.FiledRules) > 0 {
		kept := tl.FiledRules[:0]
		for _, r := range tl.FiledRules {
			if r.ExpiresAt != "" {
				if exp, err := time.Parse(time.RFC3339, r.ExpiresAt); err == nil && !now.Before(exp) {
					continue
				}
			}
			kept = append(kept, r)
		}
		if len(kept) > maxFiledRules {
			kept = kept[len(kept)-maxFiledRules:]
		}
		tl.FiledRules = kept
	}
	// Prune CardTaskLink entries to maxCardTaskLinks, strictly never evicting State == "active".
	if len(tl.Links) > maxCardTaskLinks {
		active := make([]CardTaskLink, 0, len(tl.Links))
		inactive := make([]CardTaskLink, 0, len(tl.Links))
		for _, ln := range tl.Links {
			if ln.State == LinkStateActive {
				active = append(active, ln)
			} else {
				inactive = append(inactive, ln)
			}
		}
		if len(active) >= maxCardTaskLinks {
			tl.Links = active
		} else {
			keepInactive := maxCardTaskLinks - len(active)
			if len(inactive) > keepInactive {
				sort.SliceStable(inactive, func(i, j int) bool {
					if inactive[i].UpdatedAt != inactive[j].UpdatedAt {
						return inactive[i].UpdatedAt < inactive[j].UpdatedAt // oldest first
					}
					if inactive[i].CardID != inactive[j].CardID {
						return inactive[i].CardID < inactive[j].CardID
					}
					return inactive[i].TaskSlug < inactive[j].TaskSlug
				})
				inactive = inactive[len(inactive)-keepInactive:]
			}
			tl.Links = append(active, inactive...)
		}
	}
}

// ReserveRouteOutcome classifies the result of step 2 (`ReserveRoute`).
type ReserveRouteOutcome string

const (
	ReserveReserved        ReserveRouteOutcome = "reserved"
	ReserveAlreadyRouted   ReserveRouteOutcome = "already_routed"
	ReserveInFlight        ReserveRouteOutcome = "in_flight"
	ReserveUnknownDelivery ReserveRouteOutcome = "unknown_delivery"
	ReserveNotEligible     ReserveRouteOutcome = "not_eligible"
)

// ReserveRouteResult holds the outcome and resolved target task of `ReserveRoute`.
type ReserveRouteResult struct {
	Outcome ReserveRouteOutcome
	Target  ActiveTask
	SentAt  string
}

// ReserveRoute atomically re-checks target task eligibility and reserves a 30s `pending`
// ledger entry for (itemID, itemRev, taskSlug) under `RankTasks = 75` (RFC-0040 §3.4 step 2).
func ReserveRoute(vaultDir, itemID string, itemRev int, taskSlug string, forceResend bool, now time.Time) (ReserveRouteResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	itemID = strings.TrimSpace(itemID)
	taskSlug = strings.TrimSpace(taskSlug)
	if itemID == "" || taskSlug == "" || itemRev < 1 {
		return ReserveRouteResult{}, errors.New("task_links: itemID, itemRev>=1, and taskSlug are required")
	}
	var res ReserveRouteResult
	err := withTasksLock(vaultDir, func() error {
		tasks, err := ListTasks(vaultDir)
		if err != nil {
			return err
		}
		knownFD := GetKnownFrontDeskIDSet(vaultDir)
		superseded := make(map[string]bool)
		for _, t := range tasks {
			for _, old := range t.SupersededConversationIDs {
				if s := strings.ToLower(strings.TrimSpace(old)); s != "" {
					superseded[s] = true
				}
			}
		}
		var target ActiveTask
		found := false
		for _, t := range tasks {
			if strings.TrimSpace(t.TaskSlug) != taskSlug {
				continue
			}
			cid := strings.TrimSpace(t.ConversationID)
			st := t.EffectiveStatus(now)
			if t.EffectiveKind() == "task" && (st == "active" || st == "idle") && cid != "" &&
				!t.Ephemeral && strings.TrimSpace(t.FencedAt) == "" &&
				!superseded[strings.ToLower(cid)] && !knownFD[strings.ToLower(cid)] && !knownFD[cid] {
				if _, fenced := IsConversationFenced(vaultDir, cid); !fenced {
					target = t
					found = true
				}
			}
			break
		}
		if !found {
			res = ReserveRouteResult{Outcome: ReserveNotEligible}
			return nil
		}

		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		dirty := false
		for i := len(tl.Ledger) - 1; i >= 0; i-- {
			e := &tl.Ledger[i]
			if e.ItemID != itemID || e.ItemRevision != itemRev || e.TaskSlug != taskSlug {
				continue
			}
			switch e.Status {
			case "pending":
				if lu, pErr := time.Parse(time.RFC3339, e.LeaseUntil); pErr == nil && now.Before(lu) {
					res = ReserveRouteResult{Outcome: ReserveInFlight, Target: target, SentAt: e.At}
					return nil
				}
				// Lease expired: transition to unknown_delivery so we never silently duplicate.
				e.Status = "unknown_delivery"
				e.UpdatedAt = now.Format(time.RFC3339)
				dirty = true
				if !forceResend {
					if err := saveTaskLinksUnlocked(vaultDir, tl, tasks, now); err != nil {
						return err
					}
					res = ReserveRouteResult{Outcome: ReserveUnknownDelivery, Target: target, SentAt: e.At}
					return nil
				}
			case "unknown_delivery":
				if !forceResend {
					res = ReserveRouteResult{Outcome: ReserveUnknownDelivery, Target: target, SentAt: e.At}
					return nil
				}
			case "accepted":
				if !forceResend {
					res = ReserveRouteResult{Outcome: ReserveAlreadyRouted, Target: target, SentAt: e.At}
					return nil
				}
			}
			break
		}
		nowStr := now.Format(time.RFC3339)
		tl.Ledger = append(tl.Ledger, RouteEntry{
			ItemID:       itemID,
			ItemRevision: itemRev,
			TaskSlug:     taskSlug,
			Status:       "pending",
			At:           nowStr,
			UpdatedAt:    nowStr,
			LeaseUntil:   now.Add(routeLeaseTTL).Format(time.RFC3339),
		})
		dirty = true
		if dirty {
			if err := saveTaskLinksUnlocked(vaultDir, tl, tasks, now); err != nil {
				return err
			}
		}
		res = ReserveRouteResult{Outcome: ReserveReserved, Target: target}
		return nil
	})
	return res, err
}

// FinalizeRoute updates the latest ledger entry for (itemID, itemRev, taskSlug) and, when accepted,
// monotonically raises readerSeen and upserts pins[pinAnchor] (when canPin holds) under `RankTasks = 75`.
func FinalizeRoute(vaultDir, itemID string, itemRev int, taskSlug, status, errMsg, readerConvID, pinAnchor string, canPin bool, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowStr := now.Format(time.RFC3339)
	return withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		for i := len(tl.Ledger) - 1; i >= 0; i-- {
			e := &tl.Ledger[i]
			if e.ItemID == itemID && e.ItemRevision == itemRev && e.TaskSlug == taskSlug && e.Status == "pending" {
				e.Status = status
				e.UpdatedAt = nowStr
				e.Error = store.TruncateRunes(strings.TrimSpace(errMsg), 200)
				break
			}
		}
		if status == "accepted" {
			if rc := strings.TrimSpace(readerConvID); rc != "" && itemID != "" {
				key := rc + "|" + itemID
				prev := tl.ReaderSeen[key]
				if itemRev > prev.LastSeenRev {
					tl.ReaderSeen[key] = ReaderSeenEntry{LastSeenRev: itemRev, At: nowStr}
				}
			}
			if canPin && strings.TrimSpace(pinAnchor) != "" && strings.TrimSpace(taskSlug) != "" {
				pa := strings.TrimSpace(pinAnchor)
				tl.Pins[pa] = TaskPin{TaskSlug: taskSlug, At: nowStr}
				delete(tl.Suppress, pa+"|"+taskSlug)
			}
		}
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
}

// UpsertTaskPinNoOverwrite records pins[anchor] = taskSlug under RankTasks = 75 ONLY when no
// existing live (active/idle, non-archived/completed/cancelled/fenced) task already holds pins[anchor]
// (RFC-0042 §3.1). Non-fatal caller semantics: returns (true, nil) if written, (false, nil) if preserved.
func UpsertTaskPinNoOverwrite(vaultDir, anchor, taskSlug string, now time.Time) (bool, error) {
	anchor = strings.TrimSpace(anchor)
	taskSlug = strings.TrimSpace(taskSlug)
	if strings.TrimSpace(vaultDir) == "" || anchor == "" || taskSlug == "" {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowStr := now.Format(time.RFC3339)
	written := false
	err := withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		if existing, ok := tl.Pins[anchor]; ok && strings.TrimSpace(existing.TaskSlug) != "" {
			if existing.TaskSlug == taskSlug {
				return nil
			}
			for _, tk := range tasks {
				if tk.TaskSlug != existing.TaskSlug {
					continue
				}
				st := tk.EffectiveStatus(now)
				if (st == "active" || st == "idle") && !tk.Ephemeral && strings.TrimSpace(tk.FencedAt) == "" && strings.TrimSpace(tk.ConversationID) != "" {
					// Preserve existing live pin without overwriting.
					return nil
				}
			}
		}
		tl.Pins[anchor] = TaskPin{TaskSlug: taskSlug, At: nowStr}
		delete(tl.Suppress, anchor+"|"+taskSlug)
		written = true
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
	return written, err
}

// RecordReaderSeen monotonically raises readerSeen[convID+"|"+itemID].LastSeenRev under `RankTasks = 75`.
func RecordReaderSeen(vaultDir, convID, itemID string, itemRev int, now time.Time) error {
	convID = strings.TrimSpace(convID)
	itemID = strings.TrimSpace(itemID)
	if vaultDir == "" || convID == "" || itemID == "" || itemRev < 1 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		key := convID + "|" + itemID
		if prev, ok := tl.ReaderSeen[key]; ok && prev.LastSeenRev >= itemRev {
			return nil
		}
		tl.ReaderSeen[key] = ReaderSeenEntry{LastSeenRev: itemRev, At: now.UTC().Format(time.RFC3339)}
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
}

// AddSuppress records a reversible suppression for (anchor, taskSlug) and clears a matching pin if it pointed to taskSlug.
func AddSuppress(vaultDir, anchor, taskSlug string, now time.Time) error {
	anchor = strings.TrimSpace(anchor)
	taskSlug = strings.TrimSpace(taskSlug)
	if anchor == "" || taskSlug == "" {
		return errors.New("task_links: anchor and taskSlug are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		tl.Suppress[anchor+"|"+taskSlug] = TaskSuppress{Anchor: anchor, TaskSlug: taskSlug, At: now.UTC().Format(time.RFC3339)}
		if p, ok := tl.Pins[anchor]; ok && p.TaskSlug == taskSlug {
			delete(tl.Pins, anchor)
		}
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
}

// RemoveSuppress deletes a suppression entry for (anchor, taskSlug).
func RemoveSuppress(vaultDir, anchor, taskSlug string, now time.Time) error {
	anchor = strings.TrimSpace(anchor)
	taskSlug = strings.TrimSpace(taskSlug)
	if anchor == "" || taskSlug == "" {
		return errors.New("task_links: anchor and taskSlug are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		delete(tl.Suppress, anchor+"|"+taskSlug)
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
}

// AddFiledRule adds or replaces a TTL-bounded LATER filing rule for (anchor, taskSlug).
func AddFiledRule(vaultDir, anchor, taskSlug, label string, ttl time.Duration, now time.Time) (FiledRule, error) {
	anchor = strings.TrimSpace(anchor)
	taskSlug = strings.TrimSpace(taskSlug)
	if anchor == "" || taskSlug == "" {
		return FiledRule{}, errors.New("task_links: anchor and taskSlug are required")
	}
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	if ttl > 30*24*time.Hour {
		ttl = 30 * 24 * time.Hour
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var out FiledRule
	err := withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		id := "fr-" + store.RandomHex(6)
		kept := tl.FiledRules[:0]
		for _, r := range tl.FiledRules {
			if r.Anchor == anchor {
				continue
			}
			kept = append(kept, r)
		}
		out = FiledRule{
			ID:        id,
			Anchor:    anchor,
			TaskSlug:  taskSlug,
			Label:     store.TruncateRunes(strings.TrimSpace(label), 80),
			CreatedAt: now.UTC().Format(time.RFC3339),
			ExpiresAt: now.UTC().Add(ttl).Format(time.RFC3339),
		}
		tl.FiledRules = append(kept, out)
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
	return out, err
}

// RemoveFiledRule deletes a LATER filing rule by ID or anchor.
func RemoveFiledRule(vaultDir, idOrAnchor string, now time.Time) error {
	key := strings.TrimSpace(idOrAnchor)
	if key == "" {
		return errors.New("task_links: id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		kept := tl.FiledRules[:0]
		for _, r := range tl.FiledRules {
			if r.ID == key || r.Anchor == key {
				continue
			}
			kept = append(kept, r)
		}
		tl.FiledRules = kept
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
}

// InsertOfflineReaderTask atomically inserts a Turn-1 ActiveTask with a unique slug and ReaderFor
// stamp for a fresh manually opened chat consuming a --reader-token (RFC-0040 §3.3 branch #4, R3-D5).
func InsertOfflineReaderTask(vaultDir, convID, kind, shortID, readerFor, itemID string, itemRev int, now time.Time) (ActiveTask, error) {
	convID = strings.TrimSpace(convID)
	kind = strings.ToLower(strings.TrimSpace(kind))
	shortID = strings.TrimSpace(shortID)
	readerFor = strings.TrimSpace(readerFor)
	if convID == "" || kind == "" || readerFor == "" {
		return ActiveTask{}, errors.New("task_links: convID, kind, and readerFor are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var created ActiveTask
	err := withTasksLock(vaultDir, func() error {
		if _, _, _, found := FindTaskAttemptAnywhere(vaultDir, convID); found {
			return fmt.Errorf("conversation %s is already registered as a task; open a fresh, unopened chat to use --reader-token", convID)
		}
		tasks, err := ListTasks(vaultDir)
		if err != nil {
			return err
		}
		for _, t := range tasks {
			if strings.EqualFold(strings.TrimSpace(t.ConversationID), convID) {
				return fmt.Errorf("conversation %s is already registered; open a fresh, unopened chat", convID)
			}
		}
		cleanShort := SanitizeSlug(shortID, 0)
		if cleanShort == "" {
			cleanShort = "item"
		}
		if len(cleanShort) > 24 {
			cleanShort = cleanShort[:24]
		}
		cShort := strings.ToLower(strings.ReplaceAll(convID, "-", ""))
		if len(cShort) > 8 {
			cShort = cShort[:8]
		}
		baseSlug := fmt.Sprintf("reader-%s-%s-%s", SanitizeSlug(kind, 0), cleanShort, cShort)
		slug := baseSlug
		taken := func(s string) bool {
			for _, t := range tasks {
				if t.TaskSlug == s {
					return true
				}
			}
			return false
		}
		for i := 2; taken(slug); i++ {
			slug = fmt.Sprintf("%s-%d", baseSlug, i)
		}
		nowStr := now.UTC().Format(time.RFC3339)
		created = ActiveTask{
			TaskSlug:       slug,
			Title:          SanitizeTaskTitle(fmt.Sprintf("[Task:prepared] Review %s", cleanShort), slug),
			Kind:           "task",
			Scope:          "prepared",
			Tier:           "standard",
			ConversationID: convID,
			CreatedAt:      nowStr,
			LastUpdatedAt:  nowStr,
			LastSummary:    "Quarantined reader session",
			Status:         "active",
			ReaderFor:      readerFor,
		}
		tasks = append(tasks, created)
		if err := saveTasksUnlocked(vaultDir, tasks); err != nil {
			return err
		}
		if itemID != "" && itemRev > 0 {
			if tl, lErr := loadTaskLinksUnlocked(vaultDir); lErr == nil {
				tl.ReaderSeen[convID+"|"+itemID] = ReaderSeenEntry{LastSeenRev: itemRev, At: nowStr}
				_ = saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
			}
		}
		return nil
	})
	return created, err
}

// SanitizeSlug normalizes raw into a lowercase ASCII alphanumeric hyphen-separated slug.
// When maxLen > 0, the result is capped at maxLen bytes with trailing hyphens trimmed.
func SanitizeSlug(raw string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && b.String()[b.Len()-1] != '-' {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if maxLen > 0 && len(s) > maxLen {
		s = strings.TrimRight(s[:maxLen], "-")
	}
	return s
}

// UniqueTaskSlug returns baseSlug when no other conversation holds it in tasks.json,
// otherwise appending an 8-char convID suffix or a monotonic numeric suffix.
func UniqueTaskSlug(vaultDir, baseSlug, convID string) string {
	tasks, err := ListTasks(vaultDir)
	if err != nil {
		return baseSlug
	}
	taken := func(slug string) bool {
		for _, t := range tasks {
			if t.TaskSlug == slug && t.ConversationID != "" && !strings.EqualFold(strings.TrimSpace(t.ConversationID), strings.TrimSpace(convID)) {
				return true
			}
		}
		return false
	}
	if !taken(baseSlug) {
		return baseSlug
	}
	short := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(convID), "-", ""))
	if len(short) > 8 {
		short = short[:8]
	}
	if short != "" {
		if cand := baseSlug + "-" + short; !taken(cand) {
			return cand
		}
	}
	for i := 2; ; i++ {
		if cand := fmt.Sprintf("%s-%d", baseSlug, i); !taken(cand) {
			return cand
		}
	}
}

func inferCardKindFromID(cardID string) string {
	id := strings.TrimSpace(cardID)
	switch {
	case strings.HasPrefix(id, "wait:"):
		return "wait"
	case strings.HasPrefix(id, "ws:"):
		return "workspace"
	default:
		return "ask"
	}
}

func normalizeCardTaskLink(link CardTaskLink, now time.Time) (CardTaskLink, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	link.CardID = strings.TrimSpace(link.CardID)
	link.TaskSlug = strings.TrimSpace(link.TaskSlug)
	if link.CardID == "" || link.TaskSlug == "" {
		return CardTaskLink{}, errors.New("task_links: cardId and taskSlug are required")
	}
	link.CardKind = strings.ToLower(strings.TrimSpace(link.CardKind))
	if link.CardKind == "" {
		link.CardKind = inferCardKindFromID(link.CardID)
	}
	link.Relation = strings.ToLower(strings.TrimSpace(link.Relation))
	if link.Relation != LinkRelationSpawned && link.Relation != LinkRelationRouted {
		return CardTaskLink{}, fmt.Errorf("task_links: invalid relation %q", link.Relation)
	}
	link.State = strings.ToLower(strings.TrimSpace(link.State))
	if link.State == "" {
		link.State = LinkStateActive
	}
	if link.State != LinkStateActive && link.State != LinkStateSettled && link.State != LinkStateUnlinked {
		return CardTaskLink{}, fmt.Errorf("task_links: invalid state %q", link.State)
	}
	link.CardContentAt = strings.TrimSpace(link.CardContentAt)
	link.CardStateSig = strings.TrimSpace(link.CardStateSig)
	link.SettledBy = strings.TrimSpace(link.SettledBy)
	if link.State == LinkStateActive {
		link.SettledBy = ""
	}
	if strings.TrimSpace(link.CreatedAt) == "" {
		link.CreatedAt = nowStr
	}
	link.UpdatedAt = nowStr
	return link, nil
}

func upsertCardTaskLinkUnlocked(tl *TaskLinks, link CardTaskLink, now time.Time) (CardTaskLink, error) {
	norm, err := normalizeCardTaskLink(link, now)
	if err != nil {
		return CardTaskLink{}, err
	}
	for i := range tl.Links {
		if tl.Links[i].CardID == norm.CardID && tl.Links[i].TaskSlug == norm.TaskSlug {
			if strings.TrimSpace(tl.Links[i].CreatedAt) != "" {
				norm.CreatedAt = tl.Links[i].CreatedAt
			}
			tl.Links[i] = norm
			return norm, nil
		}
	}
	tl.Links = append(tl.Links, norm)
	return norm, nil
}

// FindCardTaskLink returns the stored CardTaskLink for (cardID, taskSlug), if any.
func (tl TaskLinks) FindCardTaskLink(cardID, taskSlug string) (CardTaskLink, bool) {
	cid := strings.TrimSpace(cardID)
	slug := strings.TrimSpace(taskSlug)
	if cid == "" || slug == "" {
		return CardTaskLink{}, false
	}
	for i := len(tl.Links) - 1; i >= 0; i-- {
		if tl.Links[i].CardID == cid && tl.Links[i].TaskSlug == slug {
			return tl.Links[i], true
		}
	}
	return CardTaskLink{}, false
}

// IsCardTaskUnlinked reports whether (cardID, taskSlug) carries an explicit owner "unlinked" tombstone.
func (tl TaskLinks) IsCardTaskUnlinked(cardID, taskSlug string) bool {
	ln, ok := tl.FindCardTaskLink(cardID, taskSlug)
	return ok && ln.State == LinkStateUnlinked
}

// IsCardTaskTombstoned reports whether an explicit non-active ("unlinked" or "settled") or non-spawned
// CardTaskLink row supersedes the legacy ActiveTask.SourceCardID fallback for (cardID, taskSlug).
func (tl TaskLinks) IsCardTaskTombstoned(cardID, taskSlug string) bool {
	ln, ok := tl.FindCardTaskLink(cardID, taskSlug)
	if !ok {
		return false
	}
	return ln.State != LinkStateActive || ln.Relation != LinkRelationSpawned
}

// CardLinksForCard returns all stored CardTaskLink entries for cardID.
func (tl TaskLinks) CardLinksForCard(cardID string) []CardTaskLink {
	cid := strings.TrimSpace(cardID)
	if cid == "" {
		return nil
	}
	var out []CardTaskLink
	for _, ln := range tl.Links {
		if ln.CardID == cid {
			out = append(out, ln)
		}
	}
	return out
}

// CardLinksForTask returns all stored CardTaskLink entries for taskSlug.
func (tl TaskLinks) CardLinksForTask(taskSlug string) []CardTaskLink {
	slug := strings.TrimSpace(taskSlug)
	if slug == "" {
		return nil
	}
	var out []CardTaskLink
	for _, ln := range tl.Links {
		if ln.TaskSlug == slug {
			out = append(out, ln)
		}
	}
	return out
}

// UpsertCardTaskLink atomically inserts or updates a zero-prose CardTaskLink under RankTasks = 75.
func UpsertCardTaskLink(vaultDir string, link CardTaskLink, now time.Time) (CardTaskLink, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return CardTaskLink{}, errors.New("task_links: vaultDir is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var saved CardTaskLink
	err := withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		saved, err = upsertCardTaskLinkUnlocked(&tl, link, now)
		if err != nil {
			return err
		}
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
	return saved, err
}

// SettleCardTaskLinksForTask atomically transitions all active CardTaskLink entries for taskSlug
// to State = "settled" with settledBy under RankTasks = 75.
func SettleCardTaskLinksForTask(vaultDir, taskSlug, settledBy string, now time.Time) (int, error) {
	slug := strings.TrimSpace(taskSlug)
	settledBy = strings.TrimSpace(settledBy)
	if strings.TrimSpace(vaultDir) == "" || slug == "" {
		return 0, errors.New("task_links: vaultDir and taskSlug are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	updated := 0
	err := withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		for i := range tl.Links {
			if tl.Links[i].TaskSlug == slug && tl.Links[i].State == LinkStateActive {
				tl.Links[i].State = LinkStateSettled
				tl.Links[i].SettledBy = settledBy
				tl.Links[i].UpdatedAt = nowStr
				updated++
			}
		}
		if updated == 0 {
			return nil
		}
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
	return updated, err
}

// SettleCardTaskLinksForCard atomically transitions all active CardTaskLink entries for cardID
// (optionally filtered by relationFilter when non-empty) to State = "settled" under RankTasks = 75.
func SettleCardTaskLinksForCard(vaultDir, cardID, settledBy, relationFilter string, now time.Time) (int, error) {
	cid := strings.TrimSpace(cardID)
	settledBy = strings.TrimSpace(settledBy)
	rel := strings.ToLower(strings.TrimSpace(relationFilter))
	if strings.TrimSpace(vaultDir) == "" || cid == "" {
		return 0, errors.New("task_links: vaultDir and cardID are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	updated := 0
	err := withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		for i := range tl.Links {
			if tl.Links[i].CardID != cid || tl.Links[i].State != LinkStateActive {
				continue
			}
			if rel != "" && tl.Links[i].Relation != rel {
				continue
			}
			tl.Links[i].State = LinkStateSettled
			tl.Links[i].SettledBy = settledBy
			tl.Links[i].UpdatedAt = nowStr
			updated++
		}
		if updated == 0 {
			return nil
		}
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
	return updated, err
}

// UnlinkCardTask atomically marks (cardID, taskSlug) — or, when taskSlug is empty, all active
// spawned links and legacy SourceCardID tasks for cardID — as State = "unlinked" under RankTasks = 75.
// Inserts an explicit "unlinked" tombstone when no row existed yet for a legacy SourceCardID task.
func UnlinkCardTask(vaultDir, cardID, taskSlug string, now time.Time) (bool, error) {
	cid := strings.TrimSpace(cardID)
	slug := strings.TrimSpace(taskSlug)
	if strings.TrimSpace(vaultDir) == "" || cid == "" {
		return false, errors.New("task_links: vaultDir and cardID are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	changed := false
	err := withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		seenSlug := make(map[string]bool)
		for i := range tl.Links {
			if tl.Links[i].CardID != cid {
				continue
			}
			if slug != "" && tl.Links[i].TaskSlug != slug {
				continue
			}
			if slug == "" && tl.Links[i].Relation != LinkRelationSpawned {
				continue
			}
			seenSlug[tl.Links[i].TaskSlug] = true
			if tl.Links[i].State != LinkStateUnlinked || tl.Links[i].SettledBy != "unlinked" {
				tl.Links[i].State = LinkStateUnlinked
				tl.Links[i].SettledBy = "unlinked"
				tl.Links[i].UpdatedAt = nowStr
				changed = true
			}
		}
		if slug != "" {
			if !seenSlug[slug] {
				if _, uErr := upsertCardTaskLinkUnlocked(&tl, CardTaskLink{
					CardID:    cid,
					CardKind:  inferCardKindFromID(cid),
					TaskSlug:  slug,
					Relation:  LinkRelationSpawned,
					State:     LinkStateUnlinked,
					SettledBy: "unlinked",
				}, now); uErr != nil {
					return uErr
				}
				changed = true
			}
		} else {
			for _, tk := range tasks {
				if strings.TrimSpace(tk.SourceCardID) != cid {
					continue
				}
				tkSlug := strings.TrimSpace(tk.TaskSlug)
				if tkSlug == "" || seenSlug[tkSlug] {
					continue
				}
				if _, uErr := upsertCardTaskLinkUnlocked(&tl, CardTaskLink{
					CardID:    cid,
					CardKind:  inferCardKindFromID(cid),
					TaskSlug:  tkSlug,
					Relation:  LinkRelationSpawned,
					State:     LinkStateUnlinked,
					SettledBy: "unlinked",
				}, now); uErr != nil {
					return uErr
				}
				seenSlug[tkSlug] = true
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
	})
	return changed, err
}

// BumpCardTaskLinkContentAt updates CardContentAt and/or CardStateSig on an active spawned link
// (materializing an untombstoned legacy SourceCardID task if needed) under RankTasks = 75.
// Returns (true, nil) when an active spawned link was updated, or (false, nil) when no active
// spawned link exists for (cardID, taskSlug).
func BumpCardTaskLinkContentAt(vaultDir, cardID, taskSlug, cardContentAt, cardStateSig string, now time.Time) (bool, error) {
	cid := strings.TrimSpace(cardID)
	slug := strings.TrimSpace(taskSlug)
	cardContentAt = strings.TrimSpace(cardContentAt)
	cardStateSig = strings.TrimSpace(cardStateSig)
	if strings.TrimSpace(vaultDir) == "" || cid == "" || slug == "" {
		return false, errors.New("task_links: vaultDir, cardID, and taskSlug are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	bumped := false
	err := withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		for i := range tl.Links {
			if tl.Links[i].CardID == cid && tl.Links[i].TaskSlug == slug {
				if tl.Links[i].Relation != LinkRelationSpawned || tl.Links[i].State != LinkStateActive {
					return nil
				}
				if inTS, okIn := store.ParseRFC3339(cardContentAt); okIn {
					if curTS, okCur := store.ParseRFC3339(tl.Links[i].CardContentAt); !okCur || inTS.After(curTS) {
						tl.Links[i].CardContentAt = cardContentAt
					}
				}
				if cardStateSig != "" {
					tl.Links[i].CardStateSig = cardStateSig
				}
				tl.Links[i].UpdatedAt = nowStr
				bumped = true
				return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
			}
		}
		// Materialize untombstoned legacy ActiveTask.SourceCardID match when task is still live.
		for _, tk := range tasks {
			if strings.TrimSpace(tk.TaskSlug) != slug || strings.TrimSpace(tk.SourceCardID) != cid {
				continue
			}
			st := tk.EffectiveStatus(now)
			if st != "active" && st != "idle" {
				return nil
			}
			if _, uErr := upsertCardTaskLinkUnlocked(&tl, CardTaskLink{
				CardID:        cid,
				CardKind:      inferCardKindFromID(cid),
				TaskSlug:      slug,
				Relation:      LinkRelationSpawned,
				CardContentAt: cardContentAt,
				CardStateSig:  cardStateSig,
				State:         LinkStateActive,
				CreatedAt:     tk.CreatedAt,
			}, now); uErr != nil {
				return uErr
			}
			bumped = true
			return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
		}
		return nil
	})
	return bumped, err
}

// ReopenCardTaskLink restores a settled spawned CardTaskLink back to State = "active" under RankTasks = 75
// (used by UndoCardTaskResolution, RFC-0046 §5.3 Step 4). Refuses to reopen "unlinked" tombstones or
// non-spawned links.
func ReopenCardTaskLink(vaultDir, cardID, taskSlug, cardContentAt string, now time.Time) (bool, error) {
	cid := strings.TrimSpace(cardID)
	slug := strings.TrimSpace(taskSlug)
	cardContentAt = strings.TrimSpace(cardContentAt)
	if strings.TrimSpace(vaultDir) == "" || cid == "" || slug == "" {
		return false, errors.New("task_links: vaultDir, cardID, and taskSlug are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	reopened := false
	err := withTasksLock(vaultDir, func() error {
		tasks, _ := ListTasks(vaultDir)
		tl, err := loadTaskLinksUnlocked(vaultDir)
		if err != nil {
			return err
		}
		for i := range tl.Links {
			if tl.Links[i].CardID == cid && tl.Links[i].TaskSlug == slug {
				if tl.Links[i].Relation != LinkRelationSpawned || tl.Links[i].State != LinkStateSettled {
					return nil
				}
				tl.Links[i].State = LinkStateActive
				tl.Links[i].SettledBy = ""
				if inTS, okIn := store.ParseRFC3339(cardContentAt); okIn {
					if curTS, okCur := store.ParseRFC3339(tl.Links[i].CardContentAt); !okCur || inTS.After(curTS) {
						tl.Links[i].CardContentAt = cardContentAt
					}
				}
				tl.Links[i].UpdatedAt = nowStr
				reopened = true
				return saveTaskLinksUnlocked(vaultDir, tl, tasks, now)
			}
		}
		return nil
	})
	return reopened, err
}

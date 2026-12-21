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
	taskLinksSchemaVersion = 1
	maxTaskPins            = 200
	maxTaskSuppress        = 200
	maxRouteLedgerEntries  = 500
	maxReaderSeenEntries   = 500
	maxFiledRules          = 200
	routeLeaseTTL          = 30 * time.Second
)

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
// and TTL-bounded LATER filing rules at `<vault>/memory/task_links.json` under `RankTasks = 75`.
type TaskLinks struct {
	SchemaVersion int                        `json:"schemaVersion"`
	Pins          map[string]TaskPin         `json:"pins"`
	Suppress      map[string]TaskSuppress    `json:"suppress"`
	Ledger        []RouteEntry               `json:"ledger"`
	ReaderSeen    map[string]ReaderSeenEntry `json:"readerSeen"`
	FiledRules    []FiledRule                `json:"filedRules,omitempty"`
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
	if tl.SchemaVersion == 0 {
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

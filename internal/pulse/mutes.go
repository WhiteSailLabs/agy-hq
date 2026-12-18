package pulse

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

// Mute TTL caps and bounds (RFC-0039 §5.4).
const (
	MuteKindMute       = "mute"
	MuteKindSnooze     = "snooze"
	DefaultMuteTTL     = 7 * 24 * time.Hour
	MaxEntityMuteTTL   = 30 * 24 * time.Hour
	MaxWildcardMuteTTL = 7 * 24 * time.Hour
	MaxMutedChangeIDs  = 50
)

var (
	reValidMuteKey = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/\-\*]{1,180}$`)
)

// Mute records a deterministic, TTL-bounded, human-initiated mute or derived-row snooze
// stored in <vault>/memory/pulse/mutes.json under the shared RankPulse = 32 lock.
type Mute struct {
	Key                string   `json:"key"`
	Detector           string   `json:"detector,omitempty"`
	Kind               string   `json:"kind"` // mute | snooze
	Label              string   `json:"label,omitempty"`
	CreatedAt          string   `json:"createdAt"`
	Until              string   `json:"until"`
	WakeOnSetChange    bool     `json:"wakeOnSetChange,omitempty"`
	MutedChangeIDs     []string `json:"mutedChangeIds,omitempty"`
	WorkspaceCreatedAt string   `json:"workspaceCreatedAt,omitempty"`
	CreatedBy          string   `json:"createdBy,omitempty"`
	SourceItemID       string   `json:"sourceItemId,omitempty"`
	HitCount           int      `json:"hitCount,omitempty"`
	LastHitAt          string   `json:"lastHitAt,omitempty"`
}

// MuteStore persists active pulse mutes and derived snoozes.
type MuteStore struct {
	SchemaVersion int    `json:"schemaVersion"`
	Mutes         []Mute `json:"mutes,omitempty"`
}

func mutesPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "pulse", "mutes.json")
}

func readMutesUnlocked(vaultDir string) (MuteStore, error) {
	return store.ReadJSONOrDefault(mutesPath(vaultDir), func() MuteStore {
		return MuteStore{SchemaVersion: 1}
	})
}

// LoadStateAndMutes reads state.json and mutes.json in a single RankPulse = 32 lock acquisition (RFC-0039 M11).
func LoadStateAndMutes(vaultDir string) (State, MuteStore, error) {
	var st State
	var ms MuteStore
	err := store.With(context.Background(), store.RankPulse, stateLockPath(vaultDir), func(_ context.Context) error {
		var rErr error
		st, rErr = readStateUnlocked(vaultDir)
		if rErr != nil {
			return rErr
		}
		ms, rErr = readMutesUnlocked(vaultDir)
		return rErr
	})
	return st, ms, err
}

// LoadMutes reads <vault>/memory/pulse/mutes.json under RankPulse = 32.
func LoadMutes(vaultDir string) (MuteStore, error) {
	var ms MuteStore
	err := store.With(context.Background(), store.RankPulse, stateLockPath(vaultDir), func(_ context.Context) error {
		var rErr error
		ms, rErr = readMutesUnlocked(vaultDir)
		return rErr
	})
	return ms, err
}

// IsMuteActive reports whether m has not expired at `now`.
func (m Mute) IsMuteActive(now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	until, err := time.Parse(time.RFC3339, strings.TrimSpace(m.Until))
	if err != nil {
		return false
	}
	return now.Before(until)
}

// IsWildcardKey reports whether a mute key ends with `:*`.
func IsWildcardKey(key string) bool {
	return strings.HasSuffix(strings.TrimSpace(key), ":*")
}

// IsMutableDetector reports whether a detector is eligible for deterministic muting (never D6).
func IsMutableDetector(detector, key string) bool {
	d := strings.ToLower(strings.TrimSpace(detector))
	k := strings.ToLower(strings.TrimSpace(key))
	if strings.HasPrefix(d, "d6:") || strings.HasPrefix(k, "d6:") || strings.HasPrefix(k, "pulse:proposal:") {
		return false
	}
	return true
}

// NormalizeSortedChangeIDs trims, deduplicates, sorts, and caps change IDs to MaxMutedChangeIDs.
func NormalizeSortedChangeIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	if len(out) > MaxMutedChangeIDs {
		out = out[:MaxMutedChangeIDs]
	}
	return out
}

// HasNewChangeID reports whether `current` is NOT a subset of `muted` (`current ⊄ muted`, RFC-0039 M11).
func HasNewChangeID(current, muted []string) bool {
	if len(current) == 0 {
		return false
	}
	set := make(map[string]bool, len(muted))
	for _, id := range muted {
		set[strings.TrimSpace(id)] = true
	}
	for _, id := range current {
		id = strings.TrimSpace(id)
		if id != "" && !set[id] {
			return true
		}
	}
	return false
}

// ValidateDerivedMuteKey validates and normalizes a derived mute key (`d9:ws:<k>`, `d9:ws:*`, `d7:wait:<g>:<w>`).
func ValidateDerivedMuteKey(detector, key string) (string, string, error) {
	k := strings.TrimSpace(key)
	d := strings.TrimSpace(detector)
	if !reValidMuteKey.MatchString(k) {
		return "", "", fmt.Errorf("invalid mute key %q", key)
	}
	if !IsMutableDetector(d, k) {
		return "", "", fmt.Errorf("detector %q is not mutable", detector)
	}
	if strings.HasPrefix(k, "d9:ws:") {
		if len(k) <= len("d9:ws:") {
			return "", "", fmt.Errorf("workspace mute key %q missing workspace identifier", k)
		}
		if d == "" {
			d = "D9:workspace_review_pulse"
		}
		return d, k, nil
	}
	if strings.HasPrefix(k, "d7:wait:") {
		rest := strings.TrimPrefix(k, "d7:wait:")
		g, w, ok := strings.Cut(rest, ":")
		if !ok || strings.TrimSpace(g) == "" || strings.TrimSpace(w) == "" {
			return "", "", fmt.Errorf("wait mute key %q must be d7:wait:<goal>:<waitId>", k)
		}
		if d == "" {
			d = "D7:waiting_sla_breach"
		}
		return d, k, nil
	}
	return d, k, nil
}

// DeriveMuteKeyFromOutbox constructs a Ring-0 mute key from a pulse item's Detector and IncidentKey.
func DeriveMuteKeyFromOutbox(detector, incidentKey string) (string, string, error) {
	inc := strings.TrimSpace(incidentKey)
	det := strings.TrimSpace(detector)
	if !IsMutableDetector(det, inc) {
		return "", "", fmt.Errorf("item is not mutable")
	}
	if strings.HasPrefix(inc, "pulse:ws:") {
		wsKey := strings.TrimPrefix(inc, "pulse:ws:")
		return ValidateDerivedMuteKey("D9:workspace_review_pulse", "d9:ws:"+wsKey)
	}
	if strings.HasPrefix(inc, "pulse:wait:") {
		rest := strings.TrimPrefix(inc, "pulse:wait:")
		return ValidateDerivedMuteKey("D7:waiting_sla_breach", "d7:wait:"+rest)
	}
	if det != "" && inc != "" {
		k := strings.ToLower(strings.ReplaceAll(det, " ", "_")) + ":" + inc
		return ValidateDerivedMuteKey(det, k)
	}
	return "", "", fmt.Errorf("item lacks a deterministic mute key")
}

// AddMute validates, clamps TTL, prunes expired entries, and upserts a Mute under RankPulse = 32.
func AddMute(vaultDir string, m Mute, ttl time.Duration, now time.Time) (Mute, error) {
	if now.IsZero() {
		now = time.Now()
	}
	det, key, err := ValidateDerivedMuteKey(m.Detector, m.Key)
	if err != nil {
		return Mute{}, err
	}
	kind := strings.ToLower(strings.TrimSpace(m.Kind))
	if kind == "" {
		kind = MuteKindMute
	}
	if kind != MuteKindMute && kind != MuteKindSnooze {
		return Mute{}, fmt.Errorf("unsupported mute kind %q", m.Kind)
	}
	if ttl <= 0 {
		if m.Until != "" {
			if u, pErr := time.Parse(time.RFC3339, strings.TrimSpace(m.Until)); pErr == nil {
				ttl = u.Sub(now)
			}
		}
		if ttl <= 0 {
			if kind == MuteKindSnooze {
				ttl = 4 * time.Hour
			} else {
				ttl = DefaultMuteTTL
			}
		}
	}
	maxTTL := MaxEntityMuteTTL
	if IsWildcardKey(key) {
		maxTTL = MaxWildcardMuteTTL
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}
	nowStr := now.UTC().Format(time.RFC3339)
	entry := Mute{
		Key:                key,
		Detector:           det,
		Kind:               kind,
		Label:              store.TruncateRunes(strings.TrimSpace(m.Label), 120),
		CreatedAt:          nowStr,
		Until:              now.Add(ttl).UTC().Format(time.RFC3339),
		WakeOnSetChange:    m.WakeOnSetChange,
		MutedChangeIDs:     NormalizeSortedChangeIDs(m.MutedChangeIDs),
		WorkspaceCreatedAt: strings.TrimSpace(m.WorkspaceCreatedAt),
		CreatedBy:          strings.TrimSpace(m.CreatedBy),
		SourceItemID:       strings.TrimSpace(m.SourceItemID),
	}
	if entry.Label == "" {
		entry.Label = key
	}
	err = store.With(context.Background(), store.RankPulse, stateLockPath(vaultDir), func(_ context.Context) error {
		ms, rErr := readMutesUnlocked(vaultDir)
		if rErr != nil {
			return rErr
		}
		var kept []Mute
		for _, existing := range ms.Mutes {
			if !existing.IsMuteActive(now) {
				continue
			}
			if existing.Key == entry.Key {
				continue
			}
			kept = append(kept, existing)
		}
		kept = append(kept, entry)
		ms.SchemaVersion = 1
		ms.Mutes = kept
		return store.WriteJSONAtomic(mutesPath(vaultDir), ms, 0o600)
	})
	return entry, err
}

// RemoveMute removes a mute by exact key under RankPulse = 32. Returns true if removed.
func RemoveMute(vaultDir, key string, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now()
	}
	target := strings.TrimSpace(key)
	if target == "" {
		return false, fmt.Errorf("mute key is required")
	}
	removed := false
	err := store.With(context.Background(), store.RankPulse, stateLockPath(vaultDir), func(_ context.Context) error {
		ms, rErr := readMutesUnlocked(vaultDir)
		if rErr != nil {
			return rErr
		}
		var kept []Mute
		for _, existing := range ms.Mutes {
			if existing.Key == target {
				removed = true
				continue
			}
			if !existing.IsMuteActive(now) {
				continue
			}
			kept = append(kept, existing)
		}
		ms.SchemaVersion = 1
		ms.Mutes = kept
		return store.WriteJSONAtomic(mutesPath(vaultDir), ms, 0o600)
	})
	return removed, err
}

// ActiveMutes returns non-expired mutes sorted by Until ascending (pure read, zero writes).
func ActiveMutes(ms MuteStore, now time.Time) []Mute {
	if now.IsZero() {
		now = time.Now()
	}
	var out []Mute
	for _, m := range ms.Mutes {
		if m.IsMuteActive(now) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Until != out[j].Until {
			return out[i].Until < out[j].Until
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// MatchWorkspaceMute checks whether a D9 workspace row is currently muted or snoozed (pure, zero writes).
// Respects workspaceCreatedAt binding (delete-and-recreate clears mute) and wakeOnSetChange (`current ⊄ muted`).
func MatchWorkspaceMute(ms MuteStore, wsKey, wsCreatedAt string, currentNeedIDs []string, now time.Time) (Mute, bool) {
	exactKey := "d9:ws:" + strings.TrimSpace(wsKey)
	wsCreated := strings.TrimSpace(wsCreatedAt)
	for _, m := range ms.Mutes {
		if !m.IsMuteActive(now) {
			continue
		}
		if m.Key != exactKey && m.Key != "d9:ws:*" {
			continue
		}
		if m.Key == exactKey && m.WorkspaceCreatedAt != "" && wsCreated != "" && m.WorkspaceCreatedAt != wsCreated {
			continue
		}
		if m.WakeOnSetChange && HasNewChangeID(currentNeedIDs, m.MutedChangeIDs) {
			continue
		}
		return m, true
	}
	return Mute{}, false
}

// MatchWaitMute checks whether a D7 waiting-on row is currently muted or snoozed (pure, zero writes).
func MatchWaitMute(ms MuteStore, goalSlug, waitID string, now time.Time) (Mute, bool) {
	exactKey := "d7:wait:" + strings.TrimSpace(goalSlug) + ":" + strings.TrimSpace(waitID)
	for _, m := range ms.Mutes {
		if m.IsMuteActive(now) && m.Key == exactKey {
			return m, true
		}
	}
	return Mute{}, false
}

// MatchKeyMute checks whether an exact key is muted (pure, zero writes).
func MatchKeyMute(ms MuteStore, key string, now time.Time) (Mute, bool) {
	k := strings.TrimSpace(key)
	for _, m := range ms.Mutes {
		if m.IsMuteActive(now) && m.Key == k {
			return m, true
		}
	}
	return Mute{}, false
}

// RecordMuteHits increments hitCount and lastHitAt for matched mute keys under RankPulse = 32.
// Must be called ONLY during pulse ticks — never on GET /api/state (RFC-0039 M11).
func RecordMuteHits(vaultDir string, hitCounts map[string]int, now time.Time) error {
	if len(hitCounts) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	return store.With(context.Background(), store.RankPulse, stateLockPath(vaultDir), func(_ context.Context) error {
		ms, rErr := readMutesUnlocked(vaultDir)
		if rErr != nil {
			return rErr
		}
		dirty := false
		for i := range ms.Mutes {
			if delta := hitCounts[ms.Mutes[i].Key]; delta > 0 {
				ms.Mutes[i].HitCount += delta
				ms.Mutes[i].LastHitAt = nowStr
				dirty = true
			}
		}
		if !dirty {
			return nil
		}
		ms.SchemaVersion = 1
		return store.WriteJSONAtomic(mutesPath(vaultDir), ms, 0o600)
	})
}

// EvaluateWorkspaceWaiting is the shared D9 dwell predicate used by both pulse.RunPrecheck and needsme (RFC-0039 M8).
// When cfg.WorkspaceNeedsDwell <= 0, qualifies immediately for any needsOwner > 0.
func EvaluateWorkspaceWaiting(wsKey string, needsOwner int, state State, cfg Config, now time.Time) (qualifies bool, firstSeen time.Time, elapsed time.Duration) {
	if needsOwner <= 0 {
		return false, time.Time{}, 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	if raw := strings.TrimSpace(state.WorkspaceFirstNeedsAt[strings.TrimSpace(wsKey)]); raw != "" {
		if ts, err := time.Parse(time.RFC3339, raw); err == nil {
			firstSeen = ts
			elapsed = now.Sub(ts)
			if elapsed < 0 {
				elapsed = 0
			}
		}
	}
	if cfg.WorkspaceNeedsDwell <= 0 {
		return true, firstSeen, elapsed
	}
	if !firstSeen.IsZero() && elapsed >= cfg.WorkspaceNeedsDwell {
		return true, firstSeen, elapsed
	}
	return false, firstSeen, elapsed
}

package radar

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	PresenceSchemaVersion = 1
	maxWeekdaySamples     = 10
	warmupMinMinute       = 6 * 60  // 06:00 local
	warmupMaxMinute       = 11 * 60 // 11:00 local
	warmupLead            = 30 * time.Minute
	warmupGrace           = 15 * time.Minute
	defaultWarmupMinute   = 8 * 60 // 08:00 local fallback if no samples or meetings
)

// PresenceState persists live human activity, learned weekday start minutes, and quiet-streak
// cadence state in `<vault>/memory/radar/presence.json` under `store.RankRadar = 33`.
type PresenceState struct {
	SchemaVersion         int    `json:"schema_version"`
	LastHumanActivityAt   string `json:"last_human_activity_at,omitempty"`
	LastActivitySource    string `json:"last_activity_source,omitempty"` // hook | console | approval | channel_reply | outbound_connector
	LastIdleExitAt        string `json:"last_idle_exit_at,omitempty"`
	WeekdayStartMinutes   []int  `json:"weekday_start_minutes,omitempty"`
	LastWeekdaySampleDate string `json:"last_weekday_sample_date,omitempty"`
	QuietStreak           int    `json:"quiet_streak,omitempty"`
	LastWarmupDate        string `json:"last_warmup_date,omitempty"`
	LastSweepAt           string `json:"last_sweep_at,omitempty"`
	NextSweepAfter        string `json:"next_sweep_after,omitempty"`
	LastSweepHadSignal    bool   `json:"last_sweep_had_signal,omitempty"`
	UpdatedAt             string `json:"updated_at,omitempty"`
}

func radarDir(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "radar")
}

func radarLockPath(vaultDir string) string {
	return filepath.Join(radarDir(vaultDir), ".radar.lock")
}

// PresencePath returns `<vault>/memory/radar/presence.json`.
func PresencePath(vaultDir string) string {
	return filepath.Join(radarDir(vaultDir), "presence.json")
}

// LoadPresence reads `<vault>/memory/radar/presence.json` with a zero-lock os.Stat fast-path.
func LoadPresence(vaultDir string) PresenceState {
	if strings.TrimSpace(vaultDir) == "" {
		return PresenceState{SchemaVersion: PresenceSchemaVersion}
	}
	p := PresencePath(vaultDir)
	if _, err := os.Stat(p); err != nil {
		return PresenceState{SchemaVersion: PresenceSchemaVersion}
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return PresenceState{SchemaVersion: PresenceSchemaVersion}
	}
	var st PresenceState
	if json.Unmarshal(raw, &st) != nil {
		return PresenceState{SchemaVersion: PresenceSchemaVersion}
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = PresenceSchemaVersion
	}
	return st
}

func savePresenceUnlocked(vaultDir string, st PresenceState) error {
	st.SchemaVersion = PresenceSchemaVersion
	return store.WriteJSONAtomic(PresencePath(vaultDir), st, 0o600)
}

func activeLocation(vaultDir string, now time.Time) (string, *time.Location) {
	tz := kernel.ResolveActiveTimezone(vaultDir, "", now).Timezone
	if tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			return tz, loc
		}
	}
	return "UTC", time.UTC
}

func recordWeekdayStartSample(st *PresenceState, ts time.Time, loc *time.Location) bool {
	local := ts.In(loc)
	wd := local.Weekday()
	if wd == time.Saturday || wd == time.Sunday {
		return false
	}
	dateKey := local.Format("2006-01-02")
	if st.LastWeekdaySampleDate >= dateKey {
		return false
	}
	minute := local.Hour()*60 + local.Minute()
	if minute < 4*60 || minute > 13*60 {
		return false
	}
	st.WeekdayStartMinutes = append(st.WeekdayStartMinutes, minute)
	if len(st.WeekdayStartMinutes) > maxWeekdaySamples {
		st.WeekdayStartMinutes = st.WeekdayStartMinutes[len(st.WeekdayStartMinutes)-maxWeekdaySamples:]
	}
	st.LastWeekdaySampleDate = dateKey
	return true
}

// RecordHumanActivity records a trusted owner activity signal under RankRadar, resetting QuietStreak
// and stamping LastIdleExitAt when transitioning from idle back to active.
func RecordHumanActivity(ctx context.Context, vaultDir, source string, now time.Time) (PresenceState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	idleAfter := LoadConfig(vaultDir).IdleAfter
	_, loc := activeLocation(vaultDir, now)
	var out PresenceState
	err := store.With(ctx, store.RankRadar, radarLockPath(vaultDir), func(_ context.Context) error {
		st := LoadPresence(vaultDir)
		if prev, pErr := time.Parse(time.RFC3339, st.LastHumanActivityAt); pErr == nil && prev.After(now) {
			out = st
			return nil
		}
		if IsIdle(st, now, idleAfter) {
			st.LastIdleExitAt = now.UTC().Format(time.RFC3339)
		}
		st.LastHumanActivityAt = now.UTC().Format(time.RFC3339)
		if strings.TrimSpace(source) != "" {
			st.LastActivitySource = strings.TrimSpace(source)
		}
		st.QuietStreak = 0
		st.NextSweepAfter = ""
		recordWeekdayStartSample(&st, now, loc)
		st.UpdatedAt = now.UTC().Format(time.RFC3339)
		out = st
		return savePresenceUnlocked(vaultDir, st)
	})
	return out, err
}

// LastIdleExitAt returns the timestamp of the most recent idle->active presence transition,
// or the zero time.Time if no idle exit has been recorded.
func LastIdleExitAt(vaultDir string) time.Time {
	raw := strings.TrimSpace(LoadPresence(vaultDir).LastIdleExitAt)
	if raw == "" {
		return time.Time{}
	}
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return ts
}

// IsIdle reports whether the latest recorded human activity is older than threshold (default 4h).
// Returns false when no human activity has ever been recorded so brand-new vaults stay responsive.
func IsIdle(pres PresenceState, now time.Time, threshold time.Duration) bool {
	if strings.TrimSpace(pres.LastHumanActivityAt) == "" {
		return false
	}
	if threshold <= 0 {
		threshold = DefaultIdleAfter
	}
	if now.IsZero() {
		now = time.Now()
	}
	last, err := time.Parse(time.RFC3339, strings.TrimSpace(pres.LastHumanActivityAt))
	if err != nil {
		return false
	}
	return now.Sub(last) >= threshold
}

// IsOOO reports whether the user is currently in an `outOfOffice` calendar slot evaluated in the
// active timezone. Fails open (returns false) when `calendar_cache.json` is missing or older than 4h.
// All-day Google Calendar `end.date` values are treated as exclusive local midnight in active TZ.
func IsOOO(vaultDir string, now time.Time) (bool, string) {
	if now.IsZero() {
		now = time.Now()
	}
	slots, exists, stale := pulse.LoadCalendarCacheWithStatus(vaultDir, now)
	if !exists || stale {
		return false, "calendar_cache_stale"
	}
	tz, loc := activeLocation(vaultDir, now)
	for _, slot := range slots {
		if !strings.EqualFold(strings.TrimSpace(slot.EventType), "outOfOffice") {
			continue
		}
		rs := strings.ToLower(strings.TrimSpace(slot.ResponseStatus))
		if rs == "declined" {
			continue
		}
		if slot.AllDay || pulse.IsDateOnly(slot.StartAt) {
			start, okS := time.ParseInLocation("2006-01-02", strings.TrimSpace(slot.StartAt), loc)
			if okS != nil {
				if parsed, ok := kernel.ParseFlexibleTime(slot.StartAt, tz); ok {
					pl := parsed.In(loc)
					start = time.Date(pl.Year(), pl.Month(), pl.Day(), 0, 0, 0, 0, loc)
				} else {
					continue
				}
			}
			var end time.Time
			if pulse.IsDateOnly(slot.EndAt) {
				if parsedEnd, pErr := time.ParseInLocation("2006-01-02", strings.TrimSpace(slot.EndAt), loc); pErr == nil {
					end = parsedEnd
				}
			} else if strings.TrimSpace(slot.EndAt) != "" {
				if parsedEnd, ok := kernel.ParseFlexibleTime(slot.EndAt, tz); ok {
					end = parsedEnd.In(loc)
				}
			}
			if end.IsZero() || !end.After(start) {
				end = start.AddDate(0, 0, 1)
			}
			if !now.Before(start) && now.Before(end) {
				return true, "out_of_office"
			}
			continue
		}
		start, ok := kernel.ParseFlexibleTime(slot.StartAt, tz)
		if !ok {
			continue
		}
		var end time.Time
		if strings.TrimSpace(slot.EndAt) != "" {
			if parsedEnd, eOK := kernel.ParseFlexibleTime(slot.EndAt, tz); eOK {
				end = parsedEnd
			}
		}
		if !now.Before(start) && (end.IsZero() || now.Before(end)) {
			return true, "out_of_office"
		}
	}
	return false, ""
}

// ShouldSuppressRoutineSchedule gates scheduled proactive triggers (wired into kernel.RegisteredPresenceSuppressed).
// Per RFC-0041 D4=4A, triggers tagged `ignore_idle: true` bypass ONLY `idle_sleep` in the caller while
// still honoring `out_of_office` (IsOOO). `sleep-consolidate` is always exempt from both OOO and idle
// sleep; `morning-brief` is always exempt from overnight `idle_sleep` so the morning digest is prepared
// before human wake, while still suppressing on `out_of_office` (holidays / OOO).
func ShouldSuppressRoutineSchedule(vaultDir, schedID, skill string, now time.Time) (bool, string) {
	bareID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(schedID)), "core/")
	skillLow := strings.ToLower(strings.TrimSpace(skill))
	if bareID == "sleep-consolidate" || skillLow == "sleep-consolidate" {
		return false, ""
	}
	cfg := LoadConfig(vaultDir)
	if !cfg.Enabled {
		return false, ""
	}
	if ooo, reason := IsOOO(vaultDir, now); ooo {
		return true, reason
	}
	if bareID == "morning-brief" || skillLow == "morning-brief" {
		return false, ""
	}
	pres := LoadPresence(vaultDir)
	if IsIdle(pres, now, cfg.IdleAfter) {
		return true, "idle_sleep"
	}
	return false, ""
}

// LearnedMedianStartMinute returns the median weekday start minute clamped to [06:00, 11:00].
func LearnedMedianStartMinute(samples []int) (int, bool) {
	if len(samples) == 0 {
		return 0, false
	}
	cp := make([]int, 0, len(samples))
	for _, s := range samples {
		if s >= 0 && s < 24*60 {
			cp = append(cp, s)
		}
	}
	if len(cp) == 0 {
		return 0, false
	}
	sort.Ints(cp)
	med := cp[len(cp)/2]
	if len(cp)%2 == 0 {
		med = (cp[len(cp)/2-1] + cp[len(cp)/2]) / 2
	}
	if med < warmupMinMinute {
		med = warmupMinMinute
	}
	if med > warmupMaxMinute {
		med = warmupMaxMinute
	}
	return med, true
}

// FirstTimedMeetingMinute returns the local minute-of-day of today's earliest non-declined timed meeting.
func FirstTimedMeetingMinute(vaultDir string, now time.Time, loc *time.Location) (int, bool) {
	slots, exists, stale := pulse.LoadCalendarCacheWithStatus(vaultDir, now)
	if !exists || stale || len(slots) == 0 {
		return 0, false
	}
	tz := loc.String()
	today := now.In(loc).Format("2006-01-02")
	best := 24 * 60
	found := false
	for _, slot := range slots {
		if slot.AllDay || pulse.IsDateOnly(slot.StartAt) {
			continue
		}
		et := strings.ToLower(strings.TrimSpace(slot.EventType))
		if et == "outofoffice" || et == "workinglocation" {
			continue
		}
		rs := strings.ToLower(strings.TrimSpace(slot.ResponseStatus))
		if rs == "declined" || rs == "needsaction" {
			continue
		}
		if !slot.OrganizerSelf && rs != "accepted" && rs != "tentative" {
			continue
		}
		st, ok := kernel.ParseFlexibleTime(slot.StartAt, tz)
		if !ok {
			continue
		}
		local := st.In(loc)
		if local.Format("2006-01-02") != today {
			continue
		}
		m := local.Hour()*60 + local.Minute()
		if m < best {
			best = m
			found = true
		}
	}
	return best, found
}

// ShouldRunWarmup reports whether the daemon should execute one adaptive weekday morning warmup
// 30m before the earlier of learned median start (06:00–11:00 local) and first timed non-declined meeting.
func ShouldRunWarmup(vaultDir string, pres PresenceState, now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	_, loc := activeLocation(vaultDir, now)
	local := now.In(loc)
	if local.Weekday() == time.Saturday || local.Weekday() == time.Sunday {
		return false
	}
	today := local.Format("2006-01-02")
	if pres.LastWarmupDate == today {
		return false
	}
	if ooo, _ := IsOOO(vaultDir, now); ooo {
		return false
	}
	// Only run warmup after sleep (idle) when the user hasn't already been active today.
	if last, err := time.Parse(time.RFC3339, strings.TrimSpace(pres.LastHumanActivityAt)); err == nil {
		if last.In(loc).Format("2006-01-02") == today {
			return false
		}
	}
	targetMin, hasMed := LearnedMedianStartMinute(pres.WeekdayStartMinutes)
	if !hasMed {
		targetMin = defaultWarmupMinute
	}
	if meetMin, hasMeet := FirstTimedMeetingMinute(vaultDir, now, loc); hasMeet && meetMin < targetMin {
		targetMin = meetMin
	}
	anchor := time.Date(local.Year(), local.Month(), local.Day(), targetMin/60, targetMin%60, 0, 0, loc)
	warmupAt := anchor.Add(-warmupLead)
	return !now.Before(warmupAt) && !now.After(warmupAt.Add(warmupGrace))
}

// NextQuietInterval widens the quiet sweep cadence (15m -> 30m -> 45m after 3 unchanged sweeps)
// with deterministic ±25% jitter when jitterSeed is non-zero.
func NextQuietInterval(quietStreak int, jitterSeed int64) time.Duration {
	var base time.Duration
	switch {
	case quietStreak < 3:
		base = 15 * time.Minute
	case quietStreak == 3:
		base = 30 * time.Minute
	default:
		base = 45 * time.Minute
	}
	if jitterSeed == 0 {
		return base
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(strconv.FormatInt(jitterSeed, 10)))
	// Map hash into [-0.25, +0.25].
	unit := float64(h.Sum64()%10001) / 10000.0
	factor := 0.75 + unit*0.50
	return time.Duration(float64(base) * factor)
}

// ShouldRunRoutineSweep decides whether the daemon's periodic pulse sweep should execute at `now`,
// applying OOO suppression, 4h idle sleep, adaptive weekday warmup, and quiet-streak backoff.
func ShouldRunRoutineSweep(vaultDir string, now time.Time) (run bool, isWarmup bool, reason string) {
	if now.IsZero() {
		now = time.Now()
	}
	cfg := LoadConfig(vaultDir)
	if !cfg.Enabled {
		return true, false, ""
	}
	if ooo, r := IsOOO(vaultDir, now); ooo {
		return false, false, r
	}
	pres := LoadPresence(vaultDir)
	if IsIdle(pres, now, cfg.IdleAfter) {
		if ShouldRunWarmup(vaultDir, pres, now) {
			return true, true, "adaptive_warmup"
		}
		return false, false, "idle_sleep"
	}
	if strings.TrimSpace(pres.NextSweepAfter) != "" {
		if nextAt, err := time.Parse(time.RFC3339, strings.TrimSpace(pres.NextSweepAfter)); err == nil && now.Before(nextAt) {
			return false, false, "quiet_backoff"
		}
	}
	return true, false, ""
}

// RecordSweepOutcome updates QuietStreak, NextSweepAfter, and LastWarmupDate under RankRadar.
func RecordSweepOutcome(ctx context.Context, vaultDir string, hadSignal, wasWarmup bool, now time.Time) (PresenceState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	_, loc := activeLocation(vaultDir, now)
	var out PresenceState
	err := store.With(ctx, store.RankRadar, radarLockPath(vaultDir), func(_ context.Context) error {
		st := LoadPresence(vaultDir)
		if hadSignal {
			st.QuietStreak = 0
		} else {
			st.QuietStreak++
			if st.QuietStreak > 100 {
				st.QuietStreak = 100
			}
		}
		st.LastSweepAt = now.UTC().Format(time.RFC3339)
		st.LastSweepHadSignal = hadSignal
		st.NextSweepAfter = now.Add(NextQuietInterval(st.QuietStreak, now.UnixNano())).UTC().Format(time.RFC3339)
		if wasWarmup {
			st.LastWarmupDate = now.In(loc).Format("2006-01-02")
		}
		st.UpdatedAt = now.UTC().Format(time.RFC3339)
		out = st
		return savePresenceUnlocked(vaultDir, st)
	})
	return out, err
}

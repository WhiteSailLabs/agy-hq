package kernel

import (
	"fmt"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/extension"
)

// ScheduleIdleDryRunResult summarizes an 8-day pure-computation dry-run of an enabled schedule
// under simulated overnight/pre-wake idle_sleep suppression (excluding out_of_office).
type ScheduleIdleDryRunResult struct {
	ID                  string `json:"id"`
	Skill               string `json:"skill,omitempty"`
	Cron                string `json:"cron"`
	CoreDaily           bool   `json:"coreDaily,omitempty"`
	EligibleSlots       int    `json:"eligibleSlots"`
	IdleSuppressedSlots int    `json:"idleSuppressedSlots"`
	IgnoreIdle          bool   `json:"ignoreIdle"`
	Issue               string `json:"issue,omitempty"`
}

func isCoreOvernightOrMorningSchedule(s ScheduleTrigger) bool {
	bare := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s.ID)), "core/")
	skill := strings.ToLower(strings.TrimSpace(s.Skill))
	return bare == "morning-brief" || skill == "morning-brief" ||
		bare == "sleep-consolidate" || skill == "sleep-consolidate"
}

// isSimulatedOvernightIdleWindow reports whether local time t falls inside the typical
// unattended overnight/pre-wake idle window (22:00..08:59 local time) where a desktop
// user is idle and presence gating emits `idle_sleep`.
func isSimulatedOvernightIdleWindow(t time.Time) bool {
	h := t.Hour()
	return h >= 22 || h < 9
}

// DryRunSchedulesIdleSleep evaluates every enabled schedule in vaultDir's effective triggers
// across the next `days` days (default 8, covering Mon-Fri schedules even when run on Friday).
// Pure computation: performs zero subprocess calls and zero disk writes.
func DryRunSchedulesIdleSleep(vaultDir string, start time.Time, days int) []ScheduleIdleDryRunResult {
	cfg, err := LoadEffectiveTriggers(vaultDir)
	if err != nil || cfg == nil || len(cfg.Schedules) == 0 {
		return nil
	}
	if start.IsZero() {
		start = time.Now()
	}
	if days <= 0 {
		days = 8
	}
	base := start.Truncate(time.Minute)
	totalMinutes := days * 24 * 60

	var out []ScheduleIdleDryRunResult
	for _, s := range cfg.Schedules {
		if !s.IsEnabled() {
			continue
		}
		cronExpr := strings.TrimSpace(s.Cron)
		if cronExpr == "" {
			continue
		}
		schedLoc := ResolveScheduleLocation(vaultDir, s, start)
		eligible := 0
		suppressed := 0
		for m := 0; m < totalMinutes; m++ {
			t := base.Add(time.Duration(m) * time.Minute)
			matched, _ := MatchesCronInLocation(cronExpr, schedLoc, t)
			if !matched {
				continue
			}
			eligible++
			if !s.IgnoreIdle {
				localT := t
				if schedLoc != nil {
					localT = t.In(schedLoc)
				}
				if isSimulatedOvernightIdleWindow(localT) {
					suppressed++
				}
			}
		}
		res := ScheduleIdleDryRunResult{
			ID:                  extension.BareCoreScheduleID(s.ID),
			Skill:               s.Skill,
			Cron:                cronExpr,
			CoreDaily:           isCoreOvernightOrMorningSchedule(s),
			EligibleSlots:       eligible,
			IdleSuppressedSlots: suppressed,
			IgnoreIdle:          s.IgnoreIdle,
		}
		if eligible > 0 && suppressed == eligible {
			res.Issue = fmt.Sprintf("all %d upcoming %dd slot(s) for %q (%s) fall in overnight/pre-wake idle_sleep hours without ignore_idle: true — run 'hq migrate' or add 'ignore_idle: true'",
				eligible, days, res.ID, cronExpr)
		}
		out = append(out, res)
	}
	return out
}

package webui

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/rsi"
)

// RSIEvolutionDashboard projects RFC-0044 multi-horizon Evolution state for the Ops -> Evolution pane.
type RSIEvolutionDashboard struct {
	GovernanceMode string                      `json:"governanceMode"`
	CadenceDays    int                         `json:"cadenceDays"`
	CooldownDays   int                         `json:"cooldownDays"`
	MaxGateCalls   int                         `json:"maxGateCalls"`
	Cursor         rsi.EvolutionCursor         `json:"cursor"`
	PendingCount   int                         `json:"pendingCount"`
	Packets        []rsi.EvolutionPacket       `json:"packets,omitempty"`
	Scorecards     []rsi.LongitudinalScorecard `json:"scorecards,omitempty"`
	ActiveArchive  []rsi.RSIArchiveRecord      `json:"activeArchive,omitempty"`
}

// BuildRSIEvolutionDashboard loads read-only RFC-0044 Evolution packets, active adopted rules,
// and longitudinal DiD scorecards for Console Ops SSR & /api/state.
func BuildRSIEvolutionDashboard(vaultDir string, now time.Time) RSIEvolutionDashboard {
	cfg := rsi.LoadGovernanceConfig(vaultDir)
	cur := rsi.LoadEvolutionCursor(vaultDir)
	pkts, _ := rsi.ListEvolutionPackets(vaultDir, false)
	arch, _ := rsi.LoadArchive(vaultDir)

	var visiblePkts []rsi.EvolutionPacket
	pendingCount := 0
	for _, p := range pkts {
		if p.Status == "pending" {
			pendingCount++
			visiblePkts = append(visiblePkts, p)
		} else if len(visiblePkts) < 6 && (p.Status == "adopted" || p.Status == "watching") {
			visiblePkts = append(visiblePkts, p)
		}
	}

	var activeArch []rsi.RSIArchiveRecord
	var scorecards []rsi.LongitudinalScorecard
	for _, r := range arch {
		if r.Status == "canary" || r.Status == "promoted" {
			activeArch = append(activeArch, r)
			scorecards = append(scorecards, rsi.ComputeLongitudinalScorecard(vaultDir, r, now))
		}
	}

	return RSIEvolutionDashboard{
		GovernanceMode: cfg.GovernanceMode,
		CadenceDays:    cfg.EvolutionCadenceDays,
		CooldownDays:   cfg.SurfaceCooldownDays,
		MaxGateCalls:   cfg.WeeklyReplayMaxGateCalls,
		Cursor:         cur,
		PendingCount:   pendingCount,
		Packets:        visiblePkts,
		Scorecards:     scorecards,
		ActiveArchive:  activeArch,
	}
}

// registerRSIEvolutionRoutes mounts desktop-only (:4242) CSRF-protected RFC-0044 Evolution decision
// and 1-click Undo endpoints. Mobile :4244 omits these routes (desktop_only per RFC-0043).
func registerRSIEvolutionRoutes(mux *http.ServeMux, vaultDir, csrfToken string) {
	registerCSRFPost(mux, vaultDir, csrfToken, "/api/rsi/evolution/adopt", false, func(p postActionPayload) csrfPostResult {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: "packet id is required"}
		}
		res, err := rsi.AdoptEvolutionPacket("", vaultDir, id, time.Now().UTC())
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: err.Error()}
		}
		msg := fmt.Sprintf("Adopted %s (%s · surface %s locked 30d)", res.Packet.ID, res.AppliedMode, res.Packet.Surface)
		return csrfPostResult{
			OK:      true,
			Message: msg,
			Extra: map[string]interface{}{
				"appliedMode": res.AppliedMode,
				"spawnSlug":   res.SpawnSlug,
				"spawnPrompt": res.SpawnPrompt,
				"targetFile":  res.TargetFile,
			},
		}
	})

	registerCSRFPost(mux, vaultDir, csrfToken, "/api/rsi/evolution/watch", false, func(p postActionPayload) csrfPostResult {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: "packet id is required"}
		}
		pkt, err := rsi.WatchEvolutionPacket(vaultDir, id, time.Now().UTC())
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: err.Error()}
		}
		return csrfPostResult{
			OK:      true,
			Message: fmt.Sprintf("Keeping %s in shadow watch until %s", pkt.ID, pkt.WatchUntil),
		}
	})

	registerCSRFPost(mux, vaultDir, csrfToken, "/api/rsi/evolution/dismiss", false, func(p postActionPayload) csrfPostResult {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: "packet id is required"}
		}
		pkt, err := rsi.DismissEvolutionPacket(vaultDir, id, p.Reason, time.Now().UTC())
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: err.Error()}
		}
		return csrfPostResult{
			OK:      true,
			Message: fmt.Sprintf("Dismissed & tombstoned %s (cluster %s)", pkt.ID, pkt.ClusterKey),
		}
	})

	registerCSRFPost(mux, vaultDir, csrfToken, "/api/rsi/rollback", false, func(p postActionPayload) csrfPostResult {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: "rule or archive id is required"}
		}
		rec, err := rsi.RollbackArchiveOrRule("", vaultDir, id, p.Reason, time.Now().UTC())
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: err.Error()}
		}
		return csrfPostResult{
			OK:      true,
			Message: fmt.Sprintf("Undone & tombstoned %s (surface %s frozen until %s)", rec.ID, rec.Surface, rec.SurfaceCooldownUntil),
			Extra: map[string]interface{}{
				"archiveId":            rec.ID,
				"surfaceCooldownUntil": rec.SurfaceCooldownUntil,
			},
		}
	})
}

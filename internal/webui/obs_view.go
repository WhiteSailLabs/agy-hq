package webui

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/living"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/store"
)

// ConsoleLivingSpaceSlug is the reserved slug for the retired static console snapshot
// (skipped during user Living Space mirroring and cleaned up on sync per RFC-0039 Call #4).
const ConsoleLivingSpaceSlug = "hq-console"

// ConsoleActionCount returns the total number of items awaiting user action in Needs Me.
func ConsoleActionCount(state DashboardState) int {
	if state.NeedsMe != nil {
		return state.NeedsMe.Counts.N
	}
	if state.NeedsMeView.Counts.GeneratedAt != "" {
		return state.NeedsMeView.Counts.N
	}
	return len(state.Pending) + len(state.ProactiveV3.ExpiredProposals) + len(state.ProactiveV3.PreparedItems) + len(state.ProactiveV3.DecisionCards)
}

// ConsoleDefaultTab selects "needs_me" when user action is required, else "work" when tasks are active.
func ConsoleDefaultTab(state DashboardState) string {
	if ConsoleActionCount(state) > 0 {
		return "needs_me"
	}
	if state.TaskSelection.ActiveCount > 0 {
		return "work"
	}
	return "needs_me"
}

// ContextFillPct computes clamped context fill percentage against ceiling (defaulting to 512k).
func ContextFillPct(cur, ceiling int64) float64 {
	if ceiling <= 0 {
		ceiling = obs.DefaultContextCeilingTokens
	}
	if cur <= 0 {
		return 0
	}
	p := (float64(cur) / float64(ceiling)) * 100.0
	if p > 100 {
		return 100
	}
	return p
}

// StateBootstrapJSON serializes DashboardState safely for inline <script type="application/json"> hydration.
func StateBootstrapJSON(state DashboardState) template.JS {
	cp := state
	cp.CSRFToken = ""
	cp.TodayTurns = nil
	cp.NeedsMeHTML = ""
	b, err := json.Marshal(cp)
	if err != nil {
		return "{}"
	}
	safe := strings.ReplaceAll(string(b), "</", `<\/`)
	return template.JS(safe)
}

// syncUserLivingSpaceArtifacts mirrors custom Living Spaces into Front Desk's ArtifactDir as
// `space_<slug>.html` (+ `.metadata.json`) when missing or updated so Mobile Remote Control users
// can open every Living Space directly in the Artifact Pane without needing localhost:4242.
func syncUserLivingSpaceArtifacts(vaultDir, artDir string, spaces []living.SpaceSummary) {
	if artDir == "" || len(spaces) == 0 {
		return
	}
	now := time.Now()
	for _, ls := range spaces {
		if ls.Slug == "" || ls.Slug == ConsoleLivingSpaceSlug {
			continue
		}
		srcHTML := filepath.Join(living.SpaceDir(vaultDir, ls.Slug), "index.html")
		raw, err := os.ReadFile(srcHTML)
		if err != nil || len(raw) == 0 {
			continue
		}
		dstHTML := filepath.Join(artDir, "space_"+ls.Slug+".html")
		if prev, rErr := os.ReadFile(dstHTML); rErr == nil && bytes.Equal(prev, raw) {
			if _, mErr := os.Stat(dstHTML + ".metadata.json"); mErr == nil {
				continue
			}
		}
		title := strings.TrimSpace(ls.Title)
		if title == "" {
			title = ls.Slug
		}
		_ = store.WriteArtifact(
			dstHTML,
			raw,
			fmt.Sprintf("Living Space: %s (Mobile & Artifact Pane ready)", title),
			now,
			0o644,
		)
	}
}

func hashStringInt64(s string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return int64(h.Sum64())
}

func computeObsStateStamp(vaultDir string) int64 {
	h := fnv.New64a()
	writeI64 := func(v int64) {
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], uint64(v))
		_, _ = h.Write(buf[:])
	}
	statMix := func(p string) {
		st, err := os.Stat(p)
		if err != nil {
			writeI64(-1)
			return
		}
		writeI64(st.ModTime().UnixNano())
		writeI64(st.Size())
	}
	_, _, fdSize, fdMod := obs.FrontDeskTranscriptStamp(vaultDir)
	writeI64(fdMod)
	writeI64(fdSize)

	mem := filepath.Join(vaultDir, "memory")
	statMix(filepath.Join(mem, "obs", "index.json"))
	statMix(filepath.Join(mem, "tz_override.json"))
	statMix(filepath.Join(mem, "goals.json"))
	statMix(filepath.Join(mem, "watcher", "state.json"))
	statMix(filepath.Join(mem, "dream", "run.json"))
	statMix(filepath.Join(mem, "dream_cursor.json"))
	statMix(filepath.Join(mem, "daemon.json"))
	statMix(filepath.Join(mem, "events.json"))
	statMix(filepath.Join(vaultDir, "config.yaml"))
	statMix(filepath.Join(vaultDir, "triggers.yaml"))
	_, _ = h.Write([]byte(metrics.DailyFilesStamp(vaultDir, time.Now())))
	return int64(h.Sum64())
}

func consoleTemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"mulf": func(a, b float64) float64 {
			return a * b
		},
		"divf": func(a, b int) float64 {
			if b == 0 {
				return 0
			}
			return float64(a) / float64(b)
		},
		"fmtTokens": obs.FormatTokensCompact,
		"fmtUSD":    obs.FormatUSD,
		"fmtDurMs": func(ms float64) string {
			return obs.FormatDurationCompact(int64(ms))
		},
		"fmtDurInt":   obs.FormatDurationCompact,
		"actionCount": ConsoleActionCount,
		"defaultTab":  ConsoleDefaultTab,
		"stateJSON":   StateBootstrapJSON,
		"add":         func(a, b int) int { return a + b },
		"sub":         func(a, b int) int { return a - b },
		"joinComma":   func(s []string) string { return strings.Join(s, ", ") },
		"taskOriginCards": func(m map[string][]needsme.TaskLinkedCard, slug string) []needsme.TaskLinkedCard {
			if m == nil {
				return nil
			}
			var out []needsme.TaskLinkedCard
			for _, c := range m[slug] {
				if c.Relation == "spawned" {
					out = append(out, c)
				}
			}
			return out
		},
		"taskRoutedCards": func(m map[string][]needsme.TaskLinkedCard, slug string) []needsme.TaskLinkedCard {
			if m == nil {
				return nil
			}
			var out []needsme.TaskLinkedCard
			for _, c := range m[slug] {
				if c.Relation != "spawned" {
					out = append(out, c)
				}
			}
			return out
		},
		"linkedStatusLabel": func(badge string) string {
			switch badge {
			case "ready_to_send":
				return "Ready to send"
			case "new_update":
				return "New update"
			case "action_required":
				return "Action required"
			case "in_progress":
				return "In progress"
			case "routed":
				return "Routed"
			case "handled":
				return "Handled"
			default:
				return badge
			}
		},
		"linkedStatusClass": func(badge string) string {
			switch badge {
			case "ready_to_send", "in_progress":
				return "nm-chip-info"
			case "new_update", "action_required":
				return "nm-chip-warn"
			default:
				return "nm-chip-muted"
			}
		},
		"dict": func(kv ...interface{}) map[string]interface{} {
			m := make(map[string]interface{}, len(kv)/2)
			for i := 0; i+1 < len(kv); i += 2 {
				if k, ok := kv[i].(string); ok {
					m[k] = kv[i+1]
				}
			}
			return m
		},
		"pctClamp": func(p float64) float64 {
			if p < 0 {
				return 0
			}
			if p > 100 {
				return 100
			}
			return p
		},
		"ctxPct": func(cur, ceiling int64) float64 {
			return ContextFillPct(cur, ceiling)
		},
		"effectiveCeiling": func(b obs.BudgetConfig) int64 {
			return b.EffectiveContextCeiling()
		},
		"taskBadge": func(badges map[string]obs.TaskTokenBadge, convID string) string {
			if badges == nil {
				return ""
			}
			if b, ok := badges[strings.ToLower(strings.TrimSpace(convID))]; ok && b.GrossTokens > 0 {
				return b.CompactLabel
			}
			return ""
		},
		"pipelineHealthView": buildPipelineHealthView,
		"urlHost":            extractURLHost,
		"urlHasQuery":        urlHasQuery,
		"showExtHost":        ShowExternalHostSuffix,
		"needsExtConfirm":    NeedsExternalConfirm,
	}
}

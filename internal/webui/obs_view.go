package webui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/living"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/store"
)

// ConsoleLivingSpaceSlug is the reserved Living Space slug for the self-contained
// mobile/artifact HTML snapshot rendered from the unified console.html template.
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
	var payload interface{}
	if state.StaticMode {
		obsCopy := state.Observability
		obsCopy.TaskBadges = nil
		staticPayload := map[string]interface{}{
			"observability": obsCopy,
			"memory":        state.Memory,
		}
		if len(state.LinkRules) > 0 {
			staticPayload["linkRules"] = state.LinkRules
		}
		payload = staticPayload
	} else {
		cp := state
		cp.CSRFToken = ""
		cp.TodayTurns = nil
		cp.NeedsMeHTML = ""
		payload = cp
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	safe := strings.ReplaceAll(string(b), "</", `<\/`)
	return template.JS(safe)
}

// RenderStaticConsoleHTML renders the unified 5-tab console.html template in offline/snapshot mode
// (zero external assets, zero /api/state polling, 1-tap Copy CLI command buttons, strict CSP compatible).
func fileHasNeedsMeHash(path, wantHash string) bool {
	if strings.TrimSpace(wantHash) == "" {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 2048)
	n, _ := f.Read(buf)
	needle := `<meta name="hq-needs-me-hash" content="` + wantHash + `">`
	return strings.Contains(string(buf[:n]), needle)
}

func RenderStaticConsoleHTML(state DashboardState) ([]byte, error) {
	staticState := state
	staticState.StaticMode = true
	staticState.CSRFToken = ""
	if staticState.StaticNeedsMeHash == "" {
		renderNeedsMeState(&staticState)
	}
	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, staticState); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SyncConsoleLiveArtifact compiles DashboardState using the unified console.html template into
// `<vault>/living_spaces/hq-console/index.html` and `<frontDesk.ArtifactDir>/hq_console_live.html`
// (+ `.metadata.json`) in 0 LLM tokens so Antigravity Mobile / Remote Control users can open the
// exact same 5-tab interactive Console inside the Artifact Pane.
func SyncConsoleLiveArtifact(vaultDir string, state DashboardState, unchangedBody bool) error {
	spaceDir := living.SpaceDir(vaultDir, ConsoleLivingSpaceSlug)
	indexPath := filepath.Join(spaceDir, "index.html")
	_, errIdx := os.Stat(indexPath)

	artDir := ""
	var artHTML, artMeta string
	var errArt, errMeta error
	if state.hasFrontDesk && strings.TrimSpace(state.frontDesk.ArtifactDir) != "" {
		artDir = strings.TrimSpace(state.frontDesk.ArtifactDir)
		artHTML = filepath.Join(artDir, "hq_console_live.html")
		artMeta = filepath.Join(artDir, "hq_console_live.html.metadata.json")
		_, errArt = os.Stat(artHTML)
		_, errMeta = os.Stat(artMeta)
	}
	wantHash := strings.TrimSpace(state.StaticNeedsMeHash)
	if unchangedBody && errIdx == nil && fileHasNeedsMeHash(indexPath, wantHash) &&
		(artDir == "" || (errArt == nil && errMeta == nil && fileHasNeedsMeHash(artHTML, wantHash))) {
		if artDir != "" {
			syncUserLivingSpaceArtifacts(vaultDir, artDir, state.ProactiveV3.LivingSpaces)
		}
		return nil
	}

	rawHTML, err := RenderStaticConsoleHTML(state)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(spaceDir, 0o755); err != nil {
		return err
	}
	if err := store.WriteAtomic(indexPath, rawHTML, 0o644); err != nil {
		return err
	}
	if artDir != "" {
		_ = store.WriteArtifact(
			artHTML,
			rawHTML,
			"Live Interactive [HQ] Console (Mobile & Artifact Pane) — Needs Me, Work, Memory, Tokens, and Ops",
			time.Now(),
			0o644,
		)
		syncUserLivingSpaceArtifacts(vaultDir, artDir, state.ProactiveV3.LivingSpaces)
	}
	return nil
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

func computeObsStateStamp(vaultDir string) int64 {
	_, _, fdSize, fdMod := obs.FrontDeskTranscriptStamp(vaultDir)
	stamp := fdMod ^ (fdSize << 13)
	if st, err := os.Stat(filepath.Join(vaultDir, "memory", "obs", "index.json")); err == nil {
		stamp ^= st.ModTime().UnixNano() ^ (st.Size() << 7)
	}
	return stamp
}

func proposalDraftPayload(p approvals.Proposal) string {
	if p.Metadata != nil {
		if dp := p.Metadata["draftPayload"]; dp != "" {
			return dp
		}
		if bp := p.Metadata["bodyPreview"]; bp != "" {
			return bp
		}
	}
	return ""
}

func consoleTemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"shortSHA": func(s string) string {
			if len(s) > 12 {
				return s[:12]
			}
			return s
		},
		"draftPayload": proposalDraftPayload,
		"displayCmd": func(p approvals.Proposal) string {
			return approvals.DisplayCommand(p.Command, p.CommandArgv)
		},
		"base": filepath.Base,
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
	}
}

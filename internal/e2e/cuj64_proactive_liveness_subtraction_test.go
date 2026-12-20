package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/brief"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/doctor"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/hooks"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/radar"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/watcher"
	"github.com/zjshen14/agy-hq/internal/webui"
)

func extractE2ECSRFToken(t *testing.T, htmlBody string) string {
	t.Helper()
	re := regexp.MustCompile(`<meta name="hq-csrf-token" content="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) < 2 || strings.TrimSpace(m[1]) == "" {
		t.Fatalf("CSRF meta tag not found in console HTML")
	}
	return m[1]
}

func wirePipelineHealthCallbacksForE2E(t *testing.T) {
	t.Helper()
	prevDream := kernel.RegisteredDreamLivenessEvaluator
	prevIdle := kernel.RegisteredPresenceLastIdleExitAt
	kernel.RegisteredDreamLivenessEvaluator = func(vaultDir string, now time.Time) kernel.DreamLivenessSnapshot {
		rep := vault.EvaluateDreamLiveness(vaultDir, now)
		return kernel.DreamLivenessSnapshot{
			HasRun:                          rep.HasRun,
			RunState:                        rep.RunState,
			LastCommittedAt:                 rep.LastCommittedAt,
			HeartbeatAt:                     rep.HeartbeatAt,
			StaleActiveRun:                  rep.StaleActiveRun,
			ConsecutiveSkippedVerifications: rep.ConsecutiveSkippedVerifications,
			SalientCount:                    rep.SalientCount,
			ActiveJournalDaysSinceCommit:    rep.ActiveJournalDaysSinceCommit,
			HasDelta:                        rep.HasDelta,
			LastNote:                        rep.LastNote,
		}
	}
	kernel.RegisteredPresenceLastIdleExitAt = radar.LastIdleExitAt
	t.Cleanup(func() {
		kernel.RegisteredDreamLivenessEvaluator = prevDream
		kernel.RegisteredPresenceLastIdleExitAt = prevIdle
	})
}

func writeHealthyDaemonStateForE2E(t *testing.T, vaultDir string, wakeAt, cronTickAt, heartbeatAt time.Time) {
	t.Helper()
	memDir := filepath.Join(vaultDir, "memory")
	if err := os.MkdirAll(memDir, 0o700); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}
	daemonDoc := map[string]interface{}{
		"pid":               os.Getpid(),
		"addr":              "127.0.0.1:4242",
		"startedAt":         wakeAt.UTC().Format(time.RFC3339),
		"lastWakeOrStartAt": wakeAt.UTC().Format(time.RFC3339),
		"lastCronTickAt":    cronTickAt.UTC().Format(time.RFC3339),
	}
	raw, _ := json.MarshalIndent(daemonDoc, "", "  ")
	if err := os.WriteFile(filepath.Join(memDir, "daemon.json"), raw, 0o600); err != nil {
		t.Fatalf("write daemon.json: %v", err)
	}
	if err := kernel.UpdateQuota(vaultDir, func(st *kernel.QuotaState) (bool, error) {
		st.LastHeartbeatAt = heartbeatAt.UTC().Format(time.RFC3339)
		st.CircuitOpen = false
		return true, nil
	}); err != nil {
		t.Fatalf("update quota heartbeat: %v", err)
	}
}

func writeCUJ64Connector(t *testing.T, vaultDir, id, account string, requiresDesktop, pollEnabled bool, script string) {
	t.Helper()
	binDir := filepath.Join(vaultDir, "testbin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir testbin: %v", err)
	}
	scriptPath := filepath.Join(binDir, id+"-driver.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write driver %s: %v", id, err)
	}
	manifest := map[string]interface{}{
		"schema_version":           1,
		"id":                       id,
		"description":              "CUJ-64 hermetic connector " + id,
		"participant_lock":         true,
		"allow_tainted_create":     false,
		"requires_desktop_session": requiresDesktop,
		"driver":                   map[string]interface{}{"command": []string{scriptPath}},
		"transport":                map[string]interface{}{"kind": "stdio"},
		"capabilities": map[string]interface{}{
			"poll":             map[string]interface{}{"enabled": pollEnabled},
			"read_quarantined": map[string]interface{}{"enabled": true},
			"inspect_thread":   map[string]interface{}{"enabled": true},
		},
	}
	if requiresDesktop {
		manifest["env_allow"] = []string{"ANTIGRAVITY_CREDENTIAL_SCOPE"}
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	connDir := filepath.Join(vaultDir, "connectors", id)
	if err := os.MkdirAll(connDir, 0o700); err != nil {
		t.Fatalf("mkdir connector dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(connDir, "connector.json"), raw, 0o600); err != nil {
		t.Fatalf("write connector.json: %v", err)
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      id,
		DefaultAccount: account,
		Accounts: map[string]connector.AccountInstance{
			account: {Email: "owner@example.com"},
		},
	}); err != nil {
		t.Fatalf("SaveInstance(%s): %v", id, err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	bBytes, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, bBytes); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}
}

func saveWatcherStateForE2E(t *testing.T, vaultDir string, st watcher.State) {
	t.Helper()
	st.SchemaVersion = 1
	p := filepath.Join(vaultDir, "memory", "watcher", "state.json")
	if err := store.With(context.Background(), store.RankWatcher, p+".lock", func(context.Context) error {
		return store.WriteJSONAtomic(p, st, 0o600)
	}); err != nil {
		t.Fatalf("save watcher state: %v", err)
	}
}

func saveTriggerCursorErrorsForE2E(t *testing.T, vaultDir, schedID string, consecutiveErrors int, lastErr string, now time.Time) {
	t.Helper()
	p := filepath.Join(vaultDir, "memory", "trigger_cursors.json")
	if err := store.With(context.Background(), store.RankTriggerCur, p+".lock", func(context.Context) error {
		doc := map[string]interface{}{
			schedID: map[string]interface{}{
				"lastCheckedAt":     now.UTC().Format(time.RFC3339),
				"lastStatus":        "error",
				"consecutiveErrors": consecutiveErrors,
				"lastError":         lastErr,
				"lastErrorAt":       now.UTC().Format(time.RFC3339),
			},
		}
		return store.WriteJSONAtomic(p, doc, 0o600)
	}); err != nil {
		t.Fatalf("save trigger_cursors.json: %v", err)
	}
}

// CUJ-64: RFC-0041 Phase 2A Subtraction (D2=2A, D3=3B, D4=4A), Radar Filename Stripping,
// and End-to-End Pipeline Liveness & Stall Observability (OBS-0..OBS-4).
func TestCUJ64_ProactiveSubtractionQuietHoldAndPipelineLivenessOBS0ToOBS4(t *testing.T) {
	wirePipelineHealthCallbacksForE2E(t)

	// 1. Template default contract (D4=4A): templates/triggers.yaml keeps gmail-inbox-watch
	//    without --connector=gmail and with ignore_idle: true.
	t.Run("TriggersTemplateD4AndDoctorCheck23", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")

		tmplRaw, err := os.ReadFile(filepath.Join(env.rootDir, "templates", "triggers.yaml"))
		if err != nil {
			t.Fatalf("read templates/triggers.yaml: %v", err)
		}
		tmplStr := string(tmplRaw)
		if !strings.Contains(tmplStr, "id: gmail-inbox-watch") {
			t.Fatalf("templates/triggers.yaml lost schedule id gmail-inbox-watch")
		}
		if strings.Contains(tmplStr, "--connector=gmail") {
			t.Fatalf("templates/triggers.yaml must drop --connector=gmail so unified watch precheck polls all connectors")
		}
		trigCfg, err := kernel.LoadEffectiveTriggers(env.vaultDir)
		if err != nil {
			t.Fatalf("LoadEffectiveTriggers: %v", err)
		}
		var watchSched *kernel.ScheduleTrigger
		for i := range trigCfg.Schedules {
			if trigCfg.Schedules[i].ID == "gmail-inbox-watch" {
				watchSched = &trigCfg.Schedules[i]
				break
			}
		}
		if watchSched == nil {
			t.Fatalf("expected gmail-inbox-watch schedule in initialized vault")
		}
		if !watchSched.IgnoreIdle {
			t.Fatalf("D4=4A violation: gmail-inbox-watch must have ignore_idle: true, got %+v", *watchSched)
		}
		if !kernel.ScheduleCoversConnector(*watchSched, "github") || !kernel.ScheduleCoversConnector(*watchSched, "gmail") {
			t.Fatalf("expected unified gmail-inbox-watch precheck_cmd %v to cover all connectors", watchSched.PrecheckCmd)
		}

		// Verify Check #23 is re-labeled strictly for RSI Outcome Grader (D3=3B) via compiled binary.
		docOut := mustRunV3(t, env, "doctor", "--json")
		var checks []doctor.CheckResult
		if err := json.Unmarshal([]byte(docOut), &checks); err != nil {
			t.Fatalf("parse doctor --json: %v\n%s", err, docOut)
		}
		foundCheck23 := false
		for _, c := range checks {
			if strings.Contains(c.Name, "RSI Outcome Grader") {
				foundCheck23 = true
			}
			if strings.Contains(strings.ToLower(c.Name), "editorial gate") {
				t.Fatalf("D3=3B violation: doctor still labels Stage C Editorial Gate: %+v", c)
			}
		}
		if !foundCheck23 {
			t.Fatalf("expected doctor check re-labeled for RSI Outcome Grader, got %d checks", len(checks))
		}
	})

	// 2. Phase 2A Subtraction (D3=3B): zero arithmetic drops on replayed urgent events,
	//    legacy config keys silently ignored, learned.md Suppress/Downrank/Cooldown honored.
	t.Run("SubtractionZeroArithmeticDropsAndLearnedTighten", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")

		legacyCfg := `proactive:
  editorial_gate_enabled: true
  prep_score_threshold: 95
  passive_tainted_surface_threshold: 95
  max_interrupts_per_batch: 5
`
		if err := os.WriteFile(filepath.Join(env.vaultDir, "config.yaml"), []byte(legacyCfg), 0o600); err != nil {
			t.Fatalf("write legacy config.yaml: %v", err)
		}
		pCfg := proactive.LoadConfig(env.vaultDir)
		if pCfg.MaxInterruptsPerBatch != 5 {
			t.Fatalf("expected MaxInterruptsPerBatch=5 with legacy keys ignored, got %+v", pCfg)
		}

		now := time.Date(2026, 12, 21, 16, 0, 0, 0, time.UTC)
		// Replay urgent passive tainted events (score 0 / no score) — 0 arithmetic drops!
		for i := 1; i <= 3; i++ {
			it := outbox.OutboxItem{
				ID:          fmt.Sprintf("urgent-replay-%d", i),
				Tier:        outbox.TierInterrupt,
				Tainted:     true,
				Connector:   "gmail",
				Account:     "primary",
				ThreadKey:   fmt.Sprintf("th-urgent-%d", i),
				Title:       fmt.Sprintf("Urgent production incident %d", i),
				Summary:     "Needs immediate action before deploy",
				SourceSkill: "inbox-triage",
			}
			dec := proactive.EvaluateDeterministicGate(it, "", pCfg, now)
			if dec.Verdict != "surface" {
				t.Fatalf("D3=3B violation: urgent event %d was dropped/downgraded by arithmetic gate: %+v", i, dec)
			}
		}

		// Verify learned.md Suppress:, Downrank:, and Cooldown: still tighten deterministically.
		learned := strings.Join([]string{
			"Suppress: newsletter digest",
			"Downrank: weekly metrics",
			"Cooldown: build bot 4h",
		}, "\n")
		if d := proactive.EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Weekly newsletter digest"}, learned, pCfg, now); d.Verdict != "drop" {
			t.Fatalf("expected Suppress: rule to drop, got %+v", d)
		}
		if d := proactive.EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Weekly metrics summary"}, learned, pCfg, now); d.Verdict != "rollup" {
			t.Fatalf("expected Downrank: rule to rollup, got %+v", d)
		}
		if d := proactive.EvaluateDeterministicGate(outbox.OutboxItem{Tainted: true, Title: "Build bot notice"}, learned, pCfg, now); d.Verdict != "rollup" {
			t.Fatalf("expected Cooldown: rule to rollup, got %+v", d)
		}
	})

	// 3. D2=2A Non-Destructive Quiet-Hours Hold: overnight urgent items stay TierInterrupt + StatusPending
	//    on ingest, DispatchPendingInterruptsUnified suppresses overnight delivery, and item waits in morning DECIDE.
	t.Run("D2ANonDestructiveQuietHoursHold", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")

		quietCfg := `timezone: "UTC"
attention:
  mode: balanced
  quiet_hours:
    enabled: true
    start: "22:00"
    end: "07:00"
    tz: "UTC"
    follow_active_tz: false
  coalesce_window: "0s"
`
		if err := os.WriteFile(filepath.Join(env.vaultDir, "config.yaml"), []byte(quietCfg), 0o600); err != nil {
			t.Fatalf("write quiet config: %v", err)
		}

		overnight := time.Date(2026, 12, 21, 2, 15, 0, 0, time.UTC)
		attCfg := outbox.LoadAttentionConfig(env.vaultDir)
		if !outbox.InQuietHoursForVault(env.vaultDir, attCfg, overnight) {
			t.Fatalf("precondition failed: expected overnight %s to be inside quiet hours (cfg=%+v)", overnight, attCfg.QuietHours)
		}
		added, _, err := outbox.AddWithOptions(env.vaultDir, outbox.OutboxItem{
			Tier:          outbox.TierInterrupt,
			Tainted:       true,
			Connector:     "gmail",
			Account:       "primary",
			ThreadKey:     "th-overnight-urgent",
			Title:         "Urgent overnight outage escalation",
			Summary:       "Database failover triggered at 02:10 UTC",
			PrepCompleted: true,
			PrepSummary:   "Approve failover checklist before morning traffic ramp",
			SourceSkill:   "inbox-triage",
			EmitterClass:  "tainted",
		}, outbox.AddOptions{}, overnight)
		if err != nil {
			t.Fatalf("outbox.AddWithOptions overnight: %v", err)
		}
		if added.Tier != outbox.TierInterrupt || added.Status != outbox.StatusPending || added.DowngradedBy == "quiet_hours" {
			t.Fatalf("D2=2A violation: overnight urgent item was destructively downgraded: tier=%s status=%s downgradedBy=%q", added.Tier, added.Status, added.DowngradedBy)
		}

		deliveredCount := 0
		dispatched, err := outbox.DispatchPendingInterruptsUnified(env.vaultDir, overnight, func(item outbox.OutboxItem, card string) (outbox.DispatchSurfaceOutcome, error) {
			deliveredCount++
			return outbox.DispatchSurfaceOutcome{FrontDeskDelivered: true}, nil
		})
		if err != nil {
			t.Fatalf("DispatchPendingInterruptsUnified overnight: %v", err)
		}
		if deliveredCount != 0 || len(dispatched) != 0 {
			t.Fatalf("expected overnight quiet-hours delivery suppression, got delivered=%d dispatched=%d", deliveredCount, len(dispatched))
		}

		// Morning (07:30 UTC): item appears directly in Needs Me DECIDE!
		morning := time.Date(2026, 12, 21, 7, 30, 0, 0, time.UTC)
		view, err := needsme.LoadView(env.vaultDir, morning, needsme.ViewOptions{})
		if err != nil {
			t.Fatalf("needsme.LoadView morning: %v", err)
		}
		foundInDecide := false
		for _, c := range view.Decide {
			if c.ID == added.ID {
				foundInDecide = true
				break
			}
		}
		if !foundInDecide {
			t.Fatalf("D2=2A violation: overnight urgent item %s missing from morning DECIDE (decide=%+v)", added.ID, view.Decide)
		}
	})

	// 4. Radar filename stripping: exclude *.go, *.py, *.tmp, *.json while preserving PR#42, PROJ-123, Workstreams.
	t.Run("RadarFilenameTokenStripping", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")
		now := time.Now().UTC()

		mustRunV3(t, env, "goals", "add", "--slug=payments-launch", "--title=Payments Launch", "--scope=engineering")

		jDir := filepath.Join(env.vaultDir, "memory", "journal", now.Format("2006-01-02"))
		if err := os.MkdirAll(jDir, 0o700); err != nil {
			t.Fatalf("mkdir journal: %v", err)
		}
		jEntry := hooks.JournalEntry{
			Timestamp:       now.Format(time.RFC3339),
			ConversationID:  "conv-radar-64",
			UserPrompt:      "Review PR#42 and PROJ-123 for Payments Launch in router.go script.py scratch.tmp package.json",
			ResponseSummary: "Updated router.go and package.json for PR#42 / PROJ-123",
			FilesModified:   []string{"internal/router.go", "tools/script.py", "tmp/scratch.tmp", "web/package.json"},
		}
		jBytes, _ := json.Marshal(jEntry)
		if err := os.WriteFile(filepath.Join(jDir, "conv-radar-64-1.json"), jBytes, 0o600); err != nil {
			t.Fatalf("write journal entry: %v", err)
		}

		if _, err := radar.RefreshTopOfMind(context.Background(), env.vaultDir, radar.RefreshOptions{Now: now}); err != nil {
			t.Fatalf("radar.RefreshTopOfMind: %v", err)
		}
		tom := radar.LoadTopOfMind(env.vaultDir)
		allTokens := make(map[string]bool)
		allLabels := make([]string, 0, len(tom.Topics))
		for _, topic := range tom.Topics {
			allLabels = append(allLabels, topic.Label)
			for _, tok := range topic.Tokens {
				allTokens[strings.ToLower(tok)] = true
			}
		}
		for _, banned := range []string{"router.go", "script.py", "scratch.tmp", "package.json"} {
			if allTokens[banned] {
				t.Fatalf("radar filename stripping failed: token %q leaked into top_of_mind (%+v)", banned, tom.Topics)
			}
		}
		for _, want := range []string{"pr#42", "proj-123"} {
			if !allTokens[want] {
				t.Fatalf("expected token %q preserved in top_of_mind, got tokens=%v labels=%v", want, allTokens, allLabels)
			}
		}
		foundWorkstream := false
		for _, lbl := range allLabels {
			if strings.Contains(lbl, "Payments Launch") {
				foundWorkstream = true
				break
			}
		}
		if !foundWorkstream {
			t.Fatalf("expected Workstream title 'Payments Launch' preserved, got labels=%v", allLabels)
		}
	})

	// 5. OBS-0..OBS-4 End-to-End: breaches, uncounted global + Needs Me banner, 4-surface parity,
	//    POST /api/watch/poll recovery (ForceBypassCooldown + desktop skip), auto-clear, and 0 false alerts.
	t.Run("OBS0ToOBS4ParityRecoveryAndZeroFalseAlerts", func(t *testing.T) {
		env := setupHQEnv(t)
		mustRunV3(t, env, "init")
		mustRunV3(t, env, "migrate")

		// Use fixed UTC timezone with quiet hours disabled so active-slot assertions are deterministic regardless of wall clock.
		cfgYAML := `timezone: "UTC"
attention:
  mode: balanced
  quiet_hours:
    enabled: false
`
		if err := os.WriteFile(filepath.Join(env.vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}

		// Register 1 standard pollable connector + 1 desktop-only connector.
		driverScript := `req=$(cat)
case "$req" in
  *'"op":"poll"'*)
    echo '{"protocol_version":"v1","ok":true,"items":[],"next_cursor":"cur-ok"}'
    ;;
  *)
    echo '{"protocol_version":"v1","ok":true}'
    ;;
esac`
		writeCUJ64Connector(t, env.vaultDir, "cuj64mail", "work", false, true, driverScript)
		writeCUJ64Connector(t, env.vaultDir, "cuj64desk", "desk", true, true, driverScript)

		now := time.Now().UTC()
		// 5a. Simulate OBS-0 DAEMON_STOPPED (no daemon.json, enabled gatekeeper schedules exist).
		phStopped := kernel.EvaluatePipelineHealth(env.vaultDir, now)
		if phStopped.Healthy || phStopped.DaemonState != "STOPPED" {
			t.Fatalf("expected OBS-0 DAEMON_STOPPED, got %+v", phStopped)
		}
		hasCode := func(ph kernel.PipelineHealthReport, code string) bool {
			for _, b := range ph.Breaches {
				if b.Code == code {
					return true
				}
			}
			return false
		}
		if !hasCode(phStopped, "DAEMON_STOPPED") {
			t.Fatalf("expected DAEMON_STOPPED breach, got %+v", phStopped.Breaches)
		}

		// 5b. Verify OBS-4 uncounted banner on GET / (global strip above .tab-nav + #panel-needs_me)
		//     while NeedsMe Counts.N == 0, AND 4-surface parity across status/doctor/brief/Zone-2.
		h := webui.NewHandler(env.vaultDir)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / returned %d: %s", rec.Code, rec.Body.String())
		}
		htmlBody := rec.Body.String()
		tabNavIdx := strings.Index(htmlBody, `class="tab-nav"`)
		globalStripIdx := strings.Index(htmlBody, `class="ph-global-strip"`)
		if tabNavIdx < 0 || globalStripIdx < 0 || globalStripIdx > tabNavIdx {
			t.Fatalf("expected global OBS-4 ph-global-strip rendered ABOVE .tab-nav (stripIdx=%d tabNavIdx=%d)", globalStripIdx, tabNavIdx)
		}
		if !strings.Contains(htmlBody, "DAEMON_STOPPED") && !strings.Contains(strings.ToLower(htmlBody), "daemon") {
			t.Fatalf("expected daemon breach detail in rendered console HTML")
		}
		viewEmpty, err := needsme.LoadView(env.vaultDir, now, needsme.ViewOptions{})
		if err != nil {
			t.Fatalf("needsme.LoadView: %v", err)
		}
		if viewEmpty.Counts.N != 0 {
			t.Fatalf("OBS-4 violation: pipeline breach must be strictly UNCOUNTED in Counts.N, got %d", viewEmpty.Counts.N)
		}

		// 4-surface parity: hq status, hq doctor --json, hq brief collect --json, radar.FormatZone2Section.
		statusOut := mustRunV3(t, env, "status")
		if !strings.Contains(strings.ToLower(statusOut), "daemon") && !strings.Contains(strings.ToLower(statusOut), "pipeline") {
			t.Fatalf("expected OBS-4 breach surfaced in hq status, got:\n%s", statusOut)
		}
		docOut := mustRunV3(t, env, "doctor", "--json")
		var docChecks []doctor.CheckResult
		if err := json.Unmarshal([]byte(docOut), &docChecks); err != nil {
			t.Fatalf("decode doctor --json: %v", err)
		}
		foundPipelineWarn := false
		for _, c := range docChecks {
			if strings.Contains(strings.ToLower(c.Name), "pipeline liveness") && c.Status == "WARN" {
				foundPipelineWarn = true
				break
			}
		}
		if !foundPipelineWarn {
			t.Fatalf("expected WARN Pipeline Liveness check in hq doctor --json, got %+v", docChecks)
		}
		briefOut := mustRunV3(t, env, "brief", "collect", "--json")
		var pkt brief.Packet
		if err := json.Unmarshal([]byte(briefOut), &pkt); err != nil {
			t.Fatalf("decode brief collect --json: %v\n%s", err, briefOut)
		}
		if pkt.PipelineHealth == nil || !pkt.PipelineHealth.HasBreaches() {
			t.Fatalf("expected degraded PipelineHealth in brief.Packet, got %+v", pkt.PipelineHealth)
		}
		zone2 := radar.FormatZone2Section(env.vaultDir, now, 550)
		if !strings.Contains(zone2, "⚠ Pipeline:") {
			t.Fatalf("expected compact '⚠ Pipeline:' line in Zone-2 even when recent==0 & Counts.N==0, got %q", zone2)
		}
		if len(zone2) > 550 {
			t.Fatalf("Zone-2 exceeded 550 B cap: len=%d", len(zone2))
		}

		// 5c. Simulate UNSCHEDULED (remove watch schedule from triggers.yaml), then restore schedule
		//     and simulate STALE (>2h / >=4 missed slots), GATE_KILL (OBS-2b), and DREAM_STALLED (OBS-3).
		origTriggers, err := os.ReadFile(filepath.Join(env.vaultDir, "triggers.yaml"))
		if err != nil {
			t.Fatalf("read triggers.yaml: %v", err)
		}
		// Write triggers.yaml with only sleep-consolidate (no watch precheck schedule).
		noWatchTriggers := `schedules:
  - id: sleep-consolidate
    cron: "30 23 * * *"
    mode: daemon_gatekeeper
    skill: sleep-consolidate
    precheck_cmd: ["hq", "memory", "dream-plan", "--precheck"]
`
		if err := os.WriteFile(filepath.Join(env.vaultDir, "triggers.yaml"), []byte(noWatchTriggers), 0o600); err != nil {
			t.Fatalf("write noWatchTriggers: %v", err)
		}
		writeHealthyDaemonStateForE2E(t, env.vaultDir, now.Add(-6*time.Hour), now.Add(-30*time.Second), now.Add(-1*time.Minute))
		phUnsched := kernel.EvaluatePipelineHealth(env.vaultDir, now)
		if !hasCode(phUnsched, "UNSCHEDULED") {
			t.Fatalf("expected OBS-1a UNSCHEDULED breach when no watch precheck schedule exists, got %+v", phUnsched.Breaches)
		}

		// Restore unified triggers.yaml and simulate STALE + CooldownUntil + GATE_KILL + DREAM_STALLED.
		if err := os.WriteFile(filepath.Join(env.vaultDir, "triggers.yaml"), origTriggers, 0o600); err != nil {
			t.Fatalf("restore triggers.yaml: %v", err)
		}
		saveWatcherStateForE2E(t, env.vaultDir, watcher.State{
			Accounts: map[string]watcher.AccountWatchState{
				"cuj64mail:work": {
					Connector:            "cuj64mail",
					Account:              "work",
					FirstSeenAt:          now.Add(-24 * time.Hour).Format(time.RFC3339),
					LastPolledAt:         now.Add(-5 * time.Hour).Format(time.RFC3339),
					LastSuccessfulPollAt: now.Add(-5 * time.Hour).Format(time.RFC3339),
					CooldownUntil:        now.Add(2 * time.Hour).Format(time.RFC3339),
					CooldownCode:         "rate_limited",
					LastStatus:           "ok",
				},
			},
		})
		for i := 0; i < 3; i++ {
			metrics.Count(env.vaultDir, "proactive.funnel.dropped_gate", 1, metrics.Attr("source", "test"))
		}
		saveTriggerCursorErrorsForE2E(t, env.vaultDir, "sleep-consolidate", 3, "simulated nightly crash", now)

		phMulti := kernel.EvaluatePipelineHealth(env.vaultDir, now)
		for _, wantCode := range []string{"STALE", "GATE_KILL", "DREAM_STALLED"} {
			if !hasCode(phMulti, wantCode) {
				t.Fatalf("expected breach %s in PipelineHealth, got %+v", wantCode, phMulti.Breaches)
			}
		}

		// 5d. Recovery via POST /api/watch/poll: ForceBypassCooldown recovers cuj64mail:work despite future CooldownUntil,
		//     and skips offline desktop connector cuj64desk cleanly without incrementing ConsecutiveDesktopPause.
		recBefore := httptest.NewRecorder()
		h.ServeHTTP(recBefore, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
		csrf := extractE2ECSRFToken(t, recBefore.Body.String())

		pollBody, _ := json.Marshal(map[string]interface{}{"connector": ""})
		pollReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/watch/poll", bytes.NewReader(pollBody))
		pollReq.Header.Set("Content-Type", "application/json")
		pollReq.Header.Set("Origin", "http://127.0.0.1:4242")
		pollReq.Header.Set("X-HQ-CSRF-Token", csrf)
		pollRec := httptest.NewRecorder()
		h.ServeHTTP(pollRec, pollReq)
		if pollRec.Code != http.StatusOK {
			t.Fatalf("POST /api/watch/poll failed (%d): %s", pollRec.Code, pollRec.Body.String())
		}
		var pollResp struct {
			OK             bool                            `json:"ok"`
			Results        []watcher.AccountPrecheckResult `json:"results"`
			PipelineHealth kernel.PipelineHealthReport     `json:"pipelineHealth"`
		}
		if err := json.Unmarshal(pollRec.Body.Bytes(), &pollResp); err != nil {
			t.Fatalf("decode /api/watch/poll response: %v", err)
		}
		if !pollResp.OK {
			t.Fatalf("expected ok=true from /api/watch/poll, got %s", pollRec.Body.String())
		}
		if hasCode(pollResp.PipelineHealth, "STALE") {
			t.Fatalf("expected ForceBypassCooldown /api/watch/poll to clear STALE breach, got %+v", pollResp.PipelineHealth.Breaches)
		}
		// Verify desktop-only account skipped cleanly without incrementing ConsecutiveDesktopPause.
		wStateAfter, err := watcher.LoadState(context.Background(), env.vaultDir)
		if err != nil {
			t.Fatalf("LoadState after poll: %v", err)
		}
		if deskSt, ok := wStateAfter.Accounts["cuj64desk:desk"]; ok && deskSt.ConsecutiveDesktopPause != 0 {
			t.Fatalf("expected desktop-only account skip without ConsecutiveDesktopPause++, got %+v", deskSt)
		}

		// Clear OBS-2 (surface 1 DECIDE item) and OBS-3 (record successful dream commit outcome) -> banner auto-clears!
		metrics.Count(env.vaultDir, "proactive.funnel.surfaced_decide", 1, metrics.Attr("source", "test"))
		kernel.RecordGatekeeperWorkerOutcome(env.vaultDir, "sleep-consolidate", true, "", time.Now().UTC())

		phRecovered := kernel.EvaluatePipelineHealth(env.vaultDir, time.Now().UTC())
		if !phRecovered.Healthy || len(phRecovered.Breaches) != 0 {
			t.Fatalf("expected full auto-clear after recovery, got %+v", phRecovered)
		}
		recAfter := httptest.NewRecorder()
		h.ServeHTTP(recAfter, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
		if !strings.Contains(recAfter.Body.String(), `<div id="pipeline-health-global-strip" hidden>`) {
			t.Fatalf("expected OBS-4 global pipeline strip to auto-clear (hidden) on GET / once healthy")
		}
		recState := httptest.NewRecorder()
		h.ServeHTTP(recState, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/state", nil))
		var stResp struct {
			PipelineHealth kernel.PipelineHealthReport `json:"pipelineHealth"`
		}
		if err := json.Unmarshal(recState.Body.Bytes(), &stResp); err != nil || !stResp.PipelineHealth.Healthy || stResp.PipelineHealth.BreachCount != 0 {
			t.Fatalf("expected GET /api/state cache invalidated & healthy after recovery: err=%v ph=%+v", err, stResp.PipelineHealth)
		}

		// 5e. Zero false alerts matrix: PAUSED_BY_USER, laptop sleep-grace (LastWakeOrStartAt & ResumedAt),
		//     quiet hours, and weekend ActiveWeekdayDuration.
		staleAt := now.Add(-6 * time.Hour)
		saveWatcherStateForE2E(t, env.vaultDir, watcher.State{
			Accounts: map[string]watcher.AccountWatchState{
				"cuj64mail:work": {
					Connector:            "cuj64mail",
					Account:              "work",
					FirstSeenAt:          now.Add(-48 * time.Hour).Format(time.RFC3339),
					LastSuccessfulPollAt: staleAt.Format(time.RFC3339),
					LastStatus:           "ok",
				},
			},
		})
		// (i) Laptop sleep-grace via recent LastWakeOrStartAt (10m ago < 35m grace).
		writeHealthyDaemonStateForE2E(t, env.vaultDir, now.Add(-10*time.Minute), now.Add(-30*time.Second), now.Add(-1*time.Minute))
		phWakeGrace := kernel.EvaluatePipelineHealth(env.vaultDir, now)
		if hasCode(phWakeGrace, "STALE") {
			t.Fatalf("false STALE alert during laptop sleep-grace (LastWakeOrStartAt 10m ago): %+v", phWakeGrace)
		}

		// (ii) Post-resume grace via ScheduleOverride.ResumedAt (10m ago) even when daemon started 8h ago.
		writeHealthyDaemonStateForE2E(t, env.vaultDir, now.Add(-8*time.Hour), now.Add(-30*time.Second), now.Add(-1*time.Minute))
		if _, _, err := extension.SetSchedulePaused(context.Background(), env.vaultDir, "core/gmail-inbox-watch", false, "", "", now.Add(-10*time.Minute)); err != nil {
			t.Fatalf("SetSchedulePaused resume: %v", err)
		}
		phResumeGrace := kernel.EvaluatePipelineHealth(env.vaultDir, now)
		if hasCode(phResumeGrace, "STALE") {
			t.Fatalf("false STALE alert during schedule ResumedAt grace: %+v", phResumeGrace)
		}

		// (iii) PAUSED_BY_USER (schedule disabled via ScheduleOverride) -> Healthy=true, 0 breaches.
		if _, _, err := extension.SetSchedulePaused(context.Background(), env.vaultDir, "core/gmail-inbox-watch", true, "owner paused", "", now); err != nil {
			t.Fatalf("SetSchedulePaused pause: %v", err)
		}
		phPaused := kernel.EvaluatePipelineHealth(env.vaultDir, now)
		if hasCode(phPaused, "STALE") || hasCode(phPaused, "UNSCHEDULED") {
			t.Fatalf("false alert for PAUSED_BY_USER schedule: %+v", phPaused)
		}
		// Reset schedule override for quiet-hours check.
		_ = extension.UpdateVaultState(context.Background(), env.vaultDir, func(st *extension.VaultState) error {
			delete(st.ScheduleOverrides, "core/gmail-inbox-watch")
			return nil
		})

		// (iv) Quiet hours: quiet window covering the entire 6h gap yields 0 missed eligible slots and 0 false STALE alerts.
		allQuietCfg := `timezone: "UTC"
attention:
  mode: balanced
  quiet_hours:
    enabled: true
    start: "00:00"
    end: "23:59"
    tz: "UTC"
    follow_active_tz: false
`
		if err := os.WriteFile(filepath.Join(env.vaultDir, "config.yaml"), []byte(allQuietCfg), 0o600); err != nil {
			t.Fatalf("write allQuietCfg: %v", err)
		}
		quietEvalNow := time.Date(now.Year(), now.Month(), now.Day(), 15, 0, 0, 0, time.UTC)
		saveWatcherStateForE2E(t, env.vaultDir, watcher.State{
			Accounts: map[string]watcher.AccountWatchState{
				"cuj64mail:work": {
					Connector:            "cuj64mail",
					Account:              "work",
					FirstSeenAt:          quietEvalNow.Add(-48 * time.Hour).Format(time.RFC3339),
					LastSuccessfulPollAt: quietEvalNow.Add(-6 * time.Hour).Format(time.RFC3339),
					LastStatus:           "ok",
				},
			},
		})
		writeHealthyDaemonStateForE2E(t, env.vaultDir, quietEvalNow.Add(-12*time.Hour), quietEvalNow.Add(-30*time.Second), quietEvalNow.Add(-1*time.Minute))
		phQuiet := kernel.EvaluatePipelineHealth(env.vaultDir, quietEvalNow)
		if hasCode(phQuiet, "STALE") {
			t.Fatalf("false STALE alert during quiet hours: %+v", phQuiet)
		}

		// (v) Weekend non-weekday duration: Fri 18:00 UTC -> Mon 09:00 UTC has only 15h active weekday time (< 72h),
		//     so OBS-1c silent-zero probe does not falsely fire over a weekend.
		friEvening := time.Date(2026, 12, 18, 18, 0, 0, 0, time.UTC)
		monMorning := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
		if dur := watcher.ActiveWeekdayDuration(friEvening, monMorning, time.UTC); dur != 15*time.Hour {
			t.Fatalf("expected 15h active weekday duration across weekend, got %v", dur)
		}
		if watcher.NeedsSilentZeroProbe(watcher.AccountWatchState{
			LastNonEmptyPollAt:   friEvening.Format(time.RFC3339),
			ConsecutiveZeroPolls: 200,
		}, monMorning, time.UTC) {
			t.Fatalf("false OBS-1c silent-zero probe across a weekend (only 15h active weekday elapsed)")
		}
	})
}

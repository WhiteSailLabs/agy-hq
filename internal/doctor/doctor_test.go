package doctor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func TestRunWithObs_ConnectorContractCheckAndCoreDiagnostics(t *testing.T) {
	t.Setenv("HQ_VAULT_DIR", "")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
	t.Setenv("HQ_TELEMETRY", "0")

	root := t.TempDir()
	vaultDir := filepath.Join(root, "local")
	if _, err := vault.Init(vaultDir, ""); err != nil {
		t.Fatalf("vault.Init: %v", err)
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      "gcalendar",
		DefaultAccount: "primary",
		Accounts: map[string]connector.AccountInstance{
			"primary": {Email: "user@example.com", TransportKind: "cli"},
		},
	}); err != nil {
		t.Fatalf("SaveInstance(gcalendar): %v", err)
	}

	results := RunWithObs(vaultDir, &obs.DashboardSummary{})
	if len(results) == 0 {
		t.Fatalf("expected non-empty doctor results")
	}

	foundContractPass := false
	foundRSI := false
	for _, r := range results {
		if r.Name == "Connector Contract (connector.contract:gcalendar)" && r.Status == "PASS" {
			foundContractPass = true
		}
		if r.Name == "RSI Engine Health" && r.Status == "PASS" {
			foundRSI = true
		}
	}
	if !foundContractPass {
		t.Fatalf("expected embedded gcalendar connector contract PASS in doctor.RunWithObs, got %+v", results)
	}
	if !foundRSI {
		t.Fatalf("expected RSI Engine Health PASS in doctor.RunWithObs, got %+v", results)
	}

	// Override gcalendar connector with legacy "list" & top-level "freebusy" verbs -> doctor MUST warn.
	ovrDir := filepath.Join(vaultDir, "connectors", "gcalendar")
	if err := os.MkdirAll(ovrDir, 0o755); err != nil {
		t.Fatalf("mkdir override dir: %v", err)
	}
	legacyManifest := `{
  "schema_version": 1,
  "id": "gcalendar",
  "driver": {"builtin": "gcalendar"},
  "transport": {
    "kind": "cli",
    "cli": {
      "verbs": {
        "freebusy": ["freebusy", "--start={{start}}", "--end={{end}}", "--json"],
        "events": ["list", "--start={{start}}", "--end={{end}}", "--json"]
      }
    }
  },
  "capabilities": {
    "brief": {"enabled": true, "quarantined": true}
  }
}`
	if err := os.WriteFile(filepath.Join(ovrDir, "connector.json"), []byte(legacyManifest), 0o644); err != nil {
		t.Fatalf("write legacy override manifest: %v", err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	rawBundle, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal trust bundle: %v", err)
	}
	if err := extension.ApplyTrustBundle(vaultDir, rawBundle); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}

	resultsWarn := RunWithObs(vaultDir, &obs.DashboardSummary{})
	foundContractWarn := false
	for _, r := range resultsWarn {
		if r.Name == "Connector Contract (connector.contract:gcalendar)" &&
			r.Status == "WARN" &&
			strings.Contains(r.Detail, "legacy/unknown") &&
			strings.Contains(r.Detail, "deprecated top-level") {
			foundContractWarn = true
			break
		}
	}
	if !foundContractWarn {
		t.Fatalf("expected legacy gcalendar verbs to emit Connector Contract WARN, got %+v", resultsWarn)
	}
}

func TestRunWithObs_PipelineLivenessAndPrecheckScheduleCoverage(t *testing.T) {
	t.Setenv("HQ_VAULT_DIR", "")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
	t.Setenv("HQ_TELEMETRY", "0")

	root := t.TempDir()
	vaultDir := filepath.Join(root, "local")
	if _, err := vault.Init(vaultDir, ""); err != nil {
		t.Fatalf("vault.Init: %v", err)
	}

	// 1. Custom watch schedule IDs (not "gmail-inbox-watch") matched via precheck_cmd for Check #21,
	//    plus stopped daemon + 3 consecutive sleep-consolidate errors for Check #25 WARN.
	triggersYAML := `schedules:
  - id: custom-unified-watch
    cron: "*/15 * * * *"
    tz_mode: fixed
    enabled: true
    mode: daemon_gatekeeper
    skill: inbox-triage
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
  - id: custom-gchat-watch
    cron: "*/15 * * * *"
    tz_mode: fixed
    enabled: true
    mode: daemon_gatekeeper
    skill: inbox-triage
    precheck_cmd: ["hq", "watch", "precheck", "--connector=gchat", "--json"]
  - id: sleep-consolidate
    cron: "30 2 * * *"
    tz_mode: fixed
    enabled: true
    mode: daemon_gatekeeper
    skill: sleep-consolidate
    precheck_cmd: ["hq", "memory", "dream", "precheck"]
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(triggersYAML), 0o600); err != nil {
		t.Fatalf("write triggers.yaml: %v", err)
	}
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		kernel.RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", false, "synthetic dream timeout 42", now)
	}

	results := RunWithObs(vaultDir, &obs.DashboardSummary{})
	var tzCheck, pipeCheck *CheckResult
	for i := range results {
		switch results[i].Name {
		case "Active TZ, Live Monitors & Corroboration":
			tzCheck = &results[i]
		case "Pipeline Liveness":
			pipeCheck = &results[i]
		}
	}
	if tzCheck == nil || tzCheck.Status != "WARN" {
		t.Fatalf("expected Active TZ WARN for fixed-TZ watch schedules, got %+v", tzCheck)
	}
	if !strings.Contains(tzCheck.Detail, "custom-unified-watch") || !strings.Contains(tzCheck.Detail, "custom-gchat-watch") {
		t.Fatalf("expected precheck_cmd watch schedules flagged in Check #21, got: %s", tzCheck.Detail)
	}
	if strings.Contains(tzCheck.Detail, "sleep-consolidate") {
		t.Fatalf("expected non-watch sleep-consolidate not flagged as fixed-TZ watch schedule, got: %s", tzCheck.Detail)
	}

	if pipeCheck == nil || pipeCheck.Status != "WARN" {
		t.Fatalf("expected Check #25 Pipeline Liveness WARN when breached, got %+v", pipeCheck)
	}
	for _, want := range []string{"DAEMON_STOPPED(daemon)", "DREAM_STALLED(sleep-consolidate)", "synthetic dream timeout 42"} {
		if !strings.Contains(pipeCheck.Detail, want) {
			t.Fatalf("expected Pipeline Liveness WARN detail to include %q, got: %s", want, pipeCheck.Detail)
		}
	}

	// 2. Healthy state: pause gatekeeper schedules and clear sleep-consolidate errors -> Check #25 PASS.
	pausedYAML := `schedules:
  - id: custom-unified-watch
    cron: "*/15 * * * *"
    tz_mode: active
    enabled: false
    mode: daemon_gatekeeper
    skill: inbox-triage
    precheck_cmd: ["hq", "watch", "precheck", "--json"]
  - id: sleep-consolidate
    cron: "30 2 * * *"
    tz_mode: active
    enabled: false
    mode: daemon_gatekeeper
    skill: sleep-consolidate
    precheck_cmd: ["hq", "memory", "dream", "precheck"]
`
	if err := os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(pausedYAML), 0o600); err != nil {
		t.Fatalf("write paused triggers.yaml: %v", err)
	}
	kernel.RecordGatekeeperWorkerOutcome(vaultDir, "sleep-consolidate", true, "", now)

	resultsOK := RunWithObs(vaultDir, &obs.DashboardSummary{})
	var pipeOK *CheckResult
	for i := range resultsOK {
		if resultsOK[i].Name == "Pipeline Liveness" {
			pipeOK = &resultsOK[i]
			break
		}
	}
	if pipeOK == nil || pipeOK.Status != "PASS" {
		t.Fatalf("expected Check #25 Pipeline Liveness PASS when healthy, got %+v", pipeOK)
	}
	for _, want := range []string{"daemon=", "connectors=", "funnel", "dream="} {
		if !strings.Contains(pipeOK.Detail, want) {
			t.Fatalf("expected healthy Pipeline Liveness detail to include %q, got: %s", want, pipeOK.Detail)
		}
	}
}

func TestRunWithObs_HarnessTelemetryDailyCapWarn(t *testing.T) {
	t.Setenv("HQ_VAULT_DIR", "")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
	t.Setenv("HQ_TELEMETRY", "")
	t.Setenv("HQ_OBS_METRICS", "")

	root := t.TempDir()
	vaultDir := filepath.Join(root, "local")
	if _, err := vault.Init(vaultDir, ""); err != nil {
		t.Fatalf("vault.Init: %v", err)
	}

	// Case 1: Daily .cap_hit marker present -> doctor Check #22 emits WARN.
	now := time.Now().UTC()
	markerPath := metrics.DailyCapHitMarkerPath(vaultDir, now)
	if err := os.MkdirAll(filepath.Dir(markerPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte(now.Format(time.RFC3339)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	results := RunWithObs(vaultDir, &obs.DashboardSummary{})
	var telCheck *CheckResult
	for i := range results {
		if results[i].Name == "Harness Telemetry & SLOs" {
			telCheck = &results[i]
			break
		}
	}
	if telCheck == nil || telCheck.Status != "WARN" {
		t.Fatalf("expected Harness Telemetry & SLOs WARN when daily cap marker exists, got %+v", telCheck)
	}
	if !strings.Contains(telCheck.Detail, "Daily general telemetry cap reached") || !strings.Contains(telCheck.Detail, "proactive.funnel.* preserved") {
		t.Fatalf("unexpected cap-hit doctor detail: %q", telCheck.Detail)
	}

	// Case 2: No today marker, but rolling 24h RuntimeMetricsSummary contains obs.metrics.cap_reached -> still WARN.
	_ = os.Remove(markerPath)
	results2 := RunWithObs(vaultDir, &obs.DashboardSummary{
		RuntimeMetrics: &obs.RuntimeMetricsSummary{
			Window: "24h",
			Counters: []metrics.MetricSummary{
				{Name: "obs.metrics.cap_reached", Kind: metrics.KindCounter, Count: 1, Sum: 1},
			},
		},
	})
	var telCheck2 *CheckResult
	for i := range results2 {
		if results2[i].Name == "Harness Telemetry & SLOs" {
			telCheck2 = &results2[i]
			break
		}
	}
	if telCheck2 == nil || telCheck2.Status != "WARN" || !strings.Contains(telCheck2.Detail, "Daily general telemetry cap reached") {
		t.Fatalf("expected Harness Telemetry & SLOs WARN from 24h obs.metrics.cap_reached counter, got %+v", telCheck2)
	}
}

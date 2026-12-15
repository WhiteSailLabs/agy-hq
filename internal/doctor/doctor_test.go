package doctor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/obs"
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

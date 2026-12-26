package offer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/extension"
)

func TestValidateLiveOfferContractsDetectsUnresolvablePlaceholders(t *testing.T) {
	vaultDir := t.TempDir()
	connDir := filepath.Join(vaultDir, "connectors", "custom-mail")
	if err := os.MkdirAll(connDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Declare a send_reply verb that requires {{unmapped_flag}} not declared in recipient_params
	// and not auto-populated by StageOffer -> live contract check MUST fail without running any binary.
	manifest := `{
  "schema_version": 1,
  "id": "custom-mail",
  "channel_kind": "email",
  "driver": {"builtin": "jsonmap"},
  "transport": {
    "kind": "cli",
    "cli": {
      "path": "/bin/echo",
      "verbs": {
        "send_ok": ["send", "--to={{to}}", "--thread={{thread_key}}", "--body-file={{payload_file}}"],
        "send_broken": ["send", "--to={{to}}", "--mystery={{unmapped_flag}}", "--body-file={{payload_file}}"]
      }
    }
  },
  "capabilities": {
    "offers": {
      "reply": {
        "verb": "send_ok",
        "delivery_mode": "direct_send",
        "recipient_params": {"to": "email"}
      },
      "send_reply": {
        "verb": "send_broken",
        "delivery_mode": "direct_send",
        "recipient_params": {"to": "email"}
      }
    }
  }
}`
	if err := os.WriteFile(filepath.Join(connDir, "connector.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	enabled := true
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      "custom-mail",
		Enabled:        &enabled,
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}); err != nil {
		t.Fatal(err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatal(err)
	}
	rawBundle, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, rawBundle); err != nil {
		t.Fatal(err)
	}

	results := ValidateLiveOfferContracts(vaultDir)
	byKey := map[string]OfferContractResult{}
	for _, r := range results {
		byKey[r.Connector+":"+r.Action] = r
	}
	if okRes, ok := byKey["custom-mail:reply"]; !ok || !okRes.OK {
		t.Fatalf("expected custom-mail:reply to pass contract, got %+v", okRes)
	}
	if badRes, ok := byKey["custom-mail:send_reply"]; !ok || badRes.OK || !strings.Contains(badRes.Detail, "unmapped_flag") {
		t.Fatalf("expected custom-mail:send_reply to fail on unmapped_flag, got %+v", badRes)
	}
	broken := BrokenOfferActions(vaultDir)
	if _, ok := broken["custom-mail:reply"]; ok {
		t.Fatalf("expected custom-mail:reply absent from BrokenOfferActions, got %+v", broken)
	}
	reason, ok := broken["custom-mail:send_reply"]
	if !ok || !strings.Contains(reason, "unmapped_flag") {
		t.Fatalf("expected custom-mail:send_reply in BrokenOfferActions, got %+v", broken)
	}
}

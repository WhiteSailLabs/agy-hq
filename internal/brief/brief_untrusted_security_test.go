package brief

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestCollectWithholdsUntrustedProposalsPhase0b(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// Trusted pending proposal
	if _, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "TRUSTED_PROPOSAL_VISIBLE",
		CommandArgv: []string{"/bin/echo", "ok"},
	}); err != nil {
		t.Fatal(err)
	}
	// Untrusted expired proposal
	if _, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		Summary:         "SECRET_EXPIRED_BRIEF_OFFER",
		CommandArgv:     []string{"/bin/echo", "x"},
		Metadata:        map[string]string{"expiresAt": now.Add(-time.Hour).Format(time.RFC3339)},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.ExpireStaleProposals(vaultDir, now); err != nil {
		t.Fatal(err)
	}
	// Untrusted pending proposal
	if _, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		Summary:         "SECRET_PENDING_BRIEF_OFFER",
		CommandArgv:     []string{"/bin/echo", "y"},
	}); err != nil {
		t.Fatal(err)
	}

	pkt, err := Collect(context.Background(), vaultDir, CollectOptions{Now: now})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	raw, _ := json.Marshal(pkt)
	s := string(raw)
	if !strings.Contains(s, "TRUSTED_PROPOSAL_VISIBLE") {
		t.Fatalf("expected trusted proposal in brief packet, got: %s", s)
	}
	for _, secret := range []string{"SECRET_PENDING_BRIEF_OFFER", "SECRET_EXPIRED_BRIEF_OFFER"} {
		if strings.Contains(s, secret) {
			t.Fatalf("untrusted proposal secret %q leaked into brief packet: %s", secret, s)
		}
	}
	if pkt.UntrustedProposalsWithheld != 2 {
		t.Fatalf("expected UntrustedProposalsWithheld=2, got %d", pkt.UntrustedProposalsWithheld)
	}
}

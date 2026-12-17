package pulse

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestPulseD1SkipsUntrustedOffersAndD6ScrubsUntrustedPhase0b(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// Seed D1 slot + matching entity so ctxBullets is non-empty
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "pulse"), 0o700)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "entities"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "entities", "alice.md"), []byte("# Alice\n"), 0o600)
	calBytes, _ := json.Marshal([]CalendarSlot{
		{ID: "ev-1", Title: "Sync with Alice", StartAt: now.Add(20 * time.Minute).Format(time.RFC3339), Attendees: []string{"alice@example.com"}, OrganizerSelf: true},
	})
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "pulse", "calendar_cache.json"), calBytes, 0o600)

	// Expired untrusted connector_offer
	expOffer, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "th-secret",
		Summary:         "SECRET_EXPIRED_OFFER_SUMMARY",
		CommandArgv:     []string{"/bin/echo", "x"},
		Metadata:        map[string]string{"expiresAt": now.Add(-time.Hour).Format(time.RFC3339)},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions expOffer: %v", err)
	}
	if _, err := approvals.ExpireStaleProposals(vaultDir, now); err != nil {
		t.Fatalf("ExpireStaleProposals: %v", err)
	}

	// Expiring soon untrusted connector_offer
	soonOffer, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "th-soon",
		Summary:         "SECRET_SOON_OFFER_SUMMARY",
		CommandArgv:     []string{"/bin/echo", "y"},
		Metadata:        map[string]string{"expiresAt": now.Add(30 * time.Minute).Format(time.RFC3339)},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions soonOffer: %v", err)
	}

	if _, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now}); err != nil {
		t.Fatalf("RunPrecheck: %v", err)
	}

	items, err := outbox.LoadAll(vaultDir)
	if err != nil {
		t.Fatalf("outbox.LoadAll: %v", err)
	}
	sawD1, sawSoon, sawExp := false, false, false
	for _, it := range items {
		switch it.IncidentKey {
		case "pulse:d1:ev-1":
			sawD1 = true
			if strings.Contains(it.Summary, expOffer.ID) {
				t.Fatalf("expected D1 not to attach expired untrusted offer %s, got: %s", expOffer.ID, it.Summary)
			}
			for _, d := range it.Decisions {
				if d.ProposalID == expOffer.ID {
					t.Fatalf("expected D1 not to emit restage decision for untrusted offer %s", expOffer.ID)
				}
			}
		case "pulse:proposal:" + soonOffer.ID:
			sawSoon = true
			if !it.Tainted || it.Tier != outbox.TierBriefRollup {
				t.Errorf("expected D6 expiring untrusted offer tainted+brief_rollup, got tainted=%v tier=%s", it.Tainted, it.Tier)
			}
			if strings.Contains(it.Title, "SECRET_SOON_OFFER_SUMMARY") {
				t.Errorf("expected D6 expiring untrusted title scrubbed, got %q", it.Title)
			}
		case "pulse:proposal:" + expOffer.ID:
			sawExp = true
			if !it.Tainted || it.Tier != outbox.TierBriefRollup {
				t.Errorf("expected D6 expired untrusted offer tainted+brief_rollup, got tainted=%v tier=%s", it.Tainted, it.Tier)
			}
			if strings.Contains(it.Title, "SECRET_EXPIRED_OFFER_SUMMARY") {
				t.Errorf("expected D6 expired untrusted title scrubbed, got %q", it.Title)
			}
		}
	}
	if !sawD1 || !sawSoon || !sawExp {
		t.Fatalf("missing expected pulse items: d1=%v soon=%v exp=%v (items=%+v)", sawD1, sawSoon, sawExp, items)
	}
}

package offer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func TestRFC0042_PR2_StageOfferGrantEnforcementAndRedraftAfterReject(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// Seed a staged gmail thread so StageOffer works offline without live connector execution.
	qt := connector.QuarantinedThread{
		Connector:                 "gmail",
		Account:                   "work",
		ThreadKey:                 "thr-redraft-1",
		HeadItemID:                "msg-head-42",
		SubjectOrRoom:             "Schema review",
		AuthenticatedParticipants: []string{"alice@example.com"},
		Messages: []connector.QuarantinedMessage{
			{ItemID: "msg-head-42", Sender: "alice@example.com", Timestamp: now.Format(time.RFC3339), Body: "Please review the schema PR."},
		},
	}
	if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", "thr-redraft-1", qt, now.Add(time.Second), now.Add(time.Second), "daemon_dispatch"); err != nil {
		t.Fatal(err)
	}
	// Configure gmail account in vault config.yaml so Resolve resolves "work" cleanly.
	cfg := `connectors:
  gmail:
    enabled: true
    default_account: work
    accounts:
      work:
        email: owner@example.com
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. research: session whose Grant.AllowedHQVerbs excludes "offer stage" MUST be rejected by StageOffer directly.
	researchConv := "conv-research-no-offer"
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    researchConv,
		Source:    "connector:gmail",
		Connector: "gmail",
		Account:   "work",
		ScopedTargets: []taint.ScopedTarget{{
			Connector: "gmail", Account: "work", ThreadKey: "thr-redraft-1",
		}},
		Grant: &taint.SessionGrant{
			GrantID:        "bgro-research",
			Profile:        taint.ProfileBackgroundReadOnly,
			AllowedHQVerbs: []string{"watch read", "outbox add"},
			ScopedTargets:  []taint.ScopedTarget{{Connector: "gmail", Account: "work", ThreadKey: "thr-redraft-1"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	_, err := StageOffer(context.Background(), vaultDir, StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "reply",
		ThreadKey: "thr-redraft-1",
		Params:    map[string]string{"to": "alice@example.com"},
		Body:      "Research should not stage offers.",
		FlagConv:  researchConv,
	})
	if err == nil || !strings.Contains(err.Error(), "allowed_hq_verbs excludes offer stage") {
		t.Fatalf("expected grant-level offer stage denial, got err=%v", err)
	}

	// Seed prior REJECTED intervention for msg-head-42.
	appendIntervention := func(dec string) {
		rec := approvals.InterventionRecord{
			Timestamp: now.Format(time.RFC3339),
			Decision:  dec,
			Proposal: approvals.Proposal{
				ID:              "prop-" + dec,
				ActionType:      "connector_offer",
				TargetConnector: "gmail",
				TargetAccount:   "work",
				TargetThreadKey: "thr-redraft-1",
				Metadata: map[string]string{
					"expectedHeadItemId": "msg-head-42",
					"threadKey":          "thr-redraft-1",
				},
			},
		}
		b, mErr := json.Marshal(rec)
		if mErr != nil {
			t.Fatal(mErr)
		}
		p := filepath.Join(vaultDir, "memory", "interventions.jsonl")
		if mkErr := os.MkdirAll(filepath.Dir(p), 0o700); mkErr != nil {
			t.Fatal(mkErr)
		}
		f, oErr := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if oErr != nil {
			t.Fatal(oErr)
		}
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
	}
	appendIntervention("rejected")

	// 2. OwnerInitiatedDraft=true MAY re-stage over prior "rejected".
	draftConv := "conv-owner-draft-1"
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    draftConv,
		Source:    "connector:gmail",
		Connector: "gmail",
		Account:   "work",
		ScopedTargets: []taint.ScopedTarget{{
			Connector: "gmail", Account: "work", ThreadKey: "thr-redraft-1",
		}},
		Grant: &taint.SessionGrant{
			GrantID:             "bgro-draft-1",
			Profile:             taint.ProfileBackgroundReadOnly,
			OwnerInitiatedDraft: true,
			AllowedHQVerbs:      []string{"watch read", "offer stage"},
			ScopedTargets:       []taint.ScopedTarget{{Connector: "gmail", Account: "work", ThreadKey: "thr-redraft-1"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	prop2, err := StageOffer(context.Background(), vaultDir, StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "reply",
		ThreadKey: "thr-redraft-1",
		Params:    map[string]string{"to": "alice@example.com"},
		Body:      "Updated reply after rejection.",
		FlagConv:  draftConv,
	})
	if err != nil {
		t.Fatalf("expected OwnerInitiatedDraft re-stage over prior rejected to succeed, got err=%v", err)
	}
	if prop2.ID == "" {
		t.Fatalf("expected non-empty proposal ID")
	}

	// 3. Once an "approved" record exists (even AFTER a prior "rejected"), approved dominates and blocks re-staging!
	appendIntervention("approved")
	dec, decided, err := findDecidedHeadIntervention(vaultDir, "gmail", "work", "thr-redraft-1", "thr-redraft-1", "msg-head-42")
	if err != nil || !decided || dec != "approved" {
		t.Fatalf("expected approved to dominate rejected, got dec=%q decided=%v err=%v", dec, decided, err)
	}
	_, err = StageOffer(context.Background(), vaultDir, StageRequest{
		Connector: "gmail",
		Account:   "work",
		Action:    "reply",
		ThreadKey: "thr-redraft-1",
		Params:    map[string]string{"to": "alice@example.com"},
		Body:      "Should be blocked after approval.",
		FlagConv:  draftConv,
	})
	if err == nil || !strings.Contains(err.Error(), "prior decision: approved") {
		t.Fatalf("expected prior approved to block even OwnerInitiatedDraft, got err=%v", err)
	}
}

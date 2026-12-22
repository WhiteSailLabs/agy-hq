package approvals

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApproveOfferWithEditedBodyLocksTargetAndReplacesBodyOnly(t *testing.T) {
	vaultDir := t.TempDir()
	outCapture := filepath.Join(vaultDir, "captured_payload.json")
	script := filepath.Join(vaultDir, "fake_apply_offer.sh")
	scriptBody := "#!/bin/sh\n" +
		"for arg in \"$@\"; do\n" +
		"  case \"$arg\" in\n" +
		"    --payload-file=*) cat \"${arg#--payload-file=}\" > " + outCapture + " ;;\n" +
		"  esac\n" +
		"done\n" +
		"echo 'sent ok'\n"
	if err := os.WriteFile(script, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	origPayload := []byte(`{
  "schema_version": 1,
  "connector": "gchat",
  "account": "work",
  "action": "reply",
  "verb": "send",
  "delivery_mode": "direct_send",
  "thread_key": "spaces/ROOM1/threads/TH1",
  "expected_head_item_id": "m-1",
  "params": {
    "channel": "spaces/ROOM1",
    "thread": "spaces/ROOM1/threads/TH1"
  },
  "body": "Original AI draft text"
}
`)
	prop, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Reply in ROOM1",
		Command:         "hq connector apply-offer",
		CommandArgv:     []string{script, "connector", "apply-offer", "--payload-file={{payload_file}}"},
		TargetConnector: "gchat",
		TargetAccount:   "work",
		TargetThreadKey: "spaces/ROOM1/threads/TH1",
		PayloadBytes:    origPayload,
		Metadata: map[string]string{
			"connector":          "gchat",
			"account":            "work",
			"action":             "reply",
			"deliveryMode":       "direct_send",
			"threadKey":          "spaces/ROOM1/threads/TH1",
			"expectedHeadItemId": "m-1",
			"bodyPreview":        "Original AI draft text",
		},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}

	// Guard checks: empty body, NUL byte, and wrong SHA must fail without removing pending proposal.
	if _, err := ApproveOfferWithEditedBody(vaultDir, prop.ID, prop.SHA256, "   "); err == nil {
		t.Fatalf("expected error on empty edited body")
	}
	if _, err := ApproveOfferWithEditedBody(vaultDir, prop.ID, prop.SHA256, "bad\x00body"); err == nil {
		t.Fatalf("expected error on NUL byte in edited body")
	}
	if _, err := ApproveOfferWithEditedBody(vaultDir, prop.ID, strings.Repeat("0", 64), "Valid edit"); err == nil {
		t.Fatalf("expected error on mismatched sha256")
	}
	if _, still := LoadPendingByID(vaultDir, prop.ID); !still {
		t.Fatalf("proposal must remain pending after rejected edit validation")
	}

	// Valid edit-and-send: executes script with locked envelope fields and edited body.
	edited := "Owner edited final reply text"
	out, err := ApproveOfferWithEditedBody(vaultDir, prop.ID, prop.SHA256, edited)
	if err != nil {
		t.Fatalf("ApproveOfferWithEditedBody: %v (out=%q)", err, out)
	}
	if !strings.Contains(out, "sent ok") {
		t.Fatalf("unexpected script output: %q", out)
	}
	if _, still := LoadPendingByID(vaultDir, prop.ID); still {
		t.Fatalf("expected proposal removed from pending after edit-and-send")
	}

	rawCaptured, err := os.ReadFile(outCapture)
	if err != nil {
		t.Fatalf("read captured payload: %v", err)
	}
	var env map[string]interface{}
	if err := json.Unmarshal(rawCaptured, &env); err != nil {
		t.Fatalf("unmarshal captured payload: %v", err)
	}
	if env["body"] != edited {
		t.Fatalf("expected edited body %q, got %v", edited, env["body"])
	}
	if env["connector"] != "gchat" || env["account"] != "work" || env["thread_key"] != "spaces/ROOM1/threads/TH1" || env["expected_head_item_id"] != "m-1" {
		t.Fatalf("locked envelope fields mutated: %+v", env)
	}
	params, _ := env["params"].(map[string]interface{})
	if params["channel"] != "spaces/ROOM1" || params["thread"] != "spaces/ROOM1/threads/TH1" {
		t.Fatalf("locked params mutated: %+v", params)
	}

	// Verify audit trail recorded ownerEdited + edited bodyPreview + originalSha256.
	recs, _ := LoadInterventions(vaultDir)
	if len(recs) == 0 {
		t.Fatalf("expected intervention record")
	}
	last := recs[len(recs)-1]
	if last.Decision != "approved" || last.Proposal.Metadata["ownerEdited"] != "true" || last.Proposal.Metadata["bodyPreview"] != edited || last.Proposal.Metadata["originalSha256"] != prop.SHA256 {
		t.Fatalf("unexpected audit record: %+v", last)
	}
}

func TestApproveOfferWithEditedBodyRejectsIneligibleProposals(t *testing.T) {
	vaultDir := t.TempDir()
	payload := []byte(`{"schema_version":1,"connector":"gchat","account":"work","action":"reply","body":"x"}`)

	// 1. Non-reply action (merge_pr) -> rejected.
	pMerge, _ := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Merge PR",
		Command:         "hq connector apply-offer",
		CommandArgv:     []string{"/bin/echo", "--payload-file={{payload_file}}"},
		TargetConnector: "github",
		TargetAccount:   "work",
		TargetThreadKey: "org/repo/pull/1",
		PayloadBytes:    payload,
		Metadata:        map[string]string{"action": "merge_pr"},
	})
	if _, err := ApproveOfferWithEditedBody(vaultDir, pMerge.ID, pMerge.SHA256, "edited"); err == nil {
		t.Fatalf("expected non-reply connector_offer rejected by edit-and-send")
	}

	// 2. Risk-flagged proposal -> rejected.
	pRisk, _ := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Risky reply",
		Command:         "hq connector apply-offer",
		CommandArgv:     []string{"/bin/echo", "--payload-file={{payload_file}}"},
		TargetConnector: "gchat",
		TargetAccount:   "work",
		TargetThreadKey: "spaces/R/threads/T",
		PayloadBytes:    payload,
		Metadata:        map[string]string{"action": "reply"},
	})
	pRisk.RiskFlags = []string{"sensitive_number"}
	if raw, mErr := json.MarshalIndent(pRisk, "", "  "); mErr == nil {
		_ = os.WriteFile(filepath.Join(vaultDir, "memory", "pending", pRisk.ID+".json"), raw, 0o600)
	}
	if _, err := ApproveOfferWithEditedBody(vaultDir, pRisk.ID, pRisk.SHA256, "edited"); err == nil || !strings.Contains(err.Error(), "risk flags") {
		t.Fatalf("expected risk-flagged proposal rejected by edit-and-send, got err=%v", err)
	}

	// 3. Non-connector_offer proposal -> rejected.
	pOther, _ := CreateWithOptions(vaultDir, CreateOptions{
		ActionType: "messaging",
		Summary:    "Plain msg",
		Command:    "echo hi",
	})
	if _, err := ApproveOfferWithEditedBody(vaultDir, pOther.ID, pOther.SHA256, "edited"); err == nil {
		t.Fatalf("expected non-connector_offer proposal rejected by edit-and-send")
	}
}

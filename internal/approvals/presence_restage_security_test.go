package approvals

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApproveFromCLIPeekBeforeClaimPhase0b(t *testing.T) {
	vaultDir := t.TempDir()
	t.Setenv("HQ_FORCE_CAP_CHECK", "1")
	t.Setenv("ANTIGRAVITY_SOURCE_METADATA", "")

	prop, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:     "external_action",
		Summary:        "Echo ok",
		CommandArgv:    []string{"/bin/echo", "peek-ok"},
		ConversationID: "conv-owner",
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}
	logDir := filepath.Join(t.TempDir(), ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tPath := filepath.Join(logDir, "transcript.jsonl")
	_ = os.WriteFile(tPath, []byte(`{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"hi"}`+"\n"), 0o600)

	ask, err := RecordAsk(vaultDir, prop.ID, "conv-owner", tPath, time.Now())
	if err != nil {
		t.Fatalf("RecordAsk: %v", err)
	}
	validStep := fmt.Sprintf(`{"step_index":1,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Selected: Approve %s code:%s"}`+"\n", prop.ID, ask.NonceCode)
	_ = os.WriteFile(tPath, []byte(validStep), 0o600)

	capTok, _, err := VerifyAskAndMintCap(vaultDir, prop.ID, prop.SHA256[:12], "conv-owner", tPath, time.Now())
	if err != nil {
		t.Fatalf("VerifyAskAndMintCap: %v", err)
	}
	capPath := filepath.Join(vaultDir, "private", "approval_caps", prop.ID+".json")

	// Wrong conversation must fail WITHOUT deleting capPath
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-attacker")
	if _, err := ApproveFromCLI(vaultDir, prop.ID, prop.SHA256[:12], capTok); err == nil {
		t.Fatalf("expected cross-conversation ApproveFromCLI to fail")
	}
	if _, err := os.Stat(capPath); err != nil {
		t.Fatalf("expected capPath to remain intact after cross-conversation denial: %v", err)
	}

	// Wrong token must fail WITHOUT deleting capPath
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-owner")
	if _, err := ApproveFromCLI(vaultDir, prop.ID, prop.SHA256[:12], "wrong-cap-token"); err == nil {
		t.Fatalf("expected wrong-token ApproveFromCLI to fail")
	}
	if _, err := os.Stat(capPath); err != nil {
		t.Fatalf("expected capPath to remain intact after wrong-token denial: %v", err)
	}

	// Wrong sha prefix must fail WITHOUT deleting capPath
	if _, err := ApproveFromCLI(vaultDir, prop.ID, "000000000000", capTok); err == nil {
		t.Fatalf("expected wrong-sha ApproveFromCLI to fail")
	}
	if _, err := os.Stat(capPath); err != nil {
		t.Fatalf("expected capPath to remain intact after wrong-sha denial: %v", err)
	}

	// Legitimate owner with valid cap succeeds
	out, err := ApproveFromCLI(vaultDir, prop.ID, prop.SHA256[:12], capTok)
	if err != nil || !strings.Contains(out, "peek-ok") {
		t.Fatalf("expected legitimate ApproveFromCLI to succeed, got out=%q err=%v", out, err)
	}
	if _, err := os.Stat(capPath); !os.IsNotExist(err) {
		t.Fatalf("expected capPath to be consumed after successful approval, got err=%v", err)
	}
}

func TestRestageExpiredProposalDropsStaleExpiresAtPhase0b(t *testing.T) {
	vaultDir := t.TempDir()
	staleExp := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	prop, err := CreateWithOptions(vaultDir, CreateOptions{
		ActionType:  "external_action",
		Summary:     "Stale TTL test",
		CommandArgv: []string{"/bin/echo", "ok"},
		Metadata:    map[string]string{"expiresAt": staleExp, "keep": "yes"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}
	now := time.Now().UTC()
	if _, err := ExpireStaleProposals(vaultDir, now.Add(time.Hour)); err != nil {
		t.Fatalf("ExpireStaleProposals: %v", err)
	}
	fresh, err := RestageExpiredProposal(vaultDir, prop.ID, now)
	if err != nil {
		t.Fatalf("RestageExpiredProposal: %v", err)
	}
	if _, hasStale := fresh.Metadata["expiresAt"]; hasStale {
		t.Fatalf("expected stale metadata expiresAt to be deleted, got %+v", fresh.Metadata)
	}
	if fresh.Metadata["keep"] != "yes" {
		t.Fatalf("expected unrelated metadata preserved, got %+v", fresh.Metadata)
	}
	if fresh.IsExpired(now) {
		t.Fatalf("expected restaged proposal not to be immediately expired (expiresAt=%s)", fresh.ExpiresAt)
	}
}

package webui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestConsoleMDWithholdsUntrustedProposalsPhase0b(t *testing.T) {
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	trusted, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "TRUSTED_CONSOLE_SUMMARY",
		CommandArgv: []string{"/bin/echo", "visible"},
		KeepPrior:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	expUntrusted, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		Summary:         "SECRET_EXPIRED_CONSOLE",
		CommandArgv:     []string{"/bin/echo", "hidden-exp"},
		Metadata:        map[string]string{"expiresAt": now.Add(-time.Hour).Format(time.RFC3339), "bodyPreview": "SECRET_EXPIRED_BODY"},
		KeepPrior:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.ExpireStaleProposals(vaultDir, now); err != nil {
		t.Fatal(err)
	}
	pendUntrusted, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		TargetConnector: "gmail",
		Summary:         "SECRET_PENDING_CONSOLE",
		CommandArgv:     []string{"/bin/echo", "hidden-pend"},
		Metadata:        map[string]string{"bodyPreview": "SECRET_PENDING_BODY"},
		KeepPrior:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := SyncMarkdownConsole(vaultDir); err != nil {
		t.Fatalf("SyncMarkdownConsole: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "CONSOLE.md"))
	if err != nil {
		t.Fatalf("read CONSOLE.md: %v", err)
	}
	md := string(raw)
	if !strings.Contains(md, trusted.ID) || !strings.Contains(md, "TRUSTED_CONSOLE_SUMMARY") {
		t.Fatalf("expected trusted proposal in CONSOLE.md, got:\n%s", md)
	}
	for _, secret := range []string{pendUntrusted.ID, expUntrusted.ID, "SECRET_PENDING_CONSOLE", "SECRET_EXPIRED_CONSOLE", "SECRET_PENDING_BODY", "SECRET_EXPIRED_BODY"} {
		if strings.Contains(md, secret) {
			t.Fatalf("untrusted detail %q leaked into CONSOLE.md:\n%s", secret, md)
		}
	}
	if !strings.Contains(md, "1 untrusted staged offer proposal(s) withheld") {
		t.Fatalf("expected pending untrusted withheld count in CONSOLE.md:\n%s", md)
	}
	if !strings.Contains(md, "1 untrusted timed-out offer proposal(s) withheld") {
		t.Fatalf("expected expired untrusted withheld count in CONSOLE.md:\n%s", md)
	}
	if !strings.Contains(md, "**Needs you:") {
		t.Fatalf("expected unified Needs you count line in CONSOLE.md:\n%s", md)
	}
}

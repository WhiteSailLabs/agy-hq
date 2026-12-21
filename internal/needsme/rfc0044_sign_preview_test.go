package needsme

import (
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestBuildSignCard_RendersCanonicalDiffPreviewFallback(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	prop := approvals.Proposal{
		ID:         "prop-rsi-test",
		ActionType: "rsi_overlay",
		Summary:    "Test RSI proposal",
		Command:    "hq rsi apply rsi-1 --expect-diff-sha256=abcdef123456",
		SHA256:     strings.Repeat("a", 64),
		ExpiresAt:  now.Add(12 * time.Hour).Format(time.RFC3339),
		Metadata: map[string]string{
			"rsiId":                "rsi-1",
			"targetFiles":          "local/skills/swe-pulse/SKILL.md",
			"gateSummary":          "G1=PASS G2=PASS G3=PASS G4=PASS",
			"canonicalDiffPreview": "--- a/local/skills/swe-pulse/SKILL.md\n+++ b/local/skills/swe-pulse/SKILL.md\n+- Rule text\n",
		},
	}
	sc := buildSignCard(t.TempDir(), prop, nil, nil, now)
	if !strings.Contains(sc.BodyPreview, "Gates: G1=PASS") || !strings.Contains(sc.BodyPreview, "+- Rule text") {
		t.Fatalf("expected SignCard.BodyPreview to include gateSummary + canonicalDiffPreview, got %q", sc.BodyPreview)
	}
	if sc.Target != "local/skills/swe-pulse/SKILL.md" {
		t.Fatalf("expected SignCard.Target to fall back to targetFiles, got %q", sc.Target)
	}
}

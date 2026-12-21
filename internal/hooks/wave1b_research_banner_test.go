package hooks

import (
	"strings"
	"testing"
)

func TestWave1B_BackgroundReadOnlyBannerDeterministicResearchVerbs(t *testing.T) {
	vaultDir := t.TempDir()
	b1, max1 := renderBackgroundReadOnlySessionBanner(vaultDir)
	b2, max2 := renderBackgroundReadOnlySessionBanner(vaultDir)
	if b1 != b2 || max1 != max2 {
		t.Fatalf("expected byte-identical deterministic Zone A banner across calls")
	}
	if !strings.Contains(b1, "Available Research Verbs (`hq research --list`)") {
		t.Fatalf("expected Available Research Verbs line in Zone A banner, got:\n%s", b1)
	}
	if !strings.Contains(b1, "gh-pr-view") || !strings.Contains(b1, "gh-issue-view") {
		t.Fatalf("expected built-in gh-* research verbs advertised in Zone A banner, got:\n%s", b1)
	}
}

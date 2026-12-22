package authz

import (
	"strings"
	"testing"
)

func TestEvalHQArgvResearchListAndHelpInBackgroundReadOnly(t *testing.T) {
	allowed := []string{"watch read", "research"}

	allowCases := [][]string{
		{"hq", "research", "--list"},
		{"hq", "research", "-l"},
		{"hq", "research", "--list", "--json"},
		{"hq", "research", "--json", "--list"},
		{"hq", "research", "--help"},
		{"hq", "research", "-h"},
		{"hq", "research", "list"},
		{"hq", "research", "gh-issue-view", "--", "42"},
		{"hq", "research", "--json", "gh-issue-view", "--", "42"},
	}
	for _, argv := range allowCases {
		if err := EvalHQArgvWithAllowlist(ProfileBackgroundReadOnly, allowed, argv); err != nil {
			t.Errorf("expected %v allowed in background_read_only, got error: %v", argv, err)
		}
	}

	// Unknown flag before verb-id returns a clear invocation error rather than claiming `hq research` is forbidden.
	if err := EvalHQArgvWithAllowlist(ProfileBackgroundReadOnly, allowed, []string{"hq", "research", "--bogus"}); err == nil {
		t.Fatalf("expected unknown research flag rejected")
	} else if strings.Contains(err.Error(), "is forbidden") {
		t.Fatalf("expected invocation hint rather than misleading forbidden error, got: %v", err)
	}

	// Extra trailing args after --list are rejected.
	if err := EvalHQArgvWithAllowlist(ProfileBackgroundReadOnly, allowed, []string{"hq", "research", "--list", "extra"}); err == nil {
		t.Fatalf("expected trailing args after --list rejected")
	}

	// Profiles without research grant remain denied.
	for _, prof := range []ProfileKind{ProfileQuarantinedReader, ProfileScopedDelegate, ProfileFailClosed} {
		if err := EvalHQArgvWithAllowlist(prof, allowed, []string{"hq", "research", "--list"}); err == nil {
			t.Errorf("expected hq research --list denied for profile %s", prof)
		}
	}
	if err := EvalHQArgvWithAllowlist(ProfileBackgroundReadOnly, []string{"watch read"}, []string{"hq", "research", "--list"}); err == nil {
		t.Fatalf("expected hq research --list denied when research is omitted from allowlist")
	}
}

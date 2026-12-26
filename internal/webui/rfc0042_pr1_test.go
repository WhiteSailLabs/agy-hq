package webui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestRFC0042_PR1_ConfiguredLinkHostsAndRedirectorConfirm(t *testing.T) {
	vaultDir := t.TempDir()
	cfg := `console:
  link_rules:
    - pattern: 'PROJ-(\d+)\b'
      url: 'https://issues.example.com/browse/PROJ-$1'
    - pattern: 'HTTP-(\d+)\b'
      url: 'http://insecure.example.com/item/$1'
    - pattern: 'SID-(\d+)\b'
      url: 'sidecar://demo/$1'
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts := ConfiguredLinkHosts(vaultDir)
	if !hosts["issues.example.com"] {
		t.Fatalf("expected https host issues.example.com in ConfiguredLinkHosts, got %+v", hosts)
	}
	if hosts["insecure.example.com"] {
		t.Fatalf("http:// rule host must not be admitted to ConfiguredLinkHosts")
	}

	// Non-redirector configured HTTPS URL: no host suffix, no confirm even with query.
	knownURL := "https://issues.example.com/browse/PROJ-123?tab=comments"
	if ShowExternalHostSuffix(knownURL, hosts) {
		t.Fatalf("expected ShowExternalHostSuffix=false for configured host %q", knownURL)
	}
	if NeedsExternalConfirm(knownURL, hosts) {
		t.Fatalf("expected NeedsExternalConfirm=false for non-redirector configured host %q", knownURL)
	}

	// Redirector path on configured host: MUST show host suffix AND require confirmation.
	for _, redir := range []string{
		"https://issues.example.com/url?q=https://evil.test",
		"https://issues.example.com/redirect/123",
		"https://issues.example.com/out?target=1",
	} {
		if !IsRedirectorPath(strings.TrimPrefix(strings.SplitN(redir, "?", 2)[0], "https://issues.example.com")) {
			t.Fatalf("expected IsRedirectorPath=true for %q", redir)
		}
		if !ShowExternalHostSuffix(redir, hosts) {
			t.Fatalf("expected ShowExternalHostSuffix=true for redirector %q", redir)
		}
		if !NeedsExternalConfirm(redir, hosts) {
			t.Fatalf("expected NeedsExternalConfirm=true for redirector %q", redir)
		}
	}

	// Unconfigured host: show host suffix; confirm when query present.
	extNoQ := "https://other.example.org/doc"
	extWithQ := "https://other.example.org/doc?ref=1"
	if !ShowExternalHostSuffix(extNoQ, hosts) {
		t.Fatalf("expected ShowExternalHostSuffix=true for unconfigured host")
	}
	if NeedsExternalConfirm(extNoQ, hosts) {
		t.Fatalf("expected NeedsExternalConfirm=false for unconfigured host without query")
	}
	if !NeedsExternalConfirm(extWithQ, hosts) {
		t.Fatalf("expected NeedsExternalConfirm=true for unconfigured host with query")
	}
}

func TestRFC0042_PR1_SSRNoDuplicateBodyKnownHostAndToggleFallback(t *testing.T) {
	vaultDir := t.TempDir()
	// loadState uses the live clock, so the ask must stay inside AskFreshWindow.
	now := time.Now().UTC()

	cfg := `console:
  link_rules:
    - pattern: 'PROJ-(\d+)\b'
      url: 'https://issues.example.com/browse/PROJ-$1'
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	longPrep := "Confirm the schema migration plan with the database owners, check backward compatibility for older readers, and post a short summary once tests pass on the staging cluster before noon."
	_, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ask-ssr-1",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-ssr-1",
		Title:         "Review migration plan",
		PrepSummary:   longPrep,
		Evidence: []outbox.EvidenceRef{
			{Label: "PROJ-42", URL: "https://issues.example.com/browse/PROJ-42"},
			{Label: "Redirector", URL: "https://issues.example.com/redirect?to=x"},
			{Label: "External Doc", URL: "https://unknown.example.org/spec?v=1"},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	st := loadState(vaultDir, "")
	html := st.NeedsMeHTML

	// Full PrepSummary rendered exactly once (in Recommended, not duplicated in nm-body).
	if cnt := strings.Count(html, longPrep); cnt != 1 {
		t.Fatalf("expected full PrepSummary rendered exactly once, got count=%d", cnt)
	}
	if strings.Contains(html, `<div class="nm-body hq-md"`) {
		t.Fatalf("expected nm-body omitted when BodyIsRecommendation=true")
	}

	// Known host PROJ-42 omits inline (issues.example.com), while redirector & unknown host keep suffix + confirm.
	if strings.Contains(html, `>↗ PROJ-42 <span class="muted">(issues.example.com)</span>`) {
		t.Fatalf("configured non-redirector host should omit inline (<host>) suffix")
	}
	if !strings.Contains(html, `>↗ Redirector <span class="muted">(issues.example.com)</span>`) {
		t.Fatalf("redirector path on configured host must keep inline (<host>) suffix")
	}
	if !strings.Contains(html, `data-url="https://issues.example.com/redirect?to=x" title="External link: https://issues.example.com/redirect?to=x" data-hq-host="issues.example.com" data-hq-confirm-external="1"`) {
		t.Fatalf("redirector path must carry data-hq-confirm-external=1")
	}
	if !strings.Contains(html, `>↗ External Doc <span class="muted">(unknown.example.org)</span>`) {
		t.Fatalf("unconfigured host must retain inline (<host>) suffix")
	}

	// Verify toggleConversation fallback helper is wired across all 3 call sites in console.html.
	if !strings.Contains(consoleHTML, "function openConversationOrFallback(") {
		t.Fatalf("missing openConversationOrFallback helper in console.html")
	}
	if cnt := strings.Count(consoleHTML, "openConversationOrFallback("); cnt < 4 { // 1 def + 3 call sites
		t.Fatalf("expected openConversationOrFallback wired at all 3 call sites, got %d occurrences", cnt)
	}
}

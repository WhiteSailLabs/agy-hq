package webui

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseConsoleLinkRulesValidAndIgnored(t *testing.T) {
	cfg := `
spaces:
  - id: ops
    title: Ops

console:
  listen_addr: "127.0.0.1:4242"
  allowed_hosts: ["console.example.com"]
  nested_other:
    link_rules:
      - pattern: 'IGNORE-(\d+)'
        url: 'https://ignored.example.com/$1'
  link_rules:
    - pattern: 'PROJ-(\d+)\b'
      url: "https://issues.example.com/browse/PROJ-$1#details" # trailing comment
      title: "Open issue"
      pill: true
    - pattern: "DOC-([A-Za-z0-9_./-]*[A-Za-z0-9_-])"
      url: 'https://docs.example.com/$1'
    - pattern: 'REV-(\d+)'
      url: 'sidecar://review-pane/item/?id=$1'
    - pattern: 'OLD-(\d+)'
      url: 'http://legacy.example.com/$1'
  trailing_key: true
`
	got := ParseConsoleLinkRules(cfg)
	want := []ConsoleLinkRule{
		{Pattern: `PROJ-(\d+)\b`, URL: "https://issues.example.com/browse/PROJ-$1#details", Title: "Open issue", Pill: true},
		{Pattern: `DOC-([A-Za-z0-9_./-]*[A-Za-z0-9_-])`, URL: "https://docs.example.com/$1"},
		{Pattern: `REV-(\d+)`, URL: "sidecar://review-pane/item/?id=$1"},
		{Pattern: `OLD-(\d+)`, URL: "http://legacy.example.com/$1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseConsoleLinkRules mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestParseConsoleLinkRulesRejectsUnsafeEntries(t *testing.T) {
	cases := []struct {
		name string
		pat  string
		url  string
	}{
		{name: "javascript scheme", pat: `JS-(\d+)`, url: `javascript:alert($1)`},
		{name: "data scheme", pat: `DT-(\d+)`, url: `data:text/html,<script>$1</script>`},
		{name: "file scheme", pat: `FL-(\d+)`, url: `file:///etc/passwd`},
		{name: "url whitespace", pat: `WS-(\d+)`, url: `https://example.com/$1 bad`},
		{name: "url credentials", pat: `CR-(\d+)`, url: `https://user:pass@example.com/$1`},
		{name: "url angle bracket", pat: `AB-(\d+)`, url: `https://example.com/$1<x>`},
		{name: "url invalid placeholder", pat: `PH-(\d+)`, url: `https://example.com/$9`},
		{name: "url replacement meta", pat: `PM-(\d+)`, url: `https://example.com/$&`},
		{name: "empty match", pat: `a*`, url: `https://example.com/`},
		{name: "invalid regex", pat: `PROJ-(\d+`, url: `https://example.com/$1`},
		{name: "too many captures", pat: `(a)(b)(c)(d)(e)`, url: `https://example.com/$1`},
		{name: "nested plus", pat: `(a+)+`, url: `https://example.com/$1`},
		{name: "nested star", pat: `((?:a|b)+)*`, url: `https://example.com/$1`},
		{name: "nested brace", pat: `([a-z]+){2,10}`, url: `https://example.com/$1`},
		{name: "quantified alternation", pat: `(ab|a)+`, url: `https://example.com/$1`},
		{name: "re2 inline flag", pat: `(?i)proj-(\d+)`, url: `https://example.com/$1`},
		{name: "re2 named group", pat: `(?P<id>\d+)`, url: `https://example.com/$1`},
		{name: "re2 posix class", pat: `([[:digit:]]+)`, url: `https://example.com/$1`},
		{name: "re2 string anchor", pat: `\APROJ-(\d+)`, url: `https://example.com/$1`},
		{name: "pattern too long", pat: strings.Repeat("a", maxLinkRulePatternLen+1), url: `https://example.com/`},
		{name: "empty sidecar target", pat: `SC-(\d+)`, url: `sidecar://`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fmt.Sprintf("console:\n  link_rules:\n    - pattern: '%s'\n      url: '%s'\n", tc.pat, tc.url)
			if got := ParseConsoleLinkRules(cfg); len(got) != 0 {
				t.Fatalf("expected %s to be rejected, got %#v", tc.name, got)
			}
		})
	}
}

func TestParseConsoleLinkRulesCapsAtMax(t *testing.T) {
	var b strings.Builder
	b.WriteString("console:\n  link_rules:\n")
	for i := 0; i < maxConsoleLinkRules+10; i++ {
		fmt.Fprintf(&b, "    - pattern: 'T%d-(\\d+)'\n      url: 'https://example.com/t%d/$1'\n", i, i)
	}
	if got := ParseConsoleLinkRules(b.String()); len(got) != maxConsoleLinkRules {
		t.Fatalf("got %d rules, want cap %d", len(got), maxConsoleLinkRules)
	}
}

func TestLoadConsoleLinkRulesMissingAndSameIndentSequence(t *testing.T) {
	dir := t.TempDir()
	if got := LoadConsoleLinkRules(dir); got != nil {
		t.Fatalf("expected nil for missing config.yaml, got %#v", got)
	}
	cfg := "console:\n  link_rules:\n  - pattern: 'PR-(\\d+)'\n    url: 'https://forge.example.com/pull/$1'\n"
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	got := LoadConsoleLinkRules(dir)
	if len(got) != 1 || got[0].Pattern != `PR-(\d+)` {
		t.Fatalf("unexpected rules from config.yaml: %#v", got)
	}
}

func TestConsoleRichTextAndLinkRoutingContracts(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("assets", "console.html"))
	if err != nil {
		t.Fatalf("read console.html: %v", err)
	}
	html := string(raw)
	for _, want := range []string{
		"function renderRichHTML(",
		"function hydrateRichText(",
		"function sanitizeLinkURL(",
		"function setLinkRules(",
		"tabType: 'sidecarView'",
		"tabType: 'fileView'",
		"ui.openExternal(href)",
		"data-hq-tainted",
		"External link: ",
		".hq-md-playbook",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("console.html missing rich-text/link-routing contract %q", want)
		}
	}
	for _, line := range strings.Split(html, "\n") {
		if strings.Contains(line, "preview-quote") && (strings.Contains(line, "data-hq-md") || strings.Contains(line, "renderRichHTML")) {
			t.Fatalf("pending approval preview-quote must remain raw literal text: %s", line)
		}
	}

	rules := []ConsoleLinkRule{{Pattern: `PROJ-(\d+)\b`, URL: "https://issues.example.com/browse/PROJ-$1"}}
	var liveBuf strings.Builder
	if err := pageTmpl.Execute(&liveBuf, DashboardState{LinkRules: rules}); err != nil {
		t.Fatalf("render live console.html: %v", err)
	}
	liveHTML := liveBuf.String()
	for _, want := range []string{"hydrateRichText(document)", `"linkRules"`, "https://issues.example.com/browse/PROJ-$1", "/preload.js", "initHostThemeSync"} {
		if !strings.Contains(liveHTML, want) {
			t.Fatalf("live console render missing %q", want)
		}
	}
}

func TestMatchAndRenderTrustedRefURL(t *testing.T) {
	trusted := map[string]bool{
		"docs.google.com":   true,
		"sheets.google.com": true,
		"slides.google.com": true,
		"drive.google.com":  true,
		"chat.google.com":   true,
		"mail.google.com":   true,
		"github.com":        true,
	}
	validCases := []struct {
		anchor  string
		wantURL string
		wantLbl string
	}{
		{
			anchor:  "url:docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/edit",
			wantURL: "https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/edit",
			wantLbl: "Google Doc · 1AbCdEfGhI…",
		},
		{
			anchor:  "url:docs.google.com/spreadsheets/u/0/d/1SheetId0123456789/edit",
			wantURL: "https://docs.google.com/spreadsheets/d/1SheetId0123456789/edit",
			wantLbl: "Google Sheet · 1SheetId01…",
		},
		{
			anchor:  "url:drive.google.com/file/d/1DriveFileId0123456/view",
			wantURL: "https://drive.google.com/file/d/1DriveFileId0123456/view",
			wantLbl: "Drive File · 1DriveFile…",
		},
		{
			anchor:  "url:chat.google.com/room/AAAA_TESTSPC/ThrId12345",
			wantURL: "https://chat.google.com/room/AAAA_TESTSPC/ThrId12345",
			wantLbl: "Chat Thread · AAAA_TESTSPC/ThrId12345",
		},
		{
			anchor:  "url:mail.google.com/mail/thread/19b0abcdef123456",
			wantURL: "https://mail.google.com/mail/u/0/#all/19b0abcdef123456",
			wantLbl: "Gmail · 19b0abcdef…",
		},
		{
			anchor:  "url:github.com/acme/widget/pull/42",
			wantURL: "https://github.com/acme/widget/pull/42",
			wantLbl: "acme/widget#42",
		},
	}
	for _, tc := range validCases {
		gotURL, gotLbl, gotVerb, ok := MatchAndRenderTrustedRefURL(tc.anchor, nil, trusted)
		if !ok || gotURL != tc.wantURL || gotLbl != tc.wantLbl || gotVerb != "" {
			t.Fatalf("MatchAndRenderTrustedRefURL(%q) = (%q, %q, %q, %v), want (%q, %q, \"\", true)",
				tc.anchor, gotURL, gotLbl, gotVerb, ok, tc.wantURL, tc.wantLbl)
		}
	}

	// Untrusted host or hostile path/query must be rejected cleanly.
	for _, bad := range []string{
		"url:evil.example.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/edit",
		"url:docs.google.com/document/d/short/edit",
		"url:docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/edit?evil=1",
		"url:docs.google.com/redirect/1AbCdEfGhIjKlMnOpQrStUvWxYz",
		"url:mail.google.com/mail/thread/not-hex-payload",
		"url:github.com/acme/../pull/42",
	} {
		if u, _, _, ok := MatchAndRenderTrustedRefURL(bad, nil, trusted); ok {
			t.Fatalf("expected %q rejected, got %q", bad, u)
		}
	}
	// Disabled when trustedHosts is nil/empty.
	if u, _, _, ok := MatchAndRenderTrustedRefURL(validCases[0].anchor, nil, nil); ok {
		t.Fatalf("expected empty trustedHosts to reject %q, got %q", validCases[0].anchor, u)
	}
}

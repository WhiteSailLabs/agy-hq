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
	staticBytes, err := RenderStaticConsoleHTML(DashboardState{LinkRules: rules})
	if err != nil {
		t.Fatalf("RenderStaticConsoleHTML: %v", err)
	}
	staticHTML := string(staticBytes)
	for _, want := range []string{"hydrateRichText(document)", `"linkRules"`, "https://issues.example.com/browse/PROJ-$1"} {
		if !strings.Contains(staticHTML, want) {
			t.Fatalf("static snapshot missing %q", want)
		}
	}
	for _, banned := range []string{"/preload.js", "initHostThemeSync"} {
		if strings.Contains(staticHTML, banned) {
			t.Fatalf("static snapshot must omit %q", banned)
		}
	}
}

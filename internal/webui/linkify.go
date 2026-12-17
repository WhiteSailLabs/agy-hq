package webui

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

const (
	maxConsoleLinkRules   = 64
	maxLinkRulePatternLen = 200
	maxLinkRuleURLLen     = 512
	maxLinkRuleTitleLen   = 120
	maxLinkRuleSubexps    = 4
)

// ConsoleLinkRule maps a regex pattern in rendered Console prose to a clickable
// URL template (supporting $1..$4 capture substitutions). Rules are strictly
// validated against ReDoS-prone nested quantifiers, JS-incompatible syntax, and
// unsafe URL schemes before being exposed to the browser.
type ConsoleLinkRule struct {
	Pattern string `json:"pattern"`
	URL     string `json:"url"`
	Title   string `json:"title,omitempty"`
	Pill    bool   `json:"pill,omitempty"`
}

// LoadConsoleLinkRules reads optional `console.link_rules` from `<vaultDir>/config.yaml`.
// Missing files or invalid individual rules are ignored safely.
func LoadConsoleLinkRules(vaultDir string) []ConsoleLinkRule {
	raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return nil
	}
	return ParseConsoleLinkRules(string(raw))
}

// ParseConsoleLinkRules parses and validates the `console.link_rules` list from raw YAML.
func ParseConsoleLinkRules(raw string) []ConsoleLinkRule {
	var rules []ConsoleLinkRule
	var cur *ConsoleLinkRule
	baseIndent := -1
	inLinkRules := false

	flush := func() {
		if cur != nil && len(rules) < maxConsoleLinkRules {
			if valid, ok := validateConsoleLinkRule(*cur); ok {
				rules = append(rules, valid)
			}
		}
		cur = nil
	}

	applyKV := func(k, v string) {
		if cur == nil {
			return
		}
		val := yamlmini.UnquoteScalar(v)
		switch k {
		case "pattern":
			cur.Pattern = val
		case "url":
			cur.URL = val
		case "title":
			cur.Title = val
		case "pill":
			cur.Pill = strings.EqualFold(val, "true")
		}
	}

	yamlmini.ScanSection(raw, "console", func(indent int, clean string) {
		if baseIndent < 0 {
			baseIndent = indent
		}
		if indent <= baseIndent {
			if !(inLinkRules && indent == baseIndent && strings.HasPrefix(clean, "-")) {
				flush()
				k, v, ok := yamlmini.SplitKV(clean)
				inLinkRules = ok && k == "link_rules" && strings.TrimSpace(v) == ""
				return
			}
		}
		if !inLinkRules {
			return
		}
		if rest, isItem := yamlmini.TrimListItem(clean); isItem {
			flush()
			cur = &ConsoleLinkRule{}
			if rest != "" {
				if k, v, ok := yamlmini.SplitKV(rest); ok {
					applyKV(k, v)
				}
			}
			return
		}
		if cur != nil {
			if k, v, ok := yamlmini.SplitKV(clean); ok {
				applyKV(k, v)
			}
		}
	})
	flush()
	return rules
}

func validateConsoleLinkRule(r ConsoleLinkRule) (ConsoleLinkRule, bool) {
	if len(r.Pattern) == 0 || len(r.Pattern) > maxLinkRulePatternLen {
		return ConsoleLinkRule{}, false
	}
	if hasControlChar(r.Pattern) {
		return ConsoleLinkRule{}, false
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil || re.NumSubexp() > maxLinkRuleSubexps || re.MatchString("") {
		return ConsoleLinkRule{}, false
	}
	if !isSafeJSLinkPattern(r.Pattern) {
		return ConsoleLinkRule{}, false
	}

	r.URL = strings.TrimSpace(r.URL)
	if !isSafeLinkRuleURLTemplate(r.URL) {
		return ConsoleLinkRule{}, false
	}

	r.Title = strings.TrimSpace(r.Title)
	if hasControlChar(r.Title) {
		return ConsoleLinkRule{}, false
	}
	if runes := []rune(r.Title); len(runes) > maxLinkRuleTitleLen {
		r.Title = string(runes[:maxLinkRuleTitleLen])
	}
	return r, true
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

var reLinkCapturePlaceholder = regexp.MustCompile(`\$[1-4]`)

func isSafeLinkRuleURLTemplate(tpl string) bool {
	if len(tpl) == 0 || len(tpl) > maxLinkRuleURLLen {
		return false
	}
	for i := 0; i < len(tpl); i++ {
		ch := tpl[i]
		if ch <= 0x20 || ch == 0x7f || ch == '<' || ch == '>' || ch == '"' || ch == '\'' || ch == '`' || ch == '\\' {
			return false
		}
	}
	low := strings.ToLower(tpl)
	isHTTP := strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://")
	isSidecar := strings.HasPrefix(low, "sidecar://")
	if !isHTTP && !isSidecar {
		return false
	}
	for i := 0; i < len(tpl); i++ {
		if tpl[i] == '$' {
			if i+1 >= len(tpl) || tpl[i+1] < '1' || tpl[i+1] > '4' {
				return false
			}
			i++
		}
	}
	sample := reLinkCapturePlaceholder.ReplaceAllString(tpl, "x")
	u, err := url.Parse(sample)
	if err != nil {
		return false
	}
	if isHTTP && (u.Host == "" || u.User != nil) {
		return false
	}
	return !isSidecar || strings.TrimPrefix(low, "sidecar://") != ""
}

type patternToken uint8

const (
	tokNone patternToken = iota
	tokAtom
	tokGroupSafe
	tokGroupRisky
	tokQuant
	tokLazyQuant
)

// isSafeJSLinkPattern ensures a RE2-compiled regex is also compatible with browser
// RegExp (rejecting RE2-only flags/escapes/POSIX classes) and rejects nested
// quantifiers and quantified alternations that can trigger backtracking in JS.
func isSafeJSLinkPattern(p string) bool {
	var stack []bool // whether each open group contains a quantifier or alternation
	inClass := false
	classLen := 0
	last := tokNone

	for i := 0; i < len(p); i++ {
		ch := p[i]
		if ch == '\\' {
			if i+1 >= len(p) {
				return false
			}
			next := p[i+1]
			if !inClass {
				switch next {
				case 'A', 'z', 'C', 'Q', 'E', 'p', 'P':
					return false
				}
				last = tokAtom
			} else {
				classLen++
			}
			i++
			continue
		}
		if inClass {
			if ch == ']' && classLen > 0 {
				inClass = false
				last = tokAtom
				continue
			}
			if ch == '^' && classLen == 0 {
				continue
			}
			if ch == '[' && i+1 < len(p) && p[i+1] == ':' {
				return false
			}
			classLen++
			continue
		}

		switch ch {
		case '[':
			inClass = true
			classLen = 0
		case '(':
			if i+1 < len(p) && p[i+1] == '?' {
				if i+2 >= len(p) || p[i+2] != ':' {
					return false
				}
				i += 2
			}
			stack = append(stack, false)
			last = tokNone
		case ')':
			if len(stack) == 0 {
				return false
			}
			risky := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(stack) > 0 && risky {
				stack[len(stack)-1] = true
			}
			if risky {
				last = tokGroupRisky
			} else {
				last = tokGroupSafe
			}
		case '|':
			if len(stack) > 0 {
				stack[len(stack)-1] = true
			}
			last = tokNone
		case '*', '+', '?', '{':
			if ch == '{' {
				end, isQuant := scanBraceQuantifier(p, i)
				if !isQuant {
					last = tokAtom
					continue
				}
				i = end
			}
			if ch == '?' && last == tokQuant {
				last = tokLazyQuant
				continue
			}
			if last == tokNone || last == tokQuant || last == tokLazyQuant || last == tokGroupRisky {
				return false
			}
			if len(stack) > 0 {
				stack[len(stack)-1] = true
			}
			last = tokQuant
		default:
			last = tokAtom
		}
	}
	return !inClass && len(stack) == 0
}

func scanBraceQuantifier(p string, start int) (int, bool) {
	if start+1 >= len(p) || p[start+1] < '0' || p[start+1] > '9' {
		return start, false
	}
	seenComma := false
	for i := start + 1; i < len(p); i++ {
		ch := p[i]
		if ch >= '0' && ch <= '9' {
			continue
		}
		if ch == ',' && !seenComma {
			seenComma = true
			continue
		}
		if ch == '}' {
			return i, true
		}
		return start, false
	}
	return start, false
}

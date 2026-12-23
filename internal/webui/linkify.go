package webui

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zjshen14/agy-hq/internal/connector"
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
	Pattern  string   `json:"pattern"`
	URL      string   `json:"url"`
	AltHosts []string `json:"altHosts,omitempty"`
	Title    string   `json:"title,omitempty"`
	Pill     bool     `json:"pill,omitempty"`
	TaskVerb string   `json:"taskVerb,omitempty"` // "" | "review" | "investigate" | "inspect" (RFC-0045 §4.2)
}

var reValidTrustedHost = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func normalizeTrustedHost(raw string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" || len(h) > 253 || !reValidTrustedHost.MatchString(h) {
		return "", false
	}
	return h, true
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

// LoadConsoleTrustedHosts reads optional `console.trusted_hosts` hostnames from `<vaultDir>/config.yaml`.
func LoadConsoleTrustedHosts(vaultDir string) []string {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return nil
	}
	return ParseConsoleTrustedHosts(string(raw))
}

// ParseConsoleTrustedHosts parses and validates `console.trusted_hosts` from raw YAML.
func ParseConsoleTrustedHosts(raw string) []string {
	var out []string
	seen := make(map[string]bool)
	addHost := func(rawVal string) {
		if h, ok := normalizeTrustedHost(yamlmini.UnquoteScalar(rawVal)); ok && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	baseIndent := -1
	inTrusted := false
	yamlmini.ScanSection(raw, "console", func(indent int, clean string) {
		if baseIndent < 0 {
			baseIndent = indent
		}
		if indent <= baseIndent {
			if !(inTrusted && indent == baseIndent && strings.HasPrefix(clean, "-")) {
				k, v, ok := yamlmini.SplitKV(clean)
				inTrusted = false
				if ok && k == "trusted_hosts" {
					vTrim := strings.TrimSpace(v)
					if vTrim == "" {
						inTrusted = true
					} else if strings.HasPrefix(vTrim, "[") && strings.HasSuffix(vTrim, "]") {
						for _, part := range strings.Split(vTrim[1:len(vTrim)-1], ",") {
							addHost(part)
						}
					} else {
						addHost(vTrim)
					}
				}
				return
			}
		}
		if !inTrusted {
			return
		}
		if rest, isItem := yamlmini.TrimListItem(clean); isItem {
			addHost(rest)
		}
	})
	return out
}

// ConfiguredLinkHosts returns the set of lowercase HTTPS hostnames configured
// in `<vaultDir>/config.yaml` under `console.link_rules`, `console.trusted_hosts`,
// and installed connector permalink prefixes.
func ConfiguredLinkHosts(vaultDir string) map[string]bool {
	return ConfiguredLinkHostsForVault(vaultDir, LoadConsoleLinkRules(vaultDir))
}

// ConfiguredLinkHostsForVault combines link-rule hosts (including alt_hosts),
// explicit `console.trusted_hosts`, and installed connector HTTPS permalink hosts.
func ConfiguredLinkHostsForVault(vaultDir string, rules []ConsoleLinkRule) map[string]bool {
	hosts := ConfiguredLinkHostsFromRules(rules)
	addHost := func(h string) {
		norm, ok := normalizeTrustedHost(h)
		if !ok {
			return
		}
		if hosts == nil {
			hosts = make(map[string]bool)
		}
		hosts[norm] = true
	}
	for _, th := range LoadConsoleTrustedHosts(vaultDir) {
		addHost(th)
	}
	if strings.TrimSpace(vaultDir) != "" {
		if conns, err := connector.ListConnectors(vaultDir); err == nil {
			for _, rc := range conns {
				if rc.Manifest.Transport.CLI != nil {
					for _, pp := range rc.Manifest.Transport.CLI.ParamPrefixes {
						if u, uErr := url.Parse(strings.TrimSpace(pp.Prefix)); uErr == nil && strings.EqualFold(u.Scheme, "https") && u.User == nil {
							addHost(u.Hostname())
						}
					}
				}
			}
		}
	}
	return hosts
}

// ConfiguredLinkHostsFromRules extracts lowercase HTTPS hostnames from validated
// ConsoleLinkRule URL templates and alt_hosts (excluding http://, sidecar://, and userinfo URLs).
func ConfiguredLinkHostsFromRules(rules []ConsoleLinkRule) map[string]bool {
	if len(rules) == 0 {
		return nil
	}
	hosts := make(map[string]bool, len(rules))
	for _, r := range rules {
		sample := reLinkCapturePlaceholder.ReplaceAllString(strings.TrimSpace(r.URL), "x")
		u, err := url.Parse(sample)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
			continue
		}
		if h := strings.ToLower(strings.TrimSpace(u.Hostname())); h != "" {
			hosts[h] = true
		}
		for _, ah := range r.AltHosts {
			if norm, ok := normalizeTrustedHost(ah); ok {
				hosts[norm] = true
			}
		}
	}
	if len(hosts) == 0 {
		return nil
	}
	return hosts
}

// IsRedirectorPath reports whether a URL path matches a known open-redirector
// endpoint (`/url`, `/redirect`, `/out`) that requires explicit confirmation
// even on configured hosts.
func IsRedirectorPath(rawPath string) bool {
	p := strings.ToLower(strings.TrimSpace(rawPath))
	if p == "" {
		return false
	}
	for _, prefix := range []string{"/url", "/redirect", "/out"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}

// NeedsExternalConfirm reports whether clicking rawURL should prompt for inline
// confirmation: always true for redirector paths (even on configured hosts), and
// true for URLs with query parameters on unconfigured hosts.
func NeedsExternalConfirm(rawURL string, configuredHosts map[string]bool) bool {
	s := strings.TrimSpace(rawURL)
	u, err := url.Parse(s)
	if err != nil {
		return true
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return false
	}
	if IsRedirectorPath(u.Path) {
		return true
	}
	if !urlHasQuery(s) {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return host == "" || !configuredHosts[host]
}

// ShowExternalHostSuffix reports whether an inline `(<host>)` anti-spoofing suffix
// should be displayed next to a link: omitted for non-redirector links on owner-configured
// HTTPS hosts, retained for unconfigured hosts and redirector paths.
func ShowExternalHostSuffix(rawURL string, configuredHosts map[string]bool) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	if IsRedirectorPath(u.Path) {
		return true
	}
	return !configuredHosts[host]
}

var reSafeLinkRuleCapture = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// MatchAndRenderLinkRuleURL validates a `url:<host>/<path>` ConnectorAnchor against owner-configured
// `console.link_rules` URL templates by compiling each HTTPS non-redirector `rule.URL` into an anchored
// reverse-template regex (`$1..$4` -> `([A-Za-z0-9._-]{1,64})`) and re-rendering the canonical URL
// strictly from template literals and matched captures (RFC-0042 §3.1, RFC-0045 §4.2).
// Never runs `rule.Pattern` against tainted prose and never forwards raw unvalidated path bytes.
func MatchAndRenderLinkRuleURL(rawAnchor string, rules []ConsoleLinkRule) (canonicalURL, label, taskVerb string, ok bool) {
	if len(rules) == 0 {
		return "", "", "", false
	}
	rawAnchor = strings.TrimSpace(rawAnchor)
	if !strings.HasPrefix(rawAnchor, "url:") {
		return "", "", "", false
	}
	payload := strings.TrimPrefix(rawAnchor, "url:")
	if payload == "" || strings.ContainsAny(payload, "%?#@ \t\r\n") || strings.Contains(payload, "..") || strings.Contains(payload, "//") {
		return "", "", "", false
	}
	candidate := "https://" + payload
	cu, err := url.Parse(candidate)
	if err != nil || !strings.EqualFold(cu.Scheme, "https") || cu.User != nil || cu.Host == "" || cu.RawQuery != "" || cu.Fragment != "" || IsRedirectorPath(cu.Path) {
		return "", "", "", false
	}
	// Normalize scheme + host lowercase while keeping path case intact for template matching.
	normCand := "https://" + strings.ToLower(cu.Host) + cu.Path

	for _, r := range rules {
		tpl := strings.TrimSpace(r.URL)
		if idx := strings.IndexByte(tpl, '#'); idx >= 0 {
			tpl = tpl[:idx]
		}
		if !strings.HasPrefix(strings.ToLower(tpl), "https://") {
			continue
		}
		if strings.ContainsAny(tpl, "?@% \t\r\n") || strings.Contains(tpl, "..") {
			continue
		}
		sample := reLinkCapturePlaceholder.ReplaceAllString(tpl, "x")
		su, sErr := url.Parse(sample)
		if sErr != nil || !strings.EqualFold(su.Scheme, "https") || su.User != nil || su.Host == "" || su.RawQuery != "" || IsRedirectorPath(su.Path) {
			continue
		}
		// Normalize scheme + host lowercase in template prefix so matching is host-case-insensitive.
		primaryHost := ""
		tplSuffix := ""
		if len(tpl) >= len("https://") {
			if slash := strings.IndexByte(tpl[len("https://"):], '/'); slash >= 0 {
				hostPart := tpl[len("https://") : len("https://")+slash]
				if !strings.Contains(hostPart, "$") {
					primaryHost = strings.ToLower(hostPart)
					tplSuffix = tpl[len("https://")+slash:]
					tpl = "https://" + primaryHost + tplSuffix
				}
			} else if !strings.Contains(tpl[len("https://"):], "$") {
				primaryHost = strings.ToLower(tpl[len("https://"):])
				tpl = "https://" + primaryHost
			}
		}

		// Compile anchored reverse-template regex from rule.URL literals + $1..$4 captures.
		matches := reLinkCapturePlaceholder.FindAllStringIndex(tpl, -1)
		if len(matches) == 0 {
			continue
		}
		candTemplates := []string{tpl}
		if primaryHost != "" && len(r.AltHosts) > 0 {
			for _, ah := range r.AltHosts {
				if norm, ok := normalizeTrustedHost(ah); ok && norm != primaryHost {
					candTemplates = append(candTemplates, "https://"+norm+tplSuffix)
				}
			}
		}

		var caps map[string]string
		matchedAny := false
		for _, matchTpl := range candTemplates {
			mLocs := reLinkCapturePlaceholder.FindAllStringIndex(matchTpl, -1)
			if len(mLocs) != len(matches) {
				continue
			}
			var rx strings.Builder
			rx.WriteString("^")
			pos := 0
			var phNums []string
			for _, loc := range mLocs {
				rx.WriteString(regexp.QuoteMeta(matchTpl[pos:loc[0]]))
				rx.WriteString(`([A-Za-z0-9._-]{1,64})`)
				phNums = append(phNums, matchTpl[loc[0]:loc[1]])
				pos = loc[1]
			}
			rx.WriteString(regexp.QuoteMeta(matchTpl[pos:]))
			rx.WriteString("$")

			re, cErr := regexp.Compile(rx.String())
			if cErr != nil {
				continue
			}
			sub := re.FindStringSubmatch(normCand)
			if len(sub) != len(phNums)+1 {
				continue
			}
			trialCaps := make(map[string]string, len(phNums))
			consistent := true
			for i, ph := range phNums {
				val := sub[i+1]
				if !reSafeLinkRuleCapture.MatchString(val) || strings.Contains(val, "..") {
					consistent = false
					break
				}
				if prev, exists := trialCaps[ph]; exists && prev != val {
					consistent = false
					break
				}
				trialCaps[ph] = val
			}
			if consistent {
				caps = trialCaps
				matchedAny = true
				break
			}
		}
		if !matchedAny {
			continue
		}
		// Re-render strictly from the primary template literals and validated capture groups.
		var rendered strings.Builder
		pos := 0
		for _, loc := range matches {
			rendered.WriteString(tpl[pos:loc[0]])
			rendered.WriteString(caps[tpl[loc[0]:loc[1]]])
			pos = loc[1]
		}
		rendered.WriteString(tpl[pos:])
		outURL := rendered.String()
		if strings.ContainsAny(outURL, "%?#@ \t\r\n") || strings.Contains(outURL, "..") {
			continue
		}
		ou, oErr := url.Parse(outURL)
		if oErr != nil || !strings.EqualFold(ou.Scheme, "https") || ou.User != nil || ou.Host == "" || ou.RawQuery != "" || ou.Fragment != "" || IsRedirectorPath(ou.Path) {
			continue
		}
		lbl := strings.TrimSpace(r.Title)
		c1 := caps["$1"]
		if lbl != "" {
			if c1 != "" {
				if isActionTooltipTitle(lbl) {
					if compact := compactLinkRuleShorthand(r.Pattern, c1); compact != "" {
						lbl = compact
					} else {
						lbl = c1
					}
				} else {
					lbl = lbl + " · " + c1
				}
			}
		} else if compact := compactLinkRuleShorthand(r.Pattern, c1); compact != "" {
			lbl = compact
		} else {
			lbl = strings.ToLower(ou.Host) + ou.Path
		}
		return outURL, lbl, r.TaskVerb, true
	}
	return "", "", "", false
}

var (
	reTrustedGDoc      = regexp.MustCompile(`^/document(?:/u/\d+)?/d/([A-Za-z0-9_-]{10,128})(?:/(?:edit|view|preview))?/?$`)
	reTrustedGSheet    = regexp.MustCompile(`^/spreadsheets(?:/u/\d+)?/d/([A-Za-z0-9_-]{10,128})(?:/(?:edit|view))?/?$`)
	reTrustedGSlide    = regexp.MustCompile(`^/presentation(?:/u/\d+)?/d/([A-Za-z0-9_-]{10,128})(?:/(?:edit|view|present))?/?$`)
	reTrustedDriveFile = regexp.MustCompile(`^/file(?:/u/\d+)?/d/([A-Za-z0-9_-]{10,128})(?:/(?:view|edit|preview))?/?$`)
	reTrustedDriveDir  = regexp.MustCompile(`^/drive(?:/u/\d+)?/folders/([A-Za-z0-9_-]{10,128})/?$`)
	reTrustedChatThr   = regexp.MustCompile(`^/(?:u/\d+/)?room/([A-Za-z0-9_-]{4,64})/([A-Za-z0-9_-]{4,64})(?:/[A-Za-z0-9_-]{4,64})?/?$`)
	reTrustedChatRoom  = regexp.MustCompile(`^/(?:u/\d+/)?room/([A-Za-z0-9_-]{4,64})/?$`)
	reTrustedChatDMThr = regexp.MustCompile(`^/(?:u/\d+/)?dm/([A-Za-z0-9_-]{4,64})/([A-Za-z0-9_-]{4,64})(?:/[A-Za-z0-9_-]{4,64})?/?$`)
	reTrustedChatDM    = regexp.MustCompile(`^/(?:u/\d+/)?dm/([A-Za-z0-9_-]{4,64})/?$`)
	reTrustedGmailThr  = regexp.MustCompile(`^/mail/thread/([0-9a-fA-F]{10,32})/?$`)
	reTrustedGitHub    = regexp.MustCompile(`^/([A-Za-z0-9_.-]{1,64})/([A-Za-z0-9_.-]{1,64})/(pull|issues)/(\d{1,8})/?$`)
	reTrustedLinear    = regexp.MustCompile(`^/([A-Za-z0-9_-]{1,64})/issue/([A-Z0-9]{1,16}-\d{1,8})(?:/[A-Za-z0-9_-]{1,80})?/?$`)
	reTrustedNotion    = regexp.MustCompile(`^/(?:[A-Za-z0-9_-]{1,80}-)?([0-9a-fA-F]{32})/?$`)
)

func shortTrustedRefID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) <= 12 {
		return id
	}
	return id[:10] + "…"
}

// MatchAndRenderTrustedRefURL first checks owner-configured `console.link_rules` via
// MatchAndRenderLinkRuleURL and, when unmatched, validates structured canonical paths on
// owner-configured `trustedHosts` (rebuilding clean HTTPS URLs strictly from static Go templates
// and regex-validated IDs; returns taskVerb="" so trusted-host refs never hijack 1-click presets).
func MatchAndRenderTrustedRefURL(rawAnchor string, rules []ConsoleLinkRule, trustedHosts map[string]bool) (canonicalURL, label, taskVerb string, ok bool) {
	if u, lbl, tv, matched := MatchAndRenderLinkRuleURL(rawAnchor, rules); matched {
		return u, lbl, tv, true
	}
	if len(trustedHosts) == 0 {
		return "", "", "", false
	}
	rawAnchor = strings.TrimSpace(rawAnchor)
	if !strings.HasPrefix(rawAnchor, "url:") {
		return "", "", "", false
	}
	payload := strings.TrimPrefix(rawAnchor, "url:")
	if payload == "" || strings.ContainsAny(payload, "%?#@ \t\r\n") || strings.Contains(payload, "..") || strings.Contains(payload, "//") {
		return "", "", "", false
	}
	cu, err := url.Parse("https://" + payload)
	if err != nil || !strings.EqualFold(cu.Scheme, "https") || cu.User != nil || cu.Host == "" || cu.RawQuery != "" || cu.Fragment != "" || IsRedirectorPath(cu.Path) {
		return "", "", "", false
	}
	host := strings.ToLower(cu.Hostname())
	if !trustedHosts[host] {
		return "", "", "", false
	}
	p := cu.Path
	switch host {
	case "docs.google.com":
		if m := reTrustedGDoc.FindStringSubmatch(p); len(m) == 2 {
			return "https://docs.google.com/document/d/" + m[1] + "/edit", "Google Doc · " + shortTrustedRefID(m[1]), "", true
		}
		if m := reTrustedGSheet.FindStringSubmatch(p); len(m) == 2 {
			return "https://docs.google.com/spreadsheets/d/" + m[1] + "/edit", "Google Sheet · " + shortTrustedRefID(m[1]), "", true
		}
		if m := reTrustedGSlide.FindStringSubmatch(p); len(m) == 2 {
			return "https://docs.google.com/presentation/d/" + m[1] + "/edit", "Google Slides · " + shortTrustedRefID(m[1]), "", true
		}
	case "sheets.google.com":
		if m := reTrustedGSheet.FindStringSubmatch(p); len(m) == 2 {
			return "https://docs.google.com/spreadsheets/d/" + m[1] + "/edit", "Google Sheet · " + shortTrustedRefID(m[1]), "", true
		}
	case "slides.google.com":
		if m := reTrustedGSlide.FindStringSubmatch(p); len(m) == 2 {
			return "https://docs.google.com/presentation/d/" + m[1] + "/edit", "Google Slides · " + shortTrustedRefID(m[1]), "", true
		}
	case "drive.google.com":
		if m := reTrustedDriveFile.FindStringSubmatch(p); len(m) == 2 {
			return "https://drive.google.com/file/d/" + m[1] + "/view", "Drive File · " + shortTrustedRefID(m[1]), "", true
		}
		if m := reTrustedDriveDir.FindStringSubmatch(p); len(m) == 2 {
			return "https://drive.google.com/drive/folders/" + m[1], "Drive Folder · " + shortTrustedRefID(m[1]), "", true
		}
	case "chat.google.com":
		if m := reTrustedChatThr.FindStringSubmatch(p); len(m) == 3 {
			return "https://chat.google.com/room/" + m[1] + "/" + m[2], "Chat Thread · " + m[1] + "/" + m[2], "", true
		}
		if m := reTrustedChatRoom.FindStringSubmatch(p); len(m) == 2 {
			return "https://chat.google.com/room/" + m[1], "Chat Room · " + m[1], "", true
		}
		if m := reTrustedChatDMThr.FindStringSubmatch(p); len(m) == 3 {
			return "https://chat.google.com/dm/" + m[1] + "/" + m[2], "Chat DM · " + m[1] + "/" + m[2], "", true
		}
		if m := reTrustedChatDM.FindStringSubmatch(p); len(m) == 2 {
			return "https://chat.google.com/dm/" + m[1], "Chat DM · " + m[1], "", true
		}
	case "mail.google.com":
		if m := reTrustedGmailThr.FindStringSubmatch(p); len(m) == 2 {
			return "https://mail.google.com/mail/u/0/#all/" + m[1], "Gmail · " + shortTrustedRefID(m[1]), "", true
		}
	case "github.com":
		if m := reTrustedGitHub.FindStringSubmatch(p); len(m) == 5 && !strings.Contains(m[1], "..") && !strings.Contains(m[2], "..") {
			return "https://github.com/" + m[1] + "/" + m[2] + "/" + m[3] + "/" + m[4], m[1] + "/" + m[2] + "#" + m[4], "", true
		}
	case "linear.app":
		if m := reTrustedLinear.FindStringSubmatch(p); len(m) == 3 {
			return "https://linear.app/" + m[1] + "/issue/" + m[2], m[2], "", true
		}
	case "notion.so", "www.notion.so":
		if m := reTrustedNotion.FindStringSubmatch(p); len(m) == 2 {
			return "https://www.notion.so/" + m[1], "Notion · " + shortTrustedRefID(m[1]), "", true
		}
	}
	return "", "", "", false
}

var reSafeShorthandPrefix = regexp.MustCompile(`^[A-Za-z0-9_#/ -]{1,12}$`)

func isActionTooltipTitle(title string) bool {
	low := strings.ToLower(strings.TrimSpace(title))
	return strings.HasPrefix(low, "open ") ||
		strings.HasPrefix(low, "view ") ||
		strings.HasPrefix(low, "go to ")
}

func compactLinkRuleShorthand(pattern, c1 string) string {
	c1 = strings.TrimSpace(c1)
	if c1 == "" {
		return ""
	}
	idx := strings.IndexByte(pattern, '(')
	if idx <= 0 {
		return ""
	}
	prefix := pattern[:idx]
	for {
		trimmed := strings.TrimPrefix(prefix, "^")
		trimmed = strings.TrimPrefix(trimmed, `\b`)
		if trimmed == prefix {
			break
		}
		prefix = trimmed
	}
	if prefix == "" || !reSafeShorthandPrefix.MatchString(prefix) {
		return ""
	}
	return prefix + c1
}

// ParseConsoleLinkRules parses and validates the `console.link_rules` list from raw YAML.
func ParseConsoleLinkRules(raw string) []ConsoleLinkRule {
	var rules []ConsoleLinkRule
	var cur *ConsoleLinkRule
	baseIndent := -1
	inLinkRules := false
	inAltHosts := false
	altHostsIndent := -1

	flush := func() {
		if cur != nil && len(rules) < maxConsoleLinkRules {
			if valid, ok := validateConsoleLinkRule(*cur); ok {
				rules = append(rules, valid)
			}
		}
		cur = nil
		inAltHosts = false
		altHostsIndent = -1
	}

	addAltHost := func(rawVal string) {
		if cur == nil {
			return
		}
		if h, ok := normalizeTrustedHost(yamlmini.UnquoteScalar(rawVal)); ok {
			for _, ex := range cur.AltHosts {
				if ex == h {
					return
				}
			}
			cur.AltHosts = append(cur.AltHosts, h)
		}
	}

	applyKV := func(k, v string, indent int) {
		if cur == nil {
			return
		}
		inAltHosts = false
		altHostsIndent = -1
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
		case "task_verb":
			cur.TaskVerb = normalizeLinkRuleTaskVerb(val)
		case "alt_hosts":
			vTrim := strings.TrimSpace(v)
			if vTrim == "" {
				inAltHosts = true
				altHostsIndent = indent
			} else if strings.HasPrefix(vTrim, "[") && strings.HasSuffix(vTrim, "]") {
				for _, part := range strings.Split(vTrim[1:len(vTrim)-1], ",") {
					addAltHost(part)
				}
			} else {
				addAltHost(vTrim)
			}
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
		if inAltHosts && indent > altHostsIndent {
			if rest, isItem := yamlmini.TrimListItem(clean); isItem {
				addAltHost(rest)
				return
			}
		}
		if rest, isItem := yamlmini.TrimListItem(clean); isItem {
			flush()
			cur = &ConsoleLinkRule{}
			if rest != "" {
				if k, v, ok := yamlmini.SplitKV(rest); ok {
					applyKV(k, v, indent)
				}
			}
			return
		}
		if cur != nil {
			if k, v, ok := yamlmini.SplitKV(clean); ok {
				applyKV(k, v, indent)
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
	r.TaskVerb = normalizeLinkRuleTaskVerb(r.TaskVerb)
	return r, true
}

func normalizeLinkRuleTaskVerb(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "review", "investigate", "inspect":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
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

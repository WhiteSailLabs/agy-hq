package store

import (
	"html"
	"regexp"
	"strings"
	"time"
)

var (
	reHTTPOrHTTPSScheme = regexp.MustCompile(`(?i)https?://`)
	reScriptBlock       = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	reStyleBlock        = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	reHeadBlock         = regexp.MustCompile(`(?is)<head\b[^>]*>.*?</head>`)
	reHTMLComment       = regexp.MustCompile(`(?is)<!--.*?-->`)
	reHiddenTag         = regexp.MustCompile(`(?is)<[a-z0-9]+\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|pt|em|rem)?\b|\bhidden\b)[^>]*>.*?</[a-z0-9]+>`)
	reImgTag            = regexp.MustCompile(`(?is)<img\b[^>]*>`)
	reBlockEndTag       = regexp.MustCompile(`(?i)</?(?:br|p|div|li|tr|h[1-6]|blockquote)\b[^>]*>`)
	reAnyHTMLTag        = regexp.MustCompile(`(?s)<[^>]+>`)
	reMultiBlank        = regexp.MustCompile(`\n{3,}`)
)

// SanitizeHTMLToText strips scripts, styles, hidden prompt-injection spans, and tracking pixels,
// defangs external URLs, and returns clean visible plain text.
func SanitizeHTMLToText(rawHTML string) string {
	s := reScriptBlock.ReplaceAllString(rawHTML, "")
	s = reStyleBlock.ReplaceAllString(s, "")
	s = reHeadBlock.ReplaceAllString(s, "")
	s = reHTMLComment.ReplaceAllString(s, "")
	// Apply hidden-tag removal twice to catch simple nested blocks
	s = reHiddenTag.ReplaceAllString(s, "")
	s = reHiddenTag.ReplaceAllString(s, "")
	s = reImgTag.ReplaceAllString(s, "[image stripped]")
	s = reBlockEndTag.ReplaceAllString(s, "\n")
	s = reAnyHTMLTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = DefangURLs(s)
	lines := strings.Split(s, "\n")
	var cleaned []string
	for _, line := range lines {
		cleaned = append(cleaned, strings.TrimSpace(line))
	}
	res := strings.TrimSpace(strings.Join(cleaned, "\n"))
	return reMultiBlank.ReplaceAllString(res, "\n\n")
}

// StripHTMLToInlineText removes script/style/comment/HTML tags, unescapes entities, and collapses whitespace to single spaces.
func StripHTMLToInlineText(rawHTML string) string {
	s := reScriptBlock.ReplaceAllString(rawHTML, " ")
	s = reStyleBlock.ReplaceAllString(s, " ")
	s = reHTMLComment.ReplaceAllString(s, " ")
	s = reAnyHTMLTag.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	return strings.Join(strings.Fields(s), " ")
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// DefangURLs neutralizes http:// and https:// schemes in tainted text so external clients never auto-fetch links.
func DefangURLs(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	locs := reHTTPOrHTTPSScheme.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start > 0 && isASCIIAlphaNum(s[start-1]) {
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(s) + len(locs))
		}
		b.WriteString(s[last:start])
		if end-start == 8 { // len("https://")
			b.WriteString("hxxps://")
		} else {
			b.WriteString("hxxp://")
		}
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// TruncateRunes truncates s to at most maxRunes runes, appending "..." when truncated.
func TruncateRunes(s string, maxRunes int) string {
	return TruncateRunesWithSuffix(s, maxRunes, "...")
}

// TruncateRunesWithSuffix truncates s to at most maxRunes runes, appending suffix when truncated.
func TruncateRunesWithSuffix(s string, maxRunes int, suffix string) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	sufRunes := []rune(suffix)
	if len(sufRunes) == 0 || maxRunes <= len(sufRunes) {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-len(sufRunes)]) + suffix
}

// TruncateMarkdownRunes truncates markdown text to at most maxRunes runes without leaving
// dangling markdown links (`[label](url`), unclosed inline code spans, or unclosed fenced
// code blocks, appending "..." when shortened.
func TruncateMarkdownRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	const suffix = "..."
	const closeFence = "\n```"
	budget := maxRunes - len([]rune(suffix)) - len([]rune(closeFence))
	if budget <= 0 {
		return TruncateRunesWithSuffix(s, maxRunes, suffix)
	}
	cut := budget
	if cut > len(runes) {
		cut = len(runes)
	}
	// Avoid splitting in the middle of a non-whitespace token (e.g. a URL or shortlink) when a
	// nearby boundary exists within the trailing 80 runes.
	if cut < len(runes) && !isSpaceRune(runes[cut]) {
		minCut := cut - 80
		if minCut < cut/2 {
			minCut = cut / 2
		}
		for i := cut; i > minCut; i-- {
			if isSpaceRune(runes[i-1]) {
				cut = i
				break
			}
		}
	}
	prefix := strings.TrimRight(string(runes[:cut]), " \t\r\n")
	// Walk back past any unclosed markdown link `[text](url` or trailing `[text` on the last line.
	if nl := strings.LastIndexByte(prefix, '\n'); nl >= -1 {
		tail := prefix[nl+1:]
		if lb := strings.LastIndexByte(tail, '['); lb >= 0 {
			after := tail[lb:]
			if !strings.Contains(after, "]") || (strings.Contains(after, "](") && !strings.Contains(after[strings.Index(after, "]("):], ")")) {
				prefix = strings.TrimRight(prefix[:nl+1+lb], " \t\r\n")
			}
		}
	}
	// Close an odd number of fenced code markers (```), or strip an odd inline backtick on the last line.
	inFence := false
	for _, line := range strings.Split(prefix, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inFence = !inFence
		}
	}
	if inFence {
		return prefix + closeFence + "\n" + suffix
	}
	if nl := strings.LastIndexByte(prefix, '\n'); nl >= -1 {
		tail := prefix[nl+1:]
		if strings.Count(tail, "`")%2 == 1 {
			if bt := strings.LastIndexByte(tail, '`'); bt >= 0 {
				prefix = strings.TrimRight(prefix[:nl+1+bt], " \t\r\n")
			}
		}
	}
	if prefix == "" {
		return TruncateRunesWithSuffix(s, maxRunes, suffix)
	}
	return prefix + suffix
}

func isSpaceRune(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r'
}

// ShortConvID returns an 8-character prefix of a trimmed conversation ID (or "unknown" if empty).
func ShortConvID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) > 8 {
		return id[:8]
	}
	if id == "" {
		return "unknown"
	}
	return id
}

// ParseRFC3339 parses a trimmed RFC3339 or RFC3339Nano timestamp.
func ParseRFC3339(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts, true
	}
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts, true
	}
	return time.Time{}, false
}

// AppendUniqueTrimmed appends trimmed val to slice when non-empty and not already present.
func AppendUniqueTrimmed(slice []string, val string) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return slice
	}
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
}

// ContainsFoldTrimmed reports whether any element in items equals want case-insensitively after trimming whitespace.
func ContainsFoldTrimmed(items []string, want string) bool {
	for _, it := range items {
		if strings.EqualFold(strings.TrimSpace(it), want) {
			return true
		}
	}
	return false
}

package outbox

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	// BriefCSP is embedded inside every off-row brief HTML document rendered in `<iframe sandbox="">` `srcdoc`.
	BriefCSP        = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
	BriefClosedTTL  = 14 * 24 * time.Hour
	MaxBriefFiles   = 200
	MaxBriefMDBytes = 64 * 1024
)

var (
	reSafeBriefID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	reOrderedItem  = regexp.MustCompile(`^\d+\.\s+(.*)$`)
	reMDLink       = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
	reInlineCode   = regexp.MustCompile("`([^`]+)`")
	reInlineBold   = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	reInlineItalic = regexp.MustCompile(`\*([^*\n]+)\*`)
	reTableSep     = regexp.MustCompile(`^\|?(\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?$`)
)

// BriefDir returns `<vault>/memory/outbox/briefs`.
func BriefDir(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "outbox", "briefs")
}

// RenderBriefHTML converts a Markdown subset into an escape-by-default standalone HTML5 document
// with a strict CSP meta tag. Every raw HTML character is escaped (zero hand-rolled HTML sanitizer,
// zero external dependencies) and links/URLs render strictly as plain non-clickable text.
func RenderBriefHTML(bodyMarkdown string) string {
	body := renderMarkdownSubsetBody(bodyMarkdown)
	var b strings.Builder
	b.Grow(len(body) + 512)
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString(`<meta http-equiv="Content-Security-Policy" content="`)
	b.WriteString(BriefCSP)
	b.WriteString("\">\n<style>")
	b.WriteString("body{font-family:system-ui,-apple-system,sans-serif;font-size:13px;line-height:1.5;margin:10px 12px;color:#1f2328;word-break:break-word;}")
	b.WriteString("h1,h2,h3{margin:10px 0 4px;font-weight:600;}h1{font-size:16px;}h2{font-size:14px;}h3{font-size:13px;}")
	b.WriteString("p,ul,ol,blockquote,pre,table{margin:6px 0;}ul,ol{padding-left:20px;}")
	b.WriteString("blockquote{border-left:3px solid #d0d7de;padding-left:10px;color:#57606a;}")
	b.WriteString("code{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px;background:#f6f8fa;padding:1px 4px;border-radius:3px;}")
	b.WriteString("pre{background:#f6f8fa;padding:8px;border-radius:4px;overflow-x:auto;}pre code{background:none;padding:0;}")
	b.WriteString("table{border-collapse:collapse;width:100%;}th,td{border:1px solid #d0d7de;padding:4px 6px;text-align:left;}")
	b.WriteString("@media (prefers-color-scheme:dark){body{background:#0f172a;color:#e2e8f0;}blockquote{border-left-color:#334155;color:#94a3b8;}code,pre{background:#1e293b;color:#e2e8f0;}th,td{border-color:#334155;}}")
	b.WriteString("</style>\n</head>\n<body>\n")
	b.WriteString(body)
	b.WriteString("</body>\n</html>\n")
	return b.String()
}

func renderInlineEscaped(raw string) string {
	// Replace Markdown links `[label](url)` with plain text `label (url)` BEFORE HTML-escaping so zero <a> tags exist.
	plain := reMDLink.ReplaceAllString(raw, "$1 ($2)")
	escaped := html.EscapeString(plain)
	// Protect inline code spans first using NUL sentinels (raw NULs are stripped).
	escaped = strings.ReplaceAll(escaped, "\x00", "")
	var codeSlots []string
	escaped = reInlineCode.ReplaceAllStringFunc(escaped, func(m string) string {
		inner := m[1 : len(m)-1]
		idx := len(codeSlots)
		codeSlots = append(codeSlots, "<code>"+inner+"</code>")
		return fmt.Sprintf("\x00C%d\x00", idx)
	})
	escaped = reInlineBold.ReplaceAllString(escaped, "<strong>$1</strong>")
	escaped = reInlineItalic.ReplaceAllString(escaped, "<em>$1</em>")
	for i, slot := range codeSlots {
		escaped = strings.ReplaceAll(escaped, fmt.Sprintf("\x00C%d\x00", i), slot)
	}
	return escaped
}

func splitPipeRow(line string) []string {
	t := strings.TrimSpace(line)
	t = strings.TrimPrefix(t, "|")
	t = strings.TrimSuffix(t, "|")
	parts := strings.Split(t, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func renderMarkdownSubsetBody(md string) string {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	var b strings.Builder
	listMode := "" // "" | "ul" | "ol"
	inQuote := false
	inCode := false
	var codeBuf strings.Builder

	closeList := func() {
		if listMode != "" {
			b.WriteString("</" + listMode + ">\n")
			listMode = ""
		}
	}
	closeQuote := func() {
		if inQuote {
			b.WriteString("</blockquote>\n")
			inQuote = false
		}
	}

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "```") {
			if !inCode {
				closeList()
				closeQuote()
				inCode = true
				codeBuf.Reset()
			} else {
				b.WriteString("<pre><code>")
				b.WriteString(html.EscapeString(strings.TrimSuffix(codeBuf.String(), "\n")))
				b.WriteString("</code></pre>\n")
				inCode = false
			}
			continue
		}
		if inCode {
			codeBuf.WriteString(line)
			codeBuf.WriteByte('\n')
			continue
		}
		if trimmed == "" {
			closeList()
			closeQuote()
			continue
		}
		if strings.HasPrefix(trimmed, "### ") {
			closeList()
			closeQuote()
			b.WriteString("<h3>" + renderInlineEscaped(trimmed[4:]) + "</h3>\n")
			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			closeList()
			closeQuote()
			b.WriteString("<h2>" + renderInlineEscaped(trimmed[3:]) + "</h2>\n")
			continue
		}
		if strings.HasPrefix(trimmed, "# ") {
			closeList()
			closeQuote()
			b.WriteString("<h1>" + renderInlineEscaped(trimmed[2:]) + "</h1>\n")
			continue
		}
		if strings.HasPrefix(trimmed, "> ") || trimmed == ">" {
			closeList()
			if !inQuote {
				b.WriteString("<blockquote>\n")
				inQuote = true
			}
			body := strings.TrimSpace(strings.TrimPrefix(trimmed, ">"))
			if body != "" {
				b.WriteString("<p>" + renderInlineEscaped(body) + "</p>\n")
			}
			continue
		}
		closeQuote()

		// Pipe table: header row + separator row.
		if strings.Contains(trimmed, "|") && i+1 < len(lines) && reTableSep.MatchString(strings.TrimSpace(lines[i+1])) {
			closeList()
			headers := splitPipeRow(trimmed)
			b.WriteString("<table><thead><tr>")
			for _, h := range headers {
				b.WriteString("<th>" + renderInlineEscaped(h) + "</th>")
			}
			b.WriteString("</tr></thead><tbody>\n")
			i += 2
			for i < len(lines) {
				rt := strings.TrimSpace(lines[i])
				if rt == "" || !strings.Contains(rt, "|") {
					i--
					break
				}
				cells := splitPipeRow(rt)
				b.WriteString("<tr>")
				for _, c := range cells {
					b.WriteString("<td>" + renderInlineEscaped(c) + "</td>")
				}
				b.WriteString("</tr>\n")
				i++
			}
			b.WriteString("</tbody></table>\n")
			continue
		}

		if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
			if listMode != "ul" {
				closeList()
				b.WriteString("<ul>\n")
				listMode = "ul"
			}
			b.WriteString("<li>" + renderInlineEscaped(strings.TrimSpace(trimmed[2:])) + "</li>\n")
			continue
		}
		if m := reOrderedItem.FindStringSubmatch(trimmed); len(m) == 2 {
			if listMode != "ol" {
				closeList()
				b.WriteString("<ol>\n")
				listMode = "ol"
			}
			b.WriteString("<li>" + renderInlineEscaped(strings.TrimSpace(m[1])) + "</li>\n")
			continue
		}
		closeList()
		b.WriteString("<p>" + renderInlineEscaped(trimmed) + "</p>\n")
	}
	if inCode {
		b.WriteString("<pre><code>")
		b.WriteString(html.EscapeString(strings.TrimSuffix(codeBuf.String(), "\n")))
		b.WriteString("</code></pre>\n")
	}
	closeList()
	closeQuote()
	return b.String()
}

// WriteBriefFiles atomically writes `<vault>/memory/outbox/briefs/<itemID>.{md,html}` (`0700`/`0600`)
// and returns the vault-relative HTML path.
func WriteBriefFiles(vaultDir, itemID, bodyMarkdown string) (string, error) {
	itemID = strings.TrimSpace(itemID)
	if !reSafeBriefID.MatchString(itemID) || strings.Contains(itemID, "..") {
		return "", fmt.Errorf("invalid brief item id %q", itemID)
	}
	if len(bodyMarkdown) > MaxBriefMDBytes {
		bodyMarkdown = store.TruncateRunes(bodyMarkdown, MaxBriefMDBytes)
	}
	dir := BriefDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	mdPath := filepath.Join(dir, itemID+".md")
	htmlPath := filepath.Join(dir, itemID+".html")
	if err := store.WriteAtomic(mdPath, []byte(bodyMarkdown), 0o600); err != nil {
		return "", err
	}
	if err := store.WriteAtomic(htmlPath, []byte(RenderBriefHTML(bodyMarkdown)), 0o600); err != nil {
		return "", err
	}
	return filepath.ToSlash(filepath.Join("memory", "outbox", "briefs", itemID+".html")), nil
}

// IsClosedStatus reports whether an outbox lifecycle status is terminal (dismissed, acted_handled, promoted, or expired).
func IsClosedStatus(st string) bool {
	switch strings.ToLower(strings.TrimSpace(st)) {
	case StatusDismissed, StatusActedHandled, StatusPromoted, StatusExpired:
		return true
	}
	return false
}

func isClosedOutboxStatus(st string) bool {
	return IsClosedStatus(st)
}

// PruneBriefFiles removes brief `.md`/`.html` files older than BriefClosedTTL (14d) for closed/orphan items
// and trims oldest files if total count exceeds MaxBriefFiles (200).
func PruneBriefFiles(vaultDir string, items []OutboxItem, now time.Time) int {
	if strings.TrimSpace(vaultDir) == "" {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	dir := BriefDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	openIDs := make(map[string]bool)
	closedAt := make(map[string]time.Time)
	for _, it := range items {
		id := strings.TrimSpace(it.ID)
		if id == "" {
			continue
		}
		if isClosedOutboxStatus(it.Status) {
			tsStr := it.ActedAt
			if it.Status == StatusExpired && strings.TrimSpace(it.AutoClosedAt) != "" {
				tsStr = it.AutoClosedAt
			}
			if tsStr == "" {
				tsStr = it.UpdatedAt
			}
			if ts, pErr := time.Parse(time.RFC3339, tsStr); pErr == nil {
				closedAt[id] = ts
			} else {
				closedAt[id] = time.Time{}
			}
		} else {
			openIDs[id] = true
		}
	}

	type briefFile struct {
		path    string
		modTime time.Time
		isOpen  bool
	}
	removed := 0
	var kept []briefFile
	cutoff := now.Add(-BriefClosedTTL)
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		var stem string
		switch {
		case strings.HasSuffix(name, ".md"):
			stem = strings.TrimSuffix(name, ".md")
		case strings.HasSuffix(name, ".html"):
			stem = strings.TrimSuffix(name, ".html")
		default:
			continue
		}
		full := filepath.Join(dir, name)
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		if openIDs[stem] {
			kept = append(kept, briefFile{path: full, modTime: info.ModTime(), isOpen: true})
			continue
		}
		expired := false
		if ct, ok := closedAt[stem]; ok {
			if (!ct.IsZero() && ct.Before(cutoff)) || (ct.IsZero() && info.ModTime().Before(cutoff)) {
				expired = true
			}
		} else if info.ModTime().Before(cutoff) {
			expired = true
		}
		if expired {
			if os.Remove(full) == nil {
				removed++
			}
			continue
		}
		kept = append(kept, briefFile{path: full, modTime: info.ModTime(), isOpen: false})
	}

	if len(kept) <= MaxBriefFiles {
		return removed
	}
	// Evict closed/orphan files before open ones, oldest first.
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].isOpen != kept[j].isOpen {
			return !kept[i].isOpen
		}
		if kept[i].modTime.Equal(kept[j].modTime) {
			return kept[i].path < kept[j].path
		}
		return kept[i].modTime.Before(kept[j].modTime)
	})
	for i := 0; i < len(kept)-MaxBriefFiles; i++ {
		if os.Remove(kept[i].path) == nil {
			removed++
		}
	}
	return removed
}

package kernel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	MaxZoneBBytes            = 6500 // <= 6.5 KiB total semi-static Zone B prefix
	MaxZoneBWorkstreamsBytes = 1800 // <= 1,800 B semantic Workstreams section
	MaxZoneBOpenCardsBytes   = 4500 // <= 4,500 B compact Open Needs Me Card Index
	MaxZoneBOpenCards        = 25   // hard cap on open cards indexed & pinned in SessionGrant.OpenCardIDs
	MaxZoneBWorkstreams      = 8    // top 5-8 semantic Workstreams
	MaxZoneCBytes            = 1500 // <= 1.5 KiB volatile Zone C tail
	maxZoneBCardTitleRunes   = 80
)

// OpenCardIndexEntry is the sanitized, date-only projection of an open Needs Me card
// injected into Zone B and pinned into SessionGrant.OpenCardIDs (RFC-0041 §3.4, S-8).
type OpenCardIndexEntry struct {
	ID          string `json:"id"`
	Lane        string `json:"lane"` // SIGN | DECIDE | LATER
	Connector   string `json:"connector,omitempty"`
	Account     string `json:"account,omitempty"`
	ThreadKey   string `json:"thread_key,omitempty"`
	Title       string `json:"title"` // <= 80 runes
	Status      string `json:"status"`
	Revision    int    `json:"revision"`
	UpdatedDate string `json:"updated_date"` // YYYY-MM-DD only
}

// RegisteredNeedsMeIndexProvider allows cmd/hq to wire needsme.BuildOpenCardIndex into
// BuildBatchTriagePrompt without introducing a kernel -> needsme import (CI Gate H5-G).
var RegisteredNeedsMeIndexProvider func(vaultDir string, now time.Time) ([]OpenCardIndexEntry, error)

var (
	reZoneBFilenameToken = regexp.MustCompile(`(?i)(?:^|[\s/\\(,;:])[A-Za-z0-9._-]+\.(?:go|py|js|ts|tsx|jsx|rs|java|c|cc|cpp|h|hpp|rb|sh|sql|yaml|yml|json|toml|tmp|bak|log|lock|md|txt|html|css|xml|csv|env)\b`)
	reZoneBExactFilename = regexp.MustCompile(`(?i)\.(?:go|py|js|ts|tsx|jsx|rs|java|c|cc|cpp|h|hpp|rb|sh|sql|yaml|yml|json|toml|tmp|bak|log|lock|md|txt|html|css|xml|csv|env)$`)
	reZoneBProposalID    = regexp.MustCompile(`(?i)\bprop-[a-z0-9][a-z0-9_-]{1,}\b`)
	reZoneBHexDigest     = regexp.MustCompile(`\b[0-9a-fA-F]{32,64}\b`)
)

type zoneBRadarTopic struct {
	Key    string   `json:"key"`
	Label  string   `json:"label"`
	Source string   `json:"source"`
	Weight float64  `json:"weight"`
	Tokens []string `json:"tokens"`
}

func sanitizeZoneBText(raw string, maxRunes int, stripFilenames bool) string {
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, raw)
	// Enforce S-8: zero proposal IDs and zero SHA-256 hex digests in Zone B.
	s = reZoneBProposalID.ReplaceAllString(s, "")
	s = reZoneBHexDigest.ReplaceAllString(s, "")
	if stripFilenames {
		s = reZoneBFilenameToken.ReplaceAllString(s, " ")
	}
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes > 0 {
		s = store.TruncateRunes(s, maxRunes)
	}
	return strings.TrimSpace(s)
}

func normalizeDateOnly(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' {
		cand := s[:10]
		if _, err := time.Parse("2006-01-02", cand); err == nil {
			return cand
		}
	}
	if ts, ok := parseHealthTime(s); ok {
		return ts.UTC().Format("2006-01-02")
	}
	return ""
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	b := maxBytes
	for b > 0 && !utf8.RuneStart(s[b]) {
		b--
	}
	return strings.TrimRight(s[:b], " \t\n")
}

func loadZoneBWorkstreams(vaultDir string) []zoneBRadarTopic {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "memory", "radar", "top_of_mind.json"))
	if err != nil || len(raw) == 0 {
		return nil
	}
	var doc struct {
		Topics []zoneBRadarTopic `json:"topics"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Topics) == 0 {
		return nil
	}
	// Select top 8 by Weight desc (deterministic tie-break by Key asc).
	topics := append([]zoneBRadarTopic(nil), doc.Topics...)
	sort.Slice(topics, func(i, j int) bool {
		if topics[i].Weight != topics[j].Weight {
			return topics[i].Weight > topics[j].Weight
		}
		if topics[i].Key != topics[j].Key {
			return topics[i].Key < topics[j].Key
		}
		return topics[i].Label < topics[j].Label
	})
	if len(topics) > MaxZoneBWorkstreams {
		topics = topics[:MaxZoneBWorkstreams]
	}
	// Sort the selected top-N deterministically by Label asc, Key asc for prefix-cache stability across ticks.
	sort.Slice(topics, func(i, j int) bool {
		li := strings.ToLower(strings.TrimSpace(topics[i].Label))
		lj := strings.ToLower(strings.TrimSpace(topics[j].Label))
		if li != lj {
			return li < lj
		}
		return topics[i].Key < topics[j].Key
	})
	return topics
}

func buildZoneBWorkstreamsSection(vaultDir string) string {
	topics := loadZoneBWorkstreams(vaultDir)
	var sb strings.Builder
	sb.WriteString("### Active Workstreams\n")
	added := 0
	for _, t := range topics {
		lbl := sanitizeZoneBText(t.Label, 80, true)
		if lbl == "" {
			continue
		}
		var cleanTokens []string
		seenTok := make(map[string]bool)
		for _, rawTok := range t.Tokens {
			tok := strings.TrimSpace(rawTok)
			if tok == "" || reZoneBExactFilename.MatchString(tok) || reZoneBProposalID.MatchString(tok) || reZoneBHexDigest.MatchString(tok) {
				continue
			}
			tok = sanitizeZoneBText(tok, 32, true)
			low := strings.ToLower(tok)
			if tok == "" || seenTok[low] {
				continue
			}
			seenTok[low] = true
			cleanTokens = append(cleanTokens, tok)
			if len(cleanTokens) >= 5 {
				break
			}
		}
		sort.Strings(cleanTokens)
		line := "- " + lbl
		if len(cleanTokens) > 0 {
			line += " [" + strings.Join(cleanTokens, ", ") + "]"
		}
		line += "\n"
		if sb.Len()+len(line) > MaxZoneBWorkstreamsBytes {
			break
		}
		sb.WriteString(line)
		added++
	}
	if added == 0 {
		sb.WriteString("- (none)\n")
	}
	return strings.TrimRight(sb.String(), "\n")
}

func zoneBLaneRank(lane string) int {
	switch strings.ToUpper(strings.TrimSpace(lane)) {
	case "SIGN":
		return 0
	case "DECIDE":
		return 1
	case "LATER":
		return 2
	default:
		return 3
	}
}

func buildZoneBOpenCardsSection(vaultDir string, now time.Time) (string, []string) {
	var entries []OpenCardIndexEntry
	if RegisteredNeedsMeIndexProvider != nil && strings.TrimSpace(vaultDir) != "" {
		if raw, err := RegisteredNeedsMeIndexProvider(vaultDir, now); err == nil && len(raw) > 0 {
			entries = append([]OpenCardIndexEntry(nil), raw...)
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		ri, rj := zoneBLaneRank(entries[i].Lane), zoneBLaneRank(entries[j].Lane)
		if ri != rj {
			return ri < rj
		}
		di, dj := normalizeDateOnly(entries[i].UpdatedDate), normalizeDateOnly(entries[j].UpdatedDate)
		if di != dj {
			return di > dj
		}
		return entries[i].ID < entries[j].ID
	})

	var sb strings.Builder
	sb.WriteString("### Open Needs Me Cards\n")
	var includedIDs []string
	seenID := make(map[string]bool)

	for _, e := range entries {
		if len(includedIDs) >= MaxZoneBOpenCards {
			break
		}
		id := sanitizeZoneBText(e.ID, 64, false)
		if id == "" || seenID[id] {
			continue
		}
		lane := strings.ToUpper(strings.TrimSpace(e.Lane))
		if lane == "" {
			lane = "LATER"
		}
		title := sanitizeZoneBText(e.Title, maxZoneBCardTitleRunes, false)
		if title == "" {
			title = "(untitled)"
		}
		status := sanitizeZoneBText(e.Status, 32, false)
		if status == "" {
			status = "pending"
		}
		rev := e.Revision
		if rev <= 0 {
			rev = 1
		}
		dateOnly := normalizeDateOnly(e.UpdatedDate)
		conn := sanitizeZoneBText(e.Connector, 32, false)
		acct := sanitizeZoneBText(e.Account, 32, false)
		tk := sanitizeZoneBText(e.ThreadKey, 64, false)

		var parts []string
		parts = append(parts, id, lane)
		if conn != "" {
			if acct != "" {
				parts = append(parts, conn+":"+acct)
			} else {
				parts = append(parts, conn)
			}
		}
		if tk != "" {
			parts = append(parts, "thread:"+tk)
		}
		parts = append(parts, title, "status:"+status, fmt.Sprintf("rev:%d", rev))
		if dateOnly != "" {
			parts = append(parts, dateOnly)
		}
		line := "- " + strings.Join(parts, " | ") + "\n"
		if sb.Len()+len(line) > MaxZoneBOpenCardsBytes {
			break
		}
		sb.WriteString(line)
		seenID[id] = true
		includedIDs = append(includedIDs, id)
	}
	if len(includedIDs) == 0 {
		sb.WriteString("- (none)\n")
	}
	return strings.TrimRight(sb.String(), "\n"), includedIDs
}

// BuildBatchTriagePrompt constructs the RFC-0041 §3.4 3-zone prompt tail for unified watch:triage batches:
//   - zoneB: semi-static prefix placed strictly at byte 0 of spawnPrompt (<= 6.5 KiB, deterministic sort,
//     date-only YYYY-MM-DD, zero raw filenames, zero proposal IDs/SHAs)
//   - zoneC: volatile tail (<= 1.5 KiB) with UTC minute, opaque batch counts/IDs, and Step 1 manifest directive
//   - openCardIDs: exact <= 25 card IDs rendered in zoneB to be pinned into SessionGrant.OpenCardIDs.
func BuildBatchTriagePrompt(vaultDir string, batch events.LeasedBatch, now time.Time) (zoneB string, zoneC string, openCardIDs []string) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	wsSec := buildZoneBWorkstreamsSection(vaultDir)
	cardsSec, includedIDs := buildZoneBOpenCardsSection(vaultDir, now)
	zoneB = "## Context Snapshot (Workstreams & Open Needs Me Cards)\n\n" + wsSec + "\n\n" + cardsSec
	if len(zoneB) > MaxZoneBBytes {
		zoneB = truncateUTF8Bytes(zoneB, MaxZoneBBytes)
	}

	// Build volatile Zone C using strictly opaque counts & IDs (zero untrusted subjects/bodies).
	uniqueThreads := make(map[string]bool)
	sourceSet := make(map[string]bool)
	var eventIDs []string
	for _, ev := range batch.Events {
		eventIDs = append(eventIDs, ev.ID)
		conn, acct := watcherConnAcctFromEvent(ev)
		if conn != "" {
			sourceSet[conn+":"+acct] = true
		}
		tk := headMetaVal(ev, "thread_key")
		if conn != "" && tk != "" {
			uniqueThreads[events.FormatThreadRef(conn, acct, tk)] = true
		} else if tk != "" {
			uniqueThreads[tk] = true
		} else {
			uniqueThreads[ev.ID] = true
		}
	}
	sources := make([]string, 0, len(sourceSet))
	for s := range sourceSet {
		sources = append(sources, s)
	}
	sort.Strings(sources)

	maxIDsShown := 25
	idPreview := eventIDs
	moreIDs := 0
	if len(idPreview) > maxIDsShown {
		moreIDs = len(idPreview) - maxIDsShown
		idPreview = idPreview[:maxIDsShown]
	}
	idList := strings.Join(idPreview, ",")
	if moreIDs > 0 {
		idList += fmt.Sprintf(" (+%d more)", moreIDs)
	}

	var cb strings.Builder
	cb.WriteString("## Batch Triage Run\n")
	cb.WriteString(fmt.Sprintf("- UTC Minute: %s\n", now.Format("2006-01-02T15:04Z")))
	cb.WriteString(fmt.Sprintf("- Scope: %s | Events: %d | Unique Threads: %d\n", batch.ScopeKey, len(batch.Events), len(uniqueThreads)))
	if len(sources) > 0 {
		cb.WriteString(fmt.Sprintf("- Sources: %s\n", strings.Join(sources, ", ")))
	}
	if batch.LeaseID != "" {
		cb.WriteString(fmt.Sprintf("- Lease: %s\n", batch.LeaseID))
	}
	if idList != "" {
		cb.WriteString(fmt.Sprintf("- Event IDs: %s\n", idList))
	}
	cb.WriteString("\nStep 1: Run `hq watch manifest` to inspect the bounded batch manifest (headers, snippets, Tier-0 signals). ")
	cb.WriteString("Selectively run `hq watch read` only for actionable or ambiguous threads (max 12/batch). ")
	cb.WriteString("Use Layer A read-only `git` or Layer B `hq research <verb-id>` as needed. ")
	cb.WriteString("Emit or update cards via `hq outbox add` / `hq outbox settle`, and explicitly acknowledge every item via `hq watch ack` (never `--all` in multi-item batches).")

	zoneC = cb.String()
	if len(zoneC) > MaxZoneCBytes {
		zoneC = truncateUTF8Bytes(zoneC, MaxZoneCBytes)
	}
	return zoneB, zoneC, includedIDs
}

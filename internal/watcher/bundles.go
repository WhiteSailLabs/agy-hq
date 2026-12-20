package watcher

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	ContextBundleSchemaVersion = 1
	maxBundleDecodedBytes      = 128 * 1024
	maxBundleEncodedBytes      = 32 * 1024
	maxBundleTopHits           = 5
	maxBundleGoals             = 5
	maxBundleEntities          = 3
	maxBundleFreebusy          = 12
	maxBundleExplicitRules     = 12
)

// ContextBundle is a daemon-staged, data-minimized trusted context packet persisted under
// `<vault>/private/watch_stage/bundles/<hash>.json` (0700/0600, gzip+base64) for quarantined Stage B prep.
type ContextBundle struct {
	SchemaVersion  int               `json:"schema_version"`
	StagedAt       string            `json:"staged_at"`
	Connector      string            `json:"connector"`
	Account        string            `json:"account"`
	ThreadKey      string            `json:"thread_key"`
	SubjectOrRoom  string            `json:"subject_or_room,omitempty"`
	Sender         string            `json:"sender,omitempty"`
	Snippet        string            `json:"snippet,omitempty"`
	TopOfMindHits  []string          `json:"top_of_mind_hits,omitempty"`
	GoalExcerpts   []string          `json:"goal_excerpts,omitempty"`
	EntityExcerpts []string          `json:"entity_excerpts,omitempty"`
	ExplicitRules  []string          `json:"explicit_rules,omitempty"`
	FreebusySlots  []FreebusySlot    `json:"freebusy_slots,omitempty"`
	ItemMeta       map[string]string `json:"item_meta,omitempty"`
}

type contextBundleEnvelope struct {
	SchemaVersion int    `json:"schema_version"`
	StagedAt      string `json:"staged_at"`
	Encoding      string `json:"encoding"` // "gzip+b64"
	Data          string `json:"data"`
}

type radarTopicLite struct {
	Label  string   `json:"label"`
	Tokens []string `json:"tokens"`
}

func watchStageBundlesDir(vaultDir string) string {
	return filepath.Join(WatchStageRoot(vaultDir), "bundles")
}

func contextBundlePath(vaultDir, connID, account, threadKey string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(connID)) + "\x00" + strings.ToLower(strings.TrimSpace(account)) + "\x00" + strings.TrimSpace(threadKey)))
	return filepath.Join(watchStageBundlesDir(vaultDir), hex.EncodeToString(sum[:12])+".json")
}

func loadTopOfMindLite(vaultDir string) []radarTopicLite {
	p := filepath.Join(vaultDir, "memory", "radar", "top_of_mind.json")
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var doc struct {
		Topics []radarTopicLite `json:"topics"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	return doc.Topics
}

func matchTopOfMindLabels(topics []radarTopicLite, haystack string, maxHits int) []string {
	low := strings.ToLower(haystack)
	if low == "" || len(topics) == 0 {
		return nil
	}
	var hits []string
	seen := make(map[string]bool)
	for _, t := range topics {
		matched := false
		for _, tok := range t.Tokens {
			lt := strings.ToLower(strings.TrimSpace(tok))
			if len(lt) >= 4 && strings.Contains(low, lt) {
				matched = true
				break
			}
		}
		if matched && t.Label != "" && !seen[t.Label] {
			seen[t.Label] = true
			hits = append(hits, store.TruncateRunes(t.Label, 80))
			if len(hits) >= maxHits {
				break
			}
		}
	}
	return hits
}

func matchGoalExcerpts(vaultDir, haystack string) []string {
	raw, err := os.ReadFile(filepath.Join(vaultDir, "memory", "goals.json"))
	if err != nil || len(raw) == 0 {
		return nil
	}
	var goals []struct {
		Slug       string `json:"slug"`
		Title      string `json:"title"`
		Status     string `json:"status"`
		TargetDate string `json:"targetDate"`
		WaitingOn  []struct {
			Counterparty string `json:"counterparty"`
			Status       string `json:"status"`
			Summary      string `json:"summary"`
		} `json:"waitingOn"`
	}
	if json.Unmarshal(raw, &goals) != nil {
		return nil
	}
	low := strings.ToLower(haystack)
	var out []string
	for _, g := range goals {
		if g.Status != "active" {
			continue
		}
		matched := strings.Contains(low, strings.ToLower(g.Slug))
		if !matched {
			for _, w := range strings.Fields(strings.ToLower(g.Title)) {
				w = strings.Trim(w, ".,:;!?()[]{}\"'`")
				if len(w) >= 4 && strings.Contains(low, w) {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, w := range g.WaitingOn {
				if w.Status != "replied" && len(strings.TrimSpace(w.Counterparty)) >= 3 && strings.Contains(low, strings.ToLower(strings.TrimSpace(w.Counterparty))) {
					matched = true
					break
				}
			}
		}
		if matched {
			line := fmt.Sprintf("%s (%s)", store.TruncateRunes(g.Title, 64), g.Slug)
			if g.TargetDate != "" {
				line += " due " + g.TargetDate
			}
			out = append(out, line)
			if len(out) >= maxBundleGoals {
				break
			}
		}
	}
	return out
}

func matchEntityExcerpts(vaultDir, haystack string) []string {
	dir := filepath.Join(vaultDir, "memory", "entities")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	low := strings.ToLower(haystack)
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []string
	for _, name := range names {
		slug := strings.TrimSuffix(name, ".md")
		if len(slug) < 3 {
			continue
		}
		if !strings.Contains(low, strings.ToLower(slug)) && !strings.Contains(low, strings.ToLower(strings.ReplaceAll(slug, "-", " "))) {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(dir, name))
		if rErr != nil {
			continue
		}
		var firstLines []string
		for _, ln := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(ln)
			if t == "" {
				continue
			}
			firstLines = append(firstLines, t)
			if len(firstLines) >= 2 {
				break
			}
		}
		if len(firstLines) > 0 {
			out = append(out, store.TruncateRunes(slug+": "+strings.Join(firstLines, " — "), 140))
			if len(out) >= maxBundleEntities {
				break
			}
		}
	}
	return out
}

func loadAnyFreshFreebusy(vaultDir string, now time.Time) []FreebusySlot {
	qDir := watchStageQueriesDir(vaultDir)
	entries, err := os.ReadDir(qDir)
	if err != nil {
		return nil
	}
	var slots []FreebusySlot
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, _, rErr := readStagedFileSafe(vaultDir, "queries", filepath.Join(qDir, e.Name()), MaxStagedQueryBytes)
		if rErr != nil {
			continue
		}
		var env StagedQueryEnvelope
		if json.Unmarshal(raw, &env) != nil || env.QueryName != "freebusy" {
			continue
		}
		if st, pErr := parseStageTime(env.StagedAt); pErr != nil || now.Sub(st) > DefaultStagedQueryTTL {
			continue
		}
		for _, s := range env.Busy {
			slots = append(slots, s)
			if len(slots) >= maxBundleFreebusy {
				return slots
			}
		}
	}
	return slots
}

func loadExplicitRuleExcerpts(vaultDir string) []string {
	raw := proactive.LoadExplicitRules(vaultDir)
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		out = append(out, store.TruncateRunes(t, 160))
		if len(out) >= maxBundleExplicitRules {
			break
		}
	}
	return out
}

// BuildAndSaveContextBundle constructs and atomically stores a gzip+base64 ContextBundle under
// `<vault>/private/watch_stage/bundles/<hash>.json` (0700/0600).
func BuildAndSaveContextBundle(vaultDir, connID, account, threadKey, subject, sender string, itemMeta map[string]string, now time.Time) (string, error) {
	return BuildAndSaveContextBundleWithSnippet(vaultDir, connID, account, threadKey, subject, sender, "", itemMeta, now)
}

// BuildAndSaveContextBundleWithSnippet constructs and atomically stores a gzip+base64 ContextBundle
// including an optional bounded sanitized snippet for Step 1 watch manifest hydration.
func BuildAndSaveContextBundleWithSnippet(vaultDir, connID, account, threadKey, subject, sender, snippet string, itemMeta map[string]string, now time.Time) (string, error) {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(connID) == "" || strings.TrimSpace(threadKey) == "" {
		return "", nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	hay := strings.Join([]string{subject, sender, threadKey}, " ")
	bundle := ContextBundle{
		SchemaVersion:  ContextBundleSchemaVersion,
		StagedAt:       now.UTC().Format(time.RFC3339),
		Connector:      connID,
		Account:        account,
		ThreadKey:      threadKey,
		SubjectOrRoom:  SanitizeBoundedSubject(subject, 160),
		Sender:         SanitizeBoundedSubject(sender, 128),
		Snippet:        SanitizeBoundedSubject(SanitizeUntrustedBody(snippet), MaxManifestSnippetRunes),
		TopOfMindHits:  matchTopOfMindLabels(loadTopOfMindLite(vaultDir), hay, maxBundleTopHits),
		GoalExcerpts:   matchGoalExcerpts(vaultDir, hay),
		EntityExcerpts: matchEntityExcerpts(vaultDir, hay),
		ExplicitRules:  loadExplicitRuleExcerpts(vaultDir),
		FreebusySlots:  loadAnyFreshFreebusy(vaultDir, now),
	}
	if len(itemMeta) > 0 {
		cleanMeta := make(map[string]string, len(itemMeta))
		for k, v := range itemMeta {
			if reSafeMetaKey.MatchString(k) && strings.TrimSpace(v) != "" && len(v) <= 128 {
				cleanMeta[k] = strings.TrimSpace(v)
			}
		}
		if len(cleanMeta) > 0 {
			bundle.ItemMeta = cleanMeta
		}
	}
	if bundle.SubjectOrRoom == "" && bundle.Sender == "" && bundle.Snippet == "" &&
		len(bundle.TopOfMindHits) == 0 && len(bundle.GoalExcerpts) == 0 && len(bundle.EntityExcerpts) == 0 &&
		len(bundle.ExplicitRules) == 0 && len(bundle.FreebusySlots) == 0 && len(bundle.ItemMeta) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	encoded := base64.StdEncoding.EncodeToString(gzBuf.Bytes())
	if len(encoded) > maxBundleEncodedBytes {
		return "", fmt.Errorf("context bundle exceeds %d-byte cap", maxBundleEncodedBytes)
	}
	env := contextBundleEnvelope{
		SchemaVersion: ContextBundleSchemaVersion,
		StagedAt:      bundle.StagedAt,
		Encoding:      "gzip+b64",
		Data:          encoded,
	}
	envRaw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	dir := watchStageBundlesDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	target := contextBundlePath(vaultDir, connID, account, threadKey)
	if err := store.WriteAtomic(target, append(envRaw, '\n'), 0o600); err != nil {
		return "", err
	}
	return target, nil
}

// LoadContextBundle loads and decodes a fresh (<= DefaultStagedThreadTTL) gzip+base64 ContextBundle (symlink-safe).
func LoadContextBundle(vaultDir, connID, account, threadKey string, now time.Time) (ContextBundle, bool) {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(connID) == "" || strings.TrimSpace(threadKey) == "" {
		return ContextBundle{}, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	p := contextBundlePath(vaultDir, connID, account, threadKey)
	data, _, err := readStagedFileSafe(vaultDir, "bundles", p, maxBundleEncodedBytes+1024)
	if err != nil {
		return ContextBundle{}, false
	}
	var env contextBundleEnvelope
	if json.Unmarshal(data, &env) != nil || env.Encoding != "gzip+b64" || env.Data == "" {
		return ContextBundle{}, false
	}
	if st, pErr := parseStageTime(env.StagedAt); pErr != nil || now.Sub(st) > DefaultStagedThreadTTL {
		return ContextBundle{}, false
	}
	comp, err := base64.StdEncoding.DecodeString(env.Data)
	if err != nil {
		return ContextBundle{}, false
	}
	gr, err := gzip.NewReader(bytes.NewReader(comp))
	if err != nil {
		return ContextBundle{}, false
	}
	defer gr.Close()
	plain, err := io.ReadAll(io.LimitReader(gr, maxBundleDecodedBytes+1))
	if err != nil || len(plain) > maxBundleDecodedBytes {
		return ContextBundle{}, false
	}
	var bundle ContextBundle
	if json.Unmarshal(plain, &bundle) != nil {
		return ContextBundle{}, false
	}
	return bundle, true
}

// FormatContextBundleSection formats a trusted daemon-staged ContextBundle placed outside the untrusted thread fence.
// Omits volatile staged timestamps to preserve prompt prefix-cache stability (RFC-0041 §3.4).
func FormatContextBundleSection(b ContextBundle) string {
	var out strings.Builder
	fmt.Fprintf(&out, "\n[Trusted Daemon-Staged Context Bundle · %s:%s thread=%s]", b.Connector, b.Account, b.ThreadKey)
	if len(b.TopOfMindHits) > 0 {
		out.WriteString("\n- Top-of-Mind: " + strings.Join(b.TopOfMindHits, "; "))
	}
	if len(b.GoalExcerpts) > 0 {
		out.WriteString("\n- Active Goals: " + strings.Join(b.GoalExcerpts, "; "))
	}
	if len(b.EntityExcerpts) > 0 {
		out.WriteString("\n- Entities: " + strings.Join(b.EntityExcerpts, "; "))
	}
	if len(b.ExplicitRules) > 0 {
		out.WriteString("\n- Explicit User Rules: " + strings.Join(b.ExplicitRules, "; "))
	}
	if len(b.ItemMeta) > 0 {
		keys := make([]string, 0, len(b.ItemMeta))
		for k := range b.ItemMeta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var pairs []string
		for _, k := range keys {
			pairs = append(pairs, k+"="+b.ItemMeta[k])
		}
		out.WriteString("\n- Metadata: " + strings.Join(pairs, ", "))
	}
	if len(b.FreebusySlots) > 0 {
		fmt.Fprintf(&out, "\n- Freebusy Busy Slots (%d):", len(b.FreebusySlots))
		for _, s := range b.FreebusySlots {
			fmt.Fprintf(&out, " %s..%s;", s.Start, s.End)
		}
	}
	return out.String()
}

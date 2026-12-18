package proactive

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	MaxExplicitRuleBytes = 4000
	MaxLearnedRuleBytes  = 2500
	explicitRulesHeader  = "# Explicit Proactive Rules (Human-Owned)\n# Lines: `Focus on: ...` or `Avoid: ...` (<= 4,000 bytes)\n"
)

var (
	forbiddenLearnedPrefixes = []string{
		"promote:",
		"allow:",
		"bypass:",
		"never suppress:",
		"override:",
		"elevate:",
		"ignore:",
	}
	allowedLearnedPrefixes = []string{
		"Suppress:",
		"Downrank:",
		"Cooldown:",
	}
)

func rulesDir(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "rules")
}

func rulesLockPath(vaultDir string) string {
	return filepath.Join(rulesDir(vaultDir), ".rules.lock")
}

// ExplicitRulesPath returns `<vault>/memory/rules/explicit.md`.
func ExplicitRulesPath(vaultDir string) string {
	return filepath.Join(rulesDir(vaultDir), "explicit.md")
}

// LearnedRulesPath returns `<vault>/memory/rules/learned.md`.
func LearnedRulesPath(vaultDir string) string {
	return filepath.Join(rulesDir(vaultDir), "learned.md")
}

func readRuleFileFast(path string) string {
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

// LoadExplicitRules reads `<vault>/memory/rules/explicit.md` (empty string if missing).
func LoadExplicitRules(vaultDir string) string {
	if strings.TrimSpace(vaultDir) == "" {
		return ""
	}
	return readRuleFileFast(ExplicitRulesPath(vaultDir))
}

// LoadLearnedRules reads `<vault>/memory/rules/learned.md` (empty string if missing).
func LoadLearnedRules(vaultDir string) string {
	if strings.TrimSpace(vaultDir) == "" {
		return ""
	}
	return readRuleFileFast(LearnedRulesPath(vaultDir))
}

func formatExplicitRuleLine(kind, text string) (string, error) {
	var prefix string
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "focus", "focus on", "focus_on":
		prefix = "Focus on:"
	case "avoid":
		prefix = "Avoid:"
	default:
		return "", fmt.Errorf("explicit rule kind must be 'focus' or 'avoid' (got %q)", kind)
	}
	clean := strings.Join(strings.Fields(outbox.SanitizeAntiCue(text, 240)), " ")
	if clean == "" {
		return "", fmt.Errorf("explicit rule text must be non-empty")
	}
	return prefix + " " + clean, nil
}

// AddExplicitRule appends a human-owned `Focus on:` or `Avoid:` line to `memory/rules/explicit.md`
// under RankMemory = 78, enforcing the 4,000-byte ceiling and single-line sanitization (PR-4).
// Returns (true, nil) when a new line was appended and (false, nil) if an identical line already existed.
// Callers must enforce untainted interactive authorization before invoking.
func AddExplicitRule(vaultDir, kind, text string) (bool, error) {
	newLine, err := formatExplicitRuleLine(kind, text)
	if err != nil {
		return false, err
	}
	added := false
	err = store.With(context.Background(), store.RankMemory, rulesLockPath(vaultDir), func(_ context.Context) error {
		cur := readRuleFileFast(ExplicitRulesPath(vaultDir))
		if strings.TrimSpace(cur) == "" {
			cur = explicitRulesHeader
		}
		for _, ln := range strings.Split(strings.ReplaceAll(cur, "\r\n", "\n"), "\n") {
			if strings.EqualFold(strings.TrimSpace(ln), newLine) {
				return nil
			}
		}
		updated := strings.TrimRight(cur, "\n") + "\n" + newLine + "\n"
		if len(updated) > MaxExplicitRuleBytes {
			return fmt.Errorf("explicit.md would exceed %d-byte cap (%d bytes); remove an older rule first", MaxExplicitRuleBytes, len(updated))
		}
		if wErr := store.WriteAtomic(ExplicitRulesPath(vaultDir), []byte(updated), 0o600); wErr != nil {
			return wErr
		}
		added = true
		return nil
	})
	return added, err
}

// RemoveExactExplicitRule removes the exact (case-insensitive, trimmed whole-line) rule matching (kind, text)
// from `explicit.md`, avoiding substring collisions when undoing a `Not useful` note (RFC-0039 §5.3).
func RemoveExactExplicitRule(vaultDir, kind, text string) (bool, error) {
	target, err := formatExplicitRuleLine(kind, text)
	if err != nil {
		return false, err
	}
	removed := false
	err = store.With(context.Background(), store.RankMemory, rulesLockPath(vaultDir), func(_ context.Context) error {
		cur := readRuleFileFast(ExplicitRulesPath(vaultDir))
		if cur == "" {
			return nil
		}
		lines := strings.Split(strings.ReplaceAll(strings.TrimRight(cur, "\n"), "\r\n", "\n"), "\n")
		kept := make([]string, 0, len(lines))
		for _, ln := range lines {
			t := strings.TrimSpace(ln)
			if t != "" && !strings.HasPrefix(t, "#") && strings.EqualFold(t, target) {
				removed = true
				continue
			}
			kept = append(kept, ln)
		}
		if !removed {
			return nil
		}
		return store.WriteAtomic(ExplicitRulesPath(vaultDir), []byte(strings.Join(kept, "\n")+"\n"), 0o600)
	})
	return removed, err
}

// RemoveExplicitRule removes non-comment lines containing `query` (case-insensitive) from `explicit.md`.
func RemoveExplicitRule(vaultDir, query string) (int, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return 0, fmt.Errorf("match query is required")
	}
	removed := 0
	err := store.With(context.Background(), store.RankMemory, rulesLockPath(vaultDir), func(_ context.Context) error {
		cur := readRuleFileFast(ExplicitRulesPath(vaultDir))
		if cur == "" {
			return nil
		}
		lines := strings.Split(strings.ReplaceAll(strings.TrimRight(cur, "\n"), "\r\n", "\n"), "\n")
		kept := make([]string, 0, len(lines))
		for _, ln := range lines {
			t := strings.TrimSpace(ln)
			if t != "" && !strings.HasPrefix(t, "#") && strings.Contains(strings.ToLower(t), q) {
				removed++
				continue
			}
			kept = append(kept, ln)
		}
		if removed == 0 {
			return nil
		}
		return store.WriteAtomic(ExplicitRulesPath(vaultDir), []byte(strings.Join(kept, "\n")+"\n"), 0o600)
	})
	return removed, err
}

// ValidateLearnedRules mechanically enforces the RFC-0038 tighten-only grammar on `learned.md` (PR-4):
// <= 2,500 bytes, and every non-empty, non-comment line must start with `Suppress:`, `Downrank:`, or `Cooldown:`.
func ValidateLearnedRules(body string) error {
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	if len(norm) > MaxLearnedRuleBytes {
		return fmt.Errorf("learned.md exceeds %d-byte cap (%d bytes)", MaxLearnedRuleBytes, len(norm))
	}
	for i, raw := range strings.Split(norm, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, r := range line {
			if r < 0x20 && r != '\t' {
				return fmt.Errorf("learned.md line %d contains control character", i+1)
			}
		}
		low := strings.ToLower(line)
		for _, bad := range forbiddenLearnedPrefixes {
			if strings.HasPrefix(low, bad) {
				return fmt.Errorf("learned.md line %d uses forbidden non-tightening directive %q (only Suppress:, Downrank:, Cooldown: are permitted)", i+1, bad)
			}
		}
		matched := false
		for _, good := range allowedLearnedPrefixes {
			if strings.HasPrefix(line, good) {
				rest := strings.TrimSpace(strings.TrimPrefix(line, good))
				if rest == "" {
					return fmt.Errorf("learned.md line %d: %s requires a non-empty rule target", i+1, good)
				}
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("learned.md line %d violates tighten-only grammar (must start with Suppress:, Downrank:, or Cooldown:): %q", i+1, line)
		}
	}
	return nil
}

// SetLearnedRules validates and atomically writes `memory/rules/learned.md` under RankMemory = 78.
// Callers must enforce that only `sleep-consolidate` invokes this function.
func SetLearnedRules(vaultDir, body string) error {
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	if err := ValidateLearnedRules(norm); err != nil {
		return err
	}
	if !strings.HasSuffix(norm, "\n") {
		norm += "\n"
	}
	if len(norm) > MaxLearnedRuleBytes {
		return fmt.Errorf("learned.md exceeds %d-byte cap (%d bytes)", MaxLearnedRuleBytes, len(norm))
	}
	return store.With(context.Background(), store.RankMemory, rulesLockPath(vaultDir), func(_ context.Context) error {
		return store.WriteAtomic(LearnedRulesPath(vaultDir), []byte(norm), 0o600)
	})
}

package rsi

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/vault"
)

const (
	minRuleBodyChars       = 24
	maxRuleBlockLines      = 5
	nearDuplicateThreshold = 0.70
)

var (
	reWrapperLead       = regexp.MustCompile(`(?i)^\s*[-*#]*\s*(?:\*\*\[Learned Rule[^\]]*\]:\*\*\s*)?`)
	reWrapperWhenUsing  = regexp.MustCompile(`(?i)^When using\s+` + "`?" + `[^,` + "`" + `]+` + "`?" + `\s+in\s+` + "`?" + `[^,` + "`" + `]+` + "`?" + `,\s*`)
	reWrapperRejectLead = regexp.MustCompile(`(?i)^Honor user rejection feedback:\s*`)
	reWrapperTrailing   = regexp.MustCompile(`(?i)\s*\*\(Observed\s+\d+x;\s*prevents:[\s\S]*?\)\*\s*$`)

	reEphemeralPath = regexp.MustCompile(`(?i)(?:local/worktrees/|/worktrees/|<repo-root>/local/|/tmp/|/var/folders/|/home/[^/\s]+/|/Users/[^/\s]+/|C:\\Users\\)`)
	reCDPrefix      = regexp.MustCompile(`(?i)(?:^|[\s` + "`" + `"'(\[])cd\s+\S+`)
	reShellChain    = regexp.MustCompile(`(?:&&|\|\||;\s*\S|\s\|\s|export\s+PATH=)`)
	reDevLoopCmd    = regexp.MustCompile(`(?i)\b(?:gofmt\b|go\s+test\s+-run\b|git\s+grep\s+-n\b|pytest\b)`)
	reOneOffHex     = regexp.MustCompile(`\b[0-9a-fA-F]{10,}\b`)
	reOneOffUUID    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reStderrLineRef = regexp.MustCompile(`\b[A-Za-z0-9_/-]+\.(?:go|py|ts|js|rs|java|cc|h):\d+(?::\d+)?\b`)
	reRawStderrLeak = regexp.MustCompile(`(?i)(?:Command exited with code\s+\d+|Traceback \(most recent call last\)|\bvet:\s+)`)
	reSleepBadCmd   = regexp.MustCompile(`(?i)(?:\bexport\s+\w+=|\bBypassSandbox\b|\bdream-plan\b)`)
)

// extractRuleSubstance strips template boilerplate wrappers before measuring substance length
// and semantic stems so empty rejection or boilerplate-only rules cannot bypass Critic-1.
func extractRuleSubstance(body string) string {
	s := strings.TrimSpace(body)
	s = reWrapperLead.ReplaceAllString(s, "")
	s = reWrapperTrailing.ReplaceAllString(s, "")
	s = reWrapperWhenUsing.ReplaceAllString(s, "")
	s = reWrapperRejectLead.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

// CheckRuleDrawbacks implements Critic 1 v2 (RFC-0029 + RFC-0044): deterministic quality,
// hygiene, skill-membership, and non-redundancy detectors that reject boilerplate-empty rules,
// ephemeral worktree/local paths, shell chains, dev-loop commands, raw stderr/UUID/hex dumps,
// skill-invariant contradictions, uninstalled phantom skills, and near-duplicate/tombstoned rules.
func CheckRuleDrawbacks(rootDir, vaultDir string, h *RSIHypothesis) (bool, string) {
	if h == nil || h.DeltaOp == nil {
		return true, ""
	}
	if h.DeltaOp.Op == "deprecate_skill_rule" {
		return true, ""
	}

	raw := strings.ReplaceAll(strings.TrimSpace(h.DeltaOp.Content), "\r\n", "\n")
	if raw == "" {
		return false, "Critic-1 drawback: empty rule content"
	}

	body := extension.StripRSIRuleMetadata(raw)
	if len(body) < minRuleBodyChars {
		return false, fmt.Sprintf("Critic-1 drawback: actionable rule body is too short (%d chars < %d minimum)", len(body), minRuleBodyChars)
	}

	// Reject heredocs, raw timestamp prefixes, and multi-line script dumps.
	if strings.Contains(body, "<<") {
		return false, "Critic-1 drawback: heredoc/script dump (`<<`) is not allowed inside a Markdown skill rule"
	}
	if strings.Contains(body, "Created At:") || strings.Contains(body, "Completed At:") {
		return false, "Critic-1 drawback: raw command timestamp wrapper (`Created At:` / `Completed At:`) leaked into rule body"
	}
	bodyLines := strings.Split(body, "\n")
	if len(bodyLines) > maxRuleBlockLines {
		return false, fmt.Sprintf("Critic-1 drawback: rule body spans %d lines (max %d lines; compile multi-step scripts instead of pasting code blocks)", len(bodyLines), maxRuleBlockLines)
	}
	if strings.Count(body, "```") >= 2 {
		return false, "Critic-1 drawback: fenced code block inside a single RSI rule is disallowed (keep rules concise single-bullet directives)"
	}

	// Boilerplate-stripped substance check (defeats empty rejection template wrappers).
	substance := extractRuleSubstance(body)
	if len(substance) < minRuleBodyChars {
		return false, fmt.Sprintf("Critic-1 drawback: substantive guidance after stripping template wrapper is too short (%d chars < %d minimum)", len(substance), minRuleBodyChars)
	}

	// Reject chat status / narration leakage from recovery transcripts.
	cleanLower := strings.ToLower(strings.TrimSpace(strings.TrimLeft(substance, "-*# ")))
	for _, prefix := range chatNarrationPrefixes {
		if strings.HasPrefix(cleanLower, prefix) {
			return false, fmt.Sprintf("Critic-1 drawback: conversational status narration (%q) is not an actionable rule", strings.TrimSpace(prefix))
		}
	}

	// Reject ephemeral paths, directory-change prefixes, shell chains, dev-loop commands, and raw stderr/ID leaks.
	if reEphemeralPath.MatchString(body) {
		return false, "Critic-1 drawback: ephemeral or local filesystem path (worktree/tmp/home) is not generalizable"
	}
	if reCDPrefix.MatchString(substance) {
		return false, "Critic-1 drawback: directory-change command (`cd ...`) is not a generalizable skill rule"
	}
	if reShellChain.MatchString(substance) {
		return false, "Critic-1 drawback: shell chaining or environment export (`&&`, `||`, `;`, `|`, `export PATH=`) belongs in a compiled script, not a prompt rule"
	}
	if reDevLoopCmd.MatchString(substance) {
		return false, "Critic-1 drawback: ad-hoc dev/test command (`gofmt`, `go test -run`, `git grep -n`, `pytest`) is not a durable skill rule"
	}
	if reOneOffUUID.MatchString(body) || reOneOffHex.MatchString(body) {
		return false, "Critic-1 drawback: one-off UUID or hex artifact token leaked into rule body"
	}
	if reStderrLineRef.MatchString(body) || reRawStderrLeak.MatchString(substance) {
		return false, "Critic-1 drawback: raw stderr output or file:line compiler reference leaked into rule body"
	}

	// Active-skill membership & skill-specific invariant checks.
	targetSkill := targetSkillFromFiles(h.TargetFiles)
	if vaultDir != "" && targetSkill != "" && !IsInstalledOrActiveSkill(vaultDir, targetSkill) {
		return false, fmt.Sprintf("Critic-1 drawback: target skill %q is not installed or active in Vault", targetSkill)
	}
	if targetSkill == "sleep-consolidate" && reSleepBadCmd.MatchString(body) {
		return false, "Critic-1 drawback: violates sleep-consolidate strict_hq_only invariant (export/BypassSandbox/retired dream-plan disallowed)"
	}

	candStems := vault.StemSet(substance)
	if len(candStems) < 3 {
		return false, "Critic-1 drawback: rule lacks sufficient semantic tokens (< 3 meaningful terms)"
	}

	// 1. Near-duplicate check against existing active rules in the same target file(s)
	for _, tf := range h.TargetFiles {
		absPath, err := ResolveHypothesisTargetPath(rootDir, vaultDir, h, tf)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(absPath)
		if err != nil {
			continue
		}
		for _, r := range extension.ParseRSIRules(string(b)) {
			if r.ID == h.DeltaOp.RuleID {
				continue
			}
			if blk, ok := extension.ExtractRSIRuleBlock(string(b), r.ID); ok {
				existingBody := extractRuleSubstance(extension.StripRSIRuleMetadata(blk))
				if sim := vault.JaccardSimilarity(candStems, vault.StemSet(existingBody)); sim >= nearDuplicateThreshold {
					return false, fmt.Sprintf("Critic-1 drawback: near-duplicate of existing rule %s (Jaccard=%.2f >= %.2f)", r.ID, sim, nearDuplicateThreshold)
				}
			}
		}
	}

	// 2. Near-duplicate check against Ring-3 active facts and Active Playbooks (Single-Owner enforcement)
	if vaultDir != "" {
		if activeFacts, _, _, err := vault.LoadFactsState(vaultDir); err == nil {
			for _, f := range activeFacts {
				if sim := vault.JaccardSimilarity(candStems, vault.StemSet(f.Statement)); sim >= nearDuplicateThreshold {
					return false, fmt.Sprintf("Critic-1 drawback: duplicates active Ring-3 fact %s (Jaccard=%.2f >= %.2f)", f.ID, sim, nearDuplicateThreshold)
				}
			}
		}
		if topics, err := vault.LoadTopicIndex(vaultDir); err == nil {
			for _, tp := range topics {
				if strings.TrimSpace(tp.ActivePlaybook) == "" {
					continue
				}
				for _, line := range strings.Split(tp.ActivePlaybook, "\n") {
					line = strings.TrimSpace(line)
					if len(line) < minRuleBodyChars {
						continue
					}
					if sim := vault.JaccardSimilarity(candStems, vault.StemSet(line)); sim >= nearDuplicateThreshold {
						return false, fmt.Sprintf("Critic-1 drawback: duplicates Ring-3 Active Playbook bullet in topic %q (Jaccard=%.2f >= %.2f)", tp.Slug, sim, nearDuplicateThreshold)
					}
				}
			}
		}

		// 3. Root-cluster & fingerprint tombstone check in archive.jsonl
		if arch, err := LoadArchive(vaultDir); err == nil {
			for _, rec := range arch {
				if rec.Status != "rejected" && rec.Status != "reverted" {
					continue
				}
				if h.ClusterKey != "" && rec.ClusterKey != "" && h.ClusterKey == rec.ClusterKey {
					return false, fmt.Sprintf("Critic-1 drawback: root cluster %s matches rejected/reverted tombstone %s", h.ClusterKey, rec.ID)
				}
				for _, hfp := range h.SourceFingerprints {
					if hfp != "" && slices.Contains(rec.SourceFingerprints, hfp) {
						return false, fmt.Sprintf("Critic-1 drawback: source fingerprint %s matches rejected/reverted tombstone %s", hfp, rec.ID)
					}
				}
				if sim := vault.JaccardSimilarity(candStems, vault.StemSet(rec.Title)); sim >= nearDuplicateThreshold {
					return false, fmt.Sprintf("Critic-1 drawback: repeats rejected/reverted tombstone %s (Jaccard=%.2f >= %.2f)", rec.ID, sim, nearDuplicateThreshold)
				}
			}
		}
	}

	return true, ""
}

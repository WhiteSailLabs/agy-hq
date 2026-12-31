package vault

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zjshen14/agy-hq/internal/hostpaths"
)

// DreamRuleReview names the evidence for the nightly skill, never its contents.
// The planner cannot decide whether a fact contradicts a rule.
type DreamRuleReview struct {
	TaintedFactIDs   []string `json:"taintedFactIds,omitempty"`
	GlobalPluginsDir string   `json:"globalPluginsDir,omitempty"`
	FactIDs          []string `json:"factIds"`
	RuleFiles        []string `json:"ruleFiles"`
	OmittedFacts     int      `json:"omittedFacts,omitempty"`
	OmittedRules     int      `json:"omittedRules,omitempty"`
}

// Check each directory in the relative name before listing it. In particular,
// don't follow a checkout's .agents symlink into an unrelated workspace.
func dreamRuleFiles(vaultDir, repoRoot string) []string {
	names := []string{}
	list := func(root, rel, label string) {
		if root == "" || !isRegularNonSymlinkDir(root) {
			return
		}
		dir := root
		for _, part := range strings.Split(rel, "/") {
			dir = filepath.Join(dir, part)
			if !isRegularNonSymlinkDir(dir) {
				return
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".md") || strings.HasPrefix(name, ".") ||
				strings.ContainsAny(name, "\r\n\t\\") {
				continue
			}
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
				names = append(names, label+name)
			}
		}
	}
	if repoRoot != "" && isRegularNonSymlinkDir(repoRoot) {
		if info, err := os.Lstat(filepath.Join(repoRoot, "AGENTS.md")); err == nil && info.Mode().IsRegular() {
			names = append(names, "AGENTS.md")
		}
		list(repoRoot, ".agents/rules", ".agents/rules/")
		list(repoRoot, ".agents/plugins/agy-hq/rules", ".agents/plugins/agy-hq/rules/")
	}
	plugins := hostpaths.Resolve(vaultDir).PluginsDir
	if !hostpaths.IsTempPath(vaultDir) || hostpaths.IsTempPath(plugins) {
		list(plugins, "agy-hq/rules", "global:agy-hq/rules/")
	}
	sort.Strings(names)
	return names
}

func newDreamRuleReview(vaultDir, repoRoot string, ids []string) *DreamRuleReview {
	if len(ids) == 0 {
		return nil
	}
	const maxEntries = 32
	sort.Strings(ids)
	files := dreamRuleFiles(vaultDir, repoRoot)
	review := &DreamRuleReview{FactIDs: ids, RuleFiles: files}
	if len(ids) > maxEntries {
		review.OmittedFacts = len(ids) - maxEntries
		review.FactIDs = ids[:maxEntries]
	}
	if len(files) > maxEntries {
		review.OmittedRules = len(files) - maxEntries
		review.RuleFiles = files[:maxEntries]
	}
	for _, file := range review.RuleFiles {
		if strings.HasPrefix(file, "global:") {
			review.GlobalPluginsDir = hostpaths.Resolve(vaultDir).PluginsDir
			break
		}
	}
	return review
}

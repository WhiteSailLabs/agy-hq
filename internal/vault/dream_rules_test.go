package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestDreamRuleReview(t *testing.T) {
	root, vaultDir, config := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HQ_PLUGINS_DIR", filepath.Join(config, "plugins"))
	t.Setenv("HQ_HOME_DIR", config)
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	since := now.Add(-time.Hour)
	write := func(dir, name, contents string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"AGENTS.md", ".agents/rules/b.md", ".agents/rules/a.md",
		".agents/rules/notes.txt", ".agents/rules/archived/old.md", ".agents/plugins/agy-hq/rules/AGENTS.md"} {
		write(root, name, "private instructions")
	}
	write(config, "plugins/agy-hq/rules/AGENTS.md", "private instructions")
	if err := os.Symlink(filepath.Join(root, "AGENTS.md"), filepath.Join(root, ".agents/rules/link.md")); err != nil {
		t.Logf("symlink unavailable: %v", err)
	}
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{ConvID: "conv-bad", Source: "gmail:read"}); err != nil {
		t.Fatal(err)
	}
	write(vaultDir, "memory/facts.jsonl", strings.Join([]string{
		`{"id":"at-cursor","valid_from":"2026-12-12T01:00:00Z"}`,
		`{"id":"recent-z","statement":"private fact","valid_from":"2026-12-12T01:30:00Z"}`,
		`{"id":"expired","valid_from":"2026-12-12T01:05:00Z","expires_at":"2026-12-12T01:15:00Z","valid_to":"2026-12-12T01:15:00Z"}`,
		`{"id":"recent-a","valid_from":"2026-12-12T01:45:00Z"}`,
		`{"id":"future","valid_from":"2026-12-12T01:45:01Z"}`,
		`{"id":"retired","valid_from":"2026-12-12T01:12:00Z"}`,
		`{"id":"retired","valid_to":"2026-12-12T01:24:00Z"}`,
		`{"id":"tainted","valid_from":"2026-12-12T01:05:00Z","source_conv":"conv-bad"}`,
	}, "\n"))
	opts := DreamPlanOptions{RepoRoot: root, Since: since, Now: now, Until: now.Add(-15 * time.Minute)}
	plan, err := BuildDreamPlan(vaultDir, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.HasDelta || !strings.Contains(plan.PrecheckLine(), "ruleReview=3") {
		t.Fatalf("facts alone must trigger review: %q", plan.PrecheckLine())
	}
	want := &DreamRuleReview{
		FactIDs:          []string{"recent-a", "recent-z", "tainted"},
		TaintedFactIDs:   []string{"tainted"},
		GlobalPluginsDir: filepath.Join(config, "plugins"),
		RuleFiles:        []string{".agents/plugins/agy-hq/rules/AGENTS.md", ".agents/rules/a.md", ".agents/rules/b.md", "AGENTS.md", "global:agy-hq/rules/AGENTS.md"},
	}
	if !reflect.DeepEqual(plan.RuleReview, want) {
		t.Fatalf("unexpected review: %+v", plan.RuleReview)
	}
	manifest, _, err := StageDreamPacket(vaultDir, StageDreamPacketOptions{
		EventID: "rules-stage", RepoRoot: root, Since: since, Now: opts.Until,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(manifest.RuleReview, want) {
		t.Fatalf("staged inventory: %+v", manifest.RuleReview)
	}
	opts.Since = opts.Until
	idle, err := BuildDreamPlan(vaultDir, opts)
	if err != nil || idle.HasDelta || idle.RuleReview != nil || idle.PrecheckLine() != "" {
		t.Fatalf("rules alone woke the plan: %+v %v", idle, err)
	}
	raw, _ := json.Marshal(plan)
	if strings.Contains(string(raw), "private instructions") || strings.Contains(string(raw), "private fact") || strings.Contains(string(raw), root) {
		t.Fatalf("leaked content: %s", raw)
	}
}

func TestDreamReviewCapsAndMissingRules(t *testing.T) {
	vaultDir, root := t.TempDir(), t.TempDir()
	t.Setenv("HQ_PLUGINS_DIR", filepath.Join(root, "missing"))
	t.Setenv("HQ_HOME_DIR", root)
	got := newDreamRuleReview(vaultDir, root, []string{"fact-1"})
	if got == nil || len(got.RuleFiles) != 0 || len(got.FactIDs) != 1 {
		t.Fatalf("missing rule files: %+v", got)
	}
	dir := filepath.Join(root, ".agents", "rules")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 34; i > 0; i-- {
		id := fmt.Sprintf("fact-%02d", i)
		ids = append(ids, id)
		if err := os.WriteFile(filepath.Join(dir, id+".md"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	got = newDreamRuleReview(vaultDir, root, ids)
	if got.OmittedFacts != 2 || got.OmittedRules != 2 || len(got.FactIDs) != 32 || len(got.RuleFiles) != 32 ||
		got.FactIDs[0] != "fact-01" || got.RuleFiles[31] != ".agents/rules/fact-32.md" {
		t.Fatalf("unstable or unbounded references: %+v", got)
	}
}

func TestDreamReviewSkipsLinkedRulesDirectory(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	t.Setenv("HQ_PLUGINS_DIR", filepath.Join(root, "missing"))
	if err := os.MkdirAll(filepath.Join(other, "rules"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "rules", "outside.md"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(root, ".agents")); err != nil {
		t.Skip(err)
	}
	if got := dreamRuleFiles(t.TempDir(), root); len(got) != 0 {
		t.Fatalf("followed link: %v", got)
	}
}

func TestDreamOnlySkipsPromotionsFromTheCommittedRun(t *testing.T) {
	dir := initTestGitVault(t)
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	const holder = "conv-night"
	if _, err := BeginDreamRun(dir, BeginDreamRunOptions{HolderConvID: holder, PlanGeneratedAt: now.Format(time.RFC3339), Now: now}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", holder)
	add := func(id, source string, offset time.Duration) {
		t.Helper()
		if _, _, err := AddFactWithOptions(dir, AddFactOptions{ID: id, SourceConv: source, Topic: "architecture", Statement: "Fact " + id, Now: now.Add(offset)}); err != nil {
			t.Fatal(err)
		}
	}
	add("promoted", "original-conversation", time.Minute)
	if _, _, err := CommitDreamRunCAS(dir, holder, "memory: commit promotions", "full", "", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	opts := DreamPlanOptions{Now: now.Add(time.Hour)}
	plan, err := BuildDreamPlan(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	if plan.PrecheckLine() != "" {
		t.Errorf("promotion triggered another run: %s", plan.PrecheckLine())
	}
	// Another writer added a fact in the same plan-to-commit interval.
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", "another-writer")
	add("concurrent", holder, 2*time.Minute)
	plan, err = BuildDreamPlan(dir, opts)
	if err != nil || plan.RuleReview == nil || !reflect.DeepEqual(plan.RuleReview.FactIDs, []string{"concurrent"}) {
		t.Fatalf("want only the concurrent fact, got %+v, %v", plan.RuleReview, err)
	}
	opts.Since = now
	plan, err = BuildDreamPlan(dir, opts)
	if err != nil || plan.RuleReview == nil || len(plan.RuleReview.FactIDs) != 2 {
		t.Fatalf("explicit lookback lost facts: %+v, %v", plan.RuleReview, err)
	}
}

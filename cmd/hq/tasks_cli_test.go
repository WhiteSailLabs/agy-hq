package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestTasksCLIRetiredAndUnknownSubcommands(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "hq-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/hq failed: %v (%s)", err, string(out))
	}

	wsRoot := t.TempDir()
	vaultDir := filepath.Join(wsRoot, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}
	const demoConvID = "11111111-1111-1111-1111-111111111111"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "demo-arch",
		Title:          "[Task:demo] Archived Demo",
		ConversationID: demoConvID,
		Status:         "archived",
		LastUpdatedAt:  time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}

	baseEnv := make([]string, 0, len(os.Environ())+5)
	for _, kv := range os.Environ() {
		switch {
		case strings.HasPrefix(kv, "HQ_VAULT_DIR="),
			strings.HasPrefix(kv, "HQ_ROOT_DIR="),
			strings.HasPrefix(kv, "ANTIGRAVITY_CONVERSATION_ID="),
			strings.HasPrefix(kv, "ANTIGRAVITY_LS_ADDRESS="),
			strings.HasPrefix(kv, "ANTIGRAVITY_CSRF_TOKEN="):
			continue
		default:
			baseEnv = append(baseEnv, kv)
		}
	}
	baseEnv = append(baseEnv,
		"HQ_VAULT_DIR="+vaultDir,
		"HQ_ROOT_DIR="+wsRoot,
		"ANTIGRAVITY_CONVERSATION_ID=",
		"ANTIGRAVITY_LS_ADDRESS=",
		"ANTIGRAVITY_CSRF_TOKEN=",
	)

	runCLI := func(args ...string) (string, string, int) {
		cmd := exec.Command(binPath, args...)
		cmd.Dir = wsRoot
		cmd.Env = baseEnv
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		exitCode := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				t.Fatalf("exec %v unexpected error: %v", args, err)
			}
		}
		return stdout.String(), stderr.String(), exitCode
	}

	assertDemoStatus := func(want string) {
		t.Helper()
		tasks, err := kernel.ListTasks(vaultDir)
		if err != nil {
			t.Fatalf("ListTasks: %v", err)
		}
		for _, task := range tasks {
			if task.TaskSlug == "demo-arch" {
				if task.Status != want {
					t.Fatalf("demo-arch status = %q, want %q", task.Status, want)
				}
				return
			}
		}
		t.Fatalf("demo-arch task not found in %+v", tasks)
	}

	// 1. Retired `hq tasks reopen` and unknown positional subcommands/args must reject loudly with exit 1,
	// empty stdout (no Task Board), stderr mentioning 'hq reopen', and without mutating task state.
	rejectedCases := []struct {
		name           string
		args           []string
		wantStderrFrag string
	}{
		{name: "tasks_reopen_slug", args: []string{"tasks", "reopen", "demo-arch"}, wantStderrFrag: "unknown tasks subcommand"},
		{name: "tasks_reopen_slug_no_worktree", args: []string{"tasks", "reopen", "demo-arch", "--no-worktree"}, wantStderrFrag: "unknown tasks subcommand"},
		{name: "tasks_reopen_no_args", args: []string{"tasks", "reopen"}, wantStderrFrag: "unknown tasks subcommand"},
		{name: "tasks_unknown_subcmd", args: []string{"tasks", "unknown-subcmd"}, wantStderrFrag: "unknown tasks subcommand"},
		{name: "tasks_help_word", args: []string{"tasks", "help"}, wantStderrFrag: "unknown tasks subcommand"},
		{name: "tasks_flag_then_reopen", args: []string{"tasks", "--json", "reopen"}, wantStderrFrag: "unknown tasks argument"},
	}
	for _, tc := range rejectedCases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, exitCode := runCLI(tc.args...)
			if exitCode != 1 {
				t.Fatalf("%v exitCode = %d, want 1 (stdout=%q stderr=%q)", tc.args, exitCode, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("%v stdout = %q, want empty", tc.args, stdout)
			}
			if !strings.Contains(stderr, tc.wantStderrFrag) || !strings.Contains(stderr, "'hq reopen'") {
				t.Fatalf("%v stderr = %q, want fragments %q and %q", tc.args, stderr, tc.wantStderrFrag, "'hq reopen'")
			}
			assertDemoStatus("archived")
		})
	}

	// 2. Valid `hq tasks` flag invocations, `hq tasks list`, and help flags remain working with exit 0.
	for _, args := range [][]string{
		{"tasks"},
		{"tasks", "list"},
		{"tasks", "list", "--json"},
		{"tasks", "--all"},
		{"tasks", "--search=demo-arch"},
		{"tasks", "--json"},
	} {
		stdout, stderr, exitCode := runCLI(args...)
		if exitCode != 0 {
			t.Fatalf("%v exitCode = %d, want 0 (stdout=%q stderr=%q)", args, exitCode, stdout, stderr)
		}
	}
	for _, args := range [][]string{
		{"tasks", "-h"},
		{"tasks", "--help"},
	} {
		stdout, stderr, exitCode := runCLI(args...)
		if exitCode != 0 {
			t.Fatalf("%v exitCode = %d, want 0 (stdout=%q stderr=%q)", args, exitCode, stdout, stderr)
		}
		if !strings.Contains(stdout+stderr, "Usage of tasks:") {
			t.Fatalf("%v output missing 'Usage of tasks:': stdout=%q stderr=%q", args, stdout, stderr)
		}
	}

	// 3. Replacement command `hq reopen` succeeds and transitions `demo-arch` to active.
	stdout, stderr, exitCode := runCLI("reopen", "demo-arch", "--no-worktree", "--no-sidebar")
	if exitCode != 0 {
		t.Fatalf("hq reopen exitCode = %d, want 0 (stdout=%q stderr=%q)", exitCode, stdout, stderr)
	}
	if !strings.Contains(stdout, `Reopened task "demo-arch"`) {
		t.Fatalf("hq reopen stdout = %q, want Reopened task \"demo-arch\"", stdout)
	}
	assertDemoStatus("active")
}

func TestShortPrefix(t *testing.T) {
	cases := []struct {
		name string
		s    string
		n    int
		want string
	}{
		{name: "empty", s: "", n: 8, want: ""},
		{name: "zero_n", s: "abcdef", n: 0, want: ""},
		{name: "negative_n", s: "abcdef", n: -1, want: ""},
		{name: "negative_large_n", s: "abcdef", n: -10, want: ""},
		{name: "ascii_shorter", s: "abc", n: 8, want: "abc"},
		{name: "ascii_exact", s: "abcdefgh", n: 8, want: "abcdefgh"},
		{name: "ascii_longer", s: "0123456789abcdef", n: 12, want: "0123456789ab"},
		{name: "utf8_rune_count_fits", s: "日本", n: 4, want: "日本"},
		{name: "utf8_truncated", s: "日本語テスト", n: 4, want: "日本語テ"},
		{name: "mixed_ascii_utf8_truncated", s: "a日本語テスト", n: 4, want: "a日本語"},
		{name: "utf8_negative_n", s: "日本語", n: -2, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shortPrefix(tc.s, tc.n)
			if got != tc.want {
				t.Fatalf("shortPrefix(%q, %d) = %q, want %q", tc.s, tc.n, got, tc.want)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("shortPrefix(%q, %d) returned invalid UTF-8: %q", tc.s, tc.n, got)
			}
		})
	}
}

func TestCompleteCLICallerTrustGuards(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "hq-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/hq failed: %v (%s)", err, string(out))
	}

	wsRoot := t.TempDir()
	vaultDir := filepath.Join(wsRoot, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}

	const (
		targetConv  = "22222222-2222-4222-8222-222222222201"
		taintedConv = "22222222-2222-4222-8222-222222222202"
		autoConv    = "22222222-2222-4222-8222-222222222203"
		subConv     = "22222222-2222-4222-8222-222222222204"
		taskConv    = "22222222-2222-4222-8222-222222222205"
	)
	nowISO := time.Now().UTC().Format(time.RFC3339)

	for _, tk := range []kernel.ActiveTask{
		{TaskSlug: "target-task", Title: "[Task:core] Target Task", Kind: "task", ConversationID: targetConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "target-task-2", Title: "[Task:core] Target Task 2", Kind: "task", ConversationID: "22222222-2222-4222-8222-222222222206", Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "auto-job", Title: "[Auto] Background Job", Kind: "auto", ConversationID: autoConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "subagent-child", Title: "[Subagent:core] Child", Kind: "subagent", ParentConversationID: taskConv, ConversationID: subConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "interactive-caller", Title: "[Task:core] Interactive Caller", Kind: "task", ConversationID: taskConv, Status: "active", LastUpdatedAt: nowISO},
	} {
		if err := kernel.RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:    taintedConv,
		Source:    "watcher_read",
		Connector: "mail",
		ItemKeys:  []string{"th-99"},
		TaintedAt: nowISO,
	}); err != nil {
		t.Fatalf("taint.Mark: %v", err)
	}

	runComplete := func(callerConv, slug string) (string, string, int) {
		env := make([]string, 0, len(os.Environ())+6)
		for _, kv := range os.Environ() {
			switch {
			case strings.HasPrefix(kv, "HQ_VAULT_DIR="),
				strings.HasPrefix(kv, "HQ_ROOT_DIR="),
				strings.HasPrefix(kv, "ANTIGRAVITY_CONVERSATION_ID="),
				strings.HasPrefix(kv, "ANTIGRAVITY_LS_ADDRESS="),
				strings.HasPrefix(kv, "ANTIGRAVITY_CSRF_TOKEN="):
				continue
			default:
				env = append(env, kv)
			}
		}
		env = append(env,
			"HQ_VAULT_DIR="+vaultDir,
			"HQ_ROOT_DIR="+wsRoot,
			"ANTIGRAVITY_CONVERSATION_ID="+callerConv,
			"ANTIGRAVITY_LS_ADDRESS=",
			"ANTIGRAVITY_CSRF_TOKEN=",
		)
		cmd := exec.Command(binPath, "complete", slug, "--summary=done")
		cmd.Dir = wsRoot
		cmd.Env = env
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("exec complete unexpected error: %v", err)
			}
		}
		return stdout.String(), stderr.String(), code
	}

	taskStatus := func(slug string) string {
		t.Helper()
		tasks, err := kernel.ListTasks(vaultDir)
		if err != nil {
			t.Fatalf("ListTasks: %v", err)
		}
		for _, tk := range tasks {
			if tk.TaskSlug == slug {
				return tk.Status
			}
		}
		t.Fatalf("task %q not found", slug)
		return ""
	}

	// 1. Tainted, [Auto], and subagent callers MUST be rejected with exit 1 without mutating task state.
	for _, tc := range []struct {
		name     string
		convID   string
		wantFrag string
	}{
		{name: "tainted", convID: taintedConv, wantFrag: "quarantined"},
		{name: "auto_worker", convID: autoConv, wantFrag: "[Auto]"},
		{name: "subagent", convID: subConv, wantFrag: "subagent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, code := runComplete(tc.convID, "target-task")
			if code != 1 {
				t.Fatalf("%s expected exit 1, got %d (stdout=%q stderr=%q)", tc.name, code, stdout, stderr)
			}
			if !strings.Contains(stderr, tc.wantFrag) {
				t.Fatalf("%s stderr = %q, want fragment %q", tc.name, stderr, tc.wantFrag)
			}
			if got := taskStatus("target-task"); got != "active" {
				t.Fatalf("%s mutated target-task status to %q", tc.name, got)
			}
		})
	}

	// 2. Untainted interactive task caller succeeds.
	if stdout, stderr, code := runComplete(taskConv, "target-task"); code != 0 {
		t.Fatalf("interactive caller failed: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if got := taskStatus("target-task"); got != "completed" {
		t.Fatalf("target-task status = %q, want completed", got)
	}

	// 3. Host terminal caller (no conversation ID) succeeds.
	if stdout, stderr, code := runComplete("", "target-task-2"); code != 0 {
		t.Fatalf("host terminal caller failed: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if got := taskStatus("target-task-2"); got != "completed" {
		t.Fatalf("target-task-2 status = %q, want completed", got)
	}
}

func TestRFC0046ArchiveCLICallerTrustAndResolveCascade(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "hq-test-bin")
	if out, err := exec.Command("go", "build", "-o", binPath, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/hq failed: %v (%s)", err, string(out))
	}

	wsRoot := t.TempDir()
	vaultDir := filepath.Join(wsRoot, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}

	const (
		autoConv    = "00000000-0000-4000-8000-00000000048a"
		subConv     = "00000000-0000-4000-8000-00000000048b"
		taintedConv = "00000000-0000-4000-8000-00000000048c"
		taskConv    = "00000000-0000-4000-8000-00000000048d"
	)
	now := time.Now().UTC().Truncate(time.Second)
	nowISO := now.Format(time.RFC3339)

	for _, tk := range []kernel.ActiveTask{
		{TaskSlug: "auto-w", Title: "[Auto] worker", Kind: "auto", ConversationID: autoConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "sub-w", Title: "[Subagent:core] Helper", Kind: "subagent", ParentConversationID: taskConv, ConversationID: subConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "tainted-w", Title: "[Task:prepared] Reader", Kind: "task", ConversationID: taintedConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "interactive-w", Title: "[Task:core] Interactive", Kind: "task", ConversationID: taskConv, Status: "active", LastUpdatedAt: nowISO},
		{TaskSlug: "arch-target", Title: "[Task:core] Archive target", Kind: "task", ConversationID: "00000000-0000-4000-8000-000000000481", SourceCardID: "ob-cli-arch", Status: "active", CreatedAt: nowISO, LastUpdatedAt: nowISO},
		{TaskSlug: "res-target", Title: "[Task:core] Resolve target", Kind: "task", ConversationID: "00000000-0000-4000-8000-000000000482", SourceCardID: "ob-cli-res", Status: "active", CreatedAt: nowISO, LastUpdatedAt: nowISO},
		{TaskSlug: "keep-target", Title: "[Task:core] Keep target", Kind: "task", ConversationID: "00000000-0000-4000-8000-000000000483", SourceCardID: "ob-cli-keep", Status: "active", CreatedAt: nowISO, LastUpdatedAt: nowISO},
	} {
		if err := kernel.RegisterTask(vaultDir, tk); err != nil {
			t.Fatalf("RegisterTask(%s): %v", tk.TaskSlug, err)
		}
	}
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: taintedConv, Source: "watcher_read", Connector: "mail", ItemKeys: []string{"th-arch"}, TaintedAt: nowISO,
	})

	for _, pair := range []struct {
		cardID, slug, tk string
	}{
		{"ob-cli-arch", "arch-target", "th-cli-arch"},
		{"ob-cli-res", "res-target", "th-cli-res"},
		{"ob-cli-keep", "keep-target", "th-cli-keep"},
	} {
		it, _, err := outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
			ID: pair.cardID, SourceSkill: "inbox-triage", Scope: "triage", Tier: outbox.TierInterrupt,
			Title: "Handle " + pair.cardID, Summary: "Action", PrepCompleted: true, PrepSummary: "Check.",
			Tainted: true, Connector: "mail", Account: "work", ThreadKey: pair.tk,
			SourceEventAt: nowISO, ProcessedItemIDs: []string{"mail:work:" + pair.cardID},
		}, outbox.AddOptions{}, now)
		if err != nil {
			t.Fatalf("seed %s: %v", pair.cardID, err)
		}
		_, _ = kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
			CardID: it.ID, CardKind: "ask", TaskSlug: pair.slug, Relation: kernel.LinkRelationSpawned,
			CardContentAt: outbox.InboundContentAt(it), State: kernel.LinkStateActive,
		}, now)
	}

	runCLI := func(convID string, args ...string) (string, string, int) {
		var env []string
		for _, kv := range os.Environ() {
			switch {
			case strings.HasPrefix(kv, "HQ_VAULT_DIR="),
				strings.HasPrefix(kv, "HQ_ROOT_DIR="),
				strings.HasPrefix(kv, "ANTIGRAVITY_CONVERSATION_ID="),
				strings.HasPrefix(kv, "ANTIGRAVITY_LS_ADDRESS="),
				strings.HasPrefix(kv, "ANTIGRAVITY_CSRF_TOKEN="):
				continue
			default:
				env = append(env, kv)
			}
		}
		env = append(env,
			"HQ_VAULT_DIR="+vaultDir,
			"HQ_ROOT_DIR="+wsRoot,
			"ANTIGRAVITY_CONVERSATION_ID="+convID,
			"ANTIGRAVITY_LS_ADDRESS=",
			"ANTIGRAVITY_CSRF_TOKEN=",
		)
		cmd := exec.Command(binPath, args...)
		cmd.Dir = wsRoot
		cmd.Env = env
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("exec %v error: %v", args, err)
			}
		}
		return stdout.String(), stderr.String(), code
	}

	// 1. Tainted, [Auto], and subagent callers MUST be blocked from `hq archive`.
	for _, tc := range []struct{ name, convID string }{
		{"tainted", taintedConv},
		{"auto", autoConv},
		{"subagent", subConv},
	} {
		if _, stderr, code := runCLI(tc.convID, "archive", "arch-target", "--no-sidebar"); code != 1 {
			t.Fatalf("%s expected exit 1 on hq archive, got %d (stderr=%q)", tc.name, code, stderr)
		}
	}

	// 2. Host terminal `hq archive` succeeds AND cascades closure to linked 1:1 card.
	if stdout, stderr, code := runCLI("", "archive", "arch-target", "--no-sidebar"); code != 0 {
		t.Fatalf("host hq archive failed: %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if card, _ := outbox.GetByID(vaultDir, "ob-cli-arch"); card.Status != outbox.StatusActedHandled {
		t.Fatalf("expected ob-cli-arch closed by hq archive cascade, got %q", card.Status)
	}

	// 3. `hq outbox resolve` auto-completes clean 1:1 spawned task; `--keep-task` keeps it active.
	if stdout, stderr, code := runCLI("", "outbox", "resolve", "ob-cli-res"); code != 0 {
		t.Fatalf("hq outbox resolve failed: %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout, stderr, code := runCLI("", "outbox", "resolve", "ob-cli-keep", "--keep-task"); code != 0 {
		t.Fatalf("hq outbox resolve --keep-task failed: %d stdout=%q stderr=%q", code, stdout, stderr)
	}
	tasks, _ := kernel.ListTasks(vaultDir)
	statusBySlug := map[string]string{}
	for _, tk := range tasks {
		statusBySlug[tk.TaskSlug] = tk.Status
	}
	if statusBySlug["res-target"] != "completed" {
		t.Fatalf("expected res-target auto-completed, got %q", statusBySlug["res-target"])
	}
	if statusBySlug["keep-target"] != "active" {
		t.Fatalf("expected keep-target kept active with --keep-task, got %q", statusBySlug["keep-target"])
	}
}

func TestResolveTaskScopeResolvesDotRepoPath(t *testing.T) {
	got := resolveTaskScope("", ".", "demo-slug")
	if got == "" || got == "." || got == ".." {
		t.Fatalf("expected resolveTaskScope('.', ...) to resolve real directory basename, got %q", got)
	}
	if gotGit := resolveTaskScope("", "/tmp/example-repo.git", "demo-slug"); gotGit != "example-repo" {
		t.Fatalf("expected example-repo, got %q", gotGit)
	}
}

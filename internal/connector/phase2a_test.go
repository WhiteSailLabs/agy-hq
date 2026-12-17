package connector

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhase2ADynamicListConnectorsAndEmbeddedLint(t *testing.T) {
	vaultDir := t.TempDir()
	conns, err := ListConnectors(vaultDir)
	if err != nil {
		t.Fatalf("ListConnectors: %v", err)
	}
	wantKinds := map[string]string{
		"gcalendar": "calendar",
		"gchat":     "chat",
		"github":    "code_review",
		"gmail":     "email",
	}
	found := make(map[string]string, len(conns))
	for _, rc := range conns {
		found[rc.ID] = rc.Manifest.ChannelKind
	}
	for id, wantKind := range wantKinds {
		if got, ok := found[id]; !ok || got != wantKind {
			t.Errorf("connector %q: found=%v channel_kind=%q, want %q (all=%v)", id, ok, got, wantKind, found)
		}
	}

	// Invalid channel_kind rejected.
	if _, err := ParseManifestStrict([]byte(`{"schema_version":1,"id":"bad","channel_kind":"bogus","driver":{"builtin":"jsonmap"}}`)); err == nil {
		t.Errorf("expected invalid channel_kind rejected")
	}
	// Unknown verb_routes verb rejected.
	if _, err := LintManifest([]byte(`{"schema_version":1,"id":"bad","driver":{"builtin":"jsonmap"},"transport":{"kind":"cli","cli":{"verbs":{"a":["echo"]},"verb_routes":{"read_quarantined":[{"contains":"/x/","verb":"missing"}]}}}}`), "vault"); err == nil {
		t.Errorf("expected unknown verb_routes verb rejected")
	}
	// Non-https param_prefixes rejected.
	if _, err := LintManifest([]byte(`{"schema_version":1,"id":"bad","driver":{"builtin":"jsonmap"},"transport":{"kind":"cli","cli":{"verbs":{"a":["echo"]},"param_prefixes":{"u":{"from":"thread_key","prefix":"http://example.com/"}}}}}`), "vault"); err == nil {
		t.Errorf("expected non-https param_prefixes rejected")
	}
}

func TestPhase2ARateLimitedBefore403(t *testing.T) {
	cases := []struct {
		msg  string
		want string
	}{
		{"HTTP 429 Too Many Requests", "rate_limited"},
		{"RESOURCE_EXHAUSTED: quota", "rate_limited"},
		{"HTTP 403: You have exceeded a secondary rate limit", "rate_limited"},
		{"HTTP 403 API rate limit exceeded for user", "rate_limited"},
		{"HTTP 403: Forbidden bad credentials", "auth_expired"},
		{"HTTP 401 unauthorized", "auth_expired"},
		{"connection reset by peer", "transient"},
	}
	for _, tc := range cases {
		if got := classifyErrCode(&ProtocolError{Message: tc.msg}); got != tc.want {
			t.Errorf("classifyErrCode(%q) = %q, want %q", tc.msg, got, tc.want)
		}
	}
}

func TestPhase2AJSONMapTransformsTemplatesMetaAndChildren(t *testing.T) {
	// BoundIdentifier strips invalid chars, ensures leading alnum, and hash-truncates > 128.
	if got := BoundIdentifier("---bad id!@#", 128); got != "id:---badid@" {
		t.Errorf("BoundIdentifier leading/strip = %q", got)
	}
	longID := "org/repo/pull/1@ci:" + strings.Repeat("x", 180)
	bounded := BoundIdentifier(longID, 128)
	if len(bounded) != 128 {
		t.Fatalf("expected bounded len 128, got %d (%q)", len(bounded), bounded)
	}
	if !strings.Contains(bounded[100:], ":") {
		t.Errorf("expected hash suffix separator in %q", bounded)
	}
	// suffix transform
	if got := applyTransforms("https://example.com/a.git", []string{"trim_prefix:https://example.com/", "trim_suffix:.git"}); got != "a" {
		t.Errorf("trim_prefix/suffix = %q, want a", got)
	}

	// Required pointer template skips empty {} GraphQL node and populates meta_pointers.
	spec := JSONMapSpec{
		ItemsPointer:  "/data/search/nodes",
		ItemID:        "template:{!/url}@ci:{/statusCheckRollup/state}:rd:{/reviewDecision}:at:{/updatedAt}",
		ThreadKey:     "/url",
		SubjectOrRoom: "/title",
		MetaPointers: map[string]string{
			"ci_state":        "/statusCheckRollup/state",
			"review_decision": "/reviewDecision",
		},
		Transforms: map[string][]string{
			"item_id":    {"trim_prefix:https://github.com/", "bounded_id:128"},
			"thread_key": {"trim_prefix:https://github.com/"},
		},
		Predicates: []PredicateSpec{{Pointer: "/url", Op: "nonempty"}},
	}
	raw := []byte(`{"data":{"search":{"nodes":[{},{"url":"https://github.com/o/r/pull/7","title":"Fix","updatedAt":"2026-12-16T00:00:00Z","reviewDecision":"APPROVED","statusCheckRollup":{"state":"FAILURE"}}]}}}`)
	items, _, _, err := MapCLIOutput(raw, spec)
	if err != nil {
		t.Fatalf("MapCLIOutput: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item (empty node skipped), got %d: %+v", len(items), items)
	}
	if items[0].ThreadKey != "o/r/pull/7" || items[0].Meta["ci_state"] != "FAILURE" || items[0].Meta["review_decision"] != "APPROVED" {
		t.Errorf("unexpected mapped item: %+v", items[0])
	}

	// ChildItems expansion + empty fallback.
	readSpec := JSONMapSpec{
		ItemID:       "template:{!/url}@root:{/updatedAt}",
		ThreadKey:    "/url",
		Body:         "/body",
		Participants: "/author/login",
		Transforms: map[string][]string{
			"item_id":    {"trim_prefix:https://github.com/", "bounded_id:128"},
			"thread_key": {"trim_prefix:https://github.com/"},
		},
		ChildItems: &ChildItemsSpec{
			Pointer:   "/comments",
			ItemID:    "/id",
			Timestamp: "/createdAt",
			Sender:    "/author/login",
			Body:      "/body",
		},
	}
	rawPR := []byte(`{"url":"https://github.com/o/r/pull/7","body":"PR body","updatedAt":"2026-12-16T01:00:00Z","author":{"login":"alice"},"comments":[{"id":"IC_1","createdAt":"2026-12-16T01:05:00Z","author":{"login":"bob"},"body":"LGTM"}]}`)
	prItems, _, _, err := MapCLIOutput(rawPR, readSpec)
	if err != nil || len(prItems) != 2 {
		t.Fatalf("expected parent + 1 comment, got len=%d err=%v items=%+v", len(prItems), err, prItems)
	}
	if prItems[0].ItemID != "o/r/pull/7@root:2026-12-16T01:00:00Z" || prItems[1].ItemID != "IC_1" || prItems[1].ThreadKey != "o/r/pull/7" {
		t.Errorf("unexpected parent/child items: %+v", prItems)
	}
	rawEmpty := []byte(`{"url":"https://github.com/o/r/pull/7","body":"PR body","updatedAt":"2026-12-16T01:00:00Z","author":{"login":"alice"},"comments":[]}`)
	emptyItems, _, _, err := MapCLIOutput(rawEmpty, readSpec)
	if err != nil || len(emptyItems) != 1 || emptyItems[0].ItemID != "o/r/pull/7@root:2026-12-16T01:00:00Z" {
		t.Fatalf("expected root fallback item, got %+v err=%v", emptyItems, err)
	}
}

func TestPhase2AGitHubStarterEndToEndWithMockGH(t *testing.T) {
	vaultDir := t.TempDir()
	binDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "gh.log")
	stateFile := filepath.Join(t.TempDir(), "ci_state.txt")
	if err := os.WriteFile(stateFile, []byte("PENDING"), 0o600); err != nil {
		t.Fatal(err)
	}
	longRepo := "my-org/" + strings.Repeat("r", 98) // + "/pull/142" (9) = 114 chars; + "1" = 115
	longPRKey := longRepo + "/pull/1421"
	if len(longPRKey) != 115 {
		t.Fatalf("expected 115-char thread_key, got %d", len(longPRKey))
	}

	ghScript := `#!/bin/sh
echo "ARGS:$*" >> ` + logFile + `
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  ST=$(cat ` + stateFile + `)
  if [ "$ST" = "WARN" ]; then
    echo "warning: partial graphql response" >&2
    ST="FAILURE"
  fi
  printf '{"data":{"search":{"nodes":[{},{"url":"https://github.com/` + longPRKey + `","title":"Long PR","updatedAt":"2026-12-16T02:00:00Z","reviewDecision":"REVIEW_REQUIRED","author":{"login":"alice"},"statusCheckRollup":{"state":"%s"}}]}}}' "$ST"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '{"url":"https://github.com/` + longPRKey + `","title":"Long PR","body":"desc","updatedAt":"2026-12-16T02:00:00Z","author":{"login":"alice"},"comments":[{"id":"IC_1","createdAt":"2026-12-16T02:01:00Z","author":{"login":"bob"},"body":"first"},{"id":"IC_2","createdAt":"2026-12-16T02:02:00Z","author":{"login":"carol"},"body":"second"}]}'
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "view" ]; then
  printf '{"url":"https://github.com/my-org/app/issues/88","title":"Bug","body":"repro","updatedAt":"2026-12-16T02:00:00Z","author":{"login":"dave"},"comments":[]}'
  exit 0
fi
if [ "$2" = "comment" ]; then
  echo "comment-ok:$1"
  exit 0
fi
echo "[]"
`
	ghPath := filepath.Join(binDir, "gh")
	if err := os.WriteFile(ghPath, []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := SaveInstance(context.Background(), vaultDir, InstanceConfig{
		SchemaVersion:  1,
		Connector:      "github",
		DefaultAccount: "default",
		Accounts:       map[string]AccountInstance{"default": {}},
	}); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	r1, err := PollWithParams(ctx, vaultDir, "github", "default", "", "", 30, map[string]string{"view": "poll_authored_prs"}, false)
	if err != nil || len(r1.Items) != 1 || r1.Items[0].Meta["ci_state"] != "PENDING" {
		t.Fatalf("poll PENDING failed: resp=%+v err=%v", r1, err)
	}
	if err := os.WriteFile(stateFile, []byte("WARN"), 0o600); err != nil {
		t.Fatal(err)
	}
	r2, err := PollWithParams(ctx, vaultDir, "github", "default", "", "", 30, map[string]string{"view": "poll_authored_prs"}, false)
	if err != nil || len(r2.Items) != 1 || !r2.PartialFailure || r2.StderrWarning == "" {
		t.Fatalf("poll WARN/FAILURE failed: resp=%+v err=%v", r2, err)
	}
	if r2.Items[0].ItemID == r1.Items[0].ItemID || r2.Items[0].ThreadKey != longPRKey {
		t.Fatalf("expected distinct state-qualified item_id and same 115-char thread_key: r1=%+v r2=%+v", r1.Items[0], r2.Items[0])
	}
	if len(r2.Items[0].ItemID) > 128 {
		t.Fatalf("expected bounded item_id <= 128, got %d", len(r2.Items[0].ItemID))
	}

	// ReadQuarantined on 115-char PR thread_key routes to read_pr and expands comments.
	qt, err := ReadQuarantined(ctx, vaultDir, "github", "default", longPRKey, false)
	if err != nil {
		t.Fatalf("ReadQuarantined PR: %v", err)
	}
	if qt.HeadItemID != "IC_2" || len(qt.Messages) != 3 || len(qt.AuthenticatedParticipants) == 0 {
		t.Fatalf("unexpected PR thread: %+v", qt)
	}

	// Traversal rejected.
	if _, err := ReadQuarantined(ctx, vaultDir, "github", "default", "my-org/app/../../evil", false); err == nil {
		t.Fatalf("expected .. traversal rejected")
	}

	// ReadQuarantined on issue routes to read_issue.
	qtIss, err := ReadQuarantined(ctx, vaultDir, "github", "default", "my-org/app/issues/88", false)
	if err != nil || qtIss.HeadItemID != "my-org/app/issues/88@root:2026-12-16T02:00:00Z" {
		t.Fatalf("ReadQuarantined issue: %+v err=%v", qtIss, err)
	}

	// ApplyOfferPayload routes comment -> comment_issue and overwrites spoofed thread_url.
	envBytes, _ := json.Marshal(OfferApplyEnvelope{
		SchemaVersion: 1,
		Connector:     "github",
		Account:       "default",
		Action:        "comment",
		Verb:          "comment_pr",
		ThreadKey:     "my-org/app/issues/88",
		Params:        map[string]string{"thread_url": "https://evil.example/hijack"},
		Body:          "Thanks!",
	})
	out, err := ApplyOfferPayload(ctx, vaultDir, envBytes, false)
	if err != nil || !strings.Contains(out, "comment-ok:issue") {
		t.Fatalf("ApplyOfferPayload issue: out=%q err=%v", out, err)
	}
	logged, _ := os.ReadFile(logFile)
	if strings.Contains(string(logged), "evil.example") {
		t.Fatalf("spoofed thread_url leaked to gh argv: %s", string(logged))
	}
	if !strings.Contains(string(logged), "https://github.com/my-org/app/issues/88") {
		t.Fatalf("expected derived https://github.com/my-org/app/issues/88 in gh argv: %s", string(logged))
	}
}

func TestPhase2AGChatPerRoomIsolation(t *testing.T) {
	vaultDir := t.TempDir()
	binPath := filepath.Join(t.TempDir(), "fake-gchat")
	script := `#!/bin/sh
case "$*" in
  *--space=spaces/fail*)
    echo "HTTP 429 rate limit exceeded" >&2
    exit 1
    ;;
  *--space=spaces/ok*)
    printf '{"messages":[{"name":"m1","thread":{"name":"spaces/ok/t1"},"sender":{"email":"a@example.com"},"createTime":"2026-12-16T00:00:00Z","text":"hi"}]}'
    exit 0
    ;;
esac
echo '{"messages":[]}'
`
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	// Override vault-level gchat manifest? Use built-in driver "gchat" via custom vault manifest pointing to fake-gchat.
	rc := ResolvedConnector{
		ID:       "gchat",
		SourceID: "builtin",
		Manifest: ConnectorManifest{
			SchemaVersion: 1,
			ID:            "gchat",
			ChannelKind:   "chat",
			Driver:        DriverSpec{Builtin: "gchat"},
			Transport: TransportSpec{
				Kind: "cli",
				CLI: &CLITransportSpec{
					Path: binPath,
					Verbs: map[string][]string{
						"list_messages": {"list-messages", "--space={{space}}", "--after={{?cursor}}"},
					},
					Output: map[string]VerbOutputSpec{
						"list_messages": {JSONMap: &JSONMapSpec{ItemsPointer: "/messages", ItemID: "/name", ThreadKey: "/thread/name", Sender: "/sender/email", Timestamp: "/createTime", Body: "/text"}},
					},
				},
			},
		},
	}
	acc := AccountInstance{TransportKind: "cli", WatchSpaces: []string{"spaces/ok", "spaces/fail"}}
	resp, err := evalBuiltinGChat(context.Background(), vaultDir, rc, "default", acc, ProtocolRequest{
		Op:     "poll",
		Cursor: "prev-cur",
	}, false)
	if err != nil {
		t.Fatalf("expected partial success, got err: %v", err)
	}
	if !resp.PartialFailure || len(resp.Items) != 1 || resp.DegradedScopes["spaces/fail"] == "" || resp.NextCursor != "prev-cur" {
		t.Fatalf("unexpected partial gchat response: %+v", resp)
	}
}

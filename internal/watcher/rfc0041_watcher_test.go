package watcher_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func setupCustomJSONMapConnector(t *testing.T, vaultDir, connID, scriptBody string, instance connector.InstanceConfig, capExtra map[string]interface{}) {
	t.Helper()
	binDir := t.TempDir()
	scriptPath := filepath.Join(binDir, connID+"-cli.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"+scriptBody+"\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	connDir := filepath.Join(vaultDir, "connectors", connID)
	if err := os.MkdirAll(connDir, 0o755); err != nil {
		t.Fatalf("mkdir connDir: %v", err)
	}
	verbs := map[string]interface{}{
		"poll":             []string{"poll", "--cursor={{?cursor}}", "--max={{?max}}"},
		"read_quarantined": []string{"read", "--thread={{thread_key}}"},
	}
	output := map[string]interface{}{
		"poll": map[string]interface{}{
			"format": "json",
			"jsonmap": map[string]interface{}{
				"items_pointer":       "/items",
				"next_cursor_pointer": "/next_cursor",
				"item_id":             "/id",
				"thread_key":          "/thread",
				"timestamp":           "/ts",
				"sender":              "/from",
				"subject_or_room":     "/subject",
				"body":                "/body",
				"is_automated":        "/auto",
				"has_schedule":        "/sched",
				"meta_pointers": map[string]string{
					"state":           "/state",
					"ci_state":        "/ci_state",
					"review_decision": "/review_decision",
				},
			},
		},
		"read_quarantined": map[string]interface{}{
			"format": "json",
			"jsonmap": map[string]interface{}{
				"items_pointer":   "/items",
				"item_id":         "/id",
				"thread_key":      "/thread",
				"timestamp":       "/ts",
				"sender":          "/from",
				"subject_or_room": "/subject",
				"body":            "/body",
			},
		},
	}
	caps := map[string]interface{}{
		"poll":             map[string]interface{}{"enabled": true, "max_pages": 2, "page_size": 25},
		"read_quarantined": map[string]interface{}{"enabled": true},
	}
	for k, v := range capExtra {
		if k == "outbound_verb" {
			verbs["list_outbound"] = []string{"outbound"}
			output["list_outbound"] = map[string]interface{}{
				"format": "json",
				"jsonmap": map[string]interface{}{
					"items_pointer": "/items",
					"item_id":       "/id",
					"thread_key":    "/thread",
					"timestamp":     "/ts",
					"sender":        "/from",
				},
			}
			caps["outbound_signals"] = map[string]interface{}{"enabled": true, "verb": "list_outbound"}
			continue
		}
		caps[k] = v
	}

	manifest := map[string]interface{}{
		"schema_version": 1,
		"id":             connID,
		"driver":         map[string]interface{}{"builtin": "jsonmap"},
		"transport": map[string]interface{}{
			"kind": "cli",
			"cli": map[string]interface{}{
				"path":   scriptPath,
				"verbs":  verbs,
				"output": output,
			},
		},
		"capabilities": caps,
	}
	rawM, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(connDir, "connector.json"), rawM, 0o644); err != nil {
		t.Fatalf("write connector.json: %v", err)
	}
	if len(instance.Accounts) > 0 {
		instance.SchemaVersion = connector.ConnectorSchemaVersion
		instance.Connector = connID
		if err := connector.SaveInstance(context.Background(), vaultDir, instance); err != nil {
			t.Fatalf("SaveInstance(%s): %v", connID, err)
		}
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	bBytes, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, bBytes); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}
}

func TestLivenessActiveWeekdayDurationAndNeedsSilentZeroProbe(t *testing.T) {
	// 2026-12-17 is Thursday, 2026-12-18 Friday, 2026-12-19 Sat, 2026-12-20 Sun, 2026-12-21 Mon, 2026-12-22 Tue.
	thuNoon := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	monNoon := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tueNoon := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	if d := watcher.ActiveWeekdayDuration(monNoon, thuNoon, time.UTC); d != 0 {
		t.Fatalf("expected 0 for reversed bounds, got %v", d)
	}
	// Thu 12:00 -> Mon 12:00 spans Thu 12h + Fri 24h + Sat 0h + Sun 0h + Mon 12h = 48h.
	if d := watcher.ActiveWeekdayDuration(thuNoon, monNoon, time.UTC); d != 48*time.Hour {
		t.Fatalf("expected 48h active weekday duration across weekend, got %v", d)
	}
	// Thu 12:00 -> Tue 12:00 spans 48h + Mon 12h + Tue 12h = 72h.
	if d := watcher.ActiveWeekdayDuration(thuNoon, tueNoon, time.UTC); d != 72*time.Hour {
		t.Fatalf("expected 72h active weekday duration, got %v", d)
	}

	acc := watcher.AccountWatchState{
		LastNonEmptyPollAt:   thuNoon.Format(time.RFC3339),
		ConsecutiveZeroPolls: 5,
	}
	if watcher.NeedsSilentZeroProbe(acc, monNoon, time.UTC) {
		t.Fatalf("expected false at 48h active weekday time across weekend")
	}
	if !watcher.NeedsSilentZeroProbe(acc, tueNoon, time.UTC) {
		t.Fatalf("expected true at 72h active weekday time with ConsecutiveZeroPolls > 0")
	}
	// AuthVerifiedAt within 72h gates repeated probes.
	acc.AuthVerifiedAt = tueNoon.Add(-24 * time.Hour).Format(time.RFC3339)
	if watcher.NeedsSilentZeroProbe(acc, tueNoon, time.UTC) {
		t.Fatalf("expected AuthVerifiedAt within 72h to gate probe")
	}
	acc.AuthVerifiedAt = tueNoon.Add(-73 * time.Hour).Format(time.RFC3339)
	if !watcher.NeedsSilentZeroProbe(acc, tueNoon, time.UTC) {
		t.Fatalf("expected AuthVerifiedAt >= 72h old to permit probe")
	}
	// Never-non-empty account triggers on FirstSeenAt >= 72h active weekday time.
	neverNonEmpty := watcher.AccountWatchState{
		FirstSeenAt: thuNoon.Format(time.RFC3339),
	}
	if watcher.NeedsSilentZeroProbe(neverNonEmpty, monNoon, time.UTC) {
		t.Fatalf("expected false before 72h weekday time for never-non-empty")
	}
	if !watcher.NeedsSilentZeroProbe(neverNonEmpty, tueNoon, time.UTC) {
		t.Fatalf("expected true at 72h weekday time for never-non-empty")
	}
}

func TestRunSilentZeroProbeOkDriftAndAuthExpired(t *testing.T) {
	vaultDir := t.TempDir()
	modeFile := filepath.Join(t.TempDir(), "mode.txt")
	_ = os.WriteFile(modeFile, []byte("empty"), 0o600)

	script := `MODE=$(cat ` + modeFile + `)
if [ "$MODE" = "auth_err" ]; then
  echo "HTTP 401 unauthorized token expired" >&2
  exit 1
fi
if [ "$MODE" = "drift" ]; then
  echo '{"items":[{"id":"msg-drift-1","thread":"th-drift","ts":"2026-12-22T11:30:00Z","from":"alice@example.com","subject":"Missed message"}],"next_cursor":"cur-new"}'
  exit 0
fi
if [ "$MODE" = "filtered" ]; then
  echo '{"items":[{"id":"msg-filt-1","thread":"th-filt","ts":"2026-12-22T11:30:00Z","from":"promo@example.net","subject":"Noise"}],"next_cursor":"cur-new"}'
  exit 0
fi
echo '{"items":[],"next_cursor":"cur-empty"}'
`
	setupCustomJSONMapConnector(t, vaultDir, "probe-mail", script, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)

	rc, err := connector.Resolve(vaultDir, "probe-mail")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accState := watcher.AccountWatchState{
		Connector:            "probe-mail",
		Account:              "work",
		PollCursor:           "cur-pinned",
		LastSuccessfulPollAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
		LastNonEmptyPollAt:   time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC).Format(time.RFC3339),
		ConsecutiveZeroPolls: 10,
	}

	// Seed state with cur-pinned to verify probe never advances PollCursor.
	_, _ = watcher.RunPrecheck(context.Background(), vaultDir, watcher.PrecheckOptions{Now: now.Add(-2 * time.Hour)})

	// 1. Valid empty -> "ok" refreshes AuthVerifiedAt without touching PollCursor.
	outOK := watcher.RunSilentZeroProbe(context.Background(), vaultDir, rc, "work", accState, false, now)
	if outOK.Status != "ok" {
		t.Fatalf("expected ok probe, got %+v", outOK)
	}
	st, _ := watcher.LoadState(context.Background(), vaultDir)
	if st.Accounts["probe-mail:work"].AuthVerifiedAt != now.Format(time.RFC3339) {
		t.Fatalf("expected AuthVerifiedAt refreshed to %s, got %+v", now.Format(time.RFC3339), st.Accounts["probe-mail:work"])
	}

	// 2. Filtered item does NOT trigger false cursor_drift.
	_, _ = proactive.AddExplicitRule(vaultDir, "avoid", "domain:example.net")
	_ = os.WriteFile(modeFile, []byte("filtered"), 0o600)
	outFilt := watcher.RunSilentZeroProbe(context.Background(), vaultDir, rc, "work", accState, false, now.Add(time.Minute))
	if outFilt.Status != "ok" {
		t.Fatalf("expected filtered item not to trigger cursor_drift, got %+v", outFilt)
	}

	// 3. Unfiltered, unacked newer item triggers cursor_drift.
	_ = os.WriteFile(modeFile, []byte("drift"), 0o600)
	outDrift := watcher.RunSilentZeroProbe(context.Background(), vaultDir, rc, "work", accState, false, now.Add(2*time.Minute))
	if outDrift.Status != "cursor_drift" || outDrift.DriftItemID != "msg-drift-1" {
		t.Fatalf("expected cursor_drift on msg-drift-1, got %+v", outDrift)
	}

	// 4. Already-acked item does NOT trigger cursor_drift.
	ackedState := accState
	ackedState.AckedItemIDs = []string{"msg-drift-1"}
	outAcked := watcher.RunSilentZeroProbe(context.Background(), vaultDir, rc, "work", ackedState, false, now.Add(3*time.Minute))
	if outAcked.Status != "ok" {
		t.Fatalf("expected acked item not to trigger cursor_drift, got %+v", outAcked)
	}

	// 5. Auth error triggers auth_expired.
	_ = os.WriteFile(modeFile, []byte("auth_err"), 0o600)
	outAuth := watcher.RunSilentZeroProbe(context.Background(), vaultDir, rc, "work", accState, false, now.Add(4*time.Minute))
	if outAuth.Status != "auth_expired" {
		t.Fatalf("expected auth_expired, got %+v", outAuth)
	}

	// 6. End-to-end RunPrecheck triggers RunSilentZeroProbe on a 0-item poll when NeedsSilentZeroProbe is true.
	vaultDir2 := t.TempDir()
	script2 := `if [ "$2" = "--cursor=cur-old" ]; then
  echo '{"items":[],"next_cursor":"cur-old"}'
  exit 0
fi
echo '{"items":[{"id":"msg-drifted","thread":"th-drifted","ts":"2026-12-22T11:55:00Z","from":"alice@example.com","subject":"Missed by broken cursor"}],"next_cursor":"cur-new"}'
`
	setupCustomJSONMapConnector(t, vaultDir2, "drift-mail", script2, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)
	stDir := filepath.Join(vaultDir2, "memory", "watcher")
	_ = os.MkdirAll(stDir, 0o700)
	seedSt := watcher.State{
		SchemaVersion: watcher.StateSchemaVersion,
		Accounts: map[string]watcher.AccountWatchState{
			"drift-mail:work": {
				Connector:            "drift-mail",
				Account:              "work",
				PollCursor:           "cur-old",
				FirstSeenAt:          "2026-12-16T09:00:00Z",
				LastSuccessfulPollAt: "2026-12-22T11:45:00Z",
				LastNonEmptyPollAt:   "2026-12-17T10:00:00Z",
				ConsecutiveZeroPolls: 20,
				AuthVerifiedAt:       "2026-12-17T10:00:00Z",
				LastStatus:           "ok",
			},
		},
	}
	rawSeed, _ := json.MarshalIndent(seedSt, "", "  ")
	_ = os.WriteFile(filepath.Join(stDir, "state.json"), rawSeed, 0o600)

	sumDrift, err := watcher.RunPrecheck(context.Background(), vaultDir2, watcher.PrecheckOptions{Now: now})
	if err != nil {
		t.Fatalf("RunPrecheck(drift): %v", err)
	}
	if len(sumDrift.Results) != 1 || sumDrift.Results[0].Status != "error:cursor_drift" {
		t.Fatalf("expected RunPrecheck to trigger OBS-1c cursor_drift, got %+v", sumDrift.Results)
	}
	stAfter, _ := watcher.LoadState(context.Background(), vaultDir2)
	if stAfter.Accounts["drift-mail:work"].LastStatus != "error:cursor_drift" || stAfter.Accounts["drift-mail:work"].PollCursor != "cur-old" {
		t.Fatalf("expected persisted error:cursor_drift with preserved cursor, got %+v", stAfter.Accounts["drift-mail:work"])
	}
}

func TestLivenessStateFieldsForceBypassSkipDesktopAndConfiguredTargets(t *testing.T) {
	vaultDir := t.TempDir()
	modeFile := filepath.Join(t.TempDir(), "mode.txt")
	_ = os.WriteFile(modeFile, []byte("nonempty"), 0o600)

	script := `MODE=$(cat ` + modeFile + `)
if [ "$MODE" = "err" ]; then
  echo "HTTP 503 temporary outage" >&2
  exit 1
fi
if [ "$MODE" = "zero" ]; then
  echo '{"items":[],"next_cursor":"cur-2"}'
  exit 0
fi
echo '{"items":[{"id":"m1","thread":"th-1","ts":"2026-12-20T10:00:00Z","from":"alice@example.com","subject":"Hello"}],"next_cursor":"cur-1"}'
`
	setupCustomJSONMapConnector(t, vaultDir, "alpha-mail", script, connector.InstanceConfig{
		DefaultAccount: "primary",
		Accounts: map[string]connector.AccountInstance{
			"primary": {Email: "owner@example.com"},
			"strict":  {Email: "sec@example.com", StrictQuarantine: true},
		},
	}, nil)
	// Add query-only gcalendar instance to verify ListConfiguredPollTargets excludes non-pollable connectors.
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      "gcalendar",
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {}},
	}); err != nil {
		t.Fatal(err)
	}
	// Also add desktop-only connector.
	setupMockVaultConnector(t, vaultDir, "desk-only", true)
	t.Setenv("ANTIGRAVITY_CREDENTIAL_SCOPE", "")

	targets, err := watcher.ListConfiguredPollTargets(vaultDir)
	if err != nil {
		t.Fatalf("ListConfiguredPollTargets: %v", err)
	}
	for _, tgt := range targets {
		if tgt.Connector == "gcalendar" {
			t.Fatalf("ListConfiguredPollTargets must exclude query-only gcalendar: %+v", targets)
		}
	}
	if len(targets) != 3 {
		t.Fatalf("expected 3 pollable targets (alpha-mail:primary, alpha-mail:strict, desk-only:default), got %+v", targets)
	}

	// Verify EnqueueBatchNoWake + TriggerWake fires ONLY after Step 6 commit.
	wakeCh := events.SubscribeWake()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	sum, err := watcher.RunPrecheck(context.Background(), vaultDir, watcher.PrecheckOptions{
		SkipDesktopUnavailable: true,
		Now:                    t0,
	})
	if err != nil {
		t.Fatalf("RunPrecheck #1: %v", err)
	}
	select {
	case <-wakeCh:
	default:
		t.Fatalf("expected events.TriggerWake() called after Step 6+7 commit")
	}

	// Verify desk-only skipped cleanly with desktop_scope_unavailable and NO state mutation / ConsecutiveDesktopPause.
	foundDeskSkip := false
	for _, r := range sum.Results {
		if r.Connector == "desk-only" && r.Status == "desktop_scope_unavailable" {
			foundDeskSkip = true
		}
	}
	if !foundDeskSkip {
		t.Fatalf("expected desk-only desktop_scope_unavailable skip, got %+v", sum.Results)
	}
	st1, _ := watcher.LoadState(context.Background(), vaultDir)
	if _, exists := st1.Accounts["desk-only:default"]; exists {
		t.Fatalf("SkipDesktopUnavailable must not persist failure mutation for desk-only: %+v", st1.Accounts["desk-only:default"])
	}

	// Verify ScopeKey partitioning: primary -> watch:triage, strict -> watch:quarantined:alpha-mail:strict.
	evs, _ := events.List(vaultDir, "pending", false, 0)
	if len(evs) != 2 {
		t.Fatalf("expected 2 pending events, got %d", len(evs))
	}
	scopes := map[string]string{}
	for _, ev := range evs {
		scopes[ev.Metadata["account"]] = ev.ScopeKey + "|" + ev.Metadata["authz_profile"]
	}
	if scopes["primary"] != "watch:triage|background_read_only" {
		t.Fatalf("expected primary on watch:triage|background_read_only, got %q", scopes["primary"])
	}
	if scopes["strict"] != "watch:quarantined:alpha-mail:strict|quarantined_reader" {
		t.Fatalf("expected strict on watch:quarantined:alpha-mail:strict|quarantined_reader, got %q", scopes["strict"])
	}

	// Verify liveness fields after non-empty poll.
	pAcc := st1.Accounts["alpha-mail:primary"]
	if pAcc.FirstSeenAt != t0.Format(time.RFC3339) || pAcc.LastSuccessfulPollAt != t0.Format(time.RFC3339) ||
		pAcc.LastNonEmptyPollAt != t0.Format(time.RFC3339) || pAcc.ConsecutiveZeroPolls != 0 || pAcc.AuthVerifiedAt != t0.Format(time.RFC3339) {
		t.Fatalf("unexpected liveness fields after non-empty poll: %+v", pAcc)
	}

	// 0-item poll advances LastSuccessfulPollAt and increments ConsecutiveZeroPolls without changing LastNonEmptyPollAt.
	_ = os.WriteFile(modeFile, []byte("zero"), 0o600)
	t1 := t0.Add(15 * time.Minute)
	if _, err := watcher.RunPrecheck(context.Background(), vaultDir, watcher.PrecheckOptions{ConnectorFilter: "alpha-mail", AccountFilter: "primary", Now: t1}); err != nil {
		t.Fatalf("RunPrecheck zero: %v", err)
	}
	st2, _ := watcher.LoadState(context.Background(), vaultDir)
	pAcc2 := st2.Accounts["alpha-mail:primary"]
	if pAcc2.LastSuccessfulPollAt != t1.Format(time.RFC3339) || pAcc2.LastNonEmptyPollAt != t0.Format(time.RFC3339) || pAcc2.ConsecutiveZeroPolls != 1 || pAcc2.FirstSeenAt != t0.Format(time.RFC3339) {
		t.Fatalf("unexpected liveness fields after zero poll: %+v", pAcc2)
	}

	// Error poll sets CooldownUntil and MUST NOT advance LastSuccessfulPollAt.
	_ = os.WriteFile(modeFile, []byte("err"), 0o600)
	t2 := t1.Add(15 * time.Minute)
	if _, err := watcher.RunPrecheck(context.Background(), vaultDir, watcher.PrecheckOptions{ConnectorFilter: "alpha-mail", AccountFilter: "primary", Now: t2}); err != nil {
		t.Fatalf("RunPrecheck err: %v", err)
	}
	st3, _ := watcher.LoadState(context.Background(), vaultDir)
	pAcc3 := st3.Accounts["alpha-mail:primary"]
	if pAcc3.LastSuccessfulPollAt != t1.Format(time.RFC3339) || pAcc3.CooldownUntil == "" {
		t.Fatalf("error poll must not advance LastSuccessfulPollAt and must set CooldownUntil: %+v", pAcc3)
	}

	// ForceBypassCooldown bypasses CooldownUntil immediately and recovers on zero poll.
	_ = os.WriteFile(modeFile, []byte("zero"), 0o600)
	t3 := t2.Add(30 * time.Second)
	sumBypass, err := watcher.RunPrecheck(context.Background(), vaultDir, watcher.PrecheckOptions{
		ConnectorFilter:     "alpha-mail",
		AccountFilter:       "primary",
		ForceBypassCooldown: true,
		Now:                 t3,
	})
	if err != nil || len(sumBypass.Results) != 1 || sumBypass.Results[0].Status != "ok" {
		t.Fatalf("expected ForceBypassCooldown to recover immediately, got %+v err=%v", sumBypass, err)
	}
}

func TestStructuredRuleFilterAndSecurityOverride(t *testing.T) {
	vaultDir := t.TempDir()
	explicit := strings.Join([]string{
		"# explicit rules",
		"Avoid: newsletters unless from leadership", // prose -> ignored at precheck
		`Avoid: subject:"hi"`,                       // < 4 chars -> ignored at precheck
		"Avoid: from:noisy-bot@example.com",
		"Avoid: domain:example.org",
		`Avoid: subject:"weekly promo digest"`,
		"Avoid: connector:chat-app space:spaces/AAAA_NOISE",
	}, "\n")
	learned := strings.Join([]string{
		"Suppress: domain:example.net",
		`Downrank: subject:"status summary"`,
		"Cooldown: from:ci-bot@example.com 24h",
	}, "\n")
	rules := watcher.ParseStructuredPrecheckRules(explicit, learned)
	if len(rules) != 7 {
		t.Fatalf("expected 7 structured rules (prose & <4c subject ignored), got %d: %+v", len(rules), rules)
	}

	// HasSecurityOverride is NOT suppressed by domain/subject/space rules, ONLY by exact from:.
	secDomain := connector.NormalizedItem{
		ItemID: "s1", ThreadKey: "th-s1", Sender: "alert@example.org",
		SubjectOrRoom: "Weekly promo digest security alert", HasSecurityOverride: true,
	}
	if r, ok := watcher.MatchStructuredPrecheckRule("gmail", secDomain, rules); ok {
		t.Fatalf("security override must not be suppressed by domain/subject rule, matched %+v", r)
	}
	secFrom := connector.NormalizedItem{
		ItemID: "s2", ThreadKey: "th-s2", Sender: "Bot <noisy-bot@example.com>",
		SubjectOrRoom: "Security code", HasSecurityOverride: true,
	}
	if r, ok := watcher.MatchStructuredPrecheckRule("gmail", secFrom, rules); !ok || r.Kind != "from" || r.Action != watcher.RuleActionDrop {
		t.Fatalf("expected exact from: rule to match even with HasSecurityOverride, got ok=%v r=%+v", ok, r)
	}

	// End-to-end RunPrecheck with explicit.md + learned.md verifies drop, rollup, prose passthrough, audit & metric.
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "rules"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "rules", "explicit.md"), []byte(explicit+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "rules", "learned.md"), []byte(learned+"\n"), 0o600)

	script := `echo '{"items":[
  {"id":"i-drop","thread":"th-drop","ts":"2026-12-20T10:00:00Z","from":"promo@example.org","subject":"Deal"},
  {"id":"i-rollup","thread":"th-rollup","ts":"2026-12-20T10:01:00Z","from":"ci-bot@example.com","subject":"Build update"},
  {"id":"i-keep","thread":"th-keep","ts":"2026-12-20T10:02:00Z","from":"alice@example.com","subject":"Newsletters unless from leadership discussion"}
],"next_cursor":"c1"}'`
	setupCustomJSONMapConnector(t, vaultDir, "rule-mail", script, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)

	now := time.Date(2026, 12, 20, 10, 5, 0, 0, time.UTC)
	sum, err := watcher.RunPrecheck(context.Background(), vaultDir, watcher.PrecheckOptions{Now: now})
	if err != nil {
		t.Fatalf("RunPrecheck: %v", err)
	}
	if len(sum.Results) != 1 || sum.Results[0].ExcludedItems != 1 || sum.Results[0].AutomatedRollups != 1 || len(sum.Results[0].EnqueuedItems) != 1 || sum.Results[0].EnqueuedItems[0] != "i-keep" {
		t.Fatalf("unexpected structured filter result: %+v", sum.Results)
	}
	auditRows, _ := watcher.ReadPollAudit(context.Background(), vaultDir, 10, now)
	if len(auditRows) != 1 || auditRows[0].ExcludedItems != 1 || auditRows[0].RollupItems != 1 {
		t.Fatalf("expected poll_audit.jsonl to log excluded=1 rollup=1, got %+v", auditRows)
	}
	metrics.Flush()
	recs := metrics.ReadRecords(vaultDir, time.Now().UTC().Add(-time.Hour), time.Now().UTC().Add(time.Hour))
	foundFiltered := false
	foundPolled := false
	foundEnqueued := false
	for _, r := range recs {
		switch r.Name {
		case "proactive.funnel.precheck_filtered":
			if r.Value >= 1 {
				foundFiltered = true
			}
		case "proactive.funnel.polled":
			if r.Value >= 3 {
				foundPolled = true
			}
		case "proactive.funnel.enqueued":
			if r.Value >= 1 {
				foundEnqueued = true
			}
		}
	}
	if !foundFiltered || !foundPolled || !foundEnqueued {
		t.Fatalf("expected OBS-2 funnel metrics (filtered=%v polled=%v enqueued=%v), got %+v", foundFiltered, foundPolled, foundEnqueued, recs)
	}
}

func TestTier0AutoSettleAndCardBoundCorroboration(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	script := `if [ "$1" = "outbound" ]; then
  echo '{"items":[{"id":"out-1","thread":"th-out","ts":"2026-12-20T11:55:00Z","from":"owner@example.com"}]}'
  exit 0
fi
echo '{"items":[],"next_cursor":"c1"}'`
	setupCustomJSONMapConnector(t, vaultDir, "work-mail", script, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, map[string]interface{}{"outbound_verb": true})

	// Seed 4 open tainted cards: (1) owner_replied_last, (2) list_outbound, (3) terminal metadata MERGED, (4) uncorroborated.
	addCard := func(tk, title string) outbox.OutboxItem {
		it, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
			SourceSkill: "inbox-triage",
			Tier:        outbox.TierInterrupt,
			Tainted:     true,
			Connector:   "work-mail",
			Account:     "work",
			ThreadKey:   tk,
			Title:       title,
			Summary:     "summary " + tk,
		}, now.Add(-30*time.Minute))
		if err != nil {
			t.Fatalf("outbox.Add(%s): %v", tk, err)
		}
		return it
	}
	cardReplied := addCard("th-replied", "Needs reply")
	cardOutbound := addCard("th-out", "Outbound watermark")
	cardMerged := addCard("th-merged", "PR review")
	cardOpen := addCard("th-still-open", "Unresolved ask")
	cardGoal := addCard("th-goal", "Waiting on goal")
	cardWS := addCard("org/repo/pull/42", "Workspace PR")

	// 1. Staged thread with owner as last sender.
	_, err := watcher.SaveStagedThread(vaultDir, "work-mail", "work", "th-replied", connector.QuarantinedThread{
		HeadItemID: "m-owner",
		Messages: []connector.QuarantinedMessage{
			{ItemID: "m-1", Sender: "alice@example.com", Timestamp: now.Add(-35 * time.Minute).Format(time.RFC3339), Body: "Can you check?"},
			{ItemID: "m-owner", Sender: "Owner <owner@example.com>", Timestamp: now.Add(-5 * time.Minute).Format(time.RFC3339), Body: "Done!"},
		},
	}, now, now, "daemon_dispatch")
	if err != nil {
		t.Fatalf("SaveStagedThread: %v", err)
	}

	// 5. goals.json waitingOn marked replied.
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	goalsJSON := `[{"id":"goal-1","slug":"goal-1","status":"active","waitingOn":[{"status":"replied","connector":"work-mail","account":"work","threadKey":"th-goal","repliedAt":"2026-12-20T11:50:00Z"}]}]`
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "goals.json"), []byte(goalsJSON), 0o600)

	// 6. workspaces.json change landed with needs_owner=false.
	wsJSON := `{"schema_version":1,"entries":{"core/git-worktree:ws1":{"status":{"changes":[{"id":"org/repo/pull/42","state":"landed","needs_owner":false,"updated_at":"2026-12-20T11:52:00Z"}]}}}}`
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "workspaces.json"), []byte(wsJSON), 0o600)

	liveMeta := map[string]map[string]string{
		events.FormatThreadRef("work-mail", "work", "th-merged"): {"pr_state": "MERGED"},
	}

	settled := watcher.AutoSettleCorroboratedCards(context.Background(), vaultDir, liveMeta, false, now)
	if settled != 5 {
		t.Fatalf("expected 5 corroborated cards auto-settled, got %d", settled)
	}

	for _, id := range []string{cardReplied.ID, cardOutbound.ID, cardMerged.ID, cardGoal.ID, cardWS.ID} {
		got, err := outbox.GetByID(vaultDir, id)
		if err != nil || got.Status != outbox.StatusActedHandled {
			t.Fatalf("expected card %s settled to acted_handled, got status=%q err=%v", id, got.Status, err)
		}
	}
	stillOpen, _ := outbox.GetByID(vaultDir, cardOpen.ID)
	if stillOpen.Status != outbox.StatusPending {
		t.Fatalf("expected uncorroborated card to stay pending, got %+v", stillOpen)
	}
	if ok, ev := watcher.VerifyCardSettlementCorroboration(vaultDir, stillOpen, now); ok {
		t.Fatalf("expected VerifyCardSettlementCorroboration=false for uncorroborated card, got ev=%q", ev)
	}
	// Persisted outbound watermark corroborates offline via VerifyCardSettlementCorroboration.
	if ok, ev := watcher.VerifyCardSettlementCorroboration(vaultDir, cardOutbound, now); !ok || !strings.Contains(ev, "outbound_watermark") {
		t.Fatalf("expected persisted outbound watermark corroboration, got ok=%v ev=%q", ok, ev)
	}

	// Approved intervention corroborates exact matching (conn, acct, threadKey).
	interPath := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	interRec := approvals.InterventionRecord{
		Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339),
		Decision:  "approved",
		Proposal: approvals.Proposal{
			ID:              "prop-100-abcdef",
			TargetConnector: "work-mail",
			TargetAccount:   "work",
			TargetThreadKey: "th-still-open",
		},
	}
	ib, _ := json.Marshal(interRec)
	_ = os.WriteFile(interPath, append(ib, '\n'), 0o600)
	if ok, ev := watcher.VerifyCardSettlementCorroboration(vaultDir, stillOpen, now); !ok || !strings.Contains(ev, "intervention_approved:prop-100-abcdef") {
		t.Fatalf("expected intervention corroboration, got ok=%v ev=%q", ok, ev)
	}

	// Card with a LIVE pending proposal MUST NOT be auto-settled even when corroborated.
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "messaging",
		Summary:         "Pending reply",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-live-prop",
	})
	if err != nil {
		t.Fatalf("approvals.CreateWithOptions: %v", err)
	}
	cardLiveProp, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-live-prop",
		Title:       "Has live proposal",
		Summary:     "summary",
		ProposalIDs: []string{prop.ID},
	}, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("outbox.Add(liveProp): %v", err)
	}
	_, _ = watcher.SaveStagedThread(vaultDir, "work-mail", "work", "th-live-prop", connector.QuarantinedThread{
		HeadItemID: "m-owner-2",
		Messages:   []connector.QuarantinedMessage{{ItemID: "m-owner-2", Sender: "owner@example.com", Timestamp: now.Format(time.RFC3339), Body: "Replied"}},
	}, now, now, "daemon_dispatch")
	_ = watcher.AutoSettleCorroboratedCards(context.Background(), vaultDir, nil, false, now)
	gotLiveProp, _ := outbox.GetByID(vaultDir, cardLiveProp.ID)
	if gotLiveProp.Status != outbox.StatusPending {
		t.Fatalf("expected card with live pending proposal to remain pending, got %+v", gotLiveProp)
	}
}

func TestBuildWatchManifestCapsAndTier0Signals(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	setupCustomJSONMapConnector(t, vaultDir, "mail-a", `echo '{"items":[]}'`, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)

	// Create 25 verbose events to stress-test the 12.5 KiB ceiling with multi-byte UTF-8 snippets.
	var evBatch []events.Event
	for i := 0; i < 25; i++ {
		tk := fmt.Sprintf("th-%02d", i+1)
		iid := fmt.Sprintf("item-%02d", i+1)
		meta := map[string]string{
			"requires_ack": "1",
			"connector":    "mail-a",
			"account":      "work",
			"item_id":      iid,
			"item_key":     iid,
			"thread_key":   tk,
		}
		if i == 0 {
			meta["signal_flags"] = "waiting_on_reply=true,waiting_on_reply,active_goal_match=true,active_goal_match"
			meta["meta_ci_state"] = "FAILURE"
			meta["meta_review_decision"] = "CHANGES_REQUESTED"
		}
		evBatch = append(evBatch, events.Event{
			Source:   "connector:mail-a",
			ScopeKey: "watch:triage",
			Title:    "Triage " + iid,
			Prompt:   "Process " + iid,
			Metadata: meta,
		})
		longBody := strings.Repeat("日本語テスト ", 40) + "<script>evil()</script> <<<FORGED>>>"
		sender := "alice@example.com"
		if i == 0 {
			sender = "owner@example.com"
		}
		_, err := watcher.SaveStagedThread(vaultDir, "mail-a", "work", tk, connector.QuarantinedThread{
			HeadItemID:    iid,
			SubjectOrRoom: fmt.Sprintf("Long subject number %d with extra details %s", i+1, strings.Repeat("x", 60)),
			Messages: []connector.QuarantinedMessage{{
				ItemID:    iid,
				Sender:    sender,
				Timestamp: now.Format(time.RFC3339),
				Body:      longBody,
			}},
		}, now, now, "daemon_dispatch")
		if err != nil {
			t.Fatalf("SaveStagedThread(%d): %v", i, err)
		}
	}
	if _, _, err := events.EnqueueBatchNoWake(vaultDir, evBatch, now); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 25 {
		t.Fatalf("LeaseNextBatches: len=%d events=%d err=%v", len(batches), len(batches[0].Events), err)
	}
	convID := "00000000-0000-4000-8000-000000007701"
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	hints := []watcher.OpenCardHint{{
		ID: "ob-card-1", Connector: "mail-a", Account: "work", ThreadKey: "th-01", Title: "Open Incident",
	}}
	m1, count1, err := watcher.BuildWatchManifest(vaultDir, convID, hints, now)
	if err != nil {
		t.Fatalf("BuildWatchManifest: %v", err)
	}
	if count1 != 25 {
		t.Fatalf("expected 25 items in manifest, got %d", count1)
	}
	if len(m1) > watcher.MaxWatchManifestBytes {
		t.Fatalf("manifest exceeded %d-byte ceiling: got %d bytes", watcher.MaxWatchManifestBytes, len(m1))
	}
	if !utf8.ValidString(m1) {
		t.Fatalf("manifest broke UTF-8 validity")
	}
	if strings.Contains(m1, "<script>") || strings.Contains(m1, "<<<FORGED>>>") {
		t.Fatalf("manifest leaked unsanitized script/fence token:\n%s", m1)
	}
	for _, want := range []string{
		"item=mail-a:work:item-01",
		"owner_replied_after=true",
		"matched_open_card=ob-card-1",
		"waiting_on=true",
		"goal_match=true",
		"ci_state=FAILURE",
		"review_decision=CHANGES_REQUESTED",
	} {
		if !strings.Contains(m1, want) {
			t.Fatalf("expected %q in manifest, got:\n%s", want, m1[:min(len(m1), 1000)])
		}
	}

	// Fresh nonce per invocation.
	m2, _, err := watcher.BuildWatchManifest(vaultDir, convID, hints, now)
	if err != nil {
		t.Fatalf("BuildWatchManifest #2: %v", err)
	}
	reNonce := regexp.MustCompile(`<<<HQ_UNTRUSTED_MANIFEST_NONCE_([0-9a-f]{32})\b`)
	n1 := reNonce.FindStringSubmatch(m1)
	n2 := reNonce.FindStringSubmatch(m2)
	if len(n1) != 2 || len(n2) != 2 || n1[1] == n2[1] {
		t.Fatalf("expected distinct 32-hex manifest nonces, got %v vs %v", n1, n2)
	}
}

func TestAckWithOptions4StatesP0GuardAndCompositeKeys(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

	// Two connectors with colliding bare item IDs ("shared-item") + a P0 security item + a normal item.
	_, _, err := events.EnqueueBatchNoWake(vaultDir, []events.Event{
		{
			Source: "connector:conn-a", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "A1", Prompt: "A1",
			Metadata: map[string]string{"requires_ack": "1", "connector": "conn-a", "account": "acct1", "item_id": "shared-item", "item_key": "shared-item", "thread_key": "th-shared"},
		},
		{
			Source: "connector:conn-b", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "B1", Prompt: "B1",
			Metadata: map[string]string{"requires_ack": "1", "connector": "conn-b", "account": "acct2", "item_id": "shared-item", "item_key": "shared-item", "thread_key": "th-shared"},
		},
		{
			Source: "connector:conn-a", ScopeKey: "watch:triage", MaxAttempts: 2, Title: "P0", Prompt: "P0",
			Metadata: map[string]string{"requires_ack": "1", "connector": "conn-a", "account": "acct1", "item_id": "p0-item", "item_key": "p0-item", "thread_key": "th-p0", "signal_flags": "security_alert=true,security_alert"},
		},
		{
			Source: "connector:conn-a", ScopeKey: "watch:triage", MaxAttempts: 2, Title: "DeferMe", Prompt: "DeferMe",
			Metadata: map[string]string{"requires_ack": "1", "connector": "conn-a", "account": "acct1", "item_id": "defer-item", "item_key": "defer-item", "thread_key": "th-defer"},
		},
		{
			Source: "connector:conn-a", ScopeKey: "watch:triage", MaxAttempts: 1, Title: "FailMe", Prompt: "FailMe",
			Metadata: map[string]string{"requires_ack": "1", "connector": "conn-a", "account": "acct1", "item_id": "fail-item", "item_key": "fail-item", "thread_key": "th-fail"},
		},
	}, now)
	if err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 5 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	convID := "00000000-0000-4000-8000-000000007702"
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	// 1. --all MUST be forbidden on multi-item batch.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		All: true, Disposition: "noise", Reason: "bulk",
	}, now); err == nil || !strings.Contains(err.Error(), "forbidden on multi-item batch") {
		t.Fatalf("expected --all forbidden on multi-item batch, got %v", err)
	}

	// 2. Missing --disposition or --reason MUST be rejected when !FromOutbox.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"conn-a:acct1:shared-item"},
	}, now); err == nil {
		t.Fatalf("expected error without --disposition/--reason")
	}

	// 3. Ambiguous bare key matching both conn-a and conn-b MUST be rejected.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"shared-item"}, Disposition: "noise", Reason: "marketing",
	}, now); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous bare key error, got %v", err)
	}

	// 4. Composite key conn-a:acct1:shared-item acks ONLY conn-a's item and emits triaged + acked_noise.
	resNoise, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"conn-a:acct1:shared-item"}, Disposition: "noise", Reason: "newsletter",
	}, now)
	if err != nil || resNoise.Acked != 1 {
		t.Fatalf("composite noise ack failed: res=%+v err=%v", resNoise, err)
	}

	// 5. P0 security_alert item MUST refuse --disposition=noise without corroboration.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"conn-a:acct1:p0-item"}, Disposition: "noise", Reason: "ignore",
	}, now); err == nil || !strings.Contains(err.Error(), "P0-flagged") {
		t.Fatalf("expected P0 noise refusal, got %v", err)
	}
	// Same P0 item succeeds when FromOutbox=true.
	if resP0, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"conn-a:acct1:p0-item"}, FromOutbox: true,
	}, now); err != nil || resP0.Acked != 1 {
		t.Fatalf("expected FromOutbox P0 ack to succeed, got res=%+v err=%v", resP0, err)
	}

	// 6. --defer returns defer-item to StatusPending at now+5m without incrementing AttemptCount.
	resDef, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		DeferIDs: []string{"conn-a:acct1:defer-item"}, Reason: "rate limited",
	}, now)
	if err != nil || resDef.Deferred != 1 {
		t.Fatalf("expected deferred=1, got res=%+v err=%v", resDef, err)
	}
	pendingAfter, _ := events.List(vaultDir, "pending", false, 0)
	if len(pendingAfter) != 1 || pendingAfter[0].AttemptCount != 0 || pendingAfter[0].AvailableAt != now.Add(5*time.Minute).Format(time.RFC3339) {
		t.Fatalf("unexpected deferred event state: %+v", pendingAfter)
	}

	// 7. --fail increments AttemptCount on fail-item only (MaxAttempts=1 -> dropped + recorded in PoisonedItems).
	resFail, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		FailIDs: []string{"conn-a:acct1:fail-item"}, Reason: "corrupt payload",
	}, now)
	if err != nil || resFail.Failed != 1 || resFail.Dropped != 1 {
		t.Fatalf("expected failed=1 dropped=1, got res=%+v err=%v", resFail, err)
	}
	st, _ := watcher.LoadState(context.Background(), vaultDir)
	if len(st.Accounts["conn-a:acct1"].PoisonedItems) != 1 || st.Accounts["conn-a:acct1"].PoisonedItems[0] != "fail-item" {
		t.Fatalf("expected fail-item in PoisonedItems, got %+v", st.Accounts["conn-a:acct1"].PoisonedItems)
	}

	// Verify OBS-2 metrics emitted.
	metrics.Flush()
	recs := metrics.ReadRecords(vaultDir, time.Now().UTC().Add(-time.Hour), time.Now().UTC().Add(time.Hour))
	seenTriaged, seenNoise := false, false
	for _, r := range recs {
		if r.Name == "proactive.funnel.triaged" {
			seenTriaged = true
		}
		if r.Name == "proactive.funnel.acked_noise" {
			seenNoise = true
		}
	}
	if !seenTriaged || !seenNoise {
		t.Fatalf("expected both proactive.funnel.triaged (%v) and proactive.funnel.acked_noise (%v)", seenTriaged, seenNoise)
	}
}

func TestReadItemsProfileBackgroundReadOnlyCapsAndCompositeIsolation(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	setupCustomJSONMapConnector(t, vaultDir, "conn-x", `echo '{"items":[]}'`, connector.InstanceConfig{
		DefaultAccount: "ax",
		Accounts:       map[string]connector.AccountInstance{"ax": {Email: "owner@example.com"}},
	}, nil)
	setupCustomJSONMapConnector(t, vaultDir, "conn-y", `echo '{"items":[]}'`, connector.InstanceConfig{
		DefaultAccount: "ay",
		Accounts:       map[string]connector.AccountInstance{"ay": {Email: "owner@example.com"}},
	}, nil)

	// Stage 13 threads on conn-x (with 16 KiB bodies) and 1 colliding thread key "th-01" on conn-y.
	var targets []taint.ScopedTarget
	var evBatch []events.Event
	body16K := strings.Repeat("A", 16*1024)
	body40K := strings.Repeat("B", 40*1024)
	for i := 1; i <= 13; i++ {
		tk := fmt.Sprintf("th-%02d", i)
		iid := fmt.Sprintf("msg-%02d", i)
		body := body16K
		if i == 2 {
			body = body40K
		}
		if _, err := watcher.SaveStagedThread(vaultDir, "conn-x", "ax", tk, connector.QuarantinedThread{
			HeadItemID: iid,
			Messages:   []connector.QuarantinedMessage{{ItemID: iid, Sender: "alice@example.com", Timestamp: now.Format(time.RFC3339), Body: body}},
		}, now, now, "daemon_dispatch"); err != nil {
			t.Fatalf("SaveStagedThread(conn-x, %s): %v", tk, err)
		}
		targets = append(targets, taint.ScopedTarget{Connector: "conn-x", Account: "ax", ThreadKey: tk, ItemIDs: []string{iid}})
		evBatch = append(evBatch, events.Event{
			Source: "connector:conn-x", ScopeKey: "watch:triage", Title: tk, Prompt: tk,
			Metadata: map[string]string{"requires_ack": "1", "connector": "conn-x", "account": "ax", "item_id": iid, "item_key": iid, "thread_key": tk},
		})
	}
	// Colliding "th-01" & "msg-01" on conn-y.
	if _, err := watcher.SaveStagedThread(vaultDir, "conn-y", "ay", "th-01", connector.QuarantinedThread{
		HeadItemID: "msg-01",
		Messages:   []connector.QuarantinedMessage{{ItemID: "msg-01", Sender: "bob@example.com", Timestamp: now.Format(time.RFC3339), Body: "Hello from conn-y"}},
	}, now, now, "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread(conn-y): %v", err)
	}
	targets = append(targets, taint.ScopedTarget{Connector: "conn-y", Account: "ay", ThreadKey: "th-01", ItemIDs: []string{"msg-01"}})
	evBatch = append(evBatch, events.Event{
		Source: "connector:conn-y", ScopeKey: "watch:triage", Title: "y1", Prompt: "y1",
		Metadata: map[string]string{"requires_ack": "1", "connector": "conn-y", "account": "ay", "item_id": "msg-01", "item_key": "msg-01", "thread_key": "th-01"},
	})

	if _, _, err := events.EnqueueBatchNoWake(vaultDir, evBatch, now.Add(-time.Minute)); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	convID := "00000000-0000-4000-8000-000000007703"
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}
	// Mark conn-y:ay:th-01 missing via composite watch_stage_missing -> MUST NOT affect conn-x:ax:th-01!
	_ = events.RecordEventMetadata(vaultDir, batches[0].EventIDs(), map[string]string{"watch_stage_missing": "conn-y:ay:th-01"}, now)

	// Pre-bind immutable ProfileBackgroundReadOnly grant (multi-connector -> empty scalar Connector/Account).
	_, err = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID:        convID,
		Source:        "watch_triage_grant",
		ScopedTargets: targets,
		Grant: &taint.SessionGrant{
			GrantID:       "bgro-test-1",
			Profile:       taint.ProfileBackgroundReadOnly,
			ExpiresAt:     now.Add(12 * time.Minute).Format(time.RFC3339),
			ScopedTargets: targets,
		},
	})
	if err != nil {
		t.Fatalf("taint.Mark(bgro): %v", err)
	}

	// 1. Default read on conn-x:ax:th-01 succeeds (no cross-profile taint error!), is not blocked by conn-y missing,
	//    and truncates 16 KiB body to <= 8 KiB with `--full` hint!
	fenced1, threads1, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, "conn-x", "ax", []string{"msg-01"}, "", convID, watcher.ReadItemsOptions{})
	if err != nil {
		t.Fatalf("ReadItemsWithOptions(conn-x th-01) failed: %v", err)
	}
	if len(threads1) != 1 || !strings.Contains(fenced1, "[TRUNCATED:") || !strings.Contains(fenced1, "pass --full if needed]") {
		t.Fatalf("expected 8 KiB truncation with --full hint, got len=%d", len(fenced1))
	}

	// 2. --full read #1 on th-01 keeps full 16 KiB body (<= 32 KiB) without truncation.
	fencedFull1, _, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, "conn-x", "ax", []string{"th-01"}, "", convID, watcher.ReadItemsOptions{Full: true})
	if err != nil {
		t.Fatalf("ReadItemsWithOptions(--full #1): %v", err)
	}
	if strings.Contains(fencedFull1, "[TRUNCATED:") {
		t.Fatalf("expected 16 KiB body intact under --full (32 KiB cap)")
	}

	// 3. --full read #2 on th-02 (40 KiB) truncates at 32 KiB without `--full` hint.
	fencedFull2, _, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, "conn-x", "ax", []string{"th-02"}, "", convID, watcher.ReadItemsOptions{Full: true})
	if err != nil {
		t.Fatalf("ReadItemsWithOptions(--full #2): %v", err)
	}
	if !strings.Contains(fencedFull2, "[TRUNCATED:") || strings.Contains(fencedFull2, "pass --full") {
		t.Fatalf("expected 32 KiB truncation without pass --full hint, got tail=%q", fencedFull2[max(0, len(fencedFull2)-120):])
	}

	// 4. --full read #3 on th-03 MUST be rejected (hard cap 2 --full threads/batch).
	if _, _, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, "conn-x", "ax", []string{"th-03"}, "", convID, watcher.ReadItemsOptions{Full: true}); err == nil || !strings.Contains(err.Error(), "--full read budget exceeded") {
		t.Fatalf("expected 3rd --full read rejected, got %v", err)
	}

	// 5. Read threads 3..12 (reaches 12 unique threads cap), then 13th MUST fail.
	if _, _, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, "conn-x", "ax", []string{"th-03,th-04,th-05,th-06,th-07,th-08,th-09,th-10,th-11,th-12"}, "", convID, watcher.ReadItemsOptions{}); err != nil {
		t.Fatalf("reading up to 12 unique threads should succeed, got %v", err)
	}
	if _, _, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, "conn-x", "ax", []string{"th-13"}, "", convID, watcher.ReadItemsOptions{}); err == nil || !strings.Contains(err.Error(), "selective-read budget exceeded") {
		t.Fatalf("expected 13th unique thread rejected by 12-thread cap, got %v", err)
	}

	// 6. Out-of-scope target rejected.
	if _, _, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, "conn-x", "ax", []string{"th-foreign"}, "", convID, watcher.ReadItemsOptions{}); err == nil {
		t.Fatalf("expected out-of-scope target rejected")
	}

	// 7. ContextBundle FormatContextBundleSection omits volatile `staged=` timestamp.
	sec := watcher.FormatContextBundleSection(watcher.ContextBundle{
		Connector: "conn-x", Account: "ax", ThreadKey: "th-01", StagedAt: now.Format(time.RFC3339),
	})
	if strings.Contains(sec, "staged=") {
		t.Fatalf("FormatContextBundleSection must omit volatile staged= timestamp for prefix-cache stability, got %q", sec)
	}
}

func TestGate2Regression_P0NoiseTemporalCausality(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)

	setupCustomJSONMapConnector(t, vaultDir, "sec-mail", `echo '{"items":[]}'`, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)

	// Seed HISTORICAL corroboration (1 hour BEFORE the new P0 event):
	// 1. Old approved intervention on th-sec.
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	oldInter := approvals.InterventionRecord{
		Timestamp: now.Add(-1 * time.Hour).Format(time.RFC3339),
		Decision:  "approved",
		Proposal: approvals.Proposal{
			ID:              "prop-old-111111",
			TargetConnector: "sec-mail",
			TargetAccount:   "work",
			TargetThreadKey: "th-sec",
		},
	}
	ib, _ := json.Marshal(oldInter)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "interventions.jsonl"), append(ib, '\n'), 0o600)

	// 2. Old staged owner reply on th-sec.
	if _, err := watcher.SaveStagedThread(vaultDir, "sec-mail", "work", "th-sec", connector.QuarantinedThread{
		HeadItemID: "m-old-owner",
		Messages: []connector.QuarantinedMessage{
			{ItemID: "m-old-owner", Sender: "owner@example.com", Timestamp: now.Add(-1 * time.Hour).Format(time.RFC3339), Body: "Old reply"},
		},
	}, now.Add(-1*time.Hour), now.Add(-1*time.Hour), "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread(old): %v", err)
	}

	// 3. Old goals.json waitingOn replied 2 hours ago.
	goalsJSON := fmt.Sprintf(`[{"id":"g-old","slug":"g-old","status":"active","waitingOn":[{"status":"replied","connector":"sec-mail","account":"work","threadKey":"th-sec","repliedAt":%q}]}]`, now.Add(-2*time.Hour).Format(time.RFC3339))
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "goals.json"), []byte(goalsJSON), 0o600)

	// Enqueue and lease a BRAND-NEW P0 security_alert event at `now`.
	if _, _, err := events.EnqueueBatchNoWake(vaultDir, []events.Event{{
		Source: "connector:sec-mail", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "New P0", Prompt: "New P0",
		Metadata: map[string]string{
			"requires_ack": "1",
			"connector":    "sec-mail",
			"account":      "work",
			"item_id":      "msg-p0-new",
			"item_key":     "msg-p0-new",
			"thread_key":   "th-sec",
			"signal_flags": "security_alert=true,security_alert",
		},
	}}, now); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	convID := "00000000-0000-4000-8000-000000008801"
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	// Historical corroboration predates ev.CreatedAt -> --disposition=noise MUST BE REFUSED.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"sec-mail:work:msg-p0-new"}, Disposition: "noise", Reason: "stale thread",
	}, now.Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "P0-flagged") {
		t.Fatalf("expected historical corroboration rejected for new P0 event, got %v", err)
	}

	// Now stage a FRESH owner reply strictly AFTER ev.CreatedAt -> --disposition=noise succeeds.
	afterTS := now.Add(2 * time.Minute)
	if _, err := watcher.SaveStagedThread(vaultDir, "sec-mail", "work", "th-sec", connector.QuarantinedThread{
		HeadItemID: "m-fresh-owner",
		Messages: []connector.QuarantinedMessage{
			{ItemID: "msg-p0-new", Sender: "alice@example.com", Timestamp: now.Format(time.RFC3339), Body: "Alert"},
			{ItemID: "m-fresh-owner", Sender: "owner@example.com", Timestamp: afterTS.Format(time.RFC3339), Body: "Handled"},
		},
	}, afterTS, afterTS, "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread(fresh): %v", err)
	}
	res, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"sec-mail:work:msg-p0-new"}, Disposition: "noise", Reason: "owner already replied",
	}, now.Add(3*time.Minute))
	if err != nil || res.Acked != 1 {
		t.Fatalf("expected post-event corroborated P0 noise ack to succeed, got res=%+v err=%v", res, err)
	}
}

func TestGate2Regression_Manifest25ThreadCoalescing(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 18, 30, 0, 0, time.UTC)

	setupCustomJSONMapConnector(t, vaultDir, "mail-c", `echo '{"items":[]}'`, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)

	// 40 leased events across 25 unique threads: 16 events on th-01 (with CI + security signals on later events)
	// + 1 event each on th-02..th-25.
	var evBatch []events.Event
	for j := 1; j <= 16; j++ {
		meta := map[string]string{
			"requires_ack": "1",
			"connector":    "mail-c",
			"account":      "work",
			"item_id":      fmt.Sprintf("m01-%02d", j),
			"item_key":     fmt.Sprintf("m01-%02d", j),
			"thread_key":   "th-01",
		}
		if j == 15 {
			meta["meta_ci_state"] = "FAILURE"
		}
		if j == 16 {
			meta["signal_flags"] = "security_alert=true,security_alert"
		}
		evBatch = append(evBatch, events.Event{
			Source: "connector:mail-c", ScopeKey: "watch:triage", Title: "t1", Prompt: "t1", Metadata: meta,
		})
	}
	for i := 2; i <= 25; i++ {
		tk := fmt.Sprintf("th-%02d", i)
		iid := fmt.Sprintf("item-%02d", i)
		evBatch = append(evBatch, events.Event{
			Source: "connector:mail-c", ScopeKey: "watch:triage", Title: tk, Prompt: tk,
			Metadata: map[string]string{
				"requires_ack": "1",
				"connector":    "mail-c",
				"account":      "work",
				"item_id":      iid,
				"item_key":     iid,
				"thread_key":   tk,
			},
		})
	}

	if _, _, err := events.EnqueueBatchNoWake(vaultDir, evBatch, now); err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 40 {
		t.Fatalf("expected 1 batch of 40 coalesced events across 25 threads, got batches=%d err=%v", len(batches), err)
	}
	convID := "00000000-0000-4000-8000-000000008802"
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	manifest, threadCount, err := watcher.BuildWatchManifest(vaultDir, convID, nil, now)
	if err != nil {
		t.Fatalf("BuildWatchManifest: %v", err)
	}
	if threadCount != 25 {
		t.Fatalf("expected 25 unique coalesced threads, got %d", threadCount)
	}
	if len(manifest) > watcher.MaxWatchManifestBytes {
		t.Fatalf("manifest exceeded %d-byte cap: got %d", watcher.MaxWatchManifestBytes, len(manifest))
	}
	for _, want := range []string{"thread=th-01", "thread=th-25", "ci_state=FAILURE", "security_alert=true", "(40 event(s))"} {
		if !strings.Contains(manifest, want) {
			t.Fatalf("expected %q in coalesced manifest, got:\n%s", want, manifest)
		}
	}
}

func TestGate2Regression_FailClosedBeforeLeasedScope(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	setupCustomJSONMapConnector(t, vaultDir, "fc-mail", `echo '{"items":[]}'`, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)
	if _, err := watcher.SaveStagedThread(vaultDir, "fc-mail", "work", "th-fc", connector.QuarantinedThread{
		HeadItemID: "m-fc",
		Messages:   []connector.QuarantinedMessage{{ItemID: "m-fc", Sender: "alice@example.com", Timestamp: now.Format(time.RFC3339), Body: "hello"}},
	}, now, now, "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread: %v", err)
	}

	// Lease and bind th-fc to convID so leased events match th-fc.
	_, _, err := events.EnqueueBatchNoWake(vaultDir, []events.Event{{
		Source: "connector:fc-mail", ScopeKey: "watch:triage", Title: "fc", Prompt: "fc",
		Metadata: map[string]string{"requires_ack": "1", "connector": "fc-mail", "account": "work", "item_id": "m-fc", "item_key": "m-fc", "thread_key": "th-fc"},
	}}, now.Add(-time.Minute))
	if err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	convID := "00000000-0000-4000-8000-000000008803"
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	// Fence convID as fail-closed while events are STILL leased.
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: convID,
		Source: "fail_closed:superseded",
	}); err != nil {
		t.Fatalf("taint.Mark(fail_closed): %v", err)
	}

	if _, _, err := watcher.ReadItemsWithOptions(context.Background(), vaultDir, "fc-mail", "work", []string{"th-fc"}, "", convID, watcher.ReadItemsOptions{}); err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("expected fail-closed session denied even with matching leased events, got %v", err)
	}
}

func TestGate2Regression_MixedCaseCompositeKeysAndDeferFailAmbiguity(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 19, 0, 0, 0, time.UTC)

	script := `echo '{"items":[{"id":"Msg-Mix-1","thread":"Th-Mix-1","ts":"2026-12-20T18:55:00Z","from":"alice@example.com","subject":"Mixed case account"}],"next_cursor":"c1"}'`
	setupCustomJSONMapConnector(t, vaultDir, "mix-mail", script, connector.InstanceConfig{
		DefaultAccount: "WorkAcct",
		Accounts:       map[string]connector.AccountInstance{"WorkAcct": {Email: "owner@example.com"}},
	}, nil)

	if _, err := watcher.RunPrecheck(context.Background(), vaultDir, watcher.PrecheckOptions{Now: now}); err != nil {
		t.Fatalf("RunPrecheck: %v", err)
	}
	evs, _ := events.List(vaultDir, "pending", false, 0)
	if len(evs) != 1 || !strings.Contains(evs[0].Prompt, "--item=mix-mail:workacct:Msg-Mix-1") {
		t.Fatalf("expected lowercased conn:acct in emitted composite key, got %+v", evs)
	}

	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	convID := "00000000-0000-4000-8000-000000008804"
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	// Mixed-case composite key input MUST match and ack cleanly.
	ackRes, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"Mix-Mail:WorkAcct:Msg-Mix-1"}, Disposition: "fyi", Reason: "read",
	}, now)
	if err != nil || ackRes.Acked != 1 {
		t.Fatalf("expected mixed-case composite ack to match 1 event, got res=%+v err=%v", ackRes, err)
	}
	st, _ := watcher.LoadState(context.Background(), vaultDir)
	if len(st.Accounts["mix-mail:WorkAcct"].AckedItemIDs) != 1 || st.Accounts["mix-mail:WorkAcct"].AckedItemIDs[0] != "Msg-Mix-1" {
		t.Fatalf("expected AckedItemIDs updated on mix-mail:WorkAcct, got %+v", st.Accounts)
	}

	// Multi-connector colliding bare key "42" MUST be refused on --defer and --fail (leaving both untouched).
	vaultDir2 := t.TempDir()
	_, _, err = events.EnqueueBatchNoWake(vaultDir2, []events.Event{
		{
			Source: "connector:github", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "GH 42", Prompt: "GH 42",
			Metadata: map[string]string{"requires_ack": "1", "connector": "github", "account": "Primary", "item_id": "42", "item_key": "42", "thread_key": "42"},
		},
		{
			Source: "connector:jira", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "Jira 42", Prompt: "Jira 42",
			Metadata: map[string]string{"requires_ack": "1", "connector": "jira", "account": "Primary", "item_id": "42", "item_key": "42", "thread_key": "42"},
		},
	}, now)
	if err != nil {
		t.Fatalf("EnqueueBatchNoWake(ambig): %v", err)
	}
	batches2, _, err := events.LeaseNextBatches(vaultDir2, now, events.DefaultLeaseTTL)
	if err != nil || len(batches2) != 1 || len(batches2[0].Events) != 2 {
		t.Fatalf("LeaseNextBatches(ambig): len=%d err=%v", len(batches2), err)
	}
	convID2 := "00000000-0000-4000-8000-000000008805"
	if err := events.BindBatchConversation(vaultDir2, batches2[0].EventIDs(), convID2, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation(ambig): %v", err)
	}

	if _, err := watcher.AckWithOptions(context.Background(), vaultDir2, convID2, watcher.AckOptions{
		DeferIDs: []string{"42"}, Reason: "retry later",
	}, now); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous bare key error on --defer, got %v", err)
	}
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir2, convID2, watcher.AckOptions{
		FailIDs: []string{"42"}, Reason: "bad payload",
	}, now); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous bare key error on --fail, got %v", err)
	}
	stillLeased, _ := events.ListLeasedByConversation(vaultDir2, convID2)
	if len(stillLeased) != 2 {
		t.Fatalf("expected both events still leased after ambiguous --defer/--fail rejection, got %d", len(stillLeased))
	}

	// Mixed-case composite --defer and --fail succeed strictly on the targeted connector only.
	defRes, err := watcher.AckWithOptions(context.Background(), vaultDir2, convID2, watcher.AckOptions{
		DeferIDs: []string{"GitHub:Primary:42"}, Reason: "rate limited",
	}, now)
	if err != nil || defRes.Deferred != 1 {
		t.Fatalf("expected composite --defer to defer 1 event, got res=%+v err=%v", defRes, err)
	}
	failRes, err := watcher.AckWithOptions(context.Background(), vaultDir2, convID2, watcher.AckOptions{
		FailIDs: []string{"JIRA:Primary:42"}, Reason: "parse error",
	}, now)
	if err != nil || failRes.Failed != 1 {
		t.Fatalf("expected composite --fail to fail 1 event, got res=%+v err=%v", failRes, err)
	}
}

func TestGate2Regression_SilentZeroProbeFirstSeenAtDrift(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	tsFile := filepath.Join(t.TempDir(), "ts.txt")
	// Item arrived 48h ago: AFTER FirstSeenAt (96h ago), BEFORE LastSuccessfulPollAt (15m ago).
	_ = os.WriteFile(tsFile, []byte(now.Add(-48*time.Hour).Format(time.RFC3339)), 0o600)

	script := `TS=$(cat ` + tsFile + `)
printf '{"items":[{"id":"msg-never-seen","thread":"th-never","ts":"%s","from":"alice@example.com","subject":"Missed since day 1"}],"next_cursor":"c1"}\n' "$TS"`
	setupCustomJSONMapConnector(t, vaultDir, "fresh-mail", script, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)

	rc, err := connector.Resolve(vaultDir, "fresh-mail")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	neverNonEmptyState := watcher.AccountWatchState{
		Connector:            "fresh-mail",
		Account:              "work",
		FirstSeenAt:          now.Add(-96 * time.Hour).Format(time.RFC3339),
		LastSuccessfulPollAt: now.Add(-15 * time.Minute).Format(time.RFC3339),
		LastNonEmptyPollAt:   "",
		ConsecutiveZeroPolls: 50,
	}

	outDrift := watcher.RunSilentZeroProbe(context.Background(), vaultDir, rc, "work", neverNonEmptyState, false, now)
	if outDrift.Status != "cursor_drift" || outDrift.DriftItemID != "msg-never-seen" {
		t.Fatalf("expected cursor_drift on never-non-empty account with item > FirstSeenAt, got %+v", outDrift)
	}

	// Item predating FirstSeenAt (120h ago) MUST NOT trigger false cursor_drift.
	_ = os.WriteFile(tsFile, []byte(now.Add(-120*time.Hour).Format(time.RFC3339)), 0o600)
	outOld := watcher.RunSilentZeroProbe(context.Background(), vaultDir, rc, "work", neverNonEmptyState, false, now)
	if outOld.Status != "ok" {
		t.Fatalf("expected ok for item predating FirstSeenAt, got %+v", outOld)
	}
}

func TestGate2Regression_ConfiguredPollTargetConfiguredAt(t *testing.T) {
	vaultDir := t.TempDir()
	wantMtime := time.Date(2026, 12, 20, 17, 45, 0, 0, time.UTC)

	setupCustomJSONMapConnector(t, vaultDir, "cfg-mail", `echo '{"items":[]}'`, connector.InstanceConfig{
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	}, nil)
	instPath := filepath.Join(vaultDir, "private", "connectors", "cfg-mail", "instance.json")
	if err := os.Chtimes(instPath, wantMtime, wantMtime); err != nil {
		t.Fatalf("Chtimes(instance.json): %v", err)
	}

	// Custom vault connector WITHOUT instance.json -> ConfiguredAt must be zero.
	setupMockVaultConnector(t, vaultDir, "no-inst-mail", false)

	targets, err := watcher.ListConfiguredPollTargets(vaultDir)
	if err != nil {
		t.Fatalf("ListConfiguredPollTargets: %v", err)
	}
	byKey := make(map[string]watcher.ConfiguredPollTarget, len(targets))
	for _, tgt := range targets {
		byKey[tgt.Connector+":"+tgt.Account] = tgt
	}
	cfgTgt, ok := byKey["cfg-mail:work"]
	if !ok {
		t.Fatalf("missing cfg-mail:work in %+v", targets)
	}
	if !cfgTgt.ConfiguredAt.Equal(wantMtime) {
		t.Fatalf("expected cfg-mail:work ConfiguredAt=%s, got %s", wantMtime, cfgTgt.ConfiguredAt)
	}
	noInstTgt, ok := byKey["no-inst-mail:default"]
	if !ok {
		t.Fatalf("missing no-inst-mail:default in %+v", targets)
	}
	if !noInstTgt.ConfiguredAt.IsZero() {
		t.Fatalf("expected zero ConfiguredAt when instance.json is absent, got %s", noInstTgt.ConfiguredAt)
	}
}

func TestGate2Regression_ColonBearingBareIDAmbiguity(t *testing.T) {
	now := time.Date(2026, 12, 20, 19, 45, 0, 0, time.UTC)

	seedColliding := func(t *testing.T) (string, string) {
		t.Helper()
		vaultDir := t.TempDir()
		_, _, err := events.EnqueueBatchNoWake(vaultDir, []events.Event{
			{
				Source: "connector:github", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "GH URN 42", Prompt: "GH URN 42",
				Metadata: map[string]string{
					"requires_ack": "1", "connector": "github", "account": "Primary",
					"item_id": "urn:uuid:42", "item_key": "urn:uuid:42", "thread_key": "urn:uuid:42",
				},
			},
			{
				Source: "connector:jira", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "Jira URN 42", Prompt: "Jira URN 42",
				Metadata: map[string]string{
					"requires_ack": "1", "connector": "jira", "account": "Primary",
					"item_id": "urn:uuid:42", "item_key": "urn:uuid:42", "thread_key": "urn:uuid:42",
				},
			},
		}, now)
		if err != nil {
			t.Fatalf("EnqueueBatchNoWake: %v", err)
		}
		batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
		if err != nil || len(batches) != 1 || len(batches[0].Events) != 2 {
			t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
		}
		convID := "00000000-0000-4000-8000-000000008810"
		if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
			t.Fatalf("BindBatchConversation: %v", err)
		}
		return vaultDir, convID
	}

	vaultDir, convID := seedColliding(t)

	// Bare colon-bearing ID "urn:uuid:42" colliding across github + jira MUST be rejected on --item, --defer, and --fail.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"urn:uuid:42"}, Disposition: "noise", Reason: "duplicate",
	}, now); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous error for colon-bearing bare ID on --item, got %v", err)
	}
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		DeferIDs: []string{"urn:uuid:42"}, Reason: "retry later",
	}, now); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous error for colon-bearing bare ID on --defer, got %v", err)
	}
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		FailIDs: []string{"urn:uuid:42"}, Reason: "bad payload",
	}, now); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous error for colon-bearing bare ID on --fail, got %v", err)
	}

	leased, _ := events.ListLeasedByConversation(vaultDir, convID)
	if len(leased) != 2 {
		t.Fatalf("expected both events still leased after ambiguous rejections, got %d", len(leased))
	}
	for _, ev := range leased {
		if ev.Metadata["acked"] == "1" || ev.AttemptCount != 0 {
			t.Fatalf("expected zero mutation on rejected ambiguous calls, got %+v", ev)
		}
	}

	// Qualified composite key "github:primary:urn:uuid:42" MUST succeed on --item without touching jira.
	ackRes, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		ItemIDs: []string{"github:primary:urn:uuid:42"}, Disposition: "fyi", Reason: "triaged",
	}, now)
	if err != nil || ackRes.Acked != 1 {
		t.Fatalf("expected qualified github:primary:urn:uuid:42 --item ack=1, got res=%+v err=%v", ackRes, err)
	}
	leased, _ = events.ListLeasedByConversation(vaultDir, convID)
	ackedByConn := map[string]string{}
	for _, ev := range leased {
		ackedByConn[ev.Metadata["connector"]] = ev.Metadata["acked"]
	}
	if ackedByConn["github"] != "1" || ackedByConn["jira"] == "1" {
		t.Fatalf("expected only github acked, got %+v", ackedByConn)
	}

	// Fresh pair: qualified composite keys succeed on --defer and --fail strictly for their targeted connector.
	vaultDir2, convID2 := seedColliding(t)
	defRes, err := watcher.AckWithOptions(context.Background(), vaultDir2, convID2, watcher.AckOptions{
		DeferIDs: []string{"github:primary:urn:uuid:42"}, Reason: "rate limited",
	}, now)
	if err != nil || defRes.Deferred != 1 {
		t.Fatalf("expected qualified github:primary:urn:uuid:42 --defer=1, got res=%+v err=%v", defRes, err)
	}
	failRes, err := watcher.AckWithOptions(context.Background(), vaultDir2, convID2, watcher.AckOptions{
		FailIDs: []string{"JIRA:Primary:urn:uuid:42"}, Reason: "parse failure",
	}, now)
	if err != nil || failRes.Failed != 1 {
		t.Fatalf("expected qualified JIRA:Primary:urn:uuid:42 --fail=1, got res=%+v err=%v", failRes, err)
	}
}

func TestGate2Regression_AtomicPreValidationBeforeDeferAndFail(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 20, 19, 50, 0, 0, time.UTC)

	_, _, err := events.EnqueueBatchNoWake(vaultDir, []events.Event{
		{
			Source: "connector:github", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "Normal PR", Prompt: "Normal PR",
			Metadata: map[string]string{
				"requires_ack": "1", "connector": "github", "account": "primary",
				"item_id": "item-defer", "item_key": "item-defer", "thread_key": "th-defer",
			},
		},
		{
			Source: "connector:github", ScopeKey: "watch:triage", MaxAttempts: 3, Title: "Security Alert", Prompt: "Security Alert",
			Metadata: map[string]string{
				"requires_ack": "1", "connector": "github", "account": "primary",
				"item_id": "item-p0", "item_key": "item-p0", "thread_key": "th-p0",
				"signal_flags": "security_alert",
			},
		},
	}, now)
	if err != nil {
		t.Fatalf("EnqueueBatchNoWake: %v", err)
	}
	batches, _, err := events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 2 {
		t.Fatalf("LeaseNextBatches: len=%d err=%v", len(batches), err)
	}
	convID := "00000000-0000-4000-8000-000000008811"
	if err := events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	assertBothUntouched := func(label string) {
		t.Helper()
		leased, _ := events.ListLeasedByConversation(vaultDir, convID)
		if len(leased) != 2 {
			t.Fatalf("%s: expected 2 leased events (zero partial mutation), got %d", label, len(leased))
		}
		for _, ev := range leased {
			if ev.Status != events.StatusLeased || ev.AttemptCount != 0 || ev.Metadata["acked"] == "1" {
				t.Fatalf("%s: unexpected partial mutation on %+v", label, ev)
			}
		}
	}

	// 1. Combined --defer + invalid --disposition=noise on P0 item MUST fail with zero partial defer.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		DeferIDs:    []string{"github:primary:item-defer"},
		ItemIDs:     []string{"github:primary:item-p0"},
		Disposition: "noise",
		Reason:      "ignore",
	}, now); err == nil || !strings.Contains(err.Error(), "P0-flagged") {
		t.Fatalf("expected P0-flagged rejection on combined --defer + --item, got %v", err)
	}
	assertBothUntouched("defer+P0-noise")

	// 2. Combined --fail + invalid --disposition=noise on P0 item MUST fail with zero partial fail/AttemptCount++.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		FailIDs:     []string{"github:primary:item-defer"},
		ItemIDs:     []string{"github:primary:item-p0"},
		Disposition: "noise",
		Reason:      "ignore",
	}, now); err == nil || !strings.Contains(err.Error(), "P0-flagged") {
		t.Fatalf("expected P0-flagged rejection on combined --fail + --item, got %v", err)
	}
	assertBothUntouched("fail+P0-noise")

	// 3. Combined --defer + missing --disposition MUST fail with zero partial defer.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		DeferIDs: []string{"github:primary:item-defer"},
		ItemIDs:  []string{"github:primary:item-p0"},
	}, now); err == nil || !strings.Contains(err.Error(), "--disposition") {
		t.Fatalf("expected --disposition rejection on combined --defer + --item, got %v", err)
	}
	assertBothUntouched("defer+missing-disposition")

	// 4. Combined --defer + forbidden --all on multi-item batch MUST fail with zero partial defer.
	if _, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		DeferIDs:    []string{"github:primary:item-defer"},
		All:         true,
		Disposition: "fyi",
		Reason:      "done",
	}, now); err == nil || !strings.Contains(err.Error(), "--all is forbidden") {
		t.Fatalf("expected --all forbidden rejection on combined --defer + --all, got %v", err)
	}
	assertBothUntouched("defer+all-forbidden")

	// 5. Valid combined --defer + --item (--disposition=fyi) succeeds atomically for both targets.
	res, err := watcher.AckWithOptions(context.Background(), vaultDir, convID, watcher.AckOptions{
		DeferIDs:    []string{"github:primary:item-defer"},
		ItemIDs:     []string{"github:primary:item-p0"},
		Disposition: "fyi",
		Reason:      "triaged alert; deferring PR",
	}, now)
	if err != nil || res.Deferred != 1 || res.Acked != 1 {
		t.Fatalf("expected valid combined call Deferred=1 Acked=1, got res=%+v err=%v", res, err)
	}
	pending, _ := events.List(vaultDir, "pending", false, 0)
	if len(pending) != 1 || pending[0].Metadata["item_id"] != "item-defer" {
		t.Fatalf("expected item-defer moved to pending, got %+v", pending)
	}
	st, _ := watcher.LoadState(context.Background(), vaultDir)
	ackedIDs := st.Accounts["github:primary"].AckedItemIDs
	if len(ackedIDs) != 1 || ackedIDs[0] != "item-p0" {
		t.Fatalf("expected only item-p0 in AckedItemIDs, got %+v", ackedIDs)
	}
}

package watcher

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/store"
)

func TestPhase2ACooldownLadderAndRateLimit(t *testing.T) {
	if ComputeCooldown("rate_limited", 1) != 15*time.Minute ||
		ComputeCooldown("rate_limited", 2) != 30*time.Minute ||
		ComputeCooldown("rate_limited", 3) != 60*time.Minute ||
		ComputeCooldown("rate_limited", 9) != 60*time.Minute {
		t.Fatalf("unexpected rate_limited ladder")
	}
	if ComputeCooldown("auth_expired", 1) != 30*time.Minute || ComputeCooldown("auth_expired", 5) != 60*time.Minute {
		t.Fatalf("unexpected auth_expired ladder")
	}
	if ComputeCooldown("transient", 1) != 2*time.Minute || ComputeCooldown("transient", 4) != 30*time.Minute {
		t.Fatalf("unexpected transient ladder")
	}

	vaultDir := t.TempDir()
	binDir := t.TempDir()
	callsFile := filepath.Join(t.TempDir(), "calls.txt")
	ghPath := filepath.Join(binDir, "gh")
	script := `#!/bin/sh
echo x >> ` + callsFile + `
if [ "$1" = "api" ]; then
  echo "HTTP 403: You have exceeded a secondary rate limit" >&2
  exit 1
fi
echo "HTTP 429: too many requests" >&2
exit 1
`
	if err := os.WriteFile(ghPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Built-in github stays dormant before instance.json is written.
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	dormant, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if err != nil || len(dormant.Results) != 0 {
		t.Fatalf("expected dormant builtin github skipped, got %+v err=%v", dormant, err)
	}

	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  1,
		Connector:      "github",
		DefaultAccount: "default",
		Accounts:       map[string]connector.AccountInstance{"default": {}},
	}); err != nil {
		t.Fatal(err)
	}

	sum1, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if err != nil || len(sum1.Results) != 1 || sum1.Results[0].ErrorCode != "rate_limited" {
		t.Fatalf("expected rate_limited on 403/429, got %+v err=%v", sum1, err)
	}
	st, err := LoadState(context.Background(), vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	acc := st.Accounts["github:default"]
	if acc.AuthNoticeActive || acc.ConsecutiveRateLimit != 1 || acc.CooldownCode != "rate_limited" {
		t.Fatalf("unexpected rate-limited account state: %+v", acc)
	}
	if acc.CooldownUntil != now.Add(15*time.Minute).Format(time.RFC3339) {
		t.Fatalf("expected 15m cooldown, got %s", acc.CooldownUntil)
	}

	// Poll at now+5m is skipped by cooldown (no new gh calls).
	callsBefore, _ := os.ReadFile(callsFile)
	sum2, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(5 * time.Minute)})
	if err != nil || !strings.HasPrefix(sum2.Results[0].Status, "cooldown (rate_limited") {
		t.Fatalf("expected cooldown skip, got %+v err=%v", sum2, err)
	}
	callsAfter, _ := os.ReadFile(callsFile)
	if len(callsAfter) != len(callsBefore) {
		t.Fatalf("expected 0 subprocess calls during cooldown")
	}

	// Poll at now+16m executes again and escalates to 30m.
	_, err = RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(16 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	st, _ = LoadState(context.Background(), vaultDir)
	acc = st.Accounts["github:default"]
	if acc.ConsecutiveRateLimit != 2 || acc.CooldownUntil != now.Add(16*time.Minute+30*time.Minute).Format(time.RFC3339) {
		t.Fatalf("expected escalated 30m cooldown, got %+v", acc)
	}
}

func TestPhase2AMultiViewIsolationTruncationExcludeAndAudit(t *testing.T) {
	vaultDir := t.TempDir()
	binDir := t.TempDir()
	stateFile := filepath.Join(t.TempDir(), "ci_state.txt")
	_ = os.WriteFile(stateFile, []byte("PENDING"), 0o600)
	longKey := "org/" + strings.Repeat("a", 130) + "/issues/1"
	ghPath := filepath.Join(binDir, "gh")
	script := `#!/bin/sh
if [ "$1" = "search" ] && [ "$2" = "prs" ]; then
  echo "HTTP 429 rate limit exceeded" >&2
  exit 1
fi
if [ "$1" = "api" ] && [ "$2" = "graphql" ]; then
  ST=$(cat ` + stateFile + `)
  printf '{"data":{"search":{"nodes":[{},{"url":"https://github.com/org/repo/pull/9","title":"Keep me","updatedAt":"2026-12-16T03:00:00Z","author":{"login":"alice"},"statusCheckRollup":{"state":"%s"}},{"url":"https://github.com/org/repo/pull/10","title":"Dependabot noise","updatedAt":"2026-12-16T03:00:00Z","author":{"login":"dependabot"},"statusCheckRollup":{"state":"SUCCESS"}}]}}}' "$ST"
  exit 0
fi
if [ "$1" = "search" ] && [ "$2" = "issues" ]; then
  printf '[{"url":"https://github.com/` + longKey + `","title":"Too long","updatedAt":"2026-12-16T03:00:00Z","author":{"login":"bob"}}]'
  exit 0
fi
echo "[]"
`
	if err := os.WriteFile(ghPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("watcher:\n  exclude_patterns:\n    - dependabot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  1,
		Connector:      "github",
		DefaultAccount: "default",
		Accounts:       map[string]connector.AccountInstance{"default": {}},
	}); err != nil {
		t.Fatal(err)
	}

	// Seed prior PollCursor & LastPollHash to verify degraded poll preserves them.
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	if err := store.With(context.Background(), store.RankWatcher, stateLockPath(vaultDir), func(_ context.Context) error {
		return saveStateUnlocked(vaultDir, State{
			SchemaVersion: StateSchemaVersion,
			Accounts: map[string]AccountWatchState{
				"github:default": {
					Connector:    "github",
					Account:      "default",
					PollCursor:   "keep-cursor",
					LastPollHash: "keep-hash",
				},
			},
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Seed an old (>7d) audit row to verify pruning.
	oldAudit := PollAuditEntry{Timestamp: now.Add(-10 * 24 * time.Hour).Format(time.RFC3339), Connector: "github", Account: "default", Status: "ok"}
	if err := store.With(context.Background(), store.RankWatcher, stateLockPath(vaultDir), func(_ context.Context) error {
		return appendPollAuditUnlocked(vaultDir, []PollAuditEntry{oldAudit}, now.Add(-10*24*time.Hour))
	}); err != nil {
		t.Fatal(err)
	}

	sum, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if err != nil {
		t.Fatalf("RunPrecheck: %v", err)
	}
	if len(sum.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(sum.Results))
	}
	res := sum.Results[0]
	if res.Status != "degraded" || !res.PartialFailure || !res.Truncated || res.ExcludedItems != 1 || res.LongThreadKeys != 1 {
		t.Fatalf("unexpected degraded result: %+v", res)
	}
	if res.DegradedScopes["poll_reviews"] == "" || res.DegradedScopes["long_thread_key"] == "" {
		t.Fatalf("expected poll_reviews and long_thread_key degraded scopes, got %+v", res.DegradedScopes)
	}
	if !strings.HasPrefix(res.TruncatedBanner, "[TRUNCATED:") {
		t.Fatalf("expected [TRUNCATED: banner, got %q", res.TruncatedBanner)
	}
	if len(res.EnqueuedItems) != 1 {
		t.Fatalf("expected 1 enqueued item (dependabot excluded, long key skipped), got %+v", res.EnqueuedItems)
	}

	// Verify metadata propagated to event.
	evs, err := events.List(vaultDir, "", false, 20)
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 event, got len=%d err=%v", len(evs), err)
	}
	if evs[0].Metadata["view"] != "poll_authored_prs" || evs[0].Metadata["meta_ci_state"] != "PENDING" {
		t.Fatalf("unexpected event metadata: %+v", evs[0].Metadata)
	}

	// Verify cursor/hash preserved, scope cooldown set, banner collected, snapshot persisted, audit pruned.
	st, _ := LoadState(context.Background(), vaultDir)
	acc := st.Accounts["github:default"]
	if acc.PollCursor != "keep-cursor" || acc.LastPollHash != "keep-hash" {
		t.Fatalf("expected degraded poll to preserve cursor/hash, got cursor=%q hash=%q", acc.PollCursor, acc.LastPollHash)
	}
	if _, ok := acc.ScopeCooldowns["poll_reviews"]; !ok {
		t.Fatalf("expected ScopeCooldowns[poll_reviews] set")
	}
	if banners := CollectTruncationBanners(vaultDir); len(banners) != 1 || !strings.Contains(banners[0], "github:default") {
		t.Fatalf("unexpected truncation banners: %v", banners)
	}
	snaps, _ := os.ReadDir(snapshotsDir(vaultDir))
	if len(snaps) != 1 {
		t.Fatalf("expected 1 persisted snapshot, got %d", len(snaps))
	}
	auditRows, err := ReadPollAudit(context.Background(), vaultDir, 50, now)
	if err != nil || len(auditRows) != 1 || auditRows[0].Status != "degraded" || auditRows[0].ExcludedItems != 1 {
		t.Fatalf("expected 1 recent audit row (old pruned), got %+v err=%v", auditRows, err)
	}

	// Ack PENDING item, verify CI PENDING->FAILURE transition emits fresh item past AckedItemIDs.
	firstID := res.EnqueuedItems[0]
	if err := store.With(context.Background(), store.RankWatcher, stateLockPath(vaultDir), func(_ context.Context) error {
		s, lErr := loadStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		a := s.Accounts["github:default"]
		a.AckedItemIDs = append(a.AckedItemIDs, firstID)
		s.Accounts["github:default"] = a
		return saveStateUnlocked(vaultDir, s)
	}); err != nil {
		t.Fatal(err)
	}
	sumSame, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(time.Minute)})
	if err != nil || len(sumSame.Results[0].EnqueuedItems) != 0 {
		t.Fatalf("expected acked PENDING item deduped, got %+v err=%v", sumSame, err)
	}
	_ = os.WriteFile(stateFile, []byte("FAILURE"), 0o600)
	sumFail, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(2 * time.Minute)})
	if err != nil || len(sumFail.Results[0].EnqueuedItems) != 1 || sumFail.Results[0].EnqueuedItems[0] == firstID {
		t.Fatalf("expected FAILURE transition to bypass AckedItemIDs, got %+v err=%v", sumFail, err)
	}
}

func TestPhase2ARoomPriorityAndWatermarks(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	pinned := map[string]bool{"r-pin": true}
	rooms := []RoomMetadata{
		{RoomID: "r-dm", IsDM: true, LastActiveAt: "2026-12-16T11:00:00Z"},
		{RoomID: "r-small", MemberCount: 4, LastActiveAt: "2026-12-16T10:00:00Z"},
		{RoomID: "r-pin", MemberCount: 300, LastActiveAt: "2026-12-16T10:00:00Z"},
		{RoomID: "r-star", Starred: true, MemberCount: 50, LastActiveAt: "2026-10-01T00:00:00Z"},
		{RoomID: "r-recent", MemberCount: 20, LastActiveAt: "2026-12-10T00:00:00Z"},
		{RoomID: "r-bcast", MemberCount: 250, LastActiveAt: "2026-12-16T11:00:00Z"},
		{RoomID: "r-muted", IsDM: true, Pinned: true, Muted: true, LastActiveAt: "2026-12-16T11:59:00Z"},
	}
	prev := map[string]RoomWatermark{
		"r-dm":    {RoomID: "r-dm", Tier: RoomTierP0, LastActiveAt: "2026-12-16T11:00:00Z"},    // unchanged -> skip
		"r-small": {RoomID: "r-small", Tier: RoomTierP0, LastActiveAt: "2026-12-16T09:00:00Z"}, // newer -> poll
	}
	due, tiers := FilterRoomsToPoll(rooms, pinned, prev, now)
	wantTiers := map[string]string{
		"r-dm": RoomTierP0, "r-small": RoomTierP0, "r-pin": RoomTierP0,
		"r-star": RoomTierP1, "r-recent": RoomTierP1,
		"r-bcast": RoomTierP2, "r-muted": RoomTierP3,
	}
	for id, want := range wantTiers {
		if tiers[id] != want {
			t.Errorf("tier[%s] = %s, want %s", id, tiers[id], want)
		}
	}
	dueSet := map[string]bool{}
	for _, r := range due {
		dueSet[r.RoomID] = true
	}
	if dueSet["r-dm"] || dueSet["r-muted"] {
		t.Fatalf("expected unchanged r-dm and muted r-muted skipped, got due=%+v", due)
	}
	if !dueSet["r-small"] || !dueSet["r-pin"] {
		t.Fatalf("expected r-small and r-pin due, got due=%+v", due)
	}

	vaultDir := t.TempDir()
	ws := RoomWatermarkStore{Accounts: map[string]map[string]RoomWatermark{"gchat:default": prev}}
	if err := SaveRoomWatermarks(context.Background(), vaultDir, ws); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRoomWatermarks(context.Background(), vaultDir)
	if err != nil || loaded.Accounts["gchat:default"]["r-dm"].LastActiveAt != "2026-12-16T11:00:00Z" {
		t.Fatalf("round-trip failed: %+v err=%v", loaded, err)
	}
}

func TestDynamicRoomDiscoveryFourRefinementsAndBudget(t *testing.T) {
	now := time.Date(2026, 12, 20, 23, 0, 0, 0, time.UTC)
	explicitMD := strings.Join([]string{
		`Avoid: connector:gchat room:"legacy-team"`,
		`Avoid: connector:gchat space:spaces/TEST_explicit_muted`,
	}, "\n")
	rules := ParseStructuredPrecheckRules(explicitMD, "")
	enabled := true
	acc := connector.AccountInstance{
		Enabled:           &enabled,
		WatchSpaces:       []string{"spaces/TEST_pinned_big", "spaces/TEST_bridge_dm"},
		ExcludeSpaces:     []string{"spaces/TEST_excluded_id"},
		MaxRoomsPerPoll:   4,
		WarRoomMaxMembers: 30,
	}
	bridgeDests := map[string]bool{"spaces/TEST_bridge_dm": true}
	opts := buildRoomDiscoveryOptions("gchat", acc, rules, bridgeDests)

	rooms := []RoomMetadata{
		// Bridge destination -> MUST stay P3 even though listed in WatchSpaces.
		{RoomID: "spaces/TEST_bridge_dm", SpaceType: "DIRECT_MESSAGE", MemberCount: 2, LastActiveAt: now.Add(-1 * time.Minute).Format(time.RFC3339)},
		// 1-member bot DM -> P3.
		{RoomID: "spaces/TEST_bot_dm", SpaceType: "DIRECT_MESSAGE", MemberCount: 1, LastActiveAt: now.Add(-2 * time.Minute).Format(time.RFC3339)},
		// 2-member human DM -> P0.
		{RoomID: "spaces/TEST_human_dm", SpaceType: "DIRECT_MESSAGE", MemberCount: 2, LastActiveAt: now.Add(-5 * time.Minute).Format(time.RFC3339)},
		// Ad-hoc incident War Room (16 members) -> P0.
		{RoomID: "spaces/TEST_war_room", Name: "Incident Checkout Latency", SpaceType: "SPACE", MemberCount: 16, LastActiveAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
		// Small old-team room matching explicit.md room:"legacy-team" -> P3 (0 RPCs).
		{RoomID: "spaces/TEST_legacy_small", Name: "Legacy-Team RFCs", SpaceType: "SPACE", MemberCount: 4, LastActiveAt: now.Add(-3 * time.Minute).Format(time.RFC3339)},
		// Large GROUP_CHAT (66 members) -> P1 (not P0).
		{RoomID: "spaces/TEST_big_group", Name: "Org Sync", SpaceType: "GROUP_CHAT", MemberCount: 66, LastActiveAt: now.Add(-15 * time.Minute).Format(time.RFC3339)},
		// Mid-sized announcement room (63 members) -> P2 (skipped).
		{RoomID: "spaces/TEST_announce_mid", Name: "Announce: Product Dogfood", SpaceType: "SPACE", MemberCount: 63, LastActiveAt: now.Add(-4 * time.Minute).Format(time.RFC3339)},
		// Giant broadcast room (5000 members) -> P2 (skipped).
		{RoomID: "spaces/TEST_giant_bcast", Name: "Company Chatter", SpaceType: "SPACE", MemberCount: 5000, LastActiveAt: now.Add(-1 * time.Minute).Format(time.RFC3339)},
		// Explicitly pinned large room -> P0 pinned (highest priority).
		{RoomID: "spaces/TEST_pinned_big", Name: "Core Team Room", SpaceType: "SPACE", MemberCount: 250, LastActiveAt: now.Add(-20 * time.Minute).Format(time.RFC3339)},
		// Unchanged war room matching prev watermark -> skipped (0 RPCs).
		{RoomID: "spaces/TEST_war_unchanged", Name: "Settled Incident", SpaceType: "SPACE", MemberCount: 8, LastActiveAt: now.Add(-1 * time.Hour).Format(time.RFC3339)},
		// Dormant unseen unpinned room (>48h bootstrap lookback) -> skipped on cold start.
		{RoomID: "spaces/TEST_old_unseen", Name: "Old Project", SpaceType: "SPACE", MemberCount: 6, LastActiveAt: now.Add(-96 * time.Hour).Format(time.RFC3339)},
		// Explicitly muted via explicit.md space: and ExcludeSpaces -> P3.
		{RoomID: "spaces/TEST_explicit_muted", Name: "Noisy", SpaceType: "SPACE", MemberCount: 5, LastActiveAt: now.Add(-1 * time.Minute).Format(time.RFC3339)},
		{RoomID: "spaces/TEST_excluded_id", Name: "Muted", SpaceType: "SPACE", MemberCount: 5, LastActiveAt: now.Add(-1 * time.Minute).Format(time.RFC3339)},
	}
	prev := map[string]RoomWatermark{
		"spaces/TEST_war_unchanged": {RoomID: "spaces/TEST_war_unchanged", Tier: RoomTierP0, LastActiveAt: now.Add(-1 * time.Hour).Format(time.RFC3339)},
	}

	due, tiers := SelectDiscoveredRoomsForPoll(rooms, opts, prev, now)
	wantTiers := map[string]string{
		"spaces/TEST_bridge_dm":      RoomTierP3,
		"spaces/TEST_bot_dm":         RoomTierP3,
		"spaces/TEST_human_dm":       RoomTierP0,
		"spaces/TEST_war_room":       RoomTierP0,
		"spaces/TEST_legacy_small":   RoomTierP3,
		"spaces/TEST_big_group":      RoomTierP1,
		"spaces/TEST_announce_mid":   RoomTierP2,
		"spaces/TEST_giant_bcast":    RoomTierP2,
		"spaces/TEST_pinned_big":     RoomTierP0,
		"spaces/TEST_explicit_muted": RoomTierP3,
		"spaces/TEST_excluded_id":    RoomTierP3,
	}
	for id, want := range wantTiers {
		if tiers[id] != want {
			t.Errorf("tier[%s] = %s, want %s", id, tiers[id], want)
		}
	}

	// Expected strict priority order (capped at 4): pinned-big (P0 pinned) -> human-dm (P0) -> war-room (P0) -> big-group (P1).
	wantOrder := []string{"spaces/TEST_pinned_big", "spaces/TEST_human_dm", "spaces/TEST_war_room", "spaces/TEST_big_group"}
	if len(due) != len(wantOrder) {
		t.Fatalf("expected %d due rooms, got %d: %+v", len(wantOrder), len(due), due)
	}
	for i, w := range wantOrder {
		if due[i].RoomID != w {
			t.Errorf("due[%d] = %s, want %s", i, due[i].RoomID, w)
		}
	}

	// Verify ParseDiscoveredSpacesJSON handles real chat array format cleanly.
	rawJSON := `[{"name":"spaces/TEST_abc","display_name":"War Room Alpha","space_type":"SPACE","membership_count":12,"last_active_time":"2026-12-20T22:55:00Z"},{"name":"spaces/TEST_dm1","space_type":"DIRECT_MESSAGE","membership_count":2,"last_active_time":"2026-12-20T22:59:00Z"}]`
	parsed, err := connector.ParseDiscoveredSpacesJSON([]byte(rawJSON))
	if err != nil || len(parsed) != 2 || parsed[0].RoomID != "spaces/TEST_abc" || parsed[0].MemberCount != 12 || parsed[1].SpaceType != "DIRECT_MESSAGE" {
		t.Fatalf("ParseDiscoveredSpacesJSON unexpected: parsed=%+v err=%v", parsed, err)
	}
}

package needsme

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/proactive"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func TestLoadCountsEmptyVaultLockFree(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	c := LoadCounts(vaultDir, now)
	if c.N != 0 || c.Tone != "ok" || c.Subtitle != "All clear" {
		t.Fatalf("unexpected empty counts: %+v", c)
	}
	// Must not create any lock files or memory subdirectories on empty vault.
	if _, err := os.Stat(filepath.Join(vaultDir, "memory")); !os.IsNotExist(err) {
		t.Fatalf("expected lock-free fast path not to create memory dir, err=%v", err)
	}
}

func TestListReadOnlyNoDiskWritesAndR31Restage(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Send status update",
		Command:    "hq status",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Force ExpiresAt into the past without going through ExpireStaleProposals.
	propPath := filepath.Join(vaultDir, "memory", "pending", prop.ID+".json")
	prop.ExpiresAt = now.Add(-1 * time.Hour).Format(time.RFC3339)
	if err := store.WriteJSONAtomic(propPath, prop, 0o600); err != nil {
		t.Fatal(err)
	}

	active, newlyExp, err := approvals.ListReadOnly(vaultDir, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 0 || len(newlyExp) != 1 || newlyExp[0].ID != prop.ID {
		t.Fatalf("expected 0 active, 1 newly expired; got %d / %d", len(active), len(newlyExp))
	}
	// File must still exist and interventions.jsonl must not have been written.
	if _, err := os.Stat(propPath); err != nil {
		t.Fatalf("ListReadOnly mutated pending file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "interventions.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("ListReadOnly created interventions.jsonl: %v", err)
	}

	// LoadView must surface it in TimedOut with K=1 and N=0 (tone=warn, not "All clear").
	view, err := LoadView(vaultDir, now, ViewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if view.Counts.K != 1 || view.Counts.N != 0 || view.Counts.Tone != "warn" || view.Counts.Subtitle != "Nothing waiting · 1 timed out" {
		t.Fatalf("unexpected timed-out counts: %+v", view.Counts)
	}
	// R3-1: RestageExpiredProposal must flush newlyExpired before reading interventions.
	fresh, err := approvals.RestageExpiredProposal(vaultDir, prop.ID, now)
	if err != nil {
		t.Fatalf("expected R3-1 restage to succeed immediately: %v", err)
	}
	summary, err := approvals.SummarizeInterventions(vaultDir, []approvals.Proposal{fresh}, nil, 7*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	age := approvalAges(summary.RestageHistory, []approvals.Proposal{fresh}, now)[fresh.ID]
	if !age.Restaged || age.Original != prop.CreatedAt || age.Comparison != "payload unchanged" {
		t.Fatalf("restaged: %+v", age)
	}
	changed := fresh
	changed.Command = "hq help"
	age = approvalAges(summary.RestageHistory, []approvals.Proposal{changed}, now)[fresh.ID]
	if age.Comparison != "inputs changed since original" {
		t.Fatalf("changed: %+v", age)
	}
	if fresh.Metadata["restagedFrom"] != prop.ID {
		t.Fatalf("expected restagedFrom=%s, got %q", prop.ID, fresh.Metadata["restagedFrom"])
	}
}

func TestClassifyConservationSignIsolationAndCountActivePrepared(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	prop1, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Post rollout note",
		Command:    "hq status",
	})
	if err != nil {
		t.Fatal(err)
	}
	prop2, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action",
		Summary:    "Second rollout note",
		Command:    "hq doctor",
	})
	if err != nil {
		t.Fatal(err)
	}

	items := []outbox.OutboxItem{
		{ID: "it-silent", Tier: outbox.TierSilentLedger, Status: outbox.StatusDelivered, PrepCompleted: true, Title: "Silent", Summary: "s", CreatedAt: now.Add(-1 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-1 * time.Hour).Format(time.RFC3339)},
		{ID: "it-fyi", Tier: outbox.TierBriefRollup, Status: outbox.StatusPending, PrepCompleted: true, BriefRelPath: "memory/outbox/briefs/it-fyi.html", Title: "Digest", Summary: "s", CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)},
		{ID: "it-ask", Tier: outbox.TierInterrupt, Status: outbox.StatusPending, PrepCompleted: true, Title: "Need approval", Summary: "s", WhyNow: "You own this (precheck: direct_ask, vip_sender)", SignalFlags: []string{"direct_ask", "unknown_flag"}, CreatedAt: now.Add(-1 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-1 * time.Hour).Format(time.RFC3339)},
		{ID: "it-stale", Tier: outbox.TierInterrupt, Status: outbox.StatusPending, Tainted: true, PrepCompleted: true, Title: "Old ask", Summary: "s", CreatedAt: now.Add(-80 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-1 * time.Minute).Format(time.RFC3339)},
		{ID: "it-ack", Tier: outbox.TierInterrupt, Status: outbox.StatusPending, SourceSkill: "pulse", Title: "Ack only", Summary: "s", Decisions: []outbox.DecisionOption{{ID: "ok", Label: "Got it", Kind: outbox.ActionDismissHandled}}, CreatedAt: now.Add(-30 * time.Minute).Format(time.RFC3339), UpdatedAt: now.Add(-30 * time.Minute).Format(time.RFC3339)},
		{ID: "it-d6", Tier: outbox.TierInterrupt, Status: outbox.StatusDelivered, SourceSkill: "pulse", Detector: "D6:proposal_ttl", IncidentKey: "pulse:proposal:" + prop1.ID, ProposalIDs: []string{prop1.ID}, Title: "Expiring", Summary: "s", CreatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339), UpdatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
		{ID: "it-pulse-prop", Tier: outbox.TierInterrupt, Status: outbox.StatusPending, SourceSkill: "pulse", ProposalIDs: []string{prop2.ID}, Title: "Pulse prop", Summary: "s", CreatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339), UpdatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
		{ID: "it-multi-donor", Tier: outbox.TierBriefRollup, Status: outbox.StatusPending, SourceSkill: "inbox-triage", Tainted: true, PrepCompleted: true, ProposalIDs: []string{prop1.ID, prop2.ID}, Title: "Two drafts", Summary: "s", CreatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339), UpdatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339)},
		{ID: "it-unknown-ref", Tier: outbox.TierInterrupt, Status: outbox.StatusPending, ProposalIDs: []string{"prop-9999-deadbe"}, Title: "Missing ref", Summary: "s", CreatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339), UpdatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339)},
		{ID: "it-closed", Tier: outbox.TierInterrupt, Status: outbox.StatusExpired, AutoClosedAt: now.Add(-5 * time.Minute).Format(time.RFC3339), Title: "Closed", Summary: "s", CreatedAt: now.Add(-10 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339)},
		{ID: "it-moot-tainted", Tier: outbox.TierInterrupt, Status: outbox.StatusPending, Tainted: true, PrepCompleted: true, RelevantUntil: now.Add(-1 * time.Hour).Format(time.RFC3339), Title: "Uncorroborated moot", Summary: "s", CreatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), UpdatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339)},
	}
	if err := outbox.WithOutboxLock(vaultDir, func() error {
		return outbox.SaveCanonicalUnlocked(vaultDir, items)
	}); err != nil {
		t.Fatal(err)
	}

	view, err := LoadView(vaultDir, now, ViewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Conservation invariant (PR-5 + M8).
	hiddenSum := 0
	for _, v := range view.Hidden {
		hiddenSum += v
	}
	if view.NonClosedCount != view.RenderedItemCount+hiddenSum {
		t.Fatalf("conservation violated: nonClosed=%d rendered=%d hidden=%d (%v)", view.NonClosedCount, view.RenderedItemCount, hiddenSum, view.Hidden)
	}
	for _, cl := range view.Classified {
		if cl.Result.Disposition == outbox.DispAbsorbed && !view.ClassifyCtx.RenderedAbsorbKeys[cl.Result.AbsorbKey] {
			t.Fatalf("item %s absorbed into unrendered key %q", cl.Item.ID, cl.Result.AbsorbKey)
		}
	}
	// Multi-proposal donor produces 1 group with 2 rows (S=2).
	if view.Counts.S != 2 || len(view.SignGroups) != 1 || !view.SignGroups[0].IsMulti || len(view.SignGroups[0].Rows) != 2 {
		t.Fatalf("expected 1 multi SignGroup with 2 rows, got S=%d groups=%d", view.Counts.S, len(view.SignGroups))
	}
	// SIGN isolation: strictly sign|nav classes.
	for _, g := range view.SignGroups {
		for _, r := range g.Rows {
			for _, a := range r.Actions {
				if a.Class != "sign" && a.Class != "nav" {
					t.Fatalf("SIGN card %s emitted forbidden action class %q (%s)", r.ID, a.Class, a.Verb)
				}
			}
		}
	}
	// M5/M6: it-stale used immutable CreatedAt (-80h) despite UpdatedAt (-1m) -> Stale; it-moot-tainted stays Ask with MootHint.
	if view.Counts.A != 2 || view.Counts.Stale != 1 {
		t.Fatalf("expected A=2 (it-ask, it-moot-tainted) Stale=1, got A=%d Stale=%d", view.Counts.A, view.Counts.Stale)
	}
	if view.Counts.Briefings != 1 || view.Counts.Notices != 1 || view.Counts.L != 2 {
		t.Fatalf("expected L=2 (1 briefing, 1 notice), got %+v", view.Counts)
	}
	if view.ClearedToday.Auto != 1 || view.ClearedToday.ByYou != 0 {
		t.Fatalf("expected ClearedToday auto=1 byYou=0, got %+v", view.ClearedToday)
	}
	// Precheck strip preserves plain text and unknown signal flag is hidden.
	for _, c := range view.Decide {
		if c.ID == "it-ask" {
			if c.WhyNow != "You own this" {
				t.Fatalf("expected stripped whyNow, got %q", c.WhyNow)
			}
			if len(c.SignalLabels) != 1 || c.SignalLabels[0] != "Direct ask" {
				t.Fatalf("expected only mapped signal label, got %v", c.SignalLabels)
			}
		}
		if c.ID == "it-moot-tainted" && !c.MootHint {
			t.Fatalf("expected uncorroborated tainted moot item to keep MootHint chip")
		}
	}
	// M13: CountActivePrepared counts ask + signoff_context + fyi (excludes silent_ledger and ask_stale).
	// Eligible: it-fyi (fyi), it-ask (ask), it-multi-donor (signoff_context), it-moot-tainted (ask) = 4.
	gotPrepared := proactive.CountActivePrepared(items, view.ClassifyCtx, now)
	if gotPrepared != 4 {
		t.Fatalf("expected CountActivePrepared=4, got %d", gotPrepared)
	}
}

func TestWorkspaceDwellAndMuteSemantics(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	ws := workspace.SurfaceEntry{
		Key:        "prov/ws-1",
		Name:       "ws-1",
		CreatedAt:  "2026-12-01T00:00:00Z",
		NeedsOwner: 2,
		Changes: []workspace.SurfaceChange{
			{ID: "ch-1", NeedsOwner: true},
			{ID: "ch-2", NeedsOwner: true},
		},
	}
	snap := &Snapshot{Workspaces: []workspace.SurfaceEntry{ws}, WorkspacesLoaded: true, GoalsLoaded: true}

	// Before dwell recorded: excluded from DECIDE (pending_dwell).
	v, err := LoadView(vaultDir, now, ViewOptions{Snapshot: snap})
	if err != nil {
		t.Fatal(err)
	}
	if v.Counts.A != 0 {
		t.Fatalf("expected A=0 before dwell, got %d", v.Counts.A)
	}

	// Add wildcard mute > 7d and verify clamp to 7d.
	m, err := pulse.AddMute(vaultDir, pulse.Mute{
		Key:  "d9:ws:*",
		Kind: pulse.MuteKindMute,
	}, 30*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	until, _ := time.Parse(time.RFC3339, m.Until)
	if until.Sub(now) != 7*24*time.Hour {
		t.Fatalf("expected wildcard mute clamped to 7d, got %v", until.Sub(now))
	}
	_, _ = pulse.RemoveMute(vaultDir, "d9:ws:*", now)

	// Snooze with wakeOnSetChange: shrink (ch-1 only) stays muted; new change (ch-3) wakes.
	if _, err := pulse.AddMute(vaultDir, pulse.Mute{
		Key:                "d9:ws:prov/ws-1",
		Kind:               pulse.MuteKindSnooze,
		WakeOnSetChange:    true,
		MutedChangeIDs:     []string{"ch-1", "ch-2"},
		WorkspaceCreatedAt: ws.CreatedAt,
	}, 4*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	ms, _ := pulse.LoadMutes(vaultDir)
	if _, ok := pulse.MatchWorkspaceMute(ms, "prov/ws-1", ws.CreatedAt, []string{"ch-1"}, now.Add(time.Hour)); !ok {
		t.Fatalf("expected shrink [ch-1] not to wake snooze")
	}
	if _, ok := pulse.MatchWorkspaceMute(ms, "prov/ws-1", ws.CreatedAt, []string{"ch-1", "ch-3"}, now.Add(time.Hour)); ok {
		t.Fatalf("expected new change ch-3 to wake snooze")
	}
	if _, ok := pulse.MatchWorkspaceMute(ms, "prov/ws-1", "2026-12-18T11:00:00Z", []string{"ch-1"}, now.Add(time.Hour)); ok {
		t.Fatalf("expected recreated workspaceCreatedAt to clear mute")
	}
}

func TestGmailFallbackEvidenceLink(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	entry := buildItemEntry(outbox.OutboxItem{
		ID:        "it-gmail-1",
		Connector: "gmail",
		Account:   "work",
		ThreadKey: "1a28b871fad18c9a",
		Title:     "Review requested",
		CreatedAt: now.Format(time.RFC3339),
	}, outbox.ClassifyResult{Disposition: outbox.DispFYI}, now)
	if len(entry.InlineEvidence) != 1 || entry.InlineEvidence[0].URL != "https://mail.google.com/mail/u/0/#all/1a28b871fad18c9a" {
		t.Fatalf("expected deterministic Gmail fallback link, got %+v", entry.InlineEvidence)
	}
	// Existing mail.google.com evidence is not duplicated.
	entryExisting := buildItemEntry(outbox.OutboxItem{
		ID:        "it-gmail-2",
		Connector: "gmail",
		ThreadKey: "1a28b871fad18c9a",
		Evidence:  []outbox.EvidenceRef{{Label: "Thread", URL: "https://mail.google.com/mail/u/1/#inbox/1a28b871fad18c9a"}},
		CreatedAt: now.Format(time.RFC3339),
	}, outbox.ClassifyResult{Disposition: outbox.DispFYI}, now)
	if len(entryExisting.InlineEvidence) != 1 || entryExisting.InlineEvidence[0].Label != "Thread" {
		t.Fatalf("expected existing Gmail evidence not duplicated, got %+v", entryExisting.InlineEvidence)
	}
	// Unsafe threadKey with slash/query is ignored.
	entryBad := buildItemEntry(outbox.OutboxItem{
		ID:        "it-gmail-3",
		Connector: "gmail",
		ThreadKey: "bad/thread?x=1",
		CreatedAt: now.Format(time.RFC3339),
	}, outbox.ClassifyResult{Disposition: outbox.DispFYI}, now)
	if len(entryBad.InlineEvidence) != 0 {
		t.Fatalf("expected unsafe threadKey skipped, got %+v", entryBad.InlineEvidence)
	}
}

func TestApprovalWaitOrder(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	stamp := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	rows := []approvals.Proposal{
		{ID: "new", CreatedAt: stamp(-time.Minute), ExpiresAt: stamp(4 * time.Hour)},
		{ID: "old", CreatedAt: stamp(-200 * time.Minute), ExpiresAt: stamp(3 * time.Hour)},
		{ID: "unknown", CreatedAt: "invalid"},
	}
	groups := buildSignGroups(t.TempDir(), nil, rows, nil, nil, nil, nil, now)
	if wait := groups[0].Rows[0].Wait; wait.Label != "3h 20m" || !wait.Warn {
		t.Fatalf("bad waiting time: %+v", wait)
	}
	if groups[1].Rows[0].Wait.Warn || groups[2].Rows[0].Wait.Label != "" {
		t.Fatal("early warning or invalid age")
	}
	if len(groups) != 3 || groups[0].Rows[0].ID != "old" || groups[2].Rows[0].ID != "unknown" {
		t.Fatalf("wrong approval order: %+v", groups)
	}
}

func TestApprovalRestagePriority(t *testing.T) {
	old := ApprovalAge{Since: "2026-01-01T00:00:00Z"}
	restaged := ApprovalAge{Since: "2026-01-02T00:00:00Z", Restaged: true, Comparison: "payload unchanged"}
	changed := restaged
	changed.Comparison = "inputs changed since original"
	if !olderApproval(changed, restaged) || !olderApproval(restaged, old) || olderApproval(old, changed) {
		t.Fatal("review changed re-stages first")
	}
}

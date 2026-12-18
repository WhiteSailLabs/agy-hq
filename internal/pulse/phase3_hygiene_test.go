package pulse

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

func TestD9DwellSetDedupClearAndMuteHits(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	setChanges := func(ids ...string) {
		var chs []workspace.ChangeRef
		for _, id := range ids {
			chs = append(chs, workspace.ChangeRef{ID: id, State: workspace.ChangeInReview, NeedsOwner: true, Title: id})
		}
		_ = workspace.UpdateLedger(vaultDir, func(l *workspace.Ledger) (bool, error) {
			l.Put(workspace.LedgerEntry{
				Provider:    "core/git-worktree",
				WorkspaceID: "ws-1",
				Name:        "alpha",
				Root:        "/tmp/alpha",
				Ownership:   workspace.OwnershipOwned,
				CreatedAt:   "2026-12-01T00:00:00Z",
				Status:      workspace.LedgerStatus{State: workspace.StateClean, Changes: chs},
			})
			return true, nil
		})
	}
	countD9 := func(rep PrecheckReport) int {
		n := 0
		for _, f := range rep.Findings {
			if f.Detector == "D9:workspace_review_pulse" {
				n++
			}
		}
		return n
	}

	// Default 30m dwell: tick 1 and +29m emit 0; +30m emits 1.
	setChanges("PR#1")
	r1, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if err != nil || countD9(r1) != 0 {
		t.Fatalf("expected 0 D9 on tick 1 (dwell), got %d err=%v", countD9(r1), err)
	}
	r2, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(29 * time.Minute)})
	if countD9(r2) != 0 {
		t.Fatalf("expected 0 D9 at +29m, got %d", countD9(r2))
	}
	r3, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(30 * time.Minute)})
	if countD9(r3) != 1 {
		t.Fatalf("expected 1 D9 at +30m, got %d", countD9(r3))
	}

	// Set-based 1->2->1->2: adding PR#2 fires; dropping PR#2 stays silent; returning PR#2 re-fires.
	setChanges("PR#1", "PR#2")
	r4, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(35 * time.Minute)})
	if countD9(r4) != 1 {
		t.Fatalf("expected 1 D9 on adding PR#2, got %d", countD9(r4))
	}
	setChanges("PR#1")
	r5, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(40 * time.Minute)})
	if countD9(r5) != 0 {
		t.Fatalf("expected 0 D9 on shrink to PR#1, got %d", countD9(r5))
	}
	setChanges("PR#1", "PR#2")
	r6, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(45 * time.Minute)})
	if countD9(r6) != 1 {
		t.Fatalf("expected 1 D9 on PR#2 returning (1->2->1->2), got %d", countD9(r6))
	}

	// 1->0 clears row as StatusExpired(condition_cleared).
	setChanges()
	r7, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(50 * time.Minute)})
	if r7.ClearedCount < 1 {
		t.Fatalf("expected ClearedCount >= 1 when workspace cleared, got %d", r7.ClearedCount)
	}
	items, _ := outbox.LoadAll(vaultDir)
	if len(items) == 0 || items[0].Status != outbox.StatusExpired || items[0].AutoClosedReason != "condition_cleared" {
		t.Fatalf("expected expired condition_cleared row, got %+v", items)
	}

	// Mute suppresses D9 and increments HitCount; wakes on new change ID.
	led, _ := workspace.LoadLedger(vaultDir)
	var wsKey string
	for k := range led.Entries {
		wsKey = k
	}
	setChanges("PR#10")
	_, _ = RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(60 * time.Minute)}) // starts dwell
	if _, err := AddMute(vaultDir, Mute{
		Key:             "d9:ws:" + wsKey,
		Kind:            MuteKindSnooze,
		WakeOnSetChange: true,
		MutedChangeIDs:  []string{"PR#10"},
	}, 24*time.Hour, now.Add(65*time.Minute)); err != nil {
		t.Fatal(err)
	}
	rMuted, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(95 * time.Minute)})
	if countD9(rMuted) != 0 {
		t.Fatalf("expected muted D9 suppressed, got %d", countD9(rMuted))
	}
	ms, _ := LoadMutes(vaultDir)
	if len(ms.Mutes) != 1 || ms.Mutes[0].HitCount != 1 {
		t.Fatalf("expected mute HitCount=1, got %+v", ms.Mutes)
	}
	setChanges("PR#10", "PR#11")
	rWake, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now.Add(100 * time.Minute)})
	if countD9(rWake) != 1 {
		t.Fatalf("expected D9 to wake on new change PR#11, got %d", countD9(rWake))
	}
}

func TestLoadDraftsCacheWithStatusAndD10ExpiryAndD6Fields(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)

	// Missing cache -> degraded, does not expire D10.
	_, exists, valid, stale := LoadDraftsCacheWithStatus(vaultDir, now)
	if exists || valid || !stale {
		t.Fatalf("expected missing cache, got exists=%v valid=%v stale=%v", exists, valid, stale)
	}
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "d10-1",
		SourceSkill: "pulse",
		Tier:        outbox.TierIdeasFeed,
		IncidentKey: "pulse:draft:dr-gone",
		Title:       "Old draft",
		Summary:     "s",
	}, now.Add(-time.Hour))
	_, _ = RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if it, _ := outbox.GetByID(vaultDir, "d10-1"); it.Status == outbox.StatusExpired {
		t.Fatalf("must not expire D10 when drafts cache is missing")
	}

	// Corrupt JSON -> invalid, does not expire D10.
	p := DraftsCachePath(vaultDir)
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	_ = os.WriteFile(p, []byte("{bad"), 0o600)
	_, exists, valid, stale = LoadDraftsCacheWithStatus(vaultDir, now)
	if !exists || valid || stale {
		t.Fatalf("expected invalid cache, got exists=%v valid=%v stale=%v", exists, valid, stale)
	}
	_, _ = RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if it, _ := outbox.GetByID(vaultDir, "d10-1"); it.Status == outbox.StatusExpired {
		t.Fatalf("must not expire D10 when drafts cache is invalid")
	}

	// Stale cache -> stale, does not expire D10.
	emptyArr, _ := json.Marshal([]DraftEntry{})
	_ = os.WriteFile(p, emptyArr, 0o600)
	oldTime := now.Add(-5 * time.Hour)
	_ = os.Chtimes(p, oldTime, oldTime)
	_, exists, valid, stale = LoadDraftsCacheWithStatus(vaultDir, now)
	if !exists || valid || !stale {
		t.Fatalf("expected stale cache, got exists=%v valid=%v stale=%v", exists, valid, stale)
	}
	_, _ = RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if it, _ := outbox.GetByID(vaultDir, "d10-1"); it.Status == outbox.StatusExpired {
		t.Fatalf("must not expire D10 when drafts cache is stale")
	}

	// Fresh valid empty cache -> expires dr-gone!
	_ = os.Chtimes(p, now, now)
	rep, _ := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: now})
	if rep.DraftsCacheDegraded {
		t.Fatalf("expected fresh drafts cache not degraded")
	}
	if it, _ := outbox.GetByID(vaultDir, "d10-1"); it.Status != outbox.StatusExpired {
		t.Fatalf("expected D10 expired when verified fresh cache omits draft, got %s", it.Status)
	}

	// D6 expiring proposal omits frozen "in Xm", populates full 64-hex SHA and DeadlineAt/RelevantUntil.
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "external_action",
		Summary:     "Send summary",
		Command:     "hq status",
		CommandArgv: []string{"hq", "status"},
	})
	if err != nil {
		t.Fatal(err)
	}
	expAt, err := time.Parse(time.RFC3339, prop.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	repD6, err := RunPrecheck(context.Background(), vaultDir, PrecheckOptions{Now: expAt.Add(-30 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range repD6.Findings {
		if f.Detector == "D6:proposal_ttl" {
			found = true
			if strings.Contains(f.Title, "in ") && strings.Contains(f.Title, "m:") {
				t.Fatalf("D6 title still has frozen minutes: %q", f.Title)
			}
			it, _ := outbox.GetByID(vaultDir, f.OutboxID)
			if it.DeadlineAt != prop.ExpiresAt || it.RelevantUntil != prop.ExpiresAt || !it.DeadlineCorroborated {
				t.Fatalf("unexpected D6 clocks: %+v", it)
			}
			if len(it.Decisions) == 0 || len(it.Decisions[0].ProposalSHA) != 64 {
				t.Fatalf("expected full 64-hex ProposalSHA on D6 decision, got %+v", it.Decisions)
			}
		}
	}
	if !found {
		t.Fatalf("expected D6:proposal_ttl finding, got %+v", repD6.Findings)
	}
}

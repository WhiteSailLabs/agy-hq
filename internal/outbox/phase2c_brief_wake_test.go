package outbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestPhase2CBriefHTMLEscapeAndGC(t *testing.T) {
	md := "# Title <script>alert(1)</script>\n\n" +
		"Paragraph with **bold**, *italic*, `code`, <img src=x onerror=alert(2)> and [click](javascript:alert(3)) plus https://example.com.\n\n" +
		"> Quoted <b>text</b>\n\n" +
		"- item 1\n- item 2\n\n" +
		"| Col A | Col B |\n| --- | --- |\n| 1 | <i>2</i> |\n\n" +
		"```go\nfmt.Println(\"<tag>\")\n```\n"
	htmlDoc := RenderBriefHTML(md)
	if !strings.Contains(htmlDoc, BriefCSP) {
		t.Fatalf("missing strict CSP meta tag")
	}
	for _, forbidden := range []string{"<script", "<img", "<a ", "<b>", "<i>", "href="} {
		if strings.Contains(htmlDoc, forbidden) {
			t.Errorf("rendered brief HTML leaked raw/clickable markup %q:\n%s", forbidden, htmlDoc)
		}
	}
	if !strings.Contains(htmlDoc, "&lt;img src=x onerror=alert(2)&gt;") {
		t.Errorf("expected img tag HTML-escaped:\n%s", htmlDoc)
	}
	for _, want := range []string{"<h1>Title &lt;script&gt;", "<strong>bold</strong>", "<em>italic</em>", "<code>code</code>", "click (javascript:alert(3))", "<table>", "<pre><code>", "<blockquote>"} {
		if !strings.Contains(htmlDoc, want) {
			t.Errorf("expected %q in rendered HTML:\n%s", want, htmlDoc)
		}
	}

	vaultDir := t.TempDir()
	now := time.Now().UTC()
	if _, err := WriteBriefFiles(vaultDir, "ob-open", "# Open"); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteBriefFiles(vaultDir, "ob-closed-old", "# Old Closed"); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-20 * 24 * time.Hour)
	for _, name := range []string{"ob-open.md", "ob-open.html", "ob-closed-old.md", "ob-closed-old.html"} {
		_ = os.Chtimes(filepath.Join(BriefDir(vaultDir), name), old, old)
	}
	removed := PruneBriefFiles(vaultDir, []OutboxItem{
		{ID: "ob-open", Status: StatusPending},
		{ID: "ob-closed-old", Status: StatusDismissed, ActedAt: old.Format(time.RFC3339)},
	}, now)
	if removed != 2 {
		t.Fatalf("expected 2 old closed brief files pruned, got %d", removed)
	}
	if _, err := os.Stat(filepath.Join(BriefDir(vaultDir), "ob-open.html")); err != nil {
		t.Fatalf("expected open brief preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(BriefDir(vaultDir), "ob-closed-old.html")); !os.IsNotExist(err) {
		t.Fatalf("expected closed old brief deleted")
	}

	// Cap at MaxBriefFiles (200).
	for i := 0; i < 110; i++ {
		if _, err := WriteBriefFiles(vaultDir, fmt.Sprintf("ob-bulk-%03d", i), "hi"); err != nil {
			t.Fatal(err)
		}
	}
	_ = PruneBriefFiles(vaultDir, []OutboxItem{{ID: "ob-open", Status: StatusPending}}, now)
	entries, _ := os.ReadDir(BriefDir(vaultDir))
	if len(entries) > MaxBriefFiles {
		t.Fatalf("expected <= %d brief files after GC, got %d", MaxBriefFiles, len(entries))
	}
}

func TestPhase2CUpdateExistingProposalSHAAndPrepGate(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:  "messaging",
		Summary:     "Reply to Alice",
		Command:     "echo real",
		CommandArgv: []string{"echo", "real"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Plan-only (!PrepCompleted) with EnforcePrepGate downgrades interrupt -> brief_rollup.
	planIt, _, err := AddWithOptions(vaultDir, OutboxItem{
		Tier:          TierInterrupt,
		Title:         "Plan only",
		Summary:       "Will look later",
		PrepCompleted: false,
	}, AddOptions{EnforcePrepGate: true}, now)
	if err != nil || planIt.Tier != TierBriefRollup || planIt.DowngradedBy != "plan_only_no_prep" {
		t.Fatalf("expected plan-only downgrade, got %+v err=%v", planIt, err)
	}

	// Tainted item with spoofed ProposalSHA, DeadlineCorroborated=true, and bad Evidence URL.
	it1, cooled1, err := AddWithOptions(vaultDir, OutboxItem{
		Tier:                 TierInterrupt,
		Tainted:              true,
		Connector:            "gmail",
		Account:              "work",
		ThreadKey:            "th-1",
		Title:                "Prepared v1",
		Summary:              "Summary v1",
		PrepCompleted:        true,
		DeadlineAt:           now.Add(2 * time.Hour).Format(time.RFC3339),
		DeadlineCorroborated: true, // MUST be forced false on tainted item!
		BodyMarkdown:         "# Brief v1",
		ProposalIDs:          []string{prop.ID},
		Decisions: []DecisionOption{
			{ID: "app", Label: "Approve", Kind: ActionApproveProposal, ProposalID: prop.ID, ProposalSHA: "deadbeef_spoofed"},
		},
		Evidence: []EvidenceRef{
			{Label: "Good", URL: "https://example.com/pr/1"},
			{Label: "Evil", URL: "javascript:alert(1)"},
		},
	}, AddOptions{EnforcePrepGate: true}, now)
	if err != nil || cooled1 {
		t.Fatalf("Add v1: it=%+v cooled=%v err=%v", it1, cooled1, err)
	}
	if it1.Revision != 1 || it1.DeadlineCorroborated || it1.BriefRelPath == "" {
		t.Fatalf("unexpected v1 fields: %+v", it1)
	}
	if it1.Decisions[0].ProposalSHA != prop.SHA256 {
		t.Fatalf("expected Ring-0 ProposalSHA %q, got %q", prop.SHA256, it1.Decisions[0].ProposalSHA)
	}
	if len(it1.Evidence) != 1 || it1.Evidence[0].URL != "https://example.com/pr/1" {
		t.Fatalf("expected only https evidence retained, got %+v", it1.Evidence)
	}

	// Update-existing within cooldown updates in place, bumps Revision 1->2, never hits thread_cooldown.
	it2, cooled2, err := AddWithOptions(vaultDir, OutboxItem{
		Tier:          TierInterrupt,
		Tainted:       true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "th-1",
		Title:         "Prepared v2",
		Summary:       "Summary v2",
		PrepCompleted: true,
		BodyMarkdown:  "# Brief v2",
	}, AddOptions{UpdateExisting: true, UpdateSummary: "New reply arrived", EnforcePrepGate: true}, now.Add(time.Minute))
	if err != nil || cooled2 || it2.ID != it1.ID || it2.Revision != 2 || len(it2.Updates) != 1 {
		t.Fatalf("expected in-place update v2 on %s, got it=%+v cooled=%v err=%v", it1.ID, it2, cooled2, err)
	}

	// Untainted update with same incident/thread MUST NOT overwrite tainted item!
	itUntainted, _, err := AddWithOptions(vaultDir, OutboxItem{
		Tier:        TierInterrupt,
		Tainted:     false,
		ThreadKey:   "th-1",
		IncidentKey: "th-1",
		Title:       "Untainted separate",
		Summary:     "Separate",
	}, AddOptions{UpdateExisting: true}, now.Add(2*time.Minute))
	if err != nil || itUntainted.ID == it1.ID {
		t.Fatalf("expected untainted update NOT to cross trust boundary into %s", it1.ID)
	}

	// Stage C callback invoked for tainted item (uncorroborated deadline cannot bypass) and rolls it up.
	prevGate := RegisteredEditorialGate
	defer func() { RegisteredEditorialGate = prevGate }()
	RegisteredEditorialGate = func(_ context.Context, _ string, it OutboxItem, _ time.Time) EditorialGateDecision {
		if it.ID == it1.ID {
			return EditorialGateDecision{Verdict: "rollup", Reason: "low urgency"}
		}
		return EditorialGateDecision{Verdict: "surface"}
	}
	del, err := DispatchPendingInterrupts(vaultDir, now.Add(10*time.Minute), func(_ OutboxItem, _ string) error { return nil })
	if err != nil {
		t.Fatalf("DispatchPendingInterrupts: %v", err)
	}
	for _, d := range del {
		if d.ID == it1.ID {
			t.Fatalf("expected rolled-up item %s not delivered as interrupt", it1.ID)
		}
	}
	reloaded, err := GetByID(vaultDir, it1.ID)
	if err != nil || reloaded.Tier != TierBriefRollup || reloaded.EditorialVerdict != "rollup" {
		t.Fatalf("expected %s rolled up by Stage C, got %+v err=%v", it1.ID, reloaded, err)
	}
}

func TestPhase2CWakePredicateHealthGating(t *testing.T) {
	now := time.Date(2026, 12, 17, 18, 0, 0, 0, time.UTC)
	if err := ValidateWakePredicate(&WakePredicate{Kind: WakeThreadReply}); err == nil {
		t.Fatalf("expected missing fallbackAt rejected")
	}
	if err := ValidateWakePredicate(&WakePredicate{Kind: "bogus", FallbackAt: now.Add(time.Hour).Format(time.RFC3339)}); err == nil {
		t.Fatalf("expected invalid wake kind rejected")
	}

	vaultDir := t.TempDir()
	it, _, err := AddWithOptions(vaultDir, OutboxItem{
		Tier:    TierInterrupt,
		Title:   "Wait on CI",
		Summary: "Snoozed",
		WakePredicate: &WakePredicate{
			Kind:        WakeCIStatusChange,
			Connector:   "github",
			Account:     "default",
			EntityKey:   "org/repo/pull/9",
			TargetValue: "FAILURE",
			FallbackAt:  now.Add(2 * time.Hour).Format(time.RFC3339),
		},
	}, AddOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RecordDecisionOutcome(vaultDir, it.ID, StatusSnoozed, "2h", now.Add(2*time.Hour).Format(time.RFC3339), "", "", now); err != nil {
		t.Fatal(err)
	}
	sig := []WakeSignal{{Kind: WakeCIStatusChange, Connector: "github", Account: "default", EntityKey: "org/repo/pull/9", Value: "FAILURE"}}

	// Unhealthy connector MUST block wakeup.
	woken, err := WakeSnoozedItems(vaultDir, sig, func(_, _ string) bool { return false }, now.Add(3*time.Hour))
	if err != nil || len(woken) != 0 {
		t.Fatalf("expected unhealthy connector to prevent wakeup, got %+v err=%v", woken, err)
	}
	// Healthy connector wakes immediately on matching signal without bumping Revision (RFC-0039 M9).
	beforeWake, err := GetByID(vaultDir, it.ID)
	if err != nil {
		t.Fatal(err)
	}
	woken, err = WakeSnoozedItems(vaultDir, sig, func(_, _ string) bool { return true }, now.Add(5*time.Minute))
	if err != nil || len(woken) != 1 || woken[0].Status != StatusPending || woken[0].WakePredicate != nil {
		t.Fatalf("expected healthy connector wakeup, got %+v err=%v", woken, err)
	}
	if woken[0].Revision != beforeWake.Revision {
		t.Fatalf("expected Revision unchanged on wake (%d -> %d)", beforeWake.Revision, woken[0].Revision)
	}
	// Plain SnoozeUntil wake (WakePredicate == nil) must also wake without bumping Revision.
	plain, _, err := Add(vaultDir, OutboxItem{
		Tier:    TierInterrupt,
		Title:   "Plain snooze",
		Summary: "Check later",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	snoozedPlain, err := SnoozeWithPredicate(vaultDir, plain.ID, now.Add(1*time.Hour).Format(time.RFC3339), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	wokenPlain, err := WakeSnoozedItems(vaultDir, nil, nil, now.Add(2*time.Hour))
	if err != nil || len(wokenPlain) != 1 || wokenPlain[0].ID != plain.ID || wokenPlain[0].Status != StatusPending {
		t.Fatalf("expected plain snooze wakeup, got %+v err=%v", wokenPlain, err)
	}
	if wokenPlain[0].Revision != snoozedPlain.Revision {
		t.Fatalf("expected plain snooze Revision unchanged (%d -> %d)", snoozedPlain.Revision, wokenPlain[0].Revision)
	}
}

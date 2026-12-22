package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestRFC0045MobileSanitizeRebuildsActionFeedAndScrubsMeta(t *testing.T) {
	vaultDir := t.TempDir()
	in := DashboardState{
		VaultDir: vaultDir,
		NeedsMeView: needsme.View{
			Counts: needsme.Counts{S: 1, A: 1, N: 2, Subtitle: "1 ready to send · 1 open", Tone: "warn"},
			SignGroups: []needsme.SignGroup{{
				ID: "sg-p1",
				Rows: []needsme.SignCard{{
					ID:                    "prop-1",
					ActionType:            "connector_offer",
					Summary:               "Reply to Alice",
					Target:                vaultDir + "/secret/targets.txt",
					BodyPreview:           "TOP SECRET SSN 123-45-6789",
					DisplayCommand:        "hq approve " + vaultDir + "/secret/file",
					RiskFlags:             []string{"ssn"},
					DirectApproveEligible: true,
					SHA256:                strings.Repeat("a", 64),
					SHA12:                 strings.Repeat("a", 12),
					Donor: &needsme.ItemEntry{
						Rev: "1",
						Item: outbox.OutboxItem{
							ID:      "ob-donor-1",
							Title:   "Donor " + vaultDir + "/note.md",
							InShort: "SECRET DONOR INSHORT",
							Tainted: true,
						},
						InlineEvidence: []outbox.EvidenceRef{
							{Label: "Issue #42", URL: "https://issues.example.com/42"},
						},
					},
					DonorTainted: true,
					Actions: []needsme.CardAction{
						{Verb: "approve_proposal", Label: "Send reply", Slot: "primary", Class: "sign", ProposalID: "prop-1"},
					},
				}},
			}},
			Decide: []needsme.Card{{
				ID:      "ob-open-1",
				Kind:    "ask",
				Rev:     "1",
				ItemRev: 1,
				Title:   "Review PR #7",
			}},
		},
		NeedsMe: &NeedsMeClientPayload{
			Counts: needsme.Counts{S: 1, A: 1, N: 2},
			MetaByID: map[string]needsme.ItemMeta{
				"ob-donor-1": {
					ID:      "ob-donor-1",
					Title:   "Check " + vaultDir + "/private/repo",
					Summary: "Contains secret donor context",
					WSKey:   "core/git:" + vaultDir + "/private/repo",
				},
			},
		},
	}
	in.NeedsMeView.ActionFeed = needsme.BuildActionFeed(in.NeedsMeView.SignGroups, in.NeedsMeView.Decide)

	mob := SanitizeStateForMobile(in, vaultDir, mobile.DefaultConfig(), true)

	// Desktop original must remain completely untouched.
	if !in.NeedsMeView.SignGroups[0].Rows[0].DirectApproveEligible {
		t.Fatalf("SanitizeStateForMobile mutated desktop SignGroups")
	}
	if in.NeedsMeView.ActionFeed[0].SignGroup.Rows[0].BodyPreview == "" {
		t.Fatalf("SanitizeStateForMobile mutated desktop ActionFeed")
	}

	// Mobile ActionFeed must force DirectApproveEligible=false and redact RiskFlags BodyPreview (MC-5 & MC-7).
	if len(mob.NeedsMeView.ActionFeed) != 2 {
		t.Fatalf("expected 2 items in mobile ActionFeed, got %d", len(mob.NeedsMeView.ActionFeed))
	}
	mobRow := mob.NeedsMeView.ActionFeed[0].SignGroup.Rows[0]
	if mobRow.DirectApproveEligible {
		t.Fatalf("mobile ActionFeed must force DirectApproveEligible=false (MC-5)")
	}
	if mobRow.BodyPreview != "" {
		t.Fatalf("mobile strict_redacted ActionFeed leaked RiskFlags BodyPreview: %q", mobRow.BodyPreview)
	}
	if strings.Contains(mobRow.Target, vaultDir) {
		t.Fatalf("mobile ActionFeed leaked host path in Target: %q", mobRow.Target)
	}
	if in.NeedsMeView.SignGroups[0].Rows[0].Donor.Item.InShort != "SECRET DONOR INSHORT" {
		t.Fatalf("SanitizeStateForMobile mutated desktop Donor pointer")
	}
	if strings.Contains(mob.NeedsMeHTML, "TOP SECRET SSN") || strings.Contains(mob.NeedsMeHTML, "SECRET DONOR INSHORT") || strings.Contains(mob.NeedsMeHTML, vaultDir) || strings.Contains(mob.NeedsMeHTML, `data-direct-approve="1"`) {
		t.Fatalf("mobile NeedsMeHTML leaked redacted preview/donor/path or desktop direct-approve attribute")
	}

	// Mobile MetaByID must scrub host paths and blank RiskFlags donor Summary.
	meta := mob.NeedsMe.MetaByID["ob-donor-1"]
	if strings.Contains(meta.WSKey, vaultDir) || !strings.HasPrefix(meta.WSKey, "wsref:") {
		t.Fatalf("expected opaque wsref: token for mobile MetaByID.WSKey, got %q", meta.WSKey)
	}
	if strings.Contains(meta.Title, vaultDir) || meta.Summary != "" {
		t.Fatalf("expected mobile MetaByID scrubbed, got title=%q summary=%q", meta.Title, meta.Summary)
	}
}

func TestRFC0045StartTaskPresetEndpointAndLinkRuleTaskVerb(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	cfg := `console:
  link_rules:
    - pattern: 'BUG-(\d+)\b'
      url: 'https://issues.example.com/bugs/$1'
      title: 'Bug'
      task_verb: investigate
    - pattern: 'DOC-([A-Za-z0-9_-]+)'
      url: 'https://docs.example.com/d/$1'
      title: 'Doc'
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := LoadConsoleLinkRules(vaultDir)
	if len(rules) != 2 || rules[0].TaskVerb != "investigate" || rules[1].TaskVerb != "" {
		t.Fatalf("unexpected parsed link rules task_verb: %+v", rules)
	}
	if _, _, tv, ok := MatchAndRenderLinkRuleURL("url:issues.example.com/bugs/42", rules); !ok || tv != "investigate" {
		t.Fatalf("expected taskVerb=investigate, got tv=%q ok=%v", tv, ok)
	}
	// Action-tooltip titles ("Open in ...") must compact to the rule's literal shorthand prefix + $1
	// so 1-click Start task preset buttons never truncate away the issue/change ID.
	tooltipRules := []ConsoleLinkRule{
		{Pattern: `t/(\d+)\b`, URL: "https://issues.example.com/t/$1", Title: "Open in Issue Tracker", TaskVerb: "investigate"},
		{Pattern: `cr/(\d+)\b`, URL: "https://reviews.example.com/cr/$1", Title: "View in Code Review", TaskVerb: "review"},
	}
	if _, lbl, tv, ok := MatchAndRenderLinkRuleURL("url:issues.example.com/t/581424433", tooltipRules); !ok || lbl != "t/581424433" || tv != "investigate" {
		t.Fatalf("expected compact shorthand 't/581424433', got ok=%v lbl=%q tv=%q", ok, lbl, tv)
	}
	if _, lbl, tv, ok := MatchAndRenderLinkRuleURL("url:reviews.example.com/cr/1049952135", tooltipRules); !ok || lbl != "cr/1049952135" || tv != "review" {
		t.Fatalf("expected compact shorthand 'cr/1049952135', got ok=%v lbl=%q tv=%q", ok, lbl, tv)
	}

	card, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:               "ob-preset-1",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		Title:            "ATTACKER_PROSE_TITLE",
		Summary:          "ATTACKER_PROSE_SUMMARY",
		PrepSummary:      "ATTACKER_PROSE_PREP",
		ActionKind:       outbox.ActionKindTask,
		ConnectorAnchors: []string{"url:issues.example.com/bugs/42", "url:docs.example.com/d/design-1"},
	}, now)
	if err != nil {
		t.Fatalf("outbox.Add: %v", err)
	}

	var captured WorkspaceTaskSpawnRequest
	origSpawner := startTaskDefaultSpawner
	startTaskDefaultSpawner = func(_ string, req WorkspaceTaskSpawnRequest, onCreated func(string)) (string, error) {
		captured = req
		cid := "11111111-2222-3333-4444-555555555551"
		if onCreated != nil {
			onCreated(cid)
		}
		return cid, nil
	}
	t.Cleanup(func() { startTaskDefaultSpawner = origSpawner })
	const csrf = "csrf-preset-test"
	handler := handlePreparedStartTask(vaultDir, csrf, nil)

	post := func(body map[string]interface{}) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242/api/prepared/start-task", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		req.Header.Set("Origin", "http://127.0.0.1:4242")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Mutual exclusion: presetRefIndex + non-empty instruction MUST fail 400.
	if rec := post(map[string]interface{}{
		"id": card.ID, "kind": "ask", "itemRevision": 1,
		"presetRefIndex": 1, "presetVerb": "investigate", "instruction": "sneaky",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on preset + instruction, got %d: %s", rec.Code, rec.Body.String())
	}

	// Ineligible generic doc ref (index 0: https://docs.example.com/d/design-1 sorts before issues.example.com) MUST fail 400.
	if rec := post(map[string]interface{}{
		"id": card.ID, "kind": "ask", "itemRevision": 1,
		"presetRefIndex": 0, "presetVerb": "inspect",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on generic doc ref without task_verb, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid 1-click preset (index 1: https://issues.example.com/bugs/42, verb=investigate) succeeds with zero tainted prose!
	recOK := post(map[string]interface{}{
		"id": card.ID, "kind": "ask", "itemRevision": 1,
		"presetRefIndex": 1, "presetVerb": "investigate",
	})
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid preset start-task, got %d: %s", recOK.Code, recOK.Body.String())
	}
	if !strings.Contains(captured.Prompt, "Investigate https://issues.example.com/bugs/42") {
		t.Fatalf("expected static Ring-0 instruction in prompt, got:\n%s", captured.Prompt)
	}
	for _, forbidden := range []string{"ATTACKER_PROSE_TITLE", "ATTACKER_PROSE_SUMMARY", "ATTACKER_PROSE_PREP"} {
		if strings.Contains(captured.Prompt, forbidden) || strings.Contains(captured.Title, forbidden) {
			t.Fatalf("RT-1 air-gap violation: tainted prose %q leaked into preset spawn", forbidden)
		}
	}
}

func TestRFC0045UnifiedTemplateRendersDirectApproveTargetDonorEvidenceAndPreset(t *testing.T) {
	st := DashboardState{
		NeedsMeView: needsme.View{
			Counts: needsme.Counts{S: 1, A: 1, N: 2, Subtitle: "1 ready to send · 1 open", Tone: "warn"},
			SignGroups: []needsme.SignGroup{{
				ID: "sg-p1",
				Rows: []needsme.SignCard{{
					ID:                    "prop-1",
					ActionType:            "connector_offer",
					Summary:               "Reply to Alice",
					Target:                "alice@example.com",
					BodyPreview:           "Sounds great, shipping today.",
					DirectApproveEligible: true,
					SHA256:                strings.Repeat("a", 64),
					SHA12:                 strings.Repeat("a", 12),
					Proposal:              approvals.Proposal{ID: "prop-1"},
					Donor: &needsme.ItemEntry{
						Rev:  "1",
						Item: outbox.OutboxItem{ID: "ob-d1", Title: "Rollout question", Tainted: true},
						InlineEvidence: []outbox.EvidenceRef{
							{Label: "Rollout Doc", URL: "https://docs.example.com/rollout"},
						},
					},
					DonorTainted: true,
					Actions: []needsme.CardAction{
						{Verb: "approve_proposal", Label: "Send reply", Slot: "primary", Class: "sign", ProposalID: "prop-1"},
					},
				}},
			}},
			Decide: []needsme.Card{{
				ID:             "ob-task-1",
				Kind:           "ask",
				Rev:            "1",
				ItemRev:        1,
				Title:          "Review PR #42",
				Recommendation: "Check unit tests",
				LatestUpdate:   &outbox.ItemUpdate{Revision: 2, At: "2026-12-22T11:55:00Z", Summary: "Author pushed fix commit"},
				StartTaskPreset: &needsme.StartTaskPreset{
					RefIndex: 0,
					Verb:     "review",
					Label:    "Start: Review #42",
					Tooltip:  "Starts in Vault — use ▾ to choose workspace",
				},
				Actions: []needsme.CardAction{
					{Verb: "start_task", Label: "Start: Review #42", Slot: "primary", Class: "mutate", Mode: "preset", TargetKey: "0:review"},
				},
			}},
		},
	}
	renderNeedsMeState(&st)
	for _, want := range []string{
		`id="nm-lane-action"`,
		`id="nm-action-list"`,
		`READY TO SEND · connector_offer`,
		`data-sign-target="1"`,
		`alice@example.com`,
		`data-direct-approve="1"`,
		`✓ Send reply`,
		`class="nm-donor" data-hq-tainted="1"`,
		`data-url="https://docs.example.com/rollout" title="External link: https://docs.example.com/rollout" data-hq-tainted="1"`,
		`↗ Rollout Doc`,
		`data-latest-update="1"`,
		`Author pushed fix commit`,
		`data-hq-action="start-task-preset"`,
		`Starts in Vault — use ▾ to choose workspace`,
	} {
		if !strings.Contains(st.NeedsMeHTML, want) {
			t.Fatalf("unified needs_me HTML missing %q", want)
		}
	}
	if strings.Contains(st.NeedsMeHTML, `id="nm-lane-sign"`) || strings.Contains(st.NeedsMeHTML, `id="nm-lane-decide"`) {
		t.Fatalf("legacy dual SIGN/DECIDE section IDs should be retired")
	}
}

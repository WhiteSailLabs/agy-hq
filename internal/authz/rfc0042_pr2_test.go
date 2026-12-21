package authz

import (
	"context"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestRFC0042_PR2_BuildBackgroundReadOnlyNarrowOnlyGrantVerbs(t *testing.T) {
	// Narrow-only: omitting "offer stage" removes it from Exec.AllowedHQVerbs and sets OfferStageBound=false.
	// Attempting to inject non-Ring-0 verbs ("approve", "propose") must never widen the allowlist.
	rec := taint.Record{
		ConvID: "conv-research-1",
		Source: "connector:gmail",
		Grant: &taint.SessionGrant{
			GrantID:        "bgro-test",
			Profile:        taint.ProfileBackgroundReadOnly,
			AllowedHQVerbs: []string{"watch read", "outbox add", "approve", "propose"},
		},
	}
	pol := BuildBackgroundReadOnly(rec)
	if pol.Profile != ProfileBackgroundReadOnly {
		t.Fatalf("expected ProfileBackgroundReadOnly, got %s (%s)", pol.Profile, pol.TaintReason)
	}
	if pol.Egress.OfferStageBound {
		t.Fatalf("expected OfferStageBound=false when grant excludes offer stage")
	}
	if pol.EvalHQArgv([]string{"hq", "offer", "stage"}) == nil {
		t.Fatalf("expected PreToolUse EvalHQArgv to DENY `hq offer stage`")
	}
	if pol.EvalHQArgv([]string{"hq", "approve", "prop-1"}) == nil {
		t.Fatalf("expected narrow-only intersection to NEVER widen to `hq approve`")
	}
	if err := pol.EvalHQArgv([]string{"hq", "watch", "read"}); err != nil {
		t.Fatalf("expected `hq watch read` allowed, got %v", err)
	}

	// Non-empty grant with zero valid Ring-0 verbs fails closed.
	badRec := taint.Record{
		ConvID: "conv-bad-verbs",
		Source: "connector:gmail",
		Grant: &taint.SessionGrant{
			GrantID:        "bgro-bad",
			Profile:        taint.ProfileBackgroundReadOnly,
			AllowedHQVerbs: []string{"approve", "propose"},
		},
	}
	if got := BuildBackgroundReadOnly(badRec); got.Profile != ProfileFailClosed {
		t.Fatalf("expected ProfileFailClosed when grant intersection is empty, got %s", got.Profile)
	}
}

func TestRFC0042_PR2_BindSessionFromEventsResearchAndDraftGrants(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC().Format(time.RFC3339)

	// 1. research: event omits "offer stage".
	resRec, tainted, err := BindSessionFromEvents(context.Background(), vaultDir, "conv-res-1", []events.Event{{
		ID:           "evt-res-1",
		CreatedAt:    now,
		Source:       "connector:gmail",
		ScopeKey:     "research:card-1",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"authz_profile":        "background_read_only",
			"disallow_offer_stage": "1",
			"connector":            "gmail",
			"account":              "work",
			"thread_key":           "thr-1",
		},
	}})
	if err != nil || !tainted {
		t.Fatalf("BindSessionFromEvents(research): tainted=%v err=%v", tainted, err)
	}
	if resRec.Grant == nil || resRec.Grant.OwnerInitiatedDraft {
		t.Fatalf("research session must not set OwnerInitiatedDraft: %+v", resRec.Grant)
	}
	resPol := BuildBackgroundReadOnly(resRec)
	if resPol.Egress.OfferStageBound || resPol.EvalHQArgv([]string{"hq", "offer", "stage"}) == nil {
		t.Fatalf("research session must block `hq offer stage`")
	}

	// 2. Single-event, single-target draft: event sets OwnerInitiatedDraft=true and strips watch ack / outbox add / outbox settle.
	draftRec, tainted, err := BindSessionFromEvents(context.Background(), vaultDir, "conv-draft-1", []events.Event{{
		ID:           "evt-draft-1",
		CreatedAt:    now,
		Source:       "connector:gmail",
		ScopeKey:     "draft:card-1",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"authz_profile":         "background_read_only",
			"owner_initiated_draft": "1",
			"connector":             "gmail",
			"account":               "work",
			"thread_key":            "thr-1",
		},
	}})
	if err != nil || !tainted {
		t.Fatalf("BindSessionFromEvents(draft): tainted=%v err=%v", tainted, err)
	}
	if draftRec.Grant == nil || !draftRec.Grant.OwnerInitiatedDraft {
		t.Fatalf("expected OwnerInitiatedDraft=true on single-target draft event: %+v", draftRec.Grant)
	}
	draftPol := BuildBackgroundReadOnly(draftRec)
	if !draftPol.Egress.OfferStageBound || draftPol.EvalHQArgv([]string{"hq", "offer", "stage"}) != nil {
		t.Fatalf("draft session must permit `hq offer stage`")
	}
	for _, blocked := range [][]string{
		{"hq", "watch", "ack", "--item=x"},
		{"hq", "outbox", "add", "--title=x"},
		{"hq", "outbox", "settle", "card-1"},
	} {
		if draftPol.EvalHQArgv(blocked) == nil {
			t.Fatalf("draft session must deny %v at PreToolUse", blocked)
		}
	}

	// 3. Multi-event batch MUST NOT receive OwnerInitiatedDraft=true.
	multiRec, _, err := BindSessionFromEvents(context.Background(), vaultDir, "conv-draft-multi", []events.Event{
		{
			ID: "evt-d1", CreatedAt: now, Source: "connector:gmail", ScopeKey: "draft:card-1", TaintOnSpawn: true,
			Metadata: map[string]string{"authz_profile": "background_read_only", "owner_initiated_draft": "1", "connector": "gmail", "account": "work", "thread_key": "thr-1"},
		},
		{
			ID: "evt-d2", CreatedAt: now, Source: "connector:gmail", ScopeKey: "draft:card-2", TaintOnSpawn: true,
			Metadata: map[string]string{"authz_profile": "background_read_only", "owner_initiated_draft": "1", "connector": "gmail", "account": "work", "thread_key": "thr-2"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if multiRec.Grant != nil && multiRec.Grant.OwnerInitiatedDraft {
		t.Fatalf("multi-event batch must never receive OwnerInitiatedDraft=true")
	}
}

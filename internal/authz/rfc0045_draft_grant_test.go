package authz

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestRFC0045StrictQuarantineSingleThreadDraftGrant(t *testing.T) {
	ctx := context.Background()
	vaultDir := t.TempDir()

	// 1. Auto-draft on strict_quarantine account gets v2 ProfileQuarantinedReader grant with
	// OwnerInitiatedDraft=false and watch ack / outbox add / outbox settle stripped.
	autoEv := events.Event{
		ID:           "ev-autodraft-1",
		Source:       "connector:work-mail",
		ScopeKey:     "draft:ob-101",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"authz_profile": taint.ProfileQuarantinedReader,
			"connector":     "work-mail",
			"account":       "work",
			"thread_key":    "th-qr-1",
			"auto_draft":    "1",
			"max_runtime":   "10m",
		},
	}
	convAuto := "conv-autodraft-qr-1"
	rec, marked, err := BindSessionFromEvents(ctx, vaultDir, convAuto, []events.Event{autoEv})
	if err != nil || !marked {
		t.Fatalf("BindSessionFromEvents(auto): marked=%v err=%v", marked, err)
	}
	if rec.Grant == nil {
		t.Fatalf("expected v2 SessionGrant for strict_quarantine draft, got nil")
	}
	if rec.Grant.Profile != taint.ProfileQuarantinedReader {
		t.Fatalf("expected grant profile %q, got %q", taint.ProfileQuarantinedReader, rec.Grant.Profile)
	}
	if !strings.HasPrefix(rec.Grant.GrantID, "qr-") {
		t.Fatalf("expected GrantID prefix qr-, got %q", rec.Grant.GrantID)
	}
	if rec.Grant.OwnerInitiatedDraft {
		t.Fatalf("expected auto-draft OwnerInitiatedDraft=false")
	}
	for _, stripped := range []string{"watch ack", "outbox add", "outbox settle", "timers set", "goals mark-replied"} {
		if slices.Contains(rec.Grant.AllowedHQVerbs, stripped) {
			t.Fatalf("expected verb %q stripped from strict_quarantine draft grant, got %v", stripped, rec.Grant.AllowedHQVerbs)
		}
	}
	if !slices.Contains(rec.Grant.AllowedHQVerbs, "offer stage") || !slices.Contains(rec.Grant.AllowedHQVerbs, "watch read") {
		t.Fatalf("expected offer stage + watch read retained, got %v", rec.Grant.AllowedHQVerbs)
	}

	pol := ResolveAt(vaultDir, convAuto, ResolveHints{}, time.Now().UTC())
	if pol.Profile != ProfileQuarantinedReader {
		t.Fatalf("expected ResolveAt ProfileQuarantinedReader, got %q (%s)", pol.Profile, pol.TaintReason)
	}
	if pol.ContextProjection != ContextNone || pol.Exec.Mode != ExecStrictHQOnly {
		t.Fatalf("expected ContextNone + ExecStrictHQOnly, got ctx=%s mode=%s", pol.ContextProjection, pol.Exec.Mode)
	}
	if !pol.Egress.OfferStageBound || pol.Grant == nil {
		t.Fatalf("expected OfferStageBound=true and non-nil Grant on resolved policy")
	}

	// Idempotent re-bind must succeed cleanly.
	rec2, marked2, err2 := BindSessionFromEvents(ctx, vaultDir, convAuto, []events.Event{autoEv})
	if err2 != nil || !marked2 || rec2.Grant == nil || rec2.Grant.GrantID != rec.Grant.GrantID {
		t.Fatalf("expected idempotent re-bind, got marked=%v err=%v rec=%+v", marked2, err2, rec2)
	}

	// Grantless v1 taint.Mark overwrite onto v2 ProfileQuarantinedReader MUST fail closed.
	if _, mErr := taint.Mark(ctx, vaultDir, taint.Record{
		ConvID:    convAuto,
		Source:    "watch_read:work-mail:work:th-qr-1",
		Connector: "work-mail",
		Account:   "work",
	}); mErr == nil {
		t.Fatalf("expected grantless v1 taint merge onto v2 ProfileQuarantinedReader to fail closed")
	}

	// 2. Manual owner-initiated draft on strict_quarantine account gets OwnerInitiatedDraft=true.
	manualEv := events.Event{
		ID:           "ev-manual-qr-1",
		Source:       "connector:work-mail",
		ScopeKey:     "draft:ob-102",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"authz_profile":         taint.ProfileQuarantinedReader,
			"connector":             "work-mail",
			"account":               "work",
			"thread_key":            "th-qr-2",
			"owner_initiated_draft": "1",
		},
	}
	convManual := "conv-manual-qr-1"
	mRec, mMarked, mErr := BindSessionFromEvents(ctx, vaultDir, convManual, []events.Event{manualEv})
	if mErr != nil || !mMarked || mRec.Grant == nil {
		t.Fatalf("BindSessionFromEvents(manual): marked=%v err=%v rec=%+v", mMarked, mErr, mRec)
	}
	if !mRec.Grant.OwnerInitiatedDraft {
		t.Fatalf("expected manual strict_quarantine draft OwnerInitiatedDraft=true")
	}

	// 3. Forged grant adding a non-quarantined verb (e.g. memory search) clamps to BuildFailClosed.
	forged := taint.Record{
		ConvID: "conv-forged-qr",
		Grant: &taint.SessionGrant{
			GrantID:        "qr-forged",
			Profile:        taint.ProfileQuarantinedReader,
			AllowedHQVerbs: []string{"watch read", "memory search"},
		},
	}
	if fp := BuildQuarantinedReader(forged); fp.Profile != ProfileFailClosed {
		t.Fatalf("expected forged quarantined_reader grant to clamp to ProfileFailClosed, got %q", fp.Profile)
	}

	// 4. Auto-draft on standard background_read_only strips watch ack / outbox add / outbox settle
	// AND keeps OwnerInitiatedDraft=false.
	bgAutoEv := events.Event{
		ID:           "ev-bg-autodraft-1",
		Source:       "connector:work-mail",
		ScopeKey:     "draft:ob-103",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"authz_profile": taint.ProfileBackgroundReadOnly,
			"connector":     "work-mail",
			"account":       "work",
			"thread_key":    "th-bg-1",
			"auto_draft":    "1",
		},
	}
	bgRec, bgMarked, bgErr := BindSessionFromEvents(ctx, vaultDir, "conv-bg-auto-1", []events.Event{bgAutoEv})
	if bgErr != nil || !bgMarked || bgRec.Grant == nil {
		t.Fatalf("BindSessionFromEvents(bg auto): marked=%v err=%v", bgMarked, bgErr)
	}
	if bgRec.Grant.OwnerInitiatedDraft {
		t.Fatalf("expected bg auto-draft OwnerInitiatedDraft=false")
	}
	for _, stripped := range []string{"watch ack", "outbox add", "outbox settle"} {
		if slices.Contains(bgRec.Grant.AllowedHQVerbs, stripped) {
			t.Fatalf("expected %q stripped from bg auto-draft grant, got %v", stripped, bgRec.Grant.AllowedHQVerbs)
		}
	}
}

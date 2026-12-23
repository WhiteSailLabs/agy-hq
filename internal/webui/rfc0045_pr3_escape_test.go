package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func setupEscapeTestReplyConnector(t *testing.T, vaultDir, connID string) {
	t.Helper()
	binDir := filepath.Join(vaultDir, "bin")
	_ = os.MkdirAll(binDir, 0o700)
	binPath := filepath.Join(binDir, connID+"-driver")
	_ = os.WriteFile(binPath, []byte("#!/bin/sh\necho '{}'\n"), 0o700)
	connDir := filepath.Join(vaultDir, "connectors", connID)
	_ = os.MkdirAll(connDir, 0o755)
	manifest := map[string]interface{}{
		"schema_version": 1,
		"id":             connID,
		"description":    "Test Mail",
		"driver":         map[string]interface{}{"command": []string{binPath}},
		"transport":      map[string]interface{}{"kind": "stdio"},
		"capabilities": map[string]interface{}{
			"poll":   map[string]interface{}{"enabled": true},
			"offers": map[string]interface{}{"reply": map[string]interface{}{"verb": "reply", "delivery_mode": "send"}},
		},
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	_ = os.WriteFile(filepath.Join(connDir, "connector.json"), mb, 0o600)
	enabled := true
	_ = connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      connID,
		Enabled:        &enabled,
		DefaultAccount: "work",
		Accounts:       map[string]connector.AccountInstance{"work": {Email: "owner@example.com"}},
	})
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle: %v", err)
	}
	bb, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, bb); err != nil {
		t.Fatalf("ApplyTrustBundle: %v", err)
	}
}

func TestRFC0045ReadyToSendEscapeHatchesFailureSafeAtomicDiscardAndDonorMeta(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	setupEscapeTestReplyConnector(t, vaultDir, "work-mail")

	// Register an active untainted task so routing candidates and EligibleTasks are non-empty.
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "eng-rollout",
		Title:          "[Task:eng] Rollout tracker",
		Kind:           "task",
		Scope:          "eng",
		ConversationID: "aaaaaaaa-1111-2222-3333-444444444444",
		Status:         "active",
		CreatedAt:      now.Add(-time.Hour).Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}

	// Create 2 pending proposals linked to 1 multi-proposal donor card (tests both row-scoped and group-scoped).
	p1, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft 1",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-esc-1",
		Metadata:        map[string]string{"action": "reply", "recipients": "alice@example.com", "bodyPreview": "Option A"},
	})
	if err != nil {
		t.Fatalf("create p1: %v", err)
	}
	p2, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft 2",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-esc-1",
		Metadata:        map[string]string{"action": "reply", "recipients": "alice@example.com", "bodyPreview": "Option B"},
	})
	if err != nil {
		t.Fatalf("create p2: %v", err)
	}
	donor, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:               "ob-esc-multi",
		SourceSkill:      "inbox-triage",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		Connector:        "work-mail",
		Account:          "work",
		ThreadKey:        "th-esc-1",
		Title:            "Rollout check",
		Summary:          "Confirm rollout timing",
		ConnectorAnchors: []string{"change:github:org/repo#99"},
		ProposalIDs:      []string{p1.ID, p2.ID},
	}, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("outbox.Add(donor): %v", err)
	}

	// 1. LoadView hydrates MetaByID for DispSignoffContext donor AND preserves RT-9 (zero mutate verbs in SignCard.Actions).
	v, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if len(v.SignGroups) != 1 || !v.SignGroups[0].IsMulti || !v.SignGroups[0].DonorReplyable {
		t.Fatalf("expected 1 multi-proposal replyable SignGroup, got %+v", v.SignGroups)
	}
	for _, row := range v.SignGroups[0].Rows {
		for _, a := range row.Actions {
			if a.Class == "mutate" {
				t.Fatalf("RT-9 violation: mutate verb %q found in SignCard.Actions", a.Verb)
			}
		}
	}
	dMeta, ok := v.MetaByID[donor.ID]
	if !ok || dMeta.Kind != "signoff_context" || len(dMeta.PendingProposalIDs) != 2 || len(dMeta.StartTaskRefs) != 1 {
		t.Fatalf("expected hydrated signoff_context MetaByID with 2 pendingProposalIds and 1 ref, got ok=%v meta=%+v", ok, dMeta)
	}

	// Verify SSR HTML renders multi-proposal group donor footer + row-scoped Re-draft without Route on subrow.
	st := DashboardState{NeedsMeView: v}
	renderNeedsMeState(&st)
	if !strings.Contains(st.NeedsMeHTML, `data-group-escape="1"`) || !strings.Contains(st.NeedsMeHTML, `data-hq-action="sign-redraft"`) || !strings.Contains(st.NeedsMeHTML, `data-hq-action="sign-route-pick"`) {
		t.Fatalf("missing Ready-to-Send escape hatch buttons in SSR HTML")
	}

	// 2. Test failure-safe POST /api/prepared/draft-reply row-scoped discard (requireAll=false):
	origLS := lsReachableCheck
	lsReachableCheck = func(string) bool { return false }
	t.Cleanup(func() { lsReachableCheck = origLS })

	h := NewHandler(vaultDir)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
	csrf := extractCSRFFromHTML(t, getRec.Body.String())

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242"+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HQ-CSRF-Token", csrf)
		req.Header.Set("Origin", "http://127.0.0.1:4242")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// LS unavailable -> 503 AND p1 remains untouched!
	if rec := postJSON("/api/prepared/draft-reply", map[string]interface{}{
		"id": donor.ID, "itemRevision": 1, "direction": "keep brief", "discardProposalIds": []string{p1.ID},
	}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when LS unavailable, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, still := approvals.LoadPendingByID(vaultDir, p1.ID); !still {
		t.Fatalf("failure-safe violation: p1 was discarded despite 503 LS unavailable")
	}

	// LS reachable -> row-scoped Re-draft discards ONLY p1, leaves p2 pending, enqueues manual draft!
	lsReachableCheck = func(string) bool { return true }
	if rec := postJSON("/api/prepared/draft-reply", map[string]interface{}{
		"id": donor.ID, "itemRevision": 1, "direction": "keep brief", "discardProposalIds": []string{p1.ID},
	}); rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on row-scoped re-draft, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, still := approvals.LoadPendingByID(vaultDir, p1.ID); still {
		t.Fatalf("expected p1 discarded on row-scoped re-draft")
	}
	if _, still := approvals.LoadPendingByID(vaultDir, p2.ID); !still {
		t.Fatalf("expected sibling p2 preserved on row-scoped re-draft")
	}
	if evs, _ := events.List(vaultDir, "", false, 0); len(evs) != 1 || !events.IsOwnerInitiatedDraftEvent(evs[0]) {
		t.Fatalf("expected 1 manual draft event enqueued, got %+v", evs)
	}

	// 3. Test POST /api/needs-me/route with discardProposalIds (requireAll=true + failure-safe delivery):
	// Reload current revision (ReconcileSettledProposals may leave rev=1).
	curDonor, _ := outbox.GetByID(vaultDir, donor.ID)

	// Omitting discardProposalIds while p2 is pending -> 409 has_pending_proposals.
	if rec := postJSON("/api/needs-me/route", map[string]interface{}{
		"id": donor.ID, "itemRevision": curDonor.Revision, "verb": "route_pick", "taskSlug": "eng-rollout", "note": "Handle this",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 has_pending_proposals, got %d: %s", rec.Code, rec.Body.String())
	}

	// Unowned proposal ID -> 400 invalid_discard_proposal.
	if rec := postJSON("/api/needs-me/route", map[string]interface{}{
		"id": donor.ID, "itemRevision": curDonor.Revision, "verb": "route_pick", "taskSlug": "eng-rollout", "note": "Handle this",
		"discardProposalIds": []string{"prop-not-owned"},
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_discard_proposal, got %d: %s", rec.Code, rec.Body.String())
	}

	// Delivery failure -> 503 AND p2 remains 100% untouched!
	origDeliver := routeMessageDeliverer
	routeMessageDeliverer = func(string, string, string, string, kernel.DeliverMessageOptions) (string, error) {
		return "", errors.New("simulated LS down")
	}
	t.Cleanup(func() { routeMessageDeliverer = origDeliver })
	if rec := postJSON("/api/needs-me/route", map[string]interface{}{
		"id": donor.ID, "itemRevision": curDonor.Revision, "verb": "route_pick", "taskSlug": "eng-rollout", "note": "Handle this",
		"discardProposalIds": []string{p2.ID},
	}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on failed delivery, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, still := approvals.LoadPendingByID(vaultDir, p2.ID); !still {
		t.Fatalf("failure-safe violation: p2 was discarded despite delivery failure")
	}

	// Delivery succeeds -> p2 atomically discarded and donor card closed cleanly!
	routeMessageDeliverer = func(string, string, string, string, kernel.DeliverMessageOptions) (string, error) {
		return "ok", nil
	}
	if rec := postJSON("/api/needs-me/route", map[string]interface{}{
		"id": donor.ID, "itemRevision": curDonor.Revision, "verb": "route_pick", "taskSlug": "eng-rollout", "note": "Handle this",
		"discardProposalIds": []string{p2.ID},
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on route with discardProposalIds, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, still := approvals.LoadPendingByID(vaultDir, p2.ID); still {
		t.Fatalf("expected p2 atomically discarded after route delivery succeeded")
	}
	finalDonor, _ := outbox.GetByID(vaultDir, donor.ID)
	if !outbox.IsClosedStatus(finalDonor.Status) {
		t.Fatalf("expected donor card closed after route + discard, got status=%q", finalDonor.Status)
	}

	// 4. Test failure-safe POST /api/prepared/start-task with discardProposalIds:
	p3, _ := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft 3",
		Command:         "hq watch status",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-esc-3",
	})
	donor3, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "ob-esc-start",
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-esc-3",
		Title:       "Start task escape",
		Summary:     "summary",
		ProposalIDs: []string{p3.ID},
	}, now)

	origSpawn := startTaskDefaultSpawner
	startTaskDefaultSpawner = func(string, WorkspaceTaskSpawnRequest, func(string)) (string, error) {
		return "", errors.New("simulated spawn error")
	}
	t.Cleanup(func() { startTaskDefaultSpawner = origSpawn })

	// Spawn failure leaves p3 untouched!
	if rec := postJSON("/api/prepared/start-task", map[string]interface{}{
		"id": donor3.ID, "kind": "ask", "itemRevision": 1, "instruction": "Investigate manually",
		"discardProposalIds": []string{p3.ID},
	}); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on spawn error, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, still := approvals.LoadPendingByID(vaultDir, p3.ID); !still {
		t.Fatalf("failure-safe violation: p3 discarded despite spawn failure")
	}

	// Spawn succeeds -> task registered with SourceCardID AND p3 atomically discarded!
	startTaskDefaultSpawner = func(_ string, _ WorkspaceTaskSpawnRequest, onCreated func(string)) (string, error) {
		cid := "bbbbbbbb-1111-2222-3333-444444444444"
		if onCreated != nil {
			onCreated(cid)
		}
		return cid, nil
	}
	if rec := postJSON("/api/prepared/start-task", map[string]interface{}{
		"id": donor3.ID, "kind": "ask", "itemRevision": 1, "instruction": "Investigate manually",
		"discardProposalIds": []string{p3.ID},
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on start-task with discardProposalIds, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, still := approvals.LoadPendingByID(vaultDir, p3.ID); still {
		t.Fatalf("expected p3 atomically discarded after start-task succeeded")
	}

	// 5. Verify first-class Done ("alreadyHandled") on Ready-to-Send cards:
	//    - Non-RSI Ready-to-Send card renders `data-hq-action="sign-done"` and settles cleanly as reconciled_external (zero rejection penalty).
	//    - RSI proposal omits `sign-done` and refuses `alreadyHandled: true` with 400.
	pDone, _ := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft already handled offline",
		Command:         "hq connector apply-offer",
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-esc-done",
	})
	donorDone, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "ob-esc-done",
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-esc-done",
		Title:       "Handled offline DM",
		Summary:     "summary",
		ProposalIDs: []string{pDone.ID},
	}, now)
	pRSI, _ := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "rsi_apply",
		Summary:    "RSI tuning",
		Command:    "hq rsi apply",
		Metadata:   map[string]string{"rsiId": "rsi-done-guard"},
	})

	vDone, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{})
	if err != nil {
		t.Fatalf("LoadView(done): %v", err)
	}
	stDone := DashboardState{NeedsMeView: vDone}
	renderNeedsMeState(&stDone)
	if !strings.Contains(stDone.NeedsMeHTML, `data-hq-action="sign-done" data-id="`+pDone.ID+`"`) {
		t.Fatalf("expected Done button (sign-done) rendered for non-RSI Ready-to-Send card %s", pDone.ID)
	}
	if strings.Contains(stDone.NeedsMeHTML, `data-hq-action="sign-done" data-id="`+pRSI.ID+`"`) {
		t.Fatalf("RSI proposal %s must NOT render sign-done button", pRSI.ID)
	}

	// RSI refusal check.
	if rec := postJSON("/api/reject", map[string]interface{}{
		"id": pRSI.ID, "alreadyHandled": true, "closeDonor": true,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 refusing alreadyHandled on RSI proposal, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, still := approvals.LoadPendingByID(vaultDir, pRSI.ID); !still {
		t.Fatalf("RSI proposal %s must stay pending after refused alreadyHandled", pRSI.ID)
	}

	// Non-RSI Done -> 200, reconciled_external (not rejected), and donor closed.
	if rec := postJSON("/api/reject", map[string]interface{}{
		"id": pDone.ID, "alreadyHandled": true, "closeDonor": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on alreadyHandled Ready-to-Send card, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, still := approvals.LoadPendingByID(vaultDir, pDone.ID); still {
		t.Fatalf("expected %s reconciled away on alreadyHandled", pDone.ID)
	}
	gotDonorDone, _ := outbox.GetByID(vaultDir, donorDone.ID)
	if !outbox.IsClosedStatus(gotDonorDone.Status) {
		t.Fatalf("expected donor %s closed after alreadyHandled, got status=%q", donorDone.ID, gotDonorDone.Status)
	}
	recs, _ := approvals.LoadInterventions(vaultDir)
	foundReconciled := false
	for _, r := range recs {
		if r.Proposal.ID == pDone.ID {
			if r.Decision != "reconciled_external" {
				t.Fatalf("expected reconciled_external (zero rejection penalty) for %s, got %q", pDone.ID, r.Decision)
			}
			foundReconciled = true
		}
	}
	if !foundReconciled {
		t.Fatalf("expected reconciled_external intervention record for %s", pDone.ID)
	}

	// 6. Verify 0-LLM Edit & send (desktop-only):
	//    - Renders `data-hq-action="sign-edit-send"` on desktop DirectApproveEligible connector_offer cards.
	//    - Omitted on mobile (SanitizeStateForMobile forces DirectApproveEligible=false) and /api/approve/edit is NOT in mobileAllowedPostRoutes (MC-5).
	//    - POST /api/approve/edit executes with edited body and closes donor card.
	if mobileAllowedPostRoutes["/api/approve/edit"] {
		t.Fatalf("MC-5 violation: /api/approve/edit must NEVER be in mobileAllowedPostRoutes")
	}
	editCapture := filepath.Join(vaultDir, "edit_send_captured.json")
	editScript := filepath.Join(vaultDir, "edit_send.sh")
	if err := os.WriteFile(editScript, []byte("#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in --payload-file=*) cat \"${a#--payload-file=}\" > "+editCapture+" ;; esac; done\necho ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	editPayload := []byte(`{"schema_version":1,"connector":"work-mail","account":"work","action":"reply","thread_key":"th-esc-edit","body":"Old draft"}` + "\n")
	pEdit, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Editable draft",
		Command:         "hq connector apply-offer",
		CommandArgv:     []string{editScript, "connector", "apply-offer", "--payload-file={{payload_file}}"},
		TargetConnector: "work-mail",
		TargetAccount:   "work",
		TargetThreadKey: "th-esc-edit",
		PayloadBytes:    editPayload,
		Metadata: map[string]string{
			"connector":    "work-mail",
			"account":      "work",
			"action":       "reply",
			"deliveryMode": "direct_send",
			"recipients":   "alice@example.com",
			"threadKey":    "th-esc-edit",
			"bodyPreview":  "Old draft",
		},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(pEdit): %v", err)
	}
	donorEdit, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:          "ob-esc-edit",
		SourceSkill: "inbox-triage",
		Tier:        outbox.TierInterrupt,
		Tainted:     true,
		Connector:   "work-mail",
		Account:     "work",
		ThreadKey:   "th-esc-edit",
		Title:       "Editable reply card",
		Summary:     "summary",
		ProposalIDs: []string{pEdit.ID},
	}, now)

	vEdit, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{})
	if err != nil {
		t.Fatalf("LoadView(edit): %v", err)
	}
	stEdit := DashboardState{NeedsMeView: vEdit}
	renderNeedsMeState(&stEdit)
	if !strings.Contains(stEdit.NeedsMeHTML, `data-hq-action="sign-edit-send" data-id="`+pEdit.ID+`"`) {
		t.Fatalf("expected Edit & send button rendered on desktop DirectApproveEligible card %s", pEdit.ID)
	}
	mobEdit := SanitizeStateForMobile(stEdit, vaultDir, mobile.DefaultConfig(), true)
	if strings.Contains(mobEdit.NeedsMeHTML, `data-hq-action="sign-edit-send"`) {
		t.Fatalf("MC-5 violation: Edit & send button must NEVER render on mobile")
	}

	if rec := postJSON("/api/approve/edit", map[string]interface{}{
		"id": pEdit.ID, "sha256": pEdit.SHA256, "body": "Fresh owner edited text",
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST /api/approve/edit, got %d: %s", rec.Code, rec.Body.String())
	}
	rawCap, err := os.ReadFile(editCapture)
	if err != nil || !strings.Contains(string(rawCap), "Fresh owner edited text") {
		t.Fatalf("expected captured edited body, err=%v raw=%q", err, string(rawCap))
	}
	gotDonorEdit, _ := outbox.GetByID(vaultDir, donorEdit.ID)
	if !outbox.IsClosedStatus(gotDonorEdit.Status) {
		t.Fatalf("expected donor %s closed after edit-and-send, got status=%q", donorEdit.ID, gotDonorEdit.Status)
	}

	// 7. Verify Done ▾ -> Skip (won't do) via POST /api/prepared/resolve {"mode":"skip"}:
	//    Closes card neutrally as StatusActedHandled (zero RSI noise penalty, no Avoid rule) with DismissReason="skipped_by_user".
	skipCard, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "ob-skip-neutral",
		SourceSkill:   "inbox-triage",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		PrepCompleted: true,
		Connector:     "work-mail",
		Account:       "work",
		ThreadKey:     "th-skip-1",
		Title:         "Valid alert I choose to skip",
		Summary:       "summary",
	}, now)
	if rec := postJSON("/api/prepared/resolve", map[string]interface{}{
		"id": skipCard.ID, "mode": "skip",
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on skip resolve, got %d: %s", rec.Code, rec.Body.String())
	}
	gotSkip, _ := outbox.GetByID(vaultDir, skipCard.ID)
	if gotSkip.Status != outbox.StatusActedHandled || gotSkip.DismissReason != "skipped_by_user" {
		t.Fatalf("expected neutral StatusActedHandled + skipped_by_user, got status=%q reason=%q", gotSkip.Status, gotSkip.DismissReason)
	}
}

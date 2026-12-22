package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/mobile"
	"github.com/zjshen14/agy-hq/internal/needsme"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/webui"
	"github.com/zjshen14/agy-hq/internal/workspace"
)

var cuj74CSRFRe = regexp.MustCompile(`<meta\s+name="hq-csrf-token"\s+content="([^"]+)"`)

func cuj74ExtractCSRF(t *testing.T, html string) string {
	t.Helper()
	m := cuj74CSRFRe.FindStringSubmatch(html)
	if len(m) < 2 || strings.TrimSpace(m[1]) == "" {
		t.Fatalf("failed to extract CSRF token from console HTML")
	}
	return strings.TrimSpace(m[1])
}

func cuj74PostJSON(t *testing.T, h http.Handler, csrf, path, body string) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4242"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-HQ-CSRF-Token", csrf)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out map[string]interface{}
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr, out
}

// TestCUJ74_CardTaskLifecycleLinkageAndReverseSidebarSync verifies RFC-0046 end-to-end across all 3 acceptance blocks:
//  1. 3-turn dogfooding loop: 1-click Start: Investigate PROJ-123 -> In Progress (1) (Counts.N--, RT-5 BuildOpenCardIndex
//     purity, Work "From Needs Me" with strict HTML escaping) -> TurnCount >= 2 -> positive-only Reverse Sidebar Archive
//     (2A-Smart, ignoring missing trajectories & offline 503) -> task completed (SidebarArchived=true, zero worktree deletion)
//     & card settled via CloseIfFresh (ClearedToday.Auto++) -> paired [Undo] & post-CompletedAt Stop hook reactivation
//     enqueueing DesiredArchived=false so the next 60s reconciler tick never re-archives.
//  2. Abandoned kickoff (TurnCount <= 1) re-promoting with "Task archived (no reply) · Done?", LinkDraftOffer / Snooze
//     Revision++ immunity, genuine inbound reply re-promotion & Send update return to In Progress, and P0 tainted
//     thread_cooldown fix after StatusActedHandled.
//  3. Guarded 3A manual Done + [Undo] + keepTaskOpen + pinned/N:1 guardrails, Unlink task tombstones allowing fresh
//     Start task, black-box CLI + PreToolUse caller-trust denials for hq complete / hq archive, RT-9 SIGN immunity,
//     Path 3 Tier-0 ReconcileCardTaskLinks (closed ask, replied wait:, cleared ws:), and Mobile MC-7 scrubbing.
func TestCUJ74_CardTaskLifecycleLinkageAndReverseSidebarSync(t *testing.T) {
	env := setupHQEnv(t)
	vaultDir := env.vaultDir
	if out, err := env.run("", "init"); err != nil {
		t.Fatalf("hq init: %v\n%s", err, out)
	}
	now := time.Now().UTC().Truncate(time.Second)

	// Configure generic console link_rule so Start: Investigate PROJ-123 preset activates cleanly.
	cfgYAML := `console:
  link_rules:
    - pattern: 'PROJ-(\d+)\b'
      url: 'https://issues.example.com/browse/PROJ-$1'
      title: 'Issue'
      task_verb: investigate
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Install deterministic fake `agentapi` binary on PATH for black-box Start task spawning.
	stubDir := t.TempDir()
	agentAPIStub := fmt.Sprintf(`#!/bin/sh
dir='%s'
n=$(cat "$dir/count" 2>/dev/null || echo 0)
n=$((n + 1))
printf '%%s' "$n" > "$dir/count"
printf '74000000-0000-4000-8000-%%012d\n' "$n"
`, stubDir)
	if err := os.WriteFile(filepath.Join(stubDir, "agentapi"), []byte(agentAPIStub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// =========================================================================
	// BLOCK 1: Start task -> In Progress -> 2A-Smart Reverse Sidebar Archive -> [Undo] & Follow-Up Turn
	// =========================================================================
	hostileTitle := `<img src=x onerror=alert(74)> Investigate PROJ-123`
	_, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:               "card-loop-1",
		SourceSkill:      "inbox-triage",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		PrepCompleted:    true,
		Status:           outbox.StatusDelivered,
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "thr-proj-123",
		Title:            hostileTitle,
		Summary:          "Investigate latency spike in PROJ-123",
		ConnectorAnchors: []string{"url:issues.example.com/browse/PROJ-123"},
		SourceEventAt:    now.Add(-30 * time.Minute).Format(time.RFC3339),
	}, now.Add(-30*time.Minute))
	if err != nil {
		t.Fatalf("add card-loop-1: %v", err)
	}

	h := webui.NewHandler(vaultDir)
	getPage := func() string {
		t.Helper()
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET / returned %d", rr.Code)
		}
		return rr.Body.String()
	}
	initialHTML := getPage()
	csrf := cuj74ExtractCSRF(t, initialHTML)

	// Click 1-click Start: Investigate PROJ-123 preset.
	rrStart, startResp := cuj74PostJSON(t, h, csrf, "/api/prepared/start-task",
		`{"id":"card-loop-1","kind":"ask","itemRevision":1,"presetRefIndex":0,"presetVerb":"investigate"}`)
	if rrStart.Code != http.StatusOK || startResp["ok"] != true {
		t.Fatalf("Start task preset failed: %d %s", rrStart.Code, rrStart.Body.String())
	}
	loopSlug, _ := startResp["taskSlug"].(string)
	loopConvID, _ := startResp["conversationId"].(string)
	if loopSlug == "" || loopConvID == "" {
		t.Fatalf("expected taskSlug and conversationId from Start task, got %+v", startResp)
	}

	// Verify Counts.N == 0, InProgress == 1, RT-5 zero-oracle BuildOpenCardIndex, and Desktop SSR HTML + Work XSS escape.
	vAfterStart, err := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	if err != nil {
		t.Fatalf("LoadView: %v", err)
	}
	if vAfterStart.Counts.N != 0 || vAfterStart.Counts.InProgress != 1 || len(vAfterStart.InProgress) != 1 {
		t.Fatalf("expected N=0, InProgress=1 after Start task, got %+v", vAfterStart.Counts)
	}
	openIdx, err := needsme.BuildOpenCardIndex(vaultDir, now)
	if err != nil {
		t.Fatalf("BuildOpenCardIndex: %v", err)
	}
	if len(openIdx) != 1 || openIdx[0].ID != "card-loop-1" || openIdx[0].Lane != "DECIDE" {
		t.Fatalf("RT-5 violation: expected InProgress card emitted as Lane=DECIDE in BuildOpenCardIndex, got %+v", openIdx)
	}
	afterStartHTML := getPage()
	for _, want := range []string{
		`id="nm-in-progress-drawer" open>`,
		`>1 in progress</button>`,
		`From Needs Me:`,
		`&lt;img src=x onerror=alert(74)&gt; Investigate PROJ-123`,
	} {
		if !strings.Contains(afterStartHTML, want) {
			t.Fatalf("expected desktop console HTML to contain %q", want)
		}
	}
	if strings.Contains(afterStartHTML, `<img src=x onerror=alert(74)>`) {
		t.Fatalf("RT-1 XSS violation: raw hostile HTML rendered in console page")
	}

	// Simulate 2 interactive turns via black-box `hq hook stop` so TurnCount >= 2.
	tpLoop := filepath.Join(t.TempDir(), "loop-transcript.jsonl")
	writeTranscript := func(path string, lines ...map[string]interface{}) {
		t.Helper()
		var sb strings.Builder
		for _, rec := range lines {
			b, _ := json.Marshal(rec)
			sb.Write(b)
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeTranscript(tpLoop,
		map[string]interface{}{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "created_at": now.Add(-15 * time.Minute).Format(time.RFC3339), "content": "Investigate PROJ-123"},
		map[string]interface{}{"step_index": 1, "type": "USER_INPUT", "status": "DONE", "created_at": now.Add(-10 * time.Minute).Format(time.RFC3339), "content": "Looks good, wrap up"},
	)
	stopPayload1, _ := json.Marshal(map[string]interface{}{
		"conversationId": loopConvID,
		"transcriptPath": tpLoop,
		"lastUserInput":  "Looks good, wrap up",
		"lastReplyText":  "Confirmed root cause and verified fix.",
	})
	if out, err := env.run(string(stopPayload1), "hook", "stop"); err != nil {
		t.Fatalf("hq hook stop (loop): %v\n%s", err, out)
	}
	// Backdate task LastUpdatedAt by 2m so reverse-sidebar timestamp/grace check passes deterministically.
	if err := kernel.UpdateTasks(vaultDir, func(tasks []kernel.ActiveTask) ([]kernel.ActiveTask, bool, error) {
		for i := range tasks {
			if tasks[i].TaskSlug == loopSlug {
				if tasks[i].TurnCount < 2 {
					tasks[i].TurnCount = 2
				}
				tasks[i].LastUpdatedAt = now.Add(-2 * time.Minute).Format(time.RFC3339)
				return tasks, true, nil
			}
		}
		return tasks, false, nil
	}); err != nil {
		t.Fatal(err)
	}

	// Register a second active task whose trajectory is intentionally missing from LS (must NEVER infer deletion).
	const missingConvID = "74000000-0000-4000-8000-999999999901"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-missing-ls",
		Title:          "[Task:core] Missing from LS",
		Kind:           "task",
		ConversationID: missingConvID,
		Status:         "active",
		TurnCount:      3,
		CreatedAt:      now.Add(-20 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	// Mock LS ConnectRPC server for positive-only Reverse Sidebar Archive Sync.
	const lsCSRF = "cuj74-ls-csrf"
	var (
		lsMu      sync.Mutex
		lsOffline bool
		lsTrajMap = make(map[string]kernel.LSTrajectorySummary)
	)
	lsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-codeium-csrf-token") != lsCSRF {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		lsMu.Lock()
		defer lsMu.Unlock()
		if lsOffline {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetAllCascadeTrajectories":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"trajectorySummaries": lsTrajMap})
		default:
			http.NotFound(w, r)
		}
	}))
	defer lsSrv.Close()
	sbCfg := kernel.SidebarSyncConfig{BaseURL: lsSrv.URL, CSRFToken: lsCSRF}

	// Offline LS (503) -> error returned and zero state mutations.
	lsMu.Lock()
	lsOffline = true
	lsMu.Unlock()
	if repOff, rErr := kernel.ReconcileSidebarArchives(vaultDir, sbCfg, now); rErr == nil || repOff.Changed() {
		t.Fatalf("expected offline LS error with zero changes, got rep=%+v err=%v", repOff, rErr)
	}
	lsMu.Lock()
	lsOffline = false
	lsTrajMap[loopConvID] = kernel.LSTrajectorySummary{
		Status: "CASCADE_RUN_STATUS_IDLE",
		Annotations: kernel.LSConversationAnnotations{
			Title:                   "[Task:core] PROJ-123",
			Archived:                true,
			ArchivalStatusTimestamp: now.Format(time.RFC3339),
		},
	}
	lsMu.Unlock()

	// Run 2A-Smart ReconcileSidebarArchives: completes loopSlug (SidebarArchived=true) + settles card-loop-1 via CloseIfFresh.
	rep1, err := kernel.ReconcileSidebarArchives(vaultDir, sbCfg, now)
	if err != nil {
		t.Fatalf("ReconcileSidebarArchives: %v", err)
	}
	if len(rep1.CompletedSlugs) != 1 || rep1.CompletedSlugs[0] != loopSlug {
		t.Fatalf("expected %s completed by 2A-Smart, got %+v", loopSlug, rep1)
	}
	if len(rep1.ClosedCardIDs) != 1 || rep1.ClosedCardIDs[0] != "card-loop-1" {
		t.Fatalf("expected card-loop-1 auto-settled by 2A-Smart, got %+v", rep1)
	}
	gotLoopCard, err := outbox.GetByID(vaultDir, "card-loop-1")
	if err != nil || gotLoopCard.Status != outbox.StatusActedHandled || gotLoopCard.AutoClosedReason != "sidebar_archived:"+loopSlug {
		t.Fatalf("expected card-loop-1 acted_handled with AutoClosedReason=sidebar_archived:%s, got status=%q reason=%q err=%v",
			loopSlug, gotLoopCard.Status, gotLoopCard.AutoClosedReason, err)
	}
	// Verify ClearedToday.Auto incremented and missingConvID was untouched.
	vPostArchive, _ := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	if vPostArchive.ClearedToday.Auto < 1 {
		t.Fatalf("expected ClearedToday.Auto >= 1 after 2A-Smart sidebar archive, got %+v", vPostArchive.ClearedToday)
	}
	tasksPost1, _ := kernel.ListTasks(vaultDir)
	for _, tk := range tasksPost1 {
		if tk.TaskSlug == loopSlug && (tk.Status != "completed" || !tk.SidebarArchived) {
			t.Fatalf("expected %s completed+SidebarArchived, got %+v", loopSlug, tk)
		}
		if tk.TaskSlug == "task-missing-ls" && tk.Status != "active" {
			t.Fatalf("missing LS trajectory must NEVER infer deletion/archive, got %+v", tk)
		}
	}

	// Click [Undo] -> restores both card-loop-1 and loopSlug, enqueues DesiredArchived=false, and blocks re-archive on next tick!
	rrUndoLoop, undoLoopResp := cuj74PostJSON(t, h, csrf, "/api/prepared/undo",
		fmt.Sprintf(`{"id":"card-loop-1","previousStatus":"delivered","reopenTaskSlug":%q}`, loopSlug))
	if rrUndoLoop.Code != http.StatusOK || undoLoopResp["reopenedTaskSlug"] != loopSlug || undoLoopResp["queuedSidebarUnarchive"] != true {
		t.Fatalf("expected [Undo] to reopen %s and enqueue sidebar unarchive, got %d: %s", loopSlug, rrUndoLoop.Code, rrUndoLoop.Body.String())
	}
	if !kernel.HasQueuedSidebarUnarchive(vaultDir, loopConvID) {
		t.Fatalf("expected HasQueuedSidebarUnarchive(%q) == true", loopConvID)
	}
	repAfterUndo, err := kernel.ReconcileSidebarArchives(vaultDir, sbCfg, now.Add(60*time.Second))
	if err != nil {
		t.Fatalf("ReconcileSidebarArchives after undo: %v", err)
	}
	if repAfterUndo.Changed() || repAfterUndo.SkippedReasons[loopSlug] != "queued_unarchive" {
		t.Fatalf("expected queued_unarchive guard to prevent re-archiving %s, got %+v", loopSlug, repAfterUndo)
	}

	// Follow-up user turn via black-box `hq hook stop` on a completed+SidebarArchived task reactivates + enqueues DesiredArchived=false!
	const followConvID = "74000000-0000-4000-8000-999999999902"
	compAt := now.Add(-10 * time.Minute)
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:        "task-followup-reactivate",
		Title:           "[Task:core] Follow-up Reactivate",
		Kind:            "task",
		ConversationID:  followConvID,
		Status:          "completed",
		TurnCount:       2,
		CreatedAt:       compAt.Add(-30 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:   compAt.Format(time.RFC3339),
		CompletedAt:     compAt.Format(time.RFC3339),
		SidebarArchived: true,
	}); err != nil {
		t.Fatal(err)
	}
	tpFollow := filepath.Join(t.TempDir(), "followup-transcript.jsonl")
	writeTranscript(tpFollow,
		map[string]interface{}{"step_index": 0, "type": "USER_INPUT", "status": "DONE", "created_at": compAt.Add(3 * time.Minute).Format(time.RFC3339), "content": "One more question"},
	)
	stopFollow, _ := json.Marshal(map[string]interface{}{
		"conversationId": followConvID,
		"transcriptPath": tpFollow,
		"lastUserInput":  "One more question",
		"lastReplyText":  "Answered follow-up.",
	})
	if out, err := env.run(string(stopFollow), "hook", "stop"); err != nil {
		t.Fatalf("hq hook stop (followup): %v\n%s", err, out)
	}
	if !kernel.HasQueuedSidebarUnarchive(vaultDir, followConvID) {
		t.Fatalf("expected follow-up user turn to enqueue DesiredArchived=false for %s", followConvID)
	}
	tasksFollow, _ := kernel.ListTasks(vaultDir)
	for _, tk := range tasksFollow {
		if tk.TaskSlug == "task-followup-reactivate" && (tk.Status != "active" || tk.SidebarArchived || tk.CompletedAt != "") {
			t.Fatalf("expected task-followup-reactivate reactivated to active, got %+v", tk)
		}
	}

	// =========================================================================
	// BLOCK 2: Abandoned Kickoff (TurnCount <= 1), LinkDraftOffer/Snooze Immunity,
	//          New-Reply Re-Promotion + Send update, and P0 thread_cooldown Fix
	// =========================================================================
	const abConvID = "74000000-0000-4000-8000-999999999903"
	itAb, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "card-abandoned",
		Tier:          outbox.TierInterrupt,
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Title:         "Abandoned kickoff PROJ-201",
	}, now.Add(-40*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-abandoned",
		Title:          "[Task:core] Abandoned",
		Kind:           "task",
		ConversationID: abConvID,
		Status:         "active",
		TurnCount:      1,
		SourceCardID:   itAb.ID,
		CreatedAt:      now.Add(-35 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-30 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itAb.ID,
		CardKind:      "ask",
		TaskSlug:      "task-abandoned",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(itAb),
		State:         kernel.LinkStateActive,
	}, now.Add(-35*time.Minute)); err != nil {
		t.Fatal(err)
	}
	lsMu.Lock()
	lsTrajMap[abConvID] = kernel.LSTrajectorySummary{
		Status: "CASCADE_RUN_STATUS_IDLE",
		Annotations: kernel.LSConversationAnnotations{
			Title:                   "[Task:core] Abandoned",
			Archived:                true,
			ArchivalStatusTimestamp: now.Format(time.RFC3339),
		},
	}
	lsMu.Unlock()
	repAb, err := kernel.ReconcileSidebarArchives(vaultDir, sbCfg, now)
	if err != nil {
		t.Fatalf("ReconcileSidebarArchives (abandoned): %v", err)
	}
	if len(repAb.RePromotedCardIDs) != 1 || repAb.RePromotedCardIDs[0] != "card-abandoned" {
		t.Fatalf("expected card-abandoned re-promoted (not closed) for TurnCount<=1, got %+v", repAb)
	}
	gotAb, _ := outbox.GetByID(vaultDir, "card-abandoned")
	if outbox.IsClosedStatus(gotAb.Status) {
		t.Fatalf("TurnCount<=1 sidebar archive MUST NOT close card-abandoned, got %q", gotAb.Status)
	}
	vAb, _ := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	var foundAb bool
	for _, c := range vAb.Decide {
		if c.ID == "card-abandoned" {
			foundAb = true
			if c.TaskNotice != needsme.TaskNoticeArchivedNoReply {
				t.Fatalf("expected TaskNotice=archived_no_reply on card-abandoned, got %q", c.TaskNotice)
			}
		}
	}
	if !foundAb {
		t.Fatalf("expected card-abandoned surfaced in Action Required (Decide)")
	}

	// LinkDraftOffer & Snooze Revision++ immunity vs genuine inbound reply re-promotion.
	itImm, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "card-draft-immune",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Status:        outbox.StatusDelivered,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-immune-1",
		Title:         "Draft-offer immune PROJ-202",
		SourceEventAt: now.Add(-40 * time.Minute).Format(time.RFC3339),
	}, now.Add(-40*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	immWatermark := outbox.InboundContentAt(itImm)
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "task-immune",
		Title:          "[Task:core] Immune",
		Kind:           "task",
		ConversationID: "74000000-0000-4000-8000-999999999904",
		Status:         "active",
		TurnCount:      3,
		SourceCardID:   itImm.ID,
		CreatedAt:      now.Add(-35 * time.Minute).Format(time.RFC3339),
		LastUpdatedAt:  now.Add(-5 * time.Minute).Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID:        itImm.ID,
		CardKind:      "ask",
		TaskSlug:      "task-immune",
		Relation:      kernel.LinkRelationSpawned,
		CardContentAt: immWatermark,
		State:         kernel.LinkStateActive,
	}, now.Add(-35*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Bump Revision++ via real Draft reply -> LinkDraftOffer -> Reject draft, plus Snooze+Wake -> MUST stay in InProgress!
	propDisc, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Draft reply to discard",
		Command:         "hq watch status",
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-immune-1",
	})
	if err != nil {
		t.Fatalf("create propDisc: %v", err)
	}
	if _, err := outbox.LinkDraftOffer(vaultDir, itImm.ID, propDisc, now.Add(-20*time.Minute)); err != nil {
		t.Fatalf("LinkDraftOffer: %v", err)
	}
	if err := approvals.RejectProposalWithOptions(vaultDir, propDisc.ID, approvals.RejectOptions{
		Reason:         "Discarded draft",
		SuppressResume: true,
	}); err != nil {
		t.Fatalf("RejectProposalWithOptions: %v", err)
	}
	if _, err := outbox.SnoozeWithPredicate(vaultDir, itImm.ID, now.Add(-15*time.Minute).Format(time.RFC3339), nil, now.Add(-19*time.Minute)); err != nil {
		t.Fatalf("SnoozeWithPredicate: %v", err)
	}
	if _, err := outbox.WakeItem(vaultDir, itImm.ID, now.Add(-14*time.Minute)); err != nil {
		t.Fatalf("WakeItem: %v", err)
	}
	itImmAfterBump, _ := outbox.GetByID(vaultDir, itImm.ID)
	if itImmAfterBump.Revision <= 1 {
		t.Fatalf("expected Revision > 1 after LinkDraftOffer+Snooze, got %d", itImmAfterBump.Revision)
	}
	if outbox.HasInboundContentAfter(itImmAfterBump, immWatermark) {
		t.Fatalf("LinkDraftOffer/Snooze MUST NOT advance InboundContentAt past %q", immWatermark)
	}
	vImm1, _ := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	var immInProg bool
	for _, c := range vImm1.InProgress {
		if c.ID == itImm.ID {
			immInProg = true
		}
	}
	if !immInProg {
		t.Fatalf("expected card-draft-immune to remain in InProgress despite non-inbound Revision++")
	}

	// Genuine inbound reply advances InboundContentAt > CardContentAt -> re-promotes to Action Required with new_update!
	_, _, err = outbox.AddWithOptions(vaultDir, outbox.OutboxItem{
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-immune-1",
		Title:         "Draft-offer immune PROJ-202",
		Summary:       "New reply arrived on thread",
		SourceEventAt: now.Add(-2 * time.Minute).Format(time.RFC3339),
	}, outbox.AddOptions{UpdateExisting: true, UpdateSummary: "New reply arrived on thread"}, now.Add(-2*time.Minute))
	if err != nil {
		t.Fatalf("add inbound update on thr-immune-1: %v", err)
	}
	vImm2, _ := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	var immRePromoted bool
	for _, c := range vImm2.Decide {
		if c.ID == itImm.ID && c.TaskNotice == needsme.TaskNoticeNewUpdate {
			immRePromoted = true
		}
	}
	if !immRePromoted {
		t.Fatalf("expected genuine inbound reply to re-promote card-draft-immune to Decide with TaskNoticeNewUpdate")
	}

	// P0 thread_cooldown fix: new inbound reply <4h after StatusActedHandled is NOT dropped; replay IS dropped!
	cdTime := now.Add(-1 * time.Hour)
	itCD, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:               "card-cooldown",
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		PrepCompleted:    true,
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "thr-cooldown-p0",
		Title:            "Thread cooldown test",
		SourceEventAt:    cdTime.Format(time.RFC3339),
		ProcessedItemIDs: []string{"msg-cd-1"},
	}, cdTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := outbox.RecordDecisionOutcome(vaultDir, itCD.ID, outbox.StatusActedHandled, "", "", "", "Resolved", cdTime.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Replay of already-seen ProcessedItemIDs / older SourceEventAt within 4h -> deduped/dropped.
	_, replayDeduped, err := outbox.Add(vaultDir, outbox.OutboxItem{
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "thr-cooldown-p0",
		Title:            "Thread cooldown test",
		SourceEventAt:    cdTime.Add(20 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"msg-cd-1"},
	}, cdTime.Add(20*time.Minute))
	if err != nil || !replayDeduped {
		t.Fatalf("expected replay of seen ProcessedItemID to stay deduped, got deduped=%v err=%v", replayDeduped, err)
	}
	// Genuine NEW reply within 4h (SourceEventAt > ActedAt + unseen ProcessedItemIDs) -> MUST NOT be dropped!
	newReplyItem, newReplyDeduped, err := outbox.Add(vaultDir, outbox.OutboxItem{
		Tier:             outbox.TierInterrupt,
		Tainted:          true,
		EmitterClass:     "tainted",
		PrepCompleted:    true,
		Connector:        "gmail",
		Account:          "work",
		ThreadKey:        "thr-cooldown-p0",
		Title:            "New reply after closure",
		SourceEventAt:    cdTime.Add(30 * time.Minute).Format(time.RFC3339),
		ProcessedItemIDs: []string{"msg-cd-2"},
	}, cdTime.Add(30*time.Minute))
	if err != nil || newReplyDeduped || outbox.IsClosedStatus(newReplyItem.Status) {
		t.Fatalf("P0 thread_cooldown regression: genuine reply <4h after acted_handled was dropped! deduped=%v item=%+v err=%v", newReplyDeduped, newReplyItem, err)
	}

	// =========================================================================
	// BLOCK 3: 3A Done + [Undo] + Guardrails, Unlink Tombstone, CLI/Hook Trust,
	//          RT-9 SIGN Immunity, Path 3 Tier-0 Reconciler & Mobile MC-7
	// =========================================================================
	// 3.1: 3A clean Done auto-completes 1:1 task; Undo reopens both; keepTaskOpen keeps task active.
	it3A, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "card-done3a", Tier: outbox.TierInterrupt, PrepCompleted: true, Status: outbox.StatusDelivered, Title: "Clean 3A PROJ-301",
	}, now.Add(-30*time.Minute))
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "task-done3a", Title: "[Task:core] Clean 3A", Kind: "task",
		ConversationID: "74000000-0000-4000-8000-999999999905", Status: "active", TurnCount: 2, SourceCardID: it3A.ID,
		CreatedAt: now.Add(-25 * time.Minute).Format(time.RFC3339), LastUpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	})
	_, _ = kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID: it3A.ID, CardKind: "ask", TaskSlug: "task-done3a", Relation: kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(it3A), State: kernel.LinkStateActive,
	}, now.Add(-25*time.Minute))

	rr3A, resp3A := cuj74PostJSON(t, h, csrf, "/api/prepared/resolve", `{"id":"card-done3a"}`)
	if rr3A.Code != http.StatusOK || resp3A["completedTaskSlug"] != "task-done3a" {
		t.Fatalf("3A expected completedTaskSlug=task-done3a, got %d: %s", rr3A.Code, rr3A.Body.String())
	}
	rr3AUndo, resp3AUndo := cuj74PostJSON(t, h, csrf, "/api/prepared/undo", `{"id":"card-done3a","previousStatus":"delivered","reopenTaskSlug":"task-done3a"}`)
	if rr3AUndo.Code != http.StatusOK || resp3AUndo["reopenedTaskSlug"] != "task-done3a" {
		t.Fatalf("3A paired undo failed: %d: %s", rr3AUndo.Code, rr3AUndo.Body.String())
	}
	rr3AKeep, resp3AKeep := cuj74PostJSON(t, h, csrf, "/api/prepared/resolve", `{"id":"card-done3a","keepTaskOpen":true}`)
	if rr3AKeep.Code != http.StatusOK || resp3AKeep["keptTaskSlug"] != "task-done3a" || resp3AKeep["keptTaskReason"] != "user_kept" {
		t.Fatalf("3A keepTaskOpen failed: %d: %s", rr3AKeep.Code, rr3AKeep.Body.String())
	}

	// 3.2: Unlink task tombstones legacy SourceCardID so Start task succeeds without 409 already_started.
	_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "card-unlink-legacy", Tier: outbox.TierInterrupt, PrepCompleted: true, Status: outbox.StatusDelivered, Title: "Legacy unlink PROJ-302",
	}, now.Add(-30*time.Minute))
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "task-unlink-legacy", Title: "[Task:core] Legacy Unlink", Kind: "task",
		ConversationID: "74000000-0000-4000-8000-999999999906", Status: "active", TurnCount: 2, SourceCardID: "card-unlink-legacy",
		CreatedAt: now.Add(-25 * time.Minute).Format(time.RFC3339), LastUpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	})
	rrUnlink, respUnlink := cuj74PostJSON(t, h, csrf, "/api/needs-me/unlink-card", `{"id":"card-unlink-legacy","taskSlug":"task-unlink-legacy"}`)
	if rrUnlink.Code != http.StatusOK || respUnlink["unlinked"] != true {
		t.Fatalf("unlink-card failed: %d: %s", rrUnlink.Code, rrUnlink.Body.String())
	}
	rrRespawn, respRespawn := cuj74PostJSON(t, h, csrf, "/api/prepared/start-task",
		`{"id":"card-unlink-legacy","kind":"ask","itemRevision":1,"instruction":"Fresh task after unlink"}`)
	if rrRespawn.Code != http.StatusOK || respRespawn["ok"] != true {
		t.Fatalf("expected Start task after unlink to succeed (not 409), got %d: %s", rrRespawn.Code, rrRespawn.Body.String())
	}

	// 3.3: Black-box caller-trust guards on hq complete & hq archive (PreToolUse + CLI) for [Auto], subagent, and tainted.
	const (
		autoConv    = "74000000-0000-4000-8000-aaaaaaaaaa01"
		taintedConv = "74000000-0000-4000-8000-aaaaaaaaaa02"
	)
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-cuj74", Title: "[Auto] worker", Kind: "auto", ConversationID: autoConv, Status: "active", LastUpdatedAt: now.Format(time.RFC3339),
	})
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "tainted-cuj74", Title: "[Task:prepared] reader", Kind: "task", ConversationID: taintedConv, Status: "active", LastUpdatedAt: now.Format(time.RFC3339),
	})
	if _, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: taintedConv, Source: "watcher_read", Connector: "gmail", ItemKeys: []string{"th-t"}, TaintedAt: now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"hq --vault=/tmp/v complete task-done3a",
		"hq exec-sandboxed -- hq archive task-done3a",
	} {
		prePayload, _ := json.Marshal(map[string]interface{}{
			"conversationId": taintedConv,
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": cmd},
			},
		})
		out, err := env.run(string(prePayload), "hook", "pre-tool")
		if err != nil {
			t.Fatalf("hq hook pre-tool failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, `"deny"`) {
			t.Fatalf("expected PreToolUse deny for tainted caller running %q, got: %s", cmd, out)
		}
	}
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + autoConv}, "complete", "task-done3a"); err == nil {
		t.Fatalf("expected CLI hq complete denied for [Auto] caller, succeeded: %s", out)
	}
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + taintedConv}, "archive", "task-done3a", "--no-sidebar"); err == nil {
		t.Fatalf("expected CLI hq archive denied for tainted caller, succeeded: %s", out)
	}

	// 3.4: RT-9 SIGN immunity on task complete.
	propRT9, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "connector_offer",
		Summary:    "Send reply for PROJ-303",
		Command:    "hq watch status",
	})
	if err != nil {
		t.Fatal(err)
	}
	itSign, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "card-rt9-sign", Tier: outbox.TierInterrupt, PrepCompleted: true, Status: outbox.StatusDelivered,
		Title: "Pending draft PROJ-303", ProposalIDs: []string{propRT9.ID},
	}, now.Add(-20*time.Minute))
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "task-rt9-sign", Title: "[Task:core] RT9", Kind: "task",
		ConversationID: "74000000-0000-4000-8000-999999999907", Status: "active", TurnCount: 2, SourceCardID: itSign.ID,
		CreatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339), LastUpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	})
	_, _ = kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID: itSign.ID, CardKind: "ask", TaskSlug: "task-rt9-sign", Relation: kernel.LinkRelationSpawned,
		CardContentAt: outbox.InboundContentAt(itSign), State: kernel.LinkStateActive,
	}, now.Add(-15*time.Minute))
	rrRT9, respRT9 := cuj74PostJSON(t, h, csrf, "/api/tasks/complete", `{"slug":"task-rt9-sign"}`)
	if rrRT9.Code != http.StatusOK || respRT9["ok"] != true {
		t.Fatalf("complete task-rt9-sign failed: %d %s", rrRT9.Code, rrRT9.Body.String())
	}
	keptRT9, _ := respRT9["keptReasons"].(map[string]interface{})
	if keptRT9["card-rt9-sign"] != "pending_proposal" {
		t.Fatalf("RT-9 violation: expected card-rt9-sign kept with pending_proposal, got %+v", respRT9)
	}
	if _, ok := approvals.LoadPendingByID(vaultDir, propRT9.ID); !ok {
		t.Fatalf("RT-9 violation: pending proposal %s disappeared on task complete", propRT9.ID)
	}

	// 3.5: Path 3 Tier-0 ReconcileCardTaskLinks (closed ask + replied wait: + cleared ws:).
	itT0, _, _ := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "card-t0-ask", Tier: outbox.TierInterrupt, PrepCompleted: true, Status: outbox.StatusActedHandled, Title: "Externally closed PROJ-304",
	}, now.Add(-20*time.Minute))
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "task-t0-ask", Title: "[Task:core] Tier0 Ask", Kind: "task",
		ConversationID: "74000000-0000-4000-8000-999999999908", Status: "active", TurnCount: 2, SourceCardID: itT0.ID,
		CreatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339), LastUpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	})
	_, _ = kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID: itT0.ID, CardKind: "ask", TaskSlug: "task-t0-ask", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateActive,
	}, now.Add(-15*time.Minute))

	if _, err := kernel.AddGoal(vaultDir, "goal-t0", "Ship v0.5", "core", "", now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, wEntry, err := kernel.AddWaitingOnWithOptions(vaultDir, kernel.WaitingOnOptions{
		GoalSlug: "goal-t0", Counterparty: "Alice", Channel: "mail", Summary: "Signoff",
	}, now.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.MarkWaitingReplied(vaultDir, "goal-t0", wEntry.ID, now.Add(-10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	waitCardID := "wait:goal-t0:" + wEntry.ID
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "task-t0-wait", Title: "[Task:core] Tier0 Wait", Kind: "task",
		ConversationID: "74000000-0000-4000-8000-999999999909", Status: "active", TurnCount: 2, SourceCardID: waitCardID,
		CreatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339), LastUpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	})
	_, _ = kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID: waitCardID, CardKind: "wait", TaskSlug: "task-t0-wait", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateActive,
	}, now.Add(-15*time.Minute))

	if err := workspace.UpdateLedger(vaultDir, func(l *workspace.Ledger) (bool, error) {
		l.Put(workspace.LedgerEntry{
			Provider: "acme/vcs", WorkspaceID: "cuj74-ws", Name: "cuj74-ws",
			Root:      filepath.Join(t.TempDir(), "ws"),
			Ownership: workspace.OwnershipAttached,
			Status:    workspace.LedgerStatus{State: workspace.StateClean, RefreshedAt: now.Format(time.RFC3339)},
		})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "task-t0-ws", Title: "[Task:core] Tier0 WS", Kind: "task",
		ConversationID: "74000000-0000-4000-8000-999999999910", Status: "active", TurnCount: 2, SourceCardID: "ws:acme/vcs:cuj74-ws",
		CreatedAt: now.Add(-15 * time.Minute).Format(time.RFC3339), LastUpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	})
	_, _ = kernel.UpsertCardTaskLink(vaultDir, kernel.CardTaskLink{
		CardID: "ws:acme/vcs:cuj74-ws", CardKind: "workspace", TaskSlug: "task-t0-ws", Relation: kernel.LinkRelationSpawned, State: kernel.LinkStateActive,
	}, now.Add(-15*time.Minute))

	repT0, err := kernel.ReconcileCardTaskLinks(vaultDir, now)
	if err != nil {
		t.Fatalf("ReconcileCardTaskLinks: %v", err)
	}
	compSet := make(map[string]bool)
	for _, s := range repT0.CompletedTaskSlugs {
		compSet[s] = true
	}
	for _, wantSlug := range []string{"task-t0-ask", "task-t0-wait", "task-t0-ws"} {
		if !compSet[wantSlug] {
			t.Fatalf("Path 3 expected %s auto-completed, got %+v", wantSlug, repT0)
		}
	}

	// 3.6: Mobile MC-7 strict_redacted scrubbing & collapsed In Progress drawer.
	vFinal, _ := needsme.LoadView(vaultDir, now, needsme.ViewOptions{DeriveActions: true})
	allTasks, _ := kernel.ListTasks(vaultDir)
	desktopState := webui.DashboardState{
		VaultDir:    vaultDir,
		Tasks:       allTasks,
		NeedsMeView: vFinal,
		NeedsMe: &webui.NeedsMeClientPayload{
			Counts:          vFinal.Counts,
			TaskLinkedCards: vFinal.TaskLinkedCards,
		},
	}
	if len(desktopState.Tasks) > 0 {
		desktopState.Tasks[0].LastSummary = "Touched " + vaultDir + "/secret.go"
	}
	mobStrict := webui.SanitizeStateForMobile(desktopState, vaultDir, mobile.DefaultConfig(), true)
	if len(mobStrict.Tasks) > 0 && mobStrict.Tasks[0].LastSummary != "" {
		t.Fatalf("MC-7 strict_redacted violation: Task.LastSummary was not blanked: %q", mobStrict.Tasks[0].LastSummary)
	}
	if strings.Contains(mobStrict.NeedsMeHTML, `id="nm-in-progress-drawer" open>`) {
		t.Fatalf("Mobile In Progress drawer must stay collapsed")
	}
	if strings.Contains(mobStrict.NeedsMeHTML, vaultDir) {
		t.Fatalf("MC-7 violation: mobile NeedsMeHTML leaked VaultDir")
	}
}

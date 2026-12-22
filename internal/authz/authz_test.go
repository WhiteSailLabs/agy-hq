package authz

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestValidateProfileEnforcesNI1ThroughNI5(t *testing.T) {
	// NI-1: untrusted ingress + private read + auto egress MUST fail
	badNI1 := BuildScopedDelegate(taint.Record{
		ConvID: "c1",
		Source: "delegate",
		Grant: &taint.SessionGrant{
			GrantID:    "g1",
			Profile:    string(ProfileScopedDelegate),
			EgressMode: "auto_reply",
			Tasks:      []string{"billing-v2"},
		},
	})
	badNI1.Reads.InboxBoundBatch = true
	if err := ValidateProfile(badNI1); err == nil {
		t.Fatalf("expected NI-1 violation when combining InboxBoundBatch + EgressFilteredReply")
	}

	// NI-1 verb guard: scoped_delegate cannot hold `status` or `memory lookup`
	badVerb := BuildScopedDelegate(taint.Record{
		ConvID: "c2",
		Source: "delegate",
		Grant: &taint.SessionGrant{
			GrantID:        "g2",
			Profile:        string(ProfileScopedDelegate),
			AllowedHQVerbs: []string{"delegate read-request", "memory lookup"},
		},
	})
	if badVerb.Profile != ProfileFailClosed {
		t.Fatalf("expected BuildScopedDelegate with forbidden verb to clamp to ProfileFailClosed, got %s", badVerb.Profile)
	}

	// NI-2: untrusted ingress cannot hold WorkspaceEditsLeased
	badNI2 := BuildQuarantinedReader(taint.Record{ConvID: "c3", Source: "gmail"})
	badNI2.Writes.WorkspaceEditsLeased = true
	if err := ValidateProfile(badNI2); err == nil {
		t.Fatalf("expected NI-2 violation on workspace writes under untrusted ingress")
	}

	// NI-2: non-background_read_only untrusted profiles cannot adopt ContextBackgroundBrief or ExecStrictReadOnly
	badQRProj := BuildQuarantinedReader(taint.Record{ConvID: "c3b", Source: "gmail"})
	badQRProj.ContextProjection = ContextBackgroundBrief
	if err := ValidateProfile(badQRProj); err == nil {
		t.Fatalf("expected NI-2 violation when quarantined_reader uses ContextBackgroundBrief")
	}
	badQRExec := BuildQuarantinedReader(taint.Record{ConvID: "c3c", Source: "gmail"})
	badQRExec.Exec.Mode = ExecStrictReadOnly
	if err := ValidateProfile(badQRExec); err == nil {
		t.Fatalf("expected NI-2 violation when quarantined_reader uses ExecStrictReadOnly")
	}

	// NI-1/NI-2/NI-3/NI-5 checks specifically on ProfileBackgroundReadOnly
	baseBG := BuildBackgroundReadOnly(taint.Record{
		ConvID: "c-bg",
		Source: "spawn_batch:connector:gmail",
		Grant: &taint.SessionGrant{
			GrantID: "bgro-1",
			Profile: taint.ProfileBackgroundReadOnly,
		},
	})
	if err := ValidateProfile(baseBG); err != nil {
		t.Fatalf("valid BuildBackgroundReadOnly failed ValidateProfile: %v", err)
	}
	bgMutations := []struct {
		name   string
		mutate func(*SessionPolicy)
	}{
		{"untainted", func(p *SessionPolicy) { p.Tainted = false }},
		{"pending_proposals_s8", func(p *SessionPolicy) { p.Reads.PendingProposals = true }},
		{"host_fs", func(p *SessionPolicy) { p.Reads.HostFS = true }},
		{"workspace_writes", func(p *SessionPolicy) { p.Writes.WorkspaceEditsLeased = true }},
		{"vault_memory_write", func(p *SessionPolicy) { p.Writes.VaultMemoryWrite = true }},
		{"egress_filtered_reply", func(p *SessionPolicy) { p.Egress.EgressFilteredReply = true }},
		{"interactive_approval_policy", func(p *SessionPolicy) { p.Egress.InteractiveApprovalPolicy = true }},
		{"human_presence_approve", func(p *SessionPolicy) { p.Egress.HumanPresenceApprove = true }},
		{"can_claim_desk", func(p *SessionPolicy) { p.Egress.CanClaimDesk = true }},
		{"can_ask_question", func(p *SessionPolicy) { p.Egress.CanAskQuestion = true }},
		{"can_proposal_ask", func(p *SessionPolicy) { p.Egress.CanProposalAsk = true }},
		{"allow_sandbox_bypass_ni5", func(p *SessionPolicy) { p.Exec.AllowSandboxBypass = true }},
		{"context_full_vault", func(p *SessionPolicy) { p.ContextProjection = ContextFullVault }},
		{"context_lean_vault", func(p *SessionPolicy) { p.ContextProjection = ContextLeanVault }},
		{"exec_scrubbed_shell", func(p *SessionPolicy) { p.Exec.Mode = ExecScrubbedShell }},
		{"exec_interactive_shell", func(p *SessionPolicy) { p.Exec.Mode = ExecInteractiveShell }},
	}
	for _, tc := range bgMutations {
		p := baseBG
		tc.mutate(&p)
		if err := ValidateProfile(p); err == nil {
			t.Fatalf("expected ValidateProfile failure for background_read_only mutation %q", tc.name)
		}
	}

	// NI-3: owner_auto cannot hold HumanPresenceApprove
	badNI3 := BuildUnattendedAuto()
	badNI3.Egress.HumanPresenceApprove = true
	if err := ValidateProfile(badNI3); err == nil {
		t.Fatalf("expected NI-3 violation on HumanPresenceApprove under owner_auto")
	}
}

func TestResolveAllNineProfilesAndExpirationClamp(t *testing.T) {
	vaultDir := t.TempDir()
	ctx := context.Background()
	now := time.Now().UTC()

	// 1. Untainted profiles
	if got := ResolveAt(vaultDir, "conv-top", ResolveHints{}, now); got.Profile != ProfileInteractiveTask || got.HostPreset != HostPresetAuto {
		t.Fatalf("unexpected interactive profile: %+v", got)
	}
	if got := ResolveAt(vaultDir, "conv-fd", ResolveHints{IsFrontDesk: true}, now); got.Profile != ProfileFrontDesk {
		t.Fatalf("unexpected front desk profile: %+v", got)
	}
	if got := ResolveAt(vaultDir, "conv-auto", ResolveHints{IsAutoWorker: true}, now); got.Profile != ProfileUnattendedAuto || got.HostPreset != HostPresetDefaultSandbox {
		t.Fatalf("unexpected auto profile: %+v", got)
	}
	if got := ResolveAt(vaultDir, "conv-sub", ResolveHints{IsSubagent: true}, now); got.Profile != ProfileSubagent {
		t.Fatalf("unexpected subagent profile: %+v", got)
	}

	// 2. Quarantined Reader (legacy v1)
	if _, err := taint.Mark(ctx, vaultDir, taint.Record{
		ConvID:    "conv-qr",
		Source:    "spawn_batch:connector:gmail",
		Connector: "gmail",
		ItemKeys:  []string{"gmail:thread:t1"},
	}); err != nil {
		t.Fatal(err)
	}
	qr := ResolveAt(vaultDir, "conv-qr", ResolveHints{}, now)
	if qr.Profile != ProfileQuarantinedReader || !qr.Tainted {
		t.Fatalf("expected quarantined_reader, got %+v", qr)
	}
	if err := qr.EvalHQArgv([]string{"hq", "status"}); err == nil {
		t.Fatalf("expected `hq status` to be denied in quarantined_reader")
	}
	if err := qr.EvalHQArgv([]string{"hq", "watch", "read", "--connector=gmail"}); err != nil {
		t.Fatalf("expected `hq watch read` allowed in quarantined_reader, got %v", err)
	}

	// 3. Classifier
	clsGrant := taint.SessionGrant{
		GrantID:   "grant-cls-1",
		Profile:   string(ProfileClassifier),
		ExpiresAt: now.Add(15 * time.Minute).Format(time.RFC3339),
	}
	if err := taint.StagePendingGrant(ctx, vaultDir, clsGrant); err != nil {
		t.Fatal(err)
	}
	if _, bound, err := BindSessionFromEvents(ctx, vaultDir, "conv-cls", []events.Event{{
		ID:           "evt-cls-1",
		Source:       "delegate",
		TaintOnSpawn: true,
		Metadata:     map[string]string{"authz_grant_id": "grant-cls-1"},
	}}); err != nil || !bound {
		t.Fatalf("BindSessionFromEvents classifier = (%v, %v)", bound, err)
	}
	if got := ResolveAt(vaultDir, "conv-cls", ResolveHints{}, now); got.Profile != ProfileClassifier {
		t.Fatalf("expected classifier, got %+v", got)
	}

	// 4. Scoped Delegate via BindSessionFromEvents
	g := taint.SessionGrant{
		GrantID:    "grant-sd-1",
		Profile:    string(ProfileScopedDelegate),
		CallerID:   "alice@example.com",
		PolicyID:   "workstream-status",
		RequestID:  "req-1",
		ExpiresAt:  now.Add(15 * time.Minute).Format(time.RFC3339),
		Tasks:      []string{"billing-v2"},
		EgressMode: "auto_reply",
	}
	if err := taint.StagePendingGrant(ctx, vaultDir, g); err != nil {
		t.Fatal(err)
	}
	if _, bound, err := BindSessionFromEvents(ctx, vaultDir, "conv-sd", []events.Event{{
		ID:           "evt-1",
		Source:       "delegate",
		TaintOnSpawn: true,
		Metadata:     map[string]string{"authz_grant_id": "grant-sd-1"},
	}}); err != nil || !bound {
		t.Fatalf("BindSessionFromEvents = (%v, %v)", bound, err)
	}
	sd := ResolveAt(vaultDir, "conv-sd", ResolveHints{}, now)
	if sd.Profile != ProfileScopedDelegate || !sd.Egress.EgressFilteredReply {
		t.Fatalf("expected scoped_delegate, got %+v", sd)
	}
	if err := sd.EvalHQArgv([]string{"hq", "delegate", "read-task", "billing-v2"}); err != nil {
		t.Fatalf("expected delegate read-task allowed, got %v", err)
	}
	if err := sd.EvalHQArgv([]string{"hq", "watch", "read"}); err == nil {
		t.Fatalf("NI-1: watch read MUST be denied in scoped_delegate")
	}
	if err := sd.EvalHQArgv([]string{"hq", "memory", "lookup", "alice"}); err == nil {
		t.Fatalf("NI-1: memory lookup MUST be denied in scoped_delegate")
	}

	// 5. Background Read-Only (9th profile) via BindSessionFromEvents + expiration clamp + NI-6 downward clamp
	if _, bound, err := BindSessionFromEvents(ctx, vaultDir, "conv-bgro", []events.Event{{
		ID:           "evt-bg-1",
		Source:       "connector:gmail",
		LeaseID:      "lease-bg-1",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"authz_profile": "background_read_only",
			"connector":     "gmail",
			"account":       "primary",
			"thread_key":    "gmail:thread:thr-100",
			"item_id":       "msg-100",
			"max_runtime":   "5m",
			"open_card_ids": "card-1,card-2",
		},
	}}); err != nil || !bound {
		t.Fatalf("BindSessionFromEvents background_read_only = (%v, %v)", bound, err)
	}
	bgro := ResolveAt(vaultDir, "conv-bgro", ResolveHints{}, now)
	if bgro.Profile != ProfileBackgroundReadOnly || !bgro.Tainted || bgro.ContextProjection != ContextBackgroundBrief || bgro.Exec.Mode != ExecStrictReadOnly || bgro.HostPreset != HostPresetRequestReview || bgro.Exec.AllowSandboxBypass {
		t.Fatalf("unexpected background_read_only policy: %+v", bgro)
	}
	if bgro.Reads.PendingProposals || bgro.Reads.HostFS || bgro.Writes.WorkspaceEditsLeased || bgro.Writes.VaultMemoryWrite {
		t.Fatalf("background_read_only leaked prohibited read/write flags: %+v", bgro)
	}
	// Expired background_read_only grant clamps to ProfileFailClosed
	if expBG := ResolveAt(vaultDir, "conv-bgro", ResolveHints{}, now.Add(30*time.Minute)); expBG.Profile != ProfileFailClosed {
		t.Fatalf("expected expired background_read_only to clamp to ProfileFailClosed, got %s", expBG.Profile)
	}
	// NI-6 downward clamp on active background_read_only session succeeds and strips all verbs
	if _, err := taint.Mark(ctx, vaultDir, taint.Record{
		ConvID: "conv-bgro",
		Source: "fail_closed:fenced",
	}); err != nil {
		t.Fatalf("expected NI-6 downward clamp on background_read_only to succeed, got %v", err)
	}
	if fenced := ResolveAt(vaultDir, "conv-bgro", ResolveHints{}, now); fenced.Profile != ProfileFailClosed {
		t.Fatalf("expected fenced background_read_only to resolve to ProfileFailClosed, got %+v", fenced)
	}

	// 6. Expired delegate grant clamps to ProfileFailClosed (0 verbs!)
	expired := ResolveAt(vaultDir, "conv-sd", ResolveHints{}, now.Add(30*time.Minute))
	if expired.Profile != ProfileFailClosed {
		t.Fatalf("expected expired grant to clamp to ProfileFailClosed, got %s", expired.Profile)
	}
	if err := expired.EvalHQArgv([]string{"hq", "delegate", "read-request", "req-1"}); err == nil {
		t.Fatalf("expected fail_closed to deny all commands")
	}

	// 7. Missing pending grant on bind clamps to ProfileFailClosed (never upgrades to quarantined_reader)
	if _, bound, err := BindSessionFromEvents(ctx, vaultDir, "conv-missing", []events.Event{{
		ID:           "evt-2",
		Source:       "delegate",
		TaintOnSpawn: true,
		Metadata:     map[string]string{"authz_grant_id": "nonexistent-grant"},
	}}); err != nil || !bound {
		t.Fatalf("BindSessionFromEvents missing grant = (%v, %v)", bound, err)
	}
	if got := ResolveAt(vaultDir, "conv-missing", ResolveHints{}, now); got.Profile != ProfileFailClosed {
		t.Fatalf("expected missing pending grant to clamp to ProfileFailClosed, got %+v", got)
	}
}

func TestValidateAllBuiltinProfiles(t *testing.T) {
	builtins := []SessionPolicy{
		BuildFailClosed("test"),
		BuildClassifier(taint.Record{Source: "test", Grant: &taint.SessionGrant{GrantID: "g-c", Profile: "classifier", AllowedHQVerbs: []string{"watch read"}}}),
		BuildQuarantinedReader(taint.Record{Source: "test"}),
		BuildBackgroundReadOnly(taint.Record{Source: "test", Grant: &taint.SessionGrant{GrantID: "bgro-test", Profile: taint.ProfileBackgroundReadOnly}}),
		BuildScopedDelegate(taint.Record{Source: "test", Grant: &taint.SessionGrant{GrantID: "g-d", Profile: "scoped_delegate", AllowedHQVerbs: []string{"delegate read-request"}}}),
		BuildSubagent(),
		BuildUnattendedAuto(),
		BuildFrontDesk(),
		BuildInteractiveTask(),
	}
	if len(builtins) != 9 {
		t.Fatalf("expected all 9 lattice profiles, got %d", len(builtins))
	}
	for _, p := range builtins {
		if err := ValidateProfile(p); err != nil {
			t.Fatalf("ValidateProfile(%s) failed: %v", p.Profile, err)
		}
	}
	badAuto := BuildUnattendedAuto()
	badAuto.Exec.AllowSandboxBypass = true
	if err := ValidateProfile(badAuto); err == nil {
		t.Fatalf("expected NI-5 ValidateProfile failure when unattended_auto sets AllowSandboxBypass=true")
	}
}

func TestBackgroundReadOnlyBindMultiConnectorOpenCardsAndMixedProfileClamp(t *testing.T) {
	vaultDir := t.TempDir()
	ctx := context.Background()

	// Build 30 card IDs with duplicates to verify dedupe + cap 25.
	var rawCards []string
	for i := 1; i <= 30; i++ {
		rawCards = append(rawCards, fmt.Sprintf("card-%02d", i))
	}
	rawCards = append(rawCards, "card-01", "card-02", "")

	multiBatch := []events.Event{
		{
			ID:           "evt-a",
			Source:       "connector:gmail",
			LeaseID:      "batch-42",
			TaintOnSpawn: true,
			Metadata: map[string]string{
				"authz_profile":      "background_read_only",
				"connector":          "gmail",
				"account":            "primary",
				"thread_key":         "gmail:thread:t-alpha",
				"item_id":            "m-1",
				"coalesced_item_ids": "m-1,m-2",
				"open_card_ids":      strings.Join(rawCards, ","),
				"max_runtime":        "10m",
			},
		},
		{
			ID:           "evt-b",
			Source:       "connector:gchat",
			LeaseID:      "batch-42",
			TaintOnSpawn: true,
			Metadata: map[string]string{
				"authz_profile": "background_read_only",
				"connector":     "gchat",
				"account":       "work",
				"thread_key":    "gchat:space:spaces/AAAA_1/threads/th1",
				"item_id":       "g-9",
			},
		},
	}

	rec1, bound1, err := BindSessionFromEvents(ctx, vaultDir, "conv-multi", multiBatch)
	if err != nil || !bound1 {
		t.Fatalf("BindSessionFromEvents multi-connector = (%v, %v)", bound1, err)
	}
	if rec1.Grant == nil || rec1.Grant.GrantID != "bgro-batch-42" || rec1.Grant.Profile != taint.ProfileBackgroundReadOnly {
		t.Fatalf("unexpected deterministic grant: %+v", rec1.Grant)
	}
	// Multi-connector batch MUST leave scalar Connector and Account empty.
	if rec1.Connector != "" || rec1.Account != "" {
		t.Fatalf("expected empty scalar Connector/Account on multi-connector batch, got conn=%q acct=%q", rec1.Connector, rec1.Account)
	}
	if len(rec1.ScopedTargets) != 2 || len(rec1.Grant.ScopedTargets) != 2 {
		t.Fatalf("expected 2 aggregated ScopedTargets, got rec=%+v grant=%+v", rec1.ScopedTargets, rec1.Grant.ScopedTargets)
	}
	if rec1.ScopedTargets[0].Connector != "gchat" || rec1.ScopedTargets[0].ThreadKey != "spaces/AAAA_1/threads/th1" {
		t.Fatalf("expected normalized gchat ScopedTarget first, got %+v", rec1.ScopedTargets[0])
	}
	if rec1.ScopedTargets[1].Connector != "gmail" || rec1.ScopedTargets[1].ThreadKey != "t-alpha" || len(rec1.ScopedTargets[1].ItemIDs) != 2 {
		t.Fatalf("expected normalized gmail ScopedTarget with 2 items, got %+v", rec1.ScopedTargets[1])
	}
	if len(rec1.OpenCardIDs) != 25 || len(rec1.Grant.OpenCardIDs) != 25 || rec1.OpenCardIDs[0] != "card-01" || rec1.OpenCardIDs[24] != "card-25" {
		t.Fatalf("expected 25 deduped OpenCardIDs, got len=%d (%v)", len(rec1.OpenCardIDs), rec1.OpenCardIDs)
	}

	// Idempotent re-bind across OnCascadeCreated + SessionStart preserves grant immutably.
	rec2, bound2, err := BindSessionFromEvents(ctx, vaultDir, "conv-multi", multiBatch)
	if err != nil || !bound2 || rec2.Grant == nil || rec2.Grant.GrantID != rec1.Grant.GrantID {
		t.Fatalf("expected idempotent re-bind, got rec=%+v bound=%v err=%v", rec2, bound2, err)
	}

	// Single-connector batch populates scalar Connector/Account.
	singleRec, boundSingle, err := BindSessionFromEvents(ctx, vaultDir, "conv-single", []events.Event{{
		ID:           "evt-s1",
		Source:       "connector:gmail",
		TaintOnSpawn: true,
		Metadata: map[string]string{
			"authz_profile": "background_read_only",
			"connector":     "gmail",
			"account":       "primary",
			"thread_key":    "t-single",
			"item_id":       "m-single",
		},
	}})
	if err != nil || !boundSingle {
		t.Fatalf("BindSessionFromEvents single = (%v, %v)", boundSingle, err)
	}
	if singleRec.Connector != "gmail" || singleRec.Account != "primary" {
		t.Fatalf("expected scalar Connector/Account on single-connector batch, got %q/%q", singleRec.Connector, singleRec.Account)
	}
	if singleRec.Grant == nil || !strings.HasPrefix(singleRec.Grant.GrantID, "bgro-") {
		t.Fatalf("expected deterministic hash-based bgro- grant when batchID empty, got %+v", singleRec.Grant)
	}

	// Mixed-profile batches MUST clamp to ProfileFailClosed immediately.
	mixedCases := []struct {
		name   string
		convID string
		evs    []events.Event
	}{
		{
			name:   "background_read_only_plus_quarantined_reader",
			convID: "conv-mix-1",
			evs: []events.Event{
				{ID: "e1", TaintOnSpawn: true, Metadata: map[string]string{"authz_profile": "background_read_only", "connector": "gmail", "account": "primary", "thread_key": "t1"}},
				{ID: "e2", TaintOnSpawn: true, Metadata: map[string]string{"authz_profile": "quarantined_reader", "connector": "gmail", "account": "secondary", "thread_key": "t2"}},
			},
		},
		{
			name:   "background_read_only_plus_delegate_grant_id",
			convID: "conv-mix-2",
			evs: []events.Event{
				{ID: "e3", TaintOnSpawn: true, Metadata: map[string]string{"authz_profile": "background_read_only", "connector": "gmail", "account": "primary", "thread_key": "t1"}},
				{ID: "e4", TaintOnSpawn: true, Metadata: map[string]string{"authz_grant_id": "grant-other"}},
			},
		},
		{
			name:   "background_read_only_plus_implicit_v1_quarantined_reader",
			convID: "conv-mix-3",
			evs: []events.Event{
				{ID: "e5", TaintOnSpawn: true, Metadata: map[string]string{"authz_profile": "background_read_only", "connector": "gmail", "account": "primary", "thread_key": "t1"}},
				{ID: "e6", TaintOnSpawn: true, Metadata: map[string]string{"connector": "gmail", "account": "primary", "thread_key": "t2"}},
			},
		},
		{
			name:   "background_read_only_plus_implicit_v1_nil_metadata",
			convID: "conv-mix-4",
			evs: []events.Event{
				{ID: "e7", TaintOnSpawn: true, Metadata: map[string]string{"authz_profile": "background_read_only", "connector": "gmail", "account": "primary", "thread_key": "t1"}},
				{ID: "e8", TaintOnSpawn: true},
			},
		},
		{
			name:   "delegate_grant_id_plus_implicit_v1_quarantined_reader",
			convID: "conv-mix-5",
			evs: []events.Event{
				{ID: "e9", TaintOnSpawn: true, Metadata: map[string]string{"authz_grant_id": "grant-other"}},
				{ID: "e10", TaintOnSpawn: true, Metadata: map[string]string{"connector": "gmail", "account": "primary", "thread_key": "t3"}},
			},
		},
	}
	for _, tc := range mixedCases {
		rec, bound, err := BindSessionFromEvents(ctx, vaultDir, tc.convID, tc.evs)
		if err != nil || !bound {
			t.Fatalf("%s: BindSessionFromEvents = (%v, %v)", tc.name, bound, err)
		}
		if rec.Source != "fail_closed:mixed_authz_profiles" || !rec.IsFailClosed() {
			t.Fatalf("%s: expected fail_closed:mixed_authz_profiles, got %+v", tc.name, rec)
		}
		if pol := Resolve(vaultDir, tc.convID, ResolveHints{}); pol.Profile != ProfileFailClosed {
			t.Fatalf("%s: expected Resolve -> ProfileFailClosed, got %+v", tc.name, pol)
		}
	}

	// v1 strict_quarantine (both implicit and explicit quarantined_reader) MUST persist ScopedTargets
	// across all bound threads while keeping Grant == nil and SchemaVersion == 1 so ResolveAt stays
	// ProfileQuarantinedReader and D1=1A sees the full multi-thread set even after deferring a thread.
	v1Cases := []struct {
		name        string
		convID      string
		authzProf   string
		wantTargets int
	}{
		{name: "implicit_v1_multi_thread", convID: "conv-v1-implicit", authzProf: "", wantTargets: 2},
		{name: "explicit_strict_quarantine_multi_thread", convID: "conv-v1-explicit", authzProf: string(ProfileQuarantinedReader), wantTargets: 2},
	}
	for _, tc := range v1Cases {
		m1 := map[string]string{"connector": "gmail", "account": "primary", "thread_key": "gmail:thread:t-one", "item_id": "m-1"}
		m2 := map[string]string{"connector": "gmail", "account": "primary", "thread_key": "gmail:thread:t-two", "item_id": "m-2"}
		if tc.authzProf != "" {
			m1["authz_profile"] = tc.authzProf
			m2["authz_profile"] = tc.authzProf
		}
		v1Rec, bound, err := BindSessionFromEvents(ctx, vaultDir, tc.convID, []events.Event{
			{ID: "ev-v1-1", Source: "connector:gmail", TaintOnSpawn: true, Metadata: m1},
			{ID: "ev-v1-2", Source: "connector:gmail", TaintOnSpawn: true, Metadata: m2},
		})
		if err != nil || !bound {
			t.Fatalf("%s: BindSessionFromEvents = (%v, %v)", tc.name, bound, err)
		}
		if v1Rec.Grant != nil || v1Rec.SchemaVersion != 1 {
			t.Fatalf("%s: expected v1 Grant==nil SchemaVersion==1, got %+v", tc.name, v1Rec)
		}
		if len(v1Rec.ScopedTargets) != tc.wantTargets {
			t.Fatalf("%s: expected %d persisted ScopedTargets on v1 record, got %+v", tc.name, tc.wantTargets, v1Rec.ScopedTargets)
		}
		if v1Rec.ScopedTargets[0].ThreadKey != "t-one" || v1Rec.ScopedTargets[1].ThreadKey != "t-two" {
			t.Fatalf("%s: unexpected v1 ScopedTargets: %+v", tc.name, v1Rec.ScopedTargets)
		}
		// Reload from disk and verify ResolveAt stays ProfileQuarantinedReader with ScopedTargets intact.
		checkedRec, tainted := taint.Check(vaultDir, tc.convID)
		if !tainted || checkedRec.Grant != nil || len(checkedRec.ScopedTargets) != tc.wantTargets {
			t.Fatalf("%s: taint.Check lost v1 ScopedTargets: tainted=%v rec=%+v", tc.name, tainted, checkedRec)
		}
		if pol := Resolve(vaultDir, tc.convID, ResolveHints{}); pol.Profile != ProfileQuarantinedReader {
			t.Fatalf("%s: expected Resolve -> ProfileQuarantinedReader, got %+v", tc.name, pol)
		}
	}

	// Direct BindBackgroundReadOnlySession helper (keeps taint.Mark inside authz.go per H5-H).
	directRec, err := BindBackgroundReadOnlySession(ctx, vaultDir, "conv-direct", "res-card-9", []taint.ScopedTarget{
		{Connector: "gmail", Account: "primary", ThreadKey: "gmail:thread:t9", ItemIDs: []string{"m9"}},
	}, []string{"card-9", "card-9"}, 10*time.Minute)
	if err != nil {
		t.Fatalf("BindBackgroundReadOnlySession: %v", err)
	}
	if directRec.Grant == nil || directRec.Grant.GrantID != "bgro-res-card-9" || directRec.Connector != "gmail" || len(directRec.OpenCardIDs) != 1 {
		t.Fatalf("unexpected direct bind record: %+v", directRec)
	}
	if pol := Resolve(vaultDir, "conv-direct", ResolveHints{}); pol.Profile != ProfileBackgroundReadOnly {
		t.Fatalf("expected direct bind to resolve to ProfileBackgroundReadOnly, got %+v", pol)
	}
	// Idempotent second call with same batchID succeeds without mutating grant.
	if _, err := BindBackgroundReadOnlySession(ctx, vaultDir, "conv-direct", "res-card-9", []taint.ScopedTarget{
		{Connector: "gmail", Account: "primary", ThreadKey: "t9"},
	}, []string{"card-9"}, 10*time.Minute); err != nil {
		t.Fatalf("expected idempotent BindBackgroundReadOnlySession, got %v", err)
	}
}

func TestBackgroundReadOnlyEvalHQArgvAndResearchAllowlist(t *testing.T) {
	bgro := BuildBackgroundReadOnly(taint.Record{
		ConvID: "c-argv",
		Source: "background_read_only",
		Grant:  &taint.SessionGrant{GrantID: "bgro-argv", Profile: taint.ProfileBackgroundReadOnly},
	})

	allowedCmds := [][]string{
		{"hq", "goals", "list"},
		{"hq", "goals", "due"},
		{"hq", "tasks", "list"},
		{"hq", "workspace", "list"},
		{"hq", "workspace", "status", "repo-a"},
		{"hq", "memory", "lookup", "alice"},
		{"hq", "memory", "search", "billing"},
		{"hq", "memory", "topics"},
		{"hq", "watch", "manifest"},
		{"hq", "watch", "read", "--connector=gmail", "--thread=t1"},
		{"hq", "watch", "query", "--connector=gmail"},
		{"hq", "watch", "status"},
		{"hq", "outbox", "add", "--tier=interrupt"},
		{"hq", "outbox", "settle", "card-1"},
		{"hq", "watch", "ack", "--item=i1"},
		{"hq", "offer", "stage", "--connector=gmail"},
		{"hq", "research", "gh-pr-view", "--", "-R", "owner/repo", "42"},
		{"hq", "research", "--json", "gh-pr-view", "--", "-R", "owner/repo", "42"},
		{"hq", "research", "--json=true", "gh-pr-view", "42"},
		{"hq", "research", "--json=false", "issue-view", "PROJ-123"},
		{"hq", "research", "issue-view", "PROJ-123"},
		{"hq", "research", "--list"},
		{"hq", "research", "--list", "--json"},
		{"hq", "research", "--help"},
	}
	for _, argv := range allowedCmds {
		if err := bgro.EvalHQArgv(argv); err != nil {
			t.Fatalf("expected %v allowed in background_read_only, got %v", argv, err)
		}
	}

	deniedCmds := [][]string{
		{"hq", "research"},
		{"hq", "research", "--json"},
		{"hq", "research", "--json", "--help"},
		{"hq", "research", "--json", "-badflag"},
		{"hq", "research", "--json", "--json", "gh-pr-view"},
		{"hq", "research", "--json", ""},
		{"hq", "research", "--json", "gh-pr-view", "@/etc/passwd"},
		{"hq", "research", "gh-pr-view", "@/etc/passwd"},
		{"hq", "research", "gh-pr-view", "--file=@/etc/passwd"},
		{"hq", "outbox", "list"},
		{"hq", "propose", "--type=messaging"},
		{"hq", "approve", "prop-1"},
		{"hq", "reject", "prop-1"},
		{"hq", "status"},
		{"hq", "memory", "profile", "get"},
		{"hq", "goals", "mark-replied", "--goal=g1"},
		{"hq", "goals"},
		{"hq", "watch"},
		{"hq", "memory"},
		{"curl", "https://example.com"},
	}
	for _, argv := range deniedCmds {
		if err := bgro.EvalHQArgv(argv); err == nil {
			t.Fatalf("expected %v DENIED in background_read_only", argv)
		}
	}

	// `hq research` (with or without --json) MUST remain forbidden in quarantined_reader, scoped_delegate, and fail_closed.
	qr := BuildQuarantinedReader(taint.Record{Source: "gmail"})
	if err := qr.EvalHQArgv([]string{"hq", "research", "gh-pr-view", "42"}); err == nil {
		t.Fatalf("expected `hq research` denied in quarantined_reader")
	}
	if err := qr.EvalHQArgv([]string{"hq", "research", "--json", "gh-pr-view", "42"}); err == nil {
		t.Fatalf("expected `hq research --json` denied in quarantined_reader")
	}
	sd := BuildScopedDelegate(taint.Record{
		Source: "delegate",
		Grant: &taint.SessionGrant{
			GrantID:        "g-sd",
			Profile:        string(ProfileScopedDelegate),
			AllowedHQVerbs: []string{"delegate read-request", "research"},
		},
	})
	if err := sd.EvalHQArgv([]string{"hq", "research", "--json", "gh-pr-view", "42"}); err == nil {
		t.Fatalf("expected `hq research --json` denied in scoped_delegate even if verb token supplied")
	}
	if err := sd.EvalHQArgv([]string{"hq", "research", "gh-pr-view", "42"}); err == nil {
		t.Fatalf("expected `hq research` denied in scoped_delegate even if verb token supplied")
	}
	fc := BuildFailClosed("clamped")
	if err := fc.EvalHQArgv([]string{"hq", "research", "gh-pr-view", "42"}); err == nil {
		t.Fatalf("expected `hq research` denied in fail_closed")
	}
}

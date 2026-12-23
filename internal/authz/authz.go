package authz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/taint"
)

// ProfileKind names a coordinate in the unified 9-profile Session Capability Lattice (RFC-0026 §3.1, RFC-0041 §2.1).
type ProfileKind string

const (
	ProfileFailClosed         ProfileKind = "fail_closed"
	ProfileClassifier         ProfileKind = "classifier"
	ProfileQuarantinedReader  ProfileKind = "quarantined_reader"
	ProfileBackgroundReadOnly ProfileKind = "background_read_only"
	ProfileScopedDelegate     ProfileKind = "scoped_delegate"
	ProfileSubagent           ProfileKind = "subagent"
	ProfileUnattendedAuto     ProfileKind = "unattended_auto"
	ProfileFrontDesk          ProfileKind = "front_desk"
	ProfileInteractiveTask    ProfileKind = "interactive_task"
)

// IngressTrust classifies the provenance of the session's primary instructions.
type IngressTrust string

const (
	IngressOwnerInteractive IngressTrust = "owner_interactive"
	IngressOwnerAuto        IngressTrust = "owner_auto"
	IngressParentSubagent   IngressTrust = "parent_subagent"
	IngressUntrustedInbox   IngressTrust = "untrusted_inbox"
	IngressUntrustedPeer    IngressTrust = "untrusted_peer"
)

// ContextProjection controls how much Vault context SessionStart injects.
type ContextProjection string

const (
	ContextNone            ContextProjection = "none"
	ContextGrantBanner     ContextProjection = "grant_banner"
	ContextBackgroundBrief ContextProjection = "background_brief"
	ContextLeanVault       ContextProjection = "lean_vault"
	ContextFullVault       ContextProjection = "full_vault"
)

// ExecMode classifies what run_command may execute.
type ExecMode string

const (
	ExecStrictHQOnly     ExecMode = "strict_hq_only"
	ExecStrictReadOnly   ExecMode = "strict_read_only"
	ExecScrubbedShell    ExecMode = "scrubbed_shell"
	ExecInteractiveShell ExecMode = "interactive_shell"
)

// HostPermissionPreset maps a lattice profile onto a host per-conversation permission preset (RFC-0026 §3.7).
type HostPermissionPreset string

const (
	HostPresetRequestReview  HostPermissionPreset = "request_review"
	HostPresetDefaultSandbox HostPermissionPreset = "default_sandbox"
	HostPresetAuto           HostPermissionPreset = "auto"
	HostPresetTurbo          HostPermissionPreset = "turbo"
)

// ProtoEnum returns the Antigravity LanguageServer annotation enum for this preset.
func (h HostPermissionPreset) ProtoEnum() string {
	switch h {
	case HostPresetRequestReview:
		return "AGENT_PERMISSION_PRESET_REQUEST_REVIEW"
	case HostPresetDefaultSandbox:
		return "AGENT_PERMISSION_PRESET_DEFAULT"
	case HostPresetAuto:
		return "AGENT_PERMISSION_PRESET_AUTO"
	case HostPresetTurbo:
		return "AGENT_PERMISSION_PRESET_TURBO"
	default:
		return ""
	}
}

// ResolveHints carries kernel-derived session facts into internal/authz so authz never imports internal/kernel.
type ResolveHints struct {
	IsFrontDesk  bool
	IsSubagent   bool
	IsAutoWorker bool
}

// ReadPolicy describes what a session may read.
type ReadPolicy struct {
	HostFS                bool
	VaultMemory           bool
	InboxBoundBatch       bool
	InboxLowQuery         bool
	EntityRouting         bool
	PendingProposals      bool
	DelegateRequest       bool
	GrantedTasksPublic    bool
	GrantedWorkspacesProj bool
	GrantedPinnedCmds     bool
	AllowArtifactRead     bool
	AllowTrustedSkills    bool
	AllowedSkillPaths     []string
}

// WritePolicy describes what a session may mutate.
type WritePolicy struct {
	WorkspaceEditsLeased bool
	VaultMemoryWrite     bool
	FrontDeskCoordinator bool
	TriageLedger         bool
	TypedNudgeQueue      bool
	DelegateEscalate     bool
	DelegateRoute        bool
	BlockPolicyFileEdits bool
}

// ExecPolicy describes run_command constraints.
type ExecPolicy struct {
	Mode                 ExecMode
	AllowedHQVerbs       []string // canonical "top sub" pairs when Mode == ExecStrictHQOnly
	PreToolAutoApproveHQ bool     // emit "auto_approve" for verified HQ commands under restricted host presets
	AllowSandboxBypass   bool     // RFC-0033 NI-5: true only for interactive_task, front_desk, and interactive subagents
}

// EgressPolicy describes approval, escalation, and outbound communication boundaries.
type EgressPolicy struct {
	HumanPresenceApprove      bool
	InteractiveApprovalPolicy bool
	AutoProposeOnly           bool
	OfferStageBound           bool
	OutboxTainted             bool
	EgressFilteredReply       bool
	CanClaimDesk              bool
	CanAskQuestion            bool
	CanProposalAsk            bool
}

// SessionPolicy is the unified 5-axis authorization descriptor for any Antigravity session.
type SessionPolicy struct {
	Profile           ProfileKind
	Tainted           bool
	TaintReason       string
	IngressTrust      IngressTrust
	ContextProjection ContextProjection
	HostPreset        HostPermissionPreset
	Reads             ReadPolicy
	Writes            WritePolicy
	Exec              ExecPolicy
	Egress            EgressPolicy
	Grant             *taint.SessionGrant
}

var (
	quarantinedReaderVerbs = []string{
		"watch read",
		"watch query",
		"watch ack",
		"offer stage",
		"outbox add",
		"timers set",
		"goals mark-replied",
		"memory lookup",
		"brief format-quarantined",
		"gchat read-quarantined",
		"gchat read",
		"gchat triage-result",
		"report-problem",
	}

	forbiddenDelegateVerbPrefixes = map[string]bool{
		"status":  true,
		"watch":   true,
		"monitor": true,
		"gmail":   true,
		"gchat":   true,
		"memory":  true,
		"offer":   true,
		"timers":  true,
		"goals":   true,
		"brief":   true,
	}
)

// IsUntrustedIngress reports whether the session ingests untrusted inbox or peer data.
func (p SessionPolicy) IsUntrustedIngress() bool {
	return p.IngressTrust == IngressUntrustedInbox || p.IngressTrust == IngressUntrustedPeer
}

// ValidateProfile mechanically enforces Ring-0 Non-Interference Invariants NI-1..NI-4 (RFC-0026 §3.3).
func ValidateProfile(p SessionPolicy) error {
	// NI-1: Lethal Trifecta Exclusion — untrusted ingress may never combine private reads with auto egress.
	if p.IsUntrustedIngress() {
		hasPrivateRead := p.Reads.HostFS ||
			p.Reads.VaultMemory ||
			p.Reads.InboxBoundBatch ||
			p.Reads.InboxLowQuery ||
			p.Reads.EntityRouting ||
			p.Reads.PendingProposals
		hasAutoEgress := p.Egress.EgressFilteredReply || p.Egress.InteractiveApprovalPolicy
		if hasPrivateRead && hasAutoEgress {
			return fmt.Errorf("authz NI-1 violation: profile %q combines private reads with automated egress under untrusted ingress", p.Profile)
		}
		if p.Profile == ProfileScopedDelegate || p.Profile == ProfileClassifier || p.Profile == ProfileFailClosed {
			for _, verb := range p.Exec.AllowedHQVerbs {
				top := strings.Fields(strings.ToLower(strings.TrimSpace(verb)))
				if len(top) == 0 {
					continue
				}
				if forbiddenDelegateVerbPrefixes[top[0]] {
					return fmt.Errorf("authz NI-1 violation: delegate/classifier profile %q may not hold inbox/vault verb %q", p.Profile, verb)
				}
			}
		}
	}

	// NI-2: Untrusted Execution Containment.
	if p.IsUntrustedIngress() {
		if !p.Tainted {
			return fmt.Errorf("authz NI-2 violation: untrusted profile %q must be monotonically tainted", p.Profile)
		}
		if p.Writes.WorkspaceEditsLeased || p.Writes.VaultMemoryWrite {
			return fmt.Errorf("authz NI-2 violation: untrusted profile %q cannot hold workspace or Vault write authority", p.Profile)
		}
		if p.Egress.CanClaimDesk || p.Egress.CanAskQuestion || p.Egress.CanProposalAsk {
			return fmt.Errorf("authz NI-2 violation: untrusted profile %q cannot claim desk or prompt interactively", p.Profile)
		}
		if p.Profile == ProfileBackgroundReadOnly {
			if p.ContextProjection != ContextBackgroundBrief {
				return fmt.Errorf("authz NI-2 violation: background_read_only profile must use background_brief context projection (%s)", p.ContextProjection)
			}
			if p.Reads.PendingProposals {
				return fmt.Errorf("authz NI-2 violation: background_read_only profile cannot read pending proposals (S-8)")
			}
			if p.Reads.HostFS {
				return fmt.Errorf("authz NI-2 violation: background_read_only profile cannot hold unrestricted HostFS reads")
			}
			if p.Egress.EgressFilteredReply || p.Egress.InteractiveApprovalPolicy {
				return fmt.Errorf("authz NI-2 violation: background_read_only profile cannot hold automated egress authority")
			}
			if p.Exec.Mode != ExecStrictReadOnly {
				return fmt.Errorf("authz NI-2 violation: background_read_only profile must enforce strict_read_only exec mode (%s)", p.Exec.Mode)
			}
		} else {
			if p.ContextProjection != ContextNone && p.ContextProjection != ContextGrantBanner {
				return fmt.Errorf("authz NI-2 violation: untrusted profile %q cannot project Vault memory (%s)", p.Profile, p.ContextProjection)
			}
			if p.Exec.Mode != ExecStrictHQOnly {
				return fmt.Errorf("authz NI-2 violation: untrusted profile %q must enforce strict_hq_only exec mode", p.Profile)
			}
		}
	}

	// NI-3: Human-Presence Top-of-Lattice Divider.
	if p.IngressTrust != IngressOwnerInteractive {
		if p.Egress.HumanPresenceApprove || p.Egress.InteractiveApprovalPolicy {
			return fmt.Errorf("authz NI-3 violation: profile %q (ingress=%s) cannot hold human-presence approval or interactive bypass authority", p.Profile, p.IngressTrust)
		}
		// NI-5: Unattended No-Prompt Invariant — profiles without an interactive human parent may never request BypassSandbox.
		if p.IngressTrust != IngressParentSubagent && p.Exec.AllowSandboxBypass {
			return fmt.Errorf("authz NI-5 violation: profile %q (ingress=%s) cannot hold AllowSandboxBypass authority", p.Profile, p.IngressTrust)
		}
	}

	return nil
}

// BuildFailClosed constructs the absolute bottom profile (⊥_deny: 0 verbs, 0 file reads).
func BuildFailClosed(reason string) SessionPolicy {
	if strings.TrimSpace(reason) == "" {
		reason = "fail_closed"
	}
	return SessionPolicy{
		Profile:           ProfileFailClosed,
		Tainted:           true,
		TaintReason:       reason,
		IngressTrust:      IngressUntrustedPeer,
		ContextProjection: ContextNone,
		HostPreset:        HostPresetRequestReview,
		Reads:             ReadPolicy{},
		Writes:            WritePolicy{BlockPolicyFileEdits: true},
		Exec:              ExecPolicy{Mode: ExecStrictHQOnly, AllowedHQVerbs: nil},
		Egress:            EgressPolicy{},
		Grant:             &taint.SessionGrant{Profile: taint.ProfileFailClosed},
	}
}

// BuildClassifier constructs the 0-grant classifier profile (⊥).
func BuildClassifier(rec taint.Record) SessionPolicy {
	g := rec.Grant
	p := SessionPolicy{
		Profile:           ProfileClassifier,
		Tainted:           true,
		TaintReason:       formatTaintReason(rec),
		IngressTrust:      IngressUntrustedPeer,
		ContextProjection: ContextNone,
		HostPreset:        HostPresetRequestReview,
		Reads: ReadPolicy{
			DelegateRequest:    true,
			AllowArtifactRead:  true,
			AllowTrustedSkills: true,
		},
		Writes: WritePolicy{
			DelegateRoute:        true,
			BlockPolicyFileEdits: true,
		},
		Exec: ExecPolicy{
			Mode:                 ExecStrictHQOnly,
			AllowedHQVerbs:       []string{"delegate read-request", "delegate route", "report-problem"},
			PreToolAutoApproveHQ: true,
		},
		Egress: EgressPolicy{},
		Grant:  g,
	}
	if ValidateProfile(p) != nil {
		return BuildFailClosed("invalid_classifier_profile")
	}
	return p
}

// BuildQuarantinedReader constructs the RFC-0017b Quarantined Reader sibling profile,
// optionally narrowed by a v2 single-thread draft SessionGrant (RFC-0045 §3.3 Gate 9).
func BuildQuarantinedReader(rec taint.Record) SessionPolicy {
	verbs := make([]string, len(quarantinedReaderVerbs))
	copy(verbs, quarantinedReaderVerbs)
	offerStageBound := true
	if rec.Grant != nil {
		if strings.TrimSpace(rec.Grant.Profile) != taint.ProfileQuarantinedReader {
			return BuildFailClosed("invalid_quarantined_reader_grant_profile")
		}
		if len(rec.Grant.AllowedHQVerbs) == 0 {
			return BuildFailClosed("empty_quarantined_reader_grant_verbs")
		}
		allowedSet := make(map[string]bool, len(quarantinedReaderVerbs))
		for _, v := range quarantinedReaderVerbs {
			allowedSet[strings.ToLower(strings.TrimSpace(v))] = true
		}
		narrowed := make([]string, 0, len(rec.Grant.AllowedHQVerbs))
		seen := make(map[string]bool, len(rec.Grant.AllowedHQVerbs))
		for _, raw := range rec.Grant.AllowedHQVerbs {
			norm := strings.ToLower(strings.TrimSpace(raw))
			if norm == "" || !allowedSet[norm] {
				return BuildFailClosed("disallowed_quarantined_reader_grant_verb:" + raw)
			}
			if !seen[norm] {
				seen[norm] = true
				narrowed = append(narrowed, norm)
			}
		}
		if len(narrowed) == 0 {
			return BuildFailClosed("empty_quarantined_reader_grant_verbs")
		}
		if !seen["report-problem"] {
			narrowed = append(narrowed, "report-problem")
		}
		verbs = narrowed
		offerStageBound = seen["offer stage"]
	}
	p := SessionPolicy{
		Profile:           ProfileQuarantinedReader,
		Tainted:           true,
		TaintReason:       formatTaintReason(rec),
		IngressTrust:      IngressUntrustedInbox,
		ContextProjection: ContextNone,
		HostPreset:        HostPresetRequestReview,
		Reads: ReadPolicy{
			InboxBoundBatch:    true,
			InboxLowQuery:      true,
			EntityRouting:      true,
			AllowArtifactRead:  true,
			AllowTrustedSkills: true,
		},
		Writes: WritePolicy{
			TriageLedger:         true,
			BlockPolicyFileEdits: true,
		},
		Exec: ExecPolicy{
			Mode:                 ExecStrictHQOnly,
			AllowedHQVerbs:       verbs,
			PreToolAutoApproveHQ: true,
		},
		Egress: EgressPolicy{
			OfferStageBound: offerStageBound,
			OutboxTainted:   true,
		},
		Grant: rec.Grant,
	}
	if ValidateProfile(p) != nil {
		return BuildFailClosed("invalid_quarantined_reader_profile")
	}
	return p
}

// CompileDelegateVerbs derives the exact AllowedHQVerbs for a Scoped Delegate grant.
func CompileDelegateVerbs(g taint.SessionGrant) []string {
	if g.Profile == string(ProfileClassifier) {
		return []string{"delegate read-request", "delegate route", "report-problem"}
	}
	verbs := []string{"delegate read-request", "delegate escalate", "report-problem"}
	if len(g.Tasks) > 0 {
		verbs = append(verbs, "delegate read-task")
	}
	if len(g.Workspaces) > 0 {
		verbs = append(verbs, "delegate read-workspace")
	}
	if len(g.Commands) > 0 {
		verbs = append(verbs, "delegate run")
	}
	if len(g.NudgeIDs) > 0 {
		verbs = append(verbs, "delegate nudge")
	}
	switch strings.ToLower(strings.TrimSpace(g.EgressMode)) {
	case "auto_reply", "stage_approval", "structured_template":
		verbs = append(verbs, "delegate reply")
	}
	return verbs
}

// BuildScopedDelegate constructs the RFC-0026 Scoped Delegate sibling profile from a SessionGrant.
func BuildScopedDelegate(rec taint.Record) SessionPolicy {
	if rec.Grant == nil {
		return BuildFailClosed("missing_delegate_grant")
	}
	g := *rec.Grant
	verbs := g.AllowedHQVerbs
	if len(verbs) == 0 {
		verbs = CompileDelegateVerbs(g)
	}
	egressAuto := false
	switch strings.ToLower(strings.TrimSpace(g.EgressMode)) {
	case "auto_reply", "structured_template":
		egressAuto = true
	}
	p := SessionPolicy{
		Profile:           ProfileScopedDelegate,
		Tainted:           true,
		TaintReason:       formatTaintReason(rec),
		IngressTrust:      IngressUntrustedPeer,
		ContextProjection: ContextGrantBanner,
		HostPreset:        HostPresetRequestReview,
		Reads: ReadPolicy{
			DelegateRequest:       true,
			GrantedTasksPublic:    len(g.Tasks) > 0,
			GrantedWorkspacesProj: len(g.Workspaces) > 0,
			GrantedPinnedCmds:     len(g.Commands) > 0,
			AllowArtifactRead:     true,
			AllowTrustedSkills:    len(g.Skills) > 0,
			AllowedSkillPaths:     append([]string(nil), g.Skills...),
		},
		Writes: WritePolicy{
			TypedNudgeQueue:      len(g.NudgeIDs) > 0,
			DelegateEscalate:     true,
			BlockPolicyFileEdits: true,
		},
		Exec: ExecPolicy{
			Mode:                 ExecStrictHQOnly,
			AllowedHQVerbs:       append([]string(nil), verbs...),
			PreToolAutoApproveHQ: true,
		},
		Egress: EgressPolicy{
			OutboxTainted:       true,
			EgressFilteredReply: egressAuto,
		},
		Grant: &g,
	}
	if err := ValidateProfile(p); err != nil {
		return BuildFailClosed(err.Error())
	}
	return p
}

// BuildSubagent constructs the parent-spawned subagent profile.
func BuildSubagent() SessionPolicy {
	return SessionPolicy{
		Profile:           ProfileSubagent,
		IngressTrust:      IngressParentSubagent,
		ContextProjection: ContextLeanVault,
		HostPreset:        HostPresetDefaultSandbox,
		Reads: ReadPolicy{
			HostFS:             true,
			VaultMemory:        true,
			AllowArtifactRead:  true,
			AllowTrustedSkills: true,
		},
		Writes: WritePolicy{
			WorkspaceEditsLeased: true,
		},
		Exec: ExecPolicy{
			Mode:               ExecInteractiveShell,
			AllowSandboxBypass: true,
		},
		Egress: EgressPolicy{
			AutoProposeOnly: true,
			CanAskQuestion:  true,
		},
	}
}

// BuildUnattendedAuto constructs the unattended [Auto] background worker profile.
func BuildUnattendedAuto() SessionPolicy {
	return SessionPolicy{
		Profile:           ProfileUnattendedAuto,
		IngressTrust:      IngressOwnerAuto,
		ContextProjection: ContextLeanVault,
		HostPreset:        HostPresetDefaultSandbox,
		Reads: ReadPolicy{
			HostFS:             true,
			VaultMemory:        true,
			AllowArtifactRead:  true,
			AllowTrustedSkills: true,
		},
		Writes: WritePolicy{
			WorkspaceEditsLeased: true,
			BlockPolicyFileEdits: true,
		},
		Exec: ExecPolicy{
			Mode:                 ExecScrubbedShell,
			PreToolAutoApproveHQ: true,
		},
		Egress: EgressPolicy{
			AutoProposeOnly: true,
		},
	}
}

// BuildFrontDesk constructs the interactive [HQ] Front Desk coordinator profile.
func BuildFrontDesk() SessionPolicy {
	return SessionPolicy{
		Profile:           ProfileFrontDesk,
		IngressTrust:      IngressOwnerInteractive,
		ContextProjection: ContextFullVault,
		HostPreset:        HostPresetAuto,
		Reads: ReadPolicy{
			VaultMemory:        true,
			PendingProposals:   true,
			AllowArtifactRead:  true,
			AllowTrustedSkills: true,
		},
		Writes: WritePolicy{
			FrontDeskCoordinator: true,
			VaultMemoryWrite:     true,
		},
		Exec: ExecPolicy{
			Mode:               ExecInteractiveShell,
			AllowSandboxBypass: true,
		},
		Egress: EgressPolicy{
			HumanPresenceApprove:      true,
			InteractiveApprovalPolicy: true,
			CanClaimDesk:              true,
			CanAskQuestion:            true,
			CanProposalAsk:            true,
		},
	}
}

// BuildInteractiveTask constructs the top-of-lattice (⊤) interactive task profile.
func BuildInteractiveTask() SessionPolicy {
	return SessionPolicy{
		Profile:           ProfileInteractiveTask,
		IngressTrust:      IngressOwnerInteractive,
		ContextProjection: ContextFullVault,
		HostPreset:        HostPresetAuto,
		Reads: ReadPolicy{
			HostFS:             true,
			VaultMemory:        true,
			PendingProposals:   true,
			AllowArtifactRead:  true,
			AllowTrustedSkills: true,
		},
		Writes: WritePolicy{
			WorkspaceEditsLeased: true,
			VaultMemoryWrite:     true,
		},
		Exec: ExecPolicy{
			Mode:               ExecInteractiveShell,
			AllowSandboxBypass: true,
		},
		Egress: EgressPolicy{
			HumanPresenceApprove:      true,
			InteractiveApprovalPolicy: true,
			CanClaimDesk:              true,
			CanAskQuestion:            true,
			CanProposalAsk:            true,
		},
	}
}

func formatTaintReason(rec taint.Record) string {
	if rec.TaintedAt != "" {
		return fmt.Sprintf("%s (%s)", rec.Source, rec.TaintedAt)
	}
	return rec.Source
}

// Resolve computes the single authoritative SessionPolicy for convID at time.Now().
func Resolve(vaultDir, convID string, hints ResolveHints) SessionPolicy {
	return ResolveAt(vaultDir, convID, hints, time.Now())
}

// ResolveAt computes the authoritative SessionPolicy for convID at reference time now.
func ResolveAt(vaultDir, convID string, hints ResolveHints, now time.Time) SessionPolicy {
	if rec, tainted := taint.Check(vaultDir, convID); tainted {
		if strings.HasPrefix(rec.Source, "fail_closed:") {
			return BuildFailClosed(formatTaintReason(rec))
		}
		if rec.Grant != nil {
			if rec.Grant.Profile == taint.ProfileFailClosed {
				return BuildFailClosed(formatTaintReason(rec))
			}
			if exp := strings.TrimSpace(rec.Grant.ExpiresAt); exp != "" {
				if ts, err := time.Parse(time.RFC3339, exp); err != nil || now.After(ts) {
					return BuildFailClosed("grant_expired")
				}
			}
			switch ProfileKind(strings.TrimSpace(rec.Grant.Profile)) {
			case ProfileClassifier:
				return BuildClassifier(rec)
			case ProfileScopedDelegate:
				return BuildScopedDelegate(rec)
			case ProfileBackgroundReadOnly:
				return BuildBackgroundReadOnly(rec)
			case ProfileQuarantinedReader:
				return BuildQuarantinedReader(rec)
			default:
				return BuildFailClosed("unknown_grant_profile:" + rec.Grant.Profile)
			}
		}
		if rec.SchemaVersion >= taint.SchemaVersion {
			return BuildFailClosed("v2_missing_grant")
		}
		return BuildQuarantinedReader(rec)
	}
	if hints.IsFrontDesk {
		return BuildFrontDesk()
	}
	if hints.IsAutoWorker {
		return BuildUnattendedAuto()
	}
	if hints.IsSubagent {
		return BuildSubagent()
	}
	return BuildInteractiveTask()
}

// EvalHQArgv enforces strict_hq_only against the session policy's compiled AllowedHQVerbs.
func (p SessionPolicy) EvalHQArgv(argv []string) error {
	return EvalHQArgvWithAllowlist(p.Profile, p.Exec.AllowedHQVerbs, argv)
}

// IsHQBinaryToken reports whether bin invokes the `hq` CLI binary (by PATH, ./bin/hq, bin/hq, or .../hq).
func IsHQBinaryToken(bin string) bool {
	slash := filepath.ToSlash(strings.TrimSpace(bin))
	return slash == "hq" || slash == "./bin/hq" || slash == "bin/hq" || strings.HasSuffix(slash, "/hq")
}

// BindSessionFromEvents is the single atomic Ring-0 taint & SessionGrant binder called by both
// internal/kernel/events_dispatch.go (OnCascadeCreated) and internal/hooks/quarantine.go (SessionStart/PreToolUse).
func BindSessionFromEvents(ctx context.Context, vaultDir, convID string, bound []events.Event) (taint.Record, bool, error) {
	convID = strings.TrimSpace(convID)
	if convID == "" || strings.TrimSpace(vaultDir) == "" || len(bound) == 0 {
		return taint.Record{}, false, nil
	}

	needsTaint := false
	grantID := ""
	grantIDs := make(map[string]bool)
	authzProfiles := make(map[string]bool)
	var evIDs []string
	var itemKeys []string
	var rawTargets []taint.ScopedTarget
	var rawOpenCardIDs []string
	connector := ""
	account := ""
	batchID := ""
	source := "spawn_batch"
	var parsedMaxRuntime time.Duration
	hasMaxRuntime := false
	type connAcctPair struct {
		conn string
		acct string
	}
	distinctEventPairs := make(map[connAcctPair]bool)
	firstEventConn, firstEventAcct := "", ""

	for _, ev := range bound {
		evIDs = append(evIDs, ev.ID)
		if ev.LeaseID != "" && batchID == "" {
			batchID = ev.LeaseID
		}
		if ev.Source != "" && source == "spawn_batch" {
			source = "spawn_batch:" + ev.Source
		}
		ap := ""
		gid := ""
		if ev.Metadata != nil {
			ap = strings.ToLower(strings.TrimSpace(ev.Metadata["authz_profile"]))
			gid = strings.TrimSpace(ev.Metadata["authz_grant_id"])
		}
		if ap != "" {
			authzProfiles[ap] = true
			needsTaint = true
		}
		if gid != "" {
			grantID = gid
			grantIDs[gid] = true
			needsTaint = true
		}
		if ev.TaintOnSpawn {
			needsTaint = true
			if ap == "" && gid == "" {
				authzProfiles[string(ProfileQuarantinedReader)] = true
			}
		}
		if ev.Metadata != nil {
			if mr := strings.TrimSpace(ev.Metadata["max_runtime"]); mr != "" {
				if d, err := time.ParseDuration(mr); err == nil && d > 0 {
					if !hasMaxRuntime || d > parsedMaxRuntime {
						parsedMaxRuntime = d
						hasMaxRuntime = true
					}
				}
			}
			var evItems []string
			if id := strings.TrimSpace(ev.Metadata["item_id"]); id != "" {
				evItems = append(evItems, id)
			}
			if ik := strings.TrimSpace(ev.Metadata["item_key"]); ik != "" {
				itemKeys = append(itemKeys, ik)
				evItems = append(evItems, ik)
			}
			if tk := strings.TrimSpace(ev.Metadata["thread_key"]); tk != "" {
				itemKeys = append(itemKeys, tk)
			}
			for _, cid := range strings.Split(ev.Metadata["coalesced_item_ids"], ",") {
				if cid = strings.TrimSpace(cid); cid != "" {
					itemKeys = append(itemKeys, cid)
					evItems = append(evItems, cid)
				}
			}
			for _, cardID := range strings.Split(ev.Metadata["open_card_ids"], ",") {
				if cardID = strings.TrimSpace(cardID); cardID != "" {
					rawOpenCardIDs = append(rawOpenCardIDs, cardID)
				}
			}
			evConn := strings.TrimSpace(ev.Metadata["connector"])
			evAcct := strings.TrimSpace(ev.Metadata["account"])
			if connector == "" && evConn != "" {
				connector = evConn
			}
			if account == "" && evAcct != "" {
				account = evAcct
			}
			if evConn != "" {
				p := connAcctPair{conn: strings.ToLower(evConn), acct: strings.ToLower(evAcct)}
				if !distinctEventPairs[p] {
					if len(distinctEventPairs) == 0 {
						firstEventConn = evConn
						firstEventAcct = evAcct
					}
					distinctEventPairs[p] = true
				}
				evThread := taint.NormThreadKey(evConn, ev.Metadata["thread_key"])
				if evThread == "" {
					evThread = taint.NormThreadKey(evConn, ev.Metadata["item_key"])
				}
				if evThread != "" {
					rawTargets = append(rawTargets, taint.ScopedTarget{
						Connector: evConn,
						Account:   evAcct,
						ThreadKey: evThread,
						ItemIDs:   evItems,
					})
				}
			}
		}
	}

	if !needsTaint {
		return taint.Record{}, false, nil
	}

	// Mixed-Profile Fail-Closed Guard (RFC-0041 §2.1): distinct authz profiles or mixed grant IDs
	// in a single batch clamp immediately to ProfileFailClosed.
	mixedProfiles := len(authzProfiles) > 1 || len(grantIDs) > 1 ||
		(len(grantIDs) > 0 && (authzProfiles[taint.ProfileBackgroundReadOnly] || authzProfiles[string(ProfileQuarantinedReader)]))
	if mixedProfiles {
		failRec := taint.Record{
			ConvID:   convID,
			Source:   "fail_closed:mixed_authz_profiles",
			BatchID:  batchID,
			EventIDs: evIDs,
			Grant:    &taint.SessionGrant{Profile: taint.ProfileFailClosed},
		}
		persisted, err := taint.Mark(ctx, vaultDir, failRec)
		return persisted, true, err
	}

	// If already bound with a grant, preserve immutably (idempotent across OnCascadeCreated + SessionStart).
	if existing, ok := taint.Check(vaultDir, convID); ok && existing.Grant != nil {
		return existing, true, nil
	}

	singleProfile := ""
	for p := range authzProfiles {
		singleProfile = p
	}

	scopedTargets := normalizeScopedTargets(rawTargets)

	rec := taint.Record{
		ConvID:        convID,
		Source:        source,
		BatchID:       batchID,
		EventIDs:      evIDs,
		ScopedTargets: scopedTargets,
	}
	if grantID != "" {
		g, found, err := taint.ConsumePendingGrant(ctx, vaultDir, grantID)
		if err != nil || !found {
			// P0-1 fail-closed: missing/corrupt pending grant MUST NEVER degrade into quarantined_reader.
			failGrant := taint.SessionGrant{
				GrantID: grantID,
				Profile: taint.ProfileFailClosed,
			}
			rec.Source = "fail_closed:missing_pending_grant"
			rec.Grant = &failGrant
		} else {
			if len(g.AllowedHQVerbs) == 0 {
				g.AllowedHQVerbs = CompileDelegateVerbs(g)
			}
			rec.Grant = &g
			// Verify NI-1..NI-5 before persisting; clamp to fail_closed on any violation.
			var compiled SessionPolicy
			if ProfileKind(g.Profile) == ProfileClassifier {
				compiled = BuildClassifier(rec)
			} else {
				compiled = BuildScopedDelegate(rec)
			}
			if compiled.Profile == ProfileFailClosed {
				failGrant := taint.SessionGrant{
					GrantID: g.GrantID,
					Profile: taint.ProfileFailClosed,
				}
				rec.Source = "fail_closed:invalid_grant_policy"
				rec.Grant = &failGrant
			}
		}
	} else if singleProfile == taint.ProfileBackgroundReadOnly {
		openCardIDs := normalizeOpenCardIDs(rawOpenCardIDs)

		gidSuffix := strings.TrimSpace(batchID)
		if gidSuffix == "" {
			sortedIDs := append([]string(nil), evIDs...)
			sort.Strings(sortedIDs)
			sum := sha256.Sum256([]byte(strings.Join(sortedIDs, "\x00")))
			gidSuffix = hex.EncodeToString(sum[:12])
		}
		bgGrantID := "bgro-" + gidSuffix
		maxRuntime := 10 * time.Minute
		if hasMaxRuntime && parsedMaxRuntime > 0 {
			maxRuntime = parsedMaxRuntime
		}
		expiresAt := time.Now().UTC().Add(maxRuntime + 2*time.Minute).Format(time.RFC3339)

		disallowOfferStage := false
		for _, ev := range bound {
			sk := strings.ToLower(strings.TrimSpace(ev.ScopeKey))
			if strings.HasPrefix(sk, "research:") || (ev.Metadata != nil && strings.TrimSpace(ev.Metadata["disallow_offer_stage"]) == "1") {
				disallowOfferStage = true
				break
			}
		}
		isSingleDraft := len(bound) == 1 && len(scopedTargets) == 1 && events.IsDraftEvent(bound[0])
		ownerInitiatedDraft := isSingleDraft && events.IsOwnerInitiatedDraftEvent(bound[0])

		verbs := backgroundReadOnlyVerbsCopy()
		if disallowOfferStage || isSingleDraft {
			filtered := make([]string, 0, len(verbs))
			for _, v := range verbs {
				if disallowOfferStage && v == "offer stage" {
					continue
				}
				if isSingleDraft && (v == "watch ack" || v == "outbox add" || v == "outbox settle") {
					continue
				}
				filtered = append(filtered, v)
			}
			verbs = filtered
		}

		g := taint.SessionGrant{
			GrantID:             bgGrantID,
			Profile:             taint.ProfileBackgroundReadOnly,
			ExpiresAt:           expiresAt,
			ScopedTargets:       scopedTargets,
			OpenCardIDs:         openCardIDs,
			AllowedHQVerbs:      verbs,
			OwnerInitiatedDraft: ownerInitiatedDraft,
		}
		scalarConn, scalarAcct := singleConnectorAccount(scopedTargets)
		if len(scopedTargets) == 0 && len(distinctEventPairs) == 1 {
			scalarConn, scalarAcct = firstEventConn, firstEventAcct
		}
		rec.Connector = scalarConn
		rec.Account = scalarAcct
		if scalarConn != "" {
			rec.ItemKeys = itemKeys
		}
		rec.OpenCardIDs = openCardIDs
		rec.Grant = &g
		if BuildBackgroundReadOnly(rec).Profile == ProfileFailClosed {
			rec.Source = "fail_closed:invalid_background_read_only_policy"
			rec.Grant = &taint.SessionGrant{
				GrantID: bgGrantID,
				Profile: taint.ProfileFailClosed,
			}
		}
	} else if singleProfile == taint.ProfileQuarantinedReader && len(bound) == 1 && len(scopedTargets) == 1 && events.IsDraftEvent(bound[0]) {
		// RFC-0045 §3.3 Gate 9: strict_quarantine single-thread draft sessions receive a v2
		// ProfileQuarantinedReader grant so draft verb stripping and OwnerInitiatedDraft work cleanly.
		gidSuffix := strings.TrimSpace(batchID)
		if gidSuffix == "" {
			sortedIDs := append([]string(nil), evIDs...)
			sort.Strings(sortedIDs)
			sum := sha256.Sum256([]byte(strings.Join(sortedIDs, "\x00")))
			gidSuffix = hex.EncodeToString(sum[:12])
		}
		qrGrantID := "qr-" + gidSuffix
		maxRuntime := 10 * time.Minute
		if hasMaxRuntime && parsedMaxRuntime > 0 {
			maxRuntime = parsedMaxRuntime
		}
		expiresAt := time.Now().UTC().Add(maxRuntime + 2*time.Minute).Format(time.RFC3339)

		filtered := make([]string, 0, len(quarantinedReaderVerbs))
		for _, v := range quarantinedReaderVerbs {
			if v == "watch ack" || v == "outbox add" || v == "outbox settle" || v == "timers set" || v == "goals mark-replied" {
				continue
			}
			filtered = append(filtered, v)
		}
		g := taint.SessionGrant{
			GrantID:             qrGrantID,
			Profile:             taint.ProfileQuarantinedReader,
			ExpiresAt:           expiresAt,
			ScopedTargets:       scopedTargets,
			OpenCardIDs:         normalizeOpenCardIDs(rawOpenCardIDs),
			AllowedHQVerbs:      filtered,
			OwnerInitiatedDraft: events.IsOwnerInitiatedDraftEvent(bound[0]),
		}
		scalarConn, scalarAcct := singleConnectorAccount(scopedTargets)
		rec.Connector = scalarConn
		rec.Account = scalarAcct
		if scalarConn != "" {
			rec.ItemKeys = itemKeys
		}
		rec.Grant = &g
		if BuildQuarantinedReader(rec).Profile == ProfileFailClosed {
			rec.Source = "fail_closed:invalid_quarantined_reader_draft_policy"
			rec.Grant = &taint.SessionGrant{
				GrantID: qrGrantID,
				Profile: taint.ProfileFailClosed,
			}
		}
	} else if singleProfile != "" && singleProfile != string(ProfileQuarantinedReader) {
		rec.Source = "fail_closed:unknown_authz_profile"
		rec.Grant = &taint.SessionGrant{Profile: taint.ProfileFailClosed}
	} else {
		rec.Connector = connector
		rec.Account = account
		rec.ItemKeys = itemKeys
	}

	persisted, err := taint.Mark(ctx, vaultDir, rec)
	return persisted, true, err
}

// BindBackgroundReadOnlySession directly binds convID to a deterministic v2 ProfileBackgroundReadOnly
// SessionGrant (keeping all taint.Mark writes inside internal/authz/authz.go per CI Gate H5-H).
func BindBackgroundReadOnlySession(ctx context.Context, vaultDir, convID, batchID string, targets []taint.ScopedTarget, openCardIDs []string, ttl time.Duration) (taint.Record, error) {
	convID = strings.TrimSpace(convID)
	if strings.TrimSpace(vaultDir) == "" {
		return taint.Record{}, fmt.Errorf("authz: vaultDir is required")
	}
	if convID == "" {
		return taint.Record{}, fmt.Errorf("authz: convID is required")
	}
	if ttl <= 0 {
		ttl = 12 * time.Minute
	}
	normTargets := normalizeScopedTargets(targets)
	normCards := normalizeOpenCardIDs(openCardIDs)

	gidSuffix := strings.TrimSpace(batchID)
	if gidSuffix == "" {
		var sb strings.Builder
		sb.WriteString(convID)
		for _, t := range normTargets {
			sb.WriteByte('\x00')
			sb.WriteString(t.Connector)
			sb.WriteByte(':')
			sb.WriteString(t.Account)
			sb.WriteByte(':')
			sb.WriteString(t.ThreadKey)
		}
		for _, cid := range normCards {
			sb.WriteByte('\x00')
			sb.WriteString(cid)
		}
		sum := sha256.Sum256([]byte(sb.String()))
		gidSuffix = hex.EncodeToString(sum[:12])
	}
	grantID := "bgro-" + gidSuffix
	expiresAt := time.Now().UTC().Add(ttl).Format(time.RFC3339)
	g := taint.SessionGrant{
		GrantID:        grantID,
		Profile:        taint.ProfileBackgroundReadOnly,
		ExpiresAt:      expiresAt,
		ScopedTargets:  normTargets,
		OpenCardIDs:    normCards,
		AllowedHQVerbs: backgroundReadOnlyVerbsCopy(),
	}
	scalarConn, scalarAcct := singleConnectorAccount(normTargets)
	var itemKeys []string
	if scalarConn != "" {
		for _, t := range normTargets {
			itemKeys = append(itemKeys, t.ThreadKey)
			itemKeys = append(itemKeys, t.ItemIDs...)
		}
	}
	rec := taint.Record{
		ConvID:        convID,
		Source:        "background_read_only",
		Connector:     scalarConn,
		Account:       scalarAcct,
		BatchID:       strings.TrimSpace(batchID),
		ItemKeys:      itemKeys,
		ScopedTargets: normTargets,
		OpenCardIDs:   normCards,
		Grant:         &g,
	}
	if BuildBackgroundReadOnly(rec).Profile == ProfileFailClosed {
		rec.Source = "fail_closed:invalid_background_read_only_policy"
		rec.Grant = &taint.SessionGrant{
			GrantID: grantID,
			Profile: taint.ProfileFailClosed,
		}
	}
	return taint.Mark(ctx, vaultDir, rec)
}

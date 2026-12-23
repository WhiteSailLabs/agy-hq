package offer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

const (
	// ReplyTargetResolved marks an offer whose reply recipient/channel was deterministically verified in Ring-0.
	ReplyTargetResolved = "resolved"
	// ReplyTargetNeedsOwner marks a thread with ambiguous human recipients requiring explicit owner selection.
	ReplyTargetNeedsOwner = "needs_owner"
	// ReplyTargetNotReplyable marks an automated/no-reply/no-bounce thread that cannot receive replies.
	ReplyTargetNotReplyable = "not_replyable"
)

func init() {
	RegisterPreconditions()
}

// RegisterPreconditions wires the `connector_offer` remote thread-head check into `approvals.ApproveProposal`.
func RegisterPreconditions() {
	prev := approvals.RegisteredApplyPrecondition
	approvals.RegisteredApplyPrecondition = func(vaultDir string, prop approvals.Proposal) error {
		if prev != nil {
			if err := prev(vaultDir, prop); err != nil {
				return err
			}
		}
		if prop.ActionType != "connector_offer" {
			return nil
		}
		expectedHead := ""
		if prop.Metadata != nil {
			expectedHead = strings.TrimSpace(prop.Metadata["expectedHeadItemId"])
		}
		if prop.TargetThreadKey == "" || expectedHead == "" {
			return nil
		}
		rc, err := connector.Resolve(vaultDir, prop.TargetConnector)
		if err != nil {
			return err
		}
		if rc.Manifest.Capabilities.InspectThread == nil || !rc.Manifest.Capabilities.InspectThread.Enabled {
			return nil
		}
		allowDesktop := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CREDENTIAL_SCOPE")) != "" || connector.HasActiveDesktopPluginScope(vaultDir)
		insp, err := connector.InspectThread(context.Background(), vaultDir, rc.FQID, prop.TargetAccount, prop.TargetThreadKey, expectedHead, allowDesktop)
		if err != nil {
			return fmt.Errorf("failed to inspect thread %s before applying offer: %w", prop.TargetThreadKey, err)
		}
		if len(insp.NewerItems) > 0 || (strings.TrimSpace(insp.HeadItemID) != "" && strings.TrimSpace(insp.HeadItemID) != expectedHead) {
			return fmt.Errorf("stale offer on thread %s: remote head advanced from %s to %s (%d newer item(s)); re-read thread before sending",
				prop.TargetThreadKey, expectedHead, insp.HeadItemID, len(insp.NewerItems))
		}
		return nil
	}
}

// StageRequest configures `hq offer stage`.
type StageRequest struct {
	ItemID           string // Optional outbox item ID: resolves connector, account, action, thread, and reply target in Ring-0.
	Connector        string
	Account          string
	Action           string
	ThreadKey        string
	Params           map[string]string
	Body             string
	Summary          string
	IdempotencyKey   string
	SupersedePrior   *bool // defaults to true when ThreadKey != ""
	ResumeOnDecide   *bool // defaults to false; forced false for tainted callers
	ContinuationNote string
	OriginSkill      string
	FlagConv         string
}

func resolveOfferCallerConvID(vaultDir, flagConv string) (string, error) {
	if hostpaths.ResolveConversationID() != "" || strings.TrimSpace(flagConv) != "" {
		return taint.ResolveCallerConvID(vaultDir, flagConv)
	}
	if os.Getenv("HQ_STRICT_CALLER_ENV") != "1" && hostpaths.IsTempPath(vaultDir) {
		return "", nil
	}
	return taint.ResolveCallerConvID(vaultDir, flagConv)
}

func effectiveScopedTargets(rec taint.Record) []taint.ScopedTarget {
	if rec.Grant != nil && len(rec.Grant.ScopedTargets) > 0 {
		return rec.Grant.ScopedTargets
	}
	if len(rec.ScopedTargets) > 0 {
		return rec.ScopedTargets
	}
	return nil
}

func isLeasedWatcherEvent(ev events.Event) bool {
	return ev.Metadata != nil && strings.TrimSpace(ev.Metadata["connector"]) != ""
}

func matchesLeasedWatcherEvent(ev events.Event, connID, acct, threadKey string) bool {
	if !isLeasedWatcherEvent(ev) {
		return false
	}
	evConn := strings.TrimSpace(ev.Metadata["connector"])
	if !strings.EqualFold(evConn, strings.TrimSpace(connID)) {
		return false
	}
	evAcct := strings.TrimSpace(ev.Metadata["account"])
	a := strings.TrimSpace(acct)
	if evAcct != "" && !strings.EqualFold(evAcct, a) {
		return false
	}
	tk := strings.TrimSpace(threadKey)
	if tk == "" {
		return false
	}
	normTK := taint.NormThreadKey(connID, tk)
	if evTK := strings.TrimSpace(ev.Metadata["thread_key"]); evTK != "" {
		if evTK == tk || (normTK != "" && taint.NormThreadKey(connID, evTK) == normTK) {
			return true
		}
	}
	if evItemID := strings.TrimSpace(ev.Metadata["item_id"]); evItemID != "" && evItemID == tk {
		return true
	}
	if evItemKey := strings.TrimSpace(ev.Metadata["item_key"]); evItemKey != "" {
		if evItemKey == tk || (normTK != "" && taint.NormThreadKey(connID, evItemKey) == normTK) {
			return true
		}
	}
	for _, cid := range strings.Split(ev.Metadata["coalesced_item_ids"], ",") {
		cid = strings.TrimSpace(cid)
		if cid != "" && (cid == tk || (normTK != "" && taint.NormThreadKey(connID, cid) == normTK)) {
			return true
		}
	}
	return false
}

func matchesScopedTarget(t taint.ScopedTarget, connID, acct, threadKey string) bool {
	tConn := strings.TrimSpace(t.Connector)
	c := strings.TrimSpace(connID)
	if tConn == "" || c == "" || !strings.EqualFold(tConn, c) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(t.Account), strings.TrimSpace(acct)) {
		return false
	}
	tk := strings.TrimSpace(threadKey)
	if tk == "" {
		return false
	}
	normTK := taint.NormThreadKey(c, tk)
	tThread := strings.TrimSpace(t.ThreadKey)
	if tThread != "" && (tThread == tk || (normTK != "" && taint.NormThreadKey(c, tThread) == normTK)) {
		return true
	}
	for _, id := range t.ItemIDs {
		id = strings.TrimSpace(id)
		if id != "" && (id == tk || (normTK != "" && taint.NormThreadKey(c, id) == normTK)) {
			return true
		}
	}
	return false
}

func collectTaintedBatchThreads(leased []events.Event, rec taint.Record) map[string]struct{} {
	threads := make(map[string]struct{})
	addThread := func(conn, acct, tk string) {
		conn = strings.TrimSpace(conn)
		acct = strings.TrimSpace(acct)
		tk = strings.TrimSpace(tk)
		if tk == "" {
			return
		}
		if conn != "" {
			threads[events.FormatThreadRef(conn, acct, tk)] = struct{}{}
			return
		}
		threads[strings.ToLower(acct)+":"+tk] = struct{}{}
	}

	type leasedItemKey struct {
		conn string
		acct string
		key  string
	}
	knownLeasedKeys := make(map[leasedItemKey]struct{})
	addKnownKey := func(conn, acct, raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		c := strings.ToLower(strings.TrimSpace(conn))
		a := strings.ToLower(strings.TrimSpace(acct))
		knownLeasedKeys[leasedItemKey{conn: c, acct: a, key: raw}] = struct{}{}
		if norm := taint.NormThreadKey(c, raw); norm != "" && norm != raw {
			knownLeasedKeys[leasedItemKey{conn: c, acct: a, key: norm}] = struct{}{}
		}
	}
	isKnownLeasedItem := func(conn, acct, raw string) bool {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return false
		}
		c := strings.ToLower(strings.TrimSpace(conn))
		a := strings.ToLower(strings.TrimSpace(acct))
		if _, ok := knownLeasedKeys[leasedItemKey{conn: c, acct: a, key: raw}]; ok {
			return true
		}
		if norm := taint.NormThreadKey(c, raw); norm != "" {
			if _, ok := knownLeasedKeys[leasedItemKey{conn: c, acct: a, key: norm}]; ok {
				return true
			}
		}
		return false
	}

	// Always union composite threads across active leased watcher events,
	// rec.ScopedTargets, and rec.Grant.ScopedTargets so deferring or acking
	// one thread can never shrink a multi-thread batch below len > 1 (D1=1A).
	for _, ev := range leased {
		if !isLeasedWatcherEvent(ev) {
			continue
		}
		evConn := strings.TrimSpace(ev.Metadata["connector"])
		evAcct := strings.TrimSpace(ev.Metadata["account"])
		evTK := strings.TrimSpace(ev.Metadata["thread_key"])
		if evTK == "" {
			evTK = strings.TrimSpace(ev.Metadata["item_key"])
		}
		if evTK == "" {
			evTK = strings.TrimSpace(ev.Metadata["item_id"])
		}
		addThread(evConn, evAcct, evTK)
		addKnownKey(evConn, evAcct, ev.Metadata["thread_key"])
		addKnownKey(evConn, evAcct, ev.Metadata["item_id"])
		addKnownKey(evConn, evAcct, ev.Metadata["item_key"])
		for _, cid := range strings.Split(ev.Metadata["coalesced_item_ids"], ",") {
			addKnownKey(evConn, evAcct, cid)
		}
	}

	hasScopedTargets := false
	for _, t := range rec.ScopedTargets {
		if strings.TrimSpace(t.Connector) != "" && strings.TrimSpace(t.ThreadKey) != "" {
			hasScopedTargets = true
			addThread(t.Connector, t.Account, t.ThreadKey)
		}
	}
	if rec.Grant != nil {
		for _, t := range rec.Grant.ScopedTargets {
			if strings.TrimSpace(t.Connector) != "" && strings.TrimSpace(t.ThreadKey) != "" {
				hasScopedTargets = true
				addThread(t.Connector, t.Account, t.ThreadKey)
			}
		}
	}

	// For legacy v1 taint records without ScopedTargets (e.g., direct v1 taint
	// fixtures, watch_read records, or ledger failover), also inspect rec.ItemKeys
	// while filtering out item_id/item_key/coalesced_item_ids known to belong to
	// an active leased event's thread. This prevents deferring 1 of 2 threads from
	// shrinking uniqueBatchThreads to 1 without breaking genuine 1-thread multi-message batches.
	if !hasScopedTargets {
		for _, k := range rec.ItemKeys {
			k = strings.TrimSpace(k)
			if k == "" || isKnownLeasedItem(rec.Connector, rec.Account, k) {
				continue
			}
			addThread(rec.Connector, rec.Account, k)
		}
	}
	return threads
}

func matchesWatchStageMissingEntry(rawEntry, connID, acct, stageThreadKey, reqThreadKey string, allowBare bool) bool {
	mk := strings.TrimSpace(rawEntry)
	if mk == "" {
		return false
	}
	wantStageRef := events.FormatThreadRef(connID, acct, stageThreadKey)
	wantReqRef := events.FormatThreadRef(connID, acct, reqThreadKey)
	if mk == wantStageRef || (wantReqRef != "" && mk == wantReqRef) {
		return true
	}
	if parts := strings.SplitN(mk, ":", 3); len(parts) == 3 {
		candRef := events.FormatThreadRef(parts[0], parts[1], parts[2])
		if candRef == wantStageRef || (wantReqRef != "" && candRef == wantReqRef) {
			return true
		}
	}
	if !allowBare {
		return false
	}
	normStage := taint.NormThreadKey(connID, stageThreadKey)
	normReq := taint.NormThreadKey(connID, reqThreadKey)
	normMK := taint.NormThreadKey(connID, mk)
	return mk == stageThreadKey || mk == reqThreadKey ||
		(normStage != "" && normMK == normStage) ||
		(normReq != "" && normMK == normReq)
}

// HasDecidedHeadForThread reports whether interventions.jsonl already contains a prior
// "approved" or "rejected" offer decision for (connID, acct, threadKey, expectedHeadItemID).
func HasDecidedHeadForThread(vaultDir, connID, acct, threadKey, expectedHeadItemID string) (string, bool, error) {
	return findDecidedHeadIntervention(vaultDir, connID, acct, threadKey, threadKey, expectedHeadItemID)
}

func findDecidedHeadIntervention(vaultDir, connID, acct, threadKey, stageThreadKey, expectedHeadItemID string) (string, bool, error) {
	expectedHeadItemID = strings.TrimSpace(expectedHeadItemID)
	if expectedHeadItemID == "" {
		return "", false, nil
	}
	interventions, err := approvals.LoadInterventions(vaultDir)
	if err != nil {
		return "", false, err
	}
	normThread := taint.NormThreadKey(connID, threadKey)
	normStage := taint.NormThreadKey(connID, stageThreadKey)
	sawApproved := false
	sawUnknown := false
	sawRejected := false
	for _, iv := range interventions {
		dec := strings.ToLower(strings.TrimSpace(iv.Decision))
		isApproved := iv.ExecutionSucceeded()
		isUnknown := iv.ExecutionUnknown()
		if !isApproved && !isUnknown && dec != "rejected" {
			continue
		}
		if iv.Proposal.Metadata == nil {
			continue
		}
		if strings.TrimSpace(iv.Proposal.Metadata["expectedHeadItemId"]) != expectedHeadItemID {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(iv.Proposal.TargetConnector), strings.TrimSpace(connID)) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(iv.Proposal.TargetAccount), strings.TrimSpace(acct)) {
			continue
		}
		ivThread := taint.NormThreadKey(connID, iv.Proposal.TargetThreadKey)
		if ivThread == "" {
			ivThread = taint.NormThreadKey(connID, iv.Proposal.Metadata["threadKey"])
		}
		if ivThread == "" {
			continue
		}
		if (normThread != "" && ivThread == normThread) || (normStage != "" && ivThread == normStage) {
			if isApproved {
				sawApproved = true
			} else if isUnknown {
				sawUnknown = true
			} else if dec == "rejected" {
				sawRejected = true
			}
		}
	}
	if sawApproved {
		return "approved", true, nil
	}
	if sawUnknown {
		return "execution_unknown", true, nil
	}
	if sawRejected {
		return "rejected", true, nil
	}
	return "", false, nil
}

func grantAllowsOfferStage(allowed []string) bool {
	for _, v := range allowed {
		if strings.EqualFold(strings.TrimSpace(v), "offer stage") {
			return true
		}
	}
	return false
}

func verifyTaintedOfferScope(connID, acct, threadKey string, leased []events.Event, rec taint.Record) error {
	if rec.IsFailClosed() {
		return fmt.Errorf("quarantined offer scope violation: session is fail-closed (%s)", rec.Source)
	}
	connID = strings.TrimSpace(connID)
	acct = strings.TrimSpace(acct)
	threadKey = strings.TrimSpace(threadKey)

	hasWatcherLease := false
	matchedLease := false
	for _, ev := range leased {
		if !isLeasedWatcherEvent(ev) {
			continue
		}
		hasWatcherLease = true
		if matchesLeasedWatcherEvent(ev, connID, acct, threadKey) {
			matchedLease = true
			break
		}
	}
	if hasWatcherLease && !matchedLease {
		return fmt.Errorf("quarantined offer scope violation: thread %q on %s:%s is outside leased batch", threadKey, connID, acct)
	}

	scopedTargets := effectiveScopedTargets(rec)
	if len(scopedTargets) > 0 {
		for _, t := range scopedTargets {
			if matchesScopedTarget(t, connID, acct, threadKey) {
				return nil
			}
		}
		return fmt.Errorf("quarantined offer scope violation: thread %q on %s:%s is not in scoped targets", threadKey, connID, acct)
	}
	if rec.Grant != nil {
		gp := strings.TrimSpace(rec.Grant.Profile)
		if gp == taint.ProfileBackgroundReadOnly || gp == taint.ProfileQuarantinedReader {
			return fmt.Errorf("quarantined offer scope violation: %s session has no scoped targets", gp)
		}
	}

	if hasWatcherLease {
		return nil
	}

	// Legacy v1 fallback (ProfileQuarantinedReader without active leased events or ScopedTargets).
	if rec.Connector != "" && !strings.EqualFold(strings.TrimSpace(rec.Connector), connID) {
		return fmt.Errorf("quarantined offer scope violation: locked to connector %q (got %q)", rec.Connector, connID)
	}
	if rec.Account != "" && !strings.EqualFold(strings.TrimSpace(rec.Account), acct) {
		return fmt.Errorf("quarantined offer scope violation: locked to account %q (got %q)", rec.Account, acct)
	}
	if len(rec.ItemKeys) > 0 {
		normTK := taint.NormThreadKey(connID, threadKey)
		for _, k := range rec.ItemKeys {
			k = strings.TrimSpace(k)
			if k == threadKey || (normTK != "" && taint.NormThreadKey(connID, k) == normTK) {
				return nil
			}
		}
		return fmt.Errorf("quarantined offer scope violation: thread %q is not in bound keys %v", threadKey, rec.ItemKeys)
	}
	return fmt.Errorf("quarantined offer scope violation: session has no bound thread keys")
}

// VerifyTaintedThreadScope checks that (connID, acct, threadKey) falls within the
// quarantined caller's leased watcher batch or recorded taint keys.
func VerifyTaintedThreadScope(vaultDir, convID, connID, acct, threadKey string, rec taint.Record) error {
	connID = strings.TrimSpace(connID)
	acct = strings.TrimSpace(acct)
	threadKey = strings.TrimSpace(threadKey)
	if connID == "" || threadKey == "" {
		return fmt.Errorf("quarantined scope violation: connector and thread are required (got connector=%q thread=%q)", connID, threadKey)
	}
	leased, _ := events.ListLeasedByConversation(vaultDir, convID)
	return verifyTaintedOfferScope(connID, acct, threadKey, leased, rec)
}

// StageOffer (`hq offer stage`) validates provenance taint scope, RFC 5322 `AuthenticatedParticipants`,
// and remote `HeadItemID`, then stages a side-effect-free `HashVersion: 2` proposal whose immutable payload
// is stored in `<vault>/approvals/payloads/<id>.json` and piped via `/dev/fd/3` at `hq approve` time.
func StageOffer(ctx context.Context, vaultDir string, req StageRequest) (approvals.Proposal, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(req.Body) == "" {
		return approvals.Proposal{}, fmt.Errorf("offer --body is required")
	}

	convID, err := resolveOfferCallerConvID(vaultDir, req.FlagConv)
	if err != nil {
		return approvals.Proposal{}, err
	}

	// Mode 1 (--item=<outbox-id>): resolve connector, account, thread, and default reply action in Ring-0
	// so callers (especially tainted background agents) never transcribe connector/account/thread/to manually.
	sourceItemID := strings.TrimSpace(req.ItemID)
	connInput := strings.TrimSpace(req.Connector)
	acctInput := strings.TrimSpace(req.Account)
	threadInput := strings.TrimSpace(req.ThreadKey)
	action := strings.TrimSpace(req.Action)
	if sourceItemID != "" {
		it, iErr := outbox.GetByID(vaultDir, sourceItemID)
		if iErr != nil {
			return approvals.Proposal{}, fmt.Errorf("offer --item %q not found: %w", sourceItemID, iErr)
		}
		itConn := strings.TrimSpace(it.Connector)
		itAcct := strings.TrimSpace(it.Account)
		itThread := strings.TrimSpace(it.ThreadKey)
		if itConn == "" || itThread == "" {
			return approvals.Proposal{}, fmt.Errorf("offer --item %q (%s) lacks connector/thread anchor (connector=%q thread=%q)", sourceItemID, ReplyTargetNotReplyable, itConn, itThread)
		}
		if connInput != "" && !strings.EqualFold(connInput, itConn) {
			return approvals.Proposal{}, fmt.Errorf("offer --item %q targets connector %q, conflicting with --connector=%q", sourceItemID, itConn, connInput)
		}
		if threadInput != "" && taint.NormThreadKey(itConn, threadInput) != taint.NormThreadKey(itConn, itThread) {
			return approvals.Proposal{}, fmt.Errorf("offer --item %q targets thread %q, conflicting with --thread=%q", sourceItemID, itThread, threadInput)
		}
		connInput = itConn
		if acctInput == "" {
			acctInput = itAcct
		}
		threadInput = itThread
	}

	rc, err := connector.Resolve(vaultDir, connInput)
	if err != nil {
		return approvals.Proposal{}, err
	}
	if action == "" {
		if sourceItemID != "" {
			action = preferredReplyOfferAction(rc)
		}
		if action == "" {
			action = "reply"
		}
	}
	oaSpec, ok := rc.Manifest.Capabilities.Offers[action]
	if !ok {
		return approvals.Proposal{}, fmt.Errorf("connector %q does not support offer action %q", rc.ID, action)
	}

	acct := acctInput
	var accCfg connector.AccountInstance
	if acct != "" {
		accCfg = rc.Instance.Accounts[acct]
	} else if rc.Instance.DefaultAccount != "" {
		acct = rc.Instance.DefaultAccount
		accCfg = rc.Instance.Accounts[acct]
	} else if len(rc.Instance.Accounts) == 1 {
		for k, v := range rc.Instance.Accounts {
			acct = k
			accCfg = v
		}
	} else {
		acct = "default"
	}

	threadKey := threadInput
	if threadKey == "" && req.Params != nil {
		threadKey = strings.TrimSpace(req.Params["thread_key"])
	}
	if threadKey != "" {
		threadKey = taint.NormThreadKey(rc.ID, threadKey)
	}

	requiresReply := oaSpec.RequiresReplyThread == nil || *oaSpec.RequiresReplyThread
	if requiresReply && threadKey == "" {
		return approvals.Proposal{}, fmt.Errorf("offer action %q on connector %q requires --thread", action, rc.ID)
	}

	taintRec, isTainted := taint.Check(vaultDir, convID)
	leased, _ := events.ListLeasedByConversation(vaultDir, convID)

	if isTainted {
		if taintRec.Grant != nil && len(taintRec.Grant.AllowedHQVerbs) > 0 && !grantAllowsOfferStage(taintRec.Grant.AllowedHQVerbs) {
			return approvals.Proposal{}, fmt.Errorf("offer staging disallowed by session grant (allowed_hq_verbs excludes offer stage)")
		}
		if !requiresReply || threadKey == "" {
			if !rc.EffectiveAllowTaintedCreate(vaultDir) {
				return approvals.Proposal{}, fmt.Errorf("quarantined session blocked from creating new outbound thread (%s.%s; allow_tainted_create=false)", rc.ID, action)
			}
		}
		if threadKey != "" {
			if err := verifyTaintedOfferScope(rc.ID, acct, threadKey, leased, taintRec); err != nil {
				return approvals.Proposal{}, err
			}
		}
		if len(collectTaintedBatchThreads(leased, taintRec)) > 1 {
			return approvals.Proposal{}, fmt.Errorf("offer staging disabled in multi-thread batch (D1=1A): emit DECIDE card and delegate to isolated 1-thread drafter or manual Draft reply")
		}
	}

	canonicalParams := make(map[string]string, len(req.Params))
	for k, v := range req.Params {
		canonicalParams[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if threadKey != "" {
		canonicalParams["thread_key"] = threadKey
	}

	allowDesktop := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CREDENTIAL_SCOPE")) != ""
	expectedHeadItemID := ""
	inspectionSource := ""
	stageThreadKey := threadKey
	var authParticipants []string
	latestCounterpartySender := ""
	threadSubject := ""
	ownerEmail := strings.ToLower(strings.TrimSpace(accCfg.Email))
	if threadKey != "" && rc.Manifest.Capabilities.InspectThread != nil && rc.Manifest.Capabilities.InspectThread.Enabled {
		usedStaged := false
		if isTainted {
			missingInLease := false
			resolvedFromLease := false
			normReqTK := taint.NormThreadKey(rc.ID, threadKey)
			for _, ev := range leased {
				if ev.Metadata == nil {
					continue
				}
				evConn := strings.TrimSpace(ev.Metadata["connector"])
				evAcct := strings.TrimSpace(ev.Metadata["account"])
				if !strings.EqualFold(evConn, rc.ID) || (evAcct != "" && acct != "" && !strings.EqualFold(evAcct, acct)) {
					continue
				}
				evTK := strings.TrimSpace(ev.Metadata["thread_key"])
				if evTK == "" {
					continue
				}
				matchedEv := ev.Metadata["item_id"] == threadKey ||
					ev.Metadata["item_key"] == threadKey ||
					evTK == threadKey ||
					(normReqTK != "" && taint.NormThreadKey(rc.ID, evTK) == normReqTK)
				if !matchedEv {
					for _, cid := range strings.Split(ev.Metadata["coalesced_item_ids"], ",") {
						if strings.TrimSpace(cid) == threadKey {
							matchedEv = true
							break
						}
					}
				}
				if matchedEv {
					stageThreadKey = evTK
					resolvedFromLease = true
				}
			}
			if !resolvedFromLease {
				for _, t := range effectiveScopedTargets(taintRec) {
					if matchesScopedTarget(t, rc.ID, acct, threadKey) && strings.TrimSpace(t.ThreadKey) != "" {
						stageThreadKey = strings.TrimSpace(t.ThreadKey)
						break
					}
				}
			}
			for _, ev := range leased {
				if ev.Metadata == nil {
					continue
				}
				evConn := strings.TrimSpace(ev.Metadata["connector"])
				evAcct := strings.TrimSpace(ev.Metadata["account"])
				allowBare := evConn == "" || (strings.EqualFold(evConn, rc.ID) && (evAcct == "" || acct == "" || strings.EqualFold(evAcct, acct)))
				for _, mk := range strings.Split(ev.Metadata["watch_stage_missing"], ",") {
					if matchesWatchStageMissingEntry(mk, rc.ID, acct, stageThreadKey, threadKey, allowBare) {
						missingInLease = true
						break
					}
				}
				if missingInLease {
					break
				}
			}
			if !missingInLease {
				maxEvCreated := watcher.MaxEventCreatedAtForThread(leased, rc.ID, acct, stageThreadKey)
				if env, sqt, ok := watcher.LoadStagedThread(vaultDir, rc.ID, acct, stageThreadKey, time.Now()); ok && watcher.IsStagedThreadFreshForEvents(env, maxEvCreated) {
					headID := strings.TrimSpace(sqt.HeadItemID)
					lockNeedsLive := rc.EffectiveParticipantLock(vaultDir) && len(sqt.AuthenticatedParticipants) == 0 && strings.TrimSpace(accCfg.Email) == ""
					if headID != "" && !lockNeedsLive {
						expectedHeadItemID = headID
						authParticipants = sqt.AuthenticatedParticipants
						threadSubject = strings.TrimSpace(sqt.SubjectOrRoom)
						latestCounterpartySender = latestCounterpartyFromStaged(sqt.Messages, ownerEmail)
						inspectionSource = "staged"
						usedStaged = true
					}
				}
			}
		}
		if !usedStaged {
			liveCtx := ctx
			cancel := func() {}
			if isTainted {
				liveCtx, cancel = watcher.BoundedTaintedLiveContext(ctx, vaultDir)
			}
			defer cancel()
			insp, iErr := connector.InspectThread(liveCtx, vaultDir, rc.FQID, acct, threadKey, "", allowDesktop)
			if iErr != nil {
				if isTainted && watcher.IsSandboxNetworkError(iErr) {
					return approvals.Proposal{}, fmt.Errorf("failed to inspect thread %q on %s (no fresh staged payload and live inspect failed inside sandbox; do not retry with BypassSandbox): %w", threadKey, rc.ID, iErr)
				}
				return approvals.Proposal{}, fmt.Errorf("failed to inspect thread %q on %s: %w", threadKey, rc.ID, iErr)
			}
			expectedHeadItemID = strings.TrimSpace(insp.HeadItemID)
			authParticipants = insp.AuthenticatedParticipants
			latestCounterpartySender = strings.TrimSpace(insp.LatestCounterpartySender)
			for i := len(insp.NewerItems) - 1; i >= 0; i-- {
				if threadSubject == "" && strings.TrimSpace(insp.NewerItems[i].SubjectOrRoom) != "" {
					threadSubject = strings.TrimSpace(insp.NewerItems[i].SubjectOrRoom)
				}
				if latestCounterpartySender == "" {
					if s := strings.TrimSpace(insp.NewerItems[i].Sender); s != "" && (ownerEmail == "" || !strings.EqualFold(s, ownerEmail)) {
						latestCounterpartySender = s
					}
				}
			}
			inspectionSource = "live"
		}
	}

	// Tainted-only decided-head guard (RFC-0041 §3.3, RFC-0042 §3.2): refuse re-staging when an
	// automated/tainted caller targets a head item already decided in interventions.jsonl.
	// Owner-initiated Draft reply sessions (Grant.OwnerInitiatedDraft == true) may re-stage over
	// a prior "rejected" decision while remaining blocked on any prior "approved" decision.
	if isTainted && expectedHeadItemID != "" {
		dec, decided, dErr := findDecidedHeadIntervention(vaultDir, rc.ID, acct, threadKey, stageThreadKey, expectedHeadItemID)
		if dErr != nil {
			return approvals.Proposal{}, fmt.Errorf("failed to inspect prior offer interventions: %w", dErr)
		}
		allowRedraft := dec == "rejected" && taintRec.Grant != nil && taintRec.Grant.OwnerInitiatedDraft
		if decided && !allowRedraft {
			normThread := taint.NormThreadKey(rc.ID, threadKey)
			if normThread == "" {
				normThread = threadKey
			}
			return approvals.Proposal{}, fmt.Errorf("refusing to re-stage offer for already decided head item %q on %s:%s thread %s (prior decision: %s)",
				expectedHeadItemID, rc.ID, acct, normThread, dec)
		}
	}

	// Enforce RFC 5322 AuthenticatedParticipants lock (display-name smuggling immune)
	enforceLock := rc.EffectiveParticipantLock(vaultDir)
	authEmailSet := make(map[string]bool)
	authChannelSet := make(map[string]bool)
	var nonOwnerAuthEmails []string
	seenNonOwner := make(map[string]bool)
	if ownerEmail != "" {
		authEmailSet[ownerEmail] = true
	}
	for _, ap := range authParticipants {
		apTrim := strings.TrimSpace(ap)
		if apTrim == "" {
			continue
		}
		authChannelSet[strings.ToLower(apTrim)] = true
		if parsed, pErr := connector.ParseRFC5322Emails(apTrim); pErr == nil {
			for _, em := range parsed {
				authEmailSet[em] = true
				if em != ownerEmail && !seenNonOwner[em] {
					seenNonOwner[em] = true
					nonOwnerAuthEmails = append(nonOwnerAuthEmails, em)
				}
			}
		}
	}

	// Safely auto-resolve missing reply recipients (default Reply-Sender only; never auto Reply-All)
	// and subject from authenticated thread state without ever auto-filling automated/no-reply senders.
	replyTargetState := ReplyTargetResolved
	if strings.EqualFold(strings.TrimSpace(oaSpec.RecipientParams["to"]), "email") {
		if strings.TrimSpace(canonicalParams["to"]) == "" {
			resolvedTo, noReplyCand := resolveSafeReplyEmailRecipient(latestCounterpartySender, ownerEmail, nonOwnerAuthEmails, authEmailSet, enforceLock)
			if noReplyCand != "" {
				return approvals.Proposal{}, fmt.Errorf("reply target %s: automated/no-reply sender %q on %s thread %s cannot receive email replies; escalate to a task or native tool instead", ReplyTargetNotReplyable, noReplyCand, rc.ID, threadKey)
			}
			if resolvedTo != "" {
				canonicalParams["to"] = resolvedTo
			} else if isTainted || sourceItemID != "" {
				return approvals.Proposal{}, fmt.Errorf("reply target %s: ambiguous or missing human email recipient on %s thread %s; owner must choose recipient explicitly", ReplyTargetNeedsOwner, rc.ID, threadKey)
			}
		} else if isTainted && sourceItemID != "" {
			// Tainted --item mode forbids overriding Ring-0 recipient resolution with an arbitrary --to.
			resolvedTo, noReplyCand := resolveSafeReplyEmailRecipient(latestCounterpartySender, ownerEmail, nonOwnerAuthEmails, authEmailSet, enforceLock)
			if noReplyCand != "" {
				return approvals.Proposal{}, fmt.Errorf("reply target %s: automated/no-reply sender %q on %s thread %s", ReplyTargetNotReplyable, noReplyCand, rc.ID, threadKey)
			}
			if resolvedTo != "" {
				canonicalParams["to"] = resolvedTo
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(oaSpec.RecipientParams["space"]), "channel") && strings.TrimSpace(canonicalParams["space"]) == "" {
		if sp := resolveSafeChannelSpace(threadKey, authParticipants); sp != "" {
			canonicalParams["space"] = sp
		}
	}
	if strings.TrimSpace(canonicalParams["subject"]) == "" && threadSubject != "" &&
		(strings.EqualFold(strings.TrimSpace(rc.Manifest.ChannelKind), "email") || strings.EqualFold(strings.TrimSpace(rc.ID), "gmail")) {
		if derivedSubj := connector.SanitizeReplySubject(threadSubject); derivedSubj != "" {
			canonicalParams["subject"] = derivedSubj
		}
	}

	var displayRecipients []string
	for paramKey, kind := range oaSpec.RecipientParams {
		rawVal := strings.TrimSpace(canonicalParams[paramKey])
		if rawVal == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "email":
			addrs, pErr := connector.ParseRFC5322Emails(rawVal)
			if pErr != nil {
				return approvals.Proposal{}, fmt.Errorf("invalid recipient in --%s: %w", paramKey, pErr)
			}
			if paramKey == "to" {
				for _, addr := range addrs {
					if connector.IsAutomatedNoReplyEmail(addr) {
						return approvals.Proposal{}, fmt.Errorf("refusing to stage email offer to automated/no-reply recipient %q on %s thread %s", addr, rc.ID, threadKey)
					}
				}
			}
			if enforceLock && (requiresReply || isTainted) {
				for _, addr := range addrs {
					if !authEmailSet[addr] {
						return approvals.Proposal{}, fmt.Errorf("participant_lock violation on %s thread %s: recipient %q is not an authenticated DKIM/SPF-aligned or owner-addressed participant", rc.ID, threadKey, addr)
					}
				}
			}
			// Always canonicalize parameter to bare RFC 5322 addr.Address values (stripping display names)
			canonicalParams[paramKey] = strings.Join(addrs, ", ")
			displayRecipients = append(displayRecipients, addrs...)
		case "channel":
			if enforceLock && threadKey != "" && rawVal != threadKey && !authChannelSet[strings.ToLower(rawVal)] {
				return approvals.Proposal{}, fmt.Errorf("participant_lock violation on %s: channel %q does not match thread_key %q", rc.ID, rawVal, threadKey)
			}
			displayRecipients = append(displayRecipients, rawVal)
		}
	}

	deliveryMode := strings.TrimSpace(accCfg.DeliveryMode)
	if deliveryMode == "" {
		deliveryMode = strings.TrimSpace(oaSpec.DeliveryMode)
	}
	verb := strings.TrimSpace(oaSpec.Verb)
	if verb == "" {
		verb = action
	}
	// Validate every required {{param}} placeholder on the resolved CLI verb at stage time
	// so incomplete offers (e.g., missing --to or --subject) fail immediately instead of HTTP 500 at Send.
	if vErr := connector.ValidateOfferVerbParams(rc, action, verb, canonicalParams); vErr != nil {
		return approvals.Proposal{}, fmt.Errorf("offer %s:%s (%s) missing or invalid required parameter: %w", rc.ID, acct, verb, vErr)
	}

	envelope := connector.OfferApplyEnvelope{
		SchemaVersion:      1,
		Connector:          rc.ID,
		Account:            acct,
		Action:             action,
		Verb:               verb,
		DeliveryMode:       deliveryMode,
		ThreadKey:          threadKey,
		ExpectedHeadItemID: expectedHeadItemID,
		Params:             canonicalParams,
		Body:               req.Body,
	}
	payloadBytes, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return approvals.Proposal{}, err
	}
	payloadBytes = append(payloadBytes, '\n')

	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if idemKey == "" && threadKey != "" {
		sum := sha256.Sum256(payloadBytes)
		idemKey = fmt.Sprintf("offer:%s:%s:%s:%s:%s", rc.ID, acct, action, threadKey, hex.EncodeToString(sum[:12]))
	}

	supersede := threadKey != ""
	if req.SupersedePrior != nil {
		supersede = *req.SupersedePrior
	}
	resumeOnDecide := false
	if !isTainted && req.ResumeOnDecide != nil {
		resumeOnDecide = *req.ResumeOnDecide
	}
	continuationNote := req.ContinuationNote
	if isTainted {
		continuationNote = ""
	}
	summary := strings.TrimSpace(req.Summary)
	if summary == "" {
		recipLabel := threadKey
		if len(displayRecipients) > 0 {
			recipLabel = strings.Join(displayRecipients, ", ")
		}
		summary = fmt.Sprintf("%s:%s %s -> %s", rc.ID, acct, action, recipLabel)
	}
	originSkill := strings.TrimSpace(req.OriginSkill)
	if isTainted {
		pinnedSkill := ""
		for _, ev := range leased {
			if sk := strings.TrimSpace(ev.Skill); sk != "" {
				pinnedSkill = sk
				break
			}
		}
		if pinnedSkill == "" {
			pinnedSkill = "inbox-triage"
		}
		originSkill = pinnedSkill
	} else if originSkill == "" {
		originSkill = "inbox-triage"
	}

	exe := extension.ResolveSelfHQExecutable()
	argv := []string{exe, "connector", "apply-offer", "--payload-file={{payload_file}}"}

	meta := map[string]string{
		"connector":        rc.ID,
		"account":          acct,
		"action":           action,
		"deliveryMode":     deliveryMode,
		"bodyPreview":      req.Body,
		"replyTargetState": replyTargetState,
	}
	if sourceItemID != "" {
		meta["sourceItemId"] = sourceItemID
	}
	if threadKey != "" {
		meta["threadKey"] = threadKey
	}
	if expectedHeadItemID != "" {
		meta["expectedHeadItemId"] = expectedHeadItemID
	}
	if inspectionSource != "" {
		meta["inspectionSource"] = inspectionSource
	}
	if len(displayRecipients) > 0 {
		meta["recipients"] = strings.Join(displayRecipients, ", ")
	}

	return approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:       "connector_offer",
		Summary:          summary,
		Command:          fmt.Sprintf("hq connector apply-offer (%s:%s %s thread=%s)", rc.ID, acct, action, threadKey),
		CommandArgv:      argv,
		ConversationID:   convID,
		IdempotencyKey:   idemKey,
		TargetConnector:  rc.ID,
		TargetAccount:    acct,
		TargetThreadKey:  threadKey,
		PayloadBytes:     payloadBytes,
		SupersedePrior:   supersede,
		ResumeOnDecide:   resumeOnDecide,
		ContinuationNote: continuationNote,
		OriginSkill:      originSkill,
		Metadata:         meta,
	})
}

func latestCounterpartyFromStaged(msgs []connector.QuarantinedMessage, ownerEmail string) string {
	for i := len(msgs) - 1; i >= 0; i-- {
		s := strings.TrimSpace(msgs[i].Sender)
		if s == "" {
			continue
		}
		if parsed, err := connector.ParseRFC5322Emails(s); err == nil && len(parsed) > 0 {
			for _, em := range parsed {
				if ownerEmail == "" || !strings.EqualFold(em, ownerEmail) {
					return em
				}
			}
		} else if ownerEmail == "" || !strings.EqualFold(s, ownerEmail) {
			return s
		}
	}
	return ""
}

// resolveSafeReplyEmailRecipient resolves an unambiguous, authenticated non-owner human email
// recipient when --to was omitted. If the sole/latest sender is an automated no-reply/no-bounce
// address, it returns ("", noReplyCand) so StageOffer refuses cleanly instead of auto-filling it.
func resolveSafeReplyEmailRecipient(latestCounterparty, ownerEmail string, nonOwnerAuthEmails []string, authEmailSet map[string]bool, enforceLock bool) (resolved, noReplyCandidate string) {
	checkCand := func(raw string) (string, string) {
		parsed, err := connector.ParseRFC5322Emails(raw)
		if err != nil || len(parsed) == 0 {
			return "", ""
		}
		for _, em := range parsed {
			if ownerEmail != "" && strings.EqualFold(em, ownerEmail) {
				continue
			}
			if connector.IsAutomatedNoReplyEmail(em) {
				return "", em
			}
			if !enforceLock || authEmailSet[em] {
				return em, ""
			}
		}
		return "", ""
	}
	if strings.TrimSpace(latestCounterparty) != "" {
		if okEm, nr := checkCand(latestCounterparty); okEm != "" || nr != "" {
			return okEm, nr
		}
	}
	var humanAuth []string
	var firstNoReply string
	for _, em := range nonOwnerAuthEmails {
		if connector.IsAutomatedNoReplyEmail(em) {
			if firstNoReply == "" {
				firstNoReply = em
			}
			continue
		}
		humanAuth = append(humanAuth, em)
	}
	if len(humanAuth) == 1 {
		return humanAuth[0], ""
	}
	if len(humanAuth) == 0 && firstNoReply != "" {
		return "", firstNoReply
	}
	return "", ""
}

func resolveSafeChannelSpace(threadKey string, authParticipants []string) string {
	tk := strings.TrimSpace(threadKey)
	if strings.HasPrefix(tk, "spaces/") {
		parts := strings.Split(tk, "/")
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			return parts[0] + "/" + parts[1]
		}
	}
	var spaceCands []string
	for _, ap := range authParticipants {
		ap = strings.TrimSpace(ap)
		if strings.HasPrefix(ap, "spaces/") {
			parts := strings.Split(ap, "/")
			if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
				spaceCands = append(spaceCands, parts[0]+"/"+parts[1])
			}
		}
	}
	if len(spaceCands) == 1 {
		return spaceCands[0]
	}
	return ""
}

func preferredReplyOfferAction(rc connector.ResolvedConnector) string {
	var replyActions []string
	for name, spec := range rc.Manifest.Capabilities.Offers {
		if spec.RequiresReplyThread != nil && !*spec.RequiresReplyThread {
			continue
		}
		replyActions = append(replyActions, strings.TrimSpace(name))
	}
	if len(replyActions) == 0 {
		return ""
	}
	sort.Strings(replyActions)
	for _, pref := range []string{"reply", "send_reply", "comment"} {
		for _, cand := range replyActions {
			if strings.EqualFold(cand, pref) {
				return cand
			}
		}
	}
	return replyActions[0]
}

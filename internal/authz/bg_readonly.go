package authz

import (
	"sort"
	"strings"

	"github.com/zjshen14/agy-hq/internal/taint"
)

const maxPinnedOpenCardIDs = 25

// backgroundReadOnlyVerbs is the exact Ring-0 allowlist of canonical `hq` verbs
// permitted inside ProfileBackgroundReadOnly (RFC-0041 §2.3).
var backgroundReadOnlyVerbs = []string{
	// Read-only context inspection
	"goals list",
	"goals due",
	"tasks list",
	"workspace list",
	"workspace status",
	"memory lookup",
	"memory search",
	"memory topics",
	"watch manifest",
	"watch read",
	"watch query",
	"watch status",
	// Triage-ledger writes
	"outbox add",
	"outbox settle",
	"watch ack",
	"offer stage",
	// Layer B daemon research broker
	"research",
	// Live harness problem self-report (taint-isolated diagnostic sink)
	"report-problem",
}

func backgroundReadOnlyVerbsCopy() []string {
	verbs := make([]string, len(backgroundReadOnlyVerbs))
	copy(verbs, backgroundReadOnlyVerbs)
	return verbs
}

func containsHQVerb(verbs []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	for _, v := range verbs {
		if strings.ToLower(strings.TrimSpace(v)) == target {
			return true
		}
	}
	return false
}

// intersectBackgroundReadOnlyVerbs intersects grant-requested verbs against the Ring-0
// backgroundReadOnlyVerbs allowlist (narrow-only: never widens beyond Ring-0 verbs).
func intersectBackgroundReadOnlyVerbs(requested []string) []string {
	reqSet := make(map[string]bool, len(requested))
	for _, v := range requested {
		if norm := strings.ToLower(strings.TrimSpace(v)); norm != "" {
			reqSet[norm] = true
		}
	}
	out := make([]string, 0, len(backgroundReadOnlyVerbs))
	for _, v := range backgroundReadOnlyVerbs {
		if reqSet[strings.ToLower(strings.TrimSpace(v))] {
			out = append(out, v)
		}
	}
	return out
}

// BuildBackgroundReadOnly constructs the RFC-0041 9th lattice profile (Tainted: true,
// strictly read-only execution + bounded ContextBackgroundBrief with zero pending proposals).
func BuildBackgroundReadOnly(rec taint.Record) SessionPolicy {
	var grantCopy *taint.SessionGrant
	allowedVerbs := backgroundReadOnlyVerbsCopy()
	if rec.Grant != nil {
		if prof := strings.TrimSpace(rec.Grant.Profile); prof != "" && prof != taint.ProfileBackgroundReadOnly {
			return BuildFailClosed("mismatched_background_read_only_grant")
		}
		if len(rec.Grant.AllowedHQVerbs) > 0 {
			allowedVerbs = intersectBackgroundReadOnlyVerbs(rec.Grant.AllowedHQVerbs)
			if len(allowedVerbs) == 0 {
				return BuildFailClosed("empty_background_read_only_verbs")
			}
			// Always retain the Ring-0 taint-isolated diagnostic sink (`report-problem`,
			// capped at 3/session, zero egress) even for pre-upgrade or narrowed grants.
			if !containsHQVerb(allowedVerbs, "report-problem") {
				allowedVerbs = append(allowedVerbs, "report-problem")
			}
		}
		g := *rec.Grant
		grantCopy = &g
	}
	p := SessionPolicy{
		Profile:           ProfileBackgroundReadOnly,
		Tainted:           true,
		TaintReason:       formatTaintReason(rec),
		IngressTrust:      IngressUntrustedInbox,
		ContextProjection: ContextBackgroundBrief,
		HostPreset:        HostPresetRequestReview,
		Reads: ReadPolicy{
			VaultMemory:        true,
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
			Mode:                 ExecStrictReadOnly,
			AllowedHQVerbs:       allowedVerbs,
			PreToolAutoApproveHQ: true,
			AllowSandboxBypass:   false,
		},
		Egress: EgressPolicy{
			OfferStageBound: containsHQVerb(allowedVerbs, "offer stage"),
			OutboxTainted:   true,
		},
		Grant: grantCopy,
	}
	if err := ValidateProfile(p); err != nil {
		return BuildFailClosed(err.Error())
	}
	return p
}

func normalizeOpenCardIDs(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	var out []string
	for _, id := range raw {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) >= maxPinnedOpenCardIDs {
			break
		}
	}
	return out
}

func normalizeScopedTargets(raw []taint.ScopedTarget) []taint.ScopedTarget {
	if len(raw) == 0 {
		return nil
	}
	type targetKey struct {
		conn   string
		acct   string
		thread string
	}
	type agg struct {
		conn   string
		acct   string
		thread string
		items  map[string]bool
	}
	grouped := make(map[targetKey]*agg, len(raw))
	for _, t := range raw {
		conn := strings.TrimSpace(t.Connector)
		acct := strings.TrimSpace(t.Account)
		thread := taint.NormThreadKey(conn, t.ThreadKey)
		if conn == "" || thread == "" {
			continue
		}
		k := targetKey{
			conn:   strings.ToLower(conn),
			acct:   strings.ToLower(acct),
			thread: thread,
		}
		entry, ok := grouped[k]
		if !ok {
			entry = &agg{
				conn:   conn,
				acct:   acct,
				thread: thread,
				items:  make(map[string]bool),
			}
			grouped[k] = entry
		}
		for _, itemID := range t.ItemIDs {
			if itemID = strings.TrimSpace(itemID); itemID != "" {
				entry.items[itemID] = true
			}
		}
	}
	if len(grouped) == 0 {
		return nil
	}
	out := make([]taint.ScopedTarget, 0, len(grouped))
	for _, entry := range grouped {
		var ids []string
		for id := range entry.items {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out = append(out, taint.ScopedTarget{
			Connector: entry.conn,
			Account:   entry.acct,
			ThreadKey: entry.thread,
			ItemIDs:   ids,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		ci, cj := strings.ToLower(out[i].Connector), strings.ToLower(out[j].Connector)
		if ci != cj {
			return ci < cj
		}
		ai, aj := strings.ToLower(out[i].Account), strings.ToLower(out[j].Account)
		if ai != aj {
			return ai < aj
		}
		return out[i].ThreadKey < out[j].ThreadKey
	})
	return out
}

func singleConnectorAccount(targets []taint.ScopedTarget) (string, string) {
	type pair struct {
		conn string
		acct string
	}
	seen := make(map[pair]bool)
	var firstConn, firstAcct string
	for _, t := range targets {
		c := strings.TrimSpace(t.Connector)
		a := strings.TrimSpace(t.Account)
		if c == "" {
			continue
		}
		p := pair{conn: strings.ToLower(c), acct: strings.ToLower(a)}
		if !seen[p] {
			if len(seen) == 0 {
				firstConn = c
				firstAcct = a
			}
			seen[p] = true
		}
	}
	if len(seen) == 1 {
		return firstConn, firstAcct
	}
	return "", ""
}

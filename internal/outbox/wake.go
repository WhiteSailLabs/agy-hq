package outbox

import (
	"fmt"
	"strings"
	"time"
)

// Closed enum of typed 0-token WakePredicate kinds (RFC-0038 §4.6).
const (
	WakeThreadReply     = "thread_reply"
	WakeCIStatusChange  = "ci_status_change"
	WakeReviewActivity  = "review_activity"
	WakeWorkspaceChange = "workspace_change"
	WakeGoalDue         = "goal_due"
	WakeTime            = "time"
)

var validWakeKinds = map[string]bool{
	WakeThreadReply:     true,
	WakeCIStatusChange:  true,
	WakeReviewActivity:  true,
	WakeWorkspaceChange: true,
	WakeGoalDue:         true,
	WakeTime:            true,
}

// WakePredicate specifies a 0-token condition that wakes a snoozed OutboxItem, with a mandatory FallbackAt TTL.
type WakePredicate struct {
	Kind        string `json:"kind"`
	Connector   string `json:"connector,omitempty"`
	Account     string `json:"account,omitempty"`
	ThreadKey   string `json:"threadKey,omitempty"`
	EntityKey   string `json:"entityKey,omitempty"`
	TargetValue string `json:"targetValue,omitempty"`
	FallbackAt  string `json:"fallbackAt"` // mandatory RFC3339 TTL
}

// WakeSignal describes an observed 0-token state change evaluated against active WakePredicates.
type WakeSignal struct {
	Kind      string
	Connector string
	Account   string
	ThreadKey string
	EntityKey string
	Value     string
}

// ConnectorHealthFunc reports whether a backing (connector, account) is currently healthy (not degraded/cooling down).
type ConnectorHealthFunc func(connID, account string) bool

// ValidateWakePredicate validates Kind and mandatory RFC3339 FallbackAt.
func ValidateWakePredicate(wp *WakePredicate) error {
	if wp == nil {
		return nil
	}
	wp.Kind = strings.ToLower(strings.TrimSpace(wp.Kind))
	if !validWakeKinds[wp.Kind] {
		return fmt.Errorf("unsupported wake predicate kind %q", wp.Kind)
	}
	wp.FallbackAt = strings.TrimSpace(wp.FallbackAt)
	if wp.FallbackAt == "" {
		return fmt.Errorf("wake predicate %q requires mandatory fallbackAt RFC3339 TTL", wp.Kind)
	}
	if _, err := time.Parse(time.RFC3339, wp.FallbackAt); err != nil {
		return fmt.Errorf("wake predicate fallbackAt %q must be RFC3339: %w", wp.FallbackAt, err)
	}
	wp.Connector = strings.TrimSpace(wp.Connector)
	wp.Account = strings.TrimSpace(wp.Account)
	wp.ThreadKey = strings.TrimSpace(wp.ThreadKey)
	wp.EntityKey = strings.TrimSpace(wp.EntityKey)
	wp.TargetValue = strings.TrimSpace(wp.TargetValue)
	return nil
}

// EvaluateWakePredicate reports whether a snoozed item's WakePredicate should fire at `now`.
// If the predicate names a backing connector and `isHealthy` reports it unhealthy/degraded,
// EvaluateWakePredicate returns false (`connector_degraded`) per PR-5.
func EvaluateWakePredicate(wp *WakePredicate, signals []WakeSignal, isHealthy ConnectorHealthFunc, now time.Time) (bool, string) {
	if wp == nil {
		return false, ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	if wp.Connector != "" && isHealthy != nil && !isHealthy(wp.Connector, wp.Account) {
		return false, "connector_degraded"
	}
	if wp.Kind != WakeTime {
		for _, sig := range signals {
			if !strings.EqualFold(sig.Kind, wp.Kind) {
				continue
			}
			if wp.Connector != "" && !strings.EqualFold(sig.Connector, wp.Connector) {
				continue
			}
			if wp.Account != "" && !strings.EqualFold(sig.Account, wp.Account) {
				continue
			}
			if wp.ThreadKey != "" && strings.TrimSpace(sig.ThreadKey) != wp.ThreadKey {
				continue
			}
			if wp.EntityKey != "" && !strings.EqualFold(strings.TrimSpace(sig.EntityKey), wp.EntityKey) {
				continue
			}
			if wp.TargetValue != "" && !strings.EqualFold(strings.TrimSpace(sig.Value), wp.TargetValue) {
				continue
			}
			return true, "predicate:" + wp.Kind
		}
	}
	if fb, err := time.Parse(time.RFC3339, wp.FallbackAt); err == nil && !now.Before(fb) {
		return true, "fallback_ttl"
	}
	return false, ""
}

// WakeSnoozedItems transitions snoozed items whose WakePredicate or plain SnoozeUntil fires back
// to StatusPending under RankOutbox without bumping Revision (RFC-0039 M9).
func WakeSnoozedItems(vaultDir string, signals []WakeSignal, isHealthy ConnectorHealthFunc, now time.Time) ([]OutboxItem, error) {
	if now.IsZero() {
		now = time.Now()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	var woken []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil || len(items) == 0 {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			if it.Status != StatusSnoozed {
				continue
			}
			var shouldWake bool
			var reason string
			if it.WakePredicate != nil {
				shouldWake, reason = EvaluateWakePredicate(it.WakePredicate, signals, isHealthy, now)
			} else if strings.TrimSpace(it.SnoozeUntil) != "" {
				if wakeAt, pErr := time.Parse(time.RFC3339, strings.TrimSpace(it.SnoozeUntil)); pErr == nil && !now.Before(wakeAt) {
					shouldWake = true
					reason = "snooze_until"
				}
			}
			if !shouldWake {
				continue
			}
			it.Status = StatusPending
			it.SnoozeUntil = ""
			it.WakePredicate = nil
			if it.Revision < 1 {
				it.Revision = 1
			}
			it.Updates = appendBoundedUpdate(it.Updates, ItemUpdate{
				At:       nowStr,
				Summary:  "Woken automatically (" + reason + ")",
				Revision: it.Revision,
				Kind:     ItemUpdateKindWake,
			})
			it.UpdatedAt = nowStr
			woken = append(woken, *it)
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	return woken, err
}

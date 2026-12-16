package approvals_test

import (
	"testing"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestPhase0cRSIApplyConsoleAndSidecarPatterns(t *testing.T) {
	pol := approvals.DefaultPolicyConfig()

	mustGate := []string{
		"curl -X POST http://127.0.0.1:4242/api/outbox/act",
		"curl http://[::1]:4242/api/state",
		"curl http://127.0.0.1:4243/api/foo",
		"curl http://127.0.0.1:51234/api/approve",
		"curl http://127.0.0.1:51234/api/outbox/act",
		"curl http://127.0.0.1:51234%2Fapi%2Fapprove",
		"curl --unix-socket /tmp/c.sock http://localhost/",
		"echo $ANTIGRAVITY_SIDECAR_UI_TOKEN",
		"echo $ANTIGRAVITY_SIDECAR_PORT",
	}
	for _, cmd := range mustGate {
		dec := approvals.EvaluateCommandForSession(pol, cmd, false, false, "")
		if !dec.Gated || dec.RuleID != "rsi_apply" {
			t.Errorf("EvaluateCommandForSession(%q) = {Gated:%v RuleID:%q}, want Gated=true RuleID=rsi_apply", cmd, dec.Gated, dec.RuleID)
		}
	}

	mustAllow := []string{
		"curl http://127.0.0.1:8080/api/users",
		"curl http://localhost:3000/api/health",
	}
	for _, cmd := range mustAllow {
		dec := approvals.EvaluateCommandForSession(pol, cmd, false, false, "")
		if dec.Gated {
			t.Errorf("EvaluateCommandForSession(%q) unexpectedly gated by rule %q (%s)", cmd, dec.RuleID, dec.Reason)
		}
	}
}

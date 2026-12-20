package authz

import (
	"fmt"
	"strings"
)

// WorkAheadPrepAllowedHQVerbs is the minimal positive allowlist of single canonical `hq`
// subcommands permitted inside `[Auto]` `work-ahead-prep` background prep sessions.
// Only read-only context inspection and pending staging verbs are listed; approval,
// execution, spawn, monitor, trigger, and ledger-mutation verbs remain excluded.
var WorkAheadPrepAllowedHQVerbs = []string{
	"status",
	"goals list",
	"goals due",
	"tasks list",
	"workspace list",
	"workspace status",
	"memory lookup",
	"memory search",
	"outbox list",
	"outbox add",
	"propose",
	"offer stage",
}

// EvalHQArgvWithAllowlist enforces strict_hq_only against an explicit slice of canonical
// `"top"` or `"top sub"` verbs, rejecting `fail_closed` profiles, non-`hq` binaries, and
// leading `@` file-inclusion tokens (both positional and `--flag=@path`).
func EvalHQArgvWithAllowlist(profile ProfileKind, allowed []string, argv []string) error {
	if profile == ProfileFailClosed {
		return fmt.Errorf("session is clamped to fail_closed (0 commands permitted)")
	}
	if len(argv) < 2 || !IsHQBinaryToken(argv[0]) {
		return fmt.Errorf("only single canonical `hq` commands are permitted in %s sessions", profile)
	}
	for _, tok := range argv[1:] {
		if strings.HasPrefix(tok, "@") {
			return fmt.Errorf("leading `@` file-inclusion token %q is forbidden in %s sessions", tok, profile)
		}
		if _, val, ok := strings.Cut(tok, "="); ok && strings.HasPrefix(val, "@") {
			return fmt.Errorf("leading `@` flag value in %q is forbidden in %s sessions", tok, profile)
		}
	}
	top := argv[1]
	sub := ""
	if len(argv) >= 3 && !strings.HasPrefix(argv[2], "-") {
		sub = argv[2]
	}
	if top == "research" {
		if profile == ProfileBackgroundReadOnly {
			idx := 2
			if idx < len(argv) && (argv[idx] == "--json" || argv[idx] == "--json=true" || argv[idx] == "--json=false") {
				idx++
			}
			if idx < len(argv) {
				verbID := strings.TrimSpace(argv[idx])
				if verbID != "" && !strings.HasPrefix(verbID, "-") {
					for _, verb := range allowed {
						if verb == "research" || verb == "research *" {
							return nil
						}
					}
				}
			}
		}
		return fmt.Errorf("command `hq %s` is forbidden in %s sessions", strings.TrimSpace(top+" "+sub), profile)
	}
	candidate := strings.TrimSpace(top + " " + sub)
	for _, verb := range allowed {
		if verb == candidate {
			return nil
		}
	}
	return fmt.Errorf("command `hq %s` is forbidden in %s sessions", candidate, profile)
}

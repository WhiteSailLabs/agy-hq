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
	"report-problem",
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
	if top == "report-problem" {
		for _, verb := range allowed {
			if verb == "report-problem" {
				return nil
			}
		}
		return fmt.Errorf("command `hq report-problem` is forbidden in %s sessions", profile)
	}
	if top == "research" {
		hasResearchGrant := false
		if profile == ProfileBackgroundReadOnly {
			for _, verb := range allowed {
				if verb == "research" || verb == "research *" {
					hasResearchGrant = true
					break
				}
			}
		}
		if hasResearchGrant {
			if len(argv) == 3 && (argv[2] == "--help" || argv[2] == "-h") {
				return nil
			}
			idx := 2
			seenJSON := false
			seenList := false
			invalidFlag := false
			for idx < len(argv) {
				tok := strings.TrimSpace(argv[idx])
				switch tok {
				case "--json", "--json=true", "--json=false":
					if seenJSON {
						invalidFlag = true
						goto doneResearchFlags
					}
					seenJSON = true
					idx++
				case "--list", "-l":
					if seenList {
						invalidFlag = true
						goto doneResearchFlags
					}
					seenList = true
					idx++
				default:
					if strings.HasPrefix(tok, "-") {
						invalidFlag = true
					}
					goto doneResearchFlags
				}
			}
		doneResearchFlags:
			if seenList {
				if !invalidFlag && idx == len(argv) {
					return nil
				}
				return fmt.Errorf("invalid `hq research` invocation in %s sessions (expected `hq research --list` or `hq research <verb-id> [-- <args>]`)", profile)
			}
			if !invalidFlag && idx < len(argv) {
				verbID := strings.TrimSpace(argv[idx])
				if verbID != "" && !strings.HasPrefix(verbID, "-") {
					return nil
				}
			}
			return fmt.Errorf("invalid `hq research` invocation in %s sessions (expected `hq research --list` or `hq research <verb-id> [-- <args>]`)", profile)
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

package approvals

import (
	"os"
	"path/filepath"
	"strings"
)

// RegisteredLSEnvProvider resolves reachable local Language Server coordinates
// (rawAddress, csrfToken, agentAPIExe) for strict single-command `agentapi` proposals
// approved from daemon/WebUI/CLI contexts where IDE env vars are absent or scrubbed.
// Wired by internal/kernel at init time to avoid circular package imports.
var RegisteredLSEnvProvider func(vaultDir string) (rawAddress, csrfToken, agentAPIExe string, ok bool)

// parseStrictAgentAPIProposal parses a proposal whose command is strictly a single shell-free
// `agentapi` invocation (optionally prefixed with `env [-u VAR | --unset=VAR]*`), returning its
// direct argv and unset variable names so executeClaimedProposal can run it without `sh -c`
// and inject reachable LS credentials exclusively into the `agentapi` binary.
func parseStrictAgentAPIProposal(prop Proposal) (binTok string, args []string, unsetVars []string, ok bool) {
	if proposalUsesPayloadFile(prop.CommandArgv) {
		return "", nil, nil, false
	}
	var toks []string
	if len(prop.CommandArgv) > 0 && strings.TrimSpace(prop.CommandArgv[0]) != "" {
		toks = prop.CommandArgv
	} else {
		var tokOK bool
		toks, tokOK = tokenizeSingleShellCommandNoExpansion(prop.Command)
		if !tokOK {
			return "", nil, nil, false
		}
	}
	return unwrapStrictAgentAPITokens(toks)
}

func unwrapStrictAgentAPITokens(toks []string) (binTok string, args []string, unsetVars []string, ok bool) {
	if len(toks) < 2 {
		return "", nil, nil, false
	}
	i := 0
	if filepath.Base(toks[0]) == "env" {
		i++
		for i < len(toks) {
			t := toks[i]
			if t == "--" {
				i++
				break
			}
			if t == "-u" {
				if i+1 >= len(toks) || !isSafeEnvVarName(toks[i+1]) {
					return "", nil, nil, false
				}
				unsetVars = append(unsetVars, toks[i+1])
				i += 2
				continue
			}
			if strings.HasPrefix(t, "-u") && len(t) > 2 {
				name := t[2:]
				if !isSafeEnvVarName(name) {
					return "", nil, nil, false
				}
				unsetVars = append(unsetVars, name)
				i++
				continue
			}
			if strings.HasPrefix(t, "--unset=") {
				name := strings.TrimPrefix(t, "--unset=")
				if !isSafeEnvVarName(name) {
					return "", nil, nil, false
				}
				unsetVars = append(unsetVars, name)
				i++
				continue
			}
			if strings.HasPrefix(t, "-") || strings.Contains(t, "=") {
				// Reject other env flags (-i, -S) or arbitrary env assignments.
				return "", nil, nil, false
			}
			break
		}
	}
	if i >= len(toks) {
		return "", nil, nil, false
	}
	bin := strings.TrimSpace(toks[i])
	if bin == "" || filepath.Base(bin) != "agentapi" || strings.ContainsAny(bin, "\n\r\x00") {
		return "", nil, nil, false
	}
	rest := toks[i+1:]
	if len(rest) == 0 {
		return "", nil, nil, false
	}
	return bin, append([]string(nil), rest...), unsetVars, true
}

func isSafeEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

// tokenizeSingleShellCommandNoExpansion parses a single POSIX shell command without any
// chaining, piping, redirection, subshells, or unquoted/double-quoted variable/command expansion.
// Inside POSIX single quotes ('...'), all characters (including backticks and '$') are strictly literal.
func tokenizeSingleShellCommandNoExpansion(s string) ([]string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	var toks []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if inDouble {
			if ch == '\\' {
				if i+1 >= len(s) || s[i+1] == '\n' || s[i+1] == '\r' {
					return nil, false
				}
				next := s[i+1]
				// POSIX double-quote backslash escapes only $, `, ", \, and newline.
				if next == '$' || next == '`' || next == '"' || next == '\\' {
					cur.WriteByte(next)
				} else {
					cur.WriteByte('\\')
					cur.WriteByte(next)
				}
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
				continue
			}
			if ch == '$' || ch == '`' || ch == '\r' {
				return nil, false
			}
			cur.WriteByte(ch)
			continue
		}

		// Unquoted state
		switch ch {
		case ' ', '\t':
			if inToken {
				toks = append(toks, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			if i+1 >= len(s) || s[i+1] == '\n' || s[i+1] == '\r' {
				return nil, false
			}
			i++
			cur.WriteByte(s[i])
			inToken = true
		case ';', '|', '&', '<', '>', '(', ')', '{', '}', '`', '$', '\n', '\r', '#':
			return nil, false
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	if inToken {
		toks = append(toks, cur.String())
	}
	if len(toks) == 0 {
		return nil, false
	}
	return toks, true
}

// filterInteractiveAgentAPIMessageSegments strips strictly shell-free `agentapi` message-delivery
// statements (`send-message`, `new-conversation`, `get-conversation-metadata`) from an untainted
// interactive command line so quoted prose mentioning Ring-0 command names (e.g. bug reports quoting
// `hq connector apply-offer`) does not false-trigger approval rules such as `rsi_apply`.
// Any chained non-agentapi statements are preserved verbatim and evaluated normally; any unquoted
// or double-quoted shell expansion, redirection, subshell, or malformed quote fails closed.
func filterInteractiveAgentAPIMessageSegments(cmdLine string) (string, bool) {
	stmts, ok := splitTopLevelStatementsSingleQuoteAware(cmdLine)
	if !ok || len(stmts) == 0 {
		return cmdLine, false
	}
	var kept []string
	strippedAny := false
	for _, stmt := range stmts {
		toks, tokOK := tokenizeSingleShellCommandNoExpansion(stmt)
		if !tokOK {
			kept = append(kept, stmt)
			continue
		}
		_, args, _, isAgentAPI := unwrapStrictAgentAPITokens(toks)
		if isAgentAPI && len(args) >= 1 {
			sub := strings.ToLower(strings.TrimSpace(args[0]))
			if sub == "send-message" || sub == "new-conversation" || sub == "get-conversation-metadata" {
				strippedAny = true
				continue
			}
		}
		kept = append(kept, stmt)
	}
	if !strippedAny {
		return cmdLine, false
	}
	return strings.Join(kept, " ; "), true
}

// splitTopLevelStatementsSingleQuoteAware splits cmdLine on unquoted ';', '\n', '&&', and '||'
// while treating POSIX single-quoted spans as strictly literal. Fails closed on unclosed quotes
// or any expansion/subshell/background operator outside single quotes.
func splitTopLevelStatementsSingleQuoteAware(cmdLine string) ([]string, bool) {
	if strings.TrimSpace(cmdLine) == "" {
		return nil, false
	}
	var stmts []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false

	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if inSingle {
			cur.WriteByte(ch)
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if escaped {
			if ch == '\n' || ch == '\r' {
				return nil, false
			}
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if inDouble {
			if ch == '\\' {
				cur.WriteByte(ch)
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
				cur.WriteByte(ch)
				continue
			}
			if ch == '`' || ch == '\r' || (ch == '$' && i+1 < len(cmdLine) && cmdLine[i+1] == '(') {
				return nil, false
			}
			cur.WriteByte(ch)
			continue
		}

		switch ch {
		case '\\':
			cur.WriteByte(ch)
			escaped = true
		case '\'':
			inSingle = true
			cur.WriteByte(ch)
		case '"':
			inDouble = true
			cur.WriteByte(ch)
		case '`', '\r', '(', ')', '{', '}':
			return nil, false
		case '$':
			if i+1 < len(cmdLine) && (cmdLine[i+1] == '(' || cmdLine[i+1] == '\'' || cmdLine[i+1] == '"') {
				return nil, false
			}
			cur.WriteByte(ch)
		case '<', '>':
			if i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
				return nil, false
			}
			cur.WriteByte(ch)
		case ';', '\n':
			if s := strings.TrimSpace(cur.String()); s != "" {
				stmts = append(stmts, s)
			}
			cur.Reset()
		case '&':
			if i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
				if s := strings.TrimSpace(cur.String()); s != "" {
					stmts = append(stmts, s)
				}
				cur.Reset()
				i++
				continue
			}
			if i > 0 && cmdLine[i-1] == '>' {
				cur.WriteByte(ch)
				continue
			}
			return nil, false
		case '|':
			if i+1 < len(cmdLine) && cmdLine[i+1] == '|' {
				if s := strings.TrimSpace(cur.String()); s != "" {
					stmts = append(stmts, s)
				}
				cur.Reset()
				i++
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	if inSingle || inDouble || escaped {
		return nil, false
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stmts = append(stmts, s)
	}
	if len(stmts) == 0 {
		return nil, false
	}
	return stmts, true
}

func buildAgentAPIApprovalEnv(vaultDir string, unsetVars []string, rawAddr, csrfTok, agentAPIExe string, hasLS bool) []string {
	base := SanitizedApprovalEnv(vaultDir)
	unset := make(map[string]bool, len(unsetVars))
	for _, k := range unsetVars {
		unset[k] = true
	}
	var env []string
	agentDir := ""
	if strings.TrimSpace(agentAPIExe) != "" {
		agentDir = filepath.Dir(strings.TrimSpace(agentAPIExe))
	}
	hasPath := false
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || unset[k] {
			continue
		}
		if k == "PATH" && agentDir != "" && !strings.Contains(v, agentDir) {
			kv = "PATH=" + v + string(os.PathListSeparator) + agentDir
			hasPath = true
		} else if k == "PATH" {
			hasPath = true
		}
		env = append(env, kv)
	}
	if !hasPath && agentDir != "" {
		env = append(env, "PATH="+agentDir)
	}
	if hasLS {
		if !unset["ANTIGRAVITY_LS_ADDRESS"] && strings.TrimSpace(rawAddr) != "" {
			env = append(env, "ANTIGRAVITY_LS_ADDRESS="+strings.TrimSpace(rawAddr))
		}
		if !unset["ANTIGRAVITY_CSRF_TOKEN"] && strings.TrimSpace(csrfTok) != "" {
			env = append(env, "ANTIGRAVITY_CSRF_TOKEN="+strings.TrimSpace(csrfTok))
		}
		if !unset["ANTIGRAVITY_AGENTAPI_EXE"] && strings.TrimSpace(agentAPIExe) != "" {
			env = append(env, "ANTIGRAVITY_AGENTAPI_EXE="+strings.TrimSpace(agentAPIExe))
		}
	}
	return env
}

func resolveAgentAPIExecPath(binTok, agentAPIExe string) string {
	if strings.ContainsAny(binTok, "/\\") {
		return binTok
	}
	if exe := strings.TrimSpace(agentAPIExe); exe != "" {
		if st, err := os.Stat(exe); err == nil && !st.IsDir() {
			return exe
		}
	}
	return binTok
}

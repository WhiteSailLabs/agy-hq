package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
)

// OfferApplyEnvelope is the immutable JSON payload stored in `<vault>/approvals/payloads/<id>.json`
// and piped via `/dev/fd/3` into `hq connector apply-offer` at `hq approve` time.
type OfferApplyEnvelope struct {
	SchemaVersion      int               `json:"schema_version"`
	Connector          string            `json:"connector"`
	Account            string            `json:"account"`
	Action             string            `json:"action"`
	Verb               string            `json:"verb"`
	DeliveryMode       string            `json:"delivery_mode,omitempty"`
	ThreadKey          string            `json:"thread_key,omitempty"`
	ExpectedHeadItemID string            `json:"expected_head_item_id,omitempty"`
	Params             map[string]string `json:"params,omitempty"`
	Body               string            `json:"body"`
}

// ParseRFC5322Emails parses an RFC 5322 address list (`To`, `Cc`, `From`) and returns lowercase `addr.Address` values ONLY,
// discarding display names (`"ceo@acme.com" <x@evil.com>` -> `["x@evil.com"]`).
func ParseRFC5322Emails(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	list, err := mail.ParseAddressList(trimmed)
	if err != nil {
		single, sErr := mail.ParseAddress(trimmed)
		if sErr != nil {
			return nil, fmt.Errorf("invalid RFC 5322 address %q: %w", raw, err)
		}
		list = []*mail.Address{single}
	}
	var out []string
	seen := make(map[string]bool, len(list))
	for _, a := range list {
		addr := strings.ToLower(strings.TrimSpace(a.Address))
		if addr == "" || !strings.Contains(addr, "@") {
			return nil, fmt.Errorf("malformed email address %q", a.Address)
		}
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, nil
}

func extractDomainCandidate(raw string) string {
	val := strings.TrimSpace(raw)
	val = strings.Trim(val, `"';,<>()`)
	if idx := strings.LastIndexByte(val, '@'); idx >= 0 {
		val = val[idx+1:]
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(val)), ".")
}

func isDomainAligned(candDomain, fromDomain string) bool {
	if candDomain == "" || fromDomain == "" {
		return false
	}
	return candDomain == fromDomain || strings.HasSuffix(candDomain, "."+fromDomain)
}

// IsDKIMOrSPFAligned verifies whether Authentication-Results proves DKIM or SPF domain alignment for fromEmail.
// Each RFC 8601 semicolon-delimited clause is evaluated independently so an unaligned pass in one clause
// cannot piggyback on an unauthenticated domain mention in another clause.
func IsDKIMOrSPFAligned(fromEmail, authResults string, isMock bool) bool {
	fromEmail = strings.ToLower(strings.TrimSpace(fromEmail))
	_, fromDomain, hasAt := strings.Cut(fromEmail, "@")
	fromDomain = strings.TrimSuffix(strings.TrimSpace(fromDomain), ".")
	if !hasAt || fromDomain == "" {
		return false
	}
	ar := strings.ToLower(strings.TrimSpace(authResults))
	if ar == "" {
		return isMock
	}
	for _, clause := range strings.Split(ar, ";") {
		tokens := strings.Fields(clause)
		clauseDKIMPass := false
		clauseSPFPass := false
		var dkimDomains []string
		var spfDomains []string
		for _, tok := range tokens {
			cleanTok := strings.Trim(tok, ",()")
			switch {
			case cleanTok == "dkim=pass":
				clauseDKIMPass = true
			case cleanTok == "spf=pass":
				clauseSPFPass = true
			case strings.HasPrefix(cleanTok, "header.d="):
				if d := extractDomainCandidate(strings.TrimPrefix(cleanTok, "header.d=")); d != "" {
					dkimDomains = append(dkimDomains, d)
				}
			case strings.HasPrefix(cleanTok, "header.i="):
				if d := extractDomainCandidate(strings.TrimPrefix(cleanTok, "header.i=")); d != "" {
					dkimDomains = append(dkimDomains, d)
				}
			case strings.HasPrefix(cleanTok, "smtp.mailfrom="):
				if d := extractDomainCandidate(strings.TrimPrefix(cleanTok, "smtp.mailfrom=")); d != "" {
					spfDomains = append(spfDomains, d)
				}
			case strings.HasPrefix(cleanTok, "smtp.helo="):
				if d := extractDomainCandidate(strings.TrimPrefix(cleanTok, "smtp.helo=")); d != "" {
					spfDomains = append(spfDomains, d)
				}
			}
		}
		if clauseDKIMPass {
			for _, d := range dkimDomains {
				if isDomainAligned(d, fromDomain) {
					return true
				}
			}
		}
		if clauseSPFPass {
			for _, d := range spfDomains {
				if isDomainAligned(d, fromDomain) {
					return true
				}
			}
		}
	}
	return false
}

func classifyErrCode(err error) string {
	if err == nil {
		return ""
	}
	var pe *ProtocolError
	if errors.As(err, &pe) && pe != nil && pe.Code != "" {
		return pe.Code
	}
	if errors.Is(err, ErrPayloadTooLarge) {
		return "payload_too_large"
	}
	lower := strings.ToLower(err.Error())
	for _, kw := range []string{"429", "too many requests", "resource_exhausted", "rate limit", "rate_limit", "secondary rate"} {
		if strings.Contains(lower, kw) {
			return "rate_limited"
		}
	}
	for _, kw := range []string{"401", "403", "unauthorized", "invalid_grant", "token expired", "sign in", "re-authenticate", "no active desktop conversation", "credential_scope"} {
		if strings.Contains(lower, kw) {
			return "auth_expired"
		}
	}
	for _, kw := range []string{"not found", "invalid connector", "strict", "untrusted", "sha-256 mismatch"} {
		if strings.Contains(lower, kw) {
			return "permanent"
		}
	}
	return "transient"
}

func resolveAccountInstance(rc ResolvedConnector, alias string) (string, AccountInstance, error) {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		alias = strings.TrimSpace(rc.Instance.DefaultAccount)
	}
	if alias != "" {
		if acc, ok := rc.Instance.Accounts[alias]; ok {
			return alias, acc, nil
		}
	}
	if len(rc.Instance.Accounts) == 1 {
		for k, v := range rc.Instance.Accounts {
			return k, v, nil
		}
	}
	if len(rc.Instance.Accounts) > 0 && alias == "" {
		keys := make([]string, 0, len(rc.Instance.Accounts))
		for k := range rc.Instance.Accounts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys[0], rc.Instance.Accounts[keys[0]], nil
	}
	if alias == "" {
		alias = "default"
	}
	return alias, AccountInstance{}, nil
}

func resolveVerifiedCLIBinary(vaultDir string, rc ResolvedConnector) (string, error) {
	explicit := ""
	if rc.Manifest.Transport.CLI != nil {
		explicit = strings.TrimSpace(rc.Manifest.Transport.CLI.Path)
	}
	// Honor legacy gmail accounts.json cliPath only when connector manifest leaves cli.path blank
	if explicit == "" && rc.ID == "gmail" {
		explicit = lookupLegacyGmailCLIPath(vaultDir)
	}
	if explicit != "" {
		if rc.SourceID != "builtin" {
			return extension.VerifyTrustedBinary(vaultDir, rc.SourceID, explicit)
		}
		if extension.IsSelfHQBinary(explicit) {
			return extension.ResolveSelfHQExecutable(), nil
		}
		if filepath.IsAbs(explicit) {
			if st, err := os.Stat(explicit); err == nil && !st.IsDir() {
				return explicit, nil
			}
		}
		if lp, err := exec.LookPath(explicit); err == nil && lp != "" {
			return lp, nil
		}
		return "", fmt.Errorf("configured CLI binary %q for connector %s not found", explicit, rc.ID)
	}

	// Built-in host binary discovery via hostpaths (never auto-downloading unpinned plugins!)
	if bin := FindHostPluginBinary(vaultDir, rc.ID); bin != "" {
		return bin, nil
	}
	return "", &ProtocolError{
		Code:    "permanent",
		Message: fmt.Sprintf("CLI binary for connector %q not found on PATH or plugin dirs (configure cli.path or install plugin explicitly)", rc.ID),
	}
}

// ExecCLIVerb executes a named `transport.cli.verbs[verb]` command through the scrubbed subprocess pool,
// optionally streaming `payloadBytes` via `/dev/fd/3` (`{{payload_file}}`).
func ExecCLIVerb(ctx context.Context, vaultDir, connID, account, verb string, scalarParams map[string]string, listParams map[string][]string, payloadBytes []byte, allowDesktopScope bool) ([]byte, error) {
	rc, err := Resolve(vaultDir, connID)
	if err != nil {
		return nil, err
	}
	return execResolvedCLIVerb(ctx, vaultDir, rc, account, verb, scalarParams, listParams, payloadBytes, allowDesktopScope)
}

type runtimeLSSession struct {
	RawAddress      string `json:"address,omitempty"`
	BaseURL         string `json:"baseUrl,omitempty"`
	CSRFToken       string `json:"csrfToken,omitempty"`
	AgentAPIExe     string `json:"agentApiExe"`
	PluginShimDir   string `json:"pluginShimDir,omitempty"`
	CredentialScope string `json:"credentialScope,omitempty"`
	AppDataDir      string `json:"appDataDir,omitempty"`
	GeminiDir       string `json:"geminiDir,omitempty"`
	ConfigRelDir    string `json:"configRelDir,omitempty"`
}

func isLSHostPortReachable(rawAddr, baseURL string) bool {
	target := strings.TrimSpace(baseURL)
	if target == "" {
		target = strings.TrimSpace(rawAddr)
	}
	if target == "" {
		return false
	}
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return false
	}
	hostPort := u.Host
	if _, _, splitErr := net.SplitHostPort(hostPort); splitErr != nil {
		if strings.EqualFold(u.Scheme, "https") {
			hostPort = net.JoinHostPort(hostPort, "443")
		} else {
			hostPort = net.JoinHostPort(hostPort, "80")
		}
	}
	conn, dialErr := net.DialTimeout("tcp", hostPort, 250*time.Millisecond)
	if dialErr != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// LoadReachableDesktopPluginEnv loads persisted desktop plugin-CLI runtime coordinates from
// `<vault>/private/runtime/ls_session.json` when the recorded Language Server is currently TCP-reachable,
// `pluginShimDir` is not the quarantine sentinel, and either a live `pluginShimDir` directory or an
// executable `agentApiExe` (`language_server plugin-cli`) is available on disk.
func LoadReachableDesktopPluginEnv(vaultDir string) (map[string]string, bool) {
	if strings.TrimSpace(vaultDir) == "" {
		return nil, false
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "private", "runtime", "ls_session.json"))
	if err != nil {
		return nil, false
	}
	var sess runtimeLSSession
	if json.Unmarshal(raw, &sess) != nil {
		return nil, false
	}
	if strings.TrimSpace(sess.CSRFToken) == "" || !isLSHostPortReachable(sess.RawAddress, sess.BaseURL) {
		return nil, false
	}
	scope := strings.TrimSpace(sess.CredentialScope)
	shimDir := strings.TrimSpace(sess.PluginShimDir)
	if scope == "" || shimDir == "/nonexistent-hq-sentinel" {
		return nil, false
	}
	shimAlive := false
	if shimDir != "" {
		if info, stErr := os.Stat(shimDir); stErr == nil && info.IsDir() {
			shimAlive = true
		}
	}
	if !shimAlive && !isExecutableRegularFile(strings.TrimSpace(sess.AgentAPIExe)) {
		return nil, false
	}
	env := map[string]string{
		"ANTIGRAVITY_CREDENTIAL_SCOPE": scope,
	}
	if shimAlive {
		env["ANTIGRAVITY_PLUGIN_SHIM_DIR"] = shimDir
	}
	if v := strings.TrimSpace(sess.AppDataDir); v != "" {
		env["ANTIGRAVITY_APP_DATA_DIR"] = v
	}
	if v := strings.TrimSpace(sess.GeminiDir); v != "" {
		env["ANTIGRAVITY_GEMINI_DIR"] = v
	}
	if v := strings.TrimSpace(sess.ConfigRelDir); v != "" {
		env["ANTIGRAVITY_CONFIG_REL_DIR"] = v
	}
	return env, true
}

// HasActiveDesktopPluginScope reports whether either the current process environment or a live,
// TCP-reachable desktop LS session persisted in `<vault>/private/runtime/ls_session.json` provides
// desktop plugin-CLI scope.
func HasActiveDesktopPluginScope(vaultDir string) bool {
	if strings.TrimSpace(os.Getenv("ANTIGRAVITY_CREDENTIAL_SCOPE")) != "" {
		return true
	}
	_, ok := LoadReachableDesktopPluginEnv(vaultDir)
	return ok
}

// HasUsableTokenFile reports whether ref points to an existing JSON token file containing
// a non-empty OAuth refresh_token or access_token.
func HasUsableTokenFile(vaultDir string, ref *string) bool {
	tokPath := resolveTokenPath(vaultDir, ref)
	if tokPath == "" {
		return false
	}
	raw, err := os.ReadFile(tokPath)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return false
	}
	var tok struct {
		RefreshToken string `json:"refresh_token"`
		AccessToken  string `json:"access_token"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil {
		return false
	}
	return strings.TrimSpace(tok.RefreshToken) != "" || strings.TrimSpace(tok.AccessToken) != ""
}

func hasExplicitCLIPath(vaultDir string, rc ResolvedConnector) bool {
	if rc.Manifest.Transport.CLI != nil {
		p := strings.TrimSpace(rc.Manifest.Transport.CLI.Path)
		if p != "" && p != rc.ID {
			return true
		}
	}
	return rc.ID == "gmail" && lookupLegacyGmailCLIPath(vaultDir) != ""
}

func isLivePluginShimBinary(binPath string) bool {
	clean := filepath.Clean(strings.TrimSpace(binPath))
	if clean == "" || clean == "." {
		return false
	}
	dir := filepath.Dir(clean)
	shimDir := strings.TrimSpace(os.Getenv("ANTIGRAVITY_PLUGIN_SHIM_DIR"))
	if shimDir == "/nonexistent-hq-sentinel" {
		return false
	}
	if shimDir != "" {
		return filepath.Clean(shimDir) == dir
	}
	return strings.Contains(filepath.ToSlash(dir), "/agy-plugin-cli-")
}

func isTempBinaryPath(binPath string) bool {
	if strings.TrimSpace(binPath) == "" {
		return false
	}
	tmp := filepath.Clean(os.TempDir())
	clean := filepath.Clean(binPath)
	return clean == tmp || strings.HasPrefix(clean, tmp+string(filepath.Separator))
}

func isExecutableRegularFile(p string) bool {
	if p == "" || !filepath.IsAbs(p) {
		return false
	}
	info, err := os.Stat(p)
	if err != nil || info.IsDir() {
		return false
	}
	if os.PathSeparator == '\\' {
		return true
	}
	return info.Mode().Perm()&0o111 != 0
}

func resolvePluginCLIHost(vaultDir string) (hostPath string, explicitSource bool) {
	if host := strings.TrimSpace(os.Getenv("HQ_PLUGIN_CLI_HOST")); isExecutableRegularFile(host) {
		return filepath.Clean(host), true
	}
	if strings.TrimSpace(vaultDir) != "" {
		raw, err := os.ReadFile(filepath.Join(vaultDir, "private", "runtime", "ls_session.json"))
		if err == nil {
			var sess runtimeLSSession
			if json.Unmarshal(raw, &sess) == nil {
				if p := strings.TrimSpace(sess.AgentAPIExe); isExecutableRegularFile(p) {
					return filepath.Clean(p), true
				}
			}
		}
	}
	if host := strings.TrimSpace(os.Getenv("ANTIGRAVITY_AGENTAPI_EXE")); isExecutableRegularFile(host) {
		return filepath.Clean(host), false
	}
	return "", false
}

// EffectiveRequiresDesktopSession returns whether executing account requires an active
// Antigravity desktop credential scope rather than headless OAuth or a standalone CLI.
func (rc ResolvedConnector) EffectiveRequiresDesktopSession(vaultDir, account string) bool {
	if rc.ID == "gmail" && rc.SourceID == "builtin" {
		acctName := strings.TrimSpace(account)
		if acctName == "" {
			acctName = strings.TrimSpace(rc.Instance.DefaultAccount)
		}
		if acctCfg, ok := rc.Instance.Accounts[acctName]; ok {
			if acctCfg.TransportKind != "cli" && HasUsableTokenFile(vaultDir, acctCfg.TokenRefs.Read) {
				return false
			}
		} else if len(rc.Instance.Accounts) == 1 {
			for _, onlyCfg := range rc.Instance.Accounts {
				if onlyCfg.TransportKind != "cli" && HasUsableTokenFile(vaultDir, onlyCfg.TokenRefs.Read) {
					return false
				}
			}
		}
		if hasExplicitCLIPath(vaultDir, rc) && !rc.Manifest.RequiresDesktopSession {
			return false
		}
		return true
	}
	return rc.Manifest.RequiresDesktopSession
}

func execResolvedCLIVerb(ctx context.Context, vaultDir string, rc ResolvedConnector, account, verb string, scalarParams map[string]string, listParams map[string][]string, payloadBytes []byte, allowDesktopScope bool) ([]byte, error) {
	stdout, _, err := execResolvedCLIVerbFull(ctx, vaultDir, rc, account, verb, scalarParams, nil, listParams, payloadBytes, allowDesktopScope)
	return stdout, err
}

func resolveCLIVerbAndParams(cli *CLITransportSpec, opKey, defaultVerb string, inParams map[string]string) (string, map[string]string, map[string]bool, error) {
	verb := defaultVerb
	params := make(map[string]string, len(inParams)+2)
	for k, v := range inParams {
		params[k] = v
	}
	if cli == nil {
		return verb, params, nil, nil
	}
	for _, rt := range cli.VerbRoutes[opKey] {
		pKey := strings.TrimSpace(rt.Param)
		if pKey == "" {
			pKey = "thread_key"
		}
		val := strings.TrimSpace(params[pKey])
		if val == "" {
			continue
		}
		if rt.Prefix != "" && !strings.HasPrefix(val, rt.Prefix) {
			continue
		}
		if rt.Contains != "" && !strings.Contains(val, rt.Contains) {
			continue
		}
		verb = strings.TrimSpace(rt.Verb)
		break
	}
	var prefixedKeys map[string]bool
	if len(cli.ParamPrefixes) > 0 {
		prefixedKeys = make(map[string]bool, len(cli.ParamPrefixes))
		for targetKey, ps := range cli.ParamPrefixes {
			raw := strings.TrimSpace(params[strings.TrimSpace(ps.From)])
			if raw == "" {
				delete(params, targetKey)
				continue
			}
			if !reStrictScalarVal.MatchString(raw) || strings.Contains(raw, "..") {
				return "", nil, nil, &ProtocolError{
					Code:    "permanent",
					Message: fmt.Sprintf("parameter %q value %q failed strict identifier validation for prefix derivation", ps.From, raw),
				}
			}
			derived := ps.Prefix + raw
			if len(derived) > 256 || !reStrictPrefixedURLVal.MatchString(derived) {
				return "", nil, nil, &ProtocolError{
					Code:    "permanent",
					Message: fmt.Sprintf("derived parameter %q failed strict prefixed URL validation (len=%d)", targetKey, len(derived)),
				}
			}
			params[targetKey] = derived
			prefixedKeys[targetKey] = true
		}
	}
	return verb, params, prefixedKeys, nil
}

func hasStderrWarning(stderr string) bool {
	low := strings.ToLower(strings.TrimSpace(stderr))
	if low == "" {
		return false
	}
	for _, kw := range []string{"warn", "error", "fail", "partial", "truncat", "rate limit", "rate_limit", "429", "403", "timeout", "timed out", "skipped", "incomplete", "denied"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func prepareCLIVerbSubprocess(vaultDir string, rc ResolvedConnector, account, verb string, scalarParams map[string]string, prefixedKeys map[string]bool, listParams map[string][]string, payloadBytes []byte, allowDesktopScope bool, maxStdoutBytes int) (SubprocessSpec, error) {
	if rc.EffectiveRequiresDesktopSession(vaultDir, account) && !allowDesktopScope {
		return SubprocessSpec{}, &ProtocolError{
			Code:    "auth_expired",
			Message: "paused (no active desktop conversation)",
		}
	}
	if rc.Manifest.Transport.CLI == nil {
		return SubprocessSpec{}, &ProtocolError{
			Code:    "permanent",
			Message: fmt.Sprintf("connector %q does not configure transport.cli", rc.ID),
		}
	}
	tmpl, ok := rc.Manifest.Transport.CLI.Verbs[verb]
	if !ok || len(tmpl) == 0 {
		return SubprocessSpec{}, &ProtocolError{
			Code:    "permanent",
			Message: fmt.Sprintf("connector %q does not declare CLI verb %q", rc.ID, verb),
		}
	}
	binPath, err := resolveVerifiedCLIBinary(vaultDir, rc)
	if allowDesktopScope && rc.SourceID == "builtin" && !hasExplicitCLIPath(vaultDir, rc) {
		hostBin, explicitHost := resolvePluginCLIHost(vaultDir)
		if hostBin != "" && ((err != nil && explicitHost) || (err == nil && !isLivePluginShimBinary(binPath) && (explicitHost || !isTempBinaryPath(binPath)))) {
			binPath = hostBin
			tmpl = append([]string{"plugin-cli", rc.ID}, tmpl...)
			err = nil
		}
	}
	if err != nil {
		return SubprocessSpec{}, err
	}
	payloadArg := ""
	if payloadBytes != nil {
		payloadArg = "/dev/fd/3"
	}
	argv, err := ExpandVerbArgvWithPrefixed(tmpl, scalarParams, listParams, payloadArg, prefixedKeys)
	if err != nil {
		return SubprocessSpec{}, &ProtocolError{Code: "permanent", Message: err.Error()}
	}
	_, accCfg, _ := resolveAccountInstance(rc, account)
	extraEnv := make(map[string]string)
	if allowDesktopScope {
		curShim := strings.TrimSpace(os.Getenv("ANTIGRAVITY_PLUGIN_SHIM_DIR"))
		if strings.TrimSpace(os.Getenv("ANTIGRAVITY_CREDENTIAL_SCOPE")) == "" || curShim == "" || curShim == "/nonexistent-hq-sentinel" {
			if hydrated, ok := LoadReachableDesktopPluginEnv(vaultDir); ok {
				for k, v := range hydrated {
					extraEnv[k] = v
				}
			}
		}
	}
	if strings.TrimSpace(accCfg.AgyAccount) != "" {
		extraEnv["AGY_ACCOUNT"] = strings.TrimSpace(accCfg.AgyAccount)
	}
	return SubprocessSpec{
		Binary:            binPath,
		Args:              argv,
		EnvAllow:          rc.Manifest.EnvAllow,
		ExtraEnv:          extraEnv,
		AllowDesktopScope: allowDesktopScope,
		PayloadBytes:      payloadBytes,
		Timeout:           DefaultSubprocessTimeout,
		MaxStdoutBytes:    maxStdoutBytes,
	}, nil
}

func recordConnectorPayloadBytes(vaultDir, connID, op, mode string, n int64) {
	if vaultDir == "" || n <= 0 {
		return
	}
	metrics.Gauge(vaultDir, "connector.payload.bytes", float64(n), "bytes",
		metrics.Attr("connector", connID),
		metrics.Attr("op", op),
		metrics.Attr("mode", mode),
	)
}

func execResolvedCLIVerbFull(ctx context.Context, vaultDir string, rc ResolvedConnector, account, verb string, scalarParams map[string]string, prefixedKeys map[string]bool, listParams map[string][]string, payloadBytes []byte, allowDesktopScope bool) ([]byte, string, error) {
	return execResolvedCLIVerbFullWithLimit(ctx, vaultDir, rc, account, verb, scalarParams, prefixedKeys, listParams, payloadBytes, allowDesktopScope, MaxSubprocessStdoutBytes)
}

func execResolvedCLIVerbFullWithLimit(ctx context.Context, vaultDir string, rc ResolvedConnector, account, verb string, scalarParams map[string]string, prefixedKeys map[string]bool, listParams map[string][]string, payloadBytes []byte, allowDesktopScope bool, maxStdoutBytes int) ([]byte, string, error) {
	spec, err := prepareCLIVerbSubprocess(vaultDir, rc, account, verb, scalarParams, prefixedKeys, listParams, payloadBytes, allowDesktopScope, maxStdoutBytes)
	if err != nil {
		return nil, "", err
	}
	stdout, stderr, runErr := RunSubprocess(ctx, spec)
	recordConnectorPayloadBytes(vaultDir, rc.ID, verb, "buffered", int64(len(stdout)))
	if runErr != nil {
		return nil, stderr, &ProtocolError{Code: classifyErrCode(runErr), Message: runErr.Error(), Cause: runErr}
	}
	return stdout, stderr, nil
}

func execResolvedCLIVerbStream(ctx context.Context, vaultDir string, rc ResolvedConnector, account, verb string, scalarParams map[string]string, prefixedKeys map[string]bool, listParams map[string][]string, payloadBytes []byte, allowDesktopScope bool, maxWireBytes int, consume func(io.Reader) error) (string, error) {
	spec, err := prepareCLIVerbSubprocess(vaultDir, rc, account, verb, scalarParams, prefixedKeys, listParams, payloadBytes, allowDesktopScope, maxWireBytes)
	if err != nil {
		return "", err
	}
	bytesRead, stderr, runErr := RunSubprocessStream(ctx, spec, consume)
	recordConnectorPayloadBytes(vaultDir, rc.ID, verb, "stream", bytesRead)
	if runErr != nil {
		var pe *ProtocolError
		if errors.As(runErr, &pe) && pe != nil {
			return stderr, pe
		}
		return stderr, &ProtocolError{Code: classifyErrCode(runErr), Message: runErr.Error(), Cause: runErr}
	}
	return stderr, nil
}

// Execute dispatches a `ProtocolRequest` to either an external `hq-connector-protocol/v1` command
// or one of the built-in drivers (`jsonmap`, `gmail`, `gchat`, `gcalendar`).
func Execute(ctx context.Context, vaultDir string, req ProtocolRequest, allowDesktopScope bool) (ProtocolResponse, error) {
	req.ProtocolVersion = ProtocolVersionV1
	rc, err := Resolve(vaultDir, req.Connector)
	if err != nil {
		return ProtocolResponse{}, err
	}
	if !rc.Instance.IsEnabled() {
		return ProtocolResponse{ProtocolVersion: ProtocolVersionV1, OK: true}, nil
	}
	alias, accCfg, err := resolveAccountInstance(rc, req.Account)
	if err != nil {
		return ProtocolResponse{}, err
	}
	req.Account = alias
	if !accCfg.IsEnabled() {
		return ProtocolResponse{ProtocolVersion: ProtocolVersionV1, OK: true}, nil
	}
	if rc.EffectiveRequiresDesktopSession(vaultDir, alias) && !allowDesktopScope && !hasConnectorMock(vaultDir, rc.ID) {
		return ProtocolResponse{}, &ProtocolError{
			Code:    "auth_expired",
			Message: "paused (no active desktop conversation)",
		}
	}

	if len(rc.Manifest.Driver.Command) > 0 {
		return execExternalProtocolDriver(ctx, vaultDir, rc, accCfg, req, allowDesktopScope)
	}

	switch strings.ToLower(strings.TrimSpace(rc.Manifest.Driver.Builtin)) {
	case "jsonmap":
		return evalJSONMapConnector(ctx, vaultDir, rc, req, allowDesktopScope)
	case "gmail":
		return evalBuiltinGmail(ctx, vaultDir, rc, alias, accCfg, req, allowDesktopScope)
	case "gchat":
		return evalBuiltinGChat(ctx, vaultDir, rc, alias, accCfg, req, allowDesktopScope)
	case "gcalendar":
		return evalBuiltinGCalendar(ctx, vaultDir, rc, alias, accCfg, req, allowDesktopScope)
	default:
		return ProtocolResponse{}, &ProtocolError{
			Code:    "permanent",
			Message: fmt.Sprintf("unknown builtin driver %q on connector %q", rc.Manifest.Driver.Builtin, rc.ID),
		}
	}
}

func execExternalProtocolDriver(ctx context.Context, vaultDir string, rc ResolvedConnector, accCfg AccountInstance, req ProtocolRequest, allowDesktopScope bool) (ProtocolResponse, error) {
	cmd0 := rc.Manifest.Driver.Command[0]
	binPath, err := extension.VerifyTrustedBinary(vaultDir, rc.SourceID, cmd0)
	if err != nil {
		return ProtocolResponse{}, &ProtocolError{Code: "permanent", Message: err.Error()}
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return ProtocolResponse{}, err
	}
	extraEnv := map[string]string{}
	if strings.TrimSpace(accCfg.AgyAccount) != "" {
		extraEnv["AGY_ACCOUNT"] = strings.TrimSpace(accCfg.AgyAccount)
	}
	stdout, _, runErr := RunSubprocess(ctx, SubprocessSpec{
		Binary:            binPath,
		Args:              rc.Manifest.Driver.Command[1:],
		EnvAllow:          rc.Manifest.EnvAllow,
		ExtraEnv:          extraEnv,
		AllowDesktopScope: allowDesktopScope,
		StdinBytes:        append(reqBytes, '\n'),
		Timeout:           DefaultSubprocessTimeout,
	})
	recordConnectorPayloadBytes(vaultDir, rc.ID, req.Op, "external", int64(len(stdout)))
	if runErr != nil && len(bytes.TrimSpace(stdout)) == 0 {
		return ProtocolResponse{}, &ProtocolError{Code: classifyErrCode(runErr), Message: runErr.Error(), Cause: runErr}
	}
	var resp ProtocolResponse
	if jErr := json.Unmarshal(stdout, &resp); jErr != nil {
		if runErr != nil {
			return ProtocolResponse{}, &ProtocolError{Code: classifyErrCode(runErr), Message: runErr.Error(), Cause: runErr}
		}
		return ProtocolResponse{}, &ProtocolError{Code: "permanent", Message: "invalid protocol/v1 stdout JSON: " + jErr.Error()}
	}
	if !resp.OK {
		if resp.Error != nil {
			return resp, resp.Error
		}
		return resp, &ProtocolError{Code: "transient", Message: "driver returned ok=false"}
	}
	return resp, nil
}

func evalJSONMapConnector(ctx context.Context, vaultDir string, rc ResolvedConnector, req ProtocolRequest, allowDesktopScope bool) (ProtocolResponse, error) {
	verb := req.Op
	if req.Op == "poll" && req.Params != nil && strings.TrimSpace(req.Params["view"]) != "" {
		verb = strings.TrimSpace(req.Params["view"])
	}
	if req.Op == "query" && req.Params != nil && req.Params["query_name"] != "" {
		if qSpec, ok := rc.Manifest.Queries[req.Params["query_name"]]; ok && qSpec.Verb != "" {
			verb = qSpec.Verb
		}
	}
	rawParams := make(map[string]string)
	for k, v := range req.Params {
		rawParams[k] = v
	}
	if req.Cursor != "" {
		rawParams["cursor"] = req.Cursor
	}
	if req.PageToken != "" {
		rawParams["page_token"] = req.PageToken
	}
	if req.MaxItems > 0 {
		rawParams["max"] = strconv.Itoa(req.MaxItems)
	}
	routedVerb, params, prefixedKeys, routeErr := resolveCLIVerbAndParams(rc.Manifest.Transport.CLI, req.Op, verb, rawParams)
	if routeErr != nil {
		return ProtocolResponse{}, routeErr
	}
	verb = routedVerb
	if rc.Manifest.Transport.CLI != nil {
		if _, hasVerb := rc.Manifest.Transport.CLI.Verbs[verb]; !hasVerb {
			explicitView := req.Op == "poll" && req.Params != nil && strings.TrimSpace(req.Params["view"]) != ""
			if req.Op == "poll" && !explicitView {
				for _, fallback := range []string{"poll", "list", "search", "list_messages"} {
					if _, ok := rc.Manifest.Transport.CLI.Verbs[fallback]; ok {
						verb = fallback
						break
					}
				}
			} else if req.Op == "brief" {
				for _, fallback := range []string{"brief", "poll", "list", "search", "list_messages", "events"} {
					if _, ok := rc.Manifest.Transport.CLI.Verbs[fallback]; ok {
						verb = fallback
						break
					}
				}
			} else if req.Op == "read_quarantined" || req.Op == "inspect_thread" {
				for _, fallback := range []string{"get_thread", "get", "read"} {
					if _, ok := rc.Manifest.Transport.CLI.Verbs[fallback]; ok {
						verb = fallback
						break
					}
				}
			}
		}
	}

	if req.Op == "query" {
		stdout, _, err := execResolvedCLIVerbFull(ctx, vaultDir, rc, req.Account, verb, params, prefixedKeys, nil, nil, allowDesktopScope)
		if err != nil {
			return ProtocolResponse{}, err
		}
		var qData map[string]interface{}
		if json.Unmarshal(stdout, &qData) != nil {
			var arr []interface{}
			if json.Unmarshal(stdout, &arr) == nil {
				qData = map[string]interface{}{"items": arr}
			}
		}
		return ProtocolResponse{ProtocolVersion: ProtocolVersionV1, OK: true, QueryData: qData}, nil
	}

	var jm JSONMapSpec
	if rc.Manifest.Transport.CLI != nil {
		if vo, ok := rc.Manifest.Transport.CLI.Output[verb]; ok && vo.JSONMap != nil {
			jm = *vo.JSONMap
			if jm.Format == "" {
				jm.Format = vo.Format
			}
		}
	}
	if jm.ItemID == "" {
		jm.ItemID = "/id"
	}

	maxBodyBytes := JSONMapListPerItemBodyMax
	if req.Op == "read_quarantined" || req.Op == "inspect_thread" {
		maxBodyBytes = JSONMapThreadPerItemBodyMax
	}

	var (
		items    []NormalizedItem
		nextCur  string
		nextPage string
		stderr   string
		err      error
	)
	if canStreamJSONMap(jm) {
		stderr, err = execResolvedCLIVerbStream(ctx, vaultDir, rc, req.Account, verb, params, prefixedKeys, nil, nil, allowDesktopScope, MaxJSONMapStreamBytes, func(r io.Reader) error {
			var mErr error
			items, nextCur, nextPage, mErr = MapCLIOutputStream(r, jm, maxBodyBytes)
			if mErr != nil {
				return &ProtocolError{Code: "permanent", Message: mErr.Error(), Cause: mErr}
			}
			return nil
		})
		if err != nil {
			return ProtocolResponse{}, err
		}
	} else {
		bufLimit := MaxSubprocessStdoutBytes
		if jm.ChildItems != nil {
			bufLimit = MaxJSONMapSingleObjectBytes
		}
		var stdout []byte
		stdout, stderr, err = execResolvedCLIVerbFullWithLimit(ctx, vaultDir, rc, req.Account, verb, params, prefixedKeys, nil, nil, allowDesktopScope, bufLimit)
		if err != nil {
			return ProtocolResponse{}, err
		}
		var mErr error
		items, nextCur, nextPage, mErr = MapCLIOutputWithLimit(stdout, jm, maxBodyBytes)
		if mErr != nil {
			return ProtocolResponse{}, &ProtocolError{Code: "permanent", Message: mErr.Error(), Cause: mErr}
		}
	}

	resp := ProtocolResponse{
		ProtocolVersion: ProtocolVersionV1,
		OK:              true,
		NextCursor:      nextCur,
		NextPageToken:   nextPage,
		Items:           items,
	}
	if hasStderrWarning(stderr) {
		resp.PartialFailure = true
		resp.StderrWarning = stderr
	}
	collectParticipants := func(tKey string) []string {
		seen := make(map[string]bool)
		var out []string
		add := func(s string) {
			s = strings.TrimSpace(s)
			if s != "" && !seen[strings.ToLower(s)] {
				seen[strings.ToLower(s)] = true
				out = append(out, s)
			}
		}
		for _, it := range items {
			for _, ap := range it.AuthenticatedParticipants {
				add(ap)
			}
		}
		if len(out) == 0 && rc.Manifest.ChannelKind != "email" {
			for _, it := range items {
				add(it.Sender)
			}
			if len(out) == 0 && tKey != "" {
				add(tKey)
			}
		}
		sort.Strings(out)
		return out
	}
	if req.Op == "read_quarantined" {
		tKey := params["thread_key"]
		if tKey == "" && len(items) > 0 {
			tKey = items[0].ThreadKey
		}
		qt := &QuarantinedThread{
			Connector:                 rc.ID,
			Account:                   req.Account,
			ThreadKey:                 tKey,
			AuthenticatedParticipants: collectParticipants(tKey),
		}
		for _, it := range items {
			qt.HeadItemID = it.ItemID
			if qt.SubjectOrRoom == "" {
				qt.SubjectOrRoom = it.SubjectOrRoom
			}
			qt.Messages = append(qt.Messages, QuarantinedMessage{
				ItemID:        it.ItemID,
				Sender:        it.Sender,
				Timestamp:     it.Timestamp,
				Body:          it.Body,
				BodyTruncated: it.BodyTruncated,
			})
		}
		resp.Thread = qt
	} else if req.Op == "inspect_thread" {
		_, accCfg, _ := resolveAccountInstance(rc, req.Account)
		ownerEmail := strings.TrimSpace(accCfg.Email)
		head := ""
		if len(items) > 0 {
			head = items[len(items)-1].ItemID
		}
		afterID := params["after_item_id"]
		var newer []NormalizedItem
		seenAfter := afterID == ""
		for _, it := range items {
			if seenAfter {
				newer = append(newer, it)
			} else if it.ItemID == afterID {
				seenAfter = true
			}
		}
		if !seenAfter && afterID != "" && len(items) > 0 && head != afterID {
			// CLI verb already filtered to newer items or returned latest head snapshot without afterID.
			newer = items
		}
		cpReplied := false
		latestCP := ""
		for _, ni := range newer {
			if ownerEmail == "" || !strings.EqualFold(strings.TrimSpace(ni.Sender), ownerEmail) {
				cpReplied = true
				latestCP = ni.Sender
			}
		}
		resp.Inspection = &ThreadInspection{
			ThreadKey:                 params["thread_key"],
			HeadItemID:                head,
			NewerItems:                newer,
			AuthenticatedParticipants: collectParticipants(params["thread_key"]),
			CounterpartyReplied:       cpReplied,
			LatestCounterpartySender:  latestCP,
		}
	}
	return resp, nil
}

// --- Built-in Gmail Driver (Mock + Direct OAuth w/ Refresh Expiry + CLI Transport) ---

func normalizeRawMail(rm RawMailMessage) (id, threadID, from, to, cc, subject, ts, body, authRes string) {
	p := ParseRawMail(rm)
	body = p.PlainBody
	if body == "" {
		body = p.HTMLBody
	}
	if body == "" {
		body = p.Snippet
	}
	return p.ID, p.ThreadID, p.From, p.To, p.Cc, p.Subject, p.Timestamp, body, p.AuthResults
}

func hasConnectorMock(vaultDir, connID string) bool {
	switch connID {
	case "gmail":
		return MockDir(vaultDir, "HQ_GMAIL_MOCK_DIR", "gmail") != ""
	case "gchat":
		return MockDir(vaultDir, "HQ_GCHAT_MOCK_DIR", "gchat") != ""
	case "gcalendar":
		_, err := os.Stat(filepath.Join(vaultDir, "memory", "gcalendar", "mock.json"))
		return err == nil
	}
	return false
}

func parseOAuthExpiry(expiry string, expiresAt json.RawMessage) (time.Time, bool) {
	parseTS := func(raw string) (time.Time, bool) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return time.Time{}, false
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t, true
		}
		if t, err := time.Parse("2006-01-02T15:04:05.999999999", s); err == nil {
			return t.UTC(), true
		}
		return time.Time{}, false
	}
	if t, ok := parseTS(expiry); ok {
		return t, true
	}
	raw := strings.TrimSpace(string(expiresAt))
	if raw == "" || raw == "null" {
		return time.Time{}, false
	}
	var asStr string
	if json.Unmarshal(expiresAt, &asStr) == nil {
		if t, ok := parseTS(asStr); ok {
			return t, true
		}
		if sec, err := strconv.ParseFloat(strings.TrimSpace(asStr), 64); err == nil && sec > 0 {
			return time.Unix(int64(sec), 0).UTC(), true
		}
		return time.Time{}, false
	}
	var asNum float64
	if json.Unmarshal(expiresAt, &asNum) == nil && asNum > 0 {
		return time.Unix(int64(asNum), 0).UTC(), true
	}
	return time.Time{}, false
}

// RefreshableOAuthToken loads an OAuth token JSON and refreshes `access_token` when `expiry` (or `expires_at`) has passed (or within 60s).
func RefreshableOAuthToken(tokenPath string) (string, error) {
	tokenPath = strings.TrimSpace(tokenPath)
	if tokenPath == "" {
		return "", &ProtocolError{Code: "auth_expired", Message: "OAuth token path is empty"}
	}
	raw, err := os.ReadFile(tokenPath)
	if err != nil {
		return "", err
	}
	var tok struct {
		AccessToken  string          `json:"access_token"`
		RefreshToken string          `json:"refresh_token"`
		ClientID     string          `json:"client_id"`
		ClientSecret string          `json:"client_secret"`
		TokenURI     string          `json:"token_uri"`
		Expiry       string          `json:"expiry"`
		ExpiresAt    json.RawMessage `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil {
		return "", err
	}
	expired := false
	if expTime, hasExp := parseOAuthExpiry(tok.Expiry, tok.ExpiresAt); hasExp {
		if !time.Now().Add(60 * time.Second).Before(expTime) {
			expired = true
		}
	}
	accessToken := strings.TrimSpace(tok.AccessToken)
	if accessToken != "" && !expired {
		return accessToken, nil
	}
	refreshToken := strings.TrimSpace(tok.RefreshToken)
	clientID := strings.TrimSpace(tok.ClientID)
	clientSecret := strings.TrimSpace(tok.ClientSecret)
	if refreshToken != "" && clientID != "" && clientSecret != "" {
		tokenURI := strings.TrimSpace(tok.TokenURI)
		if tokenURI == "" {
			tokenURI = "https://oauth2.googleapis.com/token"
		}
		form := url.Values{}
		form.Set("client_id", clientID)
		form.Set("client_secret", clientSecret)
		form.Set("refresh_token", refreshToken)
		form.Set("grant_type", "refresh_token")
		req, err := http.NewRequest(http.MethodPost, tokenURI, strings.NewReader(form.Encode()))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden {
			return "", &ProtocolError{Code: "auth_expired", Message: fmt.Sprintf("OAuth refresh_token rejected (HTTP %d)", resp.StatusCode)}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", &ProtocolError{Code: "transient", Message: fmt.Sprintf("OAuth token refresh failed (HTTP %d)", resp.StatusCode)}
		}
		var refreshed struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
		}
		// RFC-0036 P0-2: An oversized OAuth refresh response is an account-wide server/proxy outage,
		// NOT a per-item permanent failure, so return "transient" without wrapping ErrPayloadTooLarge.
		tracker := NewLimitTrackingReader(resp.Body, MaxOAuthRefreshRespBytes, nil)
		if err := json.NewDecoder(tracker).Decode(&refreshed); err != nil {
			if tracker.Exceeded() {
				return "", &ProtocolError{Code: "transient", Message: fmt.Sprintf("OAuth token refresh response exceeded %d-byte limit", MaxOAuthRefreshRespBytes)}
			}
			return "", &ProtocolError{Code: "transient", Message: fmt.Sprintf("decode OAuth refresh response: %v", err)}
		}
		if tracker.Exceeded() {
			return "", &ProtocolError{Code: "transient", Message: fmt.Sprintf("OAuth token refresh response exceeded %d-byte limit", MaxOAuthRefreshRespBytes)}
		}
		if newTok := strings.TrimSpace(refreshed.AccessToken); newTok != "" {
			return newTok, nil
		}
		return "", &ProtocolError{Code: "auth_expired", Message: "OAuth token refresh returned empty access_token"}
	}
	if expired {
		return "", &ProtocolError{Code: "auth_expired", Message: "OAuth access_token expired and no valid refresh_token available"}
	}
	return "", &ProtocolError{Code: "auth_expired", Message: "no valid access_token in token file"}
}

func resolveTokenPath(vaultDir string, ref *string) string {
	if ref == nil || strings.TrimSpace(*ref) == "" {
		return ""
	}
	p := strings.TrimSpace(*ref)
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(vaultDir, p)
}

type gmailLoadResult struct {
	messages       []RawMailMessage
	nextPageToken  string
	isMock         bool
	partialFailure bool
	partialWarn    string
}

func gmailRESTStatusError(op string, statusCode int) *ProtocolError {
	switch {
	case statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden:
		return &ProtocolError{Code: "auth_expired", Message: fmt.Sprintf("Gmail %s REST HTTP %d", op, statusCode)}
	case statusCode == http.StatusTooManyRequests:
		return &ProtocolError{Code: "rate_limited", Message: fmt.Sprintf("Gmail %s REST HTTP %d", op, statusCode)}
	case statusCode >= 500:
		return &ProtocolError{Code: "transient", Message: fmt.Sprintf("Gmail %s REST HTTP %d", op, statusCode)}
	case statusCode >= 400:
		return &ProtocolError{Code: "transient", Message: fmt.Sprintf("Gmail %s REST HTTP %d", op, statusCode)}
	default:
		return nil
	}
}

func loadGmailRawMessages(ctx context.Context, vaultDir string, rc ResolvedConnector, alias string, accCfg AccountInstance, op, query, threadKey, pageToken string, maxItems int, allowDesktopScope bool) (gmailLoadResult, error) {
	// 1. Mock directory
	mockDir := MockDir(vaultDir, "HQ_GMAIL_MOCK_DIR", "gmail")
	if mockDir != "" {
		if op == "thread" {
			cleanThreadKey, tErr := ValidateSafeID("gmail thread ID", threadKey)
			if tErr != nil {
				return gmailLoadResult{isMock: true}, tErr
			}
			for _, tp := range []string{
				filepath.Join(mockDir, "thread-"+cleanThreadKey+".json"),
				filepath.Join(mockDir, "threads", cleanThreadKey+".json"),
			} {
				if b, err := os.ReadFile(tp); err == nil {
					var wrap struct {
						Messages []RawMailMessage `json:"messages"`
					}
					if json.Unmarshal(b, &wrap) == nil && len(wrap.Messages) > 0 {
						return gmailLoadResult{messages: wrap.Messages, isMock: true}, nil
					}
				}
			}
		}
		mp := filepath.Join(mockDir, "messages.json")
		if b, err := os.ReadFile(mp); err == nil {
			var list []RawMailMessage
			if json.Unmarshal(b, &list) != nil {
				var wrap struct {
					Messages []RawMailMessage `json:"messages"`
				}
				_ = json.Unmarshal(b, &wrap)
				list = wrap.Messages
			}
			if op == "thread" {
				var filtered []RawMailMessage
				for _, m := range list {
					if m.ThreadID == threadKey || m.ID == threadKey {
						filtered = append(filtered, m)
					}
				}
				return gmailLoadResult{messages: filtered, isMock: true}, nil
			}
			return gmailLoadResult{messages: list, isMock: true}, nil
		}
		return gmailLoadResult{isMock: true}, nil
	}

	// 2. Direct OAuth REST when a usable read token file exists and transport != "cli"
	if accCfg.TransportKind != "cli" && HasUsableTokenFile(vaultDir, accCfg.TokenRefs.Read) {
		readTokPath := resolveTokenPath(vaultDir, accCfg.TokenRefs.Read)
		tok, err := RefreshableOAuthToken(readTokPath)
		if err != nil {
			return gmailLoadResult{}, err
		}
		apiBase := strings.TrimRight(strings.TrimSpace(os.Getenv("HQ_GMAIL_API_BASE")), "/")
		if apiBase == "" {
			apiBase = "https://gmail.googleapis.com"
		}
		client := &http.Client{Timeout: 6 * time.Second}
		if op == "thread" {
			u := fmt.Sprintf("%s/gmail/v1/users/me/threads/%s?format=full", apiBase, url.PathEscape(threadKey))
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, rErr := client.Do(req)
			if rErr != nil {
				return gmailLoadResult{}, rErr
			}
			defer resp.Body.Close()
			if pErr := gmailRESTStatusError("thread", resp.StatusCode); pErr != nil {
				return gmailLoadResult{}, pErr
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return gmailLoadResult{}, &ProtocolError{Code: "transient", Message: fmt.Sprintf("Gmail thread REST HTTP %d", resp.StatusCode)}
			}
			tracker := NewLimitTrackingReader(resp.Body, MaxGmailStreamBytes, nil)
			msgs, _, dErr := DecodeGmailMessagesStream(tracker, GmailThreadPerMsgBodyMaxBytes, GmailThreadTotalBodyBudgetBytes)
			recordConnectorPayloadBytes(vaultDir, rc.ID, "thread", "rest_stream", tracker.BytesRead())
			if tracker.Exceeded() {
				limitErr := &HTTPResponseLimitError{Op: "Gmail thread", LimitBytes: MaxGmailStreamBytes}
				return gmailLoadResult{}, &ProtocolError{Code: "payload_too_large", Message: limitErr.Error(), Cause: limitErr}
			}
			if dErr != nil {
				return gmailLoadResult{}, dErr
			}
			return gmailLoadResult{messages: msgs}, nil
		}

		q := url.Values{}
		if query != "" {
			q.Set("q", query)
		}
		if maxItems > 0 {
			q.Set("maxResults", strconv.Itoa(maxItems))
		}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		u := fmt.Sprintf("%s/gmail/v1/users/me/messages?%s", apiBase, q.Encode())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, rErr := client.Do(req)
		if rErr != nil {
			return gmailLoadResult{}, rErr
		}
		defer resp.Body.Close()
		if pErr := gmailRESTStatusError("list", resp.StatusCode); pErr != nil {
			return gmailLoadResult{}, pErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return gmailLoadResult{}, &ProtocolError{Code: "transient", Message: fmt.Sprintf("Gmail list REST HTTP %d", resp.StatusCode)}
		}
		var listResp struct {
			Messages []struct {
				ID string `json:"id"`
			} `json:"messages"`
			NextPageToken string `json:"nextPageToken"`
		}
		listTracker := NewLimitTrackingReader(resp.Body, MaxGmailListRESTBytes, nil)
		listDecErr := json.NewDecoder(listTracker).Decode(&listResp)
		recordConnectorPayloadBytes(vaultDir, rc.ID, "list", "rest", listTracker.BytesRead())
		if listTracker.Exceeded() {
			limitErr := &HTTPResponseLimitError{Op: "Gmail list", LimitBytes: MaxGmailListRESTBytes}
			return gmailLoadResult{}, &ProtocolError{Code: "payload_too_large", Message: limitErr.Error(), Cause: limitErr}
		}
		if listDecErr != nil {
			return gmailLoadResult{}, listDecErr
		}
		var msgs []RawMailMessage
		var failedCount int
		var lastFetchErr error
		for _, stub := range listResp.Messages {
			mu := fmt.Sprintf("%s/gmail/v1/users/me/messages/%s?format=full", apiBase, url.PathEscape(stub.ID))
			mReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, mu, nil)
			mReq.Header.Set("Authorization", "Bearer "+tok)
			mResp, mErr := client.Do(mReq)
			if mErr != nil {
				failedCount++
				lastFetchErr = mErr
				continue
			}
			if mResp.StatusCode == http.StatusUnauthorized || mResp.StatusCode == http.StatusForbidden {
				_ = mResp.Body.Close()
				return gmailLoadResult{}, &ProtocolError{Code: "auth_expired", Message: fmt.Sprintf("Gmail message %s REST HTTP %d", stub.ID, mResp.StatusCode)}
			}
			if mResp.StatusCode == http.StatusTooManyRequests {
				_ = mResp.Body.Close()
				return gmailLoadResult{}, &ProtocolError{Code: "rate_limited", Message: fmt.Sprintf("Gmail message %s REST HTTP %d", stub.ID, mResp.StatusCode)}
			}
			if mResp.StatusCode < 200 || mResp.StatusCode >= 300 {
				_ = mResp.Body.Close()
				failedCount++
				if pErr := gmailRESTStatusError("message "+stub.ID, mResp.StatusCode); pErr != nil {
					lastFetchErr = pErr
				} else {
					lastFetchErr = &ProtocolError{Code: "transient", Message: fmt.Sprintf("Gmail message %s REST HTTP %d", stub.ID, mResp.StatusCode)}
				}
				continue
			}
			msgTracker := NewLimitTrackingReader(mResp.Body, MaxGmailMessageRESTBytes, nil)
			full, dErr := DecodeSingleGmailMessageStream(msgTracker, GmailListPerMsgBodyMaxBytes)
			_ = mResp.Body.Close()
			recordConnectorPayloadBytes(vaultDir, rc.ID, "message", "rest_stream", msgTracker.BytesRead())
			if msgTracker.Exceeded() {
				failedCount++
				limitErr := &HTTPResponseLimitError{Op: "Gmail message " + stub.ID, LimitBytes: MaxGmailMessageRESTBytes}
				lastFetchErr = &ProtocolError{Code: "payload_too_large", Message: limitErr.Error(), Cause: limitErr}
				continue
			}
			if dErr != nil {
				failedCount++
				lastFetchErr = fmt.Errorf("decode Gmail message %s: %w", stub.ID, dErr)
				continue
			}
			if full.ID != "" {
				msgs = append(msgs, full)
			}
		}
		if failedCount > 0 {
			if len(msgs) == 0 {
				return gmailLoadResult{}, &ProtocolError{
					Code:    classifyErrCode(lastFetchErr),
					Message: fmt.Sprintf("Gmail message fetch failed for all %d message(s): %v", failedCount, lastFetchErr),
					Cause:   lastFetchErr,
				}
			}
			return gmailLoadResult{
				messages:       msgs,
				nextPageToken:  listResp.NextPageToken,
				partialFailure: true,
				partialWarn:    fmt.Sprintf("Gmail message fetch failed for %d/%d message(s): %v", failedCount, len(listResp.Messages), lastFetchErr),
			}, nil
		}
		return gmailLoadResult{messages: msgs, nextPageToken: listResp.NextPageToken}, nil
	}

	// 3. Unified CLI transport (`transport.cli`) — stream stdout up to MaxGmailStreamBytes (64 MiB)
	// while retaining only the 9 required headers and bounded UTF-8 bodies.
	verb := "search"
	params := map[string]string{}
	perMsgCap := GmailListPerMsgBodyMaxBytes
	totalBudget := GmailListTotalBodyBudgetBytes
	if op == "thread" {
		verb = "get_thread"
		params["thread_key"] = threadKey
		perMsgCap = GmailThreadPerMsgBodyMaxBytes
		totalBudget = GmailThreadTotalBodyBudgetBytes
	} else {
		if query == "" {
			query = "label:INBOX is:unread"
		}
		params["query"] = query
		if maxItems > 0 {
			params["max"] = strconv.Itoa(maxItems)
		}
		if pageToken != "" {
			params["page_token"] = pageToken
		}
	}
	var (
		msgs          []RawMailMessage
		nextPageToken string
	)
	_, err := execResolvedCLIVerbStream(ctx, vaultDir, rc, alias, verb, params, nil, nil, nil, allowDesktopScope, MaxGmailStreamBytes, func(r io.Reader) error {
		var dErr error
		msgs, nextPageToken, dErr = DecodeGmailMessagesStream(r, perMsgCap, totalBudget)
		if dErr != nil {
			return fmt.Errorf("decode Gmail CLI JSON: %w", dErr)
		}
		return nil
	})
	if err != nil {
		return gmailLoadResult{}, err
	}
	return gmailLoadResult{messages: msgs, nextPageToken: nextPageToken}, nil
}

func classifyGmailAutomationAndUrgency(rm RawMailMessage, lowerSender, lowerSubj, body string) (isBulkAutomated, hasSecurity, hasSchedule bool) {
	hasBulkLabel := false
	for _, lbl := range rm.LabelIDs {
		switch strings.ToUpper(strings.TrimSpace(lbl)) {
		case "CATEGORY_PROMOTIONS", "CATEGORY_SOCIAL", "CATEGORY_FORUMS":
			hasBulkLabel = true
		}
	}
	hasBulkHeader := false
	hasListHeader := false
	for _, h := range rm.Payload.Headers {
		k := strings.ToLower(strings.TrimSpace(h.Name))
		v := strings.ToLower(strings.TrimSpace(h.Value))
		switch k {
		case "precedence":
			if v == "bulk" || v == "list" || v == "junk" {
				hasBulkHeader = true
			}
		case "list-id", "list-unsubscribe":
			if v != "" {
				hasListHeader = true
			}
		}
	}
	isKnownNewsletterHost := strings.Contains(lowerSender, "@substack.com") ||
		strings.Contains(lowerSender, "beehiiv.com") ||
		strings.Contains(lowerSender, "mailchimp") ||
		strings.Contains(lowerSender, "redditmail.com")

	hasSecurity = strings.Contains(lowerSubj, "security alert") ||
		strings.Contains(lowerSubj, "verification code") ||
		strings.Contains(lowerSubj, "unusual sign-in") ||
		strings.Contains(lowerSubj, "fraud alert") ||
		strings.Contains(lowerSubj, "delivery status notification") ||
		strings.Contains(lowerSubj, "undeliverable") ||
		strings.Contains(lowerSubj, "address not found") ||
		strings.Contains(lowerSender, "mailer-daemon@")

	lowerBody := strings.ToLower(body)
	hasSchedule = strings.Contains(lowerSubj, "invitation:") ||
		strings.Contains(lowerSubj, "updated invitation:") ||
		strings.Contains(lowerSubj, "canceled event:") ||
		strings.Contains(lowerSubj, "cancelled event:") ||
		strings.Contains(lowerSubj, "reschedule") ||
		strings.Contains(lowerSubj, "schedule change") ||
		strings.Contains(lowerSubj, "early dismissal") ||
		strings.Contains(lowerSubj, "rain check") ||
		strings.Contains(lowerSubj, "gate change") ||
		strings.Contains(lowerBody, "calendar.google.com/calendar")

	hasTransactionalUrgency := hasSecurity || hasSchedule ||
		strings.Contains(lowerSubj, "action required") ||
		strings.Contains(lowerSubj, "action needed") ||
		strings.Contains(lowerSubj, "closing soon") ||
		strings.Contains(lowerSubj, "expiring") ||
		strings.Contains(lowerSubj, "deadline") ||
		strings.Contains(lowerSubj, "past due") ||
		strings.Contains(lowerSubj, "payment due") ||
		strings.Contains(lowerSubj, "overdue") ||
		strings.Contains(lowerSubj, "indication of interest") ||
		strings.Contains(lowerSubj, "allocation")

	// Option A + B: Only mark pure bulk/newsletter/promotional mail as IsAutomated (skipping transactional
	// no-reply portals like schools, banks, brokerages, airlines, or any message with deadline/action cues).
	isBulkAutomated = (hasBulkLabel || hasBulkHeader || hasListHeader || isKnownNewsletterHost) && !hasTransactionalUrgency
	return isBulkAutomated, hasSecurity, hasSchedule
}

func computeAuthenticatedEmailParticipants(ownerEmail string, msgs []RawMailMessage, isMock bool) []string {
	ownerEmail = strings.ToLower(strings.TrimSpace(ownerEmail))
	authSet := make(map[string]bool)
	if ownerEmail != "" {
		authSet[ownerEmail] = true
	}
	for _, rm := range msgs {
		_, _, from, to, cc, _, _, _, authRes := normalizeRawMail(rm)
		fromAddrs, fErr := ParseRFC5322Emails(from)
		if fErr != nil || len(fromAddrs) == 0 {
			continue
		}
		senderAddr := fromAddrs[0]
		if ownerEmail != "" && strings.EqualFold(senderAddr, ownerEmail) {
			// Owner-sent message: recipients in To and Cc are authenticated by owner action
			if toList, err := ParseRFC5322Emails(to); err == nil {
				for _, a := range toList {
					authSet[a] = true
				}
			}
			if ccList, err := ParseRFC5322Emails(cc); err == nil {
				for _, a := range ccList {
					authSet[a] = true
				}
			}
		} else if IsDKIMOrSPFAligned(senderAddr, authRes, isMock) {
			authSet[senderAddr] = true
		}
	}
	out := make([]string, 0, len(authSet))
	for a := range authSet {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

func evalBuiltinGmail(ctx context.Context, vaultDir string, rc ResolvedConnector, alias string, accCfg AccountInstance, req ProtocolRequest, allowDesktopScope bool) (ProtocolResponse, error) {
	ownerEmail := strings.ToLower(strings.TrimSpace(accCfg.Email))
	switch req.Op {
	case "poll", "brief":
		q := accCfg.DefaultQuery
		if req.Params != nil && strings.TrimSpace(req.Params["query"]) != "" {
			q = strings.TrimSpace(req.Params["query"])
		}
		if q == "" {
			q = "label:INBOX is:unread -category:promotions -category:social -category:forums"
		}
		maxItems := req.MaxItems
		if maxItems <= 0 {
			maxItems = 50
		}
		loaded, err := loadGmailRawMessages(ctx, vaultDir, rc, alias, accCfg, "list", q, "", req.PageToken, maxItems, allowDesktopScope)
		if err != nil {
			return ProtocolResponse{}, err
		}
		var items []NormalizedItem
		nextCur := req.Cursor
		for _, rm := range loaded.messages {
			id, thID, from, to, _, subj, ts, body, authRes := normalizeRawMail(rm)
			if id == "" {
				continue
			}
			senderAddr := from
			if parsed, pErr := ParseRFC5322Emails(from); pErr == nil && len(parsed) > 0 {
				senderAddr = parsed[0]
			}
			var authParts []string
			if IsDKIMOrSPFAligned(senderAddr, authRes, loaded.isMock) {
				authParts = append(authParts, senderAddr)
			}
			if ownerEmail != "" {
				authParts = append(authParts, ownerEmail)
			}
			lowerSubj := strings.ToLower(subj)
			lowerSender := strings.ToLower(senderAddr)
			isAuto, hasSec, hasSched := classifyGmailAutomationAndUrgency(rm, lowerSender, lowerSubj, body)
			isDirect := ownerEmail == "" || strings.Contains(strings.ToLower(to), ownerEmail)
			items = append(items, NormalizedItem{
				ItemID:                    id,
				ThreadKey:                 thID,
				Timestamp:                 ts,
				Sender:                    senderAddr,
				AuthenticatedParticipants: authParts,
				SubjectOrRoom:             subj,
				Body:                      body,
				BodyTruncated:             rm.BodyTruncated,
				IsDirect:                  isDirect,
				IsAutomated:               isAuto,
				HasSecurityOverride:       hasSec,
				HasSchedule:               hasSched,
			})
			nextCur = id
		}
		if loaded.partialFailure {
			nextCur = req.Cursor
		}
		return ProtocolResponse{
			ProtocolVersion: ProtocolVersionV1,
			OK:              true,
			NextCursor:      nextCur,
			NextPageToken:   loaded.nextPageToken,
			Items:           items,
			PartialFailure:  loaded.partialFailure,
			StderrWarning:   loaded.partialWarn,
		}, nil

	case "inspect_thread", "read_quarantined":
		tKey := ""
		afterID := ""
		if req.Params != nil {
			tKey = strings.TrimSpace(req.Params["thread_key"])
			afterID = strings.TrimSpace(req.Params["after_item_id"])
		}
		if tKey == "" {
			return ProtocolResponse{}, &ProtocolError{Code: "permanent", Message: "thread_key is required"}
		}
		loaded, err := loadGmailRawMessages(ctx, vaultDir, rc, alias, accCfg, "thread", "", tKey, "", 50, allowDesktopScope)
		if err != nil {
			return ProtocolResponse{}, err
		}
		rawMsgs := loaded.messages
		isMock := loaded.isMock
		authParts := computeAuthenticatedEmailParticipants(ownerEmail, rawMsgs, isMock)
		qt := &QuarantinedThread{
			Connector:                 rc.ID,
			Account:                   alias,
			ThreadKey:                 tKey,
			AuthenticatedParticipants: authParts,
		}
		var newer []NormalizedItem
		seenAfter := afterID == ""
		counterpartyReplied := false
		latestCounterparty := ""

		for _, rm := range rawMsgs {
			id, _, from, to, cc, subj, ts, body, authRes := normalizeRawMail(rm)
			if id == "" {
				continue
			}
			senderAddr := from
			if parsed, pErr := ParseRFC5322Emails(from); pErr == nil && len(parsed) > 0 {
				senderAddr = parsed[0]
			}
			qt.HeadItemID = id
			if qt.SubjectOrRoom == "" && subj != "" {
				qt.SubjectOrRoom = subj
			}
			aligned := IsDKIMOrSPFAligned(senderAddr, authRes, isMock)
			qt.Messages = append(qt.Messages, QuarantinedMessage{
				ItemID:           id,
				Sender:           senderAddr,
				To:               to,
				Cc:               cc,
				Timestamp:        ts,
				Body:             body,
				BodyTruncated:    rm.BodyTruncated,
				DKIMOrSPFAligned: aligned,
			})
			if seenAfter {
				newer = append(newer, NormalizedItem{
					ItemID:        id,
					ThreadKey:     tKey,
					Timestamp:     ts,
					Sender:        senderAddr,
					SubjectOrRoom: subj,
				})
				if ownerEmail == "" || !strings.EqualFold(senderAddr, ownerEmail) {
					counterpartyReplied = true
					latestCounterparty = senderAddr
				}
			} else if id == afterID {
				seenAfter = true
			}
		}
		return ProtocolResponse{
			ProtocolVersion: ProtocolVersionV1,
			OK:              true,
			Thread:          qt,
			Inspection: &ThreadInspection{
				ThreadKey:                 tKey,
				HeadItemID:                qt.HeadItemID,
				NewerItems:                newer,
				AuthenticatedParticipants: authParts,
				CounterpartyReplied:       counterpartyReplied,
				LatestCounterpartySender:  latestCounterparty,
			},
		}, nil
	default:
		return ProtocolResponse{}, &ProtocolError{Code: "permanent", Message: "unsupported Gmail op: " + req.Op}
	}
}

// --- Built-in GChat Driver (Mock + CLI + OAuth REST) ---

func evalBuiltinGChat(ctx context.Context, vaultDir string, rc ResolvedConnector, alias string, accCfg AccountInstance, req ProtocolRequest, allowDesktopScope bool) (ProtocolResponse, error) {
	ownerEmail := strings.ToLower(strings.TrimSpace(accCfg.Email))
	mockDir := MockDir(vaultDir, "HQ_GCHAT_MOCK_DIR", "gchat")
	if mockDir != "" {
		mp := filepath.Join(mockDir, "messages.json")
		raw, _ := os.ReadFile(mp)
		var msgs []struct {
			ID         string `json:"id"`
			SpaceID    string `json:"spaceId"`
			SpaceName  string `json:"spaceName"`
			ThreadID   string `json:"threadId"`
			Sender     string `json:"sender"`
			CreateTime string `json:"createTime"`
			Snippet    string `json:"snippet"`
			PlainText  string `json:"plainText"`
		}
		_ = json.Unmarshal(raw, &msgs)
		wantSpace := ""
		afterID := ""
		if req.Params != nil {
			wantSpace = strings.TrimSpace(req.Params["thread_key"])
			if wantSpace == "" {
				wantSpace = strings.TrimSpace(req.Params["space"])
			}
			afterID = strings.TrimSpace(req.Params["after_item_id"])
		}
		var items []NormalizedItem
		qt := &QuarantinedThread{Connector: rc.ID, Account: alias, ThreadKey: wantSpace}
		var newer []NormalizedItem
		seenAfter := afterID == ""
		replied := false
		latestSender := ""
		partsMap := map[string]bool{}
		for _, m := range msgs {
			thKey := m.ThreadID
			if thKey == "" {
				thKey = m.SpaceID
			}
			if wantSpace != "" && m.SpaceID != wantSpace && thKey != wantSpace {
				continue
			}
			body := m.PlainText
			if body == "" {
				body = m.Snippet
			}
			if m.SpaceID != "" {
				partsMap[m.SpaceID] = true
			}
			it := NormalizedItem{
				ItemID:                    m.ID,
				ThreadKey:                 thKey,
				Timestamp:                 m.CreateTime,
				Sender:                    m.Sender,
				AuthenticatedParticipants: []string{m.SpaceID},
				SubjectOrRoom:             m.SpaceName,
				Body:                      body,
				IsDirect:                  true,
			}
			items = append(items, it)
			qt.HeadItemID = m.ID
			if qt.SubjectOrRoom == "" {
				qt.SubjectOrRoom = m.SpaceName
			}
			qt.Messages = append(qt.Messages, QuarantinedMessage{
				ItemID:           m.ID,
				Sender:           m.Sender,
				Timestamp:        m.CreateTime,
				Body:             body,
				DKIMOrSPFAligned: true,
			})
			if seenAfter {
				newer = append(newer, it)
				if ownerEmail == "" || !strings.EqualFold(m.Sender, ownerEmail) {
					replied = true
					latestSender = m.Sender
				}
			} else if m.ID == afterID {
				seenAfter = true
			}
		}
		for p := range partsMap {
			qt.AuthenticatedParticipants = append(qt.AuthenticatedParticipants, p)
		}
		sort.Strings(qt.AuthenticatedParticipants)
		return ProtocolResponse{
			ProtocolVersion: ProtocolVersionV1,
			OK:              true,
			Items:           items,
			Thread:          qt,
			Inspection: &ThreadInspection{
				ThreadKey:                 wantSpace,
				HeadItemID:                qt.HeadItemID,
				NewerItems:                newer,
				AuthenticatedParticipants: qt.AuthenticatedParticipants,
				CounterpartyReplied:       replied,
				LatestCounterpartySender:  latestSender,
			},
		}, nil
	}

	// CLI transport path (`transport.kind == "cli"` or configured `cli.path`)
	if accCfg.TransportKind == "cli" || (rc.Manifest.Transport.CLI != nil && strings.TrimSpace(rc.Manifest.Transport.CLI.Path) != "") {
		if req.Op == "poll" || req.Op == "brief" {
			var spaces []string
			if req.Params != nil {
				if rawList := strings.TrimSpace(req.Params["spaces"]); rawList != "" {
					for _, sp := range strings.Split(rawList, ",") {
						if trimmed := strings.TrimSpace(sp); trimmed != "" {
							spaces = append(spaces, trimmed)
						}
					}
				} else if sp := strings.TrimSpace(req.Params["space"]); sp != "" {
					spaces = []string{sp}
				}
			}
			if len(spaces) == 0 {
				for _, sp := range accCfg.WatchSpaces {
					if trimmed := strings.TrimSpace(sp); trimmed != "" {
						spaces = append(spaces, trimmed)
					}
				}
			}
			if len(spaces) == 0 {
				if req.Op == "poll" {
					return ProtocolResponse{}, &ProtocolError{Code: "permanent", Message: "gchat CLI poll has no configured watch_spaces"}
				}
				return ProtocolResponse{ProtocolVersion: ProtocolVersionV1, OK: true}, nil
			}
			var allItems []NormalizedItem
			nextCur := req.Cursor
			var degraded map[string]string
			var lastErr error
			succeeded := 0
			for _, sp := range spaces {
				subReq := req
				subReq.Params = make(map[string]string, len(req.Params)+1)
				for k, v := range req.Params {
					subReq.Params[k] = v
				}
				subReq.Params["space"] = sp
				subResp, sErr := evalJSONMapConnector(ctx, vaultDir, rc, subReq, allowDesktopScope)
				if sErr != nil {
					if degraded == nil {
						degraded = make(map[string]string)
					}
					degraded[sp] = SanitizeStderr(sErr.Error())
					lastErr = sErr
					continue
				}
				succeeded++
				if subResp.PartialFailure {
					if degraded == nil {
						degraded = make(map[string]string)
					}
					degraded[sp] = subResp.StderrWarning
				}
				for i := range subResp.Items {
					subResp.Items[i].AuthenticatedParticipants = []string{sp}
					if subResp.Items[i].ThreadKey == "" {
						subResp.Items[i].ThreadKey = sp
					}
					nextCur = subResp.Items[i].ItemID
				}
				allItems = append(allItems, subResp.Items...)
			}
			if succeeded == 0 && lastErr != nil {
				return ProtocolResponse{}, lastErr
			}
			if len(degraded) > 0 {
				nextCur = req.Cursor
			}
			return ProtocolResponse{
				ProtocolVersion: ProtocolVersionV1,
				OK:              true,
				NextCursor:      nextCur,
				Items:           allItems,
				PartialFailure:  len(degraded) > 0,
				DegradedScopes:  degraded,
			}, nil
		}
		// read_quarantined / inspect_thread via CLI get_thread
		if req.Params == nil {
			req.Params = map[string]string{}
		}
		if req.Params["space"] == "" && strings.HasPrefix(req.Params["thread_key"], "spaces/") {
			parts := strings.Split(req.Params["thread_key"], "/")
			if len(parts) >= 2 {
				req.Params["space"] = parts[0] + "/" + parts[1]
			}
		}
		resp, err := evalJSONMapConnector(ctx, vaultDir, rc, req, allowDesktopScope)
		if err != nil {
			return ProtocolResponse{}, err
		}
		sp := req.Params["space"]
		if resp.Thread != nil && sp != "" {
			resp.Thread.AuthenticatedParticipants = []string{sp}
		}
		if resp.Inspection != nil && sp != "" {
			resp.Inspection.AuthenticatedParticipants = []string{sp}
			for _, ni := range resp.Inspection.NewerItems {
				if ownerEmail == "" || !strings.EqualFold(ni.Sender, ownerEmail) {
					resp.Inspection.CounterpartyReplied = true
					resp.Inspection.LatestCounterpartySender = ni.Sender
				}
			}
		}
		return resp, nil
	}

	if req.Op == "poll" {
		return ProtocolResponse{}, &ProtocolError{Code: "permanent", Message: "gchat account has no configured poll transport"}
	}
	return ProtocolResponse{ProtocolVersion: ProtocolVersionV1, OK: true}, nil
}

// --- Built-in GCalendar Driver (Low-Sensitivity FreeBusy + Brief Summary + Quarantined Event Read) ---

type gcalEventsCacheEntry struct {
	items     []NormalizedItem
	expiresAt time.Time
}

var (
	gcalEventsCacheMu sync.Mutex
	gcalEventsCache   = make(map[string]gcalEventsCacheEntry)
)

func gcalHasDedicatedReadVerb(rc ResolvedConnector) bool {
	if rc.Manifest.Transport.CLI == nil {
		return false
	}
	for _, v := range []string{"read_quarantined", "get_thread", "get", "read"} {
		if tmpl, ok := rc.Manifest.Transport.CLI.Verbs[v]; ok && len(tmpl) > 0 {
			return true
		}
	}
	return false
}

func buildGCalQuarantinedThread(connID, account, wantKey string, events []NormalizedItem) ProtocolResponse {
	qt := &QuarantinedThread{
		Connector: connID,
		Account:   account,
		ThreadKey: wantKey,
	}
	var matched []NormalizedItem
	for _, it := range events {
		if wantKey != "" && it.ItemID != wantKey && it.ThreadKey != wantKey {
			continue
		}
		matched = append(matched, it)
		qt.HeadItemID = it.ItemID
		if qt.SubjectOrRoom == "" && it.SubjectOrRoom != "" {
			qt.SubjectOrRoom = it.SubjectOrRoom
		}
		body := strings.TrimSpace(it.Body)
		if body == "" {
			if it.SubjectOrRoom != "" && it.Timestamp != "" {
				body = fmt.Sprintf("%s (start: %s)", it.SubjectOrRoom, it.Timestamp)
			} else if it.SubjectOrRoom != "" {
				body = it.SubjectOrRoom
			}
		}
		if it.Permalink != "" && !strings.Contains(body, it.Permalink) {
			if body != "" {
				body += "\nLink: " + it.Permalink
			} else {
				body = "Link: " + it.Permalink
			}
		}
		qt.Messages = append(qt.Messages, QuarantinedMessage{
			ItemID:        it.ItemID,
			Sender:        it.Sender,
			Timestamp:     it.Timestamp,
			Body:          body,
			BodyTruncated: it.BodyTruncated,
		})
		if it.Sender != "" {
			qt.AuthenticatedParticipants = append(qt.AuthenticatedParticipants, it.Sender)
		}
	}
	return ProtocolResponse{
		ProtocolVersion: ProtocolVersionV1,
		OK:              true,
		Items:           matched,
		Thread:          qt,
	}
}

func evalBuiltinGCalendar(ctx context.Context, vaultDir string, rc ResolvedConnector, alias string, _ AccountInstance, req ProtocolRequest, allowDesktopScope bool) (ProtocolResponse, error) {
	if req.Op == "brief" {
		if req.Params == nil {
			req.Params = map[string]string{}
		}
		now := time.Now().UTC()
		if strings.TrimSpace(req.Params["start"]) == "" {
			req.Params["start"] = now.Format(time.RFC3339)
		}
		if strings.TrimSpace(req.Params["end"]) == "" {
			req.Params["end"] = now.Add(24 * time.Hour).Format(time.RFC3339)
		}
	}
	mockFile := filepath.Join(vaultDir, "memory", "gcalendar", "mock.json")
	if envMock := strings.TrimSpace(os.Getenv("HQ_GCAL_MOCK_DIR")); envMock != "" {
		mockFile = filepath.Join(envMock, "mock.json")
	}
	if b, err := os.ReadFile(mockFile); err == nil {
		var mockObj struct {
			Busy   []map[string]interface{} `json:"busy"`
			Events []NormalizedItem         `json:"events"`
		}
		_ = json.Unmarshal(b, &mockObj)
		if req.Op == "query" {
			qName := ""
			if req.Params != nil {
				qName = strings.ToLower(strings.TrimSpace(req.Params["query_name"]))
			}
			if qName != "" && qName != "freebusy" {
				var rawDoc map[string]interface{}
				_ = json.Unmarshal(b, &rawDoc)
				qData := map[string]interface{}{}
				if rawItems, ok := rawDoc["items"]; ok {
					qData["items"] = rawItems
				}
				if rawEvents, ok := rawDoc["events"]; ok {
					qData["events"] = rawEvents
				}
				return ProtocolResponse{
					ProtocolVersion: ProtocolVersionV1,
					OK:              true,
					QueryData:       qData,
				}, nil
			}
			// Enforce strict start/end projection inside busy[] slots so titles/attendees never leak under taint.
			cleanBusy := make([]map[string]interface{}, 0, len(mockObj.Busy))
			for _, slot := range mockObj.Busy {
				entry := map[string]interface{}{}
				if s, ok := slot["start"]; ok {
					entry["start"] = s
				}
				if e, ok := slot["end"]; ok {
					entry["end"] = e
				}
				cleanBusy = append(cleanBusy, entry)
			}
			return ProtocolResponse{
				ProtocolVersion: ProtocolVersionV1,
				OK:              true,
				QueryData: map[string]interface{}{
					"start": req.Params["start"],
					"end":   req.Params["end"],
					"busy":  cleanBusy,
				},
			}, nil
		}
		if req.Op == "read_quarantined" {
			wantKey := ""
			if req.Params != nil {
				wantKey = strings.TrimSpace(req.Params["thread_key"])
			}
			return buildGCalQuarantinedThread(rc.ID, alias, wantKey, mockObj.Events), nil
		}
		return ProtocolResponse{
			ProtocolVersion: ProtocolVersionV1,
			OK:              true,
			Items:           mockObj.Events,
		}, nil
	}

	// Fallback for `hq watch read --connector=gcalendar` when manifest only declares `events` / `list`:
	// fetch the bounded schedule window via `Op: "brief"` (cached 15s for multi-item batch reads) and filter by event ID.
	if req.Op == "read_quarantined" && !gcalHasDedicatedReadVerb(rc) {
		wantKey := ""
		customWindow := false
		startStr := ""
		endStr := ""
		if req.Params != nil {
			wantKey = strings.TrimSpace(req.Params["thread_key"])
			startStr = strings.TrimSpace(req.Params["start"])
			endStr = strings.TrimSpace(req.Params["end"])
		}
		nowUTC := time.Now().UTC().Truncate(time.Minute)
		if startStr == "" && endStr == "" {
			startStr = nowUTC.Add(-24 * time.Hour).Format(time.RFC3339)
			endStr = nowUTC.Add(48 * time.Hour).Format(time.RFC3339)
		} else {
			customWindow = true
		}

		cacheKey := filepath.Clean(vaultDir) + "\x00" + rc.FQID + "\x00" + alias + "\x00" + rc.SHA256
		if !customWindow {
			gcalEventsCacheMu.Lock()
			if cached, ok := gcalEventsCache[cacheKey]; ok && time.Now().Before(cached.expiresAt) {
				items := append([]NormalizedItem(nil), cached.items...)
				gcalEventsCacheMu.Unlock()
				return buildGCalQuarantinedThread(rc.ID, alias, wantKey, items), nil
			}
			gcalEventsCacheMu.Unlock()
		}

		listReq := ProtocolRequest{
			ProtocolVersion: ProtocolVersionV1,
			Op:              "brief",
			Connector:       req.Connector,
			Account:         alias,
			MaxItems:        100,
			Params: map[string]string{
				"start": startStr,
				"end":   endStr,
			},
		}
		listResp, err := evalJSONMapConnector(ctx, vaultDir, rc, listReq, allowDesktopScope)
		if err != nil {
			return ProtocolResponse{}, err
		}
		if !customWindow {
			gcalEventsCacheMu.Lock()
			gcalEventsCache[cacheKey] = gcalEventsCacheEntry{
				items:     append([]NormalizedItem(nil), listResp.Items...),
				expiresAt: time.Now().Add(15 * time.Second),
			}
			gcalEventsCacheMu.Unlock()
		}
		return buildGCalQuarantinedThread(rc.ID, alias, wantKey, listResp.Items), nil
	}

	resp, err := evalJSONMapConnector(ctx, vaultDir, rc, req, allowDesktopScope)
	if err != nil {
		return ProtocolResponse{}, err
	}
	if req.Op == "query" && resp.QueryData != nil {
		qName := ""
		if req.Params != nil {
			qName = strings.ToLower(strings.TrimSpace(req.Params["query_name"]))
		}
		if qName == "" || qName == "freebusy" {
			resp.QueryData = normalizeGCalFreeBusyQueryData(resp.QueryData, req.Params)
		}
	}
	return resp, nil
}

// normalizeGCalFreeBusyQueryData maps Google Calendar CLI `readonly freebusy --json` output
// (`{"timeMin":...,"timeMax":...,"calendars":{"primary":{"busy":[{"start":...,"end":...}]}}}`)
// into strict top-level `{start, end, busy}` slots so `project_fields: ["start","end","busy"]`
// never drops calendar intervals or leaks titles/attendees under taint.
func normalizeGCalFreeBusyQueryData(raw map[string]interface{}, params map[string]string) map[string]interface{} {
	if raw == nil {
		return nil
	}
	startVal := strings.TrimSpace(StringifyJSONValue(raw["start"]))
	if startVal == "" {
		startVal = strings.TrimSpace(StringifyJSONValue(raw["timeMin"]))
	}
	if startVal == "" && params != nil {
		startVal = strings.TrimSpace(params["start"])
	}
	endVal := strings.TrimSpace(StringifyJSONValue(raw["end"]))
	if endVal == "" {
		endVal = strings.TrimSpace(StringifyJSONValue(raw["timeMax"]))
	}
	if endVal == "" && params != nil {
		endVal = strings.TrimSpace(params["end"])
	}
	cleanBusy := make([]map[string]interface{}, 0)
	appendSlots := func(v interface{}) {
		arr, ok := v.([]interface{})
		if !ok {
			return
		}
		for _, elem := range arr {
			m, ok := elem.(map[string]interface{})
			if !ok {
				continue
			}
			entry := map[string]interface{}{}
			if s := strings.TrimSpace(StringifyJSONValue(m["start"])); s != "" {
				entry["start"] = s
			}
			if e := strings.TrimSpace(StringifyJSONValue(m["end"])); e != "" {
				entry["end"] = e
			}
			if len(entry) == 2 {
				cleanBusy = append(cleanBusy, entry)
			}
		}
	}
	appendSlots(raw["busy"])
	if cals, ok := raw["calendars"].(map[string]interface{}); ok {
		keys := make([]string, 0, len(cals))
		for k := range cals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if calObj, ok := cals[k].(map[string]interface{}); ok {
				appendSlots(calObj["busy"])
			}
		}
	}
	return map[string]interface{}{
		"start": startVal,
		"end":   endVal,
		"busy":  cleanBusy,
	}
}

// --- High-Level Typed Wrappers ---

// Poll executes a single page poll against connector `connID` (`account`).
func Poll(ctx context.Context, vaultDir, connID, account, cursor, pageToken string, maxItems int, allowDesktopScope bool) (ProtocolResponse, error) {
	return PollWithParams(ctx, vaultDir, connID, account, cursor, pageToken, maxItems, nil, allowDesktopScope)
}

// PollWithParams executes a single page poll against connector `connID` (`account`) with optional
// extra protocol parameters (such as `view` for multi-view polling or `space` for chat rooms).
func PollWithParams(ctx context.Context, vaultDir, connID, account, cursor, pageToken string, maxItems int, params map[string]string, allowDesktopScope bool) (ProtocolResponse, error) {
	return Execute(ctx, vaultDir, ProtocolRequest{
		ProtocolVersion: ProtocolVersionV1,
		Op:              "poll",
		Connector:       connID,
		Account:         account,
		Cursor:          cursor,
		PageToken:       pageToken,
		MaxItems:        maxItems,
		Params:          params,
	}, allowDesktopScope)
}

// ListOutbound invokes a connector's optional `list_outbound` verb to fetch owner-authored activity signals.
func ListOutbound(ctx context.Context, vaultDir, connID, account string, maxItems int, allowDesktopScope bool) (ProtocolResponse, error) {
	rc, err := Resolve(vaultDir, connID)
	if err != nil {
		return ProtocolResponse{}, err
	}
	verb := "list_outbound"
	if rc.Manifest.Capabilities.OutboundSignals != nil && strings.TrimSpace(rc.Manifest.Capabilities.OutboundSignals.Verb) != "" {
		verb = strings.TrimSpace(rc.Manifest.Capabilities.OutboundSignals.Verb)
	}
	if rc.Manifest.Transport.CLI == nil {
		return ProtocolResponse{ProtocolVersion: ProtocolVersionV1, OK: true}, nil
	}
	if _, ok := rc.Manifest.Transport.CLI.Verbs[verb]; !ok {
		return ProtocolResponse{ProtocolVersion: ProtocolVersionV1, OK: true}, nil
	}
	return evalJSONMapConnector(ctx, vaultDir, rc, ProtocolRequest{
		ProtocolVersion: ProtocolVersionV1,
		Op:              verb,
		Connector:       connID,
		Account:         account,
		MaxItems:        maxItems,
	}, allowDesktopScope)
}

// InspectThread inspects `threadKey` for items newer than `afterItemID` and returns authenticated participants.
func InspectThread(ctx context.Context, vaultDir, connID, account, threadKey, afterItemID string, allowDesktopScope bool) (ThreadInspection, error) {
	resp, err := Execute(ctx, vaultDir, ProtocolRequest{
		ProtocolVersion: ProtocolVersionV1,
		Op:              "inspect_thread",
		Connector:       connID,
		Account:         account,
		Params: map[string]string{
			"thread_key":    threadKey,
			"after_item_id": afterItemID,
		},
	}, allowDesktopScope)
	if err != nil {
		return ThreadInspection{}, err
	}
	if resp.Inspection == nil {
		return ThreadInspection{ThreadKey: threadKey}, nil
	}
	return *resp.Inspection, nil
}

// ReadQuarantined fetches the normalized `QuarantinedThread` for `threadKey` (caller must persist taint BEFORE rendering!).
func ReadQuarantined(ctx context.Context, vaultDir, connID, account, threadKey string, allowDesktopScope bool) (QuarantinedThread, error) {
	resp, err := Execute(ctx, vaultDir, ProtocolRequest{
		ProtocolVersion: ProtocolVersionV1,
		Op:              "read_quarantined",
		Connector:       connID,
		Account:         account,
		Params: map[string]string{
			"thread_key": threadKey,
		},
	}, allowDesktopScope)
	if err != nil {
		return QuarantinedThread{}, err
	}
	if resp.Thread == nil {
		return QuarantinedThread{Connector: connID, Account: account, ThreadKey: threadKey}, nil
	}
	return *resp.Thread, nil
}

// QueryContext executes a named connector query (`hq watch query`), enforcing `sensitivity == "low"`
// and `project_fields` projection whenever `callerTainted == true`.
func QueryContext(ctx context.Context, vaultDir, connID, account, queryName string, params map[string]string, callerTainted, allowDesktopScope bool) (map[string]interface{}, error) {
	rc, err := Resolve(vaultDir, connID)
	if err != nil {
		return nil, err
	}
	qSpec, ok := rc.Manifest.Queries[strings.TrimSpace(queryName)]
	if !ok {
		return nil, fmt.Errorf("connector %q does not declare query %q", connID, queryName)
	}
	sens := strings.ToLower(strings.TrimSpace(qSpec.Sensitivity))
	if sens == "" {
		sens = "high" // fail-closed default
	}
	if callerTainted && sens != "low" {
		return nil, fmt.Errorf("quarantined session blocked from invoking %s query %q (sensitivity=%s; only sensitivity=\"low\" is permitted)", connID, queryName, sens)
	}
	filteredParams := map[string]string{"query_name": queryName}
	if len(qSpec.AllowedParams) > 0 {
		allowP := make(map[string]bool, len(qSpec.AllowedParams))
		for _, ap := range qSpec.AllowedParams {
			allowP[ap] = true
		}
		for k, v := range params {
			if !allowP[k] {
				return nil, fmt.Errorf("parameter %q is not in allowed_params for query %s.%s", k, connID, queryName)
			}
			filteredParams[k] = v
		}
	} else {
		for k, v := range params {
			filteredParams[k] = v
		}
	}
	resp, err := Execute(ctx, vaultDir, ProtocolRequest{
		ProtocolVersion: ProtocolVersionV1,
		Op:              "query",
		Connector:       connID,
		Account:         account,
		Params:          filteredParams,
	}, allowDesktopScope)
	if err != nil {
		return nil, err
	}
	data := resp.QueryData
	if data == nil {
		data = map[string]interface{}{}
	}
	if len(qSpec.ItemProjectFields) > 0 || strings.TrimSpace(qSpec.ItemsPointer) != "" {
		rawItems := extractQueryItemsSlice(data, qSpec.ItemsPointer)
		projectedItems := rawItems
		if len(qSpec.ItemProjectFields) > 0 {
			projectedItems = projectQueryItems(rawItems, qSpec.ItemProjectFields)
		}
		out := make(map[string]interface{}, len(qSpec.ProjectFields)+1)
		for _, f := range qSpec.ProjectFields {
			if f == "items" {
				continue
			}
			if val, exists := data[f]; exists {
				out[f] = val
			}
		}
		out["items"] = projectedItems
		return out, nil
	}
	if len(qSpec.ProjectFields) > 0 {
		projected := make(map[string]interface{}, len(qSpec.ProjectFields))
		for _, f := range qSpec.ProjectFields {
			if val, exists := data[f]; exists {
				projected[f] = val
			}
		}
		return projected, nil
	}
	return data, nil
}

func extractQueryItemsSlice(data map[string]interface{}, ptr string) []interface{} {
	if p := strings.TrimSpace(ptr); p != "" {
		if v, ok := EvalJSONPointer(data, p); ok {
			if arr, isArr := v.([]interface{}); isArr {
				return arr
			}
		}
	}
	for _, key := range []string{"items", "events"} {
		if arr, ok := data[key].([]interface{}); ok {
			return arr
		}
	}
	return []interface{}{}
}

func projectQueryItems(rawItems []interface{}, fields []string) []interface{} {
	topFields := make([]string, 0, len(fields))
	topSeen := make(map[string]bool)
	nested := make(map[string][]string)
	for _, rawF := range fields {
		f := strings.TrimSpace(rawF)
		if f == "" {
			continue
		}
		if parent, child, ok := strings.Cut(f, "."); ok {
			parent = strings.TrimSpace(parent)
			child = strings.TrimSpace(child)
			if parent != "" && child != "" {
				nested[parent] = append(nested[parent], child)
			}
			continue
		}
		if !topSeen[f] {
			topSeen[f] = true
			topFields = append(topFields, f)
		}
	}
	out := make([]interface{}, 0, len(rawItems))
	for _, elem := range rawItems {
		m, ok := elem.(map[string]interface{})
		if !ok {
			continue
		}
		proj := make(map[string]interface{}, len(topFields)+len(nested))
		for _, f := range topFields {
			if v, exists := m[f]; exists {
				proj[f] = v
			}
		}
		for parent, children := range nested {
			if topSeen[parent] {
				continue
			}
			pv, exists := m[parent]
			if !exists || pv == nil {
				continue
			}
			switch sub := pv.(type) {
			case map[string]interface{}:
				pm := make(map[string]interface{}, len(children))
				for _, c := range children {
					if cv, cOK := sub[c]; cOK {
						pm[c] = cv
					}
				}
				if len(pm) > 0 {
					proj[parent] = pm
				}
			case []interface{}:
				pa := make([]interface{}, 0, len(sub))
				for _, se := range sub {
					switch sm := se.(type) {
					case map[string]interface{}:
						pm := make(map[string]interface{}, len(children))
						for _, c := range children {
							if cv, cOK := sm[c]; cOK {
								pm[c] = cv
							}
						}
						if len(pm) > 0 {
							pa = append(pa, pm)
						}
					case string:
						if strings.TrimSpace(sm) != "" {
							pa = append(pa, sm)
						}
					}
				}
				if len(pa) > 0 {
					proj[parent] = pa
				}
			}
		}
		out = append(out, proj)
	}
	return out
}

// ApplyOfferPayload executes an approved `OfferApplyEnvelope` piped via `/dev/fd/3` at `hq approve` time.
func ApplyOfferPayload(ctx context.Context, vaultDir string, rawEnvelope []byte, allowDesktopScope bool) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(rawEnvelope))
	dec.DisallowUnknownFields()
	var env OfferApplyEnvelope
	if err := dec.Decode(&env); err != nil {
		return "", fmt.Errorf("invalid offer payload JSON: %w", err)
	}
	rc, err := Resolve(vaultDir, env.Connector)
	if err != nil {
		return "", err
	}
	// Deterministic mock execution path for hermetic E2E tests
	if hasConnectorMock(vaultDir, rc.ID) {
		mockSub := filepath.Join(vaultDir, "memory", rc.ID, "mock")
		if rc.ID == "gmail" && os.Getenv("HQ_GMAIL_MOCK_DIR") != "" {
			mockSub = os.Getenv("HQ_GMAIL_MOCK_DIR")
		} else if rc.ID == "gchat" && os.Getenv("HQ_GCHAT_MOCK_DIR") != "" {
			mockSub = os.Getenv("HQ_GCHAT_MOCK_DIR")
		}
		_ = os.MkdirAll(mockSub, 0o700)
		appliedPath := filepath.Join(mockSub, fmt.Sprintf("applied-offer-%d.json", time.Now().UnixNano()))
		_ = os.WriteFile(appliedPath, rawEnvelope, 0o600)
		return fmt.Sprintf("Applied %s:%s offer (%s) on thread %s", rc.ID, env.Account, env.Action, env.ThreadKey), nil
	}

	verb := strings.TrimSpace(env.Verb)
	if verb == "" {
		if oa, ok := rc.Manifest.Capabilities.Offers[env.Action]; ok && oa.Verb != "" {
			verb = oa.Verb
		} else {
			verb = env.Action
		}
	}
	params := make(map[string]string, len(env.Params)+1)
	for k, v := range env.Params {
		params[k] = v
	}
	if env.ThreadKey != "" && params["thread_key"] == "" {
		params["thread_key"] = env.ThreadKey
	}
	routedVerb, resolvedParams, prefixedKeys, routeErr := resolveCLIVerbAndParams(rc.Manifest.Transport.CLI, "offer:"+env.Action, verb, params)
	if routeErr != nil {
		return "", routeErr
	}
	stdout, _, err := execResolvedCLIVerbFull(ctx, vaultDir, rc, env.Account, routedVerb, resolvedParams, prefixedKeys, nil, []byte(env.Body), allowDesktopScope)
	if err != nil {
		return "", err
	}
	out := strings.TrimSpace(string(stdout))
	if out == "" {
		out = fmt.Sprintf("Applied %s:%s %s", rc.ID, env.Account, routedVerb)
	}
	return out, nil
}

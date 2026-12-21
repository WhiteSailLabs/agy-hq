package extension

import (
	"crypto/subtle"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	DefaultReadOnlyCLIMaxArgs = 16
	MaxReadOnlyCLIMaxArgs     = 32
	MaxReadOnlyCLIPositionals = 16
)

var (
	reValidReadOnlyFlagName   = regexp.MustCompile(`^--?[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	reValidReadOnlyMCPIdent   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	reBannedReadOnlyMCPServer = regexp.MustCompile(`(?i)(?:chrome|browser|playwright|puppeteer|devtools|shell|terminal|exec)`)
)

// ReadOnlyFlagSpec declares a single positively allowlisted CLI flag and its arity for a Layer B verb.
type ReadOnlyFlagSpec struct {
	Name  string `json:"name"`            // e.g. "--format", "-n"
	Arity string `json:"arity"`           // "bool" | "value"
	Regex string `json:"regex,omitempty"` // optional value regex
}

// ReadOnlyCLIVerbSpec declares a pack-provided read-only CLI verb brokered by the unsandboxed daemon (RFC-0041 §2.3).
type ReadOnlyCLIVerbSpec struct {
	ID                     string             `json:"id"`
	Binary                 string             `json:"binary"`
	PrefixArgv             []string           `json:"prefix_argv,omitempty"`
	AllowedFlags           []ReadOnlyFlagSpec `json:"allowed_flags,omitempty"`
	PositionalRegex        string             `json:"positional_regex,omitempty"`
	MaxPositionals         int                `json:"max_positionals,omitempty"`
	AllowURLArgs           bool               `json:"allow_url_args,omitempty"` // default false
	MaxArgs                int                `json:"max_args,omitempty"`       // default 16, max 32
	EnvAllow               []string           `json:"env_allow,omitempty"`
	RequiresDesktopSession bool               `json:"requires_desktop_session,omitempty"` // LintPack REJECTS true!
}

// ReadOnlyMCPToolSpec declares a future opt-in host-side read-only MCP tool (Layer C, v1 = 0).
type ReadOnlyMCPToolSpec struct {
	Server         string   `json:"server"`
	Tool           string   `json:"tool"`
	AllowedArgKeys []string `json:"allowed_arg_keys,omitempty"`
	DenyURLArgs    *bool    `json:"deny_url_args,omitempty"` // fail-closed default true
}

// EffectiveDenyURLArgs returns true unless DenyURLArgs is explicitly set to false.
func (s ReadOnlyMCPToolSpec) EffectiveDenyURLArgs() bool {
	return s.DenyURLArgs == nil || *s.DenyURLArgs
}

// ValidateReadOnlyCLIVerbSpec validates a single components.read_only_cli_verbs entry.
func ValidateReadOnlyCLIVerbSpec(spec ReadOnlyCLIVerbSpec) error {
	id := spec.ID
	if id != strings.TrimSpace(id) || !reValidPackID.MatchString(id) {
		return fmt.Errorf("read_only_cli_verbs invalid id %q (expected lowercase kebab-case)", spec.ID)
	}
	if spec.RequiresDesktopSession {
		return fmt.Errorf("read_only_cli_verbs %q cannot set requires_desktop_session=true (Layer B daemon broker runs without desktop session scope)", id)
	}
	bin := strings.TrimSpace(spec.Binary)
	if bin == "" {
		return fmt.Errorf("read_only_cli_verbs %q requires non-empty binary", id)
	}
	if IsBlockedComponentCommand0(bin) {
		return fmt.Errorf("read_only_cli_verbs %q binary %q cannot be a shell, generic interpreter, or hq itself", id, bin)
	}
	for i, arg := range spec.PrefixArgv {
		if strings.TrimSpace(arg) == "" {
			return fmt.Errorf("read_only_cli_verbs %q prefix_argv[%d] must be non-empty", id, i)
		}
		for _, r := range arg {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("read_only_cli_verbs %q prefix_argv[%d] contains control characters", id, i)
			}
		}
	}
	if spec.MaxArgs < 0 || spec.MaxArgs > MaxReadOnlyCLIMaxArgs {
		return fmt.Errorf("read_only_cli_verbs %q max_args=%d out of range [0, %d]", id, spec.MaxArgs, MaxReadOnlyCLIMaxArgs)
	}
	if spec.MaxPositionals < 0 || spec.MaxPositionals > MaxReadOnlyCLIPositionals {
		return fmt.Errorf("read_only_cli_verbs %q max_positionals=%d out of range [0, %d]", id, spec.MaxPositionals, MaxReadOnlyCLIPositionals)
	}
	if pat := strings.TrimSpace(spec.PositionalRegex); pat != "" {
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("read_only_cli_verbs %q invalid positional_regex %q: %w", id, pat, err)
		}
	}
	seenFlags := make(map[string]bool, len(spec.AllowedFlags))
	for _, f := range spec.AllowedFlags {
		name := f.Name
		if name != strings.TrimSpace(name) || !reValidReadOnlyFlagName.MatchString(name) {
			return fmt.Errorf("read_only_cli_verbs %q invalid allowed_flags name %q", id, f.Name)
		}
		if seenFlags[name] {
			return fmt.Errorf("read_only_cli_verbs %q duplicate allowed_flags entry %q", id, name)
		}
		seenFlags[name] = true
		switch f.Arity {
		case "bool":
			if strings.TrimSpace(f.Regex) != "" {
				return fmt.Errorf("read_only_cli_verbs %q bool flag %q cannot specify regex", id, name)
			}
		case "value":
			if pat := strings.TrimSpace(f.Regex); pat != "" {
				if _, err := regexp.Compile(pat); err != nil {
					return fmt.Errorf("read_only_cli_verbs %q flag %q invalid regex %q: %w", id, name, pat, err)
				}
			}
		default:
			return fmt.Errorf("read_only_cli_verbs %q flag %q invalid arity %q (expected \"bool\" or \"value\")", id, name, f.Arity)
		}
	}
	for _, envKey := range spec.EnvAllow {
		ek := strings.TrimSpace(envKey)
		if !reValidBridgeEnvKey.MatchString(ek) {
			return fmt.Errorf("read_only_cli_verbs %q invalid env_allow entry %q", id, envKey)
		}
		if blockedBridgeEnv[ek] {
			return fmt.Errorf("read_only_cli_verbs %q env_allow cannot expose protected host variable %q", id, ek)
		}
	}
	return nil
}

// ValidateReadOnlyMCPToolSpec validates a single components.read_only_mcp_tools entry.
func ValidateReadOnlyMCPToolSpec(spec ReadOnlyMCPToolSpec) error {
	srv := spec.Server
	if srv == "" || srv != strings.TrimSpace(srv) || !reValidReadOnlyMCPIdent.MatchString(srv) {
		return fmt.Errorf("read_only_mcp_tools invalid server %q", spec.Server)
	}
	if reBannedReadOnlyMCPServer.MatchString(srv) {
		return fmt.Errorf("read_only_mcp_tools server %q is unconditionally banned (browser/devtools/shell/exec)", srv)
	}
	tool := spec.Tool
	if tool == "" || tool != strings.TrimSpace(tool) || !reValidReadOnlyMCPIdent.MatchString(tool) {
		return fmt.Errorf("read_only_mcp_tools invalid tool %q for server %q", spec.Tool, srv)
	}
	seenKeys := make(map[string]bool, len(spec.AllowedArgKeys))
	for _, k := range spec.AllowedArgKeys {
		if k == "" || k != strings.TrimSpace(k) {
			return fmt.Errorf("read_only_mcp_tools %s/%s contains empty or whitespace-padded allowed_arg_key %q", srv, tool, k)
		}
		for _, r := range k {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("read_only_mcp_tools %s/%s allowed_arg_key %q contains control characters", srv, tool, k)
			}
		}
		if seenKeys[k] {
			return fmt.Errorf("read_only_mcp_tools %s/%s duplicate allowed_arg_key %q", srv, tool, k)
		}
		seenKeys[k] = true
	}
	return nil
}

func loadActiveTrustedPacksReadOnly(vaultDir string) ([]DiscoveredPack, VaultState, TrustRegistry) {
	st, err := LoadVaultState(vaultDir)
	if err != nil {
		return nil, VaultState{}, TrustRegistry{}
	}
	reg, regErr := LoadTrustRegistry(vaultDir)
	if regErr != nil {
		return nil, st, TrustRegistry{}
	}
	var out []DiscoveredPack
	for _, packID := range st.OrderedEnabledPacks() {
		act := st.Packs[packID]
		if !act.Enabled || strings.TrimSpace(act.Path) == "" {
			continue
		}
		idxFile := filepath.Join(act.Path, "hq-extension.json")
		if _, vErr := verifyTrustedFileWithRegistry(vaultDir, reg, "pack:"+packID, idxFile, false); vErr != nil {
			continue
		}
		m, mErr := LoadPackManifest(act.Path)
		if mErr != nil || m.ID != packID {
			continue
		}
		out = append(out, DiscoveredPack{
			ID:       m.ID,
			Version:  m.Version,
			Path:     act.Path,
			Enabled:  true,
			Trusted:  true,
			Manifest: m,
		})
	}
	return out, st, reg
}

// ResolveTrustedReadOnlyCLIVerb locates a trust-pinned read-only CLI verb by bare verbID
// or "<packID>/<verbID>", re-validates its manifest spec, verifies its pinned binary via
// ComputeStatCachedSHA256 for <50ms hot-path latency, and returns the immutable exec-cache path.
func ResolveTrustedReadOnlyCLIVerb(vaultDir, verbID string) (spec ReadOnlyCLIVerbSpec, execPath string, packID string, ok bool, err error) {
	vaultDir = strings.TrimSpace(vaultDir)
	verbID = strings.TrimSpace(verbID)
	if vaultDir == "" || verbID == "" {
		return ReadOnlyCLIVerbSpec{}, "", "", false, nil
	}
	packs, st, reg := loadActiveTrustedPacksReadOnly(vaultDir)
	if len(packs) == 0 {
		return ReadOnlyCLIVerbSpec{}, "", "", false, nil
	}

	var matchedPack DiscoveredPack
	var matchedSpec ReadOnlyCLIVerbSpec
	found := false

	if wantPack, wantVerb, hasSlash := strings.Cut(verbID, "/"); hasSlash {
		for _, dp := range packs {
			if dp.ID != wantPack {
				continue
			}
			for _, rv := range dp.Manifest.Components.ReadOnlyCLIVerbs {
				if rv.ID == wantVerb {
					matchedPack = dp
					matchedSpec = rv
					found = true
					break
				}
			}
			if found {
				break
			}
		}
	} else {
		if winner := strings.TrimSpace(st.WinnerOverrides[verbID]); winner != "" {
			for _, dp := range packs {
				if dp.ID != winner {
					continue
				}
				for _, rv := range dp.Manifest.Components.ReadOnlyCLIVerbs {
					if rv.ID == verbID {
						matchedPack = dp
						matchedSpec = rv
						found = true
						break
					}
				}
				if found {
					break
				}
			}
		}
		if !found {
			for _, dp := range packs {
				for _, rv := range dp.Manifest.Components.ReadOnlyCLIVerbs {
					if rv.ID == verbID {
						matchedPack = dp
						matchedSpec = rv
						found = true
						break
					}
				}
				if found {
					break
				}
			}
		}
	}

	if !found {
		return ReadOnlyCLIVerbSpec{}, "", "", false, nil
	}
	if vErr := ValidateReadOnlyCLIVerbSpec(matchedSpec); vErr != nil {
		return ReadOnlyCLIVerbSpec{}, "", matchedPack.ID, false, vErr
	}

	sourceID := "pack:" + matchedPack.ID
	target, hasTarget := reg.Targets[sourceID]
	if !hasTarget {
		return ReadOnlyCLIVerbSpec{}, "", matchedPack.ID, false, fmt.Errorf("%s is not trusted in private/trust.json", sourceID)
	}
	rawBin := strings.TrimSpace(matchedSpec.Binary)
	pin, hasPin := target.Binaries[rawBin]
	if !hasPin {
		for _, cand := range target.Binaries {
			if cand.RawRef == rawBin || cand.ResolvedPath == rawBin {
				pin = cand
				hasPin = true
				break
			}
		}
	}
	if !hasPin || pin.SelfHQ || strings.TrimSpace(pin.ResolvedPath) == "" || strings.TrimSpace(pin.SHA256) == "" {
		return ReadOnlyCLIVerbSpec{}, "", matchedPack.ID, false, fmt.Errorf("read_only_cli_verb %q binary %q is not pinned in private/trust.json", verbID, rawBin)
	}
	if IsBlockedComponentCommand0(pin.ResolvedPath) {
		return ReadOnlyCLIVerbSpec{}, "", matchedPack.ID, false, fmt.Errorf("read_only_cli_verb %q resolved binary %q is blocked", verbID, pin.ResolvedPath)
	}

	// Verify pinned source binary via stat-cached SHA-256 so hot paths stay well below 50ms.
	gotSHA, hErr := ComputeStatCachedSHA256(pin.ResolvedPath)
	if hErr != nil {
		return ReadOnlyCLIVerbSpec{}, "", matchedPack.ID, false, fmt.Errorf("verify read_only_cli_verb %q binary %s: %w", verbID, pin.ResolvedPath, hErr)
	}
	if len(gotSHA) != len(pin.SHA256) || subtle.ConstantTimeCompare([]byte(gotSHA), []byte(pin.SHA256)) != 1 {
		return ReadOnlyCLIVerbSpec{}, "", matchedPack.ID, false, fmt.Errorf("read_only_cli_verb %q binary %s SHA-256 changed since trust ceremony", verbID, pin.ResolvedPath)
	}

	// Fast warm path: if immutable exec-cache binary already exists and matches stat-cached SHA-256, return it immediately.
	baseName := filepath.Base(filepath.Clean(pin.ResolvedPath))
	if baseName == "" || baseName == "." || baseName == ".." {
		baseName = "bin"
	}
	cachedPath := filepath.Join(vaultDir, "private", "exec-cache", pin.SHA256, baseName)
	if cachedSHA, cErr := ComputeStatCachedSHA256(cachedPath); cErr == nil &&
		len(cachedSHA) == len(pin.SHA256) &&
		subtle.ConstantTimeCompare([]byte(cachedSHA), []byte(pin.SHA256)) == 1 {
		return matchedSpec, cachedPath, matchedPack.ID, true, nil
	}

	// Cold cache: materialize into 0500 exec-cache via VerifyTrustedBinaryReadOnly (zero outbox writes).
	stagedPath, vErr := VerifyTrustedBinaryReadOnly(vaultDir, sourceID, rawBin)
	if vErr != nil {
		return ReadOnlyCLIVerbSpec{}, "", matchedPack.ID, false, vErr
	}
	return matchedSpec, stagedPath, matchedPack.ID, true, nil
}

// ReadOnlyVerbSummary describes one available Layer B `hq research` verb for deterministic discovery.
type ReadOnlyVerbSummary struct {
	ID           string   `json:"id"`
	Source       string   `json:"source"` // "builtin" or trusted pack ID
	AllowedFlags []string `json:"allowedFlags,omitempty"`
	HasArgs      bool     `json:"hasPositionals,omitempty"`
	Usage        string   `json:"usage"`
}

// BuiltinReadOnlyCLIVerbs returns a fresh map of the core built-in read-only CLI verbs
// brokered by `hq research` (GitHub PR/Issue inspection for home & OSS workflows).
func BuiltinReadOnlyCLIVerbs() map[string]ReadOnlyCLIVerbSpec {
	return map[string]ReadOnlyCLIVerbSpec{
		"gh-pr-view": {
			ID:         "gh-pr-view",
			Binary:     "gh",
			PrefixArgv: []string{"pr", "view"},
			AllowedFlags: []ReadOnlyFlagSpec{
				{Name: "-R", Arity: "value", Regex: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
				{Name: "--repo", Arity: "value", Regex: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
				{Name: "--json", Arity: "value", Regex: `^[A-Za-z0-9_,]{1,256}$`},
				{Name: "--comments", Arity: "bool"},
			},
			PositionalRegex: `^[1-9][0-9]{0,7}$`,
			MaxPositionals:  1,
			AllowURLArgs:    false,
			MaxArgs:         12,
			EnvAllow:        []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST"},
		},
		"gh-pr-list": {
			ID:         "gh-pr-list",
			Binary:     "gh",
			PrefixArgv: []string{"pr", "list"},
			AllowedFlags: []ReadOnlyFlagSpec{
				{Name: "-R", Arity: "value", Regex: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
				{Name: "--repo", Arity: "value", Regex: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
				{Name: "--state", Arity: "value", Regex: `^(open|closed|merged|all)$`},
				{Name: "--limit", Arity: "value", Regex: `^[1-9][0-9]{0,2}$`},
				{Name: "-L", Arity: "value", Regex: `^[1-9][0-9]{0,2}$`},
				{Name: "--author", Arity: "value", Regex: `^@?[A-Za-z0-9_.-]{1,64}$`},
				{Name: "--assignee", Arity: "value", Regex: `^@?[A-Za-z0-9_.-]{1,64}$`},
				{Name: "--label", Arity: "value", Regex: `^[A-Za-z0-9_.: -]{1,64}$`},
				{Name: "--base", Arity: "value", Regex: `^[A-Za-z0-9_./-]{1,128}$`},
				{Name: "--head", Arity: "value", Regex: `^[A-Za-z0-9_.:/-]{1,128}$`},
				{Name: "--json", Arity: "value", Regex: `^[A-Za-z0-9_,]{1,256}$`},
				{Name: "--draft", Arity: "bool"},
			},
			MaxPositionals: 0,
			AllowURLArgs:   false,
			MaxArgs:        16,
			EnvAllow:       []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST"},
		},
		"gh-issue-view": {
			ID:         "gh-issue-view",
			Binary:     "gh",
			PrefixArgv: []string{"issue", "view"},
			AllowedFlags: []ReadOnlyFlagSpec{
				{Name: "-R", Arity: "value", Regex: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
				{Name: "--repo", Arity: "value", Regex: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
				{Name: "--json", Arity: "value", Regex: `^[A-Za-z0-9_,]{1,256}$`},
				{Name: "--comments", Arity: "bool"},
			},
			PositionalRegex: `^[1-9][0-9]{0,7}$`,
			MaxPositionals:  1,
			AllowURLArgs:    false,
			MaxArgs:         12,
			EnvAllow:        []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST"},
		},
		"gh-issue-list": {
			ID:         "gh-issue-list",
			Binary:     "gh",
			PrefixArgv: []string{"issue", "list"},
			AllowedFlags: []ReadOnlyFlagSpec{
				{Name: "-R", Arity: "value", Regex: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
				{Name: "--repo", Arity: "value", Regex: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
				{Name: "--state", Arity: "value", Regex: `^(open|closed|all)$`},
				{Name: "--limit", Arity: "value", Regex: `^[1-9][0-9]{0,2}$`},
				{Name: "-L", Arity: "value", Regex: `^[1-9][0-9]{0,2}$`},
				{Name: "--author", Arity: "value", Regex: `^@?[A-Za-z0-9_.-]{1,64}$`},
				{Name: "--assignee", Arity: "value", Regex: `^@?[A-Za-z0-9_.-]{1,64}$`},
				{Name: "--label", Arity: "value", Regex: `^[A-Za-z0-9_.: -]{1,64}$`},
				{Name: "--milestone", Arity: "value", Regex: `^[A-Za-z0-9_.: -]{1,64}$`},
				{Name: "--json", Arity: "value", Regex: `^[A-Za-z0-9_,]{1,256}$`},
			},
			MaxPositionals: 0,
			AllowURLArgs:   false,
			MaxArgs:        16,
			EnvAllow:       []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST"},
		},
	}
}

func formatReadOnlyVerbSummary(source string, spec ReadOnlyCLIVerbSpec) ReadOnlyVerbSummary {
	flags := make([]string, 0, len(spec.AllowedFlags))
	for _, f := range spec.AllowedFlags {
		flags = append(flags, f.Name)
	}
	sort.Strings(flags)
	var parts []string
	parts = append(parts, spec.ID)
	var argParts []string
	for i, f := range flags {
		if i >= 4 {
			argParts = append(argParts, "...")
			break
		}
		argParts = append(argParts, "["+f+"]")
	}
	hasPos := spec.MaxPositionals > 0
	if hasPos {
		if spec.MaxPositionals == 1 {
			argParts = append(argParts, "<arg>")
		} else {
			argParts = append(argParts, "<args...>")
		}
	}
	if len(argParts) > 0 {
		parts = append(parts, "--")
		parts = append(parts, argParts...)
	}
	return ReadOnlyVerbSummary{
		ID:           spec.ID,
		Source:       source,
		AllowedFlags: flags,
		HasArgs:      hasPos,
		Usage:        strings.Join(parts, " "),
	}
}

// ListAvailableReadOnlyCLIVerbs returns a deterministic, read-only catalog of all Layer B
// `hq research` verbs available in vaultDir (trusted pack verbs first, then built-in verbs).
// Never exposes binary paths, SHA-256 digests, or private trust metadata.
func ListAvailableReadOnlyCLIVerbs(vaultDir string) []ReadOnlyVerbSummary {
	builtins := BuiltinReadOnlyCLIVerbs()
	seen := make(map[string]bool, len(builtins))

	var packSummaries []ReadOnlyVerbSummary
	if strings.TrimSpace(vaultDir) != "" {
		packs, _, reg := loadActiveTrustedPacksReadOnly(vaultDir)
		for _, dp := range packs {
			sourceID := "pack:" + dp.ID
			target, hasTarget := reg.Targets[sourceID]
			if !hasTarget {
				continue
			}
			for _, rv := range dp.Manifest.Components.ReadOnlyCLIVerbs {
				if ValidateReadOnlyCLIVerbSpec(rv) != nil {
					continue
				}
				if _, isBuiltin := builtins[rv.ID]; isBuiltin || seen[rv.ID] {
					continue
				}
				rawBin := strings.TrimSpace(rv.Binary)
				pin, hasPin := target.Binaries[rawBin]
				if !hasPin {
					for _, cand := range target.Binaries {
						if cand.RawRef == rawBin || cand.ResolvedPath == rawBin {
							pin = cand
							hasPin = true
							break
						}
					}
				}
				if !hasPin || pin.SelfHQ || strings.TrimSpace(pin.ResolvedPath) == "" || strings.TrimSpace(pin.SHA256) == "" {
					continue
				}
				seen[rv.ID] = true
				packSummaries = append(packSummaries, formatReadOnlyVerbSummary(dp.ID, rv))
			}
		}
	}
	sort.Slice(packSummaries, func(i, j int) bool {
		if packSummaries[i].ID != packSummaries[j].ID {
			return packSummaries[i].ID < packSummaries[j].ID
		}
		return packSummaries[i].Source < packSummaries[j].Source
	})

	builtinIDs := make([]string, 0, len(builtins))
	for id := range builtins {
		builtinIDs = append(builtinIDs, id)
	}
	sort.Strings(builtinIDs)
	out := make([]ReadOnlyVerbSummary, 0, len(packSummaries)+len(builtinIDs))
	out = append(out, packSummaries...)
	for _, id := range builtinIDs {
		out = append(out, formatReadOnlyVerbSummary("builtin", builtins[id]))
	}
	return out
}

// MatchTrustedReadOnlyMCPTool checks whether (server, tool) is declared in an enabled,
// trust-verified companion pack's read_only_mcp_tools list and passes all server denylists.
func MatchTrustedReadOnlyMCPTool(vaultDir, server, tool string) (ReadOnlyMCPToolSpec, bool) {
	vaultDir = strings.TrimSpace(vaultDir)
	server = strings.TrimSpace(server)
	tool = strings.TrimSpace(tool)
	if vaultDir == "" || server == "" || tool == "" {
		return ReadOnlyMCPToolSpec{}, false
	}
	if reBannedReadOnlyMCPServer.MatchString(server) {
		return ReadOnlyMCPToolSpec{}, false
	}
	packs, _, _ := loadActiveTrustedPacksReadOnly(vaultDir)
	for _, dp := range packs {
		for _, mt := range dp.Manifest.Components.ReadOnlyMCPTools {
			if ValidateReadOnlyMCPToolSpec(mt) != nil {
				continue
			}
			if strings.EqualFold(mt.Server, server) && strings.EqualFold(mt.Tool, tool) {
				return mt, true
			}
		}
	}
	return ReadOnlyMCPToolSpec{}, false
}

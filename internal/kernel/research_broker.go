package kernel

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
)

const (
	// MinVaultSchemaVersionForResearchRPC refuses spooling research payloads into pre-v16 Vaults
	// so SnapshotVault's `git add -A` cannot commit transient RPC envelopes before .gitignore migration.
	MinVaultSchemaVersionForResearchRPC = 16

	ResearchBrokerMaxCallsPerBatch   = 15
	ResearchBrokerMaxInFlightPerConv = 2
	ResearchBrokerHandshakeTimeout   = 2 * time.Second
	ResearchBrokerCallTimeout        = 12 * time.Second
	ResearchBrokerRawCapBytes        = 64 * 1024
	ResearchBrokerDefaultTruncBytes  = 8 * 1024
	ResearchBrokerOrphanMaxAge       = 5 * time.Minute

	// Ergonomic constant aliases matching RFC-0041 / SPEC.md terminology.
	MaxResearchCallsPerBatch    = ResearchBrokerMaxCallsPerBatch
	MaxResearchInFlightPerConv  = ResearchBrokerMaxInFlightPerConv
	ResearchBrokerTimeout       = ResearchBrokerCallTimeout
	ResearchBrokerRawCap        = ResearchBrokerRawCapBytes
	ResearchBrokerDefaultOutCap = ResearchBrokerDefaultTruncBytes

	researchBrokerActivePollInterval = 150 * time.Millisecond
	researchBrokerIdlePollInterval   = 1 * time.Second
	researchBrokerMaxWorkers         = 8
	researchBrokerBudgetIdleTTL      = 2 * time.Hour
	researchRPCMaxEnvelopeBytes      = 64 * 1024
	researchRPCMaxRespBytes          = 256 * 1024
)

// ErrResearchRPCSchemaRequired is returned when the Vault schema version is below v16.
var ErrResearchRPCSchemaRequired = errors.New("vault schema v16 required for research_rpc; run `hq migrate`")

// ResearchRPCRequest is the atomic file-spool envelope written by sandboxed `hq research`
// into `<vault>/private/research_rpc/req/<req_id>.json`.
type ResearchRPCRequest struct {
	ReqID  string   `json:"req_id"`
	ConvID string   `json:"conv_id"`
	VerbID string   `json:"verb_id"`
	Args   []string `json:"args,omitempty"`
	Nonce  string   `json:"nonce"`
}

// ResearchRPCResponse is the atomic file-spool reply written by `hq daemon`
// into `<vault>/private/research_rpc/resp/<req_id>.json`.
type ResearchRPCResponse struct {
	ReqID     string `json:"req_id"`
	ConvID    string `json:"conv_id"`
	Nonce     string `json:"nonce"`
	OK        bool   `json:"ok"`
	ErrorCode string `json:"error_code,omitempty"`
	Error     string `json:"error,omitempty"`
	Output    string `json:"output,omitempty"` // already nonce-fenced & truncated
}

var (
	reValidResearchReqID  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{3,79}$`)
	reResearchURLScheme   = regexp.MustCompile(`(?i)(?:https?|ftp|file|ssh|git|ws|wss|data|gopher|ldap)://`)
	reResearchAnyScheme   = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://|^(?:http|https|ftp|file|data|gopher|javascript|ssh|git|ws|wss|ldap):`)
	reResearchRepoSlug    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	reConnectorRepoQuery  = regexp.MustCompile(`(?i)\brepo:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`)
	reConnectorOrgQuery   = regexp.MustCompile(`(?i)\borg:([A-Za-z0-9_.-]+)`)
	reResearchFenceMarker = regexp.MustCompile(`(?i)<<<(?:END_)?HQ_UNTRUSTED_(?:RESEARCH_)?NONCE_`)

	researchCGNATPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	researchThisHostPrefix = netip.MustParsePrefix("0.0.0.0/8")
	researchReservedPrefix = netip.MustParsePrefix("240.0.0.0/4")

	unconditionallyBannedResearchFlags = map[string]bool{
		"-o":           true,
		"--output":     true,
		"--out":        true,
		"--write":      true,
		"--save":       true,
		"--export":     true,
		"--config":     true,
		"--creds":      true,
		"--token-file": true,
		"--netrc":      true,
	}

	researchProtectedRelFragments = []string{
		"local/private",
		"private/research_rpc",
		"private/watch_stage",
		"private/taint",
		"private/trust.json",
		".git/config",
		"id_rsa",
		"id_ed25519",
		".netrc",
		".git-credentials",
	}

	researchHostCredEntries = []string{
		".ssh",
		".aws",
		".gnupg",
		".kube",
		".config",
		".gemini",
		".docker",
		".netrc",
		".git-credentials",
		".npmrc",
		".pypirc",
	}

	builtinGHResearchVerbs = map[string]extension.ReadOnlyCLIVerbSpec{
		"gh-pr-view": {
			ID:         "gh-pr-view",
			Binary:     "gh",
			PrefixArgv: []string{"pr", "view"},
			AllowedFlags: []extension.ReadOnlyFlagSpec{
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
			AllowedFlags: []extension.ReadOnlyFlagSpec{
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
			AllowedFlags: []extension.ReadOnlyFlagSpec{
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
			AllowedFlags: []extension.ReadOnlyFlagSpec{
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
)

// Test seams (referenced directly in production code paths; swapped in package-level unit tests).
var (
	researchExecRunner       = runResearchSubprocess
	researchHandshakeTimeout = ResearchBrokerHandshakeTimeout
	researchCallTimeout      = ResearchBrokerCallTimeout
	researchSpoolPollCadence = 25 * time.Millisecond
)

type researchConvBudget struct {
	calls    int
	inFlight int
	lastUsed time.Time
}

type researchBrokerState struct {
	mu           sync.Mutex
	byConv       map[string]*researchConvBudget
	lastOrphanGC time.Time
}

var (
	researchBrokerStatesMu sync.Mutex
	researchBrokerStates   = make(map[string]*researchBrokerState)
)

func getResearchBrokerState(vaultDir string) *researchBrokerState {
	key := filepath.Clean(vaultDir)
	researchBrokerStatesMu.Lock()
	defer researchBrokerStatesMu.Unlock()
	if st, ok := researchBrokerStates[key]; ok {
		return st
	}
	if len(researchBrokerStates) >= 64 {
		for k := range researchBrokerStates {
			delete(researchBrokerStates, k)
			break
		}
	}
	st := &researchBrokerState{
		byConv: make(map[string]*researchConvBudget),
	}
	researchBrokerStates[key] = st
	return st
}

// ResearchRPCRoot returns `<vault>/private/research_rpc`.
func ResearchRPCRoot(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "research_rpc")
}

func researchRPCSubDir(vaultDir, sub string) string {
	return filepath.Join(ResearchRPCRoot(vaultDir), sub)
}

func checkVaultSchemaForResearchRPC(vaultDir string) error {
	if strings.TrimSpace(vaultDir) == "" {
		return errors.New("vaultDir is required")
	}
	parseVersion := func(raw []byte) (int, bool) {
		var st struct {
			Version       int `json:"version"`
			SchemaVersion int `json:"schema_version"`
		}
		if json.Unmarshal(raw, &st) != nil {
			return 0, false
		}
		v := st.Version
		if st.SchemaVersion > v {
			v = st.SchemaVersion
		}
		return v, true
	}

	// Authoritative Vault schema state is persisted at `<vault>/memory/schema_version.json`
	// (checked directly with stdlib JSON to avoid any import cycle with internal/vault).
	schemaPath := filepath.Join(vaultDir, "memory", "schema_version.json")
	if raw, err := os.ReadFile(schemaPath); err == nil {
		v, ok := parseVersion(raw)
		if !ok || v < MinVaultSchemaVersionForResearchRPC {
			return fmt.Errorf("%w (current: v%d)", ErrResearchRPCSchemaRequired, v)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%w: %v", ErrResearchRPCSchemaRequired, err)
	}

	// Fallback check for `<vault>/vault_meta.json` if present.
	metaPath := filepath.Join(vaultDir, "vault_meta.json")
	if raw, err := os.ReadFile(metaPath); err == nil {
		v, ok := parseVersion(raw)
		if !ok || v < MinVaultSchemaVersionForResearchRPC {
			return fmt.Errorf("%w (current: v%d)", ErrResearchRPCSchemaRequired, v)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%w: %v", ErrResearchRPCSchemaRequired, err)
	}

	// Refuse writing unignored payloads into a live git Vault whose schema was never migrated.
	if _, gErr := os.Stat(filepath.Join(vaultDir, ".git")); gErr == nil {
		if _, giErr := os.Stat(filepath.Join(ResearchRPCRoot(vaultDir), ".gitignore")); os.IsNotExist(giErr) {
			return fmt.Errorf("%w (unmigrated git vault)", ErrResearchRPCSchemaRequired)
		}
	}
	return nil
}

func checkResearchDirNotSymlinkIfExists(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("research_rpc: refusing symlink or non-directory %s", path)
	}
	return nil
}

func ensureResearchRPCDirs(vaultDir string) error {
	if strings.TrimSpace(vaultDir) == "" {
		return errors.New("vaultDir is required")
	}
	privDir := filepath.Join(vaultDir, "private")
	rootDir := ResearchRPCRoot(vaultDir)
	reqDir := researchRPCSubDir(vaultDir, "req")
	inFlightDir := researchRPCSubDir(vaultDir, "inflight")
	respDir := researchRPCSubDir(vaultDir, "resp")

	for _, d := range []string{privDir, rootDir, reqDir, inFlightDir, respDir} {
		if err := checkResearchDirNotSymlinkIfExists(d); err != nil {
			return err
		}
	}
	for _, d := range []string{privDir, rootDir, reqDir, inFlightDir, respDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	giPath := filepath.Join(rootDir, ".gitignore")
	if fi, err := os.Lstat(giPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("research_rpc: refusing non-regular .gitignore at %s", giPath)
		}
	} else if os.IsNotExist(err) {
		if err := store.WriteAtomic(giPath, []byte("*\n"), 0o600); err != nil {
			return err
		}
	} else {
		return err
	}
	for _, sub := range []string{"req", "inflight", "resp"} {
		if _, err := verifyResearchSubdirAncestry(vaultDir, sub); err != nil {
			return err
		}
	}
	return nil
}

func verifyResearchSubdirAncestry(vaultDir, sub string) (string, error) {
	privDir := filepath.Join(vaultDir, "private")
	rootDir := ResearchRPCRoot(vaultDir)
	subDir := filepath.Join(rootDir, sub)
	for _, d := range []string{privDir, rootDir, subDir} {
		fi, err := os.Lstat(d)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", fmt.Errorf("research_rpc: symlink or non-directory ancestor %s", d)
		}
	}
	canonRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return "", err
	}
	canonSub, err := filepath.EvalSymlinks(subDir)
	if err != nil {
		return "", err
	}
	if canonSub != filepath.Join(canonRoot, sub) {
		return "", fmt.Errorf("research_rpc: subdir escaped root (%s)", canonSub)
	}
	return canonSub, nil
}

func writeResearchJSONAtomic(vaultDir, sub, finalName string, payload any) error {
	canonSub, err := verifyResearchSubdirAncestry(vaultDir, sub)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(canonSub, ".tmp-"+strings.TrimSuffix(finalName, ".json"))
	finalPath := filepath.Join(canonSub, finalName)
	if fi, lErr := os.Lstat(finalPath); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("research_rpc: refusing symlink target %s", finalPath)
	}

	f, err := store.OpenCreateExclNoFollow(tmpPath, 0o600)
	if err != nil {
		return err
	}
	if _, wErr := f.Write(append(raw, '\n')); wErr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return wErr
	}
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return sErr
	}
	if cErr := f.Close(); cErr != nil {
		_ = os.Remove(tmpPath)
		return cErr
	}
	if rErr := os.Rename(tmpPath, finalPath); rErr != nil {
		_ = os.Remove(tmpPath)
		return rErr
	}
	if df, dErr := os.Open(canonSub); dErr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func readResearchJSONSafe(vaultDir, sub, targetPath string, maxBytes int64, dst any) error {
	canonSub, err := verifyResearchSubdirAncestry(vaultDir, sub)
	if err != nil {
		return err
	}
	cleanTarget := filepath.Clean(targetPath)
	if filepath.Dir(cleanTarget) != filepath.Clean(researchRPCSubDir(vaultDir, sub)) && filepath.Dir(cleanTarget) != canonSub {
		return fmt.Errorf("research_rpc: target outside spool subdir %s", sub)
	}
	lfi, err := os.Lstat(cleanTarget)
	if err != nil {
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return fmt.Errorf("research_rpc: refusing non-regular or symlink file %s", cleanTarget)
	}
	f, err := store.OpenReadNoFollow(cleanTarget)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !store.VerifyOwnedPrivateFile(fi) {
		return fmt.Errorf("research_rpc: file %s failed private ownership/permission check", cleanTarget)
	}
	if fi.Size() > maxBytes {
		return fmt.Errorf("research_rpc: file %s exceeds %d byte cap", cleanTarget, maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxBytes {
		return fmt.Errorf("research_rpc: file %s exceeds %d byte cap", cleanTarget, maxBytes)
	}
	return json.Unmarshal(raw, dst)
}

// SubmitResearchRequest writes an atomic file-spool request to `<vault>/private/research_rpc/req/`,
// polls `resp/` for the daemon broker's nonce-verified reply, and degrades cleanly to
// `RESEARCH_BROKER_UNAVAILABLE` when `hq daemon` is offline or does not claim the request within 2s.
func SubmitResearchRequest(ctx context.Context, vaultDir, convID, verbID string, args []string) (ResearchRPCResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	convID = strings.TrimSpace(convID)
	verbID = strings.TrimSpace(verbID)
	if strings.TrimSpace(vaultDir) == "" || convID == "" || verbID == "" {
		return ResearchRPCResponse{
			OK:        false,
			ErrorCode: "RESEARCH_INVALID_REQUEST",
			Error:     "vaultDir, convID, and verbID are required",
		}, fmt.Errorf("research broker: vaultDir, convID, and verbID are required")
	}

	if err := checkVaultSchemaForResearchRPC(vaultDir); err != nil {
		return ResearchRPCResponse{
			ConvID:    convID,
			OK:        false,
			ErrorCode: "RESEARCH_SCHEMA_REQUIRED",
			Error:     err.Error(),
		}, err
	}

	reqID := fmt.Sprintf("req-%d-%s", time.Now().UTC().UnixMilli(), store.RandomHex(8))
	nonce := store.RandomHex(16)

	if !IsDaemonActiveFast(vaultDir) {
		return ResearchRPCResponse{
			ReqID:     reqID,
			ConvID:    convID,
			Nonce:     nonce,
			OK:        false,
			ErrorCode: "RESEARCH_BROKER_UNAVAILABLE",
			Error:     "hq daemon is offline; research broker unavailable (proceed using offline Layer A context without BypassSandbox)",
		}, nil
	}

	if err := ensureResearchRPCDirs(vaultDir); err != nil {
		return ResearchRPCResponse{
			ReqID:     reqID,
			ConvID:    convID,
			Nonce:     nonce,
			OK:        false,
			ErrorCode: "RESEARCH_SPOOL_ERROR",
			Error:     err.Error(),
		}, err
	}

	req := ResearchRPCRequest{
		ReqID:  reqID,
		ConvID: convID,
		VerbID: verbID,
		Args:   append([]string(nil), args...),
		Nonce:  nonce,
	}
	if err := writeResearchJSONAtomic(vaultDir, "req", reqID+".json", req); err != nil {
		return ResearchRPCResponse{
			ReqID:     reqID,
			ConvID:    convID,
			Nonce:     nonce,
			OK:        false,
			ErrorCode: "RESEARCH_SPOOL_ERROR",
			Error:     err.Error(),
		}, err
	}

	reqPath := filepath.Join(researchRPCSubDir(vaultDir, "req"), reqID+".json")
	respPath := filepath.Join(researchRPCSubDir(vaultDir, "resp"), reqID+".json")
	started := time.Now()
	handshakeLimit := researchHandshakeTimeout
	totalLimit := researchCallTimeout + 2*time.Second
	if totalLimit <= handshakeLimit {
		totalLimit = handshakeLimit + 2*time.Second
	}
	pollCadence := researchSpoolPollCadence
	if pollCadence <= 0 {
		pollCadence = 25 * time.Millisecond
	}

	ticker := time.NewTicker(pollCadence)
	defer ticker.Stop()

	for {
		if _, lErr := os.Lstat(respPath); lErr == nil {
			var resp ResearchRPCResponse
			rErr := readResearchJSONSafe(vaultDir, "resp", respPath, researchRPCMaxRespBytes, &resp)
			_ = os.Remove(respPath)
			if rErr != nil {
				return ResearchRPCResponse{
					ReqID:     reqID,
					ConvID:    convID,
					Nonce:     nonce,
					OK:        false,
					ErrorCode: "RESEARCH_PROTOCOL_ERROR",
					Error:     rErr.Error(),
				}, rErr
			}
			nonceMatch := len(resp.Nonce) == len(nonce) && subtle.ConstantTimeCompare([]byte(resp.Nonce), []byte(nonce)) == 1
			if resp.ReqID != reqID || resp.ConvID != convID || !nonceMatch {
				mismatchErr := errors.New("research broker response envelope mismatch (req_id/conv_id/nonce)")
				return ResearchRPCResponse{
					ReqID:     reqID,
					ConvID:    convID,
					Nonce:     nonce,
					OK:        false,
					ErrorCode: "RESEARCH_PROTOCOL_ERROR",
					Error:     mismatchErr.Error(),
				}, mismatchErr
			}
			return resp, nil
		}

		elapsed := time.Since(started)
		if !IsDaemonActiveFast(vaultDir) {
			_ = os.Remove(reqPath)
			_ = os.Remove(respPath)
			return ResearchRPCResponse{
				ReqID:     reqID,
				ConvID:    convID,
				Nonce:     nonce,
				OK:        false,
				ErrorCode: "RESEARCH_BROKER_UNAVAILABLE",
				Error:     "hq daemon stopped before completing research request",
			}, nil
		}

		if elapsed >= handshakeLimit {
			if _, reqErr := os.Lstat(reqPath); reqErr == nil {
				_ = os.Remove(reqPath)
				_ = os.Remove(respPath)
				return ResearchRPCResponse{
					ReqID:     reqID,
					ConvID:    convID,
					Nonce:     nonce,
					OK:        false,
					ErrorCode: "RESEARCH_BROKER_UNAVAILABLE",
					Error:     "hq daemon did not claim research request within handshake timeout",
				}, nil
			}
		}

		if elapsed >= totalLimit {
			_ = os.Remove(reqPath)
			return ResearchRPCResponse{
				ReqID:     reqID,
				ConvID:    convID,
				Nonce:     nonce,
				OK:        false,
				ErrorCode: "RESEARCH_BROKER_TIMEOUT",
				Error:     "research broker timed out waiting for response",
			}, nil
		}

		select {
		case <-ctx.Done():
			_ = os.Remove(reqPath)
			return ResearchRPCResponse{
				ReqID:     reqID,
				ConvID:    convID,
				Nonce:     nonce,
				OK:        false,
				ErrorCode: "RESEARCH_BROKER_CANCELED",
				Error:     ctx.Err().Error(),
			}, ctx.Err()
		case <-ticker.C:
		}
	}
}

func hasActiveResearchLease(vaultDir string) bool {
	evs, err := events.List(vaultDir, string(events.StatusLeased), false, 0)
	if err != nil {
		return false
	}
	for _, ev := range evs {
		if ev.ScopeKey == "watch:triage" || strings.HasPrefix(ev.ScopeKey, "research:") {
			return true
		}
		if ev.Metadata != nil && strings.EqualFold(strings.TrimSpace(ev.Metadata["authz_profile"]), taint.ProfileBackgroundReadOnly) {
			return true
		}
	}
	return false
}

func sweepResearchSpoolOrphans(vaultDir string, now time.Time, maxAge time.Duration) int {
	if maxAge <= 0 || strings.TrimSpace(vaultDir) == "" {
		return 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := now.Add(-maxAge)
	removed := 0
	for _, sub := range []string{"req", "inflight", "resp"} {
		canonSub, err := verifyResearchSubdirAncestry(vaultDir, sub)
		if err != nil {
			continue
		}
		entries, err := os.ReadDir(canonSub)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
				continue
			}
			info, iErr := entry.Info()
			if iErr != nil || !info.ModTime().Before(cutoff) {
				continue
			}
			if os.Remove(filepath.Join(canonSub, entry.Name())) == nil {
				removed++
			}
		}
	}
	return removed
}

func claimPendingResearchRequests(vaultDir string) []string {
	reqDir, err := verifyResearchSubdirAncestry(vaultDir, "req")
	if err != nil {
		return nil
	}
	inflightDir, err := verifyResearchSubdirAncestry(vaultDir, "inflight")
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(reqDir)
	if err != nil || len(entries) == 0 {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || !e.Type().IsRegular() {
			continue
		}
		if strings.HasPrefix(name, ".tmp-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	var claimed []string
	for _, name := range names {
		src := filepath.Join(reqDir, name)
		dst := filepath.Join(inflightDir, name)
		if rErr := os.Rename(src, dst); rErr == nil {
			claimed = append(claimed, name)
		}
	}
	return claimed
}

// PollResearchSpoolOnce sweeps expired orphans (every 5m), atomically claims all currently
// queued requests from `req/` into `inflight/`, processes them concurrently (bounded by 8),
// and waits for completion before returning the count of claimed requests.
func PollResearchSpoolOnce(ctx context.Context, vaultDir string, now time.Time) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now()
	}
	if strings.TrimSpace(vaultDir) == "" {
		return 0
	}
	st := getResearchBrokerState(vaultDir)
	st.mu.Lock()
	shouldGC := st.lastOrphanGC.IsZero() || now.Sub(st.lastOrphanGC) >= ResearchBrokerOrphanMaxAge
	if shouldGC {
		st.lastOrphanGC = now
	}
	st.mu.Unlock()
	if shouldGC {
		_ = sweepResearchSpoolOrphans(vaultDir, now, ResearchBrokerOrphanMaxAge)
	}

	claimed := claimPendingResearchRequests(vaultDir)
	if len(claimed) == 0 {
		return 0
	}

	sem := make(chan struct{}, researchBrokerMaxWorkers)
	var wg sync.WaitGroup
	for _, name := range claimed {
		name := name
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			processClaimedResearchRequest(ctx, vaultDir, name, now)
		}()
	}
	wg.Wait()
	return len(claimed)
}

// StartResearchBroker runs the unsandboxed daemon spool poller until ctx is canceled.
// It polls `req/` every 150ms whenever a `watch:triage` or `research:*` lease is active
// (falling back to a 1s idle sweep) and garbage-collects spool orphans every 5 minutes.
func StartResearchBroker(ctx context.Context, vaultDir string) {
	if ctx == nil || strings.TrimSpace(vaultDir) == "" {
		return
	}
	sem := make(chan struct{}, researchBrokerMaxWorkers)
	var wg sync.WaitGroup
	defer wg.Wait()

	lastOrphan := time.Time{}
	for {
		now := time.Now()
		if lastOrphan.IsZero() || now.Sub(lastOrphan) >= ResearchBrokerOrphanMaxAge {
			_ = sweepResearchSpoolOrphans(vaultDir, now, ResearchBrokerOrphanMaxAge)
			lastOrphan = now
		}

		claimed := claimPendingResearchRequests(vaultDir)
		for _, name := range claimed {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			name := name
			reqNow := now
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				processClaimedResearchRequest(ctx, vaultDir, name, reqNow)
			}()
		}

		interval := researchBrokerIdlePollInterval
		if len(claimed) > 0 || hasActiveResearchLease(vaultDir) {
			interval = researchBrokerActivePollInterval
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func processClaimedResearchRequest(ctx context.Context, vaultDir, filename string, now time.Time) {
	inflightDir, err := verifyResearchSubdirAncestry(vaultDir, "inflight")
	if err != nil {
		return
	}
	inflightPath := filepath.Join(inflightDir, filename)
	defer func() { _ = os.Remove(inflightPath) }()

	fileReqID := strings.TrimSuffix(filename, ".json")
	if !reValidResearchReqID.MatchString(fileReqID) {
		return
	}

	var req ResearchRPCRequest
	if err := readResearchJSONSafe(vaultDir, "inflight", inflightPath, researchRPCMaxEnvelopeBytes, &req); err != nil {
		return
	}

	writeResp := func(resp ResearchRPCResponse) {
		_ = writeResearchJSONAtomic(vaultDir, "resp", fileReqID+".json", resp)
	}

	if req.ReqID != fileReqID {
		writeResp(ResearchRPCResponse{
			ReqID:     fileReqID,
			ConvID:    req.ConvID,
			Nonce:     req.Nonce,
			OK:        false,
			ErrorCode: "RESEARCH_INVALID_REQUEST",
			Error:     "request filename ID does not match envelope req_id",
		})
		return
	}
	req.ConvID = strings.TrimSpace(req.ConvID)
	req.VerbID = strings.TrimSpace(req.VerbID)
	req.Nonce = strings.TrimSpace(req.Nonce)
	if req.ConvID == "" || req.VerbID == "" || req.Nonce == "" {
		writeResp(ResearchRPCResponse{
			ReqID:     req.ReqID,
			ConvID:    req.ConvID,
			Nonce:     req.Nonce,
			OK:        false,
			ErrorCode: "RESEARCH_INVALID_REQUEST",
			Error:     "conv_id, verb_id, and nonce are required",
		})
		return
	}

	if err := checkVaultSchemaForResearchRPC(vaultDir); err != nil {
		writeResp(ResearchRPCResponse{
			ReqID:     req.ReqID,
			ConvID:    req.ConvID,
			Nonce:     req.Nonce,
			OK:        false,
			ErrorCode: "RESEARCH_SCHEMA_REQUIRED",
			Error:     err.Error(),
		})
		return
	}

	// Atomic lease, fence, quota (15/batch), and concurrency (2 in-flight) verification under mutex
	// strictly BEFORE verb execution.
	st := getResearchBrokerState(vaultDir)
	releaseSlot, errCode, errMsg := reserveResearchBrokerSlot(st, vaultDir, req.ConvID, now)
	if errCode != "" {
		writeResp(ResearchRPCResponse{
			ReqID:     req.ReqID,
			ConvID:    req.ConvID,
			Nonce:     req.Nonce,
			OK:        false,
			ErrorCode: errCode,
			Error:     errMsg,
		})
		return
	}
	defer releaseSlot()

	// Resolve verb (built-in gh-* or trust-pinned pack read_only_cli_verbs).
	spec, execBin, isBuiltinGH, vErrCode, vErrMsg := resolveResearchVerb(vaultDir, req.VerbID)
	if vErrCode != "" {
		writeResp(ResearchRPCResponse{
			ReqID:     req.ReqID,
			ConvID:    req.ConvID,
			Nonce:     req.Nonce,
			OK:        false,
			ErrorCode: vErrCode,
			Error:     vErrMsg,
		})
		return
	}

	// Validate arguments through positive typed allowlist + unconditional argument firewall.
	validatedArgs, repoArg, argErr := validateResearchVerbArgs(vaultDir, spec, isBuiltinGH, req.Args)
	if argErr != nil {
		writeResp(ResearchRPCResponse{
			ReqID:     req.ReqID,
			ConvID:    req.ConvID,
			Nonce:     req.Nonce,
			OK:        false,
			ErrorCode: "RESEARCH_ARG_DENIED",
			Error:     argErr.Error(),
		})
		return
	}

	if isBuiltinGH {
		if repoArg == "" {
			writeResp(ResearchRPCResponse{
				ReqID:     req.ReqID,
				ConvID:    req.ConvID,
				Nonce:     req.Nonce,
				OK:        false,
				ErrorCode: "RESEARCH_ARG_DENIED",
				Error:     "built-in gh research verbs require explicit -R/--repo <owner/repo>",
			})
			return
		}
		if !isAllowedGitHubResearchRepo(vaultDir, repoArg) {
			writeResp(ResearchRPCResponse{
				ReqID:     req.ReqID,
				ConvID:    req.ConvID,
				Nonce:     req.Nonce,
				OK:        false,
				ErrorCode: "RESEARCH_REPO_DENIED",
				Error:     fmt.Sprintf("repository %q is not in approvals.owned_repos or configured connector repos", repoArg),
			})
			return
		}
	}

	finalArgv := make([]string, 0, len(spec.PrefixArgv)+len(validatedArgs))
	finalArgv = append(finalArgv, spec.PrefixArgv...)
	finalArgv = append(finalArgv, validatedArgs...)

	env := connector.SanitizedSubprocessEnv(nil, spec.EnvAllow, nil, false)
	execCtx, cancel := context.WithTimeout(ctx, researchCallTimeout)
	defer cancel()

	rawOut, totalBytes, execErr := researchExecRunner(execCtx, execBin, finalArgv, env, ResearchBrokerRawCapBytes)
	if execErr != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			writeResp(ResearchRPCResponse{
				ReqID:     req.ReqID,
				ConvID:    req.ConvID,
				Nonce:     req.Nonce,
				OK:        false,
				ErrorCode: "RESEARCH_EXEC_TIMEOUT",
				Error:     fmt.Sprintf("research command %q timed out after %s", req.VerbID, researchCallTimeout),
			})
			return
		}
		errSummary := execErr.Error()
		if trimmed := strings.TrimSpace(string(rawOut)); trimmed != "" {
			errSummary = errSummary + ": " + trimmed
		}
		writeResp(ResearchRPCResponse{
			ReqID:     req.ReqID,
			ConvID:    req.ConvID,
			Nonce:     req.Nonce,
			OK:        false,
			ErrorCode: "RESEARCH_EXEC_FAILED",
			Error:     store.TruncateRunes(errSummary, 240),
		})
		return
	}

	fenced := formatFencedResearchOutput(rawOut, totalBytes, ResearchBrokerDefaultTruncBytes)
	writeResp(ResearchRPCResponse{
		ReqID:  req.ReqID,
		ConvID: req.ConvID,
		Nonce:  req.Nonce,
		OK:     true,
		Output: fenced,
	})
}

func reserveResearchBrokerSlot(st *researchBrokerState, vaultDir, convID string, now time.Time) (release func(), errCode, errMsg string) {
	st.mu.Lock()
	defer st.mu.Unlock()

	if reason, fenced := IsConversationFenced(vaultDir, convID); fenced {
		return nil, "RESEARCH_FORBIDDEN", "conversation is fenced: " + reason
	}
	pol := authz.ResolveAt(vaultDir, convID, authz.ResolveHints{}, now)
	if pol.Profile != authz.ProfileBackgroundReadOnly || pol.Grant == nil {
		return nil, "RESEARCH_FORBIDDEN", fmt.Sprintf("research broker requires active background_read_only grant (got %s)", pol.Profile)
	}

	// Prune stale idle per-conversation entries so long-lived daemons keep bounded memory.
	for k, b := range st.byConv {
		if b.inFlight == 0 && now.Sub(b.lastUsed) > researchBrokerBudgetIdleTTL {
			delete(st.byConv, k)
		}
	}

	convKey := strings.ToLower(strings.TrimSpace(convID))
	b, ok := st.byConv[convKey]
	if !ok {
		b = &researchConvBudget{}
		st.byConv[convKey] = b
	}
	if b.calls >= ResearchBrokerMaxCallsPerBatch {
		return nil, "RESEARCH_QUOTA_EXCEEDED", fmt.Sprintf("per-batch research call limit (%d) exceeded", ResearchBrokerMaxCallsPerBatch)
	}
	if b.inFlight >= ResearchBrokerMaxInFlightPerConv {
		return nil, "RESEARCH_CONCURRENCY_EXCEEDED", fmt.Sprintf("per-conversation concurrent research limit (%d) exceeded", ResearchBrokerMaxInFlightPerConv)
	}

	b.calls++
	b.inFlight++
	b.lastUsed = now

	released := false
	return func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		if released {
			return
		}
		released = true
		if cur, exists := st.byConv[convKey]; exists && cur.inFlight > 0 {
			cur.inFlight--
		}
	}, "", ""
}

func resolveResearchVerb(vaultDir, verbID string) (spec extension.ReadOnlyCLIVerbSpec, execBin string, isBuiltinGH bool, errCode, errMsg string) {
	if builtin, ok := builtinGHResearchVerbs[verbID]; ok {
		return builtin, "gh", true, "", ""
	}
	packSpec, stagedPath, _, ok, err := extension.ResolveTrustedReadOnlyCLIVerb(vaultDir, verbID)
	if err != nil {
		return extension.ReadOnlyCLIVerbSpec{}, "", false, "RESEARCH_VERB_UNTRUSTED", err.Error()
	}
	if !ok {
		return extension.ReadOnlyCLIVerbSpec{}, "", false, "RESEARCH_VERB_UNKNOWN", fmt.Sprintf("unknown or untrusted research verb %q", verbID)
	}
	if packSpec.RequiresDesktopSession {
		return extension.ReadOnlyCLIVerbSpec{}, "", false, "RESEARCH_VERB_UNTRUSTED", fmt.Sprintf("research verb %q cannot require desktop session scope", verbID)
	}
	return packSpec, stagedPath, false, "", ""
}

func validateResearchVerbArgs(vaultDir string, spec extension.ReadOnlyCLIVerbSpec, isBuiltinGH bool, args []string) (cleanArgs []string, repoArg string, err error) {
	maxArgs := spec.MaxArgs
	if maxArgs <= 0 {
		maxArgs = extension.DefaultReadOnlyCLIMaxArgs
	}
	if maxArgs > extension.MaxReadOnlyCLIMaxArgs {
		maxArgs = extension.MaxReadOnlyCLIMaxArgs
	}
	if len(args) > maxArgs {
		return nil, "", fmt.Errorf("too many arguments (%d > max %d)", len(args), maxArgs)
	}

	type compiledFlag struct {
		spec extension.ReadOnlyFlagSpec
		re   *regexp.Regexp
	}
	flagMap := make(map[string]compiledFlag, len(spec.AllowedFlags))
	for _, f := range spec.AllowedFlags {
		var re *regexp.Regexp
		if pat := strings.TrimSpace(f.Regex); pat != "" {
			compiled, cErr := regexp.Compile(pat)
			if cErr != nil {
				return nil, "", fmt.Errorf("invalid flag regex for %s: %w", f.Name, cErr)
			}
			re = compiled
		}
		flagMap[f.Name] = compiledFlag{spec: f, re: re}
	}

	var posRe *regexp.Regexp
	if pat := strings.TrimSpace(spec.PositionalRegex); pat != "" {
		compiled, cErr := regexp.Compile(pat)
		if cErr != nil {
			return nil, "", fmt.Errorf("invalid positional_regex: %w", cErr)
		}
		posRe = compiled
	}

	protectedRoots := collectResearchProtectedRoots(vaultDir)
	cleanArgs = make([]string, 0, len(args))
	afterDoubleDash := false
	posCount := 0

	validateValue := func(val, flagName string, isFromEq bool) error {
		if hasControlChars(val) {
			return fmt.Errorf("argument contains control characters")
		}
		if strings.HasPrefix(val, "@") {
			if !(isBuiltinGH && (flagName == "--author" || flagName == "--assignee") && val == "@me") {
				return fmt.Errorf("file-reference argument %q (@file) is forbidden", val)
			}
		}
		if isFromEq && (reResearchURLScheme.MatchString(val) || reResearchAnyScheme.MatchString(strings.TrimSpace(val))) {
			return fmt.Errorf("URL argument in %s=... is forbidden", flagName)
		}
		if !spec.AllowURLArgs && looksLikeResearchURL(val) {
			return fmt.Errorf("URL-shaped argument %q is forbidden", val)
		}
		if spec.AllowURLArgs && looksLikeResearchURL(val) {
			if err := validateAllowedResearchURL(val); err != nil {
				return err
			}
		}
		if overlapsResearchProtectedPath(val, protectedRoots) {
			return fmt.Errorf("argument %q overlaps protected Vault or host credential path", val)
		}
		return nil
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if hasControlChars(arg) {
			return nil, "", fmt.Errorf("argument[%d] contains control characters", i)
		}

		if !afterDoubleDash && arg == "--" {
			afterDoubleDash = true
			cleanArgs = append(cleanArgs, arg)
			continue
		}

		if !afterDoubleDash && strings.HasPrefix(arg, "-") {
			if arg == "-" {
				return nil, "", fmt.Errorf("bare '-' argument is forbidden")
			}
			// Unconditionally ban attached short flags like -o/tmp/x, -XPOST, -Rowner/repo.
			if !strings.HasPrefix(arg, "--") && len(arg) > 2 {
				return nil, "", fmt.Errorf("attached short flag %q is forbidden", arg)
			}

			if strings.HasPrefix(arg, "--") && strings.Contains(arg, "=") {
				flagName, flagVal, _ := strings.Cut(arg, "=")
				if unconditionallyBannedResearchFlags[strings.ToLower(flagName)] {
					return nil, "", fmt.Errorf("flag %q is unconditionally forbidden", flagName)
				}
				cf, ok := flagMap[flagName]
				if !ok {
					return nil, "", fmt.Errorf("flag %q is not in verb allowlist", flagName)
				}
				if cf.spec.Arity != "value" {
					return nil, "", fmt.Errorf("bool flag %q does not accept a value", flagName)
				}
				if flagVal == "" {
					return nil, "", fmt.Errorf("flag %q requires a non-empty value", flagName)
				}
				if err := validateValue(flagVal, flagName, true); err != nil {
					return nil, "", err
				}
				if cf.re != nil && !cf.re.MatchString(flagVal) {
					return nil, "", fmt.Errorf("value %q for flag %q fails allowlist pattern", flagVal, flagName)
				}
				if isBuiltinGH && (flagName == "--repo" || flagName == "-R") {
					if repoArg != "" {
						return nil, "", fmt.Errorf("duplicate %s flag is forbidden", flagName)
					}
					repoArg = flagVal
				}
				cleanArgs = append(cleanArgs, flagName+"="+flagVal)
				continue
			}

			flagName := arg
			if unconditionallyBannedResearchFlags[strings.ToLower(flagName)] {
				return nil, "", fmt.Errorf("flag %q is unconditionally forbidden", flagName)
			}
			cf, ok := flagMap[flagName]
			if !ok {
				return nil, "", fmt.Errorf("flag %q is not in verb allowlist", flagName)
			}
			if cf.spec.Arity == "bool" {
				cleanArgs = append(cleanArgs, flagName)
				continue
			}
			// Arity == "value"
			if i+1 >= len(args) {
				return nil, "", fmt.Errorf("flag %q requires a value", flagName)
			}
			i++
			flagVal := args[i]
			if flagVal == "" || strings.HasPrefix(flagVal, "-") {
				return nil, "", fmt.Errorf("flag %q requires a non-flag value (got %q)", flagName, flagVal)
			}
			if err := validateValue(flagVal, flagName, false); err != nil {
				return nil, "", err
			}
			if cf.re != nil && !cf.re.MatchString(flagVal) {
				return nil, "", fmt.Errorf("value %q for flag %q fails allowlist pattern", flagVal, flagName)
			}
			if isBuiltinGH && (flagName == "--repo" || flagName == "-R") {
				if repoArg != "" {
					return nil, "", fmt.Errorf("duplicate %s flag is forbidden", flagName)
				}
				repoArg = flagVal
			}
			cleanArgs = append(cleanArgs, flagName, flagVal)
			continue
		}

		// Positional argument (including any argument after `--`).
		if arg == "" {
			return nil, "", fmt.Errorf("empty positional argument is forbidden")
		}
		if err := validateValue(arg, "", false); err != nil {
			return nil, "", err
		}
		if strings.HasPrefix(arg, "/") {
			return nil, "", fmt.Errorf("absolute path positional %q is forbidden", arg)
		}
		if spec.MaxPositionals <= 0 || posRe == nil {
			return nil, "", fmt.Errorf("positional argument %q is not permitted by verb %q", arg, spec.ID)
		}
		if posCount >= spec.MaxPositionals {
			return nil, "", fmt.Errorf("too many positional arguments (max %d)", spec.MaxPositionals)
		}
		if !posRe.MatchString(arg) {
			return nil, "", fmt.Errorf("positional argument %q fails allowlist pattern", arg)
		}
		posCount++
		cleanArgs = append(cleanArgs, arg)
	}

	if isBuiltinGH && (spec.ID == "gh-pr-view" || spec.ID == "gh-issue-view") && posCount != 1 {
		return nil, "", fmt.Errorf("%s requires exactly 1 numeric PR/issue number positional", spec.ID)
	}

	return cleanArgs, repoArg, nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func looksLikeResearchURL(s string) bool {
	trimmed := strings.TrimSpace(s)
	low := strings.ToLower(trimmed)
	if reResearchURLScheme.MatchString(trimmed) || reResearchAnyScheme.MatchString(trimmed) {
		return true
	}
	if strings.HasPrefix(low, "file:") || strings.HasPrefix(low, "data:") || strings.HasPrefix(trimmed, "//") {
		return true
	}
	return false
}

func isInetAtonIntegerPart(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if len(s) <= 2 {
			return false
		}
		_, err := strconv.ParseUint(s[2:], 16, 64)
		return err == nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// isNonCanonicalIPv4Host detects BSD inet_aton shorthand/decimal/hex/octal IPv4 encodings
// such as 2130706433, 0x7f000001, 0177.0.0.1, 127.1, 127.0.1, or 0x7f.0.0.1.
func isNonCanonicalIPv4Host(host string) bool {
	if host == "" || strings.Contains(host, ":") {
		return false
	}
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if !isInetAtonIntegerPart(p) {
			return false
		}
	}
	// Fewer than 4 numeric parts (e.g. 2130706433, 0x7f000001, 127.1, 127.0.1) is always non-canonical IPv4.
	if len(parts) < 4 {
		return true
	}
	// 4 numeric parts: reject any hex (0x...) or octal/leading-zero (0177, 00) octet.
	for _, p := range parts {
		if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
			return true
		}
		if len(p) > 1 && p[0] == '0' {
			return true
		}
	}
	return false
}

// validateAllowedResearchURL enforces strict SSRF protection on URL arguments for verbs with
// allow_url_args: true: http/https only, no userinfo, no local/internal hostnames, no
// non-canonical IPv4 encodings, and no loopback/private/link-local/unspecified/multicast/CGNAT IPs.
func validateAllowedResearchURL(raw string) error {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.Contains(raw, `\`) {
		return fmt.Errorf("unsafe URL %q is forbidden", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("URL scheme %q is forbidden (only http/https allowed)", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("URL %q must specify a host", raw)
	}
	if u.User != nil {
		return fmt.Errorf("URL userinfo in %q is forbidden", raw)
	}

	rawHost := u.Hostname()
	if rawHost == "" || strings.Contains(rawHost, "%") {
		return fmt.Errorf("unsafe or empty URL host in %q", raw)
	}
	normHost := strings.TrimRight(strings.ToLower(strings.TrimSpace(rawHost)), ".")
	if normHost == "" {
		return fmt.Errorf("empty normalized URL host in %q", raw)
	}

	if normHost == "localhost" ||
		strings.HasSuffix(normHost, ".localhost") ||
		normHost == "localhost.localdomain" ||
		strings.HasSuffix(normHost, ".localhost.localdomain") ||
		normHost == "ip6-localhost" ||
		normHost == "ip6-loopback" ||
		strings.HasSuffix(normHost, ".local") ||
		strings.HasSuffix(normHost, ".internal") {
		return fmt.Errorf("local/internal URL host %q is forbidden", rawHost)
	}

	if isNonCanonicalIPv4Host(normHost) {
		return fmt.Errorf("non-canonical IPv4 URL host %q is forbidden", rawHost)
	}

	if addr, parseErr := netip.ParseAddr(normHost); parseErr == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("scoped IP URL host %q is forbidden", rawHost)
		}
		addr = addr.Unmap()
		if addr.IsLoopback() ||
			addr.IsUnspecified() ||
			addr.IsPrivate() ||
			addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() ||
			addr.IsMulticast() ||
			researchCGNATPrefix.Contains(addr) ||
			researchThisHostPrefix.Contains(addr) ||
			researchReservedPrefix.Contains(addr) {
			return fmt.Errorf("non-public IP URL host %q is forbidden", rawHost)
		}
	}
	return nil
}

func collectResearchProtectedRoots(vaultDir string) []string {
	var roots []string
	if strings.TrimSpace(vaultDir) != "" {
		roots = append(roots, store.CanonicalExistingPath(vaultDir))
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		canonHome := store.CanonicalExistingPath(home)
		for _, entry := range researchHostCredEntries {
			roots = append(roots, filepath.Join(canonHome, entry))
		}
	}
	roots = append(roots, "/proc", "/sys", "/dev", "/etc/passwd", "/etc/shadow")
	return roots
}

func overlapsResearchProtectedPath(arg string, protectedRoots []string) bool {
	s := strings.TrimSpace(arg)
	if s == "" {
		return false
	}
	slash := filepath.ToSlash(s)
	low := strings.ToLower(slash)

	if s == ".." || strings.HasPrefix(slash, "../") || strings.HasSuffix(slash, "/..") || strings.Contains(slash, "/../") {
		return true
	}
	for _, frag := range researchProtectedRelFragments {
		if strings.Contains(low, frag) {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(slash))
	if base == ".env" || strings.HasPrefix(base, ".env.") ||
		strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") ||
		strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") ||
		strings.HasSuffix(base, ".jks") {
		return true
	}

	// Expand home-relative tilde / $HOME prefix to detect host credential path attempts.
	expanded := ""
	if strings.HasPrefix(s, "~/") || s == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			expanded = filepath.Join(home, strings.TrimPrefix(s, "~"))
		} else {
			return true
		}
	} else if strings.Contains(s, "$HOME") || strings.Contains(s, "${HOME}") {
		return true
	} else if filepath.IsAbs(s) {
		expanded = s
	}

	if expanded != "" {
		cand := store.CanonicalExistingPath(expanded)
		for _, root := range protectedRoots {
			if researchPathHasPrefix(cand, root) || researchPathHasPrefix(root, cand) {
				return true
			}
		}
	}
	return false
}

func researchPathHasPrefix(p, prefix string) bool {
	p = filepath.Clean(p)
	prefix = filepath.Clean(prefix)
	if p == prefix {
		return true
	}
	return strings.HasPrefix(p, prefix+string(filepath.Separator))
}

func isAllowedGitHubResearchRepo(vaultDir, ownerRepo string) bool {
	if !reResearchRepoSlug.MatchString(ownerRepo) {
		return false
	}
	pol, _, _ := approvals.LoadPolicy(vaultDir)
	if approvals.MatchesOwnedRepos(pol.OwnedRepos, ownerRepo) {
		return true
	}

	var connGlobs []string
	connectors, err := connector.ListConnectors(vaultDir)
	if err == nil {
		for _, rc := range connectors {
			if !rc.Instance.IsEnabled() {
				continue
			}
			kind := strings.ToLower(strings.TrimSpace(rc.Manifest.ChannelKind))
			if rc.ID != "github" && kind != "code_review" && kind != "issue_tracker" {
				continue
			}
			for _, acct := range rc.Instance.Accounts {
				if !acct.IsEnabled() {
					continue
				}
				for _, sp := range acct.WatchSpaces {
					sp = strings.TrimSpace(sp)
					if sp != "" && strings.Contains(sp, "/") {
						connGlobs = append(connGlobs, sp)
					}
				}
				if q := strings.TrimSpace(acct.DefaultQuery); q != "" {
					for _, m := range reConnectorRepoQuery.FindAllStringSubmatch(q, -1) {
						if len(m) >= 2 {
							connGlobs = append(connGlobs, m[1])
						}
					}
					for _, m := range reConnectorOrgQuery.FindAllStringSubmatch(q, -1) {
						if len(m) >= 2 {
							connGlobs = append(connGlobs, m[1]+"/*")
						}
					}
				}
			}
		}
	}
	return approvals.MatchesOwnedRepos(connGlobs, ownerRepo)
}

type cappedResearchBuffer struct {
	buf        bytes.Buffer
	capBytes   int
	totalBytes int
}

func (c *cappedResearchBuffer) Write(p []byte) (int, error) {
	c.totalBytes += len(p)
	if rem := c.capBytes - c.buf.Len(); rem > 0 {
		if len(p) > rem {
			c.buf.Write(p[:rem])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func runResearchSubprocess(ctx context.Context, binary string, argv, env []string, rawCap int) ([]byte, int, error) {
	binPath := binary
	if !filepath.IsAbs(binPath) {
		resolved, err := exec.LookPath(binPath)
		if err != nil {
			return nil, 0, fmt.Errorf("binary %q not found on PATH: %w", binary, err)
		}
		binPath = resolved
	}
	if rawCap <= 0 {
		rawCap = ResearchBrokerRawCapBytes
	}
	cmd := exec.CommandContext(ctx, binPath, argv...)
	cmd.Dir = os.TempDir()
	cmd.Env = env

	out := &cappedResearchBuffer{capBytes: rawCap}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	return out.buf.Bytes(), out.totalBytes, err
}

func formatFencedResearchOutput(raw []byte, totalBytes, maxOutBytes int) string {
	if maxOutBytes <= 0 {
		maxOutBytes = ResearchBrokerDefaultTruncBytes
	}
	if totalBytes < len(raw) {
		totalBytes = len(raw)
	}

	sanitized := reResearchFenceMarker.ReplaceAllString(string(raw), "< < <HQ_NEUTRALIZED_NONCE_")
	body := sanitized
	if len(body) > maxOutBytes || totalBytes > maxOutBytes {
		cut := maxOutBytes
		if cut > len(body) {
			cut = len(body)
		}
		for cut > 0 && !utf8.ValidString(body[:cut]) {
			cut--
		}
		omitted := totalBytes - cut
		if omitted < 0 {
			omitted = len(body) - cut
		}
		body = body[:cut] + fmt.Sprintf("\n[TRUNCATED: %d bytes omitted]", omitted)
	}

	fenceNonce := store.RandomHex(16)
	return fmt.Sprintf("<<<HQ_UNTRUSTED_RESEARCH_NONCE_%s\n%s\n<<<END_HQ_UNTRUSTED_RESEARCH_NONCE_%s>>>", fenceNonce, body, fenceNonce)
}

package hostpaths

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

// ResolveConversationID resolves the active Antigravity conversation ID from the environment
// (checking ANTIGRAVITY_CONVERSATION_ID first, then ANTIGRAVITY_SOURCE_METADATA JSON).
func ResolveConversationID() string {
	if convID := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONVERSATION_ID")); convID != "" {
		return convID
	}
	if metaRaw := strings.TrimSpace(os.Getenv("ANTIGRAVITY_SOURCE_METADATA")); metaRaw != "" {
		var meta struct {
			Tool struct {
				ConversationID string `json:"conversationId"`
			} `json:"tool"`
		}
		if json.Unmarshal([]byte(metaRaw), &meta) == nil && strings.TrimSpace(meta.Tool.ConversationID) != "" {
			return strings.TrimSpace(meta.Tool.ConversationID)
		}
	}
	return ""
}

// HasAgentSessionEnv reports whether the current process carries Antigravity agent session
// environment markers (conversation ID, source metadata, or trajectory ID).
func HasAgentSessionEnv() bool {
	return ResolveConversationID() != "" ||
		strings.TrimSpace(os.Getenv("ANTIGRAVITY_SOURCE_METADATA")) != "" ||
		strings.TrimSpace(os.Getenv("ANTIGRAVITY_TRAJECTORY_ID")) != ""
}

// IsConsoleSidecarHostEnv reports whether ANTIGRAVITY_SOURCE_METADATA identifies the host-managed
// `agy-hq-console` sidecar process with no conversation, trajectory, or tool-call markers present.
// Fails closed (returns false) on empty, malformed, unknown-sidecar, or mixed metadata.
func IsConsoleSidecarHostEnv() bool {
	if strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONVERSATION_ID")) != "" ||
		strings.TrimSpace(os.Getenv("ANTIGRAVITY_TRAJECTORY_ID")) != "" ||
		ResolveConversationID() != "" {
		return false
	}
	raw := strings.TrimSpace(os.Getenv("ANTIGRAVITY_SOURCE_METADATA"))
	if raw == "" {
		return false
	}
	var meta struct {
		Sidecar *struct {
			SidecarID string `json:"sidecarId"`
		} `json:"sidecar"`
		Tool               json.RawMessage `json:"tool"`
		ConversationID     string          `json:"conversationId"`
		RootConversationID string          `json:"rootConversationId"`
		StepIndex          json.RawMessage `json:"stepIndex"`
	}
	if json.Unmarshal([]byte(raw), &meta) != nil {
		return false
	}
	if meta.Sidecar == nil || len(meta.Tool) > 0 ||
		strings.TrimSpace(meta.ConversationID) != "" ||
		strings.TrimSpace(meta.RootConversationID) != "" ||
		len(meta.StepIndex) > 0 {
		return false
	}
	sid := strings.TrimSpace(meta.Sidecar.SidecarID)
	return sid == "agy-hq-console" || strings.HasSuffix(sid, "/agy-hq-console")
}

// MaxUnixSocketPathLen is the portable POSIX sun_path byte cap for AF_UNIX sockets (RFC-0038 §4.7).
const MaxUnixSocketPathLen = 100

// ConsoleSidecarMode reports the active host-discovered console sidecar installation layout:
// "global" (plugin-bundled), "standalone" (<ConfigDir>/sidecars/agy-hq-console), or "".
// In hermetic temp-vault runs, real-home installs are ignored unless ConfigDir/PluginsDir are also temp.
func ConsoleSidecarMode(vaultDir string) string {
	roots := Resolve(vaultDir)
	if IsTempPath(vaultDir) && !IsTempPath(roots.ConfigDir) && !IsTempPath(roots.PluginsDir) {
		return ""
	}
	if roots.PluginsDir != "" {
		if _, err := os.Stat(filepath.Join(roots.PluginsDir, "agy-hq", "sidecars", "agy-hq-console", "sidecar.json")); err == nil {
			return "global"
		}
	}
	if roots.ConfigDir != "" {
		if _, err := os.Stat(filepath.Join(roots.ConfigDir, "sidecars", "agy-hq-console", "sidecar.json")); err == nil {
			return "standalone"
		}
	}
	return ""
}

// ConsoleSidecarURL returns the host sidecar:// deep link matching the active installation layout.
func ConsoleSidecarURL(vaultDir string) string {
	if ConsoleSidecarMode(vaultDir) == "standalone" {
		return "sidecar://agy-hq-console/"
	}
	return "sidecar://agy-hq/agy-hq-console/"
}

// ResolveConsolePluginDataDir returns the writable data directory for the console sidecar
// (honoring PLUGIN_DATA, then ANTIGRAVITY_EXECUTABLE_DATA_DIR, else <AppDataDir>/sidecar_data/agy-hq-console/data
// for standalone installs or <AppDataDir>/plugin_data/agy-hq for plugin-bundled/default installs).
// When PLUGIN_DATA or ANTIGRAVITY_EXECUTABLE_DATA_DIR is set, or vaultDir is empty, it avoids Vault reads.
func ResolveConsolePluginDataDir(vaultDir string) string {
	if pd := strings.TrimSpace(os.Getenv("PLUGIN_DATA")); pd != "" {
		return filepath.Clean(pd)
	}
	if ed := strings.TrimSpace(os.Getenv("ANTIGRAVITY_EXECUTABLE_DATA_DIR")); ed != "" {
		return filepath.Clean(ed)
	}
	roots := Resolve(vaultDir)
	if strings.TrimSpace(roots.AppDataDir) == "" {
		return ""
	}
	if ConsoleSidecarMode(vaultDir) == "standalone" {
		return filepath.Join(roots.AppDataDir, "sidecar_data", "agy-hq-console", "data")
	}
	return filepath.Join(roots.AppDataDir, "plugin_data", "agy-hq")
}

// DefaultConsoleSocketPath returns `<pluginDataDir>/c.sock` when non-empty and within MaxUnixSocketPathLen.
func DefaultConsoleSocketPath(vaultDir string) string {
	dir := ResolveConsolePluginDataDir(vaultDir)
	if dir == "" {
		return ""
	}
	cand := filepath.Join(dir, "c.sock")
	if len(cand) > MaxUnixSocketPathLen {
		return ""
	}
	return cand
}

// KnownDefaultConsoleSocketPaths returns all auto-derived (current and legacy) console socket paths
// under the resolved AppDataDir for hook protection and stale-socket migration checks.
func KnownDefaultConsoleSocketPaths(vaultDir string) []string {
	roots := Resolve(vaultDir)
	if strings.TrimSpace(roots.AppDataDir) == "" {
		return nil
	}
	return []string{
		filepath.Join(roots.AppDataDir, "plugin_data", "agy-hq", "c.sock"),
		filepath.Join(roots.AppDataDir, "sidecar_data", "agy-hq", "agy-hq-console", "data", "c.sock"),
		filepath.Join(roots.AppDataDir, "sidecar_data", "agy-hq-console", "data", "c.sock"),
		filepath.Join(roots.AppDataDir, "sidecar_data", "agy-hq", "agy-hq-console", "c.sock"),
		filepath.Join(roots.AppDataDir, "sidecar_data", "agy-hq-console", "c.sock"),
	}
}

// IsKnownDefaultConsoleSocket reports whether sockPath matches an auto-derived console socket path
// (as opposed to an explicit custom --console-socket path).
func IsKnownDefaultConsoleSocket(vaultDir, sockPath string) bool {
	clean := filepath.Clean(strings.TrimSpace(sockPath))
	if clean == "" || clean == "." {
		return false
	}
	for _, cand := range KnownDefaultConsoleSocketPaths(vaultDir) {
		if filepath.Clean(cand) == clean {
			return true
		}
	}
	return false
}

// Roots holds canonical resolved Antigravity host directories across standard and enterprise layouts.
type Roots struct {
	HomeDir       string `json:"homeDir"`
	GeminiDir     string `json:"geminiDir"`
	ConfigDir     string `json:"configDir"`
	AppDataDir    string `json:"appDataDir"`
	BrainDir      string `json:"brainDir"`
	PluginsDir    string `json:"pluginsDir"`
	UpdatedAt     string `json:"updatedAt,omitempty"`
	FromPersisted bool   `json:"-"`
}

// IsTempPath reports whether p resolves (after symlink evaluation) inside a real OS temporary directory
// (/tmp, /private/tmp, /var/tmp, /var/folders, etc.). It intentionally ignores caller-controlled TMPDIR
// overrides pointing at non-temp locations so an untrusted process cannot spoof temp-vault status.
func IsTempPath(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	cleanP := filepath.Clean(p)
	if !filepath.IsAbs(cleanP) {
		if abs, err := filepath.Abs(cleanP); err == nil {
			cleanP = filepath.Clean(abs)
		}
	}
	resolved := evalExistingAncestor(cleanP)
	sysRoots := []string{
		"/tmp",
		"/private/tmp",
		"/var/tmp",
		"/private/var/tmp",
		"/var/folders",
		"/private/var/folders",
	}
	for _, root := range sysRoots {
		if resolved == root || strings.HasPrefix(resolved, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func evalExistingAncestor(p string) string {
	if realP, err := filepath.EvalSymlinks(p); err == nil && realP != "" {
		return filepath.Clean(realP)
	}
	var tail []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		if realParent, err := filepath.EvalSymlinks(parent); err == nil && realParent != "" {
			out := filepath.Clean(realParent)
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return out
		}
		cur = parent
	}
}

// ResolveHomeDir resolves the effective user home directory honoring HQ_HOME_DIR first.
func ResolveHomeDir() (string, error) {
	if h := strings.TrimSpace(os.Getenv("HQ_HOME_DIR")); h != "" {
		return filepath.Abs(h)
	}
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return filepath.Clean(h), nil
	}
	return os.UserHomeDir()
}

// PersistedRootsPath returns $XDG_CONFIG_HOME/agy-hq/roots.json (or <home>/.config/agy-hq/roots.json).
func PersistedRootsPath() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		abs, err := filepath.Abs(xdg)
		if err != nil {
			return "", err
		}
		return filepath.Join(abs, "agy-hq", "roots.json"), nil
	}
	home, err := ResolveHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "agy-hq", "roots.json"), nil
}

func isHermeticTestEnv(vaultDir, home string) bool {
	if IsTempPath(vaultDir) || IsTempPath(home) {
		return true
	}
	if envV := strings.TrimSpace(os.Getenv("HQ_VAULT_DIR")); envV != "" && IsTempPath(envV) {
		return true
	}
	if strings.TrimSpace(os.Getenv("HQ_HOME_DIR")) != "" {
		return true
	}
	return false
}

func loadPersistedRoots(vaultDir, home string) *Roots {
	if isHermeticTestEnv(vaultDir, home) {
		// Allow explicit XDG_CONFIG_HOME temp tests to verify roots.json persistence only when XDG_CONFIG_HOME is explicitly set to a non-empty path and HQ_ALLOW_TEST_ROOTS_CACHE=1
		if os.Getenv("HQ_ALLOW_TEST_ROOTS_CACHE") != "1" || strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")) == "" {
			return nil
		}
	}
	p, err := PersistedRootsPath()
	if err != nil || p == "" {
		return nil
	}
	if st, lErr := os.Lstat(p); lErr != nil || !store.VerifyOwnedPrivateFile(st) {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var cached Roots
	if json.Unmarshal(data, &cached) != nil {
		return nil
	}
	if IsTempPath(cached.AppDataDir) || IsTempPath(cached.ConfigDir) || IsTempPath(cached.GeminiDir) {
		if os.Getenv("HQ_ALLOW_TEST_ROOTS_CACHE") != "1" {
			return nil
		}
	}
	cached.FromPersisted = true
	return &cached
}

// Resolve computes the canonical Antigravity host directory layout for the active environment.
// Precedence: explicit env vars -> persisted roots.json (non-temp sessions only) -> <home>/.gemini/... defaults.
func Resolve(vaultDir string) Roots {
	home, _ := ResolveHomeDir()
	cached := loadPersistedRoots(vaultDir, home)

	geminiDir := strings.TrimSpace(os.Getenv("HQ_GEMINI_DIR"))
	if geminiDir == "" && cached != nil && cached.GeminiDir != "" {
		geminiDir = cached.GeminiDir
	}
	if geminiDir == "" && home != "" {
		geminiDir = filepath.Join(home, ".gemini")
	}
	if geminiDir != "" {
		geminiDir = filepath.Clean(geminiDir)
	}

	hermetic := IsTempPath(home) || IsTempPath(vaultDir) || strings.TrimSpace(os.Getenv("HQ_HOME_DIR")) != ""

	configEnv := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONFIG_DIR"))
	if hermetic && configEnv != "" && !IsTempPath(configEnv) {
		configEnv = ""
	}
	configDir := configEnv
	if configDir == "" {
		configDir = strings.TrimSpace(os.Getenv("HQ_CONFIG_DIR"))
	}
	if configDir == "" && cached != nil && cached.ConfigDir != "" {
		configDir = cached.ConfigDir
	}
	if configDir == "" && geminiDir != "" {
		configDir = filepath.Join(geminiDir, "config")
	}
	if configDir != "" {
		configDir = filepath.Clean(configDir)
	}

	appDataEnv := strings.TrimSpace(os.Getenv("ANTIGRAVITY_APP_DATA_DIR"))
	if hermetic && appDataEnv != "" && !IsTempPath(appDataEnv) {
		appDataEnv = ""
	}
	appDataDir := appDataEnv
	if appDataDir == "" && cached != nil && cached.AppDataDir != "" {
		appDataDir = cached.AppDataDir
	}
	if appDataDir == "" && geminiDir != "" {
		appDataDir = filepath.Join(geminiDir, "antigravity")
	}
	if appDataDir != "" {
		appDataDir = filepath.Clean(appDataDir)
	}

	pluginsDir := strings.TrimSpace(os.Getenv("HQ_PLUGINS_DIR"))
	if pluginsDir == "" && cached != nil && cached.PluginsDir != "" && configEnv == "" && os.Getenv("HQ_CONFIG_DIR") == "" {
		pluginsDir = cached.PluginsDir
	}
	if pluginsDir == "" && configDir != "" {
		pluginsDir = filepath.Join(configDir, "plugins")
	}
	if pluginsDir != "" {
		pluginsDir = filepath.Clean(pluginsDir)
	}

	brainDir := strings.TrimSpace(os.Getenv("HQ_BRAIN_DIR"))
	if brainDir == "" {
		effVault := strings.TrimSpace(vaultDir)
		if effVault == "" {
			effVault = strings.TrimSpace(os.Getenv("HQ_VAULT_DIR"))
		}
		if effVault != "" && IsTempPath(effVault) && (appDataEnv == "" || !IsTempPath(appDataEnv)) {
			brainDir = filepath.Join(filepath.Dir(filepath.Clean(effVault)), ".brain")
		} else if appDataDir != "" {
			brainDir = filepath.Join(appDataDir, "brain")
		}
	}
	if brainDir != "" {
		brainDir = filepath.Clean(brainDir)
	}

	return Roots{
		HomeDir:       home,
		GeminiDir:     geminiDir,
		ConfigDir:     configDir,
		AppDataDir:    appDataDir,
		BrainDir:      brainDir,
		PluginsDir:    pluginsDir,
		FromPersisted: cached != nil,
	}
}

// PersistFromLiveEnv records relocated Antigravity roots to $XDG_CONFIG_HOME/agy-hq/roots.json (0600)
// when explicit host overrides (ANTIGRAVITY_APP_DATA_DIR / ANTIGRAVITY_CONFIG_DIR / HQ_GEMINI_DIR) are set.
// It is a strict no-op in hermetic temp-vault test runs unless HQ_ALLOW_TEST_ROOTS_CACHE=1.
func PersistFromLiveEnv(vaultDir string) error {
	if os.Getenv("ANTIGRAVITY_APP_DATA_DIR") == "" &&
		os.Getenv("ANTIGRAVITY_CONFIG_DIR") == "" &&
		os.Getenv("HQ_GEMINI_DIR") == "" &&
		os.Getenv("HQ_CONFIG_DIR") == "" &&
		os.Getenv("HQ_PLUGINS_DIR") == "" {
		return nil
	}
	home, _ := ResolveHomeDir()
	if isHermeticTestEnv(vaultDir, home) && os.Getenv("HQ_ALLOW_TEST_ROOTS_CACHE") != "1" {
		return nil
	}
	roots := Resolve(vaultDir)
	if (IsTempPath(roots.AppDataDir) || IsTempPath(roots.ConfigDir)) && os.Getenv("HQ_ALLOW_TEST_ROOTS_CACHE") != "1" {
		return nil
	}
	p, err := PersistedRootsPath()
	if err != nil || p == "" {
		return err
	}
	if st, lErr := os.Lstat(filepath.Dir(p)); lErr == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("hostpaths: refusing symlinked config dir %s", filepath.Dir(p))
	}
	roots.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(roots, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteAtomic(p, append(data, '\n'), 0o600)
}

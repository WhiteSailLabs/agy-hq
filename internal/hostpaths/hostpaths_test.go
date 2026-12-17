package hostpaths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveHermeticAndEnterpriseRelocation(t *testing.T) {
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	fakeVault := filepath.Join(tmp, "vault")
	fakeXDG := filepath.Join(tmp, "xdg")
	_ = os.MkdirAll(fakeHome, 0o700)
	_ = os.MkdirAll(fakeVault, 0o700)

	t.Setenv("HQ_HOME_DIR", fakeHome)
	t.Setenv("XDG_CONFIG_HOME", fakeXDG)
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", "")
	t.Setenv("ANTIGRAVITY_CONFIG_DIR", "")
	t.Setenv("HQ_BRAIN_DIR", "")

	// 1. Default layout under fakeHome with hermetic temp-vault brain isolation
	r1 := Resolve(fakeVault)
	if r1.AppDataDir != filepath.Join(fakeHome, ".gemini", "antigravity") {
		t.Fatalf("AppDataDir = %q", r1.AppDataDir)
	}
	if r1.PluginsDir != filepath.Join(fakeHome, ".gemini", "config", "plugins") {
		t.Fatalf("PluginsDir = %q", r1.PluginsDir)
	}
	if r1.BrainDir != filepath.Join(tmp, ".brain") {
		t.Fatalf("expected hermetic temp brain dir, got %q", r1.BrainDir)
	}

	// 2. Temp test env must NOT write roots.json by default
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", filepath.Join(tmp, "corp-appdata"))
	t.Setenv("ANTIGRAVITY_CONFIG_DIR", filepath.Join(tmp, "corp-config"))
	if err := PersistFromLiveEnv(fakeVault); err != nil {
		t.Fatalf("PersistFromLiveEnv: %v", err)
	}
	rootsFile := filepath.Join(fakeXDG, "agy-hq", "roots.json")
	if _, err := os.Stat(rootsFile); !os.IsNotExist(err) {
		t.Fatalf("expected hermetic test env not to persist roots.json without opt-in")
	}

	// 3. Explicit test opt-in verifies enterprise roots.json persistence (0600) & daemon fallback
	t.Setenv("HQ_ALLOW_TEST_ROOTS_CACHE", "1")
	if err := PersistFromLiveEnv(fakeVault); err != nil {
		t.Fatalf("PersistFromLiveEnv with opt-in: %v", err)
	}
	st, err := os.Stat(rootsFile)
	if err != nil {
		t.Fatalf("stat roots.json: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("roots.json perm = %o, want 0600", st.Mode().Perm())
	}

	// Simulate background CLI/daemon where ANTIGRAVITY_* env vars are unset
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", "")
	t.Setenv("ANTIGRAVITY_CONFIG_DIR", "")
	r2 := Resolve("")
	if r2.AppDataDir != filepath.Join(tmp, "corp-appdata") {
		t.Fatalf("expected persisted AppDataDir, got %q", r2.AppDataDir)
	}
	if r2.PluginsDir != filepath.Join(tmp, "corp-config", "plugins") {
		t.Fatalf("expected persisted PluginsDir, got %q", r2.PluginsDir)
	}
}

func TestIsTempPathCannotBeSpoofedByTMPDIR(t *testing.T) {
	realTmp := t.TempDir()
	// A real non-temp path must return false even when TMPDIR is pointed directly at it.
	nonTemp := "/srv/real-vault-not-temp/local"
	t.Setenv("TMPDIR", nonTemp)
	if IsTempPath(nonTemp) {
		t.Fatalf("IsTempPath(%q) returned true when TMPDIR was spoofed", nonTemp)
	}
	if !IsTempPath(realTmp) {
		t.Fatal("expected t.TempDir() to be recognized as a temp path")
	}
}

func TestConsoleSidecarLayoutResolution(t *testing.T) {
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "h")
	fakeVault := filepath.Join(tmp, "v")
	fakeApp := filepath.Join(tmp, "app")
	fakeCfg := filepath.Join(tmp, "cfg")
	for _, d := range []string{fakeHome, fakeVault, fakeApp, fakeCfg} {
		_ = os.MkdirAll(d, 0o700)
	}
	t.Setenv("HQ_HOME_DIR", fakeHome)
	t.Setenv("ANTIGRAVITY_APP_DATA_DIR", fakeApp)
	t.Setenv("ANTIGRAVITY_CONFIG_DIR", fakeCfg)
	t.Setenv("PLUGIN_DATA", "")
	t.Setenv("ANTIGRAVITY_EXECUTABLE_DATA_DIR", "")

	// 1. Default (neither installed): plugin_data/agy-hq and namespaced sidecar:// URI.
	if got := ConsoleSidecarMode(fakeVault); got != "" {
		t.Fatalf("expected empty mode, got %q", got)
	}
	if got := ConsoleSidecarURL(fakeVault); got != "sidecar://agy-hq/agy-hq-console/" {
		t.Fatalf("expected plugin sidecar URL, got %q", got)
	}
	if got := ResolveConsolePluginDataDir(fakeVault); got != filepath.Join(fakeApp, "plugin_data", "agy-hq") {
		t.Fatalf("expected plugin_data/agy-hq, got %q", got)
	}

	// 2. Standalone sidecar installed: sidecar_data/agy-hq-console/data and un-namespaced sidecar:// URI.
	standaloneManifest := filepath.Join(fakeCfg, "sidecars", "agy-hq-console", "sidecar.json")
	_ = os.MkdirAll(filepath.Dir(standaloneManifest), 0o755)
	_ = os.WriteFile(standaloneManifest, []byte(`{"sandbox":{}}`), 0o644)
	if got := ConsoleSidecarMode(fakeVault); got != "standalone" {
		t.Fatalf("expected standalone mode, got %q", got)
	}
	if got := ConsoleSidecarURL(fakeVault); got != "sidecar://agy-hq-console/" {
		t.Fatalf("expected standalone sidecar URL, got %q", got)
	}
	if got := ResolveConsolePluginDataDir(fakeVault); got != filepath.Join(fakeApp, "sidecar_data", "agy-hq-console", "data") {
		t.Fatalf("expected standalone sidecar_data/.../data, got %q", got)
	}

	// 3. Global plugin takes precedence over standalone sidecar.
	globalManifest := filepath.Join(fakeCfg, "plugins", "agy-hq", "sidecars", "agy-hq-console", "sidecar.json")
	_ = os.MkdirAll(filepath.Dir(globalManifest), 0o755)
	_ = os.WriteFile(globalManifest, []byte(`{"sandbox":{}}`), 0o644)
	if got := ConsoleSidecarMode(fakeVault); got != "global" {
		t.Fatalf("expected global mode, got %q", got)
	}
	if got := ResolveConsolePluginDataDir(fakeVault); got != filepath.Join(fakeApp, "plugin_data", "agy-hq") {
		t.Fatalf("expected plugin_data/agy-hq, got %q", got)
	}

	// 4. Env overrides take precedence (PLUGIN_DATA then ANTIGRAVITY_EXECUTABLE_DATA_DIR).
	t.Setenv("ANTIGRAVITY_EXECUTABLE_DATA_DIR", filepath.Join(tmp, "exec-data"))
	if got := ResolveConsolePluginDataDir(fakeVault); got != filepath.Join(tmp, "exec-data") {
		t.Fatalf("expected ANTIGRAVITY_EXECUTABLE_DATA_DIR override, got %q", got)
	}
	t.Setenv("PLUGIN_DATA", filepath.Join(tmp, "plug-data"))
	if got := ResolveConsolePluginDataDir(fakeVault); got != filepath.Join(tmp, "plug-data") {
		t.Fatalf("expected PLUGIN_DATA override, got %q", got)
	}

	// 5. Known default socket detection matches legacy and current paths, not custom paths.
	legacy := filepath.Join(fakeApp, "sidecar_data", "agy-hq", "agy-hq-console", "c.sock")
	if !IsKnownDefaultConsoleSocket(fakeVault, legacy) {
		t.Fatalf("expected legacy socket %q recognized as known default", legacy)
	}
	if IsKnownDefaultConsoleSocket(fakeVault, "/tmp/custom-console.sock") {
		t.Fatal("expected custom socket not recognized as known default")
	}
}

func TestIsConsoleSidecarHostEnv(t *testing.T) {
	cases := []struct {
		name string
		conv string
		traj string
		meta string
		want bool
	}{
		{"empty", "", "", "", false},
		{"malformed_json", "", "", "{bad", false},
		{"tool_call", "", "", `{"tool":{"conversationId":"c1"}}`, false},
		{"other_sidecar", "", "", `{"sidecar":{"sidecarId":"other"}}`, false},
		{"mixed_with_conv", "c1", "", `{"sidecar":{"sidecarId":"agy-hq-console"}}`, false},
		{"mixed_with_traj", "", "t1", `{"sidecar":{"sidecarId":"agy-hq-console"}}`, false},
		{"mixed_with_tool_field", "", "", `{"sidecar":{"sidecarId":"agy-hq-console"},"tool":{}}`, false},
		{"mixed_with_root_conv", "", "", `{"sidecar":{"sidecarId":"agy-hq-console"},"rootConversationId":"r1"}`, false},
		{"standalone_sidecar", "", "", `{"sidecar":{"sidecarId":"agy-hq-console","config":{"hasWebUi":true}}}`, true},
		{"plugin_sidecar", "", "", `{"sidecar":{"sidecarId":"agy-hq/agy-hq-console"}}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ANTIGRAVITY_CONVERSATION_ID", tc.conv)
			t.Setenv("ANTIGRAVITY_TRAJECTORY_ID", tc.traj)
			t.Setenv("ANTIGRAVITY_SOURCE_METADATA", tc.meta)
			if got := IsConsoleSidecarHostEnv(); got != tc.want {
				t.Fatalf("IsConsoleSidecarHostEnv() = %v, want %v", got, tc.want)
			}
		})
	}
}

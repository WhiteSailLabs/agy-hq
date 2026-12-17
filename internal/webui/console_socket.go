package webui

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/zjshen14/agy-hq/internal/hostpaths"
)

// ResolveConsoleSocketPath resolves the daemon's AF_UNIX console socket path in RFC-0038 §4.7
// precedence order: explicit --console-socket flag -> custom consoleSocket in daemon.json -> <pluginDataDir>/c.sock.
// Previously auto-derived default paths in daemon.json are refreshed to the active layout's default so
// switching between global/standalone sidecar installs never pins the daemon to a stale socket.
// Returns "" if no candidate fits within hostpaths.MaxUnixSocketPathLen (100 bytes).
func ResolveConsoleSocketPath(vaultDir, explicitFlag, daemonRecorded string) string {
	if p := strings.TrimSpace(explicitFlag); p != "" {
		clean := filepath.Clean(p)
		if len(clean) <= hostpaths.MaxUnixSocketPathLen {
			return clean
		}
		return ""
	}
	if p := strings.TrimSpace(daemonRecorded); p != "" {
		clean := filepath.Clean(p)
		if strings.TrimSpace(vaultDir) == "" || !hostpaths.IsKnownDefaultConsoleSocket(vaultDir, clean) {
			if len(clean) <= hostpaths.MaxUnixSocketPathLen {
				return clean
			}
			return ""
		}
	}
	return hostpaths.DefaultConsoleSocketPath(vaultDir)
}

// ListenConsoleSocket creates a private 0600 AF_UNIX listener at sockPath after verifying POSIX
// sun_path length and refusing symlink targets or parent directories.
func ListenConsoleSocket(sockPath string) (net.Listener, error) {
	clean := filepath.Clean(strings.TrimSpace(sockPath))
	if clean == "" || clean == "." {
		return nil, fmt.Errorf("empty console socket path")
	}
	if len(clean) > hostpaths.MaxUnixSocketPathLen {
		return nil, fmt.Errorf("console socket path %q exceeds %d-byte POSIX sun_path limit", clean, hostpaths.MaxUnixSocketPathLen)
	}
	dir := filepath.Dir(clean)
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("refusing non-directory or symlinked console socket parent %q", dir)
		}
	} else if os.IsNotExist(err) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return nil, fmt.Errorf("create console socket dir %q: %w", dir, mkErr)
		}
	} else {
		return nil, err
	}
	if fi, err := os.Lstat(clean); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlinked console socket %q", clean)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to overwrite non-socket file %q", clean)
		}
		if rmErr := os.Remove(clean); rmErr != nil {
			return nil, fmt.Errorf("remove stale console socket %q: %w", clean, rmErr)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", clean)
	if err != nil {
		return nil, err
	}
	if chErr := os.Chmod(clean, 0o600); chErr != nil {
		_ = ln.Close()
		_ = os.Remove(clean)
		return nil, fmt.Errorf("chmod 0600 %q: %w", clean, chErr)
	}
	return ln, nil
}

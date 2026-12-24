package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

var (
	sharedHQBinOnce sync.Once
	sharedHQBinDir  string
	sharedHQBinPath string
	sharedHQBinErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedHQBinDir != "" {
		_ = os.RemoveAll(sharedHQBinDir)
	}
	os.Exit(code)
}

// sharedTestHQBinary compiles `./cmd/hq` at most once per `go test ./cmd/hq` invocation
// so CLI tests never burn ~65s rebuilding the exact same binary 18 times in CI.
func sharedTestHQBinary(t *testing.T) string {
	t.Helper()
	sharedHQBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "hq-cmd-test-bin-*")
		if err != nil {
			sharedHQBinErr = fmt.Errorf("mkdtemp for shared hq test binary: %w", err)
			return
		}
		sharedHQBinDir = dir
		binName := "hq"
		if runtime.GOOS == "windows" {
			binName = "hq.exe"
		}
		outPath := filepath.Join(dir, binName)
		out, err := exec.Command("go", "build", "-o", outPath, ".").CombinedOutput()
		if err != nil {
			sharedHQBinErr = fmt.Errorf("go build cmd/hq failed: %v (%s)", err, string(out))
			return
		}
		sharedHQBinPath = outPath
	})
	if sharedHQBinErr != nil {
		t.Fatal(sharedHQBinErr)
	}
	return sharedHQBinPath
}

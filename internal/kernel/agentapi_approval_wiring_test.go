package kernel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/approvals"
)

func TestRegisteredLSEnvProvider_DiscoversPersistedLSSessionWithoutAmbientEnv(t *testing.T) {
	if approvals.RegisteredLSEnvProvider == nil {
		t.Fatalf("expected internal/kernel init() to wire approvals.RegisteredLSEnvProvider")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	vaultDir := t.TempDir()
	rawAddr := strings.TrimPrefix(srv.URL, "http://")
	fakeExe := filepath.Join(t.TempDir(), "agentapi")
	if err := os.WriteFile(fakeExe, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sessPath := lsSessionFilePath(vaultDir)
	if err := os.MkdirAll(filepath.Dir(sessPath), 0o700); err != nil {
		t.Fatal(err)
	}
	sessBytes, _ := json.Marshal(lsCredentials{
		RawAddress:  rawAddr,
		BaseURL:     srv.URL,
		CSRFToken:   "persisted-csrf-token",
		AgentAPIExe: fakeExe,
	})
	if err := os.WriteFile(sessPath, sessBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate systemd daemon: no ambient IDE env vars in process environment.
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
	t.Setenv("HQ_DISABLE_LS", "")

	gotAddr, gotCSRF, gotExe, ok := approvals.RegisteredLSEnvProvider(vaultDir)
	if !ok {
		t.Fatalf("expected RegisteredLSEnvProvider to discover persisted ls_session.json")
	}
	if gotAddr != rawAddr || gotCSRF != "persisted-csrf-token" || gotExe != fakeExe {
		t.Fatalf("unexpected LS creds: addr=%q csrf=%q exe=%q", gotAddr, gotCSRF, gotExe)
	}
}

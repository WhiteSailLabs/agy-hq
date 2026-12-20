package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAccountInstanceStrictQuarantineJSONDecode(t *testing.T) {
	rawTrue := []byte(`{
  "schema_version": 1,
  "connector": "gmail",
  "default_account": "work",
  "accounts": {
    "work": {
      "email": "alice@acme.com",
      "strict_quarantine": true,
      "transport_kind": "cli"
    },
    "personal": {
      "email": "alice@example.com",
      "transport_kind": "cli"
    }
  }
}`)
	ic, err := ParseInstanceStrict(rawTrue)
	if err != nil {
		t.Fatalf("ParseInstanceStrict failed: %v", err)
	}
	if !ic.Accounts["work"].StrictQuarantine {
		t.Fatalf("expected work StrictQuarantine=true")
	}
	if ic.Accounts["personal"].StrictQuarantine {
		t.Fatalf("expected personal StrictQuarantine=false by default")
	}
	// Unknown field must still fail strict decode.
	if _, err := ParseInstanceStrict([]byte(`{"schema_version":1,"connector":"gmail","accounts":{"work":{"strict_quarantine":true,"bogus":1}}}`)); err == nil {
		t.Fatalf("expected unknown field in account instance to be rejected")
	}
}

func setupTestGmailRESTToken(t *testing.T, vaultDir string) *string {
	t.Helper()
	tokPath := filepath.Join(vaultDir, "private", "gmail", "read.json")
	if err := os.MkdirAll(filepath.Dir(tokPath), 0o700); err != nil {
		t.Fatal(err)
	}
	payload := map[string]string{
		"access_token": "test-oauth-bearer-val",
		"expiry":       time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}
	b, _ := json.Marshal(payload)
	if err := os.WriteFile(tokPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join("private", "gmail", "read.json")
	return &rel
}

func TestGmailRESTListAndThreadErrorCodes(t *testing.T) {
	cases := []struct {
		name     string
		op       string
		status   int
		wantCode string
	}{
		{name: "list_429", op: "poll", status: http.StatusTooManyRequests, wantCode: "rate_limited"},
		{name: "list_500", op: "poll", status: http.StatusInternalServerError, wantCode: "transient"},
		{name: "list_503", op: "poll", status: http.StatusServiceUnavailable, wantCode: "transient"},
		{name: "list_401", op: "poll", status: http.StatusUnauthorized, wantCode: "auth_expired"},
		{name: "list_403", op: "poll", status: http.StatusForbidden, wantCode: "auth_expired"},
		{name: "list_400", op: "poll", status: http.StatusBadRequest, wantCode: "transient"},
		{name: "thread_429", op: "read_quarantined", status: http.StatusTooManyRequests, wantCode: "rate_limited"},
		{name: "thread_502", op: "read_quarantined", status: http.StatusBadGateway, wantCode: "transient"},
		{name: "thread_401", op: "read_quarantined", status: http.StatusUnauthorized, wantCode: "auth_expired"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":"simulated"}`))
			}))
			defer srv.Close()

			t.Setenv("HQ_GMAIL_API_BASE", srv.URL)
			t.Setenv("HQ_GMAIL_MOCK_DIR", "")

			vaultDir := t.TempDir()
			tokRef := setupTestGmailRESTToken(t, vaultDir)
			rc := ResolvedConnector{
				ID:       "gmail",
				SourceID: "builtin",
				Manifest: ConnectorManifest{
					SchemaVersion: 1,
					ID:            "gmail",
					ChannelKind:   "email",
					Driver:        DriverSpec{Builtin: "gmail"},
				},
			}
			acc := AccountInstance{
				Email:         "alice@example.com",
				TransportKind: "direct_oauth",
				TokenRefs:     TokenRefs{Read: tokRef},
			}
			req := ProtocolRequest{Op: tc.op, MaxItems: 10}
			if tc.op == "read_quarantined" {
				req.Params = map[string]string{"thread_key": "th-1"}
			}
			_, err := evalBuiltinGmail(context.Background(), vaultDir, rc, "default", acc, req, false)
			if err == nil {
				t.Fatalf("expected error for HTTP %d, got nil", tc.status)
			}
			var pe *ProtocolError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *ProtocolError, got %T: %v", err, err)
			}
			if pe.Code != tc.wantCode {
				t.Fatalf("ProtocolError.Code = %q, want %q (err=%v)", pe.Code, tc.wantCode, pe)
			}
		})
	}
}

func TestGmailRESTMessageFetchLoopErrorsAndPartialFailure(t *testing.T) {
	t.Run("auth_expired_401", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/gmail/v1/users/me/messages" {
				_, _ = w.Write([]byte(`{"messages":[{"id":"m1"}]}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		t.Setenv("HQ_GMAIL_API_BASE", srv.URL)
		t.Setenv("HQ_GMAIL_MOCK_DIR", "")

		vaultDir := t.TempDir()
		acc := AccountInstance{Email: "alice@example.com", TransportKind: "direct_oauth", TokenRefs: TokenRefs{Read: setupTestGmailRESTToken(t, vaultDir)}}
		rc := ResolvedConnector{ID: "gmail", SourceID: "builtin", Manifest: ConnectorManifest{SchemaVersion: 1, ID: "gmail", Driver: DriverSpec{Builtin: "gmail"}}}

		_, err := evalBuiltinGmail(context.Background(), vaultDir, rc, "default", acc, ProtocolRequest{Op: "poll", Cursor: "c0"}, false)
		var pe *ProtocolError
		if !errors.As(err, &pe) || pe.Code != "auth_expired" {
			t.Fatalf("expected auth_expired ProtocolError, got %v", err)
		}
	})

	t.Run("rate_limited_429", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/gmail/v1/users/me/messages" {
				_, _ = w.Write([]byte(`{"messages":[{"id":"m1"}]}`))
				return
			}
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()
		t.Setenv("HQ_GMAIL_API_BASE", srv.URL)
		t.Setenv("HQ_GMAIL_MOCK_DIR", "")

		vaultDir := t.TempDir()
		acc := AccountInstance{Email: "alice@example.com", TransportKind: "direct_oauth", TokenRefs: TokenRefs{Read: setupTestGmailRESTToken(t, vaultDir)}}
		rc := ResolvedConnector{ID: "gmail", SourceID: "builtin", Manifest: ConnectorManifest{SchemaVersion: 1, ID: "gmail", Driver: DriverSpec{Builtin: "gmail"}}}

		_, err := evalBuiltinGmail(context.Background(), vaultDir, rc, "default", acc, ProtocolRequest{Op: "poll", Cursor: "c0"}, false)
		var pe *ProtocolError
		if !errors.As(err, &pe) || pe.Code != "rate_limited" {
			t.Fatalf("expected rate_limited ProtocolError, got %v", err)
		}
	})

	t.Run("partial_failure_keeps_healthy_and_holds_cursor", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/gmail/v1/users/me/messages":
				_, _ = w.Write([]byte(`{"messages":[{"id":"m-ok"},{"id":"m-bad"}]}`))
			case "/gmail/v1/users/me/messages/m-ok":
				_, _ = w.Write([]byte(`{"id":"m-ok","threadId":"th-ok","snippet":"hello","payload":{"headers":[{"name":"From","value":"bob@acme.com"},{"name":"To","value":"alice@example.com"},{"name":"Subject","value":"Ping"}]}}`))
			case "/gmail/v1/users/me/messages/m-bad":
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()
		t.Setenv("HQ_GMAIL_API_BASE", srv.URL)
		t.Setenv("HQ_GMAIL_MOCK_DIR", "")

		vaultDir := t.TempDir()
		acc := AccountInstance{Email: "alice@example.com", TransportKind: "direct_oauth", TokenRefs: TokenRefs{Read: setupTestGmailRESTToken(t, vaultDir)}}
		rc := ResolvedConnector{ID: "gmail", SourceID: "builtin", Manifest: ConnectorManifest{SchemaVersion: 1, ID: "gmail", Driver: DriverSpec{Builtin: "gmail"}}}

		resp, err := evalBuiltinGmail(context.Background(), vaultDir, rc, "default", acc, ProtocolRequest{Op: "poll", Cursor: "c-prev"}, false)
		if err != nil {
			t.Fatalf("expected partial success response, got err: %v", err)
		}
		if !resp.PartialFailure || resp.StderrWarning == "" {
			t.Fatalf("expected PartialFailure=true with StderrWarning, got %+v", resp)
		}
		if len(resp.Items) != 1 || resp.Items[0].ItemID != "m-ok" {
			t.Fatalf("expected 1 healthy item m-ok, got %+v", resp.Items)
		}
		if resp.NextCursor != "c-prev" {
			t.Fatalf("expected cursor held at c-prev on partial failure, got %q", resp.NextCursor)
		}
	})

	t.Run("all_message_fetches_fail_returns_transient_error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/gmail/v1/users/me/messages" {
				_, _ = w.Write([]byte(`{"messages":[{"id":"m1"}]}`))
				return
			}
			// Simulate abrupt TCP close (mErr != nil).
			hj, ok := w.(http.Hijacker)
			if ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		t.Setenv("HQ_GMAIL_API_BASE", srv.URL)
		t.Setenv("HQ_GMAIL_MOCK_DIR", "")

		vaultDir := t.TempDir()
		acc := AccountInstance{Email: "alice@example.com", TransportKind: "direct_oauth", TokenRefs: TokenRefs{Read: setupTestGmailRESTToken(t, vaultDir)}}
		rc := ResolvedConnector{ID: "gmail", SourceID: "builtin", Manifest: ConnectorManifest{SchemaVersion: 1, ID: "gmail", Driver: DriverSpec{Builtin: "gmail"}}}

		_, err := evalBuiltinGmail(context.Background(), vaultDir, rc, "default", acc, ProtocolRequest{Op: "poll"}, false)
		var pe *ProtocolError
		if !errors.As(err, &pe) || pe.Code != "transient" {
			t.Fatalf("expected transient ProtocolError when all message fetches fail, got %v", err)
		}
	})
}

func TestGChatPollEmptyWatchSpacesAndNoTransportErrors(t *testing.T) {
	t.Setenv("HQ_GCHAT_MOCK_DIR", "")
	vaultDir := t.TempDir()

	// 1. CLI transport with empty watch_spaces on poll -> permanent error.
	rcCLI := ResolvedConnector{
		ID:       "gchat",
		SourceID: "builtin",
		Manifest: ConnectorManifest{
			SchemaVersion: 1,
			ID:            "gchat",
			ChannelKind:   "chat",
			Driver:        DriverSpec{Builtin: "gchat"},
			Transport: TransportSpec{
				Kind: "cli",
				CLI:  &CLITransportSpec{Path: "/usr/bin/true"},
			},
		},
	}
	for _, spaces := range [][]string{nil, {}, {"  ", ""}} {
		_, err := evalBuiltinGChat(context.Background(), vaultDir, rcCLI, "default", AccountInstance{
			TransportKind: "cli",
			WatchSpaces:   spaces,
		}, ProtocolRequest{Op: "poll"}, false)
		var pe *ProtocolError
		if !errors.As(err, &pe) || pe.Code != "permanent" || !strings.Contains(pe.Message, "no configured watch_spaces") {
			t.Fatalf("spaces=%v: expected permanent no configured watch_spaces error, got %v", spaces, err)
		}
	}

	// 2. No transport matched on poll -> permanent error.
	rcNone := ResolvedConnector{
		ID:       "gchat",
		SourceID: "builtin",
		Manifest: ConnectorManifest{
			SchemaVersion: 1,
			ID:            "gchat",
			ChannelKind:   "chat",
			Driver:        DriverSpec{Builtin: "gchat"},
		},
	}
	_, err := evalBuiltinGChat(context.Background(), vaultDir, rcNone, "default", AccountInstance{}, ProtocolRequest{Op: "poll"}, false)
	var pe *ProtocolError
	if !errors.As(err, &pe) || pe.Code != "permanent" || !strings.Contains(pe.Message, "no configured poll transport") {
		t.Fatalf("expected permanent no configured poll transport error, got %v", err)
	}
}

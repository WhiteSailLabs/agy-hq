package connector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
)

func TestRunSubprocessStream(t *testing.T) {
	dir := t.TempDir()

	// Helper script emitting N bytes (or infinite stream when N == -1) and optional exit code.
	scriptPath := filepath.Join(dir, "emit.sh")
	script := `#!/bin/sh
mode="$1"
count="$2"
code="${3:-0}"
case "$mode" in
  exact)
    dd if=/dev/zero bs=1 count="$count" 2>/dev/null | tr '\0' 'a'
    exit "$code"
    ;;
  forever)
    yes "0123456789abcdef" 2>/dev/null
    ;;
esac
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write emit.sh: %v", err)
	}

	// 1. Exact-limit succeeds cleanly (1-byte EOF probe must not false-trigger).
	var got []byte
	n, _, err := RunSubprocessStream(context.Background(), SubprocessSpec{
		Binary:         scriptPath,
		Args:           []string{"exact", "1024", "0"},
		Timeout:        5 * time.Second,
		MaxStdoutBytes: 1024,
	}, func(r io.Reader) error {
		var rErr error
		got, rErr = io.ReadAll(r)
		return rErr
	})
	if err != nil {
		t.Fatalf("expected exact-limit success, got err=%v", err)
	}
	if n != 1024 || len(got) != 1024 {
		t.Fatalf("expected 1024 bytes, got n=%d len=%d", n, len(got))
	}

	// 2. Limit+1 overflows, wraps both ErrSubprocessStdoutExceeded and ErrPayloadTooLarge,
	// and beats consumer error.
	sentinelConsume := errors.New("consumer stopped early")
	nOver, _, errOver := RunSubprocessStream(context.Background(), SubprocessSpec{
		Binary:         scriptPath,
		Args:           []string{"exact", "1025", "0"},
		Timeout:        5 * time.Second,
		MaxStdoutBytes: 1024,
	}, func(r io.Reader) error {
		_, _ = io.ReadAll(r)
		return sentinelConsume
	})
	if !errors.Is(errOver, ErrSubprocessStdoutExceeded) || !errors.Is(errOver, ErrPayloadTooLarge) {
		t.Fatalf("expected SubprocessStdoutLimitError wrapping both sentinels, got %v", errOver)
	}
	if errors.Is(errOver, sentinelConsume) {
		t.Fatalf("expected overflow error to take precedence over consumeErr, got %v", errOver)
	}
	if nOver <= 1024 {
		t.Fatalf("expected bytesRead > 1024 on overflow, got %d", nOver)
	}

	// 3. Infinite runaway producer is killed promptly via process group kill when cap exceeded.
	start := time.Now()
	_, _, errForever := RunSubprocessStream(context.Background(), SubprocessSpec{
		Binary:         scriptPath,
		Args:           []string{"forever"},
		Timeout:        10 * time.Second,
		MaxStdoutBytes: 4096,
	}, func(r io.Reader) error {
		_, _ = io.Copy(io.Discard, r)
		return nil
	})
	if !errors.Is(errForever, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge on runaway stream, got %v", errForever)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("expected prompt kill on overflow, took %s", elapsed)
	}

	// 4. Early consumer return under cap unconditionally drains remaining stdout without deadlock.
	nDrain, _, errDrain := RunSubprocessStream(context.Background(), SubprocessSpec{
		Binary:         scriptPath,
		Args:           []string{"exact", "4096", "0"},
		Timeout:        5 * time.Second,
		MaxStdoutBytes: 8192,
	}, func(r io.Reader) error {
		buf := make([]byte, 32)
		_, rErr := io.ReadFull(r, buf)
		return rErr
	})
	if errDrain != nil {
		t.Fatalf("expected clean drain on early consumer return, got %v", errDrain)
	}
	if nDrain != 4096 {
		t.Fatalf("expected total drained bytesRead=4096, got %d", nDrain)
	}

	// 5. Non-zero exit waitErr beats consumeErr when under cap.
	_, _, errExit := RunSubprocessStream(context.Background(), SubprocessSpec{
		Binary:         scriptPath,
		Args:           []string{"exact", "16", "2"},
		Timeout:        5 * time.Second,
		MaxStdoutBytes: 1024,
	}, func(r io.Reader) error {
		_, _ = io.Copy(io.Discard, r)
		return sentinelConsume
	})
	if errExit == nil || errors.Is(errExit, sentinelConsume) {
		t.Fatalf("expected waitErr to take precedence over consumeErr, got %v", errExit)
	}
}

func TestDecodeGmailMessagesStreamKeyOrderAndRFC5322(t *testing.T) {
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

	// Craft JSON with:
	// - Msg 1: alphabetical keys ("body" BEFORE "mimeType", "headers" BEFORE "mimeType"),
	//          huge text/html (discarded because text/plain exists -> BodyTruncated=false),
	//          junk headers (References, ARC-Seal) dropped while Precedence/List-Id kept.
	// - Msg 2: "parts" BEFORE "body" (parent text/plain must win over child text/plain in pre-order!),
	//          AND "payload" BEFORE top-level "plainBody"/"subject" (top-level wins per ParseRawMail).
	// - Msg 3: oversized text/plain (> 256 B cap with multi-byte UTF-8) -> BodyTruncated=true, valid UTF-8.
	// - Msg 4: oversized malformed From containing owner@example.com -> MUST fail closed (""),
	//          oversized valid To (> 128 KiB) preserves complete addresses,
	//          oversized Authentication-Results (> 16 KiB) prioritizes dkim=pass clause on ';' boundaries.
	bigHTML := strings.Repeat("<p>discarded html</p>", 5000)
	bigPlainUTF8 := strings.Repeat("你", 200) // 600 bytes > 256 byte cap
	malformedHugeFrom := strings.Repeat(`"Bad Display `, 400) + `owner@example.com <not-closed`
	var hugeToParts []string
	for i := 0; i < 6000; i++ {
		hugeToParts = append(hugeToParts, fmt.Sprintf("User %d <u%04d@example.com>", i, i))
	}
	hugeTo := strings.Join(hugeToParts, ", ")
	hugeAuthRes := strings.Repeat("x-noise=none header.d=noise.invalid; ", 600) + "dkim=pass header.d=example.com; spf=pass smtp.mailfrom=example.com"

	rawJSON := fmt.Sprintf(`{
  "nextPageToken": "tok-page-2",
  "messages": [
    {
      "id": "m1",
      "threadId": "th1",
      "internalDate": "1734900000000",
      "payload": {
        "headers": [
          {"value": "Alice <alice@example.com>", "name": "From"},
          {"name": "To", "value": "owner@example.com"},
          {"name": "Subject", "value": "Alpha order"},
          {"name": "References", "value": "%s"},
          {"name": "ARC-Seal", "value": "i=1; a=rsa-sha256;"},
          {"name": "Precedence", "value": "bulk"},
          {"name": "List-Id", "value": "<news.example.com>"}
        ],
        "mimeType": "multipart/alternative",
        "parts": [
          {"body": {"data": "%s"}, "headers": [{"name": "Content-Type", "value": "text/html"}], "mimeType": "text/html"},
          {"body": {"data": "%s"}, "mimeType": "text/plain"}
        ]
      }
    },
    {
      "id": "m2",
      "threadId": "th1",
      "payload": {
        "headers": [{"name": "Subject", "value": "Payload subject"}],
        "parts": [
          {"body": {"data": "%s"}, "mimeType": "text/plain"}
        ],
        "body": {"data": "%s"},
        "mimeType": "text/plain"
      },
      "plainBody": "Top-level plain wins",
      "subject": "Top-level subject wins"
    },
    {
      "id": "m3",
      "threadId": "th1",
      "payload": {
        "headers": [{"name": "From", "value": "bob@example.com"}],
        "body": {"data": "%s"},
        "mimeType": "text/plain"
      }
    },
    {
      "id": "m4",
      "threadId": "th1",
      "payload": {
        "headers": [
          {"name": "From", "value": %s},
          {"name": "To", "value": %s},
          {"name": "Authentication-Results", "value": %s}
        ],
        "body": {"data": "%s"},
        "mimeType": "text/plain"
      }
    }
  ]
}`,
		strings.Repeat("<ref@example.com> ", 500),
		b64(bigHTML),
		b64("Concise plain text"),
		b64("Child plain"),
		b64("Parent plain"),
		b64(bigPlainUTF8),
		mustMarshalJSONString(t, malformedHugeFrom),
		mustMarshalJSONString(t, hugeTo),
		mustMarshalJSONString(t, hugeAuthRes),
		b64("msg 4 body"),
	)

	msgs, nextTok, err := DecodeGmailMessagesStream(strings.NewReader(rawJSON), 256, 1024*1024)
	if err != nil {
		t.Fatalf("DecodeGmailMessagesStream: %v", err)
	}
	if nextTok != "tok-page-2" || len(msgs) != 4 {
		t.Fatalf("expected 4 msgs + tok-page-2, got len=%d tok=%q", len(msgs), nextTok)
	}

	// Verify Msg 1: text/plain won, huge HTML dropped without marking BodyTruncated, junk headers dropped, bulk headers kept.
	if msgs[0].PlainBody != "Concise plain text" || msgs[0].HTMLBody != "" || msgs[0].BodyTruncated {
		t.Fatalf("msg 1 unexpected body/truncation: plain=%q html=%q trunc=%v", msgs[0].PlainBody, msgs[0].HTMLBody, msgs[0].BodyTruncated)
	}
	hasPrec, hasRef := false, false
	for _, h := range msgs[0].Payload.Headers {
		switch strings.ToLower(h.Name) {
		case "precedence":
			hasPrec = true
		case "references", "arc-seal":
			hasRef = true
		}
	}
	if !hasPrec || hasRef {
		t.Fatalf("expected Precedence retained and References/ARC-Seal dropped, headers=%+v", msgs[0].Payload.Headers)
	}

	// Verify Msg 2: top-level plainBody and subject win even when payload came first.
	p2 := ParseRawMail(msgs[1])
	if p2.PlainBody != "Top-level plain wins" || p2.Subject != "Top-level subject wins" {
		t.Fatalf("msg 2 top-level precedence broken: plain=%q subj=%q", p2.PlainBody, p2.Subject)
	}

	// Verify parts-before-body pre-order without top-level override.
	preOrderJSON := fmt.Sprintf(`[{"id":"po1","payload":{"parts":[{"body":{"data":"%s"},"mimeType":"text/plain"}],"body":{"data":"%s"},"mimeType":"text/plain"}}]`,
		b64("child-plain"), b64("parent-plain"))
	poMsgs, _, err := DecodeGmailMessagesStream(strings.NewReader(preOrderJSON), 256, 1024)
	if err != nil || len(poMsgs) != 1 || poMsgs[0].PlainBody != "parent-plain" {
		t.Fatalf("expected parent-plain pre-order win when parts precede body, got %+v err=%v", poMsgs, err)
	}

	// Verify Msg 3: UTF-8 safe truncation + BodyTruncated=true.
	if !msgs[2].BodyTruncated || !utf8.ValidString(msgs[2].PlainBody) || len(msgs[2].PlainBody) > 256 {
		t.Fatalf("msg 3 invalid UTF-8 truncation: trunc=%v len=%d valid=%v", msgs[2].BodyTruncated, len(msgs[2].PlainBody), utf8.ValidString(msgs[2].PlainBody))
	}

	// Verify Msg 4: fail-closed malformed From prevents ownerEmail spoofing in computeAuthenticatedEmailParticipants!
	p4 := ParseRawMail(msgs[3])
	if p4.From != "" {
		t.Fatalf("expected oversized malformed From to fail closed as empty string, got %q", p4.From)
	}
	authParts := computeAuthenticatedEmailParticipants("owner@example.com", []RawMailMessage{msgs[3]}, false)
	if len(authParts) != 1 || authParts[0] != "owner@example.com" {
		t.Fatalf("malformed From leaked To/Cc into AuthenticatedParticipants: %+v", authParts)
	}
	// Oversized valid To preserved valid addresses within 128 KiB cap.
	if len(p4.To) == 0 || len(p4.To) > maxMailRecipHeaderBytes {
		t.Fatalf("expected bounded valid To header, len=%d", len(p4.To))
	}
	if addrs, aErr := ParseRFC5322Emails(p4.To); aErr != nil || len(addrs) < 100 {
		t.Fatalf("expected valid rejoined To addresses, err=%v count=%d", aErr, len(addrs))
	}
	// Oversized Authentication-Results kept dkim=pass intact for alignment.
	if len(p4.AuthResults) > maxMailAuthResultsBytes || !IsDKIMOrSPFAligned("alice@example.com", p4.AuthResults, false) {
		t.Fatalf("expected capped Authentication-Results to preserve DKIM alignment, len=%d", len(p4.AuthResults))
	}

	// Verify rolling totalBodyBudget trims oldest messages first while keeping newest intact.
	rollingJSON := fmt.Sprintf(`[
		{"id":"r1","plainBody":"%s"},
		{"id":"r2","plainBody":"%s"},
		{"id":"r3","plainBody":"Newest message stays completely intact"}
	]`, strings.Repeat("O", 500), strings.Repeat("M", 500))
	rMsgs, _, err := DecodeGmailMessagesStream(strings.NewReader(rollingJSON), 1024, 650)
	if err != nil || len(rMsgs) != 3 {
		t.Fatalf("rolling budget decode failed: err=%v len=%d", err, len(rMsgs))
	}
	if !rMsgs[0].BodyTruncated || rMsgs[2].BodyTruncated || rMsgs[2].PlainBody != "Newest message stays completely intact" {
		t.Fatalf("expected oldest trimmed and newest intact, got r0.trunc=%v r2.trunc=%v r2.body=%q", rMsgs[0].BodyTruncated, rMsgs[2].BodyTruncated, rMsgs[2].PlainBody)
	}
}

func TestGmailCLIStreamingExceeds8MiBAndEmitsPayloadMetric(t *testing.T) {
	vaultDir := t.TempDir()
	binDir := filepath.Join(vaultDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Emit a ~9.2 MiB Gmail thread JSON (> old 8 MiB cliff) with huge text/html and normal text/plain.
	payloadPath := filepath.Join(vaultDir, "big-thread.json")
	htmlChunk := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("<div>large html payload block</div>", 9000)))
	plainChunk := base64.RawURLEncoding.EncodeToString([]byte("Important reply text in long thread"))
	var sb strings.Builder
	sb.WriteString(`{"messages":[`)
	for i := 0; i < 25; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"id":"m%02d","threadId":"th-9mb","internalDate":"173490000%04d","payload":{"headers":[{"name":"From","value":"alice@example.com"},{"name":"To","value":"owner@example.com"},{"name":"Subject","value":"Long Thread"},{"name":"Authentication-Results","value":"dkim=pass header.d=example.com"}],"mimeType":"multipart/alternative","parts":[{"body":{"data":"%s"},"mimeType":"text/html"},{"body":{"data":"%s"},"mimeType":"text/plain"}]}}`,
			i, i, htmlChunk, plainChunk)
	}
	sb.WriteString(`]}`)
	if sb.Len() <= MaxSubprocessStdoutBytes {
		t.Fatalf("test fixture must exceed 8 MiB, got %d bytes", sb.Len())
	}
	if err := os.WriteFile(payloadPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeCLI := filepath.Join(binDir, "fake-gmail.sh")
	if err := os.WriteFile(fakeCLI, []byte("#!/bin/sh\ncat "+payloadPath+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	connDir := filepath.Join(vaultDir, "connectors", "gmail")
	if err := os.MkdirAll(connDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := `{
  "schema_version": 1,
  "id": "gmail",
  "description": "Test Gmail CLI connector",
  "channel_kind": "email",
  "driver": {"builtin": "gmail"},
  "transport": {
    "kind": "cli",
    "cli": {
      "path": "` + fakeCLI + `",
      "verbs": {
        "get_thread": ["get-thread", "--thread={{thread_key}}"]
      }
    }
  },
  "capabilities": {
    "poll": {"enabled": true},
    "read_quarantined": {"enabled": true}
  }
}`
	if err := os.WriteFile(filepath.Join(connDir, "connector.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveInstance(context.Background(), vaultDir, InstanceConfig{
		SchemaVersion:  ConnectorSchemaVersion,
		Connector:      "gmail",
		DefaultAccount: "work",
		Accounts: map[string]AccountInstance{
			"work": {Email: "owner@example.com", TransportKind: "cli"},
		},
	}); err != nil {
		t.Fatalf("SaveInstance: %v", err)
	}
	// Trust vault-local fake CLI.
	if err := trustVaultBinForTest(vaultDir); err != nil {
		t.Fatalf("trustVaultBinForTest: %v", err)
	}

	qt, err := ReadQuarantined(context.Background(), vaultDir, "gmail", "work", "th-9mb", true)
	if err != nil {
		t.Fatalf("expected >8 MiB Gmail thread to stream cleanly, got err=%v", err)
	}
	if len(qt.Messages) != 25 || qt.HeadItemID != "m24" || qt.TruncatedMessageCount() != 0 {
		t.Fatalf("unexpected streamed thread: len=%d head=%q trunc=%d", len(qt.Messages), qt.HeadItemID, qt.TruncatedMessageCount())
	}
	if qt.Messages[24].Body != "Important reply text in long thread" {
		t.Fatalf("unexpected newest body: %q", qt.Messages[24].Body)
	}

	metrics.Flush()
	dayPath := metrics.DailyFilePath(vaultDir, time.Now().UTC())
	rawMetrics, rErr := os.ReadFile(dayPath)
	if rErr != nil || !strings.Contains(string(rawMetrics), `"name":"connector.payload.bytes"`) {
		t.Fatalf("expected connector.payload.bytes metric in %s, err=%v", dayPath, rErr)
	}
}

func TestDirectOAuthRESTBoundsAndRFC0036P02(t *testing.T) {
	// 1. RefreshableOAuthToken > 1 MiB MUST return Code="transient" WITHOUT wrapping ErrPayloadTooLarge.
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"access_token":"`))
		chunk := bytes.Repeat([]byte("A"), 64*1024)
		for written := 0; written <= MaxOAuthRefreshRespBytes+64*1024; written += len(chunk) {
			_, _ = w.Write(chunk)
		}
		_, _ = w.Write([]byte(`"}`))
	}))
	defer oauthSrv.Close()

	tokPath := filepath.Join(t.TempDir(), "token.json")
	tokJSON := fmt.Sprintf(`{"access_token":"expired","refresh_token":"r1","client_id":"cid","client_secret":"sec","token_uri":"%s","expiry":"2020-01-01T00:00:00Z"}`, oauthSrv.URL)
	if err := os.WriteFile(tokPath, []byte(tokJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := RefreshableOAuthToken(tokPath)
	var pe *ProtocolError
	if !errors.As(err, &pe) || pe.Code != "transient" {
		t.Fatalf("expected transient ProtocolError on oversized OAuth refresh, got %v", err)
	}
	if errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("RFC-0036 P0-2 violation: OAuth refresh overflow must NOT wrap ErrPayloadTooLarge: %v", err)
	}

	// 2. Gmail REST messages.list (> 8 MiB) and messages.get (> 16 MiB) return payload_too_large wrapping ErrPayloadTooLarge.
	var mode string
	gmailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "oversize_list":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"messages":[{"id":"m1"}],"padding":"`))
			chunk := bytes.Repeat([]byte("L"), 64*1024)
			for written := 0; written <= MaxGmailListRESTBytes+64*1024; written += len(chunk) {
				_, _ = w.Write(chunk)
			}
			_, _ = w.Write([]byte(`"}`))
		case "oversize_msg":
			if strings.Contains(r.URL.Path, "/messages/m1") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"m1","plainBody":"`))
				chunk := bytes.Repeat([]byte("M"), 64*1024)
				for written := 0; written <= MaxGmailMessageRESTBytes+64*1024; written += len(chunk) {
					_, _ = w.Write(chunk)
				}
				_, _ = w.Write([]byte(`"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"messages":[{"id":"m1"}]}`))
		}
	}))
	defer gmailSrv.Close()
	t.Setenv("HQ_GMAIL_API_BASE", gmailSrv.URL)

	vaultDir := t.TempDir()
	validTokPath := filepath.Join(vaultDir, "private", "gmail-tok.json")
	_ = os.MkdirAll(filepath.Dir(validTokPath), 0o700)
	_ = os.WriteFile(validTokPath, []byte(`{"access_token":"live-tok","expiry":"2099-01-01T00:00:00Z"}`), 0o600)
	relTok := "private/gmail-tok.json"
	if err := SaveInstance(context.Background(), vaultDir, InstanceConfig{
		SchemaVersion:  ConnectorSchemaVersion,
		Connector:      "gmail",
		DefaultAccount: "personal",
		Accounts: map[string]AccountInstance{
			"personal": {Email: "owner@example.com", TokenRefs: TokenRefs{Read: &relTok}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	mode = "oversize_list"
	_, listErr := Poll(context.Background(), vaultDir, "gmail", "personal", "", "", 10, false)
	if !errors.Is(listErr, ErrPayloadTooLarge) || classifyErrCode(listErr) != "payload_too_large" {
		t.Fatalf("expected payload_too_large wrapping ErrPayloadTooLarge on list overflow, got %v (code=%s)", listErr, classifyErrCode(listErr))
	}

	mode = "oversize_msg"
	_, msgErr := Poll(context.Background(), vaultDir, "gmail", "personal", "", "", 10, false)
	if !errors.Is(msgErr, ErrPayloadTooLarge) || classifyErrCode(msgErr) != "payload_too_large" {
		t.Fatalf("expected payload_too_large wrapping ErrPayloadTooLarge when sole message overflows, got %v (code=%s)", msgErr, classifyErrCode(msgErr))
	}
}

func TestMapCLIOutputStreamAndChildItemsAndGCal(t *testing.T) {
	// 1. canStreamJSONMap gating rules.
	if canStreamJSONMap(JSONMapSpec{ChildItems: &ChildItemsSpec{Pointer: "/comments"}}) {
		t.Fatalf("ChildItems spec must NOT stream")
	}
	if canStreamJSONMap(JSONMapSpec{ItemsPointer: "", NextCursorPointer: "/next"}) {
		t.Fatalf("single-object cursor spec without ItemsPointer must NOT stream")
	}
	if !canStreamJSONMap(JSONMapSpec{Format: "ndjson"}) {
		t.Fatalf("ndjson spec must stream")
	}
	if !canStreamJSONMap(JSONMapSpec{ItemsPointer: "/messages", NextPagePointer: "/nextPageToken"}) {
		t.Fatalf("gchat-style /messages + /nextPageToken must stream")
	}
	if !canStreamJSONMap(JSONMapSpec{ItemsPointer: "/data/search/nodes", NextCursorPointer: "/data/search/pageInfo/endCursor"}) {
		t.Fatalf("github-style nested ItemsPointer + nested cursor must stream")
	}

	// 2. Streaming nested object with cursor AFTER items array + body cap.
	nestedJSON := fmt.Sprintf(`{"data":{"search":{"nodes":[{"id":"pr-1","body":"%s"},{"id":"pr-2","body":"short"}],"pageInfo":{"endCursor":"cur-99"}}}}`, strings.Repeat("x", 300))
	spec := JSONMapSpec{
		ItemsPointer:      "/data/search/nodes",
		NextCursorPointer: "/data/search/pageInfo/endCursor",
		ItemID:            "/id",
		Body:              "/body",
	}
	items, cur, _, err := MapCLIOutputStream(strings.NewReader(nestedJSON), spec, 128)
	if err != nil {
		t.Fatalf("MapCLIOutputStream(nested): %v", err)
	}
	if cur != "cur-99" || len(items) != 2 {
		t.Fatalf("expected cur-99 and 2 items, got cur=%q len=%d", cur, len(items))
	}
	if !items[0].BodyTruncated || len(items[0].Body) > 128 || items[1].BodyTruncated {
		t.Fatalf("unexpected truncation flags: item0=%+v item1=%+v", items[0], items[1])
	}

	// 3. Streaming NDJSON with >1 MiB line (no bufio.Scanner 1 MiB failure) + Gerrit stats footer skipping.
	hugeLine := fmt.Sprintf(`{"id":"nd-1","body":"%s"}`+"\n"+`{"type":"stats","rowCount":1}`+"\n", strings.Repeat("Z", 1200*1024))
	ndItems, _, _, err := MapCLIOutputStream(strings.NewReader(hugeLine), JSONMapSpec{Format: "ndjson", ItemID: "/id", Body: "/body"}, 256)
	if err != nil {
		t.Fatalf("MapCLIOutputStream(ndjson >1MiB line): %v", err)
	}
	if len(ndItems) != 1 || ndItems[0].ItemID != "nd-1" || !ndItems[0].BodyTruncated || len(ndItems[0].Body) > 256 {
		t.Fatalf("unexpected NDJSON streamed output: %+v", ndItems)
	}

	// 4. ChildItems caps both parent and child bodies with BodyTruncated=true.
	prJSON := fmt.Sprintf(`{"id":"pr-7","title":"Big PR","body":"%s","comments":[{"id":"c1","body":"%s"},{"id":"c2","body":"ok"}]}`,
		strings.Repeat("P", 300), strings.Repeat("C", 300))
	prItems, _, _, err := MapCLIOutputWithLimit([]byte(prJSON), JSONMapSpec{
		ItemID:        "/id",
		SubjectOrRoom: "/title",
		Body:          "/body",
		ChildItems: &ChildItemsSpec{
			Pointer: "/comments",
			ItemID:  "/id",
			Body:    "/body",
		},
	}, 128)
	if err != nil || len(prItems) != 3 {
		t.Fatalf("expected 3 items (parent + 2 comments), got len=%d err=%v", len(prItems), err)
	}
	if !prItems[0].BodyTruncated || !prItems[1].BodyTruncated || prItems[2].BodyTruncated {
		t.Fatalf("expected parent and first child truncated, second intact: %+v", prItems)
	}

	// 5. buildGCalQuarantinedThread propagates BodyTruncated.
	gcalResp := buildGCalQuarantinedThread("gcalendar", "work", "ev-1", []NormalizedItem{
		{ItemID: "ev-1", ThreadKey: "ev-1", SubjectOrRoom: "Design Review", Body: "truncated body", BodyTruncated: true},
	})
	if gcalResp.Thread == nil || gcalResp.Thread.TruncatedMessageCount() != 1 {
		t.Fatalf("expected gcalendar QuarantinedThread to propagate BodyTruncated, got %+v", gcalResp.Thread)
	}
}

func mustMarshalJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func trustVaultBinForTest(vaultDir string) error {
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		return err
	}
	b, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	return extension.ApplyTrustBundle(vaultDir, b)
}

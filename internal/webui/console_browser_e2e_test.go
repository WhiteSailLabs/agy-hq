package webui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

// findHeadlessChrome locates a local Chrome/Chromium binary for real-DOM browser E2E verification.
func findHeadlessChrome() string {
	for _, cand := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(cand); err == nil && p != "" {
			return p
		}
	}
	for _, abs := range []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
	} {
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			return abs
		}
	}
	return ""
}

// miniCDPClient is a minimal zero-dependency RFC 6455 loopback Chrome DevTools Protocol client
// used exclusively by browser E2E tests so go.mod stays 100% pure Go stdlib (Gate H4-A).
type miniCDPClient struct {
	conn   net.Conn
	br     *bufio.Reader
	nextID int
}

func dialMiniCDP(ctx context.Context, wsURL string) (*miniCDPClient, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	path := u.RequestURI()
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, secKey,
	)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket upgrade failed: %q err=%v", strings.TrimSpace(statusLine), err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &miniCDPClient{conn: conn, br: br}, nil
}

func (c *miniCDPClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *miniCDPClient) writeTextFrame(payload []byte) error {
	var hdr bytes.Buffer
	hdr.WriteByte(0x81) // FIN=1, opcode=text
	n := len(payload)
	switch {
	case n < 126:
		hdr.WriteByte(0x80 | byte(n))
	case n <= 0xffff:
		hdr.WriteByte(0x80 | 126)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		hdr.Write(b[:])
	default:
		hdr.WriteByte(0x80 | 127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		hdr.Write(b[:])
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	hdr.Write(mask[:])
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	hdr.Write(masked)
	_, err := c.conn.Write(hdr.Bytes())
	return err
}

func (c *miniCDPClient) readMessage(deadline time.Time) ([]byte, error) {
	_ = c.conn.SetReadDeadline(deadline)
	var full bytes.Buffer
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return nil, err
		}
		fin := (h[0] & 0x80) != 0
		opcode := h[0] & 0x0f
		masked := (h[1] & 0x80) != 0
		plen := uint64(h[1] & 0x7f)
		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			plen = binary.BigEndian.Uint64(ext[:])
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return nil, err
			}
		}
		body := make([]byte, plen)
		if _, err := io.ReadFull(c.br, body); err != nil {
			return nil, err
		}
		if masked {
			for i := range body {
				body[i] ^= maskKey[i%4]
			}
		}
		if opcode == 0x8 {
			return nil, io.EOF
		}
		if opcode == 0x9 || opcode == 0xA {
			continue // ignore ping/pong control frames
		}
		full.Write(body)
		if fin {
			return full.Bytes(), nil
		}
	}
}

func (c *miniCDPClient) call(method string, params map[string]interface{}, timeout time.Duration) (json.RawMessage, error) {
	c.nextID++
	id := c.nextID
	reqObj := map[string]interface{}{"id": id, "method": method}
	if params != nil {
		reqObj["params"] = params
	}
	raw, err := json.Marshal(reqObj)
	if err != nil {
		return nil, err
	}
	if err := c.writeTextFrame(raw); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		msg, err := c.readMessage(deadline)
		if err != nil {
			return nil, err
		}
		var env struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(msg, &env); err != nil || env.ID != id {
			continue // ignore async CDP events
		}
		if env.Error != nil {
			return nil, fmt.Errorf("CDP %s error %d: %s", method, env.Error.Code, env.Error.Message)
		}
		return env.Result, nil
	}
}

func (c *miniCDPClient) evalJSON(expr string, timeout time.Duration) (json.RawMessage, error) {
	resRaw, err := c.call("Runtime.evaluate", map[string]interface{}{
		"expression":    expr,
		"awaitPromise":  true,
		"returnByValue": true,
	}, timeout)
	if err != nil {
		return nil, err
	}
	var out struct {
		Result struct {
			Type        string          `json:"type"`
			Value       json.RawMessage `json:"value"`
			Description string          `json:"description"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text      string `json:"text"`
			Exception *struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(resRaw, &out); err != nil {
		return nil, err
	}
	if out.ExceptionDetails != nil {
		desc := out.ExceptionDetails.Text
		if out.ExceptionDetails.Exception != nil && out.ExceptionDetails.Exception.Description != "" {
			desc = out.ExceptionDetails.Exception.Description
		}
		return nil, errors.New("JS exception: " + desc)
	}
	return out.Result.Value, nil
}

func (c *miniCDPClient) waitFor(t *testing.T, label, jsPredicate string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		val, err := c.evalJSON("Boolean("+jsPredicate+")", 2*time.Second)
		if err == nil && strings.TrimSpace(string(val)) == "true" {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	diag, _ := c.evalJSON(`({ href: location.href, title: document.title, cards: Array.from(document.querySelectorAll('[data-card-id]')).map(e => e.getAttribute('data-card-id')), hasLatest: typeof latestState !== 'undefined' && Boolean(latestState), pop: (document.querySelector('.hq-popover') || {}).textContent || '', body: (document.body && document.body.innerText || '').slice(0, 300) })`, 2*time.Second)
	t.Fatalf("timed out waiting for %s (%s)\npage diag: %s", label, jsPredicate, string(diag))
}

type sharedHeadlessChrome struct {
	mu          sync.Mutex
	cmd         *exec.Cmd
	userDataDir string
	debugPort   string
	browserWS   string
	stderrBuf   *lockedBuffer
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < 64*1024 {
		return b.buf.Write(p)
	}
	return len(p), nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var (
	sharedChromeMu   sync.Mutex
	sharedChromeInst *sharedHeadlessChrome
)

func closeSharedTestChrome() {
	sharedChromeMu.Lock()
	inst := sharedChromeInst
	sharedChromeInst = nil
	sharedChromeMu.Unlock()
	if inst == nil {
		return
	}
	if inst.browserWS != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if bcdp, err := dialMiniCDP(ctx, inst.browserWS); err == nil {
			_, _ = bcdp.call("Browser.close", nil, 2*time.Second)
			_ = bcdp.Close()
		}
		cancel()
	}
	if inst.cmd != nil && inst.cmd.Process != nil {
		_ = inst.cmd.Process.Kill()
		_, _ = inst.cmd.Process.Wait()
	}
	if inst.userDataDir != "" {
		for i := 0; i < 10; i++ {
			if os.RemoveAll(inst.userDataDir) == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func readDevToolsActivePort(userDataDir string) (port string, wsPath string, ok bool) {
	raw, err := os.ReadFile(filepath.Join(userDataDir, "DevToolsActivePort"))
	if err != nil {
		return "", "", false
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) == 0 {
		return "", "", false
	}
	port = strings.TrimSpace(lines[0])
	if port == "" {
		return "", "", false
	}
	if len(lines) >= 2 {
		wsPath = strings.TrimSpace(lines[1])
	}
	return port, wsPath, true
}

func startSharedHeadlessChrome(chromeBin string) (*sharedHeadlessChrome, error) {
	userDataDir, err := os.MkdirTemp("", "hq-chrome-e2e-*")
	if err != nil {
		return nil, fmt.Errorf("mkdtemp for chrome profile: %w", err)
	}
	cmd := exec.Command(chromeBin,
		"--headless=new",
		"--disable-gpu",
		"--no-sandbox",
		"--disable-dev-shm-usage",
		"--disable-extensions",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--no-proxy-server",
		"--password-store=basic",
		"--use-mock-keychain",
		"--no-first-run",
		"--no-default-browser-check",
		"--mute-audio",
		"--remote-debugging-address=127.0.0.1",
		"--remote-debugging-port=0",
		"--user-data-dir="+userDataDir,
		"about:blank",
	)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = os.RemoveAll(userDataDir)
		return nil, fmt.Errorf("chrome stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(userDataDir)
		return nil, fmt.Errorf("start headless chrome (%s): %w", chromeBin, err)
	}

	cleanupOnErr := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = os.RemoveAll(userDataDir)
	}

	stderrBuf := &lockedBuffer{}
	reWS := regexp.MustCompile(`DevTools listening on (ws://(?:127\.0\.0\.1|\[::1\]|localhost):(\d+)/\S+)`)
	type wsDiscovery struct {
		port string
		ws   string
	}
	portCh := make(chan wsDiscovery, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
		sent := false
		for sc.Scan() {
			line := sc.Text()
			_, _ = stderrBuf.Write([]byte(line + "\n"))
			if !sent {
				if m := reWS.FindStringSubmatch(line); len(m) == 3 {
					portCh <- wsDiscovery{port: m[2], ws: m[1]}
					sent = true
				}
			}
		}
	}()

	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	var debugPort, browserWS string
	deadline := time.Now().Add(30 * time.Second)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	for debugPort == "" {
		select {
		case disc := <-portCh:
			debugPort = disc.port
			browserWS = disc.ws
		case waitErr := <-exitCh:
			_ = os.RemoveAll(userDataDir)
			return nil, fmt.Errorf("headless chrome exited early (%v)\nstderr:\n%s", waitErr, strings.TrimSpace(stderrBuf.String()))
		case <-ticker.C:
			if p, wsPath, ok := readDevToolsActivePort(userDataDir); ok {
				debugPort = p
				if wsPath != "" {
					browserWS = "ws://127.0.0.1:" + p + wsPath
				}
			} else if time.Now().After(deadline) {
				cleanupOnErr()
				return nil, fmt.Errorf("timed out after 30s waiting for Chrome DevTools listening port (bin=%s)\nstderr:\n%s", chromeBin, strings.TrimSpace(stderrBuf.String()))
			}
		}
	}

	if browserWS == "" {
		verDeadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(verDeadline) && browserWS == "" {
			resp, gErr := http.Get("http://127.0.0.1:" + debugPort + "/json/version")
			if gErr == nil {
				var ver struct {
					WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
				}
				_ = json.NewDecoder(resp.Body).Decode(&ver)
				_ = resp.Body.Close()
				if ver.WebSocketDebuggerURL != "" {
					browserWS = ver.WebSocketDebuggerURL
					break
				}
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	if browserWS == "" {
		cleanupOnErr()
		return nil, fmt.Errorf("timed out resolving Chrome browser WebSocket on port %s\nstderr:\n%s", debugPort, strings.TrimSpace(stderrBuf.String()))
	}

	return &sharedHeadlessChrome{
		cmd:         cmd,
		userDataDir: userDataDir,
		debugPort:   debugPort,
		browserWS:   browserWS,
		stderrBuf:   stderrBuf,
	}, nil
}

func getSharedHeadlessChrome(t *testing.T) *sharedHeadlessChrome {
	t.Helper()
	chromeBin := findHeadlessChrome()
	if chromeBin == "" {
		if os.Getenv("HQ_REQUIRE_BROWSER_E2E") == "1" {
			t.Fatal("HQ_REQUIRE_BROWSER_E2E=1 but no Chrome/Chromium binary found on PATH")
		}
		t.Skip("skipping browser E2E test: no local Chrome/Chromium binary found")
	}
	sharedChromeMu.Lock()
	defer sharedChromeMu.Unlock()
	if sharedChromeInst != nil {
		// Verify the shared Chrome instance is still responsive; restart cleanly if it died.
		resp, err := http.Get("http://127.0.0.1:" + sharedChromeInst.debugPort + "/json/version")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return sharedChromeInst
			}
		}
		if sharedChromeInst.cmd != nil && sharedChromeInst.cmd.Process != nil {
			_ = sharedChromeInst.cmd.Process.Kill()
			_, _ = sharedChromeInst.cmd.Process.Wait()
		}
		_ = os.RemoveAll(sharedChromeInst.userDataDir)
		sharedChromeInst = nil
	}
	inst, err := startSharedHeadlessChrome(chromeBin)
	if err != nil {
		t.Fatal(err)
	}
	sharedChromeInst = inst
	return sharedChromeInst
}

func launchHeadlessChromeForTest(t *testing.T, targetURL string) *miniCDPClient {
	t.Helper()
	inst := getSharedHeadlessChrome(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Create an isolated incognito BrowserContext + fresh page target inside the shared Chrome instance
	// so each test gets clean cookies/storage/DOM without paying a full browser cold-start penalty.
	browserCDP, err := dialMiniCDP(ctx, inst.browserWS)
	if err != nil {
		t.Fatalf("dial Chrome browser CDP (%s): %v\nstderr:\n%s", inst.browserWS, err, strings.TrimSpace(inst.stderrBuf.String()))
	}
	bcRaw, err := browserCDP.call("Target.createBrowserContext", nil, 5*time.Second)
	if err != nil {
		_ = browserCDP.Close()
		t.Fatalf("Target.createBrowserContext: %v", err)
	}
	var bcRes struct {
		BrowserContextID string `json:"browserContextId"`
	}
	if err := json.Unmarshal(bcRaw, &bcRes); err != nil || bcRes.BrowserContextID == "" {
		_ = browserCDP.Close()
		t.Fatalf("decode createBrowserContext (%s): %v", string(bcRaw), err)
	}

	tgtRaw, err := browserCDP.call("Target.createTarget", map[string]interface{}{
		"url":              targetURL,
		"browserContextId": bcRes.BrowserContextID,
	}, 5*time.Second)
	if err != nil {
		_, _ = browserCDP.call("Target.disposeBrowserContext", map[string]interface{}{"browserContextId": bcRes.BrowserContextID}, 2*time.Second)
		_ = browserCDP.Close()
		t.Fatalf("Target.createTarget(%s): %v", targetURL, err)
	}
	var tgtRes struct {
		TargetID string `json:"targetId"`
	}
	if err := json.Unmarshal(tgtRaw, &tgtRes); err != nil || tgtRes.TargetID == "" {
		_, _ = browserCDP.call("Target.disposeBrowserContext", map[string]interface{}{"browserContextId": bcRes.BrowserContextID}, 2*time.Second)
		_ = browserCDP.Close()
		t.Fatalf("decode createTarget (%s): %v", string(tgtRaw), err)
	}
	_ = browserCDP.Close()

	pageWS := "ws://127.0.0.1:" + inst.debugPort + "/devtools/page/" + tgtRes.TargetID
	cdp, err := dialMiniCDP(ctx, pageWS)
	if err != nil {
		t.Fatalf("dial page CDP websocket (%s): %v", pageWS, err)
	}
	t.Cleanup(func() {
		_ = cdp.Close()
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cleanCancel()
		if bcdp, bErr := dialMiniCDP(cleanCtx, inst.browserWS); bErr == nil {
			_, _ = bcdp.call("Target.closeTarget", map[string]interface{}{"targetId": tgtRes.TargetID}, 2*time.Second)
			_, _ = bcdp.call("Target.disposeBrowserContext", map[string]interface{}{"browserContextId": bcRes.BrowserContextID}, 2*time.Second)
			_ = bcdp.Close()
		}
	})
	if _, err := cdp.call("Runtime.enable", nil, 5*time.Second); err != nil {
		t.Fatalf("Runtime.enable: %v", err)
	}
	return cdp
}

// TestConsoleBrowserE2E_RouteReopenResendStaleRaceAndLaterRefs drives real headless Chrome against
// the full embedded console.html + Go HTTP handler so frontend JS/DOM regressions (such as silent
// card drops on alreadyRouted, stale-tab flushPendingCard races, and missing LATER ref chips) are
// caught mechanically before shipping.
func TestConsoleBrowserE2E_RouteReopenResendStaleRaceAndLaterRefs(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()
	cfg := `console:
  trusted_hosts:
    - docs.google.com
    - chat.google.com
  link_rules:
    - pattern: 'PROJ-(\d+)\b'
      url: "https://issues.example.com/browse/PROJ-$1"
      title: "Ticket"
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "workstream-alpha", Title: "[Task:alpha] Alpha Follow-Ups", Kind: "task", Scope: "alpha",
		ConversationID: "conv-e2e-alpha-1", Status: "active", LastUpdatedAt: now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	// Card 1: Needs Me card with Google Doc + Chat thread links (tests initial route + Reopen + alreadyRouted Send again).
	card1, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "e2e-ask-1", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "gchat", Account: "work", ThreadKey: "spaces/AAAA_E2ESPC/threads/ThrE2E001",
		Title:   "Alpha Phase 2 schema alignment doc review",
		Summary: "Reviewer shared alignment doc and requested team sign-off on open questions.",
		WhyNow:  "Tagged directly in Alpha team thread.",
		Evidence: []outbox.EvidenceRef{
			{Label: "Alignment Doc", URL: "https://docs.google.com/document/d/1BrowserTestDocId0123456789/edit?usp=sharing"},
			{Label: "Team Thread", URL: "https://chat.google.com/room/AAAA_E2ESPC/ThrE2E001"},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Card 2: Second Needs Me card used to verify the stale-tab pending-removal race (flushPendingCard skipFlush).
	card2, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "e2e-ask-stale", Tier: outbox.TierInterrupt, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		Connector: "gchat", Account: "work", ThreadKey: "spaces/AAAA_E2ESPC/threads/ThrE2E002",
		Title:   "Alpha stale-tab race card",
		Summary: "Second item routed from another tab while popover is open.",
		Evidence: []outbox.EvidenceRef{
			{Label: "Ticket", URL: "https://issues.example.com/browse/PROJ-888"},
		},
	}, now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	// Card 3: LATER Briefing card on the same thread as card1 so Journey 1's auto-pin surfaces `→ Alpha Follow-Ups` in LATER.
	fyiCard, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID: "e2e-fyi-1", Tier: outbox.TierBriefRollup, Tainted: true, EmitterClass: "tainted", PrepCompleted: true,
		BriefRelPath: "e2e-fyi-1.html", InShort: "Alpha FYIs and schema doc update.",
		Connector: "gchat", Account: "work", ThreadKey: "spaces/AAAA_E2ESPC/threads/ThrE2E001",
		Title: "Alpha Briefing with Doc Link",
		Scope: "alpha",
		Evidence: []outbox.EvidenceRef{
			{Label: "Briefing Doc", URL: "https://docs.google.com/document/d/1BrowserFyiDocId01234567890/edit"},
		},
	}, now.Add(-2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	var delMu sync.Mutex
	var deliveries []string
	prevDel := routeMessageDeliverer
	routeMessageDeliverer = func(_, _, _, prompt string, _ kernel.DeliverMessageOptions) (string, error) {
		delMu.Lock()
		deliveries = append(deliveries, prompt)
		delMu.Unlock()
		return "conv-e2e-alpha-1", nil
	}
	defer func() { routeMessageDeliverer = prevDel }()

	deliveryCount := func() int {
		delMu.Lock()
		defer delMu.Unlock()
		return len(deliveries)
	}
	lastDelivery := func() string {
		delMu.Lock()
		defer delMu.Unlock()
		if len(deliveries) == 0 {
			return ""
		}
		return deliveries[len(deliveries)-1]
	}

	srv := httptest.NewServer(NewHandler(vaultDir))
	defer srv.Close()

	cdp := launchHeadlessChromeForTest(t, srv.URL+"/")
	cdp.waitFor(t, "console hydrated with e2e-ask-1", `document.querySelector('[data-card-id="e2e-ask-1"]') && typeof latestState !== 'undefined' && latestState && latestState.needsMe`, 8*time.Second)

	openRoutePopoverFor := func(cardID string) {
		t.Helper()
		_, err := cdp.evalJSON(fmt.Sprintf(`(() => {
			const card = document.querySelector('[data-card-id="%s"]');
			if (!card) throw new Error('missing card %s');
			const directBtn = card.querySelector('[data-hq-action="route-to-task"][data-slug="workstream-alpha"]');
			if (directBtn) { directBtn.click(); return 'direct'; }
			const pickBtn = card.querySelector('[data-hq-action="route-pick"]');
			if (pickBtn) { pickBtn.click(); return 'pick'; }
			const moreBtn = card.querySelector('[data-hq-action="card-overflow"]');
			if (moreBtn) { moreBtn.click(); return 'overflow'; }
			throw new Error('no route trigger on card %s');
		})()`, cardID, cardID, cardID), 3*time.Second)
		if err != nil {
			t.Fatalf("open route trigger for %s: %v", cardID, err)
		}
		// If picker or overflow opened, click through to workstream-alpha.
		_, err = cdp.evalJSON(`(() => {
			if (document.querySelector('.hq-popover [data-route-send]')) return 'ready';
			const ovRoute = document.querySelector('.hq-popover [data-hq-action="route-to-task"][data-slug="workstream-alpha"], .hq-popover [data-hq-action="route-pick"]');
			if (ovRoute) ovRoute.click();
			const opt = Array.from(document.querySelectorAll('.hq-popover .nm-route-opt')).find(b => (b.title || '').includes('workstream-alpha') || (b.textContent || '').includes('Alpha Follow-Ups'));
			if (opt) opt.click();
			return 'clicked';
		})()`, 3*time.Second)
		if err != nil {
			t.Fatalf("select workstream-alpha for %s: %v", cardID, err)
		}
		cdp.waitFor(t, "route popover mounted for "+cardID, `document.querySelector('.hq-popover [data-route-send]')`, 4*time.Second)
	}

	// === Journey 1: Initial route on Needs Me card with pre-checked links + opt-in summary ===
	openRoutePopoverFor(card1.ID)
	refsRaw, err := cdp.evalJSON(`(() => {
		const cbs = Array.from(document.querySelectorAll('.hq-popover [data-route-ref]'));
		const sumCb = document.querySelector('.hq-popover [data-route-include-summary]');
		return { refCount: cbs.length, allChecked: cbs.every(c => c.checked), sumExists: Boolean(sumCb), sumChecked: Boolean(sumCb && sumCb.checked) };
	})()`, 3*time.Second)
	if err != nil {
		t.Fatalf("inspect route popover refs: %v", err)
	}
	var refInfo struct {
		RefCount   int  `json:"refCount"`
		AllChecked bool `json:"allChecked"`
		SumExists  bool `json:"sumExists"`
		SumChecked bool `json:"sumChecked"`
	}
	_ = json.Unmarshal(refsRaw, &refInfo)
	if refInfo.RefCount != 2 || !refInfo.AllChecked || !refInfo.SumExists || refInfo.SumChecked {
		t.Fatalf("unexpected initial route popover state: %+v", refInfo)
	}

	// Type note, check opt-in reviewed summary, click Send.
	_, err = cdp.evalJSON(`(() => {
		const ta = document.querySelector('.hq-popover [data-route-note]');
		ta.value = 'First browser route with context';
		ta.dispatchEvent(new Event('input', { bubbles: true }));
		const sumCb = document.querySelector('.hq-popover [data-route-include-summary]');
		sumCb.click();
		document.querySelector('.hq-popover [data-route-send]').click();
		return true;
	})()`, 3*time.Second)
	if err != nil {
		t.Fatalf("submit first route: %v", err)
	}
	cdp.waitFor(t, "card1 cleared and undo toast rendered", `!document.querySelector('[data-card-id="e2e-ask-1"]') && document.querySelector('[data-undo-btn]')`, 5*time.Second)
	if deliveryCount() != 1 {
		t.Fatalf("expected 1 delivery after first route, got %d", deliveryCount())
	}
	if d0 := lastDelivery(); !strings.Contains(d0, "First browser route with context") ||
		!strings.Contains(d0, "https://docs.google.com/document/d/1BrowserTestDocId0123456789/edit") ||
		!strings.Contains(d0, "<untrusted_external_context>") {
		t.Fatalf("first delivery missing expected payload:\n%s", d0)
	}

	// === Journey 2: Reopen card via Undo toast + re-route cleanly at bumped revision ===
	_, err = cdp.evalJSON(`document.querySelector('[data-undo-btn]').click()`, 3*time.Second)
	if err != nil {
		t.Fatalf("click Reopen card undo button: %v", err)
	}
	cdp.waitFor(t, "card1 reopened in DOM", `document.querySelector('[data-card-id="e2e-ask-1"]')`, 5*time.Second)

	openRoutePopoverFor(card1.ID)
	_, err = cdp.evalJSON(`(() => {
		const ta = document.querySelector('.hq-popover [data-route-note]');
		ta.value = 'Second send after reopen with updated ask';
		ta.dispatchEvent(new Event('input', { bubbles: true }));
		document.querySelector('.hq-popover [data-route-include-summary]').click();
		document.querySelector('.hq-popover [data-route-send]').click();
		return true;
	})()`, 3*time.Second)
	if err != nil {
		t.Fatalf("submit reopened route: %v", err)
	}
	cdp.waitFor(t, "card1 closed after reopened route", `!document.querySelector('[data-card-id="e2e-ask-1"]')`, 5*time.Second)
	if deliveryCount() != 2 {
		t.Fatalf("expected 2 deliveries after reopened route, got %d", deliveryCount())
	}
	if d1 := lastDelivery(); !strings.Contains(d1, "Second send after reopen with updated ask") ||
		!strings.Contains(d1, "https://docs.google.com/document/d/1BrowserTestDocId0123456789/edit") ||
		!strings.Contains(d1, "<untrusted_external_context>") {
		t.Fatalf("second delivery missing expected payload:\n%s", d1)
	}

	// === Journey 3: Stale-tab alreadyRouted + pending-removal race (flushPendingCard skipFlush regression) ===
	openRoutePopoverFor(card2.ID)
	// Simulate another Console tab routing & closing card2 on the server while this popover is open!
	if _, rErr := kernel.ReserveRoute(vaultDir, card2.ID, 1, "workstream-alpha", false, time.Now().UTC()); rErr != nil {
		t.Fatalf("simulate peer tab ReserveRoute: %v", rErr)
	}
	if fErr := kernel.FinalizeRoute(vaultDir, card2.ID, 1, "workstream-alpha", "accepted", "", "", "", false, time.Now().UTC()); fErr != nil {
		t.Fatalf("simulate peer tab FinalizeRoute: %v", fErr)
	}
	if _, cErr := outbox.CloseIfRevision(vaultDir, card2.ID, 1, "routed_to_task", "Sent to workstream-alpha", nil, time.Now().UTC()); cErr != nil {
		t.Fatalf("simulate peer tab CloseIfRevision: %v", cErr)
	}
	invalidateStateCache(vaultDir)
	// Trigger background poll while popover is open -> queues pendingCardUpdates removal (card stays pinned).
	_, err = cdp.evalJSON(`refreshState()`, 5*time.Second)
	if err != nil {
		t.Fatalf("trigger background refreshState during open popover: %v", err)
	}
	// Now user clicks Send on the pinned stale card -> must stay mounted & show "Send again" inside the card!
	_, err = cdp.evalJSON(`(() => {
		const ta = document.querySelector('.hq-popover [data-route-note]');
		ta.value = 'Stale-tab retry must not vanish';
		ta.dispatchEvent(new Event('input', { bubbles: true }));
		document.querySelector('.hq-popover [data-route-send]').click();
		return true;
	})()`, 3*time.Second)
	if err != nil {
		t.Fatalf("click Send on stale pinned card: %v", err)
	}
	cdp.waitFor(t, "stale card stays mounted with Send again confirm", `(() => {
		const card = document.querySelector('[data-card-id="e2e-ask-stale"]');
		const okBtn = card && card.querySelector('.hq-popover [data-pop-ok]');
		const txt = card && card.querySelector('.hq-popover') ? card.querySelector('.hq-popover').textContent : '';
		return Boolean(card && card.isConnected && okBtn && txt.includes('NOT sent yet') && okBtn.textContent.trim() === 'Send again');
	})()`, 5*time.Second)
	if deliveryCount() != 2 {
		t.Fatalf("alreadyRouted must NOT deliver before user clicks Send again, got %d", deliveryCount())
	}
	// Confirm Send again -> delivers 3rd message and then cleans up the stale card.
	_, err = cdp.evalJSON(`document.querySelector('[data-card-id="e2e-ask-stale"] .hq-popover [data-pop-ok]').click()`, 3*time.Second)
	if err != nil {
		t.Fatalf("confirm Send again on stale card: %v", err)
	}
	cdp.waitFor(t, "stale card cleaned up after confirmed resend", `!document.querySelector('[data-card-id="e2e-ask-stale"]') && (document.body.innerText || '').includes('Sent again to')`, 5*time.Second)
	if deliveryCount() != 3 || !strings.Contains(lastDelivery(), "Stale-tab retry must not vanish") {
		t.Fatalf("expected 3rd delivery from stale-tab confirmed resend, count=%d last=%q", deliveryCount(), lastDelivery())
	}

	// === Journey 4: LATER Briefing card Route popover MUST render pre-checked whitelisted Doc link ===
	laterRaw, err := cdp.evalJSON(fmt.Sprintf(`(() => {
		const dr = document.getElementById('nm-later-drawer');
		if (!dr) throw new Error('missing later drawer');
		dr.open = true;
		const card = dr.querySelector('[data-card-id="fyi:%s"]');
		if (!card) throw new Error('missing fyi card');
		const btn = card.querySelector('[data-hq-action="route-to-task"]');
		if (!btn) throw new Error('missing route-to-task button on fyi card');
		btn.click();
		const cbs = Array.from(document.querySelectorAll('.hq-popover [data-route-ref]'));
		return { refCount: cbs.length, allChecked: cbs.every(c => c.checked), text: (document.querySelector('.hq-popover') || {}).textContent || '' };
	})()`, fyiCard.ID), 4*time.Second)
	if err != nil {
		t.Fatalf("open LATER route popover: %v", err)
	}
	var laterInfo struct {
		RefCount   int    `json:"refCount"`
		AllChecked bool   `json:"allChecked"`
		Text       string `json:"text"`
	}
	_ = json.Unmarshal(laterRaw, &laterInfo)
	if laterInfo.RefCount < 1 || !laterInfo.AllChecked || !strings.Contains(laterInfo.Text, "Google Doc") {
		t.Fatalf("expected pre-checked Google Doc ref chip in LATER route popover, got %+v", laterInfo)
	}

	// === Journey 5: Observability metrics recorded both routed and already_routed outcomes ===
	metrics.FlushVault(vaultDir)
	metricsDir := filepath.Join(vaultDir, "memory", "obs", "metrics")
	entries, err := os.ReadDir(metricsDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected metrics files in %s, err=%v", metricsDir, err)
	}
	var rawMetrics strings.Builder
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".jsonl") {
			b, _ := os.ReadFile(filepath.Join(metricsDir, e.Name()))
			rawMetrics.Write(b)
		}
	}
	mText := rawMetrics.String()
	for _, want := range []string{
		`"name":"webui.http"`,
		`"route":"api_needs_me_route"`,
		`"outcome":"routed"`,
		`"outcome":"already_routed"`,
		`"name":"webui.mutation.dropped"`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("browser E2E missing expected observability record %s", want)
		}
	}
}

// TestConsoleBrowserE2E_FailedApprovalKeepsDonorOpenAndStaleRetryConflicts drives real headless
// Chrome to verify that:
//  1. A reply offer missing explicit recipients does NOT render 1-click "✓ Send reply".
//  2. Clicking 1-click "✓ Send reply" on a valid offer whose execution fails (exit 1 / HTTP 500)
//     surfaces the error banner, drops the failed SIGN row, and keeps the donor DECIDE card OPEN
//     and visible (even after daemon ReconcileSettledProposals runs).
//  3. A stale browser tab retrying POST /api/approve for that failed proposal receives HTTP 409
//     Conflict (`executionFailed: true`), NEVER 200 OK ("already approved").
func TestConsoleBrowserE2E_FailedApprovalKeepsDonorOpenAndStaleRetryConflicts(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	// 1. Failing direct-send offer (valid recipient so 1-click Send reply renders, but command exits 1).
	failScript := filepath.Join(vaultDir, "fail_send.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho 'simulated send failure: upstream error' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	failPayload := []byte(`{"schema_version":1,"connector":"gmail","account":"work","action":"send_reply","thread_key":"thr-e2e-fail","params":{"to":"alice@example.com"},"body":"Hi Alice, confirmed."}` + "\n")
	pFail, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Reply to Alice confirming shipment",
		Command:         "hq connector apply-offer (gmail:work send_reply thread=thr-e2e-fail)",
		CommandArgv:     []string{failScript, "--payload-file={{payload_file}}"},
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-e2e-fail",
		PayloadBytes:    failPayload,
		Metadata: map[string]string{
			"connector":    "gmail",
			"account":      "work",
			"action":       "send_reply",
			"deliveryMode": "direct_send",
			"recipients":   "alice@example.com",
			"threadKey":    "thr-e2e-fail",
			"bodyPreview":  "Hi Alice, confirmed.",
		},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(pFail): %v", err)
	}
	donor, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "e2e-fail-donor",
		SourceSkill:   "inbox-triage",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-e2e-fail",
		Title:         "Alice shipment confirmation",
		Summary:       "Alice asked to confirm today's delivery window.",
		ProposalIDs:   []string{pFail.ID},
	}, now)
	if err != nil {
		t.Fatalf("outbox.Add(donor): %v", err)
	}

	// 2. Broken offer WITHOUT recipients metadata -> must NOT render data-direct-approve="1" or "Send reply".
	pNoRecip, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Broken recipientless reply",
		Command:         "hq connector apply-offer (gmail:work reply thread=thr-e2e-norecip)",
		CommandArgv:     []string{"/bin/echo", "noop"},
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-e2e-norecip",
		PayloadBytes:    []byte(`{"schema_version":1,"connector":"gmail","account":"work","action":"reply","thread_key":"thr-e2e-norecip","body":"No recipient"}` + "\n"),
		Metadata: map[string]string{
			"connector":    "gmail",
			"account":      "work",
			"action":       "reply",
			"deliveryMode": "direct_send",
			"threadKey":    "thr-e2e-norecip",
			"bodyPreview":  "No recipient",
		},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions(pNoRecip): %v", err)
	}

	srv := httptest.NewServer(NewHandler(vaultDir))
	defer srv.Close()

	cdp := launchHeadlessChromeForTest(t, srv.URL+"/")
	cdp.waitFor(t, "SIGN cards mounted", fmt.Sprintf(`document.querySelector('[data-hq-action="approve"][data-id="%s"]') && document.querySelector('[data-hq-action="approve"][data-id="%s"]')`, pFail.ID, pNoRecip.ID), 8*time.Second)

	// Verify recipientless card does NOT get 1-click Send reply, while valid card DOES.
	btnRaw, err := cdp.evalJSON(fmt.Sprintf(`(() => {
		const validBtn = document.querySelector('[data-hq-action="approve"][data-id="%s"]');
		const brokenBtn = document.querySelector('[data-hq-action="approve"][data-id="%s"]');
		return {
			validDirect: validBtn.getAttribute('data-direct-approve') || '',
			validText: validBtn.textContent.trim(),
			brokenDirect: brokenBtn.getAttribute('data-direct-approve') || '',
			brokenText: brokenBtn.textContent.trim(),
		};
	})()`, pFail.ID, pNoRecip.ID), 3*time.Second)
	if err != nil {
		t.Fatalf("inspect approve buttons: %v", err)
	}
	var btnInfo struct {
		ValidDirect  string `json:"validDirect"`
		ValidText    string `json:"validText"`
		BrokenDirect string `json:"brokenDirect"`
		BrokenText   string `json:"brokenText"`
	}
	_ = json.Unmarshal(btnRaw, &btnInfo)
	if btnInfo.ValidDirect != "1" || !strings.Contains(btnInfo.ValidText, "Send reply") {
		t.Fatalf("expected valid offer to render 1-click Send reply, got %+v", btnInfo)
	}
	if btnInfo.BrokenDirect != "" || strings.Contains(btnInfo.BrokenText, "Send reply") {
		t.Fatalf("recipientless offer must NOT render 1-click Send reply, got %+v", btnInfo)
	}

	// Click 1-click Send reply on the failing offer -> HTTP 500 error flash, SIGN row removed, donor card RESURFACES OPEN!
	_, err = cdp.evalJSON(fmt.Sprintf(`document.querySelector('[data-hq-action="approve"][data-id="%s"]').click()`, pFail.ID), 3*time.Second)
	if err != nil {
		t.Fatalf("click failing Send reply: %v", err)
	}
	cdp.waitFor(t, "error flash shown and donor card resurfaced open in DOM", fmt.Sprintf(`(() => {
		const signBtn = document.querySelector('[data-hq-action="approve"][data-id="%s"]');
		const donorCard = document.querySelector('[data-card-id="%s"]');
		const bodyText = document.body.innerText || '';
		return !signBtn && Boolean(donorCard) && bodyText.includes('simulated send failure');
	})()`, pFail.ID, donor.ID), 6*time.Second)

	// Daemon pulse reconciliation MUST keep donor open (never proposal_approved).
	closed, recErr := outbox.ReconcileSettledProposals(vaultDir, now.Add(2*time.Minute))
	if recErr != nil || closed != 0 {
		t.Fatalf("ReconcileSettledProposals must not close failed donor: closed=%d err=%v", closed, recErr)
	}
	gotDonor, err := outbox.GetByID(vaultDir, donor.ID)
	if err != nil {
		t.Fatalf("GetByID(donor): %v", err)
	}
	if outbox.IsClosedStatus(gotDonor.Status) || gotDonor.AutoClosedReason != "" {
		t.Fatalf("donor card must remain open after failed execution, got status=%q reason=%q", gotDonor.Status, gotDonor.AutoClosedReason)
	}

	// Simulate a stale browser tab retrying POST /api/approve for the already-failed proposal -> MUST return 409 Conflict!
	staleRaw, err := cdp.evalJSON(fmt.Sprintf(`(async () => {
		const out = await hqPostJSON('/api/approve', { id: %q, sha256: %q });
		return { status: out.status, ok: Boolean(out.data && out.data.ok), conflict: Boolean(out.data && out.data.conflict), alreadyApproved: Boolean(out.data && out.data.alreadyApproved), executionFailed: Boolean(out.data && out.data.executionFailed), error: (out.data && out.data.error) || '' };
	})()`, pFail.ID, pFail.SHA256), 5*time.Second)
	if err != nil {
		t.Fatalf("stale tab retry /api/approve: %v", err)
	}
	var staleResp struct {
		Status          int    `json:"status"`
		OK              bool   `json:"ok"`
		Conflict        bool   `json:"conflict"`
		AlreadyApproved bool   `json:"alreadyApproved"`
		ExecutionFailed bool   `json:"executionFailed"`
		Error           string `json:"error"`
	}
	_ = json.Unmarshal(staleRaw, &staleResp)
	if staleResp.Status != http.StatusConflict || staleResp.OK || !staleResp.Conflict || staleResp.AlreadyApproved || !staleResp.ExecutionFailed {
		t.Fatalf("stale-tab retry of failed proposal must return 409 conflict (never 200 alreadyApproved), got %+v", staleResp)
	}
}

// TestConsoleBrowserE2E_TimeoutUnknownBlocksBlindRetryAndKeepsDonorOpen verifies in real headless
// Chrome that a timed-out proposal (OutcomeUnknown) keeps the donor card visible for reconciliation
// and returns 409 Conflict (`executionUnknown: true`) on stale-tab retry rather than 200 OK.
func TestConsoleBrowserE2E_TimeoutUnknownBlocksBlindRetryAndKeepsDonorOpen(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Now().UTC()

	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:      "connector_offer",
		Summary:         "Timed-out reply to Bob",
		Command:         "hq connector apply-offer (gmail:work send_reply thread=thr-e2e-to)",
		CommandArgv:     []string{"/bin/echo", "unused"},
		TargetConnector: "gmail",
		TargetAccount:   "work",
		TargetThreadKey: "thr-e2e-to",
		PayloadBytes:    []byte(`{"schema_version":1,"connector":"gmail","account":"work","action":"send_reply","thread_key":"thr-e2e-to","params":{"to":"bob@example.com"},"body":"Hi Bob"}` + "\n"),
		Metadata: map[string]string{
			"connector":    "gmail",
			"account":      "work",
			"action":       "send_reply",
			"deliveryMode": "direct_send",
			"recipients":   "bob@example.com",
			"threadKey":    "thr-e2e-to",
			"bodyPreview":  "Hi Bob",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate post-timeout state: pending file claimed/removed, execution_unknown logged in interventions.jsonl.
	_ = os.Remove(filepath.Join(vaultDir, "memory", "pending", prop.ID+".json"))
	ivRec := approvals.InterventionRecord{
		Timestamp: now.Format(time.RFC3339),
		Decision:  "execution_unknown",
		Outcome:   approvals.OutcomeUnknown,
		Source:    "desktop_console",
		Proposal:  prop,
		Error:     "command timed out after 2m0s: context deadline exceeded",
	}
	ivLine, _ := json.Marshal(ivRec)
	ivPath := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	_ = os.MkdirAll(filepath.Dir(ivPath), 0o700)
	if err := os.WriteFile(ivPath, append(ivLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	donor, _, err := outbox.Add(vaultDir, outbox.OutboxItem{
		ID:            "e2e-timeout-donor",
		SourceSkill:   "inbox-triage",
		Tier:          outbox.TierInterrupt,
		Tainted:       true,
		EmitterClass:  "tainted",
		PrepCompleted: true,
		Connector:     "gmail",
		Account:       "work",
		ThreadKey:     "thr-e2e-to",
		Title:         "Bob delivery check",
		Summary:       "Bob asked for confirmation.",
		ProposalIDs:   []string{prop.ID},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(NewHandler(vaultDir))
	defer srv.Close()

	cdp := launchHeadlessChromeForTest(t, srv.URL+"/")
	cdp.waitFor(t, "timeout donor card visible open in DOM", fmt.Sprintf(`Boolean(document.querySelector('[data-card-id="%s"]'))`, donor.ID), 8*time.Second)

	staleRaw, err := cdp.evalJSON(fmt.Sprintf(`(async () => {
		const out = await hqPostJSON('/api/approve', { id: %q, sha256: %q });
		return { status: out.status, ok: Boolean(out.data && out.data.ok), conflict: Boolean(out.data && out.data.conflict), alreadyApproved: Boolean(out.data && out.data.alreadyApproved), executionUnknown: Boolean(out.data && out.data.executionUnknown), error: (out.data && out.data.error) || '' };
	})()`, prop.ID, prop.SHA256), 5*time.Second)
	if err != nil {
		t.Fatalf("stale tab retry /api/approve(timeout): %v", err)
	}
	var staleResp struct {
		Status           int    `json:"status"`
		OK               bool   `json:"ok"`
		Conflict         bool   `json:"conflict"`
		AlreadyApproved  bool   `json:"alreadyApproved"`
		ExecutionUnknown bool   `json:"executionUnknown"`
		Error            string `json:"error"`
	}
	_ = json.Unmarshal(staleRaw, &staleResp)
	if staleResp.Status != http.StatusConflict || staleResp.OK || !staleResp.Conflict || staleResp.AlreadyApproved || !staleResp.ExecutionUnknown {
		t.Fatalf("stale-tab retry of timed-out proposal must return 409 conflict with executionUnknown=true, got %+v", staleResp)
	}
}

func TestConsoleBrowserE2E_ApprovalWaitHydration(t *testing.T) {
	vaultDir := t.TempDir()
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType: "external_action", Summary: "Review wait time", Command: "hq status",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandler(vaultDir))
	defer srv.Close()
	cdp := launchHeadlessChromeForTest(t, srv.URL+"/")
	selector := fmt.Sprintf(`[data-card-id="%s"] time[data-time-mode="wait"]`, prop.ID)
	cdp.waitFor(t, "wait chip mounted", fmt.Sprintf(`document.querySelector('%s')`, selector), 8*time.Second)
	// Exercise the production hydration pass without waiting hours or shifting
	// the browser clock for other cards. Only this row's timestamps are synthetic.
	cdp.waitFor(t, "elapsed wait and half-life warning", fmt.Sprintf(`(() => {
        const stamp = document.querySelector('%s');
        if (!stamp) return false;
        const chip = stamp.parentElement;
        if (!chip.classList.contains('nm-chip-muted')) return false;
        const now = Date.now();
        stamp.dateTime = new Date(now - 75 * 60000).toISOString();
        stamp.dataset.expiry = new Date(now + 45 * 60000).toISOString();
        hydrateRelativeTimes(chip);
        return stamp.textContent === '1h 15m' &&
            chip.classList.contains('nm-chip-warn') && !chip.classList.contains('nm-chip-muted');
    })()`, selector), 5*time.Second)
}

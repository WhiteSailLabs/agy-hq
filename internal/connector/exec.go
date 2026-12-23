package connector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	MaxSubprocessStdoutBytes = 8 * 1024 * 1024 // 8 MiB generic buffered default
	MaxSubprocessStderrBytes = 64 * 1024       // 64 KiB
	DefaultMaxWorkers        = 4
	DefaultSubprocessTimeout = 10 * time.Second
)

var (
	// ErrPayloadTooLarge marks any connector CLI stdout or HTTP response that exceeded its configured wire cap.
	ErrPayloadTooLarge = errors.New("payload too large")
	// ErrSubprocessStdoutExceeded marks a subprocess whose stdout exceeded its configured byte cap.
	ErrSubprocessStdoutExceeded = errors.New("subprocess stdout exceeded limit")
)

// SubprocessStdoutLimitError reports a subprocess stdout overflow while unwrapping both
// ErrSubprocessStdoutExceeded and ErrPayloadTooLarge for structured error classification.
type SubprocessStdoutLimitError struct {
	LimitBytes int
}

func (e *SubprocessStdoutLimitError) Error() string {
	return fmt.Sprintf("subprocess stdout exceeded %d-byte limit", e.LimitBytes)
}

func (e *SubprocessStdoutLimitError) Unwrap() []error {
	return []error{ErrSubprocessStdoutExceeded, ErrPayloadTooLarge}
}

// HTTPResponseLimitError reports an HTTP response body overflow while unwrapping ErrPayloadTooLarge.
type HTTPResponseLimitError struct {
	Op         string
	LimitBytes int64
}

func (e *HTTPResponseLimitError) Error() string {
	if strings.TrimSpace(e.Op) != "" {
		return fmt.Sprintf("%s HTTP response exceeded %d-byte limit", e.Op, e.LimitBytes)
	}
	return fmt.Sprintf("HTTP response exceeded %d-byte limit", e.LimitBytes)
}

func (e *HTTPResponseLimitError) Unwrap() error {
	return ErrPayloadTooLarge
}

// LimitTrackingReader wraps r to allow up to maxBytes cleanly (using a 1-byte EOF probe at the exact limit
// so exact-limit payloads succeed without false overflow), tracking bytes read and invoking onExceed once
// when a byte beyond maxBytes is observed.
type LimitTrackingReader struct {
	r        io.Reader
	max      int64
	n        int64
	exceeded bool
	onExceed func()
}

// NewLimitTrackingReader returns a LimitTrackingReader enforcing maxBytes on r.
func NewLimitTrackingReader(r io.Reader, maxBytes int64, onExceed func()) *LimitTrackingReader {
	if maxBytes < 0 {
		maxBytes = 0
	}
	return &LimitTrackingReader{
		r:        r,
		max:      maxBytes,
		onExceed: onExceed,
	}
}

func (l *LimitTrackingReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, io.EOF
	}
	if l.n >= l.max {
		var probe [1]byte
		for tries := 0; tries < 100; tries++ {
			k, err := l.r.Read(probe[:])
			if k > 0 {
				l.n += int64(k)
				l.exceeded = true
				if l.onExceed != nil {
					l.onExceed()
				}
				return 0, io.EOF
			}
			if err != nil {
				return 0, err
			}
		}
		return 0, io.ErrNoProgress
	}
	rem := l.max - l.n
	if int64(len(p)) > rem {
		p = p[:int(rem)]
	}
	k, err := l.r.Read(p)
	l.n += int64(k)
	return k, err
}

// Exceeded reports whether the underlying reader emitted at least one byte beyond maxBytes.
func (l *LimitTrackingReader) Exceeded() bool {
	return l.exceeded
}

// BytesRead returns the total number of wire bytes observed from the underlying reader.
func (l *LimitTrackingReader) BytesRead() int64 {
	return l.n
}

var (
	rePluginCardPair = regexp.MustCompile(`(?is)<plugin-card\b[^>]*>.*?</plugin-card>`)
	rePluginCardSelf = regexp.MustCompile(`(?is)<plugin-card\b[^>]*/?>`)
)

var safeBaseEnvKeys = map[string]bool{
	"PATH":                       true,
	"HOME":                       true,
	"USER":                       true,
	"LOGNAME":                    true,
	"LANG":                       true,
	"LC_ALL":                     true,
	"TZ":                         true,
	"TMPDIR":                     true,
	"SSL_CERT_FILE":              true,
	"SSL_CERT_DIR":               true,
	"SYSTEMROOT":                 true,
	"XDG_CONFIG_HOME":            true,
	"HQ_ROOT_DIR":                true,
	"HQ_VAULT_DIR":               true,
	"HQ_HOME_DIR":                true,
	"HQ_GEMINI_DIR":              true,
	"HQ_CONFIG_DIR":              true,
	"HQ_APP_DATA_DIR":            true,
	"HQ_BRAIN_DIR":               true,
	"HQ_GMAIL_MOCK_DIR":          true,
	"HQ_GCHAT_MOCK_DIR":          true,
	"HQ_GMAIL_API_BASE":          true,
	"HQ_GCHAT_API_BASE":          true,
	"ANTIGRAVITY_APP_DATA_DIR":   true,
	"ANTIGRAVITY_GEMINI_DIR":     true,
	"ANTIGRAVITY_CONFIG_REL_DIR": true,
	"HQ_PLUGIN_CLI_HOST":         true,
}

var unconditionallyBlockedEnv = map[string]bool{
	"ANTIGRAVITY_CSRF_TOKEN":      true,
	"ANTIGRAVITY_LS_ADDRESS":      true,
	"ANTIGRAVITY_AGENTAPI_EXE":    true,
	"ANTIGRAVITY_CONVERSATION_ID": true,
	"ANTIGRAVITY_TRAJECTORY_ID":   true,
	"ANTIGRAVITY_PROJECT_ID":      true,
	"ANTIGRAVITY_SOURCE_METADATA": true,
}

// SanitizedSubprocessEnv builds a strict allowlisted environment for connector/precheck subprocesses:
// - Unconditionally strips ANTIGRAVITY_CSRF_TOKEN and ANTIGRAVITY_LS_ADDRESS (preventing Front Desk turn forgery).
// - Sets ANTIGRAVITY_PLUGIN_SHIM_DIR=/nonexistent-hq-sentinel unless allowDesktopScope is explicitly enabled.
func SanitizedSubprocessEnv(base, envAllow []string, extra map[string]string, allowDesktopScope bool) []string {
	if base == nil {
		base = os.Environ()
	}
	allowSet := make(map[string]bool, len(envAllow))
	for _, k := range envAllow {
		k = strings.TrimSpace(k)
		if k != "" && !unconditionallyBlockedEnv[k] {
			allowSet[k] = true
		}
	}

	desktopAllowed := allowDesktopScope && (allowSet["AGY_ACCOUNT"] || allowSet["ANTIGRAVITY_CREDENTIAL_SCOPE"])
	envMap := make(map[string]string)
	var keyOrder []string
	setKV := func(k, v string) {
		if unconditionallyBlockedEnv[k] {
			return
		}
		if _, exists := envMap[k]; !exists {
			keyOrder = append(keyOrder, k)
		}
		envMap[k] = v
	}

	var origShimDir string
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || unconditionallyBlockedEnv[k] {
			continue
		}
		if k == "ANTIGRAVITY_PLUGIN_SHIM_DIR" {
			origShimDir = strings.TrimSpace(v)
			if desktopAllowed && origShimDir != "" {
				if info, err := os.Stat(origShimDir); err == nil && info.IsDir() {
					setKV(k, origShimDir)
				}
			}
			continue
		}
		if k == "ANTIGRAVITY_CREDENTIAL_SCOPE" {
			if desktopAllowed {
				setKV(k, v)
			}
			continue
		}
		if safeBaseEnvKeys[k] || allowSet[k] {
			setKV(k, v)
		}
	}

	const shimSentinel = "/nonexistent-hq-sentinel"
	for k, v := range extra {
		k = strings.TrimSpace(k)
		if k == "" || unconditionallyBlockedEnv[k] {
			continue
		}
		if k == "ANTIGRAVITY_PLUGIN_SHIM_DIR" {
			v = strings.TrimSpace(v)
			if !desktopAllowed || v == "" || v == shimSentinel {
				continue
			}
			info, err := os.Stat(v)
			if err != nil || !info.IsDir() {
				continue
			}
		} else if k == "ANTIGRAVITY_CREDENTIAL_SCOPE" {
			v = strings.TrimSpace(v)
			if !desktopAllowed || v == "" {
				continue
			}
		}
		setKV(k, v)
	}

	if !desktopAllowed {
		delete(envMap, "ANTIGRAVITY_CREDENTIAL_SCOPE")
		setKV("ANTIGRAVITY_PLUGIN_SHIM_DIR", shimSentinel)
	} else if strings.TrimSpace(envMap["ANTIGRAVITY_PLUGIN_SHIM_DIR"]) == "" {
		setKV("ANTIGRAVITY_PLUGIN_SHIM_DIR", shimSentinel)
	}

	if envMap["ANTIGRAVITY_PLUGIN_SHIM_DIR"] == shimSentinel {
		if pathVal, ok := envMap["PATH"]; ok && pathVal != "" {
			normOrig := strings.TrimRight(origShimDir, `/\`)
			parts := strings.Split(pathVal, string(os.PathListSeparator))
			filtered := make([]string, 0, len(parts))
			for _, part := range parts {
				normPart := strings.TrimRight(strings.TrimSpace(part), `/\`)
				if normPart == "" {
					continue
				}
				if (normOrig != "" && normPart == normOrig) ||
					strings.Contains(normPart, "/agy-plugin-cli-") ||
					strings.Contains(normPart, `\agy-plugin-cli-`) {
					continue
				}
				filtered = append(filtered, part)
			}
			setKV("PATH", strings.Join(filtered, string(os.PathListSeparator)))
		}
	}

	if desktopAllowed {
		appDataDir := strings.TrimSpace(envMap["ANTIGRAVITY_APP_DATA_DIR"])
		if appDataDir == "" {
			if h := strings.TrimSpace(envMap["HOME"]); h != "" {
				appDataDir = filepath.Join(h, ".gemini", "antigravity")
			}
		}
		if appDataDir != "" {
			appBin := filepath.Clean(filepath.Join(appDataDir, "bin"))
			if st, err := os.Stat(appBin); err == nil && st.IsDir() {
				curPath := envMap["PATH"]
				hasAppBin := false
				for _, p := range strings.Split(curPath, string(os.PathListSeparator)) {
					if filepath.Clean(strings.TrimSpace(p)) == appBin {
						hasAppBin = true
						break
					}
				}
				if !hasAppBin {
					if curPath == "" {
						setKV("PATH", appBin)
					} else {
						setKV("PATH", appBin+string(os.PathListSeparator)+curPath)
					}
				}
			}
		}
	}

	out := make([]string, 0, len(keyOrder))
	for _, k := range keyOrder {
		if v, ok := envMap[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// SanitizeStderr strips `<plugin-card>` UI tags and control characters from subprocess stderr before logging.
func SanitizeStderr(raw string) string {
	cleaned := rePluginCardPair.ReplaceAllString(raw, "")
	cleaned = rePluginCardSelf.ReplaceAllString(cleaned, "")
	cleaned = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, cleaned)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if runes := []rune(cleaned); len(runes) > 400 {
		cleaned = string(runes[:400]) + "..."
	}
	return cleaned
}

// SubprocessSpec configures a single sandboxed connector subprocess execution.
type SubprocessSpec struct {
	Binary            string
	Args              []string
	WorkDir           string
	EnvAllow          []string
	ExtraEnv          map[string]string
	AllowDesktopScope bool
	StdinBytes        []byte
	PayloadBytes      []byte // passed via /dev/fd/3 ExtraFiles when non-nil
	Timeout           time.Duration
	MaxStdoutBytes    int // optional stdout cap; defaults to MaxSubprocessStdoutBytes (8 MiB) when <= 0
}

type limitedBuffer struct {
	buf       bytes.Buffer
	maxBytes  int
	truncated bool
}

func (lb *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}
	rem := lb.maxBytes - lb.buf.Len()
	if rem <= 0 {
		lb.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		lb.truncated = true
		p = p[:rem]
	}
	_, _ = lb.buf.Write(p)
	return origLen, nil
}

func resolveEffectiveTimeout(parentCtx context.Context, timeout time.Duration) (time.Duration, time.Duration) {
	if timeout <= 0 {
		timeout = DefaultSubprocessTimeout
	}
	effectiveTimeout := timeout
	if dl, hasDL := parentCtx.Deadline(); hasDL {
		if rem := time.Until(dl); rem > 0 && rem < effectiveTimeout {
			effectiveTimeout = rem.Round(10 * time.Millisecond)
			if effectiveTimeout <= 0 {
				effectiveTimeout = rem
			}
		}
	}
	return timeout, effectiveTimeout
}

// RunSubprocess executes a connector binary in its own process group (`Setpgid: true`),
// killing `-pid` (`SIGKILL`) on timeout, enforcing MaxStdoutBytes (default 8 MiB), and piping `PayloadBytes` via `/dev/fd/3`.
func RunSubprocess(parentCtx context.Context, spec SubprocessSpec) ([]byte, string, error) {
	if strings.TrimSpace(spec.Binary) == "" {
		return nil, "", fmt.Errorf("subprocess binary is required")
	}
	maxStdout := spec.MaxStdoutBytes
	if maxStdout <= 0 {
		maxStdout = MaxSubprocessStdoutBytes
	}
	timeout, effectiveTimeout := resolveEffectiveTimeout(parentCtx, spec.Timeout)
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	sanitizedEnv := SanitizedSubprocessEnv(os.Environ(), spec.EnvAllow, spec.ExtraEnv, spec.AllowDesktopScope)
	var (
		cmd                    *exec.Cmd
		pipeReader, pipeWriter *os.File
		stdoutBuf, stderrBuf   *limitedBuffer
		startErr               error
	)
	etxtbsyDelays := []time.Duration{10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond}
	for attempt := 0; attempt <= len(etxtbsyDelays); attempt++ {
		c := exec.CommandContext(ctx, spec.Binary, spec.Args...)
		if strings.TrimSpace(spec.WorkDir) != "" {
			c.Dir = spec.WorkDir
		}
		c.Env = sanitizedEnv
		store.SetProcessGroup(c)
		c.WaitDelay = 2 * time.Second
		c.Cancel = func() error {
			if c.Process != nil && c.Process.Pid > 0 {
				store.KillProcessGroup(c.Process.Pid)
				return c.Process.Kill()
			}
			return nil
		}
		if len(spec.StdinBytes) > 0 {
			c.Stdin = bytes.NewReader(spec.StdinBytes)
		}
		var pr, pw *os.File
		if spec.PayloadBytes != nil {
			var pErr error
			pr, pw, pErr = os.Pipe()
			if pErr != nil {
				return nil, "", fmt.Errorf("open /dev/fd/3 payload pipe: %w", pErr)
			}
			c.ExtraFiles = []*os.File{pr}
		}
		outB := &limitedBuffer{maxBytes: maxStdout}
		errB := &limitedBuffer{maxBytes: MaxSubprocessStderrBytes}
		c.Stdout = outB
		c.Stderr = errB

		startErr = c.Start()
		if startErr == nil {
			cmd, pipeReader, pipeWriter, stdoutBuf, stderrBuf = c, pr, pw, outB, errB
			break
		}
		if pr != nil {
			_ = pr.Close()
			_ = pw.Close()
		}
		// Retry transient Linux ETXTBSY across concurrent fork/exec of freshly materialized exec-cache files.
		if attempt < len(etxtbsyDelays) && strings.Contains(strings.ToLower(startErr.Error()), "text file busy") && ctx.Err() == nil {
			time.Sleep(etxtbsyDelays[attempt])
			continue
		}
		return nil, "", startErr
	}

	if pipeReader != nil {
		_ = pipeReader.Close()
		payload := spec.PayloadBytes
		go func(w *os.File, data []byte) {
			_, _ = io.Copy(w, bytes.NewReader(data))
			_ = w.Close()
		}(pipeWriter, payload)
	}

	waitErr := cmd.Wait()
	sanitizedErr := SanitizeStderr(stderrBuf.buf.String())
	if stdoutBuf.truncated {
		return nil, sanitizedErr, &SubprocessStdoutLimitError{LimitBytes: maxStdout}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return stdoutBuf.buf.Bytes(), sanitizedErr, fmt.Errorf("subprocess timed out after %s (%s)", effectiveTimeout, sanitizedErr)
	}
	if waitErr != nil {
		if sanitizedErr != "" {
			return stdoutBuf.buf.Bytes(), sanitizedErr, fmt.Errorf("%w: %s", waitErr, sanitizedErr)
		}
		return stdoutBuf.buf.Bytes(), sanitizedErr, waitErr
	}
	return stdoutBuf.buf.Bytes(), sanitizedErr, nil
}

// RunSubprocessStream executes a connector binary in its own process group (`Setpgid: true`),
// streaming stdout through a LimitTrackingReader capped at MaxStdoutBytes (default 8 MiB) into consume(r).
// It kills `-pid` immediately when stdout exceeds the wire cap, unconditionally drains remaining stdout
// before `cmd.Wait()` when under cap, and returns total wire bytes observed, sanitized stderr, and error.
func RunSubprocessStream(parentCtx context.Context, spec SubprocessSpec, consume func(io.Reader) error) (int64, string, error) {
	if strings.TrimSpace(spec.Binary) == "" {
		return 0, "", fmt.Errorf("subprocess binary is required")
	}
	if consume == nil {
		return 0, "", fmt.Errorf("subprocess stream consumer is required")
	}
	maxWireBytes := spec.MaxStdoutBytes
	if maxWireBytes <= 0 {
		maxWireBytes = MaxSubprocessStdoutBytes
	}
	timeout, effectiveTimeout := resolveEffectiveTimeout(parentCtx, spec.Timeout)
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	sanitizedEnv := SanitizedSubprocessEnv(os.Environ(), spec.EnvAllow, spec.ExtraEnv, spec.AllowDesktopScope)
	var (
		cmd                    *exec.Cmd
		pipeReader, pipeWriter *os.File
		stdoutPipe             io.ReadCloser
		stderrBuf              *limitedBuffer
		startErr               error
	)
	etxtbsyDelays := []time.Duration{10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond}
	for attempt := 0; attempt <= len(etxtbsyDelays); attempt++ {
		c := exec.CommandContext(ctx, spec.Binary, spec.Args...)
		if strings.TrimSpace(spec.WorkDir) != "" {
			c.Dir = spec.WorkDir
		}
		c.Env = sanitizedEnv
		store.SetProcessGroup(c)
		c.WaitDelay = 2 * time.Second
		c.Cancel = func() error {
			if c.Process != nil && c.Process.Pid > 0 {
				store.KillProcessGroup(c.Process.Pid)
				return c.Process.Kill()
			}
			return nil
		}
		if len(spec.StdinBytes) > 0 {
			c.Stdin = bytes.NewReader(spec.StdinBytes)
		}
		var pr, pw *os.File
		if spec.PayloadBytes != nil {
			var pErr error
			pr, pw, pErr = os.Pipe()
			if pErr != nil {
				return 0, "", fmt.Errorf("open /dev/fd/3 payload pipe: %w", pErr)
			}
			c.ExtraFiles = []*os.File{pr}
		}
		sp, spErr := c.StdoutPipe()
		if spErr != nil {
			if pr != nil {
				_ = pr.Close()
				_ = pw.Close()
			}
			return 0, "", fmt.Errorf("open subprocess stdout pipe: %w", spErr)
		}
		errB := &limitedBuffer{maxBytes: MaxSubprocessStderrBytes}
		c.Stderr = errB

		startErr = c.Start()
		if startErr == nil {
			cmd, pipeReader, pipeWriter, stdoutPipe, stderrBuf = c, pr, pw, sp, errB
			break
		}
		if pr != nil {
			_ = pr.Close()
			_ = pw.Close()
		}
		if attempt < len(etxtbsyDelays) && strings.Contains(strings.ToLower(startErr.Error()), "text file busy") && ctx.Err() == nil {
			time.Sleep(etxtbsyDelays[attempt])
			continue
		}
		return 0, "", startErr
	}

	if pipeReader != nil {
		_ = pipeReader.Close()
		payload := spec.PayloadBytes
		go func(w *os.File, data []byte) {
			_, _ = io.Copy(w, bytes.NewReader(data))
			_ = w.Close()
		}(pipeWriter, payload)
	}

	var killOnce sync.Once
	tracker := NewLimitTrackingReader(stdoutPipe, int64(maxWireBytes), func() {
		killOnce.Do(func() {
			cancel()
		})
	})

	consumeErr := consume(tracker)
	if !tracker.Exceeded() {
		_, _ = io.Copy(io.Discard, tracker)
	}

	waitErr := cmd.Wait()
	sanitizedErr := SanitizeStderr(stderrBuf.buf.String())
	bytesRead := tracker.BytesRead()
	if tracker.Exceeded() {
		return bytesRead, sanitizedErr, &SubprocessStdoutLimitError{LimitBytes: maxWireBytes}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return bytesRead, sanitizedErr, fmt.Errorf("subprocess timed out after %s (%s)", effectiveTimeout, sanitizedErr)
	}
	if waitErr != nil {
		if sanitizedErr != "" {
			return bytesRead, sanitizedErr, fmt.Errorf("%w: %s", waitErr, sanitizedErr)
		}
		return bytesRead, sanitizedErr, waitErr
	}
	if consumeErr != nil {
		return bytesRead, sanitizedErr, consumeErr
	}
	return bytesRead, sanitizedErr, nil
}

// RunPool executes jobs concurrently with at most maxWorkers goroutines and returns results in input order.
func RunPool[T any](ctx context.Context, maxWorkers int, jobs []func(context.Context) T) []T {
	if len(jobs) == 0 {
		return nil
	}
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxWorkers
	}
	if maxWorkers > len(jobs) {
		maxWorkers = len(jobs)
	}
	results := make([]T, len(jobs))
	ch := make(chan int, len(jobs))
	for i := range jobs {
		ch <- i
	}
	close(ch)

	var wg sync.WaitGroup
	for w := 0; w < maxWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range ch {
				results[idx] = jobs[idx](ctx)
			}
		}()
	}
	wg.Wait()
	return results
}

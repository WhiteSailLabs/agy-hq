package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TailscalePeer summarizes a remote peer visible in `tailscale status --json`.
type TailscalePeer struct {
	HostName string `json:"hostName"`
	DNSName  string `json:"dnsName"`
	OS       string `json:"os"`
	Online   bool   `json:"online"`
	IsMobile bool   `json:"isMobile"`
}

// TailscaleStatus is the parsed host-local Tailscale state used exclusively by
// opt-in host-TTY commands (`hq mobile setup`, `hq mobile enable`, `hq mobile pair`).
type TailscaleStatus struct {
	Installed       bool            `json:"installed"`
	BinaryPath      string          `json:"binaryPath,omitempty"`
	BackendState    string          `json:"backendState,omitempty"`
	Running         bool            `json:"running"`
	SelfHost        string          `json:"selfHost,omitempty"`
	LoginName       string          `json:"loginName,omitempty"`
	MagicDNSEnabled bool            `json:"magicDnsEnabled"`
	HTTPSEnabled    bool            `json:"httpsEnabled"`
	CertDomains     []string        `json:"certDomains,omitempty"`
	MobilePeers     []TailscalePeer `json:"mobilePeers,omitempty"`
	TotalPeers      int             `json:"totalPeers"`
	ProbeError      string          `json:"probeError,omitempty"`
}

// TailscaleServeStatus summarizes `tailscale serve status --json`.
type TailscaleServeStatus struct {
	Active        bool              `json:"active"`
	FunnelEnabled bool              `json:"funnelEnabled"`
	Proxies       map[string]string `json:"proxies,omitempty"`
	ProbeError    string            `json:"probeError,omitempty"`
}

type rawTailscaleStatus struct {
	BackendState   string   `json:"BackendState"`
	CertDomains    []string `json:"CertDomains"`
	MagicDNSSuffix string   `json:"MagicDNSSuffix"`
	CurrentTailnet *struct {
		MagicDNSEnabled bool   `json:"MagicDNSEnabled"`
		MagicDNSSuffix  string `json:"MagicDNSSuffix"`
	} `json:"CurrentTailnet"`
	Self *struct {
		DNSName string `json:"DNSName"`
		UserID  int64  `json:"UserID"`
	} `json:"Self"`
	User map[string]struct {
		LoginName string `json:"LoginName"`
	} `json:"User"`
	Peer map[string]struct {
		HostName string `json:"HostName"`
		DNSName  string `json:"DNSName"`
		OS       string `json:"OS"`
		Online   bool   `json:"Online"`
	} `json:"Peer"`
}

type rawTailscaleServeStatus struct {
	AllowFunnel map[string]bool `json:"AllowFunnel"`
	Web         map[string]struct {
		Handlers map[string]struct {
			Proxy string `json:"Proxy"`
		} `json:"Handlers"`
	} `json:"Web"`
}

func isMobilePeerOS(osName string) bool {
	switch strings.ToLower(strings.TrimSpace(osName)) {
	case "ios", "android":
		return true
	default:
		return false
	}
}

// ParseTailscaleStatusJSON parses the JSON output of `tailscale status --json`.
func ParseTailscaleStatusJSON(raw []byte) (TailscaleStatus, error) {
	var parsed rawTailscaleStatus
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TailscaleStatus{}, fmt.Errorf("parse tailscale status JSON: %w", err)
	}
	st := TailscaleStatus{
		Installed:    true,
		BackendState: strings.TrimSpace(parsed.BackendState),
		Running:      strings.EqualFold(strings.TrimSpace(parsed.BackendState), "Running"),
	}
	if parsed.CurrentTailnet != nil {
		st.MagicDNSEnabled = parsed.CurrentTailnet.MagicDNSEnabled
	} else if strings.TrimSpace(parsed.MagicDNSSuffix) != "" {
		st.MagicDNSEnabled = true
	}
	if parsed.Self != nil {
		if h, ok := NormalizeAllowedHost(strings.TrimSuffix(strings.TrimSpace(parsed.Self.DNSName), ".")); ok {
			st.SelfHost = h
		}
		if parsed.Self.UserID != 0 && parsed.User != nil {
			if u, ok := parsed.User[strconv.FormatInt(parsed.Self.UserID, 10)]; ok {
				st.LoginName = strings.TrimSpace(u.LoginName)
			}
		}
	}
	for _, cd := range parsed.CertDomains {
		if h, ok := NormalizeAllowedHost(strings.TrimSuffix(strings.TrimSpace(cd), ".")); ok {
			st.CertDomains = append(st.CertDomains, h)
		}
	}
	if len(st.CertDomains) > 0 {
		st.HTTPSEnabled = true
		if st.SelfHost != "" {
			matched := false
			for _, cd := range st.CertDomains {
				if cd == st.SelfHost {
					matched = true
					break
				}
			}
			st.HTTPSEnabled = matched
		}
	}
	st.TotalPeers = len(parsed.Peer)
	for _, p := range parsed.Peer {
		dnsName := strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
		peer := TailscalePeer{
			HostName: strings.TrimSpace(p.HostName),
			DNSName:  dnsName,
			OS:       strings.TrimSpace(p.OS),
			Online:   p.Online,
			IsMobile: isMobilePeerOS(p.OS),
		}
		if peer.HostName == "" {
			peer.HostName = dnsName
		}
		if peer.IsMobile {
			st.MobilePeers = append(st.MobilePeers, peer)
		}
	}
	sort.Slice(st.MobilePeers, func(i, j int) bool {
		if st.MobilePeers[i].Online != st.MobilePeers[j].Online {
			return st.MobilePeers[i].Online
		}
		return st.MobilePeers[i].HostName < st.MobilePeers[j].HostName
	})
	return st, nil
}

func normalizeProxyTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimRight(strings.ToLower(s), "/")
	}
	host := strings.ToLower(u.Host)
	host = strings.Replace(host, "localhost:", "127.0.0.1:", 1)
	return strings.ToLower(u.Scheme) + "://" + host + strings.TrimRight(u.Path, "/")
}

// ParseTailscaleServeStatusJSON parses `tailscale serve status --json` and checks whether
// HTTPS :443 for expectedHost proxies root `/` to expectedProxy (e.g. http://127.0.0.1:4244).
func ParseTailscaleServeStatusJSON(raw []byte, expectedHost, expectedProxy string) (TailscaleServeStatus, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return TailscaleServeStatus{}, nil
	}
	var parsed rawTailscaleServeStatus
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return TailscaleServeStatus{}, fmt.Errorf("parse tailscale serve status JSON: %w", err)
	}
	st := TailscaleServeStatus{
		Proxies: make(map[string]string),
	}
	for _, enabled := range parsed.AllowFunnel {
		if enabled {
			st.FunnelEnabled = true
			break
		}
	}
	wantHost, _ := NormalizeAllowedHost(expectedHost)
	wantProxy := normalizeProxyTarget(expectedProxy)
	for hostPort, webCfg := range parsed.Web {
		hp := strings.ToLower(strings.TrimSpace(hostPort))
		if rootHandler, ok := webCfg.Handlers["/"]; ok && strings.TrimSpace(rootHandler.Proxy) != "" {
			st.Proxies[hp] = strings.TrimSpace(rootHandler.Proxy)
			if wantHost != "" && wantProxy != "" &&
				(hp == wantHost+":443" || hp == wantHost) &&
				normalizeProxyTarget(rootHandler.Proxy) == wantProxy {
				st.Active = true
			}
		}
	}
	return st, nil
}

// ProbeTailscaleStatus executes `tailscale status --json` with a short timeout.
// Only invoke from explicit opt-in host-TTY commands (never during default daemon/doctor runs).
func ProbeTailscaleStatus(ctx context.Context) TailscaleStatus {
	bin, err := exec.LookPath("tailscale")
	if err != nil {
		return TailscaleStatus{Installed: false}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, bin, "status", "--json").CombinedOutput()
	if err != nil {
		// tailscale status --json may still output valid JSON (e.g. BackendState="Stopped" / "NeedsLogin") on non-zero exit.
		if parsed, pErr := ParseTailscaleStatusJSON(out); pErr == nil && parsed.BackendState != "" {
			parsed.BinaryPath = bin
			return parsed
		}
		return TailscaleStatus{
			Installed:  true,
			BinaryPath: bin,
			ProbeError: strings.TrimSpace(string(out)),
		}
	}
	st, pErr := ParseTailscaleStatusJSON(out)
	if pErr != nil {
		return TailscaleStatus{
			Installed:  true,
			BinaryPath: bin,
			ProbeError: pErr.Error(),
		}
	}
	st.BinaryPath = bin
	return st
}

// ProbeTailscaleServeStatus executes `tailscale serve status --json` with a short timeout.
func ProbeTailscaleServeStatus(ctx context.Context, expectedHost, expectedProxy string) TailscaleServeStatus {
	bin, err := exec.LookPath("tailscale")
	if err != nil {
		return TailscaleServeStatus{ProbeError: "tailscale binary not found"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, bin, "serve", "status", "--json").CombinedOutput()
	if err != nil {
		return TailscaleServeStatus{ProbeError: strings.TrimSpace(string(out))}
	}
	st, pErr := ParseTailscaleServeStatusJSON(out, expectedHost, expectedProxy)
	if pErr != nil {
		return TailscaleServeStatus{ProbeError: pErr.Error()}
	}
	return st
}

// TailscaleInstallCommand returns the canonical install instruction for the given GOOS.
func TailscaleInstallCommand(goos string) string {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "darwin":
		return "brew install --cask tailscale   # or install Tailscale from the macOS App Store"
	default:
		return "curl -fsSL https://tailscale.com/install.sh | sh"
	}
}

package mobile

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

const (
	DefaultListenAddr     = "127.0.0.1:4244"
	DefaultPrivacyMode    = "standard"
	PrivacyStrictRedacted = "strict_redacted"
	DefaultSessionMaxTTL  = 30 * 24 * time.Hour
	DefaultSessionIdleTTL = 7 * 24 * time.Hour
	PairingTicketTTL      = 5 * time.Minute
	MaxPairingFailures    = 3
)

// DefaultDesktopOnlyCategories are ultra-high-blast approval categories restricted to Desktop by default (RFC-0043 §6.3).
var DefaultDesktopOnlyCategories = []string{"rsi_apply", "release_publish"}

// Config controls the isolated Mobile Live Console Gateway (127.0.0.1:4244 by default).
type Config struct {
	Enabled               bool          `json:"enabled"`
	ListenAddr            string        `json:"listenAddr"`
	AllowedHosts          []string      `json:"allowedHosts"`
	RequireTailscaleUser  string        `json:"requireTailscaleUser,omitempty"`
	PrivacyMode           string        `json:"privacyMode"`
	DesktopOnlyCategories []string      `json:"desktopOnlyCategories"`
	DesktopOnlyExplicit   bool          `json:"-"`
	SessionMaxTTL         time.Duration `json:"sessionMaxTtl"`
	SessionIdleTTL        time.Duration `json:"sessionIdleTtl"`
	RemoteControlURL      string        `json:"remoteControlUrl,omitempty"`
	TLSCertPath           string        `json:"tlsCertPath,omitempty"`
	TLSKeyPath            string        `json:"tlsKeyPath,omitempty"`
	TLSClientCAPath       string        `json:"tlsClientCaPath,omitempty"`
}

// DefaultConfig returns the fail-closed default Mobile Gateway configuration (disabled until explicitly configured).
func DefaultConfig() Config {
	return Config{
		Enabled:               false,
		ListenAddr:            DefaultListenAddr,
		PrivacyMode:           DefaultPrivacyMode,
		DesktopOnlyCategories: append([]string(nil), DefaultDesktopOnlyCategories...),
		SessionMaxTTL:         DefaultSessionMaxTTL,
		SessionIdleTTL:        DefaultSessionIdleTTL,
	}
}

// LoadConfig reads the optional top-level `mobile:` section from `<vaultDir>/config.yaml`.
func LoadConfig(vaultDir string) Config {
	cfg := DefaultConfig()
	if strings.TrimSpace(vaultDir) == "" {
		return cfg
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return cfg
	}
	return ParseConfigYAML(string(raw))
}

// ParseConfigYAML parses the top-level `mobile:` block from raw config.yaml contents.
func ParseConfigYAML(raw string) Config {
	cfg := DefaultConfig()
	var (
		baseIndent   = -1
		listKey      = ""
		sawAllowHost = false
		sawDeskOnly  = false
		hosts        []string
		deskOnly     []string
	)
	yamlmini.ScanSection(raw, "mobile", func(indent int, clean string) {
		if baseIndent < 0 {
			baseIndent = indent
		}
		if indent > baseIndent && listKey != "" {
			if item, ok := yamlmini.TrimListItem(clean); ok {
				val := yamlmini.UnquoteScalar(item)
				switch listKey {
				case "allowed_hosts":
					if h, valid := NormalizeAllowedHost(val); valid {
						hosts = appendUnique(hosts, h)
					}
				case "desktop_only_categories":
					if c := strings.ToLower(strings.TrimSpace(val)); c != "" {
						deskOnly = appendUnique(deskOnly, c)
					}
				}
				return
			}
		}
		if indent == baseIndent {
			if item, ok := yamlmini.TrimListItem(clean); ok && listKey != "" {
				val := yamlmini.UnquoteScalar(item)
				switch listKey {
				case "allowed_hosts":
					if h, valid := NormalizeAllowedHost(val); valid {
						hosts = appendUnique(hosts, h)
					}
				case "desktop_only_categories":
					if c := strings.ToLower(strings.TrimSpace(val)); c != "" {
						deskOnly = appendUnique(deskOnly, c)
					}
				}
				return
			}
		}
		k, v, ok := yamlmini.SplitKV(clean)
		if !ok {
			return
		}
		listKey = ""
		val := yamlmini.UnquoteScalar(v)
		switch k {
		case "enabled":
			cfg.Enabled = strings.EqualFold(val, "true") || val == "1"
		case "listen_addr":
			if strings.TrimSpace(val) != "" {
				cfg.ListenAddr = strings.TrimSpace(val)
			}
		case "allowed_hosts":
			sawAllowHost = true
			if items, isInline := yamlmini.ParseInlineList(v); isInline {
				for _, it := range items {
					if h, valid := NormalizeAllowedHost(it); valid {
						hosts = appendUnique(hosts, h)
					}
				}
			} else if strings.TrimSpace(v) == "" {
				listKey = "allowed_hosts"
			} else if h, valid := NormalizeAllowedHost(val); valid {
				hosts = appendUnique(hosts, h)
			}
		case "require_tailscale_user":
			cfg.RequireTailscaleUser = strings.ToLower(strings.TrimSpace(val))
		case "privacy_mode":
			cfg.PrivacyMode = NormalizePrivacyMode(val)
		case "desktop_only_categories":
			sawDeskOnly = true
			cfg.DesktopOnlyExplicit = true
			if items, isInline := yamlmini.ParseInlineList(v); isInline {
				for _, it := range items {
					if c := strings.ToLower(strings.TrimSpace(it)); c != "" {
						deskOnly = appendUnique(deskOnly, c)
					}
				}
			} else if strings.TrimSpace(v) == "" {
				listKey = "desktop_only_categories"
			} else if c := strings.ToLower(strings.TrimSpace(val)); c != "" {
				deskOnly = appendUnique(deskOnly, c)
			}
		case "session_max_ttl":
			if d, ok := parseDaysOrDuration(val); ok && d > 0 {
				cfg.SessionMaxTTL = d
			}
		case "session_idle_ttl":
			if d, ok := parseDaysOrDuration(val); ok && d > 0 {
				cfg.SessionIdleTTL = d
			}
		case "remote_control_url":
			if u, valid := ValidateRemoteControlURL(val); valid {
				cfg.RemoteControlURL = u
			}
		case "tls_cert_path":
			cfg.TLSCertPath = strings.TrimSpace(val)
		case "tls_key_path":
			cfg.TLSKeyPath = strings.TrimSpace(val)
		case "tls_client_ca_path":
			cfg.TLSClientCAPath = strings.TrimSpace(val)
		}
	})
	if sawAllowHost {
		cfg.AllowedHosts = hosts
	}
	if sawDeskOnly {
		cfg.DesktopOnlyCategories = deskOnly
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.SessionIdleTTL > cfg.SessionMaxTTL {
		cfg.SessionIdleTTL = cfg.SessionMaxTTL
	}
	return cfg
}

// SaveConfig updates or appends the top-level `mobile:` block in `<vaultDir>/config.yaml` atomically.
func SaveConfig(vaultDir string, cfg Config) error {
	if strings.TrimSpace(vaultDir) == "" {
		return fmt.Errorf("vault directory is required")
	}
	if err := ValidateConfigForSave(cfg); err != nil {
		return err
	}
	cfgPath := filepath.Join(vaultDir, "config.yaml")
	existing := ""
	if raw, err := os.ReadFile(cfgPath); err == nil {
		existing = string(raw)
	}
	block := renderMobileYAMLBlock(cfg)
	updated := replaceOrAppendTopLevelSection(existing, "mobile", block)
	return store.WriteAtomic(cfgPath, []byte(updated), 0o600)
}

func renderMobileYAMLBlock(cfg Config) string {
	var b strings.Builder
	b.WriteString("mobile:\n")
	b.WriteString(fmt.Sprintf("  enabled: %t\n", cfg.Enabled))
	listen := strings.TrimSpace(cfg.ListenAddr)
	if listen == "" {
		listen = DefaultListenAddr
	}
	b.WriteString(fmt.Sprintf("  listen_addr: %q\n", listen))
	if len(cfg.AllowedHosts) == 0 {
		b.WriteString("  allowed_hosts: []\n")
	} else {
		b.WriteString("  allowed_hosts:\n")
		for _, h := range cfg.AllowedHosts {
			b.WriteString(fmt.Sprintf("    - %q\n", h))
		}
	}
	if u := strings.TrimSpace(cfg.RequireTailscaleUser); u != "" {
		b.WriteString(fmt.Sprintf("  require_tailscale_user: %q\n", strings.ToLower(u)))
	}
	b.WriteString(fmt.Sprintf("  privacy_mode: %q\n", NormalizePrivacyMode(cfg.PrivacyMode)))
	if len(cfg.DesktopOnlyCategories) == 0 {
		b.WriteString("  desktop_only_categories: []\n")
	} else {
		b.WriteString("  desktop_only_categories:\n")
		for _, c := range cfg.DesktopOnlyCategories {
			b.WriteString(fmt.Sprintf("    - %q\n", strings.ToLower(strings.TrimSpace(c))))
		}
	}
	b.WriteString(fmt.Sprintf("  session_max_ttl: %q\n", formatDaysOrDuration(cfg.SessionMaxTTL, DefaultSessionMaxTTL)))
	b.WriteString(fmt.Sprintf("  session_idle_ttl: %q\n", formatDaysOrDuration(cfg.SessionIdleTTL, DefaultSessionIdleTTL)))
	if rcu := strings.TrimSpace(cfg.RemoteControlURL); rcu != "" {
		b.WriteString(fmt.Sprintf("  remote_control_url: %q\n", rcu))
	}
	if cfg.TLSCertPath != "" {
		b.WriteString(fmt.Sprintf("  tls_cert_path: %q\n", cfg.TLSCertPath))
	}
	if cfg.TLSKeyPath != "" {
		b.WriteString(fmt.Sprintf("  tls_key_path: %q\n", cfg.TLSKeyPath))
	}
	if cfg.TLSClientCAPath != "" {
		b.WriteString(fmt.Sprintf("  tls_client_ca_path: %q\n", cfg.TLSClientCAPath))
	}
	return b.String()
}

func replaceOrAppendTopLevelSection(existing, sectionKey, newBlock string) string {
	lines := yamlmini.Lines(existing)
	var out []string
	replaced := false
	inSection := false
	for _, line := range lines {
		clean := yamlmini.StripComment(line)
		indent := yamlmini.LeadingIndent(line)
		if !inSection {
			if indent == 0 && clean != "" {
				if k, v, ok := yamlmini.SplitKV(clean); ok && k == sectionKey && strings.TrimSpace(v) == "" {
					inSection = true
					replaced = true
					out = append(out, strings.TrimRight(newBlock, "\n"))
					continue
				}
			}
			out = append(out, line)
		} else {
			if clean != "" && indent == 0 {
				inSection = false
				out = append(out, line)
			}
		}
	}
	joined := strings.TrimRight(strings.Join(out, "\n"), "\n")
	if !replaced {
		if joined != "" {
			joined += "\n\n"
		}
		joined += strings.TrimRight(newBlock, "\n")
	}
	return joined + "\n"
}

// NormalizePrivacyMode returns "strict_redacted" or "standard".
func NormalizePrivacyMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), PrivacyStrictRedacted) {
		return PrivacyStrictRedacted
	}
	return DefaultPrivacyMode
}

// NormalizeAllowedHost validates an exact lowercase FQDN (no wildcards, no quick-tunnels, no paths/userinfo).
func NormalizeAllowedHost(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimRight(s, "/")
	if s == "" || strings.ContainsAny(s, "* /\\?#@") {
		return "", false
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = strings.Trim(h, "[]")
	} else {
		host = strings.Trim(s, "[]")
	}
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", false
	}
	if IsForbiddenQuickTunnelHost(host) {
		return "", false
	}
	for i := 0; i < len(host); i++ {
		ch := host[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-'
		if !ok {
			return "", false
		}
	}
	return host, true
}

// IsForbiddenQuickTunnelHost rejects unauthenticated ephemeral quick-tunnel domains (MC-2).
func IsForbiddenQuickTunnelHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "trycloudflare.com" || strings.HasSuffix(h, ".trycloudflare.com")
}

// ValidateRemoteControlURL accepts only https:// URLs with a non-empty host and no userinfo.
func ValidateRemoteControlURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	return strings.TrimRight(s, "/"), true
}

// IsLoopbackListenAddr reports whether addr binds strictly to 127.0.0.1, ::1, or localhost.
func IsLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

// HasMTLSConfig reports whether all three LAN mTLS paths (cert, key, client CA) are configured.
func (c Config) HasMTLSConfig() bool {
	return strings.TrimSpace(c.TLSCertPath) != "" &&
		strings.TrimSpace(c.TLSKeyPath) != "" &&
		strings.TrimSpace(c.TLSClientCAPath) != ""
}

// ValidateConfig checks runtime safety invariants (MC-2) before starting the :4244 Mobile Gateway.
func ValidateConfig(cfg Config) error {
	if err := ValidateConfigForSave(cfg); err != nil {
		return err
	}
	if cfg.Enabled && len(cfg.AllowedHosts) == 0 {
		return fmt.Errorf("mobile.enabled requires at least one exact FQDN in mobile.allowed_hosts (MC-2)")
	}
	return nil
}

// ValidateConfigForSave checks structural safety before writing config.yaml.
func ValidateConfigForSave(cfg Config) error {
	listen := strings.TrimSpace(cfg.ListenAddr)
	if listen == "" {
		listen = DefaultListenAddr
	}
	if !IsLoopbackListenAddr(listen) && !cfg.HasMTLSConfig() {
		return fmt.Errorf("non-loopback mobile.listen_addr %q is prohibited without mTLS (tls_cert_path, tls_key_path, tls_client_ca_path) (MC-2)", listen)
	}
	for _, h := range cfg.AllowedHosts {
		if _, ok := NormalizeAllowedHost(h); !ok {
			return fmt.Errorf("invalid mobile.allowed_hosts entry %q (must be exact FQDN, no wildcards or quick-tunnels)", h)
		}
	}
	return nil
}

// IsHostAllowed checks whether a request Host (with optional port) exactly matches an allowlisted FQDN.
func (c Config) IsHostAllowed(hostPort string) bool {
	h := ExtractHostname(hostPort)
	if h == "" || IsForbiddenQuickTunnelHost(h) {
		return false
	}
	for _, allowed := range c.AllowedHosts {
		if strings.EqualFold(allowed, h) {
			return true
		}
	}
	return false
}

// PrimaryHost returns the first configured allowed host, or "".
func (c Config) PrimaryHost() string {
	if len(c.AllowedHosts) == 0 {
		return ""
	}
	return c.AllowedHosts[0]
}

// IsCategoryDesktopOnly reports whether actionType is restricted to Desktop approval (MC-5).
func (c Config) IsCategoryDesktopOnly(actionType string) bool {
	want := strings.ToLower(strings.TrimSpace(actionType))
	if want == "" {
		return false
	}
	for _, cat := range c.DesktopOnlyCategories {
		if strings.EqualFold(strings.TrimSpace(cat), want) {
			return true
		}
	}
	return false
}

// ExtractHostname strips optional port and IPv6 brackets and lowercases a Host header.
func ExtractHostname(hostPort string) string {
	trimmed := strings.ToLower(strings.TrimSpace(hostPort))
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(trimmed, "[]")
}

func appendUnique(list []string, item string) []string {
	for _, cur := range list {
		if cur == item {
			return list
		}
	}
	return append(list, item)
}

func parseDaysOrDuration(raw string) (time.Duration, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, false
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n <= 0 {
			return 0, false
		}
		return time.Duration(n) * 24 * time.Hour, true
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}

func formatDaysOrDuration(d, fallback time.Duration) string {
	if d <= 0 {
		d = fallback
	}
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	return d.String()
}

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/mobile"
)

func enforceHostOnlyMobileCLI(vaultDir, sub string) {
	denyIfCallerTainted(vaultDir, "mobile "+sub)
	if hostpaths.HasAgentSessionEnv() || hostpaths.ResolveConversationID() != "" {
		fmt.Fprintf(os.Stderr, "hq mobile %s refused (MC-6): cannot run inside an Antigravity agent session; run directly from a host terminal.\n", sub)
		os.Exit(1)
	}
	allowNonTTYTest := os.Getenv("HQ_TEST_INTERACTIVE_TTY") == "1" && hostpaths.IsTempPath(vaultDir)
	if !isInteractiveTTY() && !allowNonTTYTest {
		fmt.Fprintf(os.Stderr, "hq mobile %s refused (MC-6): interactive host terminal (TTY) required.\n", sub)
		os.Exit(1)
	}
}

func runMobileCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "status")
	enforceHostOnlyMobileCLI(vaultDir, sub)

	switch sub {
	case "setup":
		runMobileSetup(vaultDir, rest)

	case "status":
		fs := flag.NewFlagSet("mobile status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		cfg := mobile.LoadConfig(vaultDir)
		devs, _ := mobile.ListDeviceSummaries(vaultDir, time.Now())
		if *asJSON {
			printJSON(map[string]interface{}{
				"config":        cfg,
				"pairedDevices": len(devs),
				"devices":       devs,
			})
			return
		}
		fmt.Printf("Mobile Live Console Gateway (RFC-0043):\n")
		fmt.Printf("  Enabled:               %t\n", cfg.Enabled)
		fmt.Printf("  Listen Addr:           %s\n", cfg.ListenAddr)
		fmt.Printf("  Allowed Hosts:         %s\n", strings.Join(cfg.AllowedHosts, ", "))
		if cfg.RequireTailscaleUser != "" {
			fmt.Printf("  Require TailscaleUser: %s\n", cfg.RequireTailscaleUser)
		}
		fmt.Printf("  Privacy Mode:          %s\n", cfg.PrivacyMode)
		fmt.Printf("  Desktop-Only SIGN:     %s\n", strings.Join(cfg.DesktopOnlyCategories, ", "))
		fmt.Printf("  Session TTL:           max=%s idle=%s\n", cfg.SessionMaxTTL, cfg.SessionIdleTTL)
		fmt.Printf("  LAN mTLS Configured:   %t\n", cfg.HasMTLSConfig())
		fmt.Printf("  Paired Devices:        %d\n", len(devs))

	case "enable":
		fs := flag.NewFlagSet("mobile enable", flag.ExitOnError)
		hostsRaw := fs.String("host", "", "Comma-separated exact allowed FQDN(s), e.g. box.tailnet.ts.net (auto-detected from Tailscale if omitted)")
		listen := fs.String("listen", "", "Listen address (default 127.0.0.1:4244; non-loopback requires mTLS)")
		tsUser := fs.String("tailscale-user", "", "Optional Tailscale-User-Login AND corroboration header")
		privacy := fs.String("privacy", "", "Privacy mode: standard (default) or strict_redacted")
		remoteURL := fs.String("remote-control-url", "", "Optional https:// Antigravity Remote Control base URL")
		tlsCert := fs.String("tls-cert", "", "Optional LAN mTLS server cert PEM path")
		tlsKey := fs.String("tls-key", "", "Optional LAN mTLS server key PEM path")
		tlsCA := fs.String("tls-client-ca", "", "Optional LAN mTLS client CA PEM path")
		_ = fs.Parse(rest)

		cfg := mobile.LoadConfig(vaultDir)
		cfg.Enabled = true
		if strings.TrimSpace(*listen) != "" {
			cfg.ListenAddr = strings.TrimSpace(*listen)
		}
		if strings.TrimSpace(*hostsRaw) != "" {
			var parsed []string
			for _, raw := range splitCSV(*hostsRaw) {
				h, ok := mobile.NormalizeAllowedHost(raw)
				if !ok {
					fatalf("hq mobile enable: invalid host %q (must be an exact FQDN; wildcards and trycloudflare.com are prohibited)", raw)
				}
				parsed = append(parsed, h)
			}
			cfg.AllowedHosts = parsed
		} else if len(cfg.AllowedHosts) == 0 {
			if ts := mobile.ProbeTailscaleStatus(context.Background()); ts.Running && ts.SelfHost != "" {
				cfg.AllowedHosts = []string{ts.SelfHost}
				fmt.Printf("Auto-detected Tailscale host: %s\n", ts.SelfHost)
			}
		}
		if strings.TrimSpace(*tsUser) != "" {
			cfg.RequireTailscaleUser = strings.ToLower(strings.TrimSpace(*tsUser))
		}
		if strings.TrimSpace(*privacy) != "" {
			cfg.PrivacyMode = mobile.NormalizePrivacyMode(*privacy)
		}
		if strings.TrimSpace(*remoteURL) != "" {
			u, ok := mobile.ValidateRemoteControlURL(*remoteURL)
			if !ok {
				fatalf("hq mobile enable: invalid --remote-control-url %q (must be https:// with no userinfo)", *remoteURL)
			}
			cfg.RemoteControlURL = u
		}
		if strings.TrimSpace(*tlsCert) != "" {
			cfg.TLSCertPath = strings.TrimSpace(*tlsCert)
		}
		if strings.TrimSpace(*tlsKey) != "" {
			cfg.TLSKeyPath = strings.TrimSpace(*tlsKey)
		}
		if strings.TrimSpace(*tlsCA) != "" {
			cfg.TLSClientCAPath = strings.TrimSpace(*tlsCA)
		}
		if err := mobile.ValidateConfig(cfg); err != nil {
			fatalf("hq mobile enable: %v", err)
		}
		if err := mobile.SaveConfig(vaultDir, cfg); err != nil {
			fatalf("hq mobile enable save config: %v", err)
		}
		fmt.Printf("Enabled Mobile Live Console Gateway in %s/config.yaml\n", vaultDir)
		fmt.Printf("  Listen:        %s\n", cfg.ListenAddr)
		fmt.Printf("  Allowed hosts: %s\n", strings.Join(cfg.AllowedHosts, ", "))
		if mobile.IsLoopbackListenAddr(cfg.ListenAddr) {
			fmt.Printf("\nNext steps (or run `hq mobile setup` to automate all of these):\n")
			fmt.Printf("  1. Expose privately over Tailscale Serve (never Funnel):\n")
			fmt.Printf("     tailscale serve --bg --https=443 http://%s\n", cfg.ListenAddr)
			fmt.Printf("  2. Restart `hq daemon` (if already running), then pair your phone:\n")
			fmt.Printf("     hq mobile pair --name=\"Owner Phone\"\n")
		}

	case "disable":
		cfg := mobile.LoadConfig(vaultDir)
		cfg.Enabled = false
		if err := mobile.SaveConfig(vaultDir, cfg); err != nil {
			fatalf("hq mobile disable save config: %v", err)
		}
		fmt.Println("Disabled Mobile Live Console Gateway in config.yaml (restart `hq daemon` to close the listener).")

	case "pair":
		fs := flag.NewFlagSet("mobile pair", flag.ExitOnError)
		name := fs.String("name", "Mobile Device", "Friendly label for the paired phone")
		hostOverride := fs.String("host", "", "Optional allowed host override for pairing URL")
		noQR := fs.Bool("no-qr", false, "Print pairing URL without ASCII QR code")
		asJSON := fs.Bool("json", false, "Output JSON (includes pairing URL)")
		_ = fs.Parse(rest)

		cfg := mobile.LoadConfig(vaultDir)
		if !cfg.Enabled || len(cfg.AllowedHosts) == 0 {
			fatalf("hq mobile pair: mobile gateway is not enabled; run `hq mobile setup` (or `hq mobile enable --host=<your-node.ts.net>`) first")
		}
		host := cfg.PrimaryHost()
		if strings.TrimSpace(*hostOverride) != "" {
			h, ok := mobile.NormalizeAllowedHost(*hostOverride)
			if !ok || !cfg.IsHostAllowed(h) {
				fatalf("hq mobile pair: --host %q is not in mobile.allowed_hosts (%s)", *hostOverride, strings.Join(cfg.AllowedHosts, ", "))
			}
			host = h
		}
		rawTok, ticket, err := mobile.CreatePairingTicket(vaultDir, *name, time.Now().UTC())
		if err != nil {
			fatalf("hq mobile pair: %v", err)
		}
		pairURL := fmt.Sprintf("https://%s/mobile/pair#t=%s", host, rawTok)
		if *asJSON {
			printJSON(map[string]interface{}{
				"ticketId":   ticket.TicketID,
				"deviceName": ticket.DeviceName,
				"expiresAt":  ticket.ExpiresAt,
				"pairUrl":    pairURL,
			})
			return
		}
		if strings.HasSuffix(host, ".ts.net") {
			if ts := mobile.ProbeTailscaleStatus(context.Background()); ts.Running && len(ts.MobilePeers) == 0 {
				fmt.Println("Note: No phone (iOS/Android) is currently visible on your tailnet.")
				fmt.Println("      Make sure Tailscale is installed & Connected on your phone before scanning (or run `hq mobile setup`).")
				fmt.Println()
			}
		}
		fmt.Printf("Pairing ticket %s for %q (expires %s, single-use, 3-strike burn):\n\n", ticket.TicketID, ticket.DeviceName, ticket.ExpiresAt)
		if !*noQR {
			if qr, qErr := mobile.RenderTerminalQR(pairURL); qErr == nil {
				fmt.Print(qr)
				fmt.Println()
			}
		}
		fmt.Printf("Pairing URL (fragment #t= never leaves the device in HTTP logs):\n  %s\n", pairURL)
		fmt.Println("\nTip: After pairing with Passkey, tap Share -> Add to Home Screen for the standalone Mobile Console app.")

	case "devices":
		fs := flag.NewFlagSet("mobile devices", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		devs, err := mobile.ListDeviceSummaries(vaultDir, time.Now().UTC())
		if err != nil {
			fatalf("hq mobile devices: %v", err)
		}
		if *asJSON {
			printJSON(map[string]interface{}{"devices": devs})
			return
		}
		if len(devs) == 0 {
			fmt.Println("No paired mobile devices.")
			return
		}
		for _, d := range devs {
			fmt.Printf("  - %s  %-22s  last_seen=%s  expires=%s\n", d.ID, d.Name, d.LastSeenAt, d.ExpiresAt)
		}

	case "revoke":
		fs := flag.NewFlagSet("mobile revoke", flag.ExitOnError)
		all := fs.Bool("all", false, "Revoke all paired devices and rotate CSRF secret")
		_ = fs.Parse(rest)
		if *all {
			n, err := mobile.RevokeAllDevices(vaultDir, time.Now().UTC())
			if err != nil {
				fatalf("hq mobile revoke --all: %v", err)
			}
			fmt.Printf("Revoked %d paired mobile device(s) and rotated mobile CSRF secret.\n", n)
			return
		}
		if fs.NArg() == 0 {
			fatalf("Usage: hq mobile revoke <device-id> | --all")
		}
		id := strings.TrimSpace(fs.Arg(0))
		found, err := mobile.RevokeDevice(vaultDir, id, time.Now().UTC())
		if err != nil {
			fatalf("hq mobile revoke %s: %v", id, err)
		}
		if !found {
			fatalf("hq mobile revoke: device %q not found or already revoked", id)
		}
		fmt.Printf("Revoked mobile device %s.\n", id)

	default:
		fatalf("unknown mobile subcommand %q (expected setup, enable, disable, status, pair, devices, revoke)", sub)
	}
}

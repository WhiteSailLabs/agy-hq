package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/mobile"
)

func runMobileSetup(vaultDir string, args []string) {
	fs := flag.NewFlagSet("mobile setup", flag.ExitOnError)
	deviceName := fs.String("name", "My Phone", "Friendly label for the paired phone")
	hostOverride := fs.String("host", "", "Optional exact Tailscale FQDN override (auto-detected if omitted)")
	listen := fs.String("listen", "", "Listen address (default 127.0.0.1:4244)")
	privacy := fs.String("privacy", "", "Optional privacy mode: standard (default) or strict_redacted")
	noPair := fs.Bool("no-pair", false, "Stop after enabling gateway and verifying Tailscale Serve (skip QR pairing)")
	skipPhoneWait := fs.Bool("skip-phone-wait", false, "Do not wait for a phone peer on the tailnet before printing the QR code")
	noWaitPair := fs.Bool("no-wait-pair", false, "Exit immediately after printing the pairing QR code instead of waiting for Passkey registration")
	_ = fs.Parse(args)

	reader := bufio.NewReader(os.Stdin)
	cfg := mobile.LoadConfig(vaultDir)
	listenAddr := cfg.ListenAddr
	if strings.TrimSpace(*listen) != "" {
		listenAddr = strings.TrimSpace(*listen)
	}
	if listenAddr == "" {
		listenAddr = mobile.DefaultListenAddr
	}
	if !mobile.IsLoopbackListenAddr(listenAddr) {
		fatalf("hq mobile setup: guided Tailscale setup requires a loopback --listen address (got %q); for LAN mTLS use `hq mobile enable` directly", listenAddr)
	}

	fmt.Println("agy-hq Mobile Console Guided Setup (RFC-0043)")
	fmt.Println("This wizard checks each prerequisite, fixes what it can, and stops only where your confirmation is required.")
	fmt.Println()

	// Step [1/6]: Tailscale CLI
	fmt.Println("[1/6] Checking Tailscale CLI...")
	ts := mobile.ProbeTailscaleStatus(context.Background())
	if !ts.Installed {
		fmt.Println("  [GAP] Tailscale is not installed on this computer.")
		fmt.Printf("  Install it with:\n    %s\n", mobile.TailscaleInstallCommand(runtime.GOOS))
		fmt.Println("  Then sign in (`sudo tailscale up` on Linux or open Tailscale.app on macOS) and re-run:")
		fmt.Println("    hq mobile setup")
		os.Exit(1)
	}
	fmt.Printf("  [OK]  Tailscale CLI found (%s)\n\n", ts.BinaryPath)

	// Step [2/6]: Tailscale login & node FQDN
	fmt.Println("[2/6] Checking Tailscale connection & node hostname...")
	for !ts.Running || (ts.SelfHost == "" && strings.TrimSpace(*hostOverride) == "") {
		fmt.Printf("  [GAP] Tailscale is not connected yet (state=%q).\n", ts.BackendState)
		if runtime.GOOS == "darwin" {
			fmt.Println("  Open the Tailscale menu-bar app (or run `tailscale up`) and sign in.")
		} else {
			fmt.Println("  Attempting `tailscale up` (or run `sudo tailscale up` if prompted)...")
			if err := runTailscaleInteractive(ts.BinaryPath, "up"); err != nil {
				fmt.Printf("  Run `sudo tailscale up` in another terminal to finish signing in (%v).\n", err)
			}
		}
		if !waitForEnter(reader, "  Press Enter once Tailscale is connected (or Ctrl+C to resume later): ") {
			os.Exit(1)
		}
		ts = mobile.ProbeTailscaleStatus(context.Background())
	}

	host := ts.SelfHost
	if strings.TrimSpace(*hostOverride) != "" {
		h, ok := mobile.NormalizeAllowedHost(*hostOverride)
		if !ok {
			fatalf("hq mobile setup: invalid --host %q (must be an exact FQDN)", *hostOverride)
		}
		host = h
	}
	if ts.LoginName != "" {
		fmt.Printf("  [OK]  Connected as https://%s (account: %s)\n\n", host, ts.LoginName)
	} else {
		fmt.Printf("  [OK]  Connected as https://%s\n\n", host)
	}

	// Step [3/6]: MagicDNS & HTTPS Certificates
	fmt.Println("[3/6] Checking MagicDNS & HTTPS Certificates...")
	for !ts.MagicDNSEnabled || !ts.HTTPSEnabled {
		var missing []string
		if !ts.MagicDNSEnabled {
			missing = append(missing, "MagicDNS")
		}
		if !ts.HTTPSEnabled {
			missing = append(missing, "HTTPS Certificates")
		}
		fmt.Printf("  [GAP] Required Tailscale DNS setting(s) not enabled yet: %s\n", strings.Join(missing, " and "))
		fmt.Println("  Passkeys (Face ID / Touch ID) require a valid HTTPS certificate on your private *.ts.net domain.")
		fmt.Println("  Open Tailscale Admin -> DNS and turn ON both toggles:")
		fmt.Println("    https://login.tailscale.com/admin/dns")
		if !waitForEnter(reader, "  Press Enter after enabling them to re-check (or Ctrl+C to resume later): ") {
			os.Exit(1)
		}
		ts = mobile.ProbeTailscaleStatus(context.Background())
	}
	fmt.Println("  [OK]  MagicDNS and HTTPS Certificates are enabled")
	fmt.Println()

	// Step [4/6]: Private Tailscale Serve proxy (:443 -> 127.0.0.1:4244)
	proxyTarget := "http://" + listenAddr
	fmt.Printf("[4/6] Checking private Tailscale Serve proxy (https://%s -> %s)...\n", host, proxyTarget)
	serveSt := mobile.ProbeTailscaleServeStatus(context.Background(), host, proxyTarget)
	if serveSt.FunnelEnabled {
		fmt.Println("  [WARN] Tailscale Funnel (public internet exposure) is enabled on this node!")
		fmt.Println("         agy-hq blocks Funnel requests (RFC-0043 MC-1). Disable Funnel via `tailscale funnel off`.")
	}
	for !serveSt.Active {
		fmt.Printf("  [GAP] Tailscale Serve is not yet forwarding https://%s -> %s.\n", host, proxyTarget)
		fmt.Println("  Configuring private tailnet-only HTTPS proxy now...")
		outStr, err := runTailscaleServeBG(ts.BinaryPath, proxyTarget)
		if err != nil {
			fmt.Printf("  Could not apply `tailscale serve` automatically: %v\n", err)
			if outStr != "" {
				fmt.Printf("  Output:\n%s\n", indentBlock(outStr, "    "))
			}
		} else if strings.Contains(outStr, "login.tailscale.com/") {
			fmt.Println("  Tailscale requires a one-time approval in your browser to enable Serve on this tailnet:")
			fmt.Printf("%s\n", indentBlock(outStr, "    "))
		}
		serveSt = mobile.ProbeTailscaleServeStatus(context.Background(), host, proxyTarget)
		if serveSt.Active {
			break
		}
		fmt.Printf("  If Serve still needs confirmation, approve the link above or run:\n    sudo tailscale serve --bg --https=443 %s\n", proxyTarget)
		if !waitForEnter(reader, "  Press Enter to re-check Tailscale Serve (or Ctrl+C to resume later): ") {
			os.Exit(1)
		}
		serveSt = mobile.ProbeTailscaleServeStatus(context.Background(), host, proxyTarget)
	}
	fmt.Printf("  [OK]  Tailscale Serve active: https://%s -> %s (tailnet only)\n\n", host, proxyTarget)

	// Step [5/6]: Enable Mobile Console Gateway in config.yaml & restart daemon
	fmt.Println("[5/6] Enabling Mobile Console Gateway & verifying daemon listener...")
	cfg.Enabled = true
	cfg.ListenAddr = listenAddr
	cfg.AllowedHosts = []string{host}
	if strings.TrimSpace(*privacy) != "" {
		cfg.PrivacyMode = mobile.NormalizePrivacyMode(*privacy)
	}
	if err := mobile.ValidateConfig(cfg); err != nil {
		fatalf("hq mobile setup: invalid mobile config: %v", err)
	}
	if err := mobile.SaveConfig(vaultDir, cfg); err != nil {
		fatalf("hq mobile setup: save config: %v", err)
	}
	restarted, restartNote := restartDaemonForMobile(vaultDir)
	if restarted {
		fmt.Printf("  [OK]  %s\n", restartNote)
	} else if restartNote != "" {
		fmt.Printf("  [WARN] %s\n", restartNote)
	}
	if waitForTCPListen(listenAddr, 5*time.Second) {
		fmt.Printf("  [OK]  Mobile Console Gateway listening on http://%s\n\n", listenAddr)
	} else {
		fmt.Printf("  [GAP] Gateway is enabled in config.yaml, but nothing is listening on %s yet.\n", listenAddr)
		fmt.Println("        Start or restart the daemon (`hq daemon install` or `hq daemon`) before opening the link on your phone.")
		fmt.Println()
	}

	if *noPair {
		fmt.Printf("Setup complete! Pair a phone anytime with:\n  hq mobile pair --name=%q\n", *deviceName)
		return
	}

	// Step [6/6]: Wait for phone on tailnet, mint QR code, and watch pairing complete
	fmt.Println("[6/6] Checking phone tailnet connectivity & Passkey pairing...")
	ts = mobile.ProbeTailscaleStatus(context.Background())
	if !*skipPhoneWait && len(ts.MobilePeers) == 0 {
		fmt.Println("  [GAP] No phone (iOS / Android) is connected to your tailnet yet.")
		fmt.Println("        Because *.ts.net is private (not on the public internet), your phone must join")
		fmt.Println("        your tailnet BEFORE scanning the QR code or the browser will show ERR_NAME_NOT_RESOLVED.")
		fmt.Println()
		fmt.Println("  On your phone:")
		fmt.Println("    1. Install the Tailscale app (iOS App Store or Google Play).")
		if ts.LoginName != "" {
			fmt.Printf("    2. Sign in with the SAME account (%s) and toggle Connected ON.\n", ts.LoginName)
		} else {
			fmt.Println("    2. Sign in with the SAME Tailscale account as this computer and toggle Connected ON.")
		}
		fmt.Println()
		fmt.Println("  Waiting for your phone to appear on your tailnet... (auto-checks every 2s, or press Enter to show QR now)")
		enterCh := make(chan struct{}, 1)
		go func() {
			_, _ = reader.ReadString('\n')
			select {
			case enterCh <- struct{}{}:
			default:
			}
		}()
		ticker := time.NewTicker(2 * time.Second)
	waitPhone:
		for {
			select {
			case <-enterCh:
				fmt.Println("  Continuing to QR code now...")
				break waitPhone
			case <-ticker.C:
				cur := mobile.ProbeTailscaleStatus(context.Background())
				if len(cur.MobilePeers) > 0 {
					p := cur.MobilePeers[0]
					fmt.Printf("  [OK]  Detected phone on tailnet: %s (%s)\n", p.HostName, p.OS)
					break waitPhone
				}
			}
		}
		ticker.Stop()
		fmt.Println()
	} else if len(ts.MobilePeers) > 0 {
		p := ts.MobilePeers[0]
		state := "offline"
		if p.Online {
			state = "online"
		}
		fmt.Printf("  [OK]  Phone detected on tailnet: %s (%s, %s)\n\n", p.HostName, p.OS, state)
	}

	beforeDevs, _ := mobile.ListDeviceSummaries(vaultDir, time.Now().UTC())
	knownIDs := make(map[string]bool, len(beforeDevs))
	for _, d := range beforeDevs {
		knownIDs[d.ID] = true
	}

	rawTok, ticket, err := mobile.CreatePairingTicket(vaultDir, *deviceName, time.Now().UTC())
	if err != nil {
		fatalf("hq mobile setup: create pairing ticket: %v", err)
	}
	pairURL := fmt.Sprintf("https://%s/mobile/pair#t=%s", host, rawTok)
	fmt.Printf("Scan this QR code with your phone camera (expires %s, single-use):\n\n", ticket.ExpiresAt)
	if qr, qErr := mobile.RenderTerminalQR(pairURL); qErr == nil {
		fmt.Print(qr)
		fmt.Println()
	}
	fmt.Printf("Pairing URL:\n  %s\n\n", pairURL)
	fmt.Println("On your phone: open the link, tap Pair with Passkey (Face ID / Touch ID).")
	fmt.Println("Tip: Once paired, tap Share -> Add to Home Screen (iOS Safari/Chrome or Android Chrome) for the full-screen app.")

	if *noWaitPair {
		return
	}

	fmt.Println("\nWaiting for Passkey registration to complete... (Ctrl+C to exit; ticket remains valid for 5 minutes)")
	expTime, err := time.Parse(time.RFC3339, ticket.ExpiresAt)
	if err != nil {
		expTime = time.Now().UTC().Add(5 * time.Minute)
	}
	poll := time.NewTicker(1500 * time.Millisecond)
	defer poll.Stop()
	for range poll.C {
		curDevs, _ := mobile.ListDeviceSummaries(vaultDir, time.Now().UTC())
		for _, d := range curDevs {
			if !knownIDs[d.ID] {
				fmt.Printf("\n[DONE] Paired %q (%s)!\n", d.Name, d.ID)
				fmt.Printf("       Console URL: https://%s/\n", host)
				fmt.Println("       Manage or revoke anytime via `hq mobile devices`, `hq mobile revoke`, or Desktop Console -> Ops.")
				return
			}
		}
		if time.Now().UTC().After(expTime) {
			fmt.Println("\nPairing ticket expired (5m). Re-run `hq mobile pair --name=\"My Phone\"` for a fresh QR code.")
			return
		}
	}
}

func waitForEnter(r *bufio.Reader, prompt string) bool {
	fmt.Print(prompt)
	_, err := r.ReadString('\n')
	return err == nil
}

func indentBlock(s, prefix string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

func runTailscaleInteractive(bin string, args ...string) error {
	cmd := exec.Command(bin, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil && runtime.GOOS == "linux" {
		sudoArgs := append([]string{bin}, args...)
		scmd := exec.Command("sudo", sudoArgs...)
		scmd.Stdin = os.Stdin
		scmd.Stdout = os.Stdout
		scmd.Stderr = os.Stderr
		return scmd.Run()
	}
	return nil
}

func runTailscaleServeBG(bin, target string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "serve", "--bg", "--https=443", target).CombinedOutput()
	outStr := strings.TrimSpace(string(out))
	if err == nil {
		return outStr, nil
	}
	low := strings.ToLower(outStr)
	needsRoot := strings.Contains(low, "access denied") || strings.Contains(low, "permission denied") || strings.Contains(low, "must be root") || strings.Contains(low, "operator")
	if runtime.GOOS == "linux" && needsRoot {
		fmt.Println("  Tailscale Serve requires elevated permission on Linux; invoking `sudo tailscale serve`...")
		scmd := exec.Command("sudo", bin, "serve", "--bg", "--https=443", target)
		scmd.Stdin = os.Stdin
		scmd.Stdout = os.Stdout
		scmd.Stderr = os.Stderr
		sErr := scmd.Run()
		return "", sErr
	}
	return outStr, err
}

func restartDaemonForMobile(vaultDir string) (bool, string) {
	dInfo := kernel.GetDaemonInfo(vaultDir)
	if dInfo.ServiceInstalled {
		switch runtime.GOOS {
		case "linux":
			if os.Getenv("HQ_SKIP_SYSTEMCTL") != "1" {
				if out, err := exec.Command("systemctl", "--user", "restart", "agy-hq.service").CombinedOutput(); err == nil {
					return true, "Restarted agy-hq.service (systemd user daemon)"
				} else {
					return false, fmt.Sprintf("systemctl --user restart agy-hq.service failed: %v (%s)", err, strings.TrimSpace(string(out)))
				}
			}
		case "darwin":
			if os.Getenv("HQ_SKIP_LAUNCHCTL") != "1" {
				target := fmt.Sprintf("gui/%d/com.antigravity.agy-hq", os.Getuid())
				if out, err := exec.Command("launchctl", "kickstart", "-k", target).CombinedOutput(); err == nil {
					return true, "Restarted com.antigravity.agy-hq (launchd user agent)"
				} else {
					return false, fmt.Sprintf("launchctl kickstart failed: %v (%s)", err, strings.TrimSpace(string(out)))
				}
			}
		}
	}
	if dInfo.Running {
		return false, "Background hq daemon is running unmanaged; restart `hq daemon` so it binds the Mobile Console listener"
	}
	return false, "hq daemon is not installed/running yet; run `hq daemon install` to start it persistently"
}

func waitForTCPListen(addr string, maxWait time.Duration) bool {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}

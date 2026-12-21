# Mobile Console Setup & Operator Guide (`hq mobile setup`)

Access your `agy-hq` Live Console from your iPhone or Android phone—triage **Needs Me**, read prepared briefs, and approve outbound actions with **Face ID / Touch ID Passkeys**—without opening a single public internet port.

> **100% Opt-In, Zero Default Overhead:** Mobile Console Access is **disabled by default**. If you never run `hq mobile setup`, `agy-hq` opens no mobile listener, runs no Tailscale probes, and adds zero background work.

---

## 1. How It Works (30-Second Overview)

```text
  Your Phone (Tailscale App ON)
        │  Private encrypted WireGuard tunnel (Tailnet only — never public internet)
        ▼
  https://<your-box>.<tailnet>.ts.net  (Tailscale Serve HTTPS :443)
        │  Loopback proxy only
        ▼
  http://127.0.0.1:4244  (agy-hq Mobile Console Gateway)
        │  WebAuthn Passkey (Face ID / Touch ID) + __Host- cookie + 4-gate CSRF
        ▼
  Mobile PWA Console  (Needs Me · Work · Memory · Tokens · Ops)
```

Because `*.ts.net` is a **private DNS name** that exists only inside your personal Tailscale network (tailnet), **both your computer and your phone must be signed into the same Tailscale account** before your phone can open the link.

---

## 2. Quickstart: 1-Command Guided Setup (`hq mobile setup`)

Open a **regular host terminal** on the Mac or Linux machine running `agy-hq` (not an Antigravity agent chat—`hq mobile` is intentionally host-terminal-only under [RFC-0043 `MC-6`](../design/0043-mobile-console-access.md)) and run:

```sh
hq mobile setup
```

`hq mobile setup` is **idempotent and resumable**. If you pause at any step, re-running `hq mobile setup` picks up right where you left off.

### What `hq mobile setup` Checks & Guides You Through

| Step | What It Probes | If There Is a Gap |
| :--- | :--- | :--- |
| **1. Tailscale CLI** | Checks whether `tailscale` is on `PATH` | Prints the exact 1-line install command for macOS or Linux and exits cleanly so you can install and re-run |
| **2. Tailscale Login** | Reads `tailscale status --json` and auto-detects your `*.ts.net` FQDN | Runs `tailscale up` (or prompts you to connect in Tailscale.app on macOS) and re-checks |
| **3. MagicDNS & HTTPS Certs** | Verifies `MagicDNSEnabled` and `CertDomains` (needed for Passkeys) | Prints `https://login.tailscale.com/admin/dns`, names the exact missing toggle(s), and re-checks on Enter |
| **4. Private Tailscale Serve** | Verifies `https://<host>:443 -> http://127.0.0.1:4244` (tailnet-only, never Funnel) | Runs `tailscale serve --bg --https=443 http://127.0.0.1:4244` automatically (and shows Tailscale's one-time Serve approval link if needed) |
| **5. Enable Gateway & Daemon** | Saves `mobile.enabled: true` + `allowed_hosts` in `config.yaml`, restarts `hq daemon`, and dials `127.0.0.1:4244` | Restarts `agy-hq.service` / `com.antigravity.agy-hq` automatically and verifies `:4244` is accepting connections |
| **6. Phone Ready & Passkey QR** | Checks whether any iOS/Android peer is on your tailnet **before** minting the 5-minute QR code | Pauses with phone install instructions and polls every 2s until your phone connects, then prints the QR code and confirms once Face ID / Touch ID pairing completes |

---

## 3. Pairing Your Phone & Installing the Home Screen App (PWA)

1. **Connect Tailscale on your phone** (when prompted at Step 6, or anytime before scanning):
   - Install **Tailscale** from the iOS App Store or Google Play.
   - Sign in with the **same account** shown by `hq mobile setup` and toggle **Connected = ON** (accept the OS VPN profile prompt).
2. **Scan the QR code** printed in your terminal using your phone's camera.
3. **Register your Passkey:** Tap **Pair with Passkey** and confirm with Face ID, Touch ID, or device biometrics.
4. **Install as a standalone app (recommended):**
   - **iOS (Safari or Chrome):** Tap the **Share** button → **Add to Home Screen** → **Add**.
   - **Android (Chrome):** Tap the **`⋮`** menu → **Install app** (or **Add to Home screen**).

To pair an additional phone or tablet later, run:

```sh
hq mobile pair --name="My iPad"
```

---

## 4. Managing Devices, Revoking a Lost Phone & Turning Off

### Inspect or Revoke Paired Devices

From a host terminal:

```sh
hq mobile status                # Show gateway config, allowed host, TTLs, and paired count
hq mobile devices               # List paired device IDs, names, last-seen, and expiry
hq mobile revoke <device-id>    # Immediately revoke one lost/old phone
hq mobile revoke --all          # Revoke ALL phones and rotate the mobile CSRF secret
```

You can also view paired devices and click **Revoke All** anytime from the Desktop Console (**Ops → Paired Mobile Devices**).

### Turn Mobile Access Completely Off

```sh
hq mobile disable
tailscale serve reset
```

Then restart `hq daemon` (`systemctl --user restart agy-hq.service` on Linux, or `launchctl kickstart -k gui/$(id -u)/com.antigravity.agy-hq` on macOS). Once disabled, `127.0.0.1:4244` stops listening completely.

---

## 5. What Works on Mobile vs. Desktop-Only

| Capability | Mobile Console (`:4244`) | Desktop Console (`:4242`) |
| :--- | :--- | :--- |
| Triage **Needs Me**, read briefs, dismiss/snooze/archive | Yes | Yes |
| Approve daily outbound actions (`messaging`, `pr_merge`, `voice_call`, etc.) | **Yes — requires live Passkey (Face ID / Touch ID) signature per approval** | Yes (1-click) |
| High-risk system mutations (`rsi_apply`, `release_publish`) | Blocked by default (`Approve on Desktop`) | Yes |
| Private Vault paths, `$HOME`, household profile fields | Stripped / never sent over wire | Localhost-only |
| `hq mobile setup / enable / pair / revoke` | Blocked inside all LLM sessions (`MC-6`) | Host terminal only |

Sessions last up to **30 days** (`7 days` sliding idle expiry) and are stored as hashed tokens inside `<vault>/private/mobile/devices.json` (`0600`).

---

## 6. Troubleshooting

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| **`ERR_NAME_NOT_RESOLVED`** (`*.ts.net` server IP could not be found) on phone | Phone is not connected to your Tailnet, is signed into a different Tailscale account, or is bypassing MagicDNS with custom DoH | Open the **Tailscale** app on your phone → verify **Connected = ON** with the same account as your computer → confirm your computer appears in the device list → verify **Use Tailscale DNS** is ON (and disable custom Secure DNS / DoH overrides in browser settings if enabled) |
| **TLS / Certificate error** or Passkey prompt does not appear | **HTTPS Certificates** or **MagicDNS** is disabled in Tailscale Admin | Open `https://login.tailscale.com/admin/dns`, enable both **MagicDNS** and **HTTPS Certificates**, then re-run `hq mobile setup` |
| **Pairing ticket expired or burned** | Pairing links expire after **5 minutes**, are single-use, and burn after **3 failed attempts** | Run `hq mobile pair --name="My Phone"` in your host terminal and scan the fresh QR code |
| **`hq mobile ... refused (MC-6)`** | Command was invoked from an Antigravity agent chat or non-interactive shell | Run `hq mobile ...` directly in your regular OS terminal or IDE integrated terminal tab |
| **Page asks to sign in (`401`) on a previously paired phone** | Opened in a different browser or Home Screen PWA (iOS isolates Safari, Chrome, and Home Screen cookies), or cookies were cleared | Tap **Sign in with Passkey (Face ID / Touch ID)** directly on that page—no need to re-scan a QR code. Only run `hq mobile pair` again if the device was revoked or past its 30-day lifetime |
| **`403 Forbidden` with Tailscale Funnel header** | Tailscale Funnel (public internet) was enabled on this node | Disable Funnel (`tailscale funnel off`) and use private `tailscale serve` only (`hq mobile setup`) |
| **Gateway enabled, but connection refused on `:4244`** | `hq daemon` wasn't restarted after enabling mobile access | Re-run `hq mobile setup` (or restart `hq daemon` manually) |

---

## 7. Advanced Options (Optional)

- **Strict PII Redaction Mode:** Redact email/chat addresses and sensitive preview bodies on the wire (also enforced automatically if Cloudflare proxy headers are ever present):
  ```sh
  hq mobile setup --privacy=strict_redacted
  ```
- **Customize Desktop-Only Approval Categories:** Edit `mobile.desktop_only_categories` in `<vault>/config.yaml` (default: `["rsi_apply", "release_publish"]`).
- **LAN mTLS (No Tailscale):** Advanced self-hosted setups can bind a LAN interface with mutual TLS via `hq mobile enable --listen=0.0.0.0:4244 --host=hq.home.arpa --tls-cert=... --tls-key=... --tls-client-ca=...`. See [RFC-0043](../design/0043-mobile-console-access.md) for the full security architecture.

# RFC-0043: Secure Mobile Live Console Access — Tailscale Serve Gateway, Pure-Go Passkey Signing & Standalone PWA

- **Status:** Implemented (Decisions Locked on 2026-12-20; Phases 2A–2D Implemented & Verified via `CUJ-70`/`CUJ-71`)
- **Created:** 2026-12-19
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 35 — Mobile Live Console Access: Transport Topologies, Zero-Trust Threat Model, Pure-Go WebAuthn Signing, PII Wire Projection & Responsive PWA UX](../research/35_mobile_console_access_transport_and_security_audit.md)
- **Builds On:** [RFC-0003](0003-approval-bound-execution.md), [RFC-0017b](0017b-provenance-taint-and-offer-gateway.md), [RFC-0038](0038-live-radar-extensible-signals-and-work-ahead.md), [RFC-0039](0039-needs-me-redesign.md), [RFC-0040](0040-needs-me-dynamic-actions-and-routing.md)

---

## 1. One-Page TL;DR

Since [RFC-0038](0038-live-radar-extensible-signals-and-work-ahead.md)–[RFC-0040](0040-needs-me-dynamic-actions-and-routing.md) redesigned the `agy-hq` Live Console around `Needs Me` (`SIGN` / `DECIDE` / `LATER`) and retired static HTML snapshots (`hq_console_live.html`), the Console has been **trapped inside Antigravity Desktop**. You cannot open it on your phone over Wi-Fi or 5G to clear obligations, sign an urgent SHA-256 outbound draft with Face ID, route a thread with a short note, or check task/token health while away from your desk.

**What RFC-0043 proposes (100% pure Go `stdlib`, `0` external dependencies, `0` LLM tokens):**

| Pillar | Design Choice | Security & UX Win |
|---|---|---|
| **1. Isolated Mobile Gateway (`127.0.0.1:4244`) + Tailscale Serve** | Keep Desktop `:4242` & `c.sock` `100%` untouched (`VC-10` fail-closed). Add an opt-in loopback gateway on `127.0.0.1:4244` (`mobile.enabled: false` default) fronted by **Tailscale Serve** (`https://<node>.<tailnet>.ts.net`), with opt-in LAN mTLS and Cloudflare Access support. | Works across Wi-Fi & 5G with `0` open router ports, publicly trusted TLS certs, and E2E WireGuard privacy. Explicitly blocks public `Tailscale-Funnel-Request` (`403`). |
| **2. Host-TTY QR Pairing & `__Host-hq_mobile` Session** | Pair a phone once from a physical workstation terminal (`hq mobile pair` → 5-minute single-use 256-bit QR URL → WebAuthn Passkey enrollment). Issue a revocable `__Host-hq_mobile` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`) + per-session HMAC `X-HQ-CSRF-Token` (plus 1-tap Passkey re-login across isolated iOS Safari/Chrome/Home Screen PWA cookie jars). | Survives iOS/Android Home Screen PWA restarts and external app links; defeats `Tailscale-User-Login` loopback header spoofing, CSRF, and DNS rebinding; `hq mobile` is blocked across all LLM sessions. |
| **3. Pure-Go WebAuthn (`ES256`) Hardware Signing for `SIGN`** | Tapping **Approve** on mobile requires a live **Passkey assertion** (`Face ID` / `Touch ID`, `UP+UV` verified via stdlib `crypto/ecdsa` + `crypto/ecdh`) over a 30s single-use challenge bound to `(deviceID, proposalID, exact64HexSHA256)`. | Even an unlocked phone tab or stolen cookie cannot execute an outbound proposal without live biometric confirmation. `rsi_apply` and `release_publish` stay `desktop_only` by default. |
| **4. Mobile PII Redaction & Taint Parity** | Strip workstation filesystem paths (`VaultDir`, `$HOME`, `WorkDir`) on `:4244`, require tap-to-reveal on `RiskFlags` previews, auto-clamp third-party tunnels (`Cf-*` headers) to `strict_redacted`, and emit `Cache-Control: no-store, private` (zero offline Vault cache). | Preserves `<iframe sandbox="">` briefs, `SIGN` Ring-0-above-divider isolation (`RT-9`), and `RT-1` human-note routing while preventing path leaks and offline cache forensics. |
| **5. Responsive Standalone PWA (`375px–430px`)** | Add `/manifest.webmanifest`, `viewport-fit=cover`, thumb-zone bottom tab bar, `44px` tap targets, `16px` inputs (no iOS zoom), bottom-sheet `.hq-popover` (preserving `M16` poll-pinning), `IDE Online/Offline` pill, and `ETag` `304` `15s` adaptive polling. | Native-feeling full-screen Home Screen app on iOS Safari and Android Chrome; `0`-token `SIGN` / `Snooze` / `Mute` / `Done` keep working even when the desktop IDE is closed. |

### Concrete Before / After

- **One-Time Setup (30 seconds at workstation):**
  ```sh
  tailscale serve --bg --https=443 http://127.0.0.1:4244
  hq mobile enable --host=workstation.tailnet-example.ts.net
  hq mobile pair --name="Owner iPhone"
  # Prints terminal QR code (5m single-use 256-bit ticket). Scan on phone -> Face ID enrolls Passkey -> Add to Home Screen.
  ```
- **Before (Away from Desk on 5G):** `inbox-triage` stages a time-sensitive vendor reply (`prop-901`) and `pulse` flags an overdue wait. Unless a chat bridge is configured, you cannot see the `Needs Me` queue, inspect the brief, or sign `prop-901` until you open your laptop.
- **After (Away from Desk on 5G):** You tap the **HQ Console** icon on your phone's Home Screen. `Needs Me (2)` opens full-screen above the fold. You expand the sandboxed brief, review the Ring-0 message preview and `sha a1b2c3d4..`, tap **`✓ Approve` → `Confirm with Passkey`**, glance at Face ID (`< 1s`), and `hq daemon` executes `prop-901` deterministically in `0` LLM tokens — even if Antigravity Desktop IDE is closed.

---

## 2. Goals, Non-Goals & Ring-0 Invariants

### 2.1 Goals & Non-Goals

- **Goals:** (1) Expose the live 5-tab Console securely to paired mobile devices over private HTTPS; (2) enforce cryptographic human-presence parity with Desktop/CLI via pure-Go WebAuthn Passkeys; (3) preserve every taint (`NI-1`–`NI-5`, `PR-2b`, `RT-1`–`RT-9`) and Two-Layer Vault PII boundary; (4) deliver a fast, thumb-friendly standalone PWA on iOS Safari and Android Chrome.
- **Non-Goals:** (1) Exposing `:4242` or `:4244` to the unauthenticated public internet (`tailscale funnel`, `*.trycloudflare.com`); (2) building a native Swift/Kotlin App Store wrapper; (3) caching private Vault data offline in Service Workers or `IndexedDB`; (4) adding any external Go module dependency (`go.mod` stays `0`-dep per Gate `H4-A`).

### 2.2 Security Invariants (`MC-1`–`MC-8`)

| ID | Invariant |
|---|---|
| **`MC-1` `:4242` `VC-10` Non-Regression** | Desktop `127.0.0.1:4242`, `c.sock`, and `agy-hq-console` (`sidecar.go` / `main.mjs`, Gate `H5-D`) remain unchanged: `:4242` still rejects non-loopback `Host` and all proxy headers with `403`, and internal daemon routes (`POST /api/events`, `POST /api/channels/*`) are never mounted on `:4244`. |
| **`MC-2` Fail-Closed Transport & Funnel Block** | `:4244` is off by default (`mobile.enabled: false`), refuses plaintext non-loopback binds (non-loopback requires explicit mTLS client-CA flags), requires `>= 1` exact FQDN in `mobile.allowed_hosts` (no wildcards), and rejects `Tailscale-Funnel-Request` and `*.trycloudflare.com` with `403`. |
| **`MC-3` Never Trust Loopback Headers Alone** | `Tailscale-User-Login` and `Cf-Access-Jwt-Assertion` are optional `AND` corroborators, never `OR` bypasses. Every non-bootstrap `:4244` request requires a valid `__Host-hq_mobile` cookie backed by a SHA-256 session hash in `<vault>/private/mobile/devices.json` (`0600`, leaf `RankMobile = 79`). |
| **`MC-4` Four-Gate Mobile CSRF** | Every `POST` on `:4244` requires: (1) `__Host-hq_mobile` (`Secure; HttpOnly; SameSite=Lax; Path=/`), (2) exact allowlisted `Host` + `Origin: https://<host>` + `Sec-Fetch-Site: same-origin`, (3) `Content-Type: application/json` (form-encoded `POST`s return `415`), and (4) constant-time `X-HQ-CSRF-Token == HMAC-SHA256(csrfSecret, sessionHash)`. |
| **`MC-5` Hardware Passkey `SIGN` Proof** | Mobile `/api/approve` (and `approve_proposal` in `/api/prepared/act` / `/api/outbox/act`) requires a verified WebAuthn `ES256` assertion (`UP=1`, `UV=1`, monotonic `signCount`) over a single-use 30s challenge bound to `(deviceID, proposalID, exact64HexSHA256)`. `rsi_apply` and `release_publish` default to `desktop_only`. |
| **`MC-6` Zero Agent Self-Pairing** | `<vault>/private/mobile/` is added to `protectedPrivateSubs`, `devices.json` is added to `lockRankedVaultJSONFiles` (`H5-C`), and `hq mobile` enforces host-TTY-only checks (`!HasAgentSessionEnv()`, `ResolveConversationID() == ""`, `isInteractiveTTY()`, `denyIfCallerTainted`) plus unconditional `PreToolUse` shell denial. |
| **`MC-7` Wire Redaction & Zero Offline Cache** | `:4244` projects state through `SanitizeStateForMobile` (stripping `VaultDir` and host `$HOME` paths; masking `RiskFlags` previews behind tap-to-reveal; auto-enforcing `strict_redacted` when `Cf-*` headers are present) and sets `Cache-Control: no-store, private` on all HTML/API responses. |
| **`MC-8` Taint Containment Parity** | Mobile uses the identical server-rendered `needs_me.partial.html`, `<iframe sandbox="">` `BriefCSP` briefs, `<iframe sandbox="allow-scripts">` Living Spaces, `RT-9` `SIGN` divider, and `RT-1` human-typed `popover_note` forwarding as Desktop. |

---

## 3. Architecture & Transport Design

```mermaid
flowchart LR
    subgraph Phone["Paired Phone (iOS Safari / Android Chrome Standalone PWA)"]
        PWA["HQ Console PWA\n• __Host-hq_mobile (Strict/HttpOnly)\n• Session-HMAC X-HQ-CSRF-Token\n• WebAuthn Passkey (Face ID / Touch ID)"]
    end

    subgraph Transport["Encrypted Private Transport (Layer 1)"]
        TS["Tailscale Serve (Default)\nWireGuard Mesh + *.ts.net TLS\n(Funnel Explicitly Blocked)"]
        ALT["Optional Secondary:\n• LAN TLS 1.3 + mTLS Client CA\n• Cloudflare Access JWT (strict_redacted)"]
    end

    subgraph Host["Workstation — hq daemon (Pure Go stdlib)"]
        MG["Mobile Gateway (127.0.0.1:4244)\n• Host/Origin allowlist + 4-gate CSRF\n• WebAuthn ES256 verifier (UP+UV)\n• SanitizeStateForMobile + ETag 304\n• Owner routes ONLY (no daemon IPC)"]
        DK["Desktop Listener (127.0.0.1:4242 + c.sock)\n• VC-10 untouched (blocks proxy headers)\n• Cookieless desktop sidecar + daemon IPC"]
        V["Private Vault (<vault>/)\n• private/mobile/devices.json (Rank 79, 0600)\n• memory/pending/ & outbox/items.jsonl"]
    end

    PWA <-->|"HTTPS (Cache-Control: no-store)"| TS
    PWA -.->|"Opt-in HTTPS"| ALT
    TS -->|"127.0.0.1:4244"| MG
    ALT -.-> MG
    MG <--> V
    DK <--> V
```

- **Why Tailscale Serve is the default:** It provides end-to-end WireGuard encryption across Wi-Fi and 5G cellular, `0` inbound WAN ports, automatic publicly trusted `*.ts.net` certificates (required for iOS standalone PWAs and WebAuthn), and zero third-party TLS inspection ([Research 35 §3](../research/35_mobile_console_access_transport_and_security_audit.md)).
- **Optional Secondary Modes:** Operators without Tailscale can either bind LAN mTLS directly (`hq daemon` / `mobile.tls_{cert,key,client_ca}`) for home Wi-Fi or place Cloudflare Tunnel + Access in front of `127.0.0.1:4244` (`mobile.require_cf_access_aud`, automatically clamping responses to `strict_redacted` so Cloudflare Edge never sees raw `Memory` facts, contacts, or `RiskFlags` payloads).

---

## 4. Pairing, Session Auth & Pure-Go Passkey Signing

### 4.1 Physical Host-TTY Pairing Ceremony (`hq mobile pair`)

1. From a workstation terminal, the owner runs `hq mobile pair --name="Owner iPhone"` (refused inside any Antigravity agent/hook environment per `MC-6`).
2. `hq` writes a single active pairing ticket (`SHA-256(256-bit token)`, `5m` TTL, burned after `3` failed attempts) into `<vault>/private/mobile/devices.json` (`0600`, `RankMobile = 79`) and renders an ASCII QR code + `https://<allowed-host>/mobile/pair#t=<base64url>` (using `#t=` URL fragment so the raw bootstrap secret is **never sent in HTTP access logs or `Referer` headers**).
3. On the phone, `/mobile/pair` reads `location.hash`, clears it via `history.replaceState`, exchanges the token over `POST /mobile/pair/begin` for a `60s` WebAuthn registration challenge, and runs `navigator.credentials.create` (`alg: -7` `ES256`, `authenticatorAttachment: "platform"`, `userVerification: "required"`).
4. `POST /mobile/pair/complete` verifies the `clientDataJSON`, `rpIdHash`, `UP+UV+AT` flags, and P-256 COSE public key (`crypto/ecdh.P256()`), stores `{deviceId, name, credentialId, pubKeyDER, signCount, sessionHash, createdAt, lastSeenAt, expiresAt}` (`30d` max TTL, `7d` idle expiry), and sets `Set-Cookie: __Host-hq_mobile=<256-bit-hex>; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=2592000`.
5. Owners inspect or revoke devices anytime via `hq mobile devices` and `hq mobile revoke <id|--all>` (and a read-only paired-device count + `Revoke All` emergency button on Desktop `:4242` `Ops`).

### 4.2 Two-Step Safari-Safe WebAuthn `SIGN` Approval Flow

To satisfy WebKit's strict synchronous user-gesture requirement on `navigator.credentials.get()` inside iOS standalone PWAs ([Research 35 §5.1](../research/35_mobile_console_access_transport_and_security_audit.md)):
1. Tapping **`✓ Approve (a1b2c3d4e5f6)`** opens the inline signing confirmation sheet (displaying `ActionType`, `Target`, `DisplayCommand`, `RiskFlags` reveal gate if present, and `SHA-256`) and immediately calls `POST /api/mobile/approve-challenge` (`{id, sha256}`) to prefetch `{challenge, rpId, credentialId}` (`30s` single-use challenge bound to `SHA-256("hq-mobile-approve-v1\x00" + deviceID + "\x00" + id + "\x00" + full64HexSHA + "\x00" + nonce)`).
2. Tapping **`Confirm with Passkey`** calls `navigator.credentials.get()` **synchronously in the click handler** (triggering Face ID / Touch ID immediately), then posts `{id, sha256, csrf_token, webauthn: {credentialId, authenticatorData, clientDataJSON, signature}}` to `POST /api/approve`.
3. Go verifies `rpIdHash`, `UP+UV` (`flags & 0x05 == 0x05`), exact challenge binding, `ecdsa.VerifyASN1`, and monotonic `signCount`, checks `mobile.desktop_only_categories` (default `["rsi_apply", "release_publish"]`), executes `approvals.ApproveFromTrustedDaemon(vaultDir, id, fullSHA)`, and logs `mobile:<deviceId>` to `<vault>/private/mobile/audit.jsonl` (`0600`).

---

## 5. PII Wire Projection & Responsive Mobile PWA UX

### 5.1 Wire Redaction (`SanitizeStateForMobile`)

- **Always scrubbed on `:4244`:** `VaultDir` (`""`), `Worktrees` / `Workspaces[].{Root, WorkDir}` (relativized to `<vault>/worktrees/<slug>` or repo basename), `Pending[].WorkDir`, and `$HOME` prefixes in `Health[].Detail`. `private/*` stays `100%` unserialized.
- **Shoulder-Surf & Third-Party Tunnel Guard:** Proposals with non-empty `RiskFlags` mask `BodyPreview` behind an explicit **"Tap to reveal PII-flagged payload"** + acknowledgment checkbox before unlocking `Confirm with Passkey`. If `mobile.privacy_mode == "strict_redacted"` or `Cf-Connecting-Ip` / `Cf-Ray` headers are detected, `Memory` facts/entities/priorities and `TodayTurns` prompts redact to counts-only summaries and `RiskFlags` proposals become `desktop_only`.

### 5.2 Responsive Mobile Layout & Standalone PWA (`console.html`)

```text
+---------------------------------------+
| agy-hq Console   (*) LIVE · IDE On  ↻ |  <- safe-area-inset-top; honest connection + IDE pill
| Needs you: 2 (1 sign · 1 decide)    ▾ |  <- collapsible 36px KPI ribbon (cards start @ ~110px)
+---------------------------------------+
| SIGN (1)            Ring-0 · exp 42m  |
| Send reply to vendor@example.com      |
| > "Confirming Thu 3pm for review."    |
| $ hq offer send --id prop-901         |
| - - External context (unverified) - - |
| Why now: listed as security reviewer. |
| [ ✓ Approve (a1b2c3) ] [ ✕ Reject ▾ ] |  <- 44px min-height 2-col thumb targets -> Passkey sheet
+---------------------------------------+
| DECIDE (1) · EXTERNAL · 12m ago       |
| Launch date change on auth rollout    |
| [ Forward -> auth-refactor ] [Snooze] |  <- opens fixed bottom-sheet popover (16px textarea)
+---------------------------------------+
|  Needs(2!)  Work(8)  Mem   Tok   Ops  |  <- fixed bottom thumb bar + safe-area-inset-bottom
+---------------------------------------+
```

1. **Zero iOS Auto-Zoom & `44px` Touch Targets:** Set `16px` font-size on mobile inputs/textareas/selects and `min-height: 44px` on all coarse-pointer buttons, summaries, and split carets.
2. **Bottom-Sheet Popovers Preserving `M16` Poll Pinning:** Style `.hq-popover` as a fixed bottom sheet (`max-height: 82dvh`, `1fr` single-column rows) on `<= 640px` viewports while keeping the node inside `.card` so `card.querySelector('.hq-popover')` continues blocking poll overwrites while typing.
3. **Standalone `conversation://` & Headless `IDE Offline` Handling:** Expose `ideReachable` on `/api/state`. When `window.parent === window`, intercept `conversation://` links (copy ID or open `mobile.remote_control_url` if configured) and gracefully disable LS-dependent actions (`Open thread`, `Forward to task`) when `!ideReachable`, while keeping all `0`-token Go actions (`SIGN`, `Reject`, `Snooze`, `Mute`, `Done`, `Memory`, `Ops`) fully live.
4. **Adaptive `ETag` `304` Polling & Zero-Data PWA Shell:** Return `304 Not Modified` when `If-None-Match` matches `vaultStateFingerprint`; poll every `15s` in mobile foreground (`0` when hidden, instant refresh on `visibilitychange`/`pageshow`); transition `.live-pill` honestly (`LIVE` → `RECONNECTING…` → `OFFLINE` / `SESSION EXPIRED`); serve `/manifest.webmanifest` + obsidian icons (`viewport-fit=cover`) with **zero** Service Worker caching of HTML/JSON.

---

## 6. File Placement (`H5-F`), Phased Plan & Review Questions

### 6.1 `H5-F` Monolith Ceilings & Acyclic Layout

To stay well below `internal/ci/slop.go` ceilings (`webui.go`: `1,026 / 1,115` LOC; `main.go`: `~595 / 615` LOC):
- **New `internal/mobile/` leaf package:** `config.go` (`mobile.*` `yamlmini` parser), `devices.go` (`private/mobile/devices.json` under `RankMobile = 79` + `audit.jsonl`), `webauthn.go` (`~150` LOC pure-stdlib `ES256` create/get verifier), `pair.go` (terminal QR + `#t=` fragment bootstrap).
- **New `internal/webui/mobile_gateway.go` & `mobile_sanitize.go`:** `:4244` route allowlist wrapper, 4-gate CSRF + `__Host-hq_mobile` middleware, `ETag` `304` support, `/manifest.webmanifest` + icon handlers, and `SanitizeStateForMobile` (`<= +10` LOC in `webui.go`).
- **New `cmd/hq/mobile_cli.go`:** Host-TTY-only `hq mobile <enable|disable|status|pair|devices|revoke>` (`+2` LOC dispatch in `main.go`, listener hook in `ops_cli.go`, `"mobile"` in `protectedPrivateSubs` + `propose_guards.go`).

### 6.2 Phased Implementation Plan (Post-Approval)

- **Phase 2A (Ring-0 Mobile Package & Guards):** `internal/mobile/{config,devices,webauthn,pair}.go`, `RankMobile = 79` + `lockRankedVaultJSONFiles`, `"mobile"` in `protectedPrivateSubs` + `PreToolUse` `hq mobile` block, and unit tests (WebAuthn P-256 vectors, cloned-counter rejection, host-TTY enforcement).
- **Phase 2B (`:4244` Mobile Gateway, Redaction & CLI):** `internal/webui/{mobile_gateway,mobile_sanitize}.go`, `cmd/hq/mobile_cli.go`, `hq daemon` `:4244` lifecycle + `hq doctor` Tailscale/Funnel safety check, `ETag` `304`, and `:4242` `VC-10` non-regression tests.
- **Phase 2C (Responsive Mobile UX & Standalone PWA):** `console.html` & `needs_me.partial.html` mobile CSS/JS (bottom tab bar, `44px` targets, `16px` inputs, bottom-sheet `.hq-popover`, Passkey `SIGN` sheet, `RiskFlags` tap-to-reveal, `IDE Online/Offline` + `conversation://` fallback, `/manifest.webmanifest`).
- **Phase 2D (End-to-End Acceptance — `CUJ-70` & `CUJ-71`):**
  - `CUJ-70` (*Mobile Pairing, CSRF/Funnel Hardening & Passkey `SIGN` Execution*): QR pairing → `__Host-hq_mobile` + CSRF verification → `403` on `Tailscale-Funnel-Request`, spoofed `Tailscale-User-Login`, form-encoded `POST`, and internal `/api/events` → Passkey `ES256` `SIGN` approval (`403` without WebAuthn or on `desktop_only` `rsi_apply`) → instant `hq mobile revoke`.
  - `CUJ-71` (*Mobile PII Wire Redaction, Cloudflare Auto-Clamp & `ETag` `304`*): verifies zero `$HOME`/`VaultDir` bytes on `:4244`, automatic `strict_redacted` clamping on `Cf-Connecting-Ip`, and `304 Not Modified` on unchanged fingerprint.

### 6.3 Locked Decisions (`2026-12-20`)

1. **Default `desktop_only` Approval Categories:** **Locked.** `["rsi_apply", "release_publish"]` stay desktop-only by default (overrideable in `<vault>/config.yaml`), while all daily outbound categories (`messaging`, `gchat_send`, `connector_reply`, `pr_merge`, `forge_git`, `voice_call`, `workspace_*`) are approvable on mobile with Passkey `UV`.
2. **Session Lifetimes:** **Locked.** `30d` max device session TTL with `7d` sliding idle expiry (re-pair via `hq mobile pair` after expiry; zero password database).
3. **Phase 2B Transport Scope:** **Locked (Option A).** Ship **Tailscale Serve + optional LAN mTLS** in Phase 2B first (while enforcing automatic `strict_redacted` clamping on `Cf-Connecting-Ip`/`Cf-Ray` headers and `403` blocking on `Tailscale-Funnel-Request` / `*.trycloudflare.com`); defer optional `Cf-Access-Jwt-Assertion` JWKS verification to a follow-up PR.

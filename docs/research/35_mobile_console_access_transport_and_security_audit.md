# 35 — Forensic Audit: Mobile Live Console Access — Transport Topologies, Zero-Trust Threat Model, Pure-Go WebAuthn Signing, PII Wire Projection & Responsive PWA UX

> **Status:** Complete (Phase 1 Research & Primary-Source Security Audit — Feeds [RFC-0043](../design/0043-mobile-console-access.md))
> **Date:** 2026-12-19
> **Scope:** Source-level audit of `agy-hq` at `0f0ea93` (`main`, Vault schema `v15`) across `internal/webui/`, `internal/extension/sidecar.go`, `.agents/plugins/agy-hq/sidecars/agy-hq-console/`, `internal/approvals/`, `internal/needsme/`, `internal/taint/`, `internal/hooks/`, `internal/store/`, and `cmd/hq/`.
> **Privacy Note:** Purely open-source architectural audit against tracked engine code. Zero personal data, user identifiers, real tailnet/domain names, or workstation paths are included.

---

## 1. Executive Summary

[RFC-0038](../design/0038-live-radar-extensible-signals-and-work-ahead.md), [RFC-0039](../design/0039-needs-me-redesign.md), and [RFC-0040](../design/0040-needs-me-dynamic-actions-and-routing.md) transformed the `agy-hq` Console into the primary obligation and operational surface of the Personal Agent OS: a live 5-tab application (**Needs Me, Work, Memory, Tokens, Ops**) featuring unified `SIGN` / `DECIDE` / `LATER` lanes, exact 64-hex SHA-256 signing sheets with Ring-0 facts above an unverified-context divider, `<iframe sandbox="">` external briefs, and taint-safe `RT-1`–`RT-9` workstream routing.

However, **mobile users currently have zero access to the Live Console**:
1. [RFC-0038 §4.6](../design/0038-live-radar-extensible-signals-and-work-ahead.md) explicitly deferred standalone remote/mobile PWA access so its transport, authentication, and CSRF threat model could be designed cleanly without weakening Desktop Ring-0 boundaries.
2. [RFC-0039](../design/0039-needs-me-redesign.md) Call #4 (`0778ebe`) retired the legacy static snapshots (`hq_console_live.html`, `CONSOLE.md`, `{{HQ_SYNC}}`, verified by `internal/webui/console_retirement_test.go`), which previously served as the read-only mobile fallback.
3. Antigravity's mobile `/remote` webview either disables desktop process sidecars or binds sidecar iframes to `127.0.0.1:<ephemeral-port>`, while the desktop sidecar proxy (`internal/extension/sidecar.go` / `main.mjs`) is cookieless and enforces a **single-use** `?token=` query bootstrap that immediately returns `401` on any mobile browser refresh or Home Screen PWA relaunch.

This audit evaluates four candidate transport architectures, models six adversarial threat classes (`T1`–`T6`), proves that hardware-backed **WebAuthn Passkey (`ES256`) approval signing** fits in `~150` LOC of pure Go `stdlib` (`0` external dependencies, Gate `H4-A`), audits every JSON/HTML field serialized by `internal/webui/` for PII and workstation-path leaks, and catalogs seven concrete mobile UX defects in `console.html` (`3,824` LOC) and `needs_me.partial.html` (`526` LOC).

---

## 2. Primary-Source Audit: Why the Current Console Is Desktop-Only

| Layer | Primary-Source Location | Current Enforcement | Why Direct Mobile Reuse Fails |
|---|---|---|---|
| **Daemon `:4242` `VC-10` Guard** | `internal/webui/webui.go:577-581`; `internal/webui/calls.go:14-24` | Rejects any non-loopback `Host` header (`!isLoopbackHostHeader(r.Host)`) or any proxy header (`X-Forwarded-For`, `Forwarded`, `Cf-Connecting-Ip`, `Cf-Ray`, `Tailscale-User-Login`) with `HTTP 403`. | Putting Tailscale Serve, Cloudflare Tunnel, or Caddy directly in front of `:4242` trips `VC-10` `403` by design. Relaxing `:4242` would re-open accidental public-tunnel exposure and expose internal daemon endpoints. |
| **Same-Origin Loopback Check** | `internal/webui/webui.go:125-136` | `isAllowedSameOriginRequest` rejects `Sec-Fetch-Site: cross-site` and any `Origin` whose hostname is not `127.0.0.1`, `localhost`, or `::1`. | Any mobile browser request from `https://node.tailnet.ts.net` or `https://hq.example.com` carries a non-loopback `Origin` on `POST` and fails with `403 forbidden cross-origin request`. |
| **Internal Daemon Routes on `:4242`** | `internal/webui/webui.go:349-403, 423-474` | Mounts `POST /api/events`, `POST /api/channels/inbound`, `POST /api/channels/callback`, and `POST /api/channels/flush` (gated by `Authorization: Bearer <daemon_token>`). | Internal IPC ingress routes share the `:4242` `http.ServeMux`; exposing `:4242` to a remote listener unnecessarily widens the reachable attack surface of internal daemon endpoints. |
| **Desktop Sidecar Proxy (`hq sidecar console` & `main.mjs`)** | `internal/extension/sidecar.go:345-519`; `.agents/plugins/agy-hq/sidecars/agy-hq-console/main.mjs:213, 250-320` | Cookieless proxy listening on `127.0.0.1:$ANTIGRAVITY_SIDECAR_WEB_PORT` under `"sandbox": {}`. Requires `X-Sidecar-Token` header on `/api/*` and `POST`; `GET /` allows `?token=` **once per process lifetime** (`queryTokenUsed = true`). | Designed strictly for an embedded desktop iframe injected with `window.__ANTIGRAVITY_SIDECAR_CONFIG__`. A standalone mobile PWA has no parent Electron host, cannot persist `ANTIGRAVITY_SIDECAR_UI_TOKEN` across cold launches without a session cookie, and hits `401` on the second page load. |
| **Process-Global Static CSRF Token** | `internal/webui/webui.go:284, 573` | `csrfToken := store.RandomHex(16)` is generated once per `NewHandlerWithOptions` call and shared across all callers of `:4242`. | Acceptable on single-user loopback, but multi-device remote access requires **per-device session-bound** CSRF tokens (`HMAC-SHA256(secret, sessionID)`) so revoking one device invalidates its CSRF and session state atomically. |
| **Desktop Host `postMessage` Assumptions** | `internal/webui/assets/preload.js:15-70`; `console.html:611, 2126, 2745, 2779, 3274` | `toggleConversation` posts `sidecar:ui:toggleConversation` to `window.parent`; task and token views render `<a href="conversation://<uuid>">`. | In a standalone mobile browser (`window.parent === window`), `postHost` returns `false` silently and tapping `conversation://` triggers an unhandled-scheme browser error. |

---

## 3. Transport Topology Evaluation

We evaluate four candidate transports against six `agy-hq` requirements:
1. **Zero inbound WAN/router ports** (works behind residential NAT / CGNAT and when the user roams from home Wi-Fi to 5G cellular).
2. **Publicly trusted HTTPS certificate** (mandatory on iOS Safari and Android Chrome for `__Host-` `Secure` cookies, WebAuthn Passkeys, and standalone Home Screen PWA installation without untrusted-CA profile hacks).
3. **Zero-cloud-MITM payload confidentiality** (no third-party CDN edge terminating TLS and inspecting cleartext `Memory`, `Work`, or `SIGN` message previews).
4. **Pure Go `stdlib` (`0` external dependencies, CI Gate `H4-A`)** inside `bin/hq`.
5. **Preservation of `VC-10` on `:4242`** (zero weakening of the desktop loopback listener).
6. **Frictionless daily mobile UX** (instant resume from iOS/Android Home Screen icon without OAuth redirect loops breaking standalone PWA storage partitions).

### 3.1 Candidate Comparison Matrix

| Dimension | 1. Tailscale Serve (Private Tailnet HTTPS → `127.0.0.1:4244`) | 2. Tailscale Funnel (Public Internet HTTPS) | 3. Cloudflare Tunnel + Access (`cloudflared` + `Cf-Access-Jwt-Assertion`) | 4. Direct LAN HTTPS + mTLS Client Certs (`crypto/tls`) |
|---|---|---|---|---|
| **Network Reachability** | Private WireGuard mesh (`100.64.0.0/10`); seamless across home Wi-Fi & 5G cellular | Public internet (`0.0.0.0/0` via Tailscale ingress relays) | Public internet hostname gated at Cloudflare Edge | Local Wi-Fi / LAN subnet only (**dead on 5G cellular**) |
| **TLS Termination & Cert Trust** | End-to-end WireGuard + local `tailscaled` Let's Encrypt `*.ts.net` cert (natively trusted by iOS/Android) | Public `*.ts.net` cert terminated at relay/node | Terminated in **cleartext at Cloudflare Edge** before `cloudflared` hop | Custom local Root CA + `.p12` client cert (manual iOS Trust Store install) |
| **Pre-TCP Network Auth** | Yes — WireGuard node key + tailnet ACLs before TCP SYN reaches `:4244` | **None** — any internet scanner reaches HTTP handler | Cloudflare Edge Access OIDC login (`CF_Authorization`) | TLS 1.3 handshake (`RequireAndVerifyClientCert`) |
| **Zero-Cloud-MITM Privacy** | **Yes** (E2E encrypted between phone and workstation) | Yes (node TLS), but publicly reachable | **No** (Cloudflare Edge sees all cleartext HTML/JSON) | **Yes** (LAN-local TLS) |
| **iOS/Android Standalone PWA UX** | **Gold standard** — zero external IdP redirects; works seamlessly with `Add to Home Screen` & Passkeys | Works in browser, but unacceptable internet attack surface | **Fragile in iOS PWA** — expired `CF_Authorization` redirects to external OIDC IdP, breaking standalone PWA viewports & background `fetch('/api/state')` | **High friction** — custom Root CA full-trust toggle on iOS, `.p12` import, cert picker prompts, `.local` mDNS / DHCP drift |
| **Pure-Go `stdlib` Cost (`H4-A`)** | `0` external deps (`127.0.0.1:4244` HTTP gateway; optional `tailscale serve` CLI helper) | Blocked (`403` on `Tailscale-Funnel-Request`) | Pure-Go RS256/ES256 JWT verifier (`crypto/rsa`, `crypto/ecdsa`) + JWKS key pinning/fetch | Pure-Go `crypto/tls` + `crypto/x509` CA/client-cert generator |
| **Verdict** | **Primary Recommended Default** | **Explicitly Rejected & Blocked (`403`)** | **Opt-In Secondary Transport** (auto-clamped to `strict_redacted` PII mode) | **Opt-In Offline / Home-LAN Fallback** |

### 3.2 Critical Nuance: Why Transport Auth Alone Is Not Enough (`Tailscale-User-Login` Loopback Spoofing)

A well-documented vulnerability class in Tailscale Serve deployments (highlighted across 2025–2026 local-proxy advisories) occurs when a local web service listens on `127.0.0.1:<port>` and **trusts `Tailscale-User-Login: alice@example.com` as sole proof of identity**:
1. Any unprivileged process on the workstation — or any SSRF gadget in a local tool or browser — can open a TCP socket directly to `127.0.0.1:4244` and inject a forged `Tailscale-User-Login` header, completely bypassing `tailscaled`.
2. On a shared household or team tailnet without strict node-level `autogroup` ACLs, another device on the tailnet could reach the HTTPS port if tailnet membership alone granted Console access.

**Architectural Conclusion:** Transport security (Tailscale Serve WireGuard mesh, Cloudflare Access, or LAN mTLS) must act strictly as **Layer 1 (network reachability & TLS)**, while **`agy-hq` Ring-0 enforces its own mandatory Layer 2 (paired device session cookie `__Host-hq_mobile`) and Layer 3 (WebAuthn Passkey hardware signature on `SIGN` approvals)**. When `mobile.require_tailscale_user` is configured, `Tailscale-User-Login` is verified as an **additional `AND` constraint** (and rejected if `Tailscale-Funnel-Request` is present), never an `OR` bypass.

### 3.3 Why a Dedicated Mobile Gateway Listener (`127.0.0.1:4244`) Beats Modifying `:4242`

Keeping `:4242` and `c.sock` 100% untouched and binding a dedicated Mobile Gateway on `127.0.0.1:4244` (disabled by default until `hq mobile enable` / `hq mobile pair`) yields four decisive properties:
1. **`VC-10` Non-Regression:** Desktop `:4242` continues rejecting every non-loopback `Host` and every `X-Forwarded-*` / `Tailscale-*` / `Cf-*` header (`internal/webui/webui.go:578`). An accidental `tailscale funnel 4242` or `cloudflared tunnel --url http://127.0.0.1:4242` still fails closed immediately with `HTTP 403`.
2. **Cookieless Desktop vs. Cookie-Backed Mobile:** Desktop `hq sidecar console` (`internal/extension/sidecar.go`) and `main.mjs` remain 100% cookieless (`X-Sidecar-Token` header) inside Antigravity's sandboxed iframe (`H5-D` parity preserved with zero churn if untouched). Meanwhile, `:4244` serves standalone mobile browsers using `__Host-hq_mobile` (`HttpOnly; Secure; SameSite=Strict; Path=/`), surviving iOS standalone Home Screen PWA restarts cleanly.
3. **Strict Route Surface Pruning:** `:4244` mounts only owner-facing Console UI/API routes (plus `/mobile/*` auth/WebAuthn/manifest endpoints) and **never mounts** internal daemon IPC routes (`POST /api/events`, `POST /api/channels/*`, `/preload.js`).
4. **Independent Kill-Switch & Redaction Pipeline:** `hq mobile disable` (or `mobile.enabled: false`) shuts down `:4244` instantly without affecting Desktop Console or `hq daemon` heartbeats, and `:4244` applies `SanitizeStateForMobile` without stripping workstation paths from the local desktop view if desired.

---

## 4. Security, Session & CSRF Threat Model (`T1`–`T6`)

| Threat ID | Adversary / Scenario | Concrete Exploit Vector | Ring-0 Mitigation in Mobile Gateway (`:4244`) |
|---|---|---|---|
| **`T1` Public Tunnel Misconfiguration** | Operator accidentally runs `tailscale funnel` or unauthenticated `cloudflared tunnel --url` against `:4244`, or binds `0.0.0.0:4244` in cleartext. | Internet scanners reach Console login/endpoints or sniff cleartext cookies on Wi-Fi. | (1) Gateway refuses non-loopback TCP binds unless explicit mTLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`) is configured. (2) Unconditionally rejects `Tailscale-Funnel-Request` header and `*.trycloudflare.com` / wildcard `Host` headers with `403`. (3) Requires exact `Host` match against `mobile.allowed_hosts` (`>= 1` explicit FQDN required to start). |
| **`T2` Localhost Header Spoofing / SSRF** | Local process or browser SSRF connects to `127.0.0.1:4244` forging `Tailscale-User-Login`. | Bypasses proxy-header-only auth to read `Memory` or call `/api/*`. | Proxy identity headers never grant access. Every request must carry a valid 256-bit `__Host-hq_mobile` session token matching a non-revoked device in `<vault>/private/mobile/devices.json` (stored only as `SHA-256` digest). |
| **`T3` Cross-Site Request Forgery (CSRF) & DNS Rebinding** | User visits a malicious mobile web page while logged into the Mobile Console in Safari/Chrome. | Cross-site `POST`, `<form>` submission, or DNS-rebinding attack attempts to mutate tasks, mutes, routes, or approvals. | Four-layer defense: (1) `__Host-hq_mobile` (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`). (2) Exact `Host` and mandatory `Origin: https://<allowed-host>` verification + `Sec-Fetch-Site: same-origin` check on all `POST`s. (3) Per-session `X-HQ-CSRF-Token` (`HMAC-SHA256(csrfKey, sessionIDHash)`) + strict `Content-Type: application/json` enforcement (HTML form `application/x-www-form-urlencoded` / `multipart/form-data` `POST`s are rejected with `415 Unsupported Media Type` on `:4244`). (4) Hardware WebAuthn signature on `/api/approve`. |
| **`T4` Agent Session Self-Pairing or Token Theft** | A prompt-injected or unattended LLM session runs `hq mobile pair` or reads `<vault>/private/mobile/` to mint itself a session and approve its own `hq propose` command. | Breaks Ring-0 `NI-4` / human-presence approval boundary ([RFC-0017b](../design/0017b-provenance-taint-and-offer-gateway.md)). | (1) `private/mobile` (`0700`/`0600`) is added to `protectedPrivateSubs` (`internal/hooks/pre_tool.go:26`), blocking all file/grep/shell reads across `⊥..⊤`. (2) `hq mobile *` enforces the 4-part host-only gate (`denyIfCallerTainted`, `!hostpaths.HasAgentSessionEnv()`, `ResolveConversationID() == ""`, `isInteractiveTTY()`), mirroring `hq reader mint-token` (`RFC-0040 §3.3`), plus `PreToolUse` `hasBlockedHQSubcommandPair(cmdLine, "mobile", ...)` denial across all LLM sessions. |
| **`T5` Unlocked Phone / Stolen Session Cookie Attempting `SIGN`** | Attacker briefly accesses an unlocked browser tab or steals `__Host-hq_mobile` + CSRF token and posts `/api/approve`. | Executes a staged outbound email, chat message, or shell command without live biometric presence. | `/api/approve` (and any `approve_proposal` decision path) on `:4244` **refuses cookie+CSRF alone**: it requires a fresh **WebAuthn Passkey assertion** (`UP=1`, `UV=1` Face ID / Touch ID / Android Biometric) over a 30-second single-use challenge cryptographically bound to `(deviceID, proposalID, exact64HexSHA256)`. Ultra-high-blast categories (`rsi_apply`, `release_publish`) default to `desktop_only`. |
| **`T6` Lost Phone / Offline Browser Cache Forensics** | Phone is lost or shared; attacker inspects Safari/Chrome `CacheStorage`, `localStorage`, or back-button history. | Recovers cached `Memory` facts, contact emails, or outbound drafts offline. | All `:4244` HTML and `/api/*` responses emit `Cache-Control: no-store, private` and `Pragma: no-cache`. Zero Vault state is ever written to `localStorage`, `IndexedDB`, or Service Worker `CacheStorage`. `hq mobile revoke <device>` invalidates the server record immediately and triggers `Clear-Site-Data: "cache", "cookies", "storage"` on the next poll. |

---

## 5. Mobile Approval Signing: Pure-Go `stdlib` WebAuthn (`ES256`) Feasibility Proof

A key architectural question is whether `agy-hq` can enforce **hardware-biometric Passkey (`WebAuthn Level 2/3`) step-up signing** on mobile `SIGN` cards while honoring **CI Gate `H4-A` (`0` external dependencies in `go.mod`)**.

### 5.1 Why WebAuthn `ES256` Needs Zero External Dependencies (Including Zero General CBOR Library)

1. **Enrollment (`POST /mobile/pair/complete` during `hq mobile pair`):**
   - Browser calls `navigator.credentials.create({ publicKey: { rp: { id: host, name: "agy-hq Console" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" }, attestation: "none", challenge } })`.
   - With `attestation: "none"`, verifying registration requires:
     - Parsing `clientDataJSON` via Go `encoding/json` and checking `type == "webauthn.create"`, `origin == "https://" + host`, and constant-time `challenge` equality.
     - Reading `attestationObject` (or `response.authenticatorData` + `response.getPublicKey()` SPKI DER exposed natively by WebKit/Blink since Safari 16 / Chrome 108, cross-checked against `authenticatorData`):
       - `authenticatorData` has a **fixed binary header**: `rpIdHash` (`[0:32]`, `SHA-256(host)`), `flags` (`[32]`, requiring `UP` `0x01`, `UV` `0x04`, and `AT` Attested Credential Data `0x40`), `signCount` (`[33:37]`, big-endian `uint32`), `aaguid` (`[37:53]`), `credIdLen` (`[53:55]`, big-endian `uint16`, capped at `<= 256`), and `credentialId` (`[55 : 55+credIdLen]`).
       - Immediately following `credentialId` is the CTAP2 `COSE_Key` for `ES256` (`kty: 2 [EC2], alg: -7 [ES256], crv: 1 [P-256], x: 32 bytes, y: 32 bytes`) — a tiny 5-entry deterministic CBOR map decodable in `~45` LOC of bounds-checked Go (verifying `elliptic.P256().IsOnCurve(x, y)` via `crypto/ecdh.P256().NewPublicKey` in Go 1.24 stdlib, which performs rigorous NIST P-256 on-curve validation without deprecated `elliptic.IsOnCurve`!).
2. **Per-Approval Signing (`POST /api/mobile/approve-challenge` → `POST /api/approve`):**
   - **Zero CBOR exists in a WebAuthn assertion (`navigator.credentials.get`)!**
   - When the owner taps **`✓ Approve (a1b2c3d4e5f6)`** on mobile:
     - **Important iOS Safari Standalone PWA User-Gesture Rule:** WebKit drops the transient user-activation gesture if an `await fetch(...)` precedes `navigator.credentials.get()`, throwing `NotAllowedError`. To preserve 1-tap Face ID without a second confirmation button, each `SIGN` row in mobile mode embeds a pre-minted, short-lived (`60s`, refreshed on `/api/state` `200` polls) HMAC-authenticated challenge seed `data-approve-challenge` bound to `(sessionIDHash, proposalID, fullSHA256, issuedAtUnix)`, OR opens the inline signing confirmation sheet where tapping **`Sign with Passkey`** invokes `navigator.credentials.get()` **synchronously in the click handler** using the challenge already fetched when the confirm sheet opened!
     - Using the inline signing confirm sheet (which `console.html` already opens when clicking `Approve` per [RFC-0038 §4.6](../design/0038-live-radar-extensible-signals-and-work-ahead.md)):
       1. Tapping `✓ Approve` opens the inline confirm popover and fetches `POST /api/mobile/approve-challenge` (`{id, sha256}`) in `< 15 ms`, returning `{challenge, rpId, allowCredentialId}` (`30s` single-use nonce stored in memory, bound to `SHA256("hq-mobile-approve-v1\x00" + deviceID + "\x00" + proposalID + "\x00" + full64HexSHA256 + "\x00" + nonce)`).
       2. Tapping **`Confirm with Passkey`** inside the popover synchronously calls `navigator.credentials.get({ publicKey: { challenge, rpId, allowCredentials: [{ type: "public-key", id: credId }], userVerification: "required", timeout: 30000 } })` directly on the user tap gesture — `100%` Safari standalone PWA compliant!
       3. Go verifies in `~30` LOC of pure `stdlib`:
          - `len(authData) >= 37`
          - `subtle.ConstantTimeCompare(authData[0:32], sha256(rpId)) == 1`
          - `authData[32]&0x05 == 0x05` (`UP` + `UV` biometric/PIN verified)
          - `clientData.Type == "webauthn.get"`, `clientData.Origin == "https://"+rpId`, `clientData.Challenge == expectedBase64URLChallenge`
          - `digest := sha256.Sum256(append(authData, sha256(clientDataJSON)...))`
          - `ecdsa.VerifyASN1(devicePubKey, digest[:], sig)`
          - Monotonic `signCount` update (if `prevCount > 0 || newCount > 0`, require `newCount > prevCount`, flagging potential credential cloning otherwise)
       4. Upon verification, Go invokes `approvals.ApproveFromTrustedDaemon(vaultDir, id, fullSHA)` (exact 64-hex constant-time SHA-256 check + `VerifyProposalHash` + live `InspectThread` precondition) and records `mobileDeviceId` in the audit trail.

### 5.2 Blast-Radius Tiering Across Desktop vs. Mobile Console vs. Telegram Bridge

| Action Category | Desktop `:4242` / CLI `--cap` | Mobile Console (`:4244` + Passkey `UV`) | Telegram Bridge (`RFC-0037` `bca_`) | Rationale |
|---|---|---|---|---|
| **Read / Triage (`Snooze`, `Mute`, `Done`, `Reject`, `Route` note)** | CSRF | Session Cookie + Session-HMAC CSRF | 1-tap `Hold` / `Reject` | Reversible or non-outbound local triage (`0` external side effects). |
| **Daily Outbound (`messaging`, `gchat_send`, `connector_reply`, `voice_call`, `pr_merge`, `forge_git`, `workspace_*`)** | CSRF + exact 64-hex SHA | **Session + CSRF + WebAuthn Passkey (`UV`) + exact 64-hex SHA** | `channels.mobile_approvable` opt-in | Full Ring-0 signing sheet + full payload preview + hardware biometric proof of live owner intent on E2E encrypted transport. |
| **Contextual PII Flagged (`len(RiskFlags) > 0`)** | Warning badge + confirm | **Masked preview → explicit tap-to-reveal + warning checkbox → Passkey (`UV`)** *(blocked in `strict_redacted` / Cloudflare mode)* | Blocked (redacted summary cannot show raw PII safely) | Prevents shoulder-surfing and forces conscious inspection of flagged PII (`ssn_pattern`, `financial_account_number`, etc.) before hardware signing. |
| **Self-Modification & Releases (`rsi_apply`, `release_publish`)** | Allowed | **`desktop_only` by default** (renders read-only in `SIGN` with `"Approve on Desktop"` badge; configurable in `<vault>/config.yaml`) | Blocked (`desktop_only`) | Mutating Ring-3 skills/code or publishing public releases benefits from workstation diff/CI inspection by default. |

---

## 6. Forensic Taint & PII Wire-Projection Audit (`DashboardState`)

Auditing every struct serialized into `<script id="hq-bootstrap-state">` (`console.html:1338`) and `GET /api/state` (`internal/webui/webui.go:64-97, 301-310`) reveals exact boundaries between already-safe projections and workstation metadata that should be scrubbed on mobile responses:

| Field / Endpoint | Source Location | Current Wire Content | Mobile Gateway Policy (`SanitizeStateForMobile`) |
|---|---|---|---|
| `DashboardState.VaultDir` | `webui.go:65, 801` | Full absolute host path (e.g. `/home/user/Workspaces/.../local`) | **Always clear (`""`)** on `:4244`. Zero mobile UI consumer needs the host filesystem prefix. |
| `DashboardState.Worktrees` & `Workspaces[].{Root, WorkDir}` | `webui.go:78-79`; `console.html:673` | Full host directory paths to git worktrees and repositories | **Always relativize** (`<vault>/worktrees/<slug>` or `<repo>/<basename>`) so raw host `$HOME` usernames/paths never cross mobile wire. |
| `Pending[].WorkDir` & `Health[].Detail` | `approvals.go:75`; `webui.go:84, 760` | Proposal working directory and `hq doctor` check strings containing `$HOME` / socket paths | **Always scrub `$HOME` and `<vault>` prefixes** (`~/...` / `<vault>/...`). |
| `private/profile.md`, `private/watch_stage/`, `private/taint/`, `private/channels/`, `private/mobile/` | `memory_view.go:58, 266-278` | Already excluded (`ProfileFieldCount` & `ProfileSectionCount` integers only) | **Keep 100% excluded** (`0` bytes of `private/` ever serialized). |
| `Memory.{ActivePriorities, Facts, Topics, Entities}` & `TodayTurns` | `memory_view.go:79-82`; `webui.go:84, 996-997` | Active priorities, verified facts, contact emails/handles, 240-rune turn summaries | **Allowed in `standard` mode** (private E2E Tailscale Serve / LAN mTLS); **redacted to counts-only** in `strict_redacted` mode (**automatically enforced** whenever `Cf-Connecting-Ip` or `Cf-Ray` third-party TLS-termination headers are present!). |
| `Pending[].Metadata["bodyPreview" / "draftPayload"]` with `RiskFlags` | `webui.go:606-661`; `needs_me.partial.html:322-330` | Full outbound message body + `RiskFlags` warning banner | In `standard` mode: masked behind explicit tap-to-reveal on mobile when `len(RiskFlags) > 0`; in `strict_redacted` mode: omitted and clamped to `desktop_only`. |
| `GET /api/briefs/<id>` & `GET /living-spaces/<slug>` | `prepared_http.go:103-149`; `living_spaces_http.go:86-144` | Escape-by-default Markdown HTML in `<iframe sandbox="">` (`BriefCSP`) and `<iframe sandbox="allow-scripts">` (no `allow-same-origin`) | **Preserved verbatim**: `null` iframe origin cannot read `__Host-hq_mobile` (`HttpOnly`), cannot read `<meta name="hq-csrf-token">`, and cannot call `/api/*`. |
| `POST /api/needs-me/route` & `POST /api/prepared/open-thread` | `route_http.go:87-361`; `prepared_http.go:329-420` | `RT-1`–`RT-9` fixed Go route envelope (`popover_note` required for tainted → untainted) & `PR-2b` opaque `itemID` reader spawn | **Preserved verbatim**: zero attacker-chosen bytes ever enter an untainted task from a mobile tap. |

---

## 7. Responsive Mobile UX & Standalone PWA Audit (`375px–430px` Viewports)

Inspecting `internal/webui/assets/console.html` and `needs_me.partial.html` against iOS Safari (iPhone `390×844` / `375×812`) and Android Chrome (`360×800` / `412×915`) identifies seven concrete UX defects and their zero-framework fixes:

1. **iOS WebKit Auto-Zoom on `< 16px` Inputs (`console.html:188, 321`):**
   - *Defect:* `#mem-search` (`font-size: 12px`) and `.hq-popover input, select, textarea` (`font-size: 12px`) trigger iOS Safari's mandatory auto-zoom on focus, horizontally clipping `.hq-popover .pop-actions` (`Send to <task>`, `Cancel`) off-screen.
   - *Fix:* Under `@media (max-width: 640px), (pointer: coarse)`, set `font-size: 16px` on all `input, select, textarea` elements.
2. **Above-the-Fold Chrome Overload (`> 310px` Before First `SIGN` Card, `console.html:70-140, 503-590`):**
   - *Defect:* At `390px` width, `header` wraps to two rows (`~68px`), `.top-kpi-strip` (`minmax(175px, 1fr)`) renders a `2×2` grid (`~176px`), and `.tab-nav` wraps 5 pill buttons across two rows (`~74px`) — consuming `~318px` (`42%` of viewport height) before the user sees a single `SIGN` card.
   - *Fix:* On `@media (max-width: 640px)`:
     - Move `.tab-nav` to a **fixed bottom thumb-zone navigation bar** (`5` equal columns with compact SVG icons + count badges, `height: calc(54px + env(safe-area-inset-bottom))`, `backdrop-filter: blur(12px)`).
     - Collapse `#global-kpi-strip` into a single `36px` expandable status strip (`Needs you: N · Active work: W · $Cost ▾`) so the first `SIGN` or `DECIDE` card starts within the top `110px` of the screen.
3. **Sub-44pt Touch Targets & Dense Split Buttons (`console.html:335, 398-402, 412, 428`):**
   - *Defect:* `@media (pointer: coarse)` (`line 428`) sets `min-height: 36px` on only three selectors, leaving `.nm-summary-btn` (`24px`), `.win-btn`, `.mem-filter-btn`, `details > summary`, and split-button `.nm-caret` (`padding: 0 6px`) below Apple HIG's `44×44pt` target. Adjacent `Approve` and `Reject` buttons on narrow cards risk accidental taps.
   - *Fix:* Enforce `min-height: 44px; min-width: 44px` across all interactive controls under `(pointer: coarse)` and arrange `SIGN` primary/secondary buttons in a generous `2-column` full-width action row (`gap: 10px`) with inline confirmation sheet before Passkey invocation.
4. **Inline Popovers Colliding with Mobile Virtual Keyboard (`console.html:320-330, 1353, 1398`):**
   - *Defect:* `.hq-popover` renders inline inside `.card`, and `.hq-popover-row` uses a rigid `1fr 1fr` 2-column grid (`line 330`) that crushes `datetime-local` inputs on `375px` screens.
   - *Fix:* Under `@media (max-width: 640px)`, style `.hq-popover` as a fixed **bottom sheet** (`position: fixed; inset: auto 0 0 0; z-index: 60; max-height: 82dvh; overflow-y: auto; border-radius: 14px 14px 0 0; padding: 14px 16px calc(16px + env(safe-area-inset-bottom))`) with single-column `.hq-popover-row` (`grid-template-columns: 1fr`) and a tap-to-dismiss backdrop scrim — **while keeping the `.hq-popover` DOM element mounted inside its parent `card`** so [RFC-0039](../design/0039-needs-me-redesign.md) `M16`'s `card.querySelector('.hq-popover')` (`console.html:1353`) continues pinning the card against background poll replacement with zero code duplication.
5. **Broken `conversation://` Protocol & `toggleConversation` No-Ops (`console.html:611, 2126, 2745, 2779, 3274`):**
   - *Defect:* Clicking `conversation://<id>` links or `Open task` outside Antigravity Desktop either fails with an invalid-URL error or silently returns `false`. Moreover, when Antigravity Desktop IDE (`LS`) is closed while `hq daemon` runs headlessly, `open-thread` and `route` return `503`.
   - *Fix:* Expose `ideReachable: bool` on `/api/state` (fast cached LS probe already tracked by `hq daemon`) and render an honest **`IDE Online` / `IDE Offline (Daemon Active)`** chip. In standalone/mobile mode (`window.parent === window`), intercept `conversation://` and `open_task`: copy the conversation/task slug or deep-link to `mobile.remote_control_url` when configured, and disable/badge LS-only buttons (`Open thread`, `Forward to task`) with `"Requires Desktop IDE open"` when `!state.ideReachable` while keeping `0`-token Ring-0 actions (`SIGN` Passkey approve, `Reject`, `Snooze`, `Mute`, `Done`, `Memory`, `Ops`) `100%` operational even with the laptop IDE closed!
6. **Radio-Draining `5s` Full-Payload Polling & Silent Disconnects (`console.html:3784-3821`):**
   - *Defect:* Unconditional `5s` JSON polling transfers `40–120 KiB` every 5 seconds regardless of changes, and network drops leave the green `LIVE` indicator frozen.
   - *Fix:* Compute a lightweight weak `ETag` from `vaultStateFingerprint` (`internal/webui/needs_me_http.go:96`) on `GET /api/state` so unchanged polls return **`HTTP 304 Not Modified` (`0` body bytes)** in `< 1 ms`. Step mobile polling to **`15s` foreground / `0` background** (with instant `visibilitychange` + `pageshow` wakeup) and transition `.live-pill` honestly across **`LIVE` → `RECONNECTING…` → `OFFLINE` / `SESSION EXPIRED`**.
7. **Missing Standalone Home Screen PWA Manifest & Safe-Area Viewport (`console.html:5-8`):**
   - *Defect:* `<meta name="viewport">` lacks `viewport-fit=cover`, and there is no `/manifest.webmanifest`, `apple-touch-icon`, or `apple-mobile-web-app-capable` metadata.
   - *Fix:* Add `viewport-fit=cover`, `apple-mobile-web-app-capable`, `theme-color: #0b0f19`, `/manifest.webmanifest` (`display: "standalone"`), and embedded PNG icons reused from `assets/branding/icons/icon-obsidian-{128,256,512}.png` — with **zero** Service Worker caching of HTML/API responses (`Cache-Control: no-store, private`).

---

## 8. Key Engineering Constraints Handed Off to RFC-0043

1. **Isolated `:4244` Mobile Gateway (`mobile.enabled: false` default):** Never weaken `:4242` `VC-10` or touch `.agents/plugins/agy-hq/sidecars/agy-hq-console/{main.mjs,launch.sh,sidecar.json}` (`H5-D` untouched).
2. **Tailscale Serve Primary + Mandatory Ring-0 Device Auth:** Recommend `tailscale serve` HTTPS to `127.0.0.1:4244`, block `Tailscale-Funnel-Request` (`403`), support opt-in LAN mTLS and Cloudflare Access (auto-clamped to `strict_redacted`), and require paired `__Host-hq_mobile` cookie + session-HMAC `X-HQ-CSRF-Token` regardless of transport headers.
3. **Host-TTY Pairing + Pure-Go WebAuthn `ES256` for `SIGN`:** Gate `hq mobile pair|devices|revoke|enable|disable` to physical host TTY outside all LLM sessions (`PreToolUse` + `protectedPrivateSubs` `"mobile"`), store device credentials in `<vault>/private/mobile/devices.json` (`0600`, leaf `RankMobile = 79` registered in `lockRankedVaultJSONFiles`), and require `UP+UV` Passkey signature bound to `(deviceID, proposalID, exact64HexSHA256)` on mobile `SIGN` approvals (`rsi_apply` & `release_publish` `desktop_only` by default).
4. **`H5-F` Monolith Budget Discipline:** `internal/webui/webui.go` is at `1,026 / 1,115` LOC and `cmd/hq/main.go` is at `~595 / 615` LOC (`internal/ci/slop.go:63-69`). Place all new mobile gateway, WebAuthn, redaction, and CLI code in dedicated files (`internal/mobile/*.go`, `internal/webui/mobile_gateway.go`, `cmd/hq/mobile_cli.go`), adding `<= 15` LOC across `webui.go` and `main.go`.

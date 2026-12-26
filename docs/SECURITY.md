# Koi Security Architecture & Threat Model

This document defines the security model, trust boundaries, cryptographic protocols, and non-negotiable invariants (`SEC-01` through `SEC-10`) enforced by **Koi `v0.1.0`**.

---

## 1. Threat Model & Trust Boundaries

Koi operates across four distinct trust domains:

1. **Owner Plane (`:17423`, TLS 1.3 HTTPS/WSS):**
   - Trusted human owner clients (e.g., Fishtank `v0.4.2`, `koi owner` CLI).
   - Authenticated via constant-time `fown_<64-hex>` Bearer tokens (SHA-256 hashed in memory) and/or optional mTLS client certificates.
   - Protected against DNS rebinding, CSRF/CSWSH, cross-plane token confusion, and brute-force attacks.
2. **Agent Plane (`127.0.0.1:17422`, loopback-only HTTP/MCP):**
   - Untrusted or semi-trusted AI agent processes running on the local host.
   - Authenticated via constant-time `ftk_<64-hex>` Bearer tokens with fail-closed capability scopes (`allowKeeperFill`, `allowLanTargets`, `allowFileUpload`).
   - Strictly isolated from Owner Plane endpoints, `ownerOnly` sessions, and raw KeePass credentials.
3. **Keeper Credential Broker (`Keeper v0.5.0` local OS IPC):**
   - Unmodified local Keeper daemon reachable over owner-only Unix domain sockets (Linux) or owner-SID Named Pipes (Windows).
   - Validates `koi-runtime`'s OS executable identity (`SO_PEERCRED` + `/proc/<pid>/exe` on Linux; `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW` on Windows).
   - Holds `consumer_secret` strictly in RAM (`Zeroizing<String>`); secrets are redeemed on demand against canonical HTTPS origins and wiped immediately after injection.
4. **Android Device / Companion Portal APK (`dev.koi.portal`):**
   - Potentially hostile third-party apps, untrusted WebViews, and untrusted network content running inside Android.
   - Communicates exclusively over `adb forward` loopback TCP to `127.0.0.1:17499` inside Android using mutual HMAC-SHA256 authentication and AES-256-GCM encryption for secret commits.

---

## 2. Non-Negotiable Security Invariants (`SEC-01` .. `SEC-10`)

| ID | Invariant | Enforcement Mechanism |
|---|---|---|
| **SEC-01** | **Zero-Leak Keeper Secret Flow** | Secrets exist ONLY in `koi-runtime` RAM (`Zeroizing<Vec<u8>>`), AES-256-GCM ciphertext over loopback TCP, and `KoiImeService` transient `ByteArray`/`CharArray` wiped in `finally` (zero immutable JVM `String`). Never written to CLI argv, ADB shell commands, Android clipboard, `logcat`, snapshots, screenshots, activity logs, or HTTP error messages. |
| **SEC-02** | **Non-Preemptible `keeper_fill` & Privacy Mask** | Exclusive per-session `keeper_fill` lock rejects concurrent agent tools and ALL Owner `takeover.acquire` requests (including `force: true`) with `409 keeper_fill_active`. `privacy.mask { active: true, reason: "keeper_fill" }` is emitted and frame caching/delivery is suppressed BEFORE secret redemption, and cleared ONLY via RAII guard after post-fill settle. |
| **SEC-03** | **Atomic Foreground Package & WebView Origin Binding** | `phone_fill_secret` inspects live foreground package, rejects `android.webkit.WebView` targets fail-closed, focuses the target and polls `/v1/ime/status` (`<= 1500ms`) confirming `inputConnectionReady == true && editorPackage == expectedPackage` BEFORE redeeming from Keeper. Redemption checks `ok == true`, canonical `origin` match, `consumer_id` match, allowlisted `field` (`password`, `username`, `totp`), UTF-8, and `<= 4096` bytes. `KoiImeService` atomically re-verifies `currentInputEditorInfo?.packageName == expectedPackage` immediately before `ic.commitText`. |
| **SEC-04** | **Permanent `secretTainted`, Tainted-Node & Visual Redaction** | `KoiAccessibilityService` strips `text` whenever `node.isPassword == true` OR the node is recorded in its persistent per-session tainted-node registry (captured via `findFocus(FOCUS_INPUT)` at Keeper commit time — protecting against password "show eye" reveals and plain-text TOTP/username fields) and emits `redactionRects`. `koi-agent-plane` renders `[REDACTED:keeper]`, permanently latches `secretTainted = true`, and `phone_screenshot` ALWAYS paints opaque black boxes over the union of pre- and post-capture `redactionRects` (failing closed if either `/v1/tree` call fails). *Bounds-only taint caveat:* on Android API < 33 when an app's custom/Compose input exposes neither `uniqueId` nor `viewIdResourceName`, `TaintRegistry` matches by `(windowId, packageName, className, bounds)`; scrolling or layout reflow that shifts such an anonymous input's screen bounds can break bounds-only matching, while `isPassword` redaction and permanent session-level `secretTainted = true` remain active as defense-in-depth. |
| **SEC-05** | **Mutually Authenticated Loopback-Only Portal APK** | `dev.koi.portal` listens ONLY on `127.0.0.1:17499` (bounded concurrency, `5s` socket timeout, `8 KiB` headers, `256 KiB` body), fails closed (`401`) until provisioned, verifies mutual HMAC-SHA256 on every request and response (raw token never sent over HTTP), enforces a bounded 2048-entry LRU nonce replay cache, and decrypts IME secrets with AES-256-GCM. |
| **SEC-06** | **Zero Shell Injection in ADB, Media Push & Deep Links** | App launches and `ACTION_VIEW` URL opens execute via authenticated Portal RPC (`Context.startActivity`), never `adb shell`. Every ADB serial is validated against `^[a-zA-Z0-9._:-]{1,128}$` (no leading `-`). Narrow static admin commands validate against NUL/CR/LF and POSIX-single-quote every dynamic argument. `phone_push_media` walks uncanonicalized path + all ancestors with `symlink_metadata` (rejecting symlinks and Windows `FILE_ATTRIBUTE_REPARSE_POINT`) BEFORE `canonicalize`, stages bytes into a private temp directory to close TOCTOU, enforces media extension allowlist + `<= 512 MiB` cap, sanitizes remote filename, and scans via canonicalized Portal RPC. |
| **SEC-07** | **Owner Plane TLS 1.3 + Cross-Plane Isolation** | Compile-time and runtime TLS 1.3 ONLY (`rustls` + `ring` provider; zero `tls12`, zero `aws-lc-rs`/`aws-lc-sys`). `fown_` tokens are rejected on Agent Plane; `ftk_` tokens are rejected on Owner Plane; `ownerOnly` sessions are completely invisible to all agent tokens (including admin tokens). Rejects `Origin`, `Sec-Fetch-Site`, disallowed `Host`, query-string tokens, and non-loopback Owner binds lacking explicit non-wildcard `owner_allowed_cidrs` (rejecting `0.0.0.0/0` and `::/0`). |
| **SEC-08** | **Takeover Lease Fencing, Grace Reattach & Fail-Closed Pause** | Every remote input validates `(leaseId, controlEpoch)`. Unclean disconnect enters a `45s` `grace_disconnected` window where matching `takeoverId` reattaches cleanly (rotating `leaseId` and incrementing `controlEpoch`); lease or grace expiry releases any held drag state, bumps epochs, and parks the session fail-closed in `paused`. |
| **SEC-09** | **Keeper Install-Root Compliance** | Packaging installs `koi-runtime` to root-owned `0755` `/opt/koi/koi-runtime` (run as a systemd user service) on Linux, and `%LOCALAPPDATA%\Programs\Koi\koi-runtime.exe` (or `%ProgramFiles%\Koi\koi-runtime.exe`) on Windows so Keeper's `validate_pairable_autonomous_exe_path` approves autonomous pairing unmodified. |
| **SEC-10** | **Strict Zero-PII Repository Hygiene** | Zero owner personal names, personal handles/emails, personal filesystem paths, private LAN IPs, MAC addresses, or private infrastructure hostnames in any source file, documentation, test fixture, workflow, or git commit history. |

---

## 3. Portal Mutual HMAC-SHA256 & AES-256-GCM Protocol

On every session attach, `koi-adb` generates a fresh 256-bit random per-session token `koi_ptk_<64-hex>` and derives two domain-separated 256-bit subkeys:

- `hmac_key = SHA256("koi-portal-hmac-v1:" || token)`
- `aes_key  = SHA256("koi-ime-aes256gcm-v1:" || token)`

The raw `koi_ptk_...` token is **never sent in HTTP headers** after initial provisioning:

1. **Request Authentication:**
   - Headers: `X-Koi-Nonce` (32 random hex chars), `X-Koi-Ts` (Unix ms), `X-Koi-Hmac`.
   - `X-Koi-Hmac = HMAC-SHA256(hmac_key, method || "\n" || request_target || "\n" || nonce || "\n" || ts || "\n" || SHA256_hex(body))`.
   - Portal rejects timestamps outside clock-skew bounds, rejects replayed nonces via a bounded 2048-entry LRU cache, and verifies `X-Koi-Hmac` in constant time (`MessageDigest.isEqual`).
2. **Response Authentication (Anti-Port-Squatting):**
   - Every Portal response carries `X-Koi-Server-Hmac = HMAC-SHA256(hmac_key, "portal-resp\n" || nonce || "\n" || status || "\n" || SHA256_hex(resp_body))`.
   - `koi-adb` verifies `X-Koi-Server-Hmac` in constant time on `/v1/health` and every RPC before trusting the peer, defeating any rogue on-device process squatting on `127.0.0.1:17499`.
3. **Encrypted Secret Injection (`POST /v1/ime/commit-text`):**
   - Host encrypts secret bytes with AES-256-GCM using `aes_key`, a fresh 12-byte CSPRNG IV, and `AAD = expectedPackage || "\0" || nonce`.
   - `KoiImeService` decrypts directly into a transient `ByteArray` -> `CharArray`, atomically verifies `currentInputEditorInfo?.packageName == expectedPackage`, marks the focused node tainted in `KoiAccessibilityService`, commits via `InputConnection.commitText(CharBuffer.wrap(chars), 1)`, and zeroes both arrays in `finally`.

---

## 4. Portal Token Provisioning Tiers (Tier 1 vs Tier 2)

| Tier | Target Environment | Mechanism | Security Properties |
|---|---|---|---|
| **Tier 1 (`run-as`)** | Debuggable `koi-portal-debug.apk` (Redroid, AVD) | `adb exec-in "run-as dev.koi.portal sh -c 'umask 077 && mkdir -p files && cat > files/.session_token'"` | Zero argv exposure, zero `/sdcard` touch, app-private `0600` storage. |
| **Tier 2 (Scoped Storage)** | Release-signed `koi-portal-release.apk` on physical devices (**API >= 30 ONLY**) | Verifies `ro.build.version.sdk >= 30` (fails closed on API 26-29), pushes a private `0600` host temp file to `/sdcard/Android/data/dev.koi.portal/files/.session_token`, immediately zero-overwrites + unlinks host temp file | Protected by Android 11+ Scoped Storage app-private isolation; Portal loads into RAM and best-effort zero-overwrites + unlinks within `<50ms`. |

Both tiers finish with a tokenless reload broadcast (`am broadcast -f 0x00000020 -n dev.koi.portal/.TokenReloadReceiver -a dev.koi.portal.ACTION_RELOAD_TOKEN`). `TokenReloadReceiver` is protected by `android:permission="android.permission.DUMP"` (held by `adb shell` UID 2000, denied to normal third-party apps) and is a no-op if no valid token file is present.

---

## 5. Keeper `v0.5.0` Autonomous Pairing & Install Roots

`koi-runtime` pairs with unmodified Keeper `v0.5.0` via `next_pair_consumer` (autonomous RAM-only, pair-once per process startup). Because Keeper enforces strict binary install-root verification on the connecting peer PID:

- **Linux:** Install `/opt/koi/koi-runtime` as a **root-owned (`uid == 0`), executable (`0755`), non-group/world-writable** file with root-owned non-writable ancestors, and run it under the **systemd user service** (`systemctl --user enable --now koi-runtime`) so it shares the user's `$XDG_RUNTIME_DIR/keeper/` sockets and creates `0600` owner-readable token files under `~/.koi/`.
- **Windows:** Install `koi-runtime.exe` as a regular non-reparse-point executable under **`%LOCALAPPDATA%\Programs\Koi\koi-runtime.exe`** (or `%ProgramFiles%\Koi\koi-runtime.exe`). Keeper requires an application subdirectory beneath `Programs\`.

---

## 6. Zero-PII & Cryptographic Hygiene Guarantees

- **Zero `aws-lc`:** Workspace manifests pin `rustls`, `tokio-rustls`, and `rcgen` to `ring` ONLY with `default-features = false` and no `tls12` feature. CI enforces zero `aws-lc-rs`/`aws-lc-sys` across both `Cargo.lock` and `cargo tree --workspace --target all -e normal,build` on Linux and Windows.
- **Zero-PII:** Automated CI checks verify that source trees, scripts, documentation, and workflows contain zero personal names, emails, private LAN IP literals, or private hostnames.
- **Secret Scrubbing:** All runtime logs, activity events, and HTTP/MCP error envelopes pass through `koi_core::Redactor`, stripping `kpref_`, `ftk_`, `fown_`, `koi_ptk_`, and Bearer headers before emission.

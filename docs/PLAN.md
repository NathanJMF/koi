# Koi v0.1.0 — Authoritative Milestone Implementation Plan

> **Project:** Koi — Keeper-Native Android Agent Runtime & Fish Owner Plane `v1.2` Node  
> **Target Release:** `v0.1.0`  
> **Wire Compatibility Targets:**
> - **Fishtank `v0.4.2`** (unmodified — Fish Owner Plane `v1.2`, mandatory TLS 1.3, binary `FT` frames, `pointer.v1`, omitting `tabs.v1`)
> - **Keeper `v0.5.0`** (unmodified — Broker IPC `next_pair_consumer` + Owner-Only Consumer IPC `consumer_ping` / `consumer_redeem_secret_ref`)
> - **Host OS Support:** Linux (x86_64/arm64, Redroid Docker + AVD + Physical ADB) and Windows 11 (x86_64 MSVC, AVD + Physical ADB)

---

## 1. Executive Summary & Design Goals

Koi brings the proven security and observability model of **Fish + Fishtank + Keeper** to Android mobile environments:

1. **Zero-Leak Secret Injection:** AI agents never see passwords, OTPs, or cookies. Agents mint a single-use `kpref_<64-hex>` token from Keeper bound to a deterministic HTTPS origin mapped from the foreground Android package name, and invoke `phone_fill_secret`. `koi-runtime` holds the session in a non-preemptible `keeper_fill` lock, masks the Fishtank video stream (`privacy.mask: true`), verifies the live foreground package matches the mapped origin, redeems the secret in RAM via Keeper's Consumer Pipe/Socket, injects it directly into Android's focused `InputConnection` via `KoiImeService` (zero `adb shell input text`, zero clipboard, zero logcat), zeroizes RAM, and marks `secretTainted = true`.
2. **Unmodified Fishtank `v0.4.2` Compatibility:** `koi-runtime` implements the exact Fish Owner Plane `v1.2` HTTPS/WSS protocol on default port **`17423`** (coexisting cleanly beside Fish's `:17421`). Every managed Android phone renders as a live tile inside Fishtank with live JPEG streaming, `agent.pointer` tap/swipe highlights, Slot #1 Needs-Input auto-jump on `phone_ask_human`, and full interactive mouse/touch/keyboard human takeover.
3. **Ultra-Low-Token Agent Plane & CLI:** Loopback-only HTTP server on `127.0.0.1:17422` (coexisting beside Fish's `:17420`) serving both Streamable HTTP MCP (`POST /mcp`) and REST (`POST /api/v1/tools/:toolName`), backed by the thin `koi` CLI (`koi snapshot`, `koi tap`, `koi fill-secret`, `koi mcp`, etc.) and a persistent Kotlin Accessibility APK (`dev.koi.portal`) delivering compact `@e1` YAML UI trees in `<150 ms`.
4. **Clean Cross-OS Rust Builds:** Strictly uses `rustls` with the **`ring`** crypto provider ONLY. Zero `aws-lc-rs` / `aws-lc-sys` crates anywhere in the workspace dependency graph so Linux and Windows MSVC builds succeed reliably without CMake/NASM toolchains.

---

## 2. Verified Reference Wire Contracts & Critical Subtleties

Every protocol field below is verified directly against the reference implementations (`fish`, `fishtank-v2`, `keeper`).

### 2.1 Fish Owner Plane `v1.2` & Fishtank `v0.4.2` Subtleties

1. **Mandatory TLS 1.3 + Certificate Requirements:**
   - Fishtank's `createFishTlsAgent` strictly enforces `minVersion: 'TLSv1.3'` and verifies `socket.getProtocol() === 'TLSv1.3'`. TLS 1.2 is rejected.
   - Auto-generated self-signed leaf certificate MUST be **ECDSA P-256** (`prime256v1`), X.509 v3, validity `<= 365` days, subject `OU=fish-node` + `CN=<nodeId>`, critical `BasicConstraints: CA:FALSE`, critical `KeyUsage: digitalSignature`, `ExtendedKeyUsage: serverAuth`, and SANs containing `DNS:localhost`, local hostname, `IP:127.0.0.1`, `IP:::1`, plus any configured bind/LAN IPs.
   - `certSha256` MUST be the exact 64-character lowercase hexadecimal SHA-256 digest of the DER-encoded leaf certificate (no colons).
2. **HTTP & WebSocket Security Guards:**
   - Every Owner HTTP request requires header `X-Fish-Protocol: 1`; missing or mismatched major version returns **`426 Upgrade Required`** with `{ "ok": false, "error": { "code": "protocol_version_mismatch", "message": "...", "retryable": false } }`.
   - Owner Bearer tokens match `^fown_[0-9a-f]{64}$` (Agent tokens match `^ftk_[0-9a-f]{64}$`). Cross-plane tokens are strictly rejected. Only SHA-256 hashes are stored in memory/token registry; comparisons use constant-time equality (`subtle::ConstantTimeEq`).
   - Reject ANY HTTP request or WS upgrade carrying an `Origin` header (`403`), `Sec-Fetch-Site` header (`403`), disallowed `Host` header (`403`), or query parameter in `{token, access_token, bearer, auth, owner_token, api_key}` (`401`).
   - Non-loopback binds (`owner_host` other than `127.0.0.1` / `::1`) MUST refuse to start unless explicit canonical `owner_allowed_cidrs` are configured; `0.0.0.0/0` and `::/0` are strictly rejected.
   - `WSS /ws/v1/owner` MUST negotiate `Sec-WebSocket-Protocol: fish-owner.v1`; mismatch returns **`426 Upgrade Required`**.
   - Limits: max `8` concurrent Owner WebSockets (`429` beyond cap), max inbound WS message payload `256 KiB`, per-IP sliding-window auth failure limiter (`10` failures / `60s` → `429` + `Retry-After`).
3. **CRITICAL Subtlety — `tabs.v1` Omission + `agent.pointer` Compatibility:**
   - `welcome.capabilities` and `nodeInfo.capabilities` MUST **OMIT** `"tabs.v1"` and MUST **INCLUDE** `["stream.binary.v1", "stream.tiers.v1", "takeover.lease.v1", "pointer.v1"]`. Omitting `"tabs.v1"` causes Fishtank to hide browser tab bars and disable `Ctrl+T`/`Ctrl+W` tab shortcuts on phone panes.
   - `SessionSummary` MUST **OMIT** `activeTabId` and `tabs` (serialize without those keys).
   - `AgentPointerPayloadSchema` strictly requires `tabId` matching `^tab_[a-zA-Z0-9_-]{1,64}$`, while Fishtank's renderer (`isSessionEligibleForAgentPointer`) checks:
     `if (session.activeTabId !== undefined && session.activeTabId !== pointer.tabId) return false;`
   - Therefore, Koi emits `tabId: "tab_main"` on every `agent.pointer` message while omitting `session.activeTabId`. Both schema validation and Fishtank rendering succeed cleanly.
4. **CRITICAL Subtlety — Portrait Phone Viewport Height Cap (`<= 2160`):**
   - Fishtank validates `takeover.acquired.viewport` against `ViewportSchema`: `width: int [320..3840]`, `height: int [240..2160]`.
   - Modern physical Android phones frequently exceed `2160` pixels in portrait height (e.g., `1080x2400`, `1440x3120`). Sending raw `height > 2160` in `takeover.acquired` causes Fishtank's `safeParseOwnerWsServerMessage` to drop the message!
   - **Invariant:** Koi defines a logical streamed viewport `(streamWidth, streamHeight)` clamped to `width in [320..3840]` and `height in [240..2160]` (preserving exact aspect ratio; e.g., `720x1280` for Redroid, `1080x2400` downscaled to `864x1920`). All binary frame headers, `takeover.acquired.viewport`, `agent.pointer` coordinates, and inbound `input.mouse` coordinates operate in `(streamWidth, streamHeight)` and scale linearly to/from native Android display coordinates `(nativeWidth, nativeHeight)`.
5. **CRITICAL Subtlety — `SessionSummary.url`, `origin`, & Address Bar Display:**
   - Fishtank's pane header calls `new URL(session.url)` to extract display domain and padlock icon, and `input.navigate` `goto` validates `http://`, `https://`, or `about:blank`.
   - When an app is active, Koi populates `session.origin = Some(mapped_https_origin)` (canonical WHATWG `https://host[:port]`, no `:443`, no trailing `/`), `session.url = format!("{mapped_https_origin}/")`, and `session.title = "<PhoneLabel> — <ForegroundApp>"`.
   - When on launcher/lockscreen (`session.url == "about:blank"`), Koi MUST emit `session.origin = None` (JSON `null`, matching Fish `contract-vectors/v1.json`).
   - Session IDs are always random opaque identifiers (`phone_<16-hex>`) matching `^[a-zA-Z0-9_-]{1,128}$` — NEVER derived from ADB serials.
6. **CRITICAL Subtlety — Exact 22-Byte Big-Endian Binary Frame Format (`FT`):**
   - `[0..2]` `u16 BE`: magic `0x4654` (`"FT"`)
   - `[2]` `u8`: version `1`
   - `[3]` `u8`: flags (`bit0 = 1` immediateCapture, `bit1 = 2` webp reserved [always 0], `bit2 = 4` takeoverTier)
   - `[4..8]` `u32 BE`: `seq` (`>= 1`, strictly monotonic per-connection sequence)
   - `[8..16]` `f64 BE`: `timestampMs` (IEEE 754 float64 BE, finite `>= 0`)
   - `[16..18]` `u16 BE`: `viewportWidth` (`1..65535`, matching `streamWidth`)
   - `[18..20]` `u16 BE`: `viewportHeight` (`1..65535`, matching `streamHeight <= 2160`)
   - `[20..22]` `u16 BE`: `sessionIdLen` (`1..128`)
   - `[22..22+N]`: UTF-8 `sessionId` matching `^[a-zA-Z0-9_-]{1,128}$`
   - `[22+N..]`: raw JPEG bytes starting with `0xFF 0xD8`, length `2 ..= 4_194_304` bytes (`4 MiB`).
   - Must pass all valid and invalid test vectors from Fish's `contract-vectors/v1.json`.
7. **CRITICAL Subtlety — Fishtank `nodes.json` Auth Schema (Layer 1 Pairing Snippet):**
   - Fishtank's `NodeAuthConfigSchema` and `StaticNodeEntrySchema` are `.strict()` and do **NOT** accept plaintext `mode: "bearer"`, trailing slashes on `url`, or `~` expansion in `tokenFilePath`. Valid auth modes are `token_file`, `safeStorage`, `mtls`, and `none`.
   - Koi writes its owner token to an absolute path under `~/.koi/owner-token` (`0600` / NTFS owner-only DACL, owned by the running user) and prints a ready-to-paste strict Layer 1 `~/.fishtank/nodes.json` entry:
     `{ "nodeId": "...", "name": "...", "url": "https://<host>:17423", "tls": { "mode": "pinned_sha256", "leafSha256": "<64-hex>" }, "auth": { "mode": "token_file", "tokenFilePath": "<absolute-path-to-owner-token>" } }`.
   - Koi does **NOT** overwrite `~/.fish/runtime.json` so a co-located Fish daemon is never disturbed.

### 2.2 Keeper `v0.5.0` Wire Contracts & Install-Root Rules

1. **Dual-OS IPC Transport Paths:**
   - **Broker Pipe/Socket (for `next_pair_consumer`):**
     - Env override (Keeper contract): `KEEPER_BROKER_PIPE`
     - Linux: `$XDG_RUNTIME_DIR/keeper/broker.sock`, fallback `/run/user/<uid>/keeper/broker.sock`
     - Windows: `\\.\pipe\keeper-broker-<OwnerSID>` (Owner SID resolved via `KEEPER_OWNER_SID` or Win32 `OpenProcessToken` + `GetTokenInformation(TokenUser)`).
   - **Consumer Pipe/Socket (for `consumer_ping` & `consumer_redeem_secret_ref`):**
     - Koi-side optional env override: `KOI_KEEPER_CONSUMER_PIPE` (or `consumer_pipe` returned by `next_pair_consumer`)
     - Linux: `$XDG_RUNTIME_DIR/keeper/consumer.sock`, fallback `/run/user/<uid>/keeper/consumer.sock`
     - Windows: `\\.\pipe\keeper-consumer-<OwnerSID>`
2. **NDJSON Framing & Wire Payloads (max `1 MiB` response line):**
   - **Auto-Pair Request (Broker Pipe):**
     ```json
     {"version":1,"operation":"next_pair_consumer","consumer_id":"koi","allowed_exe_path":"<canonical-current-exe>"}\n
     ```
     Response: `{"consumer_id":"koi","consumer_secret":"<64-hex>","allowed_exe_path":"...","scope":"autonomous_only","consumer_pipe":"...","created_at":1734480000}` (or `{"error":"paused|declined|...","detail":"..."}`).
   - **Consumer Ping Request (Consumer Pipe):**
     ```json
     {"version":1,"op":"consumer_ping","operation":"consumer_ping"}\n
     ```
     Response: `{"ok":true,"keeper_version":"0.5.0"}`.
   - **Secret Redemption Request (Consumer Pipe):**
     ```json
     {"version":1,"op":"consumer_redeem_secret_ref","operation":"consumer_redeem_secret_ref","consumer_id":"koi","consumer_secret":"<secret>","origin":"https://www.tiktok.com","secret_ref":"kpref_<64-hex>"}\n
     ```
     Success Response:
     ```json
     {"ok":true,"consumer_id":"koi","origin":"https://www.tiktok.com","vault_id":"<uuid>","entry_id":"<uuid>","field":"password","field_name":"...","value_b64":"...","value_base64":"..."}
     ```
     Error Response: `{"ok":false,"error_code":"unauthorized|not_found|expired|scope_mismatch|invalid_request|peer_denied|internal_error","message":"..."}`.
   - **Fail-Closed Response Binding:** Koi verifies `resp.ok == true`, `resp.origin == requested_origin` (both canonical WHATWG `https://host[:port]`), `resp.consumer_id == paired_consumer_id`, `resp.field` is in `{"password", "username", "totp"}` (rejecting `"file"`, `"url"`, etc.), decoded bytes are valid UTF-8 and `<= 4096` bytes, before moving into `Zeroizing<Vec<u8>>`.
3. **CRITICAL Keeper Executable Identity, Autonomous-Only Scope & Pair-Once Rule (`consumers.rs`):**
   - Keeper validates peer PID executable path on every Consumer Pipe request (`SO_PEERCRED` + `/proc/<pid>/exe` on Linux; `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW` on Windows). Therefore `koi-runtime` MUST connect directly to Keeper (never via a wrapper script).
   - **v0.1.0 Scope (Autonomous-Only):** `v0.1.0` supports **autonomous RAM-only pairing (`next_pair_consumer`, `ConsumerScope::AutonomousOnly`)** requiring at least one unlocked Keeper vault in Autonomous Sandbox Mode (`autonomous_sandbox == true`). Because pairing rotates the consumer secret and purges outstanding `kpref_` refs in Keeper, `koi-runtime` pairs **at most once per process** at startup (subsequent re-pairs occur only on explicit owner `POST /api/v1/owner/keeper/auto-pair`).
   - For autonomous `next_pair_consumer` to succeed:
     - **Linux:** `koi-runtime` MUST reside as a **root-owned (`uid == 0`), executable (`mode & 0o111 != 0`), non-group/world-writable (`mode & 0o022 == 0`)** regular file with root-owned non-writable ancestors under `/opt/`, `/usr/bin/`, `/usr/local/bin/`, `/usr/lib/`, or `/usr/libexec/` (canonical install path: **`/opt/koi/koi-runtime`**), and run as a **systemd user service** so it can access `$XDG_RUNTIME_DIR/keeper/` and create owner-readable token files.
     - **Windows:** `koi-runtime.exe` MUST be a regular `.exe` (no symlinks/reparse points on file or ancestors) under `%ProgramFiles%\Koi\koi-runtime.exe`, `%ProgramFiles(x86)%\Koi\koi-runtime.exe`, or **`%LOCALAPPDATA%\Programs\Koi\koi-runtime.exe`** (note: a `<AppDir>` subdirectory under `Programs\` is mandatory).
4. **CRITICAL Keeper Origin DNS Label Validation (`keeper-core/src/origin.rs`):**
   - `Destination::parse_origin` enforces `is_valid_dns_or_ipv4_host(host)`: every `.`-separated label MUST be non-empty, start and end with `[a-z0-9]`, and contain ONLY `[a-z0-9-]`. **Underscores (`_`) are strictly rejected!**
   - `consumers.rs::format_whatwg_origin` returns WHATWG `https://<host>` (default `:443` and trailing `/` stripped).

---

## 3. Workspace & Crate Layout

```text
koi/
├── .forgejo/workflows/
│   ├── ci.yml                 # Linux + Windows cargo check/test + Android APK build + zero-aws-lc & zero-PII checks
│   └── release.yml            # Tagged release packaging (.tar.gz, .deb, .zip, .apk, SHA256SUMS.txt)
├── .gitattributes             # Strict LF enforcement
├── .gitignore
├── Cargo.toml                 # Cargo workspace manifest (ring-only rustls, zero aws-lc-rs)
├── Cargo.lock
├── README.md
├── docs/
│   ├── PLAN.md                # This authoritative design & milestone plan
│   └── SECURITY.md            # Threat model & security invariants
├── crates/
│   ├── koi-core/              # Domain types, config, errors, origin mapper, session state, redactor
│   ├── koi-adb/               # Cross-platform ADB client, Portal HTTP client, push-media, frame pipeline
│   ├── koi-backends/          # PhoneBackend trait: Redroid (Linux), AVD (Win/Linux/macOS), Physical ADB
│   ├── koi-keeper-bridge/     # Unmodified Keeper v0.5.0 IPC client (UDS + Named Pipe) & keeper_fill coordinator
│   ├── koi-owner-plane/       # Fish Owner Plane v1.2 HTTPS/WSS server (TLS 1.3 ring), binary frames, takeover
│   ├── koi-agent-plane/       # Loopback Agent Plane HTTP + Streamable MCP, @eN YAML snapshots, SoM, ask_human
│   ├── koi-runtime/           # Daemon binary (`koi-runtime`) wiring all crates + config/TLS/token bootstrap
│   └── koi-cli/               # Ultra-low-token CLI binary (`koi`) + `koi mcp` stdio-to-HTTP bridge
└── android/
    └── koi-portal/            # Minimal Kotlin/Gradle Android companion APK (`dev.koi.portal`)
```

### 3.1 Strict Cargo Dependency & Crypto Policy

- **TLS / Crypto (Compile-Time TLS 1.3 + `ring` ONLY):**
  - `rustls = { version = "0.23", default-features = false, features = ["ring", "std", "logging"] }` (NOTE: omit `"tls12"` so TLS 1.3-only is enforced at compile time as well as runtime; call `rustls::crypto::ring::default_provider().install_default()` at startup).
  - `tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "logging"] }`.
  - `rcgen = { version = "0.13", default-features = false, features = ["ring", "pem", "x509-parser"] }`.
  - `tokio-tungstenite = { version = "0.26", default-features = false, features = ["handshake"] }` (zero TLS feature — `tokio-rustls` terminates TLS before WS upgrade; `handshake` enables custom `426` / `fish-owner.v1` subprotocol negotiation).
- **HTTP Clients (Zero `aws-lc-rs` Transitive Risk):**
  - `koi-adb` Portal client & `koi-cli` Agent Plane client use plain `hyper` + `http` over loopback TCP (no TLS crate needed).
  - `koi-cli` `koi owner ...` subcommands connect to the pinned TLS 1.3 Owner Plane (`:17423`) using `hyper` + `tokio-rustls` (`ring` + custom `ServerCertVerifier` pinning `certSha256`).
- **Forbidden Crates Guard:** CI runs `cargo tree --workspace --target all -e normal,build` (on Linux and PowerShell `Select-String` on Windows) and fails immediately if `aws-lc-rs` or `aws-lc-sys` appears anywhere in the dependency graph.

---

## 4. Detailed Component Specifications

### 4.1 `crates/koi-core`

- **Configuration (`config.rs`):** Loads `~/.koi/config.toml` (owner-only permissions check on sensitive files):
  - `node_id` (regex `^[a-zA-Z0-9._-]{1,64}$`), `node_name`
  - `agent_host` (default `127.0.0.1`, non-loopback rejected), `agent_port` (default `17422`)
  - `owner_host` (default `127.0.0.1`), `owner_port` (default `17423`), `owner_allowed_cidrs` (required for non-loopback, rejects `0.0.0.0/0` and `::/0`)
  - `owner_tls_cert_path`, `owner_tls_key_path`, `owner_client_ca_cert_path`, `mtls_only`
  - `keeper_consumer_id` (default `"koi"`), `keeper_auto_pair` (default `true`)
  - `adb_path` (optional override), `portal_apk_path`, `scrcpy_server_path`, `ffmpeg_path`
  - `max_media_push_bytes` (default `536_870_912` = 512 MiB)
  - `[origins]` map (`package_name = "https://canonical.origin"`) overriding built-in defaults
- **Deterministic Package → HTTPS Origin Mapper (`origin_map.rs`):**
  - Built-in authoritative mappings (overridable via `config.toml`):
    - `com.zhiliaoapp.musically` → `https://www.tiktok.com`
    - `com.ss.android.ugc.trill` → `https://www.tiktok.com`
    - `com.instagram.android` → `https://www.instagram.com`
    - `com.google.android.youtube` → `https://accounts.google.com`
    - `com.google.android.apps.youtube.creator` → `https://accounts.google.com`
    - `com.twitter.android` → `https://x.com`
    - `com.reddit.frontpage` → `https://www.reddit.com`
    - `com.discord` → `https://discord.com`
  - **Config `[origins]` Normalization:** Every override value in `config.toml` `[origins]` is strictly validated and normalized on startup to canonical WHATWG `https://host[:port]` (rejecting non-HTTPS, path/query/fragment/userinfo, or invalid DNS labels; stripping default `:443` and trailing `/`) so Koi's fail-closed `resp.origin == requested_origin` check matches Keeper's `format_whatwg_origin` identically.
  - **Bijective Deterministic DNS-Safe Fallback (`https://<encoded>.android.invalid`):**
    - Validates package name (`1..=255` printable ASCII, split on `.`, non-empty segments).
    - Encodes each segment **case-preservingly** (NEVER blind lowercasing, because Android package names are case-sensitive!):
      - Keep lowercase `[a-z0-9]` verbatim.
      - Escape `-` → `-h-`, `_` → `-u-`, `$` → `-d-`, uppercase `[A-Z]` and any other byte `b` → `-x{b:02x}-` (lowercase hex).
      - Unconditionally wrap EVERY encoded segment as `p{encoded}p` so first and last characters are ALWAYS `[a-z0-9]` and distinct inputs NEVER collide (`app_` → `papp-u-p`, `app_0p` → `papp-u-0pp`, `com.example.Bank` ≠ `com.example.bank`).
      - If a wrapped label exceeds `63` chars, replace with `t{first_35_chars_of_encoded}-z{sha256_hex_24(raw_segment)}t` (`1 + 35 + 2 + 24 + 1 = 63` chars, `[a-z0-9]`-bounded, 96-bit collision-resistant, and **structurally disjoint** from normal `p...p` labels so a hashed label can NEVER collide with a normal encoded label).
    - Join segments with `.` and append `.android.invalid`. If total hostname length `> 253` chars, collapse to `q-{sha256_hex_32(full_package)}.android.invalid` (also structurally disjoint from `p...p` and `t...t`).
    - Unit tests verify EVERY generated origin passes Keeper's exact `is_valid_dns_or_ipv4_host` rules, WHATWG normalization, exact length boundaries (`63` vs `64`), disjointness between normal `p...p` and hashed `t...t` labels, and strict non-collision pairs (`com.example.Bank` vs `com.example.bank`, `app_` vs `app_0p`).
- **Session State Machine & Concurrency Lock (`session.rs`):**
  - States matching Fish `SessionStateSchema`: `idle`, `working`, `keeper_fill`, `needs_human`, `human_control`, `paused`, `closed`.
  - Monotonic `control_epoch: u64` (incremented on takeover acquire/release/force-transfer/pause/resume) and `ui_epoch: u64` (serialized as `ariaEpoch` on Owner Plane; incremented on every UI action, app change, or human handback).
  - Non-preemptible `keeper_fill` lock: while active, all agent tools and `takeover.acquire` fail immediately with `409 keeper_fill_active`.
  - `secret_tainted: bool`: permanently latched `true` after any `phone_fill_secret` call for the lifetime of the session.
  - `ViewportScaler`: maps `(native_w, native_h)` → `(stream_w, stream_h)` enforcing `320 <= stream_w <= 3840` and `240 <= stream_h <= 2160` with lossless proportional coordinate projection in both directions.
- **Scrubber / Redactor (`redactor.rs`):**
  - Strips `kpref_...`, `ftk_...`, `fown_...`, `koi_ptk_...`, Bearer headers, and any active secret byte strings from logs, activity summaries, and error messages.

### 4.2 `crates/koi-adb`

- **ADB Transport Choice, Serial Validation & Shell-Quoting Invariant:**
  - Validate every ADB `serial` strictly against `^[a-zA-Z0-9._:-]{1,128}$` with NO leading `-` before passing `-s <serial>` to `adb`.
  - Use direct argv-only host subprocess invocation (`tokio::process::Command::new(&adb_path).args([...])`, NEVER a host shell) for device lifecycle, `devices -l`, `install -r -g`, `forward`, and `push`.
  - **CRITICAL Android `/system/bin/sh` Quoting Invariant:** Because `adb shell` joins arguments and executes `/system/bin/sh -c "..."` on Android, Koi NEVER passes untrusted URLs or freeform text through `adb shell`. App launches and `ACTION_VIEW` deep links route through authenticated Portal APK RPCs (`POST /v1/app/launch` & `POST /v1/app/open-url`). For the narrow static/validated admin commands that still use `adb shell` (e.g. `enabled_accessibility_services` read-modify-write, `ime set`, `scrcpy_server_version`, `mkdir -p`, fallback `content call`), EVERY dynamic argument MUST reject NUL/`\r`/`\n` and be POSIX single-quoted (`'` → `'\''`).
  - Use **persistent loopback TCP sockets** via `adb forward tcp:0 tcp:17499` for all Portal RPCs and `adb forward tcp:0 localabstract:scrcpy_<scid>` for live video frames, tearing down forwards via `adb -s <serial> forward --remove tcp:<local_port>` on stop/error.
- **Portal APK Provisioning, Mutual Auth & Zero-Argv Token Handoff (`portal.rs`):**
  - Installs `dev.koi.portal` (`adb -s <serial> install -r -g <apk>`), enables `KoiAccessibilityService` and `KoiImeService` (read-modify-write with strict POSIX single-quoting on `enabled_accessibility_services`), and sets `dev.koi.portal/.KoiImeService` active while attached.
  - **Zero-Argv Per-Session Portal Token Provisioning (Tier 1 & Tier 2):**
    - Generates 256-bit random token `koi_ptk_<64-hex>` per session attach.
    - **Tier 1 (Preferred, debuggable APK for Redroid/AVD — app-private `0600`, zero `/sdcard`):** Pipes token via stdin into `adb -s <serial> exec-in "run-as dev.koi.portal sh -c 'umask 077 && mkdir -p files && cat > files/.session_token'"` (token is NEVER in process argv, NEVER on `/sdcard`), then sends tokenless reload broadcast `am broadcast -f 0x00000020 -n dev.koi.portal/.TokenReloadReceiver -a dev.koi.portal.ACTION_RELOAD_TOKEN` (`FLAG_INCLUDE_STOPPED_PACKAGES`).
    - **Tier 2 (Release-signed physical device fallback — STRICTLY Android API >= 30 only!):** Checks `ro.build.version.sdk >= 30` (fails closed on API 26–29 where `/sdcard/Android/data` is readable by apps with `READ_EXTERNAL_STORAGE`). Ensures `/sdcard/Android/data/dev.koi.portal/files` exists via `adb -s <serial> shell mkdir -p /sdcard/Android/data/dev.koi.portal/files`, writes token to a `0600` host temp file, runs `adb -s <serial> push <tmp> /sdcard/Android/data/dev.koi.portal/files/.session_token`, immediately unlinks host temp file, and sends the tokenless `am broadcast -f 0x00000020 ... ACTION_RELOAD_TOKEN`. Portal loads into RAM and best-effort overwrites with zeros + unlinks within `<50 ms`.
  - **Mutual HMAC-SHA256 Authentication & Encrypted IME Payload (Anti-Port-Squatting, Key-Separated):**
    - The raw `koi_ptk_...` token is **NEVER transmitted in HTTP headers** after provisioning!
    - Derive domain-separated subkeys: `hmac_key = SHA256("koi-portal-hmac-v1:" || token)` and `aes_key = SHA256("koi-ime-aes256gcm-v1:" || token)`.
    - Every Portal HTTP request includes `X-Koi-Nonce` (random 32-hex), `X-Koi-Ts` (Unix ms), and `X-Koi-Hmac = HMAC-SHA256(hmac_key, method || "\n" || request_target || "\n" || nonce || "\n" || ts || "\n" || SHA256_hex(body))` (where `request_target` includes path + optional `?query`).
    - Portal rejects replayed nonces via a bounded per-session LRU seen-nonce cache (size 2048), verifies `X-Koi-Hmac` in constant time (`MessageDigest.isEqual`), and responds with `X-Koi-Server-Hmac = HMAC-SHA256(hmac_key, "portal-resp\n" || nonce || "\n" || status || "\n" || SHA256_hex(resp_body))`.
    - `koi-adb` MUST verify `X-Koi-Server-Hmac` on `/v1/health` and every RPC response BEFORE trusting the peer (defeating any on-device app squatting `127.0.0.1:17499`!).
    - `POST /v1/ime/commit-text` encrypts the secret bytes using **AES-256-GCM** (`aes_key`, random 12-byte IV, AAD = `expectedPackage || "\0" || nonce`) so even a rogue listener cannot recover plaintext.
- **Safe `push-media` (`media.rs`):**
  - **Pre-Canonicalize Symlink & Ancestor Walk:** BEFORE calling `canonicalize`, walks the uncanonicalized `local_path` and **every ancestor directory** with `symlink_metadata`, rejecting any symlink (and on Windows any `FILE_ATTRIBUTE_REPARSE_POINT` `0x0400` junction/mount point).
  - Enforces strict media extension allowlist (`.mp4`, `.mov`, `.webm`, `.mkv`, `.jpg`, `.jpeg`, `.png`, `.webp`, `.gif`, `.mp3`, `.m4a`, `.wav`), `1 ..= max_media_push_bytes` (default `512 MiB`), and opens/reads into a staging check (or `O_NOFOLLOW` on Unix) to close TOCTOU gaps.
  - Sanitizes remote filename to `^[a-zA-Z0-9._-]{1,128}$` (no leading `.`, no `/`, `\`, `..`, spaces, or shell metacharacters).
  - Runs `adb -s <serial> shell mkdir -p /sdcard/DCIM/Koi`, then `adb -s <serial> push <verified_local> /sdcard/DCIM/Koi/<sanitized>` using pure argv (zero shell).
  - Triggers Android MediaStore scan via authenticated Portal APK RPC `POST /v1/media/scan` (`MediaScannerConnection.scanFile`) with a POSIX-single-quoted fallback `adb -s <serial> shell content call --uri content://media --method scan_file --arg '/sdcard/DCIM/Koi/<sanitized>'`.
- **Live Video Frame Pipeline (`stream.rs`):**
  - Clean `FrameSource` trait producing `(jpeg_bytes, stream_w, stream_h, timestamp_ms)` scaled to `height <= 2160`:
    1. **Primary (`ScrcpyFfmpegSource`):** Pushes bundled `scrcpy-server` (`v5.2` verified; version strictly bound to bundled JAR's `BuildConfig.VERSION_NAME`, validated `^[0-9]+(\.[0-9]+)*$`) to `/data/local/tmp/koi-scrcpy-server.jar`. Generates a unique per-stream **31-bit** `scid` (`0x00000001..=0x7fffffff`, formatted `%08x`), computes `max_size = max(streamWidth, streamHeight)` (`<= 2160`, rounded down to a multiple of 8), and launches headless raw Annex-B H.264 stream (`CLASSPATH=/data/local/tmp/koi-scrcpy-server.jar app_process / com.genymobile.scrcpy.Server <ver> scid=<scid> max_size=<max_size> log_level=info video=true audio=false control=false raw_stream=true tunnel_forward=true cleanup=false max_fps=20 video_codec=h264 video_bit_rate=2000000`). Forwards `adb -s <serial> forward tcp:0 localabstract:scrcpy_<scid>` (removed on stop/error + remote `app_process` killed cleanly). Decodes H.264 → MJPEG frames via `ffmpeg -hide_banner -loglevel error -probesize 32768 -analyzeduration 0 -flags low_delay -threads 1 -f h264 -i pipe:0 -fps_mode passthrough -strict unofficial -pix_fmt yuvj420p -f image2pipe -vcodec mjpeg -q:v 5 -flush_packets 1 pipe:1` (NEVER `-fflags nobuffer`). Parses actual decoded JPEG SOF0/SOF2 dimensions to emit exact `(viewportWidth, viewportHeight)` in binary headers and dynamically updates `ViewportScaler` on rotation!
    2. **Optional Feature (`openh264-decode`):** Pure in-process H.264 → RGB → JPEG via `openh264` + `image` crates when compiled with `--features openh264-decode`.
    3. **Always-Available Fallback (`ScreencapFallbackSource`):** Periodic `adb -s <serial> exec-out screencap -p` (PNG → resized JPEG `height <= 2160` via `image` crate) when `scrcpy-server` or `ffmpeg` is absent.
  - Adaptive tier FPS pacing (`thumb`: 1–2 fps, `watch`: 8–10 fps, `takeover`: 20 fps) and cached `last_clean_frame` for instant tile painting (NEVER updated while `privacy.mask` is active!).

### 4.3 `crates/koi-backends`

Defines an async `PhoneBackend` trait (`create`, `start`, `stop`, `delete`, `list`, `status`, `adb_serial`):

1. **`RedroidBackend` (Linux Docker):**
   - Preflight verifies Docker daemon connectivity and Linux `binderfs` (`/dev/binderfs/binder-control` mounted with `binder_linux` loaded).
   - Image profiles:
     - `stock` *(default)*: `redroid/redroid:14.0.0_64only-latest` (verified: includes built-in 64-bit `libndk_translation.so` ARM64 translation, `x86_64,arm64-v8a`, `~1.4 GiB` idle RAM, `<2%` idle CPU)
     - `gapps` / `microg`: configurable image tag overrides in `config.toml` for Play Services / FCM workloads
   - Container flags: `--privileged`, `--name koi-phone-<id>`, `-v /dev/binderfs:/dev/binderfs`, `-v koi-phone-<id>-data:/data`, `-p 127.0.0.1:<adb_port>:5555` (strictly loopback-bound!), kernel boot params `androidboot.redroid_width=720`, `androidboot.redroid_height=1280`, `androidboot.redroid_dpi=320`, `androidboot.redroid_fps=20`, `androidboot.redroid_gpu_mode=guest` (SwiftShader), `androidboot.use_memfd=true`.
   - Connects `adb connect 127.0.0.1:<adb_port>`, waits for `sys.boot_completed == 1` (~45s cold boot), and runs headless display keep-awake (`svc power stayon true`, `settings put system screen_off_timeout 2147483647`, `input keyevent KEYCODE_WAKEUP`, `wm dismiss-keyguard`) so SurfaceFlinger never sleeps the virtual screen.
2. **`AvdBackend` (Windows 11 + Linux + macOS):**
   - Discovers SDK root via `ANDROID_HOME` → `ANDROID_SDK_ROOT` → `%LOCALAPPDATA%\Android\Sdk` (Windows) / `~/Android/Sdk` (Unix).
   - Creates AVDs via `avdmanager` (`-n koi_<id>`) and launches `emulator` with `-avd koi_<id> -port <even_port> -no-window -no-audio -no-boot-anim -gpu auto` (automatic fallback to `-gpu swiftshader_indirect` on headless hosts).
   - Tracks child PID, shuts down cleanly via `adb -s emulator-<port> emu kill` with timeout escalation.
3. **`PhysicalAdbBackend` (Cross-Platform):**
   - Enumerates attached USB/TCP devices via `adb devices -l`, filters out Koi-managed Redroid/AVD serials.
   - `attach(serial)` binds a session without modifying device power state; `stop`/`detach` tears down `adb forward` and Portal token cleanly without rebooting or powering off the physical phone.

### 4.4 `crates/koi-keeper-bridge`

- **Cross-Platform IPC Transport (`ipc.rs`):**
  - Linux: `tokio::net::UnixStream::connect(...)` with `2s` connect/pair timeout and `10s` redeem timeout, `1 MiB` max NDJSON line cap.
  - Windows: `tokio::net::windows::named_pipe::ClientOptions::new().open(...)` with `ERROR_PIPE_BUSY` backoff retry and Win32 current-user SID lookup (`windows-sys` `OpenProcessToken` + `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW`).
- **RAM-Only Credentials & Zeroization (`client.rs`):**
  - `consumer_id` and `consumer_secret` stored exclusively inside `Zeroizing<String>` in RAM (never persisted to disk or logged).
  - Serialized NDJSON request bytes and inbound response buffers are zeroized immediately after parsing.
  - Exposes `auto_pair()`, `ping()`, `redeem_secret_ref(origin, secret_ref)`, `clear()`, and `pair_status() -> ConsumerPairStatus`.
- **Non-Preemptible `keeper_fill` Coordinator (`injector.rs`):**
  - Enforces exact 8-step zero-leak sequence:
    1. Emit `agent.pointer` `fill_secret` highlight (optional, before state transition so Fishtank displays the target cue), then acquire exclusive `keeper_fill` lock on session (returns `409 keeper_fill_active` to any concurrent agent tool or Owner `takeover.acquire`, including `force: true`).
    2. Emit `privacy.mask { sessionId, active: true, reason: "keeper_fill" }`, suppress outbound video frames.
    3. Fetch live foreground package & UI tree from Portal APK; compute `mapped_origin = origin_mapper.map(&pkg)`. Verify target `@eN` exists at current `uiEpoch`, is editable, and is **NOT inside an `android.webkit.WebView`** (fail-closed by default to prevent in-app phishing WebViews from receiving native app secrets).
    4. **Focus & Verify IME Readiness BEFORE Secret Redemption:** Focus target node via Portal APK, ensure `dev.koi.portal/.KoiImeService` is active, and poll `GET /v1/ime/status` (bounded `<= 1500 ms`) confirming `inputConnectionReady == true` AND `editorPackage == expectedPackage`.
    5. Call `keeper_client.redeem_secret_ref(&mapped_origin, &secret_ref)` → validates `resp.origin == mapped_origin`, `resp.consumer_id == paired_consumer_id`, `resp.field in {"password","username","totp"}`, UTF-8, `<= 4096` bytes → receives `Zeroizing<Vec<u8>>` secret bytes.
    6. Encrypt secret bytes with AES-256-GCM (`aes_key = SHA256("koi-ime-aes256gcm-v1:" || portal_token)`, random 12-byte IV, AAD = `expectedPackage || "\0" || nonce`) and invoke Portal `POST /v1/ime/commit-text` (`{ expectedPackage, ivB64, ciphertextB64, clear, taintFocus: true }`). Inside `KoiImeService`, atomically verify `currentInputEditorInfo?.packageName == expectedPackage` right before `ic.commitText(...)` (failing closed `409 package_mismatch` on focus change), and record the focused input node (`findFocus(FOCUS_INPUT)`) into `KoiAccessibilityService`'s persistent per-session tainted-node registry (surviving password "eye" reveal toggles and plain-text TOTP/username fields!). Zeroize secret buffers immediately in drop/`finally` guards.
    7. Set `session.secret_tainted = true`, bump `ui_epoch`, optionally tap `submit_ref`, record scrubbed `keeper_fill` activity event (origin + field name ONLY, never secret or `kpref_`).
    8. Wait for one post-injection frame flush (or `250ms` settle), emit `privacy.mask { sessionId, active: false }`, release `keeper_fill` lock.

### 4.5 `crates/koi-owner-plane`

- **Server & TLS 1.3 (`server.rs`, `tls.rs`):**
  - `axum` / `hyper` + `tokio-rustls` (`ring` provider, compile-time & runtime TLS 1.3 ONLY) + `tokio-tungstenite` (`default-features = false`) for `/ws/v1/owner`.
  - Default bind: `127.0.0.1:17423`. Optional LAN bind requires explicit `owner_allowed_cidrs`.
  - Auto-generates `~/.koi/tls/node.{crt,key}` (`0600` / NTFS owner-only DACL) via `rcgen` (ECDSA P-256, `OU=fish-node`, SANs, `<= 365d`), auto-renews ONLY when `< 7d` remaining (NEVER silently rotating on SAN drift so pinned Fishtank nodes stay connected; logs a loud warning if bind IPs differ from cert SANs).
- **Owner Auth & Security Middleware (`auth.rs`):**
  - Constant-time `fown_<64-hex>` Bearer verification + optional mTLS client certificate verification (`mtlsOnly` supported).
  - Enforces `X-Fish-Protocol: 1` (`426`), `Host` allowlist (`403`), zero `Origin` (`403`), zero `Sec-Fetch-Site` (`403`), zero query-string tokens (`401`), per-IP auth failure rate limiter (`429` + `Retry-After`).
- **Complete Owner REST Routes (`/api/v1/owner/*`):**
  - `GET /api/v1/owner/info` — MUST populate ALL required `OwnerNodeInfoSchema` fields: `nodeId`, `nodeName`, `hostname`, `platform`, `arch`, `fishVersion: "0.1.0-koi"`, `protocolMajor: 1`, `protocolMinor: 2`, `capabilities: ["stream.binary.v1", "stream.tiers.v1", "takeover.lease.v1", "pointer.v1"]`, `trustedLanCidrs: []`, `keeperStatus`, `adblock` (full disabled `AdblockStats`), `uptimeSec`, `activeSessions`, `maxSessions`.
  - `GET /api/v1/owner/sessions?includeClosed=false`
  - `POST /api/v1/owner/sessions` (spawns/attaches phone session; respects `ownerOnly` / `shareWithAgents`)
  - `DELETE /api/v1/owner/sessions/:sessionId`
  - `POST /api/v1/owner/sessions/:sessionId/pause` & `/resume`
  - `POST /api/v1/owner/sessions/:sessionId/navigate` (`back` → `KEYCODE_BACK`, `reload` → refresh snapshot/frame, `forward` → no-op, `goto` → if `about:blank` return to launcher/Home; if `http://`/`https://` dispatch via authenticated Portal APK `POST /v1/app/open-url` calling `Context.startActivity(Intent(ACTION_VIEW, Uri.parse(url)))` — ZERO `adb shell`!)
  - `GET/POST /api/v1/owner/tokens`, `DELETE /api/v1/owner/tokens/:tokenId`
  - `GET /api/v1/owner/activity?sessionId=&limit=200`
  - `POST /api/v1/owner/keeper/auto-pair` & `/clear` (both return `{ "status": <ConsumerPairStatus> }`)
  - Browser-only compatibility stubs:
    - `GET /api/v1/owner/tls/pins` → `{ "pins": [] }`, `DELETE /api/v1/owner/tls/pins` → `{ "origin": ..., "revoked": false }`
    - `GET /api/v1/owner/tls/pending` → `{ "pending": [] }`, `POST /api/v1/owner/tls/decide` → `404 not_found`
    - `GET /api/v1/owner/adblock/stats` → disabled `AdblockStats`, `POST /api/v1/owner/adblock/policy` → strict schema validate + return disabled `AdblockStats`
    - `/api/v1/owner/sessions/:id/tabs*` → `501` (`internal_error`)
- **Owner WebSocket Hub (`ws_hub.rs`, `binary_frame.rs`, `takeover.rs`):**
  - Negotiates `Sec-WebSocket-Protocol: fish-owner.v1` (`426` otherwise), max `8` clients, `256 KiB` inbound cap.
  - Handshake: `5s` `hello` timeout (close `4008`), requires `protocolMajor == 1` (close `4002`), replies with full `welcome` (`nodeInfo`, `sessions`, `pendingTls: []`, `tlsPins: []`, `recentActivity`).
  - Streaming: per-`(client, session)` credit windows (`thumb=1`, `watch=2`, `takeover=2`), cumulative `stream.ack`, immediate cached frame push on subscribe, `2 MiB` outbound queue drop + `15s` wedged-socket disconnect, periodic `node.metrics` every `10s`.
  - Takeover & Input Translation (`takeover.rs`):
    - `takeover.acquire` (`takeoverId` 16..128 chars, optional `force: true`):
      - Rejects ALL acquires (including `force: true`) with `409 keeper_fill_active` during `keeper_fill`.
      - **Grace Reattach Semantics (Matches `owner-takeover.ts`):** When a session is in `grace_disconnected` and a client sends `takeover.acquire` with the **same `takeoverId`** (no `force` required), Koi MUST cancel the 45s grace timer, rotate `leaseId`, increment `controlEpoch`, re-bind the WebSocket connection, and reply with `takeover.acquired`.
      - `30s` lease renewed by `takeover.heartbeat`, `45s` `grace_disconnected` reconnect window, fail-closed `paused` (`pauseReason: "takeover_disconnect_grace_expired"`) on expiry (clearing any held drag/input state).
    - `takeover.release` (`humanNote`, `pause`) wakes `phone_ask_human` waiters and restores agent access unless `pause: true`.
    - Input mapping (scaled from `(streamWidth, streamHeight)` → clamped `[0, nativeWidth-1] x [0, nativeHeight-1]`):
      - `input.mouse` left `mousePressed` → `mouseMoved` → `mouseReleased`: tap if displacement `< 12px` & duration `< 400ms`, long-press if `< 12px` & `>= 400ms`, smooth drag/swipe gesture otherwise!
      - `input.mouse` right-click `mousePressed`: `KEYCODE_BACK` (ignore right-click `mouseReleased` so Back fires once!).
      - `input.mouse` `mouseWheel`: vertical/horizontal swipe scroll centered at `(x, y)` (positive `deltaY` = wheel down = upward Android touch swipe `y -> y - delta`).
      - `input.key`: maps web `keyDown` `key`/`code` (`Enter`, `Backspace`, `Tab`, `Escape` → `KEYCODE_BACK`, `Home` → `KEYCODE_HOME`, arrows, printable keys) to Android key events or Portal IME (ignoring `keyUp` for printable text so characters never double).
      - `input.insertText`: routes directly through Portal `KoiImeService` `commitText`.
      - `input.navigate`: `back` → `KEYCODE_BACK`; `goto` → `about:blank` returns to Home/launcher; `http://`/`https://` dispatches via authenticated Portal RPC `POST /v1/app/open-url` (ZERO `adb shell`!).
      - `input.viewport`: acknowledged gracefully (phone orientation/resolution remains fixed to scaled device viewport).
  - Live `agent.pointer`: emits `type: "agent.pointer"` with `tabId: "tab_main"`, `x`, `y`, `viewportWidth: streamWidth`, `viewportHeight: streamHeight`, `action` (`click`, `fill`, `fill_secret`, `type`, `scroll`), optional clipped `box`, and `ts` (strictly zero text/labels/secrets!).

### 4.6 `crates/koi-agent-plane`

- **Loopback HTTP Server (`server.rs`):**
  - Strictly binds `127.0.0.1:17422` (non-loopback refused at startup).
  - Bearer auth `ftk_<64-hex>` with per-token `AgentTokenScope { allow_keeper_fill, allow_lan_targets, allow_file_upload }` and per-token session ownership (strictly hides `ownerOnly` sessions!).
  - Endpoints:
    - `GET /health` & `GET /api/v1/health`
    - `GET /api/v1/sessions`
    - `POST /api/v1/tools/:toolName`
    - `POST /mcp` (Streamable HTTP JSON-RPC 2.0: `initialize` supporting `2025-03-26` & `2024-11-05`, `ping`, `tools/list`, `tools/call`, notifications → `202 Accepted` empty body).
- **Compact YAML Snapshot & Element Refs (`snapshot.rs`):**
  - Transforms Portal APK JSON accessibility tree into compact YAML with deterministic sequential refs `@e1`..`@eN` (interactive-only or full tree, `maxChars` default `32_000`), recording each ref's bounding box `(x, y, w, h)` and properties at `uiEpoch`.
  - **Password & Persistent Tainted-Node Redaction:** Any node with `isPassword == true` OR `tainted == true` (tracked by Portal APK on `findFocus(FOCUS_INPUT)` at Keeper commit time, even if a "show password" eye toggle later clears `isPassword` or the secret was a plain-text TOTP/username field!) has its text unconditionally blanked in-APK and rendered as `[REDACTED:keeper]`.
  - Stale ref guard: tools accepting optional `epoch` reject mismatch with `409 stale_ref`.
- **Redacted & Set-of-Mark Annotated Screenshots (`annotate.rs`):**
  - `phone_screenshot` refuses capture during active `keeper_fill` (`409 keeper_fill_active`).
  - **Mandatory Post-Fill Visual Redaction (Fish `getRedactionRects` parity):** Before returning ANY agent screenshot (annotated or unannotated), `phone_screenshot` queries Portal `/v1/tree` for `redactionRects` (all currently visible `isPassword || tainted` node bounds) and ALWAYS paints opaque black redaction boxes over every rect, setting `redacted: true` whenever any box is painted!
  - When `annotated: true`, Set-of-Mark `@eN` bounding boxes and corner labels are drawn AFTER painting opaque redaction masks (using `image` + embedded bitmap/pixel font, zero system font dependencies).
- **Human-in-the-Loop (`ask_human.rs`):**
  - `phone_ask_human` sets session `state = needs_human`, `needsHumanReason` (`captcha`, `mfa`, `payment`, `agent_request`, etc.), `needsHumanMessage`, broadcasts `session.updated` (triggering Fishtank Slot #1 Needs-Input auto-jump + OS notification), and awaits owner `takeover.release` (returning `{ resolved: true, humanNote, state, uiEpoch, controlEpoch }`) or timeout.
- **Complete 17-Tool Catalog (`tools.rs`):**

| # | Tool Name | Purpose & Key Parameters |
|---|---|---|
| 1 | `phone_list` | List managed/attached phones (`includeClosed`) |
| 2 | `phone_create` | Create new Redroid or AVD phone (`backend`, `name`, `profile`, `width`, `height`) |
| 3 | `phone_start` | Boot phone, install/verify Portal APK, start frame stream (`sessionId`) |
| 4 | `phone_stop` | Stop Redroid/AVD or cleanly detach Physical ADB (`sessionId`) |
| 5 | `phone_attach` | Attach an existing ADB serial (`serial`, `label`) |
| 6 | `phone_snapshot` | Compact YAML accessibility tree with `@e1` refs + `uiEpoch` + foreground package/origin |
| 7 | `phone_tap` | Tap `@eN` ref (or `(x, y)`) with optional `epoch`; emits `agent.pointer` `click` |
| 8 | `phone_long_press` | Long-press `@eN` ref (or `(x, y)`, `durationMs`) |
| 9 | `phone_swipe` | Directional swipe (`up`/`down`/`left`/`right`) or `(x1, y1) -> (x2, y2)`, `durationMs`; emits `agent.pointer` `scroll` |
| 10 | `phone_type` | Type non-secret text into `@eN` via Portal IME (`clear`, `submit`); emits `agent.pointer` `type` |
| 11 | `phone_key` | Send Android key (`back`, `home`, `recents`, `enter`, `delete`, `tab`, `escape`, `volume_up`, `volume_down`) |
| 12 | `phone_app_launch` | Launch app by validated package name (`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$`) or strict `https://`/`http://` deep link |
| 13 | `phone_push_media` | Securely push validated local video/image/audio to `/sdcard/DCIM/Koi/` + MediaStore scan (requires `allowFileUpload` scope!) |
| 14 | `phone_screenshot` | Capture JPEG/PNG screenshot (`annotated: bool` for Set-of-Mark badges; returns MCP `image` + metadata) |
| 15 | `phone_fill_secret` | Zero-leak Keeper Tier 3 injection (`sessionId`, `ref`, `secretRef: kpref_...`, `clear`, `submitRef`; requires `allowKeeperFill` scope!) |
| 16 | `phone_ask_human` | Park in `needs_human` (Fishtank Slot #1 jump) and wait for owner Hand Back + `humanNote` |
| 17 | `phone_status` | Return detailed session state, foreground package, mapped Keeper origin, viewport, epochs, and Keeper pair status |

### 4.7 `crates/koi-runtime` & `crates/koi-cli`

- **`koi-runtime`:**
  - Bootstraps `~/.koi/` (`0700` / NTFS owner-only), ensures TLS cert (`node.crt`/`node.key`), generates initial owner (`fown_...`) and agent (`ftk_...`) tokens on first run (saving raw tokens to `~/.koi/owner-token` and `~/.koi/agent-token` with strict owner-only ACLs, storing only SHA-256 hashes in runtime token stores).
  - Writes `~/.koi/runtime.json` (`nodeId`, `nodeName`, `ownerUrl`, `agentUrl`, `certSha256`, `pid`).
  - Attempts non-blocking `keeper_bridge.auto_pair()` on startup (if enabled) and logs non-secret pairing state.
  - Prints a clean startup banner containing the Owner Plane URL, TLS SHA-256 pin, and a ready-to-paste `~/.fishtank/nodes.json` snippet (never printing raw token secrets to stdout unless `--print-pairing-snippet` is explicitly passed or referencing `tokenFilePath`).
- **`koi` CLI (`koi-cli`):**
  - Ultra-low-token CLI mirroring `fish`:
    - `koi phone list|create|start|stop|attach`
    - `koi snapshot <sessionId> [--interactive] [--max-chars N]`
    - `koi tap <sessionId> <@eN|x,y> [--epoch N]`
    - `koi long-press <sessionId> <@eN|x,y> [--duration-ms N]`
    - `koi swipe <sessionId> <up|down|left|right|x1,y1,x2,y2>`
    - `koi type <sessionId> <@eN> <text> [--clear] [--submit]`
    - `koi key <sessionId> <key>`
    - `koi app-launch <sessionId> <package-or-url>`
    - `koi push-media <sessionId> <local-file>`
    - `koi screenshot <sessionId> [--annotated] [--out path]`
    - `koi fill-secret <sessionId> <@eN> <kpref_...> [--submit-ref @eM]`
    - `koi ask-human <sessionId> --reason <reason> --message <msg>`
    - `koi status <sessionId>`
    - `koi owner info|sessions|pause|resume|keeper-pair|keeper-clear|tokens|snippet`
    - `koi mcp` — thin stdio JSON-RPC 2.0 bridge forwarding newline-delimited stdin to `POST http://127.0.0.1:17422/mcp` with `Authorization: Bearer <ftk_...>`, handling `202 Accepted` notifications silently and mapping transport/HTTP errors cleanly into JSON-RPC error envelopes.

### 4.8 Android Companion APK (`android/koi-portal`)

- **Package, Permissions & Build:** `applicationId = "dev.koi.portal"`, `minSdk = 26`, `targetSdk = 34`, Kotlin + Gradle Kotlin DSL, declares `android.permission.INTERNET`, `<queries>` intents (`ACTION_MAIN`/`CATEGORY_LAUNCHER` + `ACTION_VIEW` `http`/`https` for Android 11+ package visibility), and hosts a bounded loopback HTTP/1.1 `ServerSocket` (`127.0.0.1:17499`, max `8` concurrent connections, `soTimeout = 5000ms`, max header `8 KiB`, max body `256 KiB`). Ships both a **debuggable** variant (`koi-portal-debug.apk`, Tier 1 `run-as` zero-`/sdcard` handoff for Redroid/AVDs) and a **release** variant (`koi-portal-release.apk`, Tier 2 Scoped Storage API 30+ for physical phones).
- **Mutual HMAC Auth & Token Lifecycle (`TokenStore.kt`, `TokenReloadReceiver.kt`, `LoopbackServer.kt`):**
  - `TokenReloadReceiver` is declared with `android:exported="true"` AND `android:permission="android.permission.DUMP"` (held by `adb shell` UID 2000, unavailable to normal third-party apps).
  - On startup and on `ACTION_RELOAD_TOKEN`, `TokenStore` checks `filesDir/.session_token` (Tier 1) first, then (ONLY when `Build.VERSION.SDK_INT >= 30`) `getExternalFilesDir(null)/.session_token` (Tier 2). If a valid `^koi_ptk_[0-9a-f]{64}$` file exists, it loads the bytes into RAM, derives domain-separated `hmacKey = SHA256("koi-portal-hmac-v1:" || token)` and `aesKey = SHA256("koi-ime-aes256gcm-v1:" || token)`, resets the LRU seen-nonce cache, and best-effort zero-overwrites + unlinks the file. If NO valid token file is found, `TokenReloadReceiver` is a **no-op** (never clears an already-loaded active RAM token!).
  - Fails closed (`401`) on all endpoints if no session token is loaded.
  - Every request is checked against the bounded per-session LRU seen-nonce cache (size 2048) and verified via constant-time `MessageDigest.isEqual` against `X-Koi-Hmac = HMAC-SHA256(hmacKey, method || "\n" || request_target || "\n" || nonce || "\n" || ts || "\n" || SHA256_hex(body))`, and every response signs `X-Koi-Server-Hmac = HMAC-SHA256(hmacKey, "portal-resp\n" || nonce || "\n" || status || "\n" || SHA256_hex(resp_body))`. Zero tokens or secrets are ever logged to `android.util.Log`.
- **Services:**
  - `KoiAccessibilityService`:
    - Configured with `accessibilityFlags="flagReportViewIds|flagRetrieveInteractiveWindows|flagIncludeNotImportantViews"`, `canRetrieveWindowContent="true"`, `canPerformGestures="true"`.
    - `GET /v1/tree`: walks `rootInActiveWindow` synchronously in `<150ms` (never stalls on continuous animations!), captures `packageName`, `activityName` (tracked via `TYPE_WINDOW_STATE_CHANGED`), screen dimensions, `inWebView` flag (true if any ancestor is `android.webkit.WebView`), pruned UI node list, AND `redactionRects` (screen bounds of all visible `isPassword || tainted` nodes). **In-APK Password & Tainted-Node Redaction:** whenever `node.isPassword == true` OR the node matches the persistent per-session tainted-node registry (recorded on `findFocus(FOCUS_INPUT)` at Keeper commit time — identified by `windowId` + `AccessibilityNodeInfo` identity / resource-id+class fallback so even toggling "show password" eye icon or filling plain-text TOTP/username remains redacted!), sets `text = ""` and `tainted = true` BEFORE JSON serialization and adds its bounds to `redactionRects`!
    - `POST /v1/action/tap`, `/long-press`, `/swipe`, `/touch`, `/global`, `/focus`: dispatches `GestureDescription` (clamping coordinates to `[0, width-1] x [0, height-1]`) or `AccessibilityNodeInfo.performAction`.
    - `POST /v1/app/launch` & `POST /v1/app/open-url`: validates package name (`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$`) or strict `http://`/`https://` URL and calls `Context.startActivity(...)` with `FLAG_ACTIVITY_NEW_TASK` directly in Kotlin (zero shell!).
    - `POST /v1/media/scan`: verifies `File(path).parentFile?.canonicalPath == File("/sdcard/DCIM/Koi").canonicalPath` and basename matches `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` (no leading `.`), then invokes `MediaScannerConnection.scanFile`.
  - `KoiImeService` (`InputMethodService`):
    - `GET /v1/ime/status`: reports `{ inputConnectionReady: Boolean, editorPackage: String? }`.
    - `POST /v1/ime/commit-text`: supports plain non-secret typing (`phone_type`) AND encrypted Keeper commits (`{ expectedPackage, ivB64, ciphertextB64, clear, taintFocus }`). For Keeper commits: decrypts AES-256-GCM (`aesKey`, AAD = `expectedPackage || "\0" || nonce`) directly into a `ByteArray` → UTF-8 decodes into a `CharArray` → atomically verifies `currentInputEditorInfo?.packageName == expectedPackage` (returning `409 package_mismatch` on mismatch!) → marks `KoiAccessibilityService.markFocusedNodeTainted()` → if `clear`, calls `ic.performContextMenuAction(android.R.id.selectAll)` → calls `ic.commitText(CharBuffer.wrap(chars), 1)` → immediately zeroes `ByteArray` and `CharArray` in `finally` (ZERO immutable JVM `String`, ZERO `ClipboardManager`, ZERO `logcat`!).

---

## 5. Non-Negotiable Security Invariants (Council Audit Checklist)

| ID | Invariant | Enforcement Point |
|---|---|---|
| **SEC-01** | **Zero-Leak Keeper Secret Flow** | Secrets exist ONLY in `koi-runtime` RAM (`Zeroizing<Vec<u8>>`), AES-256-GCM ciphertext over loopback, and `KoiImeService` transient `ByteArray`/`CharArray` (wiped in `finally`; zero immutable JVM `String`). Never in CLI argv, ADB shell commands, Android clipboard, `logcat`, snapshots, screenshots, activity logs, or HTTP error messages. |
| **SEC-02** | **Non-Preemptible `keeper_fill` & Privacy Mask** | Exclusive `keeper_fill` lock rejects concurrent agent tools & ALL Owner `takeover.acquire` (including `force: true`) with `409 keeper_fill_active`. `privacy.mask: true` emitted and video frames suppressed BEFORE secret redemption, cleared ONLY after injection + frame flush. |
| **SEC-03** | **Atomic Foreground Package & WebView Origin Binding** | `phone_fill_secret` checks live foreground package, rejects `android.webkit.WebView` targets by default, focuses & checks `/v1/ime/status` BEFORE redeeming from Keeper, verifies Keeper returned `origin`, `consumer_id`, and allowed `field`, and `KoiImeService` atomically verifies `currentInputEditorInfo?.packageName == expectedPackage` right before `ic.commitText`. |
| **SEC-04** | **Permanent `secretTainted`, Tainted-Node & Visual Redaction** | Portal APK strips `text` whenever `node.isPassword == true` OR the node is in the persistent tainted-node registry (recorded via `findFocus(FOCUS_INPUT)` at Keeper commit time — protecting even against "show password" eye toggles and plain-text TOTP/username fields!) and emits `redactionRects`. `koi-agent-plane` renders `[REDACTED:keeper]`, permanently sets `secretTainted = true`, and `phone_screenshot` ALWAYS paints opaque black boxes over every `redactionRect` before returning or annotating. |
| **SEC-05** | **Mutually Authenticated Loopback-Only Portal APK** | `dev.koi.portal` binds ONLY `127.0.0.1:17499` (bounded concurrency + `5s` socket timeout + `8 KiB` headers), fails closed until provisioned (Tier 1 `run-as` stdin or Tier 2 API 30+ Scoped Storage + `android.permission.DUMP` receiver), verifies mutual HMAC-SHA256 on every request/response (raw token never sent over HTTP), and AES-256-GCM encrypts IME secret commits. |
| **SEC-06** | **Zero Shell Injection in ADB / Media Push / Deep Links** | App launches & `ACTION_VIEW` deep links route via Portal RPC (`startActivity`). Any remaining `adb shell` command with dynamic args rejects NUL/CR/LF and POSIX-single-quotes every arg; `serial` is regex-validated. `push-media` checks `symlink_metadata` + Windows `FILE_ATTRIBUTE_REPARSE_POINT` on uncanonicalized path and ALL ancestors BEFORE `canonicalize`, enforces extension allowlist & `<= 512 MiB`, sanitizes filename, and scans via canonicalized Portal RPC. |
| **SEC-07** | **Owner Plane TLS 1.3 + Cross-Plane Isolation** | Compile-time & runtime TLS 1.3 (`rustls` + `ring` ONLY — zero `aws-lc-rs`, zero `tls12`). `fown_` tokens cannot access Agent Plane; `ftk_` tokens cannot access Owner Plane; `ownerOnly` sessions are completely invisible to agents. Non-loopback Owner binds require explicit CIDRs (rejecting `0.0.0.0/0`, `::/0`). |
| **SEC-08** | **Takeover Lease Fencing, Grace Reattach & Fail-Closed Pause** | Every remote input validates `(leaseId, controlEpoch)`. Unclean disconnect enters `45s` `grace_disconnected`; matching `takeoverId` reattaches cleanly (rotating `leaseId`); grace expiry releases held inputs, increments `controlEpoch`/`uiEpoch`, and parks session fail-closed in `paused`. |
| **SEC-09** | **Keeper Install-Root Compliance** | Packaging installs `koi-runtime` to `/opt/koi/koi-runtime` (root-owned, `0755`, systemd user service) on Linux and `%LOCALAPPDATA%\Programs\Koi\koi-runtime.exe` or `%ProgramFiles%\Koi\koi-runtime.exe` on Windows so Keeper's `validate_pairable_autonomous_exe_path` accepts autonomous pairing unmodified. |
| **SEC-10** | **Strict Zero-PII Repository Hygiene** | Zero owner names, personal handles/emails, personal filesystem paths, private LAN IPs, MACs, or private infrastructure hostnames in any source file, doc, test fixture, or git commit metadata. |

---

## 6. Parallel Slice Ownership Map (Wave 2 Freeze + Wave 3 Disjoint Fan-Out)

To guarantee zero merge conflicts and zero compile-dependency drift across parallel builders:

- **Wave 2 (M1 — Frozen Foundation, Single Worker BEFORE Wave 3 Fan-Out):**
  - Creates & freezes root `Cargo.toml` (declaring ALL `[workspace.dependencies]` with `ring`-only `rustls`, zero `tls12`, `tokio-tungstenite` `default-features = false, features = ["handshake"]`), minimal compiling stub `Cargo.toml` + `src/lib.rs`/`src/main.rs` for all 8 workspace member crates (so Wave 3 workers can run `cargo test -p <crate>` immediately without touching root `Cargo.toml`), and ALL of `crates/koi-core/**` (config, errors, `SessionState`, `ViewportScaler`, bijective `OriginMapper`, `Redactor`, all protocol DTOs, AND cross-slice async traits: `AdbExec`, `PortalClient`, `FrameSource`, `PrivacyMaskSink`, `SessionEventBus`, `PhoneBackend`, `KeeperBridge`).
  - During Wave 3, root `Cargo.toml` and `crates/koi-core/**` are **READ-ONLY**! Each Wave 3 worker edits ONLY its own crate(s)' `Cargo.toml` (referencing `workspace = true`) and source files; Wave 4 regenerates the final workspace `Cargo.lock`.

- **Wave 3 (M2 — 4 Strictly Disjoint Parallel Slices):**

| Slice | Exclusive Owner Scope (Read-Only Elsewhere) | Deliverables & Unit Tests |
|---|---|---|
| **Slice A — Keeper Bridge & Phone Backends** | `crates/koi-keeper-bridge/**`, `crates/koi-backends/**` | Cross-OS Keeper IPC client (Linux UDS + Windows Named Pipe mock tests, autonomous-only pair-once), `keeper_fill` coordinator (using `koi-core` traits), `RedroidBackend`, `AvdBackend`, `PhysicalAdbBackend`. |
| **Slice B — ADB Controller & Android Portal APK** | `crates/koi-adb/**`, `android/koi-portal/**` | Validated/POSIX-quoted ADB client, mutual-HMAC + AES-256-GCM Portal client + Tier 1/Tier 2 API 30+ token handoff, pre-canonicalize ancestor symlink-safe `push-media`, `scrcpy-server` (`scid=%08x`, `max_size<=2160`, SOF parsing, rotation) + FFmpeg + `screencap` `FrameSource`, complete Kotlin/Gradle `dev.koi.portal` APK (`KoiAccessibilityService`, `KoiImeService`, `android.permission.DUMP` receiver, Gradle unit tests + debug & release APK builds). |
| **Slice C — Fish Owner Plane `v1.2`** | `crates/koi-owner-plane/**` | TLS 1.3 (`rustls` + `ring`) self-signed ECDSA P-256 cert generator (`OU=fish-node`, non-rotating pin on SAN drift), Owner auth/rate-limiter/CIDR guards, complete `/api/v1/owner/*` REST (full `OwnerNodeInfo` + `{ status }` Keeper envelopes + browser stubs), `WSS /ws/v1/owner` hub (`fish-owner.v1`), 22-byte binary `FT` frame encoder (passing ALL `contract-vectors/v1.json` tests!), credit windows, takeover lease/grace-reattach/fail-closed pause state machine, mouse/drag/wheel/key/navigate translator, `agent.pointer` (`tabId: "tab_main"`). |
| **Slice D — Agent Plane & CLI** | `crates/koi-agent-plane/**`, `crates/koi-cli/**` | Loopback Agent Plane HTTP server (`:17422`), Streamable HTTP MCP (`POST /mcp`), REST `/api/v1/tools/:toolName`, all 17 tools (coded against `koi-core` traits), compact `@eN` YAML snapshot renderer + `[REDACTED:keeper]`, Set-of-Mark annotated screenshot drawer, `phone_ask_human`, `koi` CLI + `koi mcp` stdio bridge + pinned TLS 1.3 `koi owner` client. |

- **Wave 4 (M3 — Integration, Runtime Wiring & Verification):**
  - Owns `crates/koi-runtime/**` (concrete daemon wiring, bootstrap, Layer 1 strict `nodes.json` snippet printer), `Cargo.lock`, `.forgejo/workflows/**`, `docs/SECURITY.md`, packaging scripts (`systemd` **user** unit, `install.sh`, `install.ps1`, `.deb`), cross-crate integration tests, Fish `@fish/protocol` schema conformance verification, `cargo tree --workspace --target all -e normal,build` zero-`aws-lc` gate, and live E2E checks!

---

## 7. Milestones & Verification Matrix

### Milestones

- **M0 — Design & Plan Council Review (Current):** Verified protocol specs, `docs/PLAN.md` approved by 3-model Council.
- **M1 — Workspace Skeleton & Shared Traits:** Workspace `Cargo.toml` (`ring`-only `rustls`) + trait boundaries so Slices A–D compile cleanly in parallel.
- **M2 — Parallel Slice Implementation (Slices A, B, C, D):** All 8 Rust crates + `android/koi-portal` Kotlin APK with comprehensive unit/mock tests.
- **M3 — Integration & Cross-OS Verification:**
  - `cargo test --workspace` green on Linux AND Windows 11 MSVC.
  - `cargo clippy --workspace --all-targets -- -D warnings` clean.
  - Zero `aws-lc-rs`/`aws-lc-sys` verified via `cargo tree`.
  - Binary frame encoder tested byte-for-byte against Fish `contract-vectors/v1.json`.
  - Android `koi-portal.apk` compiled cleanly via Gradle.
- **M4 — Live Hardening & End-to-End Integration:**
  - Live Linux Redroid Docker boot + `koi-portal.apk` install + `<150ms` `@eN` snapshot + live JPEG frames.
  - Live **unmodified Fishtank `v0.4.2`** connection to `koi-runtime` (`:17423`): verify pane renders, tab bar hidden, `agent.pointer` overlays animate, `phone_ask_human` triggers Slot #1 jump, interactive takeover click/drag/type/right-click-back + Hand Back work end-to-end.
  - Live **unmodified Keeper `v0.5.0`** pairing (`/opt/koi/koi-runtime` on Linux; `%LOCALAPPDATA%\Programs\Koi\koi-runtime.exe` on Windows) + end-to-end `phone_fill_secret` verifying privacy mask, direct IME injection, zero logcat/clipboard leak, and `secretTainted: true`.
  - Live Windows 11 AVD / Physical ADB smoke test.
- **M5 — Post-Milestone Council Audit, Packaging & Forgejo CI/Release:**
  - 3-model security & architecture Council sign-off.
  - Zero-PII repository scan across all tracked files and git history.
  - Forgejo CI + tagged `v0.1.0` Release publishing.

### Verification Matrix

| Verification Gate | Automated Test / Command | Pass Criteria |
|---|---|---|
| **Protocol Contract Vectors** | `cargo test -p koi-owner-plane contract_vectors` | 100% match on valid & invalid 22-byte binary `FT` frames + WS/REST DTOs |
| **Origin Mapper DNS Safety** | `cargo test -p koi-core origin_map` | Built-in social apps + case/underscore/63-vs-64-char/disjoint `p...p` vs `t...t` tests pass Keeper DNS validator |
| **Keeper IPC (Linux + Windows)** | `cargo test -p koi-keeper-bridge` | Mock UDS / Named Pipe tests for `next_pair_consumer`, `consumer_ping`, `consumer_redeem_secret_ref`, origin mismatch rejection, `Zeroizing` drop |
| **Security Guards & Tainted Redaction** | `cargo test --workspace security` | Rejects cross-plane tokens, `Origin`/`Sec-Fetch-Site`/`?token=`, `0.0.0.0/0`, symlinks in `push-media`, `javascript:`/`file:` in `goto`, `takeover.acquire` during `keeper_fill`, `height > 2160` clamping; verifies password eye-toggle reveal and plain-text TOTP fields remain redacted in both `/v1/tree` snapshots and `phone_screenshot` opaque boxes |
| **Zero `aws-lc-rs` Check** | `cargo tree --workspace --target all -e normal,build` (grep on Linux / `Select-String` on Windows failing on `aws-lc-(rs\|sys)`) | Exit code 0 (zero occurrences across Linux & Windows targets) |
| **Android APK Build & Tests** | `./gradlew testDebugUnitTest assembleDebug assembleRelease` | Unit tests pass (mutual HMAC auth, AES-GCM IME commit, password blanking, media-scan canonical path guard) + debug & release APKs produced |
| **Live Fishtank + Keeper E2E** | Live Redroid + Fishtank `v0.4.2` + Keeper `v0.5.0` | Tile streams, takeover works, `phone_fill_secret` injects secret with zero leaks |
| **Zero-PII Audit** | Regex + git log audit across repo | Zero personal names, emails, private LAN IPs, hostnames, or secrets |

---

## 8. Packaging & Forgejo CI / Release Plan

### Release Artifacts (`v0.1.0`)

1. **Linux (`x86_64-unknown-linux-gnu`):**
   - `koi-v0.1.0-linux-x86_64.tar.gz` — contains `koi-runtime`, `koi`, `koi-portal-debug.apk`, `koi-portal-release.apk`, `systemd/koi-runtime.service` (**systemd user service** so it reaches `$XDG_RUNTIME_DIR/keeper/` and creates owner-readable token files), and `install.sh` (installs root-owned `0755` `/opt/koi/koi-runtime` + `/usr/local/bin/koi` symlink so Keeper autonomous pairing works immediately).
   - `koi_0.1.0_amd64.deb` — Debian/Ubuntu package installing `/opt/koi/koi-runtime` (root-owned `0755`), `/usr/bin/koi`, `/opt/koi/koi-portal-debug.apk`, `/opt/koi/koi-portal-release.apk`, and systemd **user** unit (`/usr/lib/systemd/user/koi-runtime.service`).
2. **Windows (`x86_64-pc-windows-msvc`):**
   - `koi-v0.1.0-windows-x86_64.zip` — contains `koi-runtime.exe`, `koi.exe`, `koi-portal-debug.apk`, `koi-portal-release.apk`, and ASCII-only `install.ps1` (installs to `%LOCALAPPDATA%\Programs\Koi\koi-runtime.exe` + adds to user PATH so Keeper autonomous pairing works immediately).
   - `koi-v0.1.0-windows-x86_64.msi` (optional WiX/cargo-wix if WiX toolset is present on Windows runner, otherwise `.zip` + `install.ps1`).
3. **Android Companion:**
   - `koi-portal-v0.1.0-debug.apk` (Tier 1 `run-as` for Redroid/AVD emulators) and `koi-portal-v0.1.0-release.apk` (Tier 2 API 30+ Scoped Storage for physical devices).
4. **Checksums:**
   - `SHA256SUMS.txt` covering every release artifact.

### Forgejo Workflows

- **`.forgejo/workflows/ci.yml`** (runs on push & PR):
  - `check-linux`: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, zero-`aws-lc-rs` check, zero-PII check.
  - `check-windows`: `cargo test --workspace` on Windows MSVC runner (`ring`-only verification).
  - `build-apk`: Gradle unit tests + `assembleDebug` / `assembleRelease` for `android/koi-portal`.
- **`.forgejo/workflows/release.yml`** (runs on `v*` tag push):
  - Builds Linux `.tar.gz` & `.deb`, Windows `.zip` (and `.msi` if available), and `koi-portal-v<ver>.apk`.
  - Computes `SHA256SUMS.txt` and publishes Forgejo Release with all artifacts attached.

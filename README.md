# Koi

**Koi** is a Keeper-native Android Agent Runtime that speaks the **Fish Owner Plane `v1.2`** protocol so Android phones (Redroid Docker containers, Android Studio AVD emulators, and USB/TCP physical devices) appear as live, interactive panes inside unmodified **Fishtank `v0.4.2`**, while giving AI agents an ultra-low-token CLI (`koi`) and Streamable HTTP / stdio MCP surface with zero-leak **Keeper `v0.5.0`** credential injection.

## Architecture Overview

- **Rust Workspace (`crates/`):**
  - `koi-core` — shared domain types, config, session state machine, security policy, and deterministic Android package-to-HTTPS origin mapper.
  - `koi-adb` — cross-platform ADB controller, safe media push, Portal APK bridge, and `scrcpy-server` / fallback JPEG frame pipeline.
  - `koi-backends` — `PhoneBackend` implementations for Linux Redroid Docker, Windows/Linux Android AVD, and physical ADB devices.
  - `koi-keeper-bridge` — unmodified Keeper `v0.5.0` IPC client (Linux Unix sockets + Windows Named Pipes) with RAM-only `zeroize` secret handling and non-preemptible `keeper_fill`.
  - `koi-owner-plane` — TLS 1.3 (`rustls` + `ring`) Fish Owner Plane `v1.2` HTTP + WSS server (`:17423`) with 22-byte binary `FT` frames, takeover leases, and live `agent.pointer` telemetry.
  - `koi-agent-plane` — loopback-only Agent Plane (`127.0.0.1:17422`) with Streamable HTTP MCP (`POST /mcp`), REST tool API, compact `@eN` YAML snapshots, Set-of-Mark annotated screenshots, and `phone_ask_human`.
  - `koi-runtime` — daemon binary (`koi-runtime`).
  - `koi-cli` — ultra-low-token CLI & `koi mcp` stdio bridge (`koi`).
- **Android Companion APK (`android/koi-portal`):**
  - `dev.koi.portal` — minimal Kotlin APK hosting an authenticated loopback-only HTTP server (`127.0.0.1`), `KoiAccessibilityService` (fast UI tree with in-APK password redaction), and `KoiImeService` (direct `InputConnection.commitText` with zero argv/clipboard/logcat leaks).

## Documentation

See [`docs/PLAN.md`](docs/PLAN.md) for the authoritative v0.1.0 architecture, verified wire contracts, security invariants, parallel build plan, and verification matrix.

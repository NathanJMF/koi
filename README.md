# Koi

**Koi** is a Keeper-native Android Agent Runtime that speaks the **Fish Owner Plane `v1.2`** protocol so Android phones (ReDroid Docker containers, official Android Studio AVD emulators, and USB/TCP physical devices) appear as live, interactive panes inside unmodified **Fishtank `v0.4.2`**, while giving AI agents an ultra-low-token CLI (`koi`) and Streamable HTTP / stdio MCP surface with zero-leak **Keeper `v0.5.0`** credential injection.

---

## 1-Step Backend Decision Tree (Start Here)

Pick **one** backend before installing — **do not try to run ReDroid on Windows or macOS**:

| Your Machine / Use Case | Pick This Backend | First Action |
| --- | --- | --- |
| **Windows 11 / macOS Desktop or Laptop** (has iGPU or dGPU) | **Official Android Emulator (AVD)** | Install Android SDK (`platform-tools`, `emulator`, `cmdline-tools`), start an AVD, run `install.ps1` -> `koi-runtime.exe` -> `koi phone attach emulator-5554` (or `koi phone create --backend avd`). **Never use ReDroid on Windows Docker Desktop.** |
| **Linux Server (Headless / Multi-Phone Farm)** (CPU-only or GPU) | **ReDroid (Docker)** | Enable kernel `binderfs` + Docker + `adb`, install Koi `.deb` or `.tar.gz`, start `koi-runtime.service` -> `koi phone create --backend redroid`. |
| **Any OS + Physical Android Handset** (Play Integrity / anti-emulator bypass) | **Physical Phone over USB ADB** | Enable USB Debugging, verify `adb devices`, start `koi-runtime` -> `koi phone attach <serial>`. |

---

## Recommended Android Emulators & Backends

| Platform & Hardware | Recommended Backend | Why It Fits | Key Notes |
| --- | --- | --- | --- |
| **Linux Servers / Headless Multi-Phone Farms** *(CPU-only or GPU)* | **ReDroid (Docker)** — `redroid/redroid:14.0.0_64only-latest` | Built-in 64-bit `libndk_translation` (ARM64 APKs on x86_64), uses host `binderfs` + `androidboot.use_memfd=true`, `~1.4 GiB` RAM idle per phone, `720×1280 @ 20fps` SwiftShader (`guest` GPU) friendly, high multi-phone density. | Linux-only (`koi-runtime` registers `redroid` only on Linux). Ships without Google Play by default — add Aurora Store + MicroG or MindTheGapps for Play Store / Google Sign-In (configure custom image tags under `[redroid_images]` in `~/.koi/config.toml`). |
| **Windows 11 / macOS / Desktop Linux** *(with iGPU or dGPU)* | **Official Android Emulator (AVD)** *(Android Studio / `sdkmanager`)* | Hardware GPU acceleration (Vulkan/ANGLE via `-gpu auto`), official Google Play Store system images (`google_apis_playstore`) out of the box, fast Quick Boot snapshots. | Best choice for developer laptops and desktops. Attach an already-running AVD with `koi phone attach emulator-5554`, or let Koi manage AVDs (`koi_<id>`) via `koi phone create --backend avd`. |
| **Apps Requiring Hardware Play Integrity / Anti-Emulator Bypass** *(any OS)* | **Physical Android Phone over USB ADB** | Passes real hardware attestation and uses hardware video encoding while keeping the exact same `koi` CLI/MCP, Keeper zero-leak IME (`KoiImeService`), and Fishtank takeover pane. | `koi phone stop` detaches cleanly only — it never powers off or reboots physical handsets. |

**Specialist alternatives:**
- **AOSP Cuttlefish** — consider on nested KVM Linux hosts when you specifically need virtual camera, GPS, or cellular modem simulation.
- **Waydroid** — lightweight option for single-instance Linux desktop setups (not intended for isolated multi-phone server farms).

---

## Prerequisites: Required vs. Optional

### Required Prerequisites
1. **`adb` (Android Platform Tools):** Required on all OSes. Koi resolves `adb` / `adb.exe` automatically in priority order:
   1. `adb_path` in `~/.koi/config.toml`
   2. Host `PATH`
   3. `ANDROID_HOME` or `ANDROID_SDK_ROOT` (`platform-tools/`)
   4. OS default SDK path (`%LOCALAPPDATA%\Android\Sdk\platform-tools\` on Windows, `~/Android/Sdk/platform-tools/` on Linux/macOS)
2. **Backend runtime for your chosen option:**
   - **AVD:** Android SDK (`platform-tools`, `emulator`, `cmdline-tools` with `sdkmanager`/`avdmanager`, and an x86_64 Android system image). Koi auto-discovers the SDK from `ANDROID_HOME` -> `ANDROID_SDK_ROOT` -> `%LOCALAPPDATA%\Android\Sdk` (Windows) / `~/Android/Sdk` (Linux/macOS).
   - **ReDroid (Linux only):** Docker Engine + Linux kernel `binderfs` mounted at `/dev/binderfs` (`/dev/binderfs/binder-control` must exist).
   - **Physical USB:** Android handset with **Developer options -> USB debugging** enabled and authorized via `adb devices`.
3. **Koi Portal Companion APK (`koi-portal-debug.apk` or `koi-portal-release.apk`):** Installed automatically onto each phone on first attach (`dev.koi.portal`, providing `KoiAccessibilityService` and `KoiImeService`). Auto-discovered from `portal_apk_path` in `~/.koi/config.toml`, adjacent to `koi-runtime`, `/opt/koi/` (Linux), or `%LOCALAPPDATA%\Programs\Koi\` (Windows). *(Bundled in Linux release packages when built with the Android SDK; can also be built from `android/koi-portal` with Gradle.)*

### Optional Performance & Ecosystem Integrations
- **Smooth 20 fps Live Video (`scrcpy-server` + `ffmpeg`) — Optional:**
  - Koi auto-discovers `scrcpy-server` / `scrcpy-server.jar` (adjacent to `koi-runtime`, `/opt/koi/`, `/usr/share/scrcpy/`, `%LOCALAPPDATA%\Programs\Koi\`, or `scrcpy_server_path` in `~/.koi/config.toml`) and `ffmpeg` on `PATH` (or `ffmpeg_path`).
  - **If either is absent, Koi automatically falls back to `adb screencap` (~2 fps)** — you do not need `scrcpy-server` or `ffmpeg` just to install and run Koi.
- **Keeper `v0.5.0` — Optional:** Enables zero-leak `koi fill-secret` credential injection directly into `KoiImeService`. Requires running `koi-runtime` from its trusted install root (`%LOCALAPPDATA%\Programs\Koi\koi-runtime.exe` on Windows; root-owned `0755` `/opt/koi/koi-runtime` on Linux).
- **Fishtank `v0.4.2` — Optional:** Enables remote live GUI monitoring and interactive human takeover over TLS 1.3 (`:17423`). Print your ready-to-paste `~/.fishtank/nodes.json` entry with `koi-runtime --print-pairing-snippet` (or `koi owner snippet` while running).

---

## Install & First-Phone Quickstart

### Option A: Windows 11 (or macOS / Desktop Linux with GPU) + Official Android Emulator (AVD)

1. **Install Android SDK & create/start an AVD** (via Android Studio Device Manager, or CLI):
   ```powershell
   # Ensure Android SDK tools are on PATH (default SDK root on Windows: %LOCALAPPDATA%\Android\Sdk)
   $env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
   $env:Path += ";$env:ANDROID_HOME\platform-tools;$env:ANDROID_HOME\emulator;$env:ANDROID_HOME\cmdline-tools\latest\bin"

   # Install Android 14 system image (use google_apis_playstore for Play Store, or google_apis for Koi-managed AVDs)
   sdkmanager "platform-tools" "emulator" "system-images;android-34;google_apis_playstore;x86_64"

   # Create and boot a hardware-accelerated AVD
   avdmanager create avd -n koi_pixel -k "system-images;android-34;google_apis_playstore;x86_64" -d pixel_6
   emulator -avd koi_pixel -gpu auto
   ```
   In another terminal, wait until the emulator finishes booting and verify ADB sees it:
   ```powershell
   adb devices
   # Expected:
   # emulator-5554   device
   ```

2. **Install Koi on Windows (`koi-v0.1.0-windows-x86_64.zip`):**
   Download and extract `koi-v0.1.0-windows-x86_64.zip` from Releases, then run the installer from the extracted folder:
   ```powershell
   .\install.ps1
   ```
   This installs `koi-runtime.exe` and `koi.exe` into `%LOCALAPPDATA%\Programs\Koi\` (the Keeper-trusted root) and adds it to your User `PATH`. **Open a new terminal** (or refresh `$env:Path`) before running `koi`.

3. **Start `koi-runtime.exe` and connect your AVD:**
   ```powershell
   # Terminal 1: start the Koi daemon (keep running)
   koi-runtime.exe

   # Terminal 2: attach the running AVD (recommended when using a Play Store AVD)
   koi phone attach emulator-5554 --label pixel-avd
   ```
   *(Alternatively, to let Koi create and start its own managed `koi_<id>` AVD using `system-images;android-34;google_apis;x86_64`, run `koi phone create --backend avd --name dev-01` followed by `koi phone start <sessionId>`.)*

---

### Option B: Linux Server (Headless / Docker) + ReDroid

1. **Install kernel `binderfs`, Docker, and ADB** *(Ubuntu / Debian example; `ffmpeg` is optional for 20 fps scrcpy streaming)*:
   ```bash
   sudo apt-get update
   sudo apt-get install -y "linux-modules-extra-$(uname -r)" docker.io android-tools-adb ffmpeg

   # Enable binderfs (required by ReDroid)
   sudo modprobe binder_linux devices="binder,hwbinder,vndbinder"
   sudo mkdir -p /dev/binderfs
   sudo mount -t binder binder /dev/binderfs
   ls -l /dev/binderfs/binder-control

   # Persist binderfs across reboots
   echo "binder_linux" | sudo tee /etc/modules-load.d/binder.conf
   echo "binder /dev/binderfs binder nofail 0 0" | sudo tee -a /etc/fstab

   # Allow your user to talk to Docker (log out/in or run `newgrp docker`)
   sudo usermod -aG docker "$USER"

   # Pre-pull the default ReDroid Android 14 image (ships built-in ARM64 libndk_translation)
   docker pull redroid/redroid:14.0.0_64only-latest
   ```
   *(Koi automatically passes `-p 127.0.0.1:<port>:5555`, `-v /dev/binderfs:/dev/binderfs`, `androidboot.redroid_gpu_mode=guest`, and `androidboot.use_memfd=true` when creating containers.)*

2. **Install Koi (`.deb` or `.tar.gz`):**
   - **Debian / Ubuntu `.deb`:**
     ```bash
     sudo apt install ./koi_0.1.0_amd64.deb
     ```
   - **Generic Linux `.tar.gz`:**
     ```bash
     tar -xzf koi-v0.1.0-linux-x86_64.tar.gz
     cd koi-v0.1.0-linux-x86_64
     sudo bash install.sh
     ```
   Both install `/opt/koi/koi-runtime` (`root:root 0755`, Keeper-trusted), `koi` on `PATH`, and the `koi-runtime.service` systemd user unit.

3. **Start `koi-runtime` as your regular user (NOT root) and create your first phone:**
   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now koi-runtime.service

   koi phone create --backend redroid --name phone-01
   koi phone start <sessionId>
   ```

---

### Option C: Any OS + Physical Android Phone (USB ADB)

1. On the Android phone: open **Settings -> About phone**, tap **Build number** 7 times, then open **Settings -> System -> Developer options** and enable **USB debugging**.
2. Plug the phone into your computer via USB, tap **Allow** on the on-screen USB debugging prompt, and verify ADB sees it:
   ```bash
   adb devices
   # Expected:
   # <device-serial>   device
   ```
3. Install and start `koi-runtime` (per Option A on Windows or Option B on Linux), then attach the phone:
   ```bash
   koi phone attach <device-serial> --label handset-01
   ```

---

## Verify Your Install (3 Commands)

Once `koi-runtime` is running, verify the CLI, Owner Plane (`:17423`), and Agent Plane (`127.0.0.1:17422`) with three commands:

```bash
# 1. Confirm the CLI binary is installed and on PATH
koi --version

# 2. Confirm koi-runtime is running and TLS 1.3 Owner Plane responds
koi owner info

# 3. Confirm Agent Plane responds and list active phone sessions
koi phone list
```

After creating or attaching a session, inspect it with `koi status <sessionId>` and test a low-token UI snapshot with `koi snapshot <sessionId> --interactive`. To check raw Android connectivity before attaching, run `adb devices`.

---

## Common Pitfalls & Troubleshooting

- **Do NOT use ReDroid on Windows Docker Desktop or macOS:** ReDroid depends on a Linux host kernel with `/dev/binderfs/binder-control`, and `koi-runtime` only enables the `redroid` backend on Linux. On Windows/macOS, always use **Official Android Emulator (AVD)** or **Physical USB ADB**.
- **Windows `PATH` does not update in your existing terminal after `install.ps1`:** Open a brand-new PowerShell window, or reload `PATH` in place:
  ```powershell
  $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
  ```
- **Keeper `fill-secret` rejects `koi-runtime`:** Keeper `v0.5.0` pins consumer executable paths. Always run the installed binary at `%LOCALAPPDATA%\Programs\Koi\koi-runtime.exe` (Windows) or root-owned `0755` `/opt/koi/koi-runtime` (Linux) — never from a `target\debug\` or temporary directory.
- **Linux permissions / Keeper IPC unreachable:** Install with `sudo`, but **run `koi-runtime` as your regular user** (`systemctl --user enable --now koi-runtime.service`), not as `root`, so `~/.koi/` tokens and your user Keeper socket are reachable.
- **ReDroid fails after a Linux reboot (`binder-control` missing):** Make sure `binder_linux` is listed in `/etc/modules-load.d/binder.conf` and `binder /dev/binderfs binder nofail 0 0` is in `/etc/fstab`.
- **Config, state, and environment overrides:** Koi stores state, auto-generated `agent-token` / `owner-token`, `runtime.json`, TLS certificates, and optional `config.toml` in `~/.koi/` (`%USERPROFILE%\.koi\` on Windows). CLI connections honor `KOI_AGENT_URL`, `KOI_AGENT_TOKEN`, `KOI_OWNER_URL`, `KOI_OWNER_TOKEN`, and `KOI_OWNER_CERT_SHA256`.

---

## Architecture Overview

- **Rust Workspace (`crates/`):**
  - `koi-core` — shared domain types, config, session state machine, security policy, and deterministic Android package-to-HTTPS origin mapper.
  - `koi-adb` — cross-platform ADB controller, safe media push, Portal APK bridge, and `scrcpy-server` / fallback JPEG frame pipeline.
  - `koi-backends` — `PhoneBackend` implementations for Linux ReDroid Docker, Windows/Linux Android AVD, and physical ADB devices.
  - `koi-keeper-bridge` — unmodified Keeper `v0.5.0` IPC client (Linux Unix sockets + Windows Named Pipes) with RAM-only `zeroize` secret handling and non-preemptible `keeper_fill`.
  - `koi-owner-plane` — TLS 1.3 (`rustls` + `ring`) Fish Owner Plane `v1.2` HTTP + WSS server (`:17423`) with 22-byte binary `FT` frames, takeover leases, and live `agent.pointer` telemetry.
  - `koi-agent-plane` — loopback-only Agent Plane (`127.0.0.1:17422`) with Streamable HTTP MCP (`POST /mcp`), REST tool API, compact `@eN` YAML snapshots, Set-of-Mark annotated screenshots, and `phone_ask_human`.
  - `koi-runtime` — daemon binary (`koi-runtime`).
  - `koi-cli` — ultra-low-token CLI & `koi mcp` stdio bridge (`koi`).
- **Android Companion APK (`android/koi-portal`):**
  - `dev.koi.portal` — minimal Kotlin APK hosting an authenticated loopback-only HTTP server (`127.0.0.1`), `KoiAccessibilityService` (fast UI tree with in-APK password redaction), and `KoiImeService` (direct `InputConnection.commitText` with zero argv/clipboard/logcat leaks).

## Documentation

- [`docs/PLAN.md`](docs/PLAN.md) — authoritative v0.1.0 architecture, verified wire contracts, security invariants, parallel build plan, and verification matrix.
- [`docs/SECURITY.md`](docs/SECURITY.md) — threat model, trust boundaries, TLS 1.3 / Keeper zero-leak guarantees, and deployment hardening.

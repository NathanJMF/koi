//! Cross-platform validated ADB command execution (`AdbClient` implementing [`koi_core::AdbExec`]).

use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use koi_core::{
    posix_single_quote, validate_adb_serial, AdbDevice, AdbExec, KoiConfig, KoiError, KoiResult,
    Redactor,
};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::timeout;
use tracing::debug;

/// Android package identifier for the Koi Portal companion APK.
pub const PORTAL_PACKAGE: &str = "dev.koi.portal";
/// AccessibilityService component registered by `dev.koi.portal`.
pub const PORTAL_ACCESSIBILITY_SERVICE: &str = "dev.koi.portal/.KoiAccessibilityService";
/// Fully qualified AccessibilityService component form that Android Settings may store.
pub const PORTAL_ACCESSIBILITY_SERVICE_FQCN: &str =
    "dev.koi.portal/dev.koi.portal.KoiAccessibilityService";
/// InputMethodService component registered by `dev.koi.portal`.
pub const PORTAL_IME_SERVICE: &str = "dev.koi.portal/.KoiImeService";

/// Default timeout for standard ADB commands.
pub const DEFAULT_ADB_TIMEOUT: Duration = Duration::from_secs(30);
/// Extended timeout for large transfers (`push`, `install`).
pub const TRANSFER_ADB_TIMEOUT: Duration = Duration::from_secs(120);

/// Resolves the host `adb` binary path using priority:
/// 1. Explicit `configured_path` (from `KoiConfig::adb_path`)
/// 2. `PATH` environment variable
/// 3. `ANDROID_HOME` / `ANDROID_SDK_ROOT` (`platform-tools/adb(.exe)`)
/// 4. Standard per-OS SDK fallback (`%LOCALAPPDATA%/Android/Sdk` or `~/Android/Sdk`)
/// 5. Bare `"adb"` / `"adb.exe"` fallback so `Command` performs OS lookup.
pub fn resolve_adb_binary(configured_path: Option<&Path>) -> PathBuf {
    if let Some(path) = configured_path {
        if !path.as_os_str().is_empty() {
            return path.to_path_buf();
        }
    }

    let bin_name = if cfg!(windows) { "adb.exe" } else { "adb" };

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    for sdk_env in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(sdk_dir) = env::var_os(sdk_env) {
            let candidate = PathBuf::from(sdk_dir).join("platform-tools").join(bin_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    #[cfg(windows)]
    if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
        let candidate = PathBuf::from(local_app_data)
            .join("Android")
            .join("Sdk")
            .join("platform-tools")
            .join(bin_name);
        if candidate.is_file() {
            return candidate;
        }
    }

    #[cfg(not(windows))]
    if let Some(home) = env::var_os("HOME") {
        let candidate = PathBuf::from(home)
            .join("Android")
            .join("Sdk")
            .join("platform-tools")
            .join(bin_name);
        if candidate.is_file() {
            return candidate;
        }
    }

    PathBuf::from(bin_name)
}

/// Validates and POSIX-single-quotes every argument in `args`, joining them with single spaces
/// for safe execution under Android `/system/bin/sh`.
pub fn format_posix_shell_args(args: &[&str]) -> KoiResult<String> {
    if args.is_empty() {
        return Err(KoiError::InvalidInput(
            "shell command arguments must not be empty".to_string(),
        ));
    }
    let mut quoted = Vec::with_capacity(args.len());
    for arg in args {
        quoted.push(posix_single_quote(arg)?);
    }
    Ok(quoted.join(" "))
}

/// Rejects NUL, CR, and LF control bytes in an ADB argument string.
pub(crate) fn validate_no_control_breaks(value: &str, label: &str) -> KoiResult<()> {
    if value.is_empty() {
        return Err(KoiError::InvalidInput(format!("{label} must not be empty")));
    }
    if value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(KoiError::InvalidInput(format!(
            "{label} cannot contain NUL, CR, or LF bytes"
        )));
    }
    Ok(())
}

/// Validates an ADB port forward specification (e.g. `tcp:0`, `tcp:17499`, `localabstract:scrcpy_00000001`).
pub fn validate_forward_spec(spec: &str) -> KoiResult<()> {
    if spec.is_empty()
        || spec.len() > 128
        || spec.starts_with('-')
        || !spec
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
    {
        return Err(KoiError::InvalidInput(format!(
            "invalid ADB forward specification '{spec}'"
        )));
    }
    Ok(())
}

/// Validates an Android system property name for `getprop`.
pub fn validate_android_prop(prop: &str) -> KoiResult<()> {
    if prop.is_empty()
        || prop.len() > 128
        || prop.starts_with('-')
        || !prop
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(KoiError::InvalidInput(format!(
            "invalid Android property name '{prop}'"
        )));
    }
    Ok(())
}

/// Validates a `localabstract:` socket name (e.g. `scrcpy_1234abcd`).
pub fn validate_localabstract_name(name: &str) -> KoiResult<()> {
    if name.is_empty()
        || name.len() > 96
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(KoiError::InvalidInput(format!(
            "invalid localabstract socket name '{name}'"
        )));
    }
    Ok(())
}

/// Parses `adb devices -l` output into structured [`AdbDevice`] entries.
pub fn parse_devices_output(output: &str) -> Vec<AdbDevice> {
    let mut devices = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("List of devices attached") || line.starts_with('*')
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if validate_adb_serial(serial).is_err() {
            continue;
        }

        let mut product = None;
        let mut model = None;
        let mut device = None;
        let mut transport_id = None;

        for token in parts {
            if let Some((k, v)) = token.split_once(':') {
                if v.is_empty() {
                    continue;
                }
                match k {
                    "product" => product = Some(v.to_string()),
                    "model" => model = Some(v.to_string()),
                    "device" => device = Some(v.to_string()),
                    "transport_id" => transport_id = Some(v.to_string()),
                    _ => {}
                }
            }
        }

        devices.push(AdbDevice {
            serial: serial.to_string(),
            state: state.to_string(),
            product,
            model,
            device,
            transport_id,
        });
    }
    devices
}

/// Safely merges `component` into an existing colon-separated `enabled_accessibility_services`
/// setting value, preserving existing services and ignoring empty / `"null"` entries.
pub fn merge_accessibility_services(existing: &str, component: &str) -> String {
    let mut services: Vec<String> = Vec::new();
    let mut portal_present = false;

    for raw in existing.trim().split(':') {
        let entry = raw.trim();
        if entry.is_empty() || entry.eq_ignore_ascii_case("null") {
            continue;
        }
        if entry == component
            || entry == PORTAL_ACCESSIBILITY_SERVICE
            || entry == PORTAL_ACCESSIBILITY_SERVICE_FQCN
        {
            portal_present = true;
        }
        if !services.iter().any(|s| s == entry) {
            services.push(entry.to_string());
        }
    }

    if !portal_present {
        services.push(component.to_string());
    }

    services.join(":")
}

/// Enables `KoiAccessibilityService` (preserving existing accessibility services via POSIX
/// single-quoted read-modify-write) and activates `KoiImeService` on `serial`.
pub async fn enable_portal_services<A: AdbExec + ?Sized>(adb: &A, serial: &str) -> KoiResult<()> {
    validate_adb_serial(serial)?;

    let current = adb
        .shell(
            serial,
            &[
                "settings",
                "get",
                "secure",
                "enabled_accessibility_services",
            ],
        )
        .await
        .unwrap_or_default();

    let merged = merge_accessibility_services(&current, PORTAL_ACCESSIBILITY_SERVICE);

    adb.shell(
        serial,
        &[
            "settings",
            "put",
            "secure",
            "enabled_accessibility_services",
            &merged,
        ],
    )
    .await?;

    adb.shell(
        serial,
        &["settings", "put", "secure", "accessibility_enabled", "1"],
    )
    .await?;

    adb.shell(serial, &["ime", "enable", PORTAL_IME_SERVICE])
        .await?;
    adb.shell(serial, &["ime", "set", PORTAL_IME_SERVICE])
        .await?;

    Ok(())
}

/// Cross-platform validated ADB client executing `adb` strictly via argv arrays (never a host shell).
#[derive(Debug, Clone)]
pub struct AdbClient {
    adb_path: PathBuf,
    command_timeout: Duration,
    transfer_timeout: Duration,
}

impl AdbClient {
    /// Creates an [`AdbClient`] resolving `adb` via `adb_path -> PATH -> ANDROID_HOME`.
    pub fn new(adb_path: Option<PathBuf>) -> Self {
        let resolved = resolve_adb_binary(adb_path.as_deref());
        Self {
            adb_path: resolved,
            command_timeout: DEFAULT_ADB_TIMEOUT,
            transfer_timeout: TRANSFER_ADB_TIMEOUT,
        }
    }

    /// Creates an [`AdbClient`] from [`KoiConfig`].
    pub fn from_config(config: &KoiConfig) -> Self {
        Self::new(config.adb_path.clone())
    }

    /// Overrides the default per-command timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    /// Returns the resolved host `adb` binary path.
    pub fn adb_path(&self) -> &Path {
        &self.adb_path
    }

    /// Lists attached ADB devices (`adb devices -l`).
    pub async fn devices_list(&self) -> KoiResult<Vec<AdbDevice>> {
        let out = self
            .run_adb_capture(
                &[OsStr::new("devices"), OsStr::new("-l")],
                self.command_timeout,
            )
            .await?;
        Ok(parse_devices_output(&String::from_utf8_lossy(&out)))
    }

    /// Executes `adb -s <serial> shell` with every argument validated & POSIX-single-quoted.
    pub async fn shell_quoted(&self, serial: &str, cmd_and_args: &[&str]) -> KoiResult<String> {
        validate_adb_serial(serial)?;
        let quoted_cmd = format_posix_shell_args(cmd_and_args)?;
        let out = self
            .run_adb_capture(
                &[
                    OsStr::new("-s"),
                    OsStr::new(serial),
                    OsStr::new("shell"),
                    OsStr::new(&quoted_cmd),
                ],
                self.command_timeout,
            )
            .await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Installs or upgrades an APK (`adb -s <serial> install -r -g <apk_path>`).
    pub async fn install_apk(&self, serial: &str, apk_path: &Path) -> KoiResult<()> {
        validate_adb_serial(serial)?;
        if !apk_path.is_file() {
            return Err(KoiError::InvalidInput(format!(
                "APK file does not exist or is not a regular file: '{}'",
                apk_path.display()
            )));
        }
        self.run_adb_capture(
            &[
                OsStr::new("-s"),
                OsStr::new(serial),
                OsStr::new("install"),
                OsStr::new("-r"),
                OsStr::new("-g"),
                apk_path.as_os_str(),
            ],
            self.transfer_timeout,
        )
        .await?;
        Ok(())
    }

    /// Forwards an ephemeral loopback TCP port (`tcp:0`) to `tcp:<remote_port>`.
    pub async fn forward_tcp(&self, serial: &str, remote_port: u16) -> KoiResult<u16> {
        if remote_port == 0 {
            return Err(KoiError::InvalidInput(
                "remote_port must be non-zero".to_string(),
            ));
        }
        self.forward(serial, "tcp:0", &format!("tcp:{remote_port}"))
            .await
    }

    /// Forwards an ephemeral loopback TCP port (`tcp:0`) to `localabstract:<name>`.
    pub async fn forward_localabstract(&self, serial: &str, name: &str) -> KoiResult<u16> {
        validate_localabstract_name(name)?;
        self.forward(serial, "tcp:0", &format!("localabstract:{name}"))
            .await
    }

    /// Removes a forwarded loopback TCP port (`adb -s <serial> forward --remove tcp:<local_port>`).
    pub async fn forward_remove_port(&self, serial: &str, local_port: u16) -> KoiResult<()> {
        self.forward_remove(serial, &format!("tcp:{local_port}"))
            .await
    }

    /// Safely enables `KoiAccessibilityService` and `KoiImeService` on `serial`.
    pub async fn enable_portal_services(&self, serial: &str) -> KoiResult<()> {
        enable_portal_services(self, serial).await
    }

    /// Spawns a long-running `adb -s <serial> shell <command>` child process (used by `scrcpy`).
    pub(crate) fn spawn_shell_raw(
        &self,
        serial: &str,
        command: &str,
    ) -> KoiResult<tokio::process::Child> {
        validate_adb_serial(serial)?;
        validate_no_control_breaks(command, "adb shell command")?;
        let mut cmd = Command::new(&self.adb_path);
        cmd.args(["-s", serial, "shell", command])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        cmd.spawn()
            .map_err(|e| KoiError::BackendError(format!("failed to spawn adb shell: {e}")))
    }

    async fn run_adb_capture(&self, args: &[&OsStr], dur: Duration) -> KoiResult<Vec<u8>> {
        let mut cmd = Command::new(&self.adb_path);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        debug!(adb = %self.adb_path.display(), argc = args.len(), "executing adb command");

        let child = cmd
            .spawn()
            .map_err(|e| KoiError::BackendError(format!("failed to spawn adb: {e}")))?;

        let output = timeout(dur, child.wait_with_output())
            .await
            .map_err(|_| {
                KoiError::Timeout(format!("adb command timed out after {}s", dur.as_secs()))
            })?
            .map_err(|e| KoiError::BackendError(format!("adb wait failed: {e}")))?;

        if !output.status.success() {
            let stderr = Redactor::scrub_static(&String::from_utf8_lossy(&output.stderr));
            let stdout = Redactor::scrub_static(&String::from_utf8_lossy(&output.stdout));
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            return Err(KoiError::BackendError(format!(
                "adb exited with {}: {}",
                output.status, detail
            )));
        }

        Ok(output.stdout)
    }
}

#[async_trait]
impl AdbExec for AdbClient {
    async fn devices(&self) -> KoiResult<Vec<AdbDevice>> {
        self.devices_list().await
    }

    async fn shell(&self, serial: &str, args: &[&str]) -> KoiResult<String> {
        self.shell_quoted(serial, args).await
    }

    async fn shell_raw(&self, serial: &str, command: &str) -> KoiResult<String> {
        validate_adb_serial(serial)?;
        validate_no_control_breaks(command, "adb shell command")?;
        let out = self
            .run_adb_capture(
                &[
                    OsStr::new("-s"),
                    OsStr::new(serial),
                    OsStr::new("shell"),
                    OsStr::new(command),
                ],
                self.command_timeout,
            )
            .await?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    async fn exec_out(&self, serial: &str, args: &[&str]) -> KoiResult<Vec<u8>> {
        validate_adb_serial(serial)?;
        if args.is_empty() {
            return Err(KoiError::InvalidInput(
                "exec-out arguments must not be empty".to_string(),
            ));
        }
        let mut argv: Vec<&OsStr> = Vec::with_capacity(args.len() + 3);
        argv.push(OsStr::new("-s"));
        argv.push(OsStr::new(serial));
        argv.push(OsStr::new("exec-out"));
        for arg in args {
            validate_no_control_breaks(arg, "exec-out argument")?;
            argv.push(OsStr::new(arg));
        }
        self.run_adb_capture(&argv, self.command_timeout).await
    }

    async fn exec_in(&self, serial: &str, command: &str, stdin_bytes: &[u8]) -> KoiResult<String> {
        validate_adb_serial(serial)?;
        validate_no_control_breaks(command, "exec-in command")?;

        // Use `adb shell -T` (raw stdin without PTY over shell,v2) rather than `adb exec-in`:
        // `adb exec-in` closes and exits as soon as local stdin hits EOF without waiting for
        // remote completion or propagating remote non-zero exit codes (breaking both atomic
        // Tier 1 token writes and Tier 2 fallback when `run-as` rejects non-debuggable APKs).
        let mut cmd = Command::new(&self.adb_path);
        cmd.args(["-s", serial, "shell", "-T", command])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| KoiError::BackendError(format!("failed to spawn adb exec-in: {e}")))?;

        if let Some(mut child_stdin) = child.stdin.take() {
            let write_res = timeout(self.command_timeout, async {
                child_stdin.write_all(stdin_bytes).await?;
                child_stdin.flush().await?;
                child_stdin.shutdown().await?;
                Ok::<(), std::io::Error>(())
            })
            .await;

            // Drop stdin explicitly so the remote process sees EOF even on error.
            drop(child_stdin);

            match write_res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    return Err(KoiError::BackendError(format!(
                        "failed writing stdin to adb exec-in: {e}"
                    )));
                }
                Err(_) => {
                    return Err(KoiError::Timeout(
                        "timed out writing stdin to adb exec-in".to_string(),
                    ));
                }
            }
        }

        let output = timeout(self.command_timeout, child.wait_with_output())
            .await
            .map_err(|_| KoiError::Timeout("adb exec-in timed out".to_string()))?
            .map_err(|e| KoiError::BackendError(format!("adb exec-in wait failed: {e}")))?;

        if !output.status.success() {
            let stderr = Redactor::scrub_static(&String::from_utf8_lossy(&output.stderr));
            let stdout = Redactor::scrub_static(&String::from_utf8_lossy(&output.stdout));
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            return Err(KoiError::BackendError(format!(
                "adb exec-in exited with {}: {}",
                output.status, detail
            )));
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn push(&self, serial: &str, local_path: &Path, remote_path: &str) -> KoiResult<()> {
        validate_adb_serial(serial)?;
        validate_no_control_breaks(remote_path, "remote_path")?;
        self.run_adb_capture(
            &[
                OsStr::new("-s"),
                OsStr::new(serial),
                OsStr::new("push"),
                local_path.as_os_str(),
                OsStr::new(remote_path),
            ],
            self.transfer_timeout,
        )
        .await?;
        Ok(())
    }

    async fn forward(&self, serial: &str, local_spec: &str, remote_spec: &str) -> KoiResult<u16> {
        validate_adb_serial(serial)?;
        validate_forward_spec(local_spec)?;
        validate_forward_spec(remote_spec)?;

        let out = self
            .run_adb_capture(
                &[
                    OsStr::new("-s"),
                    OsStr::new(serial),
                    OsStr::new("forward"),
                    OsStr::new(local_spec),
                    OsStr::new(remote_spec),
                ],
                self.command_timeout,
            )
            .await?;

        let text = String::from_utf8_lossy(&out).trim().to_string();
        if let Ok(port) = text.parse::<u16>() {
            if port > 0 {
                return Ok(port);
            }
        }
        // When local_spec is an explicit non-zero port (e.g. "tcp:17499"), adb prints nothing.
        if let Some(port_str) = local_spec.strip_prefix("tcp:") {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return Ok(port);
                }
            }
        }

        Err(KoiError::BackendError(format!(
            "failed to parse forwarded local port from adb output: '{text}'"
        )))
    }

    async fn forward_remove(&self, serial: &str, local_spec: &str) -> KoiResult<()> {
        validate_adb_serial(serial)?;
        validate_forward_spec(local_spec)?;
        self.run_adb_capture(
            &[
                OsStr::new("-s"),
                OsStr::new(serial),
                OsStr::new("forward"),
                OsStr::new("--remove"),
                OsStr::new(local_spec),
            ],
            self.command_timeout,
        )
        .await?;
        Ok(())
    }

    async fn install(&self, serial: &str, apk_path: &Path) -> KoiResult<()> {
        self.install_apk(serial, apk_path).await
    }

    async fn getprop(&self, serial: &str, prop: &str) -> KoiResult<String> {
        validate_adb_serial(serial)?;
        validate_android_prop(prop)?;
        let out = self.shell_quoted(serial, &["getprop", prop]).await?;
        Ok(out.trim().to_string())
    }

    async fn connect(&self, addr: &str) -> KoiResult<()> {
        validate_adb_serial(addr)?;
        let out = self
            .run_adb_capture(
                &[OsStr::new("connect"), OsStr::new(addr)],
                self.command_timeout,
            )
            .await?;
        let text = String::from_utf8_lossy(&out);
        let lower = text.to_ascii_lowercase();
        if lower.contains("cannot connect")
            || lower.contains("unable to connect")
            || lower.contains("failed to connect")
        {
            return Err(KoiError::BackendError(format!(
                "adb connect failed: {}",
                text.trim()
            )));
        }
        Ok(())
    }

    async fn disconnect(&self, addr: &str) -> KoiResult<()> {
        validate_adb_serial(addr)?;
        self.run_adb_capture(
            &[OsStr::new("disconnect"), OsStr::new(addr)],
            self.command_timeout,
        )
        .await?;
        Ok(())
    }

    async fn emu_kill(&self, serial: &str) -> KoiResult<()> {
        validate_adb_serial(serial)?;
        self.run_adb_capture(
            &[
                OsStr::new("-s"),
                OsStr::new(serial),
                OsStr::new("emu"),
                OsStr::new("kill"),
            ],
            self.command_timeout,
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn format_posix_shell_args_neutralizes_metacharacters_and_rejects_breaks() {
        let cmd =
            format_posix_shell_args(&["echo", "$(rm -rf /)", "a;id", "b&c|d", "`whoami`", "it's"])
                .unwrap();
        assert_eq!(
            cmd,
            "'echo' '$(rm -rf /)' 'a;id' 'b&c|d' '`whoami`' 'it'\\''s'"
        );

        assert!(format_posix_shell_args(&[]).is_err());
        assert!(format_posix_shell_args(&["ok", "bad\nline"]).is_err());
        assert!(format_posix_shell_args(&["ok", "bad\rline"]).is_err());
        assert!(format_posix_shell_args(&["ok", "bad\0nul"]).is_err());
    }

    #[test]
    fn parse_devices_output_extracts_metadata_and_skips_noise() {
        let sample = "\
* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64x transport_id:1
127.0.0.1:5555         device product:redroid_x86_64 model:redroid14_x86_64 device:redroid_x86_64 transport_id:2
R5CR12345AB            unauthorized usb:1-2 transport_id:3
-bad-serial            device transport_id:4
";
        let devices = parse_devices_output(sample);
        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].serial, "emulator-5554");
        assert_eq!(devices[0].state, "device");
        assert_eq!(devices[0].model.as_deref(), Some("sdk_gphone64_x86_64"));
        assert_eq!(devices[0].transport_id.as_deref(), Some("1"));

        assert_eq!(devices[1].serial, "127.0.0.1:5555");
        assert_eq!(devices[1].product.as_deref(), Some("redroid_x86_64"));

        assert_eq!(devices[2].serial, "R5CR12345AB");
        assert_eq!(devices[2].state, "unauthorized");
    }

    #[test]
    fn merge_accessibility_services_preserves_existing_and_deduplicates() {
        assert_eq!(
            merge_accessibility_services("null", PORTAL_ACCESSIBILITY_SERVICE),
            PORTAL_ACCESSIBILITY_SERVICE
        );
        assert_eq!(
            merge_accessibility_services("", PORTAL_ACCESSIBILITY_SERVICE),
            PORTAL_ACCESSIBILITY_SERVICE
        );
        assert_eq!(
            merge_accessibility_services(
                "com.example.a/.SvcA:com.example.b/.SvcB",
                PORTAL_ACCESSIBILITY_SERVICE
            ),
            "com.example.a/.SvcA:com.example.b/.SvcB:dev.koi.portal/.KoiAccessibilityService"
        );
        // Does not duplicate if already enabled in either short or FQCN form.
        assert_eq!(
            merge_accessibility_services(
                "com.example.a/.SvcA:dev.koi.portal/dev.koi.portal.KoiAccessibilityService",
                PORTAL_ACCESSIBILITY_SERVICE
            ),
            "com.example.a/.SvcA:dev.koi.portal/dev.koi.portal.KoiAccessibilityService"
        );
    }

    #[tokio::test]
    async fn adb_client_rejects_malicious_serials_before_spawning() {
        let client = AdbClient::new(Some(PathBuf::from("nonexistent-adb-binary")));
        for bad in [
            "",
            "-e",
            "--version",
            "emu;id",
            "emu$(id)",
            "emu`id`",
            "emu|sh",
            "emu&id",
            "emu\nid",
        ] {
            let err = client.shell_quoted(bad, &["echo", "hi"]).await.unwrap_err();
            assert_eq!(err.error_code(), "invalid_input", "serial={bad:?}");

            let err = client.forward_tcp(bad, 17499).await.unwrap_err();
            assert_eq!(err.error_code(), "invalid_input", "serial={bad:?}");

            let err = client
                .getprop(bad, "ro.build.version.sdk")
                .await
                .unwrap_err();
            assert_eq!(err.error_code(), "invalid_input", "serial={bad:?}");
        }
    }

    #[tokio::test]
    async fn enable_portal_services_read_modify_writes_safely() {
        struct RecordingAdb {
            calls: Mutex<Vec<Vec<String>>>,
            existing_services: String,
        }

        #[async_trait]
        impl AdbExec for RecordingAdb {
            async fn devices(&self) -> KoiResult<Vec<AdbDevice>> {
                Ok(vec![])
            }
            async fn shell(&self, _serial: &str, args: &[&str]) -> KoiResult<String> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(args.iter().map(|s| s.to_string()).collect());
                if args
                    == [
                        "settings",
                        "get",
                        "secure",
                        "enabled_accessibility_services",
                    ]
                {
                    return Ok(self.existing_services.clone());
                }
                Ok(String::new())
            }
            async fn shell_raw(&self, _serial: &str, _command: &str) -> KoiResult<String> {
                Ok(String::new())
            }
            async fn exec_out(&self, _serial: &str, _args: &[&str]) -> KoiResult<Vec<u8>> {
                Ok(vec![])
            }
            async fn exec_in(
                &self,
                _serial: &str,
                _command: &str,
                _stdin: &[u8],
            ) -> KoiResult<String> {
                Ok(String::new())
            }
            async fn push(&self, _serial: &str, _local: &Path, _remote: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn forward(&self, _serial: &str, _l: &str, _r: &str) -> KoiResult<u16> {
                Ok(12345)
            }
            async fn forward_remove(&self, _serial: &str, _l: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn install(&self, _serial: &str, _apk: &Path) -> KoiResult<()> {
                Ok(())
            }
            async fn getprop(&self, _serial: &str, _prop: &str) -> KoiResult<String> {
                Ok("34".to_string())
            }
            async fn connect(&self, _addr: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn disconnect(&self, _addr: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn emu_kill(&self, _serial: &str) -> KoiResult<()> {
                Ok(())
            }
        }

        let adb = RecordingAdb {
            calls: Mutex::new(Vec::new()),
            existing_services: "com.example.reader/.ReaderSvc".to_string(),
        };

        enable_portal_services(&adb, "emulator-5554").await.unwrap();
        let calls = adb.calls.lock().unwrap();
        assert_eq!(calls.len(), 5);
        assert_eq!(
            calls[1],
            vec![
                "settings",
                "put",
                "secure",
                "enabled_accessibility_services",
                "com.example.reader/.ReaderSvc:dev.koi.portal/.KoiAccessibilityService"
            ]
        );
        assert_eq!(
            calls[2],
            vec!["settings", "put", "secure", "accessibility_enabled", "1"]
        );
        assert_eq!(calls[3], vec!["ime", "enable", PORTAL_IME_SERVICE]);
        assert_eq!(calls[4], vec!["ime", "set", PORTAL_IME_SERVICE]);
    }
}

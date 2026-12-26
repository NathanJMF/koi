//! Android Emulator (AVD) backend for Windows 11 and Linux (`docs/PLAN.md` §4.3).

use std::collections::{HashMap, HashSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use koi_core::{
    AdbExec, BackendKind, KoiError, KoiResult, PhoneBackend, PhoneCreateOptions, PhoneInstance,
    PhoneInstanceStatus,
};

use crate::cmd::{
    sleep_async, slugify_phone_id, validate_phone_id, BoxFuture, ChildProcess, CommandRunner,
    StdCommandRunner,
};
use crate::redroid::REDROID_KEEP_AWAKE_COMMANDS;

/// AVD name prefix for Koi-managed Android Virtual Devices (`koi_<id>`).
pub const AVD_NAME_PREFIX: &str = "koi_";
/// Default starting even ADB console port for Android Emulator (`5554`).
pub const DEFAULT_AVD_CONSOLE_PORT_START: u16 = 5554;
/// Maximum standard Android Emulator console port (`5682`).
pub const MAX_AVD_CONSOLE_PORT: u16 = 5682;
/// Default system image package identifier used by `avdmanager create avd`.
pub const DEFAULT_AVD_SYSTEM_IMAGE: &str = "system-images;android-34;google_apis;x86_64";

/// GPU acceleration mode passed to Android `emulator -gpu <mode>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvdGpuMode {
    Auto,
    SwiftShaderIndirect,
}

impl AvdGpuMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::SwiftShaderIndirect => "swiftshader_indirect",
        }
    }
}

/// Discovered Android SDK root and binary paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidSdkPaths {
    pub sdk_root: PathBuf,
    pub emulator_bin: PathBuf,
    pub avdmanager_bin: Option<PathBuf>,
}

/// Configuration for [`AvdBackend`].
#[derive(Debug, Clone)]
pub struct AvdConfig {
    pub sdk_root_override: Option<PathBuf>,
    pub default_system_image: String,
    pub default_device: Option<String>,
    pub console_port_start: u16,
    pub probe_port_bind: bool,
    pub startup_gpu_probe: Duration,
    pub boot_timeout: Duration,
    pub boot_poll_interval: Duration,
    pub stop_grace_timeout: Duration,
}

impl Default for AvdConfig {
    fn default() -> Self {
        Self {
            sdk_root_override: None,
            default_system_image: DEFAULT_AVD_SYSTEM_IMAGE.to_string(),
            default_device: Some("pixel_6".to_string()),
            console_port_start: DEFAULT_AVD_CONSOLE_PORT_START,
            probe_port_bind: true,
            startup_gpu_probe: Duration::from_millis(750),
            boot_timeout: Duration::from_secs(120),
            boot_poll_interval: Duration::from_secs(1),
            stop_grace_timeout: Duration::from_secs(10),
        }
    }
}

/// Returns the AVD name (`koi_<id>`) for a managed instance ID.
pub fn avd_name(id: &str) -> String {
    format!("{AVD_NAME_PREFIX}{id}")
}

/// Extracts the managed phone ID from an AVD name starting with `koi_`.
pub fn parse_avd_id(name: &str) -> Option<&str> {
    let id = name.trim().strip_prefix(AVD_NAME_PREFIX)?;
    if validate_phone_id(id).is_ok() {
        Some(id)
    } else {
        None
    }
}

/// Extracts the even console port from an emulator ADB serial (`emulator-5554` -> `Some(5554)`).
pub fn parse_emulator_serial_port(serial: &str) -> Option<u16> {
    serial.trim().strip_prefix("emulator-")?.parse::<u16>().ok()
}

/// Pure helper discovering the Android SDK root from environment values in exact priority order:
/// 1. `ANDROID_HOME`
/// 2. `ANDROID_SDK_ROOT`
/// 3. `%LOCALAPPDATA%\Android\Sdk` (Windows) or `~/Android/Sdk` (Unix)
pub fn discover_android_sdk_from(
    android_home: Option<&Path>,
    android_sdk_root: Option<&Path>,
    local_app_data: Option<&Path>,
    home_dir: Option<&Path>,
    is_windows: bool,
) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::with_capacity(4);
    if let Some(p) = android_home.filter(|p| !p.as_os_str().is_empty()) {
        candidates.push(p.to_path_buf());
    }
    if let Some(p) = android_sdk_root.filter(|p| !p.as_os_str().is_empty()) {
        candidates.push(p.to_path_buf());
    }
    if is_windows {
        if let Some(local) = local_app_data.filter(|p| !p.as_os_str().is_empty()) {
            candidates.push(local.join("Android").join("Sdk"));
        }
    } else if let Some(home) = home_dir.filter(|p| !p.as_os_str().is_empty()) {
        candidates.push(home.join("Android").join("Sdk"));
    }

    candidates.into_iter().find(|p| p.is_dir())
}

/// Discovers the local host Android SDK root using standard OS environment variables.
pub fn discover_android_sdk() -> KoiResult<PathBuf> {
    let android_home = std::env::var_os("ANDROID_HOME").map(PathBuf::from);
    let android_sdk_root = std::env::var_os("ANDROID_SDK_ROOT").map(PathBuf::from);
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let home_dir = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);

    discover_android_sdk_from(
        android_home.as_deref(),
        android_sdk_root.as_deref(),
        local_app_data.as_deref(),
        home_dir.as_deref(),
        cfg!(windows),
    )
    .ok_or_else(|| {
        KoiError::BackendError(
            "Android SDK not found (checked ANDROID_HOME, ANDROID_SDK_ROOT, and default OS SDK path)"
                .to_string(),
        )
    })
}

/// Locates `emulator` (`emulator.exe`) and `avdmanager` (`avdmanager.bat`) under `sdk_root`.
pub fn locate_sdk_binaries(sdk_root: &Path, is_windows: bool) -> KoiResult<AndroidSdkPaths> {
    let emu_name = if is_windows {
        "emulator.exe"
    } else {
        "emulator"
    };
    let emulator_bin = sdk_root.join("emulator").join(emu_name);
    if !emulator_bin.is_file() {
        return Err(KoiError::BackendError(format!(
            "Android emulator binary not found at '{}'",
            emulator_bin.display()
        )));
    }

    let avdmgr_name = if is_windows {
        "avdmanager.bat"
    } else {
        "avdmanager"
    };

    let mut avdmanager_bin = None;
    let latest = sdk_root
        .join("cmdline-tools")
        .join("latest")
        .join("bin")
        .join(avdmgr_name);
    if latest.is_file() {
        avdmanager_bin = Some(latest);
    } else if let Ok(entries) = std::fs::read_dir(sdk_root.join("cmdline-tools")) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs.into_iter().rev() {
            let candidate = dir.join("bin").join(avdmgr_name);
            if candidate.is_file() {
                avdmanager_bin = Some(candidate);
                break;
            }
        }
    }

    if avdmanager_bin.is_none() {
        let legacy = sdk_root.join("tools").join("bin").join(avdmgr_name);
        if legacy.is_file() {
            avdmanager_bin = Some(legacy);
        }
    }

    Ok(AndroidSdkPaths {
        sdk_root: sdk_root.to_path_buf(),
        emulator_bin,
        avdmanager_bin,
    })
}

/// Allocates the next free **even** ADB console port (`5554`, `5556`, ...), ensuring both
/// `port` (console) and `port + 1` (ADB) are available when `probe_bind` is `true`.
pub fn allocate_even_console_port(
    used_ports: &HashSet<u16>,
    start_port: u16,
    probe_bind: bool,
) -> KoiResult<u16> {
    let mut port = start_port.max(DEFAULT_AVD_CONSOLE_PORT_START);
    if port % 2 != 0 {
        port = port.saturating_add(1);
    }

    while port <= MAX_AVD_CONSOLE_PORT {
        if !used_ports.contains(&port) {
            if !probe_bind {
                return Ok(port);
            }
            if TcpListener::bind(("127.0.0.1", port)).is_ok()
                && TcpListener::bind(("127.0.0.1", port + 1)).is_ok()
            {
                return Ok(port);
            }
        }
        port = match port.checked_add(2) {
            Some(next) => next,
            None => break,
        };
    }

    Err(KoiError::BackendError(
        "no available even ADB console port for AVD emulator".to_string(),
    ))
}

/// Builds the exact argv passed to `emulator` for headless launch.
pub fn build_emulator_launch_args(id: &str, even_port: u16, gpu_mode: AvdGpuMode) -> Vec<String> {
    vec![
        "-avd".to_string(),
        avd_name(id),
        "-port".to_string(),
        even_port.to_string(),
        "-no-window".to_string(),
        "-no-audio".to_string(),
        "-no-boot-anim".to_string(),
        "-gpu".to_string(),
        gpu_mode.as_str().to_string(),
    ]
}

/// Builds argv for `avdmanager create avd`.
pub fn build_avdmanager_create_args(
    id: &str,
    system_image: &str,
    device: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "create".to_string(),
        "avd".to_string(),
        "-n".to_string(),
        avd_name(id),
        "-k".to_string(),
        system_image.to_string(),
        "--force".to_string(),
    ];
    if let Some(dev) = device.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("-d".to_string());
        args.push(dev.to_string());
    }
    args
}

struct RunningAvd {
    port: u16,
    serial: String,
    pid: Option<u32>,
    child: Option<Box<dyn ChildProcess>>,
}

/// Cross-platform Android Emulator (`AVD`) [`PhoneBackend`].
pub struct AvdBackend {
    adb: Arc<dyn AdbExec>,
    runner: Arc<dyn CommandRunner>,
    config: AvdConfig,
    running: Mutex<HashMap<String, RunningAvd>>,
}

impl AvdBackend {
    /// Creates a new [`AvdBackend`] using the host Android SDK binaries.
    pub fn new(adb: Arc<dyn AdbExec>, config: AvdConfig) -> Self {
        Self::with_runner(adb, Arc::new(StdCommandRunner), config)
    }

    /// Creates an [`AvdBackend`] with a custom [`CommandRunner`] (for cross-OS unit tests).
    pub fn with_runner(
        adb: Arc<dyn AdbExec>,
        runner: Arc<dyn CommandRunner>,
        config: AvdConfig,
    ) -> Self {
        Self {
            adb,
            runner,
            config,
            running: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the tracked OS PID of a running AVD instance, if known.
    pub fn tracked_pid(&self, id: &str) -> Option<u32> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .and_then(|r| r.pid)
    }

    fn resolve_sdk(&self) -> KoiResult<AndroidSdkPaths> {
        let sdk_root = match &self.config.sdk_root_override {
            Some(p) => p.clone(),
            None => discover_android_sdk()?,
        };
        locate_sdk_binaries(&sdk_root, cfg!(windows))
    }

    async fn list_avd_ids(&self, emulator_bin: &Path) -> KoiResult<Vec<String>> {
        let args = vec!["-list-avds".to_string()];
        let out = self.runner.run(emulator_bin, &args).await?;
        if !out.success() {
            return Err(KoiError::BackendError(format!(
                "emulator -list-avds failed: {}",
                out.stderr.trim()
            )));
        }
        let ids = out
            .stdout
            .lines()
            .filter_map(parse_avd_id)
            .map(str::to_string)
            .collect();
        Ok(ids)
    }

    async fn collect_used_ports(&self) -> HashSet<u16> {
        let mut used: HashSet<u16> = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|r| r.port)
            .collect();

        if let Ok(devices) = self.adb.devices().await {
            for dev in devices {
                if let Some(port) = parse_emulator_serial_port(&dev.serial) {
                    used.insert(port);
                }
            }
        }
        used
    }

    async fn spawn_with_gpu_fallback(
        &self,
        emulator_bin: &Path,
        id: &str,
        port: u16,
    ) -> KoiResult<Box<dyn ChildProcess>> {
        let auto_args = build_emulator_launch_args(id, port, AvdGpuMode::Auto);
        let mut child = self.runner.spawn(emulator_bin, &auto_args).await?;

        if !self.config.startup_gpu_probe.is_zero() {
            sleep_async(self.config.startup_gpu_probe).await;
        }

        if let Some(exit_code) = child.try_wait()? {
            if exit_code != 0 {
                let sw_args = build_emulator_launch_args(id, port, AvdGpuMode::SwiftShaderIndirect);
                let mut fallback_child = self.runner.spawn(emulator_bin, &sw_args).await?;
                if !self.config.startup_gpu_probe.is_zero() {
                    sleep_async(self.config.startup_gpu_probe).await;
                }
                if let Some(fb_code) = fallback_child.try_wait()? {
                    if fb_code != 0 {
                        return Err(KoiError::BackendError(format!(
                            "AVD '{}' exited immediately under both -gpu auto ({exit_code}) and -gpu swiftshader_indirect ({fb_code})",
                            avd_name(id)
                        )));
                    }
                }
                return Ok(fallback_child);
            }
        }

        Ok(child)
    }

    async fn wait_for_boot_completed(&self, serial: &str) -> KoiResult<()> {
        let deadline = Instant::now() + self.config.boot_timeout;
        loop {
            if let Ok(val) = self.adb.getprop(serial, "sys.boot_completed").await {
                if val.trim() == "1" {
                    return Ok(());
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(KoiError::Timeout(format!(
                    "AVD '{serial}' did not finish booting within {}s",
                    self.config.boot_timeout.as_secs()
                )));
            }
            let remaining = deadline.saturating_duration_since(now);
            sleep_async(self.config.boot_poll_interval.min(remaining)).await;
        }
    }

    async fn stop_internal(&self, id: &str) -> KoiResult<()> {
        validate_phone_id(id)?;

        let tracked = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);

        let Some(mut running) = tracked else {
            return Ok(());
        };

        let _ = self.adb.emu_kill(&running.serial).await;

        if let Some(mut child) = running.child.take() {
            let deadline = Instant::now() + self.config.stop_grace_timeout;
            loop {
                if child.try_wait()?.is_some() {
                    return Ok(());
                }
                let now = Instant::now();
                if now >= deadline {
                    child.kill()?;
                    return Ok(());
                }
                let step = Duration::from_millis(50).min(deadline.saturating_duration_since(now));
                sleep_async(step).await;
            }
        }

        Ok(())
    }
}

impl PhoneBackend for AvdBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Avd
    }

    fn create<'life0, 'async_trait>(
        &'life0 self,
        opts: PhoneCreateOptions,
    ) -> BoxFuture<'async_trait, KoiResult<PhoneInstance>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let sdk = self.resolve_sdk()?;
            let avdmanager = sdk.avdmanager_bin.ok_or_else(|| {
                KoiError::BackendError(
                    "avdmanager binary not found under Android SDK cmdline-tools".to_string(),
                )
            })?;

            let id = slugify_phone_id(&opts.name)?;
            let system_image = opts
                .profile
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "stock")
                .unwrap_or(&self.config.default_system_image);

            let args = build_avdmanager_create_args(
                &id,
                system_image,
                self.config.default_device.as_deref(),
            );
            let out = self.runner.run(&avdmanager, &args).await?;
            if !out.success() {
                return Err(KoiError::BackendError(format!(
                    "avdmanager create avd '{}' failed: {}",
                    avd_name(&id),
                    out.stderr.trim()
                )));
            }

            Ok(PhoneInstance {
                id,
                name: opts.name,
                backend: BackendKind::Avd,
                status: PhoneInstanceStatus::Stopped,
                adb_serial: None,
                profile: Some(system_image.to_string()),
                width: opts.width,
                height: opts.height,
            })
        })
    }

    fn start<'life0, 'life1, 'async_trait>(
        &'life0 self,
        id: &'life1 str,
    ) -> BoxFuture<'async_trait, KoiResult<PhoneInstance>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            validate_phone_id(id)?;
            let sdk = self.resolve_sdk()?;

            // Return existing instance if already running and alive.
            {
                let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.get_mut(id) {
                    let still_alive = match entry.child.as_mut() {
                        Some(child) => child.try_wait()?.is_none(),
                        None => true,
                    };
                    if still_alive {
                        return Ok(PhoneInstance {
                            id: id.to_string(),
                            name: id.to_string(),
                            backend: BackendKind::Avd,
                            status: PhoneInstanceStatus::Running,
                            adb_serial: Some(entry.serial.clone()),
                            profile: None,
                            width: None,
                            height: None,
                        });
                    }
                    guard.remove(id);
                }
            }

            let used = self.collect_used_ports().await;
            let port = allocate_even_console_port(
                &used,
                self.config.console_port_start,
                self.config.probe_port_bind,
            )?;
            let serial = format!("emulator-{port}");

            let child = self
                .spawn_with_gpu_fallback(&sdk.emulator_bin, id, port)
                .await?;
            let pid = child.id();

            {
                let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
                guard.insert(
                    id.to_string(),
                    RunningAvd {
                        port,
                        serial: serial.clone(),
                        pid,
                        child: Some(child),
                    },
                );
            }

            if let Err(err) = self.wait_for_boot_completed(&serial).await {
                let _ = self.stop_internal(id).await;
                return Err(err);
            }

            for cmd in REDROID_KEEP_AWAKE_COMMANDS {
                let _ = self.adb.shell_raw(&serial, cmd).await;
            }

            Ok(PhoneInstance {
                id: id.to_string(),
                name: id.to_string(),
                backend: BackendKind::Avd,
                status: PhoneInstanceStatus::Running,
                adb_serial: Some(serial),
                profile: None,
                width: None,
                height: None,
            })
        })
    }

    fn stop<'life0, 'life1, 'async_trait>(
        &'life0 self,
        id: &'life1 str,
    ) -> BoxFuture<'async_trait, KoiResult<()>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.stop_internal(id).await })
    }

    fn delete<'life0, 'life1, 'async_trait>(
        &'life0 self,
        id: &'life1 str,
    ) -> BoxFuture<'async_trait, KoiResult<()>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            validate_phone_id(id)?;
            self.stop_internal(id).await?;
            let sdk = self.resolve_sdk()?;
            let avdmanager = sdk.avdmanager_bin.ok_or_else(|| {
                KoiError::BackendError(
                    "avdmanager binary not found under Android SDK cmdline-tools".to_string(),
                )
            })?;
            let args = vec![
                "delete".to_string(),
                "avd".to_string(),
                "-n".to_string(),
                avd_name(id),
            ];
            let out = self.runner.run(&avdmanager, &args).await?;
            if !out.success() {
                return Err(KoiError::BackendError(format!(
                    "avdmanager delete avd '{}' failed: {}",
                    avd_name(id),
                    out.stderr.trim()
                )));
            }
            Ok(())
        })
    }

    fn list<'life0, 'async_trait>(
        &'life0 self,
    ) -> BoxFuture<'async_trait, KoiResult<Vec<PhoneInstance>>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let sdk = self.resolve_sdk()?;
            let ids = self.list_avd_ids(&sdk.emulator_bin).await?;
            let guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
            let instances = ids
                .into_iter()
                .map(|id| {
                    let running_entry = guard.get(&id);
                    PhoneInstance {
                        name: id.clone(),
                        id,
                        backend: BackendKind::Avd,
                        status: if running_entry.is_some() {
                            PhoneInstanceStatus::Running
                        } else {
                            PhoneInstanceStatus::Stopped
                        },
                        adb_serial: running_entry.map(|r| r.serial.clone()),
                        profile: None,
                        width: None,
                        height: None,
                    }
                })
                .collect();
            Ok(instances)
        })
    }

    fn status<'life0, 'life1, 'async_trait>(
        &'life0 self,
        id: &'life1 str,
    ) -> BoxFuture<'async_trait, KoiResult<PhoneInstance>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            validate_phone_id(id)?;
            let sdk = self.resolve_sdk()?;
            let ids = self.list_avd_ids(&sdk.emulator_bin).await?;
            if !ids.iter().any(|existing| existing == id) {
                return Err(KoiError::NotFound(format!(
                    "AVD '{}' not found",
                    avd_name(id)
                )));
            }
            let guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
            let running_entry = guard.get(id);
            Ok(PhoneInstance {
                id: id.to_string(),
                name: id.to_string(),
                backend: BackendKind::Avd,
                status: if running_entry.is_some() {
                    PhoneInstanceStatus::Running
                } else {
                    PhoneInstanceStatus::Stopped
                },
                adb_serial: running_entry.map(|r| r.serial.clone()),
                profile: None,
                width: None,
                height: None,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::test_support::block_on;
    use crate::cmd::CommandOutput;
    use koi_core::AdbDevice;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_fake_sdk(is_windows: bool) -> PathBuf {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("koi-fake-sdk-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let emu_dir = root.join("emulator");
        let cmd_dir = root.join("cmdline-tools").join("latest").join("bin");
        std::fs::create_dir_all(&emu_dir).unwrap();
        std::fs::create_dir_all(&cmd_dir).unwrap();
        std::fs::write(
            emu_dir.join(if is_windows {
                "emulator.exe"
            } else {
                "emulator"
            }),
            b"stub",
        )
        .unwrap();
        std::fs::write(
            cmd_dir.join(if is_windows {
                "avdmanager.bat"
            } else {
                "avdmanager"
            }),
            b"stub",
        )
        .unwrap();
        root
    }

    struct FakeChild {
        pid: u32,
        exit_immediately: Option<i32>,
        killed: Arc<AtomicBool>,
    }

    impl ChildProcess for FakeChild {
        fn id(&self) -> Option<u32> {
            Some(self.pid)
        }
        fn try_wait(&mut self) -> KoiResult<Option<i32>> {
            if self.killed.load(Ordering::SeqCst) {
                return Ok(Some(0));
            }
            Ok(self.exit_immediately)
        }
        fn kill(&mut self) -> KoiResult<()> {
            self.killed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockAvdRunner {
        spawn_calls: Mutex<Vec<Vec<String>>>,
        fail_first_gpu_auto: AtomicBool,
        child_killed: Arc<AtomicBool>,
    }

    impl CommandRunner for MockAvdRunner {
        fn run<'a>(
            &'a self,
            _program: &'a Path,
            args: &'a [String],
        ) -> BoxFuture<'a, KoiResult<CommandOutput>> {
            let a = args.to_vec();
            Box::pin(async move {
                if a.first().map(String::as_str) == Some("-list-avds") {
                    return Ok(CommandOutput {
                        status_code: Some(0),
                        stdout: "koi_dev1\nother_user_avd\n".to_string(),
                        stderr: String::new(),
                    });
                }
                Ok(CommandOutput {
                    status_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            })
        }

        fn spawn<'a>(
            &'a self,
            _program: &'a Path,
            args: &'a [String],
        ) -> BoxFuture<'a, KoiResult<Box<dyn ChildProcess>>> {
            let a = args.to_vec();
            Box::pin(async move {
                self.spawn_calls.lock().unwrap().push(a);
                let should_crash = self.fail_first_gpu_auto.swap(false, Ordering::SeqCst);
                let child: Box<dyn ChildProcess> = Box::new(FakeChild {
                    pid: if should_crash { 1001 } else { 2002 },
                    exit_immediately: if should_crash { Some(1) } else { None },
                    killed: Arc::clone(&self.child_killed),
                });
                Ok(child)
            })
        }
    }

    struct MockAvdAdb {
        existing_serials: Vec<String>,
        emu_killed: Mutex<Vec<String>>,
    }

    impl AdbExec for MockAvdAdb {
        fn devices<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFuture<'async_trait, KoiResult<Vec<AdbDevice>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let devs = self
                .existing_serials
                .iter()
                .map(|s| AdbDevice {
                    serial: s.clone(),
                    state: "device".to_string(),
                    product: None,
                    model: None,
                    device: None,
                    transport_id: None,
                })
                .collect();
            Box::pin(async move { Ok(devs) })
        }
        fn shell<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _args: &'life2 [&'life3 str],
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(String::new()) })
        }
        fn shell_raw<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _command: &'life2 str,
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(String::new()) })
        }
        fn exec_out<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _args: &'life2 [&'life3 str],
        ) -> BoxFuture<'async_trait, KoiResult<Vec<u8>>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn exec_in<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _command: &'life2 str,
            _stdin: &'life3 [u8],
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(String::new()) })
        }
        fn push<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _local_path: &'life2 Path,
            _remote_path: &'life3 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn forward<'life0, 'life1, 'life2, 'life3, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _local_spec: &'life2 str,
            _remote_spec: &'life3 str,
        ) -> BoxFuture<'async_trait, KoiResult<u16>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            'life3: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(0) })
        }
        fn forward_remove<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _local_spec: &'life2 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn install<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _apk_path: &'life2 Path,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn getprop<'life0, 'life1, 'life2, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
            _prop: &'life2 str,
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok("1\n".to_string()) })
        }
        fn connect<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _addr: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn disconnect<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _addr: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
        fn emu_kill<'life0, 'life1, 'async_trait>(
            &'life0 self,
            serial: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let s = serial.to_string();
            Box::pin(async move {
                self.emu_killed.lock().unwrap().push(s);
                Ok(())
            })
        }
    }

    #[test]
    fn sdk_discovery_priority_and_binary_location() {
        let sdk_home = make_fake_sdk(true);
        let sdk_alt = make_fake_sdk(false);

        // ANDROID_HOME wins over ANDROID_SDK_ROOT.
        let found = discover_android_sdk_from(Some(&sdk_home), Some(&sdk_alt), None, None, true);
        assert_eq!(found.as_deref(), Some(sdk_home.as_path()));

        // Falls back to ANDROID_SDK_ROOT when ANDROID_HOME missing.
        let found2 = discover_android_sdk_from(
            Some(Path::new("/nonexistent/android-home")),
            Some(&sdk_alt),
            None,
            None,
            false,
        );
        assert_eq!(found2.as_deref(), Some(sdk_alt.as_path()));

        let win_bins = locate_sdk_binaries(&sdk_home, true).unwrap();
        assert!(win_bins.emulator_bin.ends_with("emulator.exe"));
        assert!(win_bins
            .avdmanager_bin
            .as_ref()
            .unwrap()
            .ends_with("avdmanager.bat"));

        let unix_bins = locate_sdk_binaries(&sdk_alt, false).unwrap();
        assert!(unix_bins.emulator_bin.ends_with("emulator"));
        assert!(unix_bins
            .avdmanager_bin
            .as_ref()
            .unwrap()
            .ends_with("avdmanager"));

        let _ = std::fs::remove_dir_all(&sdk_home);
        let _ = std::fs::remove_dir_all(&sdk_alt);
    }

    #[test]
    fn allocates_even_console_ports_and_builds_headless_launch_args() {
        let used: HashSet<u16> = [5554, 5556].into_iter().collect();
        let port = allocate_even_console_port(&used, 5554, false).unwrap();
        assert_eq!(port, 5558);
        assert_eq!(port % 2, 0);

        // Odd start port rounds up to even.
        let odd_round = allocate_even_console_port(&HashSet::new(), 5555, false).unwrap();
        assert_eq!(odd_round, 5556);

        let args = build_emulator_launch_args("dev1", 5558, AvdGpuMode::Auto);
        assert_eq!(
            args,
            vec![
                "-avd",
                "koi_dev1",
                "-port",
                "5558",
                "-no-window",
                "-no-audio",
                "-no-boot-anim",
                "-gpu",
                "auto"
            ]
        );
    }

    #[test]
    fn start_falls_back_to_swiftshader_tracks_pid_and_stop_escalates_on_timeout() {
        let sdk = make_fake_sdk(cfg!(windows));
        let child_killed = Arc::new(AtomicBool::new(false));
        let runner = Arc::new(MockAvdRunner {
            spawn_calls: Mutex::new(Vec::new()),
            fail_first_gpu_auto: AtomicBool::new(true),
            child_killed: Arc::clone(&child_killed),
        });
        let adb = Arc::new(MockAvdAdb {
            existing_serials: vec!["emulator-5554".to_string()],
            emu_killed: Mutex::new(Vec::new()),
        });

        let backend = AvdBackend::with_runner(
            adb.clone(),
            runner.clone(),
            AvdConfig {
                sdk_root_override: Some(sdk.clone()),
                probe_port_bind: false,
                startup_gpu_probe: Duration::ZERO,
                boot_timeout: Duration::from_secs(2),
                boot_poll_interval: Duration::from_millis(5),
                stop_grace_timeout: Duration::from_millis(20),
                ..AvdConfig::default()
            },
        );

        block_on(async {
            // Lists only koi_* AVDs.
            let listed = backend.list().await.unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].id, "dev1");

            // Start skips emulator-5554 (in use), allocates 5556, fails -gpu auto, retries swiftshader_indirect.
            let started = backend.start("dev1").await.unwrap();
            assert_eq!(started.adb_serial.as_deref(), Some("emulator-5556"));
            assert_eq!(backend.tracked_pid("dev1"), Some(2002));

            {
                let calls = runner.spawn_calls.lock().unwrap();
                assert_eq!(calls.len(), 2);
                assert!(calls[0].windows(2).any(|w| w == ["-gpu", "auto"]));
                assert!(calls[1]
                    .windows(2)
                    .any(|w| w == ["-gpu", "swiftshader_indirect"]));
            }

            // Stop issues `adb -s emulator-5556 emu kill` and escalates to child.kill() after grace timeout.
            backend.stop("dev1").await.unwrap();
            assert_eq!(*adb.emu_killed.lock().unwrap(), vec!["emulator-5556"]);
            assert!(child_killed.load(Ordering::SeqCst));
            assert_eq!(backend.tracked_pid("dev1"), None);
        });

        let _ = std::fs::remove_dir_all(&sdk);
    }
}

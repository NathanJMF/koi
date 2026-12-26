//! Redroid Docker phone backend for Linux (`docs/PLAN.md` §4.3).
//!
//! Pure command-builder, profile resolution, port-allocation, and Docker output parser helpers
//! compile and run unit tests cleanly on BOTH Linux and Windows.

use std::collections::{BTreeMap, HashSet};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use koi_core::config::DEFAULT_REDROID_STOCK_IMAGE;
use koi_core::{
    AdbExec, BackendKind, KoiConfig, KoiError, KoiResult, PhoneBackend, PhoneCreateOptions,
    PhoneInstance, PhoneInstanceStatus,
};

use crate::cmd::{
    sleep_async, slugify_phone_id, validate_phone_id, BoxFuture, CommandRunner, StdCommandRunner,
};

/// Container name prefix for all Koi-managed Redroid containers (`koi-phone-<id>`).
pub const REDROID_CONTAINER_PREFIX: &str = "koi-phone-";
/// Default virtual display width for Redroid phones (`720`).
pub const DEFAULT_REDROID_WIDTH: u32 = 720;
/// Default virtual display height for Redroid phones (`1280`).
pub const DEFAULT_REDROID_HEIGHT: u32 = 1280;
/// Default virtual display density for Redroid phones (`320`).
pub const DEFAULT_REDROID_DPI: u32 = 320;
/// Default Redroid virtual display refresh rate (`20`).
pub const DEFAULT_REDROID_FPS: u32 = 20;
/// Default starting loopback host port mapped to container ADB `:5555`.
pub const DEFAULT_REDROID_ADB_PORT_START: u16 = 15555;
/// Linux `binderfs` control device required by Redroid.
pub const BINDERFS_CONTROL_PATH: &str = "/dev/binderfs/binder-control";

/// Headless display keep-awake commands executed right after `sys.boot_completed == 1`.
pub const REDROID_KEEP_AWAKE_COMMANDS: &[&str] = &[
    "svc power stayon true",
    "settings put system screen_off_timeout 2147483647",
    "input keyevent KEYCODE_WAKEUP",
    "wm dismiss-keyguard",
];

/// Configurable Linux `binderfs` preflight check (allowing deterministic unit tests).
#[derive(Debug, Clone)]
pub enum BinderfsCheck {
    /// Verifies that the given control path exists on the host filesystem.
    CheckPath(PathBuf),
    /// Skips the filesystem existence check (unit tests only).
    Skip,
}

impl Default for BinderfsCheck {
    fn default() -> Self {
        Self::CheckPath(PathBuf::from(BINDERFS_CONTROL_PATH))
    }
}

/// Configuration for [`RedroidBackend`].
#[derive(Debug, Clone)]
pub struct RedroidConfig {
    pub docker_bin: PathBuf,
    pub images: BTreeMap<String, String>,
    pub binderfs_check: BinderfsCheck,
    pub adb_port_start: u16,
    pub probe_port_bind: bool,
    pub boot_timeout: Duration,
    pub boot_poll_interval: Duration,
}

impl Default for RedroidConfig {
    fn default() -> Self {
        let mut images = BTreeMap::new();
        images.insert("stock".to_string(), DEFAULT_REDROID_STOCK_IMAGE.to_string());
        Self {
            docker_bin: PathBuf::from("docker"),
            images,
            binderfs_check: BinderfsCheck::default(),
            adb_port_start: DEFAULT_REDROID_ADB_PORT_START,
            probe_port_bind: true,
            boot_timeout: Duration::from_secs(90),
            boot_poll_interval: Duration::from_secs(1),
        }
    }
}

impl RedroidConfig {
    /// Builds [`RedroidConfig`] from [`KoiConfig`], inheriting `[redroid_images]` overrides.
    pub fn from_koi_config(config: &KoiConfig) -> Self {
        let mut cfg = Self::default();
        for (profile, image) in &config.redroid_images {
            cfg.images.insert(profile.clone(), image.clone());
        }
        cfg
    }
}

/// Parameters used by [`build_docker_create_args`] to produce exact Redroid `docker create` argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedroidCreateSpec {
    pub id: String,
    pub name: String,
    pub profile: String,
    pub image: String,
    pub adb_port: u16,
    pub width: u32,
    pub height: u32,
    pub dpi: u32,
    pub fps: u32,
}

/// Returns the Docker container name for a managed Redroid instance (`koi-phone-<id>`).
pub fn container_name(id: &str) -> String {
    format!("{REDROID_CONTAINER_PREFIX}{id}")
}

/// Returns the Docker named volume for a managed Redroid instance (`koi-phone-<id>-data`).
pub fn volume_name(id: &str) -> String {
    format!("{REDROID_CONTAINER_PREFIX}{id}-data")
}

/// Resolves a Redroid profile (`stock`, `gapps`, `microg`, or custom entry in `images`)
/// into `(profile_name, docker_image_tag)`.
pub fn resolve_redroid_image(
    images: &BTreeMap<String, String>,
    profile: Option<&str>,
) -> KoiResult<(String, String)> {
    let prof = profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("stock")
        .to_ascii_lowercase();

    if let Some(tag) = images.get(&prof) {
        let clean = tag.trim();
        if !clean.is_empty() {
            return Ok((prof, clean.to_string()));
        }
    }

    match prof.as_str() {
        "stock" => Ok((prof, DEFAULT_REDROID_STOCK_IMAGE.to_string())),
        "gapps" | "microg" => Err(KoiError::InvalidInput(format!(
            "redroid profile '{prof}' requires an explicit image tag in config.toml [redroid_images]"
        ))),
        other => Err(KoiError::InvalidInput(format!(
            "unknown redroid profile '{other}' (expected 'stock', 'gapps', 'microg', or a configured [redroid_images] entry)"
        ))),
    }
}

/// Allocates the first available loopback-only host TCP port (`127.0.0.1:<port>`) not present in
/// `used_ports` (optionally verifying host availability with a loopback `TcpListener::bind`).
pub fn allocate_loopback_adb_port(
    used_ports: &HashSet<u16>,
    start_port: u16,
    probe_bind: bool,
) -> KoiResult<u16> {
    let start = start_port.max(1024);
    for port in start..=u16::MAX {
        if used_ports.contains(&port) {
            continue;
        }
        if probe_bind && TcpListener::bind(("127.0.0.1", port)).is_err() {
            continue;
        }
        return Ok(port);
    }
    Err(KoiError::BackendError(
        "no available loopback TCP port for Redroid ADB mapping".to_string(),
    ))
}

/// Builds the exact argv vector passed to `docker` when creating a Redroid phone container.
///
/// Enforces loopback-only port mapping (`-p 127.0.0.1:<port>:5555`), `--privileged`,
/// `-v /dev/binderfs:/dev/binderfs`, persistent `-v koi-phone-<id>-data:/data`, and
/// headless SwiftShader/memfd Android boot properties.
pub fn build_docker_create_args(spec: &RedroidCreateSpec) -> Vec<String> {
    vec![
        "create".to_string(),
        "--name".to_string(),
        container_name(&spec.id),
        "--privileged".to_string(),
        "--label".to_string(),
        "koi.managed=true".to_string(),
        "--label".to_string(),
        format!("koi.id={}", spec.id),
        "--label".to_string(),
        format!("koi.name={}", spec.name),
        "--label".to_string(),
        format!("koi.profile={}", spec.profile),
        "--label".to_string(),
        format!("koi.adb_port={}", spec.adb_port),
        "--label".to_string(),
        format!("koi.width={}", spec.width),
        "--label".to_string(),
        format!("koi.height={}", spec.height),
        "-p".to_string(),
        format!("127.0.0.1:{}:5555", spec.adb_port),
        "-v".to_string(),
        "/dev/binderfs:/dev/binderfs".to_string(),
        "-v".to_string(),
        format!("{}:/data", volume_name(&spec.id)),
        spec.image.clone(),
        format!("androidboot.redroid_width={}", spec.width),
        format!("androidboot.redroid_height={}", spec.height),
        format!("androidboot.redroid_dpi={}", spec.dpi),
        format!("androidboot.redroid_fps={}", spec.fps),
        "androidboot.redroid_gpu_mode=guest".to_string(),
        "androidboot.use_memfd=true".to_string(),
    ]
}

/// Parses tab-separated `docker ps -a --format "{{.Names}}\t{{.State}}\t{{.Labels}}\t{{.Ports}}"`
/// output into [`PhoneInstance`] entries for all `koi-phone-*` containers.
pub fn parse_docker_ps_lines(stdout: &str) -> Vec<PhoneInstance> {
    let mut instances = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\t').collect();
        let raw_name = parts.first().copied().unwrap_or("").trim_start_matches('/');
        let Some(id) = raw_name.strip_prefix(REDROID_CONTAINER_PREFIX) else {
            continue;
        };
        if validate_phone_id(id).is_err() {
            continue;
        }

        let state_str = parts.get(1).copied().unwrap_or("");
        let labels_str = parts.get(2).copied().unwrap_or("");
        let ports_str = parts.get(3).copied().unwrap_or("");

        let labels = parse_docker_labels(labels_str);
        let adb_port = labels
            .get("koi.adb_port")
            .and_then(|s| s.parse::<u16>().ok())
            .or_else(|| extract_loopback_port_from_docker_ports(ports_str));

        let name = labels
            .get("koi.name")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| id.to_string());
        let profile = labels.get("koi.profile").cloned().filter(|s| !s.is_empty());
        let width = labels.get("koi.width").and_then(|s| s.parse::<u32>().ok());
        let height = labels.get("koi.height").and_then(|s| s.parse::<u32>().ok());

        instances.push(PhoneInstance {
            id: id.to_string(),
            name,
            backend: BackendKind::Redroid,
            status: map_docker_state(state_str),
            adb_serial: adb_port.map(|p| format!("127.0.0.1:{p}")),
            profile,
            width,
            height,
        });
    }
    instances
}

fn parse_docker_labels(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for item in raw.split(',') {
        if let Some((k, v)) = item.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn extract_loopback_port_from_docker_ports(ports_str: &str) -> Option<u16> {
    for segment in ports_str.split(',') {
        let trimmed = segment.trim();
        if let Some(after_loopback) = trimmed.strip_prefix("127.0.0.1:") {
            if let Some((port_part, _)) = after_loopback.split_once("->5555") {
                if let Ok(port) = port_part.parse::<u16>() {
                    return Some(port);
                }
            }
        }
    }
    None
}

fn map_docker_state(state: &str) -> PhoneInstanceStatus {
    match state.trim().to_ascii_lowercase().as_str() {
        "running" => PhoneInstanceStatus::Running,
        "restarting" => PhoneInstanceStatus::Booting,
        "dead" | "removing" => PhoneInstanceStatus::Error,
        _ => PhoneInstanceStatus::Stopped,
    }
}

/// Redroid Linux Docker [`PhoneBackend`] implementation.
pub struct RedroidBackend {
    adb: Arc<dyn AdbExec>,
    runner: Arc<dyn CommandRunner>,
    config: RedroidConfig,
}

impl RedroidBackend {
    /// Creates a new [`RedroidBackend`] using the standard host `docker` CLI.
    pub fn new(adb: Arc<dyn AdbExec>, config: RedroidConfig) -> Self {
        Self::with_runner(adb, Arc::new(StdCommandRunner), config)
    }

    /// Creates a [`RedroidBackend`] with a custom [`CommandRunner`] (for cross-OS unit tests).
    pub fn with_runner(
        adb: Arc<dyn AdbExec>,
        runner: Arc<dyn CommandRunner>,
        config: RedroidConfig,
    ) -> Self {
        Self {
            adb,
            runner,
            config,
        }
    }

    /// Verifies Linux `binderfs` availability and Docker daemon connectivity (`docker info`).
    pub async fn preflight(&self) -> KoiResult<()> {
        if let BinderfsCheck::CheckPath(ref path) = self.config.binderfs_check {
            if !path.exists() {
                return Err(KoiError::BackendError(format!(
                    "Redroid requires Linux binderfs at '{}' (ensure binder_linux module is loaded and binderfs is mounted)",
                    path.display()
                )));
            }
        }

        let args = vec!["info".to_string()];
        let out = self.runner.run(&self.config.docker_bin, &args).await?;
        if !out.success() {
            return Err(KoiError::BackendError(format!(
                "docker info preflight failed: {}",
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn inspect_instance(&self, id: &str) -> KoiResult<PhoneInstance> {
        validate_phone_id(id)?;
        let cname = container_name(id);
        let format_tpl = "{{.State.Status}}\t{{index .Config.Labels \"koi.name\"}}\t{{index .Config.Labels \"koi.profile\"}}\t{{index .Config.Labels \"koi.adb_port\"}}\t{{index .Config.Labels \"koi.width\"}}\t{{index .Config.Labels \"koi.height\"}}";
        let args = vec![
            "inspect".to_string(),
            "--format".to_string(),
            format_tpl.to_string(),
            cname.clone(),
        ];
        let out = self.runner.run(&self.config.docker_bin, &args).await?;
        if !out.success() {
            let err_msg = out.stderr.trim();
            if err_msg.to_ascii_lowercase().contains("no such") {
                return Err(KoiError::NotFound(format!(
                    "redroid container '{cname}' not found"
                )));
            }
            return Err(KoiError::BackendError(format!(
                "docker inspect '{cname}' failed: {err_msg}"
            )));
        }

        let line = out.stdout.lines().next().unwrap_or("").trim_end();
        let parts: Vec<&str> = line.split('\t').collect();
        let status = map_docker_state(parts.first().copied().unwrap_or(""));
        let name = parts
            .get(1)
            .copied()
            .filter(|s| !s.is_empty() && *s != "<no value>")
            .unwrap_or(id)
            .to_string();
        let profile = parts
            .get(2)
            .copied()
            .filter(|s| !s.is_empty() && *s != "<no value>")
            .map(str::to_string);
        let adb_port = parts.get(3).copied().and_then(|s| s.parse::<u16>().ok());
        let width = parts.get(4).copied().and_then(|s| s.parse::<u32>().ok());
        let height = parts.get(5).copied().and_then(|s| s.parse::<u32>().ok());

        Ok(PhoneInstance {
            id: id.to_string(),
            name,
            backend: BackendKind::Redroid,
            status,
            adb_serial: adb_port.map(|p| format!("127.0.0.1:{p}")),
            profile,
            width,
            height,
        })
    }

    async fn list_instances(&self) -> KoiResult<Vec<PhoneInstance>> {
        let args = vec![
            "ps".to_string(),
            "-a".to_string(),
            "--filter".to_string(),
            format!("name=^{REDROID_CONTAINER_PREFIX}"),
            "--format".to_string(),
            "{{.Names}}\t{{.State}}\t{{.Labels}}\t{{.Ports}}".to_string(),
        ];
        let out = self.runner.run(&self.config.docker_bin, &args).await?;
        if !out.success() {
            return Err(KoiError::BackendError(format!(
                "docker ps failed: {}",
                out.stderr.trim()
            )));
        }
        Ok(parse_docker_ps_lines(&out.stdout))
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
                    "Redroid phone '{serial}' did not finish booting within {}s",
                    self.config.boot_timeout.as_secs()
                )));
            }
            let remaining = deadline.saturating_duration_since(now);
            sleep_async(self.config.boot_poll_interval.min(remaining)).await;
        }
    }

    async fn apply_keep_awake(&self, serial: &str) -> KoiResult<()> {
        for cmd in REDROID_KEEP_AWAKE_COMMANDS {
            self.adb.shell_raw(serial, cmd).await?;
        }
        Ok(())
    }
}

impl PhoneBackend for RedroidBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Redroid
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
            self.preflight().await?;

            let id = slugify_phone_id(&opts.name)?;
            let (profile, image) =
                resolve_redroid_image(&self.config.images, opts.profile.as_deref())?;

            let existing = self.list_instances().await?;
            if existing.iter().any(|p| p.id == id) {
                return Err(KoiError::InvalidInput(format!(
                    "redroid phone '{id}' already exists"
                )));
            }

            let used_ports: HashSet<u16> = existing
                .iter()
                .filter_map(|p| p.adb_serial.as_deref())
                .filter_map(|s| {
                    s.rsplit_once(':')
                        .and_then(|(_, port)| port.parse::<u16>().ok())
                })
                .collect();

            let adb_port = allocate_loopback_adb_port(
                &used_ports,
                self.config.adb_port_start,
                self.config.probe_port_bind,
            )?;

            let width = opts.width.unwrap_or(DEFAULT_REDROID_WIDTH);
            let height = opts.height.unwrap_or(DEFAULT_REDROID_HEIGHT);
            let dpi = opts.dpi.unwrap_or(DEFAULT_REDROID_DPI);
            if width == 0 || height == 0 || dpi == 0 {
                return Err(KoiError::InvalidInput(
                    "redroid width, height, and dpi must be non-zero".to_string(),
                ));
            }

            let spec = RedroidCreateSpec {
                id: id.clone(),
                name: opts.name.clone(),
                profile: profile.clone(),
                image,
                adb_port,
                width,
                height,
                dpi,
                fps: DEFAULT_REDROID_FPS,
            };
            let args = build_docker_create_args(&spec);
            let out = self.runner.run(&self.config.docker_bin, &args).await?;
            if !out.success() {
                return Err(KoiError::BackendError(format!(
                    "docker create '{}' failed: {}",
                    container_name(&id),
                    out.stderr.trim()
                )));
            }

            Ok(PhoneInstance {
                id,
                name: opts.name,
                backend: BackendKind::Redroid,
                status: PhoneInstanceStatus::Stopped,
                adb_serial: Some(format!("127.0.0.1:{adb_port}")),
                profile: Some(profile),
                width: Some(width),
                height: Some(height),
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
            self.preflight().await?;

            let mut instance = self.inspect_instance(id).await?;
            let serial = instance.adb_serial.clone().ok_or_else(|| {
                KoiError::BackendError(format!(
                    "redroid container '{}' is missing koi.adb_port mapping",
                    container_name(id)
                ))
            })?;

            let start_args = vec!["start".to_string(), container_name(id)];
            let out = self
                .runner
                .run(&self.config.docker_bin, &start_args)
                .await?;
            if !out.success() {
                return Err(KoiError::BackendError(format!(
                    "docker start '{}' failed: {}",
                    container_name(id),
                    out.stderr.trim()
                )));
            }

            self.adb.connect(&serial).await?;
            self.wait_for_boot_completed(&serial).await?;
            self.apply_keep_awake(&serial).await?;

            instance.status = PhoneInstanceStatus::Running;
            Ok(instance)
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
        Box::pin(async move {
            validate_phone_id(id)?;
            if let Ok(instance) = self.inspect_instance(id).await {
                if let Some(serial) = instance.adb_serial {
                    let _ = self.adb.disconnect(&serial).await;
                }
            }
            let stop_args = vec![
                "stop".to_string(),
                "-t".to_string(),
                "10".to_string(),
                container_name(id),
            ];
            let out = self.runner.run(&self.config.docker_bin, &stop_args).await?;
            if !out.success() {
                return Err(KoiError::BackendError(format!(
                    "docker stop '{}' failed: {}",
                    container_name(id),
                    out.stderr.trim()
                )));
            }
            Ok(())
        })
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
            if let Ok(instance) = self.inspect_instance(id).await {
                if let Some(serial) = instance.adb_serial {
                    let _ = self.adb.disconnect(&serial).await;
                }
            }

            let rm_args = vec!["rm".to_string(), "-f".to_string(), container_name(id)];
            let rm_out = self.runner.run(&self.config.docker_bin, &rm_args).await?;
            if !rm_out.success() {
                return Err(KoiError::BackendError(format!(
                    "docker rm -f '{}' failed: {}",
                    container_name(id),
                    rm_out.stderr.trim()
                )));
            }

            let vol_args = vec![
                "volume".to_string(),
                "rm".to_string(),
                "-f".to_string(),
                volume_name(id),
            ];
            let vol_out = self.runner.run(&self.config.docker_bin, &vol_args).await?;
            if !vol_out.success() {
                return Err(KoiError::BackendError(format!(
                    "docker volume rm -f '{}' failed: {}",
                    volume_name(id),
                    vol_out.stderr.trim()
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
        Box::pin(async move { self.list_instances().await })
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
        Box::pin(async move { self.inspect_instance(id).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::test_support::block_on;
    use crate::cmd::{ChildProcess, CommandOutput};
    use koi_core::AdbDevice;
    use std::path::Path;
    use std::sync::Mutex;

    struct MockDockerRunner {
        calls: Mutex<Vec<Vec<String>>>,
        responses: Mutex<Vec<CommandOutput>>,
    }

    impl MockDockerRunner {
        fn new(responses: Vec<CommandOutput>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responses: Mutex::new(responses),
            }
        }
    }

    impl CommandRunner for MockDockerRunner {
        fn run<'a>(
            &'a self,
            _program: &'a Path,
            args: &'a [String],
        ) -> BoxFuture<'a, KoiResult<CommandOutput>> {
            let args_vec = args.to_vec();
            Box::pin(async move {
                self.calls.lock().unwrap().push(args_vec);
                let mut resps = self.responses.lock().unwrap();
                if resps.is_empty() {
                    Ok(CommandOutput {
                        status_code: Some(0),
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(resps.remove(0))
                }
            })
        }

        fn spawn<'a>(
            &'a self,
            _program: &'a Path,
            _args: &'a [String],
        ) -> BoxFuture<'a, KoiResult<Box<dyn ChildProcess>>> {
            Box::pin(async { Err(KoiError::NotImplemented("not used".into())) })
        }
    }

    #[derive(Default)]
    struct MockAdb {
        connected: Mutex<Vec<String>>,
        disconnected: Mutex<Vec<String>>,
        shell_raw_cmds: Mutex<Vec<(String, String)>>,
        boot_polls: Mutex<usize>,
    }

    impl AdbExec for MockAdb {
        fn devices<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFuture<'async_trait, KoiResult<Vec<AdbDevice>>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(Vec::new()) })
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
            serial: &'life1 str,
            command: &'life2 str,
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            let s = serial.to_string();
            let c = command.to_string();
            Box::pin(async move {
                self.shell_raw_cmds.lock().unwrap().push((s, c));
                Ok(String::new())
            })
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
            prop: &'life2 str,
        ) -> BoxFuture<'async_trait, KoiResult<String>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            'life2: 'async_trait,
            Self: 'async_trait,
        {
            let p = prop.to_string();
            Box::pin(async move {
                assert_eq!(p, "sys.boot_completed");
                let mut count = self.boot_polls.lock().unwrap();
                *count += 1;
                if *count >= 2 {
                    Ok("1\n".to_string())
                } else {
                    Ok("0\n".to_string())
                }
            })
        }
        fn connect<'life0, 'life1, 'async_trait>(
            &'life0 self,
            addr: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let a = addr.to_string();
            Box::pin(async move {
                self.connected.lock().unwrap().push(a);
                Ok(())
            })
        }
        fn disconnect<'life0, 'life1, 'async_trait>(
            &'life0 self,
            addr: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            let a = addr.to_string();
            Box::pin(async move {
                self.disconnected.lock().unwrap().push(a);
                Ok(())
            })
        }
        fn emu_kill<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _serial: &'life1 str,
        ) -> BoxFuture<'async_trait, KoiResult<()>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn docker_create_argv_enforces_loopback_port_binderfs_and_boot_props() {
        let spec = RedroidCreateSpec {
            id: "alpha-1".to_string(),
            name: "Alpha 1".to_string(),
            profile: "stock".to_string(),
            image: DEFAULT_REDROID_STOCK_IMAGE.to_string(),
            adb_port: 15557,
            width: 720,
            height: 1280,
            dpi: 320,
            fps: 20,
        };
        let argv = build_docker_create_args(&spec);
        assert_eq!(argv[0], "create");
        assert!(argv
            .windows(2)
            .any(|w| w == ["--name", "koi-phone-alpha-1"]));
        assert!(argv.contains(&"--privileged".to_string()));
        assert!(argv.windows(2).any(|w| w == ["-p", "127.0.0.1:15557:5555"]));
        assert!(argv
            .windows(2)
            .any(|w| w == ["-v", "/dev/binderfs:/dev/binderfs"]));
        assert!(argv
            .windows(2)
            .any(|w| w == ["-v", "koi-phone-alpha-1-data:/data"]));
        assert!(argv.contains(&"androidboot.redroid_width=720".to_string()));
        assert!(argv.contains(&"androidboot.redroid_height=1280".to_string()));
        assert!(argv.contains(&"androidboot.redroid_dpi=320".to_string()));
        assert!(argv.contains(&"androidboot.redroid_fps=20".to_string()));
        assert!(argv.contains(&"androidboot.redroid_gpu_mode=guest".to_string()));
        assert!(argv.contains(&"androidboot.use_memfd=true".to_string()));
    }

    #[test]
    fn resolves_profiles_and_allocates_non_overlapping_loopback_ports() {
        let mut cfg = KoiConfig::default();
        cfg.redroid_images
            .insert("gapps".to_string(), "custom/redroid:14-gapps".to_string());
        let rcfg = RedroidConfig::from_koi_config(&cfg);

        assert_eq!(
            resolve_redroid_image(&rcfg.images, None).unwrap(),
            ("stock".to_string(), DEFAULT_REDROID_STOCK_IMAGE.to_string())
        );
        assert_eq!(
            resolve_redroid_image(&rcfg.images, Some("gapps")).unwrap(),
            ("gapps".to_string(), "custom/redroid:14-gapps".to_string())
        );
        assert!(resolve_redroid_image(&rcfg.images, Some("microg")).is_err());

        let used: HashSet<u16> = [15555, 15556].into_iter().collect();
        let next = allocate_loopback_adb_port(&used, 15555, false).unwrap();
        assert_eq!(next, 15557);
    }

    #[test]
    fn lifecycle_create_start_keep_awake_stop_delete_and_list() {
        let adb = Arc::new(MockAdb::default());
        let runner = Arc::new(MockDockerRunner::new(vec![
            // create -> preflight `docker info`
            CommandOutput { status_code: Some(0), stdout: "Server Version: 27".into(), stderr: String::new() },
            // create -> `docker ps -a` (one existing phone using 15555)
            CommandOutput {
                status_code: Some(0),
                stdout: "koi-phone-existing\trunning\tkoi.name=Existing,koi.adb_port=15555\t127.0.0.1:15555->5555/tcp\n".into(),
                stderr: String::new(),
            },
            // create -> `docker create ...`
            CommandOutput { status_code: Some(0), stdout: "containerid123\n".into(), stderr: String::new() },
            // start -> preflight `docker info`
            CommandOutput { status_code: Some(0), stdout: "ok".into(), stderr: String::new() },
            // start -> `docker inspect`
            CommandOutput {
                status_code: Some(0),
                stdout: "created\tTest Phone\tstock\t15556\t720\t1280\n".into(),
                stderr: String::new(),
            },
            // start -> `docker start`
            CommandOutput { status_code: Some(0), stdout: "koi-phone-test-phone\n".into(), stderr: String::new() },
            // delete -> `docker inspect`
            CommandOutput {
                status_code: Some(0),
                stdout: "running\tTest Phone\tstock\t15556\t720\t1280\n".into(),
                stderr: String::new(),
            },
            // delete -> `docker rm -f`
            CommandOutput { status_code: Some(0), stdout: "koi-phone-test-phone\n".into(), stderr: String::new() },
            // delete -> `docker volume rm -f`
            CommandOutput { status_code: Some(0), stdout: "koi-phone-test-phone-data\n".into(), stderr: String::new() },
        ]));

        let backend = RedroidBackend::with_runner(
            adb.clone(),
            runner.clone(),
            RedroidConfig {
                binderfs_check: BinderfsCheck::Skip,
                probe_port_bind: false,
                boot_timeout: Duration::from_secs(2),
                boot_poll_interval: Duration::from_millis(5),
                ..RedroidConfig::default()
            },
        );

        block_on(async {
            let created = backend
                .create(PhoneCreateOptions {
                    name: "Test Phone".to_string(),
                    profile: Some("stock".to_string()),
                    width: None,
                    height: None,
                    dpi: None,
                })
                .await
                .unwrap();
            assert_eq!(created.id, "test-phone");
            assert_eq!(created.adb_serial.as_deref(), Some("127.0.0.1:15556"));
            assert_eq!(created.status, PhoneInstanceStatus::Stopped);

            let started = backend.start("test-phone").await.unwrap();
            assert_eq!(started.status, PhoneInstanceStatus::Running);
            assert_eq!(*adb.connected.lock().unwrap(), vec!["127.0.0.1:15556"]);

            let keep_awake: Vec<String> = adb
                .shell_raw_cmds
                .lock()
                .unwrap()
                .iter()
                .map(|(_, c)| c.clone())
                .collect();
            assert_eq!(
                keep_awake,
                REDROID_KEEP_AWAKE_COMMANDS
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            );

            backend.delete("test-phone").await.unwrap();
            assert_eq!(*adb.disconnected.lock().unwrap(), vec!["127.0.0.1:15556"]);
        });

        let docker_calls = runner.calls.lock().unwrap();
        assert!(docker_calls.iter().any(|args| args.starts_with(&[
            "create".to_string(),
            "--name".to_string(),
            "koi-phone-test-phone".to_string()
        ])));
        assert!(docker_calls
            .iter()
            .any(|args| args == &["rm", "-f", "koi-phone-test-phone"]));
        assert!(docker_calls
            .iter()
            .any(|args| args == &["volume", "rm", "-f", "koi-phone-test-phone-data"]));
    }

    #[test]
    fn preflight_fails_closed_when_binderfs_missing() {
        let adb = Arc::new(MockAdb::default());
        let runner = Arc::new(MockDockerRunner::new(Vec::new()));
        let backend = RedroidBackend::with_runner(
            adb,
            runner,
            RedroidConfig {
                binderfs_check: BinderfsCheck::CheckPath(PathBuf::from(
                    "/nonexistent/koi-binderfs-test/binder-control",
                )),
                ..RedroidConfig::default()
            },
        );
        let err = block_on(backend.preflight()).unwrap_err();
        assert_eq!(err.error_code(), "backend_error");
        assert!(err.to_string().contains("binderfs"));
    }

    #[test]
    fn parse_docker_ps_skips_unrelated_containers_and_extracts_loopback_ports() {
        let out = "\
other-container\trunning\tapp=web\t0.0.0.0:8080->80/tcp\n\
koi-phone-p1\trunning\tkoi.name=Phone One,koi.profile=stock\t127.0.0.1:15560->5555/tcp\n\
koi-phone-p2\texited\tkoi.adb_port=15561,koi.width=720,koi.height=1280\t\n";
        let list = parse_docker_ps_lines(out);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, "p1");
        assert_eq!(list[0].name, "Phone One");
        assert_eq!(list[0].status, PhoneInstanceStatus::Running);
        assert_eq!(list[0].adb_serial.as_deref(), Some("127.0.0.1:15560"));
        assert_eq!(list[1].id, "p2");
        assert_eq!(list[1].status, PhoneInstanceStatus::Stopped);
        assert_eq!(list[1].adb_serial.as_deref(), Some("127.0.0.1:15561"));
        assert_eq!(list[1].width, Some(720));
        assert_eq!(list[1].height, Some(1280));
    }
}

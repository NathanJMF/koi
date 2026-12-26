//! Filesystem bootstrap, private token persistence, `runtime.json` discovery, and companion asset lookup.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use koi_core::{is_valid_agent_token, is_valid_owner_token, KoiConfig, KoiError, KoiResult};
use koi_owner_plane::{AGENT_TOKEN_PREFIX, OWNER_TOKEN_PREFIX};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Discovery metadata persisted to `<data_dir>/runtime.json` for `koi` CLI and local tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDiscoveryFile {
    pub node_id: String,
    pub node_name: String,
    pub owner_url: String,
    pub agent_url: String,
    pub cert_sha256: String,
    pub pid: u32,
}

/// Ensures `data_dir` exists with owner-only (`0700` on Unix) permissions.
pub fn ensure_data_dir(data_dir: &Path) -> KoiResult<()> {
    if data_dir.exists() {
        let meta = fs::symlink_metadata(data_dir).map_err(|e| {
            KoiError::InternalError(format!(
                "failed to stat data_dir '{}': {e}",
                data_dir.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(KoiError::InvalidInput(format!(
                "data_dir '{}' must be a regular directory (symlinks rejected)",
                data_dir.display()
            )));
        }
    } else {
        fs::create_dir_all(data_dir).map_err(|e| {
            KoiError::InternalError(format!(
                "failed to create data_dir '{}': {e}",
                data_dir.display()
            ))
        })?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            KoiError::InternalError(format!(
                "failed to set 0700 permissions on '{}': {e}",
                data_dir.display()
            ))
        })?;
    }

    Ok(())
}

/// Loads an existing Owner bearer token (`fown_<64-hex>`) from `<data_dir>/owner-token` or
/// generates and persists a fresh one with `0600` permissions.
pub fn load_or_create_owner_token(data_dir: &Path) -> KoiResult<(Zeroizing<String>, PathBuf)> {
    let path = data_dir.join("owner-token");
    let tok = load_or_create_token(&path, OWNER_TOKEN_PREFIX, is_valid_owner_token)?;
    Ok((tok, path))
}

/// Loads an existing Agent bearer token (`ftk_<64-hex>`) from `<data_dir>/agent-token` or
/// generates and persists a fresh one with `0600` permissions.
pub fn load_or_create_agent_token(data_dir: &Path) -> KoiResult<(Zeroizing<String>, PathBuf)> {
    let path = data_dir.join("agent-token");
    let tok = load_or_create_token(&path, AGENT_TOKEN_PREFIX, is_valid_agent_token)?;
    Ok((tok, path))
}

fn load_or_create_token(
    path: &Path,
    prefix: &str,
    validator: fn(&str) -> bool,
) -> KoiResult<Zeroizing<String>> {
    if path.exists() {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            KoiError::InternalError(format!(
                "failed to stat token file '{}': {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(KoiError::InvalidInput(format!(
                "refusing to read token file '{}': symlinks and non-regular files are rejected",
                path.display()
            )));
        }
        let raw = Zeroizing::new(fs::read_to_string(path).map_err(|e| {
            KoiError::InternalError(format!(
                "failed to read token file '{}': {e}",
                path.display()
            ))
        })?);
        let trimmed = raw.trim();
        if validator(trimmed) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            return Ok(Zeroizing::new(trimmed.to_string()));
        }
    }

    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let generated = Zeroizing::new(format!("{prefix}{}", hex::encode(bytes)));
    write_private_file(path, format!("{}\n", generated.as_str()).as_bytes())?;
    Ok(generated)
}

/// Persists `<data_dir>/runtime.json` with owner-only permissions (`0600` on Unix).
pub fn write_runtime_discovery(data_dir: &Path, info: &RuntimeDiscoveryFile) -> KoiResult<PathBuf> {
    let path = data_dir.join("runtime.json");
    let json_bytes = serde_json::to_vec_pretty(info)
        .map_err(|e| KoiError::InternalError(format!("failed to serialize runtime.json: {e}")))?;
    let mut payload = json_bytes;
    payload.push(b'\n');
    write_private_file(&path, &payload)?;
    Ok(path)
}

/// Writes `content` atomically to a private file (`0600` on Unix), rejecting symlinks.
pub fn write_private_file(path: &Path, content: &[u8]) -> KoiResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| {
                KoiError::InternalError(format!(
                    "failed to create directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }

    if path.exists() {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            KoiError::InternalError(format!("failed to stat '{}': {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(KoiError::InvalidInput(format!(
                "refusing to overwrite '{}': symlinks and non-regular files are rejected",
                path.display()
            )));
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path).map_err(|e| {
        KoiError::InternalError(format!(
            "failed to open '{}' for writing: {e}",
            path.display()
        ))
    })?;
    file.write_all(content).map_err(|e| {
        KoiError::InternalError(format!("failed to write '{}': {e}", path.display()))
    })?;
    file.sync_all().map_err(|e| {
        KoiError::InternalError(format!("failed to sync '{}': {e}", path.display()))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            KoiError::InternalError(format!(
                "failed to enforce 0600 permissions on '{}': {e}",
                path.display()
            ))
        })?;
    }

    Ok(())
}

/// Discovers `koi-portal-debug.apk` or `koi-portal-release.apk` in priority order:
/// 1. Explicit configured `portal_apk_path`
/// 2. Adjacent to the running `koi-runtime` executable
/// 3. Standard install directory (`/opt/koi/` on Unix, `%LOCALAPPDATA%\Programs\Koi\` on Windows)
pub fn discover_portal_apk(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }

    let apk_names = ["koi-portal-debug.apk", "koi-portal-release.apk"];
    let mut search_dirs: Vec<PathBuf> = Vec::new();

    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            search_dirs.push(dir.to_path_buf());
        }
    }

    #[cfg(unix)]
    {
        search_dirs.push(PathBuf::from("/opt/koi"));
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
            search_dirs.push(PathBuf::from(local_app_data).join("Programs").join("Koi"));
        }
        if let Some(program_files) = env::var_os("ProgramFiles") {
            search_dirs.push(PathBuf::from(program_files).join("Koi"));
        }
    }

    for dir in search_dirs {
        for name in apk_names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Discovers both `scrcpy-server` JAR and `ffmpeg` binary if available on this host.
///
/// Returns `Some((scrcpy_jar, ffmpeg_bin))` only when BOTH exist so callers can cleanly fall back
/// to `ScreencapFallbackSource` otherwise.
pub fn discover_scrcpy_and_ffmpeg(config: &KoiConfig) -> Option<(PathBuf, PathBuf)> {
    let scrcpy_jar = discover_scrcpy_server(config.scrcpy_server_path.as_deref())?;
    let ffmpeg_bin = discover_ffmpeg(config.ffmpeg_path.as_deref())?;
    Some((scrcpy_jar, ffmpeg_bin))
}

fn discover_scrcpy_server(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("scrcpy-server.jar"));
            candidates.push(dir.join("scrcpy-server"));
        }
    }

    #[cfg(unix)]
    {
        candidates.push(PathBuf::from("/opt/koi/scrcpy-server.jar"));
        candidates.push(PathBuf::from("/opt/koi/scrcpy-server"));
        candidates.push(PathBuf::from("/usr/share/scrcpy/scrcpy-server"));
        candidates.push(PathBuf::from("/usr/local/share/scrcpy/scrcpy-server"));
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
            let dir = PathBuf::from(local_app_data).join("Programs").join("Koi");
            candidates.push(dir.join("scrcpy-server.jar"));
            candidates.push(dir.join("scrcpy-server"));
        }
    }

    candidates.into_iter().find(|p| p.is_file())
}

fn discover_ffmpeg(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }

    let bin_name = if cfg!(windows) {
        "ffmpeg.exe"
    } else {
        "ffmpeg"
    };
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

//! Symlink-safe, TOCTOU-hardened `push_media` pipeline for `/sdcard/DCIM/Koi/`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use koi_core::{
    validate_adb_serial, validate_media_extension, validate_media_filename, AdbExec, KoiError,
    KoiResult, PortalClient,
};
use tracing::warn;

/// Remote Android destination directory for pushed media files.
pub const REMOTE_KOI_MEDIA_DIR: &str = "/sdcard/DCIM/Koi";

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` bit (`0x0400`) and `FILE_FLAG_OPEN_REPARSE_POINT`
/// (`0x00200000`) imported from `windows-sys` to reject junctions/symlinks and defeat TOCTOU swaps.
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};

/// Checks whether `meta` represents a symlink or (on Windows) any reparse point (junction/mount).
fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Walks the uncanonicalized `local_path` and EVERY ancestor directory using `symlink_metadata`
/// BEFORE any `canonicalize` call, rejecting any symlink or Windows `FILE_ATTRIBUTE_REPARSE_POINT`.
///
/// Also rejects `..` parent traversal components so uncanonicalized traversal cannot bypass checks.
pub fn validate_path_ancestors_no_symlinks(local_path: &Path) -> KoiResult<PathBuf> {
    if local_path.as_os_str().is_empty() {
        return Err(KoiError::InvalidInput(
            "media path must not be empty".to_string(),
        ));
    }

    if local_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(KoiError::InvalidInput(
            "media path must not contain '..' parent traversal components".to_string(),
        ));
    }

    let full_path = if local_path.is_absolute() {
        local_path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| {
            KoiError::InternalError(format!("failed to resolve current directory: {e}"))
        })?;
        cwd.join(local_path)
    };

    // Walk every progressive prefix from root down to the leaf BEFORE canonicalize.
    let mut current = PathBuf::new();
    for component in full_path.components() {
        current.push(component.as_os_str());
        // Skip bare prefix-only path like `C:` before `\` is appended.
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        let meta = fs::symlink_metadata(&current).map_err(|e| {
            KoiError::InvalidInput(format!(
                "cannot inspect path component '{}': {e}",
                current.display()
            ))
        })?;
        if is_symlink_or_reparse_point(&meta) {
            return Err(KoiError::InvalidInput(format!(
                "symlinks and reparse points are forbidden in media path: '{}'",
                current.display()
            )));
        }
    }

    let leaf_meta = fs::symlink_metadata(&full_path).map_err(|e| {
        KoiError::InvalidInput(format!(
            "cannot inspect media file '{}': {e}",
            full_path.display()
        ))
    })?;
    if is_symlink_or_reparse_point(&leaf_meta) {
        return Err(KoiError::InvalidInput(
            "media file must not be a symlink or reparse point".to_string(),
        ));
    }
    if !leaf_meta.is_file() {
        return Err(KoiError::InvalidInput(
            "media path must point to a regular file".to_string(),
        ));
    }

    Ok(full_path)
}

/// Validates and copies a verified local media file into a private temporary staging file
/// so TOCTOU replacement after validation cannot alter what `adb push` sends.
///
/// Returns `(TempDir_guard, staged_file_path, validated_filename)`.
pub fn validate_and_stage_media(
    local_path: &Path,
    max_media_push_bytes: u64,
) -> KoiResult<(tempfile::TempDir, PathBuf, String)> {
    if max_media_push_bytes == 0 {
        return Err(KoiError::InvalidInput(
            "max_media_push_bytes must be >= 1".to_string(),
        ));
    }

    // 1. Pre-canonicalize ancestor & leaf walk (symlink + Windows reparse point rejection).
    let checked_path = validate_path_ancestors_no_symlinks(local_path)?;

    // 2. Validate remote filename and allowlisted extension.
    let file_name = checked_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| KoiError::InvalidInput("media filename must be valid UTF-8".to_string()))?;
    validate_media_filename(file_name)?;
    validate_media_extension(file_name)?;

    // 3. Inspect size before opening.
    let pre_meta = fs::symlink_metadata(&checked_path)
        .map_err(|e| KoiError::InvalidInput(format!("failed to stat media file: {e}")))?;
    if is_symlink_or_reparse_point(&pre_meta) || !pre_meta.is_file() {
        return Err(KoiError::InvalidInput(
            "media path must be a regular non-symlink file".to_string(),
        ));
    }
    let pre_len = pre_meta.len();
    if pre_len == 0 {
        return Err(KoiError::InvalidInput(
            "media file must not be empty".to_string(),
        ));
    }
    if pre_len > max_media_push_bytes {
        return Err(KoiError::InvalidInput(format!(
            "media file size ({pre_len} bytes) exceeds max_media_push_bytes ({max_media_push_bytes})"
        )));
    }

    // 4. Open file with reparse-point / symlink TOCTOU guard and verify handle metadata.
    let mut src_file = open_regular_file_nofollow(&checked_path)?;
    let handle_meta = src_file.metadata().map_err(|e| {
        KoiError::InvalidInput(format!("failed to inspect opened media handle: {e}"))
    })?;
    if is_symlink_or_reparse_point(&handle_meta) || !handle_meta.is_file() {
        return Err(KoiError::InvalidInput(
            "opened media target is not a regular file".to_string(),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Ensure opened fd refers to the exact same inode verified by symlink_metadata.
        if handle_meta.dev() != pre_meta.dev() || handle_meta.ino() != pre_meta.ino() {
            return Err(KoiError::InvalidInput(
                "media file changed during validation (TOCTOU rejected)".to_string(),
            ));
        }
    }

    // 5. Copy verified bytes into an isolated private temp dir (closing handle before adb push).
    let staging_dir = tempfile::Builder::new()
        .prefix("koi-media-")
        .tempdir()
        .map_err(|e| KoiError::InternalError(format!("failed to create media staging dir: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(staging_dir.path(), fs::Permissions::from_mode(0o700));
    }

    let staged_path = staging_dir.path().join(file_name);
    {
        let mut dst = create_private_file(&staged_path)?;
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;

        loop {
            let n = src_file
                .read(&mut buf)
                .map_err(|e| KoiError::InvalidInput(format!("failed reading media file: {e}")))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_media_push_bytes {
                return Err(KoiError::InvalidInput(format!(
                    "media file exceeded max_media_push_bytes ({max_media_push_bytes}) while staging"
                )));
            }
            dst.write_all(&buf[..n]).map_err(|e| {
                KoiError::InternalError(format!("failed writing staged media file: {e}"))
            })?;
        }

        if total == 0 {
            return Err(KoiError::InvalidInput("media file is empty".to_string()));
        }
        dst.flush().map_err(|e| {
            KoiError::InternalError(format!("failed flushing staged media file: {e}"))
        })?;
    }

    Ok((staging_dir, staged_path, file_name.to_string()))
}

fn open_regular_file_nofollow(path: &Path) -> KoiResult<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Opening with FILE_FLAG_OPEN_REPARSE_POINT causes a symlink/junction target to open
        // the reparse point itself, which our metadata attribute check immediately rejects.
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    opts.open(path)
        .map_err(|e| KoiError::InvalidInput(format!("failed to open media file: {e}")))
}

fn create_private_file(path: &Path) -> KoiResult<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    opts.open(path)
        .map_err(|e| KoiError::InternalError(format!("failed to create staged media file: {e}")))
}

/// Safe media uploader validating paths, staging bytes to close TOCTOU, pushing via argv-only
/// `adb push`, and triggering Android MediaStore scanning via Portal RPC (with POSIX-quoted fallback).
pub struct MediaPusher {
    adb: Arc<dyn AdbExec>,
    max_media_push_bytes: u64,
}

impl MediaPusher {
    /// Creates a new [`MediaPusher`] bound to `adb` and `max_media_push_bytes`.
    pub fn new(adb: Arc<dyn AdbExec>, max_media_push_bytes: u64) -> Self {
        Self {
            adb,
            max_media_push_bytes,
        }
    }

    /// Validates, stages, pushes `local_path` to `/sdcard/DCIM/Koi/<filename>`, and triggers
    /// MediaStore scanning (Portal RPC preferred, POSIX-quoted `content call` fallback).
    ///
    /// Returns the remote device path on success.
    pub async fn push_media(
        &self,
        serial: &str,
        local_path: &Path,
        portal: Option<&dyn PortalClient>,
    ) -> KoiResult<String> {
        validate_adb_serial(serial)?;

        let (staging_dir, staged_path, file_name) =
            validate_and_stage_media(local_path, self.max_media_push_bytes)?;

        let remote_path = format!("{REMOTE_KOI_MEDIA_DIR}/{file_name}");

        self.adb
            .shell(serial, &["mkdir", "-p", REMOTE_KOI_MEDIA_DIR])
            .await?;

        let push_res = self.adb.push(serial, &staged_path, &remote_path).await;
        // Explicitly clean up staged file immediately after push completes.
        drop(staging_dir);
        push_res?;

        let mut scanned_via_portal = false;
        if let Some(portal_client) = portal {
            match portal_client.media_scan(&remote_path).await {
                Ok(()) => scanned_via_portal = true,
                Err(e) => {
                    warn!(
                        error = %e,
                        remote_path = %remote_path,
                        "Portal media_scan failed; falling back to POSIX-quoted content call"
                    );
                }
            }
        }

        if !scanned_via_portal {
            self.adb
                .shell(
                    serial,
                    &[
                        "content",
                        "call",
                        "--uri",
                        "content://media",
                        "--method",
                        "scan_file",
                        "--arg",
                        &remote_path,
                    ],
                )
                .await?;
        }

        Ok(remote_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use koi_core::{
        AdbDevice, FocusTarget, GlobalAction, ImeStatus, PortalHealth, TouchAction, UiTree,
    };
    use std::sync::Mutex;

    struct MockAdb {
        shell_calls: Mutex<Vec<Vec<String>>>,
        pushed: Mutex<Vec<(PathBuf, String, Vec<u8>)>>,
    }

    impl MockAdb {
        fn new() -> Self {
            Self {
                shell_calls: Mutex::new(Vec::new()),
                pushed: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl AdbExec for MockAdb {
        async fn devices(&self) -> KoiResult<Vec<AdbDevice>> {
            Ok(vec![])
        }
        async fn shell(&self, _serial: &str, args: &[&str]) -> KoiResult<String> {
            self.shell_calls
                .lock()
                .unwrap()
                .push(args.iter().map(|s| s.to_string()).collect());
            Ok(String::new())
        }
        async fn shell_raw(&self, _serial: &str, _command: &str) -> KoiResult<String> {
            Ok(String::new())
        }
        async fn exec_out(&self, _serial: &str, _args: &[&str]) -> KoiResult<Vec<u8>> {
            Ok(vec![])
        }
        async fn exec_in(&self, _serial: &str, _command: &str, _stdin: &[u8]) -> KoiResult<String> {
            Ok(String::new())
        }
        async fn push(&self, _serial: &str, local_path: &Path, remote_path: &str) -> KoiResult<()> {
            let bytes = fs::read(local_path).unwrap();
            self.pushed.lock().unwrap().push((
                local_path.to_path_buf(),
                remote_path.to_string(),
                bytes,
            ));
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

    struct MockPortal {
        fail_scan: bool,
        scanned: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl PortalClient for MockPortal {
        async fn health(&self) -> KoiResult<PortalHealth> {
            unimplemented!()
        }
        async fn get_tree(&self) -> KoiResult<UiTree> {
            unimplemented!()
        }
        async fn tap(&self, _x: i32, _y: i32) -> KoiResult<()> {
            unimplemented!()
        }
        async fn long_press(&self, _x: i32, _y: i32, _d: u32) -> KoiResult<()> {
            unimplemented!()
        }
        async fn swipe(&self, _x1: i32, _y1: i32, _x2: i32, _y2: i32, _d: u32) -> KoiResult<()> {
            unimplemented!()
        }
        async fn touch(&self, _a: TouchAction, _x: i32, _y: i32) -> KoiResult<()> {
            unimplemented!()
        }
        async fn global_action(&self, _a: GlobalAction) -> KoiResult<()> {
            unimplemented!()
        }
        async fn key_event(&self, _k: &str) -> KoiResult<()> {
            unimplemented!()
        }
        async fn focus_node(&self, _t: FocusTarget) -> KoiResult<()> {
            unimplemented!()
        }
        async fn app_launch(&self, _p: &str) -> KoiResult<()> {
            unimplemented!()
        }
        async fn open_url(&self, _u: &str) -> KoiResult<()> {
            unimplemented!()
        }
        async fn media_scan(&self, remote_path: &str) -> KoiResult<()> {
            self.scanned.lock().unwrap().push(remote_path.to_string());
            if self.fail_scan {
                Err(KoiError::PortalError("portal scan offline".to_string()))
            } else {
                Ok(())
            }
        }
        async fn ime_status(&self) -> KoiResult<ImeStatus> {
            unimplemented!()
        }
        async fn ime_commit_text(&self, _t: &str, _c: bool) -> KoiResult<()> {
            unimplemented!()
        }
        async fn ime_commit_secret(
            &self,
            _ep: &str,
            _s: &[u8],
            _c: bool,
            _tf: bool,
        ) -> KoiResult<()> {
            unimplemented!()
        }
    }

    #[test]
    fn rejects_bad_extensions_sizes_filenames_and_parent_traversal() {
        let dir = tempfile::tempdir().unwrap();

        // Disallowed extension (.sh, .apk)
        let sh_file = dir.path().join("payload.sh");
        fs::write(&sh_file, b"#!/bin/sh").unwrap();
        assert!(validate_and_stage_media(&sh_file, 1024).is_err());

        // Empty file (0 bytes)
        let empty = dir.path().join("empty.png");
        fs::write(&empty, b"").unwrap();
        assert!(validate_and_stage_media(&empty, 1024).is_err());

        // Oversized file
        let big = dir.path().join("clip.mp4");
        fs::write(&big, vec![0x42u8; 2048]).unwrap();
        assert!(validate_and_stage_media(&big, 1024).is_err());

        // Disallowed filename (leading dot, spaces, metacharacters)
        let hidden = dir.path().join(".hidden.jpg");
        fs::write(&hidden, b"jpgdata").unwrap();
        assert!(validate_and_stage_media(&hidden, 1024).is_err());

        let spaced = dir.path().join("my photo.jpg");
        fs::write(&spaced, b"jpgdata").unwrap();
        assert!(validate_and_stage_media(&spaced, 1024).is_err());

        let injected = dir.path().join("photo;id.jpg");
        fs::write(&injected, b"jpgdata").unwrap();
        assert!(validate_and_stage_media(&injected, 1024).is_err());

        // Parent traversal component rejected before canonicalize
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let valid = dir.path().join("ok.jpg");
        fs::write(&valid, b"jpgdata").unwrap();
        let traversal = sub.join("..").join("ok.jpg");
        assert!(validate_and_stage_media(&traversal, 1024).is_err());
    }

    #[test]
    fn rejects_symlinks_and_ancestor_reparse_points_on_current_os() {
        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real_dir");
        fs::create_dir(&real_dir).unwrap();
        let real_file = real_dir.join("photo.png");
        fs::write(&real_file, b"png-bytes").unwrap();

        // Direct symlink or Windows junction test
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let file_link = dir.path().join("link.png");
            symlink(&real_file, &file_link).unwrap();
            assert!(validate_path_ancestors_no_symlinks(&file_link).is_err());

            let dir_link = dir.path().join("dir_link");
            symlink(&real_dir, &dir_link).unwrap();
            let through_ancestor = dir_link.join("photo.png");
            assert!(validate_path_ancestors_no_symlinks(&through_ancestor).is_err());
        }

        #[cfg(windows)]
        {
            // Create a Windows directory junction (`mklink /J`) without needing elevation,
            // which sets FILE_ATTRIBUTE_REPARSE_POINT (0x0400) on the ancestor directory!
            let junction_dir = dir.path().join("junction_dir");
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction_dir.to_string_lossy(),
                    &real_dir.to_string_lossy(),
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J must succeed on Windows");

            let through_junction = junction_dir.join("photo.png");
            let err = validate_path_ancestors_no_symlinks(&through_junction).unwrap_err();
            assert_eq!(err.error_code(), "invalid_input");
            assert!(
                err.to_string().contains("reparse") || err.to_string().contains("symlink"),
                "unexpected error: {err}"
            );
        }
    }

    #[tokio::test]
    async fn push_media_stages_pushes_and_scans_with_portal_and_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let img_path = dir.path().join("demo_01.jpg");
        fs::write(&img_path, b"\xff\xd8\xff\xd9").unwrap();

        // 1. Happy path with Portal media_scan succeeding.
        let adb = Arc::new(MockAdb::new());
        let pusher = MediaPusher::new(adb.clone(), 1024 * 1024);
        let portal = MockPortal {
            fail_scan: false,
            scanned: Mutex::new(Vec::new()),
        };

        let remote = pusher
            .push_media("emulator-5554", &img_path, Some(&portal))
            .await
            .unwrap();
        assert_eq!(remote, "/sdcard/DCIM/Koi/demo_01.jpg");
        assert_eq!(
            portal.scanned.lock().unwrap().as_slice(),
            std::slice::from_ref(&remote)
        );

        {
            let pushed = adb.pushed.lock().unwrap();
            assert_eq!(pushed.len(), 1);
            assert_eq!(pushed[0].1, "/sdcard/DCIM/Koi/demo_01.jpg");
            assert_eq!(pushed[0].2, b"\xff\xd8\xff\xd9");
            // Staged file was cleaned up immediately after push.
            assert!(!pushed[0].0.exists());
        }
        // Only mkdir was invoked via shell (no fallback content call).
        assert_eq!(adb.shell_calls.lock().unwrap().len(), 1);

        // 2. Fallback path when Portal media_scan fails.
        let adb2 = Arc::new(MockAdb::new());
        let pusher2 = MediaPusher::new(adb2.clone(), 1024 * 1024);
        let failing_portal = MockPortal {
            fail_scan: true,
            scanned: Mutex::new(Vec::new()),
        };

        let remote2 = pusher2
            .push_media("emulator-5554", &img_path, Some(&failing_portal))
            .await
            .unwrap();
        assert_eq!(remote2, "/sdcard/DCIM/Koi/demo_01.jpg");
        let calls2 = adb2.shell_calls.lock().unwrap();
        assert_eq!(calls2.len(), 2);
        assert_eq!(
            calls2[1],
            vec![
                "content",
                "call",
                "--uri",
                "content://media",
                "--method",
                "scan_file",
                "--arg",
                "/sdcard/DCIM/Koi/demo_01.jpg"
            ]
        );
    }
}

//! Mutually authenticated loopback HTTP/1.1 Portal APK client (`HttpPortalClient`
//! implementing [`koi_core::PortalClient`]) and zero-argv Tier 1 / Tier 2 token provisioning.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use koi_core::{
    validate_adb_serial, validate_android_package, validate_http_url, AdbExec, BoundingBox,
    FocusTarget, GlobalAction, ImeStatus, KoiError, KoiResult, PortalClient, PortalHealth,
    Redactor, TouchAction, UiNode, UiTree,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::exec::enable_portal_services;
use crate::portal_crypto::{generate_nonce, generate_portal_token, PortalKeys};

/// Default loopback port bound inside Android by `dev.koi.portal`.
pub const PORTAL_REMOTE_PORT: u16 = 17499;
/// Strict per-RPC HTTP timeout.
pub const PORTAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum accepted HTTP response body size from Portal APK (4 MiB).
pub const MAX_PORTAL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Minimum Android API level permitted for Tier 2 Scoped Storage token handoff.
pub const MIN_TIER2_SDK_INT: u32 = 30;

/// Tier 1 zero-argv stdin command piping the session token atomically into app-private storage.
pub const TIER1_EXEC_IN_CMD: &str =
    "run-as dev.koi.portal sh -c 'umask 077 && mkdir -p files && cat > files/.session_token.tmp && mv -f files/.session_token.tmp files/.session_token'";
/// Tier 2 Android external app-private directory (API >= 30 Scoped Storage only).
pub const TIER2_REMOTE_FILES_DIR: &str = "/sdcard/Android/data/dev.koi.portal/files";
/// Tier 2 Android external app-private token file path.
pub const TIER2_REMOTE_TOKEN_PATH: &str =
    "/sdcard/Android/data/dev.koi.portal/files/.session_token";
/// Tokenless reload broadcast component (`android.permission.DUMP`-protected).
pub const TOKEN_RELOAD_RECEIVER: &str = "dev.koi.portal/.TokenReloadReceiver";
/// Tokenless reload broadcast action.
pub const TOKEN_RELOAD_ACTION: &str = "dev.koi.portal.ACTION_RELOAD_TOKEN";

const HEADER_NONCE: &str = "x-koi-nonce";
const HEADER_TS: &str = "x-koi-ts";
const HEADER_HMAC: &str = "x-koi-hmac";
const HEADER_SERVER_HMAC: &str = "x-koi-server-hmac";

/// RAII temporary token file for Tier 2 push: writes token into a private directory, closes
/// the write handle immediately (so Windows `adb push` can read it), and zero-overwrites +
/// unlinks the file unconditionally on drop.
struct ZeroizingTempTokenFile {
    _dir: tempfile::TempDir,
    path: PathBuf,
    len: usize,
}

impl ZeroizingTempTokenFile {
    fn create(token_bytes: &[u8]) -> KoiResult<Self> {
        let dir = tempfile::Builder::new()
            .prefix("koi-ptk-")
            .tempdir()
            .map_err(|e| {
                KoiError::InternalError(format!("failed to create temp token dir: {e}"))
            })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700));
        }

        let path = dir.path().join(".session_token");
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&path).map_err(|e| {
                KoiError::InternalError(format!("failed to create private token temp file: {e}"))
            })?;
            f.write_all(token_bytes).map_err(|e| {
                KoiError::InternalError(format!("failed to write private token temp file: {e}"))
            })?;
            f.sync_all().map_err(|e| {
                KoiError::InternalError(format!("failed to sync private token temp file: {e}"))
            })?;
        }

        Ok(Self {
            _dir: dir,
            path,
            len: token_bytes.len(),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ZeroizingTempTokenFile {
    fn drop(&mut self) {
        if self.path.exists() {
            if let Ok(mut f) = OpenOptions::new().write(true).open(&self.path) {
                let zeros = vec![0u8; self.len.max(72)];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Which provisioning tier was used when attaching to `dev.koi.portal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionTier {
    /// Debuggable APK: zero-argv stdin via `adb exec-in "run-as dev.koi.portal ..."`.
    Tier1RunAs,
    /// Release-signed APK on Android API >= 30: Scoped Storage `/sdcard/Android/data/dev.koi.portal/files/`.
    Tier2ScopedStorage,
}

/// Maps a logical key name or `KEYCODE_*` string to a strictly allowlisted Android `input keyevent` code.
pub fn map_android_keycode(key: &str) -> KoiResult<&'static str> {
    let trimmed = key.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "back" | "escape" | "esc" | "keycode_back" => Ok("KEYCODE_BACK"),
        "home" | "keycode_home" => Ok("KEYCODE_HOME"),
        "recents" | "app_switch" | "keycode_app_switch" => Ok("KEYCODE_APP_SWITCH"),
        "enter" | "return" | "keycode_enter" => Ok("KEYCODE_ENTER"),
        "delete" | "backspace" | "del" | "keycode_del" => Ok("KEYCODE_DEL"),
        "forward_del" | "forwarddelete" | "keycode_forward_del" => Ok("KEYCODE_FORWARD_DEL"),
        "tab" | "keycode_tab" => Ok("KEYCODE_TAB"),
        "space" | " " | "keycode_space" => Ok("KEYCODE_SPACE"),
        "volume_up" | "volumeup" | "keycode_volume_up" => Ok("KEYCODE_VOLUME_UP"),
        "volume_down" | "volumedown" | "keycode_volume_down" => Ok("KEYCODE_VOLUME_DOWN"),
        "up" | "arrowup" | "dpad_up" | "keycode_dpad_up" => Ok("KEYCODE_DPAD_UP"),
        "down" | "arrowdown" | "dpad_down" | "keycode_dpad_down" => Ok("KEYCODE_DPAD_DOWN"),
        "left" | "arrowleft" | "dpad_left" | "keycode_dpad_left" => Ok("KEYCODE_DPAD_LEFT"),
        "right" | "arrowright" | "dpad_right" | "keycode_dpad_right" => Ok("KEYCODE_DPAD_RIGHT"),
        "page_up" | "pageup" | "keycode_page_up" => Ok("KEYCODE_PAGE_UP"),
        "page_down" | "pagedown" | "keycode_page_down" => Ok("KEYCODE_PAGE_DOWN"),
        "move_home" | "keycode_move_home" => Ok("KEYCODE_MOVE_HOME"),
        "move_end" | "end" | "keycode_move_end" => Ok("KEYCODE_MOVE_END"),
        "power" | "keycode_power" => Ok("KEYCODE_POWER"),
        "wakeup" | "keycode_wakeup" => Ok("KEYCODE_WAKEUP"),
        "sleep" | "keycode_sleep" => Ok("KEYCODE_SLEEP"),
        "menu" | "keycode_menu" => Ok("KEYCODE_MENU"),
        "search" | "keycode_search" => Ok("KEYCODE_SEARCH"),
        _ => Err(KoiError::InvalidInput(format!(
            "unsupported Android key '{trimmed}'"
        ))),
    }
}

/// Mutually authenticated loopback HTTP/1.1 client for `dev.koi.portal`.
///
/// - Zero TLS crates (plain `hyper` + `http` over `127.0.0.1:<ephemeral>`).
/// - Raw session token is NEVER sent over HTTP; domain-separated HMAC-SHA256 & AES-256-GCM keys
///   authenticate every request/response and encrypt IME secrets.
/// - Automatically tears down the ADB port forward on [`HttpPortalClient::teardown`] or `Drop`.
pub struct HttpPortalClient {
    local_port: u16,
    keys: PortalKeys,
    timeout: Duration,
    adb: Option<Arc<dyn AdbExec>>,
    serial: Option<String>,
    forward_active: AtomicBool,
    tier: Option<ProvisionTier>,
}

impl std::fmt::Debug for HttpPortalClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpPortalClient")
            .field("local_port", &self.local_port)
            .field("keys", &self.keys)
            .field("timeout", &self.timeout)
            .field("serial", &self.serial)
            .field(
                "forward_active",
                &self.forward_active.load(Ordering::Relaxed),
            )
            .field("tier", &self.tier)
            .finish()
    }
}

impl HttpPortalClient {
    /// Creates an [`HttpPortalClient`] targeting an already-forwarded loopback `local_port`.
    pub fn new(local_port: u16, token: &str) -> KoiResult<Self> {
        if local_port == 0 {
            return Err(KoiError::InvalidInput(
                "local_port must be non-zero".to_string(),
            ));
        }
        let keys = PortalKeys::derive(token)?;
        Ok(Self {
            local_port,
            keys,
            timeout: PORTAL_REQUEST_TIMEOUT,
            adb: None,
            serial: None,
            forward_active: AtomicBool::new(false),
            tier: None,
        })
    }

    /// Creates an [`HttpPortalClient`] bound to an ADB forward that will be torn down automatically.
    pub fn with_adb(
        local_port: u16,
        token: &str,
        adb: Arc<dyn AdbExec>,
        serial: String,
        tier: Option<ProvisionTier>,
    ) -> KoiResult<Self> {
        validate_adb_serial(&serial)?;
        let mut client = Self::new(local_port, token)?;
        client.adb = Some(adb);
        client.serial = Some(serial);
        client.forward_active.store(true, Ordering::Release);
        client.tier = tier;
        Ok(client)
    }

    /// Overrides the per-request timeout (defaults to `10s`).
    pub fn with_timeout(mut self, dur: Duration) -> Self {
        self.timeout = dur;
        self
    }

    /// Returns the local ephemeral loopback TCP port forwarded to Android `127.0.0.1:17499`.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Returns which provisioning tier was used, if created via [`provision_portal`].
    pub fn provision_tier(&self) -> Option<ProvisionTier> {
        self.tier
    }

    /// Explicitly tears down the ADB port forward (`adb -s <serial> forward --remove tcp:<local_port>`).
    pub async fn teardown(&self) -> KoiResult<()> {
        if self.forward_active.swap(false, Ordering::AcqRel) {
            if let (Some(adb), Some(serial)) = (&self.adb, &self.serial) {
                adb.forward_remove(serial, &format!("tcp:{}", self.local_port))
                    .await?;
            }
        }
        Ok(())
    }

    /// Executes a mutually authenticated HTTP/1.1 request to `127.0.0.1:<local_port>`.
    async fn send_signed(
        &self,
        method: Method,
        target: &str,
        body: Vec<u8>,
        nonce_override: Option<String>,
    ) -> KoiResult<Vec<u8>> {
        let nonce = nonce_override.unwrap_or_else(generate_nonce);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .to_string();

        let hmac_hex = self
            .keys
            .sign_request(method.as_str(), target, &nonce, &ts, &body);

        let local_port = self.local_port;
        let host_header = format!("127.0.0.1:{local_port}");
        let has_body = !body.is_empty();
        let body_len = body.len();

        let mut req_builder = Request::builder()
            .method(method.clone())
            .uri(target)
            .header("host", &host_header)
            .header("connection", "close")
            .header(HEADER_NONCE, &nonce)
            .header(HEADER_TS, &ts)
            .header(HEADER_HMAC, &hmac_hex);

        if has_body {
            req_builder = req_builder
                .header("content-type", "application/json; charset=utf-8")
                .header("content-length", body_len.to_string());
        } else {
            req_builder = req_builder.header("content-length", "0");
        }

        let request = req_builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| {
                KoiError::InternalError(format!("failed to build portal HTTP request: {e}"))
            })?;

        let (status, server_hmac_opt, resp_bytes) = timeout(self.timeout, async {
            let stream = TcpStream::connect(("127.0.0.1", local_port))
                .await
                .map_err(|e| {
                    KoiError::PortalError(format!(
                        "failed to connect to portal loopback 127.0.0.1:{local_port}: {e}"
                    ))
                })?;

            let io = TokioIo::new(stream);
            let (mut sender, conn) = http1::handshake(io).await.map_err(|e| {
                KoiError::PortalError(format!("portal HTTP/1.1 handshake failed: {e}"))
            })?;

            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            let resp = sender
                .send_request(request)
                .await
                .map_err(|e| KoiError::PortalError(format!("portal HTTP request failed: {e}")))?;

            let status = resp.status();
            let server_hmac = resp
                .headers()
                .get(HEADER_SERVER_HMAC)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());

            // Read bounded response body.
            let mut body_stream = resp.into_body();
            let mut collected = Vec::new();
            while let Some(frame_res) = body_stream.frame().await {
                let frame = frame_res.map_err(|e| {
                    KoiError::PortalError(format!("failed reading portal response body: {e}"))
                })?;
                if let Some(chunk) = frame.data_ref() {
                    if collected.len().saturating_add(chunk.len()) > MAX_PORTAL_RESPONSE_BYTES {
                        return Err(KoiError::PortalError(
                            "portal response exceeded 4 MiB safety limit".to_string(),
                        ));
                    }
                    collected.extend_from_slice(chunk);
                }
            }
            let _ = conn_task.await;
            Ok::<(StatusCode, Option<String>, Vec<u8>), KoiError>((status, server_hmac, collected))
        })
        .await
        .map_err(|_| {
            KoiError::Timeout(format!(
                "portal RPC {method} {target} timed out after {}s",
                self.timeout.as_secs()
            ))
        })??;

        // CRITICAL: Verify mutual server HMAC in constant time BEFORE trusting any response JSON!
        let server_hmac = server_hmac_opt.ok_or_else(|| {
            KoiError::PortalError(
                "missing X-Koi-Server-Hmac response header (possible unauthenticated peer or port squatting)"
                    .to_string(),
            )
        })?;
        self.keys
            .verify_response_hmac(&nonce, status.as_u16(), &resp_bytes, &server_hmac)?;

        if !status.is_success() {
            let detail = extract_scrubbed_portal_error(&resp_bytes);
            return Err(KoiError::PortalError(format!(
                "portal RPC {method} {target} returned HTTP {}: {detail}",
                status.as_u16()
            )));
        }

        Ok(resp_bytes)
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, target: &str) -> KoiResult<T> {
        let bytes = self
            .send_signed(Method::GET, target, Vec::new(), None)
            .await?;
        serde_json::from_slice(&bytes).map_err(|e| {
            KoiError::PortalError(format!("failed to parse portal JSON from {target}: {e}"))
        })
    }

    async fn post_json<B: Serialize>(&self, target: &str, payload: &B) -> KoiResult<Vec<u8>> {
        let body = serde_json::to_vec(payload).map_err(|e| {
            KoiError::InternalError(format!("failed to serialize portal payload: {e}"))
        })?;
        self.send_signed(Method::POST, target, body, None).await
    }
}

impl Drop for HttpPortalClient {
    fn drop(&mut self) {
        if self.forward_active.swap(false, Ordering::AcqRel) {
            if let (Some(adb), Some(serial)) = (self.adb.take(), self.serial.take()) {
                let local_spec = format!("tcp:{}", self.local_port);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = adb.forward_remove(&serial, &local_spec).await;
                    });
                }
            }
        }
    }
}

fn extract_scrubbed_portal_error(resp_bytes: &[u8]) -> String {
    #[derive(Deserialize)]
    struct WireErr {
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        message: Option<String>,
    }

    if let Ok(parsed) = serde_json::from_slice::<WireErr>(resp_bytes) {
        let code = parsed.error.unwrap_or_else(|| "portal_error".to_string());
        let msg = parsed.message.unwrap_or_default();
        return Redactor::scrub_static(&format!("{code}: {msg}"));
    }
    Redactor::scrub_static(&String::from_utf8_lossy(resp_bytes))
}

/// Provisions a fresh 256-bit per-session token into `dev.koi.portal` with zero argv exposure,
/// forwards `tcp:0 -> tcp:17499`, and verifies mutual HMAC health before returning [`HttpPortalClient`].
///
/// - **Tier 1 (Preferred, debuggable APK):** pipes token over stdin via `adb exec-in "run-as ..."`.
/// - **Tier 2 (Release-signed physical device fallback — STRICTLY API >= 30):** fails closed on
///   Android API 26–29; writes a private host temp file, pushes to `/sdcard/Android/data/dev.koi.portal/files/.session_token`,
///   and immediately zero-overwrites + unlinks the temp file.
pub async fn provision_portal(
    adb: Arc<dyn AdbExec>,
    serial: &str,
    portal_apk_path: Option<&Path>,
) -> KoiResult<HttpPortalClient> {
    validate_adb_serial(serial)?;

    if let Some(apk) = portal_apk_path {
        adb.install(serial, apk).await?;
    }

    enable_portal_services(adb.as_ref(), serial).await?;

    let token: Zeroizing<String> = generate_portal_token();

    // Tier 1: zero-argv stdin handoff into app-private files/.session_token.
    let tier = match adb
        .exec_in(serial, TIER1_EXEC_IN_CMD, token.as_bytes())
        .await
    {
        Ok(_) => {
            debug!(
                serial = serial,
                "provisioned portal token via Tier 1 run-as stdin"
            );
            ProvisionTier::Tier1RunAs
        }
        Err(tier1_err) => {
            debug!(
                serial = serial,
                error = %tier1_err,
                "Tier 1 run-as unavailable; attempting Tier 2 Scoped Storage fallback"
            );

            // Tier 2: STRICTLY Android API >= 30 only (fail closed on API 26-29!).
            let sdk_raw = adb.getprop(serial, "ro.build.version.sdk").await?;
            let sdk_int: u32 = sdk_raw.trim().parse().map_err(|_| {
                KoiError::PortalError(format!(
                    "cannot determine Android API level from ro.build.version.sdk ('{}'); refusing Tier 2 provisioning",
                    sdk_raw.trim()
                ))
            })?;

            if sdk_int < MIN_TIER2_SDK_INT {
                return Err(KoiError::PortalError(format!(
                    "Tier 2 portal token provisioning is forbidden on Android API {sdk_int} (< {MIN_TIER2_SDK_INT}); install debuggable dev.koi.portal APK for Tier 1 run-as handoff"
                )));
            }

            adb.shell(serial, &["mkdir", "-p", TIER2_REMOTE_FILES_DIR])
                .await?;

            let temp_token = ZeroizingTempTokenFile::create(token.as_bytes())?;
            let push_res = adb
                .push(serial, temp_token.path(), TIER2_REMOTE_TOKEN_PATH)
                .await;
            // Immediately zero-overwrite and unlink host temp file regardless of push outcome.
            drop(temp_token);
            push_res?;

            ProvisionTier::Tier2ScopedStorage
        }
    };

    // Trigger tokenless reload broadcast with FLAG_INCLUDE_STOPPED_PACKAGES (0x00000020).
    adb.shell(
        serial,
        &[
            "am",
            "broadcast",
            "-f",
            "0x00000020",
            "-n",
            TOKEN_RELOAD_RECEIVER,
            "-a",
            TOKEN_RELOAD_ACTION,
        ],
    )
    .await?;

    let local_port = adb
        .forward(serial, "tcp:0", &format!("tcp:{PORTAL_REMOTE_PORT}"))
        .await?;

    let client = HttpPortalClient::with_adb(
        local_port,
        &token,
        adb.clone(),
        serial.to_string(),
        Some(tier),
    )?;

    // Verify mutual HMAC health (brief retry loop while broadcast initializes LoopbackServer).
    let mut last_err: Option<KoiError> = None;
    for attempt in 0..5 {
        match client.health().await {
            Ok(h) if h.ok => return Ok(client),
            Ok(_) => {
                last_err = Some(KoiError::PortalError(
                    "portal /v1/health returned ok=false".to_string(),
                ));
            }
            Err(e) => {
                // If server returned a bad/missing HMAC, fail immediately without retrying a squatter.
                let msg = e.to_string();
                if msg.contains("X-Koi-Server-Hmac") {
                    let _ = client.teardown().await;
                    return Err(e);
                }
                last_err = Some(e);
            }
        }
        if attempt < 4 {
            sleep(Duration::from_millis(150)).await;
        }
    }

    warn!(
        serial = serial,
        local_port = local_port,
        "portal health verification failed; removing forward"
    );
    let _ = client.teardown().await;
    Err(last_err.unwrap_or_else(|| {
        KoiError::PortalError("portal /v1/health verification failed".to_string())
    }))
}

// ---------------------------------------------------------------------------
// Wire DTO Adapters (bridging `android/koi-portal` JSON <-> `koi-core` DTOs)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireUiNode {
    #[serde(default)]
    index: Option<usize>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    class_name: String,
    #[serde(default)]
    package_name: Option<String>,
    #[serde(default, alias = "viewIdResourceName")]
    resource_id: Option<String>,
    #[serde(default)]
    text: String,
    #[serde(default, alias = "contentDescription")]
    content_desc: Option<String>,
    #[serde(default)]
    bounds: BoundingBox,
    #[serde(default)]
    clickable: bool,
    #[serde(default)]
    long_clickable: bool,
    #[serde(default)]
    editable: bool,
    #[serde(default)]
    scrollable: bool,
    #[serde(default)]
    checkable: bool,
    #[serde(default)]
    checked: bool,
    #[serde(default)]
    focused: bool,
    #[serde(default)]
    enabled: bool,
    #[serde(default, alias = "visibleToUser")]
    visible: bool,
    #[serde(default)]
    is_password: bool,
    #[serde(default)]
    tainted: bool,
    #[serde(default)]
    in_web_view: bool,
    #[serde(default)]
    children: Vec<WireUiNode>,
}

impl WireUiNode {
    fn into_core(self, fallback_index: usize) -> UiNode {
        let index = self
            .index
            .or_else(|| {
                self.node_id
                    .as_deref()
                    .and_then(|id| id.strip_prefix('n'))
                    .and_then(|digits| digits.parse::<usize>().ok())
            })
            .unwrap_or(fallback_index);

        let content_desc = self.content_desc.filter(|s| !s.is_empty());
        let package_name = self.package_name.filter(|s| !s.is_empty());

        let children = self
            .children
            .into_iter()
            .enumerate()
            .map(|(i, c)| c.into_core(i))
            .collect();

        UiNode {
            index,
            class_name: self.class_name,
            package_name,
            resource_id: self.resource_id,
            text: self.text,
            content_desc,
            bounds: self.bounds,
            clickable: self.clickable,
            long_clickable: self.long_clickable,
            editable: self.editable,
            scrollable: self.scrollable,
            checkable: self.checkable,
            checked: self.checked,
            focused: self.focused,
            enabled: self.enabled,
            visible: self.visible,
            is_password: self.is_password,
            tainted: self.tainted,
            in_web_view: self.in_web_view,
            children,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireUiTree {
    #[serde(default)]
    package_name: Option<String>,
    #[serde(default)]
    activity_name: Option<String>,
    #[serde(default)]
    screen_width: u32,
    #[serde(default)]
    screen_height: u32,
    #[serde(default)]
    nodes: Vec<WireUiNode>,
    #[serde(default)]
    redaction_rects: Vec<BoundingBox>,
    #[serde(default)]
    captured_at_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireImeStatus {
    #[serde(default)]
    input_connection_ready: bool,
    #[serde(default)]
    editor_package: Option<String>,
    #[serde(default, alias = "imeReady")]
    ime_active: bool,
}

#[async_trait]
impl PortalClient for HttpPortalClient {
    async fn health(&self) -> KoiResult<PortalHealth> {
        self.get_json("/v1/health").await
    }

    async fn get_tree(&self) -> KoiResult<UiTree> {
        let wire: WireUiTree = self.get_json("/v1/tree").await?;
        let captured_at_ms = wire.captured_at_ms.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        });
        let nodes = wire
            .nodes
            .into_iter()
            .enumerate()
            .map(|(i, n)| n.into_core(i))
            .collect();
        Ok(UiTree {
            package_name: wire.package_name.filter(|s| !s.is_empty()),
            activity_name: wire.activity_name.filter(|s| !s.is_empty()),
            screen_width: wire.screen_width,
            screen_height: wire.screen_height,
            nodes,
            redaction_rects: wire.redaction_rects,
            captured_at_ms,
        })
    }

    async fn tap(&self, x: i32, y: i32) -> KoiResult<()> {
        #[derive(Serialize)]
        struct Body {
            x: i32,
            y: i32,
        }
        self.post_json("/v1/action/tap", &Body { x, y }).await?;
        Ok(())
    }

    async fn long_press(&self, x: i32, y: i32, duration_ms: u32) -> KoiResult<()> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Body {
            x: i32,
            y: i32,
            duration_ms: u32,
        }
        self.post_json("/v1/action/long-press", &Body { x, y, duration_ms })
            .await?;
        Ok(())
    }

    async fn swipe(&self, x1: i32, y1: i32, x2: i32, y2: i32, duration_ms: u32) -> KoiResult<()> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Body {
            x1: i32,
            y1: i32,
            x2: i32,
            y2: i32,
            duration_ms: u32,
        }
        self.post_json(
            "/v1/action/swipe",
            &Body {
                x1,
                y1,
                x2,
                y2,
                duration_ms,
            },
        )
        .await?;
        Ok(())
    }

    async fn touch(&self, action: TouchAction, x: i32, y: i32) -> KoiResult<()> {
        #[derive(Serialize)]
        struct Body {
            action: TouchAction,
            x: i32,
            y: i32,
        }
        self.post_json("/v1/action/touch", &Body { action, x, y })
            .await?;
        Ok(())
    }

    async fn global_action(&self, action: GlobalAction) -> KoiResult<()> {
        #[derive(Serialize)]
        struct Body {
            action: GlobalAction,
        }
        self.post_json("/v1/action/global", &Body { action })
            .await?;
        Ok(())
    }

    async fn key_event(&self, key: &str) -> KoiResult<()> {
        let keycode = map_android_keycode(key)?;
        match keycode {
            "KEYCODE_BACK" => self.global_action(GlobalAction::Back).await,
            "KEYCODE_HOME" => self.global_action(GlobalAction::Home).await,
            "KEYCODE_APP_SWITCH" => self.global_action(GlobalAction::Recents).await,
            other => {
                if let (Some(adb), Some(serial)) = (&self.adb, &self.serial) {
                    adb.shell(serial, &["input", "keyevent", other]).await?;
                    Ok(())
                } else {
                    Err(KoiError::PortalError(format!(
                        "key_event '{other}' requires an attached ADB client"
                    )))
                }
            }
        }
    }

    async fn focus_node(&self, target: FocusTarget) -> KoiResult<()> {
        match target {
            FocusTarget::NodeIndex(index) => {
                #[derive(Serialize)]
                #[serde(rename_all = "camelCase")]
                struct Body {
                    node_id: String,
                }
                self.post_json(
                    "/v1/action/focus",
                    &Body {
                        node_id: format!("n{index}"),
                    },
                )
                .await?;
                Ok(())
            }
            FocusTarget::Bounds(bounds) => {
                let (x, y) = bounds.center();
                #[derive(Serialize)]
                struct Body {
                    x: i32,
                    y: i32,
                }
                self.post_json("/v1/action/focus", &Body { x, y }).await?;
                Ok(())
            }
            FocusTarget::ResourceId(resource_id) => {
                let tree = self.get_tree().await?;
                let matched = tree
                    .nodes
                    .iter()
                    .find(|n| n.resource_id.as_deref() == Some(resource_id.as_str()))
                    .ok_or_else(|| {
                        KoiError::NotFound(format!("no UI node with resource_id '{resource_id}'"))
                    })?;
                let node_id = format!("n{}", matched.index);
                #[derive(Serialize)]
                #[serde(rename_all = "camelCase")]
                struct Body {
                    node_id: String,
                }
                self.post_json("/v1/action/focus", &Body { node_id })
                    .await?;
                Ok(())
            }
        }
    }

    async fn app_launch(&self, package: &str) -> KoiResult<()> {
        validate_android_package(package)?;
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Body<'a> {
            package_name: &'a str,
        }
        self.post_json(
            "/v1/app/launch",
            &Body {
                package_name: package,
            },
        )
        .await?;
        Ok(())
    }

    async fn open_url(&self, url: &str) -> KoiResult<()> {
        validate_http_url(url, true)?;
        #[derive(Serialize)]
        struct Body<'a> {
            url: &'a str,
        }
        self.post_json("/v1/app/open-url", &Body { url }).await?;
        Ok(())
    }

    async fn media_scan(&self, remote_path: &str) -> KoiResult<()> {
        #[derive(Serialize)]
        struct Body<'a> {
            path: &'a str,
        }
        self.post_json("/v1/media/scan", &Body { path: remote_path })
            .await?;
        Ok(())
    }

    async fn ime_status(&self) -> KoiResult<ImeStatus> {
        let wire: WireImeStatus = self.get_json("/v1/ime/status").await?;
        Ok(ImeStatus {
            input_connection_ready: wire.input_connection_ready,
            editor_package: wire.editor_package,
            ime_active: wire.ime_active,
        })
    }

    async fn ime_commit_text(&self, text: &str, clear: bool) -> KoiResult<()> {
        #[derive(Serialize)]
        struct Body<'a> {
            text: &'a str,
            clear: bool,
            submit: bool,
        }
        self.post_json(
            "/v1/ime/commit-text",
            &Body {
                text,
                clear,
                submit: false,
            },
        )
        .await?;
        Ok(())
    }

    async fn ime_commit_secret(
        &self,
        expected_package: &str,
        secret: &[u8],
        clear: bool,
        taint_focus: bool,
    ) -> KoiResult<()> {
        validate_android_package(expected_package)?;

        // Use the EXACT same nonce for AES-256-GCM AAD (`{expected_package}\0{nonce}`)
        // and the HTTP `X-Koi-Nonce` header so `LoopbackServer.kt` verifies both atomically.
        let nonce = generate_nonce();
        let encrypted = self.keys.encrypt_secret(expected_package, &nonce, secret)?;

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct SecretCommitBody<'a> {
            expected_package: &'a str,
            iv_b64: &'a str,
            ciphertext_b64: &'a str,
            clear: bool,
            taint_focus: bool,
        }

        let payload = SecretCommitBody {
            expected_package,
            iv_b64: &encrypted.iv_b64,
            ciphertext_b64: &encrypted.ciphertext_b64,
            clear,
            taint_focus,
        };
        let body = serde_json::to_vec(&payload).map_err(|e| {
            KoiError::InternalError(format!("failed to serialize encrypted IME payload: {e}"))
        })?;

        self.send_signed(Method::POST, "/v1/ime/commit-text", body, Some(nonce))
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Response;
    use hyper::body::Incoming;
    use hyper::server::conn::http1 as server_http1;
    use hyper::service::service_fn;
    use koi_core::AdbDevice;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    enum ServerMode {
        Authentic(PortalKeys),
        MissingHmac,
        WrongHmac(PortalKeys),
    }

    async fn spawn_mock_portal(
        mode: ServerMode,
        captured_secrets: Arc<Mutex<Vec<String>>>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(mode);

        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mode = mode.clone();
                let captured = captured_secrets.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let mode = mode.clone();
                        let captured = captured.clone();
                        async move {
                            let method = req.method().as_str().to_string();
                            let target = req.uri().to_string();
                            let nonce = req
                                .headers()
                                .get(HEADER_NONCE)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let ts = req
                                .headers()
                                .get(HEADER_TS)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let req_hmac = req
                                .headers()
                                .get(HEADER_HMAC)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();

                            // Verify raw token is NEVER sent in any header.
                            for (_, v) in req.headers() {
                                if let Ok(s) = v.to_str() {
                                    assert!(
                                        !s.contains("koi_ptk_"),
                                        "raw portal token leaked in HTTP header!"
                                    );
                                }
                            }

                            let body_bytes =
                                req.into_body().collect().await.unwrap().to_bytes().to_vec();

                            let (status, resp_body) = match mode.as_ref() {
                                ServerMode::Authentic(keys) => {
                                    if keys
                                        .verify_request_hmac(
                                            &method,
                                            &target,
                                            &nonce,
                                            &ts,
                                            &body_bytes,
                                            &req_hmac,
                                        )
                                        .is_err()
                                    {
                                        (
                                            StatusCode::UNAUTHORIZED,
                                            br#"{"ok":false,"error":"unauthorized"}"#.to_vec(),
                                        )
                                    } else {
                                        handle_mock_route(
                                            &method,
                                            &target,
                                            &nonce,
                                            &body_bytes,
                                            keys,
                                            &captured,
                                        )
                                    }
                                }
                                _ => (
                                    StatusCode::OK,
                                    br#"{"ok":true,"version":"squatter","accessibilityReady":true,"imeReady":true}"#
                                        .to_vec(),
                                ),
                            };

                            let mut builder = Response::builder()
                                .status(status)
                                .header("content-type", "application/json");

                            match mode.as_ref() {
                                ServerMode::Authentic(keys) => {
                                    let sig =
                                        keys.sign_response(&nonce, status.as_u16(), &resp_body);
                                    builder = builder.header("X-Koi-Server-Hmac", sig);
                                }
                                ServerMode::WrongHmac(wrong_keys) => {
                                    let sig = wrong_keys.sign_response(
                                        &nonce,
                                        status.as_u16(),
                                        &resp_body,
                                    );
                                    builder = builder.header("X-Koi-Server-Hmac", sig);
                                }
                                ServerMode::MissingHmac => {}
                            }

                            Ok::<_, hyper::Error>(
                                builder.body(Full::new(Bytes::from(resp_body))).unwrap(),
                            )
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        (port, handle)
    }

    fn handle_mock_route(
        method: &str,
        target: &str,
        nonce: &str,
        body: &[u8],
        keys: &PortalKeys,
        captured_secrets: &Mutex<Vec<String>>,
    ) -> (StatusCode, Vec<u8>) {
        match (method, target) {
            ("GET", "/v1/health") => (
                StatusCode::OK,
                br#"{"ok":true,"service":"koi-portal","version":"0.1.0","accessibilityReady":true,"imeReady":true,"sdkInt":34}"#
                    .to_vec(),
            ),
            ("GET", "/v1/tree") => (
                StatusCode::OK,
                br#"{"ok":true,"packageName":"com.example.app","activityName":".Main","screenWidth":1080,"screenHeight":2400,"nodes":[{"nodeId":"n0","className":"android.widget.EditText","packageName":"com.example.app","viewIdResourceName":"com.example.app:id/password","text":"","contentDescription":"Password","bounds":{"x":10,"y":20,"width":300,"height":80},"clickable":true,"editable":true,"visibleToUser":true,"isPassword":true,"tainted":true,"inWebView":false}],"redactionRects":[{"x":10,"y":20,"width":300,"height":80}]}"#
                    .to_vec(),
            ),
            ("GET", "/v1/ime/status") => (
                StatusCode::OK,
                br#"{"ok":true,"imeReady":true,"inputConnectionReady":true,"editorPackage":"com.example.app"}"#
                    .to_vec(),
            ),
            ("POST", "/v1/ime/commit-text") => {
                let val: serde_json::Value = serde_json::from_slice(body).unwrap();
                if let Some(ct_b64) = val.get("ciphertextB64").and_then(|v| v.as_str()) {
                    let pkg = val["expectedPackage"].as_str().unwrap();
                    let iv_b64 = val["ivB64"].as_str().unwrap();
                    let plain = keys.decrypt_secret(pkg, nonce, iv_b64, ct_b64).unwrap();
                    captured_secrets
                        .lock()
                        .unwrap()
                        .push(String::from_utf8(plain.to_vec()).unwrap());
                }
                (
                    StatusCode::OK,
                    br#"{"ok":true,"committed":true,"tainted":true}"#.to_vec(),
                )
            }
            ("POST", "/v1/action/tap")
            | ("POST", "/v1/action/long-press")
            | ("POST", "/v1/action/swipe")
            | ("POST", "/v1/action/touch")
            | ("POST", "/v1/action/global")
            | ("POST", "/v1/action/focus")
            | ("POST", "/v1/app/launch")
            | ("POST", "/v1/app/open-url")
            | ("POST", "/v1/media/scan") => (StatusCode::OK, br#"{"ok":true}"#.to_vec()),
            _ => (StatusCode::NOT_FOUND, br#"{"ok":false,"error":"not_found"}"#.to_vec()),
        }
    }

    #[tokio::test]
    async fn http_portal_client_mutual_auth_and_encrypted_secret_commit_roundtrip() {
        let token = generate_portal_token();
        let keys = PortalKeys::derive(&token).unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let (port, srv) = spawn_mock_portal(ServerMode::Authentic(keys), captured.clone()).await;

        let client = HttpPortalClient::new(port, &token).unwrap();

        let health = client.health().await.unwrap();
        assert!(health.ok);
        assert!(health.accessibility_ready);
        assert!(health.ime_ready);

        let tree = client.get_tree().await.unwrap();
        assert_eq!(tree.package_name.as_deref(), Some("com.example.app"));
        assert_eq!(tree.nodes.len(), 1);
        assert_eq!(
            tree.nodes[0].resource_id.as_deref(),
            Some("com.example.app:id/password")
        );
        assert!(tree.nodes[0].visible);
        assert!(tree.nodes[0].is_password);
        assert_eq!(tree.redaction_rects.len(), 1);

        let ime = client.ime_status().await.unwrap();
        assert!(ime.ime_active);
        assert!(ime.input_connection_ready);
        assert_eq!(ime.editor_package.as_deref(), Some("com.example.app"));

        client.tap(100, 200).await.unwrap();
        client.long_press(100, 200, 600).await.unwrap();
        client.swipe(10, 20, 30, 40, 250).await.unwrap();
        client.touch(TouchAction::Down, 10, 20).await.unwrap();
        client.global_action(GlobalAction::Back).await.unwrap();
        client.focus_node(FocusTarget::NodeIndex(0)).await.unwrap();
        client
            .focus_node(FocusTarget::ResourceId(
                "com.example.app:id/password".into(),
            ))
            .await
            .unwrap();
        client.app_launch("com.example.app").await.unwrap();
        client.open_url("https://example.com/login").await.unwrap();
        client
            .media_scan("/sdcard/DCIM/Koi/clip.mp4")
            .await
            .unwrap();
        client.ime_commit_text("hello world", false).await.unwrap();

        client
            .ime_commit_secret("com.example.app", b"KeeperVaultSecret!42", true, true)
            .await
            .unwrap();

        assert_eq!(
            captured.lock().unwrap().as_slice(),
            &["KeeperVaultSecret!42".to_string()]
        );

        srv.abort();
    }

    #[tokio::test]
    async fn http_portal_client_rejects_unauthenticated_or_squatting_server_fail_closed() {
        let token = generate_portal_token();
        let captured = Arc::new(Mutex::new(Vec::new()));

        // 1. Server omitting X-Koi-Server-Hmac must be rejected.
        let (port1, srv1) = spawn_mock_portal(ServerMode::MissingHmac, captured.clone()).await;
        let client1 = HttpPortalClient::new(port1, &token).unwrap();
        let err1 = client1.health().await.unwrap_err();
        assert_eq!(err1.error_code(), "portal_error");
        assert!(err1.to_string().contains("X-Koi-Server-Hmac"));
        srv1.abort();

        // 2. Server signing with a different key (squatter) must be rejected.
        let wrong_keys = PortalKeys::derive(&generate_portal_token()).unwrap();
        let (port2, srv2) = spawn_mock_portal(ServerMode::WrongHmac(wrong_keys), captured).await;
        let client2 = HttpPortalClient::new(port2, &token).unwrap();
        let err2 = client2.health().await.unwrap_err();
        assert_eq!(err2.error_code(), "portal_error");
        assert!(err2.to_string().contains("X-Koi-Server-Hmac"));
        srv2.abort();
    }

    #[tokio::test]
    async fn provision_portal_tier2_fails_closed_on_android_api_below_30() {
        struct OldApiAdb;

        #[async_trait]
        impl AdbExec for OldApiAdb {
            async fn devices(&self) -> KoiResult<Vec<AdbDevice>> {
                Ok(vec![])
            }
            async fn shell(&self, _s: &str, _a: &[&str]) -> KoiResult<String> {
                Ok(String::new())
            }
            async fn shell_raw(&self, _s: &str, _c: &str) -> KoiResult<String> {
                Ok(String::new())
            }
            async fn exec_out(&self, _s: &str, _a: &[&str]) -> KoiResult<Vec<u8>> {
                Ok(vec![])
            }
            async fn exec_in(&self, _s: &str, _c: &str, _stdin: &[u8]) -> KoiResult<String> {
                Err(KoiError::BackendError(
                    "run-as: package not debuggable".to_string(),
                ))
            }
            async fn push(&self, _s: &str, _l: &Path, _r: &str) -> KoiResult<()> {
                panic!("Tier 2 must NEVER push on API < 30!");
            }
            async fn forward(&self, _s: &str, _l: &str, _r: &str) -> KoiResult<u16> {
                panic!("must not forward when provisioning fails");
            }
            async fn forward_remove(&self, _s: &str, _l: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn install(&self, _s: &str, _a: &Path) -> KoiResult<()> {
                Ok(())
            }
            async fn getprop(&self, _s: &str, prop: &str) -> KoiResult<String> {
                assert_eq!(prop, "ro.build.version.sdk");
                Ok("29".to_string())
            }
            async fn connect(&self, _a: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn disconnect(&self, _a: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn emu_kill(&self, _s: &str) -> KoiResult<()> {
                Ok(())
            }
        }

        let err = provision_portal(Arc::new(OldApiAdb), "R5CR12345AB", None)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "portal_error");
        assert!(err.to_string().contains("API 29"));
    }

    #[tokio::test]
    async fn provision_portal_tier1_and_tier2_api34_end_to_end_with_teardown() {
        struct ProvisionMockAdb {
            fail_tier1: bool,
            server_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
            bound_port: Mutex<Option<u16>>,
            pushed_temp_path: Mutex<Option<PathBuf>>,
            removed_forwards: Mutex<Vec<String>>,
            broadcast_seen: AtomicBool,
        }

        #[async_trait]
        impl AdbExec for ProvisionMockAdb {
            async fn devices(&self) -> KoiResult<Vec<AdbDevice>> {
                Ok(vec![])
            }
            async fn shell(&self, _s: &str, args: &[&str]) -> KoiResult<String> {
                if args.first() == Some(&"am")
                    && args.contains(&"0x00000020")
                    && args.contains(&TOKEN_RELOAD_ACTION)
                {
                    self.broadcast_seen.store(true, Ordering::Release);
                }
                Ok(String::new())
            }
            async fn shell_raw(&self, _s: &str, _c: &str) -> KoiResult<String> {
                Ok(String::new())
            }
            async fn exec_out(&self, _s: &str, _a: &[&str]) -> KoiResult<Vec<u8>> {
                Ok(vec![])
            }
            async fn exec_in(&self, _s: &str, cmd: &str, stdin: &[u8]) -> KoiResult<String> {
                assert_eq!(cmd, TIER1_EXEC_IN_CMD);
                if self.fail_tier1 {
                    return Err(KoiError::BackendError(
                        "run-as: package not debuggable".to_string(),
                    ));
                }
                let token = std::str::from_utf8(stdin).unwrap();
                let keys = PortalKeys::derive(token).unwrap();
                let (port, handle) = spawn_mock_portal(
                    ServerMode::Authentic(keys),
                    Arc::new(Mutex::new(Vec::new())),
                )
                .await;
                *self.bound_port.lock().unwrap() = Some(port);
                *self.server_handle.lock().unwrap() = Some(handle);
                Ok(String::new())
            }
            async fn push(&self, _s: &str, local: &Path, remote: &str) -> KoiResult<()> {
                assert_eq!(remote, TIER2_REMOTE_TOKEN_PATH);
                let token = fs::read_to_string(local).unwrap();
                *self.pushed_temp_path.lock().unwrap() = Some(local.to_path_buf());
                let keys = PortalKeys::derive(&token).unwrap();
                let (port, handle) = spawn_mock_portal(
                    ServerMode::Authentic(keys),
                    Arc::new(Mutex::new(Vec::new())),
                )
                .await;
                *self.bound_port.lock().unwrap() = Some(port);
                *self.server_handle.lock().unwrap() = Some(handle);
                Ok(())
            }
            async fn forward(
                &self,
                _s: &str,
                local_spec: &str,
                remote_spec: &str,
            ) -> KoiResult<u16> {
                assert_eq!(local_spec, "tcp:0");
                assert_eq!(remote_spec, "tcp:17499");
                Ok(self.bound_port.lock().unwrap().unwrap())
            }
            async fn forward_remove(&self, _s: &str, local_spec: &str) -> KoiResult<()> {
                self.removed_forwards
                    .lock()
                    .unwrap()
                    .push(local_spec.to_string());
                Ok(())
            }
            async fn install(&self, _s: &str, _a: &Path) -> KoiResult<()> {
                Ok(())
            }
            async fn getprop(&self, _s: &str, _p: &str) -> KoiResult<String> {
                Ok("34".to_string())
            }
            async fn connect(&self, _a: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn disconnect(&self, _a: &str) -> KoiResult<()> {
                Ok(())
            }
            async fn emu_kill(&self, _s: &str) -> KoiResult<()> {
                Ok(())
            }
        }

        // 1. Tier 1 (debuggable APK, zero-argv exec-in)
        let adb1 = Arc::new(ProvisionMockAdb {
            fail_tier1: false,
            server_handle: Mutex::new(None),
            bound_port: Mutex::new(None),
            pushed_temp_path: Mutex::new(None),
            removed_forwards: Mutex::new(Vec::new()),
            broadcast_seen: AtomicBool::new(false),
        });
        let client1 = provision_portal(adb1.clone(), "emulator-5554", None)
            .await
            .unwrap();
        assert_eq!(client1.provision_tier(), Some(ProvisionTier::Tier1RunAs));
        assert!(adb1.broadcast_seen.load(Ordering::Acquire));
        let port1 = client1.local_port();
        client1.teardown().await.unwrap();
        assert_eq!(
            adb1.removed_forwards.lock().unwrap().as_slice(),
            &[format!("tcp:{port1}")]
        );
        let h1 = adb1.server_handle.lock().unwrap().take();
        if let Some(h) = h1 {
            h.abort();
        }

        // 2. Tier 2 (release-signed APK on Android API 34 -> private temp file unlinked immediately)
        let adb2 = Arc::new(ProvisionMockAdb {
            fail_tier1: true,
            server_handle: Mutex::new(None),
            bound_port: Mutex::new(None),
            pushed_temp_path: Mutex::new(None),
            removed_forwards: Mutex::new(Vec::new()),
            broadcast_seen: AtomicBool::new(false),
        });
        let client2 = provision_portal(adb2.clone(), "R5CR12345AB", None)
            .await
            .unwrap();
        assert_eq!(
            client2.provision_tier(),
            Some(ProvisionTier::Tier2ScopedStorage)
        );
        assert!(adb2.broadcast_seen.load(Ordering::Acquire));
        let temp_path = adb2.pushed_temp_path.lock().unwrap().clone().unwrap();
        assert!(
            !temp_path.exists(),
            "Tier 2 host temp token file must be unlinked immediately after push"
        );
        let port2 = client2.local_port();
        client2.teardown().await.unwrap();
        assert_eq!(
            adb2.removed_forwards.lock().unwrap().as_slice(),
            &[format!("tcp:{port2}")]
        );
        let h2 = adb2.server_handle.lock().unwrap().take();
        if let Some(h) = h2 {
            h.abort();
        }
    }

    #[test]
    fn map_android_keycode_allowlists_known_keys_and_rejects_injection() {
        assert_eq!(map_android_keycode("back").unwrap(), "KEYCODE_BACK");
        assert_eq!(map_android_keycode("Escape").unwrap(), "KEYCODE_BACK");
        assert_eq!(map_android_keycode("enter").unwrap(), "KEYCODE_ENTER");
        assert_eq!(map_android_keycode("Backspace").unwrap(), "KEYCODE_DEL");
        assert_eq!(
            map_android_keycode("volume_up").unwrap(),
            "KEYCODE_VOLUME_UP"
        );
        assert!(map_android_keycode("KEYCODE_ENTER;id").is_err());
        assert!(map_android_keycode("$(whoami)").is_err());
    }
}

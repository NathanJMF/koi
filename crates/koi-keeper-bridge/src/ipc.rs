//! Cross-OS NDJSON IPC transport for unmodified Keeper `v0.5.0` (Unix domain sockets & Windows Named Pipes).

use std::path::PathBuf;
use std::time::Duration;

use koi_core::{KoiError, KoiResult, Redactor};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Environment override for the Keeper Broker IPC endpoint (Keeper `v0.5.0` contract).
pub const KEEPER_BROKER_PIPE_ENV: &str = "KEEPER_BROKER_PIPE";
/// Koi-side optional environment override for the Keeper Consumer IPC endpoint.
pub const KOI_KEEPER_CONSUMER_PIPE_ENV: &str = "KOI_KEEPER_CONSUMER_PIPE";
/// Optional Windows Owner SID override (`S-1-...`).
pub const KEEPER_OWNER_SID_ENV: &str = "KEEPER_OWNER_SID";

/// Default timeout for connect, `next_pair_consumer`, and `consumer_ping` calls (`2s`).
pub const DEFAULT_CONNECT_PAIR_TIMEOUT: Duration = Duration::from_secs(2);
/// Default timeout for `consumer_redeem_secret_ref` calls (`10s`).
pub const DEFAULT_REDEEM_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum accepted NDJSON response line size (`1 MiB`).
pub const MAX_RESPONSE_LINE_BYTES: usize = 1024 * 1024;

/// Windows Named Pipe prefix for Keeper Broker (`\\.\pipe\keeper-broker-<OwnerSID>`).
pub const BROKER_PIPE_PREFIX: &str = "keeper-broker-";
/// Windows Named Pipe prefix for Keeper Consumer (`\\.\pipe\keeper-consumer-<OwnerSID>`).
pub const CONSUMER_PIPE_PREFIX: &str = "keeper-consumer-";
/// Unix domain socket filename for Keeper Broker (`$XDG_RUNTIME_DIR/keeper/broker.sock`).
pub const BROKER_SOCKET_NAME: &str = "broker.sock";
/// Unix domain socket filename for Keeper Consumer (`$XDG_RUNTIME_DIR/keeper/consumer.sock`).
pub const CONSUMER_SOCKET_NAME: &str = "consumer.sock";

const MAX_SID_LEN: usize = 184;
const MAX_SUB_AUTHORITIES: usize = 15;
const MAX_IDENTIFIER_AUTHORITY: u64 = (1u64 << 48) - 1;

/// Categorized IPC transport error allowing callers to distinguish unreachable endpoints
/// from timeouts and protocol errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    Unreachable(String),
    Timeout(String),
    Protocol(String),
}

impl IpcError {
    /// Converts this transport error into a scrubbed [`KoiError`].
    pub fn into_koi_error(self) -> KoiError {
        match self {
            Self::Unreachable(msg) => KoiError::KeeperError(Redactor::scrub_static(&msg)),
            Self::Timeout(msg) => KoiError::Timeout(Redactor::scrub_static(&msg)),
            Self::Protocol(msg) => KoiError::KeeperError(Redactor::scrub_static(&msg)),
        }
    }
}

/// Validates that `sid` is a canonical Windows SID (`S-1-<authority>-<subauth>...`).
pub fn validate_windows_sid(sid: &str) -> KoiResult<&str> {
    if sid.is_empty() || sid.len() > MAX_SID_LEN || !sid.is_ascii() {
        return Err(KoiError::InvalidInput(
            "invalid Windows SID: must be 1..=184 ASCII bytes".to_string(),
        ));
    }
    let rest = sid.strip_prefix("S-1-").ok_or_else(|| {
        KoiError::InvalidInput("invalid Windows SID: must start with 'S-1-'".to_string())
    })?;

    let mut parts = rest.split('-');
    let authority = parts
        .next()
        .ok_or_else(|| KoiError::InvalidInput("invalid Windows SID: missing authority".into()))?;
    validate_sid_authority(authority)?;

    let mut sub_count = 0usize;
    for sub in parts {
        sub_count += 1;
        if sub_count > MAX_SUB_AUTHORITIES {
            return Err(KoiError::InvalidInput(
                "invalid Windows SID: exceeds 15 sub-authorities".to_string(),
            ));
        }
        if sub.is_empty()
            || sub.len() > 10
            || !sub.bytes().all(|b| b.is_ascii_digit())
            || (sub.len() > 1 && sub.starts_with('0'))
            || sub.parse::<u32>().is_err()
        {
            return Err(KoiError::InvalidInput(
                "invalid Windows SID: malformed sub-authority".to_string(),
            ));
        }
    }

    if sub_count == 0 {
        return Err(KoiError::InvalidInput(
            "invalid Windows SID: requires at least one sub-authority".to_string(),
        ));
    }

    Ok(sid)
}

fn validate_sid_authority(authority: &str) -> KoiResult<u64> {
    if let Some(hex_digits) = authority.strip_prefix("0x") {
        if hex_digits.is_empty()
            || hex_digits.len() > 12
            || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(KoiError::InvalidInput(
                "invalid Windows SID: malformed hex authority".to_string(),
            ));
        }
        let val = u64::from_str_radix(hex_digits, 16).map_err(|_| {
            KoiError::InvalidInput("invalid Windows SID: hex authority overflow".to_string())
        })?;
        if val <= u32::MAX as u64 {
            return Err(KoiError::InvalidInput(
                "invalid Windows SID: non-canonical hex authority".to_string(),
            ));
        }
        return Ok(val);
    }

    if authority.is_empty()
        || authority.len() > 15
        || !authority.bytes().all(|b| b.is_ascii_digit())
        || (authority.len() > 1 && authority.starts_with('0'))
    {
        return Err(KoiError::InvalidInput(
            "invalid Windows SID: malformed decimal authority".to_string(),
        ));
    }

    let val: u64 = authority.parse().map_err(|_| {
        KoiError::InvalidInput("invalid Windows SID: decimal authority overflow".to_string())
    })?;
    if val > MAX_IDENTIFIER_AUTHORITY {
        return Err(KoiError::InvalidInput(
            "invalid Windows SID: authority exceeds 48-bit limit".to_string(),
        ));
    }
    Ok(val)
}

/// Formats a Windows Named Pipe path (`\\.\pipe\<prefix><sid>`) after validating `sid`.
pub fn format_windows_pipe_path(prefix: &str, sid: &str) -> KoiResult<String> {
    let valid_sid = validate_windows_sid(sid)?;
    Ok(format!(r"\\.\pipe\{prefix}{valid_sid}"))
}

/// Resolves a Unix Keeper runtime socket path (`$XDG_RUNTIME_DIR/keeper/<socket_name>` or
/// `/run/user/<uid>/keeper/<socket_name>`).
pub fn resolve_unix_socket_path(
    xdg_runtime_dir: Option<&str>,
    uid: u32,
    socket_name: &str,
) -> PathBuf {
    let base = xdg_runtime_dir
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.starts_with('/'))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
    base.join("keeper").join(socket_name)
}

#[cfg(unix)]
pub fn current_unix_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return meta.uid();
    }
    std::env::var("UID")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

/// Resolves the current Windows user's canonical SID (`S-1-...`).
///
/// Checks `KEEPER_OWNER_SID` env override first; otherwise queries the current process token
/// via Win32 `OpenProcessToken` + `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW`.
#[cfg(windows)]
pub fn resolve_windows_owner_sid() -> KoiResult<String> {
    if let Ok(env_sid) = std::env::var(KEEPER_OWNER_SID_ENV) {
        let trimmed = env_sid.trim();
        if !trimmed.is_empty() {
            validate_windows_sid(trimmed)?;
            return Ok(trimmed.to_string());
        }
    }
    query_process_user_sid_win32()
}

#[cfg(windows)]
fn query_process_user_sid_win32() -> KoiResult<String> {
    use std::ptr::{null_mut, NonNull};
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(NonNull<u16>);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0.as_ptr() as HLOCAL);
            }
        }
    }

    let mut token_handle: HANDLE = null_mut();
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) };
    if opened == 0 || token_handle.is_null() {
        let err = std::io::Error::last_os_error();
        return Err(KoiError::KeeperError(format!(
            "OpenProcessToken failed while resolving Windows owner SID: {err}"
        )));
    }
    let _token_guard = HandleGuard(token_handle);

    let mut needed: u32 = 0;
    let first_ok =
        unsafe { GetTokenInformation(token_handle, TokenUser, null_mut(), 0, &mut needed) };
    if first_ok != 0 || needed == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed == 0 {
            return Err(KoiError::KeeperError(format!(
                "GetTokenInformation(TokenUser) size query failed: {err}"
            )));
        }
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(KoiError::KeeperError(format!(
            "GetTokenInformation(TokenUser) failed: {err}"
        )));
    }

    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(KoiError::KeeperError(
            "GetTokenInformation returned truncated TOKEN_USER buffer".to_string(),
        ));
    }

    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_wide: *mut u16 = null_mut();
    let converted = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide) };
    if converted == 0 || sid_wide.is_null() {
        let err = std::io::Error::last_os_error();
        return Err(KoiError::KeeperError(format!(
            "ConvertSidToStringSidW failed: {err}"
        )));
    }
    let sid_guard = LocalMemGuard(NonNull::new(sid_wide).expect("checked non-null"));

    let mut len = 0usize;
    while len < MAX_SID_LEN + 1 {
        let ch = unsafe { *sid_guard.0.as_ptr().add(len) };
        if ch == 0 {
            break;
        }
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(sid_guard.0.as_ptr(), len) };
    let sid = String::from_utf16(slice).map_err(|_| {
        KoiError::KeeperError("ConvertSidToStringSidW produced invalid UTF-16".to_string())
    })?;
    validate_windows_sid(&sid)?;
    Ok(sid)
}

/// Resolves the Keeper Broker IPC pipe/socket path for `next_pair_consumer`.
pub fn resolve_broker_endpoint() -> KoiResult<String> {
    if let Ok(env_pipe) = std::env::var(KEEPER_BROKER_PIPE_ENV) {
        let trimmed = env_pipe.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    #[cfg(windows)]
    {
        let sid = resolve_windows_owner_sid()?;
        format_windows_pipe_path(BROKER_PIPE_PREFIX, &sid)
    }

    #[cfg(unix)]
    {
        let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        let path = resolve_unix_socket_path(xdg.as_deref(), current_unix_uid(), BROKER_SOCKET_NAME);
        Ok(path.to_string_lossy().into_owned())
    }
}

/// Resolves the Keeper Consumer IPC pipe/socket path for `consumer_ping` and
/// `consumer_redeem_secret_ref`.
///
/// Priority:
/// 1. `KOI_KEEPER_CONSUMER_PIPE` environment override
/// 2. `paired_override` (e.g. `consumer_pipe` returned by `next_pair_consumer`)
/// 3. OS default (`\\.\pipe\keeper-consumer-<OwnerSID>` on Windows;
///    `$XDG_RUNTIME_DIR/keeper/consumer.sock` or `/run/user/<uid>/keeper/consumer.sock` on Unix)
pub fn resolve_consumer_endpoint(paired_override: Option<&str>) -> KoiResult<String> {
    if let Ok(env_pipe) = std::env::var(KOI_KEEPER_CONSUMER_PIPE_ENV) {
        let trimmed = env_pipe.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    if let Some(override_path) = paired_override.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(override_path.to_string());
    }

    #[cfg(windows)]
    {
        let sid = resolve_windows_owner_sid()?;
        format_windows_pipe_path(CONSUMER_PIPE_PREFIX, &sid)
    }

    #[cfg(unix)]
    {
        let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        let path =
            resolve_unix_socket_path(xdg.as_deref(), current_unix_uid(), CONSUMER_SOCKET_NAME);
        Ok(path.to_string_lossy().into_owned())
    }
}

/// Sends a single NDJSON request over Keeper's local IPC transport and reads one bounded
/// NDJSON response line (`<= 1 MiB`) into a [`Zeroizing`] byte buffer.
///
/// Both the serialized outbound request bytes and intermediate read buffers are zeroized
/// immediately on drop.
pub async fn send_ndjson_request(
    endpoint: &str,
    payload: &serde_json::Value,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, IpcError> {
    let mut req_buf = Zeroizing::new(Vec::with_capacity(256));
    serde_json::to_writer(&mut *req_buf, payload).map_err(|e| {
        IpcError::Protocol(format!("failed serializing Keeper IPC NDJSON request: {e}"))
    })?;
    req_buf.push(b'\n');

    tokio::time::timeout(timeout, async {
        #[cfg(unix)]
        {
            let mut stream = tokio::net::UnixStream::connect(endpoint)
                .await
                .map_err(|e| {
                    IpcError::Unreachable(format!(
                        "failed connecting to Keeper Unix socket '{endpoint}': {e}"
                    ))
                })?;
            exchange_ndjson(&mut stream, &req_buf, MAX_RESPONSE_LINE_BYTES).await
        }

        #[cfg(windows)]
        {
            let mut stream = open_windows_named_pipe_with_backoff(endpoint).await?;
            exchange_ndjson(&mut stream, &req_buf, MAX_RESPONSE_LINE_BYTES).await
        }
    })
    .await
    .map_err(|_| {
        IpcError::Timeout(format!(
            "Keeper IPC request to '{endpoint}' timed out after {}ms",
            timeout.as_millis()
        ))
    })?
}

#[cfg(windows)]
async fn open_windows_named_pipe_with_backoff(
    endpoint: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, IpcError> {
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

    let mut backoff_ms = 10u64;
    loop {
        match ClientOptions::new().open(endpoint) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(100);
            }
            Err(err) => {
                return Err(IpcError::Unreachable(format!(
                    "failed opening Keeper Named Pipe '{endpoint}': {err}"
                )));
            }
        }
    }
}

/// Writes `req_bytes` and reads one `\n`-terminated response line capped at `max_response_bytes`
/// into a [`Zeroizing`] buffer, zeroizing temporary read chunks on drop.
pub(crate) async fn exchange_ndjson<S>(
    stream: &mut S,
    req_bytes: &[u8],
    max_response_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, IpcError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(req_bytes)
        .await
        .map_err(|e| IpcError::Unreachable(format!("Keeper IPC write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| IpcError::Unreachable(format!("Keeper IPC flush failed: {e}")))?;

    let mut response = Zeroizing::new(Vec::with_capacity(512));
    let mut chunk = Zeroizing::new([0u8; 4096]);

    loop {
        let n = stream
            .read(&mut *chunk)
            .await
            .map_err(|e| IpcError::Unreachable(format!("Keeper IPC read failed: {e}")))?;
        if n == 0 {
            break;
        }

        let slice = &chunk[..n];
        if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
            if response.len() + nl_pos > max_response_bytes {
                return Err(IpcError::Protocol(format!(
                    "Keeper IPC response exceeded maximum line limit ({max_response_bytes} bytes)"
                )));
            }
            response.extend_from_slice(&slice[..nl_pos]);
            break;
        }

        if response.len() + n > max_response_bytes {
            return Err(IpcError::Protocol(format!(
                "Keeper IPC response exceeded maximum line limit ({max_response_bytes} bytes)"
            )));
        }
        response.extend_from_slice(slice);
    }

    if response.ends_with(b"\r") {
        response.pop();
    }
    if response.is_empty() {
        return Err(IpcError::Protocol(
            "Keeper IPC peer closed connection without sending a response".to_string(),
        ));
    }

    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_sid_validation_accepts_canonical_and_rejects_malformed() {
        assert_eq!(
            validate_windows_sid("S-1-5-21-3623811015-3361044348-30300820-1013").unwrap(),
            "S-1-5-21-3623811015-3361044348-30300820-1013"
        );
        assert_eq!(
            format_windows_pipe_path(BROKER_PIPE_PREFIX, "S-1-5-21-1-2-3-1001").unwrap(),
            r"\\.\pipe\keeper-broker-S-1-5-21-1-2-3-1001"
        );
        assert_eq!(
            format_windows_pipe_path(CONSUMER_PIPE_PREFIX, "S-1-5-21-1-2-3-1001").unwrap(),
            r"\\.\pipe\keeper-consumer-S-1-5-21-1-2-3-1001"
        );

        for bad in [
            "",
            "S-1-5",
            "BA",
            "S-2-5-21-1",
            "S-1-5-21-01",
            "S-1-5-21-1;drop",
            "S-1-5-21-1\\..\\evil",
            "S-1-0x1234-1",
        ] {
            assert!(
                validate_windows_sid(bad).is_err(),
                "expected invalid SID: {bad}"
            );
        }
    }

    #[test]
    fn unix_socket_resolution_respects_xdg_runtime_dir_and_uid_fallback() {
        let with_xdg = resolve_unix_socket_path(Some("/run/user/1000"), 1000, BROKER_SOCKET_NAME);
        assert_eq!(with_xdg, PathBuf::from("/run/user/1000/keeper/broker.sock"));

        let fallback = resolve_unix_socket_path(None, 1001, CONSUMER_SOCKET_NAME);
        assert_eq!(
            fallback,
            PathBuf::from("/run/user/1001/keeper/consumer.sock")
        );

        let relative_ignored =
            resolve_unix_socket_path(Some("relative/path"), 1002, BROKER_SOCKET_NAME);
        assert_eq!(
            relative_ignored,
            PathBuf::from("/run/user/1002/keeper/broker.sock")
        );
    }

    #[cfg(windows)]
    #[test]
    fn win32_owner_sid_lookup_returns_valid_sid() {
        let sid = query_process_user_sid_win32().expect("Win32 TokenUser SID lookup must succeed");
        assert!(sid.starts_with("S-1-"));
        assert!(validate_windows_sid(&sid).is_ok());
    }

    #[tokio::test]
    async fn exchange_ndjson_enforces_max_line_cap() {
        let (mut client, mut server) = tokio::io::duplex(2048);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = server.read(&mut buf).await;
            let oversized = vec![b'a'; 256];
            let _ = server.write_all(&oversized).await;
            let _ = server.write_all(b"\n").await;
        });

        let err = exchange_ndjson(&mut client, b"{\"ping\":1}\n", 128)
            .await
            .unwrap_err();
        assert!(matches!(err, IpcError::Protocol(_)));
        let _ = server_task.await;
    }
}

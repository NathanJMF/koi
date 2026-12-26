//! Unmodified Keeper `v0.5.0` client implementing [`koi_core::KeeperBridge`].
//!
//! Security invariants:
//! - Autonomous-only `v0.1.0` RAM-only pairing (`next_pair_consumer`) with pair-once guard on startup.
//! - `consumer_id` and `consumer_secret` live strictly in `Zeroizing<String>` RAM and are zeroized
//!   on `clear()` and `Drop`.
//! - Fail-closed redemption checks: `ok == true`, canonical `origin` match, `consumer_id` match,
//!   allowlisted `field` (`password` | `username` | `totp` ONLY), UTF-8 validation, `<= 4096` bytes.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use chrono::Utc;
use koi_core::config::DEFAULT_KEEPER_CONSUMER_ID;
use koi_core::{
    is_valid_secret_ref, normalize_https_origin, ConsumerPairState, ConsumerPairStatus,
    KeeperBridge, KeychainStorage, KoiConfig, KoiError, KoiResult, Redactor, RedeemedSecret,
    SecretField,
};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::ipc::{
    resolve_broker_endpoint, resolve_consumer_endpoint, send_ndjson_request, IpcError,
    DEFAULT_CONNECT_PAIR_TIMEOUT, DEFAULT_REDEEM_TIMEOUT,
};

/// Maximum accepted decoded secret byte length (`4096` bytes).
pub const MAX_REDEEMED_SECRET_BYTES: usize = 4096;

/// Configuration for [`KeeperClient`].
#[derive(Debug, Clone)]
pub struct KeeperClientConfig {
    pub consumer_id: String,
    pub broker_endpoint: Option<String>,
    pub consumer_endpoint: Option<String>,
    pub allowed_exe_path: Option<PathBuf>,
    pub connect_pair_timeout: Duration,
    pub redeem_timeout: Duration,
}

impl Default for KeeperClientConfig {
    fn default() -> Self {
        Self {
            consumer_id: DEFAULT_KEEPER_CONSUMER_ID.to_string(),
            broker_endpoint: None,
            consumer_endpoint: None,
            allowed_exe_path: None,
            connect_pair_timeout: DEFAULT_CONNECT_PAIR_TIMEOUT,
            redeem_timeout: DEFAULT_REDEEM_TIMEOUT,
        }
    }
}

struct PairedCredentials {
    consumer_id: Zeroizing<String>,
    consumer_secret: Zeroizing<String>,
    consumer_pipe: Option<String>,
}

impl Drop for PairedCredentials {
    fn drop(&mut self) {
        // Explicit clear on top of Zeroizing<String> Drop for defense in depth.
        self.consumer_id.clear();
        self.consumer_secret.clear();
    }
}

struct ClientState {
    credentials: Option<PairedCredentials>,
    status: ConsumerPairStatus,
}

/// Keeper `v0.5.0` IPC client holding autonomous consumer credentials strictly in zeroizing RAM.
pub struct KeeperClient {
    config: KeeperClientConfig,
    pair_lock: Mutex<()>,
    state: RwLock<ClientState>,
}

impl fmt::Debug for KeeperClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeeperClient")
            .field("consumer_id", &self.config.consumer_id)
            .field("broker_endpoint", &self.config.broker_endpoint)
            .field("consumer_endpoint", &self.config.consumer_endpoint)
            .field("credentials", &"[REDACTED]")
            .finish()
    }
}

impl KeeperClient {
    /// Creates a new unpaired [`KeeperClient`].
    pub fn new(config: KeeperClientConfig) -> KoiResult<Self> {
        if config.consumer_id.is_empty()
            || config.consumer_id.len() > 128
            || config.consumer_id.contains('\0')
        {
            return Err(KoiError::InvalidInput(
                "keeper consumer_id must be 1..=128 non-NUL characters".to_string(),
            ));
        }

        let initial_pipe = config
            .consumer_endpoint
            .clone()
            .or_else(|| resolve_consumer_endpoint(None).ok());
        let status = ConsumerPairStatus::unpaired(Some(config.consumer_id.clone()), initial_pipe);

        Ok(Self {
            config,
            pair_lock: Mutex::new(()),
            state: RwLock::new(ClientState {
                credentials: None,
                status,
            }),
        })
    }

    /// Constructs a [`KeeperClient`] from [`KoiConfig`].
    pub fn from_koi_config(config: &KoiConfig) -> KoiResult<Self> {
        Self::new(KeeperClientConfig {
            consumer_id: config.keeper_consumer_id.clone(),
            ..KeeperClientConfig::default()
        })
    }

    /// Pair-once startup guard: pairs via `next_pair_consumer` ONLY if not already paired in RAM.
    ///
    /// Prevents repeated startup/health calls from rotating the consumer secret and purging
    /// outstanding `kpref_` references in Keeper.
    pub async fn auto_pair_if_unpaired(&self) -> KoiResult<ConsumerPairStatus> {
        let _guard = self.pair_lock.lock().await;
        {
            let state = self.state.read().await;
            if state.credentials.is_some() && state.status.state == ConsumerPairState::PairedRam {
                return Ok(state.status.clone());
            }
        }
        self.auto_pair_locked().await
    }

    fn resolve_broker_endpoint(&self) -> KoiResult<String> {
        if let Some(ref ep) = self.config.broker_endpoint {
            return Ok(ep.clone());
        }
        resolve_broker_endpoint()
    }

    fn resolve_consumer_endpoint(&self, paired_pipe: Option<&str>) -> KoiResult<String> {
        if let Some(ref ep) = self.config.consumer_endpoint {
            return Ok(ep.clone());
        }
        resolve_consumer_endpoint(paired_pipe)
    }

    fn resolve_allowed_exe_path(&self) -> KoiResult<String> {
        let raw_path = match &self.config.allowed_exe_path {
            Some(p) => p.clone(),
            None => std::env::current_exe().map_err(|e| {
                KoiError::KeeperError(format!("failed resolving current_exe path: {e}"))
            })?,
        };
        let canonical = std::fs::canonicalize(&raw_path).unwrap_or(raw_path);
        Ok(clean_canonical_path_string(&canonical))
    }

    async fn auto_pair_locked(&self) -> KoiResult<ConsumerPairStatus> {
        let broker_endpoint = self.resolve_broker_endpoint()?;
        let exe_path = self.resolve_allowed_exe_path()?;

        let req = json!({
            "version": 1,
            "operation": "next_pair_consumer",
            "consumer_id": self.config.consumer_id,
            "allowed_exe_path": exe_path,
        });

        let raw_resp =
            match send_ndjson_request(&broker_endpoint, &req, self.config.connect_pair_timeout)
                .await
            {
                Ok(bytes) => bytes,
                Err(ipc_err) => {
                    let is_unreachable =
                        matches!(ipc_err, IpcError::Unreachable(_) | IpcError::Timeout(_));
                    let koi_err = ipc_err.into_koi_error();
                    let mut state = self.state.write().await;
                    if is_unreachable {
                        state.status.state = ConsumerPairState::PipeUnreachable;
                    }
                    state.status.last_checked_at = Some(Utc::now());
                    state.status.error_message = Some(Redactor::scrub_static(&koi_err.to_string()));
                    return Err(koi_err);
                }
            };

        let parsed: PairWireResponse = serde_json::from_slice(&raw_resp).map_err(|e| {
            KoiError::KeeperError(format!("invalid Keeper pair response JSON: {e}"))
        })?;
        drop(raw_resp);

        if let Some(err_code) = parsed.error.as_deref() {
            let detail = parsed
                .detail
                .as_deref()
                .map(Redactor::scrub_static)
                .unwrap_or_else(|| err_code.to_string());
            let mut state = self.state.write().await;
            state.status.state = ConsumerPairState::AuthFailed;
            state.status.last_checked_at = Some(Utc::now());
            state.status.error_message =
                Some(format!("keeper pair rejected ({err_code}): {detail}"));
            return Err(KoiError::KeeperError(format!(
                "keeper next_pair_consumer failed ({err_code}): {detail}"
            )));
        }

        let consumer_id = parsed
            .consumer_id
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                KoiError::KeeperError("keeper pair response missing consumer_id".to_string())
            })?;
        let consumer_secret = parsed
            .consumer_secret
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                KoiError::KeeperError("keeper pair response missing consumer_secret".to_string())
            })?;

        let consumer_pipe = parsed
            .consumer_pipe
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());

        let effective_pipe = self
            .resolve_consumer_endpoint(consumer_pipe.as_deref())
            .ok()
            .or_else(|| consumer_pipe.clone());

        let new_status = ConsumerPairStatus {
            state: ConsumerPairState::PairedRam,
            consumer_id: Some(consumer_id.clone()),
            pipe_path: effective_pipe,
            keychain_storage: KeychainStorage::RamOnly,
            keeper_version: None,
            last_checked_at: Some(Utc::now()),
            error_message: None,
        };

        let mut state = self.state.write().await;
        let existing_version = state.status.keeper_version.clone();
        state.credentials = Some(PairedCredentials {
            consumer_id: Zeroizing::new(consumer_id),
            consumer_secret,
            consumer_pipe,
        });
        state.status = ConsumerPairStatus {
            keeper_version: existing_version,
            ..new_status
        };

        tracing::info!(
            consumer_id = %self.config.consumer_id,
            pipe = ?state.status.pipe_path,
            "Paired with Keeper v0.5.0 (autonomous RAM-only)"
        );

        Ok(state.status.clone())
    }
}

#[async_trait]
impl KeeperBridge for KeeperClient {
    async fn auto_pair(&self) -> KoiResult<ConsumerPairStatus> {
        let _guard = self.pair_lock.lock().await;
        self.auto_pair_locked().await
    }

    async fn pair_status(&self) -> ConsumerPairStatus {
        self.state.read().await.status.clone()
    }

    async fn clear(&self) -> KoiResult<ConsumerPairStatus> {
        let _guard = self.pair_lock.lock().await;
        let default_pipe = self.resolve_consumer_endpoint(None).ok();
        let mut state = self.state.write().await;
        state.credentials = None;
        state.status =
            ConsumerPairStatus::unpaired(Some(self.config.consumer_id.clone()), default_pipe);
        Ok(state.status.clone())
    }

    async fn ping(&self) -> KoiResult<String> {
        let paired_pipe = {
            let state = self.state.read().await;
            state
                .credentials
                .as_ref()
                .and_then(|c| c.consumer_pipe.clone())
        };
        let consumer_endpoint = self.resolve_consumer_endpoint(paired_pipe.as_deref())?;

        let req = json!({
            "version": 1,
            "op": "consumer_ping",
            "operation": "consumer_ping",
        });

        let raw_resp =
            match send_ndjson_request(&consumer_endpoint, &req, self.config.connect_pair_timeout)
                .await
            {
                Ok(bytes) => bytes,
                Err(ipc_err) => {
                    let is_unreachable =
                        matches!(ipc_err, IpcError::Unreachable(_) | IpcError::Timeout(_));
                    let koi_err = ipc_err.into_koi_error();
                    let mut state = self.state.write().await;
                    if is_unreachable {
                        state.status.state = ConsumerPairState::PipeUnreachable;
                    }
                    state.status.last_checked_at = Some(Utc::now());
                    state.status.error_message = Some(Redactor::scrub_static(&koi_err.to_string()));
                    return Err(koi_err);
                }
            };

        let parsed: PingWireResponse = serde_json::from_slice(&raw_resp).map_err(|e| {
            KoiError::KeeperError(format!("invalid Keeper ping response JSON: {e}"))
        })?;
        drop(raw_resp);

        if parsed.ok != Some(true) {
            let code = parsed.error_code.as_deref().unwrap_or("unknown_error");
            let msg = parsed
                .message
                .as_deref()
                .or(parsed.detail.as_deref())
                .map(Redactor::scrub_static)
                .unwrap_or_else(|| "consumer_ping rejected".to_string());
            let mut state = self.state.write().await;
            if matches!(code, "peer_denied" | "unauthorized") {
                state.status.state = ConsumerPairState::AuthFailed;
            }
            state.status.last_checked_at = Some(Utc::now());
            state.status.error_message = Some(format!("{code}: {msg}"));
            return Err(KoiError::KeeperError(format!(
                "keeper consumer_ping failed ({code}): {msg}"
            )));
        }

        let version = parsed
            .keeper_version
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "unknown".to_string());

        let mut state = self.state.write().await;
        if state.credentials.is_some() {
            state.status.state = ConsumerPairState::PairedRam;
        }
        state.status.pipe_path = Some(consumer_endpoint);
        state.status.keeper_version = Some(version.clone());
        state.status.last_checked_at = Some(Utc::now());
        state.status.error_message = None;

        Ok(version)
    }

    async fn redeem_secret_ref(&self, origin: &str, secret_ref: &str) -> KoiResult<RedeemedSecret> {
        if !is_valid_secret_ref(secret_ref) {
            return Err(KoiError::InvalidInput(
                "secret_ref must match ^kpref_[0-9a-f]{64}$".to_string(),
            ));
        }
        let canonical_origin = normalize_https_origin(origin)?;

        let (paired_id, paired_secret, paired_pipe) = {
            let state = self.state.read().await;
            let creds = state.credentials.as_ref().ok_or_else(|| {
                KoiError::KeeperError(
                    "Keeper consumer is not paired; run auto_pair before redeeming secrets"
                        .to_string(),
                )
            })?;
            (
                creds.consumer_id.clone(),
                creds.consumer_secret.clone(),
                creds.consumer_pipe.clone(),
            )
        };

        let consumer_endpoint = self.resolve_consumer_endpoint(paired_pipe.as_deref())?;

        let req = json!({
            "version": 1,
            "op": "consumer_redeem_secret_ref",
            "operation": "consumer_redeem_secret_ref",
            "consumer_id": paired_id.as_str(),
            "consumer_secret": paired_secret.as_str(),
            "origin": canonical_origin,
            "secret_ref": secret_ref,
        });
        drop(paired_secret);

        let raw_resp =
            match send_ndjson_request(&consumer_endpoint, &req, self.config.redeem_timeout).await {
                Ok(bytes) => bytes,
                Err(ipc_err) => {
                    let is_unreachable =
                        matches!(ipc_err, IpcError::Unreachable(_) | IpcError::Timeout(_));
                    let koi_err = ipc_err.into_koi_error();
                    let mut state = self.state.write().await;
                    if is_unreachable {
                        state.status.state = ConsumerPairState::PipeUnreachable;
                    }
                    state.status.last_checked_at = Some(Utc::now());
                    state.status.error_message = Some(Redactor::scrub_static(&koi_err.to_string()));
                    return Err(koi_err);
                }
            };

        let parsed: RedeemWireResponse = serde_json::from_slice(&raw_resp).map_err(|e| {
            KoiError::KeeperError(format!("invalid Keeper redeem response JSON: {e}"))
        })?;
        drop(raw_resp);

        // Fail-closed check 1: `ok == true`.
        if parsed.ok != Some(true) {
            let code = parsed
                .error_code
                .as_deref()
                .or(parsed.error.as_deref())
                .unwrap_or("unknown_error");
            let msg = parsed
                .message
                .as_deref()
                .or(parsed.detail.as_deref())
                .map(Redactor::scrub_static)
                .unwrap_or_else(|| "secret redemption denied".to_string());
            if matches!(code, "unauthorized" | "peer_denied") {
                let mut state = self.state.write().await;
                state.status.state = ConsumerPairState::AuthFailed;
                state.status.last_checked_at = Some(Utc::now());
                state.status.error_message = Some(format!("{code}: {msg}"));
            }
            return Err(KoiError::KeeperError(format!(
                "keeper redeem_secret_ref rejected ({code}): {msg}"
            )));
        }

        // Fail-closed check 2: response `consumer_id` must match paired `consumer_id`.
        let resp_consumer_id = parsed.consumer_id.as_deref().ok_or_else(|| {
            KoiError::KeeperError("keeper redeem response missing consumer_id".to_string())
        })?;
        if resp_consumer_id != paired_id.as_str() {
            return Err(KoiError::KeeperError(
                "keeper redeem response consumer_id mismatch (failing closed)".to_string(),
            ));
        }

        // Fail-closed check 3: response `origin` must normalize identically to requested `origin`.
        let raw_resp_origin = parsed.origin.as_deref().ok_or_else(|| {
            KoiError::KeeperError("keeper redeem response missing origin".to_string())
        })?;
        let resp_origin = normalize_https_origin(raw_resp_origin).map_err(|_| {
            KoiError::KeeperError(
                "keeper redeem response contained invalid origin (failing closed)".to_string(),
            )
        })?;
        if resp_origin != canonical_origin {
            return Err(KoiError::KeeperError(format!(
                "keeper redeem response origin mismatch: expected '{canonical_origin}', got '{resp_origin}'"
            )));
        }

        // Fail-closed check 4: `field` must be in strict allowlist `{"password", "username", "totp"}`.
        let raw_field = parsed.field.as_deref().ok_or_else(|| {
            KoiError::KeeperError("keeper redeem response missing field".to_string())
        })?;
        let field = SecretField::parse_allowed(raw_field).ok_or_else(|| {
            KoiError::KeeperError(format!(
                "keeper redeem response field '{raw_field}' is disallowed (only password, username, totp permitted)"
            ))
        })?;

        // Fail-closed check 5: decode `value_b64` (fallback `value_base64`), check UTF-8 & <= 4096 bytes.
        let b64_str = parsed
            .value_b64
            .as_ref()
            .or(parsed.value_base64.as_ref())
            .ok_or_else(|| {
                KoiError::KeeperError(
                    "keeper redeem response missing value_b64 / value_base64".to_string(),
                )
            })?;

        let decoded = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(b64_str.as_bytes())
                .map_err(|_| {
                    KoiError::KeeperError("keeper redeem response contained invalid base64".into())
                })?,
        );

        if decoded.len() > MAX_REDEEMED_SECRET_BYTES {
            return Err(KoiError::KeeperError(format!(
                "redeemed secret exceeds maximum allowed length ({MAX_REDEEMED_SECRET_BYTES} bytes)"
            )));
        }

        if std::str::from_utf8(decoded.as_slice()).is_err() {
            return Err(KoiError::KeeperError(
                "redeemed secret is not valid UTF-8 (failing closed)".to_string(),
            ));
        }

        let vault_id = parsed.vault_id.unwrap_or_default();
        let entry_id = parsed.entry_id.unwrap_or_default();

        {
            let mut state = self.state.write().await;
            state.status.state = ConsumerPairState::PairedRam;
            state.status.last_checked_at = Some(Utc::now());
            state.status.error_message = None;
        }

        Ok(RedeemedSecret {
            origin: resp_origin,
            consumer_id: resp_consumer_id.to_string(),
            vault_id,
            entry_id,
            field,
            field_name: parsed.field_name,
            value: decoded,
        })
    }
}

fn clean_canonical_path_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            if stripped.as_bytes().get(1) == Some(&b':') {
                return stripped.to_string();
            }
        }
    }
    raw.into_owned()
}

fn deserialize_opt_zeroizing<'de, D>(deserializer: D) -> Result<Option<Zeroizing<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.map(Zeroizing::new))
}

#[derive(Deserialize)]
struct PairWireResponse {
    consumer_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_zeroizing")]
    consumer_secret: Option<Zeroizing<String>>,
    consumer_pipe: Option<String>,
    error: Option<String>,
    detail: Option<String>,
}

#[derive(Deserialize)]
struct PingWireResponse {
    ok: Option<bool>,
    keeper_version: Option<String>,
    error_code: Option<String>,
    message: Option<String>,
    detail: Option<String>,
}

#[derive(Deserialize)]
struct RedeemWireResponse {
    ok: Option<bool>,
    consumer_id: Option<String>,
    origin: Option<String>,
    vault_id: Option<String>,
    entry_id: Option<String>,
    field: Option<String>,
    field_name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_zeroizing")]
    value_b64: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_zeroizing")]
    value_base64: Option<Zeroizing<String>>,
    error_code: Option<String>,
    message: Option<String>,
    error: Option<String>,
    detail: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn unique_test_endpoint(tag: &str) -> String {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        #[cfg(windows)]
        {
            format!(r"\\.\pipe\koi-keeper-test-{tag}-{pid}-{n}")
        }
        #[cfg(unix)]
        {
            std::env::temp_dir()
                .join(format!("koi-keeper-test-{tag}-{pid}-{n}.sock"))
                .to_string_lossy()
                .into_owned()
        }
    }

    async fn spawn_mock_ipc_server<F>(
        endpoint: String,
        max_requests: usize,
        handler: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: Fn(serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);

        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&endpoint);
            let listener = tokio::net::UnixListener::bind(&endpoint).expect("bind mock UDS");
            let ep_cleanup = endpoint.clone();
            tokio::spawn(async move {
                for _ in 0..max_requests {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let req: serde_json::Value =
                        serde_json::from_str(line.trim()).expect("valid JSON request");
                    let resp = handler(req);
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let mut stream = reader.into_inner();
                    let _ = stream.write_all(&out).await;
                    let _ = stream.flush().await;
                }
                let _ = std::fs::remove_file(&ep_cleanup);
            })
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;
            let first = ServerOptions::new()
                .first_pipe_instance(true)
                .out_buffer_size(65536)
                .in_buffer_size(65536)
                .create(&endpoint)
                .expect("create mock named pipe");
            tokio::spawn(async move {
                let mut current = first;
                for idx in 0..max_requests {
                    if current.connect().await.is_err() {
                        break;
                    }
                    // Pre-create next server instance before servicing so consecutive client
                    // requests never see ERROR_FILE_NOT_FOUND between connections.
                    let next_server = if idx + 1 < max_requests {
                        ServerOptions::new()
                            .out_buffer_size(65536)
                            .in_buffer_size(65536)
                            .create(&endpoint)
                            .ok()
                    } else {
                        None
                    };
                    let mut reader = BufReader::new(current);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let req: serde_json::Value =
                            serde_json::from_str(line.trim()).expect("valid JSON request");
                        let resp = handler(req);
                        let mut out = serde_json::to_vec(&resp).unwrap();
                        out.push(b'\n');
                        let mut pipe = reader.into_inner();
                        let _ = pipe.write_all(&out).await;
                        let _ = pipe.flush().await;
                        // Drop handle without `disconnect()` so kernel preserves buffered bytes for client read.
                        drop(pipe);
                    }
                    match next_server {
                        Some(next_pipe) => current = next_pipe,
                        None => break,
                    }
                }
            })
        }
    }

    #[tokio::test]
    async fn pair_once_ping_redeem_and_clear_over_real_os_ipc() {
        let broker_ep = unique_test_endpoint("broker-ok");
        let consumer_ep = unique_test_endpoint("consumer-ok");
        let secret_ref = format!("kpref_{}", "ab".repeat(32));
        let pair_calls = Arc::new(AtomicUsize::new(0));
        let pair_calls_srv = pair_calls.clone();
        let consumer_ep_for_broker = consumer_ep.clone();

        let broker_srv = spawn_mock_ipc_server(broker_ep.clone(), 2, move |req| {
            assert_eq!(req["version"], 1);
            assert_eq!(req["operation"], "next_pair_consumer");
            assert_eq!(req["consumer_id"], "koi");
            assert!(req["allowed_exe_path"]
                .as_str()
                .is_some_and(|s| !s.is_empty()));
            pair_calls_srv.fetch_add(1, Ordering::SeqCst);
            json!({
                "consumer_id": "koi",
                "consumer_secret": "11".repeat(32),
                "allowed_exe_path": req["allowed_exe_path"],
                "scope": "autonomous_only",
                "consumer_pipe": consumer_ep_for_broker,
                "created_at": 1734480000
            })
        })
        .await;

        let expected_secret = "SuperSecret!Pass#2026";
        let expected_b64 = base64::engine::general_purpose::STANDARD.encode(expected_secret);
        let secret_ref_for_srv = secret_ref.clone();

        let consumer_srv = spawn_mock_ipc_server(consumer_ep.clone(), 2, move |req| {
            let op = req["op"].as_str().unwrap();
            assert_eq!(req["operation"].as_str().unwrap(), op);
            match op {
                "consumer_ping" => json!({
                    "ok": true,
                    "keeper_version": "0.5.0"
                }),
                "consumer_redeem_secret_ref" => {
                    assert_eq!(req["consumer_id"], "koi");
                    assert_eq!(req["consumer_secret"], "11".repeat(32));
                    assert_eq!(req["origin"], "https://www.tiktok.com");
                    assert_eq!(req["secret_ref"], secret_ref_for_srv);
                    json!({
                        "ok": true,
                        "consumer_id": "koi",
                        "origin": "https://www.tiktok.com",
                        "vault_id": "00000000-0000-0000-0000-000000000010",
                        "entry_id": "00000000-0000-0000-0000-000000000020",
                        "field": "password",
                        "field_name": "Password",
                        "value_b64": expected_b64,
                        "value_base64": expected_b64
                    })
                }
                other => panic!("unexpected op {other}"),
            }
        })
        .await;

        let client = KeeperClient::new(KeeperClientConfig {
            broker_endpoint: Some(broker_ep),
            ..KeeperClientConfig::default()
        })
        .unwrap();

        // Pair-once guard: two calls only issue ONE `next_pair_consumer` RPC.
        let s1 = client.auto_pair_if_unpaired().await.unwrap();
        assert_eq!(s1.state, ConsumerPairState::PairedRam);
        assert_eq!(s1.keychain_storage, KeychainStorage::RamOnly);
        let s2 = client.auto_pair_if_unpaired().await.unwrap();
        assert_eq!(s2.state, ConsumerPairState::PairedRam);
        assert_eq!(pair_calls.load(Ordering::SeqCst), 1);

        // Debug must never leak consumer secret.
        let dbg = format!("{client:?}");
        assert!(!dbg.contains(&"11".repeat(32)));

        // Ping consumer pipe.
        let ver = client.ping().await.unwrap();
        assert_eq!(ver, "0.5.0");
        assert_eq!(
            client.pair_status().await.keeper_version.as_deref(),
            Some("0.5.0")
        );

        // Redeem secret ref (also verifying WHATWG normalization of input origin).
        let redeemed = client
            .redeem_secret_ref("HTTPS://WWW.TIKTOK.COM:443/", &secret_ref)
            .await
            .unwrap();
        assert_eq!(redeemed.origin, "https://www.tiktok.com");
        assert_eq!(redeemed.field, SecretField::Password);
        assert_eq!(redeemed.value.as_slice(), expected_secret.as_bytes());

        // Clear zeroizes credentials and blocks further redemption until re-paired.
        let cleared = client.clear().await.unwrap();
        assert_eq!(cleared.state, ConsumerPairState::Unpaired);
        let err = client
            .redeem_secret_ref("https://www.tiktok.com", &secret_ref)
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "keeper_error");

        broker_srv.abort();
        let _ = consumer_srv.await;
    }

    #[tokio::test]
    async fn redeem_rejects_origin_mismatch_and_disallowed_fields_fail_closed() {
        let broker_ep = unique_test_endpoint("broker-failclosed");
        let consumer_ep = unique_test_endpoint("consumer-failclosed");
        let secret_ref = format!("kpref_{}", "cd".repeat(32));
        let consumer_ep_for_broker = consumer_ep.clone();

        let broker_srv = spawn_mock_ipc_server(broker_ep.clone(), 1, move |_| {
            json!({
                "consumer_id": "koi",
                "consumer_secret": "22".repeat(32),
                "consumer_pipe": consumer_ep_for_broker,
                "scope": "autonomous_only",
                "created_at": 1734480000
            })
        })
        .await;

        let step = Arc::new(AtomicUsize::new(0));
        let step_srv = step.clone();
        let val_b64 = base64::engine::general_purpose::STANDARD.encode("secret-value");
        let too_large_b64 = base64::engine::general_purpose::STANDARD
            .encode("x".repeat(MAX_REDEEMED_SECRET_BYTES + 1));

        let consumer_srv = spawn_mock_ipc_server(consumer_ep.clone(), 5, move |_| {
            let i = step_srv.fetch_add(1, Ordering::SeqCst);
            match i {
                // 0: Origin mismatch
                0 => json!({
                    "ok": true,
                    "consumer_id": "koi",
                    "origin": "https://evil.example.com",
                    "vault_id": "v1",
                    "entry_id": "e1",
                    "field": "password",
                    "value_b64": val_b64
                }),
                // 1: Disallowed `file` field
                1 => json!({
                    "ok": true,
                    "consumer_id": "koi",
                    "origin": "https://www.tiktok.com",
                    "vault_id": "v1",
                    "entry_id": "e1",
                    "field": "file",
                    "value_b64": val_b64
                }),
                // 2: Disallowed `url` field
                2 => json!({
                    "ok": true,
                    "consumer_id": "koi",
                    "origin": "https://www.tiktok.com",
                    "vault_id": "v1",
                    "entry_id": "e1",
                    "field": "url",
                    "value_b64": val_b64
                }),
                // 3: consumer_id mismatch
                3 => json!({
                    "ok": true,
                    "consumer_id": "other-consumer",
                    "origin": "https://www.tiktok.com",
                    "vault_id": "v1",
                    "entry_id": "e1",
                    "field": "totp",
                    "value_b64": val_b64
                }),
                // 4: Oversized > 4096 bytes (using fallback value_base64)
                _ => json!({
                    "ok": true,
                    "consumer_id": "koi",
                    "origin": "https://www.tiktok.com",
                    "vault_id": "v1",
                    "entry_id": "e1",
                    "field": "username",
                    "value_base64": too_large_b64
                }),
            }
        })
        .await;

        let client = KeeperClient::new(KeeperClientConfig {
            broker_endpoint: Some(broker_ep),
            ..KeeperClientConfig::default()
        })
        .unwrap();
        client.auto_pair().await.unwrap();

        // Invalid secret_ref format rejected locally without hitting IPC.
        assert_eq!(
            client
                .redeem_secret_ref("https://www.tiktok.com", "kpref_not_hex")
                .await
                .unwrap_err()
                .error_code(),
            "invalid_input"
        );

        // 0: origin mismatch
        let e0 = client
            .redeem_secret_ref("https://www.tiktok.com", &secret_ref)
            .await
            .unwrap_err();
        assert!(e0.to_string().contains("origin mismatch"));

        // 1: disallowed `file` field
        let e1 = client
            .redeem_secret_ref("https://www.tiktok.com", &secret_ref)
            .await
            .unwrap_err();
        assert!(e1.to_string().contains("disallowed"));

        // 2: disallowed `url` field
        let e2 = client
            .redeem_secret_ref("https://www.tiktok.com", &secret_ref)
            .await
            .unwrap_err();
        assert!(e2.to_string().contains("disallowed"));

        // 3: consumer_id mismatch
        let e3 = client
            .redeem_secret_ref("https://www.tiktok.com", &secret_ref)
            .await
            .unwrap_err();
        assert!(e3.to_string().contains("consumer_id mismatch"));

        // 4: > 4096 bytes rejected
        let e4 = client
            .redeem_secret_ref("https://www.tiktok.com", &secret_ref)
            .await
            .unwrap_err();
        assert!(e4.to_string().contains("maximum allowed length"));

        let _ = broker_srv.await;
        let _ = consumer_srv.await;
    }

    #[tokio::test]
    async fn redeem_uses_value_base64_fallback_and_rejects_invalid_utf8() {
        let broker_ep = unique_test_endpoint("broker-b64");
        let consumer_ep = unique_test_endpoint("consumer-b64");
        let secret_ref = format!("kpref_{}", "ef".repeat(32));
        let consumer_ep_for_broker = consumer_ep.clone();

        let broker_srv = spawn_mock_ipc_server(broker_ep.clone(), 1, move |_| {
            json!({
                "consumer_id": "koi",
                "consumer_secret": "33".repeat(32),
                "consumer_pipe": consumer_ep_for_broker,
                "scope": "autonomous_only",
                "created_at": 1734480000
            })
        })
        .await;

        let step = Arc::new(AtomicUsize::new(0));
        let step_srv = step.clone();
        let totp_b64 = base64::engine::general_purpose::STANDARD.encode("482910");
        let bad_utf8_b64 = base64::engine::general_purpose::STANDARD.encode([0xffu8, 0xfe, 0xfd]);

        let consumer_srv = spawn_mock_ipc_server(consumer_ep.clone(), 2, move |_| {
            if step_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                json!({
                    "ok": true,
                    "consumer_id": "koi",
                    "origin": "https://discord.com",
                    "vault_id": "v1",
                    "entry_id": "e1",
                    "field": "totp",
                    "value_base64": totp_b64
                })
            } else {
                json!({
                    "ok": true,
                    "consumer_id": "koi",
                    "origin": "https://discord.com",
                    "vault_id": "v1",
                    "entry_id": "e1",
                    "field": "password",
                    "value_b64": bad_utf8_b64
                })
            }
        })
        .await;

        let client = KeeperClient::new(KeeperClientConfig {
            broker_endpoint: Some(broker_ep),
            ..KeeperClientConfig::default()
        })
        .unwrap();
        client.auto_pair().await.unwrap();

        let totp = client
            .redeem_secret_ref("https://discord.com", &secret_ref)
            .await
            .unwrap();
        assert_eq!(totp.field, SecretField::Totp);
        assert_eq!(totp.value.as_slice(), b"482910");

        let utf8_err = client
            .redeem_secret_ref("https://discord.com", &secret_ref)
            .await
            .unwrap_err();
        assert!(utf8_err.to_string().contains("UTF-8"));

        let _ = broker_srv.await;
        let _ = consumer_srv.await;
    }
}

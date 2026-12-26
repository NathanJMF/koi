//! Full TLS 1.3 HTTPS + WSS Fish Owner Plane `v1.2` server (`/api/v1/owner/*` and `/ws/v1/owner`)
//! plus strict Fishtank `v0.4.2` `nodes.json` pairing snippet generator.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use koi_core::{
    is_loopback_host, normalize_https_origin, validate_navigation_url, validate_node_id,
    validate_session_id, AdblockStats, AgentTokenScope, CreateSessionRequest, ErrorEnvelope,
    ErrorPayload, KeeperBridge, KoiConfig, KoiError, KoiResult, NavigateAction, OwnerNodeInfo,
    OwnerTokenKind, SessionController, KOI_FISH_VERSION, KOI_OWNER_CAPABILITIES,
    OWNER_PROTOCOL_MAJOR, OWNER_PROTOCOL_MINOR, OWNER_WS_SUBPROTOCOL,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, warn};

use crate::auth::{
    authenticate_owner_request, build_allowed_hosts, AuthRateLimiter, AuthRejection,
    OwnerSecurityPolicy, TokenRegistry, DEFAULT_MAX_BODY_BYTES,
};
use crate::takeover::{TakeoverManager, DEFAULT_TAKEOVER_GRACE_MS, DEFAULT_TAKEOVER_LEASE_MS};
use crate::tls::{build_tls13_server_config, TlsCertMaterial};
use crate::ws_hub::{
    NodeInfoProvider, OwnerWsHub, OwnerWsHubConfig, DEFAULT_HELLO_TIMEOUT_MS,
    DEFAULT_MAX_OUTBOUND_QUEUE_BYTES, DEFAULT_MAX_WS_CLIENTS, DEFAULT_METRICS_INTERVAL_MS,
    DEFAULT_WEDGED_SOCKET_TIMEOUT_MS, DEFAULT_WS_MAX_PAYLOAD_BYTES,
};

type HttpResponse = Response<Full<Bytes>>;

/// Configuration for starting [`OwnerPlaneServer`].
pub struct OwnerServerConfig {
    pub config: KoiConfig,
    pub tls_material: TlsCertMaterial,
    pub client_ca_pem: Option<String>,
    pub token_registry: Arc<TokenRegistry>,
    pub rate_limiter: Arc<AuthRateLimiter>,
    pub controller: Arc<dyn SessionController>,
    pub keeper_bridge: Arc<dyn KeeperBridge>,
    pub extra_allowed_hosts: Vec<String>,
    pub max_ws_clients: usize,
    pub ws_max_payload_bytes: usize,
    pub hello_timeout: Duration,
    pub lease_duration: Duration,
    pub grace_duration: Duration,
    pub metrics_interval: Duration,
}

impl OwnerServerConfig {
    /// Builds an [`OwnerServerConfig`] with Fish `v1.2` defaults.
    pub fn new(
        config: KoiConfig,
        tls_material: TlsCertMaterial,
        token_registry: Arc<TokenRegistry>,
        controller: Arc<dyn SessionController>,
        keeper_bridge: Arc<dyn KeeperBridge>,
    ) -> Self {
        Self {
            config,
            tls_material,
            client_ca_pem: None,
            token_registry,
            rate_limiter: Arc::new(AuthRateLimiter::default_policy()),
            controller,
            keeper_bridge,
            extra_allowed_hosts: Vec::new(),
            max_ws_clients: DEFAULT_MAX_WS_CLIENTS,
            ws_max_payload_bytes: DEFAULT_WS_MAX_PAYLOAD_BYTES,
            hello_timeout: Duration::from_millis(DEFAULT_HELLO_TIMEOUT_MS),
            lease_duration: Duration::from_millis(DEFAULT_TAKEOVER_LEASE_MS),
            grace_duration: Duration::from_millis(DEFAULT_TAKEOVER_GRACE_MS),
            metrics_interval: Duration::from_millis(DEFAULT_METRICS_INTERVAL_MS),
        }
    }
}

struct RuntimeNodeInfoProvider {
    node_id: String,
    node_name: String,
    hostname: String,
    max_sessions: u32,
    started_at: Instant,
    controller: Arc<dyn SessionController>,
    keeper_bridge: Arc<dyn KeeperBridge>,
}

#[async_trait]
impl NodeInfoProvider for RuntimeNodeInfoProvider {
    async fn node_info(&self) -> OwnerNodeInfo {
        let active_sessions = self.controller.active_session_count().await as u32;
        let keeper_status = self.keeper_bridge.pair_status().await;
        OwnerNodeInfo {
            node_id: self.node_id.clone(),
            node_name: self.node_name.clone(),
            fish_version: KOI_FISH_VERSION.to_string(),
            protocol_major: OWNER_PROTOCOL_MAJOR,
            protocol_minor: OWNER_PROTOCOL_MINOR,
            capabilities: KOI_OWNER_CAPABILITIES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            hostname: self.hostname.clone(),
            platform: node_platform_name().to_string(),
            arch: node_arch_name().to_string(),
            keeper_status,
            trusted_lan_cidrs: Vec::new(),
            adblock: AdblockStats::disabled(),
            uptime_sec: self.started_at.elapsed().as_secs_f64(),
            active_sessions,
            max_sessions: self.max_sessions,
        }
    }
}

fn node_platform_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        std::env::consts::OS
    }
}

fn node_arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }
}

struct ServerState {
    policy: OwnerSecurityPolicy,
    controller: Arc<dyn SessionController>,
    keeper_bridge: Arc<dyn KeeperBridge>,
    node_info_provider: Arc<dyn NodeInfoProvider>,
    ws_hub: Arc<OwnerWsHub>,
    ws_max_payload_bytes: usize,
}

/// Running Fish Owner Plane `v1.2` TLS 1.3 HTTPS + WSS server.
pub struct OwnerPlaneServer {
    local_addr: SocketAddr,
    cert_sha256: String,
    token_registry: Arc<TokenRegistry>,
    takeover_manager: Arc<TakeoverManager>,
    ws_hub: Arc<OwnerWsHub>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl OwnerPlaneServer {
    /// Validates bind/CIDR/TLS configuration, binds the TCP listener, and starts serving
    /// TLS 1.3 HTTPS (`/api/v1/owner/*`) and WSS (`/ws/v1/owner`) on the same port.
    pub async fn bind_and_start(cfg: OwnerServerConfig) -> KoiResult<Self> {
        // Validate bind host & CIDRs (strictly rejects non-loopback without explicit non-wildcard CIDRs).
        let bind_ip: IpAddr = cfg.config.owner_host.parse().map_err(|_| {
            KoiError::InvalidInput(format!("invalid owner_host '{}'", cfg.config.owner_host))
        })?;
        let is_loopback_bind = is_loopback_host(&cfg.config.owner_host);
        let allowed_cidrs = cfg.config.parsed_owner_allowed_cidrs()?;
        if !is_loopback_bind && allowed_cidrs.is_empty() {
            return Err(KoiError::InvalidInput(
                "non-loopback owner_host requires explicit owner_allowed_cidrs".to_string(),
            ));
        }
        if cfg.config.mtls_only && cfg.client_ca_pem.is_none() {
            return Err(KoiError::InvalidInput(
                "mtls_only requires owner_client_ca_cert_path / client_ca_pem".to_string(),
            ));
        }

        let tls_config = build_tls13_server_config(
            &cfg.tls_material.cert_pem,
            &cfg.tls_material.key_pem,
            cfg.client_ca_pem.as_deref(),
            cfg.config.mtls_only,
        )?;
        let tls_acceptor = TlsAcceptor::from(tls_config);

        let bind_addr = SocketAddr::new(bind_ip, cfg.config.owner_port);
        let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
            KoiError::InternalError(format!("failed to bind Owner Plane on {bind_addr}: {e}"))
        })?;
        let local_addr = listener.local_addr().map_err(|e| {
            KoiError::InternalError(format!("failed to read Owner Plane local_addr: {e}"))
        })?;

        let mut extra_hosts = cfg.extra_allowed_hosts;
        extra_hosts.push(cfg.config.owner_host.clone());

        let policy = OwnerSecurityPolicy {
            token_registry: Arc::clone(&cfg.token_registry),
            rate_limiter: Arc::clone(&cfg.rate_limiter),
            allowed_hosts: build_allowed_hosts(&extra_hosts),
            is_loopback_bind,
            allowed_cidrs,
            mtls_only: cfg.config.mtls_only,
            has_client_ca: cfg.client_ca_pem.is_some(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        };

        let os_hostname = hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "localhost".to_string());

        let node_info_provider: Arc<dyn NodeInfoProvider> = Arc::new(RuntimeNodeInfoProvider {
            node_id: cfg.config.node_id.clone(),
            node_name: cfg.config.node_name.clone(),
            hostname: os_hostname,
            max_sessions: cfg.config.max_sessions,
            started_at: Instant::now(),
            controller: Arc::clone(&cfg.controller),
            keeper_bridge: Arc::clone(&cfg.keeper_bridge),
        });

        let takeover_manager = TakeoverManager::with_durations(
            Arc::clone(&cfg.controller),
            cfg.lease_duration,
            cfg.grace_duration,
        );

        let ws_hub = OwnerWsHub::new(
            OwnerWsHubConfig {
                node_id: cfg.config.node_id.clone(),
                max_clients: cfg.max_ws_clients,
                hello_timeout: cfg.hello_timeout,
                max_outbound_bytes: DEFAULT_MAX_OUTBOUND_QUEUE_BYTES,
                wedged_timeout: Duration::from_millis(DEFAULT_WEDGED_SOCKET_TIMEOUT_MS),
                metrics_interval: cfg.metrics_interval,
            },
            Arc::clone(&cfg.controller),
            Arc::clone(&takeover_manager),
            Arc::clone(&node_info_provider),
        );

        let state = Arc::new(ServerState {
            policy,
            controller: cfg.controller,
            keeper_bridge: cfg.keeper_bridge,
            node_info_provider,
            ws_hub: Arc::clone(&ws_hub),
            ws_max_payload_bytes: cfg.ws_max_payload_bytes,
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let (tcp_stream, peer_addr) = match accept_res {
                            Ok(pair) => pair,
                            Err(e) => {
                                warn!(error = %e, "Owner Plane accept failed");
                                continue;
                            }
                        };
                        let acceptor = tls_acceptor.clone();
                        let conn_state = Arc::clone(&state);
                        tokio::spawn(async move {
                            let tls_stream = match acceptor.accept(tcp_stream).await {
                                Ok(s) => s,
                                Err(e) => {
                                    debug!(peer = %peer_addr, error = %e, "Owner Plane TLS 1.3 handshake rejected");
                                    return;
                                }
                            };
                            let mtls_peer_verified = tls_stream
                                .get_ref()
                                .1
                                .peer_certificates()
                                .is_some_and(|certs| !certs.is_empty());

                            let io = TokioIo::new(tls_stream);
                            let peer_ip = peer_addr.ip();
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let st = Arc::clone(&conn_state);
                                async move {
                                    Ok::<HttpResponse, Infallible>(
                                        handle_http_or_ws(req, peer_ip, mtls_peer_verified, st).await,
                                    )
                                }
                            });

                            let _ = http1::Builder::new()
                                .serve_connection(io, svc)
                                .with_upgrades()
                                .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            cert_sha256: cfg.tls_material.cert_sha256,
            token_registry: cfg.token_registry,
            takeover_manager,
            ws_hub,
            shutdown_tx: Some(shutdown_tx),
            accept_task: Some(accept_task),
        })
    }

    /// Actual bound socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 64-char lowercase hex SHA-256 leaf certificate pin.
    pub fn cert_sha256(&self) -> &str {
        &self.cert_sha256
    }

    /// Shared [`OwnerWsHub`] (implements [`koi_core::PrivacyMaskSink`]).
    pub fn ws_hub(&self) -> Arc<OwnerWsHub> {
        Arc::clone(&self.ws_hub)
    }

    /// Shared [`TakeoverManager`].
    pub fn takeover_manager(&self) -> Arc<TakeoverManager> {
        Arc::clone(&self.takeover_manager)
    }

    /// Shared [`TokenRegistry`].
    pub fn token_registry(&self) -> Arc<TokenRegistry> {
        Arc::clone(&self.token_registry)
    }

    /// Gracefully stops accepting new connections and shuts down WebSocket clients.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.ws_hub.shutdown();
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for OwnerPlaneServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.ws_hub.shutdown();
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

/// Emits the exact `.strict()` Fishtank `v0.4.2` `StaticNodeEntrySchema` JSON snippet for
/// `~/.fishtank/nodes.json` (no trailing slash on `url`, `mode: "token_file"`, absolute `tokenFilePath`).
pub fn format_fishtank_nodes_snippet(
    node_id: &str,
    node_name: &str,
    url: &str,
    leaf_sha256: &str,
    token_file_path: &Path,
) -> KoiResult<String> {
    validate_node_id(node_id)?;
    if node_name.trim().is_empty() || node_name.len() > 120 {
        return Err(KoiError::InvalidInput(
            "node_name must be 1..=120 characters".to_string(),
        ));
    }

    let trimmed_url = url.trim().trim_end_matches('/');
    let canonical_url = normalize_https_origin(trimmed_url)?;

    if leaf_sha256.len() != 64
        || !leaf_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(KoiError::InvalidInput(
            "leaf_sha256 must be an exact 64-character lowercase hex SHA-256 digest".to_string(),
        ));
    }

    if !token_file_path.is_absolute() {
        return Err(KoiError::InvalidInput(
            "token_file_path must be an absolute path (Fishtank does not expand '~')".to_string(),
        ));
    }
    let path_str = token_file_path
        .to_str()
        .ok_or_else(|| KoiError::InvalidInput("token_file_path must be valid UTF-8".to_string()))?;

    let snippet = json!({
        "nodeId": node_id,
        "name": node_name,
        "url": canonical_url,
        "tls": {
            "mode": "pinned_sha256",
            "leafSha256": leaf_sha256,
        },
        "auth": {
            "mode": "token_file",
            "tokenFilePath": path_str,
        },
    });

    serde_json::to_string_pretty(&snippet)
        .map_err(|e| KoiError::InternalError(format!("failed to serialize snippet: {e}")))
}

fn is_websocket_upgrade_request(headers: &HeaderMap) -> bool {
    let upgrade_ws = headers
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conn_upgrade = headers
        .get(http::header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
        });
    upgrade_ws && conn_upgrade
}

fn parse_ws_subprotocols(headers: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    for val in headers.get_all("sec-websocket-protocol") {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    out
}

async fn handle_http_or_ws(
    mut req: Request<Incoming>,
    peer_ip: IpAddr,
    mtls_peer_verified: bool,
    state: Arc<ServerState>,
) -> HttpResponse {
    if is_websocket_upgrade_request(req.headers()) {
        return handle_ws_upgrade(&mut req, peer_ip, mtls_peer_verified, state);
    }

    // Standard Owner Plane HTTP request (enforces X-Fish-Protocol: 1).
    let auth = match authenticate_owner_request(
        peer_ip,
        req.uri(),
        req.headers(),
        mtls_peer_verified,
        true,
        &state.policy,
    ) {
        Ok(ctx) => ctx,
        Err(rej) => return rejection_response(*rej),
    };

    let _ = auth;
    route_owner_http(req, state).await
}

fn handle_ws_upgrade(
    req: &mut Request<Incoming>,
    peer_ip: IpAddr,
    mtls_peer_verified: bool,
    state: Arc<ServerState>,
) -> HttpResponse {
    // 1. Validate route & subprotocol along with all HTTP security guards (without X-Fish-Protocol).
    // Note: check IP, Host, Origin, Sec-Fetch-Site, query params first, then route & subprotocol, then auth!
    let uri = req.uri().clone();
    let headers = req.headers().clone();

    // Pre-auth checks (IP, Host, Origin, Sec-Fetch-Site, query token) + auth check:
    // Check route & subprotocol BEFORE charging rate limiter on auth so bad subprotocol returns 426 cleanly.
    let path = uri.path();

    // Check IP/Host/Origin/Sec-Fetch-Site/query via helper checks first:
    if let Err(e) = crate::auth::check_peer_ip(
        peer_ip,
        state.policy.is_loopback_bind,
        &state.policy.allowed_cidrs,
    ) {
        return owner_error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            e.to_string(),
            false,
            None,
        );
    }
    let host_header = headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok());
    if !crate::auth::is_allowed_host(host_header, &state.policy.allowed_hosts) {
        return owner_error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Upgrade Host header is not in the Owner Plane allowlist",
            false,
            None,
        );
    }
    if headers.contains_key(http::header::ORIGIN) {
        return owner_error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "WebSocket upgrades carrying an Origin header are rejected by Owner Plane",
            false,
            None,
        );
    }
    if headers.contains_key("sec-fetch-site") {
        return owner_error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "WebSocket upgrades carrying a Sec-Fetch-Site header are rejected by Owner Plane",
            false,
            None,
        );
    }
    if crate::auth::has_query_token_param(uri.query()) {
        return owner_error_response_with_headers(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Query string tokens are forbidden on WebSocket upgrades",
            false,
            None,
            &[("www-authenticate", "Bearer realm=\"fish-owner\"")],
        );
    }

    if path != "/ws/v1/owner" {
        return owner_error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("Unknown Owner WebSocket route: {path}"),
            false,
            None,
        );
    }

    // Mandatory `Sec-WebSocket-Protocol: fish-owner.v1` -> `426 Upgrade Required` on mismatch.
    let offered = parse_ws_subprotocols(&headers);
    if !offered.iter().any(|p| p == OWNER_WS_SUBPROTOCOL) {
        return owner_error_response(
            StatusCode::UPGRADE_REQUIRED,
            "protocol_version_mismatch",
            format!("Sec-WebSocket-Protocol must include \"{OWNER_WS_SUBPROTOCOL}\""),
            false,
            Some(json!({
                "requiredProtocol": OWNER_WS_SUBPROTOCOL,
                "supportedMajor": OWNER_PROTOCOL_MAJOR,
                "offered": offered,
            })),
        );
    }

    // Full Owner auth + rate limiter (require_protocol_header = false).
    let auth = match authenticate_owner_request(
        peer_ip,
        &uri,
        &headers,
        mtls_peer_verified,
        false,
        &state.policy,
    ) {
        Ok(ctx) => ctx,
        Err(rej) => return rejection_response(*rej),
    };

    // Enforce max concurrent WS clients (default 8) -> 429.
    if !state.ws_hub.try_reserve_connection_slot() {
        return owner_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Maximum concurrent Owner WebSocket connections reached",
            true,
            None,
        );
    }

    // Validate RFC 6455 Sec-WebSocket-Key.
    let Some(ws_key) = headers
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty())
    else {
        state.ws_hub.release_connection_slot();
        return owner_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Missing Sec-WebSocket-Key header",
            false,
            None,
        );
    };
    let accept_key = derive_accept_key(ws_key.as_bytes());

    let on_upgrade = hyper::upgrade::on(req);
    let hub = Arc::clone(&state.ws_hub);
    let max_payload = state.ws_max_payload_bytes;

    tokio::spawn(async move {
        let upgraded = match on_upgrade.await {
            Ok(u) => u,
            Err(_) => {
                hub.release_connection_slot();
                return;
            }
        };
        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(max_payload);
        ws_cfg.max_frame_size = Some(max_payload);
        let ws_stream =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(ws_cfg))
                .await;
        hub.handle_connection(ws_stream, auth).await;
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key)
        .header("sec-websocket-protocol", OWNER_WS_SUBPROTOCOL)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

async fn route_owner_http(req: Request<Incoming>, state: Arc<ServerState>) -> HttpResponse {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(ToString::to_string);

    // 1. GET /api/v1/owner/info
    if path == "/api/v1/owner/info" {
        if method != Method::GET {
            return method_not_allowed("Use GET");
        }
        let info = state.node_info_provider.node_info().await;
        return json_response(StatusCode::OK, &info);
    }

    // 2. GET/POST /api/v1/owner/sessions
    if path == "/api/v1/owner/sessions" {
        if method == Method::GET {
            let include_closed =
                query_param(query.as_deref(), "includeClosed").is_some_and(|v| v == "true");
            return match state.controller.list_sessions(include_closed, true).await {
                Ok(sessions) => json_response(StatusCode::OK, &json!({ "sessions": sessions })),
                Err(err) => koi_error_response(&err),
            };
        }
        if method == Method::POST {
            let body = match read_json_body(req, state.policy.max_body_bytes, false).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            return handle_create_session(body, &state).await;
        }
        return method_not_allowed("Use GET or POST");
    }

    // 3. Routes under /api/v1/owner/sessions/:id/...
    if let Some(rest) = path.strip_prefix("/api/v1/owner/sessions/") {
        let segments: Vec<&str> = rest.split('/').collect();

        // /sessions/:id/tabs* -> 501 internal_error (browser-only stub)
        if segments.len() >= 2 && segments[1] == "tabs" {
            let sid = match decode_session_id(segments[0]) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            let _ = sid;
            return owner_error_response(
                StatusCode::NOT_IMPLEMENTED,
                "internal_error",
                "Browser multi-tab endpoints are not implemented on Koi Android phone sessions",
                false,
                None,
            );
        }

        // POST /sessions/:id/pause
        if segments.len() == 2 && segments[1] == "pause" {
            if method != Method::POST {
                return method_not_allowed("Use POST");
            }
            let sid = match decode_session_id(segments[0]) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            let body = match read_json_body(req, state.policy.max_body_bytes, false).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            #[derive(Deserialize, Default)]
            struct PauseReq {
                #[serde(default)]
                reason: Option<String>,
            }
            let parsed: PauseReq = match serde_json::from_value(body) {
                Ok(p) => p,
                Err(e) => {
                    return owner_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_input",
                        format!("invalid pause request: {e}"),
                        false,
                        None,
                    );
                }
            };
            if parsed.reason.as_deref().is_some_and(|r| r.len() > 500) {
                return owner_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_input",
                    "pause reason exceeds 500 characters",
                    false,
                    None,
                );
            }
            return match state
                .controller
                .pause_session(&sid, parsed.reason.as_deref())
                .await
            {
                Ok(session) => json_response(StatusCode::OK, &json!({ "session": session })),
                Err(err) => koi_error_response(&err),
            };
        }

        // POST /sessions/:id/resume
        if segments.len() == 2 && segments[1] == "resume" {
            if method != Method::POST {
                return method_not_allowed("Use POST");
            }
            let sid = match decode_session_id(segments[0]) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            return match state.controller.resume_session(&sid).await {
                Ok(session) => json_response(StatusCode::OK, &json!({ "session": session })),
                Err(err) => koi_error_response(&err),
            };
        }

        // POST /sessions/:id/navigate
        if segments.len() == 2 && segments[1] == "navigate" {
            if method != Method::POST {
                return method_not_allowed("Use POST");
            }
            let sid = match decode_session_id(segments[0]) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            let body = match read_json_body(req, state.policy.max_body_bytes, true).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            #[derive(Deserialize)]
            struct NavReq {
                action: String,
                #[serde(default)]
                url: Option<String>,
            }
            let parsed: NavReq = match serde_json::from_value(body) {
                Ok(p) => p,
                Err(e) => {
                    return owner_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_input",
                        format!("invalid navigate request: {e}"),
                        false,
                        None,
                    );
                }
            };
            let nav_action = match parsed.action.as_str() {
                "back" => NavigateAction::Back,
                "forward" => NavigateAction::Forward,
                "reload" => NavigateAction::Reload,
                "goto" => {
                    let Some(url) = parsed.url else {
                        return owner_error_response(
                            StatusCode::BAD_REQUEST,
                            "invalid_input",
                            "url is required when navigate action is \"goto\"",
                            false,
                            None,
                        );
                    };
                    if let Err(e) = validate_navigation_url(&url, true) {
                        return koi_error_response(&e);
                    }
                    NavigateAction::Goto { url }
                }
                other => {
                    return owner_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_input",
                        format!("unsupported navigate action '{other}'"),
                        false,
                        None,
                    );
                }
            };
            return match state.controller.navigate(&sid, nav_action).await {
                Ok(session) => json_response(StatusCode::OK, &json!({ "session": session })),
                Err(err) => koi_error_response(&err),
            };
        }

        // DELETE /sessions/:id
        if segments.len() == 1 {
            if method != Method::DELETE {
                return method_not_allowed("Use DELETE");
            }
            let sid = match decode_session_id(segments[0]) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            return match state
                .controller
                .close_session(&sid, Some("owner_closed"))
                .await
            {
                Ok(()) => {
                    state
                        .ws_hub
                        .broadcast_session_closed(&sid, Some("owner_closed"));
                    json_response(StatusCode::OK, &json!({ "sessionId": sid, "closed": true }))
                }
                Err(err) => koi_error_response(&err),
            };
        }
    }

    // 4. GET/POST /api/v1/owner/tokens
    if path == "/api/v1/owner/tokens" {
        if method == Method::GET {
            let tokens = state.policy.token_registry.list_tokens();
            return json_response(StatusCode::OK, &json!({ "tokens": tokens }));
        }
        if method == Method::POST {
            let body = match read_json_body(req, state.policy.max_body_bytes, true).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct CreateTokenReq {
                kind: OwnerTokenKind,
                #[serde(default)]
                label: Option<String>,
                #[serde(default)]
                scope: Option<AgentTokenScope>,
                #[serde(default)]
                ttl_sec: Option<u64>,
            }
            let parsed: CreateTokenReq = match serde_json::from_value(body) {
                Ok(p) => p,
                Err(e) => {
                    return owner_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_input",
                        format!("invalid token creation payload: {e}"),
                        false,
                        None,
                    );
                }
            };
            let issued = match parsed.kind {
                OwnerTokenKind::Owner => state
                    .policy
                    .token_registry
                    .issue_owner_token(parsed.label, parsed.ttl_sec),
                OwnerTokenKind::Agent => state.policy.token_registry.issue_agent_token(
                    parsed.label,
                    parsed.scope,
                    parsed.ttl_sec,
                ),
            };
            return match issued {
                Ok((raw_token, info)) => json_response(
                    StatusCode::CREATED,
                    &json!({ "token": &*raw_token, "info": info }),
                ),
                Err(err) => koi_error_response(&err),
            };
        }
        return method_not_allowed("Use GET or POST");
    }

    // 5. DELETE /api/v1/owner/tokens/:id
    if let Some(raw_id) = path.strip_prefix("/api/v1/owner/tokens/") {
        if !raw_id.contains('/') {
            if method != Method::DELETE {
                return method_not_allowed("Use DELETE");
            }
            let token_id = raw_id.trim();
            if token_id.is_empty() || token_id.len() > 128 {
                return owner_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_input",
                    "Invalid tokenId parameter",
                    false,
                    None,
                );
            }
            if !state.policy.token_registry.revoke_token(token_id) {
                return owner_error_response(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("Token \"{token_id}\" not found"),
                    false,
                    None,
                );
            }
            return json_response(
                StatusCode::OK,
                &json!({ "tokenId": token_id, "revoked": true }),
            );
        }
    }

    // 6. GET /api/v1/owner/activity?sessionId=&limit=200
    if path == "/api/v1/owner/activity" {
        if method != Method::GET {
            return method_not_allowed("Use GET");
        }
        let sid = match query_param(query.as_deref(), "sessionId") {
            Some(s) if !s.is_empty() => {
                if validate_session_id(&s).is_err() {
                    return owner_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_input",
                        "Invalid sessionId query parameter",
                        false,
                        None,
                    );
                }
                Some(s)
            }
            _ => None,
        };
        let limit = match query_param(query.as_deref(), "limit") {
            Some(raw) if !raw.is_empty() => {
                if !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return owner_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_input",
                        "limit query parameter must be an integer between 1 and 1000",
                        false,
                        None,
                    );
                }
                raw.parse::<usize>().unwrap_or(200).clamp(1, 1000)
            }
            _ => 200,
        };
        return match state
            .controller
            .recent_activity(sid.as_deref(), limit)
            .await
        {
            Ok(events) => json_response(StatusCode::OK, &json!({ "events": events })),
            Err(err) => koi_error_response(&err),
        };
    }

    // 7. POST /api/v1/owner/keeper/auto-pair & /clear -> `{ "status": <ConsumerPairStatus> }`
    if path == "/api/v1/owner/keeper/auto-pair" {
        if method != Method::POST {
            return method_not_allowed("Use POST");
        }
        return match state.keeper_bridge.auto_pair().await {
            Ok(status) => json_response(StatusCode::OK, &json!({ "status": status })),
            Err(err) => koi_error_response(&err),
        };
    }
    if path == "/api/v1/owner/keeper/clear" {
        if method != Method::POST {
            return method_not_allowed("Use POST");
        }
        return match state.keeper_bridge.clear().await {
            Ok(status) => json_response(StatusCode::OK, &json!({ "status": status })),
            Err(err) => koi_error_response(&err),
        };
    }

    // 8. Browser-only compatibility stubs: TLS pins/pending/decide & Adblock stats/policy
    if path == "/api/v1/owner/tls/pins" {
        if method == Method::GET {
            return json_response(StatusCode::OK, &json!({ "pins": [] }));
        }
        if method == Method::DELETE {
            let body = match read_json_body(req, state.policy.max_body_bytes, true).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct RevokePinReq {
                origin: String,
            }
            let parsed: RevokePinReq = match serde_json::from_value(body) {
                Ok(p) => p,
                Err(e) => {
                    return owner_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_input",
                        format!("invalid revoke TLS pin request: {e}"),
                        false,
                        None,
                    );
                }
            };
            let canon = match normalize_https_origin(&parsed.origin) {
                Ok(o) if o == parsed.origin => o,
                _ => {
                    return owner_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_input",
                        "origin must be a canonical https://host[:port] origin",
                        false,
                        None,
                    );
                }
            };
            return json_response(
                StatusCode::OK,
                &json!({ "origin": canon, "revoked": false }),
            );
        }
        return method_not_allowed("Use GET or DELETE");
    }

    if path == "/api/v1/owner/tls/pending" {
        if method != Method::GET {
            return method_not_allowed("Use GET");
        }
        return json_response(StatusCode::OK, &json!({ "pending": [] }));
    }

    if path == "/api/v1/owner/tls/decide" {
        if method != Method::POST {
            return method_not_allowed("Use POST");
        }
        let body = match read_json_body(req, state.policy.max_body_bytes, true).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TlsDecideReq {
            approval_id: String,
            #[allow(dead_code)]
            approved: bool,
            #[serde(default)]
            #[allow(dead_code)]
            scope: Option<String>,
            #[serde(default)]
            #[allow(dead_code)]
            ttl_days: Option<u32>,
        }
        let parsed: TlsDecideReq = match serde_json::from_value::<TlsDecideReq>(body) {
            Ok(p) if !p.approval_id.is_empty() => p,
            _ => {
                return owner_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_input",
                    "invalid TLS decision payload",
                    false,
                    None,
                );
            }
        };
        return owner_error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("TLS approval '{}' not found", parsed.approval_id),
            false,
            None,
        );
    }

    if path == "/api/v1/owner/adblock/stats" {
        if method != Method::GET {
            return method_not_allowed("Use GET");
        }
        return json_response(StatusCode::OK, &AdblockStats::disabled());
    }

    if path == "/api/v1/owner/adblock/policy" {
        if method != Method::POST {
            return method_not_allowed("Use POST");
        }
        let body = match read_json_body(req, state.policy.max_body_bytes, true).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct AdblockPolicyUpdateReq {
            #[serde(default)]
            #[allow(dead_code)]
            enabled: Option<bool>,
            #[serde(default)]
            bypass_domains: Option<Vec<String>>,
        }
        let parsed: AdblockPolicyUpdateReq = match serde_json::from_value(body) {
            Ok(p) => p,
            Err(e) => {
                return owner_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_input",
                    format!("invalid adblock policy update: {e}"),
                    false,
                    None,
                );
            }
        };
        if let Some(domains) = &parsed.bypass_domains {
            if domains.len() > 500 || !domains.iter().all(|d| is_valid_adblock_domain(d)) {
                return owner_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_input",
                    "bypassDomains contains an invalid domain or exceeds 500 entries",
                    false,
                    None,
                );
            }
        }
        return json_response(StatusCode::OK, &AdblockStats::disabled());
    }

    // All other routes (including Agent Plane `/mcp`, `/api/v1/tools/*`) return 404.
    owner_error_response(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("Unknown Owner Plane route: {path}"),
        false,
        None,
    )
}

async fn handle_create_session(body: Value, state: &ServerState) -> HttpResponse {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct OwnerCreateSessionBody {
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        viewport: Option<koi_core::Viewport>,
        #[serde(default)]
        owner_only: Option<bool>,
        #[serde(default)]
        share_with_agents: bool,
    }

    let parsed: OwnerCreateSessionBody = match serde_json::from_value(body) {
        Ok(p) => p,
        Err(e) => {
            return owner_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                format!("invalid session create request: {e}"),
                false,
                None,
            );
        }
    };

    if let Some(url) = &parsed.url {
        if let Err(e) = validate_navigation_url(url, true) {
            return koi_error_response(&e);
        }
    }
    if let Some(vp) = &parsed.viewport {
        if let Err(e) = vp.validate_fish_bounds() {
            return koi_error_response(&e);
        }
    }
    if parsed.share_with_agents && parsed.owner_only == Some(true) {
        return owner_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Cannot set both ownerOnly: true and shareWithAgents: true",
            false,
            None,
        );
    }

    // Match Fish default: Owner-created sessions default to `ownerOnly: true` unless shared.
    let owner_only = match (parsed.owner_only, parsed.share_with_agents) {
        (Some(explicit), _) => explicit,
        (None, true) => false,
        (None, false) => true,
    };
    let share_with_agents = !owner_only;

    let req = CreateSessionRequest {
        label: parsed.label,
        backend: None,
        profile: None,
        width: parsed.viewport.map(|v| v.width),
        height: parsed.viewport.map(|v| v.height),
        owner_only,
        share_with_agents,
        url: parsed.url,
    };

    match state.controller.create_session(req).await {
        Ok(session) => json_response(StatusCode::CREATED, &json!({ "session": session })),
        Err(err) => koi_error_response(&err),
    }
}

fn is_valid_adblock_domain(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 253 || raw.trim() != raw {
        return false;
    }
    if raw.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b'*' | b'/' | b'?' | b':' | b'@' | b'#' | b'\\' | b'[' | b']'
            )
    }) {
        return false;
    }
    let normalized = raw.strip_prefix('.').unwrap_or(raw);
    if normalized.is_empty() || normalized.starts_with('.') || normalized.ends_with('.') {
        return false;
    }
    normalized.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn decode_session_id(raw: &str) -> Result<String, HttpResponse> {
    let decoded = percent_decode(raw);
    if validate_session_id(&decoded).is_err() {
        return Err(owner_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Invalid sessionId parameter",
            false,
            None,
        ));
    }
    Ok(decoded)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let mut parts = pair.splitn(2, '=');
        let k = parts.next()?;
        if k == key {
            return Some(percent_decode(parts.next().unwrap_or("")));
        }
    }
    None
}

async fn read_json_body(
    req: Request<Incoming>,
    max_bytes: usize,
    require_content_type: bool,
) -> Result<Value, HttpResponse> {
    let has_body = req
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.trim().is_empty() && s.trim() != "0")
        || req.headers().contains_key(http::header::TRANSFER_ENCODING);

    if require_content_type || has_body {
        let is_json = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|ct| ct.split(';').next())
            .is_some_and(|mt| mt.trim().eq_ignore_ascii_case("application/json"));
        if !is_json {
            return Err(owner_error_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid_input",
                "Content-Type must be application/json",
                false,
                None,
            ));
        }
    }

    if let Some(cl_str) = req
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
    {
        if let Ok(cl) = cl_str.trim().parse::<usize>() {
            if cl > max_bytes {
                return Err(owner_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "invalid_input",
                    format!("Request body exceeds maximum size of {max_bytes} bytes"),
                    false,
                    None,
                ));
            }
        }
    }

    let collected = req.into_body().collect().await.map_err(|e| {
        owner_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            format!("Failed to read request body: {e}"),
            false,
            None,
        )
    })?;
    let bytes = collected.to_bytes();
    if bytes.len() > max_bytes {
        return Err(owner_error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_input",
            format!("Request body exceeds maximum size of {max_bytes} bytes"),
            false,
            None,
        ));
    }

    let trimmed = std::str::from_utf8(&bytes)
        .map_err(|_| {
            owner_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "Request body must be valid UTF-8 JSON",
                false,
                None,
            )
        })?
        .trim();

    if trimmed.is_empty() {
        if require_content_type {
            return Err(owner_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_input",
                "Request body is required",
                false,
                None,
            ));
        }
        return Ok(json!({}));
    }

    serde_json::from_str(trimmed).map_err(|_| {
        owner_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Request body is not valid JSON",
            false,
            None,
        )
    })
}

fn json_response<T: serde::Serialize>(status: StatusCode, payload: &T) -> HttpResponse {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(
            http::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .header(http::header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn owner_error_response(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    retryable: bool,
    details: Option<Value>,
) -> HttpResponse {
    owner_error_response_with_headers(status, code, message, retryable, details, &[])
}

fn owner_error_response_with_headers(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    retryable: bool,
    details: Option<Value>,
    extra_headers: &[(&str, &str)],
) -> HttpResponse {
    let envelope = ErrorEnvelope {
        ok: false,
        error: ErrorPayload {
            code: code.to_string(),
            message: message.into(),
            retryable,
            details,
        },
    };
    let mut resp = json_response(status, &envelope);
    for (k, v) in extra_headers {
        if let (Ok(name), Ok(val)) = (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp.headers_mut().insert(name, val);
        }
    }
    resp
}

fn rejection_response(rej: AuthRejection) -> HttpResponse {
    let mut resp = json_response(rej.status, &rej.envelope);
    if let Some(www) = rej.www_authenticate {
        if let Ok(val) = HeaderValue::from_str(&www) {
            resp.headers_mut()
                .insert(http::header::WWW_AUTHENTICATE, val);
        }
    }
    if let Some(retry) = rej.retry_after_secs {
        if let Ok(val) = HeaderValue::from_str(&retry.to_string()) {
            resp.headers_mut().insert(http::header::RETRY_AFTER, val);
        }
    }
    resp
}

fn koi_error_response(err: &KoiError) -> HttpResponse {
    let mut resp = json_response(err.http_status(), &err.to_owner_envelope());
    if let Some(retry) = err.retry_after_secs() {
        if let Ok(val) = HeaderValue::from_str(&retry.to_string()) {
            resp.headers_mut().insert(http::header::RETRY_AFTER, val);
        }
    }
    resp
}

fn method_not_allowed(msg: &str) -> HttpResponse {
    owner_error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "invalid_input",
        msg,
        false,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Mutex;

    use futures_util::{SinkExt, StreamExt};
    use koi_core::{
        ActivityEvent, AgentPointerAction, AgentPointerEvent, AttachPhoneRequest,
        ConsumerPairState, ConsumerPairStatus, FillSecretRequest, FillSecretResult, FrameData,
        FrameSource, HumanResolution, KeychainStorage, NeedsHumanReason, PhoneStatusDetail,
        PortalClient, PrivacyMaskSink, RedeemedSecret, RemoteInput, SessionState, SessionSummary,
        Viewport, ViewportScaler, OWNER_PROTOCOL_HEADER,
    };
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use tokio::net::TcpStream;
    use tokio::sync::broadcast;
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Message;
    use uuid::Uuid;

    use crate::binary_frame::decode_binary_frame;
    use crate::tls::{
        compute_cert_sha256, load_or_generate_node_cert, ring_crypto_provider, TlsBootstrapOptions,
    };

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("koi-owner-srv-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug)]
    struct PinnedVerifier(String);

    impl ServerCertVerifier for PinnedVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if compute_cert_sha256(end_entity.as_ref()) == self.0 {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General("pin mismatch".into()))
            }
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("no tls12".into()))
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &ring_crypto_provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            ring_crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    struct StubFrameSource {
        tx: broadcast::Sender<FrameData>,
    }
    impl StubFrameSource {
        fn new() -> Self {
            let (tx, _) = broadcast::channel(32);
            Self { tx }
        }
    }
    #[async_trait]
    impl FrameSource for StubFrameSource {
        fn subscribe(&self) -> broadcast::Receiver<FrameData> {
            self.tx.subscribe()
        }
        async fn latest_frame(&self) -> Option<FrameData> {
            None
        }
        async fn capture_now(&self) -> KoiResult<FrameData> {
            Err(KoiError::NotImplemented("stub".into()))
        }
        async fn dimensions(&self) -> (u32, u32) {
            (720, 1280)
        }
        async fn set_target_fps(&self, _: u32) -> KoiResult<()> {
            Ok(())
        }
        async fn stop(&self) -> KoiResult<()> {
            Ok(())
        }
    }

    struct MockKeeper {
        status: Mutex<ConsumerPairStatus>,
    }
    impl MockKeeper {
        fn new() -> Self {
            Self {
                status: Mutex::new(ConsumerPairStatus::unpaired(
                    Some("koi".into()),
                    Some("/run/user/1000/keeper/consumer.sock".into()),
                )),
            }
        }
    }
    #[async_trait]
    impl KeeperBridge for MockKeeper {
        async fn auto_pair(&self) -> KoiResult<ConsumerPairStatus> {
            let mut st = self.status.lock().unwrap();
            st.state = ConsumerPairState::PairedRam;
            st.keychain_storage = KeychainStorage::RamOnly;
            st.keeper_version = Some("0.5.0".into());
            Ok(st.clone())
        }
        async fn pair_status(&self) -> ConsumerPairStatus {
            self.status.lock().unwrap().clone()
        }
        async fn clear(&self) -> KoiResult<ConsumerPairStatus> {
            let mut st = self.status.lock().unwrap();
            st.state = ConsumerPairState::Unpaired;
            st.keeper_version = None;
            Ok(st.clone())
        }
        async fn ping(&self) -> KoiResult<String> {
            Ok("0.5.0".into())
        }
        async fn redeem_secret_ref(&self, _: &str, _: &str) -> KoiResult<RedeemedSecret> {
            Err(KoiError::NotImplemented("mock".into()))
        }
    }

    struct TestController {
        sessions: Mutex<HashMap<String, SessionSummary>>,
        frame_source: Arc<StubFrameSource>,
        scaler: ViewportScaler,
        inputs: Mutex<Vec<RemoteInput>>,
    }
    impl TestController {
        fn new() -> Self {
            let scaler = ViewportScaler::from_native(720, 1280).unwrap();
            let s1 = SessionSummary::new_phone(
                "phone_0123456789abcdef".into(),
                Some("Redroid 1".into()),
                false,
                Some(scaler.stream_viewport()),
            );
            let mut map = HashMap::new();
            map.insert(s1.session_id.clone(), s1);
            Self {
                sessions: Mutex::new(map),
                frame_source: Arc::new(StubFrameSource::new()),
                scaler,
                inputs: Mutex::new(Vec::new()),
            }
        }

        fn set_state(&self, sid: &str, state: SessionState) {
            if let Some(s) = self.sessions.lock().unwrap().get_mut(sid) {
                s.state = state;
            }
        }
    }

    #[async_trait]
    impl SessionController for TestController {
        async fn list_sessions(
            &self,
            include_closed: bool,
            include_owner_only: bool,
        ) -> KoiResult<Vec<SessionSummary>> {
            Ok(self
                .sessions
                .lock()
                .unwrap()
                .values()
                .filter(|s| {
                    (include_closed || s.state != SessionState::Closed)
                        && (include_owner_only || !s.owner_only)
                })
                .cloned()
                .collect())
        }
        async fn get_session(&self, sid: &str) -> KoiResult<SessionSummary> {
            self.sessions
                .lock()
                .unwrap()
                .get(sid)
                .cloned()
                .ok_or_else(|| KoiError::SessionNotFound(sid.to_string()))
        }
        async fn get_status(&self, _: &str) -> KoiResult<PhoneStatusDetail> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn create_session(&self, req: CreateSessionRequest) -> KoiResult<SessionSummary> {
            let sid = koi_core::generate_session_id();
            let s = SessionSummary::new_phone(
                sid.clone(),
                req.label,
                req.owner_only,
                Some(self.scaler.stream_viewport()),
            );
            self.sessions.lock().unwrap().insert(sid, s.clone());
            Ok(s)
        }
        async fn start_session(&self, sid: &str) -> KoiResult<SessionSummary> {
            self.get_session(sid).await
        }
        async fn stop_session(&self, sid: &str) -> KoiResult<SessionSummary> {
            self.get_session(sid).await
        }
        async fn close_session(&self, sid: &str, _: Option<&str>) -> KoiResult<()> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(sid)
                .ok_or_else(|| KoiError::SessionNotFound(sid.to_string()))?;
            s.state = SessionState::Closed;
            Ok(())
        }
        async fn attach_phone(&self, _: AttachPhoneRequest) -> KoiResult<SessionSummary> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn pause_session(
            &self,
            sid: &str,
            reason: Option<&str>,
        ) -> KoiResult<SessionSummary> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(sid)
                .ok_or_else(|| KoiError::SessionNotFound(sid.to_string()))?;
            s.state = SessionState::Paused;
            s.pause_reason = reason.map(ToString::to_string);
            s.control_epoch += 1;
            Ok(s.clone())
        }
        async fn resume_session(&self, sid: &str) -> KoiResult<SessionSummary> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(sid)
                .ok_or_else(|| KoiError::SessionNotFound(sid.to_string()))?;
            s.state = SessionState::Idle;
            s.pause_reason = None;
            s.control_epoch += 1;
            Ok(s.clone())
        }
        async fn navigate(&self, sid: &str, action: NavigateAction) -> KoiResult<SessionSummary> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(sid)
                .ok_or_else(|| KoiError::SessionNotFound(sid.to_string()))?;
            if let NavigateAction::Goto { url } = action {
                if url == "about:blank" {
                    s.set_foreground(None, None);
                } else {
                    s.url = url;
                }
            }
            Ok(s.clone())
        }
        async fn enter_human_control(&self, sid: &str) -> KoiResult<(SessionSummary, Viewport)> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(sid)
                .ok_or_else(|| KoiError::SessionNotFound(sid.to_string()))?;
            if s.state == SessionState::KeeperFill {
                return Err(KoiError::KeeperFillActive("keeper fill active".into()));
            }
            s.state = SessionState::HumanControl;
            s.control_epoch += 1;
            Ok((s.clone(), self.scaler.stream_viewport()))
        }
        async fn release_human_control(
            &self,
            sid: &str,
            _: Option<String>,
            pause: bool,
        ) -> KoiResult<SessionSummary> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(sid)
                .ok_or_else(|| KoiError::SessionNotFound(sid.to_string()))?;
            s.state = if pause {
                SessionState::Paused
            } else {
                SessionState::Idle
            };
            s.control_epoch += 1;
            Ok(s.clone())
        }
        async fn dispatch_remote_input(&self, _: &str, input: RemoteInput) -> KoiResult<()> {
            self.inputs.lock().unwrap().push(input);
            Ok(())
        }
        async fn request_human(
            &self,
            _: &str,
            _: NeedsHumanReason,
            _: String,
            _: u64,
        ) -> KoiResult<HumanResolution> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn get_portal(&self, _: &str) -> KoiResult<Arc<dyn PortalClient>> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn get_frame_source(&self, _: &str) -> KoiResult<Arc<dyn FrameSource>> {
            Ok(Arc::clone(&self.frame_source) as Arc<dyn FrameSource>)
        }
        async fn get_viewport_scaler(&self, _: &str) -> KoiResult<ViewportScaler> {
            Ok(self.scaler)
        }
        async fn get_adb_serial(&self, _: &str) -> KoiResult<String> {
            Ok("emulator-5554".into())
        }
        async fn fill_secret(&self, _: FillSecretRequest) -> KoiResult<FillSecretResult> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn push_media(&self, _: &str, _: &Path) -> KoiResult<String> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn bump_ui_epoch(&self, sid: &str) -> KoiResult<u64> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(sid)
                .ok_or_else(|| KoiError::SessionNotFound(sid.to_string()))?;
            s.aria_epoch += 1;
            Ok(s.aria_epoch)
        }
        async fn recent_activity(
            &self,
            _: Option<&str>,
            _: usize,
        ) -> KoiResult<Vec<ActivityEvent>> {
            Ok(Vec::new())
        }
        async fn active_session_count(&self) -> usize {
            self.sessions.lock().unwrap().len()
        }
    }

    fn tls_connector_for(sha256: &str) -> TlsConnector {
        let client_cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedVerifier(sha256.to_string())))
                .with_no_client_auth();
        TlsConnector::from(Arc::new(client_cfg))
    }

    async fn https_request(
        addr: SocketAddr,
        sha256: &str,
        req: Request<Full<Bytes>>,
    ) -> (StatusCode, HeaderMap, Value) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = tls_connector_for(sha256)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
        (status, headers, val)
    }

    async fn start_test_server() -> (
        TempDirGuard,
        OwnerPlaneServer,
        Arc<TestController>,
        String,
        String,
    ) {
        let tmp = TempDirGuard::new();
        let cfg = KoiConfig {
            owner_host: "127.0.0.1".into(),
            owner_port: 0,
            ..KoiConfig::default()
        };

        let tls_mat =
            load_or_generate_node_cert(&TlsBootstrapOptions::for_data_dir(&cfg.node_id, &tmp.0))
                .unwrap();
        let reg = Arc::new(TokenRegistry::new());
        let (owner_tok, _) = reg.issue_owner_token(Some("owner".into()), None).unwrap();
        let (agent_tok, _) = reg
            .issue_agent_token(Some("agent".into()), None, None)
            .unwrap();
        let ctrl = Arc::new(TestController::new());
        let keeper = Arc::new(MockKeeper::new());

        let mut srv_cfg = OwnerServerConfig::new(
            cfg,
            tls_mat,
            reg,
            Arc::clone(&ctrl) as Arc<dyn SessionController>,
            keeper,
        );
        srv_cfg.grace_duration = Duration::from_millis(80);
        srv_cfg.metrics_interval = Duration::from_secs(60);

        let srv = OwnerPlaneServer::bind_and_start(srv_cfg).await.unwrap();
        (tmp, srv, ctrl, owner_tok.to_string(), agent_tok.to_string())
    }

    #[tokio::test]
    async fn rest_endpoints_security_guards_and_15_field_node_info() {
        let (_tmp, srv, _ctrl, owner_tok, agent_tok) = start_test_server().await;
        let addr = srv.local_addr();
        let sha = srv.cert_sha256().to_string();

        // 1. GET /api/v1/owner/info -> all 15 OwnerNodeInfo fields, omits tabs.v1, includes pointer.v1
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/info")
            .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (status, _, info) = https_request(addr, &sha, req).await;
        assert_eq!(status, StatusCode::OK);
        let obj = info.as_object().unwrap();
        for field in [
            "nodeId",
            "nodeName",
            "fishVersion",
            "protocolMajor",
            "protocolMinor",
            "capabilities",
            "hostname",
            "platform",
            "arch",
            "keeperStatus",
            "trustedLanCidrs",
            "adblock",
            "uptimeSec",
            "activeSessions",
            "maxSessions",
        ] {
            assert!(
                obj.contains_key(field),
                "missing OwnerNodeInfo field '{field}'"
            );
        }
        let caps: Vec<&str> = obj["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(!caps.contains(&"tabs.v1"), "must OMIT tabs.v1");
        assert!(caps.contains(&"pointer.v1"), "must INCLUDE pointer.v1");

        // 2. Missing X-Fish-Protocol -> 426
        let req_no_proto = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/info")
            .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st426, _, body426) = https_request(addr, &sha, req_no_proto).await;
        assert_eq!(st426, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(body426["error"]["code"], "protocol_version_mismatch");

        // 3. Cross-plane ftk_ token -> 401
        let req_ftk = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/info")
            .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {agent_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st401, _, _) = https_request(addr, &sha, req_ftk).await;
        assert_eq!(st401, StatusCode::UNAUTHORIZED);

        // 4. Keeper auto-pair & clear return `{ "status": <ConsumerPairStatus> }`
        let req_pair = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/owner/keeper/auto-pair")
            .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st_pair, _, body_pair) = https_request(addr, &sha, req_pair).await;
        assert_eq!(st_pair, StatusCode::OK);
        assert_eq!(body_pair["status"]["state"], "paired_ram");

        // 5. Browser-only stubs: tabs -> 501, tls/decide -> 404, adblock/policy -> strict validation
        let req_tabs = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/sessions/phone_0123456789abcdef/tabs")
            .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st501, _, body501) = https_request(addr, &sha, req_tabs).await;
        assert_eq!(st501, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(body501["error"]["code"], "internal_error");

        let req_decide = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/owner/tls/decide")
            .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::from(
                r#"{"approvalId":"appr_1","approved":true}"#,
            )))
            .unwrap();
        let (st404, _, _) = https_request(addr, &sha, req_decide).await;
        assert_eq!(st404, StatusCode::NOT_FOUND);

        let req_adblock_bad = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/owner/adblock/policy")
            .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::from(
                r#"{"enabled":false,"customListUrl":"https://evil.example/list.txt"}"#,
            )))
            .unwrap();
        let (st400, _, _) = https_request(addr, &sha, req_adblock_bad).await;
        assert_eq!(st400, StatusCode::BAD_REQUEST);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn wss_subprotocol_welcome_credit_windows_privacy_mask_and_takeover_flow() {
        let (_tmp, srv, ctrl, owner_tok, _) = start_test_server().await;
        let addr = srv.local_addr();
        let sha = srv.cert_sha256().to_string();
        let hub = srv.ws_hub();

        // 1. Wrong Sec-WebSocket-Protocol -> 426 Upgrade Required!
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = tls_connector_for(&sha)
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut req = format!("wss://127.0.0.1:{}/ws/v1/owner", addr.port())
                .into_client_request()
                .unwrap();
            req.headers_mut().insert(
                http::header::AUTHORIZATION,
                format!("Bearer {owner_tok}").parse().unwrap(),
            );
            req.headers_mut()
                .insert("sec-websocket-protocol", "wrong.v1".parse().unwrap());
            let err = tokio_tungstenite::client_async(req, tls).await.unwrap_err();
            match err {
                tokio_tungstenite::tungstenite::Error::Http(resp) => {
                    assert_eq!(resp.status(), StatusCode::UPGRADE_REQUIRED);
                }
                other => panic!("expected HTTP 426 rejection, got {other:?}"),
            }
        }

        // 2. Valid WSS connection with `fish-owner.v1`
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = tls_connector_for(&sha)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let mut req = format!("wss://127.0.0.1:{}/ws/v1/owner", addr.port())
            .into_client_request()
            .unwrap();
        req.headers_mut().insert(
            http::header::AUTHORIZATION,
            format!("Bearer {owner_tok}").parse().unwrap(),
        );
        req.headers_mut().insert(
            "sec-websocket-protocol",
            OWNER_WS_SUBPROTOCOL.parse().unwrap(),
        );

        let (mut ws, resp) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        assert_eq!(
            resp.headers()
                .get("sec-websocket-protocol")
                .and_then(|v| v.to_str().ok()),
            Some(OWNER_WS_SUBPROTOCOL)
        );

        // Send hello
        ws.send(Message::Text(
            json!({
                "type": "hello",
                "clientId": "fishtank-test-01",
                "clientName": "Fishtank",
                "clientVersion": "0.4.2",
                "protocolMajor": 1,
                "protocolMinor": 2
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        let welcome_txt = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected welcome text, got {other:?}"),
        };
        let welcome: Value = serde_json::from_str(&welcome_txt).unwrap();
        assert_eq!(welcome["type"], "welcome");
        assert_eq!(welcome["protocolMajor"], 1);
        assert_eq!(welcome["protocolMinor"], 2);
        let caps: Vec<&str> = welcome["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(!caps.contains(&"tabs.v1"));
        assert!(caps.contains(&"pointer.v1"));
        assert_eq!(welcome["nodeInfo"].as_object().unwrap().len(), 15);
        assert_eq!(welcome["pendingTls"].as_array().unwrap().len(), 0);
        assert_eq!(welcome["tlsPins"].as_array().unwrap().len(), 0);

        // 3. Subscribe at `thumb` tier (credit window = 1)
        let sid = "phone_0123456789abcdef";
        ws.send(Message::Text(
            json!({
                "type": "stream.subscribe",
                "subscriptions": { sid: "thumb" }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        // Give server a moment to process subscribe
        tokio::time::sleep(Duration::from_millis(30)).await;

        let jpeg_frame = FrameData {
            jpeg: Bytes::from_static(&[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9]),
            width: 720,
            height: 1280,
            timestamp_ms: 1_734_480_000_000.0,
        };

        // Deliver 2 non-immediate frames -> credit window of 1 means ONLY frame 1 is sent!
        hub.deliver_frame(sid, &jpeg_frame, false);
        hub.deliver_frame(sid, &jpeg_frame, false);

        let bin1 = match tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Binary(b) => b,
            other => panic!("expected binary frame 1, got {other:?}"),
        };
        let dec1 = decode_binary_frame(&bin1).unwrap();
        assert_eq!(dec1.session_id, sid);
        assert_eq!(dec1.seq, 1);

        // Confirm second frame was paced (not delivered yet before stream.ack)
        assert!(
            tokio::time::timeout(Duration::from_millis(60), ws.next())
                .await
                .is_err(),
            "credit window=1 must pace second frame until stream.ack"
        );

        // Ack seq 1 -> now frame 3 delivers cleanly with seq 2!
        ws.send(Message::Text(
            json!({
                "type": "stream.ack",
                "sessionId": sid,
                "seq": 1
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        hub.deliver_frame(sid, &jpeg_frame, false);

        let bin2 = match tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Binary(b) => b,
            other => panic!("expected binary frame 2 after ack, got {other:?}"),
        };
        let dec2 = decode_binary_frame(&bin2).unwrap();
        assert_eq!(dec2.seq, 2);

        // 4. Emit agent.pointer -> delivered with tabId: "tab_main"
        let ptr = AgentPointerEvent::new_clamped(
            sid,
            AgentPointerAction::Click,
            360.0,
            640.0,
            Viewport {
                width: 720,
                height: 1280,
            },
            None,
            1_734_480_005_000.0,
        )
        .unwrap();
        hub.emit_agent_pointer(ptr).await;
        let ptr_txt = match tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(t) => t,
            other => panic!("expected agent.pointer text, got {other:?}"),
        };
        let ptr_val: Value = serde_json::from_str(&ptr_txt).unwrap();
        assert_eq!(ptr_val["type"], "agent.pointer");
        assert_eq!(ptr_val["tabId"], "tab_main");

        // 5. PrivacyMaskSink suppresses frames & rejects takeover.acquire during keeper_fill (including force:true)
        ctrl.set_state(sid, SessionState::KeeperFill);
        hub.set_privacy_mask(sid, true, Some("keeper_fill")).await;
        let mask_txt = match tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(t) => t,
            other => panic!("expected privacy.mask text, got {other:?}"),
        };
        let mask_val: Value = serde_json::from_str(&mask_txt).unwrap();
        assert_eq!(mask_val["type"], "privacy.mask");
        assert_eq!(mask_val["active"], true);

        // Try takeover.acquire with force: true during keeper_fill -> error code keeper_fill_active
        ws.send(Message::Text(
            json!({
                "type": "takeover.acquire",
                "sessionId": sid,
                "takeoverId": "0123456789abcdef0123456789abcdef",
                "force": true
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        let err_txt = match tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(t) => t,
            other => panic!("expected error text, got {other:?}"),
        };
        let err_val: Value = serde_json::from_str(&err_txt).unwrap();
        assert_eq!(err_val["type"], "error");
        assert_eq!(err_val["code"], "keeper_fill_active");

        srv.shutdown().await;
    }

    #[test]
    fn fishtank_nodes_snippet_matches_strict_schema() {
        let abs_path = if cfg!(windows) {
            Path::new(r"C:\ProgramData\koi\owner-token")
        } else {
            Path::new("/opt/koi/owner-token")
        };
        let sha = "a".repeat(64);
        let rendered = format_fishtank_nodes_snippet(
            "koi-node-01",
            "Koi Android Node",
            "https://127.0.0.1:17423/",
            &sha,
            abs_path,
        )
        .unwrap();
        let v: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(v["nodeId"], "koi-node-01");
        assert_eq!(v["name"], "Koi Android Node");
        assert_eq!(v["url"], "https://127.0.0.1:17423"); // trailing slash stripped!
        assert_eq!(v["tls"]["mode"], "pinned_sha256");
        assert_eq!(v["tls"]["leafSha256"], sha);
        assert_eq!(v["auth"]["mode"], "token_file");
        assert_eq!(v["auth"]["tokenFilePath"], abs_path.to_str().unwrap());

        // Relative path must be rejected (Fishtank does not expand `~`).
        assert!(format_fishtank_nodes_snippet(
            "koi-node-01",
            "Koi Android Node",
            "https://127.0.0.1:17423",
            &sha,
            Path::new("~/.koi/owner-token"),
        )
        .is_err());
    }

    #[tokio::test]
    async fn live_rest_origin_sec_fetch_host_query_rate_limit_tokens_and_sessions() {
        let (_tmp, srv, _ctrl, owner_tok, _) = start_test_server().await;
        let addr = srv.local_addr();
        let sha = srv.cert_sha256().to_string();
        let host = format!("127.0.0.1:{}", addr.port());

        // Origin -> 403
        let req_origin = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/info")
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::ORIGIN, "https://evil.example")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            https_request(addr, &sha, req_origin).await.0,
            StatusCode::FORBIDDEN
        );

        // Sec-Fetch-Site -> 403
        let req_sfs = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/info")
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header("sec-fetch-site", "cross-site")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            https_request(addr, &sha, req_sfs).await.0,
            StatusCode::FORBIDDEN
        );

        // Bad Host -> 403
        let req_bad_host = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/info")
            .header(http::header::HOST, "attacker.example:17423")
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            https_request(addr, &sha, req_bad_host).await.0,
            StatusCode::FORBIDDEN
        );

        // ?token= -> 401
        let req_qtok = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/info?token=secret")
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            https_request(addr, &sha, req_qtok).await.0,
            StatusCode::UNAUTHORIZED
        );

        // Token CRUD: create agent token, list, revoke
        let req_create_tok = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/owner/tokens")
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::from(
                r#"{"kind":"agent","label":"ci-agent","scope":{"allowKeeperFill":true,"allowLanTargets":false,"allowFileUpload":false}}"#,
            )))
            .unwrap();
        let (st_tok, _, body_tok) = https_request(addr, &sha, req_create_tok).await;
        assert_eq!(st_tok, StatusCode::CREATED);
        assert!(body_tok["token"].as_str().unwrap().starts_with("ftk_"));
        let tid = body_tok["info"]["tokenId"].as_str().unwrap().to_string();

        let req_revoke = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/owner/tokens/{tid}"))
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st_rev, _, body_rev) = https_request(addr, &sha, req_revoke).await;
        assert_eq!(st_rev, StatusCode::OK);
        assert_eq!(body_rev["revoked"], true);

        // Session lifecycle: create -> pause -> resume -> navigate -> delete
        let req_create_sess = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/owner/sessions")
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::from(
                r#"{"label":"Phone 2","shareWithAgents":true}"#,
            )))
            .unwrap();
        let (st_cs, _, body_cs) = https_request(addr, &sha, req_create_sess).await;
        assert_eq!(st_cs, StatusCode::CREATED);
        assert_eq!(body_cs["session"]["ownerOnly"], false);
        let sid = body_cs["session"]["sessionId"]
            .as_str()
            .unwrap()
            .to_string();

        let req_pause = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/owner/sessions/{sid}/pause"))
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st_p, _, body_p) = https_request(addr, &sha, req_pause).await;
        assert_eq!(st_p, StatusCode::OK);
        assert_eq!(body_p["session"]["state"], "paused");

        let req_resume = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/owner/sessions/{sid}/resume"))
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st_r, _, body_r) = https_request(addr, &sha, req_resume).await;
        assert_eq!(st_r, StatusCode::OK);
        assert_eq!(body_r["session"]["state"], "idle");

        let req_del = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/owner/sessions/{sid}"))
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st_d, _, body_d) = https_request(addr, &sha, req_del).await;
        assert_eq!(st_d, StatusCode::OK);
        assert_eq!(body_d["closed"], true);

        // Rate limit: 10 bad auth attempts -> 11th returns 429 + Retry-After!
        for _ in 0..10 {
            let req_bad = Request::builder()
                .method(Method::GET)
                .uri("/api/v1/owner/info")
                .header(http::header::HOST, &host)
                .header(OWNER_PROTOCOL_HEADER, "1")
                .header(
                    http::header::AUTHORIZATION,
                    "Bearer fown_0000000000000000000000000000000000000000000000000000000000000000",
                )
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(
                https_request(addr, &sha, req_bad).await.0,
                StatusCode::UNAUTHORIZED
            );
        }
        let req_limited = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/owner/info")
            .header(http::header::HOST, &host)
            .header(OWNER_PROTOCOL_HEADER, "1")
            .header(http::header::AUTHORIZATION, format!("Bearer {owner_tok}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (st429, headers429, body429) = https_request(addr, &sha, req_limited).await;
        assert_eq!(st429, StatusCode::TOO_MANY_REQUESTS);
        assert!(headers429.contains_key(http::header::RETRY_AFTER));
        assert_eq!(body429["error"]["code"], "rate_limited");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn live_wss_hello_timeout_4008_wrong_major_4002_and_cached_frame_on_subscribe() {
        let tmp = TempDirGuard::new();
        let cfg = KoiConfig {
            owner_host: "127.0.0.1".into(),
            owner_port: 0,
            ..KoiConfig::default()
        };
        let tls_mat =
            load_or_generate_node_cert(&TlsBootstrapOptions::for_data_dir(&cfg.node_id, &tmp.0))
                .unwrap();
        let reg = Arc::new(TokenRegistry::new());
        let (owner_tok, _) = reg.issue_owner_token(Some("owner".into()), None).unwrap();
        let ctrl = Arc::new(TestController::new());
        let keeper = Arc::new(MockKeeper::new());
        let mut srv_cfg = OwnerServerConfig::new(
            cfg,
            tls_mat,
            reg,
            Arc::clone(&ctrl) as Arc<dyn SessionController>,
            keeper,
        );
        srv_cfg.hello_timeout = Duration::from_millis(80);
        srv_cfg.metrics_interval = Duration::from_secs(60);
        let srv = OwnerPlaneServer::bind_and_start(srv_cfg).await.unwrap();
        let addr = srv.local_addr();
        let sha = srv.cert_sha256().to_string();

        // 1. Hello timeout -> server closes with code 4008
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = tls_connector_for(&sha)
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut req = format!("wss://127.0.0.1:{}/ws/v1/owner", addr.port())
                .into_client_request()
                .unwrap();
            req.headers_mut().insert(
                http::header::AUTHORIZATION,
                format!("Bearer {}", *owner_tok).parse().unwrap(),
            );
            req.headers_mut().insert(
                "sec-websocket-protocol",
                OWNER_WS_SUBPROTOCOL.parse().unwrap(),
            );
            let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            match msg {
                Message::Close(Some(cf)) => assert_eq!(u16::from(cf.code), 4008),
                other => panic!("expected close 4008, got {other:?}"),
            }
        }

        // 2. Wrong protocolMajor (2) -> server closes with code 4002
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = tls_connector_for(&sha)
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut req = format!("wss://127.0.0.1:{}/ws/v1/owner", addr.port())
                .into_client_request()
                .unwrap();
            req.headers_mut().insert(
                http::header::AUTHORIZATION,
                format!("Bearer {}", *owner_tok).parse().unwrap(),
            );
            req.headers_mut().insert(
                "sec-websocket-protocol",
                OWNER_WS_SUBPROTOCOL.parse().unwrap(),
            );
            let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
            ws.send(Message::Text(
                json!({
                    "type": "hello",
                    "clientId": "bad-major",
                    "clientName": "Old",
                    "clientVersion": "0.1.0",
                    "protocolMajor": 2,
                    "protocolMinor": 0
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            match msg {
                Message::Close(Some(cf)) => assert_eq!(u16::from(cf.code), 4002),
                other => panic!("expected close 4002, got {other:?}"),
            }
        }

        // 3. Cached frame delivered immediately on subscribe (with immediateCapture bit0 set!)
        let sid = "phone_0123456789abcdef";
        srv.ws_hub().deliver_frame(
            sid,
            &FrameData {
                jpeg: Bytes::from_static(&[0xff, 0xd8, 0xff, 0xd9]),
                width: 720,
                height: 1280,
                timestamp_ms: 42_000.0,
            },
            false,
        );
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = tls_connector_for(&sha)
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut req = format!("wss://127.0.0.1:{}/ws/v1/owner", addr.port())
                .into_client_request()
                .unwrap();
            req.headers_mut().insert(
                http::header::AUTHORIZATION,
                format!("Bearer {}", *owner_tok).parse().unwrap(),
            );
            req.headers_mut().insert(
                "sec-websocket-protocol",
                OWNER_WS_SUBPROTOCOL.parse().unwrap(),
            );
            let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
            ws.send(Message::Text(
                json!({
                    "type": "hello",
                    "clientId": "cache-reader",
                    "clientName": "Fishtank",
                    "clientVersion": "0.4.2",
                    "protocolMajor": 1,
                    "protocolMinor": 2
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let _welcome = ws.next().await.unwrap().unwrap();
            ws.send(Message::Text(
                json!({
                    "type": "stream.subscribe",
                    "subscriptions": { sid: "watch" }
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let cached_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            match cached_msg {
                Message::Binary(b) => {
                    let dec = decode_binary_frame(&b).unwrap();
                    assert_eq!(dec.session_id, sid);
                    assert!(dec.immediate_capture);
                    assert_eq!(dec.timestamp_ms, 42_000.0);
                }
                other => panic!("expected immediate cached binary frame, got {other:?}"),
            }
        }

        srv.shutdown().await;
    }
}

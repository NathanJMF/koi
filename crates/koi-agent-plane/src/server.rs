//! Loopback-only Agent Plane HTTP server (`127.0.0.1:17422`).
//!
//! Serves ONLY Agent Plane routes:
//! - `GET /health` & `GET /api/v1/health`
//! - `GET /api/v1/sessions`
//! - `POST /api/v1/tools/{toolName}`
//! - `POST /mcp`
//!
//! Security invariants:
//! - Refuses to start on any non-loopback bind address.
//! - Rejects `Origin`, `Sec-Fetch-Site`, disallowed `Host`, and query-string tokens.
//! - Enforces constant-time `ftk_<64-hex>` Bearer auth (strictly rejecting `fown_` tokens)
//!   with per-IP sliding-window rate limiting (`429` + `Retry-After`).
//! - Scrubs every error message through `koi_core::Redactor` so no token or `kpref_` ever leaks.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, Extensions, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use koi_core::{
    is_loopback_host, ErrorEnvelope, ErrorPayload, KoiError, KoiResult, OriginMapper,
    PrivacyMaskSink, Redactor, SessionController,
};

use crate::auth::{AgentTokenStore, AuthRateLimiter, AuthenticatedAgent};
use crate::mcp::{McpHandler, MCP_SERVER_VERSION};
use crate::tools::ToolRouter;

/// Default loopback host for Agent Plane.
pub const DEFAULT_AGENT_PLANE_HOST: &str = "127.0.0.1";
/// Default loopback port for Agent Plane (coexists beside Fish `:17420`).
pub const DEFAULT_AGENT_PLANE_PORT: u16 = 17422;
/// Default maximum HTTP request body size (2 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

const FORBIDDEN_QUERY_TOKEN_KEYS: &[&str] = &[
    "token",
    "access_token",
    "bearer",
    "auth",
    "owner_token",
    "api_key",
];

/// Configuration for [`AgentPlaneServer`].
#[derive(Debug, Clone)]
pub struct AgentPlaneConfig {
    pub host: String,
    pub port: u16,
    pub max_body_bytes: usize,
}

impl Default for AgentPlaneConfig {
    fn default() -> Self {
        Self {
            host: DEFAULT_AGENT_PLANE_HOST.to_string(),
            port: DEFAULT_AGENT_PLANE_PORT,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

impl AgentPlaneConfig {
    /// Validates that the configured bind address is strictly loopback.
    pub fn validate(&self) -> KoiResult<SocketAddr> {
        if !is_loopback_host(&self.host) {
            return Err(KoiError::InvalidInput(format!(
                "Agent Plane refuses to bind non-loopback host '{}': only 127.0.0.1 or ::1 allowed",
                self.host
            )));
        }
        let ip: IpAddr = self.host.parse().map_err(|_| {
            KoiError::InvalidInput(format!("invalid Agent Plane IP address '{}'", self.host))
        })?;
        Ok(SocketAddr::new(ip, self.port))
    }
}

/// Shared state held by all Agent Plane Axum handlers.
pub struct AgentPlaneState {
    pub token_store: Arc<AgentTokenStore>,
    pub tool_router: Arc<ToolRouter>,
    pub mcp_handler: Arc<McpHandler>,
    pub redactor: Arc<Redactor>,
    pub rate_limiter: Arc<AuthRateLimiter>,
    pub max_body_bytes: usize,
}

impl AgentPlaneState {
    /// Constructs a new [`AgentPlaneState`] from a [`SessionController`] and [`AgentTokenStore`].
    pub fn new(
        controller: Arc<dyn SessionController>,
        token_store: Arc<AgentTokenStore>,
        origin_mapper: Arc<OriginMapper>,
        redactor: Arc<Redactor>,
    ) -> Self {
        let tool_router = Arc::new(ToolRouter::new(
            controller,
            Arc::clone(&token_store),
            origin_mapper,
            Arc::clone(&redactor),
        ));
        let mcp_handler = Arc::new(McpHandler::new(Arc::clone(&tool_router)));
        Self {
            token_store,
            tool_router,
            mcp_handler,
            redactor,
            rate_limiter: Arc::new(AuthRateLimiter::default()),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    /// Attaches an optional [`PrivacyMaskSink`] for live `agent.pointer` emissions.
    pub fn with_privacy_sink(
        controller: Arc<dyn SessionController>,
        token_store: Arc<AgentTokenStore>,
        origin_mapper: Arc<OriginMapper>,
        redactor: Arc<Redactor>,
        privacy_sink: Arc<dyn PrivacyMaskSink>,
    ) -> Self {
        let tool_router = Arc::new(
            ToolRouter::new(
                controller,
                Arc::clone(&token_store),
                origin_mapper,
                Arc::clone(&redactor),
            )
            .with_privacy_sink(privacy_sink),
        );
        let mcp_handler = Arc::new(McpHandler::new(Arc::clone(&tool_router)));
        Self {
            token_store,
            tool_router,
            mcp_handler,
            redactor,
            rate_limiter: Arc::new(AuthRateLimiter::default()),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// Bound loopback-only Agent Plane HTTP server.
pub struct AgentPlaneServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    router: Router,
}

impl AgentPlaneServer {
    /// Validates loopback-only bind config and binds a TCP listener.
    pub async fn bind(config: AgentPlaneConfig, state: Arc<AgentPlaneState>) -> KoiResult<Self> {
        let addr = config.validate()?;
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            KoiError::InternalError(format!("failed to bind Agent Plane on {addr}: {e}"))
        })?;
        let local_addr = listener.local_addr().map_err(|e| {
            KoiError::InternalError(format!("failed to read bound Agent Plane address: {e}"))
        })?;
        let router = build_router(state);
        tracing::info!(%local_addr, "Koi Agent Plane listening (loopback-only)");
        Ok(Self {
            listener,
            local_addr,
            router,
        })
    }

    /// Actual bound loopback socket address (useful when binding port `0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Base HTTP URL (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    pub fn base_url(&self) -> String {
        match self.local_addr {
            SocketAddr::V4(v4) => format!("http://{}:{}", v4.ip(), v4.port()),
            SocketAddr::V6(v6) => format!("http://[{}]:{}", v6.ip(), v6.port()),
        }
    }

    /// Serves requests until `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> KoiResult<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        axum::serve(
            self.listener,
            self.router
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| KoiError::InternalError(format!("Agent Plane server error: {e}")))
    }
}

/// Builds the Axum [`Router`] for Agent Plane endpoints.
pub fn build_router(state: Arc<AgentPlaneState>) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/sessions", get(handle_sessions))
        .route("/api/v1/tools/{tool_name}", post(handle_tool_invoke))
        .route("/mcp", post(handle_mcp))
        .fallback(handle_not_found)
        .with_state(state)
}

async fn handle_health(
    State(state): State<Arc<AgentPlaneState>>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if let Err(resp) = authenticate_request(&state, &extensions, &headers, &uri) {
        return resp;
    }
    json_response(
        StatusCode::OK,
        json!({
            "status": "ok",
            "plane": "agent",
            "version": MCP_SERVER_VERSION,
        }),
        None,
    )
}

async fn handle_sessions(
    State(state): State<Arc<AgentPlaneState>>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let agent = match authenticate_request(&state, &extensions, &headers, &uri) {
        Ok(agent) => agent,
        Err(resp) => return resp,
    };
    let include_closed = query
        .get("includeClosed")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    match state
        .tool_router
        .list_visible_sessions(&agent, include_closed)
        .await
    {
        Ok(sessions) => json_response(StatusCode::OK, json!({ "sessions": sessions }), None),
        Err(err) => error_response(&state.redactor, err),
    }
}

async fn handle_tool_invoke(
    State(state): State<Arc<AgentPlaneState>>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
    Path(tool_name): Path<String>,
    body: Bytes,
) -> Response {
    let agent = match authenticate_request(&state, &extensions, &headers, &uri) {
        Ok(agent) => agent,
        Err(resp) => return resp,
    };

    if body.len() > state.max_body_bytes {
        return error_response(
            &state.redactor,
            KoiError::InvalidInput(format!(
                "request body exceeds maximum size of {} bytes",
                state.max_body_bytes
            )),
        );
    }

    let parsed_body: Value = if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return error_response(
                    &state.redactor,
                    KoiError::InvalidInput(format!("invalid JSON body: {e}")),
                );
            }
        }
    };

    match state
        .tool_router
        .invoke(&tool_name, parsed_body, &agent)
        .await
    {
        Ok(result) => json_response(
            StatusCode::OK,
            json!({ "ok": true, "result": result }),
            None,
        ),
        Err(err) => error_response(&state.redactor, err),
    }
}

async fn handle_mcp(
    State(state): State<Arc<AgentPlaneState>>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let agent = match authenticate_request(&state, &extensions, &headers, &uri) {
        Ok(agent) => agent,
        Err(resp) => return resp,
    };

    if body.len() > state.max_body_bytes {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": -32000,
                    "message": format!("request body exceeds maximum size of {} bytes", state.max_body_bytes)
                }
            }),
            None,
        );
    }

    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            let msg = state.redactor.scrub(&format!("Parse error: {e}"));
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": msg
                    }
                }),
                None,
            );
        }
    };

    let mcp_resp = state.mcp_handler.handle_message(parsed, &agent).await;
    match mcp_resp.body {
        None => empty_response(mcp_resp.status),
        Some(val) => json_response(mcp_resp.status, val, None),
    }
}

async fn handle_not_found(
    State(state): State<Arc<AgentPlaneState>>,
    extensions: Extensions,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if let Err(resp) = authenticate_request(&state, &extensions, &headers, &uri) {
        return resp;
    }
    error_response(
        &state.redactor,
        KoiError::NotFound(format!("unknown Agent Plane route: {}", uri.path())),
    )
}

fn authenticate_request(
    state: &AgentPlaneState,
    extensions: &Extensions,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<AuthenticatedAgent, Response> {
    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    // 1. Browser-origin and Host header guards (DNS rebinding & CSRF protection).
    if headers.contains_key("origin") {
        return Err(error_response(
            &state.redactor,
            KoiError::Forbidden("Origin header is forbidden on Agent Plane".to_string()),
        ));
    }
    if headers.contains_key("sec-fetch-site") {
        return Err(error_response(
            &state.redactor,
            KoiError::Forbidden("Sec-Fetch-Site header is forbidden on Agent Plane".to_string()),
        ));
    }
    let Some(host_val) = headers.get(header::HOST) else {
        return Err(error_response(
            &state.redactor,
            KoiError::Forbidden("missing Host header on Agent Plane".to_string()),
        ));
    };
    let host_str = host_val.to_str().unwrap_or("");
    if !is_allowed_loopback_host_header(host_str) {
        return Err(error_response(
            &state.redactor,
            KoiError::Forbidden("disallowed Host header on Agent Plane".to_string()),
        ));
    }

    // 2. Reject query-string credentials (percent-decoding keys first for Owner Plane parity).
    if let Some(query) = uri.query() {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let raw_key = pair.split('=').next().unwrap_or("");
            let lower = percent_decode_ascii(raw_key).to_ascii_lowercase();
            if FORBIDDEN_QUERY_TOKEN_KEYS.contains(&lower.as_str()) {
                return Err(error_response(
                    &state.redactor,
                    KoiError::Unauthorized(
                        "credentials in URL query parameters are forbidden".to_string(),
                    ),
                ));
            }
        }
    }

    // 3. Per-IP sliding-window auth failure rate limiter.
    if let Some(retry_after) = state.rate_limiter.check_blocked(peer_ip) {
        return Err(error_response(
            &state.redactor,
            KoiError::RateLimited {
                message: "too many failed authentication attempts".to_string(),
                retry_after_secs: Some(retry_after),
            },
        ));
    }

    // 4. Constant-time `ftk_<64-hex>` Bearer auth (strictly rejects `fown_` Owner tokens!).
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let Some(token) = extract_bearer_token(auth_header) else {
        let retry_after = state.rate_limiter.record_failure(peer_ip);
        return Err(auth_failure_response(
            &state.redactor,
            "missing or invalid Agent Bearer token",
            retry_after,
        ));
    };

    if let Some(agent) = state.token_store.verify_token(token) {
        state.rate_limiter.record_success(peer_ip);
        Ok(agent)
    } else {
        let retry_after = state.rate_limiter.record_failure(peer_ip);
        Err(auth_failure_response(
            &state.redactor,
            "invalid, expired, revoked, or wrong-plane Agent Bearer token",
            retry_after,
        ))
    }
}

fn percent_decode_ascii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val as char);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn extract_bearer_token(header_val: &str) -> Option<&str> {
    let trimmed = header_val.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return None;
    }
    Some(token)
}

fn is_allowed_loopback_host_header(raw_host: &str) -> bool {
    let host = raw_host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return false;
        };
        if ip_part != "::1" {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok());
    }
    let bare = match host.rsplit_once(':') {
        Some((h, port)) if port.parse::<u16>().is_ok() => h,
        _ => host.as_str(),
    };
    bare == "localhost" || bare == "127.0.0.1" || is_loopback_host(bare)
}

fn auth_failure_response(redactor: &Redactor, message: &str, retry_after: Option<u64>) -> Response {
    if let Some(secs) = retry_after {
        return error_response(
            redactor,
            KoiError::RateLimited {
                message: "too many failed authentication attempts".to_string(),
                retry_after_secs: Some(secs),
            },
        );
    }
    let env = ErrorEnvelope {
        ok: false,
        error: ErrorPayload {
            code: "unauthorized".to_string(),
            message: redactor.scrub(message),
            retryable: false,
            details: None,
        },
    };
    json_response(
        StatusCode::UNAUTHORIZED,
        serde_json::to_value(env).unwrap_or_else(|_| json!({"ok": false})),
        Some(("www-authenticate", "Bearer realm=\"koi-agent\"")),
    )
}

fn error_response(redactor: &Redactor, err: KoiError) -> Response {
    let status = err.http_status();
    let retry_after = err.retry_after_secs();
    let mut env = err.to_envelope();
    env.error.message = redactor.scrub(&env.error.message);
    let body = serde_json::to_value(env).unwrap_or_else(|_| json!({"ok": false}));

    let mut resp = json_response(status, body, None);
    if let Some(secs) = retry_after {
        if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
    }
    resp
}

fn json_response(
    status: StatusCode,
    payload: Value,
    extra_header: Option<(&'static str, &'static str)>,
) -> Response {
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    apply_security_headers(headers);
    if let Some((k, v)) = extra_header {
        if let Ok(name) = header::HeaderName::from_bytes(k.as_bytes()) {
            headers.insert(name, HeaderValue::from_static(v));
        }
    }
    resp
}

fn empty_response(status: StatusCode) -> Response {
    let mut resp = status.into_response();
    apply_security_headers(resp.headers_mut());
    resp
}

fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
}

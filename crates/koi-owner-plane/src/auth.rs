//! Owner Plane authentication, security headers, CIDR filtering, sliding-window rate limiting,
//! and SHA-256 constant-time token registry (`fown_` and `ftk_`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use http::{HeaderMap, StatusCode, Uri};
use ipnet::IpNet;
use koi_core::{
    is_valid_agent_token, is_valid_owner_token, AgentTokenScope, ErrorEnvelope, ErrorPayload,
    KoiError, KoiResult, OwnerTokenInfo, OwnerTokenKind, OWNER_PROTOCOL_HEADER,
    OWNER_PROTOCOL_MAJOR,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Prefix for Owner Plane bearer tokens (`fown_<64-hex>`).
pub const OWNER_TOKEN_PREFIX: &str = "fown_";
/// Prefix for Agent Plane bearer tokens (`ftk_<64-hex>`).
pub const AGENT_TOKEN_PREFIX: &str = "ftk_";
/// Default maximum auth failures per IP within the sliding window (`10`).
pub const DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES: usize = 10;
/// Default sliding window duration in seconds (`60s`).
pub const DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS: u64 = 60;
/// Maximum distinct client IPs tracked by the rate limiter (`10_000`).
pub const DEFAULT_AUTH_RATE_LIMIT_MAX_TRACKED_IPS: usize = 10_000;
/// Default maximum JSON HTTP body size (`2 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Disallowed query string parameter names that could leak tokens into URLs/logs.
const QUERY_TOKEN_PARAM_NAMES: &[&str] = &[
    "token",
    "access_token",
    "bearer",
    "auth",
    "owner_token",
    "api_key",
];

fn sha256_bytes(input: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[derive(Debug, Clone)]
struct StoredToken {
    token_id: String,
    kind: OwnerTokenKind,
    label: Option<String>,
    scope: Option<AgentTokenScope>,
    token_hash: [u8; 32],
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    revoked: bool,
}

impl StoredToken {
    fn to_info(&self) -> OwnerTokenInfo {
        OwnerTokenInfo {
            token_id: self.token_id.clone(),
            kind: self.kind,
            label: self.label.clone(),
            scope: self.scope,
            created_at: self.created_at,
            expires_at: self.expires_at,
            last_used_at: self.last_used_at,
            revoked: self.revoked,
        }
    }

    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        match self.expires_at {
            Some(exp) => now >= exp,
            None => false,
        }
    }
}

/// Authenticated owner token identity returned on successful Bearer verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedOwnerToken {
    pub token_id: String,
    pub label: Option<String>,
}

/// Optional live synchronization hook invoked when Owner Plane registers or revokes tokens.
///
/// Used by `koi-runtime` to immediately propagate `POST /api/v1/owner/tokens` (agent `ftk_` tokens)
/// and `DELETE /api/v1/owner/tokens/:id` revocations into `koi_agent_plane::AgentTokenStore`.
pub trait TokenSyncListener: Send + Sync {
    /// Invoked after a valid `ftk_<64-hex>` agent token is registered in [`TokenRegistry`].
    fn on_agent_token_registered(
        &self,
        raw_token: &str,
        info: &OwnerTokenInfo,
        ttl_sec: Option<u64>,
    );

    /// Invoked after a token (owner or agent) is revoked in [`TokenRegistry`].
    fn on_token_revoked(&self, token_id: &str);
}

/// Thread-safe token registry storing ONLY SHA-256 digests of `fown_` (owner) and `ftk_` (agent) tokens.
///
/// Strictly isolates planes: `verify_owner_token` ONLY accepts `fown_<64-hex>` and rejects `ftk_`,
/// while `verify_agent_token` ONLY accepts `ftk_<64-hex>` and rejects `fown_`.
#[derive(Default)]
pub struct TokenRegistry {
    entries: RwLock<Vec<StoredToken>>,
    sync_listener: RwLock<Option<Arc<dyn TokenSyncListener>>>,
}

impl std::fmt::Debug for TokenRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.entries.read().map(|e| e.len()).unwrap_or_default();
        let has_listener = self
            .sync_listener
            .read()
            .map(|l| l.is_some())
            .unwrap_or(false);
        f.debug_struct("TokenRegistry")
            .field("token_count", &count)
            .field("has_sync_listener", &has_listener)
            .finish()
    }
}

impl TokenRegistry {
    /// Creates an empty [`TokenRegistry`].
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(Vec::new()),
            sync_listener: RwLock::new(None),
        }
    }

    /// Attaches a live [`TokenSyncListener`] that receives agent token registration and revocation events.
    pub fn set_sync_listener(&self, listener: Arc<dyn TokenSyncListener>) {
        let mut guard = self
            .sync_listener
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(listener);
    }

    /// Generates and stores a new Owner bearer token (`fown_<64-hex>`), returning the raw token once.
    pub fn issue_owner_token(
        &self,
        label: Option<String>,
        ttl_sec: Option<u64>,
    ) -> KoiResult<(Zeroizing<String>, OwnerTokenInfo)> {
        let raw = Zeroizing::new(format!("{OWNER_TOKEN_PREFIX}{}", random_hex(32)));
        let info = self.register_owner_token(&raw, label, ttl_sec)?;
        Ok((raw, info))
    }

    /// Generates and stores a new Agent bearer token (`ftk_<64-hex>`), returning the raw token once.
    pub fn issue_agent_token(
        &self,
        label: Option<String>,
        scope: Option<AgentTokenScope>,
        ttl_sec: Option<u64>,
    ) -> KoiResult<(Zeroizing<String>, OwnerTokenInfo)> {
        let raw = Zeroizing::new(format!("{AGENT_TOKEN_PREFIX}{}", random_hex(32)));
        let info = self.register_agent_token(&raw, label, scope, ttl_sec)?;
        Ok((raw, info))
    }

    /// Registers an existing `fown_<64-hex>` owner token by SHA-256 hash.
    pub fn register_owner_token(
        &self,
        raw_token: &str,
        label: Option<String>,
        ttl_sec: Option<u64>,
    ) -> KoiResult<OwnerTokenInfo> {
        if !is_valid_owner_token(raw_token) {
            return Err(KoiError::InvalidInput(
                "owner token must match fown_<64 lowercase hex chars>".to_string(),
            ));
        }
        let now = Utc::now();
        let expires_at = compute_expires_at(now, ttl_sec)?;
        let token_id = format!("otok_{}", random_hex(12));
        let entry = StoredToken {
            token_id,
            kind: OwnerTokenKind::Owner,
            label: normalize_label(label)?,
            scope: None,
            token_hash: sha256_bytes(raw_token),
            created_at: now,
            expires_at,
            last_used_at: None,
            revoked: false,
        };
        let info = entry.to_info();
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        guard.push(entry);
        Ok(info)
    }

    /// Registers an existing `ftk_<64-hex>` agent token by SHA-256 hash.
    pub fn register_agent_token(
        &self,
        raw_token: &str,
        label: Option<String>,
        scope: Option<AgentTokenScope>,
        ttl_sec: Option<u64>,
    ) -> KoiResult<OwnerTokenInfo> {
        if !is_valid_agent_token(raw_token) {
            return Err(KoiError::InvalidInput(
                "agent token must match ftk_<64 lowercase hex chars>".to_string(),
            ));
        }
        let now = Utc::now();
        let expires_at = compute_expires_at(now, ttl_sec)?;
        let token_id = format!("atok_{}", random_hex(12));
        let entry = StoredToken {
            token_id,
            kind: OwnerTokenKind::Agent,
            label: normalize_label(label)?,
            scope: Some(scope.unwrap_or_default()),
            token_hash: sha256_bytes(raw_token),
            created_at: now,
            expires_at,
            last_used_at: None,
            revoked: false,
        };
        let info = entry.to_info();
        {
            let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
            guard.push(entry);
        }
        let listener = self
            .sync_listener
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(hook) = listener {
            hook.on_agent_token_registered(raw_token, &info, ttl_sec);
        }
        Ok(info)
    }

    /// Constant-time SHA-256 verification for Owner tokens (`fown_<64-hex>`).
    /// Strictly rejects `ftk_` agent tokens, revoked tokens, and expired tokens.
    pub fn verify_owner_token(&self, raw_token: &str) -> Option<AuthenticatedOwnerToken> {
        if !is_valid_owner_token(raw_token) {
            return None;
        }
        let candidate_hash = sha256_bytes(raw_token);
        let now = Utc::now();
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let mut matched_idx: Option<usize> = None;

        for (idx, entry) in guard.iter().enumerate() {
            if entry.kind != OwnerTokenKind::Owner {
                continue;
            }
            let eq = bool::from(entry.token_hash.ct_eq(&candidate_hash));
            if eq && !entry.revoked && !entry.is_expired(now) {
                matched_idx = Some(idx);
            }
        }

        let idx = matched_idx?;
        guard[idx].last_used_at = Some(now);
        Some(AuthenticatedOwnerToken {
            token_id: guard[idx].token_id.clone(),
            label: guard[idx].label.clone(),
        })
    }

    /// Constant-time SHA-256 verification for Agent tokens (`ftk_<64-hex>`).
    /// Strictly rejects `fown_` owner tokens, revoked tokens, and expired tokens.
    pub fn verify_agent_token(&self, raw_token: &str) -> Option<OwnerTokenInfo> {
        if !is_valid_agent_token(raw_token) {
            return None;
        }
        let candidate_hash = sha256_bytes(raw_token);
        let now = Utc::now();
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let mut matched_idx: Option<usize> = None;

        for (idx, entry) in guard.iter().enumerate() {
            if entry.kind != OwnerTokenKind::Agent {
                continue;
            }
            let eq = bool::from(entry.token_hash.ct_eq(&candidate_hash));
            if eq && !entry.revoked && !entry.is_expired(now) {
                matched_idx = Some(idx);
            }
        }

        let idx = matched_idx?;
        guard[idx].last_used_at = Some(now);
        Some(guard[idx].to_info())
    }

    /// Returns metadata for all registered owner and agent tokens (never raw token secrets).
    pub fn list_tokens(&self) -> Vec<OwnerTokenInfo> {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        guard.iter().map(StoredToken::to_info).collect()
    }

    /// Revokes a token by `token_id` (works for both owner and agent tokens).
    /// Returns `true` if found, `false` otherwise.
    pub fn revoke_token(&self, token_id: &str) -> bool {
        let found = {
            let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
            let mut matched = false;
            for entry in guard.iter_mut() {
                if entry.token_id == token_id {
                    entry.revoked = true;
                    matched = true;
                    break;
                }
            }
            matched
        };
        if found {
            let listener = self
                .sync_listener
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(hook) = listener {
                hook.on_token_revoked(token_id);
            }
        }
        found
    }
}

fn normalize_label(label: Option<String>) -> KoiResult<Option<String>> {
    match label {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() || trimmed.len() > 120 {
                return Err(KoiError::InvalidInput(
                    "token label must be 1..=120 characters".to_string(),
                ));
            }
            Ok(Some(trimmed))
        }
    }
}

fn compute_expires_at(
    now: DateTime<Utc>,
    ttl_sec: Option<u64>,
) -> KoiResult<Option<DateTime<Utc>>> {
    match ttl_sec {
        None => Ok(None),
        Some(sec) => {
            if !(60..=365 * 24 * 3600).contains(&sec) {
                return Err(KoiError::InvalidInput(
                    "ttlSec must be between 60 and 31536000 seconds".to_string(),
                ));
            }
            Ok(Some(now + ChronoDuration::seconds(sec as i64)))
        }
    }
}

/// Sliding-window rate limit check outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitStatus {
    pub allowed: bool,
    pub retry_after_secs: u64,
    pub failure_count: usize,
}

/// Per-IP sliding-window authentication failure rate limiter (`10` failures / `60s` by default).
#[derive(Debug)]
pub struct AuthRateLimiter {
    max_failures: usize,
    window: Duration,
    max_tracked_ips: usize,
    buckets: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl AuthRateLimiter {
    /// Creates a new rate limiter with custom limits.
    pub fn new(max_failures: usize, window: Duration, max_tracked_ips: usize) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window: window.max(Duration::from_millis(100)),
            max_tracked_ips: max_tracked_ips.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Creates a rate limiter with Fish defaults (`10` failures per `60s`, max `10_000` IPs).
    pub fn default_policy() -> Self {
        Self::new(
            DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES,
            Duration::from_secs(DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS),
            DEFAULT_AUTH_RATE_LIMIT_MAX_TRACKED_IPS,
        )
    }

    /// Checks whether `ip` is currently rate-limited without recording a new failure.
    pub fn check(&self, ip: IpAddr) -> RateLimitStatus {
        self.check_at(ip, Instant::now())
    }

    /// Checks rate-limit state at an explicit timestamp (useful for deterministic unit tests).
    pub fn check_at(&self, ip: IpAddr, now: Instant) -> RateLimitStatus {
        let key = canonicalize_peer_ip(ip);
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bucket) = guard.get_mut(&key) else {
            return RateLimitStatus {
                allowed: true,
                retry_after_secs: 0,
                failure_count: 0,
            };
        };
        prune_bucket(bucket, now, self.window);
        if bucket.is_empty() {
            guard.remove(&key);
            return RateLimitStatus {
                allowed: true,
                retry_after_secs: 0,
                failure_count: 0,
            };
        }
        let count = bucket.len();
        if count >= self.max_failures {
            let oldest = *bucket.front().unwrap();
            let remaining = self
                .window
                .saturating_sub(now.saturating_duration_since(oldest));
            let retry_after_secs = remaining.as_secs().max(1);
            return RateLimitStatus {
                allowed: false,
                retry_after_secs,
                failure_count: count,
            };
        }
        RateLimitStatus {
            allowed: true,
            retry_after_secs: 0,
            failure_count: count,
        }
    }

    /// Records an authentication failure for `ip` and returns the updated limit status.
    pub fn record_failure(&self, ip: IpAddr) -> RateLimitStatus {
        self.record_failure_at(ip, Instant::now())
    }

    /// Records an authentication failure at an explicit timestamp.
    pub fn record_failure_at(&self, ip: IpAddr, now: Instant) -> RateLimitStatus {
        let key = canonicalize_peer_ip(ip);
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if !guard.contains_key(&key) && guard.len() >= self.max_tracked_ips {
            // Evict expired entries first, then oldest bucket if still at capacity.
            guard.retain(|_, b| {
                prune_bucket(b, now, self.window);
                !b.is_empty()
            });
            if guard.len() >= self.max_tracked_ips {
                if let Some((&evict_key, _)) = guard.iter().min_by_key(|(_, b)| b.back().copied()) {
                    guard.remove(&evict_key);
                }
            }
        }

        let bucket = guard.entry(key).or_default();
        prune_bucket(bucket, now, self.window);
        bucket.push_back(now);
        let count = bucket.len();
        if count >= self.max_failures {
            let oldest = *bucket.front().unwrap();
            let remaining = self
                .window
                .saturating_sub(now.saturating_duration_since(oldest));
            let retry_after_secs = remaining.as_secs().max(1);
            RateLimitStatus {
                allowed: false,
                retry_after_secs,
                failure_count: count,
            }
        } else {
            RateLimitStatus {
                allowed: true,
                retry_after_secs: 0,
                failure_count: count,
            }
        }
    }

    /// Resets failure counts for one IP or all tracked IPs.
    pub fn reset(&self, ip: Option<IpAddr>) {
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        match ip {
            Some(addr) => {
                guard.remove(&canonicalize_peer_ip(addr));
            }
            None => guard.clear(),
        }
    }
}

fn prune_bucket(bucket: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(&ts) = bucket.front() {
        if now.saturating_duration_since(ts) >= window {
            bucket.pop_front();
        } else {
            break;
        }
    }
}

/// Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to canonical IPv4.
pub fn canonicalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Fail-closed peer IP & CIDR guard.
///
/// - On loopback bind: permits ONLY loopback IPs (`127.0.0.0/8`, `::1`, `::ffff:127.x.x.x`).
/// - On non-loopback bind: permits loopback OR any IP matched by `allowed_cidrs`.
pub fn check_peer_ip(
    peer_ip: IpAddr,
    is_loopback_bind: bool,
    allowed_cidrs: &[IpNet],
) -> KoiResult<IpAddr> {
    let canonical = canonicalize_peer_ip(peer_ip);
    if canonical.is_loopback() {
        return Ok(canonical);
    }
    if is_loopback_bind {
        return Err(KoiError::Forbidden(
            "non-loopback peer IP rejected on loopback-bound Owner Plane".to_string(),
        ));
    }
    if allowed_cidrs.iter().any(|net| net.contains(&canonical)) {
        return Ok(canonical);
    }
    Err(KoiError::Forbidden(
        "client IP address is not permitted by owner_allowed_cidrs".to_string(),
    ))
}

/// Strict RFC 9110 `Host` header parser returning the normalized host (without brackets or port).
pub fn extract_host_from_header(host_header: &str) -> Option<String> {
    if host_header.is_empty()
        || host_header.len() > 255
        || host_header.trim() != host_header
        || host_header
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@'))
    {
        return None;
    }

    let (host, port_str) = if host_header.starts_with('[') {
        let close = host_header.find(']')?;
        if close <= 1 {
            return None;
        }
        let inner = host_header[1..close].to_ascii_lowercase();
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let rest = &host_header[close + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            let p = rest.strip_prefix(':')?;
            Some(p)
        };
        (inner, port)
    } else {
        let mut parts = host_header.split(':');
        let h = parts.next()?.to_ascii_lowercase();
        let p = parts.next();
        if parts.next().is_some() {
            return None;
        }
        (h, p)
    };

    if host.is_empty() || host.ends_with('.') {
        return None;
    }

    if let Some(p) = port_str {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u32 = p.parse().ok()?;
        if !(1..=65535).contains(&port) {
            return None;
        }
    }

    Some(host)
}

/// Builds the default allowed `Host` header set (`127.0.0.1`, `localhost`, `::1`, plus extras).
pub fn build_allowed_hosts(extra_hosts: &[String]) -> HashSet<String> {
    let mut set = HashSet::new();
    set.insert("127.0.0.1".to_string());
    set.insert("localhost".to_string());
    set.insert("::1".to_string());
    for raw in extra_hosts {
        let cleaned = raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if !cleaned.is_empty() && cleaned != "0.0.0.0" && cleaned != "::" {
            set.insert(cleaned);
        }
    }
    set
}

/// Validates that the `Host` header is present, well-formed, and in `allowed_hosts`.
pub fn is_allowed_host(host_header: Option<&str>, allowed_hosts: &HashSet<String>) -> bool {
    match host_header.and_then(extract_host_from_header) {
        Some(host) => allowed_hosts.contains(&host),
        None => false,
    }
}

/// Returns `true` if `query` contains any forbidden query-string token parameter.
pub fn has_query_token_param(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let raw_key = pair.split('=').next().unwrap_or("");
        let decoded = percent_decode_ascii(raw_key).to_ascii_lowercase();
        if QUERY_TOKEN_PARAM_NAMES.contains(&decoded.as_str()) {
            return true;
        }
    }
    false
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

/// Extracts `<token>` from `Authorization: Bearer <token>` (case-insensitive scheme, single token).
pub fn parse_bearer_token(auth_header: Option<&str>) -> Option<&str> {
    let trimmed = auth_header?.trim();
    let mut parts = trimmed.split_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    Some(token)
}

/// Checks `X-Fish-Protocol: 1` header on Owner Plane HTTP requests.
pub fn validate_owner_protocol_header(headers: &HeaderMap) -> Result<(), Option<String>> {
    let Some(val) = headers.get(OWNER_PROTOCOL_HEADER) else {
        return Err(None);
    };
    let Ok(raw) = val.to_str() else {
        return Err(Some("<non-ascii>".to_string()));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Some(trimmed.to_string()));
    }
    match trimmed.parse::<u32>() {
        Ok(major) if major == OWNER_PROTOCOL_MAJOR => Ok(()),
        _ => Err(Some(trimmed.to_string())),
    }
}

/// Authentication method established for an Owner Plane request or WebSocket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerAuthMethod {
    Bearer,
    Mtls,
    MtlsAndBearer,
}

/// Verified Owner authentication context attached to every authorized request/WS connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerAuthContext {
    pub method: OwnerAuthMethod,
    pub remote_ip: IpAddr,
    pub token: Option<AuthenticatedOwnerToken>,
    pub mtls_verified: bool,
}

/// Structured HTTP rejection returned by Owner Plane security guards.
#[derive(Debug, Clone)]
pub struct AuthRejection {
    pub status: StatusCode,
    pub envelope: ErrorEnvelope,
    pub www_authenticate: Option<String>,
    pub retry_after_secs: Option<u64>,
}

impl AuthRejection {
    fn new(
        status: StatusCode,
        code: &str,
        message: impl Into<String>,
        retryable: bool,
        details: Option<serde_json::Value>,
    ) -> Self {
        Self {
            status,
            envelope: ErrorEnvelope {
                ok: false,
                error: ErrorPayload {
                    code: code.to_string(),
                    message: message.into(),
                    retryable,
                    details,
                },
            },
            www_authenticate: None,
            retry_after_secs: None,
        }
    }
}

/// Security policy shared across all Owner Plane HTTP routes and WebSocket upgrades.
#[derive(Debug, Clone)]
pub struct OwnerSecurityPolicy {
    pub token_registry: Arc<TokenRegistry>,
    pub rate_limiter: Arc<AuthRateLimiter>,
    pub allowed_hosts: HashSet<String>,
    pub is_loopback_bind: bool,
    pub allowed_cidrs: Vec<IpNet>,
    pub mtls_only: bool,
    pub has_client_ca: bool,
    pub max_body_bytes: usize,
}

/// Enforces all Owner Plane security invariants on an HTTP request or WebSocket upgrade:
/// 1. Peer IP / `owner_allowed_cidrs` (`403`)
/// 2. `Host` header allowlist (`403`)
/// 3. Reject `Origin` (`403`) and `Sec-Fetch-Site` (`403`)
/// 4. Reject query-string tokens (`401`)
/// 5. Enforce `X-Fish-Protocol: 1` when `require_protocol_header == true` (`426`)
/// 6. Per-IP auth failure sliding-window rate limiter (`429` + `Retry-After`)
/// 7. Constant-time `fown_<64-hex>` Bearer and/or mTLS client certificate (`401`)
pub fn authenticate_owner_request(
    peer_ip: IpAddr,
    uri: &Uri,
    headers: &HeaderMap,
    mtls_peer_verified: bool,
    require_protocol_header: bool,
    policy: &OwnerSecurityPolicy,
) -> Result<OwnerAuthContext, Box<AuthRejection>> {
    // 1. Fail-closed peer IP / CIDR guard.
    let canonical_ip = check_peer_ip(peer_ip, policy.is_loopback_bind, &policy.allowed_cidrs)
        .map_err(|e| {
            Box::new(AuthRejection::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                e.to_string(),
                false,
                None,
            ))
        })?;

    // 2. Host header allowlist.
    let host_header = headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok());
    if !is_allowed_host(host_header, &policy.allowed_hosts) {
        return Err(Box::new(AuthRejection::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Request Host header is not in the Owner Plane allowlist",
            false,
            None,
        )));
    }

    // 3. Reject Origin & Sec-Fetch-Site headers (anti-CSRF / anti-CSWSH).
    if headers.contains_key(http::header::ORIGIN) {
        return Err(Box::new(AuthRejection::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Requests carrying an Origin header are rejected by Owner Plane",
            false,
            None,
        )));
    }
    if headers.contains_key("sec-fetch-site") {
        return Err(Box::new(AuthRejection::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Requests carrying a Sec-Fetch-Site header are rejected by Owner Plane",
            false,
            None,
        )));
    }

    // 4. Reject query-string tokens.
    if has_query_token_param(uri.query()) {
        let mut rej = AuthRejection::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Query string tokens are forbidden; send Authorization: Bearer <token>",
            false,
            None,
        );
        rej.www_authenticate = Some("Bearer realm=\"fish-owner\"".to_string());
        return Err(Box::new(rej));
    }

    // 5. Mandatory `X-Fish-Protocol: 1` for HTTP endpoints (WS checks Sec-WebSocket-Protocol instead).
    if require_protocol_header {
        if let Err(received) = validate_owner_protocol_header(headers) {
            return Err(Box::new(AuthRejection::new(
                StatusCode::UPGRADE_REQUIRED,
                "protocol_version_mismatch",
                format!("Header {OWNER_PROTOCOL_HEADER}: {OWNER_PROTOCOL_MAJOR} is required"),
                false,
                Some(serde_json::json!({
                    "supportedMajor": OWNER_PROTOCOL_MAJOR,
                    "received": received,
                })),
            )));
        }
    }

    // 6. Per-IP sliding-window auth failure rate limiter.
    let rate = policy.rate_limiter.check(canonical_ip);
    if !rate.allowed {
        let mut rej = AuthRejection::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many authentication failures; retry later",
            true,
            None,
        );
        rej.retry_after_secs = Some(rate.retry_after_secs);
        return Err(Box::new(rej));
    }

    // 7. mTLS-only enforcement.
    if policy.mtls_only && !mtls_peer_verified {
        policy.rate_limiter.record_failure(canonical_ip);
        return Err(Box::new(AuthRejection::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Owner Plane requires a verified mTLS client certificate (mtls_only mode)",
            false,
            None,
        )));
    }

    // 8. Authorization header (if present, MUST be a valid Owner `fown_` token).
    let auth_header_present = headers.contains_key(http::header::AUTHORIZATION);
    let mut verified_token: Option<AuthenticatedOwnerToken> = None;

    if auth_header_present {
        let raw_header = headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let Some(bearer) = parse_bearer_token(raw_header) else {
            policy.rate_limiter.record_failure(canonical_ip);
            let mut rej = AuthRejection::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Malformed Authorization header; expected Bearer fown_<64-hex>",
                false,
                None,
            );
            rej.www_authenticate = Some("Bearer realm=\"fish-owner\"".to_string());
            return Err(Box::new(rej));
        };
        let Some(tok) = policy.token_registry.verify_owner_token(bearer) else {
            policy.rate_limiter.record_failure(canonical_ip);
            let mut rej = AuthRejection::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Invalid, cross-plane, expired, or revoked Owner bearer token",
                false,
                None,
            );
            rej.www_authenticate =
                Some("Bearer realm=\"fish-owner\", error=\"invalid_token\"".to_string());
            return Err(Box::new(rej));
        };
        verified_token = Some(tok);
    }

    if !mtls_peer_verified && verified_token.is_none() {
        policy.rate_limiter.record_failure(canonical_ip);
        let mut rej = AuthRejection::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Missing Owner authentication (Authorization: Bearer fown_... or mTLS client certificate)",
            false,
            None,
        );
        rej.www_authenticate = Some("Bearer realm=\"fish-owner\"".to_string());
        return Err(Box::new(rej));
    }

    let method = match (mtls_peer_verified, verified_token.is_some()) {
        (true, true) => OwnerAuthMethod::MtlsAndBearer,
        (true, false) => OwnerAuthMethod::Mtls,
        (false, true) => OwnerAuthMethod::Bearer,
        (false, false) => unreachable!(),
    };

    Ok(OwnerAuthContext {
        method,
        remote_ip: canonical_ip,
        token: verified_token,
        mtls_verified: mtls_peer_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_policy(
        is_loopback: bool,
        cidrs: Vec<&str>,
    ) -> (OwnerSecurityPolicy, Zeroizing<String>, Zeroizing<String>) {
        let reg = Arc::new(TokenRegistry::new());
        let (owner_tok, _) = reg
            .issue_owner_token(Some("test-owner".into()), None)
            .unwrap();
        let (agent_tok, _) = reg
            .issue_agent_token(Some("test-agent".into()), None, None)
            .unwrap();
        let allowed_cidrs = cidrs.into_iter().map(|c| c.parse().unwrap()).collect();
        let policy = OwnerSecurityPolicy {
            token_registry: reg,
            rate_limiter: Arc::new(AuthRateLimiter::default_policy()),
            allowed_hosts: build_allowed_hosts(&["192.0.2.10".to_string()]),
            is_loopback_bind: is_loopback,
            allowed_cidrs,
            mtls_only: false,
            has_client_ca: false,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        };
        (policy, owner_tok, agent_tok)
    }

    fn base_headers(owner_tok: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, "127.0.0.1:17423".parse().unwrap());
        h.insert(OWNER_PROTOCOL_HEADER, "1".parse().unwrap());
        h.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {owner_tok}").parse().unwrap(),
        );
        h
    }

    #[test]
    fn token_registry_isolates_owner_and_agent_planes_and_revokes() {
        let reg = TokenRegistry::new();
        let (owner_tok, owner_info) = reg.issue_owner_token(Some("ops".into()), None).unwrap();
        let (agent_tok, agent_info) = reg
            .issue_agent_token(
                Some("bot".into()),
                Some(AgentTokenScope {
                    allow_keeper_fill: true,
                    allow_lan_targets: false,
                    allow_file_upload: false,
                }),
                None,
            )
            .unwrap();

        assert!(owner_tok.starts_with("fown_"));
        assert!(agent_tok.starts_with("ftk_"));
        assert!(reg.verify_owner_token(&owner_tok).is_some());
        assert!(
            reg.verify_owner_token(&agent_tok).is_none(),
            "ftk_ must NOT auth Owner Plane"
        );
        assert!(reg.verify_agent_token(&agent_tok).is_some());
        assert!(
            reg.verify_agent_token(&owner_tok).is_none(),
            "fown_ must NOT auth Agent Plane"
        );

        assert_eq!(reg.list_tokens().len(), 2);
        assert!(reg.revoke_token(&owner_info.token_id));
        assert!(reg.verify_owner_token(&owner_tok).is_none());
        assert!(reg.revoke_token(&agent_info.token_id));
        assert!(reg.verify_agent_token(&agent_tok).is_none());
    }

    #[test]
    fn security_guards_reject_protocol_origin_sec_fetch_host_query_and_cross_plane() {
        let (policy, owner_tok, agent_tok) = make_policy(true, vec![]);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let uri: Uri = "/api/v1/owner/info".parse().unwrap();

        // Valid request passes
        let ok =
            authenticate_owner_request(ip, &uri, &base_headers(&owner_tok), false, true, &policy);
        assert!(ok.is_ok());

        // Missing X-Fish-Protocol -> 426
        let mut h_no_proto = base_headers(&owner_tok);
        h_no_proto.remove(OWNER_PROTOCOL_HEADER);
        let err =
            authenticate_owner_request(ip, &uri, &h_no_proto, false, true, &policy).unwrap_err();
        assert_eq!(err.status, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(err.envelope.error.code, "protocol_version_mismatch");

        // Mismatched X-Fish-Protocol: 2 -> 426
        let mut h_bad_proto = base_headers(&owner_tok);
        h_bad_proto.insert(OWNER_PROTOCOL_HEADER, "2".parse().unwrap());
        let err =
            authenticate_owner_request(ip, &uri, &h_bad_proto, false, true, &policy).unwrap_err();
        assert_eq!(err.status, StatusCode::UPGRADE_REQUIRED);

        // Origin header -> 403
        let mut h_origin = base_headers(&owner_tok);
        h_origin.insert(
            http::header::ORIGIN,
            "https://evil.example".parse().unwrap(),
        );
        let err =
            authenticate_owner_request(ip, &uri, &h_origin, false, true, &policy).unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Sec-Fetch-Site header -> 403
        let mut h_sfs = base_headers(&owner_tok);
        h_sfs.insert("sec-fetch-site", "cross-site".parse().unwrap());
        let err = authenticate_owner_request(ip, &uri, &h_sfs, false, true, &policy).unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Disallowed Host header -> 403
        let mut h_host = base_headers(&owner_tok);
        h_host.insert(http::header::HOST, "evil.example:17423".parse().unwrap());
        let err = authenticate_owner_request(ip, &uri, &h_host, false, true, &policy).unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // Query string token params -> 401
        for param in QUERY_TOKEN_PARAM_NAMES {
            let q_uri: Uri = format!("/api/v1/owner/info?{param}=abc").parse().unwrap();
            let err = authenticate_owner_request(
                ip,
                &q_uri,
                &base_headers(&owner_tok),
                false,
                true,
                &policy,
            )
            .unwrap_err();
            assert_eq!(err.status, StatusCode::UNAUTHORIZED, "param {param}");
        }

        // Cross-plane ftk_ token -> 401
        let h_agent = base_headers(&agent_tok);
        let err = authenticate_owner_request(ip, &uri, &h_agent, false, true, &policy).unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn cidr_filter_and_rate_limiter_enforce_limits() {
        let (policy, owner_tok, _) = make_policy(false, vec!["192.0.2.0/24"]);
        let uri: Uri = "/api/v1/owner/info".parse().unwrap();

        // Allowed CIDR peer passes
        let allowed_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        assert!(authenticate_owner_request(
            allowed_ip,
            &uri,
            &base_headers(&owner_tok),
            false,
            true,
            &policy
        )
        .is_ok());

        // IPv4-mapped IPv6 in allowed CIDR also passes
        let mapped_ip = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 42).to_ipv6_mapped());
        assert!(authenticate_owner_request(
            mapped_ip,
            &uri,
            &base_headers(&owner_tok),
            false,
            true,
            &policy
        )
        .is_ok());

        // Disallowed peer IP -> 403
        let denied_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let err = authenticate_owner_request(
            denied_ip,
            &uri,
            &base_headers(&owner_tok),
            false,
            true,
            &policy,
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);

        // 10 bad auth attempts -> 11th returns 429 + Retry-After
        let bad_headers =
            base_headers("fown_0000000000000000000000000000000000000000000000000000000000000000");
        let attacker = IpAddr::V6(Ipv6Addr::LOCALHOST);
        for _ in 0..DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES {
            let e = authenticate_owner_request(attacker, &uri, &bad_headers, false, true, &policy)
                .unwrap_err();
            assert_eq!(e.status, StatusCode::UNAUTHORIZED);
        }
        let limited = authenticate_owner_request(
            attacker,
            &uri,
            &base_headers(&owner_tok),
            false,
            true,
            &policy,
        )
        .unwrap_err();
        assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.retry_after_secs.unwrap_or(0) >= 1);
    }
}

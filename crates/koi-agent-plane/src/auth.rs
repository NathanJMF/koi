//! Agent Plane bearer token authentication (`ftk_<64-hex>`), per-token session ownership,
//! strict `ownerOnly` isolation, and per-IP sliding-window auth rate limiting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use koi_core::{
    is_valid_agent_token, validate_session_id, AgentTokenScope, KoiError, KoiResult,
    OwnerTokenInfo, OwnerTokenKind,
};

/// Prefix required for all Agent Plane bearer tokens (`ftk_<64-hex>`).
pub const AGENT_TOKEN_PREFIX: &str = "ftk_";

/// Default maximum auth failures allowed per IP within the sliding window.
pub const DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES: usize = 10;
/// Default sliding window duration for auth failure rate limiting (60 seconds).
pub const DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS: u64 = 60;
/// Maximum number of distinct client IPs tracked in memory by the rate limiter.
pub const DEFAULT_AUTH_RATE_LIMIT_MAX_TRACKED_IPS: usize = 10_000;

/// Options for issuing or registering an Agent Plane bearer token.
#[derive(Debug, Clone)]
pub struct IssueAgentTokenOptions {
    pub agent_id: String,
    pub label: Option<String>,
    pub scopes: AgentTokenScope,
    pub is_admin: bool,
    pub token_id: Option<String>,
    pub ttl_secs: Option<u64>,
}

impl Default for IssueAgentTokenOptions {
    fn default() -> Self {
        Self {
            agent_id: "local-agent".to_string(),
            label: Some("local-agent".to_string()),
            scopes: AgentTokenScope::default(),
            is_admin: false,
            token_id: None,
            ttl_secs: None,
        }
    }
}

/// Non-secret summary of a registered Agent Plane bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentTokenRecordSummary {
    pub token_id: String,
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub scopes: AgentTokenScope,
    pub is_admin: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked: bool,
}

/// Authenticated caller identity resolved from a valid `ftk_<64-hex>` Bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedAgent {
    pub token_id: String,
    pub agent_id: String,
    pub scopes: AgentTokenScope,
    pub is_admin: bool,
}

/// Result of issuing a newly generated Agent Plane bearer token.
#[derive(Debug, Clone)]
pub struct IssuedAgentToken {
    /// Raw plaintext token returned once at issuance (held in zeroizing RAM).
    pub token: Zeroizing<String>,
    pub record: AgentTokenRecordSummary,
    pub info: OwnerTokenInfo,
}

struct StoredAgentTokenEntry {
    token_id: String,
    agent_id: String,
    label: Option<String>,
    /// SHA-256 digest of the bearer token (plaintext is NEVER stored).
    token_hash: [u8; 32],
    scopes: AgentTokenScope,
    is_admin: bool,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    revoked: bool,
    owned_session_ids: HashSet<String>,
}

impl StoredAgentTokenEntry {
    fn to_summary(&self) -> AgentTokenRecordSummary {
        AgentTokenRecordSummary {
            token_id: self.token_id.clone(),
            agent_id: self.agent_id.clone(),
            label: self.label.clone(),
            scopes: self.scopes,
            is_admin: self.is_admin,
            created_at: self.created_at,
            expires_at: self.expires_at,
            last_used_at: self.last_used_at,
            revoked: self.revoked,
        }
    }

    fn to_owner_token_info(&self) -> OwnerTokenInfo {
        OwnerTokenInfo {
            token_id: self.token_id.clone(),
            kind: OwnerTokenKind::Agent,
            label: self.label.clone(),
            scope: Some(self.scopes),
            created_at: self.created_at,
            expires_at: self.expires_at,
            last_used_at: self.last_used_at,
            revoked: self.revoked,
        }
    }
}

struct StoreInner {
    entries: Vec<StoredAgentTokenEntry>,
    owner_only_sessions: HashSet<String>,
}

/// Thread-safe Agent Plane bearer token store holding ONLY SHA-256 hashes of `ftk_<64-hex>` tokens.
///
/// Security invariants:
/// - Plaintext bearer tokens are never persisted in the store.
/// - Verification uses `subtle::ConstantTimeEq` across all stored token hashes.
/// - Strictly rejects `fown_` Owner tokens and malformed tokens before hash comparison.
/// - Tracks per-token session ownership and strictly hides `ownerOnly` sessions from all agents.
pub struct AgentTokenStore {
    inner: RwLock<StoreInner>,
}

impl Default for AgentTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentTokenStore {
    /// Creates an empty [`AgentTokenStore`].
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(StoreInner {
                entries: Vec::new(),
                owner_only_sessions: HashSet::new(),
            }),
        }
    }

    /// Generates a cryptographically random `ftk_<64-hex>` token using OS entropy.
    pub fn generate_token() -> Zeroizing<String> {
        // Combine 3 independent v4 UUIDs (366 bits of OS CSPRNG) through SHA-256 for 256-bit hex.
        let mut hasher = Sha256::new();
        hasher.update(Uuid::new_v4().as_bytes());
        hasher.update(Uuid::new_v4().as_bytes());
        hasher.update(Uuid::new_v4().as_bytes());
        let digest = hasher.finalize();
        Zeroizing::new(format!("{AGENT_TOKEN_PREFIX}{}", hex::encode(digest)))
    }

    /// Issues and registers a new random `ftk_<64-hex>` token.
    pub fn issue_token(&self, opts: IssueAgentTokenOptions) -> KoiResult<IssuedAgentToken> {
        let token = Self::generate_token();
        let record = self.register_token(token.as_str(), opts)?;
        let info = OwnerTokenInfo {
            token_id: record.token_id.clone(),
            kind: OwnerTokenKind::Agent,
            label: record.label.clone(),
            scope: Some(record.scopes),
            created_at: record.created_at,
            expires_at: record.expires_at,
            last_used_at: record.last_used_at,
            revoked: record.revoked,
        };
        Ok(IssuedAgentToken {
            token,
            record,
            info,
        })
    }

    /// Registers an existing `ftk_<64-hex>` token (storing only its SHA-256 digest).
    pub fn register_token(
        &self,
        plaintext_token: &str,
        opts: IssueAgentTokenOptions,
    ) -> KoiResult<AgentTokenRecordSummary> {
        if !is_valid_agent_token(plaintext_token) {
            return Err(KoiError::InvalidInput(
                "agent bearer token must match ^ftk_[0-9a-f]{64}$".to_string(),
            ));
        }

        let agent_id = opts.agent_id.trim();
        if agent_id.is_empty() || agent_id.len() > 128 {
            return Err(KoiError::InvalidInput(
                "agent_id must be 1..=128 characters".to_string(),
            ));
        }

        let token_id = match opts.token_id {
            Some(id) if !id.trim().is_empty() => id.trim().to_string(),
            _ => format!("atok_{}", &Uuid::new_v4().simple().to_string()[..24]),
        };

        let now = Utc::now();
        let expires_at = match opts.ttl_secs {
            Some(0) => {
                return Err(KoiError::InvalidInput(
                    "ttl_secs must be >= 1 when specified".to_string(),
                ));
            }
            Some(secs) => Some(now + chrono::Duration::seconds(secs as i64)),
            None => None,
        };

        let label = opts
            .label
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty());

        let token_hash = sha256_bytes(plaintext_token.as_bytes());
        let entry = StoredAgentTokenEntry {
            token_id: token_id.clone(),
            agent_id: agent_id.to_string(),
            label,
            token_hash,
            scopes: opts.scopes,
            is_admin: opts.is_admin,
            created_at: now,
            expires_at,
            last_used_at: None,
            revoked: false,
            owned_session_ids: HashSet::new(),
        };

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if guard.entries.iter().any(|e| e.token_id == token_id) {
            return Err(KoiError::InvalidInput(format!(
                "duplicate agent token_id: {token_id}"
            )));
        }
        let summary = entry.to_summary();
        guard.entries.push(entry);
        Ok(summary)
    }

    /// Constant-time SHA-256 verification of a Bearer token against all registered Agent tokens.
    ///
    /// Strictly enforces `^ftk_[0-9a-f]{64}$`, so `fown_` Owner tokens ALWAYS fail.
    pub fn verify_token(&self, plaintext_token: &str) -> Option<AuthenticatedAgent> {
        self.verify_token_at(plaintext_token, Utc::now())
    }

    /// Constant-time verification at an explicit timestamp (used in expiry unit tests).
    pub fn verify_token_at(
        &self,
        plaintext_token: &str,
        now: DateTime<Utc>,
    ) -> Option<AuthenticatedAgent> {
        let candidate = Zeroizing::new(plaintext_token.to_string());
        if !is_valid_agent_token(candidate.as_str()) {
            return None;
        }

        let candidate_hash = sha256_bytes(candidate.as_bytes());
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());

        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in guard.entries.iter().enumerate() {
            let eq = bool::from(entry.token_hash.ct_eq(&candidate_hash));
            let expired = entry.expires_at.is_some_and(|exp| now >= exp);
            if eq && !entry.revoked && !expired {
                matched_idx = Some(idx);
            }
        }

        let idx = matched_idx?;
        let entry = &mut guard.entries[idx];
        entry.last_used_at = Some(now);
        Some(AuthenticatedAgent {
            token_id: entry.token_id.clone(),
            agent_id: entry.agent_id.clone(),
            scopes: entry.scopes,
            is_admin: entry.is_admin,
        })
    }

    /// Revokes an Agent token by `token_id`. Returns `true` if found.
    pub fn revoke_token(&self, token_id: &str) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.entries.iter_mut().find(|e| e.token_id == token_id) {
            entry.revoked = true;
            return true;
        }
        false
    }

    /// Lists non-secret summaries of all registered Agent tokens.
    pub fn list_tokens(&self) -> Vec<AgentTokenRecordSummary> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.entries.iter().map(|e| e.to_summary()).collect()
    }

    /// Lists all registered Agent tokens in Fish Owner Plane `OwnerTokenInfo` format.
    pub fn list_owner_token_infos(&self) -> Vec<OwnerTokenInfo> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .iter()
            .map(|e| e.to_owner_token_info())
            .collect()
    }

    /// Marks or unmarks a session as `ownerOnly`. Owner-only sessions are removed from every
    /// agent token's ownership set and hidden from all Agent Plane endpoints.
    pub fn mark_owner_only_session(&self, session_id: &str, owner_only: bool) -> KoiResult<()> {
        validate_session_id(session_id)?;
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if owner_only {
            guard.owner_only_sessions.insert(session_id.to_string());
            for entry in &mut guard.entries {
                entry.owned_session_ids.remove(session_id);
            }
        } else {
            guard.owner_only_sessions.remove(session_id);
        }
        Ok(())
    }

    /// Returns `true` if `session_id` has been marked `ownerOnly`.
    pub fn is_owner_only_session(&self, session_id: &str) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.owner_only_sessions.contains(session_id)
    }

    /// Assigns ownership of `session_id` to `token_id` (unless marked `ownerOnly`).
    pub fn register_owned_session(&self, token_id: &str, session_id: &str) -> KoiResult<()> {
        validate_session_id(session_id)?;
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if guard.owner_only_sessions.contains(session_id) {
            return Ok(());
        }
        if let Some(entry) = guard.entries.iter_mut().find(|e| e.token_id == token_id) {
            entry.owned_session_ids.insert(session_id.to_string());
        }
        Ok(())
    }

    /// Releases session ownership records across all tokens when a session is closed.
    pub fn release_owned_session(&self, session_id: &str) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.owner_only_sessions.remove(session_id);
        for entry in &mut guard.entries {
            entry.owned_session_ids.remove(session_id);
        }
    }

    /// Checks whether `agent` is permitted to view or act on `session_id`.
    ///
    /// Rules:
    /// 1. `ownerOnly` sessions are ALWAYS inaccessible (even to admin agents).
    /// 2. Admin agents can access any non-`ownerOnly` session.
    /// 3. Non-admin agents can access sessions they own directly (or whose `parent_session_id`
    ///    they own), OR shared unowned sessions that no other token exclusively owns.
    pub fn can_access_session(
        &self,
        agent: &AuthenticatedAgent,
        session_id: &str,
        parent_session_id: Option<&str>,
        owner_only_flag: bool,
    ) -> bool {
        if owner_only_flag {
            return false;
        }
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard.owner_only_sessions.contains(session_id) {
            return false;
        }
        if agent.is_admin {
            return true;
        }

        let Some(entry) = guard.entries.iter().find(|e| e.token_id == agent.token_id) else {
            return false;
        };

        if entry.owned_session_ids.contains(session_id) {
            return true;
        }
        if let Some(parent_id) = parent_session_id {
            if entry.owned_session_ids.contains(parent_id) {
                return true;
            }
        }

        // If another token exclusively owns this session, deny access.
        let owned_by_other = guard.entries.iter().any(|other| {
            other.token_id != agent.token_id && other.owned_session_ids.contains(session_id)
        });
        !owned_by_other
    }
}

/// Sliding-window per-IP authentication failure rate limiter (`10` failures / `60s` -> `429`).
pub struct AuthRateLimiter {
    max_failures: usize,
    window: Duration,
    max_tracked_ips: usize,
    failures: RwLock<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES,
            Duration::from_secs(DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS),
        )
    }
}

impl AuthRateLimiter {
    /// Creates a new [`AuthRateLimiter`].
    pub fn new(max_failures: usize, window: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window,
            max_tracked_ips: DEFAULT_AUTH_RATE_LIMIT_MAX_TRACKED_IPS,
            failures: RwLock::new(HashMap::new()),
        }
    }

    /// Checks whether `ip` is currently rate-limited; returns `Some(retry_after_secs)` if blocked.
    pub fn check_blocked(&self, ip: IpAddr) -> Option<u64> {
        let now = Instant::now();
        let mut guard = self.failures.write().unwrap_or_else(|e| e.into_inner());
        let queue = guard.get_mut(&ip)?;
        prune_expired(queue, now, self.window);
        if queue.len() >= self.max_failures {
            let oldest = *queue.front()?;
            let elapsed = now.saturating_duration_since(oldest);
            let remaining = self.window.saturating_sub(elapsed);
            Some(remaining.as_secs().max(1))
        } else {
            if queue.is_empty() {
                guard.remove(&ip);
            }
            None
        }
    }

    /// Records a failed auth attempt for `ip` and returns `Some(retry_after_secs)` if the IP
    /// has now reached or exceeded the failure threshold.
    pub fn record_failure(&self, ip: IpAddr) -> Option<u64> {
        let now = Instant::now();
        let mut guard = self.failures.write().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&ip) && guard.len() >= self.max_tracked_ips {
            guard.retain(|_, q| {
                prune_expired(q, now, self.window);
                !q.is_empty()
            });
            if guard.len() >= self.max_tracked_ips {
                // Evict one arbitrary entry to bound memory.
                if let Some(first_key) = guard.keys().next().copied() {
                    guard.remove(&first_key);
                }
            }
        }
        let queue = guard.entry(ip).or_default();
        prune_expired(queue, now, self.window);
        queue.push_back(now);
        if queue.len() >= self.max_failures {
            let oldest = *queue.front()?;
            let elapsed = now.saturating_duration_since(oldest);
            let remaining = self.window.saturating_sub(elapsed);
            Some(remaining.as_secs().max(1))
        } else {
            None
        }
    }

    /// Clears recorded failures for `ip` after a successful authentication.
    pub fn record_success(&self, ip: IpAddr) {
        let mut guard = self.failures.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(&ip);
    }
}

fn prune_expired(queue: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while let Some(&ts) = queue.front() {
        if now.saturating_duration_since(ts) >= window {
            queue.pop_front();
        } else {
            break;
        }
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_verifies_revokes_and_rejects_owner_tokens() {
        let store = AgentTokenStore::new();
        let issued = store
            .issue_token(IssueAgentTokenOptions {
                agent_id: "agent-alpha".to_string(),
                label: Some("Alpha".to_string()),
                scopes: AgentTokenScope {
                    allow_keeper_fill: true,
                    allow_lan_targets: false,
                    allow_file_upload: true,
                },
                is_admin: false,
                token_id: None,
                ttl_secs: Some(3600),
            })
            .unwrap();

        assert!(is_valid_agent_token(issued.token.as_str()));
        let auth = store.verify_token(issued.token.as_str()).unwrap();
        assert_eq!(auth.agent_id, "agent-alpha");
        assert!(auth.scopes.allow_keeper_fill);
        assert!(!auth.scopes.allow_lan_targets);
        assert!(auth.scopes.allow_file_upload);

        // Cross-plane Owner token must NEVER authenticate on Agent Plane.
        let fake_owner = format!("fown_{}", "a".repeat(64));
        assert!(store.verify_token(&fake_owner).is_none());

        // Expired token rejected.
        let future = Utc::now() + chrono::Duration::seconds(7200);
        assert!(store
            .verify_token_at(issued.token.as_str(), future)
            .is_none());

        // Revoked token rejected.
        assert!(store.revoke_token(&issued.record.token_id));
        assert!(store.verify_token(issued.token.as_str()).is_none());
    }

    #[test]
    fn owner_only_sessions_are_inaccessible_even_to_admin_agents() {
        let store = AgentTokenStore::new();
        let admin = store
            .issue_token(IssueAgentTokenOptions {
                agent_id: "admin".to_string(),
                is_admin: true,
                ..Default::default()
            })
            .unwrap();
        let worker = store
            .issue_token(IssueAgentTokenOptions {
                agent_id: "worker".to_string(),
                is_admin: false,
                ..Default::default()
            })
            .unwrap();

        let admin_auth = store.verify_token(admin.token.as_str()).unwrap();
        let worker_auth = store.verify_token(worker.token.as_str()).unwrap();

        store
            .mark_owner_only_session("phone_0123456789abcdef", true)
            .unwrap();
        assert!(!store.can_access_session(&admin_auth, "phone_0123456789abcdef", None, false));
        assert!(!store.can_access_session(&worker_auth, "phone_0123456789abcdef", None, false));
        assert!(!store.can_access_session(&admin_auth, "phone_fedcba9876543210", None, true));

        // Exclusive ownership isolates non-admin tokens.
        store
            .register_owned_session(&worker_auth.token_id, "phone_1111222233334444")
            .unwrap();
        let other = store
            .issue_token(IssueAgentTokenOptions {
                agent_id: "other".to_string(),
                ..Default::default()
            })
            .unwrap();
        let other_auth = store.verify_token(other.token.as_str()).unwrap();
        assert!(store.can_access_session(&worker_auth, "phone_1111222233334444", None, false));
        assert!(!store.can_access_session(&other_auth, "phone_1111222233334444", None, false));
        assert!(store.can_access_session(&admin_auth, "phone_1111222233334444", None, false));
    }
}

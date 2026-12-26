//! Structured error types matching Fish Owner Plane v1.2 and Agent Plane error contracts.

use http::StatusCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Convenience result alias for Koi operations.
pub type KoiResult<T> = Result<T, KoiError>;

/// Structured wire error payload returned by Owner Plane and Agent Plane endpoints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorPayload {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Top-level JSON error envelope (`{ "ok": false, "error": { ... } }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorEnvelope {
    pub ok: bool,
    pub error: ErrorPayload,
}

/// Unified domain error type across all Koi crates.
#[derive(Debug, Error)]
pub enum KoiError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("scope denied: {0}")]
    ScopeDenied(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("session closed: {0}")]
    SessionClosed(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("stale ref: {0}")]
    StaleRef(String),

    #[error("keeper fill active: {0}")]
    KeeperFillActive(String),

    #[error("takeover already held: {0}")]
    TakeoverAlreadyHeld(String),

    #[error("takeover required: {0}")]
    TakeoverRequired(String),

    #[error("human control active: {0}")]
    HumanControlActive(String),

    #[error("needs human: {0}")]
    NeedsHuman(String),

    #[error("session paused: {0}")]
    SessionPaused(String),

    #[error("protocol version mismatch: {0}")]
    ProtocolVersionMismatch(String),

    #[error("rate limited: {message}")]
    RateLimited {
        message: String,
        retry_after_secs: Option<u64>,
    },

    #[error("backend error: {0}")]
    BackendError(String),

    #[error("portal error: {0}")]
    PortalError(String),

    #[error("keeper error: {0}")]
    KeeperError(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("not implemented: {0}")]
    NotImplemented(String),

    #[error("internal error: {0}")]
    InternalError(String),
}

impl KoiError {
    /// Structured machine-readable error code.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::ScopeDenied(_) => "scope_denied",
            Self::NotFound(_) => "not_found",
            Self::SessionNotFound(_) => "session_not_found",
            Self::SessionClosed(_) => "session_closed",
            Self::InvalidInput(_) => "invalid_input",
            Self::StaleRef(_) => "stale_ref",
            Self::KeeperFillActive(_) => "keeper_fill_active",
            Self::TakeoverAlreadyHeld(_) => "takeover_already_held",
            Self::TakeoverRequired(_) => "takeover_required",
            Self::HumanControlActive(_) => "human_control_active",
            Self::NeedsHuman(_) => "needs_human",
            Self::SessionPaused(_) => "session_paused",
            Self::ProtocolVersionMismatch(_) => "protocol_version_mismatch",
            Self::RateLimited { .. } => "rate_limited",
            Self::BackendError(_) => "backend_error",
            Self::PortalError(_) => "portal_error",
            Self::KeeperError(_) => "keeper_error",
            Self::Timeout(_) => "timeout",
            Self::NotImplemented(_) => "internal_error",
            Self::InternalError(_) => "internal_error",
        }
    }

    /// Strict Fish Owner Plane `v1.2` error code (`OwnerErrorCodeSchema` allowlist).
    pub const fn owner_error_code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) | Self::ScopeDenied(_) => "forbidden",
            Self::NotFound(_) => "not_found",
            Self::SessionNotFound(_) => "session_not_found",
            Self::SessionClosed(_) => "session_closed",
            Self::KeeperFillActive(_) => "keeper_fill_active",
            Self::HumanControlActive(_) => "human_control_active",
            Self::TakeoverAlreadyHeld(_) => "takeover_already_held",
            Self::ProtocolVersionMismatch(_) => "protocol_version_mismatch",
            Self::RateLimited { .. } => "rate_limited",
            Self::StaleRef(_)
            | Self::TakeoverRequired(_)
            | Self::NeedsHuman(_)
            | Self::SessionPaused(_)
            | Self::BackendError(_)
            | Self::PortalError(_)
            | Self::KeeperError(_)
            | Self::Timeout(_)
            | Self::NotImplemented(_)
            | Self::InternalError(_) => "internal_error",
        }
    }

    /// HTTP status code associated with this error.
    pub const fn http_status(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::ScopeDenied(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) | Self::SessionNotFound(_) => StatusCode::NOT_FOUND,
            Self::InvalidInput(_) => StatusCode::BAD_REQUEST,
            Self::StaleRef(_)
            | Self::KeeperFillActive(_)
            | Self::TakeoverAlreadyHeld(_)
            | Self::TakeoverRequired(_)
            | Self::HumanControlActive(_)
            | Self::NeedsHuman(_)
            | Self::SessionPaused(_)
            | Self::SessionClosed(_) => StatusCode::CONFLICT,
            Self::ProtocolVersionMismatch(_) => StatusCode::UPGRADE_REQUIRED,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::BackendError(_) | Self::PortalError(_) | Self::KeeperError(_) => {
                StatusCode::BAD_GATEWAY
            }
            Self::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
            Self::NotImplemented(_) => StatusCode::NOT_IMPLEMENTED,
            Self::InternalError(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Whether the caller may safely retry the failed operation.
    pub const fn retryable(&self) -> bool {
        matches!(
            self,
            Self::StaleRef(_)
                | Self::KeeperFillActive(_)
                | Self::RateLimited { .. }
                | Self::BackendError(_)
                | Self::PortalError(_)
                | Self::KeeperError(_)
                | Self::Timeout(_)
        )
    }

    /// Optional `Retry-After` duration in seconds for rate-limited responses.
    pub const fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::RateLimited {
                retry_after_secs, ..
            } => *retry_after_secs,
            _ => None,
        }
    }

    /// Builds a JSON error envelope using the general `error_code()`.
    pub fn to_envelope(&self) -> ErrorEnvelope {
        ErrorEnvelope {
            ok: false,
            error: ErrorPayload {
                code: self.error_code().to_string(),
                message: self.to_string(),
                retryable: self.retryable(),
                details: None,
            },
        }
    }

    /// Builds a JSON error envelope conforming strictly to Fish Owner Plane `OwnerErrorCodeSchema`.
    pub fn to_owner_envelope(&self) -> ErrorEnvelope {
        ErrorEnvelope {
            ok: false,
            error: ErrorPayload {
                code: self.owner_error_code().to_string(),
                message: self.to_string(),
                retryable: self.retryable(),
                details: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_statuses_and_retryable_match_contract() {
        let cases: Vec<(KoiError, &str, StatusCode, bool)> = vec![
            (
                KoiError::Unauthorized("bad token".into()),
                "unauthorized",
                StatusCode::UNAUTHORIZED,
                false,
            ),
            (
                KoiError::Forbidden("origin header".into()),
                "forbidden",
                StatusCode::FORBIDDEN,
                false,
            ),
            (
                KoiError::NotFound("missing".into()),
                "not_found",
                StatusCode::NOT_FOUND,
                false,
            ),
            (
                KoiError::InvalidInput("bad arg".into()),
                "invalid_input",
                StatusCode::BAD_REQUEST,
                false,
            ),
            (
                KoiError::StaleRef("epoch mismatch".into()),
                "stale_ref",
                StatusCode::CONFLICT,
                true,
            ),
            (
                KoiError::KeeperFillActive("fill running".into()),
                "keeper_fill_active",
                StatusCode::CONFLICT,
                true,
            ),
            (
                KoiError::TakeoverAlreadyHeld("held".into()),
                "takeover_already_held",
                StatusCode::CONFLICT,
                false,
            ),
            (
                KoiError::TakeoverRequired("lease required".into()),
                "takeover_required",
                StatusCode::CONFLICT,
                false,
            ),
            (
                KoiError::SessionPaused("paused".into()),
                "session_paused",
                StatusCode::CONFLICT,
                false,
            ),
            (
                KoiError::ProtocolVersionMismatch("expected 1".into()),
                "protocol_version_mismatch",
                StatusCode::UPGRADE_REQUIRED,
                false,
            ),
            (
                KoiError::RateLimited {
                    message: "too many auth failures".into(),
                    retry_after_secs: Some(60),
                },
                "rate_limited",
                StatusCode::TOO_MANY_REQUESTS,
                true,
            ),
            (
                KoiError::BackendError("docker down".into()),
                "backend_error",
                StatusCode::BAD_GATEWAY,
                true,
            ),
            (
                KoiError::PortalError("unreachable".into()),
                "portal_error",
                StatusCode::BAD_GATEWAY,
                true,
            ),
            (
                KoiError::KeeperError("pipe closed".into()),
                "keeper_error",
                StatusCode::BAD_GATEWAY,
                true,
            ),
            (
                KoiError::InternalError("unexpected".into()),
                "internal_error",
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
            ),
        ];

        for (err, expected_code, expected_status, expected_retryable) in cases {
            assert_eq!(err.error_code(), expected_code);
            assert_eq!(err.http_status(), expected_status);
            assert_eq!(err.retryable(), expected_retryable);
            let env = err.to_envelope();
            assert!(!env.ok);
            assert_eq!(env.error.code, expected_code);
            assert_eq!(env.error.retryable, expected_retryable);
        }
    }
}

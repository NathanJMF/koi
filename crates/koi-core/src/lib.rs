//! Shared domain types, configuration, origin mapping, viewport scaling, validation,
//! secret redaction, Fish Owner Plane v1.2 wire DTOs, and cross-crate traits for Koi.

pub mod config;
pub mod error;
pub mod origin_map;
pub mod redactor;
pub mod session;
pub mod traits;
pub mod validate;
pub mod viewport;

pub use config::KoiConfig;
pub use error::{ErrorEnvelope, ErrorPayload, KoiError, KoiResult};
pub use origin_map::{
    fallback_origin_for_package, is_valid_keeper_dns_host, normalize_https_origin, OriginMapper,
    BUILTIN_ORIGINS,
};
pub use redactor::{Redactor, REDACTED_PLACEHOLDER};
pub use session::{
    generate_session_id, ActivityEvent, ActivityEventKind, AdblockEngineStatus, AdblockStats,
    AgentPointerAction, AgentPointerBox, AgentPointerEvent, AgentTokenScope, BoundingBox,
    ConsumerPairState, ConsumerPairStatus, FrameData, ImeStatus, KeychainStorage, NeedsHumanReason,
    NodeMetrics, OwnerNodeInfo, OwnerTokenInfo, OwnerTokenKind, PrivacyMaskEvent, SessionState,
    SessionSummary, StreamTier, TakeoverRevokedPayload, TakeoverRevokedReason,
    TakeoverStatePayload, TakeoverStatus, UiNode, UiTree, AGENT_POINTER_TAB_ID, KOI_FISH_VERSION,
    KOI_OWNER_CAPABILITIES, OWNER_PROTOCOL_HEADER, OWNER_PROTOCOL_MAJOR, OWNER_PROTOCOL_MINOR,
    OWNER_WS_SUBPROTOCOL,
};
pub use traits::{
    AdbDevice, AdbExec, AttachPhoneRequest, BackendKind, CreateSessionRequest, FillSecretRequest,
    FillSecretResult, FocusTarget, FrameSource, GlobalAction, HumanResolution, KeeperBridge,
    NavigateAction, PhoneBackend, PhoneCreateOptions, PhoneInstance, PhoneInstanceStatus,
    PhoneStatusDetail, PortalClient, PortalHealth, PrivacyMaskSink, RedeemedSecret, RemoteInput,
    SecretField, SessionController, SessionEvent, SessionEventBus, SwipeDirection, TouchAction,
};
pub use validate::{
    is_loopback_host, is_non_public_ipv4, is_non_public_ipv6, is_valid_agent_token,
    is_valid_owner_token, is_valid_portal_token, is_valid_secret_ref, posix_single_quote,
    validate_adb_serial, validate_android_package, validate_canonical_cidr, validate_http_url,
    validate_media_extension, validate_media_filename, validate_navigation_url, validate_node_id,
    validate_scrcpy_version, validate_session_id, ALLOWED_MEDIA_EXTENSIONS,
};
pub use viewport::{
    Viewport, ViewportScaler, MAX_VIEWPORT_HEIGHT, MAX_VIEWPORT_WIDTH, MIN_VIEWPORT_HEIGHT,
    MIN_VIEWPORT_WIDTH,
};

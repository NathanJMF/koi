//! Fish Owner Plane `v1.2` HTTPS/WSS server (TLS 1.3 `ring`), exact 22-byte binary `FT` frames,
//! Owner auth/CIDR/rate-limiting, takeover leases with grace reattach, and Fishtank `v0.4.2` pairing.

pub mod auth;
pub mod binary_frame;
pub mod server;
pub mod takeover;
pub mod tls;
pub mod ws_hub;

pub use auth::{
    authenticate_owner_request, build_allowed_hosts, canonicalize_peer_ip, check_peer_ip,
    extract_host_from_header, has_query_token_param, is_allowed_host, parse_bearer_token,
    validate_owner_protocol_header, AuthRateLimiter, AuthRejection, AuthenticatedOwnerToken,
    OwnerAuthContext, OwnerAuthMethod, OwnerSecurityPolicy, RateLimitStatus, TokenRegistry,
    TokenSyncListener, AGENT_TOKEN_PREFIX, DEFAULT_AUTH_RATE_LIMIT_MAX_FAILURES,
    DEFAULT_AUTH_RATE_LIMIT_MAX_TRACKED_IPS, DEFAULT_AUTH_RATE_LIMIT_WINDOW_SECS,
    DEFAULT_MAX_BODY_BYTES, OWNER_TOKEN_PREFIX,
};
pub use binary_frame::{
    decode_binary_frame, encode_binary_frame, BinaryFrameError, BinaryFrameErrorCode,
    DecodedBinaryFrame, EncodeBinaryFrameInput, BINARY_FRAME_FLAG_IMMEDIATE,
    BINARY_FRAME_FLAG_TAKEOVER, BINARY_FRAME_FLAG_WEBP, BINARY_FRAME_HEADER_FIXED_BYTES,
    BINARY_FRAME_MAGIC, BINARY_FRAME_MAX_PAYLOAD_BYTES, BINARY_FRAME_MAX_SESSION_ID_BYTES,
    BINARY_FRAME_MIN_BYTES, BINARY_FRAME_MIN_SESSION_ID_BYTES, BINARY_FRAME_VERSION,
};
pub use server::{format_fishtank_nodes_snippet, OwnerPlaneServer, OwnerServerConfig};
pub use takeover::{
    InputTranslator, OwnerInputCommand, RemoteKeyInput, RemoteMouseInput, TakeoverAcquired,
    TakeoverEvent, TakeoverManager, TakeoverReleased, DEFAULT_TAKEOVER_GRACE_MS,
    DEFAULT_TAKEOVER_LEASE_MS, INPUT_MODIFIER_ALT, INPUT_MODIFIER_CTRL, INPUT_MODIFIER_META,
    INPUT_MODIFIER_SHIFT, LONG_PRESS_THRESHOLD_MS, MAX_HUMAN_NOTE_LEN, MAX_TAKEOVER_ID_LEN,
    MIN_TAKEOVER_ID_LEN, PAUSE_REASON_GRACE_EXPIRED, PAUSE_REASON_LEASE_EXPIRED,
    TAP_MAX_DISPLACEMENT_PX,
};
pub use tls::{
    build_tls13_server_config, compute_cert_sha256, ensure_ring_crypto_provider,
    generate_self_signed_node_cert, load_or_generate_node_cert, ring_crypto_provider,
    GeneratedNodeCert, TlsBootstrapOptions, TlsCertMaterial, DEFAULT_RENEW_BEFORE_DAYS,
    FISH_NODE_OU, MAX_CERT_VALIDITY_DAYS,
};
pub use ws_hub::{
    NodeInfoProvider, OwnerWsHub, OwnerWsHubConfig, DEFAULT_HELLO_TIMEOUT_MS,
    DEFAULT_MAX_OUTBOUND_QUEUE_BYTES, DEFAULT_MAX_WS_CLIENTS, DEFAULT_METRICS_INTERVAL_MS,
    DEFAULT_WEDGED_SOCKET_TIMEOUT_MS, DEFAULT_WS_MAX_PAYLOAD_BYTES,
};

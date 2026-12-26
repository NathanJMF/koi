//! Keeper v0.5.0 IPC client (UDS + Named Pipe) and non-preemptible `keeper_fill` coordinator.

pub mod client;
pub mod injector;
pub mod ipc;

pub use client::{KeeperClient, KeeperClientConfig, MAX_REDEEMED_SECRET_BYTES};
pub use injector::{
    FillSessionContext, KeeperFillConfig, KeeperFillCoordinator, DEFAULT_IME_POLL_INTERVAL,
    DEFAULT_IME_READY_TIMEOUT, DEFAULT_POST_FILL_SETTLE,
};
pub use ipc::{
    format_windows_pipe_path, resolve_broker_endpoint, resolve_consumer_endpoint,
    resolve_unix_socket_path, send_ndjson_request, validate_windows_sid, IpcError,
    BROKER_PIPE_PREFIX, BROKER_SOCKET_NAME, CONSUMER_PIPE_PREFIX, CONSUMER_SOCKET_NAME,
    DEFAULT_CONNECT_PAIR_TIMEOUT, DEFAULT_REDEEM_TIMEOUT, KEEPER_BROKER_PIPE_ENV,
    KEEPER_OWNER_SID_ENV, KOI_KEEPER_CONSUMER_PIPE_ENV, MAX_RESPONSE_LINE_BYTES,
};

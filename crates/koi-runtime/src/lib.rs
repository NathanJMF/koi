//! Koi Android agent runtime library & daemon orchestration (`koi-runtime`).

pub mod bootstrap;
pub mod controller;
pub mod runtime;

pub use bootstrap::{
    discover_portal_apk, discover_scrcpy_and_ffmpeg, ensure_data_dir, load_or_create_agent_token,
    load_or_create_owner_token, write_runtime_discovery, RuntimeDiscoveryFile,
};
pub use controller::{DeferredPrivacySink, RuntimeSessionController};
pub use runtime::{KoiRuntime, RuntimeStartOptions};

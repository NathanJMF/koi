//! Cross-slice async traits and orchestration contracts connecting all Koi workspace crates.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use crate::error::KoiResult;
use crate::session::{
    ActivityEvent, AgentPointerEvent, BoundingBox, ConsumerPairStatus, FrameData, ImeStatus,
    NeedsHumanReason, PrivacyMaskEvent, SessionState, SessionSummary, UiTree,
};
use crate::viewport::{Viewport, ViewportScaler};

// ---------------------------------------------------------------------------
// ADB Execution Trait (`koi-adb`)
// ---------------------------------------------------------------------------

/// Metadata for a single device returned by `adb devices -l`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdbDevice {
    pub serial: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_id: Option<String>,
}

/// Low-level validated ADB command execution interface.
#[async_trait]
pub trait AdbExec: Send + Sync {
    /// Lists attached ADB devices (`adb devices -l`).
    async fn devices(&self) -> KoiResult<Vec<AdbDevice>>;

    /// Runs `adb -s <serial> shell` with POSIX-single-quoted arguments.
    async fn shell(&self, serial: &str, args: &[&str]) -> KoiResult<String>;

    /// Runs `adb -s <serial> shell <command>` where the caller has already validated and quoted
    /// any dynamic tokens using [`crate::validate::posix_single_quote`].
    async fn shell_raw(&self, serial: &str, command: &str) -> KoiResult<String>;

    /// Runs `adb -s <serial> exec-out` and returns raw stdout bytes.
    async fn exec_out(&self, serial: &str, args: &[&str]) -> KoiResult<Vec<u8>>;

    /// Runs `adb -s <serial> exec-in <command>` piping `stdin` directly to the device process
    /// (used for zero-argv Tier 1 token provisioning via `run-as`).
    async fn exec_in(&self, serial: &str, command: &str, stdin: &[u8]) -> KoiResult<String>;

    /// Pushes a host file to a remote device path via argv-only `adb -s <serial> push`.
    async fn push(&self, serial: &str, local_path: &Path, remote_path: &str) -> KoiResult<()>;

    /// Creates an ADB port forward (`adb -s <serial> forward <local_spec> <remote_spec>`).
    /// Returns the bound local TCP port (e.g., when `local_spec == "tcp:0"`).
    async fn forward(&self, serial: &str, local_spec: &str, remote_spec: &str) -> KoiResult<u16>;

    /// Removes a previously created ADB port forward (`adb -s <serial> forward --remove <local_spec>`).
    async fn forward_remove(&self, serial: &str, local_spec: &str) -> KoiResult<()>;

    /// Installs or upgrades an APK (`adb -s <serial> install -r -g <apk_path>`).
    async fn install(&self, serial: &str, apk_path: &Path) -> KoiResult<()>;

    /// Reads an Android system property (`getprop <prop>`).
    async fn getprop(&self, serial: &str, prop: &str) -> KoiResult<String>;

    /// Connects ADB over TCP (`adb connect <addr>`).
    async fn connect(&self, addr: &str) -> KoiResult<()>;

    /// Disconnects a TCP ADB target (`adb disconnect <addr>`).
    async fn disconnect(&self, addr: &str) -> KoiResult<()>;

    /// Requests graceful emulator shutdown (`adb -s <serial> emu kill`).
    async fn emu_kill(&self, serial: &str) -> KoiResult<()>;
}

// ---------------------------------------------------------------------------
// Portal APK Client Trait (`koi-adb` <-> `dev.koi.portal`)
// ---------------------------------------------------------------------------

/// Health response returned by `dev.koi.portal` `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortalHealth {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub accessibility_ready: bool,
    #[serde(default)]
    pub ime_ready: bool,
}

/// Low-level touch event phase dispatched to `POST /v1/action/touch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchAction {
    Down,
    Move,
    Up,
    Cancel,
}

/// Global Android navigation actions dispatched to `POST /v1/action/global`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalAction {
    Back,
    Home,
    Recents,
    Notifications,
    QuickSettings,
    PowerDialog,
}

/// Target selector for `POST /v1/action/focus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FocusTarget {
    NodeIndex(usize),
    ResourceId(String),
    Bounds(BoundingBox),
}

/// Mutually authenticated loopback RPC client for the on-device `dev.koi.portal` APK.
#[async_trait]
pub trait PortalClient: Send + Sync {
    async fn health(&self) -> KoiResult<PortalHealth>;
    async fn get_tree(&self) -> KoiResult<UiTree>;
    async fn tap(&self, x: i32, y: i32) -> KoiResult<()>;
    async fn long_press(&self, x: i32, y: i32, duration_ms: u32) -> KoiResult<()>;
    async fn swipe(&self, x1: i32, y1: i32, x2: i32, y2: i32, duration_ms: u32) -> KoiResult<()>;
    async fn touch(&self, action: TouchAction, x: i32, y: i32) -> KoiResult<()>;
    async fn global_action(&self, action: GlobalAction) -> KoiResult<()>;
    async fn key_event(&self, key: &str) -> KoiResult<()>;
    async fn focus_node(&self, target: FocusTarget) -> KoiResult<()>;
    async fn app_launch(&self, package: &str) -> KoiResult<()>;
    async fn open_url(&self, url: &str) -> KoiResult<()>;
    async fn media_scan(&self, remote_path: &str) -> KoiResult<()>;
    async fn ime_status(&self) -> KoiResult<ImeStatus>;

    /// Commits non-secret text via `KoiImeService` (`phone_type` / human takeover `insertText`).
    async fn ime_commit_text(&self, text: &str, clear: bool) -> KoiResult<()>;

    /// Encrypts `secret` with AES-256-GCM (AAD = `expected_package || "\0" || nonce`) and commits
    /// it directly via `KoiImeService`, atomically verifying the active editor package and marking
    /// the focused input node tainted in `KoiAccessibilityService`.
    async fn ime_commit_secret(
        &self,
        expected_package: &str,
        secret: &[u8],
        clear: bool,
        taint_focus: bool,
    ) -> KoiResult<()>;
}

// ---------------------------------------------------------------------------
// Live Frame Source Trait (`koi-adb`)
// ---------------------------------------------------------------------------

/// Live video frame producer (`scrcpy`+FFmpeg or `screencap` fallback) bound to a phone session.
#[async_trait]
pub trait FrameSource: Send + Sync {
    /// Subscribes to live JPEG frames scaled to Fish viewport bounds (`height <= 2160`).
    fn subscribe(&self) -> broadcast::Receiver<FrameData>;

    /// Returns the most recently cached clean frame (never updated while `privacy.mask` is active).
    async fn latest_frame(&self) -> Option<FrameData>;

    /// Captures or awaits an immediate fresh frame.
    async fn capture_now(&self) -> KoiResult<FrameData>;

    /// Current streamed frame dimensions `(stream_width, stream_height)`.
    async fn dimensions(&self) -> (u32, u32);

    /// Adjusts target frame rate pacing (e.g., `thumb` vs `watch` vs `takeover`).
    async fn set_target_fps(&self, fps: u32) -> KoiResult<()>;

    /// Cleanly terminates the capture pipeline and tears down ADB forwards.
    async fn stop(&self) -> KoiResult<()>;
}

// ---------------------------------------------------------------------------
// Phone Lifecycle Backend Trait (`koi-backends`)
// ---------------------------------------------------------------------------

/// Supported Android phone hosting backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Redroid,
    Avd,
    Physical,
}

/// Lifecycle state of a backend-managed phone instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhoneInstanceStatus {
    Stopped,
    Booting,
    Running,
    Error,
}

/// Options for provisioning a new Redroid or AVD phone instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneCreateOptions {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpi: Option<u32>,
}

/// Metadata describing a managed or discovered Android phone instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneInstance {
    pub id: String,
    pub name: String,
    pub backend: BackendKind,
    pub status: PhoneInstanceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
}

/// Lifecycle manager for Redroid (Linux Docker), AVD (cross-OS), or Physical ADB devices.
#[async_trait]
pub trait PhoneBackend: Send + Sync {
    fn kind(&self) -> BackendKind;
    async fn create(&self, opts: PhoneCreateOptions) -> KoiResult<PhoneInstance>;
    async fn start(&self, id: &str) -> KoiResult<PhoneInstance>;
    async fn stop(&self, id: &str) -> KoiResult<()>;
    async fn delete(&self, id: &str) -> KoiResult<()>;
    async fn list(&self) -> KoiResult<Vec<PhoneInstance>>;
    async fn status(&self, id: &str) -> KoiResult<PhoneInstance>;
}

// ---------------------------------------------------------------------------
// Keeper Bridge Trait (`koi-keeper-bridge`)
// ---------------------------------------------------------------------------

/// Allowed KeePass entry fields for Koi `v0.1.0` secret redemption (fail-closed subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretField {
    Password,
    Username,
    Totp,
}

impl SecretField {
    /// Parses an allowlisted Keeper response field string (`password`, `username`, `totp`).
    pub fn parse_allowed(raw: &str) -> Option<Self> {
        match raw {
            "password" => Some(Self::Password),
            "username" => Some(Self::Username),
            "totp" => Some(Self::Totp),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Username => "username",
            Self::Totp => "totp",
        }
    }
}

/// Redeemed Keeper secret payload held strictly in zeroizing RAM.
///
/// The custom `Debug` implementation NEVER prints secret bytes.
#[derive(Clone)]
pub struct RedeemedSecret {
    pub origin: String,
    pub consumer_id: String,
    pub vault_id: String,
    pub entry_id: String,
    pub field: SecretField,
    pub field_name: Option<String>,
    pub value: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for RedeemedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedeemedSecret")
            .field("origin", &self.origin)
            .field("consumer_id", &self.consumer_id)
            .field("vault_id", &self.vault_id)
            .field("entry_id", &self.entry_id)
            .field("field", &self.field)
            .field("field_name", &self.field_name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Client interface to the local unmodified Keeper `v0.5.0` daemon (Broker + Consumer IPC).
#[async_trait]
pub trait KeeperBridge: Send + Sync {
    async fn auto_pair(&self) -> KoiResult<ConsumerPairStatus>;
    async fn pair_status(&self) -> ConsumerPairStatus;
    async fn clear(&self) -> KoiResult<ConsumerPairStatus>;
    async fn ping(&self) -> KoiResult<String>;
    async fn redeem_secret_ref(&self, origin: &str, secret_ref: &str) -> KoiResult<RedeemedSecret>;
}

// ---------------------------------------------------------------------------
// Privacy Mask Sink & Session Event Bus
// ---------------------------------------------------------------------------

/// Broadcast event pushed from runtime/agent/keeper into Owner Plane subscribers.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    SessionUpdated(SessionSummary),
    SessionClosed {
        session_id: String,
        reason: Option<String>,
    },
    PrivacyMask(PrivacyMaskEvent),
    AgentPointer(AgentPointerEvent),
    Activity(ActivityEvent),
}

/// Sink for emitting privacy masks, pointer telemetry, session updates, and activity events.
#[async_trait]
pub trait PrivacyMaskSink: Send + Sync {
    async fn set_privacy_mask(&self, session_id: &str, active: bool, reason: Option<&str>);
    async fn emit_agent_pointer(&self, event: AgentPointerEvent);
    async fn emit_session_updated(&self, summary: SessionSummary);
    async fn emit_session_closed(&self, session_id: &str, reason: Option<&str>);
    async fn emit_activity(&self, event: ActivityEvent);
}

/// Pub/sub event bus connecting session state transitions to the Owner WebSocket Hub.
pub trait SessionEventBus: Send + Sync {
    fn subscribe(&self) -> broadcast::Receiver<SessionEvent>;
    fn publish(&self, event: SessionEvent);
}

// ---------------------------------------------------------------------------
// High-Level Session Controller Trait
// ---------------------------------------------------------------------------

/// Request to create a new managed phone session (from Owner Plane or Agent Plane).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSessionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default)]
    pub owner_only: bool,
    #[serde(default)]
    pub share_with_agents: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Request to attach an existing ADB device serial as a managed session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachPhoneRequest {
    pub serial: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub owner_only: bool,
}

/// Navigation action issued from Owner Plane REST/WS (`input.navigate` / `/navigate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum NavigateAction {
    Back,
    Forward,
    Reload,
    Goto { url: String },
}

/// Cardinal swipe direction for `phone_swipe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwipeDirection {
    Up,
    Down,
    Left,
    Right,
}

/// Translated Owner takeover input event forwarded to the active phone session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RemoteInput {
    Tap {
        x: i32,
        y: i32,
    },
    LongPress {
        x: i32,
        y: i32,
        duration_ms: u32,
    },
    Swipe {
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    },
    GlobalAction {
        action: GlobalAction,
    },
    KeyEvent {
        key: String,
    },
    InsertText {
        text: String,
    },
    Navigate {
        navigate: NavigateAction,
    },
}

/// Result returned to `phone_ask_human` once the owner hands back control or timeout expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HumanResolution {
    pub resolved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_note: Option<String>,
    pub state: SessionState,
    pub ui_epoch: u64,
    pub control_epoch: u64,
}

/// Request to execute a zero-leak Keeper Tier 3 secret injection (`phone_fill_secret`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FillSecretRequest {
    pub session_id: String,
    pub target_ref: String,
    pub secret_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_epoch: Option<u64>,
    #[serde(default)]
    pub clear: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit_ref: Option<String>,
}

/// Scrubbed non-secret result returned after `phone_fill_secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FillSecretResult {
    pub session_id: String,
    pub origin: String,
    pub field: SecretField,
    pub ui_epoch: u64,
    pub secret_tainted: bool,
}

/// Detailed session status returned by `phone_status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneStatusDetail {
    pub summary: SessionSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreground_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapped_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_viewport: Option<Viewport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_viewport: Option<Viewport>,
    pub keeper_status: ConsumerPairStatus,
}

/// High-level session orchestrator bridging Owner Plane, Agent Plane, Keeper injector, and ADB/Portal/Backends.
#[async_trait]
pub trait SessionController: Send + Sync {
    async fn list_sessions(
        &self,
        include_closed: bool,
        include_owner_only: bool,
    ) -> KoiResult<Vec<SessionSummary>>;

    async fn get_session(&self, session_id: &str) -> KoiResult<SessionSummary>;
    async fn get_status(&self, session_id: &str) -> KoiResult<PhoneStatusDetail>;
    async fn create_session(&self, req: CreateSessionRequest) -> KoiResult<SessionSummary>;
    async fn start_session(&self, session_id: &str) -> KoiResult<SessionSummary>;
    async fn stop_session(&self, session_id: &str) -> KoiResult<SessionSummary>;
    async fn close_session(&self, session_id: &str, reason: Option<&str>) -> KoiResult<()>;
    async fn attach_phone(&self, req: AttachPhoneRequest) -> KoiResult<SessionSummary>;
    async fn pause_session(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> KoiResult<SessionSummary>;
    async fn resume_session(&self, session_id: &str) -> KoiResult<SessionSummary>;
    async fn navigate(&self, session_id: &str, action: NavigateAction)
        -> KoiResult<SessionSummary>;

    /// Transitions session to `human_control` (rejecting with `409 keeper_fill_active` if locked)
    /// and returns the updated summary plus Fish-bounded stream viewport.
    async fn enter_human_control(&self, session_id: &str) -> KoiResult<(SessionSummary, Viewport)>;

    /// Releases human control, wakes any `phone_ask_human` waiter, and either pauses or returns to `idle`.
    async fn release_human_control(
        &self,
        session_id: &str,
        human_note: Option<String>,
        pause: bool,
    ) -> KoiResult<SessionSummary>;

    /// Dispatches a translated Owner remote input event to the active phone.
    async fn dispatch_remote_input(&self, session_id: &str, input: RemoteInput) -> KoiResult<()>;

    /// Parks session in `needs_human` (triggering Fishtank Slot #1 jump) and waits for owner handback.
    async fn request_human(
        &self,
        session_id: &str,
        reason: NeedsHumanReason,
        message: String,
        timeout_ms: u64,
    ) -> KoiResult<HumanResolution>;

    /// Returns the authenticated Portal client for a running session.
    async fn get_portal(&self, session_id: &str) -> KoiResult<Arc<dyn PortalClient>>;

    /// Returns the live frame source for a running session.
    async fn get_frame_source(&self, session_id: &str) -> KoiResult<Arc<dyn FrameSource>>;

    /// Returns the current [`ViewportScaler`] for a running session.
    async fn get_viewport_scaler(&self, session_id: &str) -> KoiResult<ViewportScaler>;

    /// Returns the validated ADB serial bound to a session.
    async fn get_adb_serial(&self, session_id: &str) -> KoiResult<String>;

    /// Executes the non-preemptible 8-step Keeper Tier 3 zero-leak secret injection sequence.
    async fn fill_secret(&self, req: FillSecretRequest) -> KoiResult<FillSecretResult>;

    /// Safely pushes a validated local media file to `/sdcard/DCIM/Koi/` and scans MediaStore.
    /// Returns the remote device path.
    async fn push_media(&self, session_id: &str, local_path: &Path) -> KoiResult<String>;

    /// Increments and returns the session's `ui_epoch` (`ariaEpoch`).
    async fn bump_ui_epoch(&self, session_id: &str) -> KoiResult<u64>;

    /// Returns recent scrubbed activity events, optionally filtered to a single session.
    async fn recent_activity(
        &self,
        session_id: Option<&str>,
        limit: usize,
    ) -> KoiResult<Vec<ActivityEvent>>;

    /// Current count of non-closed sessions.
    async fn active_session_count(&self) -> usize;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redeemed_secret_debug_never_leaks_bytes() {
        let secret = RedeemedSecret {
            origin: "https://www.tiktok.com".to_string(),
            consumer_id: "koi".to_string(),
            vault_id: "00000000-0000-0000-0000-000000000001".to_string(),
            entry_id: "00000000-0000-0000-0000-000000000002".to_string(),
            field: SecretField::Password,
            field_name: Some("Password".to_string()),
            value: Zeroizing::new(b"UltraSecretPassword99!".to_vec()),
        };
        let rendered = format!("{secret:?}");
        assert!(!rendered.contains("UltraSecretPassword99!"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn secret_field_allowlist_rejects_disallowed_fields() {
        assert_eq!(
            SecretField::parse_allowed("password"),
            Some(SecretField::Password)
        );
        assert_eq!(
            SecretField::parse_allowed("username"),
            Some(SecretField::Username)
        );
        assert_eq!(SecretField::parse_allowed("totp"), Some(SecretField::Totp));
        assert_eq!(SecretField::parse_allowed("file"), None);
        assert_eq!(SecretField::parse_allowed("url"), None);
        assert_eq!(SecretField::parse_allowed("attr"), None);
    }
}

//! Session state machine, Fish Owner Plane v1.2 wire DTOs, UI tree, and frame types.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use uuid::Uuid;

use crate::viewport::Viewport;

/// Fish Owner Plane protocol major version implemented by Koi.
pub const OWNER_PROTOCOL_MAJOR: u32 = 1;
/// Fish Owner Plane protocol minor version implemented by Koi.
pub const OWNER_PROTOCOL_MINOR: u32 = 2;
/// Required HTTP header name carrying the Fish Owner protocol major version.
pub const OWNER_PROTOCOL_HEADER: &str = "x-fish-protocol";
/// Required WebSocket subprotocol for `/ws/v1/owner`.
pub const OWNER_WS_SUBPROTOCOL: &str = "fish-owner.v1";
/// Version identifier reported in `OwnerNodeInfo.fishVersion`.
pub const KOI_FISH_VERSION: &str = "0.1.0-koi";
/// Static tab identifier emitted on `agent.pointer` events while omitting `tabs.v1` and `activeTabId`.
pub const AGENT_POINTER_TAB_ID: &str = "tab_main";
/// Fish Owner Plane capabilities advertised by Koi (intentionally omits `"tabs.v1"`).
pub const KOI_OWNER_CAPABILITIES: &[&str] = &[
    "stream.binary.v1",
    "stream.tiers.v1",
    "takeover.lease.v1",
    "pointer.v1",
];

/// Generates an opaque random session ID (`phone_<16-hex>`), never derived from ADB serials.
pub fn generate_session_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("phone_{}", hex::encode(bytes))
}

/// Lifecycle & human-coordination state machine matching Fish `SessionStateSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Idle,
    Working,
    KeeperFill,
    NeedsHuman,
    HumanControl,
    Paused,
    Closed,
}

/// Structured reasons why a session enters `needs_human`, matching Fish `NeedsHumanReasonSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeedsHumanReason {
    TlsPin,
    Captcha,
    Mfa,
    Payment,
    AgentRequest,
    #[serde(rename = "auth_401")]
    Auth401,
}

/// Public session tile summary conforming verbatim to Fish `v1.2` `SessionSummarySchema`.
///
/// Invariants:
/// - `tabs` and `activeTabId` are intentionally omitted so Fishtank hides browser tab chrome.
/// - `origin` is always serialized (`null` when `url == "about:blank"`).
/// - `updatedAt` is always present (RFC 3339 UTC).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummary {
    pub session_id: String,
    pub title: String,
    pub url: String,
    pub origin: Option<String>,
    pub state: SessionState,
    pub needs_human_reason: Option<NeedsHumanReason>,
    pub needs_human_message: Option<String>,
    pub secret_tainted: bool,
    pub control_epoch: u64,
    pub aria_epoch: u64,
    pub parent_session_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adblock_blocked_count: Option<u64>,
    pub pause_reason: Option<String>,
    pub owner_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<Viewport>,
}

impl SessionSummary {
    /// Creates a new idle phone session summary initialized to `about:blank` (`origin: null`).
    pub fn new_phone(
        session_id: String,
        label: Option<String>,
        owner_only: bool,
        viewport: Option<Viewport>,
    ) -> Self {
        let now = Utc::now();
        let title = label
            .as_deref()
            .map(|l| format!("{l} — Home"))
            .unwrap_or_else(|| "Android Phone — Home".to_string());
        Self {
            session_id,
            title,
            url: "about:blank".to_string(),
            origin: None,
            state: SessionState::Idle,
            needs_human_reason: None,
            needs_human_message: None,
            secret_tainted: false,
            control_epoch: 0,
            aria_epoch: 0,
            parent_session_id: None,
            created_at: now,
            updated_at: now,
            last_activity_at: Some(now),
            label,
            adblock_blocked_count: Some(0),
            pause_reason: None,
            owner_only,
            viewport,
        }
    }

    /// Updates `url`, `origin`, `title`, and activity timestamps for the active foreground app.
    ///
    /// When `mapped_origin` is `None` (launcher/lockscreen), sets `url = "about:blank"` and
    /// `origin = None` (JSON `null`) per Fish `v1.2` contract invariants.
    pub fn set_foreground(&mut self, app_label: Option<&str>, mapped_origin: Option<String>) {
        let phone_name = self.label.as_deref().unwrap_or("Android Phone");
        match mapped_origin {
            Some(origin) => {
                let clean = origin.trim_end_matches('/').to_string();
                self.url = format!("{clean}/");
                self.origin = Some(clean);
                self.title = match app_label {
                    Some(app) if !app.is_empty() => format!("{phone_name} — {app}"),
                    _ => phone_name.to_string(),
                };
            }
            None => {
                self.url = "about:blank".to_string();
                self.origin = None;
                self.title = match app_label {
                    Some(app) if !app.is_empty() => format!("{phone_name} — {app}"),
                    _ => format!("{phone_name} — Home"),
                };
            }
        }
        self.touch();
    }

    /// Updates `updated_at` and `last_activity_at` to `Utc::now()`.
    pub fn touch(&mut self) {
        let now = Utc::now();
        self.updated_at = now;
        self.last_activity_at = Some(now);
    }
}

/// Adblock engine operational status matching Fish `AdblockEngineStatusSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdblockEngineStatus {
    Ready,
    Disabled,
    Refreshing,
    Degraded,
    Error,
}

/// Runtime adblock snapshot matching Fish `AdblockStatsSchema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdblockStats {
    pub enabled: bool,
    pub status: AdblockEngineStatus,
    pub total_blocked: u64,
    pub malware_blocked: u64,
    pub ads_blocked: u64,
    pub malware_rule_count: u64,
    pub ads_rule_count: u64,
    pub last_refreshed_at: Option<DateTime<Utc>>,
    pub bypass_domains: Vec<String>,
    pub allow_malware_domains: Vec<String>,
}

impl AdblockStats {
    /// Disabled adblock metrics stub returned by Koi Owner Plane endpoints.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            status: AdblockEngineStatus::Disabled,
            total_blocked: 0,
            malware_blocked: 0,
            ads_blocked: 0,
            malware_rule_count: 0,
            ads_rule_count: 0,
            last_refreshed_at: None,
            bypass_domains: Vec::new(),
            allow_malware_domains: Vec::new(),
        }
    }
}

impl Default for AdblockStats {
    fn default() -> Self {
        Self::disabled()
    }
}

/// Keeper Consumer Pipe pairing state matching Fish `ConsumerPairStateSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerPairState {
    Unpaired,
    PairedRam,
    PairedKeychain,
    PipeUnreachable,
    AuthFailed,
}

/// Storage mode for Keeper consumer secret matching Fish `ConsumerPairStatusSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeychainStorage {
    RamOnly,
    OsKeychain,
}

/// Pairing and connectivity status between Koi and Keeper `v0.5.0`, matching Fish `ConsumerPairStatusSchema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsumerPairStatus {
    pub state: ConsumerPairState,
    pub consumer_id: Option<String>,
    pub pipe_path: Option<String>,
    pub keychain_storage: KeychainStorage,
    pub keeper_version: Option<String>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
}

impl ConsumerPairStatus {
    /// Default unpaired status before Keeper auto-pairing runs.
    pub fn unpaired(consumer_id: Option<String>, pipe_path: Option<String>) -> Self {
        Self {
            state: ConsumerPairState::Unpaired,
            consumer_id,
            pipe_path,
            keychain_storage: KeychainStorage::RamOnly,
            keeper_version: None,
            last_checked_at: None,
            error_message: None,
        }
    }
}

/// Node metadata snapshot matching all 15 required fields of Fish `v1.2` `OwnerNodeInfoSchema`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerNodeInfo {
    pub node_id: String,
    pub node_name: String,
    pub fish_version: String,
    pub protocol_major: u32,
    pub protocol_minor: u32,
    pub capabilities: Vec<String>,
    pub hostname: String,
    pub platform: String,
    pub arch: String,
    pub keeper_status: ConsumerPairStatus,
    pub trusted_lan_cidrs: Vec<String>,
    pub adblock: AdblockStats,
    pub uptime_sec: f64,
    pub active_sessions: u32,
    pub max_sessions: u32,
}

/// Event categories matching Fish `ActivityEventKindSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityEventKind {
    SessionOpened,
    SessionClosed,
    Navigation,
    ToolCall,
    ToolResult,
    ToolError,
    KeeperFill,
    TlsPinRequested,
    TlsPinResolved,
    LanTrustedCidr,
    NeedsHuman,
    HumanTakeover,
    HumanHandback,
    Dialog,
    Download,
    SecurityBlock,
    PopupOpened,
    AdblockBlocked,
    SessionPaused,
    SessionResumed,
    TabOpened,
    TabSwitched,
    TabClosed,
}

/// Single scrubbed audit/activity event matching Fish `ActivityEventSchema`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEvent {
    pub id: String,
    pub session_id: String,
    pub timestamp: DateTime<Utc>,
    pub kind: ActivityEventKind,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ActivityEvent {
    /// Creates a new timestamped activity event with a random unique ID (`evt_<uuid>`).
    pub fn new(
        session_id: impl Into<String>,
        kind: ActivityEventKind,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            id: format!("evt_{}", Uuid::new_v4().simple()),
            session_id: session_id.into(),
            timestamp: Utc::now(),
            kind,
            summary: summary.into(),
            tool_name: None,
            control_epoch: None,
            ok: None,
            details: None,
        }
    }
}

/// Pointer action enum matching Fish `AgentPointerActionSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentPointerAction {
    Move,
    Click,
    Dblclick,
    Hover,
    Fill,
    FillSecret,
    Type,
    Select,
    Scroll,
}

/// Optional target bounding box in stream viewport pixels matching Fish `AgentPointerBoxSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPointerBox {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// Scrubbed live agent pointer telemetry (`pointer.v1`) matching Fish `AgentPointerPayloadSchema`.
///
/// Always emits `tabId: "tab_main"` while `SessionSummary` omits `activeTabId`, ensuring both
/// Fish schema validation and Fishtank rendering succeed without tab chrome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPointerEvent {
    pub session_id: String,
    pub tab_id: String,
    pub x: f64,
    pub y: f64,
    pub viewport_width: f64,
    pub viewport_height: f64,
    pub action: AgentPointerAction,
    #[serde(rename = "box", default, skip_serializing_if = "Option::is_none")]
    pub box_rect: Option<AgentPointerBox>,
    pub ts: f64,
}

fn round_2(value: f64) -> f64 {
    let r = (value * 100.0).round() / 100.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

impl AgentPointerEvent {
    /// Builds a bounds-clamped, schema-compliant `AgentPointerEvent` with `tabId: "tab_main"`.
    ///
    /// Returns `None` if viewport dimensions or coordinates are non-finite or non-positive.
    pub fn new_clamped(
        session_id: impl Into<String>,
        action: AgentPointerAction,
        x: f64,
        y: f64,
        viewport: Viewport,
        raw_box: Option<AgentPointerBox>,
        ts: f64,
    ) -> Option<Self> {
        let viewport_width = viewport.width as f64;
        let viewport_height = viewport.height as f64;
        if !viewport_width.is_finite()
            || viewport_width <= 0.0
            || !viewport_height.is_finite()
            || viewport_height <= 0.0
            || !x.is_finite()
            || !y.is_finite()
            || !ts.is_finite()
            || ts < 0.0
        {
            return None;
        }

        let cx = round_2(x.clamp(0.0, viewport_width)).clamp(0.0, viewport_width);
        let cy = round_2(y.clamp(0.0, viewport_height)).clamp(0.0, viewport_height);

        let clipped_box = raw_box.and_then(|b| {
            if !b.x.is_finite()
                || !b.y.is_finite()
                || !b.width.is_finite()
                || !b.height.is_finite()
                || b.width < 0.0
                || b.height < 0.0
            {
                return None;
            }
            let bx1 = round_2(b.x.clamp(0.0, viewport_width)).clamp(0.0, viewport_width);
            let by1 = round_2(b.y.clamp(0.0, viewport_height)).clamp(0.0, viewport_height);
            let bx2 =
                round_2((b.x + b.width).clamp(0.0, viewport_width)).clamp(0.0, viewport_width);
            let by2 =
                round_2((b.y + b.height).clamp(0.0, viewport_height)).clamp(0.0, viewport_height);
            let max_bw = ((viewport_width - bx1 + 1e-9) * 100.0).floor().max(0.0) / 100.0;
            let max_bh = ((viewport_height - by1 + 1e-9) * 100.0).floor().max(0.0) / 100.0;
            let bw = round_2(bx2 - bx1).min(max_bw);
            let bh = round_2(by2 - by1).min(max_bh);
            if bw > 0.0 && bh > 0.0 {
                Some(AgentPointerBox {
                    x: bx1,
                    y: by1,
                    width: bw,
                    height: bh,
                })
            } else {
                None
            }
        });

        Some(Self {
            session_id: session_id.into(),
            tab_id: AGENT_POINTER_TAB_ID.to_string(),
            x: cx,
            y: cy,
            viewport_width,
            viewport_height,
            action,
            box_rect: clipped_box,
            ts,
        })
    }
}

/// Privacy mask notification payload matching Fish `WsServerPrivacyMaskSchema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyMaskEvent {
    pub session_id: String,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Periodic node health metrics matching Fish `NodeMetricsPayloadSchema`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeMetrics {
    pub node_id: String,
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    pub rss_bytes: u64,
    pub active_sessions: u32,
    pub connected_owners: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adblock_total_blocked: Option<u64>,
    pub uptime_sec: f64,
}

/// Per-agent token capability scope matching Fish `AgentTokenScopeSchema` (fail-closed defaults).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentTokenScope {
    #[serde(default)]
    pub allow_keeper_fill: bool,
    #[serde(default)]
    pub allow_lan_targets: bool,
    #[serde(default)]
    pub allow_file_upload: bool,
}

/// Token plane kind matching Fish `OwnerTokenKindSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerTokenKind {
    Agent,
    Owner,
}

/// Token metadata matching Fish `OwnerTokenInfoSchema` (never contains raw token bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerTokenInfo {
    pub token_id: String,
    pub kind: OwnerTokenKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<AgentTokenScope>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked: bool,
}

/// Takeover lease status matching Fish `TakeoverStatusSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverStatus {
    Idle,
    Acquiring,
    Active,
    GraceDisconnected,
}

/// Takeover state push payload matching Fish `TakeoverStatePayloadSchema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeoverStatePayload {
    pub session_id: String,
    pub status: TakeoverStatus,
    pub holder_client_id: Option<String>,
    pub holder_client_name: Option<String>,
    pub lease_id: Option<String>,
    pub control_epoch: u64,
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub grace_expires_at: Option<DateTime<Utc>>,
}

/// Takeover revocation reason matching Fish `TakeoverRevokedReasonSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverRevokedReason {
    ForcedTransfer,
    LeaseExpired,
    SessionClosed,
    GraceExpired,
    AdminRevoked,
}

/// Takeover revocation push payload matching Fish `TakeoverRevokedPayloadSchema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeoverRevokedPayload {
    pub session_id: String,
    pub lease_id: String,
    pub reason: TakeoverRevokedReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_holder_client_id: Option<Option<String>>,
}

/// Stream quality/rate subscription tier matching Fish `StreamTierSchema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamTier {
    None,
    Thumb,
    Watch,
    Takeover,
}

impl StreamTier {
    /// Per-(client, session) binary frame credit window size for this tier.
    pub const fn credit_window(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Thumb => 1,
            Self::Watch | Self::Takeover => 2,
        }
    }

    /// Target FPS cap for this tier.
    pub const fn target_fps(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Thumb => 2,
            Self::Watch => 10,
            Self::Takeover => 20,
        }
    }
}

/// Encoded JPEG video frame ready for Fish Owner Plane binary `FT` framing or agent screenshots.
#[derive(Debug, Clone, PartialEq)]
pub struct FrameData {
    pub jpeg: Bytes,
    pub width: u32,
    pub height: u32,
    pub timestamp_ms: f64,
}

/// Integer pixel bounding rectangle (Android native display or stream coordinates).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundingBox {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl BoundingBox {
    /// Returns the integer center point `(cx, cy)` of this bounding box.
    pub const fn center(&self) -> (i32, i32) {
        (self.x + self.width / 2, self.y + self.height / 2)
    }

    /// Returns `true` when width or height is non-positive.
    pub const fn is_empty(&self) -> bool {
        self.width <= 0 || self.height <= 0
    }

    /// Converts to an [`AgentPointerBox`] when non-empty.
    pub fn to_pointer_box(&self) -> Option<AgentPointerBox> {
        if self.is_empty() {
            return None;
        }
        Some(AgentPointerBox {
            x: self.x.max(0) as f64,
            y: self.y.max(0) as f64,
            width: self.width as f64,
            height: self.height as f64,
        })
    }
}

/// Single Android accessibility UI node returned by `dev.koi.portal` `GET /v1/tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiNode {
    pub index: usize,
    #[serde(default)]
    pub class_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_desc: Option<String>,
    pub bounds: BoundingBox,
    #[serde(default)]
    pub clickable: bool,
    #[serde(default)]
    pub long_clickable: bool,
    #[serde(default)]
    pub editable: bool,
    #[serde(default)]
    pub scrollable: bool,
    #[serde(default)]
    pub checkable: bool,
    #[serde(default)]
    pub checked: bool,
    #[serde(default)]
    pub focused: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub visible: bool,
    #[serde(default)]
    pub is_password: bool,
    #[serde(default)]
    pub tainted: bool,
    #[serde(default)]
    pub in_web_view: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<UiNode>,
}

/// Snapshot of the active Android window accessibility tree returned by `dev.koi.portal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiTree {
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub activity_name: Option<String>,
    pub screen_width: u32,
    pub screen_height: u32,
    #[serde(default)]
    pub nodes: Vec<UiNode>,
    #[serde(default)]
    pub redaction_rects: Vec<BoundingBox>,
    #[serde(default)]
    pub captured_at_ms: u64,
}

/// Readiness report returned by `dev.koi.portal` `GET /v1/ime/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImeStatus {
    pub input_connection_ready: bool,
    #[serde(default)]
    pub editor_package: Option<String>,
    #[serde(default)]
    pub ime_active: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::validate_session_id;

    #[test]
    fn generate_session_id_matches_phone_16_hex_format() {
        let id1 = generate_session_id();
        let id2 = generate_session_id();
        assert_ne!(id1, id2);
        assert!(id1.starts_with("phone_"));
        assert_eq!(id1.len(), "phone_".len() + 16);
        assert!(id1[6..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(validate_session_id(&id1).is_ok());
    }

    #[test]
    fn session_summary_serializes_exact_fish_v12_fields_without_tabs_and_null_origin_for_blank() {
        let mut summary = SessionSummary::new_phone(
            "phone_0123456789abcdef".to_string(),
            Some("Pixel Emulator".to_string()),
            false,
            Some(Viewport {
                width: 720,
                height: 1280,
            }),
        );

        let val = serde_json::to_value(&summary).unwrap();
        let obj = val.as_object().unwrap();

        // Required Fish v1.2 SessionSummarySchema fields
        assert_eq!(obj.get("sessionId").unwrap(), "phone_0123456789abcdef");
        assert_eq!(obj.get("url").unwrap(), "about:blank");
        // MUST serialize `origin: null` when about:blank (NOT omitted!)
        assert!(obj.contains_key("origin"));
        assert!(obj.get("origin").unwrap().is_null());
        assert_eq!(obj.get("state").unwrap(), "idle");
        assert_eq!(obj.get("secretTainted").unwrap(), false);
        assert_eq!(obj.get("controlEpoch").unwrap(), 0);
        assert_eq!(obj.get("ariaEpoch").unwrap(), 0);
        assert!(obj.contains_key("createdAt"));
        assert!(obj.contains_key("updatedAt"));
        assert!(obj.contains_key("parentSessionId"));
        assert!(obj.contains_key("needsHumanReason"));
        assert!(obj.contains_key("needsHumanMessage"));
        assert_eq!(obj.get("ownerOnly").unwrap(), false);

        // STRICTLY omit `tabs` and `activeTabId`
        assert!(!obj.contains_key("tabs"));
        assert!(!obj.contains_key("activeTabId"));

        // When label is None, key must be omitted (not null) per Fish schema.
        summary.label = None;
        let val_no_label = serde_json::to_value(&summary).unwrap();
        assert!(!val_no_label.as_object().unwrap().contains_key("label"));

        // Foreground app sets canonical URL and origin.
        summary.label = Some("Phone 1".to_string());
        summary.set_foreground(Some("TikTok"), Some("https://www.tiktok.com".to_string()));
        assert_eq!(summary.url, "https://www.tiktok.com/");
        assert_eq!(summary.origin.as_deref(), Some("https://www.tiktok.com"));
        assert_eq!(summary.title, "Phone 1 — TikTok");

        // Returning to launcher resets to about:blank + origin null.
        summary.set_foreground(None, None);
        assert_eq!(summary.url, "about:blank");
        assert_eq!(summary.origin, None);
    }

    #[test]
    fn owner_node_info_serializes_all_15_required_fish_v12_fields() {
        let info = OwnerNodeInfo {
            node_id: "koi-node-01".to_string(),
            node_name: "Koi Android Node".to_string(),
            fish_version: KOI_FISH_VERSION.to_string(),
            protocol_major: OWNER_PROTOCOL_MAJOR,
            protocol_minor: OWNER_PROTOCOL_MINOR,
            capabilities: KOI_OWNER_CAPABILITIES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            hostname: "worker-01".to_string(),
            platform: "linux".to_string(),
            arch: "x64".to_string(),
            keeper_status: ConsumerPairStatus::unpaired(Some("koi".to_string()), None),
            trusted_lan_cidrs: Vec::new(),
            adblock: AdblockStats::disabled(),
            uptime_sec: 42.5,
            active_sessions: 1,
            max_sessions: 16,
        };

        let val = serde_json::to_value(&info).unwrap();
        let obj = val.as_object().unwrap();
        let required_keys = [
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
        ];
        assert_eq!(obj.len(), required_keys.len());
        for key in required_keys {
            assert!(
                obj.contains_key(key),
                "missing required OwnerNodeInfo key: {key}"
            );
        }
        let caps = obj.get("capabilities").unwrap().as_array().unwrap();
        assert!(!caps.iter().any(|c| c == "tabs.v1"));
        assert!(caps.iter().any(|c| c == "pointer.v1"));
    }

    #[test]
    fn agent_pointer_event_uses_tab_main_and_clamps_bounds() {
        let ev = AgentPointerEvent::new_clamped(
            "phone_0123456789abcdef",
            AgentPointerAction::FillSecret,
            9999.0,
            -5.0,
            Viewport {
                width: 720,
                height: 1280,
            },
            Some(AgentPointerBox {
                x: 680.0,
                y: 1200.0,
                width: 100.0,
                height: 200.0,
            }),
            1_734_480_000_000.0,
        )
        .unwrap();

        let val = serde_json::to_value(&ev).unwrap();
        assert_eq!(val["tabId"], "tab_main");
        assert_eq!(val["action"], "fill_secret");
        assert_eq!(val["x"], 720.0);
        assert_eq!(val["y"], 0.0);
        let b = val["box"].as_object().unwrap();
        assert!(b["x"].as_f64().unwrap() + b["width"].as_f64().unwrap() <= 720.0 + 1e-6);
        assert!(b["y"].as_f64().unwrap() + b["height"].as_f64().unwrap() <= 1280.0 + 1e-6);
    }
}

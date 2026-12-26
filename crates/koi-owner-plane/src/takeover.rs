//! Owner Plane takeover lease state machine, 45s grace reattach, fail-closed pause,
//! and Android remote input translator (`input.mouse`, `input.key`, `input.insertText`,
//! `input.navigate`, `input.viewport`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use koi_core::{
    validate_http_url, ActivityEvent, ActivityEventKind, GlobalAction, KoiError, KoiResult,
    NavigateAction, Redactor, RemoteInput, SessionController, SessionState, SessionSummary,
    TakeoverRevokedPayload, TakeoverRevokedReason, TakeoverStatePayload, TakeoverStatus, Viewport,
    ViewportScaler,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::task::AbortHandle;

/// Default takeover lease duration (`30s`, renewed via `takeover.heartbeat`).
pub const DEFAULT_TAKEOVER_LEASE_MS: u64 = 30_000;
/// Default disconnect grace period (`45s`) before fail-closed pause.
pub const DEFAULT_TAKEOVER_GRACE_MS: u64 = 45_000;
/// Minimum allowed `takeoverId` length (`16` chars, 128-bit entropy).
pub const MIN_TAKEOVER_ID_LEN: usize = 16;
/// Maximum allowed `takeoverId` length (`128` chars).
pub const MAX_TAKEOVER_ID_LEN: usize = 128;
/// Maximum `humanNote` length preserved on `takeover.release` (`1000` chars).
pub const MAX_HUMAN_NOTE_LEN: usize = 1_000;

/// Maximum pointer displacement (in stream pixels) classified as a tap / long-press rather than drag.
pub const TAP_MAX_DISPLACEMENT_PX: f64 = 12.0;
/// Minimum hold duration (in ms) classified as a long-press rather than a tap.
pub const LONG_PRESS_THRESHOLD_MS: u64 = 400;

/// CDP modifier bitmask flags matching Fish `@fish/protocol`.
pub const INPUT_MODIFIER_ALT: u8 = 1;
pub const INPUT_MODIFIER_CTRL: u8 = 2;
pub const INPUT_MODIFIER_META: u8 = 4;
pub const INPUT_MODIFIER_SHIFT: u8 = 8;

/// Pause reason recorded when disconnect grace expires without reconnect.
pub const PAUSE_REASON_GRACE_EXPIRED: &str = "takeover_disconnect_grace_expired";
/// Pause reason recorded when active lease expires without heartbeat.
pub const PAUSE_REASON_LEASE_EXPIRED: &str = "takeover_lease_expired";

/// Mouse event payload matching Fish `input.mouse`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteMouseInput {
    pub action: String,
    pub x: f64,
    pub y: f64,
    #[serde(default)]
    pub button: Option<String>,
    #[serde(default)]
    pub buttons: Option<u32>,
    #[serde(default)]
    pub click_count: Option<u32>,
    #[serde(default)]
    pub delta_x: Option<f64>,
    #[serde(default)]
    pub delta_y: Option<f64>,
    #[serde(default)]
    pub modifiers: u8,
}

/// Key event payload matching Fish `input.key`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteKeyInput {
    pub action: String,
    pub key: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub windows_virtual_key_code: Option<u32>,
    #[serde(default)]
    pub location: Option<u32>,
    #[serde(default)]
    pub is_keypad: Option<bool>,
    #[serde(default)]
    pub auto_repeat: Option<bool>,
    #[serde(default)]
    pub modifiers: u8,
}

/// Incoming Owner WebSocket remote input command validated prior to translation.
#[derive(Debug, Clone, PartialEq)]
pub enum OwnerInputCommand {
    Mouse(RemoteMouseInput),
    Key(RemoteKeyInput),
    InsertText(String),
    Navigate { action: String, url: Option<String> },
    Viewport { width: u32, height: u32 },
}

#[derive(Debug, Clone, Copy)]
struct ActiveLeftPress {
    start_x: f64,
    start_y: f64,
    max_displacement_px: f64,
    pressed_at: Instant,
}

/// Stateful per-session translator mapping Fish Owner Plane browser input events
/// into Android [`RemoteInput`] gestures/actions using [`ViewportScaler`].
#[derive(Debug, Default)]
pub struct InputTranslator {
    active_left_press: Option<ActiveLeftPress>,
}

impl InputTranslator {
    /// Creates a fresh [`InputTranslator`] with no held buttons or active gestures.
    pub fn new() -> Self {
        Self {
            active_left_press: None,
        }
    }

    /// Clears any held mouse/drag state (called on disconnect, grace expiry, release, or force transfer).
    pub fn clear_held_state(&mut self) {
        self.active_left_press = None;
    }

    /// Returns `true` if a left mouse press is currently held.
    pub fn has_held_press(&self) -> bool {
        self.active_left_press.is_some()
    }

    /// Translates a Fish `input.mouse` event into zero or more Android [`RemoteInput`] actions.
    pub fn translate_mouse(
        &mut self,
        event: &RemoteMouseInput,
        scaler: &ViewportScaler,
        now: Instant,
    ) -> Vec<RemoteInput> {
        let button = event.button.as_deref().unwrap_or("none");

        match event.action.as_str() {
            "mousePressed" => {
                if button == "right" || button == "back" {
                    return vec![RemoteInput::GlobalAction {
                        action: GlobalAction::Back,
                    }];
                }
                if button == "left" || button == "none" {
                    self.active_left_press = Some(ActiveLeftPress {
                        start_x: event.x,
                        start_y: event.y,
                        max_displacement_px: 0.0,
                        pressed_at: now,
                    });
                }
                Vec::new()
            }
            "mouseMoved" => {
                if let Some(press) = &mut self.active_left_press {
                    let dx = event.x - press.start_x;
                    let dy = event.y - press.start_y;
                    let dist = dx.hypot(dy);
                    if dist.is_finite() && dist > press.max_displacement_px {
                        press.max_displacement_px = dist;
                    }
                }
                Vec::new()
            }
            "mouseReleased" => {
                // Ignore right-click release so KEYCODE_BACK fires exactly once on mousePressed.
                if button == "right" || button == "back" {
                    return Vec::new();
                }
                if button != "left" && button != "none" {
                    return Vec::new();
                }
                let Some(press) = self.active_left_press.take() else {
                    return Vec::new();
                };

                let final_dist = (event.x - press.start_x)
                    .hypot(event.y - press.start_y)
                    .max(press.max_displacement_px);
                let elapsed_ms = now.saturating_duration_since(press.pressed_at).as_millis() as u64;

                let (nx1, ny1) = scaler.stream_to_native(press.start_x, press.start_y);
                let (nx2, ny2) = scaler.stream_to_native(event.x, event.y);

                if !final_dist.is_finite() || final_dist < TAP_MAX_DISPLACEMENT_PX {
                    if elapsed_ms < LONG_PRESS_THRESHOLD_MS {
                        vec![RemoteInput::Tap { x: nx1, y: ny1 }]
                    } else {
                        vec![RemoteInput::LongPress {
                            x: nx1,
                            y: ny1,
                            duration_ms: elapsed_ms.clamp(LONG_PRESS_THRESHOLD_MS, 5_000) as u32,
                        }]
                    }
                } else {
                    vec![RemoteInput::Swipe {
                        x1: nx1,
                        y1: ny1,
                        x2: nx2,
                        y2: ny2,
                        duration_ms: elapsed_ms.clamp(120, 2_000) as u32,
                    }]
                }
            }
            "mouseWheel" => {
                let raw_dx = event.delta_x.filter(|v| v.is_finite()).unwrap_or(0.0);
                let raw_dy = event.delta_y.filter(|v| v.is_finite()).unwrap_or(0.0);
                if raw_dx == 0.0 && raw_dy == 0.0 {
                    return Vec::new();
                }

                let (cx, cy) = scaler.stream_to_native(event.x, event.y);
                let max_x = (scaler.native_width() as i32).saturating_sub(1);
                let max_y = (scaler.native_height() as i32).saturating_sub(1);

                // Scale wheel deltas to native pixels with a responsive minimum & bounded max.
                // Positive deltaY (wheel down = scroll page down) -> upward Android touch swipe (y2 < y1).
                let scale_delta = |raw: f64, axis_len: u32| -> i32 {
                    if raw == 0.0 {
                        return 0;
                    }
                    let max_travel = ((axis_len as f64) * 0.45).max(40.0);
                    let mag = (raw.abs() * 2.0).clamp(40.0, max_travel);
                    if raw > 0.0 {
                        -(mag.round() as i32)
                    } else {
                        mag.round() as i32
                    }
                };

                let shift_x = scale_delta(raw_dx, scaler.native_width());
                let shift_y = scale_delta(raw_dy, scaler.native_height());

                // Center swipe around (cx, cy) so scrolling near screen edges still travels cleanly.
                let half_x = shift_x / 2;
                let half_y = shift_y / 2;
                let x1 = (cx - half_x).clamp(0, max_x);
                let y1 = (cy - half_y).clamp(0, max_y);
                let x2 = (cx + (shift_x - half_x)).clamp(0, max_x);
                let y2 = (cy + (shift_y - half_y)).clamp(0, max_y);

                if x1 == x2 && y1 == y2 {
                    return Vec::new();
                }

                vec![RemoteInput::Swipe {
                    x1,
                    y1,
                    x2,
                    y2,
                    duration_ms: 200,
                }]
            }
            _ => Vec::new(),
        }
    }

    /// Translates a Fish `input.key` event (`keyDown` only so `keyUp` NEVER doubles printable text).
    pub fn translate_key(event: &RemoteKeyInput) -> Vec<RemoteInput> {
        if event.action != "keyDown" {
            return Vec::new();
        }

        match event.key.as_str() {
            "Shift" | "Control" | "Alt" | "Meta" | "CapsLock" | "NumLock" | "ScrollLock" => {
                Vec::new()
            }
            "Enter" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_ENTER".to_string(),
            }],
            "Backspace" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_DEL".to_string(),
            }],
            "Delete" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_FORWARD_DEL".to_string(),
            }],
            "Tab" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_TAB".to_string(),
            }],
            "Escape" => vec![RemoteInput::GlobalAction {
                action: GlobalAction::Back,
            }],
            "Home" => vec![RemoteInput::GlobalAction {
                action: GlobalAction::Home,
            }],
            "ArrowUp" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_DPAD_UP".to_string(),
            }],
            "ArrowDown" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_DPAD_DOWN".to_string(),
            }],
            "ArrowLeft" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_DPAD_LEFT".to_string(),
            }],
            "ArrowRight" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_DPAD_RIGHT".to_string(),
            }],
            "PageUp" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_PAGE_UP".to_string(),
            }],
            "PageDown" => vec![RemoteInput::KeyEvent {
                key: "KEYCODE_PAGE_DOWN".to_string(),
            }],
            " " | "Spacebar" => {
                if (event.modifiers
                    & (INPUT_MODIFIER_ALT | INPUT_MODIFIER_CTRL | INPUT_MODIFIER_META))
                    == 0
                {
                    vec![RemoteInput::InsertText {
                        text: " ".to_string(),
                    }]
                } else {
                    Vec::new()
                }
            }
            other => {
                if (event.modifiers
                    & (INPUT_MODIFIER_ALT | INPUT_MODIFIER_CTRL | INPUT_MODIFIER_META))
                    != 0
                {
                    return Vec::new();
                }
                if let Some(text) = event
                    .text
                    .as_deref()
                    .filter(|t| !t.is_empty() && !t.chars().all(|c| c.is_control()))
                {
                    return vec![RemoteInput::InsertText {
                        text: text.to_string(),
                    }];
                }
                if other.chars().count() == 1 && !other.chars().all(|c| c.is_control()) {
                    return vec![RemoteInput::InsertText {
                        text: other.to_string(),
                    }];
                }
                Vec::new()
            }
        }
    }

    /// Translates Fish `input.insertText` directly into a Portal IME text commit.
    pub fn translate_insert_text(text: &str) -> Vec<RemoteInput> {
        if text.is_empty() {
            return Vec::new();
        }
        vec![RemoteInput::InsertText {
            text: text.to_string(),
        }]
    }

    /// Translates Fish `input.navigate` into Android global navigation or Portal `open-url` RPC.
    ///
    /// Strictly validates `http://` / `https://` URLs for `goto` (never invoking `adb shell`).
    pub fn translate_navigate(action: &str, url: Option<&str>) -> KoiResult<Vec<RemoteInput>> {
        match action {
            "back" => Ok(vec![RemoteInput::GlobalAction {
                action: GlobalAction::Back,
            }]),
            "forward" => Ok(Vec::new()),
            "reload" => Ok(vec![RemoteInput::Navigate {
                navigate: NavigateAction::Reload,
            }]),
            "goto" => {
                let raw_url = url.ok_or_else(|| {
                    KoiError::InvalidInput(
                        "url is required when navigate action is \"goto\"".to_string(),
                    )
                })?;
                if raw_url == "about:blank" {
                    return Ok(vec![RemoteInput::GlobalAction {
                        action: GlobalAction::Home,
                    }]);
                }
                validate_http_url(raw_url, true)?;
                Ok(vec![RemoteInput::Navigate {
                    navigate: NavigateAction::Goto {
                        url: raw_url.to_string(),
                    },
                }])
            }
            other => Err(KoiError::InvalidInput(format!(
                "unsupported navigate action '{other}'"
            ))),
        }
    }

    /// Acknowledges `input.viewport` gracefully (phone viewport remains device-scaled).
    pub fn translate_viewport() -> Vec<RemoteInput> {
        Vec::new()
    }
}

/// Result returned when `takeover.acquire` succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeoverAcquired {
    pub session_id: String,
    pub lease_id: String,
    pub control_epoch: u64,
    pub lease_expires_at: DateTime<Utc>,
    pub viewport: Viewport,
}

/// Result returned when `takeover.release` succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeoverReleased {
    pub session_id: String,
    pub lease_id: String,
    pub control_epoch: u64,
}

/// Push events broadcast by [`TakeoverManager`] for [`crate::ws_hub::OwnerWsHub`] delivery.
#[derive(Debug, Clone)]
pub enum TakeoverEvent {
    StateChanged(TakeoverStatePayload),
    Revoked {
        target_client_id: Option<String>,
        payload: TakeoverRevokedPayload,
    },
    SessionUpdated(SessionSummary),
    Activity(ActivityEvent),
}

struct SessionTakeoverRecord {
    session_id: String,
    status: TakeoverStatus,
    holder_client_id: Option<String>,
    holder_client_name: Option<String>,
    takeover_id: Option<String>,
    lease_id: Option<String>,
    control_epoch: u64,
    lease_expires_at: Option<DateTime<Utc>>,
    grace_expires_at: Option<DateTime<Utc>>,
    lease_timer: Option<AbortHandle>,
    grace_timer: Option<AbortHandle>,
    translator: InputTranslator,
}

impl SessionTakeoverRecord {
    fn new(session_id: String, control_epoch: u64) -> Self {
        Self {
            session_id,
            status: TakeoverStatus::Idle,
            holder_client_id: None,
            holder_client_name: None,
            takeover_id: None,
            lease_id: None,
            control_epoch,
            lease_expires_at: None,
            grace_expires_at: None,
            lease_timer: None,
            grace_timer: None,
            translator: InputTranslator::new(),
        }
    }

    fn cancel_lease_timer(&mut self) {
        if let Some(h) = self.lease_timer.take() {
            h.abort();
        }
        self.lease_expires_at = None;
    }

    fn cancel_grace_timer(&mut self) {
        if let Some(h) = self.grace_timer.take() {
            h.abort();
        }
        self.grace_expires_at = None;
    }

    fn cancel_all_timers(&mut self) {
        self.cancel_lease_timer();
        self.cancel_grace_timer();
    }

    fn to_state_payload(&self) -> TakeoverStatePayload {
        TakeoverStatePayload {
            session_id: self.session_id.clone(),
            status: self.status,
            holder_client_id: self.holder_client_id.clone(),
            holder_client_name: self.holder_client_name.clone(),
            lease_id: self.lease_id.clone(),
            control_epoch: self.control_epoch,
            lease_expires_at: self.lease_expires_at,
            grace_expires_at: self.grace_expires_at,
        }
    }
}

fn generate_lease_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("lease_{}", hex::encode(bytes))
}

/// Manages Fish Owner Plane takeover leases, 30s heartbeat renewals, 45s disconnect grace,
/// matching `takeoverId` grace reattach, fail-closed pause on expiry, and input fencing.
pub struct TakeoverManager {
    controller: Arc<dyn SessionController>,
    lease_duration: Duration,
    grace_duration: Duration,
    records: Arc<Mutex<HashMap<String, SessionTakeoverRecord>>>,
    event_tx: broadcast::Sender<TakeoverEvent>,
}

impl TakeoverManager {
    /// Creates a [`TakeoverManager`] with Fish defaults (`30s` lease, `45s` disconnect grace).
    pub fn new(controller: Arc<dyn SessionController>) -> Arc<Self> {
        Self::with_durations(
            controller,
            Duration::from_millis(DEFAULT_TAKEOVER_LEASE_MS),
            Duration::from_millis(DEFAULT_TAKEOVER_GRACE_MS),
        )
    }

    /// Creates a [`TakeoverManager`] with explicit lease and grace durations (useful in tests).
    pub fn with_durations(
        controller: Arc<dyn SessionController>,
        lease_duration: Duration,
        grace_duration: Duration,
    ) -> Arc<Self> {
        let (event_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            controller,
            lease_duration,
            grace_duration,
            records: Arc::new(Mutex::new(HashMap::new())),
            event_tx,
        })
    }

    /// Subscribes to takeover state, revocation, session update, and activity events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<TakeoverEvent> {
        self.event_tx.subscribe()
    }

    /// Returns the current [`TakeoverStatePayload`] for `session_id`.
    pub fn get_takeover_state(&self, session_id: &str) -> TakeoverStatePayload {
        let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.get(session_id) {
            rec.to_state_payload()
        } else {
            TakeoverStatePayload {
                session_id: session_id.to_string(),
                status: TakeoverStatus::Idle,
                holder_client_id: None,
                holder_client_name: None,
                lease_id: None,
                control_epoch: 0,
                lease_expires_at: None,
                grace_expires_at: None,
            }
        }
    }

    /// Returns `true` if `session_id` currently has an active, acquiring, or grace takeover lease.
    pub fn is_takeover_non_idle(&self, session_id: &str) -> bool {
        let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(session_id)
            .map(|r| r.status != TakeoverStatus::Idle)
            .unwrap_or(false)
    }

    /// Acquires (or force-transfers, or grace-reattaches) an interactive takeover lease.
    ///
    /// Security invariants:
    /// - Rejects `takeover_id` outside `16..=128` characters.
    /// - Rejects ALL acquires (including `force == true`) with `409 keeper_fill_active` when
    ///   the session is in `keeper_fill`.
    /// - During `grace_disconnected`, a matching `takeover_id` reattaches even with `force == false`,
    ///   canceling the 45s grace timer, rotating `lease_id`, incrementing `control_epoch`, and
    ///   rebinding `client_id`.
    pub async fn acquire(
        self: &Arc<Self>,
        session_id: &str,
        client_id: &str,
        client_name: &str,
        takeover_id: &str,
        force: bool,
    ) -> KoiResult<TakeoverAcquired> {
        if takeover_id.len() < MIN_TAKEOVER_ID_LEN || takeover_id.len() > MAX_TAKEOVER_ID_LEN {
            return Err(KoiError::InvalidInput(format!(
                "takeoverId must be between {MIN_TAKEOVER_ID_LEN} and {MAX_TAKEOVER_ID_LEN} characters"
            )));
        }

        // Reject keeper_fill (even when force == true!) and closed sessions before touching lease state.
        let current = self.controller.get_session(session_id).await?;
        if current.state == SessionState::KeeperFill {
            return Err(KoiError::KeeperFillActive(format!(
                "cannot acquire takeover on session '{session_id}' while keeper_fill is active"
            )));
        }
        if current.state == SessionState::Closed {
            return Err(KoiError::SessionClosed(format!(
                "session '{session_id}' is closed"
            )));
        }

        enum AcquireMode {
            Fresh,
            GraceReattach {
                prev_epoch: u64,
            },
            ForceTransfer {
                prev_holder: Option<String>,
                prev_lease_id: Option<String>,
                prev_epoch: u64,
            },
        }

        let mode = {
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let rec = guard.entry(session_id.to_string()).or_insert_with(|| {
                SessionTakeoverRecord::new(session_id.to_string(), current.control_epoch)
            });

            match rec.status {
                TakeoverStatus::GraceDisconnected
                    if rec.takeover_id.as_deref() == Some(takeover_id) =>
                {
                    let prev_epoch = rec.control_epoch;
                    rec.cancel_grace_timer();
                    rec.translator.clear_held_state();
                    rec.status = TakeoverStatus::Acquiring;
                    AcquireMode::GraceReattach { prev_epoch }
                }
                TakeoverStatus::Acquiring => {
                    return Err(KoiError::TakeoverAlreadyHeld(format!(
                        "session '{session_id}' takeover acquisition is already in progress"
                    )));
                }
                TakeoverStatus::Active | TakeoverStatus::GraceDisconnected => {
                    if !force {
                        return Err(KoiError::TakeoverAlreadyHeld(format!(
                            "session '{session_id}' takeover is already held by another owner"
                        )));
                    }
                    let prev_holder = rec.holder_client_id.clone();
                    let prev_lease_id = rec.lease_id.clone();
                    let prev_epoch = rec.control_epoch;
                    rec.cancel_all_timers();
                    rec.translator.clear_held_state();
                    rec.status = TakeoverStatus::Acquiring;
                    AcquireMode::ForceTransfer {
                        prev_holder,
                        prev_lease_id,
                        prev_epoch,
                    }
                }
                TakeoverStatus::Idle => {
                    rec.status = TakeoverStatus::Acquiring;
                    AcquireMode::Fresh
                }
            }
        };

        // Transition session into human_control via SessionController (re-verifies not keeper_fill).
        let enter_res = self.controller.enter_human_control(session_id).await;
        let (summary, viewport) = match enter_res {
            Ok(pair) => pair,
            Err(err) => {
                let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rec) = guard.get_mut(session_id) {
                    if rec.status == TakeoverStatus::Acquiring {
                        rec.status = TakeoverStatus::Idle;
                        rec.holder_client_id = None;
                        rec.holder_client_name = None;
                        rec.takeover_id = None;
                        rec.lease_id = None;
                    }
                }
                return Err(err);
            }
        };

        let next_lease_id = generate_lease_id();
        let lease_expires_at =
            Utc::now() + ChronoDuration::milliseconds(self.lease_duration.as_millis() as i64);

        let (control_epoch, state_payload, revoked_event, activity_summary) = {
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let rec = guard.entry(session_id.to_string()).or_insert_with(|| {
                SessionTakeoverRecord::new(session_id.to_string(), summary.control_epoch)
            });

            let (epoch, revoked, activity_msg) = match mode {
                AcquireMode::GraceReattach { prev_epoch } => {
                    let next_epoch = summary.control_epoch.max(prev_epoch.saturating_add(1));
                    (
                        next_epoch,
                        None,
                        format!("Owner {client_name} reattached takeover of {session_id}"),
                    )
                }
                AcquireMode::ForceTransfer {
                    prev_holder,
                    prev_lease_id,
                    prev_epoch,
                } => {
                    let next_epoch = summary.control_epoch.max(prev_epoch.saturating_add(1));
                    let rev = prev_lease_id.map(|lid| TakeoverEvent::Revoked {
                        target_client_id: prev_holder,
                        payload: TakeoverRevokedPayload {
                            session_id: session_id.to_string(),
                            lease_id: lid,
                            reason: TakeoverRevokedReason::ForcedTransfer,
                            new_holder_client_id: Some(Some(client_id.to_string())),
                        },
                    });
                    (
                        next_epoch,
                        rev,
                        format!("Owner {client_name} force-transferred takeover of {session_id}"),
                    )
                }
                AcquireMode::Fresh => (
                    summary.control_epoch,
                    None,
                    format!("Owner {client_name} took control of {session_id}"),
                ),
            };

            rec.cancel_all_timers();
            rec.status = TakeoverStatus::Active;
            rec.holder_client_id = Some(client_id.to_string());
            rec.holder_client_name = Some(client_name.to_string());
            rec.takeover_id = Some(takeover_id.to_string());
            rec.lease_id = Some(next_lease_id.clone());
            rec.control_epoch = epoch;
            rec.lease_expires_at = Some(lease_expires_at);
            rec.grace_expires_at = None;
            rec.translator.clear_held_state();
            rec.lease_timer = Some(self.spawn_expiry_timer(
                session_id.to_string(),
                next_lease_id.clone(),
                self.lease_duration,
                TakeoverRevokedReason::LeaseExpired,
            ));

            (epoch, rec.to_state_payload(), revoked, activity_msg)
        };

        if let Some(ev) = revoked_event {
            let _ = self.event_tx.send(ev);
        }
        let _ = self
            .event_tx
            .send(TakeoverEvent::StateChanged(state_payload));
        let _ = self.event_tx.send(TakeoverEvent::SessionUpdated(summary));
        let _ = self
            .event_tx
            .send(TakeoverEvent::Activity(ActivityEvent::new(
                session_id,
                ActivityEventKind::HumanTakeover,
                activity_summary,
            )));

        Ok(TakeoverAcquired {
            session_id: session_id.to_string(),
            lease_id: next_lease_id,
            control_epoch,
            lease_expires_at,
            viewport,
        })
    }

    /// Renews an active `30s` takeover lease.
    pub fn heartbeat(
        self: &Arc<Self>,
        session_id: &str,
        client_id: &str,
        lease_id: &str,
    ) -> KoiResult<(DateTime<Utc>, u64)> {
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard.get_mut(session_id) else {
            return Err(KoiError::Forbidden(format!(
                "invalid or expired takeover lease for session '{session_id}'"
            )));
        };
        if rec.status != TakeoverStatus::Active
            || rec.holder_client_id.as_deref() != Some(client_id)
            || rec.lease_id.as_deref() != Some(lease_id)
        {
            return Err(KoiError::Forbidden(format!(
                "invalid or expired takeover lease for session '{session_id}'"
            )));
        }

        rec.cancel_lease_timer();
        let lease_expires_at =
            Utc::now() + ChronoDuration::milliseconds(self.lease_duration.as_millis() as i64);
        rec.lease_expires_at = Some(lease_expires_at);
        rec.lease_timer = Some(self.spawn_expiry_timer(
            session_id.to_string(),
            lease_id.to_string(),
            self.lease_duration,
            TakeoverRevokedReason::LeaseExpired,
        ));
        Ok((lease_expires_at, rec.control_epoch))
    }

    /// Explicitly releases a takeover lease, clearing held inputs, waking `ask_human` waiters,
    /// and restoring `idle` unless `pause == true`.
    pub async fn release(
        &self,
        session_id: &str,
        client_id: &str,
        lease_id: &str,
        human_note: Option<String>,
        pause: bool,
    ) -> KoiResult<TakeoverReleased> {
        let prev_epoch = {
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = guard.get_mut(session_id) else {
                return Err(KoiError::Forbidden(format!(
                    "client does not hold active takeover lease '{lease_id}' for session '{session_id}'"
                )));
            };
            if (rec.status != TakeoverStatus::Active
                && rec.status != TakeoverStatus::GraceDisconnected)
                || rec.holder_client_id.as_deref() != Some(client_id)
                || rec.lease_id.as_deref() != Some(lease_id)
            {
                return Err(KoiError::Forbidden(format!(
                    "client does not hold active takeover lease '{lease_id}' for session '{session_id}'"
                )));
            }

            let epoch = rec.control_epoch;
            rec.cancel_all_timers();
            rec.translator.clear_held_state();
            rec.status = TakeoverStatus::Idle;
            rec.holder_client_id = None;
            rec.holder_client_name = None;
            rec.takeover_id = None;
            rec.lease_id = None;
            epoch
        };

        let scrubbed_note = human_note
            .map(|n| Redactor::scrub_static(n.trim()))
            .filter(|n| !n.is_empty())
            .map(|n| n.chars().take(MAX_HUMAN_NOTE_LEN).collect::<String>());

        let _ = self.controller.bump_ui_epoch(session_id).await;
        let summary = self
            .controller
            .release_human_control(session_id, scrubbed_note.clone(), pause)
            .await?;

        let next_epoch = summary.control_epoch.max(prev_epoch.saturating_add(1));

        let state_payload = {
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let rec = guard
                .entry(session_id.to_string())
                .or_insert_with(|| SessionTakeoverRecord::new(session_id.to_string(), next_epoch));
            rec.control_epoch = next_epoch;
            rec.to_state_payload()
        };

        let _ = self
            .event_tx
            .send(TakeoverEvent::StateChanged(state_payload));
        let _ = self.event_tx.send(TakeoverEvent::SessionUpdated(summary));

        let (kind, msg) = if pause {
            let text = match &scrubbed_note {
                Some(note) => {
                    format!("Owner paused session {session_id} on takeover release: {note}")
                }
                None => format!("Owner paused session {session_id} on takeover release"),
            };
            (ActivityEventKind::SessionPaused, text)
        } else {
            let text = match &scrubbed_note {
                Some(note) => format!("Owner handed control back for {session_id}: {note}"),
                None => format!("Owner handed control back for {session_id}"),
            };
            (ActivityEventKind::HumanHandback, text)
        };
        let _ = self
            .event_tx
            .send(TakeoverEvent::Activity(ActivityEvent::new(
                session_id, kind, msg,
            )));

        Ok(TakeoverReleased {
            session_id: session_id.to_string(),
            lease_id: lease_id.to_string(),
            control_epoch: next_epoch,
        })
    }

    /// Transitions all sessions actively held by `client_id` into `45s` `grace_disconnected`.
    pub fn handle_client_disconnect(self: &Arc<Self>, client_id: &str) {
        let mut updates = Vec::new();
        {
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            for rec in guard.values_mut() {
                if rec.status == TakeoverStatus::Active
                    && rec.holder_client_id.as_deref() == Some(client_id)
                {
                    rec.cancel_lease_timer();
                    rec.translator.clear_held_state();
                    rec.status = TakeoverStatus::GraceDisconnected;
                    let grace_expires_at = Utc::now()
                        + ChronoDuration::milliseconds(self.grace_duration.as_millis() as i64);
                    rec.grace_expires_at = Some(grace_expires_at);
                    if let Some(lid) = rec.lease_id.clone() {
                        rec.grace_timer = Some(self.spawn_expiry_timer(
                            rec.session_id.clone(),
                            lid,
                            self.grace_duration,
                            TakeoverRevokedReason::GraceExpired,
                        ));
                    }
                    updates.push(rec.to_state_payload());
                }
            }
        }
        for payload in updates {
            let _ = self.event_tx.send(TakeoverEvent::StateChanged(payload));
        }
    }

    /// Cleans up takeover state when a session closes externally.
    pub fn handle_session_closed(&self, session_id: &str) {
        let revoked = {
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let Some(mut rec) = guard.remove(session_id) else {
                return;
            };
            rec.cancel_all_timers();
            rec.translator.clear_held_state();
            rec.lease_id.map(|lid| TakeoverEvent::Revoked {
                target_client_id: rec.holder_client_id,
                payload: TakeoverRevokedPayload {
                    session_id: session_id.to_string(),
                    lease_id: lid,
                    reason: TakeoverRevokedReason::SessionClosed,
                    new_holder_client_id: None,
                },
            })
        };
        if let Some(ev) = revoked {
            let _ = self.event_tx.send(ev);
        }
    }

    /// Validates `(lease_id, control_epoch)` fencing, translates the remote input command
    /// using the session's [`ViewportScaler`], and dispatches each [`RemoteInput`] to Android.
    pub async fn handle_input(
        &self,
        session_id: &str,
        client_id: &str,
        lease_id: &str,
        control_epoch: u64,
        command: OwnerInputCommand,
    ) -> KoiResult<()> {
        // 1. Validate lease + holder + controlEpoch fencing before acquiring scaler.
        {
            let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = guard.get(session_id) else {
                return Err(KoiError::Forbidden(format!(
                    "rejected remote input for session '{session_id}': lease not held"
                )));
            };
            if rec.status != TakeoverStatus::Active
                || rec.holder_client_id.as_deref() != Some(client_id)
                || rec.lease_id.as_deref() != Some(lease_id)
            {
                return Err(KoiError::Forbidden(format!(
                    "rejected remote input for session '{session_id}': leaseId mismatch"
                )));
            }
            if rec.control_epoch != control_epoch {
                return Err(KoiError::Forbidden(format!(
                    "rejected remote input for session '{session_id}': stale controlEpoch"
                )));
            }
        }

        // 2. Translate command to Android RemoteInput events.
        let inputs = match command {
            OwnerInputCommand::Mouse(mouse) => {
                let scaler = self.controller.get_viewport_scaler(session_id).await?;
                let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
                let Some(rec) = guard.get_mut(session_id) else {
                    return Ok(());
                };
                if rec.status != TakeoverStatus::Active
                    || rec.lease_id.as_deref() != Some(lease_id)
                    || rec.control_epoch != control_epoch
                {
                    return Err(KoiError::Forbidden("takeover lease changed".to_string()));
                }
                rec.translator
                    .translate_mouse(&mouse, &scaler, Instant::now())
            }
            OwnerInputCommand::Key(key) => InputTranslator::translate_key(&key),
            OwnerInputCommand::InsertText(text) => InputTranslator::translate_insert_text(&text),
            OwnerInputCommand::Navigate { action, url } => {
                InputTranslator::translate_navigate(&action, url.as_deref())?
            }
            OwnerInputCommand::Viewport { .. } => InputTranslator::translate_viewport(),
        };

        // 3. Dispatch translated inputs sequentially to preserve gesture ordering.
        for input in inputs {
            self.controller
                .dispatch_remote_input(session_id, input)
                .await?;
        }
        Ok(())
    }

    fn spawn_expiry_timer(
        self: &Arc<Self>,
        session_id: String,
        expected_lease_id: String,
        delay: Duration,
        reason: TakeoverRevokedReason,
    ) -> AbortHandle {
        let mgr = Arc::clone(self);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            mgr.handle_fail_closed_expiry(&session_id, &expected_lease_id, reason)
                .await;
        });
        handle.abort_handle()
    }

    async fn handle_fail_closed_expiry(
        &self,
        session_id: &str,
        expected_lease_id: &str,
        reason: TakeoverRevokedReason,
    ) {
        let expired = {
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = guard.get_mut(session_id) else {
                return;
            };
            if rec.lease_id.as_deref() != Some(expected_lease_id)
                || (rec.status != TakeoverStatus::Active
                    && rec.status != TakeoverStatus::GraceDisconnected)
            {
                return;
            }
            let prev_holder = rec.holder_client_id.take();
            let prev_lease = rec.lease_id.take();
            let prev_epoch = rec.control_epoch;
            rec.cancel_all_timers();
            rec.translator.clear_held_state();
            rec.status = TakeoverStatus::Idle;
            rec.holder_client_name = None;
            rec.takeover_id = None;
            (prev_holder, prev_lease, prev_epoch)
        };

        let (prev_holder, prev_lease_id, prev_epoch) = expired;
        let pause_reason = match reason {
            TakeoverRevokedReason::GraceExpired => PAUSE_REASON_GRACE_EXPIRED,
            _ => PAUSE_REASON_LEASE_EXPIRED,
        };

        // Fail-closed teardown: bump ui_epoch (aria_epoch), release human_control with pause=true,
        // and explicitly stamp pause_reason so ask_human waiters remain parked in paused state.
        let _ = self.controller.bump_ui_epoch(session_id).await;
        let _ = self
            .controller
            .release_human_control(session_id, None, true)
            .await;
        let paused_summary = self
            .controller
            .pause_session(session_id, Some(pause_reason))
            .await;

        let next_epoch = match &paused_summary {
            Ok(s) => s.control_epoch.max(prev_epoch.saturating_add(1)),
            Err(_) => prev_epoch.saturating_add(1),
        };

        let state_payload = {
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rec) = guard.get_mut(session_id) {
                rec.control_epoch = next_epoch;
                Some(rec.to_state_payload())
            } else {
                None
            }
        };

        if let Ok(summary) = paused_summary {
            let _ = self.event_tx.send(TakeoverEvent::SessionUpdated(summary));
        }
        let _ = self
            .event_tx
            .send(TakeoverEvent::Activity(ActivityEvent::new(
                session_id,
                ActivityEventKind::SessionPaused,
                format!("Session {session_id} paused fail-closed ({pause_reason})"),
            )));
        if let Some(lid) = prev_lease_id {
            let _ = self.event_tx.send(TakeoverEvent::Revoked {
                target_client_id: prev_holder,
                payload: TakeoverRevokedPayload {
                    session_id: session_id.to_string(),
                    lease_id: lid,
                    reason,
                    new_holder_client_id: None,
                },
            });
        }
        if let Some(payload) = state_payload {
            let _ = self.event_tx.send(TakeoverEvent::StateChanged(payload));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use koi_core::{
        AttachPhoneRequest, CreateSessionRequest, FillSecretRequest, FillSecretResult, FrameSource,
        HumanResolution, NeedsHumanReason, PhoneStatusDetail, PortalClient,
    };
    use std::path::Path;

    struct MockSessionState {
        summary: SessionSummary,
        scaler: ViewportScaler,
        dispatched: Vec<RemoteInput>,
        last_human_note: Option<String>,
        woke_ask_human: bool,
    }

    struct MockController {
        sessions: Mutex<HashMap<String, MockSessionState>>,
    }

    impl MockController {
        fn with_session(session_id: &str, state: SessionState) -> Arc<Self> {
            let scaler = ViewportScaler::from_native(1080, 2400).unwrap();
            let mut summary = SessionSummary::new_phone(
                session_id.to_string(),
                Some("Test Phone".into()),
                false,
                Some(scaler.stream_viewport()),
            );
            summary.state = state;
            let mut map = HashMap::new();
            map.insert(
                session_id.to_string(),
                MockSessionState {
                    summary,
                    scaler,
                    dispatched: Vec::new(),
                    last_human_note: None,
                    woke_ask_human: false,
                },
            );
            Arc::new(Self {
                sessions: Mutex::new(map),
            })
        }

        fn snapshot(&self, session_id: &str) -> SessionSummary {
            self.sessions
                .lock()
                .unwrap()
                .get(session_id)
                .unwrap()
                .summary
                .clone()
        }

        fn dispatched(&self, session_id: &str) -> Vec<RemoteInput> {
            self.sessions
                .lock()
                .unwrap()
                .get(session_id)
                .unwrap()
                .dispatched
                .clone()
        }
    }

    #[async_trait]
    impl SessionController for MockController {
        async fn list_sessions(&self, _: bool, _: bool) -> KoiResult<Vec<SessionSummary>> {
            Ok(self
                .sessions
                .lock()
                .unwrap()
                .values()
                .map(|s| s.summary.clone())
                .collect())
        }
        async fn get_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
            self.sessions
                .lock()
                .unwrap()
                .get(session_id)
                .map(|s| s.summary.clone())
                .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))
        }
        async fn get_status(&self, _: &str) -> KoiResult<PhoneStatusDetail> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn create_session(&self, _: CreateSessionRequest) -> KoiResult<SessionSummary> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn start_session(&self, _: &str) -> KoiResult<SessionSummary> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn stop_session(&self, _: &str) -> KoiResult<SessionSummary> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn close_session(&self, _: &str, _: Option<&str>) -> KoiResult<()> {
            Ok(())
        }
        async fn attach_phone(&self, _: AttachPhoneRequest) -> KoiResult<SessionSummary> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn pause_session(
            &self,
            session_id: &str,
            reason: Option<&str>,
        ) -> KoiResult<SessionSummary> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(session_id)
                .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
            s.summary.state = SessionState::Paused;
            s.summary.pause_reason = reason.map(ToString::to_string);
            s.summary.control_epoch += 1;
            Ok(s.summary.clone())
        }
        async fn resume_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(session_id)
                .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
            s.summary.state = SessionState::Idle;
            s.summary.pause_reason = None;
            s.summary.control_epoch += 1;
            Ok(s.summary.clone())
        }
        async fn navigate(&self, session_id: &str, _: NavigateAction) -> KoiResult<SessionSummary> {
            self.get_session(session_id).await
        }
        async fn enter_human_control(
            &self,
            session_id: &str,
        ) -> KoiResult<(SessionSummary, Viewport)> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(session_id)
                .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
            if s.summary.state == SessionState::KeeperFill {
                return Err(KoiError::KeeperFillActive("keeper fill active".into()));
            }
            s.summary.state = SessionState::HumanControl;
            s.summary.pause_reason = None;
            s.summary.control_epoch += 1;
            Ok((s.summary.clone(), s.scaler.stream_viewport()))
        }
        async fn release_human_control(
            &self,
            session_id: &str,
            human_note: Option<String>,
            pause: bool,
        ) -> KoiResult<SessionSummary> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(session_id)
                .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
            s.last_human_note = human_note;
            s.summary.control_epoch += 1;
            if pause {
                s.summary.state = SessionState::Paused;
                s.summary.pause_reason = Some("owner_paused".to_string());
            } else {
                s.summary.state = SessionState::Idle;
                s.summary.pause_reason = None;
                s.woke_ask_human = true;
            }
            Ok(s.summary.clone())
        }
        async fn dispatch_remote_input(
            &self,
            session_id: &str,
            input: RemoteInput,
        ) -> KoiResult<()> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(session_id)
                .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
            s.dispatched.push(input);
            Ok(())
        }
        async fn request_human(
            &self,
            _: &str,
            _: NeedsHumanReason,
            _: String,
            _: u64,
        ) -> KoiResult<HumanResolution> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn get_portal(&self, _: &str) -> KoiResult<Arc<dyn PortalClient>> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn get_frame_source(&self, _: &str) -> KoiResult<Arc<dyn FrameSource>> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn get_viewport_scaler(&self, session_id: &str) -> KoiResult<ViewportScaler> {
            self.sessions
                .lock()
                .unwrap()
                .get(session_id)
                .map(|s| s.scaler)
                .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))
        }
        async fn get_adb_serial(&self, _: &str) -> KoiResult<String> {
            Ok("emulator-5554".to_string())
        }
        async fn fill_secret(&self, _: FillSecretRequest) -> KoiResult<FillSecretResult> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn push_media(&self, _: &str, _: &Path) -> KoiResult<String> {
            Err(KoiError::NotImplemented("mock".into()))
        }
        async fn bump_ui_epoch(&self, session_id: &str) -> KoiResult<u64> {
            let mut guard = self.sessions.lock().unwrap();
            let s = guard
                .get_mut(session_id)
                .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
            s.summary.aria_epoch += 1;
            Ok(s.summary.aria_epoch)
        }
        async fn recent_activity(
            &self,
            _: Option<&str>,
            _: usize,
        ) -> KoiResult<Vec<ActivityEvent>> {
            Ok(Vec::new())
        }
        async fn active_session_count(&self) -> usize {
            self.sessions.lock().unwrap().len()
        }
    }

    #[tokio::test]
    async fn rejects_acquire_during_keeper_fill_including_force_true() {
        let ctrl = MockController::with_session("phone_01", SessionState::KeeperFill);
        let mgr = TakeoverManager::new(ctrl);
        let tid = "0123456789abcdef0123456789abcdef";

        let err1 = mgr
            .acquire("phone_01", "c1", "Dash", tid, false)
            .await
            .unwrap_err();
        assert_eq!(err1.error_code(), "keeper_fill_active");
        assert_eq!(err1.http_status(), http::StatusCode::CONFLICT);

        let err2 = mgr
            .acquire("phone_01", "c1", "Dash", tid, true)
            .await
            .unwrap_err();
        assert_eq!(err2.error_code(), "keeper_fill_active");
        assert_eq!(err2.http_status(), http::StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn matching_takeover_id_reattaches_during_grace_without_force_and_rotates_lease() {
        let ctrl = MockController::with_session("phone_01", SessionState::Idle);
        let mgr = TakeoverManager::with_durations(
            ctrl.clone(),
            Duration::from_secs(30),
            Duration::from_secs(45),
        );
        let tid = "abcdef0123456789abcdef0123456789";

        let acq1 = mgr
            .acquire("phone_01", "c1", "Dash1", tid, false)
            .await
            .unwrap();
        mgr.handle_client_disconnect("c1");
        assert_eq!(
            mgr.get_takeover_state("phone_01").status,
            TakeoverStatus::GraceDisconnected
        );

        // Different takeoverId without force is rejected
        let wrong = mgr
            .acquire(
                "phone_01",
                "c2",
                "Dash2",
                "ffffffffffffffffffffffffffffffff",
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(wrong.error_code(), "takeover_already_held");

        // Matching takeoverId with force == false cancels grace, rotates leaseId, bumps controlEpoch, rebinds clientId!
        let acq2 = mgr
            .acquire("phone_01", "c2", "Dash2", tid, false)
            .await
            .unwrap();
        assert_ne!(acq2.lease_id, acq1.lease_id);
        assert!(acq2.control_epoch > acq1.control_epoch);
        let state = mgr.get_takeover_state("phone_01");
        assert_eq!(state.status, TakeoverStatus::Active);
        assert_eq!(state.holder_client_id.as_deref(), Some("c2"));
        assert_eq!(state.lease_id.as_deref(), Some(acq2.lease_id.as_str()));
    }

    #[tokio::test]
    async fn grace_expiry_parks_session_fail_closed_in_paused_and_bumps_epochs() {
        let ctrl = MockController::with_session("phone_01", SessionState::Idle);
        let mgr = TakeoverManager::with_durations(
            ctrl.clone(),
            Duration::from_secs(30),
            Duration::from_millis(60),
        );
        let tid = "11112222333344445555666677778888";

        let acq = mgr
            .acquire("phone_01", "c1", "Dash1", tid, false)
            .await
            .unwrap();
        let before = ctrl.snapshot("phone_01");
        mgr.handle_client_disconnect("c1");

        tokio::time::sleep(Duration::from_millis(140)).await;

        let after = ctrl.snapshot("phone_01");
        assert_eq!(after.state, SessionState::Paused);
        assert_eq!(
            after.pause_reason.as_deref(),
            Some(PAUSE_REASON_GRACE_EXPIRED)
        );
        assert!(after.control_epoch > acq.control_epoch);
        assert!(after.aria_epoch > before.aria_epoch);
        assert_eq!(
            mgr.get_takeover_state("phone_01").status,
            TakeoverStatus::Idle
        );
    }

    #[test]
    fn input_translator_maps_tap_long_press_drag_right_click_wheel_and_key_dedup() {
        let scaler = ViewportScaler::from_native(1080, 2400).unwrap();
        // stream viewport is 972 x 2160
        let mut tr = InputTranslator::new();
        let t0 = Instant::now();

        // 1. Short tap (<12px, <400ms)
        assert!(tr
            .translate_mouse(
                &RemoteMouseInput {
                    action: "mousePressed".into(),
                    x: 486.0,
                    y: 1080.0,
                    button: Some("left".into()),
                    buttons: Some(1),
                    click_count: Some(1),
                    delta_x: None,
                    delta_y: None,
                    modifiers: 0,
                },
                &scaler,
                t0,
            )
            .is_empty());
        let tap = tr.translate_mouse(
            &RemoteMouseInput {
                action: "mouseReleased".into(),
                x: 490.0,
                y: 1082.0,
                button: Some("left".into()),
                buttons: Some(0),
                click_count: Some(1),
                delta_x: None,
                delta_y: None,
                modifiers: 0,
            },
            &scaler,
            t0 + Duration::from_millis(120),
        );
        assert_eq!(tap, vec![RemoteInput::Tap { x: 540, y: 1200 }]);

        // 2. Long press (<12px, >=400ms)
        tr.translate_mouse(
            &RemoteMouseInput {
                action: "mousePressed".into(),
                x: 486.0,
                y: 1080.0,
                button: Some("left".into()),
                buttons: Some(1),
                click_count: Some(1),
                delta_x: None,
                delta_y: None,
                modifiers: 0,
            },
            &scaler,
            t0,
        );
        let lp = tr.translate_mouse(
            &RemoteMouseInput {
                action: "mouseReleased".into(),
                x: 488.0,
                y: 1080.0,
                button: Some("left".into()),
                buttons: Some(0),
                click_count: Some(1),
                delta_x: None,
                delta_y: None,
                modifiers: 0,
            },
            &scaler,
            t0 + Duration::from_millis(650),
        );
        assert_eq!(
            lp,
            vec![RemoteInput::LongPress {
                x: 540,
                y: 1200,
                duration_ms: 650,
            }]
        );

        // 3. Drag / swipe (>=12px)
        tr.translate_mouse(
            &RemoteMouseInput {
                action: "mousePressed".into(),
                x: 486.0,
                y: 1620.0,
                button: Some("left".into()),
                buttons: Some(1),
                click_count: Some(1),
                delta_x: None,
                delta_y: None,
                modifiers: 0,
            },
            &scaler,
            t0,
        );
        tr.translate_mouse(
            &RemoteMouseInput {
                action: "mouseMoved".into(),
                x: 486.0,
                y: 1080.0,
                button: Some("none".into()),
                buttons: Some(1),
                click_count: None,
                delta_x: None,
                delta_y: None,
                modifiers: 0,
            },
            &scaler,
            t0 + Duration::from_millis(100),
        );
        let drag = tr.translate_mouse(
            &RemoteMouseInput {
                action: "mouseReleased".into(),
                x: 486.0,
                y: 540.0,
                button: Some("left".into()),
                buttons: Some(0),
                click_count: Some(1),
                delta_x: None,
                delta_y: None,
                modifiers: 0,
            },
            &scaler,
            t0 + Duration::from_millis(250),
        );
        assert_eq!(
            drag,
            vec![RemoteInput::Swipe {
                x1: 540,
                y1: 1800,
                x2: 540,
                y2: 600,
                duration_ms: 250,
            }]
        );

        // 4. Right click -> KEYCODE_BACK once (mouseReleased ignored!)
        let right_down = tr.translate_mouse(
            &RemoteMouseInput {
                action: "mousePressed".into(),
                x: 100.0,
                y: 100.0,
                button: Some("right".into()),
                buttons: Some(2),
                click_count: Some(1),
                delta_x: None,
                delta_y: None,
                modifiers: 0,
            },
            &scaler,
            t0,
        );
        assert_eq!(
            right_down,
            vec![RemoteInput::GlobalAction {
                action: GlobalAction::Back
            }]
        );
        let right_up = tr.translate_mouse(
            &RemoteMouseInput {
                action: "mouseReleased".into(),
                x: 100.0,
                y: 100.0,
                button: Some("right".into()),
                buttons: Some(0),
                click_count: Some(1),
                delta_x: None,
                delta_y: None,
                modifiers: 0,
            },
            &scaler,
            t0 + Duration::from_millis(50),
        );
        assert!(
            right_up.is_empty(),
            "right mouseReleased must not fire Back twice"
        );

        // 5. mouseWheel positive deltaY (wheel down) -> upward Android swipe (y2 < y1)
        let wheel = tr.translate_mouse(
            &RemoteMouseInput {
                action: "mouseWheel".into(),
                x: 486.0,
                y: 1080.0,
                button: None,
                buttons: None,
                click_count: None,
                delta_x: Some(0.0),
                delta_y: Some(120.0),
                modifiers: 0,
            },
            &scaler,
            t0,
        );
        match wheel.as_slice() {
            [RemoteInput::Swipe { x1, y1, x2, y2, .. }] => {
                assert_eq!(*x1, 540);
                assert_eq!(*x2, 540);
                assert!(
                    y2 < y1,
                    "positive deltaY must swipe upward (y2 < y1), got {y1} -> {y2}"
                );
            }
            other => panic!("expected Swipe for mouseWheel, got {other:?}"),
        }

        // 6. input.key keyDown commits once, keyUp ignored!
        let kd = InputTranslator::translate_key(&RemoteKeyInput {
            action: "keyDown".into(),
            key: "a".into(),
            code: "KeyA".into(),
            text: Some("a".into()),
            windows_virtual_key_code: Some(65),
            location: Some(0),
            is_keypad: Some(false),
            auto_repeat: Some(false),
            modifiers: 0,
        });
        assert_eq!(kd, vec![RemoteInput::InsertText { text: "a".into() }]);
        let ku = InputTranslator::translate_key(&RemoteKeyInput {
            action: "keyUp".into(),
            key: "a".into(),
            code: "KeyA".into(),
            text: Some("a".into()),
            windows_virtual_key_code: Some(65),
            location: Some(0),
            is_keypad: Some(false),
            auto_repeat: Some(false),
            modifiers: 0,
        });
        assert!(ku.is_empty(), "keyUp must NOT double printable characters");

        // 7. Navigate: back, about:blank -> Home, https -> OpenUrl, javascript -> rejected!
        assert_eq!(
            InputTranslator::translate_navigate("back", None).unwrap(),
            vec![RemoteInput::GlobalAction {
                action: GlobalAction::Back
            }]
        );
        assert_eq!(
            InputTranslator::translate_navigate("goto", Some("about:blank")).unwrap(),
            vec![RemoteInput::GlobalAction {
                action: GlobalAction::Home
            }]
        );
        assert_eq!(
            InputTranslator::translate_navigate("goto", Some("https://example.com/login")).unwrap(),
            vec![RemoteInput::Navigate {
                navigate: NavigateAction::Goto {
                    url: "https://example.com/login".into()
                }
            }]
        );
        assert!(InputTranslator::translate_navigate("goto", Some("javascript:alert(1)")).is_err());
        assert!(InputTranslator::translate_navigate("goto", Some("file:///etc/passwd")).is_err());
    }

    #[tokio::test]
    async fn handle_input_enforces_lease_and_control_epoch_fencing() {
        let ctrl = MockController::with_session("phone_01", SessionState::Idle);
        let mgr = TakeoverManager::new(ctrl.clone());
        let tid = "0123456789abcdef0123456789abcdef";
        let acq = mgr
            .acquire("phone_01", "c1", "Dash1", tid, false)
            .await
            .unwrap();

        // Wrong controlEpoch -> rejected
        let stale = mgr
            .handle_input(
                "phone_01",
                "c1",
                &acq.lease_id,
                acq.control_epoch + 1,
                OwnerInputCommand::InsertText("hello".into()),
            )
            .await;
        assert!(stale.is_err());

        // Matching lease + epoch -> dispatched
        mgr.handle_input(
            "phone_01",
            "c1",
            &acq.lease_id,
            acq.control_epoch,
            OwnerInputCommand::InsertText("hello".into()),
        )
        .await
        .unwrap();
        assert_eq!(
            ctrl.dispatched("phone_01"),
            vec![RemoteInput::InsertText {
                text: "hello".into()
            }]
        );
    }
}

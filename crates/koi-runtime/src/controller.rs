//! Concrete [`koi_core::SessionController`] uniting ADB, Portal APK, FrameSource, Backends,
//! MediaPusher, KeeperFillCoordinator, `ask_human` waiters, and live Owner Plane WS telemetry.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use koi_adb::{
    provision_portal, AdbClient, HttpPortalClient, MediaPusher, ScrcpyFfmpegSource,
    ScrcpyStreamConfig, ScreencapFallbackSource,
};
use koi_agent_plane::{AgentTokenStore, RefCache};
use koi_backends::{BackendRegistry, PhysicalAdbBackend};
use koi_core::{
    generate_session_id, validate_adb_serial, validate_navigation_url, validate_session_id,
    ActivityEvent, ActivityEventKind, AdbExec, AgentPointerEvent, AttachPhoneRequest, BackendKind,
    CreateSessionRequest, FillSecretRequest, FillSecretResult, FrameSource, GlobalAction,
    HumanResolution, KeeperBridge, KoiConfig, KoiError, KoiResult, NavigateAction,
    NeedsHumanReason, OriginMapper, PhoneCreateOptions, PhoneStatusDetail, PortalClient,
    PrivacyMaskSink, Redactor, RemoteInput, SessionController, SessionState, SessionSummary,
    Viewport, ViewportScaler,
};
use koi_keeper_bridge::{FillSessionContext, KeeperFillCoordinator};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

use crate::bootstrap::{discover_portal_apk, discover_scrcpy_and_ffmpeg};

/// Maximum scrubbed activity events retained in memory for `GET /api/v1/owner/activity`.
const MAX_ACTIVITY_HISTORY: usize = 500;
/// Default virtual display dimensions when a session has not yet reported native bounds.
const DEFAULT_PHONE_WIDTH: u32 = 720;
const DEFAULT_PHONE_HEIGHT: u32 = 1280;

/// Active frame source backing a running phone session (primary `scrcpy+ffmpeg` or `screencap` fallback).
enum ActiveFrameSource {
    Scrcpy(Arc<ScrcpyFfmpegSource>),
    Screencap(Arc<ScreencapFallbackSource>),
}

impl ActiveFrameSource {
    fn as_trait(&self) -> Arc<dyn FrameSource> {
        match self {
            Self::Scrcpy(src) => src.clone() as Arc<dyn FrameSource>,
            Self::Screencap(src) => src.clone() as Arc<dyn FrameSource>,
        }
    }

    fn set_privacy_masked(&self, masked: bool) {
        match self {
            Self::Scrcpy(src) => src.set_privacy_masked(masked),
            Self::Screencap(src) => src.set_privacy_masked(masked),
        }
    }

    fn scaler(&self) -> ViewportScaler {
        match self {
            Self::Scrcpy(src) => src.scaler(),
            Self::Screencap(src) => src.scaler(),
        }
    }

    async fn stop(&self) {
        let _ = self.as_trait().stop().await;
    }
}

type FrameMaskCallback = Arc<dyn Fn(&str, bool) + Send + Sync>;

/// Late-binding [`PrivacyMaskSink`] bridging [`RuntimeSessionController`] & [`KeeperFillCoordinator`]
/// to `OwnerWsHub` without circular initialization, while mirroring `privacy.mask` directly into
/// active [`FrameSource`] caches so `last_clean_frame` is never overwritten during `keeper_fill`.
#[derive(Default)]
pub struct DeferredPrivacySink {
    target: RwLock<Option<Arc<dyn PrivacyMaskSink>>>,
    frame_mask_hook: RwLock<Option<FrameMaskCallback>>,
}

impl DeferredPrivacySink {
    /// Creates an unbound [`DeferredPrivacySink`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds the downstream [`PrivacyMaskSink`] (typically `OwnerPlaneServer::ws_hub()`).
    pub fn attach_sink(&self, sink: Arc<dyn PrivacyMaskSink>) {
        let mut guard = self.target.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(sink);
    }

    /// Registers a synchronous hook called whenever `privacy.mask` toggles for a session.
    pub fn set_frame_mask_hook(&self, hook: FrameMaskCallback) {
        let mut guard = self
            .frame_mask_hook
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(hook);
    }

    fn downstream(&self) -> Option<Arc<dyn PrivacyMaskSink>> {
        self.target
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[async_trait]
impl PrivacyMaskSink for DeferredPrivacySink {
    async fn set_privacy_mask(&self, session_id: &str, active: bool, reason: Option<&str>) {
        if let Some(hook) = self
            .frame_mask_hook
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            hook(session_id, active);
        }
        if let Some(sink) = self.downstream() {
            sink.set_privacy_mask(session_id, active, reason).await;
        }
    }

    async fn emit_agent_pointer(&self, event: AgentPointerEvent) {
        if let Some(sink) = self.downstream() {
            sink.emit_agent_pointer(event).await;
        }
    }

    async fn emit_session_updated(&self, summary: SessionSummary) {
        if let Some(sink) = self.downstream() {
            sink.emit_session_updated(summary).await;
        }
    }

    async fn emit_session_closed(&self, session_id: &str, reason: Option<&str>) {
        if let Some(sink) = self.downstream() {
            sink.emit_session_closed(session_id, reason).await;
        }
    }

    async fn emit_activity(&self, event: ActivityEvent) {
        if let Some(sink) = self.downstream() {
            sink.emit_activity(event).await;
        }
    }
}

struct ManagedSession {
    summary: SessionSummary,
    backend: Option<BackendKind>,
    instance_id: Option<String>,
    adb_serial: Option<String>,
    foreground_package: Option<String>,
    mapped_origin: Option<String>,
    scaler: ViewportScaler,
    portal: Option<Arc<HttpPortalClient>>,
    #[cfg(test)]
    test_portal: Option<Arc<dyn PortalClient>>,
    frame_source: Option<ActiveFrameSource>,
    ask_human_waiters: Vec<oneshot::Sender<HumanResolution>>,
}

/// RAII drop guard preventing a cancelled or panicking `fill_secret` future from leaving
/// `SessionSummary.state` permanently stuck in `SessionState::KeeperFill` (`SEC-02`).
struct SessionFillStateGuard {
    sessions: Arc<RwLock<HashMap<String, ManagedSession>>>,
    session_id: String,
    prev_state: SessionState,
    sink: Arc<DeferredPrivacySink>,
    secret_committed: Arc<AtomicBool>,
    armed: bool,
}

impl SessionFillStateGuard {
    fn new(
        sessions: Arc<RwLock<HashMap<String, ManagedSession>>>,
        session_id: String,
        prev_state: SessionState,
        sink: Arc<DeferredPrivacySink>,
        secret_committed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            sessions,
            session_id,
            prev_state,
            sink,
            secret_committed,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SessionFillStateGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let restore_state = if self.prev_state == SessionState::KeeperFill {
            SessionState::Idle
        } else {
            self.prev_state
        };
        let committed = self.secret_committed.load(Ordering::Acquire);

        // Fast path: synchronously restore session state when the RwLock is uncontended.
        if let Ok(mut guard) = self.sessions.try_write() {
            let summary_opt = if let Some(sess) = guard.get_mut(&self.session_id) {
                if sess.summary.state == SessionState::KeeperFill {
                    sess.summary.state = restore_state;
                }
                if committed {
                    sess.summary.secret_tainted = true;
                }
                sess.summary.touch();
                Some(sess.summary.clone())
            } else {
                None
            };
            drop(guard);
            if let Some(summary) = summary_opt {
                let sink = Arc::clone(&self.sink);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        sink.emit_session_updated(summary).await;
                    });
                }
            }
            return;
        }

        // Fallback when the lock is momentarily contended: restore asynchronously on the runtime.
        let sessions = Arc::clone(&self.sessions);
        let session_id = self.session_id.clone();
        let sink = Arc::clone(&self.sink);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let summary_opt = {
                    let mut guard = sessions.write().unwrap_or_else(|e| e.into_inner());
                    if let Some(sess) = guard.get_mut(&session_id) {
                        if sess.summary.state == SessionState::KeeperFill {
                            sess.summary.state = restore_state;
                        }
                        if committed {
                            sess.summary.secret_tainted = true;
                        }
                        sess.summary.touch();
                        Some(sess.summary.clone())
                    } else {
                        None
                    }
                };
                if let Some(summary) = summary_opt {
                    sink.emit_session_updated(summary).await;
                }
            });
        }
    }
}

/// Production [`SessionController`] orchestrating Android phone backends, ADB/Portal RPCs,
/// live video streaming, Keeper Tier 3 zero-leak secret fills, and human takeover handbacks.
pub struct RuntimeSessionController {
    config: KoiConfig,
    adb: Arc<AdbClient>,
    backends: Arc<BackendRegistry>,
    physical_backend: Arc<PhysicalAdbBackend>,
    media_pusher: MediaPusher,
    origin_mapper: OriginMapper,
    keeper: Arc<dyn KeeperBridge>,
    agent_token_store: Arc<AgentTokenStore>,
    sink: Arc<DeferredPrivacySink>,
    fill_coordinator: Arc<KeeperFillCoordinator>,
    ref_cache: RwLock<Option<Arc<RefCache>>>,
    sessions: Arc<RwLock<HashMap<String, ManagedSession>>>,
    activity: RwLock<VecDeque<ActivityEvent>>,
}

impl RuntimeSessionController {
    /// Constructs a [`RuntimeSessionController`] with all runtime dependencies wired.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: KoiConfig,
        adb: Arc<AdbClient>,
        backends: Arc<BackendRegistry>,
        physical_backend: Arc<PhysicalAdbBackend>,
        origin_mapper: OriginMapper,
        keeper: Arc<dyn KeeperBridge>,
        agent_token_store: Arc<AgentTokenStore>,
        sink: Arc<DeferredPrivacySink>,
    ) -> Arc<Self> {
        let adb_dyn: Arc<dyn AdbExec> = adb.clone();
        let media_pusher = MediaPusher::new(adb_dyn, config.max_media_push_bytes);
        let fill_coordinator = Arc::new(KeeperFillCoordinator::new(
            Arc::clone(&keeper),
            origin_mapper.clone(),
            sink.clone() as Arc<dyn PrivacyMaskSink>,
        ));
        let sessions: Arc<RwLock<HashMap<String, ManagedSession>>> =
            Arc::new(RwLock::new(HashMap::new()));

        let sessions_for_mask = Arc::clone(&sessions);
        sink.set_frame_mask_hook(Arc::new(move |session_id: &str, active: bool| {
            let guard = sessions_for_mask.read().unwrap_or_else(|e| e.into_inner());
            if let Some(sess) = guard.get(session_id) {
                if let Some(ref src) = sess.frame_source {
                    src.set_privacy_masked(active);
                }
            }
        }));

        Arc::new(Self {
            config,
            adb,
            backends,
            physical_backend,
            media_pusher,
            origin_mapper,
            keeper,
            agent_token_store,
            sink,
            fill_coordinator,
            ref_cache: RwLock::new(None),
            sessions,
            activity: RwLock::new(VecDeque::with_capacity(MAX_ACTIVITY_HISTORY)),
        })
    }

    /// Attaches the shared Agent Plane [`RefCache`] so `fill_secret` resolves exact `@eN` node
    /// indices and bounding boxes even when snapshots were filtered (`interactive_only: true`).
    pub fn attach_ref_cache(&self, ref_cache: Arc<RefCache>) {
        let mut guard = self.ref_cache.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(ref_cache);
    }

    /// Gracefully stops all active streams, tears down ADB forwards, wakes pending human waiters,
    /// and zeroizes Keeper RAM credentials.
    pub async fn shutdown_all(&self) {
        let session_ids: Vec<String> = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            guard.keys().cloned().collect()
        };

        for sid in session_ids {
            let (portal, frame_source, waiters, summary) = {
                let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
                let Some(sess) = guard.get_mut(&sid) else {
                    continue;
                };
                let portal = sess.portal.take();
                let frame_source = sess.frame_source.take();
                let waiters = std::mem::take(&mut sess.ask_human_waiters);
                sess.summary.state = SessionState::Closed;
                sess.summary.touch();
                (portal, frame_source, waiters, sess.summary.clone())
            };

            if let Some(src) = frame_source {
                src.stop().await;
            }
            if let Some(p) = portal {
                let _ = p.teardown().await;
            }
            for tx in waiters {
                let _ = tx.send(HumanResolution {
                    resolved: false,
                    human_note: None,
                    state: summary.state,
                    ui_epoch: summary.aria_epoch,
                    control_epoch: summary.control_epoch,
                });
            }
        }

        let _ = self.keeper.clear().await;
    }

    fn record_activity(&self, event: ActivityEvent) -> ActivityEvent {
        let mut scrubbed = event;
        scrubbed.summary = Redactor::scrub_static(&scrubbed.summary);
        let mut guard = self.activity.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_ACTIVITY_HISTORY {
            guard.pop_front();
        }
        guard.push_back(scrubbed.clone());
        scrubbed
    }

    async fn emit_activity_event(&self, event: ActivityEvent) {
        let recorded = self.record_activity(event);
        self.sink.emit_activity(recorded).await;
    }

    fn check_not_keeper_fill(&self, session_id: &str) -> KoiResult<()> {
        if self.fill_coordinator.is_locked(session_id) {
            return Err(KoiError::KeeperFillActive(format!(
                "keeper_fill is currently active on session '{session_id}'"
            )));
        }
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        if let Some(sess) = guard.get(session_id) {
            if sess.summary.state == SessionState::KeeperFill {
                return Err(KoiError::KeeperFillActive(format!(
                    "keeper_fill is currently active on session '{session_id}'"
                )));
            }
        }
        Ok(())
    }

    async fn attach_portal_and_stream(
        &self,
        session_id: &str,
        serial: &str,
    ) -> KoiResult<(
        Arc<HttpPortalClient>,
        ActiveFrameSource,
        ViewportScaler,
        Option<String>,
        Option<String>,
    )> {
        let portal_apk = discover_portal_apk(self.config.portal_apk_path.as_deref());
        let adb_dyn: Arc<dyn AdbExec> = self.adb.clone();
        let portal =
            Arc::new(provision_portal(adb_dyn.clone(), serial, portal_apk.as_deref()).await?);

        // Best-effort initial tree lookup to initialize viewport bounds & foreground origin.
        let mut initial_scaler = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            guard.get(session_id).map(|s| s.scaler).unwrap_or_else(|| {
                ViewportScaler::from_native(DEFAULT_PHONE_WIDTH, DEFAULT_PHONE_HEIGHT)
                    .expect("default phone viewport is valid")
            })
        };
        let mut fg_pkg: Option<String> = None;
        let mut mapped_origin: Option<String> = None;

        if let Ok(tree) = portal.get_tree().await {
            if tree.screen_width > 0 && tree.screen_height > 0 {
                if let Ok(s) = ViewportScaler::from_native(tree.screen_width, tree.screen_height) {
                    initial_scaler = s;
                }
            }
            if let Some(pkg) = tree
                .package_name
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                fg_pkg = Some(pkg.to_string());
                mapped_origin = self.origin_mapper.map_package(pkg).ok();
            }
        }

        // Prefer primary ScrcpyFfmpegSource when both scrcpy-server & ffmpeg are available.
        let frame_source =
            if let Some((scrcpy_jar, ffmpeg_bin)) = discover_scrcpy_and_ffmpeg(&self.config) {
                match ScrcpyFfmpegSource::start(
                    Arc::clone(&self.adb),
                    ScrcpyStreamConfig {
                        serial: serial.to_string(),
                        scrcpy_server_path: scrcpy_jar,
                        scrcpy_server_version: self.config.scrcpy_server_version.clone(),
                        ffmpeg_path: ffmpeg_bin,
                        initial_scaler,
                        max_fps: 20,
                    },
                )
                .await
                {
                    Ok(src) => {
                        info!(session_id, serial, "Started ScrcpyFfmpegSource live stream");
                        ActiveFrameSource::Scrcpy(Arc::new(src))
                    }
                    Err(err) => {
                        warn!(
                            session_id,
                            serial,
                            error = %err,
                            "ScrcpyFfmpegSource failed; falling back to ScreencapFallbackSource"
                        );
                        let fb = ScreencapFallbackSource::start(
                            adb_dyn,
                            serial.to_string(),
                            initial_scaler,
                            2,
                        )?;
                        ActiveFrameSource::Screencap(Arc::new(fb))
                    }
                }
            } else {
                debug!(
                    session_id,
                    serial, "scrcpy-server or ffmpeg not found; using ScreencapFallbackSource"
                );
                let fb =
                    ScreencapFallbackSource::start(adb_dyn, serial.to_string(), initial_scaler, 2)?;
                ActiveFrameSource::Screencap(Arc::new(fb))
            };

        let scaler = frame_source.scaler();
        Ok((portal, frame_source, scaler, fg_pkg, mapped_origin))
    }
}

#[async_trait]
impl SessionController for RuntimeSessionController {
    async fn list_sessions(
        &self,
        include_closed: bool,
        include_owner_only: bool,
    ) -> KoiResult<Vec<SessionSummary>> {
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<SessionSummary> = guard
            .values()
            .filter(|s| {
                (include_closed || s.summary.state != SessionState::Closed)
                    && (include_owner_only || !s.summary.owner_only)
            })
            .map(|s| s.summary.clone())
            .collect();
        out.sort_by_key(|a| a.created_at);
        Ok(out)
    }

    async fn get_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
        validate_session_id(session_id)?;
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        guard
            .get(session_id)
            .map(|s| s.summary.clone())
            .ok_or_else(|| KoiError::SessionNotFound(format!("session '{session_id}' not found")))
    }

    async fn get_status(&self, session_id: &str) -> KoiResult<PhoneStatusDetail> {
        validate_session_id(session_id)?;
        let (summary, fg_pkg, mapped_origin, adb_serial, backend, scaler) = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            let current_scaler = sess
                .frame_source
                .as_ref()
                .map(ActiveFrameSource::scaler)
                .unwrap_or(sess.scaler);
            (
                sess.summary.clone(),
                sess.foreground_package.clone(),
                sess.mapped_origin.clone(),
                sess.adb_serial.clone(),
                sess.backend,
                current_scaler,
            )
        };
        let keeper_status = self.keeper.pair_status().await;

        Ok(PhoneStatusDetail {
            summary,
            foreground_package: fg_pkg,
            mapped_origin,
            adb_serial,
            backend,
            native_viewport: Some(scaler.native_viewport()),
            stream_viewport: Some(scaler.stream_viewport()),
            keeper_status,
        })
    }

    async fn create_session(&self, req: CreateSessionRequest) -> KoiResult<SessionSummary> {
        let active_count = self.active_session_count().await;
        if active_count >= self.config.max_sessions as usize {
            return Err(KoiError::RateLimited {
                message: format!(
                    "maximum active sessions ({}) reached",
                    self.config.max_sessions
                ),
                retry_after_secs: Some(5),
            });
        }

        let native_w = req.width.unwrap_or(DEFAULT_PHONE_WIDTH);
        let native_h = req.height.unwrap_or(DEFAULT_PHONE_HEIGHT);
        let scaler = ViewportScaler::from_native(native_w, native_h)?;

        let session_id = generate_session_id();
        let owner_only = req.owner_only && !req.share_with_agents;
        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut backend_kind = req.backend;
        let mut instance_id: Option<String> = None;
        let mut adb_serial: Option<String> = None;

        if let Some(kind) = req.backend {
            let inst_name = label.clone().unwrap_or_else(|| session_id.clone());
            let inst = self
                .backends
                .create(
                    kind,
                    PhoneCreateOptions {
                        name: inst_name,
                        profile: req.profile.clone(),
                        width: Some(native_w),
                        height: Some(native_h),
                        dpi: None,
                    },
                )
                .await?;
            backend_kind = Some(inst.backend);
            instance_id = Some(inst.id);
            if let Some(serial) = inst.adb_serial {
                if kind != BackendKind::Physical {
                    self.physical_backend.register_managed_serial(&serial);
                }
                adb_serial = Some(serial);
            }
        }

        let mut summary = SessionSummary::new_phone(
            session_id.clone(),
            label.clone(),
            owner_only,
            Some(scaler.stream_viewport()),
        );

        if let Some(ref raw_url) = req.url {
            validate_navigation_url(raw_url, true)?;
            if raw_url != "about:blank" {
                let parsed_origin = koi_core::normalize_https_origin(raw_url).ok();
                if let Some(orig) = parsed_origin {
                    summary.set_foreground(None, Some(orig));
                } else {
                    summary.url = raw_url.clone();
                }
            }
        }

        if owner_only {
            self.agent_token_store
                .mark_owner_only_session(&session_id, true)?;
        }

        let managed = ManagedSession {
            summary: summary.clone(),
            backend: backend_kind,
            instance_id,
            adb_serial,
            foreground_package: None,
            mapped_origin: summary.origin.clone(),
            scaler,
            portal: None,
            #[cfg(test)]
            test_portal: None,
            frame_source: None,
            ask_human_waiters: Vec::new(),
        };

        {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            guard.insert(session_id.clone(), managed);
        }

        let evt = ActivityEvent::new(
            &session_id,
            ActivityEventKind::SessionOpened,
            format!(
                "Created phone session{}",
                label
                    .as_deref()
                    .map(|l| format!(" \"{l}\""))
                    .unwrap_or_default()
            ),
        );
        self.emit_activity_event(evt).await;
        self.sink.emit_session_updated(summary.clone()).await;

        Ok(summary)
    }

    async fn start_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let (backend_opt, instance_id_opt, existing_serial) = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{session_id}' is closed"
                )));
            }
            (
                sess.backend,
                sess.instance_id.clone(),
                sess.adb_serial.clone(),
            )
        };

        let serial = if let (Some(kind), Some(inst_id)) = (backend_opt, instance_id_opt) {
            let started = self.backends.start(kind, &inst_id).await?;
            let ser = started.adb_serial.ok_or_else(|| {
                KoiError::BackendError(format!(
                    "backend '{kind:?}' started instance '{inst_id}' without an ADB serial"
                ))
            })?;
            if kind != BackendKind::Physical {
                self.physical_backend.register_managed_serial(&ser);
            }
            ser
        } else if let Some(ser) = existing_serial {
            ser
        } else {
            return Err(KoiError::InvalidInput(format!(
                "session '{session_id}' has no backend instance or attached ADB serial"
            )));
        };

        let (portal, frame_source, scaler, fg_pkg, mapped_origin) =
            self.attach_portal_and_stream(session_id, &serial).await?;

        let (old_portal, old_source, updated_summary) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            let old_portal = sess.portal.replace(portal);
            let old_source = sess.frame_source.replace(frame_source);
            sess.adb_serial = Some(serial);
            sess.scaler = scaler;
            sess.foreground_package = fg_pkg.clone();
            sess.mapped_origin = mapped_origin.clone();
            sess.summary.viewport = Some(scaler.stream_viewport());
            sess.summary.state = SessionState::Idle;
            sess.summary.pause_reason = None;
            sess.summary
                .set_foreground(fg_pkg.as_deref(), mapped_origin);
            (old_portal, old_source, sess.summary.clone())
        };

        if let Some(src) = old_source {
            src.stop().await;
        }
        if let Some(p) = old_portal {
            let _ = p.teardown().await;
        }

        self.sink
            .emit_session_updated(updated_summary.clone())
            .await;
        Ok(updated_summary)
    }

    async fn stop_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let (portal, frame_source, backend_opt, instance_id_opt, updated_summary) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{session_id}' is closed"
                )));
            }
            let portal = sess.portal.take();
            let frame_source = sess.frame_source.take();
            sess.summary.state = SessionState::Paused;
            sess.summary.pause_reason = Some("stopped".to_string());
            sess.summary.control_epoch = sess.summary.control_epoch.saturating_add(1);
            sess.summary.touch();
            (
                portal,
                frame_source,
                sess.backend,
                sess.instance_id.clone(),
                sess.summary.clone(),
            )
        };

        if let Some(src) = frame_source {
            src.stop().await;
        }
        if let Some(p) = portal {
            let _ = p.teardown().await;
        }
        if let (Some(kind), Some(inst_id)) = (backend_opt, instance_id_opt) {
            let _ = self.backends.stop(kind, &inst_id).await;
        }

        self.sink
            .emit_session_updated(updated_summary.clone())
            .await;
        Ok(updated_summary)
    }

    async fn close_session(&self, session_id: &str, reason: Option<&str>) -> KoiResult<()> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let (portal, frame_source, backend_opt, instance_id_opt, waiters, summary) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            let portal = sess.portal.take();
            let frame_source = sess.frame_source.take();
            let waiters = std::mem::take(&mut sess.ask_human_waiters);
            sess.summary.state = SessionState::Closed;
            sess.summary.needs_human_reason = None;
            sess.summary.needs_human_message = None;
            sess.summary.control_epoch = sess.summary.control_epoch.saturating_add(1);
            sess.summary.touch();
            (
                portal,
                frame_source,
                sess.backend,
                sess.instance_id.clone(),
                waiters,
                sess.summary.clone(),
            )
        };

        if let Some(src) = frame_source {
            src.stop().await;
        }
        if let Some(p) = portal {
            let _ = p.teardown().await;
        }
        if let (Some(kind), Some(inst_id)) = (backend_opt, instance_id_opt) {
            let _ = self.backends.stop(kind, &inst_id).await;
        }

        self.agent_token_store.release_owned_session(session_id);

        for tx in waiters {
            let _ = tx.send(HumanResolution {
                resolved: false,
                human_note: None,
                state: SessionState::Closed,
                ui_epoch: summary.aria_epoch,
                control_epoch: summary.control_epoch,
            });
        }

        let close_reason = reason.unwrap_or("closed");
        self.emit_activity_event(ActivityEvent::new(
            session_id,
            ActivityEventKind::SessionClosed,
            format!("Session closed ({close_reason})"),
        ))
        .await;
        self.sink.emit_session_closed(session_id, reason).await;

        Ok(())
    }

    async fn attach_phone(&self, req: AttachPhoneRequest) -> KoiResult<SessionSummary> {
        validate_adb_serial(&req.serial)?;
        let active_count = self.active_session_count().await;
        if active_count >= self.config.max_sessions as usize {
            return Err(KoiError::RateLimited {
                message: format!(
                    "maximum active sessions ({}) reached",
                    self.config.max_sessions
                ),
                retry_after_secs: Some(5),
            });
        }

        let inst = self
            .physical_backend
            .attach(&req.serial, req.label.as_deref())
            .await?;

        let session_id = generate_session_id();
        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| Some(inst.name.clone()));

        if req.owner_only {
            self.agent_token_store
                .mark_owner_only_session(&session_id, true)?;
        }

        let (portal, frame_source, scaler, fg_pkg, mapped_origin) = self
            .attach_portal_and_stream(&session_id, &req.serial)
            .await?;

        let mut summary = SessionSummary::new_phone(
            session_id.clone(),
            label.clone(),
            req.owner_only,
            Some(scaler.stream_viewport()),
        );
        summary.set_foreground(fg_pkg.as_deref(), mapped_origin.clone());

        let managed = ManagedSession {
            summary: summary.clone(),
            backend: Some(BackendKind::Physical),
            instance_id: Some(req.serial.clone()),
            adb_serial: Some(req.serial.clone()),
            foreground_package: fg_pkg,
            mapped_origin,
            scaler,
            portal: Some(portal),
            #[cfg(test)]
            test_portal: None,
            frame_source: Some(frame_source),
            ask_human_waiters: Vec::new(),
        };

        {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            guard.insert(session_id.clone(), managed);
        }

        self.emit_activity_event(ActivityEvent::new(
            &session_id,
            ActivityEventKind::SessionOpened,
            format!(
                "Attached phone session{}",
                label
                    .as_deref()
                    .map(|l| format!(" \"{l}\""))
                    .unwrap_or_default()
            ),
        ))
        .await;
        self.sink.emit_session_updated(summary.clone()).await;

        Ok(summary)
    }

    async fn pause_session(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> KoiResult<SessionSummary> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let summary = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{session_id}' is closed"
                )));
            }
            sess.summary.state = SessionState::Paused;
            sess.summary.pause_reason = reason
                .map(|r| Redactor::scrub_static(r.trim()))
                .filter(|r| !r.is_empty());
            sess.summary.control_epoch = sess.summary.control_epoch.saturating_add(1);
            sess.summary.touch();
            sess.summary.clone()
        };

        self.emit_activity_event(ActivityEvent::new(
            session_id,
            ActivityEventKind::SessionPaused,
            format!(
                "Session paused{}",
                summary
                    .pause_reason
                    .as_deref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            ),
        ))
        .await;
        self.sink.emit_session_updated(summary.clone()).await;

        Ok(summary)
    }

    async fn resume_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let summary = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{session_id}' is closed"
                )));
            }
            sess.summary.state = SessionState::Idle;
            sess.summary.pause_reason = None;
            sess.summary.control_epoch = sess.summary.control_epoch.saturating_add(1);
            sess.summary.touch();
            sess.summary.clone()
        };

        self.emit_activity_event(ActivityEvent::new(
            session_id,
            ActivityEventKind::SessionResumed,
            "Session resumed",
        ))
        .await;
        self.sink.emit_session_updated(summary.clone()).await;

        Ok(summary)
    }

    async fn navigate(
        &self,
        session_id: &str,
        action: NavigateAction,
    ) -> KoiResult<SessionSummary> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let (portal_opt, frame_src_opt) = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{session_id}' is closed"
                )));
            }
            (
                sess.portal.clone(),
                sess.frame_source.as_ref().map(ActiveFrameSource::as_trait),
            )
        };

        match &action {
            NavigateAction::Back => {
                if let Some(portal) = portal_opt.as_ref() {
                    portal.global_action(GlobalAction::Back).await?;
                }
            }
            NavigateAction::Forward => {}
            NavigateAction::Reload => {
                if let Some(src) = frame_src_opt.as_ref() {
                    let _ = src.capture_now().await;
                }
            }
            NavigateAction::Goto { url } => {
                validate_navigation_url(url, true)?;
                if url == "about:blank" {
                    if let Some(portal) = portal_opt.as_ref() {
                        portal.global_action(GlobalAction::Home).await?;
                    }
                } else if let Some(portal) = portal_opt.as_ref() {
                    portal.open_url(url).await?;
                }
            }
        }

        // Refresh foreground origin if portal is attached and action wasn't explicit about:blank.
        let refreshed_tree = if let Some(portal) = portal_opt.as_ref() {
            portal.get_tree().await.ok()
        } else {
            None
        };

        let summary = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            sess.summary.aria_epoch = sess.summary.aria_epoch.saturating_add(1);

            match &action {
                NavigateAction::Goto { url } if url == "about:blank" => {
                    sess.foreground_package = None;
                    sess.mapped_origin = None;
                    sess.summary.set_foreground(None, None);
                }
                NavigateAction::Goto { url } => {
                    let canon = koi_core::normalize_https_origin(url).ok();
                    if let Some(origin) = canon {
                        sess.mapped_origin = Some(origin.clone());
                        sess.summary.set_foreground(None, Some(origin));
                    } else {
                        sess.summary.url = url.clone();
                        sess.summary.touch();
                    }
                }
                _ => {
                    if let Some(tree) = refreshed_tree {
                        if let Some(pkg) = tree
                            .package_name
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let mapped = self.origin_mapper.map_package(pkg).ok();
                            sess.foreground_package = Some(pkg.to_string());
                            sess.mapped_origin = mapped.clone();
                            sess.summary.set_foreground(Some(pkg), mapped);
                        }
                    } else {
                        sess.summary.touch();
                    }
                }
            }

            sess.summary.clone()
        };

        self.emit_activity_event(ActivityEvent::new(
            session_id,
            ActivityEventKind::Navigation,
            match &action {
                NavigateAction::Back => "Navigated back".to_string(),
                NavigateAction::Forward => "Navigated forward".to_string(),
                NavigateAction::Reload => "Refreshed phone view".to_string(),
                NavigateAction::Goto { url } => format!("Navigated to {url}"),
            },
        ))
        .await;
        self.sink.emit_session_updated(summary.clone()).await;

        Ok(summary)
    }

    async fn enter_human_control(&self, session_id: &str) -> KoiResult<(SessionSummary, Viewport)> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let (summary, viewport) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{session_id}' is closed"
                )));
            }
            if sess.summary.state == SessionState::KeeperFill {
                return Err(KoiError::KeeperFillActive(format!(
                    "keeper_fill is active on session '{session_id}'"
                )));
            }
            let scaler = sess
                .frame_source
                .as_ref()
                .map(ActiveFrameSource::scaler)
                .unwrap_or(sess.scaler);
            let vp = scaler.stream_viewport();
            sess.scaler = scaler;
            sess.summary.viewport = Some(vp);
            sess.summary.state = SessionState::HumanControl;
            sess.summary.needs_human_reason = None;
            sess.summary.needs_human_message = None;
            sess.summary.pause_reason = None;
            sess.summary.control_epoch = sess.summary.control_epoch.saturating_add(1);
            sess.summary.touch();
            (sess.summary.clone(), vp)
        };

        self.emit_activity_event(ActivityEvent::new(
            session_id,
            ActivityEventKind::HumanTakeover,
            "Owner entered interactive takeover",
        ))
        .await;
        self.sink.emit_session_updated(summary.clone()).await;

        Ok((summary, viewport))
    }

    async fn release_human_control(
        &self,
        session_id: &str,
        human_note: Option<String>,
        pause: bool,
    ) -> KoiResult<SessionSummary> {
        validate_session_id(session_id)?;

        let clean_note = human_note
            .map(|n| Redactor::scrub_static(n.trim()))
            .filter(|n| !n.is_empty());

        let (summary, waiters) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{session_id}' is closed"
                )));
            }
            sess.summary.state = if pause {
                SessionState::Paused
            } else {
                SessionState::Idle
            };
            sess.summary.pause_reason = if pause {
                Some("owner_paused_on_release".to_string())
            } else {
                None
            };
            sess.summary.needs_human_reason = None;
            sess.summary.needs_human_message = None;
            sess.summary.control_epoch = sess.summary.control_epoch.saturating_add(1);
            sess.summary.aria_epoch = sess.summary.aria_epoch.saturating_add(1);
            sess.summary.touch();
            let waiters = std::mem::take(&mut sess.ask_human_waiters);
            (sess.summary.clone(), waiters)
        };

        // Wake every pending `phone_ask_human` waiter with `humanNote` and updated epochs.
        for tx in waiters {
            let _ = tx.send(HumanResolution {
                resolved: !pause,
                human_note: clean_note.clone(),
                state: summary.state,
                ui_epoch: summary.aria_epoch,
                control_epoch: summary.control_epoch,
            });
        }

        self.emit_activity_event(ActivityEvent::new(
            session_id,
            ActivityEventKind::HumanHandback,
            if pause {
                "Owner released takeover (paused)"
            } else {
                "Owner handed control back to agent"
            },
        ))
        .await;
        self.sink.emit_session_updated(summary.clone()).await;

        Ok(summary)
    }

    async fn dispatch_remote_input(&self, session_id: &str, input: RemoteInput) -> KoiResult<()> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        match input {
            RemoteInput::Navigate { navigate } => {
                let _ = self.navigate(session_id, navigate).await?;
                Ok(())
            }
            other => {
                let portal = self.get_portal(session_id).await?;
                match other {
                    RemoteInput::Tap { x, y } => portal.tap(x, y).await?,
                    RemoteInput::LongPress { x, y, duration_ms } => {
                        portal.long_press(x, y, duration_ms).await?
                    }
                    RemoteInput::Swipe {
                        x1,
                        y1,
                        x2,
                        y2,
                        duration_ms,
                    } => portal.swipe(x1, y1, x2, y2, duration_ms).await?,
                    RemoteInput::GlobalAction { action } => portal.global_action(action).await?,
                    RemoteInput::KeyEvent { key } => portal.key_event(&key).await?,
                    RemoteInput::InsertText { text } => {
                        portal.ime_commit_text(&text, false).await?
                    }
                    RemoteInput::Navigate { .. } => unreachable!(),
                }
                let _ = self.bump_ui_epoch(session_id).await;
                Ok(())
            }
        }
    }

    async fn request_human(
        &self,
        session_id: &str,
        reason: NeedsHumanReason,
        message: String,
        timeout_ms: u64,
    ) -> KoiResult<HumanResolution> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let scrubbed_msg = Redactor::scrub_static(message.trim());
        let (tx, rx) = oneshot::channel::<HumanResolution>();

        let summary = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{session_id}' is closed"
                )));
            }
            sess.summary.state = SessionState::NeedsHuman;
            sess.summary.needs_human_reason = Some(reason);
            sess.summary.needs_human_message = Some(scrubbed_msg.clone());
            sess.summary.touch();
            sess.ask_human_waiters.push(tx);
            sess.summary.clone()
        };

        self.emit_activity_event(ActivityEvent::new(
            session_id,
            ActivityEventKind::NeedsHuman,
            format!("Agent requested human assistance: {scrubbed_msg}"),
        ))
        .await;
        self.sink.emit_session_updated(summary).await;

        match tokio::time::timeout(Duration::from_millis(timeout_ms.max(1)), rx).await {
            Ok(Ok(resolution)) => Ok(resolution),
            Ok(Err(_)) | Err(_) => {
                let current = self.get_session(session_id).await?;
                Ok(HumanResolution {
                    resolved: false,
                    human_note: None,
                    state: current.state,
                    ui_epoch: current.aria_epoch,
                    control_epoch: current.control_epoch,
                })
            }
        }
    }

    async fn get_portal(&self, session_id: &str) -> KoiResult<Arc<dyn PortalClient>> {
        validate_session_id(session_id)?;
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let sess = guard.get(session_id).ok_or_else(|| {
            KoiError::SessionNotFound(format!("session '{session_id}' not found"))
        })?;
        #[cfg(test)]
        if let Some(ref p) = sess.test_portal {
            return Ok(Arc::clone(p));
        }
        sess.portal
            .as_ref()
            .map(|p| p.clone() as Arc<dyn PortalClient>)
            .ok_or_else(|| {
                KoiError::PortalError(format!(
                    "session '{session_id}' does not have an active Portal connection; start or attach the phone first"
                ))
            })
    }

    async fn get_frame_source(&self, session_id: &str) -> KoiResult<Arc<dyn FrameSource>> {
        validate_session_id(session_id)?;
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let sess = guard.get(session_id).ok_or_else(|| {
            KoiError::SessionNotFound(format!("session '{session_id}' not found"))
        })?;
        sess.frame_source
            .as_ref()
            .map(ActiveFrameSource::as_trait)
            .ok_or_else(|| {
                KoiError::BackendError(format!(
                    "session '{session_id}' does not have an active video stream; start or attach the phone first"
                ))
            })
    }

    async fn get_viewport_scaler(&self, session_id: &str) -> KoiResult<ViewportScaler> {
        validate_session_id(session_id)?;
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let sess = guard.get(session_id).ok_or_else(|| {
            KoiError::SessionNotFound(format!("session '{session_id}' not found"))
        })?;
        Ok(sess
            .frame_source
            .as_ref()
            .map(ActiveFrameSource::scaler)
            .unwrap_or(sess.scaler))
    }

    async fn get_adb_serial(&self, session_id: &str) -> KoiResult<String> {
        validate_session_id(session_id)?;
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        let sess = guard.get(session_id).ok_or_else(|| {
            KoiError::SessionNotFound(format!("session '{session_id}' not found"))
        })?;
        sess.adb_serial.clone().ok_or_else(|| {
            KoiError::BackendError(format!(
                "session '{session_id}' has no bound ADB device serial"
            ))
        })
    }

    async fn fill_secret(&self, req: FillSecretRequest) -> KoiResult<FillSecretResult> {
        validate_session_id(&req.session_id)?;
        self.check_not_keeper_fill(&req.session_id)?;

        // Fail closed if the snapshot RefCache is not attached; never allow unresolved `@eN` fills.
        let cache = self
            .ref_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                KoiError::StaleRef(
                    "snapshot ref cache unavailable; call phone_snapshot first".to_string(),
                )
            })?;

        let (
            portal,
            scaler,
            current_ui_epoch,
            control_epoch,
            prev_state,
            target_resolved,
            submit_resolved,
            summary_entering,
        ) = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get_mut(&req.session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{}' not found", req.session_id))
            })?;
            if sess.summary.state == SessionState::Closed {
                return Err(KoiError::SessionClosed(format!(
                    "session '{}' is closed",
                    req.session_id
                )));
            }
            if sess.summary.state == SessionState::KeeperFill {
                return Err(KoiError::KeeperFillActive(format!(
                    "keeper_fill is already active on session '{}'",
                    req.session_id
                )));
            }
            #[cfg(test)]
            let portal_opt = sess.test_portal.clone().or_else(|| {
                sess.portal
                    .as_ref()
                    .map(|p| p.clone() as Arc<dyn PortalClient>)
            });
            #[cfg(not(test))]
            let portal_opt = sess
                .portal
                .as_ref()
                .map(|p| p.clone() as Arc<dyn PortalClient>);
            let portal = portal_opt.ok_or_else(|| {
                KoiError::PortalError(format!(
                    "session '{}' has no active Portal connection",
                    req.session_id
                ))
            })?;

            let ui_epoch = sess.summary.aria_epoch;
            // Resolve BOTH target_ref and optional submit_ref fail-closed BEFORE entering KeeperFill!
            let target_resolved = cache.resolve(
                &req.session_id,
                &req.target_ref,
                req.expected_epoch,
                ui_epoch,
            )?;
            let submit_resolved = match req.submit_ref.as_deref() {
                Some(sref) => {
                    Some(cache.resolve(&req.session_id, sref, req.expected_epoch, ui_epoch)?)
                }
                None => None,
            };

            let scaler = sess
                .frame_source
                .as_ref()
                .map(ActiveFrameSource::scaler)
                .unwrap_or(sess.scaler);
            let prev_state = sess.summary.state;
            let control_epoch = sess.summary.control_epoch;
            sess.summary.state = SessionState::KeeperFill;
            sess.summary.touch();
            (
                portal,
                scaler,
                ui_epoch,
                control_epoch,
                prev_state,
                target_resolved,
                submit_resolved,
                sess.summary.clone(),
            )
        };

        // Arm RAII guard immediately so future cancellation or panic ALWAYS exits SessionState::KeeperFill.
        let secret_committed = Arc::new(AtomicBool::new(false));
        let mut state_guard = SessionFillStateGuard::new(
            Arc::clone(&self.sessions),
            req.session_id.clone(),
            prev_state,
            Arc::clone(&self.sink),
            Arc::clone(&secret_committed),
        );

        self.sink.emit_session_updated(summary_entering).await;

        let ctx = FillSessionContext {
            current_ui_epoch,
            viewport_scaler: Some(scaler),
            target_node_index: Some(target_resolved.node_index),
            target_bounds_hint: Some(target_resolved.bounds),
            expected_class_name: Some(target_resolved.class_name),
            expected_resource_id: target_resolved.resource_id,
            expected_bounds: Some(target_resolved.bounds),
            submit_node_index: submit_resolved.as_ref().map(|r| r.node_index),
            expected_submit_class_name: submit_resolved.as_ref().map(|r| r.class_name.clone()),
            expected_submit_resource_id: submit_resolved
                .as_ref()
                .and_then(|r| r.resource_id.clone()),
            expected_submit_bounds: submit_resolved.as_ref().map(|r| r.bounds),
            control_epoch: Some(control_epoch),
            secret_committed: Some(Arc::clone(&secret_committed)),
        };

        let session_id = req.session_id.clone();
        let outcome = self.fill_coordinator.fill_secret(portal, req, ctx).await;

        let committed = outcome.is_ok() || secret_committed.load(Ordering::Acquire);
        let updated_summary = {
            let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if let Some(sess) = guard.get_mut(&session_id) {
                if sess.summary.state == SessionState::KeeperFill {
                    sess.summary.state = if prev_state == SessionState::KeeperFill {
                        SessionState::Idle
                    } else {
                        prev_state
                    };
                }
                if committed {
                    sess.summary.secret_tainted = true;
                }
                if let Ok(ref res) = outcome {
                    sess.summary.aria_epoch = res.ui_epoch;
                }
                sess.summary.touch();
                Some(sess.summary.clone())
            } else {
                None
            }
        };

        state_guard.disarm();

        if let Some(summary) = updated_summary {
            self.sink.emit_session_updated(summary).await;
        }

        outcome
    }

    async fn push_media(&self, session_id: &str, local_path: &Path) -> KoiResult<String> {
        validate_session_id(session_id)?;
        self.check_not_keeper_fill(session_id)?;

        let (serial, portal_opt) = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            let sess = guard.get(session_id).ok_or_else(|| {
                KoiError::SessionNotFound(format!("session '{session_id}' not found"))
            })?;
            let serial = sess.adb_serial.clone().ok_or_else(|| {
                KoiError::BackendError(format!(
                    "session '{session_id}' has no bound ADB device serial"
                ))
            })?;
            (serial, sess.portal.clone())
        };

        let portal_ref = portal_opt.as_ref().map(|p| p.as_ref() as &dyn PortalClient);
        self.media_pusher
            .push_media(&serial, local_path, portal_ref)
            .await
    }

    async fn bump_ui_epoch(&self, session_id: &str) -> KoiResult<u64> {
        validate_session_id(session_id)?;
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let sess = guard.get_mut(session_id).ok_or_else(|| {
            KoiError::SessionNotFound(format!("session '{session_id}' not found"))
        })?;
        sess.summary.aria_epoch = sess.summary.aria_epoch.saturating_add(1);
        sess.summary.touch();
        Ok(sess.summary.aria_epoch)
    }

    async fn recent_activity(
        &self,
        session_id: Option<&str>,
        limit: usize,
    ) -> KoiResult<Vec<ActivityEvent>> {
        if let Some(sid) = session_id {
            validate_session_id(sid)?;
        }
        let guard = self.activity.read().unwrap_or_else(|e| e.into_inner());
        let cap = limit.clamp(1, MAX_ACTIVITY_HISTORY);
        let mut items: Vec<ActivityEvent> = guard
            .iter()
            .rev()
            .filter(|e| session_id.is_none_or(|sid| e.session_id == sid))
            .take(cap)
            .cloned()
            .collect();
        items.reverse();
        Ok(items)
    }

    async fn active_session_count(&self) -> usize {
        let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|s| s.summary.state != SessionState::Closed)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use koi_agent_plane::ResolvedRef;
    use koi_core::{
        BoundingBox, ConsumerPairStatus, FocusTarget, ImeStatus, PortalHealth, RedeemedSecret,
        SecretField, TouchAction, UiNode, UiTree,
    };
    use zeroize::Zeroizing;

    struct CountingKeeper {
        redeem_calls: AtomicUsize,
    }

    #[async_trait]
    impl KeeperBridge for CountingKeeper {
        async fn auto_pair(&self) -> KoiResult<ConsumerPairStatus> {
            Ok(ConsumerPairStatus::unpaired(Some("koi".into()), None))
        }
        async fn pair_status(&self) -> ConsumerPairStatus {
            ConsumerPairStatus::unpaired(Some("koi".into()), None)
        }
        async fn clear(&self) -> KoiResult<ConsumerPairStatus> {
            Ok(ConsumerPairStatus::unpaired(Some("koi".into()), None))
        }
        async fn ping(&self) -> KoiResult<String> {
            Ok("0.5.0".into())
        }
        async fn redeem_secret_ref(
            &self,
            origin: &str,
            _secret_ref: &str,
        ) -> KoiResult<RedeemedSecret> {
            self.redeem_calls.fetch_add(1, Ordering::SeqCst);
            Ok(RedeemedSecret {
                origin: origin.to_string(),
                consumer_id: "koi".to_string(),
                vault_id: "v1".to_string(),
                entry_id: "e1".to_string(),
                field: SecretField::Password,
                field_name: Some("Password".to_string()),
                value: Zeroizing::new(b"RuntimeTestSecret!9".to_vec()),
            })
        }
    }

    struct StubPortal {
        tree: UiTree,
        ime_ready: bool,
        fail_tap: bool,
        ime_status_hit: tokio::sync::Notify,
    }

    #[async_trait]
    impl PortalClient for StubPortal {
        async fn health(&self) -> KoiResult<PortalHealth> {
            Ok(PortalHealth {
                ok: true,
                version: Some("0.1.0".into()),
                accessibility_ready: true,
                ime_ready: true,
            })
        }
        async fn get_tree(&self) -> KoiResult<UiTree> {
            Ok(self.tree.clone())
        }
        async fn tap(&self, _x: i32, _y: i32) -> KoiResult<()> {
            if self.fail_tap {
                Err(KoiError::PortalError("post-commit tap failed".into()))
            } else {
                Ok(())
            }
        }
        async fn long_press(&self, _x: i32, _y: i32, _duration_ms: u32) -> KoiResult<()> {
            Ok(())
        }
        async fn swipe(
            &self,
            _x1: i32,
            _y1: i32,
            _x2: i32,
            _y2: i32,
            _duration_ms: u32,
        ) -> KoiResult<()> {
            Ok(())
        }
        async fn touch(&self, _action: TouchAction, _x: i32, _y: i32) -> KoiResult<()> {
            Ok(())
        }
        async fn global_action(&self, _action: GlobalAction) -> KoiResult<()> {
            Ok(())
        }
        async fn key_event(&self, _key: &str) -> KoiResult<()> {
            Ok(())
        }
        async fn focus_node(&self, _target: FocusTarget) -> KoiResult<()> {
            Ok(())
        }
        async fn app_launch(&self, _package: &str) -> KoiResult<()> {
            Ok(())
        }
        async fn open_url(&self, _url: &str) -> KoiResult<()> {
            Ok(())
        }
        async fn media_scan(&self, _remote_path: &str) -> KoiResult<()> {
            Ok(())
        }
        async fn ime_status(&self) -> KoiResult<ImeStatus> {
            self.ime_status_hit.notify_waiters();
            if self.ime_ready {
                Ok(ImeStatus {
                    input_connection_ready: true,
                    editor_package: Some("com.discord".to_string()),
                    ime_active: true,
                })
            } else {
                Ok(ImeStatus {
                    input_connection_ready: false,
                    editor_package: None,
                    ime_active: true,
                })
            }
        }
        async fn ime_commit_text(&self, _text: &str, _clear: bool) -> KoiResult<()> {
            Ok(())
        }
        async fn ime_commit_secret(
            &self,
            _expected_package: &str,
            _secret: &[u8],
            _clear: bool,
            _taint_focus: bool,
        ) -> KoiResult<()> {
            Ok(())
        }
    }

    fn make_test_tree() -> UiTree {
        UiTree {
            package_name: Some("com.discord".to_string()),
            activity_name: Some(".LoginActivity".to_string()),
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![
                UiNode {
                    index: 10,
                    class_name: "android.widget.EditText".to_string(),
                    package_name: Some("com.discord".to_string()),
                    resource_id: Some("com.discord:id/password".to_string()),
                    text: String::new(),
                    content_desc: None,
                    bounds: BoundingBox {
                        x: 80,
                        y: 300,
                        width: 560,
                        height: 80,
                    },
                    clickable: true,
                    long_clickable: false,
                    editable: true,
                    scrollable: false,
                    checkable: false,
                    checked: false,
                    focused: false,
                    enabled: true,
                    visible: true,
                    is_password: true,
                    tainted: false,
                    in_web_view: false,
                    children: Vec::new(),
                },
                UiNode {
                    index: 11,
                    class_name: "android.widget.Button".to_string(),
                    package_name: Some("com.discord".to_string()),
                    resource_id: Some("com.discord:id/login_btn".to_string()),
                    text: "Login".to_string(),
                    content_desc: None,
                    bounds: BoundingBox {
                        x: 160,
                        y: 500,
                        width: 400,
                        height: 90,
                    },
                    clickable: true,
                    long_clickable: false,
                    editable: false,
                    scrollable: false,
                    checkable: false,
                    checked: false,
                    focused: false,
                    enabled: true,
                    visible: true,
                    is_password: false,
                    tainted: false,
                    in_web_view: false,
                    children: Vec::new(),
                },
            ],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        }
    }

    fn make_test_controller(
        keeper: Arc<CountingKeeper>,
        portal: Arc<StubPortal>,
    ) -> (Arc<RuntimeSessionController>, Arc<RefCache>, String) {
        let cfg = KoiConfig::default();
        let adb = Arc::new(AdbClient::from_config(&cfg));
        let adb_dyn: Arc<dyn AdbExec> = adb.clone();
        let physical = Arc::new(PhysicalAdbBackend::new(adb_dyn));
        let registry = Arc::new(BackendRegistry::new());
        let token_store = Arc::new(AgentTokenStore::new());
        let sink = Arc::new(DeferredPrivacySink::new());

        let ctrl = RuntimeSessionController::new(
            cfg,
            adb,
            registry,
            physical,
            OriginMapper::with_defaults(),
            keeper as Arc<dyn KeeperBridge>,
            token_store,
            sink,
        );
        let ref_cache = Arc::new(RefCache::new());
        ctrl.attach_ref_cache(Arc::clone(&ref_cache));

        let sid = "phone_0011223344556677".to_string();
        let scaler = ViewportScaler::from_native(720, 1280).unwrap();
        let summary = SessionSummary::new_phone(
            sid.clone(),
            Some("Test Phone".into()),
            false,
            Some(scaler.stream_viewport()),
        );
        let managed = ManagedSession {
            summary,
            backend: None,
            instance_id: None,
            adb_serial: None,
            foreground_package: Some("com.discord".into()),
            mapped_origin: Some("https://discord.com".into()),
            scaler,
            portal: None,
            test_portal: Some(portal as Arc<dyn PortalClient>),
            frame_source: None,
            ask_human_waiters: Vec::new(),
        };
        ctrl.sessions.write().unwrap().insert(sid.clone(), managed);

        (ctrl, ref_cache, sid)
    }

    fn store_sample_refs(ref_cache: &RefCache, sid: &str, ui_epoch: u64) {
        let mut refs = HashMap::new();
        refs.insert(
            "@e1".to_string(),
            ResolvedRef {
                ref_id: "@e1".to_string(),
                node_index: 10,
                class_name: "android.widget.EditText".to_string(),
                resource_id: Some("com.discord:id/password".to_string()),
                bounds: BoundingBox {
                    x: 80,
                    y: 300,
                    width: 560,
                    height: 80,
                },
                clickable: true,
                long_clickable: false,
                editable: true,
                scrollable: false,
                checkable: false,
                checked: false,
                focused: false,
                enabled: true,
                is_password: true,
                tainted: false,
                in_web_view: false,
            },
        );
        refs.insert(
            "@e2".to_string(),
            ResolvedRef {
                ref_id: "@e2".to_string(),
                node_index: 11,
                class_name: "android.widget.Button".to_string(),
                resource_id: Some("com.discord:id/login_btn".to_string()),
                bounds: BoundingBox {
                    x: 160,
                    y: 500,
                    width: 400,
                    height: 90,
                },
                clickable: true,
                long_clickable: false,
                editable: false,
                scrollable: false,
                checkable: false,
                checked: false,
                focused: false,
                enabled: true,
                is_password: false,
                tainted: false,
                in_web_view: false,
            },
        );
        ref_cache.store(sid, ui_epoch, refs);
    }

    #[tokio::test]
    async fn fill_secret_drop_guard_restores_state_on_future_cancellation() {
        let keeper = Arc::new(CountingKeeper {
            redeem_calls: AtomicUsize::new(0),
        });
        let portal = Arc::new(StubPortal {
            tree: make_test_tree(),
            ime_ready: false, // keeps fill_secret polling so we can cancel mid-flight
            fail_tap: false,
            ime_status_hit: tokio::sync::Notify::new(),
        });
        let (ctrl, ref_cache, sid) = make_test_controller(Arc::clone(&keeper), Arc::clone(&portal));
        let epoch = ctrl.get_session(&sid).await.unwrap().aria_epoch;
        store_sample_refs(&ref_cache, &sid, epoch);

        let notified = portal.ime_status_hit.notified();
        let ctrl_task = Arc::clone(&ctrl);
        let sid_task = sid.clone();
        let handle = tokio::spawn(async move {
            let _ = ctrl_task
                .fill_secret(FillSecretRequest {
                    session_id: sid_task,
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "ab".repeat(32)),
                    expected_epoch: Some(epoch),
                    clear: true,
                    submit_ref: None,
                })
                .await;
        });

        // Wait until fill_secret is actively inside KeeperFill polling ime_status.
        notified.await;
        assert_eq!(
            ctrl.get_session(&sid).await.unwrap().state,
            SessionState::KeeperFill
        );

        // Cancel the in-flight fill_secret future!
        handle.abort();
        let _ = handle.await;

        // SessionFillStateGuard::drop MUST immediately restore state out of KeeperFill.
        let restored = ctrl.get_session(&sid).await.unwrap();
        assert_eq!(restored.state, SessionState::Idle);
        assert!(!ctrl.fill_coordinator.is_locked(&sid));
        assert_eq!(keeper.redeem_calls.load(Ordering::SeqCst), 0);

        // Prove session is NOT deadlocked: subsequent operations (e.g. pause/resume) succeed!
        let paused = ctrl.pause_session(&sid, Some("post-cancel")).await.unwrap();
        assert_eq!(paused.state, SessionState::Paused);
    }

    #[tokio::test]
    async fn fill_secret_stale_ref_fails_closed_before_entering_keeper_fill_or_redeeming() {
        let keeper = Arc::new(CountingKeeper {
            redeem_calls: AtomicUsize::new(0),
        });
        let portal = Arc::new(StubPortal {
            tree: make_test_tree(),
            ime_ready: true,
            fail_tap: false,
            ime_status_hit: tokio::sync::Notify::new(),
        });
        let (ctrl, _ref_cache, sid) = make_test_controller(Arc::clone(&keeper), portal);

        // No snapshot cached -> MUST fail closed with 409 stale_ref before KeeperFill or Keeper redeem.
        let err = ctrl
            .fill_secret(FillSecretRequest {
                session_id: sid.clone(),
                target_ref: "@e1".to_string(),
                secret_ref: format!("kpref_{}", "cd".repeat(32)),
                expected_epoch: None,
                clear: false,
                submit_ref: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "stale_ref");
        assert_eq!(err.http_status().as_u16(), 409);
        assert_eq!(
            ctrl.get_session(&sid).await.unwrap().state,
            SessionState::Idle
        );
        assert_eq!(keeper.redeem_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn fill_secret_latches_secret_tainted_when_post_commit_submit_tap_fails() {
        let keeper = Arc::new(CountingKeeper {
            redeem_calls: AtomicUsize::new(0),
        });
        let portal = Arc::new(StubPortal {
            tree: make_test_tree(),
            ime_ready: true,
            fail_tap: true, // ime_commit_secret succeeds, submit tap fails!
            ime_status_hit: tokio::sync::Notify::new(),
        });
        let (ctrl, ref_cache, sid) = make_test_controller(Arc::clone(&keeper), portal);
        let epoch = ctrl.get_session(&sid).await.unwrap().aria_epoch;
        store_sample_refs(&ref_cache, &sid, epoch);

        let err = ctrl
            .fill_secret(FillSecretRequest {
                session_id: sid.clone(),
                target_ref: "@e1".to_string(),
                secret_ref: format!("kpref_{}", "ef".repeat(32)),
                expected_epoch: Some(epoch),
                clear: true,
                submit_ref: Some("@e2".to_string()),
            })
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "portal_error");
        let after = ctrl.get_session(&sid).await.unwrap();
        assert_eq!(after.state, SessionState::Idle);
        assert!(
            after.secret_tainted,
            "secret_tainted MUST be latched even if post-commit submit_ref tap fails"
        );
    }

    #[tokio::test]
    async fn release_human_control_with_pause_reports_resolved_false() {
        let keeper = Arc::new(CountingKeeper {
            redeem_calls: AtomicUsize::new(0),
        });
        let portal = Arc::new(StubPortal {
            tree: make_test_tree(),
            ime_ready: true,
            fail_tap: false,
            ime_status_hit: tokio::sync::Notify::new(),
        });
        let (ctrl, _ref_cache, sid) = make_test_controller(keeper, portal);

        let ctrl_wait = Arc::clone(&ctrl);
        let sid_wait = sid.clone();
        let waiter = tokio::spawn(async move {
            ctrl_wait
                .request_human(
                    &sid_wait,
                    NeedsHumanReason::Captcha,
                    "Need human".to_string(),
                    5_000,
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = ctrl.enter_human_control(&sid).await.unwrap();
        // Fail-closed lease/grace expiry calls release_human_control(..., pause = true).
        let _ = ctrl.release_human_control(&sid, None, true).await.unwrap();

        let res = waiter.await.unwrap().unwrap();
        assert!(
            !res.resolved,
            "fail-closed pause release must report resolved = false"
        );
        assert_eq!(res.state, SessionState::Paused);
    }
}

//! Non-preemptible 8-step zero-leak Keeper Tier 3 secret injection coordinator (`docs/PLAN.md` §4.4).

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use koi_core::{
    is_valid_secret_ref, validate_session_id, ActivityEvent, ActivityEventKind, AgentPointerAction,
    AgentPointerEvent, BoundingBox, FillSecretRequest, FillSecretResult, FocusTarget, KeeperBridge,
    KoiError, KoiResult, OriginMapper, PortalClient, PrivacyMaskSink, Redactor, UiNode, UiTree,
    Viewport, ViewportScaler,
};
use serde_json::json;

/// Default maximum wait for `KoiImeService` readiness after focusing the target input (`1500ms`).
pub const DEFAULT_IME_READY_TIMEOUT: Duration = Duration::from_millis(1500);
/// Default polling interval for Portal `/v1/ime/status` (`50ms`).
pub const DEFAULT_IME_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Default post-injection settle period before clearing `privacy.mask` (`250ms`).
pub const DEFAULT_POST_FILL_SETTLE: Duration = Duration::from_millis(250);

const ANDROID_WEBVIEW_CLASS: &str = "android.webkit.WebView";
const PRIVACY_MASK_REASON_KEEPER_FILL: &str = "keeper_fill";

/// Timing configuration for [`KeeperFillCoordinator`].
#[derive(Debug, Clone, Copy)]
pub struct KeeperFillConfig {
    pub ime_ready_timeout: Duration,
    pub ime_poll_interval: Duration,
    pub post_fill_settle: Duration,
}

impl Default for KeeperFillConfig {
    fn default() -> Self {
        Self {
            ime_ready_timeout: DEFAULT_IME_READY_TIMEOUT,
            ime_poll_interval: DEFAULT_IME_POLL_INTERVAL,
            post_fill_settle: DEFAULT_POST_FILL_SETTLE,
        }
    }
}

/// Maximum pixel delta tolerated when matching live node bounds without a `resource_id`.
const LIVE_BOUNDS_TOLERANCE_PX: i32 = 4;

/// Per-call session metadata supplied by the session controller to [`KeeperFillCoordinator`].
#[derive(Debug, Clone, Default)]
pub struct FillSessionContext {
    /// Current `ui_epoch` (`ariaEpoch`) of the session for `expected_epoch` verification.
    pub current_ui_epoch: u64,
    /// Optional [`ViewportScaler`] converting native Android coordinates to Fish stream coordinates.
    pub viewport_scaler: Option<ViewportScaler>,
    /// Required pre-resolved target node index from the session's snapshot ref table (fail-closed if `None`).
    pub target_node_index: Option<usize>,
    /// Optional pre-resolved target node bounds (native pixels) for Step 1 `agent.pointer` cue.
    pub target_bounds_hint: Option<BoundingBox>,
    /// Optional expected live target `class_name` from the snapshot ref for SEC-03 identity verification.
    pub expected_class_name: Option<String>,
    /// Optional expected live target `resource_id` from the snapshot ref for SEC-03 identity verification.
    pub expected_resource_id: Option<String>,
    /// Optional expected live target `bounds` from the snapshot ref (checked when `resource_id` is absent).
    pub expected_bounds: Option<BoundingBox>,
    /// Pre-resolved submit node index from the session's snapshot ref table (required when `submit_ref` is `Some`).
    pub submit_node_index: Option<usize>,
    /// Optional expected live submit node `class_name`.
    pub expected_submit_class_name: Option<String>,
    /// Optional expected live submit node `resource_id`.
    pub expected_submit_resource_id: Option<String>,
    /// Optional expected live submit node `bounds`.
    pub expected_submit_bounds: Option<BoundingBox>,
    /// Optional `control_epoch` attached to the emitted `keeper_fill` activity event.
    pub control_epoch: Option<u64>,
    /// Optional latch set to `true` immediately after `portal.ime_commit_secret` succeeds, so the
    /// session controller permanently latches `secret_tainted = true` even if a post-commit submit tap fails.
    pub secret_committed: Option<Arc<AtomicBool>>,
}

/// Coordinates the exact 8-step zero-leak `phone_fill_secret` sequence over
/// [`KeeperBridge`], [`PortalClient`], [`PrivacyMaskSink`], and [`OriginMapper`].
pub struct KeeperFillCoordinator {
    keeper: Arc<dyn KeeperBridge>,
    origin_mapper: OriginMapper,
    sink: Arc<dyn PrivacyMaskSink>,
    config: KeeperFillConfig,
    active_locks: Arc<Mutex<HashSet<String>>>,
}

impl KeeperFillCoordinator {
    /// Creates a [`KeeperFillCoordinator`] with default production timings (`1500ms` IME wait, `250ms` settle).
    pub fn new(
        keeper: Arc<dyn KeeperBridge>,
        origin_mapper: OriginMapper,
        sink: Arc<dyn PrivacyMaskSink>,
    ) -> Self {
        Self::with_config(keeper, origin_mapper, sink, KeeperFillConfig::default())
    }

    /// Creates a [`KeeperFillCoordinator`] with custom timing configuration (e.g., instant settle in unit tests).
    pub fn with_config(
        keeper: Arc<dyn KeeperBridge>,
        origin_mapper: OriginMapper,
        sink: Arc<dyn PrivacyMaskSink>,
        config: KeeperFillConfig,
    ) -> Self {
        Self {
            keeper,
            origin_mapper,
            sink,
            config,
            active_locks: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Returns `true` if `session_id` currently holds an active non-preemptible `keeper_fill` lock.
    pub fn is_locked(&self, session_id: &str) -> bool {
        self.active_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(session_id)
    }

    /// Executes the 8-step zero-leak Keeper Tier 3 secret injection sequence.
    pub async fn fill_secret(
        &self,
        portal: Arc<dyn PortalClient>,
        req: FillSecretRequest,
        ctx: FillSessionContext,
    ) -> KoiResult<FillSecretResult> {
        // Fast-fail validation before mutating session state or emitting telemetry.
        validate_session_id(&req.session_id)?;
        if !is_valid_secret_ref(&req.secret_ref) {
            return Err(KoiError::InvalidInput(
                "secretRef must match ^kpref_[0-9a-f]{64}$".to_string(),
            ));
        }
        if let Some(expected_epoch) = req.expected_epoch {
            if expected_epoch != ctx.current_ui_epoch {
                return Err(KoiError::StaleRef(format!(
                    "expected uiEpoch {expected_epoch}, current uiEpoch is {}",
                    ctx.current_ui_epoch
                )));
            }
        }
        if ctx.target_node_index.is_none() {
            return Err(KoiError::StaleRef(format!(
                "target ref '{}' has no resolved snapshot node index; call phone_snapshot first",
                req.target_ref
            )));
        }
        if let Some(ref submit_ref) = req.submit_ref {
            if ctx.submit_node_index.is_none() {
                return Err(KoiError::StaleRef(format!(
                    "submit ref '{submit_ref}' has no resolved snapshot node index; call phone_snapshot first"
                )));
            }
        }

        // Step 1: Acquire exclusive non-preemptible `keeper_fill` lock (409 keeper_fill_active if busy)
        // and emit `agent.pointer` `fill_secret` highlight BEFORE activating privacy.mask.
        let mut guard = self.acquire_lock_guard(&req.session_id)?;

        if let Some(pointer_event) = build_fill_pointer_event(&req.session_id, &ctx) {
            self.sink.emit_agent_pointer(pointer_event).await;
        }

        // Step 2: Emit `privacy.mask { active: true, reason: "keeper_fill" }`.
        // Guard is now armed so ANY subsequent error, cancellation, or panic clears the mask & lock.
        guard.mark_mask_active();
        self.sink
            .set_privacy_mask(&req.session_id, true, Some(PRIVACY_MASK_REASON_KEEPER_FILL))
            .await;

        let outcome = self.execute_masked_fill(portal, &req, &ctx).await;

        // Step 8: On success, brief configurable settle (default 250ms), then clear privacy.mask
        // and release the exclusive lock cleanly.
        if outcome.is_ok() && !self.config.post_fill_settle.is_zero() {
            tokio::time::sleep(self.config.post_fill_settle).await;
        }
        guard.release().await;

        outcome
    }

    async fn execute_masked_fill(
        &self,
        portal: Arc<dyn PortalClient>,
        req: &FillSecretRequest,
        ctx: &FillSessionContext,
    ) -> KoiResult<FillSecretResult> {
        // Step 3: Query live Portal `/v1/tree`; verify foreground package, compute mapped origin,
        // verify target node exists, is editable, and is NOT inside android.webkit.WebView.
        let tree = portal.get_tree().await?;
        let expected_package = tree
            .package_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                KoiError::PortalError(
                    "foreground package_name is empty or unavailable; refusing keeper_fill"
                        .to_string(),
                )
            })?
            .to_string();

        let mapped_origin = self.origin_mapper.map_package(&expected_package)?;

        let target = resolve_target_node(
            &tree,
            &req.target_ref,
            ctx.target_node_index,
            ctx.expected_class_name.as_deref(),
            ctx.expected_resource_id.as_deref(),
            ctx.expected_bounds,
        )?;
        if target.in_web_view {
            return Err(KoiError::Forbidden(
                "refusing keeper_fill inside android.webkit.WebView (fail-closed)".to_string(),
            ));
        }
        if !target.node.editable {
            return Err(KoiError::InvalidInput(format!(
                "target ref '{}' (node {}) is not editable",
                req.target_ref, target.node.index
            )));
        }
        let target_node_index = target.node.index;

        let submit_center = if let Some(ref submit_ref) = req.submit_ref {
            let submit = resolve_target_node(
                &tree,
                submit_ref,
                ctx.submit_node_index,
                ctx.expected_submit_class_name.as_deref(),
                ctx.expected_submit_resource_id.as_deref(),
                ctx.expected_submit_bounds,
            )?;
            Some(submit.node.bounds.center())
        } else {
            None
        };

        // Step 4: Focus target node via Portal `/v1/action/focus` and verify `KoiImeService`
        // readiness via `/v1/ime/status` (bounded <= 1500ms) BEFORE redeeming from Keeper.
        portal
            .focus_node(FocusTarget::NodeIndex(target_node_index))
            .await?;

        self.wait_for_ime_ready(&*portal, &expected_package).await?;

        // Step 5: Redeem single-use `kpref_` secret from Keeper bound to `mapped_origin`.
        let redeemed = self
            .keeper
            .redeem_secret_ref(&mapped_origin, &req.secret_ref)
            .await?;

        // Step 6: Commit secret directly via Portal AES-256-GCM IME RPC and drop/zeroize immediately.
        let field = redeemed.field;
        let origin = redeemed.origin.clone();
        let commit_res = portal
            .ime_commit_secret(
                &expected_package,
                redeemed.value.as_slice(),
                req.clear,
                true,
            )
            .await;
        drop(redeemed);
        commit_res?;
        if let Some(ref flag) = ctx.secret_committed {
            flag.store(true, Ordering::Release);
        }

        // Step 7: Optionally tap `submit_ref` and record scrubbed `keeper_fill` activity event
        // (origin + field name ONLY, NEVER secret bytes or `kpref_`).
        if let Some((cx, cy)) = submit_center {
            portal.tap(cx, cy).await?;
        }

        let summary =
            Redactor::scrub_static(&format!("Filled Keeper {} for {}", field.as_str(), origin));
        let mut event = ActivityEvent::new(&req.session_id, ActivityEventKind::KeeperFill, summary);
        event.tool_name = Some("phone_fill_secret".to_string());
        event.control_epoch = ctx.control_epoch;
        event.ok = Some(true);
        event.details = Some(json!({
            "origin": origin,
            "field": field.as_str(),
        }));
        self.sink.emit_activity(event).await;

        Ok(FillSecretResult {
            session_id: req.session_id.clone(),
            origin,
            field,
            ui_epoch: ctx.current_ui_epoch.saturating_add(1),
            secret_tainted: true,
        })
    }

    async fn wait_for_ime_ready(
        &self,
        portal: &dyn PortalClient,
        expected_package: &str,
    ) -> KoiResult<()> {
        let deadline = Instant::now() + self.config.ime_ready_timeout;
        loop {
            let status = portal.ime_status().await?;
            if status.input_connection_ready
                && status.editor_package.as_deref() == Some(expected_package)
            {
                return Ok(());
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(KoiError::Timeout(format!(
                    "KoiImeService did not become ready for package '{expected_package}' within {}ms",
                    self.config.ime_ready_timeout.as_millis()
                )));
            }

            let remaining = deadline.saturating_duration_since(now);
            tokio::time::sleep(self.config.ime_poll_interval.min(remaining)).await;
        }
    }

    fn acquire_lock_guard(&self, session_id: &str) -> KoiResult<KeeperFillGuard> {
        let mut locks = self.active_locks.lock().unwrap_or_else(|e| e.into_inner());
        if !locks.insert(session_id.to_string()) {
            return Err(KoiError::KeeperFillActive(format!(
                "keeper_fill is already active on session '{session_id}'"
            )));
        }
        Ok(KeeperFillGuard {
            session_id: session_id.to_string(),
            active_locks: Arc::clone(&self.active_locks),
            sink: Arc::clone(&self.sink),
            mask_active: false,
            released: false,
        })
    }
}

/// RAII drop guard guaranteeing `privacy.mask: false` emission and exclusive lock release
/// on normal completion, errors, future cancellation, or panics.
struct KeeperFillGuard {
    session_id: String,
    active_locks: Arc<Mutex<HashSet<String>>>,
    sink: Arc<dyn PrivacyMaskSink>,
    mask_active: bool,
    released: bool,
}

impl KeeperFillGuard {
    fn mark_mask_active(&mut self) {
        self.mask_active = true;
    }

    async fn release(mut self) {
        if self.mask_active {
            self.sink
                .set_privacy_mask(&self.session_id, false, None)
                .await;
            self.mask_active = false;
        }
        self.release_lock_sync();
        self.released = true;
    }

    fn release_lock_sync(&self) {
        let mut locks = self.active_locks.lock().unwrap_or_else(|e| e.into_inner());
        locks.remove(&self.session_id);
    }
}

impl Drop for KeeperFillGuard {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.release_lock_sync();
        if self.mask_active {
            let sink = Arc::clone(&self.sink);
            let session_id = self.session_id.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    sink.set_privacy_mask(&session_id, false, None).await;
                });
            }
        }
        self.released = true;
    }
}

struct ResolvedNode<'a> {
    node: &'a UiNode,
    in_web_view: bool,
}

fn resolve_target_node<'a>(
    tree: &'a UiTree,
    raw_ref: &str,
    explicit_index: Option<usize>,
    expected_class_name: Option<&str>,
    expected_resource_id: Option<&str>,
    expected_bounds: Option<BoundingBox>,
) -> KoiResult<ResolvedNode<'a>> {
    let target_index = explicit_index.ok_or_else(|| {
        KoiError::StaleRef(format!(
            "element '{raw_ref}' has no resolved snapshot node index; call phone_snapshot first"
        ))
    })?;

    let found = find_node_by_index(&tree.nodes, target_index, false).ok_or_else(|| {
        KoiError::StaleRef(format!(
            "target element '{raw_ref}' (node {target_index}) no longer present in live accessibility tree"
        ))
    })?;

    verify_live_node_identity(
        raw_ref,
        found.node,
        expected_class_name,
        expected_resource_id,
        expected_bounds,
    )?;

    Ok(found)
}

fn verify_live_node_identity(
    raw_ref: &str,
    node: &UiNode,
    expected_class_name: Option<&str>,
    expected_resource_id: Option<&str>,
    expected_bounds: Option<BoundingBox>,
) -> KoiResult<()> {
    if let Some(exp_cls) = expected_class_name {
        if node.class_name != exp_cls {
            return Err(KoiError::StaleRef(format!(
                "live node for '{raw_ref}' changed class_name ('{}' != expected '{exp_cls}'); call phone_snapshot again",
                node.class_name
            )));
        }
    }

    if let Some(exp_res) = expected_resource_id {
        if node.resource_id.as_deref() != Some(exp_res) {
            return Err(KoiError::StaleRef(format!(
                "live node for '{raw_ref}' changed resource_id; call phone_snapshot again"
            )));
        }
    } else if expected_class_name.is_some() || expected_bounds.is_some() {
        if expected_class_name.is_some() && node.resource_id.is_some() {
            return Err(KoiError::StaleRef(format!(
                "live node for '{raw_ref}' unexpectedly acquired a resource_id; call phone_snapshot again"
            )));
        }
        if let Some(exp_bounds) = expected_bounds {
            if !bounds_within_tolerance(node.bounds, exp_bounds, LIVE_BOUNDS_TOLERANCE_PX) {
                return Err(KoiError::StaleRef(format!(
                    "live node for '{raw_ref}' shifted bounds since snapshot; call phone_snapshot again"
                )));
            }
        }
    }

    Ok(())
}

fn bounds_within_tolerance(actual: BoundingBox, expected: BoundingBox, tol: i32) -> bool {
    (actual.x - expected.x).abs() <= tol
        && (actual.y - expected.y).abs() <= tol
        && (actual.width - expected.width).abs() <= tol
        && (actual.height - expected.height).abs() <= tol
}

fn find_node_by_index<'a>(
    nodes: &'a [UiNode],
    target_index: usize,
    ancestor_web_view: bool,
) -> Option<ResolvedNode<'a>> {
    for node in nodes {
        let in_wv =
            ancestor_web_view || node.in_web_view || node.class_name == ANDROID_WEBVIEW_CLASS;
        if node.index == target_index {
            return Some(ResolvedNode {
                node,
                in_web_view: in_wv,
            });
        }
        if let Some(found) = find_node_by_index(&node.children, target_index, in_wv) {
            return Some(found);
        }
    }
    None
}

fn build_fill_pointer_event(
    session_id: &str,
    ctx: &FillSessionContext,
) -> Option<AgentPointerEvent> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0);

    let (viewport, x, y, box_rect) = match (ctx.viewport_scaler, ctx.target_bounds_hint) {
        (Some(scaler), Some(native_bounds)) => {
            let stream_bounds = scaler.native_rect_to_stream(native_bounds);
            let (ncx, ncy) = native_bounds.center();
            let (sx, sy) = scaler.native_to_stream(ncx as f64, ncy as f64);
            (
                scaler.stream_viewport(),
                sx,
                sy,
                stream_bounds.to_pointer_box(),
            )
        }
        (Some(scaler), None) => {
            let vp = scaler.stream_viewport();
            (vp, vp.width as f64 / 2.0, vp.height as f64 / 2.0, None)
        }
        (None, Some(bounds)) => {
            let vp = Viewport {
                width: 720,
                height: 1280,
            };
            let (cx, cy) = bounds.center();
            (vp, cx as f64, cy as f64, bounds.to_pointer_box())
        }
        (None, None) => {
            let vp = Viewport {
                width: 720,
                height: 1280,
            };
            (vp, vp.width as f64 / 2.0, vp.height as f64 / 2.0, None)
        }
    };

    AgentPointerEvent::new_clamped(
        session_id,
        AgentPointerAction::FillSecret,
        x,
        y,
        viewport,
        box_rect,
        ts,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use koi_core::{
        ConsumerPairStatus, GlobalAction, ImeStatus, PortalHealth, RedeemedSecret, SecretField,
        SessionSummary, TouchAction,
    };
    use zeroize::Zeroizing;

    struct CommittedSecret {
        expected_package: String,
        secret: Vec<u8>,
        clear: bool,
        taint_focus: bool,
    }

    #[derive(Default)]
    struct EventLog {
        entries: Mutex<Vec<String>>,
        activities: Mutex<Vec<ActivityEvent>>,
        mask_transitions: Mutex<Vec<(String, bool, Option<String>)>>,
        pointers: Mutex<Vec<AgentPointerEvent>>,
        committed_secrets: Mutex<Vec<CommittedSecret>>,
        taps: Mutex<Vec<(i32, i32)>>,
    }

    impl EventLog {
        fn record(&self, tag: impl Into<String>) {
            self.entries.lock().unwrap().push(tag.into());
        }
    }

    struct MockSink {
        log: Arc<EventLog>,
    }

    #[async_trait]
    impl PrivacyMaskSink for MockSink {
        async fn set_privacy_mask(&self, session_id: &str, active: bool, reason: Option<&str>) {
            self.log.record(format!("privacy.mask:{active}"));
            self.log.mask_transitions.lock().unwrap().push((
                session_id.to_string(),
                active,
                reason.map(str::to_string),
            ));
        }

        async fn emit_agent_pointer(&self, event: AgentPointerEvent) {
            self.log.record(format!("agent.pointer:{:?}", event.action));
            self.log.pointers.lock().unwrap().push(event);
        }

        async fn emit_session_updated(&self, _summary: SessionSummary) {}
        async fn emit_session_closed(&self, _session_id: &str, _reason: Option<&str>) {}

        async fn emit_activity(&self, event: ActivityEvent) {
            self.log.record("activity.keeper_fill");
            self.log.activities.lock().unwrap().push(event);
        }
    }

    struct MockKeeper {
        log: Arc<EventLog>,
        redeem_calls: Mutex<usize>,
        secret_value: Vec<u8>,
        fail_redeem: bool,
    }

    #[async_trait]
    impl KeeperBridge for MockKeeper {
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
            Ok("0.5.0".to_string())
        }
        async fn redeem_secret_ref(
            &self,
            origin: &str,
            _secret_ref: &str,
        ) -> KoiResult<RedeemedSecret> {
            self.log.record("keeper.redeem");
            *self.redeem_calls.lock().unwrap() += 1;
            if self.fail_redeem {
                return Err(KoiError::KeeperError("mock redeem failure".into()));
            }
            Ok(RedeemedSecret {
                origin: origin.to_string(),
                consumer_id: "koi".to_string(),
                vault_id: "v1".to_string(),
                entry_id: "e1".to_string(),
                field: SecretField::Password,
                field_name: Some("Password".to_string()),
                value: Zeroizing::new(self.secret_value.clone()),
            })
        }
    }

    struct MockPortal {
        log: Arc<EventLog>,
        tree: UiTree,
        ime_statuses: Mutex<Vec<ImeStatus>>,
        fail_commit: bool,
        fail_tap: bool,
    }

    #[async_trait]
    impl PortalClient for MockPortal {
        async fn health(&self) -> KoiResult<PortalHealth> {
            Ok(PortalHealth {
                ok: true,
                version: Some("0.1.0".into()),
                accessibility_ready: true,
                ime_ready: true,
            })
        }
        async fn get_tree(&self) -> KoiResult<UiTree> {
            self.log.record("portal.get_tree");
            Ok(self.tree.clone())
        }
        async fn tap(&self, x: i32, y: i32) -> KoiResult<()> {
            self.log.record("portal.tap");
            if self.fail_tap {
                return Err(KoiError::PortalError("mock submit tap failure".into()));
            }
            self.log.taps.lock().unwrap().push((x, y));
            Ok(())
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
            self.log.record("portal.focus_node");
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
            self.log.record("portal.ime_status");
            let mut guard = self.ime_statuses.lock().unwrap();
            if guard.len() > 1 {
                Ok(guard.remove(0))
            } else {
                Ok(guard[0].clone())
            }
        }
        async fn ime_commit_text(&self, _text: &str, _clear: bool) -> KoiResult<()> {
            Ok(())
        }
        async fn ime_commit_secret(
            &self,
            expected_package: &str,
            secret: &[u8],
            clear: bool,
            taint_focus: bool,
        ) -> KoiResult<()> {
            self.log.record("portal.ime_commit_secret");
            if self.fail_commit {
                return Err(KoiError::PortalError("mock commit failure".into()));
            }
            self.log
                .committed_secrets
                .lock()
                .unwrap()
                .push(CommittedSecret {
                    expected_package: expected_package.to_string(),
                    secret: secret.to_vec(),
                    clear,
                    taint_focus,
                });
            Ok(())
        }
    }

    fn make_node(index: usize, editable: bool, in_web_view: bool, bounds: BoundingBox) -> UiNode {
        UiNode {
            index,
            class_name: if editable {
                "android.widget.EditText".to_string()
            } else {
                "android.widget.Button".to_string()
            },
            package_name: Some("com.zhiliaoapp.musically".to_string()),
            resource_id: None,
            text: String::new(),
            content_desc: None,
            bounds,
            clickable: true,
            long_clickable: false,
            editable,
            scrollable: false,
            checkable: false,
            checked: false,
            focused: false,
            enabled: true,
            visible: true,
            is_password: editable,
            tainted: false,
            in_web_view,
            children: Vec::new(),
        }
    }

    fn fast_config() -> KeeperFillConfig {
        KeeperFillConfig {
            ime_ready_timeout: Duration::from_millis(80),
            ime_poll_interval: Duration::from_millis(5),
            post_fill_settle: Duration::ZERO,
        }
    }

    #[tokio::test]
    async fn full_8_step_ordering_focus_and_ime_before_redeem_and_scrubbed_activity() {
        let log = Arc::new(EventLog::default());
        let sink = Arc::new(MockSink { log: log.clone() });
        let keeper = Arc::new(MockKeeper {
            log: log.clone(),
            redeem_calls: Mutex::new(0),
            secret_value: b"VerySecretPass!99".to_vec(),
            fail_redeem: false,
        });
        let tree = UiTree {
            package_name: Some("com.zhiliaoapp.musically".to_string()),
            activity_name: Some(".LoginActivity".to_string()),
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![
                make_node(
                    1,
                    true,
                    false,
                    BoundingBox {
                        x: 100,
                        y: 300,
                        width: 520,
                        height: 80,
                    },
                ),
                make_node(
                    2,
                    false,
                    false,
                    BoundingBox {
                        x: 200,
                        y: 500,
                        width: 320,
                        height: 90,
                    },
                ),
            ],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };
        let portal = Arc::new(MockPortal {
            log: log.clone(),
            tree,
            ime_statuses: Mutex::new(vec![
                // First poll not ready yet, second poll ready for expected package.
                ImeStatus {
                    input_connection_ready: false,
                    editor_package: None,
                    ime_active: true,
                },
                ImeStatus {
                    input_connection_ready: true,
                    editor_package: Some("com.zhiliaoapp.musically".to_string()),
                    ime_active: true,
                },
            ]),
            fail_commit: false,
            fail_tap: false,
        });

        let coordinator = KeeperFillCoordinator::with_config(
            keeper,
            OriginMapper::with_defaults(),
            sink,
            fast_config(),
        );

        let kpref = format!("kpref_{}", "fe".repeat(32));
        let res = coordinator
            .fill_secret(
                portal,
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: kpref.clone(),
                    expected_epoch: Some(4),
                    clear: true,
                    submit_ref: Some("@e2".to_string()),
                },
                FillSessionContext {
                    current_ui_epoch: 4,
                    viewport_scaler: Some(ViewportScaler::from_native(720, 1280).unwrap()),
                    target_node_index: Some(1),
                    target_bounds_hint: Some(BoundingBox {
                        x: 100,
                        y: 300,
                        width: 520,
                        height: 80,
                    }),
                    expected_class_name: Some("android.widget.EditText".to_string()),
                    expected_bounds: Some(BoundingBox {
                        x: 100,
                        y: 300,
                        width: 520,
                        height: 80,
                    }),
                    submit_node_index: Some(2),
                    expected_submit_class_name: Some("android.widget.Button".to_string()),
                    expected_submit_bounds: Some(BoundingBox {
                        x: 200,
                        y: 500,
                        width: 320,
                        height: 90,
                    }),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(res.origin, "https://www.tiktok.com");
        assert_eq!(res.field, SecretField::Password);
        assert_eq!(res.ui_epoch, 5);
        assert!(res.secret_tainted);
        assert!(!coordinator.is_locked("phone_0123456789abcdef"));

        // Verify strict 8-step ordering: pointer -> mask:true -> tree -> focus -> ime_status -> redeem -> commit -> tap -> activity -> mask:false.
        let seq = log.entries.lock().unwrap().clone();
        assert_eq!(
            seq,
            vec![
                "agent.pointer:FillSecret",
                "privacy.mask:true",
                "portal.get_tree",
                "portal.focus_node",
                "portal.ime_status",
                "portal.ime_status",
                "keeper.redeem",
                "portal.ime_commit_secret",
                "portal.tap",
                "activity.keeper_fill",
                "privacy.mask:false",
            ]
        );

        // Verify committed secret and taint_focus=true.
        let commits = log.committed_secrets.lock().unwrap();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].expected_package, "com.zhiliaoapp.musically");
        assert_eq!(commits[0].secret, b"VerySecretPass!99");
        assert!(commits[0].clear);
        assert!(commits[0].taint_focus);

        // Verify submit tap hit center of @e2 (200+160=360, 500+45=545).
        assert_eq!(*log.taps.lock().unwrap(), vec![(360, 545)]);

        // Verify activity event NEVER leaks secret or kpref_.
        let activities = log.activities.lock().unwrap();
        assert_eq!(activities.len(), 1);
        let act_json = serde_json::to_string(&activities[0]).unwrap();
        assert!(!act_json.contains("VerySecretPass!99"));
        assert!(!act_json.contains(&kpref));
        assert!(act_json.contains("https://www.tiktok.com"));
        assert!(act_json.contains("password"));
    }

    #[tokio::test]
    async fn rejects_webview_target_without_redeeming_and_clears_privacy_mask() {
        let log = Arc::new(EventLog::default());
        let sink = Arc::new(MockSink { log: log.clone() });
        let keeper = Arc::new(MockKeeper {
            log: log.clone(),
            redeem_calls: Mutex::new(0),
            secret_value: b"NeverRedeemed".to_vec(),
            fail_redeem: false,
        });
        let tree = UiTree {
            package_name: Some("com.zhiliaoapp.musically".to_string()),
            activity_name: None,
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![make_node(
                1,
                true,
                true, // Inside android.webkit.WebView!
                BoundingBox {
                    x: 10,
                    y: 20,
                    width: 200,
                    height: 50,
                },
            )],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };
        let portal = Arc::new(MockPortal {
            log: log.clone(),
            tree,
            ime_statuses: Mutex::new(vec![ImeStatus {
                input_connection_ready: true,
                editor_package: Some("com.zhiliaoapp.musically".to_string()),
                ime_active: true,
            }]),
            fail_commit: false,
            fail_tap: false,
        });

        let coordinator = KeeperFillCoordinator::with_config(
            keeper.clone(),
            OriginMapper::with_defaults(),
            sink,
            fast_config(),
        );

        let err = coordinator
            .fill_secret(
                portal,
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "12".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(1),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();

        assert_eq!(err.error_code(), "forbidden");
        assert!(err.to_string().contains("WebView"));
        assert_eq!(*keeper.redeem_calls.lock().unwrap(), 0);
        assert!(!coordinator.is_locked("phone_0123456789abcdef"));

        // Privacy mask MUST have been turned on and then turned off cleanly on error.
        let masks = log.mask_transitions.lock().unwrap();
        assert_eq!(masks.len(), 2);
        assert!(masks[0].1);
        assert!(!masks[1].1);
    }

    #[tokio::test]
    async fn ime_timeout_aborts_before_redeeming_and_cleans_up_mask_and_lock() {
        let log = Arc::new(EventLog::default());
        let sink = Arc::new(MockSink { log: log.clone() });
        let keeper = Arc::new(MockKeeper {
            log: log.clone(),
            redeem_calls: Mutex::new(0),
            secret_value: b"NeverRedeemed".to_vec(),
            fail_redeem: false,
        });
        let tree = UiTree {
            package_name: Some("com.discord".to_string()),
            activity_name: None,
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![make_node(
                1,
                true,
                false,
                BoundingBox {
                    x: 10,
                    y: 20,
                    width: 200,
                    height: 50,
                },
            )],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };
        let portal = Arc::new(MockPortal {
            log: log.clone(),
            tree,
            ime_statuses: Mutex::new(vec![ImeStatus {
                input_connection_ready: true,
                editor_package: Some("com.wrong.package".to_string()),
                ime_active: true,
            }]),
            fail_commit: false,
            fail_tap: false,
        });

        let coordinator = KeeperFillCoordinator::with_config(
            keeper.clone(),
            OriginMapper::with_defaults(),
            sink,
            KeeperFillConfig {
                ime_ready_timeout: Duration::from_millis(25),
                ime_poll_interval: Duration::from_millis(5),
                post_fill_settle: Duration::ZERO,
            },
        );

        let err = coordinator
            .fill_secret(
                portal,
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "34".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(1),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();

        assert_eq!(err.error_code(), "timeout");
        assert_eq!(*keeper.redeem_calls.lock().unwrap(), 0);
        assert!(!coordinator.is_locked("phone_0123456789abcdef"));

        let masks = log.mask_transitions.lock().unwrap();
        assert_eq!(masks.len(), 2);
        assert!(masks[0].1);
        assert!(!masks[1].1);
    }

    #[tokio::test]
    async fn concurrent_fill_returns_409_keeper_fill_active_and_error_releases_lock() {
        let log = Arc::new(EventLog::default());
        let sink = Arc::new(MockSink { log: log.clone() });
        let keeper = Arc::new(MockKeeper {
            log: log.clone(),
            redeem_calls: Mutex::new(0),
            secret_value: b"Secret".to_vec(),
            fail_redeem: true,
        });
        let tree = UiTree {
            package_name: Some("com.discord".to_string()),
            activity_name: None,
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![make_node(
                1,
                true,
                false,
                BoundingBox {
                    x: 10,
                    y: 20,
                    width: 200,
                    height: 50,
                },
            )],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };
        let portal = Arc::new(MockPortal {
            log: log.clone(),
            tree,
            ime_statuses: Mutex::new(vec![ImeStatus {
                input_connection_ready: true,
                editor_package: Some("com.discord".to_string()),
                ime_active: true,
            }]),
            fail_commit: false,
            fail_tap: false,
        });

        let coordinator = KeeperFillCoordinator::with_config(
            keeper,
            OriginMapper::with_defaults(),
            sink,
            fast_config(),
        );

        // Hold lock manually to simulate an in-flight fill and verify 409 keeper_fill_active.
        let manual_guard = coordinator
            .acquire_lock_guard("phone_0123456789abcdef")
            .unwrap();
        assert!(coordinator.is_locked("phone_0123456789abcdef"));

        let busy_err = coordinator
            .fill_secret(
                portal.clone(),
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "56".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(1),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(busy_err.error_code(), "keeper_fill_active");
        assert_eq!(busy_err.http_status().as_u16(), 409);

        drop(manual_guard);
        assert!(!coordinator.is_locked("phone_0123456789abcdef"));

        // Now run fill that fails inside Keeper redeem -> mask must still be cleared & lock released!
        let redeem_err = coordinator
            .fill_secret(
                portal,
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "56".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(1),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(redeem_err.error_code(), "keeper_error");
        assert!(!coordinator.is_locked("phone_0123456789abcdef"));

        let masks = log.mask_transitions.lock().unwrap();
        assert_eq!(masks.len(), 2);
        assert!(masks[0].1);
        assert!(!masks[1].1);
    }

    #[tokio::test]
    async fn drop_guard_releases_lock_and_emits_mask_false_on_future_cancellation() {
        let log = Arc::new(EventLog::default());
        let sink = Arc::new(MockSink { log: log.clone() });
        let keeper = Arc::new(MockKeeper {
            log: log.clone(),
            redeem_calls: Mutex::new(0),
            secret_value: b"NeverRedeemed".to_vec(),
            fail_redeem: false,
        });
        let tree = UiTree {
            package_name: Some("com.discord".to_string()),
            activity_name: None,
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![make_node(
                1,
                true,
                false,
                BoundingBox {
                    x: 10,
                    y: 20,
                    width: 200,
                    height: 50,
                },
            )],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };
        let portal = Arc::new(MockPortal {
            log: log.clone(),
            tree,
            // Never becomes ready so we can cancel mid-poll.
            ime_statuses: Mutex::new(vec![ImeStatus {
                input_connection_ready: false,
                editor_package: None,
                ime_active: true,
            }]),
            fail_commit: false,
            fail_tap: false,
        });

        let coordinator = Arc::new(KeeperFillCoordinator::with_config(
            keeper,
            OriginMapper::with_defaults(),
            sink,
            KeeperFillConfig {
                ime_ready_timeout: Duration::from_secs(5),
                ime_poll_interval: Duration::from_millis(20),
                post_fill_settle: Duration::ZERO,
            },
        ));

        let coord_task = Arc::clone(&coordinator);
        let handle = tokio::spawn(async move {
            let _ = coord_task
                .fill_secret(
                    portal,
                    FillSecretRequest {
                        session_id: "phone_fedcba9876543210".to_string(),
                        target_ref: "@e1".to_string(),
                        secret_ref: format!("kpref_{}", "78".repeat(32)),
                        expected_epoch: None,
                        clear: false,
                        submit_ref: None,
                    },
                    FillSessionContext {
                        target_node_index: Some(1),
                        ..FillSessionContext::default()
                    },
                )
                .await;
        });

        // Wait until lock & mask:true are active, then abort (cancel) the task!
        for _ in 0..50 {
            if coordinator.is_locked("phone_fedcba9876543210")
                && !log.mask_transitions.lock().unwrap().is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(coordinator.is_locked("phone_fedcba9876543210"));

        handle.abort();
        let _ = handle.await;

        // Lock must be released synchronously on Drop and mask:false emitted by Drop cleanup task.
        assert!(!coordinator.is_locked("phone_fedcba9876543210"));
        for _ in 0..50 {
            if log.mask_transitions.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let masks = log.mask_transitions.lock().unwrap();
        assert_eq!(masks.len(), 2);
        assert!(masks[0].1);
        assert!(!masks[1].1);
    }

    #[tokio::test]
    async fn rejects_ancestor_webview_and_non_editable_nodes() {
        let log = Arc::new(EventLog::default());
        let sink = Arc::new(MockSink { log: log.clone() });
        let keeper = Arc::new(MockKeeper {
            log: log.clone(),
            redeem_calls: Mutex::new(0),
            secret_value: b"Never".to_vec(),
            fail_redeem: false,
        });

        // Editable child nested under an android.webkit.WebView parent (even if child.in_web_view == false).
        let child = make_node(
            2,
            true,
            false,
            BoundingBox {
                x: 10,
                y: 20,
                width: 100,
                height: 40,
            },
        );
        let mut parent = make_node(
            1,
            false,
            false,
            BoundingBox {
                x: 0,
                y: 0,
                width: 720,
                height: 1280,
            },
        );
        parent.class_name = "android.webkit.WebView".to_string();
        parent.children.push(child);

        let button = make_node(
            3,
            false,
            false,
            BoundingBox {
                x: 10,
                y: 200,
                width: 100,
                height: 40,
            },
        );

        let tree = UiTree {
            package_name: Some("com.instagram.android".to_string()),
            activity_name: None,
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![parent, button],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };
        let portal = Arc::new(MockPortal {
            log: log.clone(),
            tree,
            ime_statuses: Mutex::new(vec![ImeStatus {
                input_connection_ready: true,
                editor_package: Some("com.instagram.android".to_string()),
                ime_active: true,
            }]),
            fail_commit: false,
            fail_tap: false,
        });

        let coordinator = KeeperFillCoordinator::with_config(
            keeper.clone(),
            OriginMapper::with_defaults(),
            sink,
            fast_config(),
        );

        let wv_err = coordinator
            .fill_secret(
                portal.clone(),
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e2".to_string(),
                    secret_ref: format!("kpref_{}", "9a".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(2),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(wv_err.error_code(), "forbidden");

        let non_edit_err = coordinator
            .fill_secret(
                portal,
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e3".to_string(),
                    secret_ref: format!("kpref_{}", "9a".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(3),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(non_edit_err.error_code(), "invalid_input");
        assert_eq!(*keeper.redeem_calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn rejects_missing_node_index_and_shifted_live_ui_identity_without_redeeming() {
        let log = Arc::new(EventLog::default());
        let sink = Arc::new(MockSink { log: log.clone() });
        let keeper = Arc::new(MockKeeper {
            log: log.clone(),
            redeem_calls: Mutex::new(0),
            secret_value: b"NeverRedeemed".to_vec(),
            fail_redeem: false,
        });

        let mut edit = make_node(
            7,
            true,
            false,
            BoundingBox {
                x: 100,
                y: 300,
                width: 520,
                height: 80,
            },
        );
        edit.resource_id = Some("com.discord:id/password".to_string());

        let anon_edit = make_node(
            8,
            true,
            false,
            BoundingBox {
                x: 100,
                y: 450,
                width: 520,
                height: 80,
            },
        );

        let tree = UiTree {
            package_name: Some("com.discord".to_string()),
            activity_name: None,
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![edit, anon_edit],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };
        let portal = Arc::new(MockPortal {
            log: log.clone(),
            tree,
            ime_statuses: Mutex::new(vec![ImeStatus {
                input_connection_ready: true,
                editor_package: Some("com.discord".to_string()),
                ime_active: true,
            }]),
            fail_commit: false,
            fail_tap: false,
        });

        let coordinator = KeeperFillCoordinator::with_config(
            keeper.clone(),
            OriginMapper::with_defaults(),
            sink,
            fast_config(),
        );

        // 1. Missing target_node_index fails closed with 409 stale_ref (never falls back to @eN -> nN).
        let err_missing_target = coordinator
            .fill_secret(
                portal.clone(),
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e7".to_string(),
                    secret_ref: format!("kpref_{}", "aa".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err_missing_target.error_code(), "stale_ref");
        assert_eq!(err_missing_target.http_status().as_u16(), 409);

        // 2. Missing submit_node_index when submit_ref is Some fails closed with 409 stale_ref.
        let err_missing_submit = coordinator
            .fill_secret(
                portal.clone(),
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "aa".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: Some("@e2".to_string()),
                },
                FillSessionContext {
                    target_node_index: Some(7),
                    submit_node_index: None,
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_missing_submit.error_code(), "stale_ref");

        // 3. Mismatched live class_name returns 409 stale_ref.
        let err_class = coordinator
            .fill_secret(
                portal.clone(),
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "aa".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(7),
                    expected_class_name: Some("android.widget.AutoCompleteTextView".to_string()),
                    expected_resource_id: Some("com.discord:id/password".to_string()),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_class.error_code(), "stale_ref");

        // 4. Mismatched live resource_id returns 409 stale_ref.
        let err_res = coordinator
            .fill_secret(
                portal.clone(),
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "aa".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(7),
                    expected_class_name: Some("android.widget.EditText".to_string()),
                    expected_resource_id: Some("com.discord:id/username".to_string()),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_res.error_code(), "stale_ref");

        // 5. No resource_id and bounds shifted beyond tolerance returns 409 stale_ref.
        let err_bounds = coordinator
            .fill_secret(
                portal,
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e2".to_string(),
                    secret_ref: format!("kpref_{}", "aa".repeat(32)),
                    expected_epoch: None,
                    clear: false,
                    submit_ref: None,
                },
                FillSessionContext {
                    target_node_index: Some(8),
                    expected_class_name: Some("android.widget.EditText".to_string()),
                    expected_resource_id: None,
                    expected_bounds: Some(BoundingBox {
                        x: 100,
                        y: 600, // shifted by 150px
                        width: 520,
                        height: 80,
                    }),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_bounds.error_code(), "stale_ref");

        // Zero Keeper redemptions across every single rejected call!
        assert_eq!(*keeper.redeem_calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn latches_secret_committed_flag_even_when_post_commit_submit_tap_fails() {
        let log = Arc::new(EventLog::default());
        let sink = Arc::new(MockSink { log: log.clone() });
        let keeper = Arc::new(MockKeeper {
            log: log.clone(),
            redeem_calls: Mutex::new(0),
            secret_value: b"CommittedSecret!1".to_vec(),
            fail_redeem: false,
        });
        let tree = UiTree {
            package_name: Some("com.discord".to_string()),
            activity_name: None,
            screen_width: 720,
            screen_height: 1280,
            nodes: vec![
                make_node(
                    1,
                    true,
                    false,
                    BoundingBox {
                        x: 100,
                        y: 300,
                        width: 520,
                        height: 80,
                    },
                ),
                make_node(
                    2,
                    false,
                    false,
                    BoundingBox {
                        x: 200,
                        y: 500,
                        width: 320,
                        height: 90,
                    },
                ),
            ],
            redaction_rects: Vec::new(),
            captured_at_ms: 1000,
        };
        let portal = Arc::new(MockPortal {
            log: log.clone(),
            tree,
            ime_statuses: Mutex::new(vec![ImeStatus {
                input_connection_ready: true,
                editor_package: Some("com.discord".to_string()),
                ime_active: true,
            }]),
            fail_commit: false,
            fail_tap: true,
        });

        let coordinator = KeeperFillCoordinator::with_config(
            keeper,
            OriginMapper::with_defaults(),
            sink,
            fast_config(),
        );
        let committed_flag = Arc::new(AtomicBool::new(false));
        let err = coordinator
            .fill_secret(
                portal,
                FillSecretRequest {
                    session_id: "phone_0123456789abcdef".to_string(),
                    target_ref: "@e1".to_string(),
                    secret_ref: format!("kpref_{}", "bb".repeat(32)),
                    expected_epoch: None,
                    clear: true,
                    submit_ref: Some("@e2".to_string()),
                },
                FillSessionContext {
                    target_node_index: Some(1),
                    submit_node_index: Some(2),
                    secret_committed: Some(Arc::clone(&committed_flag)),
                    ..FillSessionContext::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "portal_error");
        assert!(
            committed_flag.load(Ordering::Acquire),
            "secret_committed latch must be true after ime_commit_secret succeeds"
        );
    }
}

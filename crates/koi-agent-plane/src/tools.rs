//! Complete 17-tool Koi Agent Plane catalog, JSON Schemas, scope/ownership enforcement,
//! and dispatch router wired to `koi_core::SessionController`.

use std::path::Path;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use koi_core::{
    is_valid_secret_ref, validate_adb_serial, validate_android_package, validate_http_url,
    validate_session_id, AgentPointerAction, AgentPointerEvent, AttachPhoneRequest, BackendKind,
    CreateSessionRequest, FillSecretRequest, FocusTarget, GlobalAction, KoiError, KoiResult,
    NeedsHumanReason, OriginMapper, PrivacyMaskSink, Redactor, SessionController, SessionState,
    SessionSummary, SwipeDirection,
};

use crate::annotate::redact_and_annotate;
use crate::auth::{AgentTokenStore, AuthenticatedAgent};
use crate::snapshot::{
    build_snapshot, check_epoch, collect_redaction_rects, is_valid_element_ref,
    union_redaction_rects, RefCache, ResolvedRef, SnapshotOptions, DEFAULT_SNAPSHOT_MAX_CHARS,
};

/// All 17 Koi Agent Plane tool names in canonical order.
pub const TOOL_NAMES: &[&str] = &[
    "phone_list",
    "phone_create",
    "phone_start",
    "phone_stop",
    "phone_attach",
    "phone_snapshot",
    "phone_tap",
    "phone_long_press",
    "phone_swipe",
    "phone_type",
    "phone_key",
    "phone_app_launch",
    "phone_push_media",
    "phone_screenshot",
    "phone_fill_secret",
    "phone_ask_human",
    "phone_status",
];

/// Allowed key identifiers for `phone_key`.
pub const ALLOWED_PHONE_KEYS: &[&str] = &[
    "back",
    "home",
    "recents",
    "enter",
    "delete",
    "tab",
    "escape",
    "volume_up",
    "volume_down",
];

/// MCP `tools/list` tool descriptor with JSON Schema `inputSchema`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Returns the complete 17-tool catalog with JSON Schemas for MCP `tools/list`.
pub fn tool_definitions() -> Vec<McpToolDefinition> {
    vec![
        McpToolDefinition {
            name: "phone_list".to_string(),
            description: "List managed and attached Android phone sessions visible to this agent token.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "includeClosed": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_create".to_string(),
            description: "Create a new managed Android phone session (Redroid or AVD).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "backend": { "type": "string", "enum": ["redroid", "avd", "physical"] },
                    "name": { "type": "string", "minLength": 1, "maxLength": 120 },
                    "label": { "type": "string", "minLength": 1, "maxLength": 120 },
                    "profile": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "width": { "type": "integer", "minimum": 320, "maximum": 3840 },
                    "height": { "type": "integer", "minimum": 240, "maximum": 3840 }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_start".to_string(),
            description: "Boot a phone session, verify the Portal APK, and start live video streaming.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_stop".to_string(),
            description: "Stop a Redroid/AVD phone session or cleanly detach a physical ADB phone.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_attach".to_string(),
            description: "Attach an existing ADB device serial as a managed phone session.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "label": { "type": "string", "minLength": 1, "maxLength": 120 }
                },
                "required": ["serial"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_snapshot".to_string(),
            description: "Capture a compact YAML accessibility tree with @e1 refs, uiEpoch, and foreground package/origin (redacting password and Keeper-tainted fields).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "interactiveOnly": { "type": "boolean", "default": false },
                    "maxChars": { "type": "integer", "minimum": 512, "maximum": 200000, "default": 32000 }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_tap".to_string(),
            description: "Tap an element by @eN ref or explicit (x, y) coordinates, with optional stale-ref epoch guard.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "ref": { "type": "string", "pattern": "^@e[1-9][0-9]*$" },
                    "x": { "type": "integer", "minimum": 0 },
                    "y": { "type": "integer", "minimum": 0 },
                    "epoch": { "type": "integer", "minimum": 0 }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_long_press".to_string(),
            description: "Long-press an element by @eN ref or explicit (x, y) coordinates.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "ref": { "type": "string", "pattern": "^@e[1-9][0-9]*$" },
                    "x": { "type": "integer", "minimum": 0 },
                    "y": { "type": "integer", "minimum": 0 },
                    "durationMs": { "type": "integer", "minimum": 100, "maximum": 10000, "default": 600 },
                    "epoch": { "type": "integer", "minimum": 0 }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_swipe".to_string(),
            description: "Swipe in a cardinal direction (up|down|left|right) or between explicit coordinates (x1,y1 -> x2,y2).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
                    "x1": { "type": "integer", "minimum": 0 },
                    "y1": { "type": "integer", "minimum": 0 },
                    "x2": { "type": "integer", "minimum": 0 },
                    "y2": { "type": "integer", "minimum": 0 },
                    "durationMs": { "type": "integer", "minimum": 50, "maximum": 5000, "default": 300 }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_type".to_string(),
            description: "Focus an @eN element and type non-secret text via Koi IME (with optional clear and submit).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "ref": { "type": "string", "pattern": "^@e[1-9][0-9]*$" },
                    "text": { "type": "string" },
                    "clear": { "type": "boolean", "default": false },
                    "submit": { "type": "boolean", "default": false },
                    "epoch": { "type": "integer", "minimum": 0 }
                },
                "required": ["sessionId", "ref", "text"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_key".to_string(),
            description: "Send a standard Android navigation or input key event.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "key": {
                        "type": "string",
                        "enum": ["back", "home", "recents", "enter", "delete", "tab", "escape", "volume_up", "volume_down"]
                    }
                },
                "required": ["sessionId", "key"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_app_launch".to_string(),
            description: "Launch an Android app by validated package name or open an http:// or https:// deep link.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "target": { "type": "string", "minLength": 1, "maxLength": 8192 },
                    "package": { "type": "string", "minLength": 1, "maxLength": 255 },
                    "url": { "type": "string", "minLength": 1, "maxLength": 8192 }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_push_media".to_string(),
            description: "Push a validated local media file to /sdcard/DCIM/Koi/ and trigger MediaStore scan (requires allowFileUpload scope).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "localPath": { "type": "string", "minLength": 1, "maxLength": 4096 }
                },
                "required": ["sessionId", "localPath"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_screenshot".to_string(),
            description: "Capture a JPEG screenshot with mandatory opaque redaction over password/tainted fields and optional Set-of-Mark @eN labels.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "annotated": { "type": "boolean", "default": false }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_fill_secret".to_string(),
            description: "Zero-leak Keeper Tier 3 secret injection into @eN using a single-use kpref_<64-hex> token (requires allowKeeperFill scope).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "ref": { "type": "string", "pattern": "^@e[1-9][0-9]*$" },
                    "secretRef": { "type": "string", "pattern": "^kpref_[0-9a-f]{64}$" },
                    "clear": { "type": "boolean", "default": false },
                    "submitRef": { "type": "string", "pattern": "^@e[1-9][0-9]*$" },
                    "epoch": { "type": "integer", "minimum": 0 }
                },
                "required": ["sessionId", "ref", "secretRef"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_ask_human".to_string(),
            description: "Park the phone session in needs_human state (Fishtank Slot #1 jump) and wait for owner Hand Back and optional humanNote.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "reason": {
                        "type": "string",
                        "enum": ["captcha", "mfa", "payment", "agent_request", "tls_pin", "auth_401"],
                        "default": "agent_request"
                    },
                    "message": { "type": "string", "minLength": 1, "maxLength": 2000 },
                    "timeoutSec": { "type": "integer", "minimum": 1, "maximum": 3600, "default": 300 }
                },
                "required": ["sessionId", "message"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "phone_status".to_string(),
            description: "Return detailed session state, foreground package, mapped Keeper origin, viewport, epochs, and Keeper pair status.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "sessionId": { "type": "string", "minLength": 1, "maxLength": 128 }
                },
                "required": ["sessionId"],
                "additionalProperties": false
            }),
        },
    ]
}

/// Structured output returned by `phone_screenshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneScreenshotResponse {
    pub session_id: String,
    pub mime_type: String,
    pub data_base64: String,
    pub width: u32,
    pub height: u32,
    pub redacted: bool,
    pub annotated: bool,
    pub redaction_count: usize,
    pub label_count: usize,
    pub ui_epoch: u64,
}

/// Authorizing dispatcher for all 17 Agent Plane tools.
pub struct ToolRouter {
    controller: Arc<dyn SessionController>,
    token_store: Arc<AgentTokenStore>,
    origin_mapper: Arc<OriginMapper>,
    redactor: Arc<Redactor>,
    privacy_sink: Option<Arc<dyn PrivacyMaskSink>>,
    ref_cache: Arc<RefCache>,
}

impl ToolRouter {
    /// Creates a new [`ToolRouter`] wired to a [`SessionController`] and [`AgentTokenStore`].
    pub fn new(
        controller: Arc<dyn SessionController>,
        token_store: Arc<AgentTokenStore>,
        origin_mapper: Arc<OriginMapper>,
        redactor: Arc<Redactor>,
    ) -> Self {
        Self {
            controller,
            token_store,
            origin_mapper,
            redactor,
            privacy_sink: None,
            ref_cache: Arc::new(RefCache::new()),
        }
    }

    /// Attaches an optional [`PrivacyMaskSink`] for emitting live `agent.pointer` telemetry.
    pub fn with_privacy_sink(mut self, sink: Arc<dyn PrivacyMaskSink>) -> Self {
        self.privacy_sink = Some(sink);
        self
    }

    /// Accesses the shared [`Redactor`] used to scrub error messages and logs.
    pub fn redactor(&self) -> &Arc<Redactor> {
        &self.redactor
    }

    /// Accesses the shared [`AgentTokenStore`].
    pub fn token_store(&self) -> &Arc<AgentTokenStore> {
        &self.token_store
    }

    /// Accesses the per-session `@eN` [`RefCache`].
    pub fn ref_cache(&self) -> &Arc<RefCache> {
        &self.ref_cache
    }

    /// Lists all sessions visible to `agent`, strictly excluding `ownerOnly` sessions.
    pub async fn list_visible_sessions(
        &self,
        agent: &AuthenticatedAgent,
        include_closed: bool,
    ) -> KoiResult<Vec<SessionSummary>> {
        let all = self.controller.list_sessions(include_closed, false).await?;
        let visible = all
            .into_iter()
            .filter(|s| {
                !s.owner_only
                    && self.token_store.can_access_session(
                        agent,
                        &s.session_id,
                        s.parent_session_id.as_deref(),
                        s.owner_only,
                    )
            })
            .collect();
        Ok(visible)
    }

    /// Dispatches an authorized Agent Plane tool call by name.
    pub async fn invoke(
        &self,
        tool_name: &str,
        raw_args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        let args = match raw_args {
            Value::Null => json!({}),
            Value::Object(_) => raw_args,
            _ => {
                return Err(KoiError::InvalidInput(
                    "tool arguments must be a JSON object".to_string(),
                ));
            }
        };

        match tool_name {
            "phone_list" => self.handle_phone_list(args, agent).await,
            "phone_create" => self.handle_phone_create(args, agent).await,
            "phone_start" => self.handle_phone_start(args, agent).await,
            "phone_stop" => self.handle_phone_stop(args, agent).await,
            "phone_attach" => self.handle_phone_attach(args, agent).await,
            "phone_snapshot" => self.handle_phone_snapshot(args, agent).await,
            "phone_tap" => self.handle_phone_tap(args, agent).await,
            "phone_long_press" => self.handle_phone_long_press(args, agent).await,
            "phone_swipe" => self.handle_phone_swipe(args, agent).await,
            "phone_type" => self.handle_phone_type(args, agent).await,
            "phone_key" => self.handle_phone_key(args, agent).await,
            "phone_app_launch" => self.handle_phone_app_launch(args, agent).await,
            "phone_push_media" => self.handle_phone_push_media(args, agent).await,
            "phone_screenshot" => self.handle_phone_screenshot(args, agent).await,
            "phone_fill_secret" => self.handle_phone_fill_secret(args, agent).await,
            "phone_ask_human" => self.handle_phone_ask_human(args, agent).await,
            "phone_status" => self.handle_phone_status(args, agent).await,
            other => Err(KoiError::NotFound(format!("unknown tool: {other}"))),
        }
    }

    async fn authorize_session(
        &self,
        agent: &AuthenticatedAgent,
        session_id: &str,
    ) -> KoiResult<SessionSummary> {
        validate_session_id(session_id)?;
        if self.token_store.is_owner_only_session(session_id) {
            return Err(KoiError::ScopeDenied(format!(
                "session '{session_id}' is owner-only and inaccessible on the Agent Plane"
            )));
        }

        let summary = self.controller.get_session(session_id).await?;
        if summary.owner_only {
            let _ = self.token_store.mark_owner_only_session(session_id, true);
            return Err(KoiError::ScopeDenied(format!(
                "session '{session_id}' is owner-only and inaccessible on the Agent Plane"
            )));
        }

        if !self.token_store.can_access_session(
            agent,
            &summary.session_id,
            summary.parent_session_id.as_deref(),
            summary.owner_only,
        ) {
            return Err(KoiError::ScopeDenied(format!(
                "agent '{}' does not have access to session '{session_id}'",
                agent.agent_id
            )));
        }

        Ok(summary)
    }

    fn ensure_session_interactive(summary: &SessionSummary) -> KoiResult<()> {
        match summary.state {
            SessionState::Idle | SessionState::Working => Ok(()),
            SessionState::KeeperFill => Err(KoiError::KeeperFillActive(
                "session is locked by an active keeper_fill operation".to_string(),
            )),
            SessionState::HumanControl => Err(KoiError::HumanControlActive(
                "session is currently under human takeover control".to_string(),
            )),
            SessionState::NeedsHuman => Err(KoiError::NeedsHuman(
                "session is parked waiting for human resolution".to_string(),
            )),
            SessionState::Paused => Err(KoiError::SessionPaused(
                "session is paused by the owner".to_string(),
            )),
            SessionState::Closed => Err(KoiError::SessionClosed(
                "session has been closed".to_string(),
            )),
        }
    }

    async fn emit_pointer(
        &self,
        session_id: &str,
        action: AgentPointerAction,
        native_x: i32,
        native_y: i32,
        native_box: Option<koi_core::BoundingBox>,
    ) {
        let Some(sink) = &self.privacy_sink else {
            return;
        };
        let Ok(scaler) = self.controller.get_viewport_scaler(session_id).await else {
            return;
        };
        let (sx, sy) = scaler.native_to_stream(native_x as f64, native_y as f64);
        let stream_box = native_box.and_then(|b| scaler.native_rect_to_stream(b).to_pointer_box());
        let ts = chrono::Utc::now().timestamp_millis() as f64;
        if let Some(evt) = AgentPointerEvent::new_clamped(
            session_id,
            action,
            sx,
            sy,
            scaler.stream_viewport(),
            stream_box,
            ts,
        ) {
            sink.emit_agent_pointer(evt).await;
        }
    }

    async fn handle_phone_list(&self, args: Value, agent: &AuthenticatedAgent) -> KoiResult<Value> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            #[serde(default)]
            include_closed: bool,
        }
        let params: Params = parse_params("phone_list", args)?;
        let sessions = self
            .list_visible_sessions(agent, params.include_closed)
            .await?;
        Ok(json!({ "sessions": sessions }))
    }

    async fn handle_phone_create(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            backend: Option<BackendKind>,
            name: Option<String>,
            label: Option<String>,
            profile: Option<String>,
            width: Option<u32>,
            height: Option<u32>,
        }
        let params: Params = parse_params("phone_create", args)?;
        let req = CreateSessionRequest {
            label: params.label.or(params.name),
            backend: params.backend,
            profile: params.profile,
            width: params.width,
            height: params.height,
            owner_only: false,
            share_with_agents: false,
            url: None,
        };
        let session = self.controller.create_session(req).await?;
        if session.owner_only {
            let _ = self
                .token_store
                .mark_owner_only_session(&session.session_id, true);
        } else {
            let _ = self
                .token_store
                .register_owned_session(&agent.token_id, &session.session_id);
        }
        Ok(json!({ "session": session }))
    }

    async fn handle_phone_start(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
        }
        let params: Params = parse_params("phone_start", args)?;
        let _ = self.authorize_session(agent, &params.session_id).await?;
        let session = self.controller.start_session(&params.session_id).await?;
        Ok(json!({ "session": session }))
    }

    async fn handle_phone_stop(&self, args: Value, agent: &AuthenticatedAgent) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
        }
        let params: Params = parse_params("phone_stop", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        if summary.state == SessionState::KeeperFill {
            return Err(KoiError::KeeperFillActive(
                "cannot stop session while keeper_fill is active".to_string(),
            ));
        }
        let session = self.controller.stop_session(&params.session_id).await?;
        self.ref_cache.clear_session(&params.session_id);
        Ok(json!({ "session": session }))
    }

    async fn handle_phone_attach(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            serial: String,
            label: Option<String>,
        }
        let params: Params = parse_params("phone_attach", args)?;
        validate_adb_serial(&params.serial)?;
        let session = self
            .controller
            .attach_phone(AttachPhoneRequest {
                serial: params.serial,
                label: params.label,
                owner_only: false,
            })
            .await?;
        if session.owner_only {
            let _ = self
                .token_store
                .mark_owner_only_session(&session.session_id, true);
        } else {
            let _ = self
                .token_store
                .register_owned_session(&agent.token_id, &session.session_id);
        }
        Ok(json!({ "session": session }))
    }

    async fn handle_phone_snapshot(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            #[serde(default)]
            interactive_only: bool,
            #[serde(default)]
            max_chars: Option<usize>,
        }
        let params: Params = parse_params("phone_snapshot", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;

        let portal = self.controller.get_portal(&params.session_id).await?;
        let tree = portal.get_tree().await?;

        let mapped_origin = tree
            .package_name
            .as_deref()
            .and_then(|pkg| self.origin_mapper.map_package(pkg).ok())
            .or_else(|| summary.origin.clone());

        let snap = build_snapshot(
            &tree,
            summary.aria_epoch,
            mapped_origin,
            SnapshotOptions {
                interactive_only: params.interactive_only,
                max_chars: params.max_chars.unwrap_or(DEFAULT_SNAPSHOT_MAX_CHARS),
            },
        );

        self.ref_cache
            .store(&params.session_id, snap.ui_epoch, snap.refs.clone());

        Ok(json!({
            "sessionId": params.session_id,
            "uiEpoch": snap.ui_epoch,
            "packageName": snap.package_name,
            "activityName": snap.activity_name,
            "origin": snap.origin,
            "truncated": snap.truncated,
            "refCount": snap.refs.len(),
            "redactedCount": snap.redaction_rects.len(),
            "yaml": snap.yaml,
        }))
    }

    async fn handle_phone_tap(&self, args: Value, agent: &AuthenticatedAgent) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            #[serde(rename = "ref")]
            target_ref: Option<String>,
            x: Option<i32>,
            y: Option<i32>,
            epoch: Option<u64>,
        }
        let params: Params = parse_params("phone_tap", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;

        let (tx, ty, target_box) = self.resolve_point_target(
            &params.session_id,
            params.target_ref.as_deref(),
            params.x,
            params.y,
            params.epoch,
            summary.aria_epoch,
        )?;

        self.emit_pointer(
            &params.session_id,
            AgentPointerAction::Click,
            tx,
            ty,
            target_box,
        )
        .await;

        let portal = self.controller.get_portal(&params.session_id).await?;
        portal.tap(tx, ty).await?;
        let ui_epoch = self.controller.bump_ui_epoch(&params.session_id).await?;

        Ok(json!({
            "sessionId": params.session_id,
            "x": tx,
            "y": ty,
            "uiEpoch": ui_epoch,
        }))
    }

    async fn handle_phone_long_press(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            #[serde(rename = "ref")]
            target_ref: Option<String>,
            x: Option<i32>,
            y: Option<i32>,
            duration_ms: Option<u32>,
            epoch: Option<u64>,
        }
        let params: Params = parse_params("phone_long_press", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;

        let duration_ms = params.duration_ms.unwrap_or(600);
        if !(100..=10_000).contains(&duration_ms) {
            return Err(KoiError::InvalidInput(
                "durationMs must be between 100 and 10000".to_string(),
            ));
        }

        let (tx, ty, target_box) = self.resolve_point_target(
            &params.session_id,
            params.target_ref.as_deref(),
            params.x,
            params.y,
            params.epoch,
            summary.aria_epoch,
        )?;

        self.emit_pointer(
            &params.session_id,
            AgentPointerAction::Click,
            tx,
            ty,
            target_box,
        )
        .await;

        let portal = self.controller.get_portal(&params.session_id).await?;
        portal.long_press(tx, ty, duration_ms).await?;
        let ui_epoch = self.controller.bump_ui_epoch(&params.session_id).await?;

        Ok(json!({
            "sessionId": params.session_id,
            "x": tx,
            "y": ty,
            "durationMs": duration_ms,
            "uiEpoch": ui_epoch,
        }))
    }

    async fn handle_phone_swipe(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            direction: Option<SwipeDirection>,
            x1: Option<i32>,
            y1: Option<i32>,
            x2: Option<i32>,
            y2: Option<i32>,
            duration_ms: Option<u32>,
        }
        let params: Params = parse_params("phone_swipe", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;

        let duration_ms = params.duration_ms.unwrap_or(300);
        if !(50..=5_000).contains(&duration_ms) {
            return Err(KoiError::InvalidInput(
                "durationMs must be between 50 and 5000".to_string(),
            ));
        }

        let (x1, y1, x2, y2) = if let Some(dir) = params.direction {
            let (w, h) = match self
                .controller
                .get_viewport_scaler(&params.session_id)
                .await
            {
                Ok(scaler) => (scaler.native_width() as i32, scaler.native_height() as i32),
                Err(_) => (720, 1280),
            };
            match dir {
                SwipeDirection::Up => (w / 2, (h * 3) / 4, w / 2, h / 4),
                SwipeDirection::Down => (w / 2, h / 4, w / 2, (h * 3) / 4),
                SwipeDirection::Left => ((w * 4) / 5, h / 2, w / 5, h / 2),
                SwipeDirection::Right => (w / 5, h / 2, (w * 4) / 5, h / 2),
            }
        } else {
            match (params.x1, params.y1, params.x2, params.y2) {
                (Some(x1), Some(y1), Some(x2), Some(y2)) => {
                    if x1 < 0 || y1 < 0 || x2 < 0 || y2 < 0 {
                        return Err(KoiError::InvalidInput(
                            "swipe coordinates must be non-negative".to_string(),
                        ));
                    }
                    (x1, y1, x2, y2)
                }
                _ => {
                    return Err(KoiError::InvalidInput(
                        "phone_swipe requires either 'direction' or all of (x1, y1, x2, y2)"
                            .to_string(),
                    ));
                }
            }
        };

        self.emit_pointer(&params.session_id, AgentPointerAction::Scroll, x1, y1, None)
            .await;

        let portal = self.controller.get_portal(&params.session_id).await?;
        portal.swipe(x1, y1, x2, y2, duration_ms).await?;
        let ui_epoch = self.controller.bump_ui_epoch(&params.session_id).await?;

        Ok(json!({
            "sessionId": params.session_id,
            "x1": x1,
            "y1": y1,
            "x2": x2,
            "y2": y2,
            "durationMs": duration_ms,
            "uiEpoch": ui_epoch,
        }))
    }

    async fn handle_phone_type(&self, args: Value, agent: &AuthenticatedAgent) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            #[serde(rename = "ref")]
            target_ref: String,
            text: String,
            #[serde(default)]
            clear: bool,
            #[serde(default)]
            submit: bool,
            epoch: Option<u64>,
        }
        let params: Params = parse_params("phone_type", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;

        let resolved = self.ref_cache.resolve(
            &params.session_id,
            &params.target_ref,
            params.epoch,
            summary.aria_epoch,
        )?;
        let (cx, cy) = resolved.bounds.center();

        self.emit_pointer(
            &params.session_id,
            AgentPointerAction::Type,
            cx,
            cy,
            Some(resolved.bounds),
        )
        .await;

        let portal = self.controller.get_portal(&params.session_id).await?;
        portal
            .focus_node(FocusTarget::NodeIndex(resolved.node_index))
            .await?;
        portal.ime_commit_text(&params.text, params.clear).await?;
        if params.submit {
            portal.key_event("enter").await?;
        }
        let ui_epoch = self.controller.bump_ui_epoch(&params.session_id).await?;

        Ok(json!({
            "sessionId": params.session_id,
            "ref": params.target_ref,
            "submitted": params.submit,
            "uiEpoch": ui_epoch,
        }))
    }

    async fn handle_phone_key(&self, args: Value, agent: &AuthenticatedAgent) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            key: String,
        }
        let params: Params = parse_params("phone_key", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;

        let normalized = params.key.trim().to_ascii_lowercase();
        if !ALLOWED_PHONE_KEYS.contains(&normalized.as_str()) {
            return Err(KoiError::InvalidInput(format!(
                "unsupported key '{}'; allowed: {}",
                params.key,
                ALLOWED_PHONE_KEYS.join(", ")
            )));
        }

        let portal = self.controller.get_portal(&params.session_id).await?;
        match normalized.as_str() {
            "back" => portal.global_action(GlobalAction::Back).await?,
            "home" => portal.global_action(GlobalAction::Home).await?,
            "recents" => portal.global_action(GlobalAction::Recents).await?,
            other => portal.key_event(other).await?,
        }
        let ui_epoch = self.controller.bump_ui_epoch(&params.session_id).await?;

        Ok(json!({
            "sessionId": params.session_id,
            "key": normalized,
            "uiEpoch": ui_epoch,
        }))
    }

    async fn handle_phone_app_launch(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            target: Option<String>,
            package: Option<String>,
            url: Option<String>,
        }
        let params: Params = parse_params("phone_app_launch", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;

        let raw_target = params
            .target
            .or(params.url)
            .or(params.package)
            .ok_or_else(|| {
                KoiError::InvalidInput(
                    "phone_app_launch requires 'target' (or 'package' / 'url')".to_string(),
                )
            })?;
        let trimmed = raw_target.trim();
        if trimmed.is_empty() {
            return Err(KoiError::InvalidInput(
                "phone_app_launch target cannot be empty".to_string(),
            ));
        }

        let portal = self.controller.get_portal(&params.session_id).await?;
        let kind: &str = if looks_like_uri(trimmed) {
            validate_http_url(trimmed, agent.scopes.allow_lan_targets).map_err(
                |err| match err {
                    KoiError::Forbidden(msg) => KoiError::ScopeDenied(msg),
                    other => other,
                },
            )?;
            portal.open_url(trimmed).await?;
            "url"
        } else {
            validate_android_package(trimmed)?;
            portal.app_launch(trimmed).await?;
            "package"
        };

        let ui_epoch = self.controller.bump_ui_epoch(&params.session_id).await?;

        Ok(json!({
            "sessionId": params.session_id,
            "target": trimmed,
            "kind": kind,
            "uiEpoch": ui_epoch,
        }))
    }

    async fn handle_phone_push_media(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            local_path: String,
        }
        let params: Params = parse_params("phone_push_media", args)?;

        if !agent.scopes.allow_file_upload {
            return Err(KoiError::ScopeDenied(
                "token scope does not grant allowFileUpload for phone_push_media".to_string(),
            ));
        }

        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;

        if params.local_path.trim().is_empty() {
            return Err(KoiError::InvalidInput(
                "localPath cannot be empty".to_string(),
            ));
        }

        let remote_path = self
            .controller
            .push_media(&params.session_id, Path::new(&params.local_path))
            .await?;

        Ok(json!({
            "sessionId": params.session_id,
            "remotePath": remote_path,
        }))
    }

    async fn handle_phone_screenshot(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            #[serde(default)]
            annotated: bool,
        }
        let params: Params = parse_params("phone_screenshot", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;

        // Refuse immediately during active keeper_fill (and non-interactive states).
        Self::ensure_session_interactive(&summary)?;

        let portal = self.controller.get_portal(&params.session_id).await?;
        let frame_source = self.controller.get_frame_source(&params.session_id).await?;

        // FAIL CLOSED: pre-capture /v1/tree MUST succeed so we never miss redaction rects.
        let pre_tree = portal.get_tree().await.map_err(|e| {
            KoiError::PortalError(format!(
                "refusing unredacted screenshot: pre-capture /v1/tree failed: {e}"
            ))
        })?;

        // Capture fresh frame from device.
        let frame = frame_source.capture_now().await?;

        // FAIL CLOSED: post-capture /v1/tree MUST succeed so any field appearing mid-capture is redacted.
        let post_tree = portal.get_tree().await.map_err(|e| {
            KoiError::PortalError(format!(
                "refusing unredacted screenshot: post-capture /v1/tree failed: {e}"
            ))
        })?;

        // Re-check session state in case keeper_fill acquired the lock concurrently.
        let post_summary = self.controller.get_session(&params.session_id).await?;
        if post_summary.state == SessionState::KeeperFill {
            return Err(KoiError::KeeperFillActive(
                "keeper_fill became active during screenshot capture; frame discarded".to_string(),
            ));
        }

        let pre_rects = collect_redaction_rects(&pre_tree);
        let post_rects = collect_redaction_rects(&post_tree);
        let unioned_rects = union_redaction_rects(&pre_rects, &post_rects);

        let native_w = if post_tree.screen_width > 0 {
            post_tree.screen_width
        } else if pre_tree.screen_width > 0 {
            pre_tree.screen_width
        } else {
            frame.width
        };
        let native_h = if post_tree.screen_height > 0 {
            post_tree.screen_height
        } else if pre_tree.screen_height > 0 {
            pre_tree.screen_height
        } else {
            frame.height
        };

        let annotated_refs: Option<Vec<ResolvedRef>> = if params.annotated {
            let mapped_origin = post_tree
                .package_name
                .as_deref()
                .and_then(|pkg| self.origin_mapper.map_package(pkg).ok())
                .or_else(|| post_summary.origin.clone());
            let snap = build_snapshot(
                &post_tree,
                post_summary.aria_epoch,
                mapped_origin,
                SnapshotOptions {
                    interactive_only: true,
                    max_chars: DEFAULT_SNAPSHOT_MAX_CHARS,
                },
            );
            self.ref_cache
                .store(&params.session_id, snap.ui_epoch, snap.refs.clone());
            Some(snap.refs.into_values().collect())
        } else {
            None
        };

        let output = redact_and_annotate(
            &frame.jpeg,
            &unioned_rects,
            native_w,
            native_h,
            annotated_refs.as_deref(),
        )?;

        let response = PhoneScreenshotResponse {
            session_id: params.session_id,
            mime_type: "image/jpeg".to_string(),
            data_base64: BASE64_STANDARD.encode(&output.jpeg),
            width: output.width,
            height: output.height,
            redacted: output.redacted,
            annotated: output.annotated,
            redaction_count: output.redaction_count,
            label_count: output.label_count,
            ui_epoch: post_summary.aria_epoch,
        };

        serde_json::to_value(&response)
            .map_err(|e| KoiError::InternalError(format!("failed to serialize screenshot: {e}")))
    }

    async fn handle_phone_fill_secret(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            #[serde(rename = "ref")]
            target_ref: String,
            secret_ref: String,
            #[serde(default)]
            clear: bool,
            submit_ref: Option<String>,
            epoch: Option<u64>,
        }
        let params: Params = parse_params("phone_fill_secret", args)?;

        if !agent.scopes.allow_keeper_fill {
            return Err(KoiError::ScopeDenied(
                "token scope does not grant allowKeeperFill for phone_fill_secret".to_string(),
            ));
        }

        if !is_valid_secret_ref(&params.secret_ref) {
            return Err(KoiError::InvalidInput(
                "secretRef must match ^kpref_[0-9a-f]{64}$".to_string(),
            ));
        }

        if !is_valid_element_ref(&params.target_ref) {
            return Err(KoiError::InvalidInput(format!(
                "invalid ref '{}': expected @e<N>",
                params.target_ref
            )));
        }

        if let Some(ref submit_ref) = params.submit_ref {
            if !is_valid_element_ref(submit_ref) {
                return Err(KoiError::InvalidInput(format!(
                    "invalid submitRef '{submit_ref}': expected @e<N>"
                )));
            }
        }

        let summary = self.authorize_session(agent, &params.session_id).await?;
        Self::ensure_session_interactive(&summary)?;
        check_epoch(params.epoch, summary.aria_epoch)?;

        // Fail closed on missing/stale target_ref or submit_ref BEFORE emitting pointer cues or entering keeper_fill.
        let resolved = self.ref_cache.resolve(
            &params.session_id,
            &params.target_ref,
            params.epoch,
            summary.aria_epoch,
        )?;
        if let Some(ref sref) = params.submit_ref {
            let _ = self.ref_cache.resolve(
                &params.session_id,
                sref,
                params.epoch,
                summary.aria_epoch,
            )?;
        }

        let (cx, cy) = resolved.bounds.center();
        self.emit_pointer(
            &params.session_id,
            AgentPointerAction::FillSecret,
            cx,
            cy,
            Some(resolved.bounds),
        )
        .await;

        let result = self
            .controller
            .fill_secret(FillSecretRequest {
                session_id: params.session_id,
                target_ref: params.target_ref,
                secret_ref: params.secret_ref,
                expected_epoch: params.epoch,
                clear: params.clear,
                submit_ref: params.submit_ref,
            })
            .await?;

        serde_json::to_value(&result)
            .map_err(|e| KoiError::InternalError(format!("failed to serialize fill result: {e}")))
    }

    async fn handle_phone_ask_human(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
            reason: Option<NeedsHumanReason>,
            message: String,
            timeout_sec: Option<u64>,
        }
        let params: Params = parse_params("phone_ask_human", args)?;
        let summary = self.authorize_session(agent, &params.session_id).await?;
        if summary.state == SessionState::KeeperFill {
            return Err(KoiError::KeeperFillActive(
                "cannot request human assistance while keeper_fill is active".to_string(),
            ));
        }
        if summary.state == SessionState::Closed {
            return Err(KoiError::SessionClosed(
                "session has been closed".to_string(),
            ));
        }

        let msg = params.message.trim();
        if msg.is_empty() || msg.len() > 2000 {
            return Err(KoiError::InvalidInput(
                "message must be 1..=2000 characters".to_string(),
            ));
        }

        let timeout_sec = params.timeout_sec.unwrap_or(300).clamp(1, 3600);
        let reason = params.reason.unwrap_or(NeedsHumanReason::AgentRequest);
        let scrubbed_msg = self.redactor.scrub(msg);

        let resolution = self
            .controller
            .request_human(&params.session_id, reason, scrubbed_msg, timeout_sec * 1000)
            .await?;

        serde_json::to_value(&resolution)
            .map_err(|e| KoiError::InternalError(format!("failed to serialize resolution: {e}")))
    }

    async fn handle_phone_status(
        &self,
        args: Value,
        agent: &AuthenticatedAgent,
    ) -> KoiResult<Value> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Params {
            session_id: String,
        }
        let params: Params = parse_params("phone_status", args)?;
        let _ = self.authorize_session(agent, &params.session_id).await?;
        let status = self.controller.get_status(&params.session_id).await?;
        serde_json::to_value(&status)
            .map_err(|e| KoiError::InternalError(format!("failed to serialize status: {e}")))
    }

    fn resolve_point_target(
        &self,
        session_id: &str,
        target_ref: Option<&str>,
        x: Option<i32>,
        y: Option<i32>,
        expected_epoch: Option<u64>,
        current_ui_epoch: u64,
    ) -> KoiResult<(i32, i32, Option<koi_core::BoundingBox>)> {
        if let Some(ref_id) = target_ref {
            let resolved =
                self.ref_cache
                    .resolve(session_id, ref_id, expected_epoch, current_ui_epoch)?;
            let (cx, cy) = resolved.bounds.center();
            Ok((cx, cy, Some(resolved.bounds)))
        } else if let (Some(px), Some(py)) = (x, y) {
            if px < 0 || py < 0 {
                return Err(KoiError::InvalidInput(
                    "tap coordinates must be non-negative".to_string(),
                ));
            }
            check_epoch(expected_epoch, current_ui_epoch)?;
            Ok((px, py, None))
        } else {
            Err(KoiError::InvalidInput(
                "provide either 'ref' (@eN) or both 'x' and 'y' coordinates".to_string(),
            ))
        }
    }
}

fn parse_params<T: for<'de> Deserialize<'de>>(tool_name: &str, args: Value) -> KoiResult<T> {
    serde_json::from_value(args)
        .map_err(|e| KoiError::InvalidInput(format!("invalid arguments for {tool_name}: {e}")))
}

fn looks_like_uri(target: &str) -> bool {
    target.contains("://")
        || target.starts_with("javascript:")
        || target.starts_with("file:")
        || target.starts_with("data:")
        || target.starts_with("mailto:")
        || target.starts_with("tel:")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_catalog_has_all_17_tools_with_valid_schemas() {
        let defs = tool_definitions();
        assert_eq!(defs.len(), 17);
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, TOOL_NAMES);
        for def in &defs {
            assert!(!def.description.is_empty());
            assert_eq!(def.input_schema.get("type").unwrap(), "object");
        }
    }
}

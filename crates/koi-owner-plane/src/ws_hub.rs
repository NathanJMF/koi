//! Fish Owner Plane v1.2 WebSocket Hub (`WSS /ws/v1/owner`, subprotocol `fish-owner.v1`).
//!
//! Features:
//! - `5s` `hello` timeout (close `4008`), `protocolMajor == 1` enforcement (close `4002`),
//!   exact `welcome` snapshot (omitting `tabs.v1`, including `pointer.v1` + 15-field `OwnerNodeInfo`).
//! - Per-`(client, session)` tier subscriptions (`none`/`thumb`/`watch`/`takeover`), cumulative
//!   `stream.ack` credit windows (`thumb=1`, `watch=2`, `takeover=2`), immediate cached clean frame
//!   delivery on subscribe (suppressed when `privacy.mask` is active).
//! - `2 MiB` outbound queue drop + `15s` wedged-socket disconnect (`4009`).
//! - Periodic `node.metrics` broadcast every `10s`.
//! - Implements `koi_core::PrivacyMaskSink` for `privacy.mask`, `agent.pointer` (`tabId: "tab_main"`),
//!   `session.updated`, `session.closed`, and `activity.event`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use koi_core::{
    validate_session_id, ActivityEvent, AgentPointerEvent, FrameData, KoiError, NodeMetrics,
    OwnerNodeInfo, PrivacyMaskSink, SessionController, SessionState, SessionSummary, StreamTier,
    TakeoverRevokedPayload, TakeoverStatePayload, AGENT_POINTER_TAB_ID, KOI_OWNER_CAPABILITIES,
    OWNER_PROTOCOL_MAJOR, OWNER_PROTOCOL_MINOR,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::auth::OwnerAuthContext;
use crate::binary_frame::{
    encode_binary_frame, EncodeBinaryFrameInput, BINARY_FRAME_FLAG_IMMEDIATE,
    BINARY_FRAME_FLAG_TAKEOVER,
};
use crate::takeover::{
    OwnerInputCommand, RemoteKeyInput, RemoteMouseInput, TakeoverEvent, TakeoverManager,
};

/// Default maximum concurrent Owner WebSocket clients (`8`).
pub const DEFAULT_MAX_WS_CLIENTS: usize = 8;
/// Default maximum inbound Owner WebSocket message size (`256 KiB`).
pub const DEFAULT_WS_MAX_PAYLOAD_BYTES: usize = 256 * 1024;
/// Default `hello` handshake timeout (`5s`).
pub const DEFAULT_HELLO_TIMEOUT_MS: u64 = 5_000;
/// Default per-client outbound buffer drop threshold (`2 MiB`).
pub const DEFAULT_MAX_OUTBOUND_QUEUE_BYTES: usize = 2 * 1024 * 1024;
/// Default wedged-socket saturation timeout (`15s`).
pub const DEFAULT_WEDGED_SOCKET_TIMEOUT_MS: u64 = 15_000;
/// Default periodic `node.metrics` broadcast interval (`10s`).
pub const DEFAULT_METRICS_INTERVAL_MS: u64 = 10_000;

/// Options for configuring [`OwnerWsHub`].
pub struct OwnerWsHubConfig {
    pub node_id: String,
    pub max_clients: usize,
    pub hello_timeout: Duration,
    pub max_outbound_bytes: usize,
    pub wedged_timeout: Duration,
    pub metrics_interval: Duration,
}

impl OwnerWsHubConfig {
    /// Creates default hub settings matching Fish `v1.2`.
    pub fn with_node_id(node_id: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            max_clients: DEFAULT_MAX_WS_CLIENTS,
            hello_timeout: Duration::from_millis(DEFAULT_HELLO_TIMEOUT_MS),
            max_outbound_bytes: DEFAULT_MAX_OUTBOUND_QUEUE_BYTES,
            wedged_timeout: Duration::from_millis(DEFAULT_WEDGED_SOCKET_TIMEOUT_MS),
            metrics_interval: Duration::from_millis(DEFAULT_METRICS_INTERVAL_MS),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedCleanFrame {
    frame_id: u64,
    frame: FrameData,
}

enum OutboundItem {
    Text(String),
    Binary(Bytes),
    Close(u16, &'static str),
}

impl OutboundItem {
    fn byte_len(&self) -> usize {
        match self {
            Self::Text(s) => s.len(),
            Self::Binary(b) => b.len(),
            Self::Close(_, _) => 0,
        }
    }
}

struct ClientState {
    authenticated: bool,
    client_id: Option<String>,
    client_name: Option<String>,
    subscriptions: HashMap<String, StreamTier>,
    last_sent_frame_id: HashMap<String, u64>,
    unacked_seqs: HashMap<String, HashSet<u32>>,
    saturated_since: Option<Instant>,
}

struct ClientHandle {
    conn_id: u64,
    tx: mpsc::UnboundedSender<OutboundItem>,
    queued_bytes: Arc<AtomicUsize>,
    next_seq: AtomicU32,
    state: Mutex<ClientState>,
}

impl ClientHandle {
    fn new(
        conn_id: u64,
        tx: mpsc::UnboundedSender<OutboundItem>,
        queued_bytes: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            conn_id,
            tx,
            queued_bytes,
            next_seq: AtomicU32::new(1),
            state: Mutex::new(ClientState {
                authenticated: false,
                client_id: None,
                client_name: None,
                subscriptions: HashMap::new(),
                last_sent_frame_id: HashMap::new(),
                unacked_seqs: HashMap::new(),
                saturated_since: None,
            }),
        }
    }

    fn next_frame_seq(&self) -> u32 {
        loop {
            let cur = self.next_seq.load(Ordering::Relaxed);
            let next = if cur == u32::MAX { 1 } else { cur + 1 };
            if self
                .next_seq
                .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return cur;
            }
        }
    }

    fn send_json(&self, value: &Value) {
        if let Ok(text) = serde_json::to_string(value) {
            self.queued_bytes.fetch_add(text.len(), Ordering::Relaxed);
            let _ = self.tx.send(OutboundItem::Text(text));
        }
    }

    fn send_text_raw(&self, text: String) {
        self.queued_bytes.fetch_add(text.len(), Ordering::Relaxed);
        let _ = self.tx.send(OutboundItem::Text(text));
    }

    fn send_close(&self, code: u16, reason: &'static str) {
        let _ = self.tx.send(OutboundItem::Close(code, reason));
    }
}

/// Async provider constructing the 15-field [`OwnerNodeInfo`] snapshot for `welcome` messages.
#[async_trait]
pub trait NodeInfoProvider: Send + Sync {
    async fn node_info(&self) -> OwnerNodeInfo;
}

/// Multi-client Fish Owner Plane `v1.2` WebSocket Hub.
pub struct OwnerWsHub {
    node_id: String,
    max_clients: usize,
    hello_timeout: Duration,
    max_outbound_bytes: usize,
    wedged_timeout: Duration,
    metrics_interval: Duration,
    started_at: Instant,
    controller: Arc<dyn SessionController>,
    takeover_manager: Arc<TakeoverManager>,
    node_info_provider: Arc<dyn NodeInfoProvider>,
    next_conn_id: AtomicU64,
    next_frame_id: AtomicU64,
    active_connections: AtomicUsize,
    clients: RwLock<HashMap<u64, Arc<ClientHandle>>>,
    clients_by_id: RwLock<HashMap<String, u64>>,
    privacy_masked: RwLock<HashSet<String>>,
    cached_frames: RwLock<HashMap<String, CachedCleanFrame>>,
    frame_pumps: Mutex<HashMap<String, tokio::task::AbortHandle>>,
    bg_tasks: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl OwnerWsHub {
    /// Creates and starts a new [`OwnerWsHub`], wiring takeover event fan-out and periodic `node.metrics`.
    pub fn new(
        cfg: OwnerWsHubConfig,
        controller: Arc<dyn SessionController>,
        takeover_manager: Arc<TakeoverManager>,
        node_info_provider: Arc<dyn NodeInfoProvider>,
    ) -> Arc<Self> {
        let hub = Arc::new(Self {
            node_id: cfg.node_id,
            max_clients: cfg.max_clients.max(1),
            hello_timeout: cfg.hello_timeout,
            max_outbound_bytes: cfg.max_outbound_bytes.max(1024),
            wedged_timeout: cfg.wedged_timeout,
            metrics_interval: cfg.metrics_interval,
            started_at: Instant::now(),
            controller,
            takeover_manager,
            node_info_provider,
            next_conn_id: AtomicU64::new(1),
            next_frame_id: AtomicU64::new(1),
            active_connections: AtomicUsize::new(0),
            clients: RwLock::new(HashMap::new()),
            clients_by_id: RwLock::new(HashMap::new()),
            privacy_masked: RwLock::new(HashSet::new()),
            cached_frames: RwLock::new(HashMap::new()),
            frame_pumps: Mutex::new(HashMap::new()),
            bg_tasks: Mutex::new(Vec::new()),
        });

        hub.start_background_tasks();
        hub
    }

    fn start_background_tasks(self: &Arc<Self>) {
        // 1. Forward TakeoverManager events to all connected Owner WS clients.
        let mut rx = self.takeover_manager.subscribe_events();
        let hub_ev = Arc::clone(self);
        let ev_handle = tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                match ev {
                    TakeoverEvent::StateChanged(payload) => {
                        hub_ev.broadcast_takeover_state(&payload);
                    }
                    TakeoverEvent::Revoked {
                        target_client_id,
                        payload,
                    } => {
                        hub_ev.send_takeover_revoked(target_client_id.as_deref(), &payload);
                    }
                    TakeoverEvent::SessionUpdated(summary) => {
                        hub_ev.broadcast_session_updated(&summary);
                    }
                    TakeoverEvent::Activity(event) => {
                        hub_ev.broadcast_activity(&event);
                    }
                }
            }
        });

        let mut tasks = self.bg_tasks.lock().unwrap_or_else(|e| e.into_inner());
        tasks.push(ev_handle.abort_handle());

        // 2. Periodic `node.metrics` every 10s when at least one owner client is authenticated.
        if !self.metrics_interval.is_zero() {
            let hub_m = Arc::clone(self);
            let interval_dur = self.metrics_interval;
            let metrics_handle = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval_dur);
                ticker.tick().await; // skip immediate tick
                loop {
                    ticker.tick().await;
                    hub_m.broadcast_node_metrics().await;
                }
            });
            tasks.push(metrics_handle.abort_handle());
        }
    }

    /// Attempts to reserve a WebSocket connection slot (enforces max `8` concurrent WS clients).
    pub fn try_reserve_connection_slot(&self) -> bool {
        loop {
            let cur = self.active_connections.load(Ordering::SeqCst);
            if cur >= self.max_clients {
                return false;
            }
            if self
                .active_connections
                .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Releases a previously reserved WebSocket connection slot (used if upgrade fails before `handle_connection`).
    pub fn release_connection_slot(&self) {
        self.active_connections.fetch_sub(1, Ordering::SeqCst);
    }

    /// Number of currently connected (including pre-hello) WebSocket slots.
    pub fn active_connection_count(&self) -> usize {
        self.active_connections.load(Ordering::SeqCst)
    }

    /// Number of authenticated Owner WebSocket clients.
    pub fn authenticated_client_count(&self) -> usize {
        let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|c| {
                c.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .authenticated
            })
            .count()
    }

    /// Returns `true` if `privacy.mask` is currently active for `session_id`.
    pub fn is_privacy_masked(&self, session_id: &str) -> bool {
        let guard = self
            .privacy_masked
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.contains(session_id)
    }

    /// Serves an upgraded Owner Plane WebSocket stream through its full lifecycle.
    ///
    /// Caller MUST have already called [`Self::try_reserve_connection_slot`] (which this method
    /// releases automatically on disconnect).
    pub async fn handle_connection<S>(
        self: Arc<Self>,
        ws: WebSocketStream<S>,
        _auth: OwnerAuthContext,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel::<OutboundItem>();
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let client = Arc::new(ClientHandle::new(conn_id, tx, Arc::clone(&queued_bytes)));

        {
            let mut guard = self.clients.write().unwrap_or_else(|e| e.into_inner());
            guard.insert(conn_id, Arc::clone(&client));
        }

        let (mut ws_sink, mut ws_stream) = ws.split();

        // Outbound writer task draining channel and maintaining queued byte count.
        let writer_qb = Arc::clone(&queued_bytes);
        let writer_task = tokio::spawn(async move {
            while let Some(item) = rx.recv().await {
                let len = item.byte_len();
                let res = match item {
                    OutboundItem::Text(text) => ws_sink.send(Message::Text(text.into())).await,
                    OutboundItem::Binary(bytes) => ws_sink.send(Message::Binary(bytes)).await,
                    OutboundItem::Close(code, reason) => {
                        let _ = ws_sink
                            .send(Message::Close(Some(CloseFrame {
                                code: CloseCode::from(code),
                                reason: reason.into(),
                            })))
                            .await;
                        let _ = ws_sink.close().await;
                        break;
                    }
                };
                if len > 0 {
                    writer_qb.fetch_sub(len, Ordering::Relaxed);
                }
                if res.is_err() {
                    break;
                }
            }
        });

        // 5s hello timeout guard (close 4008).
        let hello_client = Arc::clone(&client);
        let hello_dur = self.hello_timeout;
        let hello_timer = tokio::spawn(async move {
            tokio::time::sleep(hello_dur).await;
            let authed = hello_client
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .authenticated;
            if !authed {
                hello_client.send_close(4008, "hello_timeout");
            }
        });

        // Inbound reader loop.
        while let Some(msg_res) = ws_stream.next().await {
            let msg = match msg_res {
                Ok(m) => m,
                Err(_) => break,
            };

            match msg {
                Message::Text(text) => {
                    self.handle_client_text_message(&client, text.as_str())
                        .await;
                }
                Message::Binary(_) => {
                    client.send_json(&json!({
                        "type": "error",
                        "code": "invalid_input",
                        "message": "Client-to-server binary frames are not supported",
                        "retryable": false
                    }));
                }
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                Message::Close(_) => break,
            }
        }

        hello_timer.abort();
        self.cleanup_client(&client).await;
        writer_task.abort();
        self.release_connection_slot();
    }

    async fn cleanup_client(self: &Arc<Self>, client: &Arc<ClientHandle>) {
        let (client_id, affected_sessions) = {
            let mut st = client.state.lock().unwrap_or_else(|e| e.into_inner());
            let cid = st.client_id.take();
            let sessions: Vec<String> = st.subscriptions.keys().cloned().collect();
            st.subscriptions.clear();
            st.last_sent_frame_id.clear();
            st.unacked_seqs.clear();
            (cid, sessions)
        };

        {
            let mut guard = self.clients.write().unwrap_or_else(|e| e.into_inner());
            guard.remove(&client.conn_id);
        }

        if let Some(cid) = client_id {
            let removed = {
                let mut by_id = self
                    .clients_by_id
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if by_id.get(&cid) == Some(&client.conn_id) {
                    by_id.remove(&cid);
                    true
                } else {
                    false
                }
            };
            if removed {
                self.takeover_manager.handle_client_disconnect(&cid);
            }
        }

        for sid in affected_sessions {
            self.reconcile_session_frame_tier(&sid).await;
        }
    }

    async fn handle_client_text_message(
        self: &Arc<Self>,
        client: &Arc<ClientHandle>,
        raw_text: &str,
    ) {
        let raw_val: Value = match serde_json::from_str(raw_text) {
            Ok(v) => v,
            Err(_) => {
                client.send_json(&json!({
                    "type": "error",
                    "code": "invalid_input",
                    "message": "Invalid JSON payload",
                    "retryable": false
                }));
                return;
            }
        };

        let Some(msg_type) = raw_val
            .get("type")
            .and_then(Value::as_str)
            .map(ToString::to_string)
        else {
            client.send_json(&json!({
                "type": "error",
                "code": "invalid_input",
                "message": "Missing message type field",
                "retryable": false
            }));
            return;
        };

        let is_authenticated = client
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .authenticated;

        if !is_authenticated {
            if msg_type != "hello" {
                client.send_json(&json!({
                    "type": "error",
                    "code": "unauthorized",
                    "message": "Client must send hello before other messages",
                    "retryable": false,
                    "requestType": msg_type
                }));
                return;
            }
            self.handle_hello(client, raw_val).await;
            return;
        }

        let session_id_hint = raw_val
            .get("sessionId")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        if let Err(err) = self
            .dispatch_authenticated_message(client, &msg_type, raw_val)
            .await
        {
            let mut payload = json!({
                "type": "error",
                "code": err.owner_error_code(),
                "message": err.to_string(),
                "retryable": err.retryable(),
                "requestType": msg_type,
            });
            if let Some(sid) = session_id_hint {
                if validate_session_id(&sid).is_ok() {
                    payload["sessionId"] = Value::String(sid);
                }
            }
            client.send_json(&payload);
        }
    }

    async fn handle_hello(&self, client: &Arc<ClientHandle>, raw_val: Value) {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct HelloMsg {
            client_id: String,
            client_name: String,
            #[allow(dead_code)]
            client_version: String,
            protocol_major: u32,
            #[allow(dead_code)]
            protocol_minor: u32,
        }

        let parsed: HelloMsg = match serde_json::from_value::<HelloMsg>(raw_val) {
            Ok(h)
                if !h.client_id.is_empty()
                    && h.client_id.len() <= 128
                    && !h.client_name.is_empty() =>
            {
                h
            }
            _ => {
                client.send_json(&json!({
                    "type": "error",
                    "code": "invalid_input",
                    "message": "Malformed hello message",
                    "retryable": false,
                    "requestType": "hello"
                }));
                return;
            }
        };

        if parsed.protocol_major != OWNER_PROTOCOL_MAJOR {
            client.send_close(4002, "protocol_version_mismatch");
            return;
        }

        // Replace any stale connection sharing the same clientId.
        let replaced_conn = {
            let mut by_id = self
                .clients_by_id
                .write()
                .unwrap_or_else(|e| e.into_inner());
            by_id.insert(parsed.client_id.clone(), client.conn_id)
        };
        if let Some(old_id) = replaced_conn {
            if old_id != client.conn_id {
                let old_client = {
                    let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
                    guard.get(&old_id).cloned()
                };
                if let Some(old) = old_client {
                    old.send_close(4001, "replaced_by_new_connection");
                }
            }
        }

        {
            let mut st = client.state.lock().unwrap_or_else(|e| e.into_inner());
            st.authenticated = true;
            st.client_id = Some(parsed.client_id);
            st.client_name = Some(parsed.client_name);
        }

        let node_info = self.node_info_provider.node_info().await;
        let sessions = self
            .controller
            .list_sessions(false, true)
            .await
            .unwrap_or_default();
        let recent_activity = self
            .controller
            .recent_activity(None, 100)
            .await
            .unwrap_or_default();

        let capabilities: Vec<&str> = KOI_OWNER_CAPABILITIES.to_vec();

        client.send_json(&json!({
            "type": "welcome",
            "protocolMajor": OWNER_PROTOCOL_MAJOR,
            "protocolMinor": OWNER_PROTOCOL_MINOR,
            "capabilities": capabilities,
            "nodeInfo": node_info,
            "sessions": sessions,
            "pendingTls": [],
            "tlsPins": [],
            "recentActivity": recent_activity,
        }));
    }

    async fn dispatch_authenticated_message(
        self: &Arc<Self>,
        client: &Arc<ClientHandle>,
        msg_type: &str,
        raw_val: Value,
    ) -> Result<(), KoiError> {
        let (client_id, client_name) = {
            let st = client.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.client_id.clone().unwrap_or_default(),
                st.client_name
                    .clone()
                    .unwrap_or_else(|| "owner".to_string()),
            )
        };

        match msg_type {
            "hello" => Ok(()),
            "ping" => {
                let server_ts = now_ms_f64();
                let mut pong = json!({
                    "type": "pong",
                    "serverTs": server_ts,
                });
                if let Some(ts) = raw_val
                    .get("ts")
                    .and_then(Value::as_f64)
                    .filter(|t| t.is_finite())
                {
                    pong["ts"] = json!(ts);
                }
                client.send_json(&pong);
                Ok(())
            }
            "stream.subscribe" => {
                #[derive(Deserialize)]
                struct SubscribeMsg {
                    subscriptions: HashMap<String, StreamTier>,
                }
                let msg: SubscribeMsg = serde_json::from_value(raw_val).map_err(|e| {
                    KoiError::InvalidInput(format!("invalid stream.subscribe: {e}"))
                })?;

                for sid in msg.subscriptions.keys() {
                    validate_session_id(sid)?;
                }

                let mut affected = Vec::new();
                let mut newly_visible = Vec::new();
                {
                    let mut st = client.state.lock().unwrap_or_else(|e| e.into_inner());
                    for (sid, next_tier) in msg.subscriptions {
                        let prev = st
                            .subscriptions
                            .get(&sid)
                            .copied()
                            .unwrap_or(StreamTier::None);
                        if next_tier == StreamTier::None {
                            st.subscriptions.remove(&sid);
                            st.last_sent_frame_id.remove(&sid);
                        } else {
                            st.subscriptions.insert(sid.clone(), next_tier);
                        }
                        if prev != next_tier {
                            // Clear credit window on tier change so new tier paints immediately.
                            st.unacked_seqs.remove(&sid);
                            affected.push(sid.clone());
                            if next_tier != StreamTier::None {
                                newly_visible.push((sid, next_tier));
                            }
                        }
                    }
                }

                for sid in &affected {
                    self.reconcile_session_frame_tier(sid).await;
                }

                // Immediately deliver cached clean frame on subscribe (NEVER when privacy.mask active!).
                for (sid, tier) in newly_visible {
                    if self.is_privacy_masked(&sid) {
                        continue;
                    }
                    let cached = {
                        let guard = self.cached_frames.read().unwrap_or_else(|e| e.into_inner());
                        guard.get(&sid).cloned()
                    };
                    if let Some(cached) = cached {
                        let already_sent = {
                            let st = client.state.lock().unwrap_or_else(|e| e.into_inner());
                            st.last_sent_frame_id.get(&sid).copied() == Some(cached.frame_id)
                        };
                        if !already_sent {
                            self.send_binary_frame_to_client(
                                client,
                                &sid,
                                tier,
                                Some(cached.frame_id),
                                &cached.frame,
                                true,
                            );
                        }
                    }
                }
                Ok(())
            }
            "stream.ack" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct AckMsg {
                    session_id: String,
                    seq: u32,
                }
                let msg: AckMsg = serde_json::from_value(raw_val)
                    .map_err(|e| KoiError::InvalidInput(format!("invalid stream.ack: {e}")))?;
                validate_session_id(&msg.session_id)?;
                if msg.seq == 0 {
                    return Err(KoiError::InvalidInput(
                        "stream.ack seq must be >= 1".to_string(),
                    ));
                }
                let mut st = client.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(unacked) = st.unacked_seqs.get_mut(&msg.session_id) {
                    unacked.retain(|&s| s > msg.seq);
                }
                Ok(())
            }
            "takeover.acquire" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct AcquireMsg {
                    session_id: String,
                    takeover_id: String,
                    #[serde(default)]
                    force: bool,
                }
                let msg: AcquireMsg = serde_json::from_value(raw_val).map_err(|e| {
                    KoiError::InvalidInput(format!("invalid takeover.acquire: {e}"))
                })?;
                validate_session_id(&msg.session_id)?;

                let acq = self
                    .takeover_manager
                    .acquire(
                        &msg.session_id,
                        &client_id,
                        &client_name,
                        &msg.takeover_id,
                        msg.force,
                    )
                    .await?;
                client.send_json(&json!({
                    "type": "takeover.acquired",
                    "sessionId": acq.session_id,
                    "leaseId": acq.lease_id,
                    "controlEpoch": acq.control_epoch,
                    "leaseExpiresAt": acq.lease_expires_at,
                    "viewport": acq.viewport,
                }));
                Ok(())
            }
            "takeover.heartbeat" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct HeartbeatMsg {
                    session_id: String,
                    lease_id: String,
                }
                let msg: HeartbeatMsg = serde_json::from_value(raw_val).map_err(|e| {
                    KoiError::InvalidInput(format!("invalid takeover.heartbeat: {e}"))
                })?;
                validate_session_id(&msg.session_id)?;
                self.takeover_manager
                    .heartbeat(&msg.session_id, &client_id, &msg.lease_id)?;
                Ok(())
            }
            "takeover.release" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct ReleaseMsg {
                    session_id: String,
                    lease_id: String,
                    #[serde(default)]
                    human_note: Option<String>,
                    #[serde(default)]
                    pause: bool,
                }
                let msg: ReleaseMsg = serde_json::from_value(raw_val).map_err(|e| {
                    KoiError::InvalidInput(format!("invalid takeover.release: {e}"))
                })?;
                validate_session_id(&msg.session_id)?;
                let released = self
                    .takeover_manager
                    .release(
                        &msg.session_id,
                        &client_id,
                        &msg.lease_id,
                        msg.human_note,
                        msg.pause,
                    )
                    .await?;
                client.send_json(&json!({
                    "type": "takeover.released",
                    "sessionId": released.session_id,
                    "leaseId": released.lease_id,
                    "controlEpoch": released.control_epoch,
                }));
                Ok(())
            }
            "input.mouse" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct MouseMsg {
                    session_id: String,
                    lease_id: String,
                    control_epoch: u64,
                    action: String,
                    x: f64,
                    y: f64,
                    #[serde(default)]
                    button: Option<String>,
                    #[serde(default)]
                    buttons: Option<u32>,
                    #[serde(default)]
                    click_count: Option<u32>,
                    #[serde(default)]
                    delta_x: Option<f64>,
                    #[serde(default)]
                    delta_y: Option<f64>,
                    #[serde(default)]
                    modifiers: u8,
                }
                let msg: MouseMsg = serde_json::from_value(raw_val)
                    .map_err(|e| KoiError::InvalidInput(format!("invalid input.mouse: {e}")))?;
                validate_session_id(&msg.session_id)?;
                if !msg.x.is_finite() || !msg.y.is_finite() || msg.modifiers > 15 {
                    return Err(KoiError::InvalidInput(
                        "invalid mouse coordinates or modifiers".into(),
                    ));
                }
                self.takeover_manager
                    .handle_input(
                        &msg.session_id,
                        &client_id,
                        &msg.lease_id,
                        msg.control_epoch,
                        OwnerInputCommand::Mouse(RemoteMouseInput {
                            action: msg.action,
                            x: msg.x,
                            y: msg.y,
                            button: msg.button,
                            buttons: msg.buttons,
                            click_count: msg.click_count,
                            delta_x: msg.delta_x,
                            delta_y: msg.delta_y,
                            modifiers: msg.modifiers,
                        }),
                    )
                    .await
            }
            "input.key" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct KeyMsg {
                    session_id: String,
                    lease_id: String,
                    control_epoch: u64,
                    action: String,
                    key: String,
                    #[serde(default)]
                    code: String,
                    #[serde(default)]
                    text: Option<String>,
                    #[serde(default)]
                    windows_virtual_key_code: Option<u32>,
                    #[serde(default)]
                    location: Option<u32>,
                    #[serde(default)]
                    is_keypad: Option<bool>,
                    #[serde(default)]
                    auto_repeat: Option<bool>,
                    #[serde(default)]
                    modifiers: u8,
                }
                let msg: KeyMsg = serde_json::from_value(raw_val)
                    .map_err(|e| KoiError::InvalidInput(format!("invalid input.key: {e}")))?;
                validate_session_id(&msg.session_id)?;
                if msg.key.is_empty() || msg.key.len() > 64 || msg.modifiers > 15 {
                    return Err(KoiError::InvalidInput("invalid key payload".into()));
                }
                self.takeover_manager
                    .handle_input(
                        &msg.session_id,
                        &client_id,
                        &msg.lease_id,
                        msg.control_epoch,
                        OwnerInputCommand::Key(RemoteKeyInput {
                            action: msg.action,
                            key: msg.key,
                            code: msg.code,
                            text: msg.text,
                            windows_virtual_key_code: msg.windows_virtual_key_code,
                            location: msg.location,
                            is_keypad: msg.is_keypad,
                            auto_repeat: msg.auto_repeat,
                            modifiers: msg.modifiers,
                        }),
                    )
                    .await
            }
            "input.insertText" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct InsertTextMsg {
                    session_id: String,
                    lease_id: String,
                    control_epoch: u64,
                    text: String,
                }
                let msg: InsertTextMsg = serde_json::from_value(raw_val).map_err(|e| {
                    KoiError::InvalidInput(format!("invalid input.insertText: {e}"))
                })?;
                validate_session_id(&msg.session_id)?;
                if msg.text.is_empty() || msg.text.len() > 100_000 {
                    return Err(KoiError::InvalidInput(
                        "insertText text must be 1..=100000 bytes".into(),
                    ));
                }
                self.takeover_manager
                    .handle_input(
                        &msg.session_id,
                        &client_id,
                        &msg.lease_id,
                        msg.control_epoch,
                        OwnerInputCommand::InsertText(msg.text),
                    )
                    .await
            }
            "input.navigate" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct NavMsg {
                    session_id: String,
                    lease_id: String,
                    control_epoch: u64,
                    action: String,
                    #[serde(default)]
                    url: Option<String>,
                }
                let msg: NavMsg = serde_json::from_value(raw_val)
                    .map_err(|e| KoiError::InvalidInput(format!("invalid input.navigate: {e}")))?;
                validate_session_id(&msg.session_id)?;
                self.takeover_manager
                    .handle_input(
                        &msg.session_id,
                        &client_id,
                        &msg.lease_id,
                        msg.control_epoch,
                        OwnerInputCommand::Navigate {
                            action: msg.action,
                            url: msg.url,
                        },
                    )
                    .await
            }
            "input.viewport" => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct ViewportMsg {
                    session_id: String,
                    lease_id: String,
                    control_epoch: u64,
                    width: u32,
                    height: u32,
                }
                let msg: ViewportMsg = serde_json::from_value(raw_val)
                    .map_err(|e| KoiError::InvalidInput(format!("invalid input.viewport: {e}")))?;
                validate_session_id(&msg.session_id)?;
                if !(320..=3840).contains(&msg.width) || !(240..=2160).contains(&msg.height) {
                    return Err(KoiError::InvalidInput("viewport out of Fish bounds".into()));
                }
                self.takeover_manager
                    .handle_input(
                        &msg.session_id,
                        &client_id,
                        &msg.lease_id,
                        msg.control_epoch,
                        OwnerInputCommand::Viewport {
                            width: msg.width,
                            height: msg.height,
                        },
                    )
                    .await
            }
            "tab.new" | "tab.switch" | "tab.close" => Err(KoiError::NotImplemented(
                "browser tabs are not supported on Android phone sessions".to_string(),
            )),
            "dialog.handle" | "auth401.respond" | "auth401.cancel" | "takeover.select_choose" => {
                Ok(())
            }
            other => Err(KoiError::InvalidInput(format!(
                "unsupported Owner WS client message type '{other}'"
            ))),
        }
    }

    async fn reconcile_session_frame_tier(self: &Arc<Self>, session_id: &str) {
        let max_tier = self.compute_max_tier_for_session(session_id);
        if max_tier == StreamTier::None {
            let existing = {
                let mut pumps = self.frame_pumps.lock().unwrap_or_else(|e| e.into_inner());
                pumps.remove(session_id)
            };
            if let Some(handle) = existing {
                handle.abort();
            }
            if let Ok(src) = self.controller.get_frame_source(session_id).await {
                let _ = src.set_target_fps(0).await;
            }
            return;
        }

        if let Ok(src) = self.controller.get_frame_source(session_id).await {
            let _ = src.set_target_fps(max_tier.target_fps()).await;
            let need_pump = {
                let pumps = self.frame_pumps.lock().unwrap_or_else(|e| e.into_inner());
                !pumps.contains_key(session_id)
            };
            if need_pump {
                let mut rx = src.subscribe();
                let hub = Arc::clone(self);
                let sid = session_id.to_string();
                let task = tokio::spawn(async move {
                    loop {
                        match rx.recv().await {
                            Ok(frame) => {
                                hub.deliver_frame(&sid, &frame, false);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    let mut pumps = hub.frame_pumps.lock().unwrap_or_else(|e| e.into_inner());
                    pumps.remove(&sid);
                });
                let mut pumps = self.frame_pumps.lock().unwrap_or_else(|e| e.into_inner());
                pumps.insert(session_id.to_string(), task.abort_handle());
            }
        }
    }

    fn compute_max_tier_for_session(&self, session_id: &str) -> StreamTier {
        let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
        let mut max_tier = StreamTier::None;
        for client in guard.values() {
            let st = client.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.authenticated {
                continue;
            }
            if let Some(&tier) = st.subscriptions.get(session_id) {
                max_tier = max_stream_tier(max_tier, tier);
            }
        }
        max_tier
    }

    /// Delivers a video frame for `session_id` to all subscribed Owner WebSocket clients,
    /// enforcing privacy mask suppression, RAM-only clean caching, per-`(client, session)`
    /// credit windows (`thumb=1`, `watch=2`, `takeover=2`), and `2 MiB` / `15s` backpressure.
    pub fn deliver_frame(&self, session_id: &str, frame: &FrameData, immediate_capture: bool) {
        if self.is_privacy_masked(session_id) {
            return;
        }

        let frame_id = self.next_frame_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut cache = self
                .cached_frames
                .write()
                .unwrap_or_else(|e| e.into_inner());
            cache.insert(
                session_id.to_string(),
                CachedCleanFrame {
                    frame_id,
                    frame: frame.clone(),
                },
            );
        }

        let clients: Vec<Arc<ClientHandle>> = {
            let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
            guard.values().cloned().collect()
        };

        for client in clients {
            let tier = {
                let st = client.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.authenticated {
                    continue;
                }
                match st.subscriptions.get(session_id).copied() {
                    Some(t) if t != StreamTier::None => t,
                    _ => continue,
                }
            };
            self.send_binary_frame_to_client(
                &client,
                session_id,
                tier,
                Some(frame_id),
                frame,
                immediate_capture,
            );
        }
    }

    fn send_binary_frame_to_client(
        &self,
        client: &Arc<ClientHandle>,
        session_id: &str,
        tier: StreamTier,
        frame_id: Option<u64>,
        frame: &FrameData,
        immediate_capture: bool,
    ) {
        let credit_window = tier.credit_window() as usize;
        if credit_window == 0 {
            return;
        }

        let now = Instant::now();
        let queued = client.queued_bytes.load(Ordering::Relaxed);

        let seq = {
            let mut st = client.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.authenticated {
                return;
            }

            // Backpressure guard (> 2 MiB queued -> drop non-immediate frames; > 15s -> close 4009).
            if queued > self.max_outbound_bytes {
                match st.saturated_since {
                    None => st.saturated_since = Some(now),
                    Some(since) if now.saturating_duration_since(since) > self.wedged_timeout => {
                        client.send_close(4009, "backpressure_timeout");
                        return;
                    }
                    Some(_) => {}
                }
                if !immediate_capture {
                    return;
                }
            } else {
                st.saturated_since = None;
            }

            let unacked = st.unacked_seqs.entry(session_id.to_string()).or_default();
            if !immediate_capture && unacked.len() >= credit_window {
                return;
            }

            let seq = client.next_frame_seq();
            if !immediate_capture {
                unacked.insert(seq);
            }
            seq
        };

        let flags = (if immediate_capture {
            BINARY_FRAME_FLAG_IMMEDIATE
        } else {
            0
        }) | (if tier == StreamTier::Takeover {
            BINARY_FRAME_FLAG_TAKEOVER
        } else {
            0
        });

        let width = frame.width.min(u16::MAX as u32) as u16;
        let height = frame.height.min(u16::MAX as u32) as u16;

        let encoded = match encode_binary_frame(&EncodeBinaryFrameInput {
            session_id,
            seq,
            timestamp_ms: frame.timestamp_ms,
            viewport_width: width,
            viewport_height: height,
            flags,
            payload: frame.jpeg.as_ref(),
        }) {
            Ok(bytes) => Bytes::from(bytes),
            Err(_) => {
                if !immediate_capture {
                    let mut st = client.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(unacked) = st.unacked_seqs.get_mut(session_id) {
                        unacked.remove(&seq);
                    }
                }
                return;
            }
        };

        client
            .queued_bytes
            .fetch_add(encoded.len(), Ordering::Relaxed);
        if client.tx.send(OutboundItem::Binary(encoded)).is_ok() {
            if let Some(fid) = frame_id {
                let mut st = client.state.lock().unwrap_or_else(|e| e.into_inner());
                st.last_sent_frame_id.insert(session_id.to_string(), fid);
            }
        }
    }

    /// Broadcasts `takeover.state` to all authenticated Owner WS clients.
    pub fn broadcast_takeover_state(&self, payload: &TakeoverStatePayload) {
        if let Ok(mut obj) = serde_json::to_value(payload) {
            obj["type"] = Value::String("takeover.state".to_string());
            self.broadcast_json(&obj);
        }
    }

    /// Sends `takeover.revoked` to `target_client_id` (or broadcasts if unknown).
    pub fn send_takeover_revoked(
        &self,
        target_client_id: Option<&str>,
        payload: &TakeoverRevokedPayload,
    ) {
        let Ok(mut obj) = serde_json::to_value(payload) else {
            return;
        };
        obj["type"] = Value::String("takeover.revoked".to_string());

        if let Some(cid) = target_client_id {
            let conn_id = {
                let by_id = self.clients_by_id.read().unwrap_or_else(|e| e.into_inner());
                by_id.get(cid).copied()
            };
            if let Some(id) = conn_id {
                let target = {
                    let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
                    guard.get(&id).cloned()
                };
                if let Some(c) = target {
                    c.send_json(&obj);
                    return;
                }
            }
        }
        self.broadcast_json(&obj);
    }

    /// Broadcasts `session.updated` to all authenticated Owner WS clients.
    pub fn broadcast_session_updated(&self, session: &SessionSummary) {
        self.broadcast_json(&json!({
            "type": "session.updated",
            "session": session,
        }));
    }

    /// Broadcasts `session.closed` and cleans up cached frames / privacy mask state.
    pub fn broadcast_session_closed(&self, session_id: &str, reason: Option<&str>) {
        {
            let mut mask = self
                .privacy_masked
                .write()
                .unwrap_or_else(|e| e.into_inner());
            mask.remove(session_id);
        }
        {
            let mut cache = self
                .cached_frames
                .write()
                .unwrap_or_else(|e| e.into_inner());
            cache.remove(session_id);
        }
        {
            let mut pumps = self.frame_pumps.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(handle) = pumps.remove(session_id) {
                handle.abort();
            }
        }
        self.takeover_manager.handle_session_closed(session_id);

        let clients: Vec<Arc<ClientHandle>> = {
            let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
            guard.values().cloned().collect()
        };
        for c in clients {
            let mut st = c.state.lock().unwrap_or_else(|e| e.into_inner());
            st.subscriptions.remove(session_id);
            st.last_sent_frame_id.remove(session_id);
            st.unacked_seqs.remove(session_id);
        }

        let mut msg = json!({
            "type": "session.closed",
            "sessionId": session_id,
        });
        if let Some(r) = reason {
            msg["reason"] = Value::String(r.to_string());
        }
        self.broadcast_json(&msg);
    }

    /// Broadcasts `activity.event` to all authenticated Owner WS clients.
    pub fn broadcast_activity(&self, event: &ActivityEvent) {
        self.broadcast_json(&json!({
            "type": "activity.event",
            "event": event,
        }));
    }

    /// Broadcasts `node.metrics` to all authenticated Owner WS clients when at least one is connected.
    pub async fn broadcast_node_metrics(&self) {
        let connected = self.authenticated_client_count();
        if connected == 0 {
            return;
        }
        let active_sessions = self.controller.active_session_count().await as u32;
        let metrics = NodeMetrics {
            node_id: self.node_id.clone(),
            timestamp: Utc::now(),
            cpu_percent: None,
            rss_bytes: 0,
            active_sessions,
            connected_owners: connected as u32,
            adblock_total_blocked: Some(0),
            uptime_sec: self.started_at.elapsed().as_secs_f64(),
        };
        if let Ok(mut obj) = serde_json::to_value(&metrics) {
            obj["type"] = Value::String("node.metrics".to_string());
            self.broadcast_json(&obj);
        }
    }

    /// Shuts down background hub tasks and closes all connected WebSocket clients cleanly.
    pub fn shutdown(&self) {
        {
            let mut tasks = self.bg_tasks.lock().unwrap_or_else(|e| e.into_inner());
            for h in tasks.drain(..) {
                h.abort();
            }
        }
        {
            let mut pumps = self.frame_pumps.lock().unwrap_or_else(|e| e.into_inner());
            for (_, h) in pumps.drain() {
                h.abort();
            }
        }
        let clients: Vec<Arc<ClientHandle>> = {
            let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
            guard.values().cloned().collect()
        };
        for c in clients {
            c.send_close(1001, "server_shutdown");
        }
    }

    fn broadcast_json(&self, value: &Value) {
        let Ok(serialized) = serde_json::to_string(value) else {
            return;
        };
        let clients: Vec<Arc<ClientHandle>> = {
            let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
            guard.values().cloned().collect()
        };
        for client in clients {
            let authed = client
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .authenticated;
            if authed {
                client.send_text_raw(serialized.clone());
            }
        }
    }
}

#[async_trait]
impl PrivacyMaskSink for OwnerWsHub {
    async fn set_privacy_mask(&self, session_id: &str, active: bool, reason: Option<&str>) {
        {
            let mut mask = self
                .privacy_masked
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if active {
                mask.insert(session_id.to_string());
            } else {
                mask.remove(session_id);
            }
        }
        let mut msg = json!({
            "type": "privacy.mask",
            "sessionId": session_id,
            "active": active,
        });
        if let Some(r) = reason {
            msg["reason"] = Value::String(r.to_string());
        }
        self.broadcast_json(&msg);
    }

    async fn emit_agent_pointer(&self, mut event: AgentPointerEvent) {
        if self.is_privacy_masked(&event.session_id) {
            return;
        }
        if self
            .takeover_manager
            .is_takeover_non_idle(&event.session_id)
        {
            return;
        }
        if let Ok(summary) = self.controller.get_session(&event.session_id).await {
            if matches!(
                summary.state,
                SessionState::HumanControl
                    | SessionState::Paused
                    | SessionState::KeeperFill
                    | SessionState::Closed
            ) {
                return;
            }
        }
        // Always enforce canonical `tabId: "tab_main"` so Fishtank renders cleanly without tab chrome.
        event.tab_id = AGENT_POINTER_TAB_ID.to_string();

        let Ok(mut obj) = serde_json::to_value(&event) else {
            return;
        };
        obj["type"] = Value::String("agent.pointer".to_string());
        let Ok(serialized) = serde_json::to_string(&obj) else {
            return;
        };

        let clients: Vec<Arc<ClientHandle>> = {
            let guard = self.clients.read().unwrap_or_else(|e| e.into_inner());
            guard.values().cloned().collect()
        };
        for client in clients {
            let subscribed = {
                let st = client.state.lock().unwrap_or_else(|e| e.into_inner());
                st.authenticated
                    && st
                        .subscriptions
                        .get(&event.session_id)
                        .copied()
                        .unwrap_or(StreamTier::None)
                        != StreamTier::None
            };
            if subscribed {
                client.send_text_raw(serialized.clone());
            }
        }
    }

    async fn emit_session_updated(&self, summary: SessionSummary) {
        self.broadcast_session_updated(&summary);
    }

    async fn emit_session_closed(&self, session_id: &str, reason: Option<&str>) {
        self.broadcast_session_closed(session_id, reason);
    }

    async fn emit_activity(&self, event: ActivityEvent) {
        self.broadcast_activity(&event);
    }
}

fn max_stream_tier(a: StreamTier, b: StreamTier) -> StreamTier {
    let rank = |t: StreamTier| match t {
        StreamTier::None => 0,
        StreamTier::Thumb => 1,
        StreamTier::Watch => 2,
        StreamTier::Takeover => 3,
    };
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

fn now_ms_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

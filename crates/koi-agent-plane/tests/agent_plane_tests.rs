//! Comprehensive integration tests for `koi-agent-plane`.

use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use image::{ImageFormat, Rgb, RgbImage};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::broadcast;

use koi_agent_plane::{
    AgentPlaneConfig, AgentPlaneServer, AgentPlaneState, AgentTokenStore, IssueAgentTokenOptions,
    KEEPER_REDACTED_VALUE, TOOL_NAMES,
};
use koi_core::{
    ActivityEvent, AgentTokenScope, AttachPhoneRequest, BackendKind, BoundingBox,
    ConsumerPairStatus, CreateSessionRequest, FillSecretRequest, FillSecretResult, FocusTarget,
    FrameData, FrameSource, GlobalAction, HumanResolution, ImeStatus, KoiError, KoiResult,
    NavigateAction, NeedsHumanReason, OriginMapper, PhoneStatusDetail, PortalClient, PortalHealth,
    Redactor, RemoteInput, SecretField, SessionController, SessionState, SessionSummary, UiNode,
    UiTree, Viewport, ViewportScaler,
};

// ---------------------------------------------------------------------------
// Test Doubles (MockPortal, MockFrameSource, MockController)
// ---------------------------------------------------------------------------

struct MockPortal {
    trees: RwLock<Vec<KoiResult<UiTree>>>,
    tree_calls: AtomicUsize,
    launched_packages: RwLock<Vec<String>>,
    opened_urls: RwLock<Vec<String>>,
    taps: RwLock<Vec<(i32, i32)>>,
    keys: RwLock<Vec<String>>,
    typed: RwLock<Vec<(String, bool)>>,
}

impl MockPortal {
    fn with_tree(tree: UiTree) -> Self {
        Self {
            trees: RwLock::new(vec![Ok(tree)]),
            tree_calls: AtomicUsize::new(0),
            launched_packages: RwLock::new(Vec::new()),
            opened_urls: RwLock::new(Vec::new()),
            taps: RwLock::new(Vec::new()),
            keys: RwLock::new(Vec::new()),
            typed: RwLock::new(Vec::new()),
        }
    }

    fn with_tree_sequence(seq: Vec<KoiResult<UiTree>>) -> Self {
        Self {
            trees: RwLock::new(seq),
            tree_calls: AtomicUsize::new(0),
            launched_packages: RwLock::new(Vec::new()),
            opened_urls: RwLock::new(Vec::new()),
            taps: RwLock::new(Vec::new()),
            keys: RwLock::new(Vec::new()),
            typed: RwLock::new(Vec::new()),
        }
    }
}

#[async_trait]
impl PortalClient for MockPortal {
    async fn health(&self) -> KoiResult<PortalHealth> {
        Ok(PortalHealth {
            ok: true,
            version: Some("0.1.0".to_string()),
            accessibility_ready: true,
            ime_ready: true,
        })
    }

    async fn get_tree(&self) -> KoiResult<UiTree> {
        let idx = self.tree_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.trees.read().unwrap();
        let entry = if idx < guard.len() {
            &guard[idx]
        } else {
            guard.last().expect("at least one mock tree")
        };
        match entry {
            Ok(tree) => Ok(tree.clone()),
            Err(KoiError::PortalError(msg)) => Err(KoiError::PortalError(msg.clone())),
            Err(other) => Err(KoiError::PortalError(other.to_string())),
        }
    }

    async fn tap(&self, x: i32, y: i32) -> KoiResult<()> {
        self.taps.write().unwrap().push((x, y));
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

    async fn touch(&self, _action: koi_core::TouchAction, _x: i32, _y: i32) -> KoiResult<()> {
        Ok(())
    }

    async fn global_action(&self, action: GlobalAction) -> KoiResult<()> {
        self.keys.write().unwrap().push(format!("{action:?}"));
        Ok(())
    }

    async fn key_event(&self, key: &str) -> KoiResult<()> {
        self.keys.write().unwrap().push(key.to_string());
        Ok(())
    }

    async fn focus_node(&self, _target: FocusTarget) -> KoiResult<()> {
        Ok(())
    }

    async fn app_launch(&self, package: &str) -> KoiResult<()> {
        self.launched_packages
            .write()
            .unwrap()
            .push(package.to_string());
        Ok(())
    }

    async fn open_url(&self, url: &str) -> KoiResult<()> {
        self.opened_urls.write().unwrap().push(url.to_string());
        Ok(())
    }

    async fn media_scan(&self, _remote_path: &str) -> KoiResult<()> {
        Ok(())
    }

    async fn ime_status(&self) -> KoiResult<ImeStatus> {
        Ok(ImeStatus {
            input_connection_ready: true,
            editor_package: Some("com.example.app".to_string()),
            ime_active: true,
        })
    }

    async fn ime_commit_text(&self, text: &str, clear: bool) -> KoiResult<()> {
        self.typed.write().unwrap().push((text.to_string(), clear));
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

struct MockFrameSource {
    frame: FrameData,
    tx: broadcast::Sender<FrameData>,
}

impl MockFrameSource {
    fn white(w: u32, h: u32) -> Self {
        let img = RgbImage::from_pixel(w, h, Rgb([250, 250, 250]));
        let mut buf = Vec::new();
        img.write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
            .unwrap();
        let (tx, _) = broadcast::channel(4);
        Self {
            frame: FrameData {
                jpeg: Bytes::from(buf),
                width: w,
                height: h,
                timestamp_ms: 1234.0,
            },
            tx,
        }
    }
}

#[async_trait]
impl FrameSource for MockFrameSource {
    fn subscribe(&self) -> broadcast::Receiver<FrameData> {
        self.tx.subscribe()
    }

    async fn latest_frame(&self) -> Option<FrameData> {
        Some(self.frame.clone())
    }

    async fn capture_now(&self) -> KoiResult<FrameData> {
        Ok(self.frame.clone())
    }

    async fn dimensions(&self) -> (u32, u32) {
        (self.frame.width, self.frame.height)
    }

    async fn set_target_fps(&self, _fps: u32) -> KoiResult<()> {
        Ok(())
    }

    async fn stop(&self) -> KoiResult<()> {
        Ok(())
    }
}

struct MockController {
    sessions: RwLock<HashMap<String, SessionSummary>>,
    portals: RwLock<HashMap<String, Arc<MockPortal>>>,
    frames: RwLock<HashMap<String, Arc<MockFrameSource>>>,
    leaking_error_session: RwLock<Option<String>>,
    fill_secret_calls: AtomicUsize,
}

impl MockController {
    fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            portals: RwLock::new(HashMap::new()),
            frames: RwLock::new(HashMap::new()),
            leaking_error_session: RwLock::new(None),
            fill_secret_calls: AtomicUsize::new(0),
        }
    }

    fn insert_session(
        &self,
        summary: SessionSummary,
        portal: Arc<MockPortal>,
        frame: Arc<MockFrameSource>,
    ) {
        let id = summary.session_id.clone();
        self.sessions.write().unwrap().insert(id.clone(), summary);
        self.portals.write().unwrap().insert(id.clone(), portal);
        self.frames.write().unwrap().insert(id, frame);
    }

    fn set_state(&self, session_id: &str, state: SessionState) {
        if let Some(s) = self.sessions.write().unwrap().get_mut(session_id) {
            s.state = state;
        }
    }
}

#[async_trait]
impl SessionController for MockController {
    async fn list_sessions(
        &self,
        include_closed: bool,
        include_owner_only: bool,
    ) -> KoiResult<Vec<SessionSummary>> {
        let guard = self.sessions.read().unwrap();
        Ok(guard
            .values()
            .filter(|s| include_closed || s.state != SessionState::Closed)
            .filter(|s| include_owner_only || !s.owner_only)
            .cloned()
            .collect())
    }

    async fn get_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
        self.sessions
            .read()
            .unwrap()
            .get(session_id)
            .cloned()
            .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))
    }

    async fn get_status(&self, session_id: &str) -> KoiResult<PhoneStatusDetail> {
        if self.leaking_error_session.read().unwrap().as_deref() == Some(session_id) {
            return Err(KoiError::InternalError(format!(
                "upstream failed with kpref_{} and ftk_{}",
                "ab".repeat(32),
                "cd".repeat(32)
            )));
        }
        let summary = self.get_session(session_id).await?;
        Ok(PhoneStatusDetail {
            summary,
            foreground_package: Some("com.zhiliaoapp.musically".to_string()),
            mapped_origin: Some("https://www.tiktok.com".to_string()),
            adb_serial: Some("127.0.0.1:5555".to_string()),
            backend: Some(BackendKind::Redroid),
            native_viewport: Some(Viewport {
                width: 720,
                height: 1280,
            }),
            stream_viewport: Some(Viewport {
                width: 720,
                height: 1280,
            }),
            keeper_status: ConsumerPairStatus::unpaired(Some("koi".to_string()), None),
        })
    }

    async fn create_session(&self, req: CreateSessionRequest) -> KoiResult<SessionSummary> {
        let id = koi_core::generate_session_id();
        let summary = SessionSummary::new_phone(
            id.clone(),
            req.label,
            req.owner_only,
            Some(Viewport {
                width: req.width.unwrap_or(720),
                height: req.height.unwrap_or(1280),
            }),
        );
        self.insert_session(
            summary.clone(),
            Arc::new(MockPortal::with_tree(sample_login_tree())),
            Arc::new(MockFrameSource::white(360, 640)),
        );
        Ok(summary)
    }

    async fn start_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
        self.get_session(session_id).await
    }

    async fn stop_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
        let mut guard = self.sessions.write().unwrap();
        let s = guard
            .get_mut(session_id)
            .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
        s.state = SessionState::Closed;
        Ok(s.clone())
    }

    async fn close_session(&self, session_id: &str, _reason: Option<&str>) -> KoiResult<()> {
        let _ = self.stop_session(session_id).await?;
        Ok(())
    }

    async fn attach_phone(&self, req: AttachPhoneRequest) -> KoiResult<SessionSummary> {
        let id = koi_core::generate_session_id();
        let summary = SessionSummary::new_phone(
            id,
            req.label.or(Some(req.serial)),
            req.owner_only,
            Some(Viewport {
                width: 720,
                height: 1280,
            }),
        );
        self.insert_session(
            summary.clone(),
            Arc::new(MockPortal::with_tree(sample_login_tree())),
            Arc::new(MockFrameSource::white(360, 640)),
        );
        Ok(summary)
    }

    async fn pause_session(
        &self,
        session_id: &str,
        _reason: Option<&str>,
    ) -> KoiResult<SessionSummary> {
        self.set_state(session_id, SessionState::Paused);
        self.get_session(session_id).await
    }

    async fn resume_session(&self, session_id: &str) -> KoiResult<SessionSummary> {
        self.set_state(session_id, SessionState::Idle);
        self.get_session(session_id).await
    }

    async fn navigate(
        &self,
        session_id: &str,
        _action: NavigateAction,
    ) -> KoiResult<SessionSummary> {
        self.get_session(session_id).await
    }

    async fn enter_human_control(&self, session_id: &str) -> KoiResult<(SessionSummary, Viewport)> {
        let s = self.get_session(session_id).await?;
        Ok((
            s,
            Viewport {
                width: 720,
                height: 1280,
            },
        ))
    }

    async fn release_human_control(
        &self,
        session_id: &str,
        _human_note: Option<String>,
        _pause: bool,
    ) -> KoiResult<SessionSummary> {
        self.get_session(session_id).await
    }

    async fn dispatch_remote_input(&self, _session_id: &str, _input: RemoteInput) -> KoiResult<()> {
        Ok(())
    }

    async fn request_human(
        &self,
        session_id: &str,
        _reason: NeedsHumanReason,
        _message: String,
        _timeout_ms: u64,
    ) -> KoiResult<HumanResolution> {
        let mut guard = self.sessions.write().unwrap();
        let s = guard
            .get_mut(session_id)
            .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
        s.aria_epoch += 1;
        s.control_epoch += 1;
        Ok(HumanResolution {
            resolved: true,
            human_note: Some("Solved captcha and handed back".to_string()),
            state: SessionState::Idle,
            ui_epoch: s.aria_epoch,
            control_epoch: s.control_epoch,
        })
    }

    async fn get_portal(&self, session_id: &str) -> KoiResult<Arc<dyn PortalClient>> {
        self.portals
            .read()
            .unwrap()
            .get(session_id)
            .cloned()
            .map(|p| p as Arc<dyn PortalClient>)
            .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))
    }

    async fn get_frame_source(&self, session_id: &str) -> KoiResult<Arc<dyn FrameSource>> {
        self.frames
            .read()
            .unwrap()
            .get(session_id)
            .cloned()
            .map(|f| f as Arc<dyn FrameSource>)
            .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))
    }

    async fn get_viewport_scaler(&self, _session_id: &str) -> KoiResult<ViewportScaler> {
        ViewportScaler::from_native(720, 1280)
    }

    async fn get_adb_serial(&self, _session_id: &str) -> KoiResult<String> {
        Ok("127.0.0.1:5555".to_string())
    }

    async fn fill_secret(&self, req: FillSecretRequest) -> KoiResult<FillSecretResult> {
        self.fill_secret_calls.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.sessions.write().unwrap();
        let s = guard
            .get_mut(&req.session_id)
            .ok_or_else(|| KoiError::SessionNotFound(req.session_id.clone()))?;
        s.secret_tainted = true;
        s.aria_epoch += 1;
        Ok(FillSecretResult {
            session_id: req.session_id,
            origin: "https://www.tiktok.com".to_string(),
            field: SecretField::Password,
            ui_epoch: s.aria_epoch,
            secret_tainted: true,
        })
    }

    async fn push_media(&self, _session_id: &str, local_path: &Path) -> KoiResult<String> {
        let name = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("clip.mp4");
        Ok(format!("/sdcard/DCIM/Koi/{name}"))
    }

    async fn bump_ui_epoch(&self, session_id: &str) -> KoiResult<u64> {
        let mut guard = self.sessions.write().unwrap();
        let s = guard
            .get_mut(session_id)
            .ok_or_else(|| KoiError::SessionNotFound(session_id.to_string()))?;
        s.aria_epoch += 1;
        Ok(s.aria_epoch)
    }

    async fn recent_activity(
        &self,
        _session_id: Option<&str>,
        _limit: usize,
    ) -> KoiResult<Vec<ActivityEvent>> {
        Ok(Vec::new())
    }

    async fn active_session_count(&self) -> usize {
        self.sessions
            .read()
            .unwrap()
            .values()
            .filter(|s| s.state != SessionState::Closed)
            .count()
    }
}

fn sample_login_tree() -> UiTree {
    UiTree {
        package_name: Some("com.zhiliaoapp.musically".to_string()),
        activity_name: Some(".LoginActivity".to_string()),
        screen_width: 720,
        screen_height: 1280,
        nodes: vec![
            UiNode {
                index: 1,
                class_name: "android.widget.EditText".to_string(),
                package_name: Some("com.zhiliaoapp.musically".to_string()),
                resource_id: Some("com.zhiliaoapp.musically:id/password".to_string()),
                text: "SuperSecretPass!".to_string(),
                content_desc: Some("Password field".to_string()),
                bounds: BoundingBox {
                    x: 80,
                    y: 200,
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
                tainted: true,
                in_web_view: false,
                children: Vec::new(),
            },
            UiNode {
                index: 2,
                class_name: "android.widget.Button".to_string(),
                package_name: Some("com.zhiliaoapp.musically".to_string()),
                resource_id: Some("com.zhiliaoapp.musically:id/login_btn".to_string()),
                text: "Log in".to_string(),
                content_desc: None,
                bounds: BoundingBox {
                    x: 160,
                    y: 400,
                    width: 400,
                    height: 100,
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
        redaction_rects: vec![BoundingBox {
            x: 80,
            y: 200,
            width: 560,
            height: 80,
        }],
        captured_at_ms: 1000,
    }
}

// ---------------------------------------------------------------------------
// Minimal raw HTTP/1.1 client helper for loopback testing
// ---------------------------------------------------------------------------

async fn send_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{}\r\n", addr.port()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    req.push_str("Connection: close\r\n\r\n");

    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await.unwrap();
    }

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap();
    let status_line = head.lines().next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, rest.to_string())
}

async fn spawn_test_server(
    controller: Arc<MockController>,
    token_store: Arc<AgentTokenStore>,
) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let state = Arc::new(AgentPlaneState::new(
        controller,
        token_store,
        Arc::new(OriginMapper::with_defaults()),
        Arc::new(Redactor::new()),
    ));
    let server = AgentPlaneServer::bind(
        AgentPlaneConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            ..Default::default()
        },
        state,
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = server
            .serve_with_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    (addr, tx)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn refuses_non_loopback_bind_address() {
    let controller = Arc::new(MockController::new());
    let token_store = Arc::new(AgentTokenStore::new());
    let state = Arc::new(AgentPlaneState::new(
        controller,
        token_store,
        Arc::new(OriginMapper::with_defaults()),
        Arc::new(Redactor::new()),
    ));

    let err = AgentPlaneServer::bind(
        AgentPlaneConfig {
            host: "0.0.0.0".to_string(),
            port: 17422,
            ..Default::default()
        },
        Arc::clone(&state),
    )
    .await
    .err()
    .expect("0.0.0.0 must be rejected");
    assert_eq!(err.error_code(), "invalid_input");

    let err2 = AgentPlaneServer::bind(
        AgentPlaneConfig {
            host: "192.0.2.10".to_string(),
            port: 17422,
            ..Default::default()
        },
        state,
    )
    .await
    .err()
    .expect("non-loopback IP must be rejected");
    assert_eq!(err2.error_code(), "invalid_input");
}

#[tokio::test]
async fn rejects_cross_plane_owner_token_and_browser_headers_and_hides_owner_only_sessions() {
    let controller = Arc::new(MockController::new());
    let agent_session = SessionSummary::new_phone(
        "phone_1111111111111111".to_string(),
        Some("Agent Phone".to_string()),
        false,
        None,
    );
    let owner_only_session = SessionSummary::new_phone(
        "phone_2222222222222222".to_string(),
        Some("Private Owner Phone".to_string()),
        true,
        None,
    );
    controller.insert_session(
        agent_session,
        Arc::new(MockPortal::with_tree(sample_login_tree())),
        Arc::new(MockFrameSource::white(360, 640)),
    );
    controller.insert_session(
        owner_only_session,
        Arc::new(MockPortal::with_tree(sample_login_tree())),
        Arc::new(MockFrameSource::white(360, 640)),
    );

    let store = Arc::new(AgentTokenStore::new());
    let issued = store
        .issue_token(IssueAgentTokenOptions {
            agent_id: "admin-agent".to_string(),
            is_admin: true,
            ..Default::default()
        })
        .unwrap();

    let (addr, shutdown) = spawn_test_server(controller, store).await;

    // 1. Cross-plane Owner token (`fown_...`) MUST be rejected with 401.
    let owner_token = format!("fown_{}", "a".repeat(64));
    let auth_owner = format!("Bearer {owner_token}");
    let (status, _) = send_http(
        addr,
        "GET",
        "/health",
        &[("Authorization", &auth_owner)],
        None,
    )
    .await;
    assert_eq!(status, 401);

    // 2. Origin / Sec-Fetch-Site / disallowed Host / query token rejected.
    let auth_agent = format!("Bearer {}", issued.token.as_str());
    let (st_origin, _) = send_http(
        addr,
        "GET",
        "/health",
        &[
            ("Authorization", &auth_agent),
            ("Origin", "https://evil.example"),
        ],
        None,
    )
    .await;
    assert_eq!(st_origin, 403);

    let (st_sec, _) = send_http(
        addr,
        "GET",
        "/health",
        &[
            ("Authorization", &auth_agent),
            ("Sec-Fetch-Site", "cross-site"),
        ],
        None,
    )
    .await;
    assert_eq!(st_sec, 403);

    let (st_host, _) = send_http(
        addr,
        "GET",
        "/health",
        &[
            ("Authorization", &auth_agent),
            ("Host", "evil.example:17422"),
        ],
        None,
    )
    .await;
    assert_eq!(st_host, 403);

    let (st_qtok, _) = send_http(
        addr,
        "GET",
        &format!("/health?token={}", issued.token.as_str()),
        &[("Authorization", &auth_agent)],
        None,
    )
    .await;
    assert_eq!(st_qtok, 401);

    // Percent-encoded query key (e.g. %74oken) MUST also be rejected with 401.
    let (st_pct_qtok, _) = send_http(
        addr,
        "GET",
        &format!("/health?%74oken={}", issued.token.as_str()),
        &[("Authorization", &auth_agent)],
        None,
    )
    .await;
    assert_eq!(st_pct_qtok, 401);

    // Missing Host header (HTTP/1.0 request omitting Host) MUST be rejected with 403.
    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let raw_req = format!(
            "GET /health HTTP/1.0\r\nAuthorization: {auth_agent}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(raw_req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        let status: u16 = text
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(status, 403);
    }

    // 3. Valid agent sees only non-ownerOnly session on GET /api/v1/sessions.
    let (st_list, body_list) = send_http(
        addr,
        "GET",
        "/api/v1/sessions",
        &[("Authorization", &auth_agent)],
        None,
    )
    .await;
    assert_eq!(st_list, 200);
    let list_json: Value = serde_json::from_str(&body_list).unwrap();
    let sessions = list_json["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["sessionId"], "phone_1111111111111111");

    // 4. Direct access to ownerOnly session is denied with 403 scope_denied.
    let (st_denied, body_denied) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_status",
        &[("Authorization", &auth_agent)],
        Some(r#"{"sessionId":"phone_2222222222222222"}"#),
    )
    .await;
    assert_eq!(st_denied, 403);
    let denied_json: Value = serde_json::from_str(&body_denied).unwrap();
    assert_eq!(denied_json["error"]["code"], "scope_denied");

    // 5. Owner routes do NOT exist on Agent Plane (404).
    let (st_owner_route, _) = send_http(
        addr,
        "GET",
        "/api/v1/owner/info",
        &[("Authorization", &auth_agent)],
        None,
    )
    .await;
    assert_eq!(st_owner_route, 404);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn mcp_protocol_lifecycle_tools_list_tools_call_and_202_notification() {
    let controller = Arc::new(MockController::new());
    let s = SessionSummary::new_phone(
        "phone_aaaaaaaaaaaaaaaa".to_string(),
        Some("Pixel".to_string()),
        false,
        None,
    );
    controller.insert_session(
        s,
        Arc::new(MockPortal::with_tree(sample_login_tree())),
        Arc::new(MockFrameSource::white(360, 640)),
    );

    let store = Arc::new(AgentTokenStore::new());
    let issued = store
        .issue_token(IssueAgentTokenOptions {
            agent_id: "mcp-client".to_string(),
            scopes: AgentTokenScope {
                allow_keeper_fill: true,
                allow_lan_targets: false,
                allow_file_upload: false,
            },
            is_admin: true,
            ..Default::default()
        })
        .unwrap();
    let auth = format!("Bearer {}", issued.token.as_str());
    let (addr, shutdown) = spawn_test_server(controller, store).await;

    // 1. initialize (2025-03-26)
    let (st, body) = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth)],
        Some(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#),
    )
    .await;
    assert_eq!(st, 200);
    let init: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "koi");
    assert_eq!(init["result"]["serverInfo"]["version"], "0.1.0");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    // 1b. initialize (2024-11-05)
    let (st2, body2) = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth)],
        Some(r#"{"jsonrpc":"2.0","id":"init-old","method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#),
    )
    .await;
    assert_eq!(st2, 200);
    let init2: Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(init2["result"]["protocolVersion"], "2024-11-05");

    // 2. Notification (no `id`) -> 202 Accepted with empty body
    let (st_notif, body_notif) = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth)],
        Some(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
    )
    .await;
    assert_eq!(st_notif, 202);
    assert!(body_notif.is_empty());

    // 3. ping -> {}
    let (st_ping, body_ping) = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth)],
        Some(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#),
    )
    .await;
    assert_eq!(st_ping, 200);
    let ping_json: Value = serde_json::from_str(&body_ping).unwrap();
    assert_eq!(ping_json["result"], json!({}));

    // 4. tools/list -> all 17 tools
    let (st_list, body_list) = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth)],
        Some(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#),
    )
    .await;
    assert_eq!(st_list, 200);
    let list_json: Value = serde_json::from_str(&body_list).unwrap();
    let tools = list_json["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 17);
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, TOOL_NAMES);

    // 5. tools/call phone_snapshot -> verifies [REDACTED:keeper] & mapped origin
    let (st_snap, body_snap) = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth)],
        Some(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"phone_snapshot","arguments":{"sessionId":"phone_aaaaaaaaaaaaaaaa"}}}"#),
    )
    .await;
    assert_eq!(st_snap, 200);
    let snap_rpc: Value = serde_json::from_str(&body_snap).unwrap();
    assert_eq!(snap_rpc["result"]["isError"], false);
    let snap_struct = &snap_rpc["result"]["structuredContent"];
    assert_eq!(snap_struct["origin"], "https://www.tiktok.com");
    let yaml = snap_struct["yaml"].as_str().unwrap();
    assert!(!yaml.contains("SuperSecretPass!"));
    assert!(yaml.contains(KEEPER_REDACTED_VALUE));

    // 6. tools/call phone_screenshot -> returns MCP image content + redacted JPEG
    let (st_shot, body_shot) = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth)],
        Some(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"phone_screenshot","arguments":{"sessionId":"phone_aaaaaaaaaaaaaaaa","annotated":true}}}"#),
    )
    .await;
    assert_eq!(st_shot, 200);
    let shot_rpc: Value = serde_json::from_str(&body_shot).unwrap();
    let content = shot_rpc["result"]["content"].as_array().unwrap();
    assert_eq!(content[0]["type"], "image");
    assert_eq!(content[0]["mimeType"], "image/jpeg");
    let b64 = content[0]["data"].as_str().unwrap();
    let jpeg_bytes = BASE64_STANDARD.decode(b64).unwrap();
    assert!(jpeg_bytes.starts_with(&[0xFF, 0xD8]));
    assert_eq!(shot_rpc["result"]["structuredContent"]["redacted"], true);
    assert_eq!(shot_rpc["result"]["structuredContent"]["annotated"], true);

    // Verify opaque black pixels over password rect (native 80..640, 200..280 -> image 40..320, 100..140)
    let img = image::load_from_memory(&jpeg_bytes).unwrap().to_rgb8();
    let px = img.get_pixel(180, 120);
    assert!(px[0] <= 4 && px[1] <= 4 && px[2] <= 4, "got {px:?}");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn screenshot_fails_closed_on_pre_or_post_tree_error_and_during_keeper_fill() {
    let controller = Arc::new(MockController::new());

    // Session A: pre-capture /v1/tree fails -> MUST fail closed (502 portal_error).
    let s_pre = SessionSummary::new_phone("phone_aaaa000000000001".to_string(), None, false, None);
    controller.insert_session(
        s_pre,
        Arc::new(MockPortal::with_tree_sequence(vec![Err(
            KoiError::PortalError("pre-tree unreachable".to_string()),
        )])),
        Arc::new(MockFrameSource::white(360, 640)),
    );

    // Session B: pre-capture succeeds, post-capture /v1/tree fails -> MUST fail closed (502).
    let s_post = SessionSummary::new_phone("phone_aaaa000000000002".to_string(), None, false, None);
    controller.insert_session(
        s_post,
        Arc::new(MockPortal::with_tree_sequence(vec![
            Ok(sample_login_tree()),
            Err(KoiError::PortalError("post-tree crashed".to_string())),
        ])),
        Arc::new(MockFrameSource::white(360, 640)),
    );

    // Session C: pre-tree has rect #1, post-tree has rect #2 -> BOTH MUST be blackened (union!).
    let mut post_tree = sample_login_tree();
    let totp_rect = BoundingBox {
        x: 80,
        y: 800,
        width: 560,
        height: 100,
    };
    post_tree.redaction_rects = vec![totp_rect];
    post_tree.nodes = vec![];
    let s_union =
        SessionSummary::new_phone("phone_aaaa000000000003".to_string(), None, false, None);
    controller.insert_session(
        s_union,
        Arc::new(MockPortal::with_tree_sequence(vec![
            Ok(sample_login_tree()),
            Ok(post_tree),
        ])),
        Arc::new(MockFrameSource::white(360, 640)),
    );

    // Session D: active keeper_fill -> refused with 409 keeper_fill_active.
    let mut s_fill =
        SessionSummary::new_phone("phone_aaaa000000000004".to_string(), None, false, None);
    s_fill.state = SessionState::KeeperFill;
    controller.insert_session(
        s_fill,
        Arc::new(MockPortal::with_tree(sample_login_tree())),
        Arc::new(MockFrameSource::white(360, 640)),
    );

    let store = Arc::new(AgentTokenStore::new());
    let issued = store
        .issue_token(IssueAgentTokenOptions {
            agent_id: "shot-tester".to_string(),
            is_admin: true,
            ..Default::default()
        })
        .unwrap();
    let auth = format!("Bearer {}", issued.token.as_str());
    let (addr, shutdown) = spawn_test_server(controller, store).await;

    let (st_pre, body_pre) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_screenshot",
        &[("Authorization", &auth)],
        Some(r#"{"sessionId":"phone_aaaa000000000001"}"#),
    )
    .await;
    assert_eq!(st_pre, 502);
    assert!(body_pre.contains("portal_error"));

    let (st_post, body_post) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_screenshot",
        &[("Authorization", &auth)],
        Some(r#"{"sessionId":"phone_aaaa000000000002"}"#),
    )
    .await;
    assert_eq!(st_post, 502);
    assert!(body_post.contains("portal_error"));

    let (st_union, body_union) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_screenshot",
        &[("Authorization", &auth)],
        Some(r#"{"sessionId":"phone_aaaa000000000003"}"#),
    )
    .await;
    assert_eq!(st_union, 200);
    let union_val: Value = serde_json::from_str(&body_union).unwrap();
    assert_eq!(union_val["result"]["redacted"], true);
    assert_eq!(union_val["result"]["redactionCount"], 2);
    let jpeg = BASE64_STANDARD
        .decode(union_val["result"]["dataBase64"].as_str().unwrap())
        .unwrap();
    let img = image::load_from_memory(&jpeg).unwrap().to_rgb8();
    // Pre-tree password rect center (180, 120) is black
    let px1 = img.get_pixel(180, 120);
    assert!(px1[0] <= 4 && px1[1] <= 4 && px1[2] <= 4);
    // Post-tree TOTP rect center (native y=800..900 -> image y=400..450) is also black
    let px2 = img.get_pixel(180, 425);
    assert!(px2[0] <= 4 && px2[1] <= 4 && px2[2] <= 4);

    let (st_fill, body_fill) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_screenshot",
        &[("Authorization", &auth)],
        Some(r#"{"sessionId":"phone_aaaa000000000004"}"#),
    )
    .await;
    assert_eq!(st_fill, 409);
    assert!(body_fill.contains("keeper_fill_active"));

    let _ = shutdown.send(());
}

#[tokio::test]
async fn enforces_scopes_stale_ref_and_redacts_errors() {
    let controller = Arc::new(MockController::new());
    let sid = "phone_bbbbbbbbbbbbbbbb";
    controller.insert_session(
        SessionSummary::new_phone(
            sid.to_string(),
            Some("Scope Phone".to_string()),
            false,
            None,
        ),
        Arc::new(MockPortal::with_tree(sample_login_tree())),
        Arc::new(MockFrameSource::white(360, 640)),
    );

    let store = Arc::new(AgentTokenStore::new());
    let restricted = store
        .issue_token(IssueAgentTokenOptions {
            agent_id: "restricted".to_string(),
            scopes: AgentTokenScope {
                allow_keeper_fill: false,
                allow_lan_targets: false,
                allow_file_upload: false,
            },
            is_admin: true,
            ..Default::default()
        })
        .unwrap();
    let privileged = store
        .issue_token(IssueAgentTokenOptions {
            agent_id: "privileged".to_string(),
            scopes: AgentTokenScope {
                allow_keeper_fill: true,
                allow_lan_targets: true,
                allow_file_upload: true,
            },
            is_admin: true,
            ..Default::default()
        })
        .unwrap();

    let (addr, shutdown) = spawn_test_server(Arc::clone(&controller), store).await;
    let auth_r = format!("Bearer {}", restricted.token.as_str());
    let auth_p = format!("Bearer {}", privileged.token.as_str());
    let valid_kpref = format!("kpref_{}", "12".repeat(32));

    // 1. allow_keeper_fill denied for restricted; privileged fails closed with 409 stale_ref
    //    before phone_snapshot, and succeeds after phone_snapshot populates the ref cache.
    let fill_body = json!({
        "sessionId": sid,
        "ref": "@e1",
        "secretRef": valid_kpref,
        "clear": true
    })
    .to_string();
    let (st_r_fill, _) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_fill_secret",
        &[("Authorization", &auth_r)],
        Some(&fill_body),
    )
    .await;
    assert_eq!(st_r_fill, 403);

    // Without a snapshot, phone_fill_secret MUST fail closed with 409 stale_ref and NEVER invoke controller.fill_secret!
    let (st_p_stale_fill, body_p_stale_fill) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_fill_secret",
        &[("Authorization", &auth_p)],
        Some(&fill_body),
    )
    .await;
    assert_eq!(st_p_stale_fill, 409);
    assert!(body_p_stale_fill.contains("stale_ref"));
    assert_eq!(controller.fill_secret_calls.load(Ordering::SeqCst), 0);

    // Take a fresh snapshot first so @e1 is cached at current uiEpoch.
    let (st_pre_snap, body_pre_snap) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_snapshot",
        &[("Authorization", &auth_p)],
        Some(&json!({ "sessionId": sid }).to_string()),
    )
    .await;
    assert_eq!(st_pre_snap, 200);
    let pre_snap_val: Value = serde_json::from_str(&body_pre_snap).unwrap();
    let pre_epoch = pre_snap_val["result"]["uiEpoch"].as_u64().unwrap();

    // Stale submitRef MUST also fail closed with 409 stale_ref without calling controller.fill_secret.
    let (st_bad_submit, body_bad_submit) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_fill_secret",
        &[("Authorization", &auth_p)],
        Some(
            &json!({
                "sessionId": sid,
                "ref": "@e1",
                "secretRef": valid_kpref,
                "submitRef": "@e99",
                "epoch": pre_epoch
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st_bad_submit, 409);
    assert!(body_bad_submit.contains("stale_ref"));
    assert_eq!(controller.fill_secret_calls.load(Ordering::SeqCst), 0);

    let (st_p_fill, body_p_fill) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_fill_secret",
        &[("Authorization", &auth_p)],
        Some(&fill_body),
    )
    .await;
    assert_eq!(st_p_fill, 200);
    let fill_json: Value = serde_json::from_str(&body_p_fill).unwrap();
    assert_eq!(fill_json["result"]["secretTainted"], true);
    assert_eq!(controller.fill_secret_calls.load(Ordering::SeqCst), 1);

    // 2. allow_file_upload denied for restricted, allowed for privileged.
    let push_body = json!({
        "sessionId": sid,
        "localPath": "/tmp/demo.mp4"
    })
    .to_string();
    let (st_r_push, _) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_push_media",
        &[("Authorization", &auth_r)],
        Some(&push_body),
    )
    .await;
    assert_eq!(st_r_push, 403);

    let (st_p_push, _) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_push_media",
        &[("Authorization", &auth_p)],
        Some(&push_body),
    )
    .await;
    assert_eq!(st_p_push, 200);

    // 3. allow_lan_targets denied on loopback/LAN URL for restricted, allowed for privileged.
    let lan_body = json!({
        "sessionId": sid,
        "target": "http://127.0.0.1:8080/internal"
    })
    .to_string();
    let (st_r_lan, _) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_app_launch",
        &[("Authorization", &auth_r)],
        Some(&lan_body),
    )
    .await;
    assert_eq!(st_r_lan, 403);

    let (st_p_lan, _) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_app_launch",
        &[("Authorization", &auth_p)],
        Some(&lan_body),
    )
    .await;
    assert_eq!(st_p_lan, 200);

    // Public HTTPS URL and package launch succeed even for restricted token.
    let pub_body = json!({
        "sessionId": sid,
        "target": "https://example.com/landing"
    })
    .to_string();
    let (st_r_pub, _) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_app_launch",
        &[("Authorization", &auth_r)],
        Some(&pub_body),
    )
    .await;
    assert_eq!(st_r_pub, 200);

    // 4. Snapshot then stale epoch rejection on phone_tap.
    let (st_snap, body_snap) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_snapshot",
        &[("Authorization", &auth_p)],
        Some(&json!({ "sessionId": sid }).to_string()),
    )
    .await;
    assert_eq!(st_snap, 200);
    let snap_val: Value = serde_json::from_str(&body_snap).unwrap();
    let epoch = snap_val["result"]["uiEpoch"].as_u64().unwrap();

    let (st_stale, body_stale) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_tap",
        &[("Authorization", &auth_p)],
        Some(&json!({ "sessionId": sid, "ref": "@e2", "epoch": epoch + 99 }).to_string()),
    )
    .await;
    assert_eq!(st_stale, 409);
    assert!(body_stale.contains("stale_ref"));

    let (st_tap, _) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_tap",
        &[("Authorization", &auth_p)],
        Some(&json!({ "sessionId": sid, "ref": "@e2", "epoch": epoch }).to_string()),
    )
    .await;
    assert_eq!(st_tap, 200);

    // 5. phone_ask_human returns owner resolution & humanNote.
    let (st_human, body_human) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_ask_human",
        &[("Authorization", &auth_p)],
        Some(
            &json!({ "sessionId": sid, "reason": "captcha", "message": "Solve puzzle" })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(st_human, 200);
    let human_val: Value = serde_json::from_str(&body_human).unwrap();
    assert_eq!(human_val["result"]["resolved"], true);
    assert_eq!(
        human_val["result"]["humanNote"],
        "Solved captcha and handed back"
    );

    // 6. Error redaction scrubs any kpref_ / ftk_ tokens from HTTP error responses.
    *controller.leaking_error_session.write().unwrap() = Some(sid.to_string());
    let (st_err, body_err) = send_http(
        addr,
        "POST",
        "/api/v1/tools/phone_status",
        &[("Authorization", &auth_p)],
        Some(&json!({ "sessionId": sid }).to_string()),
    )
    .await;
    assert_eq!(st_err, 500);
    assert!(!body_err.contains("kpref_"));
    assert!(!body_err.contains("ftk_"));
    assert!(body_err.contains("[REDACTED]"));

    let _ = shutdown.send(());
}

//! Full workspace integration tests booting real TLS 1.3 OwnerPlaneServer + loopback
//! AgentPlaneServer wired to `RuntimeSessionController` and synchronized token stores.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use koi_core::{
    KoiConfig, NeedsHumanReason, SessionController, OWNER_PROTOCOL_HEADER, OWNER_WS_SUBPROTOCOL,
};
use koi_owner_plane::ring_crypto_provider;
use koi_runtime::{KoiRuntime, RuntimeStartOptions};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

/// Pinned SHA-256 TLS 1.3 leaf verifier (mirroring Fishtank / `koi owner` pinning).
#[derive(Debug)]
struct PinnedSha256Verifier {
    expected_sha256: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedSha256Verifier {
    fn from_hex(hex_fp: &str) -> Self {
        let raw = hex::decode(hex_fp).expect("valid 64-hex sha256");
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Self {
            expected_sha256: arr,
            provider: Arc::new(ring_crypto_provider()),
        }
    }
}

impl ServerCertVerifier for PinnedSha256Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = Sha256::digest(end_entity.as_ref());
        if digest.as_slice() == self.expected_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("leaf SHA-256 pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_pinned_tls13_client(cert_sha256: &str) -> TlsConnector {
    let provider = Arc::new(ring_crypto_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client config")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedSha256Verifier::from_hex(cert_sha256)))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

async fn owner_https_request(
    addr: SocketAddr,
    cert_sha256: &str,
    method: Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let connector = build_pinned_tls13_client(cert_sha256);
    let tcp = TcpStream::connect(addr).await.expect("connect owner TCP");
    let sni = ServerName::try_from("localhost").unwrap().to_owned();
    let tls = connector
        .connect(sni, tcp)
        .await
        .expect("TLS 1.3 handshake");

    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3),
        "Owner Plane must negotiate TLS 1.3"
    );

    let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
        .await
        .expect("HTTP/1.1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
        .header(OWNER_PROTOCOL_HEADER, "1")
        .header(http::header::AUTHORIZATION, format!("Bearer {token}"));

    let payload = if let Some(val) = body {
        builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        Bytes::from(serde_json::to_vec(&val).unwrap())
    } else {
        Bytes::new()
    };

    let req = builder.body(Full::new(payload)).unwrap();
    let resp = sender.send_request(req).await.expect("send owner request");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

async fn agent_http_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let tcp = TcpStream::connect(addr).await.expect("connect agent TCP");
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
        .await
        .expect("agent HTTP/1.1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, format!("127.0.0.1:{}", addr.port()))
        .header(http::header::AUTHORIZATION, format!("Bearer {token}"));

    let payload = if let Some(val) = body {
        builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        Bytes::from(serde_json::to_vec(&val).unwrap())
    } else {
        Bytes::new()
    };

    let req = builder.body(Full::new(payload)).unwrap();
    let resp = sender.send_request(req).await.expect("send agent request");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

async fn start_test_runtime() -> (tempfile::TempDir, KoiRuntime) {
    let dir = tempfile::tempdir().expect("temp data_dir");
    let cfg = KoiConfig {
        data_dir: Some(dir.path().to_path_buf()),
        owner_port: 0,
        agent_port: 0,
        keeper_auto_pair: false,
        ..Default::default()
    };

    let runtime = KoiRuntime::start(
        cfg,
        RuntimeStartOptions {
            allow_ephemeral_ports: true,
            skip_keeper_auto_pair: true,
        },
    )
    .await
    .expect("start KoiRuntime");
    (dir, runtime)
}

#[tokio::test]
async fn owner_info_ws_welcome_and_pairing_snippet_conform_to_fish_v12() {
    let (_dir, runtime) = start_test_runtime().await;
    let owner_addr = runtime.owner_addr();
    let cert_sha = runtime.cert_sha256().to_string();
    let owner_tok = runtime.owner_token().to_string();

    // Verify runtime.json & pairing snippet NEVER contain raw tokens.
    let snippet_val: Value = serde_json::from_str(runtime.pairing_snippet()).unwrap();
    assert!(!runtime.pairing_snippet().contains(&owner_tok));
    assert!(!runtime.pairing_snippet().contains(runtime.agent_token()));
    assert_eq!(snippet_val["tls"]["mode"], "pinned_sha256");
    assert_eq!(snippet_val["tls"]["leafSha256"], cert_sha);
    assert_eq!(snippet_val["auth"]["mode"], "token_file");
    assert!(snippet_val["url"].as_str().unwrap().starts_with("https://"));
    assert!(!snippet_val["url"].as_str().unwrap().ends_with('/'));

    let rt_json_raw = std::fs::read_to_string(runtime.data_dir().join("runtime.json")).unwrap();
    let rt_json: Value = serde_json::from_str(&rt_json_raw).unwrap();
    assert_eq!(rt_json["nodeId"], runtime.node_id());
    assert_eq!(rt_json["certSha256"], cert_sha);
    assert!(rt_json["pid"].as_u64().unwrap() > 0);

    // 1. Owner TLS 1.3 GET /api/v1/owner/info (all 15 OwnerNodeInfo fields).
    let (status, info) = owner_https_request(
        owner_addr,
        &cert_sha,
        Method::GET,
        "/api/v1/owner/info",
        &owner_tok,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let obj = info.as_object().expect("OwnerNodeInfo JSON object");
    for required_field in [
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
    ] {
        assert!(
            obj.contains_key(required_field),
            "missing required OwnerNodeInfo field '{required_field}'"
        );
    }
    assert_eq!(info["fishVersion"], "0.1.0-koi");
    assert_eq!(info["protocolMajor"], 1);
    assert_eq!(info["protocolMinor"], 2);
    let caps: Vec<&str> = info["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(caps.contains(&"stream.binary.v1"));
    assert!(caps.contains(&"stream.tiers.v1"));
    assert!(caps.contains(&"takeover.lease.v1"));
    assert!(caps.contains(&"pointer.v1"));
    assert!(!caps.contains(&"tabs.v1"), "Koi MUST omit tabs.v1");
    assert_eq!(info["adblock"]["enabled"], false);
    assert_eq!(info["adblock"]["status"], "disabled");

    // 2. Owner WSS /ws/v1/owner (`fish-owner.v1` subprotocol) hello -> welcome check.
    let connector = build_pinned_tls13_client(&cert_sha);
    let tcp = TcpStream::connect(owner_addr).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap().to_owned();
    let tls = connector.connect(sni, tcp).await.unwrap();

    let ws_url = format!("wss://127.0.0.1:{}/ws/v1/owner", owner_addr.port());
    let mut ws_req = ws_url.into_client_request().unwrap();
    ws_req.headers_mut().insert(
        "sec-websocket-protocol",
        OWNER_WS_SUBPROTOCOL.parse().unwrap(),
    );
    ws_req.headers_mut().insert(
        http::header::AUTHORIZATION,
        format!("Bearer {owner_tok}").parse().unwrap(),
    );

    let (mut ws, upgrade_resp) = tokio_tungstenite::client_async(ws_req, tls)
        .await
        .expect("WSS handshake");
    assert_eq!(
        upgrade_resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some(OWNER_WS_SUBPROTOCOL)
    );

    ws.send(Message::Text(
        json!({
            "type": "hello",
            "clientId": "fishtank-test-client-01",
            "clientName": "integration-test-fishtank",
            "clientVersion": "0.4.2",
            "protocolMajor": 1,
            "protocolMinor": 2,
            "capabilities": ["stream.binary.v1", "takeover.lease.v1", "pointer.v1"]
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();

    let welcome_msg = ws.next().await.unwrap().unwrap();
    let welcome: Value = match welcome_msg {
        Message::Text(txt) => serde_json::from_str(&txt).unwrap(),
        other => panic!("expected text welcome frame, got {other:?}"),
    };
    assert_eq!(welcome["type"], "welcome");
    assert_eq!(welcome["protocolMajor"], 1);
    assert_eq!(welcome["protocolMinor"], 2);
    assert_eq!(welcome["nodeInfo"]["fishVersion"], "0.1.0-koi");
    assert!(welcome["sessions"].is_array());
    assert!(welcome["pendingTls"].is_array());
    assert!(welcome["tlsPins"].is_array());
    assert!(welcome["recentActivity"].is_array());
    let welcome_caps: Vec<&str> = welcome["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(welcome_caps.contains(&"pointer.v1"));
    assert!(!welcome_caps.contains(&"tabs.v1"));

    let _ = ws.close(None).await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn agent_plane_mcp_catalog_and_strict_cross_plane_token_isolation() {
    let (_dir, runtime) = start_test_runtime().await;
    let owner_addr = runtime.owner_addr();
    let agent_addr = runtime.agent_addr();
    let cert_sha = runtime.cert_sha256().to_string();
    let owner_tok = runtime.owner_token().to_string();
    let agent_tok = runtime.agent_token().to_string();

    // 1. Cross-plane rejection: `fown_` on Agent Plane -> 401; `ftk_` on Owner Plane -> 401.
    let (st_fown_on_agent, _) =
        agent_http_request(agent_addr, Method::GET, "/health", &owner_tok, None).await;
    assert_eq!(st_fown_on_agent, StatusCode::UNAUTHORIZED);

    let (st_ftk_on_owner, _) = owner_https_request(
        owner_addr,
        &cert_sha,
        Method::GET,
        "/api/v1/owner/info",
        &agent_tok,
        None,
    )
    .await;
    assert_eq!(st_ftk_on_owner, StatusCode::UNAUTHORIZED);

    // 2. Agent Plane POST /mcp: initialize -> 200.
    let (st_init, init_resp) = agent_http_request(
        agent_addr,
        Method::POST,
        "/mcp",
        &agent_tok,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0.0" }
            }
        })),
    )
    .await;
    assert_eq!(st_init, StatusCode::OK);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "koi");

    // 3. Agent Plane POST /mcp: notification -> 202 Accepted with empty body.
    let (st_notif, notif_body) = agent_http_request(
        agent_addr,
        Method::POST,
        "/mcp",
        &agent_tok,
        Some(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })),
    )
    .await;
    assert_eq!(st_notif, StatusCode::ACCEPTED);
    assert!(notif_body.is_null());

    // 4. Agent Plane POST /mcp: tools/list returns all 17 Koi tools.
    let (st_list, tools_resp) = agent_http_request(
        agent_addr,
        Method::POST,
        "/mcp",
        &agent_tok,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        })),
    )
    .await;
    assert_eq!(st_list, StatusCode::OK);
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 17);

    // 5. Agent Plane POST /mcp: tools/call phone_list returns empty list cleanly.
    let (st_call, call_resp) = agent_http_request(
        agent_addr,
        Method::POST,
        "/mcp",
        &agent_tok,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "phone_list",
                "arguments": {}
            }
        })),
    )
    .await;
    assert_eq!(st_call, StatusCode::OK);
    assert_eq!(call_resp["result"]["isError"], false);

    runtime.shutdown().await;
}

#[tokio::test]
async fn owner_only_isolation_live_token_sync_and_ask_human_wake() {
    let (_dir, runtime) = start_test_runtime().await;
    let owner_addr = runtime.owner_addr();
    let agent_addr = runtime.agent_addr();
    let cert_sha = runtime.cert_sha256().to_string();
    let owner_tok = runtime.owner_token().to_string();
    let agent_tok = runtime.agent_token().to_string();

    // 1. Owner creates an `ownerOnly: true` session -> invisible on Agent Plane!
    let (st_create_priv, priv_body) = owner_https_request(
        owner_addr,
        &cert_sha,
        Method::POST,
        "/api/v1/owner/sessions",
        &owner_tok,
        Some(json!({
            "label": "Private Phone",
            "ownerOnly": true
        })),
    )
    .await;
    assert_eq!(st_create_priv, StatusCode::CREATED);
    let priv_sid = priv_body["session"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(priv_body["session"]["ownerOnly"], true);
    assert!(priv_body["session"].get("tabs").is_none());
    assert!(priv_body["session"].get("activeTabId").is_none());

    // Owner sees it in GET /api/v1/owner/sessions.
    let (st_owner_list, owner_sessions) = owner_https_request(
        owner_addr,
        &cert_sha,
        Method::GET,
        "/api/v1/owner/sessions",
        &owner_tok,
        None,
    )
    .await;
    assert_eq!(st_owner_list, StatusCode::OK);
    assert_eq!(owner_sessions["sessions"].as_array().unwrap().len(), 1);

    // Agent Plane does NOT see `ownerOnly` session in GET /api/v1/sessions or phone_status!
    let (st_agent_list, agent_sessions) = agent_http_request(
        agent_addr,
        Method::GET,
        "/api/v1/sessions",
        &agent_tok,
        None,
    )
    .await;
    assert_eq!(st_agent_list, StatusCode::OK);
    assert_eq!(agent_sessions["sessions"].as_array().unwrap().len(), 0);

    let (st_agent_status, err_body) = agent_http_request(
        agent_addr,
        Method::POST,
        "/api/v1/tools/phone_status",
        &agent_tok,
        Some(json!({ "sessionId": priv_sid })),
    )
    .await;
    assert_eq!(st_agent_status, StatusCode::FORBIDDEN);
    assert_eq!(err_body["error"]["code"], "scope_denied");

    // 2. Owner issues a fresh `ftk_` agent token -> immediately accepted on Agent Plane!
    let (st_issue, issued) = owner_https_request(
        owner_addr,
        &cert_sha,
        Method::POST,
        "/api/v1/owner/tokens",
        &owner_tok,
        Some(json!({
            "kind": "agent",
            "label": "ephemeral-worker",
            "scope": {
                "allowKeeperFill": false,
                "allowLanTargets": false,
                "allowFileUpload": false
            }
        })),
    )
    .await;
    assert_eq!(st_issue, StatusCode::CREATED);
    let new_ftk = issued["token"].as_str().unwrap().to_string();
    let new_token_id = issued["info"]["tokenId"].as_str().unwrap().to_string();
    assert!(new_ftk.starts_with("ftk_"));

    let (st_new_ok, _) =
        agent_http_request(agent_addr, Method::GET, "/health", &new_ftk, None).await;
    assert_eq!(st_new_ok, StatusCode::OK);

    // 3. Owner revokes that `ftk_` token -> immediately rejected on Agent Plane!
    let (st_revoke, revoke_body) = owner_https_request(
        owner_addr,
        &cert_sha,
        Method::DELETE,
        &format!("/api/v1/owner/tokens/{new_token_id}"),
        &owner_tok,
        None,
    )
    .await;
    assert_eq!(st_revoke, StatusCode::OK);
    assert_eq!(revoke_body["revoked"], true);

    let (st_after_revoke, _) =
        agent_http_request(agent_addr, Method::GET, "/health", &new_ftk, None).await;
    assert_eq!(st_after_revoke, StatusCode::UNAUTHORIZED);

    // 4. Owner creates a shared session, agent calls `request_human`, and Owner `takeover.release`
    //    with `humanNote` wakes the waiting `ask_human` future immediately!
    let (st_shared, shared_body) = owner_https_request(
        owner_addr,
        &cert_sha,
        Method::POST,
        "/api/v1/owner/sessions",
        &owner_tok,
        Some(json!({
            "label": "Shared Phone",
            "shareWithAgents": true
        })),
    )
    .await;
    assert_eq!(st_shared, StatusCode::CREATED);
    let shared_sid = shared_body["session"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();

    let ctrl = runtime.controller();
    let sid_clone = shared_sid.clone();
    let ask_task = tokio::spawn(async move {
        ctrl.request_human(
            &sid_clone,
            NeedsHumanReason::Captcha,
            "Please solve the captcha".to_string(),
            5_000,
        )
        .await
    });

    // Brief yield so `request_human` registers its waiter and sets state = needs_human.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let s_needs = runtime.controller().get_session(&shared_sid).await.unwrap();
    assert_eq!(s_needs.state, koi_core::SessionState::NeedsHuman);

    let _ = runtime
        .controller()
        .enter_human_control(&shared_sid)
        .await
        .unwrap();
    let _ = runtime
        .controller()
        .release_human_control(&shared_sid, Some("Captcha solved!".to_string()), false)
        .await
        .unwrap();

    let resolution = ask_task.await.unwrap().unwrap();
    assert!(resolution.resolved);
    assert_eq!(resolution.human_note.as_deref(), Some("Captcha solved!"));
    assert_eq!(resolution.state, koi_core::SessionState::Idle);

    runtime.shutdown().await;
}

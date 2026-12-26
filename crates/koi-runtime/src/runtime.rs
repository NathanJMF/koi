//! Top-level `KoiRuntime` assembly uniting TLS 1.3 Owner Plane, loopback Agent Plane,
//! synchronized token registries, Keeper IPC auto-pairing, and graceful shutdown.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use koi_adb::AdbClient;
use koi_agent_plane::{
    AgentPlaneConfig, AgentPlaneServer, AgentPlaneState, AgentTokenStore, IssueAgentTokenOptions,
};
use koi_backends::{AvdBackend, AvdConfig, BackendRegistry, PhysicalAdbBackend};
use koi_core::{
    AgentTokenScope, ConsumerPairStatus, KeeperBridge, KoiConfig, KoiError, KoiResult,
    OwnerTokenInfo, PrivacyMaskSink, Redactor, SessionController,
};
use koi_keeper_bridge::KeeperClient;
use koi_owner_plane::{
    ensure_ring_crypto_provider, format_fishtank_nodes_snippet, load_or_generate_node_cert,
    OwnerPlaneServer, OwnerServerConfig, TlsBootstrapOptions, TokenRegistry, TokenSyncListener,
};
use tokio::sync::oneshot;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::bootstrap::{
    ensure_data_dir, load_or_create_agent_token, load_or_create_owner_token,
    write_runtime_discovery, RuntimeDiscoveryFile,
};
use crate::controller::{DeferredPrivacySink, RuntimeSessionController};

/// Options controlling [`KoiRuntime::start`].
#[derive(Debug, Clone, Default)]
pub struct RuntimeStartOptions {
    /// Allows `owner_port == 0` / `agent_port == 0` (ephemeral OS-assigned ports for tests).
    pub allow_ephemeral_ports: bool,
    /// Skips startup `keeper_client.auto_pair_if_unpaired()` (useful in isolated integration tests).
    pub skip_keeper_auto_pair: bool,
}

/// Bridges Owner Plane token creation/revocation (`POST/DELETE /api/v1/owner/tokens`) live into
/// [`AgentTokenStore`] so newly issued/revoked `ftk_` tokens take effect immediately.
struct AgentStoreSyncListener {
    agent_store: Arc<AgentTokenStore>,
}

impl TokenSyncListener for AgentStoreSyncListener {
    fn on_agent_token_registered(
        &self,
        raw_token: &str,
        info: &OwnerTokenInfo,
        ttl_sec: Option<u64>,
    ) {
        let agent_id = info.label.clone().unwrap_or_else(|| info.token_id.clone());
        if let Err(err) = self.agent_store.register_token(
            raw_token,
            IssueAgentTokenOptions {
                agent_id,
                label: info.label.clone(),
                scopes: info.scope.unwrap_or_default(),
                is_admin: false,
                token_id: Some(info.token_id.clone()),
                ttl_secs: ttl_sec,
            },
        ) {
            warn!(
                token_id = %info.token_id,
                error = %err,
                "Failed to sync Owner-issued agent token into AgentTokenStore"
            );
        }
    }

    fn on_token_revoked(&self, token_id: &str) {
        let _ = self.agent_store.revoke_token(token_id);
    }
}

/// Running Koi daemon combining `OwnerPlaneServer` (`:17423` TLS 1.3), `AgentPlaneServer`
/// (`127.0.0.1:17422` loopback HTTP), `RuntimeSessionController`, and `KeeperClient`.
pub struct KoiRuntime {
    node_id: String,
    node_name: String,
    data_dir: PathBuf,
    owner_addr: SocketAddr,
    agent_addr: SocketAddr,
    owner_url: String,
    agent_url: String,
    cert_sha256: String,
    owner_token_path: PathBuf,
    agent_token_path: PathBuf,
    owner_token: Zeroizing<String>,
    agent_token: Zeroizing<String>,
    pairing_snippet: String,
    keeper_status: ConsumerPairStatus,
    controller: Arc<RuntimeSessionController>,
    keeper_client: Arc<KeeperClient>,
    owner_server: Option<OwnerPlaneServer>,
    agent_shutdown_tx: Option<oneshot::Sender<()>>,
    agent_task: Option<tokio::task::JoinHandle<()>>,
}

impl KoiRuntime {
    /// Bootstraps data directory, TLS 1.3 cert, and `owner-token` if absent, and returns the strict
    /// Layer 1 `~/.fishtank/nodes.json` snippet without launching network listeners.
    pub fn bootstrap_pairing_snippet(mut config: KoiConfig) -> KoiResult<String> {
        ensure_ring_crypto_provider();
        config.validate_and_normalize()?;

        let data_dir = config.resolved_data_dir()?;
        ensure_data_dir(&data_dir)?;

        let (_owner_token, owner_token_path) = load_or_create_owner_token(&data_dir)?;
        let tls_opts = build_tls_bootstrap_options(&config, &data_dir);
        let tls_material = load_or_generate_node_cert(&tls_opts)?;

        let owner_url = format_host_port_url("https", &config.owner_host, config.owner_port);
        let abs_token_path = canonical_display_path(&owner_token_path);

        format_fishtank_nodes_snippet(
            &config.node_id,
            &config.node_name,
            &owner_url,
            &tls_material.cert_sha256,
            &abs_token_path,
        )
    }

    /// Bootstraps `~/.koi/`, loads/generates TLS 1.3 cert & tokens, wires all workspace crates,
    /// runs non-blocking startup Keeper pairing, and launches Owner Plane + Agent Plane servers.
    pub async fn start(mut config: KoiConfig, opts: RuntimeStartOptions) -> KoiResult<Self> {
        ensure_ring_crypto_provider();
        validate_config_for_start(&mut config, opts.allow_ephemeral_ports)?;

        let data_dir = config.resolved_data_dir()?;
        ensure_data_dir(&data_dir)?;

        // 1. Load or generate persistent Owner (`fown_`) & Agent (`ftk_`) bearer tokens (`0600`).
        let (owner_token, owner_token_path) = load_or_create_owner_token(&data_dir)?;
        let (agent_token, agent_token_path) = load_or_create_agent_token(&data_dir)?;

        // 2. Wire Owner `TokenRegistry` + Agent `AgentTokenStore` with live synchronization.
        let token_registry = Arc::new(TokenRegistry::new());
        let agent_token_store = Arc::new(AgentTokenStore::new());

        token_registry.register_owner_token(&owner_token, Some("local-owner".to_string()), None)?;

        let default_local_agent_scope = AgentTokenScope {
            allow_keeper_fill: true,
            allow_lan_targets: false,
            allow_file_upload: true,
        };
        let initial_agent_info = token_registry.register_agent_token(
            &agent_token,
            Some("local-agent".to_string()),
            Some(default_local_agent_scope),
            None,
        )?;
        agent_token_store.register_token(
            &agent_token,
            IssueAgentTokenOptions {
                agent_id: "local-agent".to_string(),
                label: Some("local-agent".to_string()),
                scopes: default_local_agent_scope,
                is_admin: true,
                token_id: Some(initial_agent_info.token_id),
                ttl_secs: None,
            },
        )?;

        // Attach live sync hook AFTER seeding the initial local-agent token so subsequent
        // Owner Plane `POST /api/v1/owner/tokens` and `DELETE /api/v1/owner/tokens/:id`
        // mutations propagate immediately into `AgentTokenStore`.
        token_registry.set_sync_listener(Arc::new(AgentStoreSyncListener {
            agent_store: Arc::clone(&agent_token_store),
        }));

        // 3. Bootstrap TLS 1.3 ECDSA P-256 node certificate (`~/.koi/tls/node.{crt,key}`).
        let tls_opts = build_tls_bootstrap_options(&config, &data_dir);
        let tls_material = load_or_generate_node_cert(&tls_opts)?;
        let cert_sha256 = tls_material.cert_sha256.clone();

        let client_ca_pem = match &config.owner_client_ca_cert_path {
            Some(ca_path) => Some(std::fs::read_to_string(ca_path).map_err(|e| {
                KoiError::InvalidInput(format!(
                    "failed to read owner_client_ca_cert_path '{}': {e}",
                    ca_path.display()
                ))
            })?),
            None => None,
        };

        // 4. Construct ADB client, BackendRegistry, OriginMapper, KeeperClient, and SessionController.
        let adb = Arc::new(AdbClient::from_config(&config));
        let adb_dyn: Arc<dyn koi_core::AdbExec> = adb.clone();
        let physical_backend = Arc::new(PhysicalAdbBackend::new(Arc::clone(&adb_dyn)));
        let avd_backend = Arc::new(AvdBackend::new(Arc::clone(&adb_dyn), AvdConfig::default()));

        let mut registry = BackendRegistry::new();
        #[cfg(target_os = "linux")]
        {
            let redroid_cfg = koi_backends::RedroidConfig::from_koi_config(&config);
            let redroid_backend = Arc::new(koi_backends::RedroidBackend::new(
                Arc::clone(&adb_dyn),
                redroid_cfg,
            ));
            registry.register(redroid_backend);
        }
        registry.register(avd_backend);
        registry.register(physical_backend.clone());
        let backends = Arc::new(registry);

        let origin_mapper = config.build_origin_mapper()?;
        let keeper_client = Arc::new(KeeperClient::from_koi_config(&config)?);
        let keeper_dyn: Arc<dyn KeeperBridge> = keeper_client.clone();

        let deferred_sink = Arc::new(DeferredPrivacySink::new());
        let controller = RuntimeSessionController::new(
            config.clone(),
            adb,
            backends,
            physical_backend,
            origin_mapper.clone(),
            Arc::clone(&keeper_dyn),
            Arc::clone(&agent_token_store),
            Arc::clone(&deferred_sink),
        );

        // 5. Start Owner Plane TLS 1.3 HTTPS + WSS server (`:17423`).
        let mut owner_server_cfg = OwnerServerConfig::new(
            config.clone(),
            tls_material,
            Arc::clone(&token_registry),
            controller.clone() as Arc<dyn SessionController>,
            Arc::clone(&keeper_dyn),
        );
        owner_server_cfg.client_ca_pem = client_ca_pem;
        let owner_server = OwnerPlaneServer::bind_and_start(owner_server_cfg).await?;
        let owner_addr = owner_server.local_addr();
        let ws_hub = owner_server.ws_hub();

        // Bind `OwnerWsHub` into `DeferredPrivacySink` so `privacy.mask`, `agent.pointer`,
        // `session.updated`, `session.closed`, and `activity.event` flow live to Fishtank.
        deferred_sink.attach_sink(ws_hub.clone() as Arc<dyn PrivacyMaskSink>);

        // 6. Start loopback-only Agent Plane HTTP + Streamable MCP server (`127.0.0.1:17422`).
        let redactor = Arc::new(Redactor::new());
        let agent_state = Arc::new(AgentPlaneState::with_privacy_sink(
            controller.clone() as Arc<dyn SessionController>,
            Arc::clone(&agent_token_store),
            Arc::new(origin_mapper),
            redactor,
            ws_hub as Arc<dyn PrivacyMaskSink>,
        ));
        controller.attach_ref_cache(Arc::clone(agent_state.tool_router.ref_cache()));

        let agent_server = AgentPlaneServer::bind(
            AgentPlaneConfig {
                host: config.agent_host.clone(),
                port: config.agent_port,
                ..AgentPlaneConfig::default()
            },
            agent_state,
        )
        .await?;
        let agent_addr = agent_server.local_addr();

        let (agent_shutdown_tx, agent_shutdown_rx) = oneshot::channel::<()>();
        let agent_task = tokio::spawn(async move {
            let _ = agent_server
                .serve_with_shutdown(async move {
                    let _ = agent_shutdown_rx.await;
                })
                .await;
        });

        // 7. Compute display URLs, persist `<data_dir>/runtime.json`, and format Fishtank snippet.
        let advertised_owner_host = if owner_addr.ip().is_unspecified() {
            "127.0.0.1".to_string()
        } else {
            owner_addr.ip().to_string()
        };
        let owner_url = format_host_port_url("https", &advertised_owner_host, owner_addr.port());
        let agent_url =
            format_host_port_url("http", &agent_addr.ip().to_string(), agent_addr.port());

        let discovery = RuntimeDiscoveryFile {
            node_id: config.node_id.clone(),
            node_name: config.node_name.clone(),
            owner_url: owner_url.clone(),
            agent_url: agent_url.clone(),
            cert_sha256: cert_sha256.clone(),
            pid: std::process::id(),
        };
        write_runtime_discovery(&data_dir, &discovery)?;

        let abs_owner_token_path = canonical_display_path(&owner_token_path);
        let pairing_snippet = format_fishtank_nodes_snippet(
            &config.node_id,
            &config.node_name,
            &owner_url,
            &cert_sha256,
            &abs_owner_token_path,
        )?;

        // 8. Run startup Keeper autonomous pair-once (non-blocking warning on failure).
        let keeper_status = if config.keeper_auto_pair && !opts.skip_keeper_auto_pair {
            match keeper_client.auto_pair_if_unpaired().await {
                Ok(_) => {
                    let _ = keeper_client.ping().await;
                    let status = keeper_client.pair_status().await;
                    info!(
                        state = ?status.state,
                        consumer_id = ?status.consumer_id,
                        keeper_version = ?status.keeper_version,
                        "Keeper v0.5.0 autonomous pairing succeeded"
                    );
                    status
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        "Keeper autonomous pairing unavailable at startup (continuing without Keeper)"
                    );
                    keeper_client.pair_status().await
                }
            }
        } else {
            keeper_client.pair_status().await
        };

        Ok(Self {
            node_id: config.node_id,
            node_name: config.node_name,
            data_dir,
            owner_addr,
            agent_addr,
            owner_url,
            agent_url,
            cert_sha256,
            owner_token_path,
            agent_token_path,
            owner_token,
            agent_token,
            pairing_snippet,
            keeper_status,
            controller,
            keeper_client,
            owner_server: Some(owner_server),
            agent_shutdown_tx: Some(agent_shutdown_tx),
            agent_task: Some(agent_task),
        })
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn owner_addr(&self) -> SocketAddr {
        self.owner_addr
    }

    pub fn agent_addr(&self) -> SocketAddr {
        self.agent_addr
    }

    pub fn owner_url(&self) -> &str {
        &self.owner_url
    }

    pub fn agent_url(&self) -> &str {
        &self.agent_url
    }

    pub fn cert_sha256(&self) -> &str {
        &self.cert_sha256
    }

    pub fn owner_token_path(&self) -> &Path {
        &self.owner_token_path
    }

    pub fn agent_token_path(&self) -> &Path {
        &self.agent_token_path
    }

    /// Raw initial Owner bearer token (for tests only; NEVER print to stdout!).
    pub fn owner_token(&self) -> &str {
        self.owner_token.as_str()
    }

    /// Raw initial Agent bearer token (for tests only; NEVER print to stdout!).
    pub fn agent_token(&self) -> &str {
        self.agent_token.as_str()
    }

    pub fn pairing_snippet(&self) -> &str {
        &self.pairing_snippet
    }

    pub fn keeper_status(&self) -> &ConsumerPairStatus {
        &self.keeper_status
    }

    pub fn controller(&self) -> Arc<RuntimeSessionController> {
        Arc::clone(&self.controller)
    }

    pub fn keeper_client(&self) -> Arc<KeeperClient> {
        Arc::clone(&self.keeper_client)
    }

    /// Prints the non-secret startup summary banner to stdout (NEVER prints raw token bytes!).
    pub fn print_startup_banner(&self) {
        println!(
            "koi-runtime v{} started (node: {} / {})",
            env!("CARGO_PKG_VERSION"),
            self.node_id,
            self.node_name
        );
        println!("  Owner Plane (TLS 1.3): {}", self.owner_url);
        println!("  Agent Plane (loopback): {}", self.agent_url);
        println!("  TLS leaf SHA-256 pin : {}", self.cert_sha256);
        println!(
            "  Owner token file     : {}",
            self.owner_token_path.display()
        );
        println!(
            "  Agent token file     : {}",
            self.agent_token_path.display()
        );
        println!("  Keeper pairing state : {:?}", self.keeper_status.state);
        println!();
        println!("Fishtank ~/.fishtank/nodes.json entry (Layer 1):");
        println!("{}", self.pairing_snippet);
    }

    /// Gracefully shuts down Agent Plane, Owner Plane, active ADB forwards, and Keeper RAM credentials.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.agent_shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.agent_task.take() {
            let _ = task.await;
        }
        if let Some(owner) = self.owner_server.take() {
            owner.shutdown().await;
        }
        self.controller.shutdown_all().await;
    }
}

impl Drop for KoiRuntime {
    fn drop(&mut self) {
        if let Some(tx) = self.agent_shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.agent_task.take() {
            task.abort();
        }
    }
}

fn validate_config_for_start(config: &mut KoiConfig, allow_ephemeral_ports: bool) -> KoiResult<()> {
    if !allow_ephemeral_ports {
        return config.validate_and_normalize();
    }
    let orig_agent_port = config.agent_port;
    let orig_owner_port = config.owner_port;
    if config.agent_port == 0 {
        config.agent_port = koi_core::config::DEFAULT_AGENT_PORT;
    }
    if config.owner_port == 0 {
        config.owner_port = koi_core::config::DEFAULT_OWNER_PORT;
    }
    let res = config.validate_and_normalize();
    config.agent_port = orig_agent_port;
    config.owner_port = orig_owner_port;
    res
}

fn build_tls_bootstrap_options(config: &KoiConfig, data_dir: &Path) -> TlsBootstrapOptions {
    let mut opts = TlsBootstrapOptions::for_data_dir(&config.node_id, data_dir);
    if let Some(ref cert) = config.owner_tls_cert_path {
        opts.cert_path = cert.clone();
    }
    if let Some(ref key) = config.owner_tls_key_path {
        opts.key_path = key.clone();
    }
    if let Ok(ip) = config.owner_host.parse::<IpAddr>() {
        if !ip.is_unspecified() && !ip.is_loopback() {
            opts.extra_bind_ips.push(ip);
        }
    }
    opts
}

fn format_host_port_url(scheme: &str, host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

fn canonical_display_path(path: &Path) -> PathBuf {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    });
    #[cfg(windows)]
    {
        let s = abs.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            if stripped.as_bytes().get(1) == Some(&b':') {
                return PathBuf::from(stripped);
            }
        }
    }
    abs
}

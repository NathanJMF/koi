//! Koi Android agent runtime daemon (`koi-runtime`).

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;
use koi_core::KoiConfig;
use koi_runtime::{KoiRuntime, RuntimeStartOptions};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Koi — Keeper-Native Android Agent Runtime & Fish Owner Plane v1.2 Node.
#[derive(Debug, Parser)]
#[command(name = "koi-runtime", version, about)]
struct CliArgs {
    /// Path to Koi TOML configuration file (defaults to ~/.koi/config.toml).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Override Koi state directory (defaults to ~/.koi).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Override Owner Plane bind IP address (defaults to 127.0.0.1).
    #[arg(long)]
    owner_host: Option<String>,

    /// Override Owner Plane TLS 1.3 port (defaults to 17423).
    #[arg(long)]
    owner_port: Option<u16>,

    /// Override Agent Plane loopback HTTP port (defaults to 17422).
    #[arg(long)]
    agent_port: Option<u16>,

    /// Bootstrap cert/token files if needed, print the strict ~/.fishtank/nodes.json snippet, and exit.
    #[arg(long)]
    print_pairing_snippet: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Enforce compile-time & process-wide `rustls` `ring` crypto provider (zero aws-lc).
    koi_owner_plane::ensure_ring_crypto_provider();

    let args = CliArgs::parse();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let mut config = match &args.config {
        Some(path) => KoiConfig::load_from_path(path)
            .with_context(|| format!("failed to load config from '{}'", path.display()))?,
        None => KoiConfig::load_default().context("failed to load default Koi config")?,
    };

    if let Some(dir) = args.data_dir {
        config.data_dir = Some(dir);
    }
    if let Some(host) = args.owner_host {
        config.owner_host = host;
    }
    if let Some(port) = args.owner_port {
        config.owner_port = port;
    }
    if let Some(port) = args.agent_port {
        config.agent_port = port;
    }

    if args.print_pairing_snippet {
        let snippet = KoiRuntime::bootstrap_pairing_snippet(config)
            .context("failed to generate Fishtank pairing snippet")?;
        println!("{snippet}");
        return Ok(());
    }

    let runtime = KoiRuntime::start(config, RuntimeStartOptions::default())
        .await
        .context("failed to start koi-runtime")?;

    runtime.print_startup_banner();

    wait_for_shutdown_signal().await;
    info!("Shutdown signal received; stopping Koi runtime gracefully...");
    runtime.shutdown().await;
    info!("koi-runtime stopped cleanly.");

    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(err) => {
                warn!(error = %err, "Failed to install SIGTERM handler");
                None
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            warn!(error = %err, "Failed waiting for Ctrl-C signal");
        }
    }
}

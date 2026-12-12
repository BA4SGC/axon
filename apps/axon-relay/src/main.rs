#![forbid(unsafe_code)]

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use axon_relay::{start_relay_server, RelayServerConfig};
use axon_relay_core::QuotaTemplate;
use clap::Parser;
use data_encoding::HEXLOWER;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "axon-relay",
    about = "Axon zero-trust dumb cloud relay (TLS 1.3)"
)]
struct Args {
    /// Listen address (e.g. 0.0.0.0:7443)
    #[arg(long, default_value = "127.0.0.1:7443")]
    listen: SocketAddr,

    /// Path to TLS certificate PEM (if omitted, generates a self-signed certificate)
    #[arg(long)]
    cert: Option<PathBuf>,

    /// Path to TLS private key PEM
    #[arg(long)]
    key: Option<PathBuf>,

    /// Subject Alternative Names for self-signed TLS cert (repeatable)
    #[arg(long = "san", default_values_t = vec!["localhost".to_string(), "127.0.0.1".to_string()])]
    sans: Vec<String>,

    /// Invite code(s) for new user registration (repeatable)
    #[arg(long = "invite")]
    invites: Vec<String>,

    /// Uses per invite code
    #[arg(long, default_value_t = 1)]
    invite_uses: u32,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(std::io::stdout().is_terminal())
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    let tls_cert_pem = match args.cert {
        Some(p) => Some(std::fs::read(&p).with_context(|| format!("read cert {}", p.display()))?),
        None => None,
    };
    let tls_key_pem = match args.key {
        Some(p) => Some(std::fs::read(&p).with_context(|| format!("read key {}", p.display()))?),
        None => None,
    };

    let invites = args
        .invites
        .into_iter()
        .map(|code| (code, args.invite_uses, QuotaTemplate::default()))
        .collect();

    let cfg = RelayServerConfig {
        listen_addr: args.listen,
        identity_seed: None,
        tls_cert_pem,
        tls_key_pem,
        self_signed_sans: args.sans,
        invites,
    };

    let running = start_relay_server(cfg).await?;
    info!(
        listen = %running.addr,
        relay_pub_key_hex = %HEXLOWER.encode(&running.relay_pub_key),
        tls_spki_sha256_hex = %HEXLOWER.encode(&running.spki_sha256),
        "axon-relay ready"
    );

    tokio::signal::ctrl_c().await?;
    info!("received Ctrl-C, shutting down axon-relay");
    running.shutdown().await;
    Ok(())
}

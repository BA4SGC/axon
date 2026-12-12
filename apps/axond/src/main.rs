#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use axon_core::{
    AclPolicy, AxonNode, AxonNodeConfig, DeviceIdentity, RelayClientConfig, RelayTlsMode,
};
use axon_svc_remote::{BackendPreference, RemoteHostConfig, RemoteHostService};
use clap::{Parser, ValueEnum};
use data_encoding::HEXLOWER;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendArg {
    Tmux,
    Pty,
}

#[derive(Debug, Parser)]
#[command(
    name = "axond",
    about = "Axon host daemon (persistent remote terminal host with default-deny ACL)"
)]
struct Args {
    /// Path to device identity TOML bundle (provisioned via `axon provision-device`)
    #[arg(long)]
    identity: PathBuf,

    /// Relay address (host:port)
    #[arg(long)]
    relay: String,

    /// TLS server name (domain name or 'localhost' for self-signed)
    #[arg(long, default_value = "localhost")]
    server_name: String,

    /// SPKI SHA-256 hex pin(s) for Mode B (repeatable: current & next)
    #[arg(long = "spki-pin")]
    spki_pins: Vec<String>,

    /// Optional custom CA PEM path for Mode A (WebPKI)
    #[arg(long)]
    ca_cert: Option<PathBuf>,

    /// Optional pinned relay Ed25519 identity public key (64 hex chars)
    #[arg(long)]
    relay_pubkey: Option<String>,

    /// One-time invite code (required on first-time user registration)
    #[arg(long)]
    invite: Option<String>,

    /// Terminal session backend preference (default: tmux with native PTY fallback)
    #[arg(long, value_enum, default_value_t = BackendArg::Tmux)]
    backend: BackendArg,

    /// Default shell executable for spawned terminal sessions
    #[arg(long)]
    shell: Option<String>,
}

fn refuse_root_execution() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let euid = rest.split_whitespace().nth(1).unwrap_or("");
                    if euid == "0" {
                        bail!(
                            "axond refuses to run as root (effective UID 0). \
                             Run as a normal unprivileged user (e.g. via systemd --user)."
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_hex_32(label: &str, hex: &str) -> Result<[u8; 32]> {
    let bytes = HEXLOWER
        .decode(hex.trim().to_ascii_lowercase().as_bytes())
        .with_context(|| format!("invalid hex for {label}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{label} must be exactly 32 bytes (64 hex chars)"))
}

#[tokio::main]
async fn main() -> Result<()> {
    refuse_root_execution()?;

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let identity = Arc::new(
        DeviceIdentity::load_from_file(&args.identity)
            .with_context(|| format!("load device identity from {}", args.identity.display()))?,
    );

    let tls_mode = if !args.spki_pins.is_empty() {
        let mut pins = Vec::with_capacity(args.spki_pins.len());
        for p in &args.spki_pins {
            pins.push(parse_hex_32("spki-pin", p)?);
        }
        RelayTlsMode::SpkiPins {
            server_name: args.server_name,
            spki_sha256_pins: pins,
        }
    } else {
        let custom_ca_pem = match args.ca_cert {
            Some(p) => Some(std::fs::read(&p).with_context(|| format!("read CA {}", p.display()))?),
            None => None,
        };
        RelayTlsMode::WebPki {
            server_name: args.server_name,
            custom_ca_pem,
        }
    };

    let mut relay_cfg = RelayClientConfig::new(args.relay, tls_mode);
    relay_cfg.invite_code = args.invite;
    if let Some(ref pk_hex) = args.relay_pubkey {
        relay_cfg.expected_relay_pub_key = Some(parse_hex_32("relay-pubkey", pk_hex)?);
    }

    // Strict default-deny ACL owned by this user
    let acl = AclPolicy::new_default_deny(identity.user_id());
    let node = AxonNode::start(Arc::clone(&identity), acl, AxonNodeConfig::new(relay_cfg))?;

    let backend_pref = match args.backend {
        BackendArg::Tmux => BackendPreference::TmuxPreferred,
        BackendArg::Pty => BackendPreference::NativePtyOnly,
    };
    let host_svc = RemoteHostService::start(
        node.clone(),
        RemoteHostConfig {
            backend_preference: backend_pref,
            default_shell: args.shell,
            ..Default::default()
        },
    );

    info!(
        user_id = %node.user_id(),
        device_id = %node.device_id(),
        backend = ?host_svc.backend_kind(),
        "axond started; connecting to relay..."
    );

    if let Err(e) = node.wait_relay_connected(Duration::from_secs(15)).await {
        tracing::warn!("initial relay connection still retrying in background: {e}");
    } else {
        info!(device_id = %node.device_id(), "axond online and accepting authorized sessions");
    }

    tokio::signal::ctrl_c().await?;
    info!("axond received Ctrl-C, shutting down");
    host_svc.shutdown_sessions();
    node.shutdown();
    Ok(())
}

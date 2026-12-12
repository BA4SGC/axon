#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use axon_core::{
    AclPolicy, AxonNode, AxonNodeConfig, DeviceIdentity, LanTransportConfig, RelayClientConfig,
    RelayTlsMode,
};
use axon_svc_remote::{
    AgentHostConfig, AgentHostService, BackendPreference, RemoteHostConfig, RemoteHostService,
};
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
    about = "Axon host daemon (persistent remote terminal and AI agent host with default-deny ACL)"
)]
struct Args {
    #[arg(long, help = "Path to device identity TOML bundle")]
    identity: PathBuf,

    #[arg(long, help = "Relay address (host:port)")]
    relay: String,

    #[arg(long, default_value = "localhost", help = "TLS server name")]
    server_name: String,

    #[arg(
        long = "spki-pin",
        help = "SPKI SHA-256 hex pin(s) for Mode B (repeatable)"
    )]
    spki_pins: Vec<String>,

    #[arg(long, help = "Optional custom CA PEM path for Mode A")]
    ca_cert: Option<PathBuf>,

    #[arg(
        long,
        help = "Optional pinned relay Ed25519 identity public key (64 hex chars)"
    )]
    relay_pubkey: Option<String>,

    #[arg(long, help = "One-time invite code for first-time user registration")]
    invite: Option<String>,

    #[arg(
        long,
        help = "Persistent local data directory for encrypted SQLite state"
    )]
    data_dir: Option<PathBuf>,

    #[arg(
        long = "workspace-allow",
        help = "Allowed workspace directory for AI agent tasks (repeatable)"
    )]
    allowed_workspaces: Vec<PathBuf>,

    #[arg(
        long = "default-model",
        help = "Default AI model (provider/model) for remote agent tasks when client does not override"
    )]
    default_model: Option<String>,

    #[arg(
        long,
        default_value_t = 60,
        help = "Fail-closed timeout seconds for agent approval prompts"
    )]
    prompt_timeout_secs: u32,

    #[arg(
        long,
        value_enum,
        default_value_t = BackendArg::Tmux,
        help = "Terminal session backend preference"
    )]
    backend: BackendArg,

    #[arg(long, help = "Default shell executable for spawned terminal sessions")]
    shell: Option<String>,

    #[arg(
        long,
        default_value = "0.0.0.0:0",
        help = "LAN direct listener address (ip:port)"
    )]
    lan_listen: SocketAddr,

    #[arg(long, help = "Disable mDNS _axon._tcp.local. advertisement")]
    no_mdns: bool,

    #[arg(
        long,
        help = "Relay-only mode (disable LAN direct listener and mDNS discovery)"
    )]
    relay_only: bool,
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

async fn wait_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => { res?; }
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
    }
    Ok(())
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

    let mut node_cfg = AxonNodeConfig::new(relay_cfg);
    node_cfg.storage_path = args.data_dir.as_ref().map(|d| d.join("axond.db"));
    node_cfg.lan = Some(LanTransportConfig {
        listen_addr: args.lan_listen,
        listen_enabled: !args.relay_only,
        relay_only: args.relay_only,
        enable_mdns: !args.no_mdns && !args.relay_only,
        ..Default::default()
    });

    let acl = AclPolicy::new_default_deny(identity.user_id());
    let node = AxonNode::start(Arc::clone(&identity), acl, node_cfg)?;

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

    let _agent_svc = AgentHostService::start(
        node.clone(),
        AgentHostConfig {
            allowed_workspaces: args.allowed_workspaces,
            default_prompt_timeout_sec: args.prompt_timeout_secs,
            default_model: args.default_model,
        },
        Some(host_svc.clone()),
    );

    info!(
        user_id = %node.user_id(),
        device_id = %node.device_id(),
        lan_addr = ?node.lan_local_addr(),
        relay_only = node.is_relay_only(),
        backend = ?host_svc.backend_kind(),
        "axond started (RemoteTerminal + RemoteAgent); connecting to relay..."
    );

    if let Err(e) = node.wait_relay_connected(Duration::from_secs(15)).await {
        tracing::warn!("initial relay connection still retrying in background: {e}");
    } else {
        info!(device_id = %node.device_id(), "axond online and accepting authorized sessions");
    }

    wait_shutdown_signal().await?;
    info!("axond received shutdown signal, shutting down");
    host_svc.shutdown_sessions();
    node.shutdown();
    Ok(())
}

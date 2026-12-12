#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use axon_core::{
    AclPolicy, AxonNode, AxonNodeConfig, DeviceId, DeviceIdentity, DeviceRole, RelayClientConfig,
    RelayTlsMode, SessionId, UserIdentity,
};
use axon_svc_remote::{
    AttachMode, AttachedTerminal, ModeChangeAction, RemoteTerminalClient, TermCreateReq,
    TerminalEvent,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use data_encoding::HEXLOWER;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "axon",
    about = "Axon encrypted communication & remote terminal CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    #[command(about = "Generate a new offline user root identity")]
    InitUser {
        #[arg(long, help = "Output TOML path (mode 0600)")]
        out: PathBuf,
    },
    #[command(about = "Generate and sign a new device bundle using a user root key")]
    ProvisionDevice {
        #[arg(long, help = "Path to user root key TOML")]
        user_key: PathBuf,
        #[arg(long, value_enum, default_value_t = RoleArg::Client, help = "Device role")]
        role: RoleArg,
        #[arg(long, default_value_t = 1, help = "Certificate sequence number")]
        cert_seq: u64,
        #[arg(long, default_value_t = 365, help = "Validity period in days")]
        valid_days: u64,
        #[arg(long, help = "Output device bundle TOML path (mode 0600)")]
        out: PathBuf,
    },
    #[command(about = "Remote terminal operations")]
    Term {
        #[command(subcommand)]
        action: TermCommands,
    },
    #[command(about = "Device management and revocation")]
    Device {
        #[command(subcommand)]
        action: DeviceCommands,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RoleArg {
    Client,
    Host,
    Both,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    #[arg(long, help = "Path to device bundle TOML")]
    identity: PathBuf,
    #[arg(long, help = "Relay address (host:port)")]
    relay: String,
    #[arg(long, default_value = "localhost", help = "TLS server name")]
    server_name: String,
    #[arg(long = "spki-pin", help = "SPKI SHA-256 hex pin(s) for Mode B")]
    spki_pins: Vec<String>,
    #[arg(long, help = "Optional custom CA PEM for Mode A")]
    ca_cert: Option<PathBuf>,
    #[arg(
        long,
        help = "Optional pinned relay Ed25519 identity pubkey (64 hex chars)"
    )]
    relay_pubkey: Option<String>,
    #[arg(long, help = "One-time invite code for first-time registration")]
    invite: Option<String>,
}

#[derive(Debug, Subcommand)]
enum TermCommands {
    #[command(about = "List persistent terminal sessions on a host")]
    List {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target host DeviceID (Base32)")]
        host: String,
    },
    #[command(about = "Create and attach to a new interactive terminal session")]
    New {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target host DeviceID (Base32)")]
        host: String,
        #[arg(long, help = "Optional friendly session name")]
        name: Option<String>,
        #[arg(long, help = "Attach in ReadOnly mode")]
        readonly: bool,
    },
    #[command(about = "Attach to an existing persistent terminal session")]
    Attach {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target host DeviceID (Base32)")]
        host: String,
        #[arg(long, help = "Target SessionID (Base32)")]
        session: String,
        #[arg(long, help = "Attach in ReadOnly mode")]
        readonly: bool,
        #[arg(long, help = "Optional last seen byte offset for replay")]
        offset: Option<u64>,
    },
    #[command(about = "Close and terminate a remote terminal session")]
    Close {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target host DeviceID (Base32)")]
        host: String,
        #[arg(long, help = "Target SessionID (Base32)")]
        session: String,
    },
    #[command(about = "Execute a single non-interactive command in a fresh remote shell session")]
    Exec {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target host DeviceID (Base32)")]
        host: String,
        #[arg(long, help = "Shell command to execute on the remote host")]
        cmd: String,
        #[arg(
            long,
            default_value_t = 10,
            help = "Maximum seconds to wait for completion"
        )]
        timeout_secs: u64,
        #[arg(
            long,
            help = "Keep the created session alive instead of closing after exec"
        )]
        keep_session: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DeviceCommands {
    #[command(about = "Revoke a lost or compromised device across relay and host(s)")]
    Revoke {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Path to user root key TOML")]
        user_key: PathBuf,
        #[arg(long, help = "Target DeviceID to revoke (Base32)")]
        target: String,
        #[arg(long, help = "Strictly increasing revocation sequence number")]
        seq: u64,
        #[arg(long = "notify-host", help = "Host DeviceID(s) to notify directly")]
        notify_hosts: Vec<String>,
    },
}

fn parse_hex_32(label: &str, hex: &str) -> Result<[u8; 32]> {
    let bytes = HEXLOWER
        .decode(hex.trim().to_ascii_lowercase().as_bytes())
        .with_context(|| format!("invalid hex for {label}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes (64 hex chars)"))
}

async fn connect_node(conn: &ConnectArgs) -> Result<AxonNode> {
    let identity = Arc::new(
        DeviceIdentity::load_from_file(&conn.identity)
            .with_context(|| format!("load identity {}", conn.identity.display()))?,
    );
    let tls_mode = if !conn.spki_pins.is_empty() {
        let mut pins = Vec::with_capacity(conn.spki_pins.len());
        for p in &conn.spki_pins {
            pins.push(parse_hex_32("spki-pin", p)?);
        }
        RelayTlsMode::SpkiPins {
            server_name: conn.server_name.clone(),
            spki_sha256_pins: pins,
        }
    } else {
        let custom_ca_pem = match &conn.ca_cert {
            Some(p) => Some(std::fs::read(p).with_context(|| format!("read CA {}", p.display()))?),
            None => None,
        };
        RelayTlsMode::WebPki {
            server_name: conn.server_name.clone(),
            custom_ca_pem,
        }
    };

    let mut relay_cfg = RelayClientConfig::new(conn.relay.clone(), tls_mode);
    relay_cfg.invite_code = conn.invite.clone();
    if let Some(ref pk) = conn.relay_pubkey {
        relay_cfg.expected_relay_pub_key = Some(parse_hex_32("relay-pubkey", pk)?);
    }

    let acl = AclPolicy::new_default_deny(identity.user_id());
    let node = AxonNode::start(identity, acl, AxonNodeConfig::new(relay_cfg))?;
    node.wait_relay_connected(Duration::from_secs(10))
        .await
        .context("connect and authenticate to relay")?;
    Ok(node)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::InitUser { out } => {
            let user = UserIdentity::generate()?;
            user.save_to_file(&out)?;
            println!("Created user root identity:");
            println!("  UserID : {}", user.user_id());
            println!("  File   : {} (mode 0600)", out.display());
            println!("Keep this file offline/backed up safely!");
        }
        Commands::ProvisionDevice {
            user_key,
            role,
            cert_seq,
            valid_days,
            out,
        } => {
            let user = UserIdentity::load_from_file(&user_key)?;
            let role_wire = match role {
                RoleArg::Client => DeviceRole::Client,
                RoleArg::Host => DeviceRole::HostDaemon,
                RoleArg::Both => DeviceRole::Both,
            };
            let dev = user.provision_device(role_wire, valid_days * 86_400, cert_seq)?;
            dev.save_to_file(&out)?;
            println!("Provisioned signed device bundle:");
            println!("  UserID   : {}", dev.user_id());
            println!("  DeviceID : {}", dev.device_id());
            println!("  Role     : {role_wire:?}");
            println!("  File     : {} (mode 0600)", out.display());
        }
        Commands::Term { action } => match action {
            TermCommands::List { conn, host } => {
                let host_id: DeviceId = host.parse().context("parse host DeviceID")?;
                let node = connect_node(&conn).await?;
                let client = RemoteTerminalClient::new(node.clone());
                let sessions = client.list_sessions(host_id).await?;
                if sessions.is_empty() {
                    println!("No active terminal sessions on host {host_id}.");
                } else {
                    for s in sessions {
                        println!(
                            "{}  name={}  size={}x{}  attached={}  offset={}",
                            s.session_id,
                            s.name,
                            s.cols,
                            s.rows,
                            s.attached_count,
                            s.current_offset
                        );
                    }
                }
                node.shutdown();
            }
            TermCommands::New {
                conn,
                host,
                name,
                readonly,
            } => {
                let host_id: DeviceId = host.parse().context("parse host DeviceID")?;
                let node = connect_node(&conn).await?;
                let client = RemoteTerminalClient::new(node.clone());
                let (cols, rows) = crossterm::terminal::size().unwrap_or((120, 36));
                let mode = if readonly {
                    AttachMode::ReadOnly
                } else {
                    AttachMode::Control
                };
                let attached = client
                    .create_and_attach(
                        host_id,
                        TermCreateReq {
                            name,
                            cols,
                            rows,
                            cwd: None,
                            shell: None,
                            attach_mode: mode.as_u8(),
                        },
                    )
                    .await?;
                run_interactive_terminal(attached).await?;
                node.shutdown();
            }
            TermCommands::Attach {
                conn,
                host,
                session,
                readonly,
                offset,
            } => {
                let host_id: DeviceId = host.parse().context("parse host DeviceID")?;
                let session_id: SessionId = session.parse().context("parse SessionID")?;
                let node = connect_node(&conn).await?;
                let client = RemoteTerminalClient::new(node.clone());
                let (cols, rows) = crossterm::terminal::size().unwrap_or((120, 36));
                let mode = if readonly {
                    AttachMode::ReadOnly
                } else {
                    AttachMode::Control
                };
                let attached = client
                    .attach_session(host_id, session_id, mode, offset, Some((cols, rows)))
                    .await?;
                run_interactive_terminal(attached).await?;
                node.shutdown();
            }
            TermCommands::Close {
                conn,
                host,
                session,
            } => {
                let host_id: DeviceId = host.parse().context("parse host DeviceID")?;
                let session_id: SessionId = session.parse().context("parse SessionID")?;
                let node = connect_node(&conn).await?;
                let client = RemoteTerminalClient::new(node.clone());
                let closed = client.close_session(host_id, session_id).await?;
                println!("Session {session_id} closed={closed}");
                node.shutdown();
            }
            TermCommands::Exec {
                conn,
                host,
                cmd,
                timeout_secs,
                keep_session,
            } => {
                let host_id: DeviceId = host.parse().context("parse host DeviceID")?;
                let node = connect_node(&conn).await?;
                let client = RemoteTerminalClient::new(node.clone());
                let mut attached = client
                    .create_and_attach(
                        host_id,
                        TermCreateReq {
                            name: Some("axon-exec".to_string()),
                            cols: 120,
                            rows: 36,
                            cwd: None,
                            shell: Some("/bin/sh".to_string()),
                            attach_mode: AttachMode::Control.as_u8(),
                        },
                    )
                    .await?;
                let sentinel = "__AXON_EXEC_DONE__";
                let script = format!("{cmd}; printf '\\n__AXON_EXEC_%s__\\n' DONE\n");
                attached.write_input(script.as_bytes()).await?;

                let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
                let mut stdout = std::io::stdout();
                let mut acc = String::new();
                while tokio::time::Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    match tokio::time::timeout(rem, attached.events.recv()).await {
                        Ok(Some(TerminalEvent::Output { data, .. })) => {
                            let _ = stdout.write_all(&data);
                            let _ = stdout.flush();
                            acc.push_str(&String::from_utf8_lossy(&data));
                            if acc.contains(sentinel) {
                                break;
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
                if keep_session {
                    eprintln!("SESSION_ID={}", attached.session.session_id);
                    let _ = attached.detach().await;
                } else {
                    let _ = client
                        .close_session(host_id, attached.session.session_id)
                        .await;
                }
                node.shutdown();
            }
        },
        Commands::Device { action } => match action {
            DeviceCommands::Revoke {
                conn,
                user_key,
                target,
                seq,
                notify_hosts,
            } => {
                let user = UserIdentity::load_from_file(&user_key)?;
                let target_id: DeviceId = target.parse().context("parse target DeviceID")?;
                let mut hosts = Vec::new();
                for h in &notify_hosts {
                    hosts.push(
                        h.parse::<DeviceId>()
                            .context("parse notify-host DeviceID")?,
                    );
                }
                let node = connect_node(&conn).await?;
                node.revoke_device(&user, target_id, seq, &hosts).await?;
                tokio::time::sleep(Duration::from_millis(300)).await;
                println!("Revoked device {target_id} (seq={seq}).");
                node.shutdown();
            }
        },
    }

    Ok(())
}

struct RawModeGuard;

impl RawModeGuard {
    fn enable() -> Result<Self> {
        crossterm::terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

async fn run_interactive_terminal(mut attached: AttachedTerminal) -> Result<()> {
    eprintln!(
        "[axon] Attached to session {} ({}) mode={:?}. Press Ctrl+] to detach, Ctrl+\\ to toggle control.",
        attached.session.session_id,
        attached.session.name,
        attached.current_access()
    );

    let _raw = RawModeGuard::enable().ok();
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);

    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 256];
        while let Ok(n) = stdin.read(&mut buf) {
            if n == 0 {
                break;
            }
            if in_tx.blocking_send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    let mut stdout = std::io::stdout();
    loop {
        tokio::select! {
            maybe_in = in_rx.recv() => {
                let Some(bytes) = maybe_in else {
                    break;
                };
                if bytes.contains(&0x1D) {
                    let _ = attached.detach().await;
                    break;
                }
                if bytes.contains(&0x1C) {
                    let _ = attached.change_mode(ModeChangeAction::RequestControl).await;
                    continue;
                }
                if let Err(e) = attached.write_input(&bytes).await {
                    let _ = write!(stdout, "\r\n[axon] input blocked: {e}\r\n");
                    let _ = stdout.flush();
                }
            }
            maybe_ev = attached.events.recv() => {
                let Some(ev) = maybe_ev else {
                    break;
                };
                match ev {
                    TerminalEvent::Output { data, .. } => {
                        let _ = stdout.write_all(&data);
                        let _ = stdout.flush();
                    }
                    TerminalEvent::ModeChanged { mode, your_access, .. } => {
                        let _ = write!(stdout, "\r\n[axon] mode={mode:?} access={your_access:?}\r\n");
                        let _ = stdout.flush();
                    }
                    TerminalEvent::HostError { code, message } => {
                        let _ = write!(stdout, "\r\n[axon] host error ({code}): {message}\r\n");
                        let _ = stdout.flush();
                    }
                }
            }
        }
    }

    drop(_raw);
    eprintln!(
        "\n[axon] Detached from session {} (last_offset={}). Reattach with:\n  axon term attach --host {} --session {} --offset {}",
        attached.session.session_id,
        attached.last_received_offset(),
        attached.host_device,
        attached.session.session_id,
        attached.last_received_offset()
    );
    Ok(())
}

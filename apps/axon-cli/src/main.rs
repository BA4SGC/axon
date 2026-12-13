#![forbid(unsafe_code)]

mod tui;

use std::io::{BufRead, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use axon_core::{
    compute_safety_code, AclPolicy, AxonNode, AxonNodeConfig, ContactCard, DeviceId,
    DeviceIdentity, DeviceRole, GroupId, LanTransportConfig, RelayClientConfig, RelayTlsMode,
    SessionId, TaskId, UserId, UserIdentity,
};
use axon_svc_im::ImService;
use axon_svc_remote::{
    AgentClientEvent, AgentEventKind, AgentTaskSubmitReq, AttachMode, AttachedTerminal,
    ModeChangeAction, RemoteAgentClient, RemoteTerminalClient, TermCreateReq, TerminalEvent,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use data_encoding::HEXLOWER;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "axon",
    about = "Axon encrypted communication, IM, remote terminal, and AI agent CLI"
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
    #[command(about = "Export a signed public contact card TOML for friend pairing")]
    ExportContact {
        #[arg(long, help = "Path to device bundle TOML")]
        identity: PathBuf,
        #[arg(long, help = "Display name embedded in contact card")]
        name: String,
        #[arg(long, help = "Output contact card TOML path")]
        out: PathBuf,
    },
    #[command(about = "Remote terminal operations")]
    Term {
        #[command(subcommand)]
        action: TermCommands,
    },
    #[command(about = "Encrypted direct and group IM operations")]
    Im {
        #[command(subcommand)]
        action: ImCommands,
    },
    #[command(about = "Remote AI agent task and approval operations")]
    Agent {
        #[command(subcommand)]
        action: AgentCommands,
    },
    #[command(about = "Device management and revocation")]
    Device {
        #[command(subcommand)]
        action: DeviceCommands,
    },
    #[command(about = "LAN discovery and hybrid path inspection")]
    Lan {
        #[command(subcommand)]
        action: LanCommands,
    },
    #[command(about = "Launch interactive cross-platform TUI (Chat, Terminal, Agent, Approvals)")]
    Tui {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Optional default target host DeviceID (Base32)")]
        host: Option<String>,
        #[arg(
            long = "contact",
            help = "Contact card TOML to load into IM (repeatable)"
        )]
        contacts: Vec<PathBuf>,
        #[arg(long, default_value = "opencode-acp", help = "Default remote agent ID")]
        agent: String,
        #[arg(long, help = "Optional default workspace directory path on host")]
        workspace: Option<String>,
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
    #[arg(long, help = "Optional persistent encrypted SQLite database path")]
    db: Option<PathBuf>,
    #[arg(
        long,
        default_value = "0.0.0.0:0",
        help = "LAN direct listener address (ip:port)"
    )]
    lan_listen: SocketAddr,
    #[arg(
        long,
        help = "Disable mDNS _axon._tcp.local. discovery and advertisement"
    )]
    no_mdns: bool,
    #[arg(
        long = "lan-peer",
        help = "Static LAN peer candidate formatted as <DEVICE_ID>=<IP:PORT> (repeatable)"
    )]
    lan_peers: Vec<String>,
    #[arg(
        long,
        help = "Relay-only mode (disable LAN listener, mDNS, and direct probes)"
    )]
    relay_only: bool,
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
enum ImCommands {
    #[command(about = "Compute deterministic 30-digit safety code with a peer contact card")]
    SafetyCode {
        #[arg(long, help = "Path to local device bundle TOML")]
        identity: PathBuf,
        #[arg(long, help = "Path to peer contact card TOML")]
        contact: PathBuf,
    },
    #[command(about = "Add a friend from a verified contact card into local encrypted storage")]
    FriendAdd {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Path to peer contact card TOML")]
        contact: PathBuf,
        #[arg(long, help = "Optional override display name")]
        name: Option<String>,
    },
    #[command(about = "Send an end-to-end encrypted direct message (supports offline delivery)")]
    Send {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(
            long,
            help = "Path to recipient contact card TOML (registers if not in DB)"
        )]
        contact: Option<PathBuf>,
        #[arg(long, help = "Recipient UserID (Base32)")]
        to: Option<String>,
        #[arg(long, help = "Message text")]
        text: String,
    },
    #[command(about = "Pull offline mailbox and print decrypted local inbox messages")]
    Inbox {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(
            long,
            help = "Optional sender contact card TOML to register before pulling"
        )]
        contact: Option<PathBuf>,
        #[arg(long, default_value_t = 50, help = "Maximum messages to print")]
        limit: usize,
    },
    #[command(about = "Create an end-to-end pairwise encrypted group")]
    GroupCreate {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Group display name")]
        name: String,
        #[arg(
            long = "member-contact",
            help = "Member contact card TOML (repeatable)"
        )]
        member_contacts: Vec<PathBuf>,
    },
    #[command(about = "Send a message to an existing group")]
    GroupSend {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target GroupID (Base32)")]
        group: String,
        #[arg(long, help = "Message text")]
        text: String,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommands {
    #[command(about = "List available AI agents registered on a remote host")]
    List {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target host DeviceID (Base32)")]
        host: String,
    },
    #[command(about = "Submit an AI agent task and stream output with interactive approvals")]
    Run {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target host DeviceID (Base32)")]
        host: String,
        #[arg(long, default_value = "opencode-acp", help = "Target agent ID on host")]
        agent: String,
        #[arg(long, help = "Prompt instruction for the AI agent")]
        prompt: String,
        #[arg(long, help = "Optional workspace directory path on host")]
        workspace: Option<String>,
        #[arg(long, help = "Optional model ID override (provider/model)")]
        model: Option<String>,
        #[arg(long, help = "Optional bound terminal SessionID (Base32)")]
        session: Option<String>,
        #[arg(
            long,
            default_value_t = 120,
            help = "Maximum seconds to wait for task completion"
        )]
        timeout_secs: u64,
    },
    #[command(about = "Cancel a running AI agent task")]
    Cancel {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, help = "Target host DeviceID (Base32)")]
        host: String,
        #[arg(long, help = "Target TaskID (Base32)")]
        task: String,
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

#[derive(Debug, Subcommand)]
enum LanCommands {
    #[command(about = "Browse _axon._tcp.local. mDNS peers on the local network")]
    Discover {
        #[command(flatten)]
        conn: ConnectArgs,
        #[arg(long, default_value_t = 3, help = "Seconds to listen for mDNS peers")]
        wait_secs: u64,
    },
}

fn parse_lan_peer_spec(spec: &str) -> Result<(DeviceId, SocketAddr)> {
    let (did_str, addr_str) = spec
        .split_once('=')
        .ok_or_else(|| anyhow!("invalid --lan-peer '{spec}': expected <DEVICE_ID>=<IP:PORT>"))?;
    let did: DeviceId = did_str
        .trim()
        .parse()
        .with_context(|| format!("invalid DeviceID in --lan-peer '{spec}'"))?;
    let addr: SocketAddr = addr_str
        .trim()
        .parse()
        .with_context(|| format!("invalid SocketAddr in --lan-peer '{spec}'"))?;
    Ok((did, addr))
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

    let mut static_peers = Vec::with_capacity(conn.lan_peers.len());
    for spec in &conn.lan_peers {
        static_peers.push(parse_lan_peer_spec(spec)?);
    }

    let mut node_cfg = AxonNodeConfig::new(relay_cfg);
    node_cfg.storage_path = conn.db.clone();
    node_cfg.lan = Some(LanTransportConfig {
        listen_addr: conn.lan_listen,
        listen_enabled: !conn.relay_only,
        relay_only: conn.relay_only,
        enable_mdns: !conn.no_mdns && !conn.relay_only,
        static_peers,
        ..Default::default()
    });

    let acl = AclPolicy::new_default_deny(identity.user_id());
    let node = AxonNode::start(identity, acl, node_cfg)?;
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
        Commands::ExportContact {
            identity,
            name,
            out,
        } => {
            let dev = DeviceIdentity::load_from_file(&identity)?;
            let card = dev.export_contact_card(name)?;
            card.save_to_file(&out)?;
            println!("Exported verified contact card:");
            println!("  UserID   : {}", card.user_id);
            println!("  DeviceID : {}", card.device_id);
            println!("  File     : {}", out.display());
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
        Commands::Im { action } => match action {
            ImCommands::SafetyCode { identity, contact } => {
                let dev = DeviceIdentity::load_from_file(&identity)?;
                let card = ContactCard::load_from_file(&contact)?;
                let (peer_pub, _) = card.decode_verified()?;
                let code = compute_safety_code(&dev.user_pub_key, &peer_pub);
                println!("Safety code with {} ({}):", card.display_name, card.user_id);
                println!("  {code}");
            }
            ImCommands::FriendAdd {
                conn,
                contact,
                name,
            } => {
                let node = connect_node(&conn).await?;
                let im = ImService::start(node.clone())?;
                let card = ContactCard::load_from_file(&contact)?;
                let (peer_pub, cert) = card.decode_verified()?;
                let display = name.unwrap_or(card.display_name);
                let added = im.add_friend_contact(peer_pub, cert, display, None)?;
                let code = im.safety_code_with(&added.user_pub_key);
                println!(
                    "Added friend {} ({})",
                    added.display_name, added.user_id_b32
                );
                println!("  Safety code: {code}");
                node.shutdown();
            }
            ImCommands::Send {
                conn,
                contact,
                to,
                text,
            } => {
                let node = connect_node(&conn).await?;
                let im = ImService::start(node.clone())?;
                let target_user: UserId = if let Some(card_path) = contact {
                    let card = ContactCard::load_from_file(&card_path)?;
                    let (peer_pub, cert) = card.decode_verified()?;
                    let uid = cert.user_id;
                    im.add_friend_contact(peer_pub, cert, card.display_name, None)?;
                    uid
                } else {
                    to.ok_or_else(|| anyhow!("either --contact or --to must be specified"))?
                        .parse()
                        .context("parse target UserID")?
                };
                let msg_id = im.send_direct_text(target_user, text, None)?;
                tokio::time::sleep(Duration::from_millis(300)).await;
                println!("Sent encrypted DM msg_id={msg_id} to {target_user}");
                node.shutdown();
            }
            ImCommands::Inbox {
                conn,
                contact,
                limit,
            } => {
                let node = connect_node(&conn).await?;
                let im = ImService::start(node.clone())?;
                if let Some(card_path) = contact {
                    let card = ContactCard::load_from_file(&card_path)?;
                    let (peer_pub, cert) = card.decode_verified()?;
                    im.add_friend_contact(peer_pub, cert, card.display_name, None)?;
                }
                let pulled = node.drain_mailbox(Duration::from_secs(5)).await?;
                tokio::time::sleep(Duration::from_millis(350)).await;
                let msgs = im.list_messages(None, limit)?;
                println!(
                    "Pulled {pulled} offline frame(s); {} local message(s):",
                    msgs.len()
                );
                for m in msgs {
                    println!(
                        "  [{}] from={} group={:?} text={}",
                        m.msg_id.short_id(),
                        m.sender_user_id,
                        m.group_id,
                        m.text
                    );
                }
                node.shutdown();
            }
            ImCommands::GroupCreate {
                conn,
                name,
                member_contacts,
            } => {
                let node = connect_node(&conn).await?;
                let im = ImService::start(node.clone())?;
                let mut member_ids = Vec::new();
                for path in member_contacts {
                    let card = ContactCard::load_from_file(&path)?;
                    let (peer_pub, cert) = card.decode_verified()?;
                    let uid = cert.user_id;
                    im.add_friend_contact(peer_pub, cert, card.display_name, None)?;
                    member_ids.push(uid);
                }
                let group = im.create_group(name, member_ids)?;
                tokio::time::sleep(Duration::from_millis(300)).await;
                println!("Created group {} ({})", group.group_id_b32, group.name);
                node.shutdown();
            }
            ImCommands::GroupSend { conn, group, text } => {
                let node = connect_node(&conn).await?;
                let im = ImService::start(node.clone())?;
                let gid: GroupId = group.parse().context("parse GroupID")?;
                let msg_id = im.send_group_text(gid, text, None)?;
                tokio::time::sleep(Duration::from_millis(300)).await;
                println!("Sent group message msg_id={msg_id} to group {gid}");
                node.shutdown();
            }
        },
        Commands::Agent { action } => match action {
            AgentCommands::List { conn, host } => {
                let host_id: DeviceId = host.parse().context("parse host DeviceID")?;
                let node = connect_node(&conn).await?;
                let client = RemoteAgentClient::new(node.clone());
                let agents = client.list_agents(host_id).await?;
                for a in agents {
                    println!(
                        "{}  name=\"{}\"  version={}  available={}  active={}  default_model={}",
                        a.agent_id,
                        a.name,
                        a.version,
                        a.available,
                        a.active_tasks,
                        a.default_model.as_deref().unwrap_or("-")
                    );
                    if let Some(models) = a.models {
                        if !models.is_empty() {
                            println!("  models: {}", models.join(", "));
                        }
                    }
                    if let Some(workspaces) = a.workspaces {
                        if !workspaces.is_empty() {
                            println!("  workspaces: {}", workspaces.join(", "));
                        }
                    }
                }
                node.shutdown();
            }
            AgentCommands::Run {
                conn,
                host,
                agent,
                prompt,
                workspace,
                model,
                session,
                timeout_secs,
            } => {
                let host_id: DeviceId = host.parse().context("parse host DeviceID")?;
                let session_id = match session {
                    Some(s) => Some(s.parse::<SessionId>().context("parse SessionID")?),
                    None => None,
                };
                let node = connect_node(&conn).await?;
                let client = RemoteAgentClient::new(node.clone());
                let mut events = client.subscribe();
                let task_id = TaskId::from_bytes(*Uuid::now_v7().as_bytes());
                let resp = client
                    .submit_task(
                        host_id,
                        AgentTaskSubmitReq {
                            task_id,
                            agent_id: agent,
                            prompt,
                            workspace,
                            session_id,
                            model,
                        },
                    )
                    .await?;
                eprintln!(
                    "[axon-agent] Task {} accepted={}",
                    resp.task_id, resp.accepted
                );

                let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
                while tokio::time::Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    match tokio::time::timeout(rem, events.recv()).await {
                        Ok(Ok(AgentClientEvent::StreamEvent(ev))) if ev.task_id == task_id => {
                            let kind = AgentEventKind::try_from_u8(ev.kind).ok();
                            match kind {
                                Some(AgentEventKind::TextDelta) => {
                                    print!("{}", ev.text);
                                    let _ = std::io::stdout().flush();
                                }
                                Some(AgentEventKind::ThoughtDelta) => {
                                    eprintln!("[thought] {}", ev.text);
                                }
                                Some(AgentEventKind::ToolCall) => {
                                    eprintln!("[tool:call {:?}] {}", ev.tool_name, ev.text);
                                }
                                Some(AgentEventKind::ToolResult) => {
                                    eprintln!("[tool:result {:?}] {}", ev.tool_name, ev.text);
                                }
                                Some(AgentEventKind::Completed) => {
                                    eprintln!("\n[axon-agent] Completed: {}", ev.text);
                                    break;
                                }
                                Some(AgentEventKind::Failed)
                                | Some(AgentEventKind::Cancelled)
                                | Some(AgentEventKind::PausedByTakeover) => {
                                    eprintln!("\n[axon-agent] Ended ({kind:?}): {}", ev.text);
                                    break;
                                }
                                None => {}
                            }
                        }
                        Ok(Ok(AgentClientEvent::PromptAsk(ask))) if ask.task_id == task_id => {
                            eprintln!(
                                "\n[APPROVAL REQUIRED] risk={} timeout={}s\n  Title : {}\n  Detail: {}",
                                ask.risk_level, ask.timeout_sec, ask.title, ask.detail
                            );
                            for (idx, opt) in ask.options.iter().enumerate() {
                                eprintln!("  [{}] {} ({})", idx + 1, opt.label, opt.option_id);
                            }
                            eprint!("Choose option number (default reject): ");
                            let _ = std::io::stderr().flush();
                            let mut line = String::new();
                            let _ = std::io::stdin().lock().read_line(&mut line);
                            let chosen = line
                                .trim()
                                .parse::<usize>()
                                .ok()
                                .and_then(|n| n.checked_sub(1))
                                .and_then(|i| ask.options.get(i))
                                .map(|o| o.option_id.clone())
                                .unwrap_or_else(|| "reject_once".to_string());
                            let _ = client
                                .reply_prompt(host_id, ask.ask_id, task_id, chosen, None)
                                .await;
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
                node.shutdown();
            }
            AgentCommands::Cancel { conn, host, task } => {
                let host_id: DeviceId = host.parse().context("parse host DeviceID")?;
                let task_id: TaskId = task.parse().context("parse TaskID")?;
                let node = connect_node(&conn).await?;
                let client = RemoteAgentClient::new(node.clone());
                let cancelled = client.cancel_task(host_id, task_id).await?;
                println!("Task {task_id} cancelled={cancelled}");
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
        Commands::Lan { action } => match action {
            LanCommands::Discover { conn, wait_secs } => {
                let node = connect_node(&conn).await?;
                println!(
                    "Local device={} lan_listen={:?} relay_only={}",
                    node.device_id(),
                    node.lan_local_addr(),
                    node.is_relay_only()
                );
                tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                let peers = node.discovered_lan_peers();
                if peers.is_empty() {
                    println!("No _axon._tcp.local. peers discovered within {wait_secs}s.");
                } else {
                    for p in peers {
                        let path = node.active_path(p.device_id);
                        println!(
                            "  device={}  uidh={}  addrs={:?}  active_path={:?}",
                            p.device_id, p.user_id_hash_hex, p.addrs, path.kind
                        );
                    }
                }
                node.shutdown();
            }
        },
        Commands::Tui {
            conn,
            host,
            contacts,
            agent,
            workspace,
        } => {
            let default_host = match host {
                Some(h) => Some(h.parse::<DeviceId>().context("parse --host DeviceID")?),
                None => None,
            };
            let node = connect_node(&conn).await?;
            let im = ImService::start(node.clone())?;
            for card_path in contacts {
                let card = ContactCard::load_from_file(&card_path)?;
                let (peer_pub, cert) = card.decode_verified()?;
                let _ = im.add_friend_contact(peer_pub, cert, card.display_name, None);
            }
            let term_client = RemoteTerminalClient::new(node.clone());
            let agent_client = RemoteAgentClient::new(node.clone());
            let _ = node.drain_mailbox(Duration::from_secs(3)).await;
            let cfg = tui::TuiConfig {
                default_host,
                default_agent: agent,
                default_workspace: workspace,
            };
            let res = tui::run_tui(node.clone(), im, term_client, agent_client, cfg).await;
            node.shutdown();
            res?;
        }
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

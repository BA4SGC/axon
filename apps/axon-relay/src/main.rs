#![forbid(unsafe_code)]

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use axon_relay::{generate_self_signed_tls_pem, start_relay_server, RelayServerConfig};
use axon_relay_core::{QuotaTemplate, RelayIdentityKey};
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
    #[arg(long, default_value = "127.0.0.1:7443", help = "Listen address")]
    listen: SocketAddr,

    #[arg(
        long,
        help = "Persistent data directory for relay identity and TLS files"
    )]
    data_dir: Option<PathBuf>,

    #[arg(long, help = "Path to TLS certificate PEM")]
    cert: Option<PathBuf>,

    #[arg(long, help = "Path to TLS private key PEM")]
    key: Option<PathBuf>,

    #[arg(
        long = "san",
        default_values_t = vec!["localhost".to_string(), "127.0.0.1".to_string()],
        help = "Subject Alternative Names for self-signed TLS cert"
    )]
    sans: Vec<String>,

    #[arg(long = "invite", help = "Invite code for new user registration")]
    invites: Vec<String>,

    #[arg(long, default_value_t = 1, help = "Uses per invite code")]
    invite_uses: u32,
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    std::fs::write(path, data).with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    Ok(())
}

fn load_or_create_identity_seed(dir: &Path) -> Result<[u8; 32]> {
    let path = dir.join("relay_identity.key");
    if path.exists() {
        let hex =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let raw = HEXLOWER
            .decode(hex.trim().to_ascii_lowercase().as_bytes())
            .with_context(|| format!("decode hex in {}", path.display()))?;
        raw.try_into()
            .map_err(|_| anyhow!("relay identity key must be 32 bytes"))
    } else {
        let key = RelayIdentityKey::generate()?;
        let seed = *key.secret_bytes();
        write_secret_file(&path, HEXLOWER.encode(&seed).as_bytes())?;
        Ok(seed)
    }
}

fn load_or_create_tls_pem(dir: &Path, sans: &[String]) -> Result<(Vec<u8>, Vec<u8>)> {
    let cert_path = dir.join("tls_cert.pem");
    let key_path = dir.join("tls_key.pem");
    if cert_path.exists() && key_path.exists() {
        let cert =
            std::fs::read(&cert_path).with_context(|| format!("read {}", cert_path.display()))?;
        let key =
            std::fs::read(&key_path).with_context(|| format!("read {}", key_path.display()))?;
        Ok((cert, key))
    } else {
        let (cert, key) = generate_self_signed_tls_pem(sans)?;
        write_secret_file(&cert_path, &cert)?;
        write_secret_file(&key_path, &key)?;
        Ok((cert, key))
    }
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
    tracing_subscriber::fmt()
        .with_ansi(std::io::stdout().is_terminal())
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    let identity_seed = match &args.data_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("create data dir {}", dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
            Some(load_or_create_identity_seed(dir)?)
        }
        None => None,
    };

    let (tls_cert_pem, tls_key_pem) = match (&args.cert, &args.key, &args.data_dir) {
        (Some(c), Some(k), _) => (
            Some(std::fs::read(c).with_context(|| format!("read cert {}", c.display()))?),
            Some(std::fs::read(k).with_context(|| format!("read key {}", k.display()))?),
        ),
        (None, None, Some(dir)) => {
            let (c, k) = load_or_create_tls_pem(dir, &args.sans)?;
            (Some(c), Some(k))
        }
        (None, None, None) => (None, None),
        _ => return Err(anyhow!("both --cert and --key must be provided together")),
    };

    let invites = args
        .invites
        .into_iter()
        .map(|code| (code, args.invite_uses, QuotaTemplate::default()))
        .collect();

    let persistence_db_path = args.data_dir.as_ref().map(|d| d.join("relay_state.db"));

    let cfg = RelayServerConfig {
        listen_addr: args.listen,
        identity_seed,
        tls_cert_pem,
        tls_key_pem,
        self_signed_sans: args.sans,
        invites,
        persistence_db_path,
    };

    let running = start_relay_server(cfg).await?;
    info!(
        listen = %running.addr,
        relay_pub_key_hex = %HEXLOWER.encode(&running.relay_pub_key),
        tls_spki_sha256_hex = %HEXLOWER.encode(&running.spki_sha256),
        "axon-relay ready"
    );

    wait_shutdown_signal().await?;
    info!("received shutdown signal, stopping axon-relay");
    running.shutdown().await;
    Ok(())
}

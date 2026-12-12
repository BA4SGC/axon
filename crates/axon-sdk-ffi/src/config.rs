use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axon_core::{
    AxonNodeConfig, DeviceId, DeviceIdentity, LanTransportConfig, PersistedDeviceBundle,
    RelayClientConfig, RelayTlsMode,
};
use data_encoding::HEXLOWER;
use serde::Deserialize;

use crate::types::SdkError;

#[derive(Debug, Deserialize)]
pub(crate) struct RawClientConfigJson {
    pub identity_path: Option<String>,
    pub identity_json: Option<PersistedDeviceBundle>,
    pub relay_addr: String,
    #[serde(default = "default_server_name")]
    pub server_name: String,
    #[serde(default)]
    pub spki_pins: Vec<String>,
    pub relay_pubkey_hex: String,
    #[serde(default)]
    pub use_webpki: bool,
    pub invite_code: Option<String>,
    pub db_path: Option<String>,
    #[serde(default = "default_true")]
    pub enable_lan: bool,
    #[serde(default = "default_true")]
    pub enable_mdns: bool,
    #[serde(default = "default_lan_listen")]
    pub lan_listen_addr: String,
    #[serde(default)]
    pub static_lan_peers: HashMap<String, String>,
    #[serde(default)]
    pub relay_only: bool,
    #[serde(default = "default_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_event_cap")]
    pub event_queue_capacity: usize,
}

fn default_server_name() -> String {
    "localhost".to_string()
}

fn default_true() -> bool {
    true
}

fn default_lan_listen() -> String {
    "0.0.0.0:0".to_string()
}

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_event_cap() -> usize {
    1024
}

pub(crate) struct ParsedClientConfig {
    pub identity: Arc<DeviceIdentity>,
    pub node_config: AxonNodeConfig,
    pub static_lan_peers: Vec<(DeviceId, SocketAddr)>,
    pub request_timeout: Duration,
    pub event_queue_capacity: usize,
}

pub(crate) fn parse_client_config(
    data_dir: Option<&str>,
    config_json: &str,
) -> Result<ParsedClientConfig, SdkError> {
    let raw: RawClientConfigJson = serde_json::from_str(config_json)
        .map_err(|e| SdkError::invalid_arg(format!("invalid config_json: {e}")))?;

    let identity = if let Some(bundle) = raw.identity_json {
        DeviceIdentity::from_persisted(&bundle)?
    } else if let Some(path_str) = raw.identity_path {
        load_device_identity(Path::new(&path_str))?
    } else {
        return Err(SdkError::invalid_arg(
            "config_json must specify either 'identity_path' or 'identity_json'",
        ));
    };

    if raw.relay_addr.trim().is_empty() {
        return Err(SdkError::invalid_arg("relay_addr must not be empty"));
    }

    let relay_pubkey = decode_hex_32(&raw.relay_pubkey_hex, "relay_pubkey_hex")?;

    let tls_mode = if raw.use_webpki {
        RelayTlsMode::WebPki {
            server_name: raw.server_name,
            custom_ca_pem: None,
        }
    } else {
        if raw.spki_pins.is_empty() {
            return Err(SdkError::invalid_arg(
                "spki_pins must contain at least one 32-byte hex pin when use_webpki is false",
            ));
        }
        let mut pins = Vec::with_capacity(raw.spki_pins.len());
        for pin_hex in &raw.spki_pins {
            pins.push(decode_hex_32(pin_hex, "spki_pins")?);
        }
        RelayTlsMode::SpkiPins {
            server_name: raw.server_name,
            spki_sha256_pins: pins,
        }
    };

    let mut relay_cfg = RelayClientConfig::new(raw.relay_addr, tls_mode);
    relay_cfg.expected_relay_pub_key = Some(relay_pubkey);
    relay_cfg.invite_code = raw.invite_code;

    let storage_path = if let Some(p) = raw.db_path {
        if p.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(p))
        }
    } else {
        data_dir.and_then(|d| {
            let trimmed = d.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed).join("axon.db"))
            }
        })
    };

    let lan_cfg = if raw.enable_lan {
        let listen_addr: SocketAddr = raw.lan_listen_addr.parse().map_err(|e| {
            SdkError::invalid_arg(format!(
                "invalid lan_listen_addr '{}': {e}",
                raw.lan_listen_addr
            ))
        })?;
        Some(LanTransportConfig {
            listen_addr,
            enable_mdns: raw.enable_mdns,
            relay_only: raw.relay_only,
            ..Default::default()
        })
    } else {
        None
    };

    let mut static_lan_peers = Vec::with_capacity(raw.static_lan_peers.len());
    for (dev_str, addr_str) in raw.static_lan_peers {
        let dev: DeviceId = dev_str.parse().map_err(|e| {
            SdkError::invalid_arg(format!(
                "invalid static_lan_peers device_id '{dev_str}': {e}"
            ))
        })?;
        let addr: SocketAddr = addr_str.parse().map_err(|e| {
            SdkError::invalid_arg(format!(
                "invalid static_lan_peers socket addr '{addr_str}': {e}"
            ))
        })?;
        static_lan_peers.push((dev, addr));
    }

    let mut node_config = AxonNodeConfig::new(relay_cfg);
    node_config.storage_path = storage_path;
    node_config.lan = lan_cfg;

    Ok(ParsedClientConfig {
        identity: Arc::new(identity),
        node_config,
        static_lan_peers,
        request_timeout: Duration::from_millis(raw.request_timeout_ms.clamp(500, 120_000)),
        event_queue_capacity: raw.event_queue_capacity.clamp(16, 65_536),
    })
}

fn load_device_identity(path: &Path) -> Result<DeviceIdentity, SdkError> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| SdkError::invalid_arg(format!("failed to read identity_path: {e}")))?;
    if let Ok(bundle) = serde_json::from_str::<PersistedDeviceBundle>(&raw) {
        return Ok(DeviceIdentity::from_persisted(&bundle)?);
    }
    DeviceIdentity::load_from_file(path).map_err(SdkError::from)
}

pub(crate) fn decode_hex_32(hex: &str, field: &str) -> Result<[u8; 32], SdkError> {
    let cleaned = hex.trim().to_ascii_lowercase();
    let bytes = HEXLOWER
        .decode(cleaned.as_bytes())
        .map_err(|e| SdkError::invalid_arg(format!("invalid hex in '{field}': {e}")))?;
    bytes
        .try_into()
        .map_err(|_| SdkError::invalid_arg(format!("'{field}' must be 32 bytes (64 hex chars)")))
}

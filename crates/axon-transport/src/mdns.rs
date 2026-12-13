use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axon_wire::{DeviceId, PROTOCOL_VERSION};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::TransportError;

pub const MDNS_SERVICE_TYPE: &str = "_axon._tcp.local.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsAdvertisement {
    pub device_id: DeviceId,
    pub user_id_hash_hex: String,
    pub listen_addr: SocketAddr,
    pub protocol_version: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsDiscoveredPeer {
    pub device_id: DeviceId,
    pub user_id_hash_hex: String,
    pub addrs: Vec<SocketAddr>,
    pub protocol_version: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsEvent {
    PeerResolved(MdnsDiscoveredPeer),
    PeerRemoved { device_id: DeviceId },
}

pub struct MdnsHandle {
    daemon: Mutex<Option<ServiceDaemon>>,
    registered_fullname: Mutex<Option<String>>,
    shutdown: Arc<AtomicBool>,
}

impl MdnsHandle {
    pub fn start(
        local_device_id: DeviceId,
        advertisement: Option<MdnsAdvertisement>,
        event_tx: mpsc::Sender<MdnsEvent>,
    ) -> Result<Self, TransportError> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| TransportError::Lan(format!("failed to start mDNS daemon: {e}")))?;

        let mut registered_fullname = None;
        if let Some(adv) = advertisement {
            let fullname = register_service(&daemon, &adv)?;
            info!(
                device = %adv.device_id,
                port = adv.listen_addr.port(),
                service = %fullname,
                "advertising Axon LAN service via mDNS"
            );
            registered_fullname = Some(fullname);
        }

        let browse_rx = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| TransportError::Lan(format!("failed to browse mDNS service: {e}")))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_loop = Arc::clone(&shutdown);

        tokio::spawn(async move {
            let mut fullname_to_device: HashMap<String, DeviceId> = HashMap::new();
            while !shutdown_loop.load(Ordering::Acquire) {
                let ev = match browse_rx.recv_async().await {
                    Ok(ev) => ev,
                    Err(_) => break,
                };
                match ev {
                    ServiceEvent::ServiceResolved(info) => {
                        let v_prop = info.get_property_val_str("v");
                        let did_prop = info.get_property_val_str("did");
                        let uidh_prop = info.get_property_val_str("uidh");
                        let Some((version, device_id, uidh)) =
                            parse_mdns_txt_fields(v_prop, did_prop, uidh_prop)
                        else {
                            continue;
                        };
                        if device_id == local_device_id {
                            continue;
                        }
                        let port = info.get_port();
                        if port == 0 {
                            continue;
                        }
                        let mut addrs: Vec<SocketAddr> = info
                            .get_addresses()
                            .iter()
                            .map(|scoped| scoped.to_ip_addr())
                            .filter(|ip| !ip.is_unspecified())
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect();
                        addrs.sort_by_key(|a| match a.ip() {
                            IpAddr::V4(v4) if !v4.is_loopback() => 0u8,
                            IpAddr::V4(_) => 1u8,
                            IpAddr::V6(v6) if !v6.is_loopback() => 2u8,
                            IpAddr::V6(_) => 3u8,
                        });
                        addrs.dedup();
                        if addrs.is_empty() {
                            continue;
                        }
                        fullname_to_device.insert(info.get_fullname().to_string(), device_id);
                        let peer = MdnsDiscoveredPeer {
                            device_id,
                            user_id_hash_hex: uidh,
                            addrs,
                            protocol_version: version,
                        };
                        debug!(
                            peer = %peer.device_id,
                            addrs = ?peer.addrs,
                            "resolved mDNS Axon peer"
                        );
                        if event_tx.send(MdnsEvent::PeerResolved(peer)).await.is_err() {
                            break;
                        }
                    }
                    ServiceEvent::ServiceRemoved(_ty, fullname) => {
                        if let Some(device_id) = fullname_to_device.remove(&fullname) {
                            let _ = event_tx.send(MdnsEvent::PeerRemoved { device_id }).await;
                        }
                    }
                    _ => {}
                }
            }
        });

        Ok(Self {
            daemon: Mutex::new(Some(daemon)),
            registered_fullname: Mutex::new(registered_fullname),
            shutdown,
        })
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let fullname = self
            .registered_fullname
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let daemon = self.daemon.lock().ok().and_then(|mut g| g.take());
        if let Some(d) = daemon {
            if let Some(name) = fullname {
                let _ = d.unregister(&name);
            }
            if let Err(e) = d.shutdown() {
                warn!("mDNS daemon shutdown error: {e}");
            }
        }
    }
}

impl Drop for MdnsHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn register_service(
    daemon: &ServiceDaemon,
    adv: &MdnsAdvertisement,
) -> Result<String, TransportError> {
    let instance_name = adv.device_id.short_id();
    let host_name = format!("{instance_name}.local.");
    let ver_str = adv.protocol_version.to_string();
    let did_str = adv.device_id.to_string();
    let props = [
        ("v", ver_str.as_str()),
        ("did", did_str.as_str()),
        ("uidh", adv.user_id_hash_hex.as_str()),
    ];

    let mut info = if adv.listen_addr.ip().is_unspecified() {
        ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            "",
            adv.listen_addr.port(),
            &props[..],
        )
        .map_err(|e| TransportError::Lan(format!("build mDNS ServiceInfo failed: {e}")))?
        .enable_addr_auto()
    } else {
        ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            adv.listen_addr.ip(),
            adv.listen_addr.port(),
            &props[..],
        )
        .map_err(|e| TransportError::Lan(format!("build mDNS ServiceInfo failed: {e}")))?
    };

    info.set_requires_probe(false);
    let fullname = info.get_fullname().to_string();
    daemon
        .register(info)
        .map_err(|e| TransportError::Lan(format!("register mDNS service failed: {e}")))?;
    Ok(fullname)
}

pub fn parse_mdns_txt_fields(
    v: Option<&str>,
    did: Option<&str>,
    uidh: Option<&str>,
) -> Option<(u8, DeviceId, String)> {
    let version: u8 = v?.parse().ok()?;
    if version != PROTOCOL_VERSION {
        return None;
    }
    let device_id: DeviceId = did?.parse().ok()?;
    let uidh_str = uidh.unwrap_or_default().to_ascii_lowercase();
    if !uidh_str.is_empty()
        && (uidh_str.len() != 16 || !uidh_str.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    Some((version, device_id, uidh_str))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_record_parsing_validates_version_did_and_uidh() {
        let dev = DeviceId::from_bytes([0x42; 16]);
        let did = dev.to_string();
        let parsed = parse_mdns_txt_fields(Some("1"), Some(&did), Some("0123456789abcdef"));
        assert_eq!(parsed, Some((1, dev, "0123456789abcdef".to_string())));

        assert!(parse_mdns_txt_fields(Some("2"), Some(&did), Some("0123456789abcdef")).is_none());
        assert!(parse_mdns_txt_fields(Some("1"), Some("not-a-valid-did"), None).is_none());
        assert!(parse_mdns_txt_fields(Some("1"), Some(&did), Some("short")).is_none());
        assert!(parse_mdns_txt_fields(Some("1"), Some(&did), Some("zzzzzzzzzzzzzzzz")).is_none());
    }
}

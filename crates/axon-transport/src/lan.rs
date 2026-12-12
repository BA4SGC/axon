use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::{
    decode_ping_token, encode_ping_token, DeviceId, FrameFlags, FrameType, GoAway, GoAwayReason,
    LanHandshake, LanTransport, OuterFrame, Priority, MAX_FRAME_PAYLOAD,
};
use rustls_pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

use crate::framing::{write_outer_frame, OuterFrameReader};
use crate::mdns::{MdnsAdvertisement, MdnsDiscoveredPeer, MdnsEvent, MdnsHandle};
use crate::priority::{priority_channel, PriorityReceiver, PrioritySender};
use crate::tls::{build_lan_opportunistic_client_tls_config, build_lan_server_tls_config};
use crate::TransportError;

#[derive(Debug, Clone)]
pub struct LanTransportConfig {
    pub listen_addr: SocketAddr,
    pub listen_enabled: bool,
    pub relay_only: bool,
    pub enable_mdns: bool,
    pub connect_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub blacklist_ttl: Duration,
    pub static_peers: Vec<(DeviceId, SocketAddr)>,
}

impl Default for LanTransportConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            listen_enabled: true,
            relay_only: false,
            enable_mdns: true,
            connect_timeout: Duration::from_millis(400),
            heartbeat_interval: Duration::from_secs(5),
            heartbeat_timeout: Duration::from_secs(3),
            blacklist_ttl: Duration::from_secs(60),
            static_peers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum LanTransportEvent {
    PeerDiscovered(MdnsDiscoveredPeer),
    PeerDiscoveryRemoved(DeviceId),
    Connected {
        conn_id: u64,
        peer_addr: SocketAddr,
        expected_peer: Option<DeviceId>,
        outbound: bool,
    },
    HandshakeFrame {
        conn_id: u64,
        peer_addr: SocketAddr,
        handshake: LanHandshake,
    },
    TransportFrame {
        conn_id: u64,
        frame: LanTransport,
    },
    Disconnected {
        conn_id: u64,
        peer_addr: SocketAddr,
        reason: String,
    },
}

struct ActiveLanConn {
    outbound: PrioritySender<OuterFrame>,
    close_reason: Mutex<Option<GoAwayReason>>,
    close_notify: Notify,
}

impl ActiveLanConn {
    fn close(&self, reason: GoAwayReason) {
        if let Ok(mut guard) = self.close_reason.lock() {
            if guard.is_none() {
                *guard = Some(reason);
            }
        }
        self.outbound.close();
        self.close_notify.notify_waiters();
    }

    fn reason(&self) -> Option<GoAwayReason> {
        self.close_reason.lock().ok().and_then(|g| *g)
    }
}

struct LanShared {
    config: LanTransportConfig,
    local_addr: Option<SocketAddr>,
    client_connector: TlsConnector,
    conns: Mutex<HashMap<u64, Arc<ActiveLanConn>>>,
    blacklist: Mutex<HashMap<SocketAddr, Instant>>,
    next_conn_id: AtomicU64,
    relay_only: AtomicBool,
    shutdown: AtomicBool,
    shutdown_notify: Notify,
    event_tx: mpsc::Sender<LanTransportEvent>,
    mdns: Mutex<Option<MdnsHandle>>,
}

#[derive(Clone)]
pub struct LanTransportHandle {
    shared: Arc<LanShared>,
}

impl LanTransportHandle {
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.shared.local_addr
    }

    pub fn is_relay_only(&self) -> bool {
        self.shared.relay_only.load(Ordering::Acquire)
    }

    pub fn set_relay_only(&self, relay_only: bool) {
        self.shared.relay_only.store(relay_only, Ordering::Release);
        if relay_only {
            self.close_all_connections(GoAwayReason::NormalShutdown);
        }
    }

    pub fn blacklist_addr(&self, addr: SocketAddr) {
        let expires = Instant::now() + self.shared.config.blacklist_ttl;
        if let Ok(mut map) = self.shared.blacklist.lock() {
            map.retain(|_, exp| *exp > Instant::now());
            map.insert(addr, expires);
        }
    }

    pub fn is_blacklisted(&self, addr: SocketAddr) -> bool {
        if let Ok(mut map) = self.shared.blacklist.lock() {
            let now = Instant::now();
            map.retain(|_, exp| *exp > now);
            return map.contains_key(&addr);
        }
        false
    }

    pub fn connect_peer(
        &self,
        expected_peer: DeviceId,
        addr: SocketAddr,
    ) -> Result<u64, TransportError> {
        if self.shared.shutdown.load(Ordering::Acquire) {
            return Err(TransportError::Closed);
        }
        if self.is_relay_only() {
            return Err(TransportError::RelayOnlyMode);
        }
        if self.is_blacklisted(addr) {
            return Err(TransportError::Blacklisted(addr));
        }

        let conn_id = self.shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            run_outbound_connection(shared, conn_id, expected_peer, addr).await;
        });
        Ok(conn_id)
    }

    pub fn send_handshake(&self, conn_id: u64, hs: &LanHandshake) -> Result<(), TransportError> {
        let frame = OuterFrame::new(
            FrameType::LanHandshake,
            Priority::P0,
            FrameFlags::EMPTY,
            0,
            hs.encode()?,
        )?;
        self.send_frame(conn_id, Priority::P0, frame)
    }

    pub fn send_transport(
        &self,
        conn_id: u64,
        priority: Priority,
        pkt: &LanTransport,
    ) -> Result<(), TransportError> {
        let frame = OuterFrame::new(
            FrameType::LanTransport,
            priority,
            FrameFlags::EMPTY,
            0,
            pkt.encode(),
        )?;
        self.send_frame(conn_id, priority, frame)
    }

    fn send_frame(
        &self,
        conn_id: u64,
        priority: Priority,
        frame: OuterFrame,
    ) -> Result<(), TransportError> {
        let conn = self
            .shared
            .conns
            .lock()
            .ok()
            .and_then(|m| m.get(&conn_id).cloned())
            .ok_or(TransportError::Closed)?;
        conn.outbound.try_send(priority, frame)
    }

    pub fn close_connection(&self, conn_id: u64, reason: GoAwayReason) {
        let conn = self
            .shared
            .conns
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&conn_id));
        if let Some(c) = conn {
            c.close(reason);
        }
    }

    pub fn close_all_connections(&self, reason: GoAwayReason) {
        let drained: Vec<Arc<ActiveLanConn>> = self
            .shared
            .conns
            .lock()
            .ok()
            .map(|mut m| m.drain().map(|(_, c)| c).collect())
            .unwrap_or_default();
        for c in drained {
            c.close(reason);
        }
    }

    pub fn shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.shutdown_notify.notify_waiters();
        self.close_all_connections(GoAwayReason::NormalShutdown);
        if let Ok(mut guard) = self.shared.mdns.lock() {
            if let Some(m) = guard.take() {
                m.shutdown();
            }
        }
    }
}

pub fn spawn_lan_transport(
    local_device_id: DeviceId,
    local_user_id_hash_hex: String,
    config: LanTransportConfig,
) -> Result<(LanTransportHandle, mpsc::Receiver<LanTransportEvent>), TransportError> {
    let client_tls = build_lan_opportunistic_client_tls_config()?;
    let client_connector = TlsConnector::from(client_tls);

    let (listener, local_addr, server_acceptor) = if config.listen_enabled && !config.relay_only {
        let std_listener = std::net::TcpListener::bind(config.listen_addr)?;
        std_listener.set_nonblocking(true)?;
        let bound = std_listener.local_addr()?;
        let tokio_listener = TcpListener::from_std(std_listener)?;
        let server_tls = build_lan_server_tls_config()?;
        (
            Some(tokio_listener),
            Some(bound),
            Some(TlsAcceptor::from(server_tls)),
        )
    } else {
        (None, None, None)
    };

    let (event_tx, event_rx) = mpsc::channel(1024);

    let mdns_handle = if config.enable_mdns && !config.relay_only {
        let (mdns_tx, mut mdns_rx) = mpsc::channel::<MdnsEvent>(256);
        let adv = local_addr.map(|addr| MdnsAdvertisement {
            device_id: local_device_id,
            user_id_hash_hex: local_user_id_hash_hex,
            listen_addr: addr,
            protocol_version: axon_wire::PROTOCOL_VERSION,
        });
        match MdnsHandle::start(local_device_id, adv, mdns_tx) {
            Ok(h) => {
                let fwd_tx = event_tx.clone();
                tokio::spawn(async move {
                    while let Some(ev) = mdns_rx.recv().await {
                        let mapped = match ev {
                            MdnsEvent::PeerResolved(p) => LanTransportEvent::PeerDiscovered(p),
                            MdnsEvent::PeerRemoved { device_id } => {
                                LanTransportEvent::PeerDiscoveryRemoved(device_id)
                            }
                        };
                        if fwd_tx.send(mapped).await.is_err() {
                            break;
                        }
                    }
                });
                Some(h)
            }
            Err(e) => {
                warn!("mDNS unavailable on this host, falling back to static LAN/relay: {e}");
                None
            }
        }
    } else {
        None
    };

    let shared = Arc::new(LanShared {
        relay_only: AtomicBool::new(config.relay_only),
        config,
        local_addr,
        client_connector,
        conns: Mutex::new(HashMap::new()),
        blacklist: Mutex::new(HashMap::new()),
        next_conn_id: AtomicU64::new(1),
        shutdown: AtomicBool::new(false),
        shutdown_notify: Notify::new(),
        event_tx,
        mdns: Mutex::new(mdns_handle),
    });

    if let (Some(tcp_listener), Some(acceptor)) = (listener, server_acceptor) {
        let shared_accept = Arc::clone(&shared);
        info!(
            device = %local_device_id,
            listen = ?local_addr,
            "LAN direct transport listening (TLS 1.3, 256 KiB frame cap)"
        );
        tokio::spawn(run_accept_loop(shared_accept, tcp_listener, acceptor));
    }

    Ok((LanTransportHandle { shared }, event_rx))
}

async fn run_accept_loop(shared: Arc<LanShared>, listener: TcpListener, acceptor: TlsAcceptor) {
    loop {
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }
        let accepted = tokio::select! {
            _ = shared.shutdown_notify.notified() => break,
            res = listener.accept() => res,
        };
        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                debug!("LAN accept error: {e}");
                continue;
            }
        };
        if shared.relay_only.load(Ordering::Acquire) {
            continue;
        }
        let _ = stream.set_nodelay(true);
        let conn_id = shared.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let shared_conn = Arc::clone(&shared);
        let acceptor_conn = acceptor.clone();
        tokio::spawn(async move {
            let tls_res =
                tokio::time::timeout(Duration::from_secs(5), acceptor_conn.accept(stream)).await;
            let tls = match tls_res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    debug!(%peer_addr, "LAN inbound TLS handshake failed: {e}");
                    return;
                }
                Err(_) => {
                    debug!(%peer_addr, "LAN inbound TLS handshake timeout");
                    return;
                }
            };
            drive_lan_stream(shared_conn, conn_id, peer_addr, None, false, tls).await;
        });
    }
}

async fn run_outbound_connection(
    shared: Arc<LanShared>,
    conn_id: u64,
    expected_peer: DeviceId,
    addr: SocketAddr,
) {
    let tcp =
        match tokio::time::timeout(shared.config.connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                debug!(%addr, peer = %expected_peer, "LAN TCP connect failed: {e}");
                let _ = shared
                    .event_tx
                    .send(LanTransportEvent::Disconnected {
                        conn_id,
                        peer_addr: addr,
                        reason: format!("tcp connect failed: {e}"),
                    })
                    .await;
                return;
            }
            Err(_) => {
                debug!(%addr, peer = %expected_peer, "LAN TCP connect timeout");
                let _ = shared
                    .event_tx
                    .send(LanTransportEvent::Disconnected {
                        conn_id,
                        peer_addr: addr,
                        reason: "tcp connect timeout".to_string(),
                    })
                    .await;
                return;
            }
        };
    let _ = tcp.set_nodelay(true);
    let Ok(server_name) = ServerName::try_from("axon.lan".to_string()) else {
        return;
    };
    let tls = match tokio::time::timeout(
        shared.config.connect_timeout * 2,
        shared.client_connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            debug!(%addr, peer = %expected_peer, "LAN TLS connect failed: {e}");
            let _ = shared
                .event_tx
                .send(LanTransportEvent::Disconnected {
                    conn_id,
                    peer_addr: addr,
                    reason: format!("tls connect failed: {e}"),
                })
                .await;
            return;
        }
        Err(_) => {
            debug!(%addr, peer = %expected_peer, "LAN TLS connect timeout");
            let _ = shared
                .event_tx
                .send(LanTransportEvent::Disconnected {
                    conn_id,
                    peer_addr: addr,
                    reason: "tls connect timeout".to_string(),
                })
                .await;
            return;
        }
    };

    drive_lan_stream(shared, conn_id, addr, Some(expected_peer), true, tls).await;
}

async fn drive_lan_stream<S>(
    shared: Arc<LanShared>,
    conn_id: u64,
    peer_addr: SocketAddr,
    expected_peer: Option<DeviceId>,
    outbound: bool,
    stream: S,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx): (PrioritySender<OuterFrame>, PriorityReceiver<OuterFrame>) =
        priority_channel([256, 512, 512, 256]);
    let conn = Arc::new(ActiveLanConn {
        outbound: out_tx,
        close_reason: Mutex::new(None),
        close_notify: Notify::new(),
    });
    if let Ok(mut map) = shared.conns.lock() {
        map.insert(conn_id, Arc::clone(&conn));
    }

    if shared
        .event_tx
        .send(LanTransportEvent::Connected {
            conn_id,
            peer_addr,
            expected_peer,
            outbound,
        })
        .await
        .is_err()
    {
        if let Ok(mut map) = shared.conns.lock() {
            map.remove(&conn_id);
        }
        return;
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut frame_reader = OuterFrameReader::new(MAX_FRAME_PAYLOAD);
    let mut next_ping_at = tokio::time::Instant::now() + shared.config.heartbeat_interval;
    let mut pending_ping: Option<(u64, tokio::time::Instant)> = None;
    let mut ping_seq = 1u64;

    let close_reason_str: String = loop {
        if shared.shutdown.load(Ordering::Acquire) || conn.reason().is_some() {
            let reason = conn.reason().unwrap_or(GoAwayReason::NormalShutdown);
            let ga = GoAway {
                reason_code: reason.as_u16(),
                message: Some("lan connection closed".to_string()),
            };
            if let Ok(payload) = encode_cbor(&ga) {
                if let Ok(f) = OuterFrame::new(
                    FrameType::GoAway,
                    Priority::P0,
                    FrameFlags::EMPTY,
                    0,
                    payload,
                ) {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        write_outer_frame(&mut writer, &f, MAX_FRAME_PAYLOAD),
                    )
                    .await;
                }
            }
            break format!("closed ({reason:?})");
        }

        let ping_wake = match pending_ping {
            Some((_, sent_at)) => sent_at + shared.config.heartbeat_timeout,
            None => next_ping_at,
        };

        tokio::select! {
            _ = shared.shutdown_notify.notified() => {
                continue;
            }
            _ = conn.close_notify.notified() => {
                continue;
            }
            _ = tokio::time::sleep_until(ping_wake) => {
                if let Some((_, sent_at)) = pending_ping {
                    if sent_at.elapsed() >= shared.config.heartbeat_timeout {
                        break "lan heartbeat timeout".to_string();
                    }
                } else {
                    let token = ping_seq;
                    ping_seq = ping_seq.wrapping_add(1);
                    match OuterFrame::new(
                        FrameType::Ping,
                        Priority::P0,
                        FrameFlags::EMPTY,
                        0,
                        encode_ping_token(token),
                    ) {
                        Ok(ping) => {
                            match tokio::time::timeout(
                                Duration::from_secs(5),
                                write_outer_frame(&mut writer, &ping, MAX_FRAME_PAYLOAD),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => break format!("lan ping write error: {e}"),
                                Err(_) => break "lan ping write timeout".to_string(),
                            }
                            let sent_now = tokio::time::Instant::now();
                            pending_ping = Some((token, sent_now));
                            next_ping_at = sent_now + shared.config.heartbeat_interval;
                        }
                        Err(e) => break e.to_string(),
                    }
                }
            }
            maybe_out = out_rx.recv() => {
                let Some((_prio, frame)) = maybe_out else {
                    continue;
                };
                match tokio::time::timeout(
                    Duration::from_secs(5),
                    write_outer_frame(&mut writer, &frame, MAX_FRAME_PAYLOAD),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => break format!("lan write error: {e}"),
                    Err(_) => break "lan write timeout".to_string(),
                }
            }
            read_res = frame_reader.read_frame(&mut reader) => {
                let frame = match read_res {
                    Ok(f) => f,
                    Err(e) => break format!("lan read error: {e}"),
                };
                match frame.header.frame_type {
                    FrameType::Ping => {
                        if let Ok(token) = decode_ping_token(&frame.payload) {
                            if let Ok(pong) = OuterFrame::new(
                                FrameType::Pong,
                                Priority::P0,
                                FrameFlags::EMPTY,
                                frame.header.correlation_id,
                                encode_ping_token(token),
                            ) {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    write_outer_frame(&mut writer, &pong, MAX_FRAME_PAYLOAD),
                                )
                                .await;
                            }
                        }
                    }
                    FrameType::Pong => {
                        if let Ok(token) = decode_ping_token(&frame.payload) {
                            if let Some((expected, _)) = pending_ping {
                                if token == expected {
                                    pending_ping = None;
                                }
                            }
                        }
                    }
                    FrameType::LanHandshake => {
                        match LanHandshake::decode(&frame.payload) {
                            Ok(handshake) => {
                                if shared
                                    .event_tx
                                    .send(LanTransportEvent::HandshakeFrame {
                                        conn_id,
                                        peer_addr,
                                        handshake,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break "event channel closed".to_string();
                                }
                            }
                            Err(e) => break format!("invalid LAN_HANDSHAKE: {e}"),
                        }
                    }
                    FrameType::LanTransport => {
                        match LanTransport::decode(&frame.payload) {
                            Ok(lan_frame) => {
                                if shared
                                    .event_tx
                                    .send(LanTransportEvent::TransportFrame {
                                        conn_id,
                                        frame: lan_frame,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break "event channel closed".to_string();
                                }
                            }
                            Err(e) => break format!("invalid LAN_TRANSPORT: {e}"),
                        }
                    }
                    FrameType::GoAway => {
                        let msg = decode_cbor::<GoAway>(&frame.payload)
                            .ok()
                            .map(|ga| format!("GOAWAY code={} msg={:?}", ga.reason_code, ga.message))
                            .unwrap_or_else(|| "GOAWAY".to_string());
                        break msg;
                    }
                    other => {
                        debug!(conn_id, "ignoring unexpected LAN outer frame: {other:?}");
                    }
                }
            }
        }
    };

    if let Ok(mut map) = shared.conns.lock() {
        map.remove(&conn_id);
    }
    let _ = shared
        .event_tx
        .send(LanTransportEvent::Disconnected {
            conn_id,
            peer_addr,
            reason: close_reason_str,
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axon_wire::NoisePatternKind;

    #[tokio::test]
    async fn lan_transport_loopback_handshake_and_blacklist() {
        let dev_a = DeviceId::from_bytes([0x11; 16]);
        let dev_b = DeviceId::from_bytes([0x22; 16]);

        let cfg_b = LanTransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            enable_mdns: false,
            ..Default::default()
        };
        let (lan_b, mut rx_b) =
            spawn_lan_transport(dev_b, "0000000000000000".to_string(), cfg_b).unwrap();
        let addr_b = lan_b.local_addr().unwrap();

        let cfg_a = LanTransportConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            enable_mdns: false,
            ..Default::default()
        };
        let (lan_a, mut rx_a) =
            spawn_lan_transport(dev_a, "0000000000000000".to_string(), cfg_a).unwrap();

        let cid_a = lan_a.connect_peer(dev_b, addr_b).unwrap();
        let ev_a = tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ev_a,
            LanTransportEvent::Connected {
                conn_id,
                outbound: true,
                ..
            } if conn_id == cid_a
        ));

        let ev_b = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ev_b,
            LanTransportEvent::Connected {
                outbound: false,
                ..
            }
        ));

        let hs = LanHandshake {
            session_epoch: 77,
            sender_device_id: dev_a,
            pattern: NoisePatternKind::Xx,
            step: 1,
            message: b"hello-lan".to_vec(),
        };
        lan_a.send_handshake(cid_a, &hs).unwrap();

        let hs_ev_b = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        match hs_ev_b {
            LanTransportEvent::HandshakeFrame { handshake, .. } => assert_eq!(handshake, hs),
            other => panic!("unexpected event: {other:?}"),
        }

        lan_a.blacklist_addr(addr_b);
        assert!(lan_a.is_blacklisted(addr_b));
        assert!(matches!(
            lan_a.connect_peer(dev_b, addr_b),
            Err(TransportError::Blacklisted(_))
        ));

        lan_a.shutdown();
        lan_b.shutdown();
    }
}

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use axon_relay_core::{
    PriorityQueue, PriorityQueueCaps, QuotaTemplate, RelayCoreError, RelayIdentityKey, RelayState,
    TokenBucket,
};
use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::{
    decode_ping_token, encode_ping_token, DeviceId, DeviceRevocation, FrameFlags, FrameType,
    GoAway, GoAwayReason, MailboxAck, MailboxAckResp, MailboxPull, MailboxPullDone, OuterFrame,
    OuterHeader, Priority, RelayAuth, RelayAuthResp, RelayAuthStatus, RelayHello, RelayReceipt,
    RelayReceiptStatus, RelayRevokeResp, RelayRevokeStatus, RouteUnicast, UserId, WireError,
    OUTER_HEADER_LEN, PROTOCOL_VERSION, RELAY_MAX_FRAME_PAYLOAD,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use x509_parser::prelude::FromDer;

use crate::persist::RelayPersistence;

#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub listen_addr: SocketAddr,
    pub identity_seed: Option<[u8; 32]>,
    pub tls_cert_pem: Option<Vec<u8>>,
    pub tls_key_pem: Option<Vec<u8>>,
    pub self_signed_sans: Vec<String>,
    pub invites: Vec<(String, u32, QuotaTemplate)>,
    pub persistence_db_path: Option<PathBuf>,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            identity_seed: None,
            tls_cert_pem: None,
            tls_key_pem: None,
            self_signed_sans: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            invites: Vec::new(),
            persistence_db_path: None,
        }
    }
}

pub struct RunningRelay {
    pub addr: SocketAddr,
    pub relay_pub_key: [u8; 32],
    pub spki_sha256: [u8; 32],
    pub cert_pem: String,
    state: Arc<Mutex<RelayState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl RunningRelay {
    pub fn add_invite(&self, code: impl Into<String>, quota: QuotaTemplate, uses: u32) {
        if let Ok(mut guard) = self.state.lock() {
            guard.add_invite(code, quota, uses);
        }
    }

    pub fn metrics(&self) -> axon_relay_core::RelayMetrics {
        self.state
            .lock()
            .map(|s| s.metrics.clone())
            .unwrap_or_default()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
    }
}

struct OutboundPeer {
    conn_id: u64,
    queue: Mutex<PriorityQueue<OuterFrame>>,
    notify: Notify,
    kick_notify: Notify,
    kicked_reason: Mutex<Option<GoAwayReason>>,
}

impl OutboundPeer {
    fn new(conn_id: u64) -> Self {
        Self {
            conn_id,
            queue: Mutex::new(PriorityQueue::new(PriorityQueueCaps::default())),
            notify: Notify::new(),
            kick_notify: Notify::new(),
            kicked_reason: Mutex::new(None),
        }
    }

    fn try_enqueue(&self, priority: Priority, frame: OuterFrame) -> Result<(), RelayCoreError> {
        let mut q = self
            .queue
            .lock()
            .map_err(|_| RelayCoreError::QueueFull(priority))?;
        q.try_push(priority, frame)?;
        drop(q);
        self.notify.notify_one();
        Ok(())
    }

    fn pop(&self) -> Option<(Priority, OuterFrame)> {
        self.queue.lock().ok().and_then(|mut q| q.pop())
    }

    fn kick(&self, reason: GoAwayReason) {
        if let Ok(mut r) = self.kicked_reason.lock() {
            if r.is_none() {
                *r = Some(reason);
            }
        }
        self.kick_notify.notify_waiters();
        self.notify.notify_waiters();
    }

    fn kicked(&self) -> Option<GoAwayReason> {
        self.kicked_reason.lock().ok().and_then(|r| *r)
    }
}

struct SharedRelay {
    state: Arc<Mutex<RelayState>>,
    persist: Option<Mutex<RelayPersistence>>,
    peers: Mutex<HashMap<DeviceId, Arc<OutboundPeer>>>,
    ip_buckets: Mutex<HashMap<std::net::IpAddr, TokenBucket>>,
    next_conn_id: std::sync::atomic::AtomicU64,
}

impl SharedRelay {
    fn check_ip_connect_limit(&self, ip: std::net::IpAddr) -> bool {
        let Ok(mut map) = self.ip_buckets.lock() else {
            return true;
        };
        if map.len() > 4096 {
            map.clear();
        }
        let bucket = map
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(60.0, 20.0));
        bucket.try_consume(1.0)
    }

    fn register_peer(&self, device_id: DeviceId, peer: Arc<OutboundPeer>) {
        if let Ok(mut map) = self.peers.lock() {
            if let Some(prev) = map.insert(device_id, peer) {
                prev.kick(GoAwayReason::ReplacedByNewConn);
            }
        }
    }

    fn unregister_peer(&self, device_id: DeviceId, conn_id: u64) {
        let removed = if let Ok(mut map) = self.peers.lock() {
            if map.get(&device_id).is_some_and(|p| p.conn_id == conn_id) {
                map.remove(&device_id);
                true
            } else {
                false
            }
        } else {
            false
        };
        if removed {
            if let Ok(mut st) = self.state.lock() {
                st.mark_disconnected(device_id);
            }
        }
    }

    fn lookup_peer(&self, device_id: DeviceId) -> Option<Arc<OutboundPeer>> {
        self.peers
            .lock()
            .ok()
            .and_then(|map| map.get(&device_id).cloned())
    }

    fn kick_device(&self, device_id: DeviceId, reason: GoAwayReason) {
        let peer = self
            .peers
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&device_id));
        if let Some(p) = peer {
            p.kick(reason);
        }
    }
}

pub fn generate_self_signed_tls_pem(sans: &[String]) -> Result<(Vec<u8>, Vec<u8>)> {
    let certified = rcgen::generate_simple_self_signed(sans.to_vec())
        .context("generate self-signed relay TLS cert")?;
    let cert_pem = certified.cert.pem().into_bytes();
    let key_pem = certified.signing_key.serialize_pem().into_bytes();
    Ok((cert_pem, key_pem))
}

pub async fn start_relay_server(config: RelayServerConfig) -> Result<RunningRelay> {
    let identity = match config.identity_seed {
        Some(seed) => RelayIdentityKey::from_secret_bytes(&seed),
        None => RelayIdentityKey::generate()?,
    };
    let relay_pub_key = identity.public_key_bytes();

    let mut relay_state = RelayState::new(identity);
    let persist = match &config.persistence_db_path {
        Some(path) => {
            let db = RelayPersistence::open(path)?;
            db.load_into(&mut relay_state, unix_now())?;
            Some(Mutex::new(db))
        }
        None => None,
    };
    for (code, uses, quota) in config.invites {
        relay_state.add_invite(code, quota, uses);
    }
    let state = Arc::new(Mutex::new(relay_state));

    let (tls_cfg, spki_sha256, cert_pem) = match (&config.tls_cert_pem, &config.tls_key_pem) {
        (Some(cert_pem_bytes), Some(key_pem_bytes)) => {
            let mut cert_cur = std::io::Cursor::new(cert_pem_bytes);
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cur)
                .collect::<std::result::Result<Vec<_>, _>>()
                .context("parse relay TLS certificate PEM")?;
            let leaf = certs
                .first()
                .ok_or_else(|| anyhow!("TLS certificate PEM is empty"))?;
            let spki = extract_spki_sha256(leaf.as_ref())?;

            let mut key_cur = std::io::Cursor::new(key_pem_bytes);
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cur)
                .context("parse relay TLS private key PEM")?
                .ok_or_else(|| anyhow!("TLS private key PEM is empty"))?;

            let cfg = build_tls13_server_config(certs, key)?;
            let pem_str = String::from_utf8_lossy(cert_pem_bytes).into_owned();
            (cfg, spki, pem_str)
        }
        (None, None) => {
            let certified = rcgen::generate_simple_self_signed(config.self_signed_sans.clone())
                .context("generate self-signed relay TLS cert")?;
            let cert_pem = certified.cert.pem();
            let cert_der = certified.cert.der().clone();
            let spki = extract_spki_sha256(cert_der.as_ref())?;
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certified.signing_key.serialize_der(),
            ));
            let cfg = build_tls13_server_config(vec![cert_der], key_der)?;
            (cfg, spki, cert_pem)
        }
        _ => {
            return Err(anyhow!(
                "both tls_cert_pem and tls_key_pem must be provided"
            ))
        }
    };

    let listener = TcpListener::bind(config.listen_addr).await?;
    let bound_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_cfg);

    let shared = Arc::new(SharedRelay {
        state: Arc::clone(&state),
        persist,
        peers: Mutex::new(HashMap::new()),
        ip_buckets: Mutex::new(HashMap::new()),
        next_conn_id: std::sync::atomic::AtomicU64::new(1),
    });

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let shared_loop = Arc::clone(&shared);

    let join = tokio::spawn(async move {
        info!(%bound_addr, "axon-relay listening (TLS 1.3, 16 KiB frame cap)");
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    info!("axon-relay shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(v) => v,
                        Err(e) => {
                            warn!("relay accept error: {e}");
                            continue;
                        }
                    };
                    if !shared_loop.check_ip_connect_limit(peer_addr.ip()) {
                        debug!(%peer_addr, "rate-limited incoming TCP connection");
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let shared_conn = Arc::clone(&shared_loop);
                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(stream, peer_addr, acceptor, shared_conn).await {
                            debug!(%peer_addr, "relay connection closed: {e}");
                        }
                    });
                }
            }
        }

        if let Ok(mut map) = shared_loop.peers.lock() {
            for (_, p) in map.drain() {
                p.kick(GoAwayReason::NormalShutdown);
            }
        }
    });

    Ok(RunningRelay {
        addr: bound_addr,
        relay_pub_key,
        spki_sha256,
        cert_pem,
        state,
        shutdown_tx: Some(shutdown_tx),
        join,
    })
}

fn build_tls13_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure TLS 1.3")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("install server TLS certificate")?;
    Ok(Arc::new(cfg))
}

fn extract_spki_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| anyhow!("X.509 parse failed: {e}"))?;
    let digest = Sha256::digest(cert.public_key().raw);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    shared: Arc<SharedRelay>,
) -> Result<()> {
    let mut tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
        .await
        .context("TLS handshake timeout")?
        .context("TLS handshake failed")?;

    let hello_frame =
        match tokio::time::timeout(Duration::from_secs(10), read_relay_frame(&mut tls)).await {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => {
                let reason = map_wire_err_to_goaway(&e);
                let _ = send_goaway(&mut tls, reason, &e.to_string()).await;
                return Err(e.into());
            }
            Err(_) => return Err(anyhow!("RELAY_HELLO timeout")),
        };

    if hello_frame.header.frame_type != FrameType::RelayHello {
        let _ = send_goaway(
            &mut tls,
            GoAwayReason::ProtocolError,
            "expected RELAY_HELLO",
        )
        .await;
        return Err(anyhow!("expected RELAY_HELLO"));
    }
    let hello: RelayHello = decode_cbor(&hello_frame.payload)?;
    if hello.protocol_version != PROTOCOL_VERSION {
        let _ = send_goaway(
            &mut tls,
            GoAwayReason::UnsupportedVersion,
            "unsupported protocol version",
        )
        .await;
        return Err(anyhow!("unsupported protocol version"));
    }

    let now = unix_now();

    let challenge = {
        let st = shared.state.lock().map_err(|_| anyhow!("state poisoned"))?;
        st.issue_challenge(hello.device_id, now)?
    };
    let ch_frame = OuterFrame::new(
        FrameType::RelayChallenge,
        Priority::P0,
        FrameFlags::EMPTY,
        hello_frame.header.correlation_id,
        encode_cbor(&challenge)?,
    )?;
    write_relay_frame(&mut tls, &ch_frame).await?;

    let auth_frame = tokio::time::timeout(Duration::from_secs(10), read_relay_frame(&mut tls))
        .await
        .context("RELAY_AUTH timeout")??;
    if auth_frame.header.frame_type != FrameType::RelayAuth {
        let _ = send_goaway(&mut tls, GoAwayReason::ProtocolError, "expected RELAY_AUTH").await;
        return Err(anyhow!("expected RELAY_AUTH"));
    }
    let auth: RelayAuth = decode_cbor(&auth_frame.payload)?;

    let auth_result = {
        let mut st = shared.state.lock().map_err(|_| anyhow!("state poisoned"))?;
        st.authenticate_device(
            hello.device_id,
            &challenge.challenge_nonce,
            &auth,
            unix_now(),
        )
    };

    let outcome = match auth_result {
        Ok(o) => o,
        Err(RelayCoreError::AuthRejected { status, reason }) => {
            let resp = RelayAuthResp {
                status: status.as_u16(),
                effective_max_frame_payload: RELAY_MAX_FRAME_PAYLOAD as u32,
                p3_rate_limit_bps: 0,
                pending_mailbox_count: 0,
                message: Some(reason.clone()),
            };
            let f = OuterFrame::new(
                FrameType::RelayAuthResp,
                Priority::P0,
                FrameFlags::EMPTY,
                auth_frame.header.correlation_id,
                encode_cbor(&resp)?,
            )?;
            let _ = write_relay_frame(&mut tls, &f).await;
            return Err(anyhow!("auth rejected: {reason}"));
        }
        Err(e) => return Err(e.into()),
    };

    if outcome.newly_registered {
        if let Some(ref db_lock) = shared.persist {
            if let Ok(db) = db_lock.lock() {
                db.save_user(outcome.user_id, &auth.user_pub_key, outcome.quota);
            }
        }
    }

    let pending_mailbox_count = shared
        .state
        .lock()
        .map(|mut s| s.pending_mailbox_count(outcome.device_id, unix_now()))
        .unwrap_or(0);

    let effective_max = (outcome.quota.max_frame_payload as usize)
        .min(hello.max_frame_payload as usize)
        .clamp(1024, RELAY_MAX_FRAME_PAYLOAD);

    let resp = RelayAuthResp {
        status: RelayAuthStatus::Ok.as_u16(),
        effective_max_frame_payload: effective_max as u32,
        p3_rate_limit_bps: outcome.quota.p3_rate_limit_bps,
        pending_mailbox_count,
        message: None,
    };
    let resp_frame = OuterFrame::new(
        FrameType::RelayAuthResp,
        Priority::P0,
        FrameFlags::EMPTY,
        auth_frame.header.correlation_id,
        encode_cbor(&resp)?,
    )?;
    write_relay_frame(&mut tls, &resp_frame).await?;

    let conn_id = shared
        .next_conn_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let peer_handle = Arc::new(OutboundPeer::new(conn_id));
    shared.register_peer(outcome.device_id, Arc::clone(&peer_handle));

    info!(
        %peer_addr,
        device = %outcome.device_id,
        user = %outcome.user_id,
        "relay client authenticated"
    );

    let result = run_authenticated_session(
        tls,
        outcome.user_id,
        outcome.device_id,
        Arc::clone(&peer_handle),
        Arc::clone(&shared),
    )
    .await;

    shared.unregister_peer(outcome.device_id, conn_id);
    result
}

async fn run_authenticated_session(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    user_id: UserId,
    device_id: DeviceId,
    peer_handle: Arc<OutboundPeer>,
    shared: Arc<SharedRelay>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(tls);

    let writer_peer = Arc::clone(&peer_handle);
    let writer_task = tokio::spawn(async move {
        loop {
            if let Some(reason) = writer_peer.kicked() {
                let _ = send_goaway(&mut writer, reason, "disconnected by relay").await;
                let _ = writer.shutdown().await;
                break;
            }
            if let Some((_prio, frame)) = writer_peer.pop() {
                if write_relay_frame(&mut writer, &frame).await.is_err() {
                    break;
                }
                continue;
            }
            tokio::select! {
                _ = writer_peer.notify.notified() => {}
                _ = writer_peer.kick_notify.notified() => {
                    if let Some(reason) = writer_peer.kicked() {
                        let _ = send_goaway(&mut writer, reason, "disconnected by relay").await;
                        let _ = writer.shutdown().await;
                    }
                    break;
                }
            }
        }
    });

    let read_res: Result<()> = async {
        loop {
            let frame = tokio::select! {
                _ = peer_handle.kick_notify.notified() => {
                    return Ok(());
                }
                res = read_relay_frame(&mut reader) => {
                    match res {
                        Ok(f) => f,
                        Err(e) => {
                            let reason = map_wire_err_to_goaway(&e);
                            peer_handle.kick(reason);
                            return Err(e.into());
                        }
                    }
                }
            };

            match frame.header.frame_type {
                FrameType::Ping => {
                    let token = decode_ping_token(&frame.payload)?;
                    let pong = OuterFrame::new(
                        FrameType::Pong,
                        Priority::P0,
                        FrameFlags::EMPTY,
                        frame.header.correlation_id,
                        encode_ping_token(token),
                    )?;
                    let _ = peer_handle.try_enqueue(Priority::P0, pong);
                }
                FrameType::Pong => {}
                FrameType::RouteUnicast => {
                    let route = RouteUnicast::decode(&frame.payload)?;

                    let spoof_check = {
                        let mut st = shared.state.lock().map_err(|_| anyhow!("state poisoned"))?;
                        st.validate_unicast_source(device_id, &route)
                    };
                    if let Err(RelayCoreError::SpoofedSource { .. }) = spoof_check {
                        warn!(
                            device = %device_id,
                            claimed = %route.source_device_id,
                            "disconnecting peer for spoofed source_device_id"
                        );
                        peer_handle.kick(GoAwayReason::SpoofedSource);
                        return Err(anyhow!("spoofed source_device_id"));
                    }

                    if frame.header.priority == Priority::P3 {
                        let allowed = {
                            let mut st =
                                shared.state.lock().map_err(|_| anyhow!("state poisoned"))?;
                            st.check_p3_rate_limit(device_id, frame.payload.len())
                        };
                        if !allowed {
                            let receipt = RelayReceipt {
                                msg_id: route.msg_id,
                                status: RelayReceiptStatus::Busy.as_u16(),
                                retry_after_ms: Some(250),
                            };
                            let rf = OuterFrame::new(
                                FrameType::RelayReceipt,
                                Priority::P0,
                                FrameFlags::EMPTY,
                                0,
                                encode_cbor(&receipt)?,
                            )?;
                            let _ = peer_handle.try_enqueue(Priority::P0, rf);
                            continue;
                        }
                    }

                    if let Some(target_peer) = shared.lookup_peer(route.target_device_id) {
                        match target_peer.try_enqueue(frame.header.priority, frame.clone()) {
                            Ok(()) => {
                                if let Ok(mut st) = shared.state.lock() {
                                    st.metrics.frames_forwarded[frame.header.priority.index()] += 1;
                                }
                            }
                            Err(RelayCoreError::QueueFull(_)) => {
                                if let Ok(mut st) = shared.state.lock() {
                                    st.metrics.frames_dropped_busy += 1;
                                }
                                let receipt = RelayReceipt {
                                    msg_id: route.msg_id,
                                    status: RelayReceiptStatus::Busy.as_u16(),
                                    retry_after_ms: Some(150),
                                };
                                let rf = OuterFrame::new(
                                    FrameType::RelayReceipt,
                                    Priority::P0,
                                    FrameFlags::EMPTY,
                                    0,
                                    encode_cbor(&receipt)?,
                                )?;
                                let _ = peer_handle.try_enqueue(Priority::P0, rf);
                            }
                            Err(_) => {}
                        }
                    } else if frame.header.flags.contains(FrameFlags::STORE_IF_OFFLINE) {
                        let store_res = {
                            let mut st =
                                shared.state.lock().map_err(|_| anyhow!("state poisoned"))?;
                            st.store_offline_frame(
                                user_id,
                                route.target_device_id,
                                route.msg_id,
                                frame.header.priority,
                                frame.payload.clone(),
                                route.ttl_sec,
                                unix_now(),
                            )
                        };
                        let status = match store_res {
                            Ok(stored) => {
                                if let Some(ref db_lock) = shared.persist {
                                    if let Ok(db) = db_lock.lock() {
                                        db.save_mailbox_item(&stored);
                                    }
                                }
                                RelayReceiptStatus::StoredOffline
                            }
                            Err(RelayCoreError::MailboxQuotaExceeded) => {
                                RelayReceiptStatus::QuotaExceeded
                            }
                            Err(_) => RelayReceiptStatus::TargetOffline,
                        };
                        let receipt = RelayReceipt {
                            msg_id: route.msg_id,
                            status: status.as_u16(),
                            retry_after_ms: None,
                        };
                        let rf = OuterFrame::new(
                            FrameType::RelayReceipt,
                            Priority::P0,
                            FrameFlags::EMPTY,
                            0,
                            encode_cbor(&receipt)?,
                        )?;
                        let _ = peer_handle.try_enqueue(Priority::P0, rf);
                    } else {
                        let receipt = RelayReceipt {
                            msg_id: route.msg_id,
                            status: RelayReceiptStatus::TargetOffline.as_u16(),
                            retry_after_ms: None,
                        };
                        let rf = OuterFrame::new(
                            FrameType::RelayReceipt,
                            Priority::P0,
                            FrameFlags::EMPTY,
                            0,
                            encode_cbor(&receipt)?,
                        )?;
                        let _ = peer_handle.try_enqueue(Priority::P0, rf);
                    }
                }
                FrameType::MailboxPull => {
                    let req: MailboxPull = decode_cbor(&frame.payload)?;
                    let (items, has_more, last_seq, remaining_count) = {
                        let mut st = shared.state.lock().map_err(|_| anyhow!("state poisoned"))?;
                        st.pull_mailbox(device_id, req.after_seq, req.limit, unix_now())
                    };
                    let delivered_count = items.len() as u32;
                    for item in items {
                        if let Ok(rf) = OuterFrame::new(
                            FrameType::RouteUnicast,
                            item.priority,
                            FrameFlags::STORE_IF_OFFLINE,
                            frame.header.correlation_id,
                            item.raw_route_payload,
                        ) {
                            let _ = peer_handle.try_enqueue(item.priority, rf);
                        }
                    }
                    let done = MailboxPullDone {
                        delivered_count,
                        has_more,
                        last_seq,
                        remaining_count,
                    };
                    let df = OuterFrame::new(
                        FrameType::MailboxPullDone,
                        Priority::P3,
                        FrameFlags::EMPTY,
                        frame.header.correlation_id,
                        encode_cbor(&done)?,
                    )?;
                    let _ = peer_handle.try_enqueue(Priority::P3, df);
                }
                FrameType::MailboxAck => {
                    let req: MailboxAck = decode_cbor(&frame.payload)?;
                    let (deleted_count, remaining_count) = {
                        let mut st = shared.state.lock().map_err(|_| anyhow!("state poisoned"))?;
                        st.ack_mailbox(device_id, &req.msg_ids, unix_now())
                    };
                    if deleted_count > 0 {
                        if let Some(ref db_lock) = shared.persist {
                            if let Ok(db) = db_lock.lock() {
                                db.delete_mailbox_items(device_id, &req.msg_ids);
                            }
                        }
                    }
                    let resp = MailboxAckResp {
                        deleted_count,
                        remaining_count,
                    };
                    let rf = OuterFrame::new(
                        FrameType::MailboxAckResp,
                        Priority::P0,
                        FrameFlags::EMPTY,
                        frame.header.correlation_id,
                        encode_cbor(&resp)?,
                    )?;
                    let _ = peer_handle.try_enqueue(Priority::P0, rf);
                }
                FrameType::RelayRevoke => {
                    let rev: DeviceRevocation = decode_cbor(&frame.payload)?;
                    let res = {
                        let mut st = shared.state.lock().map_err(|_| anyhow!("state poisoned"))?;
                        st.apply_revocation(user_id, &rev)
                    };
                    match res {
                        Ok(revoked_dev) => {
                            if let Some(ref db_lock) = shared.persist {
                                if let Ok(db) = db_lock.lock() {
                                    db.save_revocation(user_id, revoked_dev, rev.seq);
                                }
                            }
                            info!(
                                user = %user_id,
                                revoked_device = %revoked_dev,
                                "applied device revocation on relay"
                            );
                            shared.kick_device(revoked_dev, GoAwayReason::DeviceRevoked);
                            let resp = RelayRevokeResp {
                                status: RelayRevokeStatus::Ok.as_u16(),
                                message: None,
                            };
                            let rf = OuterFrame::new(
                                FrameType::RelayRevokeResp,
                                Priority::P0,
                                FrameFlags::EMPTY,
                                frame.header.correlation_id,
                                encode_cbor(&resp)?,
                            )?;
                            let _ = peer_handle.try_enqueue(Priority::P0, rf);
                        }
                        Err(RelayCoreError::RevokeRejected { status, reason }) => {
                            let resp = RelayRevokeResp {
                                status: status.as_u16(),
                                message: Some(reason),
                            };
                            let rf = OuterFrame::new(
                                FrameType::RelayRevokeResp,
                                Priority::P0,
                                FrameFlags::EMPTY,
                                frame.header.correlation_id,
                                encode_cbor(&resp)?,
                            )?;
                            let _ = peer_handle.try_enqueue(Priority::P0, rf);
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                FrameType::GoAway => {
                    return Ok(());
                }
                other => {
                    debug!(device = %device_id, "unsupported outer frame type on relay: {other:?}");
                }
            }
        }
    }
    .await;

    peer_handle.kick(GoAwayReason::NormalShutdown);
    let _ = writer_task.await;
    read_res
}

async fn read_relay_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<OuterFrame, WireError> {
    let mut hdr_buf = [0u8; OUTER_HEADER_LEN];
    reader
        .read_exact(&mut hdr_buf)
        .await
        .map_err(|_| WireError::Truncated {
            expected: OUTER_HEADER_LEN,
            actual: 0,
        })?;
    let header = OuterHeader::decode(&hdr_buf, RELAY_MAX_FRAME_PAYLOAD)?;
    let mut payload = vec![0u8; header.payload_len as usize];
    if !payload.is_empty() {
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|_| WireError::Truncated {
                expected: header.payload_len as usize,
                actual: 0,
            })?;
    }
    Ok(OuterFrame { header, payload })
}

async fn write_relay_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &OuterFrame,
) -> Result<()> {
    let bytes = frame.encode(RELAY_MAX_FRAME_PAYLOAD)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn send_goaway<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reason: GoAwayReason,
    msg: &str,
) -> Result<()> {
    let ga = GoAway {
        reason_code: reason.as_u16(),
        message: Some(msg.to_string()),
    };
    let frame = OuterFrame::new(
        FrameType::GoAway,
        Priority::P0,
        FrameFlags::EMPTY,
        0,
        encode_cbor(&ga)?,
    )?;
    write_relay_frame(writer, &frame).await
}

fn map_wire_err_to_goaway(err: &WireError) -> GoAwayReason {
    match err {
        WireError::UnsupportedVersion(_) => GoAwayReason::UnsupportedVersion,
        WireError::PayloadTooLarge { .. } => GoAwayReason::FrameTooLarge,
        _ => GoAwayReason::ProtocolError,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::{
    decode_ping_token, encode_ping_token, relay_auth_signing_bytes, relay_challenge_signing_bytes,
    DeviceCert, DeviceRevocation, FrameFlags, FrameType, GoAway, GoAwayReason, MailboxAck,
    MailboxAckResp, MailboxPull, MailboxPullDone, MsgId, OuterFrame, Priority, RelayAuth,
    RelayAuthResp, RelayAuthStatus, RelayChallenge, RelayHello, RelayReceipt, RelayReceiptStatus,
    RelayRevokeResp, RouteUnicast, OUTER_HEADER_LEN, PROTOCOL_VERSION, RELAY_MAX_FRAME_PAYLOAD,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::framing::{read_outer_frame, write_outer_frame, OuterFrameReader};
use crate::priority::{priority_channel, PriorityReceiver, PrioritySender};
use crate::tls::{build_client_tls_config, RelayTlsMode};
use crate::TransportError;

pub trait RelayAuthSigner: Send + Sync + 'static {
    fn user_pub_key(&self) -> [u8; 32];
    fn device_cert(&self) -> DeviceCert;
    fn sign_relay_auth(&self, signing_bytes: &[u8]) -> [u8; 64];
    fn verify_relay_challenge(
        &self,
        relay_pub_key: &[u8; 32],
        signing_bytes: &[u8],
        sig: &[u8; 64],
    ) -> bool;
}

#[derive(Debug, Clone)]
pub struct RelayClientConfig {
    pub relay_addr: String,
    pub tls_mode: RelayTlsMode,

    pub expected_relay_pub_key: Option<[u8; 32]>,
    pub invite_code: Option<String>,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub reconnect_base: Duration,
    pub reconnect_max: Duration,
}

impl RelayClientConfig {
    pub fn new(relay_addr: impl Into<String>, tls_mode: RelayTlsMode) -> Self {
        Self {
            relay_addr: relay_addr.into(),
            tls_mode,
            expected_relay_pub_key: None,
            invite_code: None,
            heartbeat_interval: Duration::from_secs(25),
            heartbeat_timeout: Duration::from_secs(10),
            reconnect_base: Duration::from_millis(500),
            reconnect_max: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone)]
pub enum TransportEvent {
    Connected(RelayAuthResp),
    Disconnected(String),
    RouteUnicast(RouteUnicast),
    Receipt(RelayReceipt),
    RevokeResp(RelayRevokeResp),
    MailboxPullDone(MailboxPullDone),
    MailboxAckResp(MailboxAckResp),
    GoAway(GoAway),
}

pub const MIN_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
pub const MAX_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(120);

#[derive(Clone)]
pub struct RelayClientHandle {
    outbound: PrioritySender<OuterFrame>,
    connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    connected_notify: Arc<Notify>,
    reconnect_gen: Arc<AtomicU64>,
    reconnect_notify: Arc<Notify>,
    heartbeat_ms: Arc<AtomicU64>,
    heartbeat_notify: Arc<Notify>,
    next_corr_id: Arc<AtomicU32>,
}

impl RelayClientHandle {
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub async fn wait_connected(&self, timeout: Duration) -> Result<(), TransportError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.is_connected() {
                return Ok(());
            }
            if self.shutdown.load(Ordering::Acquire) {
                return Err(TransportError::Closed);
            }
            let notified = self.connected_notify.notified();
            if self.is_connected() {
                return Ok(());
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(TransportError::Timeout);
            }
        }
    }

    pub fn send_frame(&self, priority: Priority, frame: OuterFrame) -> Result<(), TransportError> {
        self.outbound.try_send(priority, frame)
    }

    pub fn send_unicast(
        &self,
        priority: Priority,
        flags: FrameFlags,
        route: &RouteUnicast,
    ) -> Result<(), TransportError> {
        let frame = OuterFrame::new(FrameType::RouteUnicast, priority, flags, 0, route.encode())?;
        self.outbound.try_send(priority, frame)
    }

    pub fn send_revocation(&self, rev: &DeviceRevocation) -> Result<u32, TransportError> {
        let corr = self.next_corr_id.fetch_add(1, Ordering::Relaxed);
        let payload = encode_cbor(rev)?;
        let frame = OuterFrame::new(
            FrameType::RelayRevoke,
            Priority::P0,
            FrameFlags::EMPTY,
            corr,
            payload,
        )?;
        self.outbound.try_send(Priority::P0, frame)?;
        Ok(corr)
    }

    pub fn send_mailbox_pull(
        &self,
        limit: u32,
        after_seq: Option<u64>,
    ) -> Result<u32, TransportError> {
        let corr = self.next_corr_id.fetch_add(1, Ordering::Relaxed);
        let payload = encode_cbor(&MailboxPull { limit, after_seq })?;
        let frame = OuterFrame::new(
            FrameType::MailboxPull,
            Priority::P0,
            FrameFlags::EMPTY,
            corr,
            payload,
        )?;
        self.outbound.try_send(Priority::P0, frame)?;
        Ok(corr)
    }

    pub fn send_mailbox_ack(&self, msg_ids: Vec<MsgId>) -> Result<u32, TransportError> {
        let corr = self.next_corr_id.fetch_add(1, Ordering::Relaxed);
        let payload = encode_cbor(&MailboxAck { msg_ids })?;
        let frame = OuterFrame::new(
            FrameType::MailboxAck,
            Priority::P0,
            FrameFlags::EMPTY,
            corr,
            payload,
        )?;
        self.outbound.try_send(Priority::P0, frame)?;
        Ok(corr)
    }

    pub fn notify_network_changed(&self) {
        self.reconnect_gen.fetch_add(1, Ordering::AcqRel);
        self.reconnect_notify.notify_waiters();
    }

    pub fn set_heartbeat_interval(&self, interval: Duration) {
        let clamped = interval.clamp(MIN_HEARTBEAT_INTERVAL, MAX_HEARTBEAT_INTERVAL);
        self.heartbeat_ms
            .store(clamped.as_millis() as u64, Ordering::Release);
        self.heartbeat_notify.notify_waiters();
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_millis(self.heartbeat_ms.load(Ordering::Acquire))
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.outbound.close();
        self.shutdown_notify.notify_waiters();
        self.reconnect_notify.notify_waiters();
        self.heartbeat_notify.notify_waiters();
        self.connected_notify.notify_waiters();
    }
}

pub fn spawn_relay_client(
    config: RelayClientConfig,
    signer: Arc<dyn RelayAuthSigner>,
) -> Result<(RelayClientHandle, mpsc::Receiver<TransportEvent>), TransportError> {
    let tls_cfg = build_client_tls_config(&config.tls_mode)?;
    let server_name = config.tls_mode.server_name()?;
    let (outbound_tx, outbound_rx) = priority_channel([256, 512, 512, 128]);
    let (event_tx, event_rx) = mpsc::channel(1024);

    let connected = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    let connected_notify = Arc::new(Notify::new());
    let reconnect_gen = Arc::new(AtomicU64::new(0));
    let reconnect_notify = Arc::new(Notify::new());
    let initial_hb_ms = config
        .heartbeat_interval
        .clamp(MIN_HEARTBEAT_INTERVAL, MAX_HEARTBEAT_INTERVAL)
        .as_millis() as u64;
    let heartbeat_ms = Arc::new(AtomicU64::new(initial_hb_ms));
    let heartbeat_notify = Arc::new(Notify::new());

    let handle = RelayClientHandle {
        outbound: outbound_tx,
        connected: Arc::clone(&connected),
        shutdown: Arc::clone(&shutdown),
        shutdown_notify: Arc::clone(&shutdown_notify),
        connected_notify: Arc::clone(&connected_notify),
        reconnect_gen: Arc::clone(&reconnect_gen),
        reconnect_notify: Arc::clone(&reconnect_notify),
        heartbeat_ms: Arc::clone(&heartbeat_ms),
        heartbeat_notify: Arc::clone(&heartbeat_notify),
        next_corr_id: Arc::new(AtomicU32::new(10)),
    };

    tokio::spawn(run_relay_loop(
        config,
        tls_cfg,
        server_name,
        signer,
        outbound_rx,
        event_tx,
        connected,
        shutdown,
        shutdown_notify,
        connected_notify,
        reconnect_gen,
        reconnect_notify,
        heartbeat_ms,
        heartbeat_notify,
    ));

    Ok((handle, event_rx))
}

#[allow(clippy::too_many_arguments)]
async fn run_relay_loop(
    config: RelayClientConfig,
    tls_cfg: Arc<rustls::ClientConfig>,
    server_name: rustls_pki_types::ServerName<'static>,
    signer: Arc<dyn RelayAuthSigner>,
    mut outbound_rx: PriorityReceiver<OuterFrame>,
    event_tx: mpsc::Sender<TransportEvent>,
    connected: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    connected_notify: Arc<Notify>,
    reconnect_gen: Arc<AtomicU64>,
    reconnect_notify: Arc<Notify>,
    heartbeat_ms: Arc<AtomicU64>,
    heartbeat_notify: Arc<Notify>,
) {
    let connector = TlsConnector::from(tls_cfg);
    let mut backoff = config.reconnect_base;

    while !shutdown.load(Ordering::Acquire) {
        let seen_gen = reconnect_gen.load(Ordering::Acquire);
        match connect_and_run_once(
            &config,
            &connector,
            server_name.clone(),
            signer.as_ref(),
            &mut outbound_rx,
            &event_tx,
            &connected,
            &shutdown,
            &shutdown_notify,
            &connected_notify,
            seen_gen,
            &reconnect_gen,
            &reconnect_notify,
            &heartbeat_ms,
            &heartbeat_notify,
        )
        .await
        {
            Ok(LoopStop::Shutdown) => break,
            Ok(LoopStop::Revoked(reason)) => {
                warn!("relay revoked this device, stopping reconnect loop: {reason}");
                connected.store(false, Ordering::Release);
                let _ = event_tx.send(TransportEvent::Disconnected(reason)).await;
                break;
            }
            Ok(LoopStop::NetworkChanged) => {
                connected.store(false, Ordering::Release);
                let _ = event_tx
                    .send(TransportEvent::Disconnected("network changed".to_string()))
                    .await;
                debug!("relay network change signaled, reconnecting immediately");
                backoff = config.reconnect_base;
                continue;
            }
            Ok(LoopStop::Disconnected(reason)) => {
                connected.store(false, Ordering::Release);
                let _ = event_tx
                    .send(TransportEvent::Disconnected(reason.clone()))
                    .await;
                debug!("relay disconnected ({reason}), reconnecting after {backoff:?}");

                backoff = config.reconnect_base;
            }
            Err(TransportError::DeviceRevoked(reason)) => {
                warn!("relay auth rejected as revoked: {reason}");
                connected.store(false, Ordering::Release);
                let _ = event_tx.send(TransportEvent::Disconnected(reason)).await;
                break;
            }
            Err(e) => {
                connected.store(false, Ordering::Release);
                let msg = e.to_string();
                debug!("relay connect/run error ({msg}), backing off {backoff:?}");
                let _ = event_tx.send(TransportEvent::Disconnected(msg)).await;
            }
        }

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        if reconnect_gen.load(Ordering::Acquire) != seen_gen {
            backoff = config.reconnect_base;
            continue;
        }

        let sleep_dur = jitter_duration(backoff);
        let net_notified = reconnect_notify.notified();
        tokio::pin!(net_notified);
        if reconnect_gen.load(Ordering::Acquire) != seen_gen {
            backoff = config.reconnect_base;
            continue;
        }

        let mut fast_retry = false;
        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {}
            _ = &mut net_notified => {
                backoff = config.reconnect_base;
                fast_retry = true;
            }
            _ = shutdown_notify.notified() => break,
        }
        if !fast_retry {
            backoff = (backoff * 2).min(config.reconnect_max);
        }
    }

    connected.store(false, Ordering::Release);
}

enum LoopStop {
    Shutdown,
    Revoked(String),
    NetworkChanged,
    Disconnected(String),
}

async fn wait_for_interrupt(
    seen_gen: u64,
    reconnect_gen: &AtomicU64,
    reconnect_notify: &Notify,
    shutdown: &AtomicBool,
    shutdown_notify: &Notify,
) -> LoopStop {
    loop {
        if shutdown.load(Ordering::Acquire) {
            return LoopStop::Shutdown;
        }
        if reconnect_gen.load(Ordering::Acquire) != seen_gen {
            return LoopStop::NetworkChanged;
        }
        let shut = shutdown_notify.notified();
        let net = reconnect_notify.notified();
        tokio::pin!(shut);
        tokio::pin!(net);
        if shutdown.load(Ordering::Acquire) {
            return LoopStop::Shutdown;
        }
        if reconnect_gen.load(Ordering::Acquire) != seen_gen {
            return LoopStop::NetworkChanged;
        }
        tokio::select! {
            _ = &mut shut => {}
            _ = &mut net => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_run_once(
    config: &RelayClientConfig,
    connector: &TlsConnector,
    server_name: rustls_pki_types::ServerName<'static>,
    signer: &dyn RelayAuthSigner,
    outbound_rx: &mut PriorityReceiver<OuterFrame>,
    event_tx: &mpsc::Sender<TransportEvent>,
    connected: &Arc<AtomicBool>,
    shutdown: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
    connected_notify: &Arc<Notify>,
    seen_gen: u64,
    reconnect_gen: &Arc<AtomicU64>,
    reconnect_notify: &Arc<Notify>,
    heartbeat_ms: &Arc<AtomicU64>,
    heartbeat_notify: &Arc<Notify>,
) -> Result<LoopStop, TransportError> {
    let tcp = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&config.relay_addr)) => {
            res.map_err(|_| TransportError::Timeout)??
        }
        stop = wait_for_interrupt(seen_gen, reconnect_gen, reconnect_notify, shutdown, shutdown_notify) => {
            return Ok(stop);
        }
    };
    let _ = tcp.set_nodelay(true);
    let mut tls = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp)) => {
            res.map_err(|_| TransportError::Timeout)?
                .map_err(|e| TransportError::Tls(e.to_string()))?
        }
        stop = wait_for_interrupt(seen_gen, reconnect_gen, reconnect_notify, shutdown, shutdown_notify) => {
            return Ok(stop);
        }
    };

    let cert = signer.device_cert();
    let device_id = cert.device_id;

    let hello = RelayHello {
        protocol_version: PROTOCOL_VERSION,
        device_id,
        max_frame_payload: RELAY_MAX_FRAME_PAYLOAD as u32,
        capabilities: 0,
    };
    let hello_frame = OuterFrame::new(
        FrameType::RelayHello,
        Priority::P0,
        FrameFlags::EMPTY,
        1,
        encode_cbor(&hello)?,
    )?;
    tokio::select! {
        res = tokio::time::timeout(
            Duration::from_secs(10),
            write_outer_frame(&mut tls, &hello_frame, RELAY_MAX_FRAME_PAYLOAD),
        ) => {
            res.map_err(|_| TransportError::Timeout)??;
        }
        stop = wait_for_interrupt(seen_gen, reconnect_gen, reconnect_notify, shutdown, shutdown_notify) => {
            return Ok(stop);
        }
    }

    let ch_frame = tokio::select! {
        res = tokio::time::timeout(
            Duration::from_secs(10),
            read_outer_frame(&mut tls, RELAY_MAX_FRAME_PAYLOAD),
        ) => {
            res.map_err(|_| TransportError::Timeout)??
        }
        stop = wait_for_interrupt(seen_gen, reconnect_gen, reconnect_notify, shutdown, shutdown_notify) => {
            return Ok(stop);
        }
    };
    if ch_frame.header.frame_type == FrameType::GoAway {
        let ga: GoAway = decode_cbor(&ch_frame.payload)?;
        return Err(TransportError::AuthFailed(format!(
            "GOAWAY before challenge: code={} msg={:?}",
            ga.reason_code, ga.message
        )));
    }
    if ch_frame.header.frame_type != FrameType::RelayChallenge {
        return Err(TransportError::AuthFailed(format!(
            "expected RELAY_CHALLENGE, got {:?}",
            ch_frame.header.frame_type
        )));
    }
    let challenge: RelayChallenge = decode_cbor(&ch_frame.payload)?;

    if let Some(expected_pub) = config.expected_relay_pub_key {
        if challenge.relay_pub_key != expected_pub {
            return Err(TransportError::RelayIdentityMismatch(
                "relay Ed25519 identity public key does not match pinned key".to_string(),
            ));
        }
    }
    let relay_sig_bytes = relay_challenge_signing_bytes(
        &challenge.challenge_nonce,
        device_id,
        challenge.relay_timestamp,
    );
    if !signer.verify_relay_challenge(
        &challenge.relay_pub_key,
        &relay_sig_bytes,
        &challenge.relay_sig,
    ) {
        return Err(TransportError::RelayIdentityMismatch(
            "relay challenge Ed25519 signature invalid".to_string(),
        ));
    }

    let auth_signing = relay_auth_signing_bytes(
        &challenge.challenge_nonce,
        &challenge.relay_pub_key,
        device_id,
    );
    let client_sig = signer.sign_relay_auth(&auth_signing);
    let auth = RelayAuth {
        user_pub_key: signer.user_pub_key(),
        device_cert: cert,
        client_sig,
        invite_code: config.invite_code.clone(),
    };
    let auth_frame = OuterFrame::new(
        FrameType::RelayAuth,
        Priority::P0,
        FrameFlags::EMPTY,
        2,
        encode_cbor(&auth)?,
    )?;
    tokio::select! {
        res = tokio::time::timeout(
            Duration::from_secs(10),
            write_outer_frame(&mut tls, &auth_frame, RELAY_MAX_FRAME_PAYLOAD),
        ) => {
            res.map_err(|_| TransportError::Timeout)??;
        }
        stop = wait_for_interrupt(seen_gen, reconnect_gen, reconnect_notify, shutdown, shutdown_notify) => {
            return Ok(stop);
        }
    }

    let resp_frame = tokio::select! {
        res = tokio::time::timeout(
            Duration::from_secs(10),
            read_outer_frame(&mut tls, RELAY_MAX_FRAME_PAYLOAD),
        ) => {
            res.map_err(|_| TransportError::Timeout)??
        }
        stop = wait_for_interrupt(seen_gen, reconnect_gen, reconnect_notify, shutdown, shutdown_notify) => {
            return Ok(stop);
        }
    };
    if resp_frame.header.frame_type != FrameType::RelayAuthResp {
        return Err(TransportError::AuthFailed(format!(
            "expected RELAY_AUTH_RESP, got {:?}",
            resp_frame.header.frame_type
        )));
    }
    let auth_resp: RelayAuthResp = decode_cbor(&resp_frame.payload)?;
    let status = auth_resp.status_enum()?;
    if status != RelayAuthStatus::Ok {
        let msg = auth_resp.message.unwrap_or_else(|| format!("{status:?}"));
        if status == RelayAuthStatus::DeviceRevoked {
            return Err(TransportError::DeviceRevoked(msg));
        }
        return Err(TransportError::AuthFailed(msg));
    }

    let max_frame_payload =
        (auth_resp.effective_max_frame_payload as usize).min(RELAY_MAX_FRAME_PAYLOAD);
    let p3_rate_limit_bps = auth_resp.p3_rate_limit_bps as u64;

    connected.store(true, Ordering::Release);
    connected_notify.notify_waiters();
    info!(device = %device_id, relay = %config.relay_addr, "connected and authenticated to relay");
    let _ = event_tx.send(TransportEvent::Connected(auth_resp)).await;

    let (mut reader, mut writer) = tokio::io::split(tls);
    let mut frame_reader = OuterFrameReader::new(max_frame_payload);
    let mut pending_ping: Option<(u64, tokio::time::Instant)> = None;
    let mut ping_seq: u64 = 1;
    let mut p3_ready_at = tokio::time::Instant::now();
    let mut last_ping_base = tokio::time::Instant::now();
    let mut next_ping_at =
        last_ping_base + Duration::from_millis(heartbeat_ms.load(Ordering::Acquire));

    loop {
        if shutdown.load(Ordering::Acquire) {
            let ga = GoAway {
                reason_code: GoAwayReason::NormalShutdown.as_u16(),
                message: Some("client shutdown".to_string()),
            };
            if let Ok(payload) = encode_cbor(&ga) {
                if let Ok(frame) = OuterFrame::new(
                    FrameType::GoAway,
                    Priority::P0,
                    FrameFlags::EMPTY,
                    0,
                    payload,
                ) {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        write_outer_frame(&mut writer, &frame, max_frame_payload),
                    )
                    .await;
                }
            }
            return Ok(LoopStop::Shutdown);
        }

        if reconnect_gen.load(Ordering::Acquire) != seen_gen {
            return Ok(LoopStop::NetworkChanged);
        }

        let now = tokio::time::Instant::now();
        let allow_p3 = now >= p3_ready_at;
        let wait_p3_gate = !allow_p3 && outbound_rx.has_pending_p3();
        let ping_wake = match pending_ping {
            Some((_, sent_at)) => sent_at + config.heartbeat_timeout,
            None => next_ping_at,
        };

        tokio::select! {
            _ = shutdown_notify.notified() => {
                continue;
            }
            _ = reconnect_notify.notified() => {
                continue;
            }
            _ = heartbeat_notify.notified() => {
                let hb = Duration::from_millis(heartbeat_ms.load(Ordering::Acquire));
                next_ping_at = last_ping_base + hb;
                continue;
            }
            _ = tokio::time::sleep_until(p3_ready_at), if wait_p3_gate => {
                continue;
            }
            _ = tokio::time::sleep_until(ping_wake) => {
                if let Some((_, sent_at)) = pending_ping {
                    if sent_at.elapsed() >= config.heartbeat_timeout {
                        return Ok(LoopStop::Disconnected("heartbeat timeout".to_string()));
                    }
                } else {
                    let token = ping_seq;
                    ping_seq = ping_seq.wrapping_add(1);
                    let ping = OuterFrame::new(
                        FrameType::Ping,
                        Priority::P0,
                        FrameFlags::EMPTY,
                        0,
                        encode_ping_token(token),
                    )?;
                    match tokio::time::timeout(
                        Duration::from_secs(10),
                        write_outer_frame(&mut writer, &ping, max_frame_payload),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => return Ok(LoopStop::Disconnected(e.to_string())),
                        Err(_) => return Ok(LoopStop::Disconnected("ping write timeout".to_string())),
                    }
                    let sent_now = tokio::time::Instant::now();
                    pending_ping = Some((token, sent_now));
                    last_ping_base = sent_now;
                    let hb = Duration::from_millis(heartbeat_ms.load(Ordering::Acquire));
                    next_ping_at = sent_now + hb;
                }
            }
            maybe_out = outbound_rx.recv_gated(allow_p3) => {
                let Some((prio, frame)) = maybe_out else {
                    return Ok(LoopStop::Shutdown);
                };
                let wire_len = OUTER_HEADER_LEN + frame.payload.len();
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    write_outer_frame(&mut writer, &frame, max_frame_payload),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Ok(LoopStop::Disconnected(e.to_string())),
                    Err(_) => return Ok(LoopStop::Disconnected("outbound write timeout".to_string())),
                }
                if prio == Priority::P3 && p3_rate_limit_bps > 0 {
                    let pacing = Duration::from_secs_f64(wire_len as f64 / p3_rate_limit_bps as f64);
                    let base = tokio::time::Instant::now().max(p3_ready_at);
                    p3_ready_at = base + pacing;
                }
            }
            read_res = frame_reader.read_frame(&mut reader) => {
                let frame = match read_res {
                    Ok(f) => f,
                    Err(e) => return Ok(LoopStop::Disconnected(e.to_string())),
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
                        match tokio::time::timeout(
                            Duration::from_secs(10),
                            write_outer_frame(&mut writer, &pong, max_frame_payload),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return Ok(LoopStop::Disconnected(e.to_string())),
                            Err(_) => return Ok(LoopStop::Disconnected("pong write timeout".to_string())),
                        }
                    }
                    FrameType::Pong => {
                        let token = decode_ping_token(&frame.payload)?;
                        if let Some((expected, _)) = pending_ping {
                            if token == expected {
                                pending_ping = None;
                            }
                        }
                    }
                    FrameType::RouteUnicast => {
                        let route = RouteUnicast::decode(&frame.payload)?;
                        if event_tx.send(TransportEvent::RouteUnicast(route)).await.is_err() {
                            return Ok(LoopStop::Shutdown);
                        }
                    }
                    FrameType::RelayReceipt => {
                        let receipt: RelayReceipt = decode_cbor(&frame.payload)?;
                        if receipt.status == RelayReceiptStatus::Busy.as_u16() {
                            let backoff_ms = receipt.retry_after_ms.unwrap_or(150) as u64;
                            let until = tokio::time::Instant::now() + Duration::from_millis(backoff_ms);
                            if until > p3_ready_at {
                                p3_ready_at = until;
                            }
                        }
                        let _ = event_tx.send(TransportEvent::Receipt(receipt)).await;
                    }
                    FrameType::RelayRevokeResp => {
                        let resp: RelayRevokeResp = decode_cbor(&frame.payload)?;
                        let _ = event_tx.send(TransportEvent::RevokeResp(resp)).await;
                    }
                    FrameType::MailboxPullDone => {
                        let done: MailboxPullDone = decode_cbor(&frame.payload)?;
                        let _ = event_tx.send(TransportEvent::MailboxPullDone(done)).await;
                    }
                    FrameType::MailboxAckResp => {
                        let resp: MailboxAckResp = decode_cbor(&frame.payload)?;
                        let _ = event_tx.send(TransportEvent::MailboxAckResp(resp)).await;
                    }
                    FrameType::GoAway => {
                        let ga: GoAway = decode_cbor(&frame.payload)?;
                        let reason = GoAwayReason::try_from_u16(ga.reason_code).ok();
                        let msg = ga.message.clone().unwrap_or_else(|| format!("{reason:?}"));
                        let _ = event_tx.send(TransportEvent::GoAway(ga)).await;
                        if reason == Some(GoAwayReason::DeviceRevoked) {
                            return Ok(LoopStop::Revoked(msg));
                        }
                        return Ok(LoopStop::Disconnected(format!("GOAWAY: {msg}")));
                    }
                    other => {
                        debug!("ignoring unexpected frame type from relay: {other:?}");
                    }
                }
            }
        }
    }
}

fn jitter_duration(base: Duration) -> Duration {
    let mut byte = [0u8; 1];
    let _ = getrandom::fill(&mut byte);

    let factor = 0.85 + (byte[0] as f64 / 255.0) * 0.30;
    Duration::from_secs_f64(base.as_secs_f64() * factor)
}

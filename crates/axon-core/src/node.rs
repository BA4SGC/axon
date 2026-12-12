use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axon_crypto::{random_u32_nonzero, NoiseHandshake, NoiseTransport};
use axon_transport::{spawn_relay_client, RelayClientConfig, RelayClientHandle, TransportEvent};
use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::{
    core_msg, noise_prologue, DeviceId, DeviceRevocation, EncMode, FrameFlags, HandshakeIdentity,
    InnerFlags, InnerPacket, MsgId, NoiseHandshakeEnvelope, NoisePatternKind, Priority,
    RouteUnicast, ServiceId, UserId,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::acl::{AclPolicy, Capability, RevocationStore};
use crate::identity::{
    unix_now, verify_device_cert_wire, verify_revocation_wire, DeviceIdentity, PeerIdentity,
    UserIdentity,
};
use crate::CoreError;

/// A decrypted, cryptographically authenticated `InnerPacket` delivered to an L4 service.
///
/// `sender_user_id` and `sender_device_id` come strictly from the Noise-verified `DeviceCert`,
/// NEVER from untrusted outer routing headers (`SI-2`).
#[derive(Debug, Clone)]
pub struct VerifiedIncoming {
    pub sender_user_id: UserId,
    pub sender_device_id: DeviceId,
    pub session_epoch: u32,
    pub nonce: u64,
    pub packet: InnerPacket,
}

#[derive(Debug, Clone)]
pub enum NodeEvent {
    RelayConnected,
    RelayDisconnected(String),
    PeerAuthenticated(Box<PeerIdentity>),
    DeviceRevoked(DeviceId),
}

#[derive(Debug, Clone)]
pub struct AxonNodeConfig {
    pub relay: RelayClientConfig,
    pub handshake_timeout: Duration,
}

impl AxonNodeConfig {
    pub fn new(relay: RelayClientConfig) -> Self {
        Self {
            relay,
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

struct EstablishedSession {
    peer: PeerIdentity,
    transport: NoiseTransport,
}

struct PendingInitiator {
    epoch: u32,
    pattern: NoisePatternKind,
    handshake: NoiseHandshake,
    waiters: Vec<oneshot::Sender<Result<(), String>>>,
}

struct PendingResponder {
    epoch: u32,
    handshake: NoiseHandshake,
}

struct NodeInner {
    identity: Arc<DeviceIdentity>,
    acl: Mutex<AclPolicy>,
    revocations: Mutex<RevocationStore>,
    /// Known user root public keys (always includes own user_id -> own user_pub_key, plus verified peers).
    known_user_pubs: Mutex<HashMap<UserId, [u8; 32]>>,
    /// Established E2E Noise sessions keyed by `DeviceId`.
    sessions: Mutex<HashMap<DeviceId, EstablishedSession>>,
    /// In-flight outbound Noise handshakes initiated by this node.
    pending_init: Mutex<HashMap<DeviceId, PendingInitiator>>,
    /// In-flight inbound Noise handshakes where this node is responder, keyed by `(peer, epoch)`.
    pending_resp: Mutex<HashMap<(DeviceId, u32), PendingResponder>>,
    /// Registered L4 service receivers keyed by `ServiceId`.
    service_handlers: Mutex<HashMap<u8, mpsc::Sender<VerifiedIncoming>>>,
    events_tx: broadcast::Sender<NodeEvent>,
    relay: RelayClientHandle,
    next_inner_seq: AtomicU64,
}

/// Core L3 Axon node runtime managing identity, ACL, E2E Noise sessions, and service dispatch.
#[derive(Clone)]
pub struct AxonNode {
    inner: Arc<NodeInner>,
}

impl AxonNode {
    /// Start an `AxonNode` connected to `axon-relay` via TLS 1.3.
    pub fn start(
        identity: Arc<DeviceIdentity>,
        acl: AclPolicy,
        config: AxonNodeConfig,
    ) -> Result<Self, CoreError> {
        let (relay_handle, transport_rx) =
            spawn_relay_client(config.relay.clone(), Arc::clone(&identity) as _)?;
        let (events_tx, _) = broadcast::channel(256);

        let mut known_user_pubs = HashMap::new();
        known_user_pubs.insert(identity.user_id(), identity.user_pub_key);

        let inner = Arc::new(NodeInner {
            identity,
            acl: Mutex::new(acl),
            revocations: Mutex::new(RevocationStore::new()),
            known_user_pubs: Mutex::new(known_user_pubs),
            sessions: Mutex::new(HashMap::new()),
            pending_init: Mutex::new(HashMap::new()),
            pending_resp: Mutex::new(HashMap::new()),
            service_handlers: Mutex::new(HashMap::new()),
            events_tx,
            relay: relay_handle,
            next_inner_seq: AtomicU64::new(1),
        });

        let loop_inner = Arc::clone(&inner);
        tokio::spawn(run_inbound_loop(loop_inner, transport_rx));

        Ok(Self { inner })
    }

    pub fn user_id(&self) -> UserId {
        self.inner.identity.user_id()
    }

    pub fn device_id(&self) -> DeviceId {
        self.inner.identity.device_id()
    }

    pub fn next_seq(&self) -> u64 {
        self.inner.next_inner_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<NodeEvent> {
        self.inner.events_tx.subscribe()
    }

    /// Wait until authenticated to `axon-relay`.
    pub async fn wait_relay_connected(&self, timeout: Duration) -> Result<(), CoreError> {
        self.inner.relay.wait_connected(timeout).await?;
        Ok(())
    }

    pub fn is_relay_connected(&self) -> bool {
        self.inner.relay.is_connected()
    }

    /// Register an L4 service handler to receive verified incoming packets for `service_id`.
    pub fn register_service(&self, service_id: ServiceId) -> mpsc::Receiver<VerifiedIncoming> {
        let (tx, rx) = mpsc::channel(1024);
        if let Ok(mut map) = self.inner.service_handlers.lock() {
            map.insert(service_id.as_u8(), tx);
        }
        rx
    }

    /// Authoritatively check ACL for a cryptographically verified peer.
    pub fn authorize(
        &self,
        sender_user: UserId,
        sender_device: DeviceId,
        cap: Capability,
        resource: &str,
    ) -> Result<(), CoreError> {
        let acl = self.inner.acl.lock().map_err(|_| CoreError::Shutdown)?;
        let rev = self
            .inner
            .revocations
            .lock()
            .map_err(|_| CoreError::Shutdown)?;
        acl.authorize(&rev, sender_user, sender_device, cap, resource)?;
        Ok(())
    }

    /// Update ACL policy (e.g., adding friends or explicit grants).
    pub fn with_acl_mut<F, R>(&self, f: F) -> Result<R, CoreError>
    where
        F: FnOnce(&mut AclPolicy) -> R,
    {
        let mut acl = self.inner.acl.lock().map_err(|_| CoreError::Shutdown)?;
        Ok(f(&mut acl))
    }

    /// Ensure an E2E Noise session (`Noise_XX`) is established with `peer_device_id`.
    pub async fn ensure_session(
        &self,
        peer_device_id: DeviceId,
        timeout: Duration,
    ) -> Result<(), CoreError> {
        // Fast path: already established and not needing rekey
        {
            let sessions = self
                .inner
                .sessions
                .lock()
                .map_err(|_| CoreError::Shutdown)?;
            if let Some(sess) = sessions.get(&peer_device_id) {
                if !sess.transport.needs_rekey() {
                    return Ok(());
                }
            }
        }

        let (wait_tx, wait_rx) = oneshot::channel();
        let maybe_msg1: Option<(u32, Vec<u8>)> = {
            let mut pending = self
                .inner
                .pending_init
                .lock()
                .map_err(|_| CoreError::Shutdown)?;
            if let Some(existing) = pending.get_mut(&peer_device_id) {
                existing.waiters.push(wait_tx);
                None
            } else {
                let epoch = random_u32_nonzero()?;
                let prologue = noise_prologue(epoch, self.device_id(), peer_device_id);
                let mut hs =
                    NoiseHandshake::new_xx_initiator(&self.inner.identity.keys.dh, &prologue)?;
                // Noise_XX step 1 has empty payload (protects identity until step 3)
                let msg1 = hs.write_message(&[])?;
                pending.insert(
                    peer_device_id,
                    PendingInitiator {
                        epoch,
                        pattern: NoisePatternKind::Xx,
                        handshake: hs,
                        waiters: vec![wait_tx],
                    },
                );
                Some((epoch, msg1))
            }
        };

        if let Some((epoch, msg1)) = maybe_msg1 {
            let env = NoiseHandshakeEnvelope {
                pattern: NoisePatternKind::Xx,
                step: 1,
                message: msg1,
            };
            let route = RouteUnicast {
                source_device_id: self.device_id(),
                target_device_id: peer_device_id,
                msg_id: new_msg_id(),
                ttl_sec: 0,
                enc_mode: EncMode::NoiseHandshake,
                session_epoch: epoch,
                nonce: 0,
                ciphertext: env.encode()?,
            };
            self.inner
                .relay
                .send_unicast(Priority::P0, FrameFlags::EMPTY, &route)?;
        }

        match tokio::time::timeout(timeout, wait_rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(reason))) => Err(CoreError::HandshakeFailed {
                peer: peer_device_id,
                reason,
            }),
            Ok(Err(_)) => Err(CoreError::Shutdown),
            Err(_) => {
                if let Ok(mut pending) = self.inner.pending_init.lock() {
                    pending.remove(&peer_device_id);
                }
                Err(CoreError::HandshakeTimeout(peer_device_id))
            }
        }
    }

    /// Encrypt and send an `InnerPacket` to `peer_device_id` at the requested `Priority`.
    ///
    /// Automatically establishes a Noise session if none exists.
    pub async fn send_inner(
        &self,
        peer_device_id: DeviceId,
        priority: Priority,
        packet: &InnerPacket,
    ) -> Result<(u32, u64), CoreError> {
        self.ensure_session(peer_device_id, Duration::from_secs(10))
            .await?;
        self.send_inner_existing_session(peer_device_id, priority, packet)
    }

    /// Encrypt and send on an already-established session (non-blocking, ideal for streaming PTY output).
    pub fn send_inner_existing_session(
        &self,
        peer_device_id: DeviceId,
        priority: Priority,
        packet: &InnerPacket,
    ) -> Result<(u32, u64), CoreError> {
        let plaintext = packet.encode();
        let (epoch, nonce, ciphertext) = {
            let mut sessions = self
                .inner
                .sessions
                .lock()
                .map_err(|_| CoreError::Shutdown)?;
            let sess = sessions
                .get_mut(&peer_device_id)
                .ok_or(CoreError::HandshakeTimeout(peer_device_id))?;
            let epoch = sess.transport.session_epoch();
            let (nonce, ct) = sess.transport.encrypt(&plaintext)?;
            (epoch, nonce, ct)
        };

        let route = RouteUnicast {
            source_device_id: self.device_id(),
            target_device_id: peer_device_id,
            msg_id: new_msg_id(),
            ttl_sec: 0,
            enc_mode: EncMode::NoiseTransport,
            session_epoch: epoch,
            nonce,
            ciphertext,
        };
        self.inner
            .relay
            .send_unicast(priority, FrameFlags::EMPTY, &route)?;
        Ok((epoch, nonce))
    }

    /// Revoke one of the current user's devices across both `axon-relay` and specified peer devices (e.g. `axond`).
    pub async fn revoke_device(
        &self,
        user_root: &UserIdentity,
        target_device: DeviceId,
        seq: u64,
        notify_peers: &[DeviceId],
    ) -> Result<DeviceRevocation, CoreError> {
        let rev = user_root.sign_device_revocation(target_device, seq);

        // Apply locally first
        apply_verified_revocation(&self.inner, &rev)?;

        // 1. Submit to relay so relay kicks and permanently bans the revoked device
        self.inner.relay.send_revocation(&rev)?;

        // 2. Notify peer devices (e.g. axond) via E2E CoreControl::DEVICE_REVOKE at P0
        let body = encode_cbor(&rev)?;
        for &peer in notify_peers {
            let pkt = InnerPacket {
                service_id: ServiceId::CoreControl,
                msg_type: core_msg::DEVICE_REVOKE,
                flags: InnerFlags::EMPTY,
                seq: self.next_seq(),
                body: body.clone(),
            };
            let _ = self.send_inner(peer, Priority::P0, &pkt).await;
        }

        Ok(rev)
    }

    pub fn shutdown(&self) {
        self.inner.relay.shutdown();
    }
}

async fn run_inbound_loop(inner: Arc<NodeInner>, mut rx: mpsc::Receiver<TransportEvent>) {
    while let Some(ev) = rx.recv().await {
        match ev {
            TransportEvent::Connected(_) => {
                let _ = inner.events_tx.send(NodeEvent::RelayConnected);
            }
            TransportEvent::Disconnected(reason) => {
                let _ = inner.events_tx.send(NodeEvent::RelayDisconnected(reason));
            }
            TransportEvent::RouteUnicast(route) => {
                if let Err(e) = handle_route_unicast(&inner, route).await {
                    debug!("dropped/failed inbound ROUTE_UNICAST: {e}");
                }
            }
            TransportEvent::Receipt(receipt) => {
                debug!(msg = %receipt.msg_id, status = receipt.status, "relay receipt");
            }
            TransportEvent::RevokeResp(resp) => {
                info!(status = resp.status, msg = ?resp.message, "relay revocation response");
            }
            TransportEvent::GoAway(ga) => {
                warn!(code = ga.reason_code, msg = ?ga.message, "received GOAWAY from relay");
            }
        }
    }
}

async fn handle_route_unicast(
    inner: &Arc<NodeInner>,
    route: RouteUnicast,
) -> Result<(), CoreError> {
    if route.target_device_id != inner.identity.device_id() {
        return Ok(());
    }

    match route.enc_mode {
        EncMode::NoiseHandshake => handle_handshake_frame(inner, route),
        EncMode::NoiseTransport => handle_transport_frame(inner, route).await,
        EncMode::OfflineSealed => {
            // Intentionally unimplemented until ADR-0005 offline encryption review is finalized.
            debug!("ignoring OfflineSealed frame in Phase 1 (gated on ADR-0005)");
            Ok(())
        }
    }
}

fn handle_handshake_frame(inner: &Arc<NodeInner>, route: RouteUnicast) -> Result<(), CoreError> {
    let env = NoiseHandshakeEnvelope::decode(&route.ciphertext)?;
    let peer_id = route.source_device_id;
    let epoch = route.session_epoch;

    match (env.pattern, env.step) {
        // Responder receives Noise_XX Step 1 -> responds with Step 2 (carries our HandshakeIdentity)
        (NoisePatternKind::Xx, 1) => {
            let prologue = noise_prologue(epoch, peer_id, inner.identity.device_id());
            let mut hs = NoiseHandshake::new_xx_responder(&inner.identity.keys.dh, &prologue)?;
            let _p1 = hs.read_message(&env.message)?;

            let our_ident = HandshakeIdentity {
                user_pub_key: inner.identity.user_pub_key,
                device_cert: inner.identity.cert.clone(),
            };
            let msg2 = hs.write_message(&encode_cbor(&our_ident)?)?;

            if let Ok(mut map) = inner.pending_resp.lock() {
                // Keep pending handshakes bounded
                if map.len() > 256 {
                    map.clear();
                }
                map.insert(
                    (peer_id, epoch),
                    PendingResponder {
                        epoch,
                        handshake: hs,
                    },
                );
            }

            let reply_env = NoiseHandshakeEnvelope {
                pattern: NoisePatternKind::Xx,
                step: 2,
                message: msg2,
            };
            let reply_route = RouteUnicast {
                source_device_id: inner.identity.device_id(),
                target_device_id: peer_id,
                msg_id: new_msg_id(),
                ttl_sec: 0,
                enc_mode: EncMode::NoiseHandshake,
                session_epoch: epoch,
                nonce: 0,
                ciphertext: reply_env.encode()?,
            };
            inner
                .relay
                .send_unicast(Priority::P0, FrameFlags::EMPTY, &reply_route)?;
            Ok(())
        }

        // Initiator receives Noise_XX Step 2 -> verifies responder cert + DH binding -> sends Step 3
        (NoisePatternKind::Xx, 2) => {
            let mut pending_entry = {
                let mut map = inner.pending_init.lock().map_err(|_| CoreError::Shutdown)?;
                match map.remove(&peer_id) {
                    Some(p) if p.epoch == epoch && p.pattern == NoisePatternKind::Xx => p,
                    Some(other) => {
                        map.insert(peer_id, other);
                        return Ok(());
                    }
                    None => return Ok(()),
                }
            };

            let result: Result<(PeerIdentity, NoiseTransport, Vec<u8>), CoreError> = (|| {
                let p2 = pending_entry.handshake.read_message(&env.message)?;
                let remote_static =
                    pending_entry
                        .handshake
                        .remote_static_dh_pub()
                        .ok_or_else(|| {
                            CoreError::InvalidCertificate(
                                "missing remote static DH key".to_string(),
                            )
                        })?;
                let peer_ident =
                    verify_handshake_identity(inner, &p2, remote_static, Some(peer_id))?;

                let our_ident = HandshakeIdentity {
                    user_pub_key: inner.identity.user_pub_key,
                    device_cert: inner.identity.cert.clone(),
                };
                let msg3 = pending_entry
                    .handshake
                    .write_message(&encode_cbor(&our_ident)?)?;
                let transport = pending_entry.handshake.into_transport(epoch)?;
                Ok((peer_ident, transport, msg3))
            })(
            );

            match result {
                Ok((peer_ident, transport, msg3)) => {
                    if let Ok(mut known) = inner.known_user_pubs.lock() {
                        known.insert(peer_ident.user_id, peer_ident.user_pub_key);
                    }
                    if let Ok(mut sessions) = inner.sessions.lock() {
                        sessions.insert(
                            peer_ident.device_id,
                            EstablishedSession {
                                peer: peer_ident.clone(),
                                transport,
                            },
                        );
                    }

                    let reply_env = NoiseHandshakeEnvelope {
                        pattern: NoisePatternKind::Xx,
                        step: 3,
                        message: msg3,
                    };
                    let reply_route = RouteUnicast {
                        source_device_id: inner.identity.device_id(),
                        target_device_id: peer_id,
                        msg_id: new_msg_id(),
                        ttl_sec: 0,
                        enc_mode: EncMode::NoiseHandshake,
                        session_epoch: epoch,
                        nonce: 0,
                        ciphertext: reply_env.encode()?,
                    };
                    let _ = inner
                        .relay
                        .send_unicast(Priority::P0, FrameFlags::EMPTY, &reply_route);

                    let _ = inner
                        .events_tx
                        .send(NodeEvent::PeerAuthenticated(Box::new(peer_ident)));
                    for w in pending_entry.waiters {
                        let _ = w.send(Ok(()));
                    }
                    Ok(())
                }
                Err(e) => {
                    let msg = e.to_string();
                    for w in pending_entry.waiters {
                        let _ = w.send(Err(msg.clone()));
                    }
                    Err(e)
                }
            }
        }

        // Responder receives Noise_XX Step 3 -> verifies initiator cert + DH binding -> installs session
        (NoisePatternKind::Xx, 3) => {
            let mut pending = {
                let mut map = inner.pending_resp.lock().map_err(|_| CoreError::Shutdown)?;
                match map.remove(&(peer_id, epoch)) {
                    Some(p) => p,
                    None => return Ok(()),
                }
            };

            let p3 = pending.handshake.read_message(&env.message)?;
            let remote_static = pending.handshake.remote_static_dh_pub().ok_or_else(|| {
                CoreError::InvalidCertificate("missing remote static DH key".to_string())
            })?;
            let peer_ident = verify_handshake_identity(inner, &p3, remote_static, Some(peer_id))?;
            let transport = pending.handshake.into_transport(pending.epoch)?;

            if let Ok(mut known) = inner.known_user_pubs.lock() {
                known.insert(peer_ident.user_id, peer_ident.user_pub_key);
            }
            if let Ok(mut sessions) = inner.sessions.lock() {
                sessions.insert(
                    peer_ident.device_id,
                    EstablishedSession {
                        peer: peer_ident.clone(),
                        transport,
                    },
                );
            }
            info!(
                peer_user = %peer_ident.user_id,
                peer_device = %peer_ident.device_id,
                epoch,
                "E2E Noise_XX session established (responder)"
            );
            let _ = inner
                .events_tx
                .send(NodeEvent::PeerAuthenticated(Box::new(peer_ident)));
            Ok(())
        }

        // Responder receives Noise_IK Step 1 -> verifies cert (no business payload!) -> sends Step 2
        (NoisePatternKind::Ik, 1) => {
            let prologue = noise_prologue(epoch, peer_id, inner.identity.device_id());
            let mut hs = NoiseHandshake::new_ik_responder(&inner.identity.keys.dh, &prologue)?;
            let p1 = hs.read_message(&env.message)?;
            let remote_static = hs.remote_static_dh_pub().ok_or_else(|| {
                CoreError::InvalidCertificate("missing remote static DH key".to_string())
            })?;
            let peer_ident = verify_handshake_identity(inner, &p1, remote_static, Some(peer_id))?;

            let our_ident = HandshakeIdentity {
                user_pub_key: inner.identity.user_pub_key,
                device_cert: inner.identity.cert.clone(),
            };
            let msg2 = hs.write_message(&encode_cbor(&our_ident)?)?;
            let transport = hs.into_transport(epoch)?;

            if let Ok(mut known) = inner.known_user_pubs.lock() {
                known.insert(peer_ident.user_id, peer_ident.user_pub_key);
            }
            if let Ok(mut sessions) = inner.sessions.lock() {
                sessions.insert(
                    peer_ident.device_id,
                    EstablishedSession {
                        peer: peer_ident.clone(),
                        transport,
                    },
                );
            }

            let reply_env = NoiseHandshakeEnvelope {
                pattern: NoisePatternKind::Ik,
                step: 2,
                message: msg2,
            };
            let reply_route = RouteUnicast {
                source_device_id: inner.identity.device_id(),
                target_device_id: peer_id,
                msg_id: new_msg_id(),
                ttl_sec: 0,
                enc_mode: EncMode::NoiseHandshake,
                session_epoch: epoch,
                nonce: 0,
                ciphertext: reply_env.encode()?,
            };
            inner
                .relay
                .send_unicast(Priority::P0, FrameFlags::EMPTY, &reply_route)?;
            let _ = inner
                .events_tx
                .send(NodeEvent::PeerAuthenticated(Box::new(peer_ident)));
            Ok(())
        }

        _ => Ok(()),
    }
}

fn verify_handshake_identity(
    inner: &Arc<NodeInner>,
    payload: &[u8],
    remote_static_dh_pub: [u8; 32],
    expected_device_id: Option<DeviceId>,
) -> Result<PeerIdentity, CoreError> {
    let ident: HandshakeIdentity = decode_cbor(payload)?;
    verify_device_cert_wire(&ident.user_pub_key, &ident.device_cert, unix_now())?;

    // CRITICAL: Cryptographically bind DeviceCert's DH key to the Noise remote static public key!
    if ident.device_cert.device_dh_pub != remote_static_dh_pub {
        return Err(CoreError::InvalidCertificate(
            "DeviceCert device_dh_pub does not match Noise remote static key".to_string(),
        ));
    }

    if let Some(expected) = expected_device_id {
        if ident.device_cert.device_id != expected {
            return Err(CoreError::InvalidCertificate(
                "DeviceCert device_id does not match expected peer".to_string(),
            ));
        }
    }

    // Reject revoked devices immediately during handshake
    let is_revoked = inner
        .revocations
        .lock()
        .map(|r| r.is_revoked(ident.device_cert.user_id, ident.device_cert.device_id))
        .unwrap_or(false);
    if is_revoked {
        return Err(CoreError::DeviceRevoked(ident.device_cert.device_id));
    }

    Ok(PeerIdentity {
        user_id: ident.device_cert.user_id,
        device_id: ident.device_cert.device_id,
        user_pub_key: ident.user_pub_key,
        device_cert: ident.device_cert,
    })
}

async fn handle_transport_frame(
    inner: &Arc<NodeInner>,
    route: RouteUnicast,
) -> Result<(), CoreError> {
    let (sender_user_id, sender_device_id, plaintext) = {
        let mut sessions = inner.sessions.lock().map_err(|_| CoreError::Shutdown)?;
        let Some(sess) = sessions.get_mut(&route.source_device_id) else {
            debug!(
                source = %route.source_device_id,
                epoch = route.session_epoch,
                "dropping transport frame for unknown session"
            );
            return Ok(());
        };
        if sess.transport.session_epoch() != route.session_epoch {
            debug!(
                source = %route.source_device_id,
                got = route.session_epoch,
                expected = sess.transport.session_epoch(),
                "dropping transport frame for stale session_epoch"
            );
            return Ok(());
        }

        // Reject if device was revoked after session established
        let revoked = inner
            .revocations
            .lock()
            .map(|r| r.is_revoked(sess.peer.user_id, sess.peer.device_id))
            .unwrap_or(false);
        if revoked {
            let dev = sess.peer.device_id;
            sessions.remove(&route.source_device_id);
            return Err(CoreError::DeviceRevoked(dev));
        }

        let pt = sess.transport.decrypt(route.nonce, &route.ciphertext)?;
        (sess.peer.user_id, sess.peer.device_id, pt)
    };

    let packet = InnerPacket::decode(&plaintext)?;

    // Intercept CoreControl (0x01) messages inside axon-core
    if packet.service_id == ServiceId::CoreControl {
        handle_core_control(inner, sender_user_id, &packet)?;
        return Ok(());
    }

    let handler = inner
        .service_handlers
        .lock()
        .ok()
        .and_then(|map| map.get(&packet.service_id.as_u8()).cloned());

    if let Some(tx) = handler {
        let incoming = VerifiedIncoming {
            sender_user_id,
            sender_device_id,
            session_epoch: route.session_epoch,
            nonce: route.nonce,
            packet,
        };
        let _ = tx.send(incoming).await;
    } else {
        debug!(service = ?packet.service_id, "no registered handler for service");
    }

    Ok(())
}

fn handle_core_control(
    inner: &Arc<NodeInner>,
    sender_user_id: UserId,
    packet: &InnerPacket,
) -> Result<(), CoreError> {
    if packet.msg_type == core_msg::DEVICE_REVOKE {
        let rev: DeviceRevocation = decode_cbor(&packet.body)?;
        // Only accept revocations signed by the user's known root public key
        let known_pub = inner
            .known_user_pubs
            .lock()
            .ok()
            .and_then(|m| m.get(&rev.user_id).copied())
            .ok_or_else(|| {
                CoreError::InvalidCertificate("unknown user_id for revocation".to_string())
            })?;
        if rev.user_id != sender_user_id {
            return Err(CoreError::InvalidCertificate(
                "cross-user revocation rejected".to_string(),
            ));
        }
        verify_revocation_wire(&known_pub, &rev)?;
        apply_verified_revocation(inner, &rev)?;
    }
    Ok(())
}

fn apply_verified_revocation(
    inner: &Arc<NodeInner>,
    rev: &DeviceRevocation,
) -> Result<(), CoreError> {
    {
        let mut store = inner.revocations.lock().map_err(|_| CoreError::Shutdown)?;
        store.record_verified(rev)?;
    }
    // Tear down any active E2E Noise session with the revoked device immediately
    if let Ok(mut sessions) = inner.sessions.lock() {
        sessions.remove(&rev.revoked_device_id);
    }
    if let Ok(mut pending) = inner.pending_init.lock() {
        pending.remove(&rev.revoked_device_id);
    }
    info!(
        user = %rev.user_id,
        revoked_device = %rev.revoked_device_id,
        seq = rev.seq,
        "enforced device revocation locally"
    );
    let _ = inner
        .events_tx
        .send(NodeEvent::DeviceRevoked(rev.revoked_device_id));
    Ok(())
}

fn new_msg_id() -> MsgId {
    MsgId::from_bytes(*Uuid::now_v7().as_bytes())
}

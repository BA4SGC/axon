use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axon_crypto::{random_u32_nonzero, NoiseHandshake, NoiseTransport};
use axon_transport::{LanTransportEvent, PathKind};
use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::{
    core_msg, noise_prologue, DeviceId, GoAwayReason, HandshakeIdentity, InnerFlags, InnerPacket,
    LanHandshake, LanTransport, NoisePatternKind, PathProbe, Priority, ServiceId,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::identity::PeerIdentity;
use crate::node::{
    dispatch_to_service, handle_core_control, new_msg_id, record_known_peer_identity,
    verify_handshake_identity, NodeEvent, NodeInner, VerifiedIncoming,
};
use crate::CoreError;

pub(crate) struct EstablishedLanSession {
    pub(crate) peer_addr: SocketAddr,
    pub(crate) initiator_device_id: DeviceId,
    pub(crate) peer: PeerIdentity,
    pub(crate) transport: NoiseTransport,
}

pub(crate) struct PendingLanInitiator {
    pub(crate) expected_peer: DeviceId,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) epoch: u32,
    pub(crate) handshake: NoiseHandshake,
}

pub(crate) struct PendingLanResponder {
    pub(crate) claimed_peer: DeviceId,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) epoch: u32,
    pub(crate) handshake: NoiseHandshake,
}

pub(crate) struct PendingPathProbe {
    pub(crate) peer: DeviceId,
    pub(crate) conn_id: u64,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) sent_at: Instant,
}

pub(crate) async fn run_lan_inbound_loop(
    inner: Arc<NodeInner>,
    mut rx: mpsc::Receiver<LanTransportEvent>,
) {
    while let Some(ev) = rx.recv().await {
        match ev {
            LanTransportEvent::PeerDiscovered(peer) => {
                handle_peer_discovered(&inner, peer);
            }
            LanTransportEvent::PeerDiscoveryRemoved(device_id) => {
                if let Ok(mut map) = inner.discovered_lan_peers.lock() {
                    map.remove(&device_id);
                }
                if let Ok(mut pm) = inner.path_manager.lock() {
                    pm.remove_mdns_candidates(device_id);
                }
            }
            LanTransportEvent::Connected {
                conn_id,
                peer_addr,
                expected_peer,
                outbound,
            } => {
                if outbound {
                    if let Some(target) = expected_peer {
                        if let Err(e) =
                            start_lan_initiator_handshake(&inner, conn_id, peer_addr, target)
                        {
                            debug!(conn_id, %peer_addr, "LAN initiator handshake start failed: {e}");
                            if let Some(ref lan) = inner.lan {
                                lan.close_connection(conn_id, GoAwayReason::ProtocolError);
                            }
                        }
                    }
                }
            }
            LanTransportEvent::HandshakeFrame {
                conn_id,
                peer_addr,
                handshake,
            } => {
                if let Err(e) = handle_lan_handshake(&inner, conn_id, peer_addr, handshake) {
                    debug!(conn_id, %peer_addr, "LAN handshake rejected: {e}");
                }
            }
            LanTransportEvent::TransportFrame { conn_id, frame } => {
                if let Err(e) = handle_lan_transport_frame(&inner, conn_id, frame).await {
                    debug!(conn_id, "dropped/failed inbound LAN_TRANSPORT: {e}");
                }
            }
            LanTransportEvent::Disconnected {
                conn_id,
                peer_addr,
                reason,
            } => {
                handle_lan_disconnected(&inner, conn_id, peer_addr, reason);
            }
        }
    }
}

fn handle_peer_discovered(inner: &Arc<NodeInner>, peer: axon_transport::MdnsDiscoveredPeer) {
    let device_id = peer.device_id;
    let is_same_user =
        !peer.user_id_hash_hex.is_empty() && peer.user_id_hash_hex == inner.local_uidh;
    let is_trusted = is_same_user
        || inner
            .trusted_lan_peers
            .lock()
            .map(|s| s.contains(&device_id))
            .unwrap_or(false);

    if let Ok(mut discovered) = inner.discovered_lan_peers.lock() {
        discovered.insert(device_id, peer.clone());
    }
    let _ = inner
        .events_tx
        .send(NodeEvent::LanPeerDiscovered(peer.clone()));

    if !is_trusted {
        debug!(
            peer = %device_id,
            "ignoring auto-probe for untrusted mDNS LAN peer"
        );
        return;
    }

    if let Ok(mut pm) = inner.path_manager.lock() {
        pm.update_mdns_candidates(device_id, peer.addrs);
        pm.reset_probe_cooldown(device_id);
    }

    if inner.identity.device_id().as_bytes() < device_id.as_bytes() {
        try_probe_lan_peer(inner, device_id, false);
    } else {
        let inner_delayed = Arc::clone(inner);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            try_probe_lan_peer(&inner_delayed, device_id, false);
        });
    }
}

pub(crate) fn try_probe_lan_peer(inner: &Arc<NodeInner>, peer: DeviceId, force: bool) {
    let Some(ref lan) = inner.lan else {
        return;
    };
    if lan.is_relay_only() {
        return;
    }

    let already_pending = inner
        .pending_lan_init
        .lock()
        .map(|m| m.values().any(|p| p.expected_peer == peer))
        .unwrap_or(false);
    if already_pending && !force {
        return;
    }

    let candidates = {
        let Ok(mut pm) = inner.path_manager.lock() else {
            return;
        };
        if pm.active_path(peer).kind == PathKind::LanDirect {
            return;
        }
        if !force && !pm.should_probe_lan(peer, inner.lan_probe_cooldown) {
            return;
        }
        let addrs = pm.candidates_for(peer);
        if addrs.is_empty() {
            return;
        }
        pm.mark_probed(peer);
        addrs
    };

    for addr in candidates {
        if lan.is_blacklisted(addr) {
            debug!(%addr, %peer, "skipping blacklisted LAN candidate");
            continue;
        }
        match lan.connect_peer(peer, addr) {
            Ok(conn_id) => {
                debug!(conn_id, %addr, %peer, "started LAN direct probe");
                return;
            }
            Err(e) => {
                debug!(%addr, %peer, "LAN probe connect skipped: {e}");
            }
        }
    }
}

fn start_lan_initiator_handshake(
    inner: &Arc<NodeInner>,
    conn_id: u64,
    peer_addr: SocketAddr,
    expected_peer: DeviceId,
) -> Result<(), CoreError> {
    let Some(ref lan) = inner.lan else {
        return Err(CoreError::Shutdown);
    };
    let epoch = random_u32_nonzero()?;
    let prologue = noise_prologue(epoch, inner.identity.device_id(), expected_peer);
    let mut hs = NoiseHandshake::new_xx_initiator(&inner.identity.keys.dh, &prologue)?;
    let msg1 = hs.write_message(&[])?;

    {
        let mut pending = inner
            .pending_lan_init
            .lock()
            .map_err(|_| CoreError::Shutdown)?;
        pending.insert(
            conn_id,
            PendingLanInitiator {
                expected_peer,
                peer_addr,
                epoch,
                handshake: hs,
            },
        );
    }

    let wire_hs = LanHandshake {
        session_epoch: epoch,
        sender_device_id: inner.identity.device_id(),
        pattern: NoisePatternKind::Xx,
        step: 1,
        message: msg1,
    };
    lan.send_handshake(conn_id, &wire_hs)?;
    Ok(())
}

fn handle_lan_handshake(
    inner: &Arc<NodeInner>,
    conn_id: u64,
    peer_addr: SocketAddr,
    hs_msg: LanHandshake,
) -> Result<(), CoreError> {
    let Some(ref lan) = inner.lan else {
        return Ok(());
    };
    let epoch = hs_msg.session_epoch;

    match (hs_msg.pattern, hs_msg.step) {
        (NoisePatternKind::Xx, 1) => {
            let claimed_peer = hs_msg.sender_device_id;
            let prologue = noise_prologue(epoch, claimed_peer, inner.identity.device_id());
            let mut hs = NoiseHandshake::new_xx_responder(&inner.identity.keys.dh, &prologue)?;
            let _ = hs.read_message(&hs_msg.message)?;

            let our_ident = HandshakeIdentity {
                user_pub_key: inner.identity.user_pub_key,
                device_cert: inner.identity.cert.clone(),
            };
            let msg2 = hs.write_message(&encode_cbor(&our_ident)?)?;

            if let Ok(mut pending) = inner.pending_lan_resp.lock() {
                if pending.len() > 256 {
                    pending.clear();
                }
                pending.insert(
                    conn_id,
                    PendingLanResponder {
                        claimed_peer,
                        peer_addr,
                        epoch,
                        handshake: hs,
                    },
                );
            }

            let reply = LanHandshake {
                session_epoch: epoch,
                sender_device_id: inner.identity.device_id(),
                pattern: NoisePatternKind::Xx,
                step: 2,
                message: msg2,
            };
            lan.send_handshake(conn_id, &reply)?;
            Ok(())
        }
        (NoisePatternKind::Xx, 2) => {
            let mut pending = {
                let mut map = inner
                    .pending_lan_init
                    .lock()
                    .map_err(|_| CoreError::Shutdown)?;
                match map.remove(&conn_id) {
                    Some(p) => p,
                    None => return Ok(()),
                }
            };

            let verify_res: Result<(PeerIdentity, NoiseTransport, Vec<u8>), CoreError> = (|| {
                if epoch != pending.epoch {
                    return Err(CoreError::InvalidCertificate(
                        "LAN handshake session_epoch mismatch".to_string(),
                    ));
                }
                if hs_msg.sender_device_id != pending.expected_peer {
                    return Err(CoreError::InvalidCertificate(
                        "LAN handshake sender_device_id mismatch".to_string(),
                    ));
                }
                let p2 = pending.handshake.read_message(&hs_msg.message)?;
                let remote_static = pending.handshake.remote_static_dh_pub().ok_or_else(|| {
                    CoreError::InvalidCertificate("missing remote static DH key".to_string())
                })?;
                let peer_ident = verify_handshake_identity(
                    inner,
                    &p2,
                    remote_static,
                    Some(pending.expected_peer),
                )?;

                let our_ident = HandshakeIdentity {
                    user_pub_key: inner.identity.user_pub_key,
                    device_cert: inner.identity.cert.clone(),
                };
                let msg3 = pending.handshake.write_message(&encode_cbor(&our_ident)?)?;
                let transport = pending.handshake.into_transport(epoch)?;
                Ok((peer_ident, transport, msg3))
            })(
            );

            match verify_res {
                Ok((peer_ident, transport, msg3)) => {
                    install_lan_session(
                        inner,
                        conn_id,
                        pending.peer_addr,
                        inner.identity.device_id(),
                        &peer_ident,
                        transport,
                    );

                    let reply = LanHandshake {
                        session_epoch: epoch,
                        sender_device_id: inner.identity.device_id(),
                        pattern: NoisePatternKind::Xx,
                        step: 3,
                        message: msg3,
                    };
                    lan.send_handshake(conn_id, &reply)?;
                    send_lan_path_probe(inner, peer_ident.device_id, conn_id, pending.peer_addr)?;
                    Ok(())
                }
                Err(e) => {
                    let reason = e.to_string();
                    warn!(
                        peer = %pending.expected_peer,
                        addr = %pending.peer_addr,
                        "LAN peer authentication failed, blacklisting endpoint: {reason}"
                    );
                    lan.blacklist_addr(pending.peer_addr);
                    lan.close_connection(conn_id, GoAwayReason::AuthFailed);
                    let _ = inner.events_tx.send(NodeEvent::LanAuthRejected {
                        peer: pending.expected_peer,
                        addr: pending.peer_addr,
                        reason,
                    });
                    Err(e)
                }
            }
        }
        (NoisePatternKind::Xx, 3) => {
            let mut pending = {
                let mut map = inner
                    .pending_lan_resp
                    .lock()
                    .map_err(|_| CoreError::Shutdown)?;
                match map.remove(&conn_id) {
                    Some(p) => p,
                    None => return Ok(()),
                }
            };

            let verify_res: Result<(PeerIdentity, NoiseTransport), CoreError> = (|| {
                if epoch != pending.epoch || hs_msg.sender_device_id != pending.claimed_peer {
                    return Err(CoreError::InvalidCertificate(
                        "LAN handshake step 3 epoch/device mismatch".to_string(),
                    ));
                }
                let p3 = pending.handshake.read_message(&hs_msg.message)?;
                let remote_static = pending.handshake.remote_static_dh_pub().ok_or_else(|| {
                    CoreError::InvalidCertificate("missing remote static DH key".to_string())
                })?;
                let peer_ident = verify_handshake_identity(
                    inner,
                    &p3,
                    remote_static,
                    Some(pending.claimed_peer),
                )?;
                let transport = pending.handshake.into_transport(epoch)?;
                Ok((peer_ident, transport))
            })();

            match verify_res {
                Ok((peer_ident, transport)) => {
                    install_lan_session(
                        inner,
                        conn_id,
                        pending.peer_addr,
                        pending.claimed_peer,
                        &peer_ident,
                        transport,
                    );
                    info!(
                        peer_user = %peer_ident.user_id,
                        peer_device = %peer_ident.device_id,
                        addr = %pending.peer_addr,
                        epoch,
                        "LAN direct Noise_XX session authenticated (responder)"
                    );
                    Ok(())
                }
                Err(e) => {
                    let reason = e.to_string();
                    warn!(
                        peer = %pending.claimed_peer,
                        addr = %pending.peer_addr,
                        "LAN responder rejected inbound peer, blacklisting endpoint: {reason}"
                    );
                    lan.blacklist_addr(pending.peer_addr);
                    lan.close_connection(conn_id, GoAwayReason::AuthFailed);
                    let _ = inner.events_tx.send(NodeEvent::LanAuthRejected {
                        peer: pending.claimed_peer,
                        addr: pending.peer_addr,
                        reason,
                    });
                    Err(e)
                }
            }
        }
        _ => Ok(()),
    }
}

fn install_lan_session(
    inner: &Arc<NodeInner>,
    conn_id: u64,
    peer_addr: SocketAddr,
    initiator_device_id: DeviceId,
    peer_ident: &PeerIdentity,
    transport: NoiseTransport,
) {
    record_known_peer_identity(inner, peer_ident);
    if let Ok(mut map) = inner.lan_conn_to_peer.lock() {
        map.insert(conn_id, peer_ident.device_id);
    }
    if let Ok(mut map) = inner.lan_sessions.lock() {
        map.insert(
            conn_id,
            EstablishedLanSession {
                peer_addr,
                initiator_device_id,
                peer: peer_ident.clone(),
                transport,
            },
        );
    }
    let _ = inner
        .events_tx
        .send(NodeEvent::PeerAuthenticated(Box::new(peer_ident.clone())));
}

fn send_lan_path_probe(
    inner: &Arc<NodeInner>,
    peer: DeviceId,
    conn_id: u64,
    peer_addr: SocketAddr,
) -> Result<(), CoreError> {
    let probe_id = inner.next_probe_id.fetch_add(1, Ordering::Relaxed);
    let probe = PathProbe {
        probe_id,
        timestamp_ms: unix_now_ms(),
    };
    let pkt = InnerPacket {
        service_id: ServiceId::CoreControl,
        msg_type: core_msg::PATH_PROBE,
        flags: InnerFlags::EMPTY,
        seq: inner.next_inner_seq.fetch_add(1, Ordering::Relaxed),
        body: encode_cbor(&probe)?,
    };
    if let Ok(mut pending) = inner.pending_path_probes.lock() {
        if pending.len() > 256 {
            pending.clear();
        }
        pending.insert(
            probe_id,
            PendingPathProbe {
                peer,
                conn_id,
                peer_addr,
                sent_at: Instant::now(),
            },
        );
    }
    let _ = send_via_lan_conn(inner, conn_id, Priority::P0, &pkt)?;
    Ok(())
}

pub(crate) fn send_via_lan_conn(
    inner: &Arc<NodeInner>,
    conn_id: u64,
    priority: Priority,
    packet: &InnerPacket,
) -> Result<(u32, u64), CoreError> {
    let Some(ref lan) = inner.lan else {
        return Err(CoreError::Shutdown);
    };
    let plaintext = packet.encode();
    let (epoch, nonce, ciphertext) = {
        let mut sessions = inner.lan_sessions.lock().map_err(|_| CoreError::Shutdown)?;
        let sess = sessions.get_mut(&conn_id).ok_or(CoreError::Shutdown)?;
        let epoch = sess.transport.session_epoch();
        let (nonce, ct) = sess.transport.encrypt(&plaintext)?;
        (epoch, nonce, ct)
    };
    let wire = LanTransport {
        session_epoch: epoch,
        nonce,
        ciphertext,
    };
    lan.send_transport(conn_id, priority, &wire)?;
    Ok((epoch, nonce))
}

pub(crate) fn try_send_via_active_lan(
    inner: &Arc<NodeInner>,
    peer_device_id: DeviceId,
    priority: Priority,
    packet: &InnerPacket,
) -> Option<Result<(u32, u64), CoreError>> {
    let lan = inner.lan.as_ref()?;
    if lan.is_relay_only() {
        return None;
    }
    let active = inner.path_manager.lock().ok()?.active_path(peer_device_id);
    if active.kind != PathKind::LanDirect {
        return None;
    }
    let conn_id = active.lan_conn_id?;
    match send_via_lan_conn(inner, conn_id, priority, packet) {
        Ok(pair) => Some(Ok(pair)),
        Err(e) => {
            debug!(
                peer = %peer_device_id,
                conn_id,
                "active LAN send failed, demoting to CloudRelay fallback: {e}"
            );
            demote_lan_conn(inner, peer_device_id, conn_id);
            None
        }
    }
}

async fn handle_lan_transport_frame(
    inner: &Arc<NodeInner>,
    conn_id: u64,
    frame: LanTransport,
) -> Result<(), CoreError> {
    let (sender_user_id, sender_device_id, sender_sign_pub, peer_addr, plaintext) = {
        let mut sessions = inner.lan_sessions.lock().map_err(|_| CoreError::Shutdown)?;
        let Some(sess) = sessions.get_mut(&conn_id) else {
            return Ok(());
        };
        if sess.transport.session_epoch() != frame.session_epoch {
            return Ok(());
        }

        let revoked = inner
            .revocations
            .lock()
            .map(|r| r.is_revoked(sess.peer.user_id, sess.peer.device_id))
            .unwrap_or(false);
        if revoked {
            let dev = sess.peer.device_id;
            sessions.remove(&conn_id);
            if let Some(ref lan) = inner.lan {
                lan.close_connection(conn_id, GoAwayReason::DeviceRevoked);
            }
            return Err(CoreError::DeviceRevoked(dev));
        }

        let pt = sess.transport.decrypt(frame.nonce, &frame.ciphertext)?;
        (
            sess.peer.user_id,
            sess.peer.device_id,
            sess.peer.device_cert.device_sign_pub,
            sess.peer_addr,
            pt,
        )
    };

    let packet = InnerPacket::decode(&plaintext)?;

    if packet.service_id == ServiceId::CoreControl {
        if packet.msg_type == core_msg::PATH_PROBE {
            handle_lan_path_probe_packet(inner, sender_device_id, conn_id, peer_addr, &packet)?;
            return Ok(());
        }
        handle_core_control(
            inner,
            sender_user_id,
            sender_device_id,
            Some(&sender_sign_pub),
            &packet,
        )?;
        return Ok(());
    }

    dispatch_to_service(
        inner,
        VerifiedIncoming {
            sender_user_id,
            sender_device_id,
            msg_id: new_msg_id(),
            session_epoch: frame.session_epoch,
            nonce: frame.nonce,
            via_offline: false,
            packet,
        },
    )
    .await;

    Ok(())
}

fn handle_lan_path_probe_packet(
    inner: &Arc<NodeInner>,
    peer: DeviceId,
    conn_id: u64,
    peer_addr: SocketAddr,
    packet: &InnerPacket,
) -> Result<(), CoreError> {
    let probe: PathProbe = decode_cbor(&packet.body)?;
    if packet.flags.contains(InnerFlags::IS_RESPONSE) {
        if let Some(tx) = inner
            .pending_rtt_probes
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&probe.probe_id))
        {
            let _ = tx.send(Instant::now());
        }
        let pending = inner
            .pending_path_probes
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&probe.probe_id));
        if let Some(p) = pending {
            if p.peer == peer && p.conn_id == conn_id {
                let rtt_ms = p.sent_at.elapsed().as_millis().min(u32::MAX as u128) as u32;
                promote_lan_path(inner, peer, conn_id, p.peer_addr, rtt_ms);
            }
        }
    } else {
        let reply = InnerPacket {
            service_id: ServiceId::CoreControl,
            msg_type: core_msg::PATH_PROBE,
            flags: InnerFlags::IS_RESPONSE,
            seq: packet.seq,
            body: encode_cbor(&probe)?,
        };
        let _ = send_via_lan_conn(inner, conn_id, Priority::P0, &reply);
        promote_lan_path(inner, peer, conn_id, peer_addr, 0);
    }
    Ok(())
}

fn promote_lan_path(
    inner: &Arc<NodeInner>,
    peer: DeviceId,
    conn_id: u64,
    addr: SocketAddr,
    rtt_ms: u32,
) {
    let existing_active = inner
        .path_manager
        .lock()
        .ok()
        .map(|pm| pm.active_path(peer))
        .unwrap_or_default();

    if existing_active.kind == PathKind::LanDirect {
        if let Some(existing_cid) = existing_active.lan_conn_id {
            if existing_cid != conn_id {
                let keep_existing = inner
                    .lan_sessions
                    .lock()
                    .ok()
                    .map(
                        |sessions| match (sessions.get(&existing_cid), sessions.get(&conn_id)) {
                            (Some(cur), Some(cand)) => {
                                cur.initiator_device_id.as_bytes()
                                    <= cand.initiator_device_id.as_bytes()
                            }
                            (Some(_), None) => true,
                            _ => false,
                        },
                    )
                    .unwrap_or(false);
                if keep_existing {
                    if let Some(ref lan) = inner.lan {
                        lan.close_connection(conn_id, GoAwayReason::ReplacedByNewConn);
                    }
                    return;
                }
            }
        }
    }

    let (switched, prev_conn, info) = {
        let Ok(mut pm) = inner.path_manager.lock() else {
            return;
        };
        pm.promote_to_lan(peer, conn_id, addr, rtt_ms)
    };
    if let Some(old_cid) = prev_conn {
        if let Some(ref lan) = inner.lan {
            lan.close_connection(old_cid, GoAwayReason::ReplacedByNewConn);
        }
    }
    if switched {
        info!(
            %peer,
            %addr,
            conn_id,
            rtt_ms,
            "promoted peer path to LAN Direct"
        );
        let _ = inner
            .events_tx
            .send(NodeEvent::PathSwitched { peer, path: info });
    }
}

fn demote_lan_conn(inner: &Arc<NodeInner>, peer: DeviceId, conn_id: u64) {
    let demoted = inner
        .path_manager
        .lock()
        .ok()
        .and_then(|mut pm| pm.demote_to_relay(peer, conn_id));
    if let Some(info) = demoted {
        info!(%peer, conn_id, "demoted peer path back to Cloud Relay");
        let _ = inner
            .events_tx
            .send(NodeEvent::PathSwitched { peer, path: info });
    }
}

fn handle_lan_disconnected(
    inner: &Arc<NodeInner>,
    conn_id: u64,
    peer_addr: SocketAddr,
    reason: String,
) {
    debug!(conn_id, %peer_addr, "LAN connection closed: {reason}");
    if let Ok(mut pending) = inner.pending_lan_init.lock() {
        pending.remove(&conn_id);
    }
    if let Ok(mut pending) = inner.pending_lan_resp.lock() {
        pending.remove(&conn_id);
    }
    if let Ok(mut sessions) = inner.lan_sessions.lock() {
        sessions.remove(&conn_id);
    }
    let peer = inner
        .lan_conn_to_peer
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&conn_id));
    if let Ok(mut probes) = inner.pending_path_probes.lock() {
        probes.retain(|_, p| p.conn_id != conn_id);
    }
    if let Some(peer_id) = peer {
        demote_lan_conn(inner, peer_id, conn_id);
        let has_relay_sess = inner
            .sessions
            .lock()
            .map(|m| m.contains_key(&peer_id))
            .unwrap_or(false);
        if !has_relay_sess && inner.relay.is_connected() {
            let inner_bg = Arc::clone(inner);
            tokio::spawn(async move {
                let _ = crate::node::ensure_relay_session_inner(
                    &inner_bg,
                    peer_id,
                    Duration::from_secs(5),
                )
                .await;
            });
        }
    }
}

pub(crate) fn close_lan_connections_for_peer(
    inner: &Arc<NodeInner>,
    peer: DeviceId,
    reason: GoAwayReason,
) {
    let conn_ids: Vec<u64> = inner
        .lan_conn_to_peer
        .lock()
        .ok()
        .map(|m| {
            m.iter()
                .filter_map(|(&cid, &did)| if did == peer { Some(cid) } else { None })
                .collect()
        })
        .unwrap_or_default();

    for cid in conn_ids {
        if let Ok(mut sessions) = inner.lan_sessions.lock() {
            sessions.remove(&cid);
        }
        if let Ok(mut map) = inner.lan_conn_to_peer.lock() {
            map.remove(&cid);
        }
        demote_lan_conn(inner, peer, cid);
        if let Some(ref lan) = inner.lan {
            lan.close_connection(cid, reason);
        }
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

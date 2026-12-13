use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axon_crypto::{
    derive_user_id_hash8, random_u32_nonzero, seal_offline_noise_x, verify_ed25519, DeviceDhKey,
    LocalPreKeyStore, NoiseHandshake, NoiseTransport,
};
use axon_transport::{
    spawn_lan_transport, spawn_relay_client, ActivePathInfo, LanTransportConfig,
    LanTransportHandle, MdnsDiscoveredPeer, PathKind, PathManager, RelayClientConfig,
    RelayClientHandle, TransportEvent,
};
use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::{
    core_msg, noise_prologue, offline_noise_prologue, DeviceCert, DeviceId, DeviceRevocation,
    EncMode, FrameFlags, GoAwayReason, HandshakeIdentity, InnerFlags, InnerPacket, MailboxAckResp,
    MailboxPullDone, MsgId, NoiseHandshakeEnvelope, NoisePatternKind, OfflineInnerEnvelope,
    OfflineWireEnvelope, PathProbe, PreKeyBundle, PreKeyRecord, Priority, RouteUnicast, ServiceId,
    UserId,
};
use data_encoding::HEXLOWER;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::acl::{AclPolicy, Capability, RevocationStore};
use crate::identity::{
    unix_now, verify_device_cert_wire, verify_revocation_wire, DeviceIdentity, PeerIdentity,
    UserIdentity,
};
use crate::lan_path::{
    close_lan_connections_for_peer, run_lan_inbound_loop, try_probe_lan_peer,
    try_send_via_active_lan, EstablishedLanSession, PendingLanInitiator, PendingLanResponder,
    PendingPathProbe,
};
use crate::storage::{EncryptedStore, StoredMessageRow};
use crate::CoreError;

#[derive(Debug, Clone)]
pub struct VerifiedIncoming {
    pub sender_user_id: UserId,
    pub sender_device_id: DeviceId,
    pub msg_id: MsgId,
    pub session_epoch: u32,
    pub nonce: u64,
    pub via_offline: bool,
    pub packet: InnerPacket,
}

#[derive(Debug, Clone)]
pub enum NodeEvent {
    RelayConnected,
    RelayDisconnected(String),
    PeerAuthenticated(Box<PeerIdentity>),
    DeviceRevoked(DeviceId),
    MailboxPending(u32),
    PathSwitched {
        peer: DeviceId,
        path: ActivePathInfo,
    },
    LanPeerDiscovered(MdnsDiscoveredPeer),
    LanAuthRejected {
        peer: DeviceId,
        addr: SocketAddr,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct AxonNodeConfig {
    pub relay: RelayClientConfig,
    pub lan: Option<LanTransportConfig>,
    pub handshake_timeout: Duration,
    pub storage_path: Option<PathBuf>,
    pub auto_pull_mailbox: bool,
    pub auto_ack_mailbox: bool,
}

impl AxonNodeConfig {
    pub fn new(relay: RelayClientConfig) -> Self {
        Self {
            relay,
            lan: None,
            handshake_timeout: Duration::from_secs(10),
            storage_path: None,
            auto_pull_mailbox: true,
            auto_ack_mailbox: true,
        }
    }

    pub fn with_lan(mut self, lan: LanTransportConfig) -> Self {
        self.lan = Some(lan);
        self
    }
}

pub(crate) struct EstablishedSession {
    pub(crate) peer: PeerIdentity,
    pub(crate) transport: NoiseTransport,
}

struct PendingInitiator {
    epoch: u32,
    pattern: NoisePatternKind,
    msg1: Vec<u8>,
    handshake: NoiseHandshake,
    waiters: Vec<oneshot::Sender<Result<(), String>>>,
}

struct PendingResponder {
    epoch: u32,
    handshake: NoiseHandshake,
}

#[derive(Debug, Clone)]
struct PeerPreKeyCache {
    signed_prekey: (u32, [u8; 32]),
    one_time_prekeys: VecDeque<(u32, [u8; 32])>,
}

pub(crate) struct NodeInner {
    pub(crate) identity: Arc<DeviceIdentity>,
    pub(crate) local_uidh: String,
    acl: Mutex<AclPolicy>,
    pub(crate) revocations: Mutex<RevocationStore>,
    store: Mutex<EncryptedStore>,
    local_prekeys: Mutex<LocalPreKeyStore>,
    peer_certs: Mutex<HashMap<DeviceId, ([u8; 32], DeviceCert)>>,
    peer_prekeys: Mutex<HashMap<DeviceId, PeerPreKeyCache>>,
    known_user_pubs: Mutex<HashMap<UserId, [u8; 32]>>,
    pub(crate) sessions: Mutex<HashMap<DeviceId, EstablishedSession>>,
    pending_init: Mutex<HashMap<DeviceId, PendingInitiator>>,
    pending_resp: Mutex<HashMap<(DeviceId, u32), PendingResponder>>,
    last_session_heal: Mutex<HashMap<DeviceId, Instant>>,
    pub(crate) lan: Option<LanTransportHandle>,
    pub(crate) path_manager: Mutex<PathManager>,
    pub(crate) trusted_lan_peers: Mutex<HashSet<DeviceId>>,
    pub(crate) discovered_lan_peers: Mutex<HashMap<DeviceId, MdnsDiscoveredPeer>>,
    pub(crate) lan_sessions: Mutex<HashMap<u64, EstablishedLanSession>>,
    pub(crate) lan_conn_to_peer: Mutex<HashMap<u64, DeviceId>>,
    pub(crate) pending_lan_init: Mutex<HashMap<u64, PendingLanInitiator>>,
    pub(crate) pending_lan_resp: Mutex<HashMap<u64, PendingLanResponder>>,
    pub(crate) pending_path_probes: Mutex<HashMap<u64, PendingPathProbe>>,
    pub(crate) pending_rtt_probes: Mutex<HashMap<u64, oneshot::Sender<Instant>>>,
    pub(crate) next_probe_id: AtomicU64,
    pub(crate) lan_probe_cooldown: Duration,
    service_handlers: Mutex<HashMap<u8, mpsc::Sender<VerifiedIncoming>>>,
    mailbox_pull_waiters: Mutex<VecDeque<oneshot::Sender<MailboxPullDone>>>,
    mailbox_ack_waiters: Mutex<VecDeque<oneshot::Sender<MailboxAckResp>>>,
    pub(crate) events_tx: broadcast::Sender<NodeEvent>,
    pub(crate) relay: RelayClientHandle,
    pub(crate) next_inner_seq: AtomicU64,
    auto_pull_mailbox: bool,
    auto_ack_mailbox: bool,
}

#[derive(Clone)]
pub struct AxonNode {
    inner: Arc<NodeInner>,
}

impl AxonNode {
    pub fn start(
        identity: Arc<DeviceIdentity>,
        acl: AclPolicy,
        config: AxonNodeConfig,
    ) -> Result<Self, CoreError> {
        let sign_seed = identity.keys.sign.secret_bytes();
        let store = EncryptedStore::open(config.storage_path.as_deref(), &sign_seed)?;
        let local_prekeys = load_or_create_local_prekeys(&store)?;
        let local_uidh = HEXLOWER.encode(&derive_user_id_hash8(identity.user_id().as_bytes()));

        let (relay_handle, transport_rx) =
            spawn_relay_client(config.relay.clone(), Arc::clone(&identity) as _)?;
        let (events_tx, _) = broadcast::channel(256);

        let mut path_manager = PathManager::new();
        let mut trusted_lan_peers = HashSet::new();
        let mut initial_static_peers = Vec::new();
        let (lan_handle, lan_rx) = match config.lan {
            Some(lan_cfg) => {
                for &(peer, addr) in &lan_cfg.static_peers {
                    path_manager.add_static_candidate(peer, addr);
                    trusted_lan_peers.insert(peer);
                    initial_static_peers.push(peer);
                }
                let (h, rx) =
                    spawn_lan_transport(identity.device_id(), local_uidh.clone(), lan_cfg)?;
                (Some(h), Some(rx))
            }
            None => (None, None),
        };

        let mut known_user_pubs = HashMap::new();
        known_user_pubs.insert(identity.user_id(), identity.user_pub_key);

        let inner = Arc::new(NodeInner {
            identity,
            local_uidh,
            acl: Mutex::new(acl),
            revocations: Mutex::new(RevocationStore::new()),
            store: Mutex::new(store),
            local_prekeys: Mutex::new(local_prekeys),
            peer_certs: Mutex::new(HashMap::new()),
            peer_prekeys: Mutex::new(HashMap::new()),
            known_user_pubs: Mutex::new(known_user_pubs),
            sessions: Mutex::new(HashMap::new()),
            pending_init: Mutex::new(HashMap::new()),
            pending_resp: Mutex::new(HashMap::new()),
            last_session_heal: Mutex::new(HashMap::new()),
            lan: lan_handle,
            path_manager: Mutex::new(path_manager),
            trusted_lan_peers: Mutex::new(trusted_lan_peers),
            discovered_lan_peers: Mutex::new(HashMap::new()),
            lan_sessions: Mutex::new(HashMap::new()),
            lan_conn_to_peer: Mutex::new(HashMap::new()),
            pending_lan_init: Mutex::new(HashMap::new()),
            pending_lan_resp: Mutex::new(HashMap::new()),
            pending_path_probes: Mutex::new(HashMap::new()),
            pending_rtt_probes: Mutex::new(HashMap::new()),
            next_probe_id: AtomicU64::new(1),
            lan_probe_cooldown: Duration::from_secs(2),
            service_handlers: Mutex::new(HashMap::new()),
            mailbox_pull_waiters: Mutex::new(VecDeque::new()),
            mailbox_ack_waiters: Mutex::new(VecDeque::new()),
            events_tx,
            relay: relay_handle,
            next_inner_seq: AtomicU64::new(1),
            auto_pull_mailbox: config.auto_pull_mailbox,
            auto_ack_mailbox: config.auto_ack_mailbox,
        });

        let loop_inner = Arc::clone(&inner);
        tokio::spawn(run_inbound_loop(loop_inner, transport_rx));

        if let Some(rx) = lan_rx {
            let lan_inner = Arc::clone(&inner);
            tokio::spawn(run_lan_inbound_loop(lan_inner, rx));
            for peer in initial_static_peers {
                try_probe_lan_peer(&inner, peer, true);
            }
        }

        Ok(Self { inner })
    }

    pub fn user_id(&self) -> UserId {
        self.inner.identity.user_id()
    }

    pub fn user_pub_key(&self) -> [u8; 32] {
        self.inner.identity.user_pub_key
    }

    pub fn device_id(&self) -> DeviceId {
        self.inner.identity.device_id()
    }

    pub fn device_cert(&self) -> DeviceCert {
        self.inner.identity.cert.clone()
    }

    pub fn next_seq(&self) -> u64 {
        self.inner.next_inner_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<NodeEvent> {
        self.inner.events_tx.subscribe()
    }

    pub async fn wait_relay_connected(&self, timeout: Duration) -> Result<(), CoreError> {
        self.inner.relay.wait_connected(timeout).await?;
        Ok(())
    }

    pub fn is_relay_connected(&self) -> bool {
        self.inner.relay.is_connected()
    }

    pub fn register_service(&self, service_id: ServiceId) -> mpsc::Receiver<VerifiedIncoming> {
        let (tx, rx) = mpsc::channel(1024);
        if let Ok(mut map) = self.inner.service_handlers.lock() {
            map.insert(service_id.as_u8(), tx);
        }
        rx
    }

    pub fn local_prekey_bundle(&self) -> Result<PreKeyBundle, CoreError> {
        let (spk_id, spk_pub, otpks) = {
            let store = self
                .inner
                .local_prekeys
                .lock()
                .map_err(|_| CoreError::Shutdown)?;
            let (sid, spub) = store.signed_prekey_public();
            let list = store.one_time_prekeys_public();
            (sid, spub, list)
        };
        let signed_prekey = PreKeyRecord {
            prekey_id: spk_id,
            pub_key: spk_pub,
            one_time: false,
        };
        let one_time_prekeys: Vec<PreKeyRecord> = otpks
            .into_iter()
            .map(|(id, pk)| PreKeyRecord {
                prekey_id: id,
                pub_key: pk,
                one_time: true,
            })
            .collect();
        let mut bundle = PreKeyBundle {
            device_id: self.device_id(),
            generated_at: unix_now(),
            signed_prekey,
            one_time_prekeys,
            sig: [0u8; 64],
        };
        let sb = bundle.signing_bytes();
        bundle.sig = self.inner.identity.keys.sign.sign(&sb);
        Ok(bundle)
    }

    pub fn remaining_otpk_count(&self) -> usize {
        self.inner
            .local_prekeys
            .lock()
            .map(|s| s.remaining_otpk_count())
            .unwrap_or(0)
    }

    pub fn register_peer_contact(
        &self,
        user_pub_key: [u8; 32],
        cert: DeviceCert,
        bundle: Option<PreKeyBundle>,
    ) -> Result<(), CoreError> {
        verify_device_cert_wire(&user_pub_key, &cert, unix_now())?;
        let dev_id = cert.device_id;
        let sign_pub = cert.device_sign_pub;
        let user_id = cert.user_id;

        if let Some(ref b) = bundle {
            verify_prekey_bundle(dev_id, &sign_pub, b)?;
        }

        if let Ok(mut known) = self.inner.known_user_pubs.lock() {
            known.insert(user_id, user_pub_key);
        }
        if let Ok(mut certs) = self.inner.peer_certs.lock() {
            certs.insert(dev_id, (user_pub_key, cert));
        }
        if let Ok(mut trusted) = self.inner.trusted_lan_peers.lock() {
            trusted.insert(dev_id);
        }
        if let Some(b) = bundle {
            install_peer_prekeys(&self.inner, b);
        }
        try_probe_lan_peer(&self.inner, dev_id, false);
        Ok(())
    }

    pub fn lan_local_addr(&self) -> Option<SocketAddr> {
        self.inner.lan.as_ref().and_then(|l| l.local_addr())
    }

    pub fn add_static_lan_peer(&self, peer: DeviceId, addr: SocketAddr) {
        if let Ok(mut trusted) = self.inner.trusted_lan_peers.lock() {
            trusted.insert(peer);
        }
        if let Ok(mut pm) = self.inner.path_manager.lock() {
            pm.add_static_candidate(peer, addr);
            pm.reset_probe_cooldown(peer);
        }
        try_probe_lan_peer(&self.inner, peer, true);
    }

    pub fn trigger_lan_probe(&self, peer: DeviceId) {
        if let Ok(mut trusted) = self.inner.trusted_lan_peers.lock() {
            trusted.insert(peer);
        }
        if let Ok(mut pm) = self.inner.path_manager.lock() {
            pm.reset_probe_cooldown(peer);
        }
        try_probe_lan_peer(&self.inner, peer, true);
    }

    pub fn active_path(&self, peer: DeviceId) -> ActivePathInfo {
        self.inner
            .path_manager
            .lock()
            .map(|pm| pm.active_path(peer))
            .unwrap_or_default()
    }

    pub fn all_active_paths(&self) -> HashMap<DeviceId, ActivePathInfo> {
        self.inner
            .path_manager
            .lock()
            .map(|pm| pm.snapshot_all())
            .unwrap_or_default()
    }

    pub fn discovered_lan_peers(&self) -> Vec<MdnsDiscoveredPeer> {
        self.inner
            .discovered_lan_peers
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn is_lan_addr_blacklisted(&self, addr: SocketAddr) -> bool {
        self.inner
            .lan
            .as_ref()
            .map(|l| l.is_blacklisted(addr))
            .unwrap_or(false)
    }

    pub fn is_relay_only(&self) -> bool {
        self.inner
            .lan
            .as_ref()
            .map(|l| l.is_relay_only())
            .unwrap_or(true)
    }

    pub fn set_relay_only(&self, relay_only: bool) {
        if let Some(ref lan) = self.inner.lan {
            lan.set_relay_only(relay_only);
        }
        if relay_only {
            if let Ok(mut sessions) = self.inner.lan_sessions.lock() {
                sessions.clear();
            }
            if let Ok(mut map) = self.inner.lan_conn_to_peer.lock() {
                map.clear();
            }
            if let Ok(mut pending) = self.inner.pending_lan_init.lock() {
                pending.clear();
            }
            if let Ok(mut pending) = self.inner.pending_lan_resp.lock() {
                pending.clear();
            }
            if let Ok(mut probes) = self.inner.pending_path_probes.lock() {
                probes.clear();
            }
            let demoted = self
                .inner
                .path_manager
                .lock()
                .map(|mut pm| pm.demote_all_to_relay())
                .unwrap_or_default();
            for (peer, path) in demoted {
                let _ = self
                    .inner
                    .events_tx
                    .send(NodeEvent::PathSwitched { peer, path });
            }
        } else {
            let peers: Vec<DeviceId> = self
                .inner
                .trusted_lan_peers
                .lock()
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            for peer in peers {
                if let Ok(mut pm) = self.inner.path_manager.lock() {
                    pm.reset_probe_cooldown(peer);
                }
                try_probe_lan_peer(&self.inner, peer, true);
            }
        }
    }

    pub fn close_lan_connection_for_peer(&self, peer: DeviceId) {
        close_lan_connections_for_peer(&self.inner, peer, GoAwayReason::NormalShutdown);
    }

    pub fn invalidate_relay_session(&self, peer: DeviceId) {
        if let Ok(mut sessions) = self.inner.sessions.lock() {
            sessions.remove(&peer);
        }
    }

    pub fn notify_network_changed(&self) {
        let mut conn_ids = Vec::new();
        if let Ok(mut sessions) = self.inner.lan_sessions.lock() {
            conn_ids.extend(sessions.keys().copied());
            sessions.clear();
        }
        if let Ok(mut map) = self.inner.lan_conn_to_peer.lock() {
            conn_ids.extend(map.keys().copied());
            map.clear();
        }
        if let Ok(mut pending) = self.inner.pending_lan_init.lock() {
            conn_ids.extend(pending.keys().copied());
            pending.clear();
        }
        if let Ok(mut pending) = self.inner.pending_lan_resp.lock() {
            conn_ids.extend(pending.keys().copied());
            pending.clear();
        }
        if let Ok(mut probes) = self.inner.pending_path_probes.lock() {
            probes.clear();
        }
        if let Some(ref lan) = self.inner.lan {
            conn_ids.sort_unstable();
            conn_ids.dedup();
            for conn_id in conn_ids {
                lan.close_connection(conn_id, GoAwayReason::NormalShutdown);
            }
        }
        let demoted = self
            .inner
            .path_manager
            .lock()
            .map(|mut pm| pm.demote_all_to_relay())
            .unwrap_or_default();
        for (peer, path) in demoted {
            let _ = self
                .inner
                .events_tx
                .send(NodeEvent::PathSwitched { peer, path });
        }

        self.inner.relay.notify_network_changed();

        if !self.is_relay_only() {
            let peers: Vec<DeviceId> = self
                .inner
                .trusted_lan_peers
                .lock()
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            for peer in peers {
                if let Ok(mut pm) = self.inner.path_manager.lock() {
                    pm.reset_probe_cooldown(peer);
                }
                try_probe_lan_peer(&self.inner, peer, true);
            }
        }
    }

    pub fn set_heartbeat_interval(&self, interval: Duration) {
        self.inner.relay.set_heartbeat_interval(interval);
    }

    pub fn heartbeat_interval(&self) -> Duration {
        self.inner.relay.heartbeat_interval()
    }

    pub async fn wait_path_kind(
        &self,
        peer: DeviceId,
        target_kind: PathKind,
        timeout: Duration,
    ) -> Result<ActivePathInfo, CoreError> {
        let mut rx = self.subscribe_events();
        let cur = self.active_path(peer);
        if cur.kind == target_kind {
            return Ok(cur);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(CoreError::Transport(
                    axon_transport::TransportError::Timeout,
                ));
            }
            let rem = deadline.saturating_duration_since(now);
            match tokio::time::timeout(rem, rx.recv()).await {
                Ok(Ok(NodeEvent::PathSwitched { peer: p, path }))
                    if p == peer && path.kind == target_kind =>
                {
                    return Ok(path);
                }
                Ok(Ok(_)) => {
                    let check = self.active_path(peer);
                    if check.kind == target_kind {
                        return Ok(check);
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                    let check = self.active_path(peer);
                    if check.kind == target_kind {
                        return Ok(check);
                    }
                }
                Ok(Err(_)) => return Err(CoreError::Shutdown),
                Err(_) => {
                    return Err(CoreError::Transport(
                        axon_transport::TransportError::Timeout,
                    ));
                }
            }
        }
    }

    pub async fn ping_peer_rtt(
        &self,
        peer: DeviceId,
        priority: Priority,
        timeout: Duration,
    ) -> Result<Duration, CoreError> {
        let probe_id = self.inner.next_probe_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self
                .inner
                .pending_rtt_probes
                .lock()
                .map_err(|_| CoreError::Shutdown)?;
            map.insert(probe_id, tx);
        }
        let started = Instant::now();
        let pkt = InnerPacket {
            service_id: ServiceId::CoreControl,
            msg_type: core_msg::PATH_PROBE,
            flags: InnerFlags::EMPTY,
            seq: self.next_seq(),
            body: encode_cbor(&PathProbe {
                probe_id,
                timestamp_ms: unix_now() * 1000,
            })?,
        };
        if let Err(e) = self.send_inner(peer, priority, &pkt).await {
            if let Ok(mut map) = self.inner.pending_rtt_probes.lock() {
                map.remove(&probe_id);
            }
            return Err(e);
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(done_at)) => Ok(done_at.saturating_duration_since(started)),
            Ok(Err(_)) => Err(CoreError::Shutdown),
            Err(_) => {
                if let Ok(mut map) = self.inner.pending_rtt_probes.lock() {
                    map.remove(&probe_id);
                }
                Err(CoreError::Transport(
                    axon_transport::TransportError::Timeout,
                ))
            }
        }
    }

    pub fn authenticated_devices_for_user(&self, user_id: UserId) -> Vec<DeviceId> {
        let mut out = HashSet::new();
        if let Ok(sessions) = self.inner.sessions.lock() {
            for s in sessions.values() {
                if s.peer.user_id == user_id {
                    out.insert(s.peer.device_id);
                }
            }
        }
        if let Ok(lan_sessions) = self.inner.lan_sessions.lock() {
            for s in lan_sessions.values() {
                if s.peer.user_id == user_id {
                    out.insert(s.peer.device_id);
                }
            }
        }
        out.into_iter().collect()
    }

    pub fn store_kv(&self, namespace: &str, key: &str, plaintext: &[u8]) -> Result<(), CoreError> {
        let store = self.inner.store.lock().map_err(|_| CoreError::Shutdown)?;
        store.put_kv(namespace, key, plaintext, unix_now())
    }

    pub fn load_kv(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        let store = self.inner.store.lock().map_err(|_| CoreError::Shutdown)?;
        store.get_kv(namespace, key)
    }

    pub fn list_kv(&self, namespace: &str) -> Result<Vec<(String, Vec<u8>)>, CoreError> {
        let store = self.inner.store.lock().map_err(|_| CoreError::Shutdown)?;
        store.list_kv(namespace)
    }

    pub fn delete_kv(&self, namespace: &str, key: &str) -> Result<(), CoreError> {
        let store = self.inner.store.lock().map_err(|_| CoreError::Shutdown)?;
        store.delete_kv(namespace, key)
    }

    pub fn store_chat_message(
        &self,
        msg_id: MsgId,
        conversation_id: &str,
        sent_at_ms: u64,
        plaintext: &[u8],
    ) -> Result<bool, CoreError> {
        let store = self.inner.store.lock().map_err(|_| CoreError::Shutdown)?;
        store.store_message(msg_id, conversation_id, sent_at_ms, plaintext)
    }

    pub fn list_chat_messages(
        &self,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredMessageRow>, CoreError> {
        let store = self.inner.store.lock().map_err(|_| CoreError::Shutdown)?;
        store.list_messages(conversation_id, limit)
    }

    pub fn record_audit(
        &self,
        actor_user: UserId,
        actor_device: DeviceId,
        action: &str,
        outcome: &str,
    ) {
        if let Ok(store) = self.inner.store.lock() {
            let _ = store.append_audit(unix_now(), actor_user, actor_device, action, outcome);
        }
    }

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
        let res = acl.authorize(&rev, sender_user, sender_device, cap, resource);
        let outcome = if res.is_ok() { "allow" } else { "deny" };
        self.record_audit(
            sender_user,
            sender_device,
            &format!("{cap:?}:{resource}"),
            outcome,
        );
        res?;
        Ok(())
    }

    pub fn with_acl_mut<F, R>(&self, f: F) -> Result<R, CoreError>
    where
        F: FnOnce(&mut AclPolicy) -> R,
    {
        let mut acl = self.inner.acl.lock().map_err(|_| CoreError::Shutdown)?;
        Ok(f(&mut acl))
    }

    pub async fn ensure_session(
        &self,
        peer_device_id: DeviceId,
        timeout: Duration,
    ) -> Result<(), CoreError> {
        if let Ok(mut trusted) = self.inner.trusted_lan_peers.lock() {
            trusted.insert(peer_device_id);
        }

        let lan_ready = {
            let active = self.active_path(peer_device_id);
            if active.kind == PathKind::LanDirect {
                if let Some(cid) = active.lan_conn_id {
                    self.inner
                        .lan_sessions
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&cid).map(|s| !s.transport.needs_rekey()))
                        .unwrap_or(false)
                } else {
                    false
                }
            } else {
                false
            }
        };
        if lan_ready {
            return Ok(());
        }

        try_probe_lan_peer(&self.inner, peer_device_id, false);
        ensure_relay_session_inner(&self.inner, peer_device_id, timeout).await
    }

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

    pub fn send_inner_existing_session(
        &self,
        peer_device_id: DeviceId,
        priority: Priority,
        packet: &InnerPacket,
    ) -> Result<(u32, u64), CoreError> {
        if let Some(res) = try_send_via_active_lan(&self.inner, peer_device_id, priority, packet) {
            return res;
        }
        send_via_relay_existing_session(&self.inner, peer_device_id, priority, packet)
    }

    pub fn send_inner_offline_sealed(
        &self,
        target_device_id: DeviceId,
        priority: Priority,
        msg_id: MsgId,
        ttl_sec: u32,
        packet: &InnerPacket,
    ) -> Result<u32, CoreError> {
        if let Some(Ok(_)) =
            try_send_via_active_lan(&self.inner, target_device_id, priority, packet)
        {
            return Ok(0);
        }
        let (prekey_id, recipient_pub) = select_peer_prekey(&self.inner, target_device_id)?;
        let prologue =
            offline_noise_prologue(self.device_id(), target_device_id, msg_id, prekey_id);
        let inner_env = OfflineInnerEnvelope {
            sender_user_pub_key: self.inner.identity.user_pub_key,
            sender_device_cert: self.inner.identity.cert.clone(),
            inner_packet_bytes: packet.encode(),
        };
        let plaintext = encode_cbor(&inner_env)?;
        let noise_x_message = seal_offline_noise_x(
            &self.inner.identity.keys.dh,
            &recipient_pub,
            &prologue,
            &plaintext,
        )?;
        let wire_env = OfflineWireEnvelope {
            prekey_id,
            flags: 0,
            noise_x_message,
        };
        let route = RouteUnicast {
            source_device_id: self.device_id(),
            target_device_id,
            msg_id,
            ttl_sec,
            enc_mode: EncMode::OfflineSealed,
            session_epoch: 0,
            nonce: 0,
            ciphertext: wire_env.encode()?,
        };
        self.inner
            .relay
            .send_unicast(priority, FrameFlags::STORE_IF_OFFLINE, &route)?;
        Ok(prekey_id)
    }

    pub fn send_prekey_sync(&self, target_device_id: DeviceId) -> Result<(), CoreError> {
        let bundle = self.local_prekey_bundle()?;
        let pkt = InnerPacket {
            service_id: ServiceId::CoreControl,
            msg_type: core_msg::PREKEY_SYNC,
            flags: InnerFlags::EMPTY,
            seq: self.next_seq(),
            body: encode_cbor(&bundle)?,
        };
        let _ = self.send_inner_offline_sealed(
            target_device_id,
            Priority::P0,
            new_msg_id(),
            14 * 86_400,
            &pkt,
        )?;
        Ok(())
    }

    pub async fn pull_mailbox_once(
        &self,
        limit: u32,
        after_seq: Option<u64>,
        timeout: Duration,
    ) -> Result<MailboxPullDone, CoreError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut waiters = self
                .inner
                .mailbox_pull_waiters
                .lock()
                .map_err(|_| CoreError::Shutdown)?;
            waiters.push_back(tx);
        }
        self.inner.relay.send_mailbox_pull(limit, after_seq)?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(_)) => Err(CoreError::Shutdown),
            Err(_) => Err(CoreError::Transport(
                axon_transport::TransportError::Timeout,
            )),
        }
    }

    pub async fn ack_mailbox(
        &self,
        msg_ids: Vec<MsgId>,
        timeout: Duration,
    ) -> Result<MailboxAckResp, CoreError> {
        if msg_ids.is_empty() {
            return Ok(MailboxAckResp {
                deleted_count: 0,
                remaining_count: 0,
            });
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut waiters = self
                .inner
                .mailbox_ack_waiters
                .lock()
                .map_err(|_| CoreError::Shutdown)?;
            waiters.push_back(tx);
        }
        self.inner.relay.send_mailbox_ack(msg_ids)?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(CoreError::Shutdown),
            Err(_) => Err(CoreError::Transport(
                axon_transport::TransportError::Timeout,
            )),
        }
    }

    pub async fn drain_mailbox(&self, timeout: Duration) -> Result<u32, CoreError> {
        let mut cursor = None;
        let mut total = 0u32;
        loop {
            let done = self.pull_mailbox_once(50, cursor, timeout).await?;
            total = total.saturating_add(done.delivered_count);
            if !done.has_more || done.delivered_count == 0 {
                break;
            }
            cursor = Some(done.last_seq);
        }
        Ok(total)
    }

    pub async fn revoke_device(
        &self,
        user_root: &UserIdentity,
        target_device: DeviceId,
        seq: u64,
        notify_peers: &[DeviceId],
    ) -> Result<DeviceRevocation, CoreError> {
        let rev = user_root.sign_device_revocation(target_device, seq);

        apply_verified_revocation(&self.inner, &rev)?;

        self.inner.relay.send_revocation(&rev)?;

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
        if let Some(ref lan) = self.inner.lan {
            lan.shutdown();
        }
    }
}

pub(crate) async fn ensure_relay_session_inner(
    inner: &Arc<NodeInner>,
    peer_device_id: DeviceId,
    timeout: Duration,
) -> Result<(), CoreError> {
    {
        let sessions = inner.sessions.lock().map_err(|_| CoreError::Shutdown)?;
        if let Some(sess) = sessions.get(&peer_device_id) {
            if !sess.transport.needs_rekey() {
                return Ok(());
            }
        }
    }

    let (wait_tx, wait_rx) = oneshot::channel();
    let maybe_msg1: Option<(u32, Vec<u8>)> = {
        let mut pending = inner.pending_init.lock().map_err(|_| CoreError::Shutdown)?;
        if let Some(existing) = pending.get_mut(&peer_device_id) {
            existing.waiters.push(wait_tx);
            None
        } else {
            let epoch = random_u32_nonzero()?;
            let prologue = noise_prologue(epoch, inner.identity.device_id(), peer_device_id);
            let mut hs = NoiseHandshake::new_xx_initiator(&inner.identity.keys.dh, &prologue)?;

            let msg1 = hs.write_message(&[])?;
            pending.insert(
                peer_device_id,
                PendingInitiator {
                    epoch,
                    pattern: NoisePatternKind::Xx,
                    msg1: msg1.clone(),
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
            source_device_id: inner.identity.device_id(),
            target_device_id: peer_device_id,
            msg_id: new_msg_id(),
            ttl_sec: 0,
            enc_mode: EncMode::NoiseHandshake,
            session_epoch: epoch,
            nonce: 0,
            ciphertext: env.encode()?,
        };
        inner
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
            if let Ok(mut pending) = inner.pending_init.lock() {
                pending.remove(&peer_device_id);
            }
            Err(CoreError::HandshakeTimeout(peer_device_id))
        }
    }
}

fn send_via_relay_existing_session(
    inner: &Arc<NodeInner>,
    peer_device_id: DeviceId,
    priority: Priority,
    packet: &InnerPacket,
) -> Result<(u32, u64), CoreError> {
    let plaintext = packet.encode();
    let (epoch, nonce, ciphertext) = {
        let mut sessions = inner.sessions.lock().map_err(|_| CoreError::Shutdown)?;
        let sess = sessions
            .get_mut(&peer_device_id)
            .ok_or(CoreError::HandshakeTimeout(peer_device_id))?;
        let epoch = sess.transport.session_epoch();
        let (nonce, ct) = sess.transport.encrypt(&plaintext)?;
        (epoch, nonce, ct)
    };

    let route = RouteUnicast {
        source_device_id: inner.identity.device_id(),
        target_device_id: peer_device_id,
        msg_id: new_msg_id(),
        ttl_sec: 0,
        enc_mode: EncMode::NoiseTransport,
        session_epoch: epoch,
        nonce,
        ciphertext,
    };
    inner
        .relay
        .send_unicast(priority, FrameFlags::EMPTY, &route)?;
    Ok((epoch, nonce))
}

fn select_peer_prekey(
    inner: &Arc<NodeInner>,
    target_device_id: DeviceId,
) -> Result<(u32, [u8; 32]), CoreError> {
    if let Ok(mut map) = inner.peer_prekeys.lock() {
        if let Some(cache) = map.get_mut(&target_device_id) {
            if let Some(otpk) = cache.one_time_prekeys.pop_front() {
                return Ok(otpk);
            }
            return Ok(cache.signed_prekey);
        }
    }
    if let Ok(certs) = inner.peer_certs.lock() {
        if let Some((_, cert)) = certs.get(&target_device_id) {
            return Ok((0, cert.device_dh_pub));
        }
    }
    if let Ok(sessions) = inner.sessions.lock() {
        if let Some(sess) = sessions.get(&target_device_id) {
            return Ok((0, sess.peer.device_cert.device_dh_pub));
        }
    }
    Err(CoreError::UnknownPeer(target_device_id))
}

fn verify_prekey_bundle(
    expected_device_id: DeviceId,
    device_sign_pub: &[u8; 32],
    bundle: &PreKeyBundle,
) -> Result<(), CoreError> {
    if bundle.device_id != expected_device_id {
        return Err(CoreError::InvalidCertificate(
            "PreKeyBundle device_id mismatch".to_string(),
        ));
    }
    let sb = bundle.signing_bytes();
    verify_ed25519(device_sign_pub, &sb, &bundle.sig)?;
    Ok(())
}

fn install_peer_prekeys(inner: &Arc<NodeInner>, bundle: PreKeyBundle) {
    let mut otpks = VecDeque::with_capacity(bundle.one_time_prekeys.len());
    for rec in bundle.one_time_prekeys {
        otpks.push_back((rec.prekey_id, rec.pub_key));
    }
    if let Ok(mut map) = inner.peer_prekeys.lock() {
        map.insert(
            bundle.device_id,
            PeerPreKeyCache {
                signed_prekey: (bundle.signed_prekey.prekey_id, bundle.signed_prekey.pub_key),
                one_time_prekeys: otpks,
            },
        );
    }
}

async fn run_inbound_loop(inner: Arc<NodeInner>, mut rx: mpsc::Receiver<TransportEvent>) {
    while let Some(ev) = rx.recv().await {
        match ev {
            TransportEvent::Connected(auth_resp) => {
                let _ = inner.events_tx.send(NodeEvent::RelayConnected);
                retransmit_pending_relay_handshakes(&inner);
                if auth_resp.pending_mailbox_count > 0 {
                    let _ = inner
                        .events_tx
                        .send(NodeEvent::MailboxPending(auth_resp.pending_mailbox_count));
                    if inner.auto_pull_mailbox {
                        let _ = inner.relay.send_mailbox_pull(100, None);
                    }
                }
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
            TransportEvent::MailboxPullDone(done) => {
                let waiter = inner
                    .mailbox_pull_waiters
                    .lock()
                    .ok()
                    .and_then(|mut q| q.pop_front());
                if let Some(tx) = waiter {
                    let _ = tx.send(done);
                } else if done.has_more && inner.auto_pull_mailbox {
                    let _ = inner.relay.send_mailbox_pull(100, Some(done.last_seq));
                }
            }
            TransportEvent::MailboxAckResp(resp) => {
                let waiter = inner
                    .mailbox_ack_waiters
                    .lock()
                    .ok()
                    .and_then(|mut q| q.pop_front());
                if let Some(tx) = waiter {
                    let _ = tx.send(resp);
                }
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
        EncMode::OfflineSealed => handle_offline_sealed_frame(inner, route).await,
    }
}

async fn handle_offline_sealed_frame(
    inner: &Arc<NodeInner>,
    route: RouteUnicast,
) -> Result<(), CoreError> {
    let already_seen = inner
        .store
        .lock()
        .map_err(|_| CoreError::Shutdown)?
        .has_dedup(route.msg_id)?;
    if already_seen {
        debug!(msg = %route.msg_id, "dropping duplicate offline message via SQLite msg_id dedup");
        if inner.auto_ack_mailbox {
            let _ = inner.relay.send_mailbox_ack(vec![route.msg_id]);
        }
        return Ok(());
    }

    let wire_env = OfflineWireEnvelope::decode(&route.ciphertext)?;
    let prologue = offline_noise_prologue(
        route.source_device_id,
        inner.identity.device_id(),
        route.msg_id,
        wire_env.prekey_id,
    );

    let (remote_static_dh, plaintext) = {
        let mut prekeys = inner
            .local_prekeys
            .lock()
            .map_err(|_| CoreError::Shutdown)?;
        let res = prekeys.open_for_prekey(
            wire_env.prekey_id,
            &inner.identity.keys.dh,
            &prologue,
            &wire_env.noise_x_message,
        )?;
        if let Ok(store) = inner.store.lock() {
            let _ = save_local_prekeys(&store, &prekeys);
        }
        res
    };

    let inner_env: OfflineInnerEnvelope = decode_cbor(&plaintext)?;
    verify_device_cert_wire(
        &inner_env.sender_user_pub_key,
        &inner_env.sender_device_cert,
        unix_now(),
    )?;
    if inner_env.sender_device_cert.device_id != route.source_device_id {
        return Err(CoreError::InvalidCertificate(
            "offline DeviceCert device_id does not match route source_device_id".to_string(),
        ));
    }
    if inner_env.sender_device_cert.device_dh_pub != remote_static_dh {
        return Err(CoreError::InvalidCertificate(
            "offline DeviceCert device_dh_pub does not match Noise_X remote static key".to_string(),
        ));
    }

    let sender_user_id = inner_env.sender_device_cert.user_id;
    let sender_device_id = inner_env.sender_device_cert.device_id;

    let revoked = inner
        .revocations
        .lock()
        .map(|r| r.is_revoked(sender_user_id, sender_device_id))
        .unwrap_or(false);
    if revoked {
        return Err(CoreError::DeviceRevoked(sender_device_id));
    }

    let packet = InnerPacket::decode(&inner_env.inner_packet_bytes)?;

    let is_new = inner
        .store
        .lock()
        .map_err(|_| CoreError::Shutdown)?
        .record_dedup_if_new(route.msg_id, unix_now())?;

    if inner.auto_ack_mailbox {
        let _ = inner.relay.send_mailbox_ack(vec![route.msg_id]);
    }

    if !is_new {
        return Ok(());
    }

    if let Ok(mut known) = inner.known_user_pubs.lock() {
        known.insert(sender_user_id, inner_env.sender_user_pub_key);
    }
    if let Ok(mut certs) = inner.peer_certs.lock() {
        certs.insert(
            sender_device_id,
            (
                inner_env.sender_user_pub_key,
                inner_env.sender_device_cert.clone(),
            ),
        );
    }

    if packet.service_id == ServiceId::CoreControl {
        handle_core_control(
            inner,
            sender_user_id,
            sender_device_id,
            Some(&inner_env.sender_device_cert.device_sign_pub),
            &packet,
        )?;
        return Ok(());
    }

    dispatch_to_service(
        inner,
        VerifiedIncoming {
            sender_user_id,
            sender_device_id,
            msg_id: route.msg_id,
            session_epoch: 0,
            nonce: 0,
            via_offline: true,
            packet,
        },
    )
    .await;

    Ok(())
}

fn handle_handshake_frame(inner: &Arc<NodeInner>, route: RouteUnicast) -> Result<(), CoreError> {
    let env = NoiseHandshakeEnvelope::decode(&route.ciphertext)?;
    let peer_id = route.source_device_id;
    let epoch = route.session_epoch;

    match (env.pattern, env.step) {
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
                    record_authenticated_peer(inner, &peer_ident, transport);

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

            record_authenticated_peer(inner, &peer_ident, transport);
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

            record_authenticated_peer(inner, &peer_ident, transport);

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

pub(crate) fn record_known_peer_identity(inner: &Arc<NodeInner>, peer_ident: &PeerIdentity) {
    if let Ok(mut known) = inner.known_user_pubs.lock() {
        known.insert(peer_ident.user_id, peer_ident.user_pub_key);
    }
    if let Ok(mut certs) = inner.peer_certs.lock() {
        certs.insert(
            peer_ident.device_id,
            (peer_ident.user_pub_key, peer_ident.device_cert.clone()),
        );
    }
    if let Ok(mut trusted) = inner.trusted_lan_peers.lock() {
        trusted.insert(peer_ident.device_id);
    }
}

fn record_authenticated_peer(
    inner: &Arc<NodeInner>,
    peer_ident: &PeerIdentity,
    transport: NoiseTransport,
) {
    record_known_peer_identity(inner, peer_ident);
    if let Ok(mut sessions) = inner.sessions.lock() {
        sessions.insert(
            peer_ident.device_id,
            EstablishedSession {
                peer: peer_ident.clone(),
                transport,
            },
        );
    }
    try_probe_lan_peer(inner, peer_ident.device_id, false);
}

pub(crate) fn verify_handshake_identity(
    inner: &Arc<NodeInner>,
    payload: &[u8],
    remote_static_dh_pub: [u8; 32],
    expected_device_id: Option<DeviceId>,
) -> Result<PeerIdentity, CoreError> {
    let ident: HandshakeIdentity = decode_cbor(payload)?;
    verify_device_cert_wire(&ident.user_pub_key, &ident.device_cert, unix_now())?;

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
    let (sender_user_id, sender_device_id, sender_sign_pub, plaintext) = {
        let mut sessions = inner.sessions.lock().map_err(|_| CoreError::Shutdown)?;
        let Some(sess) = sessions.get_mut(&route.source_device_id) else {
            drop(sessions);
            debug!(
                source = %route.source_device_id,
                epoch = route.session_epoch,
                "dropping transport frame for unknown session"
            );
            maybe_heal_desynced_relay_session(inner, route.source_device_id);
            return Ok(());
        };
        if sess.transport.session_epoch() != route.session_epoch {
            let expected = sess.transport.session_epoch();
            sessions.remove(&route.source_device_id);
            drop(sessions);
            debug!(
                source = %route.source_device_id,
                got = route.session_epoch,
                expected,
                "dropping transport frame for stale session_epoch"
            );
            maybe_heal_desynced_relay_session(inner, route.source_device_id);
            return Ok(());
        }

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
        (
            sess.peer.user_id,
            sess.peer.device_id,
            sess.peer.device_cert.device_sign_pub,
            pt,
        )
    };

    let packet = InnerPacket::decode(&plaintext)?;

    if packet.service_id == ServiceId::CoreControl {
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
            msg_id: route.msg_id,
            session_epoch: route.session_epoch,
            nonce: route.nonce,
            via_offline: false,
            packet,
        },
    )
    .await;

    Ok(())
}

pub(crate) async fn dispatch_to_service(inner: &Arc<NodeInner>, incoming: VerifiedIncoming) {
    let handler = inner
        .service_handlers
        .lock()
        .ok()
        .and_then(|map| map.get(&incoming.packet.service_id.as_u8()).cloned());

    if let Some(tx) = handler {
        let _ = tx.send(incoming).await;
    } else {
        debug!(service = ?incoming.packet.service_id, "no registered handler for service");
    }
}

pub(crate) fn handle_core_control(
    inner: &Arc<NodeInner>,
    sender_user_id: UserId,
    sender_device_id: DeviceId,
    sender_sign_pub: Option<&[u8; 32]>,
    packet: &InnerPacket,
) -> Result<(), CoreError> {
    match packet.msg_type {
        core_msg::DEVICE_REVOKE => {
            let rev: DeviceRevocation = decode_cbor(&packet.body)?;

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
        core_msg::PREKEY_SYNC => {
            let bundle: PreKeyBundle = decode_cbor(&packet.body)?;
            let sign_pub = match sender_sign_pub {
                Some(sp) => *sp,
                None => inner
                    .peer_certs
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&sender_device_id).map(|(_, c)| c.device_sign_pub))
                    .ok_or_else(|| {
                        CoreError::InvalidCertificate("missing peer device_sign_pub".to_string())
                    })?,
            };
            verify_prekey_bundle(sender_device_id, &sign_pub, &bundle)?;
            install_peer_prekeys(inner, bundle);
        }
        core_msg::PATH_PROBE => {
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
            } else {
                let reply = InnerPacket {
                    service_id: ServiceId::CoreControl,
                    msg_type: core_msg::PATH_PROBE,
                    flags: InnerFlags::IS_RESPONSE,
                    seq: packet.seq,
                    body: encode_cbor(&probe)?,
                };
                if try_send_via_active_lan(inner, sender_device_id, Priority::P0, &reply).is_none()
                {
                    let _ = send_via_relay_existing_session(
                        inner,
                        sender_device_id,
                        Priority::P1,
                        &reply,
                    );
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn retransmit_pending_relay_handshakes(inner: &Arc<NodeInner>) {
    let entries: Vec<(DeviceId, u32, NoisePatternKind, Vec<u8>)> = inner
        .pending_init
        .lock()
        .ok()
        .map(|map| {
            map.iter()
                .map(|(&peer, p)| (peer, p.epoch, p.pattern, p.msg1.clone()))
                .collect()
        })
        .unwrap_or_default();

    for (peer_device_id, epoch, pattern, msg1) in entries {
        let env = NoiseHandshakeEnvelope {
            pattern,
            step: 1,
            message: msg1,
        };
        if let Ok(ciphertext) = env.encode() {
            let route = RouteUnicast {
                source_device_id: inner.identity.device_id(),
                target_device_id: peer_device_id,
                msg_id: new_msg_id(),
                ttl_sec: 0,
                enc_mode: EncMode::NoiseHandshake,
                session_epoch: epoch,
                nonce: 0,
                ciphertext,
            };
            let _ = inner
                .relay
                .send_unicast(Priority::P0, FrameFlags::EMPTY, &route);
        }
    }
}

fn maybe_heal_desynced_relay_session(inner: &Arc<NodeInner>, peer_device_id: DeviceId) {
    if !inner.relay.is_connected() {
        return;
    }
    let now = Instant::now();
    let should_trigger = if let Ok(mut map) = inner.last_session_heal.lock() {
        if map.len() > 256 {
            map.retain(|_, ts| ts.elapsed() < Duration::from_secs(60));
        }
        match map.get(&peer_device_id) {
            Some(prev) if prev.elapsed() < Duration::from_secs(2) => false,
            _ => {
                map.insert(peer_device_id, now);
                true
            }
        }
    } else {
        false
    };
    if !should_trigger {
        return;
    }
    info!(
        peer = %peer_device_id,
        "received relay transport frame for unknown/stale session; initiating Noise_XX session heal"
    );
    let inner_bg = Arc::clone(inner);
    tokio::spawn(async move {
        let _ = ensure_relay_session_inner(&inner_bg, peer_device_id, Duration::from_secs(5)).await;
    });
}

fn apply_verified_revocation(
    inner: &Arc<NodeInner>,
    rev: &DeviceRevocation,
) -> Result<(), CoreError> {
    {
        let mut store = inner.revocations.lock().map_err(|_| CoreError::Shutdown)?;
        store.record_verified(rev)?;
    }

    if let Ok(mut sessions) = inner.sessions.lock() {
        sessions.remove(&rev.revoked_device_id);
    }
    if let Ok(mut pending) = inner.pending_init.lock() {
        pending.remove(&rev.revoked_device_id);
    }
    if let Ok(mut prekeys) = inner.peer_prekeys.lock() {
        prekeys.remove(&rev.revoked_device_id);
    }
    close_lan_connections_for_peer(inner, rev.revoked_device_id, GoAwayReason::DeviceRevoked);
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

pub(crate) fn new_msg_id() -> MsgId {
    MsgId::from_bytes(*Uuid::now_v7().as_bytes())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedLocalPreKeys {
    next_id: u32,
    spk: (u32, [u8; 32]),
    prev_spk: Option<(u32, [u8; 32])>,
    otpks: Vec<(u32, [u8; 32])>,
}

fn load_or_create_local_prekeys(store: &EncryptedStore) -> Result<LocalPreKeyStore, CoreError> {
    if let Some(raw) = store.get_kv("core_prekeys", "local")? {
        if let Ok(p) = toml::from_slice::<PersistedLocalPreKeys>(&raw) {
            let spk = (p.spk.0, DeviceDhKey::from_secret_bytes(&p.spk.1));
            let prev = p
                .prev_spk
                .map(|(id, k)| (id, DeviceDhKey::from_secret_bytes(&k)));
            let otpks: HashMap<u32, DeviceDhKey> = p
                .otpks
                .into_iter()
                .map(|(id, k)| (id, DeviceDhKey::from_secret_bytes(&k)))
                .collect();
            return Ok(LocalPreKeyStore::from_parts(p.next_id, spk, prev, otpks));
        }
    }
    let fresh = LocalPreKeyStore::generate(16)?;
    save_local_prekeys(store, &fresh)?;
    Ok(fresh)
}

fn save_local_prekeys(store: &EncryptedStore, prekeys: &LocalPreKeyStore) -> Result<(), CoreError> {
    let parts = prekeys.export_secret_parts();
    let p = PersistedLocalPreKeys {
        next_id: parts.next_id,
        spk: parts.spk,
        prev_spk: parts.prev_spk,
        otpks: parts.otpks,
    };
    let raw = toml::to_string(&p).map_err(|e| CoreError::Serde(e.to_string()))?;
    store.put_kv("core_prekeys", "local", raw.as_bytes(), unix_now())
}

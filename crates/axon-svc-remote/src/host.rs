use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axon_core::{AxonNode, Capability, NodeEvent, VerifiedIncoming};
use axon_wire::cbor::{decode_cbor, encode_cbor, Encode};
use axon_wire::{
    inner_err, term_msg, AttachMode, DeviceId, InnerError, InnerFlags, InnerPacket,
    ModeChangeAction, Priority, ServiceId, SessionId, TermAttachReq, TermAttachResp,
    TermBackendKind, TermCloseReq, TermCloseResp, TermCreateReq, TermCreateResp, TermData,
    TermDetachReq, TermDetachResp, TermListResp, TermMode, TermModeChangeNotify, TermModeChangeReq,
    TermResize, TermSessionInfo,
};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info};
use uuid::Uuid;

use crate::arbitration::{SessionLockError, SessionLockState};
use crate::backend::{
    create_backend, BackendPreference, SpawnOptions, SpawnedTerminal, TerminalBackend,
};
use crate::ring_buffer::{OutputRingBuffer, DEFAULT_RING_BUFFER_CAP};
use crate::RemoteError;

const MAX_TERM_DATA_CHUNK: usize = 4096;

#[derive(Debug, Clone)]
pub struct RemoteHostConfig {
    pub backend_preference: BackendPreference,
    pub ring_buffer_cap: usize,
    pub default_shell: Option<String>,
    pub default_cwd: Option<String>,
}

impl Default for RemoteHostConfig {
    fn default() -> Self {
        Self {
            backend_preference: BackendPreference::TmuxPreferred,
            ring_buffer_cap: DEFAULT_RING_BUFFER_CAP,
            default_shell: None,
            default_cwd: None,
        }
    }
}

struct ManagedSession {
    session_id: SessionId,
    name: String,
    backend_kind: TermBackendKind,
    cols: u16,
    rows: u16,
    created_at: u64,
    lock: SessionLockState,
    ring: OutputRingBuffer,
    terminal: Arc<SpawnedTerminalHandle>,
}

struct SpawnedTerminalHandle {
    inner: SpawnedTerminal,
}

impl ManagedSession {
    fn info(&self) -> TermSessionInfo {
        TermSessionInfo {
            session_id: self.session_id,
            name: self.name.clone(),
            backend: self.backend_kind.as_u8(),
            cols: self.cols,
            rows: self.rows,
            mode: self.lock.mode().as_u8(),
            writer_device_id: self.lock.writer(),
            attached_count: self.lock.attached_count(),
            current_offset: self.ring.current_offset(),
            created_at: self.created_at,
        }
    }
}

#[derive(Clone)]
pub struct RemoteHostService {
    node: AxonNode,
    backend: Arc<dyn TerminalBackend>,
    config: RemoteHostConfig,
    sessions: Arc<Mutex<HashMap<SessionId, ManagedSession>>>,
    takeover_tx: broadcast::Sender<(SessionId, DeviceId)>,
}

impl RemoteHostService {
    pub fn start(node: AxonNode, config: RemoteHostConfig) -> Self {
        let backend = create_backend(config.backend_preference);
        info!(backend = ?backend.kind(), "starting RemoteHostService");

        let rx = node.register_service(ServiceId::RemoteTerminal);
        let events_rx = node.subscribe_events();
        let (takeover_tx, _) = broadcast::channel(64);
        let svc = Self {
            node,
            backend,
            config,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            takeover_tx,
        };

        svc.adopt_surviving_sessions();

        let svc_in = svc.clone();
        tokio::spawn(async move {
            svc_in.run_incoming_loop(rx).await;
        });

        let svc_ev = svc.clone();
        tokio::spawn(async move {
            svc_ev.run_node_events_loop(events_rx).await;
        });

        svc
    }

    pub fn backend_kind(&self) -> TermBackendKind {
        self.backend.kind()
    }

    pub fn subscribe_takeovers(&self) -> broadcast::Receiver<(SessionId, DeviceId)> {
        self.takeover_tx.subscribe()
    }

    pub fn set_session_agent_active(&self, session_id: SessionId) -> bool {
        let notify_list = {
            let Ok(mut map) = self.sessions.lock() else {
                return false;
            };
            let Some(sess) = map.get_mut(&session_id) else {
                return false;
            };
            sess.lock.set_agent_active();
            sess.lock.attached_devices()
        };
        for (dev, access) in notify_list {
            let note = TermModeChangeNotify {
                req_seq: 0,
                session_id,
                mode: TermMode::AgentActive.as_u8(),
                writer_device_id: None,
                your_access: access.as_u8(),
            };
            if let Ok(body) = encode_cbor(&note) {
                let pkt = InnerPacket {
                    service_id: ServiceId::RemoteTerminal,
                    msg_type: term_msg::TERM_MODE_CHANGE,
                    flags: InnerFlags::EMPTY,
                    seq: self.node.next_seq(),
                    body,
                };
                let _ = self
                    .node
                    .send_inner_existing_session(dev, Priority::P0, &pkt);
            }
        }
        true
    }

    pub fn shutdown_sessions(&self) {
        if let Ok(mut map) = self.sessions.lock() {
            for (_, sess) in map.drain() {
                if sess.backend_kind == TermBackendKind::NativePty {
                    sess.terminal.inner.kill();
                } else {
                    sess.terminal.inner.detach_bridge();
                }
            }
        }
    }

    fn adopt_surviving_sessions(&self) {
        let discovered = self.backend.discover_existing();
        for item in discovered {
            let Ok((mut spawned, snapshot)) = self.backend.reattach_existing(&item) else {
                continue;
            };
            let (dummy_tx, dummy_rx) = mpsc::channel(1);
            drop(dummy_tx);
            let output_rx = std::mem::replace(&mut spawned.output_rx, dummy_rx);
            let backend_kind = spawned.backend_kind;
            let mut ring = OutputRingBuffer::new(self.config.ring_buffer_cap);
            if !snapshot.is_empty() {
                ring.push(&snapshot);
            }
            let managed = ManagedSession {
                session_id: item.session_id,
                name: item.tmux_name.clone(),
                backend_kind,
                cols: item.cols,
                rows: item.rows,
                created_at: unix_now(),
                lock: SessionLockState::new(),
                ring,
                terminal: Arc::new(SpawnedTerminalHandle { inner: spawned }),
            };
            if let Ok(mut map) = self.sessions.lock() {
                map.insert(item.session_id, managed);
            }
            let svc_pump = self.clone();
            let sid = item.session_id;
            tokio::spawn(async move {
                svc_pump.pump_pty_output(sid, output_rx).await;
            });
        }
    }

    async fn run_node_events_loop(self, mut events: tokio::sync::broadcast::Receiver<NodeEvent>) {
        loop {
            match events.recv().await {
                Ok(NodeEvent::DeviceRevoked(revoked_dev)) => {
                    self.evict_revoked_device(revoked_dev);
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    fn evict_revoked_device(&self, revoked_dev: DeviceId) {
        let mut affected = Vec::new();
        if let Ok(mut map) = self.sessions.lock() {
            for (&sid, sess) in map.iter_mut() {
                if sess.lock.detach(revoked_dev) {
                    affected.push((
                        sid,
                        sess.lock.mode(),
                        sess.lock.writer(),
                        sess.lock.attached_devices(),
                    ));
                }
            }
        }
        if !affected.is_empty() {
            info!(
                device = %revoked_dev,
                sessions = affected.len(),
                "evicted revoked device from active terminal sessions"
            );
            for (sid, mode, writer, peers) in affected {
                self.broadcast_mode_change(sid, mode, writer, peers);
            }
        }
    }

    async fn run_incoming_loop(self, mut rx: mpsc::Receiver<VerifiedIncoming>) {
        while let Some(inc) = rx.recv().await {
            if let Err(e) = self.handle_packet(inc).await {
                debug!("error handling RemoteTerminal packet: {e}");
            }
        }
    }

    async fn handle_packet(&self, inc: VerifiedIncoming) -> Result<(), RemoteError> {
        let pkt = &inc.packet;

        if pkt.flags.contains(InnerFlags::IS_RESPONSE) {
            return Ok(());
        }

        match pkt.msg_type {
            term_msg::TERM_LIST => self.handle_list(&inc),
            term_msg::TERM_CREATE => self.handle_create(&inc),
            term_msg::TERM_ATTACH => self.handle_attach(&inc),
            term_msg::TERM_DETACH => self.handle_detach(&inc),
            term_msg::TERM_DATA => self.handle_input(&inc),
            term_msg::TERM_RESIZE => self.handle_resize(&inc),
            term_msg::TERM_MODE_CHANGE => self.handle_mode_change(&inc),
            term_msg::TERM_CLOSE => self.handle_close(&inc),
            other => {
                self.send_error(
                    inc.sender_device_id,
                    other,
                    pkt.seq,
                    inner_err::ERR_INVALID_REQUEST,
                    "unknown RemoteTerminal message type",
                );
                Ok(())
            }
        }
    }

    fn handle_list(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        let allowed = self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostTerminalView,
                "terminal:list",
            )
            .is_ok()
            || self
                .node
                .authorize(
                    inc.sender_user_id,
                    inc.sender_device_id,
                    Capability::HostPresence,
                    "terminal:list",
                )
                .is_ok();
        if !allowed {
            self.send_error(
                inc.sender_device_id,
                term_msg::TERM_LIST,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.terminal.view",
            );
            return Ok(());
        }

        let sessions = self
            .sessions
            .lock()
            .map(|m| m.values().map(ManagedSession::info).collect::<Vec<_>>())
            .unwrap_or_default();

        let resp = TermListResp {
            req_seq: inc.packet.seq,
            sessions,
        };
        self.send_ok_resp(
            inc.sender_device_id,
            term_msg::TERM_LIST,
            &resp,
            Priority::P0,
        )
    }

    fn handle_create(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        if self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostTerminalControl,
                "terminal:create",
            )
            .is_err()
        {
            self.send_error(
                inc.sender_device_id,
                term_msg::TERM_CREATE,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.terminal.control",
            );
            return Ok(());
        }

        let req: TermCreateReq = decode_cbor(&inc.packet.body)?;
        let requested_attach = AttachMode::try_from_u8(req.attach_mode)?;
        let session_id = SessionId::from_bytes(*Uuid::now_v7().as_bytes());
        let name = req
            .name
            .unwrap_or_else(|| format!("term-{}", session_id.short_id()));
        let cols = if req.cols == 0 { 120 } else { req.cols };
        let rows = if req.rows == 0 { 36 } else { req.rows };

        let opts = SpawnOptions {
            session_id,
            name: name.clone(),
            cols,
            rows,
            cwd: req.cwd.or_else(|| self.config.default_cwd.clone()),
            shell: req.shell.or_else(|| self.config.default_shell.clone()),
        };

        let mut spawned = match self.backend.spawn(&opts) {
            Ok(s) => s,
            Err(e) => {
                self.send_error(
                    inc.sender_device_id,
                    term_msg::TERM_CREATE,
                    inc.packet.seq,
                    inner_err::ERR_BACKEND_UNAVAILABLE,
                    &e.to_string(),
                );
                return Ok(());
            }
        };

        let (dummy_tx, dummy_rx) = mpsc::channel(1);
        drop(dummy_tx);
        let output_rx = std::mem::replace(&mut spawned.output_rx, dummy_rx);
        let backend_kind = spawned.backend_kind;

        let mut lock = SessionLockState::new();
        let granted = lock.attach(inc.sender_device_id, requested_attach, true);

        let managed = ManagedSession {
            session_id,
            name,
            backend_kind,
            cols,
            rows,
            created_at: unix_now(),
            lock,
            ring: OutputRingBuffer::new(self.config.ring_buffer_cap),
            terminal: Arc::new(SpawnedTerminalHandle { inner: spawned }),
        };
        let info = managed.info();

        if let Ok(mut map) = self.sessions.lock() {
            map.insert(session_id, managed);
        }

        let resp = TermCreateResp {
            req_seq: inc.packet.seq,
            session: info,
            granted_mode: granted.as_u8(),
        };
        let send_res = self.send_ok_resp(
            inc.sender_device_id,
            term_msg::TERM_CREATE,
            &resp,
            Priority::P0,
        );

        let svc_pump = self.clone();
        tokio::spawn(async move {
            svc_pump.pump_pty_output(session_id, output_rx).await;
        });

        send_res
    }

    fn handle_attach(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        let req: TermAttachReq = decode_cbor(&inc.packet.body)?;
        let requested_mode = AttachMode::try_from_u8(req.requested_mode)?;

        let has_view = self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostTerminalView,
                &format!("terminal:attach:{}", req.session_id),
            )
            .is_ok();
        let has_control = self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostTerminalControl,
                &format!("terminal:attach:{}", req.session_id),
            )
            .is_ok();

        if !has_view && !has_control {
            self.send_error(
                inc.sender_device_id,
                term_msg::TERM_ATTACH,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.terminal.view",
            );
            return Ok(());
        }
        if requested_mode == AttachMode::Control && !has_control {
            self.send_error(
                inc.sender_device_id,
                term_msg::TERM_ATTACH,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.terminal.control",
            );
            return Ok(());
        }

        let (resp, replay_data, replay_start) = {
            let mut map = self.sessions.lock().map_err(|_| RemoteError::Closed)?;
            let Some(sess) = map.get_mut(&req.session_id) else {
                drop(map);
                self.send_error(
                    inc.sender_device_id,
                    term_msg::TERM_ATTACH,
                    inc.packet.seq,
                    inner_err::ERR_SESSION_NOT_FOUND,
                    "session not found",
                );
                return Ok(());
            };

            let granted = sess
                .lock
                .attach(inc.sender_device_id, requested_mode, has_control);
            if granted == AttachMode::Control {
                if let (Some(c), Some(r)) = (req.cols, req.rows) {
                    if c > 0 && r > 0 {
                        sess.cols = c;
                        sess.rows = r;
                        let _ = sess.terminal.inner.resize(c, r);
                    }
                }
            }

            let replay = sess.ring.replay_from(req.last_offset);
            let resp = TermAttachResp {
                req_seq: inc.packet.seq,
                session: sess.info(),
                granted_mode: granted.as_u8(),
                replay_start_offset: replay.start_offset,
                skipped_bytes: replay.skipped_bytes,
            };
            (resp, replay.data, replay.start_offset)
        };

        self.send_ok_resp(
            inc.sender_device_id,
            term_msg::TERM_ATTACH,
            &resp,
            Priority::P0,
        )?;

        if !replay_data.is_empty() {
            let mut offset = replay_start;
            for chunk in replay_data.chunks(MAX_TERM_DATA_CHUNK) {
                let td = TermData {
                    session_id: req.session_id,
                    stream_offset: offset,
                    data: chunk.to_vec(),
                };
                let pkt = InnerPacket {
                    service_id: ServiceId::RemoteTerminal,
                    msg_type: term_msg::TERM_DATA,
                    flags: InnerFlags::EMPTY,
                    seq: self.node.next_seq(),
                    body: td.encode(),
                };
                let _ =
                    self.node
                        .send_inner_existing_session(inc.sender_device_id, Priority::P1, &pkt);
                offset = offset.saturating_add(chunk.len() as u64);
            }
        }

        Ok(())
    }

    fn handle_detach(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        let req: TermDetachReq = decode_cbor(&inc.packet.body)?;
        let broadcast_info = {
            let mut map = self.sessions.lock().map_err(|_| RemoteError::Closed)?;
            if let Some(sess) = map.get_mut(&req.session_id) {
                let prev_writer = sess.lock.writer();
                sess.lock.detach(inc.sender_device_id);
                if prev_writer == Some(inc.sender_device_id) {
                    Some((
                        sess.lock.mode(),
                        sess.lock.writer(),
                        sess.lock.attached_devices(),
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some((mode, writer, peers)) = broadcast_info {
            self.broadcast_mode_change(req.session_id, mode, writer, peers);
        }

        let resp = TermDetachResp {
            req_seq: inc.packet.seq,
            session_id: req.session_id,
        };
        self.send_ok_resp(
            inc.sender_device_id,
            term_msg::TERM_DETACH,
            &resp,
            Priority::P0,
        )
    }

    fn handle_input(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        let td = TermData::decode(&inc.packet.body)?;

        if self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostTerminalControl,
                &format!("terminal:write:{}", td.session_id),
            )
            .is_err()
        {
            self.send_error(
                inc.sender_device_id,
                term_msg::TERM_DATA,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.terminal.control",
            );
            return Ok(());
        }

        let term_handle = {
            let map = self.sessions.lock().map_err(|_| RemoteError::Closed)?;
            let Some(sess) = map.get(&td.session_id) else {
                drop(map);
                self.send_error(
                    inc.sender_device_id,
                    term_msg::TERM_DATA,
                    inc.packet.seq,
                    inner_err::ERR_SESSION_NOT_FOUND,
                    "session not found",
                );
                return Ok(());
            };
            if !sess.lock.can_write(inc.sender_device_id) {
                drop(map);
                self.send_error(
                    inc.sender_device_id,
                    term_msg::TERM_DATA,
                    inc.packet.seq,
                    inner_err::ERR_READ_ONLY_MODE,
                    "device does not hold write lock for this session",
                );
                return Ok(());
            }
            Arc::clone(&sess.terminal)
        };

        term_handle.inner.write_input(&td.data)?;
        Ok(())
    }

    fn handle_resize(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        let req: TermResize = decode_cbor(&inc.packet.body)?;
        if self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostTerminalControl,
                &format!("terminal:resize:{}", req.session_id),
            )
            .is_err()
        {
            return Ok(());
        }

        let term = {
            let mut map = self.sessions.lock().map_err(|_| RemoteError::Closed)?;
            let Some(sess) = map.get_mut(&req.session_id) else {
                return Ok(());
            };
            if !sess.lock.can_write(inc.sender_device_id) {
                return Ok(());
            }
            sess.cols = req.cols.max(2);
            sess.rows = req.rows.max(2);
            Arc::clone(&sess.terminal)
        };
        let _ = term.inner.resize(req.cols, req.rows);
        Ok(())
    }

    fn handle_mode_change(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        let req: TermModeChangeReq = decode_cbor(&inc.packet.body)?;
        let action = ModeChangeAction::try_from_u8(req.action)?;

        let has_control = self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostTerminalControl,
                &format!("terminal:mode:{}", req.session_id),
            )
            .is_ok();

        let outcome = {
            let mut map = self.sessions.lock().map_err(|_| RemoteError::Closed)?;
            let Some(sess) = map.get_mut(&req.session_id) else {
                drop(map);
                self.send_error(
                    inc.sender_device_id,
                    term_msg::TERM_MODE_CHANGE,
                    inc.packet.seq,
                    inner_err::ERR_SESSION_NOT_FOUND,
                    "session not found",
                );
                return Ok(());
            };
            match sess
                .lock
                .apply_mode_change(inc.sender_device_id, action, has_control)
            {
                Ok((your_access, agent_preempted)) => Ok((
                    your_access,
                    agent_preempted,
                    sess.lock.mode(),
                    sess.lock.writer(),
                    sess.lock.attached_devices(),
                )),
                Err(e) => Err(e),
            }
        };

        match outcome {
            Ok((your_access, agent_preempted, mode, writer, peers)) => {
                if agent_preempted {
                    info!(
                        session = %req.session_id,
                        device = %inc.sender_device_id,
                        "human takeover preempted active AI agent write lock"
                    );
                    let _ = self
                        .takeover_tx
                        .send((req.session_id, inc.sender_device_id));
                }
                let resp = TermModeChangeNotify {
                    req_seq: inc.packet.seq,
                    session_id: req.session_id,
                    mode: mode.as_u8(),
                    writer_device_id: writer,
                    your_access: your_access.as_u8(),
                };
                self.send_ok_resp(
                    inc.sender_device_id,
                    term_msg::TERM_MODE_CHANGE,
                    &resp,
                    Priority::P0,
                )?;

                let others: Vec<_> = peers
                    .into_iter()
                    .filter(|(d, _)| *d != inc.sender_device_id)
                    .collect();
                self.broadcast_mode_change(req.session_id, mode, writer, others);
            }
            Err(SessionLockError::InsufficientPermission) => {
                self.send_error(
                    inc.sender_device_id,
                    term_msg::TERM_MODE_CHANGE,
                    inc.packet.seq,
                    inner_err::ERR_PERMISSION_DENIED,
                    "permission denied: lacks host.terminal.control",
                );
            }
            Err(SessionLockError::WriteLockHeldBy(_)) => {
                self.send_error(
                    inc.sender_device_id,
                    term_msg::TERM_MODE_CHANGE,
                    inc.packet.seq,
                    inner_err::ERR_WRITE_LOCK_HELD,
                    "write lock is currently held by another device (use ForceTakeover to reclaim)",
                );
            }
            Err(SessionLockError::NotAttached) => {
                self.send_error(
                    inc.sender_device_id,
                    term_msg::TERM_MODE_CHANGE,
                    inc.packet.seq,
                    inner_err::ERR_INVALID_REQUEST,
                    "device is not attached to this session",
                );
            }
        }
        Ok(())
    }

    fn handle_close(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        if self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostTerminalControl,
                "terminal:close",
            )
            .is_err()
        {
            self.send_error(
                inc.sender_device_id,
                term_msg::TERM_CLOSE,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.terminal.control",
            );
            return Ok(());
        }

        let req: TermCloseReq = decode_cbor(&inc.packet.body)?;
        let removed = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&req.session_id));
        let closed = if let Some(sess) = removed {
            sess.terminal.inner.kill();
            true
        } else {
            false
        };

        let resp = TermCloseResp {
            req_seq: inc.packet.seq,
            session_id: req.session_id,
            closed,
        };
        self.send_ok_resp(
            inc.sender_device_id,
            term_msg::TERM_CLOSE,
            &resp,
            Priority::P0,
        )
    }

    async fn pump_pty_output(self, session_id: SessionId, mut output_rx: mpsc::Receiver<Vec<u8>>) {
        while let Some(raw_chunk) = output_rx.recv().await {
            for sub in raw_chunk.chunks(MAX_TERM_DATA_CHUNK) {
                let (start_offset, recipients) = {
                    let Ok(mut map) = self.sessions.lock() else {
                        return;
                    };
                    let Some(sess) = map.get_mut(&session_id) else {
                        return;
                    };
                    let offset = sess.ring.push(sub);
                    let peers: Vec<DeviceId> = sess
                        .lock
                        .attached_devices()
                        .into_iter()
                        .map(|(d, _)| d)
                        .collect();
                    (offset, peers)
                };

                if recipients.is_empty() {
                    continue;
                }

                let td = TermData {
                    session_id,
                    stream_offset: start_offset,
                    data: sub.to_vec(),
                };
                let body = td.encode();
                for peer in recipients {
                    let pkt = InnerPacket {
                        service_id: ServiceId::RemoteTerminal,
                        msg_type: term_msg::TERM_DATA,
                        flags: InnerFlags::EMPTY,
                        seq: self.node.next_seq(),
                        body: body.clone(),
                    };
                    let _ = self
                        .node
                        .send_inner_existing_session(peer, Priority::P1, &pkt);
                }
            }
        }
        debug!(session = %session_id, "PTY output stream ended");
    }

    fn broadcast_mode_change(
        &self,
        session_id: SessionId,
        mode: TermMode,
        writer: Option<DeviceId>,
        peers: Vec<(DeviceId, AttachMode)>,
    ) {
        for (dev, access) in peers {
            let note = TermModeChangeNotify {
                req_seq: 0,
                session_id,
                mode: mode.as_u8(),
                writer_device_id: writer,
                your_access: access.as_u8(),
            };
            if let Ok(body) = encode_cbor(&note) {
                let pkt = InnerPacket {
                    service_id: ServiceId::RemoteTerminal,
                    msg_type: term_msg::TERM_MODE_CHANGE,
                    flags: InnerFlags::EMPTY,
                    seq: self.node.next_seq(),
                    body,
                };
                let _ = self
                    .node
                    .send_inner_existing_session(dev, Priority::P0, &pkt);
            }
        }
    }

    fn send_ok_resp<T: Encode<()>>(
        &self,
        peer: DeviceId,
        msg_type: u16,
        payload: &T,
        priority: Priority,
    ) -> Result<(), RemoteError> {
        let pkt = InnerPacket {
            service_id: ServiceId::RemoteTerminal,
            msg_type,
            flags: InnerFlags::IS_RESPONSE,
            seq: self.node.next_seq(),
            body: encode_cbor(payload)?,
        };
        let _ = self.node.send_inner_existing_session(peer, priority, &pkt);
        Ok(())
    }

    fn send_error(&self, peer: DeviceId, msg_type: u16, req_seq: u64, code: u16, message: &str) {
        let err = InnerError {
            req_seq,
            code,
            message: message.to_string(),
        };
        if let Ok(body) = encode_cbor(&err) {
            let pkt = InnerPacket {
                service_id: ServiceId::RemoteTerminal,
                msg_type,
                flags: InnerFlags::IS_RESPONSE.union(InnerFlags::IS_ERROR),
                seq: self.node.next_seq(),
                body,
            };
            let _ = self
                .node
                .send_inner_existing_session(peer, Priority::P0, &pkt);
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

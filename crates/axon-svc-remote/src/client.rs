use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axon_core::{AxonNode, PathKind, VerifiedIncoming};
use axon_wire::cbor::{decode_cbor, encode_cbor, extract_req_seq, Decode, Encode};
use axon_wire::{
    term_msg, AttachMode, DeviceId, InnerError, InnerFlags, InnerPacket, ModeChangeAction,
    Priority, ServiceId, SessionId, TermAttachReq, TermAttachResp, TermCloseReq, TermCloseResp,
    TermCreateReq, TermCreateResp, TermData, TermDetachReq, TermDetachResp, TermListReq,
    TermListResp, TermMode, TermModeChangeNotify, TermModeChangeReq, TermResize, TermSessionInfo,
};
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

use crate::RemoteError;

#[derive(Debug, Clone)]
pub enum TerminalEvent {
    Output {
        stream_offset: u64,
        data: Vec<u8>,
    },
    ModeChanged {
        mode: TermMode,
        writer: Option<DeviceId>,
        your_access: AttachMode,
    },
    HostError {
        code: u16,
        message: String,
    },
}

struct SessionStreamState {
    tx: mpsc::Sender<TerminalEvent>,
    access: Arc<Mutex<AttachMode>>,
    last_offset: Arc<AtomicU64>,
}

type PendingReplyTx = oneshot::Sender<Result<Vec<u8>, InnerError>>;
type EarlyOutputChunk = (u64, Vec<u8>);
type EarlyOutputMap = HashMap<SessionId, Vec<EarlyOutputChunk>>;

struct ClientShared {
    pending_reqs: Mutex<HashMap<u64, PendingReplyTx>>,
    streams: Mutex<HashMap<SessionId, SessionStreamState>>,
    early_output: Mutex<EarlyOutputMap>,
}

#[derive(Clone)]
pub struct RemoteTerminalClient {
    node: AxonNode,
    shared: Arc<ClientShared>,
    request_timeout: Duration,
}

pub struct AttachedTerminal {
    pub host_device: DeviceId,
    pub session: TermSessionInfo,
    pub replay_start_offset: u64,
    pub skipped_bytes: u64,
    access: Arc<Mutex<AttachMode>>,
    last_offset: Arc<AtomicU64>,
    client: RemoteTerminalClient,
    pub events: mpsc::Receiver<TerminalEvent>,
}

impl AttachedTerminal {
    pub fn current_access(&self) -> AttachMode {
        self.access
            .lock()
            .map(|g| *g)
            .unwrap_or(AttachMode::ReadOnly)
    }

    pub fn last_received_offset(&self) -> u64 {
        self.last_offset.load(Ordering::Acquire)
    }

    pub async fn write_input(&self, data: &[u8]) -> Result<(), RemoteError> {
        if self.current_access() != AttachMode::Control {
            return Err(RemoteError::ReadOnlyLocalGuard);
        }
        self.client
            .send_raw_input(self.host_device, self.session.session_id, data)
            .await
    }

    pub async fn resize(&self, cols: u16, rows: u16) -> Result<(), RemoteError> {
        self.client
            .resize(self.host_device, self.session.session_id, cols, rows)
            .await
    }

    pub async fn change_mode(
        &self,
        action: ModeChangeAction,
    ) -> Result<TermModeChangeNotify, RemoteError> {
        let resp = self
            .client
            .change_mode(self.host_device, self.session.session_id, action)
            .await?;
        if let Ok(new_access) = AttachMode::try_from_u8(resp.your_access) {
            if let Ok(mut g) = self.access.lock() {
                *g = new_access;
            }
        }
        Ok(resp)
    }

    pub async fn detach(&self) -> Result<(), RemoteError> {
        self.client
            .detach(self.host_device, self.session.session_id)
            .await
    }
}

impl RemoteTerminalClient {
    pub fn new(node: AxonNode) -> Self {
        let rx = node.register_service(ServiceId::RemoteTerminal);
        let shared = Arc::new(ClientShared {
            pending_reqs: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            early_output: Mutex::new(HashMap::new()),
        });
        let shared_loop = Arc::clone(&shared);
        tokio::spawn(async move {
            run_client_rx_loop(shared_loop, rx).await;
        });

        Self {
            node,
            shared,
            request_timeout: Duration::from_secs(10),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub async fn list_sessions(&self, host: DeviceId) -> Result<Vec<TermSessionInfo>, RemoteError> {
        let resp: TermListResp = self
            .request(host, term_msg::TERM_LIST, &TermListReq {})
            .await?;
        Ok(resp.sessions)
    }

    pub async fn create_and_attach(
        &self,
        host: DeviceId,
        req: TermCreateReq,
    ) -> Result<AttachedTerminal, RemoteError> {
        let resp: TermCreateResp = self.request(host, term_msg::TERM_CREATE, &req).await?;
        let granted = AttachMode::try_from_u8(resp.granted_mode)?;
        let (tx, rx) = mpsc::channel(1024);
        let access = Arc::new(Mutex::new(granted));
        let last_offset = Arc::new(AtomicU64::new(resp.session.current_offset));

        if let Ok(mut map) = self.shared.streams.lock() {
            map.insert(
                resp.session.session_id,
                SessionStreamState {
                    tx: tx.clone(),
                    access: Arc::clone(&access),
                    last_offset: Arc::clone(&last_offset),
                },
            );
        }

        let buffered = self
            .shared
            .early_output
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&resp.session.session_id))
            .unwrap_or_default();
        for (stream_offset, data) in buffered {
            let end_offset = stream_offset.saturating_add(data.len() as u64);
            last_offset.fetch_max(end_offset, Ordering::AcqRel);
            let _ = tx
                .send(TerminalEvent::Output {
                    stream_offset,
                    data,
                })
                .await;
        }

        Ok(AttachedTerminal {
            host_device: host,
            session: resp.session,
            replay_start_offset: 0,
            skipped_bytes: 0,
            access,
            last_offset,
            client: self.clone(),
            events: rx,
        })
    }

    pub async fn attach_session(
        &self,
        host: DeviceId,
        session_id: SessionId,
        requested_mode: AttachMode,
        last_offset_req: Option<u64>,
        size: Option<(u16, u16)>,
    ) -> Result<AttachedTerminal, RemoteError> {
        let (tx, rx) = mpsc::channel(1024);
        let access = Arc::new(Mutex::new(AttachMode::ReadOnly));
        let last_offset = Arc::new(AtomicU64::new(last_offset_req.unwrap_or(0)));
        if let Ok(mut map) = self.shared.streams.lock() {
            map.insert(
                session_id,
                SessionStreamState {
                    tx,
                    access: Arc::clone(&access),
                    last_offset: Arc::clone(&last_offset),
                },
            );
        }

        let req = TermAttachReq {
            session_id,
            requested_mode: requested_mode.as_u8(),
            last_offset: last_offset_req,
            cols: size.map(|(c, _)| c),
            rows: size.map(|(_, r)| r),
        };
        let resp_res: Result<TermAttachResp, RemoteError> =
            self.request(host, term_msg::TERM_ATTACH, &req).await;

        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                if let Ok(mut map) = self.shared.streams.lock() {
                    map.remove(&session_id);
                }
                return Err(e);
            }
        };

        let granted = AttachMode::try_from_u8(resp.granted_mode)?;
        if let Ok(mut g) = access.lock() {
            *g = granted;
        }

        Ok(AttachedTerminal {
            host_device: host,
            session: resp.session,
            replay_start_offset: resp.replay_start_offset,
            skipped_bytes: resp.skipped_bytes,
            access,
            last_offset,
            client: self.clone(),
            events: rx,
        })
    }

    pub async fn send_raw_input(
        &self,
        host: DeviceId,
        session_id: SessionId,
        data: &[u8],
    ) -> Result<(), RemoteError> {
        for chunk in data.chunks(4096) {
            let td = TermData {
                session_id,
                stream_offset: 0,
                data: chunk.to_vec(),
            };
            let pkt = InnerPacket {
                service_id: ServiceId::RemoteTerminal,
                msg_type: term_msg::TERM_DATA,
                flags: InnerFlags::EMPTY,
                seq: self.node.next_seq(),
                body: td.encode(),
            };
            self.node.send_inner(host, Priority::P1, &pkt).await?;
        }
        Ok(())
    }

    pub async fn resize(
        &self,
        host: DeviceId,
        session_id: SessionId,
        cols: u16,
        rows: u16,
    ) -> Result<(), RemoteError> {
        let req = TermResize {
            session_id,
            cols,
            rows,
        };
        let pkt = InnerPacket {
            service_id: ServiceId::RemoteTerminal,
            msg_type: term_msg::TERM_RESIZE,
            flags: InnerFlags::EMPTY,
            seq: self.node.next_seq(),
            body: encode_cbor(&req)?,
        };
        self.node.send_inner(host, Priority::P0, &pkt).await?;
        Ok(())
    }

    pub async fn change_mode(
        &self,
        host: DeviceId,
        session_id: SessionId,
        action: ModeChangeAction,
    ) -> Result<TermModeChangeNotify, RemoteError> {
        let req = TermModeChangeReq {
            session_id,
            action: action.as_u8(),
        };
        self.request(host, term_msg::TERM_MODE_CHANGE, &req).await
    }

    pub async fn detach(&self, host: DeviceId, session_id: SessionId) -> Result<(), RemoteError> {
        if let Ok(mut map) = self.shared.streams.lock() {
            map.remove(&session_id);
        }
        let req = TermDetachReq { session_id };
        let _: TermDetachResp = self.request(host, term_msg::TERM_DETACH, &req).await?;
        Ok(())
    }

    pub async fn close_session(
        &self,
        host: DeviceId,
        session_id: SessionId,
    ) -> Result<bool, RemoteError> {
        if let Ok(mut map) = self.shared.streams.lock() {
            map.remove(&session_id);
        }
        let req = TermCloseReq { session_id };
        let resp: TermCloseResp = self.request(host, term_msg::TERM_CLOSE, &req).await?;
        Ok(resp.closed)
    }

    async fn request<Req, Resp>(
        &self,
        host: DeviceId,
        msg_type: u16,
        req: &Req,
    ) -> Result<Resp, RemoteError>
    where
        Req: Encode<()>,
        for<'b> Resp: Decode<'b, ()>,
    {
        let seq = self.node.next_seq();
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.shared.pending_reqs.lock() {
            map.insert(seq, tx);
        }

        let pkt = InnerPacket {
            service_id: ServiceId::RemoteTerminal,
            msg_type,
            flags: InnerFlags::EMPTY,
            seq,
            body: encode_cbor(req)?,
        };

        if let Err(e) = self.node.send_inner(host, Priority::P0, &pkt).await {
            if let Ok(mut map) = self.shared.pending_reqs.lock() {
                map.remove(&seq);
            }
            return Err(e.into());
        }

        match tokio::time::timeout(self.request_timeout, rx).await {
            Ok(Ok(Ok(body))) => Ok(decode_cbor(&body)?),
            Ok(Ok(Err(err))) => Err(RemoteError::RemoteRejected {
                code: err.code,
                message: err.message,
            }),
            Ok(Err(_)) => Err(RemoteError::Closed),
            Err(_) => {
                if let Ok(mut map) = self.shared.pending_reqs.lock() {
                    map.remove(&seq);
                }
                if self.node.active_path(host).kind == PathKind::CloudRelay {
                    self.node.invalidate_relay_session(host);
                }
                Err(RemoteError::Timeout)
            }
        }
    }
}

async fn run_client_rx_loop(shared: Arc<ClientShared>, mut rx: mpsc::Receiver<VerifiedIncoming>) {
    while let Some(inc) = rx.recv().await {
        let pkt = inc.packet;
        if pkt.flags.contains(InnerFlags::IS_RESPONSE) {
            if pkt.flags.contains(InnerFlags::IS_ERROR) {
                if let Ok(err) = decode_cbor::<InnerError>(&pkt.body) {
                    let waiter = shared
                        .pending_reqs
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(&err.req_seq));
                    if let Some(tx) = waiter {
                        let _ = tx.send(Err(err));
                    } else {
                        let txs: Vec<_> = shared
                            .streams
                            .lock()
                            .ok()
                            .map(|m| m.values().map(|s| s.tx.clone()).collect())
                            .unwrap_or_default();
                        for stx in txs {
                            let _ = stx
                                .send(TerminalEvent::HostError {
                                    code: err.code,
                                    message: err.message.clone(),
                                })
                                .await;
                        }
                    }
                }
                continue;
            }

            if let Some(req_seq) = extract_req_seq(&pkt.body) {
                let waiter = shared
                    .pending_reqs
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&req_seq));
                if let Some(tx) = waiter {
                    let _ = tx.send(Ok(pkt.body));
                }
            }
            continue;
        }

        match pkt.msg_type {
            term_msg::TERM_DATA => {
                if let Ok(td) = TermData::decode(&pkt.body) {
                    let end_offset = td.stream_offset.saturating_add(td.data.len() as u64);
                    let target = shared.streams.lock().ok().and_then(|m| {
                        m.get(&td.session_id)
                            .map(|s| (s.tx.clone(), Arc::clone(&s.last_offset)))
                    });
                    if let Some((tx, offset_atomic)) = target {
                        offset_atomic.fetch_max(end_offset, Ordering::AcqRel);
                        let _ = tx
                            .send(TerminalEvent::Output {
                                stream_offset: td.stream_offset,
                                data: td.data,
                            })
                            .await;
                    } else if let Ok(mut early) = shared.early_output.lock() {
                        if early.len() >= 16 && !early.contains_key(&td.session_id) {
                            early.clear();
                        }
                        let chunks = early.entry(td.session_id).or_default();
                        if chunks.len() < 64 {
                            chunks.push((td.stream_offset, td.data));
                        }
                    }
                }
            }
            term_msg::TERM_MODE_CHANGE => {
                if let Ok(note) = decode_cbor::<TermModeChangeNotify>(&pkt.body) {
                    let Ok(mode) = TermMode::try_from_u8(note.mode) else {
                        continue;
                    };
                    let Ok(access) = AttachMode::try_from_u8(note.your_access) else {
                        continue;
                    };
                    let target = shared.streams.lock().ok().and_then(|m| {
                        m.get(&note.session_id)
                            .map(|s| (s.tx.clone(), Arc::clone(&s.access)))
                    });
                    if let Some((tx, access_lock)) = target {
                        if let Ok(mut g) = access_lock.lock() {
                            *g = access;
                        }
                        let _ = tx
                            .send(TerminalEvent::ModeChanged {
                                mode,
                                writer: note.writer_device_id,
                                your_access: access,
                            })
                            .await;
                    }
                }
            }
            other => {
                debug!("ignoring unhandled client RemoteTerminal msg_type={other:#06x}");
            }
        }
    }
}

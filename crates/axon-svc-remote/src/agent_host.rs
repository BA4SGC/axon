use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axon_core::{AxonNode, Capability, VerifiedIncoming};
use axon_wire::cbor::{decode_cbor, encode_cbor, Encode};
use axon_wire::{
    agent_msg, inner_err, AgentEventKind, AgentEventStream, AgentListResp, AgentPromptAsk,
    AgentPromptReplyReq, AgentPromptReplyResp, AgentTaskCancelReq, AgentTaskCancelResp,
    AgentTaskSubmitReq, AgentTaskSubmitResp, AskId, DeviceId, InnerError, InnerFlags, InnerPacket,
    Priority, ServiceId, SessionId, TaskId,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::agent_backend::{
    AgentBackend, AgentBackendEvent, AgentTaskHandle, AgentTaskRequest, OpenCodeAcpBackend,
    OpenCodeCliBackend,
};
use crate::host::RemoteHostService;
use crate::RemoteError;

#[derive(Debug, Clone)]
pub struct AgentHostConfig {
    pub allowed_workspaces: Vec<PathBuf>,
    pub default_prompt_timeout_sec: u32,
    pub default_model: Option<String>,
}

impl Default for AgentHostConfig {
    fn default() -> Self {
        Self {
            allowed_workspaces: Vec::new(),
            default_prompt_timeout_sec: 60,
            default_model: None,
        }
    }
}

struct RunningTask {
    requester_device: DeviceId,
    bound_session: Option<SessionId>,
    handle: AgentTaskHandle,
}

struct PendingPrompt {
    task_id: TaskId,
    reply_tx: oneshot::Sender<Option<String>>,
    notified_devices: Vec<DeviceId>,
}

#[derive(Clone)]
pub struct AgentHostService {
    node: AxonNode,
    config: AgentHostConfig,
    backends: Arc<Mutex<HashMap<String, Arc<dyn AgentBackend>>>>,
    tasks: Arc<Mutex<HashMap<TaskId, RunningTask>>>,
    prompts: Arc<Mutex<HashMap<AskId, PendingPrompt>>>,
    remote_host: Option<RemoteHostService>,
}

impl AgentHostService {
    pub fn start(
        node: AxonNode,
        config: AgentHostConfig,
        remote_host: Option<RemoteHostService>,
    ) -> Self {
        let mut initial_backends: HashMap<String, Arc<dyn AgentBackend>> = HashMap::new();
        let acp = Arc::new(OpenCodeAcpBackend::detect_with_default_model(
            config.default_prompt_timeout_sec,
            config.default_model.clone(),
        ));
        initial_backends.insert(acp.info().agent_id, acp);
        let cli = Arc::new(OpenCodeCliBackend::detect_with_default_model(
            config.default_model.clone(),
        ));
        initial_backends.insert(cli.info().agent_id, cli);

        Self::start_with_backends(node, config, remote_host, initial_backends)
    }

    pub fn start_with_backends(
        node: AxonNode,
        config: AgentHostConfig,
        remote_host: Option<RemoteHostService>,
        backends: HashMap<String, Arc<dyn AgentBackend>>,
    ) -> Self {
        let rx = node.register_service(ServiceId::RemoteAgent);
        let takeover_rx = remote_host.as_ref().map(|h| h.subscribe_takeovers());

        let svc = Self {
            node,
            config,
            backends: Arc::new(Mutex::new(backends)),
            tasks: Arc::new(Mutex::new(HashMap::new())),
            prompts: Arc::new(Mutex::new(HashMap::new())),
            remote_host,
        };

        let svc_in = svc.clone();
        tokio::spawn(async move {
            svc_in.run_incoming_loop(rx).await;
        });

        if let Some(t_rx) = takeover_rx {
            let svc_takeover = svc.clone();
            tokio::spawn(async move {
                svc_takeover.run_takeover_loop(t_rx).await;
            });
        }

        svc
    }

    pub fn register_backend(&self, backend: Arc<dyn AgentBackend>) {
        if let Ok(mut map) = self.backends.lock() {
            map.insert(backend.info().agent_id, backend);
        }
    }

    async fn run_takeover_loop(self, mut takeover_rx: broadcast::Receiver<(SessionId, DeviceId)>) {
        loop {
            match takeover_rx.recv().await {
                Ok((session_id, human_device)) => {
                    self.preempt_tasks_for_session(session_id, human_device);
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }

    fn preempt_tasks_for_session(&self, session_id: SessionId, human_device: DeviceId) {
        let affected: Vec<(TaskId, DeviceId)> = {
            let Ok(mut map) = self.tasks.lock() else {
                return;
            };
            let matching_ids: Vec<TaskId> = map
                .iter()
                .filter(|(_, t)| t.bound_session == Some(session_id))
                .map(|(&tid, _)| tid)
                .collect();
            let mut out = Vec::new();
            for tid in matching_ids {
                if let Some(mut running) = map.remove(&tid) {
                    running.handle.cancel();
                    out.push((tid, running.requester_device));
                }
            }
            out
        };

        for (task_id, requester) in affected {
            info!(
                task = %task_id,
                session = %session_id,
                by = %human_device,
                "preempted active agent task due to human terminal takeover"
            );
            self.send_stream_event(
                requester,
                task_id,
                u64::MAX,
                AgentEventKind::PausedByTakeover,
                format!("paused by human takeover from device {human_device}"),
                None,
            );
        }
    }

    async fn run_incoming_loop(self, mut rx: mpsc::Receiver<VerifiedIncoming>) {
        while let Some(inc) = rx.recv().await {
            if let Err(e) = self.handle_packet(inc) {
                debug!("error handling RemoteAgent packet: {e}");
            }
        }
    }

    fn handle_packet(&self, inc: VerifiedIncoming) -> Result<(), RemoteError> {
        let pkt = &inc.packet;
        if pkt.flags.contains(InnerFlags::IS_RESPONSE) {
            return Ok(());
        }
        match pkt.msg_type {
            agent_msg::AGENT_LIST => self.handle_list(&inc),
            agent_msg::AGENT_TASK_SUBMIT => self.handle_submit(&inc),
            agent_msg::AGENT_PROMPT_REPLY => self.handle_prompt_reply(&inc),
            agent_msg::AGENT_TASK_CANCEL => self.handle_cancel(&inc),
            other => {
                self.send_error(
                    inc.sender_device_id,
                    other,
                    pkt.seq,
                    inner_err::ERR_INVALID_REQUEST,
                    "unknown RemoteAgent message type",
                );
                Ok(())
            }
        }
    }

    fn handle_list(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        if self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostAgentChat,
                "agent:list",
            )
            .is_err()
        {
            self.send_error(
                inc.sender_device_id,
                agent_msg::AGENT_LIST,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.agent.chat",
            );
            return Ok(());
        }
        let workspaces = self.discover_selectable_workspaces();
        let mut agents = self
            .backends
            .lock()
            .map(|m| {
                m.values()
                    .map(|b| {
                        let mut info = b.info();
                        if info.workspaces.is_none() && !workspaces.is_empty() {
                            info.workspaces = Some(workspaces.clone());
                        }
                        info
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        let resp = AgentListResp {
            req_seq: inc.packet.seq,
            agents,
        };
        self.send_ok_resp(
            inc.sender_device_id,
            agent_msg::AGENT_LIST,
            &resp,
            Priority::P0,
        )
    }

    fn handle_submit(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        if self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostAgentChat,
                "agent:submit",
            )
            .is_err()
        {
            self.send_error(
                inc.sender_device_id,
                agent_msg::AGENT_TASK_SUBMIT,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.agent.chat",
            );
            return Ok(());
        }

        let req: AgentTaskSubmitReq = decode_cbor(&inc.packet.body)?;
        let workspace = match req.workspace {
            Some(ref w) if !w.trim().is_empty() => {
                let p = PathBuf::from(w.trim());
                if !self.is_workspace_allowed(&p) {
                    self.send_error(
                        inc.sender_device_id,
                        agent_msg::AGENT_TASK_SUBMIT,
                        inc.packet.seq,
                        inner_err::ERR_WORKSPACE_DENIED,
                        "workspace path is not in allowed whitelist",
                    );
                    return Ok(());
                }
                Some(p)
            }
            _ => self
                .config
                .allowed_workspaces
                .first()
                .and_then(|p| std::fs::canonicalize(p).ok().or_else(|| Some(p.clone()))),
        };

        let backend = self
            .backends
            .lock()
            .ok()
            .and_then(|m| m.get(&req.agent_id).cloned());
        let Some(backend) = backend else {
            self.send_error(
                inc.sender_device_id,
                agent_msg::AGENT_TASK_SUBMIT,
                inc.packet.seq,
                inner_err::ERR_AGENT_NOT_FOUND,
                "requested agent_id not registered on host",
            );
            return Ok(());
        };

        if let (Some(sid), Some(ref remote_host)) = (req.session_id, &self.remote_host) {
            if !remote_host.set_session_agent_active(sid) {
                self.send_error(
                    inc.sender_device_id,
                    agent_msg::AGENT_TASK_SUBMIT,
                    inc.packet.seq,
                    inner_err::ERR_SESSION_NOT_FOUND,
                    "bound terminal session_id not found",
                );
                return Ok(());
            }
        }

        let (ev_tx, ev_rx) = mpsc::channel(256);
        let task_req = AgentTaskRequest {
            task_id: req.task_id,
            prompt: req.prompt,
            workspace,
            model: req.model,
        };
        let handle = match backend.start_task(task_req, ev_tx) {
            Ok(h) => h,
            Err(e) => {
                self.send_error(
                    inc.sender_device_id,
                    agent_msg::AGENT_TASK_SUBMIT,
                    inc.packet.seq,
                    inner_err::ERR_BACKEND_UNAVAILABLE,
                    &e.to_string(),
                );
                return Ok(());
            }
        };

        if let Ok(mut map) = self.tasks.lock() {
            map.insert(
                req.task_id,
                RunningTask {
                    requester_device: inc.sender_device_id,
                    bound_session: req.session_id,
                    handle,
                },
            );
        }

        let svc_pump = self.clone();
        let requester = inc.sender_device_id;
        let task_id = req.task_id;
        tokio::spawn(async move {
            svc_pump.pump_agent_events(task_id, requester, ev_rx).await;
        });

        let resp = AgentTaskSubmitResp {
            req_seq: inc.packet.seq,
            task_id: req.task_id,
            accepted: true,
            session_id: req.session_id,
            message: None,
        };
        self.send_ok_resp(
            inc.sender_device_id,
            agent_msg::AGENT_TASK_SUBMIT,
            &resp,
            Priority::P0,
        )
    }

    fn handle_prompt_reply(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        if self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostAgentApprove,
                "agent:approve",
            )
            .is_err()
        {
            self.send_error(
                inc.sender_device_id,
                agent_msg::AGENT_PROMPT_REPLY,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.agent.approve",
            );
            return Ok(());
        }

        let req: AgentPromptReplyReq = decode_cbor(&inc.packet.body)?;
        let pending = self
            .prompts
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&req.ask_id));

        let Some(pending) = pending else {
            self.send_error(
                inc.sender_device_id,
                agent_msg::AGENT_PROMPT_REPLY,
                inc.packet.seq,
                inner_err::ERR_PROMPT_EXPIRED,
                "prompt already resolved or expired",
            );
            return Ok(());
        };

        let _ = pending.reply_tx.send(Some(req.selected_option_id.clone()));
        info!(
            ask = %req.ask_id,
            task = %pending.task_id,
            decided_by = %inc.sender_device_id,
            option = %req.selected_option_id,
            "applied authorized agent prompt decision"
        );

        let resp = AgentPromptReplyResp {
            req_seq: inc.packet.seq,
            ask_id: req.ask_id,
            applied: true,
            decided_by: Some(inc.sender_device_id),
            message: None,
        };
        self.send_ok_resp(
            inc.sender_device_id,
            agent_msg::AGENT_PROMPT_REPLY,
            &resp,
            Priority::P0,
        )?;

        for dev in pending.notified_devices {
            if dev == inc.sender_device_id {
                continue;
            }
            let close_note = AgentPromptReplyResp {
                req_seq: 0,
                ask_id: req.ask_id,
                applied: true,
                decided_by: Some(inc.sender_device_id),
                message: Some("resolved by another trusted device".to_string()),
            };
            if let Ok(body) = encode_cbor(&close_note) {
                let pkt = InnerPacket {
                    service_id: ServiceId::RemoteAgent,
                    msg_type: agent_msg::AGENT_PROMPT_REPLY,
                    flags: InnerFlags::EMPTY,
                    seq: self.node.next_seq(),
                    body,
                };
                let _ = self
                    .node
                    .send_inner_existing_session(dev, Priority::P0, &pkt);
            }
        }
        Ok(())
    }

    fn handle_cancel(&self, inc: &VerifiedIncoming) -> Result<(), RemoteError> {
        if self
            .node
            .authorize(
                inc.sender_user_id,
                inc.sender_device_id,
                Capability::HostAgentChat,
                "agent:cancel",
            )
            .is_err()
        {
            self.send_error(
                inc.sender_device_id,
                agent_msg::AGENT_TASK_CANCEL,
                inc.packet.seq,
                inner_err::ERR_PERMISSION_DENIED,
                "permission denied: lacks host.agent.chat",
            );
            return Ok(());
        }

        let req: AgentTaskCancelReq = decode_cbor(&inc.packet.body)?;
        let cancelled = if let Ok(mut map) = self.tasks.lock() {
            if let Some(mut task) = map.remove(&req.task_id) {
                task.handle.cancel();
                true
            } else {
                false
            }
        } else {
            false
        };

        let resp = AgentTaskCancelResp {
            req_seq: inc.packet.seq,
            task_id: req.task_id,
            cancelled,
        };
        self.send_ok_resp(
            inc.sender_device_id,
            agent_msg::AGENT_TASK_CANCEL,
            &resp,
            Priority::P0,
        )
    }

    async fn pump_agent_events(
        self,
        task_id: TaskId,
        requester: DeviceId,
        mut ev_rx: mpsc::Receiver<AgentBackendEvent>,
    ) {
        let mut seq = 1u64;
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                AgentBackendEvent::Stream {
                    kind,
                    text,
                    tool_name,
                } => {
                    self.send_stream_event(requester, task_id, seq, kind, text, tool_name);
                    seq = seq.saturating_add(1);
                }
                AgentBackendEvent::PromptAsk {
                    ask_id,
                    risk_level,
                    title,
                    detail,
                    options,
                    timeout_sec,
                    reply_tx,
                } => {
                    let effective_timeout = if timeout_sec == 0 {
                        self.config.default_prompt_timeout_sec.max(1)
                    } else {
                        timeout_sec
                    };

                    let mut targets = self
                        .node
                        .authenticated_devices_for_user(self.node.user_id());
                    if !targets.contains(&requester) {
                        targets.push(requester);
                    }

                    let ask = AgentPromptAsk {
                        ask_id,
                        task_id,
                        risk_level: risk_level.as_u8(),
                        title,
                        detail,
                        options,
                        timeout_sec: effective_timeout,
                        created_at_ms: unix_now_ms(),
                    };

                    if let Ok(mut prompts) = self.prompts.lock() {
                        prompts.insert(
                            ask_id,
                            PendingPrompt {
                                task_id,
                                reply_tx,
                                notified_devices: targets.clone(),
                            },
                        );
                    }

                    if let Ok(body) = encode_cbor(&ask) {
                        for &dev in &targets {
                            let pkt = InnerPacket {
                                service_id: ServiceId::RemoteAgent,
                                msg_type: agent_msg::AGENT_PROMPT_ASK,
                                flags: InnerFlags::EMPTY,
                                seq: self.node.next_seq(),
                                body: body.clone(),
                            };
                            let _ = self
                                .node
                                .send_inner_existing_session(dev, Priority::P0, &pkt);
                        }
                    }

                    let svc_timeout = self.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(effective_timeout as u64)).await;
                        let expired = svc_timeout
                            .prompts
                            .lock()
                            .ok()
                            .and_then(|mut map| map.remove(&ask_id));
                        if let Some(pending) = expired {
                            warn!(
                                ask = %ask_id,
                                task = %pending.task_id,
                                timeout_sec = effective_timeout,
                                "agent approval prompt timed out; enforcing fail-closed rejection"
                            );
                            let _ = pending.reply_tx.send(None);
                            let note = AgentPromptReplyResp {
                                req_seq: 0,
                                ask_id,
                                applied: false,
                                decided_by: None,
                                message: Some("timed out (fail-closed rejected)".to_string()),
                            };
                            if let Ok(body) = encode_cbor(&note) {
                                for dev in pending.notified_devices {
                                    let pkt = InnerPacket {
                                        service_id: ServiceId::RemoteAgent,
                                        msg_type: agent_msg::AGENT_PROMPT_REPLY,
                                        flags: InnerFlags::EMPTY,
                                        seq: svc_timeout.node.next_seq(),
                                        body: body.clone(),
                                    };
                                    let _ = svc_timeout.node.send_inner_existing_session(
                                        dev,
                                        Priority::P0,
                                        &pkt,
                                    );
                                }
                            }
                        }
                    });
                }
            }
        }
        if let Ok(mut map) = self.tasks.lock() {
            map.remove(&task_id);
        }
    }

    fn send_stream_event(
        &self,
        peer: DeviceId,
        task_id: TaskId,
        event_seq: u64,
        kind: AgentEventKind,
        text: String,
        tool_name: Option<String>,
    ) {
        let ev = AgentEventStream {
            task_id,
            event_seq,
            kind: kind.as_u8(),
            text,
            tool_name,
            timestamp_ms: unix_now_ms(),
        };
        if let Ok(body) = encode_cbor(&ev) {
            let pkt = InnerPacket {
                service_id: ServiceId::RemoteAgent,
                msg_type: agent_msg::AGENT_EVENT_STREAM,
                flags: InnerFlags::EMPTY,
                seq: self.node.next_seq(),
                body,
            };
            let _ = self
                .node
                .send_inner_existing_session(peer, Priority::P2, &pkt);
        }
    }

    fn discover_selectable_workspaces(&self) -> Vec<String> {
        let mut results: Vec<String> = Vec::new();
        let mut push_unique = |path: &Path| {
            if results.len() >= 48 {
                return;
            }
            let s = path.to_string_lossy().into_owned();
            if !s.is_empty() && !results.iter().any(|existing| existing == &s) {
                results.push(s);
            }
        };

        let roots: Vec<PathBuf> = if !self.config.allowed_workspaces.is_empty() {
            self.config
                .allowed_workspaces
                .iter()
                .filter_map(|p| std::fs::canonicalize(p).ok())
                .collect()
        } else {
            std::env::current_dir()
                .ok()
                .and_then(|p| std::fs::canonicalize(p).ok())
                .into_iter()
                .collect()
        };

        if let Ok(cwd) = std::env::current_dir().and_then(std::fs::canonicalize) {
            if self.is_workspace_allowed(&cwd) {
                push_unique(&cwd);
            }
        }

        for root in &roots {
            push_unique(root);
        }

        for root in &roots {
            let Ok(entries) = std::fs::read_dir(root) else {
                continue;
            };
            let mut subdirs: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .filter_map(|entry| {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if name_str.starts_with('.')
                        || name_str == "target"
                        || name_str == "node_modules"
                    {
                        return None;
                    }
                    let ft = entry.file_type().ok()?;
                    if !ft.is_dir() {
                        return None;
                    }
                    std::fs::canonicalize(entry.path()).ok()
                })
                .filter(|p| self.is_workspace_allowed(p))
                .collect();
            subdirs.sort();
            for sub in subdirs {
                push_unique(&sub);
            }
        }

        results
    }

    fn is_workspace_allowed(&self, requested: &Path) -> bool {
        if self.config.allowed_workspaces.is_empty() {
            return true;
        }
        let Ok(canon_req) = std::fs::canonicalize(requested) else {
            return false;
        };
        self.config.allowed_workspaces.iter().any(|allowed| {
            std::fs::canonicalize(allowed)
                .map(|c| canon_req.starts_with(c))
                .unwrap_or(false)
        })
    }

    fn send_ok_resp<T: Encode<()>>(
        &self,
        peer: DeviceId,
        msg_type: u16,
        payload: &T,
        priority: Priority,
    ) -> Result<(), RemoteError> {
        let pkt = InnerPacket {
            service_id: ServiceId::RemoteAgent,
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
                service_id: ServiceId::RemoteAgent,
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

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

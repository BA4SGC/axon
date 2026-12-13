use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axon_core::{AxonNode, PathKind, VerifiedIncoming};
use axon_wire::cbor::{decode_cbor, encode_cbor, extract_req_seq, Decode, Encode};
use axon_wire::{
    agent_msg, AgentEventStream, AgentInfo, AgentListReq, AgentListResp, AgentPromptAsk,
    AgentPromptReplyReq, AgentPromptReplyResp, AgentTaskCancelReq, AgentTaskCancelResp,
    AgentTaskSubmitReq, AgentTaskSubmitResp, AskId, DeviceId, InnerError, InnerFlags, InnerPacket,
    Priority, ServiceId, TaskId,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::debug;

use crate::RemoteError;

#[derive(Debug, Clone)]
pub enum AgentClientEvent {
    StreamEvent(AgentEventStream),
    PromptAsk(AgentPromptAsk),
    PromptClosed(AgentPromptReplyResp),
}

type PendingReplyTx = oneshot::Sender<Result<Vec<u8>, InnerError>>;

struct AgentClientShared {
    pending_reqs: Mutex<HashMap<u64, PendingReplyTx>>,
    events_tx: broadcast::Sender<AgentClientEvent>,
}

#[derive(Clone)]
pub struct RemoteAgentClient {
    node: AxonNode,
    shared: Arc<AgentClientShared>,
    request_timeout: Duration,
}

impl RemoteAgentClient {
    pub fn new(node: AxonNode) -> Self {
        let rx = node.register_service(ServiceId::RemoteAgent);
        let (events_tx, _) = broadcast::channel(512);
        let shared = Arc::new(AgentClientShared {
            pending_reqs: Mutex::new(HashMap::new()),
            events_tx,
        });
        let shared_loop = Arc::clone(&shared);
        tokio::spawn(async move {
            run_agent_client_loop(shared_loop, rx).await;
        });
        Self {
            node,
            shared,
            request_timeout: Duration::from_secs(15),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AgentClientEvent> {
        self.shared.events_tx.subscribe()
    }

    pub async fn list_agents(&self, host: DeviceId) -> Result<Vec<AgentInfo>, RemoteError> {
        let resp: AgentListResp = self
            .send_rpc(host, agent_msg::AGENT_LIST, &AgentListReq {})
            .await?;
        Ok(resp.agents)
    }

    pub async fn submit_task(
        &self,
        host: DeviceId,
        req: AgentTaskSubmitReq,
    ) -> Result<AgentTaskSubmitResp, RemoteError> {
        self.send_rpc(host, agent_msg::AGENT_TASK_SUBMIT, &req)
            .await
    }

    pub async fn reply_prompt(
        &self,
        host: DeviceId,
        ask_id: AskId,
        task_id: TaskId,
        selected_option_id: String,
        custom_text: Option<String>,
    ) -> Result<AgentPromptReplyResp, RemoteError> {
        let req = AgentPromptReplyReq {
            ask_id,
            task_id,
            selected_option_id,
            custom_text,
        };
        self.send_rpc(host, agent_msg::AGENT_PROMPT_REPLY, &req)
            .await
    }

    pub async fn cancel_task(&self, host: DeviceId, task_id: TaskId) -> Result<bool, RemoteError> {
        let resp: AgentTaskCancelResp = self
            .send_rpc(
                host,
                agent_msg::AGENT_TASK_CANCEL,
                &AgentTaskCancelReq { task_id },
            )
            .await?;
        Ok(resp.cancelled)
    }

    async fn send_rpc<Req, Resp>(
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
        {
            let mut map = self
                .shared
                .pending_reqs
                .lock()
                .map_err(|_| RemoteError::Closed)?;
            map.insert(seq, tx);
        }

        let pkt = InnerPacket {
            service_id: ServiceId::RemoteAgent,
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
            Ok(Ok(Ok(bytes))) => Ok(decode_cbor(&bytes)?),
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

async fn run_agent_client_loop(
    shared: Arc<AgentClientShared>,
    mut rx: mpsc::Receiver<VerifiedIncoming>,
) {
    while let Some(inc) = rx.recv().await {
        let pkt = inc.packet;
        if pkt.flags.contains(InnerFlags::IS_RESPONSE) {
            if pkt.flags.contains(InnerFlags::IS_ERROR) {
                if let Ok(err) = decode_cbor::<InnerError>(&pkt.body) {
                    if let Some(tx) = shared
                        .pending_reqs
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(&err.req_seq))
                    {
                        let _ = tx.send(Err(err));
                    }
                }
            } else if let Some(req_seq) = extract_req_seq(&pkt.body) {
                if let Some(tx) = shared
                    .pending_reqs
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&req_seq))
                {
                    let _ = tx.send(Ok(pkt.body));
                }
            }
            continue;
        }

        match pkt.msg_type {
            agent_msg::AGENT_EVENT_STREAM => {
                if let Ok(ev) = decode_cbor::<AgentEventStream>(&pkt.body) {
                    let _ = shared.events_tx.send(AgentClientEvent::StreamEvent(ev));
                }
            }
            agent_msg::AGENT_PROMPT_ASK => {
                if let Ok(ask) = decode_cbor::<AgentPromptAsk>(&pkt.body) {
                    let _ = shared.events_tx.send(AgentClientEvent::PromptAsk(ask));
                }
            }
            agent_msg::AGENT_PROMPT_REPLY => {
                if let Ok(closed) = decode_cbor::<AgentPromptReplyResp>(&pkt.body) {
                    let _ = shared
                        .events_tx
                        .send(AgentClientEvent::PromptClosed(closed));
                }
            }
            other => {
                debug!("ignoring unhandled client RemoteAgent msg_type={other:#06x}");
            }
        }
    }
}

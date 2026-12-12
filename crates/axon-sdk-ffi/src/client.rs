use std::collections::HashMap;
use std::ffi::c_void;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axon_core::{
    AclPolicy, AxonNode, ContactCard, DeviceId, DeviceIdentity, DeviceRole, GroupId, PathKind,
    PersistedDeviceBundle, SessionId, TaskId, UserId, UserIdentity,
};
use axon_svc_im::ImService;
use axon_svc_remote::{
    AgentTaskSubmitReq, AskId, AttachMode, AttachedTerminal, ModeChangeAction, RemoteAgentClient,
    RemoteTerminalClient, TermCreateReq, TermMode, TerminalEvent,
};
use data_encoding::HEXLOWER;
use serde::Deserialize;
use serde_json::json;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::{decode_hex_32, parse_client_config, ParsedClientConfig};
use crate::events::{
    encode_agent_event, encode_im_event, encode_node_event, encode_terminal_event, EventBus,
};
use crate::types::{axon_event_cb_t, SdkError};

struct ActiveTerminalEntry {
    attached: Arc<AttachedTerminal>,
    pump_handle: JoinHandle<()>,
}

struct RunningClient {
    node: AxonNode,
    im: ImService,
    term: RemoteTerminalClient,
    agent: RemoteAgentClient,
    attached_terms: Mutex<HashMap<SessionId, ActiveTerminalEntry>>,
    bg_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl RunningClient {
    fn shutdown(&self) {
        if let Ok(mut map) = self.attached_terms.lock() {
            for (_, entry) in map.drain() {
                entry.pump_handle.abort();
            }
        }
        if let Ok(mut tasks) = self.bg_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
        self.node.shutdown();
    }
}

#[allow(non_camel_case_types)]
pub struct axon_client_t {
    runtime: Option<Runtime>,
    config: ParsedClientConfig,
    events: Arc<EventBus>,
    running: Mutex<Option<Arc<RunningClient>>>,
}

#[derive(Debug, Deserialize)]
struct TermCreateJson {
    name: Option<String>,
    #[serde(default = "default_cols")]
    cols: u16,
    #[serde(default = "default_rows")]
    rows: u16,
    cwd: Option<String>,
    shell: Option<String>,
    #[serde(default = "default_attach_mode")]
    attach_mode: u8,
}

fn default_cols() -> u16 {
    120
}

fn default_rows() -> u16 {
    36
}

fn default_attach_mode() -> u8 {
    AttachMode::Control.as_u8()
}

#[derive(Debug, Deserialize)]
struct AgentTaskReqJson {
    task_id: Option<String>,
    #[serde(default = "default_agent_id")]
    agent_id: String,
    prompt: String,
    workspace: Option<String>,
    session_id: Option<String>,
    model: Option<String>,
}

fn default_agent_id() -> String {
    "opencode-acp".to_string()
}

#[derive(Debug, Deserialize)]
struct AgentPromptReplyJson {
    task_id: String,
    selected_option_id: String,
    custom_text: Option<String>,
}

impl axon_client_t {
    pub(crate) fn create(data_dir: Option<&str>, config_json: &str) -> Result<Self, SdkError> {
        let parsed = parse_client_config(data_dir, config_json)?;
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("axon-sdk-rt")
            .build()
            .map_err(|e| SdkError::invalid_state(format!("failed to create runtime: {e}")))?;

        let events = Arc::new(EventBus::new(parsed.event_queue_capacity));
        events.start_dispatcher()?;

        info!(
            user_id = %parsed.identity.user_id(),
            device_id = %parsed.identity.device_id(),
            "created axon C ABI client"
        );

        Ok(Self {
            runtime: Some(runtime),
            config: parsed,
            events,
            running: Mutex::new(None),
        })
    }

    fn runtime_ref(&self) -> Result<&Runtime, SdkError> {
        self.runtime
            .as_ref()
            .ok_or_else(|| SdkError::invalid_state("client runtime already shut down"))
    }

    fn running_arc(&self) -> Result<Arc<RunningClient>, SdkError> {
        let guard = self
            .running
            .lock()
            .map_err(|_| SdkError::invalid_state("client state lock poisoned"))?;
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| SdkError::invalid_state("axon client is not started"))
    }

    pub(crate) fn start(&self) -> Result<(), SdkError> {
        let mut guard = self
            .running
            .lock()
            .map_err(|_| SdkError::invalid_state("client state lock poisoned"))?;
        if guard.is_some() {
            return Err(SdkError::invalid_state("axon client is already started"));
        }

        self.events.start_dispatcher()?;
        let rt = self.runtime_ref()?;
        let identity = Arc::clone(&self.config.identity);
        let node_cfg = self.config.node_config.clone();
        let static_peers = self.config.static_lan_peers.clone();
        let req_timeout = self.config.request_timeout;
        let events = Arc::clone(&self.events);

        let running = rt.block_on(async move {
            let acl = AclPolicy::new_default_deny(identity.user_id());
            let node = AxonNode::start(identity, acl, node_cfg)?;
            for (peer_dev, addr) in static_peers {
                node.add_static_lan_peer(peer_dev, addr);
            }

            let im = ImService::start(node.clone())?;
            let term = RemoteTerminalClient::new(node.clone()).with_timeout(req_timeout);
            let agent = RemoteAgentClient::new(node.clone());

            let mut node_rx = node.subscribe_events();
            let ev_node = Arc::clone(&events);
            let h_node = tokio::spawn(async move {
                loop {
                    match node_rx.recv().await {
                        Ok(ev) => {
                            let (ty, payload) = encode_node_event(ev);
                            ev_node.push(ty, payload);
                        }
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => break,
                    }
                }
            });

            let mut im_rx = im.subscribe();
            let ev_im = Arc::clone(&events);
            let h_im = tokio::spawn(async move {
                loop {
                    match im_rx.recv().await {
                        Ok(ev) => {
                            let (ty, payload) = encode_im_event(ev);
                            ev_im.push(ty, payload);
                        }
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => break,
                    }
                }
            });

            let mut agent_rx = agent.subscribe();
            let ev_agent = Arc::clone(&events);
            let h_agent = tokio::spawn(async move {
                loop {
                    match agent_rx.recv().await {
                        Ok(ev) => {
                            let (ty, payload) = encode_agent_event(ev);
                            ev_agent.push(ty, payload);
                        }
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => break,
                    }
                }
            });

            Ok::<Arc<RunningClient>, SdkError>(Arc::new(RunningClient {
                node,
                im,
                term,
                agent,
                attached_terms: Mutex::new(HashMap::new()),
                bg_tasks: Mutex::new(vec![h_node, h_im, h_agent]),
            }))
        })?;

        *guard = Some(running);
        info!("started axon C ABI client");
        Ok(())
    }

    pub(crate) fn stop(&self) -> Result<(), SdkError> {
        if self.events.is_dispatch_thread() {
            return Err(SdkError::invalid_state(
                "cannot call axon_client_stop from inside event callback thread",
            ));
        }

        let prev = {
            let mut guard = self
                .running
                .lock()
                .map_err(|_| SdkError::invalid_state("client state lock poisoned"))?;
            guard.take()
        };

        if let Some(running) = prev {
            running.shutdown();
            info!("stopped axon C ABI client");
        }
        self.events.stop()?;
        Ok(())
    }

    pub(crate) fn destroy(mut self) {
        if self.events.is_dispatch_thread() {
            warn!("axon_client_destroy called illegally from event callback thread");
        } else {
            let _ = self.stop();
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }

    pub(crate) fn wait_connected(&self, timeout_ms: u32) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let dur = Duration::from_millis(timeout_ms as u64);
        rt.block_on(async move {
            running
                .node
                .wait_relay_connected(dur)
                .await
                .map_err(SdkError::from)
        })
    }

    pub(crate) fn get_status_json(&self) -> Result<String, SdkError> {
        let running_opt = self
            .running
            .lock()
            .map_err(|_| SdkError::invalid_state("client state lock poisoned"))?
            .clone();

        let val = if let Some(r) = running_opt {
            let paths: HashMap<String, serde_json::Value> = r
                .node
                .all_active_paths()
                .into_iter()
                .map(|(dev, info)| {
                    let kind = match info.kind {
                        PathKind::LanDirect => "LanDirect",
                        PathKind::CloudRelay => "CloudRelay",
                    };
                    (
                        dev.to_string(),
                        json!({
                            "kind": kind,
                            "lan_addr": info.lan_addr.map(|a| a.to_string()),
                            "rtt_ms": info.lan_rtt_ms,
                        }),
                    )
                })
                .collect();
            let discovered: Vec<serde_json::Value> = r
                .node
                .discovered_lan_peers()
                .into_iter()
                .map(|p| {
                    json!({
                        "device_id": p.device_id.to_string(),
                        "uidh": p.user_id_hash_hex,
                        "addrs": p.addrs.into_iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                    })
                })
                .collect();
            json!({
                "started": true,
                "relay_connected": r.node.is_relay_connected(),
                "user_id": r.node.user_id().to_string(),
                "device_id": r.node.device_id().to_string(),
                "relay_only": r.node.is_relay_only(),
                "heartbeat_interval_secs": r.node.heartbeat_interval().as_secs(),
                "lan_listen_addr": r.node.lan_local_addr().map(|a| a.to_string()),
                "paths": paths,
                "discovered_lan_peers": discovered,
            })
        } else {
            json!({
                "started": false,
                "relay_connected": false,
                "user_id": self.config.identity.user_id().to_string(),
                "device_id": self.config.identity.device_id().to_string(),
                "relay_only": self.config.node_config.lan.as_ref().map(|l| l.relay_only).unwrap_or(true),
                "heartbeat_interval_secs": self.config.node_config.relay.heartbeat_interval.as_secs(),
                "lan_listen_addr": serde_json::Value::Null,
                "paths": {},
                "discovered_lan_peers": [],
            })
        };

        serde_json::to_string(&val)
            .map_err(|e| SdkError::invalid_state(format!("status json encode failed: {e}")))
    }

    pub(crate) fn set_relay_only(&self, relay_only: bool) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        running.node.set_relay_only(relay_only);
        Ok(())
    }

    pub(crate) fn add_static_lan_peer(
        &self,
        device_id_str: &str,
        socket_addr_str: &str,
    ) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let dev: DeviceId = device_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid device_id: {e}")))?;
        let addr: SocketAddr = socket_addr_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid socket_addr: {e}")))?;
        running.node.add_static_lan_peer(dev, addr);
        Ok(())
    }

    pub(crate) fn drain_mailbox(&self, timeout_ms: u32) -> Result<u32, SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let dur = Duration::from_millis(timeout_ms as u64);
        rt.block_on(async move {
            running
                .node
                .drain_mailbox(dur)
                .await
                .map_err(SdkError::from)
        })
    }

    pub(crate) fn notify_network_changed(&self) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        running.node.notify_network_changed();
        Ok(())
    }

    pub(crate) fn set_heartbeat_interval(&self, interval_secs: u32) -> Result<(), SdkError> {
        if !(5..=120).contains(&interval_secs) {
            return Err(SdkError::invalid_arg(
                "heartbeat interval_secs must be between 5 and 120",
            ));
        }
        let running = self.running_arc()?;
        running
            .node
            .set_heartbeat_interval(Duration::from_secs(interval_secs as u64));
        Ok(())
    }

    pub(crate) fn poll_event(&self, timeout_ms: u32) -> Result<Option<(u32, Vec<u8>)>, SdkError> {
        self.events.poll(timeout_ms)
    }

    pub(crate) fn set_event_callback(
        &self,
        cb: axon_event_cb_t,
        user_data: *mut c_void,
    ) -> Result<(), SdkError> {
        self.events.set_callback(cb, user_data)
    }

    pub(crate) fn im_add_contact_json(&self, contact_card_json: &str) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let card: ContactCard = serde_json::from_str(contact_card_json)
            .map_err(|e| SdkError::invalid_arg(format!("invalid contact_card_json: {e}")))?;
        let (user_pub_key, cert) = card.decode_verified()?;
        running
            .im
            .add_friend_contact(user_pub_key, cert, card.display_name, None)?;
        Ok(running.im.safety_code_with(&user_pub_key))
    }

    pub(crate) fn im_verify_friend(&self, friend_user_id: &str) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let uid: UserId = friend_user_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid friend_user_id: {e}")))?;
        running.im.mark_friend_verified(uid)?;
        Ok(())
    }

    pub(crate) fn im_send_text(&self, target_id: &str, text: &str) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        if let Ok(uid) = target_id.parse::<UserId>() {
            let is_friend = running
                .im
                .list_friends()
                .iter()
                .any(|f| f.user_id() == Some(uid));
            if is_friend {
                let msg_id = running.im.send_direct_text(uid, text.to_string(), None)?;
                return Ok(msg_id.to_string());
            }
        }
        if let Ok(gid) = target_id.parse::<GroupId>() {
            let is_group = running
                .im
                .list_groups()
                .iter()
                .any(|g| g.group_id() == Some(gid));
            if is_group {
                let msg_id = running.im.send_group_text(gid, text.to_string(), None)?;
                return Ok(msg_id.to_string());
            }
        }
        Err(SdkError::not_found(format!(
            "target '{target_id}' is neither a known friend UserId nor a known GroupId"
        )))
    }

    pub(crate) fn im_create_group(
        &self,
        group_name: &str,
        member_user_ids_json: &str,
    ) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let raw_ids: Vec<String> = serde_json::from_str(member_user_ids_json)
            .map_err(|e| SdkError::invalid_arg(format!("invalid member_user_ids_json: {e}")))?;
        let mut members = Vec::with_capacity(raw_ids.len());
        for s in raw_ids {
            let uid: UserId = s
                .parse()
                .map_err(|e| SdkError::invalid_arg(format!("invalid member user_id '{s}': {e}")))?;
            members.push(uid);
        }
        let group = running.im.create_group(group_name.to_string(), members)?;
        Ok(group.group_id_b32)
    }

    pub(crate) fn im_send_group_text(
        &self,
        group_id: &str,
        text: &str,
    ) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let gid: GroupId = group_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid group_id: {e}")))?;
        let msg_id = running.im.send_group_text(gid, text.to_string(), None)?;
        Ok(msg_id.to_string())
    }

    pub(crate) fn im_list_friends_json(&self) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let friends = running.im.list_friends();
        let arr: Vec<_> = friends
            .into_iter()
            .map(|f| {
                let sc = running.im.safety_code_with(&f.user_pub_key);
                json!({
                    "user_id": f.user_id_b32,
                    "display_name": f.display_name,
                    "device_ids": f.device_ids_b32,
                    "verified": f.verified,
                    "safety_code": sc,
                })
            })
            .collect();
        serde_json::to_string(&arr)
            .map_err(|e| SdkError::invalid_state(format!("friends json encode failed: {e}")))
    }

    pub(crate) fn im_list_messages_json(
        &self,
        conversation_id: Option<&str>,
        limit: u32,
    ) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let normalized = conversation_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|trimmed| {
                if trimmed.starts_with("dm:") || trimmed.starts_with("group:") {
                    trimmed.to_string()
                } else if let Ok(gid) = trimmed.parse::<GroupId>() {
                    let is_group = running
                        .im
                        .list_groups()
                        .iter()
                        .any(|g| g.group_id() == Some(gid));
                    if is_group {
                        axon_svc_im::group_conv_id(gid)
                    } else if let Ok(uid) = trimmed.parse::<UserId>() {
                        axon_svc_im::dm_conv_id(uid)
                    } else {
                        axon_svc_im::group_conv_id(gid)
                    }
                } else if let Ok(uid) = trimmed.parse::<UserId>() {
                    axon_svc_im::dm_conv_id(uid)
                } else {
                    trimmed.to_string()
                }
            });
        let msgs = running.im.list_messages_with_conversation(
            normalized.as_deref(),
            (limit as usize).clamp(1, 5000),
        )?;
        let arr: Vec<_> = msgs
            .into_iter()
            .map(|(cid, m)| {
                let bare_conv_id = cid
                    .strip_prefix("dm:")
                    .or_else(|| cid.strip_prefix("group:"))
                    .unwrap_or(&cid)
                    .to_string();
                json!({
                    "msg_id": m.msg_id.to_string(),
                    "conversation_id": bare_conv_id,
                    "conversation_kind": m.conversation_kind,
                    "group_id": m.group_id.map(|g| g.to_string()),
                    "sender_user_id": m.sender_user_id.to_string(),
                    "text": m.text,
                    "sent_at_ms": m.sent_at_ms,
                    "reply_to": m.reply_to.map(|r| r.to_string()),
                })
            })
            .collect();
        serde_json::to_string(&arr)
            .map_err(|e| SdkError::invalid_state(format!("messages json encode failed: {e}")))
    }

    pub(crate) fn term_list_json(&self, host_device_id: &str) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let host: DeviceId = host_device_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid host_device_id: {e}")))?;
        let sessions = rt.block_on(async move { running.term.list_sessions(host).await })?;
        let arr: Vec<_> = sessions.into_iter().map(term_session_to_json).collect();
        serde_json::to_string(&arr)
            .map_err(|e| SdkError::invalid_state(format!("term list json encode failed: {e}")))
    }

    pub(crate) fn term_create(
        &self,
        host_device_id: &str,
        create_req_json: Option<&str>,
    ) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let host: DeviceId = host_device_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid host_device_id: {e}")))?;

        let raw: TermCreateJson = match create_req_json {
            Some(s) if !s.trim().is_empty() => serde_json::from_str(s)
                .map_err(|e| SdkError::invalid_arg(format!("invalid create_req_json: {e}")))?,
            _ => TermCreateJson {
                name: None,
                cols: default_cols(),
                rows: default_rows(),
                cwd: None,
                shell: None,
                attach_mode: default_attach_mode(),
            },
        };
        let attach_mode = AttachMode::try_from_u8(raw.attach_mode)
            .map_err(|e| SdkError::invalid_arg(format!("invalid attach_mode: {e}")))?;

        let req = TermCreateReq {
            name: raw.name,
            cols: raw.cols,
            rows: raw.rows,
            cwd: raw.cwd,
            shell: raw.shell,
            attach_mode: attach_mode.as_u8(),
        };

        let events = Arc::clone(&self.events);
        let running_clone = Arc::clone(&running);
        let info_json = rt.block_on(async move {
            let attached = running_clone.term.create_and_attach(host, req).await?;
            let info = term_session_to_json(attached.session.clone());
            register_attached_terminal(&running_clone, events, attached);
            Ok::<serde_json::Value, SdkError>(info)
        })?;

        serde_json::to_string(&info_json)
            .map_err(|e| SdkError::invalid_state(format!("term session json encode failed: {e}")))
    }

    pub(crate) fn term_attach(
        &self,
        host_device_id: &str,
        session_id_str: &str,
        mode: u8,
    ) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let host: DeviceId = host_device_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid host_device_id: {e}")))?;
        let sid: SessionId = session_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid session_id: {e}")))?;
        let req_mode = AttachMode::try_from_u8(mode)
            .map_err(|e| SdkError::invalid_arg(format!("invalid mode: {e}")))?;

        let events = Arc::clone(&self.events);
        let running_clone = Arc::clone(&running);
        rt.block_on(async move {
            let attached = running_clone
                .term
                .attach_session(host, sid, req_mode, None, None)
                .await?;
            register_attached_terminal(&running_clone, events, attached);
            Ok::<(), SdkError>(())
        })
    }

    pub(crate) fn term_write(&self, session_id_str: &str, data: &[u8]) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let sid: SessionId = session_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid session_id: {e}")))?;
        let attached = get_attached_terminal(&running, sid)?;
        let payload = data.to_vec();
        rt.block_on(async move { attached.write_input(&payload).await.map_err(SdkError::from) })
    }

    pub(crate) fn term_resize(
        &self,
        session_id_str: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let sid: SessionId = session_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid session_id: {e}")))?;
        let attached = get_attached_terminal(&running, sid)?;
        rt.block_on(async move { attached.resize(cols, rows).await.map_err(SdkError::from) })
    }

    pub(crate) fn term_change_mode(
        &self,
        session_id_str: &str,
        action: u8,
    ) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let sid: SessionId = session_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid session_id: {e}")))?;
        let mode_action = ModeChangeAction::try_from_u8(action)
            .map_err(|e| SdkError::invalid_arg(format!("invalid mode action: {e}")))?;
        let attached = get_attached_terminal(&running, sid)?;
        let events = Arc::clone(&self.events);
        let notify = rt.block_on(async move {
            attached
                .change_mode(mode_action)
                .await
                .map_err(SdkError::from)
        })?;
        if let (Ok(mode), Ok(your_access)) = (
            TermMode::try_from_u8(notify.mode),
            AttachMode::try_from_u8(notify.your_access),
        ) {
            let (ty, payload) = encode_terminal_event(
                sid,
                TerminalEvent::ModeChanged {
                    mode,
                    writer: notify.writer_device_id,
                    your_access,
                },
            );
            events.push(ty, payload);
        }
        Ok(())
    }

    pub(crate) fn term_detach(&self, session_id_str: &str) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let sid: SessionId = session_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid session_id: {e}")))?;

        let entry = running
            .attached_terms
            .lock()
            .map_err(|_| SdkError::invalid_state("terminal map lock poisoned"))?
            .remove(&sid)
            .ok_or_else(|| SdkError::not_found(format!("session '{sid}' is not attached")))?;
        entry.pump_handle.abort();
        let attached = entry.attached;
        rt.block_on(async move { attached.detach().await.map_err(SdkError::from) })
    }

    pub(crate) fn term_close(
        &self,
        host_device_id: &str,
        session_id_str: &str,
    ) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let host: DeviceId = host_device_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid host_device_id: {e}")))?;
        let sid: SessionId = session_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid session_id: {e}")))?;

        if let Ok(mut map) = running.attached_terms.lock() {
            if let Some(entry) = map.remove(&sid) {
                entry.pump_handle.abort();
            }
        }
        rt.block_on(async move {
            running
                .term
                .close_session(host, sid)
                .await
                .map(|_| ())
                .map_err(SdkError::from)
        })
    }

    pub(crate) fn agent_list_json(&self, host_device_id: &str) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let host: DeviceId = host_device_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid host_device_id: {e}")))?;
        let agents = rt.block_on(async move { running.agent.list_agents(host).await })?;
        let arr: Vec<_> = agents
            .into_iter()
            .map(|a| {
                json!({
                    "agent_id": a.agent_id,
                    "name": a.name,
                    "backend_kind": a.backend_kind,
                    "version": a.version,
                    "available": a.available,
                    "active_tasks": a.active_tasks,
                    "models": a.models.unwrap_or_default(),
                    "default_model": a.default_model,
                    "workspaces": a.workspaces.unwrap_or_default(),
                })
            })
            .collect();
        serde_json::to_string(&arr)
            .map_err(|e| SdkError::invalid_state(format!("agent list json encode failed: {e}")))
    }

    pub(crate) fn agent_submit_task(
        &self,
        host_device_id: &str,
        task_req_json: &str,
    ) -> Result<String, SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let host: DeviceId = host_device_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid host_device_id: {e}")))?;
        let raw: AgentTaskReqJson = serde_json::from_str(task_req_json)
            .map_err(|e| SdkError::invalid_arg(format!("invalid task_req_json: {e}")))?;
        if raw.prompt.trim().is_empty() {
            return Err(SdkError::invalid_arg("task prompt must not be empty"));
        }

        let task_id = match raw.task_id {
            Some(s) => s
                .parse::<TaskId>()
                .map_err(|e| SdkError::invalid_arg(format!("invalid task_id: {e}")))?,
            None => TaskId::from_bytes(*Uuid::now_v7().as_bytes()),
        };
        let session_id = match raw.session_id {
            Some(s) => Some(
                s.parse::<SessionId>()
                    .map_err(|e| SdkError::invalid_arg(format!("invalid session_id: {e}")))?,
            ),
            None => None,
        };

        let req = AgentTaskSubmitReq {
            task_id,
            agent_id: raw.agent_id,
            prompt: raw.prompt,
            workspace: raw.workspace,
            session_id,
            model: raw.model,
        };

        let resp = rt.block_on(async move { running.agent.submit_task(host, req).await })?;
        serde_json::to_string(&json!({
            "task_id": resp.task_id.to_string(),
            "accepted": resp.accepted,
            "session_id": resp.session_id.map(|s| s.to_string()),
            "message": resp.message,
        }))
        .map_err(|e| SdkError::invalid_state(format!("task submit json encode failed: {e}")))
    }

    pub(crate) fn agent_reply_prompt(
        &self,
        host_device_id: &str,
        ask_id_str: &str,
        reply_json: &str,
    ) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let host: DeviceId = host_device_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid host_device_id: {e}")))?;
        let ask_id: AskId = ask_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid ask_id: {e}")))?;
        let raw: AgentPromptReplyJson = serde_json::from_str(reply_json)
            .map_err(|e| SdkError::invalid_arg(format!("invalid reply_json: {e}")))?;
        let task_id: TaskId = raw
            .task_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid task_id: {e}")))?;
        rt.block_on(async move {
            running
                .agent
                .reply_prompt(
                    host,
                    ask_id,
                    task_id,
                    raw.selected_option_id,
                    raw.custom_text,
                )
                .await
                .map(|_| ())
                .map_err(SdkError::from)
        })
    }

    pub(crate) fn agent_cancel_task(
        &self,
        host_device_id: &str,
        task_id_str: &str,
    ) -> Result<(), SdkError> {
        let running = self.running_arc()?;
        let rt = self.runtime_ref()?;
        let host: DeviceId = host_device_id
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid host_device_id: {e}")))?;
        let task_id: TaskId = task_id_str
            .parse()
            .map_err(|e| SdkError::invalid_arg(format!("invalid task_id: {e}")))?;
        rt.block_on(async move {
            running
                .agent
                .cancel_task(host, task_id)
                .await
                .map(|_| ())
                .map_err(SdkError::from)
        })
    }
}

fn register_attached_terminal(
    running: &Arc<RunningClient>,
    events: Arc<EventBus>,
    mut attached: AttachedTerminal,
) {
    let sid = attached.session.session_id;
    if let Ok(mode) = TermMode::try_from_u8(attached.session.mode) {
        let (ty, payload) = encode_terminal_event(
            sid,
            TerminalEvent::ModeChanged {
                mode,
                writer: attached.session.writer_device_id,
                your_access: attached.current_access(),
            },
        );
        events.push(ty, payload);
    }
    let (_dummy_tx, dummy_rx) = tokio::sync::mpsc::channel(1);
    let mut rx = std::mem::replace(&mut attached.events, dummy_rx);
    let pump_handle = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            let (ty, payload) = encode_terminal_event(sid, ev);
            events.push(ty, payload);
        }
    });

    if let Ok(mut map) = running.attached_terms.lock() {
        if let Some(old) = map.insert(
            sid,
            ActiveTerminalEntry {
                attached: Arc::new(attached),
                pump_handle,
            },
        ) {
            old.pump_handle.abort();
        }
    }
}

fn get_attached_terminal(
    running: &Arc<RunningClient>,
    sid: SessionId,
) -> Result<Arc<AttachedTerminal>, SdkError> {
    running
        .attached_terms
        .lock()
        .map_err(|_| SdkError::invalid_state("terminal map lock poisoned"))?
        .get(&sid)
        .map(|entry| Arc::clone(&entry.attached))
        .ok_or_else(|| SdkError::not_found(format!("session '{sid}' is not attached")))
}

fn term_session_to_json(s: axon_svc_remote::TermSessionInfo) -> serde_json::Value {
    json!({
        "session_id": s.session_id.to_string(),
        "name": s.name,
        "backend": s.backend,
        "cols": s.cols,
        "rows": s.rows,
        "mode": s.mode,
        "writer_device_id": s.writer_device_id.map(|d| d.to_string()),
        "attached_count": s.attached_count,
        "current_offset": s.current_offset,
        "created_at": s.created_at,
    })
}

pub(crate) fn identity_generate_user_json() -> Result<String, SdkError> {
    let user = UserIdentity::generate()?;
    let persisted = user.to_persisted();
    serde_json::to_string(&json!({
        "user_id": persisted.user_id,
        "user_pub_hex": HEXLOWER.encode(&user.public_key_bytes()),
        "user_secret_hex": persisted.user_secret_hex,
    }))
    .map_err(|e| SdkError::invalid_state(format!("user json encode failed: {e}")))
}

pub(crate) fn identity_provision_device_json(
    user_secret_hex: &str,
    role: u8,
    valid_secs: u64,
    cert_seq: u64,
) -> Result<String, SdkError> {
    let secret = decode_hex_32(user_secret_hex, "user_secret_hex")?;
    let dev_role = DeviceRole::try_from_u8(role)
        .map_err(|e| SdkError::invalid_arg(format!("invalid device role: {e}")))?;
    if valid_secs == 0 {
        return Err(SdkError::invalid_arg("valid_secs must be greater than 0"));
    }
    let user = UserIdentity::from_secret_bytes(&secret);
    let device = user.provision_device(dev_role, valid_secs, cert_seq)?;
    let persisted = device.to_persisted();
    serde_json::to_string(&persisted)
        .map_err(|e| SdkError::invalid_state(format!("device json encode failed: {e}")))
}

pub(crate) fn identity_export_contact_card_json(
    device_json: &str,
    display_name: &str,
) -> Result<String, SdkError> {
    let bundle: PersistedDeviceBundle = serde_json::from_str(device_json)
        .map_err(|e| SdkError::invalid_arg(format!("invalid device_json: {e}")))?;
    let device = DeviceIdentity::from_persisted(&bundle)?;
    let card = device.export_contact_card(display_name)?;
    serde_json::to_string(&card)
        .map_err(|e| SdkError::invalid_state(format!("contact card json encode failed: {e}")))
}

pub(crate) fn compute_safety_code_hex(
    local_user_pub_hex: &str,
    peer_user_pub_hex: &str,
) -> Result<String, SdkError> {
    let local = decode_hex_32(local_user_pub_hex, "local_user_pub_hex")?;
    let peer = decode_hex_32(peer_user_pub_hex, "peer_user_pub_hex")?;
    Ok(axon_core::compute_safety_code(&local, &peer))
}

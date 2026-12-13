use std::collections::VecDeque;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use axon_core::{NodeEvent, PathKind, SessionId};
use axon_svc_im::ImEvent;
use axon_svc_remote::{AgentClientEvent, TerminalEvent};
use data_encoding::HEXLOWER;
use serde_json::json;

use crate::types::{
    axon_bytes_t, axon_event_cb_t, axon_event_t, SdkError, AXON_EVENT_AGENT_PROMPT_ASK,
    AXON_EVENT_AGENT_PROMPT_CLOSED, AXON_EVENT_AGENT_STREAM, AXON_EVENT_DEVICE_REVOKED,
    AXON_EVENT_IM_DELIVERY_QUEUED, AXON_EVENT_IM_FRIEND_ACCEPTED, AXON_EVENT_IM_FRIEND_KEY_ALERT,
    AXON_EVENT_IM_FRIEND_REQUEST, AXON_EVENT_IM_GROUP_UPDATED, AXON_EVENT_IM_MESSAGE,
    AXON_EVENT_IM_RECEIPT, AXON_EVENT_LAN_AUTH_REJECTED, AXON_EVENT_LAN_PEER_DISCOVERED,
    AXON_EVENT_MAILBOX_PENDING, AXON_EVENT_PATH_SWITCHED, AXON_EVENT_PEER_AUTHENTICATED,
    AXON_EVENT_RELAY_CONNECTED, AXON_EVENT_RELAY_DISCONNECTED, AXON_EVENT_TERM_HOST_ERROR,
    AXON_EVENT_TERM_MODE_CHANGED, AXON_EVENT_TERM_OUTPUT,
};

#[derive(Clone, Copy)]
struct EventCallback {
    func: unsafe extern "C" fn(ev: *const axon_event_t, user_data: *mut c_void),
    user_data: usize,
}

struct EventBusState {
    queue: VecDeque<(u32, Vec<u8>)>,
    capacity: usize,
    callback: Option<EventCallback>,
    stopping: bool,
    in_callback: bool,
    dispatch_thread_id: Option<ThreadId>,
}

struct EventBusInner {
    state: Mutex<EventBusState>,
    cv: Condvar,
}

pub(crate) struct EventBus {
    inner: Arc<EventBusInner>,
    dispatch_handle: Mutex<Option<JoinHandle<()>>>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(16, 65_536);
        let inner = Arc::new(EventBusInner {
            state: Mutex::new(EventBusState {
                queue: VecDeque::with_capacity(cap.min(1024)),
                capacity: cap,
                callback: None,
                stopping: false,
                in_callback: false,
                dispatch_thread_id: None,
            }),
            cv: Condvar::new(),
        });
        Self {
            inner,
            dispatch_handle: Mutex::new(None),
        }
    }

    pub fn start_dispatcher(&self) -> Result<(), SdkError> {
        let mut handle_guard = self
            .dispatch_handle
            .lock()
            .map_err(|_| SdkError::invalid_state("event dispatcher lock poisoned"))?;
        if handle_guard.is_some() {
            return Ok(());
        }

        if let Ok(mut st) = self.inner.state.lock() {
            st.stopping = false;
        }

        let inner = Arc::clone(&self.inner);
        let jh = thread::Builder::new()
            .name("axon-sdk-ev".to_string())
            .spawn(move || {
                run_dispatch_loop(inner);
            })
            .map_err(|e| SdkError::invalid_state(format!("failed to spawn event thread: {e}")))?;

        *handle_guard = Some(jh);
        Ok(())
    }

    pub fn is_dispatch_thread(&self) -> bool {
        self.inner
            .state
            .lock()
            .ok()
            .and_then(|st| st.dispatch_thread_id)
            .map(|id| id == thread::current().id())
            .unwrap_or(false)
    }

    pub fn push(&self, event_type: u32, payload: Vec<u8>) {
        if let Ok(mut st) = self.inner.state.lock() {
            if st.stopping {
                return;
            }
            if st.queue.len() >= st.capacity {
                st.queue.pop_front();
            }
            st.queue.push_back((event_type, payload));
            self.inner.cv.notify_all();
        }
    }

    pub fn set_callback(
        &self,
        cb: axon_event_cb_t,
        user_data: *mut c_void,
    ) -> Result<(), SdkError> {
        let cur_tid = thread::current().id();
        let mut st = self
            .inner
            .state
            .lock()
            .map_err(|_| SdkError::invalid_state("event queue lock poisoned"))?;
        st.callback = cb.map(|func| EventCallback {
            func,
            user_data: user_data as usize,
        });
        self.inner.cv.notify_all();

        if cb.is_none() && st.dispatch_thread_id != Some(cur_tid) {
            while st.in_callback {
                st = self
                    .inner
                    .cv
                    .wait(st)
                    .map_err(|_| SdkError::invalid_state("event queue lock poisoned"))?;
            }
        }
        Ok(())
    }

    pub fn poll(&self, timeout_ms: u32) -> Result<Option<(u32, Vec<u8>)>, SdkError> {
        let mut st = self
            .inner
            .state
            .lock()
            .map_err(|_| SdkError::invalid_state("event queue lock poisoned"))?;

        if st.callback.is_some() {
            return Err(SdkError::invalid_state(
                "cannot poll events while an event callback is registered",
            ));
        }
        if let Some(ev) = st.queue.pop_front() {
            return Ok(Some(ev));
        }
        if timeout_ms == 0 || st.stopping {
            return Ok(None);
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let wait_for = deadline.saturating_duration_since(now);
            let (guard, timeout_res) = self
                .inner
                .cv
                .wait_timeout(st, wait_for)
                .map_err(|_| SdkError::invalid_state("event queue lock poisoned"))?;
            st = guard;

            if st.callback.is_some() {
                return Err(SdkError::invalid_state(
                    "event callback registered while polling",
                ));
            }
            if let Some(ev) = st.queue.pop_front() {
                return Ok(Some(ev));
            }
            if st.stopping || timeout_res.timed_out() {
                return Ok(None);
            }
        }
    }

    pub fn stop(&self) -> Result<(), SdkError> {
        if self.is_dispatch_thread() {
            return Err(SdkError::invalid_state(
                "cannot stop or destroy axon client from inside event callback thread",
            ));
        }

        if let Ok(mut st) = self.inner.state.lock() {
            st.stopping = true;
            st.callback = None;
            self.inner.cv.notify_all();
        }

        let handle = self.dispatch_handle.lock().ok().and_then(|mut g| g.take());
        if let Some(jh) = handle {
            let _ = jh.join();
        }
        Ok(())
    }
}

fn run_dispatch_loop(inner: Arc<EventBusInner>) {
    {
        if let Ok(mut st) = inner.state.lock() {
            st.dispatch_thread_id = Some(thread::current().id());
        }
    }

    loop {
        let next = {
            let Ok(mut st) = inner.state.lock() else {
                break;
            };
            loop {
                if st.stopping {
                    return;
                }
                if let Some(cb) = st.callback {
                    if let Some((ev_type, payload)) = st.queue.pop_front() {
                        st.in_callback = true;
                        break Some((cb, ev_type, payload));
                    }
                }
                match inner.cv.wait(st) {
                    Ok(guard) => st = guard,
                    Err(_) => return,
                }
            }
        };

        if let Some((cb, ev_type, mut payload)) = next {
            let c_ev = axon_event_t {
                event_type: ev_type,
                payload: axon_bytes_t {
                    ptr: if payload.is_empty() {
                        ptr::null_mut()
                    } else {
                        payload.as_mut_ptr()
                    },
                    len: payload.len(),
                },
            };

            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                (cb.func)(&c_ev as *const axon_event_t, cb.user_data as *mut c_void);
            }));

            drop(payload);

            if let Ok(mut st) = inner.state.lock() {
                st.in_callback = false;
                inner.cv.notify_all();
            }
        }
    }
}

pub(crate) fn encode_node_event(ev: NodeEvent) -> (u32, Vec<u8>) {
    match ev {
        NodeEvent::RelayConnected => (AXON_EVENT_RELAY_CONNECTED, b"{}".to_vec()),
        NodeEvent::RelayDisconnected(reason) => (
            AXON_EVENT_RELAY_DISCONNECTED,
            serde_json::to_vec(&json!({ "reason": reason })).unwrap_or_else(|_| b"{}".to_vec()),
        ),
        NodeEvent::PeerAuthenticated(peer) => (
            AXON_EVENT_PEER_AUTHENTICATED,
            serde_json::to_vec(&json!({
                "user_id": peer.user_id.to_string(),
                "device_id": peer.device_id.to_string(),
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        NodeEvent::DeviceRevoked(device_id) => (
            AXON_EVENT_DEVICE_REVOKED,
            serde_json::to_vec(&json!({ "device_id": device_id.to_string() }))
                .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        NodeEvent::MailboxPending(count) => (
            AXON_EVENT_MAILBOX_PENDING,
            serde_json::to_vec(&json!({ "count": count })).unwrap_or_else(|_| b"{}".to_vec()),
        ),
        NodeEvent::PathSwitched { peer, path } => {
            let kind_str = match path.kind {
                PathKind::LanDirect => "LanDirect",
                PathKind::CloudRelay => "CloudRelay",
            };
            (
                AXON_EVENT_PATH_SWITCHED,
                serde_json::to_vec(&json!({
                    "peer_device_id": peer.to_string(),
                    "path_kind": kind_str,
                    "lan_addr": path.lan_addr.map(|a| a.to_string()),
                    "rtt_ms": path.lan_rtt_ms,
                }))
                .unwrap_or_else(|_| b"{}".to_vec()),
            )
        }
        NodeEvent::LanPeerDiscovered(peer) => (
            AXON_EVENT_LAN_PEER_DISCOVERED,
            serde_json::to_vec(&json!({
                "device_id": peer.device_id.to_string(),
                "uidh": peer.user_id_hash_hex,
                "addrs": peer.addrs.into_iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        NodeEvent::LanAuthRejected { peer, addr, reason } => (
            AXON_EVENT_LAN_AUTH_REJECTED,
            serde_json::to_vec(&json!({
                "peer_device_id": peer.to_string(),
                "addr": addr.to_string(),
                "reason": reason,
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
    }
}

pub(crate) fn encode_im_event(ev: ImEvent) -> (u32, Vec<u8>) {
    match ev {
        ImEvent::MessageReceived {
            from_device,
            via_offline,
            message,
        } => (
            AXON_EVENT_IM_MESSAGE,
            serde_json::to_vec(&json!({
                "msg_id": message.msg_id.to_string(),
                "conversation_kind": message.conversation_kind,
                "group_id": message.group_id.map(|g| g.to_string()),
                "sender_user_id": message.sender_user_id.to_string(),
                "from_device_id": from_device.to_string(),
                "via_offline": via_offline,
                "text": message.text,
                "sent_at_ms": message.sent_at_ms,
                "reply_to": message.reply_to.map(|m| m.to_string()),
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        ImEvent::ReceiptReceived {
            from_user,
            from_device,
            receipt,
        } => (
            AXON_EVENT_IM_RECEIPT,
            serde_json::to_vec(&json!({
                "from_user_id": from_user.to_string(),
                "from_device_id": from_device.to_string(),
                "msg_ids": receipt.msg_ids.into_iter().map(|m| m.to_string()).collect::<Vec<_>>(),
                "receipt_kind": receipt.receipt_kind,
                "timestamp_ms": receipt.timestamp_ms,
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        ImEvent::FriendRequestReceived {
            from_user,
            from_device,
            display_name,
            greeting,
            safety_code,
        } => (
            AXON_EVENT_IM_FRIEND_REQUEST,
            serde_json::to_vec(&json!({
                "from_user_id": from_user.to_string(),
                "from_device_id": from_device.to_string(),
                "display_name": display_name,
                "greeting": greeting,
                "safety_code": safety_code,
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        ImEvent::FriendAccepted {
            user_id,
            display_name,
            safety_code,
        } => (
            AXON_EVENT_IM_FRIEND_ACCEPTED,
            serde_json::to_vec(&json!({
                "user_id": user_id.to_string(),
                "display_name": display_name,
                "safety_code": safety_code,
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        ImEvent::FriendKeyChangeAlert { user_id } => (
            AXON_EVENT_IM_FRIEND_KEY_ALERT,
            serde_json::to_vec(&json!({ "user_id": user_id.to_string() }))
                .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        ImEvent::GroupUpdated { event } => (
            AXON_EVENT_IM_GROUP_UPDATED,
            serde_json::to_vec(&json!({
                "group_id": event.group_id.to_string(),
                "event_kind": event.event_kind,
                "epoch": event.epoch,
                "group_name": event.group_name,
                "actor_user_id": event.actor_user_id.to_string(),
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        ImEvent::DeliveryQueued {
            msg_id,
            device_count,
        } => (
            AXON_EVENT_IM_DELIVERY_QUEUED,
            serde_json::to_vec(&json!({
                "msg_id": msg_id.to_string(),
                "device_count": device_count,
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
    }
}

pub(crate) fn encode_terminal_event(session_id: SessionId, ev: TerminalEvent) -> (u32, Vec<u8>) {
    match ev {
        TerminalEvent::Output {
            stream_offset,
            data,
        } => (
            AXON_EVENT_TERM_OUTPUT,
            serde_json::to_vec(&json!({
                "session_id": session_id.to_string(),
                "stream_offset": stream_offset,
                "data_hex": HEXLOWER.encode(&data),
                "data_utf8_lossy": String::from_utf8_lossy(&data),
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        TerminalEvent::ModeChanged {
            mode,
            writer,
            your_access,
        } => (
            AXON_EVENT_TERM_MODE_CHANGED,
            serde_json::to_vec(&json!({
                "session_id": session_id.to_string(),
                "mode": mode.as_u8(),
                "writer_device_id": writer.map(|d| d.to_string()),
                "your_access": your_access.as_u8(),
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        TerminalEvent::HostError { code, message } => (
            AXON_EVENT_TERM_HOST_ERROR,
            serde_json::to_vec(&json!({
                "session_id": session_id.to_string(),
                "code": code,
                "message": message,
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
    }
}

pub(crate) fn encode_agent_event(ev: AgentClientEvent) -> (u32, Vec<u8>) {
    match ev {
        AgentClientEvent::StreamEvent(s) => (
            AXON_EVENT_AGENT_STREAM,
            serde_json::to_vec(&json!({
                "task_id": s.task_id.to_string(),
                "event_seq": s.event_seq,
                "kind": s.kind,
                "text": s.text,
                "tool_name": s.tool_name,
                "timestamp_ms": s.timestamp_ms,
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
        AgentClientEvent::PromptAsk(ask) => {
            let options: Vec<_> = ask
                .options
                .into_iter()
                .map(|o| {
                    json!({
                        "option_id": o.option_id,
                        "label": o.label,
                        "kind": o.kind,
                    })
                })
                .collect();
            (
                AXON_EVENT_AGENT_PROMPT_ASK,
                serde_json::to_vec(&json!({
                    "ask_id": ask.ask_id.to_string(),
                    "task_id": ask.task_id.to_string(),
                    "risk_level": ask.risk_level,
                    "title": ask.title,
                    "detail": ask.detail,
                    "options": options,
                    "timeout_sec": ask.timeout_sec,
                    "created_at_ms": ask.created_at_ms,
                }))
                .unwrap_or_else(|_| b"{}".to_vec()),
            )
        }
        AgentClientEvent::PromptClosed(closed) => (
            AXON_EVENT_AGENT_PROMPT_CLOSED,
            serde_json::to_vec(&json!({
                "ask_id": closed.ask_id.to_string(),
                "applied": closed.applied,
                "decided_by": closed.decided_by.map(|d| d.to_string()),
                "message": closed.message,
            }))
            .unwrap_or_else(|_| b"{}".to_vec()),
        ),
    }
}

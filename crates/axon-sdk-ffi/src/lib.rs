#![allow(clippy::missing_safety_doc)]

mod client;
mod config;
mod events;
mod logging;
mod types;

use std::ffi::{c_char, c_void};
use std::mem::size_of;
use std::ptr;
use std::slice;

pub use client::axon_client_t;
pub use types::{
    axon_bytes_t, axon_client_config_t, axon_error_t, axon_event_cb_t, axon_event_t, axon_log_cb_t,
    axon_status_t, AXON_ABI_VERSION, AXON_ERR_ABI_MISMATCH, AXON_ERR_AUTH_FAILED, AXON_ERR_CRYPTO,
    AXON_ERR_INTERNAL_PANIC, AXON_ERR_INVALID_ARG, AXON_ERR_INVALID_STATE, AXON_ERR_NOT_CONNECTED,
    AXON_ERR_NOT_FOUND, AXON_ERR_NULL_POINTER, AXON_ERR_PERMISSION_DENIED, AXON_ERR_PROTOCOL,
    AXON_ERR_QUOTA_EXCEEDED, AXON_ERR_STORAGE, AXON_ERR_TIMEOUT, AXON_EVENT_AGENT_PROMPT_ASK,
    AXON_EVENT_AGENT_PROMPT_CLOSED, AXON_EVENT_AGENT_STREAM, AXON_EVENT_DEVICE_REVOKED,
    AXON_EVENT_IM_DELIVERY_QUEUED, AXON_EVENT_IM_FRIEND_ACCEPTED, AXON_EVENT_IM_FRIEND_KEY_ALERT,
    AXON_EVENT_IM_FRIEND_REQUEST, AXON_EVENT_IM_GROUP_UPDATED, AXON_EVENT_IM_MESSAGE,
    AXON_EVENT_IM_RECEIPT, AXON_EVENT_LAN_AUTH_REJECTED, AXON_EVENT_LAN_PEER_DISCOVERED,
    AXON_EVENT_MAILBOX_PENDING, AXON_EVENT_NONE, AXON_EVENT_PATH_SWITCHED,
    AXON_EVENT_PEER_AUTHENTICATED, AXON_EVENT_RELAY_CONNECTED, AXON_EVENT_RELAY_DISCONNECTED,
    AXON_EVENT_TERM_HOST_ERROR, AXON_EVENT_TERM_MODE_CHANGED, AXON_EVENT_TERM_OUTPUT,
    AXON_LOG_DEBUG, AXON_LOG_ERROR, AXON_LOG_INFO, AXON_LOG_WARN, AXON_OK,
};

use client::{
    compute_safety_code_hex, identity_export_contact_card_json, identity_generate_user_json,
    identity_provision_device_json,
};
use logging::set_log_callback_inner;
use types::{
    alloc_bytes, alloc_c_string, free_bytes, free_c_string, guard_status, guard_void,
    read_optional_cstr, read_required_cstr, SdkError,
};

static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

unsafe fn client_ref<'a>(client: *mut axon_client_t) -> Result<&'a axon_client_t, SdkError> {
    if client.is_null() {
        return Err(SdkError::null_pointer("client"));
    }
    Ok(&*client)
}

#[no_mangle]
pub extern "C" fn axon_abi_version() -> u32 {
    AXON_ABI_VERSION
}

#[no_mangle]
pub extern "C" fn axon_version_string() -> *const c_char {
    VERSION_CSTR.as_ptr() as *const c_char
}

#[no_mangle]
pub unsafe extern "C" fn axon_bytes_free(buf: axon_bytes_t) {
    guard_void(|| {
        free_bytes(buf);
    });
}

#[no_mangle]
pub unsafe extern "C" fn axon_string_free(str_ptr: *mut c_char) {
    guard_void(|| {
        free_c_string(str_ptr);
    });
}

#[no_mangle]
pub unsafe extern "C" fn axon_error_free(err: *mut axon_error_t) {
    guard_void(|| {
        if !err.is_null() {
            free_c_string((*err).message);
            (*err).message = ptr::null_mut();
            (*err).code = AXON_OK;
        }
    });
}

#[no_mangle]
pub unsafe extern "C" fn axon_event_free(ev: *mut axon_event_t) {
    guard_void(|| {
        if !ev.is_null() {
            let payload = axon_bytes_t {
                ptr: (*ev).payload.ptr,
                len: (*ev).payload.len,
            };
            (*ev).event_type = AXON_EVENT_NONE;
            (*ev).payload.ptr = ptr::null_mut();
            (*ev).payload.len = 0;
            free_bytes(payload);
        }
    });
}

#[no_mangle]
pub unsafe extern "C" fn axon_set_log_callback(
    cb: axon_log_cb_t,
    user_data: *mut c_void,
) -> axon_status_t {
    guard_status(ptr::null_mut(), || {
        set_log_callback_inner(cb, user_data);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_identity_generate_user(
    out_user_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_user_json.is_null() {
            return Err(SdkError::null_pointer("out_user_json"));
        }
        *out_user_json = ptr::null_mut();
        let json = identity_generate_user_json()?;
        *out_user_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_identity_provision_device(
    user_secret_hex: *const c_char,
    role: u8,
    valid_secs: u64,
    cert_seq: u64,
    out_device_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_device_json.is_null() {
            return Err(SdkError::null_pointer("out_device_json"));
        }
        *out_device_json = ptr::null_mut();
        let secret = read_required_cstr(user_secret_hex, "user_secret_hex")?;
        let json = identity_provision_device_json(secret, role, valid_secs, cert_seq)?;
        *out_device_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_identity_export_contact_card(
    device_json: *const c_char,
    display_name: *const c_char,
    out_contact_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_contact_json.is_null() {
            return Err(SdkError::null_pointer("out_contact_json"));
        }
        *out_contact_json = ptr::null_mut();
        let dev = read_required_cstr(device_json, "device_json")?;
        let name = read_required_cstr(display_name, "display_name")?;
        let json = identity_export_contact_card_json(dev, name)?;
        *out_contact_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_compute_safety_code(
    local_user_pub_hex: *const c_char,
    peer_user_pub_hex: *const c_char,
    out_safety_code: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_safety_code.is_null() {
            return Err(SdkError::null_pointer("out_safety_code"));
        }
        *out_safety_code = ptr::null_mut();
        let local = read_required_cstr(local_user_pub_hex, "local_user_pub_hex")?;
        let peer = read_required_cstr(peer_user_pub_hex, "peer_user_pub_hex")?;
        let code = compute_safety_code_hex(local, peer)?;
        *out_safety_code = alloc_c_string(&code);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_create(
    cfg: *const axon_client_config_t,
    out_client: *mut *mut axon_client_t,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_client.is_null() {
            return Err(SdkError::null_pointer("out_client"));
        }
        *out_client = ptr::null_mut();
        if cfg.is_null() {
            return Err(SdkError::null_pointer("cfg"));
        }
        let cfg_ref = &*cfg;
        if cfg_ref.abi_version != AXON_ABI_VERSION {
            return Err(SdkError::abi_mismatch(format!(
                "abi_version mismatch: expected {}, got {}",
                AXON_ABI_VERSION, cfg_ref.abi_version
            )));
        }
        let expected_size = size_of::<axon_client_config_t>() as u32;
        if cfg_ref.struct_size != expected_size {
            return Err(SdkError::abi_mismatch(format!(
                "struct_size mismatch: expected {}, got {}",
                expected_size, cfg_ref.struct_size
            )));
        }
        let data_dir = read_optional_cstr(cfg_ref.data_dir, "data_dir")?;
        let config_json = read_required_cstr(cfg_ref.config_json, "config_json")?;

        let client = axon_client_t::create(data_dir, config_json)?;
        *out_client = Box::into_raw(Box::new(client));
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_start(
    client: *mut axon_client_t,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        c.start()
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_stop(
    client: *mut axon_client_t,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        c.stop()
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_destroy(client: *mut axon_client_t) {
    guard_void(|| {
        if !client.is_null() {
            let boxed = Box::from_raw(client);
            boxed.destroy();
        }
    });
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_wait_connected(
    client: *mut axon_client_t,
    timeout_ms: u32,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        c.wait_connected(timeout_ms)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_get_status_json(
    client: *mut axon_client_t,
    out_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_json.is_null() {
            return Err(SdkError::null_pointer("out_json"));
        }
        *out_json = ptr::null_mut();
        let c = client_ref(client)?;
        let json = c.get_status_json()?;
        *out_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_set_relay_only(
    client: *mut axon_client_t,
    relay_only: u8,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        c.set_relay_only(relay_only != 0)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_add_static_lan_peer(
    client: *mut axon_client_t,
    device_id: *const c_char,
    socket_addr: *const c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let dev = read_required_cstr(device_id, "device_id")?;
        let addr = read_required_cstr(socket_addr, "socket_addr")?;
        c.add_static_lan_peer(dev, addr)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_drain_mailbox(
    client: *mut axon_client_t,
    timeout_ms: u32,
    out_pulled_count: *mut u32,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let count = c.drain_mailbox(timeout_ms)?;
        if !out_pulled_count.is_null() {
            *out_pulled_count = count;
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_notify_network_changed(
    client: *mut axon_client_t,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        c.notify_network_changed()
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_set_heartbeat_interval(
    client: *mut axon_client_t,
    interval_secs: u32,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        c.set_heartbeat_interval(interval_secs)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_poll_event(
    client: *mut axon_client_t,
    timeout_ms: u32,
    out_event: *mut axon_event_t,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_event.is_null() {
            return Err(SdkError::null_pointer("out_event"));
        }
        (*out_event).event_type = AXON_EVENT_NONE;
        (*out_event).payload = axon_bytes_t {
            ptr: ptr::null_mut(),
            len: 0,
        };
        let c = client_ref(client)?;
        if let Some((ev_type, payload)) = c.poll_event(timeout_ms)? {
            (*out_event).event_type = ev_type;
            (*out_event).payload = alloc_bytes(payload);
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_client_set_event_callback(
    client: *mut axon_client_t,
    cb: axon_event_cb_t,
    user_data: *mut c_void,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        c.set_event_callback(cb, user_data)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_im_add_contact_json(
    client: *mut axon_client_t,
    contact_card_json: *const c_char,
    out_safety_code: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if !out_safety_code.is_null() {
            *out_safety_code = ptr::null_mut();
        }
        let c = client_ref(client)?;
        let card = read_required_cstr(contact_card_json, "contact_card_json")?;
        let code = c.im_add_contact_json(card)?;
        if !out_safety_code.is_null() {
            *out_safety_code = alloc_c_string(&code);
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_im_verify_friend(
    client: *mut axon_client_t,
    friend_user_id: *const c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let uid = read_required_cstr(friend_user_id, "friend_user_id")?;
        c.im_verify_friend(uid)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_im_send_text(
    client: *mut axon_client_t,
    target_id: *const c_char,
    utf8_text: *const c_char,
    out_msg_id: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if !out_msg_id.is_null() {
            *out_msg_id = ptr::null_mut();
        }
        let c = client_ref(client)?;
        let target = read_required_cstr(target_id, "target_id")?;
        let text = read_required_cstr(utf8_text, "utf8_text")?;
        let msg_id = c.im_send_text(target, text)?;
        if !out_msg_id.is_null() {
            *out_msg_id = alloc_c_string(&msg_id);
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_im_create_group(
    client: *mut axon_client_t,
    group_name: *const c_char,
    member_user_ids_json: *const c_char,
    out_group_id: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_group_id.is_null() {
            return Err(SdkError::null_pointer("out_group_id"));
        }
        *out_group_id = ptr::null_mut();
        let c = client_ref(client)?;
        let name = read_required_cstr(group_name, "group_name")?;
        let members = read_required_cstr(member_user_ids_json, "member_user_ids_json")?;
        let gid = c.im_create_group(name, members)?;
        *out_group_id = alloc_c_string(&gid);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_im_send_group_text(
    client: *mut axon_client_t,
    group_id: *const c_char,
    utf8_text: *const c_char,
    out_msg_id: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if !out_msg_id.is_null() {
            *out_msg_id = ptr::null_mut();
        }
        let c = client_ref(client)?;
        let gid = read_required_cstr(group_id, "group_id")?;
        let text = read_required_cstr(utf8_text, "utf8_text")?;
        let msg_id = c.im_send_group_text(gid, text)?;
        if !out_msg_id.is_null() {
            *out_msg_id = alloc_c_string(&msg_id);
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_im_list_friends_json(
    client: *mut axon_client_t,
    out_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_json.is_null() {
            return Err(SdkError::null_pointer("out_json"));
        }
        *out_json = ptr::null_mut();
        let c = client_ref(client)?;
        let json = c.im_list_friends_json()?;
        *out_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_im_list_messages_json(
    client: *mut axon_client_t,
    conversation_id: *const c_char,
    limit: u32,
    out_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_json.is_null() {
            return Err(SdkError::null_pointer("out_json"));
        }
        *out_json = ptr::null_mut();
        let c = client_ref(client)?;
        let conv = read_optional_cstr(conversation_id, "conversation_id")?;
        let json = c.im_list_messages_json(conv, limit)?;
        *out_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_term_list_json(
    client: *mut axon_client_t,
    host_device_id: *const c_char,
    out_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_json.is_null() {
            return Err(SdkError::null_pointer("out_json"));
        }
        *out_json = ptr::null_mut();
        let c = client_ref(client)?;
        let host = read_required_cstr(host_device_id, "host_device_id")?;
        let json = c.term_list_json(host)?;
        *out_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_term_create(
    client: *mut axon_client_t,
    host_device_id: *const c_char,
    create_req_json: *const c_char,
    out_session_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_session_json.is_null() {
            return Err(SdkError::null_pointer("out_session_json"));
        }
        *out_session_json = ptr::null_mut();
        let c = client_ref(client)?;
        let host = read_required_cstr(host_device_id, "host_device_id")?;
        let req = read_optional_cstr(create_req_json, "create_req_json")?;
        let json = c.term_create(host, req)?;
        *out_session_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_term_attach(
    client: *mut axon_client_t,
    host_device_id: *const c_char,
    session_id: *const c_char,
    mode: u8,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let host = read_required_cstr(host_device_id, "host_device_id")?;
        let sid = read_required_cstr(session_id, "session_id")?;
        c.term_attach(host, sid, mode)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_term_write(
    client: *mut axon_client_t,
    session_id: *const c_char,
    data: *const u8,
    len: usize,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let sid = read_required_cstr(session_id, "session_id")?;
        let bytes = if len == 0 {
            &[][..]
        } else if data.is_null() {
            return Err(SdkError::null_pointer("data"));
        } else {
            slice::from_raw_parts(data, len)
        };
        c.term_write(sid, bytes)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_term_resize(
    client: *mut axon_client_t,
    session_id: *const c_char,
    cols: u16,
    rows: u16,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let sid = read_required_cstr(session_id, "session_id")?;
        c.term_resize(sid, cols, rows)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_term_change_mode(
    client: *mut axon_client_t,
    session_id: *const c_char,
    action: u8,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let sid = read_required_cstr(session_id, "session_id")?;
        c.term_change_mode(sid, action)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_term_detach(
    client: *mut axon_client_t,
    session_id: *const c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let sid = read_required_cstr(session_id, "session_id")?;
        c.term_detach(sid)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_term_close(
    client: *mut axon_client_t,
    host_device_id: *const c_char,
    session_id: *const c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let host = read_required_cstr(host_device_id, "host_device_id")?;
        let sid = read_required_cstr(session_id, "session_id")?;
        c.term_close(host, sid)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_agent_list_json(
    client: *mut axon_client_t,
    host_device_id: *const c_char,
    out_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_json.is_null() {
            return Err(SdkError::null_pointer("out_json"));
        }
        *out_json = ptr::null_mut();
        let c = client_ref(client)?;
        let host = read_required_cstr(host_device_id, "host_device_id")?;
        let json = c.agent_list_json(host)?;
        *out_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_agent_submit_task(
    client: *mut axon_client_t,
    host_device_id: *const c_char,
    task_req_json: *const c_char,
    out_task_json: *mut *mut c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        if out_task_json.is_null() {
            return Err(SdkError::null_pointer("out_task_json"));
        }
        *out_task_json = ptr::null_mut();
        let c = client_ref(client)?;
        let host = read_required_cstr(host_device_id, "host_device_id")?;
        let req = read_required_cstr(task_req_json, "task_req_json")?;
        let json = c.agent_submit_task(host, req)?;
        *out_task_json = alloc_c_string(&json);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_agent_reply_prompt(
    client: *mut axon_client_t,
    host_device_id: *const c_char,
    ask_id: *const c_char,
    reply_json: *const c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let host = read_required_cstr(host_device_id, "host_device_id")?;
        let ask = read_required_cstr(ask_id, "ask_id")?;
        let reply = read_required_cstr(reply_json, "reply_json")?;
        c.agent_reply_prompt(host, ask, reply)
    })
}

#[no_mangle]
pub unsafe extern "C" fn axon_agent_cancel_task(
    client: *mut axon_client_t,
    host_device_id: *const c_char,
    task_id: *const c_char,
    out_err: *mut axon_error_t,
) -> axon_status_t {
    guard_status(out_err, || {
        let c = client_ref(client)?;
        let host = read_required_cstr(host_device_id, "host_device_id")?;
        let tid = read_required_cstr(task_id, "task_id")?;
        c.agent_cancel_task(host, tid)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn abi_version_and_version_string_valid() {
        assert_eq!(axon_abi_version(), AXON_ABI_VERSION);
        let ver = unsafe { CStr::from_ptr(axon_version_string()) }
            .to_str()
            .unwrap();
        assert!(!ver.is_empty());
    }

    #[test]
    fn null_pointers_and_abi_mismatch_safe() {
        unsafe {
            let mut err = axon_error_t {
                code: 0,
                message: ptr::null_mut(),
            };
            let mut client: *mut axon_client_t = ptr::null_mut();

            assert_eq!(
                axon_client_create(ptr::null(), &mut client, &mut err),
                AXON_ERR_NULL_POINTER
            );
            assert_eq!(err.code, AXON_ERR_NULL_POINTER);
            assert!(!err.message.is_null());
            axon_error_free(&mut err);
            assert!(err.message.is_null());
            axon_error_free(&mut err);
            axon_error_free(ptr::null_mut());

            let cfg_bad_ver = axon_client_config_t {
                abi_version: 999,
                struct_size: size_of::<axon_client_config_t>() as u32,
                data_dir: ptr::null(),
                config_json: ptr::null(),
            };
            assert_eq!(
                axon_client_create(&cfg_bad_ver, &mut client, &mut err),
                AXON_ERR_ABI_MISMATCH
            );
            axon_error_free(&mut err);

            let cfg_bad_size = axon_client_config_t {
                abi_version: AXON_ABI_VERSION,
                struct_size: 4,
                data_dir: ptr::null(),
                config_json: ptr::null(),
            };
            assert_eq!(
                axon_client_create(&cfg_bad_size, &mut client, &mut err),
                AXON_ERR_ABI_MISMATCH
            );
            axon_error_free(&mut err);

            assert_eq!(
                axon_client_start(ptr::null_mut(), &mut err),
                AXON_ERR_NULL_POINTER
            );
            axon_error_free(&mut err);

            assert_eq!(
                axon_client_stop(ptr::null_mut(), &mut err),
                AXON_ERR_NULL_POINTER
            );
            axon_error_free(&mut err);

            axon_client_destroy(ptr::null_mut());
            axon_string_free(ptr::null_mut());
            axon_bytes_free(axon_bytes_t {
                ptr: ptr::null_mut(),
                len: 0,
            });
            axon_event_free(ptr::null_mut());
        }
    }

    #[test]
    fn invalid_utf8_rejected_without_panic() {
        unsafe {
            let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
            let mut err = axon_error_t {
                code: 0,
                message: ptr::null_mut(),
            };
            let mut out: *mut c_char = ptr::null_mut();
            let status = axon_identity_export_contact_card(
                bad_utf8.as_ptr() as *const c_char,
                bad_utf8.as_ptr() as *const c_char,
                &mut out,
                &mut err,
            );
            assert_eq!(status, AXON_ERR_INVALID_ARG);
            assert!(out.is_null());
            axon_error_free(&mut err);
        }
    }

    #[test]
    fn panic_guard_intercepts_unwind() {
        unsafe {
            let mut err = axon_error_t {
                code: 0,
                message: ptr::null_mut(),
            };
            let code = guard_status(&mut err, || -> Result<(), SdkError> {
                panic!("synthetic ffi panic test");
            });
            assert_eq!(code, AXON_ERR_INTERNAL_PANIC);
            assert_eq!(err.code, AXON_ERR_INTERNAL_PANIC);
            let msg = CStr::from_ptr(err.message).to_str().unwrap();
            assert!(msg.contains("synthetic ffi panic test"));
            axon_error_free(&mut err);
        }
    }

    #[test]
    fn identity_helpers_and_log_callback_roundtrip() {
        static LOG_COUNT: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn test_log_cb(
            _level: u8,
            _target: *const c_char,
            _message: *const c_char,
            _user_data: *mut c_void,
        ) {
            LOG_COUNT.fetch_add(1, Ordering::Relaxed);
        }

        unsafe {
            assert_eq!(
                axon_set_log_callback(Some(test_log_cb), ptr::null_mut()),
                AXON_OK
            );

            let mut err = axon_error_t {
                code: 0,
                message: ptr::null_mut(),
            };
            let mut user_json: *mut c_char = ptr::null_mut();
            assert_eq!(
                axon_identity_generate_user(&mut user_json, &mut err),
                AXON_OK
            );
            let user_val: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(user_json).to_str().unwrap()).unwrap();
            let secret_c = CString::new(user_val["user_secret_hex"].as_str().unwrap()).unwrap();
            let pub_c = CString::new(user_val["user_pub_hex"].as_str().unwrap()).unwrap();
            axon_string_free(user_json);

            let mut dev_json: *mut c_char = ptr::null_mut();
            assert_eq!(
                axon_identity_provision_device(
                    secret_c.as_ptr(),
                    1,
                    86_400,
                    1,
                    &mut dev_json,
                    &mut err
                ),
                AXON_OK
            );
            let name_c = CString::new("Alice").unwrap();
            let mut card_json: *mut c_char = ptr::null_mut();
            assert_eq!(
                axon_identity_export_contact_card(
                    dev_json,
                    name_c.as_ptr(),
                    &mut card_json,
                    &mut err
                ),
                AXON_OK
            );
            let card_val: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(card_json).to_str().unwrap()).unwrap();
            assert_eq!(card_val["display_name"], "Alice");

            let mut sc: *mut c_char = ptr::null_mut();
            assert_eq!(
                axon_compute_safety_code(pub_c.as_ptr(), pub_c.as_ptr(), &mut sc, &mut err),
                AXON_OK
            );
            assert!(!CStr::from_ptr(sc).to_str().unwrap().is_empty());

            axon_string_free(sc);
            axon_string_free(card_json);
            axon_string_free(dev_json);
            assert_eq!(axon_set_log_callback(None, ptr::null_mut()), AXON_OK);
        }
    }
}

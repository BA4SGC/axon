#![allow(clippy::missing_safety_doc)]

use std::collections::VecDeque;
use std::ffi::{c_char, c_void, CStr, CString};
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::{Mutex, OnceLock};

use axon::{
    axon_abi_version, axon_agent_cancel_task, axon_agent_list_json, axon_agent_reply_prompt,
    axon_agent_submit_task, axon_bytes_t, axon_client_add_static_lan_peer, axon_client_config_t,
    axon_client_create, axon_client_destroy, axon_client_drain_mailbox,
    axon_client_get_status_json, axon_client_notify_network_changed, axon_client_poll_event,
    axon_client_set_heartbeat_interval, axon_client_set_relay_only, axon_client_start,
    axon_client_stop, axon_client_t, axon_client_wait_connected, axon_compute_safety_code,
    axon_error_free, axon_error_t, axon_event_free, axon_event_t,
    axon_identity_export_contact_card, axon_identity_generate_user, axon_identity_provision_device,
    axon_im_add_contact_json, axon_im_create_group, axon_im_list_friends_json,
    axon_im_list_messages_json, axon_im_send_group_text, axon_im_send_text, axon_im_verify_friend,
    axon_set_log_callback, axon_status_t, axon_string_free, axon_term_attach,
    axon_term_change_mode, axon_term_close, axon_term_create, axon_term_detach,
    axon_term_list_json, axon_term_resize, axon_term_write, axon_version_string, AXON_ABI_VERSION,
    AXON_EVENT_NONE, AXON_LOG_DEBUG, AXON_LOG_ERROR, AXON_LOG_INFO, AXON_LOG_WARN, AXON_OK,
};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jint, jlong, JNI_TRUE};
use jni::JNIEnv;

const LOG_RING_CAPACITY: usize = 256;

static RECENT_LOGS: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();

#[cfg(target_os = "android")]
#[link(name = "log")]
extern "C" {
    fn __android_log_write(
        prio: std::ffi::c_int,
        tag: *const c_char,
        text: *const c_char,
    ) -> std::ffi::c_int;
}

fn log_ring() -> &'static Mutex<VecDeque<String>> {
    RECENT_LOGS.get_or_init(|| Mutex::new(VecDeque::with_capacity(LOG_RING_CAPACITY)))
}

fn push_recent_log(line: String) {
    if let Ok(mut guard) = log_ring().lock() {
        if guard.len() >= LOG_RING_CAPACITY {
            guard.pop_front();
        }
        guard.push_back(line);
    }
}

fn snapshot_recent_logs_json() -> String {
    let lines: Vec<String> = log_ring()
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default();
    serde_json::to_string(&lines).unwrap_or_else(|_| "[]".to_string())
}

unsafe extern "C" fn android_log_bridge(
    level: u8,
    target: *const c_char,
    msg: *const c_char,
    _user_data: *mut c_void,
) {
    let level_label = match level {
        AXON_LOG_ERROR => "ERROR",
        AXON_LOG_WARN => "WARN",
        AXON_LOG_INFO => "INFO",
        AXON_LOG_DEBUG => "DEBUG",
        _ => "TRACE",
    };
    let target_str = if target.is_null() {
        "axon"
    } else {
        CStr::from_ptr(target).to_str().unwrap_or("axon")
    };
    let msg_str = if msg.is_null() {
        ""
    } else {
        CStr::from_ptr(msg).to_str().unwrap_or("")
    };
    let formatted = format!("[{level_label}] {target_str}: {msg_str}");
    push_recent_log(formatted.clone());

    #[cfg(target_os = "android")]
    {
        let prio: std::ffi::c_int = match level {
            AXON_LOG_ERROR => 6,
            AXON_LOG_WARN => 5,
            AXON_LOG_INFO => 4,
            AXON_LOG_DEBUG => 3,
            _ => 2,
        };
        if let Ok(c_line) = CString::new(formatted.replace('\0', " ")) {
            let tag = c"AxonNative";
            let _ = __android_log_write(prio, tag.as_ptr(), c_line.as_ptr());
        }
    }
}

fn empty_error() -> axon_error_t {
    axon_error_t {
        code: AXON_OK,
        message: ptr::null_mut(),
    }
}

unsafe fn check_status(status: axon_status_t, err: &mut axon_error_t) -> Result<(), String> {
    if status == AXON_OK {
        axon_error_free(err);
        return Ok(());
    }
    let detail = if !err.message.is_null() {
        CStr::from_ptr(err.message).to_string_lossy().into_owned()
    } else {
        format!("axon native error code {status}")
    };
    axon_error_free(err);
    Err(format!("[{status}] {detail}"))
}

unsafe fn take_owned_c_string(ptr: *mut c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let out = CStr::from_ptr(ptr).to_string_lossy().into_owned();
    axon_string_free(ptr);
    out
}

fn jstring_to_cstring(
    env: &mut JNIEnv<'_>,
    s: &JString<'_>,
    name: &str,
) -> Result<CString, String> {
    if s.is_null() {
        return Err(format!("null string argument: {name}"));
    }
    let rust_str: String = env
        .get_string(s)
        .map_err(|e| format!("failed to read JNI string '{name}': {e}"))?
        .into();
    CString::new(rust_str).map_err(|_| format!("string '{name}' contains interior NUL byte"))
}

fn jstring_opt_to_cstring(
    env: &mut JNIEnv<'_>,
    s: &JString<'_>,
    name: &str,
) -> Result<Option<CString>, String> {
    if s.is_null() {
        return Ok(None);
    }
    jstring_to_cstring(env, s, name).map(Some)
}

fn handle_to_ptr(handle: jlong) -> Result<*mut axon_client_t, String> {
    if handle == 0 {
        return Err("null axon client handle".to_string());
    }
    Ok(handle as usize as *mut axon_client_t)
}

fn throw_java_error(env: &mut JNIEnv<'_>, msg: &str) {
    if !env.exception_check().unwrap_or(false) {
        let _ = env.throw_new("java/lang/IllegalStateException", msg);
    }
}

fn run_unit<F>(env: &mut JNIEnv<'_>, f: F)
where
    F: FnOnce(&mut JNIEnv<'_>) -> Result<(), String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => throw_java_error(env, &msg),
        Err(_) => throw_java_error(env, "internal panic in axon JNI bridge"),
    }
}

fn run_string<'local, F>(env: &mut JNIEnv<'local>, f: F) -> JString<'local>
where
    F: FnOnce(&mut JNIEnv<'local>) -> Result<String, String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(val)) => match env.new_string(val) {
            Ok(s) => s,
            Err(e) => {
                throw_java_error(env, &format!("failed to allocate JNI string: {e}"));
                JString::default()
            }
        },
        Ok(Err(msg)) => {
            throw_java_error(env, &msg);
            JString::default()
        }
        Err(_) => {
            throw_java_error(env, "internal panic in axon JNI bridge");
            JString::default()
        }
    }
}

fn run_nullable_string<'local, F>(env: &mut JNIEnv<'local>, f: F) -> JString<'local>
where
    F: FnOnce(&mut JNIEnv<'local>) -> Result<Option<String>, String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(Some(val))) => match env.new_string(val) {
            Ok(s) => s,
            Err(e) => {
                throw_java_error(env, &format!("failed to allocate JNI string: {e}"));
                JString::default()
            }
        },
        Ok(Ok(None)) => JString::default(),
        Ok(Err(msg)) => {
            throw_java_error(env, &msg);
            JString::default()
        }
        Err(_) => {
            throw_java_error(env, "internal panic in axon JNI bridge");
            JString::default()
        }
    }
}

fn run_long<F>(env: &mut JNIEnv<'_>, f: F) -> jlong
where
    F: FnOnce(&mut JNIEnv<'_>) -> Result<jlong, String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(v)) => v,
        Ok(Err(msg)) => {
            throw_java_error(env, &msg);
            0
        }
        Err(_) => {
            throw_java_error(env, "internal panic in axon JNI bridge");
            0
        }
    }
}

fn run_int<F>(env: &mut JNIEnv<'_>, f: F) -> jint
where
    F: FnOnce(&mut JNIEnv<'_>) -> Result<jint, String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(v)) => v,
        Ok(Err(msg)) => {
            throw_java_error(env, &msg);
            0
        }
        Err(_) => {
            throw_java_error(env, "internal panic in axon JNI bridge");
            0
        }
    }
}

fn encode_event_envelope(event_type: u32, payload_bytes: &[u8]) -> Result<String, String> {
    let payload_val: serde_json::Value = if payload_bytes.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_slice(payload_bytes)
            .map_err(|e| format!("invalid event payload json: {e}"))?
    };
    serde_json::to_string(&serde_json::json!({
        "event_type": event_type,
        "payload": payload_val,
    }))
    .map_err(|e| format!("failed to serialize event envelope: {e}"))
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_abiVersion(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jint {
    axon_abi_version() as jint
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_versionString<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    run_string(&mut env, |_| unsafe {
        let ptr = axon_version_string();
        if ptr.is_null() {
            return Ok(String::new());
        }
        Ok(CStr::from_ptr(ptr).to_string_lossy().into_owned())
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_initAndroidLogging(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    run_unit(&mut env, |_| unsafe {
        let st = axon_set_log_callback(Some(android_log_bridge), ptr::null_mut());
        if st != AXON_OK {
            return Err(format!("axon_set_log_callback failed with code {st}"));
        }
        Ok(())
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_recentLogsJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    run_string(&mut env, |_| Ok(snapshot_recent_logs_json()))
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_generateUserJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    run_string(&mut env, |_| unsafe {
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_identity_generate_user(&mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_provisionDeviceJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    user_secret_hex: JString<'local>,
    role: jint,
    valid_secs: jlong,
    cert_seq: jlong,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let secret = jstring_to_cstring(env, &user_secret_hex, "userSecretHex")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_identity_provision_device(
            secret.as_ptr(),
            role as u8,
            valid_secs.max(0) as u64,
            cert_seq.max(0) as u64,
            &mut out_ptr,
            &mut err,
        );
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_exportContactCardJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    device_json: JString<'local>,
    display_name: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let dev = jstring_to_cstring(env, &device_json, "deviceJson")?;
        let name = jstring_to_cstring(env, &display_name, "displayName")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st =
            axon_identity_export_contact_card(dev.as_ptr(), name.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_computeSafetyCode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    local_user_pub_hex: JString<'local>,
    peer_user_pub_hex: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let local = jstring_to_cstring(env, &local_user_pub_hex, "localUserPubHex")?;
        let peer = jstring_to_cstring(env, &peer_user_pub_hex, "peerUserPubHex")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_compute_safety_code(local.as_ptr(), peer.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_createClient<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
    config_json: JString<'local>,
) -> jlong {
    run_long(&mut env, |env| unsafe {
        let data_opt = jstring_opt_to_cstring(env, &data_dir, "dataDir")?;
        let cfg_str = jstring_to_cstring(env, &config_json, "configJson")?;
        let cfg = axon_client_config_t {
            abi_version: AXON_ABI_VERSION,
            struct_size: size_of::<axon_client_config_t>() as u32,
            data_dir: data_opt.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            config_json: cfg_str.as_ptr(),
        };
        let mut client: *mut axon_client_t = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_client_create(&cfg, &mut client, &mut err);
        check_status(st, &mut err)?;
        Ok(client as usize as jlong)
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_startClient(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) {
    run_unit(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut err = empty_error();
        let st = axon_client_start(ptr, &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_stopClient(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) {
    run_unit(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut err = empty_error();
        let st = axon_client_stop(ptr, &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_destroyClient(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) {
    run_unit(&mut env, |_| unsafe {
        if handle != 0 {
            let ptr = handle as usize as *mut axon_client_t;
            axon_client_destroy(ptr);
        }
        Ok(())
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_waitConnected(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    timeout_ms: jint,
) {
    run_unit(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut err = empty_error();
        let st = axon_client_wait_connected(ptr, timeout_ms.max(0) as u32, &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_getStatusJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> JString<'local> {
    run_string(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_client_get_status_json(ptr, &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_setRelayOnly(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    relay_only: jboolean,
) {
    run_unit(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut err = empty_error();
        let flag = if relay_only == JNI_TRUE { 1 } else { 0 };
        let st = axon_client_set_relay_only(ptr, flag, &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_addStaticLanPeer<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    device_id: JString<'local>,
    socket_addr: JString<'local>,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let dev = jstring_to_cstring(env, &device_id, "deviceId")?;
        let addr = jstring_to_cstring(env, &socket_addr, "socketAddr")?;
        let mut err = empty_error();
        let st = axon_client_add_static_lan_peer(ptr, dev.as_ptr(), addr.as_ptr(), &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_drainMailbox(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    timeout_ms: jint,
) -> jint {
    run_int(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut pulled: u32 = 0;
        let mut err = empty_error();
        let st = axon_client_drain_mailbox(ptr, timeout_ms.max(0) as u32, &mut pulled, &mut err);
        check_status(st, &mut err)?;
        Ok(pulled as jint)
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_notifyNetworkChanged(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) {
    run_unit(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut err = empty_error();
        let st = axon_client_notify_network_changed(ptr, &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_setHeartbeatInterval(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    interval_secs: jint,
) {
    run_unit(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut err = empty_error();
        let st = axon_client_set_heartbeat_interval(ptr, interval_secs.max(0) as u32, &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_pollEventJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    timeout_ms: jint,
) -> JString<'local> {
    run_nullable_string(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut ev = axon_event_t {
            event_type: AXON_EVENT_NONE,
            payload: axon_bytes_t {
                ptr: ptr::null_mut(),
                len: 0,
            },
        };
        let mut err = empty_error();
        let st = axon_client_poll_event(ptr, timeout_ms.max(0) as u32, &mut ev, &mut err);
        if st != AXON_OK {
            axon_event_free(&mut ev);
            check_status(st, &mut err)?;
        }
        axon_error_free(&mut err);
        if ev.event_type == AXON_EVENT_NONE {
            axon_event_free(&mut ev);
            return Ok(None);
        }
        let bytes = if !ev.payload.ptr.is_null() && ev.payload.len > 0 {
            slice::from_raw_parts(ev.payload.ptr, ev.payload.len)
        } else {
            &[]
        };
        let encoded = encode_event_envelope(ev.event_type, bytes);
        axon_event_free(&mut ev);
        encoded.map(Some)
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_imAddContactJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    contact_card_json: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let card = jstring_to_cstring(env, &contact_card_json, "contactCardJson")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_im_add_contact_json(ptr, card.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_imVerifyFriend<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    friend_user_id: JString<'local>,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let uid = jstring_to_cstring(env, &friend_user_id, "friendUserId")?;
        let mut err = empty_error();
        let st = axon_im_verify_friend(ptr, uid.as_ptr(), &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_imSendText<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    target_id: JString<'local>,
    utf8_text: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let target = jstring_to_cstring(env, &target_id, "targetId")?;
        let text = jstring_to_cstring(env, &utf8_text, "utf8Text")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_im_send_text(ptr, target.as_ptr(), text.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_imCreateGroup<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    group_name: JString<'local>,
    member_user_ids_json: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let name = jstring_to_cstring(env, &group_name, "groupName")?;
        let members = jstring_to_cstring(env, &member_user_ids_json, "memberUserIdsJson")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_im_create_group(ptr, name.as_ptr(), members.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_imSendGroupText<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    group_id: JString<'local>,
    utf8_text: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let gid = jstring_to_cstring(env, &group_id, "groupId")?;
        let text = jstring_to_cstring(env, &utf8_text, "utf8Text")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_im_send_group_text(ptr, gid.as_ptr(), text.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_imListFriendsJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> JString<'local> {
    run_string(&mut env, |_| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_im_list_friends_json(ptr, &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_imListMessagesJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    conversation_id: JString<'local>,
    limit: jint,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let cid = jstring_to_cstring(env, &conversation_id, "conversationId")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_im_list_messages_json(
            ptr,
            cid.as_ptr(),
            limit.max(1) as u32,
            &mut out_ptr,
            &mut err,
        );
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_termListJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    host_device_id: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let host = jstring_to_cstring(env, &host_device_id, "hostDeviceId")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_term_list_json(ptr, host.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_termCreate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    host_device_id: JString<'local>,
    create_req_json: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let host = jstring_to_cstring(env, &host_device_id, "hostDeviceId")?;
        let req = jstring_to_cstring(env, &create_req_json, "createReqJson")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_term_create(ptr, host.as_ptr(), req.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_termAttach<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    host_device_id: JString<'local>,
    session_id: JString<'local>,
    mode: jint,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let host = jstring_to_cstring(env, &host_device_id, "hostDeviceId")?;
        let sid = jstring_to_cstring(env, &session_id, "sessionId")?;
        let mut err = empty_error();
        let st = axon_term_attach(ptr, host.as_ptr(), sid.as_ptr(), mode as u8, &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_termWrite<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    session_id: JString<'local>,
    data: JByteArray<'local>,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let sid = jstring_to_cstring(env, &session_id, "sessionId")?;
        let bytes = env
            .convert_byte_array(&data)
            .map_err(|e| format!("failed to read JNI byte array: {e}"))?;
        let mut err = empty_error();
        let st = axon_term_write(ptr, sid.as_ptr(), bytes.as_ptr(), bytes.len(), &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_termResize<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    session_id: JString<'local>,
    cols: jint,
    rows: jint,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let sid = jstring_to_cstring(env, &session_id, "sessionId")?;
        let mut err = empty_error();
        let st = axon_term_resize(
            ptr,
            sid.as_ptr(),
            cols.clamp(1, 500) as u16,
            rows.clamp(1, 200) as u16,
            &mut err,
        );
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_termChangeMode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    session_id: JString<'local>,
    action: jint,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let sid = jstring_to_cstring(env, &session_id, "sessionId")?;
        let mut err = empty_error();
        let st = axon_term_change_mode(ptr, sid.as_ptr(), action as u8, &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_termDetach<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    session_id: JString<'local>,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let sid = jstring_to_cstring(env, &session_id, "sessionId")?;
        let mut err = empty_error();
        let st = axon_term_detach(ptr, sid.as_ptr(), &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_termClose<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    host_device_id: JString<'local>,
    session_id: JString<'local>,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let host = jstring_to_cstring(env, &host_device_id, "hostDeviceId")?;
        let sid = jstring_to_cstring(env, &session_id, "sessionId")?;
        let mut err = empty_error();
        let st = axon_term_close(ptr, host.as_ptr(), sid.as_ptr(), &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_agentListJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    host_device_id: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let host = jstring_to_cstring(env, &host_device_id, "hostDeviceId")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_agent_list_json(ptr, host.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_agentSubmitTask<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    host_device_id: JString<'local>,
    task_req_json: JString<'local>,
) -> JString<'local> {
    run_string(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let host = jstring_to_cstring(env, &host_device_id, "hostDeviceId")?;
        let req = jstring_to_cstring(env, &task_req_json, "taskReqJson")?;
        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut err = empty_error();
        let st = axon_agent_submit_task(ptr, host.as_ptr(), req.as_ptr(), &mut out_ptr, &mut err);
        check_status(st, &mut err)?;
        Ok(take_owned_c_string(out_ptr))
    })
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_agentReplyPrompt<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    host_device_id: JString<'local>,
    ask_id: JString<'local>,
    reply_json: JString<'local>,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let host = jstring_to_cstring(env, &host_device_id, "hostDeviceId")?;
        let aid = jstring_to_cstring(env, &ask_id, "askId")?;
        let reply = jstring_to_cstring(env, &reply_json, "replyJson")?;
        let mut err = empty_error();
        let st =
            axon_agent_reply_prompt(ptr, host.as_ptr(), aid.as_ptr(), reply.as_ptr(), &mut err);
        check_status(st, &mut err)
    });
}

#[no_mangle]
pub extern "system" fn Java_io_axon_app_nativebridge_AxonNative_agentCancelTask<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    host_device_id: JString<'local>,
    task_id: JString<'local>,
) {
    run_unit(&mut env, |env| unsafe {
        let ptr = handle_to_ptr(handle)?;
        let host = jstring_to_cstring(env, &host_device_id, "hostDeviceId")?;
        let tid = jstring_to_cstring(env, &task_id, "taskId")?;
        let mut err = empty_error();
        let st = axon_agent_cancel_task(ptr, host.as_ptr(), tid.as_ptr(), &mut err);
        check_status(st, &mut err)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_envelope_wraps_type_and_payload_json() {
        let env = encode_event_envelope(10, br#"{"message":"hi"}"#).unwrap();
        let val: serde_json::Value = serde_json::from_str(&env).unwrap();
        assert_eq!(val["event_type"], 10);
        assert_eq!(val["payload"]["message"], "hi");
    }

    #[test]
    fn log_ring_buffer_caps_and_serializes() {
        for i in 0..300 {
            push_recent_log(format!("[INFO] test: line-{i}"));
        }
        let raw = snapshot_recent_logs_json();
        let list: Vec<String> = serde_json::from_str(&raw).unwrap();
        assert_eq!(list.len(), LOG_RING_CAPACITY);
        assert!(list.last().unwrap().contains("line-299"));
    }

    #[test]
    fn zero_handle_rejected_cleanly() {
        assert!(handle_to_ptr(0).is_err());
    }
}

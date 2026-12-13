use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use axon_core::CoreError;
use axon_svc_im::ImError;
use axon_svc_remote::RemoteError;
use axon_wire::inner_err;

#[allow(non_camel_case_types)]
pub type axon_status_t = i32;

pub const AXON_ABI_VERSION: u32 = 1;

pub const AXON_OK: axon_status_t = 0;
pub const AXON_ERR_INVALID_ARG: axon_status_t = 1;
pub const AXON_ERR_NULL_POINTER: axon_status_t = 2;
pub const AXON_ERR_ABI_MISMATCH: axon_status_t = 3;
pub const AXON_ERR_INVALID_STATE: axon_status_t = 4;
pub const AXON_ERR_NOT_CONNECTED: axon_status_t = 10;
pub const AXON_ERR_AUTH_FAILED: axon_status_t = 11;
pub const AXON_ERR_PERMISSION_DENIED: axon_status_t = 12;
pub const AXON_ERR_QUOTA_EXCEEDED: axon_status_t = 13;
pub const AXON_ERR_TIMEOUT: axon_status_t = 14;
pub const AXON_ERR_NOT_FOUND: axon_status_t = 15;
pub const AXON_ERR_PROTOCOL: axon_status_t = 20;
pub const AXON_ERR_CRYPTO: axon_status_t = 21;
pub const AXON_ERR_STORAGE: axon_status_t = 22;
pub const AXON_ERR_INTERNAL_PANIC: axon_status_t = 99;

pub const AXON_LOG_ERROR: u8 = 1;
pub const AXON_LOG_WARN: u8 = 2;
pub const AXON_LOG_INFO: u8 = 3;
pub const AXON_LOG_DEBUG: u8 = 4;

pub const AXON_EVENT_NONE: u32 = 0;
pub const AXON_EVENT_RELAY_CONNECTED: u32 = 1;
pub const AXON_EVENT_RELAY_DISCONNECTED: u32 = 2;
pub const AXON_EVENT_PEER_AUTHENTICATED: u32 = 3;
pub const AXON_EVENT_DEVICE_REVOKED: u32 = 4;
pub const AXON_EVENT_MAILBOX_PENDING: u32 = 5;
pub const AXON_EVENT_PATH_SWITCHED: u32 = 6;
pub const AXON_EVENT_LAN_PEER_DISCOVERED: u32 = 7;
pub const AXON_EVENT_LAN_AUTH_REJECTED: u32 = 8;

pub const AXON_EVENT_IM_MESSAGE: u32 = 100;
pub const AXON_EVENT_IM_RECEIPT: u32 = 101;
pub const AXON_EVENT_IM_FRIEND_REQUEST: u32 = 102;
pub const AXON_EVENT_IM_FRIEND_ACCEPTED: u32 = 103;
pub const AXON_EVENT_IM_FRIEND_KEY_ALERT: u32 = 104;
pub const AXON_EVENT_IM_GROUP_UPDATED: u32 = 105;
pub const AXON_EVENT_IM_DELIVERY_QUEUED: u32 = 106;

pub const AXON_EVENT_TERM_OUTPUT: u32 = 200;
pub const AXON_EVENT_TERM_MODE_CHANGED: u32 = 201;
pub const AXON_EVENT_TERM_HOST_ERROR: u32 = 202;

pub const AXON_EVENT_AGENT_STREAM: u32 = 300;
pub const AXON_EVENT_AGENT_PROMPT_ASK: u32 = 301;
pub const AXON_EVENT_AGENT_PROMPT_CLOSED: u32 = 302;

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct axon_bytes_t {
    pub ptr: *mut u8,
    pub len: usize,
}

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct axon_error_t {
    pub code: axon_status_t,
    pub message: *mut c_char,
}

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct axon_client_config_t {
    pub abi_version: u32,
    pub struct_size: u32,
    pub data_dir: *const c_char,
    pub config_json: *const c_char,
}

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct axon_event_t {
    pub event_type: u32,
    pub payload: axon_bytes_t,
}

#[allow(non_camel_case_types)]
pub type axon_log_cb_t = Option<
    unsafe extern "C" fn(
        level: u8,
        target: *const c_char,
        message: *const c_char,
        user_data: *mut c_void,
    ),
>;

#[allow(non_camel_case_types)]
pub type axon_event_cb_t =
    Option<unsafe extern "C" fn(ev: *const axon_event_t, user_data: *mut c_void)>;

#[derive(Debug, Clone)]
pub(crate) struct SdkError {
    pub code: axon_status_t,
    pub message: String,
}

impl SdkError {
    pub fn new(code: axon_status_t, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn null_pointer(name: &str) -> Self {
        Self::new(
            AXON_ERR_NULL_POINTER,
            format!("required pointer argument '{name}' is NULL"),
        )
    }

    pub fn invalid_arg(msg: impl Into<String>) -> Self {
        Self::new(AXON_ERR_INVALID_ARG, msg)
    }

    pub fn abi_mismatch(msg: impl Into<String>) -> Self {
        Self::new(AXON_ERR_ABI_MISMATCH, msg)
    }

    pub fn invalid_state(msg: impl Into<String>) -> Self {
        Self::new(AXON_ERR_INVALID_STATE, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(AXON_ERR_NOT_FOUND, msg)
    }
}

impl From<CoreError> for SdkError {
    fn from(err: CoreError) -> Self {
        let code = match &err {
            CoreError::Wire(_) => AXON_ERR_PROTOCOL,
            CoreError::Crypto(_) => AXON_ERR_CRYPTO,
            CoreError::Transport(_) => AXON_ERR_NOT_CONNECTED,
            CoreError::Acl(_) => AXON_ERR_PERMISSION_DENIED,
            CoreError::InvalidCertificate(_)
            | CoreError::DeviceRevoked(_)
            | CoreError::HandshakeFailed { .. } => AXON_ERR_AUTH_FAILED,
            CoreError::HandshakeTimeout(_) => AXON_ERR_TIMEOUT,
            CoreError::Io(_) | CoreError::Storage(_) => AXON_ERR_STORAGE,
            CoreError::UnknownPeer(_) => AXON_ERR_NOT_FOUND,
            CoreError::Serde(_) => AXON_ERR_INVALID_ARG,
            CoreError::Shutdown => AXON_ERR_NOT_CONNECTED,
        };
        Self::new(code, err.to_string())
    }
}

impl From<ImError> for SdkError {
    fn from(err: ImError) -> Self {
        match err {
            ImError::Core(c) => c.into(),
            ImError::Wire(w) => Self::new(AXON_ERR_PROTOCOL, w.to_string()),
            ImError::Crypto(c) => Self::new(AXON_ERR_CRYPTO, c.to_string()),
            ImError::FriendKeyChanged(_) => Self::new(AXON_ERR_AUTH_FAILED, err.to_string()),
            ImError::NotAFriend(_)
            | ImError::NoPeerDevices(_)
            | ImError::GroupNotFound(_)
            | ImError::NotGroupMember(_) => Self::new(AXON_ERR_NOT_FOUND, err.to_string()),
            ImError::GroupTooLarge => Self::new(AXON_ERR_QUOTA_EXCEEDED, err.to_string()),
            ImError::Serde(s) => Self::new(AXON_ERR_INVALID_ARG, s),
        }
    }
}

impl From<RemoteError> for SdkError {
    fn from(err: RemoteError) -> Self {
        match err {
            RemoteError::Core(c) => c.into(),
            RemoteError::Wire(w) => Self::new(AXON_ERR_PROTOCOL, w.to_string()),
            RemoteError::RemoteRejected { code, message } => {
                let status = match code {
                    inner_err::ERR_PERMISSION_DENIED
                    | inner_err::ERR_READ_ONLY_MODE
                    | inner_err::ERR_WORKSPACE_DENIED => AXON_ERR_PERMISSION_DENIED,
                    inner_err::ERR_SESSION_NOT_FOUND
                    | inner_err::ERR_AGENT_NOT_FOUND
                    | inner_err::ERR_TASK_NOT_FOUND
                    | inner_err::ERR_PROMPT_NOT_FOUND => AXON_ERR_NOT_FOUND,
                    inner_err::ERR_SESSION_EXISTS | inner_err::ERR_WRITE_LOCK_HELD => {
                        AXON_ERR_INVALID_STATE
                    }
                    inner_err::ERR_PROMPT_EXPIRED => AXON_ERR_TIMEOUT,
                    inner_err::ERR_INVALID_REQUEST => AXON_ERR_INVALID_ARG,
                    _ => AXON_ERR_PROTOCOL,
                };
                Self::new(status, format!("remote rejected (code={code}): {message}"))
            }
            RemoteError::Backend(msg) => Self::new(AXON_ERR_INVALID_STATE, msg),
            RemoteError::ReadOnlyLocalGuard => {
                Self::new(AXON_ERR_PERMISSION_DENIED, err.to_string())
            }
            RemoteError::Timeout => Self::new(AXON_ERR_TIMEOUT, err.to_string()),
            RemoteError::Closed => Self::new(AXON_ERR_NOT_CONNECTED, err.to_string()),
        }
    }
}

pub(crate) fn alloc_c_string(s: &str) -> *mut c_char {
    let sanitized = if s.as_bytes().contains(&0) {
        s.replace('\0', " ")
    } else {
        s.to_string()
    };
    match CString::new(sanitized) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new("invalid utf-8 string")
            .expect("static cstring")
            .into_raw(),
    }
}

pub(crate) unsafe fn free_c_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

pub(crate) fn alloc_bytes(data: Vec<u8>) -> axon_bytes_t {
    if data.is_empty() {
        return axon_bytes_t {
            ptr: ptr::null_mut(),
            len: 0,
        };
    }
    let boxed: Box<[u8]> = data.into_boxed_slice();
    let len = boxed.len();
    let raw = Box::into_raw(boxed) as *mut u8;
    axon_bytes_t { ptr: raw, len }
}

pub(crate) unsafe fn free_bytes(buf: axon_bytes_t) {
    if !buf.ptr.is_null() && buf.len > 0 {
        let slice_ptr = ptr::slice_from_raw_parts_mut(buf.ptr, buf.len);
        drop(Box::from_raw(slice_ptr));
    }
}

pub(crate) unsafe fn clear_error(out_err: *mut axon_error_t) {
    if !out_err.is_null() {
        (*out_err).code = AXON_OK;
        (*out_err).message = ptr::null_mut();
    }
}

pub(crate) unsafe fn write_error(out_err: *mut axon_error_t, code: axon_status_t, message: &str) {
    if !out_err.is_null() {
        (*out_err).code = code;
        (*out_err).message = alloc_c_string(message);
    }
}

pub(crate) unsafe fn read_required_cstr<'a>(
    ptr: *const c_char,
    name: &str,
) -> Result<&'a str, SdkError> {
    if ptr.is_null() {
        return Err(SdkError::null_pointer(name));
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| SdkError::invalid_arg(format!("argument '{name}' is not valid UTF-8")))
}

pub(crate) unsafe fn read_optional_cstr<'a>(
    ptr: *const c_char,
    name: &str,
) -> Result<Option<&'a str>, SdkError> {
    if ptr.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(Some)
        .map_err(|_| SdkError::invalid_arg(format!("argument '{name}' is not valid UTF-8")))
}

pub(crate) unsafe fn guard_status<F>(out_err: *mut axon_error_t, f: F) -> axon_status_t
where
    F: FnOnce() -> Result<(), SdkError>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => {
            clear_error(out_err);
            AXON_OK
        }
        Ok(Err(err)) => {
            write_error(out_err, err.code, &err.message);
            err.code
        }
        Err(panic_payload) => {
            let summary = if let Some(s) = panic_payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unexpected internal panic".to_string()
            };
            tracing::error!(panic = %summary, "panic intercepted at FFI boundary");
            write_error(
                out_err,
                AXON_ERR_INTERNAL_PANIC,
                &format!("internal panic: {summary}"),
            );
            AXON_ERR_INTERNAL_PANIC
        }
    }
}

pub(crate) fn guard_void<F>(f: F)
where
    F: FnOnce(),
{
    if let Err(panic_payload) = catch_unwind(AssertUnwindSafe(f)) {
        let summary = if let Some(s) = panic_payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = panic_payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "unexpected internal panic".to_string()
        };
        tracing::error!(panic = %summary, "panic intercepted in void FFI boundary");
    }
}

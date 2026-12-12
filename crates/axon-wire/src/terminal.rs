use minicbor::{Decode, Encode};

use crate::{DeviceId, SessionId, WireError};

/// `RemoteTerminal (0x03)` message type IDs (`docs/05-protocol-spec.md` §3.2).
pub mod term_msg {
    pub const TERM_LIST: u16 = 0x0201;
    pub const TERM_CREATE: u16 = 0x0202;
    pub const TERM_ATTACH: u16 = 0x0203;
    pub const TERM_DETACH: u16 = 0x0204;
    pub const TERM_DATA: u16 = 0x0205;
    pub const TERM_RESIZE: u16 = 0x0206;
    pub const TERM_MODE_CHANGE: u16 = 0x0207;
    pub const TERM_CLOSE: u16 = 0x0208;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TermBackendKind {
    Tmux = 1,
    NativePty = 2,
}

impl TermBackendKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Tmux),
            2 => Ok(Self::NativePty),
            other => Err(WireError::InvalidEnumValue {
                field: "TermBackendKind",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TermMode {
    Idle = 0,
    HumanControl = 1,
    AgentActive = 2,
}

impl TermMode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::Idle),
            1 => Ok(Self::HumanControl),
            2 => Ok(Self::AgentActive),
            other => Err(WireError::InvalidEnumValue {
                field: "TermMode",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AttachMode {
    ReadOnly = 0,
    Control = 1,
}

impl AttachMode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::ReadOnly),
            1 => Ok(Self::Control),
            other => Err(WireError::InvalidEnumValue {
                field: "AttachMode",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ModeChangeAction {
    ReleaseToReadOnly = 0,
    RequestControl = 1,
    ForceTakeover = 2,
}

impl ModeChangeAction {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::ReleaseToReadOnly),
            1 => Ok(Self::RequestControl),
            2 => Ok(Self::ForceTakeover),
            other => Err(WireError::InvalidEnumValue {
                field: "ModeChangeAction",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermSessionInfo {
    #[n(0)]
    pub session_id: SessionId,
    #[n(1)]
    pub name: String,
    #[n(2)]
    pub backend: u8,
    #[n(3)]
    pub cols: u16,
    #[n(4)]
    pub rows: u16,
    #[n(5)]
    pub mode: u8,
    #[n(6)]
    pub writer_device_id: Option<DeviceId>,
    #[n(7)]
    pub attached_count: u32,
    #[n(8)]
    pub current_offset: u64,
    #[n(9)]
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
#[cbor(map)]
pub struct TermListReq {}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermListResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub sessions: Vec<TermSessionInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermCreateReq {
    #[n(0)]
    pub name: Option<String>,
    #[n(1)]
    pub cols: u16,
    #[n(2)]
    pub rows: u16,
    #[n(3)]
    pub cwd: Option<String>,
    #[n(4)]
    pub shell: Option<String>,
    #[n(5)]
    pub attach_mode: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermCreateResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub session: TermSessionInfo,
    #[n(2)]
    pub granted_mode: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermAttachReq {
    #[n(0)]
    pub session_id: SessionId,
    #[n(1)]
    pub requested_mode: u8,
    #[n(2)]
    pub last_offset: Option<u64>,
    #[n(3)]
    pub cols: Option<u16>,
    #[n(4)]
    pub rows: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermAttachResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub session: TermSessionInfo,
    #[n(2)]
    pub granted_mode: u8,
    #[n(3)]
    pub replay_start_offset: u64,
    #[n(4)]
    pub skipped_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermDetachReq {
    #[n(0)]
    pub session_id: SessionId,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermDetachResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub session_id: SessionId,
}

/// Raw binary `TERM_DATA` (`0x0205`) payload (NOT CBOR):
/// `session_id(16B) | stream_offset(8B BE) | data(...)`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermData {
    pub session_id: SessionId,
    pub stream_offset: u64,
    pub data: Vec<u8>,
}

impl TermData {
    pub const HEADER_LEN: usize = 24;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.data.len());
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(&self.stream_offset.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(WireError::Truncated {
                expected: Self::HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&bytes[0..16]);
        let stream_offset = u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        Ok(Self {
            session_id: SessionId::from_bytes(sid),
            stream_offset,
            data: bytes[Self::HEADER_LEN..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermResize {
    #[n(0)]
    pub session_id: SessionId,
    #[n(1)]
    pub cols: u16,
    #[n(2)]
    pub rows: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermModeChangeReq {
    #[n(0)]
    pub session_id: SessionId,
    #[n(1)]
    pub action: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermModeChangeNotify {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub session_id: SessionId,
    #[n(2)]
    pub mode: u8,
    #[n(3)]
    pub writer_device_id: Option<DeviceId>,
    #[n(4)]
    pub your_access: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermCloseReq {
    #[n(0)]
    pub session_id: SessionId,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TermCloseResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub session_id: SessionId,
    #[n(2)]
    pub closed: bool,
}

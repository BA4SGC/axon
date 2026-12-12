use minicbor::{Decode, Encode};

use crate::cbor::vec_bytes16;
use crate::WireError;

/// Fixed 12-byte header of `InnerPacket` (`docs/05-protocol-spec.md` §3).
pub const INNER_HEADER_LEN: usize = 12;

/// Service namespace inside end-to-end encrypted `InnerPacket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceId {
    CoreControl,
    Im,
    RemoteTerminal,
    RemoteAgent,
    CustomExtension(u8),
}

impl ServiceId {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CoreControl => 0x01,
            Self::Im => 0x02,
            Self::RemoteTerminal => 0x03,
            Self::RemoteAgent => 0x04,
            Self::CustomExtension(v) => v,
        }
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0x01 => Ok(Self::CoreControl),
            0x02 => Ok(Self::Im),
            0x03 => Ok(Self::RemoteTerminal),
            0x04 => Ok(Self::RemoteAgent),
            0xF0..=0xFE => Ok(Self::CustomExtension(v)),
            other => Err(WireError::UnknownServiceId(other)),
        }
    }
}

/// Bitflags for `InnerPacket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InnerFlags(u8);

impl InnerFlags {
    pub const EMPTY: Self = Self(0);
    pub const IS_RESPONSE: Self = Self(0x01);
    pub const IS_ERROR: Self = Self(0x02);
    const ALLOWED_MASK: u8 = 0x03;

    pub const fn empty() -> Self {
        Self::EMPTY
    }

    pub fn from_bits(bits: u8) -> Result<Self, WireError> {
        if bits & !Self::ALLOWED_MASK != 0 {
            return Err(WireError::InvalidFlags(bits));
        }
        Ok(Self(bits))
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Decrypted end-to-end inner packet (`docs/05-protocol-spec.md` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerPacket {
    pub service_id: ServiceId,
    pub msg_type: u16,
    pub flags: InnerFlags,
    pub seq: u64,
    pub body: Vec<u8>,
}

impl InnerPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INNER_HEADER_LEN + self.body.len());
        out.push(self.service_id.as_u8());
        out.extend_from_slice(&self.msg_type.to_be_bytes());
        out.push(self.flags.bits());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < INNER_HEADER_LEN {
            return Err(WireError::Truncated {
                expected: INNER_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let service_id = ServiceId::try_from_u8(bytes[0])?;
        let msg_type = u16::from_be_bytes([bytes[1], bytes[2]]);
        let flags = InnerFlags::from_bits(bytes[3])?;
        let seq = u64::from_be_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        let body = bytes[INNER_HEADER_LEN..].to_vec();
        Ok(Self {
            service_id,
            msg_type,
            flags,
            seq,
            body,
        })
    }
}

/// Standard inner error codes (`docs/05-protocol-spec.md` Appendix A.5).
pub mod inner_err {
    pub const ERR_INVALID_REQUEST: u16 = 1;
    pub const ERR_PERMISSION_DENIED: u16 = 12;
    pub const ERR_SESSION_NOT_FOUND: u16 = 40;
    pub const ERR_SESSION_EXISTS: u16 = 41;
    pub const ERR_WRITE_LOCK_HELD: u16 = 42;
    pub const ERR_READ_ONLY_MODE: u16 = 43;
    pub const ERR_BACKEND_UNAVAILABLE: u16 = 50;
    pub const ERR_INTERNAL: u16 = 99;
}

/// Error response payload when `InnerFlags::IS_RESPONSE | InnerFlags::IS_ERROR` is set.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct InnerError {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub code: u16,
    #[n(2)]
    pub message: String,
}

/// `CoreControl (0x01)` message type IDs.
pub mod core_msg {
    pub const E2E_ACK: u16 = 0x0001;
    pub const PREKEY_SYNC: u16 = 0x0002;
    pub const DEVICE_REVOKE: u16 = 0x0003;
    pub const PATH_PROBE: u16 = 0x0004;
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct E2eAck {
    #[n(0)]
    #[cbor(with = "vec_bytes16")]
    pub acked_msg_ids: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PathProbe {
    #[n(0)]
    pub probe_id: u64,
    #[n(1)]
    pub timestamp_ms: u64,
}

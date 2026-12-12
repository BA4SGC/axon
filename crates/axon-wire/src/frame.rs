use crate::WireError;

/// Outer transport frame magic: ASCII "AX" (0x4158).
pub const MAGIC: [u8; 2] = [0x41, 0x58];

/// Current wire protocol major version.
pub const PROTOCOL_VERSION: u8 = 0x01;

/// Fixed outer frame header size in bytes.
pub const OUTER_HEADER_LEN: usize = 16;

/// Maximum outer frame payload on the 3Mbps cloud relay path (16 KiB).
pub const RELAY_MAX_FRAME_PAYLOAD: usize = 16_384;

/// Maximum outer frame payload on LAN direct path and global decoder hard cap (256 KiB).
pub const MAX_FRAME_PAYLOAD: usize = 262_144;

/// Outer frame bitflags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrameFlags(u8);

impl FrameFlags {
    pub const EMPTY: Self = Self(0);
    pub const COMPRESSED_ZSTD: Self = Self(0x01);
    pub const STORE_IF_OFFLINE: Self = Self(0x02);
    pub const ACK_REQUIRED: Self = Self(0x04);
    const ALLOWED_MASK: u8 = 0x07;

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

/// Outer transport frame type (`docs/05-protocol-spec.md` §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    RelayHello = 0x01,
    RelayChallenge = 0x02,
    RelayAuth = 0x03,
    RelayAuthResp = 0x04,
    Ping = 0x05,
    Pong = 0x06,
    RelayRevoke = 0x07,
    RelayRevokeResp = 0x08,
    RouteUnicast = 0x10,
    RelayReceipt = 0x12,
    MailboxPull = 0x13,
    MailboxAck = 0x14,
    LanHandshake = 0x20,
    LanTransport = 0x21,
    GoAway = 0x7F,
}

impl FrameType {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0x01 => Ok(Self::RelayHello),
            0x02 => Ok(Self::RelayChallenge),
            0x03 => Ok(Self::RelayAuth),
            0x04 => Ok(Self::RelayAuthResp),
            0x05 => Ok(Self::Ping),
            0x06 => Ok(Self::Pong),
            0x07 => Ok(Self::RelayRevoke),
            0x08 => Ok(Self::RelayRevokeResp),
            0x10 => Ok(Self::RouteUnicast),
            0x12 => Ok(Self::RelayReceipt),
            0x13 => Ok(Self::MailboxPull),
            0x14 => Ok(Self::MailboxAck),
            0x20 => Ok(Self::LanHandshake),
            0x21 => Ok(Self::LanTransport),
            0x7F => Ok(Self::GoAway),
            other => Err(WireError::UnknownFrameType(other)),
        }
    }
}

/// Four-level strict scheduling priority (`P0` highest, `P3` lowest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Priority {
    P0 = 0,
    P1 = 1,
    P2 = 2,
    P3 = 3,
}

impl Priority {
    pub const COUNT: usize = 4;

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn index(self) -> usize {
        self as usize
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0 => Ok(Self::P0),
            1 => Ok(Self::P1),
            2 => Ok(Self::P2),
            3 => Ok(Self::P3),
            other => Err(WireError::InvalidPriority(other)),
        }
    }
}

/// Fixed 16-byte outer transport frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuterHeader {
    pub version: u8,
    pub flags: FrameFlags,
    pub frame_type: FrameType,
    pub priority: Priority,
    pub reserved: u16,
    pub correlation_id: u32,
    pub payload_len: u32,
}

impl OuterHeader {
    pub fn new(
        frame_type: FrameType,
        priority: Priority,
        flags: FrameFlags,
        correlation_id: u32,
        payload_len: u32,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            flags,
            frame_type,
            priority,
            reserved: 0,
            correlation_id,
            payload_len,
        }
    }

    pub fn encode(&self) -> [u8; OUTER_HEADER_LEN] {
        let mut buf = [0u8; OUTER_HEADER_LEN];
        buf[0] = MAGIC[0];
        buf[1] = MAGIC[1];
        buf[2] = self.version;
        buf[3] = self.flags.bits();
        buf[4] = self.frame_type.as_u8();
        buf[5] = self.priority.as_u8();
        buf[6..8].copy_from_slice(&self.reserved.to_be_bytes());
        buf[8..12].copy_from_slice(&self.correlation_id.to_be_bytes());
        buf[12..16].copy_from_slice(&self.payload_len.to_be_bytes());
        buf
    }

    /// Parse and strictly validate the 16-byte header BEFORE any payload allocation.
    pub fn decode(bytes: &[u8], max_payload_len: usize) -> Result<Self, WireError> {
        if bytes.len() < OUTER_HEADER_LEN {
            return Err(WireError::Truncated {
                expected: OUTER_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != MAGIC[0] || bytes[1] != MAGIC[1] {
            return Err(WireError::InvalidMagic(bytes[0], bytes[1]));
        }
        let version = bytes[2];
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let flags = FrameFlags::from_bits(bytes[3])?;
        let frame_type = FrameType::try_from_u8(bytes[4])?;
        let priority = Priority::try_from_u8(bytes[5])?;
        let reserved = u16::from_be_bytes([bytes[6], bytes[7]]);
        let correlation_id = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let payload_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

        let effective_limit = max_payload_len.min(MAX_FRAME_PAYLOAD);
        if (payload_len as usize) > effective_limit {
            return Err(WireError::PayloadTooLarge {
                actual: payload_len as usize,
                limit: effective_limit,
            });
        }

        Ok(Self {
            version,
            flags,
            frame_type,
            priority,
            reserved,
            correlation_id,
            payload_len,
        })
    }
}

/// Complete outer transport frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OuterFrame {
    pub header: OuterHeader,
    pub payload: Vec<u8>,
}

impl OuterFrame {
    pub fn new(
        frame_type: FrameType,
        priority: Priority,
        flags: FrameFlags,
        correlation_id: u32,
        payload: Vec<u8>,
    ) -> Result<Self, WireError> {
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge {
                actual: payload.len(),
                limit: MAX_FRAME_PAYLOAD,
            });
        }
        let header = OuterHeader::new(
            frame_type,
            priority,
            flags,
            correlation_id,
            payload.len() as u32,
        );
        Ok(Self { header, payload })
    }

    pub fn encode(&self, max_payload_len: usize) -> Result<Vec<u8>, WireError> {
        let effective_limit = max_payload_len.min(MAX_FRAME_PAYLOAD);
        if self.payload.len() > effective_limit {
            return Err(WireError::PayloadTooLarge {
                actual: self.payload.len(),
                limit: effective_limit,
            });
        }
        let mut hdr = self.header;
        hdr.payload_len = self.payload.len() as u32;
        let mut out = Vec::with_capacity(OUTER_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode a single complete frame from `bytes`, enforcing `max_payload_len` and rejecting trailing bytes.
    pub fn decode(bytes: &[u8], max_payload_len: usize) -> Result<Self, WireError> {
        let header = OuterHeader::decode(bytes, max_payload_len)?;
        let expected_total = OUTER_HEADER_LEN + header.payload_len as usize;
        if bytes.len() < expected_total {
            return Err(WireError::Truncated {
                expected: expected_total,
                actual: bytes.len(),
            });
        }
        if bytes.len() > expected_total {
            return Err(WireError::TrailingBytes(bytes.len() - expected_total));
        }
        let payload = bytes[OUTER_HEADER_LEN..expected_total].to_vec();
        Ok(Self { header, payload })
    }
}

use crate::{DeviceId, MsgId, WireError};

pub const ROUTE_UNICAST_HEADER_LEN: usize = 65;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EncMode {
    NoiseHandshake = 0x01,
    NoiseTransport = 0x02,
    OfflineSealed = 0x03,
}

impl EncMode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0x01 => Ok(Self::NoiseHandshake),
            0x02 => Ok(Self::NoiseTransport),
            0x03 => Ok(Self::OfflineSealed),
            other => Err(WireError::UnknownEncMode(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteUnicast {
    pub source_device_id: DeviceId,
    pub target_device_id: DeviceId,
    pub msg_id: MsgId,
    pub ttl_sec: u32,
    pub enc_mode: EncMode,
    pub session_epoch: u32,
    pub nonce: u64,
    pub ciphertext: Vec<u8>,
}

impl RouteUnicast {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(ROUTE_UNICAST_HEADER_LEN + self.ciphertext.len());
        buf.extend_from_slice(self.source_device_id.as_bytes());
        buf.extend_from_slice(self.target_device_id.as_bytes());
        buf.extend_from_slice(self.msg_id.as_bytes());
        buf.extend_from_slice(&self.ttl_sec.to_be_bytes());
        buf.push(self.enc_mode.as_u8());
        buf.extend_from_slice(&self.session_epoch.to_be_bytes());
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < ROUTE_UNICAST_HEADER_LEN {
            return Err(WireError::Truncated {
                expected: ROUTE_UNICAST_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let mut source = [0u8; 16];
        source.copy_from_slice(&bytes[0..16]);
        let mut target = [0u8; 16];
        target.copy_from_slice(&bytes[16..32]);
        let mut msg_id = [0u8; 16];
        msg_id.copy_from_slice(&bytes[32..48]);
        let ttl_sec = u32::from_be_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
        let enc_mode = EncMode::try_from_u8(bytes[52])?;
        let session_epoch = u32::from_be_bytes([bytes[53], bytes[54], bytes[55], bytes[56]]);
        let nonce = u64::from_be_bytes([
            bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62], bytes[63], bytes[64],
        ]);
        let ciphertext = bytes[ROUTE_UNICAST_HEADER_LEN..].to_vec();

        Ok(Self {
            source_device_id: DeviceId::from_bytes(source),
            target_device_id: DeviceId::from_bytes(target),
            msg_id: MsgId::from_bytes(msg_id),
            ttl_sec,
            enc_mode,
            session_epoch,
            nonce,
            ciphertext,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NoisePatternKind {
    Xx = 1,
    Ik = 2,
}

impl NoisePatternKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Xx),
            2 => Ok(Self::Ik),
            other => Err(WireError::InvalidEnumValue {
                field: "NoisePatternKind",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseHandshakeEnvelope {
    pub pattern: NoisePatternKind,
    pub step: u8,
    pub message: Vec<u8>,
}

impl NoiseHandshakeEnvelope {
    pub const HEADER_LEN: usize = 2;

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        Self::validate_step(self.pattern, self.step)?;
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.message.len());
        out.push(self.pattern.as_u8());
        out.push(self.step);
        out.extend_from_slice(&self.message);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(WireError::Truncated {
                expected: Self::HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let pattern = NoisePatternKind::try_from_u8(bytes[0]).map_err(|_| {
            WireError::InvalidNoiseHandshakeHeader {
                pattern: bytes[0],
                step: bytes[1],
            }
        })?;
        let step = bytes[1];
        Self::validate_step(pattern, step)?;
        Ok(Self {
            pattern,
            step,
            message: bytes[Self::HEADER_LEN..].to_vec(),
        })
    }

    fn validate_step(pattern: NoisePatternKind, step: u8) -> Result<(), WireError> {
        let valid = match pattern {
            NoisePatternKind::Xx => matches!(step, 1..=3),
            NoisePatternKind::Ik => matches!(step, 1..=2),
        };
        if !valid {
            return Err(WireError::InvalidNoiseHandshakeHeader {
                pattern: pattern.as_u8(),
                step,
            });
        }
        Ok(())
    }
}

pub fn noise_prologue(session_epoch: u32, initiator: DeviceId, responder: DeviceId) -> [u8; 49] {
    let mut out = [0u8; 49];
    out[0..13].copy_from_slice(b"axon-noise-v1");
    out[13..17].copy_from_slice(&session_epoch.to_be_bytes());
    out[17..33].copy_from_slice(initiator.as_bytes());
    out[33..49].copy_from_slice(responder.as_bytes());
    out
}

pub const OFFLINE_WIRE_HEADER_LEN: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineWireEnvelope {
    pub prekey_id: u32,
    pub flags: u8,
    pub noise_x_message: Vec<u8>,
}

impl OfflineWireEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.flags != 0 {
            return Err(WireError::InvalidFlags(self.flags));
        }
        let mut out = Vec::with_capacity(OFFLINE_WIRE_HEADER_LEN + self.noise_x_message.len());
        out.extend_from_slice(&self.prekey_id.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&self.noise_x_message);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < OFFLINE_WIRE_HEADER_LEN {
            return Err(WireError::Truncated {
                expected: OFFLINE_WIRE_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let prekey_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let flags = bytes[4];
        if flags != 0 {
            return Err(WireError::InvalidFlags(flags));
        }
        Ok(Self {
            prekey_id,
            flags,
            noise_x_message: bytes[OFFLINE_WIRE_HEADER_LEN..].to_vec(),
        })
    }
}

pub fn offline_noise_prologue(
    source: DeviceId,
    target: DeviceId,
    msg_id: MsgId,
    prekey_id: u32,
) -> [u8; 67] {
    let mut out = [0u8; 67];
    out[0..15].copy_from_slice(b"axon-offline-v1");
    out[15..31].copy_from_slice(source.as_bytes());
    out[31..47].copy_from_slice(target.as_bytes());
    out[47..63].copy_from_slice(msg_id.as_bytes());
    out[63..67].copy_from_slice(&prekey_id.to_be_bytes());
    out
}

use crate::{DeviceId, NoisePatternKind, WireError};

pub const LAN_HANDSHAKE_HEADER_LEN: usize = 22;

pub const LAN_TRANSPORT_HEADER_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanHandshake {
    pub session_epoch: u32,
    pub sender_device_id: DeviceId,
    pub pattern: NoisePatternKind,
    pub step: u8,
    pub message: Vec<u8>,
}

impl LanHandshake {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        validate_step(self.pattern, self.step)?;
        let mut out = Vec::with_capacity(LAN_HANDSHAKE_HEADER_LEN + self.message.len());
        out.extend_from_slice(&self.session_epoch.to_be_bytes());
        out.extend_from_slice(self.sender_device_id.as_bytes());
        out.push(self.pattern.as_u8());
        out.push(self.step);
        out.extend_from_slice(&self.message);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < LAN_HANDSHAKE_HEADER_LEN {
            return Err(WireError::Truncated {
                expected: LAN_HANDSHAKE_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let session_epoch = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut dev = [0u8; 16];
        dev.copy_from_slice(&bytes[4..20]);
        let pattern = NoisePatternKind::try_from_u8(bytes[20]).map_err(|_| {
            WireError::InvalidNoiseHandshakeHeader {
                pattern: bytes[20],
                step: bytes[21],
            }
        })?;
        let step = bytes[21];
        validate_step(pattern, step)?;
        Ok(Self {
            session_epoch,
            sender_device_id: DeviceId::from_bytes(dev),
            pattern,
            step,
            message: bytes[LAN_HANDSHAKE_HEADER_LEN..].to_vec(),
        })
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanTransport {
    pub session_epoch: u32,
    pub nonce: u64,
    pub ciphertext: Vec<u8>,
}

impl LanTransport {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LAN_TRANSPORT_HEADER_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.session_epoch.to_be_bytes());
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < LAN_TRANSPORT_HEADER_LEN {
            return Err(WireError::Truncated {
                expected: LAN_TRANSPORT_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let session_epoch = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let nonce = u64::from_be_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        Ok(Self {
            session_epoch,
            nonce,
            ciphertext: bytes[LAN_TRANSPORT_HEADER_LEN..].to_vec(),
        })
    }
}

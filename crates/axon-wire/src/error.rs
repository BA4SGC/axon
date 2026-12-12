use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("buffer truncated: expected at least {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },

    #[error("trailing bytes after frame/payload: {0} extra bytes")]
    TrailingBytes(usize),

    #[error("invalid frame magic: expected [0x41, 0x58], got [{0:#04x}, {1:#04x}]")]
    InvalidMagic(u8, u8),

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("invalid reserved flags: {0:#04x}")]
    InvalidFlags(u8),

    #[error("unknown frame type: {0:#04x}")]
    UnknownFrameType(u8),

    #[error("invalid priority: {0}")]
    InvalidPriority(u8),

    #[error("payload length {actual} exceeds limit {limit}")]
    PayloadTooLarge { actual: usize, limit: usize },

    #[error("unknown encryption mode: {0:#04x}")]
    UnknownEncMode(u8),

    #[error("invalid noise handshake header: pattern={pattern}, step={step}")]
    InvalidNoiseHandshakeHeader { pattern: u8, step: u8 },

    #[error("unknown service id: {0:#04x}")]
    UnknownServiceId(u8),

    #[error("invalid enum value for {field}: {value}")]
    InvalidEnumValue { field: &'static str, value: u64 },

    #[error("invalid identifier encoding: {0}")]
    InvalidId(String),

    #[error("invalid CBOR encoding: {0}")]
    CborDecode(String),

    #[error("CBOR encoding failed: {0}")]
    CborEncode(String),
}

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("OS random source failed: {0}")]
    RandomFailed(String),

    #[error("invalid public key encoding")]
    InvalidPublicKey,

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("noise protocol error: {0}")]
    Noise(String),

    #[error("noise handshake is not yet complete")]
    HandshakeIncomplete,

    #[error("remote static key missing after noise handshake")]
    MissingRemoteStaticKey,

    #[error("noise payload exceeds maximum Noise message size (65535 bytes)")]
    NoiseMessageTooLarge,

    #[error("replay or out-of-window nonce detected: {0}")]
    ReplayDetected(u64),

    #[error("session nonce exhausted; rekey required")]
    NonceExhausted,

    #[error("authenticated encryption failed")]
    AeadFailed,

    #[error("offline prekey not found or already consumed: {0}")]
    PreKeyNotFound(u32),
}

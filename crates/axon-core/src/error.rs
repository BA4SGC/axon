use axon_crypto::CryptoError;
use axon_transport::TransportError;
use axon_wire::WireError;
use thiserror::Error;

use crate::acl::AclError;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("wire error: {0}")]
    Wire(#[from] WireError),

    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    #[error("ACL error: {0}")]
    Acl(#[from] AclError),

    #[error("certificate validation failed: {0}")]
    InvalidCertificate(String),

    #[error("device is revoked: {0}")]
    DeviceRevoked(axon_wire::DeviceId),

    #[error("E2E Noise handshake with {peer} failed: {reason}")]
    HandshakeFailed {
        peer: axon_wire::DeviceId,
        reason: String,
    },

    #[error("E2E handshake timeout waiting for peer {0}")]
    HandshakeTimeout(axon_wire::DeviceId),

    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("database storage error: {0}")]
    Storage(String),

    #[error("unknown peer device for offline encryption: {0}")]
    UnknownPeer(axon_wire::DeviceId),

    #[error("serialization error: {0}")]
    Serde(String),

    #[error("node has shut down")]
    Shutdown,
}

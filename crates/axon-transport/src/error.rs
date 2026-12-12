use axon_wire::{Priority, WireError};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("wire codec error: {0}")]
    Wire(#[from] WireError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("relay authentication failed: {0}")]
    AuthFailed(String),

    #[error("relay identity verification failed: {0}")]
    RelayIdentityMismatch(String),

    #[error("device revoked by relay: {0}")]
    DeviceRevoked(String),

    #[error("outbound priority queue full for {0:?}")]
    QueueFull(Priority),

    #[error("transport channel closed")]
    Closed,

    #[error("connection timeout")]
    Timeout,
}

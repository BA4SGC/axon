use axon_wire::{DeviceId, RelayAuthStatus, RelayRevokeStatus, WireError};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RelayCoreError {
    #[error("wire error: {0}")]
    Wire(#[from] WireError),

    #[error("OS CSPRNG error: {0}")]
    Random(String),

    #[error("authentication rejected ({status:?}): {reason}")]
    AuthRejected {
        status: RelayAuthStatus,
        reason: String,
    },

    #[error("revocation rejected ({status:?}): {reason}")]
    RevokeRejected {
        status: RelayRevokeStatus,
        reason: String,
    },

    #[error("spoofed source_device_id: authenticated={expected}, claimed={actual}")]
    SpoofedSource {
        expected: DeviceId,
        actual: DeviceId,
    },

    #[error("priority queue full for priority {0:?}")]
    QueueFull(axon_wire::Priority),

    #[error("offline mailbox quota exceeded")]
    MailboxQuotaExceeded,
}

#![forbid(unsafe_code)]

//! L2 Relay Core for Axon.
//!
//! Strictly depends ONLY on `axon-wire`, Ed25519 verification, and BLAKE3 hashing.
//! Contains ZERO end-to-end decryption logic, ZERO session keys, and ZERO business logic.

pub mod error;
pub mod queue;
pub mod rate_limit;
pub mod state;
pub mod verify;

pub use error::RelayCoreError;
pub use queue::{PriorityQueue, PriorityQueueCaps};
pub use rate_limit::TokenBucket;
pub use state::{
    AuthOutcome, InviteSpec, QuotaTemplate, RelayIdentityKey, RelayMetrics, RelayState,
};
pub use verify::{
    derive_device_id, derive_user_id, verify_client_auth_sig, verify_device_cert,
    verify_revocation_sig,
};

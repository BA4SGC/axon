#![forbid(unsafe_code)]

pub mod error;
pub mod mailbox;
pub mod queue;
pub mod rate_limit;
pub mod state;
pub mod verify;

pub use error::RelayCoreError;
pub use mailbox::{MailboxQuota, OfflineMailbox, StoredMailboxItem};
pub use queue::{PriorityQueue, PriorityQueueCaps};
pub use rate_limit::TokenBucket;
pub use state::{
    AuthOutcome, InviteSpec, QuotaTemplate, RelayIdentityKey, RelayMetrics, RelayState,
};
pub use verify::{
    derive_device_id, derive_user_id, verify_client_auth_sig, verify_device_cert,
    verify_revocation_sig,
};

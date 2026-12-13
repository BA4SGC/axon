#![forbid(unsafe_code)]

pub mod acl;
pub mod error;
pub mod identity;
mod lan_path;
pub mod node;
pub mod storage;

pub use acl::{AclError, AclPolicy, Capability, RevocationStore};
pub use error::CoreError;
pub use identity::{
    verify_device_cert_wire, verify_revocation_wire, ContactCard, DeviceIdentity, PeerIdentity,
    PersistedDeviceBundle, PersistedUserRoot, UserIdentity,
};
pub use node::{AxonNode, AxonNodeConfig, NodeEvent, VerifiedIncoming};
pub use storage::{EncryptedStore, StoredMessageRow};

pub use axon_crypto::compute_safety_code;
pub use axon_transport::{
    ActivePathInfo, LanTransportConfig, MdnsDiscoveredPeer, PathKind, RelayClientConfig,
    RelayTlsMode,
};
pub use axon_wire::{
    AskId, DeviceCert, DeviceId, DeviceRevocation, DeviceRole, GroupId, InnerFlags, InnerPacket,
    MailboxAckResp, MailboxPullDone, MsgId, PreKeyBundle, Priority, ServiceId, SessionId, TaskId,
    UserId,
};

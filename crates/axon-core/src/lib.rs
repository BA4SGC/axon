#![forbid(unsafe_code)]

pub mod acl;
pub mod error;
pub mod identity;
pub mod node;

pub use acl::{AclError, AclPolicy, Capability, RevocationStore};
pub use error::CoreError;
pub use identity::{
    verify_device_cert_wire, verify_revocation_wire, DeviceIdentity, PeerIdentity,
    PersistedDeviceBundle, PersistedUserRoot, UserIdentity,
};
pub use node::{AxonNode, AxonNodeConfig, NodeEvent, VerifiedIncoming};

pub use axon_transport::{RelayClientConfig, RelayTlsMode};
pub use axon_wire::{
    DeviceCert, DeviceId, DeviceRevocation, DeviceRole, InnerFlags, InnerPacket, MsgId, Priority,
    ServiceId, SessionId, UserId,
};

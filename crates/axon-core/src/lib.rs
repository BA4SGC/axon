#![forbid(unsafe_code)]

//! L3 Core Engine for Axon.
//!
//! Bridges L0 (`axon-wire`), L1 (`axon-crypto`), and L2 (`axon-transport`) to provide:
//! - Dual-layer cryptographic identity (`UserRootKey` -> `DeviceCert`) & persistence
//! - Strict default-deny capability ACL (`docs/03-identity-security-and-acl.md` §4)
//! - End-to-end Noise (`XX` / `IK`) session management with explicit 64-bit Nonce & replay window
//! - Device revocation enforcement across relay and peers
//! - Service dispatch by `ServiceId`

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

// Re-export core boundary types so L6 apps (`axond`, `axon-cli`) only depend on L3/L4.
pub use axon_transport::{RelayClientConfig, RelayTlsMode};
pub use axon_wire::{
    DeviceCert, DeviceId, DeviceRevocation, DeviceRole, InnerFlags, InnerPacket, MsgId, Priority,
    ServiceId, SessionId, UserId,
};

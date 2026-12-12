#![forbid(unsafe_code)]

//! L1 Cryptography & Trust layer for Axon.
//!
//! Strictly zero internal crate dependencies, zero networking, and zero hand-rolled primitives.
//! Authoritative specification: `docs/03-identity-security-and-acl.md` and `docs/adr/0005-e2ee-scheme.md`.
//!
//! NOTE: Offline E2EE sealing/unsealing is intentionally omitted until ADR-0005 offline review is finalized.

pub mod error;
pub mod identity;
pub mod noise;
pub mod replay;

pub use error::CryptoError;
pub use identity::{
    compute_safety_code, derive_device_id, derive_user_id, random_bytes, random_u32_nonzero,
    verify_ed25519, DeviceDhKey, DeviceKeyPair, DeviceSignKey, UserRootKey,
};
pub use noise::{NoiseHandshake, NoiseTransport, NOISE_IK_PARAMS, NOISE_XX_PARAMS};
pub use replay::ReplayWindow;

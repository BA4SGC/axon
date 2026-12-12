#![forbid(unsafe_code)]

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

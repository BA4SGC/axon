#![forbid(unsafe_code)]

pub mod error;
pub mod identity;
pub mod noise;
pub mod offline;
pub mod replay;
pub mod storage_cipher;

pub use error::CryptoError;
pub use identity::{
    compute_safety_code, derive_device_id, derive_user_id, derive_user_id_hash8, random_bytes,
    random_u32_nonzero, verify_ed25519, DeviceDhKey, DeviceKeyPair, DeviceSignKey, UserRootKey,
};
pub use noise::{NoiseHandshake, NoiseTransport, NOISE_IK_PARAMS, NOISE_XX_PARAMS};
pub use offline::{
    open_offline_noise_x, seal_offline_noise_x, ExportedPreKeyParts, LocalPreKeyStore,
    NOISE_X_PARAMS,
};
pub use replay::ReplayWindow;
pub use storage_cipher::LocalStorageCipher;

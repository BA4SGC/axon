use std::fmt;

use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::CryptoError;

/// Fill a fixed byte array from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| CryptoError::RandomFailed(e.to_string()))?;
    Ok(buf)
}

/// Generate a non-zero random `u32` (used for Noise `session_epoch`).
pub fn random_u32_nonzero() -> Result<u32, CryptoError> {
    loop {
        let bytes = random_bytes::<4>()?;
        let val = u32::from_be_bytes(bytes);
        if val != 0 {
            return Ok(val);
        }
    }
}

/// Derive 128-bit `UserID` bytes: `BLAKE3("axon-user-v1" || user_sign_pub)[0..16]`.
pub fn derive_user_id(user_sign_pub: &[u8; 32]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"axon-user-v1");
    hasher.update(user_sign_pub);
    let hash = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

/// Derive 128-bit `DeviceID` bytes: `BLAKE3("axon-dev-v1" || device_sign_pub)[0..16]`.
pub fn derive_device_id(device_sign_pub: &[u8; 32]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"axon-dev-v1");
    hasher.update(device_sign_pub);
    let hash = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

/// Verify an Ed25519 signature strictly.
pub fn verify_ed25519(
    pub_key: &[u8; 32],
    message: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(pub_key).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::SignatureInvalid)
}

/// Compute an order-independent human-verifiable safety code for two users' public keys.
pub fn compute_safety_code(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> String {
    let (first, second) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"axon-safety-code-v1");
    hasher.update(first);
    hasher.update(second);
    let hash = hasher.finalize();
    let raw = BASE32_NOPAD.encode(&hash.as_bytes()[..15]);
    // Group into 6 groups of 4 chars: XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
    raw.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

/// Long-term user root Ed25519 key (signs `DeviceCert` and `DeviceRevocation`).
pub struct UserRootKey {
    signing: SigningKey,
}

impl fmt::Debug for UserRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRootKey")
            .field("public_key_redacted_id", &self.user_id())
            .finish_non_exhaustive()
    }
}

impl UserRootKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self::from_secret_bytes(&seed))
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(bytes),
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn user_id(&self) -> [u8; 16] {
        derive_user_id(&self.public_key_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Per-device Ed25519 signing key (used exclusively for authentication & signing, never DH).
pub struct DeviceSignKey {
    signing: SigningKey,
}

impl fmt::Debug for DeviceSignKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSignKey")
            .field("device_id", &self.device_id())
            .finish_non_exhaustive()
    }
}

impl DeviceSignKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self::from_secret_bytes(&seed))
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(bytes),
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn device_id(&self) -> [u8; 16] {
        derive_device_id(&self.public_key_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Per-device X25519 static key (used exclusively for Noise DH key agreement, never signing).
pub struct DeviceDhKey {
    secret: StaticSecret,
}

impl fmt::Debug for DeviceDhKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceDhKey")
            .field("public_key", &self.public_key_bytes())
            .finish_non_exhaustive()
    }
}

impl DeviceDhKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self::from_secret_bytes(&seed))
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            secret: StaticSecret::from(*bytes),
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.secret).to_bytes()
    }
}

/// Combined device signing + DH keys with strict role separation.
#[derive(Debug)]
pub struct DeviceKeyPair {
    pub sign: DeviceSignKey,
    pub dh: DeviceDhKey,
}

impl DeviceKeyPair {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            sign: DeviceSignKey::generate()?,
            dh: DeviceDhKey::generate()?,
        })
    }

    pub fn device_id(&self) -> [u8; 16] {
        self.sign.device_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_separated_ids_differ_for_same_pubkey() {
        let root = UserRootKey::generate().unwrap();
        let pk = root.public_key_bytes();
        assert_ne!(derive_user_id(&pk), derive_device_id(&pk));
    }

    #[test]
    fn ed25519_sign_and_tamper_detection() {
        let root = UserRootKey::generate().unwrap();
        let msg = b"axon-device-cert-v1-test";
        let sig = root.sign(msg);
        assert!(verify_ed25519(&root.public_key_bytes(), msg, &sig).is_ok());

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(verify_ed25519(&root.public_key_bytes(), msg, &bad_sig).is_err());
        assert!(verify_ed25519(&root.public_key_bytes(), b"tampered", &sig).is_err());
    }

    #[test]
    fn safety_code_is_order_independent() {
        let a = UserRootKey::generate().unwrap().public_key_bytes();
        let b = UserRootKey::generate().unwrap().public_key_bytes();
        assert_eq!(compute_safety_code(&a, &b), compute_safety_code(&b, &a));
    }

    #[test]
    fn debug_does_not_leak_secret_bytes() {
        let root = UserRootKey::from_secret_bytes(&[0x42; 32]);
        let dbg = format!("{root:?}");
        assert!(!dbg.contains("42, 42, 42"));
    }
}

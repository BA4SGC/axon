use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

use crate::{random_bytes, CryptoError};

const NONCE_LEN: usize = 12;

pub struct LocalStorageCipher {
    key: Zeroizing<[u8; 32]>,
}

impl LocalStorageCipher {
    pub fn from_device_seed(device_sign_seed: &[u8; 32]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"axon-local-db-v1");
        hasher.update(device_sign_seed);
        let hash = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(hash.as_bytes());
        Self {
            key: Zeroizing::new(key),
        }
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce_bytes = random_bytes::<NONCE_LEN>()?;
        let key = Key::from(*self.key);
        let cipher = ChaCha20Poly1305::new(&key);
        let nonce = Nonce::from(nonce_bytes);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&self, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if blob.len() < NONCE_LEN + 16 {
            return Err(CryptoError::AeadFailed);
        }
        let key = Key::from(*self.key);
        let cipher = ChaCha20Poly1305::new(&key);
        let nonce_arr: [u8; NONCE_LEN] = blob[..NONCE_LEN]
            .try_into()
            .map_err(|_| CryptoError::AeadFailed)?;
        let nonce = Nonce::from(nonce_arr);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &blob[NONCE_LEN..],
                    aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_cipher_roundtrip_and_aad_binding() {
        let cipher = LocalStorageCipher::from_device_seed(&[0x42; 32]);
        let blob = cipher.seal(b"messages:1", b"confidential text").unwrap();
        assert!(!blob
            .windows(b"confidential".len())
            .any(|w| w == b"confidential"));
        let pt = cipher.open(b"messages:1", &blob).unwrap();
        assert_eq!(pt, b"confidential text");
        assert!(cipher.open(b"messages:2", &blob).is_err());

        let mut bad = blob.clone();
        bad[NONCE_LEN] ^= 0x01;
        assert!(cipher.open(b"messages:1", &bad).is_err());
    }
}

use std::collections::HashMap;

use snow::Builder;

use crate::{CryptoError, DeviceDhKey};

pub const NOISE_X_PARAMS: &str = "Noise_X_25519_ChaChaPoly_BLAKE2s";

const MAX_NOISE_MSG: usize = 65_535;
const NOISE_X_OVERHEAD: usize = 96;

pub fn seal_offline_noise_x(
    sender_dh: &DeviceDhKey,
    recipient_prekey_pub: &[u8; 32],
    prologue: &[u8; 67],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.len() + NOISE_X_OVERHEAD > MAX_NOISE_MSG {
        return Err(CryptoError::NoiseMessageTooLarge);
    }
    let params: snow::params::NoiseParams = NOISE_X_PARAMS
        .parse()
        .map_err(|e: snow::Error| CryptoError::Noise(e.to_string()))?;
    let secret = sender_dh.secret_bytes();
    let mut state = Builder::new(params)
        .local_private_key(&secret[..])
        .map_err(|e| CryptoError::Noise(e.to_string()))?
        .remote_public_key(recipient_prekey_pub)
        .map_err(|e| CryptoError::Noise(e.to_string()))?
        .prologue(prologue)
        .map_err(|e| CryptoError::Noise(e.to_string()))?
        .build_initiator()
        .map_err(|e| CryptoError::Noise(e.to_string()))?;
    let mut out = vec![0u8; plaintext.len() + NOISE_X_OVERHEAD];
    let n = state
        .write_message(plaintext, &mut out)
        .map_err(|e| CryptoError::Noise(e.to_string()))?;
    out.truncate(n);
    Ok(out)
}

pub fn open_offline_noise_x(
    recipient_prekey: &DeviceDhKey,
    prologue: &[u8; 67],
    ciphertext: &[u8],
) -> Result<([u8; 32], Vec<u8>), CryptoError> {
    if ciphertext.len() > MAX_NOISE_MSG {
        return Err(CryptoError::NoiseMessageTooLarge);
    }
    let params: snow::params::NoiseParams = NOISE_X_PARAMS
        .parse()
        .map_err(|e: snow::Error| CryptoError::Noise(e.to_string()))?;
    let secret = recipient_prekey.secret_bytes();
    let mut state = Builder::new(params)
        .local_private_key(&secret[..])
        .map_err(|e| CryptoError::Noise(e.to_string()))?
        .prologue(prologue)
        .map_err(|e| CryptoError::Noise(e.to_string()))?
        .build_responder()
        .map_err(|e| CryptoError::Noise(e.to_string()))?;
    let mut out = vec![0u8; ciphertext.len()];
    let n = state
        .read_message(ciphertext, &mut out)
        .map_err(|e| CryptoError::Noise(e.to_string()))?;
    out.truncate(n);
    let remote = state
        .get_remote_static()
        .ok_or(CryptoError::MissingRemoteStaticKey)?;
    let sender_dh_pub: [u8; 32] = remote
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    Ok((sender_dh_pub, out))
}

pub struct ExportedPreKeyParts {
    pub next_id: u32,
    pub spk: (u32, [u8; 32]),
    pub prev_spk: Option<(u32, [u8; 32])>,
    pub otpks: Vec<(u32, [u8; 32])>,
}

#[derive(Debug)]
pub struct LocalPreKeyStore {
    next_id: u32,
    signed_prekey: (u32, DeviceDhKey),
    previous_signed_prekey: Option<(u32, DeviceDhKey)>,
    one_time_prekeys: HashMap<u32, DeviceDhKey>,
}

impl LocalPreKeyStore {
    pub fn generate(initial_otpk_count: usize) -> Result<Self, CryptoError> {
        let spk = DeviceDhKey::generate()?;
        let mut next_id = 2u32;
        let mut otpks = HashMap::with_capacity(initial_otpk_count);
        for _ in 0..initial_otpk_count {
            let id = next_id;
            next_id = next_id.saturating_add(1);
            otpks.insert(id, DeviceDhKey::generate()?);
        }
        Ok(Self {
            next_id,
            signed_prekey: (1, spk),
            previous_signed_prekey: None,
            one_time_prekeys: otpks,
        })
    }

    pub fn from_parts(
        next_id: u32,
        signed_prekey: (u32, DeviceDhKey),
        previous_signed_prekey: Option<(u32, DeviceDhKey)>,
        one_time_prekeys: HashMap<u32, DeviceDhKey>,
    ) -> Self {
        Self {
            next_id: next_id.max(signed_prekey.0.saturating_add(1)),
            signed_prekey,
            previous_signed_prekey,
            one_time_prekeys,
        }
    }

    pub fn rotate_signed_prekey(&mut self) -> Result<(u32, [u8; 32]), CryptoError> {
        let new_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let new_key = DeviceDhKey::generate()?;
        let pub_bytes = new_key.public_key_bytes();
        let prev = std::mem::replace(&mut self.signed_prekey, (new_id, new_key));
        self.previous_signed_prekey = Some(prev);
        Ok((new_id, pub_bytes))
    }

    pub fn replenish_otpks(&mut self, target_count: usize) -> Result<usize, CryptoError> {
        let mut added = 0;
        while self.one_time_prekeys.len() < target_count {
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            self.one_time_prekeys.insert(id, DeviceDhKey::generate()?);
            added += 1;
        }
        Ok(added)
    }

    pub fn signed_prekey_public(&self) -> (u32, [u8; 32]) {
        (
            self.signed_prekey.0,
            self.signed_prekey.1.public_key_bytes(),
        )
    }

    pub fn one_time_prekeys_public(&self) -> Vec<(u32, [u8; 32])> {
        let mut out: Vec<(u32, [u8; 32])> = self
            .one_time_prekeys
            .iter()
            .map(|(&id, k)| (id, k.public_key_bytes()))
            .collect();
        out.sort_by_key(|(id, _)| *id);
        out
    }

    pub fn remaining_otpk_count(&self) -> usize {
        self.one_time_prekeys.len()
    }

    pub fn export_secret_parts(&self) -> ExportedPreKeyParts {
        let spk = (self.signed_prekey.0, *self.signed_prekey.1.secret_bytes());
        let prev_spk = self
            .previous_signed_prekey
            .as_ref()
            .map(|(id, k)| (*id, *k.secret_bytes()));
        let otpks = self
            .one_time_prekeys
            .iter()
            .map(|(&id, k)| (id, *k.secret_bytes()))
            .collect();
        ExportedPreKeyParts {
            next_id: self.next_id,
            spk,
            prev_spk,
            otpks,
        }
    }

    pub fn open_for_prekey(
        &mut self,
        prekey_id: u32,
        fallback_device_dh: &DeviceDhKey,
        prologue: &[u8; 67],
        ciphertext: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), CryptoError> {
        if prekey_id == 0 {
            return open_offline_noise_x(fallback_device_dh, prologue, ciphertext);
        }
        if prekey_id == self.signed_prekey.0 {
            return open_offline_noise_x(&self.signed_prekey.1, prologue, ciphertext);
        }
        if let Some((prev_id, ref prev_key)) = self.previous_signed_prekey {
            if prekey_id == prev_id {
                return open_offline_noise_x(prev_key, prologue, ciphertext);
            }
        }
        if let Some(otpk) = self.one_time_prekeys.get(&prekey_id) {
            let res = open_offline_noise_x(otpk, prologue, ciphertext)?;
            self.one_time_prekeys.remove(&prekey_id);
            return Ok(res);
        }
        Err(CryptoError::PreKeyNotFound(prekey_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_x_wire_overhead_matches_constant() {
        let alice_dh = DeviceDhKey::generate().unwrap();
        let bob_dh = DeviceDhKey::generate().unwrap();
        let prologue = [7u8; 67];
        let pt = vec![0xA5u8; 300];
        let ct =
            seal_offline_noise_x(&alice_dh, &bob_dh.public_key_bytes(), &prologue, &pt).unwrap();
        assert_eq!(ct.len(), pt.len() + NOISE_X_OVERHEAD);
        let (sender_pub, opened) = open_offline_noise_x(&bob_dh, &prologue, &ct).unwrap();
        assert_eq!(sender_pub, alice_dh.public_key_bytes());
        assert_eq!(opened, pt);
    }

    #[test]
    fn noise_x_offline_roundtrip_and_otpk_single_use_forward_secrecy() {
        let alice_dh = DeviceDhKey::generate().unwrap();
        let bob_dh = DeviceDhKey::generate().unwrap();
        let mut bob_store = LocalPreKeyStore::generate(4).unwrap();
        let otpks = bob_store.one_time_prekeys_public();
        let (otpk_id, otpk_pub) = otpks[0];

        let mut prologue = [0u8; 67];
        prologue[..15].copy_from_slice(b"axon-offline-v1");
        prologue[63..67].copy_from_slice(&otpk_id.to_be_bytes());

        let ct =
            seal_offline_noise_x(&alice_dh, &otpk_pub, &prologue, b"secret offline dm").unwrap();
        let (sender_pub, pt) = bob_store
            .open_for_prekey(otpk_id, &bob_dh, &prologue, &ct)
            .unwrap();
        assert_eq!(sender_pub, alice_dh.public_key_bytes());
        assert_eq!(pt, b"secret offline dm");

        assert!(matches!(
            bob_store.open_for_prekey(otpk_id, &bob_dh, &prologue, &ct),
            Err(CryptoError::PreKeyNotFound(id)) if id == otpk_id
        ));
    }

    #[test]
    fn noise_x_rejects_tampered_prologue() {
        let alice_dh = DeviceDhKey::generate().unwrap();
        let bob_dh = DeviceDhKey::generate().unwrap();
        let mut bob_store = LocalPreKeyStore::generate(2).unwrap();
        let (spk_id, spk_pub) = bob_store.signed_prekey_public();

        let mut prologue = [0u8; 67];
        prologue[..15].copy_from_slice(b"axon-offline-v1");
        let ct = seal_offline_noise_x(&alice_dh, &spk_pub, &prologue, b"payload").unwrap();

        let mut tampered = prologue;
        tampered[20] ^= 0xFF;
        assert!(bob_store
            .open_for_prekey(spk_id, &bob_dh, &tampered, &ct)
            .is_err());
    }
}

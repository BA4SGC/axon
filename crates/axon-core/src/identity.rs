use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use axon_crypto::{
    derive_device_id, derive_user_id, verify_ed25519, DeviceDhKey, DeviceKeyPair, DeviceSignKey,
    UserRootKey,
};
use axon_transport::RelayAuthSigner;
use axon_wire::{DeviceCert, DeviceId, DeviceRevocation, DeviceRole, UserId, DEVICE_CERT_VERSION};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::CoreError;

const CLOCK_SKEW_SECS: u64 = 300;

#[derive(Debug)]
pub struct UserIdentity {
    root_key: UserRootKey,
}

impl UserIdentity {
    pub fn generate() -> Result<Self, CoreError> {
        Ok(Self {
            root_key: UserRootKey::generate()?,
        })
    }

    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            root_key: UserRootKey::from_secret_bytes(bytes),
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.root_key.secret_bytes()
    }

    pub fn user_id(&self) -> UserId {
        UserId::from_bytes(self.root_key.user_id())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.root_key.public_key_bytes()
    }

    pub fn sign_device_cert(
        &self,
        device_sign_pub: [u8; 32],
        device_dh_pub: [u8; 32],
        role: DeviceRole,
        valid_for_secs: u64,
        cert_seq: u64,
    ) -> DeviceCert {
        let now = unix_now();
        let user_id = self.user_id();
        let device_id = DeviceId::from_bytes(derive_device_id(&device_sign_pub));
        let mut cert = DeviceCert {
            version: DEVICE_CERT_VERSION,
            user_id,
            device_id,
            device_sign_pub,
            device_dh_pub,
            device_role: role.as_u8(),
            issued_at: now.saturating_sub(5),
            expires_at: now.saturating_add(valid_for_secs),
            cert_seq,
            sig: [0u8; 64],
        };
        let sb = cert.signing_bytes();
        cert.sig = self.root_key.sign(&sb);
        cert
    }

    pub fn sign_device_revocation(
        &self,
        revoked_device_id: DeviceId,
        seq: u64,
    ) -> DeviceRevocation {
        let now = unix_now();
        let mut rev = DeviceRevocation {
            user_id: self.user_id(),
            revoked_device_id,
            seq,
            timestamp: now,
            sig: [0u8; 64],
        };
        let sb = rev.signing_bytes();
        rev.sig = self.root_key.sign(&sb);
        rev
    }

    pub fn provision_device(
        &self,
        role: DeviceRole,
        valid_for_secs: u64,
        cert_seq: u64,
    ) -> Result<DeviceIdentity, CoreError> {
        let keys = DeviceKeyPair::generate()?;
        let cert = self.sign_device_cert(
            keys.sign.public_key_bytes(),
            keys.dh.public_key_bytes(),
            role,
            valid_for_secs,
            cert_seq,
        );
        Ok(DeviceIdentity {
            user_pub_key: self.public_key_bytes(),
            keys,
            cert,
        })
    }

    pub fn to_persisted(&self) -> PersistedUserRoot {
        let secret = self.secret_bytes();
        PersistedUserRoot {
            user_id: self.user_id().to_string(),
            user_secret_hex: HEXLOWER.encode(&*secret),
        }
    }

    pub fn from_persisted(p: &PersistedUserRoot) -> Result<Self, CoreError> {
        let bytes = decode_hex_32(&p.user_secret_hex)?;
        Ok(Self::from_secret_bytes(&bytes))
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), CoreError> {
        let persisted = self.to_persisted();
        write_secret_toml(path, &persisted)
    }

    pub fn load_from_file(path: &Path) -> Result<Self, CoreError> {
        let raw = std::fs::read_to_string(path)?;
        let p: PersistedUserRoot =
            toml::from_str(&raw).map_err(|e| CoreError::Serde(e.to_string()))?;
        Self::from_persisted(&p)
    }
}

#[derive(Debug)]
pub struct DeviceIdentity {
    pub user_pub_key: [u8; 32],
    pub keys: DeviceKeyPair,
    pub cert: DeviceCert,
}

impl DeviceIdentity {
    pub fn user_id(&self) -> UserId {
        self.cert.user_id
    }

    pub fn device_id(&self) -> DeviceId {
        self.cert.device_id
    }

    pub fn to_persisted(&self) -> PersistedDeviceBundle {
        let sign_sec = self.keys.sign.secret_bytes();
        let dh_sec = self.keys.dh.secret_bytes();
        PersistedDeviceBundle {
            user_id: self.user_id().to_string(),
            device_id: self.device_id().to_string(),
            user_pub_hex: HEXLOWER.encode(&self.user_pub_key),
            device_sign_secret_hex: HEXLOWER.encode(&*sign_sec),
            device_dh_secret_hex: HEXLOWER.encode(&*dh_sec),
            device_role: self.cert.device_role,
            issued_at: self.cert.issued_at,
            expires_at: self.cert.expires_at,
            cert_seq: self.cert.cert_seq,
            cert_sig_hex: HEXLOWER.encode(&self.cert.sig),
        }
    }

    pub fn from_persisted(p: &PersistedDeviceBundle) -> Result<Self, CoreError> {
        let user_pub_key = decode_hex_32(&p.user_pub_hex)?;
        let sign_sec = Zeroizing::new(decode_hex_32(&p.device_sign_secret_hex)?);
        let dh_sec = Zeroizing::new(decode_hex_32(&p.device_dh_secret_hex)?);
        let sig = decode_hex_64(&p.cert_sig_hex)?;

        let sign = DeviceSignKey::from_secret_bytes(&sign_sec);
        let dh = DeviceDhKey::from_secret_bytes(&dh_sec);
        let user_id = UserId::from_bytes(derive_user_id(&user_pub_key));
        let device_id = DeviceId::from_bytes(sign.device_id());

        let cert = DeviceCert {
            version: DEVICE_CERT_VERSION,
            user_id,
            device_id,
            device_sign_pub: sign.public_key_bytes(),
            device_dh_pub: dh.public_key_bytes(),
            device_role: p.device_role,
            issued_at: p.issued_at,
            expires_at: p.expires_at,
            cert_seq: p.cert_seq,
            sig,
        };
        verify_device_cert_wire(&user_pub_key, &cert, unix_now())?;

        Ok(Self {
            user_pub_key,
            keys: DeviceKeyPair { sign, dh },
            cert,
        })
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), CoreError> {
        let persisted = self.to_persisted();
        write_secret_toml(path, &persisted)
    }

    pub fn load_from_file(path: &Path) -> Result<Self, CoreError> {
        let raw = std::fs::read_to_string(path)?;
        let p: PersistedDeviceBundle =
            toml::from_str(&raw).map_err(|e| CoreError::Serde(e.to_string()))?;
        Self::from_persisted(&p)
    }

    pub fn export_contact_card(
        &self,
        display_name: impl Into<String>,
    ) -> Result<ContactCard, CoreError> {
        let cert_cbor = axon_wire::cbor::encode_cbor(&self.cert)?;
        Ok(ContactCard {
            display_name: display_name.into(),
            user_id: self.user_id().to_string(),
            device_id: self.device_id().to_string(),
            user_pub_key_hex: HEXLOWER.encode(&self.user_pub_key),
            device_cert_cbor_hex: HEXLOWER.encode(&cert_cbor),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactCard {
    pub display_name: String,
    pub user_id: String,
    pub device_id: String,
    pub user_pub_key_hex: String,
    pub device_cert_cbor_hex: String,
}

impl ContactCard {
    pub fn save_to_file(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let body = toml::to_string_pretty(self).map_err(|e| CoreError::Serde(e.to_string()))?;
        std::fs::write(path, body)?;
        Ok(())
    }

    pub fn load_from_file(path: &Path) -> Result<Self, CoreError> {
        let raw = std::fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| CoreError::Serde(e.to_string()))
    }

    pub fn decode_verified(&self) -> Result<([u8; 32], DeviceCert), CoreError> {
        let pub_raw = HEXLOWER
            .decode(self.user_pub_key_hex.trim().to_ascii_lowercase().as_bytes())
            .map_err(|e| CoreError::Serde(e.to_string()))?;
        let user_pub_key: [u8; 32] = pub_raw
            .try_into()
            .map_err(|_| CoreError::Serde("user_pub_key_hex must be 32 bytes".to_string()))?;
        let cert_raw = HEXLOWER
            .decode(
                self.device_cert_cbor_hex
                    .trim()
                    .to_ascii_lowercase()
                    .as_bytes(),
            )
            .map_err(|e| CoreError::Serde(e.to_string()))?;
        let cert: DeviceCert = axon_wire::cbor::decode_cbor(&cert_raw)?;
        verify_device_cert_wire(&user_pub_key, &cert, unix_now())?;
        Ok((user_pub_key, cert))
    }
}

impl RelayAuthSigner for DeviceIdentity {
    fn user_pub_key(&self) -> [u8; 32] {
        self.user_pub_key
    }

    fn device_cert(&self) -> DeviceCert {
        self.cert.clone()
    }

    fn sign_relay_auth(&self, signing_bytes: &[u8]) -> [u8; 64] {
        self.keys.sign.sign(signing_bytes)
    }

    fn verify_relay_challenge(
        &self,
        relay_pub_key: &[u8; 32],
        signing_bytes: &[u8],
        sig: &[u8; 64],
    ) -> bool {
        verify_ed25519(relay_pub_key, signing_bytes, sig).is_ok()
    }
}

#[derive(Debug, Clone)]
pub struct PeerIdentity {
    pub user_id: UserId,
    pub device_id: DeviceId,
    pub user_pub_key: [u8; 32],
    pub device_cert: DeviceCert,
}

pub fn verify_device_cert_wire(
    user_pub_key: &[u8; 32],
    cert: &DeviceCert,
    now_unix: u64,
) -> Result<(), CoreError> {
    if cert.version != DEVICE_CERT_VERSION {
        return Err(CoreError::InvalidCertificate(
            "unsupported DeviceCert version".to_string(),
        ));
    }
    cert.role()
        .map_err(|e| CoreError::InvalidCertificate(e.to_string()))?;
    if UserId::from_bytes(derive_user_id(user_pub_key)) != cert.user_id {
        return Err(CoreError::InvalidCertificate(
            "user_id does not match user_pub_key".to_string(),
        ));
    }
    if DeviceId::from_bytes(derive_device_id(&cert.device_sign_pub)) != cert.device_id {
        return Err(CoreError::InvalidCertificate(
            "device_id does not match device_sign_pub".to_string(),
        ));
    }
    if cert.issued_at > now_unix.saturating_add(CLOCK_SKEW_SECS) {
        return Err(CoreError::InvalidCertificate(
            "DeviceCert issued_at is in the future".to_string(),
        ));
    }
    if cert.expires_at.saturating_add(CLOCK_SKEW_SECS) < now_unix {
        return Err(CoreError::InvalidCertificate(
            "DeviceCert has expired".to_string(),
        ));
    }
    let sb = cert.signing_bytes();
    verify_ed25519(user_pub_key, &sb, &cert.sig)
        .map_err(|_| CoreError::InvalidCertificate("invalid Ed25519 signature".to_string()))?;
    Ok(())
}

pub fn verify_revocation_wire(
    user_pub_key: &[u8; 32],
    rev: &DeviceRevocation,
) -> Result<(), CoreError> {
    if UserId::from_bytes(derive_user_id(user_pub_key)) != rev.user_id {
        return Err(CoreError::InvalidCertificate(
            "revocation user_id mismatch".to_string(),
        ));
    }
    let sb = rev.signing_bytes();
    verify_ed25519(user_pub_key, &sb, &rev.sig)
        .map_err(|_| CoreError::InvalidCertificate("revocation signature invalid".to_string()))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedUserRoot {
    pub user_id: String,
    pub user_secret_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedDeviceBundle {
    pub user_id: String,
    pub device_id: String,
    pub user_pub_hex: String,
    pub device_sign_secret_hex: String,
    pub device_dh_secret_hex: String,
    pub device_role: u8,
    pub issued_at: u64,
    pub expires_at: u64,
    pub cert_seq: u64,
    pub cert_sig_hex: String,
}

fn write_secret_toml<T: Serialize>(path: &Path, val: &T) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let content = toml::to_string_pretty(val).map_err(|e| CoreError::Serde(e.to_string()))?;
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], CoreError> {
    let bytes = HEXLOWER
        .decode(hex.trim().to_ascii_lowercase().as_bytes())
        .map_err(|e| CoreError::Serde(format!("invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| CoreError::Serde("expected 32-byte hex string".to_string()))
}

fn decode_hex_64(hex: &str) -> Result<[u8; 64], CoreError> {
    let bytes = HEXLOWER
        .decode(hex.trim().to_ascii_lowercase().as_bytes())
        .map_err(|e| CoreError::Serde(format!("invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| CoreError::Serde("expected 64-byte hex string".to_string()))
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

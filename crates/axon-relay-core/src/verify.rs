use axon_wire::{
    relay_auth_signing_bytes, DeviceCert, DeviceId, DeviceRevocation, UserId, DEVICE_CERT_VERSION,
};
use ed25519_dalek::{Signature, VerifyingKey};

const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;

/// Derive `UserId` = `BLAKE3("axon-user-v1" || user_sign_pub)[0..16]`.
pub fn derive_user_id(user_sign_pub: &[u8; 32]) -> UserId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"axon-user-v1");
    hasher.update(user_sign_pub);
    let hash = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    UserId::from_bytes(id)
}

/// Derive `DeviceId` = `BLAKE3("axon-dev-v1" || device_sign_pub)[0..16]`.
pub fn derive_device_id(device_sign_pub: &[u8; 32]) -> DeviceId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"axon-dev-v1");
    hasher.update(device_sign_pub);
    let hash = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    DeviceId::from_bytes(id)
}

pub fn verify_ed25519_strict(pub_key: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pub_key) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(message, &signature).is_ok()
}

/// Verify `DeviceCert` structural integrity, ID derivations, validity window, and Ed25519 signature.
pub fn verify_device_cert(
    user_pub_key: &[u8; 32],
    cert: &DeviceCert,
    now_unix: u64,
) -> Result<(), &'static str> {
    if cert.version != DEVICE_CERT_VERSION {
        return Err("unsupported DeviceCert version");
    }
    if cert.role().is_err() {
        return Err("invalid DeviceRole in DeviceCert");
    }
    if derive_user_id(user_pub_key) != cert.user_id {
        return Err("user_id does not match user_pub_key");
    }
    if derive_device_id(&cert.device_sign_pub) != cert.device_id {
        return Err("device_id does not match device_sign_pub");
    }
    if cert.issued_at > now_unix.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
        return Err("DeviceCert issued_at is in the future");
    }
    if cert.expires_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) < now_unix {
        return Err("DeviceCert has expired");
    }
    let signing_bytes = cert.signing_bytes();
    if !verify_ed25519_strict(user_pub_key, &signing_bytes, &cert.sig) {
        return Err("DeviceCert Ed25519 signature invalid");
    }
    Ok(())
}

/// Verify `DeviceRevocation` signature against `user_pub_key`.
pub fn verify_revocation_sig(
    user_pub_key: &[u8; 32],
    rev: &DeviceRevocation,
) -> Result<(), &'static str> {
    if derive_user_id(user_pub_key) != rev.user_id {
        return Err("revocation user_id mismatch");
    }
    let signing_bytes = rev.signing_bytes();
    if !verify_ed25519_strict(user_pub_key, &signing_bytes, &rev.sig) {
        return Err("DeviceRevocation Ed25519 signature invalid");
    }
    Ok(())
}

/// Verify `RelayAuth` client challenge-response Ed25519 signature.
pub fn verify_client_auth_sig(
    device_sign_pub: &[u8; 32],
    challenge_nonce: &[u8; 32],
    relay_pub_key: &[u8; 32],
    client_device_id: DeviceId,
    client_sig: &[u8; 64],
) -> bool {
    let msg = relay_auth_signing_bytes(challenge_nonce, relay_pub_key, client_device_id);
    verify_ed25519_strict(device_sign_pub, &msg, client_sig)
}

use std::collections::{HashMap, HashSet};
use std::fmt;

use axon_wire::{
    relay_challenge_signing_bytes, DeviceId, DeviceRevocation, MsgId, Priority, RelayAuth,
    RelayAuthStatus, RelayChallenge, RelayRevokeStatus, RouteUnicast, UserId,
    RELAY_MAX_FRAME_PAYLOAD,
};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

use crate::mailbox::{MailboxQuota, OfflineMailbox, StoredMailboxItem};
use crate::rate_limit::TokenBucket;
use crate::verify::{verify_client_auth_sig, verify_device_cert, verify_revocation_sig};
use crate::RelayCoreError;

pub struct RelayIdentityKey {
    signing: SigningKey,
}

impl fmt::Debug for RelayIdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayIdentityKey")
            .field("pub_key", &self.public_key_bytes())
            .finish_non_exhaustive()
    }
}

impl RelayIdentityKey {
    pub fn generate() -> Result<Self, RelayCoreError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|e| RelayCoreError::Random(e.to_string()))?;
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

    pub fn issue_challenge(
        &self,
        client_device_id: DeviceId,
        relay_timestamp: u64,
    ) -> Result<RelayChallenge, RelayCoreError> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|e| RelayCoreError::Random(e.to_string()))?;
        let signing_bytes =
            relay_challenge_signing_bytes(&nonce, client_device_id, relay_timestamp);
        let relay_sig = self.signing.sign(&signing_bytes).to_bytes();
        Ok(RelayChallenge {
            challenge_nonce: nonce,
            relay_pub_key: self.public_key_bytes(),
            relay_timestamp,
            relay_sig,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct QuotaTemplate {
    pub max_devices: usize,
    pub p3_rate_limit_bps: u32,
    pub max_frame_payload: u32,
    pub mailbox: MailboxQuota,
}

impl Default for QuotaTemplate {
    fn default() -> Self {
        Self {
            max_devices: 10,
            p3_rate_limit_bps: 120_000,
            max_frame_payload: RELAY_MAX_FRAME_PAYLOAD as u32,
            mailbox: MailboxQuota::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InviteSpec {
    pub quota: QuotaTemplate,
    pub remaining_uses: u32,
}

#[derive(Debug)]
struct RegisteredUser {
    user_pub_key: [u8; 32],
    quota: QuotaTemplate,
    online_devices: HashSet<DeviceId>,
    revoked_devices: HashSet<DeviceId>,
    last_revoke_seq: u64,
    p3_bucket: TokenBucket,
}

#[derive(Debug, Clone, Default)]
pub struct RelayMetrics {
    pub frames_forwarded: [u64; 4],
    pub frames_dropped_busy: u64,
    pub frames_dropped_rate_limited: u64,
    pub spoofed_source_disconnects: u64,
    pub revocations_applied: u64,
    pub mailbox_stored: u64,
    pub mailbox_delivered: u64,
    pub mailbox_acked: u64,
}

#[derive(Debug, Clone)]
pub struct AuthOutcome {
    pub user_id: UserId,
    pub device_id: DeviceId,
    pub quota: QuotaTemplate,
    pub newly_registered: bool,
}

pub struct RelayState {
    identity: RelayIdentityKey,
    invites: HashMap<String, InviteSpec>,
    users: HashMap<UserId, RegisteredUser>,
    device_to_user: HashMap<DeviceId, UserId>,
    mailbox: OfflineMailbox,
    pub metrics: RelayMetrics,
}

impl RelayState {
    pub fn new(identity: RelayIdentityKey) -> Self {
        Self {
            identity,
            invites: HashMap::new(),
            users: HashMap::new(),
            device_to_user: HashMap::new(),
            mailbox: OfflineMailbox::new(),
            metrics: RelayMetrics::default(),
        }
    }

    pub fn restore_user(
        &mut self,
        user_id: UserId,
        user_pub_key: [u8; 32],
        quota: QuotaTemplate,
        last_revoke_seq: u64,
        revoked_devices: HashSet<DeviceId>,
    ) {
        let p3_cap = (quota.p3_rate_limit_bps as f64).max(32_768.0);
        self.users.insert(
            user_id,
            RegisteredUser {
                user_pub_key,
                quota,
                online_devices: HashSet::new(),
                revoked_devices,
                last_revoke_seq,
                p3_bucket: TokenBucket::new(p3_cap, quota.p3_rate_limit_bps as f64),
            },
        );
    }

    pub fn restore_mailbox_item(&mut self, item: StoredMailboxItem) {
        self.mailbox.load_item(item);
    }

    pub fn relay_pub_key(&self) -> [u8; 32] {
        self.identity.public_key_bytes()
    }

    pub fn add_invite(&mut self, code: impl Into<String>, quota: QuotaTemplate, uses: u32) {
        self.invites.insert(
            code.into(),
            InviteSpec {
                quota,
                remaining_uses: uses,
            },
        );
    }

    pub fn issue_challenge(
        &self,
        client_device_id: DeviceId,
        now_unix: u64,
    ) -> Result<RelayChallenge, RelayCoreError> {
        self.identity.issue_challenge(client_device_id, now_unix)
    }

    pub fn authenticate_device(
        &mut self,
        expected_device_id: DeviceId,
        challenge_nonce: &[u8; 32],
        auth: &RelayAuth,
        now_unix: u64,
    ) -> Result<AuthOutcome, RelayCoreError> {
        let cert = &auth.device_cert;
        if cert.device_id != expected_device_id {
            return Err(RelayCoreError::AuthRejected {
                status: RelayAuthStatus::InvalidCert,
                reason: "DeviceCert device_id does not match RELAY_HELLO".to_string(),
            });
        }

        verify_device_cert(&auth.user_pub_key, cert, now_unix).map_err(|reason| {
            RelayCoreError::AuthRejected {
                status: RelayAuthStatus::InvalidCert,
                reason: reason.to_string(),
            }
        })?;

        if !verify_client_auth_sig(
            &cert.device_sign_pub,
            challenge_nonce,
            &self.identity.public_key_bytes(),
            cert.device_id,
            &auth.client_sig,
        ) {
            return Err(RelayCoreError::AuthRejected {
                status: RelayAuthStatus::InvalidSig,
                reason: "client challenge signature invalid".to_string(),
            });
        }

        let user_id = cert.user_id;
        let device_id = cert.device_id;

        if let Some(user) = self.users.get_mut(&user_id) {
            if user.user_pub_key != auth.user_pub_key {
                return Err(RelayCoreError::AuthRejected {
                    status: RelayAuthStatus::InvalidCert,
                    reason: "user public key mismatch".to_string(),
                });
            }
            if user.revoked_devices.contains(&device_id) {
                return Err(RelayCoreError::AuthRejected {
                    status: RelayAuthStatus::DeviceRevoked,
                    reason: "device has been revoked".to_string(),
                });
            }
            if !user.online_devices.contains(&device_id)
                && user.online_devices.len() >= user.quota.max_devices
            {
                return Err(RelayCoreError::AuthRejected {
                    status: RelayAuthStatus::DeviceLimitExceeded,
                    reason: "maximum online devices per user reached".to_string(),
                });
            }
            user.online_devices.insert(device_id);
            self.device_to_user.insert(device_id, user_id);
            return Ok(AuthOutcome {
                user_id,
                device_id,
                quota: user.quota,
                newly_registered: false,
            });
        }

        let invite_code =
            auth.invite_code
                .as_deref()
                .ok_or_else(|| RelayCoreError::AuthRejected {
                    status: RelayAuthStatus::InvalidInvite,
                    reason: "invite code required for new user registration".to_string(),
                })?;

        let quota = match self.invites.get_mut(invite_code) {
            Some(spec) if spec.remaining_uses > 0 => {
                spec.remaining_uses -= 1;
                let q = spec.quota;
                if spec.remaining_uses == 0 {
                    self.invites.remove(invite_code);
                }
                q
            }
            _ => {
                return Err(RelayCoreError::AuthRejected {
                    status: RelayAuthStatus::InvalidInvite,
                    reason: "invite code invalid or exhausted".to_string(),
                });
            }
        };

        let mut online_devices = HashSet::new();
        online_devices.insert(device_id);
        let p3_cap = (quota.p3_rate_limit_bps as f64).max(32_768.0);
        self.users.insert(
            user_id,
            RegisteredUser {
                user_pub_key: auth.user_pub_key,
                quota,
                online_devices,
                revoked_devices: HashSet::new(),
                last_revoke_seq: 0,
                p3_bucket: TokenBucket::new(p3_cap, quota.p3_rate_limit_bps as f64),
            },
        );
        self.device_to_user.insert(device_id, user_id);

        Ok(AuthOutcome {
            user_id,
            device_id,
            quota,
            newly_registered: true,
        })
    }

    pub fn mark_disconnected(&mut self, device_id: DeviceId) {
        if let Some(user_id) = self.device_to_user.get(&device_id).copied() {
            if let Some(user) = self.users.get_mut(&user_id) {
                user.online_devices.remove(&device_id);
            }
        }
    }

    pub fn validate_unicast_source(
        &mut self,
        authenticated_device: DeviceId,
        route: &RouteUnicast,
    ) -> Result<(), RelayCoreError> {
        if route.source_device_id != authenticated_device {
            self.metrics.spoofed_source_disconnects += 1;
            return Err(RelayCoreError::SpoofedSource {
                expected: authenticated_device,
                actual: route.source_device_id,
            });
        }
        Ok(())
    }

    pub fn check_p3_rate_limit(&mut self, sender_device: DeviceId, payload_bytes: usize) -> bool {
        let Some(user_id) = self.device_to_user.get(&sender_device).copied() else {
            return false;
        };
        let Some(user) = self.users.get_mut(&user_id) else {
            return false;
        };
        let allowed = user.p3_bucket.try_consume(payload_bytes as f64);
        if !allowed {
            self.metrics.frames_dropped_rate_limited += 1;
        }
        allowed
    }

    pub fn apply_revocation(
        &mut self,
        caller_user_id: UserId,
        rev: &DeviceRevocation,
    ) -> Result<DeviceId, RelayCoreError> {
        if rev.user_id != caller_user_id {
            return Err(RelayCoreError::RevokeRejected {
                status: RelayRevokeStatus::Unauthorized,
                reason: "cannot revoke devices belonging to another user".to_string(),
            });
        }
        let user =
            self.users
                .get_mut(&caller_user_id)
                .ok_or_else(|| RelayCoreError::RevokeRejected {
                    status: RelayRevokeStatus::Unauthorized,
                    reason: "user not registered".to_string(),
                })?;

        verify_revocation_sig(&user.user_pub_key, rev).map_err(|reason| {
            RelayCoreError::RevokeRejected {
                status: RelayRevokeStatus::InvalidSig,
                reason: reason.to_string(),
            }
        })?;

        if rev.seq <= user.last_revoke_seq {
            return Err(RelayCoreError::RevokeRejected {
                status: RelayRevokeStatus::StaleSeq,
                reason: format!(
                    "revocation seq {} must exceed previous {}",
                    rev.seq, user.last_revoke_seq
                ),
            });
        }

        user.last_revoke_seq = rev.seq;
        user.revoked_devices.insert(rev.revoked_device_id);
        user.online_devices.remove(&rev.revoked_device_id);
        self.mailbox.purge_device(rev.revoked_device_id);
        self.metrics.revocations_applied += 1;

        Ok(rev.revoked_device_id)
    }

    pub fn is_device_revoked(&self, user_id: UserId, device_id: DeviceId) -> bool {
        self.users
            .get(&user_id)
            .map(|u| u.revoked_devices.contains(&device_id))
            .unwrap_or(false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_offline_frame(
        &mut self,
        sender_user_id: UserId,
        target_device_id: DeviceId,
        msg_id: MsgId,
        priority: Priority,
        raw_route_payload: Vec<u8>,
        ttl_sec: u32,
        now_unix: u64,
    ) -> Result<StoredMailboxItem, RelayCoreError> {
        let quota_user_id = self
            .device_to_user
            .get(&target_device_id)
            .copied()
            .unwrap_or(sender_user_id);
        let quota = self
            .users
            .get(&quota_user_id)
            .map(|u| u.quota.mailbox)
            .unwrap_or_default();
        let item = self.mailbox.store(
            quota_user_id,
            target_device_id,
            msg_id,
            priority,
            raw_route_payload,
            ttl_sec,
            now_unix,
            quota,
        )?;
        self.metrics.mailbox_stored += 1;
        Ok(item)
    }

    pub fn pull_mailbox(
        &mut self,
        target_device_id: DeviceId,
        after_seq: Option<u64>,
        limit: u32,
        now_unix: u64,
    ) -> (Vec<StoredMailboxItem>, bool, u64, u32) {
        let res = self
            .mailbox
            .pull(target_device_id, after_seq, limit, now_unix);
        self.metrics.mailbox_delivered += res.0.len() as u64;
        res
    }

    pub fn ack_mailbox(
        &mut self,
        target_device_id: DeviceId,
        msg_ids: &[MsgId],
        now_unix: u64,
    ) -> (u32, u32) {
        let res = self.mailbox.ack(target_device_id, msg_ids, now_unix);
        self.metrics.mailbox_acked += res.0 as u64;
        res
    }

    pub fn pending_mailbox_count(&mut self, target_device_id: DeviceId, now_unix: u64) -> u32 {
        self.mailbox.pending_count(target_device_id, now_unix)
    }
}

#[cfg(test)]
mod tests {
    use axon_wire::{
        relay_auth_signing_bytes, DeviceCert, DeviceRole, EncMode, MsgId, DEVICE_CERT_VERSION,
    };

    use super::*;
    use crate::verify::{derive_device_id, derive_user_id};

    fn make_signed_device(
        user_sk: &SigningKey,
        dev_sk: &SigningKey,
        now: u64,
    ) -> (UserId, DeviceId, DeviceCert) {
        let user_pub = user_sk.verifying_key().to_bytes();
        let dev_pub = dev_sk.verifying_key().to_bytes();
        let user_id = derive_user_id(&user_pub);
        let device_id = derive_device_id(&dev_pub);
        let mut cert = DeviceCert {
            version: DEVICE_CERT_VERSION,
            user_id,
            device_id,
            device_sign_pub: dev_pub,
            device_dh_pub: [0x22; 32],
            device_role: DeviceRole::Client.as_u8(),
            issued_at: now - 10,
            expires_at: now + 3600,
            cert_seq: 1,
            sig: [0u8; 64],
        };
        let sb = cert.signing_bytes();
        cert.sig = user_sk.sign(&sb).to_bytes();
        (user_id, device_id, cert)
    }

    #[test]
    fn invite_auth_spoof_rejection_and_revocation_flow() {
        let now = 1_750_000_000;
        let relay_key = RelayIdentityKey::generate().unwrap();
        let mut state = RelayState::new(relay_key);
        state.add_invite("INV-123", QuotaTemplate::default(), 1);

        let user_sk = SigningKey::from_bytes(&[0x11; 32]);
        let dev1_sk = SigningKey::from_bytes(&[0x21; 32]);
        let dev2_sk = SigningKey::from_bytes(&[0x22; 32]);

        let (user_id, dev1_id, cert1) = make_signed_device(&user_sk, &dev1_sk, now);
        let (_, dev2_id, cert2) = make_signed_device(&user_sk, &dev2_sk, now);

        let ch = state.issue_challenge(dev1_id, now).unwrap();
        let auth_msg = relay_auth_signing_bytes(&ch.challenge_nonce, &ch.relay_pub_key, dev1_id);
        let client_sig = dev1_sk.sign(&auth_msg).to_bytes();
        let bad_auth = RelayAuth {
            user_pub_key: user_sk.verifying_key().to_bytes(),
            device_cert: cert1.clone(),
            client_sig,
            invite_code: None,
        };
        assert!(matches!(
            state.authenticate_device(dev1_id, &ch.challenge_nonce, &bad_auth, now),
            Err(RelayCoreError::AuthRejected {
                status: RelayAuthStatus::InvalidInvite,
                ..
            })
        ));

        let ok_auth = RelayAuth {
            invite_code: Some("INV-123".to_string()),
            ..bad_auth
        };
        assert!(state
            .authenticate_device(dev1_id, &ch.challenge_nonce, &ok_auth, now)
            .is_ok());

        let ch2 = state.issue_challenge(dev2_id, now).unwrap();
        let auth_msg2 = relay_auth_signing_bytes(&ch2.challenge_nonce, &ch2.relay_pub_key, dev2_id);
        let auth2 = RelayAuth {
            user_pub_key: user_sk.verifying_key().to_bytes(),
            device_cert: cert2.clone(),
            client_sig: dev2_sk.sign(&auth_msg2).to_bytes(),
            invite_code: None,
        };
        assert!(state
            .authenticate_device(dev2_id, &ch2.challenge_nonce, &auth2, now)
            .is_ok());

        let spoof_route = RouteUnicast {
            source_device_id: dev2_id,
            target_device_id: dev1_id,
            msg_id: MsgId::from_bytes([1; 16]),
            ttl_sec: 0,
            enc_mode: EncMode::NoiseTransport,
            session_epoch: 1,
            nonce: 0,
            ciphertext: vec![1, 2, 3],
        };
        assert!(matches!(
            state.validate_unicast_source(dev1_id, &spoof_route),
            Err(RelayCoreError::SpoofedSource { .. })
        ));

        let mut rev = DeviceRevocation {
            user_id,
            revoked_device_id: dev2_id,
            seq: 1,
            timestamp: now,
            sig: [0u8; 64],
        };
        let rsb = rev.signing_bytes();
        rev.sig = user_sk.sign(&rsb).to_bytes();
        assert_eq!(state.apply_revocation(user_id, &rev).unwrap(), dev2_id);
        assert!(state.is_device_revoked(user_id, dev2_id));

        let ch3 = state.issue_challenge(dev2_id, now).unwrap();
        let auth_msg3 = relay_auth_signing_bytes(&ch3.challenge_nonce, &ch3.relay_pub_key, dev2_id);
        let auth3 = RelayAuth {
            user_pub_key: user_sk.verifying_key().to_bytes(),
            device_cert: cert2,
            client_sig: dev2_sk.sign(&auth_msg3).to_bytes(),
            invite_code: None,
        };
        assert!(matches!(
            state.authenticate_device(dev2_id, &ch3.challenge_nonce, &auth3, now),
            Err(RelayCoreError::AuthRejected {
                status: RelayAuthStatus::DeviceRevoked,
                ..
            })
        ));
    }
}

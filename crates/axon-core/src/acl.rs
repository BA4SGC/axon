use std::collections::{HashMap, HashSet};

use axon_wire::{DeviceId, DeviceRevocation, UserId};
use thiserror::Error;
use tracing::{info, warn};

/// Capability domains strictly matching `docs/03-identity-security-and-acl.md` §4.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    ImDirect,
    ImGroup,
    HostPresence,
    HostTerminalView,
    HostTerminalControl,
    HostAgentChat,
    HostAgentApprove,
    HostFileRw,
}

impl Capability {
    /// Whether cross-user delegation is architecturally permitted (`docs/03` §4.1).
    pub const fn allows_cross_user(self) -> bool {
        !matches!(self, Self::HostAgentApprove | Self::HostFileRw)
    }

    pub const fn is_host_capability(self) -> bool {
        matches!(
            self,
            Self::HostPresence
                | Self::HostTerminalView
                | Self::HostTerminalControl
                | Self::HostAgentChat
                | Self::HostAgentApprove
                | Self::HostFileRw
        )
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AclError {
    #[error("permission denied: user={user} device={device} lacks {capability:?}")]
    PermissionDenied {
        user: UserId,
        device: DeviceId,
        capability: Capability,
    },

    #[error("device {0} is revoked")]
    DeviceRevoked(DeviceId),

    #[error("capability {0:?} is strictly forbidden for cross-user authorization")]
    CrossUserForbidden(Capability),

    #[error("stale revocation sequence {actual} <= {current}")]
    StaleRevocationSeq { actual: u64, current: u64 },
}

/// Tracks revoked devices per user with strictly monotonic sequence numbers.
#[derive(Debug, Default, Clone)]
pub struct RevocationStore {
    revoked: HashMap<UserId, HashSet<DeviceId>>,
    max_seq: HashMap<UserId, u64>,
}

impl RevocationStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a verified `DeviceRevocation`. Caller MUST have verified signature first!
    pub fn record_verified(&mut self, rev: &DeviceRevocation) -> Result<(), AclError> {
        let current = self.max_seq.get(&rev.user_id).copied().unwrap_or(0);
        if rev.seq <= current {
            return Err(AclError::StaleRevocationSeq {
                actual: rev.seq,
                current,
            });
        }
        self.max_seq.insert(rev.user_id, rev.seq);
        self.revoked
            .entry(rev.user_id)
            .or_default()
            .insert(rev.revoked_device_id);
        Ok(())
    }

    pub fn is_revoked(&self, user_id: UserId, device_id: DeviceId) -> bool {
        self.revoked
            .get(&user_id)
            .is_some_and(|set| set.contains(&device_id))
    }
}

/// Local default-deny ACL policy enforced authoritatively on `axond` (`docs/03` §4.2).
///
/// Key security invariants (`SI-3`):
/// - Friends and group members NEVER receive implicit host capabilities.
/// - `HostAgentApprove` and `HostFileRw` are hard-blocked from cross-user grants.
/// - Revoked devices are immediately rejected even if they belong to the host owner.
#[derive(Debug, Clone)]
pub struct AclPolicy {
    owner_user_id: UserId,
    /// Optional explicit allow-list of owner devices; if `None`, all non-revoked owner devices are allowed.
    owner_allowed_devices: Option<HashSet<DeviceId>>,
    /// Explicit cross-user device grants (only for capabilities where `allows_cross_user() == true`).
    cross_user_grants: HashMap<(UserId, DeviceId), HashSet<Capability>>,
    /// Known friends (grants ONLY `ImDirect`, NEVER any `Host*` capability!).
    friends: HashSet<UserId>,
}

impl AclPolicy {
    pub fn new_default_deny(owner_user_id: UserId) -> Self {
        Self {
            owner_user_id,
            owner_allowed_devices: None,
            cross_user_grants: HashMap::new(),
            friends: HashSet::new(),
        }
    }

    pub fn owner_user_id(&self) -> UserId {
        self.owner_user_id
    }

    /// Restrict owner access to a specific set of high-trust device IDs.
    pub fn restrict_owner_devices(&mut self, devices: impl IntoIterator<Item = DeviceId>) {
        self.owner_allowed_devices = Some(devices.into_iter().collect());
    }

    /// Register a friend user (grants ONLY IM messaging, NEVER host access).
    pub fn add_friend(&mut self, friend_user_id: UserId) {
        self.friends.insert(friend_user_id);
    }

    /// Explicitly grant a permitted capability to another user's specific device.
    pub fn grant_cross_user(
        &mut self,
        user_id: UserId,
        device_id: DeviceId,
        cap: Capability,
    ) -> Result<(), AclError> {
        if !cap.allows_cross_user() {
            return Err(AclError::CrossUserForbidden(cap));
        }
        self.cross_user_grants
            .entry((user_id, device_id))
            .or_default()
            .insert(cap);
        Ok(())
    }

    /// Authoritatively authorize a request from a cryptographically verified `(user_id, device_id)`.
    pub fn authorize(
        &self,
        revocations: &RevocationStore,
        sender_user: UserId,
        sender_device: DeviceId,
        cap: Capability,
        target_resource: &str,
    ) -> Result<(), AclError> {
        if revocations.is_revoked(sender_user, sender_device) {
            warn!(
                audit = true,
                user = %sender_user,
                device = %sender_device,
                capability = ?cap,
                resource = target_resource,
                decision = "DENY_REVOKED",
                "ACL denied revoked device"
            );
            return Err(AclError::DeviceRevoked(sender_device));
        }

        let allowed = if sender_user == self.owner_user_id {
            match &self.owner_allowed_devices {
                Some(set) => set.contains(&sender_device),
                None => true,
            }
        } else if cap == Capability::ImDirect {
            self.friends.contains(&sender_user)
        } else if cap.allows_cross_user() {
            self.cross_user_grants
                .get(&(sender_user, sender_device))
                .is_some_and(|caps| caps.contains(&cap))
        } else {
            false
        };

        if allowed {
            info!(
                audit = true,
                user = %sender_user,
                device = %sender_device,
                capability = ?cap,
                resource = target_resource,
                decision = "ALLOW",
                "ACL authorized request"
            );
            Ok(())
        } else {
            warn!(
                audit = true,
                user = %sender_user,
                device = %sender_device,
                capability = ?cap,
                resource = target_resource,
                decision = "DENY",
                "ACL rejected unauthorized request"
            );
            Err(AclError::PermissionDenied {
                user: sender_user,
                device: sender_device,
                capability: cap,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friend_has_zero_host_permissions_default_deny() {
        let owner = UserId::from_bytes([1; 16]);
        let owner_dev = DeviceId::from_bytes([10; 16]);
        let friend = UserId::from_bytes([2; 16]);
        let friend_dev = DeviceId::from_bytes([20; 16]);

        let mut acl = AclPolicy::new_default_deny(owner);
        acl.add_friend(friend);
        let rev = RevocationStore::new();

        // Friend CAN send IM direct
        assert!(acl
            .authorize(&rev, friend, friend_dev, Capability::ImDirect, "chat")
            .is_ok());

        // Friend CANNOT touch ANY host capability
        for cap in [
            Capability::HostPresence,
            Capability::HostTerminalView,
            Capability::HostTerminalControl,
            Capability::HostAgentChat,
            Capability::HostAgentApprove,
            Capability::HostFileRw,
        ] {
            assert!(matches!(
                acl.authorize(&rev, friend, friend_dev, cap, "host"),
                Err(AclError::PermissionDenied { .. })
            ));
        }

        // Owner CAN access host
        assert!(acl
            .authorize(
                &rev,
                owner,
                owner_dev,
                Capability::HostTerminalControl,
                "term"
            )
            .is_ok());
    }

    #[test]
    fn forbidden_cross_user_capabilities_cannot_be_granted() {
        let owner = UserId::from_bytes([1; 16]);
        let friend = UserId::from_bytes([2; 16]);
        let friend_dev = DeviceId::from_bytes([20; 16]);
        let mut acl = AclPolicy::new_default_deny(owner);

        assert_eq!(
            acl.grant_cross_user(friend, friend_dev, Capability::HostAgentApprove),
            Err(AclError::CrossUserForbidden(Capability::HostAgentApprove))
        );
        assert_eq!(
            acl.grant_cross_user(friend, friend_dev, Capability::HostFileRw),
            Err(AclError::CrossUserForbidden(Capability::HostFileRw))
        );
        // Explicit read-only view grant works
        assert!(acl
            .grant_cross_user(friend, friend_dev, Capability::HostTerminalView)
            .is_ok());
    }

    #[test]
    fn revoked_owner_device_is_immediately_denied() {
        let owner = UserId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([10; 16]);
        let acl = AclPolicy::new_default_deny(owner);
        let mut rev = RevocationStore::new();
        rev.record_verified(&DeviceRevocation {
            user_id: owner,
            revoked_device_id: dev,
            seq: 1,
            timestamp: 100,
            sig: [0; 64],
        })
        .unwrap();

        assert_eq!(
            acl.authorize(&rev, owner, dev, Capability::HostTerminalControl, "term"),
            Err(AclError::DeviceRevoked(dev))
        );
    }
}

use axon_core::{CoreError, GroupId, UserId};
use axon_crypto::CryptoError;
use axon_wire::WireError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ImError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("wire error: {0}")]
    Wire(#[from] WireError),

    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("TOFU security alert: public key changed for friend {0}")]
    FriendKeyChanged(UserId),

    #[error("user is not in friends list: {0}")]
    NotAFriend(UserId),

    #[error("friend {0} has no registered devices")]
    NoPeerDevices(UserId),

    #[error("group not found: {0}")]
    GroupNotFound(GroupId),

    #[error("sender is not a member of group {0}")]
    NotGroupMember(GroupId),

    #[error("group exceeds v1 maximum size (64 members)")]
    GroupTooLarge,

    #[error("serialization error: {0}")]
    Serde(String),
}

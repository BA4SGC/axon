#![forbid(unsafe_code)]

pub mod error;
pub mod model;
pub mod service;

pub use error::ImError;
pub use model::{FriendContact, GroupState, ImEvent, StoredGroupMember};
pub use service::{dm_conv_id, group_conv_id, ImService};

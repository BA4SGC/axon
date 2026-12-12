use minicbor::{Decode, Encode};

use crate::cbor::fixed_bytes;
use crate::{DeviceCert, DeviceId, GroupId, MsgId, PreKeyBundle, UserId, WireError};

pub mod im_msg {
    pub const FRIEND_REQUEST: u16 = 0x0101;
    pub const CHAT_MESSAGE: u16 = 0x0102;
    pub const CHAT_RECEIPT: u16 = 0x0103;
    pub const GROUP_EVENT: u16 = 0x0104;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ConversationKind {
    Direct = 1,
    Group = 2,
}

impl ConversationKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Direct),
            2 => Ok(Self::Group),
            other => Err(WireError::InvalidEnumValue {
                field: "ConversationKind",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReceiptKind {
    Delivered = 1,
    Read = 2,
}

impl ReceiptKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Delivered),
            2 => Ok(Self::Read),
            other => Err(WireError::InvalidEnumValue {
                field: "ReceiptKind",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum GroupEventKind {
    Create = 1,
    Invite = 2,
    Remove = 3,
    Leave = 4,
    Rename = 5,
}

impl GroupEventKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Create),
            2 => Ok(Self::Invite),
            3 => Ok(Self::Remove),
            4 => Ok(Self::Leave),
            5 => Ok(Self::Rename),
            other => Err(WireError::InvalidEnumValue {
                field: "GroupEventKind",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct FriendRequest {
    #[n(0)]
    #[cbor(with = "fixed_bytes")]
    pub user_pub_key: [u8; 32],
    #[n(1)]
    pub device_cert: DeviceCert,
    #[n(2)]
    pub display_name: String,
    #[n(3)]
    pub greeting: Option<String>,
    #[n(4)]
    pub prekey_bundle: Option<PreKeyBundle>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct FriendAccept {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub accepted: bool,
    #[n(2)]
    #[cbor(with = "fixed_bytes")]
    pub user_pub_key: [u8; 32],
    #[n(3)]
    pub device_cert: DeviceCert,
    #[n(4)]
    pub display_name: String,
    #[n(5)]
    pub prekey_bundle: Option<PreKeyBundle>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ChatMessage {
    #[n(0)]
    pub msg_id: MsgId,
    #[n(1)]
    pub conversation_kind: u8,
    #[n(2)]
    pub group_id: Option<GroupId>,
    #[n(3)]
    pub sender_user_id: UserId,
    #[n(4)]
    pub text: String,
    #[n(5)]
    pub sent_at_ms: u64,
    #[n(6)]
    pub reply_to: Option<MsgId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ChatReceipt {
    #[n(0)]
    pub msg_ids: Vec<MsgId>,
    #[n(1)]
    pub receipt_kind: u8,
    #[n(2)]
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct GroupMember {
    #[n(0)]
    pub user_id: UserId,
    #[n(1)]
    #[cbor(with = "fixed_bytes")]
    pub user_pub_key: [u8; 32],
    #[n(2)]
    pub device_ids: Vec<DeviceId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct GroupEvent {
    #[n(0)]
    pub group_id: GroupId,
    #[n(1)]
    pub event_kind: u8,
    #[n(2)]
    pub group_name: Option<String>,
    #[n(3)]
    pub members: Vec<GroupMember>,
    #[n(4)]
    pub epoch: u64,
    #[n(5)]
    pub actor_user_id: UserId,
}

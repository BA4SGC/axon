use axon_wire::{
    ChatMessage, ChatReceipt, DeviceId, GroupEvent, GroupId, GroupMember, MsgId, UserId,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriendContact {
    pub user_id_b32: String,
    pub user_pub_key: [u8; 32],
    pub display_name: String,
    pub device_ids_b32: Vec<String>,
    pub verified: bool,
}

impl FriendContact {
    pub fn user_id(&self) -> Option<UserId> {
        self.user_id_b32.parse().ok()
    }

    pub fn device_ids(&self) -> Vec<DeviceId> {
        self.device_ids_b32
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredGroupMember {
    pub user_id_b32: String,
    pub user_pub_key: [u8; 32],
    pub device_ids_b32: Vec<String>,
}

impl StoredGroupMember {
    pub fn from_wire(m: &GroupMember) -> Self {
        Self {
            user_id_b32: m.user_id.to_string(),
            user_pub_key: m.user_pub_key,
            device_ids_b32: m.device_ids.iter().map(ToString::to_string).collect(),
        }
    }

    pub fn to_wire(&self) -> Option<GroupMember> {
        Some(GroupMember {
            user_id: self.user_id_b32.parse().ok()?,
            user_pub_key: self.user_pub_key,
            device_ids: self
                .device_ids_b32
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupState {
    pub group_id_b32: String,
    pub name: String,
    pub epoch: u64,
    pub members: Vec<StoredGroupMember>,
}

impl GroupState {
    pub fn group_id(&self) -> Option<GroupId> {
        self.group_id_b32.parse().ok()
    }

    pub fn wire_members(&self) -> Vec<GroupMember> {
        self.members.iter().filter_map(|m| m.to_wire()).collect()
    }

    pub fn contains_user(&self, user_id: UserId) -> bool {
        let target = user_id.to_string();
        self.members.iter().any(|m| m.user_id_b32 == target)
    }
}

#[derive(Debug, Clone)]
pub enum ImEvent {
    FriendRequestReceived {
        from_user: UserId,
        from_device: DeviceId,
        display_name: String,
        greeting: Option<String>,
        safety_code: String,
    },
    FriendAccepted {
        user_id: UserId,
        display_name: String,
        safety_code: String,
    },
    FriendKeyChangeAlert {
        user_id: UserId,
    },
    MessageReceived {
        from_device: DeviceId,
        via_offline: bool,
        message: ChatMessage,
    },
    ReceiptReceived {
        from_user: UserId,
        from_device: DeviceId,
        receipt: ChatReceipt,
    },
    GroupUpdated {
        event: GroupEvent,
    },
    DeliveryQueued {
        msg_id: MsgId,
        device_count: usize,
    },
}

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axon_core::{AxonNode, VerifiedIncoming};
use axon_crypto::{compute_safety_code, derive_user_id};
use axon_wire::cbor::{decode_cbor, encode_cbor};
use axon_wire::{
    im_msg, ChatMessage, ChatReceipt, ConversationKind, DeviceCert, DeviceId, FriendAccept,
    FriendRequest, GroupEvent, GroupEventKind, GroupId, GroupMember, InnerFlags, InnerPacket,
    MsgId, PreKeyBundle, Priority, ReceiptKind, ServiceId, UserId,
};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::error::ImError;
use crate::model::{FriendContact, GroupState, ImEvent, StoredGroupMember};

const NS_FRIENDS: &str = "im_friends";
const NS_GROUPS: &str = "im_groups";
const MAX_GROUP_MEMBERS: usize = 64;
const OFFLINE_TTL_SECS: u32 = 14 * 86_400;

#[derive(Clone)]
pub struct ImService {
    node: AxonNode,
    friends: Arc<Mutex<HashMap<UserId, FriendContact>>>,
    groups: Arc<Mutex<HashMap<GroupId, GroupState>>>,
    events_tx: broadcast::Sender<ImEvent>,
}

impl ImService {
    pub fn start(node: AxonNode) -> Result<Self, ImError> {
        let mut friends_map = HashMap::new();
        for (_k, bytes) in node.list_kv(NS_FRIENDS)? {
            if let Ok(contact) = serde_json::from_slice::<FriendContact>(&bytes) {
                if let Some(uid) = contact.user_id() {
                    let _ = node.with_acl_mut(|acl| acl.add_friend(uid));
                    friends_map.insert(uid, contact);
                }
            }
        }

        let mut groups_map = HashMap::new();
        for (_k, bytes) in node.list_kv(NS_GROUPS)? {
            if let Ok(group) = serde_json::from_slice::<GroupState>(&bytes) {
                if let Some(gid) = group.group_id() {
                    groups_map.insert(gid, group);
                }
            }
        }

        let (events_tx, _) = broadcast::channel(512);
        let rx = node.register_service(ServiceId::Im);

        let svc = Self {
            node,
            friends: Arc::new(Mutex::new(friends_map)),
            groups: Arc::new(Mutex::new(groups_map)),
            events_tx,
        };

        let svc_loop = svc.clone();
        tokio::spawn(async move {
            svc_loop.run_incoming_loop(rx).await;
        });

        Ok(svc)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ImEvent> {
        self.events_tx.subscribe()
    }

    pub fn safety_code_with(&self, peer_user_pub: &[u8; 32]) -> String {
        compute_safety_code(&self.node.user_pub_key(), peer_user_pub)
    }

    pub fn add_friend_contact(
        &self,
        user_pub_key: [u8; 32],
        cert: DeviceCert,
        display_name: String,
        prekey_bundle: Option<PreKeyBundle>,
    ) -> Result<FriendContact, ImError> {
        let user_id = UserId::from_bytes(derive_user_id(&user_pub_key));
        if cert.user_id != user_id {
            return Err(ImError::Core(axon_core::CoreError::InvalidCertificate(
                "friend DeviceCert user_id mismatch".to_string(),
            )));
        }

        let dev_b32 = cert.device_id.to_string();
        let contact = {
            let mut map = self
                .friends
                .lock()
                .map_err(|_| ImError::Core(axon_core::CoreError::Shutdown))?;
            if let Some(existing) = map.get_mut(&user_id) {
                if existing.user_pub_key != user_pub_key {
                    let _ = self
                        .events_tx
                        .send(ImEvent::FriendKeyChangeAlert { user_id });
                    return Err(ImError::FriendKeyChanged(user_id));
                }
                if !existing.device_ids_b32.contains(&dev_b32) {
                    existing.device_ids_b32.push(dev_b32);
                }
                if !display_name.is_empty() {
                    existing.display_name = display_name;
                }
                existing.clone()
            } else {
                let c = FriendContact {
                    user_id_b32: user_id.to_string(),
                    user_pub_key,
                    display_name,
                    device_ids_b32: vec![dev_b32],
                    verified: false,
                };
                map.insert(user_id, c.clone());
                c
            }
        };

        self.node
            .register_peer_contact(user_pub_key, cert, prekey_bundle)?;
        self.node.with_acl_mut(|acl| acl.add_friend(user_id))?;

        let serialized = serde_json::to_vec(&contact).map_err(|e| ImError::Serde(e.to_string()))?;
        self.node
            .store_kv(NS_FRIENDS, &user_id.to_string(), &serialized)?;

        Ok(contact)
    }

    pub fn mark_friend_verified(&self, user_id: UserId) -> Result<(), ImError> {
        let contact = {
            let mut map = self
                .friends
                .lock()
                .map_err(|_| ImError::Core(axon_core::CoreError::Shutdown))?;
            let entry = map.get_mut(&user_id).ok_or(ImError::NotAFriend(user_id))?;
            entry.verified = true;
            entry.clone()
        };
        let serialized = serde_json::to_vec(&contact).map_err(|e| ImError::Serde(e.to_string()))?;
        self.node
            .store_kv(NS_FRIENDS, &user_id.to_string(), &serialized)?;
        Ok(())
    }

    pub fn list_friends(&self) -> Vec<FriendContact> {
        self.friends
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn list_groups(&self) -> Vec<GroupState> {
        self.groups
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn list_messages(
        &self,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ChatMessage>, ImError> {
        let rows = self.node.list_chat_messages(conversation_id, limit)?;
        let mut out = Vec::with_capacity(rows.len());
        for (_mid, _cid, _ts, raw) in rows {
            if let Ok(msg) = decode_cbor::<ChatMessage>(&raw) {
                out.push(msg);
            }
        }
        Ok(out)
    }

    pub fn list_messages_with_conversation(
        &self,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, ChatMessage)>, ImError> {
        let rows = self.node.list_chat_messages(conversation_id, limit)?;
        let mut out = Vec::with_capacity(rows.len());
        for (_mid, cid, _ts, raw) in rows {
            if let Ok(msg) = decode_cbor::<ChatMessage>(&raw) {
                out.push((cid, msg));
            }
        }
        Ok(out)
    }

    pub fn send_friend_request(
        &self,
        target_device: DeviceId,
        display_name: String,
        greeting: Option<String>,
    ) -> Result<MsgId, ImError> {
        let req = FriendRequest {
            user_pub_key: self.node.user_pub_key(),
            device_cert: self.node.device_cert(),
            display_name,
            greeting,
            prekey_bundle: Some(self.node.local_prekey_bundle()?),
        };
        let pkt = InnerPacket {
            service_id: ServiceId::Im,
            msg_type: im_msg::FRIEND_REQUEST,
            flags: InnerFlags::EMPTY,
            seq: self.node.next_seq(),
            body: encode_cbor(&req)?,
        };
        let msg_id = new_msg_id();
        self.node.send_inner_offline_sealed(
            target_device,
            Priority::P2,
            msg_id,
            OFFLINE_TTL_SECS,
            &pkt,
        )?;
        Ok(msg_id)
    }

    pub fn accept_friend_request(
        &self,
        target_device: DeviceId,
        req_seq: u64,
        display_name: String,
    ) -> Result<MsgId, ImError> {
        let accept = FriendAccept {
            req_seq,
            accepted: true,
            user_pub_key: self.node.user_pub_key(),
            device_cert: self.node.device_cert(),
            display_name,
            prekey_bundle: Some(self.node.local_prekey_bundle()?),
        };
        let pkt = InnerPacket {
            service_id: ServiceId::Im,
            msg_type: im_msg::FRIEND_REQUEST,
            flags: InnerFlags::IS_RESPONSE,
            seq: self.node.next_seq(),
            body: encode_cbor(&accept)?,
        };
        let msg_id = new_msg_id();
        self.node.send_inner_offline_sealed(
            target_device,
            Priority::P2,
            msg_id,
            OFFLINE_TTL_SECS,
            &pkt,
        )?;
        Ok(msg_id)
    }

    pub fn send_direct_text(
        &self,
        friend_user_id: UserId,
        text: String,
        reply_to: Option<MsgId>,
    ) -> Result<MsgId, ImError> {
        let devices = {
            let map = self
                .friends
                .lock()
                .map_err(|_| ImError::Core(axon_core::CoreError::Shutdown))?;
            let friend = map
                .get(&friend_user_id)
                .ok_or(ImError::NotAFriend(friend_user_id))?;
            friend.device_ids()
        };
        if devices.is_empty() {
            return Err(ImError::NoPeerDevices(friend_user_id));
        }

        let msg_id = new_msg_id();
        let sent_at_ms = unix_now_ms();
        let chat = ChatMessage {
            msg_id,
            conversation_kind: ConversationKind::Direct.as_u8(),
            group_id: None,
            sender_user_id: self.node.user_id(),
            text,
            sent_at_ms,
            reply_to,
        };
        let body = encode_cbor(&chat)?;
        let conv_id = dm_conv_id(friend_user_id);
        self.node
            .store_chat_message(msg_id, &conv_id, sent_at_ms, &body)?;

        let mut sent_count = 0usize;
        let mut last_err = None;
        for (idx, dev) in devices.into_iter().enumerate() {
            let route_msg_id = if idx == 0 { msg_id } else { new_msg_id() };
            let pkt = InnerPacket {
                service_id: ServiceId::Im,
                msg_type: im_msg::CHAT_MESSAGE,
                flags: InnerFlags::EMPTY,
                seq: self.node.next_seq(),
                body: body.clone(),
            };
            match self.node.send_inner_offline_sealed(
                dev,
                Priority::P2,
                route_msg_id,
                OFFLINE_TTL_SECS,
                &pkt,
            ) {
                Ok(_) => {
                    sent_count += 1;
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if sent_count == 0 {
            if let Some(err) = last_err {
                return Err(err.into());
            }
            return Err(ImError::NoPeerDevices(friend_user_id));
        }
        let _ = self.events_tx.send(ImEvent::DeliveryQueued {
            msg_id,
            device_count: sent_count,
        });
        Ok(msg_id)
    }

    pub fn create_group(
        &self,
        name: String,
        member_users: Vec<UserId>,
    ) -> Result<GroupState, ImError> {
        let mut wire_members = vec![GroupMember {
            user_id: self.node.user_id(),
            user_pub_key: self.node.user_pub_key(),
            device_ids: vec![self.node.device_id()],
        }];

        {
            let friends = self
                .friends
                .lock()
                .map_err(|_| ImError::Core(axon_core::CoreError::Shutdown))?;
            for uid in member_users {
                if uid == self.node.user_id() {
                    continue;
                }
                let f = friends.get(&uid).ok_or(ImError::NotAFriend(uid))?;
                if !wire_members.iter().any(|m| m.user_id == uid) {
                    wire_members.push(GroupMember {
                        user_id: uid,
                        user_pub_key: f.user_pub_key,
                        device_ids: f.device_ids(),
                    });
                }
            }
        }

        if wire_members.len() > MAX_GROUP_MEMBERS {
            return Err(ImError::GroupTooLarge);
        }

        let group_id = GroupId::from_bytes(*Uuid::now_v7().as_bytes());
        let state = GroupState {
            group_id_b32: group_id.to_string(),
            name: name.clone(),
            epoch: 1,
            members: wire_members
                .iter()
                .map(StoredGroupMember::from_wire)
                .collect(),
        };

        self.save_group_state(group_id, &state)?;

        let ev = GroupEvent {
            group_id,
            event_kind: GroupEventKind::Create.as_u8(),
            group_name: Some(name),
            members: wire_members,
            epoch: 1,
            actor_user_id: self.node.user_id(),
        };
        self.fanout_group_event(&ev, &[])?;
        Ok(state)
    }

    pub fn remove_group_member(
        &self,
        group_id: GroupId,
        target_user: UserId,
    ) -> Result<GroupState, ImError> {
        let (updated, removed_devices) = {
            let mut map = self
                .groups
                .lock()
                .map_err(|_| ImError::Core(axon_core::CoreError::Shutdown))?;
            let group = map
                .get_mut(&group_id)
                .ok_or(ImError::GroupNotFound(group_id))?;
            if !group.contains_user(self.node.user_id()) {
                return Err(ImError::NotGroupMember(group_id));
            }
            let target_str = target_user.to_string();
            let mut removed_devs = Vec::new();
            group.members.retain(|m| {
                if m.user_id_b32 == target_str {
                    removed_devs.extend(
                        m.device_ids_b32
                            .iter()
                            .filter_map(|s| s.parse::<DeviceId>().ok()),
                    );
                    false
                } else {
                    true
                }
            });
            group.epoch = group.epoch.saturating_add(1);
            (group.clone(), removed_devs)
        };

        self.save_group_state(group_id, &updated)?;
        let ev = GroupEvent {
            group_id,
            event_kind: GroupEventKind::Remove.as_u8(),
            group_name: Some(updated.name.clone()),
            members: updated.wire_members(),
            epoch: updated.epoch,
            actor_user_id: self.node.user_id(),
        };
        self.fanout_group_event(&ev, &removed_devices)?;
        Ok(updated)
    }

    pub fn send_group_text(
        &self,
        group_id: GroupId,
        text: String,
        reply_to: Option<MsgId>,
    ) -> Result<MsgId, ImError> {
        let target_devices = {
            let map = self
                .groups
                .lock()
                .map_err(|_| ImError::Core(axon_core::CoreError::Shutdown))?;
            let group = map.get(&group_id).ok_or(ImError::GroupNotFound(group_id))?;
            if !group.contains_user(self.node.user_id()) {
                return Err(ImError::NotGroupMember(group_id));
            }
            let self_uid = self.node.user_id().to_string();
            let mut devs = Vec::new();
            for m in &group.members {
                if m.user_id_b32 == self_uid {
                    continue;
                }
                for d in &m.device_ids_b32 {
                    if let Ok(did) = d.parse::<DeviceId>() {
                        devs.push(did);
                    }
                }
            }
            devs
        };

        let msg_id = new_msg_id();
        let sent_at_ms = unix_now_ms();
        let chat = ChatMessage {
            msg_id,
            conversation_kind: ConversationKind::Group.as_u8(),
            group_id: Some(group_id),
            sender_user_id: self.node.user_id(),
            text,
            sent_at_ms,
            reply_to,
        };
        let body = encode_cbor(&chat)?;
        let conv_id = group_conv_id(group_id);
        self.node
            .store_chat_message(msg_id, &conv_id, sent_at_ms, &body)?;

        let mut sent = 0usize;
        for dev in target_devices {
            let pkt = InnerPacket {
                service_id: ServiceId::Im,
                msg_type: im_msg::CHAT_MESSAGE,
                flags: InnerFlags::EMPTY,
                seq: self.node.next_seq(),
                body: body.clone(),
            };
            if self
                .node
                .send_inner_offline_sealed(dev, Priority::P2, new_msg_id(), OFFLINE_TTL_SECS, &pkt)
                .is_ok()
            {
                sent += 1;
            }
        }
        let _ = self.events_tx.send(ImEvent::DeliveryQueued {
            msg_id,
            device_count: sent,
        });
        Ok(msg_id)
    }

    pub fn send_read_receipt(
        &self,
        friend_user_id: UserId,
        msg_ids: Vec<MsgId>,
    ) -> Result<(), ImError> {
        let devices = {
            let map = self
                .friends
                .lock()
                .map_err(|_| ImError::Core(axon_core::CoreError::Shutdown))?;
            let friend = map
                .get(&friend_user_id)
                .ok_or(ImError::NotAFriend(friend_user_id))?;
            friend.device_ids()
        };
        let receipt = ChatReceipt {
            msg_ids,
            receipt_kind: ReceiptKind::Read.as_u8(),
            timestamp_ms: unix_now_ms(),
        };
        let body = encode_cbor(&receipt)?;
        for dev in devices {
            let pkt = InnerPacket {
                service_id: ServiceId::Im,
                msg_type: im_msg::CHAT_RECEIPT,
                flags: InnerFlags::EMPTY,
                seq: self.node.next_seq(),
                body: body.clone(),
            };
            let _ = self.node.send_inner_offline_sealed(
                dev,
                Priority::P2,
                new_msg_id(),
                OFFLINE_TTL_SECS,
                &pkt,
            );
        }
        Ok(())
    }

    fn save_group_state(&self, group_id: GroupId, state: &GroupState) -> Result<(), ImError> {
        if let Ok(mut map) = self.groups.lock() {
            map.insert(group_id, state.clone());
        }
        let bytes = serde_json::to_vec(state).map_err(|e| ImError::Serde(e.to_string()))?;
        self.node
            .store_kv(NS_GROUPS, &group_id.to_string(), &bytes)?;
        Ok(())
    }

    fn fanout_group_event(
        &self,
        ev: &GroupEvent,
        extra_devices: &[DeviceId],
    ) -> Result<(), ImError> {
        let body = encode_cbor(ev)?;
        let self_uid = self.node.user_id();
        let mut targets: Vec<DeviceId> = Vec::new();
        for m in &ev.members {
            if m.user_id == self_uid {
                continue;
            }
            for &d in &m.device_ids {
                if !targets.contains(&d) {
                    targets.push(d);
                }
            }
        }
        for &d in extra_devices {
            if !targets.contains(&d) {
                targets.push(d);
            }
        }
        for dev in targets {
            let pkt = InnerPacket {
                service_id: ServiceId::Im,
                msg_type: im_msg::GROUP_EVENT,
                flags: InnerFlags::EMPTY,
                seq: self.node.next_seq(),
                body: body.clone(),
            };
            let _ = self.node.send_inner_offline_sealed(
                dev,
                Priority::P2,
                new_msg_id(),
                OFFLINE_TTL_SECS,
                &pkt,
            );
        }
        Ok(())
    }

    async fn run_incoming_loop(self, mut rx: mpsc::Receiver<VerifiedIncoming>) {
        while let Some(inc) = rx.recv().await {
            if let Err(e) = self.handle_incoming(inc) {
                debug!("error handling IM packet: {e}");
            }
        }
    }

    fn handle_incoming(&self, inc: VerifiedIncoming) -> Result<(), ImError> {
        let pkt = &inc.packet;
        match pkt.msg_type {
            im_msg::FRIEND_REQUEST => {
                if pkt.flags.contains(InnerFlags::IS_RESPONSE) {
                    let accept: FriendAccept = decode_cbor(&pkt.body)?;
                    if accept.accepted {
                        let contact = self.add_friend_contact(
                            accept.user_pub_key,
                            accept.device_cert,
                            accept.display_name.clone(),
                            accept.prekey_bundle,
                        )?;
                        let code = self.safety_code_with(&contact.user_pub_key);
                        let _ = self.events_tx.send(ImEvent::FriendAccepted {
                            user_id: inc.sender_user_id,
                            display_name: accept.display_name,
                            safety_code: code,
                        });
                    }
                } else {
                    let req: FriendRequest = decode_cbor(&pkt.body)?;
                    let contact = self.add_friend_contact(
                        req.user_pub_key,
                        req.device_cert,
                        req.display_name.clone(),
                        req.prekey_bundle,
                    )?;
                    let code = self.safety_code_with(&contact.user_pub_key);
                    let _ = self.events_tx.send(ImEvent::FriendRequestReceived {
                        from_user: inc.sender_user_id,
                        from_device: inc.sender_device_id,
                        display_name: req.display_name,
                        greeting: req.greeting,
                        safety_code: code,
                    });
                }
            }
            im_msg::CHAT_MESSAGE => {
                let chat: ChatMessage = decode_cbor(&pkt.body)?;
                if chat.sender_user_id != inc.sender_user_id {
                    warn!(
                        claimed = %chat.sender_user_id,
                        actual = %inc.sender_user_id,
                        "dropping chat message with mismatched sender_user_id"
                    );
                    return Ok(());
                }
                let kind = ConversationKind::try_from_u8(chat.conversation_kind)?;
                let conv_id = match kind {
                    ConversationKind::Direct => {
                        let is_friend = self
                            .friends
                            .lock()
                            .map(|m| m.contains_key(&inc.sender_user_id))
                            .unwrap_or(false);
                        if !is_friend {
                            debug!(sender = %inc.sender_user_id, "dropping DM from non-friend");
                            return Ok(());
                        }
                        dm_conv_id(inc.sender_user_id)
                    }
                    ConversationKind::Group => {
                        let Some(gid) = chat.group_id else {
                            return Ok(());
                        };
                        let allowed = self
                            .groups
                            .lock()
                            .map(|m| {
                                m.get(&gid)
                                    .is_some_and(|g| g.contains_user(inc.sender_user_id))
                            })
                            .unwrap_or(false);
                        if !allowed {
                            debug!(
                                sender = %inc.sender_user_id,
                                group = %gid,
                                "dropping group message from non-member"
                            );
                            return Ok(());
                        }
                        group_conv_id(gid)
                    }
                };

                let raw = encode_cbor(&chat)?;
                let inserted =
                    self.node
                        .store_chat_message(chat.msg_id, &conv_id, chat.sent_at_ms, &raw)?;
                if !inserted {
                    debug!(msg = %chat.msg_id, "ignoring duplicate chat message in IM store");
                    return Ok(());
                }

                let delivered = ChatReceipt {
                    msg_ids: vec![chat.msg_id],
                    receipt_kind: ReceiptKind::Delivered.as_u8(),
                    timestamp_ms: unix_now_ms(),
                };
                if let Ok(rbody) = encode_cbor(&delivered) {
                    let rpkt = InnerPacket {
                        service_id: ServiceId::Im,
                        msg_type: im_msg::CHAT_RECEIPT,
                        flags: InnerFlags::EMPTY,
                        seq: self.node.next_seq(),
                        body: rbody,
                    };
                    let _ = self.node.send_inner_offline_sealed(
                        inc.sender_device_id,
                        Priority::P2,
                        new_msg_id(),
                        OFFLINE_TTL_SECS,
                        &rpkt,
                    );
                }

                let _ = self.events_tx.send(ImEvent::MessageReceived {
                    from_device: inc.sender_device_id,
                    via_offline: inc.via_offline,
                    message: chat,
                });
            }
            im_msg::CHAT_RECEIPT => {
                let receipt: ChatReceipt = decode_cbor(&pkt.body)?;
                let _ = self.events_tx.send(ImEvent::ReceiptReceived {
                    from_user: inc.sender_user_id,
                    from_device: inc.sender_device_id,
                    receipt,
                });
            }
            im_msg::GROUP_EVENT => {
                let ev: GroupEvent = decode_cbor(&pkt.body)?;
                if ev.actor_user_id != inc.sender_user_id {
                    return Ok(());
                }
                let is_trusted_actor = self
                    .friends
                    .lock()
                    .map(|m| m.contains_key(&inc.sender_user_id))
                    .unwrap_or(false)
                    || self
                        .groups
                        .lock()
                        .map(|m| {
                            m.get(&ev.group_id)
                                .is_some_and(|g| g.contains_user(inc.sender_user_id))
                        })
                        .unwrap_or(false);
                if !is_trusted_actor {
                    return Ok(());
                }
                if ev.members.len() > MAX_GROUP_MEMBERS {
                    return Ok(());
                }

                let should_apply = self
                    .groups
                    .lock()
                    .map(|m| {
                        m.get(&ev.group_id)
                            .map(|g| ev.epoch >= g.epoch)
                            .unwrap_or(true)
                    })
                    .unwrap_or(false);
                if !should_apply {
                    return Ok(());
                }

                let name = ev.group_name.clone().unwrap_or_else(|| {
                    self.groups
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&ev.group_id).map(|g| g.name.clone()))
                        .unwrap_or_else(|| format!("group-{}", ev.group_id.short_id()))
                });
                let state = GroupState {
                    group_id_b32: ev.group_id.to_string(),
                    name,
                    epoch: ev.epoch,
                    members: ev
                        .members
                        .iter()
                        .map(StoredGroupMember::from_wire)
                        .collect(),
                };
                self.save_group_state(ev.group_id, &state)?;
                info!(group = %ev.group_id, epoch = ev.epoch, "updated local group state");
                let _ = self.events_tx.send(ImEvent::GroupUpdated { event: ev });
            }
            other => {
                debug!("ignoring unknown IM message type {other:#06x}");
            }
        }
        Ok(())
    }
}

pub fn dm_conv_id(peer_user_id: UserId) -> String {
    format!("dm:{peer_user_id}")
}

pub fn group_conv_id(group_id: GroupId) -> String {
    format!("group:{group_id}")
}

fn new_msg_id() -> MsgId {
    MsgId::from_bytes(*Uuid::now_v7().as_bytes())
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

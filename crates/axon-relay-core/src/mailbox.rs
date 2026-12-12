use std::collections::{HashMap, HashSet, VecDeque};

use axon_wire::{DeviceId, MsgId, Priority, UserId};

use crate::RelayCoreError;

#[derive(Debug, Clone, Copy)]
pub struct MailboxQuota {
    pub max_items: usize,
    pub max_bytes: usize,
    pub max_ttl_sec: u32,
}

impl Default for MailboxQuota {
    fn default() -> Self {
        Self {
            max_items: 2_000,
            max_bytes: 20 * 1024 * 1024,
            max_ttl_sec: 14 * 86_400,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StoredMailboxItem {
    pub seq: u64,
    pub quota_user_id: UserId,
    pub target_device_id: DeviceId,
    pub msg_id: MsgId,
    pub priority: Priority,
    pub expires_at: u64,
    pub raw_route_payload: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct OfflineMailbox {
    next_seq: u64,
    by_device: HashMap<DeviceId, VecDeque<StoredMailboxItem>>,
    seen_ids: HashMap<DeviceId, HashSet<MsgId>>,
    user_usage: HashMap<UserId, (usize, usize)>,
}

impl OfflineMailbox {
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            by_device: HashMap::new(),
            seen_ids: HashMap::new(),
            user_usage: HashMap::new(),
        }
    }

    pub fn load_item(&mut self, item: StoredMailboxItem) {
        if item.seq >= self.next_seq {
            self.next_seq = item.seq.saturating_add(1);
        }
        let seen = self.seen_ids.entry(item.target_device_id).or_default();
        if !seen.insert(item.msg_id) {
            return;
        }
        let entry = self.user_usage.entry(item.quota_user_id).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += item.raw_route_payload.len();
        self.by_device
            .entry(item.target_device_id)
            .or_default()
            .push_back(item);
    }

    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let mut removed = 0usize;
        let device_ids: Vec<DeviceId> = self.by_device.keys().copied().collect();
        for dev in device_ids {
            if let Some(queue) = self.by_device.get_mut(&dev) {
                let mut kept = VecDeque::with_capacity(queue.len());
                while let Some(item) = queue.pop_front() {
                    if item.expires_at <= now_unix {
                        removed += 1;
                        if let Some(seen) = self.seen_ids.get_mut(&dev) {
                            seen.remove(&item.msg_id);
                        }
                        if let Some(usage) = self.user_usage.get_mut(&item.quota_user_id) {
                            usage.0 = usage.0.saturating_sub(1);
                            usage.1 = usage.1.saturating_sub(item.raw_route_payload.len());
                        }
                    } else {
                        kept.push_back(item);
                    }
                }
                *queue = kept;
            }
        }
        removed
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store(
        &mut self,
        quota_user_id: UserId,
        target_device_id: DeviceId,
        msg_id: MsgId,
        priority: Priority,
        raw_route_payload: Vec<u8>,
        ttl_sec: u32,
        now_unix: u64,
        quota: MailboxQuota,
    ) -> Result<StoredMailboxItem, RelayCoreError> {
        self.prune_expired(now_unix);

        if let Some(seen) = self.seen_ids.get(&target_device_id) {
            if seen.contains(&msg_id) {
                if let Some(existing) = self
                    .by_device
                    .get(&target_device_id)
                    .and_then(|q| q.iter().find(|i| i.msg_id == msg_id))
                {
                    return Ok(existing.clone());
                }
            }
        }

        let (cur_items, cur_bytes) = self
            .user_usage
            .get(&quota_user_id)
            .copied()
            .unwrap_or((0, 0));
        if cur_items + 1 > quota.max_items || cur_bytes + raw_route_payload.len() > quota.max_bytes
        {
            return Err(RelayCoreError::MailboxQuotaExceeded);
        }

        let effective_ttl = if ttl_sec == 0 {
            quota.max_ttl_sec
        } else {
            ttl_sec.min(quota.max_ttl_sec)
        };
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        let item = StoredMailboxItem {
            seq,
            quota_user_id,
            target_device_id,
            msg_id,
            priority,
            expires_at: now_unix.saturating_add(effective_ttl as u64),
            raw_route_payload,
        };

        self.seen_ids
            .entry(target_device_id)
            .or_default()
            .insert(msg_id);
        let usage = self.user_usage.entry(quota_user_id).or_insert((0, 0));
        usage.0 += 1;
        usage.1 += item.raw_route_payload.len();
        self.by_device
            .entry(target_device_id)
            .or_default()
            .push_back(item.clone());
        Ok(item)
    }

    pub fn pull(
        &mut self,
        target_device_id: DeviceId,
        after_seq: Option<u64>,
        limit: u32,
        now_unix: u64,
    ) -> (Vec<StoredMailboxItem>, bool, u64, u32) {
        self.prune_expired(now_unix);
        let cap = (limit as usize).clamp(1, 200);
        let after = after_seq.unwrap_or(0);
        let Some(queue) = self.by_device.get(&target_device_id) else {
            return (Vec::new(), false, after, 0);
        };
        let total = queue.len() as u32;
        let matching: Vec<StoredMailboxItem> = queue
            .iter()
            .filter(|i| i.seq > after)
            .take(cap + 1)
            .cloned()
            .collect();
        let has_more = matching.len() > cap;
        let delivered: Vec<StoredMailboxItem> = matching.into_iter().take(cap).collect();
        let last_seq = delivered.last().map(|i| i.seq).unwrap_or(after);
        (delivered, has_more, last_seq, total)
    }

    pub fn ack(
        &mut self,
        target_device_id: DeviceId,
        msg_ids: &[MsgId],
        now_unix: u64,
    ) -> (u32, u32) {
        self.prune_expired(now_unix);
        let ack_set: HashSet<MsgId> = msg_ids.iter().copied().collect();
        let Some(queue) = self.by_device.get_mut(&target_device_id) else {
            return (0, 0);
        };
        let mut deleted = 0u32;
        let mut kept = VecDeque::with_capacity(queue.len());
        while let Some(item) = queue.pop_front() {
            if ack_set.contains(&item.msg_id) {
                deleted += 1;
                if let Some(seen) = self.seen_ids.get_mut(&target_device_id) {
                    seen.remove(&item.msg_id);
                }
                if let Some(usage) = self.user_usage.get_mut(&item.quota_user_id) {
                    usage.0 = usage.0.saturating_sub(1);
                    usage.1 = usage.1.saturating_sub(item.raw_route_payload.len());
                }
            } else {
                kept.push_back(item);
            }
        }
        let remaining = kept.len() as u32;
        *queue = kept;
        (deleted, remaining)
    }

    pub fn pending_count(&mut self, target_device_id: DeviceId, now_unix: u64) -> u32 {
        self.prune_expired(now_unix);
        self.by_device
            .get(&target_device_id)
            .map(|q| q.len() as u32)
            .unwrap_or(0)
    }

    pub fn purge_device(&mut self, target_device_id: DeviceId) -> u32 {
        self.seen_ids.remove(&target_device_id);
        let Some(queue) = self.by_device.remove(&target_device_id) else {
            return 0;
        };
        let count = queue.len() as u32;
        for item in queue {
            if let Some(usage) = self.user_usage.get_mut(&item.quota_user_id) {
                usage.0 = usage.0.saturating_sub(1);
                usage.1 = usage.1.saturating_sub(item.raw_route_payload.len());
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_store_dedup_pull_ack_and_quota() {
        let mut mb = OfflineMailbox::new();
        let user = UserId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([2; 16]);
        let m1 = MsgId::from_bytes([10; 16]);
        let m2 = MsgId::from_bytes([11; 16]);
        let m3 = MsgId::from_bytes([12; 16]);

        let quota = MailboxQuota {
            max_items: 2,
            max_bytes: 1024,
            max_ttl_sec: 3600,
        };

        let i1 = mb
            .store(user, dev, m1, Priority::P2, vec![1, 2, 3], 600, 1000, quota)
            .unwrap();
        let i1_dup = mb
            .store(user, dev, m1, Priority::P2, vec![1, 2, 3], 600, 1000, quota)
            .unwrap();
        assert_eq!(i1.seq, i1_dup.seq);
        assert_eq!(mb.pending_count(dev, 1000), 1);

        let _i2 = mb
            .store(user, dev, m2, Priority::P2, vec![4, 5], 600, 1000, quota)
            .unwrap();
        assert!(matches!(
            mb.store(user, dev, m3, Priority::P2, vec![6], 600, 1000, quota),
            Err(RelayCoreError::MailboxQuotaExceeded)
        ));

        let (page1, has_more, last_seq, rem) = mb.pull(dev, None, 1, 1001);
        assert_eq!(page1.len(), 1);
        assert!(has_more);
        assert_eq!(rem, 2);

        let (page2, has_more2, _, _) = mb.pull(dev, Some(last_seq), 10, 1001);
        assert_eq!(page2.len(), 1);
        assert!(!has_more2);

        let (del, left) = mb.ack(dev, &[m1], 1002);
        assert_eq!(del, 1);
        assert_eq!(left, 1);
        assert!(mb
            .store(user, dev, m3, Priority::P2, vec![6], 600, 1002, quota)
            .is_ok());
    }
}

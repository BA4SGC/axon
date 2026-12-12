use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result};
use axon_relay_core::{QuotaTemplate, RelayState, StoredMailboxItem};
use axon_wire::{DeviceId, MsgId, Priority, UserId};
use rusqlite::{params, Connection};

pub struct RelayPersistence {
    conn: Connection,
}

impl RelayPersistence {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create relay db dir {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("open relay sqlite db {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS users (
                 user_id BLOB PRIMARY KEY,
                 user_pub_key BLOB NOT NULL,
                 max_devices INTEGER NOT NULL,
                 p3_rate_limit_bps INTEGER NOT NULL,
                 max_frame_payload INTEGER NOT NULL,
                 last_revoke_seq INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS revoked_devices (
                 user_id BLOB NOT NULL,
                 device_id BLOB NOT NULL,
                 PRIMARY KEY (user_id, device_id)
             );
             CREATE TABLE IF NOT EXISTS mailbox_items (
                 seq INTEGER PRIMARY KEY,
                 quota_user_id BLOB NOT NULL,
                 target_device_id BLOB NOT NULL,
                 msg_id BLOB NOT NULL,
                 priority INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 raw_route_payload BLOB NOT NULL,
                 UNIQUE (target_device_id, msg_id)
             );
             CREATE INDEX IF NOT EXISTS idx_mailbox_target
                 ON mailbox_items (target_device_id, seq);",
        )?;
        Ok(Self { conn })
    }

    pub fn load_into(&self, state: &mut RelayState, now_unix: u64) -> Result<()> {
        let mut rev_by_user: std::collections::HashMap<UserId, HashSet<DeviceId>> =
            std::collections::HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT user_id, device_id FROM revoked_devices")?;
            let rows = stmt.query_map([], |r| {
                let u: Vec<u8> = r.get(0)?;
                let d: Vec<u8> = r.get(1)?;
                Ok((u, d))
            })?;
            for row in rows {
                let (u, d) = row?;
                if let (Ok(ua), Ok(da)) = (u.try_into(), d.try_into()) {
                    rev_by_user
                        .entry(UserId::from_bytes(ua))
                        .or_default()
                        .insert(DeviceId::from_bytes(da));
                }
            }
        }

        {
            let mut stmt = self.conn.prepare(
                "SELECT user_id, user_pub_key, max_devices, p3_rate_limit_bps, max_frame_payload, last_revoke_seq FROM users",
            )?;
            let rows = stmt.query_map([], |r| {
                let u: Vec<u8> = r.get(0)?;
                let pk: Vec<u8> = r.get(1)?;
                let max_devices: i64 = r.get(2)?;
                let p3_rate: i64 = r.get(3)?;
                let max_frame: i64 = r.get(4)?;
                let last_rev: i64 = r.get(5)?;
                Ok((u, pk, max_devices, p3_rate, max_frame, last_rev))
            })?;
            for row in rows {
                let (u, pk, max_devices, p3_rate, max_frame, last_rev) = row?;
                if let (Ok(ua), Ok(pka)) = (u.try_into(), pk.try_into()) {
                    let uid = UserId::from_bytes(ua);
                    let quota = QuotaTemplate {
                        max_devices: max_devices.max(1) as usize,
                        p3_rate_limit_bps: p3_rate.max(1024) as u32,
                        max_frame_payload: max_frame.max(1024) as u32,
                        ..Default::default()
                    };
                    let revoked = rev_by_user.remove(&uid).unwrap_or_default();
                    state.restore_user(uid, pka, quota, last_rev.max(0) as u64, revoked);
                }
            }
        }

        self.conn.execute(
            "DELETE FROM mailbox_items WHERE expires_at <= ?1",
            params![now_unix as i64],
        )?;

        {
            let mut stmt = self.conn.prepare(
                "SELECT seq, quota_user_id, target_device_id, msg_id, priority, expires_at, raw_route_payload
                 FROM mailbox_items ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                let seq: i64 = r.get(0)?;
                let qu: Vec<u8> = r.get(1)?;
                let td: Vec<u8> = r.get(2)?;
                let mid: Vec<u8> = r.get(3)?;
                let prio: i64 = r.get(4)?;
                let exp: i64 = r.get(5)?;
                let raw: Vec<u8> = r.get(6)?;
                Ok((seq, qu, td, mid, prio, exp, raw))
            })?;
            for row in rows {
                let (seq, qu, td, mid, prio, exp, raw) = row?;
                if let (Ok(qua), Ok(tda), Ok(mida), Ok(priority)) = (
                    qu.try_into(),
                    td.try_into(),
                    mid.try_into(),
                    Priority::try_from_u8(prio as u8),
                ) {
                    state.restore_mailbox_item(StoredMailboxItem {
                        seq: seq.max(1) as u64,
                        quota_user_id: UserId::from_bytes(qua),
                        target_device_id: DeviceId::from_bytes(tda),
                        msg_id: MsgId::from_bytes(mida),
                        priority,
                        expires_at: exp.max(0) as u64,
                        raw_route_payload: raw,
                    });
                }
            }
        }

        Ok(())
    }

    pub fn save_user(&self, user_id: UserId, user_pub_key: &[u8; 32], quota: QuotaTemplate) {
        let _ = self.conn.execute(
            "INSERT OR IGNORE INTO users (user_id, user_pub_key, max_devices, p3_rate_limit_bps, max_frame_payload, last_revoke_seq)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                user_id.as_bytes().as_slice(),
                user_pub_key.as_slice(),
                quota.max_devices as i64,
                quota.p3_rate_limit_bps as i64,
                quota.max_frame_payload as i64,
            ],
        );
    }

    pub fn save_revocation(&self, user_id: UserId, revoked_device_id: DeviceId, seq: u64) {
        let _ = self.conn.execute(
            "UPDATE users SET last_revoke_seq = ?1 WHERE user_id = ?2",
            params![seq as i64, user_id.as_bytes().as_slice()],
        );
        let _ = self.conn.execute(
            "INSERT OR IGNORE INTO revoked_devices (user_id, device_id) VALUES (?1, ?2)",
            params![
                user_id.as_bytes().as_slice(),
                revoked_device_id.as_bytes().as_slice(),
            ],
        );
        let _ = self.conn.execute(
            "DELETE FROM mailbox_items WHERE target_device_id = ?1",
            params![revoked_device_id.as_bytes().as_slice()],
        );
    }

    pub fn save_mailbox_item(&self, item: &StoredMailboxItem) {
        let _ = self.conn.execute(
            "INSERT OR IGNORE INTO mailbox_items
             (seq, quota_user_id, target_device_id, msg_id, priority, expires_at, raw_route_payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                item.seq as i64,
                item.quota_user_id.as_bytes().as_slice(),
                item.target_device_id.as_bytes().as_slice(),
                item.msg_id.as_bytes().as_slice(),
                item.priority.as_u8() as i64,
                item.expires_at as i64,
                item.raw_route_payload.as_slice(),
            ],
        );
    }

    pub fn delete_mailbox_items(&self, target_device_id: DeviceId, msg_ids: &[MsgId]) {
        for mid in msg_ids {
            let _ = self.conn.execute(
                "DELETE FROM mailbox_items WHERE target_device_id = ?1 AND msg_id = ?2",
                params![
                    target_device_id.as_bytes().as_slice(),
                    mid.as_bytes().as_slice(),
                ],
            );
        }
    }
}

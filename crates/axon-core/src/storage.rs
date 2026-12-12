use std::path::Path;

use axon_crypto::LocalStorageCipher;
use axon_wire::{DeviceId, MsgId, UserId};
use rusqlite::{params, Connection};

use crate::CoreError;

pub type StoredMessageRow = (MsgId, String, u64, Vec<u8>);

pub struct EncryptedStore {
    conn: Connection,
    cipher: LocalStorageCipher,
}

impl EncryptedStore {
    pub fn open(path: Option<&Path>, device_sign_seed: &[u8; 32]) -> Result<Self, CoreError> {
        let conn = match path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let c = Connection::open(p).map_err(|e| CoreError::Storage(e.to_string()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
                }
                c
            }
            None => Connection::open_in_memory().map_err(|e| CoreError::Storage(e.to_string()))?,
        };

        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS dedup_messages (
                 msg_id BLOB PRIMARY KEY,
                 received_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS kv_blobs (
                 namespace TEXT NOT NULL,
                 key TEXT NOT NULL,
                 ciphertext BLOB NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (namespace, key)
             );
             CREATE TABLE IF NOT EXISTS messages (
                 msg_id BLOB PRIMARY KEY,
                 conversation_id TEXT NOT NULL,
                 sent_at_ms INTEGER NOT NULL,
                 ciphertext BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_messages_conv
                 ON messages (conversation_id, sent_at_ms);
             CREATE TABLE IF NOT EXISTS audit_log (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp INTEGER NOT NULL,
                 actor_user TEXT NOT NULL,
                 actor_device TEXT NOT NULL,
                 action TEXT NOT NULL,
                 outcome TEXT NOT NULL
             );",
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        let cipher = LocalStorageCipher::from_device_seed(device_sign_seed);
        Ok(Self { conn, cipher })
    }

    pub fn has_dedup(&self, msg_id: MsgId) -> Result<bool, CoreError> {
        let exists: i64 = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM dedup_messages WHERE msg_id = ?1)",
                params![msg_id.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(exists != 0)
    }

    pub fn record_dedup_if_new(&self, msg_id: MsgId, now_unix: u64) -> Result<bool, CoreError> {
        let changed = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO dedup_messages (msg_id, received_at) VALUES (?1, ?2)",
                params![msg_id.as_bytes().as_slice(), now_unix as i64],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(changed == 1)
    }

    pub fn put_kv(
        &self,
        namespace: &str,
        key: &str,
        plaintext: &[u8],
        now_unix: u64,
    ) -> Result<(), CoreError> {
        let aad = format!("kv:{namespace}:{key}");
        let ct = self.cipher.seal(aad.as_bytes(), plaintext)?;
        self.conn
            .execute(
                "INSERT INTO kv_blobs (namespace, key, ciphertext, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(namespace, key) DO UPDATE SET
                    ciphertext = excluded.ciphertext,
                    updated_at = excluded.updated_at",
                params![namespace, key, ct, now_unix as i64],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_kv(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT ciphertext FROM kv_blobs WHERE namespace = ?1 AND key = ?2")
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![namespace, key])
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let Some(row) = rows.next().map_err(|e| CoreError::Storage(e.to_string()))? else {
            return Ok(None);
        };
        let ct: Vec<u8> = row.get(0).map_err(|e| CoreError::Storage(e.to_string()))?;
        let aad = format!("kv:{namespace}:{key}");
        let pt = self.cipher.open(aad.as_bytes(), &ct)?;
        Ok(Some(pt))
    }

    pub fn list_kv(&self, namespace: &str) -> Result<Vec<(String, Vec<u8>)>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, ciphertext FROM kv_blobs WHERE namespace = ?1 ORDER BY key ASC")
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![namespace], |r| {
                let k: String = r.get(0)?;
                let ct: Vec<u8> = r.get(1)?;
                Ok((k, ct))
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (k, ct) = row.map_err(|e| CoreError::Storage(e.to_string()))?;
            let aad = format!("kv:{namespace}:{k}");
            let pt = self.cipher.open(aad.as_bytes(), &ct)?;
            out.push((k, pt));
        }
        Ok(out)
    }

    pub fn delete_kv(&self, namespace: &str, key: &str) -> Result<(), CoreError> {
        self.conn
            .execute(
                "DELETE FROM kv_blobs WHERE namespace = ?1 AND key = ?2",
                params![namespace, key],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn store_message(
        &self,
        msg_id: MsgId,
        conversation_id: &str,
        sent_at_ms: u64,
        plaintext: &[u8],
    ) -> Result<bool, CoreError> {
        let aad = format!("msg:{msg_id}:{conversation_id}");
        let ct = self.cipher.seal(aad.as_bytes(), plaintext)?;
        let changed = self
            .conn
            .execute(
                "INSERT OR IGNORE INTO messages (msg_id, conversation_id, sent_at_ms, ciphertext)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    msg_id.as_bytes().as_slice(),
                    conversation_id,
                    sent_at_ms as i64,
                    ct
                ],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(changed == 1)
    }

    pub fn list_messages(
        &self,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<StoredMessageRow>, CoreError> {
        let mut out = Vec::new();
        if let Some(conv) = conversation_id {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT msg_id, conversation_id, sent_at_ms, ciphertext
                     FROM messages WHERE conversation_id = ?1
                     ORDER BY sent_at_ms ASC LIMIT ?2",
                )
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![conv, limit as i64], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                })
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            for row in rows {
                let (mid_raw, cid, ts, ct) = row.map_err(|e| CoreError::Storage(e.to_string()))?;
                let mid_arr: [u8; 16] = mid_raw
                    .try_into()
                    .map_err(|_| CoreError::Storage("corrupt msg_id length".to_string()))?;
                let mid = MsgId::from_bytes(mid_arr);
                let aad = format!("msg:{mid}:{cid}");
                let pt = self.cipher.open(aad.as_bytes(), &ct)?;
                out.push((mid, cid, ts.max(0) as u64, pt));
            }
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT msg_id, conversation_id, sent_at_ms, ciphertext
                     FROM messages ORDER BY sent_at_ms ASC LIMIT ?1",
                )
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![limit as i64], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                })
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            for row in rows {
                let (mid_raw, cid, ts, ct) = row.map_err(|e| CoreError::Storage(e.to_string()))?;
                let mid_arr: [u8; 16] = mid_raw
                    .try_into()
                    .map_err(|_| CoreError::Storage("corrupt msg_id length".to_string()))?;
                let mid = MsgId::from_bytes(mid_arr);
                let aad = format!("msg:{mid}:{cid}");
                let pt = self.cipher.open(aad.as_bytes(), &ct)?;
                out.push((mid, cid, ts.max(0) as u64, pt));
            }
        }
        Ok(out)
    }

    pub fn append_audit(
        &self,
        timestamp: u64,
        actor_user: UserId,
        actor_device: DeviceId,
        action: &str,
        outcome: &str,
    ) -> Result<(), CoreError> {
        self.conn
            .execute(
                "INSERT INTO audit_log (timestamp, actor_user, actor_device, action, outcome)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    timestamp as i64,
                    actor_user.to_string(),
                    actor_device.to_string(),
                    action,
                    outcome
                ],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_sqlite_hides_plaintext_on_disk_and_deduplicates_msg_id() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("client.db");
        let seed = [0x7Au8; 32];
        let store = EncryptedStore::open(Some(&db_path), &seed).unwrap();

        let mid = MsgId::from_bytes([0x55; 16]);
        assert!(store.record_dedup_if_new(mid, 1000).unwrap());
        assert!(!store.record_dedup_if_new(mid, 1001).unwrap());
        assert!(store.has_dedup(mid).unwrap());

        let canary = b"SUPER_SECRET_LOCAL_SQLITE_CANARY_42";
        assert!(store.store_message(mid, "dm:alice", 1000, canary).unwrap());
        assert!(!store.store_message(mid, "dm:alice", 1000, canary).unwrap());

        let msgs = store.list_messages(Some("dm:alice"), 10).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].3, canary);

        drop(store);
        let raw_db = std::fs::read(&db_path).unwrap();
        assert!(!raw_db.windows(canary.len()).any(|w| w == canary));
    }
}

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axon_wire::DeviceId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathKind {
    CloudRelay,
    LanDirect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePathInfo {
    pub kind: PathKind,
    pub lan_conn_id: Option<u64>,
    pub lan_addr: Option<SocketAddr>,
    pub lan_rtt_ms: Option<u32>,
    pub last_switch_ms: u64,
}

impl Default for ActivePathInfo {
    fn default() -> Self {
        Self {
            kind: PathKind::CloudRelay,
            lan_conn_id: None,
            lan_addr: None,
            lan_rtt_ms: None,
            last_switch_ms: unix_now_ms(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct PeerPathEntry {
    active: ActivePathInfo,
    static_candidates: Vec<SocketAddr>,
    mdns_candidates: Vec<SocketAddr>,
    last_probe_at: Option<Instant>,
}

#[derive(Debug, Default)]
pub struct PathManager {
    peers: HashMap<DeviceId, PeerPathEntry>,
}

impl PathManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_static_candidate(&mut self, peer: DeviceId, addr: SocketAddr) {
        let entry = self.peers.entry(peer).or_default();
        if !entry.static_candidates.contains(&addr) {
            entry.static_candidates.push(addr);
        }
    }

    pub fn update_mdns_candidates(&mut self, peer: DeviceId, addrs: Vec<SocketAddr>) {
        let entry = self.peers.entry(peer).or_default();
        entry.mdns_candidates = addrs;
    }

    pub fn remove_mdns_candidates(&mut self, peer: DeviceId) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.mdns_candidates.clear();
        }
    }

    pub fn candidates_for(&self, peer: DeviceId) -> Vec<SocketAddr> {
        let Some(entry) = self.peers.get(&peer) else {
            return Vec::new();
        };
        let mut out =
            Vec::with_capacity(entry.static_candidates.len() + entry.mdns_candidates.len());
        for &a in &entry.static_candidates {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        for &a in &entry.mdns_candidates {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        out
    }

    pub fn active_path(&self, peer: DeviceId) -> ActivePathInfo {
        self.peers
            .get(&peer)
            .map(|e| e.active.clone())
            .unwrap_or_default()
    }

    pub fn promote_to_lan(
        &mut self,
        peer: DeviceId,
        conn_id: u64,
        addr: SocketAddr,
        rtt_ms: u32,
    ) -> (bool, Option<u64>, ActivePathInfo) {
        let entry = self.peers.entry(peer).or_default();
        let prev_conn = if entry.active.lan_conn_id != Some(conn_id) {
            entry.active.lan_conn_id
        } else {
            None
        };
        let switched =
            entry.active.kind != PathKind::LanDirect || entry.active.lan_conn_id != Some(conn_id);
        entry.active = ActivePathInfo {
            kind: PathKind::LanDirect,
            lan_conn_id: Some(conn_id),
            lan_addr: Some(addr),
            lan_rtt_ms: Some(rtt_ms),
            last_switch_ms: unix_now_ms(),
        };
        (switched, prev_conn, entry.active.clone())
    }

    pub fn demote_to_relay(&mut self, peer: DeviceId, conn_id: u64) -> Option<ActivePathInfo> {
        let entry = self.peers.get_mut(&peer)?;
        if entry.active.kind == PathKind::LanDirect && entry.active.lan_conn_id == Some(conn_id) {
            entry.active = ActivePathInfo {
                kind: PathKind::CloudRelay,
                lan_conn_id: None,
                lan_addr: None,
                lan_rtt_ms: None,
                last_switch_ms: unix_now_ms(),
            };
            entry.last_probe_at = None;
            return Some(entry.active.clone());
        }
        None
    }

    pub fn demote_all_to_relay(&mut self) -> Vec<(DeviceId, ActivePathInfo)> {
        let mut changed = Vec::new();
        for (&peer, entry) in &mut self.peers {
            if entry.active.kind == PathKind::LanDirect {
                entry.active = ActivePathInfo {
                    kind: PathKind::CloudRelay,
                    lan_conn_id: None,
                    lan_addr: None,
                    lan_rtt_ms: None,
                    last_switch_ms: unix_now_ms(),
                };
                entry.last_probe_at = None;
                changed.push((peer, entry.active.clone()));
            }
        }
        changed
    }

    pub fn should_probe_lan(&self, peer: DeviceId, cooldown: Duration) -> bool {
        let Some(entry) = self.peers.get(&peer) else {
            return false;
        };
        if entry.active.kind == PathKind::LanDirect {
            return false;
        }
        if entry.static_candidates.is_empty() && entry.mdns_candidates.is_empty() {
            return false;
        }
        match entry.last_probe_at {
            None => true,
            Some(ts) => ts.elapsed() >= cooldown,
        }
    }

    pub fn mark_probed(&mut self, peer: DeviceId) {
        let entry = self.peers.entry(peer).or_default();
        entry.last_probe_at = Some(Instant::now());
    }

    pub fn reset_probe_cooldown(&mut self, peer: DeviceId) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.last_probe_at = None;
        }
    }

    pub fn snapshot_all(&self) -> HashMap<DeviceId, ActivePathInfo> {
        self.peers
            .iter()
            .map(|(&dev, entry)| (dev, entry.active.clone()))
            .collect()
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promote_demote_and_stale_conn_id_guard() {
        let mut pm = PathManager::new();
        let peer = DeviceId::from_bytes([0x11; 16]);
        let a1: SocketAddr = "192.168.2.10:5000".parse().unwrap();
        let a2: SocketAddr = "192.168.2.11:5001".parse().unwrap();

        pm.add_static_candidate(peer, a1);
        pm.update_mdns_candidates(peer, vec![a2, a1]);
        assert_eq!(pm.candidates_for(peer), vec![a1, a2]);
        assert_eq!(pm.active_path(peer).kind, PathKind::CloudRelay);
        assert!(pm.should_probe_lan(peer, Duration::from_secs(5)));

        let (switched, prev, info) = pm.promote_to_lan(peer, 10, a1, 2);
        assert!(switched);
        assert_eq!(prev, None);
        assert_eq!(info.kind, PathKind::LanDirect);
        assert_eq!(info.lan_conn_id, Some(10));
        assert!(!pm.should_probe_lan(peer, Duration::from_secs(5)));

        let (switched2, prev2, info2) = pm.promote_to_lan(peer, 11, a2, 1);
        assert!(switched2);
        assert_eq!(prev2, Some(10));
        assert_eq!(info2.lan_conn_id, Some(11));

        assert!(pm.demote_to_relay(peer, 10).is_none());
        assert_eq!(pm.active_path(peer).kind, PathKind::LanDirect);

        let demoted = pm.demote_to_relay(peer, 11);
        assert!(demoted.is_some());
        assert_eq!(pm.active_path(peer).kind, PathKind::CloudRelay);
    }
}

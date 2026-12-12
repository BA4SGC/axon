use std::collections::HashMap;

use axon_wire::{AttachMode, DeviceId, ModeChangeAction, TermMode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionLockError {
    WriteLockHeldBy(DeviceId),
    NotAttached,
    InsufficientPermission,
}

/// Deterministic write-lock arbitration state machine (`docs/06-remote-and-agent.md` §3).
///
/// Guarantees at most ONE active writer (either 1 human device OR 1 AI agent) at any instant,
/// while allowing any number of authorized `ReadOnly` observers.
#[derive(Debug, Clone)]
pub struct SessionLockState {
    mode: TermMode,
    writer: Option<DeviceId>,
    attached: HashMap<DeviceId, AttachMode>,
}

impl Default for SessionLockState {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionLockState {
    pub fn new() -> Self {
        Self {
            mode: TermMode::Idle,
            writer: None,
            attached: HashMap::new(),
        }
    }

    pub fn mode(&self) -> TermMode {
        self.mode
    }

    pub fn writer(&self) -> Option<DeviceId> {
        self.writer
    }

    pub fn attached_count(&self) -> u32 {
        self.attached.len() as u32
    }

    pub fn attached_devices(&self) -> Vec<(DeviceId, AttachMode)> {
        self.attached.iter().map(|(&d, &m)| (d, m)).collect()
    }

    pub fn access_of(&self, device_id: DeviceId) -> Option<AttachMode> {
        self.attached.get(&device_id).copied()
    }

    /// True ONLY if `device_id` is currently the exclusive human writer.
    pub fn can_write(&self, device_id: DeviceId) -> bool {
        self.mode == TermMode::HumanControl && self.writer == Some(device_id)
    }

    /// Enter `AgentActive` mode (clears any human write lock to `ReadOnly`).
    pub fn set_agent_active(&mut self) {
        if let Some(prev) = self.writer.take() {
            if let Some(m) = self.attached.get_mut(&prev) {
                *m = AttachMode::ReadOnly;
            }
        }
        self.mode = TermMode::AgentActive;
    }

    /// Attach a device to this session.
    ///
    /// Rules (`docs/06` §3):
    /// - If session is `AgentActive`, attaching ALWAYS enters `ReadOnly` (explicit takeover required).
    /// - If session is `HumanControl` held by another device, attaching enters `ReadOnly`.
    /// - If `requested == Control`, `has_control_cap == true`, and session is `Idle` (or already held by `device_id`),
    ///   grants `Control`.
    pub fn attach(
        &mut self,
        device_id: DeviceId,
        requested: AttachMode,
        has_control_cap: bool,
    ) -> AttachMode {
        let granted = match requested {
            AttachMode::ReadOnly => AttachMode::ReadOnly,
            AttachMode::Control if !has_control_cap => AttachMode::ReadOnly,
            AttachMode::Control => match self.mode {
                TermMode::Idle => {
                    self.mode = TermMode::HumanControl;
                    self.writer = Some(device_id);
                    AttachMode::Control
                }
                TermMode::HumanControl if self.writer == Some(device_id) => AttachMode::Control,
                TermMode::HumanControl | TermMode::AgentActive => AttachMode::ReadOnly,
            },
        };
        self.attached.insert(device_id, granted);
        granted
    }

    /// Handle an explicit `TERM_MODE_CHANGE` action.
    ///
    /// Returns `Ok((new_access, agent_was_preempted))`.
    pub fn apply_mode_change(
        &mut self,
        device_id: DeviceId,
        action: ModeChangeAction,
        has_control_cap: bool,
    ) -> Result<(AttachMode, bool), SessionLockError> {
        if !self.attached.contains_key(&device_id) {
            return Err(SessionLockError::NotAttached);
        }

        match action {
            ModeChangeAction::ReleaseToReadOnly => {
                if self.writer == Some(device_id) {
                    self.writer = None;
                    self.mode = TermMode::Idle;
                }
                self.attached.insert(device_id, AttachMode::ReadOnly);
                Ok((AttachMode::ReadOnly, false))
            }
            ModeChangeAction::RequestControl => {
                if !has_control_cap {
                    return Err(SessionLockError::InsufficientPermission);
                }
                match self.mode {
                    TermMode::Idle => {
                        self.mode = TermMode::HumanControl;
                        self.writer = Some(device_id);
                        self.attached.insert(device_id, AttachMode::Control);
                        Ok((AttachMode::Control, false))
                    }
                    TermMode::AgentActive => {
                        // Explicit human takeover pauses/cancels agent and reclaims write lock
                        self.mode = TermMode::HumanControl;
                        self.writer = Some(device_id);
                        self.attached.insert(device_id, AttachMode::Control);
                        Ok((AttachMode::Control, true))
                    }
                    TermMode::HumanControl => {
                        if self.writer == Some(device_id) {
                            Ok((AttachMode::Control, false))
                        } else if let Some(holder) = self.writer {
                            Err(SessionLockError::WriteLockHeldBy(holder))
                        } else {
                            self.writer = Some(device_id);
                            self.attached.insert(device_id, AttachMode::Control);
                            Ok((AttachMode::Control, false))
                        }
                    }
                }
            }
            ModeChangeAction::ForceTakeover => {
                if !has_control_cap {
                    return Err(SessionLockError::InsufficientPermission);
                }
                let agent_preempted = self.mode == TermMode::AgentActive;
                if let Some(prev) = self.writer.take() {
                    if prev != device_id {
                        if let Some(m) = self.attached.get_mut(&prev) {
                            *m = AttachMode::ReadOnly;
                        }
                    }
                }
                self.mode = TermMode::HumanControl;
                self.writer = Some(device_id);
                self.attached.insert(device_id, AttachMode::Control);
                Ok((AttachMode::Control, agent_preempted))
            }
        }
    }

    /// Detach or evict a device (e.g., on `TERM_DETACH` or `DeviceRevoked`).
    /// Returns `true` if the device was attached.
    pub fn detach(&mut self, device_id: DeviceId) -> bool {
        let was_attached = self.attached.remove(&device_id).is_some();
        if self.writer == Some(device_id) {
            self.writer = None;
            self.mode = TermMode::Idle;
        }
        was_attached
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_writer_agent_takeover_and_force_takeover() {
        let d1 = DeviceId::from_bytes([1; 16]);
        let d2 = DeviceId::from_bytes([2; 16]);
        let mut lock = SessionLockState::new();

        // Agent running -> attaching enters ReadOnly even if Control requested
        lock.set_agent_active();
        assert_eq!(
            lock.attach(d1, AttachMode::Control, true),
            AttachMode::ReadOnly
        );
        assert!(!lock.can_write(d1));

        // Explicit RequestControl preempts Agent
        let (acc, preempted) = lock
            .apply_mode_change(d1, ModeChangeAction::RequestControl, true)
            .unwrap();
        assert_eq!(acc, AttachMode::Control);
        assert!(preempted);
        assert!(lock.can_write(d1));

        // Second device attaches -> ReadOnly, normal RequestControl blocked by d1
        assert_eq!(
            lock.attach(d2, AttachMode::Control, true),
            AttachMode::ReadOnly
        );
        assert_eq!(
            lock.apply_mode_change(d2, ModeChangeAction::RequestControl, true),
            Err(SessionLockError::WriteLockHeldBy(d1))
        );

        // ForceTakeover transfers write lock cleanly from d1 to d2
        let (acc2, _) = lock
            .apply_mode_change(d2, ModeChangeAction::ForceTakeover, true)
            .unwrap();
        assert_eq!(acc2, AttachMode::Control);
        assert!(lock.can_write(d2));
        assert!(!lock.can_write(d1));
        assert_eq!(lock.access_of(d1), Some(AttachMode::ReadOnly));

        // Detach d2 returns to Idle
        assert!(lock.detach(d2));
        assert_eq!(lock.mode(), TermMode::Idle);
        assert_eq!(lock.writer(), None);
    }
}

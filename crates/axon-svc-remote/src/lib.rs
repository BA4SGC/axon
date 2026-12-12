#![forbid(unsafe_code)]

pub mod arbitration;
pub mod backend;
pub mod client;
pub mod error;
pub mod host;
pub mod ring_buffer;

pub use arbitration::{SessionLockError, SessionLockState};
pub use backend::{
    detect_backend_kind, BackendPreference, SpawnOptions, SpawnedTerminal, TerminalBackend,
};
pub use client::{AttachedTerminal, RemoteTerminalClient, TerminalEvent};
pub use error::RemoteError;
pub use host::{RemoteHostConfig, RemoteHostService};
pub use ring_buffer::{OutputRingBuffer, ReplaySlice, DEFAULT_RING_BUFFER_CAP};

pub use axon_wire::{
    inner_err, AttachMode, ModeChangeAction, TermAttachResp, TermBackendKind, TermCreateReq,
    TermMode, TermSessionInfo,
};

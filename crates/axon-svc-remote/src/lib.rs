#![forbid(unsafe_code)]

//! L4 Remote Terminal & Agent Control Service (`ServiceId::RemoteTerminal` = `0x03`).
//!
//! Strictly depends only on `axon-wire`, `axon-crypto`, and `axon-core`.
//! Authoritative specification: `docs/06-remote-and-agent.md` and `docs/adr/0006-terminal-session-backend.md`.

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

// Re-export terminal DTOs for L6 apps (`axond`, `axon-cli`).
pub use axon_wire::{
    inner_err, AttachMode, ModeChangeAction, TermAttachResp, TermBackendKind, TermCreateReq,
    TermMode, TermSessionInfo,
};

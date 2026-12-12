#![forbid(unsafe_code)]

pub mod agent_backend;
pub mod agent_client;
pub mod agent_host;
pub mod arbitration;
pub mod backend;
pub mod client;
pub mod error;
pub mod host;
pub mod ring_buffer;

pub use agent_backend::{
    probe_opencode_version, AgentBackend, AgentBackendEvent, AgentTaskHandle, AgentTaskRequest,
    OpenCodeAcpBackend, OpenCodeCliBackend, ScriptedAgentBackend,
};
pub use agent_client::{AgentClientEvent, RemoteAgentClient};
pub use agent_host::{AgentHostConfig, AgentHostService};
pub use arbitration::{SessionLockError, SessionLockState};
pub use backend::{
    detect_backend_kind, BackendPreference, DiscoveredSession, SpawnOptions, SpawnedTerminal,
    TerminalBackend,
};
pub use client::{AttachedTerminal, RemoteTerminalClient, TerminalEvent};
pub use error::RemoteError;
pub use host::{RemoteHostConfig, RemoteHostService};
pub use ring_buffer::{OutputRingBuffer, ReplaySlice, DEFAULT_RING_BUFFER_CAP};

pub use axon_wire::{
    inner_err, AgentBackendKind, AgentEventKind, AgentEventStream, AgentInfo, AgentPromptAsk,
    AgentPromptReplyResp, AgentTaskSubmitReq, AgentTaskSubmitResp, AskId, AttachMode,
    ModeChangeAction, PromptOption, PromptOptionKind, RiskLevel, TaskId, TermAttachResp,
    TermBackendKind, TermCreateReq, TermMode, TermSessionInfo,
};

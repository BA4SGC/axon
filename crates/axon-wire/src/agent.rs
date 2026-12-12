use minicbor::{Decode, Encode};

use crate::{AskId, DeviceId, SessionId, TaskId, WireError};

pub mod agent_msg {
    pub const AGENT_LIST: u16 = 0x0301;
    pub const AGENT_TASK_SUBMIT: u16 = 0x0302;
    pub const AGENT_EVENT_STREAM: u16 = 0x0303;
    pub const AGENT_PROMPT_ASK: u16 = 0x0304;
    pub const AGENT_PROMPT_REPLY: u16 = 0x0305;
    pub const AGENT_TASK_CANCEL: u16 = 0x0306;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AgentBackendKind {
    OpenCodeAcp = 1,
    OpenCodeCli = 2,
    Scripted = 3,
}

impl AgentBackendKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::OpenCodeAcp),
            2 => Ok(Self::OpenCodeCli),
            3 => Ok(Self::Scripted),
            other => Err(WireError::InvalidEnumValue {
                field: "AgentBackendKind",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AgentEventKind {
    TextDelta = 1,
    ThoughtDelta = 2,
    ToolCall = 3,
    ToolResult = 4,
    Completed = 5,
    Failed = 6,
    Cancelled = 7,
    PausedByTakeover = 8,
}

impl AgentEventKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::TextDelta),
            2 => Ok(Self::ThoughtDelta),
            3 => Ok(Self::ToolCall),
            4 => Ok(Self::ToolResult),
            5 => Ok(Self::Completed),
            6 => Ok(Self::Failed),
            7 => Ok(Self::Cancelled),
            8 => Ok(Self::PausedByTakeover),
            other => Err(WireError::InvalidEnumValue {
                field: "AgentEventKind",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RiskLevel {
    Low = 1,
    Medium = 2,
    High = 3,
}

impl RiskLevel {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::Low),
            2 => Ok(Self::Medium),
            3 => Ok(Self::High),
            other => Err(WireError::InvalidEnumValue {
                field: "RiskLevel",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PromptOptionKind {
    AllowOnce = 1,
    AllowAlways = 2,
    RejectOnce = 3,
    RejectAlways = 4,
}

impl PromptOptionKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn try_from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::AllowOnce),
            2 => Ok(Self::AllowAlways),
            3 => Ok(Self::RejectOnce),
            4 => Ok(Self::RejectAlways),
            other => Err(WireError::InvalidEnumValue {
                field: "PromptOptionKind",
                value: other as u64,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentInfo {
    #[n(0)]
    pub agent_id: String,
    #[n(1)]
    pub name: String,
    #[n(2)]
    pub backend_kind: u8,
    #[n(3)]
    pub version: String,
    #[n(4)]
    pub available: bool,
    #[n(5)]
    pub active_tasks: u32,
    #[n(6)]
    pub models: Option<Vec<String>>,
    #[n(7)]
    pub default_model: Option<String>,
    #[n(8)]
    pub workspaces: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentListReq {}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentListResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub agents: Vec<AgentInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentTaskSubmitReq {
    #[n(0)]
    pub task_id: TaskId,
    #[n(1)]
    pub agent_id: String,
    #[n(2)]
    pub prompt: String,
    #[n(3)]
    pub workspace: Option<String>,
    #[n(4)]
    pub session_id: Option<SessionId>,
    #[n(5)]
    pub model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentTaskSubmitResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub task_id: TaskId,
    #[n(2)]
    pub accepted: bool,
    #[n(3)]
    pub session_id: Option<SessionId>,
    #[n(4)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentEventStream {
    #[n(0)]
    pub task_id: TaskId,
    #[n(1)]
    pub event_seq: u64,
    #[n(2)]
    pub kind: u8,
    #[n(3)]
    pub text: String,
    #[n(4)]
    pub tool_name: Option<String>,
    #[n(5)]
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PromptOption {
    #[n(0)]
    pub option_id: String,
    #[n(1)]
    pub label: String,
    #[n(2)]
    pub kind: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentPromptAsk {
    #[n(0)]
    pub ask_id: AskId,
    #[n(1)]
    pub task_id: TaskId,
    #[n(2)]
    pub risk_level: u8,
    #[n(3)]
    pub title: String,
    #[n(4)]
    pub detail: String,
    #[n(5)]
    pub options: Vec<PromptOption>,
    #[n(6)]
    pub timeout_sec: u32,
    #[n(7)]
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentPromptReplyReq {
    #[n(0)]
    pub ask_id: AskId,
    #[n(1)]
    pub task_id: TaskId,
    #[n(2)]
    pub selected_option_id: String,
    #[n(3)]
    pub custom_text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentPromptReplyResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub ask_id: AskId,
    #[n(2)]
    pub applied: bool,
    #[n(3)]
    pub decided_by: Option<DeviceId>,
    #[n(4)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentTaskCancelReq {
    #[n(0)]
    pub task_id: TaskId,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AgentTaskCancelResp {
    #[n(0)]
    pub req_seq: u64,
    #[n(1)]
    pub task_id: TaskId,
    #[n(2)]
    pub cancelled: bool,
}

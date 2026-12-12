use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use axon_wire::{
    AgentBackendKind, AgentEventKind, AgentInfo, AskId, PromptOption, PromptOptionKind, RiskLevel,
    TaskId,
};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tracing::debug;
use uuid::Uuid;

use crate::RemoteError;

#[derive(Debug, Clone)]
pub struct AgentTaskRequest {
    pub task_id: TaskId,
    pub prompt: String,
    pub workspace: Option<PathBuf>,
    pub model: Option<String>,
}

pub enum AgentBackendEvent {
    Stream {
        kind: AgentEventKind,
        text: String,
        tool_name: Option<String>,
    },
    PromptAsk {
        ask_id: AskId,
        risk_level: RiskLevel,
        title: String,
        detail: String,
        options: Vec<PromptOption>,
        timeout_sec: u32,
        reply_tx: oneshot::Sender<Option<String>>,
    },
}

pub struct AgentTaskHandle {
    cancel_tx: Option<oneshot::Sender<()>>,
}

impl AgentTaskHandle {
    pub fn new(cancel_tx: oneshot::Sender<()>) -> Self {
        Self {
            cancel_tx: Some(cancel_tx),
        }
    }

    pub fn cancel(&mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
    }
}

pub trait AgentBackend: Send + Sync + 'static {
    fn info(&self) -> AgentInfo;
    fn start_task(
        &self,
        req: AgentTaskRequest,
        event_tx: mpsc::Sender<AgentBackendEvent>,
    ) -> Result<AgentTaskHandle, RemoteError>;
}

pub fn probe_opencode_version(bin: &str) -> Option<String> {
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub struct OpenCodeAcpBackend {
    agent_id: String,
    bin_path: String,
    version: String,
    available: bool,
    active_tasks: Arc<AtomicU32>,
    default_prompt_timeout_sec: u32,
}

impl OpenCodeAcpBackend {
    pub fn detect(default_prompt_timeout_sec: u32) -> Self {
        let bin_path = "opencode".to_string();
        let version = probe_opencode_version(&bin_path);
        Self {
            agent_id: "opencode-acp".to_string(),
            bin_path,
            available: version.is_some(),
            version: version.unwrap_or_else(|| "unavailable".to_string()),
            active_tasks: Arc::new(AtomicU32::new(0)),
            default_prompt_timeout_sec,
        }
    }
}

impl AgentBackend for OpenCodeAcpBackend {
    fn info(&self) -> AgentInfo {
        AgentInfo {
            agent_id: self.agent_id.clone(),
            name: "OpenCode (ACP)".to_string(),
            backend_kind: AgentBackendKind::OpenCodeAcp.as_u8(),
            version: self.version.clone(),
            available: self.available,
            active_tasks: self.active_tasks.load(Ordering::Relaxed),
        }
    }

    fn start_task(
        &self,
        req: AgentTaskRequest,
        event_tx: mpsc::Sender<AgentBackendEvent>,
    ) -> Result<AgentTaskHandle, RemoteError> {
        if !self.available {
            return Err(RemoteError::Backend(
                "opencode binary not found on PATH".to_string(),
            ));
        }

        let mut cmd = Command::new(&self.bin_path);
        cmd.arg("acp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(ref ws) = req.workspace {
            cmd.current_dir(ws);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| RemoteError::Backend(format!("spawn opencode acp failed: {e}")))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| RemoteError::Backend("missing opencode acp stdin".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RemoteError::Backend("missing opencode acp stdout".to_string()))?;

        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let active = Arc::clone(&self.active_tasks);
        let prompt_timeout = self.default_prompt_timeout_sec;
        active.fetch_add(1, Ordering::Relaxed);

        let cwd_str = req
            .workspace
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| {
                std::env::current_dir()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| ".".to_string())
            });

        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            let mut session_id: Option<String> = None;

            let init_req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": { "name": "axond", "version": env!("CARGO_PKG_VERSION") }
                }
            });
            if write_json_line(&mut stdin, &init_req).await.is_err() {
                let _ = event_tx
                    .send(AgentBackendEvent::Stream {
                        kind: AgentEventKind::Failed,
                        text: "failed to write ACP initialize".to_string(),
                        tool_name: None,
                    })
                    .await;
                let _ = child.kill().await;
                active.fetch_sub(1, Ordering::Relaxed);
                return;
            }

            let mut prompt_sent = false;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        if let Some(ref sid) = session_id {
                            let cancel_msg = json!({
                                "jsonrpc": "2.0",
                                "method": "session/cancel",
                                "params": { "sessionId": sid }
                            });
                            let _ = write_json_line(&mut stdin, &cancel_msg).await;
                        }
                        let _ = child.kill().await;
                        let _ = event_tx.send(AgentBackendEvent::Stream {
                            kind: AgentEventKind::Cancelled,
                            text: "task cancelled".to_string(),
                            tool_name: None,
                        }).await;
                        break;
                    }
                    line_res = reader.next_line() => {
                        let Ok(Some(line)) = line_res else {
                            break;
                        };
                        let Ok(val) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };

                        if val.get("id").and_then(Value::as_i64) == Some(1) && val.get("result").is_some() {
                            let new_sess = json!({
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "session/new",
                                "params": { "cwd": cwd_str, "mcpServers": [] }
                            });
                            let _ = write_json_line(&mut stdin, &new_sess).await;
                            continue;
                        }

                        if val.get("id").and_then(Value::as_i64) == Some(2) {
                            if let Some(sid) = val.pointer("/result/sessionId").and_then(Value::as_str) {
                                session_id = Some(sid.to_string());
                                let prompt_msg = json!({
                                    "jsonrpc": "2.0",
                                    "id": 3,
                                    "method": "session/prompt",
                                    "params": {
                                        "sessionId": sid,
                                        "prompt": [{ "type": "text", "text": req.prompt }]
                                    }
                                });
                                let _ = write_json_line(&mut stdin, &prompt_msg).await;
                                prompt_sent = true;
                            } else {
                                let _ = event_tx.send(AgentBackendEvent::Stream {
                                    kind: AgentEventKind::Failed,
                                    text: format!("ACP session/new failed: {val}"),
                                    tool_name: None,
                                }).await;
                                break;
                            }
                            continue;
                        }

                        if prompt_sent && val.get("id").and_then(Value::as_i64) == Some(3) {
                            if val.get("error").is_some() {
                                let _ = event_tx.send(AgentBackendEvent::Stream {
                                    kind: AgentEventKind::Failed,
                                    text: format!("ACP prompt error: {}", val["error"]),
                                    tool_name: None,
                                }).await;
                            } else {
                                let _ = event_tx.send(AgentBackendEvent::Stream {
                                    kind: AgentEventKind::Completed,
                                    text: "completed".to_string(),
                                    tool_name: None,
                                }).await;
                            }
                            break;
                        }

                        match val.get("method").and_then(Value::as_str) {
                            Some("session/update") => {
                                if let Some((kind, text, tool)) = parse_acp_update(&val) {
                                    let _ = event_tx.send(AgentBackendEvent::Stream {
                                        kind,
                                        text,
                                        tool_name: tool,
                                    }).await;
                                }
                            }
                            Some("session/request_permission") => {
                                let rpc_id = val.get("id").cloned().unwrap_or(json!(null));
                                let (title, detail, options) = parse_acp_permission(&val);
                                let ask_id = AskId::from_bytes(*Uuid::now_v7().as_bytes());
                                let (reply_tx, reply_rx) = oneshot::channel();
                                if event_tx.send(AgentBackendEvent::PromptAsk {
                                    ask_id,
                                    risk_level: RiskLevel::High,
                                    title,
                                    detail,
                                    options,
                                    timeout_sec: prompt_timeout,
                                    reply_tx,
                                }).await.is_ok() {
                                    let outcome = match reply_rx.await {
                                        Ok(Some(opt_id)) => json!({
                                            "outcome": { "outcome": "selected", "optionId": opt_id }
                                        }),
                                        _ => json!({
                                            "outcome": { "outcome": "cancelled" }
                                        }),
                                    };
                                    let resp = json!({
                                        "jsonrpc": "2.0",
                                        "id": rpc_id,
                                        "result": outcome
                                    });
                                    let _ = write_json_line(&mut stdin, &resp).await;
                                }
                            }
                            _ => {
                                debug!("ignoring ACP message: {line}");
                            }
                        }
                    }
                }
            }

            let _ = child.kill().await;
            let _ = child.wait().await;
            active.fetch_sub(1, Ordering::Relaxed);
        });

        Ok(AgentTaskHandle::new(cancel_tx))
    }
}

pub struct OpenCodeCliBackend {
    agent_id: String,
    bin_path: String,
    version: String,
    available: bool,
    active_tasks: Arc<AtomicU32>,
}

impl OpenCodeCliBackend {
    pub fn detect() -> Self {
        let bin_path = "opencode".to_string();
        let version = probe_opencode_version(&bin_path);
        Self {
            agent_id: "opencode-cli".to_string(),
            bin_path,
            available: version.is_some(),
            version: version.unwrap_or_else(|| "unavailable".to_string()),
            active_tasks: Arc::new(AtomicU32::new(0)),
        }
    }
}

impl AgentBackend for OpenCodeCliBackend {
    fn info(&self) -> AgentInfo {
        AgentInfo {
            agent_id: self.agent_id.clone(),
            name: "OpenCode (CLI JSON)".to_string(),
            backend_kind: AgentBackendKind::OpenCodeCli.as_u8(),
            version: self.version.clone(),
            available: self.available,
            active_tasks: self.active_tasks.load(Ordering::Relaxed),
        }
    }

    fn start_task(
        &self,
        req: AgentTaskRequest,
        event_tx: mpsc::Sender<AgentBackendEvent>,
    ) -> Result<AgentTaskHandle, RemoteError> {
        if !self.available {
            return Err(RemoteError::Backend(
                "opencode binary not found on PATH".to_string(),
            ));
        }
        let mut cmd = Command::new(&self.bin_path);
        cmd.args(["run", "--format", "json", "--thinking"]);
        if let Some(ref model) = req.model {
            cmd.args(["--model", model]);
        }
        cmd.arg(&req.prompt)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(ref ws) = req.workspace {
            cmd.current_dir(ws);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| RemoteError::Backend(format!("spawn opencode run failed: {e}")))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| RemoteError::Backend("missing opencode run stdout".to_string()))?;

        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let active = Arc::clone(&self.active_tasks);
        active.fetch_add(1, Ordering::Relaxed);

        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            let mut cancelled = false;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        cancelled = true;
                        let _ = child.kill().await;
                        let _ = event_tx.send(AgentBackendEvent::Stream {
                            kind: AgentEventKind::Cancelled,
                            text: "task cancelled".to_string(),
                            tool_name: None,
                        }).await;
                        break;
                    }
                    line_res = reader.next_line() => {
                        let Ok(Some(line)) = line_res else {
                            break;
                        };
                        let text = match serde_json::from_str::<Value>(&line) {
                            Ok(val) => val
                                .pointer("/part/text")
                                .or_else(|| val.get("text"))
                                .and_then(Value::as_str)
                                .map(str::to_string)
                                .unwrap_or(line),
                            Err(_) => line,
                        };
                        let _ = event_tx.send(AgentBackendEvent::Stream {
                            kind: AgentEventKind::TextDelta,
                            text,
                            tool_name: None,
                        }).await;
                    }
                }
            }
            let status = child.wait().await;
            if !cancelled {
                let (kind, msg) = match status {
                    Ok(s) if s.success() => (AgentEventKind::Completed, "completed".to_string()),
                    Ok(s) => (AgentEventKind::Failed, format!("exited with {s}")),
                    Err(e) => (AgentEventKind::Failed, e.to_string()),
                };
                let _ = event_tx
                    .send(AgentBackendEvent::Stream {
                        kind,
                        text: msg,
                        tool_name: None,
                    })
                    .await;
            }
            active.fetch_sub(1, Ordering::Relaxed);
        });

        Ok(AgentTaskHandle::new(cancel_tx))
    }
}

pub struct ScriptedAgentBackend {
    agent_id: String,
    prompt_timeout_sec: u32,
    require_approval: bool,
    hold_open_after_start: bool,
    active_tasks: Arc<AtomicU32>,
}

impl ScriptedAgentBackend {
    pub fn new(
        agent_id: impl Into<String>,
        prompt_timeout_sec: u32,
        require_approval: bool,
        hold_open_after_start: bool,
    ) -> Self {
        Self {
            agent_id: agent_id.into(),
            prompt_timeout_sec,
            require_approval,
            hold_open_after_start,
            active_tasks: Arc::new(AtomicU32::new(0)),
        }
    }
}

impl AgentBackend for ScriptedAgentBackend {
    fn info(&self) -> AgentInfo {
        AgentInfo {
            agent_id: self.agent_id.clone(),
            name: "Scripted Test Agent".to_string(),
            backend_kind: AgentBackendKind::Scripted.as_u8(),
            version: "1.0.0".to_string(),
            available: true,
            active_tasks: self.active_tasks.load(Ordering::Relaxed),
        }
    }

    fn start_task(
        &self,
        req: AgentTaskRequest,
        event_tx: mpsc::Sender<AgentBackendEvent>,
    ) -> Result<AgentTaskHandle, RemoteError> {
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let active = Arc::clone(&self.active_tasks);
        let timeout_sec = self.prompt_timeout_sec;
        let require_approval = self.require_approval;
        let hold_open = self.hold_open_after_start;
        active.fetch_add(1, Ordering::Relaxed);

        tokio::spawn(async move {
            let _ = event_tx
                .send(AgentBackendEvent::Stream {
                    kind: AgentEventKind::ThoughtDelta,
                    text: format!("analyzing task: {}", req.prompt),
                    tool_name: None,
                })
                .await;

            if hold_open {
                let _ = event_tx
                    .send(AgentBackendEvent::Stream {
                        kind: AgentEventKind::TextDelta,
                        text: "agent running in terminal".to_string(),
                        tool_name: None,
                    })
                    .await;
                let _ = (&mut cancel_rx).await;
                active.fetch_sub(1, Ordering::Relaxed);
                return;
            }

            if require_approval {
                let _ = event_tx
                    .send(AgentBackendEvent::Stream {
                        kind: AgentEventKind::ToolCall,
                        text: "requesting shell execution".to_string(),
                        tool_name: Some("bash".to_string()),
                    })
                    .await;

                let ask_id = AskId::from_bytes(*Uuid::now_v7().as_bytes());
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = event_tx
                    .send(AgentBackendEvent::PromptAsk {
                        ask_id,
                        risk_level: RiskLevel::High,
                        title: "Approve shell tool".to_string(),
                        detail: format!("Execute command for prompt: {}", req.prompt),
                        options: vec![
                            PromptOption {
                                option_id: "allow_once".to_string(),
                                label: "Allow once".to_string(),
                                kind: PromptOptionKind::AllowOnce.as_u8(),
                            },
                            PromptOption {
                                option_id: "reject_once".to_string(),
                                label: "Reject".to_string(),
                                kind: PromptOptionKind::RejectOnce.as_u8(),
                            },
                        ],
                        timeout_sec,
                        reply_tx,
                    })
                    .await;

                tokio::select! {
                    _ = &mut cancel_rx => {
                        let _ = event_tx.send(AgentBackendEvent::Stream {
                            kind: AgentEventKind::Cancelled,
                            text: "cancelled while waiting for approval".to_string(),
                            tool_name: None,
                        }).await;
                    }
                    reply = reply_rx => {
                        match reply {
                            Ok(Some(opt)) if opt.starts_with("allow") => {
                                let _ = event_tx.send(AgentBackendEvent::Stream {
                                    kind: AgentEventKind::ToolResult,
                                    text: format!("tool approved via {opt}"),
                                    tool_name: Some("bash".to_string()),
                                }).await;
                                let _ = event_tx.send(AgentBackendEvent::Stream {
                                    kind: AgentEventKind::Completed,
                                    text: format!("completed: {}", req.prompt),
                                    tool_name: None,
                                }).await;
                            }
                            Ok(Some(opt)) => {
                                let _ = event_tx.send(AgentBackendEvent::Stream {
                                    kind: AgentEventKind::Failed,
                                    text: format!("rejected by user ({opt})"),
                                    tool_name: Some("bash".to_string()),
                                }).await;
                            }
                            _ => {
                                let _ = event_tx.send(AgentBackendEvent::Stream {
                                    kind: AgentEventKind::Failed,
                                    text: "fail-closed: approval timed out or closed".to_string(),
                                    tool_name: Some("bash".to_string()),
                                }).await;
                            }
                        }
                    }
                }
            } else {
                let _ = event_tx
                    .send(AgentBackendEvent::Stream {
                        kind: AgentEventKind::TextDelta,
                        text: format!("done: {}", req.prompt),
                        tool_name: None,
                    })
                    .await;
                let _ = event_tx
                    .send(AgentBackendEvent::Stream {
                        kind: AgentEventKind::Completed,
                        text: "completed".to_string(),
                        tool_name: None,
                    })
                    .await;
            }
            active.fetch_sub(1, Ordering::Relaxed);
        });

        Ok(AgentTaskHandle::new(cancel_tx))
    }
}

async fn write_json_line(
    stdin: &mut tokio::process::ChildStdin,
    val: &Value,
) -> std::io::Result<()> {
    let mut line = serde_json::to_string(val).unwrap_or_default();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await?;
    stdin.flush().await
}

fn parse_acp_update(val: &Value) -> Option<(AgentEventKind, String, Option<String>)> {
    let update = val.pointer("/params/update")?;
    let kind_str = update.get("sessionUpdate").and_then(Value::as_str)?;
    match kind_str {
        "agent_message_chunk" => {
            let text = update
                .pointer("/content/text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Some((AgentEventKind::TextDelta, text, None))
        }
        "agent_thought_chunk" => {
            let text = update
                .pointer("/content/text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Some((AgentEventKind::ThoughtDelta, text, None))
        }
        "tool_call" => {
            let title = update
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("tool_call")
                .to_string();
            let tool = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .map(str::to_string);
            Some((AgentEventKind::ToolCall, title, tool))
        }
        "tool_call_update" => {
            let status = update
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("updated")
                .to_string();
            let tool = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .map(str::to_string);
            Some((AgentEventKind::ToolResult, status, tool))
        }
        _ => None,
    }
}

fn parse_acp_permission(val: &Value) -> (String, String, Vec<PromptOption>) {
    let params = val.get("params").cloned().unwrap_or(Value::Null);
    let title = params
        .pointer("/toolCall/title")
        .and_then(Value::as_str)
        .unwrap_or("Permission required")
        .to_string();
    let detail = params
        .pointer("/toolCall/rawInput")
        .map(ToString::to_string)
        .unwrap_or_else(|| title.clone());
    let mut options = Vec::new();
    if let Some(arr) = params.get("options").and_then(Value::as_array) {
        for item in arr {
            let id = item
                .get("optionId")
                .and_then(Value::as_str)
                .unwrap_or("reject")
                .to_string();
            let label = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&id)
                .to_string();
            let kind = match item.get("kind").and_then(Value::as_str) {
                Some("allow_once") => PromptOptionKind::AllowOnce,
                Some("allow_always") => PromptOptionKind::AllowAlways,
                Some("reject_always") => PromptOptionKind::RejectAlways,
                _ => PromptOptionKind::RejectOnce,
            };
            options.push(PromptOption {
                option_id: id,
                label,
                kind: kind.as_u8(),
            });
        }
    }
    if options.is_empty() {
        options.push(PromptOption {
            option_id: "allow_once".to_string(),
            label: "Allow once".to_string(),
            kind: PromptOptionKind::AllowOnce.as_u8(),
        });
        options.push(PromptOption {
            option_id: "reject_once".to_string(),
            label: "Reject".to_string(),
            kind: PromptOptionKind::RejectOnce.as_u8(),
        });
    }
    (title, detail, options)
}

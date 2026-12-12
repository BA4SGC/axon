use std::collections::VecDeque;
use std::io::stdout;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use axon_core::{ActivePathInfo, AxonNode, DeviceId, GroupId, NodeEvent, PathKind, TaskId, UserId};
use axon_svc_im::{dm_conv_id, group_conv_id, FriendContact, GroupState, ImEvent, ImService};
use axon_svc_remote::{
    AgentClientEvent, AgentEventKind, AgentInfo, AgentPromptAsk, AgentTaskSubmitReq, AttachMode,
    AttachedTerminal, ModeChangeAction, RemoteAgentClient, RemoteTerminalClient, RiskLevel,
    TermCreateReq, TermMode, TermSessionInfo, TerminalEvent,
};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct TuiConfig {
    pub default_host: Option<DeviceId>,
    pub default_agent: String,
    pub default_workspace: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Chat = 0,
    Terminal = 1,
    Agent = 2,
    Approvals = 3,
}

impl TuiTab {
    pub fn next(self) -> Self {
        match self {
            Self::Chat => Self::Terminal,
            Self::Terminal => Self::Agent,
            Self::Agent => Self::Approvals,
            Self::Approvals => Self::Chat,
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone)]
pub enum ConversationItem {
    Direct {
        user_id: UserId,
        display_name: String,
        verified: bool,
    },
    Group {
        group_id: GroupId,
        name: String,
        member_count: usize,
    },
}

impl ConversationItem {
    pub fn conv_id(&self) -> String {
        match self {
            Self::Direct { user_id, .. } => dm_conv_id(*user_id),
            Self::Group { group_id, .. } => group_conv_id(*group_id),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Direct {
                display_name,
                verified,
                ..
            } => {
                let badge = if *verified { "V" } else { "?" };
                format!("[DM:{badge}] {display_name}")
            }
            Self::Group {
                name, member_count, ..
            } => format!("[GRP:{member_count}] {name}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChatLine {
    pub sender: String,
    pub text: String,
    pub via_offline: bool,
}

#[derive(Debug, Clone)]
pub struct PendingApprovalCard {
    pub ask: AgentPromptAsk,
    pub received_at: Instant,
}

impl PendingApprovalCard {
    pub fn remaining_secs(&self) -> u64 {
        let elapsed = self.received_at.elapsed().as_secs();
        (self.ask.timeout_sec as u64).saturating_sub(elapsed)
    }
}

pub struct TuiAppState {
    pub local_user_short: String,
    pub local_device_short: String,
    pub relay_connected: bool,
    pub relay_only: bool,
    pub lan_local_addr: Option<SocketAddr>,
    pub discovered_lan_count: usize,
    pub host_device: Option<DeviceId>,
    pub host_path: ActivePathInfo,
    pub active_tab: TuiTab,
    pub status_line: String,

    pub conversations: Vec<ConversationItem>,
    pub selected_conv: usize,
    pub chat_messages: Vec<ChatLine>,
    pub chat_input: String,

    pub term_sessions: Vec<TermSessionInfo>,
    pub selected_term_idx: usize,
    pub attached_session_label: Option<String>,
    pub attached_access: AttachMode,
    pub attached_mode: TermMode,
    pub term_lines: VecDeque<String>,
    pub term_current_line: String,

    pub agents: Vec<AgentInfo>,
    pub selected_agent_idx: usize,
    pub default_agent: String,
    pub default_workspace: Option<String>,
    pub active_task_id: Option<TaskId>,
    pub agent_log: VecDeque<(String, String)>,
    pub agent_input: String,

    pub approvals: Vec<PendingApprovalCard>,
    pub selected_approval: usize,
}

impl TuiAppState {
    pub fn new(
        local_user: UserId,
        local_device: DeviceId,
        relay_connected: bool,
        relay_only: bool,
        lan_local_addr: Option<SocketAddr>,
        cfg: &TuiConfig,
    ) -> Self {
        Self {
            local_user_short: local_user.short_id(),
            local_device_short: local_device.short_id(),
            relay_connected,
            relay_only,
            lan_local_addr,
            discovered_lan_count: 0,
            host_device: cfg.default_host,
            host_path: ActivePathInfo::default(),
            active_tab: TuiTab::Chat,
            status_line: "Ready. F1-F4 switch views, Ctrl+R toggle Relay-Only, Ctrl+Q quit."
                .to_string(),
            conversations: Vec::new(),
            selected_conv: 0,
            chat_messages: Vec::new(),
            chat_input: String::new(),
            term_sessions: Vec::new(),
            selected_term_idx: 0,
            attached_session_label: None,
            attached_access: AttachMode::ReadOnly,
            attached_mode: TermMode::Idle,
            term_lines: VecDeque::with_capacity(512),
            term_current_line: String::new(),
            agents: Vec::new(),
            selected_agent_idx: 0,
            default_agent: cfg.default_agent.clone(),
            default_workspace: cfg.default_workspace.clone(),
            active_task_id: None,
            agent_log: VecDeque::with_capacity(512),
            agent_input: String::new(),
            approvals: Vec::new(),
            selected_approval: 0,
        }
    }

    pub fn sync_conversations(&mut self, friends: Vec<FriendContact>, groups: Vec<GroupState>) {
        let mut items = Vec::new();
        for f in friends {
            if let Some(uid) = f.user_id() {
                items.push(ConversationItem::Direct {
                    user_id: uid,
                    display_name: f.display_name,
                    verified: f.verified,
                });
            }
        }
        for g in groups {
            if let Some(gid) = g.group_id() {
                items.push(ConversationItem::Group {
                    group_id: gid,
                    name: g.name,
                    member_count: g.members.len(),
                });
            }
        }
        self.conversations = items;
        if self.selected_conv >= self.conversations.len() {
            self.selected_conv = 0;
        }
    }

    pub fn push_terminal_bytes(&mut self, bytes: &[u8]) {
        let cleaned = strip_ansi_sequences(&String::from_utf8_lossy(bytes));
        for ch in cleaned.chars() {
            match ch {
                '\r' => {}
                '\n' => {
                    let completed = std::mem::take(&mut self.term_current_line);
                    self.term_lines.push_back(completed);
                    while self.term_lines.len() > 400 {
                        self.term_lines.pop_front();
                    }
                }
                '\x08' => {
                    self.term_current_line.pop();
                }
                c if !c.is_control() || c == '\t' => {
                    self.term_current_line.push(c);
                }
                _ => {}
            }
        }
    }

    pub fn push_agent_log(&mut self, tag: impl Into<String>, text: impl Into<String>) {
        self.agent_log.push_back((tag.into(), text.into()));
        while self.agent_log.len() > 400 {
            self.agent_log.pop_front();
        }
    }

    pub fn selected_agent_id(&self) -> String {
        self.agents
            .get(self.selected_agent_idx)
            .map(|a| a.agent_id.clone())
            .unwrap_or_else(|| self.default_agent.clone())
    }

    pub fn prune_expired_approvals(&mut self) {
        self.approvals.retain(|c| c.remaining_secs() > 0);
        if self.selected_approval >= self.approvals.len() {
            self.selected_approval = self.approvals.len().saturating_sub(1);
        }
    }
}

pub fn render_ui(frame: &mut Frame, state: &TuiAppState) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    render_header(frame, root[0], state);

    match state.active_tab {
        TuiTab::Chat => render_chat_tab(frame, root[1], state),
        TuiTab::Terminal => render_terminal_tab(frame, root[1], state),
        TuiTab::Agent => render_agent_tab(frame, root[1], state),
        TuiTab::Approvals => render_approvals_tab(frame, root[1], state),
    }

    render_footer(frame, root[2], state);
}

fn render_header(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(46), Constraint::Length(34)])
        .split(area);

    let approval_label = if state.approvals.is_empty() {
        "4:Approvals".to_string()
    } else {
        format!("4:Approvals({})", state.approvals.len())
    };
    let titles = vec![
        Line::from("1:Chat"),
        Line::from("2:Term"),
        Line::from("3:Agent"),
        Line::from(Span::styled(
            approval_label,
            if state.approvals.is_empty() {
                Style::default()
            } else {
                Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD)
            },
        )),
    ];
    let tabs = Tabs::new(titles)
        .select(state.active_tab.index())
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Axon [u:{} d:{}] ",
            state.local_user_short, state.local_device_short
        )))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, chunks[0]);

    let relay_badge = if state.relay_connected {
        Span::styled("R:ON", Style::default().fg(Color::Green))
    } else {
        Span::styled("R:OFF", Style::default().fg(Color::Red))
    };
    let path_badge = match state.host_path.kind {
        PathKind::LanDirect => {
            let rtt = state
                .host_path
                .lan_rtt_ms
                .map(|r| format!("{r}ms"))
                .unwrap_or_else(|| "LAN".to_string());
            Span::styled(
                format!("PATH:LAN({rtt})"),
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            )
        }
        PathKind::CloudRelay => Span::styled("PATH:RELAY", Style::default().fg(Color::Yellow)),
    };
    let mode_badge = if state.relay_only {
        Span::styled("ONLY", Style::default().fg(Color::Magenta))
    } else {
        Span::styled("HYB", Style::default().fg(Color::Cyan))
    };

    let info = Paragraph::new(Line::from(vec![
        relay_badge,
        Span::raw("|"),
        path_badge,
        Span::raw("|"),
        mode_badge,
    ]))
    .block(Block::default().borders(Borders::ALL).title(" Link "));
    frame.render_widget(info, chunks[1]);
}

fn render_chat_tab(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(28), Constraint::Min(30)])
        .split(area);

    let items: Vec<ListItem> = if state.conversations.is_empty() {
        vec![ListItem::new("(no friends/groups loaded)")]
    } else {
        state
            .conversations
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let style = if idx == state.selected_conv {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(c.label()).style(style)
            })
            .collect()
    };
    let left = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Conversations (Up/Down) "),
    );
    frame.render_widget(left, cols[0]);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(3)])
        .split(cols[1]);

    let conv_title = state
        .conversations
        .get(state.selected_conv)
        .map(|c| format!(" Messages: {} ", c.label()))
        .unwrap_or_else(|| " Messages ".to_string());

    let msg_lines: Vec<Line> = if state.chat_messages.is_empty() {
        vec![Line::from(Span::styled(
            "No messages yet. Type below and press Enter to send E2EE message.",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        state
            .chat_messages
            .iter()
            .map(|m| {
                let src_tag = if m.via_offline { "[offline] " } else { "" };
                Line::from(vec![
                    Span::styled(
                        format!("{}{}: ", src_tag, m.sender),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(&m.text),
                ])
            })
            .collect()
    };
    let visible_height = right[0].height.saturating_sub(2) as usize;
    let scroll_y = msg_lines.len().saturating_sub(visible_height) as u16;
    let history = Paragraph::new(msg_lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0))
        .block(Block::default().borders(Borders::ALL).title(conv_title));
    frame.render_widget(history, right[0]);

    let input = Paragraph::new(format!("> {}", state.chat_input)).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Send Encrypted Message (Enter) "),
    );
    frame.render_widget(input, right[1]);
}

fn render_terminal_tab(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(30), Constraint::Min(30)])
        .split(area);

    let sess_items: Vec<ListItem> = if state.host_device.is_none() {
        vec![ListItem::new("(pass --host <DEVICE_ID>)")]
    } else if state.term_sessions.is_empty() {
        vec![ListItem::new("(no sessions; Ctrl+N new, F5 refresh)")]
    } else {
        state
            .term_sessions
            .iter()
            .enumerate()
            .map(|(idx, s)| {
                let style = if idx == state.selected_term_idx {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(format!(
                    "{} ({}x{} att={})",
                    s.name, s.cols, s.rows, s.attached_count
                ))
                .style(style)
            })
            .collect()
    };
    let left = List::new(sess_items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Sessions (Enter/Ctrl+N/F5) "),
    );
    frame.render_widget(left, cols[0]);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(cols[1]);

    let banner = if let Some(ref label) = state.attached_session_label {
        let (mode_text, color) = match state.attached_access {
            AttachMode::Control => (
                format!(
                    "CONTROL ACTIVE ({label}, host={:?}) - keys live | Ctrl+O ReadOnly | Ctrl+] Detach",
                    state.attached_mode
                ),
                Color::LightGreen,
            ),
            AttachMode::ReadOnly => (
                format!(
                    "READ-ONLY ({label}, host={:?}) - input blocked | Ctrl+T Takeover | Ctrl+] Detach",
                    state.attached_mode
                ),
                Color::Yellow,
            ),
        };
        Paragraph::new(Span::styled(
            mode_text,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ))
    } else {
        Paragraph::new(Span::styled(
            "Not attached. Press Enter to attach ReadOnly or Ctrl+N to create a persistent session.",
            Style::default().fg(Color::DarkGray),
        ))
    }
    .block(Block::default().borders(Borders::ALL).title(" Terminal Lock "));
    frame.render_widget(banner, right[0]);

    let mut lines: Vec<Line> = state
        .term_lines
        .iter()
        .map(|l| Line::from(l.as_str()))
        .collect();
    if !state.term_current_line.is_empty() {
        lines.push(Line::from(state.term_current_line.as_str()));
    }
    let visible = right[1].height.saturating_sub(2) as usize;
    let scroll_y = lines.len().saturating_sub(visible) as u16;
    let term_view = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Remote PTY Stream "),
        );
    frame.render_widget(term_view, right[1]);
}

fn render_agent_tab(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(6),
            Constraint::Length(3),
        ])
        .split(area);

    let agent_items: Vec<ListItem> = if state.agents.is_empty() {
        vec![ListItem::new(format!(
            "Default agent: {} (press F5 to query host)",
            state.default_agent
        ))]
    } else {
        state
            .agents
            .iter()
            .enumerate()
            .map(|(idx, a)| {
                let style = if idx == state.selected_agent_idx {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(format!(
                    "{}  {}  [{}] avail={} active={}",
                    a.agent_id, a.name, a.version, a.available, a.active_tasks
                ))
                .style(style)
            })
            .collect()
    };
    let top = List::new(agent_items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Host AI Agents (Up/Down, F5 Refresh, Ctrl+X Cancel Task) "),
    );
    frame.render_widget(top, rows[0]);

    let log_lines: Vec<Line> = if state.agent_log.is_empty() {
        vec![Line::from(Span::styled(
            "Submit a prompt below to stream OpenCode output and tool calls.",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        state
            .agent_log
            .iter()
            .map(|(tag, text)| {
                let tag_color = match tag.as_str() {
                    "TOOL" => Color::Yellow,
                    "ERR" | "FAIL" => Color::Red,
                    "DONE" => Color::Green,
                    "THOUGHT" => Color::DarkGray,
                    _ => Color::Cyan,
                };
                Line::from(vec![
                    Span::styled(
                        format!("[{tag}] "),
                        Style::default().fg(tag_color).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(text.as_str()),
                ])
            })
            .collect()
    };
    let visible = rows[1].height.saturating_sub(2) as usize;
    let scroll_y = log_lines.len().saturating_sub(visible) as u16;
    let task_title = match state.active_task_id {
        Some(tid) => format!(" Agent Stream (active task={}) ", tid.short_id()),
        None => " Agent Stream ".to_string(),
    };
    let mid = Paragraph::new(log_lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0))
        .block(Block::default().borders(Borders::ALL).title(task_title));
    frame.render_widget(mid, rows[1]);

    let prompt_box = Paragraph::new(format!("> {}", state.agent_input)).block(
        Block::default().borders(Borders::ALL).title(format!(
            " Agent Prompt -> {} (Enter) ",
            state.selected_agent_id()
        )),
    );
    frame.render_widget(prompt_box, rows[2]);
}

fn render_approvals_tab(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    if state.approvals.is_empty() {
        let empty = Paragraph::new(
            "No pending fail-closed tool approval requests.\n\n\
             When an AI Agent on your host requests a sensitive action, an approval card appears here\n\
             with risk level, detail, countdown timer, and numbered options (press 1..9 to decide).\n\
             Unanswered prompts automatically deny on timeout (Fail-Closed).",
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Agent Tool Approvals "),
        );
        frame.render_widget(empty, area);
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(32), Constraint::Min(36)])
        .split(area);

    let list_items: Vec<ListItem> = state
        .approvals
        .iter()
        .enumerate()
        .map(|(idx, card)| {
            let risk = RiskLevel::try_from_u8(card.ask.risk_level).unwrap_or(RiskLevel::High);
            let risk_color = match risk {
                RiskLevel::High => Color::LightRed,
                RiskLevel::Medium => Color::Yellow,
                RiskLevel::Low => Color::Green,
            };
            let style = if idx == state.selected_approval {
                Style::default()
                    .fg(Color::Black)
                    .bg(risk_color)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(risk_color)
            };
            ListItem::new(format!(
                "[{:?} {}s] {}",
                risk,
                card.remaining_secs(),
                card.ask.title
            ))
            .style(style)
        })
        .collect();
    let left = List::new(list_items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Pending Cards (Up/Down) "),
    );
    frame.render_widget(left, cols[0]);

    if let Some(card) = state.approvals.get(state.selected_approval) {
        let risk = RiskLevel::try_from_u8(card.ask.risk_level).unwrap_or(RiskLevel::High);
        let risk_color = match risk {
            RiskLevel::High => Color::LightRed,
            RiskLevel::Medium => Color::Yellow,
            RiskLevel::Low => Color::Green,
        };
        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    "Risk Level : ",
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{risk:?}"),
                    Style::default().fg(risk_color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "   Timeout remaining: {}s (Fail-Closed)",
                    card.remaining_secs()
                )),
            ]),
            Line::from(format!("Task ID    : {}", card.ask.task_id)),
            Line::from(format!("Title      : {}", card.ask.title)),
            Line::from(""),
            Line::from(Span::styled(
                "Detail:",
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(card.ask.detail.as_str()),
            Line::from(""),
            Line::from(Span::styled(
                "Press option number key (1..9) to respond:",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
        ];
        for (idx, opt) in card.ask.options.iter().enumerate() {
            lines.push(Line::from(format!(
                "  [{}] {} ({})",
                idx + 1,
                opt.label,
                opt.option_id
            )));
        }
        let detail = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Approval Detail "),
        );
        frame.render_widget(detail, cols[1]);
    }
}

fn render_footer(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let lan_str = state
        .lan_local_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "disabled".to_string());
    let line = Line::from(vec![
        Span::styled(
            format!("LAN:{lan_str} mDNS:{} | ", state.discovered_lan_count),
            Style::default().fg(Color::DarkGray),
        ),
        Span::raw(&state.status_line),
    ]);
    let footer = Paragraph::new(line).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Status [Ctrl+R: Relay-Only | Ctrl+Q: Quit] "),
    );
    frame.render_widget(footer, area);
}

fn strip_ansi_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for ch in chars.by_ref() {
                    if ('@'..='~').contains(&ch) {
                        break;
                    }
                }
            } else if matches!(chars.peek(), Some(']')) {
                chars.next();
                while let Some(ch) = chars.next() {
                    if ch == '\x07' {
                        break;
                    }
                    if ch == '\x1b' && matches!(chars.peek(), Some('\\')) {
                        chars.next();
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn key_event_to_pty_bytes(key: KeyEvent) -> Option<Vec<u8>> {
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        if let KeyCode::Char(c) = key.code {
            let lower = c.to_ascii_lowercase();
            if lower.is_ascii_lowercase() {
                let byte = (lower as u8) - b'a' + 1;
                return Some(vec![byte]);
            }
        }
    }
    match key.code {
        KeyCode::Char(c) => Some(c.to_string().into_bytes()),
        KeyCode::Enter => Some(vec![b'\r']),
        KeyCode::Backspace => Some(vec![0x7F]),
        KeyCode::Tab => Some(vec![b'\t']),
        KeyCode::Esc => Some(vec![0x1B]),
        KeyCode::Up => Some(b"\x1b[A".to_vec()),
        KeyCode::Down => Some(b"\x1b[B".to_vec()),
        KeyCode::Right => Some(b"\x1b[C".to_vec()),
        KeyCode::Left => Some(b"\x1b[D".to_vec()),
        _ => None,
    }
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        stdout().execute(EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = stdout().execute(LeaveAlternateScreen);
    }
}

pub async fn run_tui(
    node: AxonNode,
    im: ImService,
    term_client: RemoteTerminalClient,
    agent_client: RemoteAgentClient,
    cfg: TuiConfig,
) -> Result<()> {
    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut state = TuiAppState::new(
        node.user_id(),
        node.device_id(),
        node.is_relay_connected(),
        node.is_relay_only(),
        node.lan_local_addr(),
        &cfg,
    );
    state.discovered_lan_count = node.discovered_lan_peers().len();
    if let Some(host) = state.host_device {
        state.host_path = node.active_path(host);
    }
    state.sync_conversations(im.list_friends(), im.list_groups());
    reload_selected_chat_history(&im, &mut state);

    if let Some(host) = state.host_device {
        if let Ok(sessions) = term_client.list_sessions(host).await {
            state.term_sessions = sessions;
        }
        if let Ok(agents) = agent_client.list_agents(host).await {
            state.agents = agents;
        }
    }

    let mut node_rx = node.subscribe_events();
    let mut im_rx = im.subscribe();
    let mut agent_rx = agent_client.subscribe();

    let (key_tx, mut key_rx) = tokio::sync::mpsc::channel::<KeyEvent>(128);
    let stop_reader = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_reader_bg = std::sync::Arc::clone(&stop_reader);
    std::thread::spawn(move || {
        while !stop_reader_bg.load(std::sync::atomic::Ordering::Acquire) {
            if let Ok(true) = event::poll(Duration::from_millis(50)) {
                if let Ok(Event::Key(k)) = event::read() {
                    if k.kind == KeyEventKind::Press && key_tx.blocking_send(k).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut attached: Option<AttachedTerminal> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        state.prune_expired_approvals();
        state.relay_connected = node.is_relay_connected();
        state.relay_only = node.is_relay_only();
        state.discovered_lan_count = node.discovered_lan_peers().len();
        if let Some(host) = state.host_device {
            state.host_path = node.active_path(host);
        }
        terminal.draw(|f| render_ui(f, &state))?;

        tokio::select! {
            _ = tick.tick() => {}
            maybe_key = key_rx.recv() => {
                let Some(key) = maybe_key else { break; };
                if handle_key_event(
                    key,
                    &node,
                    &im,
                    &term_client,
                    &agent_client,
                    &mut attached,
                    &mut state,
                ).await {
                    break;
                }
            }
            maybe_node = node_rx.recv() => {
                if let Ok(ev) = maybe_node {
                    match ev {
                        NodeEvent::RelayConnected => {
                            state.relay_connected = true;
                            state.status_line = "Cloud relay connected.".to_string();
                        }
                        NodeEvent::RelayDisconnected(r) => {
                            state.relay_connected = false;
                            state.status_line = format!("Cloud relay disconnected: {r}");
                        }
                        NodeEvent::PathSwitched { peer, path } => {
                            if Some(peer) == state.host_device {
                                state.host_path = path.clone();
                            }
                            state.status_line = format!("Path switched for {} -> {:?}", peer.short_id(), path.kind);
                        }
                        NodeEvent::LanPeerDiscovered(p) => {
                            state.status_line = format!("mDNS discovered LAN peer {}", p.device_id.short_id());
                        }
                        NodeEvent::LanAuthRejected { peer, addr, reason } => {
                            state.status_line = format!(
                                "BLOCKED spoofed LAN peer {} at {}: {}",
                                peer.short_id(), addr, reason
                            );
                        }
                        _ => {}
                    }
                }
            }
            maybe_im = im_rx.recv() => {
                if let Ok(ev) = maybe_im {
                    match ev {
                        ImEvent::MessageReceived { message, via_offline, .. } => {
                            state.sync_conversations(im.list_friends(), im.list_groups());
                            reload_selected_chat_history(&im, &mut state);
                            state.status_line = format!(
                                "New {}IM from {}",
                                if via_offline { "offline " } else { "" },
                                message.sender_user_id.short_id()
                            );
                        }
                        ImEvent::GroupUpdated { .. } => {
                            state.sync_conversations(im.list_friends(), im.list_groups());
                        }
                        ImEvent::FriendKeyChangeAlert { user_id } => {
                            state.status_line = format!(
                                "SECURITY ALERT: public key changed for {}",
                                user_id.short_id()
                            );
                        }
                        _ => {}
                    }
                }
            }
            maybe_agent = agent_rx.recv() => {
                if let Ok(ev) = maybe_agent {
                    match ev {
                        AgentClientEvent::StreamEvent(s) => {
                            let kind = AgentEventKind::try_from_u8(s.kind).ok();
                            match kind {
                                Some(AgentEventKind::TextDelta) => state.push_agent_log("TEXT", s.text),
                                Some(AgentEventKind::ThoughtDelta) => state.push_agent_log("THOUGHT", s.text),
                                Some(AgentEventKind::ToolCall) => {
                                    state.push_agent_log("TOOL", format!("{:?}: {}", s.tool_name, s.text));
                                }
                                Some(AgentEventKind::ToolResult) => {
                                    state.push_agent_log("RESULT", format!("{:?}: {}", s.tool_name, s.text));
                                }
                                Some(AgentEventKind::Completed) => {
                                    state.push_agent_log("DONE", s.text);
                                    if state.active_task_id == Some(s.task_id) {
                                        state.active_task_id = None;
                                    }
                                }
                                Some(AgentEventKind::Failed)
                                | Some(AgentEventKind::Cancelled)
                                | Some(AgentEventKind::PausedByTakeover) => {
                                    state.push_agent_log("FAIL", format!("{kind:?}: {}", s.text));
                                    if state.active_task_id == Some(s.task_id) {
                                        state.active_task_id = None;
                                    }
                                }
                                None => {}
                            }
                        }
                        AgentClientEvent::PromptAsk(ask) => {
                            state.status_line = format!(
                                "APPROVAL NEEDED: {} (press F4 to respond)",
                                ask.title
                            );
                            state.approvals.push(PendingApprovalCard {
                                ask,
                                received_at: Instant::now(),
                            });
                        }
                        AgentClientEvent::PromptClosed(closed) => {
                            state.approvals.retain(|c| c.ask.ask_id != closed.ask_id);
                            state.status_line = format!(
                                "Approval {} closed (applied={})",
                                closed.ask_id.short_id(),
                                closed.applied
                            );
                        }
                    }
                }
            }
            maybe_term = async {
                match attached.as_mut() {
                    Some(a) => a.events.recv().await,
                    None => std::future::pending::<Option<TerminalEvent>>().await,
                }
            } => {
                match maybe_term {
                    Some(TerminalEvent::Output { data, .. }) => {
                        state.push_terminal_bytes(&data);
                    }
                    Some(TerminalEvent::ModeChanged { mode, your_access, .. }) => {
                        state.attached_mode = mode;
                        state.attached_access = your_access;
                        state.status_line = format!("Terminal mode={mode:?} access={your_access:?}");
                    }
                    Some(TerminalEvent::HostError { code, message }) => {
                        state.status_line = format!("Terminal host error ({code}): {message}");
                    }
                    None => {
                        attached = None;
                        state.attached_session_label = None;
                        state.status_line = "Terminal session detached.".to_string();
                    }
                }
            }
        }
    }

    stop_reader.store(true, std::sync::atomic::Ordering::Release);
    if let Some(a) = attached {
        let _ = a.detach().await;
    }
    Ok(())
}

async fn handle_key_event(
    key: KeyEvent,
    node: &AxonNode,
    im: &ImService,
    term_client: &RemoteTerminalClient,
    agent_client: &RemoteAgentClient,
    attached: &mut Option<AttachedTerminal>,
    state: &mut TuiAppState,
) -> bool {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('q') {
        return true;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('r') {
        let next = !node.is_relay_only();
        node.set_relay_only(next);
        state.relay_only = next;
        state.status_line = if next {
            "Switched to Relay-Only mode (LAN closed).".to_string()
        } else {
            "Switched to Hybrid mode (LAN probing enabled).".to_string()
        };
        return false;
    }

    match key.code {
        KeyCode::F(1) => {
            state.active_tab = TuiTab::Chat;
            return false;
        }
        KeyCode::F(2) => {
            state.active_tab = TuiTab::Terminal;
            return false;
        }
        KeyCode::F(3) => {
            state.active_tab = TuiTab::Agent;
            return false;
        }
        KeyCode::F(4) => {
            state.active_tab = TuiTab::Approvals;
            return false;
        }
        KeyCode::Char('1') if key.modifiers.contains(KeyModifiers::ALT) => {
            state.active_tab = TuiTab::Chat;
            return false;
        }
        KeyCode::Char('2') if key.modifiers.contains(KeyModifiers::ALT) => {
            state.active_tab = TuiTab::Terminal;
            return false;
        }
        KeyCode::Char('3') if key.modifiers.contains(KeyModifiers::ALT) => {
            state.active_tab = TuiTab::Agent;
            return false;
        }
        KeyCode::Char('4') if key.modifiers.contains(KeyModifiers::ALT) => {
            state.active_tab = TuiTab::Approvals;
            return false;
        }
        KeyCode::Tab
            if !(state.active_tab == TuiTab::Terminal
                && attached.is_some()
                && state.attached_access == AttachMode::Control) =>
        {
            state.active_tab = state.active_tab.next();
            return false;
        }
        _ => {}
    }

    match state.active_tab {
        TuiTab::Chat => handle_chat_key(key, im, state),
        TuiTab::Terminal => handle_terminal_key(key, term_client, attached, state).await,
        TuiTab::Agent => handle_agent_key(key, agent_client, state).await,
        TuiTab::Approvals => handle_approvals_key(key, agent_client, state).await,
    }
    false
}

fn handle_chat_key(key: KeyEvent, im: &ImService, state: &mut TuiAppState) {
    match key.code {
        KeyCode::Up => {
            if state.selected_conv > 0 {
                state.selected_conv -= 1;
                reload_selected_chat_history(im, state);
            }
        }
        KeyCode::Down => {
            if state.selected_conv + 1 < state.conversations.len() {
                state.selected_conv += 1;
                reload_selected_chat_history(im, state);
            }
        }
        KeyCode::Backspace => {
            state.chat_input.pop();
        }
        KeyCode::Enter => {
            let text = std::mem::take(&mut state.chat_input);
            if text.trim().is_empty() {
                return;
            }
            if let Some(conv) = state.conversations.get(state.selected_conv).cloned() {
                let res = match conv {
                    ConversationItem::Direct { user_id, .. } => {
                        im.send_direct_text(user_id, text, None)
                    }
                    ConversationItem::Group { group_id, .. } => {
                        im.send_group_text(group_id, text, None)
                    }
                };
                match res {
                    Ok(mid) => {
                        reload_selected_chat_history(im, state);
                        state.status_line = format!("Sent E2EE message {}", mid.short_id());
                    }
                    Err(e) => {
                        state.status_line = format!("IM send error: {e}");
                    }
                }
            } else {
                state.status_line = "No conversation selected.".to_string();
            }
        }
        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            state.chat_input.push(c);
        }
        _ => {}
    }
}

async fn handle_terminal_key(
    key: KeyEvent,
    term_client: &RemoteTerminalClient,
    attached: &mut Option<AttachedTerminal>,
    state: &mut TuiAppState,
) {
    let Some(host) = state.host_device else {
        state.status_line = "No --host configured for terminal operations.".to_string();
        return;
    };

    if let Some(att) = attached.as_ref() {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char(']') | KeyCode::Char('d'))
        {
            let _ = att.detach().await;
            *attached = None;
            state.attached_session_label = None;
            state.status_line = "Detached from terminal (session stays alive on host).".to_string();
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('t') {
            match att.change_mode(ModeChangeAction::RequestControl).await {
                Ok(resp) => {
                    state.attached_access =
                        AttachMode::try_from_u8(resp.your_access).unwrap_or(AttachMode::ReadOnly);
                    state.attached_mode =
                        TermMode::try_from_u8(resp.mode).unwrap_or(TermMode::HumanControl);
                    state.status_line = format!("Mode updated: access={:?}", state.attached_access);
                }
                Err(e) => state.status_line = format!("Takeover request failed: {e}"),
            }
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('f') {
            match att.change_mode(ModeChangeAction::ForceTakeover).await {
                Ok(resp) => {
                    state.attached_access =
                        AttachMode::try_from_u8(resp.your_access).unwrap_or(AttachMode::Control);
                    state.attached_mode =
                        TermMode::try_from_u8(resp.mode).unwrap_or(TermMode::HumanControl);
                    state.status_line = "Force takeover granted.".to_string();
                }
                Err(e) => state.status_line = format!("Force takeover failed: {e}"),
            }
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('o') {
            match att.change_mode(ModeChangeAction::ReleaseToReadOnly).await {
                Ok(resp) => {
                    state.attached_access =
                        AttachMode::try_from_u8(resp.your_access).unwrap_or(AttachMode::ReadOnly);
                    state.attached_mode =
                        TermMode::try_from_u8(resp.mode).unwrap_or(TermMode::Idle);
                    state.status_line = "Released write lock back to ReadOnly.".to_string();
                }
                Err(e) => state.status_line = format!("Release failed: {e}"),
            }
            return;
        }
        if let Some(bytes) = key_event_to_pty_bytes(key) {
            if let Err(e) = att.write_input(&bytes).await {
                state.status_line = format!("Input blocked: {e} (Ctrl+T to take control)");
            }
        }
        return;
    }

    match key.code {
        KeyCode::Up => {
            if state.selected_term_idx > 0 {
                state.selected_term_idx -= 1;
            }
        }
        KeyCode::Down => {
            if state.selected_term_idx + 1 < state.term_sessions.len() {
                state.selected_term_idx += 1;
            }
        }
        KeyCode::F(5) => match term_client.list_sessions(host).await {
            Ok(sessions) => {
                state.term_sessions = sessions;
                state.status_line = format!("Loaded {} session(s).", state.term_sessions.len());
            }
            Err(e) => state.status_line = format!("List sessions failed: {e}"),
        },
        KeyCode::Char('n') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            let (cols, rows) = crossterm::terminal::size().unwrap_or((100, 30));
            match term_client
                .create_and_attach(
                    host,
                    TermCreateReq {
                        name: Some("tui-shell".to_string()),
                        cols: cols.saturating_sub(34).max(40),
                        rows: rows.saturating_sub(10).max(12),
                        cwd: None,
                        shell: None,
                        attach_mode: AttachMode::Control.as_u8(),
                    },
                )
                .await
            {
                Ok(att) => {
                    state.attached_session_label = Some(format!(
                        "{} ({})",
                        att.session.name,
                        att.session.session_id.short_id()
                    ));
                    state.attached_access = att.current_access();
                    state.attached_mode =
                        TermMode::try_from_u8(att.session.mode).unwrap_or(TermMode::HumanControl);
                    state.term_lines.clear();
                    state.term_current_line.clear();
                    *attached = Some(att);
                    state.status_line = "Created and attached terminal session.".to_string();
                }
                Err(e) => state.status_line = format!("Create session failed: {e}"),
            }
        }
        KeyCode::Enter => {
            if let Some(sel) = state.term_sessions.get(state.selected_term_idx).cloned() {
                let (cols, rows) = crossterm::terminal::size().unwrap_or((100, 30));
                match term_client
                    .attach_session(
                        host,
                        sel.session_id,
                        AttachMode::ReadOnly,
                        None,
                        Some((
                            cols.saturating_sub(34).max(40),
                            rows.saturating_sub(10).max(12),
                        )),
                    )
                    .await
                {
                    Ok(att) => {
                        state.attached_session_label = Some(format!(
                            "{} ({})",
                            att.session.name,
                            att.session.session_id.short_id()
                        ));
                        state.attached_access = att.current_access();
                        state.attached_mode =
                            TermMode::try_from_u8(att.session.mode).unwrap_or(TermMode::Idle);
                        state.term_lines.clear();
                        state.term_current_line.clear();
                        *attached = Some(att);
                        state.status_line =
                            "Attached in ReadOnly mode (Ctrl+T to take control).".to_string();
                    }
                    Err(e) => state.status_line = format!("Attach failed: {e}"),
                }
            }
        }
        _ => {}
    }
}

async fn handle_agent_key(
    key: KeyEvent,
    agent_client: &RemoteAgentClient,
    state: &mut TuiAppState,
) {
    let Some(host) = state.host_device else {
        state.status_line = "No --host configured for AI agent operations.".to_string();
        return;
    };

    match key.code {
        KeyCode::Up => {
            if state.selected_agent_idx > 0 {
                state.selected_agent_idx -= 1;
            }
        }
        KeyCode::Down => {
            if state.selected_agent_idx + 1 < state.agents.len() {
                state.selected_agent_idx += 1;
            }
        }
        KeyCode::F(5) => match agent_client.list_agents(host).await {
            Ok(list) => {
                state.agents = list;
                state.status_line = format!("Loaded {} agent(s).", state.agents.len());
            }
            Err(e) => state.status_line = format!("List agents failed: {e}"),
        },
        KeyCode::Char('x') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            if let Some(tid) = state.active_task_id {
                match agent_client.cancel_task(host, tid).await {
                    Ok(cancelled) => {
                        state.status_line = format!("Cancel task {}: {cancelled}", tid.short_id());
                    }
                    Err(e) => state.status_line = format!("Cancel failed: {e}"),
                }
            }
        }
        KeyCode::Backspace => {
            state.agent_input.pop();
        }
        KeyCode::Enter => {
            let prompt = std::mem::take(&mut state.agent_input);
            if prompt.trim().is_empty() {
                return;
            }
            let task_id = TaskId::from_bytes(*Uuid::now_v7().as_bytes());
            let agent_id = state.selected_agent_id();
            match agent_client
                .submit_task(
                    host,
                    AgentTaskSubmitReq {
                        task_id,
                        agent_id: agent_id.clone(),
                        prompt: prompt.clone(),
                        workspace: state.default_workspace.clone(),
                        session_id: None,
                        model: None,
                    },
                )
                .await
            {
                Ok(resp) => {
                    state.active_task_id = Some(resp.task_id);
                    state.push_agent_log("SUBMIT", format!("[{agent_id}] {prompt}"));
                    state.status_line = format!("Submitted task {}", resp.task_id.short_id());
                }
                Err(e) => {
                    state.push_agent_log("ERR", e.to_string());
                    state.status_line = format!("Task submit failed: {e}");
                }
            }
        }
        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            state.agent_input.push(c);
        }
        _ => {}
    }
}

async fn handle_approvals_key(
    key: KeyEvent,
    agent_client: &RemoteAgentClient,
    state: &mut TuiAppState,
) {
    let Some(host) = state.host_device else {
        return;
    };
    match key.code {
        KeyCode::Up => {
            if state.selected_approval > 0 {
                state.selected_approval -= 1;
            }
        }
        KeyCode::Down => {
            if state.selected_approval + 1 < state.approvals.len() {
                state.selected_approval += 1;
            }
        }
        KeyCode::Char(ch) if ch.is_ascii_digit() && ch != '0' => {
            let idx = (ch as usize) - ('1' as usize);
            if let Some(card) = state.approvals.get(state.selected_approval).cloned() {
                if let Some(opt) = card.ask.options.get(idx) {
                    match agent_client
                        .reply_prompt(
                            host,
                            card.ask.ask_id,
                            card.ask.task_id,
                            opt.option_id.clone(),
                            None,
                        )
                        .await
                    {
                        Ok(resp) => {
                            state.approvals.retain(|c| c.ask.ask_id != card.ask.ask_id);
                            state.status_line =
                                format!("Sent decision '{}' (applied={})", opt.label, resp.applied);
                        }
                        Err(e) => {
                            state.status_line = format!("Approval reply failed: {e}");
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn reload_selected_chat_history(im: &ImService, state: &mut TuiAppState) {
    let Some(conv) = state.conversations.get(state.selected_conv) else {
        state.chat_messages.clear();
        return;
    };
    let cid = conv.conv_id();
    if let Ok(msgs) = im.list_messages(Some(&cid), 100) {
        state.chat_messages = msgs
            .into_iter()
            .map(|m| ChatLine {
                sender: m.sender_user_id.short_id(),
                text: m.text,
                via_offline: false,
            })
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axon_core::AskId;
    use axon_svc_remote::{PromptOption, PromptOptionKind};
    use ratatui::backend::TestBackend;

    #[test]
    fn tui_renders_all_four_views_without_panic() {
        let user = UserId::from_bytes([0x11; 16]);
        let dev = DeviceId::from_bytes([0x22; 16]);
        let host = DeviceId::from_bytes([0x33; 16]);
        let mut state = TuiAppState::new(
            user,
            dev,
            true,
            false,
            Some("192.168.2.2:41234".parse().unwrap()),
            &TuiConfig {
                default_host: Some(host),
                default_agent: "opencode-acp".to_string(),
                default_workspace: None,
            },
        );
        state.host_path = ActivePathInfo {
            kind: PathKind::LanDirect,
            lan_conn_id: Some(1),
            lan_addr: Some("192.168.2.5:41235".parse().unwrap()),
            lan_rtt_ms: Some(2),
            last_switch_ms: 0,
        };
        state.conversations.push(ConversationItem::Direct {
            user_id: UserId::from_bytes([0x44; 16]),
            display_name: "Bob".to_string(),
            verified: true,
        });
        state.chat_messages.push(ChatLine {
            sender: "bob".to_string(),
            text: "hello over LAN".to_string(),
            via_offline: false,
        });
        state.attached_session_label = Some("work (sess1234)".to_string());
        state.push_terminal_bytes(b"\x1b[32m$ echo ok\x1b[0m\r\nok\r\n");
        state.push_agent_log("TOOL", "bash: cargo test");
        state.approvals.push(PendingApprovalCard {
            ask: AgentPromptAsk {
                ask_id: AskId::from_bytes([0x55; 16]),
                task_id: TaskId::from_bytes([0x66; 16]),
                risk_level: RiskLevel::High.as_u8(),
                title: "Execute bash command".to_string(),
                detail: "rm -rf /tmp/demo".to_string(),
                options: vec![
                    PromptOption {
                        option_id: "allow_once".to_string(),
                        label: "Allow once".to_string(),
                        kind: PromptOptionKind::AllowOnce.as_u8(),
                    },
                    PromptOption {
                        option_id: "reject_once".to_string(),
                        label: "Reject once".to_string(),
                        kind: PromptOptionKind::RejectOnce.as_u8(),
                    },
                ],
                timeout_sec: 30,
                created_at_ms: 0,
            },
            received_at: Instant::now(),
        });

        for &(w, h) in &[(120u16, 36u16), (80, 24)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            for tab in [
                TuiTab::Chat,
                TuiTab::Terminal,
                TuiTab::Agent,
                TuiTab::Approvals,
            ] {
                state.active_tab = tab;
                terminal.draw(|f| render_ui(f, &state)).unwrap();
                let buf = terminal.backend().buffer();
                let text: String = buf.content().iter().map(|c| c.symbol()).collect();
                assert!(text.contains("PATH:LAN(2ms)"));
                assert!(text.contains("4:Approvals(1)"));
            }
        }
    }
}

use std::io::{Read, Write};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axon_wire::{SessionId, TermBackendKind};
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::RemoteError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendPreference {
    TmuxPreferred,
    NativePtyOnly,
}

pub fn is_tmux_available() -> bool {
    Command::new("tmux")
        .arg("-V")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn detect_backend_kind(pref: BackendPreference) -> TermBackendKind {
    match pref {
        BackendPreference::NativePtyOnly => TermBackendKind::NativePty,
        BackendPreference::TmuxPreferred => {
            if is_tmux_available() {
                TermBackendKind::Tmux
            } else {
                warn!(
                    "tmux is not installed; falling back to native PTY backend \
                     (restarting axond will terminate active sessions)"
                );
                TermBackendKind::NativePty
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpawnOptions {
    pub session_id: SessionId,
    pub name: String,
    pub cols: u16,
    pub rows: u16,
    pub cwd: Option<String>,
    pub shell: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredSession {
    pub session_id: SessionId,
    pub tmux_name: String,
    pub cols: u16,
    pub rows: u16,
}

pub struct SpawnedTerminal {
    pub backend_kind: TermBackendKind,
    pub tmux_session_name: Option<String>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
    pub output_rx: mpsc::Receiver<Vec<u8>>,
}

impl SpawnedTerminal {
    pub fn write_input(&self, data: &[u8]) -> Result<(), RemoteError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| RemoteError::Backend("PTY writer lock poisoned".to_string()))?;
        w.write_all(data)
            .map_err(|e| RemoteError::Backend(format!("PTY write failed: {e}")))?;
        w.flush()
            .map_err(|e| RemoteError::Backend(format!("PTY flush failed: {e}")))?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), RemoteError> {
        let cols = cols.max(2);
        let rows = rows.max(2);
        let m = self
            .master
            .lock()
            .map_err(|_| RemoteError::Backend("PTY master lock poisoned".to_string()))?;
        m.resize(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| RemoteError::Backend(format!("PTY resize failed: {e}")))?;
        Ok(())
    }

    pub fn detach_bridge(&self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }

    pub fn kill(&self) {
        if let Some(ref tmux_name) = self.tmux_session_name {
            let _ = Command::new("tmux")
                .args(["kill-session", "-t", tmux_name])
                .output();
        }
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

pub trait TerminalBackend: Send + Sync + 'static {
    fn kind(&self) -> TermBackendKind;
    fn spawn(&self, opts: &SpawnOptions) -> Result<SpawnedTerminal, RemoteError>;
    fn discover_existing(&self) -> Vec<DiscoveredSession> {
        Vec::new()
    }
    fn reattach_existing(
        &self,
        _discovered: &DiscoveredSession,
    ) -> Result<(SpawnedTerminal, Vec<u8>), RemoteError> {
        Err(RemoteError::Backend(
            "backend does not support reattaching surviving sessions".to_string(),
        ))
    }
}

pub struct NativePtyBackend;

impl TerminalBackend for NativePtyBackend {
    fn kind(&self) -> TermBackendKind {
        TermBackendKind::NativePty
    }

    fn spawn(&self, opts: &SpawnOptions) -> Result<SpawnedTerminal, RemoteError> {
        let shell = opts
            .shell
            .clone()
            .or_else(|| std::env::var("SHELL").ok())
            .unwrap_or_else(|| "/bin/sh".to_string());

        let mut cmd = CommandBuilder::new(&shell);
        if let Some(ref cwd) = opts.cwd {
            cmd.cwd(cwd);
        }
        cmd.env("TERM", "xterm-256color");

        spawn_via_pty(cmd, opts.cols, opts.rows, TermBackendKind::NativePty, None)
    }
}

pub struct TmuxBackend;

impl TerminalBackend for TmuxBackend {
    fn kind(&self) -> TermBackendKind {
        TermBackendKind::Tmux
    }

    fn spawn(&self, opts: &SpawnOptions) -> Result<SpawnedTerminal, RemoteError> {
        let tmux_name = format!("axon-{}", opts.session_id);
        let cols_str = opts.cols.max(2).to_string();
        let rows_str = opts.rows.max(2).to_string();

        let mut create = Command::new("tmux");
        create.args([
            "new-session",
            "-d",
            "-s",
            &tmux_name,
            "-x",
            &cols_str,
            "-y",
            &rows_str,
        ]);
        if let Some(ref cwd) = opts.cwd {
            create.args(["-c", cwd]);
        }
        if let Some(ref shell) = opts.shell {
            create.arg(shell);
        }

        let status = create
            .status()
            .map_err(|e| RemoteError::Backend(format!("failed to execute tmux: {e}")))?;
        if !status.success() {
            return Err(RemoteError::Backend(format!(
                "tmux new-session failed with status {status}"
            )));
        }

        let mut attach_cmd = CommandBuilder::new("tmux");
        attach_cmd.args(["attach-session", "-t", &tmux_name]);
        attach_cmd.env("TERM", "xterm-256color");

        info!(tmux_session = %tmux_name, "created tmux-backed persistent terminal session");
        spawn_via_pty(
            attach_cmd,
            opts.cols,
            opts.rows,
            TermBackendKind::Tmux,
            Some(tmux_name),
        )
    }

    fn discover_existing(&self) -> Vec<DiscoveredSession> {
        let Ok(out) = Command::new("tmux")
            .args([
                "list-sessions",
                "-F",
                "#{session_name} #{window_width} #{window_height}",
            ])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let name = parts.next()?;
                let raw_id = name.strip_prefix("axon-")?;
                let session_id: SessionId = raw_id.parse().ok()?;
                let cols = parts.next()?.parse().unwrap_or(120);
                let rows = parts.next()?.parse().unwrap_or(36);
                Some(DiscoveredSession {
                    session_id,
                    tmux_name: name.to_string(),
                    cols,
                    rows,
                })
            })
            .collect()
    }

    fn reattach_existing(
        &self,
        discovered: &DiscoveredSession,
    ) -> Result<(SpawnedTerminal, Vec<u8>), RemoteError> {
        let snapshot = Command::new("tmux")
            .args([
                "capture-pane",
                "-p",
                "-e",
                "-S",
                "-200",
                "-t",
                &discovered.tmux_name,
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| o.stdout)
            .unwrap_or_default();

        let mut attach_cmd = CommandBuilder::new("tmux");
        attach_cmd.args(["attach-session", "-t", &discovered.tmux_name]);
        attach_cmd.env("TERM", "xterm-256color");

        let spawned = spawn_via_pty(
            attach_cmd,
            discovered.cols,
            discovered.rows,
            TermBackendKind::Tmux,
            Some(discovered.tmux_name.clone()),
        )?;
        info!(
            tmux_session = %discovered.tmux_name,
            snapshot_bytes = snapshot.len(),
            "reattached surviving tmux session after axond restart"
        );
        Ok((spawned, snapshot))
    }
}

pub fn create_backend(pref: BackendPreference) -> Arc<dyn TerminalBackend> {
    match detect_backend_kind(pref) {
        TermBackendKind::Tmux => Arc::new(TmuxBackend),
        TermBackendKind::NativePty => Arc::new(NativePtyBackend),
    }
}

fn spawn_via_pty(
    cmd: CommandBuilder,
    cols: u16,
    rows: u16,
    backend_kind: TermBackendKind,
    tmux_session_name: Option<String>,
) -> Result<SpawnedTerminal, RemoteError> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: rows.max(2),
            cols: cols.max(2),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| RemoteError::Backend(format!("openpty failed: {e}")))?;

    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| RemoteError::Backend(format!("spawn command failed: {e}")))?;
    drop(pair.slave);

    let mut reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| RemoteError::Backend(format!("clone PTY reader failed: {e}")))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|e| RemoteError::Backend(format!("take PTY writer failed: {e}")))?;

    let (tx, rx) = mpsc::channel::<Vec<u8>>(256);

    std::thread::Builder::new()
        .name("axon-pty-reader".to_string())
        .spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!("PTY reader ended: {e}");
                        break;
                    }
                }
            }
        })
        .map_err(|e| RemoteError::Backend(format!("spawn PTY reader thread failed: {e}")))?;

    Ok(SpawnedTerminal {
        backend_kind,
        tmux_session_name,
        writer: Arc::new(Mutex::new(writer)),
        master: Arc::new(Mutex::new(pair.master)),
        child: Arc::new(Mutex::new(child)),
        output_rx: rx,
    })
}

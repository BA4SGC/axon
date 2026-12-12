use std::io::{Read, Write};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axon_wire::{SessionId, TermBackendKind};
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::RemoteError;

/// Host configuration preference for terminal session backend (`docs/adr/0006-terminal-session-backend.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendPreference {
    /// Linux default: use `tmux` if available, else fall back to native PTY with warning.
    TmuxPreferred,
    /// Force native PTY (useful for deterministic CI tests or hosts without `tmux`).
    NativePtyOnly,
}

/// Detect whether `tmux` is available on PATH.
pub fn is_tmux_available() -> bool {
    Command::new("tmux")
        .arg("-V")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Resolve effective backend kind based on preference and host capabilities.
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

/// Active handle to a running terminal session (either `tmux`-backed or native PTY-backed).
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

    /// Explicitly terminate the underlying session (including `tmux kill-session` if `tmux`-backed).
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

/// Trait abstracting host terminal session creation (`docs/06-remote-and-agent.md` §2.2).
pub trait TerminalBackend: Send + Sync + 'static {
    fn kind(&self) -> TermBackendKind;
    fn spawn(&self, opts: &SpawnOptions) -> Result<SpawnedTerminal, RemoteError>;
    /// Re-attach to a surviving `tmux` session after `axond` restart (no-op for native PTY).
    fn discover_existing(&self) -> Vec<(String, u16, u16)> {
        Vec::new()
    }
}

/// Native PTY backend (`portable-pty`) — zero external dependencies, cross-platform fallback.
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

/// `tmux`-backed persistent terminal backend (`docs/adr/0006-terminal-session-backend.md`).
///
/// Creates a detached `tmux` session (`axon-<short_id>`) so sessions survive `axond` restarts
/// and can be attached directly via emergency SSH (`tmux attach -t axon-<short_id>`).
pub struct TmuxBackend;

impl TerminalBackend for TmuxBackend {
    fn kind(&self) -> TermBackendKind {
        TermBackendKind::Tmux
    }

    fn spawn(&self, opts: &SpawnOptions) -> Result<SpawnedTerminal, RemoteError> {
        let tmux_name = format!("axon-{}", opts.session_id.short_id());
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

        // Attach to the detached tmux session over a local PTY bridge for exact raw streaming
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

    fn discover_existing(&self) -> Vec<(String, u16, u16)> {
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
                if !name.starts_with("axon-") {
                    return None;
                }
                let cols = parts.next()?.parse().unwrap_or(120);
                let rows = parts.next()?.parse().unwrap_or(36);
                Some((name.to_string(), cols, rows))
            })
            .collect()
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

    // Blocking PTY reader thread forwards raw chunks to async runtime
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

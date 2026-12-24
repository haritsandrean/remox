//! Terminal lokal lintas OS berbasis `portable-pty` (ConPTY di Windows, POSIX PTY di macOS/Linux)
//! dengan deteksi otomatis shell sistem (PowerShell, CMD, Git Bash, WSL, zsh, bash, fish).

use crate::client::SshState;
use crate::logger::{SessionLogMode, SessionLogger};
use crate::terminal::TerminalEngine;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use tokio::sync::mpsc;

/// Informasi shell lokal hasil deteksi otomatis sistem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalShellInfo {
    pub id: String,
    pub label: String,
    pub program: String,
    pub args: Vec<String>,
    pub description: String,
}

/// Konfigurasi peluncuran sesi terminal lokal.
#[derive(Debug, Clone)]
pub struct LocalConnectConfig {
    pub label: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub cols: u16,
    pub rows: u16,
    pub log_file: Option<PathBuf>,
    pub log_timestamps: bool,
    pub log_mode: Option<SessionLogMode>,
}

/// Event siklus hidup dari pekerja PTY lokal menuju UI.
#[derive(Debug, Clone)]
pub enum LocalEvent {
    StateChanged(SshState),
    Error(String),
    Exited(Option<u32>),
}

enum LocalCommand {
    SendBytes(Vec<u8>),
    Resize(u16, u16),
    Close,
}

/// Periksa apakah nama distro WSL adalah distro internal Docker Desktop (bukan distro kerja pengguna).
pub fn is_internal_wsl_distro(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "docker-desktop" | "docker-desktop-data"
    )
}

/// Urai keluaran `wsl.exe -l -q` yang dapat berupa UTF-16LE (bawaan Windows) atau UTF-8.
pub fn parse_wsl_list_output(raw: &[u8]) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }

    let text = if raw.starts_with(&[0xFF, 0xFE]) {
        let body = &raw[2..];
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if raw.len() >= 2 && raw.iter().skip(1).step_by(2).any(|&b| b == 0) {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };

    text.lines()
        .map(|l| l.trim_matches(|c: char| c == '\0' || c.is_whitespace()))
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn find_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Deteksi otomatis shell lokal yang tersedia di OS saat ini.
pub fn detect_available_shells() -> Vec<LocalShellInfo> {
    let mut shells: Vec<LocalShellInfo> = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let prog_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let prog_files_x86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
        let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);

        // PowerShell 7 (pwsh.exe)
        let pwsh_path = find_in_path("pwsh.exe").or_else(|| {
            let p = prog_files.as_ref()?.join("PowerShell").join("7").join("pwsh.exe");
            p.is_file().then_some(p)
        });
        if let Some(p) = pwsh_path {
            shells.push(LocalShellInfo {
                id: "pwsh".to_string(),
                label: "PowerShell 7".to_string(),
                program: p.to_string_lossy().into_owned(),
                args: vec!["-NoLogo".to_string()],
                description: "Cross-platform PowerShell (pwsh)".to_string(),
            });
        }

        // Windows PowerShell 5.1
        let ps_default = sys_root
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        let ps_path = if ps_default.is_file() {
            Some(ps_default)
        } else {
            find_in_path("powershell.exe")
        };
        if let Some(p) = ps_path {
            shells.push(LocalShellInfo {
                id: "powershell".to_string(),
                label: "Windows PowerShell".to_string(),
                program: p.to_string_lossy().into_owned(),
                args: vec!["-NoLogo".to_string()],
                description: "Built-in Windows PowerShell 5.1".to_string(),
            });
        }

        // Command Prompt (cmd.exe)
        let cmd_path = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                let p = sys_root.join("System32").join("cmd.exe");
                p.is_file().then_some(p)
            });
        if let Some(p) = cmd_path {
            shells.push(LocalShellInfo {
                id: "cmd".to_string(),
                label: "Command Prompt".to_string(),
                program: p.to_string_lossy().into_owned(),
                args: Vec::new(),
                description: "Classic Windows shell (cmd.exe)".to_string(),
            });
        }

        // Git Bash
        let mut git_bash_candidates: Vec<PathBuf> = Vec::new();
        if let Some(pf) = &prog_files {
            git_bash_candidates.push(pf.join("Git").join("bin").join("bash.exe"));
        }
        if let Some(pfx) = &prog_files_x86 {
            git_bash_candidates.push(pfx.join("Git").join("bin").join("bash.exe"));
        }
        if let Some(la) = &local_app {
            git_bash_candidates.push(la.join("Programs").join("Git").join("bin").join("bash.exe"));
        }
        if let Some(git_exe) = find_in_path("git.exe") {
            if let Some(git_root) = git_exe.parent().and_then(Path::parent) {
                git_bash_candidates.push(git_root.join("bin").join("bash.exe"));
            }
        }
        if let Some(p) = git_bash_candidates.into_iter().find(|p| p.is_file()) {
            shells.push(LocalShellInfo {
                id: "git-bash".to_string(),
                label: "Git Bash".to_string(),
                program: p.to_string_lossy().into_owned(),
                args: vec!["--login".to_string(), "-i".to_string()],
                description: "POSIX bash environment from Git for Windows".to_string(),
            });
        }

        // WSL distributions (dibatasi timeout 2 detik agar service WSL macet tidak membekukan UI).
        let wsl_path = sys_root.join("System32").join("wsl.exe");
        if wsl_path.is_file() {
            use std::io::Read as _;
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let raw_distros = std::process::Command::new(&wsl_path)
                .args(["-l", "-q"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .ok()
                .and_then(|mut child| {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                    loop {
                        match child.try_wait() {
                            Ok(Some(status)) => {
                                if !status.success() {
                                    return None;
                                }
                                let mut out = Vec::new();
                                if let Some(mut stdout) = child.stdout.take() {
                                    let _ = stdout.read_to_end(&mut out);
                                }
                                return Some(parse_wsl_list_output(&out));
                            }
                            Ok(None) if std::time::Instant::now() < deadline => {
                                std::thread::sleep(std::time::Duration::from_millis(25));
                            }
                            _ => {
                                let _ = child.kill();
                                let _ = child.wait();
                                return None;
                            }
                        }
                    }
                })
                .unwrap_or_default();

            let distros: Vec<String> = raw_distros
                .iter()
                .filter(|d| !is_internal_wsl_distro(d))
                .cloned()
                .collect();

            if distros.is_empty() && raw_distros.is_empty() {
                shells.push(LocalShellInfo {
                    id: "wsl".to_string(),
                    label: "WSL (Default)".to_string(),
                    program: wsl_path.to_string_lossy().into_owned(),
                    args: Vec::new(),
                    description: "Windows Subsystem for Linux".to_string(),
                });
            } else {
                for distro in distros {
                    shells.push(LocalShellInfo {
                        id: format!("wsl:{distro}"),
                        label: format!("WSL: {distro}"),
                        program: wsl_path.to_string_lossy().into_owned(),
                        args: vec!["-d".to_string(), distro.clone()],
                        description: format!("Windows Subsystem for Linux ({distro})"),
                    });
                }
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut seen: Vec<String> = Vec::new();
        let mut push_if_exists =
            |id: &str, label: &str, path: &Path, args: &[&str], desc: &str| {
                let p_str = path.to_string_lossy().into_owned();
                if path.is_file() && !seen.iter().any(|s| s == &p_str) {
                    seen.push(p_str.clone());
                    shells.push(LocalShellInfo {
                        id: id.to_string(),
                        label: label.to_string(),
                        program: p_str,
                        args: args.iter().map(|s| (*s).to_string()).collect(),
                        description: desc.to_string(),
                    });
                }
            };

        if let Some(user_shell) = std::env::var_os("SHELL").filter(|s| !s.is_empty()) {
            let p = PathBuf::from(&user_shell);
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("shell");
            let args: &[&str] = if name == "sh" { &[] } else { &["-l"] };
            push_if_exists(
                "default",
                &format!("Default ({name})"),
                &p,
                args,
                "User login shell from $SHELL",
            );
        }

        let candidates: &[(&str, &str, &str, &[&str], &str)] = &[
            ("zsh", "Zsh", "/bin/zsh", &["-l"], "Z shell"),
            ("zsh-brew", "Zsh (Homebrew)", "/opt/homebrew/bin/zsh", &["-l"], "Homebrew Z shell"),
            ("bash", "Bash", "/bin/bash", &["-l"], "GNU Bourne-Again shell"),
            ("bash-brew", "Bash (Homebrew)", "/opt/homebrew/bin/bash", &["-l"], "Homebrew Bash"),
            ("fish-brew", "Fish (Homebrew)", "/opt/homebrew/bin/fish", &["-l"], "Friendly interactive shell"),
            ("fish-local", "Fish", "/usr/local/bin/fish", &["-l"], "Friendly interactive shell"),
            ("fish", "Fish", "/usr/bin/fish", &["-l"], "Friendly interactive shell"),
            ("sh", "POSIX sh", "/bin/sh", &[], "Standard POSIX shell"),
        ];
        for (id, label, path, args, desc) in candidates {
            push_if_exists(id, label, Path::new(path), args, desc);
        }
    }

    shells
}

fn default_user_home() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
    }
}

/// Handle sesi terminal lokal aktif yang membungkus PTY native dan dua worker thread (reader & control).
pub struct LocalSessionHandle {
    cmd_tx: std_mpsc::Sender<LocalCommand>,
    logger: Arc<Mutex<Option<SessionLogger>>>,
}

impl Drop for LocalSessionHandle {
    fn drop(&mut self) {
        self.close();
    }
}

impl LocalSessionHandle {
    /// Buka PTY lokal dan jalankan shell sesuai konfigurasi.
    pub fn start(
        cfg: LocalConnectConfig,
        engine: Arc<TerminalEngine>,
        ev_tx: mpsc::UnboundedSender<LocalEvent>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = std_mpsc::channel::<LocalCommand>();
        let initial_logger = cfg.log_file.as_ref().and_then(|path| {
            let mode = cfg
                .log_mode
                .unwrap_or_else(|| SessionLogMode::from_timestamps(cfg.log_timestamps));
            match SessionLogger::open_with_mode(path, mode) {
                Ok(l) => Some(l),
                Err(err) => {
                    let _ = ev_tx.send(LocalEvent::Error(format!(
                        "Failed to open session log {}: {err}",
                        path.display()
                    )));
                    None
                }
            }
        });
        let logger = Arc::new(Mutex::new(initial_logger));
        let logger_reader = Arc::clone(&logger);
        let cmd_tx_reader = cmd_tx.clone();

        std::thread::Builder::new()
            .name(format!("remox-local-pty-{}", cfg.label))
            .spawn(move || {
                let pty_system = native_pty_system();
                let size = PtySize {
                    rows: cfg.rows.max(2),
                    cols: cfg.cols.max(2),
                    pixel_width: 0,
                    pixel_height: 0,
                };
                let pair = match pty_system.openpty(size) {
                    Ok(p) => p,
                    Err(err) => {
                        let _ = ev_tx.send(LocalEvent::Error(format!(
                            "Failed to open local PTY for '{}': {err}",
                            cfg.label
                        )));
                        let _ = ev_tx.send(LocalEvent::StateChanged(SshState::Failed));
                        return;
                    }
                };

                let mut reader = match pair.master.try_clone_reader() {
                    Ok(r) => r,
                    Err(err) => {
                        let _ = ev_tx.send(LocalEvent::Error(format!(
                            "Failed to attach PTY reader: {err}"
                        )));
                        let _ = ev_tx.send(LocalEvent::StateChanged(SshState::Failed));
                        return;
                    }
                };
                let mut writer = match pair.master.take_writer() {
                    Ok(w) => w,
                    Err(err) => {
                        let _ = ev_tx.send(LocalEvent::Error(format!(
                            "Failed to attach PTY writer: {err}"
                        )));
                        let _ = ev_tx.send(LocalEvent::StateChanged(SshState::Failed));
                        return;
                    }
                };

                let mut cmd = CommandBuilder::new(&cfg.program);
                for arg in &cfg.args {
                    cmd.arg(arg);
                }
                if let Some(cwd) = cfg
                    .cwd
                    .as_ref()
                    .filter(|p| p.is_dir())
                    .cloned()
                    .or_else(default_user_home)
                {
                    cmd.cwd(cwd);
                }
                cmd.env("TERM", "xterm-256color");
                cmd.env("COLORTERM", "truecolor");

                let mut child = match pair.slave.spawn_command(cmd) {
                    Ok(c) => c,
                    Err(err) => {
                        let _ = ev_tx.send(LocalEvent::Error(format!(
                            "Failed to launch '{}': {err}",
                            cfg.program
                        )));
                        let _ = ev_tx.send(LocalEvent::StateChanged(SshState::Failed));
                        return;
                    }
                };
                // Tutup slave agar EOF muncul di reader ketika proses shell keluar.
                drop(pair.slave);

                let _ = ev_tx.send(LocalEvent::StateChanged(SshState::Connected));

                let (pty_write_tx, pty_write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                engine.set_pty_write_sender(Some(pty_write_tx));
                let engine_reader = Arc::clone(&engine);
                let _ = cmd_tx_reader;
                let reader_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let reader_done_bg = Arc::clone(&reader_done);
                let reader_thread = std::thread::Builder::new()
                    .name("remox-local-pty-read".to_string())
                    .spawn(move || {
                        let mut buf = [0u8; 8192];
                        loop {
                            match reader.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    engine_reader.feed_bytes_blocking(&buf[..n]);
                                    if let Ok(mut guard) = logger_reader.lock() {
                                        if let Some(l) = guard.as_mut() {
                                            l.write_chunk(&buf[..n]);
                                        }
                                    }
                                }
                                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                        if let Ok(mut guard) = logger_reader.lock() {
                            if let Some(l) = guard.as_mut() {
                                l.finish();
                            }
                        }
                        reader_done_bg.store(true, std::sync::atomic::Ordering::Release);
                    });

                let mut pty_write_rx = pty_write_rx;
                let master = pair.master;
                let mut closed_by_user = false;
                let mut exit_code: Option<u32> = None;
                loop {
                    while let Ok(reply) = pty_write_rx.try_recv() {
                        let _ = writer.write_all(&reply);
                        let _ = writer.flush();
                    }
                    match cmd_rx.recv_timeout(std::time::Duration::from_millis(25)) {
                        Ok(LocalCommand::SendBytes(bytes)) => {
                            if writer.write_all(&bytes).is_err() {
                                break;
                            }
                            let _ = writer.flush();
                        }
                        Ok(LocalCommand::Resize(cols, rows)) => {
                            let _ = master.resize(PtySize {
                                rows: rows.max(2),
                                cols: cols.max(2),
                                pixel_width: 0,
                                pixel_height: 0,
                            });
                        }
                        Ok(LocalCommand::Close) | Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                            closed_by_user = true;
                            break;
                        }
                        Err(std_mpsc::RecvTimeoutError::Timeout) => {
                            if let Ok(Some(status)) = child.try_wait() {
                                exit_code = Some(status.exit_code());
                                break;
                            }
                        }
                    }
                }

                engine.set_pty_write_sender(None);
                drop(writer);
                drop(master);
                if closed_by_user {
                    let _ = child.kill();
                }
                if exit_code.is_none() {
                    let wait_deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(500);
                    loop {
                        match child.try_wait() {
                            Ok(Some(status)) => {
                                exit_code = Some(status.exit_code());
                                break;
                            }
                            Ok(None) if std::time::Instant::now() < wait_deadline => {
                                std::thread::sleep(std::time::Duration::from_millis(20));
                            }
                            _ => break,
                        }
                    }
                }
                if let Ok(rt) = reader_thread {
                    let join_deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(500);
                    while !reader_done.load(std::sync::atomic::Ordering::Acquire)
                        && std::time::Instant::now() < join_deadline
                    {
                        std::thread::sleep(std::time::Duration::from_millis(15));
                    }
                    if reader_done.load(std::sync::atomic::Ordering::Acquire) {
                        let _ = rt.join();
                    }
                }
                let _ = ev_tx.send(LocalEvent::Exited(exit_code));
                let _ = ev_tx.send(LocalEvent::StateChanged(SshState::Disconnected));
            })
            .ok();

        Self { cmd_tx, logger }
    }

    pub fn send_bytes(&self, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            let _ = self.cmd_tx.send(LocalCommand::SendBytes(bytes));
        }
    }

    pub fn resize(&self, cols: u32, rows: u32) {
        let c = u16::try_from(cols.clamp(2, u16::MAX as u32)).unwrap_or(80);
        let r = u16::try_from(rows.clamp(2, u16::MAX as u32)).unwrap_or(24);
        let _ = self.cmd_tx.send(LocalCommand::Resize(c, r));
    }

    pub fn set_logging(&self, target: Option<(PathBuf, SessionLogMode)>) {
        if let Ok(mut guard) = self.logger.lock() {
            if let Some(prev) = guard.as_mut() {
                prev.finish();
            }
            *guard = target.and_then(|(path, mode)| SessionLogger::open_with_mode(&path, mode).ok());
        }
    }

    pub fn close(&self) {
        let _ = self.cmd_tx.send(LocalCommand::Close);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn parse_wsl_list_handles_utf16le_and_utf8() {
        let mut utf16 = vec![0xFFu8, 0xFE];
        for ch in "Ubuntu\r\nDebian\r\n\r\n".encode_utf16() {
            utf16.extend_from_slice(&ch.to_le_bytes());
        }
        assert_eq!(parse_wsl_list_output(&utf16), vec!["Ubuntu", "Debian"]);

        let utf16_nobom: Vec<u8> = "Arch\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(parse_wsl_list_output(&utf16_nobom), vec!["Arch"]);

        let utf8 = b"Ubuntu-24.04\nAlpine\r\n";
        assert_eq!(
            parse_wsl_list_output(utf8),
            vec!["Ubuntu-24.04", "Alpine"]
        );
    }

    #[test]
    fn filter_internal_wsl_distros_excludes_docker_desktop() {
        assert!(is_internal_wsl_distro("docker-desktop"));
        assert!(is_internal_wsl_distro("Docker-Desktop-Data"));
        assert!(is_internal_wsl_distro("  docker-desktop "));
        assert!(!is_internal_wsl_distro("Ubuntu"));
        assert!(!is_internal_wsl_distro("Ubuntu-24.04"));
        assert!(!is_internal_wsl_distro("Debian"));
    }

    #[test]
    fn detect_available_shells_returns_at_least_one_shell() {
        let shells = detect_available_shells();
        assert!(!shells.is_empty(), "expected at least one local shell");
        for s in &shells {
            assert!(!s.id.is_empty());
            assert!(!s.label.is_empty());
            assert!(!s.program.is_empty());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_pty_echo_and_exit_roundtrip() {
        let rt = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

        #[cfg(target_os = "windows")]
        let (program, echo_cmd, exit_cmd) = (
            "cmd.exe".to_string(),
            b"echo REMOX_PTY_OK\r".to_vec(),
            b"exit\r".to_vec(),
        );
        #[cfg(not(target_os = "windows"))]
        let (program, echo_cmd, exit_cmd) = (
            "/bin/sh".to_string(),
            b"echo REMOX_PTY_OK\n".to_vec(),
            b"exit\n".to_vec(),
        );

        let handle = LocalSessionHandle::start(
            LocalConnectConfig {
                label: "Test Echo".to_string(),
                program,
                args: Vec::new(),
                cwd: None,
                cols: 80,
                rows: 24,
                log_file: None,
                log_timestamps: false,
                log_mode: None,
            },
            Arc::clone(&engine),
            ev_tx,
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut connected = false;
        let mut sent_echo = false;
        let mut sent_exit = false;
        let mut saw_output = false;
        let mut saw_disconnect = false;
        while Instant::now() < deadline && !(saw_output && saw_disconnect) {
            if let Ok(ev) = tokio::time::timeout(Duration::from_millis(50), ev_rx.recv()).await {
                match ev {
                    Some(LocalEvent::StateChanged(SshState::Connected)) => {
                        connected = true;
                        if !sent_echo {
                            sent_echo = true;
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            handle.send_bytes(echo_cmd.clone());
                        }
                    }
                    Some(LocalEvent::StateChanged(SshState::Disconnected)) => {
                        saw_disconnect = true;
                    }
                    Some(LocalEvent::Error(e)) => panic!("unexpected local PTY error: {e}"),
                    None => break,
                    _ => {}
                }
            }
            let snap = engine.snapshot();
            if !snap.find_matches("REMOX_PTY_OK").is_empty() {
                saw_output = true;
                if !sent_exit {
                    sent_exit = true;
                    handle.send_bytes(exit_cmd.clone());
                }
            }
        }
        let diag_rows: Vec<String> = {
            let snap = engine.snapshot();
            (0..snap.rows)
                .map(|r| {
                    let base = r * snap.cols;
                    (0..snap.cols)
                        .map(|c| snap.cells[base + c].ch)
                        .collect::<String>()
                        .trim_end()
                        .to_string()
                })
                .filter(|line| !line.is_empty())
                .collect()
        };
        handle.close();
        assert!(connected, "expected Connected event; rows={diag_rows:?}");
        assert!(
            saw_output,
            "expected REMOX_PTY_OK in terminal output; saw_disconnect={saw_disconnect}; rows={diag_rows:?}"
        );
        assert!(
            saw_disconnect,
            "expected Disconnected event after shell exit; rows={diag_rows:?}"
        );
    }
}

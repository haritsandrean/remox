//! Klien SSH asinkron berbasis `russh` dengan pin `known_hosts`, MFA interaktif, auto-log, dan teardown non-blocking.

use crate::logger::{AnsiStripper, SessionLogMode, SessionLogger};
use crate::sftp::{
    build_elevated_sftp_command, connect_sftp_stream, SftpAccessMode, SftpEvent,
    SftpSessionHandle,
};
use crate::terminal::TerminalEngine;
use crate::tunnel::{
    spawn_dynamic_socks5, spawn_local_forward, ConnCounterGuard, RemoteForwardTarget,
    TunnelStatusUpdate,
};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use remox_core::{
    parse_ssh_options, PortForwardKind, PortForwardRule, SshOptionCategory, SshOptionOp,
};
use remox_storage::{load_known_hosts, pin_known_host_atomic, KnownHostRecord};
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{
    load_secret_key, Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
};
use russh::{cipher, kex, mac, ChannelMsg, ChannelOpenFailure, Disconnect, MethodKind, Preferred};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum SshError {
    #[error("SSH failed: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Metode autentikasi SSH untuk sesi interaktif.
#[derive(Clone)]
pub enum SshAuth {
    Password(Zeroizing<String>),
    PrivateKey {
        path: PathBuf,
        passphrase: Option<Zeroizing<String>>,
    },
    KeyboardInteractive,
}

impl std::fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password(_) => f.debug_tuple("Password").field(&"<redacted>").finish(),
            Self::PrivateKey { path, passphrase } => f
                .debug_struct("PrivateKey")
                .field("path", path)
                .field("passphrase", &passphrase.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::KeyboardInteractive => write!(f, "KeyboardInteractive"),
        }
    }
}

/// Pilihan pengguna saat prompt verifikasi host key SSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyDecision {
    AcceptOnce,
    AcceptAndPin,
    Reject,
}

/// Satu pertanyaan MFA (`keyboard-interactive`) dari server SSH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfaPromptItem {
    pub prompt: String,
    pub echo: bool,
}

/// Konfigurasi koneksi SSH satu tab.
#[derive(Clone)]
pub struct SshConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub known_hosts_path: Option<PathBuf>,
    pub accept_new_host_key: bool,
    pub interactive_host_key: bool,
    pub log_file: Option<PathBuf>,
    pub log_timestamps: bool,
    pub log_mode: Option<SessionLogMode>,
    pub keep_alive_secs: u64,
    pub compression: bool,
    pub agent_forward: bool,
    pub cols: u32,
    pub rows: u32,
    pub terminal_type: String,
    pub legacy_algos: bool,
    pub ssh_options: String,
    pub post_login_cmd: String,
    pub post_login_delay_ms: u64,
    pub auto_sudo: bool,
    pub elevate_method: String,
    pub sudo_cmd: String,
    pub elevate_password: Option<Zeroizing<String>>,
    pub jump_host: Option<Box<SshConnectConfig>>,
    pub port_forwards: Vec<PortForwardRule>,
    #[cfg(test)]
    pub test_agent_addr: Option<std::net::SocketAddr>,
}

impl std::fmt::Debug for SshConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshConnectConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("auth", &self.auth)
            .field("agent_forward", &self.agent_forward)
            .field("auto_sudo", &self.auto_sudo)
            .field("elevate_password", &self.elevate_password.as_ref().map(|_| "<redacted>"))
            .field("jump_host", &self.jump_host.as_ref().map(|j| (&j.host, j.port)))
            .finish_non_exhaustive()
    }
}

impl Default for SshConnectConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 22,
            username: String::new(),
            auth: SshAuth::KeyboardInteractive,
            known_hosts_path: None,
            accept_new_host_key: false,
            interactive_host_key: false,
            log_file: None,
            log_timestamps: true,
            log_mode: None,
            keep_alive_secs: 30,
            compression: false,
            agent_forward: false,
            cols: 80,
            rows: 24,
            terminal_type: "xterm-256color".to_string(),
            legacy_algos: false,
            ssh_options: String::new(),
            post_login_cmd: String::new(),
            post_login_delay_ms: 0,
            auto_sudo: false,
            elevate_method: "sudo".to_string(),
            sudo_cmd: "sudo -i".to_string(),
            elevate_password: None,
            jump_host: None,
            port_forwards: Vec::new(),
            #[cfg(test)]
            test_agent_addr: None,
        }
    }
}

/// Status pemeriksaan host key terhadap berkas `known_hosts` Remox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyCheck {
    Verified { entry: String, fingerprint: String },
    FirstSeen { entry: String, key_name: String, key_b64: String, fingerprint: String },
    Mismatch { entry: String, expected_b64: String, actual_b64: String, fingerprint: String },
}

/// Status siklus hidup tab SSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshState {
    Connecting,
    Connected,
    Disconnected,
    Failed,
}

#[derive(Debug, Clone)]
pub enum SshEvent {
    StateChanged(SshState),
    HostKey(HostKeyCheck),
    HostKeyPrompt {
        check: HostKeyCheck,
        responder: Arc<Mutex<Option<oneshot::Sender<HostKeyDecision>>>>,
    },
    AuthPrompt {
        name: String,
        instructions: String,
        prompts: Vec<MfaPromptItem>,
        responder: Arc<Mutex<Option<oneshot::Sender<Option<Vec<Zeroizing<String>>>>>>>,
    },
    FatalAuthOrHostKey(String),
    TunnelStatus(TunnelStatusUpdate),
    Error(String),
}

#[derive(Debug)]
pub enum SshCommand {
    SendBytes(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    SetLogging(Option<(PathBuf, SessionLogMode)>),
    StartTunnel(PortForwardRule),
    StopTunnel(String),
    OpenSftp {
        mode: SftpAccessMode,
        saved_password: Option<Zeroizing<String>>,
        login_user: String,
        event_tx: mpsc::UnboundedSender<SftpEvent>,
        reply: oneshot::Sender<Result<SftpSessionHandle, String>>,
    },
    ProbeDiskFree {
        remote_dir: String,
        reply: oneshot::Sender<Option<String>>,
    },
    Close,
}

/// Handle kendali sesi SSH yang bebas dari thread UI.
pub struct SshSessionHandle {
    cmd_tx: mpsc::UnboundedSender<SshCommand>,
    cancel: CancellationToken,
}

impl Drop for SshSessionHandle {
    fn drop(&mut self) {
        self.close();
    }
}

impl SshSessionHandle {
    /// Mulai koneksi SSH di Tokio runtime dan kembalikan handle kendali segera (`< 1 ms`).
    pub fn start(
        rt: &tokio::runtime::Handle,
        config: SshConnectConfig,
        terminal: Arc<TerminalEngine>,
        event_tx: mpsc::UnboundedSender<SshEvent>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let cancel_worker = cancel.clone();

        rt.spawn(async move {
            let _ = event_tx.send(SshEvent::StateChanged(SshState::Connecting));
            let res = run_ssh_session(config, terminal, cmd_rx, &event_tx, cancel_worker).await;
            match res {
                Ok(()) => {
                    let _ = event_tx.send(SshEvent::StateChanged(SshState::Disconnected));
                }
                Err(msg) => {
                    if is_non_retryable_ssh_error(&msg) {
                        let _ = event_tx.send(SshEvent::FatalAuthOrHostKey(msg.clone()));
                    }
                    let _ = event_tx.send(SshEvent::Error(msg));
                    let _ = event_tx.send(SshEvent::StateChanged(SshState::Failed));
                }
            }
        });

        Self { cmd_tx, cancel }
    }

    pub fn send_bytes(&self, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            let _ = self.cmd_tx.send(SshCommand::SendBytes(bytes));
        }
    }

    pub fn resize(&self, cols: u32, rows: u32) {
        let _ = self.cmd_tx.send(SshCommand::Resize {
            cols: cols.max(2),
            rows: rows.max(1),
        });
    }

    pub fn set_logging(&self, target: Option<(PathBuf, SessionLogMode)>) {
        let _ = self.cmd_tx.send(SshCommand::SetLogging(target));
    }

    pub fn open_sftp(
        &self,
        mode: SftpAccessMode,
        saved_password: Option<Zeroizing<String>>,
        login_user: String,
        event_tx: mpsc::UnboundedSender<SftpEvent>,
    ) -> oneshot::Receiver<Result<SftpSessionHandle, String>> {
        let (reply, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(SshCommand::OpenSftp {
            mode,
            saved_password,
            login_user,
            event_tx,
            reply,
        });
        rx
    }

    pub fn probe_disk_free(&self, remote_dir: String) -> oneshot::Receiver<Option<String>> {
        let (reply, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(SshCommand::ProbeDiskFree { remote_dir, reply });
        rx
    }

    pub fn start_tunnel(&self, rule: PortForwardRule) {
        let _ = self.cmd_tx.send(SshCommand::StartTunnel(rule));
    }

    pub fn stop_tunnel(&self, id: &str) {
        let _ = self.cmd_tx.send(SshCommand::StopTunnel(id.to_string()));
    }

    /// Putus sesi secara non-blocking (`< 1 ms`), membatalkan handshake/socket yang macet.
    pub fn close(&self) {
        let _ = self.cmd_tx.send(SshCommand::Close);
        self.cancel.cancel();
    }
}

/// Cocokkan kunci server terhadap `known_hosts` dengan format host/port kanonik Remox.
pub fn verify_known_host_entry(
    host: &str,
    port: u16,
    key_name: &str,
    key_b64: &str,
    records: &[KnownHostRecord],
) -> HostKeyCheck {
    let entry = remox_core::known_host_entry(host, port);
    let fingerprint = format_sha256_fingerprint(key_b64);
    let mut alt_algo_record: Option<&KnownHostRecord> = None;
    for rec in records {
        if !rec.entry.eq_ignore_ascii_case(&entry) {
            continue;
        }
        if rec.key_name == key_name {
            if rec.key_b64 == key_b64 {
                return HostKeyCheck::Verified { entry, fingerprint };
            }
            return HostKeyCheck::Mismatch {
                entry,
                expected_b64: rec.key_b64.clone(),
                actual_b64: key_b64.to_string(),
                fingerprint,
            };
        }
        if alt_algo_record.is_none() {
            alt_algo_record = Some(rec);
        }
    }

    // Tolak substitusi algoritma host key (MITM downgrade) sebagai Mismatch, bukan FirstSeen.
    if let Some(other) = alt_algo_record {
        return HostKeyCheck::Mismatch {
            entry,
            expected_b64: format!("{} {}", other.key_name, other.key_b64),
            actual_b64: format!("{key_name} {key_b64}"),
            fingerprint,
        };
    }

    HostKeyCheck::FirstSeen {
        entry,
        key_name: key_name.to_string(),
        key_b64: key_b64.to_string(),
        fingerprint,
    }
}

fn format_sha256_fingerprint(key_b64: &str) -> String {
    match BASE64_STD.decode(key_b64.as_bytes()) {
        Ok(raw) => {
            let digest = Sha256::digest(&raw);
            format!(
                "SHA256:{}",
                BASE64_STD.encode(digest).trim_end_matches('=')
            )
        }
        Err(_) => "SHA256:invalid".to_string(),
    }
}

pub(crate) struct SpikeClientHandler {
    host: String,
    port: u16,
    known_hosts_path: Option<PathBuf>,
    accept_new_host_key: bool,
    interactive_host_key: bool,
    agent_forward_allowed: Arc<std::sync::atomic::AtomicBool>,
    agent_forward_sem: Arc<tokio::sync::Semaphore>,
    remote_forwards: Arc<Mutex<HashMap<(String, u32), RemoteForwardTarget>>>,
    #[cfg(test)]
    test_agent_addr: Option<std::net::SocketAddr>,
    event_tx: mpsc::UnboundedSender<SshEvent>,
    cancel: CancellationToken,
}

#[cfg(windows)]
async fn open_windows_openssh_agent_pipe(
) -> Option<tokio::net::windows::named_pipe::NamedPipeClient> {
    const ERROR_PIPE_BUSY: i32 = 231;
    for _ in 0..10 {
        match tokio::net::windows::named_pipe::ClientOptions::new()
            .open(r"\\.\pipe\openssh-ssh-agent")
        {
            Ok(pipe) => return Some(pipe),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(_) => return None,
        }
    }
    None
}

async fn relay_agent_forward_channel(
    channel: russh::Channel<client::Msg>,
    cancel: CancellationToken,
    #[cfg(test)] test_agent_addr: Option<std::net::SocketAddr>,
) {
    let mut chan_stream = channel.into_stream();
    #[cfg(test)]
    if let Some(addr) = test_agent_addr {
        if let Ok(mut sock) = tokio::net::TcpStream::connect(addr).await {
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = tokio::io::copy_bidirectional(&mut chan_stream, &mut sock) => {}
            }
        }
        return;
    }
    #[cfg(windows)]
    {
        if let Some(mut pipe) = open_windows_openssh_agent_pipe().await {
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = tokio::io::copy_bidirectional(&mut chan_stream, &mut pipe) => {}
            }
            return;
        }
        if let Ok(mut p) = pageant::PageantStream::new().await {
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = tokio::io::copy_bidirectional(&mut chan_stream, &mut p) => {}
            }
        }
    }
    #[cfg(unix)]
    {
        if let Ok(sock_path) = std::env::var("SSH_AUTH_SOCK") {
            if let Ok(mut sock) = tokio::net::UnixStream::connect(sock_path).await {
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    _ = tokio::io::copy_bidirectional(&mut chan_stream, &mut sock) => {}
                }
            }
        }
    }
}

impl client::Handler for SpikeClientHandler {
    type Error = russh::Error;

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if !self.agent_forward_allowed.load(Ordering::Acquire) {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let Ok(permit) = Arc::clone(&self.agent_forward_sem).try_acquire_owned() else {
            reply
                .reject(ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        };
        reply.accept().await;
        let cancel = self.cancel.clone();
        #[cfg(test)]
        let test_addr = self.test_agent_addr;
        tokio::spawn(async move {
            let _permit = permit;
            relay_agent_forward_channel(
                channel,
                cancel,
                #[cfg(test)]
                test_addr,
            )
            .await;
        });
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let addr_lc = connected_address.trim().to_ascii_lowercase();
        let found = self
            .remote_forwards
            .lock()
            .ok()
            .and_then(|map| {
                map.get(&(addr_lc.clone(), connected_port))
                    .cloned()
                    .or_else(|| {
                        map.iter()
                            .find(|((_, p), v)| {
                                *p == connected_port
                                    && matches!(
                                        v.bind_host.as_str(),
                                        "" | "0.0.0.0" | "::" | "*"
                                    )
                            })
                            .map(|(_, v)| v.clone())
                    })
            });
        let Some(target) = found else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        let cancel = target.cancel.clone();
        tokio::spawn(async move {
            let _guard = ConnCounterGuard::new(
                target.id,
                target.bound_port,
                target.active_conns,
                target.event_tx,
                cancel.clone(),
            );
            let mut tcp = match tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect((target.target_host.as_str(), target.target_port)),
            )
            .await
            {
                Ok(Ok(s)) => s,
                _ => return,
            };
            let _ = tcp.set_nodelay(true);
            let mut chan_stream = channel.into_stream();
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = tokio::io::copy_bidirectional(&mut chan_stream, &mut tcp) => {}
            }
        });
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let openssh = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.to_openssh().map_err(|e| russh::Error::IO(std::io::Error::other(e.to_string())))?
            }
            PublicKeyOrCertificate::Certificate(_) => {
                let _ = self.event_tx.send(SshEvent::FatalAuthOrHostKey(
                    "SSH host certificates are not supported because CA signature/principal validation is unavailable.".to_string(),
                ));
                return Ok(false);
            }
        };

        let mut parts = openssh.split_whitespace();
        let key_name = parts.next().unwrap_or("");
        let key_b64 = parts.next().unwrap_or("");

        // Fail-closed bila berkas known_hosts ada tetapi gagal dibaca.
        let records = match &self.known_hosts_path {
            Some(path) => {
                let path_owned = path.clone();
                let load_res = tokio::task::spawn_blocking(move || load_known_hosts(&path_owned))
                    .await
                    .map_err(|e| russh::Error::IO(std::io::Error::other(e.to_string())))?;
                match load_res {
                    Ok(kh) => kh.entries,
                    Err(e) => {
                        let _ = self.event_tx.send(SshEvent::FatalAuthOrHostKey(format!(
                            "Failed to read known_hosts (refusing connection): {e}"
                        )));
                        return Ok(false);
                    }
                }
            }
            None => Vec::new(),
        };

        let status = verify_known_host_entry(&self.host, self.port, key_name, key_b64, &records);
        let _ = self.event_tx.send(SshEvent::HostKey(status.clone()));

        match &status {
            HostKeyCheck::Verified { .. } => Ok(true),
            HostKeyCheck::FirstSeen {
                entry,
                key_name,
                key_b64,
                ..
            } => {
                if self.interactive_host_key {
                    return self
                        .prompt_host_key(status.clone(), entry, key_name, key_b64)
                        .await;
                }
                if self.accept_new_host_key {
                    if let Some(path) = &self.known_hosts_path {
                        let path_c = path.clone();
                        let entry_c = entry.clone();
                        let kn_c = key_name.clone();
                        let kb_c = key_b64.clone();
                        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || {
                            pin_known_host_atomic(&path_c, &entry_c, &kn_c, &kb_c)
                        })
                        .await
                        {
                            let _ = self.event_tx.send(SshEvent::Error(format!(
                                "Failed to save host key to known_hosts: {e}"
                            )));
                        }
                    }
                    Ok(true)
                } else {
                    let _ = self.event_tx.send(SshEvent::FatalAuthOrHostKey(
                        "Untrusted SSH host key rejected.".to_string(),
                    ));
                    Ok(false)
                }
            }
            HostKeyCheck::Mismatch {
                entry,
                actual_b64,
                ..
            } => {
                if self.interactive_host_key {
                    return self
                        .prompt_host_key(status.clone(), entry, key_name, actual_b64)
                        .await;
                }
                let _ = self.event_tx.send(SshEvent::FatalAuthOrHostKey(
                    "SSH host key mismatch detected.".to_string(),
                ));
                Ok(false)
            }
        }
    }
}

impl SpikeClientHandler {
    async fn prompt_host_key(
        &self,
        check: HostKeyCheck,
        entry: &str,
        key_name: &str,
        key_b64: &str,
    ) -> Result<bool, russh::Error> {
        let (tx, rx) = oneshot::channel();
        let _ = self.event_tx.send(SshEvent::HostKeyPrompt {
            check,
            responder: Arc::new(Mutex::new(Some(tx))),
        });
        let decision = tokio::select! {
            _ = self.cancel.cancelled() => HostKeyDecision::Reject,
            res = tokio::time::timeout(Duration::from_secs(120), rx) => {
                match res {
                    Ok(Ok(d)) => d,
                    _ => HostKeyDecision::Reject,
                }
            }
        };
        match decision {
            HostKeyDecision::AcceptAndPin => {
                if let Some(path) = &self.known_hosts_path {
                    let path_c = path.clone();
                    let entry_c = entry.to_string();
                    let kn_c = key_name.to_string();
                    // Pastikan format pin hanya menyimpan base64 murni meski mismatch berisi "algo b64".
                    let kb_c = key_b64
                        .split_whitespace()
                        .last()
                        .unwrap_or(key_b64)
                        .to_string();
                    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || {
                        pin_known_host_atomic(&path_c, &entry_c, &kn_c, &kb_c)
                    })
                    .await
                    {
                        let _ = self.event_tx.send(SshEvent::Error(format!(
                            "Failed to save host key to known_hosts: {e}"
                        )));
                    }
                }
                Ok(true)
            }
            HostKeyDecision::AcceptOnce => Ok(true),
            HostKeyDecision::Reject => {
                let _ = self.event_tx.send(SshEvent::FatalAuthOrHostKey(
                    "SSH host key rejected by user.".to_string(),
                ));
                Ok(false)
            }
        }
    }
}

fn sanitize_kbi_banner_line(s: &str) -> String {
    s.chars()
        .filter(|&c| c == '\t' || !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// Format teks informasional `name` / `instructions` dari `InfoRequest` tanpa prompt
/// menjadi baris aman untuk terminal; mengembalikan `None` bila keduanya kosong.
fn format_kbi_info_banner(name: &str, instructions: &str) -> Option<String> {
    let clean_name = sanitize_kbi_banner_line(name);
    let normalized = instructions.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<String> = Vec::new();
    if !clean_name.is_empty() {
        lines.push(clean_name);
    }
    for raw_line in normalized.lines() {
        let cleaned = sanitize_kbi_banner_line(raw_line);
        if !cleaned.is_empty() {
            lines.push(cleaned);
        }
    }
    if lines.is_empty() {
        None
    } else {
        let mut out = lines.join("\r\n");
        out.push_str("\r\n");
        Some(out)
    }
}

/// Deteksi apakah `keyboard-interactive` hanya menanyakan kata sandi biasa (bukan kode OTP/MFA)
/// seperti pada perangkat jaringan (Cisco/FortiGate/Juniper/RADIUS).
fn is_plain_password_kbi_prompt(prompts: &[MfaPromptItem]) -> bool {
    if prompts.len() != 1 || prompts[0].echo {
        return false;
    }
    let lower = prompts[0].prompt.to_ascii_lowercase();
    let asks_password = lower.contains("password") || lower.contains("passwd");
    if !asks_password {
        return false;
    }
    const MFA_TERMS: &[&str] = &[
        "otp",
        "mfa",
        "2fa",
        "totp",
        "token",
        "code",
        "verification",
        "authenticator",
        "duo",
        "challenge",
        "pin",
        "passcode",
        "second",
        "one-time",
    ];
    !MFA_TERMS.iter().any(|t| lower.contains(t))
}

async fn run_keyboard_interactive_loop<H: client::Handler>(
    handle: &mut client::Handle<H>,
    username: &str,
    terminal: &Arc<TerminalEngine>,
    event_tx: &mpsc::UnboundedSender<SshEvent>,
    cancel: &CancellationToken,
    auto_password: Option<&Zeroizing<String>>,
) -> Result<bool, String> {
    let mut resp = tokio::select! {
        _ = cancel.cancelled() => return Ok(false),
        res = handle.authenticate_keyboard_interactive_start(username, None::<String>) => {
            res.map_err(|e| format!("failed to start keyboard-interactive MFA: {e}"))?
        }
    };
    let mut tried_auto_pw = false;

    for _round in 0..16 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                // RFC 4256 bagian 3.4: InfoRequest dengan 0 prompt tidak meminta input pengguna;
                // balas otomatis dengan vector kosong dan tampilkan banner ke terminal bila ada.
                if prompts.is_empty() {
                    if let Some(banner) = format_kbi_info_banner(&name, &instructions) {
                        terminal.feed_bytes_async(banner.as_bytes()).await;
                    }
                    resp = tokio::select! {
                        _ = cancel.cancelled() => return Ok(false),
                        res = handle.authenticate_keyboard_interactive_respond(Vec::<String>::new()) => {
                            res.map_err(|e| format!("failed to submit empty MFA response: {e}"))?
                        }
                    };
                    continue;
                }

                let items: Vec<MfaPromptItem> = prompts
                    .into_iter()
                    .map(|p| MfaPromptItem {
                        prompt: p.prompt,
                        echo: p.echo,
                    })
                    .collect();

                if !tried_auto_pw && is_plain_password_kbi_prompt(&items) {
                    if let Some(pw) = auto_password.filter(|p| !p.is_empty()) {
                        tried_auto_pw = true;
                        resp = tokio::select! {
                            _ = cancel.cancelled() => return Ok(false),
                            res = handle.authenticate_keyboard_interactive_respond(vec![pw.as_str().to_string()]) => {
                                res.map_err(|e| format!("failed to submit automatic password response: {e}"))?
                            }
                        };
                        continue;
                    }
                }

                let (tx, rx) = oneshot::channel();
                let _ = event_tx.send(SshEvent::AuthPrompt {
                    name,
                    instructions,
                    prompts: items,
                    responder: Arc::new(Mutex::new(Some(tx))),
                });

                let answers_opt = tokio::select! {
                    _ = cancel.cancelled() => return Ok(false),
                    res = tokio::time::timeout(Duration::from_secs(120), rx) => {
                        match res {
                            Ok(Ok(ans)) => ans,
                            _ => return Err("MFA prompt timed out".to_string()),
                        }
                    }
                };
                let Some(answers) = answers_opt else {
                    return Err("MFA authentication cancelled".to_string());
                };
                let plain_answers: Vec<String> =
                    answers.into_iter().map(|z| z.as_str().to_string()).collect();
                resp = tokio::select! {
                    _ = cancel.cancelled() => return Ok(false),
                    res = handle.authenticate_keyboard_interactive_respond(plain_answers) => {
                        res.map_err(|e| format!("failed to submit MFA response: {e}"))?
                    }
                };
            }
        }
    }
    Ok(false)
}

fn is_non_retryable_ssh_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("authentication rejected")
        || lower.contains("failed to load private key")
        || lower.contains("mfa authentication cancelled")
        || lower.contains("invalid ssh")
        || lower.contains("unsupported")
        || lower.contains("host key")
        || lower.contains("unknown server key")
}

fn push_unique<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn apply_algo_list<T: PartialEq + Clone>(
    list: &mut Vec<T>,
    op: SshOptionOp,
    items: Vec<T>,
    label: &str,
) -> Result<(), String> {
    match op {
        SshOptionOp::Add => {
            for item in items {
                push_unique(list, item);
            }
        }
        SshOptionOp::Prepend => {
            for item in items.into_iter().rev() {
                list.retain(|x| x != &item);
                list.insert(0, item);
            }
        }
        SshOptionOp::Remove => {
            for item in items {
                list.retain(|x| x != &item);
            }
        }
        SshOptionOp::Replace => {
            list.clear();
            for item in items {
                push_unique(list, item);
            }
        }
    }
    if list.is_empty() {
        return Err(format!("Invalid SSH option: {label} cannot be empty."));
    }
    Ok(())
}

fn parse_ssh_key_algorithm(name: &str) -> Result<Algorithm, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "ssh-ed25519" => Ok(Algorithm::Ed25519),
        "ecdsa-sha2-nistp256" => Ok(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        }),
        "ecdsa-sha2-nistp384" => Ok(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        }),
        "ecdsa-sha2-nistp521" => Ok(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        }),
        "rsa-sha2-512" => Ok(Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        }),
        "rsa-sha2-256" => Ok(Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        }),
        "ssh-rsa" => Ok(Algorithm::Rsa { hash: None }),
        other => Err(format!("Unsupported SSH key algorithm: '{other}'.")),
    }
}

/// Bangun `russh::Preferred` berdasarkan kompresi, mode algoritma legacy, dan opsi OpenSSH `-o`.
pub fn build_preferred_algorithms(
    compression: bool,
    legacy_algos: bool,
    ssh_options: &str,
) -> Result<Preferred, String> {
    let base = if compression {
        Preferred::COMPRESSED
    } else {
        Preferred::DEFAULT
    };

    let mut kex_list: Vec<kex::Name> = base.kex.iter().cloned().collect();
    let mut key_list: Vec<Algorithm> = base.key.iter().cloned().collect();
    let mut cipher_list: Vec<cipher::Name> = base.cipher.iter().cloned().collect();
    let mut mac_list: Vec<mac::Name> = base.mac.iter().cloned().collect();

    if legacy_algos {
        let legacy_kex = [
            kex::DH_G14_SHA1,
            kex::DH_GEX_SHA1,
            kex::DH_G1_SHA1,
            kex::ECDH_SHA2_NISTP256,
            kex::ECDH_SHA2_NISTP384,
            kex::ECDH_SHA2_NISTP521,
        ];
        for item in legacy_kex {
            push_unique(&mut kex_list, item);
        }
        push_unique(&mut key_list, Algorithm::Rsa { hash: None });
        for item in [
            cipher::AES_256_CBC,
            cipher::AES_192_CBC,
            cipher::AES_128_CBC,
        ] {
            push_unique(&mut cipher_list, item);
        }
        for item in [mac::HMAC_SHA1_ETM, mac::HMAC_SHA1] {
            push_unique(&mut mac_list, item);
        }
    }

    let mut ext_removed = false;
    if !ssh_options.trim().is_empty() {
        let entries = parse_ssh_options(ssh_options).map_err(|e| e.to_string())?;
        for entry in entries {
            match entry.category {
                SshOptionCategory::Kex => {
                    let mut parsed = Vec::with_capacity(entry.names.len());
                    for alg in &entry.names {
                        let name = kex::Name::try_from(alg.as_str())
                            .map_err(|()| format!("Unsupported KexAlgorithms entry: '{alg}'."))?;
                        parsed.push(name);
                    }
                    if matches!(entry.op, SshOptionOp::Remove)
                        && (parsed.contains(&kex::EXTENSION_SUPPORT_AS_CLIENT)
                            || parsed.contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT))
                    {
                        ext_removed = true;
                    }
                    apply_algo_list(&mut kex_list, entry.op, parsed, "KexAlgorithms")?;
                }
                SshOptionCategory::Keys => {
                    let parsed: Result<Vec<Algorithm>, String> = entry
                        .names
                        .iter()
                        .map(|a| parse_ssh_key_algorithm(a))
                        .collect();
                    apply_algo_list(&mut key_list, entry.op, parsed?, "HostKeyAlgorithms")?;
                }
                SshOptionCategory::Pubkeys => {
                    // PubkeyAcceptedAlgorithms hanya berlaku untuk autentikasi kunci klien,
                    // jangan menurunkannya ke Preferred::key (algoritma host key server).
                    let _parsed: Result<Vec<Algorithm>, String> = entry
                        .names
                        .iter()
                        .map(|a| parse_ssh_key_algorithm(a))
                        .collect();
                    let _ = _parsed?;
                }
                SshOptionCategory::Ciphers => {
                    let mut parsed = Vec::with_capacity(entry.names.len());
                    for alg in &entry.names {
                        let name = cipher::Name::try_from(alg.as_str())
                            .map_err(|()| format!("Unsupported Ciphers entry: '{alg}'."))?;
                        parsed.push(name);
                    }
                    apply_algo_list(&mut cipher_list, entry.op, parsed, "Ciphers")?;
                }
                SshOptionCategory::Macs => {
                    let mut parsed = Vec::with_capacity(entry.names.len());
                    for alg in &entry.names {
                        let name = mac::Name::try_from(alg.as_str())
                            .map_err(|()| format!("Unsupported MACs entry: '{alg}'."))?;
                        parsed.push(name);
                    }
                    apply_algo_list(&mut mac_list, entry.op, parsed, "MACs")?;
                }
            }
        }
    }

    if !ext_removed {
        for ext in [
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ] {
            kex_list.retain(|x| x != &ext);
            kex_list.push(ext);
        }
    }

    Ok(Preferred {
        kex: Cow::Owned(kex_list),
        key: Cow::Owned(key_list),
        host_key_certificates: base.host_key_certificates.clone(),
        cipher: Cow::Owned(cipher_list),
        mac: Cow::Owned(mac_list),
        compression: base.compression.clone(),
    })
}

/// Periksa apakah baris non-kosong terakhir pada output terminal berupa prompt password (`:` di akhir).
pub fn looks_like_password_prompt_at_end(text: &str) -> bool {
    let Some(last_line) = text.lines().rev().find(|l| !l.trim().is_empty()) else {
        return false;
    };
    let trimmed = last_line.trim();
    if !trimmed.ends_with(':') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("password") || lower.contains("passphrase")
}

pub(crate) fn looks_like_root_prompt_at_end(text: &str) -> bool {
    let Some(last_line) = text.lines().rev().find(|l| !l.trim().is_empty()) else {
        return false;
    };
    let trimmed = last_line.trim();
    if !trimmed.ends_with('#') || trimmed.ends_with("##") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("root@")
        || lower.ends_with("]#")
        || lower.ends_with(":~#")
        || lower.ends_with("/#")
        || trimmed == "#"
    {
        return true;
    }
    // Prompt perangkat jaringan pasca-enable seperti `Router#` atau `CoreSwitch(config)#`.
    let prefix = &trimmed[..trimmed.len() - 1];
    !prefix.is_empty()
        && prefix.len() <= 64
        && !prefix.contains(' ')
        && prefix
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == ')')
}

#[derive(Debug)]
enum PostLoginPhase {
    WaitInitialOutput { deadline: Instant },
    WaitDelay { fire_at: Instant },
    WaitSudoPrompt { attempts: u8, deadline: Instant },
    WaitPostCmdAfterElevate { fire_at: Instant },
    Done,
}

pub(crate) struct PostLoginRunner {
    phase: PostLoginPhase,
    auto_sudo: bool,
    elevate_cmd: String,
    elevate_password: Option<Zeroizing<String>>,
    post_login_cmd: String,
    delay_ms: u64,
    line_ending: &'static str,
    stripper: AnsiStripper,
    tail_buf: String,
}

impl PostLoginRunner {
    fn new(config: &SshConnectConfig) -> Self {
        Self::new_from_parts(
            config.auto_sudo,
            &config.elevate_method,
            &config.sudo_cmd,
            config.elevate_password.clone(),
            &config.post_login_cmd,
            config.post_login_delay_ms,
            "\n",
        )
    }

    pub(crate) fn new_from_parts(
        auto_sudo: bool,
        elevate_method: &str,
        sudo_cmd: &str,
        elevate_password: Option<Zeroizing<String>>,
        post_login_cmd: &str,
        post_login_delay_ms: u64,
        line_ending: &'static str,
    ) -> Self {
        let post_cmd = post_login_cmd.trim().to_string();
        let active = auto_sudo || !post_cmd.is_empty();
        let method_lower = elevate_method.trim().to_ascii_lowercase();
        let trimmed = sudo_cmd.trim();
        let elevate_cmd = if method_lower == "enable" {
            if trimmed.is_empty() || trimmed == "sudo -i" || trimmed == "su -" {
                "enable".to_string()
            } else {
                trimmed.to_string()
            }
        } else if method_lower == "su" {
            if trimmed.starts_with("su") {
                trimmed.to_string()
            } else {
                "su -".to_string()
            }
        } else if trimmed.is_empty() {
            "sudo -i".to_string()
        } else {
            trimmed.to_string()
        };
        let delay_ms = if auto_sudo && post_login_delay_ms == 0 {
            400
        } else {
            post_login_delay_ms.min(30_000)
        };
        Self {
            phase: if active {
                PostLoginPhase::WaitInitialOutput {
                    deadline: Instant::now() + Duration::from_millis(1500),
                }
            } else {
                PostLoginPhase::Done
            },
            auto_sudo,
            elevate_cmd,
            elevate_password,
            post_login_cmd: post_cmd,
            delay_ms,
            line_ending,
            stripper: AnsiStripper::default(),
            tail_buf: String::new(),
        }
    }

    pub(crate) fn cancel(&mut self) {
        self.phase = PostLoginPhase::Done;
        self.tail_buf.clear();
        self.elevate_password = None;
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        match self.phase {
            PostLoginPhase::WaitInitialOutput { deadline }
            | PostLoginPhase::WaitSudoPrompt { deadline, .. } => Some(deadline),
            PostLoginPhase::WaitDelay { fire_at }
            | PostLoginPhase::WaitPostCmdAfterElevate { fire_at } => Some(fire_at),
            PostLoginPhase::Done => None,
        }
    }

    fn append_tail(&mut self, data: &[u8]) {
        let clean = self.stripper.push_bytes(data);
        if clean.is_empty() {
            return;
        }
        self.tail_buf.push_str(&clean);
        let len = self.tail_buf.len();
        if len > 512 {
            let mut cut = len - 512;
            while cut < len && !self.tail_buf.is_char_boundary(cut) {
                cut += 1;
            }
            self.tail_buf.drain(..cut);
        }
    }

    pub(crate) fn on_output(&mut self, data: &[u8]) -> Option<Zeroizing<String>> {
        self.append_tail(data);
        let eol = self.line_ending;
        match self.phase {
            PostLoginPhase::WaitInitialOutput { .. } => {
                self.phase = PostLoginPhase::WaitDelay {
                    fire_at: Instant::now() + Duration::from_millis(self.delay_ms),
                };
                None
            }
            PostLoginPhase::WaitSudoPrompt { attempts, deadline } => {
                if Instant::now() >= deadline {
                    self.phase = PostLoginPhase::Done;
                    return None;
                }
                if looks_like_password_prompt_at_end(&self.tail_buf) {
                    if attempts < 2 {
                        if let Some(pw) = self.elevate_password.take().filter(|p| !p.is_empty()) {
                            let payload = Zeroizing::new(format!("{}{eol}", pw.as_str()));
                            self.tail_buf.clear();
                            if self.post_login_cmd.is_empty() && attempts == 0 {
                                self.elevate_password = Some(pw);
                                self.phase = PostLoginPhase::WaitSudoPrompt {
                                    attempts: attempts + 1,
                                    deadline: Instant::now() + Duration::from_secs(4),
                                };
                            } else {
                                self.phase = PostLoginPhase::WaitPostCmdAfterElevate {
                                    fire_at: Instant::now() + Duration::from_millis(600),
                                };
                            }
                            return Some(payload);
                        }
                    }
                    self.elevate_password = None;
                    self.phase = PostLoginPhase::Done;
                    return None;
                }
                if looks_like_root_prompt_at_end(&self.tail_buf) {
                    self.elevate_password = None;
                    self.tail_buf.clear();
                    if !self.post_login_cmd.is_empty() {
                        let cmd = format!("{}{eol}", self.post_login_cmd);
                        self.phase = PostLoginPhase::Done;
                        return Some(Zeroizing::new(cmd));
                    }
                    self.phase = PostLoginPhase::Done;
                }
                None
            }
            PostLoginPhase::WaitPostCmdAfterElevate { .. } => {
                if looks_like_root_prompt_at_end(&self.tail_buf)
                    && !looks_like_password_prompt_at_end(&self.tail_buf)
                    && !self.post_login_cmd.is_empty()
                {
                    let cmd = format!("{}{eol}", self.post_login_cmd);
                    self.phase = PostLoginPhase::Done;
                    self.tail_buf.clear();
                    return Some(Zeroizing::new(cmd));
                }
                None
            }
            PostLoginPhase::WaitDelay { .. } | PostLoginPhase::Done => None,
        }
    }

    pub(crate) fn on_timeout(&mut self) -> Option<Zeroizing<String>> {
        let eol = self.line_ending;
        match self.phase {
            PostLoginPhase::WaitInitialOutput { .. } => {
                self.phase = PostLoginPhase::WaitDelay {
                    fire_at: Instant::now() + Duration::from_millis(self.delay_ms),
                };
                None
            }
            PostLoginPhase::WaitDelay { .. } => {
                self.tail_buf.clear();
                if self.auto_sudo {
                    let cmd = format!("{}{eol}", self.elevate_cmd);
                    self.phase = PostLoginPhase::WaitSudoPrompt {
                        attempts: 0,
                        deadline: Instant::now() + Duration::from_secs(8),
                    };
                    Some(Zeroizing::new(cmd))
                } else if !self.post_login_cmd.is_empty() {
                    let cmd = format!("{}{eol}", self.post_login_cmd);
                    self.phase = PostLoginPhase::Done;
                    Some(Zeroizing::new(cmd))
                } else {
                    self.phase = PostLoginPhase::Done;
                    None
                }
            }
            PostLoginPhase::WaitPostCmdAfterElevate { .. } => {
                if !self.post_login_cmd.is_empty() {
                    let cmd = format!("{}{eol}", self.post_login_cmd);
                    self.phase = PostLoginPhase::Done;
                    self.tail_buf.clear();
                    Some(Zeroizing::new(cmd))
                } else {
                    self.phase = PostLoginPhase::Done;
                    None
                }
            }
            PostLoginPhase::WaitSudoPrompt { .. } | PostLoginPhase::Done => {
                self.phase = PostLoginPhase::Done;
                None
            }
        }
    }
}

enum ActiveTunnelEntry {
    LocalOrDynamic(CancellationToken),
    Remote {
        bind_host: String,
        bound_port: u32,
        cancel: CancellationToken,
    },
}

fn normalized_remote_bind_host(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        "127.0.0.1".to_string()
    } else {
        t.to_ascii_lowercase()
    }
}

async fn stop_active_tunnel_entry(
    id: &str,
    entry: ActiveTunnelEntry,
    handle: &client::Handle<SpikeClientHandler>,
    remote_forwards: &Arc<Mutex<HashMap<(String, u32), RemoteForwardTarget>>>,
    event_tx: &mpsc::UnboundedSender<SshEvent>,
) {
    match entry {
        ActiveTunnelEntry::LocalOrDynamic(tok) => {
            tok.cancel();
        }
        ActiveTunnelEntry::Remote {
            bind_host,
            bound_port,
            cancel,
        } => {
            cancel.cancel();
            if let Ok(mut map) = remote_forwards.lock() {
                map.retain(|_, v| v.id != id);
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                handle.cancel_tcpip_forward(bind_host, bound_port),
            )
            .await;
            let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                id: id.to_string(),
                active: false,
                bound_port: 0,
                active_conns: 0,
                error: None,
            }));
        }
    }
}

async fn start_tunnel_rule(
    rule: PortForwardRule,
    handle: &Arc<client::Handle<SpikeClientHandler>>,
    remote_forwards: &Arc<Mutex<HashMap<(String, u32), RemoteForwardTarget>>>,
    active_tunnels: &mut HashMap<String, ActiveTunnelEntry>,
    event_tx: &mpsc::UnboundedSender<SshEvent>,
    session_cancel: &CancellationToken,
) {
    if let Some(prev) = active_tunnels.remove(&rule.id) {
        stop_active_tunnel_entry(&rule.id, prev, handle, remote_forwards, event_tx).await;
    }
    match rule.kind {
        PortForwardKind::Local => {
            let tok = session_cancel.child_token();
            spawn_local_forward(rule.clone(), Arc::clone(handle), event_tx.clone(), tok.clone());
            active_tunnels.insert(rule.id, ActiveTunnelEntry::LocalOrDynamic(tok));
        }
        PortForwardKind::Dynamic => {
            let tok = session_cancel.child_token();
            spawn_dynamic_socks5(rule.clone(), Arc::clone(handle), event_tx.clone(), tok.clone());
            active_tunnels.insert(rule.id, ActiveTunnelEntry::LocalOrDynamic(tok));
        }
        PortForwardKind::Remote => {
            let bind_host = normalized_remote_bind_host(&rule.bind_host);
            let tok = session_cancel.child_token();
            let active_conns = Arc::new(AtomicU32::new(0));
            // Pra-registrasi bila bind_port diketahui agar koneksi segera tidak ditolak.
            if rule.bind_port > 0 {
                if let Ok(mut map) = remote_forwards.lock() {
                    map.insert(
                        (bind_host.clone(), rule.bind_port as u32),
                        RemoteForwardTarget {
                            id: rule.id.clone(),
                            bind_host: bind_host.clone(),
                            target_host: rule.target_host.trim().to_string(),
                            target_port: rule.target_port,
                            bound_port: rule.bind_port,
                            active_conns: Arc::clone(&active_conns),
                            event_tx: event_tx.clone(),
                            cancel: tok.clone(),
                        },
                    );
                }
            }
            let res = tokio::time::timeout(
                Duration::from_secs(10),
                handle.tcpip_forward(bind_host.clone(), rule.bind_port as u32),
            )
            .await;
            match res {
                Ok(Ok(assigned)) => {
                    if assigned > u16::MAX as u32 {
                        if let Ok(mut map) = remote_forwards.lock() {
                            map.retain(|_, v| v.id != rule.id);
                        }
                        let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                            id: rule.id,
                            active: false,
                            bound_port: 0,
                            active_conns: 0,
                            error: Some("Server returned invalid remote forward port.".to_string()),
                        }));
                        return;
                    }
                    let bound_port = if assigned > 0 {
                        assigned as u16
                    } else {
                        rule.bind_port
                    };
                    let key = (bind_host.clone(), bound_port as u32);
                    if let Ok(mut map) = remote_forwards.lock() {
                        map.retain(|_, v| v.id != rule.id);
                        map.insert(
                            key,
                            RemoteForwardTarget {
                                id: rule.id.clone(),
                                bind_host: bind_host.clone(),
                                target_host: rule.target_host.trim().to_string(),
                                target_port: rule.target_port,
                                bound_port,
                                active_conns,
                                event_tx: event_tx.clone(),
                                cancel: tok.clone(),
                            },
                        );
                    }
                    active_tunnels.insert(
                        rule.id.clone(),
                        ActiveTunnelEntry::Remote {
                            bind_host,
                            bound_port: bound_port as u32,
                            cancel: tok,
                        },
                    );
                    let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                        id: rule.id,
                        active: true,
                        bound_port,
                        active_conns: 0,
                        error: None,
                    }));
                }
                Ok(Err(e)) => {
                    if let Ok(mut map) = remote_forwards.lock() {
                        map.retain(|_, v| v.id != rule.id);
                    }
                    let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                        id: rule.id,
                        active: false,
                        bound_port: 0,
                        active_conns: 0,
                        error: Some(format!(
                            "Remote forward {}:{}: {e}",
                            bind_host, rule.bind_port
                        )),
                    }));
                }
                Err(_) => {
                    if let Ok(mut map) = remote_forwards.lock() {
                        map.retain(|_, v| v.id != rule.id);
                    }
                    let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                        id: rule.id,
                        active: false,
                        bound_port: 0,
                        active_conns: 0,
                        error: Some(format!(
                            "Remote forward {}:{} timed out.",
                            bind_host, rule.bind_port
                        )),
                    }));
                }
            }
        }
    }
}

async fn connect_and_authenticate_ssh<S>(
    config: &SshConnectConfig,
    stream: S,
    terminal: &Arc<TerminalEngine>,
    event_tx: &mpsc::UnboundedSender<SshEvent>,
    cancel: &CancellationToken,
    remote_forwards: Arc<Mutex<HashMap<(String, u32), RemoteForwardTarget>>>,
    agent_forward_allowed: Arc<std::sync::atomic::AtomicBool>,
) -> Result<Option<client::Handle<SpikeClientHandler>>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let keepalive = if config.keep_alive_secs == 0 {
        None
    } else {
        Some(Duration::from_secs(config.keep_alive_secs))
    };
    let preferred = build_preferred_algorithms(
        config.compression,
        config.legacy_algos,
        &config.ssh_options,
    )?;
    let client_cfg = Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: keepalive,
        keepalive_max: 6,
        preferred,
        ..Default::default()
    });
    let handler = SpikeClientHandler {
        host: config.host.clone(),
        port: config.port,
        known_hosts_path: config.known_hosts_path.clone(),
        accept_new_host_key: config.accept_new_host_key,
        interactive_host_key: config.interactive_host_key,
        agent_forward_allowed,
        agent_forward_sem: Arc::new(tokio::sync::Semaphore::new(8)),
        remote_forwards,
        #[cfg(test)]
        test_agent_addr: config.test_agent_addr,
        event_tx: event_tx.clone(),
        cancel: cancel.clone(),
    };

    let mut handle = tokio::select! {
        _ = cancel.cancelled() => return Ok(None),
        res = client::connect_stream(client_cfg, stream, handler) => {
            res.map_err(|e| format!("SSH connection failed: {e}"))?
        }
    };

    let auth_ok = match &config.auth {
        SshAuth::KeyboardInteractive => {
            run_keyboard_interactive_loop(
                &mut handle,
                config.username.as_str(),
                terminal,
                event_tx,
                cancel,
                None,
            )
            .await?
        }
        SshAuth::Password(pw) => {
            let res: AuthResult = tokio::select! {
                _ = cancel.cancelled() => return Ok(None),
                out = handle.authenticate_password(config.username.as_str(), pw.as_str()) => {
                    out.map_err(|e| format!("password auth failed: {e}"))?
                }
            };
            match res {
                AuthResult::Success => true,
                AuthResult::Failure {
                    partial_success,
                    remaining_methods,
                } => {
                    let kbi_next = remaining_methods.contains(&MethodKind::KeyboardInteractive)
                        && (partial_success || !remaining_methods.contains(&MethodKind::Password));
                    if kbi_next {
                        let auto_pw = if !partial_success { Some(pw) } else { None };
                        run_keyboard_interactive_loop(
                            &mut handle,
                            config.username.as_str(),
                            terminal,
                            event_tx,
                            cancel,
                            auto_pw,
                        )
                        .await?
                    } else {
                        false
                    }
                }
            }
        }
        SshAuth::PrivateKey { path, passphrase } => {
            let key_path = path.clone();
            let key_pass = passphrase.clone();
            let key_pair = tokio::task::spawn_blocking(move || {
                load_secret_key(key_path, key_pass.as_deref().map(String::as_str))
            })
            .await
            .map_err(|e| format!("failed to join private key loader: {e}"))?
            .map_err(|e| format!("failed to load private key: {e}"))?;
            let rsa_hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| format!("RSA hash negotiation failed: {e}"))?
                .flatten();
            let res: AuthResult = tokio::select! {
                _ = cancel.cancelled() => return Ok(None),
                out = handle.authenticate_publickey(
                    config.username.as_str(),
                    PrivateKeyWithHashAlg::new(Arc::new(key_pair), rsa_hash),
                ) => out.map_err(|e| format!("publickey auth failed: {e}"))?
            };
            match res {
                AuthResult::Success => true,
                AuthResult::Failure {
                    partial_success,
                    remaining_methods,
                } => {
                    if partial_success
                        && remaining_methods.contains(&MethodKind::KeyboardInteractive)
                    {
                        run_keyboard_interactive_loop(
                            &mut handle,
                            config.username.as_str(),
                            terminal,
                            event_tx,
                            cancel,
                            None,
                        )
                        .await?
                    } else {
                        false
                    }
                }
            }
        }
    };

    if !auth_ok {
        return Err("SSH authentication rejected by server".to_string());
    }
    Ok(Some(handle))
}

fn disconnect_ssh_handles_non_blocking(
    primary: Option<Arc<client::Handle<SpikeClientHandler>>>,
    jump_handles: Vec<Arc<client::Handle<SpikeClientHandler>>>,
) {
    tokio::spawn(async move {
        if let Some(h) = primary {
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                h.disconnect(Disconnect::ByApplication, "closed", "en"),
            )
            .await;
        }
        for jh in jump_handles.into_iter().rev() {
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                jh.disconnect(Disconnect::ByApplication, "closed", "en"),
            )
            .await;
        }
    });
}

fn is_safe_df_remote_dir(dir: &str) -> bool {
    let trimmed = dir.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 1024
        && trimmed.starts_with('/')
        && !trimmed.chars().any(|c| {
            (c as u32) <= 0x1f
                || c == '\x7f'
                || matches!(
                    c,
                    '\'' | '"' | '`' | '$' | '&' | '|' | ';' | '<' | '>' | '(' | ')' | '^' | '%' | '\\'
                )
        })
}

fn establish_ssh_handle<'a>(
    config: &'a SshConnectConfig,
    terminal: &'a Arc<TerminalEngine>,
    event_tx: &'a mpsc::UnboundedSender<SshEvent>,
    cancel: &'a CancellationToken,
    remote_forwards: Arc<Mutex<HashMap<(String, u32), RemoteForwardTarget>>>,
    agent_forward_allowed: Arc<std::sync::atomic::AtomicBool>,
    depth: u8,
) -> std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    Option<(
                        client::Handle<SpikeClientHandler>,
                        Vec<Arc<client::Handle<SpikeClientHandler>>>,
                    )>,
                    String,
                >,
            > + Send
            + 'a,
    >,
> {
    Box::pin(async move {
        if depth > 3 {
            return Err("ProxyJump chain exceeded maximum depth of 3 hops.".to_string());
        }
        if let Some(jump_cfg) = config.jump_host.as_deref() {
            let notice = format!(
                "\r\n\x1b[36m[Jump] Connecting via bastion {}@{}:{} -> {}:{}...\x1b[0m\r\n",
                jump_cfg.username, jump_cfg.host, jump_cfg.port, config.host, config.port
            );
            terminal.feed_bytes_async(notice.as_bytes()).await;

            let empty_rf = Arc::new(Mutex::new(HashMap::new()));
            let no_agent = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let Some((bastion_handle, mut jump_handles)) = establish_ssh_handle(
                jump_cfg,
                terminal,
                event_tx,
                cancel,
                empty_rf,
                no_agent,
                depth + 1,
            )
            .await?
            else {
                return Ok(None);
            };
            let bastion_arc = Arc::new(bastion_handle);
            let jump_ch = tokio::select! {
                _ = cancel.cancelled() => {
                    disconnect_ssh_handles_non_blocking(Some(bastion_arc), jump_handles);
                    return Ok(None);
                }
                res = tokio::time::timeout(
                    Duration::from_secs(15),
                    bastion_arc.channel_open_direct_tcpip(
                        config.host.clone(),
                        config.port as u32,
                        "127.0.0.1",
                        0,
                    ),
                ) => match res {
                    Ok(Ok(ch)) => ch,
                    Ok(Err(e)) => {
                        disconnect_ssh_handles_non_blocking(Some(bastion_arc), jump_handles);
                        return Err(format!("Jump host channel to {}:{} failed: {e}", config.host, config.port));
                    }
                    Err(_) => {
                        disconnect_ssh_handles_non_blocking(Some(bastion_arc), jump_handles);
                        return Err(format!("Jump host channel to {}:{} timed out", config.host, config.port));
                    }
                }
            };
            let jump_stream = jump_ch.into_stream();
            match connect_and_authenticate_ssh(
                config,
                jump_stream,
                terminal,
                event_tx,
                cancel,
                remote_forwards,
                agent_forward_allowed,
            )
            .await
            {
                Ok(Some(target_handle)) => {
                    jump_handles.push(bastion_arc);
                    Ok(Some((target_handle, jump_handles)))
                }
                Ok(None) => {
                    disconnect_ssh_handles_non_blocking(Some(bastion_arc), jump_handles);
                    Ok(None)
                }
                Err(e) => {
                    disconnect_ssh_handles_non_blocking(Some(bastion_arc), jump_handles);
                    Err(e)
                }
            }
        } else {
            let host_unbracketed = config
                .host
                .trim()
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(config.host.trim());
            let addr = (host_unbracketed, config.port);
            let tcp = tokio::select! {
                _ = cancel.cancelled() => return Ok(None),
                res = tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect(addr)) => {
                    match res {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => return Err(format!("SSH connection failed: {e}")),
                        Err(_) => return Err(format!("SSH connection timed out for {}:{}", config.host, config.port)),
                    }
                }
            };
            let _ = tcp.set_nodelay(true);
            let _ = remox_core::enable_tcp_keepalive(&tcp);
            let Some(handle) = connect_and_authenticate_ssh(
                config,
                tcp,
                terminal,
                event_tx,
                cancel,
                remote_forwards,
                agent_forward_allowed,
            )
            .await?
            else {
                return Ok(None);
            };
            Ok(Some((handle, Vec::new())))
        }
    })
}

async fn run_ssh_session(
    config: SshConnectConfig,
    terminal: Arc<TerminalEngine>,
    mut cmd_rx: mpsc::UnboundedReceiver<SshCommand>,
    event_tx: &mpsc::UnboundedSender<SshEvent>,
    cancel: CancellationToken,
) -> Result<(), String> {
    let remote_forwards = Arc::new(Mutex::new(HashMap::new()));
    let agent_forward_allowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let Some((raw_handle, jump_handles)) = establish_ssh_handle(
        &config,
        &terminal,
        event_tx,
        &cancel,
        Arc::clone(&remote_forwards),
        Arc::clone(&agent_forward_allowed),
        0,
    )
    .await?
    else {
        return Ok(());
    };
    let handle = Arc::new(raw_handle);

    let mut channel = tokio::select! {
        _ = cancel.cancelled() => {
            disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
            return Ok(());
        }
        res = tokio::time::timeout(Duration::from_secs(15), handle.channel_open_session()) => {
            match res {
                Ok(Ok(ch)) => ch,
                Ok(Err(e)) => {
                    disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
                    return Err(format!("failed to open session channel: {e}"));
                }
                Err(_) => {
                    disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
                    return Err("timed out opening session channel".to_string());
                }
            }
        }
    };

    let term_type = if config.terminal_type.trim().is_empty() {
        "xterm-256color"
    } else {
        config.terminal_type.trim()
    };
    let pty_res = tokio::select! {
        _ = cancel.cancelled() => {
            disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
            return Ok(());
        }
        r = tokio::time::timeout(
            Duration::from_secs(15),
            channel.request_pty(true, term_type, config.cols.max(2), config.rows.max(1), 0, 0, &[]),
        ) => r,
    };
    match pty_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
            return Err(format!("request_pty failed: {e}"));
        }
        Err(_) => {
            disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
            return Err("request_pty timed out".to_string());
        }
    }
    if config.agent_forward {
        match tokio::time::timeout(Duration::from_secs(10), channel.agent_forward(true)).await {
            Ok(Ok(())) => {
                agent_forward_allowed.store(true, Ordering::Release);
            }
            Ok(Err(e)) => {
                let notice = format!("\r\n[Remox] SSH agent forwarding declined by server: {e}\r\n");
                terminal.feed_bytes_async(notice.as_bytes()).await;
            }
            Err(_) => {
                let notice = "\r\n[Remox] SSH agent forwarding request timed out.\r\n";
                terminal.feed_bytes_async(notice.as_bytes()).await;
            }
        }
    }
    let shell_res = tokio::select! {
        _ = cancel.cancelled() => {
            disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
            return Ok(());
        }
        r = tokio::time::timeout(Duration::from_secs(15), channel.request_shell(true)) => r,
    };
    match shell_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
            return Err(format!("request_shell failed: {e}"));
        }
        Err(_) => {
            disconnect_ssh_handles_non_blocking(Some(Arc::clone(&handle)), jump_handles);
            return Err("request_shell timed out".to_string());
        }
    }

    let initial_log_mode = config
        .log_mode
        .unwrap_or_else(|| SessionLogMode::from_timestamps(config.log_timestamps));
    let mut logger: Option<SessionLogger> = config
        .log_file
        .as_ref()
        .and_then(|p| SessionLogger::open_with_mode(p, initial_log_mode).ok());

    let _ = event_tx.send(SshEvent::StateChanged(SshState::Connected));

    let mut active_tunnels: HashMap<String, ActiveTunnelEntry> = HashMap::new();
    for rule in config.port_forwards.iter().filter(|r| r.auto_start).cloned() {
        start_tunnel_rule(
            rule,
            &handle,
            &remote_forwards,
            &mut active_tunnels,
            event_tx,
            &cancel,
        )
        .await;
    }

    let mut post_login = PostLoginRunner::new(&config);
    let (sftp_ch_tx, mut sftp_ch_rx) =
        mpsc::unbounded_channel::<oneshot::Sender<Result<russh::Channel<client::Msg>, String>>>();

    let (pty_write_tx, mut pty_write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    terminal.set_pty_write_sender(Some(pty_write_tx));
    let mut outbound_queue: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let mut next_paste_at: Option<tokio::time::Instant> = None;

    let res: Result<(), String> = loop {
        let runner_timer = async {
            match post_login.next_deadline() {
                Some(dl) => tokio::time::sleep_until(dl.into()).await,
                None => std::future::pending::<()>().await,
            }
        };
        let paste_timer = async {
            match next_paste_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = cancel.cancelled() => {
                break Ok(());
            }
            Some(reply) = pty_write_rx.recv() => {
                if let Err(e) = channel.data(&reply[..]).await {
                    break Err(format!("failed to send PTY response: {e}"));
                }
            }
            _ = paste_timer, if next_paste_at.is_some() => {
                if let Some(chunk) = outbound_queue.pop_front() {
                    if let Err(e) = channel.data(&chunk[..]).await {
                        break Err(format!("failed to send SSH data: {e}"));
                    }
                    next_paste_at = if outbound_queue.is_empty() {
                        None
                    } else {
                        Some(tokio::time::Instant::now() + Duration::from_millis(2))
                    };
                } else {
                    next_paste_at = None;
                }
            }
            _ = runner_timer => {
                if let Some(payload) = post_login.on_timeout() {
                    if let Err(e) = channel.data(payload.as_bytes()).await {
                        break Err(format!("failed to send post-login automation: {e}"));
                    }
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SshCommand::SendBytes(bytes)) => {
                        post_login.cancel();
                        if bytes.len() <= 1024 && outbound_queue.is_empty() {
                            if let Err(e) = channel.data(&bytes[..]).await {
                                break Err(format!("failed to send SSH data: {e}"));
                            }
                        } else {
                            for chunk in bytes.chunks(1024) {
                                outbound_queue.push_back(chunk.to_vec());
                            }
                            if next_paste_at.is_none() {
                                next_paste_at = Some(tokio::time::Instant::now());
                            }
                        }
                    }
                    Some(SshCommand::Resize { cols, rows }) => {
                        let _ = channel.window_change(cols, rows, 0, 0).await;
                    }
                    Some(SshCommand::SetLogging(target)) => {
                        if let Some(mut old) = logger.take() {
                            old.finish();
                        }
                        if let Some((path, mode)) = target {
                            match SessionLogger::open_with_mode(&path, mode) {
                                Ok(new_log) => logger = Some(new_log),
                                Err(e) => {
                                    let _ = event_tx.send(SshEvent::Error(format!("failed to open session log: {e}")));
                                }
                            }
                        }
                    }
                    Some(SshCommand::StartTunnel(rule)) => {
                        start_tunnel_rule(
                            rule,
                            &handle,
                            &remote_forwards,
                            &mut active_tunnels,
                            event_tx,
                            &cancel,
                        )
                        .await;
                    }
                    Some(SshCommand::StopTunnel(id)) => {
                        if let Some(entry) = active_tunnels.remove(&id) {
                            stop_active_tunnel_entry(&id, entry, &handle, &remote_forwards, event_tx).await;
                        } else {
                            let _ = event_tx.send(SshEvent::TunnelStatus(TunnelStatusUpdate {
                                id,
                                active: false,
                                bound_port: 0,
                                active_conns: 0,
                                error: None,
                            }));
                        }
                    }
                    Some(SshCommand::OpenSftp {
                        mode,
                        saved_password,
                        login_user,
                        event_tx: sftp_ev_tx,
                        reply,
                    }) => {
                        let ch_res = tokio::time::timeout(
                            Duration::from_secs(10),
                            handle.channel_open_session(),
                        )
                        .await;
                        let rt_handle = tokio::runtime::Handle::current();
                        let sftp_ch_tx_clone = sftp_ch_tx.clone();
                        let sftp_parent_cancel = cancel.clone();
                        match ch_res {
                            Ok(Ok(sftp_ch)) => {
                                let mode_label = mode.display_label(&login_user);
                                tokio::spawn(async move {
                                    let init_res: Result<SftpSessionHandle, String> = match &mode {
                                        SftpAccessMode::LoginAccount => async {
                                            sftp_ch
                                                .request_subsystem(true, "sftp")
                                                .await
                                                .map_err(|e| {
                                                    format!("SFTP subsystem request failed: {e}")
                                                })?;
                                            let stream = sftp_ch.into_stream();
                                            Ok(SftpSessionHandle::from_stream_with_parent_cancel(
                                                &rt_handle,
                                                stream,
                                                mode_label,
                                                sftp_ev_tx,
                                                None,
                                                sftp_parent_cancel.clone(),
                                            ))
                                        }
                                        .await,
                                        SftpAccessMode::RootSu { password } => async {
                                            let cmd = build_elevated_sftp_command(&mode, true)?;
                                            sftp_ch
                                                .exec(true, cmd.into_bytes())
                                                .await
                                                .map_err(|e| {
                                                    format!("Elevated SFTP exec failed: {e}")
                                                })?;
                                            let stream = sftp_ch.into_stream();
                                            Ok(SftpSessionHandle::from_stream(
                                                &rt_handle,
                                                stream,
                                                mode_label,
                                                sftp_ev_tx,
                                                Some(password.clone()),
                                            ))
                                        }
                                        .await,
                                        SftpAccessMode::RootSudo
                                        | SftpAccessMode::OtherUserSudo { .. } => {
                                            open_sudo_sftp_with_fallback(
                                                sftp_ch,
                                                &sftp_ch_tx_clone,
                                                &rt_handle,
                                                &mode,
                                                &mode_label,
                                                &sftp_ev_tx,
                                                saved_password,
                                            )
                                            .await
                                        }
                                    };
                                    let _ = reply.send(init_res);
                                });
                            }
                            Ok(Err(e)) => {
                                let _ = reply.send(Err(format!("Failed opening SFTP channel: {e}")));
                            }
                            Err(_) => {
                                let _ = reply.send(Err("Timed out opening SFTP channel.".to_string()));
                            }
                        }
                    }
                    Some(SshCommand::ProbeDiskFree { remote_dir, reply }) => {
                        if !is_safe_df_remote_dir(&remote_dir) {
                            let _ = reply.send(None);
                            continue;
                        }
                        let ch_res = tokio::time::timeout(
                            Duration::from_secs(5),
                            handle.channel_open_session(),
                        )
                        .await;
                        match ch_res {
                            Ok(Ok(mut df_ch)) => {
                                tokio::spawn(async move {
                                    let out = tokio::time::timeout(Duration::from_secs(4), async {
                                        let escaped = remote_dir.replace('\'', "'\"'\"'");
                                        let cmd = format!("df -kP -- '{escaped}' 2>/dev/null | tail -n 1");
                                        if df_ch.exec(true, cmd.into_bytes()).await.is_err() {
                                            return None;
                                        }
                                        let mut raw = Vec::new();
                                        while let Some(msg) = df_ch.wait().await {
                                            match msg {
                                                ChannelMsg::Data { data } => {
                                                    if raw.len() < 1024 {
                                                        raw.extend_from_slice(&data);
                                                    }
                                                }
                                                ChannelMsg::ExitStatus { .. }
                                                | ChannelMsg::Close => break,
                                                _ => {}
                                            }
                                        }
                                        parse_df_avail_kb(&String::from_utf8_lossy(&raw))
                                    })
                                    .await
                                    .ok()
                                    .flatten();
                                    let _ = reply.send(out);
                                });
                            }
                            _ => {
                                let _ = reply.send(None);
                            }
                        }
                    }
                    Some(SshCommand::Close) | None => {
                        let _ = channel.eof().await;
                        break Ok(());
                    }
                }
            }
            Some(ch_reply) = sftp_ch_rx.recv() => {
                let ch_res = tokio::time::timeout(
                    Duration::from_secs(10),
                    handle.channel_open_session(),
                )
                .await;
                let mapped = match ch_res {
                    Ok(Ok(ch)) => Ok(ch),
                    Ok(Err(e)) => Err(format!("Failed opening SFTP channel: {e}")),
                    Err(_) => Err("Timed out opening SFTP channel.".to_string()),
                };
                let _ = ch_reply.send(mapped);
            }
            msg = channel.wait() => {
                match msg {
                    Some(ChannelMsg::Data { data }) => {
                        if let Some(log) = &mut logger {
                            log.write_chunk(&data);
                        }
                        terminal.feed_bytes_async(&data).await;
                        if let Some(payload) = post_login.on_output(&data) {
                            if let Err(e) = channel.data(payload.as_bytes()).await {
                                break Err(format!("failed to send post-login elevation: {e}"));
                            }
                        }
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        if let Some(log) = &mut logger {
                            log.write_chunk(&data);
                        }
                        terminal.feed_bytes_async(&data).await;
                        if let Some(payload) = post_login.on_output(&data) {
                            if let Err(e) = channel.data(payload.as_bytes()).await {
                                break Err(format!("failed to send post-login elevation: {e}"));
                            }
                        }
                    }
                    Some(ChannelMsg::ExitStatus { .. }) | Some(ChannelMsg::Close) | None => {
                        break Ok(());
                    }
                    _ => {}
                }
            }
        }
    };

    terminal.set_pty_write_sender(None);
    for (tid, entry) in active_tunnels.drain() {
        stop_active_tunnel_entry(&tid, entry, &handle, &remote_forwards, event_tx).await;
    }
    disconnect_ssh_handles_non_blocking(Some(handle), jump_handles);
    res
}

async fn open_fresh_sftp_channel(
    ch_tx: &mpsc::UnboundedSender<oneshot::Sender<Result<russh::Channel<client::Msg>, String>>>,
) -> Result<russh::Channel<client::Msg>, String> {
    let (tx, rx) = oneshot::channel();
    ch_tx
        .send(tx)
        .map_err(|_| "SSH session is closed.".to_string())?;
    rx.await
        .map_err(|_| "SSH session closed before opening SFTP channel.".to_string())?
}

async fn connect_sudo_sftp_on_channel(
    channel: russh::Channel<client::Msg>,
    rt: &tokio::runtime::Handle,
    mode: &SftpAccessMode,
    mode_label: &str,
    event_tx: &mpsc::UnboundedSender<SftpEvent>,
    password: Option<Zeroizing<String>>,
    timeout: Duration,
) -> Result<SftpSessionHandle, String> {
    let has_pw = password.as_ref().is_some_and(|p| !p.is_empty());
    let cmd = build_elevated_sftp_command(mode, has_pw)?;
    channel
        .exec(true, cmd.into_bytes())
        .await
        .map_err(|e| format!("Elevated SFTP exec failed: {e}"))?;
    let client = connect_sftp_stream(channel.into_stream(), password, timeout).await?;
    Ok(SftpSessionHandle::from_connected_client(
        rt,
        client,
        mode_label.to_string(),
        event_tx.clone(),
    ))
}

/// Coba `sudo -n` lebih dulu agar host NOPASSWD tidak menerima password di stdin;
/// fallback ke `sudo -S -p ''` pada channel baru bila host meminta password.
async fn open_sudo_sftp_with_fallback(
    first_channel: russh::Channel<client::Msg>,
    ch_tx: &mpsc::UnboundedSender<oneshot::Sender<Result<russh::Channel<client::Msg>, String>>>,
    rt: &tokio::runtime::Handle,
    mode: &SftpAccessMode,
    mode_label: &str,
    event_tx: &mpsc::UnboundedSender<SftpEvent>,
    saved_password: Option<Zeroizing<String>>,
) -> Result<SftpSessionHandle, String> {
    let nopw_err = match connect_sudo_sftp_on_channel(
        first_channel,
        rt,
        mode,
        mode_label,
        event_tx,
        None,
        Duration::from_secs(8),
    )
    .await
    {
        Ok(handle) => return Ok(handle),
        Err(err) => err,
    };

    let Some(pw) = saved_password.filter(|p| !p.is_empty()) else {
        return Err(format!(
            "Passwordless sudo SFTP failed ({nopw_err}) and no session password is saved."
        ));
    };

    let second_channel = open_fresh_sftp_channel(ch_tx)
        .await
        .map_err(|ch_err| {
            format!(
                "Elevated SFTP failed: passwordless sudo failed ({nopw_err}); fallback channel failed ({ch_err})."
            )
        })?;

    connect_sudo_sftp_on_channel(
        second_channel,
        rt,
        mode,
        mode_label,
        event_tx,
        Some(pw),
        Duration::from_secs(12),
    )
    .await
    .map_err(|pw_err| {
        format!(
            "Elevated SFTP failed: passwordless sudo failed ({nopw_err}); password sudo failed ({pw_err})."
        )
    })
}

fn parse_df_avail_kb(line: &str) -> Option<String> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let avail_kb: u64 = cols[3].parse().ok()?;
    let bytes = avail_kb.saturating_mul(1024);
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    if gb >= 1.0 {
        Some(format!("{gb:.1} GB free"))
    } else {
        let mb = bytes as f64 / (1024.0 * 1024.0);
        Some(format!("{mb:.0} MB free"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::{Algorithm, PrivateKey};
    use russh::server::{self, Server as _};
    use russh::MethodSet;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Instant;
    use tokio::net::TcpListener;

    #[test]
    fn verify_known_host_entry_flags_key_type_substitution() {
        let entry = remox_core::known_host_entry("example.internal", 22);
        let records = vec![KnownHostRecord {
            entry: entry.clone(),
            key_name: "ssh-ed25519".to_string(),
            key_b64: "AAAAC3NzaC1lZDI1NTE5AAAAIPinnedTestKey".to_string(),
        }];
        let res = verify_known_host_entry(
            "example.internal",
            22,
            "ssh-rsa",
            "AAAAB3NzaC1yc2EAAAADAQABAAABSubKey",
            &records,
        );
        assert!(
            matches!(res, HostKeyCheck::Mismatch { .. }),
            "substitusi tipe host key harus dianggap Mismatch, dapat: {res:?}"
        );
    }

    #[test]
    fn is_safe_df_remote_dir_rejects_shell_metachars() {
        assert!(is_safe_df_remote_dir("/var/log/app"));
        assert!(is_safe_df_remote_dir("/home/user/my dir"));
        assert!(is_safe_df_remote_dir("/"));
        assert!(!is_safe_df_remote_dir("."));
        assert!(!is_safe_df_remote_dir("/tmp;id"));
        assert!(!is_safe_df_remote_dir("/tmp|cat /etc/passwd"));
        assert!(!is_safe_df_remote_dir("/tmp`id`"));
        assert!(!is_safe_df_remote_dir("/tmp/$(id)"));
        assert!(!is_safe_df_remote_dir("/tmp\nid"));
        assert!(!is_safe_df_remote_dir("/tmp/'x'"));
        assert!(!is_safe_df_remote_dir("/tmp/\"x\""));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn teardown_hanging_ssh_tcp_under_50ms() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Terima koneksi TCP tetapi diam sepenuhnya (meniru firewall blackhole / banner hang).
        let _server_task = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "tester".to_string(),
                auth: SshAuth::Password(Zeroizing::new("secret".to_string())),
                known_hosts_path: None,
                accept_new_host_key: true,
                interactive_host_key: false,
                log_file: None,
                log_timestamps: false,
                keep_alive_secs: 30,
                compression: false,
                cols: 80,
                rows: 24,
                ..Default::default()
            },
            term,
            ev_tx,
        );

        tokio::time::sleep(Duration::from_millis(60)).await;
        let t0 = Instant::now();
        handle.close();
        let close_elapsed = t0.elapsed();
        assert!(
            close_elapsed < Duration::from_millis(50),
            "teardown SSH macet terlalu lama: {close_elapsed:?}"
        );

        let done = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(ev) = ev_rx.recv().await {
                if matches!(ev, SshEvent::StateChanged(SshState::Disconnected | SshState::Failed)) {
                    break;
                }
            }
        })
        .await;
        assert!(done.is_ok(), "worker SSH tidak berhenti setelah cancel");
    }

    #[derive(Clone)]
    struct EchoSshServer {
        last_cols: Arc<AtomicU32>,
    }

    impl server::Server for EchoSshServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for EchoSshServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<server::Auth, Self::Error> {
            if user == "remox" && password == "pilot123" {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            self.last_cols.store(col_width, Ordering::Release);
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            session.data(channel, "WELCOME_REMOX\r\n".as_bytes().to_vec())?;
            Ok(())
        }

        async fn window_change_request(
            &mut self,
            _channel: russh::ChannelId,
            col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            self.last_cols.store(col_width, Ordering::Release);
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let reply = format!("ECHO:{}\r\n", String::from_utf8_lossy(data));
            session.data(channel, reply.into_bytes())?;
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_russh_connect_echo_resize_close() {
        let keypair = Ed25519Keypair::from_seed(&[0x42u8; 32]);
        let server_key = PrivateKey::from(keypair);
        let _ = Algorithm::Ed25519;

        let srv_cfg = Arc::new(server::Config {
            keys: vec![server_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });

        let last_cols = Arc::new(AtomicU32::new(0));
        let mut srv = EchoSshServer {
            last_cols: Arc::clone(&last_cols),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.run_on_socket(srv_cfg, &listener).await;
        });

        let tmp = tempfile::tempdir().unwrap();
        let kh_path = tmp.path().join("known_hosts");

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "remox".to_string(),
                auth: SshAuth::Password(Zeroizing::new("pilot123".to_string())),
                known_hosts_path: Some(kh_path.clone()),
                accept_new_host_key: true,
                interactive_host_key: false,
                log_file: None,
                log_timestamps: false,
                keep_alive_secs: 30,
                compression: false,
                cols: 80,
                rows: 24,
                ..Default::default()
            },
            Arc::clone(&term),
            ev_tx,
        );

        let connected = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                match ev {
                    SshEvent::StateChanged(SshState::Connected) => return Ok(()),
                    SshEvent::Error(e) => return Err(e),
                    _ => {}
                }
            }
            Err("event channel closed".to_string())
        })
        .await;
        assert!(matches!(connected, Ok(Ok(()))), "connect failed: {connected:?}");

        handle.resize(132, 40);
        handle.send_bytes(b"ping123".to_vec());

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_echo = false;
        while Instant::now() < deadline {
            term.flush().await;
            let text = term.extract_visible_text();
            if text.contains("WELCOME_REMOX") && text.contains("ECHO:ping123") {
                saw_echo = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(saw_echo, "did not observe loopback SSH echo in terminal grid");
        assert_eq!(last_cols.load(Ordering::Acquire), 132);
        assert!(kh_path.exists(), "known_hosts should be pinned on first trust");

        handle.close();
    }

    #[derive(Clone, Default)]
    struct MfaSshServer;

    impl server::Server for MfaSshServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            Self
        }
    }

    impl server::Handler for MfaSshServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<server::Auth, Self::Error> {
            if user == "mfa" && password == "pw123" {
                let mut methods = MethodSet::empty();
                methods.push(MethodKind::KeyboardInteractive);
                Ok(server::Auth::Reject {
                    proceed_with_methods: Some(methods),
                    partial_success: true,
                })
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn auth_keyboard_interactive<'a>(
            &'a mut self,
            _user: &str,
            _submethods: &str,
            response: Option<server::Response<'a>>,
        ) -> Result<server::Auth, Self::Error> {
            use std::borrow::Cow;
            match response {
                None => Ok(server::Auth::Partial {
                    name: Cow::Borrowed("2FA"),
                    instructions: Cow::Borrowed("Masukkan OTP"),
                    prompts: Cow::Borrowed(&[(Cow::Borrowed("Verification code: "), true)]),
                }),
                Some(mut resp) => {
                    let ans = resp.next().map(|b| String::from_utf8_lossy(&b).to_string());
                    if ans.as_deref() == Some("654321") {
                        Ok(server::Auth::Accept)
                    } else {
                        Ok(server::Auth::reject())
                    }
                }
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            session.data(channel, b"MFA_OK\r\n".to_vec())?;
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_host_key_prompt_and_mfa_keyboard_interactive() {
        let keypair = Ed25519Keypair::from_seed(&[0x55u8; 32]);
        let server_key = PrivateKey::from(keypair);

        let srv_cfg = Arc::new(server::Config {
            keys: vec![server_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            methods: {
                let mut m = MethodSet::empty();
                m.push(MethodKind::Password);
                m.push(MethodKind::KeyboardInteractive);
                m
            },
            ..Default::default()
        });

        let mut srv = MfaSshServer;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.run_on_socket(srv_cfg, &listener).await;
        });

        let tmp = tempfile::tempdir().unwrap();
        let kh_path = tmp.path().join("known_hosts");
        let log_path = tmp.path().join("mfa.log");

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "mfa".to_string(),
                auth: SshAuth::Password(Zeroizing::new("pw123".to_string())),
                known_hosts_path: Some(kh_path.clone()),
                accept_new_host_key: false,
                interactive_host_key: true,
                log_file: Some(log_path.clone()),
                log_timestamps: true,
                keep_alive_secs: 30,
                compression: false,
                cols: 80,
                rows: 24,
                ..Default::default()
            },
            Arc::clone(&term),
            ev_tx,
        );

        let mut saw_hk_prompt = false;
        let mut saw_mfa_prompt = false;
        let connected = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                match ev {
                    SshEvent::HostKeyPrompt { responder, .. } => {
                        saw_hk_prompt = true;
                        if let Some(tx) = responder.lock().unwrap().take() {
                            let _ = tx.send(HostKeyDecision::AcceptAndPin);
                        }
                    }
                    SshEvent::AuthPrompt { prompts, responder, .. } => {
                        saw_mfa_prompt = true;
                        assert_eq!(prompts.len(), 1);
                        if let Some(tx) = responder.lock().unwrap().take() {
                            let _ = tx.send(Some(vec!["654321".to_string().into()]));
                        }
                    }
                    SshEvent::StateChanged(SshState::Connected) => return Ok(()),
                    SshEvent::Error(e) => return Err(e),
                    _ => {}
                }
            }
            Err("event channel closed".to_string())
        })
        .await;
        assert!(matches!(connected, Ok(Ok(()))), "MFA connect failed: {connected:?}");
        assert!(saw_hk_prompt);
        assert!(saw_mfa_prompt);
        assert!(kh_path.exists());

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            term.flush().await;
            if term.extract_visible_text().contains("MFA_OK") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(term.extract_visible_text().contains("MFA_OK"));
        handle.close();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(log_path.exists());
    }

    #[test]
    fn preferred_algorithms_legacy_and_openssh_modifiers_work() {
        let base = build_preferred_algorithms(false, false, "").unwrap();
        assert!(!base.kex.contains(&kex::DH_G14_SHA1));
        assert!(!base.cipher.contains(&cipher::AES_256_CBC));

        let legacy = build_preferred_algorithms(false, true, "").unwrap();
        assert!(legacy.kex.contains(&kex::DH_G14_SHA1));
        assert!(legacy.key.contains(&Algorithm::Rsa { hash: None }));
        assert!(legacy.cipher.contains(&cipher::AES_256_CBC));
        assert!(legacy.mac.contains(&mac::HMAC_SHA1));

        let custom = build_preferred_algorithms(
            false,
            false,
            "-o KexAlgorithms=+diffie-hellman-group14-sha1 -o Ciphers=aes256-ctr -o HostKeyAlgorithms=^ssh-rsa",
        )
        .unwrap();
        assert!(custom.kex.contains(&kex::DH_G14_SHA1));
        assert_eq!(custom.cipher.as_ref(), &[cipher::AES_256_CTR]);
        assert_eq!(custom.key.first(), Some(&Algorithm::Rsa { hash: None }));

        assert!(build_preferred_algorithms(false, false, "-o Ciphers=aes256-ctr -o Ciphers=-aes256-ctr").is_err());
    }

    #[test]
    fn password_prompt_detection_only_matches_tail_prompt() {
        assert!(looks_like_password_prompt_at_end("[sudo] password for ops: "));
        assert!(looks_like_password_prompt_at_end("line1\nPassword:"));
        assert!(looks_like_password_prompt_at_end("Enter passphrase: "));
        assert!(!looks_like_password_prompt_at_end("Password: ok\nops@srv:~$ "));
        assert!(!looks_like_password_prompt_at_end("password aging disabled"));
    }

    #[derive(Clone)]
    struct SudoShellServer {
        log: Arc<Mutex<Vec<String>>>,
        line_buf: Arc<Mutex<String>>,
    }

    impl server::Server for SudoShellServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for SudoShellServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<server::Auth, Self::Error> {
            if user == "ops" && password == "pilot123" {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            session.data(channel, b"ops@srv:~$ ".to_vec())?;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let mut buf = self.line_buf.lock().unwrap();
            buf.push_str(&String::from_utf8_lossy(data));
            while let Some(pos) = buf.find('\n') {
                let line = buf.drain(..=pos).collect::<String>();
                let cmd = line.trim();
                self.log.lock().unwrap().push(cmd.to_string());
                if cmd == "sudo -i" {
                    session.data(channel, b"[sudo] password for ops: ".to_vec())?;
                } else if cmd == "pilot123" {
                    session.data(channel, b"\r\nroot@srv:~# ".to_vec())?;
                } else if cmd == "uname -a" {
                    session.data(channel, b"\r\nPOST_CMD_RAN\r\nroot@srv:~# ".to_vec())?;
                }
            }
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_auto_sudo_and_post_login_cmd_send_expected_sequence() {
        let keypair = Ed25519Keypair::from_seed(&[0x55u8; 32]);
        let srv_cfg = Arc::new(server::Config {
            keys: vec![PrivateKey::from(keypair)],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });

        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut srv = SudoShellServer {
            log: Arc::clone(&log),
            line_buf: Arc::new(Mutex::new(String::new())),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.run_on_socket(srv_cfg, &listener).await;
        });

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "ops".to_string(),
                auth: SshAuth::Password(Zeroizing::new("pilot123".to_string())),
                accept_new_host_key: true,
                auto_sudo: true,
                elevate_method: "sudo".to_string(),
                sudo_cmd: "sudo -i".to_string(),
                elevate_password: Some(Zeroizing::new("pilot123".to_string())),
                post_login_cmd: "uname -a".to_string(),
                post_login_delay_ms: 50,
                ..Default::default()
            },
            Arc::clone(&term),
            ev_tx,
        );

        let connected = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                if matches!(ev, SshEvent::StateChanged(SshState::Connected)) {
                    return Ok(());
                }
                if let SshEvent::Error(e) = ev {
                    return Err(e);
                }
            }
            Err("closed".to_string())
        })
        .await;
        assert!(matches!(connected, Ok(Ok(()))), "connect failed: {connected:?}");

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            term.flush().await;
            if term.extract_visible_text().contains("POST_CMD_RAN") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(term.extract_visible_text().contains("POST_CMD_RAN"));
        let cmds = log.lock().unwrap().clone();
        assert_eq!(cmds, vec!["sudo -i", "pilot123", "uname -a"]);
        handle.close();
    }

    #[test]
    fn kbi_info_banner_handles_empty_and_sanitizes_control_chars() {
        assert_eq!(format_kbi_info_banner("", ""), None);
        assert_eq!(format_kbi_info_banner("   \r\n", "\t  "), None);

        let with_instr = format_kbi_info_banner("", "Line 1\n\x1b[31mLine 2\x07\r\n");
        assert_eq!(
            with_instr.as_deref(),
            Some("Line 1\r\n[31mLine 2\r\n")
        );

        let both = format_kbi_info_banner("PAM Notice", "Authenticated successfully");
        assert_eq!(
            both.as_deref(),
            Some("PAM Notice\r\nAuthenticated successfully\r\n")
        );
    }

    fn sftp_test_put_str(buf: &mut Vec<u8>, s: &[u8]) {
        buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
        buf.extend_from_slice(s);
    }

    fn sftp_test_wrap(ptype: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.extend_from_slice(&((1 + payload.len()) as u32).to_be_bytes());
        out.push(ptype);
        out.extend_from_slice(payload);
        out
    }

    enum SftpChanMode {
        ExpectInit {
            pkt_buf: Vec<u8>,
        },
        ExpectPasswordThenInit {
            pw_buf: Vec<u8>,
            pkt_buf: Vec<u8>,
        },
    }

    #[derive(Clone)]
    struct SudoSftpServer {
        nopasswd: bool,
        execs: Arc<Mutex<Vec<String>>>,
        chans: Arc<Mutex<std::collections::HashMap<russh::ChannelId, SftpChanMode>>>,
    }

    impl server::Server for SudoSftpServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for SudoSftpServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<server::Auth, Self::Error> {
            if user == "ops" && password == "pilot123" {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            session.data(channel, b"ops@srv:~$ ".to_vec())?;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let cmd = String::from_utf8_lossy(data).to_string();
            self.execs.lock().unwrap().push(cmd.clone());
            session.channel_success(channel)?;
            if cmd.starts_with("sudo -n ") {
                if self.nopasswd {
                    self.chans.lock().unwrap().insert(
                        channel,
                        SftpChanMode::ExpectInit {
                            pkt_buf: Vec::new(),
                        },
                    );
                } else {
                    let _ = session.eof(channel);
                    let _ = session.close(channel);
                }
            } else if cmd.starts_with("sudo -S -p '' ") {
                self.chans.lock().unwrap().insert(
                    channel,
                    SftpChanMode::ExpectPasswordThenInit {
                        pw_buf: Vec::new(),
                        pkt_buf: Vec::new(),
                    },
                );
            }
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let responses = {
                let mut map = self.chans.lock().unwrap();
                let Some(state) = map.get_mut(&channel) else {
                    return Ok(());
                };
                match state {
                    SftpChanMode::ExpectPasswordThenInit { pw_buf, pkt_buf } => {
                        pw_buf.extend_from_slice(data);
                        if let Some(pos) = pw_buf.iter().position(|&b| b == b'\n') {
                            assert_eq!(&pw_buf[..pos], b"pilot123");
                            let rest = pw_buf.split_off(pos + 1);
                            let mut next_buf = std::mem::take(pkt_buf);
                            next_buf.extend_from_slice(&rest);
                            *state = SftpChanMode::ExpectInit { pkt_buf: next_buf };
                        } else {
                            return Ok(());
                        }
                    }
                    SftpChanMode::ExpectInit { pkt_buf } => {
                        pkt_buf.extend_from_slice(data);
                    }
                }
                let SftpChanMode::ExpectInit { pkt_buf } = state else {
                    return Ok(());
                };
                let mut out = Vec::new();
                while pkt_buf.len() >= 4 {
                    let len = u32::from_be_bytes(pkt_buf[..4].try_into().unwrap()) as usize;
                    if pkt_buf.len() < 4 + len {
                        break;
                    }
                    let frame: Vec<u8> = pkt_buf.drain(..4 + len).collect();
                    let ptype = frame[4];
                    let pl = &frame[5..];
                    match ptype {
                        1 => {
                            // SSH_FXP_INIT -> SSH_FXP_VERSION 3
                            out.push(sftp_test_wrap(2, &3u32.to_be_bytes()));
                        }
                        16 => {
                            // SSH_FXP_REALPATH -> SSH_FXP_NAME "/root"
                            let mut resp = pl[..4].to_vec();
                            resp.extend_from_slice(&1u32.to_be_bytes());
                            sftp_test_put_str(&mut resp, b"/root");
                            sftp_test_put_str(&mut resp, b"drwx------ 2 root root 4096 /root");
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            out.push(sftp_test_wrap(104, &resp));
                        }
                        11 => {
                            // SSH_FXP_OPENDIR -> SSH_FXP_HANDLE "d1"
                            let mut resp = pl[..4].to_vec();
                            sftp_test_put_str(&mut resp, b"d1");
                            out.push(sftp_test_wrap(102, &resp));
                        }
                        12 => {
                            // SSH_FXP_READDIR -> SSH_FX_EOF
                            let mut resp = pl[..4].to_vec();
                            resp.extend_from_slice(&1u32.to_be_bytes());
                            sftp_test_put_str(&mut resp, b"eof");
                            sftp_test_put_str(&mut resp, b"en");
                            out.push(sftp_test_wrap(101, &resp));
                        }
                        4 => {
                            // SSH_FXP_CLOSE -> SSH_FX_OK
                            let mut resp = pl[..4].to_vec();
                            resp.extend_from_slice(&0u32.to_be_bytes());
                            sftp_test_put_str(&mut resp, b"ok");
                            sftp_test_put_str(&mut resp, b"en");
                            out.push(sftp_test_wrap(101, &resp));
                        }
                        _ => {}
                    }
                }
                out
            };
            for pkt in responses {
                session.data(channel, pkt)?;
            }
            Ok(())
        }
    }

    async fn run_sudo_sftp_loopback_case(nopasswd: bool) -> Vec<String> {
        let keypair = Ed25519Keypair::from_seed(&[0x66u8; 32]);
        let srv_cfg = Arc::new(server::Config {
            keys: vec![PrivateKey::from(keypair)],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let execs = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut srv = SudoSftpServer {
            nopasswd,
            execs: Arc::clone(&execs),
            chans: Arc::new(Mutex::new(std::collections::HashMap::new())),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.run_on_socket(srv_cfg, &listener).await;
        });

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "ops".to_string(),
                auth: SshAuth::Password(Zeroizing::new("pilot123".to_string())),
                accept_new_host_key: true,
                ..Default::default()
            },
            Arc::clone(&term),
            ev_tx,
        );

        let connected = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                if matches!(ev, SshEvent::StateChanged(SshState::Connected)) {
                    return Ok(());
                }
                if let SshEvent::Error(e) = ev {
                    return Err(e);
                }
            }
            Err("closed".to_string())
        })
        .await;
        assert!(matches!(connected, Ok(Ok(()))), "connect failed: {connected:?}");

        let (sftp_tx, mut sftp_rx) = mpsc::unbounded_channel();
        let sftp_handle = handle
            .open_sftp(
                SftpAccessMode::RootSudo,
                Some(Zeroizing::new("pilot123".to_string())),
                "ops".to_string(),
                sftp_tx,
            )
            .await
            .expect("open_sftp reply channel closed")
            .expect("open_sftp RootSudo should succeed");

        let ready = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = sftp_rx.recv().await {
                if let SftpEvent::Ready { home_path, .. } = ev {
                    return Ok(home_path);
                }
                if let SftpEvent::Error(e) = ev {
                    return Err(e);
                }
            }
            Err("sftp event channel closed".to_string())
        })
        .await;
        assert_eq!(ready.unwrap().unwrap(), "/root");

        sftp_handle.close();
        handle.close();
        let recorded = execs.lock().unwrap().clone();
        recorded
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_sftp_root_sudo_prefers_nopasswd_and_falls_back_to_password() {
        let nopw_cmds = run_sudo_sftp_loopback_case(true).await;
        assert_eq!(nopw_cmds.len(), 1);
        assert!(nopw_cmds[0].starts_with("sudo -n "), "got {:?}", nopw_cmds);

        let pw_cmds = run_sudo_sftp_loopback_case(false).await;
        assert_eq!(pw_cmds.len(), 2, "got {:?}", pw_cmds);
        assert!(pw_cmds[0].starts_with("sudo -n "), "got {:?}", pw_cmds);
        assert!(pw_cmds[1].starts_with("sudo -S -p '' "), "got {:?}", pw_cmds);
    }

    #[test]
    fn kbi_plain_password_prompt_detector_excludes_otp_prompts() {
        let mk = |prompt: &str, echo: bool| {
            vec![MfaPromptItem {
                prompt: prompt.to_string(),
                echo,
            }]
        };
        assert!(is_plain_password_kbi_prompt(&mk("Password: ", false)));
        assert!(is_plain_password_kbi_prompt(&mk("netadmin@sw1's password:", false)));
        assert!(!is_plain_password_kbi_prompt(&mk("Password: ", true)));
        assert!(!is_plain_password_kbi_prompt(&mk("Verification code: ", false)));
        assert!(!is_plain_password_kbi_prompt(&mk("One-time password (OTP): ", false)));
        assert!(!is_plain_password_kbi_prompt(&mk("Duo passcode or password: ", false)));
        assert!(!is_plain_password_kbi_prompt(&[
            MfaPromptItem {
                prompt: "Password: ".to_string(),
                echo: false
            },
            MfaPromptItem {
                prompt: "Token: ".to_string(),
                echo: false
            },
        ]));
    }

    #[derive(Clone)]
    struct KbiPasswordNetworkServer {
        log: Arc<Mutex<Vec<String>>>,
        line_buf: Arc<Mutex<String>>,
    }

    impl server::Server for KbiPasswordNetworkServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for KbiPasswordNetworkServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _user: &str,
            _password: &str,
        ) -> Result<server::Auth, Self::Error> {
            let mut methods = russh::MethodSet::empty();
            methods.push(MethodKind::KeyboardInteractive);
            Ok(server::Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            })
        }

        async fn auth_keyboard_interactive<'a>(
            &'a mut self,
            user: &str,
            _submethods: &str,
            response: Option<server::Response<'a>>,
        ) -> Result<server::Auth, Self::Error> {
            if let Some(mut resp) = response {
                let ans = resp
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                if user == "netadmin" && ans == "netpass" {
                    return Ok(server::Auth::Accept);
                }
                return Ok(server::Auth::reject());
            }
            Ok(server::Auth::Partial {
                name: Cow::Borrowed(""),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
            })
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            session.data(channel, b"CoreSwitch>".to_vec())?;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let mut buf = self.line_buf.lock().unwrap();
            buf.push_str(&String::from_utf8_lossy(data));
            while let Some(pos) = buf.find('\n') {
                let cmd = buf.drain(..=pos).collect::<String>().trim().to_string();
                self.log.lock().unwrap().push(cmd.clone());
                if cmd == "enable" {
                    session.data(channel, b"\r\nPassword: ".to_vec())?;
                } else if cmd == "enpass" {
                    session.data(channel, b"\r\nCoreSwitch#".to_vec())?;
                } else if cmd == "terminal length 0" {
                    session.data(channel, b"\r\nNET_PAGER_OFF\r\nCoreSwitch#".to_vec())?;
                }
            }
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_ssh_kbi_password_and_enable_auto_login() {
        let keypair = Ed25519Keypair::from_seed(&[0x77u8; 32]);
        let srv_cfg = Arc::new(server::Config {
            keys: vec![PrivateKey::from(keypair)],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut srv = KbiPasswordNetworkServer {
            log: Arc::clone(&log),
            line_buf: Arc::new(Mutex::new(String::new())),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.run_on_socket(srv_cfg, &listener).await;
        });

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                username: "netadmin".to_string(),
                auth: SshAuth::Password(Zeroizing::new("netpass".to_string())),
                accept_new_host_key: true,
                auto_sudo: true,
                elevate_method: "enable".to_string(),
                sudo_cmd: "enable".to_string(),
                elevate_password: Some(Zeroizing::new("enpass".to_string())),
                post_login_cmd: "terminal length 0".to_string(),
                post_login_delay_ms: 40,
                ..Default::default()
            },
            Arc::clone(&term),
            ev_tx,
        );

        let connected = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                match ev {
                    SshEvent::AuthPrompt { .. } => {
                        return Err("AuthPrompt modal should NOT open for plain KBI password".to_string());
                    }
                    SshEvent::StateChanged(SshState::Connected) => return Ok(()),
                    SshEvent::Error(e) => return Err(e),
                    _ => {}
                }
            }
            Err("closed".to_string())
        })
        .await;
        assert!(matches!(connected, Ok(Ok(()))), "connect failed: {connected:?}");

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            term.flush().await;
            if term.extract_visible_text().contains("NET_PAGER_OFF") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(term.extract_visible_text().contains("NET_PAGER_OFF"));
        let cmds = log.lock().unwrap().clone();
        assert_eq!(cmds, vec!["enable", "enpass", "terminal length 0"]);
        handle.close();
    }

    #[derive(Clone)]
    struct AgentForwardTestServer {
        expect_agent_request: bool,
        agent_ok: Arc<std::sync::atomic::AtomicBool>,
        rejected_when_off: Arc<std::sync::atomic::AtomicBool>,
    }

    impl server::Server for AgentForwardTestServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for AgentForwardTestServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<server::Auth, Self::Error> {
            if user == "ops" && password == "pilot123" {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn agent_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut server::Session,
        ) -> Result<bool, Self::Error> {
            assert!(self.expect_agent_request, "unexpected agent_request when disabled");
            session.channel_success(channel)?;
            Ok(true)
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            let srv_handle = session.handle();
            let expect = self.expect_agent_request;
            let agent_ok = Arc::clone(&self.agent_ok);
            let rejected = Arc::clone(&self.rejected_when_off);
            tokio::spawn(async move {
                match srv_handle.channel_open_agent().await {
                    Ok(mut ch) => {
                        if expect {
                            let _ = ch.data(&b"PING_AGENT"[..]).await;
                            while let Some(msg) = ch.wait().await {
                                if let ChannelMsg::Data { data } = msg {
                                    if data.as_ref() == b"PONG_AGENT" {
                                        agent_ok.store(true, std::sync::atomic::Ordering::Release);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(_) => {
                        rejected.store(true, std::sync::atomic::Ordering::Release);
                    }
                }
            });
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_ssh_agent_forwarding_relays_frames_and_blocks_when_disabled() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // 1. Ketika agent_forward = true, channel agent diteruskan ke socket agent dan membalas data.
        let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let agent_addr = agent_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = agent_listener.accept().await {
                let mut buf = [0u8; 10];
                if sock.read_exact(&mut buf).await.is_ok() && &buf == b"PING_AGENT" {
                    let _ = sock.write_all(b"PONG_AGENT").await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        });

        let keypair = Ed25519Keypair::from_seed(&[0x88u8; 32]);
        let srv_cfg = Arc::new(server::Config {
            keys: vec![PrivateKey::from(keypair)],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let agent_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rejected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut srv_on = AgentForwardTestServer {
            expect_agent_request: true,
            agent_ok: Arc::clone(&agent_ok),
            rejected_when_off: Arc::clone(&rejected),
        };
        let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_addr = ssh_listener.local_addr().unwrap();
        let cfg_clone = Arc::clone(&srv_cfg);
        tokio::spawn(async move {
            let _ = srv_on.run_on_socket(cfg_clone, &ssh_listener).await;
        });

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: ssh_addr.ip().to_string(),
                port: ssh_addr.port(),
                username: "ops".to_string(),
                auth: SshAuth::Password(Zeroizing::new("pilot123".to_string())),
                accept_new_host_key: true,
                agent_forward: true,
                test_agent_addr: Some(agent_addr),
                ..Default::default()
            },
            Arc::clone(&term),
            ev_tx,
        );

        let connected = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                if matches!(ev, SshEvent::StateChanged(SshState::Connected)) {
                    return Ok(());
                }
                if let SshEvent::Error(e) = ev {
                    return Err(e);
                }
            }
            Err("closed".to_string())
        })
        .await;
        assert!(matches!(connected, Ok(Ok(()))));

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !agent_ok.load(std::sync::atomic::Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(agent_ok.load(std::sync::atomic::Ordering::Acquire));
        handle.close();

        // 2. Ketika agent_forward = false, permintaan buka channel agent dari server wajib ditolak.
        let agent_ok2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rejected2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut srv_off = AgentForwardTestServer {
            expect_agent_request: false,
            agent_ok: Arc::clone(&agent_ok2),
            rejected_when_off: Arc::clone(&rejected2),
        };
        let ssh_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_addr2 = ssh_listener2.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv_off.run_on_socket(srv_cfg, &ssh_listener2).await;
        });

        let (ev_tx2, mut ev_rx2) = mpsc::unbounded_channel();
        let handle2 = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: ssh_addr2.ip().to_string(),
                port: ssh_addr2.port(),
                username: "ops".to_string(),
                auth: SshAuth::Password(Zeroizing::new("pilot123".to_string())),
                accept_new_host_key: true,
                agent_forward: false,
                ..Default::default()
            },
            Arc::clone(&term),
            ev_tx2,
        );
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = ev_rx2.recv().await {
                if matches!(ev, SshEvent::StateChanged(SshState::Connected)) {
                    break;
                }
            }
        })
        .await;
        let dl2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl2 && !rejected2.load(std::sync::atomic::Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(rejected2.load(std::sync::atomic::Ordering::Acquire));
        handle2.close();
    }

    #[derive(Clone)]
    struct TunnelJumpTestServer {
        user: &'static str,
        pass: &'static str,
        welcome: &'static str,
    }

    impl server::Server for TunnelJumpTestServer {
        type Handler = Self;
        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl server::Handler for TunnelJumpTestServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<server::Auth, Self::Error> {
            if user == self.user && password == self.pass {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            session.data(channel, self.welcome.as_bytes().to_vec())?;
            Ok(())
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<server::Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let port = u16::try_from(port_to_connect).unwrap_or(0);
            let Ok(mut tcp) = tokio::net::TcpStream::connect((host_to_connect, port)).await else {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            };
            let _ = tcp.set_nodelay(true);
            reply.accept().await;
            tokio::spawn(async move {
                let mut ch_stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut ch_stream, &mut tcp).await;
            });
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_ssh_local_and_socks5_port_forwarding_relay_traffic() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Loopback TCP echo service behind SSH
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = sock.read(&mut buf).await {
                        if n > 0 {
                            let _ = sock.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        let keypair = Ed25519Keypair::from_seed(&[0x55u8; 32]);
        let srv_cfg = Arc::new(server::Config {
            keys: vec![PrivateKey::from(keypair)],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let mut srv = TunnelJumpTestServer {
            user: "remox",
            pass: "pilot123",
            welcome: "SSH_READY\r\n",
        };
        let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_addr = ssh_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.run_on_socket(srv_cfg, &ssh_listener).await;
        });

        // Probe free local ports for -L and -D rules
        let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local_port = probe_l.local_addr().unwrap().port();
        drop(probe_l);
        let probe_d = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = probe_d.local_addr().unwrap().port();
        drop(probe_d);

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: ssh_addr.ip().to_string(),
                port: ssh_addr.port(),
                username: "remox".to_string(),
                auth: SshAuth::Password(Zeroizing::new("pilot123".to_string())),
                accept_new_host_key: true,
                port_forwards: vec![
                    PortForwardRule {
                        id: "l1".into(),
                        name: "Echo-L".into(),
                        kind: PortForwardKind::Local,
                        bind_host: "127.0.0.1".into(),
                        bind_port: local_port,
                        target_host: "127.0.0.1".into(),
                        target_port: echo_addr.port(),
                        auto_start: true,
                    },
                    PortForwardRule {
                        id: "d1".into(),
                        name: "Proxy-D".into(),
                        kind: PortForwardKind::Dynamic,
                        bind_host: "127.0.0.1".into(),
                        bind_port: socks_port,
                        target_host: String::new(),
                        target_port: 0,
                        auto_start: true,
                    },
                ],
                ..Default::default()
            },
            term,
            ev_tx,
        );

        let mut l_active = false;
        let mut d_active = false;
        let ready = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                if let SshEvent::TunnelStatus(st) = ev {
                    assert!(st.error.is_none(), "unexpected tunnel error: {:?}", st.error);
                    if st.id == "l1" && st.active {
                        l_active = true;
                    }
                    if st.id == "d1" && st.active {
                        d_active = true;
                    }
                    if l_active && d_active {
                        return;
                    }
                }
            }
        })
        .await;
        assert!(ready.is_ok(), "timed out waiting for -L and -D listeners");

        // Verify -L relay
        let mut l_conn = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
            .await
            .unwrap();
        l_conn.write_all(b"HELLO_LOCAL").await.unwrap();
        let mut l_buf = [0u8; 11];
        l_conn.read_exact(&mut l_buf).await.unwrap();
        assert_eq!(&l_buf, b"HELLO_LOCAL");

        // Verify -D SOCKS5 relay
        let mut d_conn = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
            .await
            .unwrap();
        d_conn.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut auth_rep = [0u8; 2];
        d_conn.read_exact(&mut auth_rep).await.unwrap();
        assert_eq!(auth_rep, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        d_conn.write_all(&req).await.unwrap();
        let mut socks_rep = [0u8; 10];
        d_conn.read_exact(&mut socks_rep).await.unwrap();
        assert_eq!(socks_rep[1], 0x00);
        d_conn.write_all(b"HELLO_SOCKS5").await.unwrap();
        let mut d_buf = [0u8; 12];
        d_conn.read_exact(&mut d_buf).await.unwrap();
        assert_eq!(&d_buf, b"HELLO_SOCKS5");

        handle.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_ssh_proxy_jump_connects_through_bastion_and_echoes() {
        let bastion_cfg = Arc::new(server::Config {
            keys: vec![PrivateKey::from(Ed25519Keypair::from_seed(&[0x61u8; 32]))],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let target_cfg = Arc::new(server::Config {
            keys: vec![PrivateKey::from(Ed25519Keypair::from_seed(&[0x62u8; 32]))],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });

        let mut bastion_srv = TunnelJumpTestServer {
            user: "bastion",
            pass: "bastion-pw",
            welcome: "BASTION\r\n",
        };
        let bastion_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bastion_addr = bastion_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = bastion_srv.run_on_socket(bastion_cfg, &bastion_listener).await;
        });

        let mut target_srv = TunnelJumpTestServer {
            user: "target",
            pass: "target-pw",
            welcome: "TARGET_BEHIND_BASTION\r\n",
        };
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = target_srv.run_on_socket(target_cfg, &target_listener).await;
        });

        let rt = tokio::runtime::Handle::current();
        let term = TerminalEngine::new(&rt, 80, 24);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = SshSessionHandle::start(
            &rt,
            SshConnectConfig {
                host: target_addr.ip().to_string(),
                port: target_addr.port(),
                username: "target".to_string(),
                auth: SshAuth::Password(Zeroizing::new("target-pw".to_string())),
                accept_new_host_key: true,
                jump_host: Some(Box::new(SshConnectConfig {
                    host: bastion_addr.ip().to_string(),
                    port: bastion_addr.port(),
                    username: "bastion".to_string(),
                    auth: SshAuth::Password(Zeroizing::new("bastion-pw".to_string())),
                    accept_new_host_key: true,
                    ..Default::default()
                })),
                ..Default::default()
            },
            Arc::clone(&term),
            ev_tx,
        );

        let connected = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                if matches!(ev, SshEvent::StateChanged(SshState::Connected)) {
                    return Ok(());
                }
                if let SshEvent::Error(e) = ev {
                    return Err(e);
                }
            }
            Err("closed".to_string())
        })
        .await;
        assert!(matches!(connected, Ok(Ok(()))), "jump connect failed: {connected:?}");

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut saw_target = false;
        while Instant::now() < deadline {
            term.flush().await;
            let text = term.snapshot().visible_text();
            if text.contains("TARGET_BEHIND_BASTION") {
                saw_target = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(saw_target);
        handle.close();
    }
}

//! Klien Telnet asinkron berbasis Tokio dengan negosiasi opsi IAC RFC 854/857/1073.

use crate::client::{looks_like_password_prompt_at_end, PostLoginRunner, SshState};
use crate::logger::{AnsiStripper, SessionLogMode, SessionLogger};
use crate::terminal::TerminalEngine;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const NOP: u8 = 241;
const SE: u8 = 240;

const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_NAWS: u8 = 31;

/// Konfigurasi sesi Telnet.
#[derive(Clone)]
pub struct TelnetConnectConfig {
    pub host: String,
    pub port: u16,
    pub cols: u32,
    pub rows: u32,
    pub log_file: Option<PathBuf>,
    pub log_timestamps: bool,
    pub log_mode: Option<SessionLogMode>,
    pub username: String,
    pub password: Option<Zeroizing<String>>,
    pub post_login_cmd: String,
    pub post_login_delay_ms: u64,
    pub auto_sudo: bool,
    pub elevate_method: String,
    pub sudo_cmd: String,
    pub elevate_password: Option<Zeroizing<String>>,
    pub keep_alive_secs: u64,
}

impl std::fmt::Debug for TelnetConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelnetConnectConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("auto_sudo", &self.auto_sudo)
            .field("elevate_password", &self.elevate_password.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl Default for TelnetConnectConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 23,
            cols: 120,
            rows: 36,
            log_file: None,
            log_timestamps: true,
            log_mode: None,
            username: String::new(),
            password: None,
            post_login_cmd: String::new(),
            post_login_delay_ms: 800,
            auto_sudo: false,
            elevate_method: "sudo".to_string(),
            sudo_cmd: String::new(),
            elevate_password: None,
            keep_alive_secs: 30,
        }
    }
}

fn looks_like_username_prompt_at_end(text: &str) -> bool {
    let Some(last_line) = text.lines().rev().find(|l| !l.trim().is_empty()) else {
        return false;
    };
    let lower = last_line.trim().to_ascii_lowercase();
    if lower.starts_with("last login:") {
        return false;
    }
    lower.ends_with("login:")
        || lower.ends_with("username:")
        || lower.ends_with("user name:")
        || lower.ends_with("user:")
}

enum TelnetLoginPhase {
    AwaitPrompt {
        sent_user: bool,
        sent_pw: bool,
        deadline: Instant,
    },
    PostLogin(PostLoginRunner),
}

struct TelnetAutoLoginRunner {
    phase: TelnetLoginPhase,
    username: String,
    password: Option<Zeroizing<String>>,
    auto_sudo: bool,
    elevate_method: String,
    sudo_cmd: String,
    elevate_password: Option<Zeroizing<String>>,
    post_login_cmd: String,
    post_login_delay_ms: u64,
    stripper: AnsiStripper,
    tail_buf: String,
}

impl TelnetAutoLoginRunner {
    fn new(cfg: &TelnetConnectConfig) -> Self {
        let user = cfg.username.trim().to_string();
        let has_pw = cfg.password.as_ref().is_some_and(|p| !p.is_empty());
        let phase = if user.is_empty() && !has_pw {
            TelnetLoginPhase::PostLogin(PostLoginRunner::new_from_parts(
                cfg.auto_sudo,
                &cfg.elevate_method,
                &cfg.sudo_cmd,
                cfg.elevate_password.clone(),
                &cfg.post_login_cmd,
                cfg.post_login_delay_ms,
                "\r\n",
            ))
        } else {
            TelnetLoginPhase::AwaitPrompt {
                sent_user: user.is_empty(),
                sent_pw: !has_pw,
                deadline: Instant::now() + Duration::from_secs(12),
            }
        };
        Self {
            phase,
            username: user,
            password: cfg.password.clone(),
            auto_sudo: cfg.auto_sudo,
            elevate_method: cfg.elevate_method.clone(),
            sudo_cmd: cfg.sudo_cmd.clone(),
            elevate_password: cfg.elevate_password.clone(),
            post_login_cmd: cfg.post_login_cmd.clone(),
            post_login_delay_ms: cfg.post_login_delay_ms,
            stripper: AnsiStripper::default(),
            tail_buf: String::new(),
        }
    }

    fn cancel(&mut self) {
        self.tail_buf.clear();
        self.password = None;
        self.elevate_password = None;
        let mut done = PostLoginRunner::new_from_parts(false, "sudo", "", None, "", 0, "\r\n");
        done.cancel();
        self.phase = TelnetLoginPhase::PostLogin(done);
    }

    fn next_deadline(&self) -> Option<Instant> {
        match &self.phase {
            TelnetLoginPhase::AwaitPrompt { deadline, .. } => Some(*deadline),
            TelnetLoginPhase::PostLogin(post) => post.next_deadline(),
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

    fn enter_post_login(&mut self) {
        self.tail_buf.clear();
        let elev_pw = self.elevate_password.take();
        self.password = None;
        self.phase = TelnetLoginPhase::PostLogin(PostLoginRunner::new_from_parts(
            self.auto_sudo,
            &self.elevate_method,
            &self.sudo_cmd,
            elev_pw,
            &self.post_login_cmd,
            self.post_login_delay_ms,
            "\r\n",
        ));
    }

    fn on_output(&mut self, data: &[u8]) -> Option<Zeroizing<String>> {
        match &mut self.phase {
            TelnetLoginPhase::PostLogin(post) => post.on_output(data),
            TelnetLoginPhase::AwaitPrompt {
                sent_user,
                sent_pw,
                deadline,
            } => {
                if Instant::now() >= *deadline {
                    self.enter_post_login();
                    return None;
                }
                let u_done = *sent_user;
                let p_done = *sent_pw;
                self.append_tail(data);
                if !u_done && !self.username.is_empty() && looks_like_username_prompt_at_end(&self.tail_buf)
                {
                    let payload = Zeroizing::new(format!("{}\r\n", self.username));
                    self.tail_buf.clear();
                    if p_done {
                        self.enter_post_login();
                    } else {
                        self.phase = TelnetLoginPhase::AwaitPrompt {
                            sent_user: true,
                            sent_pw: p_done,
                            deadline: Instant::now() + Duration::from_secs(8),
                        };
                    }
                    return Some(payload);
                }
                if !p_done && looks_like_password_prompt_at_end(&self.tail_buf) {
                    if let Some(pw) = self.password.as_ref().filter(|p| !p.is_empty()) {
                        let payload = Zeroizing::new(format!("{}\r\n", pw.as_str()));
                        self.enter_post_login();
                        return Some(payload);
                    }
                }
                None
            }
        }
    }

    fn on_timeout(&mut self) -> Option<Zeroizing<String>> {
        match &mut self.phase {
            TelnetLoginPhase::AwaitPrompt { .. } => {
                self.enter_post_login();
                None
            }
            TelnetLoginPhase::PostLogin(post) => post.on_timeout(),
        }
    }
}

/// Event dari pekerja Telnet menuju UI.
#[derive(Debug, Clone)]
pub enum TelnetEvent {
    StateChanged(SshState),
    Error(String),
}

enum TelnetCommand {
    SendBytes(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    SetLogging(Option<(PathBuf, SessionLogMode)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IacState {
    Normal,
    Iac,
    Command(u8),
    Subneg,
    SubnegIac,
}

/// Parser inkremental urutan IAC Telnet yang tahan terhadap potongan lintas paket TCP.
#[derive(Debug, Clone)]
pub struct TelnetNegotiator {
    state: IacState,
    naws_accepted: bool,
}

impl Default for TelnetNegotiator {
    fn default() -> Self {
        Self::new()
    }
}

impl TelnetNegotiator {
    pub fn new() -> Self {
        Self {
            state: IacState::Normal,
            naws_accepted: false,
        }
    }

    pub fn naws_accepted(&self) -> bool {
        self.naws_accepted
    }

    /// Proses potongan byte dari soket; mengembalikan `(payload_terminal, balasan_iac)`.
    pub fn process(&mut self, data: &[u8], cols: u16, rows: u16) -> (Vec<u8>, Vec<u8>) {
        let mut clean = Vec::with_capacity(data.len());
        let mut reply = Vec::new();

        for &b in data {
            match self.state {
                IacState::Normal => {
                    if b == IAC {
                        self.state = IacState::Iac;
                    } else {
                        clean.push(b);
                    }
                }
                IacState::Iac => match b {
                    IAC => {
                        clean.push(IAC);
                        self.state = IacState::Normal;
                    }
                    DO | DONT | WILL | WONT => {
                        self.state = IacState::Command(b);
                    }
                    SB => {
                        self.state = IacState::Subneg;
                    }
                    _ => {
                        self.state = IacState::Normal;
                    }
                },
                IacState::Command(cmd) => {
                    match cmd {
                        WILL => {
                            if b == OPT_ECHO || b == OPT_SGA {
                                reply.extend_from_slice(&[IAC, DO, b]);
                            } else {
                                reply.extend_from_slice(&[IAC, DONT, b]);
                            }
                        }
                        DO => {
                            if b == OPT_NAWS {
                                self.naws_accepted = true;
                                reply.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                                reply.extend_from_slice(&encode_naws(cols, rows));
                            } else {
                                reply.extend_from_slice(&[IAC, WONT, b]);
                            }
                        }
                        DONT => {
                            if b == OPT_NAWS {
                                self.naws_accepted = false;
                            }
                        }
                        WONT => {}
                        _ => {}
                    }
                    self.state = IacState::Normal;
                }
                IacState::Subneg => {
                    if b == IAC {
                        self.state = IacState::SubnegIac;
                    }
                }
                IacState::SubnegIac => {
                    if b == SE {
                        self.state = IacState::Normal;
                    } else if b != IAC {
                        self.state = IacState::Subneg;
                    }
                }
            }
        }

        (clean, reply)
    }
}

/// Susun frame subnegosiasi `IAC SB NAWS <w_hi> <w_lo> <h_hi> <h_lo> IAC SE` (RFC 1073).
pub fn encode_naws(cols: u16, rows: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&[IAC, SB, OPT_NAWS]);
    for byte in cols.to_be_bytes().into_iter().chain(rows.to_be_bytes()) {
        if byte == IAC {
            out.push(IAC);
        }
        out.push(byte);
    }
    out.extend_from_slice(&[IAC, SE]);
    out
}

/// Escape byte `0xFF` dan normalkan `\r\n` menjadi `\r` sebelum dikirim ke soket Telnet.
pub fn encode_telnet_output(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 4);
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if b == b'\r' && i + 1 < data.len() && data[i + 1] == b'\n' {
            out.push(b'\r');
            i += 2;
            continue;
        }
        if b == b'\n' {
            out.push(b'\r');
            i += 1;
            continue;
        }
        if b == IAC {
            out.push(IAC);
            out.push(IAC);
        } else {
            out.push(b);
        }
        i += 1;
    }
    out
}

/// Split already-encoded Telnet bytes after each `\r` or at `max_chunk` without breaking `IAC IAC`.
pub fn split_paced_chunks(data: &[u8], max_chunk: usize) -> Vec<&[u8]> {
    let limit = max_chunk.max(2);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        let step = if data[i] == IAC && i + 1 < data.len() && data[i + 1] == IAC {
            2
        } else {
            1
        };
        let next = i + step;
        if data[i] == b'\r' || next - start >= limit {
            chunks.push(&data[start..next]);
            start = next;
        }
        i = next;
    }
    if start < data.len() {
        chunks.push(&data[start..]);
    }
    chunks
}

/// Pegangan non-blocking ke task Telnet asinkron; penutupan tab membatalkan token seketika.
pub struct TelnetSessionHandle {
    cmd_tx: mpsc::UnboundedSender<TelnetCommand>,
    cancel: CancellationToken,
}

impl TelnetSessionHandle {
    pub fn start(
        rt: &tokio::runtime::Handle,
        cfg: TelnetConnectConfig,
        engine: Arc<TerminalEngine>,
        events: mpsc::UnboundedSender<TelnetEvent>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        rt.spawn(async move {
            run_telnet_worker(cfg, engine, events, cmd_rx, worker_cancel).await;
        });
        Self { cmd_tx, cancel }
    }

    pub fn send_bytes(&self, data: Vec<u8>) {
        if !data.is_empty() {
            let _ = self.cmd_tx.send(TelnetCommand::SendBytes(data));
        }
    }

    pub fn resize(&self, cols: u32, rows: u32) {
        let _ = self.cmd_tx.send(TelnetCommand::Resize {
            cols: cols.max(2),
            rows: rows.max(1),
        });
    }

    pub fn set_logging(&self, target: Option<(PathBuf, SessionLogMode)>) {
        let _ = self.cmd_tx.send(TelnetCommand::SetLogging(target));
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }
}

impl Drop for TelnetSessionHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn run_telnet_worker(
    cfg: TelnetConnectConfig,
    engine: Arc<TerminalEngine>,
    events: mpsc::UnboundedSender<TelnetEvent>,
    mut cmd_rx: mpsc::UnboundedReceiver<TelnetCommand>,
    cancel: CancellationToken,
) {
    let _ = events.send(TelnetEvent::StateChanged(SshState::Connecting));
    let port = if cfg.port == 0 { 23 } else { cfg.port };
    let host_unbracketed = cfg
        .host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(cfg.host.trim())
        .to_string();
    let addr_display = format!("{host_unbracketed}:{port}");

    let stream = tokio::select! {
        _ = cancel.cancelled() => {
            let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
            return;
        }
        res = tokio::time::timeout(
            Duration::from_secs(15),
            TcpStream::connect((host_unbracketed.as_str(), port)),
        ) => {
            match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    let _ = events.send(TelnetEvent::Error(format!("Telnet connection failed: {e}")));
                    let _ = events.send(TelnetEvent::StateChanged(SshState::Failed));
                    return;
                }
                Err(_) => {
                    let _ = events.send(TelnetEvent::Error(format!("Telnet connection timed out for {addr_display}")));
                    let _ = events.send(TelnetEvent::StateChanged(SshState::Failed));
                    return;
                }
            }
        }
    };

    let _ = stream.set_nodelay(true);
    let _ = remox_core::enable_tcp_keepalive(&stream);
    let _ = events.send(TelnetEvent::StateChanged(SshState::Connected));

    let initial_log_mode = cfg
        .log_mode
        .unwrap_or_else(|| SessionLogMode::from_timestamps(cfg.log_timestamps));
    let mut logger = cfg
        .log_file
        .as_ref()
        .and_then(|p| SessionLogger::open_with_mode(p, initial_log_mode).ok());
    let mut cols = cfg.cols.clamp(2, u32::from(u16::MAX)) as u16;
    let mut rows = cfg.rows.clamp(1, u32::from(u16::MAX)) as u16;
    let mut neg = TelnetNegotiator::new();

    let (mut reader, mut writer) = stream.into_split();
    let mut buf = [0u8; 4096];
    let mut auto_login = TelnetAutoLoginRunner::new(&cfg);
    let mut ka_interval = (cfg.keep_alive_secs > 0).then(|| {
        let dur = Duration::from_secs(cfg.keep_alive_secs.max(5));
        let mut iv = tokio::time::interval_at(tokio::time::Instant::now() + dur, dur);
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        iv
    });

    let (pty_write_tx, mut pty_write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    engine.set_pty_write_sender(Some(pty_write_tx));
    let mut outbound_queue: std::collections::VecDeque<(Vec<u8>, u64)> = std::collections::VecDeque::new();
    let mut next_paste_at: Option<tokio::time::Instant> = None;

    loop {
        let runner_timer = async {
            match auto_login.next_deadline() {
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
                let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                break;
            }
            Some(reply) = pty_write_rx.recv() => {
                if writer.write_all(&reply).await.is_err() {
                    let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                    break;
                }
            }
            _ = paste_timer, if next_paste_at.is_some() => {
                if let Some((chunk, delay_ms)) = outbound_queue.pop_front() {
                    if writer.write_all(&chunk).await.is_err() {
                        let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                        break;
                    }
                    next_paste_at = if outbound_queue.is_empty() {
                        None
                    } else {
                        Some(tokio::time::Instant::now() + Duration::from_millis(delay_ms))
                    };
                } else {
                    next_paste_at = None;
                }
            }
            _ = runner_timer => {
                if let Some(payload) = auto_login.on_timeout() {
                    let encoded = encode_telnet_output(payload.as_bytes());
                    if writer.write_all(&encoded).await.is_err() {
                        let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                        break;
                    }
                }
            }
            _ = async {
                if let Some(iv) = ka_interval.as_mut() {
                    iv.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if ka_interval.is_some() => {
                if writer.write_all(&[IAC, NOP]).await.is_err() {
                    let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                    break;
                }
            }
            read_res = reader.read(&mut buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                        break;
                    }
                    Ok(n) => {
                        let (clean, reply) = neg.process(&buf[..n], cols, rows);
                        if !reply.is_empty() && writer.write_all(&reply).await.is_err() {
                            let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                            break;
                        }
                        if !clean.is_empty() {
                            if let Some(lg) = logger.as_mut() {
                                lg.write_chunk(&clean);
                            }
                            engine.feed_bytes_async(&clean).await;
                            if let Some(payload) = auto_login.on_output(&clean) {
                                let encoded = encode_telnet_output(payload.as_bytes());
                                if writer.write_all(&encoded).await.is_err() {
                                    let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = events.send(TelnetEvent::Error(format!("Telnet read error: {e}")));
                        let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                        break;
                    }
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(TelnetCommand::SendBytes(bytes)) => {
                        auto_login.cancel();
                        let encoded = encode_telnet_output(&bytes);
                        let cr_count = encoded.iter().filter(|&&b| b == b'\r').count();
                        if encoded.len() <= 256 && cr_count <= 1 && outbound_queue.is_empty() {
                            if writer.write_all(&encoded).await.is_err() {
                                let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                                break;
                            }
                        } else {
                            let chunks = split_paced_chunks(&encoded, 128);
                            for chunk in chunks {
                                let delay_ms = if chunk.last() == Some(&b'\r') { 12 } else { 4 };
                                outbound_queue.push_back((chunk.to_vec(), delay_ms));
                            }
                            if next_paste_at.is_none() {
                                next_paste_at = Some(tokio::time::Instant::now());
                            }
                        }
                    }
                    Some(TelnetCommand::Resize { cols: c, rows: r }) => {
                        cols = c.clamp(2, u32::from(u16::MAX)) as u16;
                        rows = r.clamp(1, u32::from(u16::MAX)) as u16;
                        if neg.naws_accepted() {
                            let frame = encode_naws(cols, rows);
                            if writer.write_all(&frame).await.is_err() {
                                let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                                break;
                            }
                        }
                    }
                    Some(TelnetCommand::SetLogging(target)) => {
                        logger = target.and_then(|(p, mode)| SessionLogger::open_with_mode(&p, mode).ok());
                    }
                    None => {
                        let _ = events.send(TelnetEvent::StateChanged(SshState::Disconnected));
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::net::TcpListener;

    #[test]
    fn telnet_negotiator_handles_split_iac_subnegotiation_and_naws() {
        let mut neg = TelnetNegotiator::new();

        // Paket terpotong di tengah IAC WILL ECHO + IAC DO NAWS + IAC SB NAWS ... IAC SE
        let p1 = vec![b'H', b'i', IAC, WILL];
        let p2 = vec![OPT_ECHO, IAC, DO, OPT_NAWS, IAC, WILL, 24, IAC, DO, 99];
        let p3 = vec![IAC, SB, 24, 0, 1, IAC, SE, IAC, IAC, b'!'];

        let (c1, r1) = neg.process(&p1, 100, 40);
        assert_eq!(c1, b"Hi");
        assert!(r1.is_empty());

        let (c2, r2) = neg.process(&p2, 100, 40);
        assert!(c2.is_empty());
        assert!(neg.naws_accepted());
        assert_eq!(
            r2,
            vec![
                IAC, DO, OPT_ECHO,
                IAC, WILL, OPT_NAWS,
                IAC, SB, OPT_NAWS, 0, 100, 0, 40, IAC, SE,
                IAC, DONT, 24,
                IAC, WONT, 99,
            ]
        );

        let (c3, r3) = neg.process(&p3, 100, 40);
        assert_eq!(c3, vec![IAC, b'!']);
        assert!(r3.is_empty());

        assert_eq!(
            encode_telnet_output(b"abc\r\n\xff"),
            vec![b'a', b'b', b'c', b'\r', IAC, IAC]
        );
    }

    #[test]
    fn telnet_loopback_connect_negotiate_echo_and_fast_teardown() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .unwrap();

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let _ = sock
                        .write_all(&[IAC, WILL, OPT_ECHO, IAC, DO, OPT_NAWS])
                        .await;
                    let _ = sock.write_all(b"Router# ").await;
                    let mut tmp = [0u8; 256];
                    let _ = sock.read(&mut tmp).await;
                    let _ = sock.write_all(b"\r\nshow ver\r\n").await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });

            let engine = TerminalEngine::new(&tokio::runtime::Handle::current(), 80, 24);
            let (tx, mut rx) = mpsc::unbounded_channel();
            let handle = TelnetSessionHandle::start(
                &tokio::runtime::Handle::current(),
                TelnetConnectConfig {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    cols: 80,
                    rows: 24,
                    log_file: None,
                    log_timestamps: false,
                    ..Default::default()
                },
                Arc::clone(&engine),
                tx,
            );

            let mut connected = false;
            for _ in 0..40 {
                if let Some(TelnetEvent::StateChanged(SshState::Connected)) = rx.recv().await {
                    connected = true;
                    break;
                }
            }
            assert!(connected, "Telnet loopback wajib Connected");

            handle.send_bytes(b"show ver\r\n".to_vec());
            tokio::time::sleep(Duration::from_millis(80)).await;
            engine.flush().await;
            let text = engine.extract_visible_text();
            assert!(text.contains("Router#"), "banner Telnet wajib terbaca: {text}");
            assert!(text.contains("show ver"), "output Telnet wajib terbaca: {text}");

            let t0 = Instant::now();
            handle.close();
            assert!(t0.elapsed() < Duration::from_millis(50));
        });
    }

    #[test]
    fn telnet_loopback_auto_login_and_enable_network_device() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .unwrap();

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let log_srv = Arc::clone(&log);

            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let _ = sock.write_all(b"\r\nUser Access Verification\r\n\r\nUsername: ").await;
                    let mut buf = [0u8; 512];
                    let mut line = String::new();
                    let mut stage = 0u8;
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        line.push_str(&String::from_utf8_lossy(&buf[..n]));
                        while let Some(pos) = line.find('\r') {
                            let cmd = line.drain(..=pos).collect::<String>().trim().to_string();
                            if cmd.is_empty() {
                                continue;
                            }
                            log_srv.lock().unwrap().push(cmd.clone());
                            match stage {
                                0 if cmd == "netadmin" => {
                                    stage = 1;
                                    let _ = sock.write_all(b"\r\nPassword: ").await;
                                }
                                1 if cmd == "netpass" => {
                                    stage = 2;
                                    let _ = sock.write_all(b"\r\nRouter>").await;
                                }
                                2 if cmd == "enable" => {
                                    stage = 3;
                                    let _ = sock.write_all(b"\r\nPassword: ").await;
                                }
                                3 if cmd == "enpass" => {
                                    stage = 4;
                                    let _ = sock.write_all(b"\r\nRouter#").await;
                                }
                                4 if cmd == "terminal length 0" => {
                                    stage = 5;
                                    let _ = sock.write_all(b"\r\nTELNET_AUTO_OK\r\nRouter#").await;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            });

            let engine = TerminalEngine::new(&tokio::runtime::Handle::current(), 80, 24);
            let (tx, mut rx) = mpsc::unbounded_channel();
            let handle = TelnetSessionHandle::start(
                &tokio::runtime::Handle::current(),
                TelnetConnectConfig {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    cols: 80,
                    rows: 24,
                    username: "netadmin".to_string(),
                    password: Some(Zeroizing::new("netpass".to_string())),
                    auto_sudo: true,
                    elevate_method: "enable".to_string(),
                    sudo_cmd: "enable".to_string(),
                    elevate_password: Some(Zeroizing::new("enpass".to_string())),
                    post_login_cmd: "terminal length 0".to_string(),
                    post_login_delay_ms: 40,
                    ..Default::default()
                },
                Arc::clone(&engine),
                tx,
            );

            let mut connected = false;
            for _ in 0..40 {
                if let Some(TelnetEvent::StateChanged(SshState::Connected)) = rx.recv().await {
                    connected = true;
                    break;
                }
            }
            assert!(connected);

            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                engine.flush().await;
                if engine.extract_visible_text().contains("TELNET_AUTO_OK") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(engine.extract_visible_text().contains("TELNET_AUTO_OK"));
            let recorded = log.lock().unwrap().clone();
            assert_eq!(
                recorded,
                vec!["netadmin", "netpass", "enable", "enpass", "terminal length 0"]
            );
            handle.close();
        });
    }

    #[test]
    fn telnet_output_normalizes_lf_crlf_escapes_iac_and_splits_paced_chunks() {
        assert_eq!(
            encode_telnet_output(b"a\r\nb\nc\xffd"),
            vec![b'a', b'\r', b'b', b'\r', b'c', IAC, IAC, b'd']
        );
        let encoded = encode_telnet_output(b"line1\r\nline2\n\xff\xff\xff");
        let chunks = split_paced_chunks(&encoded, 6);
        assert_eq!(chunks[0], b"line1\r");
        assert_eq!(chunks[1], b"line2\r");
        assert_eq!(chunks[2], &[IAC, IAC, IAC, IAC, IAC, IAC]);
        // Ensure no chunk splits an escaped IAC IAC pair
        for c in chunks {
            let iac_count = c.iter().filter(|&&b| b == IAC).count();
            assert_eq!(iac_count % 2, 0);
        }
    }
}

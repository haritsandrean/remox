//! Klien sesi RDP asinkron di atas `ironrdp-connector`, `ironrdp-tls` (`rustls-ring`), `ironrdp-cliprdr`, dan `ironrdp-session`.

use crate::framebuffer::{compute_physical_desktop_size, LatestFrameBuffer};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use ironrdp_cliprdr::backend::CliprdrBackend;
use ironrdp_cliprdr::pdu::{
    ClipboardFileAttributes, ClipboardFormat, ClipboardFormatId, ClipboardFormatName,
    ClipboardGeneralCapabilityFlags, FileContentsFlags, FileContentsRequest, FileContentsResponse,
    FileDescriptor, FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use ironrdp_cliprdr::{is_windows_device_name, CliprdrClient, MAX_LOCKED_FILE_LISTS};
use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::{
    ClientConnector, Config as ConnectorConfig, ConnectorResult, Credentials, DesktopSize,
    Sequence as _, ServerName,
};
use ironrdp_core::{impl_as_any, WriteBuf};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database as InputDatabase, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc::{KeyboardType, MonitorOrientation};
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, SynchronizeFlags};
use ironrdp_pdu::rdp::capability_sets::{BitmapCodecs, MajorPlatformType};
use ironrdp_pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
use ironrdp_rdpdr::Rdpdr;
use ironrdp_rdpsnd::client::{NoopRdpsndBackend, Rdpsnd};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tls::{extract_tls_server_public_key, CertificateValidationCallback};
use ironrdp_tokio::{
    connect_begin, connect_finalize, mark_as_upgraded, single_sequence_step_read,
    split_tokio_framed, FramedWrite as _, NetworkClient, TokioFramed,
};
use remox_core::sanitize_rdp_label;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[cfg(windows)]
use x509_cert::der::Decode as _;

/// Keputusan pengguna pada verifikasi sertifikat TLS RDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpCertDecision {
    Reject,
    AcceptOnce,
    AcceptAndPin,
}

/// Rincian sertifikat TLS server RDP untuk ditampilkan ke pengguna saat tidak dipercaya CA sistem.
#[derive(Debug, Clone)]
pub struct RdpCertPrompt {
    pub endpoint_key: String,
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub reason: String,
    pub prev_fingerprint: Option<String>,
}

/// Kombinasi tombol khusus yang dapat dikirim ke sesi RDP aktif.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpKeyChord {
    CtrlAltDel,
    CtrlShiftEsc,
    WinKey,
    AltTab,
    PrintScreen,
}

/// Status siklus hidup tab RDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpState {
    Connecting,
    Connected,
    Disconnected,
    Failed,
}

#[derive(Clone)]
pub struct RdpConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Zeroizing<String>,
    pub width: u16,
    pub height: u16,
    pub scale_percent: u32,
    pub enable_clipboard: bool,
    pub enable_drives: bool,
    pub shared_drive_paths: Vec<String>,
    pub accept_untrusted_cert: bool,
    pub rdp_known_certs: BTreeMap<String, String>,
    pub rdp_server_names: BTreeMap<String, String>,
}

impl std::fmt::Debug for RdpConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpConnectConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("enable_clipboard", &self.enable_clipboard)
            .field("enable_drives", &self.enable_drives)
            .field("shared_drive_paths", &self.shared_drive_paths)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub enum RdpCommand {
    KeyScancode { code: u16, extended: bool, pressed: bool },
    ReleaseAllKeys,
    SyncLocks,
    MouseMove { x: u16, y: u16 },
    MouseButton { button: u8, pressed: bool },
    MouseWheel { vertical: bool, delta: i16 },
    SendCtrlAltDel,
    SendKeyChord(RdpKeyChord),
    Resize { width: u16, height: u16, scale_percent: u32 },
    ClipboardText(String),
    ClipboardFiles(Vec<PathBuf>),
    PullRemoteClipboardFiles,
    Disconnect,
}

#[derive(Debug, Clone)]
pub enum RdpEvent {
    StateChanged(RdpState),
    CertInfo(String),
    CertPrompt {
        prompt: RdpCertPrompt,
        responder: std::sync::mpsc::SyncSender<RdpCertDecision>,
    },
    CertPinned {
        endpoint_key: String,
        fingerprint: String,
    },
    ResolvedServerName {
        host: String,
        netbios_name: String,
    },
    ClipboardReceived(String),
    ClipboardFilesReceived {
        paths: Vec<PathBuf>,
        file_count: usize,
    },
    ClipboardTransferStatus {
        kind: String,
        message: String,
    },
    Notice {
        kind: String,
        message: String,
    },
    AuthFailed(String),
    Error(String),
}

/// Handle sesi RDP yang seluruh pekerjaan jaringannya terisolasi di Tokio runtime.
pub struct RdpSessionHandle {
    cmd_tx: mpsc::UnboundedSender<RdpCommand>,
    cancel: CancellationToken,
}

impl Drop for RdpSessionHandle {
    fn drop(&mut self) {
        self.close();
    }
}

impl RdpSessionHandle {
    pub fn start(
        rt: &tokio::runtime::Handle,
        config: RdpConnectConfig,
        framebuffer: LatestFrameBuffer,
        event_tx: mpsc::UnboundedSender<RdpEvent>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let cancel_worker = cancel.clone();

        rt.spawn(async move {
            let _ = event_tx.send(RdpEvent::StateChanged(RdpState::Connecting));
            match run_rdp_session(config, framebuffer, cmd_rx, &event_tx, cancel_worker).await {
                Ok(()) => {
                    let _ = event_tx.send(RdpEvent::StateChanged(RdpState::Disconnected));
                }
                Err(msg) => {
                    let _ = event_tx.send(RdpEvent::Error(msg));
                    let _ = event_tx.send(RdpEvent::StateChanged(RdpState::Failed));
                }
            }
        });

        Self { cmd_tx, cancel }
    }

    pub fn send(&self, cmd: RdpCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// Hentikan sesi dan batalkan socket/handshake secara instan tanpa memblokir thread UI.
    pub fn close(&self) {
        let _ = self.cmd_tx.send(RdpCommand::Disconnect);
        self.cancel.cancel();
    }
}

/// Periksa apakah username memakai prefix akun lokal relatif `.\user` atau `./user`.
pub fn is_rdp_dot_username(raw_user: &str) -> bool {
    let trimmed = raw_user.trim();
    trimmed.starts_with(r".\") || trimmed.starts_with("./")
}

/// Terapkan aturan `.\user` / `./user` Remox (`app_web.py:324-370`): ganti titik awal menjadi nama NetBIOS
/// dari `rdp_server_names` (bila tersedia) atau host yang disanitasi <= 15 karakter.
pub fn resolve_rdp_username(
    raw_user: &str,
    host: &str,
    rdp_server_names: &BTreeMap<String, String>,
) -> (String, Option<String>) {
    let trimmed = raw_user.trim();
    if let Some(rest) = trimmed
        .strip_prefix(r".\")
        .or_else(|| trimmed.strip_prefix("./"))
    {
        let host_key = host.trim().to_ascii_lowercase();
        let mapped = rdp_server_names
            .get(&host_key)
            .and_then(|v| sanitize_rdp_label(v))
            .or_else(|| sanitize_rdp_label(host));
        if let Some(domain) = mapped {
            return (rest.to_string(), Some(domain));
        }
        return (rest.to_string(), None);
    }

    if let Some((dom, user)) = trimmed.split_once('\\') {
        if !dom.is_empty() && !user.is_empty() {
            return (user.to_string(), Some(dom.to_string()));
        }
    }

    (trimmed.to_string(), None)
}

/// Hitung ukuran desktop RDP fisik `(width, height, scale_percent, auto_resize)` dari profil sesi dan ukuran stage.
pub fn resolve_rdp_desktop_params(
    resolution: &str,
    scale_pref: &str,
    stage_w: f32,
    stage_h: f32,
    monitor_scale: f32,
) -> (u16, u16, u32, bool) {
    let scale_norm = scale_pref.trim().trim_end_matches('%');
    let scale_percent = if scale_norm.is_empty() || scale_norm.eq_ignore_ascii_case("auto") {
        (monitor_scale * 100.0).round().clamp(100.0, 500.0) as u32
    } else {
        scale_norm
            .parse::<u32>()
            .unwrap_or_else(|_| (monitor_scale * 100.0).round() as u32)
            .clamp(100, 500)
    };

    let res_norm = resolution.trim();
    if !res_norm.is_empty() && !res_norm.eq_ignore_ascii_case("auto") {
        let lower = res_norm.to_ascii_lowercase();
        if let Some((w_str, h_str)) = lower.split_once('x') {
            if let (Ok(w), Ok(h)) = (w_str.trim().parse::<u32>(), h_str.trim().parse::<u32>()) {
                let rw = (w.clamp(320, 4096) & !1).max(320) as u16;
                let rh = h.clamp(240, 4096) as u16;
                return (rw, rh, scale_percent, false);
            }
        }
    }

    let (rw, rh) = compute_physical_desktop_size(stage_w, stage_h, monitor_scale);
    (rw, rh, scale_percent, true)
}

/// Hitung fingerprint SHA-256 OpenSSL-style (`SHA256:<b64-no-pad>`) dari sertifikat DER TLS RDP.
pub fn fingerprint_der_sha256(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

fn skip_nb_name(buf: &[u8], mut off: usize) -> Option<usize> {
    while off < buf.len() {
        let len = buf[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (off + 2 <= buf.len()).then_some(off + 2);
        }
        off += 1 + usize::from(len);
    }
    None
}

fn parse_nbstat_response(buf: &[u8], expected_tid: [u8; 2]) -> Option<String> {
    if buf.len() < 12 || buf[0..2] != expected_tid {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if (flags & 0x8000) == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_nb_name(buf, off)?;
        if off + 4 > buf.len() {
            return None;
        }
        off += 4;
    }

    for _ in 0..ancount {
        off = skip_nb_name(buf, off)?;
        if off + 10 > buf.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rdlength = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlength > buf.len() {
            return None;
        }
        if rr_type == 0x0021 && rdlength >= 1 {
            let num_names = usize::from(buf[off]);
            let mut pos = off + 1;
            let limit = off + rdlength;
            let mut fallback = None;
            for _ in 0..num_names {
                if pos + 18 > limit {
                    break;
                }
                let raw_name = &buf[pos..pos + 15];
                let suffix = buf[pos + 15];
                let name_flags = u16::from_be_bytes([buf[pos + 16], buf[pos + 17]]);
                pos += 18;

                // Hanya ambil nama unik (bit Group 0x8000 = 0) dengan suffix <00> (Workstation) atau <20> (File Server).
                if (name_flags & 0x8000) != 0 || (suffix != 0x00 && suffix != 0x20) {
                    continue;
                }
                if raw_name.starts_with(b"\x01\x02__MSBROWSE") {
                    continue;
                }
                let text: String = raw_name
                    .iter()
                    .take_while(|&&b| b != 0)
                    .map(|&b| char::from(b))
                    .collect();
                if let Some(clean) = sanitize_rdp_label(text.trim()) {
                    if suffix == 0x00 {
                        return Some(clean);
                    }
                    if fallback.is_none() {
                        fallback = Some(clean);
                    }
                }
            }
            if fallback.is_some() {
                return fallback;
            }
        }
        off += rdlength;
    }
    None
}

/// Kueri NetBIOS Node Status (`NBSTAT`, UDP port 137) asinkron untuk mendapatkan nama host NetBIOS (`.\user`).
pub async fn probe_netbios_name_udp(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<String> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    let tid: [u8; 2] = rand::random();
    let mut pkt = [0u8; 50];
    pkt[0..2].copy_from_slice(&tid);
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt[12] = 0x20;
    pkt[13..45].copy_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    pkt[45] = 0x00;
    pkt[46..48].copy_from_slice(&0x0021u16.to_be_bytes());
    pkt[48..50].copy_from_slice(&0x0001u16.to_be_bytes());

    sock.send_to(&pkt, (ip, port)).await.ok()?;
    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let (n, peer) = tokio::time::timeout(deadline - now, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if peer.ip() != std::net::IpAddr::V4(ip) || peer.port() != port {
            continue;
        }
        if let Some(name) = parse_nbstat_response(&buf[..n], tid) {
            return Some(name);
        }
    }
}

#[cfg(windows)]
fn ensure_winsock_init() {
    use std::sync::OnceLock;
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| unsafe {
        let mut wsa = windows_sys::Win32::Networking::WinSock::WSADATA::default();
        let _ = windows_sys::Win32::Networking::WinSock::WSAStartup(0x0202, &mut wsa);
    });
}

#[cfg(windows)]
fn reverse_dns_lookup_blocking(ip: std::net::IpAddr) -> Option<String> {
    use windows_sys::Win32::Networking::WinSock::{
        GetNameInfoW, AF_INET, AF_INET6, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    ensure_winsock_init();
    let mut node_buf = [0u16; 1025];
    let rc = match ip {
        std::net::IpAddr::V4(v4) => {
            let mut sa = SOCKADDR_IN::default();
            sa.sin_family = AF_INET;
            sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
            unsafe {
                GetNameInfoW(
                    (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                    core::mem::size_of::<SOCKADDR_IN>() as i32,
                    node_buf.as_mut_ptr(),
                    node_buf.len() as u32,
                    core::ptr::null_mut(),
                    0,
                    NI_NAMEREQD as i32,
                )
            }
        }
        std::net::IpAddr::V6(v6) => {
            let mut sa = SOCKADDR_IN6::default();
            sa.sin6_family = AF_INET6;
            sa.sin6_addr.u.Byte = v6.octets();
            unsafe {
                GetNameInfoW(
                    (&sa as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
                    core::mem::size_of::<SOCKADDR_IN6>() as i32,
                    node_buf.as_mut_ptr(),
                    node_buf.len() as u32,
                    core::ptr::null_mut(),
                    0,
                    NI_NAMEREQD as i32,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let len = node_buf.iter().position(|&c| c == 0).unwrap_or(node_buf.len());
    let hostname = String::from_utf16_lossy(&node_buf[..len]);
    sanitize_rdp_label(&hostname)
}

#[cfg(not(windows))]
fn reverse_dns_lookup_blocking(_ip: std::net::IpAddr) -> Option<String> {
    None
}

/// Resolusi nama komputer server RDP untuk `.\user` / `./user` melalui reverse DNS OS dan/atau NetBIOS UDP 137.
pub async fn resolve_rdp_server_name_live(host: &str, timeout: Duration) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Ok(ip) = trimmed.parse::<std::net::IpAddr>() else {
        return sanitize_rdp_label(trimmed);
    };

    let dns_fut = tokio::task::spawn_blocking(move || reverse_dns_lookup_blocking(ip));
    match ip {
        std::net::IpAddr::V4(v4) => {
            let nb_fut = probe_netbios_name_udp(v4, 137, timeout.min(Duration::from_millis(500)));
            let res = tokio::time::timeout(timeout, async move {
                tokio::pin!(nb_fut);
                tokio::pin!(dns_fut);
                tokio::select! {
                    nb = &mut nb_fut => {
                        if let Some(name) = nb {
                            Some(name)
                        } else {
                            dns_fut.await.ok().flatten()
                        }
                    }
                    dns = &mut dns_fut => {
                        if let Ok(Some(name)) = dns {
                            Some(name)
                        } else {
                            nb_fut.await
                        }
                    }
                }
            })
            .await;
            res.ok().flatten()
        }
        std::net::IpAddr::V6(_) => tokio::time::timeout(timeout, dns_fut)
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten(),
    }
}

const MAX_LOCAL_CLIP_FILES: usize = 10_000;
const MAX_CLIP_WIRE_FILENAME_LEN: usize = 259;
const MAX_FILE_CONTENTS_READ_BYTES: u32 = 4 * 1024 * 1024;
const AUTO_DOWNLOAD_MAX_BYTES: u64 = 128 * 1024 * 1024;
const MANUAL_DOWNLOAD_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_DOWNLOAD_FILES: usize = 2_000;
const DOWNLOAD_CHUNK_SIZE: u32 = 256 * 1024;
const MAX_RDP_DESKTOP_DIM: u16 = 8192;

struct SessionClipTempDir {
    _temp: Option<tempfile::TempDir>,
    path: PathBuf,
}

impl SessionClipTempDir {
    fn new() -> Self {
        match tempfile::Builder::new().prefix("remox-rdp-clip-").tempdir() {
            Ok(td) => {
                let _ = remox_platform::harden_private_dir(td.path());
                let path = td.path().to_path_buf();
                Self {
                    _temp: Some(td),
                    path,
                }
            }
            Err(_) => Self {
                _temp: None,
                path: PathBuf::new(),
            },
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

/// Metadata satu berkas atau direktori lokal yang ditawarkan ke sesi RDP melalui `CLIPRDR`.
#[derive(Debug, Clone)]
pub struct LocalClipFile {
    pub descriptor: FileDescriptor,
    pub source_path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
}

fn system_time_to_windows_filetime(st: SystemTime) -> Option<u64> {
    let dur = st.duration_since(UNIX_EPOCH).ok()?;
    let secs_ticks = dur.as_secs().checked_add(11_644_473_600)?.checked_mul(10_000_000)?;
    let nanos_ticks = u64::from(dur.subsec_nanos()) / 100;
    secs_ticks.checked_add(nanos_ticks)
}

fn wire_name_fits_cliprdr(name: &str, relative_path: Option<&str>) -> bool {
    if name.is_empty() || name.contains('\0') {
        return false;
    }
    let char_len = match relative_path {
        Some(rel) if !rel.is_empty() => {
            if rel.contains('\0') {
                return false;
            }
            rel.chars().count() + 1 + name.chars().count()
        }
        _ => name.chars().count(),
    };
    let utf16_len = match relative_path {
        Some(rel) if !rel.is_empty() => rel.encode_utf16().count() + 1 + name.encode_utf16().count(),
        _ => name.encode_utf16().count(),
    };
    char_len <= MAX_CLIP_WIRE_FILENAME_LEN && utf16_len <= MAX_CLIP_WIRE_FILENAME_LEN
}

fn push_local_clip_entry(
    path: &Path,
    relative_path: Option<&str>,
    out: &mut Vec<LocalClipFile>,
) {
    if out.len() >= MAX_LOCAL_CLIP_FILES {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let Some(name_os) = path.file_name() else {
        return;
    };
    let name = name_os.to_string_lossy().into_owned();
    if !wire_name_fits_cliprdr(&name, relative_path) {
        return;
    }
    let modified = meta.modified().ok().and_then(system_time_to_windows_filetime);

    if meta.is_dir() {
        let mut desc = FileDescriptor::new(name.clone())
            .with_attributes(ClipboardFileAttributes::DIRECTORY);
        if let Some(rel) = relative_path.filter(|r| !r.is_empty()) {
            desc = desc.with_relative_path(rel);
        }
        if let Some(ft) = modified {
            desc = desc.with_last_write_time(ft);
        }
        out.push(LocalClipFile {
            descriptor: desc,
            source_path: path.to_path_buf(),
            is_dir: true,
            size: 0,
        });

        let next_rel = match relative_path.filter(|r| !r.is_empty()) {
            Some(rel) => format!("{rel}\\{name}"),
            None => name,
        };
        if let Ok(rd) = std::fs::read_dir(path) {
            let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            children.sort();
            for child in children {
                if out.len() >= MAX_LOCAL_CLIP_FILES {
                    break;
                }
                push_local_clip_entry(&child, Some(&next_rel), out);
            }
        }
    } else if meta.is_file() {
        let size = meta.len();
        let mut desc = FileDescriptor::new(name)
            .with_attributes(ClipboardFileAttributes::ARCHIVE)
            .with_file_size(size);
        if let Some(rel) = relative_path.filter(|r| !r.is_empty()) {
            desc = desc.with_relative_path(rel);
        }
        if let Some(ft) = modified {
            desc = desc.with_last_write_time(ft);
        }
        out.push(LocalClipFile {
            descriptor: desc,
            source_path: path.to_path_buf(),
            is_dir: false,
            size,
        });
    }
}

/// Susun daftar `LocalClipFile` beserta `FileDescriptor` relatif untuk seluruh berkas/direktori akar.
pub fn build_local_file_entries(roots: &[PathBuf]) -> Vec<LocalClipFile> {
    let mut out = Vec::new();
    for root in roots {
        if out.len() >= MAX_LOCAL_CLIP_FILES {
            break;
        }
        push_local_clip_entry(root, None, &mut out);
    }
    out
}

/// Layani permintaan `CLIPRDR_FILECONTENTS_REQUEST` (`SIZE` atau `RANGE`) dari berkas lokal.
pub fn read_local_file_contents_response(
    entry: &LocalClipFile,
    req: &FileContentsRequest,
) -> FileContentsResponse<'static> {
    if req.flags.contains(FileContentsFlags::SIZE) {
        if entry.is_dir {
            return FileContentsResponse::new_size_response(req.stream_id, 0);
        }
        return match std::fs::metadata(&entry.source_path) {
            Ok(meta) => FileContentsResponse::new_size_response(req.stream_id, meta.len()),
            Err(_) => FileContentsResponse::new_error(req.stream_id),
        };
    }

    if req.flags.contains(FileContentsFlags::RANGE) {
        if entry.is_dir || req.requested_size == 0 {
            return FileContentsResponse::new_error(req.stream_id);
        }
        let Ok(mut file) = File::open(&entry.source_path) else {
            return FileContentsResponse::new_error(req.stream_id);
        };
        let Ok(meta) = file.metadata() else {
            return FileContentsResponse::new_error(req.stream_id);
        };
        let file_len = meta.len();
        if req.position >= file_len {
            return FileContentsResponse::new_data_response(req.stream_id, Vec::new());
        }
        if file.seek(SeekFrom::Start(req.position)).is_err() {
            return FileContentsResponse::new_error(req.stream_id);
        }
        let target_len = file_len
            .saturating_sub(req.position)
            .min(u64::from(req.requested_size))
            .min(u64::from(MAX_FILE_CONTENTS_READ_BYTES)) as usize;
        let mut buf = vec![0u8; target_len];
        let mut filled = 0usize;
        while filled < target_len {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return FileContentsResponse::new_error(req.stream_id),
            }
        }
        buf.truncate(filled);
        return FileContentsResponse::new_data_response(req.stream_id, buf);
    }

    FileContentsResponse::new_error(req.stream_id)
}

fn is_safe_path_component(comp: &str) -> bool {
    !comp.is_empty()
        && comp != "."
        && comp != ".."
        && !comp.ends_with('.')
        && !comp.ends_with(' ')
        && !comp.chars().any(|c| {
            (c as u32) < 0x20
                || c == '\x7f'
                || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*')
        })
        && !is_windows_device_name(comp)
}

/// Sanitasi `FileDescriptor` remote menjadi komponen path relatif aman untuk staging di disk.
pub fn sanitize_staged_relative_components(desc: &FileDescriptor) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    if let Some(rel) = desc.relative_path.as_deref() {
        for seg in rel.split(['\\', '/']) {
            if !is_safe_path_component(seg) {
                return None;
            }
            parts.push(seg.to_string());
        }
    }
    let name = desc.name.trim_end_matches('\0');
    if name.contains(['\\', '/']) || !is_safe_path_component(name) {
        return None;
    }
    parts.push(name.to_string());
    Some(parts)
}

/// Kumpulkan path tingkat teratas di folder staging agar menyalin folder tidak menggandakan isi anak saat paste.
pub fn collect_top_level_staged_paths(batch_dir: &Path, files: &[FileDescriptor]) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for desc in files {
        let Some(parts) = sanitize_staged_relative_components(desc) else {
            continue;
        };
        if let Some(top) = parts.into_iter().next() {
            if seen.insert(top.clone()) {
                out.push(batch_dir.join(top));
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalClipKind {
    None,
    Text,
    Files,
}

#[derive(Debug, Clone)]
enum ClipAction {
    InitFormatList,
    InitiateTextCopy,
    InitiateFileCopy,
    RetryCopy,
    FormatListAck(bool),
    RequestRemoteText(ClipboardFormatId),
    RequestRemoteFileList(ClipboardFormatId),
    SubmitLocalFormatData(ClipboardFormatId),
    ServeLocalFileContents(FileContentsRequest),
    SubmitFileContents(FileContentsResponse<'static>),
    StartRemoteFileDownload {
        files: Vec<FileDescriptor>,
        clip_data_id: Option<u32>,
        force: bool,
    },
    RemoteFileContentsResponse {
        stream_id: u32,
        is_error: bool,
        data: Vec<u8>,
    },
}

#[derive(Debug)]
struct RemoxCliprdrBackend {
    local_kind: Arc<StdMutex<LocalClipKind>>,
    local_text: Arc<StdMutex<String>>,
    local_files: Arc<StdMutex<Vec<LocalClipFile>>>,
    locked_local_files: Arc<StdMutex<HashMap<u32, Vec<LocalClipFile>>>>,
    pending_remote_fmt: Arc<StdMutex<Option<ClipboardFormatId>>>,
    clip_tx: mpsc::UnboundedSender<ClipAction>,
    event_tx: mpsc::UnboundedSender<RdpEvent>,
    temp_dir: String,
}

impl_as_any!(RemoxCliprdrBackend);

/// Normalkan seluruh pemisah baris (`\r\n`, `\r`, `\n`) menjadi CRLF tunggal (`\r\n`)
/// agar clipboard lokal Windows/macOS/Linux tidak menghasilkan baris kosong ganda (`\r\r\n`) di RDP.
pub fn normalize_clipboard_crlf(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n")
}

/// Dekode payload clipboard teks RDP (`CF_UNICODETEXT` UTF-16LE atau `CF_TEXT` UTF-8 lossy).
pub fn decode_cliprdr_text(fmt: ClipboardFormatId, data: &[u8]) -> Option<String> {
    let raw = if fmt == ClipboardFormatId::CF_UNICODETEXT {
        let mut units = Vec::with_capacity(data.len() / 2);
        for chunk in data.chunks_exact(2) {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        String::from_utf16_lossy(&units)
    } else {
        let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
        String::from_utf8_lossy(&data[..end]).into_owned()
    };
    Some(raw.replace("\r\n", "\n").replace('\r', "\n"))
}

impl CliprdrBackend for RemoxCliprdrBackend {
    fn temporary_directory(&self) -> &str {
        &self.temp_dir
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
            | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
            | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
            | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
            | ClipboardGeneralCapabilityFlags::HUGE_FILE_SUPPORT_ENABLED
    }

    fn on_ready(&mut self) {
        let kind = self
            .local_kind
            .lock()
            .map(|g| *g)
            .unwrap_or(LocalClipKind::None);
        match kind {
            LocalClipKind::Files => {
                let has_files = self
                    .local_files
                    .lock()
                    .map(|g| !g.is_empty())
                    .unwrap_or(false);
                if has_files {
                    let _ = self.clip_tx.send(ClipAction::InitiateFileCopy);
                }
            }
            LocalClipKind::Text => {
                let has_text = self
                    .local_text
                    .lock()
                    .map(|g| !g.is_empty())
                    .unwrap_or(false);
                if has_text {
                    let _ = self.clip_tx.send(ClipAction::InitiateTextCopy);
                }
            }
            LocalClipKind::None => {}
        }
    }

    fn on_request_format_list(&mut self) {
        // Selalu kirim FormatList awal agar CLIPRDR masuk state Ready walau clipboard masih kosong atau berisi file.
        let _ = self.clip_tx.send(ClipAction::InitFormatList);
    }

    fn on_format_list_response(&mut self, ok: bool) {
        let _ = self.clip_tx.send(ClipAction::FormatListAck(ok));
    }

    fn on_process_negotiated_capabilities(&mut self, _capabilities: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        if let Some(fmt) = available_formats.iter().find(|f| {
            f.name
                .as_ref()
                .is_some_and(|n| n.value() == ClipboardFormatName::FILE_LIST.value())
        }) {
            let _ = self.clip_tx.send(ClipAction::RequestRemoteFileList(fmt.id()));
            return;
        }

        let chosen = available_formats
            .iter()
            .find(|f| f.id() == ClipboardFormatId::CF_UNICODETEXT)
            .or_else(|| {
                available_formats
                    .iter()
                    .find(|f| f.id() == ClipboardFormatId::CF_TEXT)
            });
        if let Some(fmt) = chosen {
            let _ = self.clip_tx.send(ClipAction::RequestRemoteText(fmt.id()));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let _ = self.clip_tx.send(ClipAction::SubmitLocalFormatData(request.format));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        let fmt = self
            .pending_remote_fmt
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .unwrap_or(ClipboardFormatId::CF_UNICODETEXT);
        if response.is_error() {
            return;
        }
        if let Some(txt) = decode_cliprdr_text(fmt, response.data()) {
            if !txt.is_empty() {
                if let Ok(mut guard) = self.local_text.lock() {
                    *guard = txt.clone();
                }
                if let Ok(mut guard) = self.local_kind.lock() {
                    *guard = LocalClipKind::Text;
                }
                if let Ok(mut guard) = self.local_files.lock() {
                    guard.clear();
                }
                let _ = self.event_tx.send(RdpEvent::ClipboardReceived(txt));
            }
        }
    }

    fn on_remote_file_list(&mut self, files: &[FileDescriptor], clip_data_id: Option<u32>) {
        let _ = self.clip_tx.send(ClipAction::StartRemoteFileDownload {
            files: files.to_vec(),
            clip_data_id,
            force: false,
        });
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        let _ = self.clip_tx.send(ClipAction::ServeLocalFileContents(request));
    }

    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        let _ = self.clip_tx.send(ClipAction::RemoteFileContentsResponse {
            stream_id: response.stream_id(),
            is_error: response.is_error(),
            data: response.data().to_vec(),
        });
    }

    fn on_lock(&mut self, data_id: LockDataId) {
        let snapshot = self
            .local_files
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if snapshot.is_empty() {
            return;
        }
        if let Ok(mut locks) = self.locked_local_files.lock() {
            if locks.len() < MAX_LOCKED_FILE_LISTS {
                locks.insert(data_id.0, snapshot);
            }
        }
    }

    fn on_unlock(&mut self, data_id: LockDataId) {
        if let Ok(mut locks) = self.locked_local_files.lock() {
            locks.remove(&data_id.0);
        }
    }
}

#[derive(Debug)]
struct PendingDownloadItem {
    lindex: i32,
    target_path: PathBuf,
    expected_size: Option<u64>,
    written_bytes: u64,
}

#[derive(Debug)]
enum DownloadPhase {
    AwaitingSize {
        item: PendingDownloadItem,
    },
    WritingRange {
        item: PendingDownloadItem,
        file: File,
        total_size: u64,
    },
}

struct RemoteFileDownload {
    batch_dir: PathBuf,
    descriptors: Vec<FileDescriptor>,
    clip_data_id: Option<u32>,
    queue: VecDeque<PendingDownloadItem>,
    current: Option<DownloadPhase>,
    active_stream_id: Option<u32>,
    downloaded_bytes: u64,
    max_bytes: u64,
    total_files: usize,
}

impl RemoteFileDownload {
    fn abort(mut self) {
        drop(self.current.take());
        let _ = std::fs::remove_dir_all(&self.batch_dir);
    }

    fn start_next_request(
        &mut self,
        next_stream_id: &mut u32,
    ) -> Result<Option<FileContentsRequest>, String> {
        loop {
            let Some(item) = self.queue.pop_front() else {
                return Ok(None);
            };
            if item.expected_size == Some(0) {
                continue;
            }
            let stream_id = *next_stream_id;
            *next_stream_id = next_stream_id.wrapping_add(1).max(1);
            self.active_stream_id = Some(stream_id);

            if let Some(total_size) = item.expected_size {
                if self.downloaded_bytes.saturating_add(total_size) > self.max_bytes {
                    return Err("RDP clipboard download exceeded allowed byte limit.".to_string());
                }
                let file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&item.target_path)
                    .map_err(|e| {
                        format!("failed to create staged file {}: {e}", item.target_path.display())
                    })?;
                let req_size = total_size.min(u64::from(DOWNLOAD_CHUNK_SIZE)) as u32;
                let req = FileContentsRequest {
                    stream_id,
                    index: item.lindex,
                    flags: FileContentsFlags::RANGE,
                    position: 0,
                    requested_size: req_size,
                    data_id: self.clip_data_id,
                };
                self.current = Some(DownloadPhase::WritingRange {
                    item,
                    file,
                    total_size,
                });
                return Ok(Some(req));
            } else {
                let req = FileContentsRequest {
                    stream_id,
                    index: item.lindex,
                    flags: FileContentsFlags::SIZE,
                    position: 0,
                    requested_size: 8,
                    data_id: self.clip_data_id,
                };
                self.current = Some(DownloadPhase::AwaitingSize { item });
                return Ok(Some(req));
            }
        }
    }
}

fn begin_remote_file_download(
    session_clip_dir: &Path,
    batch_seq: &mut u64,
    files: Vec<FileDescriptor>,
    clip_data_id: Option<u32>,
    force: bool,
    pending_large: &mut Option<(Vec<FileDescriptor>, Option<u32>)>,
    event_tx: &mpsc::UnboundedSender<RdpEvent>,
) -> Option<RemoteFileDownload> {
    if files.is_empty() {
        *pending_large = None;
        return None;
    }
    if files.len() > MAX_DOWNLOAD_FILES {
        *pending_large = None;
        let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
            kind: "err".to_string(),
            message: format!("RDP clipboard exceeds max {MAX_DOWNLOAD_FILES} files."),
        });
        return None;
    }

    let mut total_known = 0u64;
    for f in &files {
        if let Some(sz) = f.file_size {
            let Some(next) = total_known.checked_add(sz) else {
                *pending_large = None;
                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                    kind: "err".to_string(),
                    message: "RDP clipboard file selection exceeds 1 GiB limit.".to_string(),
                });
                return None;
            };
            total_known = next;
        }
    }

    if total_known > MANUAL_DOWNLOAD_MAX_BYTES {
        *pending_large = None;
        let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
            kind: "err".to_string(),
            message: "RDP clipboard file selection exceeds 1 GiB limit.".to_string(),
        });
        return None;
    }

    if !force && total_known > AUTO_DOWNLOAD_MAX_BYTES {
        *pending_large = Some((files.clone(), clip_data_id));
        let mb = total_known as f64 / (1024.0 * 1024.0);
        let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
            kind: "info".to_string(),
            message: format!(
                "RDP clipboard has {} file(s) ({mb:.1} MiB). Open Send Keys -> Pull RDP clipboard files to download.",
                files.len()
            ),
        });
        return None;
    }
    *pending_large = None;

    *batch_seq += 1;
    let batch_dir = session_clip_dir.join(format!("b-{}", *batch_seq));
    if let Err(e) = std::fs::create_dir_all(&batch_dir) {
        let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
            kind: "err".to_string(),
            message: format!("Failed to create RDP staging folder: {e}"),
        });
        return None;
    }

    let mut queue = VecDeque::new();
    let mut regular_count = 0usize;
    for (idx, desc) in files.iter().enumerate() {
        let Some(parts) = sanitize_staged_relative_components(desc) else {
            continue;
        };
        let mut target_path = batch_dir.clone();
        for p in &parts {
            target_path.push(p);
        }
        let is_dir = desc
            .attributes
            .is_some_and(|a| a.contains(ClipboardFileAttributes::DIRECTORY));
        if is_dir {
            if let Err(e) = std::fs::create_dir_all(&target_path) {
                let _ = std::fs::remove_dir_all(&batch_dir);
                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                    kind: "err".to_string(),
                    message: format!("Failed to prepare RDP folder: {e}"),
                });
                return None;
            }
        } else {
            if let Some(parent) = target_path.parent() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    let _ = std::fs::remove_dir_all(&batch_dir);
                    let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                        kind: "err".to_string(),
                        message: format!("Failed to prepare parent folder: {e}"),
                    });
                    return None;
                }
            }
            if let Err(e) = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&target_path)
            {
                let _ = std::fs::remove_dir_all(&batch_dir);
                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                    kind: "err".to_string(),
                    message: format!("Failed to create staged RDP file: {e}"),
                });
                return None;
            }
            regular_count += 1;
            let Ok(lindex) = i32::try_from(idx) else {
                continue;
            };
            queue.push_back(PendingDownloadItem {
                lindex,
                target_path,
                expected_size: desc.file_size,
                written_bytes: 0,
            });
        }
    }

    if regular_count > 1 || total_known > 1_048_576 {
        let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
            kind: "info".to_string(),
            message: format!("Downloading {regular_count} RDP clipboard file(s)..."),
        });
    }

    Some(RemoteFileDownload {
        batch_dir,
        descriptors: files,
        clip_data_id,
        queue,
        current: None,
        active_stream_id: None,
        downloaded_bytes: 0,
        max_bytes: if force {
            MANUAL_DOWNLOAD_MAX_BYTES
        } else {
            AUTO_DOWNLOAD_MAX_BYTES
        },
        total_files: regular_count.max(1),
    })
}

fn finish_remote_file_download(
    dl: RemoteFileDownload,
    last_completed_batch: &mut Option<PathBuf>,
    event_tx: &mpsc::UnboundedSender<RdpEvent>,
) {
    let staged_paths = collect_top_level_staged_paths(&dl.batch_dir, &dl.descriptors);
    if let Some(old_dir) = last_completed_batch.replace(dl.batch_dir) {
        let _ = std::fs::remove_dir_all(old_dir);
    }
    if staged_paths.is_empty() {
        let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
            kind: "err".to_string(),
            message: "No valid file paths found in RDP clipboard list.".to_string(),
        });
        return;
    }
    let count = dl.total_files;
    let _ = event_tx.send(RdpEvent::ClipboardFilesReceived {
        paths: staged_paths,
        file_count: count,
    });
    let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
        kind: "ok".to_string(),
        message: format!("Synced {count} file(s) from RDP clipboard."),
    });
}

fn process_remote_file_contents_response(
    active_dl: &mut Option<RemoteFileDownload>,
    last_completed_batch: &mut Option<PathBuf>,
    next_stream_id: &mut u32,
    stream_id: u32,
    is_error: bool,
    data: Vec<u8>,
    event_tx: &mpsc::UnboundedSender<RdpEvent>,
) -> Option<FileContentsRequest> {
    if active_dl.as_ref().and_then(|d| d.active_stream_id) != Some(stream_id) {
        return None;
    }
    let mut dl = active_dl.take()?;
    if is_error {
        dl.abort();
        let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
            kind: "err".to_string(),
            message: "RDP clipboard file transfer failed or expired.".to_string(),
        });
        return None;
    }

    match dl.current.take() {
        Some(DownloadPhase::AwaitingSize { item }) => {
            let Ok(chunk) = <[u8; 8]>::try_from(data.as_slice()) else {
                dl.abort();
                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                    kind: "err".to_string(),
                    message: "Invalid SIZE response from RDP clipboard.".to_string(),
                });
                return None;
            };
            let total_size = u64::from_le_bytes(chunk);
            if dl.downloaded_bytes.saturating_add(total_size) > dl.max_bytes {
                dl.abort();
                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                    kind: "err".to_string(),
                    message: "RDP clipboard download exceeded allowed byte limit.".to_string(),
                });
                return None;
            }
            if total_size == 0 {
                match dl.start_next_request(next_stream_id) {
                    Ok(Some(req)) => {
                        *active_dl = Some(dl);
                        return Some(req);
                    }
                    Ok(None) => {
                        finish_remote_file_download(dl, last_completed_batch, event_tx);
                        return None;
                    }
                    Err(msg) => {
                        dl.abort();
                        let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                            kind: "err".to_string(),
                            message: msg,
                        });
                        return None;
                    }
                }
            }
            let file = match OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&item.target_path)
            {
                Ok(f) => f,
                Err(e) => {
                    dl.abort();
                    let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                        kind: "err".to_string(),
                        message: format!("Failed to open staged RDP file: {e}"),
                    });
                    return None;
                }
            };
            let new_sid = *next_stream_id;
            *next_stream_id = next_stream_id.wrapping_add(1).max(1);
            dl.active_stream_id = Some(new_sid);
            let req = FileContentsRequest {
                stream_id: new_sid,
                index: item.lindex,
                flags: FileContentsFlags::RANGE,
                position: 0,
                requested_size: total_size.min(u64::from(DOWNLOAD_CHUNK_SIZE)) as u32,
                data_id: dl.clip_data_id,
            };
            dl.current = Some(DownloadPhase::WritingRange {
                item,
                file,
                total_size,
            });
            *active_dl = Some(dl);
            Some(req)
        }
        Some(DownloadPhase::WritingRange {
            mut item,
            mut file,
            total_size,
        }) => {
            if data.is_empty() {
                drop(file);
                dl.abort();
                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                    kind: "err".to_string(),
                    message: "RDP clipboard transfer ended unexpectedly (empty chunk).".to_string(),
                });
                return None;
            }
            let remaining = total_size.saturating_sub(item.written_bytes);
            let take = usize::try_from(remaining)
                .unwrap_or(data.len())
                .min(data.len());
            let slice = &data[..take];
            if dl.downloaded_bytes.saturating_add(take as u64) > dl.max_bytes {
                drop(file);
                dl.abort();
                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                    kind: "err".to_string(),
                    message: "RDP clipboard download exceeded allowed byte limit.".to_string(),
                });
                return None;
            }
            if let Err(e) = file.write_all(slice) {
                drop(file);
                dl.abort();
                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                    kind: "err".to_string(),
                    message: format!("Failed to write staged RDP file: {e}"),
                });
                return None;
            }
            item.written_bytes = item.written_bytes.saturating_add(take as u64);
            dl.downloaded_bytes = dl.downloaded_bytes.saturating_add(take as u64);

            if item.written_bytes < total_size {
                let new_sid = *next_stream_id;
                *next_stream_id = next_stream_id.wrapping_add(1).max(1);
                dl.active_stream_id = Some(new_sid);
                let rem = total_size - item.written_bytes;
                let req = FileContentsRequest {
                    stream_id: new_sid,
                    index: item.lindex,
                    flags: FileContentsFlags::RANGE,
                    position: item.written_bytes,
                    requested_size: rem.min(u64::from(DOWNLOAD_CHUNK_SIZE)) as u32,
                    data_id: dl.clip_data_id,
                };
                dl.current = Some(DownloadPhase::WritingRange {
                    item,
                    file,
                    total_size,
                });
                *active_dl = Some(dl);
                return Some(req);
            }

            drop(file);
            match dl.start_next_request(next_stream_id) {
                Ok(Some(req)) => {
                    *active_dl = Some(dl);
                    Some(req)
                }
                Ok(None) => {
                    finish_remote_file_download(dl, last_completed_batch, event_tx);
                    None
                }
                Err(msg) => {
                    dl.abort();
                    let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                        kind: "err".to_string(),
                        message: msg,
                    });
                    None
                }
            }
        }
        None => {
            dl.abort();
            None
        }
    }
}

fn key_chord_operations(chord: RdpKeyChord) -> Vec<Operation> {
    match chord {
        RdpKeyChord::CtrlAltDel => {
            let ctrl = Scancode::from_u8(false, 0x1D);
            let alt = Scancode::from_u8(false, 0x38);
            let del = Scancode::from_u8(true, 0x53);
            vec![
                Operation::KeyPressed(ctrl),
                Operation::KeyPressed(alt),
                Operation::KeyPressed(del),
                Operation::KeyReleased(del),
                Operation::KeyReleased(alt),
                Operation::KeyReleased(ctrl),
            ]
        }
        RdpKeyChord::CtrlShiftEsc => {
            let ctrl = Scancode::from_u8(false, 0x1D);
            let shift = Scancode::from_u8(false, 0x2A);
            let esc = Scancode::from_u8(false, 0x01);
            vec![
                Operation::KeyPressed(ctrl),
                Operation::KeyPressed(shift),
                Operation::KeyPressed(esc),
                Operation::KeyReleased(esc),
                Operation::KeyReleased(shift),
                Operation::KeyReleased(ctrl),
            ]
        }
        RdpKeyChord::WinKey => {
            let win = Scancode::from_u8(true, 0x5B);
            vec![Operation::KeyPressed(win), Operation::KeyReleased(win)]
        }
        RdpKeyChord::AltTab => {
            let alt = Scancode::from_u8(false, 0x38);
            let tab = Scancode::from_u8(false, 0x0F);
            vec![
                Operation::KeyPressed(alt),
                Operation::KeyPressed(tab),
                Operation::KeyReleased(tab),
                Operation::KeyReleased(alt),
            ]
        }
        RdpKeyChord::PrintScreen => {
            let prtsc = Scancode::from_u8(true, 0x37);
            vec![Operation::KeyPressed(prtsc), Operation::KeyReleased(prtsc)]
        }
    }
}

fn is_credssp_auth_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("status_logon_failure")
        || lower.contains("logon failure")
        || lower.contains("logonfailure")
        || lower.contains("wrong password")
        || lower.contains("accessdenied")
        || lower.contains("access denied")
        || lower.contains("credssp")
        || lower.contains("authentication failed")
}

struct StubNetworkClient;

impl NetworkClient for StubNetworkClient {
    async fn send(
        &mut self,
        _network_request: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::custom_err!(
            "network_client",
            std::io::Error::other("HTTP/KDC proxy offline in Tier-1 spike")
        ))
    }
}

fn build_connector_config(config: &RdpConnectConfig) -> ConnectorConfig {
    let (username, domain) =
        resolve_rdp_username(&config.username, &config.host, &config.rdp_server_names);
    let w = config.width.max(320);
    let h = config.height.max(240);

    ConnectorConfig {
        desktop_size: DesktopSize { width: w, height: h },
        monitor_layout: None,
        desktop_scale_factor: config.scale_percent.clamp(100, 500),
        desktop_physical_size: None,
        desktop_orientation: Some(if w >= h {
            MonitorOrientation::Landscape
        } else {
            MonitorOrientation::Portrait
        }),
        device_scale_factor: Some(100),
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword {
            username,
            password: config.password.as_str().to_string(),
        },
        domain,
        client_build: 22621,
        client_name: "REMOX-RUST".to_string(),
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0409,
        connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(ironrdp_connector::BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs: BitmapCodecs(Vec::new()),
            drawing_orders: false,
        }),
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_string(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
        platform: if cfg!(windows) {
            MajorPlatformType::WINDOWS
        } else if cfg!(target_os = "macos") {
            MajorPlatformType::MACINTOSH
        } else {
            MajorPlatformType::UNIX
        },
        hardware_id: None,
        request_data: None,
        autologon: true,
        #[allow(deprecated)]
        enable_audio_playback: false,
        enable_audio_capture: false,
        audio_playback_mode: Some(ironrdp_connector::AudioPlaybackMode::Disabled),
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: Some(CompressionType::K64),
        enable_server_pointer: false,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
    }
}

/// Stream TLS terpadu untuk koneksi RDP: `rustls` sebagai jalur utama,
/// dengan fallback Windows Schannel (`native-tls`) untuk server lama.
enum RdpTlsStream {
    Rustls(ironrdp_tls::TlsStream<TcpStream>),
    #[cfg(windows)]
    NativeTls(tokio_native_tls::TlsStream<TcpStream>),
}

impl AsyncRead for RdpTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Rustls(inner) => Pin::new(inner).poll_read(cx, buf),
            #[cfg(windows)]
            Self::NativeTls(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RdpTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Rustls(inner) => Pin::new(inner).poll_write(cx, buf),
            #[cfg(windows)]
            Self::NativeTls(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Rustls(inner) => Pin::new(inner).poll_flush(cx),
            #[cfg(windows)]
            Self::NativeTls(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Rustls(inner) => Pin::new(inner).poll_shutdown(cx),
            #[cfg(windows)]
            Self::NativeTls(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

/// Evaluasi kepercayaan sertifikat TLS server RDP memakai fingerprint SHA-256 TOFU/pinning
/// atau konfirmasi eksplisit pengguna sebelum kredensial CredSSP dikirim.
#[allow(clippy::too_many_arguments)]
fn evaluate_rdp_cert_trust(
    der: &[u8],
    endpoint: &str,
    reason: &str,
    host: &str,
    port: u16,
    known_certs: &BTreeMap<String, String>,
    accept_untrusted: bool,
    event_tx: &mpsc::UnboundedSender<RdpEvent>,
    cancel: &CancellationToken,
    cert_rejected: &AtomicBool,
) -> bool {
    let fp = fingerprint_der_sha256(der);
    let endpoint_key = remox_core::normalize_endpoint_key(host, port);
    let prev = known_certs.get(&endpoint_key).cloned();
    if prev.as_deref() == Some(fp.as_str()) {
        let _ = event_tx.send(RdpEvent::CertInfo(format!(
            "RDP TLS verified (pinned): {fp}"
        )));
        return true;
    }
    // Pin mismatch tidak pernah boleh dilewati oleh accept_untrusted.
    if prev.is_none() && accept_untrusted {
        let _ = event_tx.send(RdpEvent::CertInfo(format!(
            "RDP certificate {endpoint}: {reason} ({fp})"
        )));
        return true;
    }

    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if event_tx
        .send(RdpEvent::CertPrompt {
            prompt: RdpCertPrompt {
                endpoint_key: endpoint_key.clone(),
                host: host.to_string(),
                port,
                fingerprint: fp.clone(),
                reason: reason.to_string(),
                prev_fingerprint: prev,
            },
            responder: tx,
        })
        .is_err()
    {
        cert_rejected.store(true, Ordering::Relaxed);
        return false;
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        if cancel.is_cancelled() {
            return false;
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(RdpCertDecision::AcceptAndPin) => {
                let _ = event_tx.send(RdpEvent::CertPinned {
                    endpoint_key: endpoint_key.clone(),
                    fingerprint: fp.clone(),
                });
                let _ = event_tx.send(RdpEvent::CertInfo(format!(
                    "Pinned RDP certificate ({endpoint_key}): {fp}"
                )));
                return true;
            }
            Ok(RdpCertDecision::AcceptOnce) => {
                let _ = event_tx.send(RdpEvent::CertInfo(format!(
                    "Trusted once ({endpoint_key}): {fp}"
                )));
                return true;
            }
            Ok(RdpCertDecision::Reject) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                cert_rejected.store(true, Ordering::Relaxed);
                return false;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if std::time::Instant::now() >= deadline {
                    cert_rejected.store(true, Ordering::Relaxed);
                    return false;
                }
            }
        }
    }
}

/// Menentukan apakah kegagalan handshake `rustls` setelah negosiasi X.224
/// layak dicoba ulang dengan Windows Schannel (tidak pernah melewati penolakan sertifikat).
#[cfg_attr(not(windows), allow(dead_code))]
fn should_retry_rdp_with_schannel(cert_rejected: bool, err: &std::io::Error) -> bool {
    !cert_rejected
        && !matches!(
            err.kind(),
            std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::AddrNotAvailable
        )
}

fn resolve_rdpdr_computer_name() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_default();
    let sanitized: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(15)
        .collect();
    if sanitized.is_empty() {
        "REMOX".to_string()
    } else {
        sanitized
    }
}

fn build_rdpdr_channel(shared_drive_paths: &[String]) -> Option<Rdpdr> {
    let computer_name = resolve_rdpdr_computer_name();
    #[cfg(windows)]
    {
        use ironrdp_rdpdr_native::{RedirectedDrive, WindowsRdpdrBackendFactory};
        let mut drives: Vec<RedirectedDrive> = Vec::new();
        let mut next_id = 1u32;
        for raw in shared_drive_paths {
            let p = PathBuf::from(raw.trim());
            if !p.is_dir() {
                continue;
            }
            let label = p
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .unwrap_or("Share")
                .to_string();
            if let Ok(d) = RedirectedDrive::new(next_id, label, p, false) {
                drives.push(d);
                next_id += 1;
            }
        }
        if drives.is_empty() {
            let profile = std::env::var_os("USERPROFILE").map(PathBuf::from)?;
            let downloads = profile.join("Downloads");
            let fallback = if downloads.is_dir() {
                downloads
            } else {
                let share_dir = profile.join("RemoxShare");
                std::fs::create_dir_all(&share_dir).ok()?;
                let _ = remox_platform::harden_private_dir(&share_dir);
                share_dir
            };
            let label = fallback
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("RemoxShare")
                .to_string();
            drives.push(RedirectedDrive::new(1, label, fallback, false).ok()?);
        }
        let factory = WindowsRdpdrBackendFactory::from_drives(drives).ok()?;
        let initial = factory.initial_drives();
        let backend = factory.build();
        Some(Rdpdr::new(Box::new(backend), computer_name).with_drives(Some(initial)))
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use ironrdp_rdpdr_native::backend::NixRdpdrBackend;
        let selected = shared_drive_paths
            .iter()
            .map(|s| PathBuf::from(s.trim()))
            .find(|p| p.is_dir());
        let (share_path, label) = if let Some(p) = selected {
            let lbl = p
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .unwrap_or("Share")
                .to_string();
            (p, lbl)
        } else {
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)?;
            let downloads = home.join("Downloads");
            if downloads.is_dir() {
                (downloads, "Downloads".to_string())
            } else {
                let share_dir = home.join("RemoxShare");
                std::fs::create_dir_all(&share_dir).ok()?;
                let _ = remox_platform::harden_private_dir(&share_dir);
                (share_dir, "RemoxShare".to_string())
            }
        };
        let backend = NixRdpdrBackend::new(share_path.to_string_lossy().into_owned());
        Some(
            Rdpdr::new(Box::new(backend), computer_name)
                .with_drives(Some(vec![(1, label)])),
        )
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (computer_name, shared_drive_paths);
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn open_rdp_tcp_and_x224(
    config: &RdpConnectConfig,
    cancel: &CancellationToken,
    dc_ready_tx: mpsc::UnboundedSender<()>,
    local_clip_kind: Arc<StdMutex<LocalClipKind>>,
    local_clip_text: Arc<StdMutex<String>>,
    local_clip_files: Arc<StdMutex<Vec<LocalClipFile>>>,
    locked_local_clip_files: Arc<StdMutex<HashMap<u32, Vec<LocalClipFile>>>>,
    pending_remote_clip_fmt: Arc<StdMutex<Option<ClipboardFormatId>>>,
    clip_tx: mpsc::UnboundedSender<ClipAction>,
    event_tx: &mpsc::UnboundedSender<RdpEvent>,
    temp_dir: &Path,
) -> Result<
    Option<(
        TokioFramed<TcpStream>,
        ClientConnector,
        ironrdp_tokio::ShouldUpgrade,
    )>,
    String,
> {
    let host_unbracketed = config
        .host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(config.host.trim());
    let tcp = tokio::select! {
        _ = cancel.cancelled() => return Ok(None),
        res = tokio::time::timeout(
            Duration::from_secs(15),
            TcpStream::connect((host_unbracketed, config.port)),
        ) => match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(format!("RDP TCP connection failed: {e}")),
            Err(_) => return Err(format!("RDP TCP connection timed out for {}:{}", config.host, config.port)),
        }
    };
    let _ = tcp.set_nodelay(true);
    let _ = remox_core::enable_tcp_keepalive(&tcp);
    let client_addr: SocketAddr = tcp
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    let mut framed = TokioFramed::new(tcp);

    let mut connector = ClientConnector::new(build_connector_config(config), client_addr);
    connector.attach_static_channel(DrdynvcClient::new().with_dynamic_channel(
        DisplayControlClient::new(move |_caps| {
            let _ = dc_ready_tx.send(());
            Ok(Vec::new())
        }),
    ));
    if config.enable_clipboard {
        connector.attach_static_channel(CliprdrClient::new(Box::new(RemoxCliprdrBackend {
            local_kind: local_clip_kind,
            local_text: local_clip_text,
            local_files: local_clip_files,
            locked_local_files: locked_local_clip_files,
            pending_remote_fmt: pending_remote_clip_fmt,
            clip_tx,
            event_tx: event_tx.clone(),
            temp_dir: temp_dir.to_string_lossy().into_owned(),
        })));
    }
    if config.enable_drives {
        if let Some(rdpdr) = build_rdpdr_channel(&config.shared_drive_paths) {
            // [MS-RDPEFS] Appendix A<1>: server mewajibkan channel `rdpsnd` ikut diiklankan agar `rdpdr` aktif.
            connector.attach_static_channel(Rdpsnd::new(Box::new(NoopRdpsndBackend)));
            connector.attach_static_channel(rdpdr);
        }
    }

    let should_upgrade = tokio::select! {
        _ = cancel.cancelled() => return Ok(None),
        res = connect_begin(&mut framed, &mut connector) => {
            res.map_err(|e| format!("RDP X.224 negotiation failed: {}", format_error_chain(&e)))?
        }
    };

    Ok(Some((framed, connector, should_upgrade)))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
async fn upgrade_rdp_with_schannel(
    tcp_stream: TcpStream,
    config: &RdpConnectConfig,
    event_tx: &mpsc::UnboundedSender<RdpEvent>,
    cancel: &CancellationToken,
    cert_rejected: &Arc<AtomicBool>,
) -> Result<Option<(tokio_native_tls::TlsStream<TcpStream>, x509_cert::Certificate)>, String> {
    let mut builder = tokio_native_tls::native_tls::TlsConnector::builder();
    // Ikuti kebijakan TLS bawaan Windows OS agar server RDP legacy tetap kompatibel,
    // sementara validasi trust sertifikat tetap melalui TOFU/pinning Remox.
    builder.danger_accept_invalid_certs(true);
    builder.danger_accept_invalid_hostnames(true);
    let use_sni = config.host.trim().parse::<std::net::IpAddr>().is_err();
    builder.use_sni(use_sni);
    let connector = builder
        .build()
        .map(tokio_native_tls::TlsConnector::from)
        .map_err(|e| format!("failed to initialize Windows Schannel connector: {e}"))?;

    let mut native_stream = tokio::select! {
        _ = cancel.cancelled() => return Ok(None),
        res = tokio::time::timeout(Duration::from_secs(30), connector.connect(&config.host, tcp_stream)) => match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("Windows Schannel TLS handshake timed out".to_string()),
        }
    };
    tokio::select! {
        _ = cancel.cancelled() => return Ok(None),
        res = native_stream.flush() => {
            res.map_err(|e| e.to_string())?;
        }
    }

    let cert_der = native_stream
        .get_ref()
        .peer_certificate()
        .map_err(|e| format!("failed to query Schannel peer certificate: {e}"))?
        .ok_or_else(|| "RDP server did not present a TLS certificate".to_string())?
        .to_der()
        .map_err(|e| format!("failed to encode Schannel peer certificate: {e}"))?;

    let tls_cert = x509_cert::Certificate::from_der(&cert_der)
        .map_err(|e| format!("failed to parse RDP server X.509 certificate: {e}"))?;

    // Verifikasi TOFU/pinning atau konfirmasi pengguna wajib selesai sebelum connect_finalize (CredSSP).
    let cert_der_eval = cert_der;
    let host_eval = config.host.clone();
    let port_eval = config.port;
    let known_certs_eval = config.rdp_known_certs.clone();
    let accept_untrusted = config.accept_untrusted_cert;
    let event_tx_eval = event_tx.clone();
    let cancel_eval = cancel.clone();
    let cert_rejected_eval = Arc::clone(cert_rejected);

    let trusted = tokio::task::spawn_blocking(move || {
        let endpoint = format!("{host_eval}:{port_eval}");
        evaluate_rdp_cert_trust(
            &cert_der_eval,
            &endpoint,
            "Legacy TLS compatibility mode (Windows Schannel); verify server certificate fingerprint.",
            &host_eval,
            port_eval,
            &known_certs_eval,
            accept_untrusted,
            &event_tx_eval,
            &cancel_eval,
            &cert_rejected_eval,
        )
    })
    .await
    .map_err(|e| format!("RDP certificate verification task failed: {e}"))?;

    if !trusted {
        drop(native_stream);
        if cancel.is_cancelled() {
            return Ok(None);
        }
        if cert_rejected.load(Ordering::Relaxed) {
            let msg = "RDP certificate was not trusted by user.".to_string();
            let _ = event_tx.send(RdpEvent::AuthFailed(msg.clone()));
            return Err(msg);
        }
        return Err("RDP certificate verification failed.".to_string());
    }

    Ok(Some((native_stream, tls_cert)))
}

async fn run_rdp_session(
    mut config: RdpConnectConfig,
    framebuffer: LatestFrameBuffer,
    mut cmd_rx: mpsc::UnboundedReceiver<RdpCommand>,
    event_tx: &mpsc::UnboundedSender<RdpEvent>,
    cancel: CancellationToken,
) -> Result<(), String> {
    let mut dot_user_unresolved = false;
    if is_rdp_dot_username(&config.username) {
        let bare_user = config.username.trim()[2..].to_string();
        let host_lower = config.host.trim().to_ascii_lowercase();
        let saved_name = config.rdp_server_names.get(&host_lower).cloned();
        let live_res = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = resolve_rdp_server_name_live(&config.host, Duration::from_millis(1500)) => res,
        };
        if let Some(live_name) = live_res {
            config
                .rdp_server_names
                .insert(host_lower.clone(), live_name.clone());
            let _ = event_tx.send(RdpEvent::ResolvedServerName {
                host: host_lower,
                netbios_name: live_name.clone(),
            });
            let _ = event_tx.send(RdpEvent::Notice {
                kind: "info".to_string(),
                message: format!("Signing in as {live_name}\\{bare_user} (server name resolved)."),
            });
        } else if let Some(saved) = saved_name {
            let _ = event_tx.send(RdpEvent::Notice {
                kind: "info".to_string(),
                message: format!("Signing in as {saved}\\{bare_user} (using saved server name)."),
            });
        } else {
            dot_user_unresolved = true;
            let _ = event_tx.send(RdpEvent::Notice {
                kind: "info".to_string(),
                message: format!(
                    "Could not resolve computer name for {} via DNS/NetBIOS; trying local sign-in.",
                    config.host
                ),
            });
        }
    }

    let session_clip_dir = SessionClipTempDir::new();
    let local_clip_read_sem = Arc::new(tokio::sync::Semaphore::new(4));
    let local_clip_kind = Arc::new(StdMutex::new(LocalClipKind::None));
    let local_clip_text = Arc::new(StdMutex::new(String::new()));
    let local_clip_files = Arc::new(StdMutex::new(Vec::<LocalClipFile>::new()));
    let locked_local_clip_files = Arc::new(StdMutex::new(HashMap::<u32, Vec<LocalClipFile>>::new()));
    let pending_remote_clip_fmt = Arc::new(StdMutex::new(None));
    let (clip_tx, mut clip_rx) = mpsc::unbounded_channel();

    let (dc_ready_tx, mut dc_ready_rx) = mpsc::unbounded_channel::<()>();
    let Some((framed, connector, should_upgrade)) = open_rdp_tcp_and_x224(
        &config,
        &cancel,
        dc_ready_tx.clone(),
        Arc::clone(&local_clip_kind),
        Arc::clone(&local_clip_text),
        Arc::clone(&local_clip_files),
        Arc::clone(&locked_local_clip_files),
        Arc::clone(&pending_remote_clip_fmt),
        clip_tx.clone(),
        event_tx,
        session_clip_dir.path(),
    )
    .await?
    else {
        return Ok(());
    };

    let (tcp_stream, leftover) = framed.into_inner();
    let cert_rejected = Arc::new(AtomicBool::new(false));
    let event_tx_cert = event_tx.clone();
    let accept_untrusted = config.accept_untrusted_cert;
    let host_clone = config.host.clone();
    let port_num = config.port;
    let known_certs = config.rdp_known_certs.clone();
    let cancel_cert = cancel.clone();
    let cert_rejected_cb = Arc::clone(&cert_rejected);

    let rustls_attempt = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        res = async {
            let cb: CertificateValidationCallback = Arc::new(move |der, endpoint, reason| {
                let run = || {
                    evaluate_rdp_cert_trust(
                        der,
                        endpoint,
                        &reason.to_string(),
                        &host_clone,
                        port_num,
                        &known_certs,
                        accept_untrusted,
                        &event_tx_cert,
                        &cancel_cert,
                        &cert_rejected_cb,
                    )
                };
                if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::task::block_in_place(run)
                } else {
                    run()
                }
            });
            ironrdp_tls::upgrade_with_certificate_validation_callback(
                tcp_stream,
                &config.host,
                cb,
            )
            .await
        } => res,
    };

    let (tls_stream, tls_cert, leftover, mut connector, should_upgrade) = match rustls_attempt {
        Ok((stream, cert)) => (
            RdpTlsStream::Rustls(stream),
            cert,
            leftover,
            connector,
            should_upgrade,
        ),
        Err(rustls_err) => {
            if cert_rejected.load(Ordering::Relaxed) {
                let msg = "RDP certificate was not trusted by user.".to_string();
                let _ = event_tx.send(RdpEvent::AuthFailed(msg.clone()));
                return Err(msg);
            }
            if cancel.is_cancelled() {
                return Ok(());
            }

            #[cfg(windows)]
            {
                if should_retry_rdp_with_schannel(false, &rustls_err) {
                    let _ = event_tx.send(RdpEvent::Notice {
                        kind: "info".to_string(),
                        message: "Modern TLS handshake rejected by server; retrying with Windows Schannel compatibility...".to_string(),
                    });
                    let Some((fb_framed, fb_connector, fb_should_upgrade)) = open_rdp_tcp_and_x224(
                        &config,
                        &cancel,
                        dc_ready_tx.clone(),
                        Arc::clone(&local_clip_kind),
                        Arc::clone(&local_clip_text),
                        Arc::clone(&local_clip_files),
                        Arc::clone(&locked_local_clip_files),
                        Arc::clone(&pending_remote_clip_fmt),
                        clip_tx.clone(),
                        event_tx,
                        session_clip_dir.path(),
                    )
                    .await?
                    else {
                        return Ok(());
                    };
                    let (fb_tcp, fb_leftover) = fb_framed.into_inner();
                    match upgrade_rdp_with_schannel(
                        fb_tcp,
                        &config,
                        event_tx,
                        &cancel,
                        &cert_rejected,
                    )
                    .await
                    {
                        Ok(Some((native_stream, cert))) => (
                            RdpTlsStream::NativeTls(native_stream),
                            cert,
                            fb_leftover,
                            fb_connector,
                            fb_should_upgrade,
                        ),
                        Ok(None) => return Ok(()),
                        Err(schannel_err) => {
                            if cert_rejected.load(Ordering::Relaxed) {
                                return Err(schannel_err);
                            }
                            return Err(format!(
                                "RDP TLS upgrade failed (rustls: {rustls_err}; Windows Schannel fallback: {schannel_err})"
                            ));
                        }
                    }
                } else {
                    return Err(format!("RDP TLS upgrade failed: {rustls_err}"));
                }
            }

            #[cfg(not(windows))]
            {
                return Err(format!("RDP TLS upgrade failed: {rustls_err}"));
            }
        }
    };
    let server_pub_key = extract_tls_server_public_key(&tls_cert)
        .ok_or_else(|| "failed to extract RDP server certificate public key".to_string())?
        .to_vec();
    let mut tls_framed = TokioFramed::new_with_leftover(tls_stream, leftover);

    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let mut network_client = StubNetworkClient;
    let outcome = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        res = tokio::time::timeout(
            Duration::from_secs(30),
            connect_finalize(
                upgraded,
                connector,
                &mut tls_framed,
                &mut network_client,
                ServerName::new(&config.host),
                server_pub_key,
                None,
            ),
        ) => {
            let inner = match res {
                Ok(r) => r,
                Err(_) => return Err("RDP CredSSP/activation timed out after 30s.".to_string()),
            };
            match inner {
                Ok(out) => out,
                Err(e) => {
                    let mut msg = format!("RDP CredSSP/activation failed: {}", format_error_chain(&e));
                    if is_credssp_auth_error(&msg) {
                        if dot_user_unresolved {
                            msg.push_str(" Server computer name was not resolved for .\\user; try SERVER\\user instead.");
                        }
                        let _ = event_tx.send(RdpEvent::AuthFailed(msg.clone()));
                    }
                    return Err(msg);
                }
            }
        }
    };

    let conn_res = outcome
        .into_connected()
        .map_err(|e| format!("RDP redirection not yet supported: {}", format_error_chain(&e)))?;

    if conn_res.desktop_size.width == 0
        || conn_res.desktop_size.height == 0
        || conn_res.desktop_size.width > MAX_RDP_DESKTOP_DIM
        || conn_res.desktop_size.height > MAX_RDP_DESKTOP_DIM
    {
        return Err(format!(
            "RDP server negotiated invalid desktop size {}x{}.",
            conn_res.desktop_size.width, conn_res.desktop_size.height
        ));
    }
    let activation_factory = conn_res.activation_factory;
    let mut image = DecodedImage::new(
        PixelFormat::RgbA32,
        conn_res.desktop_size.width,
        conn_res.desktop_size.height,
    );
    let mut active_stage = ActiveStageBuilder {
        static_channels: conn_res.static_channels,
        user_channel_id: conn_res.user_channel_id,
        io_channel_id: conn_res.io_channel_id,
        message_channel_id: conn_res.message_channel_id,
        share_id: conn_res.share_id,
        compression_type: conn_res.compression_type,
        enable_server_pointer: conn_res.enable_server_pointer,
        pointer_software_rendering: conn_res.pointer_software_rendering,
    }
    .build();

    let (mut reader, mut writer) = split_tokio_framed(tls_framed);
    let mut input_db = InputDatabase::new();
    let _ = event_tx.send(RdpEvent::CertInfo(format!(
        "RDP aktif {}x{} (input_flags={:?})",
        conn_res.desktop_size.width, conn_res.desktop_size.height, conn_res.input_flags
    )));
    let _ = event_tx.send(RdpEvent::StateChanged(RdpState::Connected));

    // Sinkronkan status kunci awal agar server menerima FastPath SyncEvent segera sesudah aktivasi.
    let _ = dispatch_fastpath_events(
        &mut active_stage,
        &mut image,
        &mut writer,
        &framebuffer,
        event_tx,
        &[FastPathInputEvent::SyncEvent(SynchronizeFlags::empty())],
    )
    .await;

    let mut clip_timeout_tick = tokio::time::interval(Duration::from_secs(5));
    clip_timeout_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut rdpdr_poll_tick = tokio::time::interval(Duration::from_millis(25));
    rdpdr_poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut clip_retry_at: Option<tokio::time::Instant> = None;
    let mut clip_copy_retries: u8 = 0;
    let mut batch_seq: u64 = 0;
    let mut next_stream_id: u32 = 1;
    let mut pending_large_remote_files: Option<(Vec<FileDescriptor>, Option<u32>)> = None;
    let mut active_dl: Option<RemoteFileDownload> = None;
    let mut last_completed_batch: Option<PathBuf> = None;
    let mut pending_resize: Option<(u16, u16, u32)> = None;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                if let Some(dl) = active_dl.take() {
                    dl.abort();
                }
                drop(last_completed_batch);
                drop(session_clip_dir);
                tokio::spawn(async move {
                    if let Ok(frames) = active_stage.graceful_shutdown() {
                        for out in frames {
                            if let ActiveStageOutput::ResponseFrame(bytes) = out {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(200),
                                    writer.write_all(&bytes),
                                )
                                .await;
                            }
                        }
                    }
                });
                return Ok(());
            }
            _ = clip_timeout_tick.tick(), if config.enable_clipboard => {
                if let Some(msgs) = active_stage
                    .get_svc_processor_mut::<CliprdrClient>()
                    .and_then(|clip| clip.drive_timeouts().ok())
                {
                    flush_svc_messages(&mut active_stage, &mut writer, msgs, "CLIPRDR").await?;
                }
            }
            _ = rdpdr_poll_tick.tick(), if config.enable_drives => {
                if let Some(msgs) = active_stage
                    .get_svc_processor_mut::<Rdpdr>()
                    .and_then(|rdpdr| rdpdr.poll_deferred_messages().ok())
                {
                    if !msgs.is_empty() {
                        flush_svc_messages(
                            &mut active_stage,
                            &mut writer,
                            ironrdp_svc::SvcProcessorMessages::<Rdpdr>::new(msgs),
                            "RDPDR",
                        )
                        .await?;
                    }
                }
            }
            _ = async {
                if let Some(dl) = clip_retry_at {
                    tokio::time::sleep_until(dl).await;
                }
            }, if config.enable_clipboard && clip_retry_at.is_some() => {
                clip_retry_at = None;
                let _ = clip_tx.send(ClipAction::RetryCopy);
            }
            Some(()) = dc_ready_rx.recv() => {
                if let Some((w, h, s)) = pending_resize.take() {
                    if (w, h) != (image.width(), image.height())
                        && active_stage.display_control_ready() == Some(true)
                    {
                        send_display_control_resize(&mut active_stage, &mut writer, w, h, s).await?;
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                match cmd_opt {
                    Some(RdpCommand::KeyScancode { code, extended, pressed }) => {
                        let sc = Scancode::from_u8(extended, code as u8);
                        let op = if pressed {
                            Operation::KeyPressed(sc)
                        } else {
                            Operation::KeyReleased(sc)
                        };
                        let events = input_db.apply([op]);
                        dispatch_fastpath_events(
                            &mut active_stage,
                            &mut image,
                            &mut writer,
                            &framebuffer,
                            event_tx,
                            &events,
                        )
                        .await?;
                    }
                    Some(RdpCommand::ReleaseAllKeys) => {
                        let events = input_db.release_all();
                        if !events.is_empty() {
                            dispatch_fastpath_events(
                                &mut active_stage,
                                &mut image,
                                &mut writer,
                                &framebuffer,
                                event_tx,
                                &events,
                            )
                            .await?;
                        }
                    }
                    Some(RdpCommand::SyncLocks) => {
                        dispatch_fastpath_events(
                            &mut active_stage,
                            &mut image,
                            &mut writer,
                            &framebuffer,
                            event_tx,
                            &[FastPathInputEvent::SyncEvent(SynchronizeFlags::empty())],
                        )
                        .await?;
                    }
                    Some(RdpCommand::MouseMove { x, y }) => {
                        let events = input_db.apply([Operation::MouseMove(MousePosition { x, y })]);
                        dispatch_fastpath_events(
                            &mut active_stage,
                            &mut image,
                            &mut writer,
                            &framebuffer,
                            event_tx,
                            &events,
                        )
                        .await?;
                    }
                    Some(RdpCommand::MouseButton { button, pressed }) => {
                        let btn = match button {
                            1 => MouseButton::Right,
                            2 => MouseButton::Middle,
                            _ => MouseButton::Left,
                        };
                        let op = if pressed {
                            Operation::MouseButtonPressed(btn)
                        } else {
                            Operation::MouseButtonReleased(btn)
                        };
                        let events = input_db.apply([op]);
                        dispatch_fastpath_events(
                            &mut active_stage,
                            &mut image,
                            &mut writer,
                            &framebuffer,
                            event_tx,
                            &events,
                        )
                        .await?;
                    }
                    Some(RdpCommand::MouseWheel { vertical, delta }) => {
                        let events = input_db.apply([Operation::WheelRotations(WheelRotations {
                            is_vertical: vertical,
                            rotation_units: delta,
                        })]);
                        dispatch_fastpath_events(
                            &mut active_stage,
                            &mut image,
                            &mut writer,
                            &framebuffer,
                            event_tx,
                            &events,
                        )
                        .await?;
                    }
                    Some(RdpCommand::SendCtrlAltDel) => {
                        let events = input_db.apply(key_chord_operations(RdpKeyChord::CtrlAltDel));
                        dispatch_fastpath_events(
                            &mut active_stage,
                            &mut image,
                            &mut writer,
                            &framebuffer,
                            event_tx,
                            &events,
                        )
                        .await?;
                    }
                    Some(RdpCommand::SendKeyChord(chord)) => {
                        let events = input_db.apply(key_chord_operations(chord));
                        dispatch_fastpath_events(
                            &mut active_stage,
                            &mut image,
                            &mut writer,
                            &framebuffer,
                            event_tx,
                            &events,
                        )
                        .await?;
                    }
                    Some(RdpCommand::Resize { width, height, scale_percent }) => {
                        if active_stage.display_control_ready() == Some(true) {
                            send_display_control_resize(
                                &mut active_stage,
                                &mut writer,
                                width,
                                height,
                                scale_percent,
                            )
                            .await?;
                        } else {
                            pending_resize = Some((width, height, scale_percent));
                        }
                    }
                    Some(RdpCommand::ClipboardText(txt)) => {
                        if config.enable_clipboard {
                            let has_text = !txt.is_empty();
                            if let Ok(mut guard) = local_clip_text.lock() {
                                *guard = txt;
                            }
                            if let Ok(mut guard) = local_clip_files.lock() {
                                guard.clear();
                            }
                            if let Ok(mut guard) = local_clip_kind.lock() {
                                *guard = LocalClipKind::Text;
                            }
                            clip_retry_at = None;
                            clip_copy_retries = 0;
                            // Kirim FormatList langsung agar tidak tertinggal di belakang input Ctrl+V/klik kanan berikutnya.
                            if has_text {
                                if let Some(msgs) = active_stage
                                    .get_svc_processor_mut::<CliprdrClient>()
                                    .filter(|clip| clip.is_ready())
                                    .and_then(|clip| {
                                        clip.initiate_copy(&[
                                            ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                                            ClipboardFormat::new(ClipboardFormatId::CF_TEXT),
                                        ])
                                        .ok()
                                    })
                                {
                                    flush_svc_messages(&mut active_stage, &mut writer, msgs, "CLIPRDR").await?;
                                }
                            }
                        }
                    }
                    Some(RdpCommand::ClipboardFiles(paths)) => {
                        if config.enable_clipboard && !paths.is_empty() {
                            clip_retry_at = None;
                            clip_copy_retries = 0;
                            let local_files_bg = Arc::clone(&local_clip_files);
                            let local_text_bg = Arc::clone(&local_clip_text);
                            let local_kind_bg = Arc::clone(&local_clip_kind);
                            let clip_tx_bg = clip_tx.clone();
                            let event_tx_bg = event_tx.clone();
                            tokio::task::spawn_blocking(move || {
                                let entries = build_local_file_entries(&paths);
                                if entries.is_empty() {
                                    let _ = event_tx_bg.send(RdpEvent::ClipboardTransferStatus {
                                        kind: "info".to_string(),
                                        message: "No eligible files found in local clipboard for RDP transfer.".to_string(),
                                    });
                                    return;
                                }
                                if let Ok(mut g) = local_files_bg.lock() {
                                    *g = entries;
                                }
                                if let Ok(mut g) = local_text_bg.lock() {
                                    g.clear();
                                }
                                if let Ok(mut g) = local_kind_bg.lock() {
                                    *g = LocalClipKind::Files;
                                }
                                let _ = clip_tx_bg.send(ClipAction::InitiateFileCopy);
                            });
                        }
                    }
                    Some(RdpCommand::PullRemoteClipboardFiles) => {
                        if config.enable_clipboard {
                            if let Some((files, clip_data_id)) = pending_large_remote_files.take() {
                                let _ = clip_tx.send(ClipAction::StartRemoteFileDownload {
                                    files,
                                    clip_data_id,
                                    force: true,
                                });
                            } else {
                                let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                                    kind: "info".to_string(),
                                    message: "No pending large RDP clipboard files to download.".to_string(),
                                });
                            }
                        }
                    }
                    Some(RdpCommand::Disconnect) | None => {
                        if let Some(dl) = active_dl.take() {
                            dl.abort();
                        }
                        drop(last_completed_batch);
                        drop(session_clip_dir);
                        if let Ok(outputs) = active_stage.graceful_shutdown() {
                            let _ = write_stage_outputs(&mut writer, &image, &framebuffer, outputs).await;
                        }
                        return Ok(());
                    }
                }
            }
            Some(action) = clip_rx.recv(), if config.enable_clipboard => {
                let svc_msgs = match action {
                    ClipAction::InitFormatList => {
                        let is_text = local_clip_kind
                            .lock()
                            .map(|g| *g == LocalClipKind::Text)
                            .unwrap_or(false);
                        let has_text = is_text
                            && local_clip_text
                                .lock()
                                .map(|g| !g.is_empty())
                                .unwrap_or(false);
                        let formats: &[ClipboardFormat] = if has_text {
                            &[
                                ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                                ClipboardFormat::new(ClipboardFormatId::CF_TEXT),
                            ]
                        } else {
                            &[]
                        };
                        active_stage
                            .get_svc_processor_mut::<CliprdrClient>()
                            .and_then(|clip| clip.initiate_copy(formats).ok())
                    }
                    ClipAction::InitiateTextCopy => {
                        let has_text = local_clip_text
                            .lock()
                            .map(|g| !g.is_empty())
                            .unwrap_or(false);
                        if !has_text {
                            None
                        } else {
                            active_stage
                                .get_svc_processor_mut::<CliprdrClient>()
                                .filter(|clip| clip.is_ready())
                                .and_then(|clip| {
                                    clip.initiate_copy(&[
                                        ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                                        ClipboardFormat::new(ClipboardFormatId::CF_TEXT),
                                    ])
                                    .ok()
                                })
                        }
                    }
                    ClipAction::InitiateFileCopy => {
                        let descriptors: Vec<FileDescriptor> = local_clip_files
                            .lock()
                            .map(|g| g.iter().map(|e| e.descriptor.clone()).collect())
                            .unwrap_or_default();
                        if descriptors.is_empty() {
                            None
                        } else {
                            active_stage
                                .get_svc_processor_mut::<CliprdrClient>()
                                .filter(|clip| clip.is_ready())
                                .and_then(|clip| clip.initiate_file_copy(descriptors).ok())
                        }
                    }
                    ClipAction::RetryCopy => {
                        let kind = local_clip_kind
                            .lock()
                            .map(|g| *g)
                            .unwrap_or(LocalClipKind::None);
                        match kind {
                            LocalClipKind::Text => {
                                let has_text = local_clip_text
                                    .lock()
                                    .map(|g| !g.is_empty())
                                    .unwrap_or(false);
                                if !has_text {
                                    None
                                } else {
                                    active_stage
                                        .get_svc_processor_mut::<CliprdrClient>()
                                        .filter(|clip| clip.is_ready())
                                        .and_then(|clip| {
                                            clip.initiate_copy(&[
                                                ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
                                                ClipboardFormat::new(ClipboardFormatId::CF_TEXT),
                                            ])
                                            .ok()
                                        })
                                }
                            }
                            LocalClipKind::Files => {
                                let descriptors: Vec<FileDescriptor> = local_clip_files
                                    .lock()
                                    .map(|g| g.iter().map(|e| e.descriptor.clone()).collect())
                                    .unwrap_or_default();
                                if descriptors.is_empty() {
                                    None
                                } else {
                                    active_stage
                                        .get_svc_processor_mut::<CliprdrClient>()
                                        .filter(|clip| clip.is_ready())
                                        .and_then(|clip| clip.initiate_file_copy(descriptors).ok())
                                }
                            }
                            LocalClipKind::None => None,
                        }
                    }
                    ClipAction::FormatListAck(ok) => {
                        if ok {
                            clip_copy_retries = 0;
                            clip_retry_at = None;
                        } else if clip_copy_retries < 2 {
                            let kind = local_clip_kind
                                .lock()
                                .map(|g| *g)
                                .unwrap_or(LocalClipKind::None);
                            let retry_delay_ms = match kind {
                                LocalClipKind::Text => {
                                    let has_text = local_clip_text
                                        .lock()
                                        .map(|g| !g.is_empty())
                                        .unwrap_or(false);
                                    if has_text { Some(150u64) } else { None }
                                }
                                LocalClipKind::Files => {
                                    let has_files = local_clip_files
                                        .lock()
                                        .map(|g| !g.is_empty())
                                        .unwrap_or(false);
                                    if has_files { Some(250u64) } else { None }
                                }
                                LocalClipKind::None => None,
                            };
                            if let Some(base_ms) = retry_delay_ms {
                                clip_copy_retries += 1;
                                clip_retry_at = Some(
                                    tokio::time::Instant::now()
                                        + Duration::from_millis(base_ms * u64::from(clip_copy_retries)),
                                );
                            }
                        }
                        None
                    }
                    ClipAction::RequestRemoteText(fmt_id) => {
                        if let Ok(mut guard) = pending_remote_clip_fmt.lock() {
                            *guard = Some(fmt_id);
                        }
                        active_stage
                            .get_svc_processor_mut::<CliprdrClient>()
                            .and_then(|clip| clip.initiate_paste(fmt_id).ok())
                    }
                    ClipAction::RequestRemoteFileList(fmt_id) => {
                        active_stage
                            .get_svc_processor_mut::<CliprdrClient>()
                            .and_then(|clip| clip.initiate_paste(fmt_id).ok())
                    }
                    ClipAction::SubmitLocalFormatData(fmt_id) => {
                        let txt = local_clip_text
                            .lock()
                            .map(|g| g.clone())
                            .unwrap_or_default();
                        let resp = if txt.is_empty() {
                            OwnedFormatDataResponse::new_error()
                        } else {
                            let crlf = normalize_clipboard_crlf(&txt);
                            if fmt_id == ClipboardFormatId::CF_UNICODETEXT {
                                OwnedFormatDataResponse::new_unicode_string(&crlf)
                            } else if fmt_id == ClipboardFormatId::CF_TEXT {
                                OwnedFormatDataResponse::new_string(&crlf)
                            } else {
                                OwnedFormatDataResponse::new_error()
                            }
                        };
                        active_stage
                            .get_svc_processor_mut::<CliprdrClient>()
                            .and_then(|clip| clip.submit_format_data(resp).ok())
                    }
                    ClipAction::ServeLocalFileContents(req) => {
                        let entry_opt = req.data_id.and_then(|clip_id| {
                            locked_local_clip_files.lock().ok().and_then(|locks| {
                                locks.get(&clip_id).and_then(|list| {
                                    usize::try_from(req.index).ok().and_then(|i| list.get(i).cloned())
                                })
                            })
                        }).or_else(|| {
                            local_clip_files.lock().ok().and_then(|list| {
                                usize::try_from(req.index).ok().and_then(|i| list.get(i).cloned())
                            })
                        });
                        if let Some(entry) = entry_opt {
                            let clip_tx_bg = clip_tx.clone();
                            let sem = Arc::clone(&local_clip_read_sem);
                            let stream_id = req.stream_id;
                            tokio::spawn(async move {
                                let Ok(_permit) = sem.acquire_owned().await else {
                                    let _ = clip_tx_bg.send(ClipAction::SubmitFileContents(
                                        FileContentsResponse::new_error(stream_id),
                                    ));
                                    return;
                                };
                                let resp = tokio::task::spawn_blocking(move || {
                                    read_local_file_contents_response(&entry, &req)
                                })
                                .await
                                .unwrap_or_else(|_| FileContentsResponse::new_error(stream_id));
                                let _ = clip_tx_bg.send(ClipAction::SubmitFileContents(resp));
                            });
                            None
                        } else {
                            let resp = FileContentsResponse::new_error(req.stream_id);
                            active_stage
                                .get_svc_processor_mut::<CliprdrClient>()
                                .and_then(|clip| clip.submit_file_contents(resp).ok())
                        }
                    }
                    ClipAction::SubmitFileContents(resp) => {
                        active_stage
                            .get_svc_processor_mut::<CliprdrClient>()
                            .and_then(|clip| clip.submit_file_contents(resp).ok())
                    }
                    ClipAction::StartRemoteFileDownload {
                        files,
                        clip_data_id,
                        force,
                    } => {
                        if let Some(old_dl) = active_dl.take() {
                            old_dl.abort();
                        }
                        if let Some(mut dl) = begin_remote_file_download(
                            session_clip_dir.path(),
                            &mut batch_seq,
                            files,
                            clip_data_id,
                            force,
                            &mut pending_large_remote_files,
                            event_tx,
                        ) {
                            match dl.start_next_request(&mut next_stream_id) {
                                Ok(Some(req)) => {
                                    active_dl = Some(dl);
                                    match active_stage
                                        .get_svc_processor_mut::<CliprdrClient>()
                                        .map(|clip| clip.request_file_contents(req))
                                    {
                                        Some(Ok(msgs)) => Some(msgs),
                                        Some(Err(e)) => {
                                            if let Some(failed) = active_dl.take() {
                                                failed.abort();
                                            }
                                            let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                                                kind: "err".to_string(),
                                                message: format!("RDP clipboard file request failed: {e}"),
                                            });
                                            None
                                        }
                                        None => None,
                                    }
                                }
                                Ok(None) => {
                                    finish_remote_file_download(
                                        dl,
                                        &mut last_completed_batch,
                                        event_tx,
                                    );
                                    None
                                }
                                Err(msg) => {
                                    dl.abort();
                                    let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                                        kind: "err".to_string(),
                                        message: msg,
                                    });
                                    None
                                }
                            }
                        } else {
                            None
                        }
                    }
                    ClipAction::RemoteFileContentsResponse {
                        stream_id,
                        is_error,
                        data,
                    } => {
                        if let Some(req) = process_remote_file_contents_response(
                            &mut active_dl,
                            &mut last_completed_batch,
                            &mut next_stream_id,
                            stream_id,
                            is_error,
                            data,
                            event_tx,
                        ) {
                            match active_stage
                                .get_svc_processor_mut::<CliprdrClient>()
                                .map(|clip| clip.request_file_contents(req))
                            {
                                Some(Ok(msgs)) => Some(msgs),
                                Some(Err(e)) => {
                                    if let Some(failed) = active_dl.take() {
                                        failed.abort();
                                    }
                                    let _ = event_tx.send(RdpEvent::ClipboardTransferStatus {
                                        kind: "err".to_string(),
                                        message: format!("RDP clipboard file request failed: {e}"),
                                    });
                                    None
                                }
                                None => None,
                            }
                        } else {
                            None
                        }
                    }
                };
                if let Some(msgs) = svc_msgs {
                    flush_svc_messages(&mut active_stage, &mut writer, msgs, "CLIPRDR").await?;
                }
            }
            pdu_res = reader.read_pdu() => {
                let (action, frame) = pdu_res.map_err(|e| format!("failed to read RDP PDU: {}", format_error_chain(&e)))?;
                let outputs = active_stage
                    .process(&mut image, action, &frame, None)
                    .map_err(|e| format!("failed to process RDP frame: {}", format_error_chain(&e)))?;
                for out in outputs {
                    match out {
                        ActiveStageOutput::ResponseFrame(bytes) => {
                            writer
                                .write_all(&bytes)
                                .await
                                .map_err(|e| format!("failed to write RDP PDU: {e}"))?;
                        }
                        ActiveStageOutput::GraphicsUpdate(_) => {
                            framebuffer.publish_rgba(
                                u32::from(image.width()),
                                u32::from(image.height()),
                                image.data().to_vec(),
                            );
                        }
                        ActiveStageOutput::DeactivateAll => {
                            if let Some(old_dl) = active_dl.take() {
                                old_dl.abort();
                            }
                            let mut activation = activation_factory.create();
                            let mut buf = WriteBuf::new();
                            while !activation.state().is_terminal() {
                                let written = tokio::select! {
                                    _ = cancel.cancelled() => return Ok(()),
                                    res = single_sequence_step_read(&mut reader, &mut activation, &mut buf) => {
                                        res.map_err(|e| format!("RDP reactivation failed: {}", format_error_chain(&e)))?
                                    }
                                };
                                if written.size().is_some() {
                                    let response = buf.filled();
                                    tokio::select! {
                                        _ = cancel.cancelled() => return Ok(()),
                                        res = writer.write_all(response) => {
                                            res.map_err(|e| format!("failed to write RDP reactivation PDU: {e}"))?;
                                        }
                                    }
                                }
                            }
                            match activation.connection_activation_state() {
                                ConnectionActivationState::Finalized {
                                    desktop_size,
                                    share_id,
                                    static_channel_chunk_size,
                                    enable_server_pointer,
                                    pointer_software_rendering,
                                    input_flags: _,
                                    ..
                                } => {
                                    if desktop_size.width == 0
                                        || desktop_size.height == 0
                                        || desktop_size.width > MAX_RDP_DESKTOP_DIM
                                        || desktop_size.height > MAX_RDP_DESKTOP_DIM
                                    {
                                        return Err(format!(
                                            "RDP server reactivated with invalid desktop size {}x{}.",
                                            desktop_size.width, desktop_size.height
                                        ));
                                    }
                                    image = DecodedImage::new(
                                        PixelFormat::RgbA32,
                                        desktop_size.width,
                                        desktop_size.height,
                                    );
                                    if !active_stage.reactivate(
                                        activation.io_channel_id(),
                                        activation.user_channel_id(),
                                        share_id,
                                        enable_server_pointer,
                                        pointer_software_rendering,
                                        static_channel_chunk_size,
                                    ) {
                                        return Err("RDP ActiveStage reactivation failed: invalid static channel chunk size".to_string());
                                    }
                                    input_db = InputDatabase::new();
                                    let _ = dispatch_fastpath_events(
                                        &mut active_stage,
                                        &mut image,
                                        &mut writer,
                                        &framebuffer,
                                        event_tx,
                                        &[FastPathInputEvent::SyncEvent(SynchronizeFlags::empty())],
                                    )
                                    .await;
                                    break;
                                }
                                ConnectionActivationState::Redirected { .. } => {
                                    return Err("RDP redirection during reactivation is not yet supported".to_string());
                                }
                                _ => {
                                    return Err("unexpected RDP reactivation state".to_string());
                                }
                            }
                        }
                        ActiveStageOutput::Terminate(_) => return Ok(()),
                        _ => {}
                    }
                }
            }
        }
    }
}

async fn send_display_control_resize<S>(
    active_stage: &mut ironrdp_session::ActiveStage,
    writer: &mut ironrdp_tokio::TokioFramed<tokio::io::WriteHalf<S>>,
    width: u16,
    height: u16,
    scale_percent: u32,
) -> Result<(), String>
where
    S: Send + Sync + Unpin + tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    let w = (u32::from(width).clamp(200, 8192) & !1).max(200);
    let h = u32::from(height).clamp(200, 8192);
    let s = scale_percent.clamp(100, 500);
    let encoded = active_stage
        .get_dvc::<DisplayControlClient>()
        .and_then(|dvc| {
            dvc.processor()
                .encode_single_primary_monitor(dvc.channel_id(), w, h, Some(s), None)
                .ok()
        });
    if let Some(svc_msgs) = encoded {
        if let Ok(frame) = active_stage.encode_dvc_messages(svc_msgs) {
            writer
                .write_all(&frame)
                .await
                .map_err(|e| format!("failed to send DisplayControl resize: {e}"))?;
        }
    }
    Ok(())
}

async fn flush_svc_messages<S, P>(
    active_stage: &mut ironrdp_session::ActiveStage,
    writer: &mut ironrdp_tokio::TokioFramed<tokio::io::WriteHalf<S>>,
    msgs: ironrdp_svc::SvcProcessorMessages<P>,
    label: &str,
) -> Result<(), String>
where
    S: Send + Sync + Unpin + tokio::io::AsyncRead + tokio::io::AsyncWrite,
    P: ironrdp_svc::SvcProcessor + 'static,
{
    if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
        writer
            .write_all(&frame)
            .await
            .map_err(|e| format!("failed to write {label} PDU: {e}"))?;
    }
    Ok(())
}

fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(src) = cur {
        parts.push(src.to_string());
        cur = src.source();
    }
    parts.join(": ")
}

async fn dispatch_fastpath_events<S>(
    active_stage: &mut ironrdp_session::ActiveStage,
    image: &mut DecodedImage,
    writer: &mut ironrdp_tokio::TokioFramed<tokio::io::WriteHalf<S>>,
    framebuffer: &LatestFrameBuffer,
    event_tx: &mpsc::UnboundedSender<RdpEvent>,
    events: &[FastPathInputEvent],
) -> Result<(), String>
where
    S: Send + Sync + Unpin + tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    if events.is_empty() {
        return Ok(());
    }
    match active_stage.process_fastpath_input(image, events) {
        Ok(outputs) => write_stage_outputs(writer, image, framebuffer, outputs).await,
        Err(e) => {
            let _ = event_tx.send(RdpEvent::Error(format!("RDP FastPath input failed: {e}")));
            Ok(())
        }
    }
}

async fn write_stage_outputs<S>(
    writer: &mut ironrdp_tokio::TokioFramed<tokio::io::WriteHalf<S>>,
    image: &DecodedImage,
    framebuffer: &LatestFrameBuffer,
    outputs: Vec<ActiveStageOutput>,
) -> Result<(), String>
where
    S: Send + Sync + Unpin + tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    for out in outputs {
        match out {
            ActiveStageOutput::ResponseFrame(bytes) => {
                writer
                    .write_all(&bytes)
                    .await
                    .map_err(|e| format!("failed to send RDP frame: {e}"))?;
            }
            ActiveStageOutput::GraphicsUpdate(_) => {
                framebuffer.publish_rgba(
                    u32::from(image.width()),
                    u32::from(image.height()),
                    image.data().to_vec(),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framebuffer::compute_physical_desktop_size;
    use std::time::Instant;
    use tokio::net::TcpListener;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn teardown_hanging_rdp_tcp_under_50ms() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let _stalled = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let rt = tokio::runtime::Handle::current();
        let fb = LatestFrameBuffer::new(800, 600);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let handle = RdpSessionHandle::start(
            &rt,
            RdpConnectConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                username: r".\admin".to_string(),
                password: Zeroizing::new("pass".to_string()),
                width: 800,
                height: 600,
                scale_percent: 100,
                enable_clipboard: false,
                enable_drives: false,
                shared_drive_paths: Vec::new(),
                accept_untrusted_cert: true,
                rdp_known_certs: BTreeMap::new(),
                rdp_server_names: BTreeMap::new(),
            },
            fb,
            ev_tx,
        );

        tokio::time::sleep(Duration::from_millis(60)).await;
        let t0 = Instant::now();
        handle.close();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "teardown RDP macet terlalu lama: {elapsed:?}"
        );

        let done = tokio::time::timeout(Duration::from_secs(1), async {
            while let Some(ev) = ev_rx.recv().await {
                if matches!(ev, RdpEvent::StateChanged(RdpState::Disconnected | RdpState::Failed)) {
                    break;
                }
            }
        })
        .await;
        assert!(done.is_ok(), "worker RDP tidak berhenti setelah cancel");
    }

    #[test]
    fn latest_frame_wins_dpi_and_dot_backslash_resolution() {
        assert_eq!(compute_physical_desktop_size(1200.0, 800.0, 1.0), (1200, 800));
        assert_eq!(compute_physical_desktop_size(1201.0, 800.0, 1.25), (1500, 1000));
        assert_eq!(compute_physical_desktop_size(1280.0, 720.0, 1.5), (1920, 1080));

        let fb = LatestFrameBuffer::new(64, 64);
        assert_eq!(fb.generation(), 0);
        let g1 = fb.publish_rgba(64, 64, vec![10u8; 64 * 64 * 4]);
        let g2 = fb.publish_rgba(64, 64, vec![20u8; 64 * 64 * 4]);
        assert_eq!(g1, 1);
        assert_eq!(g2, 2);
        let snap = fb.snapshot();
        assert_eq!(snap.generation, 2);
        assert_eq!(snap.rgba[0], 20);

        let mut names = BTreeMap::new();
        names.insert("192.0.2.21".to_string(), "WIN-HOST-01".to_string());
        let (u1, d1) = resolve_rdp_username(r".\opsadmin", "192.0.2.21", &names);
        assert_eq!(u1, "opsadmin");
        assert_eq!(d1.as_deref(), Some("WIN-HOST-01"));

        let (u2, d2) = resolve_rdp_username(r"CORP\operator", "192.0.2.99", &names);
        assert_eq!(u2, "operator");
        assert_eq!(d2.as_deref(), Some("CORP"));
    }

    #[test]
    fn fastpath_keyboard_scancode_and_release_all_encode_valid_pdus() {
        use ironrdp_pdu::input::fast_path::{FastPathInput, KeyboardFlags};

        let mut db = InputDatabase::new();

        // Key A pressed -> scancode 0x1E -> FastPath header (num_events=1 -> 0x04), len=4, flags=0x00, code=0x1E.
        let pressed = db.apply([Operation::KeyPressed(Scancode::from_u8(false, 0x1E))]);
        let pdu_pressed = FastPathInput::new(pressed.to_vec()).unwrap();
        assert_eq!(ironrdp_core::encode_vec(&pdu_pressed).unwrap(), vec![0x04, 0x04, 0x00, 0x1E]);

        // Key A released -> flags=0x01 (RELEASE).
        let released = db.apply([Operation::KeyReleased(Scancode::from_u8(false, 0x1E))]);
        let pdu_released = FastPathInput::new(released.to_vec()).unwrap();
        assert_eq!(ironrdp_core::encode_vec(&pdu_released).unwrap(), vec![0x04, 0x04, 0x01, 0x1E]);

        // Extended ArrowUp (0x48, extended=true) pressed -> flags=0x02 (EXTENDED).
        let arrow = db.apply([Operation::KeyPressed(Scancode::from_u8(true, 0x48))]);
        let pdu_arrow = FastPathInput::new(arrow.to_vec()).unwrap();
        assert_eq!(ironrdp_core::encode_vec(&pdu_arrow).unwrap(), vec![0x04, 0x04, 0x02, 0x48]);

        // Lepaskan tombol ArrowUp lebih dulu, lalu uji SuperLeft (0x5B, extended=true) saat release_all().
        let _ = db.apply([Operation::KeyReleased(Scancode::from_u8(true, 0x48))]);
        let _ = db.apply([Operation::KeyPressed(Scancode::from_u8(true, 0x5B))]);
        let rel_all = db.release_all();
        assert_eq!(
            rel_all.as_slice(),
            &[FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::RELEASE | KeyboardFlags::EXTENDED,
                0x5B
            )]
        );
    }

    #[test]
    fn format_error_chain_and_active_stage_reactivate() {
        #[derive(Debug)]
        struct OuterErr(std::io::Error);
        impl std::fmt::Display for OuterErr {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "outer failure")
            }
        }
        impl std::error::Error for OuterErr {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let chained = OuterErr(std::io::Error::new(std::io::ErrorKind::InvalidData, "inner root cause"));
        assert_eq!(format_error_chain(&chained), "outer failure: inner root cause");

        let sspi_err = ironrdp_connector::sspi::Error::new_with_nstatus(
            ironrdp_connector::sspi::ErrorKind::InvalidToken,
            "CredSSP server returned an error status",
            ironrdp_connector::sspi::credssp::NStatusCode(0xC000_006Du32),
        );
        let credssp_err = ironrdp_connector::ConnectorError::new(
            "CredSSP",
            ironrdp_connector::ConnectorErrorKind::Credssp(sspi_err),
        );
        let rendered = format_error_chain(&credssp_err);
        assert!(rendered.contains("CredSSP"), "rendered={rendered}");
        assert!(
            rendered.contains("CredSSP server returned an error status"),
            "rendered={rendered}"
        );
        assert!(rendered.contains("C000006D") || rendered.contains("c000006d") || rendered.contains("status is"), "rendered={rendered}");

        let mut stage = ActiveStageBuilder {
            static_channels: ironrdp_svc::StaticChannelSet::new(),
            user_channel_id: 1001,
            io_channel_id: 1003,
            message_channel_id: None,
            share_id: 1,
            compression_type: None,
            enable_server_pointer: false,
            pointer_software_rendering: false,
        }
        .build();
        assert!(stage.reactivate(1003, 1001, 2, false, false, 1600));
        assert!(!stage.reactivate(1003, 1001, 3, false, false, 0));
    }

    #[test]
    fn desktop_params_cert_fingerprint_chords_and_clipboard_decoding() {
        assert_eq!(
            resolve_rdp_desktop_params("auto", "auto", 1200.0, 800.0, 1.25),
            (1500, 1000, 125, true)
        );
        assert_eq!(
            resolve_rdp_desktop_params("1921x1080", "150%", 800.0, 600.0, 1.0),
            (1920, 1080, 150, false)
        );

        let fp = fingerprint_der_sha256(b"test-der-certificate");
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(fp, fingerprint_der_sha256(b"test-der-certificate"));
        assert!(!fp.contains('='));

        let mut db = InputDatabase::new();
        for chord in [
            RdpKeyChord::CtrlShiftEsc,
            RdpKeyChord::WinKey,
            RdpKeyChord::AltTab,
            RdpKeyChord::PrintScreen,
        ] {
            let evs = db.apply(key_chord_operations(chord));
            assert!(!evs.is_empty());
            let pdu = ironrdp_pdu::input::fast_path::FastPathInput::new(evs.to_vec()).unwrap();
            assert!(!ironrdp_core::encode_vec(&pdu).unwrap().is_empty());
        }

        let utf16: Vec<u8> = "hello\r\nremox\rline\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            decode_cliprdr_text(ClipboardFormatId::CF_UNICODETEXT, &utf16).as_deref(),
            Some("hello\nremox\nline")
        );
        assert_eq!(
            decode_cliprdr_text(ClipboardFormatId::CF_TEXT, b"ascii\r\ntext\rline\0").as_deref(),
            Some("ascii\ntext\nline")
        );

        assert_eq!(normalize_clipboard_crlf(""), "");
        assert_eq!(normalize_clipboard_crlf("a\nb\nc"), "a\r\nb\r\nc");
        assert_eq!(normalize_clipboard_crlf("a\r\nb\r\nc"), "a\r\nb\r\nc");
        assert_eq!(normalize_clipboard_crlf("a\rb\rc"), "a\r\nb\r\nc");
        let mixed = "a\r\nb\nc\rd\r\n\r\ne";
        let once = normalize_clipboard_crlf(mixed);
        assert_eq!(once, "a\r\nb\r\nc\r\nd\r\n\r\ne");
        assert!(!once.contains("\r\r\n"));
        assert_eq!(normalize_clipboard_crlf(&once), once);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn probe_netbios_name_udp_parses_nbstat_reply() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();

        tokio::spawn(async move {
            let mut req = [0u8; 128];
            let (n, peer) = srv.recv_from(&mut req).await.unwrap();
            assert!(n >= 50);
            let mut resp = Vec::new();
            resp.extend_from_slice(&req[0..2]); // TID
            resp.extend_from_slice(&[0x84, 0x00]); // QR=1 Response
            resp.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT=0
            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.push(0x20);
            resp.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            resp.push(0x00);
            resp.extend_from_slice(&0x0021u16.to_be_bytes()); // NBSTAT
            resp.extend_from_slice(&0x0001u16.to_be_bytes()); // IN
            resp.extend_from_slice(&0u32.to_be_bytes()); // TTL
            // RDATA: 1 byte num_names=2 + 2 * 18 = 37 bytes
            resp.extend_from_slice(&37u16.to_be_bytes());
            resp.push(2);
            // Entry 1: Group <00> WORKGROUP (harus dilewati)
            resp.extend_from_slice(b"WORKGROUP      ");
            resp.push(0x00);
            resp.extend_from_slice(&0x8400u16.to_be_bytes());
            // Entry 2: Unique <00> WIN-WORKGROUP
            resp.extend_from_slice(b"WIN-WORKGROUP  ");
            resp.push(0x00);
            resp.extend_from_slice(&0x0400u16.to_be_bytes());
            let _ = srv.send_to(&resp, peer).await;
        });

        let name = probe_netbios_name_udp(Ipv4Addr::LOCALHOST, port, Duration::from_secs(1)).await;
        assert_eq!(name.as_deref(), Some("WIN-WORKGROUP"));
    }

    #[test]
    fn local_file_entries_and_contents_reader_cover_dirs_ranges_and_eof() {
        let tmp = tempfile::tempdir().unwrap();
        let root_file = tmp.path().join("hello.bin");
        let payload = b"0123456789ABCDEF";
        std::fs::write(&root_file, payload).unwrap();

        let sub_dir = tmp.path().join("Bundle");
        std::fs::create_dir_all(sub_dir.join("Nested")).unwrap();
        let nested_file = sub_dir.join("Nested").join("note.txt");
        std::fs::write(&nested_file, b"remox-rdp-file").unwrap();

        let entries = build_local_file_entries(&[root_file, sub_dir]);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].descriptor.name, "hello.bin");
        assert_eq!(entries[0].descriptor.relative_path, None);
        assert!(!entries[0].is_dir);
        assert_eq!(entries[1].descriptor.name, "Bundle");
        assert!(entries[1].is_dir);
        assert_eq!(entries[2].descriptor.name, "Nested");
        assert_eq!(entries[2].descriptor.relative_path.as_deref(), Some("Bundle"));
        assert_eq!(entries[3].descriptor.name, "note.txt");
        assert_eq!(
            entries[3].descriptor.relative_path.as_deref(),
            Some(r"Bundle\Nested")
        );

        let size_resp = read_local_file_contents_response(
            &entries[0],
            &FileContentsRequest {
                stream_id: 1,
                index: 0,
                flags: FileContentsFlags::SIZE,
                position: 0,
                requested_size: 8,
                data_id: None,
            },
        );
        assert!(!size_resp.is_error());
        assert_eq!(size_resp.data_as_size().unwrap(), payload.len() as u64);

        let dir_size = read_local_file_contents_response(
            &entries[1],
            &FileContentsRequest {
                stream_id: 2,
                index: 1,
                flags: FileContentsFlags::SIZE,
                position: 0,
                requested_size: 8,
                data_id: None,
            },
        );
        assert_eq!(dir_size.data_as_size().unwrap(), 0);

        let range_resp = read_local_file_contents_response(
            &entries[0],
            &FileContentsRequest {
                stream_id: 3,
                index: 0,
                flags: FileContentsFlags::RANGE,
                position: 10,
                requested_size: 32,
                data_id: None,
            },
        );
        assert!(!range_resp.is_error());
        assert_eq!(range_resp.data(), b"ABCDEF");
    }

    #[test]
    fn staged_paths_deduplicate_folders_and_reject_reserved_device_names() {
        let batch_dir = Path::new("batch_root");
        let files = vec![
            FileDescriptor::new("Docs"),
            FileDescriptor::new("a.txt").with_relative_path("Docs"),
            FileDescriptor::new("b.txt").with_relative_path(r"Docs\Sub"),
            FileDescriptor::new("report.pdf"),
            FileDescriptor::new("CON.txt"),
            FileDescriptor::new("bad.txt").with_relative_path(r"..\escape"),
        ];
        assert_eq!(
            sanitize_staged_relative_components(&files[4]),
            None
        );
        assert_eq!(
            sanitize_staged_relative_components(&files[5]),
            None
        );

        let top = collect_top_level_staged_paths(batch_dir, &files);
        assert_eq!(
            top,
            vec![batch_dir.join("Docs"), batch_dir.join("report.pdf")]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dot_username_variants_and_hostname_live_resolution() {
        assert!(is_rdp_dot_username(r".\admin"));
        assert!(is_rdp_dot_username("  ./operator  "));
        assert!(!is_rdp_dot_username(r"CORP\operator"));

        let names = BTreeMap::new();
        assert_eq!(
            resolve_rdp_username("./opsuser", "srv-app01.corp.local", &names),
            ("opsuser".to_string(), Some("srv-app01".to_string()))
        );
        assert_eq!(
            resolve_rdp_username(r".\localadmin", "198.51.100.5", &names),
            ("localadmin".to_string(), None)
        );
        assert_eq!(
            resolve_rdp_server_name_live("jump-win01.example.com", Duration::from_millis(200)).await,
            Some("jump-win01".to_string())
        );
    }

    #[test]
    fn schannel_retry_respects_user_cert_rejection() {
        let reset_err = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let refused_err = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        let timeout_err = std::io::Error::from(std::io::ErrorKind::TimedOut);
        let eof_err = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
        let data_err = std::io::Error::new(std::io::ErrorKind::InvalidData, "handshake alert");

        assert!(!should_retry_rdp_with_schannel(true, &reset_err));
        assert!(!should_retry_rdp_with_schannel(true, &eof_err));
        assert!(!should_retry_rdp_with_schannel(true, &data_err));
        assert!(should_retry_rdp_with_schannel(false, &reset_err));
        assert!(!should_retry_rdp_with_schannel(false, &refused_err));
        assert!(!should_retry_rdp_with_schannel(false, &timeout_err));
        assert!(should_retry_rdp_with_schannel(false, &eof_err));
        assert!(should_retry_rdp_with_schannel(false, &data_err));
    }

    #[test]
    fn cert_trust_evaluation_pinned_prompt_accept_and_reject() {
        let sample_der = b"dummy-der-cert-for-rdp-tofu";
        let fp = fingerprint_der_sha256(sample_der);

        // 1) Sertifikat yang sudah di-pin harus lolos tanpa prompt.
        let mut known = BTreeMap::new();
        known.insert("192.0.2.4:3389".to_string(), fp.clone());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let rejected = AtomicBool::new(false);
        assert!(evaluate_rdp_cert_trust(
            sample_der,
            "192.0.2.4:3389",
            "Legacy TLS",
            "192.0.2.4",
            3389,
            &known,
            false,
            &tx,
            &cancel,
            &rejected,
        ));
        assert!(!rejected.load(Ordering::Relaxed));
        assert!(matches!(rx.try_recv(), Ok(RdpEvent::CertInfo(_))));

        // 2) Sertifikat baru -> AcceptAndPin harus memancarkan CertPinned.
        let known_empty = BTreeMap::new();
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let cancel2 = CancellationToken::new();
        let rejected2 = Arc::new(AtomicBool::new(false));
        let rejected2_bg = Arc::clone(&rejected2);
        let tx2_bg = tx2.clone();
        let worker = std::thread::spawn(move || {
            evaluate_rdp_cert_trust(
                sample_der,
                "192.0.2.4:3389",
                "Legacy TLS",
                "192.0.2.4",
                3389,
                &known_empty,
                false,
                &tx2_bg,
                &cancel2,
                &rejected2_bg,
            )
        });
        match rx2.blocking_recv() {
            Some(RdpEvent::CertPrompt { prompt, responder }) => {
                assert_eq!(prompt.fingerprint, fp);
                responder.send(RdpCertDecision::AcceptAndPin).unwrap();
            }
            other => panic!("expected CertPrompt, got {other:?}"),
        }
        assert!(worker.join().unwrap());
        assert!(!rejected2.load(Ordering::Relaxed));
        assert!(matches!(
            rx2.try_recv(),
            Ok(RdpEvent::CertPinned { endpoint_key, .. }) if endpoint_key == "192.0.2.4:3389"
        ));

        // 3) Reject -> mengembalikan false dan menandai cert_rejected.
        let known_empty3 = BTreeMap::new();
        let (tx3, mut rx3) = mpsc::unbounded_channel();
        let cancel3 = CancellationToken::new();
        let rejected3 = Arc::new(AtomicBool::new(false));
        let rejected3_bg = Arc::clone(&rejected3);
        let tx3_bg = tx3.clone();
        let worker3 = std::thread::spawn(move || {
            evaluate_rdp_cert_trust(
                sample_der,
                "192.0.2.4:3389",
                "Legacy TLS",
                "192.0.2.4",
                3389,
                &known_empty3,
                false,
                &tx3_bg,
                &cancel3,
                &rejected3_bg,
            )
        });
        match rx3.blocking_recv() {
            Some(RdpEvent::CertPrompt { responder, .. }) => {
                responder.send(RdpCertDecision::Reject).unwrap();
            }
            other => panic!("expected CertPrompt, got {other:?}"),
        }
        assert!(!worker3.join().unwrap());
        assert!(rejected3.load(Ordering::Relaxed));
    }

    #[test]
    fn build_rdpdr_channel_initializes_with_sanitized_computer_name() {
        let ch = build_rdpdr_channel(&[]);
        assert!(ch.is_some());
        let name = resolve_rdpdr_computer_name();
        assert!(!name.is_empty() && name.len() <= 15);
    }
}

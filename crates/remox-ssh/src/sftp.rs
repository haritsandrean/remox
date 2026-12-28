//! Pure-Rust asynchronous SFTP v3 client and actor over SSH channel streams.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;
const SSH_FXP_EXTENDED: u8 = 200;
const SFTP_PIPELINE_WINDOW: usize = 16;

const SSH_FXF_READ: u32 = 0x0000_0001;
const SSH_FXF_WRITE: u32 = 0x0000_0002;
const SSH_FXF_CREAT: u32 = 0x0000_0008;
const SSH_FXF_TRUNC: u32 = 0x0000_0010;

const ATTR_SIZE: u32 = 0x0000_0001;
const ATTR_UIDGID: u32 = 0x0000_0002;
const ATTR_PERMISSIONS: u32 = 0x0000_0004;
const ATTR_ACMODTIME: u32 = 0x0000_0008;
const ATTR_EXTENDED: u32 = 0x8000_0000;

const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;
const SSH_FX_NO_SUCH_FILE: u32 = 2;
const SSH_FX_PERMISSION_DENIED: u32 = 3;

const MAX_PACKET_BYTES: usize = 4 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
pub const MAX_QUICK_EDIT_BYTES: u64 = 2 * 1024 * 1024;

/// Reject binary files (NUL bytes) and non-UTF-8 payloads before opening inline quick-edit.
pub fn validate_text_file_bytes(bytes: &[u8]) -> Result<String, String> {
    if bytes.contains(&0) {
        return Err(
            "Binary file detected. Download the file instead of opening it in the text editor."
                .to_string(),
        );
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| {
        "File is not valid UTF-8 text. Download it instead of editing inline.".to_string()
    })
}

#[derive(Clone, PartialEq, Eq)]
pub enum SftpAccessMode {
    LoginAccount,
    RootSudo,
    RootSu { password: Zeroizing<String> },
    OtherUserSudo { account: String },
}

impl std::fmt::Debug for SftpAccessMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoginAccount => write!(f, "LoginAccount"),
            Self::RootSudo => write!(f, "RootSudo"),
            Self::RootSu { .. } => f.debug_struct("RootSu").field("password", &"<redacted>").finish(),
            Self::OtherUserSudo { account } => f.debug_struct("OtherUserSudo").field("account", account).finish(),
        }
    }
}

impl SftpAccessMode {
    pub fn display_label(&self, login_user: &str) -> String {
        let user = if login_user.trim().is_empty() {
            "user"
        } else {
            login_user.trim()
        };
        match self {
            Self::LoginAccount => user.to_string(),
            Self::RootSudo => "root (sudo)".to_string(),
            Self::RootSu { .. } => "root (su)".to_string(),
            Self::OtherUserSudo { account } => format!("{} (sudo)", account.trim()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: i64,
    pub owner: String,
    pub permissions: u32,
}

impl SftpEntry {
    pub fn is_symlink(&self) -> bool {
        (self.permissions & 0o170000) == 0o120000
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone)]
pub struct TransferControl {
    pub paused: Arc<AtomicBool>,
    pub cancel: CancellationToken,
}

impl Default for TransferControl {
    fn default() -> Self {
        Self {
            paused: Arc::new(AtomicBool::new(false)),
            cancel: CancellationToken::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub id: String,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub speed_bps: f64,
    pub eta_secs: u64,
    pub done: bool,
    pub failed: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum SftpEvent {
    Ready {
        home_path: String,
        mode_label: String,
    },
    Listed {
        path: String,
        entries: Vec<SftpEntry>,
    },
    OpSuccess {
        op: String,
        refresh_path: String,
        message: String,
    },
    TransferUpdate(TransferProgress),
    TextFileLoaded {
        remote_path: String,
        content: String,
        size_bytes: u64,
    },
    TextFileLoadError {
        remote_path: String,
        error: String,
    },
    TextFileSaved {
        remote_path: String,
        refresh_path: String,
        size_bytes: u64,
    },
    TextFileSaveError {
        remote_path: String,
        error: String,
    },
    Error(String),
    Closed,
}

#[derive(Debug)]
pub enum SftpRequest {
    InitHome,
    ListDir(String),
    Mkdir {
        parent_dir: String,
        name: String,
    },
    Rename {
        parent_dir: String,
        old_path: String,
        new_name: String,
    },
    DeleteBatch {
        parent_dir: String,
        items: Vec<(String, bool)>,
    },
    ReadTextFile {
        remote_path: String,
        max_bytes: u64,
    },
    WriteTextFile {
        remote_path: String,
        parent_dir: String,
        contents: Vec<u8>,
    },
    Upload {
        id: String,
        local_path: PathBuf,
        remote_dir: String,
        remote_name: String,
        is_dir: bool,
        ctrl: TransferControl,
    },
    Download {
        id: String,
        remote_path: String,
        local_path: PathBuf,
        is_dir: bool,
        ctrl: TransferControl,
    },
    Close,
}

/// Reject traversal tokens and separators in single file/folder names.
pub fn sanitize_entry_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("Name cannot be empty.".to_string());
    }
    if trimmed == "." || trimmed == ".." {
        return Err("Invalid entry name.".to_string());
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err("Name cannot contain path separators.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Name contains invalid control characters.".to_string());
    }
    if cfg!(windows) {
        if trimmed.contains(':')
            || trimmed.ends_with('.')
            || matches!(
                trimmed.split('.').next().unwrap_or("").to_ascii_uppercase().as_str(),
                "CON"
                    | "PRN"
                    | "AUX"
                    | "NUL"
                    | "COM1"
                    | "COM2"
                    | "COM3"
                    | "COM4"
                    | "COM5"
                    | "COM6"
                    | "COM7"
                    | "COM8"
                    | "COM9"
                    | "LPT1"
                    | "LPT2"
                    | "LPT3"
                    | "LPT4"
                    | "LPT5"
                    | "LPT6"
                    | "LPT7"
                    | "LPT8"
                    | "LPT9"
            )
        {
            return Err("Name is reserved or invalid on Windows.".to_string());
        }
    }
    Ok(trimmed)
}

/// Restrict elevated sudo target usernames to safe POSIX identifiers.
pub fn validate_sudo_account(account: &str) -> Result<&str, String> {
    let trimmed = account.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Account name must be 1 to 64 characters.".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("Account name cannot start with '-'.".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("Account name may only contain letters, digits, '.', '_', or '-'.".to_string());
    }
    Ok(trimmed)
}

pub fn join_remote_path(dir: &str, name: &str) -> Result<String, String> {
    let safe_name = sanitize_entry_name(name)?;
    let d = normalize_remote_dir(dir);
    if d == "/" {
        Ok(format!("/{safe_name}"))
    } else {
        Ok(format!("{d}/{safe_name}"))
    }
}

pub fn normalize_remote_dir(dir: &str) -> String {
    let t = dir.trim();
    if t.is_empty() || t == "/" {
        "/".to_string()
    } else {
        let stripped = t.trim_end_matches('/');
        if stripped.is_empty() {
            "/".to_string()
        } else {
            stripped.to_string()
        }
    }
}

/// Build the remote shell command for sudo/su SFTP subsystem invocation.
pub fn build_elevated_sftp_command(
    mode: &SftpAccessMode,
    has_sudo_password: bool,
) -> Result<String, String> {
    let probe = concat!(
        "for p in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server ",
        "/usr/lib/ssh/sftp-server /usr/libexec/sftp-server; do ",
        "[ -x \"$p\" ] && exec \"$p\"; done; exec sftp-server"
    );
    let inner_sh = format!("sh -c '{probe}'");
    match mode {
        SftpAccessMode::LoginAccount => Ok(probe.to_string()),
        SftpAccessMode::RootSudo => {
            if has_sudo_password {
                Ok(format!("sudo -S -p '' -- {inner_sh}"))
            } else {
                Ok(format!("sudo -n -- {inner_sh}"))
            }
        }
        SftpAccessMode::OtherUserSudo { account } => {
            let safe = validate_sudo_account(account)?;
            if has_sudo_password {
                Ok(format!("sudo -S -p '' -u {safe} -- {inner_sh}"))
            } else {
                Ok(format!("sudo -n -u {safe} -- {inner_sh}"))
            }
        }
        SftpAccessMode::RootSu { .. } => Ok(format!("su - root -c '{probe}'")),
    }
}

#[derive(Debug, Clone)]
pub struct SftpSessionHandle {
    req_tx: mpsc::UnboundedSender<SftpRequest>,
    transfers: Arc<Mutex<HashMap<String, TransferControl>>>,
    cancel: CancellationToken,
}

impl SftpSessionHandle {
    pub fn from_stream<S>(
        rt: &tokio::runtime::Handle,
        stream: S,
        mode_label: String,
        event_tx: mpsc::UnboundedSender<SftpEvent>,
        sudo_stdin_password: Option<Zeroizing<String>>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_stream_with_parent_cancel(
            rt,
            stream,
            mode_label,
            event_tx,
            sudo_stdin_password,
            CancellationToken::new(),
        )
    }

    pub fn from_stream_with_parent_cancel<S>(
        rt: &tokio::runtime::Handle,
        stream: S,
        mode_label: String,
        event_tx: mpsc::UnboundedSender<SftpEvent>,
        sudo_stdin_password: Option<Zeroizing<String>>,
        parent_cancel: CancellationToken,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (req_tx, req_rx) = mpsc::unbounded_channel();
        let transfers = Arc::new(Mutex::new(HashMap::new()));
        let transfers_worker = Arc::clone(&transfers);
        let cancel = parent_cancel.child_token();
        let cancel_worker = cancel.clone();

        rt.spawn(async move {
            run_sftp_actor(
                stream,
                mode_label,
                req_rx,
                event_tx,
                cancel_worker,
                sudo_stdin_password,
                transfers_worker,
            )
            .await;
        });

        Self {
            req_tx,
            transfers,
            cancel,
        }
    }

    pub fn from_connected_client<S>(
        rt: &tokio::runtime::Handle,
        client: SftpClient<S>,
        mode_label: String,
        event_tx: mpsc::UnboundedSender<SftpEvent>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (req_tx, req_rx) = mpsc::unbounded_channel();
        let transfers = Arc::new(Mutex::new(HashMap::new()));
        let transfers_worker = Arc::clone(&transfers);
        let cancel = CancellationToken::new();
        let cancel_worker = cancel.clone();

        rt.spawn(async move {
            run_sftp_client_loop(client, mode_label, req_rx, event_tx, cancel_worker, transfers_worker).await;
        });

        Self {
            req_tx,
            transfers,
            cancel,
        }
    }

    pub fn request_list(&self, path: &str) {
        let _ = self.req_tx.send(SftpRequest::ListDir(path.to_string()));
    }

    pub fn request_mkdir(&self, parent_dir: &str, name: &str) {
        let _ = self.req_tx.send(SftpRequest::Mkdir {
            parent_dir: parent_dir.to_string(),
            name: name.to_string(),
        });
    }

    pub fn request_rename(&self, parent_dir: &str, old_path: &str, new_name: &str) {
        let _ = self.req_tx.send(SftpRequest::Rename {
            parent_dir: parent_dir.to_string(),
            old_path: old_path.to_string(),
            new_name: new_name.to_string(),
        });
    }

    pub fn request_delete_batch(&self, parent_dir: &str, items: Vec<(String, bool)>) {
        let _ = self.req_tx.send(SftpRequest::DeleteBatch {
            parent_dir: parent_dir.to_string(),
            items,
        });
    }

    pub fn request_read_text_file(&self, remote_path: &str, max_bytes: u64) {
        let _ = self.req_tx.send(SftpRequest::ReadTextFile {
            remote_path: remote_path.to_string(),
            max_bytes,
        });
    }

    pub fn request_write_text_file(&self, remote_path: &str, parent_dir: &str, contents: Vec<u8>) {
        let _ = self.req_tx.send(SftpRequest::WriteTextFile {
            remote_path: remote_path.to_string(),
            parent_dir: parent_dir.to_string(),
            contents,
        });
    }

    pub fn enqueue_upload(&self, id: String, local_path: PathBuf, remote_dir: String, remote_name: String) {
        self.enqueue_upload_entry(id, local_path, remote_dir, remote_name, false);
    }

    pub fn enqueue_upload_entry(
        &self,
        id: String,
        local_path: PathBuf,
        remote_dir: String,
        remote_name: String,
        is_dir: bool,
    ) {
        let ctrl = TransferControl::default();
        if let Ok(mut map) = self.transfers.lock() {
            map.insert(id.clone(), ctrl.clone());
        }
        let _ = self.req_tx.send(SftpRequest::Upload {
            id,
            local_path,
            remote_dir,
            remote_name,
            is_dir,
            ctrl,
        });
    }

    pub fn enqueue_download(&self, id: String, remote_path: String, local_path: PathBuf) {
        self.enqueue_download_entry(id, remote_path, local_path, false);
    }

    pub fn enqueue_download_entry(
        &self,
        id: String,
        remote_path: String,
        local_path: PathBuf,
        is_dir: bool,
    ) {
        let ctrl = TransferControl::default();
        if let Ok(mut map) = self.transfers.lock() {
            map.insert(id.clone(), ctrl.clone());
        }
        let _ = self.req_tx.send(SftpRequest::Download {
            id,
            remote_path,
            local_path,
            is_dir,
            ctrl,
        });
    }

    pub fn set_transfer_paused(&self, id: &str, paused: bool) {
        if let Ok(map) = self.transfers.lock() {
            if let Some(ctrl) = map.get(id) {
                ctrl.paused.store(paused, Ordering::Relaxed);
            }
        }
    }

    pub fn cancel_transfer(&self, id: &str) {
        if let Ok(map) = self.transfers.lock() {
            if let Some(ctrl) = map.get(id) {
                ctrl.cancel.cancel();
            }
        }
    }

    pub fn close(&self) {
        if let Ok(mut map) = self.transfers.lock() {
            for (_, ctrl) in map.drain() {
                ctrl.cancel.cancel();
            }
        }
        let _ = self.req_tx.send(SftpRequest::Close);
        self.cancel.cancel();
    }
}

/// Tulis kata sandi sudo ke stdin bila diperlukan lalu lakukan handshake SFTP.
pub async fn connect_sftp_stream<S>(
    mut stream: S,
    sudo_stdin_password: Option<Zeroizing<String>>,
    timeout: Duration,
) -> Result<SftpClient<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(pw) = sudo_stdin_password {
        if !pw.is_empty() {
            let mut line = Zeroizing::new(format!("{}\n", pw.as_str()));
            stream
                .write_all(line.as_bytes())
                .await
                .map_err(|e| format!("Failed sending sudo password: {e}"))?;
            let _ = stream.flush().await;
            line.clear();
        }
    }

    match tokio::time::timeout(timeout, SftpClient::connect(stream)).await {
        Ok(res) => res,
        Err(_) => Err("SFTP handshake timed out.".to_string()),
    }
}

async fn run_sftp_actor<S>(
    stream: S,
    mode_label: String,
    req_rx: mpsc::UnboundedReceiver<SftpRequest>,
    event_tx: mpsc::UnboundedSender<SftpEvent>,
    cancel: CancellationToken,
    sudo_stdin_password: Option<Zeroizing<String>>,
    transfers: Arc<Mutex<HashMap<String, TransferControl>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let client = match tokio::select! {
        _ = cancel.cancelled() => {
            let _ = event_tx.send(SftpEvent::Closed);
            return;
        }
        res = connect_sftp_stream(stream, sudo_stdin_password, Duration::from_secs(12)) => res,
    } {
        Ok(c) => c,
        Err(err) => {
            let _ = event_tx.send(SftpEvent::Error(err));
            let _ = event_tx.send(SftpEvent::Closed);
            return;
        }
    };

    run_sftp_client_loop(client, mode_label, req_rx, event_tx, cancel, transfers).await;
}

async fn run_sftp_client_loop<S>(
    mut client: SftpClient<S>,
    mode_label: String,
    mut req_rx: mpsc::UnboundedReceiver<SftpRequest>,
    event_tx: mpsc::UnboundedSender<SftpEvent>,
    cancel: CancellationToken,
    transfers: Arc<Mutex<HashMap<String, TransferControl>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let home_path = match client.realpath(".").await {
        Ok(p) => normalize_remote_dir(&p),
        Err(_) => "/".to_string(),
    };
    let _ = event_tx.send(SftpEvent::Ready {
        home_path: home_path.clone(),
        mode_label,
    });
    match client.list_dir(&home_path).await {
        Ok(entries) => {
            let _ = event_tx.send(SftpEvent::Listed {
                path: home_path,
                entries,
            });
        }
        Err(e) => {
            let _ = event_tx.send(SftpEvent::Error(e));
        }
    }

    loop {
        let req_opt = tokio::select! {
            _ = cancel.cancelled() => None,
            r = req_rx.recv() => r,
        };
        let Some(req) = req_opt else {
            break;
        };
        match req {
            SftpRequest::InitHome => {
                if let Ok(p) = client.realpath(".").await {
                    let norm = normalize_remote_dir(&p);
                    match client.list_dir(&norm).await {
                        Ok(entries) => {
                            let _ = event_tx.send(SftpEvent::Listed {
                                path: norm,
                                entries,
                            });
                        }
                        Err(e) => {
                            let _ = event_tx.send(SftpEvent::Error(e));
                        }
                    }
                }
            }
            SftpRequest::ListDir(path) => {
                let norm = normalize_remote_dir(&path);
                match client.list_dir(&norm).await {
                    Ok(entries) => {
                        let _ = event_tx.send(SftpEvent::Listed {
                            path: norm,
                            entries,
                        });
                    }
                    Err(e) => {
                        let _ = event_tx.send(SftpEvent::Error(e));
                    }
                }
            }
            SftpRequest::Mkdir { parent_dir, name } => match join_remote_path(&parent_dir, &name) {
                Ok(target) => match client.mkdir(&target).await {
                    Ok(()) => {
                        let _ = event_tx.send(SftpEvent::OpSuccess {
                            op: "mkdir".to_string(),
                            refresh_path: normalize_remote_dir(&parent_dir),
                            message: format!("Folder '{}' created.", name.trim()),
                        });
                    }
                    Err(e) => {
                        let _ = event_tx.send(SftpEvent::Error(e));
                    }
                },
                Err(e) => {
                    let _ = event_tx.send(SftpEvent::Error(e));
                }
            },
            SftpRequest::Rename {
                parent_dir,
                old_path,
                new_name,
            } => match join_remote_path(&parent_dir, &new_name) {
                Ok(new_path) => match client.rename(&old_path, &new_path).await {
                    Ok(()) => {
                        let _ = event_tx.send(SftpEvent::OpSuccess {
                            op: "rename".to_string(),
                            refresh_path: normalize_remote_dir(&parent_dir),
                            message: format!("Renamed to '{}'.", new_name.trim()),
                        });
                    }
                    Err(e) => {
                        let _ = event_tx.send(SftpEvent::Error(e));
                    }
                },
                Err(e) => {
                    let _ = event_tx.send(SftpEvent::Error(e));
                }
            },
            SftpRequest::DeleteBatch { parent_dir, items } => {
                let mut count = 0usize;
                let mut last_err = None;
                for (path, is_dir) in items {
                    match client.remove_recursive_with_cancel(&path, is_dir, &cancel).await {
                        Ok(()) => count += 1,
                        Err(e) => {
                            last_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(err) = last_err {
                    let _ = event_tx.send(SftpEvent::Error(err));
                } else {
                    let _ = event_tx.send(SftpEvent::OpSuccess {
                        op: "delete".to_string(),
                        refresh_path: normalize_remote_dir(&parent_dir),
                        message: format!("Deleted {count} item(s)."),
                    });
                }
            }
            SftpRequest::ReadTextFile {
                remote_path,
                max_bytes,
            } => {
                let res = match client.read_file_bytes(&remote_path, max_bytes).await {
                    Ok((bytes, size_bytes)) => validate_text_file_bytes(&bytes).map(|content| (content, size_bytes)),
                    Err(e) => Err(e),
                };
                match res {
                    Ok((content, size_bytes)) => {
                        let _ = event_tx.send(SftpEvent::TextFileLoaded {
                            remote_path,
                            content,
                            size_bytes,
                        });
                    }
                    Err(error) => {
                        let _ = event_tx.send(SftpEvent::TextFileLoadError {
                            remote_path,
                            error,
                        });
                    }
                }
            }
            SftpRequest::WriteTextFile {
                remote_path,
                parent_dir,
                contents,
            } => match client.write_file_bytes(&remote_path, &contents).await {
                Ok(size_bytes) => {
                    let _ = event_tx.send(SftpEvent::TextFileSaved {
                        remote_path,
                        refresh_path: normalize_remote_dir(&parent_dir),
                        size_bytes,
                    });
                }
                Err(error) => {
                    let _ = event_tx.send(SftpEvent::TextFileSaveError {
                        remote_path,
                        error,
                    });
                }
            },
            SftpRequest::Upload {
                id,
                local_path,
                remote_dir,
                remote_name,
                is_dir,
                ctrl,
            } => {
                let res = match join_remote_path(&remote_dir, &remote_name) {
                    Ok(remote_path) => {
                        if is_dir {
                            client
                                .upload_dir_recursive(&local_path, &remote_path, &ctrl, &cancel, &event_tx, &id)
                                .await
                        } else {
                            client
                                .upload_file(&local_path, &remote_path, &ctrl, &cancel, &event_tx, &id)
                                .await
                        }
                    }
                    Err(e) => Err(e),
                };
                if let Ok(mut map) = transfers.lock() {
                    map.remove(&id);
                }
                match res {
                    Ok(bytes) => {
                        let _ = event_tx.send(SftpEvent::TransferUpdate(TransferProgress {
                            id,
                            bytes_done: bytes,
                            total_bytes: bytes,
                            speed_bps: 0.0,
                            eta_secs: 0,
                            done: true,
                            failed: false,
                            error: None,
                        }));
                        let noun = if is_dir { "folder" } else { "file" };
                        let _ = event_tx.send(SftpEvent::OpSuccess {
                            op: "upload".to_string(),
                            refresh_path: normalize_remote_dir(&remote_dir),
                            message: format!("Uploaded {noun} '{}'.", remote_name.trim()),
                        });
                    }
                    Err(e) => {
                        let _ = event_tx.send(SftpEvent::TransferUpdate(TransferProgress {
                            id,
                            bytes_done: 0,
                            total_bytes: 0,
                            speed_bps: 0.0,
                            eta_secs: 0,
                            done: false,
                            failed: true,
                            error: Some(e),
                        }));
                    }
                }
            }
            SftpRequest::Download {
                id,
                remote_path,
                local_path,
                is_dir,
                ctrl,
            } => {
                let res = if is_dir {
                    client
                        .download_dir_recursive(&remote_path, &local_path, &ctrl, &cancel, &event_tx, &id)
                        .await
                } else {
                    client
                        .download_file(&remote_path, &local_path, &ctrl, &cancel, &event_tx, &id)
                        .await
                };
                if let Ok(mut map) = transfers.lock() {
                    map.remove(&id);
                }
                match res {
                    Ok(bytes) => {
                        let item_name = local_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("item")
                            .to_string();
                        let noun = if is_dir { "folder" } else { "file" };
                        let _ = event_tx.send(SftpEvent::TransferUpdate(TransferProgress {
                            id,
                            bytes_done: bytes,
                            total_bytes: bytes,
                            speed_bps: 0.0,
                            eta_secs: 0,
                            done: true,
                            failed: false,
                            error: None,
                        }));
                        let _ = event_tx.send(SftpEvent::OpSuccess {
                            op: "download".to_string(),
                            refresh_path: String::new(),
                            message: format!("Downloaded {noun} '{item_name}'."),
                        });
                    }
                    Err(e) => {
                        let _ = event_tx.send(SftpEvent::TransferUpdate(TransferProgress {
                            id,
                            bytes_done: 0,
                            total_bytes: 0,
                            speed_bps: 0.0,
                            eta_secs: 0,
                            done: false,
                            failed: true,
                            error: Some(e),
                        }));
                    }
                }
            }
            SftpRequest::Close => break,
        }
    }

    let _ = event_tx.send(SftpEvent::Closed);
}

pub struct SftpClient<S> {
    stream: S,
    next_id: u32,
    has_posix_rename: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SftpClient<S> {
    pub async fn connect(mut stream: S) -> Result<Self, String> {
        let mut init = Vec::with_capacity(9);
        init.extend_from_slice(&5u32.to_be_bytes());
        init.push(SSH_FXP_INIT);
        init.extend_from_slice(&3u32.to_be_bytes());
        stream
            .write_all(&init)
            .await
            .map_err(|e| format!("Failed sending SFTP INIT: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("Failed flushing SFTP INIT: {e}"))?;

        let (ptype, payload) = read_version_packet(&mut stream).await?;
        if ptype != SSH_FXP_VERSION {
            return Err(format!("Unexpected SFTP handshake packet type {ptype}."));
        }
        if payload.len() < 4 {
            return Err("Invalid SFTP VERSION packet.".to_string());
        }
        let mut cur = PacketReader::new(&payload);
        let version = cur.read_u32()?;
        if !(1..=6).contains(&version) {
            return Err(format!("Unsupported SFTP protocol version {version}."));
        }
        let mut has_posix_rename = false;
        while cur.remaining() >= 8 {
            let Ok(ext_name) = cur.read_string() else { break };
            let Ok(ext_val) = cur.read_string() else { break };
            if ext_name == "posix-rename@openssh.com" && ext_val == "1" {
                has_posix_rename = true;
            }
        }
        Ok(Self {
            stream,
            next_id: 1,
            has_posix_rename,
        })
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    async fn write_packet(&mut self, ptype: u8, body: &[u8]) -> Result<(), String> {
        let total = (1 + body.len()) as u32;
        let mut frame = Vec::with_capacity(5 + body.len());
        frame.extend_from_slice(&total.to_be_bytes());
        frame.push(ptype);
        frame.extend_from_slice(body);
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| format!("SFTP write error: {e}"))?;
        self.stream
            .flush()
            .await
            .map_err(|e| format!("SFTP flush error: {e}"))
    }

    async fn read_packet(&mut self) -> Result<(u8, Vec<u8>), String> {
        read_raw_packet(&mut self.stream).await
    }

    pub async fn realpath(&mut self, path: &str) -> Result<String, String> {
        let id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_be_bytes());
        put_string(&mut body, path.as_bytes());
        self.write_packet(SSH_FXP_REALPATH, &body).await?;

        let (ptype, payload) = self.read_packet().await?;
        let mut cur = PacketReader::new(&payload);
        let resp_id = cur.read_u32()?;
        if resp_id != id {
            return Err("Mismatched SFTP REALPATH response id.".to_string());
        }
        match ptype {
            SSH_FXP_NAME => {
                let count = cur.read_u32()?;
                if count == 0 {
                    return Err("Empty REALPATH result.".to_string());
                }
                let filename = cur.read_string()?;
                Ok(filename)
            }
            SSH_FXP_STATUS => Err(parse_status_error(&mut cur)?.1),
            other => Err(format!("Unexpected SFTP REALPATH response {other}.")),
        }
    }

    pub async fn stat(&mut self, path: &str) -> Result<Option<SftpEntry>, String> {
        let id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_be_bytes());
        put_string(&mut body, path.as_bytes());
        self.write_packet(SSH_FXP_STAT, &body).await?;

        let (ptype, payload) = self.read_packet().await?;
        let mut cur = PacketReader::new(&payload);
        let resp_id = cur.read_u32()?;
        if resp_id != id {
            return Err("Mismatched SFTP STAT response id.".to_string());
        }
        match ptype {
            SSH_FXP_ATTRS => {
                let attrs = cur.read_attrs()?;
                let name = path.rsplit('/').next().unwrap_or(path).to_string();
                let is_dir = (attrs.permissions & 0o170000) == 0o040000;
                Ok(Some(SftpEntry {
                    name,
                    path: path.to_string(),
                    is_dir,
                    size: attrs.size,
                    modified: attrs.mtime,
                    owner: attrs.uid_str(),
                    permissions: attrs.permissions,
                }))
            }
            SSH_FXP_STATUS => {
                let (code, msg) = parse_status_error(&mut cur)?;
                if code == SSH_FX_NO_SUCH_FILE {
                    Ok(None)
                } else {
                    Err(msg)
                }
            }
            other => Err(format!("Unexpected SFTP STAT response {other}.")),
        }
    }

    pub async fn list_dir(&mut self, path: &str) -> Result<Vec<SftpEntry>, String> {
        let dir_norm = normalize_remote_dir(path);
        let open_id = self.alloc_id();
        let mut open_body = Vec::new();
        open_body.extend_from_slice(&open_id.to_be_bytes());
        put_string(&mut open_body, dir_norm.as_bytes());
        self.write_packet(SSH_FXP_OPENDIR, &open_body).await?;

        let handle = match self.read_packet().await? {
            (SSH_FXP_HANDLE, payload) => {
                let mut cur = PacketReader::new(&payload);
                if cur.read_u32()? != open_id {
                    return Err("Mismatched SFTP OPENDIR response id.".to_string());
                }
                cur.read_bytes()?
            }
            (SSH_FXP_STATUS, payload) => {
                let mut cur = PacketReader::new(&payload);
                if cur.read_u32()? != open_id {
                    return Err("Mismatched SFTP OPENDIR status id.".to_string());
                }
                return Err(parse_status_error(&mut cur)?.1);
            }
            (other, _) => return Err(format!("Unexpected SFTP OPENDIR response {other}.")),
        };

        let mut entries = Vec::new();
        let mut list_err: Option<String> = None;

        loop {
            let rd_id = self.alloc_id();
            let mut rd_body = Vec::new();
            rd_body.extend_from_slice(&rd_id.to_be_bytes());
            put_string(&mut rd_body, &handle);
            self.write_packet(SSH_FXP_READDIR, &rd_body).await?;

            match self.read_packet().await? {
                (SSH_FXP_NAME, payload) => {
                    let mut cur = PacketReader::new(&payload);
                    if cur.read_u32()? != rd_id {
                        list_err = Some("Mismatched SFTP READDIR response id.".to_string());
                        break;
                    }
                    let count = cur.read_u32()?;
                    for _ in 0..count {
                        let name = cur.read_string()?;
                        let longname = cur.read_string()?;
                        let attrs = cur.read_attrs()?;
                        if name == "." || name == ".." {
                            continue;
                        }
                        let full = if dir_norm == "/" {
                            format!("/{name}")
                        } else {
                            format!("{dir_norm}/{name}")
                        };
                        let mut permissions = attrs.permissions;
                        if (permissions & 0o170000) == 0 && longname.starts_with('l') {
                            permissions |= 0o120000;
                        }
                        let is_symlink = (permissions & 0o170000) == 0o120000;
                        let is_dir = !is_symlink
                            && ((permissions & 0o170000) == 0o040000
                                || longname.starts_with('d'));
                        let owner = parse_longname_owner(&longname).unwrap_or_else(|| attrs.uid_str());
                        entries.push(SftpEntry {
                            name,
                            path: full,
                            is_dir,
                            size: attrs.size,
                            modified: attrs.mtime,
                            owner,
                            permissions,
                        });
                    }
                }
                (SSH_FXP_STATUS, payload) => {
                    let mut cur = PacketReader::new(&payload);
                    if cur.read_u32()? != rd_id {
                        list_err = Some("Mismatched SFTP READDIR status id.".to_string());
                        break;
                    }
                    let (code, msg) = parse_status_error(&mut cur)?;
                    if code != SSH_FX_EOF {
                        list_err = Some(msg);
                    }
                    break;
                }
                (other, _) => {
                    list_err = Some(format!("Unexpected SFTP READDIR response {other}."));
                    break;
                }
            }
        }

        let _ = self.close_handle(&handle).await;
        if let Some(err) = list_err {
            return Err(err);
        }
        Ok(entries)
    }

    pub async fn mkdir(&mut self, path: &str) -> Result<(), String> {
        let id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_be_bytes());
        put_string(&mut body, path.as_bytes());
        body.extend_from_slice(&0u32.to_be_bytes()); // empty ATTRS
        self.write_packet(SSH_FXP_MKDIR, &body).await?;
        self.expect_ok(id).await
    }

    pub async fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), String> {
        let id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_be_bytes());
        put_string(&mut body, old_path.as_bytes());
        put_string(&mut body, new_path.as_bytes());
        self.write_packet(SSH_FXP_RENAME, &body).await?;
        self.expect_ok(id).await
    }

    pub async fn remove_file(&mut self, path: &str) -> Result<(), String> {
        let id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_be_bytes());
        put_string(&mut body, path.as_bytes());
        self.write_packet(SSH_FXP_REMOVE, &body).await?;
        self.expect_ok(id).await
    }

    pub async fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        let id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_be_bytes());
        put_string(&mut body, path.as_bytes());
        self.write_packet(SSH_FXP_RMDIR, &body).await?;
        self.expect_ok(id).await
    }

    pub async fn posix_rename(&mut self, old_path: &str, new_path: &str) -> Result<(), String> {
        let id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_be_bytes());
        put_string(&mut body, b"posix-rename@openssh.com");
        put_string(&mut body, old_path.as_bytes());
        put_string(&mut body, new_path.as_bytes());
        self.write_packet(SSH_FXP_EXTENDED, &body).await?;
        self.expect_ok(id).await
    }

    pub async fn remove_recursive(&mut self, root_path: &str, is_dir: bool) -> Result<(), String> {
        let cancel = CancellationToken::new();
        self.remove_recursive_with_cancel(root_path, is_dir, &cancel).await
    }

    pub async fn remove_recursive_with_cancel(
        &mut self,
        root_path: &str,
        is_dir: bool,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        if !is_dir {
            return self.remove_file(root_path).await;
        }
        const MAX_DEPTH: usize = 64;
        let mut stack: Vec<(String, bool, usize)> = vec![(root_path.to_string(), false, 0)];
        while let Some((dir_path, expanded, depth)) = stack.pop() {
            if cancel.is_cancelled() {
                return Err("Delete cancelled.".to_string());
            }
            if expanded {
                self.remove_dir(&dir_path).await?;
                continue;
            }
            if depth >= MAX_DEPTH {
                return Err("Maximum folder depth exceeded during delete.".to_string());
            }
            let children = self.list_dir(&dir_path).await?;
            stack.push((dir_path.clone(), true, depth));
            for ch in children {
                if cancel.is_cancelled() {
                    return Err("Delete cancelled.".to_string());
                }
                if ch.is_dir && !ch.is_symlink() {
                    stack.push((ch.path, false, depth + 1));
                } else {
                    self.remove_file(&ch.path).await?;
                }
            }
        }
        Ok(())
    }

    pub async fn upload_file(
        &mut self,
        local_path: &Path,
        remote_path: &str,
        ctrl: &TransferControl,
        actor_cancel: &CancellationToken,
        event_tx: &mpsc::UnboundedSender<SftpEvent>,
        transfer_id: &str,
    ) -> Result<u64, String> {
        let lp = local_path.to_path_buf();
        let total = tokio::task::spawn_blocking(move || std::fs::metadata(&lp).map(|m| m.len()))
            .await
            .map_err(|e| format!("Stat task failed: {e}"))?
            .map_err(|e| format!("Cannot stat {}: {e}", local_path.display()))?;
        self.upload_file_with_progress(
            local_path,
            remote_path,
            ctrl,
            actor_cancel,
            event_tx,
            transfer_id,
            0,
            total,
            Instant::now(),
        )
        .await
    }

    /// Rekursif mengunggah direktori lokal beserta subfolder dan berkasnya.
    pub async fn upload_dir_recursive(
        &mut self,
        local_root: &Path,
        remote_root: &str,
        ctrl: &TransferControl,
        actor_cancel: &CancellationToken,
        event_tx: &mpsc::UnboundedSender<SftpEvent>,
        transfer_id: &str,
    ) -> Result<u64, String> {
        let lr = local_root.to_path_buf();
        let rr = remote_root.to_string();
        let (dirs, files, total_bytes) = tokio::task::spawn_blocking(move || collect_local_tree(&lr, &rr))
            .await
            .map_err(|e| format!("Directory scan task failed: {e}"))??;
        let started = Instant::now();
        for dir in dirs {
            if ctrl.cancel.is_cancelled() || actor_cancel.is_cancelled() {
                return Err("Upload cancelled.".to_string());
            }
            let _ = self.mkdir(&dir).await;
        }
        let mut base_done = 0u64;
        for (lpath, rpath, fsize) in files {
            let uploaded = self
                .upload_file_with_progress(
                    &lpath,
                    &rpath,
                    ctrl,
                    actor_cancel,
                    event_tx,
                    transfer_id,
                    base_done,
                    total_bytes,
                    started,
                )
                .await?;
            base_done += uploaded.max(fsize);
        }
        Ok(base_done)
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_file_with_progress(
        &mut self,
        local_path: &Path,
        remote_path: &str,
        ctrl: &TransferControl,
        actor_cancel: &CancellationToken,
        event_tx: &mpsc::UnboundedSender<SftpEvent>,
        transfer_id: &str,
        base_done: u64,
        total_bytes: u64,
        started: Instant,
    ) -> Result<u64, String> {
        let lp = local_path.to_path_buf();
        let file_len = tokio::task::spawn_blocking(move || std::fs::metadata(&lp).map(|m| m.len()))
            .await
            .map_err(|e| format!("Stat task failed: {e}"))?
            .map_err(|e| format!("Cannot stat {}: {e}", local_path.display()))?;
        let mut file = tokio::fs::File::open(local_path)
            .await
            .map_err(|e| format!("Cannot open {}: {e}", local_path.display()))?;

        let handle = self.open_for_write_truncate(remote_path).await?;
        let mut offset = 0u64;
        let mut acked = 0u64;
        let mut eof = false;
        let mut in_flight: VecDeque<(u32, usize)> = VecDeque::with_capacity(SFTP_PIPELINE_WINDOW);
        let mut buf = vec![0u8; CHUNK_BYTES];
        let mut last_emit = Instant::now();
        let agg_total = total_bytes.max(base_done + file_len);

        let res: Result<u64, String> = async {
            loop {
                while !eof && in_flight.len() < SFTP_PIPELINE_WINDOW {
                    while ctrl.paused.load(Ordering::Relaxed) {
                        if ctrl.cancel.is_cancelled() || actor_cancel.is_cancelled() {
                            return Err("Upload cancelled.".to_string());
                        }
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    if ctrl.cancel.is_cancelled() || actor_cancel.is_cancelled() {
                        return Err("Upload cancelled.".to_string());
                    }

                    let n = file
                        .read(&mut buf)
                        .await
                        .map_err(|e| format!("Local file read error: {e}"))?;
                    if n == 0 {
                        eof = true;
                        break;
                    }

                    let wid = self.alloc_id();
                    let mut wbody = Vec::with_capacity(16 + handle.len() + n);
                    wbody.extend_from_slice(&wid.to_be_bytes());
                    put_string(&mut wbody, &handle);
                    wbody.extend_from_slice(&offset.to_be_bytes());
                    put_string(&mut wbody, &buf[..n]);
                    self.write_packet(SSH_FXP_WRITE, &wbody).await?;
                    offset += n as u64;
                    in_flight.push_back((wid, n));
                }

                let Some((expected_wid, chunk_len)) = in_flight.pop_front() else {
                    break;
                };
                self.expect_ok(expected_wid).await?;
                acked += chunk_len as u64;

                if last_emit.elapsed() >= Duration::from_millis(90) || acked >= file_len {
                    last_emit = Instant::now();
                    let agg_done = base_done + acked;
                    let elapsed = started.elapsed().as_secs_f64().max(0.05);
                    let speed = agg_done as f64 / elapsed;
                    let remaining = agg_total.saturating_sub(agg_done) as f64;
                    let eta = if speed > 1.0 {
                        (remaining / speed) as u64
                    } else {
                        0
                    };
                    let _ = event_tx.send(SftpEvent::TransferUpdate(TransferProgress {
                        id: transfer_id.to_string(),
                        bytes_done: agg_done,
                        total_bytes: agg_total,
                        speed_bps: speed,
                        eta_secs: eta,
                        done: false,
                        failed: false,
                        error: None,
                    }));
                }
            }
            Ok(acked)
        }
        .await;

        let _ = self.close_handle(&handle).await;
        res
    }

    pub async fn download_file(
        &mut self,
        remote_path: &str,
        local_path: &Path,
        ctrl: &TransferControl,
        actor_cancel: &CancellationToken,
        event_tx: &mpsc::UnboundedSender<SftpEvent>,
        transfer_id: &str,
    ) -> Result<u64, String> {
        let total = self
            .stat(remote_path)
            .await?
            .map(|e| e.size)
            .unwrap_or(0);
        self.download_file_with_progress(
            remote_path,
            local_path,
            ctrl,
            actor_cancel,
            event_tx,
            transfer_id,
            0,
            total,
            Instant::now(),
        )
        .await
    }

    /// Rekursif mengunduh direktori remote beserta subfolder dan berkasnya (melewati symlink).
    pub async fn download_dir_recursive(
        &mut self,
        remote_root: &str,
        local_root: &Path,
        ctrl: &TransferControl,
        actor_cancel: &CancellationToken,
        event_tx: &mpsc::UnboundedSender<SftpEvent>,
        transfer_id: &str,
    ) -> Result<u64, String> {
        const MAX_DEPTH: usize = 64;
        let mut stack: Vec<(String, PathBuf, usize)> = vec![(
            normalize_remote_dir(remote_root),
            local_root.to_path_buf(),
            0,
        )];
        let mut dirs: Vec<PathBuf> = vec![local_root.to_path_buf()];
        let mut files: Vec<(String, PathBuf, u64)> = Vec::new();
        let mut total_bytes: u64 = 0;

        while let Some((rdir, ldir, depth)) = stack.pop() {
            if depth >= MAX_DEPTH {
                return Err("Maximum folder depth exceeded during download.".to_string());
            }
            if ctrl.cancel.is_cancelled() || actor_cancel.is_cancelled() {
                return Err("Download cancelled.".to_string());
            }
            let children = self.list_dir(&rdir).await?;
            for ch in children {
                if ch.is_symlink() {
                    continue;
                }
                let safe_name = sanitize_entry_name(&ch.name)?;
                let child_local = ldir.join(safe_name);
                if ch.is_dir {
                    dirs.push(child_local.clone());
                    stack.push((ch.path, child_local, depth + 1));
                } else {
                    total_bytes = total_bytes.saturating_add(ch.size);
                    files.push((ch.path, child_local, ch.size));
                }
            }
        }

        for d in dirs {
            tokio::fs::create_dir_all(&d)
                .await
                .map_err(|e| format!("Cannot create local folder {}: {e}", d.display()))?;
        }

        let started = Instant::now();
        let mut base_done = 0u64;
        for (rpath, lpath, fsize) in files {
            let dl = self
                .download_file_with_progress(
                    &rpath,
                    &lpath,
                    ctrl,
                    actor_cancel,
                    event_tx,
                    transfer_id,
                    base_done,
                    total_bytes,
                    started,
                )
                .await?;
            base_done += dl.max(fsize);
        }
        Ok(base_done)
    }

    #[allow(clippy::too_many_arguments)]
    async fn download_file_with_progress(
        &mut self,
        remote_path: &str,
        local_path: &Path,
        ctrl: &TransferControl,
        actor_cancel: &CancellationToken,
        event_tx: &mpsc::UnboundedSender<SftpEvent>,
        transfer_id: &str,
        base_done: u64,
        total_bytes: u64,
        started: Instant,
    ) -> Result<u64, String> {
        let total = total_bytes;

        let open_id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&open_id.to_be_bytes());
        put_string(&mut body, remote_path.as_bytes());
        body.extend_from_slice(&SSH_FXF_READ.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        self.write_packet(SSH_FXP_OPEN, &body).await?;

        let handle = self.read_handle(open_id).await?;
        let base_name = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download");
        let unique_suffix = format!(
            "{}-{}",
            std::process::id(),
            transfer_id.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect::<String>()
        );
        let part_path = local_path.with_file_name(format!(".{base_name}.{unique_suffix}.remox-part"));
        if let Some(parent) = part_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }

        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)
            .await
            .map_err(|e| format!("Cannot create {}: {e}", part_path.display()))?;

        let mut next_offset = 0u64;
        let mut written_offset = 0u64;
        let mut eof = false;
        let mut in_flight: VecDeque<(u32, u64)> = VecDeque::with_capacity(SFTP_PIPELINE_WINDOW);
        let mut last_emit = Instant::now();

        let res: Result<u64, String> = async {
            loop {
                while !eof && in_flight.len() < SFTP_PIPELINE_WINDOW {
                    while ctrl.paused.load(Ordering::Relaxed) {
                        if ctrl.cancel.is_cancelled() || actor_cancel.is_cancelled() {
                            return Err("Download cancelled.".to_string());
                        }
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    if ctrl.cancel.is_cancelled() || actor_cancel.is_cancelled() {
                        return Err("Download cancelled.".to_string());
                    }

                    let rid = self.alloc_id();
                    let mut rbody = Vec::with_capacity(20 + handle.len());
                    rbody.extend_from_slice(&rid.to_be_bytes());
                    put_string(&mut rbody, &handle);
                    rbody.extend_from_slice(&next_offset.to_be_bytes());
                    rbody.extend_from_slice(&(CHUNK_BYTES as u32).to_be_bytes());
                    self.write_packet(SSH_FXP_READ, &rbody).await?;
                    in_flight.push_back((rid, next_offset));
                    next_offset += CHUNK_BYTES as u64;
                    // Hindari kelebihan request pada berkas yang ukurannya sudah diketahui.
                    if total > 0 && next_offset >= total + CHUNK_BYTES as u64 {
                        break;
                    }
                }

                let Some((expected_rid, req_offset)) = in_flight.pop_front() else {
                    break;
                };
                match self.read_packet().await? {
                    (SSH_FXP_DATA, payload) => {
                        let mut cur = PacketReader::new(&payload);
                        if cur.read_u32()? != expected_rid {
                            return Err("Mismatched SFTP READ response id.".to_string());
                        }
                        let chunk = cur.read_bytes()?;
                        if chunk.is_empty() {
                            eof = true;
                            continue;
                        }
                        if eof {
                            continue;
                        }
                        if req_offset != written_offset {
                            return Err("Out-of-order SFTP READ response offset.".to_string());
                        }
                        file.write_all(&chunk)
                            .await
                            .map_err(|e| format!("Local write error: {e}"))?;
                        written_offset += chunk.len() as u64;
                        if chunk.len() < CHUNK_BYTES {
                            eof = true;
                        }
                        if last_emit.elapsed() >= Duration::from_millis(90) {
                            last_emit = Instant::now();
                            let agg_done = base_done + written_offset;
                            let elapsed = started.elapsed().as_secs_f64().max(0.05);
                            let speed = agg_done as f64 / elapsed;
                            let remaining = total.saturating_sub(agg_done) as f64;
                            let eta = if speed > 1.0 {
                                (remaining / speed) as u64
                            } else {
                                0
                            };
                            let _ = event_tx.send(SftpEvent::TransferUpdate(TransferProgress {
                                id: transfer_id.to_string(),
                                bytes_done: agg_done,
                                total_bytes: total.max(agg_done),
                                speed_bps: speed,
                                eta_secs: eta,
                                done: false,
                                failed: false,
                                error: None,
                            }));
                        }
                    }
                    (SSH_FXP_STATUS, payload) => {
                        let mut cur = PacketReader::new(&payload);
                        if cur.read_u32()? != expected_rid {
                            return Err("Mismatched SFTP READ status id.".to_string());
                        }
                        let (code, msg) = parse_status_error(&mut cur)?;
                        if code == SSH_FX_EOF {
                            eof = true;
                            continue;
                        }
                        return Err(msg);
                    }
                    (other, _) => return Err(format!("Unexpected SFTP READ response {other}.")),
                }
            }
            file.flush()
                .await
                .map_err(|e| format!("Local flush error: {e}"))?;
            Ok(written_offset)
        }
        .await;

        drop(file);
        let _ = self.close_handle(&handle).await;

        match res {
            Ok(bytes) => {
                // Rename atomik di POSIX; di Windows gunakan fallback cadangan agar file lama aman.
                #[cfg(windows)]
                let rename_res = match tokio::fs::rename(&part_path, local_path).await {
                    Ok(()) => Ok(()),
                    Err(_) if local_path.exists() => {
                        let bak = local_path.with_file_name(format!(".{base_name}.{unique_suffix}.remox-bak"));
                        if tokio::fs::rename(local_path, &bak).await.is_ok() {
                            match tokio::fs::rename(&part_path, local_path).await {
                                Ok(()) => {
                                    let _ = tokio::fs::remove_file(&bak).await;
                                    Ok(())
                                }
                                Err(e) => {
                                    let _ = tokio::fs::rename(&bak, local_path).await;
                                    Err(e)
                                }
                            }
                        } else {
                            Err(std::io::Error::other("Could not replace existing local file."))
                        }
                    }
                    Err(e) => Err(e),
                };
                #[cfg(not(windows))]
                let rename_res = tokio::fs::rename(&part_path, local_path).await;

                match rename_res {
                    Ok(()) => Ok(bytes),
                    Err(e) => {
                        let _ = tokio::fs::remove_file(&part_path).await;
                        Err(format!("Failed finalizing download: {e}"))
                    }
                }
            }
            Err(err) => {
                let _ = tokio::fs::remove_file(&part_path).await;
                Err(err)
            }
        }
    }

    pub async fn read_file_bytes(
        &mut self,
        remote_path: &str,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, u64), String> {
        if let Some(entry) = self.stat(remote_path).await? {
            if entry.is_dir {
                return Err("Cannot open a directory in the text editor.".to_string());
            }
            if entry.size > max_bytes {
                return Err(format!(
                    "File is too large for inline editor ({} bytes; max {} bytes). Download it instead.",
                    entry.size, max_bytes
                ));
            }
        }

        let open_id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&open_id.to_be_bytes());
        put_string(&mut body, remote_path.as_bytes());
        body.extend_from_slice(&SSH_FXF_READ.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        self.write_packet(SSH_FXP_OPEN, &body).await?;

        let handle = self.read_handle(open_id).await?;
        let res: Result<Vec<u8>, String> = async {
            let mut out = Vec::new();
            let mut offset = 0u64;
            loop {
                let rid = self.alloc_id();
                let mut rbody = Vec::with_capacity(20 + handle.len());
                rbody.extend_from_slice(&rid.to_be_bytes());
                put_string(&mut rbody, &handle);
                rbody.extend_from_slice(&offset.to_be_bytes());
                rbody.extend_from_slice(&(CHUNK_BYTES as u32).to_be_bytes());
                self.write_packet(SSH_FXP_READ, &rbody).await?;

                match self.read_packet().await? {
                    (SSH_FXP_DATA, payload) => {
                        let mut cur = PacketReader::new(&payload);
                        if cur.read_u32()? != rid {
                            return Err("Mismatched SFTP READ response id.".to_string());
                        }
                        let chunk = cur.read_bytes()?;
                        if chunk.is_empty() {
                            break;
                        }
                        if (out.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
                            return Err(format!(
                                "File exceeds inline editor limit ({max_bytes} bytes). Download it instead."
                            ));
                        }
                        out.extend_from_slice(&chunk);
                        offset += chunk.len() as u64;
                    }
                    (SSH_FXP_STATUS, payload) => {
                        let mut cur = PacketReader::new(&payload);
                        if cur.read_u32()? != rid {
                            return Err("Mismatched SFTP READ status id.".to_string());
                        }
                        let (code, msg) = parse_status_error(&mut cur)?;
                        if code == SSH_FX_EOF {
                            break;
                        }
                        return Err(msg);
                    }
                    (other, _) => return Err(format!("Unexpected SFTP READ response {other}.")),
                }
            }
            Ok(out)
        }
        .await;

        let _ = self.close_handle(&handle).await;
        res.map(|bytes| {
            let len = bytes.len() as u64;
            (bytes, len)
        })
    }

    pub async fn write_file_bytes(&mut self, remote_path: &str, data: &[u8]) -> Result<u64, String> {
        if self.has_posix_rename {
            let parent = remote_path
                .rsplit_once('/')
                .map(|(p, _)| if p.is_empty() { "/" } else { p })
                .unwrap_or("/");
            let tmp_name = format!(
                ".remox-edit-{}.tmp",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let tmp_path = if parent == "/" {
                format!("/{tmp_name}")
            } else {
                format!("{parent}/{tmp_name}")
            };
            if self.write_file_direct(&tmp_path, data).await.is_ok() {
                match self.posix_rename(&tmp_path, remote_path).await {
                    Ok(()) => return Ok(data.len() as u64),
                    Err(_) => {
                        let _ = self.remove_file(&tmp_path).await;
                    }
                }
            }
        }
        self.write_file_direct(remote_path, data).await
    }

    async fn try_open_with_flags(
        &mut self,
        remote_path: &str,
        flags: u32,
    ) -> Result<Vec<u8>, (Option<u32>, String)> {
        let open_id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&open_id.to_be_bytes());
        put_string(&mut body, remote_path.as_bytes());
        body.extend_from_slice(&flags.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        self.write_packet(SSH_FXP_OPEN, &body)
            .await
            .map_err(|e| (None, e))?;
        self.read_handle_with_code(open_id).await
    }

    async fn open_for_write_truncate(&mut self, remote_path: &str) -> Result<Vec<u8>, String> {
        match self
            .try_open_with_flags(remote_path, SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC)
            .await
        {
            Ok(h) => Ok(h),
            Err((Some(SSH_FX_PERMISSION_DENIED), first_err)) => {
                // Di Linux dengan fs.protected_regular=1/2 (mis. /tmp pada Ubuntu),
                // kernel menolak O_CREAT milik root bila berkas lama dimiliki user lain.
                // Coba ulang sekali tanpa SSH_FXF_CREAT agar penimpaan tetap berhasil
                // tanpa mengubah kepemilikan/inode berkas asli.
                match self
                    .try_open_with_flags(remote_path, SSH_FXF_WRITE | SSH_FXF_TRUNC)
                    .await
                {
                    Ok(h) => Ok(h),
                    Err(_) => Err(first_err),
                }
            }
            Err((_, err)) => Err(err),
        }
    }

    async fn write_file_direct(&mut self, remote_path: &str, data: &[u8]) -> Result<u64, String> {
        let handle = self.open_for_write_truncate(remote_path).await?;
        let res: Result<u64, String> = async {
            let mut offset = 0u64;
            for chunk in data.chunks(CHUNK_BYTES) {
                let wid = self.alloc_id();
                let mut wbody = Vec::with_capacity(16 + handle.len() + chunk.len());
                wbody.extend_from_slice(&wid.to_be_bytes());
                put_string(&mut wbody, &handle);
                wbody.extend_from_slice(&offset.to_be_bytes());
                put_string(&mut wbody, chunk);
                self.write_packet(SSH_FXP_WRITE, &wbody).await?;
                self.expect_ok(wid).await?;
                offset += chunk.len() as u64;
            }
            Ok(data.len() as u64)
        }
        .await;

        let _ = self.close_handle(&handle).await;
        res
    }

    async fn read_handle(&mut self, expected_id: u32) -> Result<Vec<u8>, String> {
        self.read_handle_with_code(expected_id)
            .await
            .map_err(|(_, msg)| msg)
    }

    async fn read_handle_with_code(
        &mut self,
        expected_id: u32,
    ) -> Result<Vec<u8>, (Option<u32>, String)> {
        let (ptype, payload) = self.read_packet().await.map_err(|e| (None, e))?;
        let mut cur = PacketReader::new(&payload);
        let resp_id = cur.read_u32().map_err(|e| (None, e))?;
        if resp_id != expected_id {
            return Err((None, "Mismatched SFTP handle response id.".to_string()));
        }
        match ptype {
            SSH_FXP_HANDLE => cur.read_bytes().map_err(|e| (None, e)),
            SSH_FXP_STATUS => {
                let (code, msg) = parse_status_error(&mut cur).map_err(|e| (None, e))?;
                Err((Some(code), msg))
            }
            other => Err((None, format!("Unexpected SFTP OPEN response {other}."))),
        }
    }

    async fn close_handle(&mut self, handle: &[u8]) -> Result<(), String> {
        let id = self.alloc_id();
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_be_bytes());
        put_string(&mut body, handle);
        self.write_packet(SSH_FXP_CLOSE, &body).await?;
        self.expect_ok(id).await
    }

    async fn expect_ok(&mut self, expected_id: u32) -> Result<(), String> {
        let (ptype, payload) = self.read_packet().await?;
        if ptype != SSH_FXP_STATUS {
            return Err(format!("Expected SFTP STATUS, received {ptype}."));
        }
        let mut cur = PacketReader::new(&payload);
        let resp_id = cur.read_u32()?;
        if resp_id != expected_id {
            return Err("Mismatched SFTP STATUS response id.".to_string());
        }
        let (code, msg) = parse_status_error(&mut cur)?;
        if code == SSH_FX_OK {
            Ok(())
        } else {
            Err(msg)
        }
    }
}

async fn read_raw_packet<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(u8, Vec<u8>), String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("SFTP read length error: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PACKET_BYTES {
        return Err(format!("Invalid SFTP packet length {len}."));
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| format!("SFTP read payload error: {e}"))?;
    Ok((body[0], body[1..].to_vec()))
}

async fn read_version_packet<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(u8, Vec<u8>), String> {
    // Some sudo/su shells emit short warning lines before sftp-server writes SSH_FXP_VERSION.
    let mut buf = Vec::with_capacity(256);
    for _ in 0..4096 {
        let mut b = [0u8; 1];
        stream
            .read_exact(&mut b)
            .await
            .map_err(|e| format!("SFTP handshake read error: {e}"))?;
        buf.push(b[0]);
        if buf.len() >= 9 {
            let tail = &buf[buf.len() - 9..];
            let pkt_len = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]) as usize;
            let ptype = tail[4];
            if ptype == SSH_FXP_VERSION && (5..=65536).contains(&pkt_len) {
                let mut rest = vec![0u8; pkt_len - 5];
                if !rest.is_empty() {
                    stream
                        .read_exact(&mut rest)
                        .await
                        .map_err(|e| format!("SFTP VERSION extension read error: {e}"))?;
                }
                let mut payload = tail[5..9].to_vec();
                payload.extend_from_slice(&rest);
                return Ok((SSH_FXP_VERSION, payload));
            }
        }
    }
    Err("Did not receive SFTP VERSION packet.".to_string())
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[allow(clippy::type_complexity)]
fn collect_local_tree(
    local_root: &Path,
    remote_root: &str,
) -> Result<(Vec<String>, Vec<(PathBuf, String, u64)>, u64), String> {
    const MAX_DEPTH: usize = 64;
    let norm_remote = normalize_remote_dir(remote_root);
    let mut stack: Vec<(PathBuf, String, usize)> =
        vec![(local_root.to_path_buf(), norm_remote.clone(), 0)];
    let mut dirs = vec![norm_remote];
    let mut files = Vec::new();
    let mut total_bytes: u64 = 0;

    while let Some((ldir, rdir, depth)) = stack.pop() {
        if depth >= MAX_DEPTH {
            return Err("Maximum folder depth exceeded during upload.".to_string());
        }
        let read_dir = std::fs::read_dir(&ldir)
            .map_err(|e| format!("Cannot read local folder {}: {e}", ldir.display()))?;
        for entry_res in read_dir {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_symlink() {
                continue;
            }
            let raw_name = entry.file_name().to_string_lossy().into_owned();
            let safe_name = sanitize_entry_name(&raw_name)?;
            let remote_child = join_remote_path(&rdir, safe_name)?;
            if meta.is_dir() {
                dirs.push(remote_child.clone());
                stack.push((path, remote_child, depth + 1));
            } else {
                let len = meta.len();
                total_bytes = total_bytes.saturating_add(len);
                files.push((path, remote_child, len));
            }
        }
    }
    Ok((dirs, files, total_bytes))
}

#[derive(Default)]
struct FileAttrs {
    size: u64,
    uid: Option<u32>,
    permissions: u32,
    mtime: i64,
}

impl FileAttrs {
    fn uid_str(&self) -> String {
        self.uid
            .map(|u| u.to_string())
            .unwrap_or_else(|| "-".to_string())
    }
}

struct PacketReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PacketReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.data.len() {
            return Err("Truncated SFTP u32 field.".to_string());
        }
        let v = u32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        if self.pos + 8 > self.data.len() {
            return Err("Truncated SFTP u64 field.".to_string());
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&self.data[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(u64::from_be_bytes(arr))
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, String> {
        let len = self.read_u32()? as usize;
        if self.pos + len > self.data.len() {
            return Err("Truncated SFTP string field.".to_string());
        }
        let slice = self.data[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(slice)
    }

    fn read_string(&mut self) -> Result<String, String> {
        let bytes = self.read_bytes()?;
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }

    fn read_attrs(&mut self) -> Result<FileAttrs, String> {
        let flags = self.read_u32()?;
        let mut attrs = FileAttrs::default();
        if (flags & ATTR_SIZE) != 0 {
            attrs.size = self.read_u64()?;
        }
        if (flags & ATTR_UIDGID) != 0 {
            attrs.uid = Some(self.read_u32()?);
            let _gid = self.read_u32()?;
        }
        if (flags & ATTR_PERMISSIONS) != 0 {
            attrs.permissions = self.read_u32()?;
        }
        if (flags & ATTR_ACMODTIME) != 0 {
            let _atime = self.read_u32()?;
            attrs.mtime = self.read_u32()? as i64;
        }
        if (flags & ATTR_EXTENDED) != 0 {
            let count = self.read_u32()?;
            for _ in 0..count {
                let _ = self.read_bytes()?;
                let _ = self.read_bytes()?;
            }
        }
        Ok(attrs)
    }
}

fn parse_status_error(cur: &mut PacketReader<'_>) -> Result<(u32, String), String> {
    let code = cur.read_u32()?;
    let msg = cur.read_string().unwrap_or_default();
    let _lang = cur.read_string().unwrap_or_default();
    let final_msg = if msg.trim().is_empty() {
        format!("SFTP error code {code}")
    } else {
        msg
    };
    Ok((code, final_msg))
}

fn parse_longname_owner(longname: &str) -> Option<String> {
    let mut parts = longname.split_whitespace();
    let _perms = parts.next()?;
    let _links = parts.next()?;
    let owner = parts.next()?.trim();
    if owner.is_empty() {
        None
    } else {
        Some(owner.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn sanitize_entry_name_blocks_traversal_and_separators() {
        assert!(sanitize_entry_name("notes.txt").is_ok());
        assert!(sanitize_entry_name("").is_err());
        assert!(sanitize_entry_name(".").is_err());
        assert!(sanitize_entry_name("..").is_err());
        assert!(sanitize_entry_name("../etc/passwd").is_err());
        assert!(sanitize_entry_name("a\\b").is_err());
        assert!(sanitize_entry_name("bad\0name").is_err());
    }

    #[test]
    fn validate_sudo_account_rejects_shell_metacharacters() {
        assert!(validate_sudo_account("postgres").is_ok());
        assert!(validate_sudo_account("www-data").is_ok());
        assert!(validate_sudo_account("root; id").is_err());
        assert!(validate_sudo_account("$(whoami)").is_err());
        assert!(validate_sudo_account("").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sftp_v3_wire_roundtrip_over_duplex_stream() {
        let (client_stream, mut server_stream) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            let mut dirs: Vec<String> = vec!["/home/ops".to_string(), "/home/ops/logs".to_string()];
            let mut open_handles: HashMap<Vec<u8>, (String, bool, bool)> = HashMap::new();

            let (ptype, _payload) = read_raw_packet(&mut server_stream).await.unwrap();
            assert_eq!(ptype, SSH_FXP_INIT);

            // Send SSH_FXP_VERSION = 3
            let mut vpkt = Vec::new();
            vpkt.extend_from_slice(&5u32.to_be_bytes());
            vpkt.push(SSH_FXP_VERSION);
            vpkt.extend_from_slice(&3u32.to_be_bytes());
            server_stream.write_all(&vpkt).await.unwrap();

            while let Ok((pt, pl)) = read_raw_packet(&mut server_stream).await {
                let mut cur = PacketReader::new(&pl);
                let id = cur.read_u32().unwrap();
                let mut resp = Vec::new();
                let mut rtype = SSH_FXP_STATUS;
                resp.extend_from_slice(&id.to_be_bytes());

                match pt {
                    SSH_FXP_REALPATH => {
                        let _ = cur.read_string().unwrap();
                        rtype = SSH_FXP_NAME;
                        resp.extend_from_slice(&1u32.to_be_bytes());
                        put_string(&mut resp, b"/home/ops");
                        put_string(&mut resp, b"drwxr-xr-x 2 ops ops 4096 /home/ops");
                        resp.extend_from_slice(&ATTR_PERMISSIONS.to_be_bytes());
                        resp.extend_from_slice(&0o040755u32.to_be_bytes());
                    }
                    SSH_FXP_MKDIR => {
                        let p = cur.read_string().unwrap();
                        dirs.push(p);
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    SSH_FXP_OPEN => {
                        let path = cur.read_string().unwrap();
                        let flags = cur.read_u32().unwrap();
                        if (flags & SSH_FXF_WRITE) != 0 {
                            files.entry(path.clone()).or_default().clear();
                        }
                        let h = b"fh1".to_vec();
                        open_handles.insert(h.clone(), (path, false, false));
                        rtype = SSH_FXP_HANDLE;
                        put_string(&mut resp, &h);
                    }
                    SSH_FXP_WRITE => {
                        let h = cur.read_bytes().unwrap();
                        let _off = cur.read_u64().unwrap();
                        let data = cur.read_bytes().unwrap();
                        let path = open_handles.get(&h).unwrap().0.clone();
                        files.entry(path).or_default().extend_from_slice(&data);
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    SSH_FXP_STAT => {
                        let path = cur.read_string().unwrap();
                        if let Some(d) = files.get(&path) {
                            rtype = SSH_FXP_ATTRS;
                            resp.extend_from_slice(&(ATTR_SIZE | ATTR_PERMISSIONS).to_be_bytes());
                            resp.extend_from_slice(&(d.len() as u64).to_be_bytes());
                            resp.extend_from_slice(&0o100644u32.to_be_bytes());
                        } else {
                            resp.extend_from_slice(&SSH_FX_NO_SUCH_FILE.to_be_bytes());
                            put_string(&mut resp, b"missing");
                            put_string(&mut resp, b"en");
                        }
                    }
                    SSH_FXP_READ => {
                        let h = cur.read_bytes().unwrap();
                        let off = cur.read_u64().unwrap() as usize;
                        let max_n = cur.read_u32().unwrap() as usize;
                        let path = open_handles.get(&h).unwrap().0.clone();
                        let data = files.get(&path).cloned().unwrap_or_default();
                        if off >= data.len() {
                            resp.extend_from_slice(&SSH_FX_EOF.to_be_bytes());
                            put_string(&mut resp, b"eof");
                            put_string(&mut resp, b"en");
                        } else {
                            let end = (off + max_n).min(data.len());
                            rtype = SSH_FXP_DATA;
                            put_string(&mut resp, &data[off..end]);
                        }
                    }
                    SSH_FXP_OPENDIR => {
                        let p = cur.read_string().unwrap();
                        let h = b"dh1".to_vec();
                        open_handles.insert(h.clone(), (p, true, false));
                        rtype = SSH_FXP_HANDLE;
                        put_string(&mut resp, &h);
                    }
                    SSH_FXP_READDIR => {
                        let h = cur.read_bytes().unwrap();
                        let entry = open_handles.get_mut(&h).unwrap();
                        if entry.2 {
                            resp.extend_from_slice(&SSH_FX_EOF.to_be_bytes());
                            put_string(&mut resp, b"eof");
                            put_string(&mut resp, b"en");
                        } else {
                            entry.2 = true;
                            let base = entry.0.clone();
                            let prefix = format!("{base}/");
                            let mut names: Vec<(String, bool, u64)> = Vec::new();
                            for d in &dirs {
                                if let Some(rest) = d.strip_prefix(&prefix) {
                                    if !rest.contains('/') {
                                        names.push((rest.to_string(), true, 0));
                                    }
                                }
                            }
                            for (fp, data) in &files {
                                if let Some(rest) = fp.strip_prefix(&prefix) {
                                    if !rest.contains('/') {
                                        names.push((rest.to_string(), false, data.len() as u64));
                                    }
                                }
                            }
                            rtype = SSH_FXP_NAME;
                            resp.extend_from_slice(&(names.len() as u32).to_be_bytes());
                            for (nm, is_d, sz) in names {
                                put_string(&mut resp, nm.as_bytes());
                                let ln = if is_d {
                                    format!("drwxr-xr-x 2 ops ops 0 Jan 1 00:00 {nm}")
                                } else {
                                    format!("-rw-r--r-- 1 ops ops {sz} Jan 1 00:00 {nm}")
                                };
                                put_string(&mut resp, ln.as_bytes());
                                resp.extend_from_slice(&(ATTR_SIZE | ATTR_PERMISSIONS).to_be_bytes());
                                resp.extend_from_slice(&sz.to_be_bytes());
                                resp.extend_from_slice(
                                    &(if is_d { 0o040755u32 } else { 0o100644u32 }).to_be_bytes(),
                                );
                            }
                        }
                    }
                    SSH_FXP_RENAME => {
                        let o = cur.read_string().unwrap();
                        let n = cur.read_string().unwrap();
                        if let Some(d) = files.remove(&o) {
                            files.insert(n, d);
                        }
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    SSH_FXP_REMOVE => {
                        let p = cur.read_string().unwrap();
                        files.remove(&p);
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    SSH_FXP_CLOSE => {
                        let h = cur.read_bytes().unwrap();
                        open_handles.remove(&h);
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    _ => {
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                }

                let mut pkt = Vec::with_capacity(5 + resp.len());
                pkt.extend_from_slice(&((1 + resp.len()) as u32).to_be_bytes());
                pkt.push(rtype);
                pkt.extend_from_slice(&resp);
                server_stream.write_all(&pkt).await.unwrap();
            }
        });

        let mut client = SftpClient::connect(client_stream).await.unwrap();
        assert_eq!(client.realpath(".").await.unwrap(), "/home/ops");
        client.mkdir("/home/ops/builds").await.unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("hello.txt");
        let dst = tmp.path().join("hello-dl.txt");
        std::fs::write(&src, b"Remox SFTP v3 roundtrip payload").unwrap();

        let (tx, _rx) = mpsc::unbounded_channel();
        let ctrl = TransferControl::default();
        let up_bytes = client
            .upload_file(&src, "/home/ops/hello.txt", &ctrl, &CancellationToken::new(), &tx, "t1")
            .await
            .unwrap();
        assert_eq!(up_bytes, 31);

        let entries = client.list_dir("/home/ops").await.unwrap();
        assert!(entries.iter().any(|e| e.name == "builds" && e.is_dir));
        assert!(entries.iter().any(|e| e.name == "hello.txt" && !e.is_dir && e.size == 31));

        let dl_bytes = client
            .download_file("/home/ops/hello.txt", &dst, &ctrl, &CancellationToken::new(), &tx, "t2")
            .await
            .unwrap();
        assert_eq!(dl_bytes, 31);
        assert_eq!(std::fs::read(&dst).unwrap(), b"Remox SFTP v3 roundtrip payload");

        client
            .rename("/home/ops/hello.txt", "/home/ops/renamed.txt")
            .await
            .unwrap();
        client.remove_file("/home/ops/renamed.txt").await.unwrap();
        drop(client);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn sftp_v3_recursive_dir_transfer_over_duplex_stream() {
        let (client_stream, mut server_stream) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 4];
            server_stream.read_exact(&mut buf).await.unwrap();
            let init_len = u32::from_be_bytes(buf) as usize;
            let mut init_body = vec![0u8; init_len];
            server_stream.read_exact(&mut init_body).await.unwrap();
            assert_eq!(init_body[0], SSH_FXP_INIT);

            let mut ver = Vec::new();
            ver.extend_from_slice(&5u32.to_be_bytes());
            ver.push(SSH_FXP_VERSION);
            ver.extend_from_slice(&3u32.to_be_bytes());
            server_stream.write_all(&ver).await.unwrap();

            let mut files: HashMap<String, Vec<u8>> = HashMap::new();
            let mut dirs: Vec<String> = vec!["/home/ops".to_string()];
            let mut open_handles: HashMap<Vec<u8>, (String, bool, bool)> = HashMap::new();
            let mut handle_seq: u32 = 1;

            loop {
                let Ok((ptype, payload)) = read_raw_packet(&mut server_stream).await else {
                    break;
                };
                let mut cur = PacketReader::new(&payload);
                let id = cur.read_u32().unwrap();
                let mut resp = Vec::new();
                resp.extend_from_slice(&id.to_be_bytes());
                let mut rtype = SSH_FXP_STATUS;

                match ptype {
                    SSH_FXP_REALPATH => {
                        let _ = cur.read_string().unwrap();
                        rtype = SSH_FXP_NAME;
                        resp.extend_from_slice(&1u32.to_be_bytes());
                        put_string(&mut resp, b"/home/ops");
                        put_string(&mut resp, b"drwxr-xr-x 2 ops ops 4096 /home/ops");
                        resp.extend_from_slice(&ATTR_PERMISSIONS.to_be_bytes());
                        resp.extend_from_slice(&0o040755u32.to_be_bytes());
                    }
                    SSH_FXP_MKDIR => {
                        let p = cur.read_string().unwrap();
                        if !dirs.contains(&p) {
                            dirs.push(p);
                        }
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    SSH_FXP_OPEN => {
                        let path = cur.read_string().unwrap();
                        let flags = cur.read_u32().unwrap();
                        if (flags & SSH_FXF_WRITE) != 0 {
                            files.entry(path.clone()).or_default().clear();
                        }
                        handle_seq += 1;
                        let h = format!("fh{handle_seq}").into_bytes();
                        open_handles.insert(h.clone(), (path, false, false));
                        rtype = SSH_FXP_HANDLE;
                        put_string(&mut resp, &h);
                    }
                    SSH_FXP_WRITE => {
                        let h = cur.read_bytes().unwrap();
                        let _off = cur.read_u64().unwrap();
                        let data = cur.read_bytes().unwrap();
                        let path = open_handles.get(&h).unwrap().0.clone();
                        files.entry(path).or_default().extend_from_slice(&data);
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    SSH_FXP_STAT => {
                        let path = cur.read_string().unwrap();
                        if let Some(d) = files.get(&path) {
                            rtype = SSH_FXP_ATTRS;
                            resp.extend_from_slice(&(ATTR_SIZE | ATTR_PERMISSIONS).to_be_bytes());
                            resp.extend_from_slice(&(d.len() as u64).to_be_bytes());
                            resp.extend_from_slice(&0o100644u32.to_be_bytes());
                        } else {
                            resp.extend_from_slice(&SSH_FX_NO_SUCH_FILE.to_be_bytes());
                            put_string(&mut resp, b"missing");
                            put_string(&mut resp, b"en");
                        }
                    }
                    SSH_FXP_READ => {
                        let h = cur.read_bytes().unwrap();
                        let off = cur.read_u64().unwrap() as usize;
                        let max_n = cur.read_u32().unwrap() as usize;
                        let path = open_handles.get(&h).unwrap().0.clone();
                        let data = files.get(&path).cloned().unwrap_or_default();
                        if off >= data.len() {
                            resp.extend_from_slice(&SSH_FX_EOF.to_be_bytes());
                            put_string(&mut resp, b"eof");
                            put_string(&mut resp, b"en");
                        } else {
                            let end = (off + max_n).min(data.len());
                            rtype = SSH_FXP_DATA;
                            put_string(&mut resp, &data[off..end]);
                        }
                    }
                    SSH_FXP_OPENDIR => {
                        let p = cur.read_string().unwrap();
                        handle_seq += 1;
                        let h = format!("dh{handle_seq}").into_bytes();
                        open_handles.insert(h.clone(), (p, true, false));
                        rtype = SSH_FXP_HANDLE;
                        put_string(&mut resp, &h);
                    }
                    SSH_FXP_READDIR => {
                        let h = cur.read_bytes().unwrap();
                        let entry = open_handles.get_mut(&h).unwrap();
                        if entry.2 {
                            resp.extend_from_slice(&SSH_FX_EOF.to_be_bytes());
                            put_string(&mut resp, b"eof");
                            put_string(&mut resp, b"en");
                        } else {
                            entry.2 = true;
                            let base = entry.0.clone();
                            let prefix = format!("{base}/");
                            let mut names: Vec<(String, bool, u64)> = Vec::new();
                            for d in &dirs {
                                if let Some(rest) = d.strip_prefix(&prefix) {
                                    if !rest.contains('/') {
                                        names.push((rest.to_string(), true, 0));
                                    }
                                }
                            }
                            for (fp, data) in &files {
                                if let Some(rest) = fp.strip_prefix(&prefix) {
                                    if !rest.contains('/') {
                                        names.push((rest.to_string(), false, data.len() as u64));
                                    }
                                }
                            }
                            rtype = SSH_FXP_NAME;
                            resp.extend_from_slice(&(names.len() as u32).to_be_bytes());
                            for (nm, is_d, sz) in names {
                                put_string(&mut resp, nm.as_bytes());
                                let ln = if is_d {
                                    format!("drwxr-xr-x 2 ops ops 0 Jan 1 00:00 {nm}")
                                } else {
                                    format!("-rw-r--r-- 1 ops ops {sz} Jan 1 00:00 {nm}")
                                };
                                put_string(&mut resp, ln.as_bytes());
                                resp.extend_from_slice(&(ATTR_SIZE | ATTR_PERMISSIONS).to_be_bytes());
                                resp.extend_from_slice(&sz.to_be_bytes());
                                resp.extend_from_slice(
                                    &(if is_d { 0o040755u32 } else { 0o100644u32 }).to_be_bytes(),
                                );
                            }
                        }
                    }
                    SSH_FXP_CLOSE => {
                        let h = cur.read_bytes().unwrap();
                        open_handles.remove(&h);
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    _ => {
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                }

                let mut pkt = Vec::with_capacity(5 + resp.len());
                pkt.extend_from_slice(&((1 + resp.len()) as u32).to_be_bytes());
                pkt.push(rtype);
                pkt.extend_from_slice(&resp);
                server_stream.write_all(&pkt).await.unwrap();
            }
        });

        let mut client = SftpClient::connect(client_stream).await.unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("deploy");
        let sub_dir = src_dir.join("nested");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(src_dir.join("root.txt"), b"root-content").unwrap();
        std::fs::write(sub_dir.join("app.conf"), b"port=8080\n").unwrap();

        let (tx, _rx) = mpsc::unbounded_channel();
        let ctrl = TransferControl::default();
        let up_bytes = client
            .upload_dir_recursive(&src_dir, "/home/ops/deploy", &ctrl, &CancellationToken::new(), &tx, "dir-up")
            .await
            .unwrap();
        assert_eq!(up_bytes, 22);

        let dl_dir = tmp.path().join("deploy-dl");
        let dl_bytes = client
            .download_dir_recursive("/home/ops/deploy", &dl_dir, &ctrl, &CancellationToken::new(), &tx, "dir-dl")
            .await
            .unwrap();
        assert_eq!(dl_bytes, 22);
        assert_eq!(std::fs::read(dl_dir.join("root.txt")).unwrap(), b"root-content");
        assert_eq!(
            std::fs::read(dl_dir.join("nested").join("app.conf")).unwrap(),
            b"port=8080\n"
        );

        drop(client);
        let _ = server_task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_sftp_stream_handles_nopasswd_and_password_sudo_streams() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        // 1. Stream bersih tanpa password di stdin -> `connect_sftp_stream(..., None)` berhasil.
        let (client_clean, mut server_clean) = tokio::io::duplex(4096);
        let srv_clean = tokio::spawn(async move {
            let (ptype, _pl) = read_raw_packet(&mut server_clean).await.unwrap();
            assert_eq!(ptype, SSH_FXP_INIT);
            let mut vpkt = Vec::new();
            vpkt.extend_from_slice(&5u32.to_be_bytes());
            vpkt.push(SSH_FXP_VERSION);
            vpkt.extend_from_slice(&3u32.to_be_bytes());
            server_clean.write_all(&vpkt).await.unwrap();
            // Tahan sebentar sampai klien selesai membaca versi.
            let mut sink = [0u8; 8];
            let _ = server_clean.read(&mut sink).await;
        });
        assert!(
            connect_sftp_stream(client_clean, None, Duration::from_secs(3))
                .await
                .is_ok()
        );
        let _ = srv_clean.await;

        // 2. Simulasi `sudo -n` pada host ber-password -> server membaca INIT lalu menutup stdout (early eof).
        let (client_eof, mut server_eof) = tokio::io::duplex(4096);
        let srv_eof = tokio::spawn(async move {
            let _ = read_raw_packet(&mut server_eof).await;
            drop(server_eof);
        });
        let err = match connect_sftp_stream(client_eof, None, Duration::from_secs(3)).await {
            Ok(_) => panic!("expected EOF failure when sudo -n rejects"),
            Err(e) => e,
        };
        let _ = srv_eof.await;
        assert!(err.contains("early eof"), "unexpected error: {err}");

        // 3. Simulasi `sudo -S -p ''` menerima baris password lalu meneruskan handshake SFTP.
        let (client_pw, server_pw) = tokio::io::duplex(4096);
        let srv_pw = tokio::spawn(async move {
            let mut reader = BufReader::new(server_pw);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "pilot123\n");
            let mut len_buf = [0u8; 4];
            reader.read_exact(&mut len_buf).await.unwrap();
            let plen = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; plen];
            reader.read_exact(&mut body).await.unwrap();
            assert_eq!(body[0], SSH_FXP_INIT);
            let mut vpkt = Vec::new();
            vpkt.extend_from_slice(&5u32.to_be_bytes());
            vpkt.push(SSH_FXP_VERSION);
            vpkt.extend_from_slice(&3u32.to_be_bytes());
            reader.get_mut().write_all(&vpkt).await.unwrap();
            let mut sink = [0u8; 8];
            let _ = reader.read(&mut sink).await;
        });
        assert!(
            connect_sftp_stream(
                client_pw,
                Some(Zeroizing::new("pilot123".to_string())),
                Duration::from_secs(3),
            )
            .await
            .is_ok()
        );
        let _ = srv_pw.await;
    }

    #[test]
    fn validate_text_file_bytes_accepts_utf8_and_rejects_binary_or_invalid_utf8() {
        assert_eq!(validate_text_file_bytes(b"").unwrap(), "");
        assert_eq!(
            validate_text_file_bytes(b"listen 80;\nserver_name app.example.test;\n").unwrap(),
            "listen 80;\nserver_name app.example.test;\n"
        );
        let bin_err = validate_text_file_bytes(b"ELF\x00\x01\x02").unwrap_err();
        assert!(bin_err.contains("Binary"), "unexpected err: {bin_err}");
        let utf8_err = validate_text_file_bytes(&[0xFF, 0xFE, 0xFD]).unwrap_err();
        assert!(utf8_err.contains("UTF-8"), "unexpected err: {utf8_err}");
    }

    #[tokio::test]
    async fn upload_retries_without_creat_on_protected_regular_permission_denied() {
        let dir = tempfile::tempdir().unwrap();
        let local_file = dir.path().join("alert.yaml");
        let payload_bytes = b"groups:\n  - name: test-alert\n";
        std::fs::write(&local_file, payload_bytes).unwrap();

        // Kasus 1: Server menolak OPEN dengan SSH_FXF_CREAT (simulasi fs.protected_regular),
        // lalu menerima retry SSH_FXF_WRITE | SSH_FXF_TRUNC tanpa SSH_FXF_CREAT.
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let srv1 = tokio::spawn(async move {
            let (t, p) = read_raw_packet(&mut server_io).await.unwrap();
            assert_eq!(t, SSH_FXP_INIT);
            let mut vbody = Vec::new();
            vbody.extend_from_slice(&3u32.to_be_bytes());
            let mut vpkt = Vec::new();
            vpkt.extend_from_slice(&((1 + vbody.len()) as u32).to_be_bytes());
            vpkt.push(SSH_FXP_VERSION);
            vpkt.extend_from_slice(&vbody);
            server_io.write_all(&vpkt).await.unwrap();
            let _ = p;

            let mut received = Vec::new();
            let mut seen_flags = Vec::new();
            while let Ok((ptype, payload)) = read_raw_packet(&mut server_io).await {
                let mut cur = PacketReader::new(&payload);
                let id = cur.read_u32().unwrap();
                let mut rtype = SSH_FXP_STATUS;
                let mut resp = Vec::new();
                resp.extend_from_slice(&id.to_be_bytes());
                match ptype {
                    SSH_FXP_OPEN => {
                        let _path = cur.read_string().unwrap();
                        let flags = cur.read_u32().unwrap();
                        seen_flags.push(flags);
                        if (flags & SSH_FXF_CREAT) != 0 {
                            resp.extend_from_slice(&SSH_FX_PERMISSION_DENIED.to_be_bytes());
                            put_string(&mut resp, b"Permission denied");
                            put_string(&mut resp, b"en");
                        } else {
                            rtype = SSH_FXP_HANDLE;
                            put_string(&mut resp, b"fh-retry");
                        }
                    }
                    SSH_FXP_WRITE => {
                        let _h = cur.read_bytes().unwrap();
                        let _off = cur.read_u64().unwrap();
                        let data = cur.read_bytes().unwrap();
                        received.extend_from_slice(&data);
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    SSH_FXP_CLOSE => {
                        resp.extend_from_slice(&SSH_FX_OK.to_be_bytes());
                        put_string(&mut resp, b"ok");
                        put_string(&mut resp, b"en");
                    }
                    other => panic!("unexpected packet type {other}"),
                }
                let mut pkt = Vec::new();
                pkt.extend_from_slice(&((1 + resp.len()) as u32).to_be_bytes());
                pkt.push(rtype);
                pkt.extend_from_slice(&resp);
                server_io.write_all(&pkt).await.unwrap();
            }
            (seen_flags, received)
        });

        let mut client = SftpClient::connect(client_io).await.unwrap();
        let ctrl = TransferControl::default();
        let cancel = CancellationToken::new();
        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let written = client
            .upload_file(&local_file, "/tmp/alert.yaml", &ctrl, &cancel, &ev_tx, "t1")
            .await
            .unwrap();
        drop(client);
        let (seen_flags, received) = srv1.await.unwrap();
        assert_eq!(written, payload_bytes.len() as u64);
        assert_eq!(received, payload_bytes);
        assert_eq!(
            seen_flags,
            vec![
                SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC,
                SSH_FXF_WRITE | SSH_FXF_TRUNC,
            ]
        );

        // Kasus 2: Server menolak OPEN dengan Permission denied dan retry dengan No such file
        // -> error yang dikembalikan wajib tetap error awal ("Permission denied").
        let (client_io2, mut server_io2) = tokio::io::duplex(64 * 1024);
        let srv2 = tokio::spawn(async move {
            let (t, _) = read_raw_packet(&mut server_io2).await.unwrap();
            assert_eq!(t, SSH_FXP_INIT);
            let mut vpkt = Vec::new();
            vpkt.extend_from_slice(&5u32.to_be_bytes());
            vpkt.push(SSH_FXP_VERSION);
            vpkt.extend_from_slice(&3u32.to_be_bytes());
            server_io2.write_all(&vpkt).await.unwrap();

            while let Ok((ptype, payload)) = read_raw_packet(&mut server_io2).await {
                assert_eq!(ptype, SSH_FXP_OPEN);
                let mut cur = PacketReader::new(&payload);
                let id = cur.read_u32().unwrap();
                let _path = cur.read_string().unwrap();
                let flags = cur.read_u32().unwrap();
                let (code, msg) = if (flags & SSH_FXF_CREAT) != 0 {
                    (SSH_FX_PERMISSION_DENIED, b"Permission denied".as_slice())
                } else {
                    (SSH_FX_NO_SUCH_FILE, b"No such file".as_slice())
                };
                let mut resp = Vec::new();
                resp.extend_from_slice(&id.to_be_bytes());
                resp.extend_from_slice(&code.to_be_bytes());
                put_string(&mut resp, msg);
                put_string(&mut resp, b"en");
                let mut pkt = Vec::new();
                pkt.extend_from_slice(&((1 + resp.len()) as u32).to_be_bytes());
                pkt.push(SSH_FXP_STATUS);
                pkt.extend_from_slice(&resp);
                server_io2.write_all(&pkt).await.unwrap();
            }
        });

        let mut client2 = SftpClient::connect(client_io2).await.unwrap();
        let err = client2
            .upload_file(
                &local_file,
                "/tmp/forbidden.yaml",
                &ctrl,
                &cancel,
                &ev_tx,
                "t2",
            )
            .await
            .unwrap_err();
        drop(client2);
        let _ = srv2.await;
        assert!(
            err.contains("Permission denied"),
            "harus mempertahankan pesan error awal, dapat: {err}"
        );
    }
}

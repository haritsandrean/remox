#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Remox Desktop App: Multi-tab SSH Terminal, Encrypted Vault, RDP, dan VNC.

mod code_editor;
mod session_mgr;
mod sftp_mgr;
mod split_mgr;
mod term_render;

use code_editor::{CodeEditorDoc, CodeEditorRenderer, EditorPos};
use split_mgr::{
    compute_split_rects, pane_canvas_physical_size, SplitLayoutPreset, SplitRect, SplitState,
    MAX_SPLIT_PANES,
};

use remox_core::{
    format_port_forward_spec, parse_jump_spec, validate_port_forward, PortForwardKind,
    PortForwardRule, Session,
};
use remox_migrate::{
    dry_run_migration, export_mobaxterm_file, export_remox_json, export_securecrt_dir,
    import_mobaxterm_file, import_remox_json, import_securecrt_dir, DryRunStatus,
};
use remox_platform::{
    attach_parent_console_if_needed, classify_terminal_shortcut_with_super, encode_terminal_paste,
    normalize_terminal_line_endings, parse_renderer_pref, physical_key_to_rdp_scancode,
    pick_folder, pick_open_file, pick_save_file, resolve_preview_data_dir, resolve_renderer_mode,
    suppress_critical_error_dialogs, terminal_key_to_bytes_with_mode, AppShortcut,
    ClipboardContent, ClipboardService, KeyDecision, PhysicalKey, RendererMode,
    SingleInstanceGuard,
};
use remox_rdp::{
    is_rdp_dot_username, resolve_rdp_desktop_params, resolve_rdp_server_name_live,
    LatestFrameBuffer, RdpCertDecision, RdpCertPrompt, RdpCommand, RdpConnectConfig, RdpEvent,
    RdpKeyChord, RdpSessionHandle, RdpState,
};
use remox_ssh::{
    detect_available_shells, list_available_serial_ports, sanitize_entry_name,
    validate_sudo_account, HostKeyCheck, HostKeyDecision, LocalConnectConfig, LocalEvent,
    LocalSessionHandle, LocalShellInfo, MfaPromptItem, SerialConnectConfig, SerialEvent,
    SerialSessionHandle, SessionLogMode, SessionLogger, SftpAccessMode, SftpEntry, SftpEvent,
    SftpSessionHandle, SshAuth, SshConnectConfig, SshEvent, SshSessionHandle, SshState,
    TelnetConnectConfig, TelnetEvent, TelnetSessionHandle, TerminalEngine, TerminalSnapshot,
    TransferProgress, TunnelStatusUpdate, MAX_QUICK_EDIT_BYTES,
};
use remox_vault::CredentialVault;
use remox_vnc::{
    physical_key_to_x11_keysym, VncCommand, VncConnectConfig, VncEvent, VncFrameBuffer,
    VncSessionHandle, VncState, VncTrustDecision, VncTrustPrompt, KEYSYM_ALT_L, KEYSYM_CTRL_L,
    KEYSYM_PRINT, KEYSYM_SUPER_L, KEYSYM_TAB,
};
use serde_json::json;
use session_mgr::{format_dry_run_report, AppDataStore};
use sftp_mgr::{
    classify_file_kind, default_local_home, enumerate_local_dir, format_bytes,
    format_drive_free_summary, format_timestamp, join_local_path, local_breadcrumbs,
    local_delete_batch, local_mkdir, local_parent_path, local_rename, remote_breadcrumbs,
    remote_parent_path, resolve_terminal_cwd, sort_and_filter_local_ex,
    sort_and_filter_remote_ex, LocalSftpEntry, SortColumn, SortOrder, THIS_PC_ROOT,
};
use slint::winit_030::winit::dpi::PhysicalPosition;
use slint::winit_030::winit::event::{ElementState, WindowEvent};
use slint::winit_030::winit::keyboard::{Key, KeyCode, ModifiersState, NamedKey, PhysicalKey as WinitPhysicalKey};
use slint::winit_030::winit::window::ResizeDirection;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{Image, Model, ModelRc, Rgb8Pixel, SharedString, Timer, TimerMode, VecModel};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use term_render::{TerminalRenderer, TerminalThemeKind};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;
use zeroize::Zeroizing;

slint::include_modules!();

#[derive(Clone)]
struct TransferItemState {
    id: String,
    name: String,
    local_path: String,
    remote_path: String,
    is_upload: bool,
    is_dir: bool,
    bytes_done: u64,
    total_bytes: u64,
    progress: f32,
    status: String,
    error: Option<String>,
    started_at: Instant,
    elapsed_secs: Option<u64>,
}

struct SftpTabState {
    open: bool,
    running: bool,
    connecting: bool,
    status_kind: i32,
    status_label: String,
    access_mode: SftpAccessMode,
    su_password: Option<Zeroizing<String>>,
    mode_label: String,
    follow_terminal: bool,
    last_followed_cwd_gen: u64,
    sync_browse: bool,
    remember_access: bool,
    local_path: String,
    local_back: Vec<String>,
    local_fwd: Vec<String>,
    local_entries: Vec<LocalSftpEntry>,
    local_selected: HashSet<String>,
    local_last_clicked: Option<usize>,
    local_search: String,
    local_sort: SortOrder,
    local_grid: bool,
    local_free: String,
    local_loaded: bool,
    local_load_rx: Option<oneshot::Receiver<(String, Vec<LocalSftpEntry>, String)>>,
    remote_path: String,
    remote_home: String,
    remote_back: Vec<String>,
    remote_fwd: Vec<String>,
    remote_entries: Vec<SftpEntry>,
    remote_selected: HashSet<String>,
    remote_last_clicked: Option<usize>,
    remote_search: String,
    remote_sort: SortOrder,
    remote_grid: bool,
    remote_free: String,
    handle: Option<SftpSessionHandle>,
    rx: Option<mpsc::UnboundedReceiver<SftpEvent>>,
    open_rx: Option<oneshot::Receiver<Result<SftpSessionHandle, String>>>,
    df_rx: Option<oneshot::Receiver<Option<String>>>,
    active_pane: u8,
    show_hidden: bool,
    last_click: Option<(u8, String, Instant)>,
    transfers: Vec<TransferItemState>,
    queue_collapsed: bool,
}

impl SftpTabState {
    fn new(sess: &Session, login_user: &str) -> Self {
        let access_mode = if sess.sftp_sudo {
            SftpAccessMode::RootSudo
        } else {
            SftpAccessMode::LoginAccount
        };
        let mode_label = access_mode.display_label(login_user);
        let local_path = default_local_home();
        Self {
            open: false,
            running: false,
            connecting: false,
            status_kind: 0,
            status_label: "Stopped".to_string(),
            access_mode,
            su_password: None,
            mode_label,
            follow_terminal: true,
            last_followed_cwd_gen: 0,
            sync_browse: false,
            remember_access: true,
            local_path,
            local_back: Vec::new(),
            local_fwd: Vec::new(),
            local_entries: Vec::new(),
            local_selected: HashSet::new(),
            local_last_clicked: None,
            local_search: String::new(),
            local_sort: SortOrder::default(),
            local_grid: false,
            local_free: String::new(),
            local_loaded: false,
            local_load_rx: None,
            remote_path: ".".to_string(),
            remote_home: String::new(),
            remote_back: Vec::new(),
            remote_fwd: Vec::new(),
            remote_entries: Vec::new(),
            remote_selected: HashSet::new(),
            remote_last_clicked: None,
            remote_search: String::new(),
            remote_sort: SortOrder::default(),
            remote_grid: false,
            remote_free: String::new(),
            handle: None,
            rx: None,
            open_rx: None,
            df_rx: None,
            active_pane: 0,
            show_hidden: true,
            last_click: None,
            transfers: Vec::new(),
            queue_collapsed: false,
        }
    }
}

enum TerminalTransport {
    Ssh(SshSessionHandle),
    Telnet(TelnetSessionHandle),
    Serial(SerialSessionHandle),
    Local(LocalSessionHandle),
}

impl TerminalTransport {
    fn send_bytes(&self, bytes: Vec<u8>) {
        match self {
            Self::Ssh(h) => h.send_bytes(bytes),
            Self::Telnet(h) => h.send_bytes(bytes),
            Self::Serial(h) => h.send_bytes(bytes),
            Self::Local(h) => h.send_bytes(bytes),
        }
    }

    fn resize(&self, cols: u32, rows: u32) {
        match self {
            Self::Ssh(h) => h.resize(cols, rows),
            Self::Telnet(h) => h.resize(cols, rows),
            Self::Serial(_) => {}
            Self::Local(h) => h.resize(cols, rows),
        }
    }

    fn set_logging(&self, target: Option<(PathBuf, SessionLogMode)>) {
        match self {
            Self::Ssh(h) => h.set_logging(target),
            Self::Telnet(h) => h.set_logging(target),
            Self::Serial(h) => h.set_logging(target),
            Self::Local(h) => h.set_logging(target),
        }
    }

    fn close(&self) {
        match self {
            Self::Ssh(h) => h.close(),
            Self::Telnet(h) => h.close(),
            Self::Serial(h) => h.close(),
            Self::Local(h) => h.close(),
        }
    }

    fn as_ssh(&self) -> Option<&SshSessionHandle> {
        match self {
            Self::Ssh(h) => Some(h),
            _ => None,
        }
    }
}

enum TerminalEventRx {
    Ssh(mpsc::UnboundedReceiver<SshEvent>),
    Telnet(mpsc::UnboundedReceiver<TelnetEvent>),
    Serial(mpsc::UnboundedReceiver<SerialEvent>),
    Local(mpsc::UnboundedReceiver<LocalEvent>),
}

#[derive(Clone)]
struct LiveTunnelState {
    rule: PortForwardRule,
    active: bool,
    bound_port: u16,
    active_conns: u32,
    error: String,
}

impl LiveTunnelState {
    fn from_rule(rule: PortForwardRule) -> Self {
        Self {
            rule,
            active: false,
            bound_port: 0,
            active_conns: 0,
            error: String::new(),
        }
    }

    fn effective_spec(&self) -> String {
        if self.active && self.bound_port > 0 && self.rule.bind_port == 0 {
            let mut effective = self.rule.clone();
            effective.bind_port = self.bound_port;
            format_port_forward_spec(&effective)
        } else {
            format_port_forward_spec(&self.rule)
        }
    }

    fn to_ui_row(&self) -> TunnelRuleRow {
        let kind = match self.rule.kind {
            PortForwardKind::Local => "local",
            PortForwardKind::Remote => "remote",
            PortForwardKind::Dynamic => "dynamic",
        };
        TunnelRuleRow {
            id: self.rule.id.as_str().into(),
            name: self.rule.name.as_str().into(),
            kind: kind.into(),
            spec: self.effective_spec().into(),
            auto_start: self.rule.auto_start,
            active: self.active,
            active_conns: self.active_conns as i32,
            error_msg: self.error.as_str().into(),
        }
    }
}

struct SshTabState {
    engine: Arc<TerminalEngine>,
    handle: Option<TerminalTransport>,
    events: Option<TerminalEventRx>,
    log_path: Option<PathBuf>,
    recording: bool,
    recording_mode: SessionLogMode,
    last_rendered_gen: u64,
    last_pane_phys: (u32, u32),
    last_cursor_overlay: (bool, i32, i32, i32, i32, [u8; 3]),
    selection: Option<((usize, i32), (usize, i32))>,
    selection_anchor: Option<(usize, i32)>,
    last_term_click: Option<((usize, i32), Instant, u8)>,
    dragging: bool,
    drag_pointer_norm: Option<(f32, f32)>,
    last_auto_scroll_at: Instant,
    saved_password: Zeroizing<String>,
    reconnect_attempts: u32,
    next_reconnect_at: Option<Instant>,
    reconnect_blocked: bool,
    tunnels: Vec<LiveTunnelState>,
    sftp: SftpTabState,
    local_shell_cfg: Option<LocalConnectConfig>,
}

struct RdpTabState {
    framebuffer: LatestFrameBuffer,
    handle: Option<RdpSessionHandle>,
    events: Option<mpsc::UnboundedReceiver<RdpEvent>>,
    last_gen: u64,
    cursor: (u16, u16),
    auto_resize: bool,
    smart_sizing: bool,
    scale_percent: u32,
    last_sent_scale_percent: u32,
    saved_password: Zeroizing<String>,
    last_clipboard_seq: u32,
    last_sent_clipboard: String,
    last_sent_files: Vec<PathBuf>,
    reconnect_attempts: u32,
    next_reconnect_at: Option<Instant>,
    reconnect_blocked: bool,
    ever_connected: bool,
    last_error: String,
}

struct VncTabState {
    framebuffer: VncFrameBuffer,
    handle: Option<VncSessionHandle>,
    events: Option<mpsc::UnboundedReceiver<VncEvent>>,
    last_gen: u64,
    cursor: (u16, u16),
    scaling_mode: String,
    auto_resize: bool,
    smart_sizing: bool,
    view_only: bool,
    enable_clipboard: bool,
    saved_username: String,
    saved_password: Zeroizing<String>,
    auth_failed: bool,
    proto_badge: String,
    last_clipboard_seq: u32,
    last_sent_clipboard: String,
    reconnect_attempts: u32,
    next_reconnect_at: Option<Instant>,
    reconnect_blocked: bool,
    ever_connected: bool,
    last_error: String,
}

enum TabBackend {
    Ssh(SshTabState),
    Rdp(RdpTabState),
    Vnc(VncTabState),
}

struct TabRuntime {
    tab_id: String,
    session: Session,
    status_kind: i32,
    status_label: String,
    security_info: String,
    backend: TabBackend,
}

impl TabRuntime {
    fn is_rdp(&self) -> bool {
        matches!(self.backend, TabBackend::Rdp(_))
    }

    fn is_vnc(&self) -> bool {
        matches!(self.backend, TabBackend::Vnc(_))
    }

    fn is_ssh_like(&self) -> bool {
        matches!(self.backend, TabBackend::Ssh(_))
    }

    fn is_recording(&self) -> bool {
        match &self.backend {
            TabBackend::Ssh(s) => s.recording,
            TabBackend::Rdp(_) | TabBackend::Vnc(_) => false,
        }
    }

    fn close_non_blocking(&mut self) {
        match &mut self.backend {
            TabBackend::Ssh(s) => {
                if let Some(sh) = s.sftp.handle.take() {
                    sh.close();
                }
                s.sftp.rx = None;
                s.sftp.open_rx = None;
                s.sftp.df_rx = None;
                s.sftp.running = false;
                s.sftp.connecting = false;
                if let Some(h) = s.handle.take() {
                    h.close();
                }
                s.events = None;
                s.recording = false;
            }
            TabBackend::Rdp(r) => {
                if let Some(h) = r.handle.take() {
                    h.close();
                }
                r.events = None;
            }
            TabBackend::Vnc(v) => {
                if let Some(h) = v.handle.take() {
                    h.close();
                }
                v.events = None;
            }
        }
    }
}

enum PendingTrustKind {
    Ssh {
        check: HostKeyCheck,
        responder: Arc<Mutex<Option<oneshot::Sender<HostKeyDecision>>>>,
    },
    Rdp {
        prompt: RdpCertPrompt,
        responder: Arc<Mutex<Option<std::sync::mpsc::SyncSender<RdpCertDecision>>>>,
    },
    Vnc {
        prompt: VncTrustPrompt,
        responder: Arc<Mutex<Option<std::sync::mpsc::SyncSender<VncTrustDecision>>>>,
    },
}

struct PendingHostKey {
    tab_id: String,
    kind: PendingTrustKind,
}

enum PendingMfaResponder {
    Ssh(Arc<Mutex<Option<oneshot::Sender<Option<Vec<Zeroizing<String>>>>>>>),
    Vnc(Arc<Mutex<Option<std::sync::mpsc::SyncSender<Option<(String, Zeroizing<String>)>>>>>),
}

struct PendingMfa {
    tab_id: String,
    title: String,
    instructions: String,
    prompts: Vec<MfaPromptItem>,
    default_answer_0: String,
    responder: PendingMfaResponder,
}

struct PasteReview {
    tab_id: String,
    text: Zeroizing<String>,
}

enum VaultJobResult {
    Unlocked(CredentialVault),
    Created(CredentialVault),
    Rekeyed {
        vault: CredentialVault,
        sessions: Vec<Session>,
    },
    Error(String),
}

enum BgJobResult {
    LocalDelete {
        tab_id: String,
        result: Result<usize, String>,
    },
    DryRun {
        result: Result<remox_migrate::DryRunReport, String>,
    },
    ImportPorter {
        label: String,
        src: PathBuf,
        note: String,
        result: Result<remox_migrate::PorterImportResult, String>,
    },
    ImportNetshell {
        result: Result<(session_mgr::AppDataStore, session_mgr::ImportSummary), String>,
    },
    ExportDone {
        report: String,
        toast_kind: &'static str,
        toast_msg: String,
    },
}

struct ActiveToast {
    id: i32,
    kind: String,
    message: String,
    expires_at: Instant,
}

#[derive(Clone)]
struct PendingTransferItem {
    local_path: String,
    remote_path: String,
    name: String,
    is_dir: bool,
}

#[derive(Clone)]
enum SftpPromptKind {
    None,
    NewFolder { pane: i32, parent_dir: String },
    Rename { pane: i32, path: String, parent_dir: String },
    Delete { pane: i32, parent_dir: String, items: Vec<(String, bool, String)> },
    Overwrite { is_upload: bool, items: Vec<PendingTransferItem>, target_dir: String },
}

#[derive(Default)]
struct BroadcastState {
    open: bool,
    live_mode: bool,
    paused: bool,
    selected_tab_ids: HashSet<String>,
    history: Vec<String>,
    history_idx: Option<usize>,
}

#[derive(Default)]
struct SftpEditorState {
    tab_id: String,
    remote_path: String,
    parent_dir: String,
    file_name: String,
    original_text: String,
    uses_crlf: bool,
    dirty: bool,
    loading: bool,
    saving: bool,
    pending_reload: bool,
    doc: CodeEditorDoc,
    renderer: CodeEditorRenderer,
    needs_redraw: bool,
    dragging_selection: bool,
    dragging_scrollbar: bool,
    drag_pointer: Option<(f32, f32)>,
    last_auto_scroll_at: Option<Instant>,
    last_click_at: Option<Instant>,
    last_click_pos: (f32, f32),
    click_streak: u8,
    last_canvas_phys: (u32, u32),
    last_scale: f32,
    last_light_mode: bool,
    last_blink_on: bool,
    blink_start: Option<Instant>,
}

impl SftpEditorState {
    fn layout(&mut self, pw: u32, ph: u32, scale: f32) -> code_editor::EditorLayout {
        self.renderer
            .layout_metrics(pw, ph, scale, self.doc.line_count())
    }

    fn pixel_to_pos(&mut self, lx: f32, ly: f32, pw: u32, ph: u32, scale: f32) -> EditorPos {
        self.renderer
            .pixel_to_pos(&self.doc, lx, ly, pw, ph, scale)
    }

    fn render_buffer(
        &mut self,
        pw: u32,
        ph: u32,
        scale: f32,
        light_mode: bool,
        blink_on: bool,
        focused: bool,
    ) -> slint::SharedPixelBuffer<slint::Rgba8Pixel> {
        self.renderer.render_to_pixel_buffer(
            &self.doc,
            pw,
            ph,
            scale,
            light_mode,
            blink_on,
            focused,
        )
    }
}

#[derive(Clone)]
enum CtxTarget {
    None,
    AppMenu,
    SidebarEmpty,
    Session { id: String, x: f32, y: f32 },
    MoveFolder { id: String },
    Folder { name: String },
    Tab { idx: usize },
    Terminal { tab_idx: usize },
    RdpKeysMenu,
    SftpOverflow,
    SftpPaneMenu { pane: i32 },
    SftpRow { pane: i32, path: String, is_dir: bool, is_drive: bool, name: String },
    SftpEmpty { pane: i32 },
}

#[cfg(windows)]
fn os_prefers_reduced_motion() -> bool {
    const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
    extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut u32,
            f_win_ini: u32,
        ) -> i32;
    }
    let mut anim_enabled: u32 = 1;
    let ok = unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &mut anim_enabled, 0) };
    ok != 0 && anim_enabled == 0
}

#[cfg(not(windows))]
fn os_prefers_reduced_motion() -> bool {
    false
}

/// Mengurai input Quick Connect (`ssh root@10.0.0.1 -p 2222`, `user@host:2222`, `host`).
fn parse_quick_connect_target(raw: &str, proto: &str, port_input: &str) -> (String, String, i64) {
    let default_port = match proto.to_ascii_lowercase().as_str() {
        "telnet" => 23,
        "rdp" => 3389,
        "vnc" => 5900,
        "serial" => 9600,
        _ => 22,
    };
    let mut parsed_port: Option<i64> = port_input.trim().parse::<i64>().ok().filter(|&p| p > 0);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), String::new(), parsed_port.unwrap_or(default_port));
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let mut target = tokens[0];
    let mut idx = 0;
    if tokens.len() > 1
        && matches!(
            tokens[0].to_ascii_lowercase().as_str(),
            "ssh" | "telnet" | "rdp" | "vnc" | "serial"
        )
    {
        idx = 1;
        target = tokens[1];
    }
    let mut i = idx + 1;
    while i < tokens.len() {
        if tokens[i] == "-p" && i + 1 < tokens.len() {
            if let Ok(p) = tokens[i + 1].parse::<i64>() {
                if (1..=65535).contains(&p) {
                    parsed_port = Some(p);
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }

    let (user, host_part) = match target.split_once('@') {
        Some((u, h)) => (u.trim().to_string(), h.trim()),
        None => (String::new(), target.trim()),
    };

    let host = if !proto.eq_ignore_ascii_case("serial") {
        if let Some((h, p_str)) = host_part.rsplit_once(':') {
            if !h.is_empty() && !h.contains(':') {
                if let Ok(p) = p_str.parse::<i64>() {
                    if (1..=65535).contains(&p) {
                        parsed_port = Some(p);
                    }
                    h.to_string()
                } else {
                    host_part.to_string()
                }
            } else {
                host_part.to_string()
            }
        } else {
            host_part.to_string()
        }
    } else {
        host_part.to_string()
    };

    (user, host, parsed_port.unwrap_or(default_port))
}

enum PendingAfterUnlock {
    None,
    OpenCredModal,
    RestoreWorkspace { ids: Vec<String>, active: usize },
    OpenSession { session_id: String },
}

struct AppState {
    rt: Option<tokio::runtime::Runtime>,
    store: AppDataStore,
    tabs: Vec<TabRuntime>,
    active_tab_idx: Option<usize>,
    term_renderer: TerminalRenderer,
    clipboard: ClipboardService,
    modifiers: ModifiersState,
    scale_factor: f32,
    last_rendered_scale: f32,
    last_ssh_phys: (u32, u32),
    last_ssh_grid: (usize, usize),
    last_rdp_phys: (u16, u16),
    pending_resize_deadline: Option<Instant>,
    suppress_resize_until: Option<Instant>,
    last_tick: Instant,
    last_activity_at: Instant,
    frame_times_ms: VecDeque<f64>,
    last_perf_badge_at: Instant,
    last_perf_badge_text: String,
    cursor_blink_start: Instant,
    cursor_blink_enabled: bool,
    last_cursor_overlay: (bool, i32, i32, i32, i32, [u8; 3]),
    last_rendered_tab_id: String,
    last_rendered_ssh_gen: u64,
    last_cursor_blink_on: bool,
    hostkey_queue: VecDeque<PendingHostKey>,
    active_hostkey: Option<PendingHostKey>,
    mfa_queue: VecDeque<PendingMfa>,
    active_mfa: Option<PendingMfa>,
    pending_paste: Option<PasteReview>,
    vault_rx: Option<mpsc::UnboundedReceiver<VaultJobResult>>,
    bg_job_tx: mpsc::UnboundedSender<BgJobResult>,
    bg_job_rx: mpsc::UnboundedReceiver<BgJobResult>,
    rdp_prefetch_rx: mpsc::UnboundedReceiver<(String, String)>,
    rdp_prefetch_tx: mpsc::UnboundedSender<(String, String)>,
    find_matches_cache: Vec<(usize, usize, usize)>,
    find_query: String,
    editing_session_id: String,
    force_ssh_redraw: bool,
    toasts: Vec<ActiveToast>,
    next_toast_id: i32,
    pending_after_unlock: PendingAfterUnlock,
    folder_modal_assign_to_editor: bool,
    ctx_target: CtxTarget,
    sftp_prompt: SftpPromptKind,
    pending_os_drops: Vec<PathBuf>,
    os_drop_flush_at: Option<Instant>,
    window_center_attempts: u8,
    window_focused: bool,
    tick_interval_ms: u64,
    sftp_transfers_last_sync: Instant,
    last_clipboard_poll_at: Instant,
    quit_confirmed: bool,
    broadcast: BroadcastState,
    split: SplitState,
    split_slots_model: Rc<VecModel<SplitPaneSlot>>,
    sftp_editor: SftpEditorState,
    se_tunnels: Vec<PortForwardRule>,
    local_shells: Vec<LocalShellInfo>,
    pending_ensure_tab_visible: Option<usize>,
}

fn shutdown_tokio_runtime_bounded(rt: tokio::runtime::Runtime, timeout: Duration) {
    rt.shutdown_timeout(timeout);
}

impl AppState {
    fn rt(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().expect("Tokio runtime already shut down")
    }

    fn shutdown_cleanly(&mut self) {
        for tab in &mut self.tabs {
            tab.close_non_blocking();
        }
        self.tabs.clear();
        self.active_tab_idx = None;
        self.vault_rx = None;
        self.active_hostkey = None;
        self.hostkey_queue.clear();
        self.active_mfa = None;
        self.mfa_queue.clear();
        self.pending_paste = None;
        self.sftp_editor = SftpEditorState::default();
        if let Some(rt) = self.rt.take() {
            shutdown_tokio_runtime_bounded(rt, Duration::from_millis(250));
        }
    }
}

struct CliArgs {
    smoke_test: bool,
    data_dir: Option<PathBuf>,
    gui_self_test: Option<PathBuf>,
    dry_run_import: Option<PathBuf>,
}

fn parse_cli_args() -> CliArgs {
    let mut out = CliArgs {
        smoke_test: false,
        data_dir: None,
        gui_self_test: None,
        dry_run_import: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--smoke-test" {
            out.smoke_test = true;
        } else if arg == "--data-dir" {
            if let Some(val) = args.next() {
                out.data_dir = Some(PathBuf::from(val));
            }
        } else if let Some(rest) = arg.strip_prefix("--data-dir=") {
            out.data_dir = Some(PathBuf::from(rest));
        } else if arg == "--gui-self-test" {
            if let Some(val) = args.next() {
                out.gui_self_test = Some(PathBuf::from(val));
            }
        } else if let Some(rest) = arg.strip_prefix("--gui-self-test=") {
            out.gui_self_test = Some(PathBuf::from(rest));
        } else if arg == "--dry-run-import" {
            if let Some(val) = args.next() {
                out.dry_run_import = Some(PathBuf::from(val));
            }
        } else if let Some(rest) = arg.strip_prefix("--dry-run-import=") {
            out.dry_run_import = Some(PathBuf::from(rest));
        }
    }
    out
}

fn init_app_runtime(
    app: &AppWindow,
    data_dir: &Path,
    store: AppDataStore,
    rt: tokio::runtime::Runtime,
    renderer_badge: &str,
    initial_scale: f32,
) -> Rc<RefCell<AppState>> {
    app.set_is_macos(cfg!(target_os = "macos"));
    app.set_app_version(format!("v{}", env!("CARGO_PKG_VERSION")).into());
    app.set_renderer_badge(renderer_badge.into());
    let saved_pref = store
        .settings
        .renderer
        .as_deref()
        .and_then(parse_renderer_pref)
        .map(|m| m.as_pref_str())
        .unwrap_or_else(|| {
            if renderer_badge.starts_with("GPU") {
                "gpu"
            } else if renderer_badge.starts_with("Balanced") {
                "balanced"
            } else {
                "software"
            }
        });
    app.set_renderer_pref(saved_pref.into());
    let saved_toolbar = store
        .settings
        .toolbar_layout
        .as_deref()
        .map(normalize_toolbar_layout)
        .unwrap_or("inline");
    app.set_toolbar_layout(saved_toolbar.into());
    let saved_density = store
        .settings
        .toolbar_density
        .as_deref()
        .map(normalize_toolbar_density)
        .unwrap_or("full");
    app.set_toolbar_density(saved_density.into());
    app.set_dpi_badge(format!("DPI: {:.0}%", initial_scale * 100.0).into());
    app.set_display_scale(initial_scale);
    app.set_data_dir_display(data_dir.to_string_lossy().as_ref().into());

    let light_ui = store
        .settings
        .ui_theme
        .as_deref()
        .or(store.settings.theme.as_deref())
        .is_some_and(|t| t.eq_ignore_ascii_case("light"));
    app.invoke_apply_color_scheme(light_ui);
    app.invoke_apply_reduced_motion(os_prefers_reduced_motion());

    let mut term_renderer = TerminalRenderer::new();
    if let Some(pt) = store.settings.font_size {
        term_renderer.set_font_size_pt(pt as f32);
    }
    let term_theme = if light_ui {
        store
            .settings
            .light_terminal_theme
            .as_deref()
            .map(TerminalThemeKind::from_label)
            .unwrap_or(TerminalThemeKind::Light)
    } else {
        store
            .settings
            .dark_terminal_theme
            .as_deref()
            .map(TerminalThemeKind::from_label)
            .unwrap_or(TerminalThemeKind::GraphiteDark)
    };
    term_renderer.theme = term_theme;
    app.set_term_theme_label(term_theme.label().into());
    app.set_term_font_size_label(format!("{:.0} pt", term_renderer.font_size_pt).into());

    let recovery_count = store.workspace.sessions.len() as i32;
    app.set_recovery_count(recovery_count);
    app.set_recovery_dismissed(recovery_count == 0);
    app.set_sidebar_open(!store.workspace.sidebar_hidden);
    app.set_details_hidden(store.workspace.details_hidden);
    app.set_credentials_collapsed(store.settings.credentials_collapsed);

    if let Some(default_src) = resolve_default_import_source_path() {
        app.set_import_source_path(default_src.to_string_lossy().as_ref().into());
    }
    let default_export_dir = data_dir.join("exports").join("remox-bundle");
    app.set_export_dest_path(default_export_dir.to_string_lossy().as_ref().into());

    let cursor_blink_enabled = store.settings.cursor_blink.unwrap_or(true);
    app.set_cursor_blink_enabled(cursor_blink_enabled);
    app.set_vault_auto_lock_mins(store.settings.vault_auto_lock_mins.unwrap_or(0) as i32);
    app.set_auto_log_enabled(store.settings.auto_log.unwrap_or(true));
    app.set_log_timestamps_enabled(store.settings.log_timestamps.unwrap_or(true));
    app.set_log_dir_text(store.default_log_dir().to_string_lossy().as_ref().into());
    let (rdp_prefetch_tx, rdp_prefetch_rx) = mpsc::unbounded_channel();
    let (bg_job_tx, bg_job_rx) = mpsc::unbounded_channel();
    let startup_dot_hosts: Vec<String> = store
        .sessions
        .iter()
        .filter(|sess| {
            sess.conn_type.eq_ignore_ascii_case("rdp")
                && !sess.host.trim().is_empty()
                && is_rdp_dot_username(&store.resolve_username(sess))
        })
        .map(|sess| sess.host.trim().to_string())
        .collect();
    if !startup_dot_hosts.is_empty() {
        spawn_rdp_server_name_prefetch(rt.handle(), rdp_prefetch_tx.clone(), startup_dot_hosts);
    }

    let split_slots_model = Rc::new(VecModel::from(
        (0..MAX_SPLIT_PANES)
            .map(|i| blank_split_slot(i as i32))
            .collect::<Vec<_>>(),
    ));
    app.set_split_slots(ModelRc::from(split_slots_model.clone()));

    let state = Rc::new(RefCell::new(AppState {
        rt: Some(rt),
        store,
        tabs: Vec::new(),
        active_tab_idx: None,
        term_renderer,
        clipboard: ClipboardService::default(),
        modifiers: ModifiersState::empty(),
        scale_factor: initial_scale,
        last_rendered_scale: initial_scale,
        last_ssh_phys: (960, 560),
        last_ssh_grid: (0, 0),
        last_rdp_phys: (960, 600),
        pending_resize_deadline: Some(Instant::now() + Duration::from_millis(80)),
        suppress_resize_until: None,
        last_tick: Instant::now(),
        last_activity_at: Instant::now(),
        frame_times_ms: VecDeque::with_capacity(128),
        last_perf_badge_at: Instant::now(),
        last_perf_badge_text: String::new(),
        cursor_blink_start: Instant::now(),
        cursor_blink_enabled,
        last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
        last_rendered_tab_id: String::new(),
        last_rendered_ssh_gen: u64::MAX,
        last_cursor_blink_on: true,
        hostkey_queue: VecDeque::new(),
        active_hostkey: None,
        mfa_queue: VecDeque::new(),
        active_mfa: None,
        pending_paste: None,
        vault_rx: None,
        bg_job_tx,
        bg_job_rx,
        rdp_prefetch_rx,
        rdp_prefetch_tx,
        find_matches_cache: Vec::new(),
        find_query: String::new(),
        editing_session_id: String::new(),
        force_ssh_redraw: true,
        toasts: Vec::new(),
        next_toast_id: 1,
        pending_after_unlock: PendingAfterUnlock::None,
        folder_modal_assign_to_editor: false,
        ctx_target: CtxTarget::None,
        sftp_prompt: SftpPromptKind::None,
        pending_os_drops: Vec::new(),
        os_drop_flush_at: None,
        window_center_attempts: 0,
        window_focused: true,
        tick_interval_ms: 16,
        sftp_transfers_last_sync: Instant::now() - Duration::from_secs(1),
        last_clipboard_poll_at: Instant::now(),
        quit_confirmed: false,
        broadcast: BroadcastState::default(),
        split: SplitState::default(),
        split_slots_model,
        sftp_editor: SftpEditorState::default(),
        se_tunnels: Vec::new(),
        local_shells: Vec::new(),
        pending_ensure_tab_visible: None,
    }));

    refresh_all_ui_models(app, &state.borrow());
    wire_callbacks(app, &state);
    state
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    suppress_critical_error_dialogs();

    let cli = parse_cli_args();
    if cli.smoke_test || cli.dry_run_import.is_some() || cli.gui_self_test.is_some() {
        attach_parent_console_if_needed();
    }
    if cli.smoke_test {
        return run_smoke_test();
    }
    if let Some(src_dir) = cli.dry_run_import {
        return run_cli_dry_run_import(&src_dir);
    }
    if let Some(out_dir) = cli.gui_self_test {
        return run_gui_self_test(&out_dir);
    }

    let data_dir = resolve_preview_data_dir(cli.data_dir.as_deref());
    let _instance_guard = match SingleInstanceGuard::acquire(&data_dir)? {
        Some(g) => g,
        None => {
            eprintln!(
                "Remox is already running on data directory {}.",
                data_dir.display()
            );
            return Ok(());
        }
    };

    let store = AppDataStore::load(&data_dir).map_err(std::io::Error::other)?;

    let env_renderer = std::env::var("REMOX_RENDERER").ok();
    let requested_mode = resolve_renderer_mode(
        env_renderer.as_deref(),
        store.settings.renderer.as_deref(),
    );
    let slint_backend_env = std::env::var("SLINT_BACKEND")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let renderer_badge: String = if env_renderer.is_none() && slint_backend_env.is_some() {
        let raw = slint_backend_env.unwrap_or_default();
        let _ = slint::BackendSelector::new().select();
        if raw.to_ascii_lowercase().contains("software") {
            "Software".to_string()
        } else {
            format!("Custom ({raw})")
        }
    } else {
        match requested_mode {
            RendererMode::Software => {
                let _ = slint::BackendSelector::new()
                    .backend_name("winit".into())
                    .renderer_name("software".into())
                    .select();
                RendererMode::Software.as_badge().to_string()
            }
            RendererMode::SkiaBalanced => {
                if slint::BackendSelector::new()
                    .backend_name("winit".into())
                    .renderer_name("skia-software".into())
                    .select()
                    .is_ok()
                {
                    RendererMode::SkiaBalanced.as_badge().to_string()
                } else {
                    let _ = slint::BackendSelector::new()
                        .backend_name("winit".into())
                        .renderer_name("software".into())
                        .select();
                    RendererMode::Software.as_badge().to_string()
                }
            }
            RendererMode::SkiaGpu => {
                let primary = if cfg!(target_os = "macos") {
                    "skia"
                } else {
                    "skia-opengl"
                };
                if slint::BackendSelector::new()
                    .backend_name("winit".into())
                    .renderer_name(primary.into())
                    .select()
                    .is_ok()
                {
                    RendererMode::SkiaGpu.as_badge().to_string()
                } else if slint::BackendSelector::new()
                    .backend_name("winit".into())
                    .renderer_name("skia-software".into())
                    .select()
                    .is_ok()
                {
                    RendererMode::SkiaBalanced.as_badge().to_string()
                } else {
                    let _ = slint::BackendSelector::new()
                        .backend_name("winit".into())
                        .renderer_name("software".into())
                        .select();
                    RendererMode::Software.as_badge().to_string()
                }
            }
        }
    };

    let app = AppWindow::new()?;
    let initial_scale = app.window().scale_factor().max(0.5);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()?;
    let state = init_app_runtime(&app, &data_dir, store, rt, &renderer_badge, initial_scale);
    wire_winit_input_hook(&app, &state);

    let timer = Rc::new(Timer::default());
    let timer_weak = Rc::downgrade(&timer);
    let app_weak = app.as_weak();
    let state_tick = Rc::clone(&state);
    timer.start(TimerMode::Repeated, Duration::from_millis(16), move || {
        let Some(app) = app_weak.upgrade() else {
            return;
        };
        let prev_ms = state_tick.borrow().tick_interval_ms;
        let next_ms = {
            let mut s = state_tick.borrow_mut();
            on_ui_frame_tick(&app, &mut s);
            let now = Instant::now();
            let has_pending = !s.toasts.is_empty()
                || s.vault_rx.is_some()
                || s.active_hostkey.is_some()
                || !s.hostkey_queue.is_empty()
                || s.active_mfa.is_some()
                || !s.mfa_queue.is_empty()
                || s.pending_resize_deadline.is_some()
                || s.pending_ensure_tab_visible.is_some()
                || s.os_drop_flush_at.is_some()
                || app.get_show_sftp_editor_modal();
            let active_recently = now.duration_since(s.last_activity_at) < Duration::from_millis(400);
            let target_ms = if has_pending || active_recently {
                16
            } else if !s.tabs.is_empty() {
                80
            } else {
                150
            };
            s.tick_interval_ms = target_ms;
            target_ms
        };
        if prev_ms != next_ms {
            if let Some(timer_cb) = timer_weak.upgrade() {
                timer_cb.set_interval(Duration::from_millis(next_ms));
            }
        }
    });

    app.run()?;

    // Hentikan timer, tutup seluruh tab & worker thread Tokio secara teratur,
    // lalu lepaskan window dan kunci single-instance sebelum ExitProcess.
    timer.stop();
    {
        let mut st = state.borrow_mut();
        st.shutdown_cleanly();
    }
    drop(timer);
    drop(app);
    drop(state);
    drop(_instance_guard);
    Ok(())
}

fn center_window_on_monitor(app: &AppWindow) -> bool {
    let mut centered = false;
    let _ = app.window().with_winit_window(|win| {
        let outer = win.outer_size();
        if outer.width == 0 || outer.height == 0 {
            return;
        }
        let mon = win
            .current_monitor()
            .or_else(|| win.primary_monitor())
            .or_else(|| win.available_monitors().next());
        if let Some(mon) = mon {
            let mon_pos = mon.position();
            let mon_size = mon.size();
            if mon_size.width == 0 || mon_size.height == 0 {
                return;
            }
            let x = mon_pos.x + ((mon_size.width as i32 - outer.width as i32) / 2).max(0);
            let y = mon_pos.y + ((mon_size.height as i32 - outer.height as i32) / 2).max(0);
            win.set_outer_position(PhysicalPosition::new(x, y));
            centered = true;
        }
    });
    centered
}

fn live_winit_maximized(win: &slint::Window) -> Option<bool> {
    win.with_winit_window(|w| (!w.is_minimized().unwrap_or(false)).then(|| w.is_maximized()))
        .flatten()
}

fn live_winit_scale_factor(win: &slint::Window) -> f32 {
    win.with_winit_window(|w| w.scale_factor() as f32)
        .unwrap_or_else(|| win.scale_factor())
        .max(0.5)
}

fn wire_callbacks(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_ui_theme(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let next_light = !app.global::<Theme>().get_light_mode();
            app.invoke_apply_color_scheme(next_light);
            let mut s = st.borrow_mut();
            s.store.settings.ui_theme = Some(if next_light { "light" } else { "dark" }.to_string());
            s.term_renderer.theme = if next_light {
                TerminalThemeKind::Light
            } else {
                TerminalThemeKind::GraphiteDark
            };
            s.force_ssh_redraw = true;
            app.set_term_theme_label(s.term_renderer.theme.label().into());
            let _ = s.store.save_settings();
            push_toast(
                &app,
                &mut s,
                "info",
                if next_light { "Light theme enabled." } else { "Dark theme enabled." },
            );
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_apply_reduced_motion_changed(move |reduced| {
            let Some(app) = app_weak.upgrade() else { return; };
            app.invoke_apply_reduced_motion(reduced);
            let mut s = st.borrow_mut();
            push_toast(
                &app,
                &mut s,
                "info",
                if reduced { "Reduced motion enabled (0 ms)." } else { "UI animations enabled." },
            );
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_renderer_pref(move |pref| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mode = parse_renderer_pref(&pref).unwrap_or(RendererMode::SkiaBalanced);
            let norm = mode.as_pref_str();
            app.set_renderer_pref(norm.into());
            let mut s = st.borrow_mut();
            s.store.settings.renderer = Some(norm.to_string());
            let _ = s.store.save_settings();
            let msg = match mode {
                RendererMode::SkiaBalanced => {
                    "Renderer set to Balanced (Skia). Restart Remox to apply."
                }
                RendererMode::SkiaGpu => "Renderer set to GPU (Skia). Restart Remox to apply.",
                RendererMode::Software => {
                    "Renderer set to Low RAM (Software). Restart Remox to apply."
                }
            };
            app.set_status_text(msg.into());
            push_toast(&app, &mut s, "info", msg);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_toolbar_layout(move |layout| {
            let Some(app) = app_weak.upgrade() else { return; };
            let norm = normalize_toolbar_layout(&layout);
            app.set_toolbar_layout(norm.into());
            app.set_toolbar_collapsed(false);
            let mut s = st.borrow_mut();
            s.store.settings.toolbar_layout = Some(norm.to_string());
            let _ = s.store.save_settings();
            s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(60));
            s.pending_ensure_tab_visible = s.active_tab_idx;
            let label = match norm {
                "hud-top" => "Titlebar HUD (Top)",
                "hud-bottom" => "Floating HUD (Bottom)",
                "two-row" => "Two-Row Bar",
                _ => "Inline (Collapsible)",
            };
            push_toast(
                &app,
                &mut s,
                "info",
                format!("Session toolbar layout: {label}."),
            );
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_toolbar_density(move |density| {
            let Some(app) = app_weak.upgrade() else { return; };
            let norm = normalize_toolbar_density(&density);
            app.set_toolbar_density(norm.into());
            app.set_status_pill_expanded(false);
            let mut s = st.borrow_mut();
            s.store.settings.toolbar_density = Some(norm.to_string());
            let _ = s.store.save_settings();
            s.pending_ensure_tab_visible = s.active_tab_idx;
            let label = match norm {
                "adaptive" => "Adaptive (Active Expands)",
                "icon-only" => "Icon-Only",
                _ => "Full (Icon + Text)",
            };
            push_toast(
                &app,
                &mut s,
                "info",
                format!("Toolbar button style: {label}."),
            );
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_toolbar_collapsed(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let next = !app.get_toolbar_collapsed();
            app.set_toolbar_collapsed(next);
            app.set_split_popover_open(false);
            let mut s = st.borrow_mut();
            s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(60));
            s.pending_ensure_tab_visible = s.active_tab_idx;
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_cursor_blink(move |enabled| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.cursor_blink_enabled = enabled;
            s.cursor_blink_start = Instant::now();
            s.last_cursor_overlay = (false, -1, -1, 0, 0, [0, 0, 0]);
            s.store.settings.cursor_blink = Some(enabled);
            let _ = s.store.save_settings();
            app.set_cursor_blink_enabled(enabled);
            push_toast(
                &app,
                &mut s,
                "info",
                if enabled { "Cursor blink enabled." } else { "Cursor blink disabled." },
            );
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_vault_auto_lock(move |mins| {
            let Some(app) = app_weak.upgrade() else { return; };
            let clamped = u32::try_from(mins).unwrap_or(0);
            let mut s = st.borrow_mut();
            s.store.settings.vault_auto_lock_mins = Some(clamped);
            s.last_activity_at = Instant::now();
            let _ = s.store.save_settings();
            app.set_vault_auto_lock_mins(clamped as i32);
            let msg = if clamped == 0 {
                "Vault auto-lock disabled.".to_string()
            } else {
                format!("Vault auto-lock set to {clamped} min.")
            };
            push_toast(&app, &mut s, "info", msg);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_auto_log(move |enabled| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.store.settings.auto_log = Some(enabled);
            let _ = s.store.save_settings();
            app.set_auto_log_enabled(enabled);
            push_toast(
                &app,
                &mut s,
                "info",
                if enabled {
                    "Automatic session logging enabled for new tabs."
                } else {
                    "Automatic session logging disabled for new tabs."
                },
            );
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_log_timestamps(move |enabled| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.store.settings.log_timestamps = Some(enabled);
            let _ = s.store.save_settings();
            app.set_log_timestamps_enabled(enabled);
            push_toast(
                &app,
                &mut s,
                "info",
                if enabled {
                    "Log timestamps enabled."
                } else {
                    "Log timestamps disabled."
                },
            );
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_browse_log_dir(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            if let Some(dir) = pick_folder("Select Session Logs Directory") {
                let mut s = st.borrow_mut();
                let dir_str = dir.to_string_lossy().to_string();
                s.store.settings.log_dir = Some(dir_str.clone());
                let _ = s.store.save_settings();
                app.set_log_dir_text(dir_str.as_str().into());
                push_toast(&app, &mut s, "ok", "Session logs directory updated.");
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_reset_terminal_font(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            apply_terminal_font_zoom(&app, &mut s, 13.0);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_vault_or_creds(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if s.store.vault.unlocked() {
                s.pending_after_unlock = PendingAfterUnlock::None;
                refresh_vault_ui(&app, &s);
                app.set_show_cred_modal(true);
            } else {
                s.pending_after_unlock = PendingAfterUnlock::OpenCredModal;
                app.set_vault_status_msg("".into());
                app.set_show_vault_modal(true);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_modal_closed(move || {
            st.borrow_mut().pending_after_unlock = PendingAfterUnlock::None;
            if let Some(app) = app_weak.upgrade() {
                app.set_vault_master_input("".into());
                app.set_vault_confirm_input("".into());
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_command_palette(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let s = st.borrow();
            app.set_palette_query("".into());
            app.set_palette_selected_idx(0);
            refresh_palette_rows(&app, &s, "");
            app.set_show_command_palette(true);
            app.invoke_focus_palette_search();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_palette_query_changed(move |q| {
            let Some(app) = app_weak.upgrade() else { return; };
            let s = st.borrow();
            app.set_palette_selected_idx(0);
            refresh_palette_rows(&app, &s, q.as_str());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_palette_execute(move |pid| {
            let Some(app) = app_weak.upgrade() else { return; };
            app.set_show_command_palette(false);
            let id = pid.as_str();
            if let Some(sid) = id.strip_prefix("session:") {
                app.invoke_open_session(sid.into());
            } else if let Some(shell_id) = id.strip_prefix("local:") {
                let mut s = st.borrow_mut();
                open_local_terminal_tab(&app, &mut s, shell_id, None);
            } else if id == "action:local_terminal" {
                app.invoke_open_local_terminal_modal();
            } else if id == "action:new_session" {
                app.invoke_open_new_session_editor();
            } else if id == "action:quick_connect" {
                app.set_show_quick_connect(true);
            } else if id == "action:toggle_theme" {
                app.invoke_toggle_ui_theme();
            } else if id == "action:toggle_motion" {
                let next = !app.get_reduced_motion_enabled();
                app.invoke_apply_reduced_motion_changed(next);
            } else if id == "action:renderer_balanced" {
                app.invoke_set_renderer_pref("balanced".into());
            } else if id == "action:renderer_software" {
                app.invoke_set_renderer_pref("software".into());
            } else if id == "action:renderer_gpu" {
                app.invoke_set_renderer_pref("gpu".into());
            } else if id == "action:toolbar_inline" {
                app.invoke_set_toolbar_layout("inline".into());
            } else if id == "action:toolbar_hud_top" {
                app.invoke_set_toolbar_layout("hud-top".into());
            } else if id == "action:toolbar_hud_bottom" {
                app.invoke_set_toolbar_layout("hud-bottom".into());
            } else if id == "action:toolbar_two_row" {
                app.invoke_set_toolbar_layout("two-row".into());
            } else if id == "action:toolbar_density_full" {
                app.invoke_set_toolbar_density("full".into());
            } else if id == "action:toolbar_density_adaptive" {
                app.invoke_set_toolbar_density("adaptive".into());
            } else if id == "action:toolbar_density_icon_only" {
                app.invoke_set_toolbar_density("icon-only".into());
            } else if id == "action:toolbar_toggle_collapse" {
                app.invoke_toggle_toolbar_collapsed();
            } else if id == "action:open_vault" {
                app.invoke_open_vault_or_creds();
            } else if id == "action:import" {
                app.set_show_import_modal(true);
            } else if id == "action:about" {
                app.set_show_about_modal(true);
            } else if id == "action:settings" {
                app.set_settings_active_tab(0);
                app.set_show_settings_modal(true);
            } else if id == "action:toggle_sidebar" {
                app.invoke_toggle_sidebar();
            } else if id == "action:open_logs" {
                let mut s = st.borrow_mut();
                open_session_logs_for_app(&app, &mut s, false);
            } else if id == "action:record_network" {
                let mut s = st.borrow_mut();
                start_active_ssh_logging_with_mode(&app, &mut s, SessionLogMode::NetworkClean);
            } else if id == "action:record_audit" {
                let mut s = st.borrow_mut();
                start_active_ssh_logging_with_mode(&app, &mut s, SessionLogMode::AuditWithTimestamps);
            } else if id == "action:record_stop" {
                let mut s = st.borrow_mut();
                stop_active_ssh_logging(&app, &mut s);
            } else if id == "action:toggle_broadcast" {
                let mut s = st.borrow_mut();
                toggle_broadcast_bar(&app, &mut s);
            } else if id == "action:toggle_split" {
                let mut s = st.borrow_mut();
                toggle_split_view_internal(&app, &mut s);
            } else if id == "action:split_zoom" {
                let mut s = st.borrow_mut();
                if s.split.active {
                    if let Some(tid) = s
                        .active_tab_idx
                        .and_then(|i| s.tabs.get(i))
                        .map(|t| t.tab_id.clone())
                    {
                        s.split.toggle_zoom(&tid);
                        s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(245));
                        s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(250));
                        s.force_ssh_redraw = true;
                        sync_split_ui(&app, &mut s, false);
                    }
                }
            } else if id == "action:broadcast_split_only" {
                let mut s = st.borrow_mut();
                select_broadcast_split_targets(&app, &mut s);
                if !s.broadcast.open {
                    toggle_broadcast_bar(&app, &mut s);
                }
            } else if id == "action:new_tab_find" {
                let mut s = st.borrow_mut();
                if let Some(idx) = s.active_tab_idx {
                    handle_ssh_app_shortcut(&app, &mut s, idx, AppShortcut::Find);
                }
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_dismiss_toast(move |tid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.toasts.retain(|t| t.id != tid);
            sync_toast_model(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_start_window_drag(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let _ = app.window().with_winit_window(|win| {
                let _ = win.drag_window();
            });
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_start_window_resize(move |dir| {
            let Some(app) = app_weak.upgrade() else { return; };
            let rd = match dir {
                0 => ResizeDirection::North,
                1 => ResizeDirection::South,
                2 => ResizeDirection::West,
                3 => ResizeDirection::East,
                4 => ResizeDirection::NorthWest,
                5 => ResizeDirection::NorthEast,
                6 => ResizeDirection::SouthWest,
                _ => ResizeDirection::SouthEast,
            };
            let _ = app.window().with_winit_window(|win| {
                let _ = win.drag_resize_window(rd);
            });
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_window_minimize(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let _ = app.window().with_winit_window(|win| {
                win.set_minimized(true);
            });
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_window_toggle_maximize(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let _ = app.window().with_winit_window(|win| {
                let next = !win.is_maximized();
                win.set_maximized(next);
                app.set_window_maximized(next);
            });
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_window_close(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let resp = request_app_close(&app, &mut st.borrow_mut());
            if matches!(resp, slint::CloseRequestResponse::HideWindow) {
                let _ = app.hide();
                let _ = slint::quit_event_loop();
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.window().on_close_requested(move || {
            let Some(app) = app_weak.upgrade() else {
                let _ = slint::quit_event_loop();
                return slint::CloseRequestResponse::HideWindow;
            };
            let resp = request_app_close(&app, &mut st.borrow_mut());
            if matches!(resp, slint::CloseRequestResponse::HideWindow) {
                let _ = slint::quit_event_loop();
            }
            resp
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_quit_cancel(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            quit_cancel_internal(&app);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_quit_confirm(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            {
                let mut s = st.borrow_mut();
                let s = &mut *s;
                s.quit_confirmed = true;
                app.set_show_quit_modal(false);
                let active = s.active_tab_idx.unwrap_or(0);
                sync_workspace_tabs(&mut s.store, &s.tabs, active);
            }
            let _ = app.hide();
            let _ = slint::quit_event_loop();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_close_ctx(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            st.borrow_mut().ctx_target = CtxTarget::None;
            app.set_ctx_open(false);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_app_menu(move |x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.ctx_target = CtxTarget::AppMenu;
            let items = vec![
                ctx_hdr("IMPORT"),
                ctx_item("app:import", "Import .netshell", "upload", false, false),
                ctx_sep(),
                ctx_hdr("WORKSPACE"),
                ctx_item("app:new_session", "New session", "plus", false, false),
                ctx_item("app:quick_connect", "Quick Connect", "bolt", false, false),
                ctx_item(
                    "app:vault",
                    if s.store.vault.unlocked() { "Credentials" } else { "Unlock Vault" },
                    "key",
                    false,
                    false,
                ),
                ctx_item("app:palette", "Command palette", "search", false, false),
                ctx_item("app:settings", "Settings...", "settings", false, false),
                ctx_item("app:open_logs", "Open session logs folder", "folder", false, false),
                ctx_item(
                    "app:theme",
                    if app.global::<Theme>().get_light_mode() { "Switch to Dark mode" } else { "Switch to Light mode" },
                    "sun",
                    false,
                    false,
                ),
                ctx_sep(),
                ctx_item("app:about", "About Remox", "info", false, false),
            ];
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_session_ctx(move |sid, x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let id = sid.to_string();
            let is_fav = s.store.settings.favorites.iter().any(|f| f == &id);
            let can_split = s.store.find_session(&id).is_some_and(|sess| {
                !sess.conn_type.eq_ignore_ascii_case("rdp")
                    && !sess.conn_type.eq_ignore_ascii_case("vnc")
            });
            s.ctx_target = CtxTarget::Session { id, x, y };
            let mut items = vec![
                ctx_item(
                    "sess:favorite",
                    if is_fav { "Remove from favorites" } else { "Add to favorites" },
                    "none",
                    false,
                    false,
                ),
                ctx_item("sess:connect", "Connect", "play", false, false),
            ];
            if can_split {
                items.push(ctx_item("sess:open_split", "Open in Split View", "grid", false, false));
            }
            items.extend([
                ctx_item("sess:edit", "Edit", "edit", false, false),
                ctx_item("sess:duplicate", "Duplicate", "duplicate", false, false),
                ctx_item("sess:move", "Move to folder", "folder", false, false),
                ctx_sep(),
                ctx_item("sess:delete", "Delete", "trash", true, false),
            ]);
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_sidebar_ctx(move |x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.ctx_target = CtxTarget::SidebarEmpty;
            let items = vec![
                ctx_item("sb:new_folder", "New folder", "folder-plus", false, false),
                ctx_item("sb:new_session", "New session", "plus", false, false),
            ];
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_folder_ctx(move |folder, x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let name = folder.to_string();
            let collapsed = s.store.settings.collapsed_folders.iter().any(|f| f == &name);
            s.ctx_target = CtxTarget::Folder { name };
            let items = vec![
                ctx_item("fld:add", "New session here", "plus", false, false),
                ctx_item("fld:new_folder", "New folder", "folder-plus", false, false),
                ctx_item(
                    "fld:toggle",
                    if collapsed { "Expand folder" } else { "Collapse folder" },
                    "folder",
                    false,
                    false,
                ),
                ctx_sep(),
                ctx_item("fld:rename", "Rename folder", "edit", false, false),
                ctx_item("fld:delete", "Delete folder", "trash", true, false),
            ];
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_tab_ctx(move |idx, x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if idx < 0 || (idx as usize) >= s.tabs.len() {
                return;
            }
            let u_idx = idx as usize;
            let count = s.tabs.len();
            let is_ssh_like = s.tabs[u_idx].is_ssh_like();
            let in_split = s.split.active && s.split.contains(&s.tabs[u_idx].tab_id);
            let split_at_cap = !in_split && s.split.pane_tab_ids.len() >= MAX_SPLIT_PANES;
            s.ctx_target = CtxTarget::Tab { idx: u_idx };
            let mut items = vec![
                ctx_item("tab:newtab", "Open in new tab", "duplicate", false, false),
                ctx_item("tab:reconnect", "Reconnect", "refresh", false, false),
            ];
            if is_ssh_like {
                items.push(ctx_item(
                    "tab:split_toggle",
                    if in_split { "Remove from Split View" } else { "Add to Split View" },
                    "grid",
                    false,
                    split_at_cap,
                ));
            }
            items.extend([
                ctx_sep(),
                ctx_item("tab:close", "Close", "close", true, false),
                ctx_item("tab:close_left", "Close tabs to the left", "left", false, u_idx == 0),
                ctx_item("tab:close_right", "Close tabs to the right", "right", false, u_idx + 1 >= count),
                ctx_item("tab:close_others", "Close other tabs", "close-others", false, count <= 1),
            ]);
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_term_ctx(move |x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(tab_idx) = s.active_tab_idx else { return; };
            let Some(TabRuntime {
                backend: TabBackend::Ssh(ssh),
                ..
            }) = s.tabs.get(tab_idx)
            else {
                return;
            };
            let (has_selection, is_recording) = (
                ssh.selection.is_some_and(|(a, b)| {
                    a != b && !ssh.engine.extract_selection_range(a, b).trim().is_empty()
                }),
                ssh.recording,
            );
            s.ctx_target = CtxTarget::Terminal { tab_idx };
            let items = build_terminal_ctx_items(
                has_selection,
                cfg!(target_os = "macos"),
                is_recording,
            );
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_ctx_action(move |act| {
            let Some(app) = app_weak.upgrade() else { return; };
            let action = act.to_string();
            let target = {
                let mut s = st.borrow_mut();
                let t = s.ctx_target.clone();
                if action != "sess:move" {
                    s.ctx_target = CtxTarget::None;
                    app.set_ctx_open(false);
                }
                t
            };

            match target {
                CtxTarget::AppMenu => match action.as_str() {
                    "app:import" => app.set_show_import_modal(true),
                    "app:new_session" => app.invoke_open_new_session_editor(),
                    "app:quick_connect" => app.set_show_quick_connect(true),
                    "app:vault" => app.invoke_open_vault_or_creds(),
                    "app:palette" => app.invoke_open_command_palette(),
                    "app:settings" => {
                        app.set_settings_active_tab(0);
                        app.set_show_settings_modal(true);
                    }
                    "app:open_logs" => open_session_logs_for_app(&app, &mut st.borrow_mut(), false),
                    "app:theme" => app.invoke_toggle_ui_theme(),
                    "app:about" => app.set_show_about_modal(true),
                    _ => {}
                },
                CtxTarget::SidebarEmpty => match action.as_str() {
                    "sb:new_folder" => {
                        let mut s = st.borrow_mut();
                        open_folder_modal(&app, &mut s, "new", "", false);
                    }
                    "sb:new_session" => app.invoke_open_new_session_editor(),
                    _ => {}
                },
                CtxTarget::Session { id, x, y } => match action.as_str() {
                    "sess:favorite" => app.invoke_toggle_favorite(id.into()),
                    "sess:connect" => app.invoke_open_session(id.into()),
                    "sess:open_split" => {
                        let mut s = st.borrow_mut();
                        open_session_in_split_internal(&app, &mut s, &id);
                    }
                    "sess:edit" => app.invoke_open_edit_session_editor(id.into()),
                    "sess:duplicate" => {
                        let mut s = st.borrow_mut();
                        match s.store.duplicate_session(&id) {
                            Ok(copy) => {
                                refresh_sidebar_model(&app, &s);
                                let msg = format!("Profile '{}' duplicated.", copy.name);
                                app.set_status_text(msg.as_str().into());
                                push_toast(&app, &mut s, "ok", msg);
                            }
                            Err(e) => app.set_status_text(e.into()),
                        }
                    }
                    "sess:move" => {
                        let mut s = st.borrow_mut();
                        let folders = s.store.all_folder_names();
                        s.ctx_target = CtxTarget::MoveFolder { id };
                        let mut items = vec![
                            ctx_hdr("MOVE TO"),
                            ctx_item("mv:", "No folder", "folder", false, false),
                        ];
                        for f in folders {
                            items.push(ctx_item(&format!("mv:{f}"), &f, "folder", false, false));
                        }
                        app.set_ctx_items(ModelRc::new(VecModel::from(items)));
                        app.set_ctx_x(x);
                        app.set_ctx_y(y);
                        app.set_ctx_open(true);
                    }
                    "sess:delete" => {
                        let mut s = st.borrow_mut();
                        match s.store.delete_session(&id) {
                            Ok(true) => {
                                refresh_sidebar_model(&app, &s);
                                app.set_status_text("Session profile deleted.".into());
                                push_toast(&app, &mut s, "info", "Session profile deleted.");
                            }
                            Ok(false) => app.set_status_text("Profile not found.".into()),
                            Err(e) => app.set_status_text(e.into()),
                        }
                    }
                    _ => {}
                },
                CtxTarget::MoveFolder { id } => {
                    if let Some(dest) = action.strip_prefix("mv:") {
                        let mut s = st.borrow_mut();
                        match s.store.move_session_to_folder(&id, dest) {
                            Ok(true) => {
                                refresh_sidebar_model(&app, &s);
                                let msg = if dest.is_empty() {
                                    "Session moved to root.".to_string()
                                } else {
                                    format!("Session moved to '{dest}'.")
                                };
                                app.set_status_text(msg.as_str().into());
                                push_toast(&app, &mut s, "ok", msg);
                            }
                            Ok(false) => {}
                            Err(e) => app.set_status_text(e.into()),
                        }
                    }
                }
                CtxTarget::Folder { name } => match action.as_str() {
                    "fld:add" => {
                        app.invoke_open_new_session_editor();
                        app.set_se_folder(name.into());
                    }
                    "fld:new_folder" => {
                        let mut s = st.borrow_mut();
                        open_folder_modal(&app, &mut s, "new", "", false);
                    }
                    "fld:toggle" => app.invoke_toggle_folder(name.into()),
                    "fld:rename" => {
                        let mut s = st.borrow_mut();
                        open_folder_modal(&app, &mut s, "rename", &name, false);
                    }
                    "fld:delete" => {
                        let mut s = st.borrow_mut();
                        open_folder_modal(&app, &mut s, "delete", &name, false);
                    }
                    _ => {}
                },
                CtxTarget::Tab { idx } => match action.as_str() {
                    "tab:newtab" => app.invoke_duplicate_tab(idx as i32),
                    "tab:split_toggle" => {
                        let mut s = st.borrow_mut();
                        if let Some(tid) = s.tabs.get(idx).map(|t| t.tab_id.clone()) {
                            toggle_split_candidate_internal(&app, &mut s, &tid);
                        }
                    }
                    "tab:reconnect" => {
                        let mut s = st.borrow_mut();
                        if idx < s.tabs.len() {
                            select_tab_internal(&app, &mut s, idx);
                            reconnect_active_tab_internal(&app, &mut s);
                        }
                    }
                    "tab:close" => app.invoke_close_tab(idx as i32),
                    "tab:close_left" => {
                        let mut s = st.borrow_mut();
                        for i in (0..idx).rev() {
                            close_tab_internal(&app, &mut s, i);
                        }
                    }
                    "tab:close_right" => {
                        let mut s = st.borrow_mut();
                        let len = s.tabs.len();
                        for i in ((idx + 1)..len).rev() {
                            close_tab_internal(&app, &mut s, i);
                        }
                    }
                    "tab:close_others" => {
                        let mut s = st.borrow_mut();
                        let len = s.tabs.len();
                        for i in (0..len).rev() {
                            if i != idx {
                                close_tab_internal(&app, &mut s, i);
                            }
                        }
                    }
                    _ => {}
                },
                CtxTarget::Terminal { tab_idx } => match action.as_str() {
                    "term:copy" => {
                        {
                            let mut s = st.borrow_mut();
                            let copied = match s.tabs.get(tab_idx) {
                                Some(TabRuntime {
                                    backend: TabBackend::Ssh(ssh),
                                    ..
                                }) => ssh
                                    .selection
                                    .map(|(a, b)| ssh.engine.extract_selection_range(a, b).trim_end().to_string()),
                                _ => None,
                            };
                            if let Some(trimmed) = copied {
                                copy_terminal_text_with_toast(&app, &mut s, &trimmed);
                            }
                        }
                        app.invoke_focus_active_stage();
                    }
                    "term:paste" => {
                        {
                            let mut s = st.borrow_mut();
                            let is_terminal = matches!(
                                s.tabs.get(tab_idx),
                                Some(TabRuntime {
                                    backend: TabBackend::Ssh(_),
                                    ..
                                })
                            );
                            if is_terminal {
                                handle_ssh_app_shortcut(&app, &mut s, tab_idx, AppShortcut::Paste);
                            }
                        }
                        if !app.get_show_paste_modal() {
                            app.invoke_focus_active_stage();
                        }
                    }
                    "term:select_all" => {
                        {
                            let mut s = st.borrow_mut();
                            if let Some(TabRuntime {
                                backend: TabBackend::Ssh(ssh),
                                ..
                            }) = s.tabs.get_mut(tab_idx)
                            {
                                let snap = ssh.engine.snapshot_arc();
                                if let Some(((_, r0), (c1, r1))) =
                                    terminal_select_all_bounds(snap.cols, snap.rows)
                                {
                                    let top_line = -(snap.history_size as i32) + (r0 as i32);
                                    let bot_line = r1 as i32;
                                    ssh.selection = Some(((0, top_line), (c1, bot_line)));
                                    ssh.selection_anchor = Some((0, top_line));
                                    ssh.dragging = false;
                                    ssh.drag_pointer_norm = None;
                                    s.force_ssh_redraw = true;
                                    app.set_status_text("Selected entire terminal buffer.".into());
                                }
                            }
                        }
                        app.invoke_focus_active_stage();
                    }
                    "term:find" => {
                        app.set_find_open(true);
                    }
                    "term:clear" => {
                        {
                            let mut s = st.borrow_mut();
                            if let Some(TabRuntime {
                                backend: TabBackend::Ssh(ssh),
                                ..
                            }) = s.tabs.get_mut(tab_idx)
                            {
                                ssh.engine.reset();
                                ssh.selection = None;
                                ssh.selection_anchor = None;
                                ssh.last_term_click = None;
                                ssh.dragging = false;
                                ssh.drag_pointer_norm = None;
                            }
                            s.find_matches_cache.clear();
                            app.set_find_count_text("0 matches".into());
                            s.force_ssh_redraw = true;
                            app.set_status_text("Terminal screen cleared.".into());
                        }
                        app.invoke_focus_active_stage();
                    }
                    "term:record_network" => {
                        {
                            let mut s = st.borrow_mut();
                            select_tab_internal(&app, &mut s, tab_idx);
                            start_active_ssh_logging_with_mode(
                                &app,
                                &mut s,
                                SessionLogMode::NetworkClean,
                            );
                        }
                        app.invoke_focus_active_stage();
                    }
                    "term:record_audit" => {
                        {
                            let mut s = st.borrow_mut();
                            select_tab_internal(&app, &mut s, tab_idx);
                            start_active_ssh_logging_with_mode(
                                &app,
                                &mut s,
                                SessionLogMode::AuditWithTimestamps,
                            );
                        }
                        app.invoke_focus_active_stage();
                    }
                    "term:record_stop" => {
                        {
                            let mut s = st.borrow_mut();
                            select_tab_internal(&app, &mut s, tab_idx);
                            stop_active_ssh_logging(&app, &mut s);
                        }
                        app.invoke_focus_active_stage();
                    }
                    _ => {}
                },
                CtxTarget::RdpKeysMenu => {
                    let mut s = st.borrow_mut();
                    match action.as_str() {
                        "rdp_key:cad" => send_rdp_chord(&app, &s, RdpKeyChord::CtrlAltDel, "Ctrl+Alt+Del"),
                        "rdp_key:cse" => send_rdp_chord(&app, &s, RdpKeyChord::CtrlShiftEsc, "Ctrl+Shift+Esc"),
                        "rdp_key:win" => send_rdp_chord(&app, &s, RdpKeyChord::WinKey, "Windows key"),
                        "rdp_key:alttab" => send_rdp_chord(&app, &s, RdpKeyChord::AltTab, "Alt+Tab"),
                        "rdp_key:prtsc" => send_rdp_chord(&app, &s, RdpKeyChord::PrintScreen, "Print Screen"),
                        "rdp_clip:sync" => {
                            if sync_clipboard_to_active_rdp(&mut s, true) {
                                app.set_status_text("Local clipboard synced to desktop session.".into());
                                push_toast(&app, &mut s, "ok", "Clipboard synced to session.");
                            } else {
                                push_toast(&app, &mut s, "info", "Clipboard is empty, view-only, or clipboard sharing is disabled.");
                            }
                        }
                        "rdp_clip:pull" => {
                            if let Some(TabRuntime {
                                session,
                                backend: TabBackend::Rdp(rdp),
                                ..
                            }) = s.active_tab_idx.and_then(|i| s.tabs.get(i))
                            {
                                if session.rdp_clipboard {
                                    if let Some(h) = &rdp.handle {
                                        h.send(RdpCommand::PullRemoteClipboardFiles);
                                    }
                                } else {
                                    push_toast(&app, &mut s, "info", "RDP clipboard sharing is disabled.");
                                }
                            }
                        }
                        "rdp_view:smart_sizing" => {
                            toggle_active_rdp_smart_sizing(&app, &mut s);
                        }
                        "vnc_scale:fit" => {
                            set_active_vnc_scaling_mode(&app, &mut s, "fit");
                        }
                        "vnc_scale:actual" => {
                            set_active_vnc_scaling_mode(&app, &mut s, "actual");
                        }
                        "vnc_scale:remote" => {
                            set_active_vnc_scaling_mode(&app, &mut s, "remote");
                        }
                        "vnc_view:view_only" => {
                            toggle_active_vnc_view_only(&app, &mut s);
                        }
                        "rdp_view:fit_now" => {
                            send_active_rdp_resize_now(&app, &mut s);
                        }
                        _ => {}
                    }
                }
                CtxTarget::SftpOverflow => {
                    sftp_handle_ctx_action(&app, &st, &action, None);
                }
                CtxTarget::SftpPaneMenu { pane } => {
                    sftp_handle_ctx_action(&app, &st, &action, Some((pane, String::new(), false, String::new())));
                }
                CtxTarget::SftpRow { pane, path, is_dir, is_drive, name } => {
                    let _ = is_drive;
                    sftp_handle_ctx_action(&app, &st, &action, Some((pane, path, is_dir, name)));
                }
                CtxTarget::SftpEmpty { pane } => {
                    sftp_handle_ctx_action(&app, &st, &action, Some((pane, String::new(), false, String::new())));
                }
                CtxTarget::None => {}
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_sidebar(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let open = !app.get_sidebar_open();
            app.set_sidebar_open(open);
            let mut s = st.borrow_mut();
            s.store.workspace.sidebar_hidden = !open;
            let _ = s.store.save_workspace();
            s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(250));
            s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(260));
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_focus_mode(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let next = !app.get_focus_mode();
            app.set_focus_mode(next);
            let mut s = st.borrow_mut();
            s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(250));
            s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(260));
            app.invoke_focus_active_stage();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_details(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let next = !app.get_details_hidden();
            app.set_details_hidden(next);
            let mut s = st.borrow_mut();
            s.store.workspace.details_hidden = next;
            let _ = s.store.save_workspace();
            s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(120));
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_filter_changed(move |_f| {
            let Some(app) = app_weak.upgrade() else { return; };
            refresh_sidebar_model(&app, &st.borrow());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_search_changed(move |_q| {
            let Some(app) = app_weak.upgrade() else { return; };
            refresh_sidebar_model(&app, &st.borrow());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_folder(move |folder| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.store.toggle_folder(folder.as_str());
            refresh_sidebar_model(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_favorite(move |id| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Err(e) = s.store.toggle_favorite(id.as_str()) {
                app.set_status_text(e.into());
            }
            refresh_sidebar_model(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_session(move |sid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(sess) = s.store.find_session(sid.as_str()).cloned() else {
                app.set_status_text("Session profile not found.".into());
                return;
            };
            open_session_in_new_tab(&app, &mut s, sess, None);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_local_terminal_modal(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            ensure_local_shells(&mut s);
            refresh_local_shells_model(&app, &s);
            app.set_show_local_terminal_modal(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_refresh_local_shells(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.local_shells = detect_available_shells();
            refresh_local_shells_model(&app, &s);
            let count = s.local_shells.len();
            push_toast(
                &app,
                &mut s,
                "info",
                format!("Detected {count} local shell(s)."),
            );
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_browse_local_cwd(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            if let Some(dir) = pick_folder("Select starting directory") {
                app.set_local_cwd_input(dir.to_string_lossy().as_ref().into());
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_launch_local_shell(move |shell_id| {
            let Some(app) = app_weak.upgrade() else { return; };
            let cwd_raw = app.get_local_cwd_input().to_string();
            let cwd_opt = if cwd_raw.trim().is_empty() {
                None
            } else {
                Some(cwd_raw.trim())
            };
            app.set_show_local_terminal_modal(false);
            let mut s = st.borrow_mut();
            open_local_terminal_tab(&app, &mut s, shell_id.as_str(), cwd_opt);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_new_session_editor(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            open_new_session_editor_internal(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_edit_session_editor(move |sid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            open_edit_session_editor_internal(&app, &mut s, sid.as_str(), 0);
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_scan_serial_ports(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let count = refresh_serial_port_options(&app);
            app.set_status_text(format!("Detected {count} serial port(s).").into());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_request_new_folder_from_editor(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            open_folder_modal(&app, &mut s, "new", "", true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_submit_folder_modal(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let mode = app.get_folder_modal_mode().to_string();
            let target = app.get_folder_modal_target().to_string();
            let raw_input = app.get_folder_modal_input().to_string();
            let assign_to_editor = s.folder_modal_assign_to_editor;

            match mode.as_str() {
                "new" => match s.store.create_folder(&raw_input) {
                    Ok(created) => {
                        app.set_folder_modal_error("".into());
                        app.set_show_folder_modal(false);
                        s.folder_modal_assign_to_editor = false;
                        if assign_to_editor {
                            app.set_se_folder(created.as_str().into());
                            app.set_se_folder_picker_open(false);
                        }
                        refresh_sidebar_model(&app, &s);
                        let msg = format!("Folder '{created}' created.");
                        app.set_status_text(msg.as_str().into());
                        push_toast(&app, &mut s, "ok", msg);
                    }
                    Err(e) => app.set_folder_modal_error(e.into()),
                },
                "rename" => match s.store.rename_folder(&target, &raw_input) {
                    Ok((renamed, count)) => {
                        app.set_folder_modal_error("".into());
                        app.set_show_folder_modal(false);
                        for tab in &mut s.tabs {
                            if tab.session.folder.trim() == target.trim() {
                                tab.session.folder = renamed.clone();
                            }
                        }
                        if app.get_show_session_editor()
                            && app.get_se_folder().as_str().trim() == target.trim()
                        {
                            app.set_se_folder(renamed.as_str().into());
                        }
                        refresh_sidebar_model(&app, &s);
                        let msg = format!("Folder renamed to '{renamed}' ({count} session(s)).");
                        app.set_status_text(msg.as_str().into());
                        push_toast(&app, &mut s, "ok", msg);
                    }
                    Err(e) => app.set_folder_modal_error(e.into()),
                },
                "delete" => match s.store.delete_folder(&target) {
                    Ok(moved) => {
                        app.set_folder_modal_error("".into());
                        app.set_show_folder_modal(false);
                        for tab in &mut s.tabs {
                            if tab.session.folder.trim() == target.trim() {
                                tab.session.folder.clear();
                            }
                        }
                        if app.get_show_session_editor()
                            && app.get_se_folder().as_str().trim() == target.trim()
                        {
                            app.set_se_folder("".into());
                        }
                        refresh_sidebar_model(&app, &s);
                        let msg = if moved > 0 {
                            format!("Folder '{target}' deleted ({moved} session(s) moved to Root).")
                        } else {
                            format!("Folder '{target}' deleted.")
                        };
                        app.set_status_text(msg.as_str().into());
                        push_toast(&app, &mut s, "info", msg);
                    }
                    Err(e) => app.set_folder_modal_error(e.into()),
                },
                _ => {}
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_credentials_drawer(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let next = !app.get_credentials_collapsed();
            app.set_credentials_collapsed(next);
            let mut s = st.borrow_mut();
            s.store.settings.credentials_collapsed = next;
            let _ = s.store.save_settings();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_restore_workspace(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let ids = s.store.workspace.sessions.clone();
            let target_active = s.store.workspace.active;
            if ids.is_empty() {
                app.set_recovery_dismissed(true);
                return;
            }
            let needs_vault = ids.iter().any(|sid| {
                s.store
                    .find_session(sid)
                    .is_some_and(|sess| s.store.session_needs_vault_unlock(sess))
            });
            if needs_vault {
                s.pending_after_unlock = PendingAfterUnlock::RestoreWorkspace {
                    ids,
                    active: target_active,
                };
                app.set_vault_status_msg(
                    "Unlock Credential Vault to restore your previous sessions.".into(),
                );
                app.set_show_vault_modal(true);
                return;
            }
            restore_workspace_sessions(&app, &mut s, ids, target_active);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_dismiss_workspace(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            app.set_recovery_dismissed(true);
            let mut s = st.borrow_mut();
            s.store.workspace.sessions.clear();
            s.store.workspace.active = 0;
            let _ = s.store.save_workspace();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_select_tab(move |idx| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if idx >= 0 && (idx as usize) < s.tabs.len() {
                select_tab_internal(&app, &mut s, idx as usize);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_close_tab(move |idx| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            close_tab_internal(&app, &mut s, idx as usize);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_duplicate_tab(move |idx| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(tab) = s.tabs.get(idx as usize) {
                let sess = tab.session.clone();
                open_session_in_new_tab(&app, &mut s, sess, None);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_reconnect_active_tab(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            reconnect_active_tab_internal(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_cycle_terminal_theme(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.term_renderer.theme = s.term_renderer.theme.next();
            s.force_ssh_redraw = true;
            let label = s.term_renderer.theme.label().to_string();
            app.set_term_theme_label(label.as_str().into());
            if app.global::<Theme>().get_light_mode() {
                s.store.settings.light_terminal_theme = Some(label);
            } else {
                s.store.settings.dark_terminal_theme = Some(label);
            }
            let _ = s.store.save_settings();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_adjust_terminal_font(move |delta| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let next_pt = s.term_renderer.font_size_pt + (delta as f32);
            apply_terminal_font_zoom(&app, &mut s, next_pt);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_active_recording(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            toggle_active_ssh_logging(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_session_logs(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            open_session_logs_for_app(&app, &mut s, true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_update_find_query(move |q| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.find_query = q.to_string();
            recompute_find_matches(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_close_find_bar(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            app.set_find_open(false);
            app.set_find_query("".into());
            let mut s = st.borrow_mut();
            s.find_query.clear();
            s.find_matches_cache.clear();
            s.force_ssh_redraw = true;
            app.set_find_count_text("0 matches".into());
            app.invoke_focus_active_stage();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_send_snippet(move |cmd| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(active_idx) = s.active_tab_idx {
                if matches!(s.tabs.get(active_idx).map(|t| &t.backend), Some(TabBackend::Ssh(_))) {
                    let bytes = normalize_terminal_line_endings(cmd.as_str()).into_bytes();
                    send_live_or_active_bytes(&mut s, active_idx, bytes);
                    app.invoke_focus_active_stage();
                }
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_rdp_send_cad(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let s = st.borrow();
            send_rdp_chord(&app, &s, RdpKeyChord::CtrlAltDel, "Ctrl+Alt+Del");
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_rdp_keys_menu(move |x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.ctx_target = CtxTarget::RdpKeysMenu;
            let (is_vnc, clip_enabled, smart_sizing, scaling_mode, view_only) = s
                .active_tab_idx
                .and_then(|i| s.tabs.get(i))
                .map(|t| match &t.backend {
                    TabBackend::Rdp(rdp) => {
                        (false, t.session.rdp_clipboard, rdp.smart_sizing, String::new(), false)
                    }
                    TabBackend::Vnc(vnc) => (
                        true,
                        vnc.enable_clipboard && !vnc.view_only,
                        vnc.smart_sizing,
                        vnc.scaling_mode.clone(),
                        vnc.view_only,
                    ),
                    _ => (false, false, true, String::new(), false),
                })
                .unwrap_or((false, false, true, String::new(), false));
            let mut items = vec![
                ctx_hdr(if is_vnc { "SEND KEYS TO VNC" } else { "SEND KEYS TO RDP" }),
                ctx_item("rdp_key:cad", "Ctrl + Alt + Del", "keyboard", false, view_only),
                ctx_item("rdp_key:cse", "Ctrl + Shift + Esc (Task Manager)", "keyboard", false, view_only),
                ctx_item("rdp_key:win", "Windows / Super key", "keyboard", false, view_only),
                ctx_item("rdp_key:alttab", "Alt + Tab", "keyboard", false, view_only),
                ctx_item("rdp_key:prtsc", "Print Screen", "keyboard", false, view_only),
                ctx_sep(),
                ctx_item("rdp_clip:sync", "Sync local clipboard now", "duplicate", false, !clip_enabled),
            ];
            if !is_vnc {
                items.push(ctx_item("rdp_clip:pull", "Pull RDP clipboard files", "duplicate", false, !clip_enabled));
            }
            items.push(ctx_sep());
            if is_vnc {
                let mark = |active: bool, label: &str| {
                    if active {
                        format!("{label} (Active)")
                    } else {
                        label.to_string()
                    }
                };
                items.push(ctx_item("vnc_scale:fit", &mark(scaling_mode == "fit", "Scale to fit window"), "focus", false, false));
                items.push(ctx_item("vnc_scale:actual", &mark(scaling_mode == "actual", "Actual size (1:1)"), "focus", false, false));
                items.push(ctx_item("vnc_scale:remote", &mark(scaling_mode == "remote", "Resize remote desktop"), "focus", false, false));
                items.push(ctx_item(
                    "vnc_view:view_only",
                    if view_only {
                        "View-only mode: On"
                    } else {
                        "View-only mode: Off"
                    },
                    "lock",
                    false,
                    false,
                ));
            } else {
                items.push(ctx_item(
                    "rdp_view:smart_sizing",
                    if smart_sizing {
                        "Smart sizing (Fit): On"
                    } else {
                        "Smart sizing (Fit): Off"
                    },
                    "focus",
                    false,
                    false,
                ));
            }
            items.push(ctx_item("rdp_view:fit_now", "Resize desktop to window now", "refresh", false, false));
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    wire_stage_pointer_callbacks(app, state);
    wire_modal_callbacks(app, state);
}

fn wire_stage_pointer_callbacks(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    {
        let st = Rc::clone(state);
        app.on_ssh_pointer_down(move |nx, ny| {
            let mut s = st.borrow_mut();
            let (pw, ph) = s.last_ssh_phys;
            let Some(idx) = s.active_tab_idx else { return; };
            handle_tab_pointer_down(&mut s, idx, nx, ny, pw, ph);
        });
    }

    {
        let st = Rc::clone(state);
        app.on_ssh_pointer_move(move |nx, ny| {
            let mut s = st.borrow_mut();
            let (pw, ph) = s.last_ssh_phys;
            let Some(idx) = s.active_tab_idx else { return; };
            handle_tab_pointer_move(&mut s, idx, nx, ny, pw, ph);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_ssh_pointer_up(move |nx, ny| {
            let mut s = st.borrow_mut();
            let (pw, ph) = s.last_ssh_phys;
            let Some(idx) = s.active_tab_idx else { return; };
            handle_tab_pointer_up(app_weak.upgrade().as_ref(), &mut s, idx, nx, ny, pw, ph);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_ssh_scroll(move |delta_y| {
            let mut s = st.borrow_mut();
            let Some(idx) = s.active_tab_idx else { return; };
            handle_tab_scroll(app_weak.upgrade().as_ref(), &mut s, idx, delta_y);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_split_view(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            toggle_split_view_internal(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_split_preset(move |preset| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.split.preset = SplitLayoutPreset::from_str(preset.as_str());
            s.split.zoomed_tab_id = None;
            if s.split.active {
                s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(245));
                s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(250));
                s.force_ssh_redraw = true;
            }
            sync_split_ui(&app, &mut s, false);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_split_candidate(move |tid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            toggle_split_candidate_internal(&app, &mut s, tid.as_str());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_split_select_all(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            activate_auto_split(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_split_exit(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            begin_exit_split_view(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_split_focus_pane(move |slot_idx| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(tab_idx) = split_slot_tab_index(&s, slot_idx) {
                if s.active_tab_idx != Some(tab_idx) {
                    select_tab_internal(&app, &mut s, tab_idx);
                }
            }
        });
    }

    {
        let st = Rc::clone(state);
        let app_weak = app.as_weak();
        app.on_split_pane_pointer_down(move |slot_idx, nx, ny| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(tab_idx) = split_slot_tab_index(&s, slot_idx) else { return; };
            let (pw, ph) = split_pane_phys_for_slot(&app, &s, slot_idx as usize);
            handle_tab_pointer_down(&mut s, tab_idx, nx, ny, pw, ph);
        });
    }

    {
        let st = Rc::clone(state);
        let app_weak = app.as_weak();
        app.on_split_pane_pointer_move(move |slot_idx, nx, ny| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(tab_idx) = split_slot_tab_index(&s, slot_idx) else { return; };
            let (pw, ph) = split_pane_phys_for_slot(&app, &s, slot_idx as usize);
            handle_tab_pointer_move(&mut s, tab_idx, nx, ny, pw, ph);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_split_pane_pointer_up(move |slot_idx, nx, ny| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(tab_idx) = split_slot_tab_index(&s, slot_idx) else { return; };
            let (pw, ph) = split_pane_phys_for_slot(&app, &s, slot_idx as usize);
            handle_tab_pointer_up(Some(&app), &mut s, tab_idx, nx, ny, pw, ph);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_split_pane_ctx(move |slot_idx, x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(tab_idx) = split_slot_tab_index(&s, slot_idx) else { return; };
            if s.active_tab_idx != Some(tab_idx) {
                select_tab_internal(&app, &mut s, tab_idx);
            }
            let Some(TabRuntime {
                backend: TabBackend::Ssh(ssh),
                ..
            }) = s.tabs.get(tab_idx)
            else {
                return;
            };
            let (has_selection, is_recording) = (
                ssh.selection.is_some_and(|(a, b)| {
                    a != b && !ssh.engine.extract_selection_range(a, b).trim().is_empty()
                }),
                ssh.recording,
            );
            s.ctx_target = CtxTarget::Terminal { tab_idx };
            let items = build_terminal_ctx_items(
                has_selection,
                cfg!(target_os = "macos"),
                is_recording,
            );
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_split_pane_scroll(move |slot_idx, delta_y| {
            let mut s = st.borrow_mut();
            let Some(tab_idx) = split_slot_tab_index(&s, slot_idx) else { return; };
            handle_tab_scroll(app_weak.upgrade().as_ref(), &mut s, tab_idx, delta_y);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_split_toggle_zoom(move |tid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.split.toggle_zoom(tid.as_str());
            s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(245));
            s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(250));
            s.force_ssh_redraw = true;
            sync_split_ui(&app, &mut s, false);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_split_remove_pane(move |tid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            remove_split_pane_internal(&app, &mut s, tid.as_str());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_rdp_smart_sizing(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            toggle_active_rdp_smart_sizing(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_vnc_view_only(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            toggle_active_vnc_view_only(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_rdp_pointer_move(move |nx, ny| {
            let Some(app) = app_weak.upgrade() else { return; };
            let stage_w = app.get_stage_w();
            let stage_h = app.get_stage_h();
            let mut s = st.borrow_mut();
            let Some(idx) = s.active_tab_idx else { return; };
            match s.tabs.get_mut(idx).map(|t| &mut t.backend) {
                Some(TabBackend::Rdp(rdp)) => {
                    let (rw, rh) = rdp.framebuffer.dimensions();
                    let (x, y) = map_rdp_pointer_coords(
                        nx,
                        ny,
                        stage_w,
                        stage_h,
                        rw,
                        rh,
                        rdp.smart_sizing,
                    );
                    rdp.cursor = (x, y);
                    if let Some(h) = &rdp.handle {
                        h.send(RdpCommand::MouseMove { x, y });
                    }
                }
                Some(TabBackend::Vnc(vnc)) => {
                    let (rw, rh) = vnc.framebuffer.dimensions();
                    let (x, y) = map_rdp_pointer_coords(
                        nx,
                        ny,
                        stage_w,
                        stage_h,
                        rw,
                        rh,
                        vnc.smart_sizing,
                    );
                    vnc.cursor = (x, y);
                    if !vnc.view_only {
                        if let Some(h) = &vnc.handle {
                            h.send(VncCommand::MouseMove { x, y });
                        }
                    }
                }
                _ => {}
            }
        });
    }

    {
        let st = Rc::clone(state);
        app.on_rdp_pointer_button(move |btn, pressed| {
            let mut s = st.borrow_mut();
            if pressed {
                sync_clipboard_to_active_rdp(&mut s, false);
            }
            if let Some(tab) = s.active_tab_idx.and_then(|i| s.tabs.get(i)) {
                match &tab.backend {
                    TabBackend::Rdp(rdp) => {
                        if let Some(h) = &rdp.handle {
                            h.send(RdpCommand::MouseButton {
                                button: btn.clamp(0, 2) as u8,
                                pressed,
                            });
                        }
                    }
                    TabBackend::Vnc(vnc) => {
                        if !vnc.view_only {
                            if let Some(h) = &vnc.handle {
                                h.send(VncCommand::MouseButton {
                                    button: btn.clamp(0, 2) as u8,
                                    pressed,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    }

    {
        let st = Rc::clone(state);
        app.on_rdp_pointer_wheel(move |dx, dy| {
            let s = st.borrow();
            if let Some(tab) = s.active_tab_idx.and_then(|i| s.tabs.get(i)) {
                match &tab.backend {
                    TabBackend::Rdp(rdp) => {
                        if let Some(h) = &rdp.handle {
                            if dy.abs() > 0.01 {
                                h.send(RdpCommand::MouseWheel {
                                    vertical: true,
                                    delta: (dy * 10.0).clamp(-360.0, 360.0) as i16,
                                });
                            }
                            if dx.abs() > 0.01 {
                                h.send(RdpCommand::MouseWheel {
                                    vertical: false,
                                    delta: (dx * 10.0).clamp(-360.0, 360.0) as i16,
                                });
                            }
                        }
                    }
                    TabBackend::Vnc(vnc) => {
                        if !vnc.view_only {
                            if let Some(h) = &vnc.handle {
                                if dy.abs() > 0.01 {
                                    let ticks = (dy.abs() / 40.0).round().clamp(1.0, 3.0) as i16
                                        * if dy > 0.0 { 1 } else { -1 };
                                    h.send(VncCommand::MouseWheel {
                                        vertical: true,
                                        delta: ticks,
                                    });
                                }
                                if dx.abs() > 0.01 {
                                    let ticks = (dx.abs() / 40.0).round().clamp(1.0, 3.0) as i16
                                        * if dx > 0.0 { 1 } else { -1 };
                                    h.send(VncCommand::MouseWheel {
                                        vertical: false,
                                        delta: ticks,
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    }
}

fn wire_modal_callbacks(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_submit_quick_connect(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let proto = app.get_qc_proto().to_string();
            let raw_conn = {
                let c = app.get_qc_conn().trim().to_string();
                if c.is_empty() {
                    app.get_qc_host().trim().to_string()
                } else {
                    c
                }
            };
            let port_str = app.get_qc_port().to_string();
            let (parsed_user, host, port_num) =
                parse_quick_connect_target(&raw_conn, &proto, &port_str);
            let explicit_user = app.get_qc_user().trim().to_string();
            let user = if !parsed_user.is_empty() {
                parsed_user
            } else {
                explicit_user
            };
            let pw = Zeroizing::new(app.get_qc_password().to_string());
            let cred_id = app.get_qc_cred_id().trim().to_string();
            let save_profile = app.get_qc_save();
            let save_name = app.get_qc_save_name().trim().to_string();

            if host.is_empty() {
                let msg = if proto.eq_ignore_ascii_case("serial") {
                    "COM port / serial path is required."
                } else {
                    "Quick Connect host is required."
                };
                app.set_qc_error_msg(msg.into());
                app.set_status_text(msg.into());
                return;
            }

            let mut sess = AppDataStore::blank_session(&proto);
            if proto.eq_ignore_ascii_case("serial") {
                sess.serial_port = host.clone();
                sess.baud = port_num.max(1);
                sess.port = 22;
            } else {
                sess.host = host.clone();
                sess.port = port_num;
            }
            sess.username = user.clone();
            sess.credential_id = cred_id;
            sess.name = if !save_name.is_empty() {
                save_name
            } else if user.is_empty() {
                if proto.eq_ignore_ascii_case("serial") {
                    host.clone()
                } else {
                    format!("{host}:{port_num}")
                }
            } else {
                format!("{user}@{host}")
            };

            let mut s = st.borrow_mut();
            if save_profile {
                let pw_opt = if pw.is_empty() { None } else { Some(pw.as_str()) };
                match s.store.upsert_session(sess.clone(), pw_opt) {
                    Ok(saved) => {
                        sess = saved;
                        refresh_sidebar_model(&app, &s);
                        push_toast(&app, &mut s, "ok", format!("Profile '{}' saved.", sess.name));
                    }
                    Err(e) => {
                        app.set_qc_error_msg(e.as_str().into());
                        app.set_status_text(e.into());
                        return;
                    }
                }
            }
            app.set_qc_error_msg("".into());
            app.set_qc_password("".into());
            app.set_qc_save_name("".into());
            app.set_show_quick_connect(false);
            open_session_in_new_tab(&app, &mut s, sess, Some(pw));
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_save_session_editor(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            save_session_editor_internal(&app, &mut s, false);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_save_and_connect_session_editor(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            save_session_editor_internal(&app, &mut s, true);
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_browse_se_key_file(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            if let Some(p) = pick_open_file("Select SSH Private Key", "Private Key Files (*)", "*") {
                app.set_se_key_file(p.to_string_lossy().as_ref().into());
                app.set_se_auth_type("key".into());
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_se_add_tunnel(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let kind = match app.get_se_new_tun_kind().trim().to_ascii_lowercase().as_str() {
                "remote" => PortForwardKind::Remote,
                "dynamic" => PortForwardKind::Dynamic,
                _ => PortForwardKind::Local,
            };
            let name = app.get_se_new_tun_name().trim().to_string();
            let bind_host = {
                let b = app.get_se_new_tun_bind_host().trim().to_string();
                if b.is_empty() { "127.0.0.1".to_string() } else { b }
            };
            let Ok(bind_port) = app.get_se_new_tun_bind_port().trim().parse::<u16>() else {
                app.set_se_tun_error_msg("Bind port must be a valid port number (1-65535).".into());
                return;
            };
            let (target_host, target_port) = if kind == PortForwardKind::Dynamic {
                (String::new(), 0)
            } else {
                let th = app.get_se_new_tun_target_host().trim().to_string();
                let Ok(tp) = app.get_se_new_tun_target_port().trim().parse::<u16>() else {
                    app.set_se_tun_error_msg("Target port must be a valid port number (1-65535).".into());
                    return;
                };
                (th, tp)
            };
            let rule = PortForwardRule {
                id: format!("tun-{}", Uuid::new_v4().simple()),
                name,
                kind,
                bind_host,
                bind_port,
                target_host,
                target_port,
                auto_start: app.get_se_new_tun_auto_start(),
            };
            if s.se_tunnels.iter().any(|existing| {
                existing.kind == rule.kind
                    && existing.bind_host.eq_ignore_ascii_case(&rule.bind_host)
                    && existing.bind_port == rule.bind_port
            }) {
                app.set_se_tun_error_msg(
                    "A tunnel rule with the same kind and bind address/port already exists.".into(),
                );
                return;
            }
            if let Err(err) = validate_port_forward(&rule) {
                app.set_se_tun_error_msg(err.into());
                return;
            }
            s.se_tunnels.push(rule);
            app.set_se_tun_error_msg("".into());
            app.set_se_new_tun_name("".into());
            app.set_se_new_tun_bind_port("".into());
            app.set_se_new_tun_target_port("".into());
            refresh_se_tunnels_model(&app, &s.se_tunnels);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_se_remove_tunnel(move |tid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.se_tunnels.retain(|r| r.id != tid.as_str());
            app.set_se_tun_error_msg("".into());
            refresh_se_tunnels_model(&app, &s.se_tunnels);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_se_toggle_tunnel_auto(move |tid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(rule) = s.se_tunnels.iter_mut().find(|r| r.id == tid.as_str()) {
                rule.auto_start = !rule.auto_start;
            }
            refresh_se_tunnels_model(&app, &s.se_tunnels);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_active_tunnel(move |tid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let s = st.borrow();
            let Some(tab) = s.active_tab_idx.and_then(|i| s.tabs.get(i)) else {
                return;
            };
            let TabBackend::Ssh(ssh) = &tab.backend else {
                return;
            };
            let Some(sh) = ssh.handle.as_ref().and_then(TerminalTransport::as_ssh) else {
                app.set_status_text("SSH session is not connected.".into());
                return;
            };
            let Some(tun) = ssh.tunnels.iter().find(|t| t.rule.id == tid.as_str()) else {
                return;
            };
            if tun.active {
                sh.stop_tunnel(tid.as_str());
            } else {
                sh.start_tunnel(tun.rule.clone());
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_active_session_tunnels(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let sid = s
                .active_tab_idx
                .and_then(|i| s.tabs.get(i))
                .map(|t| t.session.id.clone())
                .unwrap_or_default();
            if !sid.is_empty() && s.store.find_session(&sid).is_some() {
                open_edit_session_editor_internal(&app, &mut s, &sid, 5);
            } else {
                push_toast(
                    &app,
                    &mut s,
                    "info",
                    "Save this Quick Connect session first to configure persistent port forwards.",
                );
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_duplicate_from_editor(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let id = s.editing_session_id.clone();
            if id.is_empty() {
                return;
            }
            match s.store.duplicate_session(&id) {
                Ok(copy) => {
                    app.set_show_session_editor(false);
                    refresh_sidebar_model(&app, &s);
                    let msg = format!("Profile '{}' duplicated.", copy.name);
                    app.set_status_text(msg.as_str().into());
                    push_toast(&app, &mut s, "ok", msg);
                }
                Err(e) => app.set_status_text(e.into()),
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_delete_from_editor(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let id = s.editing_session_id.clone();
            if id.is_empty() {
                return;
            }
            match s.store.delete_session(&id) {
                Ok(true) => {
                    app.set_show_session_editor(false);
                    refresh_sidebar_model(&app, &s);
                    app.set_status_text("Session profile deleted.".into());
                    push_toast(&app, &mut s, "info", "Session profile deleted.");
                }
                Ok(false) => app.set_status_text("Profile not found.".into()),
                Err(e) => app.set_status_text(e.into()),
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_unlock_or_create(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let master = Zeroizing::new(app.get_vault_master_input().to_string());
            let confirm = Zeroizing::new(app.get_vault_confirm_input().to_string());
            if master.trim().is_empty() {
                app.set_vault_status_msg("Master password cannot be empty.".into());
                return;
            }
            let s = st.borrow();
            if s.vault_rx.is_some() {
                app.set_vault_status_msg("PBKDF2 key derivation in progress...".into());
                return;
            }
            let vault_path = s.store.data_dir.join("vault.dat");
            let vault_exists = s.store.vault_exists;
            if !vault_exists && !confirm.is_empty() && confirm.as_str() != master.as_str() {
                app.set_vault_status_msg("Master password confirmation does not match.".into());
                return;
            }
            let (tx, rx) = mpsc::unbounded_channel();
            drop(s);

            st.borrow_mut().vault_rx = Some(rx);
            app.set_vault_busy(true);
            app.set_vault_status_msg("Deriving PBKDF2 key in background thread...".into());
            st.borrow().rt().spawn_blocking(move || {
                let res = if vault_exists {
                    match CredentialVault::open_from_path(&vault_path) {
                        Ok(mut v) => match v.unlock(&master) {
                            Ok(()) => VaultJobResult::Unlocked(v),
                            Err(e) => VaultJobResult::Error(format!("Failed to unlock vault: {e}")),
                        },
                        Err(e) => VaultJobResult::Error(format!("vault.dat corrupted: {e}")),
                    }
                } else {
                    let mut v = CredentialVault::new();
                    let salt = Uuid::new_v4().as_bytes().to_vec();
                    match v.create_with_salt(&master, salt) {
                        Ok(()) => match v.save_atomic(&vault_path) {
                            Ok(()) => VaultJobResult::Created(v),
                            Err(e) => VaultJobResult::Error(format!("Failed to save vault: {e}")),
                        },
                        Err(e) => VaultJobResult::Error(format!("Failed to create vault: {e}")),
                    }
                };
                let _ = tx.send(res);
            });
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_open_vault_from_editor(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.pending_after_unlock = PendingAfterUnlock::None;
            if s.store.vault.unlocked() {
                app.set_show_cred_modal(true);
            } else {
                app.set_show_vault_modal(true);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_reset_create(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let master = Zeroizing::new(app.get_vault_master_input().to_string());
            if master.trim().is_empty() {
                app.set_vault_status_msg("Enter a new master password before resetting the Vault.".into());
                return;
            }
            let s = st.borrow();
            if s.vault_rx.is_some() {
                app.set_vault_status_msg("PBKDF2 key derivation in progress...".into());
                return;
            }
            let vault_path = s.store.data_dir.join("vault.dat");
            let (tx, rx) = mpsc::unbounded_channel();
            drop(s);

            st.borrow_mut().vault_rx = Some(rx);
            app.set_vault_busy(true);
            app.set_vault_status_msg("Backing up old vault and creating a new Vault...".into());
            st.borrow().rt().spawn_blocking(move || {
                if vault_path.exists() {
                    let bak_reset = vault_path.with_file_name("vault.dat.bak-reset");
                    if std::fs::copy(&vault_path, &bak_reset).is_ok() {
                        let _ = remox_vault::restrict_file_permissions(&bak_reset);
                    }
                }
                let mut v = CredentialVault::new();
                let salt = Uuid::new_v4().as_bytes().to_vec();
                let res = match v.create_with_salt(&master, salt) {
                    Ok(()) => match v.save_atomic(&vault_path) {
                        Ok(()) => VaultJobResult::Created(v),
                        Err(e) => VaultJobResult::Error(format!("Failed to save new vault: {e}")),
                    },
                    Err(e) => VaultJobResult::Error(format!("Failed to create new vault: {e}")),
                };
                let _ = tx.send(res);
            });
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_lock(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            lock_vault_internal(&app, &mut s, None);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_change_master_password(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let current = Zeroizing::new(app.get_vault_chg_current_input().to_string());
            let next_pw = Zeroizing::new(app.get_vault_chg_new_input().to_string());
            let confirm = Zeroizing::new(app.get_vault_chg_confirm_input().to_string());
            if current.trim().is_empty() || next_pw.trim().is_empty() {
                app.set_vault_status_msg(
                    "Current and new master passwords cannot be empty.".into(),
                );
                return;
            }
            if next_pw.as_str() != confirm.as_str() {
                app.set_vault_status_msg("New master password confirmation does not match.".into());
                return;
            }
            if next_pw.as_str() == current.as_str() {
                app.set_vault_status_msg(
                    "New master password must be different from the current password.".into(),
                );
                return;
            }
            let s = st.borrow();
            if !s.store.vault.unlocked() {
                app.set_vault_status_msg("Unlock the Vault first.".into());
                return;
            }
            if s.vault_rx.is_some() {
                app.set_vault_status_msg("PBKDF2 key derivation in progress...".into());
                return;
            }
            let vault_path = s.store.data_dir.join("vault.dat");
            let sessions_path = s.store.data_dir.join("sessions.json");
            let sessions = s.store.sessions.clone();
            let folders = s.store.folders.clone();
            let new_salt = Uuid::new_v4().as_bytes().to_vec();
            let (tx, rx) = mpsc::unbounded_channel();
            drop(s);

            st.borrow_mut().vault_rx = Some(rx);
            app.set_vault_busy(true);
            app.set_vault_status_msg("Re-encrypting vault and session passwords...".into());
            st.borrow().rt().spawn_blocking(move || {
                let res = match session_mgr::rekey_vault_and_sessions(
                    &vault_path,
                    &sessions_path,
                    &sessions,
                    &folders,
                    &current,
                    &next_pw,
                    new_salt,
                ) {
                    Ok((vault, sessions)) => VaultJobResult::Rekeyed { vault, sessions },
                    Err(err) => VaultJobResult::Error(err),
                };
                let _ = tx.send(res);
            });
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_start_edit_cred(move |cid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let s = st.borrow();
            if !s.store.vault.unlocked() {
                return;
            }
            if let Some(c) = s.store.vault.get(cid.as_str()) {
                app.set_editing_cred_id(c.id.as_str().into());
                app.set_new_cred_name(c.name.as_str().into());
                app.set_new_cred_user(c.username.as_str().into());
                app.set_new_cred_auth(if c.auth_type == "key" { "key" } else { "password" }.into());
                app.set_new_cred_pass("".into());
                app.set_new_cred_key_file(c.key_file.as_str().into());
                app.set_new_cred_key_pass("".into());
                app.set_vault_status_msg(
                    format!("Editing '{}'. Leave password blank to keep existing secret.", c.name).into(),
                );
            }
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_vault_cancel_edit_cred(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            clear_cred_form(&app);
            app.set_vault_status_msg("".into());
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_vault_browse_cred_key_file(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            if let Some(p) = pick_open_file("Select SSH Private Key", "Private Key Files (*)", "*") {
                app.set_new_cred_key_file(p.to_string_lossy().as_ref().into());
                app.set_new_cred_auth("key".into());
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_add_cred(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if !s.store.vault.unlocked() {
                app.set_vault_status_msg("Unlock Vault before saving credentials.".into());
                return;
            }
            let editing_id = app.get_editing_cred_id().trim().to_string();
            let name = app.get_new_cred_name().trim().to_string();
            let user = app.get_new_cred_user().trim().to_string();
            let auth_type = if app.get_new_cred_auth().trim() == "key" {
                "key".to_string()
            } else {
                "password".to_string()
            };
            let pass = Zeroizing::new(app.get_new_cred_pass().to_string());
            let key_file = app.get_new_cred_key_file().trim().to_string();
            let key_pass = Zeroizing::new(app.get_new_cred_key_pass().to_string());
            if name.is_empty() {
                app.set_vault_status_msg("Credential name is required.".into());
                return;
            }
            if auth_type == "key" && key_file.is_empty() {
                app.set_vault_status_msg("Private key path is required.".into());
                return;
            }
            let is_update = !editing_id.is_empty();
            if is_update {
                if let Some(existing) = s
                    .store
                    .vault
                    .credentials
                    .iter_mut()
                    .find(|c| c.id == editing_id)
                {
                    existing.name = name.clone();
                    existing.username = user;
                    existing.auth_type = auth_type;
                    if !pass.is_empty() {
                        existing.password = pass.to_string();
                    }
                    existing.key_file = key_file;
                    if !key_pass.is_empty() {
                        existing.key_pass = key_pass.to_string();
                    }
                } else {
                    app.set_vault_status_msg("Credential being edited was not found.".into());
                    return;
                }
            } else {
                let cred = remox_core::Credential {
                    id: Uuid::new_v4().to_string(),
                    name: name.clone(),
                    username: user,
                    auth_type,
                    password: pass.to_string(),
                    key_file,
                    key_pass: key_pass.to_string(),
                    notes: String::new(),
                    color: "#79c0ff".to_string(),
                };
                s.store.vault.credentials.push(cred);
            }
            match s.store.save_vault() {
                Ok(()) => {
                    clear_cred_form(&app);
                    refresh_vault_ui(&app, &s);
                    let msg = if is_update {
                        format!("Credential '{name}' updated.")
                    } else {
                        format!("Credential '{name}' saved.")
                    };
                    app.set_vault_status_msg(
                        if is_update {
                            "Credential updated in encrypted vault."
                        } else {
                            "Credential saved to encrypted vault."
                        }
                        .into(),
                    );
                    push_toast(&app, &mut s, "ok", msg);
                }
                Err(e) => app.set_vault_status_msg(e.into()),
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_vault_delete_cred(move |cid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if !s.store.vault.unlocked() {
                return;
            }
            if app.get_editing_cred_id().as_str() == cid.as_str() {
                clear_cred_form(&app);
            }
            s.store.vault.credentials.retain(|c| c.id != cid.as_str());
            if let Err(e) = s.store.save_vault() {
                app.set_vault_status_msg(e.into());
            } else {
                refresh_vault_ui(&app, &s);
                app.set_vault_status_msg("Credential deleted from vault.".into());
                push_toast(&app, &mut s, "info", "Credential deleted.");
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_hostkey_decide(move |choice| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            decide_hostkey_internal(&app, &mut s, choice);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_mfa_submit(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(pending) = s.active_mfa.take() {
                let mut answers: Vec<Zeroizing<String>> = Vec::with_capacity(pending.prompts.len());
                for idx in 0..pending.prompts.len() {
                    let val = match idx {
                        0 => Zeroizing::new(app.get_mfa_answer_0().to_string()),
                        1 => Zeroizing::new(app.get_mfa_answer_1().to_string()),
                        _ => Zeroizing::new(String::new()),
                    };
                    answers.push(val);
                }
                match pending.responder {
                    PendingMfaResponder::Ssh(r) => {
                        if let Some(tx) = r.lock().ok().and_then(|mut g| g.take()) {
                            let _ = tx.send(Some(answers));
                        }
                    }
                    PendingMfaResponder::Vnc(r) => {
                        let has_user = pending.prompts.len() >= 2;
                        let (user, pass) = if has_user {
                            (
                                answers.first().map(|v| v.as_str().to_string()).unwrap_or_default(),
                                answers.get(1).cloned().unwrap_or_else(|| Zeroizing::new(String::new())),
                            )
                        } else {
                            (
                                String::new(),
                                answers.first().cloned().unwrap_or_else(|| Zeroizing::new(String::new())),
                            )
                        };
                        if let Some(t_idx) = s.tabs.iter().position(|t| t.tab_id == pending.tab_id) {
                            if let TabBackend::Vnc(vnc) = &mut s.tabs[t_idx].backend {
                                if has_user {
                                    vnc.saved_username = user.clone();
                                }
                                vnc.saved_password = pass.clone();
                                vnc.auth_failed = false;
                            }
                        }
                        if let Some(tx) = r.lock().ok().and_then(|mut g| g.take()) {
                            let _ = tx.send(Some((user, pass)));
                        }
                    }
                }
            }
            app.set_mfa_answer_0("".into());
            app.set_mfa_answer_1("".into());
            app.set_show_mfa_modal(false);
            advance_mfa_queue(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_mfa_cancel(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            cancel_mfa_internal(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_paste_confirm(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(review) = s.pending_paste.take() {
                send_text_to_ssh_tab(&mut s, &review.tab_id, review.text.as_str());
                app.set_status_text("Multiline paste sent to terminal.".into());
            }
            app.set_paste_preview("".into());
            app.set_show_paste_modal(false);
            app.invoke_focus_active_stage();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_paste_cancel(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            cancel_paste_internal(&app, &mut s);
            app.invoke_focus_active_stage();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_import_format_changed(move |fmt| {
            let Some(app) = app_weak.upgrade() else { return; };
            let s = st.borrow();
            let exports_dir = s.store.data_dir.join("exports");
            match fmt.as_str() {
                "json" => {
                    let def = exports_dir.join("remox-sessions.json");
                    app.set_import_source_path(def.to_string_lossy().as_ref().into());
                    app.set_export_dest_path(def.to_string_lossy().as_ref().into());
                    app.set_import_report_text(
                        "Choose a Remox sessions .json file to import or export (no passwords).".into(),
                    );
                }
                "securecrt" => {
                    let def = exports_dir.join("securecrt-sessions");
                    app.set_import_source_path(def.to_string_lossy().as_ref().into());
                    app.set_export_dest_path(def.to_string_lossy().as_ref().into());
                    app.set_import_report_text(
                        "Choose a SecureCRT Sessions folder (.ini files, best-effort without passwords).".into(),
                    );
                }
                "mobaxterm" => {
                    let def = exports_dir.join("MobaXterm.ini");
                    app.set_import_source_path(def.to_string_lossy().as_ref().into());
                    app.set_export_dest_path(def.to_string_lossy().as_ref().into());
                    app.set_import_report_text(
                        "Choose a MobaXterm .ini or .mxtsessions file (best-effort without passwords).".into(),
                    );
                }
                _ => {
                    if let Some(default_src) = resolve_default_import_source_path() {
                        app.set_import_source_path(default_src.to_string_lossy().as_ref().into());
                    }
                    let def_exp = exports_dir.join("remox-bundle");
                    app.set_export_dest_path(def_exp.to_string_lossy().as_ref().into());
                    app.set_import_report_text(
                        "Select your .netshell folder and master password to inspect or migrate with vault credentials.".into(),
                    );
                }
            }
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_import_browse(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let fmt = app.get_import_format().to_string();
            let picked = match fmt.as_str() {
                "json" => pick_open_file(
                    "Import Remox Sessions (JSON)",
                    "Remox JSON (*.json)",
                    "*.json",
                ),
                "securecrt" => pick_folder("Select SecureCRT Sessions Folder"),
                "mobaxterm" => pick_open_file(
                    "Import MobaXterm Bookmarks",
                    "MobaXterm Files (*.ini;*.mxtsessions)",
                    "*.ini;*.mxtsessions",
                ),
                _ => pick_folder("Select .netshell Source Folder"),
            };
            if let Some(p) = picked {
                app.set_import_source_path(p.to_string_lossy().as_ref().into());
            }
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_export_browse(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let fmt = app.get_import_format().to_string();
            let picked = match fmt.as_str() {
                "json" => pick_save_file(
                    "Export Remox Sessions (JSON)",
                    "remox-sessions.json",
                    "Remox JSON (*.json)",
                    "*.json",
                ),
                "securecrt" => pick_folder("Select SecureCRT Export Folder"),
                "mobaxterm" => pick_save_file(
                    "Export MobaXterm Bookmarks",
                    "MobaXterm.ini",
                    "MobaXterm INI (*.ini)",
                    "*.ini",
                ),
                _ => pick_folder("Select Destination Folder for .netshell Bundle"),
            };
            if let Some(p) = picked {
                app.set_export_dest_path(p.to_string_lossy().as_ref().into());
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_import_dry_run(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let src = PathBuf::from(app.get_import_source_path().trim());
            let pw = Zeroizing::new(app.get_import_master_password().to_string());
            app.set_import_master_password("".into());
            let tx = st.borrow().bg_job_tx.clone();
            app.set_import_report_text("Running dry-run validation...".into());
            st.borrow().rt().spawn_blocking(move || {
                let pw_opt = if pw.is_empty() { None } else { Some(pw.as_str()) };
                let result = dry_run_migration(&src, pw_opt).map_err(|e| e.to_string());
                let _ = tx.send(BgJobResult::DryRun { result });
            });
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_import_apply(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let fmt = app.get_import_format().to_string();
            let src = PathBuf::from(app.get_import_source_path().trim());
            let pw = Zeroizing::new(app.get_import_master_password().to_string());
            app.set_import_master_password("".into());
            let s = st.borrow();
            let tx = s.bg_job_tx.clone();
            let data_dir = s.store.data_dir.clone();
            let rt_handle = s.rt().handle().clone();
            drop(s);

            app.set_import_report_text("Importing sessions in background...".into());
            rt_handle.spawn_blocking(move || match fmt.as_str() {
                "json" => {
                    let result = import_remox_json(&src).map_err(|e| format!("failed to import Remox JSON: {e}"));
                    let _ = tx.send(BgJobResult::ImportPorter {
                        label: "Remox JSON".to_string(),
                        src,
                        note: "(Note: passwords are not included in plain JSON exports.)".to_string(),
                        result,
                    });
                }
                "securecrt" => {
                    let result = import_securecrt_dir(&src).map_err(|e| format!("failed to import SecureCRT: {e}"));
                    let _ = tx.send(BgJobResult::ImportPorter {
                        label: "SecureCRT".to_string(),
                        src,
                        note: "(Best-effort: host, port, username, protocol, folder only; passwords omitted.)".to_string(),
                        result,
                    });
                }
                "mobaxterm" => {
                    let result = import_mobaxterm_file(&src).map_err(|e| format!("failed to import MobaXterm: {e}"));
                    let _ = tx.send(BgJobResult::ImportPorter {
                        label: "MobaXterm".to_string(),
                        src,
                        note: "(Best-effort: host, port, username, protocol, folder only; passwords omitted.)".to_string(),
                        result,
                    });
                }
                _ => {
                    let result = (|| -> Result<(AppDataStore, session_mgr::ImportSummary), String> {
                        let mut tmp_store = AppDataStore::load(&data_dir)?;
                        let pw_opt = if pw.is_empty() { None } else { Some(pw.as_str()) };
                        let summary = tmp_store.import_netshell_copy(&src, pw_opt)?;
                        Ok((tmp_store, summary))
                    })();
                    let _ = tx.send(BgJobResult::ImportNetshell { result });
                }
            });
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_export_bundle_apply(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let fmt = app.get_import_format().to_string();
            let dest = PathBuf::from(app.get_export_dest_path().trim());
            let mut s = st.borrow_mut();
            let tx = s.bg_job_tx.clone();
            let data_dir = s.store.data_dir.clone();
            let sessions = s.store.sessions.clone();
            let folders = s.store.folders.clone();
            let vault_was_unlocked = s.store.vault.unlocked();
            if fmt == "netshell" && vault_was_unlocked {
                if let Err(e) = session_mgr::guard_external_export_target(&dest, &data_dir) {
                    app.set_import_report_text(format!("Export failed: {e}").into());
                    push_toast(&app, &mut s, "warn", "Export failed.");
                    return;
                }
                if let Err(e) = std::fs::create_dir_all(&dest) {
                    app.set_import_report_text(
                        format!("Export failed: failed to create export folder {}: {e}", dest.display()).into(),
                    );
                    push_toast(&app, &mut s, "warn", "Export failed.");
                    return;
                }
                if let Err(e) = s.store.vault.save_atomic(&dest.join("vault.dat")) {
                    app.set_import_report_text(format!("Export failed: {e}").into());
                    push_toast(&app, &mut s, "warn", "Export failed.");
                    return;
                }
            }
            let rt_handle = s.rt().handle().clone();
            drop(s);

            app.set_import_report_text("Exporting in background...".into());
            rt_handle.spawn_blocking(move || {
                let job = match fmt.as_str() {
                    "json" => match session_mgr::guard_external_export_target(&dest, &data_dir)
                        .and_then(|_| export_remox_json(&dest, &sessions, &folders).map_err(|e| format!("failed to export Remox JSON: {e}")))
                    {
                        Ok(count) => BgJobResult::ExportDone {
                            report: format!(
                                "Export complete (Remox JSON): {}\nSessions: {count}, Folders: {}\nNote: passwords and vault references are omitted from plain JSON.",
                                dest.display(),
                                folders.len()
                            ),
                            toast_kind: "ok",
                            toast_msg: format!("Exported {count} session(s) to Remox JSON."),
                        },
                        Err(e) => BgJobResult::ExportDone {
                            report: format!("Export failed: {e}"),
                            toast_kind: "warn",
                            toast_msg: "Export failed.".to_string(),
                        },
                    },
                    "securecrt" => match session_mgr::guard_external_export_target(&dest, &data_dir)
                        .and_then(|_| export_securecrt_dir(&dest, &sessions).map_err(|e| format!("failed to export SecureCRT: {e}")))
                    {
                        Ok(count) => BgJobResult::ExportDone {
                            report: format!(
                                "Export complete (SecureCRT .ini folder): {}\nExported {count} SSH/Telnet session(s).\nNote: passwords are not included.",
                                dest.display()
                            ),
                            toast_kind: "ok",
                            toast_msg: format!("Exported {count} SecureCRT session file(s)."),
                        },
                        Err(e) => BgJobResult::ExportDone {
                            report: format!("Export failed: {e}"),
                            toast_kind: "warn",
                            toast_msg: "Export failed.".to_string(),
                        },
                    },
                    "mobaxterm" => match session_mgr::guard_external_export_target(&dest, &data_dir)
                        .and_then(|_| export_mobaxterm_file(&dest, &sessions).map_err(|e| format!("failed to export MobaXterm: {e}")))
                    {
                        Ok(count) => BgJobResult::ExportDone {
                            report: format!(
                                "Export complete (MobaXterm .ini): {}\nExported {count} SSH bookmark(s).\nNote: passwords are not included.",
                                dest.display()
                            ),
                            toast_kind: "ok",
                            toast_msg: format!("Exported {count} MobaXterm bookmark(s)."),
                        },
                        Err(e) => BgJobResult::ExportDone {
                            report: format!("Export failed: {e}"),
                            toast_kind: "warn",
                            toast_msg: "Export failed.".to_string(),
                        },
                    },
                    _ => match AppDataStore::load(&data_dir).and_then(|mut tmp_store| tmp_store.export_netshell_bundle(&dest)) {
                        Ok(summary) => {
                            let vault_exported = summary.vault_exported || vault_was_unlocked;
                            let vault_note = if !vault_exported {
                                "none"
                            } else if vault_was_unlocked {
                                "exported (unlocked)"
                            } else {
                                "exported (encrypted vault.dat preserved)"
                            };
                            BgJobResult::ExportDone {
                                report: format!(
                                    "Export complete: {}\nSessions: {}, Folders: {}, Vault: {}\nTrust store: {} SSH known_hosts, {} VNC pins, {} RDP certs, {} RDP aliases\n\n{}",
                                    summary.dest_dir.display(),
                                    summary.sessions_exported,
                                    summary.folders_exported,
                                    vault_note,
                                    summary.known_hosts_exported,
                                    summary.vnc_hosts_exported,
                                    summary.rdp_certs_exported,
                                    summary.rdp_names_exported,
                                    format_dry_run_report(&summary.dry_run)
                                ),
                                toast_kind: "ok",
                                toast_msg: format!("Export complete: {} session(s) saved.", summary.sessions_exported),
                            }
                        }
                        Err(e) => BgJobResult::ExportDone {
                            report: format!("Export failed: {e}"),
                            toast_kind: "warn",
                            toast_msg: "Export failed.".to_string(),
                        },
                    },
                };
                let _ = tx.send(job);
            });
        });
    }

    wire_sftp_callbacks(app, state);
}

fn wire_winit_input_hook(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let app_weak = app.as_weak();
    let st = Rc::clone(state);
    app.window().on_winit_window_event(move |win, event| {
        let Some(app) = app_weak.upgrade() else {
            return EventResult::Propagate;
        };
        let mut s = st.borrow_mut();
        match event {
            WindowEvent::MouseInput { state: ElementState::Pressed, .. }
            | WindowEvent::MouseWheel { .. } => {
                s.last_activity_at = Instant::now();
                EventResult::Propagate
            }
            WindowEvent::ModifiersChanged(mods) => {
                s.modifiers = mods.state();
                EventResult::Propagate
            }
            WindowEvent::Focused(have_focus) => {
                s.window_focused = *have_focus;
                s.modifiers = ModifiersState::empty();
                let sync_clip = if *have_focus {
                    sync_clipboard_to_active_rdp(&mut s, false)
                } else {
                    false
                };
                let _ = sync_clip;
                if let Some(tab) = s.active_tab_idx.and_then(|i| s.tabs.get(i)) {
                    match &tab.backend {
                        TabBackend::Rdp(rdp) => {
                            if let Some(h) = &rdp.handle {
                                if !*have_focus {
                                    h.send(RdpCommand::ReleaseAllKeys);
                                } else {
                                    h.send(RdpCommand::SyncLocks);
                                }
                            }
                        }
                        TabBackend::Vnc(vnc) => {
                            if !*have_focus && !vnc.view_only {
                                if let Some(h) = &vnc.handle {
                                    for sym in [KEYSYM_CTRL_L, KEYSYM_ALT_L, 0xFFE1, KEYSYM_SUPER_L] {
                                        h.send(VncCommand::Key {
                                            keysym: sym,
                                            down: false,
                                            scancode: None,
                                        });
                                    }
                                }
                            }
                        }
                        TabBackend::Ssh(_) => {}
                    }
                }
                EventResult::Propagate
            }
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                let next_scale = (*scale_factor as f32).max(0.5);
                if (next_scale - s.scale_factor).abs() > 0.001 {
                    s.scale_factor = next_scale;
                    s.force_ssh_redraw = true;
                    app.set_dpi_badge(format!("DPI: {:.0}%", next_scale * 100.0).into());
                    app.set_display_scale(next_scale);
                }
                s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(60));
                app.window().request_redraw();
                EventResult::Propagate
            }
            WindowEvent::Resized(_) => {
                let live_scale = live_winit_scale_factor(win);
                if (live_scale - s.scale_factor).abs() > 0.001 {
                    s.scale_factor = live_scale;
                    app.set_dpi_badge(format!("DPI: {:.0}%", live_scale * 100.0).into());
                    app.set_display_scale(live_scale);
                }
                if (live_scale - s.last_rendered_scale).abs() > 0.001 {
                    s.force_ssh_redraw = true;
                }
                if let Some(is_max) = live_winit_maximized(win) {
                    if app.get_window_maximized() != is_max {
                        app.set_window_maximized(is_max);
                    }
                }
                s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(120));
                EventResult::Propagate
            }
            WindowEvent::HoveredFile(_) => {
                let can_drop = s.active_tab_idx.and_then(|i| s.tabs.get(i)).is_some_and(|t| {
                    matches!(&t.backend, TabBackend::Ssh(ssh) if ssh.sftp.open && ssh.sftp.running)
                });
                app.set_sftp_os_drop_active(can_drop);
                EventResult::Propagate
            }
            WindowEvent::HoveredFileCancelled => {
                app.set_sftp_os_drop_active(false);
                EventResult::Propagate
            }
            WindowEvent::DroppedFile(path) => {
                app.set_sftp_os_drop_active(false);
                let sftp_open = s.active_tab_idx.and_then(|i| s.tabs.get(i)).is_some_and(|t| {
                    matches!(&t.backend, TabBackend::Ssh(ssh) if ssh.sftp.open)
                });
                if sftp_open {
                    s.pending_os_drops.push(path.clone());
                    s.os_drop_flush_at = Some(Instant::now() + Duration::from_millis(60));
                    return EventResult::PreventDefault;
                }
                EventResult::Propagate
            }
            WindowEvent::KeyboardInput {
                event: key_ev,
                is_synthetic,
                ..
            } => {
                let ctrl = s.modifiers.control_key();
                let shift = s.modifiers.shift_key();
                let alt = s.modifiers.alt_key();
                let super_key = s.modifiers.super_key();
                let is_macos = cfg!(target_os = "macos");
                let primary = is_primary_mod(ctrl, super_key, is_macos);
                let pressed = key_ev.state == ElementState::Pressed;
                if pressed {
                    s.last_activity_at = Instant::now();
                }
                if *is_synthetic && pressed {
                    return EventResult::Propagate;
                }

                let mapped = map_winit_physical_key(key_ev.physical_key);

                // Shortcut & input lengkap untuk SFTP Code Editor (Full Screen, Find, Edit, Zoom, Copy/Paste)
                if pressed && app.get_show_sftp_editor_modal() {
                    if let Some(res) = handle_sftp_editor_key_event(
                        &app,
                        &mut s,
                        key_ev,
                        mapped,
                        ctrl,
                        shift,
                        alt,
                        super_key,
                        primary,
                        is_macos,
                    ) {
                        return res;
                    }
                }

                // Tangani Cmd+Q di macOS bahkan saat modal non-quit terbuka agar konfirmasi tutup selalu konsisten.
                if pressed
                    && is_macos
                    && super_key
                    && !ctrl
                    && !alt
                    && !shift
                    && !app.get_show_quit_modal()
                    && matches!(mapped, Some(PhysicalKey::Char('q' | 'Q')))
                {
                    drop(s);
                    app.invoke_window_close();
                    return EventResult::PreventDefault;
                }

                let any_modal = any_modal_open(&app);

                // Jika ada modal terbuka, tangani navigasi Command Palette serta tombol Escape.
                if any_modal {
                    if app.get_show_command_palette() && pressed {
                        if matches!(mapped, Some(PhysicalKey::Escape)) {
                            dismiss_top_modal(&app, &mut s);
                            return EventResult::PreventDefault;
                        }
                        let len = app.get_palette_rows().row_count() as i32;
                        if len > 0 {
                            if matches!(mapped, Some(PhysicalKey::ArrowDown)) {
                                let next = (app.get_palette_selected_idx() + 1).rem_euclid(len);
                                app.set_palette_selected_idx(next);
                                return EventResult::PreventDefault;
                            }
                            if matches!(mapped, Some(PhysicalKey::ArrowUp)) {
                                let prev = (app.get_palette_selected_idx() - 1).rem_euclid(len);
                                app.set_palette_selected_idx(prev);
                                return EventResult::PreventDefault;
                            }
                            if matches!(mapped, Some(PhysicalKey::Enter)) {
                                let idx = app.get_palette_selected_idx().clamp(0, len - 1) as usize;
                                if let Some(row) = app.get_palette_rows().row_data(idx) {
                                    drop(s);
                                    app.invoke_palette_execute(row.id);
                                    return EventResult::PreventDefault;
                                }
                            }
                        }
                    } else if pressed && matches!(mapped, Some(PhysicalKey::Escape)) {
                        dismiss_top_modal(&app, &mut s);
                        return EventResult::PreventDefault;
                    }
                    return EventResult::Propagate;
                }

                // Shortcut global Ctrl/Cmd+Shift+P atau Ctrl/Cmd+K (UI focus) -> Palette, Ctrl/Cmd+Shift+Q -> Quick Connect, Close/Switch Tab.
                if pressed && ((primary && shift && !alt && matches!(mapped, Some(PhysicalKey::Char('p' | 'P'))))
                    || (primary && !shift && !alt && !app.get_ssh_stage_focused() && !app.get_rdp_stage_focused()
                        && matches!(mapped, Some(PhysicalKey::Char('k' | 'K')))))
                {
                    drop(s);
                    app.invoke_open_command_palette();
                    return EventResult::PreventDefault;
                }
                if pressed && primary && shift && !alt && matches!(mapped, Some(PhysicalKey::Char('q' | 'Q'))) {
                    app.set_show_quick_connect(true);
                    return EventResult::PreventDefault;
                }
                if pressed && primary && !shift && !alt && matches!(mapped, Some(PhysicalKey::Comma)) {
                    app.set_settings_active_tab(0);
                    app.set_show_settings_modal(true);
                    return EventResult::PreventDefault;
                }
                if pressed
                    && ((is_macos && super_key && !ctrl && !alt && !shift)
                        || (!is_macos && ctrl && shift && !alt && !super_key))
                    && matches!(mapped, Some(PhysicalKey::Char('w' | 'W')))
                {
                    if let Some(idx) = s.active_tab_idx {
                        close_tab_internal(&app, &mut s, idx);
                        return EventResult::PreventDefault;
                    }
                }
                if pressed
                    && s.tabs.len() > 1
                    && ((ctrl && !alt && matches!(mapped, Some(PhysicalKey::Tab)))
                        || (is_macos && super_key && shift && !ctrl && !alt
                            && matches!(mapped, Some(PhysicalKey::BracketRight | PhysicalKey::BracketLeft))))
                {
                    let cur = s.active_tab_idx.unwrap_or(0);
                    let prev_dir = if ctrl {
                        shift
                    } else {
                        matches!(mapped, Some(PhysicalKey::BracketLeft))
                    };
                    let next = if prev_dir {
                        (cur + s.tabs.len() - 1) % s.tabs.len()
                    } else {
                        (cur + 1) % s.tabs.len()
                    };
                    select_tab_internal(&app, &mut s, next);
                    return EventResult::PreventDefault;
                }

                let Some(active_idx) = s.active_tab_idx else {
                    return EventResult::Propagate;
                };
                let is_rdp = s.tabs.get(active_idx).is_some_and(TabRuntime::is_rdp);
                let is_vnc = s.tabs.get(active_idx).is_some_and(TabRuntime::is_vnc);
                let is_desktop = is_rdp || is_vnc;
                let sftp_active = matches!(
                    s.tabs.get(active_idx),
                    Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) if ssh.sftp.open
                );

                if pressed
                    && primary
                    && shift
                    && !alt
                    && !is_desktop
                    && !sftp_active
                    && matches!(mapped, Some(PhysicalKey::Char('b' | 'B')))
                {
                    toggle_broadcast_bar(&app, &mut s);
                    return EventResult::PreventDefault;
                }

                if !is_desktop && sftp_active {
                    let sftp_typing = app.get_sftp_text_input_focused()
                        || app.get_sftp_local_path_editing()
                        || app.get_sftp_remote_path_editing();
                    if sftp_typing {
                        if pressed && matches!(mapped, Some(PhysicalKey::Escape)) {
                            app.set_sftp_local_path_editing(false);
                            app.set_sftp_remote_path_editing(false);
                            drop(s);
                            app.invoke_focus_active_stage();
                            return EventResult::PreventDefault;
                        }
                        return EventResult::Propagate;
                    }
                    if let Some(pk) = mapped {
                        if pressed {
                            match pk {
                                PhysicalKey::Char('l' | 'L') if primary && !shift && !alt => {
                                    let active_pane = match s.tabs.get(active_idx) {
                                        Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) => {
                                            ssh.sftp.active_pane as i32
                                        }
                                        _ => 0,
                                    };
                                    drop(s);
                                    app.invoke_focus_sftp_path_edit(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Char('f' | 'F') if primary && !shift && !alt => {
                                    let active_pane = match s.tabs.get(active_idx) {
                                        Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) => {
                                            ssh.sftp.active_pane as i32
                                        }
                                        _ => 0,
                                    };
                                    drop(s);
                                    app.invoke_focus_sftp_search(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Char('n' | 'N') if primary && shift && !alt => {
                                    let active_pane = match s.tabs.get(active_idx) {
                                        Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) => {
                                            ssh.sftp.active_pane as i32
                                        }
                                        _ => 0,
                                    };
                                    drop(s);
                                    app.invoke_sftp_request_new_folder(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Char('c' | 'C') if primary && !shift && !alt => {
                                    sftp_copy_selected_paths(&app, &mut s, active_idx);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Char('h' | 'H') if primary && !shift && !alt => {
                                    sftp_toggle_hidden_files(&app, &mut s, active_idx);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Period
                                    if (is_macos && primary && shift && !alt)
                                        || (!is_macos && primary && !shift && !alt) =>
                                {
                                    sftp_toggle_hidden_files(&app, &mut s, active_idx);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Char('r' | 'R') if primary && !shift && !alt => {
                                    sftp_refresh_both(&app, &mut s, active_idx);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Char('u' | 'U') if primary && !shift && !alt => {
                                    let active_pane = s.tabs.get(active_idx).map_or(0, |t| match &t.backend {
                                        TabBackend::Ssh(ssh) => ssh.sftp.active_pane,
                                        _ => 0,
                                    });
                                    if active_pane == 0 {
                                        sftp_enqueue_upload_selected(&app, &mut s);
                                    } else {
                                        sftp_enqueue_download_selected(&app, &mut s);
                                    }
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Tab if !ctrl && !shift && !alt && !super_key => {
                                    if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(active_idx) {
                                        ssh.sftp.active_pane = if ssh.sftp.active_pane == 0 { 1 } else { 0 };
                                    }
                                    sync_sftp_ui(&app, &s);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::BracketLeft if is_macos && primary && !shift && !alt => {
                                    let active_pane = s.tabs.get(active_idx).map_or(0, |t| match &t.backend {
                                        TabBackend::Ssh(ssh) => ssh.sftp.active_pane as i32,
                                        _ => 0,
                                    });
                                    drop(s);
                                    app.invoke_sftp_nav_back(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::BracketRight if is_macos && primary && !shift && !alt => {
                                    let active_pane = s.tabs.get(active_idx).map_or(0, |t| match &t.backend {
                                        TabBackend::Ssh(ssh) => ssh.sftp.active_pane as i32,
                                        _ => 0,
                                    });
                                    drop(s);
                                    app.invoke_sftp_nav_forward(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::ArrowLeft if alt && !ctrl && !super_key => {
                                    let active_pane = s.tabs.get(active_idx).map_or(0, |t| match &t.backend {
                                        TabBackend::Ssh(ssh) => ssh.sftp.active_pane as i32,
                                        _ => 0,
                                    });
                                    drop(s);
                                    app.invoke_sftp_nav_back(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::ArrowRight if alt && !ctrl && !super_key => {
                                    let active_pane = s.tabs.get(active_idx).map_or(0, |t| match &t.backend {
                                        TabBackend::Ssh(ssh) => ssh.sftp.active_pane as i32,
                                        _ => 0,
                                    });
                                    drop(s);
                                    app.invoke_sftp_nav_forward(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::ArrowUp if alt && !ctrl && !super_key => {
                                    let active_pane = s.tabs.get(active_idx).map_or(0, |t| match &t.backend {
                                        TabBackend::Ssh(ssh) => ssh.sftp.active_pane as i32,
                                        _ => 0,
                                    });
                                    drop(s);
                                    app.invoke_sftp_nav_up(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Backspace if !ctrl && !shift && !alt && !super_key => {
                                    let active_pane = s.tabs.get(active_idx).map_or(0, |t| match &t.backend {
                                        TabBackend::Ssh(ssh) => ssh.sftp.active_pane as i32,
                                        _ => 0,
                                    });
                                    drop(s);
                                    app.invoke_sftp_nav_up(active_pane);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Backspace if is_macos && primary && !alt => {
                                    let has_sel = matches!(
                                        s.tabs.get(active_idx),
                                        Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. })
                                            if !ssh.sftp.local_selected.is_empty() || !ssh.sftp.remote_selected.is_empty()
                                    );
                                    if has_sel {
                                        sftp_open_delete_for_active(&app, &mut s, active_idx);
                                        return EventResult::PreventDefault;
                                    }
                                }
                                PhysicalKey::Char('r' | 'R') if is_macos && primary && shift && !alt => {
                                    sftp_open_rename_for_active(&app, &mut s, active_idx);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::ArrowDown | PhysicalKey::ArrowUp if !ctrl && !alt && !super_key => {
                                    let delta = if matches!(pk, PhysicalKey::ArrowDown) { 1isize } else { -1isize };
                                    sftp_step_selection(&app, &mut s, active_idx, delta, shift);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::Enter | PhysicalKey::NumpadEnter => {
                                    enum SftpEnterAct { None, NavDir, Upload, Download }
                                    let mut act = SftpEnterAct::None;
                                    if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(active_idx) {
                                        let pane = ssh.sftp.active_pane;
                                        if pane == 0 && ssh.sftp.local_selected.len() == 1 {
                                            if let Some(sel_path) = ssh.sftp.local_selected.iter().next().cloned() {
                                                if let Some(e) = ssh.sftp.local_entries.iter().find(|e| e.path == sel_path).cloned() {
                                                    if e.is_dir {
                                                        navigate_local(&mut ssh.sftp, e.path, true);
                                                        if ssh.sftp.sync_browse {
                                                            if let Some(p) = ssh.sftp.remote_entries.iter().find(|r| r.is_dir && r.name == e.name).cloned() {
                                                                navigate_remote(&mut ssh.sftp, p.path, true);
                                                            }
                                                        }
                                                        act = SftpEnterAct::NavDir;
                                                    } else if !e.is_drive {
                                                        act = SftpEnterAct::Upload;
                                                    }
                                                }
                                            }
                                        } else if pane == 1 && ssh.sftp.remote_selected.len() == 1 {
                                            if let Some(sel_path) = ssh.sftp.remote_selected.iter().next().cloned() {
                                                if let Some(e) = ssh.sftp.remote_entries.iter().find(|e| e.path == sel_path).cloned() {
                                                    if e.is_dir {
                                                        navigate_remote(&mut ssh.sftp, e.path, true);
                                                        if ssh.sftp.sync_browse {
                                                            if let Some(p) = ssh.sftp.local_entries.iter().find(|l| l.is_dir && l.name == e.name).cloned() {
                                                                navigate_local(&mut ssh.sftp, p.path, true);
                                                            }
                                                        }
                                                        act = SftpEnterAct::NavDir;
                                                    } else {
                                                        act = SftpEnterAct::Download;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    match act {
                                        SftpEnterAct::NavDir => {
                                            sync_sftp_ui(&app, &s);
                                            return EventResult::PreventDefault;
                                        }
                                        SftpEnterAct::Upload => {
                                            sftp_enqueue_upload_selected(&app, &mut s);
                                            return EventResult::PreventDefault;
                                        }
                                        SftpEnterAct::Download => {
                                            sftp_enqueue_download_selected(&app, &mut s);
                                            return EventResult::PreventDefault;
                                        }
                                        SftpEnterAct::None => {}
                                    }
                                }
                                PhysicalKey::F(5) => {
                                    sftp_refresh_both(&app, &mut s, active_idx);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::F(2) => {
                                    sftp_open_rename_for_active(&app, &mut s, active_idx);
                                    return EventResult::PreventDefault;
                                }
                                PhysicalKey::F(4) => {
                                    if sftp_open_edit_for_active(&app, &mut s, active_idx) {
                                        return EventResult::PreventDefault;
                                    }
                                }
                                PhysicalKey::Delete => {
                                    let has_sel = matches!(
                                        s.tabs.get(active_idx),
                                        Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. })
                                            if !ssh.sftp.local_selected.is_empty() || !ssh.sftp.remote_selected.is_empty()
                                    );
                                    if has_sel {
                                        sftp_open_delete_for_active(&app, &mut s, active_idx);
                                        return EventResult::PreventDefault;
                                    }
                                }
                                PhysicalKey::Escape => {
                                    if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(active_idx) {
                                        let cleared_filter = if ssh.sftp.active_pane == 0 && !ssh.sftp.local_search.is_empty() {
                                            ssh.sftp.local_search.clear();
                                            true
                                        } else if ssh.sftp.active_pane == 1 && !ssh.sftp.remote_search.is_empty() {
                                            ssh.sftp.remote_search.clear();
                                            true
                                        } else {
                                            false
                                        };
                                        if cleared_filter {
                                            sync_sftp_ui(&app, &s);
                                            return EventResult::PreventDefault;
                                        }
                                        if !ssh.sftp.local_selected.is_empty() || !ssh.sftp.remote_selected.is_empty() {
                                            if ssh.sftp.active_pane == 0 && !ssh.sftp.local_selected.is_empty() {
                                                ssh.sftp.local_selected.clear();
                                            } else if ssh.sftp.active_pane == 1 && !ssh.sftp.remote_selected.is_empty() {
                                                ssh.sftp.remote_selected.clear();
                                            } else {
                                                ssh.sftp.local_selected.clear();
                                                ssh.sftp.remote_selected.clear();
                                            }
                                            sync_sftp_ui(&app, &s);
                                            return EventResult::PreventDefault;
                                        }
                                    }
                                }
                                PhysicalKey::Char('a' | 'A') if primary && !shift && !alt => {
                                    sftp_select_all_active_pane(&app, &mut s, active_idx);
                                    return EventResult::PreventDefault;
                                }
                                _ => {}
                            }
                        }
                    }
                    return EventResult::Propagate;
                }

                if !is_desktop && !sftp_active && app.get_broadcast_input_focused() {
                    if pressed {
                        match mapped {
                            Some(PhysicalKey::ArrowUp) => {
                                broadcast_history_step(&app, &mut s, -1);
                                return EventResult::PreventDefault;
                            }
                            Some(PhysicalKey::ArrowDown) => {
                                broadcast_history_step(&app, &mut s, 1);
                                return EventResult::PreventDefault;
                            }
                            Some(PhysicalKey::Escape) => {
                                if app.get_broadcast_targets_open() {
                                    app.set_broadcast_targets_open(false);
                                } else {
                                    drop(s);
                                    app.invoke_focus_active_stage();
                                }
                                return EventResult::PreventDefault;
                            }
                            _ => {}
                        }
                    }
                    return EventResult::Propagate;
                }

                if !is_desktop && app.get_ssh_stage_focused() && !app.get_find_open() && !app.get_broadcast_input_focused() {
                    let Some(pk) = mapped else {
                        return EventResult::Propagate;
                    };
                    if !pressed {
                        return EventResult::PreventDefault;
                    }
                    if shift && !ctrl && !alt && !super_key
                        && matches!(
                            pk,
                            PhysicalKey::PageUp
                                | PhysicalKey::PageDown
                                | PhysicalKey::Home
                                | PhysicalKey::End
                        )
                    {
                        if let Some(TabRuntime {
                            backend: TabBackend::Ssh(ssh),
                            ..
                        }) = s.tabs.get(active_idx)
                        {
                            let snap = ssh.engine.snapshot_arc();
                            let page = (snap.rows.saturating_sub(2).max(1)) as i32;
                            match pk {
                                PhysicalKey::PageUp => ssh.engine.scroll_lines(page),
                                PhysicalKey::PageDown => ssh.engine.scroll_lines(-page),
                                PhysicalKey::Home => {
                                    let top = (snap.history_size.max(snap.rows)) as i32;
                                    ssh.engine.scroll_lines(top);
                                }
                                PhysicalKey::End => ssh.engine.scroll_to_bottom(),
                                _ => {}
                            }
                        }
                        return EventResult::PreventDefault;
                    }
                    match classify_terminal_shortcut_with_super(ctrl, shift, alt, super_key, pk) {
                        KeyDecision::App(shortcut) => {
                            handle_ssh_app_shortcut(&app, &mut s, active_idx, shortcut);
                            return EventResult::PreventDefault;
                        }
                        KeyDecision::PassToRemote => {
                            let txt = key_ev.text.as_deref().or_else(|| match &key_ev.logical_key {
                                Key::Character(c) => Some(c.as_str()),
                                Key::Named(NamedKey::Space) => Some(" "),
                                _ => None,
                            });
                            let app_cursor = match s.tabs.get(active_idx).map(|t| &t.backend) {
                                Some(TabBackend::Ssh(ssh)) => ssh.engine.input_modes().app_cursor,
                                _ => false,
                            };
                            if let Some(bytes) =
                                terminal_key_to_bytes_with_mode(pk, txt, ctrl, alt, shift, app_cursor)
                            {
                                send_live_or_active_bytes(&mut s, active_idx, bytes);
                            }
                            return EventResult::PreventDefault;
                        }
                    }
                }

                if is_rdp && app.get_rdp_stage_focused() {
                    if let Some(pk) = mapped {
                        if pressed && (ctrl || super_key) && !alt && matches!(pk, PhysicalKey::Char('v' | 'V')) {
                            sync_clipboard_to_active_rdp(&mut s, false);
                        }
                        let kb_remote = s
                            .tabs
                            .get(active_idx)
                            .is_some_and(|t| t.session.rdp_keyboard.eq_ignore_ascii_case("remote"));
                        let keep_local = !kb_remote
                            && (matches!(pk, PhysicalKey::SuperLeft | PhysicalKey::SuperRight)
                                || (alt && matches!(pk, PhysicalKey::Tab)));
                        if !keep_local {
                            if let Some((code, extended)) = physical_key_to_rdp_scancode(pk) {
                                if let Some(TabRuntime {
                                    backend: TabBackend::Rdp(rdp),
                                    ..
                                }) = s.tabs.get(active_idx)
                                {
                                    if let Some(h) = &rdp.handle {
                                        h.send(RdpCommand::KeyScancode {
                                            code,
                                            extended,
                                            pressed,
                                        });
                                    }
                                }
                                return EventResult::PreventDefault;
                            }
                        }
                    }
                } else if is_vnc && app.get_rdp_stage_focused() {
                    if let Some(pk) = mapped {
                        if pressed && (ctrl || super_key) && !alt && matches!(pk, PhysicalKey::Char('v' | 'V')) {
                            sync_clipboard_to_active_rdp(&mut s, false);
                        }
                        let txt = key_ev.text.as_deref().or_else(|| match &key_ev.logical_key {
                            Key::Character(c) => Some(c.as_str()),
                            Key::Named(NamedKey::Space) => Some(" "),
                            _ => None,
                        });
                        let scancode = physical_key_to_rdp_scancode(pk);
                        let keysym = physical_key_to_x11_keysym(pk, txt).unwrap_or(0);
                        if keysym != 0 || scancode.is_some() {
                            if let Some(TabRuntime {
                                backend: TabBackend::Vnc(vnc),
                                ..
                            }) = s.tabs.get(active_idx)
                            {
                                if !vnc.view_only {
                                    if let Some(h) = &vnc.handle {
                                        h.send(VncCommand::Key {
                                            keysym,
                                            down: pressed,
                                            scancode,
                                        });
                                    }
                                }
                            }
                            return EventResult::PreventDefault;
                        }
                    }
                }

                EventResult::Propagate
            }
            _ => EventResult::Propagate,
        }
    });
}

fn on_ui_frame_tick(app: &AppWindow, s: &mut AppState) {
    if let Some(idx) = s.pending_ensure_tab_visible.take() {
        app.invoke_ensure_tab_visible(idx as i32);
    }
    if s.window_center_attempts < 5 {
        if center_window_on_monitor(app) {
            s.window_center_attempts = u8::MAX;
        } else {
            s.window_center_attempts += 1;
        }
    }
    let now = Instant::now();
    let dt_ms = now.duration_since(s.last_tick).as_secs_f64() * 1000.0;
    s.last_tick = now;
    if s.frame_times_ms.len() >= 120 {
        s.frame_times_ms.pop_front();
    }
    s.frame_times_ms.push_back(dt_ms);
    if app.get_show_about_modal()
        && now.duration_since(s.last_perf_badge_at) >= Duration::from_millis(1000)
        && !s.frame_times_ms.is_empty()
    {
        s.last_perf_badge_at = now;
        let mut sorted: Vec<f64> = s.frame_times_ms.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let p95 = sorted[(sorted.len() * 95 / 100).min(sorted.len() - 1)];
        let next_badge = format!("UI p95: {p95:.1} ms");
        if next_badge != s.last_perf_badge_text {
            s.last_perf_badge_text = next_badge.clone();
            app.set_perf_badge(next_badge.into());
        }
    }

    // Kedaluwarsakan toast Stack otomatis sesudah 3.2 detik.
    if !s.toasts.is_empty() {
        let before = s.toasts.len();
        s.toasts.retain(|t| now < t.expires_at);
        if s.toasts.len() != before {
            sync_toast_model(app, s);
        }
    }

    // Cek hasil unlock/create CredentialVault dari spawn_blocking.
    if let Some(rx) = &mut s.vault_rx {
        if let Ok(result) = rx.try_recv() {
            s.vault_rx = None;
            app.set_vault_busy(false);
            match result {
                VaultJobResult::Unlocked(v) => {
                    s.store.vault = v;
                    s.store.vault_exists = true;
                    s.store.vault_damaged = false;
                    s.last_activity_at = now;
                    app.set_vault_master_input("".into());
                    app.set_vault_confirm_input("".into());
                    app.set_se_error_msg("".into());
                    app.set_qc_error_msg("".into());
                    refresh_vault_ui(app, s);
                    app.set_vault_status_msg("Vault unlocked successfully.".into());
                    app.set_status_text("Credential Vault unlocked.".into());
                    app.set_show_vault_modal(false);
                    push_toast(app, s, "ok", "Credential Vault unlocked.");
                    run_pending_after_unlock(app, s);
                }
                VaultJobResult::Created(v) => {
                    s.store.vault = v;
                    s.store.vault_exists = true;
                    s.store.vault_damaged = false;
                    s.last_activity_at = now;
                    app.set_vault_master_input("".into());
                    app.set_vault_confirm_input("".into());
                    app.set_se_error_msg("".into());
                    app.set_qc_error_msg("".into());
                    refresh_vault_ui(app, s);
                    app.set_vault_status_msg("New vault created and unlocked.".into());
                    app.set_status_text("New Credential Vault created.".into());
                    app.set_show_vault_modal(false);
                    push_toast(app, s, "ok", "New vault created and unlocked.");
                    run_pending_after_unlock(app, s);
                }
                VaultJobResult::Rekeyed { vault, sessions } => {
                    s.store.vault = vault;
                    s.store.sessions = sessions;
                    s.store.vault_exists = true;
                    s.store.vault_damaged = false;
                    s.last_activity_at = now;
                    clear_vault_change_pw_inputs(app);
                    refresh_vault_ui(app, s);
                    refresh_sidebar_model(app, s);
                    app.set_vault_status_msg("Master password updated.".into());
                    app.set_status_text("Master password updated.".into());
                    push_toast(app, s, "ok", "Master password updated.");
                }
                VaultJobResult::Error(msg) => {
                    app.set_vault_status_msg(msg.as_str().into());
                    app.set_status_text(msg.as_str().into());
                    push_toast(app, s, "err", msg);
                }
            }
        }
    }

    // Drain hasil prefetch nama host NetBIOS/DNS RDP dari background task.
    let mut prefetched_names = Vec::new();
    while let Ok(pair) = s.rdp_prefetch_rx.try_recv() {
        prefetched_names.push(pair);
    }
    for (host, netbios_name) in prefetched_names {
        let _ = s.store.record_rdp_server_name(&host, &netbios_name);
    }

    if should_auto_lock_vault(
        s.store.vault.unlocked(),
        s.store.settings.vault_auto_lock_mins,
        now.duration_since(s.last_activity_at).as_secs(),
    ) {
        let mins = s.store.settings.vault_auto_lock_mins.unwrap_or(0);
        lock_vault_internal(
            app,
            s,
            Some(format!("Vault locked automatically after {mins} min inactivity.")),
        );
    }

    // Drain event asinkron di seluruh tab (tab latar tetap memproses event status/log).
    let mut tab_model_dirty = false;
    let mut sidebar_status_dirty = false;
    let mut status_msg: Option<String> = None;
    let mut reopen_sftp_tabs: Vec<usize> = Vec::new();
    let mut sftp_ui_dirty = false;
    let mut sftp_transfers_dirty = false;
    let mut sftp_transfer_urgent = false;
    let mut active_tunnels_dirty = false;

    // Drain hasil operasi latar belakang (impor/ekspor/dry-run/hapus lokal).
    let mut bg_results = Vec::new();
    while let Ok(res) = s.bg_job_rx.try_recv() {
        bg_results.push(res);
    }
    for job in bg_results {
        match job {
            BgJobResult::LocalDelete { tab_id, result } => match result {
                Ok(n) => {
                    if let Some(t_idx) = s.tabs.iter().position(|t| t.tab_id == tab_id) {
                        if let TabBackend::Ssh(ssh) = &mut s.tabs[t_idx].backend {
                            ssh.sftp.local_selected.clear();
                            refresh_local_pane(&mut ssh.sftp);
                        }
                        if s.active_tab_idx == Some(t_idx) {
                            sftp_ui_dirty = true;
                        }
                    }
                    push_toast(app, s, "info", format!("Deleted {n} local item(s)."));
                }
                Err(e) => {
                    push_toast(app, s, "err", format!("Local delete failed: {e}"));
                }
            },
            BgJobResult::DryRun { result } => match result {
                Ok(report) => app.set_import_report_text(format_dry_run_report(&report).into()),
                Err(e) => app.set_import_report_text(format!("Dry-run failed: {e}").into()),
            },
            BgJobResult::ImportPorter {
                label,
                src,
                note,
                result,
            } => match result {
                Ok(res) => match s.store.merge_porter_import(res) {
                    Ok((imported, skipped)) => {
                        let msg = format!(
                            "{label} import complete: {imported} session(s) merged, {skipped} skipped.\nSource: {}\n{note}",
                            src.display()
                        );
                        app.set_import_report_text(msg.into());
                        refresh_all_ui_models(app, s);
                        let summary_status = format!("Imported {imported} session(s) from {label}.");
                        app.set_status_text(summary_status.as_str().into());
                        push_toast(app, s, "ok", summary_status);
                    }
                    Err(e) => app.set_import_report_text(format!("Import failed: {e}").into()),
                },
                Err(e) => app.set_import_report_text(format!("Import failed: {e}").into()),
            },
            BgJobResult::ImportNetshell { result } => match result {
                Ok((new_store, summary)) => {
                    s.store = new_store;
                    let msg = format!(
                        "Atomic import complete: {} verified session(s), {} known_hosts, vault_copied={}.\n\n{}",
                        summary.verified_sessions,
                        summary.known_hosts_copied,
                        summary.vault_copied,
                        format_dry_run_report(&summary.dry_run)
                    );
                    app.set_import_report_text(msg.into());
                    let recovery_count = s.store.workspace.sessions.len() as i32;
                    app.set_recovery_count(recovery_count);
                    app.set_recovery_dismissed(recovery_count == 0);
                    refresh_all_ui_models(app, s);
                    let summary_status = format!(
                        "Import complete: {} profile(s) ready in Remox.",
                        summary.verified_sessions
                    );
                    app.set_status_text(summary_status.as_str().into());
                    push_toast(app, s, "ok", summary_status);
                }
                Err(e) => app.set_import_report_text(format!("Import failed: {e}").into()),
            },
            BgJobResult::ExportDone {
                report,
                toast_kind,
                toast_msg,
            } => {
                app.set_import_report_text(report.into());
                if toast_kind == "ok" {
                    app.set_status_text(toast_msg.as_str().into());
                }
                push_toast(app, s, toast_kind, toast_msg);
            }
        }
    }
    let mut pending_toasts: Vec<(&'static str, String)> = Vec::new();
    let mut auto_reconnect_tabs: Vec<usize> = Vec::new();
    let mut rdp_pinned_certs: Vec<(String, String)> = Vec::new();
    let mut vnc_pinned_hosts: Vec<(String, String)> = Vec::new();
    let mut rdp_resolved_names: Vec<(String, String)> = Vec::new();
    let mut rdp_clipboard_updates: Vec<(usize, ClipboardContent)> = Vec::new();
    let mut sync_active_desktop_clip = false;

    for idx in 0..s.tabs.len() {
        let tab_id = s.tabs[idx].tab_id.clone();
        let auto_reconn_cfg = if s.tabs[idx].session.auto_reconnect {
            Some((
                s.tabs[idx].session.reconnect_delay.clamp(1, 120) as u64,
                s.tabs[idx].session.reconnect_max.clamp(1, 50) as u32,
            ))
        } else {
            None
        };
        let active_is_this_tab = s.active_tab_idx == Some(idx);
        let tab = &mut s.tabs[idx];
        if let TabBackend::Ssh(ssh) = &mut tab.backend {
            let can_reopen_sftp = ssh.sftp.open && !ssh.sftp.running && !ssh.sftp.connecting;
            let mut ssh_fatal_msg: Option<String> = None;
            match &mut ssh.events {
                Some(TerminalEventRx::Ssh(rx)) => {
                    let mut drained = Vec::new();
                    while let Ok(ev) = rx.try_recv() {
                        drained.push(ev);
                    }
                    for ev in drained {
                        match ev {
                            SshEvent::StateChanged(st) => {
                                let (kind, label) = match st {
                                    SshState::Connecting => (1, "Connecting".to_string()),
                                    SshState::Connected => (2, "Connected".to_string()),
                                    SshState::Disconnected => (0, "Disconnected".to_string()),
                                    SshState::Failed => (3, "Failed".to_string()),
                                };
                                tab.status_kind = kind;
                                tab.status_label = label;
                                tab_model_dirty = true;
                                sidebar_status_dirty = true;
                                match st {
                                    SshState::Connected => {
                                        ssh.reconnect_attempts = 0;
                                        ssh.next_reconnect_at = None;
                                        ssh.reconnect_blocked = false;
                                        if can_reopen_sftp {
                                            reopen_sftp_tabs.push(idx);
                                        }
                                    }
                                    SshState::Disconnected | SshState::Failed => {
                                        for t in &mut ssh.tunnels {
                                            t.active = false;
                                            t.active_conns = 0;
                                        }
                                        if active_is_this_tab {
                                            active_tunnels_dirty = true;
                                        }
                                        if let Some((delay_secs, max_attempts)) = auto_reconn_cfg {
                                            if !ssh.reconnect_blocked {
                                                if ssh.reconnect_attempts < max_attempts {
                                                    if ssh.next_reconnect_at.is_none() {
                                                        ssh.reconnect_attempts += 1;
                                                        ssh.next_reconnect_at = Some(
                                                            now + Duration::from_secs(delay_secs),
                                                        );
                                                        tab.status_kind = 1;
                                                        tab.status_label = format!(
                                                            "Reconnecting ({}/{max_attempts})",
                                                            ssh.reconnect_attempts
                                                        );
                                                        let notice = format!(
                                                            "\r\n[Remox] Connection closed. Reconnecting in {delay_secs}s (attempt {}/{max_attempts})...\r\n",
                                                            ssh.reconnect_attempts
                                                        );
                                                        ssh.engine.try_feed_bytes(notice.as_bytes());
                                                    }
                                                } else {
                                                    ssh.reconnect_blocked = true;
                                                    let notice = format!(
                                                        "\r\n[Remox] Auto-reconnect stopped after {max_attempts} attempts.\r\n"
                                                    );
                                                    ssh.engine.try_feed_bytes(notice.as_bytes());
                                                }
                                            }
                                        }
                                    }
                                    SshState::Connecting => {}
                                }
                            }
                            SshEvent::HostKey(hk) => {
                                tab.security_info = format_hostkey_summary(&hk);
                                if active_is_this_tab {
                                    app.set_active_tab_security_info(
                                        tab.security_info.as_str().into(),
                                    );
                                }
                            }
                            SshEvent::HostKeyPrompt { check, responder } => {
                                s.hostkey_queue.push_back(PendingHostKey {
                                    tab_id: tab_id.clone(),
                                    kind: PendingTrustKind::Ssh { check, responder },
                                });
                            }
                            SshEvent::AuthPrompt {
                                name,
                                instructions,
                                prompts,
                                responder,
                            } => {
                                if prompts.is_empty() {
                                    if let Ok(mut guard) = responder.lock() {
                                        if let Some(tx) = guard.take() {
                                            let _ = tx.send(Some(Vec::new()));
                                        }
                                    }
                                } else {
                                    s.mfa_queue.push_back(PendingMfa {
                                        tab_id: tab_id.clone(),
                                        title: if name.trim().is_empty() {
                                            "SSH Multi-Factor Authentication".to_string()
                                        } else {
                                            name
                                        },
                                        instructions,
                                        prompts,
                                        default_answer_0: String::new(),
                                        responder: PendingMfaResponder::Ssh(responder),
                                    });
                                }
                            }
                            SshEvent::FatalAuthOrHostKey(msg) => {
                                ssh.reconnect_blocked = true;
                                ssh.next_reconnect_at = None;
                                write_terminal_error_banner(
                                    &ssh.engine,
                                    "Authentication / Host Key Failed",
                                    &msg,
                                    "Verify credentials or host key, then click Reconnect.",
                                );
                                pending_toasts.push(("err", msg.clone()));
                                ssh_fatal_msg = Some(msg.clone());
                                status_msg = Some(msg);
                            }
                            SshEvent::TunnelStatus(upd) => {
                                apply_tunnel_status_update(&mut ssh.tunnels, &upd);
                                if let Some(err) = upd.error.as_deref().filter(|e| !e.is_empty()) {
                                    if !upd.active {
                                        pending_toasts.push((
                                            "err",
                                            format!("Tunnel {}: {err}", upd.id),
                                        ));
                                    }
                                }
                                if active_is_this_tab {
                                    active_tunnels_dirty = true;
                                }
                            }
                            SshEvent::Error(err) => {
                                if ssh_fatal_msg.as_deref() != Some(err.as_str()) {
                                    write_terminal_error_banner(
                                        &ssh.engine,
                                        "Connection Error",
                                        &err,
                                        "Check host reachability or credentials, then click Reconnect.",
                                    );
                                    pending_toasts.push(("err", err.clone()));
                                }
                                status_msg = Some(err);
                            }
                        }
                    }
                }
                Some(TerminalEventRx::Telnet(rx)) => {
                    let mut drained = Vec::new();
                    while let Ok(ev) = rx.try_recv() {
                        drained.push(ev);
                    }
                    for ev in drained {
                        match ev {
                            TelnetEvent::StateChanged(st) => {
                                let (kind, label) = match st {
                                    SshState::Connecting => (1, "Connecting".to_string()),
                                    SshState::Connected => (2, "Connected".to_string()),
                                    SshState::Disconnected => (0, "Disconnected".to_string()),
                                    SshState::Failed => (3, "Failed".to_string()),
                                };
                                tab.status_kind = kind;
                                tab.status_label = label;
                                tab_model_dirty = true;
                                sidebar_status_dirty = true;
                                match st {
                                    SshState::Connected => {
                                        ssh.reconnect_attempts = 0;
                                        ssh.next_reconnect_at = None;
                                        ssh.reconnect_blocked = false;
                                    }
                                    SshState::Disconnected | SshState::Failed => {
                                        for t in &mut ssh.tunnels {
                                            t.active = false;
                                            t.active_conns = 0;
                                        }
                                        if active_is_this_tab {
                                            active_tunnels_dirty = true;
                                        }
                                        if let Some((delay_secs, max_attempts)) = auto_reconn_cfg {
                                            if !ssh.reconnect_blocked {
                                                if ssh.reconnect_attempts < max_attempts {
                                                    if ssh.next_reconnect_at.is_none() {
                                                        ssh.reconnect_attempts += 1;
                                                        ssh.next_reconnect_at = Some(
                                                            now + Duration::from_secs(delay_secs),
                                                        );
                                                        tab.status_kind = 1;
                                                        tab.status_label = format!(
                                                            "Reconnecting ({}/{max_attempts})",
                                                            ssh.reconnect_attempts
                                                        );
                                                        let notice = format!(
                                                            "\r\n[Remox] Telnet closed. Reconnecting in {delay_secs}s (attempt {}/{max_attempts})...\r\n",
                                                            ssh.reconnect_attempts
                                                        );
                                                        ssh.engine.try_feed_bytes(notice.as_bytes());
                                                    }
                                                } else {
                                                    ssh.reconnect_blocked = true;
                                                    let notice = format!(
                                                        "\r\n[Remox] Auto-reconnect stopped after {max_attempts} attempts.\r\n"
                                                    );
                                                    ssh.engine.try_feed_bytes(notice.as_bytes());
                                                }
                                            }
                                        }
                                    }
                                    SshState::Connecting => {}
                                }
                            }
                            TelnetEvent::Error(err) => {
                                write_terminal_error_banner(
                                    &ssh.engine,
                                    "Telnet Error",
                                    &err,
                                    "Click Reconnect to try again.",
                                );
                                pending_toasts.push(("err", err.clone()));
                                status_msg = Some(err);
                            }
                        }
                    }
                }
                Some(TerminalEventRx::Serial(rx)) => {
                    let mut drained = Vec::new();
                    while let Ok(ev) = rx.try_recv() {
                        drained.push(ev);
                    }
                    for ev in drained {
                        match ev {
                            SerialEvent::StateChanged(st) => {
                                let (kind, label) = match st {
                                    SshState::Connecting => (1, "Connecting".to_string()),
                                    SshState::Connected => (2, "Connected".to_string()),
                                    SshState::Disconnected => (0, "Disconnected".to_string()),
                                    SshState::Failed => (3, "Failed".to_string()),
                                };
                                tab.status_kind = kind;
                                tab.status_label = label;
                                tab_model_dirty = true;
                                sidebar_status_dirty = true;
                            }
                            SerialEvent::Error(err) => {
                                write_terminal_error_banner(
                                    &ssh.engine,
                                    "Serial Error",
                                    &err,
                                    "Check COM port availability, then click Reconnect.",
                                );
                                pending_toasts.push(("err", err.clone()));
                                status_msg = Some(err);
                            }
                        }
                    }
                }
                Some(TerminalEventRx::Local(rx)) => {
                    let mut drained = Vec::new();
                    while let Ok(ev) = rx.try_recv() {
                        drained.push(ev);
                    }
                    for ev in drained {
                        match ev {
                            LocalEvent::StateChanged(st) => {
                                let (kind, label) = match st {
                                    SshState::Connecting => (1, "Starting".to_string()),
                                    SshState::Connected => (2, "Connected".to_string()),
                                    SshState::Disconnected => (0, "Exited".to_string()),
                                    SshState::Failed => (3, "Failed".to_string()),
                                };
                                tab.status_kind = kind;
                                tab.status_label = label;
                                tab_model_dirty = true;
                                sidebar_status_dirty = true;
                            }
                            LocalEvent::Error(err) => {
                                write_terminal_error_banner(
                                    &ssh.engine,
                                    "Local Terminal Error",
                                    &err,
                                    "Check the shell executable and click Reconnect.",
                                );
                                pending_toasts.push(("err", err.clone()));
                                status_msg = Some(err);
                            }
                            LocalEvent::Exited(code) => {
                                let msg = match code {
                                    Some(c) => format!("\r\n[Process exited with code {c}]\r\n"),
                                    None => "\r\n[Process exited]\r\n".to_string(),
                                };
                                ssh.engine.try_feed_bytes(msg.as_bytes());
                            }
                        }
                    }
                }
                None => {}
            }
            if ssh.next_reconnect_at.is_some_and(|dl| now >= dl) {
                ssh.next_reconnect_at = None;
                auto_reconnect_tabs.push(idx);
            }
        } else if let TabBackend::Rdp(_) = &mut s.tabs[idx].backend {
            let tab = &mut s.tabs[idx];
            let TabBackend::Rdp(rdp) = &mut tab.backend else {
                continue;
            };
            let mut drained = Vec::new();
            if let Some(rx) = &mut rdp.events {
                while let Ok(ev) = rx.try_recv() {
                    drained.push(ev);
                }
            }
            for ev in drained {
                match ev {
                    RdpEvent::StateChanged(st) => {
                        let (kind, label) = match st {
                            RdpState::Connecting => (1, "Connecting"),
                            RdpState::Connected => (2, "Connected"),
                            RdpState::Disconnected => (0, "Disconnected"),
                            RdpState::Failed => (3, "Failed"),
                        };
                        tab.status_kind = kind;
                        tab.status_label = label.to_string();
                        tab_model_dirty = true;
                        sidebar_status_dirty = true;
                        match st {
                            RdpState::Connected => {
                                rdp.ever_connected = true;
                                rdp.reconnect_attempts = 0;
                                rdp.next_reconnect_at = None;
                                rdp.last_error.clear();
                                rdp.last_clipboard_seq = 0;
                                rdp.last_sent_clipboard.clear();
                                rdp.last_sent_files.clear();
                                if active_is_this_tab && tab.session.rdp_clipboard {
                                    sync_active_desktop_clip = true;
                                }
                            }
                            RdpState::Disconnected | RdpState::Failed => {
                                if rdp.ever_connected && !rdp.reconnect_blocked {
                                    if let Some((delay_s, max_attempts)) = auto_reconn_cfg {
                                        if rdp.reconnect_attempts < max_attempts {
                                            rdp.reconnect_attempts += 1;
                                            let attempt = rdp.reconnect_attempts;
                                            rdp.next_reconnect_at =
                                                Some(now + Duration::from_secs(delay_s));
                                            pending_toasts.push((
                                                "info",
                                                format!("RDP auto-reconnect {attempt}/{max_attempts}..."),
                                            ));
                                        }
                                    }
                                }
                            }
                            RdpState::Connecting => {}
                        }
                    }
                    RdpEvent::CertInfo(info) => {
                        tab.security_info = info;
                    }
                    RdpEvent::CertPrompt { prompt, responder } => {
                        s.hostkey_queue.push_back(PendingHostKey {
                            tab_id: tab_id.clone(),
                            kind: PendingTrustKind::Rdp {
                                prompt,
                                responder: Arc::new(Mutex::new(Some(responder))),
                            },
                        });
                    }
                    RdpEvent::CertPinned {
                        endpoint_key,
                        fingerprint,
                    } => {
                        rdp_pinned_certs.push((endpoint_key, fingerprint));
                    }
                    RdpEvent::ResolvedServerName { host, netbios_name } => {
                        rdp_resolved_names.push((host, netbios_name));
                    }
                    RdpEvent::ClipboardReceived(txt) => {
                        rdp.last_sent_clipboard = txt.clone();
                        rdp.last_sent_files.clear();
                        rdp_clipboard_updates.push((idx, ClipboardContent::Text(txt)));
                    }
                    RdpEvent::ClipboardFilesReceived { paths, .. } => {
                        rdp.last_sent_files = paths.clone();
                        rdp.last_sent_clipboard.clear();
                        rdp_clipboard_updates.push((idx, ClipboardContent::Files(paths)));
                    }
                    RdpEvent::ClipboardTransferStatus { kind, message }
                    | RdpEvent::Notice { kind, message } => {
                        let toast_kind = match kind.as_str() {
                            "ok" => "ok",
                            "err" => "err",
                            _ => "info",
                        };
                        pending_toasts.push((toast_kind, message.clone()));
                        status_msg = Some(message);
                    }
                    RdpEvent::AuthFailed(err) => {
                        rdp.reconnect_blocked = true;
                        rdp.next_reconnect_at = None;
                        rdp.last_error = err.clone();
                        pending_toasts.push(("err", err.clone()));
                        status_msg = Some(err);
                        tab_model_dirty = true;
                    }
                    RdpEvent::Error(err) => {
                        rdp.last_error = err.clone();
                        pending_toasts.push(("err", err.clone()));
                        status_msg = Some(err);
                        tab_model_dirty = true;
                    }
                }
            }
            if rdp.next_reconnect_at.is_some_and(|dl| now >= dl) {
                rdp.next_reconnect_at = None;
                auto_reconnect_tabs.push(idx);
            }
        } else if let TabBackend::Vnc(_) = &mut s.tabs[idx].backend {
            let tab = &mut s.tabs[idx];
            let TabBackend::Vnc(vnc) = &mut tab.backend else {
                continue;
            };
            let mut drained = Vec::new();
            if let Some(rx) = &mut vnc.events {
                while let Ok(ev) = rx.try_recv() {
                    drained.push(ev);
                }
            }
            for ev in drained {
                match ev {
                    VncEvent::StateChanged(st) => {
                        let (kind, label) = match st {
                            VncState::Connecting => (1, "Connecting"),
                            VncState::Connected => (2, "Connected"),
                            VncState::Disconnected => (0, "Disconnected"),
                            VncState::Failed => (3, "Failed"),
                        };
                        tab.status_kind = kind;
                        tab.status_label = label.to_string();
                        tab_model_dirty = true;
                        sidebar_status_dirty = true;
                        match st {
                            VncState::Connected => {
                                vnc.ever_connected = true;
                                vnc.auth_failed = false;
                                vnc.reconnect_attempts = 0;
                                vnc.next_reconnect_at = None;
                                vnc.last_error.clear();
                                if active_is_this_tab && vnc.enable_clipboard && !vnc.view_only {
                                    sync_active_desktop_clip = true;
                                }
                            }
                            VncState::Disconnected | VncState::Failed => {
                                if vnc.ever_connected && !vnc.reconnect_blocked {
                                    if let Some((delay_s, max_attempts)) = auto_reconn_cfg {
                                        if vnc.reconnect_attempts < max_attempts {
                                            vnc.reconnect_attempts += 1;
                                            let attempt = vnc.reconnect_attempts;
                                            vnc.next_reconnect_at =
                                                Some(now + Duration::from_secs(delay_s));
                                            pending_toasts.push((
                                                "info",
                                                format!("VNC auto-reconnect {attempt}/{max_attempts}..."),
                                            ));
                                        }
                                    }
                                }
                            }
                            VncState::Connecting => {}
                        }
                    }
                    VncEvent::SecurityInfo(info) => {
                        tab.security_info = info.clone();
                        status_msg = Some(info);
                    }
                    VncEvent::SecurityMeta { label, badge } => {
                        vnc.proto_badge = badge;
                        tab.security_info = label;
                        tab_model_dirty = true;
                    }
                    VncEvent::DesktopNameChanged(name) => {
                        if !name.trim().is_empty() {
                            let info = format!("VNC · {}", name.trim());
                            status_msg = Some(info);
                        }
                    }
                    VncEvent::Notice(msg) => {
                        pending_toasts.push(("info", msg.clone()));
                        status_msg = Some(msg);
                    }
                    VncEvent::DesktopResized(w, h) => {
                        if active_is_this_tab {
                            let sc = s.scale_factor.max(0.5);
                            app.set_rdp_actual_w(f32::from(w) / sc);
                            app.set_rdp_actual_h(f32::from(h) / sc);
                        }
                    }
                    VncEvent::TrustPrompt { prompt, responder } => {
                        s.hostkey_queue.push_back(PendingHostKey {
                            tab_id: tab_id.clone(),
                            kind: PendingTrustKind::Vnc {
                                prompt,
                                responder: Arc::new(Mutex::new(Some(responder))),
                            },
                        });
                    }
                    VncEvent::AuthPrompt { prompt, responder } => {
                        let fail_prefix = if prompt.after_auth_fail {
                            "Sign-in failed. "
                        } else {
                            ""
                        };
                        let (instructions, prompts, default_user) = if prompt.need_username {
                            (
                                format!(
                                    "{fail_prefix}The VNC server {}:{} asks for a username and password.",
                                    prompt.host, prompt.port
                                ),
                                vec![
                                    MfaPromptItem {
                                        prompt: "Username".to_string(),
                                        echo: true,
                                    },
                                    MfaPromptItem {
                                        prompt: "Password".to_string(),
                                        echo: false,
                                    },
                                ],
                                prompt.default_username,
                            )
                        } else {
                            (
                                format!(
                                    "{fail_prefix}The VNC server {}:{} asks for a password.",
                                    prompt.host, prompt.port
                                ),
                                vec![MfaPromptItem {
                                    prompt: "VNC Password".to_string(),
                                    echo: false,
                                }],
                                String::new(),
                            )
                        };
                        s.mfa_queue.push_back(PendingMfa {
                            tab_id: tab_id.clone(),
                            title: "VNC Sign-In".to_string(),
                            instructions,
                            prompts,
                            default_answer_0: default_user,
                            responder: PendingMfaResponder::Vnc(Arc::new(Mutex::new(Some(responder)))),
                        });
                    }
                    VncEvent::HostPinned {
                        endpoint_key,
                        fingerprint,
                    } => {
                        vnc_pinned_hosts.push((endpoint_key, fingerprint));
                    }
                    VncEvent::ClipboardReceived(txt) => {
                        if vnc.enable_clipboard {
                            vnc.last_sent_clipboard = txt.clone();
                            rdp_clipboard_updates.push((idx, ClipboardContent::Text(txt)));
                        }
                    }
                    VncEvent::AuthFailed(err) => {
                        vnc.auth_failed = true;
                        vnc.saved_password = Zeroizing::new(String::new());
                        vnc.reconnect_blocked = true;
                        vnc.next_reconnect_at = None;
                        vnc.last_error = err.clone();
                        pending_toasts.push(("err", err.clone()));
                        status_msg = Some(err);
                        tab_model_dirty = true;
                    }
                    VncEvent::Error(err) => {
                        vnc.last_error = err.clone();
                        pending_toasts.push(("err", err.clone()));
                        status_msg = Some(err);
                        tab_model_dirty = true;
                    }
                }
            }
            if vnc.next_reconnect_at.is_some_and(|dl| now >= dl) {
                vnc.next_reconnect_at = None;
                auto_reconnect_tabs.push(idx);
            }
        }
    }

    for (endpoint_key, fingerprint) in rdp_pinned_certs {
        if let Err(e) = s.store.pin_rdp_cert(&endpoint_key, &fingerprint) {
            pending_toasts.push(("err", e));
        }
    }
    for (endpoint_key, fingerprint) in vnc_pinned_hosts {
        if let Err(e) = s.store.pin_vnc_host(&endpoint_key, &fingerprint) {
            pending_toasts.push(("err", e));
        }
    }
    for (host, netbios_name) in rdp_resolved_names {
        let _ = s.store.record_rdp_server_name(&host, &netbios_name);
    }
    if now.duration_since(s.last_clipboard_poll_at) >= Duration::from_millis(250) {
        s.last_clipboard_poll_at = now;
        if !sync_active_desktop_clip {
            let active_clip_prev = s.active_tab_idx.and_then(|idx| match s.tabs.get(idx) {
                Some(TabRuntime {
                    session,
                    status_kind: 2, // Connected
                    backend: TabBackend::Rdp(rdp),
                    ..
                }) if session.rdp_clipboard => Some(rdp.last_clipboard_seq),
                Some(TabRuntime {
                    status_kind: 2, // Connected
                    backend: TabBackend::Vnc(vnc),
                    ..
                }) if vnc.enable_clipboard && !vnc.view_only => Some(vnc.last_clipboard_seq),
                _ => None,
            });
            if let Some(prev_seq) = active_clip_prev {
                let seq = s.clipboard.sequence_number();
                if seq != 0 && seq != prev_seq {
                    sync_active_desktop_clip = true;
                }
            }
        }
    }
    if sync_active_desktop_clip {
        sync_clipboard_to_active_rdp(s, false);
    }
    for (tab_idx, content) in rdp_clipboard_updates {
        let write_res = match &content {
            ClipboardContent::Text(txt) => s.clipboard.set_text(txt),
            ClipboardContent::Files(paths) => s.clipboard.set_files(paths),
        };
        if let Err(err) = write_res {
            pending_toasts.push(("err", format!("Clipboard sync error: {err}")));
            continue;
        }
        let new_seq = s.clipboard.sequence_number();
        match s.tabs.get_mut(tab_idx).map(|t| &mut t.backend) {
            Some(TabBackend::Rdp(rdp)) => {
                rdp.last_clipboard_seq = new_seq;
                match content {
                    ClipboardContent::Text(txt) => {
                        rdp.last_sent_clipboard = txt;
                        rdp.last_sent_files.clear();
                    }
                    ClipboardContent::Files(paths) => {
                        rdp.last_sent_files = paths;
                        rdp.last_sent_clipboard.clear();
                    }
                }
            }
            Some(TabBackend::Vnc(vnc)) => {
                vnc.last_clipboard_seq = new_seq;
                if let ClipboardContent::Text(txt) = content {
                    vnc.last_sent_clipboard = txt;
                }
            }
            _ => {}
        }
    }

    for idx in reopen_sftp_tabs {
        start_sftp_channel(s, idx);
        if s.active_tab_idx == Some(idx) {
            sftp_ui_dirty = true;
        }
    }

    for idx in auto_reconnect_tabs {
        if s.tabs.get(idx).is_some_and(TabRuntime::is_rdp) {
            restart_rdp_tab_in_place(app, s, idx);
        } else if s.tabs.get(idx).is_some_and(TabRuntime::is_vnc) {
            restart_vnc_tab_in_place(app, s, idx);
        } else {
            restart_ssh_tab_in_place(app, s, idx);
        }
        tab_model_dirty = true;
        sidebar_status_dirty = true;
    }

    let mut editor_loaded: Option<(String, String, String)> = None;
    let mut editor_load_err: Option<(String, String, String)> = None;
    let mut editor_saved: Option<(String, String, String)> = None;
    let mut editor_save_err: Option<(String, String, String)> = None;

    for idx in 0..s.tabs.len() {
        let tab_id = s.tabs[idx].tab_id.clone();
        if let TabBackend::Ssh(ssh) = &mut s.tabs[idx].backend {
            if let Some(mut open_rx) = ssh.sftp.open_rx.take() {
                match open_rx.try_recv() {
                    Ok(Ok(handle)) => {
                        ssh.sftp.handle = Some(handle);
                        ssh.sftp.connecting = false;
                        ssh.sftp.running = true;
                        ssh.sftp.status_kind = 2;
                        ssh.sftp.status_label = "Ready".to_string();
                        if s.active_tab_idx == Some(idx) {
                            sftp_ui_dirty = true;
                        }
                    }
                    Ok(Err(err)) => {
                        ssh.sftp.connecting = false;
                        ssh.sftp.running = false;
                        ssh.sftp.status_kind = 3;
                        ssh.sftp.status_label = "Error".to_string();
                        pending_toasts.push(("err", err.clone()));
                        status_msg = Some(err);
                        if s.active_tab_idx == Some(idx) {
                            sftp_ui_dirty = true;
                        }
                    }
                    Err(oneshot::error::TryRecvError::Empty) => {
                        ssh.sftp.open_rx = Some(open_rx);
                    }
                    Err(oneshot::error::TryRecvError::Closed) => {
                        ssh.sftp.connecting = false;
                        ssh.sftp.status_kind = 3;
                        ssh.sftp.status_label = "Error".to_string();
                        if s.active_tab_idx == Some(idx) {
                            sftp_ui_dirty = true;
                        }
                    }
                }
            }

            if let Some(mut load_rx) = ssh.sftp.local_load_rx.take() {
                match load_rx.try_recv() {
                    Ok((loaded_path, entries, free)) => {
                        if ssh.sftp.local_path == loaded_path {
                            ssh.sftp.local_entries = entries;
                            let valid: HashSet<String> =
                                ssh.sftp.local_entries.iter().map(|e| e.path.clone()).collect();
                            ssh.sftp.local_selected.retain(|p| valid.contains(p));
                            ssh.sftp.local_free = free;
                            ssh.sftp.local_loaded = true;
                            if s.active_tab_idx == Some(idx) {
                                sftp_ui_dirty = true;
                            }
                        }
                    }
                    Err(oneshot::error::TryRecvError::Closed) => {}
                    Err(oneshot::error::TryRecvError::Empty) => {
                        ssh.sftp.local_load_rx = Some(load_rx);
                    }
                }
            }

            if let Some(mut df_rx) = ssh.sftp.df_rx.take() {
                match df_rx.try_recv() {
                    Ok(Some(summary)) => {
                        ssh.sftp.remote_free = summary;
                        if s.active_tab_idx == Some(idx) {
                            sftp_ui_dirty = true;
                        }
                    }
                    Ok(None) | Err(oneshot::error::TryRecvError::Closed) => {}
                    Err(oneshot::error::TryRecvError::Empty) => {
                        ssh.sftp.df_rx = Some(df_rx);
                    }
                }
            }

            let mut sftp_events = Vec::new();
            if let Some(rx) = &mut ssh.sftp.rx {
                while let Ok(ev) = rx.try_recv() {
                    sftp_events.push(ev);
                }
            }
            let mut need_df = false;
            for ev in sftp_events {
                match ev {
                    SftpEvent::Ready { home_path, mode_label } => {
                        ssh.sftp.remote_home = home_path.clone();
                        if ssh.sftp.remote_path.is_empty() || ssh.sftp.remote_path == "." {
                            ssh.sftp.remote_path = home_path.clone();
                        }
                        if ssh.sftp.follow_terminal {
                            if let Some(cwd) = ssh.engine.current_cwd() {
                                if let Some(target) = resolve_terminal_cwd(
                                    &cwd.path,
                                    cwd.user_hint.as_deref(),
                                    &home_path,
                                ) {
                                    ssh.sftp.remote_path = target;
                                }
                                ssh.sftp.last_followed_cwd_gen = cwd.generation;
                            }
                        }
                        ssh.sftp.mode_label = mode_label;
                        ssh.sftp.connecting = false;
                        ssh.sftp.running = true;
                        ssh.sftp.status_kind = 2;
                        ssh.sftp.status_label = "Ready".to_string();
                        if let Some(h) = &ssh.sftp.handle {
                            h.request_list(&ssh.sftp.remote_path);
                        }
                        need_df = true;
                    }
                    SftpEvent::Listed { path, entries } => {
                        ssh.sftp.remote_path = path;
                        ssh.sftp.remote_entries = entries;
                        let valid_paths: HashSet<String> =
                            ssh.sftp.remote_entries.iter().map(|e| e.path.clone()).collect();
                        ssh.sftp.remote_selected.retain(|p| valid_paths.contains(p));
                        if s.active_tab_idx == Some(idx) {
                            sftp_ui_dirty = true;
                        }
                    }
                    SftpEvent::OpSuccess { op: _, refresh_path, message } => {
                        pending_toasts.push(("ok", message.clone()));
                        status_msg = Some(message);
                        if !refresh_path.is_empty() {
                            if let Some(h) = &ssh.sftp.handle {
                                h.request_list(&refresh_path);
                            }
                        }
                        if s.active_tab_idx == Some(idx) {
                            sftp_ui_dirty = true;
                        }
                    }
                    SftpEvent::TransferUpdate(prog) => {
                        let is_terminal = prog.done || prog.failed;
                        let refresh_remote = apply_transfer_progress(&mut ssh.sftp, prog);
                        if refresh_remote {
                            if let Some(h) = &ssh.sftp.handle {
                                h.request_list(&ssh.sftp.remote_path);
                            }
                        }
                        if s.active_tab_idx == Some(idx) {
                            sftp_transfers_dirty = true;
                            if is_terminal {
                                sftp_transfer_urgent = true;
                            }
                        }
                    }
                    SftpEvent::TextFileLoaded { remote_path, content, size_bytes: _ } => {
                        editor_loaded = Some((tab_id.clone(), remote_path, content));
                    }
                    SftpEvent::TextFileLoadError { remote_path, error } => {
                        editor_load_err = Some((tab_id.clone(), remote_path, error));
                    }
                    SftpEvent::TextFileSaved { remote_path, refresh_path, size_bytes: _ } => {
                        if !refresh_path.is_empty() {
                            if let Some(h) = &ssh.sftp.handle {
                                h.request_list(&refresh_path);
                            }
                        }
                        editor_saved = Some((tab_id.clone(), remote_path, refresh_path));
                    }
                    SftpEvent::TextFileSaveError { remote_path, error } => {
                        editor_save_err = Some((tab_id.clone(), remote_path, error));
                    }
                    SftpEvent::Error(err) => {
                        pending_toasts.push(("err", err.clone()));
                        status_msg = Some(err);
                    }
                    SftpEvent::Closed => {
                        ssh.sftp.handle = None;
                        ssh.sftp.running = false;
                        ssh.sftp.connecting = false;
                        ssh.sftp.status_kind = 0;
                        ssh.sftp.status_label = "Stopped".to_string();
                        if s.active_tab_idx == Some(idx) {
                            sftp_ui_dirty = true;
                        }
                    }
                }
            }

            if need_df {
                if let Some(sh) = ssh.handle.as_ref().and_then(|h| h.as_ssh()) {
                    ssh.sftp.df_rx = Some(sh.probe_disk_free(ssh.sftp.remote_path.clone()));
                }
            }
            if maybe_follow_terminal_cwd(ssh, false) && s.active_tab_idx == Some(idx) {
                sftp_ui_dirty = true;
            }
        }
    }

    for (kind, msg) in pending_toasts {
        push_toast(app, s, kind, msg);
    }
    if let Some((tab_id, remote_path, content)) = editor_loaded {
        handle_sftp_editor_loaded(app, s, &tab_id, &remote_path, content);
    }
    if let Some((tab_id, remote_path, error)) = editor_load_err {
        handle_sftp_editor_load_error(app, s, &tab_id, &remote_path, error);
    }
    if let Some((tab_id, remote_path, _refresh_path)) = editor_saved {
        handle_sftp_editor_saved(app, s, &tab_id, &remote_path);
    }
    if let Some((tab_id, remote_path, error)) = editor_save_err {
        handle_sftp_editor_save_error(app, s, &tab_id, &remote_path, error);
    }
    if sftp_ui_dirty {
        s.sftp_transfers_last_sync = now;
        sync_sftp_ui(app, s);
    } else if sftp_transfers_dirty
        && (sftp_transfer_urgent
            || now.duration_since(s.sftp_transfers_last_sync) >= Duration::from_millis(100))
    {
        s.sftp_transfers_last_sync = now;
        sync_sftp_transfers(app, s);
    }

    if s.active_hostkey.is_none() && !s.hostkey_queue.is_empty() {
        advance_hostkey_queue(app, s);
    }
    if s.active_mfa.is_none() && !s.mfa_queue.is_empty() {
        advance_mfa_queue(app, s);
    }
    if tab_model_dirty {
        refresh_tabs_model(app, s);
        sync_active_tab_props(app, s);
    } else if active_tunnels_dirty {
        sync_active_tab_tunnels(app, s);
    }
    if sidebar_status_dirty {
        refresh_sidebar_model(app, s);
    }
    if let Some(msg) = status_msg {
        app.set_status_text(msg.into());
    }

    // Proses berkas yang di-drop dari Explorer/Finder setelah jeda batch singkat.
    if s.os_drop_flush_at.is_some_and(|dl| now >= dl) {
        s.os_drop_flush_at = None;
        let dropped = std::mem::take(&mut s.pending_os_drops);
        if !dropped.is_empty() {
            sftp_enqueue_upload_paths(app, s, dropped);
        }
    }

    // Transisi animasi 2-tahap Split View (glide masuk/keluar)
    if s.split.pending_layout_commit.is_some_and(|dl| now >= dl) {
        s.split.pending_layout_commit = None;
        s.force_ssh_redraw = true;
        sync_split_ui(app, s, false);
    }
    if s.split.exiting_until.is_some_and(|dl| now >= dl) {
        complete_exit_split_view(app, s);
    }

    // Debounce resize PTY/RDP agar sidebar/focus slide tidak memicu badai resize.
    if let Some(deadline) = s.pending_resize_deadline {
        let suppressed = s.suppress_resize_until.is_some_and(|u| now < u);
        if !suppressed && now >= deadline {
            s.pending_resize_deadline = None;
            apply_stage_resize(app, s);
        }
    }

    let live_scale = app.window().scale_factor().max(0.5);
    if (live_scale - s.scale_factor).abs() > 0.001 {
        s.scale_factor = live_scale;
        app.set_dpi_badge(format!("DPI: {:.0}%", live_scale * 100.0).into());
        app.set_display_scale(live_scale);
        s.force_ssh_redraw = true;
    } else if (app.get_display_scale() - live_scale).abs() > 0.001 {
        app.set_display_scale(live_scale);
    }

    // Render ulang viewport aktif saja (maksimal 1 frame per 16 ms tick).
    let Some(active_idx) = s.active_tab_idx else {
        if s.last_cursor_overlay.0 {
            app.set_ssh_cursor_visible(false);
            s.last_cursor_overlay.0 = false;
        }
        return;
    };
    let cursor_blink_on = if s.cursor_blink_enabled && s.window_focused {
        (now.duration_since(s.cursor_blink_start).as_millis() / 530) % 2 == 0
    } else {
        true
    };

    let active_tab_id = s.tabs[active_idx].tab_id.clone();
    let tab_switched = active_tab_id != s.last_rendered_tab_id;
    s.last_rendered_tab_id = active_tab_id;

    let scale = app.window().scale_factor().max(0.5);
    let (live_w, live_h) = stage_physical_size(app, scale);
    let scale_changed = (scale - s.last_rendered_scale).abs() > 0.001;
    let size_changed = (live_w, live_h) != s.last_ssh_phys || scale_changed;
    if size_changed {
        s.scale_factor = scale;
        s.last_rendered_scale = scale;
        s.last_ssh_phys = (live_w, live_h);
        s.pending_resize_deadline = Some(now + Duration::from_millis(40));
    }

    if s.split.active && s.tabs[active_idx].is_ssh_like() && !app.get_sftp_open() {
        if s.last_cursor_overlay.0 {
            app.set_ssh_cursor_visible(false);
            s.last_cursor_overlay.0 = false;
        }
        render_split_panes_tick(app, s, now, scale, scale_changed, cursor_blink_on);
        render_sftp_editor_if_needed(app, s, now);
        return;
    }

    match &mut s.tabs[active_idx].backend {
        TabBackend::Ssh(ssh) => {
            let dirty = ssh.engine.take_dirty();
            let cur_gen = ssh.engine.generation();
            let gen_changed = cur_gen != s.last_rendered_ssh_gen;
            let blink_changed = cursor_blink_on != s.last_cursor_blink_on;
            let need_snap = dirty
                || gen_changed
                || ssh.dragging
                || tab_switched
                || size_changed
                || s.force_ssh_redraw
                || blink_changed;
            if !need_snap {
                return;
            }
            let snap = ssh.engine.snapshot_arc();
            s.last_cursor_blink_on = cursor_blink_on;
            let mut drag_extended = false;
            if ssh.dragging {
                if let Some((nx, ny)) = ssh.drag_pointer_norm {
                    let delta = drag_autoscroll_delta(ny);
                    if delta != 0
                        && now.duration_since(ssh.last_auto_scroll_at) >= Duration::from_millis(45)
                        && ((delta > 0 && snap.display_offset < snap.history_size)
                            || (delta < 0 && snap.display_offset > 0))
                    {
                        ssh.engine.scroll_lines(delta);
                        ssh.last_auto_scroll_at = now;
                        drag_extended = true;
                    } else if dirty || gen_changed {
                        let pt = pointer_to_grid_point(
                            &mut s.term_renderer,
                            nx,
                            ny,
                            live_w,
                            live_h,
                            scale,
                            &snap,
                        );
                        if let Some((start, _)) = ssh.selection {
                            ssh.selection = Some((start, pt));
                            drag_extended = true;
                        }
                    }
                }
            }
            if dirty
                || gen_changed
                || drag_extended
                || tab_switched
                || size_changed
                || s.force_ssh_redraw
            {
                s.last_rendered_ssh_gen = snap.generation;
                s.last_rendered_scale = scale;
                s.force_ssh_redraw = false;
                s.last_activity_at = now;
                if app.get_find_open() && !s.find_query.is_empty() {
                    s.find_matches_cache = snap.find_matches(&s.find_query);
                    app.set_find_count_text(format!("{} matches", s.find_matches_cache.len()).into());
                } else {
                    s.find_matches_cache.clear();
                }
                let pix = s.term_renderer.render_to_pixel_buffer(
                    &snap,
                    live_w,
                    live_h,
                    scale,
                    ssh.selection,
                    &s.find_matches_cache,
                    false,
                );
                if (app.get_display_scale() - scale).abs() > 0.001 {
                    app.set_display_scale(scale);
                }
                app.set_ssh_image(Image::from_rgba8(pix));
            }

            let overlay = s
                .term_renderer
                .cursor_overlay_rect(&snap, scale, cursor_blink_on);
            let rgb = s.term_renderer.theme.cursor_accent_rgb();
            let key = (
                overlay.visible,
                (overlay.x * 10.0).round() as i32,
                (overlay.y * 10.0).round() as i32,
                (overlay.w * 10.0).round() as i32,
                (overlay.h * 10.0).round() as i32,
                rgb,
            );
            if key != s.last_cursor_overlay {
                s.last_cursor_overlay = key;
                app.set_ssh_cursor_visible(overlay.visible);
                if overlay.visible {
                    app.set_ssh_cursor_x(overlay.x);
                    app.set_ssh_cursor_y(overlay.y);
                    app.set_ssh_cursor_w(overlay.w);
                    app.set_ssh_cursor_h(overlay.h);
                    app.set_ssh_cursor_color(slint::Color::from_rgb_u8(rgb[0], rgb[1], rgb[2]));
                }
            }
        }
        TabBackend::Rdp(rdp) => {
            if s.last_cursor_overlay.0 {
                app.set_ssh_cursor_visible(false);
                s.last_cursor_overlay.0 = false;
            }
            let gen = rdp.framebuffer.generation();
            if gen != rdp.last_gen || tab_switched || scale_changed || size_changed {
                rdp.last_gen = gen;
                let frame = rdp.framebuffer.snapshot();
                app.set_rdp_actual_w(frame.width as f32 / scale);
                app.set_rdp_actual_h(frame.height as f32 / scale);
                app.set_rdp_smart_sizing(rdp.smart_sizing);
                let pix = build_stage_rgba_image(
                    &frame.rgba,
                    frame.width,
                    frame.height,
                    live_w,
                    live_h,
                    rdp.smart_sizing,
                );
                app.set_rdp_image(Image::from_rgba8(pix));
            }
        }
        TabBackend::Vnc(vnc) => {
            if s.last_cursor_overlay.0 {
                app.set_ssh_cursor_visible(false);
                s.last_cursor_overlay.0 = false;
            }
            let gen = vnc.framebuffer.generation();
            if gen != vnc.last_gen || tab_switched || scale_changed || size_changed {
                vnc.last_gen = gen;
                let frame = vnc.framebuffer.snapshot();
                app.set_rdp_actual_w(frame.width as f32 / scale);
                app.set_rdp_actual_h(frame.height as f32 / scale);
                app.set_rdp_smart_sizing(vnc.smart_sizing);
                let pix = build_stage_rgba_image(
                    &frame.rgba,
                    frame.width,
                    frame.height,
                    live_w,
                    live_h,
                    vnc.smart_sizing,
                );
                app.set_rdp_image(Image::from_rgba8(pix));
            }
        }
    }

    render_sftp_editor_if_needed(app, s, now);
}

fn build_stage_rgba_image(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    box_w: u32,
    box_h: u32,
    smart_sizing: bool,
) -> slint::SharedPixelBuffer<slint::Rgba8Pixel> {
    let needed = (src_w as usize).saturating_mul(src_h as usize).saturating_mul(4);
    if !smart_sizing || box_w == 0 || box_h == 0 || src_w == 0 || src_h == 0 || src.len() < needed
    {
        return slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
            src, src_w, src_h,
        );
    }

    let sw = u64::from(src_w);
    let sh = u64::from(src_h);
    let bw = u64::from(box_w);
    let bh = u64::from(box_h);
    let (dst_w, dst_h) = if sw * bh >= bw * sh {
        (box_w, ((sh * bw + sw / 2) / sw).max(1) as u32)
    } else {
        (((sw * bh + sh / 2) / sh).max(1) as u32, box_h)
    };

    if dst_w == src_w && dst_h == src_h {
        return slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
            src, src_w, src_h,
        );
    }

    let mut out = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(dst_w, dst_h);
    let dst = out.make_mut_bytes();
    let sw_us = src_w as usize;
    let sh_us = src_h as usize;
    let dw_us = dst_w as usize;
    let dh_us = dst_h as usize;

    if dst_w <= src_w && dst_h <= src_h {
        let x_ranges: Vec<(usize, usize)> = (0..dw_us)
            .map(|dx| {
                let sx0 = (dx * sw_us) / dw_us;
                let sx1 = (((dx + 1) * sw_us).div_ceil(dw_us))
                    .max(sx0 + 1)
                    .min(sw_us);
                (sx0, sx1)
            })
            .collect();

        for dy in 0..dh_us {
            let sy0 = (dy * sh_us) / dh_us;
            let sy1 = (((dy + 1) * sh_us).div_ceil(dh_us))
                .max(sy0 + 1)
                .min(sh_us);
            let dst_row = dy * dw_us;
            for (dx, &(sx0, sx1)) in x_ranges.iter().enumerate() {
                let mut r_sum = 0u32;
                let mut g_sum = 0u32;
                let mut b_sum = 0u32;
                let mut count = 0u32;
                for sy in sy0..sy1 {
                    let row_off = sy * sw_us;
                    for sx in sx0..sx1 {
                        let sidx = (row_off + sx) * 4;
                        r_sum += u32::from(src[sidx]);
                        g_sum += u32::from(src[sidx + 1]);
                        b_sum += u32::from(src[sidx + 2]);
                        count += 1;
                    }
                }
                let half = count / 2;
                let didx = (dst_row + dx) * 4;
                dst[didx] = ((r_sum + half) / count) as u8;
                dst[didx + 1] = ((g_sum + half) / count) as u8;
                dst[didx + 2] = ((b_sum + half) / count) as u8;
                dst[didx + 3] = 255;
            }
        }
    } else {
        let x_coords: Vec<(usize, usize, u32)> = (0..dw_us)
            .map(|dx| {
                if dw_us <= 1 || sw_us <= 1 {
                    (0, 0, 0)
                } else {
                    let pos = (dx * (sw_us - 1) * 256) / (dw_us - 1);
                    let x0 = (pos >> 8).min(sw_us - 1);
                    let x1 = (x0 + 1).min(sw_us - 1);
                    (x0, x1, (pos & 0xFF) as u32)
                }
            })
            .collect();

        for dy in 0..dh_us {
            let (y0, y1, wy) = if dh_us <= 1 || sh_us <= 1 {
                (0, 0, 0)
            } else {
                let pos = (dy * (sh_us - 1) * 256) / (dh_us - 1);
                let y0 = (pos >> 8).min(sh_us - 1);
                let y1 = (y0 + 1).min(sh_us - 1);
                (y0, y1, (pos & 0xFF) as u32)
            };
            let inv_wy = 256 - wy;
            let r0 = y0 * sw_us;
            let r1 = y1 * sw_us;
            let dst_row = dy * dw_us;
            for (dx, &(x0, x1, wx)) in x_coords.iter().enumerate() {
                let inv_wx = 256 - wx;
                let p00 = (r0 + x0) * 4;
                let p10 = (r0 + x1) * 4;
                let p01 = (r1 + x0) * 4;
                let p11 = (r1 + x1) * 4;
                let w00 = inv_wx * inv_wy;
                let w10 = wx * inv_wy;
                let w01 = inv_wx * wy;
                let w11 = wx * wy;
                let didx = (dst_row + dx) * 4;
                for ch in 0..3 {
                    let v = u32::from(src[p00 + ch]) * w00
                        + u32::from(src[p10 + ch]) * w10
                        + u32::from(src[p01 + ch]) * w01
                        + u32::from(src[p11 + ch]) * w11;
                    dst[didx + ch] = ((v + 32768) >> 16) as u8;
                }
                dst[didx + 3] = 255;
            }
        }
    }

    out
}

fn restore_workspace_sessions(
    app: &AppWindow,
    s: &mut AppState,
    ids: Vec<String>,
    target_active: usize,
) {
    app.set_recovery_dismissed(true);
    let initial_tabs = s.tabs.len();
    for sid in ids {
        if let Some(sess) = s.store.find_session(&sid).cloned() {
            open_session_in_new_tab(app, s, sess, None);
        }
    }
    let opened = s.tabs.len().saturating_sub(initial_tabs);
    if !s.tabs.is_empty() {
        let idx = target_active.min(s.tabs.len() - 1);
        select_tab_internal(app, s, idx);
    }
    if opened > 0 {
        push_toast(app, s, "ok", format!("Restored {opened} session tab(s)."));
    }
}

fn run_pending_after_unlock(app: &AppWindow, s: &mut AppState) {
    match std::mem::replace(&mut s.pending_after_unlock, PendingAfterUnlock::None) {
        PendingAfterUnlock::None => {}
        PendingAfterUnlock::OpenCredModal => {
            app.set_show_cred_modal(true);
        }
        PendingAfterUnlock::RestoreWorkspace { ids, active } => {
            restore_workspace_sessions(app, s, ids, active);
        }
        PendingAfterUnlock::OpenSession { session_id } => {
            if let Some(sess) = s.store.find_session(&session_id).cloned() {
                open_session_in_new_tab(app, s, sess, None);
            }
        }
    }
}

fn open_session_in_new_tab(
    app: &AppWindow,
    s: &mut AppState,
    sess: Session,
    override_pw: Option<Zeroizing<String>>,
) {
    let tab_id = Uuid::new_v4().to_string();
    let (pw, mut auth_err) = match override_pw {
        Some(p) => (p, None),
        None => match s.store.resolve_password(&sess) {
            Ok(p) => (p, None),
            Err(e) => (Zeroizing::new(String::new()), Some(e)),
        },
    };
    if auth_err.is_none() && s.store.session_needs_vault_unlock(&sess) {
        auth_err = Some("Jump host uses Credential Vault. Unlock the Vault before connecting.".to_string());
    }
    if let Some(err) = auth_err {
        app.set_status_text(err.as_str().into());
        if s.store.session_needs_vault_unlock(&sess) {
            if !sess.id.is_empty() {
                s.pending_after_unlock = PendingAfterUnlock::OpenSession {
                    session_id: sess.id.clone(),
                };
            }
            app.set_vault_status_msg(
                format!("Unlock Credential Vault to connect to '{}'.", sess.name).into(),
            );
            app.set_show_vault_modal(true);
        } else {
            push_toast(app, s, "err", err);
        }
        return;
    }

    if !sess.id.is_empty() {
        s.store.record_recent(&sess.id);
    }

    let ct = sess.conn_type.to_ascii_lowercase();
    let is_vnc = ct == "vnc";
    let is_rdp = ct == "rdp";
    if is_vnc {
        let scale = app.window().scale_factor().max(0.5);
        s.scale_factor = scale;
        let fb = VncFrameBuffer::new(1280, 720);
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let username = s.store.resolve_username(&sess);
        let scaling_mode = match sess.vnc_scaling.trim().to_ascii_lowercase().as_str() {
            "actual" => "actual".to_string(),
            "remote" => "remote".to_string(),
            _ => "fit".to_string(),
        };
        let smart_sizing = scaling_mode != "actual";
        let auto_resize = scaling_mode == "remote";
        let view_only = sess.vnc_view_only;
        let enable_clipboard = sess.vnc_clipboard;
        let initial_resize = if auto_resize {
            let sw = app.get_stage_w().max(640.0).round() as u16;
            let sh = app.get_stage_h().max(400.0).round() as u16;
            Some((sw, sh))
        } else {
            None
        };
        let handle = VncSessionHandle::start(
            s.rt().handle(),
            VncConnectConfig {
                host: sess.host.clone(),
                port: u16::try_from(sess.port).unwrap_or(5900),
                username: username.clone(),
                password: pw.clone(),
                shared: true,
                view_only,
                enable_clipboard,
                accept_untrusted_cert: false,
                force_prompt_auth: false,
                prompt_after_auth_fail: false,
                initial_resize,
                vnc_known_hosts: s.store.vnc_known_hosts.clone(),
            },
            fb.clone(),
            ev_tx,
        );
        s.tabs.push(TabRuntime {
            tab_id,
            session: sess,
            status_kind: 1,
            status_label: "Connecting".to_string(),
            security_info: "Negotiating VNC RFB security...".to_string(),
            backend: TabBackend::Vnc(VncTabState {
                framebuffer: fb,
                handle: Some(handle),
                events: Some(ev_rx),
                last_gen: u64::MAX,
                cursor: (640, 360),
                scaling_mode,
                auto_resize,
                smart_sizing,
                view_only,
                enable_clipboard,
                saved_username: username,
                saved_password: pw,
                auth_failed: false,
                proto_badge: "VNC".to_string(),
                last_clipboard_seq: 0,
                last_sent_clipboard: String::new(),
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                ever_connected: false,
                last_error: String::new(),
            }),
        });
    } else if ct == "serial" {
        if let Some(existing_idx) = find_open_serial_tab_index(&s.tabs, &sess.serial_port) {
            let existing_name = s.tabs[existing_idx].session.name.clone();
            select_tab_internal(app, s, existing_idx);
            let msg = format!(
                "Serial port '{}' is already open in tab '{}'.",
                sess.serial_port.trim(),
                existing_name
            );
            app.set_status_text(msg.as_str().into());
            push_toast(app, s, "info", msg);
            return;
        }
        let scale = app.window().scale_factor().max(0.5);
        s.scale_factor = scale;
        let (sw, sh) = stage_physical_size_or_fallback(app, scale, 640.0, 400.0);
        s.last_ssh_phys = (sw, sh);
        let (cols, rows) = s.term_renderer.grid_dimensions_for_pixels(sw, sh, scale);
        s.last_ssh_grid = (cols, rows);
        let engine = TerminalEngine::new(s.rt().handle(), cols, rows);

        let log_mode = SessionLogMode::from_session_pref(
            &sess.log_format,
            s.store.log_timestamps_enabled(),
        );
        let log_file = if s.store.auto_log_enabled(&sess) {
            Some(
                s.store
                    .allocate_log_path_for_mode(&sess, log_mode.is_network_clean()),
            )
        } else {
            None
        };
        let username = s.store.resolve_username(&sess);
        let serial_cfg = build_serial_connect_config(&s.store, &sess, log_file.clone());
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let handle = SerialSessionHandle::start(serial_cfg, Arc::clone(&engine), ev_tx);
        let sftp = SftpTabState::new(&sess, &username);
        s.tabs.push(TabRuntime {
            tab_id,
            session: sess,
            status_kind: 1,
            status_label: "Connecting".to_string(),
            security_info: "Direct serial console (no network encryption)".to_string(),
            backend: TabBackend::Ssh(SshTabState {
                engine,
                handle: Some(TerminalTransport::Serial(handle)),
                events: Some(TerminalEventRx::Serial(ev_rx)),
                recording: log_file.is_some(),
                recording_mode: log_mode,
                log_path: log_file,
                last_rendered_gen: u64::MAX,
                last_pane_phys: (0, 0),
                last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                selection: None,
                selection_anchor: None,
                last_term_click: None,
                dragging: false,
                drag_pointer_norm: None,
                last_auto_scroll_at: std::time::Instant::now(),
                saved_password: Zeroizing::new(String::new()),
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                tunnels: Vec::new(),
                sftp,
                local_shell_cfg: None,
            }),
        });
    } else if ct == "telnet" {
        let scale = app.window().scale_factor().max(0.5);
        s.scale_factor = scale;
        let (sw, sh) = stage_physical_size_or_fallback(app, scale, 640.0, 400.0);
        s.last_ssh_phys = (sw, sh);
        let (cols, rows) = s.term_renderer.grid_dimensions_for_pixels(sw, sh, scale);
        s.last_ssh_grid = (cols, rows);
        let engine = TerminalEngine::new(s.rt().handle(), cols, rows);

        let log_mode = SessionLogMode::from_session_pref(
            &sess.log_format,
            s.store.log_timestamps_enabled(),
        );
        let log_file = if s.store.auto_log_enabled(&sess) {
            Some(
                s.store
                    .allocate_log_path_for_mode(&sess, log_mode.is_network_clean()),
            )
        } else {
            None
        };
        let username = s.store.resolve_username(&sess);
        let telnet_cfg = build_telnet_connect_config(&s.store, &sess, &pw, log_file.clone(), cols, rows);
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let handle =
            TelnetSessionHandle::start(s.rt().handle(), telnet_cfg, Arc::clone(&engine), ev_tx);
        let sftp = SftpTabState::new(&sess, &username);
        s.tabs.push(TabRuntime {
            tab_id,
            session: sess,
            status_kind: 1,
            status_label: "Connecting".to_string(),
            security_info: "Unencrypted Telnet (TCP plaintext)".to_string(),
            backend: TabBackend::Ssh(SshTabState {
                engine,
                handle: Some(TerminalTransport::Telnet(handle)),
                events: Some(TerminalEventRx::Telnet(ev_rx)),
                recording: log_file.is_some(),
                recording_mode: log_mode,
                log_path: log_file,
                last_rendered_gen: u64::MAX,
                last_pane_phys: (0, 0),
                last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                selection: None,
                selection_anchor: None,
                last_term_click: None,
                dragging: false,
                drag_pointer_norm: None,
                last_auto_scroll_at: std::time::Instant::now(),
                saved_password: pw,
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                tunnels: Vec::new(),
                sftp,
                local_shell_cfg: None,
            }),
        });
    } else if is_rdp {
        let scale = app.window().scale_factor().max(0.5);
        s.scale_factor = scale;
        let (rw, rh, scale_pct, auto_resize) = resolve_rdp_desktop_params(
            &sess.rdp_resolution,
            &sess.rdp_scale,
            app.get_stage_w().max(640.0),
            app.get_stage_h().max(400.0),
            scale,
        );
        s.last_rdp_phys = (rw, rh);
        let fb = LatestFrameBuffer::new(rw.into(), rh.into());
        let bg_rgba: Vec<u8> = [15u8, 16, 19, 255]
            .iter()
            .copied()
            .cycle()
            .take(usize::from(rw) * usize::from(rh) * 4)
            .collect();
        fb.publish_rgba(rw.into(), rh.into(), bg_rgba);
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let username = s.store.resolve_username(&sess);
        let clip_enabled = sess.rdp_clipboard;
        let handle = RdpSessionHandle::start(
            s.rt().handle(),
            RdpConnectConfig {
                host: sess.host.clone(),
                port: u16::try_from(sess.port).unwrap_or(3389),
                username,
                password: pw.clone(),
                width: rw,
                height: rh,
                scale_percent: scale_pct,
                enable_clipboard: clip_enabled,
                enable_drives: sess.rdp_drives,
                shared_drive_paths: sess.rdp_drive_paths.clone(),
                accept_untrusted_cert: false,
                rdp_known_certs: s.store.rdp_known_certs.clone(),
                rdp_server_names: s.store.rdp_server_names.clone(),
            },
            fb.clone(),
            ev_tx,
        );
        s.tabs.push(TabRuntime {
            tab_id,
            session: sess,
            status_kind: 1,
            status_label: "Connecting".to_string(),
            security_info: "Verifying RDP TLS certificate...".to_string(),
            backend: TabBackend::Rdp(RdpTabState {
                framebuffer: fb,
                handle: Some(handle),
                events: Some(ev_rx),
                last_gen: u64::MAX,
                cursor: (rw / 2, rh / 2),
                auto_resize,
                smart_sizing: true,
                scale_percent: scale_pct,
                last_sent_scale_percent: scale_pct,
                saved_password: pw,
                last_clipboard_seq: 0,
                last_sent_clipboard: String::new(),
                last_sent_files: Vec::new(),
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                ever_connected: false,
                last_error: String::new(),
            }),
        });
    } else {
        let scale = app.window().scale_factor().max(0.5);
        s.scale_factor = scale;
        let (sw, sh) = stage_physical_size_or_fallback(app, scale, 640.0, 400.0);
        s.last_ssh_phys = (sw, sh);
        let (cols, rows) = s.term_renderer.grid_dimensions_for_pixels(sw, sh, scale);
        s.last_ssh_grid = (cols, rows);
        let engine = TerminalEngine::new(s.rt().handle(), cols, rows);

        let log_mode = SessionLogMode::from_session_pref(
            &sess.log_format,
            s.store.log_timestamps_enabled(),
        );
        let log_file = if s.store.auto_log_enabled(&sess) {
            Some(
                s.store
                    .allocate_log_path_for_mode(&sess, log_mode.is_network_clean()),
            )
        } else {
            None
        };
        let username = s.store.resolve_username(&sess);
        let ssh_cfg = build_ssh_connect_config(&s.store, &sess, &pw, log_file.clone(), cols, rows);
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let handle = SshSessionHandle::start(
            s.rt().handle(),
            ssh_cfg,
            Arc::clone(&engine),
            ev_tx,
        );
        let ssh_tunnels: Vec<LiveTunnelState> = sess
            .port_forwards
            .iter()
            .cloned()
            .map(LiveTunnelState::from_rule)
            .collect();
        let sftp = SftpTabState::new(&sess, &username);
        s.tabs.push(TabRuntime {
            tab_id,
            session: sess,
            status_kind: 1,
            status_label: "Connecting".to_string(),
            security_info: "Checking SSH host key...".to_string(),
            backend: TabBackend::Ssh(SshTabState {
                engine,
                handle: Some(TerminalTransport::Ssh(handle)),
                events: Some(TerminalEventRx::Ssh(ev_rx)),
                recording: log_file.is_some(),
                recording_mode: log_mode,
                log_path: log_file,
                last_rendered_gen: u64::MAX,
                last_pane_phys: (0, 0),
                last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                selection: None,
                selection_anchor: None,
                last_term_click: None,
                dragging: false,
                drag_pointer_norm: None,
                last_auto_scroll_at: std::time::Instant::now(),
                saved_password: pw,
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                tunnels: ssh_tunnels,
                sftp,
                local_shell_cfg: None,
            }),
        });
    }

    let new_idx = s.tabs.len() - 1;
    sync_workspace_tabs(&mut s.store, &s.tabs, new_idx);
    select_tab_internal(app, s, new_idx);
    refresh_sidebar_model(app, s);
}

fn ensure_local_shells(s: &mut AppState) {
    if s.local_shells.is_empty() {
        s.local_shells = detect_available_shells();
    }
}

fn refresh_local_shells_model(app: &AppWindow, s: &AppState) {
    let rows: Vec<LocalShellRow> = s
        .local_shells
        .iter()
        .map(|sh| LocalShellRow {
            id: sh.id.as_str().into(),
            label: sh.label.as_str().into(),
            description: sh.description.as_str().into(),
            program: sh.program.as_str().into(),
        })
        .collect();
    app.set_local_shell_rows(ModelRc::new(VecModel::from(rows)));
}

fn open_local_terminal_tab(
    app: &AppWindow,
    s: &mut AppState,
    shell_id: &str,
    cwd_override: Option<&str>,
) {
    ensure_local_shells(s);
    let Some(shell) = s.local_shells.iter().find(|sh| sh.id == shell_id).cloned() else {
        push_toast(
            app,
            s,
            "err",
            format!("Local shell '{shell_id}' was not found."),
        );
        return;
    };

    let tab_id = Uuid::new_v4().to_string();
    let mut sess = AppDataStore::blank_session("local");
    sess.id = format!("local-{tab_id}");
    sess.name = shell.label.clone();
    sess.host = shell.program.clone();
    sess.port = 0;

    let scale = app.window().scale_factor().max(0.5);
    s.scale_factor = scale;
    let (sw, sh) = stage_physical_size_or_fallback(app, scale, 640.0, 400.0);
    s.last_ssh_phys = (sw, sh);
    let (cols, rows) = s.term_renderer.grid_dimensions_for_pixels(sw, sh, scale);
    s.last_ssh_grid = (cols, rows);
    let engine = TerminalEngine::new(s.rt().handle(), cols, rows);

    let cwd = cwd_override
        .map(PathBuf::from)
        .filter(|p| p.is_dir());
    let local_cfg = LocalConnectConfig {
        label: shell.label.clone(),
        program: shell.program.clone(),
        args: shell.args.clone(),
        cwd,
        cols: u16::try_from(cols.clamp(2, u16::MAX as usize)).unwrap_or(80),
        rows: u16::try_from(rows.clamp(2, u16::MAX as usize)).unwrap_or(24),
        log_file: None,
        log_timestamps: s.store.log_timestamps_enabled(),
        log_mode: None,
    };

    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
    let handle = LocalSessionHandle::start(local_cfg.clone(), Arc::clone(&engine), ev_tx);
    let sftp = SftpTabState::new(&sess, "");
    s.tabs.push(TabRuntime {
        tab_id,
        session: sess,
        status_kind: 1,
        status_label: "Starting".to_string(),
        security_info: format!("Local shell ({})", shell.program),
        backend: TabBackend::Ssh(SshTabState {
            engine,
            handle: Some(TerminalTransport::Local(handle)),
            events: Some(TerminalEventRx::Local(ev_rx)),
            recording: false,
            recording_mode: SessionLogMode::from_timestamps(s.store.log_timestamps_enabled()),
            log_path: None,
            last_rendered_gen: u64::MAX,
            last_pane_phys: (0, 0),
            last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
            selection: None,
            selection_anchor: None,
            last_term_click: None,
            dragging: false,
            drag_pointer_norm: None,
            last_auto_scroll_at: std::time::Instant::now(),
            saved_password: Zeroizing::new(String::new()),
            reconnect_attempts: 0,
            next_reconnect_at: None,
            reconnect_blocked: false,
            tunnels: Vec::new(),
            sftp,
            local_shell_cfg: Some(local_cfg),
        }),
    });

    let new_idx = s.tabs.len() - 1;
    sync_workspace_tabs(&mut s.store, &s.tabs, new_idx);
    select_tab_internal(app, s, new_idx);
    app.invoke_focus_active_stage();
    app.set_status_text(format!("Opened local terminal: {}", shell.label).into());
}

fn normalize_toolbar_layout(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hud-top" | "hud_top" => "hud-top",
        "hud-bottom" | "hud_bottom" => "hud-bottom",
        "two-row" | "two_row" => "two-row",
        _ => "inline",
    }
}

fn normalize_toolbar_density(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "adaptive" | "smart" => "adaptive",
        "icon-only" | "icon_only" | "icons" | "compact" => "icon-only",
        _ => "full",
    }
}

fn build_ssh_auth(store: &AppDataStore, sess: &Session, pw: Zeroizing<String>) -> SshAuth {
    let auth_lower = sess.auth_type.to_ascii_lowercase();
    let key_path = store.resolve_key_file(sess);
    if (auth_lower.contains("key") || !key_path.as_os_str().is_empty())
        && !key_path.as_os_str().is_empty()
    {
        let passphrase = store
            .resolve_key_passphrase(sess)
            .ok()
            .flatten()
            .or_else(|| {
                if pw.is_empty() {
                    None
                } else {
                    Some(pw.clone())
                }
            });
        SshAuth::PrivateKey {
            path: key_path,
            passphrase,
        }
    } else if auth_lower == "keyboard-interactive" || auth_lower == "mfa" {
        SshAuth::KeyboardInteractive
    } else {
        SshAuth::Password(pw)
    }
}

fn refresh_serial_port_options(app: &AppWindow) -> usize {
    let ports: Vec<SharedString> = list_available_serial_ports()
        .into_iter()
        .map(|p| SharedString::from(p.port_name))
        .collect();
    let count = ports.len();
    app.set_se_serial_ports(ModelRc::new(VecModel::from(ports)));
    count
}

fn apply_terminal_font_zoom(app: &AppWindow, s: &mut AppState, next_pt: f32) {
    s.term_renderer.set_font_size_pt(next_pt);
    s.store.settings.font_size = Some(s.term_renderer.font_size_pt.round() as u32);
    let _ = s.store.save_settings();
    s.suppress_resize_until = None;
    s.force_ssh_redraw = true;
    s.pending_resize_deadline = Some(Instant::now());
    app.set_term_font_size_label(format!("{:.0} pt", s.term_renderer.font_size_pt).into());
    app.set_status_text(
        format!("Terminal font size: {:.0} pt", s.term_renderer.font_size_pt).into(),
    );
}

fn find_open_serial_tab_index(tabs: &[TabRuntime], port_name: &str) -> Option<usize> {
    let target = port_name.trim();
    if target.is_empty() {
        return None;
    }
    tabs.iter().position(|t| {
        t.session.conn_type.eq_ignore_ascii_case("serial")
            && t.session.serial_port.trim().eq_ignore_ascii_case(target)
    })
}

fn resolve_elevate_password(
    store: &AppDataStore,
    sess: &Session,
    login_pw: &Zeroizing<String>,
) -> Option<Zeroizing<String>> {
    let method = sess.elevate_method.trim().to_ascii_lowercase();
    if method == "su" {
        store.resolve_root_password(sess)
    } else if method == "enable" {
        store
            .resolve_root_password(sess)
            .or_else(|| (sess.sudo_use_saved_pw && !login_pw.is_empty()).then(|| login_pw.clone()))
    } else if sess.sudo_use_saved_pw && !login_pw.is_empty() {
        Some(login_pw.clone())
    } else {
        None
    }
}

fn build_telnet_connect_config(
    store: &AppDataStore,
    sess: &Session,
    pw: &Zeroizing<String>,
    log_file: Option<PathBuf>,
    cols: usize,
    rows: usize,
) -> TelnetConnectConfig {
    let port = if sess.port > 0 {
        u16::try_from(sess.port).unwrap_or(23)
    } else {
        23
    };
    let username = store.resolve_username(sess);
    let password = (!pw.is_empty()).then(|| pw.clone());
    let elevate_password = resolve_elevate_password(store, sess, pw);
    let log_mode =
        SessionLogMode::from_session_pref(&sess.log_format, store.log_timestamps_enabled());
    TelnetConnectConfig {
        host: sess.host.clone(),
        port,
        cols: cols.max(2) as u32,
        rows: rows.max(1) as u32,
        log_file,
        log_timestamps: log_mode.with_timestamps(),
        log_mode: Some(log_mode),
        username,
        password,
        post_login_cmd: sess.post_login_cmd.clone(),
        post_login_delay_ms: sess.post_login_delay.max(0) as u64,
        auto_sudo: sess.auto_sudo,
        elevate_method: sess.elevate_method.clone(),
        sudo_cmd: sess.sudo_cmd.clone(),
        elevate_password,
        keep_alive_secs: if sess.keep_alive > 0 { sess.keep_alive as u64 } else { 0 },
    }
}

fn build_serial_connect_config(
    store: &AppDataStore,
    sess: &Session,
    log_file: Option<PathBuf>,
) -> SerialConnectConfig {
    let log_mode =
        SessionLogMode::from_session_pref(&sess.log_format, store.log_timestamps_enabled());
    SerialConnectConfig {
        port_name: sess.serial_port.clone(),
        baud_rate: u32::try_from(sess.baud.max(110)).unwrap_or(9600),
        data_bits: sess.data_bits,
        parity: sess.parity.clone(),
        stop_bits: sess.stop_bits,
        flow_control: sess.flow_control.clone(),
        log_file,
        log_timestamps: log_mode.with_timestamps(),
        log_mode: Some(log_mode),
    }
}

fn build_ssh_connect_config(
    store: &AppDataStore,
    sess: &Session,
    pw: &Zeroizing<String>,
    log_file: Option<PathBuf>,
    cols: usize,
    rows: usize,
) -> SshConnectConfig {
    let mut visited = HashSet::new();
    if !sess.id.is_empty() {
        visited.insert(sess.id.clone());
    }
    build_ssh_connect_config_inner(store, sess, pw, log_file, cols, rows, 0, &mut visited)
}

fn build_ssh_connect_config_inner(
    store: &AppDataStore,
    sess: &Session,
    pw: &Zeroizing<String>,
    log_file: Option<PathBuf>,
    cols: usize,
    rows: usize,
    depth: usize,
    visited: &mut HashSet<String>,
) -> SshConnectConfig {
    let username = store.resolve_username(sess);
    let auth = build_ssh_auth(store, sess, pw.clone());
    let keep_alive_secs = if sess.keep_alive > 0 {
        sess.keep_alive as u64
    } else {
        0
    };
    let elevate_password = resolve_elevate_password(store, sess, pw);

    let jump_host = if depth < 3 {
        let jid = sess.jump_session_id.trim();
        let manual = sess.jump_host.trim();
        if !jid.is_empty() {
            store
                .find_session(jid)
                .filter(|js| js.conn_type.eq_ignore_ascii_case("ssh") && visited.insert(js.id.clone()))
                .map(|jump_sess| {
                    let jump_pw = store.resolve_password(jump_sess).unwrap_or_default();
                    Box::new(build_ssh_connect_config_inner(
                        store,
                        jump_sess,
                        &jump_pw,
                        None,
                        cols,
                        rows,
                        depth + 1,
                        visited,
                    ))
                })
        } else if !manual.is_empty() {
            parse_jump_spec(manual).ok().map(|(j_user, j_host, j_port)| {
                let jump_user = j_user.unwrap_or_else(|| username.clone());
                let jump_auth = build_ssh_auth(store, sess, pw.clone());
                Box::new(SshConnectConfig {
                    host: j_host,
                    port: j_port,
                    username: jump_user,
                    auth: jump_auth,
                    known_hosts_path: Some(store.known_hosts_path()),
                    accept_new_host_key: false,
                    interactive_host_key: true,
                    log_file: None,
                    log_timestamps: false,
                    log_mode: None,
                    keep_alive_secs,
                    compression: false,
                    agent_forward: false,
                    cols: cols.max(2) as u32,
                    rows: rows.max(1) as u32,
                    terminal_type: sess.terminal_type.clone(),
                    legacy_algos: sess.legacy_algos,
                    ssh_options: String::new(),
                    post_login_cmd: String::new(),
                    post_login_delay_ms: 0,
                    auto_sudo: false,
                    elevate_method: String::new(),
                    sudo_cmd: String::new(),
                    elevate_password: None,
                    jump_host: None,
                    port_forwards: Vec::new(),
                })
            })
        } else {
            None
        }
    } else {
        None
    };

    let log_mode =
        SessionLogMode::from_session_pref(&sess.log_format, store.log_timestamps_enabled());
    SshConnectConfig {
        host: sess.host.clone(),
        port: u16::try_from(sess.port).unwrap_or(22),
        username,
        auth,
        known_hosts_path: Some(store.known_hosts_path()),
        accept_new_host_key: false,
        interactive_host_key: true,
        log_file,
        log_timestamps: log_mode.with_timestamps(),
        log_mode: Some(log_mode),
        keep_alive_secs,
        compression: sess.compression,
        agent_forward: sess.agent_forward,
        cols: cols.max(2) as u32,
        rows: rows.max(1) as u32,
        terminal_type: sess.terminal_type.clone(),
        legacy_algos: sess.legacy_algos,
        ssh_options: sess.ssh_options.clone(),
        post_login_cmd: sess.post_login_cmd.clone(),
        post_login_delay_ms: sess.post_login_delay.max(0) as u64,
        auto_sudo: sess.auto_sudo,
        elevate_method: sess.elevate_method.clone(),
        sudo_cmd: sess.sudo_cmd.clone(),
        elevate_password,
        jump_host,
        port_forwards: if depth == 0 {
            sess.port_forwards.clone()
        } else {
            Vec::new()
        },
    }
}

fn restart_ssh_tab_in_place(app: &AppWindow, s: &mut AppState, idx: usize) {
    let Some(tab) = s.tabs.get(idx) else { return; };
    let sess = tab.session.clone();
    if !s.store.vault.unlocked() && s.store.session_needs_vault_unlock(&sess) {
        if !sess.id.is_empty() {
            s.pending_after_unlock = PendingAfterUnlock::OpenSession {
                session_id: sess.id.clone(),
            };
        }
        app.set_vault_status_msg(
            format!("Unlock Credential Vault to reconnect '{}'.", sess.name).into(),
        );
        app.set_show_vault_modal(true);
        push_toast(app, s, "info", "Unlock Credential Vault to reconnect.");
        return;
    }
    let fallback_pw = match &tab.backend {
        TabBackend::Ssh(ssh) => ssh.saved_password.clone(),
        TabBackend::Rdp(_) | TabBackend::Vnc(_) => return,
    };
    let pw = s.store.resolve_password(&sess).unwrap_or(fallback_pw);

    let scale = app.window().scale_factor().max(0.5);
    let (sw, sh) = stage_physical_size_or_fallback(app, scale, 640.0, 400.0);
    s.last_ssh_phys = (sw, sh);
    let (cols, rows) = s.term_renderer.grid_dimensions_for_pixels(sw, sh, scale);
    s.last_ssh_grid = (cols, rows);

    let existing_log = match &s.tabs[idx].backend {
        TabBackend::Ssh(ssh) if ssh.recording => ssh.log_path.clone(),
        _ => None,
    };
    let ct = sess.conn_type.to_ascii_lowercase();
    if ct == "local" {
        let Some(tab_mut) = s.tabs.get_mut(idx) else { return; };
        if let TabBackend::Ssh(ssh) = &mut tab_mut.backend {
            if let Some(old_h) = ssh.handle.take() {
                old_h.close();
            }
            if let Some(mut cfg) = ssh.local_shell_cfg.clone() {
                cfg.cols = u16::try_from(cols.clamp(2, u16::MAX as usize)).unwrap_or(80);
                cfg.rows = u16::try_from(rows.clamp(2, u16::MAX as usize)).unwrap_or(24);
                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                let new_h = LocalSessionHandle::start(cfg, Arc::clone(&ssh.engine), ev_tx);
                ssh.handle = Some(TerminalTransport::Local(new_h));
                ssh.events = Some(TerminalEventRx::Local(ev_rx));
                tab_mut.status_kind = 1;
                tab_mut.status_label = "Starting".to_string();
            }
        }
        return;
    }
    let ssh_cfg = if ct != "telnet" && ct != "serial" {
        Some(build_ssh_connect_config(&s.store, &sess, &pw, existing_log.clone(), cols, rows))
    } else {
        None
    };
    let telnet_cfg = if ct == "telnet" {
        Some(build_telnet_connect_config(&s.store, &sess, &pw, existing_log.clone(), cols, rows))
    } else {
        None
    };
    let serial_cfg = if ct == "serial" {
        Some(build_serial_connect_config(&s.store, &sess, existing_log))
    } else {
        None
    };

    let rt_handle = s.rt().handle().clone();
    let Some(tab_mut) = s.tabs.get_mut(idx) else { return; };
    if let TabBackend::Ssh(ssh) = &mut tab_mut.backend {
        if let Some(old_h) = ssh.handle.take() {
            old_h.close();
        }
        if let Some(cfg) = serial_cfg {
            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            let new_h = SerialSessionHandle::start(cfg, Arc::clone(&ssh.engine), ev_tx);
            ssh.handle = Some(TerminalTransport::Serial(new_h));
            ssh.events = Some(TerminalEventRx::Serial(ev_rx));
        } else if let Some(cfg) = telnet_cfg {
            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            let new_h = TelnetSessionHandle::start(&rt_handle, cfg, Arc::clone(&ssh.engine), ev_tx);
            ssh.handle = Some(TerminalTransport::Telnet(new_h));
            ssh.events = Some(TerminalEventRx::Telnet(ev_rx));
            ssh.saved_password = pw;
        } else if let Some(cfg) = ssh_cfg {
            for t in &mut ssh.tunnels {
                t.active = false;
                t.bound_port = 0;
                t.active_conns = 0;
                t.error.clear();
            }
            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            let new_h = SshSessionHandle::start(
                &rt_handle,
                cfg,
                Arc::clone(&ssh.engine),
                ev_tx,
            );
            ssh.handle = Some(TerminalTransport::Ssh(new_h));
            ssh.events = Some(TerminalEventRx::Ssh(ev_rx));
            ssh.saved_password = pw;
        }
        tab_mut.status_kind = 1;
        tab_mut.status_label = "Connecting".to_string();
    }
}

fn restart_rdp_tab_in_place(app: &AppWindow, s: &mut AppState, idx: usize) {
    let Some(tab) = s.tabs.get(idx) else { return; };
    let sess = tab.session.clone();
    if !s.store.vault.unlocked() && s.store.session_needs_vault_unlock(&sess) {
        if !sess.id.is_empty() {
            s.pending_after_unlock = PendingAfterUnlock::OpenSession {
                session_id: sess.id.clone(),
            };
        }
        app.set_vault_status_msg(
            format!("Unlock Credential Vault to reconnect '{}'.", sess.name).into(),
        );
        app.set_show_vault_modal(true);
        push_toast(app, s, "info", "Unlock Credential Vault to reconnect.");
        return;
    }
    let fallback_pw = match &tab.backend {
        TabBackend::Rdp(rdp) => rdp.saved_password.clone(),
        TabBackend::Ssh(_) | TabBackend::Vnc(_) => return,
    };
    let pw = s.store.resolve_password(&sess).unwrap_or(fallback_pw);
    let scale = app.window().scale_factor().max(0.5);
    let (rw, rh, scale_pct, auto_resize) = resolve_rdp_desktop_params(
        &sess.rdp_resolution,
        &sess.rdp_scale,
        app.get_stage_w().max(640.0),
        app.get_stage_h().max(400.0),
        scale,
    );
    s.last_rdp_phys = (rw, rh);
    let username = s.store.resolve_username(&sess);
    let known_certs = s.store.rdp_known_certs.clone();
    let server_names = s.store.rdp_server_names.clone();

    let rt_handle = s.rt().handle().clone();
    let Some(tab_mut) = s.tabs.get_mut(idx) else { return; };
    if let TabBackend::Rdp(rdp) = &mut tab_mut.backend {
        if let Some(old_h) = rdp.handle.take() {
            old_h.close();
        }
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let new_h = RdpSessionHandle::start(
            &rt_handle,
            RdpConnectConfig {
                host: sess.host.clone(),
                port: u16::try_from(sess.port).unwrap_or(3389),
                username,
                password: pw.clone(),
                width: rw,
                height: rh,
                scale_percent: scale_pct,
                enable_clipboard: sess.rdp_clipboard,
                enable_drives: sess.rdp_drives,
                shared_drive_paths: sess.rdp_drive_paths.clone(),
                accept_untrusted_cert: false,
                rdp_known_certs: known_certs,
                rdp_server_names: server_names,
            },
            rdp.framebuffer.clone(),
            ev_tx,
        );
        rdp.handle = Some(new_h);
        rdp.events = Some(ev_rx);
        rdp.auto_resize = auto_resize;
        rdp.scale_percent = scale_pct;
        rdp.last_sent_scale_percent = scale_pct;
        rdp.saved_password = pw;
        rdp.last_error.clear();
        tab_mut.status_kind = 1;
        tab_mut.status_label = "Connecting".to_string();
    }
}

fn restart_vnc_tab_in_place(app: &AppWindow, s: &mut AppState, idx: usize) {
    let Some(tab) = s.tabs.get(idx) else { return; };
    let sess = tab.session.clone();
    if !s.store.vault.unlocked() && s.store.session_needs_vault_unlock(&sess) {
        if !sess.id.is_empty() {
            s.pending_after_unlock = PendingAfterUnlock::OpenSession {
                session_id: sess.id.clone(),
            };
        }
        app.set_vault_status_msg(
            format!("Unlock Credential Vault to reconnect '{}'.", sess.name).into(),
        );
        app.set_show_vault_modal(true);
        push_toast(app, s, "info", "Unlock Credential Vault to reconnect.");
        return;
    }
    let (fallback_user, fallback_pw, auth_failed, auto_resize) = match &tab.backend {
        TabBackend::Vnc(vnc) => (
            vnc.saved_username.clone(),
            vnc.saved_password.clone(),
            vnc.auth_failed,
            vnc.auto_resize,
        ),
        TabBackend::Ssh(_) | TabBackend::Rdp(_) => return,
    };
    let pw = if auth_failed {
        Zeroizing::new(String::new())
    } else if !fallback_pw.as_str().is_empty() {
        fallback_pw
    } else {
        s.store.resolve_password(&sess).unwrap_or(fallback_pw)
    };
    let username = if !fallback_user.trim().is_empty() {
        fallback_user
    } else {
        s.store.resolve_username(&sess)
    };
    let initial_resize = if auto_resize {
        let sw = app.get_stage_w().max(640.0).round() as u16;
        let sh = app.get_stage_h().max(400.0).round() as u16;
        Some((sw, sh))
    } else {
        None
    };
    let known_hosts = s.store.vnc_known_hosts.clone();
    let rt_handle = s.rt().handle().clone();
    let Some(tab_mut) = s.tabs.get_mut(idx) else { return; };
    if let TabBackend::Vnc(vnc) = &mut tab_mut.backend {
        if let Some(old_h) = vnc.handle.take() {
            old_h.close();
        }
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let new_h = VncSessionHandle::start(
            &rt_handle,
            VncConnectConfig {
                host: sess.host.clone(),
                port: u16::try_from(sess.port).unwrap_or(5900),
                username,
                password: pw.clone(),
                shared: true,
                view_only: vnc.view_only,
                enable_clipboard: vnc.enable_clipboard,
                accept_untrusted_cert: false,
                force_prompt_auth: auth_failed,
                prompt_after_auth_fail: auth_failed,
                initial_resize,
                vnc_known_hosts: known_hosts,
            },
            vnc.framebuffer.clone(),
            ev_tx,
        );
        vnc.handle = Some(new_h);
        vnc.events = Some(ev_rx);
        vnc.saved_password = pw;
        vnc.reconnect_blocked = false;
        vnc.last_error.clear();
        tab_mut.status_kind = 1;
        tab_mut.status_label = "Connecting".to_string();
    }
}

fn reconnect_active_tab_internal(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else { return; };
    if s.tabs[idx].is_vnc() {
        restart_vnc_tab_in_place(app, s, idx);
        refresh_tabs_model(app, s);
        sync_active_tab_props(app, s);
        return;
    }
    let sess = s.tabs[idx].session.clone();
    s.tabs[idx].close_non_blocking();
    let tab = s.tabs.remove(idx);
    drop(tab);
    open_session_in_new_tab(app, s, sess, None);
}

fn select_tab_internal(app: &AppWindow, s: &mut AppState, idx: usize) {
    if idx >= s.tabs.len() {
        return;
    }
    s.active_tab_idx = Some(idx);
    s.force_ssh_redraw = true;
    s.last_rendered_tab_id.clear();
    sync_workspace_tabs(&mut s.store, &s.tabs, idx);
    refresh_tabs_model(app, s);
    sync_active_tab_props(app, s);
    sync_split_ui(app, s, false);
    app.invoke_ensure_tab_visible(idx as i32);
    s.pending_ensure_tab_visible = Some(idx);
    s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(60));
    app.invoke_focus_active_stage();
}

fn write_terminal_error_banner(engine: &TerminalEngine, title: &str, detail: &str, hint: &str) {
    let msg = format!(
        "\r\n\x1b[1;31m[{title}]\x1b[0m \x1b[31m{detail}\x1b[0m\r\n\x1b[90m{hint}\x1b[0m\r\n"
    );
    engine.try_feed_bytes(msg.as_bytes());
}

fn close_tab_internal(app: &AppWindow, s: &mut AppState, idx: usize) {
    if idx >= s.tabs.len() {
        return;
    }
    let closed_id = s.tabs[idx].tab_id.clone();
    s.tabs[idx].close_non_blocking();
    s.tabs.remove(idx);
    s.broadcast.selected_tab_ids.remove(&closed_id);
    enforce_broadcast_live_mode_safety(s);
    if s.split.remove_tab(&closed_id) && s.split.active {
        s.split.active = false;
        s.split.exiting_until = None;
        s.split.pane_tab_ids.clear();
        s.split.zoomed_tab_id = None;
        s.force_ssh_redraw = true;
        for slot in 0..6 {
            set_split_image(app, slot, Image::default());
        }
    } else if s.split.active {
        for slot in s.split.pane_tab_ids.len()..6 {
            set_split_image(app, slot, Image::default());
        }
    }

    if s.pending_paste
        .as_ref()
        .is_some_and(|p| p.tab_id == closed_id)
    {
        cancel_paste_internal(app, s);
    }
    if s.sftp_editor.tab_id == closed_id {
        sftp_editor_close_now(app, s);
    }

    // Bersihkan prompt tertunda milik tab yang ditutup agar responder tidak diblokir.
    s.hostkey_queue.retain(|p| p.tab_id != closed_id);
    if s.active_hostkey.as_ref().is_some_and(|p| p.tab_id == closed_id) {
        s.active_hostkey = None;
        app.set_show_hostkey_modal(false);
        advance_hostkey_queue(app, s);
    }
    s.mfa_queue.retain(|p| p.tab_id != closed_id);
    if s.active_mfa.as_ref().is_some_and(|p| p.tab_id == closed_id) {
        s.active_mfa = None;
        app.set_mfa_answer_0("".into());
        app.set_mfa_answer_1("".into());
        app.set_show_mfa_modal(false);
        advance_mfa_queue(app, s);
    }

    if s.tabs.is_empty() {
        s.active_tab_idx = None;
        app.set_ssh_image(Image::default());
        app.set_rdp_image(Image::default());
        sync_workspace_tabs(&mut s.store, &s.tabs, 0);
        refresh_tabs_model(app, s);
        sync_active_tab_props(app, s);
        sync_split_ui(app, s, false);
        app.invoke_ensure_tab_visible(0);
        refresh_sidebar_model(app, s);
    } else {
        let next = idx.min(s.tabs.len() - 1);
        select_tab_internal(app, s, next);
        refresh_sidebar_model(app, s);
    }
}

fn sync_workspace_tabs(store: &mut AppDataStore, tabs: &[TabRuntime], active: usize) {
    store.workspace.sessions = tabs
        .iter()
        .filter(|t| !t.session.id.is_empty() && t.session.conn_type != "local")
        .map(|t| t.session.id.clone())
        .collect();
    store.workspace.active = active;
    let _ = store.save_workspace();
}

fn physical_span(origin: f32, extent: f32, scale: f32) -> u32 {
    let x0 = (origin * scale).round();
    let x1 = ((origin + extent) * scale).round();
    (x1 - x0).max(64.0) as u32
}

fn stage_physical_size(app: &AppWindow, scale: f32) -> (u32, u32) {
    let mut logical_h = app.get_stage_h();
    if app.get_broadcast_open()
        && !app.get_sftp_open()
        && !app.get_active_tab_is_rdp()
        && !app.get_active_tab_is_vnc()
    {
        logical_h = (logical_h - 44.0).max(64.0);
    }
    (
        physical_span(app.get_stage_x(), app.get_stage_w(), scale),
        physical_span(app.get_stage_y(), logical_h, scale),
    )
}

fn stage_physical_size_or_fallback(
    app: &AppWindow,
    scale: f32,
    fallback_w: f32,
    fallback_h: f32,
) -> (u32, u32) {
    let w = app.get_stage_w();
    let h = app.get_stage_h();
    if w >= 64.0 && h >= 64.0 {
        stage_physical_size(app, scale)
    } else {
        (
            (fallback_w * scale).round().max(64.0) as u32,
            (fallback_h * scale).round().max(64.0) as u32,
        )
    }
}

fn apply_stage_resize(app: &AppWindow, s: &mut AppState) {
    let scale = app.window().scale_factor().max(0.5);
    s.scale_factor = scale;
    let stage_w = app.get_stage_w().max(320.0);
    let stage_h = app.get_stage_h().max(240.0);

    let (sw, sh) = stage_physical_size_or_fallback(app, scale, 320.0, 240.0);
    let ssh_phys_changed = (sw, sh) != s.last_ssh_phys;
    if ssh_phys_changed {
        s.last_ssh_phys = (sw, sh);
        s.force_ssh_redraw = true;
    }

    let (rw, rh, mon_scale_pct, _) =
        resolve_rdp_desktop_params("auto", "auto", stage_w, stage_h, scale);
    let rdp_changed = (rw, rh) != s.last_rdp_phys;
    if rdp_changed {
        s.last_rdp_phys = (rw, rh);
    }

    if s.split.active
        && s.split.exiting_until.is_none()
        && !app.get_sftp_open()
        && !app.get_active_tab_is_rdp()
        && !app.get_active_tab_is_vnc()
    {
        let mut eff_h = stage_h;
        if app.get_broadcast_open() {
            eff_h = (eff_h - 44.0).max(80.0);
        }
        let rects = compute_split_rects(s.split.pane_tab_ids.len(), s.split.preset);
        let pane_ids = s.split.pane_tab_ids.clone();
        let zoomed_id = s.split.zoomed_tab_id.clone();
        for (slot_idx, tid) in pane_ids.iter().enumerate() {
            let rect = if zoomed_id.as_deref() == Some(tid.as_str()) {
                SplitRect { x: 0.0, y: 0.0, w: 1.0, h: 1.0 }
            } else if zoomed_id.is_some() {
                continue;
            } else if let Some(r) = rects.get(slot_idx).copied() {
                r
            } else {
                continue;
            };
            let (pw, ph) = pane_canvas_physical_size(stage_w, eff_h, rect, scale);
            let (p_cols, p_rows) = s.term_renderer.grid_dimensions_for_pixels(pw, ph, scale);
            if let Some(tab) = s.tabs.iter_mut().find(|t| t.tab_id == *tid) {
                if let TabBackend::Ssh(ssh) = &mut tab.backend {
                    ssh.engine.resize(p_cols, p_rows);
                    if let Some(h) = &ssh.handle {
                        h.resize(p_cols as u32, p_rows as u32);
                    }
                    ssh.last_pane_phys = (pw, ph);
                    ssh.last_rendered_gen = u64::MAX;
                }
            }
        }
        s.force_ssh_redraw = true;
    }

    let (cols, rows) = s.term_renderer.grid_dimensions_for_pixels(sw, sh, scale);
    let grid_changed = (cols, rows) != s.last_ssh_grid;
    if grid_changed {
        s.last_ssh_grid = (cols, rows);
        s.force_ssh_redraw = true;
    }
    let ssh_changed = ssh_phys_changed || grid_changed;
    for tab in &mut s.tabs {
        if s.split.active
            && s.split.contains(&tab.tab_id)
            && !app.get_sftp_open()
            && !app.get_active_tab_is_rdp()
            && !app.get_active_tab_is_vnc()
        {
            continue;
        }
        let auto_scale = tab.session.rdp_scale.trim().eq_ignore_ascii_case("auto")
            || tab.session.rdp_scale.trim().is_empty();
        match &mut tab.backend {
            TabBackend::Ssh(ssh) if ssh_changed => {
                ssh.engine.resize(cols, rows);
                if let Some(h) = &ssh.handle {
                    h.resize(cols as u32, rows as u32);
                }
            }
            TabBackend::Rdp(rdp) if rdp.auto_resize => {
                let eff_scale = if auto_scale {
                    mon_scale_pct
                } else {
                    rdp.scale_percent
                };
                if rdp_changed || eff_scale != rdp.last_sent_scale_percent {
                    rdp.last_sent_scale_percent = eff_scale;
                    if let Some(h) = &rdp.handle {
                        h.send(RdpCommand::Resize {
                            width: rw,
                            height: rh,
                            scale_percent: eff_scale,
                        });
                    }
                }
            }
            TabBackend::Vnc(vnc) if rdp_changed && vnc.auto_resize => {
                if let Some(h) = &vnc.handle {
                    h.send(VncCommand::Resize {
                        width: rw,
                        height: rh,
                    });
                }
            }
            _ => {}
        }
    }
}

fn toggle_active_ssh_logging(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else { return; };
    let is_recording = s
        .tabs
        .get(idx)
        .is_some_and(|t| matches!(&t.backend, TabBackend::Ssh(ssh) if ssh.recording));
    if is_recording {
        stop_active_ssh_logging(app, s);
    } else {
        let mode = SessionLogMode::from_session_pref(
            &s.tabs[idx].session.log_format,
            s.store.log_timestamps_enabled(),
        );
        start_active_ssh_logging_with_mode(app, s, mode);
    }
}

fn start_active_ssh_logging_with_mode(
    app: &AppWindow,
    s: &mut AppState,
    mode: SessionLogMode,
) {
    let Some(idx) = s.active_tab_idx else { return; };
    let sess = s.tabs[idx].session.clone();
    let new_path = s
        .store
        .allocate_log_path_for_mode(&sess, mode.is_network_clean());
    let Some(TabRuntime {
        backend: TabBackend::Ssh(ssh),
        ..
    }) = s.tabs.get_mut(idx)
    else {
        return;
    };
    let path = if ssh.recording_mode == mode {
        ssh.log_path.clone().unwrap_or(new_path)
    } else {
        new_path
    };
    if let Some(h) = &ssh.handle {
        h.set_logging(Some((path.clone(), mode)));
    }
    ssh.log_path = Some(path.clone());
    ssh.recording = true;
    ssh.recording_mode = mode;
    let msg = format!("Recording {} log to {}", mode.label(), path.display());
    app.set_status_text(msg.as_str().into());
    push_toast(app, s, "ok", msg);
    refresh_tabs_model(app, s);
    sync_active_tab_props(app, s);
}

fn stop_active_ssh_logging(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else { return; };
    let Some(TabRuntime {
        backend: TabBackend::Ssh(ssh),
        ..
    }) = s.tabs.get_mut(idx)
    else {
        return;
    };
    if !ssh.recording {
        return;
    }
    if let Some(h) = &ssh.handle {
        h.set_logging(None);
    }
    ssh.recording = false;
    let msg = "Session log recording stopped.";
    app.set_status_text(msg.into());
    push_toast(app, s, "info", msg);
    refresh_tabs_model(app, s);
    sync_active_tab_props(app, s);
}

fn handle_ssh_app_shortcut(
    app: &AppWindow,
    s: &mut AppState,
    active_idx: usize,
    shortcut: AppShortcut,
) {
    match shortcut {
        AppShortcut::Copy => {
            let copied = match s.tabs.get(active_idx) {
                Some(TabRuntime {
                    backend: TabBackend::Ssh(ssh),
                    ..
                }) => {
                    let text = if let Some((a, b)) = ssh.selection {
                        ssh.engine.extract_selection_range(a, b)
                    } else {
                        ssh.engine.extract_visible_text()
                    };
                    Some(text.trim_end().to_string())
                }
                _ => None,
            };
            if let Some(trimmed) = copied {
                copy_terminal_text_with_toast(app, s, &trimmed);
            }
        }
        AppShortcut::Paste => match s.clipboard.get_text() {
            Ok(txt) => {
                if txt.is_empty() {
                    return;
                }
                let line_count = txt.lines().count().max(1);
                let has_ctrl = txt.chars().any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t');
                let is_multiline = txt.contains('\n') || txt.contains('\r');
                let broadcast_live_targets = if s.broadcast.open
                    && s.broadcast.live_mode
                    && !s.broadcast.paused
                    && s.tabs.get(active_idx).is_some_and(|t| {
                        t.is_ssh_like()
                            && t.status_kind == 2
                            && s.broadcast.selected_tab_ids.contains(&t.tab_id)
                    }) {
                    collect_selected_broadcast_indices(s).len()
                } else {
                    0
                };
                if is_multiline || has_ctrl || broadcast_live_targets >= 2 {
                    let tab_id = s.tabs[active_idx].tab_id.clone();
                    let char_count = txt.chars().count();
                    let preview: String = txt.chars().take(480).collect();
                    let warning = if broadcast_live_targets >= 2 {
                        format!(
                            "WARNING: Broadcast Live Mode is active — this paste will be sent to {broadcast_live_targets} tabs.\n"
                        )
                    } else {
                        String::new()
                    };
                    app.set_paste_summary(
                        format!(
                            "{warning}Clipboard contains {line_count} line(s) ({char_count} characters){}. Review before sending:",
                            if has_ctrl { " including control characters" } else { "" }
                        )
                        .into(),
                    );
                    app.set_paste_preview(preview.into());
                    s.pending_paste = Some(PasteReview {
                        tab_id,
                        text: Zeroizing::new(txt),
                    });
                    app.set_show_paste_modal(true);
                } else {
                    send_paste_text_to_tab(s, active_idx, &txt);
                }
            }
            Err(e) => app.set_status_text(e.to_string().into()),
        },
        AppShortcut::Find => {
            let next = !app.get_find_open();
            app.set_find_open(next);
            if !next {
                s.find_query.clear();
                s.find_matches_cache.clear();
                s.force_ssh_redraw = true;
            }
        }
        AppShortcut::Broadcast => {
            toggle_broadcast_bar(app, s);
        }
        AppShortcut::QuickConnect => {
            app.set_show_quick_connect(true);
        }
        AppShortcut::Palette => {
            app.set_palette_query("".into());
            app.set_palette_selected_idx(0);
            refresh_palette_rows(app, s, "");
            app.set_show_command_palette(true);
            app.invoke_focus_palette_search();
        }
        AppShortcut::NewTab => {
            open_new_session_editor_internal(app, s);
        }
        AppShortcut::CloseTab => {
            close_tab_internal(app, s, active_idx);
        }
        AppShortcut::NextTab if s.tabs.len() > 1 => {
            let next = (active_idx + 1) % s.tabs.len();
            select_tab_internal(app, s, next);
        }
        AppShortcut::PrevTab if s.tabs.len() > 1 => {
            let prev = (active_idx + s.tabs.len() - 1) % s.tabs.len();
            select_tab_internal(app, s, prev);
        }
        AppShortcut::ZoomIn => {
            let next_pt = s.term_renderer.font_size_pt + 1.0;
            apply_terminal_font_zoom(app, s, next_pt);
        }
        AppShortcut::ZoomOut => {
            let next_pt = s.term_renderer.font_size_pt - 1.0;
            apply_terminal_font_zoom(app, s, next_pt);
        }
        AppShortcut::ZoomReset => {
            apply_terminal_font_zoom(app, s, 14.0);
        }
        AppShortcut::Settings => {
            app.set_settings_active_tab(0);
            app.set_show_settings_modal(true);
        }
        _ => {}
    }
}

fn send_bytes_to_tab(s: &mut AppState, tab_idx: usize, bytes: Vec<u8>) {
    if let Some(TabRuntime {
        backend: TabBackend::Ssh(ssh),
        ..
    }) = s.tabs.get_mut(tab_idx)
    {
        ssh.engine.scroll_to_bottom();
        if let Some(h) = &ssh.handle {
            h.send_bytes(bytes);
        } else {
            ssh.engine.try_feed_bytes(&bytes);
        }
    }
}

fn send_paste_text_to_tab(s: &mut AppState, active_idx: usize, text: &str) {
    let active_in_broadcast = s.broadcast.open
        && s.broadcast.live_mode
        && !s.broadcast.paused
        && s.tabs.get(active_idx).is_some_and(|t| {
            t.is_ssh_like() && t.status_kind == 2 && s.broadcast.selected_tab_ids.contains(&t.tab_id)
        });
    let targets = if active_in_broadcast {
        let selected = collect_selected_broadcast_indices(s);
        if selected.is_empty() {
            vec![active_idx]
        } else {
            selected
        }
    } else {
        vec![active_idx]
    };
    for idx in targets {
        let bracketed = match s.tabs.get(idx).map(|t| &t.backend) {
            Some(TabBackend::Ssh(ssh)) => ssh.engine.input_modes().bracketed_paste,
            _ => false,
        };
        let payload = encode_terminal_paste(text, bracketed);
        send_bytes_to_tab(s, idx, payload);
    }
}

fn send_text_to_ssh_tab(s: &mut AppState, tab_id: &str, text: &str) {
    if let Some(idx) = s.tabs.iter().position(|t| t.tab_id == tab_id) {
        send_paste_text_to_tab(s, idx, text);
    }
}

fn recompute_find_matches(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else { return; };
    if let TabBackend::Ssh(ssh) = &s.tabs[idx].backend {
        let snap = ssh.engine.snapshot_arc();
        s.find_matches_cache = snap.find_matches(&s.find_query);
        app.set_find_count_text(format!("{} matches", s.find_matches_cache.len()).into());
        s.force_ssh_redraw = true;
    }
}

fn send_vnc_key_chord(h: &VncSessionHandle, chord: RdpKeyChord) {
    let seq: &[(u32, bool)] = match chord {
        RdpKeyChord::CtrlAltDel => {
            h.send(VncCommand::SendCtrlAltDel);
            return;
        }
        RdpKeyChord::WinKey => &[(KEYSYM_SUPER_L, true), (KEYSYM_SUPER_L, false)],
        RdpKeyChord::AltTab => &[
            (KEYSYM_ALT_L, true),
            (KEYSYM_TAB, true),
            (KEYSYM_TAB, false),
            (KEYSYM_ALT_L, false),
        ],
        RdpKeyChord::CtrlShiftEsc => &[
            (KEYSYM_CTRL_L, true),
            (0xFFE1, true),
            (0xFF1B, true),
            (0xFF1B, false),
            (0xFFE1, false),
            (KEYSYM_CTRL_L, false),
        ],
        RdpKeyChord::PrintScreen => &[(KEYSYM_PRINT, true), (KEYSYM_PRINT, false)],
    };
    for &(keysym, down) in seq {
        h.send(VncCommand::Key {
            keysym,
            down,
            scancode: None,
        });
    }
}

fn send_rdp_chord(app: &AppWindow, s: &AppState, chord: RdpKeyChord, label: &str) {
    if let Some(tab) = s.active_tab_idx.and_then(|i| s.tabs.get(i)) {
        match &tab.backend {
            TabBackend::Rdp(rdp) => {
                if let Some(h) = &rdp.handle {
                    h.send(RdpCommand::SendKeyChord(chord));
                    app.set_status_text(format!("{label} sent to RDP session.").into());
                }
            }
            TabBackend::Vnc(vnc) => {
                if !vnc.view_only {
                    if let Some(h) = &vnc.handle {
                        send_vnc_key_chord(h, chord);
                        app.set_status_text(format!("{label} sent to VNC session.").into());
                    }
                } else {
                    app.set_status_text("VNC session is in view-only mode.".into());
                }
            }
            TabBackend::Ssh(_) => {}
        }
    }
}

fn sync_clipboard_to_active_rdp(s: &mut AppState, force: bool) -> bool {
    let Some(idx) = s.active_tab_idx else {
        return false;
    };
    let (enabled, prev_seq, is_vnc) = match s.tabs.get(idx) {
        Some(TabRuntime {
            session,
            backend: TabBackend::Rdp(rdp),
            ..
        }) if session.rdp_clipboard => (true, rdp.last_clipboard_seq, false),
        Some(TabRuntime {
            backend: TabBackend::Vnc(vnc),
            ..
        }) if vnc.enable_clipboard && !vnc.view_only => (true, vnc.last_clipboard_seq, true),
        _ => (false, 0, false),
    };
    if !enabled {
        return false;
    }
    let seq = s.clipboard.sequence_number();
    if !force && seq != 0 && seq == prev_seq {
        return false;
    }
    let content = match s.clipboard.get_content() {
        Ok(Some(c)) => c,
        Ok(None) => {
            // Clipboard sah tidak berisi teks/berkas (mis. gambar); catat seq agar tidak berulang.
            if seq != 0 {
                match s.tabs.get_mut(idx).map(|t| &mut t.backend) {
                    Some(TabBackend::Rdp(rdp)) => rdp.last_clipboard_seq = seq,
                    Some(TabBackend::Vnc(vnc)) => vnc.last_clipboard_seq = seq,
                    _ => {}
                }
            }
            return false;
        }
        Err(_) => {
            // Clipboard sedang terkunci/sibuk: jangan catat last_clipboard_seq agar otomatis dicoba ulang.
            return false;
        }
    };
    match s.tabs.get_mut(idx).map(|t| &mut t.backend) {
        Some(TabBackend::Rdp(rdp)) if !is_vnc => {
            if seq != 0 {
                rdp.last_clipboard_seq = seq;
            }
            match content {
                ClipboardContent::Files(paths) => {
                    if force || rdp.last_sent_files != paths {
                        rdp.last_sent_files = paths.clone();
                        rdp.last_sent_clipboard.clear();
                        if let Some(h) = &rdp.handle {
                            h.send(RdpCommand::ClipboardFiles(paths));
                            return true;
                        }
                    }
                }
                ClipboardContent::Text(txt) if !txt.is_empty() => {
                    if force || rdp.last_sent_clipboard != txt {
                        rdp.last_sent_clipboard = txt.clone();
                        rdp.last_sent_files.clear();
                        if let Some(h) = &rdp.handle {
                            h.send(RdpCommand::ClipboardText(txt));
                            return true;
                        }
                    }
                }
                _ => {}
            }
        }
        Some(TabBackend::Vnc(vnc)) if is_vnc => {
            if seq != 0 {
                vnc.last_clipboard_seq = seq;
            }
            if let ClipboardContent::Text(txt) = content {
                if !txt.is_empty() && (force || vnc.last_sent_clipboard != txt) {
                    vnc.last_sent_clipboard = txt.clone();
                    if let Some(h) = &vnc.handle {
                        h.send(VncCommand::ClipboardText(txt));
                        return true;
                    }
                }
            }
        }
        _ => {}
    }
    false
}

fn spawn_rdp_server_name_prefetch(
    rt: &tokio::runtime::Handle,
    tx: mpsc::UnboundedSender<(String, String)>,
    hosts: Vec<String>,
) {
    let mut seen = HashSet::new();
    for raw_host in hosts {
        let trimmed = raw_host.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        let host_lower = trimmed.to_ascii_lowercase();
        if !seen.insert(host_lower.clone()) {
            continue;
        }
        let tx_clone = tx.clone();
        rt.spawn(async move {
            if let Some(name) =
                resolve_rdp_server_name_live(&trimmed, Duration::from_secs(4)).await
            {
                let _ = tx_clone.send((host_lower, name));
            }
        });
    }
}

fn map_rdp_pointer_coords(
    nx: f32,
    ny: f32,
    stage_w: f32,
    stage_h: f32,
    fb_w: u32,
    fb_h: u32,
    smart_sizing: bool,
) -> (u16, u16) {
    let max_x = fb_w.saturating_sub(1) as f32;
    let max_y = fb_h.saturating_sub(1) as f32;
    let nx_c = nx.clamp(0.0, 1.0);
    let ny_c = ny.clamp(0.0, 1.0);
    if !smart_sizing || stage_w <= 1.0 || stage_h <= 1.0 || fb_w == 0 || fb_h == 0 {
        return (
            (nx_c * max_x).round().clamp(0.0, max_x) as u16,
            (ny_c * max_y).round().clamp(0.0, max_y) as u16,
        );
    }

    let fw = fb_w as f32;
    let fh = fb_h as f32;
    let fit_scale = (stage_w / fw).min(stage_h / fh);
    let drawn_w = (fw * fit_scale).max(1.0);
    let drawn_h = (fh * fit_scale).max(1.0);
    let off_x = (stage_w - drawn_w) * 0.5;
    let off_y = (stage_h - drawn_h) * 0.5;
    let px = nx_c * stage_w;
    let py = ny_c * stage_h;
    let rel_x = ((px - off_x) / drawn_w).clamp(0.0, 1.0);
    let rel_y = ((py - off_y) / drawn_h).clamp(0.0, 1.0);
    (
        (rel_x * max_x).round().clamp(0.0, max_x) as u16,
        (rel_y * max_y).round().clamp(0.0, max_y) as u16,
    )
}

fn set_active_vnc_scaling_mode(app: &AppWindow, s: &mut AppState, mode: &str) {
    let Some(idx) = s.active_tab_idx else {
        return;
    };
    let sc = s.scale_factor.max(0.5);
    let normalized = match mode {
        "actual" => "actual",
        "remote" => "remote",
        _ => "fit",
    };
    let stage_w = app.get_stage_w().max(320.0).round() as u16;
    let stage_h = app.get_stage_h().max(240.0).round() as u16;
    if let Some(TabRuntime {
        backend: TabBackend::Vnc(vnc),
        ..
    }) = s.tabs.get_mut(idx)
    {
        vnc.scaling_mode = normalized.to_string();
        vnc.smart_sizing = normalized != "actual";
        vnc.auto_resize = normalized == "remote";
        let (rw, rh) = vnc.framebuffer.dimensions();
        let smart = vnc.smart_sizing;
        if vnc.auto_resize {
            if let Some(h) = &vnc.handle {
                h.send(VncCommand::Resize {
                    width: stage_w,
                    height: stage_h,
                });
            }
        }
        app.set_vnc_scaling_mode(normalized.into());
        app.set_rdp_smart_sizing(smart);
        app.set_rdp_actual_w(rw as f32 / sc);
        app.set_rdp_actual_h(rh as f32 / sc);
        let msg = match normalized {
            "actual" => "VNC scaling: Actual size (1:1 pixels).",
            "remote" => "VNC scaling: Resize remote desktop to window.",
            _ => "VNC scaling: Fit to window.",
        };
        app.set_status_text(msg.into());
        push_toast(app, s, "info", msg);
    }
}

fn toggle_active_rdp_smart_sizing(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else {
        return;
    };
    let sc = s.scale_factor.max(0.5);
    let next_vnc_mode = match s.tabs.get(idx).map(|t| &t.backend) {
        Some(TabBackend::Vnc(vnc)) => Some(match vnc.scaling_mode.as_str() {
            "fit" => "actual",
            "actual" => "remote",
            _ => "fit",
        }),
        _ => None,
    };
    if let Some(mode) = next_vnc_mode {
        set_active_vnc_scaling_mode(app, s, mode);
        return;
    }
    if let Some(TabRuntime {
        backend: TabBackend::Rdp(rdp),
        ..
    }) = s.tabs.get_mut(idx)
    {
        rdp.smart_sizing = !rdp.smart_sizing;
        let smart = rdp.smart_sizing;
        let (rw, rh) = rdp.framebuffer.dimensions();
        app.set_rdp_smart_sizing(smart);
        app.set_rdp_actual_w(rw as f32 / sc);
        app.set_rdp_actual_h(rh as f32 / sc);
        let msg = if smart {
            "RDP Smart sizing: Fit to window."
        } else {
            "RDP Actual size: 1:1 pixels."
        };
        app.set_status_text(msg.into());
        push_toast(app, s, "info", msg);
    }
}

fn toggle_active_vnc_view_only(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else {
        return;
    };
    if let Some(TabRuntime {
        backend: TabBackend::Vnc(vnc),
        ..
    }) = s.tabs.get_mut(idx)
    {
        vnc.view_only = !vnc.view_only;
        let view_only = vnc.view_only;
        if let Some(h) = &vnc.handle {
            h.send(VncCommand::SetViewOnly(view_only));
        }
        app.set_active_tab_vnc_view_only(view_only);
        let msg = if view_only {
            "VNC view-only mode enabled (remote input locked)."
        } else {
            "VNC view-only mode disabled (interactive)."
        };
        app.set_status_text(msg.into());
        push_toast(app, s, "info", msg);
    }
}

fn send_active_rdp_resize_now(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else {
        return;
    };
    let scale = app.window().scale_factor().max(0.5);
    s.scale_factor = scale;
    let stage_w = app.get_stage_w().max(320.0);
    let stage_h = app.get_stage_h().max(240.0);
    let (rw, rh, mon_scale_pct, _) =
        resolve_rdp_desktop_params("auto", "auto", stage_w, stage_h, scale);
    s.last_rdp_phys = (rw, rh);
    if let Some(tab) = s.tabs.get_mut(idx) {
        let auto_scale = tab.session.rdp_scale.trim().eq_ignore_ascii_case("auto")
            || tab.session.rdp_scale.trim().is_empty();
        match &mut tab.backend {
            TabBackend::Rdp(rdp) => {
                if let Some(h) = &rdp.handle {
                    let eff_scale = if auto_scale {
                        mon_scale_pct
                    } else {
                        rdp.scale_percent
                    };
                    rdp.last_sent_scale_percent = eff_scale;
                    h.send(RdpCommand::Resize {
                        width: rw,
                        height: rh,
                        scale_percent: eff_scale,
                    });
                    app.set_status_text(
                        format!("Requested RDP desktop resize ({rw}x{rh} @ {eff_scale}%).").into(),
                    );
                }
            }
            TabBackend::Vnc(vnc) => {
                if let Some(h) = &vnc.handle {
                    h.send(VncCommand::Resize {
                        width: rw,
                        height: rh,
                    });
                    app.set_status_text(
                        format!("Requested VNC desktop resize ({rw}x{rh}).").into(),
                    );
                }
            }
            TabBackend::Ssh(_) => {}
        }
    }
}

fn format_vnc_identity_fingerprint(fingerprint: &str, signature: Option<&str>) -> String {
    match signature {
        Some(sig) if !sig.trim().is_empty() => format!("{fingerprint}\nSignature   : {sig}"),
        _ => fingerprint.to_string(),
    }
}

fn advance_hostkey_queue(app: &AppWindow, s: &mut AppState) {
    if s.active_hostkey.is_some() {
        return;
    }
    let Some(next) = s.hostkey_queue.pop_front() else {
        return;
    };
    match &next.kind {
        PendingTrustKind::Ssh { check, .. } => {
            app.set_hk_kind("ssh".into());
            match check {
                HostKeyCheck::FirstSeen {
                    entry,
                    key_name,
                    fingerprint,
                    ..
                } => {
                    app.set_hk_is_mismatch(false);
                    app.set_hk_host_entry(entry.as_str().into());
                    app.set_hk_algo(key_name.as_str().into());
                    app.set_hk_fingerprint(fingerprint.as_str().into());
                    app.set_hk_old_snippet("".into());
                }
                HostKeyCheck::Mismatch {
                    entry,
                    expected_b64,
                    fingerprint,
                    ..
                } => {
                    let preview: String = expected_b64.chars().take(36).collect();
                    app.set_hk_is_mismatch(true);
                    app.set_hk_host_entry(entry.as_str().into());
                    app.set_hk_algo("HOST KEY BERUBAH".into());
                    app.set_hk_fingerprint(fingerprint.as_str().into());
                    app.set_hk_old_snippet(format!("{preview}...").into());
                }
                HostKeyCheck::Verified {
                    entry,
                    fingerprint,
                } => {
                    app.set_hk_is_mismatch(false);
                    app.set_hk_host_entry(entry.as_str().into());
                    app.set_hk_algo("verified".into());
                    app.set_hk_fingerprint(fingerprint.as_str().into());
                    app.set_hk_old_snippet("".into());
                }
            }
        }
        PendingTrustKind::Rdp { prompt, .. } => {
            app.set_hk_kind("rdp".into());
            app.set_hk_host_entry(prompt.endpoint_key.as_str().into());
            app.set_hk_algo(prompt.reason.as_str().into());
            app.set_hk_fingerprint(prompt.fingerprint.as_str().into());
            if let Some(prev) = &prompt.prev_fingerprint {
                app.set_hk_is_mismatch(true);
                app.set_hk_old_snippet(prev.as_str().into());
            } else {
                app.set_hk_is_mismatch(false);
                app.set_hk_old_snippet("".into());
            }
        }
        PendingTrustKind::Vnc { prompt, .. } => {
            app.set_hk_kind("vnc".into());
            app.set_hk_host_entry(prompt.endpoint_key.as_str().into());
            app.set_hk_algo(prompt.protocol_label.as_str().into());
            let fp_display = format_vnc_identity_fingerprint(
                &prompt.fingerprint,
                prompt.signature.as_deref(),
            );
            app.set_hk_fingerprint(fp_display.as_str().into());
            if let Some(prev) = &prompt.prev_fingerprint {
                app.set_hk_is_mismatch(true);
                app.set_hk_old_snippet(prev.as_str().into());
            } else {
                app.set_hk_is_mismatch(false);
                app.set_hk_old_snippet("".into());
            }
        }
    }
    s.active_hostkey = Some(next);
    app.set_show_hostkey_modal(true);
}

fn advance_mfa_queue(app: &AppWindow, s: &mut AppState) {
    if s.active_mfa.is_some() {
        return;
    }
    let Some(next) = s.mfa_queue.pop_front() else {
        return;
    };
    let rows: Vec<MfaPromptRow> = next
        .prompts
        .iter()
        .map(|p| MfaPromptRow {
            prompt: p.prompt.as_str().into(),
            echo: p.echo,
            value: "".into(),
        })
        .collect();
    app.set_mfa_title(next.title.as_str().into());
    app.set_mfa_instructions(next.instructions.as_str().into());
    app.set_mfa_prompts(ModelRc::new(VecModel::from(rows)));
    app.set_mfa_answer_0(next.default_answer_0.as_str().into());
    app.set_mfa_answer_1("".into());
    s.active_mfa = Some(next);
    app.set_show_mfa_modal(true);
}

fn push_toast(app: &AppWindow, s: &mut AppState, kind: &str, msg: impl Into<String>) {
    let id = s.next_toast_id;
    s.next_toast_id = s.next_toast_id.saturating_add(1);
    s.toasts.push(ActiveToast {
        id,
        kind: kind.to_string(),
        message: msg.into(),
        expires_at: Instant::now() + Duration::from_millis(3200),
    });
    if s.toasts.len() > 8 {
        let excess = s.toasts.len() - 8;
        s.toasts.drain(0..excess);
    }
    sync_toast_model(app, s);
}

fn sync_toast_model(app: &AppWindow, s: &AppState) {
    let max_visible = 3usize;
    let total = s.toasts.len();
    let skip = total.saturating_sub(max_visible);
    let visible: Vec<ToastRow> = s
        .toasts
        .iter()
        .skip(skip)
        .map(|t| ToastRow {
            id: t.id,
            kind: t.kind.as_str().into(),
            message: t.message.as_str().into(),
        })
        .collect();
    app.set_toasts(ModelRc::new(VecModel::from(visible)));
    app.set_toast_overflow(skip as i32);
}

fn refresh_palette_rows(app: &AppWindow, s: &AppState, query: &str) {
    let q = query.trim().to_ascii_lowercase();
    let is_macos = cfg!(target_os = "macos");
    let mut rows: Vec<PaletteRow> = Vec::new();
    let actions = [
        ("action:local_terminal", "New Local Terminal", "PowerShell, CMD, Git Bash, WSL, Zsh, Bash", "action"),
        ("action:new_session", "New session", if is_macos { "Cmd+T" } else { "Ctrl+Shift+T" }, "action"),
        ("action:quick_connect", "Quick connect", if is_macos { "Cmd+Shift+Q" } else { "Ctrl+Shift+Q" }, "action"),
        ("action:settings", "Settings / Preferences", if is_macos { "Cmd+," } else { "Ctrl+," }, "action"),
        ("action:toggle_theme", "Toggle Light / Dark theme", "UI theme", "action"),
        ("action:toggle_motion", "Toggle Reduced motion", "Accessibility", "action"),
        ("action:renderer_balanced", "Renderer: Balanced (Skia)", "Sharp fonts, low RAM (~60-120 MB) · Restart to apply", "action"),
        ("action:renderer_gpu", "Renderer: GPU (Skia)", "Hardware accelerated (OpenGL / Metal) · Restart to apply", "action"),
        ("action:renderer_software", "Renderer: Low RAM (Software)", "Minimal RAM / RDP fallback · Restart to apply", "action"),
        ("action:toolbar_inline", "Toolbar: Inline (Collapsible)", "Single top bar with collapse toggle", "action"),
        ("action:toolbar_hud_top", "Toolbar: Titlebar HUD (Top)", "Full-width tab bar + centered HUD pill in top titlebar", "action"),
        ("action:toolbar_hud_bottom", "Toolbar: Floating HUD (Bottom)", "Full-width tab bar + bottom-center floating pill", "action"),
        ("action:toolbar_two_row", "Toolbar: Two-Row Bar", "Full-width tab bar + collapsible sub-toolbar", "action"),
        ("action:toolbar_density_full", "Toolbar Style: Full (Icon + Text)", "Show icon and label on every toolbar button", "action"),
        ("action:toolbar_density_adaptive", "Toolbar Style: Adaptive (Active Expands)", "Compact Connected dot + active button expands to text", "action"),
        ("action:toolbar_density_icon_only", "Toolbar Style: Icon-Only", "Show icons only with tooltips and active counts", "action"),
        ("action:toolbar_toggle_collapse", "Toggle Session Toolbar Collapse", "Show or hide session toolbar controls", "action"),
        ("action:open_vault", "Credentials / Vault", "Manage secrets", "action"),
        ("action:toggle_sidebar", "Toggle sidebar", "Workspace", "action"),
        ("action:toggle_broadcast", "Toggle Broadcast Command", if is_macos { "Cmd+Shift+B" } else { "Ctrl+Shift+B" }, "action"),
        ("action:toggle_split", "Toggle Multi-Pane Split View", "Split or merge terminal tabs (2-6 panes)", "action"),
        ("action:split_zoom", "Split View: Zoom / Restore active pane", "Toggle fullscreen on focused split pane", "action"),
        ("action:broadcast_split_only", "Broadcast: Target split panes only", "Restrict Broadcast to visible split panes", "action"),
        ("action:open_logs", "Open session logs folder", "Session logs", "action"),
        ("action:record_network", "Record Clean / Network log", "No timestamps, clean Cisco/network config output", "action"),
        ("action:record_audit", "Record Audit log (with timestamps)", "Timestamped terminal transcript", "action"),
        ("action:record_stop", "Stop active session log", "Stop recording on active tab", "action"),
        ("action:import", "Import .netshell", "Migration", "action"),
        ("action:about", "About Remox", "Info", "action"),
    ];
    for sess in &s.store.sessions {
        let target = if sess.conn_type == "serial" {
            sess.serial_port.clone()
        } else if sess.username.is_empty() {
            format!("{}:{}", sess.host, sess.port)
        } else {
            format!("{}@{}:{}", sess.username, sess.host, sess.port)
        };
        let hay = format!("{} {} {}", sess.name, target, sess.conn_type).to_ascii_lowercase();
        if q.is_empty() || hay.contains(&q) {
            rows.push(PaletteRow {
                id: format!("session:{}", sess.id).into(),
                title: sess.name.as_str().into(),
                subtitle: format!("{} · {}", sess.conn_type.to_uppercase(), target).into(),
                kind: "session".into(),
            });
        }
        if rows.len() >= 18 {
            break;
        }
    }
    for sh in &s.local_shells {
        let hay = format!("{} {} local terminal shell", sh.label, sh.description).to_ascii_lowercase();
        if !q.is_empty() && hay.contains(&q) {
            rows.push(PaletteRow {
                id: format!("local:{}", sh.id).into(),
                title: format!("Local: {}", sh.label).into(),
                subtitle: sh.description.as_str().into(),
                kind: "action".into(),
            });
        }
    }
    for (id, title, sub, kind) in actions {
        let hay = format!("{title} {sub}").to_ascii_lowercase();
        if q.is_empty() || hay.contains(&q) {
            rows.push(PaletteRow {
                id: id.into(),
                title: title.into(),
                subtitle: sub.into(),
                kind: kind.into(),
            });
        }
    }
    let count = rows.len() as i32;
    app.set_palette_rows(ModelRc::new(VecModel::from(rows)));
    if count == 0 {
        app.set_palette_selected_idx(0);
    } else if app.get_palette_selected_idx() >= count {
        app.set_palette_selected_idx(count - 1);
    }
}

fn is_primary_mod(ctrl: bool, super_key: bool, is_macos: bool) -> bool {
    if is_macos {
        super_key && !ctrl
    } else {
        ctrl && !super_key
    }
}

fn collect_drop_upload_entries(paths: Vec<PathBuf>) -> Vec<(String, String, bool)> {
    let mut entries = Vec::new();
    for p in paths {
        let Ok(meta) = std::fs::metadata(&p) else {
            continue;
        };
        let is_dir = meta.is_dir();
        let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            continue;
        };
        entries.push((p.to_string_lossy().into_owned(), name, is_dir));
    }
    entries
}

fn reveal_local_in_file_manager(path: &str, is_dir: bool) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(THIS_PC_ROOT) {
        return Err("Open a local folder first before revealing in file manager.".to_string());
    }
    #[cfg(windows)]
    {
        if is_dir {
            std::process::Command::new("explorer")
                .arg(trimmed)
                .spawn()
                .map_err(|e| format!("Failed to open Explorer: {e}"))?;
        } else {
            use std::os::windows::process::CommandExt;
            let escaped = trimmed.replace('"', "");
            std::process::Command::new("explorer")
                .raw_arg(format!("/select,\"{escaped}\""))
                .spawn()
                .map_err(|e| format!("Failed to reveal in Explorer: {e}"))?;
        }
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("open");
        if !is_dir {
            cmd.arg("-R");
        }
        cmd.arg(trimmed)
            .spawn()
            .map_err(|e| format!("Failed to reveal in Finder: {e}"))?;
        return Ok(());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let target = if is_dir {
            trimmed.to_string()
        } else {
            Path::new(trimmed)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| trimmed.to_string())
        };
        std::process::Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|e| format!("Failed to open file manager: {e}"))?;
        return Ok(());
    }
}

fn sftp_copy_selected_paths(app: &AppWindow, s: &mut AppState, tab_idx: usize) {
    let text = {
        let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(tab_idx) else {
            return;
        };
        if ssh.sftp.active_pane == 0 {
            let rows = sort_and_filter_local_ex(
                &ssh.sftp.local_entries,
                &ssh.sftp.local_search,
                &ssh.sftp.local_sort,
                ssh.sftp.show_hidden,
            );
            let sel: Vec<String> = rows
                .into_iter()
                .filter(|e| ssh.sftp.local_selected.contains(&e.path))
                .map(|e| e.path)
                .collect();
            if sel.is_empty() {
                ssh.sftp.local_path.clone()
            } else {
                sel.join("\n")
            }
        } else {
            let rows = sort_and_filter_remote_ex(
                &ssh.sftp.remote_entries,
                &ssh.sftp.remote_search,
                &ssh.sftp.remote_sort,
                ssh.sftp.show_hidden,
            );
            let sel: Vec<String> = rows
                .into_iter()
                .filter(|e| ssh.sftp.remote_selected.contains(&e.path))
                .map(|e| e.path)
                .collect();
            if sel.is_empty() {
                ssh.sftp.remote_path.clone()
            } else {
                sel.join("\n")
            }
        }
    };
    if text.trim().is_empty() {
        return;
    }
    match s.clipboard.set_text(&text) {
        Ok(()) => {
            let lines = text.lines().count();
            let msg = if lines == 1 {
                format!("Copied path '{text}' to clipboard.")
            } else {
                format!("Copied {lines} paths to clipboard.")
            };
            app.set_status_text(msg.as_str().into());
            push_toast(app, s, "ok", msg);
        }
        Err(e) => push_toast(app, s, "err", e.to_string()),
    }
}

fn sftp_toggle_hidden_files(app: &AppWindow, s: &mut AppState, tab_idx: usize) {
    let shown = {
        let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(tab_idx) else {
            return;
        };
        ssh.sftp.show_hidden = !ssh.sftp.show_hidden;
        ssh.sftp.show_hidden
    };
    let msg = if shown {
        "Hidden dotfiles are now visible."
    } else {
        "Hidden dotfiles are now hidden."
    };
    push_toast(app, s, "info", msg);
    if s.active_tab_idx == Some(tab_idx) {
        sync_sftp_ui(app, s);
    }
}

fn sftp_step_selection(
    app: &AppWindow,
    s: &mut AppState,
    tab_idx: usize,
    delta: isize,
    extend: bool,
) {
    if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(tab_idx) {
        if ssh.sftp.active_pane == 0 {
            let rows = sort_and_filter_local_ex(
                &ssh.sftp.local_entries,
                &ssh.sftp.local_search,
                &ssh.sftp.local_sort,
                ssh.sftp.show_hidden,
            );
            if rows.is_empty() {
                return;
            }
            let cur = ssh.sftp.local_last_clicked.unwrap_or(0).min(rows.len() - 1);
            let next = if ssh.sftp.local_selected.is_empty() {
                if delta >= 0 { 0 } else { rows.len() - 1 }
            } else {
                cur.saturating_add_signed(delta).min(rows.len() - 1)
            };
            if !extend {
                ssh.sftp.local_selected.clear();
            }
            ssh.sftp.local_selected.insert(rows[next].path.clone());
            ssh.sftp.local_last_clicked = Some(next);
        } else {
            let rows = sort_and_filter_remote_ex(
                &ssh.sftp.remote_entries,
                &ssh.sftp.remote_search,
                &ssh.sftp.remote_sort,
                ssh.sftp.show_hidden,
            );
            if rows.is_empty() {
                return;
            }
            let cur = ssh.sftp.remote_last_clicked.unwrap_or(0).min(rows.len() - 1);
            let next = if ssh.sftp.remote_selected.is_empty() {
                if delta >= 0 { 0 } else { rows.len() - 1 }
            } else {
                cur.saturating_add_signed(delta).min(rows.len() - 1)
            };
            if !extend {
                ssh.sftp.remote_selected.clear();
            }
            ssh.sftp.remote_selected.insert(rows[next].path.clone());
            ssh.sftp.remote_last_clicked = Some(next);
        }
    }
    if s.active_tab_idx == Some(tab_idx) {
        sync_sftp_ui(app, s);
    }
}

fn open_session_logs_for_app(
    app: &AppWindow,
    s: &mut AppState,
    prefer_active_file: bool,
) {
    if prefer_active_file {
        if let Some(TabRuntime {
            backend: TabBackend::Ssh(ssh),
            ..
        }) = s.active_tab_idx.and_then(|i| s.tabs.get(i))
        {
            if let Some(p) = &ssh.log_path {
                if p.exists() {
                    match reveal_local_in_file_manager(&p.to_string_lossy(), false) {
                        Ok(()) => {
                            app.set_status_text(format!("Opened log file {}", p.display()).into());
                            return;
                        }
                        Err(e) => {
                            push_toast(app, s, "err", e);
                            return;
                        }
                    }
                }
            }
        }
    }
    let dir = s.store.default_log_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        push_toast(app, s, "err", format!("Failed to prepare logs folder: {e}"));
        return;
    }
    match reveal_local_in_file_manager(&dir.to_string_lossy(), true) {
        Ok(()) => {
            let msg = format!("Opened logs folder {}", dir.display());
            app.set_status_text(msg.as_str().into());
            push_toast(app, s, "ok", msg);
        }
        Err(e) => push_toast(app, s, "err", e),
    }
}

fn is_term_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(ch, '_' | '-' | '.' | '/' | ':' | '@' | '~' | '+')
}

fn viewport_to_grid_line(row: usize, display_offset: usize) -> i32 {
    (row as i32) - (display_offset as i32)
}

fn drag_autoscroll_delta(ny: f32) -> i32 {
    if ny < -0.20 {
        4
    } else if ny < -0.08 {
        2
    } else if ny < 0.0 {
        1
    } else if ny > 1.20 {
        -4
    } else if ny > 1.08 {
        -2
    } else if ny > 1.0 {
        -1
    } else {
        0
    }
}

fn pointer_to_grid_point(
    renderer: &mut TerminalRenderer,
    nx: f32,
    ny: f32,
    pw: u32,
    ph: u32,
    scale: f32,
    snap: &TerminalSnapshot,
) -> (usize, i32) {
    if snap.cols == 0 || snap.rows == 0 {
        return (0, 0);
    }
    if ny > 1.0 && snap.display_offset == 0 {
        return (snap.cols.saturating_sub(1), (snap.rows.saturating_sub(1)) as i32);
    }
    if ny < 0.0 && snap.display_offset >= snap.history_size {
        return (0, -(snap.history_size as i32));
    }
    let cell = renderer.pixel_to_cell(
        nx * (pw as f32) / scale,
        ny * (ph as f32) / scale,
        scale,
        snap,
    );
    (cell.0, viewport_to_grid_line(cell.1, snap.display_offset))
}

fn terminal_word_bounds(
    snap: &remox_ssh::TerminalSnapshot,
    col: usize,
    row: usize,
) -> Option<((usize, usize), (usize, usize))> {
    if snap.cols == 0 || snap.rows == 0 || row >= snap.rows {
        return None;
    }
    let c = col.min(snap.cols - 1);
    let base = row * snap.cols;
    let ch = snap.cells[base + c].ch;
    let is_word = is_term_word_char(ch);
    let is_ws = ch.is_whitespace();
    let same_class = |other: char| -> bool {
        if is_word {
            is_term_word_char(other)
        } else if is_ws {
            other.is_whitespace()
        } else {
            !is_term_word_char(other) && !other.is_whitespace()
        }
    };
    let mut start = c;
    while start > 0 && same_class(snap.cells[base + start - 1].ch) {
        start -= 1;
    }
    let mut end = c;
    while end + 1 < snap.cols && same_class(snap.cells[base + end + 1].ch) {
        end += 1;
    }
    Some(((start, row), (end, row)))
}

fn terminal_line_bounds(
    snap: &remox_ssh::TerminalSnapshot,
    row: usize,
) -> Option<((usize, usize), (usize, usize))> {
    if snap.cols == 0 || snap.rows == 0 || row >= snap.rows {
        return None;
    }
    let base = row * snap.cols;
    let last_non_ws = (0..snap.cols)
        .rev()
        .find(|&c| !snap.cells[base + c].ch.is_whitespace())
        .unwrap_or(0);
    Some(((0, row), (last_non_ws, row)))
}

fn terminal_select_all_bounds(
    cols: usize,
    rows: usize,
) -> Option<((usize, usize), (usize, usize))> {
    if cols == 0 || rows == 0 {
        None
    } else {
        Some(((0, 0), (cols - 1, rows - 1)))
    }
}

fn build_terminal_ctx_items(has_selection: bool, is_macos: bool, recording: bool) -> Vec<CtxMenuItem> {
    let prefix = if is_macos { "Cmd+" } else { "Ctrl+Shift+" };
    let mut items = vec![
        ctx_item_kbd(
            "term:copy",
            "Copy",
            "duplicate",
            &format!("{prefix}C"),
            false,
            !has_selection,
        ),
        ctx_item_kbd("term:paste", "Paste", "file", &format!("{prefix}V"), false, false),
        ctx_item("term:select_all", "Select all", "list", false, false),
        ctx_item_kbd("term:find", "Find...", "search", &format!("{prefix}F"), false, false),
        ctx_sep(),
        ctx_item("term:clear", "Clear screen", "trash", false, false),
        ctx_sep(),
    ];
    if recording {
        items.push(ctx_item("term:record_stop", "Stop session log", "trash", true, false));
    } else {
        items.push(ctx_item(
            "term:record_network",
            "Record Clean / Network log",
            "file",
            false,
            false,
        ));
        items.push(ctx_item(
            "term:record_audit",
            "Record Audit log (timestamps)",
            "file",
            false,
            false,
        ));
    }
    items
}

fn ctx_item_kbd(
    id: &str,
    label: &str,
    icon_kind: &str,
    shortcut: &str,
    danger: bool,
    disabled: bool,
) -> CtxMenuItem {
    CtxMenuItem {
        id: id.into(),
        label: label.into(),
        icon_kind: icon_kind.into(),
        shortcut: shortcut.into(),
        is_sep: false,
        is_header: false,
        danger,
        disabled,
    }
}

fn ctx_item(id: &str, label: &str, icon_kind: &str, danger: bool, disabled: bool) -> CtxMenuItem {
    ctx_item_kbd(id, label, icon_kind, "", danger, disabled)
}

fn ctx_sep() -> CtxMenuItem {
    CtxMenuItem {
        id: "".into(),
        label: "".into(),
        icon_kind: "".into(),
        shortcut: "".into(),
        is_sep: true,
        is_header: false,
        danger: false,
        disabled: true,
    }
}

fn ctx_hdr(label: &str) -> CtxMenuItem {
    CtxMenuItem {
        id: "".into(),
        label: label.into(),
        icon_kind: "".into(),
        shortcut: "".into(),
        is_sep: false,
        is_header: true,
        danger: false,
        disabled: true,
    }
}

fn open_folder_modal(
    app: &AppWindow,
    s: &mut AppState,
    mode: &str,
    target: &str,
    assign_to_editor: bool,
) {
    s.folder_modal_assign_to_editor = assign_to_editor;
    app.set_folder_modal_mode(mode.into());
    app.set_folder_modal_target(target.into());
    app.set_folder_modal_error("".into());
    match mode {
        "rename" => {
            app.set_folder_modal_input(target.into());
            app.set_folder_modal_summary("".into());
        }
        "delete" => {
            let count = s.store.count_sessions_in_folder(target);
            app.set_folder_modal_input("".into());
            let summary = if count > 0 {
                format!(
                    "Delete folder \"{target}\"? {count} session(s) inside will be moved to Root (sessions are not deleted)."
                )
            } else {
                format!("Delete empty folder \"{target}\"?")
            };
            app.set_folder_modal_summary(summary.into());
        }
        _ => {
            app.set_folder_modal_input("".into());
            app.set_folder_modal_summary("".into());
        }
    }
    app.set_show_folder_modal(true);
}

fn count_busy_transfers(tabs: &[TabRuntime]) -> usize {
    tabs.iter()
        .map(|t| match &t.backend {
            TabBackend::Ssh(s) => s
                .sftp
                .transfers
                .iter()
                .filter(|tr| tr.status == "queued" || tr.status == "running")
                .count(),
            TabBackend::Rdp(_) | TabBackend::Vnc(_) => 0,
        })
        .sum()
}

struct QuitConfirmSummary {
    lead_text: String,
    rows: Vec<QuitSessionRow>,
    busy_text: String,
    show_restore_note: bool,
}

fn format_tab_endpoint_summary(session: &Session) -> String {
    if session.conn_type.eq_ignore_ascii_case("serial") {
        let port = session.serial_port.trim();
        return if port.is_empty() {
            "Serial".to_string()
        } else {
            port.to_string()
        };
    }
    let host = session.host.trim();
    if host.is_empty() {
        String::new()
    } else if session.port > 0 {
        format!("{host}:{}", session.port)
    } else {
        host.to_string()
    }
}

fn build_quit_confirm_summary(
    tabs: &[TabRuntime],
    saved_sessions: &[Session],
) -> Option<QuitConfirmSummary> {
    let busy = count_busy_transfers(tabs);
    let n = tabs.len();
    if n == 0 && busy == 0 {
        return None;
    }

    let lead_text = if n == 1 {
        "This will disconnect 1 open session.".to_string()
    } else if n > 1 {
        format!("This will disconnect {n} open sessions.")
    } else {
        "Closing will stop the file operations below.".to_string()
    };

    const MAX_QUIT_ROWS: usize = 5;
    let shown_count = if n > MAX_QUIT_ROWS { MAX_QUIT_ROWS - 1 } else { n };
    let mut rows: Vec<QuitSessionRow> = tabs
        .iter()
        .take(shown_count)
        .map(|t| {
            let name = if t.session.name.trim().is_empty() {
                "Session".to_string()
            } else {
                t.session.name.clone()
            };
            QuitSessionRow {
                name: name.into(),
                host: format_tab_endpoint_summary(&t.session).into(),
                status_kind: t.status_kind,
                is_more: false,
            }
        })
        .collect();

    if n > MAX_QUIT_ROWS {
        let remaining = n - (MAX_QUIT_ROWS - 1);
        rows.push(QuitSessionRow {
            name: format!("and {remaining} more").into(),
            host: "".into(),
            status_kind: 0,
            is_more: true,
        });
    }

    let busy_text = if busy == 1 {
        "1 file operation is still running. Partial files may remain.".to_string()
    } else if busy > 1 {
        format!("{busy} file operations are still running. Partial files may remain.")
    } else {
        String::new()
    };

    let show_restore_note = tabs.iter().any(|t| {
        !t.session.id.trim().is_empty() && saved_sessions.iter().any(|s| s.id == t.session.id)
    });

    Some(QuitConfirmSummary {
        lead_text,
        rows,
        busy_text,
        show_restore_note,
    })
}

fn request_app_close(app: &AppWindow, s: &mut AppState) -> slint::CloseRequestResponse {
    if s.quit_confirmed {
        return slint::CloseRequestResponse::HideWindow;
    }
    if let Some(summary) = build_quit_confirm_summary(&s.tabs, &s.store.sessions) {
        s.ctx_target = CtxTarget::None;
        app.set_ctx_open(false);
        app.set_quit_lead_text(summary.lead_text.into());
        app.set_quit_rows(ModelRc::new(VecModel::from(summary.rows)));
        app.set_quit_busy_text(summary.busy_text.into());
        app.set_quit_show_restore_note(summary.show_restore_note);
        app.set_show_quit_modal(true);
        slint::CloseRequestResponse::KeepWindowShown
    } else {
        s.quit_confirmed = true;
        slint::CloseRequestResponse::HideWindow
    }
}

fn quit_cancel_internal(app: &AppWindow) {
    app.set_show_quit_modal(false);
}

fn open_new_session_editor_internal(app: &AppWindow, s: &mut AppState) {
    s.editing_session_id.clear();
    s.se_tunnels.clear();
    refresh_folder_options(app, s);
    refresh_se_jump_host_options(app, s, "");
    refresh_se_tunnels_model(app, &s.se_tunnels);
    app.set_se_is_new(true);
    app.set_se_id("".into());
    app.set_se_active_tab(0);
    app.set_se_name("".into());
    app.set_se_color("#2f81f7".into());
    app.set_se_proto("ssh".into());
    app.set_se_folder("".into());
    app.set_se_folder_picker_open(false);
    app.set_se_host("".into());
    app.set_se_port("22".into());
    app.set_se_user("".into());
    app.set_se_auth_type("password".into());
    app.set_se_cred_id("".into());
    app.set_se_active_cred_label("".into());
    app.set_se_key_file("".into());
    app.set_se_password("".into());
    app.set_se_no_auto_log(false);
    app.set_se_log_format("".into());
    app.set_se_keep_alive(true);
    app.set_se_keep_alive_sec("30".into());
    app.set_se_terminal_type("xterm-256color".into());
    app.set_se_compression(false);
    app.set_se_agent_forward(false);
    app.set_se_legacy_algos(false);
    app.set_se_ssh_options("".into());
    app.set_se_post_login_cmd("".into());
    app.set_se_post_login_delay("800".into());
    app.set_se_elevate_method("sudo".into());
    app.set_se_auto_sudo(false);
    app.set_se_sudo_cmd("sudo -i".into());
    app.set_se_sudo_use_saved_pw(true);
    app.set_se_sftp_sudo(false);
    app.set_se_auto_reconnect(false);
    app.set_se_reconnect_delay("5".into());
    app.set_se_reconnect_max("5".into());
    app.set_se_rdp_resolution("auto".into());
    app.set_se_rdp_scale("auto".into());
    app.set_se_rdp_keyboard("local".into());
    app.set_se_rdp_clipboard(true);
    app.set_se_rdp_drives(false);
    app.set_se_vnc_scaling("fit".into());
    app.set_se_vnc_view_only(false);
    app.set_se_vnc_clipboard(true);
    app.set_se_serial_port("COM3".into());
    app.set_se_baud("9600".into());
    app.set_se_data_bits("8".into());
    app.set_se_parity("N".into());
    app.set_se_stop_bits("1".into());
    app.set_se_flow_control("none".into());
    app.set_se_serial_ports(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
    app.set_se_jump_session_id("".into());
    app.set_se_jump_host("".into());
    app.set_se_new_tun_kind("local".into());
    app.set_se_new_tun_name("".into());
    app.set_se_new_tun_bind_host("127.0.0.1".into());
    app.set_se_new_tun_bind_port("".into());
    app.set_se_new_tun_target_host("127.0.0.1".into());
    app.set_se_new_tun_target_port("".into());
    app.set_se_new_tun_auto_start(true);
    app.set_se_tun_error_msg("".into());
    app.set_se_notes("".into());
    app.set_se_error_msg("".into());
    app.set_show_session_editor(true);
}

fn decide_hostkey_internal(app: &AppWindow, s: &mut AppState, choice: i32) {
    if let Some(pending) = s.active_hostkey.take() {
        match pending.kind {
            PendingTrustKind::Ssh { check, responder } => {
                let decision = match choice {
                    1 => HostKeyDecision::AcceptOnce,
                    2 => HostKeyDecision::AcceptAndPin,
                    _ => HostKeyDecision::Reject,
                };
                if decision == HostKeyDecision::AcceptAndPin {
                    let updated_sec = match &check {
                        HostKeyCheck::FirstSeen {
                            entry,
                            key_name,
                            fingerprint,
                            ..
                        } => Some(format!("Pinned {key_name} ({entry}): {fingerprint}")),
                        HostKeyCheck::Mismatch {
                            entry,
                            fingerprint,
                            ..
                        } => Some(format!("Pinned ({entry}): {fingerprint}")),
                        HostKeyCheck::Verified {
                            entry,
                            fingerprint,
                        } => Some(format!("Pinned ({entry}): {fingerprint}")),
                    };
                    if let Some(info) = updated_sec {
                        if let Some(t_idx) = s.tabs.iter().position(|t| t.tab_id == pending.tab_id) {
                            s.tabs[t_idx].security_info = info.clone();
                            if s.active_tab_idx == Some(t_idx) {
                                app.set_active_tab_security_info(info.into());
                            }
                        }
                    }
                }
                if let Some(tx) = responder.lock().ok().and_then(|mut g| g.take()) {
                    let _ = tx.send(decision);
                }
            }
            PendingTrustKind::Rdp { prompt, responder } => {
                let decision = match choice {
                    1 => RdpCertDecision::AcceptOnce,
                    2 => RdpCertDecision::AcceptAndPin,
                    _ => RdpCertDecision::Reject,
                };
                if decision == RdpCertDecision::AcceptAndPin {
                    let info = format!(
                        "Pinned RDP TLS ({}): {}",
                        prompt.endpoint_key, prompt.fingerprint
                    );
                    if let Some(t_idx) = s.tabs.iter().position(|t| t.tab_id == pending.tab_id) {
                        s.tabs[t_idx].security_info = info.clone();
                        if s.active_tab_idx == Some(t_idx) {
                            app.set_active_tab_security_info(info.into());
                        }
                    }
                }
                if let Some(tx) = responder.lock().ok().and_then(|mut g| g.take()) {
                    let _ = tx.send(decision);
                }
            }
            PendingTrustKind::Vnc { prompt, responder } => {
                let decision = match choice {
                    1 => VncTrustDecision::AcceptOnce,
                    2 => VncTrustDecision::AcceptAndPin,
                    _ => VncTrustDecision::Reject,
                };
                if decision == VncTrustDecision::AcceptAndPin {
                    if let Err(e) = s.store.pin_vnc_host(&prompt.endpoint_key, &prompt.fingerprint) {
                        push_toast(app, s, "err", e);
                    }
                    let info = format!(
                        "Pinned VNC {} ({}): {}",
                        prompt.protocol_label, prompt.endpoint_key, prompt.fingerprint
                    );
                    if let Some(t_idx) = s.tabs.iter().position(|t| t.tab_id == pending.tab_id) {
                        s.tabs[t_idx].security_info = info.clone();
                        if s.active_tab_idx == Some(t_idx) {
                            app.set_active_tab_security_info(info.into());
                        }
                    }
                }
                if let Some(tx) = responder.lock().ok().and_then(|mut g| g.take()) {
                    let _ = tx.send(decision);
                }
            }
        }
    }
    app.set_show_hostkey_modal(false);
    advance_hostkey_queue(app, s);
}

fn cancel_mfa_internal(app: &AppWindow, s: &mut AppState) {
    if let Some(pending) = s.active_mfa.take() {
        match pending.responder {
            PendingMfaResponder::Ssh(r) => {
                if let Some(tx) = r.lock().ok().and_then(|mut g| g.take()) {
                    let _ = tx.send(None);
                }
            }
            PendingMfaResponder::Vnc(r) => {
                if let Some(tx) = r.lock().ok().and_then(|mut g| g.take()) {
                    let _ = tx.send(None);
                }
            }
        }
    }
    app.set_mfa_answer_0("".into());
    app.set_mfa_answer_1("".into());
    app.set_show_mfa_modal(false);
    advance_mfa_queue(app, s);
}

fn cancel_paste_internal(app: &AppWindow, s: &mut AppState) {
    s.pending_paste = None;
    app.set_paste_preview("".into());
    app.set_show_paste_modal(false);
    app.set_status_text("Paste cancelled.".into());
}

fn clear_all_modal_secrets(app: &AppWindow) {
    app.set_qc_password("".into());
    app.set_se_password("".into());
    app.set_vault_master_input("".into());
    app.set_vault_confirm_input("".into());
    app.set_vault_chg_current_input("".into());
    app.set_vault_chg_new_input("".into());
    app.set_vault_chg_confirm_input("".into());
    app.set_new_cred_pass("".into());
    app.set_new_cred_key_pass("".into());
    app.set_import_master_password("".into());
    app.set_sftp_access_su_pw("".into());
    app.set_mfa_answer_0("".into());
    app.set_mfa_answer_1("".into());
}

fn any_modal_open(app: &AppWindow) -> bool {
    app.get_ctx_open()
        || app.get_broadcast_targets_open()
        || app.get_show_quit_modal()
        || app.get_show_sftp_editor_modal()
        || app.get_show_sftp_access_modal()
        || app.get_show_sftp_prompt_modal()
        || app.get_show_folder_modal()
        || app.get_show_quick_connect()
        || app.get_show_local_terminal_modal()
        || app.get_show_session_editor()
        || app.get_show_vault_modal()
        || app.get_show_cred_modal()
        || app.get_show_hostkey_modal()
        || app.get_show_mfa_modal()
        || app.get_show_paste_modal()
        || app.get_show_import_modal()
        || app.get_show_about_modal()
        || app.get_show_settings_modal()
        || app.get_show_command_palette()
}

fn dismiss_top_modal(app: &AppWindow, s: &mut AppState) {
    if app.get_show_quit_modal() {
        quit_cancel_internal(app);
    } else if app.get_broadcast_targets_open() {
        app.set_broadcast_targets_open(false);
    } else if app.get_ctx_open() {
        s.ctx_target = CtxTarget::None;
        app.set_ctx_open(false);
    } else if app.get_show_sftp_editor_modal() {
        sftp_editor_request_close(app, s);
    } else if app.get_show_sftp_prompt_modal() {
        s.sftp_prompt = SftpPromptKind::None;
        app.set_show_sftp_prompt_modal(false);
    } else if app.get_show_sftp_access_modal() {
        app.set_sftp_access_su_pw("".into());
        app.set_show_sftp_access_modal(false);
    } else if app.get_show_folder_modal() {
        s.folder_modal_assign_to_editor = false;
        app.set_show_folder_modal(false);
    } else if app.get_show_command_palette() {
        app.set_show_command_palette(false);
    } else if app.get_show_hostkey_modal() {
        decide_hostkey_internal(app, s, 0);
    } else if app.get_show_mfa_modal() {
        cancel_mfa_internal(app, s);
    } else if app.get_show_paste_modal() {
        cancel_paste_internal(app, s);
    } else if app.get_show_cred_modal() {
        clear_vault_change_pw_inputs(app);
        clear_cred_form(app);
        app.set_show_cred_modal(false);
    } else if app.get_show_vault_modal() {
        s.pending_after_unlock = PendingAfterUnlock::None;
        app.set_vault_master_input("".into());
        app.set_vault_confirm_input("".into());
        app.set_show_vault_modal(false);
    } else if app.get_show_session_editor() {
        app.set_se_password("".into());
        app.set_show_session_editor(false);
    } else if app.get_show_quick_connect() {
        app.set_qc_password("".into());
        app.set_show_quick_connect(false);
    } else if app.get_show_local_terminal_modal() {
        app.set_show_local_terminal_modal(false);
    } else if app.get_show_import_modal() {
        app.set_import_master_password("".into());
        app.set_show_import_modal(false);
    } else if app.get_show_settings_modal() {
        app.set_show_settings_modal(false);
    } else if app.get_show_about_modal() {
        app.set_show_about_modal(false);
    }
    app.invoke_focus_active_stage();
}

fn refresh_all_ui_models(app: &AppWindow, s: &AppState) {
    refresh_sidebar_model(app, s);
    refresh_vault_ui(app, s);
    refresh_snippets_model(app, s);
    refresh_tabs_model(app, s);
    sync_active_tab_props(app, s);
}

fn refresh_sidebar_model(app: &AppWindow, s: &AppState) {
    let mut status_by_id: HashMap<&str, i32> = HashMap::new();
    for tab in &s.tabs {
        if !tab.session.id.is_empty() {
            status_by_id
                .entry(tab.session.id.as_str())
                .and_modify(|prev| *prev = (*prev).max(tab.status_kind))
                .or_insert(tab.status_kind);
        }
    }

    let filter = app.get_sidebar_filter();
    let query = app.get_search_query();
    let items = s.store.build_sidebar_items(filter.as_str(), query.as_str());
    let rows: Vec<SidebarSessionRow> = items
        .into_iter()
        .map(|it| SidebarSessionRow {
            id: it.id.as_str().into(),
            title: it.title.as_str().into(),
            subtitle: it.subtitle.as_str().into(),
            conn_type: it.conn_type.as_str().into(),
            folder: it.folder.as_str().into(),
            is_favorite: it.is_favorite,
            is_header: it.is_header,
            collapsed: it.collapsed,
            status_kind: status_by_id.get(it.id.as_str()).copied().unwrap_or(0),
        })
        .collect();
    app.set_sidebar_rows(ModelRc::new(VecModel::from(rows)));
    refresh_folder_options(app, s);
    refresh_recent_sessions_model(app, s);
}

fn refresh_recent_sessions_model(app: &AppWindow, s: &AppState) {
    let mut rows = Vec::new();
    for rid in &s.store.settings.recent_sessions {
        if rows.len() >= 5 {
            break;
        }
        let Some(sess) = s.store.find_session(rid) else {
            continue;
        };
        let subtitle = if sess.conn_type.eq_ignore_ascii_case("serial") {
            format!("{} @ {}", sess.serial_port, sess.baud)
        } else {
            let user = s.store.resolve_username(sess);
            if user.is_empty() {
                format!("{}:{}", sess.host, sess.port)
            } else {
                format!("{user}@{}:{}", sess.host, sess.port)
            }
        };
        rows.push(RecentSessionRow {
            id: sess.id.as_str().into(),
            name: sess.name.as_str().into(),
            subtitle: subtitle.into(),
            proto: sess.conn_type.to_ascii_uppercase().into(),
        });
    }
    app.set_recent_sessions(ModelRc::new(VecModel::from(rows)));
}

fn refresh_folder_options(app: &AppWindow, s: &AppState) {
    let folders: Vec<SharedString> = s
        .store
        .all_folder_names()
        .into_iter()
        .map(SharedString::from)
        .collect();
    app.set_se_folder_options(ModelRc::new(VecModel::from(folders)));
}

fn refresh_se_jump_host_options(app: &AppWindow, s: &AppState, exclude_id: &str) {
    let mut opts: Vec<JumpHostOption> = s
        .store
        .sessions
        .iter()
        .filter(|item| item.conn_type.eq_ignore_ascii_case("ssh") && item.id != exclude_id)
        .map(|item| {
            let user = s.store.resolve_username(item);
            let port = if item.port > 0 { item.port } else { 22 };
            let subtitle = if user.is_empty() {
                format!("{}:{port}", item.host)
            } else {
                format!("{user}@{}:{port}", item.host)
            };
            JumpHostOption {
                id: item.id.as_str().into(),
                label: if item.name.trim().is_empty() {
                    item.host.as_str().into()
                } else {
                    item.name.as_str().into()
                },
                subtitle: subtitle.into(),
            }
        })
        .collect();
    opts.sort_by(|a, b| a.label.to_lowercase().cmp(&b.label.to_lowercase()));
    app.set_se_jump_host_options(ModelRc::new(VecModel::from(opts)));
}

fn refresh_se_tunnels_model(app: &AppWindow, rules: &[PortForwardRule]) {
    let rows: Vec<TunnelRuleRow> = rules
        .iter()
        .map(|r| LiveTunnelState::from_rule(r.clone()).to_ui_row())
        .collect();
    app.set_se_tunnels(ModelRc::new(VecModel::from(rows)));
}

fn resolve_active_cred_label(store: &AppDataStore, cred_id: &str) -> String {
    let id = cred_id.trim();
    if id.is_empty() {
        return String::new();
    }
    if store.vault.unlocked() {
        if let Some(c) = store.vault.get(id) {
            let sub = if c.username.trim().is_empty() {
                c.auth_type.as_str()
            } else {
                c.username.trim()
            };
            return format!("{} ({})", c.name, sub);
        }
    }
    format!("Vault credential ({id})")
}

fn open_edit_session_editor_internal(
    app: &AppWindow,
    s: &mut AppState,
    sid: &str,
    initial_tab: i32,
) {
    let Some(sess) = s.store.find_session(sid).cloned() else {
        return;
    };
    s.editing_session_id = sess.id.clone();
    s.se_tunnels = sess.port_forwards.clone();
    app.set_se_is_new(false);
    app.set_se_id(sess.id.as_str().into());
    app.set_se_active_tab(initial_tab);
    app.set_se_name(sess.name.as_str().into());
    app.set_se_color(
        if sess.color.is_empty() {
            "#2f81f7"
        } else {
            sess.color.as_str()
        }
        .into(),
    );
    app.set_se_proto(sess.conn_type.as_str().into());
    app.set_se_folder(sess.folder.as_str().into());
    app.set_se_folder_picker_open(false);
    refresh_folder_options(app, s);
    refresh_se_jump_host_options(app, s, &sess.id);
    refresh_se_tunnels_model(app, &s.se_tunnels);
    app.set_se_host(sess.host.as_str().into());
    app.set_se_port(sess.port.to_string().into());
    app.set_se_user(sess.username.as_str().into());
    app.set_se_auth_type(if sess.auth_type == "key" { "key" } else { "password" }.into());
    app.set_se_cred_id(sess.credential_id.as_str().into());
    app.set_se_active_cred_label(resolve_active_cred_label(&s.store, &sess.credential_id).into());
    app.set_se_key_file(sess.key_file.as_str().into());
    app.set_se_password("".into());
    app.set_se_no_auto_log(sess.no_auto_log);
    app.set_se_log_format(match sess.log_format.trim().to_ascii_lowercase().as_str() {
        "network" | "clean" | "network_clean" | "raw" => "network",
        "audit" | "timestamps" => "audit",
        _ => "",
    }.into());
    app.set_se_keep_alive(sess.keep_alive > 0);
    app.set_se_keep_alive_sec(sess.keep_alive.to_string().into());
    app.set_se_terminal_type(
        if sess.terminal_type.is_empty() {
            "xterm-256color"
        } else {
            sess.terminal_type.as_str()
        }
        .into(),
    );
    app.set_se_compression(sess.compression);
    app.set_se_agent_forward(sess.agent_forward);
    app.set_se_legacy_algos(sess.legacy_algos);
    app.set_se_ssh_options(sess.ssh_options.as_str().into());
    app.set_se_post_login_cmd(sess.post_login_cmd.as_str().into());
    app.set_se_post_login_delay(sess.post_login_delay.to_string().into());
    app.set_se_elevate_method(
        match sess.elevate_method.trim() {
            "su" => "su",
            "enable" => "enable",
            _ => "sudo",
        }
        .into(),
    );
    app.set_se_auto_sudo(sess.auto_sudo);
    let default_cmd = match sess.elevate_method.trim() {
        "su" => "su -",
        "enable" => "enable",
        _ => "sudo -i",
    };
    app.set_se_sudo_cmd(
        if sess.sudo_cmd.is_empty() {
            default_cmd
        } else {
            sess.sudo_cmd.as_str()
        }
        .into(),
    );
    app.set_se_sudo_use_saved_pw(sess.sudo_use_saved_pw);
    app.set_se_sftp_sudo(sess.sftp_sudo);
    app.set_se_auto_reconnect(sess.auto_reconnect);
    app.set_se_reconnect_delay(sess.reconnect_delay.to_string().into());
    app.set_se_reconnect_max(sess.reconnect_max.to_string().into());
    app.set_se_rdp_resolution(sess.rdp_resolution.as_str().into());
    app.set_se_rdp_scale(sess.rdp_scale.as_str().into());
    app.set_se_rdp_keyboard(sess.rdp_keyboard.as_str().into());
    app.set_se_rdp_clipboard(sess.rdp_clipboard);
    app.set_se_rdp_drives(sess.rdp_drives);
    app.set_se_vnc_scaling(sess.vnc_scaling.as_str().into());
    app.set_se_vnc_view_only(sess.vnc_view_only);
    app.set_se_vnc_clipboard(sess.vnc_clipboard);
    app.set_se_serial_port(sess.serial_port.as_str().into());
    app.set_se_baud(sess.baud.to_string().into());
    app.set_se_data_bits(sess.data_bits.to_string().into());
    app.set_se_parity(sess.parity.as_str().into());
    app.set_se_stop_bits(format!("{}", sess.stop_bits).into());
    app.set_se_flow_control(sess.flow_control.as_str().into());
    app.set_se_jump_session_id(sess.jump_session_id.as_str().into());
    app.set_se_jump_host(sess.jump_host.as_str().into());
    app.set_se_new_tun_kind("local".into());
    app.set_se_new_tun_name("".into());
    app.set_se_new_tun_bind_host("127.0.0.1".into());
    app.set_se_new_tun_bind_port("".into());
    app.set_se_new_tun_target_host("127.0.0.1".into());
    app.set_se_new_tun_target_port("".into());
    app.set_se_new_tun_auto_start(true);
    app.set_se_tun_error_msg("".into());
    app.set_se_notes(sess.ssh_notes.as_str().into());
    app.set_se_error_msg("".into());
    if sess.conn_type.eq_ignore_ascii_case("serial") {
        refresh_serial_port_options(app);
    } else {
        app.set_se_serial_ports(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
    }
    app.set_show_session_editor(true);
}

fn save_session_editor_internal(app: &AppWindow, s: &mut AppState, connect_after: bool) {
    let proto = app.get_se_proto().trim().to_ascii_lowercase();
    let canonical_proto = match proto.as_str() {
        "rdp" | "telnet" | "serial" | "vnc" => proto.as_str(),
        _ => "ssh",
    };
    let mut sess = if !app.get_se_is_new() && !s.editing_session_id.is_empty() {
        s.store
            .find_session(&s.editing_session_id)
            .cloned()
            .unwrap_or_else(|| AppDataStore::blank_session(canonical_proto))
    } else {
        AppDataStore::blank_session(canonical_proto)
    };

    sess.conn_type = canonical_proto.to_string();
    sess.name = app.get_se_name().trim().to_string();
    let color = app.get_se_color().trim().to_string();
    if !color.is_empty() {
        sess.color = color;
    }
    sess.folder = app.get_se_folder().trim().to_string();
    sess.host = app.get_se_host().trim().to_string();
    let default_port = match canonical_proto {
        "telnet" => 23,
        "rdp" => 3389,
        "vnc" => 5900,
        _ => 22,
    };
    sess.port = app.get_se_port().trim().parse().unwrap_or(default_port);
    sess.username = app.get_se_user().trim().to_string();
    sess.auth_type = if app.get_se_auth_type().trim() == "key" {
        "key".to_string()
    } else {
        "password".to_string()
    };
    sess.credential_id = app.get_se_cred_id().trim().to_string();
    sess.key_file = app.get_se_key_file().trim().to_string();
    sess.no_auto_log = app.get_se_no_auto_log();
    sess.log_format = match app.get_se_log_format().trim().to_ascii_lowercase().as_str() {
        "network" => "network".to_string(),
        "audit" => "audit".to_string(),
        _ => String::new(),
    };
    sess.keep_alive = app
        .get_se_keep_alive_sec()
        .trim()
        .parse::<i64>()
        .unwrap_or(if app.get_se_keep_alive() { 30 } else { 0 });
    sess.terminal_type = {
        let tt = app.get_se_terminal_type().trim().to_string();
        if tt.is_empty() {
            "xterm-256color".to_string()
        } else {
            tt
        }
    };
    sess.compression = app.get_se_compression();
    sess.agent_forward = app.get_se_agent_forward();
    sess.legacy_algos = app.get_se_legacy_algos();
    sess.ssh_options = app.get_se_ssh_options().to_string();
    sess.post_login_cmd = app.get_se_post_login_cmd().trim().to_string();
    sess.post_login_delay = app.get_se_post_login_delay().trim().parse().unwrap_or(800);
    sess.elevate_method = match app.get_se_elevate_method().trim() {
        "su" => "su".to_string(),
        "enable" => "enable".to_string(),
        _ => "sudo".to_string(),
    };
    sess.auto_sudo = app.get_se_auto_sudo();
    sess.sudo_cmd = app.get_se_sudo_cmd().trim().to_string();
    sess.sudo_use_saved_pw = app.get_se_sudo_use_saved_pw();
    sess.sftp_sudo = app.get_se_sftp_sudo();
    sess.auto_reconnect = app.get_se_auto_reconnect();
    sess.reconnect_delay = app.get_se_reconnect_delay().trim().parse().unwrap_or(5);
    sess.reconnect_max = app.get_se_reconnect_max().trim().parse().unwrap_or(5);

    if canonical_proto == "ssh" {
        sess.jump_session_id = app.get_se_jump_session_id().trim().to_string();
        sess.jump_host = app.get_se_jump_host().trim().to_string();
        sess.port_forwards = s.se_tunnels.clone();
    } else {
        sess.jump_session_id.clear();
        sess.jump_host.clear();
        sess.port_forwards.clear();
    }

    sess.rdp_resolution = app.get_se_rdp_resolution().trim().to_string();
    sess.rdp_scale = app.get_se_rdp_scale().trim().to_string();
    sess.rdp_keyboard = app.get_se_rdp_keyboard().trim().to_string();
    sess.rdp_clipboard = app.get_se_rdp_clipboard();
    sess.rdp_drives = app.get_se_rdp_drives();

    sess.vnc_scaling = app.get_se_vnc_scaling().trim().to_string();
    sess.vnc_view_only = app.get_se_vnc_view_only();
    sess.vnc_clipboard = app.get_se_vnc_clipboard();

    sess.serial_port = app.get_se_serial_port().trim().to_string();
    sess.baud = app.get_se_baud().trim().parse().unwrap_or(9600);
    sess.data_bits = app.get_se_data_bits().trim().parse().unwrap_or(8);
    sess.parity = app.get_se_parity().trim().to_string();
    sess.stop_bits = app.get_se_stop_bits().trim().parse().unwrap_or(1.0);
    sess.flow_control = app.get_se_flow_control().trim().to_string();

    sess.ssh_notes = app.get_se_notes().to_string();

    let pw = Zeroizing::new(app.get_se_password().to_string());
    let pw_opt = if pw.is_empty() { None } else { Some(pw.as_str()) };
    match s.store.upsert_session(sess, pw_opt) {
        Ok(saved) => {
            app.set_se_error_msg("".into());
            app.set_se_password("".into());
            app.set_show_session_editor(false);
            for tab in &mut s.tabs {
                if tab.session.id == saved.id {
                    tab.session = saved.clone();
                    if let TabBackend::Ssh(ssh) = &mut tab.backend {
                        let prev = std::mem::take(&mut ssh.tunnels);
                        ssh.tunnels = saved
                            .port_forwards
                            .iter()
                            .cloned()
                            .map(|rule| {
                                if let Some(old) = prev.iter().find(|t| t.rule.id == rule.id) {
                                    LiveTunnelState {
                                        rule,
                                        active: old.active,
                                        bound_port: old.bound_port,
                                        active_conns: old.active_conns,
                                        error: old.error.clone(),
                                    }
                                } else {
                                    LiveTunnelState::from_rule(rule)
                                }
                            })
                            .collect();
                    }
                }
            }
            refresh_sidebar_model(app, s);
            refresh_tabs_model(app, s);
            sync_active_tab_props(app, s);
            if saved.conn_type.eq_ignore_ascii_case("rdp")
                && !saved.host.trim().is_empty()
                && is_rdp_dot_username(&s.store.resolve_username(&saved))
            {
                spawn_rdp_server_name_prefetch(
                    s.rt().handle(),
                    s.rdp_prefetch_tx.clone(),
                    vec![saved.host.trim().to_string()],
                );
            }
            let msg = format!("Profile '{}' saved.", saved.name);
            app.set_status_text(msg.as_str().into());
            push_toast(app, s, "ok", msg);
            if connect_after {
                let override_pw = if pw.is_empty() { None } else { Some(pw) };
                open_session_in_new_tab(app, s, saved, override_pw);
            }
        }
        Err(e) => {
            app.set_se_error_msg(e.as_str().into());
            app.set_status_text(e.into());
        }
    }
}

fn apply_tunnel_status_update(tunnels: &mut Vec<LiveTunnelState>, upd: &TunnelStatusUpdate) {
    if let Some(existing) = tunnels.iter_mut().find(|t| t.rule.id == upd.id) {
        existing.active = upd.active;
        existing.bound_port = upd.bound_port;
        existing.active_conns = upd.active_conns;
        existing.error = upd.error.clone().unwrap_or_default();
    } else {
        tunnels.push(LiveTunnelState {
            rule: PortForwardRule {
                id: upd.id.clone(),
                name: upd.id.clone(),
                kind: PortForwardKind::Local,
                bind_host: "127.0.0.1".to_string(),
                bind_port: upd.bound_port,
                target_host: String::new(),
                target_port: 0,
                auto_start: false,
            },
            active: upd.active,
            bound_port: upd.bound_port,
            active_conns: upd.active_conns,
            error: upd.error.clone().unwrap_or_default(),
        });
    }
}

fn format_jump_label(store: &AppDataStore, sess: &Session) -> String {
    if !sess.conn_type.eq_ignore_ascii_case("ssh") {
        return String::new();
    }
    let jid = sess.jump_session_id.trim();
    if !jid.is_empty() {
        return store
            .find_session(jid)
            .map(|js| {
                if js.name.trim().is_empty() {
                    format!("{}:{}", js.host, js.port)
                } else {
                    js.name.clone()
                }
            })
            .unwrap_or_else(|| jid.to_string());
    }
    let manual = sess.jump_host.trim();
    if !manual.is_empty() {
        return manual.to_string();
    }
    String::new()
}

fn sync_active_tab_tunnels(app: &AppWindow, s: &AppState) {
    let rows: Vec<TunnelRuleRow> = match s.active_tab_idx.and_then(|i| s.tabs.get(i)) {
        Some(TabRuntime {
            backend: TabBackend::Ssh(ssh),
            ..
        }) => ssh.tunnels.iter().map(LiveTunnelState::to_ui_row).collect(),
        _ => Vec::new(),
    };
    app.set_active_tab_tunnels(ModelRc::new(VecModel::from(rows)));
}

fn should_auto_lock_vault(unlocked: bool, timeout_mins: Option<u32>, idle_secs: u64) -> bool {
    let Some(mins) = timeout_mins else {
        return false;
    };
    unlocked && mins > 0 && idle_secs >= (u64::from(mins) * 60)
}

fn count_cred_usage(sessions: &[Session], cred_id: &str) -> usize {
    sessions
        .iter()
        .filter(|sess| sess.credential_id.trim() == cred_id)
        .count()
}

fn clear_cred_form(app: &AppWindow) {
    app.set_editing_cred_id("".into());
    app.set_new_cred_name("".into());
    app.set_new_cred_user("".into());
    app.set_new_cred_auth("password".into());
    app.set_new_cred_pass("".into());
    app.set_new_cred_key_file("".into());
    app.set_new_cred_key_pass("".into());
}

fn clear_vault_change_pw_inputs(app: &AppWindow) {
    app.set_vault_show_change_pw(false);
    app.set_vault_chg_current_input("".into());
    app.set_vault_chg_new_input("".into());
    app.set_vault_chg_confirm_input("".into());
}

fn lock_vault_internal(app: &AppWindow, s: &mut AppState, reason: Option<String>) {
    s.store.vault.lock();
    if s.store.vault_exists {
        s.store.vault = CredentialVault::open_from_path(&s.store.data_dir.join("vault.dat"))
            .unwrap_or_else(|_| CredentialVault::new());
    } else {
        s.store.vault = CredentialVault::new();
    }
    for tab in &mut s.tabs {
        let backed_by_vault = !tab.session.credential_id.trim().is_empty()
            || !tab.session.enc_password.trim().is_empty()
            || !tab.session.enc_root_password.trim().is_empty()
            || s.store.session_needs_vault_unlock(&tab.session);
        if backed_by_vault {
            match &mut tab.backend {
                TabBackend::Ssh(ssh) => {
                    ssh.saved_password = Zeroizing::new(String::new());
                    ssh.sftp.su_password = None;
                    if let SftpAccessMode::RootSu { password } = &mut ssh.sftp.access_mode {
                        *password = Zeroizing::new(String::new());
                    }
                }
                TabBackend::Rdp(rdp) => {
                    rdp.saved_password = Zeroizing::new(String::new());
                }
                TabBackend::Vnc(vnc) => {
                    vnc.saved_password = Zeroizing::new(String::new());
                }
            }
        }
    }
    s.broadcast.history.clear();
    s.broadcast.history_idx = None;
    s.pending_after_unlock = PendingAfterUnlock::None;
    app.set_show_cred_modal(false);
    clear_all_modal_secrets(app);
    clear_vault_change_pw_inputs(app);
    clear_cred_form(app);
    refresh_vault_ui(app, s);
    let msg = reason.unwrap_or_else(|| "Vault locked.".to_string());
    app.set_vault_status_msg("Vault locked and keys cleared from memory.".into());
    push_toast(app, s, "info", msg);
}

fn refresh_vault_ui(app: &AppWindow, s: &AppState) {
    app.set_vault_exists(s.store.vault_exists);
    app.set_vault_damaged(s.store.vault_damaged);
    app.set_vault_unlocked(s.store.vault.unlocked());
    let rows: Vec<CredRow> = if s.store.vault.unlocked() {
        s.store
            .vault
            .credentials
            .iter()
            .map(|c| CredRow {
                id: c.id.as_str().into(),
                name: c.name.as_str().into(),
                subtitle: if c.username.is_empty() {
                    c.auth_type.as_str().into()
                } else {
                    c.username.as_str().into()
                },
                usage_count: count_cred_usage(&s.store.sessions, &c.id) as i32,
            })
            .collect()
    } else {
        Vec::new()
    };
    app.set_cred_rows(ModelRc::new(VecModel::from(rows)));
}

fn refresh_snippets_model(app: &AppWindow, s: &AppState) {
    let rows: Vec<SnippetRow> = s
        .store
        .settings
        .snippets
        .iter()
        .map(|sn| SnippetRow {
            name: sn.name.as_str().into(),
            cmd: sn.cmd.as_str().into(),
        })
        .collect();
    app.set_snippet_rows(ModelRc::new(VecModel::from(rows)));
}

fn refresh_tabs_model(app: &AppWindow, s: &AppState) {
    let rows: Vec<TabItemRow> = s
        .tabs
        .iter()
        .map(|t| TabItemRow {
            id: t.tab_id.as_str().into(),
            title: t.session.name.as_str().into(),
            conn_type: t.session.conn_type.as_str().into(),
            status_kind: t.status_kind,
            recording: t.is_recording(),
            broadcast_selected: t.is_ssh_like()
                && t.status_kind == 2
                && s.broadcast.selected_tab_ids.contains(&t.tab_id),
        })
        .collect();
    app.set_tabs(ModelRc::new(VecModel::from(rows)));
    app.set_active_tab_idx(s.active_tab_idx.map(|i| i as i32).unwrap_or(-1));
    sync_broadcast_props(app, s);
    sync_split_slots_only(app, s);
}

fn sync_active_tab_props(app: &AppWindow, s: &AppState) {
    let Some(tab) = s.active_tab_idx.and_then(|i| s.tabs.get(i)) else {
        app.set_active_session_id("".into());
        app.set_active_tab_title("".into());
        app.set_active_tab_host("".into());
        app.set_active_tab_user("".into());
        app.set_active_tab_auth("".into());
        app.set_active_tab_proto("ssh".into());
        app.set_active_tab_is_rdp(false);
        app.set_active_tab_is_vnc(false);
        app.set_active_tab_vnc_view_only(false);
        app.set_active_tab_status_kind(0);
        app.set_active_tab_status_label("Idle".into());
        app.set_active_tab_detail_msg("".into());
        app.set_active_tab_security_info("-".into());
        app.set_active_tab_log_path("-".into());
        app.set_active_tab_notes("".into());
        app.set_active_tab_jump_label("".into());
        app.set_active_tab_tunnels(ModelRc::new(VecModel::from(Vec::<TunnelRuleRow>::new())));
        app.set_active_tab_recording(false);
        app.set_active_tab_recording_label("Off".into());
        return;
    };
    app.set_active_session_id(tab.session.id.as_str().into());
    app.set_active_tab_title(tab.session.name.as_str().into());
    let ct = tab.session.conn_type.to_ascii_lowercase();
    if ct == "serial" {
        let sb = if (tab.session.stop_bits - 1.5).abs() < 0.1 {
            "1.5".to_string()
        } else {
            format!("{}", tab.session.stop_bits as i64)
        };
        app.set_active_tab_host(
            format!(
                "{} · {} {}{}{}",
                tab.session.serial_port, tab.session.baud, tab.session.data_bits, tab.session.parity, sb
            )
            .into(),
        );
        app.set_active_tab_user("-".into());
        app.set_active_tab_auth("serial".into());
    } else if ct == "local" {
        app.set_active_tab_host(tab.session.host.as_str().into());
        app.set_active_tab_user("-".into());
        app.set_active_tab_auth("local".into());
    } else if ct == "telnet" {
        let port = if tab.session.port > 0 { tab.session.port } else { 23 };
        app.set_active_tab_host(format!("{}:{port}", tab.session.host).into());
        app.set_active_tab_user("-".into());
        app.set_active_tab_auth("telnet".into());
    } else {
        app.set_active_tab_host(format!("{}:{}", tab.session.host, tab.session.port).into());
        app.set_active_tab_user(s.store.resolve_username(&tab.session).into());
        app.set_active_tab_auth(tab.session.auth_type.as_str().into());
    }
    app.set_active_tab_proto(match &tab.backend {
        TabBackend::Vnc(vnc) => vnc.proto_badge.as_str().into(),
        _ => tab.session.conn_type.to_uppercase().into(),
    });
    app.set_active_tab_is_rdp(tab.is_rdp());
    app.set_active_tab_is_vnc(tab.is_vnc());
    match &tab.backend {
        TabBackend::Rdp(rdp) => {
            let (rw, rh) = rdp.framebuffer.dimensions();
            let sc = s.scale_factor.max(0.5);
            app.set_rdp_smart_sizing(rdp.smart_sizing);
            app.set_vnc_scaling_mode("fit".into());
            app.set_active_tab_vnc_view_only(false);
            app.set_rdp_actual_w(rw as f32 / sc);
            app.set_rdp_actual_h(rh as f32 / sc);
        }
        TabBackend::Vnc(vnc) => {
            let (rw, rh) = vnc.framebuffer.dimensions();
            let sc = s.scale_factor.max(0.5);
            app.set_rdp_smart_sizing(vnc.smart_sizing);
            app.set_vnc_scaling_mode(vnc.scaling_mode.as_str().into());
            app.set_active_tab_vnc_view_only(vnc.view_only);
            app.set_rdp_actual_w(rw as f32 / sc);
            app.set_rdp_actual_h(rh as f32 / sc);
        }
        TabBackend::Ssh(_) => {
            app.set_vnc_scaling_mode("fit".into());
            app.set_active_tab_vnc_view_only(false);
        }
    }
    app.set_active_tab_status_kind(tab.status_kind);
    app.set_active_tab_status_label(tab.status_label.as_str().into());
    let detail_msg = match &tab.backend {
        TabBackend::Rdp(rdp) => rdp.last_error.as_str(),
        TabBackend::Vnc(vnc) => vnc.last_error.as_str(),
        TabBackend::Ssh(_) => "",
    };
    app.set_active_tab_detail_msg(detail_msg.into());
    app.set_active_tab_security_info(tab.security_info.as_str().into());
    app.set_active_tab_notes(tab.session.ssh_notes.as_str().into());
    app.set_active_tab_jump_label(format_jump_label(&s.store, &tab.session).into());
    app.set_active_tab_recording(tab.is_recording());
    app.set_active_tab_recording_label(match &tab.backend {
        TabBackend::Ssh(ssh) if ssh.recording => {
            if ssh.recording_mode.is_network_clean() {
                "Recording (Clean / Network)".into()
            } else {
                "Recording (Audit)".into()
            }
        }
        _ => "Off".into(),
    });
    sync_active_tab_tunnels(app, s);
    let log_str = match &tab.backend {
        TabBackend::Ssh(ssh) => ssh
            .log_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "Off".to_string()),
        TabBackend::Rdp(_) => "Not applicable (RDP)".to_string(),
        TabBackend::Vnc(_) => "Not applicable (VNC)".to_string(),
    };
    app.set_active_tab_log_path(log_str.into());
    sync_sftp_ui(app, s);
}

fn sync_sftp_ui(app: &AppWindow, s: &AppState) {
    let Some(tab) = s.active_tab_idx.and_then(|i| s.tabs.get(i)) else {
        app.set_sftp_open(false);
        return;
    };
    if !tab.session.conn_type.eq_ignore_ascii_case("ssh") {
        app.set_sftp_open(false);
        return;
    }
    let TabBackend::Ssh(ssh) = &tab.backend else {
        app.set_sftp_open(false);
        return;
    };
    let sf = &ssh.sftp;
    app.set_sftp_open(sf.open);
    if !sf.open {
        return;
    }

    app.set_sftp_active_pane(sf.active_pane as i32);
    app.set_sftp_show_hidden(sf.show_hidden);
    app.set_sftp_mode_label(sf.mode_label.as_str().into());
    app.set_sftp_follow_terminal(sf.follow_terminal);
    app.set_sftp_sync_browse(sf.sync_browse);
    app.set_sftp_running(sf.running);
    app.set_sftp_connecting(sf.connecting);
    app.set_sftp_status_kind(sf.status_kind);
    app.set_sftp_status_label(sf.status_label.as_str().into());
    app.set_sftp_local_free_summary(sf.local_free.as_str().into());
    app.set_sftp_local_path_text(sf.local_path.as_str().into());
    app.set_sftp_remote_free_summary(sf.remote_free.as_str().into());
    app.set_sftp_remote_path_text(sf.remote_path.as_str().into());
    app.set_sftp_local_search(sf.local_search.as_str().into());
    app.set_sftp_remote_search(sf.remote_search.as_str().into());
    app.set_sftp_local_sort_col(sf.local_sort.column.as_str().into());
    app.set_sftp_local_sort_asc(sf.local_sort.asc);
    app.set_sftp_remote_sort_col(sf.remote_sort.column.as_str().into());
    app.set_sftp_remote_sort_asc(sf.remote_sort.asc);
    app.set_sftp_local_grid(sf.local_grid);
    app.set_sftp_remote_grid(sf.remote_grid);
    app.set_sftp_queue_collapsed(sf.queue_collapsed);

    let lcrumbs: Vec<SftpCrumb> = local_breadcrumbs(&sf.local_path)
        .into_iter()
        .map(|c| SftpCrumb {
            label: c.label.into(),
            path: c.path.into(),
        })
        .collect();
    app.set_sftp_local_crumbs(ModelRc::new(VecModel::from(lcrumbs)));

    let rcrumbs: Vec<SftpCrumb> = remote_breadcrumbs(&sf.remote_path)
        .into_iter()
        .map(|c| SftpCrumb {
            label: c.label.into(),
            path: c.path.into(),
        })
        .collect();
    app.set_sftp_remote_crumbs(ModelRc::new(VecModel::from(rcrumbs)));

    let lfiltered = sort_and_filter_local_ex(
        &sf.local_entries,
        &sf.local_search,
        &sf.local_sort,
        sf.show_hidden,
    );
    let mut l_total_bytes: u64 = 0;
    let mut l_sel_count: i32 = 0;
    let mut l_sel_bytes: u64 = 0;
    let mut l_sel_folders: usize = 0;
    let mut l_sel_files: usize = 0;
    let mut l_first_name = String::new();
    let lrows: Vec<SftpFileRow> = lfiltered
        .iter()
        .map(|e| {
            let selected = sf.local_selected.contains(&e.path);
            if !e.is_dir {
                l_total_bytes = l_total_bytes.saturating_add(e.size);
            }
            if selected {
                l_sel_count += 1;
                if l_first_name.is_empty() {
                    l_first_name = e.name.clone();
                }
                if e.is_dir {
                    l_sel_folders += 1;
                } else {
                    l_sel_files += 1;
                    l_sel_bytes = l_sel_bytes.saturating_add(e.size);
                }
            }
            let size_text = if e.is_drive {
                format!("{} free", format_bytes(e.size))
            } else if e.is_dir {
                "-".to_string()
            } else {
                format_bytes(e.size)
            };
            SftpFileRow {
                name: e.name.as_str().into(),
                path: e.path.as_str().into(),
                is_dir: e.is_dir,
                is_drive: e.is_drive,
                kind: e.kind.as_str().into(),
                size_text: size_text.into(),
                modified_text: format_timestamp(e.modified).into(),
                owner: "".into(),
                selected,
            }
        })
        .collect();
    let l_summary = format!("{} items · {}", lrows.len(), format_bytes(l_total_bytes));
    let l_sel_label = format_selection_label(l_sel_count, l_sel_folders, l_sel_files, &l_first_name, l_sel_bytes);
    app.set_sftp_local_rows(ModelRc::new(VecModel::from(lrows)));
    app.set_sftp_local_summary(l_summary.as_str().into());
    app.set_sftp_local_selected_count(l_sel_count);
    app.set_sftp_local_selected_size(format_bytes(l_sel_bytes).into());
    app.set_sftp_local_selected_label(l_sel_label.into());

    let rfiltered = sort_and_filter_remote_ex(
        &sf.remote_entries,
        &sf.remote_search,
        &sf.remote_sort,
        sf.show_hidden,
    );
    let mut r_total_bytes: u64 = 0;
    let mut r_sel_count: i32 = 0;
    let mut r_sel_bytes: u64 = 0;
    let mut r_sel_folders: usize = 0;
    let mut r_sel_files: usize = 0;
    let mut r_first_name = String::new();
    let rrows: Vec<SftpFileRow> = rfiltered
        .iter()
        .map(|e| {
            let selected = sf.remote_selected.contains(&e.path);
            if !e.is_dir {
                r_total_bytes = r_total_bytes.saturating_add(e.size);
            }
            if selected {
                r_sel_count += 1;
                if r_first_name.is_empty() {
                    r_first_name = e.name.clone();
                }
                if e.is_dir {
                    r_sel_folders += 1;
                } else {
                    r_sel_files += 1;
                    r_sel_bytes = r_sel_bytes.saturating_add(e.size);
                }
            }
            let kind = classify_file_kind(&e.name, e.is_dir);
            let size_text = if e.is_dir {
                "-".to_string()
            } else {
                format_bytes(e.size)
            };
            SftpFileRow {
                name: e.name.as_str().into(),
                path: e.path.as_str().into(),
                is_dir: e.is_dir,
                is_drive: false,
                kind: kind.into(),
                size_text: size_text.into(),
                modified_text: format_timestamp(e.modified).into(),
                owner: e.owner.as_str().into(),
                selected,
            }
        })
        .collect();
    let r_summary = format!("{} items · {}", rrows.len(), format_bytes(r_total_bytes));
    let r_sel_label = format_selection_label(r_sel_count, r_sel_folders, r_sel_files, &r_first_name, r_sel_bytes);
    app.set_sftp_remote_rows(ModelRc::new(VecModel::from(rrows)));
    app.set_sftp_remote_summary(r_summary.as_str().into());
    app.set_sftp_remote_selected_count(r_sel_count);
    app.set_sftp_remote_selected_size(format_bytes(r_sel_bytes).into());
    app.set_sftp_remote_selected_label(r_sel_label.into());
    app.set_sftp_remote_selected_is_file(r_sel_count == 1 && r_sel_files == 1 && r_sel_folders == 0);

    sync_sftp_transfers(app, s);

    let disk_txt = if sf.remote_free.is_empty() {
        String::new()
    } else {
        format!(" · disk {}", sf.remote_free)
    };
    app.set_sftp_footer_right_summary(format!("L: {l_summary} · R: {r_summary}{disk_txt}").into());
}

fn sync_sftp_transfers(app: &AppWindow, s: &AppState) {
    let Some(tab) = s.active_tab_idx.and_then(|i| s.tabs.get(i)) else {
        return;
    };
    let TabBackend::Ssh(ssh) = &tab.backend else {
        return;
    };
    let sf = &ssh.sftp;
    if !sf.open {
        return;
    }
    let mut active_cnt = 0usize;
    let mut done_cnt = 0usize;
    let trows: Vec<SftpTransferRow> = sf
        .transfers
        .iter()
        .map(|t| {
            if matches!(t.status.as_str(), "running" | "queued" | "paused") {
                active_cnt += 1;
            } else if t.status == "done" {
                done_cnt += 1;
            }
            let route_text = if t.is_upload {
                format!("{} -> {}", t.local_path, t.remote_path)
            } else {
                format!("{} -> {}", t.remote_path, t.local_path)
            };
            let detail_text = match t.status.as_str() {
                "done" => format!("Done · {}s", t.elapsed_secs.unwrap_or(1).max(1)),
                "paused" => "Paused".to_string(),
                "queued" => "Queued".to_string(),
                "failed" => t.error.clone().unwrap_or_else(|| "Failed".to_string()),
                "cancelled" => "Cancelled".to_string(),
                _ => format!("{:.0}%", (t.progress * 100.0).clamp(0.0, 100.0)),
            };
            let noun = if t.is_dir { "Folder" } else { "File" };
            let meta_text = match t.status.as_str() {
                "done" => format!(
                    "{noun} · {} · {}",
                    format_bytes(t.total_bytes.max(t.bytes_done)),
                    if t.is_upload { "uploaded" } else { "downloaded" }
                ),
                _ => format!("{noun} · {} / {}", format_bytes(t.bytes_done), format_bytes(t.total_bytes)),
            };
            SftpTransferRow {
                id: t.id.as_str().into(),
                name: t.name.as_str().into(),
                route_text: route_text.into(),
                is_upload: t.is_upload,
                is_dir: t.is_dir,
                progress: t.progress,
                status: t.status.as_str().into(),
                detail_text: detail_text.into(),
                meta_text: meta_text.into(),
            }
        })
        .collect();
    let badge = if active_cnt > 0 {
        format!("{active_cnt} active")
    } else if done_cnt > 0 {
        format!("{done_cnt} done")
    } else if !trows.is_empty() {
        format!("{} items", trows.len())
    } else {
        "0 queued".to_string()
    };
    app.set_sftp_transfers(ModelRc::new(VecModel::from(trows)));
    app.set_sftp_queue_badge(badge.into());
}

fn spawn_local_dir_load(rt: &tokio::runtime::Handle, sf: &mut SftpTabState) {
    let path = sf.local_path.clone();
    let (tx, rx) = oneshot::channel();
    sf.local_load_rx = Some(rx);
    rt.spawn_blocking(move || {
        let entries = enumerate_local_dir(&path).unwrap_or_default();
        let free = format_drive_free_summary();
        let _ = tx.send((path, entries, free));
    });
}

fn start_sftp_channel(s: &mut AppState, tab_idx: usize) -> bool {
    let Some(tab) = s.tabs.get(tab_idx) else {
        return false;
    };
    let needs_unlock = !s.store.vault.unlocked() && s.store.session_needs_vault_unlock(&tab.session);
    let login_user = s.store.resolve_username(&tab.session);
    let Some(tab) = s.tabs.get_mut(tab_idx) else {
        return false;
    };
    let TabBackend::Ssh(ssh) = &mut tab.backend else {
        return false;
    };
    if needs_unlock {
        ssh.sftp.running = false;
        ssh.sftp.connecting = false;
        ssh.sftp.status_kind = 3;
        ssh.sftp.status_label = "Vault Locked".to_string();
        return false;
    }
    if let Some(old) = ssh.sftp.handle.take() {
        old.close();
    }
    ssh.sftp.rx = None;
    ssh.sftp.open_rx = None;

    let Some(ssh_handle) = ssh.handle.as_ref().and_then(|h| h.as_ssh()) else {
        ssh.sftp.running = false;
        ssh.sftp.connecting = false;
        ssh.sftp.status_kind = 3;
        ssh.sftp.status_label = "Offline".to_string();
        return false;
    };

    let mode = ssh.sftp.access_mode.clone();
    let saved_pw = match &mode {
        SftpAccessMode::RootSu { password } => Some(password.clone()),
        _ => {
            if ssh.saved_password.is_empty() {
                ssh.sftp.su_password.clone()
            } else {
                Some(ssh.saved_password.clone())
            }
        }
    };
    let (ev_tx, ev_rx) = mpsc::unbounded_channel();
    let open_rx = ssh_handle.open_sftp(mode, saved_pw, login_user, ev_tx);
    ssh.sftp.connecting = true;
    ssh.sftp.running = false;
    ssh.sftp.status_kind = 1;
    ssh.sftp.status_label = "Connecting".to_string();
    ssh.sftp.rx = Some(ev_rx);
    ssh.sftp.open_rx = Some(open_rx);
    true
}

fn apply_transfer_progress(sf: &mut SftpTabState, prog: TransferProgress) -> bool {
    let mut finished_upload = false;
    let mut finished_download = false;
    let status = if prog.failed {
        if prog.error.as_deref() == Some("Cancelled.") {
            "cancelled"
        } else {
            "failed"
        }
    } else if prog.done {
        "done"
    } else {
        "running"
    }
    .to_string();
    let ratio = if prog.total_bytes > 0 {
        (prog.bytes_done as f32 / prog.total_bytes as f32).clamp(0.0, 1.0)
    } else if status == "done" {
        1.0
    } else {
        0.0
    };
    if let Some(existing) = sf.transfers.iter_mut().find(|t| t.id == prog.id) {
        existing.bytes_done = prog.bytes_done;
        existing.total_bytes = prog.total_bytes;
        existing.progress = ratio;
        if existing.status != "paused" || prog.done || prog.failed {
            existing.status = status.clone();
        }
        existing.error = prog.error.clone();
        if prog.done && !prog.failed {
            if existing.elapsed_secs.is_none() {
                existing.elapsed_secs = Some(existing.started_at.elapsed().as_secs().max(1));
            }
            if existing.is_upload {
                finished_upload = true;
            } else {
                finished_download = true;
            }
        }
    }
    if finished_download {
        refresh_local_pane(sf);
    }
    finished_upload
}

fn refresh_local_pane(sf: &mut SftpTabState) {
    match enumerate_local_dir(&sf.local_path) {
        Ok(entries) => {
            sf.local_entries = entries;
            let valid: HashSet<String> = sf.local_entries.iter().map(|e| e.path.clone()).collect();
            sf.local_selected.retain(|p| valid.contains(p));
        }
        Err(_) => {
            sf.local_entries.clear();
            sf.local_selected.clear();
        }
    }
    sf.local_free = format_drive_free_summary();
    sf.local_loaded = true;
}

fn navigate_local(sf: &mut SftpTabState, dest: String, push_history: bool) {
    if dest.is_empty() || dest == sf.local_path {
        refresh_local_pane(sf);
        return;
    }
    if push_history {
        let prev = std::mem::replace(&mut sf.local_path, dest);
        if !prev.is_empty() {
            sf.local_back.push(prev);
        }
        sf.local_fwd.clear();
    } else {
        sf.local_path = dest;
    }
    sf.local_selected.clear();
    sf.local_last_clicked = None;
    refresh_local_pane(sf);
}

fn navigate_remote(sf: &mut SftpTabState, dest: String, push_history: bool) {
    if dest.is_empty() {
        return;
    }
    if push_history && dest != sf.remote_path {
        let prev = std::mem::replace(&mut sf.remote_path, dest.clone());
        if !prev.is_empty() {
            sf.remote_back.push(prev);
        }
        sf.remote_fwd.clear();
    } else {
        sf.remote_path = dest.clone();
    }
    sf.remote_selected.clear();
    sf.remote_last_clicked = None;
    if let Some(h) = &sf.handle {
        h.request_list(&dest);
    }
}

fn maybe_follow_terminal_cwd(ssh: &mut SshTabState, force: bool) -> bool {
    if !ssh.sftp.follow_terminal || !ssh.sftp.running {
        return false;
    }
    let Some(cwd) = ssh.engine.current_cwd() else {
        return false;
    };
    if !force && cwd.generation == ssh.sftp.last_followed_cwd_gen {
        return false;
    }
    let Some(target) = resolve_terminal_cwd(
        &cwd.path,
        cwd.user_hint.as_deref(),
        &ssh.sftp.remote_home,
    ) else {
        return false;
    };
    ssh.sftp.last_followed_cwd_gen = cwd.generation;
    if target != ssh.sftp.remote_path {
        navigate_remote(&mut ssh.sftp, target, true);
        return true;
    }
    false
}

fn sftp_refresh_both(app: &AppWindow, s: &mut AppState, tab_idx: usize) {
    if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(tab_idx) {
        refresh_local_pane(&mut ssh.sftp);
        if let Some(h) = &ssh.sftp.handle {
            h.request_list(&ssh.sftp.remote_path);
        }
        if let Some(sh) = ssh.handle.as_ref().and_then(|h| h.as_ssh()) {
            ssh.sftp.df_rx = Some(sh.probe_disk_free(ssh.sftp.remote_path.clone()));
        }
    }
    if s.active_tab_idx == Some(tab_idx) {
        sync_sftp_ui(app, s);
    }
}

fn sftp_select_all_active_pane(app: &AppWindow, s: &mut AppState, tab_idx: usize) {
    if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(tab_idx) {
        let pane = ssh.sftp.active_pane;
        if pane == 0 {
            let rows = sort_and_filter_local_ex(
                &ssh.sftp.local_entries,
                &ssh.sftp.local_search,
                &ssh.sftp.local_sort,
                ssh.sftp.show_hidden,
            );
            ssh.sftp.local_selected = rows
                .into_iter()
                .filter(|e| !e.is_drive)
                .map(|e| e.path)
                .collect();
        } else {
            let rows = sort_and_filter_remote_ex(
                &ssh.sftp.remote_entries,
                &ssh.sftp.remote_search,
                &ssh.sftp.remote_sort,
                ssh.sftp.show_hidden,
            );
            ssh.sftp.remote_selected = rows.into_iter().map(|e| e.path).collect();
        }
    }
    if s.active_tab_idx == Some(tab_idx) {
        sync_sftp_ui(app, s);
    }
}

fn sftp_open_rename_for_active(app: &AppWindow, s: &mut AppState, tab_idx: usize) {
    let prompt_data = {
        let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(tab_idx) else {
            return;
        };
        let pane = ssh.sftp.active_pane as i32;
        if pane == 0 {
            ssh.sftp
                .local_entries
                .iter()
                .find(|e| !e.is_drive && ssh.sftp.local_selected.contains(&e.path))
                .map(|e| (pane, e.path.clone(), ssh.sftp.local_path.clone(), e.name.clone()))
        } else {
            ssh.sftp
                .remote_entries
                .iter()
                .find(|e| ssh.sftp.remote_selected.contains(&e.path))
                .map(|e| (pane, e.path.clone(), ssh.sftp.remote_path.clone(), e.name.clone()))
        }
    };
    if let Some((pane, path, parent_dir, old_name)) = prompt_data {
        open_sftp_rename_modal(app, s, pane, path, parent_dir, old_name);
    }
}

fn sftp_open_delete_for_active(app: &AppWindow, s: &mut AppState, tab_idx: usize) {
    let pane = {
        let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(tab_idx) else {
            return;
        };
        if !ssh.sftp.local_selected.is_empty() && ssh.sftp.active_pane == 0 {
            0
        } else if !ssh.sftp.remote_selected.is_empty() {
            1
        } else {
            0
        }
    };
    sftp_open_delete_modal_for_pane(app, s, tab_idx, pane);
}

fn open_sftp_new_folder_modal(app: &AppWindow, s: &mut AppState, pane: i32, parent_dir: String) {
    if pane == 0 && (parent_dir.is_empty() || parent_dir == THIS_PC_ROOT) {
        push_toast(app, s, "err", "Select a drive or folder first.");
        return;
    }
    s.sftp_prompt = SftpPromptKind::NewFolder { pane, parent_dir };
    app.set_sftp_prompt_title(if pane == 0 { "New local folder" } else { "New remote folder" }.into());
    app.set_sftp_prompt_message("Enter a valid single folder name.".into());
    app.set_sftp_prompt_confirm_label("Create".into());
    app.set_sftp_prompt_danger(false);
    app.set_sftp_prompt_show_input(true);
    app.set_sftp_prompt_input("".into());
    app.set_sftp_prompt_error("".into());
    app.set_show_sftp_prompt_modal(true);
}

fn open_sftp_rename_modal(
    app: &AppWindow,
    s: &mut AppState,
    pane: i32,
    path: String,
    parent_dir: String,
    old_name: String,
) {
    s.sftp_prompt = SftpPromptKind::Rename {
        pane,
        path,
        parent_dir,
    };
    app.set_sftp_prompt_title("Rename item".into());
    app.set_sftp_prompt_message(format!("Rename '{old_name}' to:").into());
    app.set_sftp_prompt_confirm_label("Rename".into());
    app.set_sftp_prompt_danger(false);
    app.set_sftp_prompt_show_input(true);
    app.set_sftp_prompt_input(old_name.into());
    app.set_sftp_prompt_error("".into());
    app.set_show_sftp_prompt_modal(true);
}

fn sftp_open_delete_modal_for_pane(app: &AppWindow, s: &mut AppState, tab_idx: usize, pane: i32) {
    let items_data = {
        let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(tab_idx) else {
            return;
        };
        if pane == 0 {
            let parent = ssh.sftp.local_path.clone();
            let items: Vec<(String, bool, String)> = ssh
                .sftp
                .local_entries
                .iter()
                .filter(|e| !e.is_drive && ssh.sftp.local_selected.contains(&e.path))
                .map(|e| (e.path.clone(), e.is_dir, e.name.clone()))
                .collect();
            (parent, items)
        } else {
            let parent = ssh.sftp.remote_path.clone();
            let items: Vec<(String, bool, String)> = ssh
                .sftp
                .remote_entries
                .iter()
                .filter(|e| ssh.sftp.remote_selected.contains(&e.path))
                .map(|e| (e.path.clone(), e.is_dir, e.name.clone()))
                .collect();
            (parent, items)
        }
    };
    let (parent_dir, items) = items_data;
    if items.is_empty() {
        return;
    }
    let msg = if items.len() == 1 {
        format!(
            "Delete '{}' {}? This cannot be undone.",
            items[0].2,
            if items[0].1 { "folder and all its contents" } else { "file" }
        )
    } else {
        format!("Delete {} selected items? This cannot be undone.", items.len())
    };
    s.sftp_prompt = SftpPromptKind::Delete {
        pane,
        parent_dir,
        items,
    };
    app.set_sftp_prompt_title(if pane == 0 { "Delete local items" } else { "Delete remote items" }.into());
    app.set_sftp_prompt_message(msg.into());
    app.set_sftp_prompt_confirm_label("Delete".into());
    app.set_sftp_prompt_danger(true);
    app.set_sftp_prompt_show_input(false);
    app.set_sftp_prompt_input("".into());
    app.set_sftp_prompt_error("".into());
    app.set_show_sftp_prompt_modal(true);
}

fn format_selection_label(
    count: i32,
    folders: usize,
    files: usize,
    first_name: &str,
    total_bytes: u64,
) -> String {
    if count <= 0 {
        return String::new();
    }
    if count == 1 {
        if folders == 1 {
            format!("Folder · {first_name}")
        } else {
            format!("File · {first_name} ({})", format_bytes(total_bytes))
        }
    } else if folders > 0 && files > 0 {
        format!("{count} items · {folders} folder, {files} file")
    } else if folders > 0 {
        format!("{count} folders")
    } else {
        format!("{count} files · {}", format_bytes(total_bytes))
    }
}

fn sftp_enqueue_upload_paths(app: &AppWindow, s: &mut AppState, paths: Vec<PathBuf>) {
    let entries = collect_drop_upload_entries(paths);
    if entries.is_empty() {
        push_toast(app, s, "err", "No readable files or folders found in drop.");
        return;
    }
    sftp_enqueue_upload_entries(app, s, entries);
}

fn sftp_enqueue_upload_selected(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else { return; };
    let entries = {
        let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(idx) else {
            return;
        };
        ssh.sftp
            .local_entries
            .iter()
            .filter(|e| !e.is_drive && ssh.sftp.local_selected.contains(&e.path))
            .map(|e| (e.path.clone(), e.name.clone(), e.is_dir))
            .collect::<Vec<_>>()
    };
    if entries.is_empty() {
        push_toast(app, s, "info", "Select a file or folder to upload.");
        return;
    }
    sftp_enqueue_upload_entries(app, s, entries);
}

fn sftp_enqueue_upload_entries(
    app: &AppWindow,
    s: &mut AppState,
    selected_entries: Vec<(String, String, bool)>,
) {
    let Some(idx) = s.active_tab_idx else { return; };
    let (running, remote_dir, existing_remote_names) = {
        let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(idx) else {
            return;
        };
        let existing: HashSet<String> = ssh
            .sftp
            .remote_entries
            .iter()
            .map(|e| e.name.clone())
            .collect();
        (ssh.sftp.running, ssh.sftp.remote_path.clone(), existing)
    };
    if !running {
        push_toast(app, s, "err", "Start SFTP first before uploading.");
        return;
    }
    if selected_entries.is_empty() {
        push_toast(app, s, "info", "Select a file or folder to upload.");
        return;
    }
    let mut pending = Vec::new();
    let mut collisions = Vec::new();
    for (local_path, name, is_dir) in selected_entries {
        if let Ok(clean) = sanitize_entry_name(&name) {
            if let Ok(rpath) = remox_ssh::join_remote_path(&remote_dir, clean) {
                let clean_owned = clean.to_string();
                if existing_remote_names.contains(&clean_owned) {
                    collisions.push((clean_owned.clone(), is_dir));
                }
                pending.push(PendingTransferItem {
                    local_path,
                    remote_path: rpath,
                    name: clean_owned,
                    is_dir,
                });
            }
        }
    }
    if !collisions.is_empty() {
        let msg = if collisions.len() == 1 {
            let noun = if collisions[0].1 { "Folder" } else { "File" };
            format!("{noun} '{}' already exists on the server. Replace/merge it?", collisions[0].0)
        } else {
            format!(
                "{} item(s) already exist on the server (including '{}'). Replace them?",
                collisions.len(),
                collisions[0].0
            )
        };
        s.sftp_prompt = SftpPromptKind::Overwrite {
            is_upload: true,
            items: pending,
            target_dir: remote_dir,
        };
        app.set_sftp_prompt_title("Overwrite remote item".into());
        app.set_sftp_prompt_message(msg.into());
        app.set_sftp_prompt_confirm_label("Replace".into());
        app.set_sftp_prompt_danger(false);
        app.set_sftp_prompt_show_input(false);
        app.set_sftp_prompt_input("".into());
        app.set_sftp_prompt_error("".into());
        app.set_show_sftp_prompt_modal(true);
        return;
    }
    sftp_dispatch_transfers(app, s, idx, true, &remote_dir, pending);
}

fn sftp_enqueue_download_selected(app: &AppWindow, s: &mut AppState) {
    let Some(idx) = s.active_tab_idx else { return; };
    let (running, local_dir, selected_entries, existing_local_names) = {
        let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(idx) else {
            return;
        };
        let mut entries = Vec::new();
        for e in &ssh.sftp.remote_entries {
            if ssh.sftp.remote_selected.contains(&e.path) {
                entries.push((e.path.clone(), e.name.clone(), e.is_dir));
            }
        }
        let existing: HashSet<String> = ssh
            .sftp
            .local_entries
            .iter()
            .map(|e| e.name.clone())
            .collect();
        (ssh.sftp.running, ssh.sftp.local_path.clone(), entries, existing)
    };
    if !running {
        push_toast(app, s, "err", "Start SFTP first before downloading.");
        return;
    }
    if local_dir.is_empty() || local_dir == THIS_PC_ROOT {
        push_toast(app, s, "err", "Open a destination local folder first.");
        return;
    }
    if selected_entries.is_empty() {
        push_toast(app, s, "info", "Select a file or folder to download.");
        return;
    }
    let mut pending = Vec::new();
    let mut collisions = Vec::new();
    for (remote_path, name, is_dir) in selected_entries {
        if let Ok(dest) = join_local_path(&local_dir, &name) {
            let clean = dest
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&name)
                .to_string();
            if existing_local_names.contains(&clean) || dest.exists() {
                collisions.push((clean.clone(), is_dir));
            }
            pending.push(PendingTransferItem {
                local_path: dest.to_string_lossy().into_owned(),
                remote_path,
                name: clean,
                is_dir,
            });
        }
    }
    if !collisions.is_empty() {
        let msg = if collisions.len() == 1 {
            let noun = if collisions[0].1 { "Folder" } else { "File" };
            format!("{noun} '{}' already exists locally. Replace/merge it?", collisions[0].0)
        } else {
            format!(
                "{} item(s) already exist locally (including '{}'). Replace them?",
                collisions.len(),
                collisions[0].0
            )
        };
        s.sftp_prompt = SftpPromptKind::Overwrite {
            is_upload: false,
            items: pending,
            target_dir: local_dir,
        };
        app.set_sftp_prompt_title("Overwrite local item".into());
        app.set_sftp_prompt_message(msg.into());
        app.set_sftp_prompt_confirm_label("Replace".into());
        app.set_sftp_prompt_danger(false);
        app.set_sftp_prompt_show_input(false);
        app.set_sftp_prompt_input("".into());
        app.set_sftp_prompt_error("".into());
        app.set_show_sftp_prompt_modal(true);
        return;
    }
    sftp_dispatch_transfers(app, s, idx, false, &local_dir, pending);
}

fn sftp_dispatch_transfers(
    app: &AppWindow,
    s: &mut AppState,
    tab_idx: usize,
    is_upload: bool,
    target_dir: &str,
    items: Vec<PendingTransferItem>,
) {
    if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(tab_idx) {
        let Some(handle) = ssh.sftp.handle.clone() else {
            return;
        };
        ssh.sftp.queue_collapsed = false;
        for it in items {
            let tid = Uuid::new_v4().to_string();
            ssh.sftp.transfers.push(TransferItemState {
                id: tid.clone(),
                name: it.name.clone(),
                local_path: it.local_path.clone(),
                remote_path: it.remote_path.clone(),
                is_upload,
                is_dir: it.is_dir,
                bytes_done: 0,
                total_bytes: 0,
                progress: 0.0,
                status: "queued".to_string(),
                error: None,
                started_at: Instant::now(),
                elapsed_secs: None,
            });
            if is_upload {
                handle.enqueue_upload_entry(
                    tid,
                    PathBuf::from(&it.local_path),
                    target_dir.to_string(),
                    it.name,
                    it.is_dir,
                );
            } else {
                handle.enqueue_download_entry(
                    tid,
                    it.remote_path,
                    PathBuf::from(&it.local_path),
                    it.is_dir,
                );
            }
        }
    }
    sync_sftp_ui(app, s);
}

fn sftp_handle_ctx_action(
    app: &AppWindow,
    st: &Rc<RefCell<AppState>>,
    action: &str,
    row_info: Option<(i32, String, bool, String)>,
) {
    let (pane, path, is_dir, name) = row_info.unwrap_or((1, String::new(), false, String::new()));
    match action {
        "sftp:toggle_running" => app.invoke_sftp_toggle_running(),
        "sftp:access_as" => app.invoke_sftp_open_access_modal(),
        "sftp:follow_terminal" => app.invoke_sftp_toggle_follow_terminal(),
        "sftp:sync_browse" => app.invoke_sftp_toggle_sync_browse(),
        "sftp:toggle_hidden" => {
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                sftp_toggle_hidden_files(app, &mut s, idx);
            }
        }
        "sftp:refresh_both" => {
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                sftp_refresh_both(app, &mut s, idx);
            }
        }
        "sftp:back_terminal" => app.invoke_toggle_sftp_mode(),
        "sftp:pane_up" => app.invoke_sftp_nav_up(pane),
        "sftp:pane_refresh" => app.invoke_sftp_nav_refresh(pane),
        "sftp:pane_home" => app.invoke_sftp_nav_home(pane),
        "sftp:pane_select_all" => {
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                }
                sftp_select_all_active_pane(app, &mut s, idx);
            }
        }
        "sftp:pane_list" => app.invoke_sftp_toggle_pane_view(pane, false),
        "sftp:pane_grid" => app.invoke_sftp_toggle_pane_view(pane, true),
        "sftp:pane_mkdir" => app.invoke_sftp_request_new_folder(pane),
        "sftp:row_enter" => {
            if is_dir {
                let mut s = st.borrow_mut();
                if let Some(idx) = s.active_tab_idx {
                    if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                        if pane == 0 {
                            navigate_local(&mut ssh.sftp, path, true);
                        } else {
                            navigate_remote(&mut ssh.sftp, path, true);
                        }
                    }
                    sync_sftp_ui(app, &s);
                }
            }
        }
        "sftp:row_transfer" => {
            if pane == 0 {
                app.invoke_sftp_upload_selected();
            } else {
                app.invoke_sftp_download_selected();
            }
        }
        "sftp:row_edit" => {
            if pane == 1 && !is_dir && !path.is_empty() {
                let mut s = st.borrow_mut();
                if let Some(idx) = s.active_tab_idx {
                    let parent_dir = match s.tabs.get(idx) {
                        Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) => {
                            ssh.sftp.remote_path.clone()
                        }
                        _ => String::new(),
                    };
                    open_sftp_quick_editor(app, &mut s, idx, path, parent_dir, name);
                }
            }
        }
        "sftp:row_rename" => {
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                let parent_dir = match s.tabs.get(idx) {
                    Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) => {
                        if pane == 0 { ssh.sftp.local_path.clone() } else { ssh.sftp.remote_path.clone() }
                    }
                    _ => String::new(),
                };
                if !path.is_empty() {
                    open_sftp_rename_modal(app, &mut s, pane, path, parent_dir, name);
                }
            }
        }
        "sftp:row_delete" => app.invoke_sftp_delete_selected(pane),
        "sftp:copy_path" => {
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                }
                sftp_copy_selected_paths(app, &mut s, idx);
            }
        }
        "sftp:copy_dir_path" => {
            let mut s = st.borrow_mut();
            let dir_path = s.active_tab_idx.and_then(|i| s.tabs.get(i)).map(|t| match &t.backend {
                TabBackend::Ssh(ssh) => {
                    if pane == 0 {
                        ssh.sftp.local_path.clone()
                    } else {
                        ssh.sftp.remote_path.clone()
                    }
                }
                _ => String::new(),
            }).unwrap_or_default();
            if !dir_path.is_empty() {
                match s.clipboard.set_text(&dir_path) {
                    Ok(()) => push_toast(app, &mut s, "ok", format!("Copied '{dir_path}'")),
                    Err(e) => push_toast(app, &mut s, "err", e.to_string()),
                }
            }
        }
        "sftp:reveal_local" => {
            let mut s = st.borrow_mut();
            let target = if !path.is_empty() {
                (path, is_dir)
            } else {
                let p = s.active_tab_idx.and_then(|i| s.tabs.get(i)).map(|t| match &t.backend {
                    TabBackend::Ssh(ssh) => ssh.sftp.local_path.clone(),
                    _ => String::new(),
                }).unwrap_or_default();
                (p, true)
            };
            if let Err(e) = reveal_local_in_file_manager(&target.0, target.1) {
                push_toast(app, &mut s, "err", e);
            }
        }
        _ => {}
    }
}

fn wire_sftp_callbacks(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_sftp_mode(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(idx) = s.active_tab_idx else { return; };
            let mut need_start = false;
            let rt_handle = s.rt().handle().clone();
            if let Some(tab) = s.tabs.get_mut(idx) {
                if !tab.session.conn_type.eq_ignore_ascii_case("ssh") {
                    if let TabBackend::Ssh(ssh) = &mut tab.backend {
                        ssh.sftp.open = false;
                    }
                    sync_sftp_ui(&app, &s);
                    let msg = "SFTP is only available for SSH sessions.".to_string();
                    app.set_status_text(msg.as_str().into());
                    push_toast(&app, &mut s, "info", msg);
                    return;
                }
                if let TabBackend::Ssh(ssh) = &mut tab.backend {
                    ssh.sftp.open = !ssh.sftp.open;
                    if ssh.sftp.open {
                        if !ssh.sftp.local_loaded && ssh.sftp.local_load_rx.is_none() {
                            spawn_local_dir_load(&rt_handle, &mut ssh.sftp);
                        }
                        if !ssh.sftp.running && !ssh.sftp.connecting && ssh.handle.is_some() {
                            need_start = true;
                        }
                    }
                }
            }
            if need_start && !start_sftp_channel(&mut s, idx) {
                let locked = s.tabs.get(idx).is_some_and(|t| {
                    !s.store.vault.unlocked() && s.store.session_needs_vault_unlock(&t.session)
                });
                if locked {
                    app.set_vault_status_msg("Unlock Credential Vault to start SFTP.".into());
                    app.set_show_vault_modal(true);
                    push_toast(&app, &mut s, "info", "Unlock Credential Vault to start SFTP.");
                }
            }
            sync_sftp_ui(&app, &s);
            drop(s);
            app.invoke_focus_active_stage();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_toggle_running(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(idx) = s.active_tab_idx else { return; };
            let mut started = false;
            let mut stopped = false;
            if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                if ssh.sftp.running || ssh.sftp.connecting {
                    if let Some(h) = ssh.sftp.handle.take() {
                        h.close();
                    }
                    ssh.sftp.rx = None;
                    ssh.sftp.open_rx = None;
                    ssh.sftp.running = false;
                    ssh.sftp.connecting = false;
                    ssh.sftp.status_kind = 0;
                    ssh.sftp.status_label = "Stopped".to_string();
                    stopped = true;
                } else {
                    started = start_sftp_channel(&mut s, idx);
                }
            }
            if started {
                push_toast(&app, &mut s, "info", "Starting SFTP subsystem...");
            } else if stopped {
                push_toast(&app, &mut s, "info", "SFTP subsystem stopped.");
            }
            sync_sftp_ui(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_open_access_modal(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let s = st.borrow();
            let Some(idx) = s.active_tab_idx else { return; };
            if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(idx) {
                let mode_idx = match &ssh.sftp.access_mode {
                    SftpAccessMode::LoginAccount => 0,
                    SftpAccessMode::RootSudo => 1,
                    SftpAccessMode::RootSu { .. } => 2,
                    SftpAccessMode::OtherUserSudo { account } => {
                        app.set_sftp_access_other_user(account.as_str().into());
                        3
                    }
                };
                app.set_sftp_access_mode(mode_idx);
                app.set_sftp_access_su_pw("".into());
                app.set_sftp_access_remember(ssh.sftp.remember_access);
                app.set_show_sftp_access_modal(true);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_access_apply(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mode_idx = app.get_sftp_access_mode();
            let su_pw = app.get_sftp_access_su_pw().to_string();
            let other = app.get_sftp_access_other_user().trim().to_string();
            let remember = app.get_sftp_access_remember();
            let mut s = st.borrow_mut();
            let new_mode = match mode_idx {
                1 => SftpAccessMode::RootSudo,
                2 => SftpAccessMode::RootSu {
                    password: Zeroizing::new(su_pw.clone()),
                },
                3 => {
                    if let Err(err) = validate_sudo_account(&other) {
                        push_toast(&app, &mut s, "err", err.to_string());
                        return;
                    }
                    SftpAccessMode::OtherUserSudo { account: other }
                }
                _ => SftpAccessMode::LoginAccount,
            };
            let Some(idx) = s.active_tab_idx else { return; };
            let login_user = s.store.resolve_username(&s.tabs[idx].session);
            let mode_label = new_mode.display_label(&login_user);
            if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                ssh.sftp.access_mode = new_mode;
                ssh.sftp.mode_label = mode_label.clone();
                ssh.sftp.remember_access = remember;
                ssh.sftp.su_password = if su_pw.is_empty() {
                    None
                } else {
                    Some(Zeroizing::new(su_pw))
                };
            }
            app.set_sftp_access_su_pw("".into());
            app.set_show_sftp_access_modal(false);
            let _ = start_sftp_channel(&mut s, idx);
            push_toast(&app, &mut s, "info", format!("Reopening SFTP as {mode_label}..."));
            sync_sftp_ui(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_toggle_follow_terminal(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                let mut enabled = false;
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.follow_terminal = !ssh.sftp.follow_terminal;
                    enabled = ssh.sftp.follow_terminal;
                    if enabled {
                        maybe_follow_terminal_cwd(ssh, true);
                    }
                }
                push_toast(
                    &app,
                    &mut s,
                    "info",
                    if enabled { "Follow terminal enabled." } else { "Follow terminal disabled." },
                );
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_toggle_sync_browse(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                let mut enabled = false;
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.sync_browse = !ssh.sftp.sync_browse;
                    enabled = ssh.sftp.sync_browse;
                }
                push_toast(
                    &app,
                    &mut s,
                    "info",
                    if enabled { "Sync browse enabled." } else { "Sync browse disabled." },
                );
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_request_new_folder(move |pane| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(idx) = s.active_tab_idx else { return; };
            let parent_dir = match s.tabs.get(idx) {
                Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) => {
                    if pane == 0 { ssh.sftp.local_path.clone() } else { ssh.sftp.remote_path.clone() }
                }
                _ => return,
            };
            open_sftp_new_folder_modal(&app, &mut s, pane, parent_dir);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_open_overflow(move |x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let running = s.active_tab_idx.and_then(|i| s.tabs.get(i)).is_some_and(|t| {
                matches!(&t.backend, TabBackend::Ssh(ssh) if ssh.sftp.running)
            });
            let follow_on = s.active_tab_idx.and_then(|i| s.tabs.get(i)).is_some_and(|t| {
                matches!(&t.backend, TabBackend::Ssh(ssh) if ssh.sftp.follow_terminal)
            });
            let sync_on = s.active_tab_idx.and_then(|i| s.tabs.get(i)).is_some_and(|t| {
                matches!(&t.backend, TabBackend::Ssh(ssh) if ssh.sftp.sync_browse)
            });
            let hidden_on = s.active_tab_idx.and_then(|i| s.tabs.get(i)).is_some_and(|t| {
                matches!(&t.backend, TabBackend::Ssh(ssh) if ssh.sftp.show_hidden)
            });
            let hidden_kbd = if cfg!(target_os = "macos") { "Cmd+Shift+." } else { "Ctrl+H" };
            s.ctx_target = CtxTarget::SftpOverflow;
            let items = vec![
                ctx_hdr("SFTP ACTIONS"),
                ctx_item("sftp:refresh_both", "Refresh both panes", "refresh", false, false),
                ctx_item("sftp:access_as", "Open server files as...", "user", false, false),
                ctx_item(
                    "sftp:follow_terminal",
                    if follow_on { "Disable follow terminal" } else { "Enable follow terminal" },
                    "terminal",
                    false,
                    false,
                ),
                ctx_item(
                    "sftp:sync_browse",
                    if sync_on { "Disable sync browse" } else { "Enable sync browse" },
                    "check",
                    false,
                    false,
                ),
                ctx_item_kbd(
                    "sftp:toggle_hidden",
                    if hidden_on { "Hide hidden dotfiles" } else { "Show hidden dotfiles" },
                    "list",
                    hidden_kbd,
                    false,
                    false,
                ),
                ctx_sep(),
                ctx_item(
                    "sftp:toggle_running",
                    if running { "Stop SFTP subsystem" } else { "Start SFTP subsystem" },
                    if running { "stop" } else { "play" },
                    running,
                    false,
                ),
                ctx_item("sftp:back_terminal", "Back to SSH terminal", "terminal", false, false),
            ];
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_open_pane_menu(move |pane, x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let hidden_on = s.active_tab_idx.and_then(|i| s.tabs.get(i)).is_some_and(|t| {
                matches!(&t.backend, TabBackend::Ssh(ssh) if ssh.sftp.show_hidden)
            });
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                }
            }
            let pmod = if cfg!(target_os = "macos") { "Cmd" } else { "Ctrl" };
            let hidden_kbd = if cfg!(target_os = "macos") { "Cmd+Shift+." } else { "Ctrl+H" };
            let mkdir_kbd = format!("{pmod}+Shift+N");
            s.ctx_target = CtxTarget::SftpPaneMenu { pane };
            let mut items = vec![
                ctx_hdr(if pane == 0 { "THIS PC PANE" } else { "SERVER PANE" }),
                ctx_item_kbd("sftp:pane_up", "Go to parent folder", "arrow-up", "Backspace", false, false),
                ctx_item_kbd("sftp:pane_refresh", "Refresh", "refresh", "F5", false, false),
                ctx_item("sftp:pane_home", "Go to home", "folder", false, false),
                ctx_item("sftp:copy_dir_path", "Copy folder path", "duplicate", false, false),
            ];
            if pane == 0 {
                let reveal_lbl = if cfg!(target_os = "macos") {
                    "Reveal in Finder"
                } else if cfg!(windows) {
                    "Reveal in Explorer"
                } else {
                    "Open in File Manager"
                };
                items.push(ctx_item("sftp:reveal_local", reveal_lbl, "folder", false, false));
            }
            items.extend([
                ctx_sep(),
                ctx_item_kbd("sftp:pane_mkdir", "New folder", "folder-plus", &mkdir_kbd, false, false),
                ctx_item_kbd("sftp:pane_select_all", "Select all", "check", &format!("{pmod}+A"), false, false),
                ctx_sep(),
                ctx_item_kbd(
                    "sftp:toggle_hidden",
                    if hidden_on { "Hide hidden dotfiles" } else { "Show hidden dotfiles" },
                    "list",
                    hidden_kbd,
                    false,
                    false,
                ),
                ctx_item("sftp:pane_list", "List view", "settings", false, false),
                ctx_item("sftp:pane_grid", "Grid view", "settings", false, false),
            ]);
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
            sync_sftp_ui(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_open_row_ctx(move |pane, row_idx, x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(idx) = s.active_tab_idx else { return; };
            let row_meta = {
                let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) else {
                    return;
                };
                ssh.sftp.active_pane = pane as u8;
                let u_idx = usize::try_from(row_idx).ok();
                if pane == 0 {
                    let filtered = sort_and_filter_local_ex(
                        &ssh.sftp.local_entries,
                        &ssh.sftp.local_search,
                        &ssh.sftp.local_sort,
                        ssh.sftp.show_hidden,
                    );
                    u_idx.and_then(|i| filtered.get(i)).map(|e| {
                        if !ssh.sftp.local_selected.contains(&e.path) {
                            ssh.sftp.local_selected.clear();
                            ssh.sftp.local_selected.insert(e.path.clone());
                            ssh.sftp.local_last_clicked = u_idx;
                        }
                        let mut sel_cnt = 0usize;
                        let mut dir_cnt = 0usize;
                        let mut file_cnt = 0usize;
                        for it in &ssh.sftp.local_entries {
                            if ssh.sftp.local_selected.contains(&it.path) {
                                sel_cnt += 1;
                                if it.is_dir { dir_cnt += 1; } else { file_cnt += 1; }
                            }
                        }
                        (e.path.clone(), e.is_dir, e.is_drive, e.name.clone(), e.size, sel_cnt, dir_cnt, file_cnt, ssh.sftp.running)
                    })
                } else {
                    let filtered = sort_and_filter_remote_ex(
                        &ssh.sftp.remote_entries,
                        &ssh.sftp.remote_search,
                        &ssh.sftp.remote_sort,
                        ssh.sftp.show_hidden,
                    );
                    u_idx.and_then(|i| filtered.get(i)).map(|e| {
                        if !ssh.sftp.remote_selected.contains(&e.path) {
                            ssh.sftp.remote_selected.clear();
                            ssh.sftp.remote_selected.insert(e.path.clone());
                            ssh.sftp.remote_last_clicked = u_idx;
                        }
                        let mut sel_cnt = 0usize;
                        let mut dir_cnt = 0usize;
                        let mut file_cnt = 0usize;
                        for it in &ssh.sftp.remote_entries {
                            if ssh.sftp.remote_selected.contains(&it.path) {
                                sel_cnt += 1;
                                if it.is_dir { dir_cnt += 1; } else { file_cnt += 1; }
                            }
                        }
                        (e.path.clone(), e.is_dir, false, e.name.clone(), e.size, sel_cnt, dir_cnt, file_cnt, ssh.sftp.running)
                    })
                }
            };
            let Some((path, is_dir, is_drive, name, size, sel_cnt, dir_cnt, file_cnt, running)) = row_meta else {
                return;
            };
            s.ctx_target = CtxTarget::SftpRow {
                pane,
                path,
                is_dir,
                is_drive,
                name: name.clone(),
            };
            let hdr = if sel_cnt > 1 {
                format!("{sel_cnt} SELECTED · {dir_cnt} folder, {file_cnt} file")
            } else if is_drive {
                format!("DRIVE · {name}")
            } else if is_dir {
                format!("FOLDER · {name}")
            } else {
                format!("FILE · {name} · {}", format_bytes(size))
            };
            let transfer_verb = if pane == 0 { "Upload" } else { "Download" };
            let transfer_label = if sel_cnt > 1 {
                format!("{transfer_verb} {sel_cnt} items")
            } else if is_dir {
                format!("{transfer_verb} folder")
            } else {
                format!("{transfer_verb} file")
            };
            let delete_label = if sel_cnt > 1 {
                format!("Delete {sel_cnt} items")
            } else if is_dir {
                "Delete folder".to_string()
            } else {
                "Delete file".to_string()
            };
            let pmod = if cfg!(target_os = "macos") { "Cmd" } else { "Ctrl" };
            let del_kbd = if cfg!(target_os = "macos") { "Cmd+⌫" } else { "Del" };
            let rename_kbd = if cfg!(target_os = "macos") { "Cmd+Shift+R" } else { "F2" };
            let mut items = vec![ctx_hdr(&hdr)];
            if pane == 1 && sel_cnt == 1 && !is_dir && !is_drive {
                items.push(ctx_item_kbd(
                    "sftp:row_edit",
                    "View / Edit",
                    "edit",
                    "F4",
                    false,
                    !running,
                ));
            }
            if sel_cnt <= 1 && is_dir {
                items.push(ctx_item("sftp:row_enter", "Enter folder", "folder", false, false));
            }
            if !is_drive {
                items.push(ctx_item_kbd(
                    "sftp:row_transfer",
                    &transfer_label,
                    if pane == 0 { "upload" } else { "download" },
                    &format!("{pmod}+U"),
                    false,
                    !running,
                ));
            }
            items.push(ctx_item_kbd(
                "sftp:copy_path",
                "Copy full path",
                "duplicate",
                &format!("{pmod}+C"),
                false,
                false,
            ));
            if pane == 0 && !is_drive {
                let reveal_lbl = if cfg!(target_os = "macos") {
                    "Reveal in Finder"
                } else if cfg!(windows) {
                    "Reveal in Explorer"
                } else {
                    "Open in File Manager"
                };
                items.push(ctx_item("sftp:reveal_local", reveal_lbl, "folder", false, false));
            }
            items.push(ctx_sep());
            items.push(ctx_item_kbd(
                "sftp:pane_mkdir",
                "New folder",
                "folder-plus",
                &format!("{pmod}+Shift+N"),
                false,
                is_drive,
            ));
            items.push(ctx_item_kbd("sftp:row_rename", "Rename", "edit", rename_kbd, false, is_drive || sel_cnt > 1));
            items.push(ctx_item_kbd("sftp:row_delete", &delete_label, "trash", del_kbd, true, is_drive));
            items.push(ctx_sep());
            items.push(ctx_item_kbd("sftp:pane_refresh", "Refresh", "refresh", "F5", false, false));
            items.push(ctx_item_kbd("sftp:pane_select_all", "Select all", "check", &format!("{pmod}+A"), false, false));
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
            sync_sftp_ui(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_open_empty_ctx(move |pane, x, y| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                }
            }
            let pmod = if cfg!(target_os = "macos") { "Cmd" } else { "Ctrl" };
            let del_kbd = if cfg!(target_os = "macos") { "Cmd+⌫" } else { "Del" };
            s.ctx_target = CtxTarget::SftpEmpty { pane };
            let mut items = vec![
                ctx_item_kbd("sftp:pane_mkdir", "New folder", "folder-plus", &format!("{pmod}+Shift+N"), false, false),
                ctx_item_kbd("sftp:row_rename", "Rename", "edit", "F2", false, true),
                ctx_item_kbd("sftp:row_delete", "Delete", "trash", del_kbd, true, true),
                ctx_item("sftp:copy_dir_path", "Copy folder path", "duplicate", false, false),
            ];
            if pane == 0 {
                let reveal_lbl = if cfg!(target_os = "macos") {
                    "Reveal in Finder"
                } else if cfg!(windows) {
                    "Reveal in Explorer"
                } else {
                    "Open in File Manager"
                };
                items.push(ctx_item("sftp:reveal_local", reveal_lbl, "folder", false, false));
            }
            items.extend([
                ctx_sep(),
                ctx_item_kbd("sftp:pane_refresh", "Refresh", "refresh", "F5", false, false),
                ctx_item_kbd("sftp:pane_select_all", "Select all", "check", &format!("{pmod}+A"), false, false),
            ]);
            app.set_ctx_items(ModelRc::new(VecModel::from(items)));
            app.set_ctx_x(x);
            app.set_ctx_y(y);
            app.set_ctx_open(true);
            sync_sftp_ui(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_toggle_pane_view(move |pane, grid| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        ssh.sftp.local_grid = grid;
                    } else {
                        ssh.sftp.remote_grid = grid;
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_nav_back(move |pane| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        if let Some(prev) = ssh.sftp.local_back.pop() {
                            let cur = ssh.sftp.local_path.clone();
                            ssh.sftp.local_fwd.push(cur);
                            navigate_local(&mut ssh.sftp, prev, false);
                        }
                    } else if let Some(prev) = ssh.sftp.remote_back.pop() {
                        let cur = ssh.sftp.remote_path.clone();
                        ssh.sftp.remote_fwd.push(cur);
                        navigate_remote(&mut ssh.sftp, prev, false);
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_nav_forward(move |pane| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        if let Some(next) = ssh.sftp.local_fwd.pop() {
                            let cur = ssh.sftp.local_path.clone();
                            ssh.sftp.local_back.push(cur);
                            navigate_local(&mut ssh.sftp, next, false);
                        }
                    } else if let Some(next) = ssh.sftp.remote_fwd.pop() {
                        let cur = ssh.sftp.remote_path.clone();
                        ssh.sftp.remote_back.push(cur);
                        navigate_remote(&mut ssh.sftp, next, false);
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_nav_up(move |pane| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        let p = local_parent_path(&ssh.sftp.local_path);
                        navigate_local(&mut ssh.sftp, p, true);
                        if ssh.sftp.sync_browse {
                            let rp = remote_parent_path(&ssh.sftp.remote_path);
                            navigate_remote(&mut ssh.sftp, rp, true);
                        }
                    } else {
                        let p = remote_parent_path(&ssh.sftp.remote_path);
                        navigate_remote(&mut ssh.sftp, p, true);
                        if ssh.sftp.sync_browse {
                            let lp = local_parent_path(&ssh.sftp.local_path);
                            navigate_local(&mut ssh.sftp, lp, true);
                        }
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_nav_refresh(move |pane| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        refresh_local_pane(&mut ssh.sftp);
                    } else {
                        if let Some(h) = &ssh.sftp.handle {
                            h.request_list(&ssh.sftp.remote_path);
                        }
                        if let Some(sh) = ssh.handle.as_ref().and_then(|h| h.as_ssh()) {
                            ssh.sftp.df_rx = Some(sh.probe_disk_free(ssh.sftp.remote_path.clone()));
                        }
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_nav_home(move |pane| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        navigate_local(&mut ssh.sftp, default_local_home(), true);
                    } else if !ssh.sftp.remote_home.is_empty() {
                        let home = ssh.sftp.remote_home.clone();
                        navigate_remote(&mut ssh.sftp, home, true);
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_nav_crumb(move |pane, path| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        navigate_local(&mut ssh.sftp, path.into(), true);
                    } else {
                        navigate_remote(&mut ssh.sftp, path.into(), true);
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_nav_path_submit(move |pane, raw| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let trimmed = raw.trim();
            let Some(idx) = s.active_tab_idx else { return; };
            if pane == 0 {
                let target = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(THIS_PC_ROOT) {
                    THIS_PC_ROOT.to_string()
                } else if cfg!(windows) {
                    trimmed.replace('/', "\\")
                } else {
                    trimmed.to_string()
                };
                if target != THIS_PC_ROOT && !Path::new(&target).is_dir() {
                    push_toast(&app, &mut s, "err", format!("Local folder not found: {target}"));
                    sync_sftp_ui(&app, &s);
                    return;
                }
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    navigate_local(&mut ssh.sftp, target, true);
                }
                sync_sftp_ui(&app, &s);
            } else {
                let target = {
                    let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(idx) else {
                        return;
                    };
                    if trimmed.is_empty() || trimmed == "~" {
                        if ssh.sftp.remote_home.is_empty() { "/".to_string() } else { ssh.sftp.remote_home.clone() }
                    } else if let Some(rest) = trimmed.strip_prefix("~/") {
                        let base = if ssh.sftp.remote_home.is_empty() { "/" } else { ssh.sftp.remote_home.as_str() };
                        remox_ssh::normalize_remote_dir(&format!("{}/{}", base.trim_end_matches('/'), rest))
                    } else {
                        remox_ssh::normalize_remote_dir(trimmed)
                    }
                };
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    navigate_remote(&mut ssh.sftp, target, true);
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_search_changed(move |pane, q| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    if pane == 0 {
                        ssh.sftp.local_search = q.into();
                    } else {
                        ssh.sftp.remote_search = q.into();
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_sort_clicked(move |pane, col| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let c = SortColumn::from_str(col.as_str());
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        ssh.sftp.local_sort.toggle(c);
                    } else {
                        ssh.sftp.remote_sort.toggle(c);
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_row_clicked(move |pane, row_idx| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let ctrl = is_primary_mod(
                s.modifiers.control_key(),
                s.modifiers.super_key(),
                cfg!(target_os = "macos"),
            );
            let shift = s.modifiers.shift_key();
            let Some(idx) = s.active_tab_idx else { return; };
            let Some(u_idx) = usize::try_from(row_idx).ok() else { return; };
            enum ClickAct { SelectOnly, NavDir, Upload, Download }
            let mut act = ClickAct::SelectOnly;
            if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                ssh.sftp.active_pane = pane as u8;
                if pane == 0 {
                    let rows = sort_and_filter_local_ex(
                        &ssh.sftp.local_entries,
                        &ssh.sftp.local_search,
                        &ssh.sftp.local_sort,
                        ssh.sftp.show_hidden,
                    );
                    if let Some(entry) = rows.get(u_idx).cloned() {
                        if shift {
                            ssh.sftp.last_click = None;
                            let anchor = ssh.sftp.local_last_clicked.unwrap_or(u_idx);
                            let (lo, hi) = (anchor.min(u_idx), anchor.max(u_idx).min(rows.len().saturating_sub(1)));
                            if !ctrl {
                                ssh.sftp.local_selected.clear();
                            }
                            for r in &rows[lo..=hi] {
                                ssh.sftp.local_selected.insert(r.path.clone());
                            }
                        } else if ctrl {
                            ssh.sftp.last_click = None;
                            if !ssh.sftp.local_selected.remove(&entry.path) {
                                ssh.sftp.local_selected.insert(entry.path.clone());
                            }
                            ssh.sftp.local_last_clicked = Some(u_idx);
                        } else {
                            let is_dbl = ssh.sftp.last_click.as_ref().is_some_and(|(p, prev, ts)| {
                                *p == 0 && prev == &entry.path && ts.elapsed() <= Duration::from_millis(450)
                            });
                            if is_dbl {
                                ssh.sftp.last_click = None;
                                if entry.is_dir {
                                    navigate_local(&mut ssh.sftp, entry.path, true);
                                    if ssh.sftp.sync_browse {
                                        if let Some(partner) = ssh.sftp.remote_entries.iter().find(|r| r.is_dir && r.name == entry.name).cloned() {
                                            navigate_remote(&mut ssh.sftp, partner.path, true);
                                        }
                                    }
                                    act = ClickAct::NavDir;
                                } else {
                                    ssh.sftp.local_selected.clear();
                                    ssh.sftp.local_selected.insert(entry.path);
                                    act = ClickAct::Upload;
                                }
                            } else {
                                ssh.sftp.local_selected.clear();
                                ssh.sftp.local_selected.insert(entry.path.clone());
                                ssh.sftp.local_last_clicked = Some(u_idx);
                                ssh.sftp.last_click = Some((0, entry.path, Instant::now()));
                            }
                        }
                    }
                } else {
                    let rows = sort_and_filter_remote_ex(
                        &ssh.sftp.remote_entries,
                        &ssh.sftp.remote_search,
                        &ssh.sftp.remote_sort,
                        ssh.sftp.show_hidden,
                    );
                    if let Some(entry) = rows.get(u_idx).cloned() {
                        if shift {
                            ssh.sftp.last_click = None;
                            let anchor = ssh.sftp.remote_last_clicked.unwrap_or(u_idx);
                            let (lo, hi) = (anchor.min(u_idx), anchor.max(u_idx).min(rows.len().saturating_sub(1)));
                            if !ctrl {
                                ssh.sftp.remote_selected.clear();
                            }
                            for r in &rows[lo..=hi] {
                                ssh.sftp.remote_selected.insert(r.path.clone());
                            }
                        } else if ctrl {
                            ssh.sftp.last_click = None;
                            if !ssh.sftp.remote_selected.remove(&entry.path) {
                                ssh.sftp.remote_selected.insert(entry.path.clone());
                            }
                            ssh.sftp.remote_last_clicked = Some(u_idx);
                        } else {
                            let is_dbl = ssh.sftp.last_click.as_ref().is_some_and(|(p, prev, ts)| {
                                *p == 1 && prev == &entry.path && ts.elapsed() <= Duration::from_millis(450)
                            });
                            if is_dbl {
                                ssh.sftp.last_click = None;
                                if entry.is_dir {
                                    navigate_remote(&mut ssh.sftp, entry.path, true);
                                    if ssh.sftp.sync_browse {
                                        if let Some(partner) = ssh.sftp.local_entries.iter().find(|l| l.is_dir && l.name == entry.name).cloned() {
                                            navigate_local(&mut ssh.sftp, partner.path, true);
                                        }
                                    }
                                    act = ClickAct::NavDir;
                                } else {
                                    ssh.sftp.remote_selected.clear();
                                    ssh.sftp.remote_selected.insert(entry.path);
                                    act = ClickAct::Download;
                                }
                            } else {
                                ssh.sftp.remote_selected.clear();
                                ssh.sftp.remote_selected.insert(entry.path.clone());
                                ssh.sftp.remote_last_clicked = Some(u_idx);
                                ssh.sftp.last_click = Some((1, entry.path, Instant::now()));
                            }
                        }
                    }
                }
            }
            match act {
                ClickAct::SelectOnly | ClickAct::NavDir => sync_sftp_ui(&app, &s),
                ClickAct::Upload => sftp_enqueue_upload_selected(&app, &mut s),
                ClickAct::Download => sftp_enqueue_download_selected(&app, &mut s),
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_row_double_clicked(move |pane, row_idx| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(idx) = s.active_tab_idx else { return; };
            let Some(u_idx) = usize::try_from(row_idx).ok() else { return; };
            enum DblAct { None, NavDir, Upload, Download }
            let mut act = DblAct::None;
            if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                ssh.sftp.active_pane = pane as u8;
                ssh.sftp.last_click = None;
                if pane == 0 {
                    let rows = sort_and_filter_local_ex(
                        &ssh.sftp.local_entries,
                        &ssh.sftp.local_search,
                        &ssh.sftp.local_sort,
                        ssh.sftp.show_hidden,
                    );
                    if let Some(e) = rows.get(u_idx).cloned() {
                        if e.is_dir {
                            navigate_local(&mut ssh.sftp, e.path, true);
                            if ssh.sftp.sync_browse {
                                if let Some(partner) = ssh.sftp.remote_entries.iter().find(|r| r.is_dir && r.name == e.name).cloned() {
                                    navigate_remote(&mut ssh.sftp, partner.path, true);
                                }
                            }
                            act = DblAct::NavDir;
                        } else {
                            ssh.sftp.local_selected.clear();
                            ssh.sftp.local_selected.insert(e.path);
                            act = DblAct::Upload;
                        }
                    }
                } else {
                    let rows = sort_and_filter_remote_ex(
                        &ssh.sftp.remote_entries,
                        &ssh.sftp.remote_search,
                        &ssh.sftp.remote_sort,
                        ssh.sftp.show_hidden,
                    );
                    if let Some(e) = rows.get(u_idx).cloned() {
                        if e.is_dir {
                            navigate_remote(&mut ssh.sftp, e.path, true);
                            if ssh.sftp.sync_browse {
                                if let Some(partner) = ssh.sftp.local_entries.iter().find(|l| l.is_dir && l.name == e.name).cloned() {
                                    navigate_local(&mut ssh.sftp, partner.path, true);
                                }
                            }
                            act = DblAct::NavDir;
                        } else {
                            ssh.sftp.remote_selected.clear();
                            ssh.sftp.remote_selected.insert(e.path);
                            act = DblAct::Download;
                        }
                    }
                }
            }
            match act {
                DblAct::NavDir => sync_sftp_ui(&app, &s),
                DblAct::Upload => sftp_enqueue_upload_selected(&app, &mut s),
                DblAct::Download => sftp_enqueue_download_selected(&app, &mut s),
                DblAct::None => {}
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_clear_selection(move |pane| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp.active_pane = pane as u8;
                    if pane == 0 {
                        ssh.sftp.local_selected.clear();
                    } else {
                        ssh.sftp.remote_selected.clear();
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_drag_drop_transfer(move |src_pane, src_idx| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let Some(idx) = s.active_tab_idx else { return; };
            let Some(u_idx) = usize::try_from(src_idx).ok() else { return; };
            let valid = if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                ssh.sftp.active_pane = src_pane as u8;
                if src_pane == 0 {
                    let rows = sort_and_filter_local_ex(
                        &ssh.sftp.local_entries,
                        &ssh.sftp.local_search,
                        &ssh.sftp.local_sort,
                        ssh.sftp.show_hidden,
                    );
                    if let Some(entry) = rows.get(u_idx) {
                        if !entry.is_drive && !ssh.sftp.local_selected.contains(&entry.path) {
                            ssh.sftp.local_selected.clear();
                            ssh.sftp.local_selected.insert(entry.path.clone());
                        }
                        !entry.is_drive
                    } else {
                        false
                    }
                } else {
                    let rows = sort_and_filter_remote_ex(
                        &ssh.sftp.remote_entries,
                        &ssh.sftp.remote_search,
                        &ssh.sftp.remote_sort,
                        ssh.sftp.show_hidden,
                    );
                    if let Some(entry) = rows.get(u_idx) {
                        if !ssh.sftp.remote_selected.contains(&entry.path) {
                            ssh.sftp.remote_selected.clear();
                            ssh.sftp.remote_selected.insert(entry.path.clone());
                        }
                        true
                    } else {
                        false
                    }
                }
            } else {
                false
            };
            if !valid {
                return;
            }
            if src_pane == 0 {
                sftp_enqueue_upload_selected(&app, &mut s);
            } else {
                sftp_enqueue_download_selected(&app, &mut s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_upload_selected(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            sftp_enqueue_upload_selected(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_download_selected(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            sftp_enqueue_download_selected(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_delete_selected(move |pane| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                sftp_open_delete_modal_for_pane(&app, &mut s, idx, pane);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_toggle_transfer_pause(move |id| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    let tid = id.to_string();
                    if let Some(item) = ssh.sftp.transfers.iter_mut().find(|t| t.id == tid) {
                        let next_paused = item.status != "paused";
                        item.status = if next_paused { "paused" } else { "running" }.to_string();
                        if let Some(h) = &ssh.sftp.handle {
                            h.set_transfer_paused(&tid, next_paused);
                        }
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_cancel_transfer(move |id| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    let tid = id.to_string();
                    let active = ssh
                        .sftp
                        .transfers
                        .iter()
                        .find(|t| t.id == tid)
                        .is_some_and(|t| matches!(t.status.as_str(), "running" | "queued" | "paused"));
                    if active {
                        if let Some(h) = &ssh.sftp.handle {
                            h.cancel_transfer(&tid);
                        }
                    } else {
                        ssh.sftp.transfers.retain(|t| t.id != tid);
                    }
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_clear_done_transfers(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                    ssh.sftp
                        .transfers
                        .retain(|t| matches!(t.status.as_str(), "running" | "queued" | "paused"));
                }
                sync_sftp_ui(&app, &s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_prompt_confirm(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let prompt = s.sftp_prompt.clone();
            let input = app.get_sftp_prompt_input().to_string();
            let Some(idx) = s.active_tab_idx else { return; };
            match prompt {
                SftpPromptKind::NewFolder { pane, parent_dir } => {
                    let clean = match sanitize_entry_name(&input) {
                        Ok(c) => c,
                        Err(e) => {
                            app.set_sftp_prompt_error(e.to_string().into());
                            return;
                        }
                    };
                    if pane == 0 {
                        if let Err(e) = local_mkdir(&parent_dir, &clean) {
                            app.set_sftp_prompt_error(e.into());
                            return;
                        }
                        if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                            refresh_local_pane(&mut ssh.sftp);
                        }
                        push_toast(&app, &mut s, "ok", format!("Created local folder '{clean}'."));
                    } else if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(idx) {
                        if let Some(h) = &ssh.sftp.handle {
                            h.request_mkdir(&parent_dir, &clean);
                        }
                    }
                    s.sftp_prompt = SftpPromptKind::None;
                    app.set_show_sftp_prompt_modal(false);
                    sync_sftp_ui(&app, &s);
                }
                SftpPromptKind::Rename { pane, path, parent_dir } => {
                    let clean = match sanitize_entry_name(&input) {
                        Ok(c) => c,
                        Err(e) => {
                            app.set_sftp_prompt_error(e.to_string().into());
                            return;
                        }
                    };
                    if pane == 0 {
                        if let Err(e) = local_rename(&path, &clean) {
                            app.set_sftp_prompt_error(e.into());
                            return;
                        }
                        if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                            refresh_local_pane(&mut ssh.sftp);
                        }
                        push_toast(&app, &mut s, "ok", format!("Renamed to '{clean}'."));
                    } else if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get(idx) {
                        if let Some(h) = &ssh.sftp.handle {
                            h.request_rename(&parent_dir, &path, &clean);
                        }
                    }
                    s.sftp_prompt = SftpPromptKind::None;
                    app.set_show_sftp_prompt_modal(false);
                    sync_sftp_ui(&app, &s);
                }
                SftpPromptKind::Delete { pane, parent_dir, items } => {
                    let raw: Vec<(String, bool)> =
                        items.into_iter().map(|(p, d, _)| (p, d)).collect();
                    if pane == 0 {
                        let tab_id = s.tabs[idx].tab_id.clone();
                        let tx = s.bg_job_tx.clone();
                        s.rt().spawn_blocking(move || {
                            let result = local_delete_batch(&raw);
                            let _ = tx.send(BgJobResult::LocalDelete { tab_id, result });
                        });
                    } else if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(idx) {
                        ssh.sftp.remote_selected.clear();
                        if let Some(h) = &ssh.sftp.handle {
                            h.request_delete_batch(&parent_dir, raw);
                        }
                    }
                    s.sftp_prompt = SftpPromptKind::None;
                    app.set_show_sftp_prompt_modal(false);
                    sync_sftp_ui(&app, &s);
                }
                SftpPromptKind::Overwrite { is_upload, items, target_dir } => {
                    s.sftp_prompt = SftpPromptKind::None;
                    app.set_show_sftp_prompt_modal(false);
                    sftp_dispatch_transfers(&app, &mut s, idx, is_upload, &target_dir, items);
                }
                SftpPromptKind::None => {
                    app.set_show_sftp_prompt_modal(false);
                }
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_broadcast(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            toggle_broadcast_bar(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_set_broadcast_mode(move |live| {
            let Some(app) = app_weak.upgrade() else { return; };
            {
                let mut s = st.borrow_mut();
                s.broadcast.live_mode = live;
                s.broadcast.paused = false;
                sync_broadcast_props(&app, &s);
            }
            if live {
                app.invoke_focus_active_stage();
            } else {
                app.invoke_focus_broadcast_input();
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_broadcast_paused(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.broadcast.paused = !s.broadcast.paused;
            sync_broadcast_props(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_toggle_broadcast_target(move |tab_id| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let tid = tab_id.as_str();
            let connected = s
                .tabs
                .iter()
                .any(|t| t.tab_id == tid && t.is_ssh_like() && t.status_kind == 2);
            if s.broadcast.selected_tab_ids.contains(tid) {
                s.broadcast.selected_tab_ids.remove(tid);
            } else if connected {
                s.broadcast.selected_tab_ids.insert(tid.to_string());
            }
            enforce_broadcast_live_mode_safety(&mut s);
            refresh_tabs_model(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_broadcast_select_preset(move |preset| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            match preset.as_str() {
                "all" => {
                    s.broadcast.selected_tab_ids = s
                        .tabs
                        .iter()
                        .filter(|t| is_broadcast_default_eligible(t))
                        .map(|t| t.tab_id.clone())
                        .collect();
                }
                "active" => {
                    let active_id = s
                        .active_tab_idx
                        .and_then(|i| s.tabs.get(i))
                        .filter(|t| is_broadcast_default_eligible(t))
                        .map(|t| t.tab_id.clone());
                    s.broadcast.selected_tab_ids.clear();
                    if let Some(tid) = active_id {
                        s.broadcast.selected_tab_ids.insert(tid);
                    }
                }
                "none" => {
                    s.broadcast.selected_tab_ids.clear();
                }
                "split" => {
                    select_broadcast_split_targets(&app, &mut s);
                }
                _ => {}
            }
            enforce_broadcast_live_mode_safety(&mut s);
            refresh_tabs_model(&app, &s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_broadcast_send_command(move |cmd| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            broadcast_send_command(&app, &mut s, cmd.as_str());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_broadcast_send_interrupt(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            broadcast_send_interrupt(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_broadcast_history_nav(move |dir| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            broadcast_history_step(&app, &mut s, dir);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_edit_selected_remote(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if let Some(idx) = s.active_tab_idx {
                sftp_open_edit_for_active(&app, &mut s, idx);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_save(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            sftp_editor_save_requested(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_reload(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            sftp_editor_reload_requested(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_close(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            sftp_editor_request_close(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_discard(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            sftp_editor_confirm_discard(&app, &mut s);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_toggle_wrap(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let next = !app.get_sftp_editor_word_wrap();
            app.set_sftp_editor_word_wrap(next);
            s.sftp_editor.doc.word_wrap = next;
            let (pw, ph, scale) = sftp_editor_canvas_phys(&app, &s);
            let lay = s.sftp_editor.layout(pw, ph, scale);
            s.sftp_editor
                .doc
                .ensure_cursor_visible(lay.visible_rows, lay.text_cols);
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(&app, &mut s, Instant::now());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_toggle_fullscreen(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            let next = !app.get_sftp_editor_fullscreen();
            app.set_sftp_editor_fullscreen(next);
            s.sftp_editor.needs_redraw = true;
            drop(s);
            app.invoke_focus_sftp_editor();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_toggle_find(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if app.get_sftp_editor_find_open() {
                app.set_sftp_editor_find_open(false);
                s.sftp_editor.doc.set_find_query("");
                app.set_sftp_editor_find_count("".into());
                s.sftp_editor.needs_redraw = true;
                render_sftp_editor_if_needed(&app, &mut s, Instant::now());
                drop(s);
                app.invoke_focus_sftp_editor();
            } else {
                sftp_editor_open_find(&app, &mut s);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_find_changed(move |q| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            s.sftp_editor.doc.set_find_query(q.as_str());
            if let Some(&(l, c, len)) = s
                .sftp_editor
                .doc
                .active_match_idx
                .and_then(|i| s.sftp_editor.doc.find_matches.get(i))
            {
                s.sftp_editor.doc.anchor = Some(EditorPos { line: l, col: c });
                s.sftp_editor.doc.cursor = EditorPos { line: l, col: c + len };
                let (pw, ph, scale) = sftp_editor_canvas_phys(&app, &s);
                let lay = s.sftp_editor.layout(pw, ph, scale);
                s.sftp_editor
                    .doc
                    .ensure_cursor_visible(lay.visible_rows, lay.text_cols);
            }
            app.set_sftp_editor_find_count(s.sftp_editor.doc.find_status_text().into());
            app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(&app, &mut s, Instant::now());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_find_next(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if s.sftp_editor.doc.find_next() {
                let (pw, ph, scale) = sftp_editor_canvas_phys(&app, &s);
                let lay = s.sftp_editor.layout(pw, ph, scale);
                s.sftp_editor
                    .doc
                    .ensure_cursor_visible(lay.visible_rows, lay.text_cols);
            }
            app.set_sftp_editor_find_count(s.sftp_editor.doc.find_status_text().into());
            app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(&app, &mut s, Instant::now());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_find_prev(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if s.sftp_editor.doc.find_prev() {
                let (pw, ph, scale) = sftp_editor_canvas_phys(&app, &s);
                let lay = s.sftp_editor.layout(pw, ph, scale);
                s.sftp_editor
                    .doc
                    .ensure_cursor_visible(lay.visible_rows, lay.text_cols);
            }
            app.set_sftp_editor_find_count(s.sftp_editor.doc.find_status_text().into());
            app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(&app, &mut s, Instant::now());
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_find_close(move || {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            app.set_sftp_editor_find_open(false);
            s.sftp_editor.doc.set_find_query("");
            app.set_sftp_editor_find_count("".into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(&app, &mut s, Instant::now());
            drop(s);
            app.invoke_focus_sftp_editor();
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_pointer_down(move |lx, ly, _btn| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if s.sftp_editor.loading {
                return;
            }
            let (pw, ph, scale) = sftp_editor_canvas_phys(&app, &s);
            if s.sftp_editor.renderer.is_on_vertical_scrollbar(lx, pw, scale) {
                let lay = s.sftp_editor.layout(pw, ph, scale);
                let ratio = (ly * scale) / (ph.max(1) as f32);
                s.sftp_editor
                    .doc
                    .scroll_to_ratio(ratio, lay.visible_rows, lay.text_cols);
                s.sftp_editor.dragging_scrollbar = true;
                s.sftp_editor.dragging_selection = false;
                s.sftp_editor.needs_redraw = true;
                render_sftp_editor_if_needed(&app, &mut s, Instant::now());
                return;
            }

            let now = Instant::now();
            let same_spot = (lx - s.sftp_editor.last_click_pos.0).abs() <= 6.0
                && (ly - s.sftp_editor.last_click_pos.1).abs() <= 6.0;
            let rapid = s
                .sftp_editor
                .last_click_at
                .is_some_and(|t| now.duration_since(t) <= Duration::from_millis(420));
            let streak = if same_spot && rapid {
                (s.sftp_editor.click_streak % 3) + 1
            } else {
                1
            };
            s.sftp_editor.click_streak = streak;
            s.sftp_editor.last_click_at = Some(now);
            s.sftp_editor.last_click_pos = (lx, ly);

            let pos = s.sftp_editor.pixel_to_pos(lx, ly, pw, ph, scale);
            let shift = s.modifiers.shift_key();
            if streak == 2 {
                s.sftp_editor.doc.select_word_at(pos);
            } else if streak == 3 {
                s.sftp_editor.doc.select_line_at(pos.line);
            } else {
                s.sftp_editor.doc.set_cursor(pos, shift);
            }
            s.sftp_editor.dragging_selection = streak == 1;
            s.sftp_editor.dragging_scrollbar = false;
            s.sftp_editor.drag_pointer = Some((lx, ly));
            s.sftp_editor.blink_start = Some(now);
            app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(&app, &mut s, now);
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_pointer_move(move |lx, ly| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if s.sftp_editor.loading {
                return;
            }
            let (pw, ph, scale) = sftp_editor_canvas_phys(&app, &s);
            if s.sftp_editor.dragging_scrollbar {
                let lay = s.sftp_editor.layout(pw, ph, scale);
                let ratio = (ly * scale) / (ph.max(1) as f32);
                s.sftp_editor
                    .doc
                    .scroll_to_ratio(ratio, lay.visible_rows, lay.text_cols);
                s.sftp_editor.needs_redraw = true;
                render_sftp_editor_if_needed(&app, &mut s, Instant::now());
                return;
            }
            if !s.sftp_editor.dragging_selection {
                return;
            }
            s.sftp_editor.drag_pointer = Some((lx, ly));
            let clamped_y = ly.clamp(0.0, app.get_sftp_editor_canvas_h().max(1.0));
            let clamped_x = lx.max(0.0);
            let pos = s.sftp_editor.pixel_to_pos(clamped_x, clamped_y, pw, ph, scale);
            s.sftp_editor.doc.set_cursor(pos, true);
            app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(&app, &mut s, Instant::now());
        });
    }

    {
        let st = Rc::clone(state);
        app.on_sftp_editor_pointer_up(move || {
            let mut s = st.borrow_mut();
            s.sftp_editor.dragging_selection = false;
            s.sftp_editor.dragging_scrollbar = false;
            s.sftp_editor.drag_pointer = None;
            s.sftp_editor.last_auto_scroll_at = None;
        });
    }

    {
        let app_weak = app.as_weak();
        let st = Rc::clone(state);
        app.on_sftp_editor_scroll(move |dx, dy| {
            let Some(app) = app_weak.upgrade() else { return; };
            let mut s = st.borrow_mut();
            if s.sftp_editor.loading {
                return;
            }
            let (pw, ph, scale) = sftp_editor_canvas_phys(&app, &s);
            let lay = s.sftp_editor.layout(pw, ph, scale);
            let d_rows: isize = if dy.abs() > 0.1 {
                if dy > 0.0 { -3 } else { 3 }
            } else {
                0
            };
            let d_cols: isize = if dx.abs() > 0.1 {
                if dx > 0.0 { -4 } else { 4 }
            } else {
                0
            };
            s.sftp_editor
                .doc
                .scroll_by(d_rows, d_cols, lay.visible_rows, lay.text_cols);
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(&app, &mut s, Instant::now());
        });
    }
}

fn format_copy_toast_message(text: &str) -> String {
    let chars = text.chars().count();
    let lines = text.lines().count().max(1);
    if lines > 1 {
        format!("Copied {lines} lines ({chars} characters) to clipboard.")
    } else if chars == 1 {
        "Copied 1 character to clipboard.".to_string()
    } else {
        format!("Copied {chars} characters to clipboard.")
    }
}

fn copy_terminal_text_with_toast(app: &AppWindow, s: &mut AppState, text: &str) {
    if text.is_empty() {
        return;
    }
    match s.clipboard.set_text(text) {
        Ok(()) => {
            let msg = format_copy_toast_message(text);
            app.set_status_text(msg.as_str().into());
            push_toast(app, s, "ok", msg);
        }
        Err(e) => {
            let msg = e.to_string();
            app.set_status_text(msg.as_str().into());
            push_toast(app, s, "err", msg);
        }
    }
}

fn sync_broadcast_props(app: &AppWindow, s: &AppState) {
    let mut targets = Vec::new();
    let mut selected_count = 0i32;
    let mut total_count = 0i32;
    for tab in &s.tabs {
        if !tab.is_ssh_like() {
            continue;
        }
        let connected = tab.status_kind == 2;
        if connected {
            total_count += 1;
        }
        let selected = connected && s.broadcast.selected_tab_ids.contains(&tab.tab_id);
        if selected {
            selected_count += 1;
        }
        let host = if tab.session.conn_type.eq_ignore_ascii_case("serial") {
            tab.session.serial_port.clone()
        } else if tab.session.port != 22 {
            format!("{}:{}", tab.session.host, tab.session.port)
        } else {
            tab.session.host.clone()
        };
        targets.push(BroadcastTargetRow {
            tab_id: tab.tab_id.as_str().into(),
            title: tab.session.name.as_str().into(),
            host: host.into(),
            status_kind: tab.status_kind,
            selected,
            connected,
        });
    }
    let active_is_target = s
        .active_tab_idx
        .and_then(|i| s.tabs.get(i))
        .is_some_and(|t| {
            t.is_ssh_like() && t.status_kind == 2 && s.broadcast.selected_tab_ids.contains(&t.tab_id)
        });
    app.set_broadcast_open(s.broadcast.open);
    app.set_broadcast_live_mode(s.broadcast.live_mode);
    app.set_broadcast_paused(s.broadcast.paused);
    app.set_broadcast_targets(ModelRc::new(VecModel::from(targets)));
    app.set_broadcast_selected_count(selected_count);
    app.set_broadcast_total_count(total_count);
    app.set_active_tab_is_broadcast_target(active_is_target);
}

fn is_broadcast_default_eligible(t: &TabRuntime) -> bool {
    t.status_kind == 2
        && matches!(
            t.session.conn_type.to_ascii_lowercase().as_str(),
            "ssh" | "telnet"
        )
}

fn enforce_broadcast_live_mode_safety(s: &mut AppState) {
    if s.broadcast.live_mode && collect_selected_broadcast_indices(s).len() <= 1 {
        s.broadcast.live_mode = false;
    }
}

fn toggle_broadcast_bar(app: &AppWindow, s: &mut AppState) {
    let next = !s.broadcast.open;
    s.broadcast.open = next;
    if next {
        s.broadcast.paused = false;
        let has_valid = s.tabs.iter().any(|t| {
            t.is_ssh_like() && t.status_kind == 2 && s.broadcast.selected_tab_ids.contains(&t.tab_id)
        });
        if !has_valid {
            s.broadcast.selected_tab_ids.clear();
            if let Some(active_tid) = s
                .active_tab_idx
                .and_then(|i| s.tabs.get(i))
                .filter(|t| is_broadcast_default_eligible(t))
                .map(|t| t.tab_id.clone())
            {
                s.broadcast.selected_tab_ids.insert(active_tid);
            }
        }
        enforce_broadcast_live_mode_safety(s);
    } else {
        app.set_broadcast_targets_open(false);
    }
    s.force_ssh_redraw = true;
    s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(40));
    refresh_tabs_model(app, s);
    if next && !s.broadcast.live_mode {
        app.invoke_focus_broadcast_input();
    } else if !next {
        app.invoke_focus_active_stage();
    }
}

fn collect_selected_broadcast_indices(s: &AppState) -> Vec<usize> {
    s.tabs
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            t.is_ssh_like() && t.status_kind == 2 && s.broadcast.selected_tab_ids.contains(&t.tab_id)
        })
        .map(|(idx, _)| idx)
        .collect()
}

fn broadcast_history_navigate(
    history: &[String],
    history_idx: &mut Option<usize>,
    dir: i32,
) -> Option<String> {
    if history.is_empty() {
        return None;
    }
    if dir < 0 {
        let next_idx = match *history_idx {
            None => history.len() - 1,
            Some(i) => i.saturating_sub(1),
        };
        *history_idx = Some(next_idx);
        return history.get(next_idx).cloned();
    }
    if dir > 0 {
        return match *history_idx {
            None => None,
            Some(i) if i + 1 < history.len() => {
                *history_idx = Some(i + 1);
                history.get(i + 1).cloned()
            }
            Some(_) => {
                *history_idx = None;
                Some(String::new())
            }
        };
    }
    None
}

fn broadcast_history_step(app: &AppWindow, s: &mut AppState, dir: i32) {
    if let Some(next_cmd) =
        broadcast_history_navigate(&s.broadcast.history, &mut s.broadcast.history_idx, dir)
    {
        app.set_broadcast_cmd_text(next_cmd.into());
    }
}

fn broadcast_send_command(app: &AppWindow, s: &mut AppState, raw_cmd: &str) {
    let cmd = raw_cmd.trim_end_matches(['\r', '\n']);
    if cmd.is_empty() {
        return;
    }
    let targets = collect_selected_broadcast_indices(s);
    if targets.is_empty() {
        push_toast(
            app,
            s,
            "warn",
            "No connected target tabs selected for broadcast.",
        );
        return;
    }
    let normalized = normalize_terminal_line_endings(cmd);
    let payload = format!("{normalized}\r").into_bytes();
    for idx in &targets {
        send_bytes_to_tab(s, *idx, payload.clone());
    }
    if s.broadcast.history.last().map(String::as_str) != Some(cmd) {
        s.broadcast.history.push(cmd.to_string());
        if s.broadcast.history.len() > 50 {
            let excess = s.broadcast.history.len() - 50;
            s.broadcast.history.drain(..excess);
        }
    }
    s.broadcast.history_idx = None;
    app.set_broadcast_cmd_text("".into());
    let msg = format!("Broadcast command sent to {} tab(s).", targets.len());
    app.set_status_text(msg.as_str().into());
    push_toast(app, s, "ok", msg);
}

fn broadcast_send_interrupt(app: &AppWindow, s: &mut AppState) {
    let targets = collect_selected_broadcast_indices(s);
    if targets.is_empty() {
        push_toast(
            app,
            s,
            "warn",
            "No connected target tabs selected for broadcast.",
        );
        return;
    }
    for idx in &targets {
        send_bytes_to_tab(s, *idx, vec![0x03]);
    }
    let msg = format!("Sent Ctrl+C interrupt to {} tab(s).", targets.len());
    app.set_status_text(msg.as_str().into());
    push_toast(app, s, "info", msg);
}

fn send_live_or_active_bytes(s: &mut AppState, active_idx: usize, bytes: Vec<u8>) {
    let active_in_broadcast = s.broadcast.open
        && s.broadcast.live_mode
        && !s.broadcast.paused
        && s.tabs.get(active_idx).is_some_and(|t| {
            t.is_ssh_like() && t.status_kind == 2 && s.broadcast.selected_tab_ids.contains(&t.tab_id)
        });
    if active_in_broadcast {
        let targets = collect_selected_broadcast_indices(s);
        if !targets.is_empty() {
            for idx in targets {
                send_bytes_to_tab(s, idx, bytes.clone());
            }
            return;
        }
    }
    send_bytes_to_tab(s, active_idx, bytes);
}

fn blank_split_slot(slot_idx: i32) -> SplitPaneSlot {
    SplitPaneSlot {
        slot_idx,
        tab_id: "".into(),
        title: "".into(),
        host: "".into(),
        status_kind: 0,
        visible_pane: false,
        focused: false,
        broadcast_target: false,
        zoomed: false,
        fx: 0.0,
        fy: 0.0,
        fw: 0.5,
        fh: 0.5,
        pane_opacity: 0.0,
        cursor_visible: false,
        cursor_x: 0.0,
        cursor_y: 0.0,
        cursor_w: 8.0,
        cursor_h: 16.0,
        cursor_color: slint::Color::from_rgb_u8(107, 143, 255),
    }
}

fn set_split_image(app: &AppWindow, slot: usize, img: Image) {
    match slot {
        0 => app.set_split_img_0(img),
        1 => app.set_split_img_1(img),
        2 => app.set_split_img_2(img),
        3 => app.set_split_img_3(img),
        4 => app.set_split_img_4(img),
        5 => app.set_split_img_5(img),
        _ => {}
    }
}

fn get_split_image(app: &AppWindow, slot: usize) -> Image {
    match slot {
        0 => app.get_split_img_0(),
        1 => app.get_split_img_1(),
        2 => app.get_split_img_2(),
        3 => app.get_split_img_3(),
        4 => app.get_split_img_4(),
        5 => app.get_split_img_5(),
        _ => Image::default(),
    }
}

fn split_slot_tab_index(s: &AppState, slot_idx: i32) -> Option<usize> {
    let tid = s.split.pane_tab_ids.get(usize::try_from(slot_idx).ok()?)?;
    s.tabs.iter().position(|t| t.tab_id == *tid)
}

fn tab_display_host(tab: &TabRuntime) -> String {
    if tab.session.conn_type.eq_ignore_ascii_case("serial") {
        tab.session.serial_port.clone()
    } else if tab.session.port != 22 && tab.session.port != 23 {
        format!("{}:{}", tab.session.host, tab.session.port)
    } else {
        tab.session.host.clone()
    }
}

fn split_stage_logical_size(app: &AppWindow) -> (f32, f32) {
    let w = app.get_stage_w().max(320.0);
    let mut h = app.get_stage_h().max(240.0);
    if app.get_broadcast_open()
        && !app.get_sftp_open()
        && !app.get_active_tab_is_rdp()
        && !app.get_active_tab_is_vnc()
    {
        h = (h - 44.0).max(120.0);
    }
    (w, h)
}

fn split_pane_phys_for_slot(app: &AppWindow, s: &AppState, slot_idx: usize) -> (u32, u32) {
    let (stage_w, stage_h) = split_stage_logical_size(app);
    let count = s.split.pane_tab_ids.len();
    let rects = compute_split_rects(count, s.split.preset);
    let tid = s.split.pane_tab_ids.get(slot_idx).map(String::as_str);
    let rect = if tid.is_some() && s.split.zoomed_tab_id.as_deref() == tid {
        SplitRect { x: 0.0, y: 0.0, w: 1.0, h: 1.0 }
    } else {
        rects.get(slot_idx).copied().unwrap_or(SplitRect { x: 0.0, y: 0.0, w: 1.0, h: 1.0 })
    };
    pane_canvas_physical_size(stage_w, stage_h, rect, app.window().scale_factor().max(0.5))
}

fn sync_split_slots_only(app: &AppWindow, s: &AppState) {
    sync_split_slots_internal(app, s, false);
}

fn sync_split_slots_internal(app: &AppWindow, s: &AppState, enter_from_single: bool) {
    let candidates: Vec<SplitCandidateRow> = s
        .tabs
        .iter()
        .filter(|t| t.is_ssh_like())
        .map(|t| SplitCandidateRow {
            tab_id: t.tab_id.as_str().into(),
            title: t.session.name.as_str().into(),
            host: tab_display_host(t).into(),
            status_kind: t.status_kind,
            in_split: s.split.contains(&t.tab_id),
        })
        .collect();
    app.set_split_candidates(ModelRc::new(VecModel::from(candidates)));

    let is_active_ui = s.split.active || s.split.exiting_until.is_some();
    app.set_split_active(is_active_ui);
    app.set_split_preset(s.split.preset.as_str().into());
    app.set_split_pane_count(s.split.pane_tab_ids.len() as i32);
    app.set_split_has_zoom(s.split.zoomed_tab_id.is_some());

    let active_tid = s
        .active_tab_idx
        .and_then(|i| s.tabs.get(i))
        .map(|t| t.tab_id.as_str());
    let exiting = s.split.exiting_until.is_some();
    let count = s.split.pane_tab_ids.len().min(MAX_SPLIT_PANES);
    let rects = compute_split_rects(count, s.split.preset);
    let focused_exit_idx = active_tid
        .and_then(|tid| s.split.pane_tab_ids.iter().position(|id| id == tid))
        .unwrap_or(0);

    for slot_idx in 0..MAX_SPLIT_PANES {
        let mut row = s
            .split_slots_model
            .row_data(slot_idx)
            .unwrap_or_else(|| blank_split_slot(slot_idx as i32));
        if !is_active_ui || slot_idx >= count {
            if row.visible_pane || row.pane_opacity != 0.0 || !row.tab_id.is_empty() {
                s.split_slots_model
                    .set_row_data(slot_idx, blank_split_slot(slot_idx as i32));
            }
            continue;
        }
        let tid = &s.split.pane_tab_ids[slot_idx];
        let Some(tab) = s.tabs.iter().find(|t| t.tab_id == *tid) else {
            s.split_slots_model
                .set_row_data(slot_idx, blank_split_slot(slot_idx as i32));
            continue;
        };
        let target = rects.get(slot_idx).copied().unwrap_or(SplitRect {
            x: 0.0,
            y: 0.0,
            w: 1.0,
            h: 1.0,
        });
        let (fx, fy, fw, fh, pane_opacity, visible_pane, zoomed) = if exiting {
            if slot_idx == focused_exit_idx {
                (0.0, 0.0, 1.0, 1.0, 1.0, true, false)
            } else {
                let inset = 0.05;
                (
                    target.x + target.w * inset,
                    target.y + target.h * inset,
                    target.w * (1.0 - inset * 2.0),
                    target.h * (1.0 - inset * 2.0),
                    0.0,
                    false,
                    false,
                )
            }
        } else if enter_from_single {
            if slot_idx == 0 {
                (0.0, 0.0, 1.0, 1.0, 1.0, true, false)
            } else {
                let inset = 0.06;
                (
                    target.x + target.w * inset,
                    target.y + target.h * inset,
                    target.w * (1.0 - inset * 2.0),
                    target.h * (1.0 - inset * 2.0),
                    0.0,
                    true,
                    false,
                )
            }
        } else if let Some(zoom_id) = s.split.zoomed_tab_id.as_deref() {
            if zoom_id == tid {
                (0.0, 0.0, 1.0, 1.0, 1.0, true, true)
            } else {
                (target.x, target.y, target.w, target.h, 0.0, false, false)
            }
        } else {
            (target.x, target.y, target.w, target.h, 1.0, true, false)
        };

        row.slot_idx = slot_idx as i32;
        row.tab_id = tid.as_str().into();
        row.title = tab.session.name.as_str().into();
        row.host = tab_display_host(tab).into();
        row.status_kind = tab.status_kind;
        row.visible_pane = visible_pane;
        row.focused = active_tid == Some(tid.as_str());
        row.broadcast_target = tab.status_kind == 2 && s.broadcast.selected_tab_ids.contains(tid);
        row.zoomed = zoomed;
        row.fx = fx;
        row.fy = fy;
        row.fw = fw;
        row.fh = fh;
        row.pane_opacity = pane_opacity;
        if let TabBackend::Ssh(ssh) = &tab.backend {
            let (cv, cx, cy, cw, ch, rgb) = ssh.last_cursor_overlay;
            row.cursor_visible = cv && !exiting;
            if cv {
                row.cursor_x = (cx as f32) / 10.0;
                row.cursor_y = (cy as f32) / 10.0;
                row.cursor_w = (cw as f32) / 10.0;
                row.cursor_h = (ch as f32) / 10.0;
                row.cursor_color = slint::Color::from_rgb_u8(rgb[0], rgb[1], rgb[2]);
            }
        }
        s.split_slots_model.set_row_data(slot_idx, row);
    }
}

fn sync_split_ui(app: &AppWindow, s: &mut AppState, instant_enter_from_single: bool) {
    let valid_ids: HashSet<String> = s
        .tabs
        .iter()
        .filter(|t| t.is_ssh_like())
        .map(|t| t.tab_id.clone())
        .collect();
    s.split.pane_tab_ids.retain(|id| valid_ids.contains(id));
    if s.split.zoomed_tab_id.as_deref().is_some_and(|z| !s.split.contains(z)) {
        s.split.zoomed_tab_id = None;
    }
    if s.split.active && s.split.exiting_until.is_none() && s.split.pane_tab_ids.len() < 2 {
        s.split.active = false;
        s.split.pane_tab_ids.clear();
        s.split.zoomed_tab_id = None;
        s.force_ssh_redraw = true;
    }
    sync_split_slots_internal(app, s, instant_enter_from_single);
}

fn enter_split_view(app: &AppWindow, s: &mut AppState, mut pane_ids: Vec<String>) {
    pane_ids.truncate(MAX_SPLIT_PANES);
    if pane_ids.len() < 2 {
        push_toast(app, s, "info", "Open at least 2 SSH/Telnet/Serial tabs to split.");
        return;
    }
    if let Some(active_tid) = s
        .active_tab_idx
        .and_then(|i| s.tabs.get(i))
        .filter(|t| t.is_ssh_like())
        .map(|t| t.tab_id.clone())
    {
        if let Some(pos) = pane_ids.iter().position(|id| id == &active_tid) {
            if pos != 0 {
                pane_ids.swap(0, pos);
            }
        }
    }
    if !app.get_sftp_open() && !app.get_active_tab_is_rdp() && !app.get_active_tab_is_vnc() {
        set_split_image(app, 0, app.get_ssh_image());
    }
    s.split.active = true;
    s.split.exiting_until = None;
    s.split.zoomed_tab_id = None;
    s.split.pane_tab_ids = pane_ids;
    for tab in &mut s.tabs {
        if s.split.contains(&tab.tab_id) {
            if let TabBackend::Ssh(ssh) = &mut tab.backend {
                ssh.last_rendered_gen = u64::MAX;
                ssh.last_pane_phys = (0, 0);
            }
        }
    }
    if app.get_reduced_motion_enabled() {
        s.split.pending_layout_commit = None;
        s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(30));
        sync_split_ui(app, s, false);
    } else {
        s.split.pending_layout_commit = Some(Instant::now() + Duration::from_millis(16));
        s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(245));
        s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(250));
        sync_split_ui(app, s, true);
    }
    s.force_ssh_redraw = true;
    app.set_status_text(
        format!("Split View enabled ({} panes).", s.split.pane_tab_ids.len()).into(),
    );
}

fn begin_exit_split_view(app: &AppWindow, s: &mut AppState) {
    if !s.split.active || s.split.exiting_until.is_some() {
        return;
    }
    app.set_split_popover_open(false);
    s.split.zoomed_tab_id = None;
    s.split.pending_layout_commit = None;
    if app.get_reduced_motion_enabled() {
        complete_exit_split_view(app, s);
        return;
    }
    let now = Instant::now();
    s.split.exiting_until = Some(now + Duration::from_millis(225));
    s.suppress_resize_until = Some(now + Duration::from_millis(245));
    s.pending_resize_deadline = Some(now + Duration::from_millis(250));
    if let Some(active_tid) = s
        .active_tab_idx
        .and_then(|i| s.tabs.get(i))
        .map(|t| t.tab_id.clone())
        .filter(|tid| s.split.contains(tid))
        .or_else(|| s.split.pane_tab_ids.first().cloned())
    {
        let (stage_w, stage_h) = split_stage_logical_size(app);
        let scale = app.window().scale_factor().max(0.5);
        let full_rect = SplitRect { x: 0.0, y: 0.0, w: 1.0, h: 1.0 };
        let (pw, ph) = pane_canvas_physical_size(stage_w, stage_h, full_rect, scale);
        let (p_cols, p_rows) = s.term_renderer.grid_dimensions_for_pixels(pw, ph, scale);
        if let Some(tab) = s.tabs.iter_mut().find(|t| t.tab_id == active_tid) {
            if let TabBackend::Ssh(ssh) = &mut tab.backend {
                ssh.engine.resize(p_cols, p_rows);
                if let Some(h) = &ssh.handle {
                    h.resize(p_cols as u32, p_rows as u32);
                }
                ssh.last_pane_phys = (0, 0);
                ssh.last_rendered_gen = u64::MAX;
            }
        }
        s.force_ssh_redraw = true;
    }
    sync_split_ui(app, s, false);
}

fn complete_exit_split_view(app: &AppWindow, s: &mut AppState) {
    if !app.get_sftp_open() && !app.get_active_tab_is_rdp() && !app.get_active_tab_is_vnc() {
        let focused_slot = s
            .active_tab_idx
            .and_then(|i| s.tabs.get(i))
            .and_then(|t| s.split.pane_tab_ids.iter().position(|id| id == &t.tab_id))
            .unwrap_or(0);
        let img = get_split_image(app, focused_slot);
        if img.size().width > 0 && img.size().height > 0 {
            app.set_ssh_image(img);
        }
    }
    s.split.active = false;
    s.split.exiting_until = None;
    s.split.pending_layout_commit = None;
    s.split.zoomed_tab_id = None;
    s.split.pane_tab_ids.clear();
    s.last_ssh_grid = (0, 0);
    s.force_ssh_redraw = true;
    s.last_rendered_tab_id.clear();
    s.last_rendered_ssh_gen = u64::MAX;
    sync_split_ui(app, s, false);
    apply_stage_resize(app, s);
    app.set_status_text("Split View closed.".into());
    app.invoke_focus_active_stage();
}

fn activate_auto_split(app: &AppWindow, s: &mut AppState) {
    let mut ids: Vec<String> = Vec::new();
    if let Some(active_tid) = s
        .active_tab_idx
        .and_then(|i| s.tabs.get(i))
        .filter(|t| t.is_ssh_like())
        .map(|t| t.tab_id.clone())
    {
        ids.push(active_tid);
    }
    for t in &s.tabs {
        if t.is_ssh_like() && !ids.contains(&t.tab_id) {
            ids.push(t.tab_id.clone());
            if ids.len() >= MAX_SPLIT_PANES {
                break;
            }
        }
    }
    if ids.len() < 2 {
        app.set_split_popover_open(true);
        push_toast(app, s, "info", "Open at least 2 SSH/Telnet/Serial tabs to split.");
        return;
    }
    enter_split_view(app, s, ids);
}

fn toggle_split_view_internal(app: &AppWindow, s: &mut AppState) {
    if s.split.active {
        begin_exit_split_view(app, s);
    } else {
        activate_auto_split(app, s);
    }
}

fn toggle_split_candidate_internal(app: &AppWindow, s: &mut AppState, tab_id: &str) {
    let is_ssh = s
        .tabs
        .iter()
        .any(|t| t.tab_id == tab_id && t.is_ssh_like());
    if !is_ssh {
        return;
    }
    if s.split.active {
        if s.split.contains(tab_id) {
            remove_split_pane_internal(app, s, tab_id);
        } else if s.split.add_tab(tab_id.to_string()) {
            s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(245));
            s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(250));
            s.force_ssh_redraw = true;
            sync_split_ui(app, s, false);
        } else {
            push_toast(app, s, "warn", "Split View supports up to 6 panes.");
        }
    } else {
        let mut ids = Vec::new();
        if let Some(active_tid) = s
            .active_tab_idx
            .and_then(|i| s.tabs.get(i))
            .filter(|t| t.is_ssh_like())
            .map(|t| t.tab_id.clone())
        {
            ids.push(active_tid);
        }
        if !ids.iter().any(|id| id == tab_id) {
            ids.push(tab_id.to_string());
        }
        enter_split_view(app, s, ids);
    }
}

fn remove_split_pane_internal(app: &AppWindow, s: &mut AppState, tab_id: &str) {
    if !s.split.active {
        return;
    }
    let need_exit = s.split.remove_tab(tab_id);
    if need_exit {
        if let Some(rem_tid) = s.split.pane_tab_ids.first().cloned() {
            if let Some(rem_idx) = s.tabs.iter().position(|t| t.tab_id == rem_tid) {
                select_tab_internal(app, s, rem_idx);
            }
        }
        begin_exit_split_view(app, s);
    } else {
        if s.active_tab_idx.and_then(|i| s.tabs.get(i)).is_some_and(|t| t.tab_id == tab_id) {
            if let Some(first_tid) = s.split.pane_tab_ids.first().cloned() {
                if let Some(first_idx) = s.tabs.iter().position(|t| t.tab_id == first_tid) {
                    select_tab_internal(app, s, first_idx);
                }
            }
        }
        s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(245));
        s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(250));
        s.force_ssh_redraw = true;
        sync_split_ui(app, s, false);
    }
}

fn open_session_in_split_internal(app: &AppWindow, s: &mut AppState, session_id: &str) {
    let Some(sess) = s.store.find_session(session_id).cloned() else {
        app.set_status_text("Session profile not found.".into());
        return;
    };
    if sess.conn_type.eq_ignore_ascii_case("rdp") || sess.conn_type.eq_ignore_ascii_case("vnc") {
        open_session_in_new_tab(app, s, sess, None);
        return;
    }
    let prev_active_tid = s
        .active_tab_idx
        .and_then(|i| s.tabs.get(i))
        .filter(|t| t.is_ssh_like())
        .map(|t| t.tab_id.clone());
    let before_len = s.tabs.len();
    open_session_in_new_tab(app, s, sess, None);
    if s.tabs.len() <= before_len {
        return;
    }
    let new_tid = s.tabs[s.tabs.len() - 1].tab_id.clone();
    if s.split.active {
        if s.split.add_tab(new_tid) {
            s.suppress_resize_until = Some(Instant::now() + Duration::from_millis(245));
            s.pending_resize_deadline = Some(Instant::now() + Duration::from_millis(250));
            s.force_ssh_redraw = true;
            sync_split_ui(app, s, false);
        } else {
            push_toast(app, s, "warn", "Split View already at max 6 panes; opened as tab.");
        }
    } else if let Some(prev) = prev_active_tid {
        if prev != new_tid {
            enter_split_view(app, s, vec![prev, new_tid]);
        }
    }
}

fn select_broadcast_split_targets(app: &AppWindow, s: &mut AppState) {
    if !s.split.active {
        return;
    }
    s.broadcast.selected_tab_ids = s
        .tabs
        .iter()
        .filter(|t| t.is_ssh_like() && t.status_kind == 2 && s.split.contains(&t.tab_id))
        .map(|t| t.tab_id.clone())
        .collect();
    refresh_tabs_model(app, s);
    let n = s.broadcast.selected_tab_ids.len();
    push_toast(
        app,
        s,
        "info",
        format!("Broadcast locked to {n} connected Split pane(s)."),
    );
}

fn render_split_panes_tick(
    app: &AppWindow,
    s: &mut AppState,
    now: Instant,
    scale: f32,
    scale_changed: bool,
    cursor_blink_on: bool,
) {
    if (app.get_display_scale() - scale).abs() > 0.001 {
        app.set_display_scale(scale);
    }
    let (stage_w, stage_h) = split_stage_logical_size(app);
    let pane_ids = s.split.pane_tab_ids.clone();
    let count = pane_ids.len().min(MAX_SPLIT_PANES);
    let rects = compute_split_rects(count, s.split.preset);
    let zoomed_id = s.split.zoomed_tab_id.clone();
    let exiting = s.split.exiting_until.is_some();
    let active_tab_idx = s.active_tab_idx;
    let find_open = app.get_find_open();
    let find_query = s.find_query.clone();
    let cursor_rgb = s.term_renderer.theme.cursor_accent_rgb();
    let slots_model = Rc::clone(&s.split_slots_model);
    let force_redraw = s.force_ssh_redraw;
    s.force_ssh_redraw = false;

    for (slot_idx, pane_tid) in pane_ids.iter().enumerate() {
        if slot_idx >= MAX_SPLIT_PANES {
            break;
        }
        if zoomed_id.as_deref().is_some_and(|z| z != pane_tid) {
            continue;
        }
        let Some(tab_idx) = s.tabs.iter().position(|t| t.tab_id == *pane_tid) else {
            continue;
        };
        let is_focused = active_tab_idx == Some(tab_idx);
        let rect = if zoomed_id.as_deref() == Some(pane_tid.as_str()) || (exiting && is_focused) {
            SplitRect { x: 0.0, y: 0.0, w: 1.0, h: 1.0 }
        } else {
            rects.get(slot_idx).copied().unwrap_or(SplitRect { x: 0.0, y: 0.0, w: 1.0, h: 1.0 })
        };
        let (pane_w, pane_h) = pane_canvas_physical_size(stage_w, stage_h, rect, scale);
        let term_renderer = &mut s.term_renderer;
        let find_matches_cache = &mut s.find_matches_cache;
        let TabRuntime {
            backend: TabBackend::Ssh(ssh),
            ..
        } = &mut s.tabs[tab_idx]
        else {
            continue;
        };
        let dirty = ssh.engine.take_dirty();
        let cur_gen = ssh.engine.generation();
        let gen_changed = cur_gen != ssh.last_rendered_gen;
        let size_changed = (pane_w, pane_h) != ssh.last_pane_phys || scale_changed;
        let blink_changed = cursor_blink_on != s.last_cursor_blink_on;
        if !(dirty || gen_changed || ssh.dragging || size_changed || force_redraw || blink_changed) {
            continue;
        }
        let snap = ssh.engine.snapshot_arc();
        let mut drag_extended = false;
        if ssh.dragging {
            if let Some((nx, ny)) = ssh.drag_pointer_norm {
                let delta = drag_autoscroll_delta(ny);
                if delta != 0
                    && now.duration_since(ssh.last_auto_scroll_at) >= Duration::from_millis(45)
                    && ((delta > 0 && snap.display_offset < snap.history_size)
                        || (delta < 0 && snap.display_offset > 0))
                {
                    ssh.engine.scroll_lines(delta);
                    ssh.last_auto_scroll_at = now;
                    drag_extended = true;
                } else if dirty || gen_changed {
                    let pt = pointer_to_grid_point(
                        term_renderer,
                        nx,
                        ny,
                        pane_w,
                        pane_h,
                        scale,
                        &snap,
                    );
                    if let Some((start, _)) = ssh.selection {
                        ssh.selection = Some((start, pt));
                        drag_extended = true;
                    }
                }
            }
        }
        if dirty || gen_changed || drag_extended || size_changed || force_redraw {
            ssh.last_rendered_gen = snap.generation;
            ssh.last_pane_phys = (pane_w, pane_h);
            let empty_matches: [(usize, usize, usize); 0] = [];
            let matches_ref: &[(usize, usize, usize)] = if is_focused && find_open && !find_query.is_empty() {
                *find_matches_cache = snap.find_matches(&find_query);
                app.set_find_count_text(format!("{} matches", find_matches_cache.len()).into());
                find_matches_cache.as_slice()
            } else {
                &empty_matches
            };
            let pix = term_renderer.render_to_pixel_buffer(
                &snap,
                pane_w,
                pane_h,
                scale,
                ssh.selection,
                matches_ref,
                false,
            );
            set_split_image(app, slot_idx, Image::from_rgba8(pix));
        }

        let overlay = term_renderer.cursor_overlay_rect(
            &snap,
            scale,
            cursor_blink_on && is_focused && !exiting,
        );
        let key = (
            overlay.visible,
            (overlay.x * 10.0).round() as i32,
            (overlay.y * 10.0).round() as i32,
            (overlay.w * 10.0).round() as i32,
            (overlay.h * 10.0).round() as i32,
            cursor_rgb,
        );
        if key != ssh.last_cursor_overlay {
            ssh.last_cursor_overlay = key;
            if let Some(mut row) = slots_model.row_data(slot_idx) {
                row.cursor_visible = overlay.visible;
                if overlay.visible {
                    row.cursor_x = overlay.x;
                    row.cursor_y = overlay.y;
                    row.cursor_w = overlay.w;
                    row.cursor_h = overlay.h;
                    row.cursor_color =
                        slint::Color::from_rgb_u8(cursor_rgb[0], cursor_rgb[1], cursor_rgb[2]);
                }
                slots_model.set_row_data(slot_idx, row);
            }
        }
    }
}

fn handle_tab_pointer_down(
    s: &mut AppState,
    tab_idx: usize,
    nx: f32,
    ny: f32,
    pw: u32,
    ph: u32,
) {
    let shift = s.modifiers.shift_key();
    let scale = s.scale_factor;
    let Some(tab) = s.tabs.get(tab_idx) else { return; };
    let TabBackend::Ssh(ssh) = &tab.backend else { return; };
    let snap = ssh.engine.snapshot_arc();
    let pt = pointer_to_grid_point(&mut s.term_renderer, nx, ny, pw, ph, scale, &snap);
    let vp_cell = s.term_renderer.pixel_to_cell(
        nx * (pw as f32) / scale,
        ny * (ph as f32) / scale,
        scale,
        &snap,
    );
    if let Some(TabRuntime {
        backend: TabBackend::Ssh(ssh_mut),
        ..
    }) = s.tabs.get_mut(tab_idx)
    {
        if shift {
            let anchor = ssh_mut
                .selection
                .map(|(a, _)| a)
                .or(ssh_mut.selection_anchor)
                .unwrap_or(pt);
            ssh_mut.selection_anchor = Some(anchor);
            ssh_mut.selection = Some((anchor, pt));
            ssh_mut.dragging = true;
            ssh_mut.drag_pointer_norm = Some((nx, ny));
            ssh_mut.last_term_click = None;
        } else {
            let click_count = match ssh_mut.last_term_click {
                Some((prev, ts, cnt))
                    if ts.elapsed() <= Duration::from_millis(450)
                        && prev.1 == pt.1
                        && prev.0.abs_diff(pt.0) <= 1 =>
                {
                    if cnt >= 3 { 1 } else { cnt + 1 }
                }
                _ => 1,
            };
            ssh_mut.last_term_click = Some((pt, Instant::now(), click_count));
            if click_count == 2 {
                let bounds = terminal_word_bounds(&snap, vp_cell.0, vp_cell.1).map(|(a, b)| {
                    (
                        (a.0, viewport_to_grid_line(a.1, snap.display_offset)),
                        (b.0, viewport_to_grid_line(b.1, snap.display_offset)),
                    )
                });
                ssh_mut.selection = bounds;
                ssh_mut.selection_anchor = bounds.map(|(a, _)| a);
                ssh_mut.dragging = false;
                ssh_mut.drag_pointer_norm = None;
            } else if click_count == 3 {
                let bounds = terminal_line_bounds(&snap, vp_cell.1).map(|(a, b)| {
                    (
                        (a.0, viewport_to_grid_line(a.1, snap.display_offset)),
                        (b.0, viewport_to_grid_line(b.1, snap.display_offset)),
                    )
                });
                ssh_mut.selection = bounds;
                ssh_mut.selection_anchor = bounds.map(|(a, _)| a);
                ssh_mut.dragging = false;
                ssh_mut.drag_pointer_norm = None;
            } else {
                ssh_mut.selection_anchor = Some(pt);
                ssh_mut.selection = Some((pt, pt));
                ssh_mut.dragging = true;
                ssh_mut.drag_pointer_norm = Some((nx, ny));
            }
        }
    }
    s.force_ssh_redraw = true;
}

fn handle_tab_pointer_move(
    s: &mut AppState,
    tab_idx: usize,
    nx: f32,
    ny: f32,
    pw: u32,
    ph: u32,
) {
    let scale = s.scale_factor;
    let Some(tab) = s.tabs.get(tab_idx) else { return; };
    let TabBackend::Ssh(ssh) = &tab.backend else { return; };
    if !ssh.dragging {
        return;
    }
    let snap = ssh.engine.snapshot_arc();
    let pt = pointer_to_grid_point(&mut s.term_renderer, nx, ny, pw, ph, scale, &snap);
    if let Some(TabRuntime {
        backend: TabBackend::Ssh(ssh_mut),
        ..
    }) = s.tabs.get_mut(tab_idx)
    {
        ssh_mut.drag_pointer_norm = Some((nx, ny));
        if let Some((start, _)) = ssh_mut.selection {
            ssh_mut.selection = Some((start, pt));
        }
    }
    s.force_ssh_redraw = true;
}

fn handle_tab_pointer_up(
    app: Option<&AppWindow>,
    s: &mut AppState,
    tab_idx: usize,
    nx: f32,
    ny: f32,
    pw: u32,
    ph: u32,
) {
    let scale = s.scale_factor;
    let Some(tab) = s.tabs.get(tab_idx) else { return; };
    let TabBackend::Ssh(ssh) = &tab.backend else { return; };
    let snap = ssh.engine.snapshot_arc();
    let pt = pointer_to_grid_point(&mut s.term_renderer, nx, ny, pw, ph, scale, &snap);
    let sel_final = if let Some(TabRuntime {
        backend: TabBackend::Ssh(ssh_mut),
        ..
    }) = s.tabs.get_mut(tab_idx)
    {
        let was_dragging = ssh_mut.dragging;
        ssh_mut.dragging = false;
        ssh_mut.drag_pointer_norm = None;
        if was_dragging {
            if let Some((start, _)) = ssh_mut.selection {
                if start == pt {
                    ssh_mut.selection = None;
                } else {
                    ssh_mut.selection = Some((start, pt));
                }
            }
        }
        ssh_mut.selection
    } else {
        None
    };
    s.force_ssh_redraw = true;
    if let Some((a, b)) = sel_final {
        let text = if let Some(TabRuntime {
            backend: TabBackend::Ssh(ssh),
            ..
        }) = s.tabs.get(tab_idx)
        {
            ssh.engine.extract_selection_range(a, b)
        } else {
            String::new()
        };
        if text.is_empty() {
            if let Some(TabRuntime {
                backend: TabBackend::Ssh(ssh_mut),
                ..
            }) = s.tabs.get_mut(tab_idx)
            {
                ssh_mut.selection = None;
            }
        } else if let Some(app) = app {
            copy_terminal_text_with_toast(app, s, &text);
        }
    }
}

fn handle_tab_scroll(
    app: Option<&AppWindow>,
    s: &mut AppState,
    tab_idx: usize,
    delta_y: f32,
) {
    if s.modifiers.control_key() {
        let step = if delta_y > 0.0 { 1.0 } else { -1.0 };
        let next_pt = s.term_renderer.font_size_pt + step;
        if let Some(app) = app {
            apply_terminal_font_zoom(app, s, next_pt);
        } else {
            s.term_renderer.set_font_size_pt(next_pt);
        }
        return;
    }
    let alt_scroll_bytes = s.tabs.get(tab_idx).and_then(|tab| match &tab.backend {
        TabBackend::Ssh(ssh) => {
            let modes = ssh.engine.input_modes();
            if !modes.alt_screen {
                return None;
            }
            let up = delta_y > 0.0;
            if modes.mouse_reporting && modes.sgr_mouse {
                let snap = ssh.engine.snapshot_arc();
                let col = (snap.cols / 2).max(1);
                let row = (snap.rows / 2).max(1);
                let button = if up { 64 } else { 65 };
                let seq = format!("\x1b[<{button};{col};{row}M").repeat(3);
                Some(seq.into_bytes())
            } else if !modes.mouse_reporting {
                let step = match (up, modes.app_cursor) {
                    (true, true) => "\x1bOA",
                    (true, false) => "\x1b[A",
                    (false, true) => "\x1bOB",
                    (false, false) => "\x1b[B",
                };
                Some(step.repeat(3).into_bytes())
            } else {
                Some(Vec::new())
            }
        }
        _ => None,
    });
    if let Some(bytes) = alt_scroll_bytes {
        if !bytes.is_empty() {
            send_bytes_to_tab(s, tab_idx, bytes);
        }
        return;
    }
    let lines = if delta_y > 0.0 { 4 } else { -4 };
    if let Some(tab) = s.tabs.get(tab_idx) {
        if let TabBackend::Ssh(ssh) = &tab.backend {
            ssh.engine.scroll_lines(lines);
        }
    }
}

fn normalize_editor_text(raw: &str) -> (String, bool) {
    let uses_crlf = raw.contains("\r\n");
    let normalized = if uses_crlf {
        raw.replace("\r\n", "\n")
    } else {
        raw.to_string()
    };
    (normalized, uses_crlf)
}

fn restore_editor_line_endings(text: &str, uses_crlf: bool) -> String {
    if uses_crlf {
        text.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        text.to_string()
    }
}

fn format_editor_meta(text: &str, uses_crlf: bool) -> String {
    let lines = if text.is_empty() {
        1
    } else {
        text.split('\n').count()
    };
    let eol = if uses_crlf { "CRLF" } else { "LF" };
    let byte_len = restore_editor_line_endings(text, uses_crlf).len() as u64;
    format!("UTF-8 · {eol} · {lines} line(s) · {}", format_bytes(byte_len))
}

fn sftp_open_edit_for_active(app: &AppWindow, s: &mut AppState, active_idx: usize) -> bool {
    let target = match s.tabs.get(active_idx) {
        Some(TabRuntime {
            backend: TabBackend::Ssh(ssh),
            ..
        }) if ssh.sftp.open && ssh.sftp.remote_selected.len() == 1 => {
            ssh.sftp.remote_selected.iter().next().and_then(|sel_path| {
                ssh.sftp
                    .remote_entries
                    .iter()
                    .find(|e| e.path == *sel_path && !e.is_dir)
                    .map(|e| (e.path.clone(), ssh.sftp.remote_path.clone(), e.name.clone()))
            })
        }
        _ => None,
    };
    if let Some((remote_path, parent_dir, file_name)) = target {
        open_sftp_quick_editor(app, s, active_idx, remote_path, parent_dir, file_name);
        true
    } else {
        false
    }
}

fn open_sftp_quick_editor(
    app: &AppWindow,
    s: &mut AppState,
    tab_idx: usize,
    remote_path: String,
    parent_dir: String,
    file_name: String,
) {
    let Some(tab) = s.tabs.get(tab_idx) else {
        return;
    };
    let TabBackend::Ssh(ssh) = &tab.backend else {
        return;
    };
    if !ssh.sftp.running {
        push_toast(
            app,
            s,
            "warn",
            "Start the SFTP channel first to view or edit remote files.",
        );
        return;
    }
    let Some(handle) = &ssh.sftp.handle else {
        push_toast(app, s, "warn", "SFTP channel handle is not ready.");
        return;
    };
    let tab_id = tab.tab_id.clone();
    let mode_label = ssh.sftp.mode_label.clone();
    handle.request_read_text_file(&remote_path, MAX_QUICK_EDIT_BYTES);

    let initial_lang = code_editor::SyntaxLang::detect(&file_name, "").label();
    let keep_font_pt = s.sftp_editor.renderer.font_size_pt.clamp(10.0, 24.0);
    let mut renderer = std::mem::take(&mut s.sftp_editor.renderer);
    renderer.set_font_size_pt(keep_font_pt);
    s.sftp_editor = SftpEditorState {
        tab_id,
        remote_path: remote_path.clone(),
        parent_dir,
        file_name: file_name.clone(),
        original_text: String::new(),
        uses_crlf: false,
        dirty: false,
        loading: true,
        saving: false,
        pending_reload: false,
        doc: CodeEditorDoc::from_text(&file_name, "", app.get_sftp_editor_word_wrap()),
        renderer,
        needs_redraw: true,
        blink_start: Some(Instant::now()),
        ..Default::default()
    };
    app.set_sftp_editor_file_name(file_name.into());
    app.set_sftp_editor_remote_path(remote_path.into());
    app.set_sftp_editor_mode_label(mode_label.into());
    app.set_sftp_editor_lang_label(initial_lang.into());
    app.set_sftp_editor_dirty(false);
    app.set_sftp_editor_loading(true);
    app.set_sftp_editor_saving(false);
    app.set_sftp_editor_find_open(false);
    app.set_sftp_editor_find_query("".into());
    app.set_sftp_editor_find_count("".into());
    app.set_sftp_editor_confirm_discard(false);
    app.set_sftp_editor_error_msg("".into());
    app.set_sftp_editor_meta_text("Loading...".into());
    app.set_sftp_editor_cursor_text("Ln 1, Col 1".into());
    app.set_show_sftp_editor_modal(true);
}

fn sftp_editor_canvas_phys(app: &AppWindow, s: &AppState) -> (u32, u32, f32) {
    let scale = if s.scale_factor.is_finite() && s.scale_factor > 0.25 {
        s.scale_factor
    } else {
        1.0
    };
    let lw = app.get_sftp_editor_canvas_w().max(320.0);
    let lh = app.get_sftp_editor_canvas_h().max(200.0);
    let pw = ((lw * scale).round() as u32).max(160);
    let ph = ((lh * scale).round() as u32).max(120);
    (pw, ph, scale)
}

fn sync_sftp_editor_meta(app: &AppWindow, s: &mut AppState) {
    let dirty = !s.sftp_editor.doc.equals_text(&s.sftp_editor.original_text);
    let uses_crlf = s.sftp_editor.uses_crlf;
    let lines = s.sftp_editor.doc.line_count().max(1);
    let lf_bytes = s.sftp_editor.doc.byte_len_lf();
    let byte_len = if uses_crlf {
        lf_bytes.saturating_add(lines.saturating_sub(1))
    } else {
        lf_bytes
    } as u64;
    let eol = if uses_crlf { "CRLF" } else { "LF" };
    s.sftp_editor.dirty = dirty;
    s.sftp_editor.needs_redraw = true;
    s.sftp_editor.blink_start = Some(Instant::now());
    app.set_sftp_editor_dirty(dirty);
    app.set_sftp_editor_confirm_discard(false);
    app.set_sftp_editor_error_msg("".into());
    app.set_sftp_editor_lang_label(s.sftp_editor.doc.lang.label().into());
    app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
    app.set_sftp_editor_meta_text(
        format!("UTF-8 · {eol} · {lines} line(s) · {}", format_bytes(byte_len)).into(),
    );
    app.set_sftp_editor_find_count(s.sftp_editor.doc.find_status_text().into());
}

fn sftp_editor_open_find(app: &AppWindow, s: &mut AppState) {
    if let Some(sel) = s.sftp_editor.doc.selected_text() {
        if !sel.contains('\n') && sel.chars().count() <= 120 {
            app.set_sftp_editor_find_query(sel.as_str().into());
            s.sftp_editor.doc.set_find_query(&sel);
        }
    }
    app.set_sftp_editor_find_open(true);
    app.set_sftp_editor_find_count(s.sftp_editor.doc.find_status_text().into());
    s.sftp_editor.needs_redraw = true;
    render_sftp_editor_if_needed(app, s, Instant::now());
    app.invoke_focus_sftp_editor_find();
}

fn render_sftp_editor_if_needed(app: &AppWindow, s: &mut AppState, now: Instant) {
    if !app.get_show_sftp_editor_modal() || s.sftp_editor.loading {
        return;
    }
    let (pw, ph, scale) = sftp_editor_canvas_phys(app, s);

    if s.sftp_editor.dragging_selection {
        if let Some((lx, ly)) = s.sftp_editor.drag_pointer {
            let canvas_h = app.get_sftp_editor_canvas_h().max(1.0);
            let delta_rows: isize = if ly < 0.0 {
                -2
            } else if ly > canvas_h {
                2
            } else {
                0
            };
            let due = s
                .sftp_editor
                .last_auto_scroll_at
                .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(45));
            if delta_rows != 0 && due {
                s.sftp_editor.last_auto_scroll_at = Some(now);
                let lay = s.sftp_editor.layout(pw, ph, scale);
                s.sftp_editor
                    .doc
                    .scroll_by(delta_rows, 0, lay.visible_rows, lay.text_cols);
                let cy = ly.clamp(0.0, canvas_h);
                let pos = s.sftp_editor.pixel_to_pos(lx.max(0.0), cy, pw, ph, scale);
                s.sftp_editor.doc.set_cursor(pos, true);
                app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
                s.sftp_editor.needs_redraw = true;
            }
        }
    }

    let focused = app.get_sftp_editor_focused() && !app.get_sftp_editor_find_focused();
    let elapsed_ms = s
        .sftp_editor
        .blink_start
        .map(|t| now.duration_since(t).as_millis())
        .unwrap_or(0);
    let blink_on = if !focused {
        false
    } else if elapsed_ms < 400 {
        true
    } else {
        ((elapsed_ms - 400) / 530) % 2 == 0
    };
    let light_mode = s.store.settings.ui_theme.as_deref() == Some("light");

    let changed = s.sftp_editor.needs_redraw
        || s.sftp_editor.last_canvas_phys != (pw, ph)
        || (s.sftp_editor.last_scale - scale).abs() > 0.01
        || s.sftp_editor.last_light_mode != light_mode
        || s.sftp_editor.last_blink_on != blink_on;

    if !changed {
        return;
    }

    s.sftp_editor.needs_redraw = false;
    s.sftp_editor.last_canvas_phys = (pw, ph);
    s.sftp_editor.last_scale = scale;
    s.sftp_editor.last_light_mode = light_mode;
    s.sftp_editor.last_blink_on = blink_on;

    let pix = s
        .sftp_editor
        .render_buffer(pw, ph, scale, light_mode, blink_on, focused);
    app.set_sftp_editor_canvas_image(Image::from_rgba8(pix));
}

#[allow(clippy::too_many_arguments)]
fn handle_sftp_editor_key_event(
    app: &AppWindow,
    s: &mut AppState,
    key_ev: &slint::winit_030::winit::event::KeyEvent,
    mapped: Option<PhysicalKey>,
    ctrl: bool,
    shift: bool,
    alt: bool,
    super_key: bool,
    primary: bool,
    is_macos: bool,
) -> Option<EventResult> {
    if primary && !shift && !alt && matches!(mapped, Some(PhysicalKey::Char('s' | 'S'))) {
        sftp_editor_save_requested(app, s);
        return Some(EventResult::PreventDefault);
    }

    if matches!(mapped, Some(PhysicalKey::F(11)))
        || (is_macos && super_key && ctrl && !alt && !shift && matches!(mapped, Some(PhysicalKey::Char('f' | 'F'))))
    {
        let next = !app.get_sftp_editor_fullscreen();
        app.set_sftp_editor_fullscreen(next);
        s.sftp_editor.needs_redraw = true;
        return Some(EventResult::PreventDefault);
    }

    if app.get_sftp_editor_find_focused() {
        if matches!(mapped, Some(PhysicalKey::Escape)) {
            app.set_sftp_editor_find_open(false);
            s.sftp_editor.doc.set_find_query("");
            app.set_sftp_editor_find_count("".into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(app, s, Instant::now());
            app.invoke_focus_sftp_editor();
            return Some(EventResult::PreventDefault);
        }
        if matches!(mapped, Some(PhysicalKey::Enter | PhysicalKey::NumpadEnter)) {
            let moved = if shift {
                s.sftp_editor.doc.find_prev()
            } else {
                s.sftp_editor.doc.find_next()
            };
            if moved {
                let (pw, ph, scale) = sftp_editor_canvas_phys(app, s);
                let lay = s.sftp_editor.layout(pw, ph, scale);
                s.sftp_editor
                    .doc
                    .ensure_cursor_visible(lay.visible_rows, lay.text_cols);
            }
            app.set_sftp_editor_find_count(s.sftp_editor.doc.find_status_text().into());
            app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(app, s, Instant::now());
            return Some(EventResult::PreventDefault);
        }
        return None;
    }

    if s.sftp_editor.loading {
        if matches!(mapped, Some(PhysicalKey::Escape)) {
            sftp_editor_request_close(app, s);
            return Some(EventResult::PreventDefault);
        }
        return None;
    }

    if primary && !shift && !alt && matches!(mapped, Some(PhysicalKey::Char('f' | 'F'))) {
        sftp_editor_open_find(app, s);
        return Some(EventResult::PreventDefault);
    }

    if matches!(mapped, Some(PhysicalKey::Escape)) {
        if app.get_sftp_editor_find_open() {
            app.set_sftp_editor_find_open(false);
            s.sftp_editor.doc.set_find_query("");
            app.set_sftp_editor_find_count("".into());
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(app, s, Instant::now());
        } else if s.sftp_editor.doc.selection_range().is_some() {
            s.sftp_editor.doc.clear_selection();
            s.sftp_editor.needs_redraw = true;
            render_sftp_editor_if_needed(app, s, Instant::now());
        } else {
            sftp_editor_request_close(app, s);
        }
        return Some(EventResult::PreventDefault);
    }

    let (pw, ph, scale) = sftp_editor_canvas_phys(app, s);
    let lay = s.sftp_editor.layout(pw, ph, scale);
    let word_mod = if is_macos { alt } else { ctrl };
    let line_cmd = is_macos && super_key && !ctrl;
    let doc_mod = if is_macos { super_key && !ctrl } else { ctrl };

    if primary && !alt {
        match mapped {
            Some(PhysicalKey::Char('a' | 'A')) if !shift => {
                s.sftp_editor.doc.select_all();
                app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
                s.sftp_editor.needs_redraw = true;
                render_sftp_editor_if_needed(app, s, Instant::now());
                return Some(EventResult::PreventDefault);
            }
            Some(PhysicalKey::Char('c' | 'C')) if !shift => {
                if let Some(sel) = s.sftp_editor.doc.selected_text() {
                    let _ = s.clipboard.set_text(&sel);
                    push_toast(app, s, "ok", format_copy_toast_message(&sel));
                }
                return Some(EventResult::PreventDefault);
            }
            Some(PhysicalKey::Char('x' | 'X')) if !shift => {
                if !s.sftp_editor.saving {
                    if let Some(cut) = s.sftp_editor.doc.cut_selection() {
                        let _ = s.clipboard.set_text(&cut);
                        s.sftp_editor
                            .doc
                            .ensure_cursor_visible(lay.visible_rows, lay.text_cols);
                        sync_sftp_editor_meta(app, s);
                        render_sftp_editor_if_needed(app, s, Instant::now());
                    }
                }
                return Some(EventResult::PreventDefault);
            }
            Some(PhysicalKey::Char('v' | 'V')) if !shift => {
                if !s.sftp_editor.saving {
                    if let Ok(Some(ClipboardContent::Text(paste))) = s.clipboard.get_content() {
                        s.sftp_editor.doc.insert_text(&paste);
                        let new_lay = s.sftp_editor.layout(pw, ph, scale);
                        s.sftp_editor
                            .doc
                            .ensure_cursor_visible(new_lay.visible_rows, new_lay.text_cols);
                        sync_sftp_editor_meta(app, s);
                        render_sftp_editor_if_needed(app, s, Instant::now());
                    }
                }
                return Some(EventResult::PreventDefault);
            }
            Some(PhysicalKey::Char('z' | 'Z')) => {
                if !s.sftp_editor.saving {
                    let changed = if shift {
                        s.sftp_editor.doc.redo()
                    } else {
                        s.sftp_editor.doc.undo()
                    };
                    if changed {
                        let new_lay = s.sftp_editor.layout(pw, ph, scale);
                        s.sftp_editor
                            .doc
                            .ensure_cursor_visible(new_lay.visible_rows, new_lay.text_cols);
                        sync_sftp_editor_meta(app, s);
                        render_sftp_editor_if_needed(app, s, Instant::now());
                    }
                }
                return Some(EventResult::PreventDefault);
            }
            Some(PhysicalKey::Char('y' | 'Y')) if !shift => {
                if !s.sftp_editor.saving && s.sftp_editor.doc.redo() {
                    let new_lay = s.sftp_editor.layout(pw, ph, scale);
                    s.sftp_editor
                        .doc
                        .ensure_cursor_visible(new_lay.visible_rows, new_lay.text_cols);
                    sync_sftp_editor_meta(app, s);
                    render_sftp_editor_if_needed(app, s, Instant::now());
                }
                return Some(EventResult::PreventDefault);
            }
            Some(PhysicalKey::Equal | PhysicalKey::NumpadAdd) => {
                let next = s.sftp_editor.renderer.font_size_pt + 1.0;
                s.sftp_editor.renderer.set_font_size_pt(next);
                s.sftp_editor.needs_redraw = true;
                render_sftp_editor_if_needed(app, s, Instant::now());
                return Some(EventResult::PreventDefault);
            }
            Some(PhysicalKey::Minus | PhysicalKey::NumpadSubtract) => {
                let next = s.sftp_editor.renderer.font_size_pt - 1.0;
                s.sftp_editor.renderer.set_font_size_pt(next);
                s.sftp_editor.needs_redraw = true;
                render_sftp_editor_if_needed(app, s, Instant::now());
                return Some(EventResult::PreventDefault);
            }
            Some(PhysicalKey::Digit(0)) => {
                s.sftp_editor.renderer.set_font_size_pt(13.0);
                s.sftp_editor.needs_redraw = true;
                render_sftp_editor_if_needed(app, s, Instant::now());
                return Some(EventResult::PreventDefault);
            }
            _ => {}
        }
    }

    let mut handled_nav_or_edit = true;
    let mut edited = false;

    match mapped {
        Some(PhysicalKey::ArrowLeft) => {
            if line_cmd {
                s.sftp_editor.doc.move_home(shift, false);
            } else {
                s.sftp_editor.doc.move_left(shift, word_mod);
            }
        }
        Some(PhysicalKey::ArrowRight) => {
            if line_cmd {
                s.sftp_editor.doc.move_end(shift, false);
            } else {
                s.sftp_editor.doc.move_right(shift, word_mod);
            }
        }
        Some(PhysicalKey::ArrowUp) => {
            if line_cmd {
                s.sftp_editor.doc.move_home(shift, true);
            } else {
                s.sftp_editor.doc.move_up(shift, lay.text_cols);
            }
        }
        Some(PhysicalKey::ArrowDown) => {
            if line_cmd {
                s.sftp_editor.doc.move_end(shift, true);
            } else {
                s.sftp_editor.doc.move_down(shift, lay.text_cols);
            }
        }
        Some(PhysicalKey::Home) => {
            s.sftp_editor.doc.move_home(shift, doc_mod);
        }
        Some(PhysicalKey::End) => {
            s.sftp_editor.doc.move_end(shift, doc_mod);
        }
        Some(PhysicalKey::PageUp) => {
            let step = (lay.visible_rows as isize).saturating_sub(2).max(1);
            s.sftp_editor.doc.move_page(-step, shift, lay.text_cols);
        }
        Some(PhysicalKey::PageDown) => {
            let step = (lay.visible_rows as isize).saturating_sub(2).max(1);
            s.sftp_editor.doc.move_page(step, shift, lay.text_cols);
        }
        Some(PhysicalKey::Enter | PhysicalKey::NumpadEnter) => {
            if !s.sftp_editor.saving {
                s.sftp_editor.doc.insert_newline();
                edited = true;
            }
        }
        Some(PhysicalKey::Tab) => {
            if !s.sftp_editor.saving {
                s.sftp_editor.doc.insert_tab(shift);
                edited = true;
            }
        }
        Some(PhysicalKey::Backspace) => {
            if !s.sftp_editor.saving {
                s.sftp_editor.doc.backspace(word_mod);
                edited = true;
            }
        }
        Some(PhysicalKey::Delete) => {
            if !s.sftp_editor.saving {
                s.sftp_editor.doc.delete_forward(word_mod);
                edited = true;
            }
        }
        _ => {
            let has_text = key_ev
                .text
                .as_ref()
                .map(|t| t.as_str())
                .filter(|t| !t.is_empty() && !t.chars().all(char::is_control));
            if let (false, false, false, Some(txt)) = (ctrl, alt, super_key, has_text) {
                if !s.sftp_editor.saving {
                    let clean: String = txt.chars().filter(|c| !c.is_control()).collect();
                    if !clean.is_empty() {
                        s.sftp_editor.doc.insert_text(&clean);
                        edited = true;
                    } else {
                        handled_nav_or_edit = false;
                    }
                }
            } else {
                handled_nav_or_edit = false;
            }
        }
    }

    if handled_nav_or_edit {
        let new_lay = s.sftp_editor.layout(pw, ph, scale);
        s.sftp_editor
            .doc
            .ensure_cursor_visible(new_lay.visible_rows, new_lay.text_cols);
        if edited {
            sync_sftp_editor_meta(app, s);
        } else {
            s.sftp_editor.blink_start = Some(Instant::now());
            s.sftp_editor.needs_redraw = true;
            app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
        }
        render_sftp_editor_if_needed(app, s, Instant::now());
        return Some(EventResult::PreventDefault);
    }

    None
}

fn handle_sftp_editor_loaded(
    app: &AppWindow,
    s: &mut AppState,
    tab_id: &str,
    remote_path: &str,
    content: String,
) {
    if !app.get_show_sftp_editor_modal()
        || s.sftp_editor.tab_id != tab_id
        || s.sftp_editor.remote_path != remote_path
    {
        return;
    }
    let (normalized, uses_crlf) = normalize_editor_text(&content);
    let meta = format_editor_meta(&normalized, uses_crlf);
    let fname = s.sftp_editor.file_name.clone();
    let wrap = app.get_sftp_editor_word_wrap();
    s.sftp_editor.doc = CodeEditorDoc::from_text(&fname, &normalized, wrap);
    let cur_find = app.get_sftp_editor_find_query().to_string();
    if app.get_sftp_editor_find_open() && !cur_find.is_empty() {
        s.sftp_editor.doc.set_find_query(&cur_find);
    }
    s.sftp_editor.original_text = normalized;
    s.sftp_editor.uses_crlf = uses_crlf;
    s.sftp_editor.dirty = false;
    s.sftp_editor.loading = false;
    s.sftp_editor.saving = false;
    s.sftp_editor.pending_reload = false;
    s.sftp_editor.needs_redraw = true;
    s.sftp_editor.blink_start = Some(Instant::now());
    app.set_sftp_editor_lang_label(s.sftp_editor.doc.lang.label().into());
    app.set_sftp_editor_dirty(false);
    app.set_sftp_editor_loading(false);
    app.set_sftp_editor_saving(false);
    app.set_sftp_editor_confirm_discard(false);
    app.set_sftp_editor_error_msg("".into());
    app.set_sftp_editor_meta_text(meta.into());
    app.set_sftp_editor_cursor_text(s.sftp_editor.doc.cursor_display().into());
    app.set_sftp_editor_find_count(s.sftp_editor.doc.find_status_text().into());
    app.invoke_focus_sftp_editor();
    render_sftp_editor_if_needed(app, s, Instant::now());
}

fn handle_sftp_editor_load_error(
    app: &AppWindow,
    s: &mut AppState,
    tab_id: &str,
    remote_path: &str,
    error: String,
) {
    if !app.get_show_sftp_editor_modal()
        || s.sftp_editor.tab_id != tab_id
        || s.sftp_editor.remote_path != remote_path
    {
        return;
    }
    s.sftp_editor.loading = false;
    s.sftp_editor.saving = false;
    s.sftp_editor.pending_reload = false;
    app.set_sftp_editor_loading(false);
    app.set_sftp_editor_saving(false);
    app.set_sftp_editor_meta_text("Load failed".into());
    app.set_sftp_editor_error_msg(error.as_str().into());
    push_toast(app, s, "err", error);
}

fn handle_sftp_editor_saved(
    app: &AppWindow,
    s: &mut AppState,
    tab_id: &str,
    remote_path: &str,
) {
    let fname = if s.sftp_editor.file_name.is_empty() {
        remote_path.to_string()
    } else {
        s.sftp_editor.file_name.clone()
    };
    if app.get_show_sftp_editor_modal()
        && s.sftp_editor.tab_id == tab_id
        && s.sftp_editor.remote_path == remote_path
    {
        let current = s.sftp_editor.doc.text();
        let meta = format_editor_meta(&current, s.sftp_editor.uses_crlf);
        s.sftp_editor.original_text = current;
        s.sftp_editor.dirty = false;
        s.sftp_editor.saving = false;
        app.set_sftp_editor_dirty(false);
        app.set_sftp_editor_saving(false);
        app.set_sftp_editor_confirm_discard(false);
        app.set_sftp_editor_error_msg("".into());
        app.set_sftp_editor_meta_text(meta.into());
    }
    let msg = format!("Saved '{fname}'.");
    app.set_status_text(msg.as_str().into());
    push_toast(app, s, "ok", msg);
}

fn handle_sftp_editor_save_error(
    app: &AppWindow,
    s: &mut AppState,
    tab_id: &str,
    remote_path: &str,
    error: String,
) {
    if app.get_show_sftp_editor_modal()
        && s.sftp_editor.tab_id == tab_id
        && s.sftp_editor.remote_path == remote_path
    {
        s.sftp_editor.saving = false;
        app.set_sftp_editor_saving(false);
        app.set_sftp_editor_error_msg(error.as_str().into());
    }
    push_toast(app, s, "err", error);
}

fn sftp_editor_save_requested(app: &AppWindow, s: &mut AppState) {
    if !app.get_show_sftp_editor_modal() || s.sftp_editor.loading || s.sftp_editor.saving || !s.sftp_editor.dirty {
        return;
    }
    let text = s.sftp_editor.doc.text();
    let encoded = restore_editor_line_endings(&text, s.sftp_editor.uses_crlf).into_bytes();
    let tab_id = s.sftp_editor.tab_id.clone();
    let remote_path = s.sftp_editor.remote_path.clone();
    let parent_dir = s.sftp_editor.parent_dir.clone();
    let handle = s
        .tabs
        .iter()
        .find(|t| t.tab_id == tab_id)
        .and_then(|t| match &t.backend {
            TabBackend::Ssh(ssh) if ssh.sftp.running => ssh.sftp.handle.clone(),
            _ => None,
        });
    let Some(h) = handle else {
        let msg = "SFTP channel is closed; cannot save file.".to_string();
        app.set_sftp_editor_error_msg(msg.as_str().into());
        push_toast(app, s, "err", msg);
        return;
    };
    s.sftp_editor.saving = true;
    app.set_sftp_editor_saving(true);
    app.set_sftp_editor_confirm_discard(false);
    app.set_sftp_editor_error_msg("".into());
    h.request_write_text_file(&remote_path, &parent_dir, encoded);
}

fn sftp_editor_reload_requested(app: &AppWindow, s: &mut AppState) {
    if !app.get_show_sftp_editor_modal() || s.sftp_editor.loading || s.sftp_editor.saving {
        return;
    }
    if s.sftp_editor.dirty && !app.get_sftp_editor_confirm_discard() {
        s.sftp_editor.pending_reload = true;
        app.set_sftp_editor_confirm_discard(true);
        return;
    }
    s.sftp_editor.pending_reload = false;
    app.set_sftp_editor_confirm_discard(false);
    let tab_id = s.sftp_editor.tab_id.clone();
    let remote_path = s.sftp_editor.remote_path.clone();
    let handle = s
        .tabs
        .iter()
        .find(|t| t.tab_id == tab_id)
        .and_then(|t| match &t.backend {
            TabBackend::Ssh(ssh) if ssh.sftp.running => ssh.sftp.handle.clone(),
            _ => None,
        });
    let Some(h) = handle else {
        app.set_sftp_editor_error_msg("SFTP channel is closed.".into());
        return;
    };
    s.sftp_editor.loading = true;
    app.set_sftp_editor_loading(true);
    app.set_sftp_editor_error_msg("".into());
    app.set_sftp_editor_meta_text("Reloading...".into());
    h.request_read_text_file(&remote_path, MAX_QUICK_EDIT_BYTES);
}

fn sftp_editor_close_now(app: &AppWindow, s: &mut AppState) {
    let keep_font_pt = s.sftp_editor.renderer.font_size_pt.clamp(10.0, 24.0);
    let mut renderer = std::mem::take(&mut s.sftp_editor.renderer);
    renderer.set_font_size_pt(keep_font_pt);
    s.sftp_editor = SftpEditorState {
        renderer,
        ..Default::default()
    };
    app.set_sftp_editor_canvas_image(Image::default());
    app.set_sftp_editor_confirm_discard(false);
    app.set_sftp_editor_dirty(false);
    app.set_sftp_editor_loading(false);
    app.set_sftp_editor_saving(false);
    app.set_sftp_editor_find_open(false);
    app.set_sftp_editor_find_query("".into());
    app.set_sftp_editor_find_count("".into());
    app.set_sftp_editor_error_msg("".into());
    app.set_show_sftp_editor_modal(false);
}

fn sftp_editor_request_close(app: &AppWindow, s: &mut AppState) {
    if s.sftp_editor.saving {
        return;
    }
    if s.sftp_editor.dirty && !app.get_sftp_editor_confirm_discard() {
        s.sftp_editor.pending_reload = false;
        app.set_sftp_editor_confirm_discard(true);
        return;
    }
    sftp_editor_close_now(app, s);
}

fn sftp_editor_confirm_discard(app: &AppWindow, s: &mut AppState) {
    if s.sftp_editor.pending_reload {
        s.sftp_editor.dirty = false;
        app.set_sftp_editor_dirty(false);
        sftp_editor_reload_requested(app, s);
    } else {
        sftp_editor_close_now(app, s);
    }
}

fn format_hostkey_summary(hk: &HostKeyCheck) -> String {
    match hk {
        HostKeyCheck::Verified {
            entry,
            fingerprint,
        } => format!("Verified ({entry}): {fingerprint}"),
        HostKeyCheck::FirstSeen {
            entry,
            key_name,
            fingerprint,
            ..
        } => format!("FirstSeen {key_name} ({entry}): {fingerprint}"),
        HostKeyCheck::Mismatch {
            entry,
            fingerprint,
            ..
        } => format!("MISMATCH ({entry}): {fingerprint}"),
    }
}

fn resolve_default_fixture_path() -> PathBuf {
    let candidates = [
        PathBuf::from("fixtures/migration/F01_baseline_complete"),
        PathBuf::from("../fixtures/migration/F01_baseline_complete"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/migration/F01_baseline_complete"),
    ];
    for c in &candidates {
        if c.exists() {
            return c.clone();
        }
    }
    candidates[2].clone()
}

fn resolve_default_import_source_path() -> Option<PathBuf> {
    if let Some(live) = session_mgr::default_live_netshell_dir() {
        if live.join("sessions.json").exists() {
            return Some(live);
        }
    }
    let f01 = resolve_default_fixture_path();
    if f01.exists() {
        return Some(f01);
    }
    None
}

/// Validasi read-only folder `.netshell` via CLI tanpa mengekspos nama host, user, atau rahasia.
fn run_cli_dry_run_import(src_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let report = dry_run_migration(src_dir, None)?;
    let status = match report.status {
        DryRunStatus::Ready => "Ready",
        DryRunStatus::Warn => "ReadyWithWarnings",
        DryRunStatus::Blocked => "Blocked",
    };
    let out = json!({
        "status": status,
        "sessions_loaded": report.sessions_loaded,
        "sessions_skipped": report.sessions_skipped,
        "folders_count": report.folders_count,
        "write_rejected_sessions": report.write_rejected_sessions,
        "vault_present": report.vault_present,
        "vault_damaged": report.vault_damaged,
        "vault_backup_present": report.vault_backup_present,
        "known_hosts_valid": report.known_hosts_valid,
        "known_hosts_invalid": report.known_hosts_invalid,
        "vnc_known_hosts_count": report.vnc_known_hosts_count,
        "rdp_names_valid": report.rdp_names_valid,
        "rdp_names_rejected": report.rdp_names_rejected,
        "warnings_count": report.warnings.len(),
        "errors_count": report.errors.len(),
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn map_winit_physical_key(pk: WinitPhysicalKey) -> Option<PhysicalKey> {
    let WinitPhysicalKey::Code(code) = pk else {
        return None;
    };
    Some(match code {
        KeyCode::KeyA => PhysicalKey::Char('a'),
        KeyCode::KeyB => PhysicalKey::Char('b'),
        KeyCode::KeyC => PhysicalKey::Char('c'),
        KeyCode::KeyD => PhysicalKey::Char('d'),
        KeyCode::KeyE => PhysicalKey::Char('e'),
        KeyCode::KeyF => PhysicalKey::Char('f'),
        KeyCode::KeyG => PhysicalKey::Char('g'),
        KeyCode::KeyH => PhysicalKey::Char('h'),
        KeyCode::KeyI => PhysicalKey::Char('i'),
        KeyCode::KeyJ => PhysicalKey::Char('j'),
        KeyCode::KeyK => PhysicalKey::Char('k'),
        KeyCode::KeyL => PhysicalKey::Char('l'),
        KeyCode::KeyM => PhysicalKey::Char('m'),
        KeyCode::KeyN => PhysicalKey::Char('n'),
        KeyCode::KeyO => PhysicalKey::Char('o'),
        KeyCode::KeyP => PhysicalKey::Char('p'),
        KeyCode::KeyQ => PhysicalKey::Char('q'),
        KeyCode::KeyR => PhysicalKey::Char('r'),
        KeyCode::KeyS => PhysicalKey::Char('s'),
        KeyCode::KeyT => PhysicalKey::Char('t'),
        KeyCode::KeyU => PhysicalKey::Char('u'),
        KeyCode::KeyV => PhysicalKey::Char('v'),
        KeyCode::KeyW => PhysicalKey::Char('w'),
        KeyCode::KeyX => PhysicalKey::Char('x'),
        KeyCode::KeyY => PhysicalKey::Char('y'),
        KeyCode::KeyZ => PhysicalKey::Char('z'),
        KeyCode::Digit0 => PhysicalKey::Digit(0),
        KeyCode::Digit1 => PhysicalKey::Digit(1),
        KeyCode::Digit2 => PhysicalKey::Digit(2),
        KeyCode::Digit3 => PhysicalKey::Digit(3),
        KeyCode::Digit4 => PhysicalKey::Digit(4),
        KeyCode::Digit5 => PhysicalKey::Digit(5),
        KeyCode::Digit6 => PhysicalKey::Digit(6),
        KeyCode::Digit7 => PhysicalKey::Digit(7),
        KeyCode::Digit8 => PhysicalKey::Digit(8),
        KeyCode::Digit9 => PhysicalKey::Digit(9),
        KeyCode::Enter => PhysicalKey::Enter,
        KeyCode::NumpadEnter => PhysicalKey::NumpadEnter,
        KeyCode::Numpad0 => PhysicalKey::Numpad(0),
        KeyCode::Numpad1 => PhysicalKey::Numpad(1),
        KeyCode::Numpad2 => PhysicalKey::Numpad(2),
        KeyCode::Numpad3 => PhysicalKey::Numpad(3),
        KeyCode::Numpad4 => PhysicalKey::Numpad(4),
        KeyCode::Numpad5 => PhysicalKey::Numpad(5),
        KeyCode::Numpad6 => PhysicalKey::Numpad(6),
        KeyCode::Numpad7 => PhysicalKey::Numpad(7),
        KeyCode::Numpad8 => PhysicalKey::Numpad(8),
        KeyCode::Numpad9 => PhysicalKey::Numpad(9),
        KeyCode::NumpadDecimal => PhysicalKey::NumpadDecimal,
        KeyCode::NumpadAdd => PhysicalKey::NumpadAdd,
        KeyCode::NumpadSubtract => PhysicalKey::NumpadSubtract,
        KeyCode::NumpadMultiply => PhysicalKey::NumpadMultiply,
        KeyCode::NumpadDivide => PhysicalKey::NumpadDivide,
        KeyCode::Tab => PhysicalKey::Tab,
        KeyCode::Backspace => PhysicalKey::Backspace,
        KeyCode::Escape => PhysicalKey::Escape,
        KeyCode::Space => PhysicalKey::Space,
        KeyCode::ArrowUp => PhysicalKey::ArrowUp,
        KeyCode::ArrowDown => PhysicalKey::ArrowDown,
        KeyCode::ArrowLeft => PhysicalKey::ArrowLeft,
        KeyCode::ArrowRight => PhysicalKey::ArrowRight,
        KeyCode::Home => PhysicalKey::Home,
        KeyCode::End => PhysicalKey::End,
        KeyCode::PageUp => PhysicalKey::PageUp,
        KeyCode::PageDown => PhysicalKey::PageDown,
        KeyCode::Insert => PhysicalKey::Insert,
        KeyCode::Delete => PhysicalKey::Delete,
        KeyCode::F1 => PhysicalKey::F(1),
        KeyCode::F2 => PhysicalKey::F(2),
        KeyCode::F3 => PhysicalKey::F(3),
        KeyCode::F4 => PhysicalKey::F(4),
        KeyCode::F5 => PhysicalKey::F(5),
        KeyCode::F6 => PhysicalKey::F(6),
        KeyCode::F7 => PhysicalKey::F(7),
        KeyCode::F8 => PhysicalKey::F(8),
        KeyCode::F9 => PhysicalKey::F(9),
        KeyCode::F10 => PhysicalKey::F(10),
        KeyCode::F11 => PhysicalKey::F(11),
        KeyCode::F12 => PhysicalKey::F(12),
        KeyCode::ShiftLeft => PhysicalKey::ShiftLeft,
        KeyCode::ShiftRight => PhysicalKey::ShiftRight,
        KeyCode::ControlLeft => PhysicalKey::ControlLeft,
        KeyCode::ControlRight => PhysicalKey::ControlRight,
        KeyCode::AltLeft => PhysicalKey::AltLeft,
        KeyCode::AltRight => PhysicalKey::AltRight,
        KeyCode::SuperLeft => PhysicalKey::SuperLeft,
        KeyCode::SuperRight => PhysicalKey::SuperRight,
        KeyCode::CapsLock => PhysicalKey::CapsLock,
        KeyCode::NumLock => PhysicalKey::NumLock,
        KeyCode::ScrollLock => PhysicalKey::ScrollLock,
        KeyCode::PrintScreen => PhysicalKey::PrintScreen,
        KeyCode::ContextMenu => PhysicalKey::ContextMenu,
        KeyCode::IntlBackslash => PhysicalKey::IntlBackslash,
        KeyCode::Minus => PhysicalKey::Minus,
        KeyCode::Equal => PhysicalKey::Equal,
        KeyCode::BracketLeft => PhysicalKey::BracketLeft,
        KeyCode::BracketRight => PhysicalKey::BracketRight,
        KeyCode::Backslash => PhysicalKey::Backslash,
        KeyCode::Semicolon => PhysicalKey::Semicolon,
        KeyCode::Quote => PhysicalKey::Quote,
        KeyCode::Backquote => PhysicalKey::Backquote,
        KeyCode::Comma => PhysicalKey::Comma,
        KeyCode::Period => PhysicalKey::Period,
        KeyCode::Slash => PhysicalKey::Slash,
        _ => return None,
    })
}

/// Uji headless `--smoke-test` untuk memverifikasi isolasi data_dir, single-instance,
/// import atomik F01, renderer 3 tema, logger ANSI, serta teardown non-blocking.
fn run_smoke_test() -> Result<(), Box<dyn std::error::Error>> {
    let default_dir = resolve_preview_data_dir(None);
    assert!(
        !default_dir.to_string_lossy().to_ascii_lowercase().contains(".netshell"),
        "preview data_dir harus terisolasi dari .netshell"
    );

    let temp_root = std::env::temp_dir().join(format!("remox-smoke-{}", Uuid::new_v4()));
    let _ = std::fs::create_dir_all(&temp_root);
    let guard1 = SingleInstanceGuard::acquire(&temp_root)?
        .ok_or("SingleInstanceGuard pertama gagal diakuisisi")?;
    let guard2 = SingleInstanceGuard::acquire(&temp_root)?;
    assert!(guard2.is_none(), "SingleInstanceGuard kedua harus ditolak");

    let mut store = AppDataStore::load(&temp_root).map_err(std::io::Error::other)?;
    let f01 = resolve_default_fixture_path();
    let imported_sessions = if f01.exists() {
        let manifest_path = f01.parent().unwrap().join("manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path)?)?;
        let master_pw = manifest["synthetic_master_password"]
            .as_str()
            .ok_or("synthetic_master_password missing")?;
        let summary = store
            .import_netshell_copy(&f01, Some(master_pw))
            .map_err(std::io::Error::other)?;
        summary.verified_sessions
    } else {
        0
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()?;
    let engine = TerminalEngine::new(rt.handle(), 80, 24);
    rt.block_on(async {
        engine.feed_bytes_async(b"remox-stage2-smoke\r\nline-two\r\n").await;
        engine.flush().await;
    });
    let snap = engine.snapshot();
    assert_eq!(snap.find_matches("remox-stage2"), vec![(0, 0, 12)]);

    let mut renderer = TerminalRenderer::new();
    for theme in [
        TerminalThemeKind::GraphiteDark,
        TerminalThemeKind::Light,
        TerminalThemeKind::DarkTui,
    ] {
        renderer.theme = theme;
        let img = renderer.render_to_pixel_buffer(&snap, 640, 320, 1.0, None, &[], true);
        assert_eq!(img.width(), 640);
    }

    let log_file = temp_root.join("smoke.log");
    let mut logger = SessionLogger::open(&log_file, false)?;
    logger.write_chunk(b"\x1b[32mhello\x1b[0m\n");
    logger.finish();
    drop(logger);
    let log_text = std::fs::read_to_string(&log_file)?;
    assert!(log_text.contains("hello") && !log_text.contains("\x1b["), "log harus bebas ANSI");

    let (ssh_td_ms, rdp_td_ms) = rt.block_on(async {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = l1.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (tx1, _rx1) = mpsc::unbounded_channel();
        let h1 = SshSessionHandle::start(
            &tokio::runtime::Handle::current(),
            SshConnectConfig {
                host: a1.ip().to_string(),
                port: a1.port(),
                username: "u".to_string(),
                auth: SshAuth::Password(Zeroizing::new("p".to_string())),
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
            Arc::clone(&engine),
            tx1,
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        let t1 = Instant::now();
        h1.close();
        let ssh_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = l2.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (tx2, _rx2) = mpsc::unbounded_channel();
        let fb = LatestFrameBuffer::new(640, 480);
        let h2 = RdpSessionHandle::start(
            &tokio::runtime::Handle::current(),
            RdpConnectConfig {
                host: a2.ip().to_string(),
                port: a2.port(),
                username: "u".to_string(),
                password: Zeroizing::new("p".to_string()),
                width: 640,
                height: 480,
                scale_percent: 100,
                enable_clipboard: false,
                enable_drives: false,
                shared_drive_paths: Vec::new(),
                accept_untrusted_cert: true,
                rdp_known_certs: Default::default(),
                rdp_server_names: Default::default(),
            },
            fb,
            tx2,
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        let t2 = Instant::now();
        h2.close();
        let rdp_ms = t2.elapsed().as_secs_f64() * 1000.0;
        (ssh_ms, rdp_ms)
    });

    drop(guard1);
    let _ = std::fs::remove_dir_all(&temp_root);

    let report = json!({
        "status": "PASS",
        "preview_data_dir": default_dir,
        "imported_sessions": imported_sessions,
        "ssh_teardown_ms": ssh_td_ms,
        "rdp_teardown_ms": rdp_td_ms,
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

struct SelfTestPlatform {
    window: Rc<slint::platform::software_renderer::MinimalSoftwareWindow>,
}

impl slint::platform::Platform for SelfTestPlatform {
    fn create_window_adapter(
        &self,
    ) -> Result<Rc<dyn slint::platform::WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
}

fn save_window_bmp(
    window: &slint::platform::software_renderer::MinimalSoftwareWindow,
    path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use slint::platform::WindowAdapter;
    let size = window.size();
    let w = size.width.max(64) as usize;
    let h = size.height.max(64) as usize;
    let mut pixels = vec![Rgb8Pixel::new(0, 0, 0); w * h];
    window.request_redraw();
    window.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, w);
    });

    // Tulis BMP 24-bit top-down (height negatif) tanpa dependensi eksternal.
    let row_stride = (w * 3).div_ceil(4) * 4;
    let img_bytes = row_stride * h;
    let file_size = 54 + img_bytes;
    let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut hdr = [0u8; 54];
    hdr[0..2].copy_from_slice(b"BM");
    hdr[2..6].copy_from_slice(&(file_size as u32).to_le_bytes());
    hdr[10..14].copy_from_slice(&54u32.to_le_bytes());
    hdr[14..18].copy_from_slice(&40u32.to_le_bytes());
    hdr[18..22].copy_from_slice(&(w as i32).to_le_bytes());
    hdr[22..26].copy_from_slice(&(-(h as i32)).to_le_bytes());
    hdr[26..28].copy_from_slice(&1u16.to_le_bytes());
    hdr[28..30].copy_from_slice(&24u16.to_le_bytes());
    hdr[34..38].copy_from_slice(&(img_bytes as u32).to_le_bytes());
    file.write_all(&hdr)?;

    let mut row_buf = vec![0u8; row_stride];
    for y in 0..h {
        let src_row = &pixels[y * w..(y + 1) * w];
        for (x, px) in src_row.iter().enumerate() {
            let off = x * 3;
            row_buf[off] = px.b;
            row_buf[off + 1] = px.g;
            row_buf[off + 2] = px.r;
        }
        file.write_all(&row_buf)?;
    }
    file.flush()?;
    Ok(())
}

/// Uji UI terotomasi `--gui-self-test <out_dir>`: menjalankan seluruh alur modal & sesi via
/// MinimalSoftwareWindow pada 125% DPI dan merekam tangkapan layar BMP untuk diaudit langsung.
fn run_gui_self_test(out_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    std::fs::create_dir_all(out_dir)?;

    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(SelfTestPlatform {
        window: window.clone(),
    }))?;

    let temp_data = std::env::temp_dir().join(format!("remox-gui-self-test-{}", Uuid::new_v4()));
    let _guard = SingleInstanceGuard::acquire(&temp_data)?
        .ok_or("gagal mengambil SingleInstanceGuard temp")?;
    let store = AppDataStore::load(&temp_data).map_err(std::io::Error::other)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()?;

    let app = AppWindow::new()?;
    app.window().set_size(slint::PhysicalSize::new(1600, 950));
    app.window()
        .dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: 1.25 });
    app.window()
        .dispatch_event(slint::platform::WindowEvent::Resized {
            size: slint::LogicalSize::new(1280.0, 760.0),
        });

    let state = init_app_runtime(&app, &temp_data, store, rt, "Software (SelfTest)", 1.25);
    state.borrow_mut().window_center_attempts = u8::MAX;
    app.invoke_apply_reduced_motion(true);
    let mut shots: Vec<String> = Vec::new();
    let mut snap = |name: &str| -> Result<(), Box<dyn std::error::Error>> {
        on_ui_frame_tick(&app, &mut state.borrow_mut());
        let p = out_dir.join(name);
        save_window_bmp(&window, &p)?;
        shots.push(p.to_string_lossy().to_string());
        Ok(())
    };

    // 1. Layar awal (About terlihat jelas)
    snap("01_home.bmp")?;

    // 2. Modal About (A.1)
    app.set_show_about_modal(true);
    assert!(app.get_data_dir_display().contains("remox-gui-self-test-"));
    snap("02_about_modal.bmp")?;
    app.set_show_about_modal(false);

    // 3. Dry-Run & Impor F01
    let f01 = resolve_default_fixture_path();
    let manifest_path = f01.parent().unwrap().join("manifest.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path)?)?;
    let f01_master = manifest["synthetic_master_password"]
        .as_str()
        .ok_or("synthetic_master_password missing")?
        .to_string();
    app.set_import_modal_mode("import".into());
    app.set_import_source_path(f01.to_string_lossy().as_ref().into());
    app.set_import_master_password(f01_master.as_str().into());
    app.set_show_import_modal(true);
    app.invoke_import_dry_run();
    assert!(app.get_import_report_text().contains("Status:"));
    app.invoke_import_apply();
    assert!(state.borrow().store.sessions.len() >= 6);
    snap("03_import_modal.bmp")?;

    let export_out = temp_data.join("self-test-export");
    app.set_import_modal_mode("export".into());
    app.set_export_dest_path(export_out.to_string_lossy().as_ref().into());
    app.invoke_export_bundle_apply();
    assert!(
        app.get_import_report_text().contains("Export complete"),
        "laporan ekspor bundel harus tampil: {}",
        app.get_import_report_text()
    );
    assert!(export_out.join("sessions.json").exists());
    assert!(export_out.join("vault.dat").exists());
    snap("03b_export_modal.bmp")?;

    // Uji round-trip Remox JSON, SecureCRT, dan MobaXterm lewat callback UI tanpa mengubah data akhir
    let pre_porter_count = state.borrow().store.sessions.len();
    for (fmt, fname) in [
        ("json", "porter-export.json"),
        ("securecrt", "porter-crt"),
        ("mobaxterm", "porter-moba.ini"),
    ] {
        let p = temp_data.join(fname);
        app.set_import_format(fmt.into());
        app.set_import_modal_mode("export".into());
        app.set_export_dest_path(p.to_string_lossy().as_ref().into());
        app.invoke_export_bundle_apply();
        assert!(app.get_import_report_text().contains("Export complete"));
        assert!(p.exists());

        app.set_import_modal_mode("import".into());
        app.set_import_source_path(p.to_string_lossy().as_ref().into());
        app.invoke_import_apply();
        assert!(app.get_import_report_text().contains("import complete"));
        assert!(state.borrow().store.sessions.len() > pre_porter_count);
    }
    // Re-impor F01 bersih agar snapshot sesi berikut tetap konsisten 6 sesi
    app.set_import_format("netshell".into());
    app.set_import_modal_mode("import".into());
    app.set_import_source_path(f01.to_string_lossy().as_ref().into());
    app.set_import_master_password(f01_master.as_str().into());
    app.invoke_import_apply();
    assert_eq!(state.borrow().store.sessions.len(), pre_porter_count);
    app.set_show_import_modal(false);

    // Kunci ulang vault agar alur B.4 (Simpan saat Vault terkunci) ikut teruji nyata.
    app.invoke_vault_lock();
    assert!(!app.get_vault_unlocked());

    // 4. B.4: Buat sesi baru dengan password inline saat Vault terkunci -> error inline di modal
    app.invoke_open_new_session_editor();
    app.set_se_name("App-Server-01".into());
    app.set_se_host("192.0.2.10".into());
    app.set_se_port("22".into());
    app.set_se_folder("Test-PROD".into());
    app.set_se_user("ops".into());
    app.set_se_password("test-pass-123".into());
    app.invoke_save_session_editor();
    assert!(app.get_show_session_editor());
    assert!(
        !app.get_se_error_msg().is_empty(),
        "error inline SessionEditor harus tampil"
    );
    snap("04_session_editor_error.bmp")?;

    // 4b. Audit halaman tab SSH options & Quick Connect 1:1
    app.set_se_active_tab(2);
    snap("04b_session_editor_ssh_opts.bmp")?;
    app.set_se_active_tab(0);

    app.set_show_session_editor(false);
    app.set_qc_conn("ssh root@10.0.0.1 -p 2222".into());
    app.set_show_quick_connect(true);
    snap("04c_quick_connect.bmp")?;
    app.set_show_quick_connect(false);
    app.set_show_session_editor(true);

    // 5. B.5: Buka Vault dari tombol di error banner -> opsi Reset & Create tampil
    app.invoke_open_vault_from_editor();
    assert!(app.get_show_vault_modal());
    assert!(app.get_vault_exists());
    assert!(!app.get_vault_unlocked());
    snap("05_vault_locked_reset.bmp")?;

    // 6. Jalankan Reset & Buat Vault Baru -> buka CredentialModal & tambah kredensial
    app.set_vault_master_input("new-master-2026".into());
    app.invoke_vault_reset_create();
    for _ in 0..750 {
        on_ui_frame_tick(&app, &mut state.borrow_mut());
        if app.get_vault_unlocked() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(app.get_vault_unlocked(), "Reset & Create New Vault failed to unlock");
    assert!(temp_data.join("vault.dat.bak-reset").exists());
    app.invoke_open_vault_or_creds();
    assert!(app.get_show_cred_modal());
    app.set_new_cred_name("Lab Root".into());
    app.set_new_cred_user("root".into());
    app.set_new_cred_pass("cred-secret".into());
    app.invoke_vault_add_cred();
    assert_eq!(app.get_cred_rows().row_count(), 1);
    snap("06_vault_unlocked_cred.bmp")?;

    // 7. Tutup CredentialModal -> klik Simpan di SessionEditor -> harus tersimpan & muncul di sidebar
    app.set_show_cred_modal(false);
    app.set_show_vault_modal(false);
    app.invoke_save_session_editor();
    assert!(!app.get_show_session_editor());
    assert!(app.get_se_error_msg().is_empty());
    assert!(state
        .borrow()
        .store
        .sessions
        .iter()
        .any(|s| s.name == "App-Server-01"));
    snap("07_session_saved.bmp")?;

    // 8. Pratinjau modal HostKey
    app.set_hk_is_mismatch(false);
    app.set_hk_host_entry("192.0.2.10:22".into());
    app.set_hk_algo("ssh-ed25519".into());
    app.set_hk_fingerprint("SHA256:selfTestFingerprintExample".into());
    app.set_show_hostkey_modal(true);
    snap("08_hostkey_modal.bmp")?;
    app.set_show_hostkey_modal(false);

    // 8b. Tampilan tab SSH aktif (Session Island + Terminal + Session Details + Snippets)
    {
        let mut s = state.borrow_mut();
        let sess = s
            .store
            .sessions
            .iter()
            .find(|it| it.name == "App-Server-01")
            .cloned()
            .unwrap_or_else(|| AppDataStore::blank_session("ssh"));
        let login_user = s.store.resolve_username(&sess);
        let (sw, sh) = stage_physical_size_or_fallback(&app, 1.25, 720.0, 480.0);
        s.last_ssh_phys = (sw, sh);
        let (cols, rows) = s.term_renderer.grid_dimensions_for_pixels(sw, sh, 1.25);
        s.last_ssh_grid = (cols, rows);
        let engine = TerminalEngine::new(s.rt().handle(), cols, rows);
        s.rt().block_on(async {
            engine
                .feed_bytes_async(
                    b"\x1b[1;37mWelcome to Ubuntu 26.04 LTS (GNU/Linux 7.0.0-27-generic x86_64)\x1b[0m\r\n\r\n  System load:  0.14               Processes:             246\r\n  Usage of /:   24.4% of 27.45GB   Users logged in:       1\r\n  Memory usage: 42%                IPv4 address for ens160: 192.0.2.10\r\n\r\n\x1b[1;32mops@app-server-01\x1b[0m:\x1b[1;34m~\x1b[0m$ ls -lh /etc/remox-demo/\r\n-rw-r--r-- 1 root root   975 Jul  7 11:57 agent.hcl\r\ndrwxr-xr-x 2 root root  4.0K Dec  3 10:06 \x1b[1;34mtemplates\x1b[0m\r\n\x1b[1;32mops@app-server-01\x1b[0m:\x1b[1;34m~\x1b[0m$ ",
                )
                .await;
            engine.flush().await;
        });
        let sftp = SftpTabState::new(&sess, &login_user);
        s.tabs.push(TabRuntime {
            tab_id: "self-test-ssh".to_string(),
            session: sess,
            status_kind: 2,
            status_label: "Connected".to_string(),
            security_info: "Pinned ssh-ed25519 (192.0.2.10:22): SHA256:selfTestFingerprintExample".to_string(),
            backend: TabBackend::Ssh(SshTabState {
                engine,
                handle: None,
                events: None,
                log_path: None,
                recording: false,
                recording_mode: SessionLogMode::AuditWithTimestamps,
                last_rendered_gen: u64::MAX,
                last_pane_phys: (0, 0),
                last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                selection: None,
                selection_anchor: None,
                last_term_click: None,
                dragging: false,
                drag_pointer_norm: None,
                last_auto_scroll_at: std::time::Instant::now(),
                saved_password: Zeroizing::new(String::new()),
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                tunnels: Vec::new(),
                sftp,
                local_shell_cfg: None,
            }),
        });
        s.toasts.clear();
        sync_toast_model(&app, &s);
        select_tab_internal(&app, &mut s, 0);
    }
    snap("12_active_ssh_tab.bmp")?;

    // Uji zoom-out ke 11 pt di 125% DPI dan pastikan grid & glyph tetap presisi 1:1.
    app.invoke_adjust_terminal_font(-3);
    {
        let mut s = state.borrow_mut();
        on_ui_frame_tick(&app, &mut s);
        if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.first() {
            s.rt().block_on(ssh.engine.flush());
        }
    }
    snap("12b_active_ssh_tab_zoom_out.bmp")?;
    app.invoke_adjust_terminal_font(3);
    {
        let mut s = state.borrow_mut();
        on_ui_frame_tick(&app, &mut s);
        if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.first() {
            s.rt().block_on(ssh.engine.flush());
        }
        on_ui_frame_tick(&app, &mut s);
    }

    // 8d. Audit context menu tab & session & hamburger app menu
    app.invoke_open_tab_ctx(0, 260.0, 96.0);
    assert!(app.get_ctx_open());
    snap("15_tab_context_menu.bmp")?;
    app.invoke_close_ctx();

    let first_sid = state
        .borrow()
        .store
        .sessions
        .iter()
        .find(|s| s.name == "App-Server-01")
        .map(|s| s.id.clone())
        .unwrap_or_default();
    if !first_sid.is_empty() {
        app.invoke_open_session_ctx(first_sid.into(), 120.0, 390.0);
        assert!(app.get_ctx_open());
        snap("14_session_context_menu.bmp")?;
        app.invoke_close_ctx();
    }

    app.invoke_open_app_menu(8.0, 42.0);
    assert!(app.get_ctx_open());
    snap("16_app_menu.bmp")?;
    app.invoke_close_ctx();

    // 8e. Dual-pane SFTP Workspace + SFTP row context menu + Open server files as modal
    {
        let mut s = state.borrow_mut();
        s.toasts.clear();
        sync_toast_model(&app, &s);
        if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.get_mut(0) {
            ssh.sftp.open = true;
            ssh.sftp.running = true;
            ssh.sftp.connecting = false;
            ssh.sftp.status_kind = 2;
            ssh.sftp.status_label = "Ready".to_string();
            ssh.sftp.remote_home = "/home/ops".to_string();
            ssh.sftp.remote_path = "/home/ops".to_string();
            ssh.sftp.remote_free = "41.3 GB free".to_string();
            ssh.sftp.remote_entries = vec![
                SftpEntry { name: ".cache".into(), path: "/home/ops/.cache".into(), is_dir: true, size: 0, modified: 1783369500, owner: "ops".into(), permissions: 0o755 },
                SftpEntry { name: ".ssh".into(), path: "/home/ops/.ssh".into(), is_dir: true, size: 0, modified: 1783366860, owner: "ops".into(), permissions: 0o700 },
                SftpEntry { name: "apps".into(), path: "/home/ops/apps".into(), is_dir: true, size: 0, modified: 1795947120, owner: "ops".into(), permissions: 0o755 },
                SftpEntry { name: "logs".into(), path: "/home/ops/logs".into(), is_dir: true, size: 0, modified: 1796288880, owner: "ops".into(), permissions: 0o755 },
                SftpEntry { name: "www".into(), path: "/home/ops/www".into(), is_dir: true, size: 0, modified: 1794476700, owner: "ops".into(), permissions: 0o755 },
                SftpEntry { name: ".bashrc".into(), path: "/home/ops/.bashrc".into(), is_dir: false, size: 3788, modified: 1770993960, owner: "ops".into(), permissions: 0o644 },
                SftpEntry { name: ".profile".into(), path: "/home/ops/.profile".into(), is_dir: false, size: 807, modified: 1770993960, owner: "ops".into(), permissions: 0o644 },
                SftpEntry { name: "backup.tar.gz".into(), path: "/home/ops/backup.tar.gz".into(), is_dir: false, size: 1_288_490_188, modified: 1796069520, owner: "ops".into(), permissions: 0o644 },
            ];
            ssh.sftp.remote_selected.clear();
            ssh.sftp.remote_selected.insert("/home/ops/logs".to_string());
            ssh.sftp.transfers = vec![
                TransferItemState {
                    id: "st-tr-1".into(),
                    name: "runbook.md".into(),
                    local_path: r"C:\Users\ops\Documents".into(),
                    remote_path: "/home/ops".into(),
                    is_upload: true,
                    is_dir: false,
                    bytes_done: 14_336,
                    total_bytes: 14_336,
                    progress: 1.0,
                    status: "done".into(),
                    error: None,
                    started_at: Instant::now(),
                    elapsed_secs: Some(1),
                },
                TransferItemState {
                    id: "st-tr-2".into(),
                    name: "logs".into(),
                    local_path: r"C:\Users\ops\Downloads".into(),
                    remote_path: "/home/ops/logs".into(),
                    is_upload: false,
                    is_dir: true,
                    bytes_done: 48_234_496,
                    total_bytes: 48_234_496,
                    progress: 1.0,
                    status: "done".into(),
                    error: None,
                    started_at: Instant::now(),
                    elapsed_secs: Some(12),
                },
            ];
            ssh.sftp.local_path = r"C:\Users\ops\Documents".to_string();
            ssh.sftp.local_free = "128.4 GB free".to_string();
            ssh.sftp.local_entries = vec![
                sftp_mgr::LocalSftpEntry { name: "playbooks".into(), path: r"C:\Users\ops\Documents\playbooks".into(), is_dir: true, is_drive: false, size: 0, modified: 1796288880, kind: "dir".into() },
                sftp_mgr::LocalSftpEntry { name: "releases".into(), path: r"C:\Users\ops\Documents\releases".into(), is_dir: true, is_drive: false, size: 0, modified: 1795947120, kind: "dir".into() },
                sftp_mgr::LocalSftpEntry { name: "runbook.md".into(), path: r"C:\Users\ops\Documents\runbook.md".into(), is_dir: false, is_drive: false, size: 14_336, modified: 1796288880, kind: "doc".into() },
                sftp_mgr::LocalSftpEntry { name: "config.toml".into(), path: r"C:\Users\ops\Documents\config.toml".into(), is_dir: false, is_drive: false, size: 2_048, modified: 1794476700, kind: "code".into() },
                sftp_mgr::LocalSftpEntry { name: "release.tar.gz".into(), path: r"C:\Users\ops\Documents\release.tar.gz".into(), is_dir: false, is_drive: false, size: 18_432_000, modified: 1796069520, kind: "archive".into() },
            ];
        }
        sync_sftp_ui(&app, &s);
    }
    assert!(app.get_sftp_open());
    snap("17_sftp_dual_pane.bmp")?;

    app.invoke_sftp_open_row_ctx(1, 3, 760.0, 320.0);
    assert!(app.get_ctx_open());
    snap("18_sftp_context_menu.bmp")?;
    app.invoke_close_ctx();

    app.invoke_sftp_open_access_modal();
    assert!(app.get_show_sftp_access_modal());
    snap("19_sftp_access_modal.bmp")?;
    app.set_show_sftp_access_modal(false);

    // 8e-ed. Pratinjau SFTP Quick Edit Code Editor (syntax-highlighted YAML)
    {
        let fname = "docker-compose.yml".to_string();
        let rpath = "/home/ops/apps/docker-compose.yml".to_string();
        let initial_lang = code_editor::SyntaxLang::detect(&fname, "").label();
        {
            let mut s = state.borrow_mut();
            let keep_font_pt = s.sftp_editor.renderer.font_size_pt.clamp(10.0, 24.0);
            s.sftp_editor = SftpEditorState {
                tab_id: "self-test-ssh".to_string(),
                remote_path: rpath.clone(),
                parent_dir: "/home/ops/apps".to_string(),
                file_name: fname.clone(),
                original_text: String::new(),
                uses_crlf: false,
                dirty: false,
                loading: true,
                saving: false,
                pending_reload: false,
                doc: CodeEditorDoc::from_text(&fname, "", false),
                renderer: {
                    let mut r = CodeEditorRenderer::new();
                    r.set_font_size_pt(keep_font_pt);
                    r
                },
                needs_redraw: true,
                blink_start: Some(Instant::now()),
                ..Default::default()
            };
        }
        app.set_sftp_editor_file_name(fname.into());
        app.set_sftp_editor_remote_path(rpath.as_str().into());
        app.set_sftp_editor_mode_label("ops".into());
        app.set_sftp_editor_lang_label(initial_lang.into());
        app.set_sftp_editor_dirty(false);
        app.set_sftp_editor_loading(true);
        app.set_sftp_editor_saving(false);
        app.set_sftp_editor_find_open(false);
        app.set_sftp_editor_find_query("".into());
        app.set_sftp_editor_find_count("".into());
        app.set_sftp_editor_confirm_discard(false);
        app.set_sftp_editor_error_msg("".into());
        app.set_sftp_editor_fullscreen(false);
        app.set_sftp_editor_word_wrap(false);
        app.set_show_sftp_editor_modal(true);

        // Warm-up layout pass agar sftp_editor_canvas_w / _h terisi dimensi modal nyata.
        {
            use slint::platform::WindowAdapter;
            on_ui_frame_tick(&app, &mut state.borrow_mut());
            window.request_redraw();
            let mut dummy = vec![Rgb8Pixel::new(0, 0, 0); 1600 * 950];
            window.draw_if_needed(|r| {
                r.render(&mut dummy, 1600);
            });
        }

        let synthetic_yaml = r#"# Production edge & API stack (synthetic example)
services:
  nginx-edge:
    image: nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "443:443"
      - "80:80"
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - ./certs:/etc/nginx/certs:ro
    depends_on:
      - api-gateway

  api-gateway:
    image: ghcr.io/example/api-gateway:2.4.0
    restart: unless-stopped
    environment:
      APP_ENV: "production"
      LISTEN_ADDR: "0.0.0.0:8080"
      DB_HOST: "postgres"
      REDIS_URL: "redis://redis-cache:6379/0"
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:8080/healthz"]
      interval: 15s
      timeout: 3s
      retries: 3

  postgres:
    image: postgres:17-alpine
    restart: unless-stopped
    volumes:
      - pgdata:/var/lib/postgresql/data

volumes:
  pgdata:
"#
        .to_string();
        handle_sftp_editor_loaded(
            &app,
            &mut state.borrow_mut(),
            "self-test-ssh",
            &rpath,
            synthetic_yaml,
        );
        snap("19b_sftp_code_editor.bmp")?;
        sftp_editor_close_now(&app, &mut state.borrow_mut());
    }

    {
        let mut s = state.borrow_mut();
        close_tab_internal(&app, &mut s, 0);
    }

    // 8f. Uji Telnet loopback + UI Serial COM Port Scan
    {
        use tokio::io::AsyncWriteExt;
        let mut tel_sess = AppDataStore::blank_session("telnet");
        tel_sess.name = "Core-SW01".to_string();
        let port = {
            let s = state.borrow();
            s.rt().block_on(async {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = l.local_addr().unwrap();
                tokio::spawn(async move {
                    if let Ok((mut sock, _)) = l.accept().await {
                        let _ = sock.write_all(b"\xff\xfb\x01\xff\xfd\x1fCore-SW01> show interfaces status\r\nGi1/0/1   connected    trunk      full   a-1000\r\nCore-SW01> ").await;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                });
                addr.port()
            })
        };
        tel_sess.host = "127.0.0.1".to_string();
        tel_sess.port = i64::from(port);
        {
            let mut s = state.borrow_mut();
            open_session_in_new_tab(&app, &mut s, tel_sess, None);
            for _ in 0..25 {
                on_ui_frame_tick(&app, &mut s);
                if matches!(s.tabs.first().map(|t| t.status_kind), Some(2)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) = s.tabs.first() {
                s.rt().block_on(ssh.engine.flush());
            }
        }
        assert_eq!(app.get_active_tab_proto().as_str(), "TELNET");
        snap("20_active_telnet_tab.bmp")?;
        let mut s = state.borrow_mut();
        close_tab_internal(&app, &mut s, 0);
    }

    app.invoke_open_new_session_editor();
    app.set_se_proto("serial".into());
    app.set_se_name("Switch Console".into());
    app.set_se_serial_ports(ModelRc::new(VecModel::from(vec![
        SharedString::from("COM3"),
        SharedString::from("COM6"),
    ])));
    snap("21_session_editor_serial.bmp")?;
    app.set_show_session_editor(false);

    app.invoke_open_new_session_editor();
    app.set_se_folder("Production".into());
    app.set_se_folder_picker_open(true);
    snap("22_morph_folder_select.bmp")?;
    app.set_se_folder_picker_open(false);
    app.set_show_session_editor(false);

    // 8g. Uji menu klik kanan folder (New folder / Rename folder / Delete folder + modal konfirmasi)
    app.invoke_open_folder_ctx("Production".into(), 140.0, 290.0);
    assert!(app.get_ctx_open());
    snap("23_folder_context_menu.bmp")?;
    app.invoke_close_ctx();

    app.invoke_open_folder_ctx("Production".into(), 140.0, 290.0);
    app.invoke_ctx_action("fld:delete".into());
    assert!(app.get_show_folder_modal());
    snap("24_folder_delete_confirm.bmp")?;
    app.set_show_folder_modal(false);

    // 8h. Stage 4A: RDP Status Overlay & Send Keys Menu
    {
        let mut rdp_sess = AppDataStore::blank_session("rdp");
        rdp_sess.name = "WIN-HOST-01".to_string();
        rdp_sess.host = "192.0.2.21".to_string();
        rdp_sess.port = 3389;
        let fb = LatestFrameBuffer::new(960, 600);
        let dark_bg: Vec<u8> = [15u8, 16, 19, 255]
            .iter()
            .copied()
            .cycle()
            .take(960 * 600 * 4)
            .collect();
        fb.publish_rgba(960, 600, dark_bg);
        let mut s = state.borrow_mut();
        s.tabs.push(TabRuntime {
            tab_id: "self-test-rdp".to_string(),
            session: rdp_sess,
            status_kind: 3,
            status_label: "Failed".to_string(),
            security_info: "SHA256:selfTestCertFingerprint".to_string(),
            backend: TabBackend::Rdp(RdpTabState {
                framebuffer: fb,
                handle: None,
                events: None,
                last_gen: u64::MAX,
                cursor: (480, 300),
                auto_resize: true,
                smart_sizing: true,
                scale_percent: 125,
                last_sent_scale_percent: 125,
                saved_password: Zeroizing::new(String::new()),
                last_clipboard_seq: 0,
                last_sent_clipboard: String::new(),
                last_sent_files: Vec::new(),
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                ever_connected: false,
                last_error: "RDP certificate was not trusted by user.".to_string(),
            }),
        });
        let last_idx = s.tabs.len() - 1;
        select_tab_internal(&app, &mut s, last_idx);
        on_ui_frame_tick(&app, &mut s);
    }
    app.invoke_open_rdp_keys_menu(780.0, 96.0);
    assert!(app.get_ctx_open());
    snap("25_rdp_stage_overlay_and_keys.bmp")?;
    app.invoke_close_ctx();
    {
        let mut s = state.borrow_mut();
        let last_idx = s.tabs.len() - 1;
        close_tab_internal(&app, &mut s, last_idx);
    }

    // 8c-vnc. Stage VNC aktif + HostKeyModal jenis VNC (RA2_256 + catchphrase signature)
    {
        let mut vnc_sess = AppDataStore::blank_session("vnc");
        vnc_sess.id = "self-test-vnc".to_string();
        vnc_sess.name = "DC VNC Preview".to_string();
        vnc_sess.host = "198.51.100.15".to_string();
        vnc_sess.port = 5900;
        let fb = VncFrameBuffer::new(960, 600);
        let mut rgba = Vec::with_capacity(960 * 600 * 4);
        for y in 0..600u32 {
            for x in 0..960u32 {
                let grid = x % 48 == 0 || y % 48 == 0;
                rgba.push(if grid { 46 } else { 18 });
                rgba.push(if grid { 68 } else { 26 });
                rgba.push(if grid { 104 } else { 38 });
                rgba.push(255);
            }
        }
        fb.publish_rgba(960, 600, rgba);
        let mut s = state.borrow_mut();
        s.tabs.push(TabRuntime {
            tab_id: "self-test-vnc".to_string(),
            session: vnc_sess,
            status_kind: 2,
            status_label: "Connected".to_string(),
            security_info: "RealVNC RA2_256 (AES-256-EAX)".to_string(),
            backend: TabBackend::Vnc(VncTabState {
                framebuffer: fb,
                handle: None,
                events: None,
                last_gen: u64::MAX,
                cursor: (480, 300),
                scaling_mode: "fit".to_string(),
                auto_resize: false,
                smart_sizing: true,
                view_only: false,
                enable_clipboard: true,
                saved_username: String::new(),
                saved_password: Zeroizing::new(String::new()),
                auth_failed: false,
                proto_badge: "VNC · AES-256".to_string(),
                last_clipboard_seq: 0,
                last_sent_clipboard: String::new(),
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                ever_connected: true,
                last_error: String::new(),
            }),
        });
        let last_idx = s.tabs.len() - 1;
        select_tab_internal(&app, &mut s, last_idx);
        on_ui_frame_tick(&app, &mut s);
        assert!(app.get_active_tab_is_vnc());
    }
    app.set_hk_kind("vnc".into());
    app.set_hk_is_mismatch(false);
    app.set_hk_host_entry("198.51.100.15:5900".into());
    app.set_hk_algo("RealVNC RA2_256 (RSA-2048)".into());
    app.set_hk_fingerprint(
        format_vnc_identity_fingerprint(
            "SHA256:9f84b70c2a1d3e4f5a6b7c8d9e0f112233445566",
            Some("amber-cedar-falcon-orbit"),
        )
        .as_str()
        .into(),
    );
    app.set_hk_old_snippet("".into());
    app.set_show_hostkey_modal(true);
    snap("26_vnc_stage_and_trust_modal.bmp")?;
    app.set_show_hostkey_modal(false);
    {
        let mut s = state.borrow_mut();
        let last_idx = s.tabs.len() - 1;
        close_tab_internal(&app, &mut s, last_idx);
    }

    // 8d-scroll & 8d-err. Strip Tab overflow (tanpa batang scrollbar) & pesan Authentication Failed di terminal
    {
        let rt_handle = state.borrow().rt().handle().clone();
        let mut s = state.borrow_mut();
        s.toasts.clear();
        sync_toast_model(&app, &s);
        let names = [
            "bastion-01",
            "webserver",
            "edge-gw-01",
            "db-primary",
            "cache-redis-01",
            "backup-vault",
        ];
        for (i, label) in names.iter().enumerate() {
            let mut ts = AppDataStore::blank_session("ssh");
            ts.name = (*label).to_string();
            ts.host = format!("192.0.2.{}", 70 + i);
            let eng = TerminalEngine::new(&rt_handle, 80, 24);
            if i == 2 {
                write_terminal_error_banner(
                    &eng,
                    "Authentication / Host Key Failed",
                    "SSH authentication failed for user ops@192.0.2.72:22",
                    "Verify credentials or host key, then click Reconnect.",
                );
                s.rt().block_on(eng.flush());
            } else if i == 1 {
                s.rt().block_on(async {
                    eng.feed_bytes_async(b"ops@webserver:~$ systemctl status nginx\r\nactive (running)\r\nops@webserver:~$ ").await;
                    eng.flush().await;
                });
            }
            let sftp = SftpTabState::new(&ts, "ops");
            s.tabs.push(TabRuntime {
                tab_id: format!("self-test-overflow-{i}"),
                session: ts,
                status_kind: if i == 2 { 3 } else { 2 },
                status_label: if i == 2 { "Failed".into() } else { "Connected".into() },
                security_info: String::new(),
                backend: TabBackend::Ssh(SshTabState {
                    engine: eng,
                    handle: None,
                    events: None,
                    log_path: None,
                    recording: false,
                    recording_mode: SessionLogMode::AuditWithTimestamps,
                    last_rendered_gen: u64::MAX,
                    last_pane_phys: (0, 0),
                    last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                    selection: None,
                    selection_anchor: None,
                    last_term_click: None,
                    dragging: false,
                drag_pointer_norm: None,
                last_auto_scroll_at: std::time::Instant::now(),
                    saved_password: Zeroizing::new(String::new()),
                    reconnect_attempts: 0,
                    next_reconnect_at: None,
                    reconnect_blocked: i == 2,
                    tunnels: Vec::new(),
                    sftp,
                    local_shell_cfg: None,
                }),
            });
        }
        select_tab_internal(&app, &mut s, 1);
    }
    snap("27_tab_strip_overflow.bmp")?;
    {
        let mut s = state.borrow_mut();
        select_tab_internal(&app, &mut s, 2);
    }
    snap("28_ssh_error_in_terminal.bmp")?;
    {
        let mut s = state.borrow_mut();
        while !s.tabs.is_empty() {
            let last = s.tabs.len() - 1;
            close_tab_internal(&app, &mut s, last);
        }
    }

    // 8e-restore: Uji alur Restore Workspace saat Vault terkunci -> buka kunci -> otomatis restore sesi
    {
        app.invoke_vault_lock();
        assert!(!app.get_vault_unlocked());
        let mail_id = state
            .borrow()
            .store
            .sessions
            .iter()
            .find(|s| s.name == "App-Server-01")
            .map(|s| s.id.clone())
            .ok_or("App-Server-01 session missing for restore test")?;
        {
            let mut s = state.borrow_mut();
            s.store.workspace.sessions = vec![mail_id];
            s.store.workspace.active = 0;
            let _ = s.store.save_workspace();
        }
        app.set_recovery_count(1);
        app.set_recovery_dismissed(false);
        app.invoke_restore_workspace();
        assert!(app.get_show_vault_modal(), "Vault modal harus muncul saat restore dengan vault terkunci");
        assert!(!app.get_recovery_dismissed(), "Banner recovery tidak boleh hilang sebelum vault terbuka");

        app.set_vault_master_input("new-master-2026".into());
        app.invoke_vault_unlock_or_create();
        for _ in 0..750 {
            on_ui_frame_tick(&app, &mut state.borrow_mut());
            if app.get_vault_unlocked() && state.borrow().tabs.len() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(app.get_vault_unlocked(), "Vault gagal terbuka saat uji restore workspace");
        assert!(app.get_recovery_dismissed(), "Banner recovery wajib tertutup sesudah sesi dipulihkan");
        assert_eq!(state.borrow().tabs.len(), 1, "Tab workspace wajib otomatis dipulihkan setelah vault terbuka");
        let mut s = state.borrow_mut();
        close_tab_internal(&app, &mut s, 0);
    }

    // 8e-tip: Uji tampilan floating tooltip untuk nama sesi panjang yang terpotong di sidebar
    app.invoke_preview_tooltip(
        true,
        "Production Core Firewall Cluster - Primary Node (ops@192.0.2.10:22)".into(),
        140.0,
        365.0,
    );
    snap("29_session_hover_tooltip.bmp")?;
    app.invoke_preview_tooltip(false, "".into(), 0.0, 0.0);

    // 8c. Command Palette (Ctrl+Shift+P)
    app.invoke_open_command_palette();
    assert!(app.get_show_command_palette());
    snap("13_command_palette.bmp")?;
    app.set_show_command_palette(false);

    // 8f. Uji konfirmasi tutup aplikasi (QuitConfirmModal) dengan 2 tab terbuka & Cancel mempertahankan tab
    {
        let rt_handle = state.borrow().rt().handle().clone();
        let saved_two: Vec<remox_core::Session> = state
            .borrow()
            .store
            .sessions
            .iter()
            .take(2)
            .cloned()
            .collect();
        assert_eq!(saved_two.len(), 2, "Butuh minimal 2 sesi tersimpan untuk uji QuitConfirmModal");
        {
            let mut s = state.borrow_mut();
            s.quit_confirmed = false;
            for (idx, sess) in saved_two.iter().enumerate() {
                let eng = TerminalEngine::new(&rt_handle, 80, 24);
                let sftp = SftpTabState::new(sess, "ops");
                s.tabs.push(TabRuntime {
                    tab_id: format!("self-test-quit-{idx}"),
                    session: sess.clone(),
                    status_kind: 2,
                    status_label: "Connected".into(),
                    security_info: String::new(),
                    backend: TabBackend::Ssh(SshTabState {
                        engine: eng,
                        handle: None,
                        events: None,
                        log_path: None,
                        recording: false,
                        recording_mode: SessionLogMode::AuditWithTimestamps,
                        last_rendered_gen: u64::MAX,
                        last_pane_phys: (0, 0),
                        last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                        selection: None,
                        selection_anchor: None,
                        last_term_click: None,
                        dragging: false,
                drag_pointer_norm: None,
                last_auto_scroll_at: std::time::Instant::now(),
                        saved_password: Zeroizing::new(String::new()),
                        reconnect_attempts: 0,
                        next_reconnect_at: None,
                        reconnect_blocked: false,
                        tunnels: Vec::new(),
                        sftp,
                        local_shell_cfg: None,
                    }),
                });
            }
            select_tab_internal(&app, &mut s, 0);
        }
        app.invoke_window_close();
        assert!(app.get_show_quit_modal(), "QuitConfirmModal harus tampil saat masih ada 2 tab terbuka");
        assert!(
            app.get_quit_lead_text().contains("2 open sessions"),
            "Lead text QuitConfirmModal harus menyebut '2 open sessions', actual={}",
            app.get_quit_lead_text()
        );
        snap("30_quit_confirm_modal.bmp")?;
        app.invoke_quit_cancel();
        assert!(!app.get_show_quit_modal(), "Cancel harus menutup QuitConfirmModal");
        assert_eq!(
            state.borrow().tabs.len(),
            2,
            "Cancel pada QuitConfirmModal wajib mempertahankan kedua tab tetap terbuka"
        );
        let mut s = state.borrow_mut();
        while !s.tabs.is_empty() {
            let last = s.tabs.len() - 1;
            close_tab_internal(&app, &mut s, last);
        }
    }

    // 8g-split. Multi-Pane Split View (2x2) + Broadcast Command bar (v0.3.0 showcase)
    {
        let pane_specs: [(&str, &str, &str, &[u8]); 4] = [
            (
                "web-prod-01",
                "192.0.2.11",
                "ops",
                b"\x1b[1;32mops@web-prod-01\x1b[0m:\x1b[1;34m~\x1b[0m$ systemctl is-active nginx\r\n\x1b[1;32mactive (running)\x1b[0m\r\nMemory: 48.2M (peak: 64.0M)\r\nUptime: 42d 7h  load: 0.14\r\n\x1b[1;32mops@web-prod-01\x1b[0m:\x1b[1;34m~\x1b[0m$ ",
            ),
            (
                "api-prod-02",
                "192.0.2.12",
                "ops",
                b"\x1b[1;32mops@api-prod-02\x1b[0m:\x1b[1;34m~\x1b[0m$ docker ps\r\nNAMES          STATUS\r\napi-gateway    Up 14d (healthy)\r\nworker-queue   Up 14d (healthy)\r\nredis-cache    Up 14d (healthy)\r\n\x1b[1;32mops@api-prod-02\x1b[0m:\x1b[1;34m~\x1b[0m$ ",
            ),
            (
                "db-primary",
                "198.51.100.20",
                "ops",
                b"\x1b[1;32mops@db-primary\x1b[0m:\x1b[1;34m~\x1b[0m$ pg_isready\r\n127.0.0.1:5432 - \x1b[1;32maccepting\x1b[0m\r\nReplica   | State | Lag\r\ndb-rep-01 | sync  | 0 B\r\n\x1b[1;32mops@db-primary\x1b[0m:\x1b[1;34m~\x1b[0m$ ",
            ),
            (
                "core-sw-01",
                "203.0.113.10",
                "netops",
                b"core-sw-01#show ip bgp sum\r\nRouter ID 203.0.113.10, AS 65100\r\nNeighbor       AS  PfxRcd\r\n198.51.100.1  65001   128\r\n203.0.113.1   65002    64\r\ncore-sw-01#",
            ),
        ];

        let mut pane_ids = Vec::new();
        let rt_handle = state.borrow().rt().handle().clone();
        {
            let mut s = state.borrow_mut();
            s.toasts.clear();
            sync_toast_model(&app, &s);
            for (i, (name, host, user, _)) in pane_specs.iter().enumerate() {
                let mut ts = AppDataStore::blank_session("ssh");
                ts.id = format!("self-test-split-sess-{i}");
                ts.name = (*name).to_string();
                ts.host = (*host).to_string();
                ts.username = (*user).to_string();
                ts.port = 22;
                let tid = format!("self-test-split-{i}");
                let eng = TerminalEngine::new(&rt_handle, 64, 18);
                let sftp = SftpTabState::new(&ts, user);
                s.tabs.push(TabRuntime {
                    tab_id: tid.clone(),
                    session: ts,
                    status_kind: 2,
                    status_label: "Connected".to_string(),
                    security_info: format!("Pinned ssh-ed25519 ({host}:22)"),
                    backend: TabBackend::Ssh(SshTabState {
                        engine: eng,
                        handle: None,
                        events: None,
                        log_path: None,
                        recording: false,
                        recording_mode: SessionLogMode::AuditWithTimestamps,
                        last_rendered_gen: u64::MAX,
                        last_pane_phys: (0, 0),
                        last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                        selection: None,
                        selection_anchor: None,
                        last_term_click: None,
                        dragging: false,
                        drag_pointer_norm: None,
                        last_auto_scroll_at: std::time::Instant::now(),
                        saved_password: Zeroizing::new(String::new()),
                        reconnect_attempts: 0,
                        next_reconnect_at: None,
                        reconnect_blocked: false,
                        tunnels: Vec::new(),
                        sftp,
                        local_shell_cfg: None,
                    }),
                });
                pane_ids.push(tid);
            }
            select_tab_internal(&app, &mut s, 0);
            enter_split_view(&app, &mut s, pane_ids.clone());
            toggle_broadcast_bar(&app, &mut s);
            // Selektif: 3 server Linux masuk Broadcast (amber BC), core-sw-01 dikecualikan.
            s.broadcast.selected_tab_ids.clear();
            for tid in pane_ids.iter().take(3) {
                s.broadcast.selected_tab_ids.insert(tid.clone());
            }
            sync_broadcast_props(&app, &s);
            sync_split_ui(&app, &mut s, false);
            s.toasts.clear();
            sync_toast_model(&app, &s);
        }
        app.set_broadcast_cmd_text("uptime && df -h /".into());

        // Warm-up layout pass agar stage_w / stage_h terukur nyata dengan Split View + Broadcast terbuka.
        {
            use slint::platform::WindowAdapter;
            on_ui_frame_tick(&app, &mut state.borrow_mut());
            window.request_redraw();
            let mut dummy = vec![Rgb8Pixel::new(0, 0, 0); 1600 * 950];
            window.draw_if_needed(|r| {
                r.render(&mut dummy, 1600);
            });
        }

        // Resize engine tiap pane ke dimensi 2x2 nyata lalu isi output sintetik agar wrap presisi.
        {
            let mut s = state.borrow_mut();
            let scale = 1.25_f32;
            for (slot_idx, (_, _, _, bytes)) in pane_specs.iter().enumerate() {
                let (pw, ph) = split_pane_phys_for_slot(&app, &s, slot_idx);
                let (cols, rows) = s.term_renderer.grid_dimensions_for_pixels(pw, ph, scale);
                let tid = pane_ids[slot_idx].as_str();
                let engine_opt = s.tabs.iter().find(|t| t.tab_id == tid).and_then(|t| match &t.backend {
                    TabBackend::Ssh(ssh) => Some(Arc::clone(&ssh.engine)),
                    _ => None,
                });
                if let Some(eng) = engine_opt {
                    eng.resize(cols, rows);
                    s.rt().block_on(async {
                        eng.feed_bytes_async(bytes).await;
                        eng.flush().await;
                    });
                }
                if let Some(TabRuntime { backend: TabBackend::Ssh(ssh), .. }) =
                    s.tabs.iter_mut().find(|t| t.tab_id == tid)
                {
                    ssh.last_rendered_gen = u64::MAX;
                    ssh.last_pane_phys = (0, 0);
                }
            }
            s.force_ssh_redraw = true;
            s.toasts.clear();
            sync_toast_model(&app, &s);
        }
        snap("31_split_view_broadcast.bmp")?;

        {
            let mut s = state.borrow_mut();
            s.broadcast.open = false;
            s.broadcast.selected_tab_ids.clear();
            sync_broadcast_props(&app, &s);
            app.set_broadcast_cmd_text("".into());
            s.split.active = false;
            s.split.pane_tab_ids.clear();
            s.split.exiting_until = None;
            s.split.zoomed_tab_id = None;
            sync_split_ui(&app, &mut s, false);
            while !s.tabs.is_empty() {
                let last = s.tabs.len() - 1;
                close_tab_internal(&app, &mut s, last);
            }
        }
    }

    // 9. Mode Terang (Light Mode) + modal Sesi Baru dalam Mode Terang
    app.invoke_toggle_ui_theme();
    assert!(app.global::<Theme>().get_light_mode());
    {
        let mut s = state.borrow_mut();
        s.toasts.clear();
        sync_toast_model(&app, &s);
    }
    snap("09_light_mode.bmp")?;
    app.invoke_open_new_session_editor();
    snap("11_light_modal.bmp")?;
    app.set_show_session_editor(false);
    app.invoke_toggle_ui_theme();

    // 10. Jendela pendek (960x540 logis @125% = 1200x675 fisik) -> pastikan modal muat & ScrollView aktif
    window.set_size(slint::PhysicalSize::new(1200, 675));
    app.window()
        .dispatch_event(slint::platform::WindowEvent::Resized {
            size: slint::LogicalSize::new(960.0, 540.0),
        });
    app.invoke_open_new_session_editor();
    snap("10_short_window_scroll.bmp")?;
    app.set_show_session_editor(false);

    drop(_guard);
    let _ = std::fs::remove_dir_all(&temp_data);

    let report = json!({
        "status": "PASS",
        "screenshots": shots,
        "sessions_total": state.borrow().store.sessions.len(),
        "vault_creds": app.get_cred_rows().row_count(),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    state.borrow_mut().shutdown_cleanly();
    Ok(())
}

#[cfg(test)]
mod ui_tests {
    use super::{
        find_open_serial_tab_index, parse_quick_connect_target, physical_span, SftpTabState,
        TabBackend, TabRuntime, TerminalEngine,
    };
    use crate::session_mgr::AppDataStore;
    use std::sync::Arc;
    use zeroize::Zeroizing;

    #[test]
    fn find_open_serial_tab_index_enforces_single_tab_per_port() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut s1 = AppDataStore::blank_session("serial");
        s1.serial_port = "COM3".to_string();
        let engine = TerminalEngine::new(rt.handle(), 80, 24);
        let sftp = SftpTabState::new(&s1, "root");
        let tabs = vec![TabRuntime {
            tab_id: "t-1".to_string(),
            session: s1,
            status_kind: 2,
            status_label: "Connected".to_string(),
            security_info: String::new(),
            backend: TabBackend::Ssh(super::SshTabState {
                engine: Arc::clone(&engine),
                handle: None,
                events: None,
                log_path: None,
                recording: false,
                recording_mode: remox_ssh::SessionLogMode::AuditWithTimestamps,
                last_rendered_gen: u64::MAX,
                last_pane_phys: (0, 0),
                last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                selection: None,
                selection_anchor: None,
                last_term_click: None,
                dragging: false,
                drag_pointer_norm: None,
                last_auto_scroll_at: std::time::Instant::now(),
                saved_password: Zeroizing::new(String::new()),
                reconnect_attempts: 0,
                next_reconnect_at: None,
                reconnect_blocked: false,
                tunnels: Vec::new(),
                sftp,
                local_shell_cfg: None,
            }),
        }];
        assert_eq!(find_open_serial_tab_index(&tabs, "com3"), Some(0));
        assert_eq!(find_open_serial_tab_index(&tabs, " COM3 "), Some(0));
        assert_eq!(find_open_serial_tab_index(&tabs, "COM4"), None);
    }

    #[test]
    fn physical_span_matches_euclid_box_round_across_fractional_dpi() {
        for scale in [1.25_f32, 1.5_f32, 1.75_f32] {
            for origin_i in 0..=40 {
                for extent_i in 200..=260 {
                    let origin = origin_i as f32 * 0.25 + 266.0;
                    let extent = extent_i as f32 * 0.3 + 700.0;
                    let expected = (((origin + extent) * scale).round() - (origin * scale).round())
                        .max(64.0) as u32;
                    assert_eq!(physical_span(origin, extent, scale), expected);
                }
            }
        }
        // Contoh konkret saat (extent * scale).round() berbeda 1 px dari ((origin + extent) * scale).round() - (origin * scale).round()
        assert_eq!(physical_span(1.2, 100.4, 1.25), 125);
        assert_ne!((100.4_f32 * 1.25).round() as u32, 125);
    }

    #[test]
    fn quick_connect_parses_ssh_cli_user_host_and_port() {
        assert_eq!(
            parse_quick_connect_target("ssh root@10.0.0.1 -p 2222", "ssh", "22"),
            ("root".to_string(), "10.0.0.1".to_string(), 2222)
        );
        assert_eq!(
            parse_quick_connect_target("ops@192.0.2.50:2202", "ssh", "22"),
            ("ops".to_string(), "192.0.2.50".to_string(), 2202)
        );
        assert_eq!(
            parse_quick_connect_target(".\\admin@192.0.2.10", "rdp", "3389"),
            (".\\admin".to_string(), "192.0.2.10".to_string(), 3389)
        );
        assert_eq!(
            parse_quick_connect_target("COM3", "serial", "115200"),
            (String::new(), "COM3".to_string(), 115200)
        );
    }

    #[test]
    fn rdp_smart_sizing_pointer_mapping_handles_letterbox_and_exact_fit() {
        use super::map_rdp_pointer_coords;
        // 1920x1080 (16:9) ditempatkan pada stage 1000x800 (contain: 1000x562.5, y offset 118.75).
        assert_eq!(
            map_rdp_pointer_coords(0.5, 0.5, 1000.0, 800.0, 1920, 1080, true),
            (960, 540)
        );
        // Klik pada letterbox atas harus menempel pada y = 0, bukan di luar batas.
        assert_eq!(
            map_rdp_pointer_coords(0.0, 0.0, 1000.0, 800.0, 1920, 1080, true),
            (0, 0)
        );
        // Klik pada letterbox bawah (py = 681.25 -> ujung bawah) menempel ke y = 1079.
        assert_eq!(
            map_rdp_pointer_coords(1.0, 1.0, 1000.0, 800.0, 1920, 1080, true),
            (1919, 1079)
        );
        // Mode 1:1 memetakan koordinat penuh langsung tanpa offset letterbox.
        assert_eq!(
            map_rdp_pointer_coords(0.5, 0.25, 1000.0, 800.0, 1920, 1080, false),
            (960, 270)
        );
    }

    #[test]
    fn vnc_identity_formatting_includes_optional_catchphrase_and_scaling_defaults() {
        use super::format_vnc_identity_fingerprint;
        assert_eq!(
            format_vnc_identity_fingerprint("SHA256:abc", Some("amber-cedar-falcon-orbit")),
            "SHA256:abc\nSignature   : amber-cedar-falcon-orbit"
        );
        assert_eq!(
            format_vnc_identity_fingerprint("SHA256:abc", None),
            "SHA256:abc"
        );
        let sess = AppDataStore::blank_session("vnc");
        assert_eq!(sess.conn_type, "vnc");
        assert_eq!(sess.port, 5900);
        assert_eq!(sess.vnc_scaling, "fit");
        assert!(sess.vnc_clipboard);
    }

    #[test]
    fn quit_confirm_summary_handles_empty_overflow_and_busy_transfers() {
        use super::{build_quit_confirm_summary, TransferItemState};
        use std::time::Instant;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let make_tab = |i: usize, saved_id: &str, busy_status: Option<&str>| {
            let mut sess = AppDataStore::blank_session("ssh");
            sess.id = saved_id.to_string();
            sess.name = format!("node-{i}");
            sess.host = format!("10.0.0.{}", i + 1);
            let eng = TerminalEngine::new(rt.handle(), 80, 24);
            let mut sftp = SftpTabState::new(&sess, "ops");
            if let Some(st) = busy_status {
                sftp.transfers.push(TransferItemState {
                    id: format!("tr-{i}"),
                    name: "bundle.tar.gz".to_string(),
                    local_path: "C:\\tmp\\bundle.tar.gz".to_string(),
                    remote_path: "/tmp/bundle.tar.gz".to_string(),
                    is_upload: true,
                    is_dir: false,
                    bytes_done: 10,
                    total_bytes: 100,
                    progress: 0.1,
                    status: st.to_string(),
                    error: None,
                    started_at: Instant::now(),
                    elapsed_secs: None,
                });
            }
            TabRuntime {
                tab_id: format!("t-{i}"),
                session: sess,
                status_kind: 2,
                status_label: "Connected".into(),
                security_info: String::new(),
                backend: TabBackend::Ssh(super::SshTabState {
                    engine: eng,
                    handle: None,
                    events: None,
                    log_path: None,
                    recording: false,
                    recording_mode: remox_ssh::SessionLogMode::AuditWithTimestamps,
                    last_rendered_gen: u64::MAX,
                    last_pane_phys: (0, 0),
                    last_cursor_overlay: (false, -1, -1, 0, 0, [0, 0, 0]),
                    selection: None,
                    selection_anchor: None,
                    last_term_click: None,
                    dragging: false,
                drag_pointer_norm: None,
                last_auto_scroll_at: std::time::Instant::now(),
                    saved_password: Zeroizing::new(String::new()),
                    reconnect_attempts: 0,
                    next_reconnect_at: None,
                    reconnect_blocked: false,
                    tunnels: Vec::new(),
                    sftp,
                    local_shell_cfg: None,
                }),
            }
        };

        // 0 tab & 0 transfer -> langsung keluar tanpa modal
        assert!(build_quit_confirm_summary(&[], &[]).is_none());

        // 2 tab tersimpan, tanpa transfer aktif
        let mut saved_sess = AppDataStore::blank_session("ssh");
        saved_sess.id = "saved-0".to_string();
        let two = vec![make_tab(0, "saved-0", None), make_tab(1, "", None)];
        let sum2 = build_quit_confirm_summary(&two, &[saved_sess]).unwrap();
        assert_eq!(sum2.lead_text, "This will disconnect 2 open sessions.");
        assert_eq!(sum2.rows.len(), 2);
        assert!(sum2.busy_text.is_empty());
        assert!(sum2.show_restore_note);

        // 6 tab dengan 2 transfer sibuk -> 4 tab + baris 'and 2 more' + peringatan sibuk
        let six = vec![
            make_tab(0, "", Some("running")),
            make_tab(1, "", Some("queued")),
            make_tab(2, "", Some("done")),
            make_tab(3, "", None),
            make_tab(4, "", None),
            make_tab(5, "", None),
        ];
        let sum6 = build_quit_confirm_summary(&six, &[]).unwrap();
        assert_eq!(sum6.lead_text, "This will disconnect 6 open sessions.");
        assert_eq!(sum6.rows.len(), 5);
        assert!(sum6.rows[4].is_more);
        assert_eq!(sum6.rows[4].name.as_str(), "and 2 more");
        assert_eq!(
            sum6.busy_text,
            "2 file operations are still running. Partial files may remain."
        );
        assert!(!sum6.show_restore_note);
    }

    #[test]
    fn build_stage_rgba_image_scales_smoothly_and_keeps_aspect() {
        // 4x2 checkerboard (hitam & putih)
        let mut src = Vec::with_capacity(4 * 2 * 4);
        for y in 0..2 {
            for x in 0..4 {
                let v = if (x + y) % 2 == 0 { 0u8 } else { 200u8 };
                src.extend_from_slice(&[v, v, v, 255]);
            }
        }

        // Non-smart sizing -> 1:1 passthrough
        let exact = super::build_stage_rgba_image(&src, 4, 2, 2, 2, false);
        assert_eq!((exact.width(), exact.height()), (4, 2));
        assert_eq!(exact.as_bytes()[0], 0);

        // Downscale 4x2 ke kotak 2x2 -> hasil 2x1 dengan box averaging (~100)
        let down = super::build_stage_rgba_image(&src, 4, 2, 2, 2, true);
        assert_eq!((down.width(), down.height()), (2, 1));
        assert_eq!(down.as_bytes()[0], 100);
        assert_eq!(down.as_bytes()[4], 100);

        // Upscale 4x2 ke kotak 8x6 -> mempertahankan rasio aspek 2:1 -> 8x4
        let up = super::build_stage_rgba_image(&src, 4, 2, 8, 6, true);
        assert_eq!((up.width(), up.height()), (8, 4));
    }

    #[test]
    fn terminal_context_menu_items_and_select_all_bounds_work() {
        assert_eq!(super::terminal_select_all_bounds(0, 24), None);
        assert_eq!(super::terminal_select_all_bounds(80, 0), None);
        assert_eq!(
            super::terminal_select_all_bounds(80, 24),
            Some(((0, 0), (79, 23)))
        );

        let win_items = super::build_terminal_ctx_items(false, false, false);
        assert_eq!(win_items.len(), 9);
        assert_eq!(win_items[0].id.as_str(), "term:copy");
        assert_eq!(win_items[0].shortcut.as_str(), "Ctrl+Shift+C");
        assert!(win_items[0].disabled);
        assert_eq!(win_items[1].id.as_str(), "term:paste");
        assert_eq!(win_items[1].shortcut.as_str(), "Ctrl+Shift+V");
        assert!(!win_items[1].disabled);
        assert_eq!(win_items[2].id.as_str(), "term:select_all");
        assert_eq!(win_items[3].id.as_str(), "term:find");
        assert_eq!(win_items[3].shortcut.as_str(), "Ctrl+Shift+F");
        assert!(win_items[4].is_sep);
        assert_eq!(win_items[5].id.as_str(), "term:clear");
        assert!(win_items[6].is_sep);
        assert_eq!(win_items[7].id.as_str(), "term:record_network");
        assert_eq!(win_items[8].id.as_str(), "term:record_audit");

        let mac_items = super::build_terminal_ctx_items(true, true, true);
        assert_eq!(mac_items[0].shortcut.as_str(), "Cmd+C");
        assert!(!mac_items[0].disabled);
        assert_eq!(mac_items[1].shortcut.as_str(), "Cmd+V");
        assert_eq!(mac_items[3].shortcut.as_str(), "Cmd+F");
        assert_eq!(mac_items.len(), 8);
        assert_eq!(mac_items[7].id.as_str(), "term:record_stop");
    }

    #[test]
    fn terminal_word_and_line_selection_bounds_work() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 60, 4);
        rt.block_on(async {
            engine
                .feed_bytes_async(b"ops@10.10.2.180:/var/log/app.log ok\r\n")
                .await;
            engine.flush().await;
        });
        let snap = engine.snapshot();
        // Double-click inside the host/path token (col 8 -> '10.10.2.180')
        let (ws, we) = super::terminal_word_bounds(&snap, 8, 0).unwrap();
        assert_eq!(
            snap.extract_selection_text(ws, we),
            "ops@10.10.2.180:/var/log/app.log"
        );
        // Triple-click selects the entire trimmed row
        let (ls, le) = super::terminal_line_bounds(&snap, 0).unwrap();
        assert_eq!(
            snap.extract_selection_text(ls, le),
            "ops@10.10.2.180:/var/log/app.log ok"
        );
    }

    #[test]
    fn primary_mod_distinguishes_macos_and_windows_and_os_drop_validation() {
        // Windows: Ctrl tanpa Super
        assert!(super::is_primary_mod(true, false, false));
        assert!(!super::is_primary_mod(false, true, false));
        assert!(!super::is_primary_mod(true, true, false));

        // macOS: Cmd (Super) tanpa Ctrl
        assert!(super::is_primary_mod(false, true, true));
        assert!(!super::is_primary_mod(true, false, true));
        assert!(!super::is_primary_mod(true, true, true));

        let tmp = tempfile::tempdir().unwrap();
        let file_path = tmp.path().join("sample.txt");
        std::fs::write(&file_path, b"hello").unwrap();
        let dir_path = tmp.path().join("subdir");
        std::fs::create_dir(&dir_path).unwrap();
        let missing_path = tmp.path().join("missing.bin");

        let entries = super::collect_drop_upload_entries(vec![
            file_path.clone(),
            dir_path.clone(),
            missing_path,
        ]);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].1, "sample.txt");
        assert!(!entries[0].2);
        assert_eq!(entries[1].1, "subdir");
        assert!(entries[1].2);
    }

    #[test]
    fn format_copy_toast_message_summarizes_without_leaking_text() {
        let single = super::format_copy_toast_message("super-secret-token");
        assert_eq!(single, "Copied 18 characters to clipboard.");
        assert!(!single.contains("secret"));

        let one_char = super::format_copy_toast_message("x");
        assert_eq!(one_char, "Copied 1 character to clipboard.");

        let multi = super::format_copy_toast_message("line1\nline2\nline3");
        assert_eq!(multi, "Copied 3 lines (17 characters) to clipboard.");
        assert!(!multi.contains("line1"));
    }

    #[test]
    fn broadcast_history_navigation_steps_back_and_forward_cleanly() {
        let history = vec!["uptime".to_string(), "df -h".to_string()];
        let mut idx = None;
        assert_eq!(
            super::broadcast_history_navigate(&history, &mut idx, -1).as_deref(),
            Some("df -h")
        );
        assert_eq!(idx, Some(1));
        assert_eq!(
            super::broadcast_history_navigate(&history, &mut idx, -1).as_deref(),
            Some("uptime")
        );
        assert_eq!(idx, Some(0));
        // Clamps at oldest entry
        assert_eq!(
            super::broadcast_history_navigate(&history, &mut idx, -1).as_deref(),
            Some("uptime")
        );
        assert_eq!(
            super::broadcast_history_navigate(&history, &mut idx, 1).as_deref(),
            Some("df -h")
        );
        // Stepping past newest clears back to empty draft
        assert_eq!(
            super::broadcast_history_navigate(&history, &mut idx, 1).as_deref(),
            Some("")
        );
        assert_eq!(idx, None);
    }

    #[test]
    fn sftp_editor_line_ending_preservation_and_meta_work() {
        let (norm_lf, crlf_false) = super::normalize_editor_text("a=1\nb=2\n");
        assert!(!crlf_false);
        assert_eq!(norm_lf, "a=1\nb=2\n");
        assert_eq!(super::restore_editor_line_endings(&norm_lf, crlf_false), "a=1\nb=2\n");
        assert_eq!(super::format_editor_meta(&norm_lf, crlf_false), "UTF-8 · LF · 3 line(s) · 8 B");

        let (norm_crlf, crlf_true) = super::normalize_editor_text("a=1\r\nb=2");
        assert!(crlf_true);
        assert_eq!(norm_crlf, "a=1\nb=2");
        assert_eq!(super::restore_editor_line_endings(&norm_crlf, crlf_true), "a=1\r\nb=2");
        assert_eq!(super::format_editor_meta(&norm_crlf, crlf_true), "UTF-8 · CRLF · 2 line(s) · 8 B");
    }

    #[test]
    fn build_ssh_connect_config_resolves_jump_chain_manual_jump_and_cycle_guard() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = AppDataStore::load(dir.path()).unwrap();

        let mut bastion = AppDataStore::blank_session("ssh");
        bastion.id = "bastion-hop".to_string();
        bastion.name = "Bastion".to_string();
        bastion.host = "10.0.0.10".to_string();
        bastion.port = 2222;
        bastion.username = "jumpuser".to_string();

        let mut target = AppDataStore::blank_session("ssh");
        target.id = "target-host".to_string();
        target.name = "Target".to_string();
        target.host = "10.1.0.20".to_string();
        target.port = 22;
        target.username = "appuser".to_string();
        target.jump_session_id = "bastion-hop".to_string();
        target.port_forwards = vec![remox_core::PortForwardRule {
            id: "tun-db".to_string(),
            name: "Postgres".to_string(),
            kind: remox_core::PortForwardKind::Local,
            bind_host: "127.0.0.1".to_string(),
            bind_port: 15432,
            target_host: "127.0.0.1".to_string(),
            target_port: 5432,
            auto_start: true,
        }];

        // Siklus A -> B -> A tidak boleh menyebabkan rekursi tak hingga.
        let mut cyc_a = AppDataStore::blank_session("ssh");
        cyc_a.id = "cyc-a".to_string();
        cyc_a.host = "10.0.1.1".to_string();
        cyc_a.jump_session_id = "cyc-b".to_string();
        let mut cyc_b = AppDataStore::blank_session("ssh");
        cyc_b.id = "cyc-b".to_string();
        cyc_b.host = "10.0.1.2".to_string();
        cyc_b.jump_session_id = "cyc-a".to_string();

        store.sessions = vec![bastion.clone(), target.clone(), cyc_a.clone(), cyc_b];

        let pw = Zeroizing::new(String::new());
        let cfg = super::build_ssh_connect_config(&store, &target, &pw, None, 80, 24);
        assert_eq!(cfg.host, "10.1.0.20");
        assert_eq!(cfg.port_forwards.len(), 1);
        let j1 = cfg.jump_host.expect("saved bastion hop resolved");
        assert_eq!(j1.host, "10.0.0.10");
        assert_eq!(j1.port, 2222);
        assert_eq!(j1.username, "jumpuser");
        assert!(j1.port_forwards.is_empty());

        // Manual jump_host fallback saat jump_session_id kosong.
        let mut manual_target = AppDataStore::blank_session("ssh");
        manual_target.id = "manual-target".to_string();
        manual_target.host = "10.2.0.5".to_string();
        manual_target.username = "fallback".to_string();
        manual_target.jump_host = "ops@edge.example.com:2200".to_string();
        let mcfg = super::build_ssh_connect_config(&store, &manual_target, &pw, None, 80, 24);
        let mj = mcfg.jump_host.expect("manual jump spec parsed");
        assert_eq!(mj.host, "edge.example.com");
        assert_eq!(mj.port, 2200);
        assert_eq!(mj.username, "ops");

        // Uji pelindung siklus A -> B -> A berhenti bersih di hop B.
        let ccfg = super::build_ssh_connect_config(&store, &cyc_a, &pw, None, 80, 24);
        let hop_b = ccfg.jump_host.expect("cyc-a resolves hop cyc-b");
        assert_eq!(hop_b.host, "10.0.1.2");
        assert!(hop_b.jump_host.is_none(), "cycle back to cyc-a must be stopped");
    }

    #[test]
    fn vault_auto_lock_and_cred_usage_helpers_work() {
        assert!(!super::should_auto_lock_vault(false, Some(5), 600));
        assert!(!super::should_auto_lock_vault(true, None, 600));
        assert!(!super::should_auto_lock_vault(true, Some(0), 600));
        assert!(!super::should_auto_lock_vault(true, Some(15), 899));
        assert!(super::should_auto_lock_vault(true, Some(15), 900));

        let mut s1 = AppDataStore::blank_session("ssh");
        s1.credential_id = "cred-a".to_string();
        let mut s2 = AppDataStore::blank_session("rdp");
        s2.credential_id = " cred-a ".to_string();
        let mut s3 = AppDataStore::blank_session("ssh");
        s3.credential_id = "cred-b".to_string();
        let list = vec![s1, s2, s3];
        assert_eq!(super::count_cred_usage(&list, "cred-a"), 2);
        assert_eq!(super::count_cred_usage(&list, "cred-b"), 1);
        assert_eq!(super::count_cred_usage(&list, "cred-missing"), 0);
    }

    #[test]
    fn bounded_runtime_shutdown_does_not_hang_on_slow_blocking_task() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        rt.spawn_blocking(move || {
            let _ = started_tx.send(());
            std::thread::sleep(std::time::Duration::from_secs(5));
        });
        started_rx.recv().unwrap();
        let t0 = std::time::Instant::now();
        super::shutdown_tokio_runtime_bounded(rt, std::time::Duration::from_millis(120));
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(1),
            "runtime shutdown harus selesai sesuai batas timeout"
        );
    }

    #[test]
    fn pointer_to_grid_point_and_drag_autoscroll_work_across_edges() {
        assert_eq!(super::drag_autoscroll_delta(0.5), 0);
        assert_eq!(super::drag_autoscroll_delta(-0.02), 1);
        assert_eq!(super::drag_autoscroll_delta(-0.12), 2);
        assert_eq!(super::drag_autoscroll_delta(-0.35), 4);
        assert_eq!(super::drag_autoscroll_delta(1.02), -1);
        assert_eq!(super::drag_autoscroll_delta(1.12), -2);
        assert_eq!(super::drag_autoscroll_delta(1.35), -4);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 40, 10);
        rt.block_on(async {
            for i in 1..=25 {
                let line = format!("LINE_{i:02}\r\n");
                engine.feed_bytes_async(line.as_bytes()).await;
            }
            engine.flush().await;
        });
        let snap_bottom = engine.snapshot();
        assert_eq!(snap_bottom.display_offset, 0);
        let mut renderer = super::TerminalRenderer::new();

        // Menyeret melewati tepi bawah saat sudah di dasar memilih sampai kolom akhir baris terakhir
        let edge_bottom = super::pointer_to_grid_point(&mut renderer, 0.2, 1.05, 640, 320, 1.0, &snap_bottom);
        assert_eq!(edge_bottom, (39, 9));

        // Menggulir ke riwayat paling atas dan menyeret melewati tepi atas memilih awal riwayat
        engine.scroll_lines(snap_bottom.history_size as i32);
        rt.block_on(engine.flush());
        let snap_top = engine.snapshot();
        let edge_top = super::pointer_to_grid_point(&mut renderer, 0.7, -0.05, 640, 320, 1.0, &snap_top);
        assert_eq!(edge_top, (0, -(snap_top.history_size as i32)));
    }

    #[test]
    fn paste_normalizes_crlf_and_broadcasts_with_per_tab_bracketed_paste() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let eng_plain = TerminalEngine::new(rt.handle(), 40, 10);
        let eng_bp = TerminalEngine::new(rt.handle(), 40, 10);
        rt.block_on(async {
            eng_bp.feed_bytes_async(b"\x1b[?2004h").await;
            eng_bp.flush().await;
            eng_plain.flush().await;
        });
        assert!(!eng_plain.input_modes().bracketed_paste);
        assert!(eng_bp.input_modes().bracketed_paste);

        // Verify per-tab encoding matches what send_paste_text_to_tab dispatches
        let plain_bytes = super::encode_terminal_paste("a\r\nb\nc", eng_plain.input_modes().bracketed_paste);
        let bp_bytes = super::encode_terminal_paste("a\r\nb\nc", eng_bp.input_modes().bracketed_paste);
        assert_eq!(plain_bytes, b"a\rb\rc".to_vec());
        assert_eq!(bp_bytes, b"\x1b[200~a\rb\rc\x1b[201~".to_vec());

        // Ensure feeding encoded plain CRLF text into a terminal renders clean lines without double blank lines
        rt.block_on(async {
            let clean = std::str::from_utf8(&plain_bytes).unwrap().replace('\r', "\r\n");
            eng_plain.feed_bytes_async(clean.as_bytes()).await;
            eng_plain.flush().await;
        });
        let visible = eng_plain.extract_visible_text();
        let non_empty: Vec<&str> = visible.lines().take(3).collect();
        assert_eq!(non_empty, vec!["a", "b", "c"]);
    }

    #[test]
    fn toolbar_density_normalization_and_settings_roundtrip() {
        assert_eq!(super::normalize_toolbar_density("full"), "full");
        assert_eq!(super::normalize_toolbar_density("Adaptive"), "adaptive");
        assert_eq!(super::normalize_toolbar_density("smart"), "adaptive");
        assert_eq!(super::normalize_toolbar_density("icon-only"), "icon-only");
        assert_eq!(super::normalize_toolbar_density("icon_only"), "icon-only");
        assert_eq!(super::normalize_toolbar_density("icons"), "icon-only");
        assert_eq!(super::normalize_toolbar_density("compact"), "icon-only");
        assert_eq!(super::normalize_toolbar_density("unknown"), "full");

        let mut settings = remox_core::models::AppSettings::default();
        assert_eq!(settings.toolbar_density, None);
        settings.toolbar_density = Some("adaptive".to_string());
        let json = serde_json::to_string(&settings).unwrap();
        let decoded: remox_core::models::AppSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.toolbar_density.as_deref(), Some("adaptive"));
    }
}

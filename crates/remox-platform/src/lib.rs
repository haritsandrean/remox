//! Abstraksi platform OS, kebijakan clipboard, deteksi sesi RDP, dan pemetaan input fisik.

pub mod clipboard;
pub mod data_dir;
pub mod dialogs;
pub mod keyboard;
pub mod single_instance;
pub mod windows_env;

pub use clipboard::{
    decode_dropfiles, encode_dropfiles_wide, ClipboardContent, ClipboardError, ClipboardService,
};
pub use data_dir::{harden_private_dir, harden_private_file, resolve_preview_data_dir};
pub use dialogs::{pick_folder, pick_open_file, pick_save_file};
pub use keyboard::{
    classify_terminal_shortcut, classify_terminal_shortcut_with_super, encode_terminal_paste,
    normalize_terminal_line_endings, physical_key_to_rdp_scancode, terminal_key_to_bytes,
    terminal_key_to_bytes_with_mode, AppShortcut, KeyDecision, PhysicalKey,
};
pub use single_instance::{data_dir_lock_id, SingleInstanceGuard};
pub use windows_env::{
    attach_parent_console_if_needed, enumerate_local_drives, is_remote_session,
    parse_renderer_pref, resolve_renderer_mode, select_renderer_mode,
    suppress_critical_error_dialogs, LocalDriveInfo, RendererMode,
};

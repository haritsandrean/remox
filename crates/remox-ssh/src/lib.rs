//! Engine terminal `alacritty_terminal` dan klien SSH asinkron berbasis `russh`.

pub mod client;
pub mod local;
pub mod logger;
pub mod serial;
pub mod sftp;
pub mod telnet;
pub mod terminal;
pub mod tunnel;

pub use client::{
    build_preferred_algorithms, looks_like_password_prompt_at_end, verify_known_host_entry,
    HostKeyCheck, HostKeyDecision, MfaPromptItem, SshAuth, SshCommand, SshConnectConfig, SshError,
    SshEvent, SshSessionHandle, SshState,
};
pub use local::{
    detect_available_shells, parse_wsl_list_output, LocalConnectConfig, LocalEvent,
    LocalSessionHandle, LocalShellInfo,
};
pub use logger::{AnsiStripper, SessionLogMode, SessionLogger};
pub use serial::{
    list_available_serial_ports, SerialConnectConfig, SerialEvent, SerialPortInfo,
    SerialSessionHandle,
};
pub use sftp::{
    build_elevated_sftp_command, join_remote_path, normalize_remote_dir, sanitize_entry_name,
    validate_sudo_account, validate_text_file_bytes, SftpAccessMode, SftpEntry, SftpEvent,
    SftpSessionHandle, TransferDirection, TransferProgress, MAX_QUICK_EDIT_BYTES,
};
pub use telnet::{TelnetConnectConfig, TelnetEvent, TelnetNegotiator, TelnetSessionHandle};
pub use terminal::{
    resolve_color_rgb, FloodMetrics, TerminalCell, TerminalCwd, TerminalEngine, TerminalInputModes,
    TerminalSnapshot, DEFAULT_BG, DEFAULT_FG,
};
pub use tunnel::{send_socks5_reply, socks5_handshake, TunnelStatusUpdate};

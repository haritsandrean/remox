//! Struktur data kanonik yang kompatibel dengan skema `.netshell` Remox `0.1.0-preview.15`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

fn default_port() -> i64 {
    22
}
fn default_auth_type() -> String {
    "password".to_string()
}
fn default_color() -> String {
    "#2f81f7".to_string()
}
fn default_cred_color() -> String {
    "#79c0ff".to_string()
}
fn default_rdp_resolution() -> String {
    "auto".to_string()
}
fn default_rdp_scale() -> String {
    "auto".to_string()
}
fn default_rdp_keyboard() -> String {
    "local".to_string()
}
fn default_vnc_scaling() -> String {
    "fit".to_string()
}
fn default_true() -> bool {
    true
}
fn default_post_login_delay() -> i64 {
    800
}
fn default_terminal_type() -> String {
    "xterm-256color".to_string()
}
fn default_conn_type() -> String {
    "ssh".to_string()
}
fn default_baud() -> i64 {
    9600
}
fn default_data_bits() -> i64 {
    8
}
fn default_parity() -> String {
    "N".to_string()
}
fn default_stop_bits() -> f64 {
    1.0
}
fn default_flow_control() -> String {
    "none".to_string()
}
fn default_elevate_method() -> String {
    "sudo".to_string()
}
fn default_sudo_cmd() -> String {
    "sudo -i".to_string()
}
fn default_reconnect_delay() -> i64 {
    5
}
fn default_reconnect_max() -> i64 {
    5
}
fn default_loopback_host() -> String {
    "127.0.0.1".to_string()
}

/// Jenis tunnel SSH port forwarding (`-L`, `-R`, `-D`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PortForwardKind {
    Local,
    Remote,
    Dynamic,
}

/// Satu aturan SSH port forwarding per sesi.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortForwardRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub kind: PortForwardKind,
    #[serde(default = "default_loopback_host")]
    pub bind_host: String,
    pub bind_port: u16,
    #[serde(default)]
    pub target_host: String,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default = "default_true")]
    pub auto_start: bool,
}

/// Representasi sesi koneksi Remox yang kompatibel dengan `main.Session`.
/// Field tak dikenal disimpan di `extra` agar round-trip tetap utuh.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Session {
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub key_file: String,
    #[serde(default = "default_auth_type")]
    pub auth_type: String,
    #[serde(default = "default_color")]
    pub color: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub keep_alive: i64,
    #[serde(default)]
    pub compression: bool,
    #[serde(default)]
    pub agent_forward: bool,
    #[serde(default = "default_rdp_resolution")]
    pub rdp_resolution: String,
    #[serde(default = "default_rdp_scale")]
    pub rdp_scale: String,
    #[serde(default = "default_true")]
    pub rdp_clipboard: bool,
    #[serde(default)]
    pub rdp_drives: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rdp_drive_paths: Vec<String>,
    #[serde(default = "default_rdp_keyboard")]
    pub rdp_keyboard: String,
    #[serde(default = "default_vnc_scaling")]
    pub vnc_scaling: String,
    #[serde(default)]
    pub vnc_view_only: bool,
    #[serde(default = "default_true")]
    pub vnc_clipboard: bool,
    #[serde(default)]
    pub post_login_cmd: String,
    #[serde(default = "default_post_login_delay")]
    pub post_login_delay: i64,
    #[serde(default = "default_terminal_type")]
    pub terminal_type: String,
    #[serde(default)]
    pub ssh_notes: String,
    #[serde(default = "default_conn_type")]
    pub conn_type: String,
    #[serde(default)]
    pub serial_port: String,
    #[serde(default = "default_baud")]
    pub baud: i64,
    #[serde(default = "default_data_bits")]
    pub data_bits: i64,
    #[serde(default = "default_parity")]
    pub parity: String,
    #[serde(default = "default_stop_bits")]
    pub stop_bits: f64,
    #[serde(default = "default_flow_control")]
    pub flow_control: String,
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub auto_sudo: bool,
    #[serde(default = "default_elevate_method")]
    pub elevate_method: String,
    #[serde(default = "default_sudo_cmd")]
    pub sudo_cmd: String,
    #[serde(default = "default_true")]
    pub sudo_use_saved_pw: bool,
    #[serde(default)]
    pub root_password: String,
    #[serde(default)]
    pub enc_root_password: String,
    #[serde(default)]
    pub ssh_options: String,
    #[serde(default)]
    pub sftp_sudo: bool,
    #[serde(default)]
    pub enc_password: String,
    #[serde(default)]
    pub legacy_algos: bool,
    #[serde(default)]
    pub auto_reconnect: bool,
    #[serde(default = "default_reconnect_delay")]
    pub reconnect_delay: i64,
    #[serde(default = "default_reconnect_max")]
    pub reconnect_max: i64,
    #[serde(default)]
    pub no_auto_log: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub log_format: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jump_session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jump_host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_forwards: Vec<PortForwardRule>,
    #[serde(default)]
    pub id: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Session {
    /// Deserialisasi toleran seperti `main.Session.from_dict()` di Python: wajib punya
    /// `name` dan `host` bertipe string, sedangkan field opsional yang bertipe keliru
    /// memakai nilai default (validasi ketat tetap dijalankan oleh `validate_session`).
    pub fn from_legacy_json(value: &Value) -> Result<Self, serde_json::Error> {
        match serde_json::from_value::<Self>(value.clone()) {
            Ok(session) => Ok(session),
            Err(orig_err) => {
                let Some(obj) = value.as_object() else {
                    return Err(orig_err);
                };
                if !matches!(obj.get("name"), Some(Value::String(_)))
                    || !matches!(obj.get("host"), Some(Value::String(_)))
                {
                    return Err(orig_err);
                }

                const STR_FIELDS: &[&str] = &[
                    "username", "password", "key_file", "auth_type", "color", "folder",
                    "rdp_resolution", "rdp_scale", "rdp_keyboard", "vnc_scaling",
                    "post_login_cmd", "terminal_type", "ssh_notes", "conn_type",
                    "serial_port", "parity", "flow_control", "credential_id",
                    "elevate_method", "sudo_cmd", "root_password", "enc_root_password",
                    "ssh_options", "enc_password", "log_format", "jump_session_id", "jump_host", "id",
                ];
                const BOOL_FIELDS: &[&str] = &[
                    "compression", "agent_forward", "rdp_clipboard", "rdp_drives",
                    "vnc_view_only", "vnc_clipboard", "auto_sudo", "sudo_use_saved_pw",
                    "sftp_sudo", "legacy_algos", "auto_reconnect", "no_auto_log",
                ];
                const INT_FIELDS: &[&str] = &[
                    "port", "keep_alive", "post_login_delay", "baud", "data_bits",
                    "reconnect_delay", "reconnect_max",
                ];

                let mut normalized = Map::new();
                for (k, v) in obj {
                    let keep = if k == "name" || k == "host" || STR_FIELDS.contains(&k.as_str()) {
                        v.is_string()
                    } else if BOOL_FIELDS.contains(&k.as_str()) {
                        v.is_boolean()
                    } else if INT_FIELDS.contains(&k.as_str()) {
                        v.as_i64().is_some()
                    } else if k == "stop_bits" {
                        v.as_f64().is_some()
                    } else if k == "port_forwards" || k == "rdp_drive_paths" {
                        v.is_array()
                    } else {
                        true
                    };
                    if keep {
                        normalized.insert(k.clone(), v.clone());
                    }
                }
                serde_json::from_value(Value::Object(normalized))
            }
        }
    }
}

/// Kredensial tersimpan di dalam `vault.dat` (`main.Credential`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Credential {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default = "default_auth_type")]
    pub auth_type: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub key_file: String,
    #[serde(default)]
    pub key_pass: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default = "default_cred_color")]
    pub color: String,
}

/// Snippet perintah cepat di `webui.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snippet {
    pub name: String,
    pub cmd: String,
}

/// Preferensi UI dari `webui.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default)]
    pub ui_theme: Option<String>,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub renderer: Option<String>,
    #[serde(default)]
    pub toolbar_layout: Option<String>,
    #[serde(default)]
    pub toolbar_density: Option<String>,
    #[serde(default)]
    pub dark_terminal_theme: Option<String>,
    #[serde(default)]
    pub light_terminal_theme: Option<String>,
    #[serde(default)]
    pub font_size: Option<u32>,
    #[serde(default)]
    pub cursor_blink: Option<bool>,
    #[serde(default)]
    pub auto_log: Option<bool>,
    #[serde(default)]
    pub log_timestamps: Option<bool>,
    #[serde(default)]
    pub log_dir: Option<String>,
    #[serde(default)]
    pub sidebar_w: Option<u32>,
    #[serde(default)]
    pub favorites: Vec<String>,
    #[serde(default)]
    pub recent_sessions: Vec<String>,
    #[serde(default)]
    pub collapsed_folders: Vec<String>,
    #[serde(default)]
    pub credentials_collapsed: bool,
    #[serde(default)]
    pub vault_auto_lock_mins: Option<u32>,
    #[serde(default)]
    pub snippets: Vec<Snippet>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Snapshot tab dan tata letak dari `workspace.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSnapshot {
    #[serde(default)]
    pub sessions: Vec<String>,
    #[serde(default)]
    pub active: usize,
    #[serde(default)]
    pub split_index: usize,
    #[serde(default)]
    pub split: bool,
    #[serde(default)]
    pub sidebar_hidden: bool,
    #[serde(default)]
    pub details_hidden: bool,
}

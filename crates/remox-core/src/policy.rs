//! Kebijakan validasi batas tulis, parser opsi SSH `-o`, sanitasi label RDP, dan sidik jari VNC.

use crate::models::{PortForwardKind, PortForwardRule};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use regex::Regex;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use thiserror::Error;

/// Kesalahan validasi kebijakan Remox.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("{0}")]
    Validation(String),
}

/// Kategori opsi algoritma SSH yang didukung (`session_policy.SSH_OPTION_KEYS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshOptionCategory {
    Kex,
    Keys,
    Pubkeys,
    Ciphers,
    Macs,
}

/// Operator modifikasi daftar algoritma gaya OpenSSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshOptionOp {
    Add,
    Remove,
    Prepend,
    Replace,
}

/// Satu entri hasil penguraian opsi `-o Name=value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshOptionEntry {
    pub category: SshOptionCategory,
    pub op: SshOptionOp,
    pub names: Vec<String>,
}

fn hex_color_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^#[0-9a-fA-F]{3,8}$").expect("valid hex regex"))
}

fn com_port_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^COM[1-9][0-9]*$").expect("valid COM regex"))
}

fn posix_serial_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^/dev/(tty|cu)[A-Za-z0-9._-]+$").expect("valid POSIX serial regex"))
}

fn rdp_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9-]*$").expect("valid NetBIOS regex"))
}

fn get_str_checked<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Result<Option<&'a str>, PolicyError> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(PolicyError::Validation(format!(
            "Invalid {}.",
            key.replace('_', " ")
        ))),
    }
}

fn check_int_range(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    low: i64,
    high: i64,
) -> Result<(), PolicyError> {
    if let Some(val) = obj.get(key) {
        let Some(n) = val.as_i64() else {
            return Err(PolicyError::Validation(format!(
                "{} must be between {} and {}.",
                capitalize_key(key),
                low,
                high
            )));
        };
        if !(low..=high).contains(&n) {
            return Err(PolicyError::Validation(format!(
                "{} must be between {} and {}.",
                capitalize_key(key),
                low,
                high
            )));
        }
    }
    Ok(())
}

fn capitalize_key(key: &str) -> String {
    let replaced = key.replace('_', " ");
    let mut chars = replaced.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
    }
}

/// Validasi objek JSON sesi pada batas penulisan (`validate_session` di `session_policy.py`),
/// diperluas untuk mendukung path port serial POSIX (`/dev/tty*` dan `/dev/cu.*`).
pub fn validate_session(raw: &Value) -> Result<(), PolicyError> {
    let Some(obj) = raw.as_object() else {
        return Err(PolicyError::Validation("Invalid session data.".to_string()));
    };
    match obj.get("name") {
        Some(Value::String(name)) if !name.trim().is_empty() => {}
        _ => {
            return Err(PolicyError::Validation(
                "Session name is required.".to_string(),
            ))
        }
    }

    for key in [
        "username",
        "folder",
        "credential_id",
        "key_file",
        "password",
        "terminal_type",
        "color",
        "id",
    ] {
        get_str_checked(obj, key)?;
    }

    for key in ["name", "username", "folder"] {
        if let Some(val) = get_str_checked(obj, key)? {
            if val.chars().any(|c| (c as u32) <= 0x1f || c == '\x7f') {
                return Err(PolicyError::Validation(format!(
                    "{} cannot contain control characters.",
                    capitalize_key(key)
                )));
            }
        }
    }

    if let Some(color) = get_str_checked(obj, "color")? {
        if !hex_color_re().is_match(color) {
            return Err(PolicyError::Validation("Invalid color.".to_string()));
        }
    }

    let ct = obj
        .get("conn_type")
        .and_then(Value::as_str)
        .unwrap_or("ssh");
    if !matches!(ct, "ssh" | "rdp" | "telnet" | "serial" | "vnc") {
        return Err(PolicyError::Validation(
            "Unsupported connection type.".to_string(),
        ));
    }

    let field = if ct == "serial" { "serial_port" } else { "host" };
    let host = obj.get(field).and_then(Value::as_str).unwrap_or("");
    let invalid_host_char = if ct == "serial" && posix_serial_re().is_match(host) {
        host.chars()
            .any(|c| c.is_whitespace() || c == '\\' || (c as u32) <= 0x1f || c == '\x7f')
    } else {
        host.trim().is_empty()
            || host.chars().any(|c| {
                c.is_whitespace() || c == '/' || c == '\\' || (c as u32) <= 0x1f || c == '\x7f'
            })
    };
    if invalid_host_char {
        return Err(PolicyError::Validation(
            "Enter a hostname, IP address or COM port without spaces or a URL scheme.".to_string(),
        ));
    }
    if ct == "serial" && !(com_port_re().is_match(host) || posix_serial_re().is_match(host)) {
        return Err(PolicyError::Validation(
            "Serial port must use COM format (e.g. COM3) or a /dev/tty* / /dev/cu.* path."
                .to_string(),
        ));
    }

    for (key, low, high) in [
        ("port", 1, 65535),
        ("keep_alive", 0, 300),
        ("post_login_delay", 0, 60000),
        ("reconnect_delay", 1, 3600),
        ("reconnect_max", 1, 100),
        ("baud", 1, 4_000_000),
    ] {
        check_int_range(obj, key, low, high)?;
    }

    for key in [
        "agent_forward",
        "rdp_clipboard",
        "rdp_drives",
        "sftp_sudo",
        "vnc_view_only",
        "vnc_clipboard",
    ] {
        if let Some(val) = obj.get(key) {
            if !val.is_boolean() {
                return Err(PolicyError::Validation(format!("Invalid {key} option.")));
            }
        }
    }

    check_allowed_str(
        obj,
        "rdp_resolution",
        &["auto", "1280x720", "1600x900", "1920x1080", "2560x1440"],
    )?;
    check_allowed_str(
        obj,
        "rdp_scale",
        &["auto", "100", "125", "150", "175", "200"],
    )?;
    check_allowed_str(obj, "rdp_keyboard", &["local", "remote"])?;
    check_allowed_str(obj, "vnc_scaling", &["fit", "actual", "remote"])?;

    let cred_id = obj
        .get("credential_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let auth_type = obj
        .get("auth_type")
        .and_then(Value::as_str)
        .unwrap_or("password");
    if ct == "rdp" && cred_id.is_empty() && auth_type != "password" {
        return Err(PolicyError::Validation(
            "RDP requires password authentication, not an SSH private key.".to_string(),
        ));
    }
    if ct == "vnc" && cred_id.is_empty() && auth_type != "password" {
        return Err(PolicyError::Validation(
            "VNC requires password authentication, not an SSH private key.".to_string(),
        ));
    }
    if !matches!(auth_type, "password" | "key") {
        return Err(PolicyError::Validation(
            "Unsupported authentication type.".to_string(),
        ));
    }
    if ct == "ssh"
        && cred_id.is_empty()
        && auth_type == "key"
        && obj
            .get("key_file")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        return Err(PolicyError::Validation(
            "Select a private key file.".to_string(),
        ));
    }

    if ct == "serial" {
        let db = obj.get("data_bits").and_then(Value::as_i64).unwrap_or(8);
        let sb = obj.get("stop_bits").and_then(Value::as_f64).unwrap_or(1.0);
        let parity = obj.get("parity").and_then(Value::as_str).unwrap_or("N");
        let flow = obj
            .get("flow_control")
            .and_then(Value::as_str)
            .unwrap_or("none");
        if !matches!(db, 5 | 6 | 7 | 8)
            || !(sb == 1.0 || sb == 1.5 || sb == 2.0)
            || !matches!(parity, "N" | "E" | "O" | "M" | "S")
            || !matches!(flow, "none" | "rtscts" | "xonxoff")
        {
            return Err(PolicyError::Validation(
                "Unsupported serial configuration.".to_string(),
            ));
        }
    }

    let elevate = obj
        .get("elevate_method")
        .and_then(Value::as_str)
        .unwrap_or("sudo");
    if !matches!(elevate, "sudo" | "su" | "enable") {
        return Err(PolicyError::Validation(
            "Unsupported elevation method.".to_string(),
        ));
    }

    for key in ["root_password", "ssh_options", "sudo_cmd", "jump_session_id", "jump_host"] {
        get_str_checked(obj, key)?;
    }

    if let Some(sudo_cmd) = obj.get("sudo_cmd").and_then(Value::as_str) {
        if sudo_cmd.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return Err(PolicyError::Validation(
                "The elevation command must be a single line.".to_string(),
            ));
        }
    }

    let ssh_opts = obj.get("ssh_options").and_then(Value::as_str).unwrap_or("");
    parse_ssh_options(ssh_opts)?;

    if ct == "ssh" {
        if let Some(jh) = obj.get("jump_host").and_then(Value::as_str) {
            if !jh.trim().is_empty() {
                parse_jump_spec(jh).map_err(PolicyError::Validation)?;
            }
        }
        if let Some(pfs) = obj.get("port_forwards") {
            let arr = pfs.as_array().ok_or_else(|| {
                PolicyError::Validation("Invalid port_forwards list.".to_string())
            })?;
            for item in arr {
                let rule: PortForwardRule = serde_json::from_value(item.clone())
                    .map_err(|e| PolicyError::Validation(format!("Invalid tunnel rule: {e}")))?;
                validate_port_forward(&rule).map_err(PolicyError::Validation)?;
            }
        }
    }
    Ok(())
}

/// Mengurai spesifikasi Jump Host (`bastion`, `user@bastion`, `bastion:2222`, `user@[::1]:2222`).
pub fn parse_jump_spec(spec: &str) -> Result<(Option<String>, String, u16), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("Jump host cannot be empty.".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c == '/' || c == '\\' || (c as u32) <= 0x1f)
    {
        return Err("Jump host cannot contain spaces, slashes, or control characters.".to_string());
    }
    let (user, host_port) = if let Some((u, rest)) = trimmed.split_once('@') {
        if u.is_empty() {
            return Err("Jump host username before '@' cannot be empty.".to_string());
        }
        (Some(u.to_string()), rest)
    } else {
        (None, trimmed)
    };
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err("Invalid IPv6 jump host brackets.".to_string());
        };
        if ipv6.is_empty() {
            return Err("Jump host IPv6 address cannot be empty.".to_string());
        }
        if after.is_empty() {
            (ipv6.to_string(), 22u16)
        } else if let Some(port_str) = after.strip_prefix(':') {
            let p: u16 = port_str
                .parse()
                .map_err(|_| "Jump host port must be between 1 and 65535.".to_string())?;
            if p == 0 {
                return Err("Jump host port must be between 1 and 65535.".to_string());
            }
            (ipv6.to_string(), p)
        } else {
            return Err("Invalid jump host port format.".to_string());
        }
    } else if let Some((h, port_str)) = host_port.rsplit_once(':') {
        if h.contains(':') {
            (host_port.to_string(), 22u16)
        } else {
            if h.is_empty() {
                return Err("Jump host address cannot be empty.".to_string());
            }
            let p: u16 = port_str
                .parse()
                .map_err(|_| "Jump host port must be between 1 and 65535.".to_string())?;
            if p == 0 {
                return Err("Jump host port must be between 1 and 65535.".to_string());
            }
            (h.to_string(), p)
        }
    } else {
        (host_port.to_string(), 22u16)
    };
    if host.is_empty() {
        return Err("Jump host address cannot be empty.".to_string());
    }
    Ok((user, host, port))
}

fn has_unsafe_host_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_whitespace() || c == '/' || c == '\\' || (c as u32) <= 0x1f || c == '\x7f')
}

/// Validasi satu aturan port forwarding (`-L`, `-R`, `-D`).
pub fn validate_port_forward(rule: &PortForwardRule) -> Result<(), String> {
    let bind_host = rule.bind_host.trim();
    if has_unsafe_host_chars(bind_host) {
        return Err("Bind address cannot contain spaces, slashes, or control characters.".to_string());
    }
    match rule.kind {
        PortForwardKind::Local => {
            if rule.bind_port == 0 {
                return Err("Local forward bind port must be between 1 and 65535.".to_string());
            }
            let target_host = rule.target_host.trim();
            if target_host.is_empty() || has_unsafe_host_chars(target_host) {
                return Err("Target host is required and cannot contain spaces or slashes.".to_string());
            }
            if rule.target_port == 0 {
                return Err("Target port must be between 1 and 65535.".to_string());
            }
        }
        PortForwardKind::Remote => {
            let target_host = rule.target_host.trim();
            if target_host.is_empty() || has_unsafe_host_chars(target_host) {
                return Err("Local target host is required and cannot contain spaces or slashes.".to_string());
            }
            if rule.target_port == 0 {
                return Err("Local target port must be between 1 and 65535.".to_string());
            }
        }
        PortForwardKind::Dynamic => {
            if rule.bind_port == 0 {
                return Err("SOCKS5 bind port must be between 1 and 65535.".to_string());
            }
        }
    }
    Ok(())
}

/// Format satu baris spesifikasi ringkas tunnel (`-L`, `-R`, `-D`).
pub fn format_port_forward_spec(rule: &PortForwardRule) -> String {
    let bind = if rule.bind_host.trim().is_empty() {
        "127.0.0.1"
    } else {
        rule.bind_host.trim()
    };
    match rule.kind {
        PortForwardKind::Local => {
            format!("-L {}:{} -> {}:{}", bind, rule.bind_port, rule.target_host.trim(), rule.target_port)
        }
        PortForwardKind::Remote => {
            format!("-R {}:{} -> {}:{}", bind, rule.bind_port, rule.target_host.trim(), rule.target_port)
        }
        PortForwardKind::Dynamic => {
            format!("-D {}:{} (SOCKS5)", bind, rule.bind_port)
        }
    }
}

fn check_allowed_str(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    allowed: &[&str],
) -> Result<(), PolicyError> {
    if let Some(val) = obj.get(key) {
        let Some(s) = val.as_str() else {
            return Err(PolicyError::Validation(format!(
                "Unsupported {}.",
                key.replace('_', " ")
            )));
        };
        if !allowed.contains(&s) {
            return Err(PolicyError::Validation(format!(
                "Unsupported {}.",
                key.replace('_', " ")
            )));
        }
    }
    Ok(())
}

/// Mengurai teks opsi OpenSSH `-o Name=value` menjadi daftar terstruktur.
pub fn parse_ssh_options(text: &str) -> Result<Vec<SshOptionEntry>, PolicyError> {
    if text.len() > 2000 {
        return Err(PolicyError::Validation(
            "SSH options are too long.".to_string(),
        ));
    }
    let normalized = text.replace(",\n", ",");
    let mut tokens: Vec<&str> = normalized.split_whitespace().collect();
    if tokens
        .first()
        .is_some_and(|first| first.eq_ignore_ascii_case("ssh"))
    {
        tokens.remove(0);
    }

    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let mut tok = tokens[i];
        i += 1;
        if tok == "-o" {
            if i >= tokens.len() {
                return Err(PolicyError::Validation(
                    "Add Name=value after -o.".to_string(),
                ));
            }
            tok = tokens[i];
            i += 1;
        } else if let Some(rest) = tok.strip_prefix("-o") {
            tok = rest;
        } else if tok.starts_with('-') {
            return Err(PolicyError::Validation(format!(
                "Only -o Name=value options are supported; remove «{tok}»."
            )));
        }

        let Some((name, raw_val)) = tok.split_once('=') else {
            if tok.contains('@') {
                return Err(PolicyError::Validation(format!(
                    "Remove «{tok}»; the server and user are set on the Connection page."
                )));
            }
            return Err(PolicyError::Validation(format!(
                "Only -o Name=value options are supported; remove «{tok}»."
            )));
        };

        let category = match name.trim().to_ascii_lowercase().as_str() {
            "kexalgorithms" => SshOptionCategory::Kex,
            "hostkeyalgorithms" => SshOptionCategory::Keys,
            "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => SshOptionCategory::Pubkeys,
            "ciphers" => SshOptionCategory::Ciphers,
            "macs" => SshOptionCategory::Macs,
            _ => {
                return Err(PolicyError::Validation(format!(
                    "Unsupported option «{name}». Supported: KexAlgorithms, HostKeyAlgorithms, PubkeyAcceptedAlgorithms, Ciphers, MACs."
                )))
            }
        };

        let mut value = raw_val.trim().trim_matches(|c| c == '"' || c == '\'');
        let op = if let Some(rest) = value.strip_prefix('+') {
            value = rest;
            SshOptionOp::Add
        } else if let Some(rest) = value.strip_prefix('-') {
            value = rest;
            SshOptionOp::Remove
        } else if let Some(rest) = value.strip_prefix('^') {
            value = rest;
            SshOptionOp::Prepend
        } else {
            SshOptionOp::Replace
        };

        let names: Vec<String> = value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if names.is_empty() {
            return Err(PolicyError::Validation(format!(
                "Add at least one algorithm after {name}=."
            )));
        }
        out.push(SshOptionEntry {
            category,
            op,
            names,
        });
    }
    Ok(out)
}

/// Sanitasi label nama komputer Windows (`_rdp_label` di `app_web.py`):
/// ambil label sebelum `.`, validasi alfanumerik/hyphen dan bukan angka saja, potong maks 15 karakter.
pub fn sanitize_rdp_label(value: &str) -> Option<String> {
    let label = value.split('.').next().unwrap_or("").trim();
    if label.is_empty()
        || label.chars().all(|c| c.is_ascii_digit())
        || !rdp_label_re().is_match(label)
    {
        return None;
    }
    Some(label.chars().take(15).collect())
}

/// Token host pada berkas `known_hosts` (`main.known_host_entry`).
pub fn known_host_entry(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let canonical = if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        ip.to_string()
    } else {
        unbracketed.to_ascii_lowercase()
    };
    if port == 0 || port == 22 {
        canonical
    } else {
        format!("[{canonical}]:{port}")
    }
}

/// Normalisasi kunci endpoint kanonik `host:port` atau `[ipv6]:port` untuk pinning RDP/VNC.
pub fn normalize_endpoint_key(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    match unbracketed.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
        Ok(std::net::IpAddr::V4(v4)) => format!("{v4}:{port}"),
        Err(_) => format!("{}:{port}", unbracketed.to_ascii_lowercase()),
    }
}

/// Sidik jari kunci publik SHA-256 bergaya OpenSSH tanpa padding (`app_web.vnc_blob_fingerprint` & `main._hostkey_fp`).
pub fn vnc_blob_fingerprint(raw_blob: &[u8]) -> String {
    let digest = Sha256::digest(raw_blob);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

/// Format signature RealVNC: 8 byte pertama SHA-1 kunci dipisah tanda hubung (`vnc_security.realvnc_signature`).
pub fn realvnc_signature(raw_blob: &[u8]) -> String {
    let digest = Sha1::digest(raw_blob);
    digest[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("-")
}

/// Decode key SSH/VNC base64 standar bila dibutuhkan oleh pemeriksa integritas.
pub fn decode_std_b64(encoded: &str) -> Option<Vec<u8>> {
    STANDARD.decode(encoded.trim()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sanitize_rdp_label_matches_remox_behavior() {
        assert_eq!(sanitize_rdp_label("LAB-JUMP01"), Some("LAB-JUMP01".to_string()));
        assert_eq!(
            sanitize_rdp_label("WIN-BOX02.example.test"),
            Some("WIN-BOX02".to_string())
        );
        assert_eq!(
            sanitize_rdp_label("THISLABELISTOOLONGFORNETBIOS"),
            Some("THISLABELISTOOL".to_string())
        );
        assert_eq!(sanitize_rdp_label("12345"), None);
        assert_eq!(sanitize_rdp_label("invalid host!"), None);
    }

    #[test]
    fn parse_ssh_options_handles_modifiers() {
        let parsed = parse_ssh_options(
            "ssh -o KexAlgorithms=+diffie-hellman-group1-sha1 -o Ciphers=^aes128-cbc",
        )
        .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].category, SshOptionCategory::Kex);
        assert_eq!(parsed[0].op, SshOptionOp::Add);
        assert_eq!(parsed[1].op, SshOptionOp::Prepend);
    }

    #[test]
    fn validate_session_accepts_windows_and_posix_serial() {
        assert!(validate_session(&json!({
            "name": "Serial Win",
            "conn_type": "serial",
            "serial_port": "COM3"
        }))
        .is_ok());
        assert!(validate_session(&json!({
            "name": "Serial Linux",
            "conn_type": "serial",
            "serial_port": "/dev/ttyUSB0"
        }))
        .is_ok());
        assert!(validate_session(&json!({
            "name": "Core Router",
            "conn_type": "telnet",
            "host": "192.0.2.1",
            "port": 23,
            "elevate_method": "enable",
            "sudo_cmd": "enable"
        }))
        .is_ok());
        assert!(validate_session(&json!({
            "name": "Bad Port",
            "host": "192.0.2.10",
            "port": "abc"
        }))
        .is_err());
    }

    #[test]
    fn parse_jump_spec_and_port_forward_validation_work() {
        assert_eq!(
            parse_jump_spec("bastion.example.test").unwrap(),
            (None, "bastion.example.test".to_string(), 22)
        );
        assert_eq!(
            parse_jump_spec("ops@192.0.2.5:2222").unwrap(),
            (Some("ops".to_string()), "192.0.2.5".to_string(), 2222)
        );
        assert_eq!(
            parse_jump_spec("ops@[2001:db8::1]:2200").unwrap(),
            (Some("ops".to_string()), "2001:db8::1".to_string(), 2200)
        );
        assert!(parse_jump_spec("ops@host:0").is_err());
        assert!(parse_jump_spec("bad host").is_err());

        let local = PortForwardRule {
            id: "t1".into(),
            name: "Web".into(),
            kind: PortForwardKind::Local,
            bind_host: "127.0.0.1".into(),
            bind_port: 8443,
            target_host: "192.0.2.50".into(),
            target_port: 443,
            auto_start: true,
        };
        assert!(validate_port_forward(&local).is_ok());
        assert_eq!(format_port_forward_spec(&local), "-L 127.0.0.1:8443 -> 192.0.2.50:443");

        let socks = PortForwardRule {
            id: "t2".into(),
            name: "Proxy".into(),
            kind: PortForwardKind::Dynamic,
            bind_host: "127.0.0.1".into(),
            bind_port: 1080,
            target_host: String::new(),
            target_port: 0,
            auto_start: true,
        };
        assert!(validate_port_forward(&socks).is_ok());
        assert_eq!(format_port_forward_spec(&socks), "-D 127.0.0.1:1080 (SOCKS5)");

        let bad_local = PortForwardRule { target_host: String::new(), ..local };
        assert!(validate_port_forward(&bad_local).is_err());
    }
}

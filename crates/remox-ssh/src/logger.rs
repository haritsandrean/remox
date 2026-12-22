//! Pencatat log sesi terminal dengan penghapus urutan ANSI, simulasi kursor baris (`\x08`/`\r`/`\x1b[K`), dan pembersih pager Cisco/network.

use chrono::Local;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

const MAX_LOG_LINE_CHARS: usize = 16_384;

/// Mode format penulisan file log sesi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionLogMode {
    #[default]
    AuditWithTimestamps,
    AuditPlain,
    NetworkClean,
}

impl SessionLogMode {
    pub fn from_timestamps(with_timestamps: bool) -> Self {
        if with_timestamps {
            Self::AuditWithTimestamps
        } else {
            Self::AuditPlain
        }
    }

    pub fn from_session_pref(pref: &str, global_timestamps: bool) -> Self {
        match pref.trim().to_ascii_lowercase().as_str() {
            "network" | "clean" | "network_clean" | "raw" => Self::NetworkClean,
            "audit" | "timestamps" => Self::AuditWithTimestamps,
            "plain" | "no_timestamps" => Self::AuditPlain,
            _ => Self::from_timestamps(global_timestamps),
        }
    }

    pub fn is_network_clean(self) -> bool {
        matches!(self, Self::NetworkClean)
    }

    pub fn with_timestamps(self) -> bool {
        matches!(self, Self::AuditWithTimestamps)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AuditWithTimestamps => "Audit",
            Self::AuditPlain => "Plain",
            Self::NetworkClean => "Clean / Network",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StripState {
    Normal,
    Esc,
    Csi,
    Osc,
    OscEsc,
}

/// Penghapus urutan kontrol ANSI/CSI/OSC yang aman terhadap potongan chunk lintas batas paket.
#[derive(Debug, Clone)]
pub struct AnsiStripper {
    state: StripState,
}

impl Default for AnsiStripper {
    fn default() -> Self {
        Self::new()
    }
}

impl AnsiStripper {
    pub fn new() -> Self {
        Self {
            state: StripState::Normal,
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> String {
        let text = String::from_utf8_lossy(bytes);
        let mut out = String::with_capacity(text.len());
        for ch in text.chars() {
            match self.state {
                StripState::Normal => match ch {
                    '\x1b' => self.state = StripState::Esc,
                    '\r' => {}
                    '\n' | '\t' => out.push(ch),
                    c if c.is_control() => {}
                    _ => out.push(ch),
                },
                StripState::Esc => match ch {
                    '[' => self.state = StripState::Csi,
                    ']' => self.state = StripState::Osc,
                    '(' | ')' | '*' | '+' => self.state = StripState::Normal,
                    _ => self.state = StripState::Normal,
                },
                StripState::Csi => {
                    if ('@'..='~').contains(&ch) {
                        self.state = StripState::Normal;
                    }
                }
                StripState::Osc => match ch {
                    '\x07' => self.state = StripState::Normal,
                    '\x1b' => self.state = StripState::OscEsc,
                    _ => {}
                },
                StripState::OscEsc => {
                    self.state = StripState::Normal;
                }
            }
        }
        out
    }
}

fn clean_pager_line(trimmed: &str) -> Option<&str> {
    let t = trimmed.trim_start_matches(' ');
    const FIXED_MARKERS: &[&str] = &[
        "--more--",
        "-- more --",
        "---- more ----",
        "---(more)---",
        "press any key to continue...",
        "press any key to continue",
    ];
    let lower = t.to_ascii_lowercase();
    let matched_len = FIXED_MARKERS
        .iter()
        .find(|&&m| lower.starts_with(m))
        .map(|m| m.len())
        .or_else(|| {
            if lower.starts_with("---(more") {
                lower.find(")---").map(|idx| idx + 4)
            } else {
                None
            }
        });
    if let Some(len) = matched_len {
        let rest = t[len..].trim_start_matches(' ');
        if rest.is_empty() {
            None
        } else {
            Some(rest)
        }
    } else {
        Some(trimmed)
    }
}

/// Penulis log sesi terminal yang membersihkan ANSI, pager Cisco/network (`--More--`), dan overwrite baris.
pub struct SessionLogger {
    file: File,
    state: StripState,
    csi_params: String,
    line_buf: Vec<char>,
    cursor: usize,
    mode: SessionLogMode,
}

impl SessionLogger {
    pub fn open(path: &Path, with_timestamps: bool) -> std::io::Result<Self> {
        Self::open_with_mode(path, SessionLogMode::from_timestamps(with_timestamps))
    }

    pub fn open_with_mode(path: &Path, mode: SessionLogMode) -> std::io::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        if !mode.is_network_clean() {
            let header = format!(
                "=== Remox session log started at {} ===\n",
                Local::now().format("%Y-%m-%d %H:%M:%S")
            );
            file.write_all(header.as_bytes())?;
        }
        Ok(Self {
            file,
            state: StripState::Normal,
            csi_params: String::new(),
            line_buf: Vec::new(),
            cursor: 0,
            mode,
        })
    }

    fn write_char_at_cursor(&mut self, ch: char) {
        if self.cursor >= MAX_LOG_LINE_CHARS {
            return;
        }
        while self.line_buf.len() < self.cursor {
            self.line_buf.push(' ');
        }
        if self.cursor < self.line_buf.len() {
            self.line_buf[self.cursor] = ch;
        } else {
            self.line_buf.push(ch);
        }
        self.cursor += 1;
    }

    fn apply_csi(&mut self, final_ch: char) {
        let params = std::mem::take(&mut self.csi_params);
        if params.starts_with('?') || params.starts_with('>') {
            return;
        }
        let first_num = params
            .split(';')
            .next()
            .and_then(|s| s.parse::<usize>().ok());
        match final_ch {
            'K' => match first_num.unwrap_or(0) {
                0 => {
                    if self.cursor < self.line_buf.len() {
                        self.line_buf.truncate(self.cursor);
                    }
                }
                1 => {
                    let end = self.cursor.min(self.line_buf.len());
                    for slot in &mut self.line_buf[..end] {
                        *slot = ' ';
                    }
                }
                2 => {
                    self.line_buf.clear();
                    self.cursor = 0;
                }
                _ => {}
            },
            'D' => {
                let n = first_num.unwrap_or(1).max(1);
                self.cursor = self.cursor.saturating_sub(n);
            }
            'C' => {
                let n = first_num.unwrap_or(1).max(1);
                self.cursor = self.cursor.saturating_add(n).min(MAX_LOG_LINE_CHARS);
            }
            'G' => {
                let col1 = first_num.unwrap_or(1).max(1);
                self.cursor = (col1 - 1).min(MAX_LOG_LINE_CHARS);
            }
            'P' => {
                let n = first_num.unwrap_or(1).max(1);
                if self.cursor < self.line_buf.len() {
                    let end = (self.cursor + n).min(self.line_buf.len());
                    self.line_buf.drain(self.cursor..end);
                }
            }
            _ => {}
        }
    }

    pub fn write_chunk(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(bytes);
        for ch in text.chars() {
            match self.state {
                StripState::Normal => match ch {
                    '\x1b' => self.state = StripState::Esc,
                    '\x08' => {
                        self.cursor = self.cursor.saturating_sub(1);
                    }
                    '\r' => {
                        self.cursor = 0;
                    }
                    '\n' => {
                        self.flush_line_buf();
                    }
                    '\t' => self.write_char_at_cursor('\t'),
                    c if c.is_control() => {}
                    c => self.write_char_at_cursor(c),
                },
                StripState::Esc => match ch {
                    '[' => {
                        self.csi_params.clear();
                        self.state = StripState::Csi;
                    }
                    ']' => self.state = StripState::Osc,
                    '(' | ')' | '*' | '+' => self.state = StripState::Normal,
                    _ => self.state = StripState::Normal,
                },
                StripState::Csi => {
                    if ('@'..='~').contains(&ch) {
                        self.apply_csi(ch);
                        self.state = StripState::Normal;
                    } else if self.csi_params.len() < 32 {
                        self.csi_params.push(ch);
                    }
                }
                StripState::Osc => match ch {
                    '\x07' => self.state = StripState::Normal,
                    '\x1b' => self.state = StripState::OscEsc,
                    _ => {}
                },
                StripState::OscEsc => {
                    self.state = StripState::Normal;
                }
            }
        }
    }

    fn flush_line_buf(&mut self) {
        let raw: String = self.line_buf.drain(..).collect();
        self.cursor = 0;
        let trimmed = raw.trim_end_matches(' ');
        let Some(cleaned) = clean_pager_line(trimmed) else {
            return;
        };
        if self.mode.with_timestamps() {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            let _ = writeln!(self.file, "[{ts}] {cleaned}");
        } else {
            let _ = writeln!(self.file, "{cleaned}");
        }
    }

    pub fn finish(&mut self) {
        if !self.line_buf.is_empty() {
            self.flush_line_buf();
        }
        let _ = self.file.flush();
    }
}

impl Drop for SessionLogger {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ansi_stripper_handles_split_sequences() {
        let mut stripper = AnsiStripper::new();
        let p1 = stripper.push_bytes(b"host \x1b[38;5;");
        let p2 = stripper.push_bytes(b"114mok\x1b[0m\r\nnext");
        let p3 = stripper.push_bytes(b"\x1b]0;Window Title\x07!");
        let combined = format!("{p1}{p2}{p3}");
        assert_eq!(combined, "host ok\nnext!");
    }

    #[test]
    fn session_logger_writes_timestamped_clean_lines() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ssh-test.log");
        {
            let mut logger = SessionLogger::open(&path, true).unwrap();
            logger.write_chunk(b"\x1b[32mhello\x1b[0m world\r\nline two");
        }
        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("hello world"));
        assert!(body.contains("line two"));
        assert!(!body.contains("\x1b[32m"));
    }

    #[test]
    fn session_logger_cleans_cisco_more_backspaces_and_cr() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("cisco.log");
        {
            let mut logger =
                SessionLogger::open_with_mode(&path, SessionLogMode::NetworkClean).unwrap();
            logger.write_chunk(b"spanning-tree mode rapid-pvst\r\n");
            logger.write_chunk(
                b" --More-- \x08\x08\x08\x08\x08\x08\x08\x08\x08\x08          \x08\x08\x08\x08\x08\x08\x08\x08\x08\x08!\r\n",
            );
            logger.write_chunk(b" --More-- \r\x1b[Kspanning-tree extend system-id\r\n");
            logger.write_chunk(b" --More-- \r\n");
            logger.write_chunk(b" --More--         !\r\n");
        }
        let body = fs::read_to_string(&path).unwrap();
        assert_eq!(
            body,
            "spanning-tree mode rapid-pvst\n!\nspanning-tree extend system-id\n!\n"
        );
    }

    #[test]
    fn session_logger_network_clean_mode_omits_header_and_timestamps() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("network-clean.log");
        {
            let mut logger =
                SessionLogger::open_with_mode(&path, SessionLogMode::NetworkClean).unwrap();
            logger.write_chunk(b"version 17.9\r\n!\r\nhostname RTR-CORE-01\r\n");
        }
        let body = fs::read_to_string(&path).unwrap();
        assert!(!body.contains("=== Remox"));
        assert!(!body.contains('['));
        assert_eq!(body, "version 17.9\n!\nhostname RTR-CORE-01\n");
    }

    #[test]
    fn session_logger_applies_backspace_edits_in_typed_commands() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("edit.log");
        {
            let mut logger =
                SessionLogger::open_with_mode(&path, SessionLogMode::AuditPlain).unwrap();
            logger.write_chunk(b"sh ip routx\x08e\r\n");
        }
        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("=== Remox session log started at"));
        assert!(body.lines().last() == Some("sh ip route"));
    }
}

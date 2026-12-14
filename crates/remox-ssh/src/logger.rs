//! Pencatat log sesi terminal (auto-log) dengan penghapus urutan ANSI stateful.

use chrono::Local;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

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
                    c => out.push(c),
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

/// Penulis log sesi terminal ke berkas teks dengan cap waktu per baris.
pub struct SessionLogger {
    file: File,
    stripper: AnsiStripper,
    pending_line: String,
    with_timestamps: bool,
}

impl SessionLogger {
    pub fn open(path: &Path, with_timestamps: bool) -> std::io::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        let header = format!(
            "=== Remox session log started at {} ===\n",
            Local::now().format("%Y-%m-%d %H:%M:%S")
        );
        file.write_all(header.as_bytes())?;
        Ok(Self {
            file,
            stripper: AnsiStripper::new(),
            pending_line: String::new(),
            with_timestamps,
        })
    }

    pub fn write_chunk(&mut self, bytes: &[u8]) {
        let cleaned = self.stripper.push_bytes(bytes);
        if cleaned.is_empty() {
            return;
        }
        for ch in cleaned.chars() {
            if ch == '\n' {
                let line = std::mem::take(&mut self.pending_line);
                self.flush_line(&line);
            } else {
                self.pending_line.push(ch);
            }
        }
    }

    fn flush_line(&mut self, line: &str) {
        if self.with_timestamps {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            let _ = writeln!(self.file, "[{ts}] {line}");
        } else {
            let _ = writeln!(self.file, "{line}");
        }
    }

    pub fn finish(&mut self) {
        if !self.pending_line.is_empty() {
            let line = std::mem::take(&mut self.pending_line);
            self.flush_line(&line);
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
}

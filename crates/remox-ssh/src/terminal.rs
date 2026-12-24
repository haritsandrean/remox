//! State machine terminal berbasis `alacritty_terminal` dengan bounded channel dan time-slice.

use alacritty_terminal::event::{Event as AlacEvent, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::test::TermSize;
use alacritty_terminal::term::{point_to_viewport, Config, Term};
use alacritty_terminal::vte::ansi::{Color, NamedColor, Processor, Rgb, StdSyncHandler};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// Listener internal agar respons `Event::PtyWrite` (DSR/DA1/OSC) dapat dikirim balik ke transport.
#[derive(Clone, Default)]
struct PtyEventListener {
    write_tx: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl EventListener for PtyEventListener {
    fn send_event(&self, event: AlacEvent) {
        if let AlacEvent::PtyWrite(text) = event {
            if let Ok(guard) = self.write_tx.lock() {
                if let Some(tx) = guard.as_ref() {
                    let _ = tx.send(text.into_bytes());
                }
            }
        }
    }
}

const DATA_CHANNEL_CAPACITY: usize = 256;
const MAX_BATCH_BYTES: usize = 64 * 1024;
const MAX_BATCH_DURATION: Duration = Duration::from_millis(4);
const SCROLLBACK_LINES: usize = 10_000;

pub const DEFAULT_FG: [u8; 3] = [230, 237, 243];
pub const DEFAULT_BG: [u8; 3] = [13, 17, 23];

/// Atribut render satu sel pada viewport terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalCell {
    pub ch: char,
    pub fg: [u8; 3],
    pub bg: [u8; 3],
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
}

impl Default for TerminalCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
            bold: false,
            italic: false,
            underline: false,
        }
    }
}

/// Direktori kerja terakhir yang terdeteksi dari stream OSC atau prompt shell terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalCwd {
    pub path: String,
    pub user_hint: Option<String>,
    pub generation: u64,
}

/// Active terminal input/screen modes exposed from `alacritty_terminal`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TerminalInputModes {
    pub app_cursor: bool,
    pub bracketed_paste: bool,
    pub alt_screen: bool,
    pub mouse_reporting: bool,
    pub sgr_mouse: bool,
}

/// Snapshot immutable yang aman dibaca oleh thread UI pada 60 Hz tanpa lock panjang.
#[derive(Debug, Clone)]
pub struct TerminalSnapshot {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<TerminalCell>,
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_visible: bool,
    pub input_modes: TerminalInputModes,
    pub display_offset: usize,
    pub history_size: usize,
    pub generation: u64,
    pub total_bytes: u64,
    pub batches_processed: u64,
}

impl TerminalSnapshot {
    fn empty(cols: usize, rows: usize) -> Self {
        Self {
            cols,
            rows,
            cells: vec![TerminalCell::default(); cols * rows],
            cursor_col: 0,
            cursor_row: 0,
            cursor_visible: true,
            input_modes: TerminalInputModes::default(),
            display_offset: 0,
            history_size: 0,
            generation: 0,
            total_bytes: 0,
            batches_processed: 0,
        }
    }

    pub fn visible_text(&self) -> String {
        let mut out = String::new();
        for row in 0..self.rows {
            let start = row * self.cols;
            let end = start + self.cols;
            let line: String = self.cells[start..end].iter().map(|c| c.ch).collect();
            out.push_str(line.trim_end());
            out.push('\n');
        }
        out
    }

    /// Ekstrak teks terformat antara dua koordinat sel `(col, row)` pada viewport saat ini.
    pub fn extract_selection_text(&self, a: (usize, usize), b: (usize, usize)) -> String {
        if self.cols == 0 || self.rows == 0 {
            return String::new();
        }
        let clamp = |(c, r): (usize, usize)| (c.min(self.cols - 1), r.min(self.rows - 1));
        let p1 = clamp(a);
        let p2 = clamp(b);
        let (start, end) = if (p1.1, p1.0) <= (p2.1, p2.0) {
            (p1, p2)
        } else {
            (p2, p1)
        };

        let mut lines = Vec::new();
        for row in start.1..=end.1 {
            let c_start = if row == start.1 { start.0 } else { 0 };
            let c_end = if row == end.1 { end.0 } else { self.cols - 1 };
            let base = row * self.cols;
            let slice: String = (c_start..=c_end)
                .map(|c| self.cells[base + c].ch)
                .collect();
            lines.push(slice.trim_end().to_string());
        }
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        lines.join("\n")
    }

    /// Ekstrak teks pada viewport saat ini dari koordinat berbasis grid `(col, grid_line)`.
    pub fn extract_selection_range(&self, a: (usize, i32), b: (usize, i32)) -> String {
        if self.cols == 0 || self.rows == 0 {
            return String::new();
        }
        let (start, end) = if (a.1, a.0) <= (b.1, b.0) {
            (a, b)
        } else {
            (b, a)
        };
        let off = self.display_offset as i32;
        let vp_start_raw = start.1 + off;
        let vp_end_raw = end.1 + off;
        let max_vp_row = (self.rows as i32) - 1;
        if vp_end_raw < 0 || vp_start_raw > max_vp_row {
            return String::new();
        }
        let c1 = if vp_start_raw < 0 { 0 } else { start.0.min(self.cols - 1) };
        let r1 = vp_start_raw.clamp(0, max_vp_row) as usize;
        let c2 = if vp_end_raw > max_vp_row {
            self.cols - 1
        } else {
            end.0.min(self.cols - 1)
        };
        let r2 = vp_end_raw.clamp(0, max_vp_row) as usize;
        self.extract_selection_text((c1, r1), (c2, r2))
    }

    /// Cari seluruh kecocokan teks di viewport (`(row, col_start, len)`), case-insensitive.
    pub fn find_matches(&self, query: &str) -> Vec<(usize, usize, usize)> {
        let q = query.trim().to_ascii_lowercase();
        let q_len = q.chars().count();
        if q.is_empty() || q_len == 0 || self.cols == 0 || self.rows == 0 {
            return Vec::new();
        }

        let mut out = Vec::new();
        for row in 0..self.rows {
            let base = row * self.cols;
            let row_chars: Vec<char> = (0..self.cols)
                .map(|c| self.cells[base + c].ch.to_ascii_lowercase())
                .collect();
            let q_chars: Vec<char> = q.chars().collect();
            if q_chars.len() > row_chars.len() {
                continue;
            }
            for col in 0..=row_chars.len() - q_chars.len() {
                if row_chars[col..col + q_chars.len()] == q_chars[..] {
                    out.push((row, col, q_chars.len()));
                }
            }
        }
        out
    }
}

/// Ringkasan hasil benchmark output terminal deras.
#[derive(Debug, Clone, Copy)]
pub struct FloodMetrics {
    pub lines: usize,
    pub total_bytes: u64,
    pub batches_processed: u64,
    pub elapsed: Duration,
}

enum TermControl {
    Resize { cols: usize, rows: usize },
    Scroll(i32),
    ScrollBottom,
    Flush(oneshot::Sender<()>),
    ExtractSelection {
        a: (usize, i32),
        b: (usize, i32),
        reply: std::sync::mpsc::SyncSender<String>,
    },
    Reset,
}

/// Pembungkus thread-safe atas worker parser `alacritty_terminal`.
pub struct TerminalEngine {
    data_tx: mpsc::Sender<Vec<u8>>,
    ctrl_tx: mpsc::UnboundedSender<TermControl>,
    snapshot: Arc<RwLock<Arc<TerminalSnapshot>>>,
    generation: Arc<AtomicU64>,
    dirty: Arc<AtomicBool>,
    cwd: Arc<RwLock<Option<TerminalCwd>>>,
    pty_write_tx: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl TerminalEngine {
    /// Buat engine baru beserta worker pemroses pada Tokio runtime yang diberikan.
    pub fn new(rt: &tokio::runtime::Handle, cols: usize, rows: usize) -> Arc<Self> {
        let cols = cols.max(2);
        let rows = rows.max(1);
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(DATA_CHANNEL_CAPACITY);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<TermControl>();
        let snapshot = Arc::new(RwLock::new(Arc::new(TerminalSnapshot::empty(cols, rows))));
        let generation = Arc::new(AtomicU64::new(0));
        let dirty = Arc::new(AtomicBool::new(true));
        let cwd = Arc::new(RwLock::new(None));
        let pty_write_tx = Arc::new(Mutex::new(None));

        let engine = Arc::new(Self {
            data_tx,
            ctrl_tx,
            snapshot: Arc::clone(&snapshot),
            generation: Arc::clone(&generation),
            dirty: Arc::clone(&dirty),
            cwd: Arc::clone(&cwd),
            pty_write_tx: Arc::clone(&pty_write_tx),
        });

        rt.spawn(run_terminal_worker(
            cols,
            rows,
            data_rx,
            ctrl_rx,
            snapshot,
            generation,
            dirty,
            cwd,
            pty_write_tx,
        ));
        engine
    }

    /// Pasang penerima respons writeback PTY (`DSR`, `DA1`, `OSC`) dari `alacritty_terminal`.
    pub fn set_pty_write_sender(&self, tx: Option<mpsc::UnboundedSender<Vec<u8>>>) {
        if let Ok(mut guard) = self.pty_write_tx.lock() {
            *guard = tx;
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn current_cwd(&self) -> Option<TerminalCwd> {
        self.cwd
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    /// Kirim byte masuk secara asinkron dengan backpressure bounded channel.
    pub async fn feed_bytes_async(&self, bytes: &[u8]) {
        for chunk in bytes.chunks(MAX_BATCH_BYTES) {
            if self.data_tx.send(chunk.to_vec()).await.is_err() {
                break;
            }
        }
    }

    /// Kirim byte dari thread OS blocking dengan backpressure agar output deras tidak hilang.
    pub fn feed_bytes_blocking(&self, bytes: &[u8]) {
        for chunk in bytes.chunks(MAX_BATCH_BYTES) {
            if self.data_tx.blocking_send(chunk.to_vec()).is_err() {
                break;
            }
        }
    }

    /// Kirim byte dari konteks non-async (`try_send` per chunk 64 KiB tanpa memblokir UI).
    pub fn try_feed_bytes(&self, bytes: &[u8]) {
        for chunk in bytes.chunks(MAX_BATCH_BYTES) {
            let _ = self.data_tx.try_send(chunk.to_vec());
        }
    }

    /// Ubah ukuran grid terminal (kolom dan baris).
    pub fn resize(&self, cols: usize, rows: usize) {
        let _ = self.ctrl_tx.send(TermControl::Resize {
            cols: cols.max(2),
            rows: rows.max(1),
        });
    }

    /// Bersihkan grid terminal ke keadaan awal.
    pub fn reset(&self) {
        let _ = self.ctrl_tx.send(TermControl::Reset);
    }

    /// Gulir buffer scrollback relatif (`+` ke atas / riwayat lama, `-` ke bawah).
    pub fn scroll_lines(&self, delta: i32) {
        if delta != 0 {
            let _ = self.ctrl_tx.send(TermControl::Scroll(delta));
        }
    }

    /// Kembali ke baris paling bawah (live viewport).
    pub fn scroll_to_bottom(&self) {
        let _ = self.ctrl_tx.send(TermControl::ScrollBottom);
    }

    /// Tunggu sampai worker selesai memproses seluruh pesan yang sudah masuk sebelum sinyal ini.
    pub async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if self.ctrl_tx.send(TermControl::Flush(tx)).is_ok() {
            let _ = rx.await;
        }
    }

    /// Ekstrak teks antara dua titik grid `(col, grid_line)` termasuk riwayat scrollback penuh.
    pub fn extract_selection_range(&self, a: (usize, i32), b: (usize, i32)) -> String {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if self
            .ctrl_tx
            .send(TermControl::ExtractSelection { a, b, reply: tx })
            .is_ok()
        {
            if let Ok(text) = rx.recv_timeout(Duration::from_millis(120)) {
                return text;
            }
        }
        self.snapshot().extract_selection_range(a, b)
    }

    pub fn snapshot(&self) -> TerminalSnapshot {
        let arc = self.snapshot_arc();
        (*arc).clone()
    }

    pub fn snapshot_arc(&self) -> Arc<TerminalSnapshot> {
        self.snapshot
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner()))
    }

    pub fn input_modes(&self) -> TerminalInputModes {
        self.snapshot
            .read()
            .map(|g| g.input_modes)
            .unwrap_or_else(|e| e.into_inner().input_modes)
    }

    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    pub fn extract_visible_text(&self) -> String {
        self.snapshot().visible_text()
    }

    /// Dorong banjir output sintetis sebanyak `lines` baris dan ukur waktu + batch worker.
    pub async fn run_flood_benchmark(&self, lines: usize) -> FloodMetrics {
        let before = self.snapshot();
        let start = Instant::now();
        let mut batch_buf = String::with_capacity(64 * 1024);
        for i in 1..=lines {
            use std::fmt::Write;
            let _ = writeln!(batch_buf, "REMOX_FLOOD_LINE_{i:06} 0123456789abcdef [OK]");
            if batch_buf.len() >= 32 * 1024 {
                let payload = std::mem::take(&mut batch_buf);
                if self.data_tx.send(payload.into_bytes()).await.is_err() {
                    break;
                }
            }
        }
        if !batch_buf.is_empty() {
            let _ = self.data_tx.send(batch_buf.into_bytes()).await;
        }
        self.flush().await;
        let elapsed = start.elapsed();
        let after = self.snapshot();
        FloodMetrics {
            lines,
            total_bytes: after.total_bytes.saturating_sub(before.total_bytes),
            batches_processed: after.batches_processed.saturating_sub(before.batches_processed),
            elapsed,
        }
    }
}

fn make_term(
    cols: usize,
    rows: usize,
    pty_write_tx: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
) -> Term<PtyEventListener> {
    let mut cfg = Config::default();
    cfg.scrolling_history = SCROLLBACK_LINES;
    Term::new(cfg, &TermSize::new(cols, rows), PtyEventListener { write_tx: pty_write_tx })
}

const MAX_OSC_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OscScanState {
    Ground,
    Esc,
    InOsc,
    OscEsc,
}

struct OscCwdScanner {
    state: OscScanState,
    buf: Vec<u8>,
    has_osc7: bool,
}

impl OscCwdScanner {
    fn new() -> Self {
        Self {
            state: OscScanState::Ground,
            buf: Vec::new(),
            has_osc7: false,
        }
    }

    fn reset(&mut self) {
        self.state = OscScanState::Ground;
        self.buf.clear();
        self.has_osc7 = false;
    }

    fn feed(&mut self, bytes: &[u8]) -> Option<(String, Option<String>)> {
        let mut latest = None;
        for &b in bytes {
            match self.state {
                OscScanState::Ground => {
                    if b == 0x1b {
                        self.state = OscScanState::Esc;
                    }
                }
                OscScanState::Esc => {
                    if b == b']' {
                        self.state = OscScanState::InOsc;
                        self.buf.clear();
                    } else if b != 0x1b {
                        self.state = OscScanState::Ground;
                    }
                }
                OscScanState::InOsc => {
                    if b == 0x07 {
                        if let Some((is_osc7, path, user_hint)) = parse_osc_payload(&self.buf) {
                            if is_osc7 {
                                self.has_osc7 = true;
                            }
                            latest = Some((path, user_hint));
                        }
                        self.buf.clear();
                        self.state = OscScanState::Ground;
                    } else if b == 0x1b {
                        self.state = OscScanState::OscEsc;
                    } else if self.buf.len() < MAX_OSC_BYTES {
                        self.buf.push(b);
                    } else {
                        self.buf.clear();
                        self.state = OscScanState::Ground;
                    }
                }
                OscScanState::OscEsc => {
                    if b == b'\\' {
                        if let Some((is_osc7, path, user_hint)) = parse_osc_payload(&self.buf) {
                            if is_osc7 {
                                self.has_osc7 = true;
                            }
                            latest = Some((path, user_hint));
                        }
                        self.buf.clear();
                        self.state = OscScanState::Ground;
                    } else if b == b']' {
                        self.buf.clear();
                        self.state = OscScanState::InOsc;
                    } else if b == 0x1b {
                        // Tetap di OscEsc untuk memeriksa ST berikutnya
                    } else {
                        self.buf.clear();
                        self.state = OscScanState::Ground;
                    }
                }
            }
        }
        latest
    }
}

fn is_valid_posix_user(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_tracked_path(p: &str) -> bool {
    if p.is_empty() || p.len() > 1024 {
        return false;
    }
    if !(p.starts_with('/') || p == "~" || p.starts_with("~/")) {
        return false;
    }
    if p.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '|' | ';' | '>' | '<' | '&' | '`' | '$' | '(' | ')' | '\'' | '"' | '\\' | '%' | '^'
            )
    }) {
        return false;
    }
    if p.split('/').any(|seg| seg == "..") {
        return false;
    }
    true
}

fn normalize_tracked_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "/" || trimmed == "~" {
        return trimmed.to_string();
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_string()
    } else {
        stripped.to_string()
    }
}

fn extract_user_hint_before_at(prefix: &str) -> Option<String> {
    let at_pos = prefix.rfind('@')?;
    let before = &prefix[..at_pos];
    let user = before
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | ':' | '"'))
        .next()
        .unwrap_or("");
    if is_valid_posix_user(user) {
        Some(user.to_string())
    } else {
        None
    }
}

fn percent_decode_utf8(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_osc_payload(buf: &[u8]) -> Option<(bool, String, Option<String>)> {
    let text = std::str::from_utf8(buf).ok()?;
    let (code, body) = text.split_once(';')?;
    match code {
        "7" => {
            let trimmed = body.trim();
            if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("file://") {
                return None;
            }
            let after_scheme = &trimmed[7..];
            let slash_pos = after_scheme.find('/')?;
            let encoded_path = &after_scheme[slash_pos..];
            let decoded = percent_decode_utf8(encoded_path)?;
            if !decoded.starts_with('/') || decoded.chars().any(|c| c.is_control()) {
                return None;
            }
            Some((true, normalize_tracked_path(&decoded), None))
        }
        "0" | "2" => {
            let title = body.trim();
            let colon_pos = title.rfind(':')?;
            let prefix = &title[..colon_pos];
            let path_part = title[colon_pos + 1..].trim();
            if !is_valid_tracked_path(path_part) {
                return None;
            }
            let user_hint = extract_user_hint_before_at(prefix);
            Some((false, normalize_tracked_path(path_part), user_hint))
        }
        _ => None,
    }
}

fn parse_prompt_cwd_from_line(line_before_cursor: &str) -> Option<(String, Option<String>)> {
    let trimmed = line_before_cursor.trim_end();
    if !(trimmed.ends_with('$') || trimmed.ends_with('#') || trimmed.ends_with('%')) {
        return None;
    }
    let body = trimmed[..trimmed.len() - 1].trim_end();
    if body.is_empty() {
        return None;
    }

    // Format prompt RHEL/CentOS bertanda kurung siku: `[user@host dir]`
    if body.ends_with(']') {
        if let Some(open) = body.rfind('[') {
            let inside = body[open + 1..body.len() - 1].trim();
            let mut parts = inside.splitn(2, char::is_whitespace);
            let head = parts.next()?.trim();
            let path_part = parts.next()?.trim();
            if head.contains('@') && is_valid_tracked_path(path_part) {
                let user_hint = extract_user_hint_before_at(head);
                return Some((normalize_tracked_path(path_part), user_hint));
            }
        }
    }

    // Format prompt Debian/Ubuntu/zsh bertanda titik dua: `user@host:~/dir`
    let token = body.rsplit(char::is_whitespace).next()?;
    let colon_pos = token.rfind(':')?;
    let prefix = &token[..colon_pos];
    let path_part = token[colon_pos + 1..].trim();
    if !prefix.contains('@') || !is_valid_tracked_path(path_part) {
        return None;
    }
    let user_hint = extract_user_hint_before_at(prefix);
    Some((normalize_tracked_path(path_part), user_hint))
}

fn update_cwd(
    cwd_lock: &Arc<RwLock<Option<TerminalCwd>>>,
    path: String,
    user_hint: Option<String>,
) {
    let norm = normalize_tracked_path(&path);
    if !is_valid_tracked_path(&norm) {
        return;
    }
    let mut guard = match cwd_lock.write() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    let next_gen = match guard.as_ref() {
        Some(prev) if prev.path == norm && prev.user_hint == user_hint => return,
        Some(prev) => prev.generation + 1,
        None => 1,
    };
    *guard = Some(TerminalCwd {
        path: norm,
        user_hint,
        generation: next_gen,
    });
}

#[allow(clippy::too_many_arguments)]
fn apply_term_control(
    ctrl: TermControl,
    cols: &mut usize,
    rows: &mut usize,
    term: &mut Term<PtyEventListener>,
    processor: &mut Processor<StdSyncHandler>,
    data_rx: &mut mpsc::Receiver<Vec<u8>>,
    snapshot: &Arc<RwLock<Arc<TerminalSnapshot>>>,
    gen_atomic: &Arc<AtomicU64>,
    dirty: &Arc<AtomicBool>,
    cwd: &Arc<RwLock<Option<TerminalCwd>>>,
    pty_write_tx: &Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
    osc_scanner: &mut OscCwdScanner,
    last_prompt_line: &mut String,
    generation: &mut u64,
    total_bytes: &mut u64,
    batches_processed: &mut u64,
) {
    match ctrl {
        TermControl::Resize {
            cols: new_c,
            rows: new_r,
        } => {
            *cols = new_c;
            *rows = new_r;
            term.resize(TermSize::new(*cols, *rows));
            publish_snapshot(
                term,
                snapshot,
                gen_atomic,
                dirty,
                cwd,
                false,
                false,
                osc_scanner.has_osc7,
                last_prompt_line,
                generation,
                *total_bytes,
                *batches_processed,
            );
        }
        TermControl::Scroll(delta) => {
            term.scroll_display(Scroll::Delta(delta));
            publish_snapshot(
                term,
                snapshot,
                gen_atomic,
                dirty,
                cwd,
                false,
                false,
                osc_scanner.has_osc7,
                last_prompt_line,
                generation,
                *total_bytes,
                *batches_processed,
            );
        }
        TermControl::ScrollBottom => {
            term.scroll_display(Scroll::Bottom);
            publish_snapshot(
                term,
                snapshot,
                gen_atomic,
                dirty,
                cwd,
                false,
                false,
                osc_scanner.has_osc7,
                last_prompt_line,
                generation,
                *total_bytes,
                *batches_processed,
            );
        }
        TermControl::Reset => {
            *term = make_term(*cols, *rows, Arc::clone(pty_write_tx));
            osc_scanner.reset();
            last_prompt_line.clear();
            if let Ok(mut g) = cwd.write() {
                *g = None;
            }
            publish_snapshot(
                term,
                snapshot,
                gen_atomic,
                dirty,
                cwd,
                false,
                false,
                false,
                last_prompt_line,
                generation,
                *total_bytes,
                *batches_processed,
            );
        }
        TermControl::Flush(tx) => {
            let mut osc_updated = false;
            let mut flushed_bytes = false;
            while let Ok(chunk) = data_rx.try_recv() {
                flushed_bytes = true;
                *total_bytes += chunk.len() as u64;
                if let Some((path, user_hint)) = osc_scanner.feed(&chunk) {
                    update_cwd(cwd, path, user_hint);
                    osc_updated = true;
                }
                processor.advance(term, &chunk);
                *batches_processed += 1;
            }
            publish_snapshot(
                term,
                snapshot,
                gen_atomic,
                dirty,
                cwd,
                flushed_bytes,
                osc_updated,
                osc_scanner.has_osc7,
                last_prompt_line,
                generation,
                *total_bytes,
                *batches_processed,
            );
            let _ = tx.send(());
        }
        TermControl::ExtractSelection { a, b, reply } => {
            let _ = reply.send(extract_grid_selection(term, a, b));
        }
    }
}

fn extract_grid_selection(term: &Term<PtyEventListener>, a: (usize, i32), b: (usize, i32)) -> String {
    let grid = term.grid();
    let cols = grid.columns();
    let rows = grid.screen_lines();
    let history = grid.history_size();
    if cols == 0 || rows == 0 {
        return String::new();
    }
    let min_line = -(history as i32);
    let max_line = (rows as i32) - 1;
    let clamp = |(c, l): (usize, i32)| (c.min(cols - 1), l.clamp(min_line, max_line));
    let p1 = clamp(a);
    let p2 = clamp(b);
    let (start, end) = if (p1.1, p1.0) <= (p2.1, p2.0) {
        (p1, p2)
    } else {
        (p2, p1)
    };

    let mut out_lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for line_idx in start.1..=end.1 {
        let c_start = if line_idx == start.1 { start.0 } else { 0 };
        let c_end = if line_idx == end.1 { end.0 } else { cols - 1 };
        let row = &grid[Line(line_idx)];
        for col in c_start..=c_end {
            let cell = &row[Column(col)];
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            current.push(cell.c);
        }
        let wrapped = c_end == cols - 1
            && line_idx < end.1
            && row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);
        if !wrapped {
            out_lines.push(current.trim_end().to_string());
            current.clear();
        }
    }
    if !current.is_empty() {
        out_lines.push(current.trim_end().to_string());
    }
    while out_lines.last().is_some_and(|l| l.is_empty()) {
        out_lines.pop();
    }
    out_lines.join("\n")
}

#[allow(clippy::too_many_arguments)]
async fn run_terminal_worker(
    mut cols: usize,
    mut rows: usize,
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    mut ctrl_rx: mpsc::UnboundedReceiver<TermControl>,
    snapshot: Arc<RwLock<Arc<TerminalSnapshot>>>,
    gen_atomic: Arc<AtomicU64>,
    dirty: Arc<AtomicBool>,
    cwd: Arc<RwLock<Option<TerminalCwd>>>,
    pty_write_tx: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
) {
    let mut term = make_term(cols, rows, Arc::clone(&pty_write_tx));
    let mut processor: Processor<StdSyncHandler> = Processor::new();
    let mut osc_scanner = OscCwdScanner::new();
    let mut last_prompt_line = String::new();
    let mut generation: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut batches_processed: u64 = 0;

    loop {
        while let Ok(ctrl) = ctrl_rx.try_recv() {
            apply_term_control(
                ctrl,
                &mut cols,
                &mut rows,
                &mut term,
                &mut processor,
                &mut data_rx,
                &snapshot,
                &gen_atomic,
                &dirty,
                &cwd,
                &pty_write_tx,
                &mut osc_scanner,
                &mut last_prompt_line,
                &mut generation,
                &mut total_bytes,
                &mut batches_processed,
            );
        }

        tokio::select! {
            ctrl_opt = ctrl_rx.recv() => {
                let Some(ctrl) = ctrl_opt else { break; };
                apply_term_control(
                    ctrl,
                    &mut cols,
                    &mut rows,
                    &mut term,
                    &mut processor,
                    &mut data_rx,
                    &snapshot,
                    &gen_atomic,
                    &dirty,
                    &cwd,
                    &pty_write_tx,
                    &mut osc_scanner,
                    &mut last_prompt_line,
                    &mut generation,
                    &mut total_bytes,
                    &mut batches_processed,
                );
            }
            data_opt = data_rx.recv() => {
                let Some(first) = data_opt else { break; };
                let batch_start = Instant::now();
                let mut batch_bytes = first.len();
                let mut osc_updated = false;
                total_bytes += first.len() as u64;
                if let Some((path, user_hint)) = osc_scanner.feed(&first) {
                    update_cwd(&cwd, path, user_hint);
                    osc_updated = true;
                }
                processor.advance(&mut term, &first);

                while batch_bytes < MAX_BATCH_BYTES && batch_start.elapsed() < MAX_BATCH_DURATION {
                    match data_rx.try_recv() {
                        Ok(next) => {
                            batch_bytes += next.len();
                            total_bytes += next.len() as u64;
                            if let Some((path, user_hint)) = osc_scanner.feed(&next) {
                                update_cwd(&cwd, path, user_hint);
                                osc_updated = true;
                            }
                            processor.advance(&mut term, &next);
                        }
                        Err(_) => break,
                    }
                }

                batches_processed += 1;
                publish_snapshot(
                    &term,
                    &snapshot,
                    &gen_atomic,
                    &dirty,
                    &cwd,
                    true,
                    osc_updated,
                    osc_scanner.has_osc7,
                    &mut last_prompt_line,
                    &mut generation,
                    total_bytes,
                    batches_processed,
                );
                tokio::task::yield_now().await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_snapshot(
    term: &Term<PtyEventListener>,
    snapshot: &Arc<RwLock<Arc<TerminalSnapshot>>>,
    gen_atomic: &Arc<AtomicU64>,
    dirty: &Arc<AtomicBool>,
    cwd: &Arc<RwLock<Option<TerminalCwd>>>,
    check_prompt: bool,
    osc_updated_in_batch: bool,
    has_osc7: bool,
    last_prompt_line: &mut String,
    generation: &mut u64,
    total_bytes: u64,
    batches_processed: u64,
) {
    let content = term.renderable_content();
    let cols = term.columns();
    let rows = term.screen_lines();
    let display_offset = content.display_offset;
    let history_size = term.grid().history_size();
    let mut cells = vec![TerminalCell::default(); cols * rows];

    for indexed in content.display_iter {
        if let Some(vp) = point_to_viewport(display_offset, indexed.point) {
            if vp.line < rows && vp.column.0 < cols {
                let c = indexed.cell;
                let mut fg = resolve_color_rgb(c.fg, true);
                let mut bg = resolve_color_rgb(c.bg, false);
                if c.flags.contains(Flags::INVERSE) {
                    std::mem::swap(&mut fg, &mut bg);
                }
                let idx = vp.line * cols + vp.column.0;
                let ch = if c.flags.contains(Flags::HIDDEN) { ' ' } else { c.c };
                cells[idx] = TerminalCell {
                    ch,
                    fg,
                    bg,
                    bold: c.flags.intersects(Flags::BOLD | Flags::DIM_BOLD),
                    italic: c.flags.contains(Flags::ITALIC),
                    underline: c.flags.intersects(Flags::UNDERLINE | Flags::DOUBLE_UNDERLINE | Flags::UNDERCURL),
                };
            }
        }
    }

    let mut cursor_col = 0usize;
    let mut cursor_row = 0usize;
    let mut cursor_visible = false;
    if let Some(cur_vp) = point_to_viewport(display_offset, content.cursor.point) {
        if cur_vp.line < rows && cur_vp.column.0 < cols {
            cursor_row = cur_vp.line;
            cursor_col = cur_vp.column.0;
            cursor_visible = content.mode.contains(alacritty_terminal::term::TermMode::SHOW_CURSOR);
        }
    }

    if check_prompt && display_offset == 0 && cursor_row < rows && cursor_col > 0 {
        let base = cursor_row * cols;
        let line_before_cursor: String = cells[base..base + cursor_col.min(cols)]
            .iter()
            .map(|c| c.ch)
            .collect();
        if osc_updated_in_batch {
            *last_prompt_line = line_before_cursor;
        } else if !has_osc7 && line_before_cursor != *last_prompt_line {
            if let Some((path, user_hint)) = parse_prompt_cwd_from_line(&line_before_cursor) {
                update_cwd(cwd, path, user_hint);
            }
            *last_prompt_line = line_before_cursor;
        }
    }

    use alacritty_terminal::term::TermMode;
    let input_modes = TerminalInputModes {
        app_cursor: content.mode.contains(TermMode::APP_CURSOR),
        bracketed_paste: content.mode.contains(TermMode::BRACKETED_PASTE),
        alt_screen: content.mode.contains(TermMode::ALT_SCREEN),
        mouse_reporting: content
            .mode
            .intersects(TermMode::MOUSE_REPORT_CLICK | TermMode::MOUSE_DRAG | TermMode::MOUSE_MOTION),
        sgr_mouse: content.mode.contains(TermMode::SGR_MOUSE),
    };

    *generation += 1;
    let next = TerminalSnapshot {
        cols,
        rows,
        cells,
        cursor_col,
        cursor_row,
        cursor_visible,
        input_modes,
        display_offset,
        history_size,
        generation: *generation,
        total_bytes,
        batches_processed,
    };

    if let Ok(mut guard) = snapshot.write() {
        *guard = Arc::new(next);
    }
    gen_atomic.store(*generation, Ordering::Release);
    dirty.store(true, Ordering::Release);
}

/// Petakan `alacritty_terminal::vte::ansi::Color` ke palet RGB Graphite/DarkRemox.
pub fn resolve_color_rgb(color: Color, _is_fg: bool) -> [u8; 3] {
    const ANSI_16: [[u8; 3]; 16] = [
        [22, 27, 34],    // Black
        [248, 81, 73],   // Red
        [63, 185, 80],   // Green
        [210, 153, 34],  // Yellow
        [88, 166, 255],  // Blue
        [188, 140, 255], // Magenta
        [57, 197, 207],  // Cyan
        [177, 186, 196], // White
        [110, 118, 129], // BrightBlack
        [255, 123, 114], // BrightRed
        [86, 211, 100],  // BrightGreen
        [227, 179, 65],  // BrightYellow
        [121, 192, 255], // BrightBlue
        [210, 168, 255], // BrightMagenta
        [86, 212, 221],  // BrightCyan
        [240, 246, 252], // BrightWhite
    ];

    match color {
        Color::Spec(Rgb { r, g, b }) => [r, g, b],
        Color::Named(named) => match named {
            NamedColor::Black | NamedColor::DimBlack => ANSI_16[0],
            NamedColor::Red | NamedColor::DimRed => ANSI_16[1],
            NamedColor::Green | NamedColor::DimGreen => ANSI_16[2],
            NamedColor::Yellow | NamedColor::DimYellow => ANSI_16[3],
            NamedColor::Blue | NamedColor::DimBlue => ANSI_16[4],
            NamedColor::Magenta | NamedColor::DimMagenta => ANSI_16[5],
            NamedColor::Cyan | NamedColor::DimCyan => ANSI_16[6],
            NamedColor::White | NamedColor::DimWhite => ANSI_16[7],
            NamedColor::BrightBlack => ANSI_16[8],
            NamedColor::BrightRed => ANSI_16[9],
            NamedColor::BrightGreen => ANSI_16[10],
            NamedColor::BrightYellow => ANSI_16[11],
            NamedColor::BrightBlue => ANSI_16[12],
            NamedColor::BrightMagenta => ANSI_16[13],
            NamedColor::BrightCyan => ANSI_16[14],
            NamedColor::BrightWhite | NamedColor::BrightForeground => ANSI_16[15],
            NamedColor::Foreground | NamedColor::DimForeground => DEFAULT_FG,
            NamedColor::Background => DEFAULT_BG,
            NamedColor::Cursor => [88, 166, 255],
        },
        Color::Indexed(idx) => {
            if idx < 16 {
                ANSI_16[idx as usize]
            } else if idx < 232 {
                let c = idx - 16;
                let r = c / 36;
                let g = (c % 36) / 6;
                let b = c % 6;
                let to_u8 = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
                [to_u8(r), to_u8(g), to_u8(b)]
            } else {
                let gray = 8 + (idx - 232) * 10;
                [gray, gray, gray]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flood_120k_lines_keeps_batches_bounded_and_renders_tail() {
        let handle = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&handle, 80, 24);
        let metrics = engine.run_flood_benchmark(120_000).await;
        assert_eq!(metrics.lines, 120_000);
        assert!(metrics.total_bytes > 4_000_000);
        assert!(metrics.batches_processed >= 10);

        let text = engine.extract_visible_text();
        assert!(
            text.contains("REMOX_FLOOD_LINE_120000"),
            "tail of 120k flood missing from viewport: {text}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_scrollback_selection_and_find() {
        let handle = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&handle, 40, 6);
        let mut payload = String::new();
        for i in 1..=25 {
            use std::fmt::Write as _;
            let _ = write!(payload, "ROW_{i:02}_TOKEN\r\n");
        }
        engine.feed_bytes_async(payload.as_bytes()).await;
        engine.flush().await;

        let bottom = engine.snapshot();
        assert!(bottom.history_size >= 15);
        assert_eq!(bottom.display_offset, 0);

        engine.scroll_lines(10);
        engine.flush().await;
        let scrolled = engine.snapshot();
        assert!(scrolled.display_offset > 0);
        assert!(!scrolled.find_matches("ROW_1").is_empty());

        let sel = scrolled.extract_selection_text((0, 0), (11, 0));
        assert!(sel.contains("ROW_"));

        engine.scroll_to_bottom();
        engine.flush().await;
        assert_eq!(engine.snapshot().display_offset, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cwd_tracker_parses_osc7_with_percent_encoding_and_st() {
        let handle = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&handle, 80, 24);
        let chunk1 = b"\x1b]7;file://app-server-01/var/log/my%20app/";
        let chunk2 = b"sub\x1b\\ops@app-server-01:~$ ";
        engine.feed_bytes_async(chunk1).await;
        engine.feed_bytes_async(chunk2).await;
        engine.flush().await;

        let cwd = engine.current_cwd().expect("OSC 7 CWD should be recorded");
        assert_eq!(cwd.path, "/var/log/my app/sub");
        assert_eq!(cwd.generation, 1);

        // OSC 7 root directory must retain "/"
        engine
            .feed_bytes_async(b"\x1b]7;file://app-server-01/\x07")
            .await;
        engine.flush().await;
        let root_cwd = engine.current_cwd().expect("OSC 7 root should be recorded");
        assert_eq!(root_cwd.path, "/");
        assert_eq!(root_cwd.generation, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cwd_tracker_parses_osc0_and_osc2_linux_titles() {
        let handle = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&handle, 80, 24);
        engine
            .feed_bytes_async(b"\x1b]0;ops@app-server-01: /etc/remox-demo\x07")
            .await;
        engine.flush().await;
        let first = engine.current_cwd().expect("OSC 0 title should update CWD");
        assert_eq!(first.path, "/etc/remox-demo");
        assert_eq!(first.user_hint.as_deref(), Some("ops"));

        engine
            .feed_bytes_async(b"\x1b]2;(chroot) root@app-server-01: ~/scripts/\x1b\\")
            .await;
        engine.flush().await;
        let second = engine.current_cwd().expect("OSC 2 title should update CWD");
        assert_eq!(second.path, "~/scripts");
        assert_eq!(second.user_hint.as_deref(), Some("root"));
        assert!(second.generation > first.generation);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cwd_tracker_falls_back_to_prompt_and_ignores_typed_commands() {
        let handle = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&handle, 80, 24);
        engine
            .feed_bytes_async(b"ops@app-server-01:/opt/remox$ ")
            .await;
        engine.flush().await;
        let colon_cwd = engine.current_cwd().expect("Ubuntu/Debian prompt should parse");
        assert_eq!(colon_cwd.path, "/opt/remox");
        assert_eq!(colon_cwd.user_hint.as_deref(), Some("ops"));

        // Typing a command after the prompt must not overwrite CWD
        engine.feed_bytes_async(b"cd /tmp && ls").await;
        engine.flush().await;
        let after_typing = engine.current_cwd().expect("CWD should remain intact");
        assert_eq!(after_typing.path, "/opt/remox");
        assert_eq!(after_typing.generation, colon_cwd.generation);

        // Next prompt line using RHEL bracket style should update CWD
        engine
            .feed_bytes_async(b"\r\n[root@srv01 /var/log]# ")
            .await;
        engine.flush().await;
        let rhel_cwd = engine.current_cwd().expect("RHEL prompt should parse");
        assert_eq!(rhel_cwd.path, "/var/log");
        assert_eq!(rhel_cwd.user_hint.as_deref(), Some("root"));
        assert!(rhel_cwd.generation > colon_cwd.generation);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scrollback_selection_extracts_across_history_and_viewport() {
        let handle = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&handle, 40, 10);
        let mut payload = String::new();
        for i in 1..=80 {
            use std::fmt::Write as _;
            let _ = writeln!(payload, "ACL_LINE_{i:03} permit 10.10.0.1\r");
        }
        engine.feed_bytes_async(payload.as_bytes()).await;
        engine.flush().await;

        let bottom = engine.snapshot();
        assert!(bottom.history_size >= 60);

        engine.scroll_lines(25);
        engine.flush().await;

        // Pilih lintas riwayat scrollback (-50) sampai baris layar aktif (5)
        let extracted = engine.extract_selection_range((0, -50), (39, 5));
        let lines: Vec<&str> = extracted.lines().collect();
        assert_eq!(lines.len(), 56, "seleksi lintas scrollback tidak boleh terpotong 1 layar");
        assert!(lines.first().is_some_and(|l| l.starts_with("ACL_LINE_022")));
        assert!(lines.last().is_some_and(|l| l.starts_with("ACL_LINE_077")));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn selection_trims_trailing_empty_lines_but_keeps_internal_blanks() {
        let handle = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&handle, 40, 12);
        engine.feed_bytes_async(b"LINE_A\r\n\r\nLINE_B\r\n").await;
        engine.flush().await;

        // Drag dari baris 0 sampai baris kosong paling bawah (11): baris kosong internal terjaga, baris kosong akhir dibuang.
        let extracted = engine.extract_selection_range((0, 0), (39, 11));
        assert_eq!(extracted, "LINE_A\n\nLINE_B");

        // Seleksi khusus area kosong di bawah teks menghasilkan string kosong.
        let empty_only = engine.extract_selection_range((0, 4), (39, 11));
        assert_eq!(empty_only, "");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tracks_bracketed_paste_app_cursor_alt_screen_and_mouse_modes() {
        let handle = tokio::runtime::Handle::current();
        let engine = TerminalEngine::new(&handle, 40, 12);
        engine.flush().await;
        assert_eq!(engine.input_modes(), TerminalInputModes::default());

        engine
            .feed_bytes_async(b"\x1b[?2004h\x1b[?1h\x1b[?1049h\x1b[?1000h\x1b[?1006h")
            .await;
        engine.flush().await;
        let on = engine.input_modes();
        assert!(on.bracketed_paste);
        assert!(on.app_cursor);
        assert!(on.alt_screen);
        assert!(on.mouse_reporting);
        assert!(on.sgr_mouse);

        engine
            .feed_bytes_async(b"\x1b[?2004l\x1b[?1l\x1b[?1049l\x1b[?1000l\x1b[?1006l")
            .await;
        engine.flush().await;
        assert_eq!(engine.input_modes(), TerminalInputModes::default());
    }
}

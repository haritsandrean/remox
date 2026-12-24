//! Klien konsol Serial lintas OS berbasis `serialport` dengan isolasi thread dan penutupan cepat.

use crate::client::SshState;
use crate::logger::{SessionLogMode, SessionLogger};
use crate::terminal::TerminalEngine;
use serialport::{DataBits, FlowControl, Parity, StopBits};
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc};
use std::time::Duration;
use tokio::sync::mpsc;

/// Informasi port serial hasil pemindaian sistem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialPortInfo {
    pub port_name: String,
    pub description: String,
}

/// Konfigurasi sesi Serial.
#[derive(Debug, Clone)]
pub struct SerialConnectConfig {
    pub port_name: String,
    pub baud_rate: u32,
    pub data_bits: i64,
    pub parity: String,
    pub stop_bits: f64,
    pub flow_control: String,
    pub log_file: Option<PathBuf>,
    pub log_timestamps: bool,
    pub log_mode: Option<SessionLogMode>,
}

impl Default for SerialConnectConfig {
    fn default() -> Self {
        Self {
            port_name: "COM3".to_string(),
            baud_rate: 9600,
            data_bits: 8,
            parity: "N".to_string(),
            stop_bits: 1.0,
            flow_control: "none".to_string(),
            log_file: None,
            log_timestamps: true,
            log_mode: None,
        }
    }
}

/// Event dari pekerja Serial menuju UI.
#[derive(Debug, Clone)]
pub enum SerialEvent {
    StateChanged(SshState),
    Error(String),
}

enum SerialCommand {
    SendBytes(Vec<u8>),
    SetLogging(Option<(PathBuf, SessionLogMode)>),
    Close,
}

fn com_port_number(name: &str) -> Option<u32> {
    let trimmed = name.trim();
    if trimmed.len() >= 4 && trimmed[..3].eq_ignore_ascii_case("COM") {
        trimmed[3..].parse::<u32>().ok()
    } else {
        None
    }
}

/// Urutkan port serial secara natural (COM3 sebelum COM10) lalu leksikografis untuk POSIX.
pub fn sort_serial_ports(ports: &mut [SerialPortInfo]) {
    ports.sort_by(|a, b| match (com_port_number(&a.port_name), com_port_number(&b.port_name)) {
        (Some(na), Some(nb)) => na.cmp(&nb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.port_name.cmp(&b.port_name),
    });
}

/// Pindai seluruh port serial yang tersedia di OS saat ini.
pub fn list_available_serial_ports() -> Vec<SerialPortInfo> {
    let Ok(raw) = serialport::available_ports() else {
        return Vec::new();
    };
    let mut out: Vec<SerialPortInfo> = raw
        .into_iter()
        .map(|p| {
            let desc = match p.port_type {
                serialport::SerialPortType::UsbPort(u) => u
                    .product
                    .or(u.manufacturer)
                    .unwrap_or_else(|| "USB Serial".to_string()),
                serialport::SerialPortType::BluetoothPort => "Bluetooth Serial".to_string(),
                serialport::SerialPortType::PciPort => "PCI Serial".to_string(),
                serialport::SerialPortType::Unknown => String::new(),
            };
            SerialPortInfo {
                port_name: p.port_name,
                description: desc,
            }
        })
        .collect();
    sort_serial_ports(&mut out);
    out
}

pub(crate) struct ResolvedSerialParams {
    pub data_bits: DataBits,
    pub parity: Parity,
    pub stop_bits: StopBits,
    pub flow_control: FlowControl,
    pub fallback_notice: Option<String>,
}

pub(crate) fn resolve_serial_params(cfg: &SerialConnectConfig) -> ResolvedSerialParams {
    let data_bits = match cfg.data_bits {
        5 => DataBits::Five,
        6 => DataBits::Six,
        7 => DataBits::Seven,
        _ => DataBits::Eight,
    };
    let mut notes = Vec::new();
    let parity = match cfg.parity.trim().to_ascii_uppercase().as_str() {
        "E" => Parity::Even,
        "O" => Parity::Odd,
        "M" => {
            notes.push("Mark parity is mapped to None by OS serial driver");
            Parity::None
        }
        "S" => {
            notes.push("Space parity is mapped to None by OS serial driver");
            Parity::None
        }
        _ => Parity::None,
    };
    let stop_bits = if (cfg.stop_bits - 2.0).abs() < 0.1 {
        StopBits::Two
    } else if (cfg.stop_bits - 1.5).abs() < 0.1 {
        notes.push("1.5 stop bits is mapped to 1 stop bit by OS serial driver");
        StopBits::One
    } else {
        StopBits::One
    };
    let flow_control = match cfg.flow_control.trim().to_ascii_lowercase().as_str() {
        "rtscts" => FlowControl::Hardware,
        "xonxoff" => FlowControl::Software,
        _ => FlowControl::None,
    };
    let fallback_notice = if notes.is_empty() {
        None
    } else {
        Some(notes.join("; "))
    };
    ResolvedSerialParams {
        data_bits,
        parity,
        stop_bits,
        flow_control,
        fallback_notice,
    }
}

/// Pegangan non-blocking ke thread Serial; penutupan membatalkan loop I/O maksimal dalam satu timeout baca.
pub struct SerialSessionHandle {
    cmd_tx: std_mpsc::Sender<SerialCommand>,
    stop_flag: Arc<AtomicBool>,
}

impl SerialSessionHandle {
    pub fn start(
        cfg: SerialConnectConfig,
        engine: Arc<TerminalEngine>,
        events: mpsc::UnboundedSender<SerialEvent>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = std_mpsc::channel();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop_flag);
        let _ = std::thread::Builder::new()
            .name("remox-serial".to_string())
            .spawn(move || {
                run_serial_worker(cfg, engine, events, cmd_rx, worker_stop);
            });
        Self { cmd_tx, stop_flag }
    }

    pub fn send_bytes(&self, data: Vec<u8>) {
        if !data.is_empty() {
            let _ = self.cmd_tx.send(SerialCommand::SendBytes(data));
        }
    }

    pub fn set_logging(&self, target: Option<(PathBuf, SessionLogMode)>) {
        let _ = self.cmd_tx.send(SerialCommand::SetLogging(target));
    }

    pub fn close(&self) {
        self.stop_flag.store(true, Ordering::Release);
        let _ = self.cmd_tx.send(SerialCommand::Close);
    }
}

impl Drop for SerialSessionHandle {
    fn drop(&mut self) {
        self.close();
    }
}

/// Normalize CRLF/LF to `\r` for serial console output.
fn normalize_serial_output(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if b == b'\r' && i + 1 < data.len() && data[i + 1] == b'\n' {
            out.push(b'\r');
            i += 2;
        } else if b == b'\n' {
            out.push(b'\r');
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    out
}

/// Split serial console payload after each `\r` or at `max_chunk` bytes for line pacing.
pub fn split_serial_paced_chunks(data: &[u8], max_chunk: usize) -> Vec<&[u8]> {
    let limit = max_chunk.max(1);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\r' || (i + 1) - start >= limit {
            chunks.push(&data[start..=i]);
            start = i + 1;
        }
    }
    if start < data.len() {
        chunks.push(&data[start..]);
    }
    chunks
}

fn run_serial_worker(
    cfg: SerialConnectConfig,
    engine: Arc<TerminalEngine>,
    events: mpsc::UnboundedSender<SerialEvent>,
    cmd_rx: std_mpsc::Receiver<SerialCommand>,
    stop_flag: Arc<AtomicBool>,
) {
    let _ = events.send(SerialEvent::StateChanged(SshState::Connecting));
    if stop_flag.load(Ordering::Acquire) {
        let _ = events.send(SerialEvent::StateChanged(SshState::Disconnected));
        return;
    }

    let params = resolve_serial_params(&cfg);
    let baud = cfg.baud_rate.max(110);
    let builder = serialport::new(cfg.port_name.trim(), baud)
        .data_bits(params.data_bits)
        .parity(params.parity)
        .stop_bits(params.stop_bits)
        .flow_control(params.flow_control)
        .timeout(Duration::from_millis(50));

    let mut port = match builder.open() {
        Ok(p) => p,
        Err(e) => {
            let _ = events.send(SerialEvent::Error(format!(
                "Failed to open {}: {e}",
                cfg.port_name
            )));
            let _ = events.send(SerialEvent::StateChanged(SshState::Failed));
            return;
        }
    };

    let _ = events.send(SerialEvent::StateChanged(SshState::Connected));
    if let Some(notice) = params.fallback_notice {
        let msg = format!("[Remox Serial] {notice}.\r\n");
        engine.try_feed_bytes(msg.as_bytes());
    }

    let initial_log_mode = cfg
        .log_mode
        .unwrap_or_else(|| SessionLogMode::from_timestamps(cfg.log_timestamps));
    let mut logger = cfg
        .log_file
        .as_ref()
        .and_then(|p| SessionLogger::open_with_mode(p, initial_log_mode).ok());
    let mut read_buf = [0u8; 4096];

    while !stop_flag.load(Ordering::Acquire) {
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                SerialCommand::SendBytes(bytes) => {
                    let normalized = if bytes.contains(&b'\n') {
                        normalize_serial_output(&bytes)
                    } else {
                        bytes
                    };
                    let cr_count = normalized.iter().filter(|&&b| b == b'\r').count();
                    if normalized.len() <= 64 && cr_count <= 1 {
                        if let Err(e) = port.write_all(&normalized) {
                            let _ = events.send(SerialEvent::Error(format!("Serial write error: {e}")));
                            let _ = events.send(SerialEvent::StateChanged(SshState::Disconnected));
                            return;
                        }
                        let _ = port.flush();
                    } else {
                        let chunks = split_serial_paced_chunks(&normalized, 64);
                        for (idx, chunk) in chunks.iter().enumerate() {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            if let Err(e) = port.write_all(chunk) {
                                let _ = events.send(SerialEvent::Error(format!("Serial write error: {e}")));
                                let _ = events.send(SerialEvent::StateChanged(SshState::Disconnected));
                                return;
                            }
                            let _ = port.flush();
                            // Batasi drain RX agar perangkat serial yang terus-menerus menulis
                            // tidak membuat paste macet atau mengabaikan sinyal penutupan sesi.
                            for _ in 0..4 {
                                if stop_flag.load(Ordering::Acquire) {
                                    break;
                                }
                                match port.read(&mut read_buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        let slice = &read_buf[..n];
                                        if let Some(lg) = logger.as_mut() {
                                            lg.write_chunk(slice);
                                        }
                                        engine.try_feed_bytes(slice);
                                    }
                                    Err(_) => break,
                                }
                            }
                            if idx + 1 < chunks.len() {
                                let delay_ms = if chunk.last() == Some(&b'\r') { 20 } else { 5 };
                                std::thread::sleep(Duration::from_millis(delay_ms));
                            }
                        }
                    }
                }
                SerialCommand::SetLogging(target) => {
                    logger = target.and_then(|(p, mode)| SessionLogger::open_with_mode(&p, mode).ok());
                }
                SerialCommand::Close => {
                    stop_flag.store(true, Ordering::Release);
                    break;
                }
            }
        }
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        match port.read(&mut read_buf) {
            Ok(0) => {}
            Ok(n) => {
                let slice = &read_buf[..n];
                if let Some(lg) = logger.as_mut() {
                    lg.write_chunk(slice);
                }
                engine.try_feed_bytes(slice);
            }
            Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => {
                let _ = events.send(SerialEvent::Error(format!("Serial read error: {e}")));
                let _ = events.send(SerialEvent::StateChanged(SshState::Disconnected));
                return;
            }
        }
    }

    let _ = events.send(SerialEvent::StateChanged(SshState::Disconnected));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn serial_config_parsing_maps_baud_bits_parity_stop_and_flow() {
        let mut cfg = SerialConnectConfig {
            port_name: "COM4".to_string(),
            baud_rate: 115200,
            data_bits: 7,
            parity: "E".to_string(),
            stop_bits: 2.0,
            flow_control: "rtscts".to_string(),
            log_file: None,
            log_timestamps: false,
            log_mode: None,
        };
        let p = resolve_serial_params(&cfg);
        assert_eq!(p.data_bits, DataBits::Seven);
        assert_eq!(p.parity, Parity::Even);
        assert_eq!(p.stop_bits, StopBits::Two);
        assert_eq!(p.flow_control, FlowControl::Hardware);
        assert!(p.fallback_notice.is_none());

        cfg.data_bits = 5;
        cfg.parity = "M".to_string();
        cfg.stop_bits = 1.5;
        cfg.flow_control = "xonxoff".to_string();
        let p2 = resolve_serial_params(&cfg);
        assert_eq!(p2.data_bits, DataBits::Five);
        assert_eq!(p2.parity, Parity::None);
        assert_eq!(p2.stop_bits, StopBits::One);
        assert_eq!(p2.flow_control, FlowControl::Software);
        assert!(p2.fallback_notice.is_some());
    }

    #[test]
    fn serial_port_natural_sort_orders_com_ports_numerically() {
        let mut ports = vec![
            SerialPortInfo {
                port_name: "COM10".to_string(),
                description: String::new(),
            },
            SerialPortInfo {
                port_name: "/dev/ttyUSB0".to_string(),
                description: String::new(),
            },
            SerialPortInfo {
                port_name: "COM3".to_string(),
                description: String::new(),
            },
            SerialPortInfo {
                port_name: "COM1".to_string(),
                description: String::new(),
            },
        ];
        sort_serial_ports(&mut ports);
        let names: Vec<&str> = ports.iter().map(|p| p.port_name.as_str()).collect();
        assert_eq!(names, vec!["COM1", "COM3", "COM10", "/dev/ttyUSB0"]);
    }

    #[test]
    fn serial_open_nonexistent_port_reports_failed_and_tears_down_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let engine = TerminalEngine::new(rt.handle(), 80, 24);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let handle = SerialSessionHandle::start(
            SerialConnectConfig {
                port_name: "COM254_REMOX_NONEXISTENT".to_string(),
                baud_rate: 9600,
                ..Default::default()
            },
            engine,
            tx,
        );

        let states = rt.block_on(async {
            let mut seen = Vec::new();
            let deadline = tokio::time::sleep(Duration::from_secs(2));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    ev = rx.recv() => match ev {
                        Some(SerialEvent::StateChanged(s)) => {
                            seen.push(s);
                            if matches!(s, SshState::Failed | SshState::Disconnected) {
                                break;
                            }
                        }
                        Some(SerialEvent::Error(_)) => {}
                        None => break,
                    }
                }
            }
            seen
        });
        assert!(states.contains(&SshState::Failed));
        let t0 = Instant::now();
        handle.close();
        assert!(t0.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn serial_pacing_normalizes_line_endings_and_splits_chunks() {
        let norm = normalize_serial_output(b"conf t\r\nint gi0/1\nno shut\r");
        assert_eq!(norm, b"conf t\rint gi0/1\rno shut\r");
        let chunks = split_serial_paced_chunks(&norm, 16);
        assert_eq!(chunks, vec![b"conf t\r".as_slice(), b"int gi0/1\r", b"no shut\r"]);
        let long_line = b"aaaaaaaaaaaaaaaaaaaa";
        let split_long = split_serial_paced_chunks(long_line, 8);
        assert_eq!(split_long.len(), 3);
        assert_eq!(split_long[0].len(), 8);
        assert_eq!(split_long[1].len(), 8);
        assert_eq!(split_long[2].len(), 4);
    }
}

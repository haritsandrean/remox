//! Layanan clipboard dengan retry terukur (`8 x 40 ms`) saat clipboard OS sibuk/dikunci.

use arboard::{Clipboard, Error as ArboardError};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use thiserror::Error;

const DEFAULT_MAX_ATTEMPTS: usize = 8;
const DEFAULT_RETRY_DELAY: Duration = Duration::from_millis(40);
#[cfg(windows)]
const CF_HDROP_FORMAT: u32 = 15;
#[cfg(windows)]
const DROPEFFECT_COPY: u32 = 1;

/// Konten clipboard OS yang didukung untuk sinkronisasi (file atau teks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardContent {
    Files(Vec<PathBuf>),
    Text(String),
}

/// Kesalahan clipboard yang jujur (tidak pernah melapor sukses palsu).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ClipboardError {
    #[error("Clipboard is busy with another process ({0}); please retry.")]
    Busy(String),
    #[error("Clipboard unavailable: {0}")]
    Unavailable(String),
}

/// Petakan `NSPasteboard.changeCount` macOS ke nomor urut non-nol (`1..=u32::MAX`)
/// agar nilai `0` tetap menandakan counter tidak tersedia.
pub fn map_macos_change_count_to_seq(count: i64) -> u32 {
    let rem = count.rem_euclid(i64::from(u32::MAX)) as u32;
    rem + 1
}

/// Layanan clipboard OS yang aman terhadap lock sesaat di Windows.
pub struct ClipboardService {
    max_attempts: usize,
    retry_delay: Duration,
}

impl Default for ClipboardService {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_DELAY)
    }
}

impl ClipboardService {
    pub fn new(max_attempts: usize, retry_delay: Duration) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            retry_delay,
        }
    }

    pub fn get_text(&self) -> Result<String, ClipboardError> {
        self.run_with_retry(|| {
            let mut cb = Clipboard::new()?;
            cb.get_text()
        })
    }

    pub fn set_text(&self, text: &str) -> Result<(), ClipboardError> {
        let owned = text.to_string();
        self.run_with_retry(move || {
            let mut cb = Clipboard::new()?;
            cb.set_text(owned.clone())
        })
    }

    /// Nomor urut perubahan clipboard OS (Windows `GetClipboardSequenceNumber`, macOS `NSPasteboard.changeCount`, atau `0` jika tidak tersedia).
    pub fn sequence_number(&self) -> u32 {
        #[cfg(windows)]
        {
            unsafe { windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber() }
        }
        #[cfg(target_os = "macos")]
        {
            use objc2::{
                msg_send,
                rc::{autoreleasepool, Retained},
                ClassType,
            };
            use objc2_app_kit::NSPasteboard;
            autoreleasepool(|_| {
                let pb: Option<Retained<NSPasteboard>> =
                    unsafe { msg_send![NSPasteboard::class(), generalPasteboard] };
                pb.map(|p| map_macos_change_count_to_seq(p.changeCount() as i64))
                    .unwrap_or(0)
            })
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            0
        }
    }

    /// Baca daftar path file lokal dari clipboard OS (`CF_HDROP` di Windows).
    pub fn get_files(&self) -> Result<Vec<PathBuf>, ClipboardError> {
        #[cfg(windows)]
        {
            retry_op(self.max_attempts, self.retry_delay, get_windows_clipboard_files_once)
        }
        #[cfg(not(windows))]
        {
            Ok(Vec::new())
        }
    }

    /// Tulis daftar path file lokal ke clipboard OS (`CF_HDROP` + `Preferred DropEffect` COPY).
    pub fn set_files(&self, paths: &[PathBuf]) -> Result<(), ClipboardError> {
        if paths.is_empty() {
            return Ok(());
        }
        #[cfg(windows)]
        {
            retry_op(self.max_attempts, self.retry_delay, || {
                set_windows_clipboard_files_once(paths)
            })
        }
        #[cfg(not(windows))]
        {
            let _ = paths;
            Err(ClipboardError::Unavailable(
                "file clipboard is only supported on Windows".to_string(),
            ))
        }
    }

    /// Baca konten clipboard aktif dengan prioritas daftar file (`CF_HDROP`), lalu teks.
    pub fn get_content(&self) -> Result<Option<ClipboardContent>, ClipboardError> {
        let files = self.get_files()?;
        if !files.is_empty() {
            return Ok(Some(ClipboardContent::Files(files)));
        }
        match self.get_text() {
            Ok(txt) if !txt.is_empty() => Ok(Some(ClipboardContent::Text(txt))),
            Ok(_) | Err(ClipboardError::Unavailable(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn run_with_retry<T, F>(&self, mut op: F) -> Result<T, ClipboardError>
    where
        F: FnMut() -> Result<T, ArboardError>,
    {
        retry_op(self.max_attempts, self.retry_delay, || {
            op().map_err(classify_arboard_error)
        })
    }
}

fn classify_arboard_error(err: ArboardError) -> ClipboardError {
    match err {
        ArboardError::ClipboardOccupied => {
            ClipboardError::Busy("ClipboardOccupied".to_string())
        }
        ArboardError::ContentNotAvailable => {
            ClipboardError::Unavailable("clipboard does not contain text".to_string())
        }
        other => ClipboardError::Unavailable(other.to_string()),
    }
}

/// Eksekutor retry generik agar logika `8 x 40 ms` teruji deterministik tanpa menyentuh clipboard OS.
pub fn retry_op<T, F>(
    max_attempts: usize,
    retry_delay: Duration,
    mut op: F,
) -> Result<T, ClipboardError>
where
    F: FnMut() -> Result<T, ClipboardError>,
{
    let attempts = max_attempts.max(1);
    for idx in 0..attempts {
        match op() {
            Ok(v) => return Ok(v),
            Err(ClipboardError::Busy(msg)) => {
                if idx + 1 >= attempts {
                    return Err(ClipboardError::Busy(format!("{msg} setelah {attempts}x coba")));
                }
                if !retry_delay.is_zero() {
                    thread::sleep(retry_delay);
                }
            }
            Err(other) => return Err(other),
        }
    }
    unreachable!("loop always returns before finishing")
}

/// Enkode daftar path menjadi buffer `DROPFILES` UTF-16LE (siap pakai untuk `CF_HDROP`).
pub fn encode_dropfiles_wide(paths: &[PathBuf]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + paths.len() * 64);
    buf.extend_from_slice(&20u32.to_le_bytes()); // pFiles
    buf.extend_from_slice(&0i32.to_le_bytes()); // pt.x
    buf.extend_from_slice(&0i32.to_le_bytes()); // pt.y
    buf.extend_from_slice(&0i32.to_le_bytes()); // fNC
    buf.extend_from_slice(&1u32.to_le_bytes()); // fWide = TRUE

    for p in paths {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            for u in p.as_os_str().encode_wide() {
                buf.extend_from_slice(&u.to_le_bytes());
            }
        }
        #[cfg(not(windows))]
        {
            for u in p.to_string_lossy().encode_utf16() {
                buf.extend_from_slice(&u.to_le_bytes());
            }
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    }
    if paths.is_empty() {
        buf.extend_from_slice(&0u16.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf
}

/// Dekode buffer `DROPFILES` (`CF_HDROP` UTF-16LE atau ANSI) menjadi daftar `PathBuf`.
pub fn decode_dropfiles(raw: &[u8]) -> Vec<PathBuf> {
    if raw.len() < 20 {
        return Vec::new();
    }
    let p_files = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let f_wide = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) != 0;
    if p_files >= raw.len() {
        return Vec::new();
    }
    let payload = &raw[p_files..];
    let mut out = Vec::new();
    if f_wide {
        let mut cur = Vec::new();
        for chunk in payload.chunks_exact(2) {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if u == 0 {
                if cur.is_empty() {
                    break;
                }
                out.push(PathBuf::from(String::from_utf16_lossy(&cur)));
                cur.clear();
            } else {
                cur.push(u);
            }
        }
    } else {
        for part in payload.split(|&b| b == 0) {
            if part.is_empty() {
                break;
            }
            out.push(PathBuf::from(String::from_utf8_lossy(part).into_owned()));
        }
    }
    out
}

#[cfg(windows)]
struct WinClipboardGuard;

#[cfg(windows)]
impl Drop for WinClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::DataExchange::CloseClipboard();
        }
    }
}

#[cfg(windows)]
struct WinGlobalLockGuard(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for WinGlobalLockGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::System::Memory::GlobalUnlock(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn get_windows_clipboard_files_once() -> Result<Vec<PathBuf>, ClipboardError> {
    use windows_sys::Win32::System::DataExchange::{
        GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize};

    unsafe {
        if OpenClipboard(core::ptr::null_mut()) == 0 {
            return Err(ClipboardError::Busy("OpenClipboard failed".to_string()));
        }
        let _clip_guard = WinClipboardGuard;
        if IsClipboardFormatAvailable(CF_HDROP_FORMAT) == 0 {
            return Ok(Vec::new());
        }
        let handle = GetClipboardData(CF_HDROP_FORMAT);
        if handle.is_null() {
            return Ok(Vec::new());
        }
        let size = GlobalSize(handle);
        if size < 20 {
            return Ok(Vec::new());
        }
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            return Err(ClipboardError::Unavailable("GlobalLock returned null".to_string()));
        }
        let _lock_guard = WinGlobalLockGuard(handle);
        let bytes = std::slice::from_raw_parts(ptr as *const u8, size);
        Ok(decode_dropfiles(bytes))
    }
}

#[cfg(windows)]
unsafe fn alloc_global_bytes(data: &[u8]) -> Result<*mut core::ffi::c_void, ClipboardError> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT,
    };

    let hmem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, data.len().max(1));
    if hmem.is_null() {
        return Err(ClipboardError::Unavailable("GlobalAlloc failed".to_string()));
    }
    let ptr = GlobalLock(hmem);
    if ptr.is_null() {
        GlobalFree(hmem);
        return Err(ClipboardError::Unavailable("GlobalLock failed".to_string()));
    }
    core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len());
    GlobalUnlock(hmem);
    Ok(hmem)
}

#[cfg(windows)]
fn set_windows_clipboard_files_once(paths: &[PathBuf]) -> Result<(), ClipboardError> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };

    let drop_buf = encode_dropfiles_wide(paths);
    let effect_buf = DROPEFFECT_COPY.to_le_bytes();
    let drop_effect_name: Vec<u16> = "Preferred DropEffect"
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();

    unsafe {
        if OpenClipboard(core::ptr::null_mut()) == 0 {
            return Err(ClipboardError::Busy("OpenClipboard failed".to_string()));
        }
        let _clip_guard = WinClipboardGuard;
        if EmptyClipboard() == 0 {
            return Err(ClipboardError::Unavailable("EmptyClipboard failed".to_string()));
        }

        let h_drop = alloc_global_bytes(&drop_buf)?;
        if SetClipboardData(CF_HDROP_FORMAT, h_drop).is_null() {
            GlobalFree(h_drop);
            return Err(ClipboardError::Unavailable(
                "SetClipboardData(CF_HDROP) failed".to_string(),
            ));
        }

        let effect_fmt = RegisterClipboardFormatW(drop_effect_name.as_ptr());
        if effect_fmt != 0 {
            let h_effect = alloc_global_bytes(&effect_buf)?;
            if SetClipboardData(effect_fmt, h_effect).is_null() {
                GlobalFree(h_effect);
                return Err(ClipboardError::Unavailable(
                    "SetClipboardData(Preferred DropEffect) failed".to_string(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_dropfiles, encode_dropfiles_wide, map_macos_change_count_to_seq, retry_op,
        ClipboardError,
    };
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn retry_succeeds_after_transient_busy_then_reports_busy_when_exhausted() {
        let mut count = 0usize;
        let ok = retry_op(8, Duration::ZERO, || {
            count += 1;
            if count < 4 {
                Err(ClipboardError::Busy("locked".to_string()))
            } else {
                Ok("ok".to_string())
            }
        });
        assert_eq!(ok.unwrap(), "ok");
        assert_eq!(count, 4);

        let mut fail_count = 0usize;
        let err = retry_op::<(), _>(8, Duration::ZERO, || {
            fail_count += 1;
            Err(ClipboardError::Busy("locked".to_string()))
        })
        .unwrap_err();
        assert_eq!(fail_count, 8);
        assert!(matches!(err, ClipboardError::Busy(_)));
    }

    #[test]
    fn dropfiles_wide_encode_decode_roundtrip_and_ansi_decode() {
        let paths = vec![
            PathBuf::from(r"C:\Temp\report.txt"),
            PathBuf::from(r"C:\Temp\Folder Data\catatan-üñî.pdf"),
        ];
        let wide = encode_dropfiles_wide(&paths);
        assert_eq!(decode_dropfiles(&wide), paths);

        let mut ansi = Vec::new();
        ansi.extend_from_slice(&20u32.to_le_bytes());
        ansi.extend_from_slice(&[0u8; 16]); // pt, fNC, fWide=0
        ansi.extend_from_slice(br"C:\Temp\a.txt");
        ansi.push(0);
        ansi.extend_from_slice(br"C:\Temp\b.bin");
        ansi.push(0);
        ansi.push(0);
        assert_eq!(
            decode_dropfiles(&ansi),
            vec![PathBuf::from(r"C:\Temp\a.txt"), PathBuf::from(r"C:\Temp\b.bin")]
        );
    }

    #[test]
    fn macos_change_count_maps_to_nonzero_wrapping_sequence() {
        assert_eq!(map_macos_change_count_to_seq(0), 1);
        assert_eq!(map_macos_change_count_to_seq(1), 2);
        assert_eq!(map_macos_change_count_to_seq(42), 43);
        let max_u32 = i64::from(u32::MAX);
        assert_eq!(map_macos_change_count_to_seq(max_u32 - 1), u32::MAX);
        assert_eq!(map_macos_change_count_to_seq(max_u32), 1);
        assert_eq!(map_macos_change_count_to_seq(max_u32 + 1), 2);
        assert_eq!(map_macos_change_count_to_seq(-1), u32::MAX);
        assert_eq!(map_macos_change_count_to_seq(-2), u32::MAX - 1);
        for val in [-100i64, -1, 0, 1, 100, max_u32 - 1, max_u32, max_u32 + 5] {
            assert_ne!(map_macos_change_count_to_seq(val), 0);
        }
    }
}

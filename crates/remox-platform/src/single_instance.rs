//! Penjaga single-instance per folder data menggunakan hash SHA-256 jalur kanonik.

use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;

/// Hitung awalan 16 karakter hex SHA-256 dari path kanonik `data_dir`.
pub fn data_dir_lock_id(data_dir: &Path) -> String {
    let canonical = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let mut normalized = canonical.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        normalized = normalized.to_ascii_lowercase();
    }
    let digest = Sha256::digest(normalized.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Penjaga agar hanya ada satu proses Remox per folder data (`Local\Remox-<hash>` di Windows).
#[derive(Debug)]
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(not(windows))]
    lock_path: std::path::PathBuf,
}

impl SingleInstanceGuard {
    /// Mencoba mengambil kunci single-instance untuk `data_dir`.
    /// Mengembalikan `Ok(Some(guard))` bila berhasil, atau `Ok(None)` bila instance lain sudah aktif.
    pub fn acquire(data_dir: &Path) -> io::Result<Option<Self>> {
        std::fs::create_dir_all(data_dir)?;
        let _ = crate::data_dir::harden_private_dir(data_dir);
        let hash = data_dir_lock_id(data_dir);

        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let name = format!("Local\\Remox-{hash}");
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: pointer null aman untuk default security descriptor; `wide` diakhiri NUL.
            let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: GetLastError segera dibaca tepat setelah CreateMutexW.
            let err = unsafe { GetLastError() };
            if err == ERROR_ALREADY_EXISTS {
                // SAFETY: handle valid milik proses ini sehingga harus ditutup saat ditolak.
                unsafe {
                    CloseHandle(handle);
                }
                return Ok(None);
            }
            Ok(Some(Self { handle }))
        }

        #[cfg(not(windows))]
        {
            let lock_path = data_dir.join(format!(".remox-{hash}.lock"));
            for attempt in 0..2u8 {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock_path)
                {
                    Ok(mut f) => {
                        use io::Write as _;
                        let _ = writeln!(f, "{}", std::process::id());
                        return Ok(Some(Self { lock_path }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        if attempt == 0 {
                            let stale = std::fs::read_to_string(&lock_path)
                                .ok()
                                .and_then(|txt| txt.trim().parse::<u32>().ok())
                                .is_none_or(|pid| !is_posix_pid_alive(pid));
                            if stale && std::fs::remove_file(&lock_path).is_ok() {
                                continue;
                            }
                        }
                        return Ok(None);
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(None)
        }
    }
}

#[cfg(not(windows))]
fn is_posix_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|st| st.success())
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if !self.handle.is_null() {
                // SAFETY: handle mutex dibuat oleh CreateMutexW milik guard ini.
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(self.handle);
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn single_instance_guard_blocks_second_acquire_until_dropped() {
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();

        let g1 = SingleInstanceGuard::acquire(dir1.path()).unwrap();
        assert!(g1.is_some(), "pengambilan kunci pertama harus berhasil");

        let g1_dup = SingleInstanceGuard::acquire(dir1.path()).unwrap();
        assert!(g1_dup.is_none(), "pengambilan kunci kedua pada folder sama harus ditolak");

        let g2 = SingleInstanceGuard::acquire(dir2.path()).unwrap();
        assert!(g2.is_some(), "folder data berbeda tidak boleh saling memblokir");

        drop(g1);
        let g1_reacquired = SingleInstanceGuard::acquire(dir1.path()).unwrap();
        assert!(g1_reacquired.is_some(), "kunci harus bisa diambil kembali setelah drop");
    }

    #[cfg(not(windows))]
    #[test]
    fn stale_lockfile_with_dead_pid_is_recovered_on_unix() {
        let dir = TempDir::new().unwrap();
        let hash = data_dir_lock_id(dir.path());
        let lock_path = dir.path().join(format!(".remox-{hash}.lock"));
        std::fs::write(&lock_path, "99999999\n").unwrap();

        let guard = SingleInstanceGuard::acquire(dir.path()).unwrap();
        assert!(guard.is_some(), "lockfile dengan PID mati wajib dipulihkan otomatis");
    }
}

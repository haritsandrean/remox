//! Deteksi lingkungan sesi Windows (termasuk `SM_REMOTESESSION`) dan fallback renderer.

/// Mode renderer grafis yang dipilih saat startup aplikasi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RendererMode {
    /// Skia software surface (`skia-software`): tajam dengan DirectWrite/CoreText, hemat RAM (~60-120 MB).
    SkiaBalanced,
    /// Akselerasi GPU Skia (`skia-opengl` di Windows/Linux, Metal di macOS).
    SkiaGpu,
    /// Renderer software minimal (~45-60 MB) atau mode paksa di dalam sesi RDP.
    Software,
}

impl RendererMode {
    pub fn as_badge(&self) -> &'static str {
        match self {
            Self::SkiaBalanced => "Balanced (Skia)",
            Self::SkiaGpu => {
                if cfg!(target_os = "macos") {
                    "GPU (Skia Metal)"
                } else {
                    "GPU (Skia OpenGL)"
                }
            }
            Self::Software => {
                if is_remote_session() {
                    "SOFTWARE-RDP"
                } else {
                    "Low RAM (Software)"
                }
            }
        }
    }

    pub fn as_pref_str(&self) -> &'static str {
        match self {
            Self::SkiaBalanced => "balanced",
            Self::SkiaGpu => "gpu",
            Self::Software => "software",
        }
    }
}

/// Normalisasi nilai konfigurasi atau variabel lingkungan `REMOX_RENDERER` menjadi `RendererMode`.
pub fn parse_renderer_pref(raw: &str) -> Option<RendererMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "balanced" | "skia-software" | "skia-cpu" | "skia-balanced" => {
            Some(RendererMode::SkiaBalanced)
        }
        "gpu" | "skia" | "skia-opengl" | "opengl" | "femtovg" | "metal" => {
            Some(RendererMode::SkiaGpu)
        }
        "software" | "sw" | "low-ram" | "lowram" => Some(RendererMode::Software),
        _ => None,
    }
}

/// Kembalikan `true` apabila proses berjalan di dalam sesi RDP (`SM_REMOTESESSION != 0`).
#[cfg(windows)]
pub fn is_remote_session() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};
    // SAFETY: GetSystemMetrics aman dipanggil kapan saja tanpa pointer eksternal.
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

/// Di luar Windows selalu mengembalikan `false`.
#[cfg(not(windows))]
pub fn is_remote_session() -> bool {
    false
}

/// Tekan dialog sistem DLL/error kritis pada Windows agar jumphost headless tidak hang.
#[cfg(windows)]
pub fn suppress_critical_error_dialogs() {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX,
    };
    // SAFETY: SetErrorMode hanya mengatur bitmask proses saat ini.
    unsafe {
        let prev = SetErrorMode(0);
        SetErrorMode(prev | SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    }
}

#[cfg(not(windows))]
pub fn suppress_critical_error_dialogs() {}

/// Lampirkan konsol proses induk hanya ketika stdout belum valid (misalnya aplikasi Windows GUI yang dipanggil dengan argumen CLI dari shell).
#[cfg(windows)]
pub fn attach_parent_console_if_needed() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_UNKNOWN};
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
    };
    // SAFETY: GetStdHandle, GetFileType, dan AttachConsole aman dipanggil sekali saat startup CLI.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE || GetFileType(handle) == FILE_TYPE_UNKNOWN {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

/// Di luar Windows selalu no-op.
#[cfg(not(windows))]
pub fn attach_parent_console_if_needed() {}

/// Pilih renderer berdasarkan override `REMOX_RENDERER`, preferensi tersimpan, dan sesi RDP.
pub fn resolve_renderer_mode(env_override: Option<&str>, saved_pref: Option<&str>) -> RendererMode {
    resolve_renderer_mode_with_remote(env_override, saved_pref, is_remote_session())
}

pub fn resolve_renderer_mode_with_remote(
    env_override: Option<&str>,
    saved_pref: Option<&str>,
    remote_session: bool,
) -> RendererMode {
    resolve_renderer_mode_with_platform(
        env_override,
        saved_pref,
        remote_session,
        cfg!(target_os = "macos"),
    )
}

/// Pilih renderer dengan parameter eksplisit untuk platform default (`default_gpu = true` untuk macOS Metal; `false` untuk Windows/Linux Skia Balanced).
pub fn resolve_renderer_mode_with_platform(
    env_override: Option<&str>,
    saved_pref: Option<&str>,
    remote_session: bool,
    default_gpu: bool,
) -> RendererMode {
    if let Some(mode) = env_override.and_then(parse_renderer_pref) {
        return mode;
    }
    if remote_session {
        return RendererMode::Software;
    }
    if let Some(mode) = saved_pref.and_then(parse_renderer_pref) {
        return mode;
    }
    if default_gpu {
        RendererMode::SkiaGpu
    } else {
        RendererMode::SkiaBalanced
    }
}

/// Pilih renderer secara eksplisit lewat `REMOX_RENDERER` atau default ke `Software` (hemat RAM ~58 MB vs ~294 MB FemtoVG).
pub fn select_renderer_mode(env_override: Option<&str>) -> RendererMode {
    resolve_renderer_mode(env_override, None)
}

pub fn select_renderer_mode_with_remote(
    env_override: Option<&str>,
    remote_session: bool,
) -> RendererMode {
    resolve_renderer_mode_with_remote(env_override, None, remote_session)
}

/// Informasi drive lokal beserta sisa ruang dan kapasitas total (dalam byte).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDriveInfo {
    pub root: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// Mengenumerasi drive lokal yang siap diakses beserta sisa ruang disknya.
pub fn enumerate_local_drives() -> Vec<LocalDriveInfo> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetLogicalDrives};
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for idx in 0..26u8 {
            if (mask & (1u32 << idx)) == 0 {
                continue;
            }
            let letter = (b'A' + idx) as char;
            let root = format!("{letter}:\\");
            let mut wide: Vec<u16> = root.encode_utf16().collect();
            wide.push(0);
            let mut free_avail: u64 = 0;
            let mut total_bytes: u64 = 0;
            let mut total_free: u64 = 0;
            let ok = unsafe {
                GetDiskFreeSpaceExW(
                    wide.as_ptr(),
                    &mut free_avail,
                    &mut total_bytes,
                    &mut total_free,
                )
            };
            if ok != 0 {
                out.push(LocalDriveInfo {
                    root,
                    free_bytes: free_avail,
                    total_bytes,
                });
            }
        }
        out
    }
    #[cfg(not(windows))]
    {
        vec![LocalDriveInfo {
            root: "/".into(),
            free_bytes: 0,
            total_bytes: 0,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::{
        enumerate_local_drives, parse_renderer_pref, resolve_renderer_mode_with_platform,
        resolve_renderer_mode_with_remote, select_renderer_mode_with_remote, RendererMode,
    };

    #[test]
    fn select_renderer_defaults_per_platform_and_forces_software_over_rdp() {
        assert_eq!(select_renderer_mode_with_remote(None, true), RendererMode::Software);
        let expected_local = if cfg!(target_os = "macos") {
            RendererMode::SkiaGpu
        } else {
            RendererMode::SkiaBalanced
        };
        assert_eq!(select_renderer_mode_with_remote(None, false), expected_local);

        assert_eq!(
            resolve_renderer_mode_with_platform(None, None, false, false),
            RendererMode::SkiaBalanced
        );
        assert_eq!(
            resolve_renderer_mode_with_platform(None, None, false, true),
            RendererMode::SkiaGpu
        );
        assert_eq!(
            resolve_renderer_mode_with_platform(None, Some("balanced"), false, true),
            RendererMode::SkiaBalanced
        );
        assert_eq!(
            resolve_renderer_mode_with_platform(None, Some("gpu"), false, false),
            RendererMode::SkiaGpu
        );
        assert_eq!(
            resolve_renderer_mode_with_platform(None, Some("software"), false, true),
            RendererMode::Software
        );
    }

    #[test]
    fn enumerate_local_drives_returns_at_least_one_ready_root() {
        let drives = enumerate_local_drives();
        assert!(!drives.is_empty());
        assert!(drives.iter().all(|d| !d.root.is_empty()));
    }

    #[test]
    fn select_renderer_respects_explicit_override_and_aliases() {
        assert_eq!(
            parse_renderer_pref("balanced"),
            Some(RendererMode::SkiaBalanced)
        );
        assert_eq!(
            parse_renderer_pref("skia-software"),
            Some(RendererMode::SkiaBalanced)
        );
        assert_eq!(parse_renderer_pref("skia-opengl"), Some(RendererMode::SkiaGpu));
        assert_eq!(parse_renderer_pref("low-ram"), Some(RendererMode::Software));
        assert_eq!(parse_renderer_pref("unknown"), None);

        assert_eq!(
            select_renderer_mode_with_remote(Some("software"), false),
            RendererMode::Software
        );
        assert_eq!(
            select_renderer_mode_with_remote(Some("balanced"), false),
            RendererMode::SkiaBalanced
        );
        assert_eq!(
            select_renderer_mode_with_remote(Some("gpu"), true),
            RendererMode::SkiaGpu
        );
        assert_eq!(
            select_renderer_mode_with_remote(Some("skia"), false),
            RendererMode::SkiaGpu
        );
        assert_eq!(
            select_renderer_mode_with_remote(Some("femtovg"), false),
            RendererMode::SkiaGpu
        );
    }

    #[test]
    fn resolve_renderer_honors_saved_prefs_locally_and_forces_software_over_rdp() {
        assert_eq!(
            resolve_renderer_mode_with_remote(None, Some("gpu"), false),
            RendererMode::SkiaGpu
        );
        assert_eq!(
            resolve_renderer_mode_with_remote(None, Some("balanced"), false),
            RendererMode::SkiaBalanced
        );
        assert_eq!(
            resolve_renderer_mode_with_remote(None, Some("gpu"), true),
            RendererMode::Software
        );
        assert_eq!(
            resolve_renderer_mode_with_remote(None, Some("balanced"), true),
            RendererMode::Software
        );
        assert_eq!(
            resolve_renderer_mode_with_remote(Some("software"), Some("gpu"), false),
            RendererMode::Software
        );
        assert_eq!(
            resolve_renderer_mode_with_remote(Some("balanced"), Some("software"), true),
            RendererMode::SkiaBalanced
        );
        assert_eq!(
            resolve_renderer_mode_with_remote(Some("gpu"), Some("software"), true),
            RendererMode::SkiaGpu
        );
    }
}

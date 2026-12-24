//! Resolusi direktori data terisolasi untuk Remox Preview agar `.netshell` lama tidak tersentuh.

use std::path::{Path, PathBuf};

/// Menentukan folder data terisolasi Remox Preview:
/// 1. `--data-dir <path>` dari CLI bila diberikan.
/// 2. Variabel lingkungan `REMOX_DATA_DIR` bila tidak kosong.
/// 3. Jalur standar OS (`%LOCALAPPDATA%\Remox-Preview` di Windows,
///    `~/Library/Application Support/com.remox.preview` di macOS,
///    `$XDG_DATA_HOME/remox-preview` atau `~/.local/share/remox-preview` di Linux).
pub fn resolve_preview_data_dir(cli_override: Option<&Path>) -> PathBuf {
    let env_dir = std::env::var_os("REMOX_DATA_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_preview_data_dir_inner(cli_override, env_dir.as_deref())
}

fn resolve_preview_data_dir_inner(
    cli_override: Option<&Path>,
    env_override: Option<&Path>,
) -> PathBuf {
    if let Some(p) = cli_override.filter(|p| !p.as_os_str().is_empty()) {
        return p.to_path_buf();
    }
    if let Some(p) = env_override.filter(|p| !p.as_os_str().is_empty()) {
        return p.to_path_buf();
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join("Remox-Preview");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("Remox-Preview");
        }
        PathBuf::from("Remox-Preview")
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("com.remox.preview");
        }
        PathBuf::from("com.remox.preview")
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("remox-preview");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("remox-preview");
        }
        PathBuf::from("remox-preview")
    }
}

/// Batasi izin direktori data sensitif ke pemilik saja (`0700` pada Unix; DACL terlindungi
/// untuk user saat ini + `SYSTEM` pada Windows).
pub fn harden_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(windows)]
    {
        apply_windows_owner_only_dacl(path, true)
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Batasi izin berkas sensitif ke pemilik saja (`0600` pada Unix; DACL terlindungi
/// untuk user saat ini + `SYSTEM` pada Windows).
pub fn harden_private_file(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(windows)]
    {
        apply_windows_owner_only_dacl(path, false)
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
fn apply_windows_owner_only_dacl(path: &Path, is_dir: bool) -> std::io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
        SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, GetTokenInformation, TokenUser, WinLocalSystemSid, ACL,
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
        PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: OpenProcessToken dipanggil dengan handle proses saat ini yang valid.
    let ok_tok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok_tok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut needed = 0u32;
    // SAFETY: Query ukuran buffer TokenUser.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(err);
    }
    let mut user_buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: user_buf cukup besar dan teralign 8 byte untuk TOKEN_USER.
    let ok_info = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            user_buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok_info == 0 {
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(err);
    }
    let user_sid = unsafe { (*(user_buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };

    let mut sys_sid_buf = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
    let mut sys_sid_len = SECURITY_MAX_SID_SIZE;
    // SAFETY: sys_sid_buf berukuran SECURITY_MAX_SID_SIZE.
    let ok_sys = unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sys_sid_buf.as_mut_ptr().cast(),
            &mut sys_sid_len,
        )
    };
    if ok_sys == 0 {
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(err);
    }

    let inherit = if is_dir {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };
    let entries = [
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inherit,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: user_sid.cast(),
            },
        },
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inherit,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sys_sid_buf.as_mut_ptr().cast(),
            },
        },
    ];

    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: entries berisi SID valid yang hidup selama pemanggilan.
    let acl_rc = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            std::ptr::null(),
            &mut new_dacl,
        )
    };
    if acl_rc != ERROR_SUCCESS {
        unsafe { CloseHandle(token) };
        return Err(std::io::Error::from_raw_os_error(acl_rc as i32));
    }

    let wide_path: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: wide_path berakhiran NUL dan new_dacl valid dari SetEntriesInAclW.
    let set_rc = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr().cast_mut(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null(),
        )
    };
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl.cast());
        }
        CloseHandle(token);
    }
    if set_rc != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(set_rc as i32));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_data_dir_prefers_cli_then_env_and_never_uses_netshell() {
        let cli = Path::new("D:\\RemoxTestCli");
        let env = Path::new("D:\\RemoxTestEnv");
        assert_eq!(resolve_preview_data_dir_inner(Some(cli), Some(env)), cli);
        assert_eq!(resolve_preview_data_dir_inner(None, Some(env)), env);

        let default_dir = resolve_preview_data_dir_inner(None, None);
        let text = default_dir.to_string_lossy().to_ascii_lowercase();
        assert!(!text.contains(".netshell"));
        assert!(text.contains("remox-preview") || text.contains("com.remox.preview"));
    }

    #[test]
    fn harden_private_dir_and_file_succeed_on_temp_paths() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret.dat");
        std::fs::write(&file, b"synthetic").unwrap();
        harden_private_dir(dir.path()).expect("harden_private_dir must succeed");
        harden_private_file(&file).expect("harden_private_file must succeed");
        assert_eq!(std::fs::read(&file).unwrap(), b"synthetic");
    }
}

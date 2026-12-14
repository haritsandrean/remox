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
}

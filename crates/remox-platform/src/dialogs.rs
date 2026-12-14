//! Dialog file & folder native OS untuk pemilih berkas/direktori impor dan ekspor.

use std::path::PathBuf;

/// Buka dialog pemilih berkas untuk dibaca (`filter_pattern` contoh: `"*.json"` atau `"*.ini;*.mxtsessions"`).
pub fn pick_open_file(title: &str, filter_label: &str, filter_pattern: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        open_or_save_file_win(title, "", filter_label, filter_pattern, false)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = filter_label;
        let prompt = escape_applescript_string(title);
        let exts = parse_filter_extensions(filter_pattern);
        let script = if exts.is_empty() {
            format!("POSIX path of (choose file with prompt \"{prompt}\")")
        } else {
            let quoted: Vec<String> = exts
                .iter()
                .map(|e| format!("\"{}\"", escape_applescript_string(e)))
                .collect();
            format!(
                "POSIX path of (choose file with prompt \"{prompt}\" of type {{{}}})",
                quoted.join(", ")
            )
        };
        run_osascript_path(&script)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = (title, filter_label, filter_pattern);
        None
    }
}

/// Buka dialog pemilih berkas tujuan simpan (`default_name` contoh: `"MobaXterm.ini"`).
pub fn pick_save_file(
    title: &str,
    default_name: &str,
    filter_label: &str,
    filter_pattern: &str,
) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        open_or_save_file_win(title, default_name, filter_label, filter_pattern, true)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (filter_label, filter_pattern);
        let prompt = escape_applescript_string(title);
        let name = escape_applescript_string(default_name);
        let script = if name.is_empty() {
            format!("POSIX path of (choose file name with prompt \"{prompt}\")")
        } else {
            format!("POSIX path of (choose file name with prompt \"{prompt}\" default name \"{name}\")")
        };
        run_osascript_path(&script)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = (title, default_name, filter_label, filter_pattern);
        None
    }
}

/// Buka dialog pemilih folder native OS.
pub fn pick_folder(title: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Com::{
            CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
        };
        use windows_sys::Win32::UI::Shell::{
            SHBrowseForFolderW, SHGetPathFromIDListW, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS,
            BROWSEINFOW,
        };

        let title_w = to_wide_null(title);
        let mut display_buf = [0u16; 260];
        let mut path_buf = [0u16; 1024];
        unsafe {
            let hr = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32);
            let bi = BROWSEINFOW {
                pszDisplayName: display_buf.as_mut_ptr(),
                lpszTitle: title_w.as_ptr(),
                ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
                ..Default::default()
            };
            let pidl = SHBrowseForFolderW(&bi);
            let picked = if !pidl.is_null() {
                let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) != 0;
                CoTaskMemFree(pidl.cast());
                if ok {
                    wide_buf_to_path(&path_buf)
                } else {
                    None
                }
            } else {
                None
            };
            if hr >= 0 {
                CoUninitialize();
            }
            picked
        }
    }
    #[cfg(target_os = "macos")]
    {
        let prompt = escape_applescript_string(title);
        let script = format!("POSIX path of (choose folder with prompt \"{prompt}\")");
        run_osascript_path(&script)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = title;
        None
    }
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn escape_applescript_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_filter_extensions(filter_pattern: &str) -> Vec<String> {
    let mut exts = Vec::new();
    for raw in filter_pattern.split([';', ',', ' ']) {
        let cleaned = raw.trim().trim_start_matches('*').trim_start_matches('.');
        if cleaned.is_empty() || cleaned == "*" {
            continue;
        }
        if cleaned.chars().all(|c| c.is_ascii_alphanumeric()) {
            let lower = cleaned.to_ascii_lowercase();
            if !exts.contains(&lower) {
                exts.push(lower);
            }
        }
    }
    exts
}

#[cfg(target_os = "macos")]
fn run_osascript_path(script: &str) -> Option<PathBuf> {
    let out = std::process::Command::new("osascript")
        .args(["-e", script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let path_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(path_str))
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn build_filter_wide(label: &str, pattern: &str) -> Vec<u16> {
    let mut out = Vec::new();
    out.extend(label.encode_utf16());
    out.push(0);
    out.extend(pattern.encode_utf16());
    out.push(0);
    out.extend("All Files (*.*)".encode_utf16());
    out.push(0);
    out.extend("*.*".encode_utf16());
    out.push(0);
    out.push(0);
    out
}

#[cfg(windows)]
fn wide_buf_to_path(buf: &[u16]) -> Option<PathBuf> {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if end == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..end])))
}

#[cfg(windows)]
fn open_or_save_file_win(
    title: &str,
    default_name: &str,
    filter_label: &str,
    filter_pattern: &str,
    save: bool,
) -> Option<PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
        OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let title_w = to_wide_null(title);
    let filter_w = build_filter_wide(filter_label, filter_pattern);
    let mut file_buf = vec![0u16; 1024];
    if !default_name.is_empty() {
        for (idx, ch) in default_name.encode_utf16().take(file_buf.len() - 1).enumerate() {
            file_buf[idx] = ch;
        }
    }

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: filter_w.as_ptr(),
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: title_w.as_ptr(),
        Flags: OFN_NOCHANGEDIR
            | if save {
                OFN_OVERWRITEPROMPT
            } else {
                OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST
            },
        ..Default::default()
    };

    // SAFETY: Buffer `title_w`, `filter_w`, dan `file_buf` hidup sepanjang panggilan dialog modal Win32.
    let ok = unsafe {
        if save {
            GetSaveFileNameW(&mut ofn) != 0
        } else {
            GetOpenFileNameW(&mut ofn) != 0
        }
    };
    if ok {
        wide_buf_to_path(&file_buf)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{escape_applescript_string, parse_filter_extensions};

    #[test]
    fn applescript_escape_neutralizes_quotes_backslashes_and_newlines() {
        assert_eq!(
            escape_applescript_string("Pick \"C:\\Temp\"\nfile"),
            "Pick \\\"C:\\\\Temp\\\" file"
        );
    }

    #[test]
    fn filter_pattern_parser_extracts_unique_extensions() {
        assert_eq!(
            parse_filter_extensions("*.ini;*.mxtsessions;*.INI"),
            vec!["ini".to_string(), "mxtsessions".to_string()]
        );
        assert!(parse_filter_extensions("*.*").is_empty());
    }
}

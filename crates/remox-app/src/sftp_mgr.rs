//! Manajemen direktori lokal, navigasi breadcrumb, format ukuran/waktu, dan sorting dual-pane SFTP.

use chrono::{DateTime, Local};
use remox_platform::enumerate_local_drives;
use remox_ssh::{normalize_remote_dir, sanitize_entry_name, SftpEntry};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const THIS_PC_ROOT: &str = "This PC";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Size,
    Modified,
    Owner,
}

impl SortColumn {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Size => "size",
            Self::Modified => "modified",
            Self::Owner => "owner",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "size" => Self::Size,
            "modified" => Self::Modified,
            "owner" => Self::Owner,
            _ => Self::Name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortOrder {
    pub column: SortColumn,
    pub asc: bool,
}

impl Default for SortOrder {
    fn default() -> Self {
        Self {
            column: SortColumn::Name,
            asc: true,
        }
    }
}

impl SortOrder {
    pub fn toggle(&mut self, col: SortColumn) {
        if self.column == col {
            self.asc = !self.asc;
        } else {
            self.column = col;
            self.asc = true;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrumbItem {
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_drive: bool,
    pub size: u64,
    pub modified: i64,
    pub kind: String,
}

pub fn default_local_home() -> String {
    for var in ["USERPROFILE", "HOME"] {
        if let Some(val) = std::env::var_os(var) {
            let p = PathBuf::from(&val);
            if p.exists() && p.is_dir() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    if let Some(first) = enumerate_local_drives().into_iter().next() {
        return first.root;
    }
    THIS_PC_ROOT.to_string()
}

pub fn is_windows_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
}

pub fn enumerate_local_dir(path: &str) -> Result<Vec<LocalSftpEntry>, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(THIS_PC_ROOT) {
        let mut out = Vec::new();
        for d in enumerate_local_drives() {
            let label = d.root.trim_end_matches(['\\', '/']).to_string();
            out.push(LocalSftpEntry {
                name: label,
                path: d.root,
                is_dir: true,
                is_drive: true,
                size: d.free_bytes,
                modified: 0,
                kind: "drive".into(),
            });
        }
        return Ok(out);
    }

    let read_dir = std::fs::read_dir(trimmed)
        .map_err(|e| format!("Failed to open local folder '{trimmed}': {e}"))?;
    let mut out = Vec::new();
    for item in read_dir {
        let Ok(entry) = item else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() {
            continue;
        }
        let full_path = entry.path().to_string_lossy().into_owned();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                out.push(LocalSftpEntry {
                    kind: classify_file_kind(&name, false).to_string(),
                    name,
                    path: full_path,
                    is_dir: false,
                    is_drive: false,
                    size: 0,
                    modified: 0,
                });
                continue;
            }
        };
        let is_dir = meta.is_dir();
        let size = if is_dir { 0 } else { meta.len() };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let kind = classify_file_kind(&name, is_dir).to_string();
        out.push(LocalSftpEntry {
            name,
            path: full_path,
            is_dir,
            is_drive: false,
            size,
            modified,
            kind,
        });
    }
    Ok(out)
}

pub fn local_parent_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(THIS_PC_ROOT) || trimmed == "/" {
        return THIS_PC_ROOT.to_string();
    }
    if is_windows_drive_root(trimmed) {
        return THIS_PC_ROOT.to_string();
    }
    let clean = trimmed.trim_end_matches(['\\', '/']);
    let bytes = clean.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return match clean.rfind(['\\', '/']) {
            Some(idx) if idx <= 2 => format!("{}\\", &clean[..2]),
            Some(idx) => clean[..idx].to_string(),
            None => THIS_PC_ROOT.to_string(),
        };
    }
    if clean.starts_with('/') {
        return match clean.rfind('/') {
            Some(0) | None => "/".to_string(),
            Some(idx) => clean[..idx].to_string(),
        };
    }
    let p = Path::new(clean);
    match p.parent() {
        Some(parent) => {
            let s = parent.to_string_lossy().into_owned();
            if s.is_empty() {
                THIS_PC_ROOT.to_string()
            } else {
                s
            }
        }
        None => THIS_PC_ROOT.to_string(),
    }
}

pub fn remote_parent_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let clean = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        return "/".to_string();
    }
    match clean.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => clean[..idx].to_string(),
    }
}

pub fn local_breadcrumbs(path: &str) -> Vec<CrumbItem> {
    let mut crumbs = vec![CrumbItem {
        label: THIS_PC_ROOT.to_string(),
        path: THIS_PC_ROOT.to_string(),
    }];
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(THIS_PC_ROOT) {
        return crumbs;
    }

    let bytes = trimmed.as_bytes();
    let is_win_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let sep = if is_win_drive { '\\' } else { '/' };
    let parts: Vec<&str> = trimmed.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        if trimmed.starts_with('/') {
            crumbs.push(CrumbItem {
                label: "/".to_string(),
                path: "/".to_string(),
            });
        }
        return crumbs;
    }

    let mut acc = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx == 0 && is_win_drive {
            acc = format!("{part}\\");
        } else if acc.is_empty() {
            acc = format!("/{part}");
        } else if acc.ends_with('\\') || acc.ends_with('/') {
            acc.push_str(part);
        } else {
            acc.push(sep);
            acc.push_str(part);
        }
        crumbs.push(CrumbItem {
            label: (*part).to_string(),
            path: acc.clone(),
        });
    }
    crumbs
}

pub fn remote_breadcrumbs(path: &str) -> Vec<CrumbItem> {
    let mut crumbs = vec![CrumbItem {
        label: "/".to_string(),
        path: "/".to_string(),
    }];
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return crumbs;
    }
    let mut acc = String::new();
    for part in trimmed.split('/').filter(|p| !p.is_empty()) {
        acc.push('/');
        acc.push_str(part);
        crumbs.push(CrumbItem {
            label: part.to_string(),
            path: acc.clone(),
        });
    }
    crumbs
}

/// Petakan path direktori aktif terminal (`/...`, `~`, `~/...`) ke path SFTP absolut.
pub fn resolve_terminal_cwd(
    raw_path: &str,
    user_hint: Option<&str>,
    remote_home: &str,
) -> Option<String> {
    let p = raw_path.trim();
    if p.is_empty() {
        return None;
    }
    if p.starts_with('/') {
        return Some(normalize_remote_dir(p));
    }
    if p == "~" || p.starts_with("~/") {
        let base = if user_hint == Some("root") {
            "/root"
        } else if remote_home.starts_with('/') {
            remote_home
        } else {
            return None;
        };
        let base_norm = normalize_remote_dir(base);
        if p == "~" {
            return Some(base_norm);
        }
        let sub = p[2..].trim_matches('/');
        if sub.is_empty() {
            return Some(base_norm);
        }
        let joined = if base_norm == "/" {
            format!("/{sub}")
        } else {
            format!("{base_norm}/{sub}")
        };
        return Some(normalize_remote_dir(&joined));
    }
    None
}

pub fn join_local_path(parent_dir: &str, name: &str) -> Result<PathBuf, String> {
    let trimmed = parent_dir.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(THIS_PC_ROOT) {
        return Err("Select a drive or folder first".into());
    }
    let clean = sanitize_entry_name(name).map_err(|e| e.to_string())?;
    Ok(Path::new(trimmed).join(clean))
}

pub fn local_mkdir(parent_dir: &str, name: &str) -> Result<String, String> {
    let target = join_local_path(parent_dir, name)?;
    std::fs::create_dir(&target).map_err(|e| format!("Failed to create folder: {e}"))?;
    Ok(target.to_string_lossy().into_owned())
}

pub fn local_rename(old_path: &str, new_name: &str) -> Result<String, String> {
    let trimmed = old_path.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(THIS_PC_ROOT) || is_windows_drive_root(trimmed) {
        return Err("Cannot rename a drive or root".into());
    }
    let clean = sanitize_entry_name(new_name).map_err(|e| e.to_string())?;
    let src = Path::new(trimmed);
    let parent = src.parent().ok_or_else(|| "Missing parent directory".to_string())?;
    let dst = parent.join(clean);
    std::fs::rename(src, &dst).map_err(|e| format!("Rename failed: {e}"))?;
    Ok(dst.to_string_lossy().into_owned())
}

pub fn local_delete_batch(items: &[(String, bool)]) -> Result<usize, String> {
    let mut deleted = 0usize;
    for (raw_path, is_dir) in items {
        let p = raw_path.trim();
        if p.is_empty() || p.eq_ignore_ascii_case(THIS_PC_ROOT) || is_windows_drive_root(p) || p == "/" {
            return Err("Refusing to delete drive or filesystem root".into());
        }
        let res = if *is_dir {
            std::fs::remove_dir_all(p)
        } else {
            std::fs::remove_file(p)
        };
        res.map_err(|e| format!("Delete failed for '{p}': {e}"))?;
        deleted += 1;
    }
    Ok(deleted)
}

pub fn classify_file_kind(name: &str, is_dir: bool) -> &'static str {
    if is_dir {
        return "dir";
    }
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "go" | "sh" | "bash" | "ps1" | "c" | "cpp"
        | "h" | "java" | "rb" | "php" | "html" | "css" | "sql" | "slint" => "code",
        "pdf" | "md" | "txt" | "doc" | "docx" | "rtf" | "csv" => "doc",
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar" | "zst" => "archive",
        "pem" | "key" | "pub" | "ppk" | "crt" | "cer" | "json" | "toml" | "yaml" | "yml"
        | "ini" | "conf" | "cfg" | "env" => "key",
        "log" | "out" | "err" => "log",
        "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "ico" | "bmp" => "image",
        "exe" | "dll" | "so" | "bin" | "msi" | "iso" | "img" => "binary",
        _ => "file",
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else if b < TB {
        format!("{:.1} GB", b / GB)
    } else {
        format!("{:.1} TB", b / TB)
    }
}

pub fn format_timestamp(epoch_secs: i64) -> String {
    if epoch_secs <= 0 {
        return "-".into();
    }
    let Some(utc) = DateTime::from_timestamp(epoch_secs, 0) else {
        return "-".into();
    };
    utc.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()
}

pub fn format_drive_free_summary() -> String {
    let drives = enumerate_local_drives();
    if drives.is_empty() {
        return String::new();
    }
    drives
        .into_iter()
        .take(3)
        .map(|d| {
            let letter = d.root.trim_end_matches(['\\', '/']);
            format!("{letter} {} free", format_bytes(d.free_bytes))
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

pub fn sort_and_filter_local_ex(
    entries: &[LocalSftpEntry],
    filter: &str,
    sort: &SortOrder,
    show_hidden: bool,
) -> Vec<LocalSftpEntry> {
    let needle = filter.trim().to_ascii_lowercase();
    let mut out: Vec<LocalSftpEntry> = entries
        .iter()
        .filter(|e| {
            (show_hidden || e.is_drive || !e.name.starts_with('.'))
                && (needle.is_empty() || e.name.to_ascii_lowercase().contains(&needle))
        })
        .cloned()
        .collect();
    out.sort_by(|a, b| {
        if a.is_dir != b.is_dir {
            return b.is_dir.cmp(&a.is_dir);
        }
        let ord = match sort.column {
            SortColumn::Size => a.size.cmp(&b.size),
            SortColumn::Modified => a.modified.cmp(&b.modified),
            SortColumn::Name | SortColumn::Owner => {
                a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())
            }
        };
        let ord = if ord == Ordering::Equal {
            a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())
        } else {
            ord
        };
        if sort.asc {
            ord
        } else {
            ord.reverse()
        }
    });
    out
}

pub fn sort_and_filter_remote_ex(
    entries: &[SftpEntry],
    filter: &str,
    sort: &SortOrder,
    show_hidden: bool,
) -> Vec<SftpEntry> {
    let needle = filter.trim().to_ascii_lowercase();
    let mut out: Vec<SftpEntry> = entries
        .iter()
        .filter(|e| {
            (show_hidden || !e.name.starts_with('.'))
                && (needle.is_empty() || e.name.to_ascii_lowercase().contains(&needle))
        })
        .cloned()
        .collect();
    out.sort_by(|a, b| {
        if a.is_dir != b.is_dir {
            return b.is_dir.cmp(&a.is_dir);
        }
        let ord = match sort.column {
            SortColumn::Size => a.size.cmp(&b.size),
            SortColumn::Modified => a.modified.cmp(&b.modified),
            SortColumn::Owner => a.owner.to_ascii_lowercase().cmp(&b.owner.to_ascii_lowercase()),
            SortColumn::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
        };
        let ord = if ord == Ordering::Equal {
            a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())
        } else {
            ord
        };
        if sort.asc {
            ord
        } else {
            ord.reverse()
        }
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breadcrumbs_and_parent_navigation_work() {
        let local = local_breadcrumbs(r"C:\Users\ops\Documents");
        assert_eq!(
            local.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
            vec![
                "This PC",
                r"C:\",
                r"C:\Users",
                r"C:\Users\ops",
                r"C:\Users\ops\Documents"
            ]
        );
        assert_eq!(local_parent_path(r"C:\Users\ops"), r"C:\Users");
        assert_eq!(local_parent_path(r"C:\Users"), r"C:\");
        assert_eq!(local_parent_path(r"C:\"), "This PC");
        assert_eq!(local_parent_path("This PC"), "This PC");

        let posix_local = local_breadcrumbs("/Users/ops/Documents");
        assert_eq!(
            posix_local.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
            vec!["This PC", "/Users", "/Users/ops", "/Users/ops/Documents"]
        );
        assert_eq!(local_parent_path("/Users/ops"), "/Users");
        assert_eq!(local_parent_path("/Users"), "/");
        assert_eq!(local_parent_path("/"), "This PC");

        let remote = remote_breadcrumbs("/home/ops/logs");
        assert_eq!(
            remote.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
            vec!["/", "/home", "/home/ops", "/home/ops/logs"]
        );
        assert_eq!(remote_parent_path("/home/ops/logs"), "/home/ops");
        assert_eq!(remote_parent_path("/home"), "/");
        assert_eq!(remote_parent_path("/"), "/");
    }

    #[test]
    fn local_crud_blocks_traversal_and_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_string_lossy().into_owned();
        assert!(local_mkdir(&root, "../evil").is_err());
        assert!(local_mkdir(THIS_PC_ROOT, "test").is_err());
        let created = local_mkdir(&root, "alpha").unwrap();
        assert!(Path::new(&created).is_dir());
        assert!(local_rename(&created, "bad/name").is_err());
        let renamed = local_rename(&created, "beta").unwrap();
        assert!(Path::new(&renamed).is_dir());
        assert!(local_delete_batch(&[(r"C:\".into(), true)]).is_err());
        assert_eq!(local_delete_batch(&[(renamed.clone(), true)]).unwrap(), 1);
        assert!(!Path::new(&renamed).exists());
    }

    #[test]
    fn sorting_keeps_folders_first_and_filters_case_insensitively() {
        let rows = vec![
            SftpEntry {
                name: "zeta.log".into(),
                path: "/zeta.log".into(),
                is_dir: false,
                size: 500,
                modified: 20,
                owner: "root".into(),
                permissions: 0,
            },
            SftpEntry {
                name: "alpha.rs".into(),
                path: "/alpha.rs".into(),
                is_dir: false,
                size: 100,
                modified: 50,
                owner: "ops".into(),
                permissions: 0,
            },
            SftpEntry {
                name: "logs".into(),
                path: "/logs".into(),
                is_dir: true,
                size: 0,
                modified: 10,
                owner: "ops".into(),
                permissions: 0,
            },
        ];
        let mut order = SortOrder {
            column: SortColumn::Size,
            asc: false,
        };
        let sorted = sort_and_filter_remote_ex(&rows, "", &order, true);
        assert_eq!(sorted[0].name, "logs");
        assert_eq!(sorted[1].name, "zeta.log");
        assert_eq!(sorted[2].name, "alpha.rs");

        order.column = SortColumn::Name;
        order.asc = true;
        let filtered = sort_and_filter_remote_ex(&rows, "LOG", &order, true);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].name, "logs");
        assert_eq!(filtered[1].name, "zeta.log");
    }

    #[test]
    fn file_kinds_and_byte_formatting() {
        assert_eq!(classify_file_kind("anything", true), "dir");
        assert_eq!(classify_file_kind("report-2026.pdf", false), "doc");
        assert_eq!(classify_file_kind("main.rs", false), "code");
        assert_eq!(classify_file_kind("backup.tar.gz", false), "archive");
        assert_eq!(classify_file_kind("id_ed25519.pub", false), "key");
        assert_eq!(classify_file_kind("mail.log", false), "log");
        assert_eq!(format_bytes(93), "93 B");
        assert_eq!(format_bytes(2150), "2.1 KB");
        assert_eq!(format_bytes(1_153_433), "1.1 MB");
    }

    #[test]
    fn resolve_terminal_cwd_handles_abs_home_and_root() {
        assert_eq!(
            resolve_terminal_cwd("/var/log/", None, "/home/ops"),
            Some("/var/log".to_string())
        );
        assert_eq!(
            resolve_terminal_cwd("/", None, "/home/ops"),
            Some("/".to_string())
        );
        assert_eq!(
            resolve_terminal_cwd("~", Some("ops"), "/home/ops"),
            Some("/home/ops".to_string())
        );
        assert_eq!(
            resolve_terminal_cwd("~/apps/api", Some("ops"), "/home/ops"),
            Some("/home/ops/apps/api".to_string())
        );
        assert_eq!(
            resolve_terminal_cwd("~/scripts", Some("root"), "/home/ops"),
            Some("/root/scripts".to_string())
        );
        assert_eq!(resolve_terminal_cwd("~/apps", None, "."), None);
        assert_eq!(resolve_terminal_cwd("relative/dir", None, "/home/ops"), None);
    }

    #[test]
    fn hidden_files_toggle_filters_dotfiles_in_local_and_remote() {
        let local_entries = vec![
            LocalSftpEntry {
                name: ".env".into(),
                path: r"C:\work\.env".into(),
                is_dir: false,
                is_drive: false,
                size: 12,
                modified: 0,
                kind: "key".into(),
            },
            LocalSftpEntry {
                name: "app.conf".into(),
                path: r"C:\work\app.conf".into(),
                is_dir: false,
                is_drive: false,
                size: 24,
                modified: 0,
                kind: "key".into(),
            },
        ];
        let remote_entries = vec![
            SftpEntry {
                name: ".ssh".into(),
                path: "/home/ops/.ssh".into(),
                is_dir: true,
                size: 0,
                modified: 0,
                owner: "ops".into(),
                permissions: 0,
            },
            SftpEntry {
                name: "logs".into(),
                path: "/home/ops/logs".into(),
                is_dir: true,
                size: 0,
                modified: 0,
                owner: "ops".into(),
                permissions: 0,
            },
        ];
        let sort = SortOrder::default();
        assert_eq!(sort_and_filter_local_ex(&local_entries, "", &sort, true).len(), 2);
        let hidden_local = sort_and_filter_local_ex(&local_entries, "", &sort, false);
        assert_eq!(hidden_local.len(), 1);
        assert_eq!(hidden_local[0].name, "app.conf");

        assert_eq!(sort_and_filter_remote_ex(&remote_entries, "", &sort, true).len(), 2);
        let hidden_remote = sort_and_filter_remote_ex(&remote_entries, "", &sort, false);
        assert_eq!(hidden_remote.len(), 1);
        assert_eq!(hidden_remote[0].name, "logs");
    }
}

//! Penyimpanan berkas `.netshell` secara atomik dan toleran terhadap kerusakan parsial.

use chrono::Local;
use remox_core::{sanitize_rdp_label, AppSettings, Session, WorkspaceSnapshot};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;
use thiserror::Error;
use uuid::Uuid;

/// Kesalahan pembacaan atau penulisan penyimpanan.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("file is unreadable: {0}")]
    Unreadable(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Hasil pembacaan `sessions.json`.
#[derive(Debug, Clone)]
pub struct LoadedSessions {
    pub sessions: Vec<Session>,
    pub folders: Vec<String>,
    pub skipped: usize,
    pub ids_assigned: bool,
    pub unreadable_backup: Option<String>,
    pub raw_rows: Vec<Value>,
}

/// Satu entri valid pada berkas `known_hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostRecord {
    pub entry: String,
    pub key_name: String,
    pub key_b64: String,
}

/// Hasil pembacaan `known_hosts`.
#[derive(Debug, Clone, Default)]
pub struct KnownHostsData {
    pub entries: Vec<KnownHostRecord>,
    pub invalid_lines: usize,
}

/// Hasil pembacaan `rdp_server_names.json`.
#[derive(Debug, Clone, Default)]
pub struct LoadedRdpNames {
    pub valid: BTreeMap<String, String>,
    pub rejected_keys: Vec<String>,
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

/// Tulis berkas teks secara atomik (`NamedTempFile` + `flush` + `sync_all` + `persist`).
pub fn atomic_write_text(path: &Path, text: &str) -> Result<(), std::io::Error> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    restrict_dir_permissions(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    restrict_file_permissions(tmp.path())?;
    tmp.write_all(text.as_bytes())?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    restrict_file_permissions(path)?;
    Ok(())
}

/// Simpan salinan berkas yang gagal dibaca sebagai `<nama>.unreadable-<waktu>` tanpa menumpuk salinan identik.
pub fn preserve_unreadable(path: &Path) -> Result<Option<String>, std::io::Error> {
    let Some(parent) = path.parent() else {
        return Ok(None);
    };
    let Some(base_name) = path.file_name().and_then(|s| s.to_str()) else {
        return Ok(None);
    };
    let content = fs::read(path)?;
    let prefix = format!("{base_name}.unreadable-");

    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(fname_str) = fname.to_str() else {
            continue;
        };
        if fname_str.starts_with(&prefix) {
            if let Ok(existing) = fs::read(entry.path()) {
                if existing == content {
                    return Ok(Some(fname_str.to_string()));
                }
            }
        }
    }

    let ts = Local::now().format("%Y%m%d-%H%M%S");
    let backup_name = format!("{prefix}{ts}");
    let target = parent.join(&backup_name);
    fs::copy(path, &target)?;
    let _ = restrict_file_permissions(&target);
    Ok(Some(backup_name))
}

/// Muat `sessions.json` (format array v0 atau objek v1). Tidak pernah memblokir bacaan bila ada baris rusak.
pub fn load_sessions(path: &Path, preserve_on_error: bool) -> Result<LoadedSessions, StorageError> {
    if !path.exists() {
        return Ok(LoadedSessions {
            sessions: Vec::new(),
            folders: Vec::new(),
            skipped: 0,
            ids_assigned: false,
            unreadable_backup: None,
            raw_rows: Vec::new(),
        });
    }

    let text = fs::read_to_string(path)?;
    let raw: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(err) => {
            if preserve_on_error {
                let _ = preserve_unreadable(path);
            }
            return Err(StorageError::Unreadable(err.to_string()));
        }
    };

    let (rows, folders_val): (&Vec<Value>, Option<&Vec<Value>>) = match &raw {
        Value::Array(arr) => (arr, None),
        Value::Object(map) => {
            let rows = map
                .get("sessions")
                .and_then(Value::as_array)
                .ok_or_else(|| StorageError::Unreadable("unexpected sessions structure".to_string()))?;
            let folders = map.get("folders").and_then(Value::as_array);
            if map.contains_key("folders") && folders.is_none() {
                return Err(StorageError::Unreadable("unexpected folders structure".to_string()));
            }
            (rows, folders)
        }
        _ => {
            return Err(StorageError::Unreadable(
                "sessions.json must be array or object".to_string(),
            ))
        }
    };

    let mut sessions = Vec::new();
    let mut skipped = 0usize;
    for row in rows {
        match Session::from_legacy_json(row) {
            Ok(s) => sessions.push(s),
            Err(_) => skipped += 1,
        }
    }

    let folders = folders_val
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let ids_assigned = ensure_unique_ids(&mut sessions);
    let unreadable_backup = if skipped > 0 && preserve_on_error {
        preserve_unreadable(path)?
    } else {
        None
    };

    Ok(LoadedSessions {
        sessions,
        folders,
        skipped,
        ids_assigned,
        unreadable_backup,
        raw_rows: rows.clone(),
    })
}

fn ensure_unique_ids(sessions: &mut [Session]) -> bool {
    let mut seen = HashSet::new();
    let mut changed = false;
    for s in sessions {
        if s.id.is_empty() || seen.contains(&s.id) {
            s.id = Uuid::new_v4().simple().to_string();
            changed = true;
        }
        seen.insert(s.id.clone());
    }
    changed
}

/// Simpan `sessions.json` secara atomik dengan mengosongkan plaintext `password` dan `root_password`.
pub fn save_sessions_atomic(
    path: &Path,
    sessions: &[Session],
    folders: &[String],
) -> Result<(), StorageError> {
    let sanitized: Vec<Session> = sessions
        .iter()
        .cloned()
        .map(|mut s| {
            s.password.clear();
            s.root_password.clear();
            s
        })
        .collect();
    let doc = serde_json::json!({
        "sessions": sanitized,
        "folders": folders,
    });
    let text = serde_json::to_string_pretty(&doc)
        .map_err(|e| StorageError::Unreadable(e.to_string()))?;
    atomic_write_text(path, &(text + "\n"))?;
    Ok(())
}

/// Mengurai berkas `known_hosts` baris-per-baris.
pub fn load_known_hosts(path: &Path) -> Result<KnownHostsData, StorageError> {
    if !path.exists() {
        return Ok(KnownHostsData::default());
    }
    let text = fs::read_to_string(path)?;
    Ok(parse_known_hosts(&text))
}

/// Mengurai isi teks `known_hosts`.
pub fn parse_known_hosts(text: &str) -> KnownHostsData {
    let mut out = KnownHostsData::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 3 && !parts[0].is_empty() && !parts[1].is_empty() && !parts[2].is_empty() {
            out.entries.push(KnownHostRecord {
                entry: parts[0].to_string(),
                key_name: parts[1].to_string(),
                key_b64: parts[2].to_string(),
            });
        } else {
            out.invalid_lines += 1;
        }
    }
    out
}

/// Tulis `known_hosts` secara atomik.
pub fn save_known_hosts_atomic(path: &Path, entries: &[KnownHostRecord]) -> Result<(), StorageError> {
    let mut lines = Vec::with_capacity(entries.len());
    for e in entries {
        lines.push(format!("{} {} {}", e.entry, e.key_name, e.key_b64));
    }
    let body = if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    };
    atomic_write_text(path, &body)?;
    Ok(())
}

/// Pin atau ganti seluruh kunci lama untuk `(entry, key_name)` pada `known_hosts` secara atomik.
/// Komentar, baris kosong, dan entri host lain tetap dipertahankan utuh.
pub fn pin_known_host_atomic(
    path: &Path,
    entry: &str,
    key_name: &str,
    key_b64: &str,
) -> Result<(), StorageError> {
    let existing = if path.exists() {
        fs::read_to_string(path)?
    } else {
        String::new()
    };

    let mut out_lines = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let is_same_pin = parts.next() == Some(entry) && parts.next() == Some(key_name);
        if !is_same_pin {
            out_lines.push(line.to_string());
        }
    }
    out_lines.push(format!("{entry} {key_name} {key_b64}"));
    let body = out_lines.join("\n") + "\n";
    atomic_write_text(path, &body)?;
    Ok(())
}

/// Muat `vnc_known_hosts.json` (`host_lower:port -> SHA256:...`).
pub fn load_vnc_known_hosts(path: &Path) -> Result<BTreeMap<String, String>, StorageError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let text = fs::read_to_string(path)?;
    let map: BTreeMap<String, Value> =
        serde_json::from_str(&text).map_err(|e| StorageError::Unreadable(e.to_string()))?;
    Ok(map
        .into_iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.to_ascii_lowercase(), s.to_string())))
        .collect())
}

/// Muat dan sanitasi `rdp_server_names.json` persis seperti `app_web._read_rdp_names`.
pub fn load_rdp_server_names(path: &Path) -> Result<LoadedRdpNames, StorageError> {
    if !path.exists() {
        return Ok(LoadedRdpNames::default());
    }
    let text = fs::read_to_string(path)?;
    let map: BTreeMap<String, Value> =
        serde_json::from_str(&text).map_err(|e| StorageError::Unreadable(e.to_string()))?;
    let mut out = LoadedRdpNames::default();
    for (host, val) in map {
        if let Some(raw_name) = val.as_str() {
            if let Some(clean) = sanitize_rdp_label(raw_name) {
                out.valid.insert(host.to_ascii_lowercase(), clean);
                continue;
            }
        }
        out.rejected_keys.push(host);
    }
    Ok(out)
}

/// Muat `rdp_known_certs.json` (`host_lower:port -> SHA256:...`).
pub fn load_rdp_known_certs(path: &Path) -> Result<BTreeMap<String, String>, StorageError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let text = fs::read_to_string(path)?;
    let map: BTreeMap<String, Value> =
        serde_json::from_str(&text).map_err(|e| StorageError::Unreadable(e.to_string()))?;
    Ok(map
        .into_iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.to_ascii_lowercase(), s.to_string())))
        .collect())
}

/// Simpan `rdp_known_certs.json` secara atomik (`host_lower:port -> SHA256:...`).
pub fn save_rdp_known_certs_atomic(
    path: &Path,
    certs: &BTreeMap<String, String>,
) -> Result<(), StorageError> {
    let text = serde_json::to_string_pretty(certs)
        .map_err(|e| StorageError::Unreadable(e.to_string()))?;
    atomic_write_text(path, &(text + "\n"))?;
    Ok(())
}

/// Simpan `rdp_server_names.json` secara atomik (`host_lower -> netbios_name`).
pub fn save_rdp_server_names_atomic(
    path: &Path,
    names: &BTreeMap<String, String>,
) -> Result<(), StorageError> {
    let text = serde_json::to_string_pretty(names)
        .map_err(|e| StorageError::Unreadable(e.to_string()))?;
    atomic_write_text(path, &(text + "\n"))?;
    Ok(())
}

/// Simpan `vnc_known_hosts.json` secara atomik (`host_lower:port -> SHA256:...`).
pub fn save_vnc_known_hosts_atomic(
    path: &Path,
    hosts: &BTreeMap<String, String>,
) -> Result<(), StorageError> {
    let text = serde_json::to_string_pretty(hosts)
        .map_err(|e| StorageError::Unreadable(e.to_string()))?;
    atomic_write_text(path, &(text + "\n"))?;
    Ok(())
}

/// Muat preferensi `webui.json`.
pub fn load_settings(path: &Path) -> Result<AppSettings, StorageError> {
    if !path.exists() {
        return Ok(AppSettings::default());
    }
    let text = fs::read_to_string(path)?;
    let settings: AppSettings =
        serde_json::from_str(&text).map_err(|e| StorageError::Unreadable(e.to_string()))?;
    Ok(settings)
}

/// Simpan preferensi UI (`settings.json` / `webui.json`) secara atomik.
pub fn save_settings_atomic(path: &Path, settings: &AppSettings) -> Result<(), StorageError> {
    let text = serde_json::to_string_pretty(settings)
        .map_err(|e| StorageError::Unreadable(e.to_string()))?;
    atomic_write_text(path, &(text + "\n"))?;
    Ok(())
}

/// Simpan snapshot workspace tab (`workspace.json`) secara atomik.
pub fn save_workspace_atomic(path: &Path, snapshot: &WorkspaceSnapshot) -> Result<(), StorageError> {
    let text = serde_json::to_string_pretty(snapshot)
        .map_err(|e| StorageError::Unreadable(e.to_string()))?;
    atomic_write_text(path, &(text + "\n"))?;
    Ok(())
}

/// Muat `workspace.json`, menyaring `session.id` yang hilang, dan menghitung ulang indeks secara aman.
/// Mengembalikan `(snapshot, jumlah_referensi_hilang)`.
pub fn load_workspace(
    path: &Path,
    valid_session_ids: &HashSet<String>,
) -> Result<(WorkspaceSnapshot, usize), StorageError> {
    if !path.exists() {
        return Ok((WorkspaceSnapshot::default(), 0));
    }
    let text = fs::read_to_string(path)?;
    let raw: WorkspaceSnapshot =
        serde_json::from_str(&text).map_err(|e| StorageError::Unreadable(e.to_string()))?;

    let mut kept_positions = Vec::new();
    let mut retained_ids = Vec::new();
    let mut orphaned = 0usize;

    for (idx, sid) in raw.sessions.iter().take(100).enumerate() {
        if valid_session_ids.contains(sid) {
            kept_positions.push(idx);
            retained_ids.push(sid.clone());
        } else {
            orphaned += 1;
        }
    }

    let remap_index = |old_idx: usize| -> usize {
        kept_positions
            .iter()
            .position(|&pos| pos == old_idx)
            .unwrap_or(0)
    };

    Ok((
        WorkspaceSnapshot {
            sessions: retained_ids,
            active: remap_index(raw.active),
            split_index: remap_index(raw.split_index),
            split: raw.split,
            sidebar_hidden: raw.sidebar_hidden,
            details_hidden: raw.details_hidden,
        },
        orphaned,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use remox_core::Snippet;
    use tempfile::TempDir;

    #[test]
    fn pin_known_host_replaces_existing_entry_and_preserves_others() {
        let dir = TempDir::new().unwrap();
        let kh = dir.path().join("known_hosts");
        atomic_write_text(
            &kh,
            "# header comment\n10.0.0.1 ssh-ed25519 OLDKEY\n[10.0.0.2]:2222 ssh-ed25519 KEEP\n10.0.0.1 ssh-ed25519 DUP\n",
        )
        .unwrap();

        pin_known_host_atomic(&kh, "10.0.0.1", "ssh-ed25519", "NEWKEY").unwrap();
        let raw = fs::read_to_string(&kh).unwrap();
        assert!(raw.contains("# header comment"));
        assert!(!raw.contains("OLDKEY"));
        assert!(!raw.contains("DUP"));

        let parsed = load_known_hosts(&kh).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert!(parsed
            .entries
            .iter()
            .any(|e| e.entry == "[10.0.0.2]:2222" && e.key_b64 == "KEEP"));
        assert!(parsed
            .entries
            .iter()
            .any(|e| e.entry == "10.0.0.1" && e.key_b64 == "NEWKEY"));
    }

    #[test]
    fn save_and_load_settings_and_workspace_roundtrip() {
        let dir = TempDir::new().unwrap();
        let settings_path = dir.path().join("settings.json");
        let ws_path = dir.path().join("workspace.json");

        let settings = AppSettings {
            ui_theme: Some("light".to_string()),
            font_size: Some(15),
            cursor_blink: Some(true),
            auto_log: Some(true),
            snippets: vec![Snippet {
                name: "Uptime".to_string(),
                cmd: "uptime".to_string(),
            }],
            ..Default::default()
        };
        save_settings_atomic(&settings_path, &settings).unwrap();
        let loaded_s = load_settings(&settings_path).unwrap();
        assert_eq!(loaded_s.ui_theme.as_deref(), Some("light"));
        assert_eq!(loaded_s.font_size, Some(15));
        assert_eq!(loaded_s.snippets.len(), 1);

        let valid_ids: HashSet<String> = ["s1".to_string(), "s2".to_string()].into_iter().collect();
        let ws = WorkspaceSnapshot {
            sessions: vec!["s1".to_string(), "s2".to_string()],
            active: 1,
            split_index: 0,
            split: false,
            sidebar_hidden: false,
            details_hidden: true,
        };
        save_workspace_atomic(&ws_path, &ws).unwrap();
        let (loaded_ws, orphaned) = load_workspace(&ws_path, &valid_ids).unwrap();
        assert_eq!(orphaned, 0);
        assert_eq!(loaded_ws, ws);
    }

    #[test]
    fn save_and_load_rdp_certs_and_server_names_roundtrip() {
        let dir = TempDir::new().unwrap();
        let certs_path = dir.path().join("rdp_known_certs.json");
        let names_path = dir.path().join("rdp_server_names.json");

        let mut certs = BTreeMap::new();
        certs.insert("192.0.2.20:3389".to_string(), "SHA256:abc123".to_string());
        save_rdp_known_certs_atomic(&certs_path, &certs).unwrap();
        let loaded_certs = load_rdp_known_certs(&certs_path).unwrap();
        assert_eq!(loaded_certs, certs);

        let mut names = BTreeMap::new();
        names.insert("192.0.2.20".to_string(), "WIN-HOST-01".to_string());
        save_rdp_server_names_atomic(&names_path, &names).unwrap();
        let loaded_names = load_rdp_server_names(&names_path).unwrap();
        assert_eq!(loaded_names.valid, names);

        let vnc_path = dir.path().join("vnc_known_hosts.json");
        let mut vnc_hosts = BTreeMap::new();
        vnc_hosts.insert("203.0.113.40:5901".to_string(), "SHA256:vncfp123".to_string());
        save_vnc_known_hosts_atomic(&vnc_path, &vnc_hosts).unwrap();
        let loaded_vnc = load_vnc_known_hosts(&vnc_path).unwrap();
        assert_eq!(loaded_vnc, vnc_hosts);
    }
}

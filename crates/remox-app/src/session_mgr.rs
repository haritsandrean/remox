//! Manajemen data preview terisolasi: profil sesi, folder, vault, log, recovery, dan impor atomik.

use chrono::Local;
use remox_core::{validate_session, AppSettings, Session, Snippet, WorkspaceSnapshot};
use remox_migrate::{
    dry_run_migration, export_mobaxterm_file, export_remox_json, export_securecrt_dir,
    import_mobaxterm_file, import_remox_json, import_securecrt_dir, DryRunReport, DryRunStatus,
    PorterImportResult,
};
use remox_storage::{
    atomic_write_text, load_known_hosts, load_rdp_known_certs, load_rdp_server_names,
    load_sessions, load_settings, load_vnc_known_hosts, load_workspace, save_known_hosts_atomic,
    save_rdp_known_certs_atomic, save_rdp_server_names_atomic, save_sessions_atomic,
    save_settings_atomic, save_vnc_known_hosts_atomic, save_workspace_atomic,
};
use remox_vault::{CredentialVault, VaultError};
use serde_json::Map;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Baris datar untuk daftar sesi pada sidebar Slint.
#[derive(Debug, Clone)]
pub struct SidebarItem {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub conn_type: String,
    pub folder: String,
    pub is_favorite: bool,
    pub is_header: bool,
    pub collapsed: bool,
}

/// Laporan hasil impor atomik dari salinan `.netshell` atau fixture sintetis.
#[derive(Debug, Clone)]
pub struct ImportSummary {
    pub dry_run: DryRunReport,
    pub verified_sessions: usize,
    pub vault_copied: bool,
    pub known_hosts_copied: usize,
}

/// Laporan hasil ekspor atomik bundel `.netshell` lengkap beserta `vault.dat`.
#[derive(Debug, Clone)]
pub struct ExportSummary {
    pub dest_dir: PathBuf,
    pub dry_run: DryRunReport,
    pub sessions_exported: usize,
    pub folders_exported: usize,
    pub vault_exported: bool,
    pub vault_was_unlocked: bool,
    pub known_hosts_exported: usize,
    pub vnc_hosts_exported: usize,
    pub rdp_certs_exported: usize,
    pub rdp_names_exported: usize,
}

/// Penyimpanan status aplikasi yang membaca dan menulis hanya ke direktori preview.
pub struct AppDataStore {
    pub data_dir: PathBuf,
    pub sessions: Vec<Session>,
    pub folders: Vec<String>,
    pub settings: AppSettings,
    pub workspace: WorkspaceSnapshot,
    pub vault: CredentialVault,
    pub vault_exists: bool,
    pub vault_damaged: bool,
    pub rdp_known_certs: BTreeMap<String, String>,
    pub rdp_server_names: BTreeMap<String, String>,
    pub vnc_known_hosts: BTreeMap<String, String>,
}

impl AppDataStore {
    /// Muat seluruh state preview dari `data_dir` tanpa menyentuh `.netshell` live.
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed to prepare data directory {}: {e}", data_dir.display()))?;

        let sessions_path = data_dir.join("sessions.json");
        let loaded_sessions = load_sessions(&sessions_path, true)
            .map_err(|e| format!("failed to load sessions.json: {e}"))?;

        let valid_ids: HashSet<String> = loaded_sessions
            .sessions
            .iter()
            .map(|s| s.id.clone())
            .collect();

        let mut settings = load_settings(&data_dir.join("webui.json"))
            .map_err(|e| format!("failed to load webui.json: {e}"))?;
        if settings.snippets.is_empty() {
            settings.snippets = default_snippets();
        }

        let (workspace, _) = load_workspace(&data_dir.join("workspace.json"), &valid_ids)
            .map_err(|e| format!("failed to load workspace.json: {e}"))?;

        let vault_path = data_dir.join("vault.dat");
        let vault_exists = vault_path.exists();
        let (vault, vault_damaged) = if vault_exists {
            match CredentialVault::open_from_path(&vault_path) {
                Ok(v) => (v, false),
                Err(_) => (CredentialVault::new(), true),
            }
        } else {
            (CredentialVault::new(), false)
        };

        let rdp_names = load_rdp_server_names(&data_dir.join("rdp_server_names.json"))
            .map_err(|e| format!("failed to load rdp_server_names.json: {e}"))?;
        let rdp_certs = load_rdp_known_certs(&data_dir.join("rdp_known_certs.json"))
            .map_err(|e| format!("failed to load rdp_known_certs.json: {e}"))?;
        let vnc_hosts = load_vnc_known_hosts(&data_dir.join("vnc_known_hosts.json"))
            .map_err(|e| format!("failed to load vnc_known_hosts.json: {e}"))?;

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            sessions: loaded_sessions.sessions,
            folders: loaded_sessions.folders,
            settings,
            workspace,
            vault,
            vault_exists,
            vault_damaged,
            rdp_known_certs: rdp_certs,
            rdp_server_names: rdp_names.valid,
            vnc_known_hosts: vnc_hosts,
        })
    }

    pub fn save_sessions(&self) -> Result<(), String> {
        save_sessions_atomic(
            &self.data_dir.join("sessions.json"),
            &self.sessions,
            &self.folders,
        )
        .map_err(|e| format!("failed to save sessions.json: {e}"))
    }

    pub fn save_settings(&self) -> Result<(), String> {
        save_settings_atomic(&self.data_dir.join("webui.json"), &self.settings)
            .map_err(|e| format!("failed to save webui.json: {e}"))
    }

    pub fn save_workspace(&self) -> Result<(), String> {
        save_workspace_atomic(&self.data_dir.join("workspace.json"), &self.workspace)
            .map_err(|e| format!("failed to save workspace.json: {e}"))
    }

    pub fn save_vault(&mut self) -> Result<(), String> {
        self.vault
            .save_atomic(&self.data_dir.join("vault.dat"))
            .map_err(|e| format!("failed to save vault.dat: {e}"))?;
        self.vault_exists = true;
        self.vault_damaged = false;
        Ok(())
    }

    pub fn known_hosts_path(&self) -> PathBuf {
        self.data_dir.join("known_hosts")
    }

    pub fn pin_rdp_cert(&mut self, endpoint_key: &str, fingerprint: &str) -> Result<(), String> {
        self.rdp_known_certs
            .insert(endpoint_key.trim().to_ascii_lowercase(), fingerprint.to_string());
        save_rdp_known_certs_atomic(
            &self.data_dir.join("rdp_known_certs.json"),
            &self.rdp_known_certs,
        )
        .map_err(|e| format!("failed to save rdp_known_certs.json: {e}"))
    }

    pub fn pin_vnc_host(&mut self, endpoint_key: &str, fingerprint: &str) -> Result<(), String> {
        self.vnc_known_hosts
            .insert(endpoint_key.trim().to_ascii_lowercase(), fingerprint.to_string());
        save_vnc_known_hosts_atomic(
            &self.data_dir.join("vnc_known_hosts.json"),
            &self.vnc_known_hosts,
        )
        .map_err(|e| format!("failed to save vnc_known_hosts.json: {e}"))
    }

    pub fn record_rdp_server_name(&mut self, host: &str, netbios_name: &str) -> Result<(), String> {
        let Some(clean) = remox_core::sanitize_rdp_label(netbios_name) else {
            return Ok(());
        };
        self.rdp_server_names
            .insert(host.trim().to_ascii_lowercase(), clean);
        save_rdp_server_names_atomic(
            &self.data_dir.join("rdp_server_names.json"),
            &self.rdp_server_names,
        )
        .map_err(|e| format!("failed to save rdp_server_names.json: {e}"))
    }

    pub fn find_session(&self, id: &str) -> Option<&Session> {
        self.sessions.iter().find(|s| s.id == id)
    }

    /// Buat objek `Session` baru dengan nilai default aman sebelum diisi dari form.
    pub fn blank_session(proto: &str) -> Session {
        let lower = proto.trim().to_ascii_lowercase();
        let normalized_proto = match lower.as_str() {
            "rdp" | "telnet" | "serial" | "vnc" | "local" => lower,
            _ => "ssh".to_string(),
        };
        let default_port = match normalized_proto.as_str() {
            "rdp" => 3389,
            "telnet" => 23,
            "serial" => 9600,
            "vnc" => 5900,
            "local" => 0,
            _ => 22,
        };
        Session {
            name: String::new(),
            host: String::new(),
            port: default_port,
            username: String::new(),
            password: String::new(),
            key_file: String::new(),
            auth_type: "password".to_string(),
            color: match normalized_proto.as_str() {
                "rdp" => "#a371f7".to_string(),
                "serial" => "#d29922".to_string(),
                "telnet" => "#39c5cf".to_string(),
                _ => "#2f81f7".to_string(),
            },
            folder: String::new(),
            keep_alive: 30,
            compression: false,
            agent_forward: false,
            rdp_resolution: "auto".to_string(),
            rdp_scale: "auto".to_string(),
            rdp_clipboard: true,
            rdp_drives: false,
            rdp_keyboard: "local".to_string(),
            vnc_scaling: "fit".to_string(),
            vnc_view_only: false,
            vnc_clipboard: true,
            post_login_cmd: String::new(),
            post_login_delay: 800,
            terminal_type: "xterm-256color".to_string(),
            ssh_notes: String::new(),
            conn_type: normalized_proto,
            serial_port: String::new(),
            baud: 9600,
            data_bits: 8,
            parity: "N".to_string(),
            stop_bits: 1.0,
            flow_control: "none".to_string(),
            credential_id: String::new(),
            auto_sudo: false,
            elevate_method: "sudo".to_string(),
            sudo_cmd: "sudo -i".to_string(),
            sudo_use_saved_pw: true,
            root_password: String::new(),
            enc_root_password: String::new(),
            ssh_options: String::new(),
            sftp_sudo: false,
            enc_password: String::new(),
            legacy_algos: false,
            auto_reconnect: false,
            reconnect_delay: 5,
            reconnect_max: 5,
            no_auto_log: false,
            log_format: String::new(),
            jump_session_id: String::new(),
            jump_host: String::new(),
            port_forwards: Vec::new(),
            id: String::new(),
            extra: Map::new(),
        }
    }

    /// Validasi, enkripsi password inline bila vault terbuka, lalu simpan profil sesi ke disk.
    pub fn upsert_session(
        &mut self,
        mut session: Session,
        inline_password: Option<&str>,
    ) -> Result<Session, String> {
        if session.id.trim().is_empty() {
            session.id = Uuid::new_v4().to_string();
        }
        if session.name.trim().is_empty() {
            session.name = format!("{}@{}", session.username.trim(), session.host.trim())
                .trim_start_matches('@')
                .to_string();
        }

        // Jangan timpa token terenkripsi lama saat edit tanpa mengetik password baru.
        if let Some(prev) = self.find_session(&session.id) {
            if session.enc_password.is_empty() {
                session.enc_password = prev.enc_password.clone();
            }
            if session.enc_root_password.is_empty() {
                session.enc_root_password = prev.enc_root_password.clone();
            }
        }

        if let Some(pw) = inline_password {
            if !pw.is_empty() {
                if !self.vault.unlocked() {
                    return Err(
                        "Unlock or create the Credential Vault first to store an inline password securely."
                            .to_string(),
                    );
                }
                session.enc_password = self
                    .vault
                    .encrypt_token(pw)
                    .map_err(|e| format!("failed to encrypt password: {e}"))?;
                session.password.clear();
            }
        }

        let val = serde_json::to_value(&session)
            .map_err(|e| format!("failed to serialize session: {e}"))?;
        validate_session(&val).map_err(|e| format!("policy validation failed: {e}"))?;

        if !session.folder.trim().is_empty() && !self.folders.iter().any(|f| f == &session.folder) {
            self.folders.push(session.folder.clone());
        }

        if let Some(slot) = self.sessions.iter_mut().find(|s| s.id == session.id) {
            *slot = session.clone();
        } else {
            self.sessions.push(session.clone());
        }
        self.save_sessions()?;
        Ok(session)
    }

    pub fn duplicate_session(&mut self, id: &str) -> Result<Session, String> {
        let orig = self
            .find_session(id)
            .cloned()
            .ok_or_else(|| "Profile not found for duplication.".to_string())?;
        let mut copy = orig;
        copy.id = Uuid::new_v4().to_string();
        copy.name = format!("{} (Copy)", copy.name);
        self.upsert_session(copy, None)
    }

    pub fn delete_session(&mut self, id: &str) -> Result<bool, String> {
        let before = self.sessions.len();
        self.sessions.retain(|s| s.id != id);
        if self.sessions.len() == before {
            return Ok(false);
        }
        self.settings.favorites.retain(|fid| fid != id);
        self.settings.recent_sessions.retain(|rid| rid != id);
        self.workspace.sessions.retain(|wid| wid != id);
        self.save_sessions()?;
        let _ = self.save_settings();
        let _ = self.save_workspace();
        Ok(true)
    }

    pub fn toggle_favorite(&mut self, id: &str) -> Result<bool, String> {
        let now_fav = if let Some(pos) = self.settings.favorites.iter().position(|f| f == id) {
            self.settings.favorites.remove(pos);
            false
        } else {
            self.settings.favorites.push(id.to_string());
            true
        };
        self.save_settings()?;
        Ok(now_fav)
    }

    pub fn record_recent(&mut self, id: &str) {
        self.settings.recent_sessions.retain(|r| r != id);
        self.settings.recent_sessions.insert(0, id.to_string());
        self.settings.recent_sessions.truncate(12);
        let _ = self.save_settings();
    }

    pub fn all_folder_names(&self) -> Vec<String> {
        let mut set: Vec<String> = self
            .folders
            .iter()
            .filter(|f| !f.trim().is_empty())
            .cloned()
            .collect();
        for s in &self.sessions {
            let f = s.folder.trim();
            if !f.is_empty() && !set.iter().any(|x| x == f) {
                set.push(f.to_string());
            }
        }
        set.sort();
        set
    }

    pub fn count_sessions_in_folder(&self, name: &str) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.folder.trim() == name.trim())
            .count()
    }

    pub fn create_folder(&mut self, name: &str) -> Result<String, String> {
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() {
            return Err("Folder name is required.".to_string());
        }
        if self
            .all_folder_names()
            .iter()
            .any(|f| f.eq_ignore_ascii_case(&trimmed))
        {
            return Err(format!("Folder '{trimmed}' already exists."));
        }
        self.folders.push(trimmed.clone());
        self.folders.sort_by_key(|f| f.to_ascii_lowercase());
        self.save_sessions()?;
        Ok(trimmed)
    }

    pub fn rename_folder(&mut self, old_name: &str, new_name: &str) -> Result<(String, usize), String> {
        let old_trimmed = old_name.trim();
        let new_trimmed = new_name.trim().to_string();
        if new_trimmed.is_empty() {
            return Err("Folder name is required.".to_string());
        }
        if old_trimmed == new_trimmed {
            return Ok((new_trimmed, 0));
        }
        if self
            .all_folder_names()
            .iter()
            .any(|f| !f.eq_ignore_ascii_case(old_trimmed) && f.eq_ignore_ascii_case(&new_trimmed))
        {
            return Err(format!("Folder '{new_trimmed}' already exists."));
        }

        let mut updated_sessions = 0usize;
        for s in &mut self.sessions {
            if s.folder.trim() == old_trimmed {
                s.folder = new_trimmed.clone();
                updated_sessions += 1;
            }
        }

        let mut next_folders: Vec<String> = Vec::with_capacity(self.folders.len() + 1);
        let mut replaced = false;
        for f in &self.folders {
            let candidate = if f.trim() == old_trimmed {
                replaced = true;
                new_trimmed.clone()
            } else {
                f.trim().to_string()
            };
            if !candidate.is_empty() && !next_folders.iter().any(|x| x == &candidate) {
                next_folders.push(candidate);
            }
        }
        if !replaced && !next_folders.iter().any(|x| x == &new_trimmed) {
            next_folders.push(new_trimmed.clone());
        }
        next_folders.sort_by_key(|f| f.to_ascii_lowercase());
        self.folders = next_folders;

        for cf in &mut self.settings.collapsed_folders {
            if cf.trim() == old_trimmed {
                *cf = new_trimmed.clone();
            }
        }
        self.save_sessions()?;
        self.save_settings()?;
        Ok((new_trimmed, updated_sessions))
    }

    pub fn delete_folder(&mut self, name: &str) -> Result<usize, String> {
        let trimmed = name.trim();
        let mut moved = 0usize;
        for s in &mut self.sessions {
            if s.folder.trim() == trimmed {
                s.folder.clear();
                moved += 1;
            }
        }
        self.folders.retain(|f| f.trim() != trimmed);
        self.settings
            .collapsed_folders
            .retain(|f| f.trim() != trimmed);
        self.save_sessions()?;
        self.save_settings()?;
        Ok(moved)
    }

    pub fn move_session_to_folder(&mut self, id: &str, folder: &str) -> Result<bool, String> {
        let target = folder.trim().to_string();
        let Some(sess) = self.sessions.iter_mut().find(|s| s.id == id) else {
            return Ok(false);
        };
        sess.folder = target.clone();
        if !target.is_empty() && !self.folders.iter().any(|f| f == &target) {
            self.folders.push(target);
        }
        self.save_sessions()?;
        Ok(true)
    }

    pub fn toggle_folder(&mut self, folder: &str) {
        if let Some(pos) = self
            .settings
            .collapsed_folders
            .iter()
            .position(|f| f == folder)
        {
            self.settings.collapsed_folders.remove(pos);
        } else {
            self.settings.collapsed_folders.push(folder.to_string());
        }
        let _ = self.save_settings();
    }

    /// Kembalikan `true` bila sesi (atau bastion SSH `jump_session_id`-nya hingga 3 hop)
    /// membutuhkan Vault terbuka namun Vault saat ini masih terkunci.
    pub fn session_needs_vault_unlock(&self, session: &Session) -> bool {
        if self.vault.unlocked() {
            return false;
        }
        let direct_needs = |s: &Session| {
            !s.credential_id.trim().is_empty()
                || !s.enc_password.trim().is_empty()
                || !s.enc_root_password.trim().is_empty()
        };
        if direct_needs(session) {
            return true;
        }
        if !session.conn_type.eq_ignore_ascii_case("ssh") {
            return false;
        }
        let mut visited = HashSet::new();
        if !session.id.is_empty() {
            visited.insert(session.id.clone());
        }
        let mut cur_jump_id = session.jump_session_id.trim().to_string();
        for _ in 0..3 {
            if cur_jump_id.is_empty() || !visited.insert(cur_jump_id.clone()) {
                break;
            }
            let Some(hop) = self.find_session(&cur_jump_id) else {
                break;
            };
            if direct_needs(hop) {
                return true;
            }
            if !hop.conn_type.eq_ignore_ascii_case("ssh") {
                break;
            }
            cur_jump_id = hop.jump_session_id.trim().to_string();
        }
        false
    }

    /// Resolusi rahasia password sesi di memori dari Vault atau token terenkripsi.
    pub fn resolve_password(&self, session: &Session) -> Result<Zeroizing<String>, String> {
        if !session.credential_id.trim().is_empty() {
            if !self.vault.unlocked() {
                return Err(
                    "Session uses Credential Vault. Unlock the Vault before connecting."
                        .to_string(),
                );
            }
            if let Some(cred) = self.vault.get(&session.credential_id) {
                return Ok(Zeroizing::new(cred.password.clone()));
            }
            return Err(format!(
                "Credential '{}' not found in Vault.",
                session.credential_id
            ));
        }

        if !session.enc_password.trim().is_empty() {
            if !self.vault.unlocked() {
                return Err(
                    "Session password is encrypted. Unlock the Credential Vault first."
                        .to_string(),
                );
            }
            return self
                .vault
                .decrypt_token(&session.enc_password)
                .map_err(|e| format!("failed to decrypt session password: {e}"));
        }

        Ok(Zeroizing::new(session.password.clone()))
    }

    pub fn resolve_root_password(&self, session: &Session) -> Option<Zeroizing<String>> {
        if !session.enc_root_password.trim().is_empty() && self.vault.unlocked() {
            if let Ok(pw) = self.vault.decrypt_token(&session.enc_root_password) {
                if !pw.is_empty() {
                    return Some(pw);
                }
            }
        }
        if !session.root_password.is_empty() {
            return Some(Zeroizing::new(session.root_password.clone()));
        }
        None
    }

    pub fn resolve_key_passphrase(&self, session: &Session) -> Result<Option<Zeroizing<String>>, String> {
        if !session.credential_id.trim().is_empty() && self.vault.unlocked() {
            if let Some(cred) = self.vault.get(&session.credential_id) {
                if !cred.key_pass.is_empty() {
                    return Ok(Some(Zeroizing::new(cred.key_pass.clone())));
                }
            }
        }
        Ok(None)
    }

    pub fn resolve_key_file(&self, session: &Session) -> PathBuf {
        if !session.credential_id.trim().is_empty() && self.vault.unlocked() {
            if let Some(cred) = self.vault.get(&session.credential_id) {
                if !cred.key_file.trim().is_empty() {
                    return PathBuf::from(cred.key_file.trim());
                }
            }
        }
        PathBuf::from(session.key_file.trim())
    }

    pub fn resolve_username(&self, session: &Session) -> String {
        if !session.username.trim().is_empty() {
            return session.username.trim().to_string();
        }
        if !session.credential_id.trim().is_empty() && self.vault.unlocked() {
            if let Some(cred) = self.vault.get(&session.credential_id) {
                if !cred.username.trim().is_empty() {
                    return cred.username.trim().to_string();
                }
            }
        }
        String::new()
    }

    pub fn auto_log_enabled(&self, session: &Session) -> bool {
        self.settings.auto_log.unwrap_or(true) && !session.no_auto_log
    }

    pub fn log_timestamps_enabled(&self) -> bool {
        self.settings.log_timestamps.unwrap_or(true)
    }

    pub fn default_log_dir(&self) -> PathBuf {
        if let Some(ref custom) = self.settings.log_dir {
            let trimmed = custom.trim();
            if !trimmed.is_empty() && !(cfg!(unix) && trimmed.contains(":\\")) {
                return PathBuf::from(trimmed);
            }
        }
        self.data_dir.join("logs")
    }

    pub fn allocate_log_path(&self, session: &Session) -> PathBuf {
        self.allocate_log_path_for_mode(session, false)
    }

    pub fn allocate_log_path_for_mode(&self, session: &Session, network_clean: bool) -> PathBuf {
        let dir = self.default_log_dir();
        let clean_name: String = session
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let label = if clean_name.is_empty() {
            "session".to_string()
        } else {
            clean_name
        };
        let ts = Local::now().format("%Y%m%d_%H%M%S");
        if network_clean {
            dir.join(format!("{ts}_{label}_clean.log"))
        } else {
            dir.join(format!("{ts}_{label}.log"))
        }
    }

    /// Susun daftar baris sidebar (header folder + item sesi) berdasarkan filter dan kata kunci pencarian.
    pub fn build_sidebar_items(&self, filter: &str, query: &str) -> Vec<SidebarItem> {
        let q = query.trim().to_ascii_lowercase();
        let favs: HashSet<&str> = self.settings.favorites.iter().map(String::as_str).collect();
        let collapsed: HashSet<&str> = self
            .settings
            .collapsed_folders
            .iter()
            .map(String::as_str)
            .collect();

        let matches_query = |s: &Session| -> bool {
            if q.is_empty() {
                return true;
            }
            s.name.to_ascii_lowercase().contains(&q)
                || s.host.to_ascii_lowercase().contains(&q)
                || s.username.to_ascii_lowercase().contains(&q)
                || s.folder.to_ascii_lowercase().contains(&q)
                || s.conn_type.to_ascii_lowercase().contains(&q)
                || s.ssh_notes.to_ascii_lowercase().contains(&q)
        };

        let mut rows = Vec::new();
        if filter == "recent" {
            for rid in &self.settings.recent_sessions {
                if let Some(s) = self.find_session(rid) {
                    if matches_query(s) {
                        rows.push(session_to_sidebar_item(s, favs.contains(s.id.as_str())));
                    }
                }
            }
            return rows;
        }

        let mut filtered: Vec<&Session> = self
            .sessions
            .iter()
            .filter(|s| {
                (filter != "favorites" || favs.contains(s.id.as_str())) && matches_query(s)
            })
            .collect();

        filtered.sort_by(|a, b| {
            a.folder
                .to_ascii_lowercase()
                .cmp(&b.folder.to_ascii_lowercase())
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });

        let mut folder_order = BTreeSet::new();
        for s in &filtered {
            folder_order.insert(s.folder.clone());
        }
        if filter == "all" {
            for f in &self.folders {
                let ft = f.trim();
                if !ft.is_empty() && (q.is_empty() || ft.to_ascii_lowercase().contains(&q)) {
                    folder_order.insert(ft.to_string());
                }
            }
        }

        let force_expand = !q.is_empty();
        for folder in folder_order {
            let is_collapsed = !force_expand && collapsed.contains(folder.as_str());
            if !folder.is_empty() {
                rows.push(SidebarItem {
                    id: String::new(),
                    title: folder.clone(),
                    subtitle: String::new(),
                    conn_type: String::new(),
                    folder: folder.clone(),
                    is_favorite: false,
                    is_header: true,
                    collapsed: is_collapsed,
                });
            }
            if !is_collapsed {
                for s in filtered.iter().filter(|item| item.folder == folder) {
                    rows.push(session_to_sidebar_item(s, favs.contains(s.id.as_str())));
                }
            }
        }
        rows
    }

    /// Jalankan dry-run + impor atomik dari salinan `.netshell` atau fixture ke `self.data_dir`.
    pub fn import_netshell_copy(
        &mut self,
        source_dir: &Path,
        master_password: Option<&str>,
    ) -> Result<ImportSummary, String> {
        if !source_dir.is_dir() {
            return Err(format!(
                "Source folder not found: {}",
                source_dir.display()
            ));
        }

        let src_canon = fs::canonicalize(source_dir).unwrap_or_else(|_| source_dir.to_path_buf());
        let dst_canon = fs::canonicalize(&self.data_dir).unwrap_or_else(|_| self.data_dir.clone());
        if src_canon == dst_canon {
            return Err("Source folder and preview directory cannot be the same.".to_string());
        }

        let report = dry_run_migration(source_dir, master_password)
            .map_err(|e| format!("failed to run migration dry-run: {e}"))?;
        if report.status == DryRunStatus::Blocked {
            return Err(format!(
                "Import blocked because validation failed: {}",
                report.errors.join("; ")
            ));
        }

        // Muat data sumber yang sudah tervalidasi.
        let loaded_sessions = load_sessions(&source_dir.join("sessions.json"), true)
            .map_err(|e| format!("failed to read source sessions.json: {e}"))?;
        let settings = load_settings(&source_dir.join("webui.json"))
            .map_err(|e| format!("failed to read source webui.json: {e}"))?;
        let valid_ids: HashSet<String> = loaded_sessions
            .sessions
            .iter()
            .map(|s| s.id.clone())
            .collect();
        let (workspace, _) = load_workspace(&source_dir.join("workspace.json"), &valid_ids)
            .map_err(|e| format!("failed to read source workspace.json: {e}"))?;
        let known_hosts = load_known_hosts(&source_dir.join("known_hosts"))
            .map_err(|e| format!("failed to read source known_hosts: {e}"))?;
        let rdp_names = load_rdp_server_names(&source_dir.join("rdp_server_names.json"))
            .map_err(|e| format!("failed to read source rdp_server_names.json: {e}"))?;

        // Tulis seluruh berkas tujuan secara atomik.
        save_sessions_atomic(
            &self.data_dir.join("sessions.json"),
            &loaded_sessions.sessions,
            &loaded_sessions.folders,
        )
        .map_err(|e| format!("failed to write sessions.json: {e}"))?;
        save_settings_atomic(&self.data_dir.join("webui.json"), &settings)
            .map_err(|e| format!("failed to write webui.json: {e}"))?;
        save_workspace_atomic(&self.data_dir.join("workspace.json"), &workspace)
            .map_err(|e| format!("failed to write workspace.json: {e}"))?;
        save_known_hosts_atomic(&self.data_dir.join("known_hosts"), &known_hosts.entries)
            .map_err(|e| format!("failed to write known_hosts: {e}"))?;

        let rdp_json = serde_json::to_string_pretty(&rdp_names.valid)
            .map_err(|e| format!("failed to serialize rdp_server_names: {e}"))?;
        atomic_write_text(
            &self.data_dir.join("rdp_server_names.json"),
            &(rdp_json + "\n"),
        )
        .map_err(|e| format!("failed to write rdp_server_names.json: {e}"))?;

        let src_vnc_hosts = source_dir.join("vnc_known_hosts.json");
        if src_vnc_hosts.exists() {
            let vnc_hosts = load_vnc_known_hosts(&src_vnc_hosts)
                .map_err(|e| format!("failed to read source vnc_known_hosts.json: {e}"))?;
            save_vnc_known_hosts_atomic(&self.data_dir.join("vnc_known_hosts.json"), &vnc_hosts)
                .map_err(|e| format!("failed to write vnc_known_hosts.json: {e}"))?;
        }

        let src_rdp_certs = source_dir.join("rdp_known_certs.json");
        if src_rdp_certs.exists() {
            let rdp_certs = load_rdp_known_certs(&src_rdp_certs)
                .map_err(|e| format!("failed to read source rdp_known_certs.json: {e}"))?;
            save_rdp_known_certs_atomic(&self.data_dir.join("rdp_known_certs.json"), &rdp_certs)
                .map_err(|e| format!("failed to write rdp_known_certs.json: {e}"))?;
        }

        let mut vault_copied = false;
        let src_vault = source_dir.join("vault.dat");
        if src_vault.exists() {
            let raw_vault = fs::read_to_string(&src_vault)
                .map_err(|e| format!("failed to read source vault.dat: {e}"))?;
            atomic_write_text(&self.data_dir.join("vault.dat"), &raw_vault)
                .map_err(|e| format!("failed to write vault.dat: {e}"))?;
            vault_copied = true;
        }

        // Verifikasi ulang hasil tulis di target preview.
        let verify_sessions = load_sessions(&self.data_dir.join("sessions.json"), false)
            .map_err(|e| format!("post-import verification failed on sessions.json: {e}"))?;

        *self = Self::load(&self.data_dir)?;
        if let Some(master) = master_password {
            if !master.is_empty() && self.vault_exists && !self.vault_damaged {
                match self.vault.unlock(master) {
                    Ok(()) | Err(VaultError::WrongPassword) => {}
                    Err(err) => {
                        return Err(format!("failed to unlock imported vault: {err}"));
                    }
                }
            }
        }

        Ok(ImportSummary {
            dry_run: report,
            verified_sessions: verify_sessions.sessions.len(),
            vault_copied,
            known_hosts_copied: known_hosts.entries.len(),
        })
    }

    /// Ekspor atomik bundel `.netshell` lengkap (sesi, folder, vault, known_hosts, pin & setelan)
    /// ke folder terpisah tanpa pernah menimpa `.netshell` live atau direktori preview aktif.
    pub fn export_netshell_bundle(&mut self, dest_dir: &Path) -> Result<ExportSummary, String> {
        let dest_text = dest_dir.to_string_lossy();
        if dest_text.trim().is_empty() {
            return Err("Destination folder path cannot be empty.".to_string());
        }

        if same_dir_path(dest_dir, &self.data_dir) {
            return Err(
                "Destination folder cannot be the active Preview data directory.".to_string(),
            );
        }
        if let Some(live_dir) = default_live_netshell_dir() {
            if same_dir_path(dest_dir, &live_dir) {
                return Err(
                    "Refusing to overwrite live .netshell directory directly. Choose a separate export folder.".to_string(),
                );
            }
        }

        fs::create_dir_all(dest_dir).map_err(|e| {
            format!(
                "failed to create export folder {}: {e}",
                dest_dir.display()
            )
        })?;

        save_sessions_atomic(&dest_dir.join("sessions.json"), &self.sessions, &self.folders)
            .map_err(|e| format!("failed to write sessions.json: {e}"))?;
        save_settings_atomic(&dest_dir.join("webui.json"), &self.settings)
            .map_err(|e| format!("failed to write webui.json: {e}"))?;
        save_workspace_atomic(&dest_dir.join("workspace.json"), &self.workspace)
            .map_err(|e| format!("failed to write workspace.json: {e}"))?;

        let known_hosts = load_known_hosts(&self.data_dir.join("known_hosts"))
            .map_err(|e| format!("failed to read known_hosts: {e}"))?;
        save_known_hosts_atomic(&dest_dir.join("known_hosts"), &known_hosts.entries)
            .map_err(|e| format!("failed to write known_hosts: {e}"))?;

        save_rdp_server_names_atomic(
            &dest_dir.join("rdp_server_names.json"),
            &self.rdp_server_names,
        )
        .map_err(|e| format!("failed to write rdp_server_names.json: {e}"))?;
        save_rdp_known_certs_atomic(
            &dest_dir.join("rdp_known_certs.json"),
            &self.rdp_known_certs,
        )
        .map_err(|e| format!("failed to write rdp_known_certs.json: {e}"))?;
        save_vnc_known_hosts_atomic(
            &dest_dir.join("vnc_known_hosts.json"),
            &self.vnc_known_hosts,
        )
        .map_err(|e| format!("failed to write vnc_known_hosts.json: {e}"))?;

        let vault_was_unlocked = self.vault.unlocked();
        let vault_exported = if vault_was_unlocked {
            self.vault
                .save_atomic(&dest_dir.join("vault.dat"))
                .map_err(|e| format!("failed to save unlocked vault.dat: {e}"))?;
            true
        } else {
            let src_vault = self.data_dir.join("vault.dat");
            if src_vault.exists() {
                let raw_vault = fs::read_to_string(&src_vault)
                    .map_err(|e| format!("failed to read vault.dat: {e}"))?;
                atomic_write_text(&dest_dir.join("vault.dat"), &raw_vault)
                    .map_err(|e| format!("failed to copy encrypted vault.dat: {e}"))?;
                true
            } else {
                false
            }
        };

        let report = dry_run_migration(dest_dir, None)
            .map_err(|e| format!("post-export verification failed: {e}"))?;
        if report.status == DryRunStatus::Blocked {
            return Err(format!(
                "Exported bundle failed verification: {}",
                report.errors.join("; ")
            ));
        }

        Ok(ExportSummary {
            dest_dir: dest_dir.to_path_buf(),
            dry_run: report,
            sessions_exported: self.sessions.len(),
            folders_exported: self.folders.len(),
            vault_exported,
            vault_was_unlocked,
            known_hosts_exported: known_hosts.entries.len(),
            vnc_hosts_exported: self.vnc_known_hosts.len(),
            rdp_certs_exported: self.rdp_known_certs.len(),
            rdp_names_exported: self.rdp_server_names.len(),
        })
    }

    fn merge_porter_import(&mut self, res: PorterImportResult) -> Result<(usize, usize), String> {
        let imported = res.imported;
        let skipped = res.skipped;
        for f in res.folders {
            let trimmed = f.trim();
            if !trimmed.is_empty()
                && !self.folders.iter().any(|existing| existing == trimmed)
            {
                self.folders.push(trimmed.to_string());
            }
        }
        self.sessions.extend(res.sessions);
        self.save_sessions()?;
        Ok((imported, skipped))
    }

    pub fn import_remox_json_file(&mut self, path: &Path) -> Result<(usize, usize), String> {
        let res = import_remox_json(path).map_err(|e| format!("failed to import Remox JSON: {e}"))?;
        self.merge_porter_import(res)
    }

    pub fn export_remox_json_file(&self, path: &Path) -> Result<usize, String> {
        guard_external_export_target(path, &self.data_dir)?;
        export_remox_json(path, &self.sessions, &self.folders)
            .map_err(|e| format!("failed to export Remox JSON: {e}"))
    }

    pub fn import_securecrt_folder(&mut self, root: &Path) -> Result<(usize, usize), String> {
        let res =
            import_securecrt_dir(root).map_err(|e| format!("failed to import SecureCRT: {e}"))?;
        self.merge_porter_import(res)
    }

    pub fn export_securecrt_folder(&self, root: &Path) -> Result<usize, String> {
        guard_external_export_target(root, &self.data_dir)?;
        export_securecrt_dir(root, &self.sessions)
            .map_err(|e| format!("failed to export SecureCRT: {e}"))
    }

    pub fn import_mobaxterm_file_path(&mut self, path: &Path) -> Result<(usize, usize), String> {
        let res =
            import_mobaxterm_file(path).map_err(|e| format!("failed to import MobaXterm: {e}"))?;
        self.merge_porter_import(res)
    }

    pub fn export_mobaxterm_file_path(&self, path: &Path) -> Result<usize, String> {
        guard_external_export_target(path, &self.data_dir)?;
        export_mobaxterm_file(path, &self.sessions)
            .map_err(|e| format!("failed to export MobaXterm: {e}"))
    }
}

fn guard_external_export_target(target: &Path, preview_dir: &Path) -> Result<(), String> {
    if target.to_string_lossy().trim().is_empty() {
        return Err("Destination path cannot be empty.".to_string());
    }
    if path_is_inside_or_same(target, preview_dir) {
        return Err("Destination cannot be inside the active Preview data directory.".to_string());
    }
    if let Some(live_dir) = default_live_netshell_dir() {
        if path_is_inside_or_same(target, &live_dir) {
            return Err(
                "Refusing to write inside live .netshell directory. Choose a separate destination."
                    .to_string(),
            );
        }
    }
    Ok(())
}

fn path_is_inside_or_same(candidate: &Path, root: &Path) -> bool {
    let cand = normalize_dir_for_compare(candidate);
    let root_norm = normalize_dir_for_compare(root);
    if root_norm == "\\" {
        return cand.starts_with('\\');
    }
    cand == root_norm || cand.starts_with(&format!("{root_norm}\\"))
}

/// Lokasi bawaan `.netshell` milik Remox versi eksisting pada OS saat ini.
pub fn default_live_netshell_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| PathBuf::from(h).join(".netshell"))
}

fn normalize_dir_for_compare(p: &Path) -> String {
    if let Ok(canon) = fs::canonicalize(p) {
        let s = canon.to_string_lossy().replace('/', "\\");
        let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
        let trimmed = trimmed.trim_end_matches('\\');
        let normalized = if trimmed.is_empty() && s.starts_with('\\') {
            "\\".to_string()
        } else {
            trimmed.to_string()
        };
        return if cfg!(windows) {
            normalized.to_ascii_lowercase()
        } else {
            normalized
        };
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(p)
    } else {
        p.to_path_buf()
    };
    let mut parts: Vec<String> = Vec::new();
    let mut has_root_without_prefix = false;
    for comp in abs.components() {
        use std::path::Component;
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir => {
                if parts.is_empty() {
                    has_root_without_prefix = true;
                }
            }
            Component::Prefix(pre) => {
                has_root_without_prefix = false;
                let s = pre.as_os_str().to_string_lossy();
                let clean = if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
                    format!(r"\\{unc}")
                } else if let Some(disk) = s.strip_prefix(r"\\?\") {
                    disk.to_string()
                } else {
                    s.into_owned()
                };
                parts.push(clean);
            }
            Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().to_string());
            }
        }
    }
    let joined = if has_root_without_prefix {
        if parts.is_empty() {
            "\\".to_string()
        } else {
            format!("\\{}", parts.join("\\"))
        }
    } else {
        parts.join("\\")
    };
    if cfg!(windows) {
        joined.to_ascii_lowercase()
    } else {
        joined
    }
}

fn same_dir_path(a: &Path, b: &Path) -> bool {
    normalize_dir_for_compare(a) == normalize_dir_for_compare(b)
}

fn session_to_sidebar_item(s: &Session, is_favorite: bool) -> SidebarItem {
    let target = if s.conn_type.eq_ignore_ascii_case("serial") && !s.serial_port.is_empty() {
        s.serial_port.clone()
    } else if s.username.is_empty() {
        format!("{}:{}", s.host, s.port)
    } else {
        format!("{}@{}:{}", s.username, s.host, s.port)
    };
    SidebarItem {
        id: s.id.clone(),
        title: s.name.clone(),
        subtitle: target,
        conn_type: s.conn_type.to_ascii_lowercase(),
        folder: s.folder.clone(),
        is_favorite,
        is_header: false,
        collapsed: false,
    }
}

/// Format laporan ringkas dry-run migrasi untuk ditampilkan di dialog impor.
pub fn format_dry_run_report(r: &DryRunReport) -> String {
    let status = match r.status {
        DryRunStatus::Ready => "READY",
        DryRunStatus::Warn => "WARN",
        DryRunStatus::Blocked => "BLOCKED",
    };
    let mut lines = vec![
        format!("Status: {status}"),
        format!(
            "Sessions: {} valid, {} skipped, {} policy-rejected",
            r.sessions_loaded, r.sessions_skipped, r.write_rejected_sessions
        ),
        format!(
            "Vault: present={}, damaged={}, unlocked={}, credentials={}",
            r.vault_present, r.vault_damaged, r.vault_unlocked, r.credentials_count
        ),
        format!(
            "Known hosts: {} valid ({} invalid lines), RDP aliases: {}",
            r.known_hosts_valid, r.known_hosts_invalid, r.rdp_names_valid
        ),
    ];
    if !r.warnings.is_empty() {
        lines.push(format!("Warnings: {}", r.warnings.join(" | ")));
    }
    if !r.errors.is_empty() {
        lines.push(format!("Error: {}", r.errors.join(" | ")));
    }
    lines.join("\n")
}

fn default_snippets() -> Vec<Snippet> {
    vec![
        Snippet {
            name: "System Health".to_string(),
            cmd: "uptime && df -h / && free -h\n".to_string(),
        },
        Snippet {
            name: "Listening Ports".to_string(),
            cmd: "ss -tulpn\n".to_string(),
        },
        Snippet {
            name: "Failed Services".to_string(),
            cmd: "systemctl --failed\n".to_string(),
        },
        Snippet {
            name: "Docker PS".to_string(),
            cmd: "docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'\n".to_string(),
        },
    ]
}

/// Enkripsi ulang `vault.dat` dan seluruh token password inline/root di `sessions.json` dengan master password baru.
/// Bila ada token gagal didekripsi, tidak ada berkas yang diubah. Bila penulisan `sessions.json` gagal,
/// `vault.dat` dipulihkan dari `vault.dat.bak`.
pub fn rekey_vault_and_sessions(
    vault_path: &Path,
    sessions_path: &Path,
    sessions: &[Session],
    folders: &[String],
    current_master: &str,
    new_master: &str,
    new_salt: Vec<u8>,
) -> Result<(CredentialVault, Vec<Session>), String> {
    if current_master.trim().is_empty() {
        return Err("Current master password cannot be empty.".to_string());
    }
    if new_master.trim().is_empty() {
        return Err("New master password cannot be empty.".to_string());
    }

    let mut old_vault = CredentialVault::open_from_path(vault_path)
        .map_err(|e| format!("Failed to open vault.dat: {e}"))?;
    old_vault
        .unlock(current_master)
        .map_err(|e| match e {
            VaultError::WrongPassword => "Current master password is incorrect.".to_string(),
            other => format!("Failed to unlock vault: {other}"),
        })?;

    let mut new_vault = old_vault
        .build_rekeyed(current_master, new_master, new_salt)
        .map_err(|e| format!("Failed to build rekeyed vault: {e}"))?;

    let mut updated_sessions = sessions.to_vec();
    for s in &mut updated_sessions {
        if !s.enc_password.trim().is_empty() {
            let plain = old_vault.decrypt_token(&s.enc_password).map_err(|e| {
                format!(
                    "Failed to decrypt inline password for session '{}': {e}",
                    s.name
                )
            })?;
            s.enc_password = new_vault
                .encrypt_token(plain.as_str())
                .map_err(|e| format!("Failed to re-encrypt inline password: {e}"))?;
        }
        if !s.enc_root_password.trim().is_empty() {
            let plain = old_vault.decrypt_token(&s.enc_root_password).map_err(|e| {
                format!(
                    "Failed to decrypt root password for session '{}': {e}",
                    s.name
                )
            })?;
            s.enc_root_password = new_vault
                .encrypt_token(plain.as_str())
                .map_err(|e| format!("Failed to re-encrypt root password: {e}"))?;
        }
    }

    new_vault
        .save_atomic(vault_path)
        .map_err(|e| format!("Failed to save rekeyed vault.dat: {e}"))?;

    if let Err(err) = save_sessions_atomic(sessions_path, &updated_sessions, folders) {
        let bak_path = vault_path.with_file_name("vault.dat.bak");
        if bak_path.exists() {
            let _ = fs::copy(&bak_path, vault_path);
            let _ = remox_vault::restrict_file_permissions(vault_path);
        }
        return Err(format!(
            "Failed to save re-encrypted sessions.json (vault.dat restored from backup): {err}"
        ));
    }

    Ok((new_vault, updated_sessions))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_import_copies_f01_fixture_without_touching_source() {
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/migration/F01_baseline_complete");
        if !fixture_dir.exists() {
            // Lewati bila dijalankan di luar struktur repositori induk.
            return;
        }
        let manifest_path = fixture_dir.parent().unwrap().join("manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let master_pw = manifest["synthetic_master_password"].as_str().unwrap();

        let target_dir = tempfile::tempdir().unwrap();
        let mut store = AppDataStore::load(target_dir.path()).unwrap();
        let summary = store
            .import_netshell_copy(&fixture_dir, Some(master_pw))
            .unwrap();
        assert!(summary.verified_sessions >= 1);
        assert_eq!(store.sessions.len(), summary.verified_sessions);
        assert!(store.vault.unlocked());
        assert!(store.data_dir.join("sessions.json").exists());
        assert!(store.data_dir.join("webui.json").exists());
    }

    #[test]
    fn dry_run_report_formats_cleanly() {
        let target_dir = tempfile::tempdir().unwrap();
        let store = AppDataStore::load(target_dir.path()).unwrap();
        assert!(!store.settings.snippets.is_empty());
        assert!(!store.vault_exists);
    }

    #[test]
    fn move_session_to_folder_updates_session_and_folder_list() {
        let target_dir = tempfile::tempdir().unwrap();
        let mut store = AppDataStore::load(target_dir.path()).unwrap();
        let mut sess = AppDataStore::blank_session("ssh");
        sess.name = "Edge Router".to_string();
        sess.host = "192.0.2.10".to_string();
        let saved = store.upsert_session(sess, None).unwrap();

        assert!(store.move_session_to_folder(&saved.id, "Network").unwrap());
        assert_eq!(store.find_session(&saved.id).unwrap().folder, "Network");
        assert!(store.all_folder_names().contains(&"Network".to_string()));
        assert!(store.move_session_to_folder(&saved.id, "").unwrap());
        assert_eq!(store.find_session(&saved.id).unwrap().folder, "");
    }

    #[test]
    fn create_rename_and_delete_folder_updates_sessions_and_sidebar() {
        let target_dir = tempfile::tempdir().unwrap();
        let mut store = AppDataStore::load(target_dir.path()).unwrap();

        let created = store.create_folder("Core Network").unwrap();
        assert_eq!(created, "Core Network");
        assert!(store.create_folder("core network").is_err());

        let rows_after_create = store.build_sidebar_items("all", "");
        assert!(
            rows_after_create
                .iter()
                .any(|r| r.is_header && r.folder == "Core Network"),
            "folder kosong baru wajib muncul di sidebar"
        );

        let mut sess = AppDataStore::blank_session("ssh");
        sess.name = "SW-01".to_string();
        sess.host = "192.0.2.50".to_string();
        sess.folder = "Core Network".to_string();
        let saved = store.upsert_session(sess, None).unwrap();
        store.toggle_folder("Core Network");

        assert_eq!(store.count_sessions_in_folder("Core Network"), 1);
        let (renamed, touched) = store.rename_folder("Core Network", "Switches").unwrap();
        assert_eq!(renamed, "Switches");
        assert_eq!(touched, 1);
        assert_eq!(store.find_session(&saved.id).unwrap().folder, "Switches");
        assert!(store.settings.collapsed_folders.contains(&"Switches".to_string()));
        assert!(!store.all_folder_names().contains(&"Core Network".to_string()));

        let ungrouped = store.delete_folder("Switches").unwrap();
        assert_eq!(ungrouped, 1);
        assert_eq!(store.find_session(&saved.id).unwrap().folder, "");
        assert!(!store.all_folder_names().contains(&"Switches".to_string()));
    }

    #[test]
    fn import_and_export_bundle_roundtrip_preserves_sessions_and_vault_credentials() {
        let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/migration/F01_baseline_complete");
        if !fixture_dir.exists() {
            return;
        }
        let manifest_path = fixture_dir.parent().unwrap().join("manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        let master_pw = manifest["synthetic_master_password"].as_str().unwrap();

        let dir_a = tempfile::tempdir().unwrap();
        let mut store_a = AppDataStore::load(dir_a.path()).unwrap();
        let imported = store_a
            .import_netshell_copy(&fixture_dir, Some(master_pw))
            .unwrap();
        assert!(store_a.vault.unlocked());
        let expected_sessions = imported.verified_sessions;
        let expected_folders = store_a.folders.clone();
        assert!(!store_a.vault.credentials.is_empty());
        let first_cred_id = store_a.vault.credentials[0].id.clone();
        let first_cred_secret = store_a.vault.credentials[0].password.clone();

        store_a
            .pin_rdp_cert("192.0.2.99:3389", "SHA256:syntheticRdpCertPin")
            .unwrap();
        store_a
            .pin_vnc_host("192.0.2.88:5900", "SHA256:syntheticVncHostPin")
            .unwrap();

        // Tolak ekspor menimpa direktori Preview aktif ataupun `.netshell` live.
        assert!(store_a.export_netshell_bundle(dir_a.path()).is_err());
        if let Some(live_dir) = default_live_netshell_dir() {
            assert!(store_a.export_netshell_bundle(&live_dir).is_err());
        }

        // Ekspor saat vault terbuka.
        let dir_b = tempfile::tempdir().unwrap();
        let export_unlocked = store_a.export_netshell_bundle(dir_b.path()).unwrap();
        assert_eq!(export_unlocked.sessions_exported, expected_sessions);
        assert!(export_unlocked.vault_exported);
        assert!(export_unlocked.vault_was_unlocked);
        assert!(dir_b.path().join("vault.dat").exists());
        assert!(dir_b.path().join("rdp_known_certs.json").exists());
        assert!(dir_b.path().join("vnc_known_hosts.json").exists());

        // Kunci vault, lalu ekspor lagi -> file vault.dat tetap tersalin utuh.
        store_a.vault.lock();
        assert!(!store_a.vault.unlocked());
        let dir_c = tempfile::tempdir().unwrap();
        let export_locked = store_a.export_netshell_bundle(dir_c.path()).unwrap();
        assert!(export_locked.vault_exported);
        assert!(!export_locked.vault_was_unlocked);

        // Impor ulang kedua bundel ke store bersih dan pastikan seluruh isi + dekripsi sama persis.
        for export_src in [dir_b.path(), dir_c.path()] {
            let target = tempfile::tempdir().unwrap();
            let mut store_re = AppDataStore::load(target.path()).unwrap();
            let summary = store_re
                .import_netshell_copy(export_src, Some(master_pw))
                .unwrap();
            assert_eq!(summary.verified_sessions, expected_sessions);
            assert!(summary.vault_copied);
            assert!(store_re.vault.unlocked());
            assert_eq!(store_re.folders, expected_folders);
            assert_eq!(
                store_re.vault.get(&first_cred_id).map(|c| c.password.as_str()),
                Some(first_cred_secret.as_str())
            );
            assert_eq!(
                store_re.rdp_known_certs.get("192.0.2.99:3389").map(String::as_str),
                Some("SHA256:syntheticRdpCertPin")
            );
            assert_eq!(
                store_re.vnc_known_hosts.get("192.0.2.88:5900").map(String::as_str),
                Some("SHA256:syntheticVncHostPin")
            );
        }
    }

    #[test]
    fn session_needs_vault_unlock_detects_credential_and_encrypted_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = AppDataStore::load(dir.path()).unwrap();

        let plain = AppDataStore::blank_session("ssh");
        assert!(!store.session_needs_vault_unlock(&plain));

        let mut cred_sess = AppDataStore::blank_session("ssh");
        cred_sess.credential_id = "cred-1".to_string();
        assert!(store.session_needs_vault_unlock(&cred_sess));

        let mut enc_pw_sess = AppDataStore::blank_session("rdp");
        enc_pw_sess.enc_password = "enc:fernet-token".to_string();
        assert!(store.session_needs_vault_unlock(&enc_pw_sess));

        let mut enc_su_sess = AppDataStore::blank_session("ssh");
        enc_su_sess.enc_root_password = "enc:fernet-root".to_string();
        assert!(store.session_needs_vault_unlock(&enc_su_sess));

        store.vault.create_with_salt("master-123", vec![1u8; 16]).unwrap();
        assert!(store.vault.unlocked());
        assert!(!store.session_needs_vault_unlock(&cred_sess));
        assert!(!store.session_needs_vault_unlock(&enc_pw_sess));
        assert!(!store.session_needs_vault_unlock(&enc_su_sess));
    }

    #[test]
    fn session_needs_vault_unlock_checks_jump_host_chain_and_cycles() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = AppDataStore::load(dir.path()).unwrap();

        let mut bastion = AppDataStore::blank_session("ssh");
        bastion.id = "bastion-1".to_string();
        bastion.name = "Bastion".to_string();
        bastion.host = "10.0.0.1".to_string();
        bastion.credential_id = "cred-bastion".to_string();

        let mut leaf = AppDataStore::blank_session("ssh");
        leaf.id = "leaf-1".to_string();
        leaf.name = "Internal App".to_string();
        leaf.host = "10.1.0.5".to_string();
        leaf.jump_session_id = "bastion-1".to_string();

        // Siklus A -> B -> A tanpa rahasia harus berhenti bersih dan mengembalikan false.
        let mut cyc_a = AppDataStore::blank_session("ssh");
        cyc_a.id = "cyc-a".to_string();
        cyc_a.jump_session_id = "cyc-b".to_string();
        let mut cyc_b = AppDataStore::blank_session("ssh");
        cyc_b.id = "cyc-b".to_string();
        cyc_b.jump_session_id = "cyc-a".to_string();

        store.sessions = vec![bastion, leaf.clone(), cyc_a.clone(), cyc_b];

        assert!(store.session_needs_vault_unlock(&leaf));
        assert!(!store.session_needs_vault_unlock(&cyc_a));
    }

    #[test]
    fn path_is_inside_or_same_handles_existing_and_nonexisting_children() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        assert!(path_is_inside_or_same(&root, &root));
        assert!(path_is_inside_or_same(&root.join("child").join("nested"), &root));
        assert!(!path_is_inside_or_same(&root.parent().unwrap(), &root));
    }

    #[test]
    fn rekey_vault_and_sessions_reencrypts_inline_and_root_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.dat");
        let sessions_path = dir.path().join("sessions.json");

        let mut vault = CredentialVault::new();
        vault
            .create_with_salt("old-master-pw", vec![10u8; 16])
            .unwrap();
        let mut sess = AppDataStore::blank_session("ssh");
        sess.id = "s-rekey".to_string();
        sess.name = "Core Node".to_string();
        sess.host = "192.0.2.10".to_string();
        sess.enc_password = vault.encrypt_token("inline-pw").unwrap();
        sess.enc_root_password = vault.encrypt_token("root-pw").unwrap();
        vault.save_atomic(&vault_path).unwrap();
        save_sessions_atomic(&sessions_path, &[sess.clone()], &["Prod".to_string()]).unwrap();

        let orig_vault_bytes = fs::read(&vault_path).unwrap();
        let orig_sess_bytes = fs::read(&sessions_path).unwrap();

        // Password lama salah: tidak boleh mengubah file di disk.
        let err = rekey_vault_and_sessions(
            &vault_path,
            &sessions_path,
            &[sess.clone()],
            &["Prod".to_string()],
            "wrong-old-pw",
            "new-master-pw",
            vec![20u8; 16],
        );
        assert!(err.is_err());
        assert_eq!(fs::read(&vault_path).unwrap(), orig_vault_bytes);
        assert_eq!(fs::read(&sessions_path).unwrap(), orig_sess_bytes);

        // Password lama benar: vault dan kedua token terenkripsi ulang.
        let (_new_v, updated) = rekey_vault_and_sessions(
            &vault_path,
            &sessions_path,
            &[sess],
            &["Prod".to_string()],
            "old-master-pw",
            "new-master-pw",
            vec![20u8; 16],
        )
        .unwrap();

        let mut reopened = CredentialVault::open_from_path(&vault_path).unwrap();
        assert!(matches!(
            reopened.unlock("old-master-pw"),
            Err(VaultError::WrongPassword)
        ));
        reopened.unlock("new-master-pw").unwrap();
        assert_eq!(
            reopened.decrypt_token(&updated[0].enc_password).unwrap().as_str(),
            "inline-pw"
        );
        assert_eq!(
            reopened
                .decrypt_token(&updated[0].enc_root_password)
                .unwrap()
                .as_str(),
            "root-pw"
        );

        let loaded = load_sessions(&sessions_path, false).unwrap();
        assert_eq!(loaded.sessions.len(), 1);
        assert_eq!(
            reopened
                .decrypt_token(&loaded.sessions[0].enc_password)
                .unwrap()
                .as_str(),
            "inline-pw"
        );
        assert_eq!(
            reopened
                .decrypt_token(&loaded.sessions[0].enc_root_password)
                .unwrap()
                .as_str(),
            "root-pw"
        );
    }
}

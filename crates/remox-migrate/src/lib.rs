//! Mesin migrasi dry run, validasi integritas, dan ekspor kompatibilitas mundur `.netshell`.

pub mod porter;
pub use porter::*;

use remox_core::{validate_session, AppSettings, Session, WorkspaceSnapshot};
use remox_storage::{
    atomic_write_text, load_known_hosts, load_rdp_server_names, load_sessions, load_settings,
    load_vnc_known_hosts, load_workspace, save_known_hosts_atomic, save_sessions_atomic,
    KnownHostRecord, StorageError,
};
use remox_vault::{CredentialVault, VaultError};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

/// Status kesiapan migrasi pada dry run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunStatus {
    Ready,
    Warn,
    Blocked,
}

/// Ringkasan hasil pemeriksaan read-only atas folder data `.netshell`.
#[derive(Debug, Clone)]
pub struct DryRunReport {
    pub status: DryRunStatus,
    pub sessions_loaded: usize,
    pub sessions_skipped: usize,
    pub folders_count: usize,
    pub strict_valid_sessions: usize,
    pub write_rejected_sessions: usize,
    pub vault_present: bool,
    pub vault_damaged: bool,
    pub vault_backup_present: bool,
    pub vault_unlocked: bool,
    pub credentials_count: usize,
    pub decrypted_inline_passwords: usize,
    pub decrypted_root_passwords: usize,
    pub failed_token_decryptions: usize,
    pub missing_credential_refs: usize,
    pub known_hosts_valid: usize,
    pub known_hosts_invalid: usize,
    pub vnc_known_hosts_count: usize,
    pub rdp_names_valid: usize,
    pub rdp_names_rejected: usize,
    pub orphaned_workspace_refs: usize,
    pub render_txt_present: bool,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub workspace: WorkspaceSnapshot,
    pub settings: AppSettings,
}

/// Rahasia sesi hasil resolusi di memori (untuk verifikasi integritas maupun eksekusi koneksi).
#[derive(Debug)]
pub struct ResolvedSecret {
    pub password: Zeroizing<String>,
    pub root_password: Zeroizing<String>,
}

/// Kesalahan tingkat migrasi.
#[derive(Debug, Error)]
pub enum MigrateError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Jalankan pemeriksaan dry run secara read-only pada `source_dir` (tidak menulis 1 byte pun).
pub fn dry_run_migration(
    source_dir: &Path,
    master_password: Option<&str>,
) -> Result<DryRunReport, MigrateError> {
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    let sessions_path = source_dir.join("sessions.json");
    let loaded_sessions = load_sessions(&sessions_path, false)?;
    if loaded_sessions.skipped > 0 {
        warnings.push(format!(
            "{} session entry(s) could not be deserialized and would be skipped.",
            loaded_sessions.skipped
        ));
    }

    let mut strict_valid_sessions = 0usize;
    let mut write_rejected_sessions = 0usize;
    for row in &loaded_sessions.raw_rows {
        if validate_session(row).is_ok() {
            strict_valid_sessions += 1;
        } else {
            write_rejected_sessions += 1;
        }
    }
    if write_rejected_sessions > 0 {
        warnings.push(format!(
            "{write_rejected_sessions} session row(s) do not pass write-boundary validation."
        ));
    }

    let vault_path = source_dir.join("vault.dat");
    let vault_bak_path = source_dir.join("vault.dat.bak");
    let vault_present = vault_path.exists();
    let vault_backup_present = vault_bak_path.exists();

    let mut vault_damaged = false;
    let mut vault_unlocked = false;
    let mut credentials_count = 0usize;
    let mut decrypted_inline_passwords = 0usize;
    let mut decrypted_root_passwords = 0usize;
    let mut failed_token_decryptions = 0usize;
    let mut missing_credential_refs = 0usize;

    let mut vault_opt = None;
    if vault_present {
        match CredentialVault::open_from_path(&vault_path) {
            Ok(mut v) => {
                if let Some(master) = master_password {
                    match v.unlock(master) {
                        Ok(()) => {
                            vault_unlocked = true;
                            credentials_count = v.credentials.len();
                            vault_opt = Some(v);
                        }
                        Err(VaultError::WrongPassword) => {
                            errors.push("Wrong master password for vault.dat.".to_string());
                        }
                        Err(err) => {
                            vault_damaged = true;
                            errors.push(format!("vault.dat is damaged: {err}"));
                        }
                    }
                }
            }
            Err(err) => {
                vault_damaged = true;
                let hint = if vault_backup_present {
                    " Backup vault.dat.bak is available for recovery."
                } else {
                    ""
                };
                errors.push(format!("vault.dat is damaged ({err}).{hint}"));
            }
        }
    }

    if let Some(ref v) = vault_opt {
        for s in &loaded_sessions.sessions {
            if !s.credential_id.is_empty() && v.get(&s.credential_id).is_none() {
                missing_credential_refs += 1;
                warnings.push(format!(
                    "Session '{}' references missing credential_id '{}'.",
                    s.name, s.credential_id
                ));
            }
            if !s.enc_password.is_empty() {
                match v.decrypt_token(&s.enc_password) {
                    Ok(_) => decrypted_inline_passwords += 1,
                    Err(_) => {
                        failed_token_decryptions += 1;
                        errors.push(format!("Failed to decrypt enc_password for session '{}'.", s.name));
                    }
                }
            }
            if !s.enc_root_password.is_empty() {
                match v.decrypt_token(&s.enc_root_password) {
                    Ok(_) => decrypted_root_passwords += 1,
                    Err(_) => {
                        failed_token_decryptions += 1;
                        errors.push(format!(
                            "Failed to decrypt enc_root_password for session '{}'.",
                            s.name
                        ));
                    }
                }
            }
        }
    }

    let kh = load_known_hosts(&source_dir.join("known_hosts"))?;
    if kh.invalid_lines > 0 {
        warnings.push(format!(
            "{} malformed line(s) in known_hosts would be ignored.",
            kh.invalid_lines
        ));
    }

    let vnc_kh = load_vnc_known_hosts(&source_dir.join("vnc_known_hosts.json"))?;
    let rdp_names = load_rdp_server_names(&source_dir.join("rdp_server_names.json"))?;
    if !rdp_names.rejected_keys.is_empty() {
        warnings.push(format!(
            "{} invalid rdp_server_names.json entry(s) were filtered.",
            rdp_names.rejected_keys.len()
        ));
    }

    let settings = load_settings(&source_dir.join("webui.json"))?;
    if let Some(ref log_dir) = settings.log_dir {
        if !cfg!(windows) && log_dir.contains(":\\") {
            warnings.push(format!(
                "logDir '{log_dir}' uses a Windows path and will fall back on this OS."
            ));
        }
    }

    let valid_ids: HashSet<String> = loaded_sessions
        .sessions
        .iter()
        .map(|s| s.id.clone())
        .collect();
    let (workspace, orphaned_workspace_refs) =
        load_workspace(&source_dir.join("workspace.json"), &valid_ids)?;
    if orphaned_workspace_refs > 0 {
        warnings.push(format!(
            "{orphaned_workspace_refs} orphaned session reference(s) in workspace.json were filtered."
        ));
    }

    let render_txt_present = source_dir.join("render.txt").exists();
    if render_txt_present {
        warnings.push("render.txt found (diagnostic only; not migrated to Rust config).".to_string());
    }

    let status = if !errors.is_empty() {
        DryRunStatus::Blocked
    } else if !warnings.is_empty() {
        DryRunStatus::Warn
    } else {
        DryRunStatus::Ready
    };

    Ok(DryRunReport {
        status,
        sessions_loaded: loaded_sessions.sessions.len(),
        sessions_skipped: loaded_sessions.skipped,
        folders_count: loaded_sessions.folders.len(),
        strict_valid_sessions,
        write_rejected_sessions,
        vault_present,
        vault_damaged,
        vault_backup_present,
        vault_unlocked,
        credentials_count,
        decrypted_inline_passwords,
        decrypted_root_passwords,
        failed_token_decryptions,
        missing_credential_refs,
        known_hosts_valid: kh.entries.len(),
        known_hosts_invalid: kh.invalid_lines,
        vnc_known_hosts_count: vnc_kh.len(),
        rdp_names_valid: rdp_names.valid.len(),
        rdp_names_rejected: rdp_names.rejected_keys.len(),
        orphaned_workspace_refs,
        render_txt_present,
        warnings,
        errors,
        workspace,
        settings,
    })
}

/// Resolusi rahasia satu sesi (`credential_id`, `enc_password`, `enc_root_password`) di memori.
pub fn resolve_session_secrets(
    session: &Session,
    vault: &CredentialVault,
) -> Result<ResolvedSecret, MigrateError> {
    let root_password = if session.enc_root_password.is_empty() {
        Zeroizing::new(String::new())
    } else {
        vault.decrypt_token(&session.enc_root_password)?
    };

    let password = if !session.credential_id.is_empty() {
        if let Some(cred) = vault.get(&session.credential_id) {
            Zeroizing::new(cred.password.clone())
        } else if !session.enc_password.is_empty() {
            vault.decrypt_token(&session.enc_password)?
        } else {
            Zeroizing::new(String::new())
        }
    } else if !session.enc_password.is_empty() {
        vault.decrypt_token(&session.enc_password)?
    } else {
        Zeroizing::new(String::new())
    };

    Ok(ResolvedSecret {
        password,
        root_password,
    })
}

/// Ekspor bundel kompatibilitas mundur `.netshell` untuk rollback pasca-cutover atau uji F10.
pub fn export_legacy_bundle(
    dest_dir: &Path,
    sessions: &[Session],
    folders: &[String],
    vault: &mut CredentialVault,
    known_hosts: &[KnownHostRecord],
    vnc_known_hosts: &BTreeMap<String, String>,
    rdp_server_names: &BTreeMap<String, String>,
) -> Result<(), MigrateError> {
    std::fs::create_dir_all(dest_dir)?;
    vault.save_atomic(&dest_dir.join("vault.dat"))?;
    save_sessions_atomic(&dest_dir.join("sessions.json"), sessions, folders)?;
    save_known_hosts_atomic(&dest_dir.join("known_hosts"), known_hosts)?;

    let vnc_json = serde_json::to_string_pretty(vnc_known_hosts)?;
    atomic_write_text(&dest_dir.join("vnc_known_hosts.json"), &(vnc_json + "\n"))?;

    let rdp_json = serde_json::to_string_pretty(rdp_server_names)?;
    atomic_write_text(&dest_dir.join("rdp_server_names.json"), &(rdp_json + "\n"))?;
    Ok(())
}

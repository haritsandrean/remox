//! Uji integrasi crate Rust terhadap seluruh 10 fixture sintetis `fixtures/migration/` (F01-F10).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use remox_core::{realvnc_signature, validate_session, vnc_blob_fingerprint};
use remox_migrate::{dry_run_migration, export_legacy_bundle, resolve_session_secrets, DryRunStatus};
use remox_storage::{
    load_known_hosts, load_rdp_server_names, load_sessions, load_vnc_known_hosts, load_workspace,
};
use remox_vault::{CredentialVault, VaultError};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

fn fixtures_dir() -> PathBuf {
    // CARGO_MANIFEST_DIR -> .../crates/remox-migrate
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("fixtures")
        .join("migration")
}

fn load_manifest() -> Value {
    let text = fs::read_to_string(fixtures_dir().join("manifest.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn f01_baseline_complete_dry_run_and_decryption() {
    let manifest = load_manifest();
    let master = manifest["synthetic_master_password"].as_str().unwrap();
    let exp = &manifest["fixtures"]["F01_baseline_complete"];
    let dir = fixtures_dir().join("F01_baseline_complete");

    let report = dry_run_migration(&dir, Some(master)).unwrap();
    // F01 memuat render.txt yang memicu 1 warning diagnostik non-blocking.
    assert_eq!(report.status, DryRunStatus::Warn);
    assert!(report.errors.is_empty());
    assert_eq!(report.sessions_loaded, exp["sessions"].as_u64().unwrap() as usize);
    assert_eq!(report.folders_count, exp["folders"].as_u64().unwrap() as usize);
    assert_eq!(report.credentials_count, exp["credentials"].as_u64().unwrap() as usize);
    assert_eq!(report.known_hosts_valid, exp["known_hosts_entries"].as_u64().unwrap() as usize);
    assert_eq!(report.vnc_known_hosts_count, exp["vnc_known_hosts_entries"].as_u64().unwrap() as usize);
    assert_eq!(report.rdp_names_valid, exp["rdp_server_names_entries"].as_u64().unwrap() as usize);
    assert!(report.vault_unlocked);
    assert!(report.render_txt_present);
    assert_eq!(report.failed_token_decryptions, 0);
}

#[test]
fn f02_legacy_array_v0_loads_and_assigns_ids() {
    let manifest = load_manifest();
    let exp = &manifest["fixtures"]["F02_legacy_array_v0"];
    let loaded = load_sessions(&fixtures_dir().join("F02_legacy_array_v0/sessions.json"), false).unwrap();

    assert_eq!(loaded.sessions.len(), exp["sessions"].as_u64().unwrap() as usize);
    assert_eq!(loaded.skipped, 0);
    assert!(loaded.ids_assigned);
    let unique_ids: HashSet<_> = loaded.sessions.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(unique_ids.len(), loaded.sessions.len());
}

#[test]
fn f03_mixed_secrets_and_su_decryption() {
    let manifest = load_manifest();
    let master = manifest["synthetic_master_password"].as_str().unwrap();
    let exp = &manifest["fixtures"]["F03_mixed_secrets_su"];
    let dir = fixtures_dir().join("F03_mixed_secrets_su");

    let mut vault = CredentialVault::open_from_path(&dir.join("vault.dat")).unwrap();
    vault.unlock(master).unwrap();
    let loaded = load_sessions(&dir.join("sessions.json"), false).unwrap();
    assert_eq!(loaded.sessions.len(), exp["sessions"].as_u64().unwrap() as usize);

    for (sid, secret_obj) in exp["secrets"].as_object().unwrap() {
        let sess = loaded.sessions.iter().find(|s| &s.id == sid).unwrap();
        let resolved = resolve_session_secrets(sess, &vault).unwrap();
        assert_eq!(resolved.password.as_str(), secret_obj["password"].as_str().unwrap());
        assert_eq!(
            resolved.root_password.as_str(),
            secret_obj["root_password"].as_str().unwrap()
        );
    }
}

#[test]
fn f04_partial_corrupt_sessions_read_vs_write_boundary() {
    let manifest = load_manifest();
    let exp = &manifest["fixtures"]["F04_partial_corrupt_sessions"];

    let tmp = tempfile::tempdir().unwrap();
    let dst = tmp.path().join("sessions.json");
    fs::copy(fixtures_dir().join("F04_partial_corrupt_sessions/sessions.json"), &dst).unwrap();

    let loaded = load_sessions(&dst, true).unwrap();
    assert_eq!(loaded.sessions.len(), exp["store_loaded"].as_u64().unwrap() as usize);
    assert_eq!(loaded.skipped, exp["store_skipped"].as_u64().unwrap() as usize);
    assert!(loaded.unreadable_backup.is_some());

    let mut strict_valid = 0usize;
    let mut write_rejected = 0usize;
    for row in &loaded.raw_rows {
        if validate_session(row).is_ok() {
            strict_valid += 1;
        } else {
            write_rejected += 1;
        }
    }
    assert_eq!(strict_valid, exp["strict_valid"].as_u64().unwrap() as usize);
    assert_eq!(write_rejected, exp["write_rejected"].as_u64().unwrap() as usize);
}

#[test]
fn f05_vault_damaged_vs_wrong_password_and_bak_recovery() {
    let manifest = load_manifest();
    let master = manifest["synthetic_master_password"].as_str().unwrap();
    let exp = &manifest["fixtures"]["F05_vault_damaged_vs_wrong_pw"];
    let dir = fixtures_dir().join("F05_vault_damaged_vs_wrong_pw");

    let damaged_err = CredentialVault::open_from_path(&dir.join("damaged/vault.dat"));
    assert!(matches!(damaged_err, Err(VaultError::Damaged(_))));

    let mut bak = CredentialVault::open_from_path(&dir.join("damaged/vault.dat.bak")).unwrap();
    bak.unlock(master).unwrap();
    assert_eq!(bak.credentials[0].name, exp["recovered_cred_name"].as_str().unwrap());
    assert_eq!(bak.credentials[0].password, exp["recovered_cred_pw"].as_str().unwrap());

    let mut valid = CredentialVault::open_from_path(&dir.join("valid/vault.dat")).unwrap();
    let wrong_res = valid.unlock(exp["wrong_master"].as_str().unwrap());
    assert!(matches!(wrong_res, Err(VaultError::WrongPassword)));
    assert!(!valid.damaged);
}

#[test]
fn f06_known_hosts_mixed_entries() {
    let manifest = load_manifest();
    let exp = &manifest["fixtures"]["F06_known_hosts_mixed"];
    let kh = load_known_hosts(&fixtures_dir().join("F06_known_hosts_mixed/known_hosts")).unwrap();

    let expected_entries = exp["valid_entries"].as_array().unwrap();
    assert_eq!(kh.entries.len(), expected_entries.len());
    assert_eq!(kh.invalid_lines, exp["invalid_lines"].as_u64().unwrap() as usize);

    for (i, item) in expected_entries.iter().enumerate() {
        assert_eq!(kh.entries[i].entry, item["entry"].as_str().unwrap());
        assert_eq!(kh.entries[i].key_name, item["key_name"].as_str().unwrap());
        assert_eq!(kh.entries[i].key_b64, item["key_b64"].as_str().unwrap());
    }
}

#[test]
fn f07_vnc_fingerprints_and_rdp_name_sanitization() {
    let manifest = load_manifest();
    let exp = &manifest["fixtures"]["F07_vnc_and_rdp_names"];
    let dir = fixtures_dir().join("F07_vnc_and_rdp_names");

    let vnc_map = load_vnc_known_hosts(&dir.join("vnc_known_hosts.json")).unwrap();
    for item in exp["vnc_hosts"].as_array().unwrap() {
        let hp = item["host_port"].as_str().unwrap();
        let blob = STANDARD.decode(item["blob_b64"].as_str().unwrap()).unwrap();
        assert_eq!(vnc_blob_fingerprint(&blob), item["fingerprint"].as_str().unwrap());
        assert_eq!(realvnc_signature(&blob), item["signature"].as_str().unwrap());
        assert_eq!(vnc_map.get(hp).map(String::as_str), Some(item["fingerprint"].as_str().unwrap()));
    }

    let rdp_names = load_rdp_server_names(&dir.join("rdp_server_names.json")).unwrap();
    for (k, v) in exp["rdp_valid_expected"].as_object().unwrap() {
        assert_eq!(rdp_names.valid.get(k).map(String::as_str), Some(v.as_str().unwrap()));
    }
    for bad in exp["rdp_invalid_rejected"].as_array().unwrap() {
        let bad_key = bad.as_str().unwrap();
        assert!(!rdp_names.valid.contains_key(bad_key));
    }
}

#[test]
fn f08_webui_cross_os_and_f09_workspace_orphaned_refs() {
    let manifest = load_manifest();
    let exp_f08 = &manifest["fixtures"]["F08_webui_cross_os"];
    let rep_f08 = dry_run_migration(&fixtures_dir().join("F08_webui_cross_os"), None).unwrap();
    assert_eq!(rep_f08.settings.font_size, Some(exp_f08["fontSize"].as_u64().unwrap() as u32));
    assert_eq!(rep_f08.settings.snippets.len(), exp_f08["snippets"].as_u64().unwrap() as usize);
    assert_eq!(rep_f08.settings.favorites.len(), exp_f08["favorites"].as_u64().unwrap() as usize);

    let exp_f09 = &manifest["fixtures"]["F09_workspace_orphaned_refs"];
    let dir_f09 = fixtures_dir().join("F09_workspace_orphaned_refs");
    let loaded = load_sessions(&dir_f09.join("sessions.json"), false).unwrap();
    let valid_ids: HashSet<String> = loaded.sessions.iter().map(|s| s.id.clone()).collect();
    let (ws, orphaned) = load_workspace(&dir_f09.join("workspace.json"), &valid_ids).unwrap();
    assert_eq!(orphaned, 1);
    let expected_retained: Vec<String> = exp_f09["expected_retained_sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(ws.sessions, expected_retained);
    assert_eq!(ws.active, exp_f09["expected_active_index"].as_u64().unwrap() as usize);
    assert_eq!(ws.split_index, exp_f09["expected_split_index"].as_u64().unwrap() as usize);
}

#[test]
fn f10_roundtrip_backcompat_export_and_reopen() {
    let manifest = load_manifest();
    let master = manifest["synthetic_master_password"].as_str().unwrap();
    let exp = &manifest["fixtures"]["F10_roundtrip_backcompat"];
    let src_dir = fixtures_dir().join("F10_roundtrip_backcompat");

    let report = dry_run_migration(&src_dir, Some(master)).unwrap();
    assert_eq!(report.status, DryRunStatus::Ready);

    let mut vault = CredentialVault::open_from_path(&src_dir.join("vault.dat")).unwrap();
    vault.unlock(master).unwrap();
    let loaded = load_sessions(&src_dir.join("sessions.json"), false).unwrap();
    let kh = load_known_hosts(&src_dir.join("known_hosts")).unwrap();
    let vnc = load_vnc_known_hosts(&src_dir.join("vnc_known_hosts.json")).unwrap();
    let rdp = load_rdp_server_names(&src_dir.join("rdp_server_names.json")).unwrap();

    // Ekspor ulang ke direktori sementara dan baca kembali via dry_run_migration.
    let export_dir = tempfile::tempdir().unwrap();
    export_legacy_bundle(
        export_dir.path(),
        &loaded.sessions,
        &loaded.folders,
        &mut vault,
        &kh.entries,
        &vnc,
        &rdp.valid,
    )
    .unwrap();

    let recheck = dry_run_migration(export_dir.path(), Some(master)).unwrap();
    assert_eq!(recheck.status, DryRunStatus::Ready);
    assert_eq!(recheck.sessions_loaded, exp["sessions"].as_u64().unwrap() as usize);
    assert_eq!(recheck.credentials_count, exp["credentials"].as_u64().unwrap() as usize);

    let mut vault2 = CredentialVault::open_from_path(&export_dir.path().join("vault.dat")).unwrap();
    vault2.unlock(master).unwrap();
    let loaded2 = load_sessions(&export_dir.path().join("sessions.json"), false).unwrap();
    let ssh_added = loaded2
        .sessions
        .iter()
        .find(|s| s.id == "sess-f10-added-ssh")
        .unwrap();
    let resolved = resolve_session_secrets(ssh_added, &vault2).unwrap();
    assert_eq!(resolved.password.as_str(), exp["added_ssh_pw"].as_str().unwrap());
    assert_eq!(resolved.root_password.as_str(), exp["added_ssh_root_pw"].as_str().unwrap());
}

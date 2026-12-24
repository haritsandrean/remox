//! Pengelola vault terenkripsi yang kompatibel penuh dengan `vault.dat` Remox (`PBKDF2-HMAC-SHA256` + `Fernet`).

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use fernet::Fernet;
use pbkdf2::pbkdf2_hmac_array;
use remox_core::Credential;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Jumlah iterasi PBKDF2 default sesuai standar OWASP dan Remox `main.PBKDF2_ITERS`.
pub const PBKDF2_ITERS: u32 = 600_000;

/// Batas bawah iterasi PBKDF2 yang diterima saat membaca `vault.dat` untuk mencegah downgrade KDF.
pub const MIN_PBKDF2_ITERS: u32 = 100_000;

/// Batas atas iterasi PBKDF2 yang diterima saat membaca `vault.dat` untuk mencegah DoS CPU.
pub const MAX_PBKDF2_ITERS: u32 = 10_000_000;

/// Metadata berkas `vault.dat` versi 1.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMeta {
    #[serde(default = "default_version")]
    pub version: u32,
    pub salt: String,
    #[serde(default = "default_iters")]
    pub iterations: u32,
    pub blob: String,
}

fn default_version() -> u32 {
    1
}

fn default_iters() -> u32 {
    PBKDF2_ITERS
}

/// Jenis kesalahan operasi vault yang membedakan berkas rusak dari password salah.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault file not found")]
    NotFound,
    #[error("vault file is damaged: {0}")]
    Damaged(String),
    #[error("wrong master password")]
    WrongPassword,
    #[error("vault is locked")]
    Locked,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Derivasi kunci Fernet (32 byte hasil PBKDF2 -> URL-safe base64) identik dengan `main._vault_key`.
pub fn derive_fernet_key(master: &str, salt: &[u8], iterations: u32) -> Zeroizing<String> {
    let mut raw = pbkdf2_hmac_array::<Sha256, 32>(master.as_bytes(), salt, iterations);
    let encoded = Zeroizing::new(URL_SAFE.encode(raw));
    raw.zeroize();
    encoded
}

/// Penyimpan kredensial terenkripsi dengan `Fernet` (`AES-128-CBC` + `HMAC-SHA256`).
pub struct CredentialVault {
    pub credentials: Vec<Credential>,
    meta: Option<VaultMeta>,
    key_b64: Option<Zeroizing<String>>,
    salt: Option<Vec<u8>>,
    iterations: u32,
    pub damaged: bool,
}

impl Drop for CredentialVault {
    fn drop(&mut self) {
        self.lock();
    }
}

impl Default for CredentialVault {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialVault {
    /// Buat instans vault kosong dalam keadaan terkunci.
    pub fn new() -> Self {
        Self {
            credentials: Vec::new(),
            meta: None,
            key_b64: None,
            salt: None,
            iterations: PBKDF2_ITERS,
            damaged: false,
        }
    }

    /// Muat metadata `vault.dat` dari disk tanpa mendekripsi payload.
    pub fn open_from_path(path: &Path) -> Result<Self, VaultError> {
        let mut vault = Self::new();
        if !path.exists() {
            return Ok(vault);
        }
        let text = fs::read_to_string(path)?;
        match parse_vault_meta(&text) {
            Ok(meta) => {
                vault.meta = Some(meta);
                vault.damaged = false;
                Ok(vault)
            }
            Err(err) => {
                vault.damaged = true;
                Err(err)
            }
        }
    }

    pub fn exists(&self) -> bool {
        self.meta.is_some() || self.damaged
    }

    pub fn unlocked(&self) -> bool {
        self.key_b64.is_some()
    }

    /// Hapus kunci dan kredensial dari memori.
    pub fn lock(&mut self) {
        self.key_b64 = None;
        if let Some(mut s) = self.salt.take() {
            s.zeroize();
        }
        for c in &mut self.credentials {
            c.password.zeroize();
            c.key_pass.zeroize();
        }
        self.credentials.clear();
    }

    /// Inisialisasi vault baru dengan salt 16 byte acak (`getrandom` internal via `Fernet::generate_key` entropy).
    pub fn create_with_salt(&mut self, master: &str, salt: Vec<u8>) -> Result<(), VaultError> {
        if salt.is_empty() {
            return Err(VaultError::Damaged("salt cannot be empty".to_string()));
        }
        let key = derive_fernet_key(master, &salt, PBKDF2_ITERS);
        self.salt = Some(salt);
        self.iterations = PBKDF2_ITERS;
        self.key_b64 = Some(key);
        self.credentials.clear();
        self.damaged = false;
        Ok(())
    }

    /// Buka vault dengan master password; membedakan berkas rusak dari password keliru.
    pub fn unlock(&mut self, master: &str) -> Result<(), VaultError> {
        if self.damaged {
            return Err(VaultError::Damaged("metadata could not be parsed".to_string()));
        }
        let meta = self.meta.as_ref().ok_or(VaultError::NotFound)?;
        let salt = STANDARD
            .decode(meta.salt.trim())
            .map_err(|e| VaultError::Damaged(format!("invalid base64 salt: {e}")))?;
        if meta.iterations < MIN_PBKDF2_ITERS {
            return Err(VaultError::Damaged(format!(
                "iterations below minimum ({MIN_PBKDF2_ITERS})"
            )));
        }
        if meta.iterations > MAX_PBKDF2_ITERS {
            return Err(VaultError::Damaged(format!(
                "iterations exceed maximum ({MAX_PBKDF2_ITERS})"
            )));
        }

        let key = derive_fernet_key(master, &salt, meta.iterations);
        let fernet = Fernet::new(&key).ok_or_else(|| {
            VaultError::Damaged("derived key has invalid fernet format".to_string())
        })?;
        let plaintext = fernet
            .decrypt(&meta.blob)
            .map_err(|_| VaultError::WrongPassword)?;

        let creds_text = Zeroizing::new(
            String::from_utf8(plaintext)
                .map_err(|e| VaultError::Damaged(format!("decrypted payload is not UTF-8: {e}")))?,
        );
        let creds: Vec<Credential> = serde_json::from_str(&creds_text)
            .map_err(|e| VaultError::Damaged(format!("invalid credentials JSON: {e}")))?;

        self.salt = Some(salt);
        self.iterations = meta.iterations;
        self.key_b64 = Some(key);
        self.credentials = creds;
        Ok(())
    }

    /// Verifikasi master password terhadap kunci vault yang sedang terbuka (perbandingan waktu konstan).
    pub fn verify_master_password(&self, master: &str) -> Result<(), VaultError> {
        let key = self.key_b64.as_ref().ok_or(VaultError::Locked)?;
        let salt = self.salt.as_ref().ok_or(VaultError::Locked)?;
        let candidate = derive_fernet_key(master, salt, self.iterations);
        let a = key.as_bytes();
        let b = candidate.as_bytes();
        if a.len() != b.len() {
            return Err(VaultError::WrongPassword);
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(VaultError::WrongPassword)
        }
    }

    /// Bangun instance vault baru dengan master password dan salt baru tanpa memodifikasi `self`.
    pub fn build_rekeyed(
        &self,
        current_master: &str,
        new_master: &str,
        new_salt: Vec<u8>,
    ) -> Result<Self, VaultError> {
        self.verify_master_password(current_master)?;
        if new_master.trim().is_empty() {
            return Err(VaultError::Damaged(
                "new master password cannot be empty".to_string(),
            ));
        }
        let mut next = Self::new();
        next.create_with_salt(new_master, new_salt)?;
        next.credentials = self.credentials.clone();
        Ok(next)
    }

    /// Dekripsi token Fernet individual (`enc_password` atau `enc_root_password`).
    pub fn decrypt_token(&self, token: &str) -> Result<Zeroizing<String>, VaultError> {
        let key = self.key_b64.as_ref().ok_or(VaultError::Locked)?;
        if token.is_empty() {
            return Ok(Zeroizing::new(String::new()));
        }
        let fernet = Fernet::new(key).ok_or(VaultError::Locked)?;
        let bytes = fernet
            .decrypt(token)
            .map_err(|_| VaultError::WrongPassword)?;
        let s = String::from_utf8(bytes)
            .map_err(|e| VaultError::Damaged(format!("decrypted token is not UTF-8: {e}")))?;
        Ok(Zeroizing::new(s))
    }

    /// Enkripsi teks biasa menjadi token Fernet memakai kunci vault yang sedang terbuka.
    pub fn encrypt_token(&self, plain: &str) -> Result<String, VaultError> {
        let key = self.key_b64.as_ref().ok_or(VaultError::Locked)?;
        let fernet = Fernet::new(key).ok_or(VaultError::Locked)?;
        Ok(fernet.encrypt(plain.as_bytes()))
    }

    pub fn get(&self, cid: &str) -> Option<&Credential> {
        self.credentials.iter().find(|c| c.id == cid)
    }

    /// Simpan `vault.dat` secara atomik dengan membuat cadangan `vault.dat.bak`.
    pub fn save_atomic(&mut self, path: &Path) -> Result<(), VaultError> {
        self.save_atomic_inner(path, true)
    }

    /// Simpan `vault.dat` secara atomik tanpa menyisakan `vault.dat.bak` terenkripsi password lama.
    pub fn save_atomic_without_legacy_backup(&mut self, path: &Path) -> Result<(), VaultError> {
        self.save_atomic_inner(path, false)
    }

    fn save_atomic_inner(&mut self, path: &Path, write_backup: bool) -> Result<(), VaultError> {
        let key = self.key_b64.as_ref().ok_or(VaultError::Locked)?;
        let salt = self.salt.as_ref().ok_or(VaultError::Locked)?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
            restrict_dir_permissions(parent)?;
        }
        let payload = Zeroizing::new(
            serde_json::to_vec(&self.credentials)
                .map_err(|e| VaultError::Damaged(e.to_string()))?,
        );
        let fernet = Fernet::new(key).ok_or(VaultError::Locked)?;
        let blob = fernet.encrypt(&payload);
        let meta = VaultMeta {
            version: 1,
            salt: STANDARD.encode(salt),
            iterations: self.iterations,
            blob,
        };
        let encoded = serde_json::to_string_pretty(&meta)
            .map_err(|e| VaultError::Damaged(e.to_string()))?;

        let bak = backup_path(path);
        if write_backup {
            if path.exists() && !self.damaged {
                if fs::copy(path, &bak).is_ok() {
                    let _ = restrict_file_permissions(&bak);
                }
            }
        }
        atomic_write_string(path, &encoded, "vault-")?;
        if !write_backup && bak.exists() {
            let _ = fs::remove_file(&bak);
        }
        self.meta = Some(meta);
        self.damaged = false;
        Ok(())
    }
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".bak");
    path.with_file_name(name)
}

fn parse_vault_meta(text: &str) -> Result<VaultMeta, VaultError> {
    let meta: VaultMeta =
        serde_json::from_str(text).map_err(|e| VaultError::Damaged(e.to_string()))?;
    if meta.blob.is_empty()
        || meta.iterations < MIN_PBKDF2_ITERS
        || meta.iterations > MAX_PBKDF2_ITERS
    {
        return Err(VaultError::Damaged("invalid fields".to_string()));
    }
    STANDARD
        .decode(meta.salt.trim())
        .map_err(|e| VaultError::Damaged(format!("invalid salt: {e}")))?;
    Ok(meta)
}

/// Batasi izin direktori data sensitif ke pemilik saja (`0700` Unix, owner-only DACL Windows).
pub fn restrict_dir_permissions(path: &Path) -> Result<(), std::io::Error> {
    remox_platform::harden_private_dir(path)
}

/// Batasi izin berkas sensitif ke pemilik saja (`0600` Unix, owner-only DACL Windows).
pub fn restrict_file_permissions(path: &Path) -> Result<(), std::io::Error> {
    remox_platform::harden_private_file(path)
}

fn atomic_write_string(path: &Path, content: &str, prefix: &str) -> Result<(), std::io::Error> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    restrict_dir_permissions(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    let _ = prefix;
    restrict_file_permissions(tmp.path())?;
    tmp.write_all(content.as_bytes())?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    restrict_file_permissions(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fernet_key_and_roundtrip_match_python_contract() {
        let mut vault = CredentialVault::new();
        vault
            .create_with_salt("test-master-password", vec![1u8; 16])
            .unwrap();
        vault.credentials.push(Credential {
            id: "c1".into(),
            name: "Node".into(),
            username: "ops".into(),
            auth_type: "password".into(),
            password: "secret-value".into(),
            key_file: String::new(),
            key_pass: String::new(),
            notes: String::new(),
            color: "#79c0ff".into(),
        });
        let tok = vault.encrypt_token("inline-secret").unwrap();
        assert!(!tok.contains("inline-secret"));
        assert_eq!(vault.decrypt_token(&tok).unwrap().as_str(), "inline-secret");

        let dir = tempfile::tempdir().unwrap();
        let vpath = dir.path().join("vault.dat");
        vault.save_atomic(&vpath).unwrap();

        let mut reopened = CredentialVault::open_from_path(&vpath).unwrap();
        assert!(reopened.unlock("wrong").is_err());
        reopened.unlock("test-master-password").unwrap();
        assert_eq!(reopened.credentials.len(), 1);
        assert_eq!(reopened.credentials[0].password, "secret-value");
    }

    #[test]
    fn rekey_master_password_roundtrip_and_rejects_wrong_old_password() {
        let mut vault = CredentialVault::new();
        vault
            .create_with_salt("old-master-pw", vec![2u8; 16])
            .unwrap();
        vault.credentials.push(Credential {
            id: "c1".into(),
            name: "Prod".into(),
            username: "admin".into(),
            auth_type: "password".into(),
            password: "pw-1".into(),
            key_file: String::new(),
            key_pass: String::new(),
            notes: String::new(),
            color: "#79c0ff".into(),
        });

        assert!(matches!(
            vault.build_rekeyed("wrong-old", "new-master-pw", vec![3u8; 16]),
            Err(VaultError::WrongPassword)
        ));
        assert!(vault.build_rekeyed("old-master-pw", "   ", vec![3u8; 16]).is_err());

        let mut rekeyed = vault
            .build_rekeyed("old-master-pw", "new-master-pw", vec![3u8; 16])
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let vpath = dir.path().join("vault.dat");
        vault.save_atomic(&vpath).unwrap();
        rekeyed.save_atomic(&vpath).unwrap();

        let mut reopened = CredentialVault::open_from_path(&vpath).unwrap();
        assert!(matches!(
            reopened.unlock("old-master-pw"),
            Err(VaultError::WrongPassword)
        ));
        reopened.unlock("new-master-pw").unwrap();
        assert_eq!(reopened.credentials.len(), 1);
        assert_eq!(reopened.credentials[0].password, "pw-1");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let vmode = fs::metadata(&vpath).unwrap().permissions().mode() & 0o777;
            let bmode = fs::metadata(backup_path(&vpath)).unwrap().permissions().mode() & 0o777;
            assert_eq!(vmode, 0o600);
            assert_eq!(bmode, 0o600);
        }
    }

    #[test]
    fn rejects_iterations_below_minimum_floor() {
        let dir = tempfile::tempdir().unwrap();
        let vpath = dir.path().join("vault.dat");
        let meta = VaultMeta {
            version: 1,
            salt: STANDARD.encode([1u8; 16]),
            iterations: MIN_PBKDF2_ITERS - 1,
            blob: "placeholder".to_string(),
        };
        fs::write(&vpath, serde_json::to_string(&meta).unwrap()).unwrap();
        assert!(matches!(
            CredentialVault::open_from_path(&vpath),
            Err(VaultError::Damaged(_))
        ));
    }
}

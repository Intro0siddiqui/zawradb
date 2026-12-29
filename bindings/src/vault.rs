use std::fmt;
use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use parking_lot::RwLock;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::ZawraDB;

const META_SALT_KEY: &[u8] = b"__vault__:meta:salt";
const META_KDF_KEY: &[u8] = b"__vault__:meta:kdf";
const META_DEK_KEY: &[u8] = b"__vault__:meta:dek";
const META_CANARY_KEY: &[u8] = b"__vault__:meta:canary";
const ENTRY_PREFIX: &[u8] = b"__vault__:entry:";

const RECORD_VERSION: u8 = 1;
const KDF_HEADER_VERSION: u8 = 1;
const KDF_HEADER_LEN: usize = 1 + 4 + 4 + 4; // version + m_cost + t_cost + p_cost
const SALT_LEN: usize = 32;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MIN_CIPHERTEXT_RECORD_LEN: usize = 1 + NONCE_LEN + TAG_LEN;

const CANARY_PLAINTEXT: &[u8] = b"zawra-vault-canary-v1";

/// OWASP-recommended baseline Argon2id interactive parameters:
/// 19 MiB memory, 2 iterations, 1 lane.
const DEFAULT_ARGON2_M_COST_KIB: u32 = 19_456;
const DEFAULT_ARGON2_T_COST: u32 = 2;
const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Argon2id parameters stored with the vault metadata so future parameter
/// upgrades remain backwards-compatible with existing vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
        }
    }
}

impl KdfParams {
    fn encode(&self) -> [u8; KDF_HEADER_LEN] {
        let mut buf = [0u8; KDF_HEADER_LEN];
        buf[0] = KDF_HEADER_VERSION;
        buf[1..5].copy_from_slice(&self.m_cost_kib.to_le_bytes());
        buf[5..9].copy_from_slice(&self.t_cost.to_le_bytes());
        buf[9..13].copy_from_slice(&self.p_cost.to_le_bytes());
        buf
    }

    fn decode(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != KDF_HEADER_LEN || bytes[0] != KDF_HEADER_VERSION {
            return Err(VaultError::CorruptedData);
        }
        let m_cost_kib = u32::from_le_bytes(
            bytes[1..5]
                .try_into()
                .map_err(|_| VaultError::CorruptedData)?,
        );
        let t_cost = u32::from_le_bytes(
            bytes[5..9]
                .try_into()
                .map_err(|_| VaultError::CorruptedData)?,
        );
        let p_cost = u32::from_le_bytes(
            bytes[9..13]
                .try_into()
                .map_err(|_| VaultError::CorruptedData)?,
        );
        if m_cost_kib == 0 || t_cost == 0 || p_cost == 0 {
            return Err(VaultError::CorruptedData);
        }
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    Locked,
    InvalidPassphrase,
    CorruptedData,
    TamperedOrAuthFailed,
    InvalidArgument,
    DbError(String),
    IoError(String),
}

impl VaultError {
    /// Stable negative C ABI error code matching `zawra_vault_*` functions.
    pub fn to_error_code(&self) -> i32 {
        match self {
            VaultError::InvalidArgument => -1,
            VaultError::Locked => -2,
            VaultError::InvalidPassphrase => -3,
            VaultError::CorruptedData => -4,
            VaultError::TamperedOrAuthFailed => -5,
            VaultError::DbError(_) => -6,
            VaultError::IoError(_) => -7,
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Locked => write!(f, "Vault is locked"),
            VaultError::InvalidPassphrase => write!(f, "Invalid passphrase"),
            VaultError::CorruptedData => write!(f, "Vault metadata or record is corrupted"),
            VaultError::TamperedOrAuthFailed => {
                write!(f, "Vault entry authentication failed (tampered or wrong AAD)")
            }
            VaultError::InvalidArgument => write!(f, "Invalid argument"),
            VaultError::DbError(msg) => write!(f, "Database error: {}", msg),
            VaultError::IoError(msg) => write!(f, "I/O error: {}", msg),
        }
    }
}

impl std::error::Error for VaultError {}

/// Cross-platform pure-Rust encrypted credential vault backed by ZawraDB's
/// storage engine (`binarystore`).
///
/// Uses a two-tier key hierarchy:
/// - **KEK** (Key Encryption Key): derived from the user passphrase and a random
///   32-byte salt via Argon2id.
/// - **DEK** (Data Encryption Key): random 32-byte key wrapped with XChaCha20-Poly1305
///   under the KEK. All entries are encrypted with XChaCha20-Poly1305 under the DEK
///   with a fresh 24-byte random nonce per write and length-prefixed `(namespace, key)` AAD.
///
/// Rotating the passphrase only re-wraps the DEK with a fresh salt and KEK.
pub struct Vault {
    db: ZawraDB,
    kdf_params: KdfParams,
    dek: RwLock<Option<Zeroizing<[u8; KEY_LEN]>>>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.lock();
    }
}

impl Vault {
    /// Open or create a credential vault at `db_path` using default Argon2id parameters.
    ///
    /// On Unix, directory permissions are restricted to `0o700` and file permissions
    /// to `0o600`.
    pub fn open<P: AsRef<Path>>(db_path: P) -> Result<Self, VaultError> {
        Self::open_with_kdf(db_path, KdfParams::default())
    }

    /// Open or create a credential vault with custom Argon2id parameters.
    /// Primarily intended for unit tests requiring fast key derivation.
    pub fn open_with_kdf<P: AsRef<Path>>(
        db_path: P,
        kdf_params: KdfParams,
    ) -> Result<Self, VaultError> {
        let path = db_path.as_ref();
        if path.as_os_str().is_empty() {
            return Err(VaultError::InvalidArgument);
        }

        if !path.exists() {
            fs::create_dir_all(path)
                .map_err(|e| VaultError::IoError(format!("create_dir_all {:?}: {}", path, e)))?;
        }

        restrict_dir_permissions(path)?;

        let db = ZawraDB::open(path)
            .map_err(|e| VaultError::DbError(format!("ZawraDB::open {:?}: {}", path, e)))?;

        restrict_tree_permissions(path)?;

        Ok(Self {
            db,
            kdf_params,
            dek: RwLock::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn open_for_test<P: AsRef<Path>>(db_path: P) -> Result<Self, VaultError> {
        Self::open_with_kdf(
            db_path,
            KdfParams {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 1,
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn raw_db(&self) -> &ZawraDB {
        &self.db
    }

    /// Unlock the vault with `passphrase`.
    ///
    /// On first use (when no vault metadata exists), generates a fresh 32-byte salt
    /// and random 32-byte DEK, wraps the DEK with the Argon2id-derived KEK, writes
    /// an encrypted canary under the DEK, and flushes to storage.
    ///
    /// On subsequent calls, derives the KEK from the stored salt & KDF parameters,
    /// unwraps the DEK (returning `VaultError::InvalidPassphrase` on failure), and
    /// verifies the canary.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<(), VaultError> {
        let store = self.db.binarystore();

        let salt_opt = store
            .get(META_SALT_KEY)
            .map_err(|e| VaultError::DbError(format!("get salt: {}", e)))?;
        let kdf_opt = store
            .get(META_KDF_KEY)
            .map_err(|e| VaultError::DbError(format!("get kdf params: {}", e)))?;
        let dek_opt = store
            .get(META_DEK_KEY)
            .map_err(|e| VaultError::DbError(format!("get wrapped dek: {}", e)))?;
        let canary_opt = store
            .get(META_CANARY_KEY)
            .map_err(|e| VaultError::DbError(format!("get canary: {}", e)))?;

        match (salt_opt, kdf_opt, dek_opt, canary_opt) {
            (None, None, None, None) => {
                // First-time initialization.
                let mut salt = [0u8; SALT_LEN];
                OsRng.fill_bytes(&mut salt);

                let mut raw_dek = Zeroizing::new([0u8; KEY_LEN]);
                OsRng.fill_bytes(&mut *raw_dek);

                let kek = derive_kek(passphrase, &salt, self.kdf_params)?;
                let wrapped_dek = aead_encrypt(&kek, &*raw_dek, META_DEK_KEY)?;
                let wrapped_canary = aead_encrypt(&raw_dek, CANARY_PLAINTEXT, META_CANARY_KEY)?;

                store
                    .put(META_SALT_KEY.to_vec(), salt.to_vec())
                    .map_err(|e| VaultError::DbError(format!("put salt: {}", e)))?;
                store
                    .put(META_KDF_KEY.to_vec(), self.kdf_params.encode().to_vec())
                    .map_err(|e| VaultError::DbError(format!("put kdf params: {}", e)))?;
                store
                    .put(META_DEK_KEY.to_vec(), wrapped_dek)
                    .map_err(|e| VaultError::DbError(format!("put wrapped dek: {}", e)))?;
                store
                    .put(META_CANARY_KEY.to_vec(), wrapped_canary)
                    .map_err(|e| VaultError::DbError(format!("put canary: {}", e)))?;

                self.db
                    .flush()
                    .map_err(|e| VaultError::DbError(format!("flush vault init: {}", e)))?;

                *self.dek.write() = Some(raw_dek);
                Ok(())
            }
            (Some(salt), Some(kdf_bytes), Some(wrapped_dek), Some(wrapped_canary)) => {
                if salt.len() != SALT_LEN {
                    return Err(VaultError::CorruptedData);
                }
                let kdf = KdfParams::decode(&kdf_bytes)?;
                let kek = derive_kek(passphrase, &salt, kdf)?;

                let dek_vec = aead_decrypt(&kek, &wrapped_dek, META_DEK_KEY)
                    .map_err(|err| match err {
                        VaultError::TamperedOrAuthFailed => VaultError::InvalidPassphrase,
                        other => other,
                    })?;
                if dek_vec.len() != KEY_LEN {
                    return Err(VaultError::CorruptedData);
                }

                let mut raw_dek = Zeroizing::new([0u8; KEY_LEN]);
                raw_dek.copy_from_slice(&dek_vec);

                let canary_plain = aead_decrypt(&raw_dek, &wrapped_canary, META_CANARY_KEY)
                    .map_err(|_| VaultError::CorruptedData)?;
                if canary_plain.as_slice() != CANARY_PLAINTEXT {
                    return Err(VaultError::CorruptedData);
                }

                *self.dek.write() = Some(raw_dek);
                Ok(())
            }
            _ => Err(VaultError::CorruptedData),
        }
    }

    /// Zeroize the in-memory DEK and mark the vault as locked.
    pub fn lock(&self) {
        let mut guard = self.dek.write();
        *guard = None;
    }

    /// Returns `true` if the vault is currently unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.dek.read().is_some()
    }

    /// Rotate the vault passphrase by verifying `old_passphrase`, deriving a new KEK
    /// with a fresh 32-byte salt, and re-wrapping the existing DEK.
    pub fn change_passphrase(
        &self,
        old_passphrase: &[u8],
        new_passphrase: &[u8],
    ) -> Result<(), VaultError> {
        let store = self.db.binarystore();

        let salt = store
            .get(META_SALT_KEY)
            .map_err(|e| VaultError::DbError(format!("get salt: {}", e)))?
            .ok_or(VaultError::CorruptedData)?;
        let kdf_bytes = store
            .get(META_KDF_KEY)
            .map_err(|e| VaultError::DbError(format!("get kdf params: {}", e)))?
            .ok_or(VaultError::CorruptedData)?;
        let wrapped_dek = store
            .get(META_DEK_KEY)
            .map_err(|e| VaultError::DbError(format!("get wrapped dek: {}", e)))?
            .ok_or(VaultError::CorruptedData)?;
        let wrapped_canary = store
            .get(META_CANARY_KEY)
            .map_err(|e| VaultError::DbError(format!("get canary: {}", e)))?
            .ok_or(VaultError::CorruptedData)?;

        if salt.len() != SALT_LEN {
            return Err(VaultError::CorruptedData);
        }

        let old_kdf = KdfParams::decode(&kdf_bytes)?;
        let old_kek = derive_kek(old_passphrase, &salt, old_kdf)?;
        let dek_vec = aead_decrypt(&old_kek, &wrapped_dek, META_DEK_KEY).map_err(|err| match err {
            VaultError::TamperedOrAuthFailed => VaultError::InvalidPassphrase,
            other => other,
        })?;
        if dek_vec.len() != KEY_LEN {
            return Err(VaultError::CorruptedData);
        }

        let mut raw_dek = Zeroizing::new([0u8; KEY_LEN]);
        raw_dek.copy_from_slice(&dek_vec);

        let canary_plain = aead_decrypt(&raw_dek, &wrapped_canary, META_CANARY_KEY)
            .map_err(|_| VaultError::CorruptedData)?;
        if canary_plain.as_slice() != CANARY_PLAINTEXT {
            return Err(VaultError::CorruptedData);
        }

        let mut new_salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut new_salt);

        let new_kek = derive_kek(new_passphrase, &new_salt, self.kdf_params)?;
        let new_wrapped_dek = aead_encrypt(&new_kek, &*raw_dek, META_DEK_KEY)?;

        store
            .put(META_SALT_KEY.to_vec(), new_salt.to_vec())
            .map_err(|e| VaultError::DbError(format!("put new salt: {}", e)))?;
        store
            .put(META_KDF_KEY.to_vec(), self.kdf_params.encode().to_vec())
            .map_err(|e| VaultError::DbError(format!("put new kdf params: {}", e)))?;
        store
            .put(META_DEK_KEY.to_vec(), new_wrapped_dek)
            .map_err(|e| VaultError::DbError(format!("put new wrapped dek: {}", e)))?;

        self.db
            .flush()
            .map_err(|e| VaultError::DbError(format!("flush passphrase rotation: {}", e)))?;

        Ok(())
    }

    /// Encrypt and store `secret` under `(namespace, key)`.
    ///
    /// Uses a fresh 24-byte random nonce and authenticates `(namespace, key)` as AAD.
    pub fn set(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<(), VaultError> {
        validate_ns_key(namespace, key)?;
        let guard = self.dek.read();
        let dek = guard.as_ref().ok_or(VaultError::Locked)?;

        let entry_key = encode_entry_key(namespace, key);
        let aad = encode_aad(namespace, key);
        let record = aead_encrypt(dek, secret, &aad)?;

        self.db
            .binarystore()
            .put(entry_key, record)
            .map_err(|e| VaultError::DbError(format!("put entry: {}", e)))?;
        self.db
            .flush()
            .map_err(|e| VaultError::DbError(format!("flush entry: {}", e)))?;

        Ok(())
    }

    /// Retrieve and decrypt the secret stored under `(namespace, key)`.
    ///
    /// Returns `Ok(None)` if no entry exists. Returns `VaultError::TamperedOrAuthFailed`
    /// if the ciphertext or tag has been modified or moved from another key.
    pub fn get(&self, namespace: &str, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        validate_ns_key(namespace, key)?;
        let guard = self.dek.read();
        let dek = guard.as_ref().ok_or(VaultError::Locked)?;

        let entry_key = encode_entry_key(namespace, key);
        let record_opt = self
            .db
            .binarystore()
            .get(&entry_key)
            .map_err(|e| VaultError::DbError(format!("get entry: {}", e)))?;

        let Some(record) = record_opt else {
            return Ok(None);
        };

        let aad = encode_aad(namespace, key);
        let plaintext = aead_decrypt(dek, &record, &aad)?;
        Ok(Some(plaintext))
    }

    /// Delete the entry stored under `(namespace, key)`.
    ///
    /// Returns `Ok(true)` if the entry existed and was deleted, `Ok(false)` otherwise.
    pub fn delete(&self, namespace: &str, key: &str) -> Result<bool, VaultError> {
        validate_ns_key(namespace, key)?;
        let guard = self.dek.read();
        if guard.is_none() {
            return Err(VaultError::Locked);
        }

        let entry_key = encode_entry_key(namespace, key);
        let existed = self
            .db
            .binarystore()
            .get(&entry_key)
            .map_err(|e| VaultError::DbError(format!("check entry existence: {}", e)))?
            .is_some();

        if existed {
            self.db
                .binarystore()
                .delete(&entry_key)
                .map_err(|e| VaultError::DbError(format!("delete entry: {}", e)))?;
            self.db
                .flush()
                .map_err(|e| VaultError::DbError(format!("flush delete: {}", e)))?;
        }

        Ok(existed)
    }

    /// List all key names present in `namespace`.
    pub fn list_keys(&self, namespace: &str) -> Result<Vec<String>, VaultError> {
        validate_namespace(namespace)?;
        let guard = self.dek.read();
        if guard.is_none() {
            return Err(VaultError::Locked);
        }

        let prefix = encode_namespace_prefix(namespace);
        let entries = self
            .db
            .binarystore()
            .scan_prefix(&prefix)
            .map_err(|e| VaultError::DbError(format!("scan namespace prefix: {}", e)))?;

        let mut keys = Vec::with_capacity(entries.len());
        for (raw_key, _) in entries {
            if let Some(suffix) = raw_key.strip_prefix(prefix.as_slice()) {
                let key = String::from_utf8(suffix.to_vec())
                    .map_err(|_| VaultError::CorruptedData)?;
                keys.push(key);
            }
        }
        keys.sort();
        Ok(keys)
    }
}

fn validate_namespace(namespace: &str) -> Result<(), VaultError> {
    if namespace.is_empty() || namespace.as_bytes().contains(&0) {
        return Err(VaultError::InvalidArgument);
    }
    Ok(())
}

fn validate_ns_key(namespace: &str, key: &str) -> Result<(), VaultError> {
    validate_namespace(namespace)?;
    if key.is_empty() || key.as_bytes().contains(&0) {
        return Err(VaultError::InvalidArgument);
    }
    Ok(())
}

pub(crate) fn encode_namespace_prefix(namespace: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENTRY_PREFIX.len() + namespace.len() + 1);
    out.extend_from_slice(ENTRY_PREFIX);
    out.extend_from_slice(namespace.as_bytes());
    out.push(0);
    out
}

pub(crate) fn encode_entry_key(namespace: &str, key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENTRY_PREFIX.len() + namespace.len() + 1 + key.len());
    out.extend_from_slice(ENTRY_PREFIX);
    out.extend_from_slice(namespace.as_bytes());
    out.push(0);
    out.extend_from_slice(key.as_bytes());
    out
}

fn encode_aad(namespace: &str, key: &str) -> Vec<u8> {
    let ns_bytes = namespace.as_bytes();
    let key_bytes = key.as_bytes();
    let mut aad = Vec::with_capacity(4 + ns_bytes.len() + 4 + key_bytes.len());
    aad.extend_from_slice(&(ns_bytes.len() as u32).to_le_bytes());
    aad.extend_from_slice(ns_bytes);
    aad.extend_from_slice(&(key_bytes.len() as u32).to_le_bytes());
    aad.extend_from_slice(key_bytes);
    aad
}

fn derive_kek(
    passphrase: &[u8],
    salt: &[u8],
    kdf: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|_| VaultError::CorruptedData)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| VaultError::IoError(format!("Argon2id derivation failed: {}", e)))?;
    Ok(key)
}

fn aead_encrypt(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VaultError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::IoError("XChaCha20-Poly1305 encryption failed".to_string()))?;

    let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    out.push(RECORD_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn aead_decrypt(
    key: &[u8; KEY_LEN],
    record: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if record.len() < MIN_CIPHERTEXT_RECORD_LEN {
        return Err(VaultError::CorruptedData);
    }
    if record[0] != RECORD_VERSION {
        return Err(VaultError::CorruptedData);
    }

    let nonce = XNonce::from_slice(&record[1..1 + NONCE_LEN]);
    let ciphertext = &record[1 + NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::TamperedOrAuthFailed)?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| VaultError::IoError(format!("metadata {:?}: {}", path, e)))?
        .permissions();
    perms.set_mode(0o700);
    fs::set_permissions(path, perms)
        .map_err(|e| VaultError::IoError(format!("set_permissions 0700 {:?}: {}", path, e)))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_dir_permissions(path: &Path) -> Result<(), VaultError> {
    Err(VaultError::IoError(format!(
        "owner-only ACL enforcement is not implemented on this platform for {:?}",
        path
    )))
}

#[cfg(unix)]
fn restrict_tree_permissions(root: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    for entry in fs::read_dir(root)
        .map_err(|e| VaultError::IoError(format!("read_dir {:?}: {}", root, e)))?
    {
        let entry =
            entry.map_err(|e| VaultError::IoError(format!("read_dir entry {:?}: {}", root, e)))?;
        let entry_path = entry.path();
        let meta = fs::metadata(&entry_path)
            .map_err(|e| VaultError::IoError(format!("metadata {:?}: {}", entry_path, e)))?;
        if meta.is_dir() {
            let mut perms = meta.permissions();
            perms.set_mode(0o700);
            fs::set_permissions(&entry_path, perms).map_err(|e| {
                VaultError::IoError(format!("set_permissions 0700 {:?}: {}", entry_path, e))
            })?;
            restrict_tree_permissions(&entry_path)?;
        } else if meta.is_file() {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&entry_path, perms).map_err(|e| {
                VaultError::IoError(format!("set_permissions 0600 {:?}: {}", entry_path, e))
            })?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_tree_permissions(root: &Path) -> Result<(), VaultError> {
    Err(VaultError::IoError(format!(
        "recursive owner-only ACL enforcement is not implemented on this platform for {:?}",
        root
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_init_persist_reopen_and_wrong_passphrase() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault_db");

        {
            let vault = Vault::open_for_test(&db_path).unwrap();
            assert!(!vault.is_unlocked());
            vault.unlock(b"correct-horse-battery-staple").unwrap();
            assert!(vault.is_unlocked());
            vault.set("https://example.com", "alice", b"s3cr3t!").unwrap();
        }

        // Reopen and verify wrong passphrase fails loudly.
        {
            let vault = Vault::open_for_test(&db_path).unwrap();
            assert!(!vault.is_unlocked());
            let err = vault.unlock(b"wrong-passphrase").unwrap_err();
            assert_eq!(err, VaultError::InvalidPassphrase);
            assert!(!vault.is_unlocked());

            vault.unlock(b"correct-horse-battery-staple").unwrap();
            assert!(vault.is_unlocked());
            let val = vault.get("https://example.com", "alice").unwrap().unwrap();
            assert_eq!(val.as_slice(), b"s3cr3t!");
        }
    }

    #[test]
    fn test_lock_prevents_operations() {
        let dir = tempdir().unwrap();
        let vault = Vault::open_for_test(dir.path().join("vault_db")).unwrap();

        assert_eq!(vault.set("ns", "k", b"v").unwrap_err(), VaultError::Locked);
        assert_eq!(vault.get("ns", "k").unwrap_err(), VaultError::Locked);
        assert_eq!(vault.delete("ns", "k").unwrap_err(), VaultError::Locked);
        assert_eq!(vault.list_keys("ns").unwrap_err(), VaultError::Locked);

        vault.unlock(b"pw").unwrap();
        vault.set("ns", "k", b"v").unwrap();
        vault.lock();
        assert!(!vault.is_unlocked());

        assert_eq!(vault.set("ns", "k", b"v2").unwrap_err(), VaultError::Locked);
        assert_eq!(vault.get("ns", "k").unwrap_err(), VaultError::Locked);
        assert_eq!(vault.delete("ns", "k").unwrap_err(), VaultError::Locked);
        assert_eq!(vault.list_keys("ns").unwrap_err(), VaultError::Locked);
    }

    #[test]
    fn test_crud_namespace_isolation_overwrite_fresh_nonce_delete() {
        let dir = tempdir().unwrap();
        let vault = Vault::open_for_test(dir.path().join("vault_db")).unwrap();
        vault.unlock(b"pw").unwrap();

        assert!(vault.get("origin_a", "user").unwrap().is_none());
        assert_eq!(vault.delete("origin_a", "user").unwrap(), false);

        vault.set("origin_a", "user", b"pass_a1").unwrap();
        vault.set("origin_a", "token", b"tok_a").unwrap();
        vault.set("origin_b", "user", b"pass_b").unwrap();

        assert_eq!(
            vault.get("origin_a", "user").unwrap().unwrap().as_slice(),
            b"pass_a1"
        );
        assert_eq!(
            vault.get("origin_b", "user").unwrap().unwrap().as_slice(),
            b"pass_b"
        );

        let keys_a = vault.list_keys("origin_a").unwrap();
        assert_eq!(keys_a, vec!["token".to_string(), "user".to_string()]);
        let keys_b = vault.list_keys("origin_b").unwrap();
        assert_eq!(keys_b, vec!["user".to_string()]);
        assert!(vault.list_keys("origin_c").unwrap().is_empty());

        // Overwrite produces a fresh random 24-byte nonce.
        let raw_key = encode_entry_key("origin_a", "user");
        let rec1 = vault.raw_db().binarystore().get(&raw_key).unwrap().unwrap();
        vault.set("origin_a", "user", b"pass_a1").unwrap();
        let rec2 = vault.raw_db().binarystore().get(&raw_key).unwrap().unwrap();
        assert_ne!(&rec1[1..1 + NONCE_LEN], &rec2[1..1 + NONCE_LEN]);
        assert_ne!(rec1, rec2);

        // Delete removes only the targeted entry.
        assert_eq!(vault.delete("origin_a", "user").unwrap(), true);
        assert_eq!(vault.delete("origin_a", "user").unwrap(), false);
        assert!(vault.get("origin_a", "user").unwrap().is_none());
        assert_eq!(
            vault.get("origin_a", "token").unwrap().unwrap().as_slice(),
            b"tok_a"
        );
        assert_eq!(
            vault.get("origin_b", "user").unwrap().unwrap().as_slice(),
            b"pass_b"
        );
    }

    #[test]
    fn test_change_passphrase_rotates_and_invalidates_old() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault_db");

        {
            let vault = Vault::open_for_test(&db_path).unwrap();
            vault.unlock(b"old-pass").unwrap();
            vault.set("site", "u1", b"secret-1").unwrap();
            vault.set("site", "u2", b"secret-2").unwrap();

            assert_eq!(
                vault.change_passphrase(b"wrong-old", b"new-pass").unwrap_err(),
                VaultError::InvalidPassphrase
            );

            vault.change_passphrase(b"old-pass", b"new-pass").unwrap();
        }

        // Reopen: old passphrase must fail, new passphrase must unlock all existing entries.
        {
            let vault = Vault::open_for_test(&db_path).unwrap();
            assert_eq!(
                vault.unlock(b"old-pass").unwrap_err(),
                VaultError::InvalidPassphrase
            );
            vault.unlock(b"new-pass").unwrap();
            assert_eq!(
                vault.get("site", "u1").unwrap().unwrap().as_slice(),
                b"secret-1"
            );
            assert_eq!(
                vault.get("site", "u2").unwrap().unwrap().as_slice(),
                b"secret-2"
            );
        }
    }

    #[test]
    fn test_tamper_detection_bitflip_and_key_swap() {
        let dir = tempdir().unwrap();
        let vault = Vault::open_for_test(dir.path().join("vault_db")).unwrap();
        vault.unlock(b"pw").unwrap();
        vault.set("https://a.example", "k1", b"secret-one").unwrap();
        vault.set("https://b.example", "k2", b"secret-two").unwrap();

        // 1. Bit-flip inside stored ciphertext must fail AEAD auth.
        let key1 = encode_entry_key("https://a.example", "k1");
        let mut rec1 = vault.raw_db().binarystore().get(&key1).unwrap().unwrap();
        let last_idx = rec1.len() - 1;
        rec1[last_idx] ^= 0x01;
        vault.raw_db().binarystore().put(key1.clone(), rec1).unwrap();

        assert_eq!(
            vault.get("https://a.example", "k1").unwrap_err(),
            VaultError::TamperedOrAuthFailed
        );

        // 2. Copying valid ciphertext from (b, k2) to (a, k1) must fail AAD binding.
        let key2 = encode_entry_key("https://b.example", "k2");
        let rec2 = vault.raw_db().binarystore().get(&key2).unwrap().unwrap();
        vault.raw_db().binarystore().put(key1, rec2).unwrap();

        assert_eq!(
            vault.get("https://a.example", "k1").unwrap_err(),
            VaultError::TamperedOrAuthFailed
        );
        // Original entry remains valid under its own (ns, key) AAD.
        assert_eq!(
            vault.get("https://b.example", "k2").unwrap().unwrap().as_slice(),
            b"secret-two"
        );
    }

    #[test]
    fn test_invalid_arguments_rejected() {
        let dir = tempdir().unwrap();
        let vault = Vault::open_for_test(dir.path().join("vault_db")).unwrap();
        vault.unlock(b"pw").unwrap();

        assert_eq!(vault.set("", "k", b"v").unwrap_err(), VaultError::InvalidArgument);
        assert_eq!(vault.set("ns", "", b"v").unwrap_err(), VaultError::InvalidArgument);
        assert_eq!(vault.set("n\0s", "k", b"v").unwrap_err(), VaultError::InvalidArgument);
        assert_eq!(vault.set("ns", "k\0", b"v").unwrap_err(), VaultError::InvalidArgument);
        assert_eq!(vault.list_keys("").unwrap_err(), VaultError::InvalidArgument);
        assert_eq!(vault.list_keys("a\0b").unwrap_err(), VaultError::InvalidArgument);
    }

    #[cfg(unix)]
    #[test]
    fn test_unix_permissions_restricted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault_perms");
        let vault = Vault::open_for_test(&db_path).unwrap();
        vault.unlock(b"pw").unwrap();

        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}

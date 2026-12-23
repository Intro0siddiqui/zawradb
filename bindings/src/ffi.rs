use crate::ZawraDB;
use crate::HistoryEntry;
use crate::LocalStoreEntry;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

#[no_mangle]
pub extern "C" fn zawradb_open(path: *const c_char) -> *mut ZawraDB {
    if path.is_null() { return ptr::null_mut(); }
    let c_str = unsafe { CStr::from_ptr(path) };
    let path_str = match c_str.to_str() {
        Ok(s) => s,
        Err(_) => return ptr::null_mut(),
    };

    match ZawraDB::open(path_str) {
        Ok(db) => Box::into_raw(Box::new(db)),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn zawradb_close(db: *mut ZawraDB) {
    if !db.is_null() {
        unsafe { drop(Box::from_raw(db)) };
    }
}

#[no_mangle]
pub extern "C" fn zawradb_history_insert(
    db: *mut ZawraDB,
    url: *const c_char,
    title: *const c_char,
    visit_count: u32
) -> c_int {
    if db.is_null() || url.is_null() || title.is_null() { return -1; }
    let db = unsafe { &*db };

    let url_str = unsafe { CStr::from_ptr(url) }.to_string_lossy().into_owned();
    let title_str = unsafe { CStr::from_ptr(title) }.to_string_lossy().into_owned();

    let url_hash = calculate_hash(&url_str);
    let entry = HistoryEntry {
        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis(),
        url: url_str,
        url_hash,
        title: title_str,
        visit_count,
    };

    match db.history().insert(&entry) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn zawradb_history_insert_with_ttl(
    db: *mut ZawraDB,
    url: *const c_char,
    title: *const c_char,
    visit_count: u32,
    ttl_ms: u64
) -> c_int {
    if db.is_null() || url.is_null() || title.is_null() { return -1; }
    let db = unsafe { &*db };

    let url_str = unsafe { CStr::from_ptr(url) }.to_string_lossy().into_owned();
    let title_str = unsafe { CStr::from_ptr(title) }.to_string_lossy().into_owned();

    let url_hash = calculate_hash(&url_str);
    let entry = HistoryEntry {
        timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis(),
        url: url_str,
        url_hash,
        title: title_str,
        visit_count,
    };

    match db.history().insert_with_ttl(&entry, ttl_ms) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn zawradb_history_increment(
    db: *mut ZawraDB,
    url_hash_low: u64,
    url_hash_high: u64,
    delta: i64
) -> c_int {
    if db.is_null() { return -1; }
    let db = unsafe { &*db };

    let url_hash = ((url_hash_high as u128) << 64) | (url_hash_low as u128);

    match db.history().increment(url_hash, delta) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn zawradb_history_get_title(
    db: *mut ZawraDB,
    url_hash_low: u64,
    url_hash_high: u64
) -> *mut c_char {
    if db.is_null() { return ptr::null_mut(); }
    let db = unsafe { &*db };

    let url_hash = ((url_hash_high as u128) << 64) | (url_hash_low as u128);

    match db.history().get(url_hash) {
        Ok(Some(entry)) => {
            CString::new(entry.title).unwrap().into_raw()
        },
        _ => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn zawradb_free_string(s: *mut c_char) {
    if !s.is_null() {
        unsafe { let _ = CString::from_raw(s); };
    }
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Query the history table and return recent entries as a JSON string.
///
/// Format: `[{"title":"...","url":"...","visit_time":12345}, ...]`
/// Writes up to `out_max_len` bytes into `out_json_buf` (NUL-terminated).
/// Returns the number of bytes written (excluding NUL).
#[no_mangle]
pub extern "C" fn zawradb_get_recent_history(
    db: *mut ZawraDB,
    limit: u32,
    out_json_buf: *mut u8,
    out_max_len: usize,
) -> usize {
    if db.is_null() || out_json_buf.is_null() || out_max_len == 0 {
        return 0;
    }
    let db = unsafe { &*db };
    let entries = match db.history().hot_search("", limit as usize) {
        Ok(e) => e,
        Err(_) => Vec::new(),
    };

    let mut json = String::from("[");
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&format!(
            "{{\"title\":{},\"url\":{},\"visit_time\":{}}}",
            escape_json_str(&entry.title),
            escape_json_str(&entry.url),
            entry.timestamp
        ));
    }
    json.push(']');

    let bytes = json.as_bytes();
    let write_len = bytes.len().min(out_max_len - 1);
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out_json_buf, write_len);
        *out_json_buf.add(write_len) = 0;
    }
    write_len
}

#[no_mangle]
pub extern "C" fn zawradb_localstore_insert(
    db: *mut ZawraDB,
    origin: *const c_char,
    key: *const c_char,
    value: *const c_char,
) -> c_int {
    if db.is_null() || origin.is_null() || key.is_null() || value.is_null() { return -1; }
    let db = unsafe { &*db };
    let origin_str = unsafe { CStr::from_ptr(origin) }.to_string_lossy().into_owned();
    let key_str = unsafe { CStr::from_ptr(key) }.to_string_lossy().into_owned();
    let value_str = unsafe { CStr::from_ptr(value) }.to_string_lossy().into_owned();

    let origin_hash = calculate_hash(&origin_str);
    let entry = LocalStoreEntry {
        origin_hash,
        key: key_str,
        value: value_str,
    };

    match db.localstore().insert(&entry) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn zawradb_localstore_get(
    db: *mut ZawraDB,
    origin: *const c_char,
    key: *const c_char,
) -> *mut c_char {
    if db.is_null() || origin.is_null() || key.is_null() { return ptr::null_mut(); }
    let db = unsafe { &*db };
    let origin_str = unsafe { CStr::from_ptr(origin) }.to_string_lossy().into_owned();
    let key_str = unsafe { CStr::from_ptr(key) }.to_string_lossy().into_owned();

    let origin_hash = calculate_hash(&origin_str);
    match db.localstore().get_by_origin(origin_hash) {
        Ok(entries) => {
            for entry in entries {
                if entry.key == key_str {
                    return CString::new(entry.value).unwrap().into_raw();
                }
            }
            ptr::null_mut()
        }
        _ => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn zawradb_localstore_remove(
    db: *mut ZawraDB,
    origin: *const c_char,
    key: *const c_char,
) -> c_int {
    if db.is_null() || origin.is_null() || key.is_null() { return -1; }
    let db = unsafe { &*db };
    let origin_str = unsafe { CStr::from_ptr(origin) }.to_string_lossy().into_owned();
    let key_str = unsafe { CStr::from_ptr(key) }.to_string_lossy().into_owned();
    let origin_hash = calculate_hash(&origin_str);

    let current_mode = db.localstore().container.switcher.current_mode.read();
    let key_bytes = match bincode::serialize(&(origin_hash, &key_str)) {
        Ok(k) => k,
        Err(_) => return -1,
    };

    match &*current_mode {
        crate::core::modes::CurrentMode::Persistent(pm) => {
            let _ = pm.localstore.delete(key_bytes);
        }
        crate::core::modes::CurrentMode::Ultra(um) => {
            um.localstore.delete(&key_bytes);
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn zawradb_localstore_clear(
    db: *mut ZawraDB,
    origin: *const c_char,
) -> c_int {
    if db.is_null() || origin.is_null() { return -1; }
    let db = unsafe { &*db };
    let origin_str = unsafe { CStr::from_ptr(origin) }.to_string_lossy().into_owned();
    let origin_hash = calculate_hash(&origin_str);

    let current_mode = db.localstore().container.switcher.current_mode.read();
    match db.localstore().get_by_origin(origin_hash) {
        Ok(entries) => {
            for entry in entries {
                let key_bytes = bincode::serialize(&(origin_hash, &entry.key)).unwrap();
                match &*current_mode {
                    crate::core::modes::CurrentMode::Persistent(pm) => {
                        let _ = pm.localstore.delete(key_bytes);
                    }
                    crate::core::modes::CurrentMode::Ultra(um) => {
                        um.localstore.delete(&key_bytes);
                    }
                }
            }
            0
        }
        _ => -1,
    }
}

#[no_mangle]
pub extern "C" fn zawradb_localstore_get_all(
    db: *mut ZawraDB,
    origin: *const c_char,
    callback: extern "C" fn(*const c_char, *const c_char, *mut std::ffi::c_void),
    user_data: *mut std::ffi::c_void,
) -> c_int {
    if db.is_null() || origin.is_null() { return -1; }
    let db = unsafe { &*db };
    let origin_str = unsafe { CStr::from_ptr(origin) }.to_string_lossy().into_owned();
    let origin_hash = calculate_hash(&origin_str);

    match db.localstore().get_by_origin(origin_hash) {
        Ok(entries) => {
            for entry in entries {
                let k_c = CString::new(entry.key).unwrap();
                let v_c = CString::new(entry.value).unwrap();
                callback(k_c.as_ptr(), v_c.as_ptr(), user_data);
            }
            0
        }
        _ => -1,
    }
}

#[no_mangle]
pub extern "C" fn zawradb_settings_set(
    db: *mut ZawraDB,
    key: *const c_char,
    value: *const c_char,
) -> c_int {
    if db.is_null() || key.is_null() || value.is_null() { return -1; }
    let db = unsafe { &*db };
    let key_str = unsafe { CStr::from_ptr(key) }.to_string_lossy();
    let value_str = unsafe { CStr::from_ptr(value) }.to_string_lossy();

    match db.settings().set(&key_str, &value_str) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn zawradb_settings_get(
    db: *mut ZawraDB,
    key: *const c_char,
) -> *mut c_char {
    if db.is_null() || key.is_null() { return ptr::null_mut(); }
    let db = unsafe { &*db };
    let key_str = unsafe { CStr::from_ptr(key) }.to_string_lossy();

    match db.settings().get(&key_str) {
        Ok(Some(val)) => CString::new(val).unwrap().into_raw(),
        _ => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn zawradb_settings_remove(
    db: *mut ZawraDB,
    key: *const c_char,
) -> c_int {
    if db.is_null() || key.is_null() { return -1; }
    let db = unsafe { &*db };
    let key_bytes = unsafe { CStr::from_ptr(key) }.to_bytes().to_vec();

    let current_mode = db.settings().container.switcher.current_mode.read();
    match &*current_mode {
        crate::core::modes::CurrentMode::Persistent(pm) => {
            let _ = pm.settings.delete(key_bytes);
        }
        crate::core::modes::CurrentMode::Ultra(um) => {
            um.settings.delete(&key_bytes);
        }
    }
    0
}

pub(crate) fn calculate_hash(s: &str) -> u128 {
    let mut hash: u128 = 0x6c62272e07bb014262b821756295c58d;
    for byte in s.bytes() {
        hash = hash ^ (byte as u128);
        hash = hash.wrapping_mul(0x1000000000000000000013B);
    }
    hash
}

// ============================================================================
// Encrypted Credential Vault C ABI
// ============================================================================

use crate::vault::{Vault, VaultError};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

/// Opaque C handle for [`Vault`].
pub struct ZawraVault {
    inner: Vault,
}

const VAULT_ERR_INVALID_ARG: i32 = -1;
const VAULT_ERR_PANIC: i32 = -99;

unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(VAULT_ERR_INVALID_ARG);
    }
    Ok(std::slice::from_raw_parts(ptr, len))
}

unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a str, i32> {
    let bytes = slice_from_raw(ptr, len)?;
    std::str::from_utf8(bytes).map_err(|_| VAULT_ERR_INVALID_ARG)
}

fn map_vault_err(err: VaultError) -> i32 {
    err.to_error_code()
}

/// Open or create a credential vault at UTF-8 path `(path_ptr, path_len)`.
/// Returns `NULL` on invalid input, I/O/DB error, or panic.
#[no_mangle]
pub extern "C" fn zawra_vault_open(path_ptr: *const u8, path_len: usize) -> *mut ZawraVault {
    if path_ptr.is_null() || path_len == 0 {
        return ptr::null_mut();
    }
    let result = catch_unwind(|| {
        let path_str = match unsafe { str_from_raw(path_ptr, path_len) } {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        match Vault::open(path_str) {
            Ok(inner) => Box::into_raw(Box::new(ZawraVault { inner })),
            Err(_) => ptr::null_mut(),
        }
    });
    result.unwrap_or(ptr::null_mut())
}

/// Lock (zeroizing the in-memory DEK) and destroy a vault handle.
/// Safe to call with `NULL`.
#[no_mangle]
pub extern "C" fn zawra_vault_close(vault: *mut ZawraVault) {
    if vault.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(Box::from_raw(vault));
    }));
}

/// Unlock the vault with passphrase bytes `(pass_ptr, pass_len)`.
/// Returns `0` on success, or a negative error code on failure.
#[no_mangle]
pub extern "C" fn zawra_vault_unlock(
    vault: *mut ZawraVault,
    pass_ptr: *const u8,
    pass_len: usize,
) -> i32 {
    if vault.is_null() {
        return VAULT_ERR_INVALID_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let pass = match unsafe { slice_from_raw(pass_ptr, pass_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let v = unsafe { &*vault };
        match v.inner.unlock(pass) {
            Ok(()) => 0,
            Err(e) => map_vault_err(e),
        }
    }));
    result.unwrap_or(VAULT_ERR_PANIC)
}

/// Zeroize the in-memory DEK and lock the vault.
/// Returns `0` on success, or a negative error code on failure.
#[no_mangle]
pub extern "C" fn zawra_vault_lock(vault: *mut ZawraVault) -> i32 {
    if vault.is_null() {
        return VAULT_ERR_INVALID_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let v = unsafe { &*vault };
        v.inner.lock();
        0
    }));
    result.unwrap_or(VAULT_ERR_PANIC)
}

/// Returns `1` if unlocked, `0` if locked, or a negative error code on error.
#[no_mangle]
pub extern "C" fn zawra_vault_is_unlocked(vault: *const ZawraVault) -> i32 {
    if vault.is_null() {
        return VAULT_ERR_INVALID_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let v = unsafe { &*vault };
        if v.inner.is_unlocked() { 1 } else { 0 }
    }));
    result.unwrap_or(VAULT_ERR_PANIC)
}

/// Rotate the vault passphrase from `old` to `new`.
/// Returns `0` on success, or a negative error code on failure.
#[no_mangle]
pub extern "C" fn zawra_vault_change_passphrase(
    vault: *mut ZawraVault,
    old_ptr: *const u8,
    old_len: usize,
    new_ptr: *const u8,
    new_len: usize,
) -> i32 {
    if vault.is_null() {
        return VAULT_ERR_INVALID_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let old_pass = match unsafe { slice_from_raw(old_ptr, old_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let new_pass = match unsafe { slice_from_raw(new_ptr, new_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let v = unsafe { &*vault };
        match v.inner.change_passphrase(old_pass, new_pass) {
            Ok(()) => 0,
            Err(e) => map_vault_err(e),
        }
    }));
    result.unwrap_or(VAULT_ERR_PANIC)
}

/// Encrypt and store `(val_ptr, val_len)` under UTF-8 `(namespace, key)`.
/// Returns `0` on success, or a negative error code on failure.
#[no_mangle]
pub extern "C" fn zawra_vault_set(
    vault: *mut ZawraVault,
    ns_ptr: *const u8,
    ns_len: usize,
    key_ptr: *const u8,
    key_len: usize,
    val_ptr: *const u8,
    val_len: usize,
) -> i32 {
    if vault.is_null() {
        return VAULT_ERR_INVALID_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let ns = match unsafe { str_from_raw(ns_ptr, ns_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let key = match unsafe { str_from_raw(key_ptr, key_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let val = match unsafe { slice_from_raw(val_ptr, val_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let v = unsafe { &*vault };
        match v.inner.set(ns, key, val) {
            Ok(()) => 0,
            Err(e) => map_vault_err(e),
        }
    }));
    result.unwrap_or(VAULT_ERR_PANIC)
}

/// Retrieve and decrypt the secret stored under UTF-8 `(namespace, key)`.
///
/// Returns:
/// - `1` if found (`*out_ptr` and `*out_len` populated; caller must free with `zawra_vault_free_secret`).
/// - `0` if not found (`*out_ptr = NULL`, `*out_len = 0`).
/// - Negative error code on error.
#[no_mangle]
pub extern "C" fn zawra_vault_get(
    vault: *mut ZawraVault,
    ns_ptr: *const u8,
    ns_len: usize,
    key_ptr: *const u8,
    key_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if vault.is_null() || out_ptr.is_null() || out_len.is_null() {
        return VAULT_ERR_INVALID_ARG;
    }
    unsafe {
        *out_ptr = ptr::null_mut();
        *out_len = 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let ns = match unsafe { str_from_raw(ns_ptr, ns_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let key = match unsafe { str_from_raw(key_ptr, key_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let v = unsafe { &*vault };
        match v.inner.get(ns, key) {
            Ok(Some(secret)) => {
                if !secret.is_empty() {
                    let mut boxed: Box<[u8]> = secret.as_slice().to_vec().into_boxed_slice();
                    let len = boxed.len();
                    let raw = boxed.as_mut_ptr();
                    std::mem::forget(boxed);
                    unsafe {
                        *out_ptr = raw;
                        *out_len = len;
                    }
                }
                1
            }
            Ok(None) => 0,
            Err(e) => map_vault_err(e),
        }
    }));
    result.unwrap_or(VAULT_ERR_PANIC)
}

/// Delete the secret stored under UTF-8 `(namespace, key)`.
/// Returns `1` if deleted, `0` if not found, or a negative error code on error.
#[no_mangle]
pub extern "C" fn zawra_vault_delete(
    vault: *mut ZawraVault,
    ns_ptr: *const u8,
    ns_len: usize,
    key_ptr: *const u8,
    key_len: usize,
) -> i32 {
    if vault.is_null() {
        return VAULT_ERR_INVALID_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let ns = match unsafe { str_from_raw(ns_ptr, ns_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let key = match unsafe { str_from_raw(key_ptr, key_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let v = unsafe { &*vault };
        match v.inner.delete(ns, key) {
            Ok(true) => 1,
            Ok(false) => 0,
            Err(e) => map_vault_err(e),
        }
    }));
    result.unwrap_or(VAULT_ERR_PANIC)
}

/// Zeroize `len` bytes of a secret buffer returned by `zawra_vault_get` and free it.
/// Safe to call with `NULL` or `len == 0`.
#[no_mangle]
pub extern "C" fn zawra_vault_free_secret(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let slice = ptr::slice_from_raw_parts_mut(ptr, len);
        let mut boxed = Box::from_raw(slice);
        boxed.zeroize();
    }));
}

#[cfg(test)]
mod vault_ffi_tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_vault_ffi_null_pointer_rejection() {
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;

        assert!(zawra_vault_open(ptr::null(), 0).is_null());
        assert!(zawra_vault_open(b"abc".as_ptr(), 0).is_null());
        zawra_vault_close(ptr::null_mut());
        zawra_vault_free_secret(ptr::null_mut(), 0);
        zawra_vault_free_secret(ptr::null_mut(), 16);

        assert_eq!(
            zawra_vault_unlock(ptr::null_mut(), b"pw".as_ptr(), 2),
            VAULT_ERR_INVALID_ARG
        );
        assert_eq!(zawra_vault_lock(ptr::null_mut()), VAULT_ERR_INVALID_ARG);
        assert_eq!(
            zawra_vault_is_unlocked(ptr::null()),
            VAULT_ERR_INVALID_ARG
        );
        assert_eq!(
            zawra_vault_change_passphrase(
                ptr::null_mut(),
                b"old".as_ptr(),
                3,
                b"new".as_ptr(),
                3
            ),
            VAULT_ERR_INVALID_ARG
        );
        assert_eq!(
            zawra_vault_set(
                ptr::null_mut(),
                b"ns".as_ptr(),
                2,
                b"k".as_ptr(),
                1,
                b"v".as_ptr(),
                1
            ),
            VAULT_ERR_INVALID_ARG
        );
        assert_eq!(
            zawra_vault_get(
                ptr::null_mut(),
                b"ns".as_ptr(),
                2,
                b"k".as_ptr(),
                1,
                &mut out_ptr,
                &mut out_len
            ),
            VAULT_ERR_INVALID_ARG
        );
        assert_eq!(
            zawra_vault_delete(ptr::null_mut(), b"ns".as_ptr(), 2, b"k".as_ptr(), 1),
            VAULT_ERR_INVALID_ARG
        );
    }

    #[test]
    fn test_vault_ffi_roundtrip_and_zeroize_free() {
        let dir = tempdir().unwrap();
        let path_str = dir.path().join("ffi_vault").to_string_lossy().into_owned();
        let path_bytes = path_str.as_bytes();

        let v = zawra_vault_open(path_bytes.as_ptr(), path_bytes.len());
        assert!(!v.is_null());
        assert_eq!(zawra_vault_is_unlocked(v), 0);

        let ns = b"https://example.org";
        let key = b"api_key";
        let secret = b"super-secret-token";
        let pw1 = b"initial-pass";
        let pw2 = b"rotated-pass";

        // Locked operations fail with -2.
        assert_eq!(
            zawra_vault_set(
                v,
                ns.as_ptr(),
                ns.len(),
                key.as_ptr(),
                key.len(),
                secret.as_ptr(),
                secret.len()
            ),
            VaultError::Locked.to_error_code()
        );

        // Unlock initializes vault.
        assert_eq!(zawra_vault_unlock(v, pw1.as_ptr(), pw1.len()), 0);
        assert_eq!(zawra_vault_is_unlocked(v), 1);

        // Set + get roundtrip.
        assert_eq!(
            zawra_vault_set(
                v,
                ns.as_ptr(),
                ns.len(),
                key.as_ptr(),
                key.len(),
                secret.as_ptr(),
                secret.len()
            ),
            0
        );

        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        assert_eq!(
            zawra_vault_get(
                v,
                ns.as_ptr(),
                ns.len(),
                key.as_ptr(),
                key.len(),
                &mut out_ptr,
                &mut out_len
            ),
            1
        );
        assert!(!out_ptr.is_null());
        assert_eq!(out_len, secret.len());
        let recovered = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
        assert_eq!(recovered, secret);
        zawra_vault_free_secret(out_ptr, out_len);

        // Rotate passphrase.
        assert_eq!(
            zawra_vault_change_passphrase(v, pw1.as_ptr(), pw1.len(), pw2.as_ptr(), pw2.len()),
            0
        );
        assert_eq!(zawra_vault_lock(v), 0);
        assert_eq!(zawra_vault_is_unlocked(v), 0);

        // Old passphrase fails with -3; new unlocks.
        assert_eq!(
            zawra_vault_unlock(v, pw1.as_ptr(), pw1.len()),
            VaultError::InvalidPassphrase.to_error_code()
        );
        assert_eq!(zawra_vault_unlock(v, pw2.as_ptr(), pw2.len()), 0);

        // Delete existing returns 1, deleting again returns 0.
        assert_eq!(
            zawra_vault_delete(v, ns.as_ptr(), ns.len(), key.as_ptr(), key.len()),
            1
        );
        assert_eq!(
            zawra_vault_delete(v, ns.as_ptr(), ns.len(), key.as_ptr(), key.len()),
            0
        );

        // Get after delete returns 0 and leaves out_ptr null.
        assert_eq!(
            zawra_vault_get(
                v,
                ns.as_ptr(),
                ns.len(),
                key.as_ptr(),
                key.len(),
                &mut out_ptr,
                &mut out_len
            ),
            0
        );
        assert!(out_ptr.is_null());
        assert_eq!(out_len, 0);

        zawra_vault_close(v);
    }
}

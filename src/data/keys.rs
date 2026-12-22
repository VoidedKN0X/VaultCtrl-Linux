// SPDX-License-Identifier: GPL-3.0-only
//! Keys kept in the keyring (gnome-keyring through org.freedesktop.secrets): the data key that seals
//! everything VaultCtrl writes to disk (the account, its tokens, the offline copy of the vault and
//! the PIN-wrapped key), the fingerprint key (only used after fprintd reports a match) and the
//! "never lock" key. Each is 32 random bytes, made the first time; test instances
//! (VAULTCTRL_TEST=1) use their own items (application = com.vknxworks.VaultCtrl.Test).

use std::collections::HashMap;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit};
use base64::Engine;
use rand::RngCore;

static CACHE: Mutex<Option<HashMap<&'static str, [u8; 32]>>> = Mutex::new(None);

pub const DATA: &str = "data-key";
pub const BIOMETRIC: &str = "unlock-biometric";
pub const AUTO: &str = "never-lock";

fn attrs(kind: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", crate::app_id()), ("kind", kind)])
}

fn label(kind: &str) -> String {
    format!("VaultCtrl {kind}")
}

async fn keyring() -> Option<oo7::Keyring> {
    let kr = oo7::Keyring::new().await.ok()?;
    let _ = kr.unlock().await;
    Some(kr)
}

/// Runs `fut` to completion from any thread (the GTK main thread or a Tokio worker).
fn block<T: Send + Default + 'static>(fut: impl std::future::Future<Output = T> + Send + 'static) -> T {
    // A keyring that doesn't answer (a prompt nobody sees, a stuck service) gives up after 15 s
    // instead of hanging the window: the same as no keyring.
    let fut = async move { tokio::time::timeout(std::time::Duration::from_secs(15), fut).await.unwrap_or_default() };
    if tokio::runtime::Handle::try_current().is_ok() {
        // A runtime of its own: the shared one may have every worker waiting on the keyring.
        std::thread::spawn(move || tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(fut)).join().expect("keyring thread")
    } else {
        crate::rt::rt().block_on(fut)
    }
}

static GETTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The key `kind`, made (and stored) the first time when `create`. None when the keyring can't be used.
pub fn get(kind: &'static str, create: bool) -> Option<[u8; 32]> {
    // One lookup at a time: two stores loading at once must not each make (and store) a key.
    let _one_at_a_time = GETTING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(k) = CACHE.lock().ok().and_then(|c| c.as_ref().and_then(|m| m.get(kind).copied())) {
        return Some(k);
    }
    if let Some(dir) = test_keys_dir() {
        let path = dir.join(kind);
        let key = std::fs::read(&path).ok().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()).or_else(|| {
            create.then(|| {
                let mut k = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut k);
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(&path, k);
                k
            })
        })?;
        if let Ok(mut c) = CACHE.lock() {
            c.get_or_insert_with(HashMap::new).insert(kind, key);
        }
        return Some(key);
    }
    let key = block(async move {
        let kr = keyring().await?;
        if let Ok(items) = kr.search_items(&attrs(kind)).await {
            if let Some(item) = items.first() {
                if let Ok(s) = item.secret().await {
                    let b = base64::engine::general_purpose::STANDARD.decode(s.as_bytes()).ok()?;
                    if b.len() == 32 {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&b);
                        return Some(k);
                    }
                }
            }
        }
        if !create {
            return None;
        }
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        let v = base64::engine::general_purpose::STANDARD.encode(k);
        kr.create_item(&label(kind), &attrs(kind), v.into_bytes(), true).await.ok()?;
        Some(k)
    })?;
    if let Ok(mut c) = CACHE.lock() {
        c.get_or_insert_with(HashMap::new).insert(kind, key);
    }
    Some(key)
}

/// Deletes the key `kind` (turning the app lock off, fingerprint unlock off).
pub fn delete(kind: &'static str) {
    if let Ok(mut c) = CACHE.lock() {
        if let Some(m) = c.as_mut() {
            m.remove(kind);
        }
    }
    if let Some(dir) = test_keys_dir() {
        let _ = std::fs::remove_file(dir.join(kind));
        return;
    }
    block(async move {
        if let Some(kr) = keyring().await {
            let _ = kr.delete(&attrs(kind)).await;
        }
    });
}

/// A small plain item of this app in the keyring (not a key): the app lock's state. Ok(None): the
/// keyring answered and has none. Err: it didn't answer.
pub fn item_get(kind: &'static str) -> Result<Option<Vec<u8>>, ()> {
    block(async move {
        let Some(kr) = keyring().await else { return Some(Err(())) };
        let Ok(items) = kr.search_items(&attrs(kind)).await else { return Some(Err(())) };
        match items.first() {
            Some(i) => Some(i.secret().await.map(|s| Some(s.to_vec())).map_err(|_| ())),
            None => Some(Ok(None)),
        }
    })
    .unwrap_or(Err(()))
}

pub fn item_put(kind: &'static str, value: Vec<u8>) -> bool {
    block(async move {
        let Some(kr) = keyring().await else { return false };
        kr.create_item(&label(kind), &attrs(kind), value, true).await.is_ok()
    })
}

pub fn item_delete(kind: &'static str) {
    block(async move {
        if let Some(kr) = keyring().await {
            let _ = kr.delete(&attrs(kind)).await;
        }
    });
}

/// Whether this (test) instance keeps its keys in files instead of the keyring.
pub fn keys_in_files() -> bool {
    test_keys_dir().is_some()
}

/// Test instances on a machine without a usable keyring (headless checks on the PC):
/// VAULTCTRL_TEST_KEYS_DIR keeps the keys as files there instead. Never in normal use.
fn test_keys_dir() -> Option<std::path::PathBuf> {
    if !crate::test_mode() {
        return None;
    }
    crate::hook!("VAULTCTRL_TEST_KEYS_DIR").ok().map(std::ffi::OsString::from).map(std::path::PathBuf::from)
}

/// AES-256-GCM with a random 12-byte nonce in front.
pub fn seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).expect("key length");
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let mut out = iv.to_vec();
    out.extend(cipher.encrypt(aes_gcm::Nonce::from_slice(&iv), plain).expect("encrypt"));
    out
}

pub fn open(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 + 16 {
        return None;
    }
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).ok()?;
    cipher.decrypt(aes_gcm::Nonce::from_slice(&data[..12]), &data[12..]).ok()
}

pub fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}



/// Locking: the unwrapping keys leave memory too (they come back from the keyring when needed).
pub fn forget_unlock_keys() {
    if let Ok(mut c) = CACHE.lock() {
        if let Some(m) = c.as_mut() {
            for k in [BIOMETRIC, AUTO] {
                if let Some(mut v) = m.remove(k) {
                    v.fill(0);
                }
            }
        }
    }
}

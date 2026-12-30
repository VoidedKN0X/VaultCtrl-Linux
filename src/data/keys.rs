// SPDX-License-Identifier: GPL-3.0-only
//! Keys kept in the keyring (gnome-keyring through org.freedesktop.secrets): the data key that seals
//! everything VaultCtrl writes to disk (the account, its tokens, the offline copy of the vault and
//! the PIN-wrapped key), the fingerprint key (only used after fprintd reports a match) and the
//! "never lock" key. Each is 32 random bytes, made the first time; test instances
//! (VAULTCTRL_TEST=1) use their own items (application = com.vknxworks.VaultCtrl.Test).

use super::guard::Secret;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use base64::Engine;
use rand::RngCore;

static CACHE: Mutex<Option<HashMap<&'static str, [u8; 32]>>> = Mutex::new(None);

pub const DATA: &str = "data-key";
pub const BIOMETRIC: &str = "unlock-biometric";
pub const AUTO: &str = "never-lock";

fn label(kind: &str) -> String {
    format!("VaultCtrl {kind}")
}

/// The keyring item of this app with that kind, through the series' one keyring function. Err: the
/// keyring didn't answer or refused.
async fn keyring(kind: &str, what: Secret) -> Result<Option<Vec<u8>>, ()> {
    super::guard::keyring(crate::app_id(), kind, what).await
}

/// When a request has to give up. Every step of one has its own limit in guard.rs (15 s for an answer, two minutes
/// for the question about the keyring's password, so there is time to type it), and other threads need no more than
/// that (None). The window's own thread stands still meanwhile: never longer than 15 s.
fn limit() -> Option<Instant> {
    (std::thread::current().name() == Some("main")).then(|| Instant::now() + Duration::from_secs(15))
}

/// Runs `fut` to completion from any thread (the GTK main thread or a Tokio worker). No answer in time is the same as
/// no keyring.
fn block<T: Send + Default + 'static>(until: Option<Instant>, fut: impl std::future::Future<Output = T> + Send + 'static) -> T {
    let fut = async move {
        match until {
            Some(t) => tokio::time::timeout(t.saturating_duration_since(Instant::now()), fut).await.unwrap_or_default(),
            None => fut.await,
        }
    };
    // Always a runtime of its own: every worker of the shared one may be waiting for this very answer, and with none left
    // to look after its connections and timers it would never come.
    let run = move || tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(fut);
    if tokio::runtime::Handle::try_current().is_ok() { std::thread::spawn(run).join().expect("keyring thread") } else { run() }
}

static GETTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The turn for a lookup. Another one may have it as long as the keyring's question is up. None: not in time.
fn turn(until: Option<Instant>) -> Option<MutexGuard<'static, ()>> {
    let Some(t) = until else { return Some(GETTING.lock().unwrap_or_else(|e| e.into_inner())) };
    loop {
        match GETTING.try_lock() {
            Ok(g) => return Some(g),
            Err(TryLockError::Poisoned(e)) => return Some(e.into_inner()),
            Err(TryLockError::WouldBlock) if Instant::now() >= t => return None,
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn cached(kind: &str) -> Option<[u8; 32]> {
    CACHE.lock().ok()?.as_ref()?.get(kind).copied()
}

/// The key `kind`, made (and stored) the first time when `create`. None when the keyring can't be used.
pub fn get(kind: &'static str, create: bool) -> Option<[u8; 32]> {
    if let Some(k) = cached(kind) {
        return Some(k);
    }
    // One lookup at a time: two stores loading at once must not each make (and store) a key.
    let until = limit();
    let _one_at_a_time = turn(until)?;
    // (Found by the one before, perhaps.)
    if let Some(k) = cached(kind) {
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
    let key = block(until, async move {
        // A keyring that didn't answer is never taken for "no key yet": making a new key then would
        // replace the one everything on disk is sealed with. Nor is an item that isn't a key of ours.
        if let Some(s) = keyring(kind, Secret::GetKey).await.ok()? {
            let b = base64::engine::general_purpose::STANDARD.decode(&s).ok()?;
            return <[u8; 32]>::try_from(b.as_slice()).ok();
        }
        if !create {
            return None;
        }
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        let v = base64::engine::general_purpose::STANDARD.encode(k);
        // Never in the place of one that is there, and only used once it reads back.
        keyring(kind, Secret::PutNew { label: label(kind), value: v.clone().into_bytes() }).await.ok()?;
        (keyring(kind, Secret::GetKey).await.ok()?.as_deref() == Some(v.as_bytes())).then_some(k)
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
    block(limit(), async move {
        let _ = keyring(kind, Secret::Delete).await;
    });
}

/// A small plain item of this app in the keyring (not a key): the app lock's state. Ok(None): the
/// keyring answered and has none. Err: it didn't answer.
pub fn item_get(kind: &'static str) -> Result<Option<Vec<u8>>, ()> {
    block(limit(), async move {
        Some(keyring(kind, Secret::Get).await)
    })
    .unwrap_or(Err(()))
}

pub fn item_put(kind: &'static str, value: Vec<u8>) -> bool {
    block(limit(), async move {
        keyring(kind, Secret::Put { label: label(kind), value }).await.is_ok()
    })
}

pub fn item_delete(kind: &'static str) {
    block(limit(), async move {
        let _ = keyring(kind, Secret::Delete).await;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_waits_for_its_turn_only_so_long() {
        let held = GETTING.lock().unwrap_or_else(|e| e.into_inner());
        let t = Instant::now();
        assert!(turn(Some(t + Duration::from_millis(200))).is_none());
        assert!(t.elapsed() < Duration::from_secs(2));
        drop(held);
        assert!(turn(Some(Instant::now() + Duration::from_secs(5))).is_some());
        assert!(turn(None).is_some());
    }

    #[test]
    fn an_answer_comes_while_every_worker_waits() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = std::sync::Arc::new(std::sync::Mutex::new(rx));
        for _ in 0..8 {
            let rx = rx.clone();
            crate::rt::rt().spawn(async move { let _ = rx.lock().unwrap_or_else(|e| e.into_inner()).recv(); });
        }
        std::thread::sleep(Duration::from_millis(200));
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(block(None, async { tokio::time::sleep(Duration::from_millis(100)).await; 1u8 })));
        let got = answer.recv_timeout(Duration::from_secs(5));
        drop(tx);
        assert_eq!(got, Ok(1));
    }

    #[test]
    fn no_answer_in_time_is_none() {
        let t = Instant::now();
        let r: Option<u8> = block(Some(t + Duration::from_millis(200)), async {
            std::future::pending::<()>().await;
            Some(1)
        });
        assert_eq!(r, None);
        assert!(t.elapsed() < Duration::from_secs(2));
        // Without a limit it's waited for.
        assert_eq!(block(None, async { tokio::time::sleep(Duration::from_millis(300)).await; Some(1u8) }), Some(1));
    }
}

// SPDX-License-Identifier: GPL-3.0-only
//! What VaultCtrl keeps on disk, every file sealed with AES-256-GCM under the data key from the
//! keyring (~/.local/share/vaultctrl, mode 0600):
//!
//! - account.bin: server, e-mail, KDF settings and the account's keys (still encrypted with the
//!   master key, as the server has them);
//! - tokens.bin: the access and refresh tokens;
//! - vault.bin: the last sync, the offline copy (its items still encrypted with the vault's keys);
//! - unlock.bin: the user key wrapped by the PIN (Bitwarden's pinKeyEncryptedUserKey), by the
//!   fingerprint key and, with "Never" as timeout, by the never-lock key; and the wrong-PIN count.
//!
//! A copy of these files without the keyring opens nothing, and the vault inside needs the master
//! password (or PIN, fingerprint) on top.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::data::keys;
use vaultcore::bw::api::Tokens;
use vaultcore::bw::session::{Account, Store};

/// Tells you that something couldn't be saved (from any thread).
pub fn not_saved() {
    gtk::glib::idle_add_once(|| {
        if let Some(w) = crate::ui::window::Window::current() {
            w.toast(crate::i18n::t("This couldn't be saved. Is this phone's storage full?"));
        }
    });
}

/// Nothing is at [path]. (Not to be seen is not gone.)
fn gone(path: &Path) -> bool {
    path.symlink_metadata().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// Writes a file only its owner can read, atomically. False: what was there is still there.
pub fn write_private(path: &Path, data: &[u8]) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
        let _ = std::fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o700));
    }
    let tmp = path.with_extension("tmp");
    let ok = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).and_then(|mut f| f.write_all(data).and_then(|_| f.sync_all()));
    let done = ok.is_ok() && std::fs::rename(&tmp, path).is_ok();
    if !done {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

fn file(name: &str) -> PathBuf {
    crate::data::prefs::data_dir().join(name)
}

fn save_sealed(name: &str, plain: &[u8]) -> bool {
    let Some(k) = keys::get(keys::DATA, true) else { return false };
    write_private(&file(name), &keys::seal(&k, plain))
}

fn load_sealed(name: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let data = std::fs::read(file(name)).ok()?;
    let k = keys::get(keys::DATA, false)?;
    keys::open(&k, &data).map(zeroize::Zeroizing::new)
}

pub fn has_account() -> bool {
    !gone(&file("account.bin"))
}

pub fn load_account() -> Option<Account> {
    load_sealed("account.bin").and_then(|b| serde_json::from_slice(&b).ok())
}

pub fn load_tokens() -> Tokens {
    load_sealed("tokens.bin").and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn load_cache() -> Value {
    let v = load_sealed("vault.bin").and_then(|b| serde_json::from_slice(&b).ok());
    CACHE_LOST.store(v.is_none() && !gone(&file("vault.bin")), Ordering::SeqCst);
    v.unwrap_or(Value::Null)
}

/// The offline copy is there, but it couldn't be read: until the next sync the vault looks empty.
static CACHE_LOST: AtomicBool = AtomicBool::new(false);

/// True once after that.
pub fn take_cache_lost() -> bool {
    CACHE_LOST.swap(false, Ordering::SeqCst)
}

// ------------------------------------------------------------------------------------ logging out

/// Which account the files belong to. Logging out raises it: what a sync or a token refresh that was
/// still running brings in after that is for an account that has left this phone, and isn't written.
static GENERATION: Mutex<u64> = Mutex::new(0);

/// Held while a file is written or everything is deleted, so one can't come in between the other.
fn generation() -> std::sync::MutexGuard<'static, u64> {
    GENERATION.lock().unwrap_or_else(|e| e.into_inner())
}

const LOGOUT_MARKER: &str = "logout-started";

/// Logging out was cut off (the app was killed halfway), or couldn't delete everything.
pub fn logout_pending() -> bool {
    file(LOGOUT_MARKER).exists()
}

/// Makes files made or removed in the app's folder survive a power cut.
fn sync_dir() {
    if let Ok(d) = std::fs::File::open(crate::data::prefs::data_dir()) {
        let _ = d.sync_all();
    }
}

/// Test builds: CTRL_TEST_RESET_KILL=<step> ends the app on the spot at that step.
fn test_kill(step: &str) {
    if crate::hook!("CTRL_TEST_RESET_KILL").as_deref() == Ok(step) {
        std::process::abort();
    }
}

/// Deletes everything about the account (logging out). That it has started is written down first; cut
/// off halfway, it is finished at the next start, before a window shows. False: something is left.
pub fn forget_all() -> bool {
    let mut g = generation();
    *g += 1;
    write_private(&file(LOGOUT_MARKER), b"1");
    sync_dir();
    test_kill("started");
    // (A folder that can't be listed may still hold everything.)
    let list = std::fs::read_dir(crate::data::prefs::data_dir()).and_then(|l| l.map(|e| e.map(|e| e.path())).collect::<std::io::Result<Vec<_>>>());
    let mut all = list.as_ref().map_or_else(|e| e.kind() == std::io::ErrorKind::NotFound, |_| true);
    let list = list.unwrap_or_default();
    for p in list {
        // The account's files and a half-written one of them.
        let ours = p.file_stem().and_then(|s| s.to_str()).is_some_and(|s| ["account", "tokens", "vault", "unlock"].contains(&s)) && p.extension().is_some_and(|e| e == "bin" || e == "tmp");
        if !ours {
            continue;
        }
        // Overwrite before removing, so the sealed bytes don't linger in place.
        if let Ok(m) = std::fs::metadata(&p) {
            let _ = std::fs::write(&p, vec![0u8; m.len() as usize]);
        }
        all &= std::fs::remove_file(&p).is_ok() || gone(&p);
    }
    sync_dir();
    test_kill("erased");
    forget_failures(&PINS);
    forget_failures(&PASSWORDS);
    keys::delete(keys::BIOMETRIC);
    keys::delete(keys::AUTO);
    // Without it, whatever the storage still holds of the old files can't be opened by anyone.
    keys::delete(keys::DATA);
    if let Ok(mut m) = MEMORY_PIN.lock() {
        *m = None;
    }
    test_kill("unlocked");
    if all {
        let _ = std::fs::remove_file(file(LOGOUT_MARKER));
        sync_dir();
    }
    all
}

/// Where a session keeps its files; good until the next log-out.
pub struct Sealed(u64);

impl Sealed {
    pub fn new() -> Sealed {
        // What an earlier log-out had to leave goes before a new account is written, and the marker
        // with it, or the next start would delete the new account.
        if logout_pending() {
            forget_all();
            let _ = std::fs::remove_file(file(LOGOUT_MARKER));
        }
        Sealed(*generation())
    }

    fn save(&self, name: &str, plain: &[u8]) {
        let g = generation();
        if *g == self.0 {
            save_sealed(name, plain);
        }
    }
}

impl Default for Sealed {
    fn default() -> Self {
        Sealed::new()
    }
}

impl Store for Sealed {
    fn save_account(&self, a: &Account) {
        if let Ok(j) = serde_json::to_vec(a) {
            self.save("account.bin", &j);
        }
    }
    fn save_tokens(&self, t: &Tokens) {
        if let Ok(j) = serde_json::to_vec(t) {
            let j = zeroize::Zeroizing::new(j);
            self.save("tokens.bin", &j);
        }
    }
    fn save_cache(&self, v: &Value) {
        if let Ok(j) = serde_json::to_vec(v) {
            self.save("vault.bin", &j);
        }
    }
}

// ------------------------------------------------------------------------------------ unlock state

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Unlock {
    /// The user key wrapped by the PIN key (kept on disk only when the PIN works after a restart).
    pub pin_protected: String,
    pub pin_set: bool,
    /// The PIN itself, encrypted with the user key, so a memory-only PIN key can be made again after
    /// the master password was used (as Bitwarden does).
    pub pin_encrypted: String,
    pub pin_length: usize,
    pub pin_failures: u32,
    /// Wrong master passwords in a row where the open vault asked for it ([only_password]).
    pub password_failures: u32,
    /// The user key sealed with the fingerprint key.
    pub bio_wrapped: String,
    /// The fingers enrolled in fprintd when fingerprint unlock was turned on.
    pub bio_fingers: String,
    /// The user key sealed with the never-lock key ("Never" as timeout).
    pub auto_wrapped: String,
    /// When the master password or PIN was last used (boot clock) and in which boot.
    pub secret_used_at: i64,
    pub secret_used_boot: String,
}

/// The PIN-wrapped key while it lives only in memory ("ask for the master password after a restart").
static MEMORY_PIN: Mutex<Option<String>> = Mutex::new(None);

/// A count of wrong tries as the keyring remembers it (None: not asked yet, or the keyring didn't
/// answer). The counts are kept there as well as in unlock.bin, so putting an older copy of that file
/// back doesn't hand out five new tries.
struct Kept {
    /// The keyring item's kind.
    kind: &'static str,
    count: Mutex<Option<u32>>,
    /// The count while VaultCtrl runs: it holds when neither the file nor the keyring takes it (full storage).
    here: AtomicU32,
    /// When the keyring last didn't answer: not asked again straight away, the window may be waiting.
    silent: Mutex<Option<Instant>>,
}

impl Kept {
    const fn new(kind: &'static str) -> Kept {
        Kept { kind, count: Mutex::new(None), here: AtomicU32::new(0), silent: Mutex::new(None) }
    }
    fn is_silent(&self) -> bool {
        self.silent.lock().ok().and_then(|s| *s).is_some_and(|at| at.elapsed() < Duration::from_secs(30))
    }
    fn went_silent(&self) {
        if let Ok(mut s) = self.silent.lock() {
            *s = Some(Instant::now());
        }
    }
}
/// Wrong PINs; the kind is the same in every Ctrl app (application = the app id).
static PINS: Kept = Kept::new("lock-mark");
/// Wrong master passwords with the vault open.
static PASSWORDS: Kept = Kept::new("password-mark");

/// Unit tests and test instances that keep their keys in files have no keyring to ask.
fn keyring_mark_off() -> bool {
    cfg!(test) || keys::keys_in_files()
}

fn keyring_failures(kept: &Kept) -> u32 {
    if keyring_mark_off() {
        return 0;
    }
    if let Some(n) = kept.count.lock().ok().and_then(|g| *g) {
        return n;
    }
    if kept.is_silent() {
        return 0;
    }
    match keys::item_get(kept.kind) {
        Ok(b) => {
            let n = b.and_then(|b| serde_json::from_slice::<crate::data::guard::Mark>(&b).ok()).map(|m| m.failed).unwrap_or(0);
            if let Ok(mut g) = kept.count.lock() {
                *g = Some(n);
            }
            n
        }
        // No answer: go by the file, and ask again next time.
        Err(()) => {
            kept.went_silent();
            0
        }
    }
}

/// Which count holds: the largest of the file's, the keyring's and the one in memory.
fn merged_failures(file: u32, keyring: u32, here: u32) -> u32 {
    file.max(keyring).max(here)
}

/// The keyring's copy of a count follows the file's (a wrong try, a right one).
fn remember_failures(kept: &Kept, n: u32) {
    kept.here.store(n, Ordering::SeqCst);
    if keyring_mark_off() || kept.is_silent() || kept.count.lock().ok().and_then(|g| *g) == Some(n) {
        return;
    }
    if keys::item_put(kept.kind, serde_json::to_vec(&crate::data::guard::Mark { on: true, failed: n, wait_ms: 0 }).unwrap_or_default()) {
        if let Ok(mut g) = kept.count.lock() {
            *g = Some(n);
        }
    } else {
        kept.went_silent();
    }
}

/// The PIN was turned off, or the account left this phone: the keyring forgets the count.
fn forget_failures(kept: &Kept) {
    kept.here.store(0, Ordering::SeqCst);
    if keyring_mark_off() {
        return;
    }
    keys::item_delete(kept.kind);
    if let Ok(mut g) = kept.count.lock() {
        *g = Some(0);
    }
}

pub fn unlock_state() -> Unlock {
    let kept: Option<Unlock> = load_sealed("unlock.bin").and_then(|b| serde_json::from_slice(&b).ok());
    // Without the file (or the key to it) nothing but the master password opens the vault anyway.
    let ask = kept.is_some();
    let mut u = kept.unwrap_or_default();
    if u.pin_set {
        u.pin_failures = merged_failures(u.pin_failures, keyring_failures(&PINS), PINS.here.load(Ordering::SeqCst));
    }
    u.password_failures = merged_failures(u.password_failures, if ask { keyring_failures(&PASSWORDS) } else { 0 }, PASSWORDS.here.load(Ordering::SeqCst));
    u
}

/// False: what was there still holds, and you are told.
pub fn save_unlock(u: &Unlock) -> bool {
    let saved = serde_json::to_vec(u).is_ok_and(|j| save_sealed("unlock.bin", &j));
    if !saved {
        not_saved();
    }
    if u.pin_set {
        remember_failures(&PINS, u.pin_failures);
    }
    remember_failures(&PASSWORDS, u.password_failures);
    saved
}

pub fn update_unlock(f: impl FnOnce(&mut Unlock)) -> Unlock {
    let mut u = unlock_state();
    f(&mut u);
    save_unlock(&u);
    u
}

/// The PIN-wrapped user key, wherever it is kept now.
pub fn pin_protected() -> Option<String> {
    let u = unlock_state();
    if !u.pin_set {
        return None;
    }
    if !u.pin_protected.is_empty() {
        return Some(u.pin_protected);
    }
    MEMORY_PIN.lock().ok().and_then(|m| m.clone())
}

/// False: it couldn't be saved, and the PIN is as it was.
pub fn set_pin_protected(wrapped: Option<String>, persistent: bool, length: usize, pin_encrypted: String) -> bool {
    let in_memory = if persistent { None } else { wrapped.clone() };
    let off = wrapped.is_none();
    let mut u = unlock_state();
    u.pin_set = !off;
    u.pin_length = if off { 0 } else { length };
    u.pin_protected = if persistent { wrapped.unwrap_or_default() } else { String::new() };
    u.pin_encrypted = pin_encrypted;
    u.pin_failures = 0;
    let saved = save_unlock(&u);
    if saved && let Ok(mut m) = MEMORY_PIN.lock() {
        *m = in_memory;
    }
    // (Only once the PIN is really off: else its wrong tries still count.)
    if off && saved {
        forget_failures(&PINS);
    }
    saved
}

/// The memory-only PIN key, made again after a master password unlock.
pub fn set_pin_memory(wrapped: String) {
    if let Ok(mut m) = MEMORY_PIN.lock() {
        *m = Some(wrapped);
    }
}

/// Whether the PIN works after a restart (its key kept on disk).
pub fn pin_persistent() -> bool {
    !unlock_state().pin_protected.is_empty()
}

/// Whether the PIN can unlock now (set, and its key available: after a restart it may need the
/// master password first).
pub fn pin_available() -> bool {
    let u = unlock_state();
    pin_protected().is_some() && u.pin_failures < MAX_PIN_FAILURES && !u.only_password()
}

pub const MAX_PIN_FAILURES: u32 = 5;
pub const MAX_PASSWORD_FAILURES: u32 = 5;

impl Unlock {
    /// Too many wrong master passwords with the vault open: whoever did that knows the PIN at most, so
    /// neither the PIN, the fingerprint nor "Never" opens the vault until the master password was right.
    pub fn only_password(&self) -> bool {
        self.password_failures >= MAX_PASSWORD_FAILURES
    }
}

/// A master password is about to be checked in the open vault. Counted before, so that ending VaultCtrl
/// during the check saves no try; [password_right] takes it back.
pub fn count_password() {
    update_unlock(|u| u.password_failures += 1);
}

/// It couldn't be checked after all: that was no wrong try.
pub fn uncount_password() {
    update_unlock(|u| u.password_failures = u.password_failures.saturating_sub(1));
}

/// The master password was right, wherever it was asked for.
pub fn password_right() {
    if unlock_state().password_failures > 0 {
        update_unlock(|u| u.password_failures = 0);
    }
}

/// Milliseconds since boot, counting suspend.
pub fn boot_ms() -> i64 {
    std::fs::read_to_string("/proc/uptime").ok().and_then(|s| s.split_whitespace().next().and_then(|x| x.parse::<f64>().ok())).map(|s| (s * 1000.0) as i64).unwrap_or(0)
}

pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
}

/// The master password or PIN was just used: the fingerprint may be used for the next 72 hours.
pub fn mark_secret_used() {
    update_unlock(|u| {
        u.secret_used_at = boot_ms();
        u.secret_used_boot = boot_id();
        u.pin_failures = 0;
    });
}

/// The fingerprint needs the master password or PIN after a phone restart and every 72 hours.
pub fn fingerprint_allowed() -> bool {
    let u = unlock_state();
    let now = boot_ms();
    !u.only_password() && !u.bio_wrapped.is_empty() && u.secret_used_at > 0 && u.secret_used_boot == boot_id() && now >= u.secret_used_at && now - u.secret_used_at < 72 * 3600 * 1000
}

pub fn wrap_with(kind: &'static str, user_key: &[u8]) -> Option<String> {
    let k = keys::get(kind, true)?;
    Some(keys::b64(&keys::seal(&k, user_key)))
}

pub fn unwrap_with(kind: &'static str, wrapped: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let k = keys::get(kind, false)?;
    keys::open(&k, &keys::unb64(wrapped)?).map(zeroize::Zeroizing::new)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_larger_wrong_pin_count_holds() {
        // An older copy of unlock.bin put back (0) doesn't undo what the keyring counted (4).
        assert_eq!(super::merged_failures(0, 4, 0), 4);
        // A keyring that lost its item doesn't undo the file's count either.
        assert_eq!(super::merged_failures(5, 0, 0), 5);
        assert_eq!(super::merged_failures(2, 2, 2), 2);
        // Neither could be written: the count in memory goes on.
        assert_eq!(super::merged_failures(1, 1, 4), 4);
        assert!(super::merged_failures(0, 5, 0) >= super::MAX_PIN_FAILURES);
    }

    #[test]
    fn after_five_wrong_master_passwords_only_that_opens() {
        // From before there was a count: none.
        let mut u: super::Unlock = serde_json::from_str(r#"{"pin_set": true, "pin_failures": 2}"#).unwrap();
        assert_eq!((u.password_failures, u.only_password()), (0, false));
        for n in 1..=5 {
            u.password_failures += 1;
            // The next start reads it from the file.
            u = serde_json::from_slice(&serde_json::to_vec(&u).unwrap()).unwrap();
            assert_eq!(u.only_password(), n == 5);
        }
        // Wrong PINs are counted on their own.
        assert_eq!(u.pin_failures, 2);
    }
}

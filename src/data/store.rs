// SPDX-License-Identifier: GPL-3.0-only
//! What VaultCtrl keeps on disk, every file sealed with AES-256-GCM under the data key from the
//! keyring (~/.local/share/vaultctrl, mode 0600):
//!
//! - account.bin: server, e-mail, KDF settings and the account's keys (still encrypted with the
//!   master key, as the server has them);
//! - tokens.bin: the access and refresh tokens;
//! - copy.bin: only after the server said the vault is empty: the last sync before that, with the account's keys of
//!   then (the items still encrypted, like in vault.bin);
//! - vault.bin: the last sync, the offline copy (its items still encrypted with the vault's keys);
//! - unlock.bin: the user key wrapped by the PIN (Bitwarden's pinKeyEncryptedUserKey), by the
//!   fingerprint key and, with "Never" as timeout, by the never-lock key; and the wrong-PIN count.
//!
//! A copy of these files without the keyring opens nothing, and the vault inside needs the master
//! password (or PIN, fingerprint) on top.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::data::keys;
use vaultcore::bw::api::Tokens;
use vaultcore::bw::session::{Account, SavedCopy, Store, VaultCopy};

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

/// The vault from before the server said that it's empty.
fn load_copy() -> SavedCopy {
    if !has_copy() {
        return SavedCopy::None;
    }
    load_sealed("copy.bin").and_then(|b| serde_json::from_slice(&b).ok()).map_or(SavedCopy::Shut, SavedCopy::Here)
}

/// Whether it opens now or not.
pub fn has_copy() -> bool {
    !gone(&file("copy.bin"))
}

/// When the vault in the saved copy was synced; 0: it can't be opened now. None: there is no copy.
pub fn copy_date() -> Option<i64> {
    match load_copy() {
        SavedCopy::None => None,
        SavedCopy::Here(c) => Some(c.account.last_sync.max(1)),
        SavedCopy::Shut => Some(0),
    }
}

/// You chose the server's vault. False: the copy is still there.
pub fn drop_copy() -> bool {
    let now = *generation();
    Sealed(now).drop_copy()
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

/// Deletes a file, overwritten first, so the sealed bytes don't linger in place. False: it's still there.
fn erase(p: &Path) -> bool {
    if let Ok(m) = std::fs::metadata(p) {
        let _ = std::fs::write(p, vec![0u8; m.len() as usize]);
    }
    std::fs::remove_file(p).is_ok() || gone(p)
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
        let ours = p.file_stem().and_then(|s| s.to_str()).is_some_and(|s| ["account", "tokens", "vault", "copy", "unlock"].contains(&s)) && p.extension().is_some_and(|e| e == "bin" || e == "tmp");
        if !ours {
            continue;
        }
        all &= erase(&p);
    }
    sync_dir();
    test_kill("erased");
    forget_failures(&PINS);
    forget_failures(&PASSWORDS);
    keys::delete(keys::BIOMETRIC);
    keys::delete(keys::AUTO);
    // Without it, whatever the storage still holds of the old files can't be opened by anyone.
    keys::delete(keys::DATA);
    INSTEAD_OF_LOGOUT.store(false, Ordering::SeqCst);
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

    fn save(&self, name: &str, plain: &[u8]) -> bool {
        let g = generation();
        *g == self.0 && save_sealed(name, plain)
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
    fn save_cache(&self, v: &Value) -> bool {
        serde_json::to_vec(v).is_ok_and(|j| self.save("vault.bin", &j))
    }
    fn has_cache(&self) -> bool {
        !gone(&file("vault.bin"))
    }
    fn load_copy(&self) -> SavedCopy {
        load_copy()
    }
    fn save_copy(&self, c: &VaultCopy) -> bool {
        serde_json::to_vec(c).is_ok_and(|j| self.save("copy.bin", &j))
    }
    fn drop_copy(&self) -> bool {
        let g = generation();
        if *g != self.0 {
            return false;
        }
        let _ = std::fs::remove_file(file("copy.bin"));
        sync_dir();
        !has_copy()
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
    /// The timeout would have logged out, but what is on the phone may be the last copy: locked until the master
    /// password was right ([only_password]).
    pub instead_of_logout: bool,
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

/// A count of wrong tries, kept in the keyring as well as in unlock.bin, so putting an older copy of that file
/// back doesn't hand out five new tries. The keyring may answer late or not at all: its work goes on in the
/// background then, and what this run counted meanwhile is written once it answers.
struct Kept {
    /// The keyring item's kind.
    kind: &'static str,
    /// Asks the keyring for the count (None: it has none) and writes it (a stand-in in the tests).
    get: fn(&'static str) -> Result<Option<u32>, ()>,
    put: fn(&'static str, u32) -> bool,
    state: Mutex<Counted>,
}

#[derive(Default)]
struct Counted {
    /// What the keyring has (None: not known yet).
    there: Option<u32>,
    /// What this run counted last (None: nothing yet). It holds when neither the file nor the keyring takes it.
    here: Option<u32>,
    /// The right PIN or password was entered in this run: what the keyring still has from before says nothing any more.
    right: bool,
    /// The keyring is being asked or written.
    asking: bool,
    writing: bool,
    /// When the keyring last didn't answer: not asked again straight away, the window may be waiting.
    silent: Option<Instant>,
}

impl Counted {
    fn is_silent(&self) -> bool {
        self.silent.is_some_and(|at| at.elapsed() < Duration::from_secs(30))
    }
    /// The keyring said what it has: a larger count than this run's holds, unless the right one was entered since.
    fn known(&mut self, n: u32) {
        self.silent = None;
        if self.there.is_none() {
            self.there = Some(n);
            if !self.right {
                self.here = self.here.map(|h| h.max(n));
            }
        }
    }
    fn holds(&self) -> u32 {
        self.here.or(self.there).unwrap_or(0)
    }
    fn to_write(&self) -> bool {
        self.here.is_some() && self.here != self.there
    }
}

impl Kept {
    const fn new(kind: &'static str) -> Kept {
        Kept { kind, get: mark_get, put: mark_put, state: Mutex::new(Counted { there: None, here: None, right: false, asking: false, writing: false, silent: None }) }
    }
    fn state(&self) -> std::sync::MutexGuard<'_, Counted> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The count as the keyring and this run know it.
    fn failures(&'static self) -> u32 {
        self.settle();
        self.state().holds()
    }

    /// A wrong try, or none any more.
    fn remember(&'static self, n: u32) {
        self.state().here = Some(n);
        self.settle();
    }

    /// The right PIN or password was entered.
    fn right(&self) {
        let mut s = self.state();
        s.right = true;
        s.here = Some(0);
    }

    /// Asks the keyring if it wasn't asked yet, and writes until it has what this run counted last. The window waits
    /// only a moment for it.
    fn settle(&'static self) {
        {
            let mut s = self.state();
            if s.asking || s.writing || s.is_silent() {
                return; // (Who is at it sees the newest count itself.)
            }
            if s.there.is_none() {
                s.asking = true;
            } else if s.to_write() {
                s.writing = true;
            } else {
                return;
            }
        }
        if in_time(|| self.work()).is_none() {
            let mut s = self.state();
            if s.asking || s.writing {
                s.silent = Some(Instant::now());
            }
        }
    }

    fn work(&self) {
        if self.state().asking {
            let r = (self.get)(self.kind);
            let mut s = self.state();
            s.asking = false;
            match r {
                Ok(n) => s.known(n.unwrap_or(0)),
                // No answer: go by the file, and ask again next time.
                Err(()) => return s.silent = Some(Instant::now()),
            }
            if !s.to_write() {
                return;
            }
            s.writing = true;
        }
        loop {
            let n = {
                let mut s = self.state();
                if !s.to_write() {
                    s.writing = false;
                    return;
                }
                s.holds()
            };
            let done = (self.put)(self.kind, n);
            let mut s = self.state();
            if !done {
                s.writing = false;
                s.silent = Some(Instant::now());
                return;
            }
            s.silent = None;
            s.there = Some(n);
        }
    }

    /// The PIN was turned off, or the account left this phone: the keyring forgets the count.
    fn forget(&self) {
        let mut s = self.state();
        *s = Counted { here: Some(0), right: true, writing: s.writing, ..Counted::default() };
    }
}

fn mark_get(kind: &'static str) -> Result<Option<u32>, ()> {
    keys::item_get(kind).map(|b| b.and_then(|b| serde_json::from_slice::<crate::data::guard::Mark>(&b).ok()).map(|m| m.failed))
}

fn mark_put(kind: &'static str, n: u32) -> bool {
    keys::item_put(kind, serde_json::to_vec(&crate::data::guard::Mark { on: true, failed: n, wait_ms: 0 }).unwrap_or_default())
}

/// Wrong PINs; the kind is the same in every Ctrl app (application = the app id).
static PINS: Kept = Kept::new("lock-mark");
/// Wrong master passwords with the vault open.
static PASSWORDS: Kept = Kept::new("password-mark");

/// Unit tests and test instances that keep their keys in files have no keyring to ask.
fn keyring_mark_off() -> bool {
    cfg!(test) || keys::keys_in_files()
}

fn keyring_failures(kept: &'static Kept) -> u32 {
    if keyring_mark_off() { kept.state().holds() } else { kept.failures() }
}

/// The keyring's work on a thread of its own. The window waits for it only a moment (None), and it goes on by itself then;
/// any other thread waits to the end.
fn in_time<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    if std::thread::current().name() != Some("main") {
        return Some(work());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(Duration::from_millis(400)).ok()
}

/// The keyring's copy of a count follows the file's (a wrong try, a right one).
fn remember_failures(kept: &'static Kept, n: u32) {
    if keyring_mark_off() {
        kept.state().here = Some(n);
    } else {
        kept.remember(n);
    }
}

fn forget_failures(kept: &Kept) {
    kept.forget();
    if !keyring_mark_off() {
        keys::item_delete(kept.kind);
    }
}

pub fn unlock_state() -> Unlock {
    let kept: Option<Unlock> = load_sealed("unlock.bin").and_then(|b| serde_json::from_slice(&b).ok());
    // Without the file (or the key to it) nothing but the master password opens the vault anyway.
    let ask = kept.is_some();
    let mut u = kept.unwrap_or_default();
    u.instead_of_logout |= INSTEAD_OF_LOGOUT.load(Ordering::SeqCst);
    // (The larger one: an older copy of the file put back undoes nothing, nor does a keyring that lost its item.)
    if u.pin_set {
        u.pin_failures = u.pin_failures.max(keyring_failures(&PINS));
    }
    u.password_failures = u.password_failures.max(if ask { keyring_failures(&PASSWORDS) } else { PASSWORDS.state().holds() });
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
    if !off {
        PINS.right(); // (a new PIN)
    }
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
    /// Too many wrong master passwords with the vault open (whoever did that knows the PIN at most), or a
    /// timeout that stands for a log-out: neither the PIN, the fingerprint nor "Never" opens the vault until the master password was right.
    pub fn only_password(&self) -> bool {
        self.instead_of_logout || self.too_many()
    }
    pub fn too_many(&self) -> bool {
        self.password_failures >= MAX_PASSWORD_FAILURES
    }
    fn password_tried(&mut self) {
        self.password_failures += 1;
    }
    fn try_taken_back(&mut self) {
        self.password_failures = self.password_failures.saturating_sub(1);
    }
}

/// A master password is about to be checked in the open vault. Counted before, so that ending VaultCtrl
/// during the check saves no try; [password_right] takes it back.
pub fn count_password() {
    update_unlock(Unlock::password_tried);
}

/// It couldn't be checked after all, or it was the right one of a saved copy (which says nothing about the
/// master password in use): that was no wrong try, and the ones before it still count.
pub fn uncount_password() {
    update_unlock(Unlock::try_taken_back);
}

/// The master password was right, wherever it was asked for.
pub fn password_right() {
    INSTEAD_OF_LOGOUT.store(false, Ordering::SeqCst);
    KEY_CHANGED.store(false, Ordering::SeqCst);
    let u = unlock_state();
    PASSWORDS.right();
    if u.password_failures > 0 || u.instead_of_logout {
        update_unlock(|u| (u.password_failures, u.instead_of_logout) = (0, false));
    }
}

/// The account got another key elsewhere: the PIN, the fingerprint and "Never" hold the old one, which opens nothing now.
pub fn key_changed() {
    KEY_CHANGED.store(true, Ordering::SeqCst);
    only_password_next();
    set_pin_protected(None, false, 0, String::new());
    // (On a thread, as above: without what they closed, these keys open nothing.)
    std::thread::spawn(|| {
        keys::delete(keys::AUTO);
        keys::delete(keys::BIOMETRIC);
    });
    update_unlock(|u| {
        u.auto_wrapped.clear();
        u.bio_wrapped.clear();
        u.bio_fingers.clear();
    });
}

/// Why the master password is asked for: [key_changed].
pub fn is_key_changed() -> bool {
    KEY_CHANGED.load(Ordering::SeqCst)
}

static KEY_CHANGED: AtomicBool = AtomicBool::new(false);

/// Also when it can't be written.
static INSTEAD_OF_LOGOUT: AtomicBool = AtomicBool::new(false);

/// Only the master password opens the vault next time, also after a restart. When that can't be written, the PIN, the
/// fingerprint and "Never" go, as they would with a log-out: a restart must not bring them back.
pub fn only_password_next() {
    INSTEAD_OF_LOGOUT.store(true, Ordering::SeqCst);
    if only_password_written(unlock_state(), &file("unlock.bin"), save_unlock) {
        return;
    }
    sync_dir();
    if let Ok(mut m) = MEMORY_PIN.lock() {
        *m = None;
    }
    // (On a thread: a keyring that doesn't answer is waited for, and without the file they open nothing.)
    std::thread::spawn(|| {
        keys::delete(keys::AUTO);
        keys::delete(keys::BIOMETRIC);
    });
}

/// False: it couldn't be written, and `path`, which would still allow the rest, was deleted.
fn only_password_written(mut u: Unlock, path: &Path, save: impl Fn(&Unlock) -> bool) -> bool {
    u.instead_of_logout = true;
    let written = save(&u);
    if !written {
        erase(path);
    }
    written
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
    PINS.right();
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
    /// A keyring that takes its time, or doesn't answer: one per test.
    struct Slow {
        has: Option<u32>,
        ms: u64,
        silent: bool,
        writes: Vec<u32>,
    }
    static SLOW: std::sync::Mutex<std::collections::BTreeMap<&'static str, Slow>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
    fn slow<T>(kind: &'static str, f: impl FnOnce(&mut Slow) -> T) -> T {
        f(SLOW.lock().unwrap().get_mut(kind).unwrap())
    }
    fn kept(kind: &'static str, has: Option<u32>, ms: u64) -> &'static super::Kept {
        SLOW.lock().unwrap().insert(kind, Slow { has, ms, silent: false, writes: vec![] });
        fn wait(kind: &'static str) -> bool {
            let (ms, silent) = slow(kind, |s| (s.ms, s.silent));
            std::thread::sleep(std::time::Duration::from_millis(ms));
            !silent
        }
        Box::leak(Box::new(super::Kept {
            get: |k| if wait(k) { Ok(slow(k, |s| s.has)) } else { Err(()) },
            put: |k, n| {
                let ok = wait(k);
                if ok {
                    slow(k, |s| (s.has = Some(n), s.writes.push(n)));
                }
                ok
            },
            ..super::Kept::new(kind)
        }))
    }
    /// As from the window: it goes on in the background.
    fn from_the_window(f: impl FnOnce() + Send + 'static) -> std::thread::JoinHandle<()> {
        let t = std::thread::spawn(f);
        std::thread::sleep(std::time::Duration::from_millis(60));
        t
    }

    #[test]
    fn a_wrong_and_a_right_one_during_one_slow_write_leave_none() {
        let k = kept("wrong-right", Some(0), 0);
        assert_eq!(k.failures(), 0);
        slow("wrong-right", |s| s.ms = 200);
        let t = from_the_window(|| k.remember(1));
        k.right();
        k.remember(0);
        assert_eq!(k.failures(), 0);
        t.join().unwrap();
        assert_eq!((k.failures(), slow("wrong-right", |s| s.has)), (0, Some(0)));
        assert_eq!(slow("wrong-right", |s| s.writes.clone()), [1, 0]);
    }

    #[test]
    fn two_wrong_ones_during_one_slow_write_are_two() {
        let k = kept("wrong-wrong", None, 0);
        assert_eq!(k.failures(), 0);
        slow("wrong-wrong", |s| s.ms = 200);
        let t = from_the_window(|| k.remember(1));
        k.remember(2);
        t.join().unwrap();
        assert_eq!((k.failures(), slow("wrong-wrong", |s| s.has)), (2, Some(2)));
    }

    #[test]
    fn a_right_one_while_the_keyring_is_silent_holds_when_it_answers() {
        let k = kept("silent-right", Some(2), 0);
        slow("silent-right", |s| s.silent = true);
        assert_eq!(k.failures(), 0);
        k.remember(3);
        k.right();
        k.remember(0);
        slow("silent-right", |s| s.silent = false);
        assert_eq!(slow("silent-right", |s| s.has), Some(2));
        k.state().silent = None; // (30 seconds later)
        assert_eq!((k.failures(), slow("silent-right", |s| s.has)), (0, Some(0)));
    }

    /// Also when the keyring's count was known already and only the write of the right one was refused.
    #[test]
    fn a_refused_write_is_made_up_for() {
        let k = kept("refused", Some(1), 0);
        assert_eq!(k.failures(), 1);
        slow("refused", |s| s.silent = true);
        k.right();
        k.remember(0);
        assert_eq!(k.failures(), 0);
        slow("refused", |s| s.silent = false);
        k.state().silent = None;
        assert_eq!((k.failures(), slow("refused", |s| s.has)), (0, Some(0)));
    }

    #[test]
    fn a_fresh_run_takes_the_keyrings_count() {
        // An older copy of unlock.bin put back (0) doesn't undo what the keyring counted (3).
        let k = kept("fresh", Some(3), 0);
        assert_eq!((k.failures(), slow("fresh", |s| s.writes.len())), (3, 0));
        // Nor does a wrong one while it was silent, counted from that file's 0.
        let k = kept("fresh-silent", Some(3), 0);
        slow("fresh-silent", |s| s.silent = true);
        assert_eq!(k.failures(), 0);
        k.remember(1);
        slow("fresh-silent", |s| s.silent = false);
        k.state().silent = None;
        assert_eq!((k.failures(), slow("fresh-silent", |s| s.has)), (3, Some(3)));
    }

    #[test]
    fn nothing_of_a_pin_that_was_turned_off_counts_for_the_next() {
        let k = kept("forget", Some(4), 0);
        assert_eq!(k.failures(), 4);
        k.forget();
        assert_eq!((k.failures(), slow("forget", |s| s.has)), (0, Some(0)));
    }

    #[test]
    fn after_five_wrong_master_passwords_only_that_opens() {
        // From before there was a count: none.
        let mut u: super::Unlock = serde_json::from_str(r#"{"pin_set": true, "pin_failures": 2}"#).unwrap();
        assert_eq!((u.password_failures, u.only_password()), (0, false));
        for n in 1..=5 {
            u.password_tried();
            // The next start reads it from the file.
            u = serde_json::from_slice(&serde_json::to_vec(&u).unwrap()).unwrap();
            assert_eq!(u.only_password(), n == 5);
        }
        // Wrong PINs are counted on their own.
        assert_eq!(u.pin_failures, 2);
    }

    /// Four wrong ones, then a saved copy opened with the master password of then, then one more wrong one.
    #[test]
    fn opening_the_copy_gives_no_new_tries() {
        let mut u = super::Unlock::default();
        (0..4).for_each(|_| u.password_tried());
        u.password_tried();
        u.try_taken_back();
        assert_eq!((u.password_failures, u.only_password()), (4, false));
        u.password_tried();
        assert!(u.only_password());
    }

    /// It can't be written: nothing is left that lets the PIN, the fingerprint or "Never" open the vault.
    #[test]
    fn a_timeout_that_cannot_be_written_leaves_only_the_password() {
        let d = std::env::temp_dir().join(format!("vaultctrl-unlock-{}", std::process::id()));
        let p = d.join("unlock.bin");
        let save = |u: &super::Unlock| super::write_private(&p, &serde_json::to_vec(u).unwrap());
        let u = super::Unlock { pin_set: true, pin_protected: "x".into(), auto_wrapped: "y".into(), ..Default::default() };
        assert!(save(&u));
        assert!(super::only_password_written(u.clone(), &p, save));
        let kept: super::Unlock = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert!(kept.only_password() && kept.pin_set);
        assert!(save(&u));
        // (No new file can be made here, as with a full storage; that stops root as well.)
        std::fs::create_dir_all(d.join("unlock.tmp")).unwrap();
        assert!(!super::only_password_written(u, &p, save));
        assert!(super::gone(&p));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_timeout_instead_of_a_logout_is_no_wrong_try() {
        let mut u = super::Unlock { instead_of_logout: true, ..Default::default() };
        u = serde_json::from_slice(&serde_json::to_vec(&u).unwrap()).unwrap();
        assert_eq!((u.only_password(), u.too_many(), u.password_failures), (true, false, 0));
    }
}

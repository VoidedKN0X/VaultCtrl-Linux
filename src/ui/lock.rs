// SPDX-License-Identifier: GPL-3.0-only
//! Locking and unlocking, as in the Bitwarden apps: the master password, a PIN (Bitwarden's PIN
//! unlock: the user key wrapped by a key the account's KDF makes from the PIN) or a fingerprint
//! (fprintd; the user key sealed by a keyring key that's only used after a match). The vault locks
//! after the time away set in Settings, when the phone locks, or by hand, and then its keys and
//! everything decrypted leave memory.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use gtk::glib;
use zeroize::Zeroizing;

pub use crate::data::away::expect_return;
use crate::data::fprint::{self, Answer};
use crate::data::{away, keys, prefs, store};
use crate::i18n::{f, t};
use crate::rt;
use crate::ui::cover;
use crate::ui::widgets::*;
use crate::ui::window::Window;
use vaultcore::bw::model::Vault;
use vaultcore::bw::api::KeyChanged;
use vaultcore::bw::crypto::{self, SymKey};
use vaultcore::bw::session::{self, Session};

pub const PIN_MIN: usize = 4;
pub const PIN_MAX: usize = 16;

thread_local! {
    static TIMER: RefCell<Option<glib::SourceId>> = const { RefCell::new(None) };
    static PENDING: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// A PIN is being checked (see unlock_pin).
    static PIN_CHECKING: Cell<bool> = const { Cell::new(false) };
    /// How often the vault or the phone was locked: a finger from before that opens nothing.
    static LOCKS: Cell<u32> = const { Cell::new(0) };
}

pub fn locked() {
    LOCKS.with(|l| l.set(l.get().wrapping_add(1)));
}

pub fn locks() -> u32 {
    LOCKS.with(Cell::get)
}

/// A trip away of at most this long that the app started itself (file picker, browser) doesn't lock.
const EXEMPT_TRIP_MAX: i64 = 5 * 60_000;

/// The vault timeout in milliseconds; None: never.
fn timeout_ms() -> Option<i64> {
    let secs = prefs::load().vault_timeout;
    (secs >= 0).then_some(secs as i64 * 1000)
}

/// VaultCtrl's window or its quick search. Not GTK's file window (where the phone has no portal for it).
fn any_window_active() -> bool {
    crate::app::get().is_some_and(|a| a.windows().iter().any(|w| w.is_active() && !is_file_window(w)))
}

fn is_file_window(w: &gtk::Window) -> bool {
    !w.is::<adw::ApplicationWindow>() && !w.is::<adw::Window>()
}

/// Whether GTK's own file window (or its question) is `so`.
fn file_window(so: impl Fn(&gtk::Window) -> bool) -> bool {
    gtk::Window::toplevels().iter::<gtk::Widget>().flatten().any(|o| o.downcast::<gtk::Window>().is_ok_and(|o| is_file_window(&o) && so(&o)))
}

/// Locks when the time away is up. A trip the app started itself gets its five minutes first.
fn arm(ms: i64) {
    let id = glib::timeout_add_local_once(std::time::Duration::from_millis(ms as u64), move || {
        TIMER.with(|t| t.borrow_mut().take());
        if away::must_lock(timeout_ms()) {
            timeout_now();
        } else if !any_window_active() && ms < EXEMPT_TRIP_MAX {
            arm(EXEMPT_TRIP_MAX + 1_000);
        }
    });
    TIMER.with(|t| t.replace(Some(id)));
}

/// A VaultCtrl window gained or lost focus: start or stop the vault timeout.
pub fn activity_changed() {
    if any_window_active() {
        TIMER.with(|t| {
            if let Some(id) = t.borrow_mut().take() {
                id.remove();
            }
        });
        // Timers don't run while the phone sleeps: the time away counts on the way back too.
        let expired = away::must_lock(timeout_ms());
        away::here();
        if expired {
            timeout_now();
        }
        unshield();
        return;
    }
    // A menu opening, or going from one of our windows to the other, isn't leaving (data/away.rs).
    away::left();
    if TIMER.with(|t| t.borrow().is_none()) && Window::current().is_some_and(|w| w.unlocked()) {
        if let Some(ms) = timeout_ms() {
            arm(ms.max(400) + 50); // (a little later, so the time is surely up by the clock)
        }
    }
    if let Some(w) = Window::current().filter(|w| w.unlocked()) {
        shield_later(&w);
    }
}

/// The vault timeout ran out: lock, or log out if that's the chosen action.
fn timeout_now() {
    let Some(w) = Window::current() else { return };
    if !w.unlocked() {
        return;
    }
    if prefs::load().timeout_action == "logout" { logout_by_itself(&w) } else { w.lock() }
}

/// Logging out deletes a saved copy, or items the server may not have any more: only when you ask for it. By itself it
/// locks then, and only the master password opens the vault again.
fn logout_by_itself(w: &Window) {
    if store::has_copy() || w.session().is_some_and(|s| s.may_be_last()) {
        store::only_password_next();
        w.lock();
    } else {
        w.logout();
    }
}

/// "Log out?", with what may be lost by it.
pub fn ask_log_out(w: &Window) {
    let copy = store::has_copy();
    let mut body = if w.session().is_some_and(|s| s.may_be_last()) {
        t("VaultCtrl forgets this account and its offline copy on this phone. Your server didn't accept this login. If it was set up again, the items on this phone may be the last copy.")
    } else {
        t("VaultCtrl forgets this account and its offline copy on this phone. Your vault stays on the server.")
    }
    .to_string();
    if copy {
        body += " ";
        body += t("The saved copy goes too. It may be the last one.");
    }
    let w2 = w.clone();
    confirm(w.widget(), t("Log out?"), Some(&body), if copy { t("Log out and delete the copy") } else { t("Log out") }, true, move || w2.logout());
}

/// Why only the master password opens the vault now.
fn only_password_text(u: &store::Unlock) -> &'static str {
    if store::is_key_changed() {
        return t("The encryption key of this account was changed on another device. Unlock with your master password. After that you can set up a PIN or your fingerprint again.");
    }
    if u.too_many() { t("Too many wrong tries. Unlock with your master password.") } else { t("Use your master password") }
}

/// Still the account that this began with? After a log-out nothing of it is kept any more.
fn still(w: &Window, s: &Arc<Session>) -> bool {
    w.session().is_some_and(|x| Arc::ptr_eq(&x, s))
}

/// The phone locking its screen or going to sleep (the login service's Lock and PrepareForSleep
/// signals and the shell's screen saver) locks the vault too, when chosen.
pub fn watch_phone_lock() {
    crate::data::guard::on_screen_lock(|| {
        if !prefs::load().lock_with_phone {
            return;
        }
        locked();
        if crate::lock_when_opened() {
            return;
        }
        if let Some(w) = Window::current() {
            if w.unlocked() {
                if prefs::load().timeout_action == "logout" && prefs::load().vault_timeout == 0 {
                    logout_by_itself(&w);
                } else {
                    w.lock();
                }
            }
        }
    });
}

/// Opens `target` now when unlocked, else right after unlocking (never on top of the lock screen).
pub fn when_unlocked(w: &Window, target: &str) {
    if w.unlocked() {
        crate::ui::targets::open_target(w, target);
    } else {
        PENDING.with(|p| p.borrow_mut().push(target.to_string()));
    }
}

pub fn run_pending(w: &Window) {
    for t in PENDING.with(|p| p.take()) {
        crate::ui::targets::open_target(w, &t);
    }
}

// ---------------------------------------------------------------------------------------- out of sight

thread_local! {
    static SHIELD: RefCell<Option<glib::SourceId>> = const { RefCell::new(None) };
}

/// The vault opened by itself while VaultCtrl wasn't in front: its overview picture shows nothing of it either.
pub fn opened_by_itself(w: &Window) {
    if !any_window_active() {
        shield_later(w);
    }
}

/// Away from VaultCtrl for a second: the window shows only the app's name, so the overview of open apps
/// shows nothing of the vault. Not a lock. Only where a window fills the screen: with windows side by
/// side you may be reading a code in one and typing it in the other. (A menu opening is much shorter.)
fn shield_later(w: &Window) {
    shield_in_a_second(w, false);
}

/// `file`: a second ago VaultCtrl's own file window was in front.
fn shield_in_a_second(w: &Window, file: bool) {
    unshield_timer();
    if !w.widget().is_maximized() {
        return;
    }
    let id = glib::timeout_add_local_once(std::time::Duration::from_secs(1), move || {
        SHIELD.with(|s| s.borrow_mut().take());
        let Some(w) = Window::current() else { return };
        // (Our own file window is in front: you haven't left.)
        if file_window(|o| o.is_active()) {
            return shield_in_a_second(&w, true);
        }
        // (Now it isn't, and neither is the app: something else came over the file window. That is leaving.)
        if let (true, true, false, Some(ms)) = (file, w.unlocked(), any_window_active(), timeout_ms()) {
            away::here();
            away::left();
            if let Some(id) = TIMER.with(|t| t.borrow_mut().take()) {
                id.remove();
            }
            arm(ms.max(400) + 50);
        }
        if w.unlocked() && !any_window_active() && !cover::shown(w.widget()) {
            cover::show(w.widget(), &message_view("system-lock-screen-symbolic", "VaultCtrl", None));
        }
    });
    SHIELD.with(|s| s.replace(Some(id)));
}

fn unshield_timer() {
    if let Some(id) = SHIELD.with(|s| s.borrow_mut().take()) {
        id.remove();
    }
}

/// Back in VaultCtrl: only when it isn't locked (then the lock is what covers it).
fn unshield() {
    unshield_timer();
    if let Some(w) = Window::current().filter(|w| w.unlocked() && cover::shown(w.widget())) {
        cover::hide(w.widget());
    }
}

// ---------------------------------------------------------------------------------------- unlocking

fn session(w: &Window) -> Option<Arc<Session>> {
    w.session()
}

/// "Never" as timeout: the user key comes back from the keyring at start.
pub fn auto_key(u: &store::Unlock) -> Option<SymKey> {
    if u.only_password() || u.auto_wrapped.is_empty() {
        return None;
    }
    SymKey::from_bytes(&store::unwrap_with(keys::AUTO, &u.auto_wrapped)?).ok()
}

/// After any unlock: keep the helper copies of the key up to date.
fn after_unlock(w: &Window, with_secret: bool) {
    let Some(s) = session(w) else { return };
    let Some(user) = s.user_key() else { return };
    if with_secret {
        store::mark_secret_used();
    }
    let u = store::unlock_state();
    let p = prefs::load();
    if p.vault_timeout == -2 {
        if u.auto_wrapped.is_empty() {
            if let Some(wr) = store::wrap_with(keys::AUTO, &user.to_bytes()) {
                store::update_unlock(|x| x.auto_wrapped = wr);
            }
        }
    } else if !u.auto_wrapped.is_empty() {
        keys::delete(keys::AUTO);
        store::update_unlock(|x| x.auto_wrapped.clear());
    }
    // A PIN that only lives in memory comes back once the master password was used (Bitwarden keeps
    // the PIN itself encrypted with the user key for this).
    if u.pin_set && store::pin_protected().is_none() && !u.pin_encrypted.is_empty() {
        if let Ok(pin) = crypto::dec(&u.pin_encrypted, &user) {
            let pin = Zeroizing::new(pin);
            let a = s.account();
            let user2 = user.clone();
            let (w, s) = (w.clone(), s.clone());
            rt::spawn_local(async move {
                let r = rt::run(async move { tokio::task::spawn_blocking(move || session::pin_protect(&pin, &a, &user2)).await }).await;
                if let Some(wr) = r.ok().and_then(Result::ok).filter(|_| still(&w, &s)) {
                    store::set_pin_memory(wr);
                }
            });
        }
    }
}

fn unlocked(w: &Window, with_secret: bool) {
    after_unlock(w, with_secret);
    away::here();
    crate::ui::quick::on_unlock();
    w.show_vault();
    // (A file window from before the lock is back in front: again a trip of its own, five minutes at most.)
    if file_window(|o| o.is_visible()) {
        expect_return();
    }
}

/// Just logged in with the master password: open the vault and sync it.
pub fn logged_in(w: &Window) {
    store::password_right();
    unlocked(w, true);
    if !prefs::load().sync_on_unlock {
        w.sync(true);
    }
}

/// Unlock with the master password (slow KDF, off the main thread). `done(error)`.
pub fn unlock_password(w: &Window, password: Zeroizing<String>, done: impl Fn(Option<String>) + 'static) {
    let Some(s) = session(w) else { return };
    crate::data::guard::ask_again();
    let w = w.clone();
    rt::spawn_local(async move {
        let s2 = s.clone();
        let r = rt::run(async move { tokio::task::spawn_blocking(move || s2.unlock_with_password(&password)).await }).await;
        // Logged out meanwhile: nothing opens, and nothing is written.
        if !still(&w, &s) {
            return;
        }
        match r {
            Ok(Ok(true)) => {
                store::password_right();
                done(None);
                unlocked(&w, true);
            }
            Ok(Ok(false)) if store::is_key_changed() => done(Some(t("Wrong master password. If it was changed together with the encryption key, use the new one, or log out and log in again.").into())),
            Ok(Ok(false)) => done(Some(t("Wrong master password").into())),
            _ => done(Some(t("Couldn't check the password. This doesn't count as a wrong try.").into())),
        }
    });
}

/// Unlock with the PIN. After 5 wrong PINs the master password is needed.
pub fn unlock_pin(w: &Window, pin: Zeroizing<String>, done: impl Fn(Option<String>) + 'static) {
    crate::data::guard::ask_again();
    // One PIN at a time, and none past the limit. The pad stays usable while a PIN is checked (⌫ and
    // a digit, OK or Enter send another one), so without this many PINs could be tried at once,
    // before the fifth wrong one is counted. A PIN sent meanwhile is dropped; the running check
    // clears the pad when it ends.
    if PIN_CHECKING.with(Cell::get) {
        return;
    }
    let u = store::unlock_state();
    if u.only_password() {
        done(Some(only_password_text(&u).into()));
        return;
    }
    if u.pin_failures >= store::MAX_PIN_FAILURES {
        done(Some(t("Too many wrong PINs. Unlock with your master password.").into()));
        return;
    }
    let (Some(s), Some(wrapped)) = (session(w), store::pin_protected()) else {
        done(Some(t("Use your master password").into()));
        return;
    };
    PIN_CHECKING.with(|c| c.set(true));
    let w = w.clone();
    rt::spawn_local(async move {
        let s2 = s.clone();
        let r = rt::run(async move {
            tokio::task::spawn_blocking(move || {
                let a = s2.account();
                session::pin_unlock(&pin, &a, &wrapped).and_then(|k| s2.unlock_with_key(k))
            })
            .await
        })
        .await;
        PIN_CHECKING.with(|c| c.set(false));
        if !still(&w, &s) {
            return;
        }
        match r {
            Ok(Ok(())) => {
                done(None);
                unlocked(&w, true);
            }
            // (The right PIN, for a key that isn't the account's any more.)
            Ok(Err(e)) if e.is::<KeyChanged>() => {
                store::key_changed();
                w.lock();
            }
            _ => {
                let u = store::update_unlock(|u| u.pin_failures += 1);
                let left = store::MAX_PIN_FAILURES.saturating_sub(u.pin_failures);
                done(Some(if left == 0 { t("Too many wrong PINs. Unlock with your master password.").to_string() } else { crate::i18n::plural(left as i64, "Wrong PIN. {n} try left.", "Wrong PIN. {n} tries left.", &[]) }));
            }
        }
    });
}

/// Opens the vault after a match, asked for when it had been locked `at` times.
async fn unlock_fingerprint(w: &Window, at: u32) -> Result<(), String> {
    let Some(s) = session(w) else { return Err(String::new()) };
    let u = store::unlock_state();
    if u.only_password() {
        return Err(only_password_text(&u).into());
    }
    let wrapped = u.bio_wrapped.clone();
    crate::data::guard::ask_again();
    let key = rt::run(async move { tokio::task::spawn_blocking(move || store::unwrap_with(keys::BIOMETRIC, &wrapped)).await.ok().flatten() }).await;
    // The keyring may have taken its time: what allowed this finger must still hold.
    let now = store::unlock_state();
    if !still(w, &s) || locks() != at || now.only_password() || now.bio_wrapped != u.bio_wrapped || w.unlocked() {
        return Err(String::new());
    }
    let key = key.and_then(|b| SymKey::from_bytes(&b).ok()).ok_or_else(|| t("Fingerprint unlock isn't set up any more.").to_string())?;
    if let Err(e) = s.unlock_with_key(key) {
        if e.is::<KeyChanged>() {
            store::key_changed();
            w.lock();
            return Err(String::new());
        }
        return Err(crate::i18n::err(&e));
    }
    unlocked(w, false);
    Ok(())
}

// ---------------------------------------------------------------------------------------- PIN and fingerprint settings

/// Turns PIN unlock on. `persistent`: the PIN also works after VaultCtrl restarts.
pub fn enable_pin(w: &Window, pin: Zeroizing<String>, persistent: bool, done: impl Fn(bool) + 'static) {
    let Some(s) = session(w) else { return };
    let Some(user) = s.user_key() else { return };
    let len = pin.len();
    let enc_pin = crypto::enc(&pin, &user);
    let w = w.clone();
    rt::spawn_local(async move {
        let a = s.account();
        let r = rt::run(async move { tokio::task::spawn_blocking(move || session::pin_protect(&pin, &a, &user)).await }).await;
        match r {
            Ok(Ok(wrapped)) if still(&w, &s) => {
                done(store::set_pin_protected(Some(wrapped), persistent, len, enc_pin));
            }
            _ => done(false),
        }
    });
}

pub fn disable_pin() {
    store::set_pin_protected(None, false, 0, String::new());
}

pub fn disable_fingerprint() {
    crate::data::guard::ask_again();
    keys::delete(keys::BIOMETRIC);
    store::update_unlock(|u| {
        u.bio_wrapped.clear();
        u.bio_fingers.clear();
    });
}

/// True while the page that shows now stays in front, with the same tab: a question to the reader belongs to that page, and
/// ends with it.
pub fn page_stays(win: &Window) -> impl Fn() -> bool + 'static {
    let nav = win.nav().clone();
    let (page, tab) = (nav.visible_page(), crate::ui::home::tab_name());
    move || nav.visible_page() == page && crate::ui::home::tab_name() == tab
}

/// Turns fingerprint unlock on after a fingerprint match, asked for when the vault had been locked `at` times.
pub async fn enable_fingerprint(w: &Window, at: u32) -> Result<(), String> {
    let s = session(w).ok_or_default()?;
    let user = s.user_key().ok_or_default()?;
    let (front, stays) = (w.widget().clone(), page_stays(w));
    if !fprint::available().await {
        return Err(t("Set up a fingerprint on this phone first").into());
    }
    if fprint::ask(None, || locks() == at && front.is_active() && stays()).await != Answer::Match {
        // (Locked meanwhile: nothing to say on the lock.)
        return Err(if locks() == at { t("Couldn't set up fingerprint unlock").into() } else { String::new() });
    }
    // Without an answer about the fingers it stays off (an empty list would turn it off at the next lock).
    let Some(fingers) = fprint::fingers().await.filter(|f| !f.is_empty()) else { return Err(t("Couldn't set up fingerprint unlock").into()) };
    if !still(w, &s) || locks() != at {
        return Err(String::new());
    }
    crate::data::guard::ask_again();
    keys::delete(keys::BIOMETRIC);
    let wrapped = store::wrap_with(keys::BIOMETRIC, &user.to_bytes()).ok_or_else(|| t("Couldn't open the keyring.").to_string())?;
    store::update_unlock(|u| {
        u.bio_wrapped = wrapped;
        u.bio_fingers = fingers;
    });
    store::mark_secret_used();
    Ok(())
}

trait OrDefault<T> {
    fn ok_or_default(self) -> Result<T, String>;
}
impl<T> OrDefault<T> for Option<T> {
    fn ok_or_default(self) -> Result<T, String> {
        self.ok_or_else(|| t("The vault is locked").to_string())
    }
}

// ---------------------------------------------------------------------------------------- the lock screen

fn dots(b: &gtk::Box, n: usize, max: usize) {
    clear(b);
    for i in 0..max.max(n).max(PIN_MIN) {
        let d = gtk::Box::builder().css_classes(["pin-dot"]).build();
        if i < n {
            d.add_css_class("filled");
        }
        b.append(&d);
    }
}

fn shake(w: &impl IsA<gtk::Widget>) {
    let w = w.clone().upcast::<gtk::Widget>();
    let start = glib::monotonic_time();
    glib::timeout_add_local(std::time::Duration::from_millis(16), move || {
        let s = (glib::monotonic_time() - start) as f64 / 1000.0;
        let x = (s / 30.0 * std::f64::consts::PI).sin() * 14.0 * (1.0 - s / 250.0).max(0.0);
        w.set_margin_start(x.max(0.0) as i32);
        w.set_margin_end((-x).max(0.0) as i32);
        if s > 250.0 {
            w.set_margin_start(0);
            w.set_margin_end(0);
            return glib::ControlFlow::Break;
        }
        glib::ControlFlow::Continue
    });
    crate::app::haptic(crate::haptic::FIRM);
}

/// Back to where the text is: on its side the page is longer than the window, and who had scrolled down to the last digits
/// saw neither the dots nor "Wrong PIN". (Once after a try and at a new step, never from the countdown: the page would go
/// up every second.)
fn to_top(dots: &gtk::Box) {
    if let Some(v) = dots.ancestor(gtk::Viewport::static_type()).and_downcast::<gtk::Viewport>() {
        v.set_scroll_to_focus(false);
        // (With large text the message lies under the edge even then: as far down as the dots under it need.)
        let end = v.child().and_then(|c| dots.compute_point(&c, &gtk::graphene::Point::new(0.0, dots.height() as f32 + 12.0)));
        if let Some(a) = v.vadjustment() {
            a.set_value(end.map_or(0.0, |p| (p.y() as f64 - a.page_size()).max(0.0)));
        }
    }
}

/// The PIN pad: digits, delete, and OK once long enough. `submit(pin)`.
fn pin_pad(len: usize, submit: Rc<dyn Fn(Zeroizing<String>)>) -> (gtk::Box, gtk::Box, Rc<RefCell<Zeroizing<String>>>) {
    let root = vbox(14);
    root.set_halign(gtk::Align::Center);
    let dots_box = gtk::Box::builder().spacing(10).halign(gtk::Align::Center).margin_top(6).margin_bottom(6).build();
    dots_box.set_size_request(-1, 16);
    root.append(&dots_box);
    let pin: Rc<RefCell<Zeroizing<String>>> = Rc::new(RefCell::new(Zeroizing::new(String::new())));
    dots(&dots_box, 0, len);
    let keys_grid = gtk::Grid::builder().row_spacing(10).column_spacing(14).halign(gtk::Align::Center).build();
    let ok = gtk::Button::builder().label(t("Unlock")).css_classes(["pill-button"]).halign(gtk::Align::Center).build();
    // (Its room stays while it is hidden, so the keys stay where they are when it comes.)
    let show_ok = |ok: &gtk::Button, on: bool| {
        ok.set_sensitive(on);
        ok.set_opacity(if on { 1.0 } else { 0.0 });
        ok.update_state(&[gtk::accessible::State::Hidden(!on)]);
    };
    show_ok(&ok, false);
    let changed: Rc<dyn Fn()> = {
        let (pin, dots_box, ok, submit) = (pin.clone(), dots_box.clone(), ok.clone(), submit.clone());
        Rc::new(move || {
            let n = pin.borrow().len();
            dots(&dots_box, n, len);
            show_ok(&ok, n >= PIN_MIN && n != len);
            if len > 0 && n == len {
                let p = Zeroizing::new(pin.borrow().to_string());
                submit(p);
            }
        })
    };
    for (i, k) in ["1", "2", "3", "4", "5", "6", "7", "8", "9", "", "0", "⌫"].iter().enumerate() {
        if k.is_empty() {
            continue;
        }
        let b = gtk::Button::builder().label(*k).css_classes(["pin-key"]).build();
        if *k == "⌫" {
            b.set_tooltip_text(Some(t("Delete")));
            // (Read aloud as this, not as "⌫".)
            b.reset_relation(gtk::AccessibleRelation::LabelledBy);
            b.update_property(&[gtk::accessible::Property::Label(t("Delete"))]);
            b.add_css_class("flat");
        }
        let (pin, changed, k) = (pin.clone(), changed.clone(), k.to_string());
        b.connect_clicked(move |_| {
            {
                let mut p = pin.borrow_mut();
                if k == "⌫" {
                    p.pop();
                } else {
                    crate::app::haptic(crate::haptic::TOUCH);
                    if p.len() < PIN_MAX {
                        p.push_str(&k);
                    }
                }
            }
            changed();
        });
        keys_grid.attach(&b, (i % 3) as i32, (i / 3) as i32, 1, 1);
    }
    root.append(&keys_grid);
    {
        let (pin, submit) = (pin.clone(), submit.clone());
        ok.connect_clicked(move |_| {
            let p = Zeroizing::new(pin.borrow().to_string());
            if p.len() >= PIN_MIN {
                submit(p);
            }
        });
    }
    root.append(&ok);
    // A keyboard works too.
    let key = gtk::EventControllerKey::new();
    {
        let (pin, changed, ok, pad) = (pin.clone(), changed.clone(), ok.clone(), root.downgrade());
        key.connect_key_pressed(move |_, k, _, _| {
            if let Some(c) = k.to_unicode().filter(|c| c.is_ascii_digit()) {
                if pin.borrow().len() < PIN_MAX {
                    pin.borrow_mut().push(c);
                }
                changed();
                return glib::Propagation::Stop;
            }
            if k == gtk::gdk::Key::BackSpace {
                pin.borrow_mut().pop();
                changed();
                return glib::Propagation::Stop;
            }
            if k == gtk::gdk::Key::Return || k == gtk::gdk::Key::KP_Enter {
                ok.emit_clicked();
                return glib::Propagation::Stop;
            }
            use gtk::gdk::Key;
            if matches!(k, Key::Tab | Key::ISO_Left_Tab | Key::Up | Key::Down | Key::Left | Key::Right) {
                if let Some(v) = pad.upgrade().and_then(|p| p.ancestor(gtk::Viewport::static_type())).and_downcast::<gtk::Viewport>() {
                    v.set_scroll_to_focus(true);
                }
            }
            glib::Propagation::Proceed
        });
    }
    root.add_controller(key);
    // Opened on its side the page went to its end: it had followed the focus, which is on the whole pad. The title and the dots
    // were out of sight. (The first Tab or arrow key makes it follow again; the master password's field is always followed.)
    let follow = |r: &gtk::Box, on: bool| {
        if let Some(v) = r.ancestor(gtk::Viewport::static_type()).and_downcast::<gtk::Viewport>() {
            v.set_scroll_to_focus(on);
        }
    };
    root.connect_map(move |r| follow(r, false));
    root.connect_unmap(move |r| follow(r, true));
    root.set_focusable(true);
    root.connect_map(|r| {
        let r = r.clone();
        glib::idle_add_local_once(move || {
            r.grab_focus();
        });
    });
    (root, dots_box, pin)
}

/// The unlock form (used by the lock page and the quick window): master password or PIN, fingerprint.
pub fn unlock_view(w: &Window, compact: bool) -> gtk::Box {
    let root = vbox(14);
    root.set_valign(gtk::Align::Center);
    root.set_margin_top(24);
    root.set_margin_bottom(24);
    root.set_margin_start(20);
    root.set_margin_end(20);
    let a = w.session().map(|s| s.account()).unwrap_or_default();
    if !compact {
        let badge = icon("system-lock-screen-symbolic", 30, &["lock-badge"]);
        badge.set_halign(gtk::Align::Center);
        root.append(&badge);
        root.append(&gtk::Label::builder().label("VKNXWORKS · CTRL").css_classes(["lock-brand"]).build());
    }
    root.append(&gtk::Label::builder().label(t("Your vault is locked")).css_classes(["title-1"]).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).justify(gtk::Justification::Center).build());
    let host = url::Url::parse(&a.urls.vault).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    root.append(&gtk::Label::builder().label(format!("{} · {}", a.email, host)).css_classes(["ctrl-meta"]).wrap(true).justify(gtk::Justification::Center).build());
    let message = gtk::Label::builder().wrap(true).justify(gtk::Justification::Center).max_width_chars(32).css_classes(["dim-label"]).build();
    // With a PIN pad, the text keeps the room of its longest line, so the keys stay where they are when it comes or
    // changes. (Only the child of the stack that shows is seen or read aloud; its size is that of the largest.)
    let keep = store::pin_available();
    if keep {
        message.set_valign(gtk::Align::Start);
        let room = gtk::Stack::new();
        room.add_child(&message);
        room.set_visible_child(&message);
        for x in [crate::i18n::plural(4, "Wrong PIN. {n} try left.", "Wrong PIN. {n} tries left.", &[]), t("Touch the fingerprint sensor").to_string()] {
            let l = gtk::Label::builder().label(&x).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).justify(gtk::Justification::Center).max_width_chars(32).accessible_role(gtk::AccessibleRole::Presentation).build();
            l.update_state(&[gtk::accessible::State::Hidden(true)]);
            room.add_child(&l);
        }
        root.append(&room);
    } else {
        root.append(&message);
    }
    let set_msg: Rc<dyn Fn(&str, bool)> = {
        let m = message.clone();
        Rc::new(move |text: &str, err: bool| {
            m.set_label(text);
            if err { m.add_css_class("error-text") } else { m.remove_css_class("error-text") }
            m.set_visible(keep || !text.is_empty());
        })
    };
    let stack = gtk::Stack::builder().transition_type(gtk::StackTransitionType::Crossfade).vhomogeneous(false).build();
    root.append(&stack);

    // The master password.
    let pw_box = vbox(12);
    let entry = password_entry(t("Master password"));
    entry.add_css_class("card");
    entry.set_width_request(280);
    pw_box.append(&entry);
    let go = primary(t("Unlock"));
    pw_box.append(&go);
    let busy = Rc::new(Cell::new(false));
    let submit_pw: Rc<dyn Fn()> = {
        let (w, entry, go, busy, set_msg) = (w.clone(), entry.clone(), go.clone(), busy.clone(), set_msg.clone());
        Rc::new(move || {
            let p = Zeroizing::new(entry.text().to_string());
            if p.is_empty() || busy.replace(true) {
                return;
            }
            go.set_sensitive(false);
            set_msg(t("Unlocking…"), false);
            let (entry, go, busy, set_msg, e2) = (entry.clone(), go.clone(), busy.clone(), set_msg.clone(), entry.clone());
            unlock_password(&w, p, move |err| {
                busy.set(false);
                go.set_sensitive(true);
                entry.set_text("");
                match err {
                    Some(e) => {
                        set_msg(&e, true);
                        shake(&e2);
                    }
                    None => set_msg("", false),
                }
            });
        })
    };
    {
        let s = submit_pw.clone();
        go.connect_clicked(move |_| s());
        let s = submit_pw.clone();
        entry.connect_activate(move |_| s());
    }
    stack.add_named(&pw_box, Some("password"));

    // The PIN.
    let u = store::unlock_state();
    let pin_len = u.pin_length;
    let pad_holder = vbox(0);
    {
        let (w2, set_msg2, holder) = (w.clone(), set_msg.clone(), pad_holder.clone());
        let pad_ref: Rc<RefCell<Option<(gtk::Box, Rc<RefCell<Zeroizing<String>>>)>>> = Rc::new(RefCell::new(None));
        let pr = pad_ref.clone();
        let stack2 = stack.clone();
        let submit: Rc<dyn Fn(Zeroizing<String>)> = Rc::new(move |pin| {
            set_msg2(t("Unlocking…"), false);
            let (set_msg3, pr2, stack3) = (set_msg2.clone(), pr.clone(), stack2.clone());
            unlock_pin(&w2, pin, move |err| {
                if let Some((dots_box, pin)) = pr2.borrow().as_ref() {
                    pin.borrow_mut().clear();
                    dots(dots_box, 0, pin_len);
                    if err.is_some() {
                        shake(dots_box);
                        to_top(dots_box);
                    }
                }
                match err {
                    Some(e) => {
                        set_msg3(&e, true);
                        if !store::pin_available() {
                            stack3.set_visible_child_name("password");
                        }
                    }
                    None => set_msg3("", false),
                }
            });
        });
        let (pad, dots_box, pin) = pin_pad(pin_len, submit);
        pad_ref.replace(Some((dots_box, pin)));
        holder.append(&pad);
    }
    stack.add_named(&pad_holder, Some("pin"));
    let use_pw = gtk::Button::builder().label(t("Use master password")).css_classes(["flat"]).halign(gtk::Align::Center).build();
    crate::ui::widgets::two_lines(&use_pw);
    let use_pin = gtk::Button::builder().label(t("Use PIN")).css_classes(["flat"]).halign(gtk::Align::Center).build();
    crate::ui::widgets::two_lines(&use_pin);
    let pin_ok = store::pin_available();
    stack.set_visible_child_name(if pin_ok { "pin" } else { "password" });
    use_pw.set_visible(pin_ok);
    use_pin.set_visible(false);
    {
        let (st, a, b, e) = (stack.clone(), use_pw.clone(), use_pin.clone(), entry.clone());
        use_pw.connect_clicked(move |_| {
            st.set_visible_child_name("password");
            a.set_visible(false);
            b.set_visible(store::pin_available());
            e.grab_focus();
        });
        let (st, a, b) = (stack.clone(), use_pw.clone(), use_pin.clone());
        use_pin.connect_clicked(move |_| {
            st.set_visible_child_name("pin");
            b.set_visible(false);
            a.set_visible(true);
        });
    }
    if u.only_password() {
        set_msg(only_password_text(&u), false);
    } else if !pin_ok && u.pin_set {
        set_msg(if u.pin_failures >= store::MAX_PIN_FAILURES { t("Too many wrong PINs. Unlock with your master password.") } else { t("Enter your master password once after VaultCtrl restarts; then the PIN works again.") }, false);
    }
    // The fingerprint.
    let finger = gtk::Button::builder().css_classes(["outline-button"]).halign(gtk::Align::Center).build();
    finger.set_child(Some(&adw::ButtonContent::builder().icon_name("auth-fingerprint-symbolic").label(t("Use fingerprint")).can_shrink(true).build()));
    let bio = store::fingerprint_allowed();
    finger.set_visible(bio);
    if bio {
        // Asked while this view shows in the window in front. (The button is held weakly: it holds this.)
        let at = Rc::new(Cell::new(locks()));
        let (say1, say2, m1) = (set_msg.clone(), set_msg.clone(), message.clone());
        let (w, f1, f2, at2) = (w.clone(), finger.downgrade(), finger.downgrade(), at.clone());
        let ask = fprint::offer(&root, fprint::Page {
            fingers: Box::new(|| store::fingerprint_allowed().then(|| store::unlock_state().bio_fingers)),
            asking: Box::new(move |on| {
                if let Some(f) = f1.upgrade() {
                    f.set_sensitive(!on);
                }
                if on {
                    at.set(locks());
                    say1(t("Touch the fingerprint sensor"), false);
                } else if m1.label() == t("Touch the fingerprint sensor") {
                    say1("", false);
                }
            }),
            answer: Box::new(move |a| {
                let (w, f, say, at) = (w.clone(), f2.clone(), say2.clone(), at2.get());
                rt::spawn_local(async move {
                    let r = match a {
                        _ if w.unlocked() => return,
                        Answer::Match => unlock_fingerprint(&w, at).await,
                        Answer::Changed => {
                            disable_fingerprint();
                            Err(t("A fingerprint was added or removed. Unlock with your master password or PIN, then turn fingerprint unlock on again.").into())
                        }
                        Answer::No => Err(t("Couldn't unlock with your fingerprint.").into()),
                        Answer::Busy | Answer::Left => return,
                    };
                    if let Err(e) = r {
                        say(&e, true);
                        if let Some(f) = f.upgrade() {
                            f.set_visible(store::fingerprint_allowed());
                        }
                    }
                });
            }),
        });
        finger.connect_clicked(move |_| ask());
    } else if !u.bio_wrapped.is_empty() && !pin_ok && !u.only_password() {
        set_msg(t("Your master password is needed after the phone restarts and every 72 hours; then the fingerprint works again."), false);
    }
    let bottom = vbox(4);
    bottom.set_halign(gtk::Align::Center);
    bottom.append(&finger);
    bottom.append(&use_pw);
    bottom.append(&use_pin);
    if !compact {
        let out = gtk::Button::builder().label(t("Log out")).css_classes(["flat"]).build();
        let w2 = w.clone();
        out.connect_clicked(move |_| {
            cover::own(|| ask_log_out(&w2));
        });
        bottom.append(&out);
    }
    root.append(&bottom);
    if !pin_ok {
        root.connect_map(move |_| {
            let e = entry.clone();
            glib::idle_add_local_once(move || {
                e.grab_focus();
            });
        });
    }
    root
}

pub fn page(w: &Window) -> adw::NavigationPage {
    let view = unlock_view(w, false);
    let clamp = adw::Clamp::builder().maximum_size(420).child(&view).build();
    let sw = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&clamp).build();
    let tv = adw::ToolbarView::new();
    let hb = adw::HeaderBar::builder().show_title(false).css_classes(["home-top"]).build();
    hb.pack_start(&gtk::Label::builder().label("VaultCtrl").css_classes(["wordmark"]).build());
    tv.add_top_bar(&hb);
    tv.set_content(Some(&sw));
    adw::NavigationPage::builder().title(t("Locked")).tag("lock").can_pop(false).child(&tv).build()
}

/// While the keyring hasn't answered. Said only after a moment: mostly it's there before you can read it.
pub fn waiting_page() -> adw::NavigationPage {
    let b = message_view("system-lock-screen-symbolic", t("Waiting for the keyring"), Some(t("VaultCtrl seals its files with a key kept in the phone's keyring, and it hasn't answered yet.")));
    b.set_visible(false);
    let weak = b.downgrade();
    glib::timeout_add_local_once(std::time::Duration::from_millis(600), move || {
        if let Some(b) = weak.upgrade() {
            b.set_visible(true);
        }
    });
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
    tv.set_content(Some(&b));
    adw::NavigationPage::builder().title("VaultCtrl").can_pop(false).child(&tv).build()
}

/// The keyring couldn't be opened (VaultCtrl's files are sealed with a key kept there).
pub fn keyring_page(w: &Window) -> adw::NavigationPage {
    let b = message_view("dialog-warning-symbolic", t("Couldn't open the keyring"), Some(t("VaultCtrl seals its files with a key kept in the keyring. Unlock the keyring, then try again.")));
    let retry = gtk::Button::builder().label(t("Try again")).css_classes(["pill-button"]).halign(gtk::Align::Center).build();
    retry.connect_clicked(|_| {
        // (Closed once, the keyring's own password prompt comes back when somebody asks for something that needs it.)
        crate::data::guard::ask_again();
        crate::restart_first_screen();
    });
    b.append(&retry);
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
    tv.set_content(Some(&b));
    let _ = w;
    adw::NavigationPage::builder().title("VaultCtrl").can_pop(false).child(&tv).build()
}

/// Asks for the master password again before showing or copying an item's secrets ("Master password
/// re-prompt"). `then` runs after the right password.
pub fn reprompt(w: &Window, then: impl Fn() + 'static) {
    ask_password(w, t("This item is protected. Enter your master password to continue."), false, move |_| then(), || {});
}

/// Asks for the master password before a setting makes the vault easier to open: with only the PIN, or a
/// vault left open, nobody gets a lasting way in. `then` runs after the right password, `left` when it was
/// left or the vault locked.
pub fn confirm_owner(w: &Window, then: impl Fn() + 'static, left: impl Fn() + 'static) {
    ask_password(w, t("Enter your master password to change how VaultCtrl unlocks."), false, move |_| then(), left);
}

/// Opens the saved copy with the master password it had then.
pub fn open_copy(w: &Window, then: impl Fn(Vault) + 'static) {
    ask_password(w, t("This copy needs the master password you had then."), true, move |v| v.into_iter().for_each(&then), || {});
}

/// The question of all three; with `copy` it is the saved copy's password. Checked on the phone, so also offline. After 5 wrong ones in a row the vault locks,
/// and only the master password opens it (store.rs).
fn ask_password(w: &Window, body: &str, copy: bool, then: impl Fn(Option<Vault>) + 'static, left: impl Fn() + 'static) {
    let d = adw::AlertDialog::new(Some(t("Confirm it's you")), Some(body));
    let right = Rc::new(Cell::new(false));
    {
        let right = right.clone();
        d.connect_closed(move |_| {
            if !right.get() {
                left();
            }
        });
    }
    let entry = password_entry(t("Master password"));
    let err = label("", &["error-text", "caption"]);
    err.set_visible(false);
    let b = vbox(6);
    b.append(&entry);
    b.append(&err);
    // Its own buttons: an AlertDialog closes the moment one of its responses is tapped, and once closed
    // it's freed (release.rs), so a slow check would bring back a dialog that does nothing any more.
    let go = gtk::Button::builder().label(t("Continue")).css_classes(["suggested-action"]).build();
    let cancel = gtk::Button::with_label(t("Cancel"));
    let buttons = vbox(10);
    buttons.set_margin_top(8);
    buttons.append(&go);
    buttons.append(&cancel);
    b.append(&buttons);
    d.set_extra_child(Some(&b));
    {
        let d = d.downgrade();
        cancel.connect_clicked(move |_| {
            if let Some(d) = d.upgrade() {
                d.close();
            }
        });
    }
    let then = Rc::new(then);
    let (w2, d2, e2, go2) = (w.clone(), d.downgrade(), entry.downgrade(), go.downgrade());
    let check: Rc<dyn Fn()> = Rc::new(move || {
        let (Some(s), Some(entry), Some(go)) = (w2.session(), e2.upgrade(), go2.upgrade()) else { return };
        if !go.is_sensitive() || entry.text().is_empty() {
            return;
        }
        go.set_sensitive(false);
        entry.set_sensitive(false);
        err.set_label(t("Checking…"));
        err.set_css_classes(&["dim-label", "caption"]);
        err.set_visible(true);
        let p = Zeroizing::new(entry.text().to_string());
        let (then, err, d2, w2, right) = (then.clone(), err.clone(), d2.clone(), w2.clone(), right.clone());
        store::count_password();
        rt::spawn_local(async move {
            let s2 = s.clone();
            let check = move || if copy { s2.copied_vault(Some(&p)).map(|v| (v.is_some(), v)) } else { s2.is_password(&p).map(|ok| (ok, None)) };
            let (ok, vault) = match rt::run(async move { tokio::task::spawn_blocking(check).await.unwrap_or_else(|e| Err(e.into())) }).await {
                Ok((ok, v)) => (Ok(ok), v),
                Err(e) => (Err(e), None),
            };
            if !still(&w2, &s) {
                return;
            }
            // (Also when the question was left meanwhile.)
            match ok {
                Ok(true) if copy => store::uncount_password(),
                Ok(true) => store::password_right(),
                Ok(false) if store::unlock_state().only_password() => {
                    if w2.unlocked() {
                        w2.lock();
                    }
                    return;
                }
                Ok(false) => {}
                Err(_) => store::uncount_password(),
            }
            // Locked or cancelled while the password was checked: what was asked for isn't done any more.
            let Some(d) = d2.upgrade().filter(|d| w2.unlocked() && w2.widget().dialogs().iter::<adw::Dialog>().flatten().any(|o| &o == d.upcast_ref::<adw::Dialog>())) else { return };
            if matches!(ok, Ok(true)) {
                right.set(true);
                d.force_close();
                then(vault);
                return;
            }
            err.set_label(&match ok {
                Err(e) => f("Couldn't check: {error}", &[("error", &crate::i18n::err(&e))]),
                Ok(_) => t("Wrong master password").to_string(),
            });
            err.set_css_classes(&["error-text", "caption"]);
            go.set_sensitive(true);
            entry.set_sensitive(true);
            entry.grab_focus();
        });
    });
    {
        let c = check.clone();
        go.connect_clicked(move |_| c());
        entry.connect_activate(move |_| check());
    }
    d.present(Some(w.widget()));
    glib::idle_add_local_once(move || {
        entry.grab_focus();
    });
}

/// The text for the vault timeout setting.
pub fn timeout_label(secs: i64) -> String {
    match secs {
        0 => t("Immediately").into(),
        -1 => t("When VaultCtrl restarts").into(),
        -2 => t("Never").into(),
        s if s < 3600 => crate::i18n::plural(s / 60, "{n} minute", "{n} minutes", &[]),
        s => crate::i18n::plural(s / 3600, "{n} hour", "{n} hours", &[]),
    }
}

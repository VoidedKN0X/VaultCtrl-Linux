// SPDX-License-Identifier: GPL-3.0-only
//! VaultCtrl for Linux phones: a native Bitwarden and Vaultwarden client on GTK4/libadwaita.
//!
//!   vaultctrl                open the app
//!   vaultctrl --quick        the quick search window: find an item, copy its username, password or code
//!   vaultctrl --generator    open the generator
//!   vaultctrl --new          a new login
//!   vaultctrl --lock         lock the vault now
//!   vaultctrl --sync         sync now
//!   vaultctrl bitwarden://duo-callback?…   the browser's answer after Duo (two-step login)

/// A test or debug hook from the environment (`<APP>_TAB`, …): only in builds with the
/// `testhooks` feature; release builds don't read (or contain) them.
#[macro_export]
macro_rules! hook {
    ($name:literal) => {{
        #[cfg(feature = "testhooks")]
        let v = std::env::var($name);
        #[cfg(not(feature = "testhooks"))]
        let v: Result<String, std::env::VarError> = Err(std::env::VarError::NotPresent);
        v
    }};
}

mod plain;
mod app;
mod data;
mod haptic;
mod i18n;
#[allow(dead_code)]
mod intact;
mod picsize;
mod rt;
mod theme;
mod ui;

use std::cell::{Cell, RefCell};
use std::sync::Arc;

use adw::prelude::*;
use gtk::{gio, glib};

/// VAULTCTRL_TEST=1: a separate instance for testing, with its own app ID, keyring items and
/// folders (vaultctrl-test). It never touches the VaultCtrl you use.
pub fn test_mode() -> bool {
    if !cfg!(feature = "testhooks") {
        return false;
    }
    static T: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *T.get_or_init(|| crate::hook!("VAULTCTRL_TEST").is_ok())
}

/// The application ID (also the keyring items' "application" attribute).
pub fn app_id() -> &'static str {
    if test_mode() { "com.vknxworks.VaultCtrl.Test" } else { "com.vknxworks.VaultCtrl" }
}

const RES: &str = "/com/vknxworks/VaultCtrl";

thread_local! {
    /// What the command line asked for, done once the window exists.
    static START: RefCell<Option<String>> = const { RefCell::new(None) };
    /// The account is being opened (the keyring is asked).
    static OPENING: Cell<bool> = const { Cell::new(false) };
    /// A lock came meanwhile: the never-lock key opens nothing then.
    static LOCK_WANTED: Cell<bool> = const { Cell::new(false) };
    static LATER: RefCell<Vec<Box<dyn FnOnce()>>> = const { RefCell::new(vec![]) };
}

fn simple(app: &adw::Application, name: &str, f: impl Fn(&ui::window::Window) + 'static) {
    let a = gio::SimpleAction::new(name, None);
    a.connect_activate(move |_, _| {
        if let Some(w) = ui::window::Window::current() {
            f(&w);
        }
    });
    app.add_action(&a);
}

/// What the account's files and the keyring gave: the session, and the never-lock key when that is on.
struct Opened {
    session: vaultcore::bw::session::Session,
    key: Option<vaultcore::bw::crypto::SymKey>,
}

/// The files are sealed with a key from the keyring, and it may take its time to answer: not on the window's thread.
/// None: the keyring can't be opened.
fn open_account(never_lock: bool) -> Option<Opened> {
    let account = data::store::load_account()?;
    let session = vaultcore::bw::session::Session::resume(account, data::store::load_tokens(), data::store::load_cache(), Arc::new(data::store::Sealed::new()), &ui::window::device_name());
    // The wrong tries the keyring remembers are asked for here too, so the lock screen has them.
    let unlock = data::store::unlock_state();
    Some(Opened { session, key: if never_lock { ui::lock::auto_key(&unlock) } else { None } })
}

/// The first screen: the vault (unlocked by the never-lock key), the lock screen, or the login.
fn first_screen(win: &ui::window::Window) {
    if !data::store::has_account() {
        win.replace(&[ui::login::page(win)]);
        ready();
        return;
    }
    if OPENING.with(|o| o.replace(true)) {
        return;
    }
    let never_lock = data::prefs::load().vault_timeout == -2;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(open_account(never_lock));
    });
    // Nearly always it answers at once: then nothing else shows first.
    match rx.recv_timeout(std::time::Duration::from_millis(400)) {
        Ok(o) => opened(win, o),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => opened(win, None),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            win.replace(&[ui::lock::waiting_page()]);
            let win = win.clone();
            rt::spawn_local(async move {
                let o = rt::run(async move { tokio::task::spawn_blocking(move || rx.recv().ok().flatten()).await.ok().flatten() }).await;
                opened(&win, o);
            });
        }
    }
}

fn opened(win: &ui::window::Window, o: Option<Opened>) {
    OPENING.with(|x| x.set(false));
    let lock = LOCK_WANTED.with(Cell::take);
    let Some(o) = o else {
        win.replace(&[ui::lock::keyring_page(win)]);
        ready();
        return;
    };
    // Logged out meanwhile: no session for an account that is gone.
    if !data::store::has_account() {
        win.replace(&[ui::login::page(win)]);
        ready();
        return;
    }
    let open = !lock && o.key.is_some_and(|k| o.session.unlock_with_key(k).is_ok());
    win.set_session(Some(Arc::new(o.session)));
    if open {
        win.show_vault();
        ui::lock::opened_by_itself(win);
    } else {
        win.cover_with_lock();
    }
    ready();
}

/// True: the account is still being opened, and the lock screen comes after that, also with "Never".
pub fn lock_when_opened() -> bool {
    let opening = OPENING.with(Cell::get);
    if opening {
        LOCK_WANTED.with(|l| l.set(true));
    }
    opening
}

/// Runs `f` once the first screen is there (the keyring may still be asked).
fn when_ready(f: impl FnOnce() + 'static) {
    if OPENING.with(|o| o.get()) {
        LATER.with(|l| l.borrow_mut().push(Box::new(f)));
    } else {
        f();
    }
}

fn ready() {
    for f in LATER.with(|l| l.take()) {
        f();
    }
}

pub fn restart_first_screen() {
    if let Some(w) = ui::window::Window::current() {
        first_screen(&w);
    }
}

fn startup(app: &adw::Application) {
    app::set(app);
    let p = data::prefs::load();
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::IconTheme::for_display(&display).add_resource_path(&format!("{RES}/icons"));
    }
    theme::init(RES, &p.theme, p.system_accent, p.reduce_transparency);
    #[cfg(feature = "testhooks")]
    ui::soak::font("VAULTCTRL_TEST_FONT");
    let win = ui::window::Window::new(app);
    first_screen(&win);
    ui::lock::watch_phone_lock();

    simple(app, "quick", |w| {
        let w = w.clone();
        when_ready(move || ui::quick::open(&w));
    });
    simple(app, "generator", |w| {
        w.present();
        ui::lock::when_unlocked(w, "tab:generator");
    });
    simple(app, "new", |w| {
        w.present();
        ui::lock::when_unlocked(w, "new:1");
    });
    simple(app, "lock", |w| {
        if !lock_when_opened() && w.unlocked() {
            w.lock();
        }
    });
    simple(app, "sync", |w| w.sync(false));
    let quit = gio::SimpleAction::new("quit", None);
    let a = app.clone();
    quit.connect_activate(move |_, _| a.quit());
    app.add_action(&quit);
    app.set_accels_for_action("app.quick", &["<Control>k"]);
    app.set_accels_for_action("app.lock", &["<Control>l"]);
}

fn activate(_app: &adw::Application) {
    let Some(w) = ui::window::Window::current() else { return };
    match START.with(|s| s.borrow_mut().take()).as_deref() {
        Some("quick") => {
            when_ready(move || ui::quick::open(&w));
            return;
        }
        Some("lock") => {
            if !lock_when_opened() && w.unlocked() {
                w.lock();
            }
            return;
        }
        Some("sync") => {
            when_ready(move || w.sync(false));
            return;
        }
        Some(other) => {
            w.present();
            ui::lock::when_unlocked(&w, other);
        }
        None => w.present(),
    }
    when_ready(move || ui::targets::run(&w));
}

fn main() -> glib::ExitCode {
    // The main thread owns the main context from here on: a thread that is ready before run() starts would take it otherwise, and the app wouldn't open.
    let context = gtk::glib::MainContext::default();
    let _main = context.acquire();
    // No core dumps: they would hold the unlocked vault's keys.
    data::guard::harden_process();
    let mut args: Vec<String> = std::env::args().collect();
    let _ = rt::rt();
    // Logging out that was cut off is finished before anything shows.
    if data::store::logout_pending() {
        data::store::forget_all();
    }
    gio::resources_register_include!("vaultctrl.gresource").expect("bundled resources");
    let app = adw::Application::builder().application_id(app_id()).flags(gio::ApplicationFlags::HANDLES_OPEN).build();
    app.connect_startup(startup);
    app.connect_activate(activate);
    // bitwarden://duo-callback?code=…&state=… from the browser after Duo.
    app.connect_open(|app, files, _| {
        activate(app);
        for f in files {
            ui::login::duo_callback(&f.uri());
        }
    });
    let wanted = [("--quick", "quick"), ("--generator", "tab:generator"), ("--new", "new:1"), ("--lock", "lock"), ("--sync", "sync")];
    let mut start: Option<&str> = None;
    args.retain(|a| match wanted.iter().find(|(flag, _)| a == flag) {
        Some((_, what)) => {
            start = Some(what);
            false
        }
        None => true,
    });
    if let Some(what) = start {
        // Already running: ask that instance (the window and its unlocked vault are there).
        if app.register(gio::Cancellable::NONE).is_ok() && app.is_remote() {
            let action = match what {
                "tab:generator" => "generator",
                "new:1" => "new",
                other => other,
            };
            app.activate_action(action, None);
            return glib::ExitCode::SUCCESS;
        }
        START.with(|s| s.replace(Some(what.to_string())));
    }
    app.run_with_args(&args)
}

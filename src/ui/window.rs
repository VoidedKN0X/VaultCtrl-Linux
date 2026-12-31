// SPDX-License-Identifier: GPL-3.0-only
//! The window and what the screens share: the signed-in account (session), the decrypted vault while
//! it's unlocked, and a small change bus so screens refresh themselves.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;

use crate::data::{prefs, store};
use crate::i18n::t;
use crate::rt;
use vaultcore::bw::model::{Item, Vault};
use vaultcore::bw::session::Session;

#[derive(Clone, Debug, PartialEq)]
pub enum Changed {
    /// The decrypted vault changed (sync, an edit, unlock).
    Vault,
    Prefs,
    Syncing,
}

type Listener = dyn Fn(&Changed) -> bool;

#[derive(Clone)]
pub struct Window(Rc<Inner>);

pub struct Inner {
    pub app: adw::Application,
    pub win: adw::ApplicationWindow,
    pub nav: adw::NavigationView,
    pub toasts: adw::ToastOverlay,
    pub session: RefCell<Option<Arc<Session>>>,
    pub vault: RefCell<Rc<Vault>>,
    pub syncing: Cell<bool>,
    pub sync_error: RefCell<Option<String>>,
    /// Weak: each screen keeps its own listener (release::tie), so a closed screen goes with it.
    listeners: RefCell<Vec<std::rc::Weak<Listener>>>,
    /// Messages that came while the vault was locked, shown once it's unlocked.
    told: RefCell<Vec<String>>,
}

thread_local! {
    static CURRENT: RefCell<Option<Window>> = const { RefCell::new(None) };
}

/// A short message at the bottom of whichever VaultCtrl window is in front.
pub fn toast(text: &str) {
    if crate::ui::quick::toast(text) {
        return;
    }
    if let Some(w) = Window::current() {
        w.toast(text);
    }
}

pub fn device_name() -> String {
    let model = std::fs::read_to_string("/proc/device-tree/model").ok().map(|s| s.trim_matches(char::from(0)).trim().to_string()).filter(|s| !s.is_empty());
    format!("VaultCtrl ({})", model.unwrap_or_else(|| "Linux".into()))
}

impl Window {
    pub fn new(app: &adw::Application) -> Self {
        let nav = adw::NavigationView::new();
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&nav));
        let win = adw::ApplicationWindow::builder().application(app).title("VaultCtrl").default_width(400).default_height(800).width_request(360).height_request(120).build();
        crate::ui::cover::install(&win, &toasts);
        let this = Self(Rc::new(Inner {
            app: app.clone(),
            win,
            nav,
            toasts,
            session: RefCell::new(None),
            vault: RefCell::new(Rc::new(Vault::default())),
            syncing: Cell::new(false),
            sync_error: RefCell::new(None),
            told: RefCell::default(), listeners: RefCell::new(vec![]),
        }));
        this.0.win.connect_is_active_notify(|_| crate::ui::lock::activity_changed());
        // Typing in a question goes on when the window gets lower or is turned (calm.rs).
        crate::ui::calm::dialogs(&this.0.win);
        // A page scrolls by finger from a text that can be marked (touchtext.rs).
        crate::ui::touchtext::install(&this.0.win);
        crate::ui::inview::pages(&this.0.win);
        crate::ui::release::watch(&this.0.win, &this.0.nav);
        CURRENT.with(|c| c.replace(Some(this.clone())));
        this
    }

    pub fn current() -> Option<Window> {
        CURRENT.with(|c| c.borrow().clone())
    }
    pub fn i(&self) -> &Inner {
        &self.0
    }
    pub fn app(&self) -> &adw::Application {
        &self.0.app
    }
    pub fn widget(&self) -> &adw::ApplicationWindow {
        &self.0.win
    }
    pub fn nav(&self) -> &adw::NavigationView {
        &self.0.nav
    }
    pub fn push(&self, p: &adw::NavigationPage) {
        self.0.nav.push(p);
    }
    pub fn pop(&self) {
        self.0.nav.pop();
    }
    pub fn present(&self) {
        self.0.win.present();
    }
    /// Messages sit above the floating tab bar while the tabs show, not on it.
    fn lift_toasts(&self) {
        if self.0.nav.visible_page().and_then(|p| p.tag()).is_some_and(|t| t == "home") {
            self.0.toasts.add_css_class("above-bar");
        } else {
            self.0.toasts.remove_css_class("above-bar");
        }
    }
    pub fn toast(&self, text: &str) {
        self.lift_toasts();
        let (text, at, again) = (text.to_string(), crate::ui::lock::locks(), Cell::new(false));
        crate::ui::says::say(&self.0.win, &self.0.toasts, move || {
            let toast = message(&text);
            // Made again: its sheet closed. When the app was locked since, the message ends there too.
            if again.replace(true) && crate::ui::lock::locks() != at {
                let toast = toast.clone();
                gtk::glib::idle_add_local_once(move || toast.dismiss());
            }
            toast
        });
    }

    /// A message that isn't lost behind the lock: it shows now, or once the vault is unlocked.
    pub fn tell(&self, text: &str) {
        if self.unlocked() {
            self.toast(text);
        } else {
            self.0.told.borrow_mut().push(text.to_string());
        }
    }

    /// Whether the vault locked since [at] (`lock::locks()` when a file window opened): then what was chosen
    /// isn't used, and the page says so.
    pub fn locked_since(&self, at: u32) -> bool {
        let locked = crate::ui::lock::locks() != at;
        if locked {
            self.tell(crate::i18n::t("VaultCtrl locked while you were choosing, so nothing was done. Choose again."));
        }
        locked
    }

    /// Calls `f` on every change until it returns false (its widget is gone).
    /// `owner` (its screen) keeps `f`, the list only a weak reference, so `f` holding the screen's
    /// widgets doesn't keep a closed screen alive.
    pub fn subscribe(&self, owner: &impl IsA<gtk::Widget>, f: impl Fn(&Changed) -> bool + 'static) {
        let f: Rc<Listener> = Rc::new(f);
        self.0.listeners.borrow_mut().push(crate::ui::release::tie(owner, f));
    }

    pub fn changed(&self, c: Changed) {
        let list = self.0.listeners.take();
        let keep: Vec<_> = list.into_iter().filter(|w| w.upgrade().is_some_and(|f| f(&c))).collect();
        let mut l = self.0.listeners.borrow_mut();
        let added = std::mem::take(&mut *l);
        *l = keep;
        l.extend(added);
    }

    pub fn session(&self) -> Option<Arc<Session>> {
        self.0.session.borrow().clone()
    }

    pub fn set_session(&self, s: Option<Arc<Session>>) {
        self.0.session.replace(s);
    }

    pub fn vault(&self) -> Rc<Vault> {
        self.0.vault.borrow().clone()
    }

    pub fn unlocked(&self) -> bool {
        self.session().is_some_and(|s| s.unlocked())
    }

    pub fn item(&self, id: &str) -> Option<Item> {
        self.vault().items.iter().find(|i| i.id == id).cloned()
    }

    /// Decrypts the vault again from the session (after unlock, sync or a change).
    pub async fn refresh(&self) {
        let Some(s) = self.session() else { return };
        let r = rt::run(async move { tokio::task::spawn_blocking(move || s.vault()).await.map_err(anyhow::Error::from).and_then(|r| r) }).await;
        match r {
            _ if self.key_changed() => {}
            // (Locked or logged out while it was being read.)
            _ if !self.unlocked() => {}
            Ok(v) => {
                self.0.vault.replace(Rc::new(v));
                self.changed(Changed::Vault);
            }
            Err(e) => self.toast(&crate::i18n::err(&e)),
        }
    }

    /// A sync found another account key: locks, and the lock page says why.
    fn key_changed(&self) -> bool {
        let changed = self.session().is_some_and(|s| s.take_key_changed());
        if changed {
            crate::data::store::key_changed();
            self.lock();
        }
        changed
    }

    /// Syncs with the server, then refreshes; errors show as a toast (the offline copy stays).
    pub fn sync(&self, quiet: bool) {
        let Some(s) = self.session() else { return };
        if self.0.syncing.replace(true) {
            return;
        }
        self.changed(Changed::Syncing);
        let w = self.clone();
        rt::spawn_local(async move {
            let r = rt::run(async move { s.sync().await }).await;
            w.0.syncing.set(false);
            match r {
                _ if w.key_changed() => {}
                Ok(()) => {
                    w.0.sync_error.replace(None);
                    w.refresh().await;
                    if !quiet {
                        w.toast(t("Vault synced"));
                    }
                }
                Err(e) => {
                    let msg = crate::i18n::err(&e);
                    w.0.sync_error.replace(Some(msg.clone()));
                    // (By its own words: the message is translated.)
                    if !quiet || e.is::<vaultcore::bw::api::Refused>() || format!("{e:#}").contains("log in again") {
                        w.toast(&crate::i18n::f("Couldn't sync: {error}", &[("error", &msg)]));
                    }
                }
            }
            w.changed(Changed::Syncing);
        });
    }

    /// Shows `pages` instead of the lock and of everything open now; what was open is freed
    /// (release.rs; a replace doesn't pop, so the pages are handed over here).
    pub fn replace(&self, pages: &[adw::NavigationPage]) {
        self.swap(pages);
        crate::ui::cover::hide(&self.0.win);
        if self.unlocked() {
            for m in self.0.told.take() {
                self.toast(&m);
            }
        }
    }

    fn swap(&self, pages: &[adw::NavigationPage]) {
        let stack = self.0.nav.navigation_stack();
        let old: Vec<gtk::Widget> = stack.iter::<gtk::Widget>().flatten().collect();
        self.0.nav.replace(pages);
        old.iter().for_each(crate::ui::release::removed);
    }

    /// The lock instead of the app (ui/cover.rs), and nothing of the vault left under it.
    pub fn cover_with_lock(&self) {
        crate::ui::cover::show(&self.0.win, &crate::ui::lock::page(self));
        self.swap(&[Self::blank()]);
    }

    /// An empty page under the lock: nothing of the vault is left in the window.
    fn blank() -> adw::NavigationPage {
        adw::NavigationPage::builder().title("VaultCtrl").child(&gtk::Box::new(gtk::Orientation::Vertical, 0)).build()
    }

    /// They may show decrypted things, so they go when locking (closing answers nothing with yes).
    fn close_dialogs(&self) {
        for d in self.0.win.dialogs().iter::<adw::Dialog>().flatten().collect::<Vec<_>>() {
            // (Hidden first: its closing would go on once the window is back, over the lock.)
            d.set_visible(false);
            d.force_close();
        }
    }

    /// The vault is open: show it.
    pub fn show_vault(&self) {
        self.replace(&[crate::ui::home::page(self)]);
        let w = self.clone();
        rt::spawn_local(async move {
            w.refresh().await;
            crate::ui::lock::run_pending(&w);
        });
        let lost = store::take_cache_lost();
        if lost {
            self.toast(t("The offline copy of your vault couldn't be read. It comes back with the next sync."));
        }
        if lost || prefs::load().sync_on_unlock {
            self.sync(true);
        }
        crate::ui::unreadable::tell(self.widget(), &[
            (prefs::path(), t("Settings: some are back to how they were at first, and the vault locks as soon as you leave. Check them.")),
            (prefs::kdf_path(), t("How strongly your server protects your master password: what VaultCtrl knew of it. It learns that again at the next login.")),
        ]);
    }

    /// Locks: the keys and the decrypted vault leave memory, the lock screen covers everything.
    pub fn lock(&self) {
        crate::ui::lock::locked();
        self.close_dialogs();
        if let Some(s) = self.session() {
            s.lock();
        }
        crate::data::keys::forget_unlock_keys();
        self.0.vault.replace(Rc::new(Vault::default()));
        crate::ui::clip::on_lock();
        crate::ui::health::forget();
        crate::ui::generator::forget_history();
        self.cover_with_lock();
        self.changed(Changed::Vault);
        crate::ui::quick::on_lock();
    }

    /// Logs out: everything about the account is deleted from this phone.
    pub fn logout(&self) {
        self.close_dialogs();
        if let Some(s) = self.session() {
            s.logout();
        }
        if !store::forget_all() {
            self.toast(t("VaultCtrl couldn't delete everything it kept on this phone. It tries again at the next start."));
        }
        self.set_session(None);
        self.0.vault.replace(Rc::new(Vault::default()));
        crate::ui::clip::on_lock();
        crate::ui::health::forget();
        crate::ui::generator::forget_history();
        self.replace(&[crate::ui::login::page(self)]);
        self.changed(Changed::Vault);
        crate::ui::quick::on_lock();
    }
}

/// A message: long text on several lines, never wider than the screen.
fn message(text: &str) -> adw::Toast {
    // A long text wraps (a toast wider than the phone would stick out of the window).
    let toast = adw::Toast::new("");
    // Fewer characters a line when the text is large, or the message is measured wider than the
    // screen, too low for its lines, and the first and last line are cut off.
    let chars = (30.0 * 98304.0 / gtk::Settings::default().map_or(98304, |s| s.gtk_xft_dpi()).max(98304) as f64) as i32;
    let label = gtk::Label::builder().label(text).wrap(text.chars().count() as i32 > chars).wrap_mode(gtk::pango::WrapMode::WordChar).max_width_chars(chars).justify(gtk::Justification::Center).build();
    toast.set_custom_title(Some(&label));
    // Time enough to read a long one.
    toast.set_timeout((text.chars().count() as u32 / 14).clamp(3, 12));
    toast
}
